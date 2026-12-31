//! `berth-bridge`: Minimal Windows Named Pipe interop bridge for WSL2.
//!
//! Invoked from WSL2 as:
//!   `berth-bridge.exe --pipe \\.\pipe\Berth\<SID> [--auth-key-file <path>] [--ping]`
//!
//! Zero TCP listeners, zero Windows Firewall prompts, `SECURITY_SQOS_PRESENT |
//! SECURITY_IDENTIFICATION` on connect, and `_O_BINARY` raw binary stdio relay.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use berth_bridge::pipe_client::validate_local_pipe_path;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliOptions {
    pipe: String,
    auth_key_file: Option<PathBuf>,
    ping: bool,
    timeout_ms: u32,
    help: bool,
    version: bool,
}

fn parse_args<I, S>(args: I) -> Result<CliOptions>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let list: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    if list.is_empty() {
        return Ok(CliOptions {
            pipe: String::new(),
            auth_key_file: None,
            ping: false,
            timeout_ms: 5_000,
            help: true,
            version: false,
        });
    }

    let mut pipe: Option<String> = None;
    let mut auth_key_file: Option<PathBuf> = None;
    let mut ping = false;
    let mut timeout_ms: u32 = 5_000;
    let mut i = 0usize;

    while i < list.len() {
        match list[i].as_str() {
            "--help" | "-h" => {
                return Ok(CliOptions {
                    pipe: String::new(),
                    auth_key_file: None,
                    ping: false,
                    timeout_ms: 5_000,
                    help: true,
                    version: false,
                });
            }
            "--version" | "-V" => {
                return Ok(CliOptions {
                    pipe: String::new(),
                    auth_key_file: None,
                    ping: false,
                    timeout_ms: 5_000,
                    help: false,
                    version: true,
                });
            }
            "--pipe" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--pipe requires a Windows Named Pipe path"))?;
                pipe = Some(v.clone());
            }
            "--auth-key-file" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--auth-key-file requires a path"))?;
                auth_key_file = Some(PathBuf::from(v));
            }
            "--ping" => ping = true,
            "--timeout-ms" => {
                i += 1;
                let v = list
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("--timeout-ms requires milliseconds"))?;
                timeout_ms = v.parse::<u32>().context("invalid --timeout-ms integer")?;
            }
            other => bail!("unknown argument '{other}' (try --help)"),
        }
        i += 1;
    }

    let pipe = pipe.ok_or_else(|| anyhow::anyhow!("missing required --pipe <\\\\.\\pipe\\...>"))?;
    validate_local_pipe_path(&pipe)?;

    Ok(CliOptions {
        pipe,
        auth_key_file,
        ping,
        timeout_ms,
        help: false,
        version: false,
    })
}

fn print_usage() {
    println!(
        "berth-bridge {}\n\
         Windows Named Pipe binary interop bridge for WSL2\n\n\
         USAGE:\n\
           berth-bridge --pipe <\\\\.\\pipe\\Berth\\<SID>> [--auth-key-file <path>] [--ping] [--timeout-ms <ms>]\n\
           berth-bridge --version | -V\n\
           berth-bridge --help | -h",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(windows)]
fn run_windows(opts: CliOptions) -> Result<()> {
    use berth_bridge::pipe_client::{
        BridgePingReport, BridgePipeClient, PingRequest, PongResponse, encode_hex,
        generate_random_32, load_auth_key_file, read_stdin_chunk, set_stdio_binary_mode,
        write_stdout_all,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // Put stdin/stdout into binary mode immediately before any stdio I/O.
    set_stdio_binary_mode().context("set stdin/stdout to _O_BINARY mode")?;

    let pipe = Arc::new(
        BridgePipeClient::connect(&opts.pipe, opts.timeout_ms)
            .with_context(|| format!("connect to local Named Pipe '{}'", opts.pipe))?,
    );

    let auth_verified = if let Some(ref key_path) = opts.auth_key_file {
        let key = load_auth_key_file(key_path)
            .with_context(|| format!("load auth key file {}", key_path.display()))?;
        pipe.client_handshake(&key)
            .context("mutual HMAC-SHA256 server-identity handshake")?;
        true
    } else {
        false
    };

    if opts.ping {
        let nonce = encode_hex(&generate_random_32()[..16]);
        let req = PingRequest {
            op: "ping".to_string(),
            nonce: nonce.clone(),
        };
        pipe.write_control_frame(&req)
            .context("write length-prefixed JSON ping request")?;

        let server_resp: serde_json::Value = pipe
            .read_control_frame()
            .context("read length-prefixed JSON pong response")?
            .ok_or_else(|| anyhow::anyhow!("server closed pipe before sending pong frame"))?;
        let pong: PongResponse = serde_json::from_value(server_resp.clone())
            .with_context(|| format!("invalid server pong payload: {server_resp}"))?;
        if pong.status != "pong" || pong.nonce != nonce {
            bail!("ping handshake validation failed: {server_resp}");
        }
        if auth_verified && !pong.auth_verified {
            bail!("server pong did not confirm mutual auth verification: {server_resp}");
        }

        let out = BridgePingReport {
            bridge_ok: true,
            pipe: opts.pipe,
            auth_verified,
            sqos: "SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION".to_string(),
            stdio_mode: "_O_BINARY".to_string(),
            server_response: server_resp,
        };
        let mut out_bytes = serde_json::to_vec_pretty(&out)?;
        out_bytes.push(b'\n');
        write_stdout_all(&out_bytes)?;
        return Ok(());
    }

    // Default full-duplex raw binary relay mode:
    // Thread 1: Windows stdin -> Named Pipe
    // Main thread: Named Pipe -> Windows stdout
    // Stdin EOF must NOT cancel the pipe read side (half-closed streams like echo
    // still need to drain server output until the server closes the pipe).
    // Exiting cleanly on pipe EOF ensures no hang if stdin stays open after server closes.
    let stop = Arc::new(AtomicBool::new(false));
    let pipe_tx = Arc::clone(&pipe);
    let stop_tx = Arc::clone(&stop);
    let _stdin_to_pipe = std::thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        while !stop_tx.load(Ordering::Acquire) {
            match read_stdin_chunk(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stop_tx.load(Ordering::Acquire) {
                        break;
                    }
                    if pipe_tx.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut buf = vec![0u8; 65536];
    let mut relay_err: Option<anyhow::Error> = None;
    while !stop.load(Ordering::Acquire) {
        match pipe.read_chunk(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Err(err) = write_stdout_all(&buf[..n]) {
                    relay_err = Some(err.into());
                    break;
                }
            }
            Err(err) => {
                if !stop.load(Ordering::Acquire) {
                    relay_err = Some(err.into());
                }
                break;
            }
        }
    }

    stop.store(true, Ordering::SeqCst);
    pipe.cancel_io();
    drop(pipe);
    if let Some(err) = relay_err {
        return Err(err);
    }
    Ok(())
}

fn main() -> Result<()> {
    let opts = parse_args(std::env::args().skip(1))?;
    if opts.help {
        print_usage();
        return Ok(());
    }
    if opts.version {
        println!("berth-bridge {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    #[cfg(windows)]
    {
        run_windows(opts)
    }

    #[cfg(not(windows))]
    {
        bail!(
            "berth-bridge must run as a Windows binary (berth-bridge.exe) to connect to '{}'",
            opts.pipe
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_ping_and_bridge_modes() {
        let opts = parse_args([
            "--pipe",
            r"\\.\pipe\Berth\S-1-5-21-1-2-3-1001",
            "--auth-key-file",
            r"C:\Temp\auth.key",
            "--ping",
            "--timeout-ms",
            "2500",
        ])
        .unwrap();
        assert_eq!(opts.pipe, r"\\.\pipe\Berth\S-1-5-21-1-2-3-1001");
        assert_eq!(opts.auth_key_file, Some(PathBuf::from(r"C:\Temp\auth.key")));
        assert!(opts.ping);
        assert_eq!(opts.timeout_ms, 2500);
        assert!(!opts.help);
        assert!(!opts.version);
    }

    #[test]
    fn cli_parses_version_and_help_flags() {
        for flag in ["--version", "-V"] {
            let opts = parse_args([flag]).unwrap();
            assert!(opts.version, "expected version=true for {flag}");
            assert!(!opts.help, "expected help=false for {flag}");
        }
        for flag in ["--help", "-h"] {
            let opts = parse_args([flag]).unwrap();
            assert!(opts.help, "expected help=true for {flag}");
            assert!(!opts.version, "expected version=false for {flag}");
        }
    }

    #[test]
    fn cli_rejects_missing_or_remote_pipe() {
        assert!(parse_args(["--ping"]).is_err());
        assert!(parse_args(["--pipe", r"\\attacker\pipe\Berth\sid"]).is_err());
        assert!(parse_args(["--bogus"]).is_err());
    }
}
