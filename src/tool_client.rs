//! Thin, dependency-light sandbox client for the Berth MeshHarbor tool broker.
//!
//! Invoked inside the Berth sandbox as `mh ...` (or `berth __tool-mh ...`).
//! Uses synchronous `std` Unix/TCP sockets (no Tokio runtime overhead) and
//! enforces a fail-closed CLI allowlist so raw OpenSSH flags or disallowed
//! MeshHarbor subcommands can never be injected.

use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine as _;

#[cfg(unix)]
use crate::tool_broker::{GUEST_TOOL_SOCK, TOOL_SOCK_ENV};
use crate::tool_broker::{
    BrokerErrorPayload, GUEST_TOOL_TOKEN_FILE, RemoteExitOutcome, TOOL_PORT_ENV, TOOL_TOKEN_ENV,
    TOOL_TOKEN_FILE_ENV, ToolAuth, ToolClientFrame, ToolRequest, ToolServerFrame, sanitize_term,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CLIENT_LINE_BYTES: usize = 4 * 1024 * 1024;
const STDIN_CHUNK_BYTES: usize = 16 * 1024;
const MIN_PTY_COLS: u32 = 20;
const MAX_PTY_COLS: u32 = 500;
const MIN_PTY_ROWS: u32 = 5;
const MAX_PTY_ROWS: u32 = 200;
pub const TOOL_WORKSPACE_PREFIX_ENV: &str = "BERTH_TOOL_WORKSPACE_PREFIX";

const TERMINAL_RESET_SEQ: &str =
    "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?1049l\x1b[?25h\x1b[0m";

const USAGE_TEXT: &str = "\
Berth sandbox MeshHarbor client (restricted)

Allowed commands:
  mh status [--json]
  mh peers [--json]
  mh describe <target> [--json]
  mh ssh [--no-resume] [-T] [user@]<target> [--] [command...]
  mh cp [-f|--force] <local> [user@]<target>:<remote>
  mh cp [-f|--force] [user@]<target>:<remote> <local>
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedMhCommand {
    Help,
    Status {
        json: bool,
    },
    Peers {
        json: bool,
    },
    Describe {
        target: String,
        json: bool,
    },
    SshExec {
        target: String,
        user: Option<String>,
        command: String,
    },
    SshPty {
        target: String,
        user: Option<String>,
    },
    CpUpload {
        target: String,
        user: Option<String>,
        local_path: String,
        remote_path: String,
        overwrite: bool,
    },
    CpDownload {
        target: String,
        user: Option<String>,
        remote_path: String,
        local_path: String,
        overwrite: bool,
    },
}

/// Entrypoint invoked by `main.rs` for `mh` / `berth __tool-mh`.
pub fn run_tool_mh_client(args: &[OsString]) -> ExitCode {
    if args.is_empty() {
        eprint!("{USAGE_TEXT}");
        return ExitCode::from(2);
    }

    let mut str_args = Vec::with_capacity(args.len());
    for arg in args {
        match arg.to_str() {
            Some(s) => str_args.push(s.to_string()),
            None => {
                eprintln!("[mh] invalid non-UTF-8 argument");
                return ExitCode::from(2);
            }
        }
    }

    let parsed = match parse_mh_cli_args(&str_args) {
        Ok(cmd) => cmd,
        Err(msg) => {
            eprintln!("[mh] {msg}");
            return ExitCode::from(2);
        }
    };

    if matches!(parsed, ParsedMhCommand::Help) {
        print!("{USAGE_TEXT}");
        return ExitCode::SUCCESS;
    }

    let env_lookup = |name: &str| std::env::var(name).ok();
    let transport = match resolve_transport_from(&env_lookup) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("[mh] {msg}");
            return ExitCode::from(1);
        }
    };
    let token = match resolve_token_from(&env_lookup, Path::new(GUEST_TOOL_TOKEN_FILE)) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("[mh] {msg}");
            return ExitCode::from(1);
        }
    };

    execute_parsed_command(parsed, &transport, &token)
}

/// Strict fail-closed CLI parser for sandboxed `mh` invocations.
pub fn parse_mh_cli_args(args: &[String]) -> Result<ParsedMhCommand, String> {
    let Some(subcmd) = args.first().map(String::as_str) else {
        return Err("missing subcommand (allowed: status, peers, describe, ssh, cp)".into());
    };

    match subcmd {
        "-h" | "--help" | "help" => Ok(ParsedMhCommand::Help),
        "status" => parse_status_or_peers(&args[1..], true),
        "peers" => parse_status_or_peers(&args[1..], false),
        "describe" => parse_describe(&args[1..]),
        "ssh" => parse_ssh(&args[1..]),
        "cp" => parse_cp(&args[1..]),
        other => Err(format!(
            "mh {other} is not permitted inside Berth sandbox (allowed: status, peers, describe, ssh, cp)"
        )),
    }
}

fn parse_status_or_peers(rest: &[String], is_status: bool) -> Result<ParsedMhCommand, String> {
    let name = if is_status { "status" } else { "peers" };
    let mut json = false;
    for arg in rest {
        match arg.as_str() {
            "--json" => json = true,
            other => {
                return Err(format!(
                    "unsupported argument `{other}` for `mh {name}` (only `--json` is allowed)"
                ));
            }
        }
    }
    if is_status {
        Ok(ParsedMhCommand::Status { json })
    } else {
        Ok(ParsedMhCommand::Peers { json })
    }
}

fn parse_describe(rest: &[String]) -> Result<ParsedMhCommand, String> {
    let mut json = false;
    let mut target: Option<String> = None;

    for arg in rest {
        if arg == "--json" {
            json = true;
        } else if arg.starts_with('-') {
            return Err(format!(
                "unsupported flag `{arg}` for `mh describe` (only `--json` is allowed)"
            ));
        } else if target.is_none() {
            validate_peer_target(arg)?;
            target = Some(arg.clone());
        } else {
            return Err(format!("unexpected extra argument `{arg}` for `mh describe`"));
        }
    }

    let Some(target) = target else {
        return Err("`mh describe` requires `<target>`".into());
    };
    Ok(ParsedMhCommand::Describe { target, json })
}

fn parse_ssh(rest: &[String]) -> Result<ParsedMhCommand, String> {
    let mut disable_pty = false;
    let mut target: Option<(Option<String>, String)> = None;
    let mut cmd_tokens: Vec<String> = Vec::new();
    let mut in_command = false;
    let mut saw_double_dash = false;
    let mut end_of_pre_target_flags = false;

    for arg in rest {
        if in_command {
            cmd_tokens.push(arg.clone());
            continue;
        }

        if target.is_none() {
            if !end_of_pre_target_flags {
                match arg.as_str() {
                    "--no-resume" => continue,
                    "-T" => {
                        disable_pty = true;
                        continue;
                    }
                    "--" => {
                        end_of_pre_target_flags = true;
                        continue;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!(
                            "flag `{other}` is not permitted for `mh ssh` inside Berth sandbox (only `--no-resume` and `-T` are allowed)"
                        ));
                    }
                    _ => {}
                }
            }
            target = Some(parse_ssh_target(arg)?);
            continue;
        }

        // Target has been parsed; check for `--` or optional safe flags before the command starts.
        match arg.as_str() {
            "--" => {
                saw_double_dash = true;
                in_command = true;
            }
            "--no-resume" => {}
            "-T" => {
                disable_pty = true;
            }
            other if other.starts_with('-') => {
                return Err(format!(
                    "flag `{other}` is not permitted for `mh ssh` inside Berth sandbox (use `--` before a command starting with `-`)"
                ));
            }
            _ => {
                in_command = true;
                cmd_tokens.push(arg.clone());
            }
        }
    }

    let Some((user, target)) = target else {
        return Err("`mh ssh` requires `[user@]<target>`".into());
    };

    if cmd_tokens.is_empty() {
        if disable_pty {
            return Err("-T requires a remote command".into());
        }
        if saw_double_dash {
            return Err("missing remote command after `--`".into());
        }
        Ok(ParsedMhCommand::SshPty { target, user })
    } else {
        let command = cmd_tokens.join(" ");
        if command.trim().is_empty() {
            return Err("remote command must not be empty".into());
        }
        if command.contains('\0') {
            return Err("remote command must not contain NUL bytes".into());
        }
        Ok(ParsedMhCommand::SshExec {
            target,
            user,
            command,
        })
    }
}

fn parse_cp(rest: &[String]) -> Result<ParsedMhCommand, String> {
    let mut overwrite = false;
    let mut after_double_dash = false;
    let mut positionals: Vec<String> = Vec::new();

    for arg in rest {
        if !after_double_dash {
            match arg.as_str() {
                "--" => {
                    after_double_dash = true;
                    continue;
                }
                "-f" | "--force" => {
                    overwrite = true;
                    continue;
                }
                "-r" | "-R" | "--recursive" => {
                    return Err(
                        "recursive copy (`-r`/`-R`/`--recursive`) is not permitted inside Berth sandbox; copy single files only"
                            .into(),
                    );
                }
                "--delete" | "--sync" => {
                    return Err(format!(
                        "flag `{arg}` is not permitted for `mh cp` inside Berth sandbox"
                    ));
                }
                other if other.starts_with('-') => {
                    return Err(format!(
                        "unsupported flag `{other}` for `mh cp` (only `-f`/`--force` is allowed)"
                    ));
                }
                _ => {}
            }
        }
        positionals.push(arg.clone());
    }

    if positionals.len() != 2 {
        return Err("`mh cp` requires `<src>` and `<dst>`".into());
    }

    let src = parse_cp_endpoint(&positionals[0])?;
    let dst = parse_cp_endpoint(&positionals[1])?;

    match (src, dst) {
        (
            CpEndpoint::Local(local_path),
            CpEndpoint::Remote {
                target,
                user,
                remote_path,
            },
        ) => Ok(ParsedMhCommand::CpUpload {
            target,
            user,
            local_path,
            remote_path,
            overwrite,
        }),
        (
            CpEndpoint::Remote {
                target,
                user,
                remote_path,
            },
            CpEndpoint::Local(local_path),
        ) => Ok(ParsedMhCommand::CpDownload {
            target,
            user,
            remote_path,
            local_path,
            overwrite,
        }),
        (CpEndpoint::Remote { .. }, CpEndpoint::Remote { .. }) => Err(
            "remote-to-remote copy is not supported; one endpoint must be a local path".into(),
        ),
        (CpEndpoint::Local(_), CpEndpoint::Local(_)) => Err(
            "local-to-local copy is not supported by `mh cp`; specify `<peer>:<remote_path>` for one endpoint"
                .into(),
        ),
    }
}

enum CpEndpoint {
    Local(String),
    Remote {
        target: String,
        user: Option<String>,
        remote_path: String,
    },
}

fn parse_cp_endpoint(raw: &str) -> Result<CpEndpoint, String> {
    if raw.is_empty() {
        return Err("copy path must not be empty".into());
    }
    if raw.contains('\0') {
        return Err("copy path must not contain NUL bytes".into());
    }

    if raw.starts_with('/')
        || raw.starts_with("./")
        || raw.starts_with("../")
        || raw.starts_with('~')
        || raw.starts_with('\\')
    {
        return Ok(CpEndpoint::Local(raw.to_string()));
    }

    let Some((prefix, rest)) = raw.split_once(':') else {
        return Ok(CpEndpoint::Local(raw.to_string()));
    };

    // Windows drive-letter paths (e.g. `C:\path`, `D:/path`) and paths containing slashes
    // before `:` are always local paths, never MeshHarbor peer targets.
    if prefix.is_empty() || prefix.contains('/') || prefix.contains('\\') {
        return Ok(CpEndpoint::Local(raw.to_string()));
    }
    let is_windows_drive = prefix.len() == 1
        && prefix.as_bytes()[0].is_ascii_alphabetic()
        && (rest.starts_with('\\')
            || (prefix.as_bytes()[0].is_ascii_uppercase() && rest.starts_with('/')));
    if is_windows_drive {
        return Ok(CpEndpoint::Local(raw.to_string()));
    }

    if rest.is_empty() {
        return Err("remote path after `:` must not be empty".into());
    }
    let (user, target) = parse_ssh_target(prefix)?;
    Ok(CpEndpoint::Remote {
        target,
        user,
        remote_path: rest.to_string(),
    })
}

fn parse_ssh_target(raw: &str) -> Result<(Option<String>, String), String> {
    if raw.is_empty() {
        return Err("target must not be empty".into());
    }
    if let Some((user_part, host_part)) = raw.split_once('@') {
        if host_part.contains('@') {
            return Err(format!("invalid SSH target `{raw}`: multiple `@` characters"));
        }
        validate_ssh_username(user_part)?;
        validate_peer_target(host_part)?;
        Ok((Some(user_part.to_string()), host_part.to_string()))
    } else {
        validate_peer_target(raw)?;
        Ok((None, raw.to_string()))
    }
}

fn validate_ssh_username(user: &str) -> Result<(), String> {
    if user.is_empty()
        || user.len() > 64
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid SSH username `{user}`"));
    }
    Ok(())
}

fn validate_peer_target(target: &str) -> Result<(), String> {
    if target.is_empty()
        || target.len() > 128
        || target.starts_with('-')
        || !target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid MeshHarbor target `{target}`"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedTransport {
    Tcp(u16),
    #[cfg(unix)]
    Unix(PathBuf),
}

fn resolve_transport_from<F>(env_var: &F) -> Result<ResolvedTransport, String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw_port) = env_var(TOOL_PORT_ENV) {
        let trimmed = raw_port.trim();
        if !trimmed.is_empty() {
            let port = trimmed.parse::<u16>().map_err(|_| {
                format!("invalid {TOOL_PORT_ENV} value `{trimmed}` (expected TCP port 1..=65535)")
            })?;
            if port == 0 {
                return Err(format!("{TOOL_PORT_ENV} must not be 0"));
            }
            return Ok(ResolvedTransport::Tcp(port));
        }
    }

    #[cfg(unix)]
    {
        let sock_path = env_var(TOOL_SOCK_ENV)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(GUEST_TOOL_SOCK));
        Ok(ResolvedTransport::Unix(sock_path))
    }

    #[cfg(not(unix))]
    {
        Err(format!("{TOOL_PORT_ENV} must be set to connect to the tool broker"))
    }
}

fn resolve_token_from<F>(env_var: &F, default_token_file: &Path) -> Result<String, String>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw_path) = env_var(TOOL_TOKEN_FILE_ENV) {
        let trimmed_path = raw_path.trim();
        if !trimmed_path.is_empty() {
            let contents = fs::read_to_string(trimmed_path).map_err(|_| {
                format!("failed to read tool broker token from {TOOL_TOKEN_FILE_ENV}")
            })?;
            let token = contents.trim().to_string();
            if token.is_empty() {
                return Err("tool broker token file is empty".into());
            }
            return Ok(token);
        }
    }

    if let Ok(contents) = fs::read_to_string(default_token_file) {
        let token = contents.trim().to_string();
        if !token.is_empty() {
            return Ok(token);
        }
    }

    if let Some(raw_token) = env_var(TOOL_TOKEN_ENV) {
        let token = raw_token.trim().to_string();
        if !token.is_empty() {
            return Ok(token);
        }
    }

    Err("tool broker authentication token not found".into())
}

enum ClientStream {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    Tcp(TcpStream),
}

impl ClientStream {
    fn connect(transport: &ResolvedTransport) -> Result<Self, String> {
        match transport {
            ResolvedTransport::Tcp(port) => {
                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
                let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
                    .map_err(|_| "failed to connect to Berth tool broker".to_string())?;
                let _ = stream.set_nodelay(true);
                Ok(Self::Tcp(stream))
            }
            #[cfg(unix)]
            ResolvedTransport::Unix(path) => {
                let stream = std::os::unix::net::UnixStream::connect(path)
                    .map_err(|_| "failed to connect to Berth tool broker".to_string())?;
                Ok(Self::Unix(stream))
            }
        }
    }

    fn try_clone(&self) -> io::Result<Self> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.try_clone().map(Self::Unix),
            Self::Tcp(s) => s.try_clone().map(Self::Tcp),
        }
    }

    fn shutdown_write(&self) {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.shutdown(Shutdown::Write);
            }
            Self::Tcp(s) => {
                let _ = s.shutdown(Shutdown::Write);
            }
        }
    }
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

fn write_json_line<W: Write>(writer: &mut W, value: &impl serde::Serialize) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(value).map_err(io::Error::other)?;
    encoded.push(b'\n');
    writer.write_all(&encoded)?;
    writer.flush()
}

fn send_client_frame(writer_mutex: &Mutex<ClientStream>, frame: &ToolClientFrame) -> bool {
    let mut guard = match writer_mutex.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    write_json_line(&mut *guard, frame).is_ok()
}

fn read_bounded_line_sync<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let consume_len = pos + 1;
            if buf.len().saturating_add(consume_len) > max_bytes {
                reader.consume(consume_len);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "broker response frame exceeds maximum size",
                ));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(consume_len);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            break;
        }
        let chunk_len = available.len();
        if buf.len().saturating_add(chunk_len) > max_bytes {
            reader.consume(chunk_len);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "broker response frame exceeds maximum size",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }

    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "broker frame is not valid UTF-8"))
}

fn execute_parsed_command(
    parsed: ParsedMhCommand,
    transport: &ResolvedTransport,
    token: &str,
) -> ExitCode {
    match parsed {
        ParsedMhCommand::Help => {
            print!("{USAGE_TEXT}");
            ExitCode::SUCCESS
        }
        ParsedMhCommand::Status { json } => {
            run_unary_request(transport, token, &ToolRequest::MeshStatus, |data| {
                if json {
                    print_pretty_json(data);
                } else {
                    print!("{}", format_status_human(data));
                }
            })
        }
        ParsedMhCommand::Peers { json } => {
            run_unary_request(transport, token, &ToolRequest::MeshPeers, |data| {
                if json {
                    print_pretty_json(data);
                } else {
                    print!("{}", format_peers_human(data));
                }
            })
        }
        ParsedMhCommand::Describe { target, json } => run_unary_request(
            transport,
            token,
            &ToolRequest::MeshDescribe { target },
            |data| {
                if json {
                    print_pretty_json(data);
                } else {
                    print!("{}", format_describe_human(data));
                }
            },
        ),
        ParsedMhCommand::CpUpload {
            target,
            user,
            local_path,
            remote_path,
            overwrite,
        } => {
            let resolved_local = match resolve_client_local_path_from_env(&local_path) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("[mh] {msg}");
                    return ExitCode::from(2);
                }
            };
            let req = ToolRequest::MeshCpUpload {
                target: target.clone(),
                user,
                local_path: resolved_local,
                remote_path: remote_path.clone(),
                overwrite,
            };
            run_cancellable_unary_request(transport, token, &req, |data| {
                println!(
                    "{}",
                    format_cp_human(data, true, &target, &local_path, &remote_path)
                );
            })
        }
        ParsedMhCommand::CpDownload {
            target,
            user,
            remote_path,
            local_path,
            overwrite,
        } => {
            let resolved_local = match resolve_client_local_path_from_env(&local_path) {
                Ok(p) => p,
                Err(msg) => {
                    eprintln!("[mh] {msg}");
                    return ExitCode::from(2);
                }
            };
            let req = ToolRequest::MeshCpDownload {
                target: target.clone(),
                user,
                remote_path: remote_path.clone(),
                local_path: resolved_local,
                overwrite,
            };
            run_cancellable_unary_request(transport, token, &req, |data| {
                println!(
                    "{}",
                    format_cp_human(data, false, &target, &local_path, &remote_path)
                );
            })
        }
        ParsedMhCommand::SshExec {
            target,
            user,
            command,
        } => run_ssh_exec(transport, token, target, user, command),
        ParsedMhCommand::SshPty { target, user } => run_ssh_pty(transport, token, target, user),
    }
}

fn connect_and_send_request(
    transport: &ResolvedTransport,
    token: &str,
    request: &ToolRequest,
) -> Result<ClientStream, String> {
    let mut stream = ClientStream::connect(transport)?;
    write_json_line(
        &mut stream,
        &ToolAuth {
            token: token.to_string(),
        },
    )
    .map_err(|_| "failed to send authentication handshake to tool broker".to_string())?;
    write_json_line(&mut stream, request)
        .map_err(|_| "failed to send request to tool broker".to_string())?;
    Ok(stream)
}

fn print_broker_error(error: &BrokerErrorPayload) {
    if let Some(ref target) = error.target {
        eprintln!("[mh] {} ({target}): {}", error.code, error.message);
    } else {
        eprintln!("[mh] {}: {}", error.code, error.message);
    }
}

fn run_unary_request<F>(
    transport: &ResolvedTransport,
    token: &str,
    request: &ToolRequest,
    render: F,
) -> ExitCode
where
    F: FnOnce(&serde_json::Value),
{
    let stream = match connect_and_send_request(transport, token, request) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("[mh] {msg}");
            return ExitCode::from(1);
        }
    };
    stream.shutdown_write();

    let mut reader = BufReader::new(stream);
    let line = match read_bounded_line_sync(&mut reader, MAX_CLIENT_LINE_BYTES) {
        Ok(Some(line)) => line,
        Ok(None) => {
            eprintln!("[mh] broker closed connection without a response");
            return ExitCode::from(1);
        }
        Err(err) => {
            eprintln!("[mh] failed to read broker response: {err}");
            return ExitCode::from(1);
        }
    };

    let frame: ToolServerFrame = match serde_json::from_str(&line) {
        Ok(f) => f,
        Err(_) => {
            eprintln!("[mh] malformed response frame from tool broker");
            return ExitCode::from(1);
        }
    };

    match frame {
        ToolServerFrame::OkJson { data } => {
            render(&data);
            ExitCode::SUCCESS
        }
        ToolServerFrame::Error { error } => {
            print_broker_error(&error);
            ExitCode::from(1)
        }
        _ => {
            eprintln!("[mh] unexpected response frame from tool broker");
            ExitCode::from(1)
        }
    }
}

#[cfg(unix)]
struct SigIdGuard(signal_hook::SigId);

#[cfg(unix)]
impl Drop for SigIdGuard {
    fn drop(&mut self) {
        signal_hook::low_level::unregister(self.0);
    }
}

struct RawModeGuard {
    active: bool,
}

impl RawModeGuard {
    fn enter() -> io::Result<Self> {
        crossterm::terminal::enable_raw_mode()?;
        Ok(Self { active: true })
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = crossterm::terminal::disable_raw_mode();
            let mut stdout = io::stdout();
            let _ = stdout.write_all(TERMINAL_RESET_SEQ.as_bytes());
            let _ = stdout.flush();
            self.active = false;
        }
    }
}

fn resolve_client_local_path_from_env(raw: &str) -> Result<String, String> {
    let cwd = std::env::current_dir()
        .map_err(|_| "failed to determine current working directory".to_string())?;
    let ws_prefix = std::env::var(TOOL_WORKSPACE_PREFIX_ENV)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_client_local_path(raw, &cwd, ws_prefix.as_deref())
}

fn resolve_client_local_path(
    raw: &str,
    cwd: &Path,
    workspace_prefix: Option<&Path>,
) -> Result<String, String> {
    if raw.is_empty()
        || raw.trim().is_empty()
        || raw == "."
        || raw.ends_with('/')
        || raw.ends_with("/.")
        || raw.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err("local path must specify a valid file path".to_string());
    }

    let raw_path = Path::new(raw);
    let joined = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        cwd.join(raw_path)
    };

    // Never collapse `..` lexically in the guest client — preserve `ParentDir` so the
    // host broker rejects traversal fail-closed without masking symlinks.
    let has_parent_dir = joined
        .components()
        .any(|c| matches!(c, Component::ParentDir));

    let normalized = if !has_parent_dir {
        let mut clean = PathBuf::new();
        for comp in joined.components() {
            if !matches!(comp, Component::CurDir) {
                clean.push(comp.as_os_str());
            }
        }
        if let Some(prefix) = workspace_prefix
            && let Ok(rel) = clean.strip_prefix(prefix)
            && !rel.as_os_str().is_empty()
        {
            rel.to_path_buf()
        } else {
            clean
        }
    } else {
        joined
    };

    normalized
        .to_str()
        .map(str::to_string)
        .ok_or_else(|| "local path must be valid UTF-8".to_string())
}

fn run_cancellable_unary_request<F>(
    transport: &ResolvedTransport,
    token: &str,
    request: &ToolRequest,
    render: F,
) -> ExitCode
where
    F: FnOnce(&serde_json::Value),
{
    let stream = match connect_and_send_request(transport, token, request) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("[mh] {msg}");
            return ExitCode::from(1);
        }
    };

    // Keep the write half open so the broker detects client disconnect or explicit Cancel frames.
    let write_stream = match stream.try_clone() {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(_) => {
            eprintln!("[mh] failed to clone broker transport stream");
            return ExitCode::from(1);
        }
    };
    let done = Arc::new(AtomicBool::new(false));

    #[cfg(unix)]
    let (sig_guards, sig_thread) = {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let mut guards = Vec::new();
        match signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&cancel_flag)) {
            Ok(id) => guards.push(SigIdGuard(id)),
            Err(err) => {
                eprintln!("[mh] failed to register SIGINT handler: {err}");
                return ExitCode::from(1);
            }
        }
        match signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&cancel_flag)) {
            Ok(id) => guards.push(SigIdGuard(id)),
            Err(err) => {
                drop(guards);
                eprintln!("[mh] failed to register SIGTERM handler: {err}");
                return ExitCode::from(1);
            }
        }

        let sig_writer = Arc::clone(&write_stream);
        let sig_done = Arc::clone(&done);
        let handle = match thread::Builder::new().name("mh-cp-sig".into()).spawn(move || {
            while !sig_done.load(Ordering::Relaxed) {
                if cancel_flag.swap(false, Ordering::SeqCst) {
                    let _ = send_client_frame(&sig_writer, &ToolClientFrame::Cancel);
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }) {
            Ok(h) => h,
            Err(err) => {
                drop(guards);
                eprintln!("[mh] failed to spawn signal watcher thread: {err}");
                return ExitCode::from(1);
            }
        };
        (guards, handle)
    };

    let mut reader = BufReader::new(stream);
    let exit_code = match read_bounded_line_sync(&mut reader, MAX_CLIENT_LINE_BYTES) {
        Ok(Some(line)) => match serde_json::from_str::<ToolServerFrame>(&line) {
            Ok(ToolServerFrame::OkJson { data }) => {
                render(&data);
                ExitCode::SUCCESS
            }
            Ok(ToolServerFrame::Error { error }) => {
                print_broker_error(&error);
                if error.code == "CANCELLED" {
                    ExitCode::from(130)
                } else {
                    ExitCode::from(1)
                }
            }
            Ok(_) => {
                eprintln!("[mh] unexpected response frame from tool broker");
                ExitCode::from(1)
            }
            Err(_) => {
                eprintln!("[mh] malformed response frame from tool broker");
                ExitCode::from(1)
            }
        },
        Ok(None) => {
            eprintln!("[mh] broker closed connection without a response");
            ExitCode::from(1)
        }
        Err(err) => {
            eprintln!("[mh] failed to read broker response: {err}");
            ExitCode::from(1)
        }
    };

    done.store(true, Ordering::SeqCst);
    #[cfg(unix)]
    {
        let _ = sig_thread.join();
        drop(sig_guards);
    }
    drop(write_stream);

    exit_code
}

fn spawn_stdin_forwarder(
    writer: Arc<Mutex<ClientStream>>,
    done: Arc<AtomicBool>,
    stdin_failed: Arc<AtomicBool>,
) -> io::Result<thread::JoinHandle<()>> {
    thread::Builder::new().name("mh-stdin".into()).spawn(move || {
        let mut stdin = io::stdin();
        let mut buf = vec![0u8; STDIN_CHUNK_BYTES];
        loop {
            if done.load(Ordering::Relaxed) {
                break;
            }
            match stdin.read(&mut buf) {
                Ok(0) => {
                    let _ = send_client_frame(&writer, &ToolClientFrame::StdinEof);
                    break;
                }
                Ok(n) => {
                    if done.load(Ordering::Relaxed) {
                        break;
                    }
                    let data_b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                    if !send_client_frame(&writer, &ToolClientFrame::Stdin { data_b64 }) {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    if !done.load(Ordering::Relaxed) {
                        stdin_failed.store(true, Ordering::SeqCst);
                        let _ = send_client_frame(&writer, &ToolClientFrame::Cancel);
                    }
                    break;
                }
            }
        }
    })
}

fn run_ssh_exec(
    transport: &ResolvedTransport,
    token: &str,
    target: String,
    user: Option<String>,
    command: String,
) -> ExitCode {
    let request = ToolRequest::MeshSshExec {
        target,
        user,
        command,
        timeout_secs: None,
    };
    let stream = match connect_and_send_request(transport, token, &request) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("[mh] {msg}");
            return ExitCode::from(1);
        }
    };

    let write_stream = match stream.try_clone() {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(_) => {
            eprintln!("[mh] failed to clone broker transport stream");
            return ExitCode::from(1);
        }
    };
    let done = Arc::new(AtomicBool::new(false));
    let stdin_failed = Arc::new(AtomicBool::new(false));

    // Defer stdin forwarding until the broker signals `ToolServerFrame::Ready` so a large
    // piped stdin stream can never fill the broker's input queue and delay cancellation during
    // slow SSH connection setup.
    let stdin_writer = Arc::clone(&write_stream);
    let stdin_done = Arc::clone(&done);
    let stdin_err_flag = Arc::clone(&stdin_failed);
    let on_ready = Box::new(move || -> io::Result<()> {
        if !io::stdin().is_terminal() {
            spawn_stdin_forwarder(stdin_writer, stdin_done, stdin_err_flag)?;
        } else {
            let _ = send_client_frame(&stdin_writer, &ToolClientFrame::StdinEof);
        }
        Ok(())
    });

    #[cfg(unix)]
    let (sig_guards, sig_thread) = {
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let mut guards = Vec::new();
        match signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&cancel_flag)) {
            Ok(id) => guards.push(SigIdGuard(id)),
            Err(err) => {
                let _ = send_client_frame(&write_stream, &ToolClientFrame::Cancel);
                eprintln!("[mh] failed to register SIGINT handler: {err}");
                return ExitCode::from(1);
            }
        }
        match signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&cancel_flag)) {
            Ok(id) => guards.push(SigIdGuard(id)),
            Err(err) => {
                drop(guards);
                let _ = send_client_frame(&write_stream, &ToolClientFrame::Cancel);
                eprintln!("[mh] failed to register SIGTERM handler: {err}");
                return ExitCode::from(1);
            }
        }

        let sig_writer = Arc::clone(&write_stream);
        let sig_done = Arc::clone(&done);
        let handle = match thread::Builder::new().name("mh-sig".into()).spawn(move || {
            while !sig_done.load(Ordering::Relaxed) {
                if cancel_flag.swap(false, Ordering::SeqCst) {
                    let _ = send_client_frame(&sig_writer, &ToolClientFrame::Cancel);
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }) {
            Ok(h) => h,
            Err(err) => {
                drop(guards);
                let _ = send_client_frame(&write_stream, &ToolClientFrame::Cancel);
                eprintln!("[mh] failed to spawn signal watcher thread: {err}");
                return ExitCode::from(1);
            }
        };
        (guards, handle)
    };

    let exit_code = pump_ssh_server_stream(
        BufReader::new(stream),
        None,
        Some(&write_stream),
        Some(&stdin_failed),
        Some(on_ready),
    );

    done.store(true, Ordering::SeqCst);
    #[cfg(unix)]
    {
        let _ = sig_thread.join();
        drop(sig_guards);
    }

    exit_code
}

fn run_ssh_pty(
    transport: &ResolvedTransport,
    token: &str,
    target: String,
    user: Option<String>,
) -> ExitCode {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        eprintln!(
            "[mh] interactive SSH requires a TTY; pass a remote command for non-interactive execution (e.g. `mh ssh <target> 'cmd'`)"
        );
        return ExitCode::from(2);
    }

    let (raw_cols, raw_rows) = crossterm::terminal::size().unwrap_or((80, 24));
    let cols = u32::from(raw_cols).clamp(MIN_PTY_COLS, MAX_PTY_COLS);
    let rows = u32::from(raw_rows).clamp(MIN_PTY_ROWS, MAX_PTY_ROWS);
    let term = sanitize_term(&std::env::var("TERM").unwrap_or_default());

    let request = ToolRequest::MeshSshPty {
        target,
        user,
        term,
        cols,
        rows,
        timeout_secs: None,
    };

    let stream = match connect_and_send_request(transport, token, &request) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("[mh] {msg}");
            return ExitCode::from(1);
        }
    };

    let write_stream = match stream.try_clone() {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(_) => {
            eprintln!("[mh] failed to clone broker transport stream");
            return ExitCode::from(1);
        }
    };

    let done = Arc::new(AtomicBool::new(false));
    let stdin_failed = Arc::new(AtomicBool::new(false));

    // Register SIGINT, SIGTERM, and SIGWINCH BEFORE entering terminal raw mode so an
    // external signal can never terminate the process without running `RawModeGuard::drop`.
    #[cfg(unix)]
    let (sig_guards, sig_thread) = {
        let winch_flag = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let mut guards = Vec::new();
        match signal_hook::flag::register(signal_hook::consts::SIGWINCH, Arc::clone(&winch_flag)) {
            Ok(id) => guards.push(SigIdGuard(id)),
            Err(err) => {
                let _ = send_client_frame(&write_stream, &ToolClientFrame::Cancel);
                eprintln!("[mh] failed to register SIGWINCH handler: {err}");
                return ExitCode::from(1);
            }
        }
        match signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&cancel_flag)) {
            Ok(id) => guards.push(SigIdGuard(id)),
            Err(err) => {
                drop(guards);
                let _ = send_client_frame(&write_stream, &ToolClientFrame::Cancel);
                eprintln!("[mh] failed to register SIGINT handler: {err}");
                return ExitCode::from(1);
            }
        }
        match signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&cancel_flag)) {
            Ok(id) => guards.push(SigIdGuard(id)),
            Err(err) => {
                drop(guards);
                let _ = send_client_frame(&write_stream, &ToolClientFrame::Cancel);
                eprintln!("[mh] failed to register SIGTERM handler: {err}");
                return ExitCode::from(1);
            }
        }

        let sig_writer = Arc::clone(&write_stream);
        let sig_done = Arc::clone(&done);
        let handle = match thread::Builder::new()
            .name("mh-pty-sig".into())
            .spawn(move || {
                while !sig_done.load(Ordering::Relaxed) {
                    if cancel_flag.swap(false, Ordering::SeqCst) {
                        let _ = send_client_frame(&sig_writer, &ToolClientFrame::Cancel);
                        break;
                    }
                    if winch_flag.swap(false, Ordering::SeqCst)
                        && let Ok((c, r)) = crossterm::terminal::size()
                    {
                        let cols = u32::from(c).clamp(MIN_PTY_COLS, MAX_PTY_COLS);
                        let rows = u32::from(r).clamp(MIN_PTY_ROWS, MAX_PTY_ROWS);
                        let _ = send_client_frame(
                            &sig_writer,
                            &ToolClientFrame::Resize { cols, rows },
                        );
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }) {
            Ok(h) => h,
            Err(err) => {
                drop(guards);
                let _ = send_client_frame(&write_stream, &ToolClientFrame::Cancel);
                eprintln!("[mh] failed to spawn PTY signal watcher thread: {err}");
                return ExitCode::from(1);
            }
        };
        (guards, handle)
    };

    let raw_guard = match RawModeGuard::enter() {
        Ok(g) => g,
        Err(err) => {
            done.store(true, Ordering::SeqCst);
            let _ = send_client_frame(&write_stream, &ToolClientFrame::Cancel);
            #[cfg(unix)]
            {
                let _ = sig_thread.join();
                drop(sig_guards);
            }
            eprintln!("[mh] failed to enter terminal raw mode: {err}");
            return ExitCode::from(1);
        }
    };

    let stdin_writer = Arc::clone(&write_stream);
    let stdin_done = Arc::clone(&done);
    let stdin_err_flag = Arc::clone(&stdin_failed);
    let on_ready = Box::new(move || -> io::Result<()> {
        spawn_stdin_forwarder(stdin_writer, stdin_done, stdin_err_flag).map(|_| ())
    });

    let exit_code = pump_ssh_server_stream(
        BufReader::new(stream),
        Some(raw_guard),
        Some(&write_stream),
        Some(&stdin_failed),
        Some(on_ready),
    );

    done.store(true, Ordering::SeqCst);
    #[cfg(unix)]
    {
        let _ = sig_thread.join();
        drop(sig_guards);
    }

    exit_code
}

fn pump_ssh_server_stream<R: BufRead>(
    reader: R,
    raw_guard: Option<RawModeGuard>,
    cancel_writer: Option<&Arc<Mutex<ClientStream>>>,
    stdin_failed: Option<&Arc<AtomicBool>>,
    on_ready: Option<Box<dyn FnOnce() -> io::Result<()>>>,
) -> ExitCode {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    pump_ssh_server_stream_with_io(
        reader,
        &mut stdout,
        &mut stderr,
        raw_guard,
        cancel_writer,
        stdin_failed,
        on_ready,
    )
}

fn pump_ssh_server_stream_with_io<R: BufRead, WOut: Write, WErr: Write>(
    mut reader: R,
    stdout: &mut WOut,
    stderr: &mut WErr,
    mut raw_guard: Option<RawModeGuard>,
    cancel_writer: Option<&Arc<Mutex<ClientStream>>>,
    stdin_failed: Option<&Arc<AtomicBool>>,
    mut on_ready: Option<Box<dyn FnOnce() -> io::Result<()>>>,
) -> ExitCode {
    loop {
        let line = match read_bounded_line_sync(&mut reader, MAX_CLIENT_LINE_BYTES) {
            Ok(Some(line)) => line,
            Ok(None) => {
                drop(raw_guard.take());
                let _ = writeln!(
                    stderr,
                    "[mh] connection closed before remote exit status was received"
                );
                return ExitCode::from(1);
            }
            Err(err) => {
                drop(raw_guard.take());
                let _ = writeln!(stderr, "[mh] broker stream read error: {err}");
                return ExitCode::from(1);
            }
        };

        if line.trim().is_empty() {
            continue;
        }

        let frame: ToolServerFrame = match serde_json::from_str(&line) {
            Ok(f) => f,
            Err(_) => {
                drop(raw_guard.take());
                let _ = writeln!(stderr, "[mh] malformed frame from tool broker");
                return ExitCode::from(1);
            }
        };

        match frame {
            ToolServerFrame::Ready => {
                if let Some(cb) = on_ready.take()
                    && let Err(err) = cb()
                {
                    if let Some(w) = cancel_writer {
                        let _ = send_client_frame(w, &ToolClientFrame::Cancel);
                    }
                    drop(raw_guard.take());
                    let _ = writeln!(stderr, "[mh] failed to start stdin forwarder: {err}");
                    return ExitCode::from(1);
                }
            }
            ToolServerFrame::Stdout { data_b64 } => {
                if let Some(cb) = on_ready.take()
                    && let Err(err) = cb()
                {
                    if let Some(w) = cancel_writer {
                        let _ = send_client_frame(w, &ToolClientFrame::Cancel);
                    }
                    drop(raw_guard.take());
                    let _ = writeln!(stderr, "[mh] failed to start stdin forwarder: {err}");
                    return ExitCode::from(1);
                }
                let bytes = match base64::engine::general_purpose::STANDARD.decode(data_b64) {
                    Ok(b) => b,
                    Err(_) => {
                        if let Some(w) = cancel_writer {
                            let _ = send_client_frame(w, &ToolClientFrame::Cancel);
                        }
                        drop(raw_guard.take());
                        let _ = writeln!(stderr, "[mh] invalid base64 payload in remote stdout");
                        return ExitCode::from(1);
                    }
                };
                if let Err(err) = stdout.write_all(&bytes).and_then(|()| stdout.flush()) {
                    if let Some(w) = cancel_writer {
                        let _ = send_client_frame(w, &ToolClientFrame::Cancel);
                    }
                    drop(raw_guard.take());
                    let _ = writeln!(stderr, "[mh] local stdout write failed: {err}");
                    return ExitCode::from(1);
                }
            }
            ToolServerFrame::Stderr { data_b64 } => {
                if let Some(cb) = on_ready.take()
                    && let Err(err) = cb()
                {
                    if let Some(w) = cancel_writer {
                        let _ = send_client_frame(w, &ToolClientFrame::Cancel);
                    }
                    drop(raw_guard.take());
                    let _ = writeln!(stderr, "[mh] failed to start stdin forwarder: {err}");
                    return ExitCode::from(1);
                }
                let bytes = match base64::engine::general_purpose::STANDARD.decode(data_b64) {
                    Ok(b) => b,
                    Err(_) => {
                        if let Some(w) = cancel_writer {
                            let _ = send_client_frame(w, &ToolClientFrame::Cancel);
                        }
                        drop(raw_guard.take());
                        let _ = writeln!(stderr, "[mh] invalid base64 payload in remote stderr");
                        return ExitCode::from(1);
                    }
                };
                if stderr.write_all(&bytes).and_then(|()| stderr.flush()).is_err() {
                    if let Some(w) = cancel_writer {
                        let _ = send_client_frame(w, &ToolClientFrame::Cancel);
                    }
                    drop(raw_guard.take());
                    // Do NOT call `eprintln!` here because stderr itself just failed and
                    // `eprintln!` panics on write errors.
                    return ExitCode::from(1);
                }
            }
            ToolServerFrame::Exit { outcome } => {
                drop(raw_guard.take());
                if stdin_failed.is_some_and(|f| f.load(Ordering::SeqCst)) {
                    let _ = writeln!(stderr, "[mh] local stdin read error interrupted remote command");
                    return ExitCode::from(1);
                }
                let (code, notice) = map_exit_outcome(&outcome);
                if let Some(msg) = notice {
                    let _ = writeln!(stderr, "{msg}");
                }
                return code;
            }
            ToolServerFrame::Error { error } => {
                drop(raw_guard.take());
                print_broker_error(&error);
                return ExitCode::from(1);
            }
            ToolServerFrame::OkJson { .. } => {}
        }
    }
}

fn map_exit_outcome(outcome: &RemoteExitOutcome) -> (ExitCode, Option<String>) {
    match outcome {
        RemoteExitOutcome::RemoteExit { code } => (ExitCode::from((*code).min(255) as u8), None),
        RemoteExitOutcome::RemoteSignal { signal } => {
            let exit_code = match parse_signal_number(signal) {
                Some(sig_num) => 128u8.saturating_add(sig_num),
                None => 1,
            };
            (
                ExitCode::from(exit_code),
                Some(format!("[mh] remote process terminated by signal {signal}")),
            )
        }
        RemoteExitOutcome::TimedOut => (
            ExitCode::from(124),
            Some("[mh] remote session timed out".to_string()),
        ),
        RemoteExitOutcome::Revoked => (
            ExitCode::from(143),
            Some("[mh] session revoked by Berth".to_string()),
        ),
        RemoteExitOutcome::Cancelled => (
            ExitCode::from(130),
            Some("[mh] remote command cancelled".to_string()),
        ),
        RemoteExitOutcome::RemoteOutcomeUnknown { reason } => (
            ExitCode::from(1),
            Some(format!("[mh] remote exit status unknown: {reason}")),
        ),
    }
}

fn parse_signal_number(signal: &str) -> Option<u8> {
    let trimmed = signal.trim();
    if let Ok(num) = trimmed.parse::<u8>()
        && (1..=64).contains(&num)
    {
        return Some(num);
    }
    let upper = trimmed.to_ascii_uppercase();
    let stripped = upper.strip_prefix("SIG").unwrap_or(&upper);
    match stripped {
        "HUP" => Some(1),
        "INT" => Some(2),
        "QUIT" => Some(3),
        "ILL" => Some(4),
        "TRAP" => Some(5),
        "ABRT" | "IOT" => Some(6),
        "BUS" => Some(7),
        "FPE" => Some(8),
        "KILL" => Some(9),
        "USR1" => Some(10),
        "SEGV" => Some(11),
        "USR2" => Some(12),
        "PIPE" => Some(13),
        "ALRM" => Some(14),
        "TERM" => Some(15),
        "CHLD" | "CLD" => Some(17),
        "CONT" => Some(18),
        "STOP" => Some(19),
        "TSTP" => Some(20),
        "TTIN" => Some(21),
        "TTOU" => Some(22),
        "URG" => Some(23),
        "XCPU" => Some(24),
        "XFSZ" => Some(25),
        "VTALRM" => Some(26),
        "PROF" => Some(27),
        "WINCH" => Some(28),
        "IO" | "POLL" => Some(29),
        "PWR" => Some(30),
        "SYS" => Some(31),
        _ => None,
    }
}

fn print_pretty_json(data: &serde_json::Value) {
    match serde_json::to_string_pretty(data) {
        Ok(text) => println!("{text}"),
        Err(_) => println!("{data}"),
    }
}

fn value_as_display(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "-".to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(arr) => arr
            .iter()
            .map(value_as_display)
            .collect::<Vec<_>>()
            .join(", "),
        serde_json::Value::Object(_) => value.to_string(),
    }
}

fn format_status_human(data: &serde_json::Value) -> String {
    let Some(obj) = data.as_object() else {
        return format!("{}\n", value_as_display(data));
    };
    let mut out = String::new();
    for (key, val) in obj {
        if key == "peers"
            && let Some(arr) = val.as_array()
        {
            out.push_str(&format!("{key:<20} {}\n", arr.len()));
        } else {
            out.push_str(&format!("{key:<20} {}\n", value_as_display(val)));
        }
    }
    out
}

fn format_peers_human(data: &serde_json::Value) -> String {
    let peers = match data {
        serde_json::Value::Array(arr) => Some(arr.as_slice()),
        serde_json::Value::Object(map) => map
            .get("peers")
            .and_then(serde_json::Value::as_array)
            .map(Vec::as_slice),
        _ => None,
    };

    let Some(peers) = peers else {
        return format_describe_human(data);
    };

    if peers.is_empty() {
        return "No MeshHarbor peers available.\n".to_string();
    }

    let mut rows: Vec<[String; 5]> = Vec::with_capacity(peers.len());
    for peer in peers {
        let alias = peer
            .get("alias")
            .or_else(|| peer.get("name"))
            .map(value_as_display)
            .unwrap_or_else(|| "-".to_string());
        let status = match peer.get("online").and_then(serde_json::Value::as_bool) {
            Some(true) => "online".to_string(),
            Some(false) => "offline".to_string(),
            None => peer
                .get("status")
                .or_else(|| peer.get("state"))
                .map(value_as_display)
                .unwrap_or_else(|| "-".to_string()),
        };
        let connection = peer
            .get("connection")
            .map(value_as_display)
            .unwrap_or_else(|| "-".to_string());
        let rtt = match peer.get("rtt_ms").and_then(serde_json::Value::as_u64) {
            Some(ms) => format!("{ms}ms"),
            None => "-".to_string(),
        };
        let ops = peer
            .get("operations")
            .or_else(|| peer.get("ops"))
            .map(value_as_display)
            .unwrap_or_else(|| "-".to_string());
        rows.push([alias, status, connection, rtt, ops]);
    }

    let headers = ["ALIAS", "STATUS", "CONNECTION", "RTT", "OPERATIONS"];
    let mut widths = [
        headers[0].len(),
        headers[1].len(),
        headers[2].len(),
        headers[3].len(),
        headers[4].len(),
    ];
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row.iter()) {
            *width = (*width).max(cell.len());
        }
    }

    let mut out = format!(
        "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {}\n",
        headers[0],
        headers[1],
        headers[2],
        headers[3],
        headers[4],
        w0 = widths[0],
        w1 = widths[1],
        w2 = widths[2],
        w3 = widths[3],
    );
    for row in &rows {
        out.push_str(&format!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {}\n",
            row[0],
            row[1],
            row[2],
            row[3],
            row[4],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
        ));
    }
    out
}

fn format_describe_human(data: &serde_json::Value) -> String {
    let Some(obj) = data.as_object() else {
        return format!("{}\n", value_as_display(data));
    };
    let max_key = obj.keys().map(String::len).max().unwrap_or(8).min(28);
    let mut out = String::new();
    for (key, val) in obj {
        out.push_str(&format!(
            "{key:<width$}  {}\n",
            value_as_display(val),
            width = max_key
        ));
    }
    out
}

fn format_cp_human(
    data: &serde_json::Value,
    upload: bool,
    target: &str,
    local_path: &str,
    remote_path: &str,
) -> String {
    let bytes = data
        .get("bytes")
        .or_else(|| data.get("bytes_transferred"))
        .or_else(|| data.get("size"))
        .and_then(serde_json::Value::as_u64);
    let suffix = match bytes {
        Some(n) => format!(" ({n} bytes)"),
        None => String::new(),
    };
    if upload {
        format!("Uploaded {local_path} -> {target}:{remote_path}{suffix}")
    } else {
        format!("Downloaded {target}:{remote_path} -> {local_path}{suffix}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn parse(args: &[&str]) -> Result<ParsedMhCommand, String> {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        parse_mh_cli_args(&owned)
    }

    #[test]
    fn parse_valid_status_peers_describe_and_help() {
        assert_eq!(parse(&["--help"]).unwrap(), ParsedMhCommand::Help);
        assert_eq!(parse(&["-h"]).unwrap(), ParsedMhCommand::Help);
        assert_eq!(
            parse(&["status"]).unwrap(),
            ParsedMhCommand::Status { json: false }
        );
        assert_eq!(
            parse(&["status", "--json"]).unwrap(),
            ParsedMhCommand::Status { json: true }
        );
        assert_eq!(
            parse(&["peers"]).unwrap(),
            ParsedMhCommand::Peers { json: false }
        );
        assert_eq!(
            parse(&["peers", "--json"]).unwrap(),
            ParsedMhCommand::Peers { json: true }
        );
        assert_eq!(
            parse(&["describe", "siat63"]).unwrap(),
            ParsedMhCommand::Describe {
                target: "siat63".to_string(),
                json: false,
            }
        );
        assert_eq!(
            parse(&["describe", "siat63", "--json"]).unwrap(),
            ParsedMhCommand::Describe {
                target: "siat63".to_string(),
                json: true,
            }
        );
        assert_eq!(
            parse(&["describe", "--json", "siat63"]).unwrap(),
            ParsedMhCommand::Describe {
                target: "siat63".to_string(),
                json: true,
            }
        );
    }

    #[test]
    fn parse_valid_ssh_exec_and_pty_forms() {
        assert_eq!(
            parse(&["ssh", "siat63"]).unwrap(),
            ParsedMhCommand::SshPty {
                target: "siat63".to_string(),
                user: None,
            }
        );
        assert_eq!(
            parse(&["ssh", "alice@siat63"]).unwrap(),
            ParsedMhCommand::SshPty {
                target: "siat63".to_string(),
                user: Some("alice".to_string()),
            }
        );
        assert_eq!(
            parse(&["ssh", "--no-resume", "siat63"]).unwrap(),
            ParsedMhCommand::SshPty {
                target: "siat63".to_string(),
                user: None,
            }
        );
        assert_eq!(
            parse(&["ssh", "siat63", "cd a && b"]).unwrap(),
            ParsedMhCommand::SshExec {
                target: "siat63".to_string(),
                user: None,
                command: "cd a && b".to_string(),
            }
        );
        assert_eq!(
            parse(&["ssh", "--no-resume", "-T", "bob@siat63", "--", "nvidia-smi"]).unwrap(),
            ParsedMhCommand::SshExec {
                target: "siat63".to_string(),
                user: Some("bob".to_string()),
                command: "nvidia-smi".to_string(),
            }
        );
        assert_eq!(
            parse(&["ssh", "siat63", "uname", "-a"]).unwrap(),
            ParsedMhCommand::SshExec {
                target: "siat63".to_string(),
                user: None,
                command: "uname -a".to_string(),
            }
        );
    }

    #[test]
    fn parse_rejects_ssh_minus_t_without_command_and_forbidden_ssh_flags() {
        let err = parse(&["ssh", "-T", "siat63"]).unwrap_err();
        assert!(err.contains("-T requires a remote command"));

        let forbidden_cases: &[&[&str]] = &[
            &["ssh", "-o", "ProxyCommand=evil", "siat63", "id"],
            &["ssh", "-oProxyCommand=evil", "siat63", "id"],
            &["ssh", "-L", "8080:127.0.0.1:80", "siat63"],
            &["ssh", "siat63", "-L", "8080:127.0.0.1:80"],
            &["ssh", "-R", "9000:127.0.0.1:22", "siat63"],
            &["ssh", "-D", "1080", "siat63"],
            &["ssh", "-W", "127.0.0.1:22", "siat63"],
            &["ssh", "-F", "/tmp/ssh_config", "siat63"],
            &["ssh", "-i", "/tmp/key", "siat63"],
            &["ssh", "-A", "siat63"],
            &["ssh", "-X", "siat63"],
            &["ssh", "-Y", "siat63"],
            &["ssh", "-N", "siat63"],
            &["ssh", "-f", "siat63", "sleep 1"],
            &["ssh", "-M", "siat63"],
            &["ssh", "-S", "/tmp/ctl", "siat63"],
            &["ssh", "-J", "jump", "siat63"],
            &["ssh", "-E", "/tmp/log", "siat63"],
            &["ssh", "-v", "siat63"],
            &["ssh", "-b", "127.0.0.1", "siat63"],
            &["ssh", "-c", "aes256-ctr", "siat63"],
            &["ssh", "-e", "none", "siat63"],
            &["ssh", "-l", "root", "siat63"],
            &["ssh", "-p", "2222", "siat63"],
            &["ssh", "-q", "siat63"],
            &["ssh", "-t", "siat63"],
            &["ssh", "-w", "0:0", "siat63"],
            &["ssh", "--option=foo", "siat63"],
            &["ssh", "--no-resume=true", "siat63"],
            &["ssh", "-To", "StrictHostKeyChecking=no", "siat63", "id"],
        ];

        for case in forbidden_cases {
            assert!(
                parse(case).is_err(),
                "expected forbidden SSH args to fail closed: {case:?}"
            );
        }
    }

    #[test]
    fn parse_valid_and_invalid_cp_commands() {
        assert_eq!(
            parse(&["cp", "local.txt", "siat63:/work/out.txt"]).unwrap(),
            ParsedMhCommand::CpUpload {
                target: "siat63".to_string(),
                user: None,
                local_path: "local.txt".to_string(),
                remote_path: "/work/out.txt".to_string(),
                overwrite: false,
            }
        );
        assert_eq!(
            parse(&["cp", "-f", "alice@siat63:/work/in.bin", "./in.bin"]).unwrap(),
            ParsedMhCommand::CpDownload {
                target: "siat63".to_string(),
                user: Some("alice".to_string()),
                remote_path: "/work/in.bin".to_string(),
                local_path: "./in.bin".to_string(),
                overwrite: true,
            }
        );
        assert_eq!(
            parse(&["cp", "--force", r"C:\data\file.txt", "siat63:/work/file.txt"]).unwrap(),
            ParsedMhCommand::CpUpload {
                target: "siat63".to_string(),
                user: None,
                local_path: r"C:\data\file.txt".to_string(),
                remote_path: "/work/file.txt".to_string(),
                overwrite: true,
            }
        );

        // Forbidden recursive/sync/delete flags
        assert!(parse(&["cp", "-r", "dir", "siat63:/work"]).is_err());
        assert!(parse(&["cp", "-R", "dir", "siat63:/work"]).is_err());
        assert!(parse(&["cp", "--recursive", "dir", "siat63:/work"]).is_err());
        assert!(parse(&["cp", "--delete", "a", "siat63:/b"]).is_err());
        assert!(parse(&["cp", "--sync", "a", "siat63:/b"]).is_err());

        // Remote-to-remote and local-to-local rejected
        assert!(parse(&["cp", "peer1:/a", "peer2:/b"]).is_err());
        assert!(parse(&["cp", "./a.txt", "./b.txt"]).is_err());
        assert!(parse(&["cp", r"C:\a.txt", "./b.txt"]).is_err());
        assert!(parse(&["cp", "peer1:", "./b.txt"]).is_err());
    }

    #[test]
    fn parse_rejects_disallowed_subcommands() {
        for subcmd in [
            "vpn", "forward", "exec", "up", "down", "login", "logout", "logs", "update",
        ] {
            let err = parse(&[subcmd]).unwrap_err();
            assert!(
                err.contains(&format!("mh {subcmd} is not permitted inside Berth sandbox")),
                "unexpected error for `{subcmd}`: {err}"
            );
        }
    }

    #[test]
    fn map_exit_outcome_maps_all_variants() {
        let (code, notice) = map_exit_outcome(&RemoteExitOutcome::RemoteExit { code: 0 });
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(notice.is_none());

        let (code, _) = map_exit_outcome(&RemoteExitOutcome::RemoteExit { code: 42 });
        assert_eq!(code, ExitCode::from(42));

        let (code, _) = map_exit_outcome(&RemoteExitOutcome::RemoteExit { code: 999 });
        assert_eq!(code, ExitCode::from(255));

        let (code, notice) = map_exit_outcome(&RemoteExitOutcome::RemoteSignal {
            signal: "KILL".to_string(),
        });
        assert_eq!(code, ExitCode::from(137));
        assert!(notice.is_some());

        let (code, notice) = map_exit_outcome(&RemoteExitOutcome::TimedOut);
        assert_eq!(code, ExitCode::from(124));
        assert!(notice.is_some());

        let (code, notice) = map_exit_outcome(&RemoteExitOutcome::Revoked);
        assert_eq!(code, ExitCode::from(143));
        assert!(notice.is_some());

        let (code, notice) = map_exit_outcome(&RemoteExitOutcome::Cancelled);
        assert_eq!(code, ExitCode::from(130));
        assert!(notice.is_some());

        let (code, notice) = map_exit_outcome(&RemoteExitOutcome::RemoteOutcomeUnknown {
            reason: "eof".to_string(),
        });
        assert_eq!(code, ExitCode::from(1));
        assert!(notice.is_some());
    }

    #[test]
    fn resolve_transport_and_token_precedence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let explicit_token_file = dir.path().join("explicit.token");
        let default_token_file = dir.path().join("default.token");
        fs::write(&explicit_token_file, "  tok-explicit \n").expect("write explicit");
        fs::write(&default_token_file, "tok-default\n").expect("write default");

        // Explicit TCP port wins over Unix socket.
        let tcp_env = |k: &str| match k {
            TOOL_PORT_ENV => Some("54321".to_string()),
            "BERTH_TOOL_SOCK" => Some("/tmp/ignored.sock".to_string()),
            _ => None,
        };
        assert_eq!(
            resolve_transport_from(&tcp_env).unwrap(),
            ResolvedTransport::Tcp(54321)
        );

        // Token precedence: TOOL_TOKEN_FILE_ENV > default_token_file > TOOL_TOKEN_ENV.
        let explicit_env = |k: &str| match k {
            TOOL_TOKEN_FILE_ENV => Some(explicit_token_file.display().to_string()),
            TOOL_TOKEN_ENV => Some("tok-env".to_string()),
            _ => None,
        };
        assert_eq!(
            resolve_token_from(&explicit_env, &default_token_file).unwrap(),
            "tok-explicit"
        );

        let fallback_default_env = |k: &str| match k {
            TOOL_TOKEN_ENV => Some("tok-env".to_string()),
            _ => None,
        };
        assert_eq!(
            resolve_token_from(&fallback_default_env, &default_token_file).unwrap(),
            "tok-default"
        );

        let missing_default = dir.path().join("missing.token");
        assert_eq!(
            resolve_token_from(&fallback_default_env, &missing_default).unwrap(),
            "tok-env"
        );
    }

    #[test]
    fn unary_and_streaming_client_roundtrip_over_loopback_tcp() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind mock broker");
        let port = listener.local_addr().expect("addr").port();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut writer = stream;

            let auth_line = read_bounded_line_sync(&mut reader, 4096)
                .expect("read auth")
                .expect("auth line");
            let auth: ToolAuth = serde_json::from_str(&auth_line).expect("parse auth");
            assert_eq!(auth.token, "ags-tool-test-token");

            let req_line = read_bounded_line_sync(&mut reader, 4096)
                .expect("read req")
                .expect("req line");
            let req: ToolRequest = serde_json::from_str(&req_line).expect("parse req");
            assert!(matches!(req, ToolRequest::MeshStatus));

            write_json_line(
                &mut writer,
                &ToolServerFrame::OkJson {
                    data: serde_json::json!({ "mode": "fleet-dev", "peers": [] }),
                },
            )
            .expect("write ok");
        });

        let code = execute_parsed_command(
            ParsedMhCommand::Status { json: true },
            &ResolvedTransport::Tcp(port),
            "ags-tool-test-token",
        );
        assert_eq!(code, ExitCode::SUCCESS);
        server.join().expect("server join");
    }

    #[test]
    fn pump_ssh_server_stream_handles_stdout_stderr_and_exit() {
        let frames = [
            serde_json::to_string(&ToolServerFrame::Stdout {
                data_b64: base64::engine::general_purpose::STANDARD.encode(b"ok\n"),
            })
            .expect("ser stdout"),
            serde_json::to_string(&ToolServerFrame::Stderr {
                data_b64: base64::engine::general_purpose::STANDARD.encode(b"warn\n"),
            })
            .expect("ser stderr"),
            serde_json::to_string(&ToolServerFrame::Exit {
                outcome: RemoteExitOutcome::RemoteExit { code: 7 },
            })
            .expect("ser exit"),
        ]
        .join("\n")
            + "\n";

        let code =
            pump_ssh_server_stream(io::Cursor::new(frames.into_bytes()), None, None, None, None);
        assert_eq!(code, ExitCode::from(7));
    }

    #[test]
    fn pump_ssh_server_stream_propagates_local_write_and_stdin_failures() {
        struct FailingWriter;
        impl Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::StorageFull, "disk full"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let frames = [
            serde_json::to_string(&ToolServerFrame::Stdout {
                data_b64: base64::engine::general_purpose::STANDARD.encode(b"payload\n"),
            })
            .expect("ser stdout"),
            serde_json::to_string(&ToolServerFrame::Exit {
                outcome: RemoteExitOutcome::RemoteExit { code: 0 },
            })
            .expect("ser exit"),
        ]
        .join("\n")
            + "\n";

        let mut fail_out = FailingWriter;
        let mut err_buf = Vec::new();
        let code = pump_ssh_server_stream_with_io(
            io::Cursor::new(frames.as_bytes()),
            &mut fail_out,
            &mut err_buf,
            None,
            None,
            None,
            None,
        );
        assert_eq!(code, ExitCode::from(1));
        assert!(String::from_utf8_lossy(&err_buf).contains("local stdout write failed"));

        // Failing stderr writer must return ExitCode(1) without panicking.
        let stderr_frames = [
            serde_json::to_string(&ToolServerFrame::Stderr {
                data_b64: base64::engine::general_purpose::STANDARD.encode(b"err-payload\n"),
            })
            .expect("ser stderr"),
            serde_json::to_string(&ToolServerFrame::Exit {
                outcome: RemoteExitOutcome::RemoteExit { code: 0 },
            })
            .expect("ser exit"),
        ]
        .join("\n")
            + "\n";
        let mut ok_out = Vec::new();
        let mut fail_err = FailingWriter;
        let code_err = pump_ssh_server_stream_with_io(
            io::Cursor::new(stderr_frames.as_bytes()),
            &mut ok_out,
            &mut fail_err,
            None,
            None,
            None,
            None,
        );
        assert_eq!(code_err, ExitCode::from(1));

        // Permanent stdin read failure must fail even if remote exited 0.
        let exit_only = format!(
            "{}\n",
            serde_json::to_string(&ToolServerFrame::Exit {
                outcome: RemoteExitOutcome::RemoteExit { code: 0 },
            })
            .expect("ser exit")
        );
        let stdin_failed = Arc::new(AtomicBool::new(true));
        let mut out_buf = Vec::new();
        let mut err_buf2 = Vec::new();
        let code2 = pump_ssh_server_stream_with_io(
            io::Cursor::new(exit_only.as_bytes()),
            &mut out_buf,
            &mut err_buf2,
            None,
            None,
            Some(&stdin_failed),
            None,
        );
        assert_eq!(code2, ExitCode::from(1));
    }

    #[test]
    fn resolve_client_local_path_anchors_relative_paths_to_cwd_and_vm_prefix() {
        let cwd = Path::new("/proj/sub");
        assert_eq!(
            resolve_client_local_path("./report.txt", cwd, None).unwrap(),
            "/proj/sub/report.txt"
        );
        // Leading/trailing spaces in legitimate filenames must NEVER be stripped.
        assert_eq!(
            resolve_client_local_path("./report.txt ", cwd, None).unwrap(),
            "/proj/sub/report.txt "
        );
        assert_eq!(
            resolve_client_local_path(" report.txt", cwd, None).unwrap(),
            "/proj/sub/ report.txt"
        );
        assert_eq!(
            resolve_client_local_path("nested/out.bin", cwd, None).unwrap(),
            "/proj/sub/nested/out.bin"
        );
        // Micro-VM /workspace prefix translates cleanly to workspace-relative path.
        assert_eq!(
            resolve_client_local_path(
                "./report.txt",
                Path::new("/workspace/sub"),
                Some(Path::new("/workspace"))
            )
            .unwrap(),
            "sub/report.txt"
        );
        assert_eq!(
            resolve_client_local_path(
                "./report.txt ",
                Path::new("/workspace/sub"),
                Some(Path::new("/workspace"))
            )
            .unwrap(),
            "sub/report.txt "
        );
        // ParentDir traversal MUST NOT be collapsed away lexically so broker rejects it.
        let trav = resolve_client_local_path("../../etc/passwd", cwd, None).unwrap();
        assert!(trav.contains(".."));
    }

    #[test]
    fn unknown_remote_signal_does_not_masquerade_as_sigterm() {
        let (xcpu_code, _) = map_exit_outcome(&RemoteExitOutcome::RemoteSignal {
            signal: "XCPU".to_string(),
        });
        assert_eq!(xcpu_code, ExitCode::from(128 + 24));

        let (unknown_code, notice) = map_exit_outcome(&RemoteExitOutcome::RemoteSignal {
            signal: "CUSTOM_SIG".to_string(),
        });
        assert_eq!(unknown_code, ExitCode::from(1));
        assert!(notice.unwrap().contains("CUSTOM_SIG"));
    }

    #[test]
    fn human_formatters_render_clean_output() {
        let status = format_status_human(&serde_json::json!({
            "mode": "fleet-dev",
            "peers": [{"alias": "gpu1"}]
        }));
        assert!(status.contains("fleet-dev"));
        assert!(status.contains("1"));

        let peers = format_peers_human(&serde_json::json!([
            {
                "alias": "gpu1",
                "online": true,
                "connection": "direct",
                "rtt_ms": 14,
                "operations": ["status", "ssh_exec"]
            }
        ]));
        assert!(peers.contains("ALIAS"));
        assert!(peers.contains("CONNECTION"));
        assert!(peers.contains("RTT"));
        assert!(!peers.contains("AGENT_ID"));
        assert!(peers.contains("gpu1"));
        assert!(peers.contains("online"));
        assert!(peers.contains("direct"));
        assert!(peers.contains("14ms"));

        let describe = format_describe_human(&serde_json::json!({
            "alias": "gpu1",
            "online": true
        }));
        assert!(describe.contains("gpu1"));
        assert!(describe.contains("true"));

        let cp_up = format_cp_human(
            &serde_json::json!({ "bytes": 128 }),
            true,
            "gpu1",
            "a.txt",
            "/work/a.txt",
        );
        assert!(cp_up.contains("Uploaded a.txt -> gpu1:/work/a.txt (128 bytes)"));

        let cp_dn = format_cp_human(
            &serde_json::json!({ "bytes_transferred": 64 }),
            false,
            "gpu1",
            "b.txt",
            "/work/b.txt",
        );
        assert!(cp_dn.contains("Downloaded gpu1:/work/b.txt -> b.txt (64 bytes)"));
    }
}
