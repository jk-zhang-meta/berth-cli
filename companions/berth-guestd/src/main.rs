#![deny(unsafe_code)]
//! `berth-guestd` CLI and Linux Micro-VM `/sbin/init` entrypoint.
//!
//! Supports:
//! - `--vsock-port <N>`: listen on Linux `AF_VSOCK` port `<N>` (default `5000` when PID 1).
//! - `--unix-socket <PATH>`: listen on a Unix domain socket (local integration & testing).
//! - `--bootstrap`: run early Linux VM mount/zram/sys-state bootstrap (auto-enabled for PID 1).
//! - `--sessions-dir <PATH>`, `--home-dir <PATH>`, `--simulate-namespaces`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use berth_guestd::init::{
    BootConfig, GUEST_HOME_DIR, GUEST_SESSIONS_STAGE_DIR, LinuxGuestOsOps, MockGuestOsOps,
    bootstrap_guest, reap_zombies,
};
use berth_guestd::session::NamespaceMode;
use berth_guestd::{GuestDaemon, GuestDaemonConfig, discover_default_sync_sources};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone)]
enum TransportArg {
    VsockPort(u32),
    UnixSocket(PathBuf),
}

#[derive(Debug, Clone)]
struct CliArgs {
    transport: TransportArg,
    bootstrap: bool,
    simulate_namespaces: bool,
    sessions_dir: PathBuf,
    home_dir: PathBuf,
    vm_epoch: u64,
    once: bool,
}

fn parse_args() -> Result<CliArgs> {
    let mut transport: Option<TransportArg> = None;
    let mut bootstrap = std::process::id() == 1;
    let mut simulate_namespaces = false;
    let mut sessions_dir = PathBuf::from(GUEST_SESSIONS_STAGE_DIR);
    let mut home_dir = PathBuf::from(GUEST_HOME_DIR);
    let mut vm_epoch = 1u64;
    let mut once = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vsock-port" => {
                let raw = args
                    .next()
                    .context("--vsock-port requires a numeric port argument")?;
                let port: u32 = raw
                    .parse()
                    .with_context(|| format!("invalid --vsock-port value: {raw}"))?;
                transport = Some(TransportArg::VsockPort(port));
            }
            "--unix-socket" => {
                let raw = args
                    .next()
                    .context("--unix-socket requires a path argument")?;
                transport = Some(TransportArg::UnixSocket(PathBuf::from(raw)));
            }
            "--bootstrap" => bootstrap = true,
            "--no-bootstrap" => bootstrap = false,
            "--simulate-namespaces" => simulate_namespaces = true,
            "--sessions-dir" => {
                let raw = args
                    .next()
                    .context("--sessions-dir requires a path argument")?;
                sessions_dir = PathBuf::from(raw);
            }
            "--home-dir" => {
                let raw = args.next().context("--home-dir requires a path argument")?;
                home_dir = PathBuf::from(raw);
            }
            "--vm-epoch" => {
                let raw = args
                    .next()
                    .context("--vm-epoch requires an integer argument")?;
                vm_epoch = raw
                    .parse()
                    .with_context(|| format!("invalid --vm-epoch value: {raw}"))?;
            }
            "--once" => once = true,
            "--version" | "-V" => {
                println!("berth-guestd {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--help" | "-h" => {
                println!(
                    "berth-guestd {} — Linux Micro-VM init and per-session isolation supervisor\n\
                     \n\
                     USAGE:\n\
                       berth-guestd [--vsock-port <PORT> | --unix-socket <PATH>] [OPTIONS]\n\
                     \n\
                     OPTIONS:\n\
                       --vsock-port <N>         Listen on AF_VSOCK port N (default: 5000)\n\
                       --unix-socket <PATH>     Listen on Unix domain socket PATH\n\
                       --bootstrap              Run early VM mount/zram bootstrap (default when PID 1)\n\
                       --no-bootstrap           Skip early VM bootstrap\n\
                       --simulate-namespaces    Simulate mntns/netns without root privileges\n\
                       --sessions-dir <PATH>    Base directory for per-session staging trees\n\
                       --home-dir <PATH>        Guest persistent home path (default: /home/dev)\n\
                       --vm-epoch <N>           VM boot epoch reported in HelloAck\n\
                       --once                   Exit after serving a single host connection",
                    env!("CARGO_PKG_VERSION")
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument: {other}"),
        }
    }

    Ok(CliArgs {
        transport: transport.unwrap_or(TransportArg::VsockPort(5000)),
        bootstrap,
        simulate_namespaces,
        sessions_dir,
        home_dir,
        vm_epoch,
        once,
    })
}

fn main() -> Result<()> {
    // Fast-path synchronous session trampoline for race-free LinuxKernel startup.
    // Triggered via private root-only env vars (`_INIT_GATE_FD` + `_INIT_SPEC_FD`)
    // so `/proc/1/cmdline` inside the session PID namespace stays clean (`/sbin/init`)
    // and real VM PID 1 boot (where those env vars are absent) never takes this path.
    #[cfg(unix)]
    if let (Ok(gate_raw), Ok(spec_raw)) = (
        std::env::var(berth_guestd::session::INIT_GATE_FD_ENV),
        std::env::var(berth_guestd::session::INIT_SPEC_FD_ENV),
    ) {
        berth_guestd::session::run_session_trampoline_from_env(&gate_raw, &spec_raw);
    }

    // Legacy CLI trampoline form retained for direct unit/integration testing.
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if raw_args.get(1).and_then(|a| a.to_str()) == Some("--exec-trampoline") {
        #[cfg(unix)]
        {
            berth_guestd::session::run_exec_trampoline(&raw_args[2..]);
        }
        #[cfg(not(unix))]
        {
            bail!("--exec-trampoline is only supported on Unix platforms");
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to initialize Tokio runtime")?;
    runtime.block_on(run_daemon())
}

async fn run_daemon() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let args = parse_args()?;
    let is_pid1 = std::process::id() == 1;

    let os_ops: Arc<dyn berth_guestd::init::GuestOsOps> = if args.simulate_namespaces {
        Arc::new(MockGuestOsOps::new().with_real_dirs())
    } else {
        Arc::new(LinuxGuestOsOps)
    };

    if args.bootstrap {
        let boot_cfg = BootConfig::default();
        if let Err(err) = bootstrap_guest(os_ops.as_ref(), &boot_cfg) {
            error!(error = %err, "early guest bootstrap failed");
            return Err(err.into());
        }
    }

    // Background zombie reaper when acting as PID 1 (`/sbin/init`).
    if is_pid1 {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            loop {
                ticker.tick().await;
                let reaped = reap_zombies();
                if reaped > 0 {
                    info!(reaped, "PID 1 reaped orphaned child processes");
                }
            }
        });
    }

    let initial_sync_sources = discover_default_sync_sources(&args.home_dir, "default");
    info!(
        home_dir = %args.home_dir.display(),
        discovered_sync_sources = initial_sync_sources.len(),
        "initialized guest session sync discovery"
    );

    let daemon_cfg = GuestDaemonConfig {
        vm_epoch: args.vm_epoch,
        sessions_base_dir: args.sessions_dir,
        home_dir: args.home_dir,
        namespace_mode: if args.simulate_namespaces {
            NamespaceMode::Simulated
        } else {
            NamespaceMode::LinuxKernel
        },
        sync_sources: initial_sync_sources,
        auto_discover_sync_sources: true,
        ..GuestDaemonConfig::default()
    };

    let shared_phantoms = Arc::new(berth_guestd::session::SharedPhantomState::new());

    match args.transport {
        TransportArg::UnixSocket(path) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if let Ok(meta) = std::fs::symlink_metadata(&path)
                    && meta.file_type().is_socket()
                {
                    let _ = std::fs::remove_file(&path);
                }
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let listener = tokio::net::UnixListener::bind(&path)
                    .with_context(|| format!("failed to bind Unix socket {}", path.display()))?;
                info!(socket = %path.display(), "listening on Unix socket");

                loop {
                    let (stream, _) = listener.accept().await?;
                    let daemon = GuestDaemon::new_with_shared_phantom_state(
                        daemon_cfg.clone(),
                        Arc::clone(&os_ops),
                        Arc::clone(&shared_phantoms),
                    );
                    let report = daemon.serve_transport(stream).await?;
                    info!(?report, "host connection completed");
                    if report.graceful || args.once {
                        break;
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                bail!("Unix sockets are only supported on Unix platforms");
            }
        }
        TransportArg::VsockPort(port) => {
            #[cfg(target_os = "linux")]
            {
                let listener = berth_guestd::vsock::VsockListener::bind(port)
                    .with_context(|| format!("failed to bind AF_VSOCK port {port}"))?;
                info!(port, "listening on AF_VSOCK");

                loop {
                    let stream = listener.accept().await?;
                    let daemon = GuestDaemon::new_with_shared_phantom_state(
                        daemon_cfg.clone(),
                        Arc::clone(&os_ops),
                        Arc::clone(&shared_phantoms),
                    );
                    match daemon.serve_transport(stream).await {
                        Ok(report) => {
                            info!(?report, "vsock connection completed");
                            if report.graceful || args.once {
                                if is_pid1 && report.graceful {
                                    berth_guestd::init::power_off_vm();
                                }
                                break;
                            }
                        }
                        Err(err) => {
                            warn!(error = %err, "vsock connection ended with error");
                            if args.once {
                                return Err(err.into());
                            }
                        }
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = port;
                bail!("AF_VSOCK is only supported on Linux");
            }
        }
    }

    Ok(())
}
