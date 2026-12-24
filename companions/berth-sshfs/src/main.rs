//! `sshfs` low-level FUSE client binary entrypoint.

use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use tokio::sync::watch;
use tracing::{debug, error, info};

use berth_sshfs::cache::{CacheConfig, InFlightWriteBarrier, InodeTable};
use berth_sshfs::cli::{CliAction, HELP_TEXT, MountArgs, VERSION_TEXT, parse_args};
use berth_sshfs::fuse_fs::{FuseExitReason, FuseFilesystem, FuseFsConfig, TransportFuseNotifier};
use berth_sshfs::notify_worker::{NotifyWorkerConfig, spawn_notify_worker};
use berth_sshfs::sftp_client::{
    SftpClientConfig, SshConnectConfig, connect_ssh_sftp, load_openssh_pubkey, load_private_key,
};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mount_args = match parse_args(args) {
        Ok(CliAction::Help) => {
            println!("{HELP_TEXT}");
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Version) => {
            println!("{VERSION_TEXT}");
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Mount(m)) => *m,
        Err(e) => {
            eprintln!("sshfs: {e}");
            eprintln!("Try 'sshfs --help' for more information.");
            return ExitCode::from(2);
        }
    };

    init_tracing(mount_args.debug);

    match run_mount(mount_args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!(error = %e, "sshfs failed");
            eprintln!("sshfs: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing(debug_enabled: bool) {
    let filter = if debug_enabled { "debug" } else { "warn" };
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .try_init();
}

#[cfg(target_os = "linux")]
async fn run_mount(args: MountArgs) -> Result<()> {
    use berth_sshfs::fuse_fs::{LinuxFuseDevice, LinuxMountOptions};

    let identity_path = args
        .identity
        .as_ref()
        .context("missing --identity (or -o IdentityFile=PATH) for Ed25519 client auth")?;
    let host_pubkey_spec = args
        .host_pubkey
        .as_deref()
        .context("missing --host-pubkey for strict pinned Ed25519 host key verification")?;

    let client_private_key =
        load_private_key(identity_path).context("failed to load SSH identity key")?;
    let pinned_host_pubkey =
        load_openssh_pubkey(host_pubkey_spec).context("failed to load pinned SSH host pubkey")?;

    let ssh_cfg = SshConnectConfig {
        host: args.host.clone(),
        port: args.port,
        username: args.user.clone(),
        client_private_key,
        pinned_host_pubkey,
        connect_timeout: args.connect_timeout,
        keepalive_interval: args.keepalive_interval,
        keepalive_max: args.keepalive_max,
        sftp: SftpClientConfig::default(),
    };

    debug!(
        host = %ssh_cfg.host,
        port = ssh_cfg.port,
        user = %ssh_cfg.username,
        remote_dir = %args.remote_dir,
        "connecting SSH/SFTP transport"
    );

    let (ssh_session, notify_rx) = connect_ssh_sftp(&ssh_cfg)
        .await
        .context("SSH/SFTP connection failed")?;

    // SAFETY: `getuid`/`getgid` are always safe POSIX getters with no preconditions.
    let uid = args.uid.unwrap_or_else(|| unsafe { libc::getuid() });
    let gid = args.gid.unwrap_or_else(|| unsafe { libc::getgid() });

    let mount_opts = LinuxMountOptions {
        fsname: args.fsname(),
        read_only: args.read_only,
        allow_other: args.allow_other,
        default_permissions: args.default_permissions,
        uid,
        gid,
        max_read_buf: (args.max_write as usize) + 64 * 1024,
    };

    let fuse_dev = Arc::new(
        LinuxFuseDevice::mount(&args.mountpoint, &mount_opts).with_context(|| {
            format!(
                "failed to mount fuse.sshfs at {}",
                args.mountpoint.display()
            )
        })?,
    );

    let cache = Arc::new(InodeTable::new(
        &args.remote_dir,
        CacheConfig {
            attr_ttl: args.attr_timeout,
            entry_ttl: args.entry_timeout,
            dir_ttl: args.entry_timeout,
            default_uid: uid,
            default_gid: gid,
            force_uid: args.uid,
            force_gid: args.gid,
        },
    ));
    let write_barrier = InFlightWriteBarrier::new();
    let notifier = Arc::new(TransportFuseNotifier::new(Arc::clone(&fuse_dev)));
    let ack_sender = Arc::new(ssh_session.client.clone());

    let notify_handle = spawn_notify_worker(
        notify_rx,
        Arc::clone(&cache),
        notifier,
        ack_sender,
        NotifyWorkerConfig::default(),
    );

    let fs = Arc::new(FuseFilesystem::new(
        ssh_session.client.clone(),
        cache,
        write_barrier,
        FuseFsConfig {
            read_only: args.read_only,
            max_write: args.max_write,
            entry_ttl: args.entry_timeout,
            attr_ttl: args.attr_timeout,
            ..FuseFsConfig::default()
        },
    ));

    // Signal readiness to caller AFTER both SFTP handshake and /dev/fuse mount succeeded.
    if let Some(fd) = args.notify_ready_fd {
        signal_ready_fd(fd);
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = sig_tx.send(true);
    });

    info!(mountpoint = %args.mountpoint.display(), "mounted fuse.sshfs");
    let exit_res = fs.serve(fuse_dev, shutdown_rx).await;

    notify_handle.shutdown().await;
    ssh_session.disconnect().await;

    match exit_res {
        Ok(FuseExitReason::Aborted { errno }) => {
            debug!(errno, "exiting cleanly after FUSE abort");
            Ok(())
        }
        Ok(FuseExitReason::Destroyed | FuseExitReason::Eof) => Ok(()),
        Ok(FuseExitReason::Shutdown) => {
            LinuxFuseDevice::detach_unmount(&args.mountpoint);
            Ok(())
        }
        Err(e) => bail!("FUSE serve loop failed: {e}"),
    }
}

#[cfg(not(target_os = "linux"))]
async fn run_mount(_args: MountArgs) -> Result<()> {
    bail!("direct /dev/fuse mounting is only supported on Linux")
}

#[cfg(target_os = "linux")]
fn signal_ready_fd(fd: i32) {
    const READY_MSG: &[u8] = b"READY\n";
    // SAFETY: Caller passed an inherited writable file descriptor via `--notify-ready-fd`.
    unsafe {
        let _ = libc::write(fd, READY_MSG.as_ptr().cast(), READY_MSG.len());
        let _ = libc::close(fd);
    }
}

#[cfg(target_os = "linux")]
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sigint = signal(SignalKind::interrupt()).ok();
    tokio::select! {
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
        _ = async {
            if let Some(ref mut s) = sigint {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}
