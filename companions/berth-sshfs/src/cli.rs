//! Authentic `sshfs`-compatible command-line parser (zero product branding).
//!
//! Supports standard `sshfs [user@]host:remote_dir mountpoint -o ...` invocations
//! alongside `--host-pubkey`, `--identity`, `--read-only`, and `--notify-ready-fd`.

use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;

use crate::sftp_wire::MAX_IO_CHUNK_BYTES;

/// Standard neutral `sshfs` version output (zero product branding).
pub const VERSION_TEXT: &str = "SSHFS version 3.7.3\nFUSE protocol version 7.31";

/// Standard neutral `sshfs` usage help text (zero product branding).
pub const HELP_TEXT: &str = "\
usage: sshfs [user@]host:[dir] mountpoint [options]

general options:
    -o opt,[opt...]        mount options
    -h   --help            print help
    -V   --version         print version

SSHFS options:
    -p PORT, --port PORT   equivalent to '-o port=PORT'
    -i PATH, --identity PATH
                           identity file (Ed25519 private key)
    --host-pubkey SPEC     pinned Ed25519 server host public key (path or OpenSSH line)
    -r, --read-only        mount filesystem read-only (equivalent to '-o ro')
    --notify-ready-fd FD   write readiness line to inherited file descriptor after mount
    -f                     foreground operation
    -d                     enable debug output
    -s                     disable multi-threaded operation (accepted for compatibility)

mount options (-o):
    ro / rw                read-only or read-write mount
    allow_other            allow access to other users
    default_permissions    enable kernel permission checking
    port=N                 SSH server port (default: 22)
    IdentityFile=PATH      SSH private key path
    ConnectTimeout=N       SSH connection timeout in seconds
    ServerAliveInterval=N  keepalive interval in seconds
    ServerAliveCountMax=N  maximum missed keepalives
    attr_timeout=N         attribute cache timeout in seconds
    entry_timeout=N        directory entry cache timeout in seconds
    cache_timeout=N        sets both attr_timeout and entry_timeout in seconds
    max_write=N            maximum FUSE write size in bytes (up to 1048576)
    uid=N / gid=N          default file ownership
";

/// Errors produced while parsing `sshfs` command-line arguments.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CliError {
    #[error("missing required argument: {0}")]
    MissingArgument(&'static str),
    #[error("invalid remote specification '{0}'; expected [user@]host:[dir]")]
    InvalidRemoteSpec(String),
    #[error("invalid value for {flag}: '{value}'")]
    InvalidValue { flag: String, value: String },
    #[error("unexpected positional argument: '{0}'")]
    UnexpectedArgument(String),
    #[error("unknown option: '{0}'")]
    UnknownOption(String),
}

/// Outcome of parsing `argv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Help,
    Version,
    Mount(Box<MountArgs>),
}

/// Parsed SSHFS mount arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountArgs {
    pub user: String,
    pub host: String,
    pub port: u16,
    pub remote_dir: String,
    pub mountpoint: PathBuf,
    pub identity: Option<PathBuf>,
    pub host_pubkey: Option<String>,
    pub read_only: bool,
    pub notify_ready_fd: Option<i32>,
    pub foreground: bool,
    pub debug: bool,
    pub allow_other: bool,
    pub default_permissions: bool,
    pub connect_timeout: Duration,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_max: usize,
    pub attr_timeout: Duration,
    pub entry_timeout: Duration,
    pub max_write: u32,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl MountArgs {
    /// Returns the authentic `fsname` mount source string (`user@host:remote_dir`).
    #[must_use]
    pub fn fsname(&self) -> String {
        format!("{}@{}:{}", self.user, self.host, self.remote_dir)
    }
}

/// Parses `[user@]host:[dir]` into `(user, host, remote_dir)`.
pub fn parse_remote_spec(
    spec: &str,
    default_user: &str,
) -> Result<(String, String, String), CliError> {
    let (user_part, rest) = match spec.split_once('@') {
        Some((u, r)) if !u.is_empty() => (u.to_owned(), r),
        Some(_) => return Err(CliError::InvalidRemoteSpec(spec.to_owned())),
        None => (default_user.to_owned(), spec),
    };

    let (host, raw_dir) = if let Some(after_open) = rest.strip_prefix('[') {
        // IPv6 literal: [::1]:/path
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err(CliError::InvalidRemoteSpec(spec.to_owned()));
        };
        let Some(dir) = tail.strip_prefix(':') else {
            return Err(CliError::InvalidRemoteSpec(spec.to_owned()));
        };
        (ipv6.to_owned(), dir)
    } else {
        let Some((h, dir)) = rest.split_once(':') else {
            return Err(CliError::InvalidRemoteSpec(spec.to_owned()));
        };
        (h.to_owned(), dir)
    };

    if host.is_empty() {
        return Err(CliError::InvalidRemoteSpec(spec.to_owned()));
    }
    let remote_dir = if raw_dir.is_empty() {
        "/".to_owned()
    } else {
        raw_dir.to_owned()
    };
    Ok((user_part, host, remote_dir))
}

/// Parses standard `sshfs` CLI arguments (excluding `argv[0]`).
pub fn parse_args<I, S>(args: I) -> Result<CliAction, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    let mut i = 0usize;
    let mut positional: Vec<String> = Vec::new();
    let mut end_of_flags = false;

    let mut port: u16 = 22;
    let mut identity: Option<PathBuf> = None;
    let mut host_pubkey: Option<String> = None;
    let mut read_only = false;
    let mut notify_ready_fd: Option<i32> = None;
    let mut foreground = false;
    let mut debug = false;
    let mut allow_other = false;
    let mut default_permissions = false;
    let mut connect_timeout = Duration::from_secs(15);
    let mut keepalive_interval: Option<Duration> = Some(Duration::from_secs(15));
    let mut keepalive_max: usize = 3;
    let mut attr_timeout = Duration::from_secs(1);
    let mut entry_timeout = Duration::from_secs(1);
    let mut max_write: u32 = MAX_IO_CHUNK_BYTES as u32;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;

    while i < items.len() {
        let arg = &items[i];
        i += 1;

        if end_of_flags {
            positional.push(arg.clone());
            continue;
        }

        if arg == "--" {
            end_of_flags = true;
            continue;
        }
        if arg == "-h" || arg == "--help" {
            return Ok(CliAction::Help);
        }
        if arg == "-V" || arg == "--version" {
            return Ok(CliAction::Version);
        }
        if arg == "-f" {
            foreground = true;
            continue;
        }
        if arg == "-d" {
            debug = true;
            foreground = true;
            continue;
        }
        if arg == "-s" {
            // Accepted for standard sshfs compatibility.
            continue;
        }
        if arg == "-r" || arg == "--read-only" {
            read_only = true;
            continue;
        }

        if arg == "-p" || arg == "--port" {
            let val = take_next(&items, &mut i, arg)?;
            port = parse_u16(arg, &val)?;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--port=") {
            port = parse_u16("--port", val)?;
            continue;
        }

        if arg == "-i" || arg == "--identity" {
            let val = take_next(&items, &mut i, arg)?;
            identity = Some(PathBuf::from(val));
            continue;
        }
        if let Some(val) = arg.strip_prefix("--identity=") {
            identity = Some(PathBuf::from(val));
            continue;
        }

        if arg == "--host-pubkey" {
            let val = take_next(&items, &mut i, arg)?;
            host_pubkey = Some(val);
            continue;
        }
        if let Some(val) = arg.strip_prefix("--host-pubkey=") {
            host_pubkey = Some(val.to_owned());
            continue;
        }

        if arg == "--notify-ready-fd" {
            let val = take_next(&items, &mut i, arg)?;
            let fd = parse_nonneg_i32(arg, &val)?;
            notify_ready_fd = Some(fd);
            continue;
        }
        if let Some(val) = arg.strip_prefix("--notify-ready-fd=") {
            notify_ready_fd = Some(parse_nonneg_i32("--notify-ready-fd", val)?);
            continue;
        }

        if arg == "-o" || arg.starts_with("-o") {
            let opt_str = if arg == "-o" {
                take_next(&items, &mut i, "-o")?
            } else {
                arg[2..].to_owned()
            };
            for part in opt_str.split(',').filter(|p| !p.is_empty()) {
                apply_mount_option(
                    part,
                    &mut port,
                    &mut identity,
                    &mut read_only,
                    &mut allow_other,
                    &mut default_permissions,
                    &mut connect_timeout,
                    &mut keepalive_interval,
                    &mut keepalive_max,
                    &mut attr_timeout,
                    &mut entry_timeout,
                    &mut max_write,
                    &mut uid,
                    &mut gid,
                )?;
            }
            continue;
        }

        if arg.starts_with('-') {
            return Err(CliError::UnknownOption(arg.clone()));
        }

        positional.push(arg.clone());
    }

    if positional.is_empty() {
        return Err(CliError::MissingArgument("[user@]host:[dir]"));
    }
    if positional.len() < 2 {
        return Err(CliError::MissingArgument("mountpoint"));
    }
    if positional.len() > 2 {
        return Err(CliError::UnexpectedArgument(positional[2].clone()));
    }

    let default_user = std::env::var("USER").unwrap_or_else(|_| "root".to_owned());
    let (user, host, remote_dir) = parse_remote_spec(&positional[0], &default_user)?;
    let mountpoint = PathBuf::from(&positional[1]);

    Ok(CliAction::Mount(Box::new(MountArgs {
        user,
        host,
        port,
        remote_dir,
        mountpoint,
        identity,
        host_pubkey,
        read_only,
        notify_ready_fd,
        foreground,
        debug,
        allow_other,
        default_permissions,
        connect_timeout,
        keepalive_interval,
        keepalive_max,
        attr_timeout,
        entry_timeout,
        max_write,
        uid,
        gid,
    })))
}

#[allow(clippy::too_many_arguments)]
fn apply_mount_option(
    part: &str,
    port: &mut u16,
    identity: &mut Option<PathBuf>,
    read_only: &mut bool,
    allow_other: &mut bool,
    default_permissions: &mut bool,
    connect_timeout: &mut Duration,
    keepalive_interval: &mut Option<Duration>,
    keepalive_max: &mut usize,
    attr_timeout: &mut Duration,
    entry_timeout: &mut Duration,
    max_write: &mut u32,
    uid: &mut Option<u32>,
    gid: &mut Option<u32>,
) -> Result<(), CliError> {
    if let Some((k, v)) = part.split_once('=') {
        match k {
            "port" | "Port" => *port = parse_u16("-o port", v)?,
            "IdentityFile" => *identity = Some(PathBuf::from(v)),
            "ConnectTimeout" => {
                let secs = parse_u64("-o ConnectTimeout", v)?;
                *connect_timeout = Duration::from_secs(secs.max(1));
            }
            "ServerAliveInterval" => {
                let secs = parse_u64("-o ServerAliveInterval", v)?;
                *keepalive_interval = if secs == 0 {
                    None
                } else {
                    Some(Duration::from_secs(secs))
                };
            }
            "ServerAliveCountMax" => {
                *keepalive_max = parse_u64("-o ServerAliveCountMax", v)? as usize;
            }
            "attr_timeout" => {
                *attr_timeout = Duration::from_secs(parse_u64("-o attr_timeout", v)?);
            }
            "entry_timeout" => {
                *entry_timeout = Duration::from_secs(parse_u64("-o entry_timeout", v)?);
            }
            "cache_timeout" => {
                let d = Duration::from_secs(parse_u64("-o cache_timeout", v)?);
                *attr_timeout = d;
                *entry_timeout = d;
            }
            "max_write" => {
                let n = parse_u64("-o max_write", v)?;
                *max_write = n.clamp(4096, MAX_IO_CHUNK_BYTES as u64) as u32;
            }
            "uid" => *uid = Some(parse_u32("-o uid", v)?),
            "gid" => *gid = Some(parse_u32("-o gid", v)?),
            // Accepted for sshfs compatibility without breaking standard invocations.
            "StrictHostKeyChecking"
            | "UserKnownHostsFile"
            | "BatchMode"
            | "Compression"
            | "Ciphers"
            | "max_read"
            | "fsname"
            | "subtype" => {}
            _ => {}
        }
        return Ok(());
    }

    match part {
        "ro" => *read_only = true,
        "rw" => *read_only = false,
        "allow_other" | "allow_root" => *allow_other = true,
        "default_permissions" => *default_permissions = true,
        // Accepted standard sshfs / FUSE compatibility flags.
        "reconnect" | "nonempty" | "auto_cache" | "kernel_cache" | "follow_symlinks"
        | "transform_symlinks" | "noatime" | "nodev" | "nosuid" => {}
        _ => {}
    }
    Ok(())
}

fn take_next(items: &[String], idx: &mut usize, flag: &str) -> Result<String, CliError> {
    if *idx >= items.len() {
        return Err(CliError::InvalidValue {
            flag: flag.to_owned(),
            value: "<missing>".to_owned(),
        });
    }
    let val = items[*idx].clone();
    *idx += 1;
    Ok(val)
}

fn parse_u16(flag: &str, value: &str) -> Result<u16, CliError> {
    value.parse::<u16>().map_err(|_| CliError::InvalidValue {
        flag: flag.to_owned(),
        value: value.to_owned(),
    })
}

fn parse_u32(flag: &str, value: &str) -> Result<u32, CliError> {
    value.parse::<u32>().map_err(|_| CliError::InvalidValue {
        flag: flag.to_owned(),
        value: value.to_owned(),
    })
}

fn parse_u64(flag: &str, value: &str) -> Result<u64, CliError> {
    value.parse::<u64>().map_err(|_| CliError::InvalidValue {
        flag: flag.to_owned(),
        value: value.to_owned(),
    })
}

fn parse_nonneg_i32(flag: &str, value: &str) -> Result<i32, CliError> {
    match value.parse::<i32>() {
        Ok(fd) if fd >= 0 => Ok(fd),
        _ => Err(CliError::InvalidValue {
            flag: flag.to_owned(),
            value: value.to_owned(),
        }),
    }
}
