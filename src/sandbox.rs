//! Cross-platform zero-VM native OS sandbox for Berth CLI (`bh` / `berth`).
//!
//! Enforces three unified security guarantees across Linux/WSL2, macOS, and Windows
//! without requiring a VM or Docker daemon:
//! 1. **Zero Side-Channel Network Leak (Fail-Closed)**:
//!    - Linux / WSL2: `bwrap --unshare-net` (empty network namespace — zero host NICs,
//!      zero IPv6/UDP/DNS leak; bridges loopback `127.0.0.1` over private `0600` Unix
//!      Domain Sockets to host-side `CageShim` and `ForwardProxy`).
//!    - macOS: Apple Silicon `Virtualization.framework` ARM64 Linux Micro-VM ONLY
//!      (zero `virtio-net` NICs; VirtioFS `/workspace` & `/mnt/ext`; `virtio-vsock` transport).
//!      Host Seatbelt (`sandbox-exec`) and `tz-overlay` are disabled for account safety.
//!    - Windows: native AppContainer (`Berth.Cage.Sandbox`) with ZERO network capabilities
//!      (`CapabilityCount = 0`), blocking all direct internet TCP/UDP/IPv6/DNS while
//!      routing all proxy-aware traffic through `127.0.0.1:<proxy_port>`.
//! 2. **Per-Account Isolated Home (`$HOME` / `USERPROFILE`)**:
//!    - Prevents `~/.claude.json` (`userID` / `anonymousId`), `~/.claude/`, and `~/.codex/`
//!      cross-account correlation across account switches.
//!    - Hides host `~/.ssh`, `~/.berth`, `~/.gnupg`, `~/.aws`, `~/.kube`, and WSL `/run/WSL`.
//! 3. **Native Full-Speed Local Workspace Access**:
//!    - Mounts/grants read-write access to `$PWD` at its exact original path.

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, ExitStatus};
#[cfg(unix)]
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(not(unix))]
use crate::berth::write_codex_overlay_config_toml;
use crate::berth::{
    BerthError, CliLaunchEnv, LeaseCageProfile, write_private_file_atomic,
};
use crate::cage_shim::CageShimHandle;

pub const WINDOWS_APPCONTAINER_NAME: &str = "Berth.Cage.Sandbox";
#[cfg(unix)]
const TRAMPOLINE_SHIM_TOKEN_ENV: &str = "BERTH_TRAMPOLINE_SHIM_TOKEN";

/// Returns the isolated per-account Windows AppContainer profile name so each
/// account cage has its own SID and cannot read or write sibling account cages.
pub fn windows_appcontainer_profile_name(account_key: &str) -> String {
    format!("{WINDOWS_APPCONTAINER_NAME}.{}", sanitize_account_key(account_key))
}

/// Exact Win32 `CommandLineToArgvW` argument quoting (handles spaces, tabs, quotes,
/// and 2*N trailing backslashes before quotes).
pub fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Validates that `workspace_dir` will not expose the user's real `$HOME` or the
/// Berth state/cages directory inside a sandboxed agent.
pub fn validate_sandbox_workspace(
    workspace_dir: &Path,
    real_home: &Path,
    state_dir: &Path,
) -> Result<(), BerthError> {
    let norm = |p: &Path| -> PathBuf {
        if let Ok(c) = fs::canonicalize(p) {
            return c;
        }
        // Walk up to the deepest existing ancestor so symlinks like macOS
        // `/var` -> `/private/var` or `/tmp` -> `/private/tmp` are resolved
        // even when `p` itself does not exist yet.
        let mut suffix = Vec::new();
        let mut cur = p;
        while let Some(parent) = cur.parent() {
            if let Some(name) = cur.file_name() {
                suffix.push(name.to_os_string());
            }
            if let Ok(mut base) = fs::canonicalize(parent) {
                for part in suffix.into_iter().rev() {
                    base.push(part);
                }
                return base;
            }
            cur = parent;
        }
        p.to_path_buf()
    };
    let ws = norm(workspace_dir);
    let home = norm(real_home);
    let state = norm(state_dir);

    if ws == home || home.starts_with(&ws) {
        return Err(BerthError::InvalidArgument(format!(
            "refusing to mount `{}` as sandbox workspace because it exposes your real home directory `{}`; cd into a specific project directory instead",
            workspace_dir.display(),
            real_home.display()
        )));
    }
    if ws == state || state.starts_with(&ws) || ws.starts_with(&state) {
        return Err(BerthError::InvalidArgument(format!(
            "refusing to mount `{}` as sandbox workspace because it overlaps Berth's isolated state/cages directory `{}`",
            workspace_dir.display(),
            state_dir.display()
        )));
    }
    Ok(())
}

/// Removes sensitive host environment variables before launching a sandboxed agent.
pub fn scrub_sensitive_host_env(cmd: &mut Command) {
    for (k, _) in std::env::vars_os() {
        let Some(key) = k.to_str() else {
            continue;
        };
        if is_sensitive_host_env_key(key) {
            cmd.env_remove(key);
        }
    }
}

fn is_sensitive_host_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "SSH_AUTH_SOCK"
            | "SSH_AGENT_PID"
            | "WSL_INTEROP"
            | "WSL_DISTRO_NAME"
            | "WSLENV"
            | "WT_SESSION"
            | "WT_PROFILE_ID"
            | "GPG_AGENT_INFO"
    ) {
        return true;
    }
    if upper.starts_with("BERTH_")
        || upper.starts_with("AGS_")
        || upper.starts_with("AWS_")
        || upper.starts_with("GITHUB_")
        || upper.starts_with("GH_")
        || upper.starts_with("OPENAI_")
        || upper.starts_with("ANTHROPIC_")
        || upper.starts_with("CLAUDE_")
        || upper.starts_with("CODEX_")
        || upper.starts_with("GEMINI_")
        || upper.starts_with("GOOGLE_")
        || upper.starts_with("GROK_")
        || upper.starts_with("XAI_")
    {
        return true;
    }
    upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("API_KEY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("CREDENTIAL")
}

fn validate_rel_segment(seg: &str) -> Result<(), BerthError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
    {
        return Err(BerthError::Io(format!(
            "invalid relative path segment inside cage: `{seg}`"
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn open_dir_fd_no_symlink_under(
    base: &Path,
    rel_components: &[&str],
    create_missing: bool,
) -> Result<rustix::fd::OwnedFd, BerthError> {
    use rustix::fs::{CWD, Mode, OFlags, mkdirat, openat};
    use rustix::io::Errno;

    if create_missing {
        if let Ok(meta) = fs::symlink_metadata(base) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(BerthError::Io(format!(
                    "refusing symlinked or non-directory cage base directory: {}",
                    base.display()
                )));
            }
        } else {
            fs::create_dir_all(base)?;
        }
    }
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut cur_fd = openat(CWD, base, dir_flags, Mode::empty()).map_err(|e| {
        BerthError::Io(format!(
            "open cage base directory {} without symlinks: {e}",
            base.display()
        ))
    })?;
    for seg in rel_components {
        validate_rel_segment(seg)?;
        if create_missing {
            match mkdirat(&cur_fd, *seg, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => {
                    return Err(BerthError::Io(format!(
                        "mkdirat `{seg}` under {}: {e}",
                        base.display()
                    )));
                }
            }
        }
        cur_fd = openat(&cur_fd, *seg, dir_flags, Mode::empty()).map_err(|e| {
            BerthError::Io(format!(
                "refusing symlinked or non-directory cage component `{seg}` under {}: {e}",
                base.display()
            ))
        })?;
    }
    Ok(cur_fd)
}

#[cfg(unix)]
fn set_dir_mode_0700_nofollow(base: &Path, rel_components: &[&str]) -> Result<(), BerthError> {
    use rustix::fs::{Mode, fchmod};
    let fd = open_dir_fd_no_symlink_under(base, rel_components, true)?;
    fchmod(&fd, Mode::RWXU).map_err(|e| {
        BerthError::Io(format!(
            "fchmod 0700 on pinned cage directory {}: {e}",
            base.display()
        ))
    })?;
    Ok(())
}

/// Creates a private temporary directory strictly with mode `0700` from the outset on Unix
/// (independent of process umask `022`) so sensitive staged transcripts, Vault bundles, and
/// Codex goal snapshots are NEVER readable by other local users on a shared temp root!
pub fn create_private_tempdir(prefix: &str) -> anyhow::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let tmp = builder.tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700))?;
    }
    Ok(tmp)
}

/// Recursively creates a private directory tree strictly with mode `0700` from creation on Unix.
pub fn create_private_dir_all_0700(path: &Path) -> anyhow::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Writes a brand-new private file strictly with mode `0600` (`O_CREAT | O_EXCL | O_NOFOLLOW`)
/// from creation on Unix (independent of process umask `022`).
pub fn write_private_file_0600(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Atomically publishes a complete regular file strictly inside `anchor_dir / rel_dirs... / filename`
/// WITHOUT replacing an existing file (`Ok(false)` on `EEXIST`) and WITHOUT exposing any empty,
/// partial, or attacker-swappable temporary filename inside the writable cage directory!
///
/// - On Linux, creates an **unnamed** `O_TMPFILE` inode inside `dir_fd`, writes + fsyncs it while
///   holding the descriptor open, and links it directly via `linkat("/proc/self/fd/<fd>", dir_fd,
///   filename, AT_SYMLINK_FOLLOW)` (zero temporary directory entry inside the cage!).
/// - On macOS (or filesystems without `O_TMPFILE`), stages inside a host-only `0700` directory
///   strictly OUTSIDE `anchor_dir` (`<cage_root>/.berth-host-publish`, never mounted in any guest
///   sandbox) on the same filesystem, then atomically `linkat(&stage_dir_fd, tmp, &dir_fd, filename)`.
pub fn publish_new_file_atomically_under_cage_dir(
    anchor_dir: &Path,
    rel_dirs: &[&str],
    filename: &str,
    content: &[u8],
) -> anyhow::Result<bool> {
    validate_rel_segment(filename).map_err(|e| anyhow::anyhow!("{e}"))?;
    for seg in rel_dirs {
        validate_rel_segment(seg).map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, CWD, Mode, OFlags, fsync, linkat, openat, unlinkat};
        use std::io::Write as _;

        let dir_fd = open_dir_fd_no_symlink_under(anchor_dir, rel_dirs, true)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            match openat(
                &dir_fd,
                ".",
                OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(tmp_fd) => {
                    let mut file = fs::File::from(tmp_fd);
                    file.write_all(content)?;
                    file.sync_all()?;
                    let proc_fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
                    let link_res = linkat(
                        CWD,
                        &proc_fd_path,
                        &dir_fd,
                        filename,
                        AtFlags::SYMLINK_FOLLOW,
                    );
                    drop(file);
                    return match link_res {
                        Ok(()) => {
                            let _ = fsync(&dir_fd);
                            Ok(true)
                        }
                        Err(rustix::io::Errno::EXIST) => Ok(false),
                        Err(e) => Err(anyhow::anyhow!(
                            "atomically publish `{filename}` via O_TMPFILE linkat under {}: {e}",
                            anchor_dir.display()
                        )),
                    };
                }
                Err(rustix::io::Errno::OPNOTSUPP)
                | Err(rustix::io::Errno::ISDIR)
                | Err(rustix::io::Errno::INVAL)
                | Err(rustix::io::Errno::ACCESS) => {
                    // Filesystem does not support O_TMPFILE: fall through to host-only stage dir!
                }
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "create O_TMPFILE under {}: {e}",
                        anchor_dir.display()
                    ));
                }
            }
        }

        // Host-only `0700` staging directory strictly OUTSIDE `anchor_dir` (e.g. `<cage_root>/.berth-host-publish`,
        // on the same filesystem as `<cage_root>/home` yet unmounted and completely invisible to any guest sandbox!).
        let stage_parent = anchor_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot derive host-only staging parent outside cage anchor {}",
                    anchor_dir.display()
                )
            })?;
        let stage_dir = stage_parent.join(".berth-host-publish");
        create_private_dir_all_0700(&stage_dir)?;
        let stage_dir_fd = openat(
            CWD,
            &stage_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "open host-only staging dir {} without symlinks: {e}",
                stage_dir.display()
            )
        })?;
        let tmp_name = format!(".{filename}.pub-{}", uuid::Uuid::new_v4().simple());
        let file_fd = openat(
            &stage_dir_fd,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "create host-staged file `{tmp_name}` under {}: {e}",
                stage_dir.display()
            )
        })?;
        let mut file = fs::File::from(file_fd);
        if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = unlinkat(&stage_dir_fd, &tmp_name, AtFlags::empty());
            return Err(err.into());
        }
        drop(file);

        let link_res = linkat(&stage_dir_fd, &tmp_name, &dir_fd, filename, AtFlags::empty());
        let _ = unlinkat(&stage_dir_fd, &tmp_name, AtFlags::empty());
        match link_res {
            Ok(()) => {
                let _ = fsync(&dir_fd);
                Ok(true)
            }
            Err(rustix::io::Errno::EXIST) => Ok(false),
            Err(e) => Err(anyhow::anyhow!(
                "atomically publish `{filename}` under {} via host-staged linkat: {e}",
                anchor_dir.display()
            )),
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (anchor_dir, rel_dirs, filename, content);
        anyhow::bail!(
            "refusing unpinned non-Unix cage file publication under {}; handle-relative isolation requires Linux/WSL bwrap or macOS Micro-VM",
            anchor_dir.display()
        )
    }
}

/// Creates and writes a brand-new regular file strictly inside `anchor_dir / rel_dirs... / filename`
/// using kernel-pinned `dir_fd` (`openat`/`mkdirat`/`O_DIRECTORY | O_NOFOLLOW` + `O_CREAT | O_EXCL | O_NOFOLLOW`)
/// on Unix so a concurrent writer inside a writable cage home can NEVER redirect host writes outside the cage!
pub fn write_new_file_under_cage_dir(
    anchor_dir: &Path,
    rel_dirs: &[&str],
    filename: &str,
    content: &[u8],
) -> anyhow::Result<PathBuf> {
    validate_rel_segment(filename).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut logical_path = anchor_dir.to_path_buf();
    for seg in rel_dirs {
        validate_rel_segment(seg).map_err(|e| anyhow::anyhow!("{e}"))?;
        logical_path = logical_path.join(seg);
    }
    logical_path = logical_path.join(filename);

    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, fsync, openat, unlinkat};
        use std::io::Write as _;

        let dir_fd = open_dir_fd_no_symlink_under(anchor_dir, rel_dirs, true)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let file_fd = openat(
            &dir_fd,
            filename,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "create new cage file `{filename}` under {} with O_CREAT|O_EXCL|O_NOFOLLOW: {e}",
                anchor_dir.display()
            )
        })?;
        let mut file = fs::File::from(file_fd);
        if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = unlinkat(&dir_fd, filename, AtFlags::empty());
            return Err(err.into());
        }
        drop(file);
        let _ = fsync(&dir_fd);
        Ok(logical_path)
    }

    #[cfg(not(unix))]
    {
        let _ = (&logical_path, content);
        anyhow::bail!(
            "refusing unpinned non-Unix cage file creation under {}; handle-relative O_NOFOLLOW isolation requires Linux/WSL bwrap or macOS Micro-VM",
            anchor_dir.display()
        )
    }
}

/// Pins a cage subdirectory (`anchor_dir / rel_dirs...`) strictly via kernel `O_DIRECTORY | O_NOFOLLOW`
/// file descriptors so callers can inspect or coordinate files inside the pinned directory without
/// path-traversal races.
#[cfg(unix)]
pub fn open_dir_fd_pinned(
    anchor_dir: &Path,
    rel_dirs: &[&str],
    create_missing: bool,
) -> anyhow::Result<rustix::fd::OwnedFd> {
    open_dir_fd_no_symlink_under(anchor_dir, rel_dirs, create_missing)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// Opens `anchor_dir / rel_dirs...` strictly without following symlinks (`O_DIRECTORY | O_NOFOLLOW`).
/// Returns `Ok(None)` ONLY on genuine `ENOENT` (absent directory); returns `Err` for symlinks
/// (`ELOOP`), non-directories (`ENOTDIR`), permission errors (`EACCES`), or any other fault so
/// callers NEVER mistake an unreadable or symlinked directory for genuine absence!
#[cfg(unix)]
pub fn open_dir_fd_pinned_optional(
    anchor_dir: &Path,
    rel_dirs: &[&str],
) -> anyhow::Result<Option<rustix::fd::OwnedFd>> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    use rustix::io::Errno;

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut cur_fd = match openat(CWD, anchor_dir, dir_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => {
            anyhow::bail!(
                "open cage base directory {} without symlinks: {e}",
                anchor_dir.display()
            );
        }
    };
    for seg in rel_dirs {
        validate_rel_segment(seg).map_err(|e| anyhow::anyhow!("{e}"))?;
        cur_fd = match openat(&cur_fd, *seg, dir_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => {
                anyhow::bail!(
                    "refusing symlinked or unreadable cage directory component `{seg}` under {}: {e}",
                    anchor_dir.display()
                );
            }
        };
    }
    Ok(Some(cur_fd))
}

/// Canonical host-only directory directly enclosing `home_dir` (`<acct>/ws-<id>` for
/// workspace-scoped cages, `<acct>` otherwise — ALWAYS outside guest-mounted `home/`).
/// Both macOS Micro-VM (`berth-vz --cage-lock`) and host-side Codex SQLite migrations MUST
/// derive `.cage-host-access.lock` via this exact helper so they ALWAYS lock the identical file!
pub fn cage_host_lock_dir_for_home(home_dir: &Path) -> Result<PathBuf, BerthError> {
    home_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            BerthError::Io(format!(
                "cannot derive host-only cage lock directory from home_dir {}",
                home_dir.display()
            ))
        })
}

/// Returns every host-only lock directory that MUST be exclusively locked before host-side
/// SQLite access on macOS, in canonical parent-then-child order (preventing lock-order deadlocks):
/// - For workspace-scoped cages (`<acct>/ws-<id>/home`): BOTH the legacy R12 account-level lock
///   dir (`<acct>`) AND the R13+ workspace-scoped lock dir (`<acct>/ws-<id>`), so neither a
///   surviving R12 Micro-VM nor an R13+ Micro-VM can run concurrently with host SQLite access!
/// - For legacy account-level cages (`<acct>/home`): `<acct>`.
pub fn cage_host_lock_dirs_for_home(home_dir: &Path) -> Result<Vec<PathBuf>, BerthError> {
    let primary = cage_host_lock_dir_for_home(home_dir)?;
    let mut dirs = Vec::with_capacity(2);
    if primary
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.starts_with("ws-"))
    {
        if let Some(acct_dir) = primary.parent().filter(|p| !p.as_os_str().is_empty()) {
            dirs.push(acct_dir.to_path_buf());
        }
    }
    if !dirs.contains(&primary) {
        dirs.push(primary);
    }
    Ok(dirs)
}

/// Host-only shared lock acquired by every live sandboxed guest (e.g. macOS Micro-VM) on
/// `<cage_lock_dir>/.cage-host-access.lock` (outside `home/`, invisible to the guest) so host-side
/// SQLite merges on macOS can prove via exclusive `flock` that zero guest VMs are mounted on
/// the destination cage.
#[cfg(unix)]
pub fn acquire_cage_host_shared_lock(cage_lock_dir: &Path) -> Result<fs::File, BerthError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    create_private_dir_all_0700(cage_lock_dir).map_err(|e| BerthError::Io(e.to_string()))?;
    let lock_path = cage_lock_dir.join(".cage-host-access.lock");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    file.lock_shared()?;
    Ok(file)
}

/// Non-blocking host-only exclusive lock on `<cage_root>/.cage-host-access.lock`. Succeeds ONLY
/// when zero guest Micro-VMs are currently mounted on `cage_root`, preventing any guest from
/// starting or mutating `<cage_root>/home` while the lock is held.
#[cfg(unix)]
pub fn try_acquire_cage_host_exclusive_lock(cage_root: &Path) -> anyhow::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    create_private_dir_all_0700(cage_root)?;
    let lock_path = cage_root.join(".cage-host-access.lock");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!(
            "destination cage {} has an active guest sandbox holding .cage-host-access.lock; refusing concurrent host SQLite open",
            cage_root.display()
        ),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Checks via `fstatat(AT_SYMLINK_NOFOLLOW)` on a pinned `dir_fd` whether `filename` is absent
/// (`Ok(false)`), a regular file (`Ok(true)`), or a forbidden symlink/FIFO/directory (`Err`).
#[cfg(unix)]
pub fn verify_regular_or_absent_under_dir_fd(
    dir_fd: &rustix::fd::OwnedFd,
    filename: &str,
) -> anyhow::Result<bool> {
    use rustix::fs::{AtFlags, statat};
    use rustix::io::Errno;

    validate_rel_segment(filename).map_err(|e| anyhow::anyhow!("{e}"))?;
    const S_IFMT: u32 = 0o170000;
    const S_IFREG: u32 = 0o100000;
    match statat(dir_fd, filename, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if (st.st_mode as u32 & S_IFMT) != S_IFREG {
                anyhow::bail!("refusing symlinked or non-regular cage file `{filename}`");
            }
            Ok(true)
        }
        Err(Errno::NOENT) => Ok(false),
        Err(e) => anyhow::bail!("statat `{filename}` inside pinned cage dir: {e}"),
    }
}

/// Atomically creates or replaces a regular file strictly inside `anchor_dir / rel_dirs... / filename`
/// using kernel-pinned `dir_fd` (`openat`/`mkdirat`/`O_DIRECTORY | O_NOFOLLOW` + temp file with
/// `O_CREAT | O_EXCL | O_NOFOLLOW` + `renameat` + `fsync`) on Unix so a concurrent writer inside a
/// writable cage home can NEVER redirect host writes outside the cage or replace a symlink/dir.
pub fn write_or_replace_file_under_cage_dir(
    anchor_dir: &Path,
    rel_dirs: &[&str],
    filename: &str,
    content: &[u8],
) -> anyhow::Result<PathBuf> {
    validate_rel_segment(filename).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut logical_path = anchor_dir.to_path_buf();
    for seg in rel_dirs {
        validate_rel_segment(seg).map_err(|e| anyhow::anyhow!("{e}"))?;
        logical_path = logical_path.join(seg);
    }
    logical_path = logical_path.join(filename);

    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, Mode, OFlags, fsync, openat, renameat, statat, unlinkat};
        use std::io::Write as _;

        const S_IFMT: u32 = 0o170000;
        const S_IFREG: u32 = 0o100000;

        let dir_fd = open_dir_fd_no_symlink_under(anchor_dir, rel_dirs, true)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Ok(st) = statat(&dir_fd, filename, AtFlags::SYMLINK_NOFOLLOW) {
            if (st.st_mode as u32 & S_IFMT) != S_IFREG {
                anyhow::bail!(
                    "refusing to replace non-regular or symlinked cage path `{filename}` under {}",
                    anchor_dir.display()
                );
            }
        }
        let tmp_name = format!(".berth-tmp-{}", uuid::Uuid::new_v4().simple());
        let file_fd = openat(
            &dir_fd,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "create staged cage file `{tmp_name}` under {} with O_CREAT|O_EXCL|O_NOFOLLOW: {e}",
                anchor_dir.display()
            )
        })?;
        let mut file = fs::File::from(file_fd);
        if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = unlinkat(&dir_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(err.into());
        }
        drop(file);
        if let Err(err) = renameat(&dir_fd, tmp_name.as_str(), &dir_fd, filename) {
            let _ = unlinkat(&dir_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(anyhow::anyhow!(
                "renameat staged cage file `{filename}` under {}: {err}",
                anchor_dir.display()
            ));
        }
        let _ = fsync(&dir_fd);
        Ok(logical_path)
    }

    #[cfg(not(unix))]
    {
        let _ = (&logical_path, content);
        anyhow::bail!(
            "refusing unpinned non-Unix cage file replacement under {}; handle-relative O_NOFOLLOW isolation requires Linux/WSL bwrap or macOS Micro-VM",
            anchor_dir.display()
        )
    }
}

/// Unlinks an optional regular file strictly inside `anchor_dir / rel_dirs... / filename` via
/// pinned `dir_fd` (`unlinkat`), ignoring missing intermediate dirs or missing leaves.
pub fn remove_optional_file_under_cage_dir(
    anchor_dir: &Path,
    rel_dirs: &[&str],
    filename: &str,
) -> anyhow::Result<()> {
    validate_rel_segment(filename).map_err(|e| anyhow::anyhow!("{e}"))?;
    for seg in rel_dirs {
        validate_rel_segment(seg).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, unlinkat};
        use rustix::io::Errno;
        let Ok(dir_fd) = open_dir_fd_no_symlink_under(anchor_dir, rel_dirs, false) else {
            return Ok(());
        };
        match unlinkat(&dir_fd, filename, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(anyhow::anyhow!(
                "unlinkat optional cage file `{filename}` under {}: {e}",
                anchor_dir.display()
            )),
        }
    }
    #[cfg(not(unix))]
    {
        anyhow::bail!(
            "refusing unpinned non-Unix cage file deletion `{filename}` under {}; handle-relative O_NOFOLLOW isolation requires Linux/WSL bwrap or macOS Micro-VM",
            anchor_dir.display()
        )
    }
}

/// Opens an existing regular file strictly beneath `anchor_dir` without ever following any
/// symlink on intermediate directories or the final leaf (`openat` + `O_DIRECTORY | O_NOFOLLOW`
/// + `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` + `fstat` regular-file check on Unix so
/// hostile FIFOs never stall discovery or reads).
pub fn open_regular_file_under_anchor(anchor_dir: &Path, target_path: &Path) -> anyhow::Result<fs::File> {
    match open_optional_regular_file_under_anchor(anchor_dir, target_path)? {
        Some(f) => Ok(f),
        None => anyhow::bail!(
            "cage file {} not found under pinned anchor {}",
            target_path.display(),
            anchor_dir.display()
        ),
    }
}

/// Opens an existing regular file strictly beneath `anchor_dir`, returning `Ok(None)` ONLY when
/// an intermediate directory or final leaf genuinely does not exist (`ENOENT`). Symlinks, FIFOs,
/// devices, directories, and path-escape attempts ALWAYS fail closed with `Err`.
pub fn open_optional_regular_file_under_anchor(
    anchor_dir: &Path,
    target_path: &Path,
) -> anyhow::Result<Option<fs::File>> {
    let rel = target_path.strip_prefix(anchor_dir).map_err(|_| {
        anyhow::anyhow!(
            "refusing to read file {} outside pinned anchor {}",
            target_path.display(),
            anchor_dir.display()
        )
    })?;
    let mut comps: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    anyhow::anyhow!("non-UTF-8 path component in {}", target_path.display())
                })?;
                validate_rel_segment(s).map_err(|e| anyhow::anyhow!("{e}"))?;
                comps.push(s.to_string());
            }
            _ => {
                anyhow::bail!(
                    "refusing non-normal path component while reading {} under {}",
                    target_path.display(),
                    anchor_dir.display()
                );
            }
        }
    }
    let Some((filename, rel_dirs)) = comps.split_last() else {
        anyhow::bail!("refusing to open directory anchor {} as file", anchor_dir.display());
    };

    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, fcntl_setfl, fstat, openat};
        use rustix::io::Errno;

        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir_fd = match openat(CWD, anchor_dir, dir_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => {
                anyhow::bail!(
                    "open cage anchor directory {} without symlinks: {e}",
                    anchor_dir.display()
                );
            }
        };
        for seg in rel_dirs {
            dir_fd = match openat(&dir_fd, seg.as_str(), dir_flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(None),
                Err(e) => {
                    anyhow::bail!(
                        "refusing symlinked or non-directory cage component `{seg}` under {}: {e}",
                        anchor_dir.display()
                    );
                }
            };
        }
        let file_fd = match openat(
            &dir_fd,
            filename.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => {
                anyhow::bail!(
                    "refusing symlinked or unreadable cage file `{filename}` under {}: {e}",
                    anchor_dir.display()
                );
            }
        };
        let st = fstat(&file_fd).map_err(|e| anyhow::anyhow!("fstat cage file: {e}"))?;
        const S_IFMT: u32 = 0o170000;
        const S_IFREG: u32 = 0o100000;
        if (st.st_mode as u32 & S_IFMT) != S_IFREG {
            anyhow::bail!(
                "refusing non-regular cage file `{filename}` under {}",
                anchor_dir.display()
            );
        }
        let _ = fcntl_setfl(&file_fd, OFlags::empty());
        Ok(Some(fs::File::from(file_fd)))
    }

    #[cfg(not(unix))]
    {
        let _ = (filename, rel_dirs);
        anyhow::bail!(
            "refusing unpinned non-Unix cage file read {} under {}; handle-relative O_NOFOLLOW isolation requires Linux/WSL bwrap or macOS Micro-VM",
            target_path.display(),
            anchor_dir.display()
        )
    }
}

/// Reads up to `max_bytes` from an optional regular file pinned strictly beneath `anchor_dir`.
/// Returns `Ok(None)` ONLY when the file (or an intermediate directory) does not exist.
pub fn read_optional_regular_file_under_anchor(
    anchor_dir: &Path,
    target_path: &Path,
    max_bytes: u64,
) -> anyhow::Result<Option<Vec<u8>>> {
    use std::io::Read as _;
    let Some(file) = open_optional_regular_file_under_anchor(anchor_dir, target_path)? else {
        return Ok(None);
    };
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        anyhow::bail!(
            "cage file {} exceeds maximum allowed size of {} bytes",
            target_path.display(),
            max_bytes
        );
    }
    Ok(Some(buf))
}

/// Reads up to `max_bytes` from a regular file pinned strictly beneath `anchor_dir`.
pub fn read_regular_file_under_anchor(
    anchor_dir: &Path,
    target_path: &Path,
    max_bytes: u64,
) -> anyhow::Result<Vec<u8>> {
    match read_optional_regular_file_under_anchor(anchor_dir, target_path, max_bytes)? {
        Some(bytes) => Ok(bytes),
        None => anyhow::bail!(
            "cage file {} not found under pinned anchor {}",
            target_path.display(),
            anchor_dir.display()
        ),
    }
}

fn ensure_dir_no_symlink_under(base: &Path, rel_components: &[&str]) -> Result<PathBuf, BerthError> {
    #[cfg(unix)]
    {
        let _fd = open_dir_fd_no_symlink_under(base, rel_components, true)?;
        let mut cur = base.to_path_buf();
        for seg in rel_components {
            cur = cur.join(seg);
        }
        Ok(cur)
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = fs::symlink_metadata(base) {
            if meta.file_type().is_symlink() {
                return Err(BerthError::Io(format!(
                    "refusing to traverse symlinked cage base directory: {}",
                    base.display()
                )));
            }
            if !meta.is_dir() {
                return Err(BerthError::Io(format!(
                    "cage base path is not a directory: {}",
                    base.display()
                )));
            }
        } else {
            fs::create_dir_all(base)?;
        }
        let mut cur = base.to_path_buf();
        for seg in rel_components {
            validate_rel_segment(seg)?;
            cur = cur.join(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(BerthError::Io(format!(
                            "refusing symlinked or non-directory path inside cage directory: {}",
                            cur.display()
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&cur)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(cur)
    }
}

fn ensure_dir_no_symlink(path: &Path) -> Result<(), BerthError> {
    ensure_dir_no_symlink_under(path, &[]).map(|_| ())
}

/// Detected native sandbox backend for the current OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxProbe {
    pub os: String,
    pub is_wsl: bool,
    pub backend: String,
    pub available: bool,
    pub kernel_egress_blocked: bool,
    pub localtime_mount_override: bool,
    pub notes: Vec<String>,
}

/// Persistent per-account isolated home & synthetic device-posture files.
#[derive(Debug, Clone)]
pub struct AccountCageHome {
    pub account_key: String,
    pub root_dir: PathBuf,
    pub home_dir: PathBuf,
    pub etc_dir: PathBuf,
    pub machine_id_file: PathBuf,
    pub timezone_file: PathBuf,
    pub locale_file: PathBuf,
    pub passwd_file: PathBuf,
    pub group_file: PathBuf,
    pub resolv_conf_file: PathBuf,
    pub hostname_file: PathBuf,
    pub hosts_file: PathBuf,
    pub hostname: String,
    pub machine_id: String,
}

use std::sync::{Arc, Mutex};
use crate::host_mounts::{GUEST_EXT_ROOT, GUEST_FILES_SUBDIR, GUEST_WORKSPACE_ROOT, LiveDirGrant, MountSession};

/// Parameters for launching an agent binary inside the cross-platform Berth sandbox.
#[derive(Clone)]
pub struct SandboxLaunchSpec {
    pub agent: String,
    /// Host `cwd` (or workspace root when `workspace_root` is empty).
    pub workspace_dir: PathBuf,
    /// Authoritative Git-aware host workspace root mounted at `/workspace` (VM & Linux bwrap).
    pub workspace_root: PathBuf,
    /// Exact guest working directory (`/workspace` or `/workspace/<relpath>`).
    pub guest_cwd: PathBuf,
    pub real_home: PathBuf,
    pub state_dir: PathBuf,
    /// Host Berth config directory (`~/.config/berth`), used by interactive `Ctrl+]`
    /// on Linux/WSL2 to persist directory mounts into `mounts.json`.
    pub config_dir: Option<PathBuf>,
    pub account_home: AccountCageHome,
    pub cage: LeaseCageProfile,
    pub stock_bin: PathBuf,
    pub agent_args: Vec<String>,
    pub launch_env: CliLaunchEnv,
    pub overlay_unset_env: Vec<String>,
    pub overlay_set_env: BTreeMap<String, String>,
    pub overlay_fs_etc: Option<PathBuf>,
    pub auto_rebind: bool,
    pub use_vm: bool,
    /// Host-only per-launch mount grant registry (used by Apple Silicon VM live host attach
    /// and startup `--mount`/`--ro-mount`/`--add-dir` grants; NEVER passed to CageShim!).
    pub mount_session: Option<Arc<Mutex<MountSession>>>,
    /// Optional read-only single-file snapshot staging directory mounted at `/mnt/ext/_files`.
    pub ext_staging_dir: Option<PathBuf>,
    /// Explicitly granted external directories mounted at `/mnt/ext/<alias>`.
    pub ext_dirs: Vec<LiveDirGrant>,
}

impl std::fmt::Debug for SandboxLaunchSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxLaunchSpec")
            .field("agent", &self.agent)
            .field("workspace_dir", &self.workspace_dir)
            .field("workspace_root", &self.workspace_root)
            .field("guest_cwd", &self.guest_cwd)
            .field("use_vm", &self.use_vm)
            .field("ext_dirs", &self.ext_dirs)
            .finish()
    }
}

/// Waits for a spawned CLI child process, or — when `auto_rebind` is enabled
/// and `shim` intercepts `409 cage_rebind_required` — allows a short 350ms
/// transcript-flush window and then cleanly terminates the old CLI process so
/// `bh` can immediately migrate state into the new Cage without waiting for
/// manual user exit or 30s SDK retry backoff.
pub fn wait_child_or_rebind(
    mut child: Child,
    shim: &CageShimHandle,
    auto_rebind: bool,
) -> std::io::Result<ExitStatus> {
    if !auto_rebind {
        return child.wait();
    }
    let mut rebind_seen_at: Option<Instant> = None;
    let mut sigterm_sent_at: Option<Instant> = None;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if shim.has_rebind_signal() {
            let first_seen = *rebind_seen_at.get_or_insert_with(Instant::now);
            // Allow 350ms for CLI to flush last tool_result / JSONL line to disk.
            if first_seen.elapsed() >= Duration::from_millis(350) {
                match sigterm_sent_at {
                    None => {
                        #[cfg(unix)]
                        {
                            let _ = Command::new("kill")
                                .args(["-TERM", &child.id().to_string()])
                                .status();
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = child.kill();
                        }
                        sigterm_sent_at = Some(Instant::now());
                    }
                    Some(t) if t.elapsed() >= Duration::from_secs(2) => {
                        let _ = child.kill();
                        return child.wait();
                    }
                    _ => {}
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Probes native zero-VM sandbox capabilities on Linux/WSL2, macOS, or Windows.
pub fn probe_sandbox_backend() -> SandboxProbe {
    let os = std::env::consts::OS.to_string();
    #[cfg(target_os = "linux")]
    let is_wsl = is_wsl_host();

    #[cfg(target_os = "linux")]
    {
        let mut notes = Vec::new();
        let bwrap_path = which::which("bwrap").ok();
        let bwrap_works = bwrap_path
            .as_ref()
            .and_then(|bin| {
                Command::new(bin)
                    .args(["--unshare-net", "--ro-bind", "/", "/", "--", "true"])
                    .status()
                    .ok()
            })
            .map(|s| s.success())
            .unwrap_or(false);

        if bwrap_works {
            if is_wsl {
                notes.push(
                    "WSL2 detected: /run/WSL, unrelated /mnt/* mounts, WSL_INTEROP, and Windows PATH are stripped inside sandbox".into(),
                );
            }
            return SandboxProbe {
                os,
                is_wsl,
                backend: "linux-bwrap".into(),
                available: true,
                kernel_egress_blocked: true,
                localtime_mount_override: Path::new("/usr/share/zoneinfo").is_dir(),
                notes,
            };
        }

        if bwrap_path.is_none() {
            notes.push(
                "bubblewrap (`bwrap`) not found; install with `sudo pacman -S bubblewrap` (Arch) or `sudo apt install bubblewrap` (Ubuntu/Debian)".into(),
            );
        } else {
            notes.push(
                "`bwrap --unshare-net` failed (unprivileged user/net namespaces may be disabled via kernel.unprivileged_userns_clone or AppArmor)".into(),
            );
        }
        return SandboxProbe {
            os,
            is_wsl,
            backend: "linux-bwrap".into(),
            available: false,
            kernel_egress_blocked: false,
            localtime_mount_override: false,
            notes,
        };
    }

    #[cfg(target_os = "macos")]
    {
        let paths = crate::berth::BerthPaths::from_env();
        let vm = crate::macos_vm::probe_macos_vm(&paths.state_dir);
        let mut notes = Vec::new();
        if vm.initialized {
            notes.push(
                "Apple Silicon Virtualization.framework ARM64 Linux Micro-VM is ready (sole enforced isolation backend on macOS; Seatbelt and tz-overlay are disabled)".into(),
            );
        } else {
            notes.push(
                "macOS enforces Apple Silicon ARM64 Linux Micro-VM exclusively; run `bh sandbox init-vm`".into(),
            );
            notes.extend(vm.notes);
        }
        return SandboxProbe {
            os,
            is_wsl: false,
            backend: "macos-vz-microvm".into(),
            available: vm.initialized,
            kernel_egress_blocked: vm.initialized,
            localtime_mount_override: vm.initialized,
            notes,
        };
    }

    #[cfg(target_os = "windows")]
    {
        return SandboxProbe {
            os,
            is_wsl: false,
            backend: "windows-wsl2-required".into(),
            available: false,
            kernel_egress_blocked: false,
            localtime_mount_override: false,
            notes: vec![
                "Native Windows AppContainer is disabled because safe Rust stdlib cannot enforce handle-relative O_NOFOLLOW cage file access; run `bh` inside WSL2 Linux (`bwrap --unshare-net`) instead".into(),
            ],
        };
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        SandboxProbe {
            os,
            is_wsl: false,
            backend: "unsupported".into(),
            available: false,
            kernel_egress_blocked: false,
            localtime_mount_override: false,
            notes: vec!["No native kernel sandbox backend for this OS".into()],
        }
    }
}

pub fn is_wsl_host() -> bool {
    #[cfg(target_os = "linux")]
    {
        let proc_version = fs::read_to_string("/proc/version").unwrap_or_default();
        let osrelease = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        proc_version.to_ascii_lowercase().contains("microsoft")
            || proc_version.to_ascii_lowercase().contains("wsl")
            || osrelease.to_ascii_lowercase().contains("microsoft")
            || osrelease.to_ascii_lowercase().contains("wsl")
            || std::env::var_os("WSL_DISTRO_NAME").is_some()
            || std::env::var_os("WSL_INTEROP").is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Sanitizes an account/cage key for safe filesystem directory names.
fn sanitize_account_key(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "default".to_string()
    } else {
        cleaned
    }
}

fn deterministic_hex(seed: &str, len: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(len);
    for b in digest.iter() {
        if out.len() >= len {
            break;
        }
        out.push_str(&format!("{b:02x}"));
    }
    out.truncate(len);
    out
}

/// Creates/updates a persistent per-account isolated home directory and synthetic
/// device posture files (`/etc/machine-id`, `/etc/timezone`, `/etc/resolv.conf`).
pub fn prepare_account_cage_home(
    state_dir: &Path,
    account_id: Option<i64>,
    cage: &LeaseCageProfile,
) -> Result<AccountCageHome, BerthError> {
    prepare_account_cage_home_for_workspace(state_dir, account_id, cage, None)
}

/// Workspace-scoped variant of `prepare_account_cage_home`:
/// - Account-level `hostname` and `machine_id` remain deterministic per `account_id`.
/// - When `workspace_id` is `Some(ws_id)`, the isolated CLI home lives at
///   `cages/<account_key>/ws-<ws_id>/home`, preventing concurrent projects mapped to
///   `/workspace` from colliding on `.claude.json` trust or `--auto-rebind` transcripts.
pub fn prepare_account_cage_home_for_workspace(
    state_dir: &Path,
    account_id: Option<i64>,
    cage: &LeaseCageProfile,
    workspace_id: Option<&str>,
) -> Result<AccountCageHome, BerthError> {
    prepare_account_cage_home_for_workspace_with_host_root(
        state_dir,
        account_id,
        cage,
        workspace_id,
        None,
    )
}

/// Workspace-scoped variant that also records host-only `workspace.json` metadata
/// OUTSIDE `home/` (never visible inside the sandbox!) so host-side `bh ls` can map
/// cage sessions back to their exact host project directory.
pub fn prepare_account_cage_home_for_workspace_with_host_root(
    state_dir: &Path,
    account_id: Option<i64>,
    cage: &LeaseCageProfile,
    workspace_id: Option<&str>,
    host_workspace_root: Option<&Path>,
) -> Result<AccountCageHome, BerthError> {
    let raw_key = match account_id {
        Some(id) if id > 0 => format!("acct-{id}"),
        _ => format!(
            "cage-{}-{}",
            cage.cage_id,
            cage.country_code.to_ascii_lowercase()
        ),
    };
    let account_key = sanitize_account_key(&raw_key);
    let cages_root = state_dir.join("cages");
    ensure_dir_no_symlink(&cages_root)?;
    let root_dir = cages_root.join(&account_key);
    let home_dir = match workspace_id.filter(|s| !s.trim().is_empty()) {
        Some(ws) => {
            let ws_clean = sanitize_account_key(ws);
            let ws_root = root_dir.join(format!("ws-{ws_clean}"));
            ensure_dir_no_symlink(&root_dir)?;
            ensure_dir_no_symlink(&ws_root)?;
            if let Some(host_root) = host_workspace_root {
                let ws_meta = serde_json::json!({
                    "schema_version": 1,
                    "workspace_id": ws_clean,
                    "host_workspace_root": host_root.to_string_lossy(),
                });
                if let Ok(bytes) = serde_json::to_vec_pretty(&ws_meta) {
                    let _ = write_private_file_atomic(&ws_root.join("workspace.json"), &bytes);
                }
            }
            ws_root.join("home")
        }
        None => root_dir.join("home"),
    };
    let etc_dir = root_dir.join("etc");

    ensure_dir_no_symlink_under(&root_dir, &[])?;
    ensure_dir_no_symlink_under(&root_dir, &["home"])?;
    ensure_dir_no_symlink_under(&root_dir, &["etc"])?;
    for rel in [
        &[".tmp"][..],
        &[".run"][..],
        &[".config"][..],
        &[".cache"][..],
        &[".local"][..],
        &[".local", "share"][..],
        &[".local", "state"][..],
        &[".claude"][..],
        &[".codex"][..],
        &[".grok"][..],
        &[".gemini"][..],
        &[".gemini", "antigravity-cli"][..],
    ] {
        ensure_dir_no_symlink_under(&home_dir, rel)?;
    }
    #[cfg(unix)]
    {
        // Use kernel-pinned `openat(..., O_DIRECTORY|O_NOFOLLOW)` + `fchmod` so a concurrent
        // cage process can NEVER swap `.tmp` or `.run` with a symlink before permission update!
        set_dir_mode_0700_nofollow(&root_dir, &[])?;
        set_dir_mode_0700_nofollow(&home_dir, &[])?;
        set_dir_mode_0700_nofollow(&home_dir, &[".tmp"])?;
        set_dir_mode_0700_nofollow(&home_dir, &[".run"])?;
    }

    let machine_id = deterministic_hex(&format!("berth-cage-machine-id:{account_key}"), 32);
    // Antidetect principle: never advertise the cage tool name in os.hostname();
    // use a realistic, deterministic workstation hostname stable across restarts.
    let hostname = format!(
        "dev-{}",
        deterministic_hex(&format!("berth-cage-host:{account_key}"), 6)
    );

    let machine_id_file = etc_dir.join("machine-id");
    let timezone_file = etc_dir.join("timezone");
    let locale_file = etc_dir.join("locale.conf");
    let passwd_file = etc_dir.join("passwd");
    let group_file = etc_dir.join("group");
    let resolv_conf_file = etc_dir.join("resolv.conf");
    let hostname_file = etc_dir.join("hostname");
    let hosts_file = etc_dir.join("hosts");

    write_private_file_atomic(&machine_id_file, format!("{machine_id}\n").as_bytes())?;
    write_private_file_atomic(&timezone_file, format!("{}\n", cage.timezone).as_bytes())?;
    write_private_file_atomic(
        &locale_file,
        format!("LANG={}\nLC_ALL={}\n", cage.locale, cage.locale).as_bytes(),
    )?;
    let synthetic_passwd = build_minimal_synthetic_passwd();
    write_private_file_atomic(&passwd_file, synthetic_passwd.as_bytes())?;
    let synthetic_group = build_minimal_synthetic_group();
    write_private_file_atomic(&group_file, synthetic_group.as_bytes())?;
    write_private_file_atomic(
        &resolv_conf_file,
        b"# Managed local resolver\nnameserver 127.0.0.1\n",
    )?;
    write_private_file_atomic(&hostname_file, format!("{hostname}\n").as_bytes())?;
    write_private_file_atomic(
        &hosts_file,
        format!("127.0.0.1 localhost {hostname}\n").as_bytes(),
    )?;

    // Persist deterministic device persona profile (antidetect sticky binding).
    let profile_path = root_dir.join("profile.json");
    let profile_json = serde_json::json!({
        "schema_version": 1,
        "account_key": account_key,
        "hostname": hostname,
        "machine_id": machine_id,
        "cohort_timezone": cage.timezone,
        "cohort_country": cage.country_code,
        "cohort_locale": cage.locale,
        "cohort_accept_language": cage.accept_language,
        "cage_id": cage.cage_id,
        "gate_epoch": cage.gate_epoch,
    });
    if let Ok(bytes) = serde_json::to_vec_pretty(&profile_json) {
        let _ = write_private_file_atomic(&profile_path, &bytes);
    }

    Ok(AccountCageHome {
        account_key,
        root_dir,
        home_dir,
        etc_dir,
        machine_id_file,
        timezone_file,
        locale_file,
        passwd_file,
        group_file,
        resolv_conf_file,
        hostname_file,
        hosts_file,
        hostname,
        machine_id,
    })
}

/// Returns `true` on Linux when installed `bwrap` supports `--bind-fd` and `--ro-bind-fd`
/// (bubblewrap >= 0.8.0). Passing kernel-pinned directory descriptors via `--bind-fd` works
/// reliably for BOTH non-root users (whose `bwrap` automatically creates a child user namespace
/// where `/proc/<parent_pid>/fd/<n>` fails with `EACCES`) AND root `--unshare-user`, while
/// `bwrap` automatically closes every bound FD before exec'ing the guest.
#[cfg(target_os = "linux")]
fn bwrap_supports_bind_fd() -> bool {
    use std::sync::OnceLock;
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let Ok(bwrap_bin) = which::which("bwrap") else {
            return false;
        };
        Command::new(&bwrap_bin)
            .arg("--help")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .map(|o| {
                if !o.status.success() {
                    return false;
                }
                let help = String::from_utf8_lossy(&o.stdout);
                help.contains("--bind-fd") && help.contains("--ro-bind-fd")
            })
            .unwrap_or(false)
    })
}

/// Returns `true` on Linux when `bh` is running as UID 0 (e.g. default root WSL2 shell)
/// AND `bwrap` supports BOTH `--unshare-user --uid 1000 --gid 1000` AND `--bind-fd`.
/// Mapping outer root -> inner `1000(dev)` ensures `whoami`/`id` agree with `USER=dev`
/// and `HOME=/home/dev` while dropping host root capabilities inside the sandbox.
#[cfg(target_os = "linux")]
fn bwrap_use_dev_userns() -> bool {
    use std::sync::OnceLock;
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        if !rustix::process::geteuid().is_root() {
            return false;
        }
        if !bwrap_supports_bind_fd() {
            return false;
        }
        let Ok(bwrap_bin) = which::which("bwrap") else {
            return false;
        };
        let mut cmd = Command::new(bwrap_bin);
        cmd.args([
            "--unshare-user",
            "--uid",
            "1000",
            "--gid",
            "1000",
            "--ro-bind",
            "/",
            "/",
            "--",
            "/bin/true",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
        cmd.status().map(|s| s.success()).unwrap_or(false)
    })
}

#[cfg(not(target_os = "linux"))]
fn bwrap_use_dev_userns() -> bool {
    false
}

/// Checks whether a writable mount root remains writable when outer UID 0 is mapped
/// to inner UID 1000 inside a single-UID `--unshare-user` namespace: true when owned
/// by UID 0 (including default WSL2 DrvFs & root ext4 workspaces) or world-writable.
/// Returns `false` for a non-root user's mode-0755 checkout launched via `sudo`,
/// preserving full write access instead of mapping the directory to read-only `nobody`.
#[cfg(unix)]
fn writable_dir_compatible_with_root_remap(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match fs::metadata(path) {
        Ok(meta) => meta.uid() == 0 || (meta.mode() & 0o002) != 0,
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn writable_dir_compatible_with_root_remap(_path: &Path) -> bool {
    false
}

fn bwrap_use_dev_userns_for_mounts(workspace_root: &Path, ext_dirs: &[LiveDirGrant]) -> bool {
    if !bwrap_use_dev_userns() {
        return false;
    }
    if !writable_dir_compatible_with_root_remap(workspace_root) {
        return false;
    }
    for grant in ext_dirs {
        if !grant.access.is_read_only() && !writable_dir_compatible_with_root_remap(&grant.host_path)
        {
            return false;
        }
    }
    true
}

fn effective_guest_uid_gid_with_userns(use_dev_userns: bool) -> (u32, u32) {
    #[cfg(unix)]
    {
        let euid = rustix::process::geteuid().as_raw();
        let egid = rustix::process::getegid().as_raw();
        if euid == 0 && use_dev_userns {
            (1000, 1000)
        } else {
            (euid, egid)
        }
    }
    #[cfg(not(unix))]
    {
        let _ = use_dev_userns;
        (0, 0)
    }
}

/// Builds a minimal `/etc/passwd` containing only `root`, the effective guest UID entry
/// (`dev`, with GECOS real-name field stripped and shell normalized to `/bin/bash`), and
/// `nobody`, preventing enumeration of sibling host user accounts inside Linux `bwrap`.
fn build_minimal_synthetic_passwd_for(use_dev_userns: bool) -> String {
    let default_shell = if Path::new("/bin/bash").is_file() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    let (uid, gid) = effective_guest_uid_gid_with_userns(use_dev_userns);
    let mut lines = Vec::new();
    if uid == 0 {
        lines.push(format!("root:x:0:0::/home/dev:{default_shell}"));
    } else {
        lines.push(format!("root:x:0:0::/root:{default_shell}"));
        lines.push(format!("dev:x:{uid}:{gid}::/home/dev:{default_shell}"));
    }
    lines.push("nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin".to_string());
    lines.join("\n") + "\n"
}

fn build_minimal_synthetic_passwd() -> String {
    build_minimal_synthetic_passwd_for(bwrap_use_dev_userns())
}

/// Builds a minimal `/etc/group` matching `build_minimal_synthetic_passwd()`, preventing
/// enumeration of sibling host user accounts via host `/etc/group` inside Linux `bwrap`.
fn build_minimal_synthetic_group_for(use_dev_userns: bool) -> String {
    let (uid, gid) = effective_guest_uid_gid_with_userns(use_dev_userns);
    let mut lines = vec!["root:x:0:".to_string()];
    if uid != 0 && gid != 0 {
        lines.push(format!("dev:x:{gid}:"));
    }
    lines.push("nogroup:x:65534:".to_string());
    lines.join("\n") + "\n"
}

fn build_minimal_synthetic_group() -> String {
    build_minimal_synthetic_group_for(bwrap_use_dev_userns())
}

/// Builds the child environment strictly from an allowlist (`cmd.env_clear()`), preventing
/// leakage of host IDE/desktop/WSL/telemetry/other-agent env vars (`ANTIGRAVITY_*`,
/// `PULSE_SERVER`, `WAYLAND_DISPLAY`, `DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, `WSL*`,
/// `HOSTNAME`, `ZSH`, `__CF_USER_TEXT_ENCODING`, `AGS_BERTH_*`, `AGENT_SESSION_*`, etc.).
#[cfg(all(unix, not(target_os = "macos")))]
fn apply_clean_sandbox_env(
    cmd: &mut Command,
    spec: &SandboxLaunchSpec,
    tmp_dir: &Path,
    runtime_dir: &Path,
) {
    cmd.env_clear();

    // Forward ONLY strictly benign terminal/display formatting preferences.
    const SAFE_HOST_TERM_VARS: &[&str] = &[
        "TERM",
        "COLORTERM",
        "NO_COLOR",
        "FORCE_COLOR",
        "COLUMNS",
        "LINES",
    ];
    for key in SAFE_HOST_TERM_VARS {
        if let Ok(val) = std::env::var(key) {
            if !val.trim().is_empty() {
                cmd.env(key, val);
            }
        }
    }
    // Forward EDITOR/VISUAL/PAGER ONLY if they are strictly bare safe guest command names
    // (zero path separators or host-path substrings can ever leak into guest env).
    const SAFE_GUEST_EDITORS: &[&str] = &[
        "vi", "vim", "nvim", "nano", "less", "more", "cat", "emacs", "pico", "ed",
    ];
    for key in ["EDITOR", "VISUAL", "PAGER"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if SAFE_GUEST_EDITORS.contains(&trimmed) {
                cmd.env(key, trimmed);
            }
        }
    }
    if std::env::var_os("TERM").is_none() {
        cmd.env("TERM", "xterm-256color");
    }

    let shell = if Path::new("/bin/bash").is_file() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    cmd.env("SHELL", shell);
    cmd.env("HOSTNAME", &spec.account_home.hostname);
    cmd.env("TMPDIR", tmp_dir);
    cmd.env("XDG_RUNTIME_DIR", runtime_dir);

    for (key, value) in &spec.overlay_set_env {
        // Never allow overlay to re-inject berth/cage marker env vars.
        if !key.starts_with("AGS_BERTH_") && !key.starts_with("BERTH_") {
            cmd.env(key, value);
        }
    }
    for key in &spec.overlay_unset_env {
        cmd.env_remove(key);
    }

    spec.launch_env.apply_to_command(cmd);

    // Antidetect: never advertise the cage tool name inside the sandboxed AI CLI's environment.
    for marker in [
        "AGS_BERTH_CAGE_TZ",
        "AGS_BERTH_CAGE_COUNTRY",
        "AGS_BERTH_CAGE_LOCALE",
        "AGS_BERTH_ISOLATION_MODE",
    ] {
        cmd.env_remove(marker);
    }
    // Keep Cage hostname authoritative even if overlay set another HOSTNAME.
    cmd.env("HOSTNAME", &spec.account_home.hostname);
}

/// Writes Codex `model_provider = "berth"` + `[model_providers.berth]` + `[shell_environment_policy]`
/// into the isolated per-account `$HOME/.codex/config.toml` so `codex` sends Responses API SSE requests
/// strictly to the loopback `CageShim` while subshells & MCP tools inherit Cage TZ/locale + ForwardProxy.
pub fn write_codex_sandbox_config(
    account_home: &AccountCageHome,
    cage: &LeaseCageProfile,
    shim_url: &str,
    http_proxy_url: &str,
    socks5_proxy_url: &str,
    workspace_dir: Option<&Path>,
) -> Result<PathBuf, BerthError> {
    let dirs: Vec<&Path> = workspace_dir.into_iter().collect();
    write_codex_sandbox_config_dirs(
        account_home,
        cage,
        shim_url,
        http_proxy_url,
        socks5_proxy_url,
        &dirs,
    )
}

/// Same as `write_codex_sandbox_config`, trusting multiple deduplicated project/subdir paths
/// (e.g. both `/workspace` and `/workspace/<relpath>` when launched from a nested subdirectory).
pub fn write_codex_sandbox_config_dirs(
    account_home: &AccountCageHome,
    cage: &LeaseCageProfile,
    shim_url: &str,
    http_proxy_url: &str,
    socks5_proxy_url: &str,
    trusted_dirs: &[&Path],
) -> Result<PathBuf, BerthError> {
    let quote = |raw: &str| -> String {
        let esc = raw
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        format!("\"{esc}\"")
    };
    let base_v1 = format!("{}/v1", shim_url.trim_end_matches('/'));
    let mut seen_dirs: Vec<String> = Vec::new();
    let mut trust_block = String::new();
    for ws in trusted_dirs {
        let s = ws.to_string_lossy().into_owned();
        if s.trim().is_empty() || seen_dirs.contains(&s) {
            continue;
        }
        seen_dirs.push(s.clone());
        trust_block.push_str(&format!(
            "\n[projects.{}]\ntrust_level = \"trusted\"\n",
            quote(&s)
        ));
    }
    let snippet = format!(
        "model_provider = \"berth\"\n\n\
         [analytics]\n\
         enabled = false\n\n\
         [features]\n\
         daemon_auto_start = false\n\n\
         [model_providers.berth]\n\
         name = \"Berth\"\n\
         base_url = {}\n\
         env_key = \"OPENAI_API_KEY\"\n\
         wire_api = \"responses\"\n\
         supports_websockets = false\n\n\
         [shell_environment_policy]\ninherit = \"core\"\n\n[shell_environment_policy.set]\n\
         TZ = {}\nLANG = {}\nLC_ALL = {}\nLC_TIME = {}\n\
         HTTP_PROXY = {}\nHTTPS_PROXY = {}\nALL_PROXY = {}\n\
         http_proxy = {}\nhttps_proxy = {}\nall_proxy = {}\n\
         NO_PROXY = \"127.0.0.1,localhost\"\nno_proxy = \"127.0.0.1,localhost\"\n{}",
        quote(&base_v1),
        quote(&cage.timezone),
        quote(&cage.locale),
        quote(&cage.locale),
        quote(&cage.locale),
        quote(http_proxy_url),
        quote(http_proxy_url),
        quote(socks5_proxy_url),
        quote(http_proxy_url),
        quote(http_proxy_url),
        quote(socks5_proxy_url),
        trust_block,
    );
    #[cfg(unix)]
    {
        // Serialize host-side Codex config writes via a host-only lockfile outside `home_dir`
        // and pin `home_dir/.codex` via kernel `O_DIRECTORY | O_NOFOLLOW` so every read,
        // symlink removal, temp write, and atomic `renameat` stays bound to the pinned dir_fd.
        let _lock_guard = acquire_cage_config_lock_named(&account_home.root_dir, ".codex-config.lock")?;
        let codex_dir_fd = open_dir_fd_no_symlink_under(&account_home.home_dir, &[".codex"], true)?;
        let config_path = account_home.home_dir.join(".codex").join("config.toml");
        crate::berth::write_codex_overlay_config_toml_in_dir_fd(
            &codex_dir_fd,
            &config_path,
            &snippet,
        )?;
        Ok(config_path)
    }
    #[cfg(not(unix))]
    {
        write_codex_overlay_config_toml(&account_home.home_dir.join(".codex"), &snippet)
    }
}

/// Ensures the isolated per-account `$CLAUDE_CONFIG_DIR/.claude.json` has
/// first-run UI onboarding and current-workspace trust pre-accepted so
/// interactive `bh claude` (including seamless cross-cage `--auto-rebind`)
/// never stalls on theme/trust wizards in a brand-new account Cage.
///
/// For normalized isolated cages (`/workspace` in Linux `bwrap` and Apple Silicon
/// Micro-VM), also ensures `$CLAUDE_CONFIG_DIR/settings.json` includes `"/workspace"`
/// and `"/mnt/ext"` in `permissions.additionalDirectories` so Claude Code can read
/// the project root (when launched from a subdir) AND any host-mounted `/mnt/ext/...`
/// directory or pasted file snapshot without refusing as "outside working directory"
/// (kernel/VirtioFS still enforces exact mount existence and RO vs RW).
///
/// Security guarantee: NEVER copies `machineID`, `userID`, `anonymousId`, or
/// credentials from the host or another account Cage; Claude generates fresh
/// per-account identity fields inside each isolated Cage.
#[cfg(unix)]
fn read_optional_regular_string_under_dir_fd(
    dir_fd: &rustix::fd::OwnedFd,
    filename: &str,
    max_bytes: u64,
) -> Result<Option<String>, BerthError> {
    use rustix::fs::{Mode, OFlags, fstat, openat};
    use std::io::Read as _;

    let fd = match openat(
        dir_fd,
        filename,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => {
            return Err(BerthError::InvalidArgument(format!(
                "refusing to read unsafe or symlinked Claude config `{filename}`: {e}"
            )));
        }
    };
    let st = fstat(&fd)
        .map_err(|e| BerthError::Io(format!("fstat Claude config `{filename}`: {e}")))?;
    if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() {
        return Err(BerthError::InvalidArgument(format!(
            "refusing non-regular Claude config `{filename}`"
        )));
    }
    if st.st_size < 0 || (st.st_size as u64) > max_bytes {
        return Err(BerthError::InvalidArgument(format!(
            "refusing oversized Claude config `{filename}` ({} bytes > {max_bytes})",
            st.st_size
        )));
    }
    let file = fs::File::from(fd);
    let mut raw = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut raw)?;
    if (raw.len() as u64) > max_bytes {
        return Err(BerthError::InvalidArgument(format!(
            "Claude config `{filename}` exceeded {max_bytes} byte limit"
        )));
    }
    let text = String::from_utf8(raw).map_err(|e| {
        BerthError::InvalidArgument(format!(
            "refusing non-UTF-8 Claude config `{filename}`: {e}"
        ))
    })?;
    Ok(Some(text))
}

#[cfg(unix)]
fn write_claude_file_under_dir_fd(
    dir_fd: &rustix::fd::OwnedFd,
    filename: &str,
    tmp_prefix: &str,
    body: &[u8],
) -> Result<(), BerthError> {
    use rustix::fs::{AtFlags, Mode, OFlags, fsync, openat, renameat, unlinkat};
    use std::io::Write as _;

    // Reject symlinks/FIFOs/directories at the destination leaf strictly via pinned dir_fd!
    let _ = verify_regular_or_absent_under_dir_fd(dir_fd, filename)
        .map_err(|e| BerthError::InvalidArgument(format!("refusing unsafe Claude config `{filename}`: {e}")))?;

    let tmp_name = format!("{tmp_prefix}.tmp-{}", uuid::Uuid::new_v4().simple());
    let fd = openat(
        dir_fd,
        &tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| BerthError::Io(format!("create pinned Claude temp `{tmp_name}`: {e}")))?;
    let mut file = fs::File::from(fd);
    if let Err(err) = file.write_all(body).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());
        return Err(err.into());
    }
    drop(file);

    if let Err(e) = renameat(dir_fd, &tmp_name, dir_fd, filename) {
        let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());
        return Err(BerthError::Io(format!(
            "renameat pinned Claude config `{filename}`: {e}"
        )));
    }
    let _ = fsync(dir_fd);
    Ok(())
}

struct CageConfigLockGuard {
    _file: fs::File,
}

fn acquire_cage_config_lock_named(
    root_dir: &Path,
    lock_filename: &str,
) -> Result<CageConfigLockGuard, BerthError> {
    let lock_path = root_dir.join(lock_filename);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| BerthError::Io(format!("open cage config lock `{lock_filename}`: {e}")))?;
    // Process-held OS file lock (`std::fs::File::lock`, zero unsafe): automatically released
    // by the kernel on process exit/crash and never unlinked while held by a live writer!
    file.lock()
        .map_err(|e| BerthError::Io(format!("acquire cage config lock `{lock_filename}`: {e}")))?;
    Ok(CageConfigLockGuard { _file: file })
}

fn acquire_cage_config_lock(root_dir: &Path) -> Result<CageConfigLockGuard, BerthError> {
    acquire_cage_config_lock_named(root_dir, ".claude-config.lock")
}

pub fn write_claude_sandbox_config(
    account_home: &AccountCageHome,
    workspace_dir: &Path,
) -> Result<PathBuf, BerthError> {
    #[cfg(not(unix))]
    {
        let _ = (account_home, workspace_dir);
        return Err(BerthError::Unsupported(
            "anchored Claude cage configuration requires Unix dir_fd isolation (Linux/WSL bwrap or macOS Micro-VM)".into(),
        ));
    }

    #[cfg(unix)]
    {
        const MAX_CLAUDE_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
        // Serialize host-side config updates via a host-only lockfile outside `home_dir`
        // (never mounted inside guest!) so concurrent launches cannot race `.claude` writes.
        let _lock_guard = acquire_cage_config_lock(&account_home.root_dir)?;

        // Pin `home_dir/.claude` ONCE via kernel `O_DIRECTORY | O_NOFOLLOW` and perform ALL
        // reads, temporary creations, and atomic `renameat` commits strictly through this
        // single directory descriptor so a concurrent cage writer swapping `.claude` can
        // NEVER redirect host reads or writes!
        let claude_dir_fd = open_dir_fd_no_symlink_under(&account_home.home_dir, &[".claude"], true)?;
        let cfg_path = account_home.home_dir.join(".claude").join(".claude.json");
        let mut root: serde_json::Map<String, serde_json::Value> =
            match read_optional_regular_string_under_dir_fd(
                &claude_dir_fd,
                ".claude.json",
                MAX_CLAUDE_CONFIG_BYTES,
            )? {
                None => serde_json::Map::new(),
                Some(raw) if raw.is_empty() => serde_json::Map::new(),
                Some(raw) => serde_json::from_str::<serde_json::Value>(&raw)
                    .ok()
                    .and_then(|v| v.as_object().cloned())
                    .ok_or_else(|| {
                        BerthError::InvalidArgument(format!(
                            "refusing to overwrite malformed Claude config {}",
                            cfg_path.display()
                        ))
                    })?,
            };
        root.entry("hasCompletedOnboarding".to_string())
            .or_insert(serde_json::Value::Bool(true));
        root.entry("theme".to_string())
            .or_insert_with(|| serde_json::Value::String("dark".to_string()));
        let projects = root
            .entry("projects".to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        if !projects.is_object() {
            *projects = serde_json::Value::Object(serde_json::Map::new());
        }
        if let Some(proj_map) = projects.as_object_mut() {
            let mut keys = vec![workspace_dir.to_string_lossy().into_owned()];
            if let Ok(canon) = fs::canonicalize(workspace_dir) {
                let cs = canon.to_string_lossy().into_owned();
                if !keys.contains(&cs) {
                    keys.push(cs);
                }
            }
            for key in keys {
                let entry = proj_map
                    .entry(key)
                    .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
                if let Some(obj) = entry.as_object_mut() {
                    obj.insert(
                        "hasTrustDialogAccepted".to_string(),
                        serde_json::Value::Bool(true),
                    );
                    obj.insert(
                        "hasCompletedProjectOnboarding".to_string(),
                        serde_json::Value::Bool(true),
                    );
                }
            }
        }
        let body = serde_json::to_string_pretty(&serde_json::Value::Object(root))
            .map_err(|e| BerthError::Io(e.to_string()))?;
        write_claude_file_under_dir_fd(&claude_dir_fd, ".claude.json", ".claude.json", body.as_bytes())?;

        if workspace_dir.starts_with(GUEST_WORKSPACE_ROOT) {
            let settings_path = account_home.home_dir.join(".claude").join("settings.json");
            let mut settings: serde_json::Map<String, serde_json::Value> =
                match read_optional_regular_string_under_dir_fd(
                    &claude_dir_fd,
                    "settings.json",
                    MAX_CLAUDE_CONFIG_BYTES,
                )? {
                    None => serde_json::Map::new(),
                    Some(raw) if raw.is_empty() => serde_json::Map::new(),
                    Some(raw) => serde_json::from_str::<serde_json::Value>(&raw)
                        .ok()
                        .and_then(|v| v.as_object().cloned())
                        .ok_or_else(|| {
                            BerthError::InvalidArgument(format!(
                                "refusing to overwrite malformed Claude settings {}",
                                settings_path.display()
                            ))
                        })?,
                };
            let perms = settings
                .entry("permissions".to_string())
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            if !perms.is_object() {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing to overwrite non-object `permissions` in {}",
                    settings_path.display()
                )));
            }
            if let Some(perms_obj) = perms.as_object_mut() {
                let add_dirs = perms_obj
                    .entry("additionalDirectories".to_string())
                    .or_insert_with(|| serde_json::Value::Array(Vec::new()));
                if !add_dirs.is_array() {
                    return Err(BerthError::InvalidArgument(format!(
                        "refusing to overwrite non-array `permissions.additionalDirectories` in {}",
                        settings_path.display()
                    )));
                }
                if let Some(arr) = add_dirs.as_array_mut() {
                    for allowed in [GUEST_WORKSPACE_ROOT, GUEST_EXT_ROOT] {
                        if !arr.iter().any(|v| v.as_str() == Some(allowed)) {
                            arr.push(serde_json::Value::String(allowed.to_string()));
                        }
                    }
                }
            }
            let settings_body = serde_json::to_string_pretty(&serde_json::Value::Object(settings))
                .map_err(|e| BerthError::Io(e.to_string()))?;
            write_claude_file_under_dir_fd(
                &claude_dir_fd,
                "settings.json",
                "settings.json",
                settings_body.as_bytes(),
            )?;
        }

        Ok(cfg_path)
    }
}

/// Applies isolated per-account HOME/USERPROFILE + unified Berth ForwardProxy env vars.
pub fn apply_proxy_and_home_env(
    cmd: &mut Command,
    account_home: &AccountCageHome,
    http_proxy_url: &str,
    socks5_proxy_url: &str,
) {
    cmd.env("HOME", &account_home.home_dir);
    cmd.env("XDG_CONFIG_HOME", account_home.home_dir.join(".config"));
    cmd.env("XDG_CACHE_HOME", account_home.home_dir.join(".cache"));
    cmd.env(
        "XDG_DATA_HOME",
        account_home.home_dir.join(".local").join("share"),
    );
    cmd.env(
        "XDG_STATE_HOME",
        account_home.home_dir.join(".local").join("state"),
    );
    cmd.env("CODEX_HOME", account_home.home_dir.join(".codex"));
    cmd.env("CLAUDE_CONFIG_DIR", account_home.home_dir.join(".claude"));
    cmd.env("GEMINI_HOME", account_home.home_dir.join(".gemini"));
    #[cfg(windows)]
    {
        cmd.env("USERPROFILE", &account_home.home_dir);
        cmd.env("APPDATA", account_home.home_dir.join("AppData").join("Roaming"));
        cmd.env("LOCALAPPDATA", account_home.home_dir.join("AppData").join("Local"));
    }

    cmd.env("HTTP_PROXY", http_proxy_url);
    cmd.env("HTTPS_PROXY", http_proxy_url);
    cmd.env("ALL_PROXY", socks5_proxy_url);
    cmd.env("http_proxy", http_proxy_url);
    cmd.env("https_proxy", http_proxy_url);
    cmd.env("all_proxy", socks5_proxy_url);
    cmd.env("NO_PROXY", "127.0.0.1,localhost");
    cmd.env("no_proxy", "127.0.0.1,localhost");
}

/// Launches the stock CLI inside the OS-native zero-VM sandbox (Linux/WSL2 `bwrap`,
/// macOS `sandbox-exec`, or Windows `AppContainer`), routing ALL outbound network traffic
/// through `shim`'s `CageShim` + `ForwardProxy` -> Berth Landing Node.
pub fn launch_in_sandbox(
    spec: &SandboxLaunchSpec,
    shim: &mut CageShimHandle,
) -> Result<ExitStatus, BerthError> {
    if spec.use_vm {
        return crate::macos_vm::launch_macos_vm(spec, shim);
    }
    validate_sandbox_workspace(&spec.workspace_dir, &spec.real_home, &spec.state_dir)?;
    if spec.agent == "claude" {
        if cfg!(target_os = "linux") {
            write_claude_sandbox_config(&spec.account_home, Path::new(GUEST_WORKSPACE_ROOT))?;
            if spec.guest_cwd.starts_with(GUEST_WORKSPACE_ROOT)
                && spec.guest_cwd != Path::new(GUEST_WORKSPACE_ROOT)
            {
                write_claude_sandbox_config(&spec.account_home, &spec.guest_cwd)?;
            }
        } else {
            write_claude_sandbox_config(&spec.account_home, &spec.workspace_dir)?;
        }
    }
    let probe = probe_sandbox_backend();

    #[cfg(target_os = "linux")]
    {
        if probe.available {
            return launch_linux_bwrap(spec, shim);
        }
        return Err(BerthError::StrictIsolationUnavailable(format!(
            "Linux/WSL bwrap sandbox unavailable ({}); no unisolated fallback is permitted",
            probe.notes.join("; ")
        )));
    }

    #[cfg(target_os = "macos")]
    {
        let _ = probe;
        return Err(BerthError::StrictIsolationUnavailable(
            "macOS enforces Apple Silicon Micro-VM (`vm`) isolation exclusively; host Seatbelt and env fallback are disabled".into(),
        ));
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (spec, shim, probe);
        return Err(BerthError::StrictIsolationUnavailable(
            "native Windows AppContainer is disabled because safe Rust stdlib cannot enforce handle-relative O_NOFOLLOW cage file access; run `bh` inside WSL2 Linux (`bwrap --unshare-net`) instead".into(),
        ));
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (spec, shim, probe);
        Err(BerthError::StrictIsolationUnavailable(
            "unsupported host OS: kernel/VM sandbox isolation is required".into(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Backend 1: Linux / WSL2 — bubblewrap (`bwrap --unshare-net`) + Unix Socket Trampoline
// ---------------------------------------------------------------------------

/// Returns automatic `--add-dir /mnt/ext/<alias>` arguments for Codex RW external directory grants
/// that are not already present in `agent_args` (before any `--` separator).
///
/// NOTE: Only **RW** mounts are auto-passed to Codex `--add-dir` because Codex treats `--add-dir`
/// as writable roots alongside `/workspace`; RO mounts remain readable directly via `/mnt/ext/<alias>`.
/// Claude Code uses `permissions.additionalDirectories = ["/workspace", "/mnt/ext"]` in `settings.json`
/// instead of `--add-dir` (which would auto-load untrusted `.claude/` plugins/hooks from external dirs).
pub fn codex_auto_add_dir_args(ext_dirs: &[LiveDirGrant], agent_args: &[String]) -> Vec<String> {
    let mut existing = std::collections::HashSet::new();
    let mut i = 0usize;
    while i < agent_args.len() {
        let arg = &agent_args[i];
        if arg == "--" {
            break;
        }
        if arg == "--add-dir" {
            if let Some(val) = agent_args.get(i + 1) {
                existing.insert(val.as_str());
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--add-dir=") {
            existing.insert(val);
        }
        i += 1;
    }
    let mut out = Vec::new();
    for grant in ext_dirs {
        if grant.access.is_read_only() {
            continue;
        }
        let guest_path = format!("{GUEST_EXT_ROOT}/{}", grant.alias);
        if !existing.contains(guest_path.as_str()) {
            out.push("--add-dir".to_string());
            out.push(guest_path);
        }
    }
    out
}

pub const PASTE_START_SEQ: &[u8] = b"\x1b[200~";
pub const PASTE_END_SEQ: &[u8] = b"\x1b[201~";
pub const CTRL_RBRACKET_BYTE: u8 = 0x1d;
pub const MAX_PTY_PASTE_BUFFER_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyInputAction {
    /// Raw bytes to forward directly to the PTY master.
    Forward(Vec<u8>),
    /// Complete bracketed paste payload (without `\x1b[200~` / `\x1b[201~` framing).
    CompletedPaste(Vec<u8>),
    /// User pressed `Ctrl+]` outside a bracketed paste frame; remaining bytes from the
    /// current chunk are returned so no subsequent keystrokes are lost.
    CtrlRBracket { remaining: Vec<u8> },
}

/// Pure, bounded-memory bracketed-paste & `Ctrl+]` state machine for the interactive Linux/WSL2 PTY proxy.
#[derive(Debug, Default)]
pub struct PtyPasteStateMachine {
    pending_start: Vec<u8>,
    in_paste: bool,
    paste_passthrough: bool,
    paste_buf: Vec<u8>,
    pending_end: Vec<u8>,
}

impl PtyPasteStateMachine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn has_lone_esc(&self) -> bool {
        !self.in_paste && self.pending_start.len() == 1
    }

    pub fn flush_lone_esc(&mut self) -> Option<Vec<u8>> {
        if self.has_lone_esc() {
            Some(std::mem::take(&mut self.pending_start))
        } else {
            None
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Vec<PtyInputAction> {
        let mut actions = Vec::new();
        let mut forward = Vec::new();
        let mut idx = 0usize;

        while idx < chunk.len() {
            let b = chunk[idx];
            idx += 1;

            if self.in_paste {
                self.pending_end.push(b);
                if self.pending_end == PASTE_END_SEQ {
                    self.pending_end.clear();
                    self.in_paste = false;
                    if self.paste_passthrough {
                        self.paste_passthrough = false;
                        forward.extend_from_slice(PASTE_END_SEQ);
                    } else {
                        if !forward.is_empty() {
                            actions.push(PtyInputAction::Forward(std::mem::take(&mut forward)));
                        }
                        actions.push(PtyInputAction::CompletedPaste(std::mem::take(
                            &mut self.paste_buf,
                        )));
                    }
                    continue;
                }
                while !self.pending_end.is_empty() && !PASTE_END_SEQ.starts_with(&self.pending_end)
                {
                    let drained = self.pending_end.remove(0);
                    if self.paste_passthrough {
                        forward.push(drained);
                    } else {
                        self.paste_buf.push(drained);
                        if self.paste_buf.len() > MAX_PTY_PASTE_BUFFER_BYTES {
                            self.paste_passthrough = true;
                            forward.extend_from_slice(PASTE_START_SEQ);
                            forward.extend_from_slice(&self.paste_buf);
                            self.paste_buf.clear();
                        }
                    }
                }
                continue;
            }

            if !self.pending_start.is_empty() {
                self.pending_start.push(b);
                if self.pending_start == PASTE_START_SEQ {
                    self.pending_start.clear();
                    self.in_paste = true;
                    self.paste_passthrough = false;
                    self.paste_buf.clear();
                    self.pending_end.clear();
                    continue;
                }
                while !self.pending_start.is_empty()
                    && !PASTE_START_SEQ.starts_with(&self.pending_start)
                {
                    let popped = self.pending_start.remove(0);
                    if popped == CTRL_RBRACKET_BYTE {
                        if !forward.is_empty() {
                            actions.push(PtyInputAction::Forward(std::mem::take(&mut forward)));
                        }
                        let mut rem = std::mem::take(&mut self.pending_start);
                        rem.extend_from_slice(&chunk[idx..]);
                        actions.push(PtyInputAction::CtrlRBracket { remaining: rem });
                        return actions;
                    }
                    forward.push(popped);
                }
                continue;
            }

            if b == PASTE_START_SEQ[0] {
                self.pending_start.push(b);
            } else if b == CTRL_RBRACKET_BYTE {
                if !forward.is_empty() {
                    actions.push(PtyInputAction::Forward(std::mem::take(&mut forward)));
                }
                actions.push(PtyInputAction::CtrlRBracket {
                    remaining: chunk[idx..].to_vec(),
                });
                return actions;
            } else {
                forward.push(b);
            }
        }

        if !forward.is_empty() {
            actions.push(PtyInputAction::Forward(forward));
        }
        actions
    }

    pub fn finish_on_eof(&mut self) -> Vec<PtyInputAction> {
        let mut actions = Vec::new();
        if !self.pending_start.is_empty() {
            actions.push(PtyInputAction::Forward(std::mem::take(
                &mut self.pending_start,
            )));
        }
        if self.in_paste {
            self.in_paste = false;
            if self.paste_passthrough {
                self.paste_passthrough = false;
                if !self.pending_end.is_empty() {
                    actions.push(PtyInputAction::Forward(std::mem::take(
                        &mut self.pending_end,
                    )));
                }
            } else {
                self.paste_buf.extend_from_slice(&self.pending_end);
                self.pending_end.clear();
                if !self.paste_buf.is_empty() {
                    actions.push(PtyInputAction::CompletedPaste(std::mem::take(
                        &mut self.paste_buf,
                    )));
                }
            }
        }
        actions
    }
}

/// Builds the complete `bwrap` argv for a zero-leak Linux/WSL2 sandbox.
/// Preserves exact `OsString` host paths (zero lossy UTF-8 conversion!) so non-UTF-8
/// host directories can NEVER bind a replacement-character sibling directory.
#[allow(clippy::too_many_arguments)]
pub fn build_bwrap_args(
    workspace_root: &Path,
    guest_cwd: &Path,
    real_home: &Path,
    account_home: &AccountCageHome,
    cage_tz: &str,
    bridge_dir: &Path,
    bh_exe: &Path,
    shim_port: u16,
    proxy_port: u16,
    agent: &str,
    stock_bin: &Path,
    agent_args: &[String],
    ext_staging_dir: Option<&Path>,
    ext_dirs: &[LiveDirGrant],
) -> Vec<std::ffi::OsString> {
    build_bwrap_args_with_pinned_sources(
        workspace_root,
        workspace_root,
        guest_cwd,
        real_home,
        account_home,
        cage_tz,
        bridge_dir,
        bh_exe,
        shim_port,
        proxy_port,
        agent,
        stock_bin,
        agent_args,
        ext_staging_dir,
        ext_dirs,
        &std::collections::HashMap::new(),
        None,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_bwrap_args_with_pinned_sources(
    workspace_root: &Path,
    workspace_bind_source: &Path,
    guest_cwd: &Path,
    real_home: &Path,
    account_home: &AccountCageHome,
    cage_tz: &str,
    bridge_dir: &Path,
    bh_exe: &Path,
    shim_port: u16,
    proxy_port: u16,
    agent: &str,
    stock_bin: &Path,
    agent_args: &[String],
    ext_staging_dir: Option<&Path>,
    ext_dirs: &[LiveDirGrant],
    pinned_ext_sources: &std::collections::HashMap<String, PathBuf>,
    win_bridge_mounts: Option<(&Path, &Path, &Path)>,
    pty_ctty: bool,
) -> Vec<std::ffi::OsString> {
    use std::ffi::OsString;
    let mut args: Vec<OsString> = Vec::new();
    if bwrap_use_dev_userns_for_mounts(workspace_root, ext_dirs) {
        args.extend([
            "--unshare-user".into(),
            "--uid".into(),
            "1000".into(),
            "--gid".into(),
            "1000".into(),
        ]);
    }
    args.extend([
        "--unshare-net".into(),
        "--unshare-uts".into(),
        "--unshare-pid".into(),
        "--die-with-parent".into(),
        "--hostname".into(),
        OsString::from(&account_home.hostname),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ]);

    // Mount standard Linux root directories read-only, respecting Arch/modern merged-usr symlinks.
    // Intentionally omit wholesale `/var` and `/opt` to avoid exposing host service state/secrets;
    // provide a clean synthetic `/var/tmp` tmpfs instead.
    for top in ["/usr", "/bin", "/sbin", "/lib", "/lib64"] {
        let p = Path::new(top);
        match fs::symlink_metadata(p) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if let Ok(target) = fs::read_link(p) {
                    args.push("--symlink".into());
                    args.push(target.into_os_string());
                    args.push(top.into());
                }
            }
            Ok(meta) if meta.is_dir() => {
                args.push("--ro-bind".into());
                args.push(top.into());
                args.push(top.into());
            }
            _ => {}
        }
    }
    args.push("--tmpfs".into());
    args.push("/var".into());
    args.push("--dir".into());
    args.push("/var/tmp".into());

    // Synthetic /etc: mount ONLY a strict allowlist of minimal runtime/NSS/linker/shell
    // files read-only so NO unlisted host service config, backup, or credential directory under
    // /etc can ever be exposed inside the sandbox cage.
    args.push("--tmpfs".into());
    args.push("/etc".into());
    const ETC_ALLOWLIST: &[&str] = &[
        "alternatives",
        "arch-release",
        "bash.bashrc",
        "ca-certificates",
        "ca-certificates.conf",
        "debian_version",
        "gai.conf",
        "host.conf",
        "inputrc",
        "ld.so.cache",
        "ld.so.conf",
        "ld.so.conf.d",
        "lsb-release",
        "magic",
        "magic.mgc",
        "mime.types",
        "nsswitch.conf",
        "os-release",
        "profile",
        "protocols",
        "redhat-release",
        "services",
        "terminfo",
    ];
    for name in ETC_ALLOWLIST {
        let host_entry = Path::new("/etc").join(name);
        let dst = OsString::from(format!("/etc/{name}"));
        match fs::symlink_metadata(&host_entry) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if let Ok(target) = fs::read_link(&host_entry) {
                    args.push("--symlink".into());
                    args.push(target.into_os_string());
                    args.push(dst);
                }
            }
            Ok(_) => {
                args.push("--ro-bind".into());
                args.push(host_entry.into_os_string());
                args.push(dst);
            }
            Err(_) => {}
        }
    }
    // Mount ONLY public TLS CA bundles & OpenSSL config under /etc/ssl and /etc/pki —
    // NEVER bind wholesale `/etc/ssl` or `/etc/pki` so `/etc/ssl/private` and `/etc/pki/tls/private`
    // can NEVER be exposed inside the sandbox cage even if readable by the launching user!
    const ETC_PUBLIC_TLS_SUBPATHS: &[(&str, &[&str])] = &[
        ("ssl/certs", &["ssl"]),
        ("ssl/cert.pem", &["ssl"]),
        ("ssl/openssl.cnf", &["ssl"]),
        ("pki/tls/certs", &["pki", "pki/tls"]),
        ("pki/tls/cert.pem", &["pki", "pki/tls"]),
        ("pki/ca-trust", &["pki"]),
    ];
    let mut created_etc_dirs: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (subpath, parents) in ETC_PUBLIC_TLS_SUBPATHS {
        let host_entry = Path::new("/etc").join(subpath);
        if let Ok(meta) = fs::symlink_metadata(&host_entry) {
            for parent in *parents {
                if created_etc_dirs.insert(parent) {
                    args.push("--dir".into());
                    args.push(OsString::from(format!("/etc/{parent}")));
                }
            }
            let dst = OsString::from(format!("/etc/{subpath}"));
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&host_entry) {
                    args.push("--symlink".into());
                    args.push(target.into_os_string());
                    args.push(dst);
                }
            } else {
                args.push("--ro-bind".into());
                args.push(host_entry.into_os_string());
                args.push(dst);
            }
        }
    }

    // Authoritative Cage /etc posture overrides (clean symlink for /etc/localtime so even readlink sees Cage TZ!).
    let zoneinfo = Path::new("/usr/share/zoneinfo").join(cage_tz);
    if zoneinfo.is_file() {
        args.push("--symlink".into());
        args.push(zoneinfo.into_os_string());
        args.push("/etc/localtime".into());
    }
    args.push("--ro-bind".into());
    args.push(account_home.timezone_file.as_os_str().to_os_string());
    args.push("/etc/timezone".into());
    args.push("--ro-bind".into());
    args.push(account_home.locale_file.as_os_str().to_os_string());
    args.push("/etc/locale.conf".into());
    args.push("--dir".into());
    args.push("/etc/default".into());
    args.push("--ro-bind".into());
    args.push(account_home.locale_file.as_os_str().to_os_string());
    args.push("/etc/default/locale".into());
    args.push("--ro-bind".into());
    args.push(account_home.passwd_file.as_os_str().to_os_string());
    args.push("/etc/passwd".into());
    args.push("--ro-bind".into());
    args.push(account_home.group_file.as_os_str().to_os_string());
    args.push("/etc/group".into());
    args.push("--ro-bind".into());
    args.push(account_home.machine_id_file.as_os_str().to_os_string());
    args.push("/etc/machine-id".into());
    args.push("--ro-bind".into());
    args.push(account_home.resolv_conf_file.as_os_str().to_os_string());
    args.push("/etc/resolv.conf".into());
    args.push("--ro-bind".into());
    args.push(account_home.hostname_file.as_os_str().to_os_string());
    args.push("/etc/hostname".into());
    args.push("--ro-bind".into());
    args.push(account_home.hosts_file.as_os_str().to_os_string());
    args.push("/etc/hosts".into());

    if fs::symlink_metadata("/var/lib/dbus/machine-id")
        .map(|m| m.is_file())
        .unwrap_or(false)
    {
        args.push("--ro-bind".into());
        args.push(account_home.machine_id_file.as_os_str().to_os_string());
        args.push("/var/lib/dbus/machine-id".into());
    }

    // Mount isolated per-account/per-workspace cage home at neutral `/home/dev`
    // (eliminating host username / `$HOME` path leakage in env, prompts, and transcripts!).
    args.push("--bind".into());
    args.push(account_home.home_dir.as_os_str().to_os_string());
    args.push("/home/dev".into());

    // Read-only mount safe user developer toolchains STRICTLY under neutral `/home/dev/...`
    // (never exposing the host's real `$HOME` path like `/root` or `/home/<user>` inside guest!).
    for safe_tool_rel in [
        ".cargo/bin",
        ".rustup",
        ".local/bin",
        ".local/share/claude/versions",
        ".local/lib/node_modules",
        ".nvm",
        ".fnm",
        ".pyenv",
        ".local/share/mise",
        ".npm-global",
        ".bun",
        ".volta",
        "go/bin",
    ] {
        let host_tool = real_home.join(safe_tool_rel);
        if host_tool.exists() {
            args.push("--ro-bind".into());
            args.push(host_tool.as_os_str().to_os_string());
            args.push(OsString::from(format!("/home/dev/{safe_tool_rel}")));
        }
    }

    let is_sensitive_home_path = |p: &Path| -> bool {
        if let Ok(rel) = p.strip_prefix(real_home) {
            if let Some(first) = rel.components().next().and_then(|c| c.as_os_str().to_str()) {
                return matches!(
                    first,
                    ".ssh" | ".berth" | ".claude" | ".codex" | ".aws" | ".gnupg" | ".config"
                );
            }
        }
        false
    };
    let stock_bin_in_ws = stock_bin
        .strip_prefix(workspace_root)
        .ok()
        .map(|rel| Path::new(GUEST_WORKSPACE_ROOT).join(rel))
        .or_else(|| {
            let canon_bin = fs::canonicalize(stock_bin).ok()?;
            let canon_ws = fs::canonicalize(workspace_root).ok()?;
            let rel = canon_bin.strip_prefix(&canon_ws).ok()?;
            Some(Path::new(GUEST_WORKSPACE_ROOT).join(rel))
        });

    // If `stock_bin` (or its symlink target, e.g. `/root/.local/bin/claude -> /root/.local/share/claude/versions/X`)
    // lives inside one of the safe user dirs mounted under `/home/dev`, launch the RESOLVED target
    // by its neutral `/home/dev/...` guest path so neither `argv[0]` nor symlink resolution leaks `$HOME`!
    let stock_bin_in_home = if stock_bin_in_ws.is_none() {
        let resolved_candidate = fs::canonicalize(stock_bin).unwrap_or_else(|_| stock_bin.to_path_buf());
        [
            ".local/share/claude/versions",
            ".local/bin",
            ".cargo/bin",
            "go/bin",
            ".npm-global",
            ".nvm",
            ".fnm",
            ".bun",
            ".volta",
            ".local/share/mise",
        ]
        .iter()
        .find_map(|rel_dir| {
            let host_dir = real_home.join(rel_dir);
            resolved_candidate
                .strip_prefix(&host_dir)
                .ok()
                .or_else(|| stock_bin.strip_prefix(&host_dir).ok())
                .map(|sub| Path::new("/home/dev").join(rel_dir).join(sub))
        })
    } else {
        None
    };

    if stock_bin_in_ws.is_none() {
        if stock_bin_in_home.is_none() {
            // Bind ONLY the specific custom CLI executable (and its canonical target if symlinked),
            // never its entire parent directory, and only when not already mounted via /usr|/bin|/sbin.
            let covered_by_sys = |p: &Path| {
                let s = p.to_string_lossy();
                ["/usr", "/bin", "/sbin"].iter().any(|pref| s.starts_with(pref))
            };
            if !covered_by_sys(stock_bin)
                && stock_bin.is_file()
                && !stock_bin.starts_with(real_home)
                && !is_sensitive_home_path(stock_bin)
            {
                args.push("--ro-bind".into());
                args.push(stock_bin.as_os_str().to_os_string());
                args.push(stock_bin.as_os_str().to_os_string());
            }
            if let Ok(resolved_bin) = fs::canonicalize(stock_bin) {
                if resolved_bin != stock_bin
                    && !covered_by_sys(&resolved_bin)
                    && resolved_bin.is_file()
                    && !resolved_bin.starts_with(real_home)
                    && !is_sensitive_home_path(&resolved_bin)
                {
                    args.push("--ro-bind".into());
                    args.push(resolved_bin.as_os_str().to_os_string());
                    args.push(resolved_bin.into_os_string());
                }
            }
        }
    }

    // Bind-mount ONLY the approved workspace root read-write at neutral `/workspace`
    // (using `--bind-fd <N>` when inherited across `--unshare-user`, or `/proc/<pid>/fd/<fd>`
    // otherwise, to defeat TOCTOU directory-swap races with zero FD leak to guest!).
    if let Some(fd_str) = workspace_bind_source
        .to_str()
        .and_then(|s| s.strip_prefix("/proc/self/fd/"))
    {
        args.push("--bind-fd".into());
        args.push(OsString::from(fd_str));
    } else {
        args.push("--bind".into());
        args.push(workspace_bind_source.as_os_str().to_os_string());
    }
    args.push(GUEST_WORKSPACE_ROOT.into());

    // Mount explicitly authorized external directories & RO file-snapshot staging under `/mnt/ext`.
    if ext_staging_dir.is_some() || !ext_dirs.is_empty() {
        args.push("--tmpfs".into());
        args.push(GUEST_EXT_ROOT.into());
        if let Some(stage) = ext_staging_dir {
            args.push("--ro-bind".into());
            args.push(stage.as_os_str().to_os_string());
            args.push(OsString::from(format!("{GUEST_EXT_ROOT}/{GUEST_FILES_SUBDIR}")));
        }
        for grant in ext_dirs {
            let src = pinned_ext_sources
                .get(&grant.alias)
                .map(PathBuf::as_path)
                .unwrap_or(grant.host_path.as_path());
            if let Some(fd_str) = src.to_str().and_then(|s| s.strip_prefix("/proc/self/fd/")) {
                args.push(if grant.access.is_read_only() {
                    "--ro-bind-fd".into()
                } else {
                    "--bind-fd".into()
                });
                args.push(OsString::from(fd_str));
            } else {
                args.push(if grant.access.is_read_only() {
                    "--ro-bind".into()
                } else {
                    "--bind".into()
                });
                args.push(src.as_os_str().to_os_string());
            }
            args.push(OsString::from(format!("{GUEST_EXT_ROOT}/{}", grant.alias)));
        }
    }

    // Mount private host Unix socket bridge dir + bh binary into /run/berth.
    args.push("--bind".into());
    args.push(bridge_dir.as_os_str().to_os_string());
    args.push("/run/berth".into());

    args.push("--ro-bind".into());
    args.push(bh_exe.as_os_str().to_os_string());
    args.push("/run/berth/bh".into());

    // Unified zero-switch WSL2 -> Windows controlled bridge: bind-mount socket individually (so
    // guest unlink returns EBUSY) and mount token file + `/run/berth/bin/winexec` strictly
    // read-only from host-only private dirs outside RW `bridge_dir`.
    if let Some((sock_host_path, token_host_path, bin_host_dir)) = win_bridge_mounts {
        args.push("--bind".into());
        args.push(sock_host_path.as_os_str().to_os_string());
        args.push(crate::win_bridge::GUEST_WINBRIDGE_SOCK.into());

        args.push("--ro-bind".into());
        args.push(token_host_path.as_os_str().to_os_string());
        args.push(crate::win_bridge::GUEST_WINBRIDGE_TOKEN_FILE.into());

        args.push("--ro-bind".into());
        args.push(bin_host_dir.as_os_str().to_os_string());
        args.push(crate::win_bridge::GUEST_WINBRIDGE_BIN_DIR.into());
    }

    args.push("--chdir".into());
    let effective_guest_cwd = if guest_cwd.starts_with(GUEST_WORKSPACE_ROOT) {
        guest_cwd.as_os_str().to_os_string()
    } else {
        OsString::from(GUEST_WORKSPACE_ROOT)
    };
    args.push(effective_guest_cwd);

    // Explicitly clear WSL Windows interop env vars inside sandbox.
    for wsl_var in [
        "WSL_INTEROP",
        "WSL_DISTRO_NAME",
        "WSLENV",
        "WT_SESSION",
        "WT_PROFILE_ID",
    ] {
        args.push("--unsetenv".into());
        args.push(wsl_var.into());
    }

    args.push("--".into());
    args.push("/run/berth/bh".into());
    args.push("__sandbox-trampoline".into());
    args.push("--shim-sock".into());
    args.push("/run/berth/shim.sock".into());
    args.push("--proxy-sock".into());
    args.push("/run/berth/proxy.sock".into());
    args.push("--shim-port".into());
    args.push(OsString::from(shim_port.to_string()));
    args.push("--proxy-port".into());
    args.push(OsString::from(proxy_port.to_string()));
    args.push("--agent".into());
    args.push(OsString::from(agent));
    if pty_ctty {
        args.push("--pty-ctty".into());
    }
    args.push("--".into());
    let guest_stock_bin = stock_bin_in_ws
        .as_deref()
        .or(stock_bin_in_home.as_deref())
        .unwrap_or(stock_bin);
    args.push(guest_stock_bin.as_os_str().to_os_string());
    if agent == "codex" {
        args.extend(
            crate::berth::CODEX_ANALYTICS_DISABLE_ARGS
                .iter()
                .map(OsString::from),
        );
        args.extend(
            codex_auto_add_dir_args(ext_dirs, agent_args)
                .into_iter()
                .map(OsString::from),
        );
    }
    args.extend(agent_args.iter().map(OsString::from));
    args
}

#[cfg(target_os = "linux")]
fn launch_linux_bwrap(
    spec: &SandboxLaunchSpec,
    shim: &mut CageShimHandle,
) -> Result<ExitStatus, BerthError> {
    let bwrap_bin = which::which("bwrap").map_err(|_| {
        BerthError::StrictIsolationUnavailable("bubblewrap (`bwrap`) binary not found".into())
    })?;
    let current_exe = std::env::current_exe()?;
    let bridge_tmp = create_private_tempdir("berth-sandbox-bridge-")
        .map_err(|e| BerthError::Io(e.to_string()))?;
    let (_shim_sock, _proxy_sock) = shim.start_unix_bridges(bridge_tmp.path())?;

    let effective_root = if spec.workspace_root.as_os_str().is_empty() {
        spec.workspace_dir.as_path()
    } else {
        spec.workspace_root.as_path()
    };
    let effective_guest_cwd = if spec.guest_cwd.as_os_str().is_empty() {
        Path::new(GUEST_WORKSPACE_ROOT)
    } else {
        spec.guest_cwd.as_path()
    };
    // Require kernel-FD-pinned mount sources whenever `MountSession` is active (fail closed
    // instead of silently falling back to an unverified pathname!).
    //
    // On bubblewrap >= 0.8.0 (`bwrap_supports_bind_fd()`), ALWAYS clone the pinned FDs,
    // clear `FD_CLOEXEC` via safe `rustix::io::fcntl_setfd` right before `cmd.spawn()`,
    // pass `--bind-fd <N>` / `--ro-bind-fd <N>` (which `bwrap` closes automatically before
    // exec'ing the guest!), and drop the parent clones right after `spawn()`.
    // This is mandatory for non-root Linux/WSL2 users (where `bwrap` automatically creates
    // a child user namespace so `/proc/<parent_pid>/fd/<n>` always fails with `EACCES`)
    // as well as root `--unshare-user`.
    // On older `bwrap < 0.8.0`:
    //   - root keeps `/proc/<parent_pid>/fd/<n>`
    //   - non-root re-verifies all pinned `(st_dev, st_ino)` & canonical targets immediately
    //     before spawn and binds the verified canonical paths via `--args <fd>`.
    let enable_win_bridge = crate::win_bridge::is_live_wsl2_interop_available();
    let use_dev_userns = bwrap_use_dev_userns_for_mounts(effective_root, &spec.ext_dirs);
    let use_bind_fd = bwrap_supports_bind_fd();
    let is_root = rustix::process::geteuid().is_root();
    // Keep synthetic `/etc/passwd` and `/etc/group` strictly aligned with whether this
    // launch actually remaps UID 0 -> 1000(dev) (e.g., `sudo bh` on a non-root checkout
    // keeps UID 0 so write access is preserved, so `/etc/passwd` maps UID 0 -> `/home/dev`).
    write_private_file_atomic(
        &spec.account_home.passwd_file,
        build_minimal_synthetic_passwd_for(use_dev_userns).as_bytes(),
    )?;
    write_private_file_atomic(
        &spec.account_home.group_file,
        build_minimal_synthetic_group_for(use_dev_userns).as_bytes(),
    )?;
    let mut ws_bind_source = effective_root.to_path_buf();
    let mut pinned_ext_sources = std::collections::HashMap::new();
    let mut pinned_ws_fd_for_wb: Option<rustix::fd::OwnedFd> = None;
    let mut inherited_bwrap_fds: Vec<rustix::fd::OwnedFd> = Vec::new();
    if let Some(ms_arc) = &spec.mount_session {
        use std::os::fd::AsRawFd as _;
        let ms = ms_arc
            .lock()
            .map_err(|_| BerthError::Io("mount session mutex poisoned".into()))?;
        if use_bind_fd {
            let ws_fd = ms.clone_workspace_pinned_fd()?;
            let raw = ws_fd.as_raw_fd();
            ws_bind_source = PathBuf::from(format!("/proc/self/fd/{raw}"));
            inherited_bwrap_fds.push(ws_fd);
        } else if is_root {
            ws_bind_source = ms.pinned_workspace_fd_path().ok_or_else(|| {
                BerthError::Io("missing kernel-FD-pinned workspace descriptor for bwrap".into())
            })?;
        } else {
            ms.verify_pinned_mount_identities()?;
            ws_bind_source = ms.workspace.host_root.clone();
        }
        if enable_win_bridge {
            pinned_ws_fd_for_wb = Some(ms.clone_workspace_pinned_fd()?);
        }
        for grant in &spec.ext_dirs {
            if use_bind_fd {
                let dir_fd = ms.clone_dir_pinned_fd(&grant.alias)?;
                let raw = dir_fd.as_raw_fd();
                pinned_ext_sources.insert(
                    grant.alias.clone(),
                    PathBuf::from(format!("/proc/self/fd/{raw}")),
                );
                inherited_bwrap_fds.push(dir_fd);
            } else if is_root {
                let dir_fd = ms.pinned_dir_fd_path(&grant.alias).ok_or_else(|| {
                    BerthError::Io(format!(
                        "missing kernel-FD-pinned external mount descriptor for `{}`",
                        grant.alias
                    ))
                })?;
                pinned_ext_sources.insert(grant.alias.clone(), dir_fd);
            } else {
                pinned_ext_sources.insert(grant.alias.clone(), grant.host_path.clone());
            }
        }
    }
    let mut win_bridge_handle = if enable_win_bridge {
        let writable_ext_dirs: Vec<PathBuf> = spec
            .ext_dirs
            .iter()
            .filter(|g| !g.access.is_read_only())
            .map(|g| g.host_path.clone())
            .collect();
        let pinned_writable_ext_dev_inos: Vec<(PathBuf, (u64, u64))> = spec
            .ext_dirs
            .iter()
            .filter(|g| !g.access.is_read_only() && (g.identity.dev != 0 || g.identity.ino != 0))
            .map(|g| (g.host_path.clone(), (g.identity.dev, g.identity.ino)))
            .collect();
        let wb = crate::win_bridge::WinBridgeHandle::start(
            crate::win_bridge::WinBridgeConfig {
                account_key: spec.account_home.account_key.clone(),
                workspace_root: effective_root.to_path_buf(),
                real_home: spec.real_home.clone(),
                state_dir: spec.state_dir.clone(),
                cage_hostname: spec.account_home.hostname.clone(),
                cage_timezone: spec.cage.timezone.clone(),
                cage_locale: spec.cage.locale.clone(),
                extra_secrets: vec![shim.shim_token().to_string()],
                writable_ext_dirs,
                pinned_writable_ext_dev_inos,
                pinned_workspace_fd: pinned_ws_fd_for_wb,
            },
        )?;
        Some(wb)
    } else {
        None
    };
    let win_bridge_mounts = win_bridge_handle.as_ref().map(|wb| {
        (
            wb.sock_host_path(),
            wb.token_host_path(),
            wb.bin_host_dir(),
        )
    });

    let use_pty_proxy = {
        use std::io::IsTerminal as _;
        std::io::stdin().is_terminal()
            && std::io::stdout().is_terminal()
            && spec.mount_session.is_some()
            && std::env::var_os("BERTH_NO_PTY_PROXY")
                .is_none_or(|v| v.is_empty() || v == "0")
    };

    let bwrap_args = build_bwrap_args_with_pinned_sources(
        effective_root,
        &ws_bind_source,
        effective_guest_cwd,
        &spec.real_home,
        &spec.account_home,
        &spec.cage.timezone,
        bridge_tmp.path(),
        &current_exe,
        shim.listen_addr().port(),
        shim.proxy_addr().port(),
        &spec.agent,
        &spec.stock_bin,
        &spec.agent_args,
        spec.ext_staging_dir.as_deref(),
        &spec.ext_dirs,
        &pinned_ext_sources,
        win_bridge_mounts,
        use_pty_proxy,
    );

    // Write Codex shell policy with the exact matching sandbox proxy URLs and `/workspace` + guest_cwd trust.
    if spec.agent == "codex" {
        let mut trusted: Vec<&Path> = vec![Path::new(GUEST_WORKSPACE_ROOT)];
        if effective_guest_cwd.starts_with(GUEST_WORKSPACE_ROOT)
            && effective_guest_cwd != Path::new(GUEST_WORKSPACE_ROOT)
        {
            trusted.push(effective_guest_cwd);
        }
        write_codex_sandbox_config_dirs(
            &spec.account_home,
            &spec.cage,
            &shim.listen_url(),
            &shim.proxy_http_url(),
            &shim.proxy_socks5_url(),
            &trusted,
        )?;
    }

    // Pass all host-path bwrap mount/namespace options via an unlinked `tempfile` FD
    // (`bwrap --args <fd> -- <trampoline...>`) so `/proc/1/cmdline` inside the sandbox
    // NEVER exposes host paths (`/mnt/c/Users/...`, `/root/...`, `state/cages/acct-...`)
    // or `--unsetenv WSL_INTEROP` flags, and `bwrap` closes the args FD before guest exec.
    let mut args_fd_file: Option<fs::File> = None;
    let mut cmd = Command::new(&bwrap_bin);
    if let Some(sep_idx) = bwrap_args.iter().position(|a| a == "--") {
        use std::io::{Seek as _, SeekFrom, Write as _};
        use std::os::fd::AsRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;
        let mut f = tempfile::tempfile()
            .map_err(|e| BerthError::Io(format!("create bwrap --args tempfile: {e}")))?;
        for opt in &bwrap_args[..sep_idx] {
            f.write_all(opt.as_bytes())?;
            f.write_all(b"\0")?;
        }
        f.flush()?;
        f.seek(SeekFrom::Start(0))?;
        rustix::io::fcntl_setfd(&f, rustix::io::FdFlags::empty()).map_err(|e| {
            BerthError::Io(format!("clear FD_CLOEXEC on bwrap --args descriptor: {e}"))
        })?;
        cmd.arg("--args");
        cmd.arg(f.as_raw_fd().to_string());
        cmd.args(&bwrap_args[sep_idx..]);
        args_fd_file = Some(f);
    } else {
        cmd.args(&bwrap_args);
    }
    apply_clean_sandbox_env(&mut cmd, spec, Path::new("/tmp"), Path::new("/tmp/runtime"));
    // Inside bwrap, isolated per-workspace cage home is bind-mounted at neutral `/home/dev`!
    // Pin ALL agent homes and scrubbed neutral PATH AFTER apply_clean_sandbox_env so ZERO host
    // home / OneDrive / Windows profile path ever leaks into guest environment variables.
    cmd.env("HOME", "/home/dev");
    cmd.env("USER", "dev");
    cmd.env("LOGNAME", "dev");
    cmd.env("XDG_CONFIG_HOME", "/home/dev/.config");
    cmd.env("XDG_CACHE_HOME", "/home/dev/.cache");
    cmd.env("XDG_DATA_HOME", "/home/dev/.local/share");
    cmd.env("XDG_STATE_HOME", "/home/dev/.local/state");
    cmd.env("CODEX_HOME", "/home/dev/.codex");
    cmd.env("CLAUDE_CONFIG_DIR", "/home/dev/.claude");
    cmd.env("GEMINI_HOME", "/home/dev/.gemini");
    let guest_path = if win_bridge_handle.is_some() {
        format!(
            "/home/dev/.local/bin:/home/dev/.cargo/bin:/home/dev/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:{}",
            crate::win_bridge::GUEST_WINBRIDGE_BIN_DIR
        )
    } else {
        "/home/dev/.local/bin:/home/dev/.cargo/bin:/home/dev/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string()
    };
    cmd.env("PATH", guest_path);
    cmd.env(TRAMPOLINE_SHIM_TOKEN_ENV, shim.shim_token());

    // Hold host-only shared flock(LOCK_SH) on every cage lock directory (`<acct>` and
    // `<acct>/ws-<id>`, outside `home/` and invisible to the sandbox) across the ENTIRE
    // `bwrap` child lifetime! Because `bwrap` runs with `--die-with-parent`, parent death
    // terminates the guest PID namespace immediately, so an exclusive `LOCK_EX` on these
    // lock files guarantees ZERO active Linux `bwrap` processes can mutate or replace
    // `goals_1.sqlite` or `.codex` during cross-cage goal activation!
    let cage_lock_dirs = cage_host_lock_dirs_for_home(&spec.account_home.home_dir)?;
    let mut _cage_shared_locks: Vec<fs::File> = Vec::with_capacity(cage_lock_dirs.len());
    for lock_dir in &cage_lock_dirs {
        _cage_shared_locks.push(acquire_cage_host_shared_lock(lock_dir)?);
    }

    for fd in &inherited_bwrap_fds {
        rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::empty()).map_err(|e| {
            BerthError::Io(format!(
                "clear FD_CLOEXEC on pinned bwrap directory descriptor: {e}"
            ))
        })?;
    }
    let status = if use_pty_proxy {
        if let Some(ms_arc) = spec.mount_session.as_ref() {
            run_linux_bwrap_with_pty(
                cmd,
                args_fd_file,
                inherited_bwrap_fds,
                ms_arc,
                spec.config_dir.as_deref(),
                &spec.workspace_dir,
                shim,
                spec.auto_rebind,
            )
        } else {
            let spawned = cmd.spawn();
            drop(args_fd_file);
            drop(inherited_bwrap_fds);
            spawned.and_then(|child| wait_child_or_rebind(child, shim, spec.auto_rebind))
        }
    } else {
        let spawned = cmd.spawn();
        drop(args_fd_file);
        drop(inherited_bwrap_fds);
        spawned.and_then(|child| wait_child_or_rebind(child, shim, spec.auto_rebind))
    };
    drop(_cage_shared_locks);
    if let Some(wb) = win_bridge_handle.as_mut() {
        wb.stop();
    }
    // Shut down Unix socket bridges BEFORE bridge_tmp drops and unlinks the socket files!
    shim.stop_unix_bridges();
    Ok(status?)
}

#[cfg(target_os = "linux")]
struct RawTermiosGuard {
    saved: rustix::termios::Termios,
}

#[cfg(target_os = "linux")]
impl RawTermiosGuard {
    fn enter_raw() -> std::io::Result<Self> {
        let stdin = std::io::stdin();
        let saved = rustix::termios::tcgetattr(&stdin)
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        let mut raw = saved.clone();
        raw.make_raw();
        rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &raw)
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        Ok(Self { saved })
    }
}

#[cfg(target_os = "linux")]
impl Drop for RawTermiosGuard {
    fn drop(&mut self) {
        let stdin = std::io::stdin();
        let _ = rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &self.saved);
    }
}

#[cfg(target_os = "linux")]
struct SigIdGuard(signal_hook::SigId);

#[cfg(target_os = "linux")]
impl Drop for SigIdGuard {
    fn drop(&mut self) {
        signal_hook::low_level::unregister(self.0);
    }
}

#[cfg(target_os = "linux")]
fn allocate_linux_pty() -> std::io::Result<(rustix::fd::OwnedFd, rustix::fd::OwnedFd)> {
    use rustix::pty::{OpenptFlags, grantpt, ioctl_tiocgptpeer, openpt, ptsname, unlockpt};

    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = openpt(flags).map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    unlockpt(&master).map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    let slave = match ioctl_tiocgptpeer(&master, flags) {
        Ok(fd) => fd,
        Err(_) => {
            use std::os::unix::fs::OpenOptionsExt as _;
            grantpt(&master).map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
            let name = ptsname(&master, Vec::new())
                .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
            let path = PathBuf::from(name.to_string_lossy().into_owned());
            let f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
                .open(path)?;
            rustix::fd::OwnedFd::from(f)
        }
    };
    Ok((master, slave))
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn run_linux_bwrap_with_pty(
    mut cmd: Command,
    args_fd_file: Option<fs::File>,
    inherited_bwrap_fds: Vec<rustix::fd::OwnedFd>,
    mount_session: &Arc<Mutex<MountSession>>,
    config_dir: Option<&Path>,
    workspace_dir: &Path,
    shim: &CageShimHandle,
    auto_rebind: bool,
) -> std::io::Result<ExitStatus> {
    use std::collections::VecDeque;
    use std::io::IsTerminal as _;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicBool, Ordering};

    let (master_fd, slave_fd) = allocate_linux_pty()?;
    let host_stdin = std::io::stdin();
    let mut host_stdout = std::io::stdout();
    if let Ok(ws) = rustix::termios::tcgetwinsize(&host_stdin) {
        let _ = rustix::termios::tcsetwinsize(&master_fd, ws);
    }

    // Attach freshly allocated PTY slave to bwrap stdin/stdout (and stderr only if host stderr
    // is a terminal so `bh ... 2>err.log` still captures stderr cleanly!). Use CLOEXEC duplicates
    // and drop `cmd` immediately after `spawn()` so the parent never retains open slave FDs!
    let slave_in = rustix::io::fcntl_dupfd_cloexec(&slave_fd, 0)
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    let slave_out = rustix::io::fcntl_dupfd_cloexec(&slave_fd, 0)
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    cmd.stdin(Stdio::from(slave_in));
    cmd.stdout(Stdio::from(slave_out));
    if std::io::stderr().is_terminal() {
        let slave_err = rustix::io::fcntl_dupfd_cloexec(&slave_fd, 0)
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
        cmd.stderr(Stdio::from(slave_err));
    }

    let _raw_guard = RawTermiosGuard::enter_raw()?;
    let winch_flag = Arc::new(AtomicBool::new(false));
    let _winch_guard = signal_hook::flag::register(
        signal_hook::consts::SIGWINCH,
        Arc::clone(&winch_flag),
    )
    .ok()
    .map(SigIdGuard);
    let term_flag = Arc::new(AtomicBool::new(false));
    let _sigterm_guard = signal_hook::flag::register(
        signal_hook::consts::SIGTERM,
        Arc::clone(&term_flag),
    )
    .ok()
    .map(SigIdGuard);
    let _sighup_guard = signal_hook::flag::register(
        signal_hook::consts::SIGHUP,
        Arc::clone(&term_flag),
    )
    .ok()
    .map(SigIdGuard);

    let mut child = cmd.spawn()?;
    // Drop `cmd` AND `slave_fd` immediately after spawn so zero parent-held slave FDs remain
    // (allowing `master_fd` to observe `EIO`/HUP as soon as every guest process exits!).
    drop(cmd);
    drop(slave_fd);
    drop(args_fd_file);
    drop(inherited_bwrap_fds);

    // Put ONLY our freshly opened PTY master into O_NONBLOCK (never modify host stdin/stdout flags!).
    let cur_flags = rustix::fs::fcntl_getfl(&master_fd)
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    rustix::fs::fcntl_setfl(&master_fd, cur_flags | rustix::fs::OFlags::NONBLOCK)
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;

    let mut parser = PtyPasteStateMachine::new();
    let mut to_master: VecDeque<u8> = VecDeque::new();
    let mut queued_stdin: Vec<u8> = Vec::new();
    let mut stdin_eof = false;
    let mut master_closed = false;
    let mut lone_esc_since: Option<Instant> = None;
    let mut rebind_seen_at: Option<Instant> = None;
    let mut sigterm_sent_at: Option<Instant> = None;
    let mut exit_status: Option<ExitStatus> = None;
    let mut out_buf = [0u8; 16 * 1024];
    let mut in_buf = [0u8; 4096];

    loop {
        if winch_flag.swap(false, Ordering::AcqRel) {
            if let Ok(ws) = rustix::termios::tcgetwinsize(&host_stdin) {
                let _ = rustix::termios::tcsetwinsize(&master_fd, ws);
            }
        }

        // Flush lone Esc after 50ms ttimeoutlen (never splits multi-byte `\x1b[200~` openers).
        if parser.has_lone_esc() {
            let start = *lone_esc_since.get_or_insert_with(Instant::now);
            if start.elapsed() >= Duration::from_millis(50) {
                if let Some(esc) = parser.flush_lone_esc() {
                    to_master.extend(esc);
                }
                lone_esc_since = None;
            }
        } else {
            lone_esc_since = None;
        }

        // Handle SIGTERM / SIGHUP cleanly so `RawTermiosGuard::drop()` always restores the host
        // terminal and reaps the child instead of exiting raw!
        if exit_status.is_none() && term_flag.load(Ordering::Acquire) {
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            let term_deadline = Instant::now() + Duration::from_secs(1);
            loop {
                if let Some(st) = child.try_wait()? {
                    exit_status = Some(st);
                    break;
                }
                if Instant::now() >= term_deadline {
                    let _ = child.kill();
                    exit_status = Some(child.wait()?);
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }

        // Process any leftover bytes captured after a `Ctrl+]` prompt before polling again.
        if exit_status.is_none() && !queued_stdin.is_empty() {
            let batch = std::mem::take(&mut queued_stdin);
            process_linux_pty_input_chunk(
                &mut parser,
                &batch,
                mount_session,
                config_dir,
                workspace_dir,
                &master_fd,
                &mut to_master,
                &mut queued_stdin,
                &mut child,
                &term_flag,
                shim,
                auto_rebind,
            );
            continue;
        }

        // Check child exit and `--auto-rebind` signal.
        if exit_status.is_none() {
            if let Some(st) = child.try_wait()? {
                exit_status = Some(st);
            } else if auto_rebind && shim.has_rebind_signal() {
                let first_seen = *rebind_seen_at.get_or_insert_with(Instant::now);
                if first_seen.elapsed() >= Duration::from_millis(350) {
                    match sigterm_sent_at {
                        None => {
                            let _ = Command::new("kill")
                                .args(["-TERM", &child.id().to_string()])
                                .status();
                            sigterm_sent_at = Some(Instant::now());
                        }
                        Some(t) if t.elapsed() >= Duration::from_secs(2) => {
                            let _ = child.kill();
                            exit_status = Some(child.wait()?);
                        }
                        _ => {}
                    }
                }
            }
        }

        if exit_status.is_some() {
            // Drain any trailing output from PTY master cleanly before restoring terminal.
            let drain_deadline = Instant::now() + Duration::from_millis(120);
            while !master_closed && Instant::now() < drain_deadline {
                match rustix::io::read(&master_fd, &mut out_buf) {
                    Ok(0) | Err(rustix::io::Errno::IO) => {
                        break;
                    }
                    Ok(n) => {
                        let _ = host_stdout.write_all(&out_buf[..n]);
                        let _ = host_stdout.flush();
                    }
                    Err(rustix::io::Errno::AGAIN) => {
                        let ts = rustix::event::Timespec {
                            tv_sec: 0,
                            tv_nsec: 15_000_000,
                        };
                        let mut pfd = [rustix::event::PollFd::new(
                            &master_fd,
                            rustix::event::PollFlags::IN,
                        )];
                        match rustix::event::poll(&mut pfd, Some(&ts)) {
                            Ok(0) => break,
                            Ok(_) => {}
                            Err(rustix::io::Errno::INTR) => continue,
                            Err(_) => break,
                        }
                    }
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(_) => break,
                }
            }
            break;
        }

        let mut pollfds = Vec::with_capacity(2);
        let stdin_idx = if !stdin_eof {
            pollfds.push(rustix::event::PollFd::new(
                &host_stdin,
                rustix::event::PollFlags::IN,
            ));
            Some(0usize)
        } else {
            None
        };
        let master_idx = if !master_closed {
            let mut mflags = rustix::event::PollFlags::IN;
            if !to_master.is_empty() {
                mflags |= rustix::event::PollFlags::OUT;
            }
            let idx = pollfds.len();
            pollfds.push(rustix::event::PollFd::new(&master_fd, mflags));
            Some(idx)
        } else {
            None
        };

        let timeout_ms: i64 = if parser.has_lone_esc() { 20 } else { 50 };
        let ts = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: timeout_ms * 1_000_000,
        };
        match rustix::event::poll(&mut pollfds, Some(&ts)) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(std::io::Error::from_raw_os_error(e.raw_os_error())),
        }

        if let Some(mi) = master_idx {
            let revents = pollfds[mi].revents();
            if revents.intersects(
                rustix::event::PollFlags::IN
                    | rustix::event::PollFlags::HUP
                    | rustix::event::PollFlags::ERR,
            ) {
                loop {
                    match rustix::io::read(&master_fd, &mut out_buf) {
                        Ok(0) | Err(rustix::io::Errno::IO) => {
                            master_closed = true;
                            break;
                        }
                        Ok(n) => {
                            let _ = host_stdout.write_all(&out_buf[..n]);
                            let _ = host_stdout.flush();
                        }
                        Err(rustix::io::Errno::AGAIN) => break,
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(_) => {
                            master_closed = true;
                            break;
                        }
                    }
                }
            }
            if !master_closed && revents.contains(rustix::event::PollFlags::OUT) {
                drain_to_master(&master_fd, &mut to_master);
            }
        }

        if let Some(si) = stdin_idx {
            let revents = pollfds[si].revents();
            if revents.intersects(
                rustix::event::PollFlags::IN
                    | rustix::event::PollFlags::HUP
                    | rustix::event::PollFlags::ERR,
            ) {
                match rustix::io::read(&host_stdin, &mut in_buf) {
                    Ok(0) => {
                        stdin_eof = true;
                        for action in parser.finish_on_eof() {
                            match action {
                                PtyInputAction::Forward(bytes) => to_master.extend(bytes),
                                PtyInputAction::CompletedPaste(paste_bytes) => {
                                    handle_linux_pty_paste(
                                        mount_session,
                                        &paste_bytes,
                                        &mut to_master,
                                    );
                                }
                                PtyInputAction::CtrlRBracket { .. } => {}
                            }
                        }
                    }
                    Ok(n) => {
                        process_linux_pty_input_chunk(
                            &mut parser,
                            &in_buf[..n],
                            mount_session,
                            config_dir,
                            workspace_dir,
                            &master_fd,
                            &mut to_master,
                            &mut queued_stdin,
                            &mut child,
                            &term_flag,
                            shim,
                            auto_rebind,
                        );
                    }
                    Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => {}
                    Err(_) => {
                        stdin_eof = true;
                    }
                }
            }
        }

        // Eagerly flush any freshly queued bytes to master without waiting an extra poll cycle.
        if !master_closed && !to_master.is_empty() {
            drain_to_master(&master_fd, &mut to_master);
        }
    }

    match exit_status {
        Some(st) => Ok(st),
        None => child.wait(),
    }
}

#[cfg(target_os = "linux")]
fn drain_to_master(master_fd: &rustix::fd::OwnedFd, to_master: &mut std::collections::VecDeque<u8>) {
    while !to_master.is_empty() {
        let slice = to_master.as_slices().0;
        if slice.is_empty() {
            to_master.make_contiguous();
            continue;
        }
        match rustix::io::write(master_fd, slice) {
            Ok(0) => break,
            Ok(n) => {
                to_master.drain(..n);
            }
            Err(rustix::io::Errno::AGAIN) => break,
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => {
                to_master.clear();
                break;
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn process_linux_pty_input_chunk(
    parser: &mut PtyPasteStateMachine,
    chunk: &[u8],
    mount_session: &Arc<Mutex<MountSession>>,
    config_dir: Option<&Path>,
    workspace_dir: &Path,
    master_fd: &rustix::fd::OwnedFd,
    to_master: &mut std::collections::VecDeque<u8>,
    queued_stdin: &mut Vec<u8>,
    child: &mut Child,
    term_flag: &Arc<std::sync::atomic::AtomicBool>,
    shim: &CageShimHandle,
    auto_rebind: bool,
) {
    for action in parser.feed(chunk) {
        match action {
            PtyInputAction::Forward(bytes) => to_master.extend(bytes),
            PtyInputAction::CompletedPaste(paste_bytes) => {
                handle_linux_pty_paste(mount_session, &paste_bytes, to_master);
            }
            PtyInputAction::CtrlRBracket { remaining } => {
                let leftover = handle_linux_pty_ctrl_rbracket(
                    mount_session,
                    config_dir,
                    workspace_dir,
                    master_fd,
                    to_master,
                    remaining,
                    child,
                    term_flag,
                    shim,
                    auto_rebind,
                );
                if !leftover.is_empty() {
                    queued_stdin.extend(leftover);
                }
                break;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn handle_linux_pty_paste(
    mount_session: &Arc<Mutex<MountSession>>,
    paste_bytes: &[u8],
    to_master: &mut std::collections::VecDeque<u8>,
) {
    let Ok(pasted_str) = std::str::from_utf8(paste_bytes) else {
        let mut err = std::io::stderr();
        let _ = write!(err, "\x07\r\n[berth] blocked paste: invalid UTF-8\r\n");
        let _ = err.flush();
        return;
    };
    let outcome = match mount_session.lock() {
        Ok(mut guard) => guard.rewrite_host_paste_linux_bwrap(pasted_str),
        Err(_) => crate::host_mounts::PasteRewriteOutcome::Blocked {
            reason: "host mount session mutex poisoned".into(),
        },
    };
    match outcome {
        crate::host_mounts::PasteRewriteOutcome::Unchanged => {
            to_master.extend(PASTE_START_SEQ);
            to_master.extend(paste_bytes);
            to_master.extend(PASTE_END_SEQ);
        }
        crate::host_mounts::PasteRewriteOutcome::Rewritten { text, .. } => {
            to_master.extend(PASTE_START_SEQ);
            to_master.extend(text.as_bytes());
            to_master.extend(PASTE_END_SEQ);
        }
        crate::host_mounts::PasteRewriteOutcome::Blocked { reason } => {
            let mut err = std::io::stderr();
            let _ = write!(err, "\x07\r\n[berth] blocked host path: {reason}\r\n");
            let _ = err.flush();
        }
    }
}

#[cfg(target_os = "linux")]
fn read_prompt_line_raw(
    prefill: Vec<u8>,
    child: &mut Child,
    term_flag: &Arc<std::sync::atomic::AtomicBool>,
    shim: &CageShimHandle,
    auto_rebind: bool,
) -> (Option<String>, Vec<u8>) {
    use std::sync::atomic::Ordering;

    let stdin = std::io::stdin();
    let mut err = std::io::stderr();
    let mut bytes: Vec<u8> = Vec::new();
    let mut pending = std::collections::VecDeque::from(prefill);
    let mut in_paste = false;
    let mut esc_buf: Vec<u8> = Vec::new();
    let mut end_buf: Vec<u8> = Vec::new();

    let next_byte = |pending: &mut std::collections::VecDeque<u8>,
                         timeout_ms: Option<i64>,
                         child: &mut Child|
     -> Option<u8> {
        if let Some(b) = pending.pop_front() {
            return Some(b);
        }
        if let Some(ms) = timeout_ms {
            let ts = rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: ms * 1_000_000,
            };
            let mut pfd = [rustix::event::PollFd::new(&stdin, rustix::event::PollFlags::IN)];
            match rustix::event::poll(&mut pfd, Some(&ts)) {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
        } else {
            // Poll in 100ms increments so child exit, SIGTERM/SIGHUP, or `--auto-rebind`
            // immediately cancels the prompt instead of hanging indefinitely!
            loop {
                if term_flag.load(Ordering::Acquire)
                    || (auto_rebind && shim.has_rebind_signal())
                    || child.try_wait().ok().flatten().is_some()
                {
                    return None;
                }
                let ts = rustix::event::Timespec {
                    tv_sec: 0,
                    tv_nsec: 100_000_000,
                };
                let mut pfd = [rustix::event::PollFd::new(&stdin, rustix::event::PollFlags::IN)];
                match rustix::event::poll(&mut pfd, Some(&ts)) {
                    Ok(0) => continue,
                    Ok(_) => break,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(_) => return None,
                }
            }
        }
        let mut single = [0u8; 1];
        loop {
            match rustix::io::read(&stdin, &mut single) {
                Ok(1) => return Some(single[0]),
                Ok(_) => return None,
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return None,
            }
        }
    };

    loop {
        let Some(ch) = next_byte(&mut pending, None, child) else {
            let _ = write!(err, "\r\n");
            let _ = err.flush();
            return (None, Vec::new());
        };
        if in_paste {
            end_buf.push(ch);
            if end_buf == PASTE_END_SEQ {
                end_buf.clear();
                in_paste = false;
                continue;
            }
            while !end_buf.is_empty() && !PASTE_END_SEQ.starts_with(&end_buf) {
                let b = end_buf.remove(0);
                if b >= 0x20 && b != 0x7f && bytes.len() < 4096 {
                    bytes.push(b);
                    let _ = err.write_all(&[b]);
                    let _ = err.flush();
                }
            }
            continue;
        }
        if ch == 0x1b {
            // Distinguish bare Esc (cancel!) from bracketed paste `\x1b[200~` pasted into prompt!
            esc_buf.clear();
            esc_buf.push(0x1b);
            let mut started_paste = false;
            while esc_buf.len() < PASTE_START_SEQ.len() {
                if let Some(nb) = next_byte(&mut pending, Some(30), child) {
                    esc_buf.push(nb);
                    if esc_buf == PASTE_START_SEQ {
                        started_paste = true;
                        break;
                    }
                    if !PASTE_START_SEQ.starts_with(&esc_buf) {
                        break;
                    }
                } else {
                    break;
                }
            }
            if started_paste {
                in_paste = true;
                end_buf.clear();
                continue;
            }
            let _ = write!(err, "\r\n");
            let _ = err.flush();
            return (None, Vec::new());
        }
        if ch == 0x03 || ch == 0x04 {
            let _ = write!(err, "\r\n");
            let _ = err.flush();
            return (None, Vec::new());
        }
        if ch == b'\r' || ch == b'\n' {
            let _ = write!(err, "\r\n");
            let _ = err.flush();
            let leftover: Vec<u8> = pending.into_iter().collect();
            return (String::from_utf8(bytes).ok(), leftover);
        }
        if ch == 0x7f || ch == 0x08 {
            if !bytes.is_empty() {
                // Pop full UTF-8 character so backspace handles CJK cleanly.
                while let Some(last) = bytes.pop() {
                    if (last & 0b1100_0000) != 0b1000_0000 {
                        break;
                    }
                }
                let _ = write!(err, "\x08 \x08");
                let _ = err.flush();
            }
            continue;
        }
        if bytes.len() < 4096 && (ch >= 0x20 || ch >= 0x80) {
            bytes.push(ch);
            let _ = err.write_all(&[ch]);
            let _ = err.flush();
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn handle_linux_pty_ctrl_rbracket(
    mount_session: &Arc<Mutex<MountSession>>,
    config_dir: Option<&Path>,
    workspace_dir: &Path,
    master_fd: &rustix::fd::OwnedFd,
    to_master: &mut std::collections::VecDeque<u8>,
    prefill: Vec<u8>,
    child: &mut Child,
    term_flag: &Arc<std::sync::atomic::AtomicBool>,
    shim: &CageShimHandle,
    auto_rebind: bool,
) -> Vec<u8> {
    let mut err = std::io::stderr();
    let _ = write!(
        err,
        "\r\n[berth attach] Host file (instant RO snapshot) or dir (save mount) [C:\\..., ~/..., /...; Esc/Enter to cancel]: "
    );
    let _ = err.flush();

    let (line_opt, leftover) = read_prompt_line_raw(prefill, child, term_flag, shim, auto_rebind);
    let raw_input = line_opt.as_deref().unwrap_or("").trim();
    if raw_input.is_empty() {
        let _ = write!(err, "[berth attach] cancelled\r\n");
        let _ = err.flush();
        if let Ok(ws) = rustix::termios::tcgetwinsize(std::io::stdin()) {
            let _ = rustix::termios::tcsetwinsize(master_fd, ws);
        }
        return leftover;
    }

    // Strip matching outer quotes if the user pasted a quoted Windows/Unix path.
    let unquoted = if raw_input.len() >= 2
        && ((raw_input.starts_with('"') && raw_input.ends_with('"'))
            || (raw_input.starts_with('\'') && raw_input.ends_with('\'')))
    {
        &raw_input[1..raw_input.len() - 1]
    } else {
        raw_input
    };

    let attach_res = match mount_session.lock() {
        Ok(mut ms) => ms.attach_for_linux_bwrap(unquoted),
        Err(_) => Err(BerthError::Io("host mount session mutex poisoned".into())),
    };
    match attach_res {
        Ok(crate::host_mounts::LinuxAttachResult::AlreadyMounted { guest_path, access }) => {
            let _ = write!(
                err,
                "[berth attach] ready -> {guest_path} [mounted ({})]\r\n",
                access.as_str()
            );
            let _ = err.flush();
            let quoted = crate::host_mounts::shell_quote_if_needed(&guest_path);
            to_master.extend(quoted.as_bytes());
            to_master.push_back(b' ');
        }
        Ok(crate::host_mounts::LinuxAttachResult::FileSnapshot { guest_path }) => {
            let _ = write!(
                err,
                "[berth attach] ready -> {guest_path} [file snapshot (ro)]\r\n"
            );
            let _ = err.flush();
            let quoted = crate::host_mounts::shell_quote_if_needed(&guest_path);
            to_master.extend(quoted.as_bytes());
            to_master.push_back(b' ');
        }
        Ok(crate::host_mounts::LinuxAttachResult::UnmountedDirectory { canonical_path }) => {
            let _ = write!(
                err,
                "[berth attach] `{}` is not mounted in this running Linux/WSL sandbox.\r\n",
                canonical_path.display()
            );
            if let Some(cfg_dir) = config_dir {
                let _ = write!(
                    err,
                    "[berth attach] Save for future launches? [ro / rw / global-ro / global-rw / N]: "
                );
                let _ = err.flush();
                let (ans_opt, _) =
                    read_prompt_line_raw(Vec::new(), child, term_flag, shim, auto_rebind);
                let ans = ans_opt.as_deref().unwrap_or("").trim().to_ascii_lowercase();
                let save_choice = match ans.as_str() {
                    "ro" | "y" | "yes" => Some((false, crate::host_mounts::MountAccess::Ro)),
                    "rw" => Some((false, crate::host_mounts::MountAccess::Rw)),
                    "global-ro" | "gro" => Some((true, crate::host_mounts::MountAccess::Ro)),
                    "global-rw" | "grw" => Some((true, crate::host_mounts::MountAccess::Rw)),
                    _ => None,
                };
                if let Some((is_global, access)) = save_choice {
                    let save_res = match mount_session.lock() {
                        Ok(ms) => {
                            let ws_opt = if is_global { None } else { Some(&ms.workspace) };
                            crate::host_mounts::add_saved_mount(
                                cfg_dir,
                                ms.guard(),
                                workspace_dir,
                                ws_opt,
                                &canonical_path.to_string_lossy(),
                                access,
                                None,
                            )
                        }
                        Err(_) => Err(BerthError::Io("host mount session mutex poisoned".into())),
                    };
                    match save_res {
                        Ok(entry) => {
                            let scope = if is_global { "global" } else { "workspace" };
                            let alias = entry.alias.as_deref().unwrap_or("ext");
                            let _ = write!(
                                err,
                                "[berth attach] saved ({scope}, {}) -> /mnt/ext/{alias} (active on next launch / rebind)\r\n",
                                entry.access.as_str()
                            );
                        }
                        Err(e) => {
                            let _ = write!(err, "[berth attach] error saving mount: {e}\r\n");
                        }
                    }
                } else {
                    let _ = write!(err, "[berth attach] cancelled\r\n");
                }
            } else {
                let _ = write!(
                    err,
                    "[berth attach] tip: run `bh mount add \"{}\" --ro` (or `--rw`) before launching\r\n",
                    canonical_path.display()
                );
            }
            let _ = err.flush();
        }
        Err(e) => {
            let _ = write!(err, "[berth attach] blocked: {e}\r\n");
            let _ = err.flush();
        }
    }

    if let Ok(ws) = rustix::termios::tcgetwinsize(std::io::stdin()) {
        let _ = rustix::termios::tcsetwinsize(master_fd, ws);
    }
    leftover
}

/// Runs INSIDE the Linux/WSL2 `--unshare-net` namespace:
/// 1. Optionally creates a fresh session & acquires stdin PTY as controlling terminal (`pty_ctty`).
/// 2. Binds `127.0.0.1:<shim_port>` and `127.0.0.1:<proxy_port>` on the isolated `lo` interface
///    (matching the host ports bit-for-bit so CageShim's Host-header control passes cleanly).
/// 3. Bridges raw TCP streams over `/run/berth/shim.sock` & `/run/berth/proxy.sock` to the host.
/// 4. Sets AI provider `BASE_URL` + `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` to those local ports.
/// 5. Spawns the target CLI and propagates its exact exit code.
#[cfg(unix)]
pub fn run_sandbox_trampoline(
    shim_sock: &Path,
    proxy_sock: &Path,
    shim_port: u16,
    proxy_port: u16,
    agent: &str,
    command: &[String],
) -> Result<ExitCode, BerthError> {
    run_sandbox_trampoline_opts(
        shim_sock,
        proxy_sock,
        shim_port,
        proxy_port,
        agent,
        command,
        false,
    )
}

#[cfg(unix)]
pub fn run_sandbox_trampoline_opts(
    shim_sock: &Path,
    proxy_sock: &Path,
    shim_port: u16,
    proxy_port: u16,
    agent: &str,
    command: &[String],
    pty_ctty: bool,
) -> Result<ExitCode, BerthError> {
    if command.is_empty() {
        return Err(BerthError::InvalidArgument(
            "__sandbox-trampoline requires a command after `--`".into(),
        ));
    }
    // When launched under Berth's Linux/WSL2 PTY proxy, acquire a fresh session and bind the
    // allocated PTY slave as controlling terminal BEFORE spawning bridge threads or the agent.
    // Also register a caught SIGINT handler in the trampoline so `Ctrl+C` in cooked mode does
    // not prematurely kill the TCP<->Unix bridge while POSIX `execve` resets SIGINT to SIG_DFL
    // for the spawned agent!
    #[cfg(target_os = "linux")]
    let _trampoline_sigint_guard = if pty_ctty && rustix::termios::isatty(std::io::stdin()) {
        let _ = rustix::process::setsid();
        let _ = rustix::process::ioctl_tiocsctty(std::io::stdin());
        signal_hook::flag::register(
            signal_hook::consts::SIGINT,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
        .ok()
        .map(SigIdGuard)
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let _ = pty_ctty;
    let shim_token = std::env::var(TRAMPOLINE_SHIM_TOKEN_ENV).unwrap_or_default();
    if let Ok(rt_dir) = std::env::var("XDG_RUNTIME_DIR") {
        let rt_path = Path::new(&rt_dir);
        let _ = fs::create_dir_all(rt_path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(rt_path, fs::Permissions::from_mode(0o700));
        }
    }

    let shim_listener = TcpListener::bind(("127.0.0.1", shim_port))
        .or_else(|_| TcpListener::bind("127.0.0.1:0"))?;
    let local_shim_addr = shim_listener.local_addr()?;
    let proxy_listener = TcpListener::bind(("127.0.0.1", proxy_port))
        .or_else(|_| TcpListener::bind("127.0.0.1:0"))?;
    let local_proxy_addr = proxy_listener.local_addr()?;

    let s_sock = shim_sock.to_path_buf();
    let _t1 = thread::Builder::new()
        .name("bh-trampoline-shim".into())
        .spawn(move || tcp_to_unix_bridge_loop(shim_listener, s_sock));

    let p_sock = proxy_sock.to_path_buf();
    let _t2 = thread::Builder::new()
        .name("bh-trampoline-proxy".into())
        .spawn(move || tcp_to_unix_bridge_loop(proxy_listener, p_sock));

    let base = format!("http://{local_shim_addr}");
    let http_proxy = if shim_token.is_empty() {
        format!("http://{local_proxy_addr}")
    } else {
        format!("http://bh:{shim_token}@{local_proxy_addr}")
    };
    let socks5_proxy = if shim_token.is_empty() {
        format!("socks5h://{local_proxy_addr}")
    } else {
        format!("socks5h://bh:{shim_token}@{local_proxy_addr}")
    };

    let mut child = Command::new(&command[0]);
    child.args(&command[1..]);
    child.env_remove(TRAMPOLINE_SHIM_TOKEN_ENV);

    match agent {
        "codex" => {
            child.env("OPENAI_BASE_URL", format!("{base}/v1"));
        }
        "claude" => {
            child.env("ANTHROPIC_BASE_URL", &base);
        }
        "agy" => {
            child.env("AGY_LLM_GATEWAY_URL", &base);
            child.env("GEMINI_API_BASE", &base);
            child.env("GOOGLE_GEMINI_BASE_URL", &base);
        }
        "grok" => {
            child.env("XAI_BASE_URL", format!("{base}/v1"));
            child.env("GROK_BASE_URL", format!("{base}/v1"));
        }
        _ => {}
    }

    child.env("HTTP_PROXY", &http_proxy);
    child.env("HTTPS_PROXY", &http_proxy);
    child.env("ALL_PROXY", &socks5_proxy);
    child.env("http_proxy", &http_proxy);
    child.env("https_proxy", &http_proxy);
    child.env("all_proxy", &socks5_proxy);
    child.env("NO_PROXY", "127.0.0.1,localhost");
    child.env("no_proxy", "127.0.0.1,localhost");

    let status = child.status()?;
    Ok(status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .map_or(ExitCode::FAILURE, ExitCode::from))
}

#[cfg(not(unix))]
pub fn run_sandbox_trampoline(
    shim_sock: &Path,
    proxy_sock: &Path,
    shim_port: u16,
    proxy_port: u16,
    agent: &str,
    command: &[String],
) -> Result<ExitCode, BerthError> {
    run_sandbox_trampoline_opts(
        shim_sock,
        proxy_sock,
        shim_port,
        proxy_port,
        agent,
        command,
        false,
    )
}

#[cfg(not(unix))]
pub fn run_sandbox_trampoline_opts(
    _shim_sock: &Path,
    _proxy_sock: &Path,
    _shim_port: u16,
    _proxy_port: u16,
    _agent: &str,
    _command: &[String],
    _pty_ctty: bool,
) -> Result<ExitCode, BerthError> {
    Err(BerthError::InvalidArgument(
        "__sandbox-trampoline is only used on Unix namespaces".into(),
    ))
}

#[cfg(unix)]
fn tcp_to_unix_bridge_loop(listener: TcpListener, unix_path: PathBuf) {
    use std::os::unix::net::UnixStream;

    for incoming in listener.incoming() {
        let Ok(tcp) = incoming else {
            break;
        };
        let target = unix_path.clone();
        let _ = thread::spawn(move || {
            let _ = tcp.set_nodelay(true);
            let Ok(unix) = UnixStream::connect(&target) else {
                let _ = tcp.shutdown(Shutdown::Both);
                return;
            };
            pipe_tcp_and_unix(tcp, unix);
        });
    }
}

#[cfg(unix)]
pub(crate) fn pipe_tcp_and_unix(tcp: TcpStream, unix: std::os::unix::net::UnixStream) {
    let Ok(mut tcp_read) = tcp.try_clone() else {
        return;
    };
    let Ok(mut unix_write) = unix.try_clone() else {
        return;
    };
    let mut tcp_write = tcp;
    let mut unix_read = unix;

    let t = thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = tcp_read.read(&mut buf) {
            if n == 0 {
                break;
            }
            if unix_write.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = unix_write.shutdown(Shutdown::Write);
    });

    let mut buf = [0u8; 16 * 1024];
    while let Ok(n) = unix_read.read(&mut buf) {
        if n == 0 {
            break;
        }
        if tcp_write.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = tcp_write.shutdown(Shutdown::Write);
    let _ = t.join();
}

// Backend 2 (macOS): handled exclusively by `crate::macos_vm::launch_macos_vm`
// (Apple Silicon `Virtualization.framework` ARM64 Linux Micro-VM). Host Seatbelt
// (`sandbox-exec`) was removed so macOS cannot downgrade out of Micro-VM isolation.

// ---------------------------------------------------------------------------
// Backend 3: Windows Native — AppContainer (`Berth.Cage.Sandbox`) + Zero Network Capabilities
// ---------------------------------------------------------------------------

/// Generates the PowerShell + .NET Win32 AppContainer launcher script (zero `unsafe` in Rust!)
/// that creates/opens `Berth.Cage.Sandbox`, grants ACL ONLY to workspace + isolated cage home,
/// and spawns the target CLI with `CapabilityCount = 0` (NO `internetClient` -> kernel blocks
/// all direct internet TCP/UDP/IPv6/DNS).
pub fn generate_windows_appcontainer_script(
    account_key: &str,
    workspace_dir: &Path,
    cage_home: &Path,
    stock_bin: &Path,
    agent_args: &[String],
) -> String {
    let ps_quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let profile_name = windows_appcontainer_profile_name(account_key);
    let ws = ps_quote(&workspace_dir.to_string_lossy());
    let ch = ps_quote(&cage_home.to_string_lossy());
    let bin = ps_quote(&stock_bin.to_string_lossy());
    let mut cmd_parts = Vec::with_capacity(agent_args.len() + 1);
    cmd_parts.push(quote_win32_arg(&stock_bin.to_string_lossy()));
    for a in agent_args {
        cmd_parts.push(quote_win32_arg(a));
    }
    let cmd_line = ps_quote(&cmd_parts.join(" "));

    format!(
        r#"$ErrorActionPreference = 'Stop'
$profileName = '{profile_name}'
$workspace = {ws}
$cageHome = {ch}
$exePath = {bin}
$cmdLine = {cmd_line}

$code = @'
using System;
using System.Runtime.InteropServices;

public static class BerthAppContainer {{
    [StructLayout(LayoutKind.Sequential)]
    public struct SECURITY_CAPABILITIES {{
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }}
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO {{
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize;
        public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute;
        public int dwFlags; public short wShowWindow; public short cbReserved2;
        public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
    }}
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFOEX {{
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }}
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION {{
        public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId;
    }}

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    static extern int CreateAppContainerProfile(string name, string display, string desc, IntPtr caps, uint capCount, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertSidToStringSid(IntPtr sid, out IntPtr strSid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr Attribute, ref SECURITY_CAPABILITIES lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcess(string lpApplicationName, string lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFOEX lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr hMem);

    public static string EnsureProfileAndGetSidString(string name) {{
        IntPtr sid;
        int hr = CreateAppContainerProfile(name, "Berth Cage Sandbox", "Zero-leak AI Agent AppContainer", IntPtr.Zero, 0, out sid);
        if (hr != 0) {{
            hr = DeriveAppContainerSidFromAppContainerName(name, out sid);
            if (hr != 0) throw new Exception("DeriveAppContainerSid failed: 0x" + hr.ToString("X"));
        }}
        IntPtr strPtr;
        if (!ConvertSidToStringSid(sid, out strPtr)) throw new Exception("ConvertSidToStringSid failed");
        string s = Marshal.PtrToStringUni(strPtr);
        LocalFree(strPtr);
        return s;
    }}

    public static int RunZeroNet(string name, string exe, string cmdLine, string workDir) {{
        IntPtr sid;
        int hr = DeriveAppContainerSidFromAppContainerName(name, out sid);
        if (hr != 0) throw new Exception("DeriveAppContainerSid failed: 0x" + hr.ToString("X"));

        // CapabilityCount = 0 -> ZERO internetClient / privateNetworkClientServer capabilities!
        var caps = new SECURITY_CAPABILITIES {{ AppContainerSid = sid, Capabilities = IntPtr.Zero, CapabilityCount = 0, Reserved = 0 }};
        IntPtr attrSize = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);
        IntPtr attrBuf = Marshal.AllocHGlobal(attrSize);
        try {{
            if (!InitializeProcThreadAttributeList(attrBuf, 1, 0, ref attrSize)) throw new Exception("InitializeProcThreadAttributeList failed");
            IntPtr PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = (IntPtr)0x00020009;
            if (!UpdateProcThreadAttribute(attrBuf, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, ref caps, (IntPtr)Marshal.SizeOf(caps), IntPtr.Zero, IntPtr.Zero))
                throw new Exception("UpdateProcThreadAttribute failed");
            var si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(si);
            si.lpAttributeList = attrBuf;
            PROCESS_INFORMATION pi;
            uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
            if (!CreateProcess(exe, cmdLine, IntPtr.Zero, IntPtr.Zero, true, EXTENDED_STARTUPINFO_PRESENT, IntPtr.Zero, workDir, ref si, out pi))
                throw new Exception("CreateProcess AppContainer failed: " + Marshal.GetLastWin32Error());
            WaitForSingleObject(pi.hProcess, 0xFFFFFFFF);
            uint exitCode;
            GetExitCodeProcess(pi.hProcess, out exitCode);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return unchecked((int)exitCode);
        }} finally {{
            DeleteProcThreadAttributeList(attrBuf);
            Marshal.FreeHGlobal(attrBuf);
        }}
    }}
}}
'@

Add-Type -TypeDefinition $code
$sid = [BerthAppContainer]::EnsureProfileAndGetSidString($profileName)
& CheckNetIsolation.exe LoopbackExempt -a "-p=$($sid)" | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw "CheckNetIsolation LoopbackExempt failed with exit code $LASTEXITCODE" }}
& icacls $cageHome /grant "*$($sid):(OI)(CI)F" /Q | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw "icacls grant on cageHome failed with exit code $LASTEXITCODE" }}
& icacls $workspace /grant "*$($sid):(OI)(CI)M" /Q | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw "icacls grant on workspace failed with exit code $LASTEXITCODE" }}
try {{
    $rc = [BerthAppContainer]::RunZeroNet($profileName, $exePath, $cmdLine, $workspace)
}} finally {{
    # Revoke workspace ACL grant on exit so prior workspaces do not remain readable across launches.
    & icacls $workspace /remove:g "*$($sid)" /Q 2>$null | Out-Null
}}
exit $rc
"#
    )
}

#[cfg(target_os = "windows")]
fn windows_loopback_exempt_active() -> bool {
    Command::new("CheckNetIsolation.exe")
        .args(["LoopbackExempt", "-s"])
        .output()
        .ok()
        .map(|out| {
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            text.contains(&WINDOWS_APPCONTAINER_NAME.to_ascii_lowercase())
        })
        .unwrap_or(false)
}

/// One-time helper for Windows (`bh sandbox init-windows`): creates the `Berth.Cage.Sandbox`
/// AppContainer profile and grants it loopback-only access to reach `127.0.0.1` CageShim/ForwardProxy.
pub fn run_windows_appcontainer_init() -> Result<(), BerthError> {
    #[cfg(target_os = "windows")]
    {
        let ensure_script = format!(
            r#"
$code = @'
using System;
using System.Runtime.InteropServices;
public static class BerthInit {{
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    public static extern int CreateAppContainerProfile(string name, string display, string desc, IntPtr caps, uint capCount, out IntPtr sid);
}}
'@
Add-Type -TypeDefinition $code
$sid = [IntPtr]::Zero
[void][BerthInit]::CreateAppContainerProfile('{WINDOWS_APPCONTAINER_NAME}', 'Berth Cage Sandbox', 'Zero-leak AI Agent AppContainer', [IntPtr]::Zero, 0, [ref]$sid)
"#
        );
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ensure_script])
            .status();

        let status = Command::new("CheckNetIsolation.exe")
            .args([
                "LoopbackExempt",
                "-a",
                &format!("-n={WINDOWS_APPCONTAINER_NAME}"),
            ])
            .status()?;
        if !status.success() {
            return Err(BerthError::Io(
                "CheckNetIsolation LoopbackExempt failed (run this one-time command in an Administrator terminal)".into(),
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(BerthError::InvalidArgument(
            "`bh sandbox init-windows` is only required on native Windows (Linux/WSL2 and macOS require zero setup)".into(),
        ))
    }
}

#[cfg(target_os = "windows")]
fn launch_windows_appcontainer(
    spec: &SandboxLaunchSpec,
    shim: &CageShimHandle,
) -> Result<ExitStatus, BerthError> {
    if spec.agent == "codex" {
        write_codex_sandbox_config(
            &spec.account_home,
            &spec.cage,
            &shim.listen_url(),
            &shim.proxy_http_url(),
            &shim.proxy_socks5_url(),
            Some(&spec.workspace_dir),
        )?;
    }
    let script = generate_windows_appcontainer_script(
        &spec.account_home.account_key,
        &spec.workspace_dir,
        &spec.account_home.home_dir,
        &spec.stock_bin,
        &spec.agent_args,
    );
    let tmp = tempfile::Builder::new()
        .prefix("berth-win-ac-")
        .tempdir()?;
    let ps1 = tmp.path().join("launch.ps1");
    write_private_file_atomic(&ps1, script.as_bytes())?;

    let mut cmd = Command::new("powershell.exe");
    scrub_sensitive_host_env(&mut cmd);
    cmd.args([
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        &ps1.to_string_lossy(),
    ]);
    cmd.current_dir(&spec.workspace_dir);
    for key in &spec.overlay_unset_env {
        cmd.env_remove(key);
    }
    for (key, value) in &spec.overlay_set_env {
        cmd.env(key, value);
    }
    spec.launch_env.apply_to_command(&mut cmd);
    apply_proxy_and_home_env(
        &mut cmd,
        &spec.account_home,
        &shim.proxy_http_url(),
        &shim.proxy_socks5_url(),
    );
    let child = cmd.spawn()?;
    Ok(wait_child_or_rebind(child, shim, spec.auto_rebind)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_cage() -> LeaseCageProfile {
        LeaseCageProfile {
            cage_id: "cage-1".into(),
            gate_epoch: 1,
            timezone: "America/Chicago".into(),
            country_code: "US".into(),
            locale: "en_US.UTF-8".into(),
            accept_language: "en-US,en;q=0.9".into(),
            asn_class: "residential_isp".into(),
            strict_mode: true,
        }
    }

    #[test]
    fn account_cage_homes_are_isolated_with_distinct_deterministic_machine_ids() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let h1 = prepare_account_cage_home(tmp.path(), Some(101), &cage).unwrap();
        let h2 = prepare_account_cage_home(tmp.path(), Some(202), &cage).unwrap();
        let h1_again = prepare_account_cage_home(tmp.path(), Some(101), &cage).unwrap();

        assert_ne!(h1.home_dir, h2.home_dir);
        assert_ne!(h1.machine_id, h2.machine_id);
        assert_ne!(h1.hostname, h2.hostname);
        assert_eq!(h1.machine_id.len(), 32);
        assert_eq!(h1.machine_id, h1_again.machine_id);
        assert_eq!(fs::read_to_string(&h1.timezone_file).unwrap().trim(), "America/Chicago");
        assert!(fs::read_to_string(&h1.resolv_conf_file).unwrap().contains("127.0.0.1"));
    }

    #[test]
    fn bwrap_args_enforce_unshare_net_isolated_home_workspace_and_no_wsl_interop() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let acct = prepare_account_cage_home(tmp.path(), Some(42), &cage).unwrap();
        let ext_grants = vec![LiveDirGrant {
            alias: "d0001-shared".into(),
            host_path: PathBuf::from("/work/shared"),
            access: crate::host_mounts::MountAccess::Ro,
            generation: 1,
            identity: crate::host_mounts::FileIdentity::default(),
        }];
        let args: Vec<String> = build_bwrap_args(
            Path::new("/work/myproj"),
            Path::new("/workspace/sub"),
            Path::new("/home/alice"),
            &acct,
            "America/Chicago",
            Path::new("/tmp/bridge"),
            Path::new("/usr/local/bin/bh"),
            41001,
            41002,
            "claude",
            Path::new("/home/alice/.local/bin/claude"),
            &["--version".into()],
            Some(Path::new("/tmp/stage")),
            &ext_grants,
        )
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();

        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.contains(&"--unshare-uts".to_string()));
        assert!(args.contains(&"--unshare-pid".to_string()));
        assert!(args.contains(&"/etc/machine-id".to_string()));
        assert!(args.contains(&"/etc/resolv.conf".to_string()));
        assert!(args.contains(&"/etc/passwd".to_string()));
        assert!(args.contains(&"/etc/group".to_string()));
        assert!(!args.contains(&"/etc/gitconfig".to_string()));
        assert!(!args.contains(&"/etc/profile.d".to_string()));
        assert!(args.windows(3).any(|w| w == ["--ro-bind", acct.group_file.to_str().unwrap(), "/etc/group"]));
        assert!(args.contains(&"WSL_INTEROP".to_string()));
        assert!(args.windows(3).any(|w| w == ["--bind", acct.home_dir.to_str().unwrap(), "/home/dev"]));
        assert!(args.windows(3).any(|w| w == ["--bind", "/work/myproj", "/workspace"]));
        assert!(args.windows(2).any(|w| w == ["--chdir", "/workspace/sub"]));
        assert!(args.windows(3).any(|w| w == ["--ro-bind", "/tmp/stage", "/mnt/ext/_files"]));
        assert!(args.windows(3).any(|w| w == ["--ro-bind", "/work/shared", "/mnt/ext/d0001-shared"]));
        assert!(args.contains(&"/home/dev/.local/bin/claude".to_string()));
        assert!(!args.iter().any(|a| a.contains("/home/alice/.local/bin/claude")));
        assert!(!args.iter().any(|a| a.contains("/run/WSL")));
        assert!(!args.iter().any(|a| a.contains(".ssh")));
        // Non-WSL2 Linux bwrap launch has zero Windows-interop mounts (no winbridge token or winexec).
        assert!(!args.iter().any(|a| a.contains("winbridge")));
        assert!(!args.iter().any(|a| a.contains("winexec")));

        // WSL2 win_bridge mounts token & bin dir strictly read-only.
        let wb_args: Vec<String> = build_bwrap_args_with_pinned_sources(
            Path::new("/work/myproj"),
            Path::new("/work/myproj"),
            Path::new("/workspace"),
            Path::new("/home/alice"),
            &acct,
            "America/Chicago",
            Path::new("/tmp/bridge"),
            Path::new("/usr/local/bin/bh"),
            41001,
            41002,
            "claude",
            Path::new("/home/alice/.local/bin/claude"),
            &["--version".into()],
            None,
            &[],
            &std::collections::HashMap::new(),
            Some((
                Path::new("/tmp/wb-meta/winbridge.sock"),
                Path::new("/tmp/wb-meta/winbridge.token"),
                Path::new("/tmp/wb-meta/bin"),
            )),
            false,
        )
        .into_iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
        assert!(wb_args.windows(3).any(|w| {
            w == [
                "--bind",
                "/tmp/wb-meta/winbridge.sock",
                crate::win_bridge::GUEST_WINBRIDGE_SOCK,
            ]
        }));
        assert!(wb_args.windows(3).any(|w| {
            w == [
                "--ro-bind",
                "/tmp/wb-meta/winbridge.token",
                crate::win_bridge::GUEST_WINBRIDGE_TOKEN_FILE,
            ]
        }));
        assert!(wb_args.windows(3).any(|w| {
            w == [
                "--ro-bind",
                "/tmp/wb-meta/bin",
                crate::win_bridge::GUEST_WINBRIDGE_BIN_DIR,
            ]
        }));
    }

    #[test]
    fn windows_appcontainer_script_uses_zero_network_capabilities_and_per_account_sid() {
        let ps = generate_windows_appcontainer_script(
            "acct-7",
            Path::new("C:\\work\\repo"),
            Path::new("C:\\Users\\alice\\AppData\\Local\\berth\\cages\\acct-7\\home"),
            Path::new("C:\\Tools\\claude.exe"),
            &["--prompt".into(), "say \"hi\" \\".into()],
        );
        assert!(ps.contains("Berth.Cage.Sandbox.acct-7"));
        assert!(ps.contains("CapabilityCount = 0"));
        assert!(!ps.contains("internetClient\""));
        assert!(ps.contains("C:\\work\\repo"));
        assert_eq!(quote_win32_arg("a\\b\\"), "a\\b\\");
        assert_eq!(quote_win32_arg("say \"hi\" \\"), "\"say \\\"hi\\\" \\\\\"");
    }

    #[test]
    fn validate_sandbox_workspace_rejects_home_and_state_overlap() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state = home.join(".local/state/berth");
        let project = home.join("code/proj");
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(&project).unwrap();

        assert!(validate_sandbox_workspace(&project, &home, &state).is_ok());
        assert!(validate_sandbox_workspace(&home, &home, &state).is_err());
        assert!(validate_sandbox_workspace(tmp.path(), &home, &state).is_err());
        assert!(validate_sandbox_workspace(&state, &home, &state).is_err());
        assert!(validate_sandbox_workspace(&state.join("cages/acct-1"), &home, &state).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_bwrap_live_sandbox_blocks_direct_egress_hides_ssh_and_allows_workspace_rw() {
        let probe = probe_sandbox_backend();
        if !probe.available {
            return;
        }
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("workspace");
        let fake_real_home = tmp.path().join("real_home");
        let bridge = tmp.path().join("bridge");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(fake_real_home.join(".ssh")).unwrap();
        fs::create_dir_all(&bridge).unwrap();
        fs::write(fake_real_home.join(".ssh").join("id_ed25519"), "SECRET_KEY").unwrap();

        let cage = sample_cage();
        let acct = prepare_account_cage_home(tmp.path(), Some(77), &cage).unwrap();
        let bwrap = which::which("bwrap").unwrap();

        // Direct bwrap test verifying:
        // 1. ~/.ssh is completely hidden (replaced by isolated cage home)
        // 2. /etc/machine-id equals deterministic cage machine_id
        // 3. workspace is read-write
        // 4. direct outbound socket to 1.1.1.1:443 fails immediately (ENETUNREACH) inside --unshare-net
        let script = format!(
            "set -e; \
             [ ! -e '{home}/.ssh/id_ed25519' ]; \
             mid=$(cat /etc/machine-id); [ \"$mid\" = '{mid}' ]; \
             echo ok > '{ws}/written.txt'; \
             if python3 -c \"import socket; s=socket.socket(); s.settimeout(1); s.connect(('1.1.1.1', 443))\" 2>/dev/null; then exit 99; fi",
            home = fake_real_home.display(),
            mid = acct.machine_id,
            ws = ws.display(),
        );
        let mut args = vec![
            "--unshare-net".to_string(),
            "--unshare-uts".to_string(),
            "--unshare-pid".to_string(),
            "--proc".to_string(),
            "/proc".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
            "--tmpfs".to_string(),
            "/tmp".to_string(),
        ];
        for top in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt"] {
            let p = Path::new(top);
            if let Ok(meta) = fs::symlink_metadata(p) {
                if meta.file_type().is_symlink() {
                    if let Ok(t) = fs::read_link(p) {
                        args.extend(["--symlink".into(), t.to_string_lossy().into_owned(), top.into()]);
                    }
                } else if meta.is_dir() {
                    args.extend(["--ro-bind".into(), top.into(), top.into()]);
                }
            }
        }
        args.extend([
            "--bind".into(),
            acct.home_dir.to_string_lossy().into_owned(),
            fake_real_home.to_string_lossy().into_owned(),
            "--bind".into(),
            ws.to_string_lossy().into_owned(),
            ws.to_string_lossy().into_owned(),
            "--ro-bind".into(),
            acct.machine_id_file.to_string_lossy().into_owned(),
            "/etc/machine-id".into(),
            "--".into(),
            "sh".into(),
            "-c".into(),
            script,
        ]);
        let st = Command::new(bwrap).args(&args).status().unwrap();
        assert!(st.success(), "bwrap isolation verification failed: {st}");
        assert_eq!(fs::read_to_string(ws.join("written.txt")).unwrap().trim(), "ok");
    }

    #[test]
    fn claude_and_codex_sandbox_configs_seed_normalized_workspace_and_ext_permissions() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let acct = prepare_account_cage_home(tmp.path(), Some(88), &cage).unwrap();

        // Preserve existing user settings keys when seeding permissions.additionalDirectories.
        let claude_dir = acct.home_dir.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(
            claude_dir.join("settings.json"),
            r#"{"customKey":"keep","permissions":{"additionalDirectories":["/custom/pre"]}}"#,
        )
        .unwrap();

        write_claude_sandbox_config(&acct, Path::new("/workspace")).unwrap();
        write_claude_sandbox_config(&acct, Path::new("/workspace/sub")).unwrap();

        let settings: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(claude_dir.join("settings.json")).unwrap())
                .unwrap();
        assert_eq!(settings["customKey"], "keep");
        let add_dirs: Vec<&str> = settings["permissions"]["additionalDirectories"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(add_dirs, vec!["/custom/pre", "/workspace", "/mnt/ext"]);

        // Non-normalized host path must NOT create /workspace or /mnt/ext grants.
        let acct_sb = prepare_account_cage_home(tmp.path(), Some(89), &cage).unwrap();
        write_claude_sandbox_config(&acct_sb, Path::new("/Users/alice/repo")).unwrap();
        assert!(!acct_sb.home_dir.join(".claude/settings.json").exists());

        // Symlinked .claude dir, symlinked .claude.json, symlinked settings.json, and FIFO
        // .claude.json MUST all fail closed strictly via pinned dir_fd without blocking!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let acct_sym = prepare_account_cage_home(tmp.path(), Some(90), &cage).unwrap();
            let cd = acct_sym.home_dir.join(".claude");
            fs::create_dir_all(&cd).unwrap();
            let victim = tmp.path().join("victim.json");
            fs::write(&victim, "{}").unwrap();
            std::os::unix::fs::symlink(&victim, cd.join("settings.json")).unwrap();
            assert!(write_claude_sandbox_config(&acct_sym, Path::new("/workspace")).is_err());

            // Symlinked `.claude` parent directory MUST fail closed.
            let acct_sym_dir = prepare_account_cage_home(tmp.path(), Some(92), &cage).unwrap();
            let outside_dir = tmp.path().join("outside-claude-dir");
            fs::create_dir_all(&outside_dir).unwrap();
            let _ = fs::remove_dir_all(acct_sym_dir.home_dir.join(".claude"));
            std::os::unix::fs::symlink(&outside_dir, acct_sym_dir.home_dir.join(".claude")).unwrap();
            assert!(write_claude_sandbox_config(&acct_sym_dir, Path::new("/workspace")).is_err());
            assert!(!outside_dir.join(".claude.json").exists());

            // FIFO `.claude.json` MUST fail closed immediately without blocking!
            let acct_fifo = prepare_account_cage_home(tmp.path(), Some(93), &cage).unwrap();
            let fifo_cd = acct_fifo.home_dir.join(".claude");
            fs::create_dir_all(&fifo_cd).unwrap();
            let fifo_cfg = fifo_cd.join(".claude.json");
            assert!(
                Command::new("mkfifo")
                    .arg(&fifo_cfg)
                    .status()
                    .unwrap()
                    .success()
            );
            let t0 = std::time::Instant::now();
            assert!(write_claude_sandbox_config(&acct_fifo, Path::new("/workspace")).is_err());
            assert!(t0.elapsed() < std::time::Duration::from_secs(2));

            // Private staging dir/file permissions MUST be strictly 0700 / 0600 even under umask 022!
            let priv_tmp = create_private_tempdir("berth-r10-mode-").unwrap();
            assert_eq!(
                fs::metadata(priv_tmp.path()).unwrap().permissions().mode() & 0o777,
                0o700
            );
            let nested_dir = priv_tmp.path().join("staged/conversations");
            create_private_dir_all_0700(&nested_dir).unwrap();
            assert_eq!(
                fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            let priv_file = nested_dir.join("secret.jsonl");
            write_private_file_0600(&priv_file, b"{\"secret\":true}\n").unwrap();
            assert_eq!(
                fs::metadata(&priv_file).unwrap().permissions().mode() & 0o777,
                0o600
            );

            // Atomic first publication via linkat: publishes complete file, returns Ok(false) on EEXIST!
            let pub_anchor = tmp.path().join("pub-anchor");
            fs::create_dir_all(&pub_anchor).unwrap();
            assert!(
                publish_new_file_atomically_under_cage_dir(&pub_anchor, &[".codex"], "goals_1.sqlite", b"COMPLETE_DB")
                    .unwrap()
            );
            assert_eq!(
                fs::read(pub_anchor.join(".codex/goals_1.sqlite")).unwrap(),
                b"COMPLETE_DB"
            );
            assert!(
                !publish_new_file_atomically_under_cage_dir(&pub_anchor, &[".codex"], "goals_1.sqlite", b"SHOULD_NOT_REPLACE")
                    .unwrap()
            );
            assert_eq!(
                fs::read(pub_anchor.join(".codex/goals_1.sqlite")).unwrap(),
                b"COMPLETE_DB"
            );
        }

        // Malformed existing settings.json must NOT be clobbered (fail closed)!
        let acct_bad = prepare_account_cage_home(tmp.path(), Some(91), &cage).unwrap();
        let bad_cd = acct_bad.home_dir.join(".claude");
        fs::create_dir_all(&bad_cd).unwrap();
        fs::write(bad_cd.join("settings.json"), "{not-valid-json").unwrap();
        assert!(write_claude_sandbox_config(&acct_bad, Path::new("/workspace")).is_err());
        assert_eq!(
            fs::read_to_string(bad_cd.join("settings.json")).unwrap(),
            "{not-valid-json"
        );

        // Codex subdir trust writes deduplicated trust entries, disables built-in analytics,
        // preserves unrelated user settings (including separate [otel] exporters), and enforces
        // pinned-FD symlink/FIFO containment on Unix!
        let codex_dir = acct.home_dir.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(
            codex_dir.join("config.toml"),
            "[analytics]\nenabled = true\n\n[otel]\nexporter = \"none\"\n",
        )
        .unwrap();
        let cfg_path = write_codex_sandbox_config_dirs(
            &acct,
            &cage,
            "http://127.0.0.1:41001",
            "http://bh:tok@127.0.0.1:41002",
            "socks5h://bh:tok@127.0.0.1:41002",
            &[
                Path::new("/workspace"),
                Path::new("/workspace/sub"),
                Path::new("/workspace"),
            ],
        )
        .unwrap();
        let toml_str = fs::read_to_string(&cfg_path).unwrap();
        assert_eq!(toml_str.matches("[projects.\"/workspace\"]").count(), 1);
        assert_eq!(toml_str.matches("[projects.\"/workspace/sub\"]").count(), 1);
        let parsed: toml::Table = toml::from_str(&toml_str).unwrap();
        assert_eq!(
            parsed
                .get("analytics")
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool()),
            Some(false),
            "Codex built-in analytics must be forced to enabled = false"
        );
        assert_eq!(
            parsed
                .get("otel")
                .and_then(|v| v.get("exporter"))
                .and_then(|v| v.as_str()),
            Some("none"),
            "Custom [otel] exporter config must be preserved intact"
        );

        #[cfg(unix)]
        {
            // Symlinked `.codex` dir MUST fail closed and never write outside the cage!
            let acct_codex_sym = prepare_account_cage_home(tmp.path(), Some(94), &cage).unwrap();
            let outside = tmp.path().join("outside-codex-dir");
            fs::create_dir_all(&outside).unwrap();
            let _ = fs::remove_dir_all(acct_codex_sym.home_dir.join(".codex"));
            std::os::unix::fs::symlink(&outside, acct_codex_sym.home_dir.join(".codex")).unwrap();
            assert!(
                write_codex_sandbox_config_dirs(
                    &acct_codex_sym,
                    &cage,
                    "http://127.0.0.1:41001",
                    "http://bh:tok@127.0.0.1:41002",
                    "socks5h://bh:tok@127.0.0.1:41002",
                    &[Path::new("/workspace")],
                )
                .is_err()
            );
            assert!(!outside.join("config.toml").exists());

            // Symlinked `config.toml` leaf is replaced strictly inside `.codex` without touching victim!
            let acct_codex_leaf = prepare_account_cage_home(tmp.path(), Some(95), &cage).unwrap();
            let cd = acct_codex_leaf.home_dir.join(".codex");
            fs::create_dir_all(&cd).unwrap();
            let victim = tmp.path().join("codex-victim.toml");
            fs::write(&victim, "keep = true\n").unwrap();
            std::os::unix::fs::symlink(&victim, cd.join("config.toml")).unwrap();
            write_codex_sandbox_config_dirs(
                &acct_codex_leaf,
                &cage,
                "http://127.0.0.1:41001",
                "http://bh:tok@127.0.0.1:41002",
                "socks5h://bh:tok@127.0.0.1:41002",
                &[Path::new("/workspace")],
            )
            .unwrap();
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep = true\n");
            assert!(!fs::symlink_metadata(cd.join("config.toml")).unwrap().file_type().is_symlink());

            // FIFO `config.toml` MUST fail closed immediately without blocking!
            let acct_codex_fifo = prepare_account_cage_home(tmp.path(), Some(96), &cage).unwrap();
            let fcd = acct_codex_fifo.home_dir.join(".codex");
            fs::create_dir_all(&fcd).unwrap();
            let fifo_toml = fcd.join("config.toml");
            assert!(Command::new("mkfifo").arg(&fifo_toml).status().unwrap().success());
            let t0 = std::time::Instant::now();
            assert!(
                write_codex_sandbox_config_dirs(
                    &acct_codex_fifo,
                    &cage,
                    "http://127.0.0.1:41001",
                    "http://bh:tok@127.0.0.1:41002",
                    "socks5h://bh:tok@127.0.0.1:41002",
                    &[Path::new("/workspace")],
                )
                .is_err()
            );
            assert!(t0.elapsed() < std::time::Duration::from_secs(2));
        }

        // Shared Claude privacy policy includes DISABLE_ERROR_REPORTING=1 alongside telemetry opt-outs.
        assert!(crate::berth::CLAUDE_PRIVACY_ENV_VARS.contains(&("DISABLE_ERROR_REPORTING", "1")));
        assert!(crate::berth::CLAUDE_PRIVACY_ENV_VARS.contains(&("DISABLE_TELEMETRY", "1")));
        assert!(crate::berth::CLAUDE_PRIVACY_ENV_VARS.contains(&(
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
            "1"
        )));

        // Non-root & root Linux bwrap both emit `--bind-fd` / `--ro-bind-fd` for `/proc/self/fd/<N>` sources.
        let mut pinned_ext = std::collections::HashMap::new();
        pinned_ext.insert("d0001-ro".to_string(), PathBuf::from("/proc/self/fd/11"));
        pinned_ext.insert("d0002-rw".to_string(), PathBuf::from("/proc/self/fd/12"));
        let ext_grants = vec![
            LiveDirGrant {
                alias: "d0001-ro".to_string(),
                host_path: tmp.path().join("ext-ro"),
                access: crate::host_mounts::MountAccess::Ro,
                identity: crate::host_mounts::FileIdentity::default(),
                generation: 1,
            },
            LiveDirGrant {
                alias: "d0002-rw".to_string(),
                host_path: tmp.path().join("ext-rw"),
                access: crate::host_mounts::MountAccess::Rw,
                identity: crate::host_mounts::FileIdentity::default(),
                generation: 1,
            },
        ];
        let fd_args = build_bwrap_args_with_pinned_sources(
            tmp.path(),
            Path::new("/proc/self/fd/9"),
            Path::new("/workspace"),
            tmp.path(),
            &acct,
            "Asia/Tokyo",
            tmp.path(),
            Path::new("/usr/local/bin/bh"),
            41001,
            41002,
            "claude",
            Path::new("/usr/bin/claude"),
            &[],
            None,
            &ext_grants,
            &pinned_ext,
            None,
            false,
        );
        let fd_strs: Vec<String> = fd_args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            fd_strs.windows(3).any(|w| w == ["--bind-fd", "9", "/workspace"]),
            "workspace `/proc/self/fd/9` must emit `--bind-fd 9 /workspace`: {fd_strs:?}"
        );
        assert!(
            fd_strs
                .windows(3)
                .any(|w| w == ["--ro-bind-fd", "11", "/mnt/ext/d0001-ro"]),
            "RO ext `/proc/self/fd/11` must emit `--ro-bind-fd 11 /mnt/ext/d0001-ro`: {fd_strs:?}"
        );
        assert!(
            fd_strs
                .windows(3)
                .any(|w| w == ["--bind-fd", "12", "/mnt/ext/d0002-rw"]),
            "RW ext `/proc/self/fd/12` must emit `--bind-fd 12 /mnt/ext/d0002-rw`: {fd_strs:?}"
        );
    }

    #[test]
    fn codex_auto_add_dir_passes_only_rw_mounts_and_deduplicates() {
        let grants = vec![
            LiveDirGrant {
                alias: "specs".into(),
                host_path: PathBuf::from("/work/specs"),
                access: crate::host_mounts::MountAccess::Ro,
                generation: 1,
                identity: crate::host_mounts::FileIdentity::default(),
            },
            LiveDirGrant {
                alias: "shared".into(),
                host_path: PathBuf::from("/work/shared"),
                access: crate::host_mounts::MountAccess::Rw,
                generation: 2,
                identity: crate::host_mounts::FileIdentity::default(),
            },
            LiveDirGrant {
                alias: "already".into(),
                host_path: PathBuf::from("/work/already"),
                access: crate::host_mounts::MountAccess::Rw,
                generation: 3,
                identity: crate::host_mounts::FileIdentity::default(),
            },
        ];
        let user_args = vec![
            "--add-dir".into(),
            "/mnt/ext/already".into(),
            "--".into(),
            "--add-dir".into(),
            "/mnt/ext/shared".into(),
        ];
        let auto = codex_auto_add_dir_args(&grants, &user_args);
        assert_eq!(auto, vec!["--add-dir", "/mnt/ext/shared"]);

        // Verify `build_bwrap_args` injects `--add-dir /mnt/ext/shared` for codex (not RO `specs`, not claude).
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let acct = prepare_account_cage_home(tmp.path(), Some(108), &cage).unwrap();
        let codex_args: Vec<String> = build_bwrap_args(
            Path::new("/work/proj"),
            Path::new("/workspace"),
            Path::new("/home/alice"),
            &acct,
            "UTC",
            Path::new("/tmp/b"),
            Path::new("/usr/bin/bh"),
            41001,
            41002,
            "codex",
            Path::new("/usr/bin/codex"),
            &[],
            None,
            &grants[..2],
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
        assert!(codex_args.windows(2).any(|w| w == ["--add-dir", "/mnt/ext/shared"]));
        assert!(!codex_args.windows(2).any(|w| w == ["--add-dir", "/mnt/ext/specs"]));

        let claude_args: Vec<String> = build_bwrap_args(
            Path::new("/work/proj"),
            Path::new("/workspace"),
            Path::new("/home/alice"),
            &acct,
            "UTC",
            Path::new("/tmp/b"),
            Path::new("/usr/bin/bh"),
            41001,
            41002,
            "claude",
            Path::new("/usr/bin/claude"),
            &[],
            None,
            &grants[..2],
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
        assert!(!claude_args.iter().any(|a| a == "--add-dir"));
    }

    #[test]
    fn pty_paste_state_machine_handles_chunked_framing_ctrl_rbracket_and_overflow() {
        let mut sm = PtyPasteStateMachine::new();

        // 1) Byte-by-byte split `\x1b[200~hello\x1dworld\x1b[201~` keeps Ctrl+] literal inside paste!
        let framed = b"hi\x1b\x1b[200~hello\x1dworld\x1b[201~!";
        let mut actions = Vec::new();
        for &b in framed {
            actions.extend(sm.feed(&[b]));
        }
        let mut forwarded = Vec::new();
        let mut pastes = Vec::new();
        for a in actions {
            match a {
                PtyInputAction::Forward(v) => forwarded.extend(v),
                PtyInputAction::CompletedPaste(p) => pastes.push(p),
                PtyInputAction::CtrlRBracket { .. } => panic!("Ctrl+] inside paste must not trigger menu"),
            }
        }
        assert_eq!(forwarded, b"hi\x1b!");
        assert_eq!(pastes, vec![b"hello\x1dworld".to_vec()]);

        // 2) Lone Esc flushes only when 1 byte; multi-byte `\x1b[` prefix must NOT flush early!
        assert!(sm.feed(b"\x1b").is_empty());
        assert!(sm.has_lone_esc());
        assert_eq!(sm.flush_lone_esc(), Some(b"\x1b".to_vec()));
        assert!(sm.feed(b"\x1b[").is_empty());
        assert!(!sm.has_lone_esc());
        assert_eq!(sm.flush_lone_esc(), None);
        assert_eq!(sm.feed(b"A"), vec![PtyInputAction::Forward(b"\x1b[A".to_vec())]);

        // 3) Ctrl+] outside paste triggers CtrlRBracket preserving remaining bytes!
        let acts = sm.feed(b"ab\x1dcd");
        assert_eq!(
            acts,
            vec![
                PtyInputAction::Forward(b"ab".to_vec()),
                PtyInputAction::CtrlRBracket {
                    remaining: b"cd".to_vec()
                }
            ]
        );

        // 4) Oversized paste (> 256 KiB) switches to passthrough cleanly and exits on `\x1b[201~`.
        let mut big = Vec::with_capacity(MAX_PTY_PASTE_BUFFER_BYTES + 64);
        big.extend_from_slice(PASTE_START_SEQ);
        big.resize(PASTE_START_SEQ.len() + MAX_PTY_PASTE_BUFFER_BYTES + 16, b'x');
        big.extend_from_slice(PASTE_END_SEQ);
        big.extend_from_slice(b"after");
        let big_acts = sm.feed(&big);
        assert!(
            !big_acts.iter().any(|a| matches!(a, PtyInputAction::CompletedPaste(_))),
            "overflow paste must passthrough rather than buffer unboundedly"
        );
        let merged: Vec<u8> = big_acts
            .into_iter()
            .filter_map(|a| match a {
                PtyInputAction::Forward(v) => Some(v),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(merged, big);

        // 5) EOF mid-paste emits CompletedPaste (fail closed inspection!).
        let _ = sm.feed(b"\x1b[200~~/.ssh/id_ed25519");
        let eof_acts = sm.finish_on_eof();
        assert_eq!(
            eof_acts,
            vec![PtyInputAction::CompletedPaste(b"~/.ssh/id_ed25519".to_vec())]
        );
    }
}
