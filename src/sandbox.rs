//! Cross-platform zero-VM native OS sandbox for Berth CLI (`bh` / `berth`).
//!
//! Enforces three unified security guarantees across Linux/WSL2 and native macOS
//! without requiring a VM or Docker daemon:
//! 1. **Zero Side-Channel Network Leak (Fail-Closed)**:
//!    - Linux / WSL2: `bwrap --unshare-net` (empty network namespace — zero host NICs,
//!      zero IPv6/UDP/DNS leak; bridges loopback `127.0.0.1` over private `0600` Unix
//!      Domain Sockets to host-side `CageShim` and `ForwardProxy`).
//!    - Native macOS: Seatbelt (`/usr/bin/sandbox-exec`) with loopback-only TCP allowlist
//!      + loopback NFSv3 (`/Users/Shared/dev`, hosted by `berth __daemon`) + per-account
//!      native-APFS cage under `/Users/Shared/.berth/c/<hash>`. Optional Apple Silicon
//!      Micro-VM remains supported when `use_vm == true`.
//!    - Native Windows: unsupported — run `bh` inside WSL2 Linux.
//! 2. **Universal Path Projection + Per-Account Isolated AI State**:
//!    - Linux / WSL2: Pure-Rust FUSE VFS (`vfs_fuse`) mounted at `/home/dev` transparently
//!      redirects `.claude`, `.claude.json`, `.codex`, `.gemini`, `.grok` into the account
//!      cage while hiding Berth `config_dir`/`state_dir` and preserving full native access
//!      to `/mnt/<drive>` (WSL2, with `/mnt/<drive>/Users/dev` VFS-filtered) and Linux data roots.
//!    - Native macOS: Loopback NFSv3 at `/Users/Shared/dev` hides host AI state, Berth
//!      `config_dir`/`state_dir`, and Keychains; Seatbelt denies real `$HOME` and allows
//!      only the session's APFS account cage.
//! 3. **Supervised Process-Group Lifecycle**:
//!    - Launches sandboxed agents in dedicated process groups (`process_group(0)`), notifies
//!      `berth __daemon` of `child_pgid`, and cleans up stray child process groups and FUSE
//!      mounts cleanly on exit.

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, ExitStatus};
use std::sync::{Arc, Mutex};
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
use crate::host_mounts::{
    GUEST_EXT_ROOT, GUEST_FILES_SUBDIR, GUEST_WORKSPACE_ROOT, LiveDirGrant, MountSession,
};
use crate::projection::{
    LINUX_VIRTUAL_HOME, MACOS_VIRTUAL_HOME, OsProjectionKind, ProjectionTable,
    macos_account_cage_dir,
};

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

fn normalize_path_best_effort(p: &Path) -> PathBuf {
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
}

/// Validates that `workspace_dir` exists, is a directory, and is NOT inside Berth's own
/// `state_dir` or `config_dir`.
///
/// Users are free to launch `bh` from `$HOME`, `/root`, `/mnt/c/Users/...`, `/Users/...`,
/// `/tmp`, or anywhere they have OS permissions (Berth's VFS / Seatbelt rules independently
/// hide `state_dir` and `config_dir`).
pub fn validate_sandbox_workspace_with_config(
    workspace_dir: &Path,
    state_dir: &Path,
    config_dir: Option<&Path>,
) -> Result<(), BerthError> {
    let meta = fs::metadata(workspace_dir).map_err(|e| {
        BerthError::InvalidArgument(format!(
            "sandbox workspace `{}` does not exist or is not accessible: {e}",
            workspace_dir.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(BerthError::InvalidArgument(format!(
            "sandbox workspace `{}` is not a directory",
            workspace_dir.display()
        )));
    }

    let ws = normalize_path_best_effort(workspace_dir);
    if !state_dir.as_os_str().is_empty() {
        let state = normalize_path_best_effort(state_dir);
        if ws.starts_with(&state) {
            return Err(BerthError::InvalidArgument(format!(
                "refusing to launch inside Berth's state directory `{}` (workspace `{}`)",
                state_dir.display(),
                workspace_dir.display()
            )));
        }
    }
    if let Some(cfg) = config_dir.filter(|p| !p.as_os_str().is_empty()) {
        let cfg_norm = normalize_path_best_effort(cfg);
        if ws.starts_with(&cfg_norm) {
            return Err(BerthError::InvalidArgument(format!(
                "refusing to launch inside Berth's config directory `{}` (workspace `{}`)",
                cfg.display(),
                workspace_dir.display()
            )));
        }
    }
    Ok(())
}

/// Validates that `workspace_dir` exists, is a directory, and is not inside Berth's
/// `state_dir`. Preserves the 3-argument signature used by `macos_vm.rs`.
pub fn validate_sandbox_workspace(
    workspace_dir: &Path,
    _real_home: &Path,
    state_dir: &Path,
) -> Result<(), BerthError> {
    validate_sandbox_workspace_with_config(workspace_dir, state_dir, None)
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

/// Parameters for launching an agent binary inside the cross-platform Berth sandbox.
#[derive(Clone)]
pub struct SandboxLaunchSpec {
    pub agent: String,
    /// Host `cwd` (or workspace root when `workspace_root` is empty).
    pub workspace_dir: PathBuf,
    /// Authoritative Git-aware host workspace root mounted at `/workspace` (legacy VM & bwrap).
    pub workspace_root: PathBuf,
    /// Exact guest working directory (`/workspace` or `/workspace/<relpath>`).
    pub guest_cwd: PathBuf,
    pub real_home: PathBuf,
    pub state_dir: PathBuf,
    /// Host Berth config directory (`~/.config/berth`), hidden from sandboxed agents.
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
    /// Universal bidirectional host <-> virtual path projection table.
    pub projection: Arc<crate::projection::ProjectionTable>,
    /// Canonical account identifier used for per-account isolation (e.g., macOS APFS cage hash).
    pub account_id: String,
    /// When `true`, native macOS Seatbelt permits loopback `localhost:*` dev traffic
    /// (while still explicitly denying the internal NFSv3 port).
    pub allow_localhost: bool,
    /// Loopback NFSv3 port hosted by `berth __daemon` for native macOS `/Users/Shared/dev`.
    pub macos_nfs_port: Option<u16>,
    /// Optional supervised session handle to `berth __daemon` for immediate `child_pgid` reporting.
    pub daemon_session: Option<Arc<Mutex<crate::daemon::DaemonSessionHandle>>>,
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
            .field("account_id", &self.account_id)
            .field("allow_localhost", &self.allow_localhost)
            .field("macos_nfs_port", &self.macos_nfs_port)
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
        let fuse_dev_available = Path::new("/dev/fuse").exists();

        if bwrap_works && fuse_dev_available {
            if is_wsl {
                notes.push(
                    "WSL2 detected: universal projection (/home/dev FUSE VFS + native /mnt/<drive> + /mnt/<drive>/Users/dev FUSE VFS); /run/WSL, /mnt/wslg/distro, and WSL_INTEROP are stripped".into(),
                );
            } else {
                notes.push(
                    "Linux universal projection ready: /home/dev FUSE VFS + native-speed data roots via bwrap --unshare-net".into(),
                );
            }
            return SandboxProbe {
                os,
                is_wsl,
                backend: "linux-bwrap+fuse".into(),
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
        } else if !bwrap_works {
            notes.push(
                "`bwrap --unshare-net` failed (unprivileged user/net namespaces may be disabled via kernel.unprivileged_userns_clone or AppArmor)".into(),
            );
        }
        if !fuse_dev_available {
            notes.push(
                "`/dev/fuse` not found; FUSE VFS home projection requires kernel FUSE support (`fuse3` / `/dev/fuse`)".into(),
            );
        }
        return SandboxProbe {
            os,
            is_wsl,
            backend: "linux-bwrap+fuse".into(),
            available: false,
            kernel_egress_blocked: false,
            localtime_mount_override: false,
            notes,
        };
    }

    #[cfg(target_os = "macos")]
    {
        let has_seatbelt = Path::new("/usr/bin/sandbox-exec").is_file();
        let has_mount_nfs = Path::new("/sbin/mount_nfs").is_file();
        let available = has_seatbelt && has_mount_nfs;
        let mut notes = Vec::new();
        if available {
            notes.push(
                "macOS native Seatbelt (/usr/bin/sandbox-exec) + loopback NFSv3 (/sbin/mount_nfs) ready".into(),
            );
        } else {
            if !has_seatbelt {
                notes.push("missing macOS Seatbelt launcher `/usr/bin/sandbox-exec`".into());
            }
            if !has_mount_nfs {
                notes.push("missing macOS NFSv3 mount helper `/sbin/mount_nfs`".into());
            }
        }
        return SandboxProbe {
            os,
            is_wsl: false,
            backend: "macos-seatbelt+nfsv3".into(),
            available,
            kernel_egress_blocked: available,
            localtime_mount_override: false,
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
            notes: vec!["native Windows is not supported; run inside WSL2 Linux".into()],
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

/// Returns `true` on Linux when `bh` is running as UID 0 (e.g. default root WSL2 shell)
/// AND `bwrap` supports `--unshare-user --uid 1000 --gid 1000`.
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

#[cfg(target_os = "linux")]
fn bwrap_use_dev_userns_for_projection(projection: &ProjectionTable, workspace_dir: &Path) -> bool {
    if !bwrap_use_dev_userns() {
        return false;
    }
    if !writable_dir_compatible_with_root_remap(projection.real_home()) {
        return false;
    }
    if !writable_dir_compatible_with_root_remap(workspace_dir) {
        return false;
    }
    for drive in projection.wsl_drives().values() {
        if !writable_dir_compatible_with_root_remap(drive) {
            return false;
        }
    }
    for root in projection.linux_data_roots() {
        if !writable_dir_compatible_with_root_remap(root) {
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

/// Colon-separated toolchain environment variables translated per segment through `ProjectionTable`.
const PROJECTED_COLON_ENV_KEYS: &[&str] = &[
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "MANPATH",
    "INFOPATH",
    "PYTHONPATH",
    "NODE_PATH",
    "GOPATH",
    "PKG_CONFIG_PATH",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
];

/// Inherited developer toolchain environment variables safely projected into the sandbox.
const PROJECTED_TOOLCHAIN_ENV_KEYS: &[&str] = &[
    "CARGO_HOME",
    "RUSTUP_HOME",
    "GOPATH",
    "GOBIN",
    "NVM_DIR",
    "NVM_BIN",
    "NVM_INC",
    "FNM_DIR",
    "FNM_MULTISHELL_PATH",
    "BUN_INSTALL",
    "PNPM_HOME",
    "VOLTA_HOME",
    "PYENV_ROOT",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "CONDA_DEFAULT_ENV",
    "MISE_DATA_DIR",
    "MISE_CONFIG_DIR",
    "GEM_HOME",
    "DENO_INSTALL",
    "SDKMAN_DIR",
    "HOMEBREW_PREFIX",
    "HOMEBREW_CELLAR",
    "HOMEBREW_REPOSITORY",
    "HOMEBREW_CACHE",
    "NPM_CONFIG_CACHE",
    "NPM_CONFIG_PREFIX",
    "PIP_CACHE_DIR",
    "UV_CACHE_DIR",
    "HF_HOME",
    "TORCH_HOME",
    "GRADLE_USER_HOME",
    "M2_HOME",
    "JAVA_HOME",
    "ANDROID_HOME",
    "ANDROID_SDK_ROOT",
    "FLUTTER_ROOT",
    "PUB_CACHE",
    "RBENV_ROOT",
    "ASDF_DIR",
    "ASDF_DATA_DIR",
    "STARSHIP_CONFIG",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "MANPATH",
    "INFOPATH",
    "PYTHONPATH",
    "NODE_PATH",
    "PKG_CONFIG_PATH",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
];

fn effective_berth_config_dir(spec: &SandboxLaunchSpec) -> PathBuf {
    spec.config_dir
        .clone()
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| {
            crate::berth::BerthPaths::from_env()
                .config_file
                .parent()
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(|| spec.real_home.join(".config").join("berth"))
}

fn path_segment_leaks_host_identity_or_hidden(
    seg: &str,
    projection: &ProjectionTable,
    hidden_host_paths: &[&Path],
    hidden_virtual_paths: &[PathBuf],
) -> bool {
    let p = Path::new(seg);
    if !p.is_absolute() {
        return false;
    }
    let norm = crate::projection::normalize_lexical(p);
    let ci = projection.kind() == OsProjectionKind::MacOsNative;

    for hidden in hidden_host_paths {
        if !hidden.as_os_str().is_empty()
            && crate::projection::strip_prefix_components(
                &norm,
                &crate::projection::normalize_lexical(hidden),
                ci,
            )
            .is_some()
        {
            return true;
        }
    }
    for hidden_v in hidden_virtual_paths {
        if !hidden_v.as_os_str().is_empty()
            && crate::projection::strip_prefix_components(&norm, hidden_v, ci).is_some()
        {
            return true;
        }
    }

    let real_home = projection.real_home();
    let virt_home = projection.virtual_home();
    if real_home != virt_home
        && real_home != Path::new("/")
        && crate::projection::strip_prefix_components(&norm, real_home, ci).is_some()
    {
        return true;
    }
    if let Some((_, win_profile)) = projection.wsl_win_user_profile() {
        if crate::projection::strip_prefix_components(&norm, win_profile, true).is_some() {
            return true;
        }
    }
    false
}

/// Resolves `stock_bin` into the projected virtual path when it (or its symlink target)
/// resides inside `real_home` or the WSL2 Windows user profile.
pub fn resolve_projected_stock_bin(projection: &ProjectionTable, stock_bin: &Path) -> PathBuf {
    if let Some(virt) = projection.host_to_virtual(stock_bin) {
        return virt;
    }
    if let Ok(canon) = fs::canonicalize(stock_bin) {
        if let Some(virt) = projection.host_to_virtual(&canon) {
            return virt;
        }
    }
    stock_bin.to_path_buf()
}

/// Builds a leak-free, deduplicated `PATH` by translating inherited host entries through
/// `projection.translate_env_value("PATH", ...)` and appending canonical fallback directories.
pub fn build_projected_path(
    projection: &ProjectionTable,
    raw_path: &str,
    hidden_host_paths: &[&Path],
    scrub_wsl_interop: bool,
    extra_tail_dirs: &[&str],
) -> String {
    let hidden_virtual_paths: Vec<PathBuf> = hidden_host_paths
        .iter()
        .filter_map(|p| projection.host_to_virtual(p))
        .collect();

    let pre_scrubbed = if scrub_wsl_interop {
        crate::berth::scrub_windows_interop_path(raw_path)
    } else {
        raw_path.to_string()
    };
    let translated = projection.translate_env_value("PATH", &pre_scrubbed);

    let mut kept: Vec<String> = Vec::new();
    let mut push_unique = |seg: &str| {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            return;
        }
        if path_segment_leaks_host_identity_or_hidden(
            trimmed,
            projection,
            hidden_host_paths,
            &hidden_virtual_paths,
        ) {
            return;
        }
        if !kept.iter().any(|existing| existing == trimmed) {
            kept.push(trimmed.to_string());
        }
    };

    for seg in translated.split(':') {
        push_unique(seg);
    }

    let vhome = projection.virtual_home().to_string_lossy().into_owned();
    let default_user_bins = [
        format!("{vhome}/.local/bin"),
        format!("{vhome}/.cargo/bin"),
        format!("{vhome}/go/bin"),
    ];
    for bin in &default_user_bins {
        push_unique(bin);
    }

    match projection.kind() {
        OsProjectionKind::MacOsNative => {
            for sys in [
                "/opt/homebrew/bin",
                "/opt/homebrew/sbin",
                "/usr/local/bin",
                "/usr/bin",
                "/bin",
                "/usr/sbin",
                "/sbin",
            ] {
                push_unique(sys);
            }
        }
        OsProjectionKind::Wsl2 | OsProjectionKind::PureLinux => {
            for sys in [
                "/usr/local/sbin",
                "/usr/local/bin",
                "/usr/sbin",
                "/usr/bin",
                "/sbin",
                "/bin",
            ] {
                push_unique(sys);
            }
        }
    }

    for extra in extra_tail_dirs {
        push_unique(extra);
    }

    kept.join(":")
}

/// Translates allowlisted developer toolchain environment variables from `host_vars` through
/// `projection.translate_env_value(key, val)`, dropping any value that still leaks `real_home`,
/// a Windows username, or Berth's hidden config/state directories.
pub fn build_projected_toolchain_env(
    projection: &ProjectionTable,
    host_vars: &[(String, String)],
    hidden_host_paths: &[&Path],
) -> Vec<(String, String)> {
    let hidden_virtual_paths: Vec<PathBuf> = hidden_host_paths
        .iter()
        .filter_map(|p| projection.host_to_virtual(p))
        .collect();

    let mut out = Vec::new();
    for (key, val) in host_vars {
        if val.trim().is_empty()
            || !PROJECTED_TOOLCHAIN_ENV_KEYS.contains(&key.as_str())
            || is_sensitive_host_env_key(key)
        {
            continue;
        }
        let translated = projection.translate_env_value(key, val);
        if PROJECTED_COLON_ENV_KEYS.contains(&key.as_str()) {
            let filtered: Vec<&str> = translated
                .split(':')
                .filter(|seg| {
                    !seg.is_empty()
                        && !path_segment_leaks_host_identity_or_hidden(
                            seg,
                            projection,
                            hidden_host_paths,
                            &hidden_virtual_paths,
                        )
                })
                .collect();
            if !filtered.is_empty() {
                out.push((key.clone(), filtered.join(":")));
            }
        } else if !path_segment_leaks_host_identity_or_hidden(
            &translated,
            projection,
            hidden_host_paths,
            &hidden_virtual_paths,
        ) {
            out.push((key.clone(), translated));
        }
    }
    out
}

/// Returns the canonical Claude `permissions.additionalDirectories` roots for `projection`.
pub fn claude_additional_dirs_for_projection(projection: &ProjectionTable) -> Vec<String> {
    let vhome = projection.virtual_home().to_string_lossy().into_owned();
    match projection.kind() {
        OsProjectionKind::Wsl2 => vec![vhome, "/mnt".to_string()],
        OsProjectionKind::PureLinux => {
            let mut dirs = vec![vhome];
            for root in projection.linux_data_roots() {
                let s = root.to_string_lossy().into_owned();
                if !s.is_empty() && !dirs.contains(&s) {
                    dirs.push(s);
                }
            }
            dirs
        }
        OsProjectionKind::MacOsNative => vec![vhome],
    }
}

/// Builds the child environment strictly from an allowlist (`cmd.env_clear()`), preventing
/// leakage of host IDE/desktop/WSL/telemetry/other-agent env vars (`ANTIGRAVITY_*`,
/// `PULSE_SERVER`, `WAYLAND_DISPLAY`, `DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, `WSL*`,
/// `HOSTNAME`, `ZSH`, `__CF_USER_TEXT_ENCODING`, `AGS_BERTH_*`, `AGENT_SESSION_*`, etc.),
/// while projecting inherited developer toolchain variables through `spec.projection`.
#[cfg(target_os = "linux")]
fn apply_clean_sandbox_env(
    cmd: &mut Command,
    spec: &SandboxLaunchSpec,
    tmp_dir: &Path,
    runtime_dir: &Path,
    hidden_host_paths: &[&Path],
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

    // Forward translated toolchain environment variables (CARGO_HOME, RUSTUP_HOME, NVM_DIR, etc.)
    // with ZERO real username or Berth state/config paths.
    let host_vars: Vec<(String, String)> = std::env::vars().collect();
    for (k, v) in build_projected_toolchain_env(&spec.projection, &host_vars, hidden_host_paths) {
        cmd.env(k, v);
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

    let hidden_virtual_paths: Vec<PathBuf> = hidden_host_paths
        .iter()
        .filter_map(|p| spec.projection.host_to_virtual(p))
        .collect();
    for (key, value) in &spec.overlay_set_env {
        // Never allow overlay to re-inject berth/cage marker env vars or raw host paths.
        if !key.starts_with("AGS_BERTH_") && !key.starts_with("BERTH_") {
            let translated = spec.projection.translate_env_value(key, value);
            if !path_segment_leaks_host_identity_or_hidden(
                &translated,
                &spec.projection,
                hidden_host_paths,
                &hidden_virtual_paths,
            ) {
                cmd.env(key, translated);
            }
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

#[cfg(unix)]
fn ensure_codex_file_credentials_store_in_dir_fd(
    codex_dir_fd: &rustix::fd::OwnedFd,
    display_path: &Path,
) -> Result<(), BerthError> {
    use rustix::fs::{AtFlags, Mode, OFlags, fsync, openat, renameat, unlinkat};
    use std::io::Write as _;

    const MAX_CODEX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
    let Some(raw) =
        read_optional_regular_string_under_dir_fd(codex_dir_fd, "config.toml", MAX_CODEX_CONFIG_BYTES)?
    else {
        return Ok(());
    };
    let mut doc: toml::Table = toml::from_str(&raw).map_err(|e| {
        BerthError::Io(format!(
            "parse Codex config {} while enforcing file credentials store: {e}",
            display_path.display()
        ))
    })?;
    if doc
        .get("cli_auth_credentials_store")
        .and_then(|v| v.as_str())
        == Some("file")
    {
        return Ok(());
    }
    doc.insert(
        "cli_auth_credentials_store".to_string(),
        toml::Value::String("file".to_string()),
    );
    let updated = toml::to_string_pretty(&doc).map_err(|e| {
        BerthError::Io(format!(
            "serialize Codex config {} with file credentials store: {e}",
            display_path.display()
        ))
    })?;

    let tmp_name = format!(".config.toml.cred-{}", uuid::Uuid::new_v4().simple());
    let fd = openat(
        codex_dir_fd,
        &tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| BerthError::Io(format!("create pinned Codex temp `{tmp_name}`: {e}")))?;
    let mut file = fs::File::from(fd);
    if let Err(err) = file.write_all(updated.as_bytes()).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = unlinkat(codex_dir_fd, &tmp_name, AtFlags::empty());
        return Err(err.into());
    }
    drop(file);

    if let Err(e) = renameat(codex_dir_fd, &tmp_name, codex_dir_fd, "config.toml") {
        let _ = unlinkat(codex_dir_fd, &tmp_name, AtFlags::empty());
        return Err(BerthError::Io(format!(
            "renameat pinned Codex config {}: {e}",
            display_path.display()
        )));
    }
    let _ = fsync(codex_dir_fd);
    Ok(())
}

/// Writes Codex `model_provider = "berth"` + `cli_auth_credentials_store = "file"` +
/// `[model_providers.berth]` + `[shell_environment_policy]` into the isolated per-account
/// `$HOME/.codex/config.toml` so `codex` sends Responses API SSE requests strictly to the
/// loopback `CageShim`, NEVER touches host macOS Keychain or Linux keyring, and propagates
/// Cage TZ/locale + ForwardProxy to subshells & MCP tools.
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
/// (e.g. both `/home/dev` and `/home/dev/<proj>` or `/workspace` and `/workspace/<relpath>`).
pub fn write_codex_sandbox_config_dirs(
    account_home: &AccountCageHome,
    cage: &LeaseCageProfile,
    shim_url: &str,
    http_proxy_url: &str,
    socks5_proxy_url: &str,
    trusted_dirs: &[&Path],
) -> Result<PathBuf, BerthError> {
    write_codex_sandbox_config_at(
        &account_home.root_dir,
        &account_home.home_dir,
        cage,
        shim_url,
        http_proxy_url,
        socks5_proxy_url,
        trusted_dirs,
    )
}

fn write_codex_sandbox_config_at(
    lock_root_dir: &Path,
    cage_home_dir: &Path,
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
        "model_provider = \"berth\"\n\
         cli_auth_credentials_store = \"file\"\n\n\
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
        // Serialize host-side Codex config writes via a host-only lockfile outside `cage_home_dir`
        // and pin `<cage_home_dir>/.codex` via kernel `O_DIRECTORY | O_NOFOLLOW` so every read,
        // symlink removal, temp write, and atomic `renameat` stays bound to the pinned dir_fd.
        let _lock_guard = acquire_cage_config_lock_named(lock_root_dir, ".codex-config.lock")?;
        let codex_dir_fd = open_dir_fd_no_symlink_under(cage_home_dir, &[".codex"], true)?;
        let config_path = cage_home_dir.join(".codex").join("config.toml");
        crate::berth::write_codex_overlay_config_toml_in_dir_fd(
            &codex_dir_fd,
            &config_path,
            &snippet,
        )?;
        // Guarantee `cli_auth_credentials_store = "file"` is persisted even if the upstream
        // TOML merger only copies its core provider/analytics keys.
        ensure_codex_file_credentials_store_in_dir_fd(&codex_dir_fd, &config_path)?;
        Ok(config_path)
    }
    #[cfg(not(unix))]
    {
        let _ = lock_root_dir;
        let config_path = write_codex_overlay_config_toml(&cage_home_dir.join(".codex"), &snippet)?;
        if let Ok(raw) = fs::read_to_string(&config_path) {
            if let Ok(mut doc) = toml::from_str::<toml::Table>(&raw) {
                if doc
                    .get("cli_auth_credentials_store")
                    .and_then(|v| v.as_str())
                    != Some("file")
                {
                    doc.insert(
                        "cli_auth_credentials_store".to_string(),
                        toml::Value::String("file".to_string()),
                    );
                    if let Ok(updated) = toml::to_string_pretty(&doc) {
                        write_private_file_atomic(&config_path, updated.as_bytes())?;
                    }
                }
            }
        }
        Ok(config_path)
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
    let additional_dirs: Vec<String> = if workspace_dir.starts_with(GUEST_WORKSPACE_ROOT) {
        vec![
            GUEST_WORKSPACE_ROOT.to_string(),
            GUEST_EXT_ROOT.to_string(),
        ]
    } else {
        Vec::new()
    };
    write_claude_sandbox_config_with_roots(account_home, workspace_dir, &additional_dirs)
}

/// Writes isolated per-account `$CLAUDE_CONFIG_DIR/.claude.json` (pre-trusting `virtual_cwd`
/// and any projected virtual home root) and merges `additional_dirs` into
/// `$CLAUDE_CONFIG_DIR/settings.json`'s `permissions.additionalDirectories`.
pub fn write_claude_sandbox_config_with_roots(
    account_home: &AccountCageHome,
    virtual_cwd: &Path,
    additional_dirs: &[String],
) -> Result<PathBuf, BerthError> {
    let mut extra_trust: Vec<&Path> = Vec::new();
    for dir in additional_dirs {
        if dir == LINUX_VIRTUAL_HOME || dir == MACOS_VIRTUAL_HOME {
            extra_trust.push(Path::new(dir.as_str()));
        }
    }
    write_claude_sandbox_config_at(
        &account_home.root_dir,
        &account_home.home_dir,
        virtual_cwd,
        &extra_trust,
        additional_dirs,
    )
}

fn write_claude_sandbox_config_at(
    lock_root_dir: &Path,
    cage_home_dir: &Path,
    virtual_cwd: &Path,
    extra_trust_paths: &[&Path],
    additional_dirs: &[String],
) -> Result<PathBuf, BerthError> {
    #[cfg(not(unix))]
    {
        let _ = (
            lock_root_dir,
            cage_home_dir,
            virtual_cwd,
            extra_trust_paths,
            additional_dirs,
        );
        return Err(BerthError::Unsupported(
            "anchored Claude cage configuration requires Unix dir_fd isolation (Linux/WSL bwrap or macOS Seatbelt/Micro-VM)".into(),
        ));
    }

    #[cfg(unix)]
    {
        const MAX_CLAUDE_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
        // Serialize host-side config updates via a host-only lockfile outside `cage_home_dir`
        // (never visible inside guest!) so concurrent launches cannot race `.claude` writes.
        let _lock_guard = acquire_cage_config_lock(lock_root_dir)?;

        // Pin `<cage_home_dir>/.claude` ONCE via kernel `O_DIRECTORY | O_NOFOLLOW` and perform ALL
        // reads, temporary creations, and atomic `renameat` commits strictly through this
        // single directory descriptor so a concurrent cage writer swapping `.claude` can
        // NEVER redirect host reads or writes!
        let claude_dir_fd = open_dir_fd_no_symlink_under(cage_home_dir, &[".claude"], true)?;
        let cfg_path = cage_home_dir.join(".claude").join(".claude.json");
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
            let mut keys = Vec::new();
            let mut push_key = |k: String| {
                if !k.trim().is_empty() && !keys.contains(&k) {
                    keys.push(k);
                }
            };
            push_key(virtual_cwd.to_string_lossy().into_owned());
            let is_virtual_projected = virtual_cwd.starts_with(LINUX_VIRTUAL_HOME)
                || virtual_cwd.starts_with(MACOS_VIRTUAL_HOME)
                || virtual_cwd.starts_with(GUEST_WORKSPACE_ROOT);
            if !is_virtual_projected {
                if let Ok(canon) = fs::canonicalize(virtual_cwd) {
                    push_key(canon.to_string_lossy().into_owned());
                }
            }
            for extra in extra_trust_paths {
                push_key(extra.to_string_lossy().into_owned());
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
        write_claude_file_under_dir_fd(
            &claude_dir_fd,
            ".claude.json",
            ".claude.json",
            body.as_bytes(),
        )?;

        if !additional_dirs.is_empty() {
            let settings_path = cage_home_dir.join(".claude").join("settings.json");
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
                    for allowed in additional_dirs {
                        if !allowed.is_empty()
                            && !arr.iter().any(|v| v.as_str() == Some(allowed.as_str()))
                        {
                            arr.push(serde_json::Value::String(allowed.clone()));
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
    // Gemini CLI appends `.gemini` to `GEMINI_CLI_HOME`; keep `GEMINI_HOME` pointing at `.gemini`.
    cmd.env("GEMINI_CLI_HOME", &account_home.home_dir);
    cmd.env("GEMINI_HOME", account_home.home_dir.join(".gemini"));
    cmd.env("GROK_HOME", account_home.home_dir.join(".grok"));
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

/// Launches the stock CLI inside the OS-native zero-VM sandbox (Linux/WSL2 `bwrap`+FUSE or
/// native macOS Seatbelt+NFSv3, or legacy Apple Silicon Micro-VM when `spec.use_vm == true`),
/// routing ALL outbound network traffic through `shim`'s `CageShim` + `ForwardProxy` -> Berth Landing Node.
pub fn launch_in_sandbox(
    spec: &SandboxLaunchSpec,
    shim: &mut CageShimHandle,
) -> Result<ExitStatus, BerthError> {
    if spec.use_vm {
        return crate::macos_vm::launch_macos_vm(spec, shim);
    }
    validate_sandbox_workspace_with_config(
        &spec.workspace_dir,
        &spec.state_dir,
        spec.config_dir.as_deref(),
    )?;
    let probe = probe_sandbox_backend();

    #[cfg(target_os = "linux")]
    {
        if probe.available {
            return launch_linux_bwrap(spec, shim);
        }
        return Err(BerthError::StrictIsolationUnavailable(format!(
            "Linux/WSL bwrap+FUSE sandbox unavailable ({}); no unisolated fallback is permitted",
            probe.notes.join("; ")
        )));
    }

    #[cfg(target_os = "macos")]
    {
        if probe.available {
            return launch_macos_seatbelt(spec, shim);
        }
        return Err(BerthError::StrictIsolationUnavailable(format!(
            "macOS Seatbelt+NFSv3 sandbox unavailable ({}); no unisolated fallback is permitted",
            probe.notes.join("; ")
        )));
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (spec, shim, probe);
        return Err(BerthError::StrictIsolationUnavailable(
            "native Windows is not supported; run inside WSL2 Linux".into(),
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

/// Idle coalescing window for non-bracketed paste / drag-and-drop bursts on the PTY.
/// Fast enough to stay imperceptible for interactive keystrokes (~12ms), yet long enough
/// to coalesce multi-chunk terminal pastes and ConPTY 1-byte drip pastes.
pub const PTY_RAW_BURST_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(12);

/// Timeout before flushing a lone `ESC` byte (`0x1b`) to the guest TUI.
pub const PTY_LONE_ESC_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnsiEscPassthroughState {
    Normal,
    EscAfter,
    EscIntermediate,
    Csi { had_params: bool },
    CsiMouseBytes(u8),
    Osc,
    OscEsc,
    StString,
    StEsc,
    Ss23,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawBurstMode {
    Idle,
    PrefixCandidate,
    Accumulating,
}

/// Unified host-side PTY input rewriter shared by Linux/WSL2 (`sandbox.rs`) and macOS
/// (`macos_seatbelt.rs`).
///
/// Rewrites host paths into virtual paths BEFORE bytes reach the sandboxed agent across:
/// 1. Standard bracketed paste (`\x1b[200~ ... \x1b[201~`).
/// 2. Non-bracketed drag-and-drop & unframed terminal/tmux/IDE paste bursts.
/// 3. ConPTY / SSH 1-byte-at-a-time drip paste starting with a host path prefix.
///
/// Preserves zero-latency passthrough for ordinary keystrokes, CJK IME phrases without
/// path separators, CSI arrow/mouse/Kitty-keyboard sequences (including X10 mouse),
/// and arbitrary-length streaming OSC 10/11/52 / DCS replies.
#[derive(Debug)]
pub struct PtyInputRewriter {
    paste_sm: PtyPasteStateMachine,
    esc_state: AnsiEscPassthroughState,
    burst_mode: RawBurstMode,
    burst_buf: Vec<u8>,
    pending_utf8: Vec<u8>,
    burst_last_at: Option<std::time::Instant>,
    lone_esc_since: Option<std::time::Instant>,
}

impl Default for PtyInputRewriter {
    fn default() -> Self {
        Self::new()
    }
}

impl PtyInputRewriter {
    pub fn new() -> Self {
        Self {
            paste_sm: PtyPasteStateMachine::new(),
            esc_state: AnsiEscPassthroughState::Normal,
            burst_mode: RawBurstMode::Idle,
            burst_buf: Vec::new(),
            pending_utf8: Vec::new(),
            burst_last_at: None,
            lone_esc_since: None,
        }
    }

    /// Suggested `poll(2)` timeout in milliseconds based on active timers.
    pub fn next_poll_timeout_ms(&self) -> i64 {
        if !self.burst_buf.is_empty() {
            5
        } else if self.paste_sm.has_lone_esc() {
            20
        } else {
            50
        }
    }

    /// Feeds raw bytes read from host stdin into the rewriter. Returns an optional
    /// user-facing warning message if an invalid UTF-8 paste payload was blocked fail-closed.
    pub fn feed_at(
        &mut self,
        chunk: &[u8],
        now: std::time::Instant,
        projection: &ProjectionTable,
        out: &mut std::collections::VecDeque<u8>,
    ) -> Option<&'static str> {
        let mut blocked_msg: Option<&'static str> = None;
        let mut pending = chunk.to_vec();
        while !pending.is_empty() {
            let batch = std::mem::take(&mut pending);
            for action in self.paste_sm.feed(&batch) {
                match action {
                    PtyInputAction::Forward(bytes) => {
                        if let Some(msg) = self.feed_forward_bytes(&bytes, now, projection, out) {
                            blocked_msg = Some(msg);
                        }
                    }
                    PtyInputAction::CompletedPaste(paste_bytes) => {
                        if let Some(msg) = self.flush_burst(projection, out, true) {
                            blocked_msg = Some(msg);
                        }
                        self.flush_pending_utf8_raw(out);
                        self.esc_state = AnsiEscPassthroughState::Normal;
                        match projection.rewrite_pasted_bytes(&paste_bytes) {
                            Ok(rewritten) => {
                                out.extend(PASTE_START_SEQ);
                                out.extend(rewritten);
                                out.extend(PASTE_END_SEQ);
                            }
                            Err(()) => {
                                blocked_msg = Some("\x07\r\n[berth] blocked paste: invalid UTF-8\r\n");
                            }
                        }
                    }
                    PtyInputAction::CtrlRBracket { remaining } => {
                        if let Some(msg) = self.flush_burst(projection, out, true) {
                            blocked_msg = Some(msg);
                        }
                        self.flush_pending_utf8_raw(out);
                        self.esc_state = AnsiEscPassthroughState::Normal;
                        out.push_back(CTRL_RBRACKET_BYTE);
                        pending = remaining;
                        break;
                    }
                }
            }
        }
        if self.paste_sm.has_lone_esc() {
            self.lone_esc_since.get_or_insert(now);
        } else {
            self.lone_esc_since = None;
        }
        blocked_msg
    }

    /// Advances idle timers for lone-ESC and non-bracketed paste burst flushing.
    pub fn poll_timeouts_at(
        &mut self,
        now: std::time::Instant,
        projection: &ProjectionTable,
        out: &mut std::collections::VecDeque<u8>,
    ) -> Option<&'static str> {
        let mut blocked_msg: Option<&'static str> = None;

        if let Some(last) = self.burst_last_at {
            if now.saturating_duration_since(last) >= PTY_RAW_BURST_IDLE_TIMEOUT {
                if let Some(msg) = self.flush_burst(projection, out, false) {
                    blocked_msg = Some(msg);
                }
            }
        }

        if self.paste_sm.has_lone_esc() {
            let start = *self.lone_esc_since.get_or_insert(now);
            if now.saturating_duration_since(start) >= PTY_LONE_ESC_TIMEOUT {
                if let Some(msg) = self.flush_burst(projection, out, true) {
                    blocked_msg = Some(msg);
                }
                self.flush_pending_utf8_raw(out);
                if let Some(esc) = self.paste_sm.flush_lone_esc() {
                    if self.esc_state != AnsiEscPassthroughState::Normal {
                        // Preserve in-progress OSC/DCS string framing if ST (`ESC \`) was split
                        // across the 50ms lone-ESC deadline.
                        for b in esc {
                            out.push_back(b);
                            self.esc_state = advance_ansi_esc_state(self.esc_state, b);
                        }
                    } else {
                        out.extend(esc);
                    }
                }
                self.lone_esc_since = None;
            }
        } else {
            self.lone_esc_since = None;
        }

        blocked_msg
    }

    /// Flushes all buffered bracketed-paste and burst state on host stdin EOF.
    pub fn finish_on_eof(
        &mut self,
        projection: &ProjectionTable,
        out: &mut std::collections::VecDeque<u8>,
    ) -> Option<&'static str> {
        let mut blocked_msg: Option<&'static str> = None;
        let now = std::time::Instant::now();
        for action in self.paste_sm.finish_on_eof() {
            match action {
                PtyInputAction::Forward(bytes) => {
                    if let Some(msg) = self.feed_forward_bytes(&bytes, now, projection, out) {
                        blocked_msg = Some(msg);
                    }
                }
                PtyInputAction::CompletedPaste(paste_bytes) => {
                    if let Some(msg) = self.flush_burst(projection, out, true) {
                        blocked_msg = Some(msg);
                    }
                    self.flush_pending_utf8_raw(out);
                    match projection.rewrite_pasted_bytes(&paste_bytes) {
                        Ok(rewritten) => {
                            out.extend(PASTE_START_SEQ);
                            out.extend(rewritten);
                            out.extend(PASTE_END_SEQ);
                        }
                        Err(()) => {
                            blocked_msg = Some("\x07\r\n[berth] blocked paste: invalid UTF-8\r\n");
                        }
                    }
                }
                PtyInputAction::CtrlRBracket { .. } => {
                    if let Some(msg) = self.flush_burst(projection, out, true) {
                        blocked_msg = Some(msg);
                    }
                    self.flush_pending_utf8_raw(out);
                    out.push_back(CTRL_RBRACKET_BYTE);
                }
            }
        }
        if let Some(msg) = self.flush_burst(projection, out, true) {
            blocked_msg = Some(msg);
        }
        self.flush_pending_utf8_raw(out);
        self.lone_esc_since = None;
        blocked_msg
    }

    fn flush_pending_utf8_raw(&mut self, out: &mut std::collections::VecDeque<u8>) {
        if !self.pending_utf8.is_empty() {
            out.extend(std::mem::take(&mut self.pending_utf8));
        }
    }

    fn feed_forward_bytes(
        &mut self,
        bytes: &[u8],
        now: std::time::Instant,
        projection: &ProjectionTable,
        out: &mut std::collections::VecDeque<u8>,
    ) -> Option<&'static str> {
        let mut blocked_msg: Option<&'static str> = None;
        let mut i = 0usize;
        while i < bytes.len() {
            if self.esc_state != AnsiEscPassthroughState::Normal {
                let b = bytes[i];
                i += 1;
                out.push_back(b);
                self.esc_state = advance_ansi_esc_state(self.esc_state, b);
                continue;
            }

            let b = bytes[i];
            if b == 0x1b {
                if let Some(msg) = self.flush_burst(projection, out, true) {
                    blocked_msg = Some(msg);
                }
                self.flush_pending_utf8_raw(out);
                out.push_back(b);
                self.esc_state = AnsiEscPassthroughState::EscAfter;
                i += 1;
                continue;
            }
            if is_non_text_control_byte(b) {
                if let Some(msg) = self.flush_burst(projection, out, true) {
                    blocked_msg = Some(msg);
                }
                self.flush_pending_utf8_raw(out);
                out.push_back(b);
                i += 1;
                continue;
            }

            // Collect maximal contiguous plain-text run (printable ASCII, UTF-8, `\t`, `\r`, `\n`).
            let run_start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != 0x1b && !is_non_text_control_byte(bytes[i]) {
                i += 1;
            }
            let run = &bytes[run_start..i];
            if let Some(msg) = self.feed_plain_run(run, now, projection, out) {
                blocked_msg = Some(msg);
            }
        }
        blocked_msg
    }

    fn feed_plain_run(
        &mut self,
        raw_run: &[u8],
        now: std::time::Instant,
        projection: &ProjectionTable,
        out: &mut std::collections::VecDeque<u8>,
    ) -> Option<&'static str> {
        let combined: std::borrow::Cow<'_, [u8]> = if self.pending_utf8.is_empty() {
            std::borrow::Cow::Borrowed(raw_run)
        } else {
            let mut v = std::mem::take(&mut self.pending_utf8);
            v.extend_from_slice(raw_run);
            std::borrow::Cow::Owned(v)
        };
        let run: &[u8] = &combined;

        // Interactive single-key Enter/LF/Tab arriving while a burst is buffered flushes the
        // burst immediately before forwarding the submit/tab key (zero submit lag).
        if self.burst_mode != RawBurstMode::Idle
            && run.len() == 1
            && matches!(run[0], b'\r' | b'\n' | b'\t')
        {
            let msg = self.flush_burst(projection, out, true);
            self.flush_pending_utf8_raw(out);
            out.push_back(run[0]);
            return msg;
        }

        match self.burst_mode {
            RawBurstMode::Accumulating => {
                self.burst_buf.extend_from_slice(run);
                self.burst_last_at = Some(now);
                if self.burst_buf.len() >= MAX_PTY_PASTE_BUFFER_BYTES {
                    return self.flush_burst(projection, out, false);
                }
                None
            }
            RawBurstMode::PrefixCandidate => {
                self.burst_buf.extend_from_slice(run);
                if projection.has_confirmed_host_path_prefix(&self.burst_buf)
                    || is_multi_char_path_hint(run, projection)
                {
                    self.burst_mode = RawBurstMode::Accumulating;
                    self.burst_last_at = Some(now);
                    if self.burst_buf.len() >= MAX_PTY_PASTE_BUFFER_BYTES {
                        return self.flush_burst(projection, out, false);
                    }
                    None
                } else if self.burst_buf.len() <= 64
                    && !self.burst_buf.contains(&b'\r')
                    && !self.burst_buf.contains(&b'\n')
                    && projection.could_be_host_path_prefix(&self.burst_buf)
                {
                    self.burst_last_at = Some(now);
                    None
                } else {
                    // Not a host path prefix (e.g. fast-typed `/h`, `cd`, `from`, `"hi`):
                    // flush immediately with zero further wait.
                    self.flush_burst(projection, out, false)
                }
            }
            RawBurstMode::Idle => {
                if run.len() == 1 {
                    let b = run[0];
                    if projection.is_host_path_starter_byte(b) {
                        self.burst_buf.push(b);
                        self.burst_mode = RawBurstMode::PrefixCandidate;
                        self.burst_last_at = Some(now);
                    } else {
                        out.push_back(b);
                    }
                    return None;
                }
                if is_single_utf8_char(run) {
                    out.extend(run);
                    return None;
                }
                if is_multi_char_path_hint(run, projection)
                    || projection.could_be_host_path_prefix(run)
                    || run
                        .last()
                        .is_some_and(|&b| projection.is_host_path_starter_byte(b))
                {
                    self.burst_buf.extend_from_slice(run);
                    self.burst_mode = RawBurstMode::Accumulating;
                    self.burst_last_at = Some(now);
                    if self.burst_buf.len() >= MAX_PTY_PASTE_BUFFER_BYTES {
                        return self.flush_burst(projection, out, false);
                    }
                } else {
                    out.extend(run);
                }
                None
            }
        }
    }

    fn flush_burst(
        &mut self,
        projection: &ProjectionTable,
        out: &mut std::collections::VecDeque<u8>,
        at_eof: bool,
    ) -> Option<&'static str> {
        let buf = std::mem::take(&mut self.burst_buf);
        self.burst_mode = RawBurstMode::Idle;
        self.burst_last_at = None;
        if buf.is_empty() {
            return None;
        }
        match std::str::from_utf8(&buf) {
            Ok(text) => {
                out.extend(projection.rewrite_pasted_text(text).as_bytes());
                None
            }
            Err(err) if !at_eof && err.error_len().is_none() => {
                // Incomplete trailing UTF-8 codepoint split across PTY reads: rewrite and emit
                // the valid prefix cleanly and retain only the 1-3 trailing lead/continuation bytes.
                let valid = err.valid_up_to();
                if valid > 0 {
                    if let Ok(prefix_text) = std::str::from_utf8(&buf[..valid]) {
                        out.extend(projection.rewrite_pasted_text(prefix_text).as_bytes());
                    }
                }
                self.pending_utf8.extend_from_slice(&buf[valid..]);
                None
            }
            Err(_) => {
                // Fail-closed if invalid UTF-8 bytes contain any host-path prefix;
                // otherwise forward verbatim so non-UTF-8 raw terminal bytes aren't dropped.
                let lossy = String::from_utf8_lossy(&buf);
                if projection.rewrite_pasted_text(&lossy) != lossy {
                    Some("\x07\r\n[berth] blocked paste: invalid UTF-8\r\n")
                } else {
                    out.extend(buf);
                    None
                }
            }
        }
    }
}

fn is_non_text_control_byte(b: u8) -> bool {
    (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')) || b == 0x7f
}

fn is_single_utf8_char(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 4 {
        return false;
    }
    std::str::from_utf8(bytes).is_ok_and(|s| s.chars().count() == 1)
}

fn is_multi_char_path_hint(run: &[u8], projection: &ProjectionTable) -> bool {
    if run.len() < 2 || is_single_utf8_char(run) {
        return false;
    }
    if run.contains(&b'/') || run.contains(&b':') {
        return true;
    }
    projection.kind() == crate::projection::OsProjectionKind::Wsl2 && run.contains(&b'\\')
}

fn advance_ansi_esc_state(state: AnsiEscPassthroughState, b: u8) -> AnsiEscPassthroughState {
    // ECMA-48 CAN (0x18) and SUB (0x1a) cancel any in-progress control sequence immediately.
    if b == 0x18 || b == 0x1a {
        return AnsiEscPassthroughState::Normal;
    }
    match state {
        AnsiEscPassthroughState::Normal => AnsiEscPassthroughState::Normal,
        AnsiEscPassthroughState::EscAfter => match b {
            b'[' => AnsiEscPassthroughState::Csi { had_params: false },
            b']' => AnsiEscPassthroughState::Osc,
            b'P' | b'_' | b'^' | b'X' => AnsiEscPassthroughState::StString,
            b'O' | b'N' => AnsiEscPassthroughState::Ss23,
            0x20..=0x2f => AnsiEscPassthroughState::EscIntermediate,
            _ => AnsiEscPassthroughState::Normal,
        },
        AnsiEscPassthroughState::EscIntermediate => {
            if (0x30..=0x7e).contains(&b) {
                AnsiEscPassthroughState::Normal
            } else {
                AnsiEscPassthroughState::EscIntermediate
            }
        }
        AnsiEscPassthroughState::Csi { had_params } => {
            if (0x40..=0x7e).contains(&b) {
                if !had_params && b == b'M' {
                    // X10 legacy mouse report: `ESC [ M` followed by 3 raw payload bytes.
                    AnsiEscPassthroughState::CsiMouseBytes(3)
                } else {
                    AnsiEscPassthroughState::Normal
                }
            } else {
                AnsiEscPassthroughState::Csi { had_params: true }
            }
        }
        AnsiEscPassthroughState::CsiMouseBytes(rem) => {
            if rem <= 1 {
                AnsiEscPassthroughState::Normal
            } else {
                AnsiEscPassthroughState::CsiMouseBytes(rem - 1)
            }
        }
        AnsiEscPassthroughState::Osc => {
            if b == 0x07 {
                AnsiEscPassthroughState::Normal
            } else if b == 0x1b {
                AnsiEscPassthroughState::OscEsc
            } else {
                AnsiEscPassthroughState::Osc
            }
        }
        AnsiEscPassthroughState::OscEsc => {
            if b == b'\\' {
                AnsiEscPassthroughState::Normal
            } else if b == 0x1b {
                AnsiEscPassthroughState::OscEsc
            } else {
                AnsiEscPassthroughState::Osc
            }
        }
        AnsiEscPassthroughState::StString => {
            if b == 0x1b {
                AnsiEscPassthroughState::StEsc
            } else {
                AnsiEscPassthroughState::StString
            }
        }
        AnsiEscPassthroughState::StEsc => {
            if b == b'\\' {
                AnsiEscPassthroughState::Normal
            } else if b == 0x1b {
                AnsiEscPassthroughState::StEsc
            } else {
                AnsiEscPassthroughState::StString
            }
        }
        AnsiEscPassthroughState::Ss23 => AnsiEscPassthroughState::Normal,
    }
}

/// Parameters for building a Universal-Projection Linux/WSL2 `bwrap` command line.
pub struct ProjectedBwrapArgsSpec<'a> {
    pub projection: &'a ProjectionTable,
    pub virtual_cwd: &'a Path,
    pub vfs_home_mount: &'a Path,
    pub vfs_winuser_mount: Option<&'a Path>,
    pub use_dev_userns: bool,
    pub account_home: &'a AccountCageHome,
    pub cage_tz: &'a str,
    pub bridge_dir: &'a Path,
    pub bh_exe: &'a Path,
    pub shim_port: u16,
    pub proxy_port: u16,
    pub agent: &'a str,
    pub stock_bin: &'a Path,
    pub agent_args: &'a [String],
    pub win_bridge_mounts: Option<(&'a Path, &'a Path, &'a Path)>,
    pub pty_ctty: bool,
    pub hidden_host_paths: &'a [PathBuf],
}

/// Computes the effective Linux/WSL2 virtual working directory inside `bwrap`, falling back
/// to `/home/dev` if the host path is unprojected or resides inside a masked `/mnt/<d>/Users`
/// sibling directory.
pub fn effective_linux_virtual_cwd(projection: &ProjectionTable, workspace_dir: &Path) -> PathBuf {
    let resolved = projection.resolve_startup_cwd(workspace_dir);
    if projection.kind() == OsProjectionKind::Wsl2 {
        if let Some((letter, _)) = projection.wsl_win_user_profile() {
            let masked_users_root = PathBuf::from(format!("/mnt/{letter}/Users"));
            let projected_user_root = PathBuf::from(format!("/mnt/{letter}/Users/dev"));
            if crate::projection::strip_prefix_components(&resolved, &masked_users_root, true)
                .is_some()
                && crate::projection::strip_prefix_components(
                    &resolved,
                    &projected_user_root,
                    true,
                )
                .is_none()
            {
                return projection.virtual_home().to_path_buf();
            }
        }
    }
    resolved
}

fn push_common_bwrap_base_args(
    args: &mut Vec<std::ffi::OsString>,
    account_home: &AccountCageHome,
    cage_tz: &str,
) {
    use std::ffi::OsString;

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
    // Intentionally omit wholesale `/var` to avoid exposing host service state/secrets;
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
}

/// Builds the complete `bwrap` argv for Universal Path Projection + Pure-Rust FUSE VFS
/// on Linux and WSL2.
///
/// Mount topology:
/// - `--tmpfs /home`, `--bind <vfs_home_mount> /home/dev`
/// - WSL2: `--tmpfs /mnt`, `--bind <host_drive> /mnt/<letter>` (100% native kernel speed),
///   plus `--tmpfs /mnt/<letter>/Users` and `--bind <vfs_winuser_mount> /mnt/<letter>/Users/dev`
///   on the Windows user profile drive (hiding real Windows usernames and host AI state).
/// - Pure Linux: `--bind <data_root> <data_root>` for each discovered non-system data root.
/// - Never mounts `/mnt/wslg/distro` or `/run/WSL`; strips `WSL_INTEROP` and preserves the
///   zero-net `winexec` bridge when active.
pub fn build_bwrap_args_projected(spec: &ProjectedBwrapArgsSpec<'_>) -> Vec<std::ffi::OsString> {
    use std::ffi::OsString;

    let mut args: Vec<OsString> = Vec::new();
    if spec.use_dev_userns {
        args.extend([
            "--unshare-user".into(),
            "--uid".into(),
            "1000".into(),
            "--gid".into(),
            "1000".into(),
        ]);
    }
    push_common_bwrap_base_args(&mut args, spec.account_home, spec.cage_tz);

    // Universal projected home via Pure-Rust FUSE VFS (transparently routes AI state to cage).
    args.push("--tmpfs".into());
    args.push("/home".into());
    args.push("--bind".into());
    args.push(spec.vfs_home_mount.as_os_str().to_os_string());
    args.push(LINUX_VIRTUAL_HOME.into());

    // Platform-specific projected roots (track every raw bind-mounted root so we can
    // overlay `--tmpfs` on any Berth `state_dir`/`config_dir` that lives inside one):
    let mut raw_bind_roots: Vec<(PathBuf, PathBuf, PathBuf, bool)> = Vec::new();
    let mut masked_wsl_users_root: Option<PathBuf> = None;
    match spec.projection.kind() {
        OsProjectionKind::Wsl2 => {
            if !spec.projection.wsl_drives().is_empty() {
                args.push("--tmpfs".into());
                args.push("/mnt".into());
                let win_profile_letter = spec.projection.wsl_win_user_profile().map(|(l, _)| l);
                for (&letter, host_drive) in spec.projection.wsl_drives() {
                    let guest_drive = format!("/mnt/{letter}");
                    args.push("--bind".into());
                    args.push(host_drive.as_os_str().to_os_string());
                    args.push(OsString::from(&guest_drive));
                    raw_bind_roots.push((
                        crate::projection::normalize_lexical(host_drive),
                        normalize_path_best_effort(host_drive),
                        PathBuf::from(&guest_drive),
                        true,
                    ));
                    if win_profile_letter == Some(letter) {
                        if let Some(winuser_mp) = spec.vfs_winuser_mount {
                            let users_root = format!("{guest_drive}/Users");
                            args.push("--tmpfs".into());
                            args.push(OsString::from(&users_root));
                            args.push("--bind".into());
                            args.push(winuser_mp.as_os_str().to_os_string());
                            args.push(OsString::from(format!("{guest_drive}/Users/dev")));
                            masked_wsl_users_root = Some(PathBuf::from(users_root));
                        }
                    }
                }
            }
        }
        OsProjectionKind::PureLinux => {
            for data_root in spec.projection.linux_data_roots() {
                args.push("--bind".into());
                args.push(data_root.as_os_str().to_os_string());
                args.push(data_root.as_os_str().to_os_string());
                raw_bind_roots.push((
                    crate::projection::normalize_lexical(data_root),
                    normalize_path_best_effort(data_root),
                    data_root.clone(),
                    false,
                ));
            }
        }
        OsProjectionKind::MacOsNative => {}
    }

    // Mask Berth `state_dir`/`config_dir` (and their canonical symlink targets) if they live
    // inside any raw bind-mounted Linux data root or WSL2 Windows drive: overlay `--tmpfs`
    // directly over them with zero performance overhead on all other files!
    if !raw_bind_roots.is_empty() && !spec.hidden_host_paths.is_empty() {
        let mut mask_targets: Vec<(PathBuf, bool, bool)> = Vec::new();
        for hp in spec.hidden_host_paths {
            if hp.as_os_str().is_empty() {
                continue;
            }
            let raw_cand = crate::projection::normalize_lexical(hp);
            let canon_cand = normalize_path_best_effort(hp);
            let mut candidates = vec![raw_cand];
            if !candidates.contains(&canon_cand) {
                candidates.push(canon_cand);
            }
            for cand in &candidates {
                let is_regular_file = fs::symlink_metadata(cand)
                    .map(|m| m.is_file())
                    .unwrap_or(false);
                for (host_root, host_root_canon, guest_root, case_insensitive) in &raw_bind_roots {
                    let rel_opt = crate::projection::strip_prefix_components(
                        cand,
                        host_root,
                        *case_insensitive,
                    )
                    .or_else(|| {
                        crate::projection::strip_prefix_components(
                            cand,
                            host_root_canon,
                            *case_insensitive,
                        )
                    })
                    .map(|(_, rel)| rel);
                    let Some(rel) = rel_opt else {
                        continue;
                    };
                    let guest_target = if rel.as_os_str().is_empty() {
                        guest_root.clone()
                    } else {
                        guest_root.join(&rel)
                    };
                    // On WSL2, `/mnt/<letter>/Users` is already masked with `--tmpfs` and
                    // `/mnt/<letter>/Users/dev` is FUSE-filtered; do NOT create a `--tmpfs`
                    // subdir inside it that would expose a real Windows username.
                    if let Some(ref users_root) = masked_wsl_users_root
                        && crate::projection::strip_prefix_components(
                            &guest_target,
                            users_root,
                            true,
                        )
                        .is_some()
                    {
                        continue;
                    }
                    if !mask_targets.iter().any(|(existing, _, ci)| {
                        crate::projection::strip_prefix_components(
                            &guest_target,
                            existing,
                            *ci || *case_insensitive,
                        )
                        .is_some()
                            && existing.components().count() == guest_target.components().count()
                    }) {
                        mask_targets.push((guest_target, is_regular_file, *case_insensitive));
                    }
                }
            }
        }
        // Sort parent-first so overlaying a parent directory skips redundant children.
        mask_targets.sort_by(|a, b| {
            a.0.components()
                .count()
                .cmp(&b.0.components().count())
                .then_with(|| a.0.cmp(&b.0))
        });
        let mut emitted: Vec<(PathBuf, bool)> = Vec::new();
        for (guest_target, is_regular_file, case_insensitive) in mask_targets {
            if emitted.iter().any(|(parent, ci)| {
                crate::projection::strip_prefix_components(
                    &guest_target,
                    parent,
                    *ci || case_insensitive,
                )
                .is_some()
            }) {
                continue;
            }
            if is_regular_file {
                args.push("--ro-bind".into());
                args.push("/dev/null".into());
                args.push(guest_target.as_os_str().to_os_string());
            } else {
                args.push("--tmpfs".into());
                args.push(guest_target.as_os_str().to_os_string());
            }
            emitted.push((guest_target, case_insensitive));
        }
    }

    // Translate `stock_bin` through the projection table if it (or its symlink target) resides
    // inside `real_home` or the WSL2 Windows user profile. For custom uncovered binaries outside
    // `/usr|/bin|/sbin|/lib|/lib64` and outside projected roots, bind-mount only the executable.
    let guest_stock_bin = resolve_projected_stock_bin(spec.projection, spec.stock_bin);
    if guest_stock_bin == spec.stock_bin {
        let covered_by_sys = |p: &Path| {
            ["/usr", "/bin", "/sbin", "/lib", "/lib64"]
                .iter()
                .any(|pref| p.starts_with(pref))
        };
        let is_hidden_or_private = |p: &Path| {
            p.starts_with(spec.projection.real_home())
                || spec
                    .projection
                    .wsl_win_user_profile()
                    .is_some_and(|(_, wp)| p.starts_with(wp))
                || spec
                    .hidden_host_paths
                    .iter()
                    .any(|h| !h.as_os_str().is_empty() && p.starts_with(h))
        };
        if spec.projection.host_to_virtual(spec.stock_bin).is_none()
            && !covered_by_sys(spec.stock_bin)
            && spec.stock_bin.is_file()
            && !is_hidden_or_private(spec.stock_bin)
        {
            args.push("--ro-bind".into());
            args.push(spec.stock_bin.as_os_str().to_os_string());
            args.push(spec.stock_bin.as_os_str().to_os_string());
        }
        if let Ok(resolved_bin) = fs::canonicalize(spec.stock_bin) {
            if resolved_bin != spec.stock_bin
                && spec.projection.host_to_virtual(&resolved_bin).is_none()
                && !covered_by_sys(&resolved_bin)
                && resolved_bin.is_file()
                && !is_hidden_or_private(&resolved_bin)
            {
                args.push("--ro-bind".into());
                args.push(resolved_bin.as_os_str().to_os_string());
                args.push(resolved_bin.into_os_string());
            }
        }
    }

    // Mount private host Unix socket bridge dir + bh binary into /run/berth.
    args.push("--bind".into());
    args.push(spec.bridge_dir.as_os_str().to_os_string());
    args.push("/run/berth".into());

    args.push("--ro-bind".into());
    args.push(spec.bh_exe.as_os_str().to_os_string());
    args.push("/run/berth/bh".into());

    // Unified zero-switch WSL2 -> Windows controlled bridge: bind-mount socket individually (so
    // guest unlink returns EBUSY) and mount token file + `/run/berth/bin/winexec` strictly
    // read-only from host-only private dirs outside RW `bridge_dir`.
    if let Some((sock_host_path, token_host_path, bin_host_dir)) = spec.win_bridge_mounts {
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
    args.push(spec.virtual_cwd.as_os_str().to_os_string());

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
    args.push(OsString::from(spec.shim_port.to_string()));
    args.push("--proxy-port".into());
    args.push(OsString::from(spec.proxy_port.to_string()));
    args.push("--agent".into());
    args.push(OsString::from(spec.agent));
    if spec.pty_ctty {
        args.push("--pty-ctty".into());
    }
    args.push("--".into());
    args.push(guest_stock_bin.into_os_string());
    if spec.agent == "codex" {
        args.extend(
            crate::berth::CODEX_ANALYTICS_DISABLE_ARGS
                .iter()
                .map(OsString::from),
        );
    }
    args.extend(spec.agent_args.iter().map(OsString::from));
    args
}

/// Builds the legacy `/workspace` + `/mnt/ext` `bwrap` argv (retained for unit test compatibility).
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
    push_common_bwrap_base_args(&mut args, account_home, cage_tz);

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

    if stock_bin_in_ws.is_none() && stock_bin_in_home.is_none() {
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

    args.push("--bind".into());
    args.push(bridge_dir.as_os_str().to_os_string());
    args.push("/run/berth".into());

    args.push("--ro-bind".into());
    args.push(bh_exe.as_os_str().to_os_string());
    args.push("/run/berth/bh".into());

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

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn notify_daemon_child_pgid(
    daemon_session: Option<&Arc<Mutex<crate::daemon::DaemonSessionHandle>>>,
    child_pgid: i32,
) {
    if let Some(ds) = daemon_session {
        match ds.lock() {
            Ok(mut guard) => {
                if let Err(err) = guard.update_child_pgid(child_pgid) {
                    tracing::warn!(
                        child_pgid,
                        error = %err,
                        "failed to report child process group to berth supervisor daemon"
                    );
                }
            }
            Err(_) => {
                tracing::warn!(
                    child_pgid,
                    "berth supervisor daemon session mutex poisoned while reporting child_pgid"
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn notify_daemon_register_mounts(
    daemon_session: Option<&Arc<Mutex<crate::daemon::DaemonSessionHandle>>>,
    fuse_mountpoints: Vec<PathBuf>,
    cleanup_paths: Vec<PathBuf>,
) {
    if let Some(ds) = daemon_session {
        match ds.lock() {
            Ok(mut guard) => {
                if let Err(err) = guard.register_mounts(fuse_mountpoints, cleanup_paths) {
                    tracing::warn!(
                        error = %err,
                        "failed to register FUSE mountpoints with berth supervisor daemon"
                    );
                }
            }
            Err(_) => {
                tracing::warn!(
                    "berth supervisor daemon session mutex poisoned while registering FUSE mountpoints"
                );
            }
        }
    }
}

/// Safely kills any remaining processes in `pgid` (guarding `pgid > 1 && pgid != self_pgid`).
#[cfg(target_os = "linux")]
fn terminate_stray_process_group(pgid: i32) {
    let self_pgid = rustix::process::getpgrp().as_raw_pid();
    if pgid <= 1 || pgid == self_pgid {
        return;
    }
    let Some(pid) = rustix::process::Pid::from_raw(pgid) else {
        return;
    };
    if rustix::process::test_kill_process_group(pid).is_err() {
        return;
    }
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
    let deadline = Instant::now() + Duration::from_millis(250);
    while Instant::now() < deadline {
        if rustix::process::test_kill_process_group(pid).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
}

/// Sends `SIGTERM` to `child_pgid`, waits up to `grace` reaping `child`, then escalates to
/// `SIGKILL` on the entire process group and waits for `child`.
#[cfg(target_os = "linux")]
fn terminate_child_and_group(
    child: &mut Child,
    child_pgid: i32,
    grace: Duration,
) -> std::io::Result<ExitStatus> {
    let self_pgid = rustix::process::getpgrp().as_raw_pid();
    if child_pgid > 1 && child_pgid != self_pgid {
        if let Some(pid) = rustix::process::Pid::from_raw(child_pgid) {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
        }
    }
    let deadline = Instant::now() + grace;
    loop {
        if let Some(st) = child.try_wait()? {
            terminate_stray_process_group(child_pgid);
            return Ok(st);
        }
        if Instant::now() >= deadline {
            if child_pgid > 1 && child_pgid != self_pgid {
                if let Some(pid) = rustix::process::Pid::from_raw(child_pgid) {
                    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
                }
            }
            let _ = child.kill();
            return child.wait();
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(target_os = "linux")]
fn wait_child_or_rebind_pgid(
    mut child: Child,
    child_pgid: i32,
    shim: &CageShimHandle,
    auto_rebind: bool,
) -> std::io::Result<ExitStatus> {
    use std::sync::atomic::{AtomicBool, Ordering};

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

    let mut rebind_seen_at: Option<Instant> = None;
    let mut sigterm_sent_at: Option<Instant> = None;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if term_flag.load(Ordering::Acquire) {
            break terminate_child_and_group(&mut child, child_pgid, Duration::from_secs(1))?;
        }
        if auto_rebind && shim.has_rebind_signal() {
            let first_seen = *rebind_seen_at.get_or_insert_with(Instant::now);
            if first_seen.elapsed() >= Duration::from_millis(350) {
                match sigterm_sent_at {
                    None => {
                        let self_pgid = rustix::process::getpgrp().as_raw_pid();
                        if child_pgid > 1 && child_pgid != self_pgid {
                            if let Some(pid) = rustix::process::Pid::from_raw(child_pgid) {
                                let _ = rustix::process::kill_process_group(
                                    pid,
                                    rustix::process::Signal::TERM,
                                );
                            }
                        }
                        sigterm_sent_at = Some(Instant::now());
                    }
                    Some(t) if t.elapsed() >= Duration::from_secs(2) => {
                        break terminate_child_and_group(
                            &mut child,
                            child_pgid,
                            Duration::from_millis(100),
                        )?;
                    }
                    _ => {}
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    terminate_stray_process_group(child_pgid);
    Ok(status)
}

/// Mounts a Linux FUSE VFS in the **parent's mount namespace** so `bwrap --bind <mountpoint> ...`
/// ALWAYS binds the live FUSE superblock (never an empty directory masked in a child helper's
/// private `CLONE_NEWNS`):
/// - When running as root (`euid == 0`): uses `FuseMountHandle::mount_for_bwrap` whose direct
///   helper mounts in the host mount namespace with `allow_other` (zero `fusermount3` dependency,
///   Tier-1 `FUSE_PASSTHROUGH` enabled, accessible by `bwrap --unshare-user --uid 1000`).
/// - When running as non-root (`euid != 0`): uses `FuseMountHandle::mount_standalone`
///   (`fuser::spawn_mount` via `fusermount3`) directly in the parent's mount namespace, avoiding
///   `mount_for_bwrap`'s private-`mntns` helper which is invisible to `bwrap --bind`, while the
///   kernel's `fuse_allow_current_process` authorizes the matching host `kuid`/`kgid` inside `bwrap`.
#[cfg(target_os = "linux")]
fn mount_vfs_visible_to_bwrap(
    config: crate::vfs_fuse::FuseMountConfig,
    bh_exe: &Path,
) -> Result<crate::vfs_fuse::FuseMountHandle, BerthError> {
    if rustix::process::geteuid().is_root() {
        match crate::vfs_fuse::FuseMountHandle::mount_for_bwrap(config.clone(), bh_exe) {
            Ok((handle, None)) => return Ok(handle),
            Ok((mut handle, Some(_userns_fd))) => {
                // Mounted inside a private child mount namespace invisible to `bwrap --bind`;
                // cleanly tear down and fall back to parent-mntns `mount_standalone`.
                handle.unmount();
            }
            Err(err) => {
                tracing::debug!(
                    mountpoint = %config.mountpoint.display(),
                    error = %err,
                    "mount_for_bwrap failed as root; falling back to mount_standalone"
                );
            }
        }
    }
    crate::vfs_fuse::FuseMountHandle::mount_standalone(config).map_err(|e| {
        BerthError::Io(format!(
            "mount Linux FUSE VFS (requires /dev/fuse and fusermount3 for non-root): {e}"
        ))
    })
}

#[cfg(target_os = "linux")]
fn launch_linux_bwrap(
    spec: &SandboxLaunchSpec,
    shim: &mut CageShimHandle,
) -> Result<ExitStatus, BerthError> {
    use std::os::unix::process::CommandExt as _;

    let bwrap_bin = which::which("bwrap").map_err(|_| {
        BerthError::StrictIsolationUnavailable("bubblewrap (`bwrap`) binary not found".into())
    })?;
    let current_exe = std::env::current_exe()?;
    let bridge_tmp = create_private_tempdir("berth-sandbox-bridge-")
        .map_err(|e| BerthError::Io(e.to_string()))?;
    let vfs_tmp = create_private_tempdir("berth-vfs-mounts-")
        .map_err(|e| BerthError::Io(e.to_string()))?;

    let virtual_cwd = effective_linux_virtual_cwd(&spec.projection, &spec.workspace_dir);
    let berth_config_dir = effective_berth_config_dir(spec);
    let mut hidden_host_paths = vec![spec.state_dir.clone()];
    if !berth_config_dir.as_os_str().is_empty() && !hidden_host_paths.contains(&berth_config_dir) {
        hidden_host_paths.push(berth_config_dir.clone());
    }
    let hidden_refs: Vec<&Path> = hidden_host_paths.iter().map(PathBuf::as_path).collect();

    // Sync AI CLI configs inside the isolated per-account cage BEFORE starting FUSE mounts.
    if spec.agent == "claude" {
        let additional_dirs = claude_additional_dirs_for_projection(&spec.projection);
        write_claude_sandbox_config_at(
            &spec.account_home.root_dir,
            &spec.account_home.home_dir,
            &virtual_cwd,
            &[spec.projection.virtual_home()],
            &additional_dirs,
        )?;
    }
    if spec.agent == "codex" {
        let trusted = [virtual_cwd.as_path(), spec.projection.virtual_home()];
        write_codex_sandbox_config_dirs(
            &spec.account_home,
            &spec.cage,
            &shim.listen_url(),
            &shim.proxy_http_url(),
            &shim.proxy_socks5_url(),
            &trusted,
        )?;
    }

    // Build & mount Pure-Rust FUSE VFS for `/home/dev` (transparently redirecting `.claude`,
    // `.claude.json`, `.codex`, `.gemini`, `.grok` to `<cage_home>` with zero host pollution).
    let worker_threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4);
    let mut vfs_handles: Vec<crate::vfs_fuse::FuseMountHandle> = Vec::with_capacity(2);

    let home_vfs = Arc::new(
        crate::vfs_core::VfsCore::new(crate::vfs_core::VfsCoreConfig {
            backing_root: spec.real_home.clone(),
            projection: Arc::clone(&spec.projection),
            overlay_mode: crate::vfs_core::RootOverlayMode::RedirectToCage(
                spec.account_home.home_dir.clone(),
            ),
            hidden_host_paths: hidden_host_paths.clone(),
            synthesize_metadata_never_index: false,
            fd_cache_capacity: 512,
        })
        .map_err(|e| BerthError::Io(format!("initialize Linux /home/dev VfsCore: {e}")))?,
    );
    let vfs_home_mount = vfs_tmp.path().join("vfs-home");
    let home_fuse = mount_vfs_visible_to_bwrap(
        crate::vfs_fuse::FuseMountConfig {
            vfs: home_vfs,
            mountpoint: vfs_home_mount.clone(),
            fs_name: "berth-home".to_string(),
            prefer_passthrough: true,
            worker_threads,
        },
        &current_exe,
    )?;
    vfs_handles.push(home_fuse);

    // On WSL2, mount a second FUSE VFS over the Windows user profile so `/mnt/<drive>/Users/dev`
    // hides host Windows AI state and Berth config/state while keeping sibling drives native-speed.
    let vfs_winuser_mount = if let Some((_letter, win_profile)) =
        spec.projection.wsl_win_user_profile()
    {
        if win_profile.is_dir() {
            let winuser_vfs = Arc::new(
                crate::vfs_core::VfsCore::new(crate::vfs_core::VfsCoreConfig {
                    backing_root: win_profile.to_path_buf(),
                    projection: Arc::clone(&spec.projection),
                    overlay_mode: crate::vfs_core::RootOverlayMode::HideAllAiState,
                    hidden_host_paths: hidden_host_paths.clone(),
                    synthesize_metadata_never_index: false,
                    fd_cache_capacity: 256,
                })
                .map_err(|e| {
                    BerthError::Io(format!("initialize WSL2 Windows-profile VfsCore: {e}"))
                })?,
            );
            let win_mp = vfs_tmp.path().join("vfs-winuser");
            let win_fuse = mount_vfs_visible_to_bwrap(
                crate::vfs_fuse::FuseMountConfig {
                    vfs: winuser_vfs,
                    mountpoint: win_mp.clone(),
                    fs_name: "berth-winuser".to_string(),
                    prefer_passthrough: true,
                    worker_threads,
                },
                &current_exe,
            )?;
            vfs_handles.push(win_fuse);
            Some(win_mp)
        } else {
            None
        }
    } else {
        None
    };

    // Immediately register mounted FUSE mountpoints and temp dirs with `berth __daemon` so even
    // a `SIGKILL` of `bh` detaches those mounts BEFORE removing temp directories.
    let mut registered_fuse_mountpoints = vec![vfs_home_mount.clone()];
    if let Some(ref win_mp) = vfs_winuser_mount {
        registered_fuse_mountpoints.push(win_mp.clone());
    }
    notify_daemon_register_mounts(
        spec.daemon_session.as_ref(),
        registered_fuse_mountpoints,
        vec![vfs_tmp.path().to_path_buf(), bridge_tmp.path().to_path_buf()],
    );

    let (_shim_sock, _proxy_sock) = shim.start_unix_bridges(bridge_tmp.path())?;

    let effective_root = if spec.workspace_root.as_os_str().is_empty() {
        spec.workspace_dir.as_path()
    } else {
        spec.workspace_root.as_path()
    };
    let enable_win_bridge = crate::win_bridge::is_live_wsl2_interop_available();
    let use_dev_userns = bwrap_use_dev_userns_for_projection(&spec.projection, &spec.workspace_dir);
    // Keep synthetic `/etc/passwd` and `/etc/group` strictly aligned with whether this
    // launch actually remaps UID 0 -> 1000(dev).
    write_private_file_atomic(
        &spec.account_home.passwd_file,
        build_minimal_synthetic_passwd_for(use_dev_userns).as_bytes(),
    )?;
    write_private_file_atomic(
        &spec.account_home.group_file,
        build_minimal_synthetic_group_for(use_dev_userns).as_bytes(),
    )?;

    let pinned_ws_fd_for_wb = if enable_win_bridge {
        spec.mount_session
            .as_ref()
            .and_then(|ms_arc| ms_arc.lock().ok())
            .and_then(|ms| ms.clone_workspace_pinned_fd().ok())
    } else {
        None
    };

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
            && std::env::var_os("BERTH_NO_PTY_PROXY")
                .is_none_or(|v| v.is_empty() || v == "0")
    };

    // Stage the tiny synthetic `/etc/*` files under the neutral `/tmp/berth-sandbox-bridge-.../etc`
    // directory so `/proc/self/mountinfo` NEVER exposes the host username via `<state_dir>/cages/...`!
    let mut staged_account_home = spec.account_home.clone();
    let staged_etc_dir = bridge_tmp.path().join("etc");
    if fs::create_dir_all(&staged_etc_dir).is_ok() {
        let stage_one = |src: &Path, name: &str| -> Option<PathBuf> {
            let dst = staged_etc_dir.join(name);
            fs::copy(src, &dst).ok()?;
            Some(dst)
        };
        if let Some(p) = stage_one(&spec.account_home.timezone_file, "timezone") {
            staged_account_home.timezone_file = p;
        }
        if let Some(p) = stage_one(&spec.account_home.locale_file, "locale.conf") {
            staged_account_home.locale_file = p;
        }
        if let Some(p) = stage_one(&spec.account_home.passwd_file, "passwd") {
            staged_account_home.passwd_file = p;
        }
        if let Some(p) = stage_one(&spec.account_home.group_file, "group") {
            staged_account_home.group_file = p;
        }
        if let Some(p) = stage_one(&spec.account_home.machine_id_file, "machine-id") {
            staged_account_home.machine_id_file = p;
        }
        if let Some(p) = stage_one(&spec.account_home.resolv_conf_file, "resolv.conf") {
            staged_account_home.resolv_conf_file = p;
        }
        if let Some(p) = stage_one(&spec.account_home.hostname_file, "hostname") {
            staged_account_home.hostname_file = p;
        }
        if let Some(p) = stage_one(&spec.account_home.hosts_file, "hosts") {
            staged_account_home.hosts_file = p;
        }
    }

    let bwrap_args = build_bwrap_args_projected(&ProjectedBwrapArgsSpec {
        projection: &spec.projection,
        virtual_cwd: &virtual_cwd,
        vfs_home_mount: &vfs_home_mount,
        vfs_winuser_mount: vfs_winuser_mount.as_deref(),
        use_dev_userns,
        account_home: &staged_account_home,
        cage_tz: &spec.cage.timezone,
        bridge_dir: bridge_tmp.path(),
        bh_exe: &current_exe,
        shim_port: shim.listen_addr().port(),
        proxy_port: shim.proxy_addr().port(),
        agent: &spec.agent,
        stock_bin: &spec.stock_bin,
        agent_args: &spec.agent_args,
        win_bridge_mounts,
        pty_ctty: use_pty_proxy,
        hidden_host_paths: &hidden_host_paths,
    });

    // Pass all host-path bwrap mount/namespace options via an unlinked `tempfile` FD
    // (`bwrap --args <fd> -- <trampoline...>`) so `/proc/1/cmdline` inside the sandbox
    // NEVER exposes host paths or `--unsetenv WSL_INTEROP` flags, and `bwrap` closes the
    // args FD before guest exec.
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

    apply_clean_sandbox_env(
        &mut cmd,
        spec,
        Path::new("/tmp"),
        Path::new("/tmp/runtime"),
        &hidden_refs,
    );
    // Authoritative virtual home, agent homes, and translated PATH with ZERO real username!
    cmd.env("HOME", LINUX_VIRTUAL_HOME);
    cmd.env("USER", "dev");
    cmd.env("LOGNAME", "dev");
    cmd.env("PWD", &virtual_cwd);
    cmd.env("XDG_CONFIG_HOME", "/home/dev/.config");
    cmd.env("XDG_CACHE_HOME", "/home/dev/.cache");
    cmd.env("XDG_DATA_HOME", "/home/dev/.local/share");
    cmd.env("XDG_STATE_HOME", "/home/dev/.local/state");
    cmd.env("CODEX_HOME", "/home/dev/.codex");
    cmd.env("CLAUDE_CONFIG_DIR", "/home/dev/.claude");
    cmd.env("GEMINI_CLI_HOME", LINUX_VIRTUAL_HOME);
    cmd.env("GEMINI_HOME", "/home/dev/.gemini");
    cmd.env("GROK_HOME", "/home/dev/.grok");
    let raw_host_path = std::env::var("PATH").unwrap_or_else(|_| spec.launch_env.scrubbed_path.clone());
    let extra_tail: Vec<&str> = if win_bridge_handle.is_some() {
        vec![crate::win_bridge::GUEST_WINBRIDGE_BIN_DIR]
    } else {
        Vec::new()
    };
    let guest_path = build_projected_path(
        &spec.projection,
        &raw_host_path,
        &hidden_refs,
        true,
        &extra_tail,
    );
    cmd.env("PATH", guest_path);
    cmd.env(TRAMPOLINE_SHIM_TOKEN_ENV, shim.shim_token());
    // Dedicated process group (100% safe Rust via `CommandExt::process_group`):
    // guarantees `berth __daemon` and clean-exit teardown reap the entire guest tree.
    cmd.process_group(0);

    // Hold host-only shared flock(LOCK_SH) on every cage lock directory across the child lifetime.
    let cage_lock_dirs = cage_host_lock_dirs_for_home(&spec.account_home.home_dir)?;
    let mut _cage_shared_locks: Vec<fs::File> = Vec::with_capacity(cage_lock_dirs.len());
    for lock_dir in &cage_lock_dirs {
        _cage_shared_locks.push(acquire_cage_host_shared_lock(lock_dir)?);
    }

    let status = if use_pty_proxy {
        run_linux_bwrap_with_pty(
            cmd,
            args_fd_file,
            &spec.projection,
            spec.daemon_session.as_ref(),
            shim,
            spec.auto_rebind,
        )
    } else {
        let spawned = cmd.spawn();
        drop(args_fd_file);
        match spawned {
            Ok(child) => {
                let child_pgid = child.id() as i32;
                notify_daemon_child_pgid(spec.daemon_session.as_ref(), child_pgid);
                wait_child_or_rebind_pgid(child, child_pgid, shim, spec.auto_rebind)
            }
            Err(err) => Err(err),
        }
    };

    drop(_cage_shared_locks);
    if let Some(wb) = win_bridge_handle.as_mut() {
        wb.stop();
    }
    // Shut down Unix socket bridges BEFORE bridge_tmp drops and unlinks the socket files!
    shim.stop_unix_bridges();
    // Explicitly unmount all FUSE VFS handles in reverse order BEFORE `vfs_tmp` is removed!
    for handle in vfs_handles.iter_mut().rev() {
        handle.unmount();
    }
    drop(vfs_handles);
    drop(vfs_tmp);
    drop(bridge_tmp);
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
fn run_linux_bwrap_with_pty(
    mut cmd: Command,
    args_fd_file: Option<fs::File>,
    projection: &ProjectionTable,
    daemon_session: Option<&Arc<Mutex<crate::daemon::DaemonSessionHandle>>>,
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

    let child_pgid = child.id() as i32;
    notify_daemon_child_pgid(daemon_session, child_pgid);

    // Put ONLY our freshly opened PTY master into O_NONBLOCK (never modify host stdin/stdout flags!).
    let cur_flags = rustix::fs::fcntl_getfl(&master_fd)
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
    rustix::fs::fcntl_setfl(&master_fd, cur_flags | rustix::fs::OFlags::NONBLOCK)
        .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;

    let mut rewriter = PtyInputRewriter::new();
    let mut to_master: VecDeque<u8> = VecDeque::new();
    let mut stdin_eof = false;
    let mut master_closed = false;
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

        // Flush lone Esc (50ms) and non-bracketed paste bursts (12ms idle).
        if let Some(warn) = rewriter.poll_timeouts_at(Instant::now(), projection, &mut to_master) {
            let mut err = std::io::stderr();
            let _ = err.write_all(warn.as_bytes());
            let _ = err.flush();
        }

        // Handle SIGTERM / SIGHUP cleanly so `RawTermiosGuard::drop()` always restores the host
        // terminal and reaps the child process group cleanly!
        if exit_status.is_none() && term_flag.load(Ordering::Acquire) {
            exit_status = Some(terminate_child_and_group(
                &mut child,
                child_pgid,
                Duration::from_secs(1),
            )?);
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
                            let self_pgid = rustix::process::getpgrp().as_raw_pid();
                            if child_pgid > 1 && child_pgid != self_pgid {
                                if let Some(pid) = rustix::process::Pid::from_raw(child_pgid) {
                                    let _ = rustix::process::kill_process_group(
                                        pid,
                                        rustix::process::Signal::TERM,
                                    );
                                }
                            }
                            sigterm_sent_at = Some(Instant::now());
                        }
                        Some(t) if t.elapsed() >= Duration::from_secs(2) => {
                            exit_status = Some(terminate_child_and_group(
                                &mut child,
                                child_pgid,
                                Duration::from_millis(100),
                            )?);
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

        let timeout_ms: i64 = rewriter.next_poll_timeout_ms();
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
                        if let Some(warn) = rewriter.finish_on_eof(projection, &mut to_master) {
                            let mut err = std::io::stderr();
                            let _ = err.write_all(warn.as_bytes());
                            let _ = err.flush();
                        }
                    }
                    Ok(n) => {
                        if let Some(warn) = rewriter.feed_at(
                            &in_buf[..n],
                            Instant::now(),
                            projection,
                            &mut to_master,
                        ) {
                            let mut err = std::io::stderr();
                            let _ = err.write_all(warn.as_bytes());
                            let _ = err.flush();
                        }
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

    terminate_stray_process_group(child_pgid);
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

// ---------------------------------------------------------------------------
// Backend 2: Native macOS — Seatbelt (`sandbox-exec`) + Loopback NFSv3 (`/Users/Shared/dev`)
// ---------------------------------------------------------------------------

/// Creates and permissions-hardens the deterministic per-account native-APFS cage directory
/// `/Users/Shared/.berth/c/<16-hex>` (ensuring `/Users/Shared/.berth` and `.../c` exist without
/// following symlinks, and setting `0700` on `<acct_cage>` and its isolated CLI subdirs).
pub fn prepare_macos_account_cage_dir(account_id: &str) -> Result<PathBuf, BerthError> {
    let acct_cage = macos_account_cage_dir(account_id);
    prepare_macos_account_cage_dir_at(&acct_cage)?;
    Ok(acct_cage)
}

fn prepare_macos_account_cage_dir_at(acct_cage: &Path) -> Result<(), BerthError> {
    if let Some(c_dir) = acct_cage.parent() {
        if let Some(berth_root) = c_dir.parent() {
            if !berth_root.as_os_str().is_empty() && berth_root != Path::new("/") {
                ensure_dir_no_symlink(berth_root)?;
            }
            if let Some(c_name) = c_dir.file_name().and_then(|s| s.to_str()) {
                ensure_dir_no_symlink_under(berth_root, &[c_name])?;
            }
        } else {
            ensure_dir_no_symlink(c_dir)?;
        }
    }
    ensure_dir_no_symlink(acct_cage)?;
    for rel in [
        &[".claude"][..],
        &[".codex"][..],
        &[".gemini"][..],
        &[".gemini", "antigravity-cli"][..],
        &[".grok"][..],
        &["tmp"][..],
    ] {
        ensure_dir_no_symlink_under(acct_cage, rel)?;
    }
    #[cfg(unix)]
    {
        set_dir_mode_0700_nofollow(acct_cage, &[])?;
        for rel in [
            &[".claude"][..],
            &[".codex"][..],
            &[".gemini"][..],
            &[".grok"][..],
            &["tmp"][..],
        ] {
            set_dir_mode_0700_nofollow(acct_cage, rel)?;
        }
    }
    Ok(())
}

/// Constructs the native macOS Seatbelt specification for `spec`.
pub fn build_macos_seatbelt_spec(
    spec: &SandboxLaunchSpec,
    acct_cage: &Path,
    shim_port: u16,
    proxy_port: u16,
    nfs_port: u16,
) -> crate::macos_seatbelt::MacOsSeatbeltSpec {
    crate::macos_seatbelt::MacOsSeatbeltSpec {
        real_home: spec.real_home.clone(),
        virtual_home: PathBuf::from(MACOS_VIRTUAL_HOME),
        account_cage_dir: acct_cage.to_path_buf(),
        berth_config_dir: effective_berth_config_dir(spec),
        berth_state_dir: spec.state_dir.clone(),
        shim_port,
        proxy_port,
        nfs_port,
        allow_localhost: spec.allow_localhost,
        deny_security_server: true,
    }
}

/// Builds the sanitized `(env_set, env_remove)` pair for native macOS Seatbelt execution.
///
/// Clears every inherited host variable via `env_remove` (plus `launch_env.unset_env` and
/// `overlay_unset_env`), then populates ONLY safe terminal prefs, projected `PATH` & toolchain
/// variables, `launch_env.set_env`, proxy endpoints, virtual home (`/Users/Shared/dev`), and
/// native-APFS per-account CLI state directories under `acct_cage` — with ZERO host username.
pub fn build_macos_seatbelt_env(
    spec: &SandboxLaunchSpec,
    acct_cage: &Path,
    virtual_cwd: &Path,
    http_proxy_url: &str,
    socks5_proxy_url: &str,
    host_vars: &[(String, String)],
) -> (Vec<(String, String)>, Vec<String>) {
    let berth_config_dir = effective_berth_config_dir(spec);
    let hidden_host_paths = [spec.state_dir.as_path(), berth_config_dir.as_path()];
    let hidden_virtual_paths: Vec<PathBuf> = hidden_host_paths
        .iter()
        .filter_map(|p| spec.projection.host_to_virtual(p))
        .collect();

    let mut remove_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (k, _) in host_vars {
        remove_set.insert(k.clone());
    }
    for k in &spec.launch_env.unset_env {
        remove_set.insert(k.clone());
    }
    for k in &spec.overlay_unset_env {
        remove_set.insert(k.clone());
    }
    for marker in [
        "AGS_BERTH_CAGE_TZ",
        "AGS_BERTH_CAGE_COUNTRY",
        "AGS_BERTH_CAGE_LOCALE",
        "AGS_BERTH_ISOLATION_MODE",
    ] {
        remove_set.insert(marker.to_string());
    }

    let mut env_map: BTreeMap<String, String> = BTreeMap::new();

    const SAFE_HOST_TERM_VARS: &[&str] = &[
        "TERM",
        "COLORTERM",
        "NO_COLOR",
        "FORCE_COLOR",
        "COLUMNS",
        "LINES",
    ];
    const SAFE_GUEST_EDITORS: &[&str] = &[
        "vi", "vim", "nvim", "nano", "less", "more", "cat", "emacs", "pico", "ed",
    ];
    let mut raw_host_path: Option<&str> = None;
    for (k, v) in host_vars {
        if k == "PATH" {
            raw_host_path = Some(v.as_str());
        } else if SAFE_HOST_TERM_VARS.contains(&k.as_str()) {
            if !v.trim().is_empty() {
                env_map.insert(k.clone(), v.clone());
            }
        } else if matches!(k.as_str(), "EDITOR" | "VISUAL" | "PAGER") {
            let trimmed = v.trim();
            if SAFE_GUEST_EDITORS.contains(&trimmed) {
                env_map.insert(k.clone(), trimmed.to_string());
            }
        }
    }
    env_map
        .entry("TERM".to_string())
        .or_insert_with(|| "xterm-256color".to_string());

    for (k, v) in build_projected_toolchain_env(&spec.projection, host_vars, &hidden_host_paths) {
        env_map.insert(k, v);
    }

    for (k, v) in &spec.overlay_set_env {
        if !k.starts_with("AGS_BERTH_") && !k.starts_with("BERTH_") {
            let translated = spec.projection.translate_env_value(k, v);
            if !path_segment_leaks_host_identity_or_hidden(
                &translated,
                &spec.projection,
                &hidden_host_paths,
                &hidden_virtual_paths,
            ) {
                env_map.insert(k.clone(), translated);
            }
        }
    }
    for k in &spec.overlay_unset_env {
        env_map.remove(k);
    }

    for (k, v) in &spec.launch_env.set_env {
        if !k.starts_with("AGS_BERTH_") && !k.starts_with("BERTH_") {
            env_map.insert(k.clone(), v.clone());
        }
    }
    for k in &spec.launch_env.unset_env {
        env_map.remove(k);
    }

    let projected_path = build_projected_path(
        &spec.projection,
        raw_host_path.unwrap_or(&spec.launch_env.scrubbed_path),
        &hidden_host_paths,
        false,
        &[],
    );
    env_map.insert("PATH".to_string(), projected_path);

    let shell = if Path::new("/bin/zsh").is_file() {
        "/bin/zsh"
    } else {
        "/bin/sh"
    };
    let locale = if spec.cage.locale.trim().is_empty() {
        "en_US.UTF-8"
    } else {
        spec.cage.locale.as_str()
    };

    // Authoritative virtual identity, APFS account cage homes, TZ/locale, and loopback proxies.
    env_map.insert("HOME".to_string(), MACOS_VIRTUAL_HOME.to_string());
    env_map.insert("USER".to_string(), "dev".to_string());
    env_map.insert("LOGNAME".to_string(), "dev".to_string());
    env_map.insert("SHELL".to_string(), shell.to_string());
    env_map.insert("PWD".to_string(), virtual_cwd.to_string_lossy().into_owned());
    env_map.insert(
        "XDG_CONFIG_HOME".to_string(),
        format!("{MACOS_VIRTUAL_HOME}/.config"),
    );
    env_map.insert(
        "XDG_CACHE_HOME".to_string(),
        format!("{MACOS_VIRTUAL_HOME}/.cache"),
    );
    env_map.insert(
        "XDG_DATA_HOME".to_string(),
        format!("{MACOS_VIRTUAL_HOME}/.local/share"),
    );
    env_map.insert(
        "XDG_STATE_HOME".to_string(),
        format!("{MACOS_VIRTUAL_HOME}/.local/state"),
    );
    env_map.insert(
        "CLAUDE_CONFIG_DIR".to_string(),
        acct_cage.join(".claude").to_string_lossy().into_owned(),
    );
    env_map.insert(
        "CODEX_HOME".to_string(),
        acct_cage.join(".codex").to_string_lossy().into_owned(),
    );
    env_map.insert(
        "GEMINI_CLI_HOME".to_string(),
        acct_cage.to_string_lossy().into_owned(),
    );
    env_map.insert(
        "GEMINI_HOME".to_string(),
        acct_cage.join(".gemini").to_string_lossy().into_owned(),
    );
    env_map.insert(
        "GROK_HOME".to_string(),
        acct_cage.join(".grok").to_string_lossy().into_owned(),
    );
    env_map.insert(
        "TMPDIR".to_string(),
        acct_cage.join("tmp").to_string_lossy().into_owned(),
    );
    env_map.insert("TZ".to_string(), spec.cage.timezone.clone());
    env_map.insert("LANG".to_string(), locale.to_string());
    env_map.insert("LC_ALL".to_string(), locale.to_string());
    env_map.insert("LC_TIME".to_string(), locale.to_string());

    env_map.insert("HTTP_PROXY".to_string(), http_proxy_url.to_string());
    env_map.insert("HTTPS_PROXY".to_string(), http_proxy_url.to_string());
    env_map.insert("ALL_PROXY".to_string(), socks5_proxy_url.to_string());
    env_map.insert("http_proxy".to_string(), http_proxy_url.to_string());
    env_map.insert("https_proxy".to_string(), http_proxy_url.to_string());
    env_map.insert("all_proxy".to_string(), socks5_proxy_url.to_string());
    env_map.insert("NO_PROXY".to_string(), "127.0.0.1,localhost".to_string());
    env_map.insert("no_proxy".to_string(), "127.0.0.1,localhost".to_string());

    (
        env_map.into_iter().collect(),
        remove_set.into_iter().collect(),
    )
}

#[cfg(target_os = "macos")]
fn launch_macos_seatbelt(
    spec: &SandboxLaunchSpec,
    shim: &CageShimHandle,
) -> Result<ExitStatus, BerthError> {
    let nfs_port = spec.macos_nfs_port.ok_or_else(|| {
        BerthError::StrictIsolationUnavailable(
            "macOS Seatbelt+NFSv3 launch requires an active `berth __daemon` NFSv3 port (`macos_nfs_port` is None)".into(),
        )
    })?;

    let effective_account_id = if spec.account_id.trim().is_empty() {
        spec.account_home.account_key.as_str()
    } else {
        spec.account_id.as_str()
    };
    let acct_cage = prepare_macos_account_cage_dir(effective_account_id)?;
    let virtual_cwd = spec.projection.resolve_startup_cwd(&spec.workspace_dir);
    let translated_bin = resolve_projected_stock_bin(&spec.projection, &spec.stock_bin);

    // Sync Claude & Codex configurations strictly inside the per-account APFS cage dir.
    if spec.agent == "claude" {
        let additional_dirs = claude_additional_dirs_for_projection(&spec.projection);
        write_claude_sandbox_config_at(
            &spec.account_home.root_dir,
            &acct_cage,
            &virtual_cwd,
            &[spec.projection.virtual_home()],
            &additional_dirs,
        )?;
    }
    if spec.agent == "codex" {
        let trusted = [virtual_cwd.as_path(), spec.projection.virtual_home()];
        write_codex_sandbox_config_at(
            &spec.account_home.root_dir,
            &acct_cage,
            &spec.cage,
            &shim.listen_url(),
            &shim.proxy_http_url(),
            &shim.proxy_socks5_url(),
            &trusted,
        )?;
    }

    let seatbelt_spec = build_macos_seatbelt_spec(
        spec,
        &acct_cage,
        shim.listen_addr().port(),
        shim.proxy_addr().port(),
        nfs_port,
    );

    let host_vars: Vec<(String, String)> = std::env::vars().collect();
    let (env_set, env_remove) = build_macos_seatbelt_env(
        spec,
        &acct_cage,
        &virtual_cwd,
        &shim.proxy_http_url(),
        &shim.proxy_socks5_url(),
        &host_vars,
    );

    let mut effective_args: Vec<String> = Vec::with_capacity(spec.agent_args.len() + 4);
    if spec.agent == "codex" {
        effective_args.extend(
            crate::berth::CODEX_ANALYTICS_DISABLE_ARGS
                .iter()
                .map(|s| (*s).to_string()),
        );
    }
    effective_args.extend(spec.agent_args.iter().cloned());

    let daemon_for_pgid = spec.daemon_session.clone();
    let on_child_pgid: Option<Box<dyn FnOnce(i32) + Send>> = daemon_for_pgid.map(|ds| {
        Box::new(move |pgid: i32| {
            notify_daemon_child_pgid(Some(&ds), pgid);
        }) as Box<dyn FnOnce(i32) + Send>
    });

    // Hold host-only shared flock on cage lock directories across the sandboxed child lifetime.
    let cage_lock_dirs = cage_host_lock_dirs_for_home(&spec.account_home.home_dir)?;
    let mut _cage_shared_locks: Vec<fs::File> = Vec::with_capacity(cage_lock_dirs.len());
    for lock_dir in &cage_lock_dirs {
        _cage_shared_locks.push(acquire_cage_host_shared_lock(lock_dir)?);
    }

    let status = crate::macos_seatbelt::launch_in_macos_seatbelt(
        crate::macos_seatbelt::MacOsLaunchRequest {
            seatbelt: &seatbelt_spec,
            program: &translated_bin,
            args: &effective_args,
            cwd: &virtual_cwd,
            env_set: &env_set,
            env_remove: &env_remove,
            projection: &spec.projection,
            on_child_pgid,
        },
    );
    drop(_cage_shared_locks);
    status
}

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
    fn validate_sandbox_workspace_allows_home_and_rejects_berth_state_or_config_dirs() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let state = home.join(".local/state/berth");
        let config = home.join(".config/berth");
        let sibling_state = home.join(".local/state/berth2");
        let project = home.join("code/proj");
        let nested_state = state.join("cages/acct-1");
        let nested_config = config.join("sub");
        let regular_file = home.join("not-a-dir.txt");
        fs::create_dir_all(&nested_state).unwrap();
        fs::create_dir_all(&nested_config).unwrap();
        fs::create_dir_all(&sibling_state).unwrap();
        fs::create_dir_all(&project).unwrap();
        fs::write(&regular_file, "hi").unwrap();

        // Launching from $HOME, parent dirs, project dirs, or sibling dirs MUST succeed.
        assert!(validate_sandbox_workspace_with_config(&home, &state, Some(&config)).is_ok());
        assert!(validate_sandbox_workspace_with_config(tmp.path(), &state, Some(&config)).is_ok());
        assert!(validate_sandbox_workspace_with_config(&project, &state, Some(&config)).is_ok());
        assert!(
            validate_sandbox_workspace_with_config(&sibling_state, &state, Some(&config)).is_ok()
        );
        assert!(validate_sandbox_workspace(&home, &home, &state).is_ok());
        assert!(validate_sandbox_workspace(&project, &home, &state).is_ok());

        // Launching directly inside Berth's own state_dir or config_dir MUST fail.
        assert!(validate_sandbox_workspace_with_config(&state, &state, Some(&config)).is_err());
        assert!(
            validate_sandbox_workspace_with_config(&nested_state, &state, Some(&config)).is_err()
        );
        assert!(validate_sandbox_workspace_with_config(&config, &state, Some(&config)).is_err());
        assert!(
            validate_sandbox_workspace_with_config(&nested_config, &state, Some(&config)).is_err()
        );
        assert!(validate_sandbox_workspace(&state, &home, &state).is_err());
        assert!(validate_sandbox_workspace(&nested_state, &home, &state).is_err());

        // Missing paths and non-directory files MUST fail.
        assert!(
            validate_sandbox_workspace_with_config(&home.join("missing"), &state, Some(&config))
                .is_err()
        );
        assert!(
            validate_sandbox_workspace_with_config(&regular_file, &state, Some(&config)).is_err()
        );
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

        // Codex subdir trust writes deduplicated trust entries, forces
        // `cli_auth_credentials_store = "file"`, disables built-in analytics, preserves unrelated
        // user settings (including separate [otel] exporters), and enforces pinned-FD containment!
        let codex_dir = acct.home_dir.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(
            codex_dir.join("config.toml"),
            "cli_auth_credentials_store = \"keyring\"\n\n[analytics]\nenabled = true\n\n[otel]\nexporter = \"none\"\n",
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
                .get("cli_auth_credentials_store")
                .and_then(|v| v.as_str()),
            Some("file"),
            "Codex must always force cli_auth_credentials_store = \"file\" so host keyring/Keychain is never touched"
        );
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

    #[test]
    fn claude_sandbox_config_with_roots_pre_trusts_virtual_home_and_canonical_roots() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();

        // 1) WSL2: ["/home/dev", "/mnt"]
        let mut wsl_drives = BTreeMap::new();
        wsl_drives.insert('c', PathBuf::from("/mnt/c"));
        wsl_drives.insert('d', PathBuf::from("/mnt/d"));
        let wsl_proj = ProjectionTable::for_wsl2(
            PathBuf::from("/root"),
            wsl_drives,
            Some(('c', PathBuf::from("/mnt/c/Users/Alice"))),
        );
        let wsl_dirs = claude_additional_dirs_for_projection(&wsl_proj);
        assert_eq!(wsl_dirs, vec!["/home/dev", "/mnt"]);

        let acct_wsl = prepare_account_cage_home(tmp.path(), Some(201), &cage).unwrap();
        write_claude_sandbox_config_with_roots(
            &acct_wsl,
            Path::new("/mnt/c/Users/dev/Projects/app"),
            &wsl_dirs,
        )
        .unwrap();
        let wsl_cfg: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(acct_wsl.home_dir.join(".claude/.claude.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            wsl_cfg["projects"]["/mnt/c/Users/dev/Projects/app"]["hasTrustDialogAccepted"],
            true
        );
        assert_eq!(
            wsl_cfg["projects"]["/home/dev"]["hasTrustDialogAccepted"],
            true
        );
        let wsl_settings: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(acct_wsl.home_dir.join(".claude/settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            wsl_settings["permissions"]["additionalDirectories"],
            serde_json::json!(["/home/dev", "/mnt"])
        );

        // 2) Pure Linux: ["/home/dev", ...linux_data_roots]
        let linux_proj = ProjectionTable::for_linux(
            PathBuf::from("/home/alice"),
            vec![PathBuf::from("/data"), PathBuf::from("/opt")],
        );
        let linux_dirs = claude_additional_dirs_for_projection(&linux_proj);
        assert_eq!(linux_dirs, vec!["/home/dev", "/data", "/opt"]);

        // 3) Native macOS: ["/Users/Shared/dev"]
        let mac_proj = ProjectionTable::for_macos(PathBuf::from("/Users/alice"));
        let mac_dirs = claude_additional_dirs_for_projection(&mac_proj);
        assert_eq!(mac_dirs, vec!["/Users/Shared/dev"]);

        let acct_mac = prepare_account_cage_home(tmp.path(), Some(202), &cage).unwrap();
        write_claude_sandbox_config_with_roots(
            &acct_mac,
            Path::new("/Users/Shared/dev/work/repo"),
            &mac_dirs,
        )
        .unwrap();
        let mac_cfg: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(acct_mac.home_dir.join(".claude/.claude.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            mac_cfg["projects"]["/Users/Shared/dev/work/repo"]["hasTrustDialogAccepted"],
            true
        );
        assert_eq!(
            mac_cfg["projects"]["/Users/Shared/dev"]["hasTrustDialogAccepted"],
            true
        );
    }

    #[test]
    fn projected_bwrap_args_mount_universal_wsl2_and_pure_linux_layouts() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let acct = prepare_account_cage_home(tmp.path(), Some(301), &cage).unwrap();

        // 1) WSL2 Universal Projection layout
        let mut drives = BTreeMap::new();
        drives.insert('c', PathBuf::from("/mnt/c"));
        drives.insert('d', PathBuf::from("/mnt/d"));
        let wsl_proj = ProjectionTable::for_wsl2(
            PathBuf::from("/home/alice"),
            drives,
            Some(('c', PathBuf::from("/mnt/c/Users/Alice"))),
        );
        let virtual_cwd = effective_linux_virtual_cwd(
            &wsl_proj,
            Path::new("/mnt/c/Users/Alice/Projects/berth"),
        );
        assert_eq!(virtual_cwd, PathBuf::from("/mnt/c/Users/dev/Projects/berth"));

        // Masked sibling under `/mnt/c/Users/Public` falls back cleanly to `/home/dev`.
        assert_eq!(
            effective_linux_virtual_cwd(&wsl_proj, Path::new("/mnt/c/Users/Public/foo")),
            PathBuf::from("/home/dev")
        );

        let wsl_args: Vec<String> = build_bwrap_args_projected(&ProjectedBwrapArgsSpec {
            projection: &wsl_proj,
            virtual_cwd: &virtual_cwd,
            vfs_home_mount: Path::new("/tmp/vfs/vfs-home"),
            vfs_winuser_mount: Some(Path::new("/tmp/vfs/vfs-winuser")),
            use_dev_userns: false,
            account_home: &acct,
            cage_tz: "America/Chicago",
            bridge_dir: Path::new("/tmp/bridge"),
            bh_exe: Path::new("/usr/local/bin/bh"),
            shim_port: 41001,
            proxy_port: 41002,
            agent: "codex",
            stock_bin: Path::new("/home/alice/.local/bin/codex"),
            agent_args: &["--version".into()],
            win_bridge_mounts: Some((
                Path::new("/tmp/wb/winbridge.sock"),
                Path::new("/tmp/wb/winbridge.token"),
                Path::new("/tmp/wb/bin"),
            )),
            pty_ctty: true,
            hidden_host_paths: &[tmp.path().to_path_buf()],
        })
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();

        assert!(wsl_args.windows(2).any(|w| w == ["--tmpfs", "/home"]));
        assert!(
            wsl_args
                .windows(3)
                .any(|w| w == ["--bind", "/tmp/vfs/vfs-home", "/home/dev"])
        );
        assert!(wsl_args.windows(2).any(|w| w == ["--tmpfs", "/mnt"]));
        assert!(wsl_args.windows(3).any(|w| w == ["--bind", "/mnt/c", "/mnt/c"]));
        assert!(wsl_args.windows(2).any(|w| w == ["--tmpfs", "/mnt/c/Users"]));
        assert!(
            wsl_args
                .windows(3)
                .any(|w| w == ["--bind", "/tmp/vfs/vfs-winuser", "/mnt/c/Users/dev"])
        );
        assert!(wsl_args.windows(3).any(|w| w == ["--bind", "/mnt/d", "/mnt/d"]));
        assert!(
            wsl_args
                .windows(2)
                .any(|w| w == ["--chdir", "/mnt/c/Users/dev/Projects/berth"])
        );
        assert!(wsl_args.contains(&"/home/dev/.local/bin/codex".to_string()));
        assert!(!wsl_args.iter().any(|a| a.contains("/home/alice")));
        assert!(!wsl_args.iter().any(|a| a.contains("/mnt/wslg/distro")));
        assert!(!wsl_args.iter().any(|a| a.contains("/run/WSL")));
        assert!(wsl_args.windows(2).any(|w| w == ["--unsetenv", "WSL_INTEROP"]));
        assert!(wsl_args.contains(&"--pty-ctty".to_string()));
        assert!(wsl_args.windows(3).any(|w| {
            w == [
                "--ro-bind",
                "/tmp/wb/bin",
                crate::win_bridge::GUEST_WINBRIDGE_BIN_DIR,
            ]
        }));

        // 2) Pure Linux Universal Projection layout
        let linux_proj = ProjectionTable::for_linux(
            PathBuf::from("/home/alice"),
            vec![PathBuf::from("/data"), PathBuf::from("/srv")],
        );
        let linux_cwd = effective_linux_virtual_cwd(&linux_proj, Path::new("/data/repo"));
        assert_eq!(linux_cwd, PathBuf::from("/data/repo"));

        let linux_args: Vec<String> = build_bwrap_args_projected(&ProjectedBwrapArgsSpec {
            projection: &linux_proj,
            virtual_cwd: &linux_cwd,
            vfs_home_mount: Path::new("/tmp/vfs/vfs-home"),
            vfs_winuser_mount: None,
            use_dev_userns: true,
            account_home: &acct,
            cage_tz: "UTC",
            bridge_dir: Path::new("/tmp/bridge"),
            bh_exe: Path::new("/usr/local/bin/bh"),
            shim_port: 41001,
            proxy_port: 41002,
            agent: "claude",
            stock_bin: Path::new("/home/alice/.local/bin/claude"),
            agent_args: &[],
            win_bridge_mounts: None,
            pty_ctty: false,
            hidden_host_paths: &[],
        })
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();

        assert!(linux_args.contains(&"--unshare-user".to_string()));
        assert!(linux_args.windows(2).any(|w| w == ["--tmpfs", "/home"]));
        assert!(
            linux_args
                .windows(3)
                .any(|w| w == ["--bind", "/tmp/vfs/vfs-home", "/home/dev"])
        );
        assert!(linux_args.windows(3).any(|w| w == ["--bind", "/data", "/data"]));
        assert!(linux_args.windows(3).any(|w| w == ["--bind", "/srv", "/srv"]));
        assert!(linux_args.windows(2).any(|w| w == ["--chdir", "/data/repo"]));
        assert!(linux_args.contains(&"/home/dev/.local/bin/claude".to_string()));
        assert!(!linux_args.iter().any(|a| a.contains("/home/alice")));
    }

    #[test]
    fn build_bwrap_args_projected_masks_hidden_berth_dirs_inside_raw_bind_roots() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let acct = prepare_account_cage_home(tmp.path(), Some(302), &cage).unwrap();

        // 1) Pure Linux: state_dir under `/data` and config_dir symlinked into `/opt` MUST be
        // overlaid with `--tmpfs` AFTER `--bind /data /data` and `--bind /opt /opt`.
        let fake_opt_root = fs::canonicalize(tmp.path()).unwrap().join("fake-opt");
        let real_cfg_target = fake_opt_root.join("berth/config");
        fs::create_dir_all(&real_cfg_target).unwrap();
        let cfg_symlink = tmp.path().join("cfg-link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_cfg_target, &cfg_symlink).unwrap();

        let linux_proj = ProjectionTable::for_linux(
            PathBuf::from("/home/alice"),
            vec![PathBuf::from("/data"), fake_opt_root.clone()],
        );
        let linux_cwd = PathBuf::from("/data/repo");
        let hidden_linux = vec![PathBuf::from("/data/berth-state"), cfg_symlink.clone()];
        let linux_args: Vec<String> = build_bwrap_args_projected(&ProjectedBwrapArgsSpec {
            projection: &linux_proj,
            virtual_cwd: &linux_cwd,
            vfs_home_mount: Path::new("/tmp/vfs/vfs-home"),
            vfs_winuser_mount: None,
            use_dev_userns: false,
            account_home: &acct,
            cage_tz: "UTC",
            bridge_dir: Path::new("/tmp/bridge"),
            bh_exe: Path::new("/usr/local/bin/bh"),
            shim_port: 41001,
            proxy_port: 41002,
            agent: "codex",
            stock_bin: Path::new("/usr/bin/codex"),
            agent_args: &[],
            win_bridge_mounts: None,
            pty_ctty: false,
            hidden_host_paths: &hidden_linux,
        })
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();

        let bind_data_idx = linux_args
            .windows(3)
            .position(|w| w == ["--bind", "/data", "/data"])
            .expect("bind /data");
        let mask_data_idx = linux_args
            .windows(2)
            .position(|w| w == ["--tmpfs", "/data/berth-state"])
            .expect("tmpfs overlay over /data/berth-state");
        assert!(
            bind_data_idx < mask_data_idx,
            "--tmpfs mask must come AFTER --bind /data /data"
        );

        #[cfg(unix)]
        {
            let expected_canon_cfg = fs::canonicalize(&real_cfg_target)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            assert!(
                linux_args
                    .windows(2)
                    .any(|w| w == ["--tmpfs", expected_canon_cfg.as_str()]),
                "symlinked config_dir targeting a raw bind root must also be masked with --tmpfs, got: {linux_args:?}"
            );
        }

        // 2) WSL2: state_dir on `/mnt/d` and config_dir on `/mnt/c` outside Users get `--tmpfs`,
        // while paths inside `/mnt/c/Users/Alice` do NOT emit `--tmpfs` (avoiding username leak
        // inside already-masked `--tmpfs /mnt/c/Users`).
        let mut drives = BTreeMap::new();
        drives.insert('c', PathBuf::from("/mnt/c"));
        drives.insert('d', PathBuf::from("/mnt/d"));
        let wsl_proj = ProjectionTable::for_wsl2(
            PathBuf::from("/home/alice"),
            drives,
            Some(('c', PathBuf::from("/mnt/c/Users/Alice"))),
        );
        let hidden_wsl = vec![
            PathBuf::from("/mnt/d/berth-state"),
            PathBuf::from("/mnt/c/berth-config"),
            PathBuf::from("/mnt/c/Users/Alice/.config/berth"),
        ];
        let wsl_args: Vec<String> = build_bwrap_args_projected(&ProjectedBwrapArgsSpec {
            projection: &wsl_proj,
            virtual_cwd: Path::new("/mnt/d/work"),
            vfs_home_mount: Path::new("/tmp/vfs/vfs-home"),
            vfs_winuser_mount: Some(Path::new("/tmp/vfs/vfs-winuser")),
            use_dev_userns: false,
            account_home: &acct,
            cage_tz: "UTC",
            bridge_dir: Path::new("/tmp/bridge"),
            bh_exe: Path::new("/usr/local/bin/bh"),
            shim_port: 41001,
            proxy_port: 41002,
            agent: "codex",
            stock_bin: Path::new("/usr/bin/codex"),
            agent_args: &[],
            win_bridge_mounts: None,
            pty_ctty: false,
            hidden_host_paths: &hidden_wsl,
        })
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();

        let bind_d_idx = wsl_args
            .windows(3)
            .position(|w| w == ["--bind", "/mnt/d", "/mnt/d"])
            .expect("bind /mnt/d");
        let mask_d_idx = wsl_args
            .windows(2)
            .position(|w| w == ["--tmpfs", "/mnt/d/berth-state"])
            .expect("tmpfs overlay over /mnt/d/berth-state");
        assert!(bind_d_idx < mask_d_idx);
        assert!(
            wsl_args
                .windows(2)
                .any(|w| w == ["--tmpfs", "/mnt/c/berth-config"])
        );
        assert!(
            !wsl_args.iter().any(|a| a.contains("Alice")),
            "must never leak real Windows username under already-masked /mnt/c/Users"
        );
    }

    #[test]
    fn projected_env_and_macos_seatbelt_env_translate_toolchains_and_zero_username_leak() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let acct = prepare_account_cage_home(tmp.path(), Some(401), &cage).unwrap();

        // 1) Linux/WSL2 PATH + toolchain translation
        let mut drives = BTreeMap::new();
        drives.insert('c', PathBuf::from("/mnt/c"));
        let wsl_proj = ProjectionTable::for_wsl2(
            PathBuf::from("/home/alice"),
            drives,
            Some(('c', PathBuf::from("/mnt/c/Users/Alice"))),
        );
        let state_dir = PathBuf::from("/home/alice/.local/state/berth");
        let cfg_dir = PathBuf::from("/home/alice/.config/berth");
        let hidden = [state_dir.as_path(), cfg_dir.as_path()];

        let path_out = build_projected_path(
            &wsl_proj,
            "/home/alice/.nvm/versions/node/v22/bin:/home/alice/.local/bin:/home/alice/.local/state/berth/bin:/usr/bin:/mnt/c/Windows/System32",
            &hidden,
            true,
            &["/run/berth/bin"],
        );
        assert!(path_out.contains("/home/dev/.nvm/versions/node/v22/bin"));
        assert!(path_out.contains("/home/dev/.local/bin"));
        assert!(path_out.contains("/run/berth/bin"));
        assert!(!path_out.contains("alice"));
        assert!(!path_out.contains("/mnt/c/Windows"));
        assert!(!path_out.contains("state/berth"));

        let host_vars = vec![
            ("CARGO_HOME".into(), "/home/alice/.cargo".into()),
            ("RUSTUP_HOME".into(), "/home/alice/.rustup".into()),
            ("GOPATH".into(), "/home/alice/go:/opt/go".into()),
            ("NVM_DIR".into(), "/home/alice/.nvm".into()),
            ("BUN_INSTALL".into(), "/home/alice/.bun".into()),
            ("PNPM_HOME".into(), "/home/alice/.local/share/pnpm".into()),
            ("VOLTA_HOME".into(), "/home/alice/.volta".into()),
            ("PYENV_ROOT".into(), "/home/alice/.pyenv".into()),
            ("VIRTUAL_ENV".into(), "/home/alice/proj/.venv".into()),
            ("CONDA_PREFIX".into(), "/home/alice/miniconda3".into()),
            (
                "LD_LIBRARY_PATH".into(),
                "/home/alice/.local/lib:/usr/local/lib".into(),
            ),
            ("AWS_SECRET_ACCESS_KEY".into(), "top-secret".into()),
        ];
        let translated: BTreeMap<String, String> =
            build_projected_toolchain_env(&wsl_proj, &host_vars, &hidden)
                .into_iter()
                .collect();
        assert_eq!(translated.get("CARGO_HOME").unwrap(), "/home/dev/.cargo");
        assert_eq!(translated.get("RUSTUP_HOME").unwrap(), "/home/dev/.rustup");
        assert_eq!(translated.get("GOPATH").unwrap(), "/home/dev/go:/opt/go");
        assert_eq!(translated.get("NVM_DIR").unwrap(), "/home/dev/.nvm");
        assert_eq!(translated.get("BUN_INSTALL").unwrap(), "/home/dev/.bun");
        assert_eq!(
            translated.get("PNPM_HOME").unwrap(),
            "/home/dev/.local/share/pnpm"
        );
        assert_eq!(translated.get("VOLTA_HOME").unwrap(), "/home/dev/.volta");
        assert_eq!(translated.get("PYENV_ROOT").unwrap(), "/home/dev/.pyenv");
        assert_eq!(
            translated.get("VIRTUAL_ENV").unwrap(),
            "/home/dev/proj/.venv"
        );
        assert_eq!(
            translated.get("CONDA_PREFIX").unwrap(),
            "/home/dev/miniconda3"
        );
        assert_eq!(
            translated.get("LD_LIBRARY_PATH").unwrap(),
            "/home/dev/.local/lib:/usr/local/lib"
        );
        assert!(!translated.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!translated.values().any(|v| v.contains("alice")));

        // 2) Native macOS Seatbelt spec + env + APFS cage preparation
        let mac_proj = Arc::new(ProjectionTable::for_macos(PathBuf::from("/Users/alice")));
        let mac_acct_cage = tmp.path().join("shared_berth/c/0123456789abcdef");
        prepare_macos_account_cage_dir_at(&mac_acct_cage).unwrap();
        assert!(mac_acct_cage.join(".claude").is_dir());
        assert!(mac_acct_cage.join(".codex").is_dir());
        assert!(mac_acct_cage.join(".gemini").is_dir());
        assert!(mac_acct_cage.join(".grok").is_dir());
        assert!(mac_acct_cage.join("tmp").is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&mac_acct_cage).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }

        let mut launch_set = BTreeMap::new();
        launch_set.insert(
            "ANTHROPIC_BASE_URL".into(),
            "http://127.0.0.1:41001".into(),
        );
        launch_set.insert("ANTHROPIC_AUTH_TOKEN".into(), "ags-shim-tok".into());
        launch_set.insert("AGS_BERTH_CAGE_TZ".into(), "America/Chicago".into());
        let mut overlay_set = BTreeMap::new();
        overlay_set.insert("DROP_ME".into(), "1".into());
        let spec = SandboxLaunchSpec {
            agent: "claude".into(),
            workspace_dir: PathBuf::from("/Users/alice/code/proj"),
            workspace_root: PathBuf::from("/Users/alice/code/proj"),
            guest_cwd: PathBuf::from("/Users/Shared/dev/code/proj"),
            real_home: PathBuf::from("/Users/alice"),
            state_dir: PathBuf::from("/Users/alice/.local/state/berth"),
            config_dir: Some(PathBuf::from("/Users/alice/.config/berth")),
            account_home: acct,
            cage,
            stock_bin: PathBuf::from("/Users/alice/.local/bin/claude"),
            agent_args: vec![],
            launch_env: CliLaunchEnv {
                agent: "claude".into(),
                isolation: crate::berth::IsolationReport {
                    mode: "sandbox".into(),
                    os_egress_isolation: true,
                    mount_namespace_localtime: false,
                    windows_interop_path_scrubbed: true,
                    strict_eligible: true,
                    strict_blockers: vec![],
                    host_visible_notes: vec![],
                },
                set_env: launch_set,
                unset_env: vec!["OPENAI_API_KEY".into()],
                codex_shell_env_policy_toml: None,
                scrubbed_path: "/usr/bin:/bin".into(),
            },
            overlay_unset_env: vec!["DROP_ME".into()],
            overlay_set_env: overlay_set,
            overlay_fs_etc: None,
            auto_rebind: true,
            use_vm: false,
            mount_session: None,
            ext_staging_dir: None,
            ext_dirs: vec![],
            projection: Arc::clone(&mac_proj),
            account_id: "acct-401".into(),
            allow_localhost: false,
            macos_nfs_port: Some(45678),
            daemon_session: None,
        };

        assert_eq!(
            resolve_projected_stock_bin(&spec.projection, &spec.stock_bin),
            PathBuf::from("/Users/Shared/dev/.local/bin/claude")
        );

        let sb_spec = build_macos_seatbelt_spec(&spec, &mac_acct_cage, 41001, 41002, 45678);
        assert_eq!(sb_spec.virtual_home, PathBuf::from("/Users/Shared/dev"));
        assert!(sb_spec.deny_security_server);
        assert_eq!(sb_spec.nfs_port, 45678);
        let sbpl = crate::macos_seatbelt::build_seatbelt_profile(&sb_spec).unwrap();
        assert!(sbpl.contains("com.apple.SecurityServer"));
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/Users/alice\"))"));
        assert!(sbpl.contains("(deny network-outbound (remote tcp \"localhost:45678\"))"));

        let mac_host_vars = vec![
            (
                "PATH".into(),
                "/Users/alice/.local/bin:/Users/alice/.cargo/bin:/opt/homebrew/bin:/usr/bin:/bin"
                    .into(),
            ),
            ("CARGO_HOME".into(), "/Users/alice/.cargo".into()),
            (
                "DYLD_LIBRARY_PATH".into(),
                "/Users/alice/.local/lib:/opt/homebrew/lib".into(),
            ),
            ("USER".into(), "alice".into()),
            ("SSH_AUTH_SOCK".into(), "/tmp/secret-ssh.sock".into()),
            ("OPENAI_API_KEY".into(), "sk-leak".into()),
        ];
        let (env_set, env_remove) = build_macos_seatbelt_env(
            &spec,
            &mac_acct_cage,
            Path::new("/Users/Shared/dev/code/proj"),
            "http://bh:tok@127.0.0.1:41002",
            "socks5h://bh:tok@127.0.0.1:41002",
            &mac_host_vars,
        );
        let env_map: BTreeMap<String, String> = env_set.into_iter().collect();

        assert!(env_remove.contains(&"SSH_AUTH_SOCK".to_string()));
        assert!(env_remove.contains(&"OPENAI_API_KEY".to_string()));
        assert!(env_remove.contains(&"DROP_ME".to_string()));
        assert_eq!(env_map.get("HOME").unwrap(), "/Users/Shared/dev");
        assert_eq!(env_map.get("USER").unwrap(), "dev");
        assert_eq!(env_map.get("LOGNAME").unwrap(), "dev");
        assert_eq!(
            env_map.get("CLAUDE_CONFIG_DIR").unwrap(),
            &mac_acct_cage.join(".claude").to_string_lossy().into_owned()
        );
        assert_eq!(
            env_map.get("CODEX_HOME").unwrap(),
            &mac_acct_cage.join(".codex").to_string_lossy().into_owned()
        );
        assert_eq!(
            env_map.get("GEMINI_CLI_HOME").unwrap(),
            &mac_acct_cage.to_string_lossy().into_owned()
        );
        assert_eq!(
            env_map.get("GEMINI_HOME").unwrap(),
            &mac_acct_cage.join(".gemini").to_string_lossy().into_owned()
        );
        assert_eq!(
            env_map.get("GROK_HOME").unwrap(),
            &mac_acct_cage.join(".grok").to_string_lossy().into_owned()
        );
        assert_eq!(
            env_map.get("TMPDIR").unwrap(),
            &mac_acct_cage.join("tmp").to_string_lossy().into_owned()
        );
        assert_eq!(env_map.get("TZ").unwrap(), "America/Chicago");
        assert_eq!(env_map.get("LANG").unwrap(), "en_US.UTF-8");
        assert_eq!(env_map.get("LC_ALL").unwrap(), "en_US.UTF-8");
        assert_eq!(
            env_map.get("CARGO_HOME").unwrap(),
            "/Users/Shared/dev/.cargo"
        );
        assert_eq!(
            env_map.get("DYLD_LIBRARY_PATH").unwrap(),
            "/Users/Shared/dev/.local/lib:/opt/homebrew/lib"
        );
        assert!(
            env_map
                .get("PATH")
                .unwrap()
                .contains("/Users/Shared/dev/.local/bin")
        );
        assert_eq!(
            env_map.get("HTTP_PROXY").unwrap(),
            "http://bh:tok@127.0.0.1:41002"
        );
        assert_eq!(
            env_map.get("ALL_PROXY").unwrap(),
            "socks5h://bh:tok@127.0.0.1:41002"
        );
        assert_eq!(
            env_map.get("ANTHROPIC_BASE_URL").unwrap(),
            "http://127.0.0.1:41001"
        );
        assert!(!env_map.contains_key("DROP_ME"));
        assert!(!env_map.contains_key("SSH_AUTH_SOCK"));
        assert!(!env_map.contains_key("AGS_BERTH_CAGE_TZ"));
        assert!(
            !env_map.values().any(|v| v.contains("alice")),
            "macOS Seatbelt env must contain ZERO host username: {env_map:?}"
        );
    }

    #[test]
    fn apply_proxy_and_home_env_sets_gemini_cli_home_gemini_home_and_grok_home() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let acct = prepare_account_cage_home(tmp.path(), Some(402), &cage).unwrap();
        let mut cmd = Command::new("true");
        apply_proxy_and_home_env(
            &mut cmd,
            &acct,
            "http://bh:tok@127.0.0.1:41002",
            "socks5h://bh:tok@127.0.0.1:41002",
        );
        let envs: BTreeMap<String, String> = cmd
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_str()?.to_string(),
                    v?.to_str()?.to_string(),
                ))
            })
            .collect();
        assert_eq!(
            envs.get("GEMINI_CLI_HOME").unwrap(),
            &acct.home_dir.to_string_lossy().into_owned()
        );
        assert_eq!(
            envs.get("GEMINI_HOME").unwrap(),
            &acct.home_dir.join(".gemini").to_string_lossy().into_owned()
        );
        assert_eq!(
            envs.get("GROK_HOME").unwrap(),
            &acct.home_dir.join(".grok").to_string_lossy().into_owned()
        );
        assert_eq!(
            envs.get("CLAUDE_CONFIG_DIR").unwrap(),
            &acct.home_dir.join(".claude").to_string_lossy().into_owned()
        );
        assert_eq!(
            envs.get("CODEX_HOME").unwrap(),
            &acct.home_dir.join(".codex").to_string_lossy().into_owned()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_live_fuse_vfs_and_bwrap_redirects_ai_state_and_hides_berth_dirs() {
        let probe = probe_sandbox_backend();
        assert_eq!(probe.backend, "linux-bwrap+fuse");
        if !probe.available {
            return;
        }

        let tmp = TempDir::new().unwrap();
        let fake_real_home = tmp.path().join("real_home");
        let state_dir = fake_real_home.join(".local/state/berth");
        let config_dir = fake_real_home.join(".config/berth");
        let vfs_mp = tmp.path().join("vfs-home");
        fs::create_dir_all(fake_real_home.join(".claude")).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(fake_real_home.join("hello.txt"), "host-visible").unwrap();
        fs::write(
            fake_real_home.join(".claude/host-secret.txt"),
            "HOST_CLAUDE_HIDDEN",
        )
        .unwrap();
        fs::write(state_dir.join("secret.db"), "BERTH_STATE_HIDDEN").unwrap();
        fs::write(config_dir.join("config.toml"), "BERTH_CONFIG_HIDDEN").unwrap();

        let cage = sample_cage();
        let acct = prepare_account_cage_home(&state_dir, Some(501), &cage).unwrap();
        fs::write(acct.home_dir.join(".claude/cage-marker.txt"), "CAGE_VISIBLE").unwrap();

        let projection = Arc::new(ProjectionTable::for_linux(fake_real_home.clone(), vec![]));
        let vfs = Arc::new(
            crate::vfs_core::VfsCore::new(crate::vfs_core::VfsCoreConfig {
                backing_root: fake_real_home.clone(),
                projection,
                overlay_mode: crate::vfs_core::RootOverlayMode::RedirectToCage(
                    acct.home_dir.clone(),
                ),
                hidden_host_paths: vec![state_dir.clone(), config_dir.clone()],
                synthesize_metadata_never_index: false,
                fd_cache_capacity: 64,
            })
            .unwrap(),
        );

        let mut fuse_handle = match crate::vfs_fuse::FuseMountHandle::mount_standalone(
            crate::vfs_fuse::FuseMountConfig {
                vfs,
                mountpoint: vfs_mp.clone(),
                fs_name: "berth-test-home".to_string(),
                prefer_passthrough: true,
                worker_threads: 2,
            },
        ) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("skipping live FUSE+bwrap test (mount_standalone unavailable): {e}");
                return;
            }
        };

        let bwrap = which::which("bwrap").unwrap();
        let script = "set -e; \
            [ \"$(cat /home/dev/hello.txt)\" = 'host-visible' ]; \
            [ \"$(cat /home/dev/.claude/cage-marker.txt)\" = 'CAGE_VISIBLE' ]; \
            [ ! -e /home/dev/.claude/host-secret.txt ]; \
            [ ! -e /home/dev/.local/state/berth/secret.db ]; \
            [ ! -e /home/dev/.config/berth/config.toml ]; \
            echo from-guest > /home/dev/.claude/written-from-guest.txt; \
            echo host-ok > /home/dev/host-edit.txt";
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
        for top in ["/usr", "/bin", "/sbin", "/lib", "/lib64"] {
            let p = Path::new(top);
            if let Ok(meta) = fs::symlink_metadata(p) {
                if meta.file_type().is_symlink() {
                    if let Ok(t) = fs::read_link(p) {
                        args.extend([
                            "--symlink".into(),
                            t.to_string_lossy().into_owned(),
                            top.into(),
                        ]);
                    }
                } else if meta.is_dir() {
                    args.extend(["--ro-bind".into(), top.into(), top.into()]);
                }
            }
        }
        args.extend([
            "--tmpfs".into(),
            "/home".into(),
            "--bind".into(),
            vfs_mp.to_string_lossy().into_owned(),
            "/home/dev".into(),
            "--".into(),
            "sh".into(),
            "-c".into(),
            script.into(),
        ]);

        let st = Command::new(bwrap).args(&args).status().unwrap();
        fuse_handle.unmount();

        assert!(st.success(), "live FUSE+bwrap universal projection test failed: {st}");
        assert_eq!(
            fs::read_to_string(acct.home_dir.join(".claude/written-from-guest.txt"))
                .unwrap()
                .trim(),
            "from-guest"
        );
        assert!(!fake_real_home.join(".claude/written-from-guest.txt").exists());
        assert_eq!(
            fs::read_to_string(fake_real_home.join("host-edit.txt"))
                .unwrap()
                .trim(),
            "host-ok"
        );
    }

    #[test]
    fn pty_input_rewriter_handles_drag_drop_drip_paste_and_preserves_ansi_and_typing() {
        use std::collections::{BTreeMap, VecDeque};
        use std::time::{Duration, Instant};

        let mut drives = BTreeMap::new();
        drives.insert('c', PathBuf::from("/mnt/c"));
        let wsl_proj = ProjectionTable::for_wsl2(
            PathBuf::from("/root"),
            drives,
            Some(('c', PathBuf::from("/mnt/c/Users/Alice"))),
        )
        .with_wsl_distro_name("Ubuntu");
        let mac_proj = ProjectionTable::for_macos(PathBuf::from("/Users/alice"));

        let t0 = Instant::now();

        // 1) Non-bracketed macOS Finder drag-and-drop single chunk
        let mut rw = PtyInputRewriter::new();
        let mut out = VecDeque::new();
        rw.feed_at(b"/Users/alice/My\\ Work/shot.png ", t0, &mac_proj, &mut out);
        assert!(out.is_empty(), "burst should coalesce briefly for split chunks");
        rw.poll_timeouts_at(t0 + Duration::from_millis(15), &mac_proj, &mut out);
        assert_eq!(
            out.make_contiguous(),
            b"/Users/Shared/dev/My\\ Work/shot.png "
        );

        // 2) Non-bracketed multi-chunk split right mid-username & right after drive letter
        out.clear();
        rw.feed_at("请看下 /Users/ali".as_bytes(), t0, &mac_proj, &mut out);
        rw.feed_at(
            b"ce/Desktop/bug.png",
            t0 + Duration::from_millis(2),
            &mac_proj,
            &mut out,
        );
        rw.poll_timeouts_at(t0 + Duration::from_millis(20), &mac_proj, &mut out);
        assert_eq!(
            String::from_utf8_lossy(out.make_contiguous()),
            "请看下 /Users/Shared/dev/Desktop/bug.png"
        );

        out.clear();
        rw.feed_at("请看下 C".as_bytes(), t0, &wsl_proj, &mut out);
        rw.feed_at(
            br":\Users\Alice\Desktop\bug.png",
            t0 + Duration::from_millis(1),
            &wsl_proj,
            &mut out,
        );
        rw.poll_timeouts_at(t0 + Duration::from_millis(20), &wsl_proj, &mut out);
        assert_eq!(
            String::from_utf8_lossy(out.make_contiguous()),
            "请看下 /mnt/c/Users/dev/Desktop/bug.png"
        );

        // 3) ConPTY 1-byte-at-a-time drip paste (`C:\Users\Alice\a.png` and `\\wsl.localhost\Ubuntu\root\a.rs`)
        out.clear();
        let mut ts = t0;
        for &b in br"C:\Users\Alice\Desktop\a.png" {
            rw.feed_at(&[b], ts, &wsl_proj, &mut out);
            ts += Duration::from_millis(1);
        }
        assert!(out.is_empty());
        rw.poll_timeouts_at(ts + Duration::from_millis(15), &wsl_proj, &mut out);
        assert_eq!(out.make_contiguous(), b"/mnt/c/Users/dev/Desktop/a.png");

        out.clear();
        ts = t0;
        for &b in br"\\wsl.localhost\Ubuntu\root\proj\a.rs" {
            rw.feed_at(&[b], ts, &wsl_proj, &mut out);
            ts += Duration::from_millis(1);
        }
        rw.poll_timeouts_at(ts + Duration::from_millis(15), &wsl_proj, &mut out);
        assert_eq!(out.make_contiguous(), b"/home/dev/proj/a.rs");

        // 4) Fast typing non-path commands & Chinese IME flush immediately (0ms wait!)
        out.clear();
        rw.feed_at(b"/", t0, &mac_proj, &mut out);
        rw.feed_at(b"h", t0 + Duration::from_millis(1), &mac_proj, &mut out);
        assert_eq!(out.make_contiguous(), b"/h");

        out.clear();
        rw.feed_at(b"c", t0, &wsl_proj, &mut out);
        rw.feed_at(b"d", t0 + Duration::from_millis(1), &wsl_proj, &mut out);
        assert_eq!(out.make_contiguous(), b"cd");

        out.clear();
        rw.feed_at("帮我看看这个问题".as_bytes(), t0, &mac_proj, &mut out);
        assert_eq!(
            String::from_utf8_lossy(out.make_contiguous()),
            "帮我看看这个问题"
        );

        // 5) Terminal escape sequences (arrow, Kitty CSI u, SGR mouse, OSC 11 color reply with `/` & `:`)
        //    must pass through IMMEDIATELY with 0ms delay and zero corruption!
        for seq in [
            b"\x1b[A".as_slice(),
            b"\x1b[97;5u".as_slice(),
            b"\x1b[<35;10;20M".as_slice(),
            b"\x1b]11;rgb:1e1e/1e1e/2e2e\x07".as_slice(),
            b"\x1b]11;rgb:1e1e/1e1e/2e2e\x1b\\".as_slice(),
        ] {
            out.clear();
            rw.feed_at(seq, t0, &mac_proj, &mut out);
            assert_eq!(out.make_contiguous(), seq);
        }

        // Split OSC 11 reply across 2 chunks (chunk 2 contains `/` and `:`)
        out.clear();
        rw.feed_at(b"\x1b]11;rgb:1e1e", t0, &mac_proj, &mut out);
        rw.feed_at(b"/1e1e/2e2e\x07", t0 + Duration::from_millis(1), &mac_proj, &mut out);
        assert_eq!(out.make_contiguous(), b"\x1b]11;rgb:1e1e/1e1e/2e2e\x07");

        // 6) Control byte arriving while burst pending flushes & rewrites burst FIRST in strict order
        out.clear();
        rw.feed_at(b"/Users/alice/a.rs", t0, &mac_proj, &mut out);
        rw.feed_at(b"\x03", t0 + Duration::from_millis(1), &mac_proj, &mut out);
        assert_eq!(out.make_contiguous(), b"/Users/Shared/dev/a.rs\x03");

        // 7) EOF flushes pending burst cleanly
        out.clear();
        rw.feed_at(b"/Users/alice/eof.rs", t0, &mac_proj, &mut out);
        rw.finish_on_eof(&mac_proj, &mut out);
        assert_eq!(out.make_contiguous(), b"/Users/Shared/dev/eof.rs");

        // 8) Split UTF-8 character across burst timeout preserves BOTH the rewritten path AND the UTF-8 char!
        out.clear();
        rw.feed_at(b"/Users/alice/a\xe4", t0, &mac_proj, &mut out);
        rw.poll_timeouts_at(t0 + Duration::from_millis(20), &mac_proj, &mut out);
        rw.feed_at(b"\xb8\xad", t0 + Duration::from_millis(25), &mac_proj, &mut out);
        rw.poll_timeouts_at(t0 + Duration::from_millis(50), &mac_proj, &mut out);
        assert_eq!(
            String::from_utf8_lossy(out.make_contiguous()),
            "/Users/Shared/dev/a中"
        );

        // 9) Arbitrary-length OSC 52 (> 5000 bytes) with `/AAA` tail passes through untouched with 0ms delay!
        out.clear();
        let mut osc52 = Vec::from(&b"\x1b]52;c;"[..]);
        osc52.extend(std::iter::repeat_n(b'A', 5000));
        osc52.extend_from_slice(b"/AAA");
        rw.feed_at(&osc52, t0, &mac_proj, &mut out);
        rw.feed_at(b"\x07", t0 + Duration::from_millis(1), &mac_proj, &mut out);
        let mut expected_osc52 = osc52.clone();
        expected_osc52.push(0x07);
        assert_eq!(out.make_contiguous(), expected_osc52.as_slice());

        // 10) Split OSC ST (`ESC \`) across > 50ms lone-ESC timeout keeps OscEsc and doesn't hold `\` on WSL!
        out.clear();
        rw.feed_at(b"\x1b]11;rgb:1e1e/1e1e/2e2e\x1b", t0, &wsl_proj, &mut out);
        rw.poll_timeouts_at(t0 + Duration::from_millis(60), &wsl_proj, &mut out);
        rw.feed_at(b"\\", t0 + Duration::from_millis(65), &wsl_proj, &mut out);
        assert_eq!(
            out.make_contiguous(),
            b"\x1b]11;rgb:1e1e/1e1e/2e2e\x1b\\"
        );

        // 11) X10 legacy mouse `ESC [ M` + 3 raw bytes passes through immediately with 0ms delay!
        out.clear();
        rw.feed_at(b"\x1b[M //", t0, &mac_proj, &mut out);
        assert_eq!(out.make_contiguous(), b"\x1b[M //");

        // 12) Single interactive CR / TAB flushes pending burst immediately (0ms extra submit lag!)
        out.clear();
        rw.feed_at(b"topic:", t0, &mac_proj, &mut out);
        rw.feed_at(b"\r", t0 + Duration::from_millis(1), &mac_proj, &mut out);
        assert_eq!(out.make_contiguous(), b"topic:\r");
    }
}
