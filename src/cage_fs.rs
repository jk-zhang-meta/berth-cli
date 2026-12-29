#![forbid(unsafe_code)]

//! Pinned, symlink-safe filesystem, file-locking, and per-account directory
//! helpers used by Berth's Micro-VM session mirroring, cross-agent session hub,
//! rebind continuation, and Cloud Vault sync.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::berth::{BerthError, LeaseCageProfile, write_private_file_atomic};

/// Lexically normalizes `path` without touching the filesystem, collapsing `.`, `..`,
/// and redundant path separators cleanly.
pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    let mut prefix: Option<std::ffi::OsString> = None;
    let mut has_root = false;
    let mut parts: Vec<Component<'_>> = Vec::new();

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => prefix = Some(p.as_os_str().to_os_string()),
            Component::RootDir => {
                has_root = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::ParentDir) | None => {
                    if !has_root {
                        parts.push(Component::ParentDir);
                    }
                }
                _ => {}
            },
            Component::Normal(_) => parts.push(comp),
        }
    }

    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(Component::RootDir.as_os_str());
    }
    for part in parts {
        out.push(part.as_os_str());
    }
    if out.as_os_str().is_empty() && !path.as_os_str().is_empty() {
        out.push(".");
    }
    out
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

/// Creates a private temporary directory strictly with mode `0700` from the outset on Unix.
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
/// from creation on Unix.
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
/// without replacing an existing file (`Ok(false)` on `EEXIST`).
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
                | Err(rustix::io::Errno::ACCESS) => {}
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "create O_TMPFILE under {}: {e}",
                        anchor_dir.display()
                    ));
                }
            }
        }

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

        let link_res = linkat(
            &stage_dir_fd,
            &tmp_name,
            &dir_fd,
            filename,
            AtFlags::empty(),
        );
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
        let mut dir = anchor_dir.to_path_buf();
        for seg in rel_dirs {
            dir = dir.join(seg);
        }
        create_private_dir_all_0700(&dir)?;
        let target = dir.join(filename);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
        {
            Ok(mut f) => {
                use std::io::Write as _;
                f.write_all(content)?;
                f.sync_all()?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// Creates and writes a brand-new regular file strictly inside `anchor_dir / rel_dirs... / filename`.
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
        if let Some(parent) = logical_path.parent() {
            create_private_dir_all_0700(parent)?;
        }
        write_private_file_0600(&logical_path, content)?;
        Ok(logical_path)
    }
}

/// Pins a cage subdirectory (`anchor_dir / rel_dirs...`) strictly via kernel `O_DIRECTORY | O_NOFOLLOW`.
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

/// Canonical host-only directory directly enclosing `home_dir`.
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

/// Returns every host-only lock directory that must be exclusively locked in canonical
/// parent-then-child order.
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

/// Non-blocking host-only exclusive lock on `<cage_root>/.cage-host-access.lock`.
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
            "destination cage {} has an active holder on .cage-host-access.lock; refusing concurrent host SQLite open",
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

/// Atomically creates or replaces a regular file strictly inside `anchor_dir / rel_dirs... / filename`.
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
        if let Some(parent) = logical_path.parent() {
            create_private_dir_all_0700(parent)?;
        }
        write_private_file_atomic(&logical_path, content).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(logical_path)
    }
}

#[cfg(unix)]
fn open_existing_dir_fd_no_symlink_under(
    base: &Path,
    rel_components: &[&str],
) -> Result<Option<rustix::fd::OwnedFd>, BerthError> {
    use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, openat, statat};
    use rustix::io::Errno;

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut cur_fd = match openat(CWD, base, dir_flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::NOTDIR) => {
            if fs::symlink_metadata(base)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(BerthError::Io(format!(
                    "refusing symlinked cage base directory {}",
                    base.display()
                )));
            }
            return Ok(None);
        }
        Err(e) => {
            return Err(BerthError::Io(format!(
                "open cage base directory {} without symlinks: {e}",
                base.display()
            )));
        }
    };
    for seg in rel_components {
        validate_rel_segment(seg)?;
        cur_fd = match openat(&cur_fd, *seg, dir_flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::NOTDIR) => {
                if let Ok(st) = statat(&cur_fd, *seg, AtFlags::SYMLINK_NOFOLLOW)
                    && FileType::from_raw_mode(st.st_mode) == FileType::Symlink
                {
                    return Err(BerthError::Io(format!(
                        "refusing symlinked cage component `{seg}` under {}",
                        base.display()
                    )));
                }
                return Ok(None);
            }
            Err(e) => {
                return Err(BerthError::Io(format!(
                    "open cage directory component `{seg}` under {} without symlinks: {e}",
                    base.display()
                )));
            }
        };
    }
    Ok(Some(cur_fd))
}

/// Unlinks an optional regular file strictly inside `anchor_dir / rel_dirs... / filename`.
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
        let Some(dir_fd) = open_existing_dir_fd_no_symlink_under(anchor_dir, rel_dirs)
            .map_err(|e| anyhow::anyhow!("{e}"))?
        else {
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
        let mut p = anchor_dir.to_path_buf();
        for seg in rel_dirs {
            p = p.join(seg);
        }
        p = p.join(filename);
        match fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Removes an optional empty directory strictly inside `anchor_dir / rel_dirs... / dirname`.
pub fn remove_empty_dir_under_cage_dir(
    anchor_dir: &Path,
    rel_dirs: &[&str],
    dirname: &str,
) -> anyhow::Result<()> {
    validate_rel_segment(dirname).map_err(|e| anyhow::anyhow!("{e}"))?;
    for seg in rel_dirs {
        validate_rel_segment(seg).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, unlinkat};
        use rustix::io::Errno;
        let Some(dir_fd) = open_existing_dir_fd_no_symlink_under(anchor_dir, rel_dirs)
            .map_err(|e| anyhow::anyhow!("{e}"))?
        else {
            return Ok(());
        };
        match unlinkat(&dir_fd, dirname, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) | Err(Errno::NOTEMPTY) | Err(Errno::EXIST)
            | Err(Errno::NOTDIR) => Ok(()),
            Err(e) => Err(anyhow::anyhow!(
                "unlinkat(REMOVEDIR) optional cage dir `{dirname}` under {}: {e}",
                anchor_dir.display()
            )),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (anchor_dir, rel_dirs, dirname);
        Ok(())
    }
}

/// Sets the modification time (`mtime`) of an existing regular file strictly beneath `anchor_dir`.
pub fn set_regular_file_mtime_under_anchor(
    anchor_dir: &Path,
    target_path: &Path,
    mtime: std::time::SystemTime,
) -> anyhow::Result<fs::Metadata> {
    let rel = target_path.strip_prefix(anchor_dir).map_err(|_| {
        anyhow::anyhow!(
            "refusing to update mtime for {} outside pinned anchor {}",
            target_path.display(),
            anchor_dir.display()
        )
    })?;
    let mut comps: Vec<String> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    anyhow::anyhow!("non-UTF-8 path component in {}", target_path.display())
                })?;
                validate_rel_segment(s).map_err(|e| anyhow::anyhow!("{e}"))?;
                comps.push(s.to_string());
            }
            _ => {
                anyhow::bail!(
                    "refusing non-normal path component while setting mtime on {} under {}",
                    target_path.display(),
                    anchor_dir.display()
                );
            }
        }
    }
    let Some((filename, rel_dirs)) = comps.split_last() else {
        anyhow::bail!(
            "refusing to set mtime on directory anchor {} as file",
            anchor_dir.display()
        );
    };

    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, fcntl_setfl, fstat, openat};

        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir_fd = openat(CWD, anchor_dir, dir_flags, Mode::empty()).map_err(|e| {
            anyhow::anyhow!(
                "open cage anchor directory {} without symlinks: {e}",
                anchor_dir.display()
            )
        })?;
        for seg in rel_dirs {
            dir_fd = openat(&dir_fd, seg.as_str(), dir_flags, Mode::empty()).map_err(|e| {
                anyhow::anyhow!(
                    "refusing symlinked or non-directory cage component `{seg}` under {}: {e}",
                    anchor_dir.display()
                )
            })?;
        }
        let file_fd = openat(
            &dir_fd,
            filename.as_str(),
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "refusing symlinked or unwritable cage file `{filename}` under {}: {e}",
                anchor_dir.display()
            )
        })?;
        let st = fstat(&file_fd).map_err(|e| anyhow::anyhow!("fstat cage file: {e}"))?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
            anyhow::bail!(
                "refusing non-regular cage file `{filename}` under {}",
                anchor_dir.display()
            );
        }
        let _ = fcntl_setfl(&file_fd, OFlags::empty());
        let file = fs::File::from(file_fd);
        file.set_modified(mtime).map_err(|e| {
            anyhow::anyhow!(
                "set_modified on pinned cage file {}: {e}",
                target_path.display()
            )
        })?;
        let meta = file.metadata()?;
        Ok(meta)
    }

    #[cfg(not(unix))]
    {
        let _ = (filename, rel_dirs);
        let file = fs::OpenOptions::new().write(true).open(target_path)?;
        file.set_modified(mtime)?;
        Ok(file.metadata()?)
    }
}

/// Acquires an exclusive advisory flock on host-only `<root_dir>/<lock_filename>`.
pub fn acquire_cage_named_exclusive_lock(
    root_dir: &Path,
    lock_filename: &str,
) -> anyhow::Result<fs::File> {
    validate_rel_segment(lock_filename).map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Ok(meta) = fs::symlink_metadata(root_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            anyhow::bail!(
                "refusing symlinked or non-directory cage root for lock: {}",
                root_dir.display()
            );
        }
    } else {
        create_private_dir_all_0700(root_dir)?;
    }
    let lock_path = root_dir.join(lock_filename);
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        anyhow::bail!(
            "refusing symlinked or non-regular cage lock file: {}",
            lock_path.display()
        );
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| anyhow::anyhow!("open cage lock `{lock_filename}`: {e}"))?;
    file.lock()
        .map_err(|e| anyhow::anyhow!("acquire exclusive cage lock `{lock_filename}`: {e}"))?;
    Ok(file)
}

/// Opens an existing regular file strictly beneath `anchor_dir` without following symlinks.
pub fn open_regular_file_under_anchor(
    anchor_dir: &Path,
    target_path: &Path,
) -> anyhow::Result<fs::File> {
    match open_optional_regular_file_under_anchor(anchor_dir, target_path)? {
        Some(f) => Ok(f),
        None => anyhow::bail!(
            "cage file {} not found under pinned anchor {}",
            target_path.display(),
            anchor_dir.display()
        ),
    }
}

/// Opens an existing regular file strictly beneath `anchor_dir`, returning `Ok(None)` only on `ENOENT`.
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
            Component::Normal(seg) => {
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
        anyhow::bail!(
            "refusing to open directory anchor {} as file",
            anchor_dir.display()
        );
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
        match fs::symlink_metadata(target_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    anyhow::bail!(
                        "refusing symlinked or non-regular cage file {}",
                        target_path.display()
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        Ok(Some(fs::File::open(target_path)?))
    }
}

/// Reads up to `max_bytes` from an optional regular file pinned strictly beneath `anchor_dir`.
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

fn ensure_dir_no_symlink_under(
    base: &Path,
    rel_components: &[&str],
) -> Result<PathBuf, BerthError> {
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

/// Per-account host state directory anchor (`<state_dir>/cages/<account_key>`) used for
/// session mirroring, host-session sync staging, and rebind continuation locks.
#[derive(Debug, Clone)]
pub struct AccountCageHome {
    pub account_key: String,
    pub root_dir: PathBuf,
    pub home_dir: PathBuf,
}

/// Ensures the per-account state anchor under `<state_dir>/cages/<account_key>` exists
/// without symlinks and records `profile.json` metadata.
pub fn prepare_account_cage_home(
    state_dir: &Path,
    account_id: Option<i64>,
    cage: &LeaseCageProfile,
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
    let home_dir = root_dir.join("home");

    ensure_dir_no_symlink_under(&root_dir, &[])?;
    ensure_dir_no_symlink_under(&root_dir, &["home"])?;
    for rel in [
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
        set_dir_mode_0700_nofollow(&root_dir, &[])?;
        set_dir_mode_0700_nofollow(&home_dir, &[])?;
    }

    let profile_path = root_dir.join("profile.json");
    let profile_json = serde_json::json!({
        "schema_version": 1,
        "account_key": account_key,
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
    })
}

/// Appends `data` durably to an existing regular, single-link (`nlink == 1`) file
/// strictly beneath `anchor_dir` without following symlinks at any component.
///
/// Refuses symlinks, non-regular files, and hard-linked files (`nlink > 1`) so a
/// malicious guest can never redirect host write-back onto another file.
pub fn append_regular_file_under_anchor(
    anchor_dir: &Path,
    rel_dirs: &[&str],
    filename: &str,
    data: &[u8],
) -> anyhow::Result<u64> {
    use std::io::Write as _;

    for seg in rel_dirs {
        validate_rel_segment(seg).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    validate_rel_segment(filename).map_err(|e| anyhow::anyhow!("{e}"))?;

    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, fstat, openat};

        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir_fd = openat(CWD, anchor_dir, dir_flags, Mode::empty()).map_err(|e| {
            anyhow::anyhow!(
                "open anchor dir {} without symlinks: {e}",
                anchor_dir.display()
            )
        })?;
        for seg in rel_dirs {
            dir_fd = openat(&dir_fd, *seg, dir_flags, Mode::empty()).map_err(|e| {
                anyhow::anyhow!(
                    "refusing symlinked or non-directory component `{seg}` under {}: {e}",
                    anchor_dir.display()
                )
            })?;
        }
        let file_fd = openat(
            &dir_fd,
            filename,
            OFlags::WRONLY | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "open `{filename}` for anchored append under {}: {e}",
                anchor_dir.display()
            )
        })?;
        let st = fstat(&file_fd).map_err(|e| anyhow::anyhow!("fstat `{filename}`: {e}"))?;
        const S_IFMT: u32 = 0o170000;
        const S_IFREG: u32 = 0o100000;
        if (st.st_mode as u32 & S_IFMT) != S_IFREG {
            anyhow::bail!("refusing append to non-regular file `{filename}`");
        }
        if st.st_nlink > 1 {
            anyhow::bail!(
                "refusing append to hard-linked file `{filename}` (nlink={})",
                st.st_nlink
            );
        }
        let mut file = fs::File::from(file_fd);
        file.write_all(data)?;
        file.sync_all()?;
        let after = file.metadata()?.len();
        Ok(after)
    }

    #[cfg(not(unix))]
    {
        let mut cur = anchor_dir.to_path_buf();
        for seg in rel_dirs {
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                anyhow::bail!("refusing symlinked component {}", cur.display());
            }
        }
        cur.push(filename);
        let meta = fs::symlink_metadata(&cur)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            anyhow::bail!("refusing append to symlinked/non-regular {}", cur.display());
        }
        let mut file = fs::OpenOptions::new().append(true).open(&cur)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(file.metadata()?.len())
    }
}

#[cfg(test)]
static FAIL_NEXT_DIR_SYNC_DIRS: std::sync::LazyLock<std::sync::Mutex<Vec<PathBuf>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

#[cfg(test)]
static FAIL_NEXT_DIR_SYNC_PREFIXES: std::sync::LazyLock<std::sync::Mutex<Vec<PathBuf>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

#[cfg(test)]
pub fn inject_next_dir_sync_failure_for_dir(target_dir: &Path) {
    FAIL_NEXT_DIR_SYNC_DIRS
        .lock()
        .expect("dir sync injector lock")
        .push(target_dir.to_path_buf());
}

#[cfg(test)]
pub fn inject_next_dir_sync_failure_under_prefix(prefix: &Path) {
    FAIL_NEXT_DIR_SYNC_PREFIXES
        .lock()
        .expect("dir sync prefix injector lock")
        .push(prefix.to_path_buf());
}

#[cfg(unix)]
fn sync_dir_file_checked(
    dir_file: &fs::File,
    target_dir: &Path,
    action: &str,
) -> anyhow::Result<()> {
    #[cfg(test)]
    {
        let should_fail = {
            let mut guard = FAIL_NEXT_DIR_SYNC_DIRS
                .lock()
                .expect("dir sync injector lock");
            if let Some(pos) = guard.iter().position(|p| p == target_dir) {
                guard.remove(pos);
                true
            } else {
                drop(guard);
                let mut pguard = FAIL_NEXT_DIR_SYNC_PREFIXES
                    .lock()
                    .expect("dir sync prefix injector lock");
                if let Some(pos) = pguard.iter().position(|p| target_dir.starts_with(p)) {
                    pguard.remove(pos);
                    true
                } else {
                    false
                }
            }
        };
        if should_fail {
            anyhow::bail!(
                "injected test fsync failure on parent directory `{}` ({action})",
                target_dir.display()
            );
        }
    }
    dir_file.sync_all().map_err(|e| {
        anyhow::anyhow!(
            "fsync parent directory `{}` ({action}): {e}",
            target_dir.display()
        )
    })
}

/// Opens an existing anchored subdirectory without following symlinks and
/// durably flushes its directory entries via `fsync`.
pub fn sync_parent_dir_under_anchor(anchor_dir: &Path, rel_dirs: &[&str]) -> anyhow::Result<()> {
    for seg in rel_dirs {
        validate_rel_segment(seg).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir_fd = openat(CWD, anchor_dir, dir_flags, Mode::empty()).map_err(|e| {
            anyhow::anyhow!(
                "open anchor dir {} without symlinks: {e}",
                anchor_dir.display()
            )
        })?;
        let mut target_dir = anchor_dir.to_path_buf();
        for seg in rel_dirs {
            dir_fd = openat(&dir_fd, *seg, dir_flags, Mode::empty()).map_err(|e| {
                anyhow::anyhow!(
                    "open anchored dir `{seg}` under {}: {e}",
                    target_dir.display()
                )
            })?;
            target_dir.push(seg);
        }
        let dir_file = fs::File::from(dir_fd);
        sync_dir_file_checked(&dir_file, &target_dir, "retry parent sync")
    }
    #[cfg(not(unix))]
    {
        let _ = (anchor_dir, rel_dirs);
        Ok(())
    }
}

/// Atomically creates (or replaces when `create_new_only == false`) a private (`0600`)
/// regular file strictly beneath `anchor_dir`, creating missing intermediate
/// directories without following symlinks and `fsync`ing both the file and parent dir.
pub fn write_regular_file_under_anchor(
    anchor_dir: &Path,
    rel_dirs: &[&str],
    filename: &str,
    data: &[u8],
    create_new_only: bool,
) -> anyhow::Result<PathBuf> {
    use std::io::Write as _;

    for seg in rel_dirs {
        validate_rel_segment(seg).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    validate_rel_segment(filename).map_err(|e| anyhow::anyhow!("{e}"))?;
    ensure_dir_no_symlink(anchor_dir)?;
    ensure_dir_no_symlink_under(anchor_dir, rel_dirs)?;

    let mut target_dir = anchor_dir.to_path_buf();
    for seg in rel_dirs {
        target_dir.push(seg);
    }
    let final_path = target_dir.join(filename);

    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, CWD, Mode, OFlags, fstat, mkdirat, openat, renameat, unlinkat};
        use rustix::io::Errno;

        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut dir_fd = openat(CWD, anchor_dir, dir_flags, Mode::empty()).map_err(|e| {
            anyhow::anyhow!(
                "open anchor dir {} without symlinks: {e}",
                anchor_dir.display()
            )
        })?;
        for seg in rel_dirs {
            match openat(&dir_fd, *seg, dir_flags, Mode::empty()) {
                Ok(next) => dir_fd = next,
                Err(Errno::NOENT) => {
                    let _ = mkdirat(&dir_fd, *seg, Mode::from_raw_mode(0o700));
                    dir_fd = openat(&dir_fd, *seg, dir_flags, Mode::empty()).map_err(|e| {
                        anyhow::anyhow!("open newly created dir `{seg}` without symlinks: {e}")
                    })?;
                }
                Err(e) => {
                    anyhow::bail!(
                        "refusing symlinked or non-directory component `{seg}` under {}: {e}",
                        anchor_dir.display()
                    );
                }
            }
        }

        if create_new_only {
            let file_fd = openat(
                &dir_fd,
                filename,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|e| {
                let io_err = std::io::Error::from(e);
                anyhow::Error::new(io_err).context(format!(
                    "create exclusive `{filename}` under {}",
                    target_dir.display()
                ))
            })?;
            let mut file = fs::File::from(file_fd);
            if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = unlinkat(&dir_fd, filename, AtFlags::empty());
                return Err(err.into());
            }
            drop(file);
            let dir_file = fs::File::from(dir_fd);
            sync_dir_file_checked(
                &dir_file,
                &target_dir,
                &format!("after creating `{filename}`"),
            )?;
            return Ok(final_path);
        }

        // If replacing an existing file, verify it is a regular single-link file first.
        // Fail closed on any pre-replace inspection error other than ENOENT!
        match openat(
            &dir_fd,
            filename,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(existing_fd) => {
                let st =
                    fstat(&existing_fd).map_err(|e| anyhow::anyhow!("fstat `{filename}`: {e}"))?;
                const S_IFMT: u32 = 0o170000;
                const S_IFREG: u32 = 0o100000;
                if (st.st_mode as u32 & S_IFMT) != S_IFREG || st.st_nlink > 1 {
                    anyhow::bail!(
                        "refusing to replace non-regular or hard-linked file `{filename}`"
                    );
                }
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(err) => {
                anyhow::bail!("refusing to replace `{filename}`: pre-replace check failed: {err}");
            }
        }

        let tmp_name = format!(".{filename}.{}.tmp", uuid::Uuid::new_v4().simple());
        let tmp_fd = openat(
            &dir_fd,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| anyhow::anyhow!("create temp file `{tmp_name}`: {e}"))?;
        let mut tmp_file = fs::File::from(tmp_fd);
        if let Err(err) = tmp_file.write_all(data).and_then(|()| tmp_file.sync_all()) {
            drop(tmp_file);
            let _ = unlinkat(&dir_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(err.into());
        }
        drop(tmp_file);
        if let Err(err) = renameat(&dir_fd, tmp_name.as_str(), &dir_fd, filename) {
            let _ = unlinkat(&dir_fd, tmp_name.as_str(), AtFlags::empty());
            anyhow::bail!("atomic rename `{tmp_name}` -> `{filename}` failed: {err}");
        }
        let dir_file = fs::File::from(dir_fd);
        sync_dir_file_checked(
            &dir_file,
            &target_dir,
            &format!("after committing `{filename}`"),
        )?;
        Ok(final_path)
    }

    #[cfg(not(unix))]
    {
        if create_new_only {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&final_path)?;
            if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = fs::remove_file(&final_path);
                return Err(err.into());
            }
            return Ok(final_path);
        }
        let tmp_path =
            target_dir.join(format!(".{filename}.{}.tmp", uuid::Uuid::new_v4().simple()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        drop(file);
        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(final_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_lexical_collapses_dots_parents_and_slashes() {
        assert_eq!(
            normalize_lexical(Path::new("/a/b/../c/./d")),
            PathBuf::from("/a/c/d")
        );
        assert_eq!(
            normalize_lexical(Path::new("/../../x")),
            PathBuf::from("/x")
        );
        assert_eq!(
            normalize_lexical(Path::new("a/b/../c")),
            PathBuf::from("a/c")
        );
        assert_eq!(normalize_lexical(Path::new("./")), PathBuf::from("."));
    }
}
