//! Host filesystem backend seam (`HostFsBackend`), grant-generation policy guard
//! (`MountPolicyGuard`), POSIX `openat`/`O_NOFOLLOW` implementation (`PosixHostFs`),
//! and Windows NTFS compatibility validator + backend (`NtfsCompatValidator`,
//! `WindowsNtfsHostFs`).
//!
//! All implementations are 100% safe Rust (`#![forbid(unsafe_code)]`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use crate::host_mounts::{FileIdentity, MountAccess, SensitivePathGuard};

/// Maximum symlink indirections allowed within a grant root (matches Linux `SYMLOOP_MAX`).
const MAX_SYMLINK_HOPS: usize = 40;

/// Maximum number of revoked handle IDs remembered so stale callers get `Revoked`
/// rather than a generic bad-handle error.
const MAX_REMEMBERED_REVOKED_HANDLES: usize = 4096;

/// Maximum number of bounded retry attempts for Windows sharing/lock contention.
const DEFAULT_SHARING_RETRY_ATTEMPTS: usize = 5;

/// Base backoff duration for sharing-contention retries.
const DEFAULT_SHARING_RETRY_BASE: Duration = Duration::from_millis(5);

/// Sensitive directory names blocked even if nested inside a granted directory.
const BLOCKED_NESTED_SENSITIVE_DIRS: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube"];

/// High-risk credential filenames blocked even if nested inside a granted directory.
const BLOCKED_NESTED_CREDENTIAL_FILES: &[&str] = &[
    "id_ed25519",
    "id_rsa",
    "id_ecdsa",
    "id_dsa",
    ".git-credentials",
    ".netrc",
];

/// Opaque handle identifier issued by a [`HostFsBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FsHandleId(pub u64);

/// Structured error categories returned by [`HostFsBackend`] and [`MountPolicyGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsErrorKind {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    NotADirectory,
    IsADirectory,
    NotEmpty,
    InvalidInput,
    NameCollision,
    CrossDevice,
    Loop,
    ReadOnly,
    Revoked,
    NotSupported,
    Busy,
    Io,
}

/// Filesystem error carrying both a stable category and diagnostic message.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{kind:?}: {message}")]
pub struct FsError {
    pub kind: FsErrorKind,
    pub message: String,
}

impl FsError {
    pub fn new(kind: FsErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(FsErrorKind::NotFound, msg)
    }

    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self::new(FsErrorKind::PermissionDenied, msg)
    }

    pub fn already_exists(msg: impl Into<String>) -> Self {
        Self::new(FsErrorKind::AlreadyExists, msg)
    }

    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(FsErrorKind::InvalidInput, msg)
    }

    pub fn name_collision(msg: impl Into<String>) -> Self {
        Self::new(FsErrorKind::NameCollision, msg)
    }

    pub fn read_only(msg: impl Into<String>) -> Self {
        Self::new(FsErrorKind::ReadOnly, msg)
    }

    pub fn revoked(msg: impl Into<String>) -> Self {
        Self::new(FsErrorKind::Revoked, msg)
    }

    pub fn busy(msg: impl Into<String>) -> Self {
        Self::new(FsErrorKind::Busy, msg)
    }

    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(FsErrorKind::NotSupported, msg)
    }

    pub fn from_io(err: io::Error) -> Self {
        let kind = match err.kind() {
            io::ErrorKind::NotFound => FsErrorKind::NotFound,
            io::ErrorKind::PermissionDenied => FsErrorKind::PermissionDenied,
            io::ErrorKind::AlreadyExists => FsErrorKind::AlreadyExists,
            io::ErrorKind::InvalidInput => FsErrorKind::InvalidInput,
            io::ErrorKind::NotADirectory => FsErrorKind::NotADirectory,
            io::ErrorKind::IsADirectory => FsErrorKind::IsADirectory,
            io::ErrorKind::DirectoryNotEmpty => FsErrorKind::NotEmpty,
            io::ErrorKind::CrossesDevices => FsErrorKind::CrossDevice,
            io::ErrorKind::ReadOnlyFilesystem => FsErrorKind::ReadOnly,
            io::ErrorKind::Unsupported => FsErrorKind::NotSupported,
            io::ErrorKind::ResourceBusy => FsErrorKind::Busy,
            _ => match err.raw_os_error() {
                #[cfg(unix)]
                Some(libc::ENOENT) => FsErrorKind::NotFound,
                #[cfg(unix)]
                Some(libc::EACCES | libc::EPERM) => FsErrorKind::PermissionDenied,
                #[cfg(unix)]
                Some(libc::EEXIST) => FsErrorKind::AlreadyExists,
                #[cfg(unix)]
                Some(libc::ENOTDIR) => FsErrorKind::NotADirectory,
                #[cfg(unix)]
                Some(libc::EISDIR) => FsErrorKind::IsADirectory,
                #[cfg(unix)]
                Some(libc::ENOTEMPTY) => FsErrorKind::NotEmpty,
                #[cfg(unix)]
                Some(libc::EINVAL | libc::ENAMETOOLONG) => FsErrorKind::InvalidInput,
                #[cfg(unix)]
                Some(libc::EXDEV) => FsErrorKind::CrossDevice,
                #[cfg(unix)]
                Some(libc::ELOOP) => FsErrorKind::Loop,
                #[cfg(unix)]
                Some(libc::EROFS) => FsErrorKind::ReadOnly,
                #[cfg(unix)]
                Some(libc::EBUSY) => FsErrorKind::Busy,
                #[cfg(unix)]
                Some(libc::ESTALE) => FsErrorKind::Revoked,
                // Windows ERROR_SHARING_VIOLATION (32) / ERROR_LOCK_VIOLATION (33)
                Some(32 | 33) => FsErrorKind::Busy,
                _ => FsErrorKind::Io,
            },
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }
}

pub type FsResult<T> = Result<T, FsError>;

/// POSIX file type classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsFileType {
    Regular,
    Directory,
    Symlink,
    Other,
}

/// Complete filesystem metadata with stable `(dev, ino)` identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsMeta {
    pub dev: u64,
    pub ino: u64,
    pub file_type: FsFileType,
    /// Full POSIX `st_mode` including `S_IFMT` type bits (e.g. `0o100644`, `0o040755`).
    pub mode: u32,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime_secs: i64,
    pub atime_nsecs: u32,
    pub mtime_secs: i64,
    pub mtime_nsecs: u32,
    pub ctime_secs: i64,
    pub ctime_nsecs: u32,
}

impl FsMeta {
    pub fn file_identity(&self) -> FileIdentity {
        FileIdentity {
            dev: self.dev,
            ino: self.ino,
        }
    }
}

/// Single entry returned by `readdir_plus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsDirEntry {
    pub name: String,
    pub meta: FsMeta,
}

/// Filesystem capacity and limits returned by `statvfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsStatVfs {
    pub bsize: u64,
    pub frsize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub favail: u64,
    pub fsid: u64,
    pub flag: u64,
    pub namemax: u64,
}

/// Open mode flags decoupled from SFTP wire constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsOpenFlags {
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub create: bool,
    pub truncate: bool,
    pub exclusive: bool,
    pub mode: u32,
}

impl FsOpenFlags {
    pub const fn read_only() -> Self {
        Self {
            read: true,
            write: false,
            append: false,
            create: false,
            truncate: false,
            exclusive: false,
            mode: 0o644,
        }
    }

    pub const fn read_write_create(mode: u32) -> Self {
        Self {
            read: true,
            write: true,
            append: false,
            create: true,
            truncate: false,
            exclusive: false,
            mode,
        }
    }

    pub const fn create_exclusive(mode: u32) -> Self {
        Self {
            read: true,
            write: true,
            append: false,
            create: true,
            truncate: false,
            exclusive: true,
            mode,
        }
    }

    pub const fn mutates_fs(self) -> bool {
        self.write || self.append || self.create || self.truncate || self.exclusive
    }
}

/// Optional attribute mutations for `setstat` / `fsetstat`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FsSetAttr {
    pub size: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: Option<u32>,
    pub atime_secs: Option<i64>,
    pub mtime_secs: Option<i64>,
}

/// Deep host filesystem backend seam implemented by [`PosixHostFs`] and
/// [`WindowsNtfsHostFs`].
///
/// Every path-based method takes `(root, rel_path)` where `root` is a canonical
/// grant root directory and `rel_path` is a normalized relative path inside `root`.
pub trait HostFsBackend: Send + Sync {
    /// Resolves `rel_path` confined strictly within `root`, rejecting any `..` or
    /// symlink/reparse-point escape outside `root`.
    fn resolve_confined(
        &self,
        root: &Path,
        rel_path: &Path,
        follow_final_symlink: bool,
    ) -> FsResult<PathBuf>;

    fn stat(&self, root: &Path, rel_path: &Path) -> FsResult<FsMeta>;
    fn lstat(&self, root: &Path, rel_path: &Path) -> FsResult<FsMeta>;
    fn open(&self, root: &Path, rel_path: &Path, flags: FsOpenFlags) -> FsResult<FsHandleId>;

    /// Atomically creates a new regular file with `O_CREAT | O_EXCL` semantics
    /// (required for `.git/index.lock` and lockfiles).
    fn create_exclusive(&self, root: &Path, rel_path: &Path, mode: u32) -> FsResult<FsHandleId>;

    fn read(&self, handle: FsHandleId, offset: u64, len: usize) -> FsResult<Vec<u8>>;
    fn write(&self, handle: FsHandleId, offset: u64, data: &[u8]) -> FsResult<usize>;
    fn fsync(&self, handle: FsHandleId) -> FsResult<()>;
    fn fstat(&self, handle: FsHandleId) -> FsResult<FsMeta>;
    fn fsetstat(&self, handle: FsHandleId, attrs: &FsSetAttr) -> FsResult<()>;
    fn setstat(&self, root: &Path, rel_path: &Path, attrs: &FsSetAttr) -> FsResult<()>;
    fn close(&self, handle: FsHandleId) -> FsResult<()>;

    fn mkdir(&self, root: &Path, rel_path: &Path, mode: u32) -> FsResult<()>;
    fn rmdir(&self, root: &Path, rel_path: &Path) -> FsResult<()>;
    fn unlink(&self, root: &Path, rel_path: &Path) -> FsResult<()>;

    /// Atomically replaces `new_rel` with `old_rel` (NEVER delete-then-rename).
    fn posix_rename(&self, root: &Path, old_rel: &Path, new_rel: &Path) -> FsResult<()>;

    /// Atomically renames `old_rel` to `new_rel` WITHOUT overwriting an existing
    /// destination (fails atomically with `AlreadyExists` if destination exists,
    /// NEVER check-then-rename).
    fn rename_no_replace(&self, root: &Path, old_rel: &Path, new_rel: &Path) -> FsResult<()>;

    fn hardlink(&self, root: &Path, existing_rel: &Path, new_rel: &Path) -> FsResult<()>;
    fn symlink(&self, root: &Path, target: &str, link_rel: &Path) -> FsResult<()>;
    fn readlink(&self, root: &Path, rel_path: &Path) -> FsResult<String>;
    fn readdir_plus(&self, root: &Path, rel_path: &Path) -> FsResult<Vec<FsDirEntry>>;
    fn statvfs(&self, root: &Path, rel_path: &Path) -> FsResult<FsStatVfs>;
}

// ---------------------------------------------------------------------------
// Shared path & I/O helpers
// ---------------------------------------------------------------------------

/// Loops a byte-writing closure until all `total_len` bytes are written, retrying
/// `EINTR` and failing with `io::ErrorKind::WriteZero` on 0-byte progress.
pub(crate) fn write_all_loop<F>(total_len: usize, mut write_chunk: F) -> FsResult<usize>
where
    F: FnMut(usize) -> io::Result<usize>,
{
    let mut written = 0usize;
    while written < total_len {
        match write_chunk(written) {
            Ok(0) => {
                return Err(FsError::from_io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!(
                        "failed to write whole buffer ({written} of {total_len} bytes written)"
                    ),
                )));
            }
            Ok(n) => {
                written = written
                    .checked_add(n)
                    .ok_or_else(|| FsError::invalid_input("written byte count overflow"))?;
                if written > total_len {
                    return Err(FsError::new(
                        FsErrorKind::Io,
                        "underlying write reported more bytes than requested",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FsError::from_io(e)),
        }
    }
    Ok(written)
}

fn validate_relative_components(rel_path: &Path) -> FsResult<Vec<OsString>> {
    let mut comps = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                if seg.as_encoded_bytes().contains(&0) {
                    return Err(FsError::invalid_input("NUL byte in path component"));
                }
                comps.push(seg.to_os_string());
            }
            Component::ParentDir => {
                return Err(FsError::permission_denied(
                    "parent traversal `..` is forbidden",
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(FsError::permission_denied(
                    "absolute path component is forbidden inside relative path",
                ));
            }
        }
    }
    Ok(comps)
}

fn validate_symlink_target_confined(
    root: &Path,
    parent_rel: &[OsString],
    target: &str,
) -> FsResult<Vec<OsString>> {
    if target.is_empty() || target.as_bytes().contains(&0) {
        return Err(FsError::invalid_input("invalid symlink target"));
    }
    let target_path = Path::new(target);
    let mut resolved: Vec<OsString> = if target_path.is_absolute() {
        let stripped = target_path.strip_prefix(root).map_err(|_| {
            FsError::permission_denied(format!("symlink target `{target}` escapes grant root"))
        })?;
        Vec::new()
            .into_iter()
            .chain(stripped.components().filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_os_string()),
                _ => None,
            }))
            .collect()
    } else {
        parent_rel.to_vec()
    };

    if !target_path.is_absolute() {
        for comp in target_path.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => resolved.push(seg.to_os_string()),
                Component::ParentDir => {
                    if resolved.pop().is_none() {
                        return Err(FsError::permission_denied(format!(
                            "symlink target `{target}` escapes grant root"
                        )));
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(FsError::permission_denied(format!(
                        "symlink target `{target}` escapes grant root"
                    )));
                }
            }
        }
    } else {
        // Re-check for `..` inside an absolute target that started with `root`.
        let stripped = target_path.strip_prefix(root).map_err(|_| {
            FsError::permission_denied(format!("symlink target `{target}` escapes grant root"))
        })?;
        resolved.clear();
        for comp in stripped.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => resolved.push(seg.to_os_string()),
                Component::ParentDir => {
                    if resolved.pop().is_none() {
                        return Err(FsError::permission_denied(format!(
                            "symlink target `{target}` escapes grant root"
                        )));
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(FsError::permission_denied(format!(
                        "symlink target `{target}` escapes grant root"
                    )));
                }
            }
        }
    }

    Ok(resolved)
}

#[cfg(not(unix))]
fn meta_from_std_metadata(path: &Path, meta: &fs::Metadata) -> FsMeta {
    use std::time::{SystemTime, UNIX_EPOCH};

    let file_type = if meta.file_type().is_symlink() {
        FsFileType::Symlink
    } else if meta.is_dir() {
        FsFileType::Directory
    } else if meta.is_file() {
        FsFileType::Regular
    } else {
        FsFileType::Other
    };

    let id = FileIdentity::from_path_and_metadata(path, meta);
    let type_bits: u32 = match file_type {
        FsFileType::Directory => 0o040755,
        FsFileType::Regular => {
            if meta.permissions().readonly() {
                0o100444
            } else {
                0o100644
            }
        }
        FsFileType::Symlink => 0o120777,
        FsFileType::Other => 0o100600,
    };
    let to_unix = |t: io::Result<SystemTime>| -> (i64, u32) {
        match t.ok().and_then(|st| st.duration_since(UNIX_EPOCH).ok()) {
            Some(d) => (d.as_secs() as i64, d.subsec_nanos()),
            None => (0, 0),
        }
    };
    let (atime_secs, atime_nsecs) = to_unix(meta.accessed());
    let (mtime_secs, mtime_nsecs) = to_unix(meta.modified());
    let (ctime_secs, ctime_nsecs) = to_unix(meta.created());
    FsMeta {
        dev: id.dev,
        ino: id.ino,
        file_type,
        mode: type_bits,
        nlink: 1,
        uid: 0,
        gid: 0,
        size: meta.len(),
        atime_secs,
        atime_nsecs,
        mtime_secs,
        mtime_nsecs,
        ctime_secs,
        ctime_nsecs,
    }
}

// ---------------------------------------------------------------------------
// PosixHostFs (safe rustix::fs::openat / O_NOFOLLOW)
// ---------------------------------------------------------------------------

struct OpenFileSlot {
    file: File,
    append: bool,
}

/// Short TTL for cached canonical grant roots so hot SFTP bursts skip redundant
/// multi-component `canonicalize` syscalls while retargeted symlink roots refresh promptly.
const CANON_ROOT_CACHE_TTL: Duration = Duration::from_secs(2);

/// Safe POSIX filesystem backend built on `rustix::fs::openat`, `O_NOFOLLOW`,
/// atomic `renameat`, `linkat`, and stable `(dev, ino)` file IDs.
pub struct PosixHostFs {
    next_handle: AtomicU64,
    handles: Mutex<HashMap<FsHandleId, Arc<OpenFileSlot>>>,
    #[cfg(unix)]
    canon_roots: RwLock<HashMap<PathBuf, (PathBuf, std::time::Instant)>>,
}

impl Default for PosixHostFs {
    fn default() -> Self {
        Self::new()
    }
}

impl PosixHostFs {
    pub fn new() -> Self {
        Self {
            next_handle: AtomicU64::new(1),
            handles: Mutex::new(HashMap::new()),
            #[cfg(unix)]
            canon_roots: RwLock::new(HashMap::new()),
        }
    }

    fn insert_handle(&self, file: File, append: bool) -> FsHandleId {
        let id = FsHandleId(self.next_handle.fetch_add(1, Ordering::Relaxed));
        let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(id, Arc::new(OpenFileSlot { file, append }));
        id
    }

    #[cfg(unix)]
    fn get_handle(&self, handle: FsHandleId) -> FsResult<Arc<OpenFileSlot>> {
        let guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&handle)
            .cloned()
            .ok_or_else(|| FsError::not_found("invalid file handle"))
    }

    /// Returns the cached canonical path for a grant root so hot SFTP lookups do not
    /// repeat multi-component `fs::canonicalize` syscalls on every request.
    #[cfg(unix)]
    fn canonical_root(&self, root: &Path) -> FsResult<PathBuf> {
        let now = std::time::Instant::now();
        if let Some((cached, cached_at)) = self
            .canon_roots
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(root)
            .cloned()
            && now.duration_since(cached_at) < CANON_ROOT_CACHE_TTL
        {
            return Ok(cached);
        }
        let canon = fs::canonicalize(root).map_err(FsError::from_io)?;
        let mut guard = self.canon_roots.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(root.to_path_buf(), (canon.clone(), now));
        Ok(canon)
    }

    #[cfg(unix)]
    fn invalidate_canonical_root(&self, root: &Path) {
        self.canon_roots
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(root);
    }

    // `rustix::fs::Stat` field integer widths differ between Linux (`u64`/`u32`) and macOS (`i32`/`u16`).
    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    fn stat_to_meta(st: &rustix::fs::Stat) -> FsMeta {
        let raw_mode = st.st_mode as u32;
        let file_type = match rustix::fs::FileType::from_raw_mode(st.st_mode) {
            rustix::fs::FileType::RegularFile => FsFileType::Regular,
            rustix::fs::FileType::Directory => FsFileType::Directory,
            rustix::fs::FileType::Symlink => FsFileType::Symlink,
            _ => FsFileType::Other,
        };
        FsMeta {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            file_type,
            mode: raw_mode,
            nlink: st.st_nlink as u64,
            uid: st.st_uid,
            gid: st.st_gid,
            size: st.st_size.max(0) as u64,
            atime_secs: st.st_atime as i64,
            atime_nsecs: st.st_atime_nsec.clamp(0, 999_999_999) as u32,
            mtime_secs: st.st_mtime as i64,
            mtime_nsecs: st.st_mtime_nsec.clamp(0, 999_999_999) as u32,
            ctime_secs: st.st_ctime as i64,
            ctime_nsecs: st.st_ctime_nsec.clamp(0, 999_999_999) as u32,
        }
    }

    /// Opens `root` as a directory fd without following symlinks on the final component
    /// (caller passes canonical grant root).
    #[cfg(unix)]
    fn open_root_dir(root: &Path) -> FsResult<rustix::fd::OwnedFd> {
        use rustix::fs::{Mode, OFlags};
        rustix::fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| FsError::from_io(io::Error::from(e)))
    }

    /// Component-by-component confined resolution starting from `root` using
    /// `openat(..., O_NOFOLLOW)`.
    ///
    /// Returns `(parent_dir_fd, final_component_if_not_root, resolved_host_path)`.
    #[cfg(unix)]
    fn resolve_parent_and_leaf(
        &self,
        root: &Path,
        rel_path: &Path,
        follow_final_symlink: bool,
        allow_missing_leaf: bool,
    ) -> FsResult<(rustix::fd::OwnedFd, Option<OsString>, PathBuf)> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags};

        let initial_comps = validate_relative_components(rel_path)?;
        let mut canon_root = self.canonical_root(root)?;
        let mut dir_fd = match Self::open_root_dir(&canon_root) {
            Ok(fd) => fd,
            Err(e) if matches!(e.kind, FsErrorKind::NotFound | FsErrorKind::NotADirectory) => {
                // Grant root path may have been recreated or retargeted; refresh cache once.
                self.invalidate_canonical_root(root);
                canon_root = self.canonical_root(root)?;
                Self::open_root_dir(&canon_root)?
            }
            Err(e) => return Err(e),
        };
        let mut pending: VecDeque<OsString> = initial_comps.into();
        let mut current_rel: Vec<OsString> = Vec::new();
        let mut symlink_hops: usize = 0;

        while let Some(comp) = pending.pop_front() {
            let is_final = pending.is_empty();
            let st_res = rustix::fs::statat(&dir_fd, &comp, AtFlags::SYMLINK_NOFOLLOW);
            match st_res {
                Ok(st) => {
                    let ftype = FileType::from_raw_mode(st.st_mode);
                    if ftype == FileType::Symlink {
                        if is_final && !follow_final_symlink {
                            let mut host_path = canon_root.clone();
                            for seg in &current_rel {
                                host_path.push(seg);
                            }
                            host_path.push(&comp);
                            return Ok((dir_fd, Some(comp), host_path));
                        }
                        symlink_hops += 1;
                        if symlink_hops > MAX_SYMLINK_HOPS {
                            return Err(FsError::new(
                                FsErrorKind::Loop,
                                "too many symbolic link levels within grant root",
                            ));
                        }
                        let raw_target = rustix::fs::readlinkat(&dir_fd, &comp, Vec::new())
                            .map_err(|e| FsError::from_io(io::Error::from(e)))?;
                        let target_str = raw_target
                            .to_str()
                            .map_err(|_| FsError::invalid_input("non-UTF-8 symlink target"))?;
                        let mut new_chain = validate_symlink_target_confined(
                            &canon_root,
                            &current_rel,
                            target_str,
                        )?;
                        // Append remaining pending components after the resolved target.
                        while let Some(rest) = pending.pop_front() {
                            new_chain.push(rest);
                        }
                        pending = new_chain.into();
                        current_rel.clear();
                        dir_fd = Self::open_root_dir(&canon_root)?;
                        continue;
                    }

                    if is_final {
                        let mut host_path = canon_root.clone();
                        for seg in &current_rel {
                            host_path.push(seg);
                        }
                        host_path.push(&comp);
                        return Ok((dir_fd, Some(comp), host_path));
                    }

                    if ftype != FileType::Directory {
                        return Err(FsError::new(
                            FsErrorKind::NotADirectory,
                            format!("`{}` is not a directory", Path::new(&comp).display()),
                        ));
                    }
                    let next_fd = rustix::fs::openat(
                        &dir_fd,
                        &comp,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| FsError::from_io(io::Error::from(e)))?;
                    dir_fd = next_fd;
                    current_rel.push(comp);
                }
                Err(errno) if errno == rustix::io::Errno::NOENT => {
                    if is_final && allow_missing_leaf {
                        let mut host_path = canon_root.clone();
                        for seg in &current_rel {
                            host_path.push(seg);
                        }
                        host_path.push(&comp);
                        return Ok((dir_fd, Some(comp), host_path));
                    }
                    return Err(FsError::not_found(format!(
                        "path `{}` not found",
                        rel_path.display()
                    )));
                }
                Err(errno) => return Err(FsError::from_io(io::Error::from(errno))),
            }
        }

        // `rel_path` resolved to `root` itself.
        Ok((dir_fd, None, canon_root))
    }

    #[cfg(unix)]
    fn apply_attrs_to_fd(fd: &File, attrs: &FsSetAttr) -> FsResult<()> {
        if let Some(size) = attrs.size {
            rustix::fs::ftruncate(fd, size).map_err(|e| FsError::from_io(io::Error::from(e)))?;
        }
        if attrs.uid.is_some() || attrs.gid.is_some() {
            let owner = attrs
                .uid
                .filter(|&u| u != u32::MAX)
                .map(rustix::fs::Uid::from_raw);
            let group = attrs
                .gid
                .filter(|&g| g != u32::MAX)
                .map(rustix::fs::Gid::from_raw);
            if owner.is_some() || group.is_some() {
                rustix::fs::fchown(fd, owner, group)
                    .map_err(|e| FsError::from_io(io::Error::from(e)))?;
            }
        }
        if let Some(mode) = attrs.mode {
            let m = rustix::fs::Mode::from_bits_truncate((mode & 0o7777) as rustix::fs::RawMode);
            rustix::fs::fchmod(fd, m).map_err(|e| FsError::from_io(io::Error::from(e)))?;
        }
        if attrs.atime_secs.is_some() || attrs.mtime_secs.is_some() {
            let last_access = match attrs.atime_secs {
                Some(sec) => rustix::fs::Timespec {
                    tv_sec: sec as _,
                    tv_nsec: 0,
                },
                None => rustix::fs::Timespec {
                    tv_sec: 0,
                    tv_nsec: rustix::fs::UTIME_OMIT,
                },
            };
            let last_modification = match attrs.mtime_secs {
                Some(sec) => rustix::fs::Timespec {
                    tv_sec: sec as _,
                    tv_nsec: 0,
                },
                None => rustix::fs::Timespec {
                    tv_sec: 0,
                    tv_nsec: rustix::fs::UTIME_OMIT,
                },
            };
            let times = rustix::fs::Timestamps {
                last_access,
                last_modification,
            };
            rustix::fs::futimens(fd, &times).map_err(|e| FsError::from_io(io::Error::from(e)))?;
        }
        Ok(())
    }

    /// Kernel-atomic non-replacing rename for non-directories via `linkat` + `unlinkat`.
    /// Never performs racy check-then-rename.
    #[cfg(unix)]
    pub(crate) fn rename_no_replace_link_unlink(
        old_dir: &rustix::fd::OwnedFd,
        old_leaf: &OsString,
        new_dir: &rustix::fd::OwnedFd,
        new_leaf: &OsString,
    ) -> FsResult<()> {
        use rustix::fs::{AtFlags, FileType};

        let st = rustix::fs::statat(old_dir, old_leaf, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| FsError::from_io(io::Error::from(e)))?;
        if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
            return Err(FsError::unsupported(
                "atomic non-replacing directory rename is not supported on this platform",
            ));
        }
        rustix::fs::linkat(old_dir, old_leaf, new_dir, new_leaf, AtFlags::empty())
            .map_err(|e| FsError::from_io(io::Error::from(e)))?;
        if let Err(errno) = rustix::fs::unlinkat(old_dir, old_leaf, AtFlags::empty()) {
            let _ = rustix::fs::unlinkat(new_dir, new_leaf, AtFlags::empty());
            return Err(FsError::from_io(io::Error::from(errno)));
        }
        Ok(())
    }
}

#[cfg(unix)]
impl HostFsBackend for PosixHostFs {
    fn resolve_confined(
        &self,
        root: &Path,
        rel_path: &Path,
        follow_final_symlink: bool,
    ) -> FsResult<PathBuf> {
        let (_dir_fd, _leaf, host_path) =
            self.resolve_parent_and_leaf(root, rel_path, follow_final_symlink, true)?;
        Ok(host_path)
    }

    fn stat(&self, root: &Path, rel_path: &Path) -> FsResult<FsMeta> {
        let (dir_fd, leaf, _host) = self.resolve_parent_and_leaf(root, rel_path, true, false)?;
        let st = match leaf {
            Some(name) => rustix::fs::statat(&dir_fd, &name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| FsError::from_io(io::Error::from(e)))?,
            None => rustix::fs::fstat(&dir_fd).map_err(|e| FsError::from_io(io::Error::from(e)))?,
        };
        Ok(Self::stat_to_meta(&st))
    }

    fn lstat(&self, root: &Path, rel_path: &Path) -> FsResult<FsMeta> {
        let (dir_fd, leaf, _host) = self.resolve_parent_and_leaf(root, rel_path, false, false)?;
        let st = match leaf {
            Some(name) => rustix::fs::statat(&dir_fd, &name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| FsError::from_io(io::Error::from(e)))?,
            None => rustix::fs::fstat(&dir_fd).map_err(|e| FsError::from_io(io::Error::from(e)))?,
        };
        Ok(Self::stat_to_meta(&st))
    }

    fn open(&self, root: &Path, rel_path: &Path, flags: FsOpenFlags) -> FsResult<FsHandleId> {
        use rustix::fs::{Mode, OFlags};

        let follow_final = !(flags.create && flags.exclusive);
        let allow_missing = flags.create;
        let (dir_fd, leaf, _host) =
            self.resolve_parent_and_leaf(root, rel_path, follow_final, allow_missing)?;
        let leaf = leaf.ok_or_else(|| {
            FsError::new(FsErrorKind::IsADirectory, "cannot open grant root as file")
        })?;

        let mut oflags = OFlags::NOFOLLOW | OFlags::CLOEXEC;
        if flags.read && flags.write {
            oflags |= OFlags::RDWR;
        } else if flags.write {
            oflags |= OFlags::WRONLY;
        } else {
            oflags |= OFlags::RDONLY;
        }
        if flags.append {
            oflags |= OFlags::APPEND;
        }
        if flags.create {
            oflags |= OFlags::CREATE;
        }
        if flags.truncate {
            oflags |= OFlags::TRUNC;
        }
        if flags.exclusive {
            oflags |= OFlags::EXCL;
        }
        let mode = Mode::from_bits_truncate((flags.mode & 0o7777) as rustix::fs::RawMode);

        let fd = rustix::fs::openat(&dir_fd, &leaf, oflags, mode)
            .map_err(|e| FsError::from_io(io::Error::from(e)))?;
        let st = rustix::fs::fstat(&fd).map_err(|e| FsError::from_io(io::Error::from(e)))?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Directory {
            return Err(FsError::new(
                FsErrorKind::IsADirectory,
                "target is a directory",
            ));
        }
        let file = File::from(fd);
        Ok(self.insert_handle(file, flags.append))
    }

    fn create_exclusive(&self, root: &Path, rel_path: &Path, mode: u32) -> FsResult<FsHandleId> {
        self.open(root, rel_path, FsOpenFlags::create_exclusive(mode))
    }

    fn read(&self, handle: FsHandleId, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        use std::os::unix::fs::FileExt;
        // Clone `Arc<OpenFileSlot>` and release the global handle map lock BEFORE
        // performing blocking `pread` so slow cloud/disk reads never block other handles.
        let slot = self.get_handle(handle)?;
        let mut buf = vec![0u8; len];
        let n = slot
            .file
            .read_at(&mut buf, offset)
            .map_err(FsError::from_io)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn write(&self, handle: FsHandleId, offset: u64, data: &[u8]) -> FsResult<usize> {
        use std::io::Write;
        use std::os::unix::fs::FileExt;
        let slot = self.get_handle(handle)?;
        if slot.append {
            write_all_loop(data.len(), |written| (&slot.file).write(&data[written..]))
        } else {
            write_all_loop(data.len(), |written| {
                let cur_offset = offset.checked_add(written as u64).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "write offset overflow")
                })?;
                slot.file.write_at(&data[written..], cur_offset)
            })
        }
    }

    fn fsync(&self, handle: FsHandleId) -> FsResult<()> {
        let slot = self.get_handle(handle)?;
        rustix::fs::fsync(&slot.file).map_err(|e| FsError::from_io(io::Error::from(e)))
    }

    fn fstat(&self, handle: FsHandleId) -> FsResult<FsMeta> {
        let slot = self.get_handle(handle)?;
        let st = rustix::fs::fstat(&slot.file).map_err(|e| FsError::from_io(io::Error::from(e)))?;
        Ok(Self::stat_to_meta(&st))
    }

    fn fsetstat(&self, handle: FsHandleId, attrs: &FsSetAttr) -> FsResult<()> {
        let slot = self.get_handle(handle)?;
        Self::apply_attrs_to_fd(&slot.file, attrs)
    }

    fn setstat(&self, root: &Path, rel_path: &Path, attrs: &FsSetAttr) -> FsResult<()> {
        use rustix::fs::{Mode, OFlags};
        let (dir_fd, leaf, _host) = self.resolve_parent_and_leaf(root, rel_path, true, false)?;
        let oflags = if attrs.size.is_some() {
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC
        } else {
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC
        };
        let fd = match leaf {
            Some(name) => rustix::fs::openat(&dir_fd, &name, oflags, Mode::empty())
                .map_err(|e| FsError::from_io(io::Error::from(e)))?,
            None => dir_fd,
        };
        let file = File::from(fd);
        Self::apply_attrs_to_fd(&file, attrs)
    }

    fn close(&self, handle: FsHandleId) -> FsResult<()> {
        // Remove under lock and drop the `Arc<OpenFileSlot>` AFTER releasing the lock
        // so a slow kernel/cloud `close(2)` never stalls unrelated file handles.
        let removed = {
            let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&handle)
        };
        removed
            .map(drop)
            .ok_or_else(|| FsError::not_found("invalid file handle"))
    }

    fn mkdir(&self, root: &Path, rel_path: &Path, mode: u32) -> FsResult<()> {
        use rustix::fs::Mode;
        let (dir_fd, leaf, _host) = self.resolve_parent_and_leaf(root, rel_path, false, true)?;
        let leaf = leaf.ok_or_else(|| FsError::already_exists("grant root already exists"))?;
        let m = Mode::from_bits_truncate((mode & 0o7777) as rustix::fs::RawMode);
        rustix::fs::mkdirat(&dir_fd, &leaf, m).map_err(|e| FsError::from_io(io::Error::from(e)))
    }

    fn rmdir(&self, root: &Path, rel_path: &Path) -> FsResult<()> {
        let (dir_fd, leaf, _host) = self.resolve_parent_and_leaf(root, rel_path, false, false)?;
        let leaf =
            leaf.ok_or_else(|| FsError::permission_denied("cannot remove grant root directory"))?;
        rustix::fs::unlinkat(&dir_fd, &leaf, rustix::fs::AtFlags::REMOVEDIR)
            .map_err(|e| FsError::from_io(io::Error::from(e)))
    }

    fn unlink(&self, root: &Path, rel_path: &Path) -> FsResult<()> {
        let (dir_fd, leaf, _host) = self.resolve_parent_and_leaf(root, rel_path, false, false)?;
        let leaf =
            leaf.ok_or_else(|| FsError::permission_denied("cannot unlink grant root directory"))?;
        rustix::fs::unlinkat(&dir_fd, &leaf, rustix::fs::AtFlags::empty())
            .map_err(|e| FsError::from_io(io::Error::from(e)))
    }

    fn posix_rename(&self, root: &Path, old_rel: &Path, new_rel: &Path) -> FsResult<()> {
        let (old_dir, old_leaf, _) = self.resolve_parent_and_leaf(root, old_rel, false, false)?;
        let (new_dir, new_leaf, _) = self.resolve_parent_and_leaf(root, new_rel, false, true)?;
        let old_leaf = old_leaf
            .ok_or_else(|| FsError::permission_denied("cannot rename grant root directory"))?;
        let new_leaf = new_leaf
            .ok_or_else(|| FsError::permission_denied("cannot overwrite grant root directory"))?;
        // Single atomic kernel `renameat` — NEVER delete-then-rename.
        rustix::fs::renameat(&old_dir, &old_leaf, &new_dir, &new_leaf)
            .map_err(|e| FsError::from_io(io::Error::from(e)))
    }

    fn rename_no_replace(&self, root: &Path, old_rel: &Path, new_rel: &Path) -> FsResult<()> {
        let (old_dir, old_leaf, _) = self.resolve_parent_and_leaf(root, old_rel, false, false)?;
        let (new_dir, new_leaf, _) = self.resolve_parent_and_leaf(root, new_rel, false, true)?;
        let old_leaf = old_leaf
            .ok_or_else(|| FsError::permission_denied("cannot rename grant root directory"))?;
        let new_leaf = new_leaf
            .ok_or_else(|| FsError::permission_denied("cannot overwrite grant root directory"))?;

        #[cfg(target_os = "linux")]
        {
            match rustix::fs::renameat_with(
                &old_dir,
                &old_leaf,
                &new_dir,
                &new_leaf,
                rustix::fs::RenameFlags::NOREPLACE,
            ) {
                Ok(()) => return Ok(()),
                Err(errno) if errno == rustix::io::Errno::NOSYS => {
                    // Kernel/filesystem lacks renameat2(RENAME_NOREPLACE); fall back to
                    // atomic linkat+unlinkat for non-directories (never check-then-rename).
                }
                Err(errno) => return Err(FsError::from_io(io::Error::from(errno))),
            }
        }

        Self::rename_no_replace_link_unlink(&old_dir, &old_leaf, &new_dir, &new_leaf)
    }

    fn hardlink(&self, root: &Path, existing_rel: &Path, new_rel: &Path) -> FsResult<()> {
        let (old_dir, old_leaf, _) =
            self.resolve_parent_and_leaf(root, existing_rel, false, false)?;
        let (new_dir, new_leaf, _) = self.resolve_parent_and_leaf(root, new_rel, false, true)?;
        let old_leaf =
            old_leaf.ok_or_else(|| FsError::permission_denied("cannot hardlink grant root"))?;
        let new_leaf = new_leaf
            .ok_or_else(|| FsError::permission_denied("cannot hardlink over grant root"))?;
        rustix::fs::linkat(
            &old_dir,
            &old_leaf,
            &new_dir,
            &new_leaf,
            rustix::fs::AtFlags::empty(),
        )
        .map_err(|e| FsError::from_io(io::Error::from(e)))
    }

    fn symlink(&self, root: &Path, target: &str, link_rel: &Path) -> FsResult<()> {
        let canon_root = self.canonical_root(root)?;
        let (dir_fd, leaf, link_host_path) =
            self.resolve_parent_and_leaf(root, link_rel, false, true)?;
        let leaf =
            leaf.ok_or_else(|| FsError::permission_denied("cannot symlink over grant root"))?;
        // Enforce that the newly created symlink target lexically remains inside `canon_root`.
        let parent_rel_path = link_host_path
            .parent()
            .and_then(|p| p.strip_prefix(&canon_root).ok())
            .unwrap_or_else(|| Path::new(""));
        let parent_comps = validate_relative_components(parent_rel_path)?;
        validate_symlink_target_confined(&canon_root, &parent_comps, target)?;
        rustix::fs::symlinkat(target, &dir_fd, &leaf)
            .map_err(|e| FsError::from_io(io::Error::from(e)))
    }

    fn readlink(&self, root: &Path, rel_path: &Path) -> FsResult<String> {
        let (dir_fd, leaf, _) = self.resolve_parent_and_leaf(root, rel_path, false, false)?;
        let leaf = leaf.ok_or_else(|| FsError::invalid_input("grant root is not a symlink"))?;
        let raw = rustix::fs::readlinkat(&dir_fd, &leaf, Vec::new())
            .map_err(|e| FsError::from_io(io::Error::from(e)))?;
        raw.into_string()
            .map_err(|_| FsError::invalid_input("non-UTF-8 symlink target"))
    }

    fn readdir_plus(&self, root: &Path, rel_path: &Path) -> FsResult<Vec<FsDirEntry>> {
        use rustix::fs::{AtFlags, Mode, OFlags};

        let (parent_fd, leaf, host_path) =
            self.resolve_parent_and_leaf(root, rel_path, true, false)?;
        let dir_fd = match leaf {
            Some(name) => rustix::fs::openat(
                &parent_fd,
                &name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| FsError::from_io(io::Error::from(e)))?,
            None => parent_fd,
        };

        let mut entries = Vec::new();
        for item in fs::read_dir(&host_path).map_err(FsError::from_io)? {
            let entry = item.map_err(FsError::from_io)?;
            let os_name = entry.file_name();
            let Some(name_str) = os_name.to_str() else {
                continue;
            };
            if name_str == "." || name_str == ".." {
                continue;
            }
            if let Ok(st) = rustix::fs::statat(&dir_fd, &os_name, AtFlags::SYMLINK_NOFOLLOW) {
                entries.push(FsDirEntry {
                    name: name_str.to_string(),
                    meta: Self::stat_to_meta(&st),
                });
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn statvfs(&self, root: &Path, rel_path: &Path) -> FsResult<FsStatVfs> {
        let (parent_fd, leaf, _) = self.resolve_parent_and_leaf(root, rel_path, true, false)?;
        let fd = match leaf {
            Some(name) => rustix::fs::openat(
                &parent_fd,
                &name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|e| FsError::from_io(io::Error::from(e)))?,
            None => parent_fd,
        };
        let vfs = rustix::fs::fstatvfs(&fd).map_err(|e| FsError::from_io(io::Error::from(e)))?;
        Ok(FsStatVfs {
            bsize: vfs.f_bsize,
            frsize: vfs.f_frsize,
            blocks: vfs.f_blocks,
            bfree: vfs.f_bfree,
            bavail: vfs.f_bavail,
            files: vfs.f_files,
            ffree: vfs.f_ffree,
            favail: vfs.f_favail,
            fsid: vfs.f_fsid,
            flag: vfs.f_flag.bits(),
            namemax: vfs.f_namemax,
        })
    }
}

#[cfg(not(unix))]
impl HostFsBackend for PosixHostFs {
    fn resolve_confined(
        &self,
        root: &Path,
        rel_path: &Path,
        follow_final_symlink: bool,
    ) -> FsResult<PathBuf> {
        let _ = (root, rel_path, follow_final_symlink);
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "PosixHostFs is only supported on Unix hosts; use WindowsNtfsHostFs",
        ))
    }

    fn stat(&self, _root: &Path, _rel_path: &Path) -> FsResult<FsMeta> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn lstat(&self, _root: &Path, _rel_path: &Path) -> FsResult<FsMeta> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn open(&self, _root: &Path, _rel_path: &Path, _flags: FsOpenFlags) -> FsResult<FsHandleId> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn create_exclusive(&self, _root: &Path, _rel_path: &Path, _mode: u32) -> FsResult<FsHandleId> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn read(&self, _handle: FsHandleId, _offset: u64, _len: usize) -> FsResult<Vec<u8>> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn write(&self, _handle: FsHandleId, _offset: u64, _data: &[u8]) -> FsResult<usize> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn fsync(&self, _handle: FsHandleId) -> FsResult<()> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn fstat(&self, _handle: FsHandleId) -> FsResult<FsMeta> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn fsetstat(&self, _handle: FsHandleId, _attrs: &FsSetAttr) -> FsResult<()> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn setstat(&self, _root: &Path, _rel_path: &Path, _attrs: &FsSetAttr) -> FsResult<()> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn close(&self, _handle: FsHandleId) -> FsResult<()> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn mkdir(&self, _root: &Path, _rel_path: &Path, _mode: u32) -> FsResult<()> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn rmdir(&self, _root: &Path, _rel_path: &Path) -> FsResult<()> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn unlink(&self, _root: &Path, _rel_path: &Path) -> FsResult<()> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn posix_rename(&self, _root: &Path, _old_rel: &Path, _new_rel: &Path) -> FsResult<()> {
        Err(FsError::unsupported("POSIX backend unavailable"))
    }

    fn rename_no_replace(&self, _root: &Path, _old_rel: &Path, _new_rel: &Path) -> FsResult<()> {
        Err(FsError::unsupported("POSIX backend unavailable"))
    }

    fn hardlink(&self, _root: &Path, _existing_rel: &Path, _new_rel: &Path) -> FsResult<()> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn symlink(&self, _root: &Path, _target: &str, _link_rel: &Path) -> FsResult<()> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn readlink(&self, _root: &Path, _rel_path: &Path) -> FsResult<String> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn readdir_plus(&self, _root: &Path, _rel_path: &Path) -> FsResult<Vec<FsDirEntry>> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }

    fn statvfs(&self, _root: &Path, _rel_path: &Path) -> FsResult<FsStatVfs> {
        Err(FsError::new(
            FsErrorKind::NotSupported,
            "POSIX backend unavailable",
        ))
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust NtfsCompatValidator + WindowsNtfsHostFs
// ---------------------------------------------------------------------------

/// Reserved Windows DOS device base names (case-insensitive, with or without extension).
const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` flag bit (`0x0400`).
pub const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Pure-Rust Windows NTFS naming, case-collision, reparse-point confinement,
/// and sharing-contention validator. Runs identically on Linux CI and Windows.
#[derive(Debug, Clone, Default)]
pub struct NtfsCompatValidator;

impl NtfsCompatValidator {
    /// Validates a single NTFS filename component, rejecting:
    /// - empty names, `.` / `..`, embedded path separators or NUL bytes,
    /// - invalid NTFS characters (`< > : " / \ | ? *` and ASCII control chars `0x00..=0x1F`),
    /// - trailing spaces or trailing dots (`foo `, `foo.`, `bar..`),
    /// - Windows reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`)
    ///   both bare and with any extension (`COM1.txt`, `nul.tar.gz`),
    /// - names longer than 255 UTF-16 code units.
    pub fn validate_component(name: &str) -> FsResult<()> {
        if name.is_empty() || name == "." || name == ".." {
            return Err(FsError::invalid_input(format!(
                "invalid NTFS filename `{name}`"
            )));
        }
        if name.encode_utf16().count() > 255 {
            return Err(FsError::invalid_input(format!(
                "NTFS filename `{name}` exceeds 255 UTF-16 code units"
            )));
        }
        if name.ends_with(' ') || name.ends_with('.') {
            return Err(FsError::invalid_input(format!(
                "NTFS forbids trailing spaces or dots in `{name}`"
            )));
        }
        for ch in name.chars() {
            let code = ch as u32;
            if code < 0x20 || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                return Err(FsError::invalid_input(format!(
                    "NTFS forbids character `{ch:?}` in `{name}`"
                )));
            }
        }
        // Windows checks the stem before the first `.` (trimming any spaces before the dot).
        let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
        let upper = stem.to_ascii_uppercase();
        if WINDOWS_RESERVED_DEVICES.contains(&upper.as_str()) {
            return Err(FsError::invalid_input(format!(
                "NTFS forbids Windows reserved device name `{name}`"
            )));
        }
        Ok(())
    }

    /// Validates every component of a relative path against NTFS naming rules.
    pub fn validate_rel_path(rel_path: &Path) -> FsResult<()> {
        let comps = validate_relative_components(rel_path)?;
        for comp in comps {
            let s = comp
                .to_str()
                .ok_or_else(|| FsError::invalid_input("non-UTF-8 NTFS path component"))?;
            Self::validate_component(s)?;
        }
        Ok(())
    }

    /// Detects NTFS case collisions against an existing sibling list.
    ///
    /// Rejects `candidate` with [`FsErrorKind::NameCollision`] whenever a sibling
    /// matches case-insensitively (`to_lowercase()` equality) with a *different*
    /// exact spelling (unless `ignore_exact_sibling` names the entry being renamed
    /// in-place, e.g. `foo.txt -> Foo.txt`).
    pub fn check_case_collision_against<'a, I>(
        existing_names: I,
        candidate: &str,
        ignore_exact_sibling: Option<&str>,
    ) -> FsResult<()>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let cand_lower = candidate.to_lowercase();
        for existing in existing_names {
            if ignore_exact_sibling.is_some_and(|ign| ign == existing) {
                continue;
            }
            if existing != candidate && existing.to_lowercase() == cand_lower {
                return Err(FsError::name_collision(format!(
                    "NTFS case collision: `{candidate}` collides with existing `{existing}`"
                )));
            }
        }
        Ok(())
    }

    /// Scans `parent_dir` on disk and rejects NTFS case collisions for `candidate`.
    pub fn check_dir_case_collision(
        parent_dir: &Path,
        candidate: &str,
        ignore_exact_sibling: Option<&str>,
    ) -> FsResult<()> {
        let read_dir = match fs::read_dir(parent_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(FsError::from_io(e)),
        };
        let mut names = Vec::new();
        for entry in read_dir {
            let entry = entry.map_err(FsError::from_io)?;
            if let Some(s) = entry.file_name().to_str() {
                names.push(s.to_string());
            }
        }
        Self::check_case_collision_against(
            names.iter().map(String::as_str),
            candidate,
            ignore_exact_sibling,
        )
    }

    /// Validates that a reparse point / junction / symlink target resolves inside
    /// `grant_root` (rejecting escapes outside `grant_root`).
    pub fn validate_reparse_target(
        grant_root: &Path,
        link_parent_rel: &Path,
        raw_target: &str,
    ) -> FsResult<PathBuf> {
        let cleaned = raw_target
            .strip_prefix(r"\\?\")
            .or_else(|| raw_target.strip_prefix(r"\??\"))
            .unwrap_or(raw_target);
        let normalized_sep = cleaned.replace('\\', "/");
        let root_str = grant_root.to_string_lossy().replace('\\', "/");
        let root_norm = root_str.trim_end_matches('/');

        let mut parts: Vec<String> = Vec::new();
        let is_abs = normalized_sep.starts_with('/')
            || (normalized_sep.len() >= 2
                && normalized_sep.as_bytes()[0].is_ascii_alphabetic()
                && normalized_sep.as_bytes()[1] == b':');

        let rel_slice = if is_abs {
            if let Some(rest) = strip_prefix_case_insensitive(&normalized_sep, root_norm) {
                rest.trim_start_matches('/')
            } else {
                return Err(FsError::permission_denied(format!(
                    "reparse point / junction target `{raw_target}` escapes grant root"
                )));
            }
        } else {
            for comp in validate_relative_components(link_parent_rel)? {
                parts.push(comp.to_string_lossy().into_owned());
            }
            normalized_sep.as_str()
        };

        for seg in rel_slice.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if parts.pop().is_none() {
                        return Err(FsError::permission_denied(format!(
                            "reparse point / junction target `{raw_target}` escapes grant root"
                        )));
                    }
                }
                normal => parts.push(normal.to_string()),
            }
        }

        let mut out = grant_root.to_path_buf();
        for p in parts {
            out.push(p);
        }
        Ok(out)
    }

    /// Returns true if an `io::Error` represents transient Windows sharing/lock
    /// contention (`ERROR_SHARING_VIOLATION`, `ERROR_LOCK_VIOLATION`, or `PermissionDenied`).
    pub fn is_sharing_contention(err: &io::Error) -> bool {
        matches!(err.raw_os_error(), Some(32 | 33)) || err.kind() == io::ErrorKind::PermissionDenied
    }

    /// Runs `op` with bounded exponential backoff on transient sharing contention
    /// (NEVER performs fake delete-then-rename).
    pub fn retry_sharing_contention<T, F>(
        max_attempts: usize,
        base_delay: Duration,
        mut op: F,
    ) -> FsResult<T>
    where
        F: FnMut() -> io::Result<T>,
    {
        let attempts = max_attempts.max(1);
        let mut last_err: Option<io::Error> = None;
        for attempt in 0..attempts {
            match op() {
                Ok(v) => return Ok(v),
                Err(e) if Self::is_sharing_contention(&e) => {
                    last_err = Some(e);
                    if attempt + 1 < attempts && !base_delay.is_zero() {
                        let shift = (attempt as u32).min(6);
                        let sleep_dur = base_delay.saturating_mul(1u32 << shift);
                        std::thread::sleep(sleep_dur);
                    }
                }
                Err(e) => return Err(FsError::from_io(e)),
            }
        }
        let detail = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "sharing contention".to_string());
        Err(FsError::busy(format!(
            "sharing violation persisted after {attempts} bounded retries: {detail}"
        )))
    }
}

fn strip_prefix_case_insensitive<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    if path.len() < prefix.len() {
        return None;
    }
    let (head, tail) = path.split_at(prefix.len());
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    if tail.is_empty() || tail.starts_with('/') {
        Some(tail)
    } else {
        None
    }
}

/// Windows NTFS-aware host filesystem backend.
///
/// Enforces [`NtfsCompatValidator`] rules (reserved names, trailing dots/spaces,
/// case-collision detection, reparse-point confinement, bounded sharing-contention
/// retries) on every operation. On Unix hosts (such as Linux CI), delegates actual
/// low-level I/O to [`PosixHostFs`] after applying all NTFS policy checks so the
/// full backend is exercised cross-platform.
pub struct WindowsNtfsHostFs {
    #[cfg(unix)]
    inner: PosixHostFs,
    #[cfg(not(unix))]
    next_handle: AtomicU64,
    #[cfg(not(unix))]
    handles: Mutex<HashMap<FsHandleId, Arc<Mutex<OpenFileSlot>>>>,
    #[cfg(not(unix))]
    canon_roots: RwLock<HashMap<PathBuf, (PathBuf, std::time::Instant)>>,
    retry_attempts: usize,
    retry_base_delay: Duration,
}

impl Default for WindowsNtfsHostFs {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsNtfsHostFs {
    pub fn new() -> Self {
        Self {
            #[cfg(unix)]
            inner: PosixHostFs::new(),
            #[cfg(not(unix))]
            next_handle: AtomicU64::new(1),
            #[cfg(not(unix))]
            handles: Mutex::new(HashMap::new()),
            #[cfg(not(unix))]
            canon_roots: RwLock::new(HashMap::new()),
            retry_attempts: DEFAULT_SHARING_RETRY_ATTEMPTS,
            retry_base_delay: DEFAULT_SHARING_RETRY_BASE,
        }
    }

    #[cfg(not(unix))]
    fn get_handle(&self, handle: FsHandleId) -> FsResult<Arc<Mutex<OpenFileSlot>>> {
        let guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&handle)
            .cloned()
            .ok_or_else(|| FsError::not_found("invalid file handle"))
    }

    #[cfg(not(unix))]
    fn canonical_root(&self, root: &Path) -> FsResult<PathBuf> {
        let now = std::time::Instant::now();
        if let Some((cached, cached_at)) = self
            .canon_roots
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(root)
            .cloned()
            && now.duration_since(cached_at) < CANON_ROOT_CACHE_TTL
        {
            return Ok(cached);
        }
        let canon = fs::canonicalize(root).map_err(FsError::from_io)?;
        let mut guard = self.canon_roots.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(root.to_path_buf(), (canon.clone(), now));
        Ok(canon)
    }

    #[cfg(not(unix))]
    fn invalidate_canonical_root(&self, root: &Path) {
        self.canon_roots
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(root);
    }

    pub fn with_retry_policy(mut self, attempts: usize, base_delay: Duration) -> Self {
        self.retry_attempts = attempts.max(1);
        self.retry_base_delay = base_delay;
        self
    }

    fn split_parent_and_leaf<'a>(
        root: &Path,
        rel_path: &'a Path,
    ) -> FsResult<(PathBuf, Option<&'a str>)> {
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        let Some(leaf_os) = rel_path.file_name() else {
            return Ok((root.to_path_buf(), None));
        };
        let leaf = leaf_os
            .to_str()
            .ok_or_else(|| FsError::invalid_input("non-UTF-8 NTFS filename"))?;
        let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
        Ok((root.join(parent_rel), Some(leaf)))
    }

    /// Rejects POSIX-only attributes that Windows NTFS cannot faithfully apply
    /// instead of silently ignoring them.
    fn check_ntfs_supported_set_attr(attrs: &FsSetAttr) -> FsResult<()> {
        if attrs.uid.is_some() || attrs.gid.is_some() {
            return Err(FsError::unsupported(
                "setting POSIX uid/gid ownership is not supported on Windows NTFS",
            ));
        }
        if attrs.mode.is_some() {
            return Err(FsError::unsupported(
                "setting POSIX permission mode bits is not supported on Windows NTFS",
            ));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn apply_windows_attrs(file: &File, attrs: &FsSetAttr) -> FsResult<()> {
        use std::time::{SystemTime, UNIX_EPOCH};

        Self::check_ntfs_supported_set_attr(attrs)?;

        let to_system_time = |secs: i64| -> FsResult<SystemTime> {
            let st = if secs >= 0 {
                UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
            } else {
                UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))
            };
            st.ok_or_else(|| {
                FsError::unsupported(format!("timestamp {secs} cannot be represented on Windows"))
            })
        };

        let mut file_times = fs::FileTimes::new();
        let mut set_any_time = false;
        if let Some(atime) = attrs.atime_secs {
            file_times = file_times.set_accessed(to_system_time(atime)?);
            set_any_time = true;
        }
        if let Some(mtime) = attrs.mtime_secs {
            file_times = file_times.set_modified(to_system_time(mtime)?);
            set_any_time = true;
        }
        if let Some(size) = attrs.size {
            file.set_len(size).map_err(FsError::from_io)?;
        }
        if set_any_time {
            file.set_times(file_times).map_err(FsError::from_io)?;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn resolve_windows_confined(
        &self,
        root: &Path,
        rel_path: &Path,
        follow_final_symlink: bool,
        allow_missing_leaf: bool,
    ) -> FsResult<PathBuf> {
        let mut canon_root = self.canonical_root(root)?;
        if !canon_root.exists() {
            self.invalidate_canonical_root(root);
            canon_root = self.canonical_root(root)?;
        }
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        let comps = validate_relative_components(rel_path)?;
        let mut cur = canon_root.clone();
        for (idx, comp) in comps.iter().enumerate() {
            let is_final = idx + 1 == comps.len();
            let next = cur.join(comp);
            match fs::symlink_metadata(&next) {
                Ok(meta) => {
                    let is_reparse = {
                        #[cfg(windows)]
                        {
                            use std::os::windows::fs::MetadataExt;
                            (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
                        }
                        #[cfg(not(windows))]
                        {
                            meta.file_type().is_symlink()
                        }
                    };
                    if is_reparse {
                        if is_final && !follow_final_symlink {
                            return Ok(next);
                        }
                        let canon_target = fs::canonicalize(&next).map_err(FsError::from_io)?;
                        if !canon_target.starts_with(&canon_root) {
                            return Err(FsError::permission_denied(
                                "reparse point / junction escapes grant root",
                            ));
                        }
                        cur = canon_target;
                    } else {
                        cur = next;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if is_final && allow_missing_leaf {
                        return Ok(next);
                    }
                    return Err(FsError::not_found(format!(
                        "path `{}` not found",
                        rel_path.display()
                    )));
                }
                Err(e) => return Err(FsError::from_io(e)),
            }
        }
        Ok(cur)
    }
}

impl HostFsBackend for WindowsNtfsHostFs {
    fn resolve_confined(
        &self,
        root: &Path,
        rel_path: &Path,
        follow_final_symlink: bool,
    ) -> FsResult<PathBuf> {
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        #[cfg(unix)]
        {
            self.inner
                .resolve_confined(root, rel_path, follow_final_symlink)
        }
        #[cfg(not(unix))]
        {
            self.resolve_windows_confined(root, rel_path, follow_final_symlink, true)
        }
    }

    fn stat(&self, root: &Path, rel_path: &Path) -> FsResult<FsMeta> {
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        #[cfg(unix)]
        {
            self.inner.stat(root, rel_path)
        }
        #[cfg(not(unix))]
        {
            let target = self.resolve_windows_confined(root, rel_path, true, false)?;
            let meta = fs::metadata(&target).map_err(FsError::from_io)?;
            Ok(meta_from_std_metadata(&target, &meta))
        }
    }

    fn lstat(&self, root: &Path, rel_path: &Path) -> FsResult<FsMeta> {
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        #[cfg(unix)]
        {
            self.inner.lstat(root, rel_path)
        }
        #[cfg(not(unix))]
        {
            let target = self.resolve_windows_confined(root, rel_path, false, false)?;
            let meta = fs::symlink_metadata(&target).map_err(FsError::from_io)?;
            Ok(meta_from_std_metadata(&target, &meta))
        }
    }

    fn open(&self, root: &Path, rel_path: &Path, flags: FsOpenFlags) -> FsResult<FsHandleId> {
        let (parent_dir, leaf) = Self::split_parent_and_leaf(root, rel_path)?;
        if let Some(leaf_name) = leaf
            && (flags.create || flags.exclusive)
        {
            NtfsCompatValidator::check_dir_case_collision(&parent_dir, leaf_name, None)?;
        }
        #[cfg(unix)]
        {
            self.inner.open(root, rel_path, flags)
        }
        #[cfg(not(unix))]
        {
            let target = self.resolve_windows_confined(
                root,
                rel_path,
                !(flags.create && flags.exclusive),
                flags.create,
            )?;
            let mut opts = fs::OpenOptions::new();
            opts.read(flags.read)
                .write(flags.write)
                .append(flags.append)
                .truncate(flags.truncate);
            if flags.exclusive {
                opts.create_new(true);
            } else if flags.create {
                opts.create(true);
            }
            let file = NtfsCompatValidator::retry_sharing_contention(
                self.retry_attempts,
                self.retry_base_delay,
                || opts.open(&target),
            )?;
            let id = FsHandleId(self.next_handle.fetch_add(1, Ordering::Relaxed));
            let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(
                id,
                Arc::new(Mutex::new(OpenFileSlot {
                    file,
                    append: flags.append,
                })),
            );
            Ok(id)
        }
    }

    fn create_exclusive(&self, root: &Path, rel_path: &Path, mode: u32) -> FsResult<FsHandleId> {
        self.open(root, rel_path, FsOpenFlags::create_exclusive(mode))
    }

    fn read(&self, handle: FsHandleId, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        #[cfg(unix)]
        {
            self.inner.read(handle, offset, len)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let slot_arc = self.get_handle(handle)?;
            let mut slot = slot_arc.lock().unwrap_or_else(|e| e.into_inner());
            slot.file
                .seek(SeekFrom::Start(offset))
                .map_err(FsError::from_io)?;
            let mut buf = vec![0u8; len];
            let n = slot.file.read(&mut buf).map_err(FsError::from_io)?;
            buf.truncate(n);
            Ok(buf)
        }
    }

    fn write(&self, handle: FsHandleId, offset: u64, data: &[u8]) -> FsResult<usize> {
        #[cfg(unix)]
        {
            self.inner.write(handle, offset, data)
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom, Write};
            let slot_arc = self.get_handle(handle)?;
            let mut slot = slot_arc.lock().unwrap_or_else(|e| e.into_inner());
            write_all_loop(data.len(), |written| {
                if !slot.append {
                    let cur_offset = offset.checked_add(written as u64).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "write offset overflow")
                    })?;
                    slot.file.seek(SeekFrom::Start(cur_offset))?;
                }
                slot.file.write(&data[written..])
            })
        }
    }

    fn fsync(&self, handle: FsHandleId) -> FsResult<()> {
        #[cfg(unix)]
        {
            self.inner.fsync(handle)
        }
        #[cfg(not(unix))]
        {
            let slot_arc = self.get_handle(handle)?;
            let slot = slot_arc.lock().unwrap_or_else(|e| e.into_inner());
            slot.file.sync_all().map_err(FsError::from_io)
        }
    }

    fn fstat(&self, handle: FsHandleId) -> FsResult<FsMeta> {
        #[cfg(unix)]
        {
            self.inner.fstat(handle)
        }
        #[cfg(not(unix))]
        {
            let slot_arc = self.get_handle(handle)?;
            let slot = slot_arc.lock().unwrap_or_else(|e| e.into_inner());
            let meta = slot.file.metadata().map_err(FsError::from_io)?;
            Ok(meta_from_std_metadata(Path::new(""), &meta))
        }
    }

    fn fsetstat(&self, handle: FsHandleId, attrs: &FsSetAttr) -> FsResult<()> {
        Self::check_ntfs_supported_set_attr(attrs)?;
        #[cfg(unix)]
        {
            self.inner.fsetstat(handle, attrs)
        }
        #[cfg(not(unix))]
        {
            let slot_arc = self.get_handle(handle)?;
            let slot = slot_arc.lock().unwrap_or_else(|e| e.into_inner());
            Self::apply_windows_attrs(&slot.file, attrs)
        }
    }

    fn setstat(&self, root: &Path, rel_path: &Path, attrs: &FsSetAttr) -> FsResult<()> {
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        Self::check_ntfs_supported_set_attr(attrs)?;
        #[cfg(unix)]
        {
            self.inner.setstat(root, rel_path, attrs)
        }
        #[cfg(not(unix))]
        {
            let target = self.resolve_windows_confined(root, rel_path, true, false)?;
            if attrs.size.is_some() || attrs.atime_secs.is_some() || attrs.mtime_secs.is_some() {
                let file = fs::OpenOptions::new()
                    .write(true)
                    .open(&target)
                    .map_err(FsError::from_io)?;
                Self::apply_windows_attrs(&file, attrs)?;
            }
            Ok(())
        }
    }

    fn close(&self, handle: FsHandleId) -> FsResult<()> {
        #[cfg(unix)]
        {
            self.inner.close(handle)
        }
        #[cfg(not(unix))]
        {
            let removed = {
                let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&handle)
            };
            removed
                .map(drop)
                .ok_or_else(|| FsError::not_found("invalid file handle"))
        }
    }

    fn mkdir(&self, root: &Path, rel_path: &Path, mode: u32) -> FsResult<()> {
        let (parent_dir, leaf) = Self::split_parent_and_leaf(root, rel_path)?;
        if let Some(leaf_name) = leaf {
            NtfsCompatValidator::check_dir_case_collision(&parent_dir, leaf_name, None)?;
        }
        #[cfg(unix)]
        {
            self.inner.mkdir(root, rel_path, mode)
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            let target = self.resolve_windows_confined(root, rel_path, false, true)?;
            fs::create_dir(&target).map_err(FsError::from_io)
        }
    }

    fn rmdir(&self, root: &Path, rel_path: &Path) -> FsResult<()> {
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        #[cfg(unix)]
        {
            self.inner.rmdir(root, rel_path)
        }
        #[cfg(not(unix))]
        {
            let target = self.resolve_windows_confined(root, rel_path, false, false)?;
            NtfsCompatValidator::retry_sharing_contention(
                self.retry_attempts,
                self.retry_base_delay,
                || fs::remove_dir(&target),
            )
        }
    }

    fn unlink(&self, root: &Path, rel_path: &Path) -> FsResult<()> {
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        #[cfg(unix)]
        {
            self.inner.unlink(root, rel_path)
        }
        #[cfg(not(unix))]
        {
            let target = self.resolve_windows_confined(root, rel_path, false, false)?;
            NtfsCompatValidator::retry_sharing_contention(
                self.retry_attempts,
                self.retry_base_delay,
                || fs::remove_file(&target),
            )
        }
    }

    fn posix_rename(&self, root: &Path, old_rel: &Path, new_rel: &Path) -> FsResult<()> {
        let (old_parent, old_leaf) = Self::split_parent_and_leaf(root, old_rel)?;
        let (new_parent, new_leaf) = Self::split_parent_and_leaf(root, new_rel)?;
        if let Some(new_name) = new_leaf {
            // Allow same-directory case-only rename (`foo.txt -> Foo.txt`),
            // while rejecting colliding with any *other* sibling!
            let same_parent_ignore = if old_parent == new_parent {
                old_leaf
            } else {
                None
            };
            NtfsCompatValidator::check_dir_case_collision(
                &new_parent,
                new_name,
                same_parent_ignore,
            )?;
        }
        #[cfg(unix)]
        {
            self.inner.posix_rename(root, old_rel, new_rel)
        }
        #[cfg(not(unix))]
        {
            let old_target = self.resolve_windows_confined(root, old_rel, false, false)?;
            let new_target = self.resolve_windows_confined(root, new_rel, false, true)?;
            // Bounded sharing-contention retry on native `fs::rename` (NEVER delete-then-rename).
            NtfsCompatValidator::retry_sharing_contention(
                self.retry_attempts,
                self.retry_base_delay,
                || fs::rename(&old_target, &new_target),
            )
        }
    }

    fn rename_no_replace(&self, root: &Path, old_rel: &Path, new_rel: &Path) -> FsResult<()> {
        let (old_parent, old_leaf) = Self::split_parent_and_leaf(root, old_rel)?;
        let (new_parent, new_leaf) = Self::split_parent_and_leaf(root, new_rel)?;
        if let Some(new_name) = new_leaf {
            let same_parent_ignore = if old_parent == new_parent {
                old_leaf
            } else {
                None
            };
            NtfsCompatValidator::check_dir_case_collision(
                &new_parent,
                new_name,
                same_parent_ignore,
            )?;
        }
        #[cfg(unix)]
        {
            self.inner.rename_no_replace(root, old_rel, new_rel)
        }
        #[cfg(not(unix))]
        {
            let old_target = self.resolve_windows_confined(root, old_rel, false, false)?;
            let new_target = self.resolve_windows_confined(root, new_rel, false, true)?;
            let old_meta = fs::symlink_metadata(&old_target).map_err(FsError::from_io)?;
            if old_meta.is_dir() {
                return Err(FsError::unsupported(
                    "atomic non-replacing directory rename is not supported on Windows",
                ));
            }
            // Kernel-atomic hardlink fails with `AlreadyExists` if `new_target` already exists
            // (never check-then-rename).
            NtfsCompatValidator::retry_sharing_contention(
                self.retry_attempts,
                self.retry_base_delay,
                || fs::hard_link(&old_target, &new_target),
            )?;
            if let Err(err) = NtfsCompatValidator::retry_sharing_contention(
                self.retry_attempts,
                self.retry_base_delay,
                || fs::remove_file(&old_target),
            ) {
                let _ = fs::remove_file(&new_target);
                return Err(err);
            }
            Ok(())
        }
    }

    fn hardlink(&self, root: &Path, existing_rel: &Path, new_rel: &Path) -> FsResult<()> {
        NtfsCompatValidator::validate_rel_path(existing_rel)?;
        let (new_parent, new_leaf) = Self::split_parent_and_leaf(root, new_rel)?;
        if let Some(new_name) = new_leaf {
            NtfsCompatValidator::check_dir_case_collision(&new_parent, new_name, None)?;
        }
        #[cfg(unix)]
        {
            self.inner.hardlink(root, existing_rel, new_rel)
        }
        #[cfg(not(unix))]
        {
            let existing = self.resolve_windows_confined(root, existing_rel, false, false)?;
            let new_path = self.resolve_windows_confined(root, new_rel, false, true)?;
            fs::hard_link(&existing, &new_path).map_err(FsError::from_io)
        }
    }

    fn symlink(&self, root: &Path, target: &str, link_rel: &Path) -> FsResult<()> {
        let (parent_dir, leaf) = Self::split_parent_and_leaf(root, link_rel)?;
        let parent_rel = link_rel.parent().unwrap_or_else(|| Path::new(""));
        let canon_root = fs::canonicalize(root).map_err(FsError::from_io)?;
        NtfsCompatValidator::validate_reparse_target(&canon_root, parent_rel, target)?;
        if let Some(leaf_name) = leaf {
            NtfsCompatValidator::check_dir_case_collision(&parent_dir, leaf_name, None)?;
        }
        #[cfg(unix)]
        {
            self.inner.symlink(root, target, link_rel)
        }
        #[cfg(not(unix))]
        {
            let _ = target;
            Err(FsError::new(
                FsErrorKind::NotSupported,
                "symlink creation requires developer mode / SeCreateSymbolicLinkPrivilege on Windows",
            ))
        }
    }

    fn readlink(&self, root: &Path, rel_path: &Path) -> FsResult<String> {
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        #[cfg(unix)]
        {
            self.inner.readlink(root, rel_path)
        }
        #[cfg(not(unix))]
        {
            let target = self.resolve_windows_confined(root, rel_path, false, false)?;
            let link = fs::read_link(&target).map_err(FsError::from_io)?;
            Ok(link.to_string_lossy().into_owned())
        }
    }

    fn readdir_plus(&self, root: &Path, rel_path: &Path) -> FsResult<Vec<FsDirEntry>> {
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        #[cfg(unix)]
        {
            self.inner.readdir_plus(root, rel_path)
        }
        #[cfg(not(unix))]
        {
            let dir = self.resolve_windows_confined(root, rel_path, true, false)?;
            let mut out = Vec::new();
            for item in fs::read_dir(&dir).map_err(FsError::from_io)? {
                let entry = item.map_err(FsError::from_io)?;
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if let Ok(meta) = fs::symlink_metadata(entry.path()) {
                    out.push(FsDirEntry {
                        name,
                        meta: meta_from_std_metadata(&entry.path(), &meta),
                    });
                }
            }
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        }
    }

    fn statvfs(&self, root: &Path, rel_path: &Path) -> FsResult<FsStatVfs> {
        NtfsCompatValidator::validate_rel_path(rel_path)?;
        #[cfg(unix)]
        {
            self.inner.statvfs(root, rel_path)
        }
        #[cfg(not(unix))]
        {
            let _ = self.resolve_windows_confined(root, rel_path, true, false)?;
            Ok(FsStatVfs {
                bsize: 4096,
                frsize: 4096,
                blocks: 0,
                bfree: 0,
                bavail: 0,
                files: 0,
                ffree: 0,
                favail: 0,
                fsid: 0,
                flag: 0,
                namemax: 255,
            })
        }
    }
}

/// Returns the native [`HostFsBackend`] for the current host OS.
pub fn default_host_fs_backend() -> Arc<dyn HostFsBackend> {
    #[cfg(windows)]
    {
        Arc::new(WindowsNtfsHostFs::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(PosixHostFs::new())
    }
}

// ---------------------------------------------------------------------------
// MountPolicyGuard (grant table + generation checks + SensitivePathGuard)
// ---------------------------------------------------------------------------

/// Active mount export grant stored inside [`MountPolicyGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantEntry {
    pub export_name: String,
    pub root: PathBuf,
    pub root_identity: FileIdentity,
    pub access: MountAccess,
    pub generation: u64,
}

#[derive(Debug, Clone)]
struct OpenHandleRecord {
    export_name: String,
    generation: u64,
    writable: bool,
}

/// Policy-enforcing facade wrapping any [`HostFsBackend`] with:
/// - a dynamic grant table (`export_name -> GrantEntry`),
/// - exact grant-generation verification on **every** path and handle operation
///   (including already-open handles, hardlink targets, and rename destinations),
/// - path traversal (`..`) & symlink escape prevention, and
/// - [`SensitivePathGuard`] blocking `.ssh`, `.gnupg`, `.aws`, Berth state dirs,
///   and private credentials.
pub struct MountPolicyGuard {
    backend: Arc<dyn HostFsBackend>,
    sensitive_guard: SensitivePathGuard,
    grants: RwLock<HashMap<String, GrantEntry>>,
    next_generation: AtomicU64,
    open_handles: RwLock<HashMap<FsHandleId, OpenHandleRecord>>,
    revoked_handles: RwLock<HashSet<FsHandleId>>,
}

impl MountPolicyGuard {
    pub fn new(backend: Arc<dyn HostFsBackend>, sensitive_guard: SensitivePathGuard) -> Self {
        Self {
            backend,
            sensitive_guard,
            grants: RwLock::new(HashMap::new()),
            next_generation: AtomicU64::new(1),
            open_handles: RwLock::new(HashMap::new()),
            revoked_handles: RwLock::new(HashSet::new()),
        }
    }

    pub fn sensitive_guard(&self) -> &SensitivePathGuard {
        &self.sensitive_guard
    }

    /// Registers or replaces an export grant after validating `root` through
    /// [`SensitivePathGuard`]. Replacing an existing export bumps its generation,
    /// immediately invalidating handles opened under the prior generation.
    pub fn add_grant(
        &self,
        export_name: impl Into<String>,
        root: &Path,
        access: MountAccess,
    ) -> FsResult<GrantEntry> {
        let export_name = export_name.into();
        validate_export_name(&export_name)?;

        let (canon_root, root_identity, _meta) = self
            .sensitive_guard
            .validate_existing_path(root, Some(true), false)
            .map_err(|e| FsError::permission_denied(e.to_string()))?;

        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let entry = GrantEntry {
            export_name: export_name.clone(),
            root: canon_root,
            root_identity,
            access,
            generation,
        };

        let replaced = {
            let mut grants = self.grants.write().unwrap_or_else(|e| e.into_inner());
            grants.insert(export_name.clone(), entry.clone()).is_some()
        };

        if replaced {
            self.invalidate_handles_for_export(&export_name, Some(generation));
        }

        Ok(entry)
    }

    /// Immediately revokes `export_name` and closes/invalidates every open file
    /// handle belonging to it.
    pub fn revoke_grant(&self, export_name: &str) -> Option<GrantEntry> {
        let removed = {
            let mut grants = self.grants.write().unwrap_or_else(|e| e.into_inner());
            grants.remove(export_name)
        };
        if removed.is_some() {
            self.invalidate_handles_for_export(export_name, None);
        }
        removed
    }

    /// Returns a snapshot of an active grant.
    pub fn get_grant(&self, export_name: &str) -> Option<GrantEntry> {
        let grants = self.grants.read().unwrap_or_else(|e| e.into_inner());
        grants.get(export_name).cloned()
    }

    /// Lists all active grants sorted by `export_name`.
    pub fn list_grants(&self) -> Vec<GrantEntry> {
        let grants = self.grants.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<_> = grants.values().cloned().collect();
        out.sort_by(|a, b| a.export_name.cmp(&b.export_name));
        out
    }

    /// Maps a canonical host path back to a virtual export path `/<export>/<rel>`
    /// (used by the host `notify` watcher to emit guest invalidations).
    pub fn host_path_to_virtual(&self, host_path: &Path) -> Option<String> {
        let canon = fs::canonicalize(host_path).unwrap_or_else(|_| host_path.to_path_buf());
        let grants = self.grants.read().unwrap_or_else(|e| e.into_inner());
        for grant in grants.values() {
            if let Ok(rel) = canon.strip_prefix(&grant.root) {
                if rel.as_os_str().is_empty() {
                    return Some(format!("/{}", grant.export_name));
                }
                let rel_posix = rel
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(s) => s.to_str(),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                return Some(format!("/{}/{rel_posix}", grant.export_name));
            }
        }
        None
    }

    /// Verifies that `(export_name, expected_generation)` is still active.
    pub fn verify_grant_generation(
        &self,
        export_name: &str,
        expected_generation: u64,
    ) -> FsResult<GrantEntry> {
        let grant = self
            .get_grant(export_name)
            .ok_or_else(|| FsError::revoked(format!("grant `{export_name}` has been revoked")))?;
        if grant.generation != expected_generation {
            return Err(FsError::revoked(format!(
                "grant `{export_name}` generation stale (had {expected_generation}, current {})",
                grant.generation
            )));
        }
        self.verify_grant_root_identity(&grant)?;
        Ok(grant)
    }

    /// Parses a virtual SFTP path like `/workspace/src/lib.rs` into `(export_name, rel_path)`.
    ///
    /// SFTP virtual paths always use `/` as the sole separator. Backslashes (`\`) are
    /// preserved verbatim as literal filename characters on POSIX (while rejected strictly
    /// by [`NtfsCompatValidator`] and Windows path parsing on NTFS).
    pub fn parse_virtual_path(vpath: &str) -> FsResult<(String, PathBuf)> {
        if vpath.is_empty() || vpath.as_bytes().contains(&0) {
            return Err(FsError::invalid_input("empty or NUL virtual path"));
        }
        let trimmed = vpath.trim_start_matches('/');
        if trimmed.is_empty() {
            return Err(FsError::invalid_input(
                "virtual path refers to synthetic export root `/`",
            ));
        }

        let mut parts = trimmed.split('/').filter(|s| !s.is_empty() && *s != ".");
        let export_name = parts
            .next()
            .ok_or_else(|| FsError::invalid_input("missing export name"))?;
        if export_name == ".." {
            return Err(FsError::permission_denied(
                "parent traversal `..` is forbidden",
            ));
        }
        validate_export_name(export_name)?;

        let mut rel = PathBuf::new();
        for seg in parts {
            if seg == ".." {
                return Err(FsError::permission_denied(
                    "parent traversal `..` is forbidden",
                ));
            }
            #[cfg(windows)]
            if seg.contains('\\') {
                return Err(FsError::invalid_input(format!(
                    "NTFS forbids character `'\\\\'` in `{seg}`"
                )));
            }
            rel.push(seg);
        }
        Ok((export_name.to_string(), rel))
    }

    /// Normalizes a virtual path to canonical `/<export>/<rel>` form without
    /// disclosing any host filesystem path.
    pub fn realpath_virtual(&self, vpath: &str) -> FsResult<String> {
        let trimmed = vpath.trim();
        if trimmed.is_empty() || trimmed == "/" || trimmed == "." {
            return Ok("/".to_string());
        }
        let (grant, rel, _host) = self.resolve_virtual(trimmed, true, false)?;
        if rel.as_os_str().is_empty() {
            Ok(format!("/{}", grant.export_name))
        } else {
            let rel_str = rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => s.to_str(),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            Ok(format!("/{}/{rel_str}", grant.export_name))
        }
    }

    pub fn stat(&self, vpath: &str) -> FsResult<FsMeta> {
        let (grant, rel, _) = self.resolve_virtual(vpath, true, false)?;
        self.backend.stat(&grant.root, &rel)
    }

    pub fn lstat(&self, vpath: &str) -> FsResult<FsMeta> {
        let (grant, rel, _) = self.resolve_virtual(vpath, false, false)?;
        self.backend.lstat(&grant.root, &rel)
    }

    pub fn open(&self, vpath: &str, flags: FsOpenFlags) -> FsResult<FsHandleId> {
        let (grant, rel, _) = self.resolve_virtual(
            vpath,
            !(flags.create && flags.exclusive),
            flags.mutates_fs(),
        )?;
        let handle = self.backend.open(&grant.root, &rel, flags)?;
        // Re-check generation after open in case revocation raced with `open`.
        if self
            .verify_grant_generation(&grant.export_name, grant.generation)
            .is_err()
        {
            let _ = self.backend.close(handle);
            self.record_revoked_handle(handle);
            return Err(FsError::revoked(format!(
                "grant `{}` revoked during open",
                grant.export_name
            )));
        }
        let mut guard = self.open_handles.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(
            handle,
            OpenHandleRecord {
                export_name: grant.export_name,
                generation: grant.generation,
                writable: flags.mutates_fs(),
            },
        );
        Ok(handle)
    }

    pub fn create_exclusive(&self, vpath: &str, mode: u32) -> FsResult<FsHandleId> {
        self.open(vpath, FsOpenFlags::create_exclusive(mode))
    }

    pub fn read(&self, handle: FsHandleId, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        self.check_handle(handle, false)?;
        self.backend.read(handle, offset, len)
    }

    pub fn write(&self, handle: FsHandleId, offset: u64, data: &[u8]) -> FsResult<usize> {
        self.check_handle(handle, true)?;
        self.backend.write(handle, offset, data)
    }

    pub fn fsync(&self, handle: FsHandleId) -> FsResult<()> {
        self.check_handle(handle, false)?;
        self.backend.fsync(handle)
    }

    pub fn fstat(&self, handle: FsHandleId) -> FsResult<FsMeta> {
        self.check_handle(handle, false)?;
        self.backend.fstat(handle)
    }

    pub fn fsetstat(&self, handle: FsHandleId, attrs: &FsSetAttr) -> FsResult<()> {
        self.check_handle(handle, true)?;
        self.backend.fsetstat(handle, attrs)
    }

    pub fn setstat(&self, vpath: &str, attrs: &FsSetAttr) -> FsResult<()> {
        let (grant, rel, _) = self.resolve_virtual(vpath, true, true)?;
        self.backend.setstat(&grant.root, &rel, attrs)
    }

    pub fn close(&self, handle: FsHandleId) -> FsResult<()> {
        let removed = {
            let mut guard = self.open_handles.write().unwrap_or_else(|e| e.into_inner());
            guard.remove(&handle)
        };
        if removed.is_none() {
            let revoked = self
                .revoked_handles
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&handle);
            if revoked {
                return Err(FsError::revoked(
                    "file handle was invalidated by revocation",
                ));
            }
            return Err(FsError::not_found("invalid file handle"));
        }
        self.backend.close(handle)
    }

    pub fn mkdir(&self, vpath: &str, mode: u32) -> FsResult<()> {
        let (grant, rel, _) = self.resolve_virtual(vpath, false, true)?;
        self.backend.mkdir(&grant.root, &rel, mode)
    }

    pub fn rmdir(&self, vpath: &str) -> FsResult<()> {
        let (grant, rel, _) = self.resolve_virtual(vpath, false, true)?;
        self.backend.rmdir(&grant.root, &rel)
    }

    pub fn unlink(&self, vpath: &str) -> FsResult<()> {
        let (grant, rel, _) = self.resolve_virtual(vpath, false, true)?;
        self.backend.unlink(&grant.root, &rel)
    }

    pub fn posix_rename(&self, old_vpath: &str, new_vpath: &str) -> FsResult<()> {
        let (old_grant, old_rel, _) = self.resolve_virtual(old_vpath, false, true)?;
        let (new_grant, new_rel, _) = self.resolve_virtual(new_vpath, false, true)?;
        if old_grant.export_name != new_grant.export_name
            || old_grant.generation != new_grant.generation
        {
            return Err(FsError::new(
                FsErrorKind::CrossDevice,
                "cannot rename across different grants or grant generations",
            ));
        }
        self.verify_grant_generation(&old_grant.export_name, old_grant.generation)?;
        self.backend
            .posix_rename(&old_grant.root, &old_rel, &new_rel)
    }

    /// Non-overwriting SFTP v3 `SSH_FXP_RENAME` (fails atomically with `AlreadyExists`
    /// if destination exists; use `posix_rename` for atomic replace).
    pub fn rename_no_replace(&self, old_vpath: &str, new_vpath: &str) -> FsResult<()> {
        let (old_grant, old_rel, _) = self.resolve_virtual(old_vpath, false, true)?;
        let (new_grant, new_rel, _) = self.resolve_virtual(new_vpath, false, true)?;
        if old_grant.export_name != new_grant.export_name
            || old_grant.generation != new_grant.generation
        {
            return Err(FsError::new(
                FsErrorKind::CrossDevice,
                "cannot rename across different grants or grant generations",
            ));
        }
        self.verify_grant_generation(&old_grant.export_name, old_grant.generation)?;
        self.backend
            .rename_no_replace(&old_grant.root, &old_rel, &new_rel)
    }

    pub fn hardlink(&self, existing_vpath: &str, new_vpath: &str) -> FsResult<()> {
        let (old_grant, old_rel, _) = self.resolve_virtual(existing_vpath, false, true)?;
        let (new_grant, new_rel, _) = self.resolve_virtual(new_vpath, false, true)?;
        if old_grant.export_name != new_grant.export_name
            || old_grant.generation != new_grant.generation
        {
            return Err(FsError::new(
                FsErrorKind::CrossDevice,
                "cannot hardlink across different grants or grant generations",
            ));
        }
        self.verify_grant_generation(&old_grant.export_name, old_grant.generation)?;
        self.backend.hardlink(&old_grant.root, &old_rel, &new_rel)
    }

    pub fn symlink(&self, link_vpath: &str, target: &str) -> FsResult<()> {
        let (grant, link_rel, _) = self.resolve_virtual(link_vpath, false, true)?;
        // Also reject symlink targets referencing sensitive directories or credentials.
        check_sensitive_relative_components(Path::new(target))?;
        self.backend.symlink(&grant.root, target, &link_rel)
    }

    pub fn readlink(&self, vpath: &str) -> FsResult<String> {
        let (grant, rel, _) = self.resolve_virtual(vpath, false, false)?;
        self.backend.readlink(&grant.root, &rel)
    }

    pub fn readdir_plus(&self, vpath: &str) -> FsResult<(String, u64, Vec<FsDirEntry>)> {
        if vpath.trim() == "/" {
            // Synthetic top-level export listing.
            let grants = self.list_grants();
            let mut entries = Vec::with_capacity(grants.len());
            for grant in grants {
                if let Ok(meta) = self.backend.stat(&grant.root, Path::new("")) {
                    entries.push(FsDirEntry {
                        name: grant.export_name,
                        meta,
                    });
                }
            }
            return Ok(("/".to_string(), 0, entries));
        }
        let (grant, rel, _) = self.resolve_virtual(vpath, true, false)?;
        let entries = self.backend.readdir_plus(&grant.root, &rel)?;
        // Filter out blocked nested sensitive directories / credential files from listings.
        let filtered = entries
            .into_iter()
            .filter(|e| check_sensitive_component(&e.name).is_ok())
            .collect();
        Ok((grant.export_name, grant.generation, filtered))
    }

    pub fn statvfs(&self, vpath: &str) -> FsResult<FsStatVfs> {
        let (grant, rel, _) = self.resolve_virtual(vpath, true, false)?;
        self.backend.statvfs(&grant.root, &rel)
    }

    /// Resolves a virtual path, enforcing active grant, access mode, confinement
    /// under `grant.root`, and [`SensitivePathGuard`].
    fn resolve_virtual(
        &self,
        vpath: &str,
        follow_final_symlink: bool,
        require_write: bool,
    ) -> FsResult<(GrantEntry, PathBuf, PathBuf)> {
        let (export_name, rel) = Self::parse_virtual_path(vpath)?;
        check_sensitive_relative_components(&rel)?;

        let grant = self
            .get_grant(&export_name)
            .ok_or_else(|| FsError::revoked(format!("grant `{export_name}` is not active")))?;
        self.verify_grant_root_identity(&grant)?;

        if require_write && grant.access.is_read_only() {
            return Err(FsError::read_only(format!(
                "grant `{export_name}` is read-only"
            )));
        }

        let resolved_host =
            self.backend
                .resolve_confined(&grant.root, &rel, follow_final_symlink)?;

        if !resolved_host.starts_with(&grant.root) {
            return Err(FsError::permission_denied(
                "resolved host path escaped grant root",
            ));
        }

        self.check_sensitive_host_path(&grant.root, &resolved_host)?;
        Ok((grant, rel, resolved_host))
    }

    fn check_sensitive_host_path(&self, grant_root: &Path, resolved_host: &Path) -> FsResult<()> {
        let resolved_rel = resolved_host
            .strip_prefix(grant_root)
            .map_err(|_| FsError::permission_denied("resolved host path escaped grant root"))?;
        check_sensitive_relative_components(resolved_rel)?;
        self.sensitive_guard
            .validate_confined_descendant(grant_root, resolved_host)
            .map_err(|e| FsError::permission_denied(e.to_string()))
    }

    fn verify_grant_root_identity(&self, grant: &GrantEntry) -> FsResult<()> {
        let meta = fs::metadata(&grant.root).map_err(FsError::from_io)?;
        let current_id = FileIdentity::from_path_and_metadata(&grant.root, &meta);
        if current_id != grant.root_identity {
            return Err(FsError::revoked(format!(
                "grant `{}` root identity changed on host",
                grant.export_name
            )));
        }
        Ok(())
    }

    fn check_handle(&self, handle: FsHandleId, require_write: bool) -> FsResult<()> {
        let record = {
            let guard = self.open_handles.read().unwrap_or_else(|e| e.into_inner());
            guard.get(&handle).cloned()
        };
        let Some(record) = record else {
            let was_revoked = self
                .revoked_handles
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&handle);
            if was_revoked {
                return Err(FsError::revoked("handle invalidated by grant revocation"));
            }
            return Err(FsError::not_found("invalid file handle"));
        };

        let grant = match self.verify_grant_generation(&record.export_name, record.generation) {
            Ok(g) => g,
            Err(e) => {
                // Proactively drop and close stale handle.
                let mut guard = self.open_handles.write().unwrap_or_else(|e| e.into_inner());
                if guard.remove(&handle).is_some() {
                    let _ = self.backend.close(handle);
                }
                drop(guard);
                self.record_revoked_handle(handle);
                return Err(e);
            }
        };

        if require_write && (!record.writable || grant.access.is_read_only()) {
            return Err(FsError::read_only(format!(
                "handle on grant `{}` is read-only",
                record.export_name
            )));
        }
        Ok(())
    }

    fn invalidate_handles_for_export(&self, export_name: &str, keep_generation: Option<u64>) {
        let doomed: Vec<FsHandleId> = {
            let mut guard = self.open_handles.write().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<FsHandleId> = guard
                .iter()
                .filter(|(_, rec)| {
                    rec.export_name == export_name
                        && keep_generation.is_none_or(|g| rec.generation != g)
                })
                .map(|(id, _)| *id)
                .collect();
            for id in &ids {
                guard.remove(id);
            }
            ids
        };
        for id in doomed {
            let _ = self.backend.close(id);
            self.record_revoked_handle(id);
        }
    }

    fn record_revoked_handle(&self, handle: FsHandleId) {
        let mut revoked = self
            .revoked_handles
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if revoked.len() >= MAX_REMEMBERED_REVOKED_HANDLES {
            revoked.clear();
        }
        revoked.insert(handle);
    }
}

fn validate_export_name(name: &str) -> FsResult<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(FsError::invalid_input(format!(
            "invalid export name `{name}`"
        )));
    }
    Ok(())
}

fn check_sensitive_component(name: &str) -> FsResult<()> {
    let lower = name.to_ascii_lowercase();
    if BLOCKED_NESTED_SENSITIVE_DIRS.contains(&lower.as_str()) {
        return Err(FsError::permission_denied(format!(
            "access to sensitive directory `{name}` is blocked"
        )));
    }
    if BLOCKED_NESTED_CREDENTIAL_FILES.contains(&lower.as_str())
        || lower.starts_with("id_ed25519.")
        || lower.starts_with("id_rsa.")
    {
        return Err(FsError::permission_denied(format!(
            "access to sensitive credential `{name}` is blocked"
        )));
    }
    Ok(())
}

fn check_sensitive_relative_components(rel: &Path) -> FsResult<()> {
    for comp in rel.components() {
        if let Component::Normal(seg) = comp
            && let Some(s) = seg.to_str()
        {
            check_sensitive_component(s)?;
        }
    }
    Ok(())
}
