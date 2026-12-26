//! Host-side workspace planning, fail-closed sensitive path guard, single-file
//! read-only snapshot staging, and dynamic VirtioFS / bwrap external mount
//! registry (`MountSession`).
//!
//! Security invariants (verified by adversarial architecture review):
//! 1. **Zero network/proxy mount authority**: `CageShim` NEVER holds a reference
//!    to `MountSession` and NEVER probes the host filesystem. Grants are created
//!    exclusively by trusted host-side user actions: startup CLI flags
//!    (`--mount`, `--ro-mount`, `--add-dir`), host-side bracketed paste / Finder
//!    drop interception, or the host-only `Ctrl+]` interactive attach prompt.
//! 2. **Object-identity denylist (`st_dev`, `st_ino`)**: Protected roots and
//!    home-relative sensitive paths are checked by both normalized path ancestry
//!    and Unix `(st_dev, st_ino)` across every ancestor, defeating macOS APFS
//!    case-insensitivity, Unicode NFC/NFD, `/System/Volumes/Data` firmlinks, and
//!    symlink tricks.
//! 3. **Single-file RO snapshot isolation**: Attaching an external single file
//!    (e.g., `~/Desktop/bug.png` or `~/Code/other/auth.rs`) opens it with
//!    `O_NOFOLLOW`, validates `fstat` (regular file, `nlink == 1`, bounded size),
//!    and atomically copies bytes into a session-private read-only staging
//!    directory exported at `/mnt/ext/_files/` — disclosing ZERO sibling files
//!    and requiring ZERO VirtioFS share-table replacement.
//! 4. **Per-workspace session isolation**: Each `WorkspacePlan` carries a
//!    deterministic `workspace_id` derived from the canonical host workspace root
//!    so concurrent projects both mapped to `/workspace` never collide on trust
//!    decisions or `--auto-rebind` transcripts.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::berth::{BerthError, write_private_file_atomic};

/// Maximum size of a single external file snapshotted into `/mnt/ext/_files/`.
pub const MAX_SNAPSHOT_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Guest mount point for the active project root.
pub const GUEST_WORKSPACE_ROOT: &str = "/workspace";

/// Guest mount point for explicitly authorized external folders & staged files.
pub const GUEST_EXT_ROOT: &str = "/mnt/ext";

/// Subdirectory inside `/mnt/ext` backed by the session-private RO staging dir.
pub const GUEST_FILES_SUBDIR: &str = "_files";

/// Maximum control frame size (bytes) on the private `bh` <-> `berth-vz` socketpair.
pub const MAX_MOUNT_CTL_FRAME_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MountAccess {
    Ro,
    Rw,
}

impl MountAccess {
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::Ro)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ro => "ro",
            Self::Rw => "rw",
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
}

impl FileIdentity {
    #[cfg(unix)]
    pub fn from_metadata(meta: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }

    #[cfg(not(unix))]
    pub fn from_metadata(_meta: &fs::Metadata) -> Self {
        Self { dev: 0, ino: 0 }
    }

    /// Returns Unix `(st_dev, st_ino)` on Unix, or a deterministic 128-bit SHA-256
    /// path-identity hash on non-Unix platforms so distinct grants never alias `(0, 0)`.
    pub fn from_path_and_metadata(path: &Path, meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            let _ = path;
            Self::from_metadata(meta)
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            let mut h = Sha256::new();
            h.update(b"berth-path-id-v1:");
            h.update(path.as_os_str().as_encoded_bytes());
            let d = h.finalize();
            let dev = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let ino = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
            Self { dev, ino }
        }
    }
}

/// Authoritative resolved workspace mapping shared across launch, resume, trust,
/// rebind, Micro-VM, and Linux `bwrap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePlan {
    /// Canonical host directory mounted at `/workspace`.
    pub host_root: PathBuf,
    /// Verified `FileIdentity` (`st_dev`, `st_ino`) of `host_root` captured at authorization time.
    pub host_root_id: FileIdentity,
    /// Canonical host `cwd` where the user invoked `bh`.
    pub host_cwd: PathBuf,
    /// Relative path from `host_root` to `host_cwd` (empty when equal).
    pub relative_cwd: PathBuf,
    /// Exact guest working directory (`/workspace` or `/workspace/<relative_cwd>`).
    pub guest_cwd: PathBuf,
    /// Deterministic 12-hex ID of `host_root` used to isolate per-project trust
    /// and transcripts when multiple repos map to `/workspace`.
    pub workspace_id: String,
    /// True if `.git` in `host_root` is a pointer file (linked worktree / submodule /
    /// external gitdir) whose target was NOT exported outside the workspace.
    pub has_external_gitdir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveDirGrant {
    pub alias: String,
    pub host_path: PathBuf,
    pub access: MountAccess,
    pub generation: u64,
    #[serde(default)]
    pub identity: FileIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSnapshotGrant {
    pub alias: String,
    pub source_identity: FileIdentity,
    pub staged_path: PathBuf,
    pub guest_path: String,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantOutcome {
    pub guest_path: String,
    pub access: MountAccess,
    pub is_file_snapshot: bool,
    pub needs_vz_update: bool,
    pub base_generation: u64,
    pub next_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasteRewriteOutcome {
    /// Text contained no host path references; forward unchanged.
    Unchanged,
    /// One or more host paths were authorized and replaced with neutral guest paths.
    Rewritten {
        text: String,
        notices: Vec<String>,
        needs_vz_update: bool,
        base_generation: u64,
        next_generation: u64,
    },
    /// At least one referenced host path violated the security policy; do NOT forward raw path.
    Blocked { reason: String },
}

pub const SAVED_MOUNTS_SCHEMA_VERSION: u32 = 1;

fn default_saved_mounts_schema() -> u32 {
    SAVED_MOUNTS_SCHEMA_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedMountEntry {
    pub host_path: String,
    pub access: MountAccess,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_at: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSavedMounts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_workspace_root: Option<String>,
    #[serde(default)]
    pub mounts: Vec<SavedMountEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedMountsConfig {
    #[serde(default = "default_saved_mounts_schema")]
    pub schema_version: u32,
    #[serde(default)]
    pub global: Vec<SavedMountEntry>,
    #[serde(default)]
    pub workspaces: BTreeMap<String, WorkspaceSavedMounts>,
}

impl Default for SavedMountsConfig {
    fn default() -> Self {
        Self {
            schema_version: SAVED_MOUNTS_SCHEMA_VERSION,
            global: Vec::new(),
            workspaces: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SavedMountsApplyReport {
    pub applied: Vec<String>,
    pub warnings: Vec<String>,
}

/// Sensitive path guard enforcing both path-ancestry and Unix `(st_dev, st_ino)` checks.
#[derive(Debug, Clone)]
pub struct SensitivePathGuard {
    real_home: PathBuf,
    home_variants: Vec<PathBuf>,
    /// Exact directories that MUST NOT be granted directly, while selected safe
    /// descendants ARE allowed (e.g., `$HOME/Library/CloudStorage` and its immediate
    /// provider folders like `OneDrive-Personal`, while `$HOME/Library/CloudStorage/OneDrive-Personal/Work` is allowed).
    exact_only_denied_paths: Vec<PathBuf>,
    exact_only_denied_ids: BTreeSet<FileIdentity>,
    /// Directories whose entire subtrees are unconditionally denied (both the dir
    /// itself and any descendant, AND any ancestor directory containing them!).
    subtree_denied_paths: Vec<PathBuf>,
    subtree_denied_ids: BTreeSet<FileIdentity>,
    /// Verified WSL2 DrvFs Windows drive mount points (`'c' => "/mnt/c"`), discovered from
    /// `/proc/mounts` (`9p` with `aname=drvfs` or `drvfs`). Empty on macOS / pure Linux.
    wsl_drive_mounts: BTreeMap<char, PathBuf>,
    #[cfg(test)]
    test_wsl_active_profile: Option<(char, String)>,
}

impl SensitivePathGuard {
    pub fn new(
        real_home: &Path,
        state_dir: &Path,
        config_dir: &Path,
        extra_protected: &[&Path],
    ) -> Self {
        let canon_home = best_effort_canonical(real_home);
        let mut home_variants = vec![canon_home.clone()];
        if let Some(stripped) = strip_macos_data_volume(&canon_home) {
            if !home_variants.contains(&stripped) {
                home_variants.push(stripped);
            }
        }
        let raw_home = real_home.to_path_buf();
        if !home_variants.contains(&raw_home) {
            home_variants.push(raw_home);
        }

        let mut exact_only_denied_paths: Vec<PathBuf> = Vec::new();
        let mut exact_only_denied_ids: BTreeSet<FileIdentity> = BTreeSet::new();
        let mut subtree_denied_paths: Vec<PathBuf> = Vec::new();
        let mut subtree_denied_ids: BTreeSet<FileIdentity> = BTreeSet::new();

        let mut add_exact = |p: PathBuf| {
            if let Ok(meta) = fs::symlink_metadata(&p) {
                exact_only_denied_ids.insert(FileIdentity::from_metadata(&meta));
            }
            if let Ok(c) = fs::canonicalize(&p) {
                if let Ok(meta) = fs::metadata(&c) {
                    exact_only_denied_ids.insert(FileIdentity::from_metadata(&meta));
                }
                if !exact_only_denied_paths.contains(&c) {
                    exact_only_denied_paths.push(c.clone());
                }
                if let Some(s) = strip_macos_data_volume(&c) {
                    if !exact_only_denied_paths.contains(&s) {
                        exact_only_denied_paths.push(s);
                    }
                }
            }
            if !exact_only_denied_paths.contains(&p) {
                exact_only_denied_paths.push(p);
            }
        };

        let mut add_subtree = |p: PathBuf| {
            if let Ok(meta) = fs::symlink_metadata(&p) {
                subtree_denied_ids.insert(FileIdentity::from_metadata(&meta));
            }
            if let Ok(c) = fs::canonicalize(&p) {
                if let Ok(meta) = fs::metadata(&c) {
                    subtree_denied_ids.insert(FileIdentity::from_metadata(&meta));
                }
                if !subtree_denied_paths.contains(&c) {
                    subtree_denied_paths.push(c.clone());
                }
                if let Some(s) = strip_macos_data_volume(&c) {
                    if !subtree_denied_paths.contains(&s) {
                        subtree_denied_paths.push(s);
                    }
                }
            }
            if !subtree_denied_paths.contains(&p) {
                subtree_denied_paths.push(p);
            }
        };

        // Whole-filesystem / container roots (cannot be granted themselves, though safe descendants may be).
        for root_str in ["/", "/Users", "/home", "/Volumes", "/System/Volumes/Data", "/System/Volumes/Data/Users"] {
            add_exact(PathBuf::from(root_str));
        }
        add_exact(canon_home.clone());
        let cloud_root = canon_home.join("Library").join("CloudStorage");
        add_exact(cloud_root.clone());
        // Deny direct CloudStorage provider roots (e.g. `~/Library/CloudStorage/OneDrive-Personal`)
        // while allowing specific project subfolders underneath them.
        if let Ok(entries) = fs::read_dir(&cloud_root) {
            for ent in entries.flatten() {
                add_exact(ent.path());
            }
        }
        add_exact(canon_home.join("Library"));

        // OS system roots (entire subtrees denied).
        for sys_dir in [
            "/System",
            "/Library",
            "/etc",
            "/private/etc",
            "/private/var",
            "/var",
            "/proc",
            "/sys",
            "/dev",
        ] {
            // Note: on macOS `/var/folders` / `/private/var/folders` holds user tempdirs in tests;
            // keep `/private/etc`, `/System`, `/Library` strictly denied and protect `/private/var/db`,
            // `/private/var/root`, `/private/var/run`, `/private/var/log`, `/private/var/mail` specifically.
            if sys_dir == "/var" || sys_dir == "/private/var" {
                add_exact(PathBuf::from(sys_dir));
                for sub in ["db", "root", "run", "log", "mail", "spool", "backups", "lib", "audit"] {
                    add_subtree(Path::new(sys_dir).join(sub));
                }
            } else {
                add_subtree(PathBuf::from(sys_dir));
            }
        }

        // Berth own control/state/config/staging directories (entire subtrees denied).
        add_subtree(best_effort_canonical(state_dir));
        add_subtree(best_effort_canonical(config_dir));
        for p in extra_protected {
            add_subtree(best_effort_canonical(p));
        }

        // Home-relative sensitive credential / personal data subtrees.
        for rel in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".docker",
            ".claude",
            ".codex",
            ".gemini",
            ".config/berth",
            ".config/gh",
            ".config/gcloud",
            ".local/state/berth",
            ".local/state/ags",
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".zsh_history",
            ".bash_history",
            ".git-credentials",
            ".gitconfig",
            "Library/Keychains",
            "Library/Cookies",
            "Library/Preferences",
            "Library/Application Support",
            "Library/Mail",
            "Library/Messages",
            "Library/Safari",
            "Library/Group Containers",
            "Library/Accounts",
        ] {
            add_subtree(canon_home.join(rel));
        }

        let wsl_drive_mounts = detect_wsl_drive_mounts();

        Self {
            real_home: canon_home,
            home_variants,
            exact_only_denied_paths,
            exact_only_denied_ids,
            subtree_denied_paths,
            subtree_denied_ids,
            wsl_drive_mounts,
            #[cfg(test)]
            test_wsl_active_profile: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_wsl_context(
        &mut self,
        drive_mounts: BTreeMap<char, PathBuf>,
        active_profile: Option<(char, String)>,
    ) {
        self.wsl_drive_mounts = drive_mounts;
        self.test_wsl_active_profile = active_profile;
    }

    pub fn real_home(&self) -> &Path {
        &self.real_home
    }

    pub fn home_variants(&self) -> &[PathBuf] {
        &self.home_variants
    }

    pub fn wsl_drive_mounts(&self) -> &BTreeMap<char, PathBuf> {
        &self.wsl_drive_mounts
    }

    /// Validates raw input path syntax (rejects NUL/control, `..`, `~otheruser`, URIs,
    /// UNC/device paths, drive-relative Windows paths, NTFS ADS) and expands current-user
    /// `~/...` or verified WSL2 Windows drive paths (`C:\...`, `D:/...`) into an absolute host `PathBuf`.
    pub fn parse_and_expand_host_input(&self, raw: &str) -> Result<PathBuf, BerthError> {
        self.parse_and_expand_host_input_opts(raw, true)
    }

    /// Same as `parse_and_expand_host_input`, with explicit control over leading/trailing
    /// whitespace trimming (`trim_ws = false` for explicit CLI path arguments so a directory
    /// legitimately ending with a space NEVER silently grants its trimmed sibling!).
    pub fn parse_and_expand_host_input_opts(
        &self,
        raw: &str,
        trim_ws: bool,
    ) -> Result<PathBuf, BerthError> {
        let trimmed = if trim_ws { raw.trim() } else { raw };
        if trimmed.is_empty() {
            return Err(BerthError::InvalidArgument("host path must not be empty".into()));
        }
        if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(BerthError::InvalidArgument(
                "host path contains control characters".into(),
            ));
        }
        let lc = trimmed.to_ascii_lowercase();
        if lc.starts_with("file://") || lc.contains("://") {
            return Err(BerthError::InvalidArgument(
                "URI paths are not accepted; provide a local filesystem path".into(),
            ));
        }
        // Reject Windows UNC / extended-length / Win32 device paths fail-closed.
        if trimmed.starts_with("\\\\") {
            return Err(BerthError::InvalidArgument(
                "Windows UNC / device paths (`\\\\...`) are not supported; use a local path or drive path like `C:\\...`".into(),
            ));
        }
        // Handle Windows drive paths (`C:\...`, `D:/...`) and reject drive-relative / ADS forms.
        let bytes = trimmed.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            if bytes.len() == 2 || (bytes[2] != b'\\' && bytes[2] != b'/') {
                return Err(BerthError::InvalidArgument(format!(
                    "drive-relative Windows path `{trimmed}` is not supported; use an absolute path like `C:\\...`"
                )));
            }
            let drive = (bytes[0] as char).to_ascii_lowercase();
            let rest = &trimmed[3..];
            if rest.contains(':') {
                return Err(BerthError::InvalidArgument(format!(
                    "NTFS alternate data stream syntax (`:`) is forbidden in host path `{trimmed}`"
                )));
            }
            for seg in rest.split(['\\', '/']) {
                if seg == ".." {
                    return Err(BerthError::InvalidArgument(format!(
                        "parent traversal `..` is forbidden in host path `{trimmed}`"
                    )));
                }
            }
            let Some(mount_root) = self.wsl_drive_mounts.get(&drive) else {
                return Err(BerthError::InvalidArgument(format!(
                    "Windows drive `{}:` is not mounted in this WSL/Linux environment",
                    drive.to_ascii_uppercase()
                )));
            };
            let mut translated = mount_root.clone();
            for seg in rest.split(['\\', '/']).filter(|s| !s.is_empty() && *s != ".") {
                translated.push(seg);
            }
            return Ok(translated);
        }
        let expanded = if trimmed == "~" {
            self.real_home.clone()
        } else if let Some(rest) = trimmed.strip_prefix("~/") {
            self.real_home.join(rest)
        } else if trimmed.starts_with('~') {
            return Err(BerthError::InvalidArgument(
                "other-user tilde expansion (`~user`) is forbidden".into(),
            ));
        } else {
            let p = PathBuf::from(trimmed);
            if !p.is_absolute() {
                return Err(BerthError::InvalidArgument(format!(
                    "host path `{trimmed}` must be absolute or start with `~/`"
                )));
            }
            p
        };

        for comp in expanded.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(BerthError::InvalidArgument(format!(
                    "parent traversal `..` is forbidden in host path `{trimmed}`"
                )));
            }
        }
        Ok(expanded)
    }

    /// Validates a host path against all protected roots, `(st_dev, st_ino)` identities,
    /// ancestor containment, and (when `check_sensitive_basename` is true) sensitive filenames.
    /// Returns the canonicalized path and its verified `FileIdentity`.
    pub fn validate_existing_path(
        &self,
        candidate: &Path,
        expect_dir: Option<bool>,
        check_sensitive_basename: bool,
    ) -> Result<(PathBuf, FileIdentity, fs::Metadata), BerthError> {
        // First reject raw symlinked or non-existent components along the lexical path
        // only when an ancestor hits a protected directory BEFORE canonicalization too.
        self.check_lexical_ancestors(candidate)?;

        let canon = fs::canonicalize(candidate).map_err(|e| {
            BerthError::InvalidArgument(format!(
                "host path `{}` does not exist or cannot be accessed: {e}",
                candidate.display()
            ))
        })?;
        let meta = fs::metadata(&canon).map_err(|e| {
            BerthError::InvalidArgument(format!(
                "cannot stat host path `{}`: {e}",
                canon.display()
            ))
        })?;
        let id = FileIdentity::from_path_and_metadata(&canon, &meta);

        // Reject FIFOs, sockets, devices (only regular files and directories are allowed).
        if !meta.is_dir() && !meta.is_file() {
            return Err(BerthError::InvalidArgument(format!(
                "refusing special filesystem object `{}` (only regular files and directories allowed)",
                canon.display()
            )));
        }
        if let Some(want_dir) = expect_dir {
            if want_dir && !meta.is_dir() {
                return Err(BerthError::InvalidArgument(format!(
                    "expected directory, got file `{}`",
                    canon.display()
                )));
            }
            if !want_dir && !meta.is_file() {
                return Err(BerthError::InvalidArgument(format!(
                    "expected regular file, got directory `{}`",
                    canon.display()
                )));
            }
        }

        // Check exact-only denied roots (`/` , `$HOME`, `/Users`, `~/Library/CloudStorage`, etc.)
        // AND dynamic CloudStorage provider roots (`~/Library/CloudStorage/<provider>`) + WSL
        // Windows profile roots (`/mnt/<drive>/Users` and `/mnt/<drive>/Users/<profile>`).
        #[cfg(unix)]
        let exact_id_hit = self.exact_only_denied_ids.contains(&id);
        #[cfg(not(unix))]
        let exact_id_hit = false;
        if exact_id_hit
            || self.matches_exact_denied_path(&canon)
            || self.is_dynamic_exact_denied_root(&canon)
        {
            return Err(BerthError::InvalidArgument(format!(
                "refusing protected root directory `{}` (select a specific project subfolder instead)",
                canon.display()
            )));
        }

        // Walk EVERY ancestor of `canon` for `(st_dev, st_ino)` checks, and walk the
        // `/System/Volumes/Data`-stripped spelling for lexical path checks so safe APFS
        // paths whose canonical form retains `/System/Volumes/Data` don't hit `/System`.
        #[cfg(unix)]
        for anc in canon.ancestors() {
            if let Ok(ameta) = fs::metadata(anc) {
                let aid = FileIdentity::from_metadata(&ameta);
                if self.subtree_denied_ids.contains(&aid) {
                    return Err(BerthError::InvalidArgument(format!(
                        "refusing protected path `{}` (blocked ancestor `{}`)",
                        canon.display(),
                        anc.display()
                    )));
                }
            }
        }
        let canon_logical = strip_macos_data_volume(&canon).unwrap_or_else(|| canon.clone());
        for anc in canon_logical.ancestors() {
            if self.matches_subtree_denied_path(anc) || self.is_wsl_windows_sensitive_path(anc) {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing protected path `{}` (blocked path `{}`)",
                    canon.display(),
                    anc.display()
                )));
            }
        }

        // If granting a directory, ensure it does NOT contain any static OR dynamic protected
        // subtree (e.g., `/Users/alice`, `~/Library`, WSL `/mnt/<drive>/Users/<me>/.config`, etc.).
        if meta.is_dir() {
            for prot in &self.subtree_denied_paths {
                if path_starts_with_os(prot, &canon)
                    || path_starts_with_os(prot, &canon_logical)
                {
                    return Err(BerthError::InvalidArgument(format!(
                        "refusing directory `{}` because it contains protected path `{}`",
                        canon.display(),
                        prot.display()
                    )));
                }
            }
            if self.is_dynamic_protected_container(&canon_logical) {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing directory `{}` because it contains dynamically protected user credentials/state",
                    canon.display()
                )));
            }
            // Reject another user's home directory (`/Users/<other>`, `/home/<other>`, or WSL `/mnt/<drive>/Users/<other>`).
            if self.is_other_users_home(&canon) {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing path `{}` inside another user's home directory",
                    canon.display()
                )));
            }
        } else if self.is_other_users_home(&canon) {
            return Err(BerthError::InvalidArgument(format!(
                "refusing file `{}` inside another user's home directory",
                canon.display()
            )));
        }

        if check_sensitive_basename && meta.is_file() {
            if let Some(name) = canon.file_name().and_then(|n| n.to_str()) {
                if is_sensitive_filename(name) {
                    return Err(BerthError::InvalidArgument(format!(
                        "refusing sensitive file `{name}` for external attachment"
                    )));
                }
            }
        }

        Ok((canon, id, meta))
    }

    /// Validates a path already confined under an already-validated canonical `grant_root`,
    /// avoiding repeated `canonicalize` + ancestor `stat` walks above `grant_root` on every
    /// SFTP operation while preserving every denylist, `(st_dev, st_ino)`, and special-file check.
    pub fn validate_confined_descendant(
        &self,
        grant_root: &Path,
        resolved_descendant: &Path,
    ) -> Result<(), BerthError> {
        let Ok(rel) = resolved_descendant.strip_prefix(grant_root) else {
            return Err(BerthError::InvalidArgument(format!(
                "refusing path `{}` outside grant root `{}`",
                resolved_descendant.display(),
                grant_root.display()
            )));
        };
        if rel.as_os_str().is_empty() {
            return Ok(());
        }

        let mut cur = grant_root.to_path_buf();
        let mut last_existing_dir: Option<PathBuf> = None;
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing non-normal path component in `{}`",
                    resolved_descendant.display()
                )));
            };
            cur.push(seg);

            let logical = strip_macos_data_volume(&cur).unwrap_or_else(|| cur.clone());
            if self.matches_subtree_denied_path(&cur)
                || self.matches_subtree_denied_path(&logical)
                || self.is_wsl_windows_sensitive_path(&logical)
                || self.matches_exact_denied_path(&cur)
                || self.matches_exact_denied_path(&logical)
                || self.is_dynamic_exact_denied_root(&cur)
                || self.is_dynamic_exact_denied_root(&logical)
            {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing protected path `{}`",
                    cur.display()
                )));
            }

            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        // Fall back to full canonicalized validation for symlinks (including
                        // racing intermediate symlinks or `lstat`/`readlink` targets).
                        self.validate_existing_path(&cur, None, false)?;
                        return Ok(());
                    }
                    if !meta.is_dir() && !meta.is_file() {
                        return Err(BerthError::InvalidArgument(format!(
                            "refusing special filesystem object `{}` (only regular files and directories allowed)",
                            cur.display()
                        )));
                    }
                    #[cfg(unix)]
                    {
                        let id = FileIdentity::from_metadata(&meta);
                        if self.subtree_denied_ids.contains(&id)
                            || self.exact_only_denied_ids.contains(&id)
                        {
                            return Err(BerthError::InvalidArgument(format!(
                                "refusing protected path `{}`",
                                cur.display()
                            )));
                        }
                    }
                    if meta.is_dir() {
                        last_existing_dir = Some(cur.clone());
                    } else {
                        last_existing_dir = None;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // Leaf (or parent) does not exist yet (e.g., `open(O_CREAT)` / `mkdir`);
                    // all existing ancestors down from `grant_root` have already been checked.
                    break;
                }
                Err(e) => {
                    return Err(BerthError::InvalidArgument(format!(
                        "cannot stat host path `{}`: {e}",
                        cur.display()
                    )));
                }
            }
        }

        if let Some(dir_path) = last_existing_dir {
            let dir_logical =
                strip_macos_data_volume(&dir_path).unwrap_or_else(|| dir_path.clone());
            for prot in &self.subtree_denied_paths {
                if path_starts_with_os(prot, &dir_path) || path_starts_with_os(prot, &dir_logical)
                {
                    return Err(BerthError::InvalidArgument(format!(
                        "refusing directory `{}` because it contains protected path `{}`",
                        dir_path.display(),
                        prot.display()
                    )));
                }
            }
            if self.is_dynamic_protected_container(&dir_logical) {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing directory `{}` because it contains dynamically protected user credentials/state",
                    dir_path.display()
                )));
            }
        }

        Ok(())
    }

    fn check_lexical_ancestors(&self, candidate: &Path) -> Result<(), BerthError> {
        // Normalize macOS `/System/Volumes/Data/...` firmlink spelling before checking lexical
        // ancestors so safe projects under `/System/Volumes/Data/Users/<me>/...` don't hit `/System`.
        let lexical = strip_macos_data_volume(candidate).unwrap_or_else(|| candidate.to_path_buf());
        for anc in lexical.ancestors() {
            if self.matches_subtree_denied_path(anc) || self.is_wsl_windows_sensitive_path(anc) {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing protected path `{}`",
                    candidate.display()
                )));
            }
            #[cfg(unix)]
            if let Ok(meta) = fs::symlink_metadata(anc) {
                let aid = FileIdentity::from_metadata(&meta);
                if self.subtree_denied_ids.contains(&aid) {
                    return Err(BerthError::InvalidArgument(format!(
                        "refusing protected path `{}`",
                        candidate.display()
                    )));
                }
            }
        }
        Ok(())
    }

    fn parse_wsl_drvfs_for_guard(&self, p: &Path) -> Option<(char, PathBuf)> {
        let p_clean = strip_macos_data_volume(p).unwrap_or_else(|| p.to_path_buf());
        for (&drive, mount_root) in &self.wsl_drive_mounts {
            let root_clean =
                strip_macos_data_volume(mount_root).unwrap_or_else(|| mount_root.clone());
            if let Ok(rel) = strip_prefix_os(&p_clean, &root_clean) {
                return Some((drive, rel));
            }
            let root_canon = best_effort_canonical(mount_root);
            let root_canon_clean =
                strip_macos_data_volume(&root_canon).unwrap_or(root_canon);
            if let Ok(rel) = strip_prefix_os(&p_clean, &root_canon_clean) {
                return Some((drive, rel));
            }
        }
        parse_wsl_drvfs_path(&p_clean)
    }

    fn active_wsl_windows_profile(&self) -> Option<(char, String)> {
        #[cfg(test)]
        if let Some(p) = &self.test_wsl_active_profile {
            return Some(p.clone());
        }
        if let Some((drive, rest)) = self.parse_wsl_drvfs_for_guard(&self.real_home) {
            let comps: Vec<_> = rest.components().collect();
            if comps.len() >= 2 && comps[0].as_os_str().eq_ignore_ascii_case("Users") {
                return Some((drive, comps[1].as_os_str().to_string_lossy().into_owned()));
            }
        }
        detect_active_wsl_windows_profile(&self.real_home)
    }

    fn is_dynamic_exact_denied_root(&self, canon: &Path) -> bool {
        let p = strip_macos_data_volume(canon).unwrap_or_else(|| canon.to_path_buf());
        let my_home = strip_macos_data_volume(&self.real_home)
            .unwrap_or_else(|| self.real_home.clone());
        // Dynamically block `~/Library/CloudStorage` AND any immediate provider child
        // `~/Library/CloudStorage/<provider>` even if mounted after session startup.
        let cloud_root = my_home.join("Library").join("CloudStorage");
        if let Ok(rel) = strip_prefix_os(&p, &cloud_root) {
            if rel.components().count() <= 1 {
                return true;
            }
        }
        // On Linux/WSL, block `/mnt`, `/mnt/<drive>`, `/mnt/<drive>/Users`, and
        // `/mnt/<drive>/Users/<profile>` as direct roots (specific project subfolders allowed).
        if let Some((_drive, rest)) = self.parse_wsl_drvfs_for_guard(&p) {
            let comps: Vec<_> = rest.components().collect();
            if comps.is_empty() {
                return true; // `/mnt/<drive>`
            }
            if comps[0].as_os_str().eq_ignore_ascii_case("Users") && comps.len() <= 2 {
                return true; // `/mnt/<drive>/Users` or `/mnt/<drive>/Users/<profile>`
            }
            if comps[0].as_os_str().eq_ignore_ascii_case("Windows") {
                return true;
            }
        }
        if p == Path::new("/mnt") {
            return true;
        }
        false
    }

    fn is_wsl_windows_sensitive_path(&self, p: &Path) -> bool {
        let Some((_drive, rest)) = self.parse_wsl_drvfs_for_guard(p) else {
            return false;
        };
        let comps: Vec<String> = rest
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        if comps.is_empty() {
            return false;
        }
        if matches!(
            comps[0].as_str(),
            "windows" | "programdata" | "$recycle.bin" | "system volume information"
        ) {
            return true;
        }
        if comps[0] == "users" && comps.len() >= 3 {
            // Sensitive directories/files directly under `/mnt/<drive>/Users/<profile>/...`
            let sub = comps[2].as_str();
            if matches!(
                sub,
                "appdata"
                    | ".ssh"
                    | ".aws"
                    | ".gnupg"
                    | ".kube"
                    | ".docker"
                    | ".claude"
                    | ".codex"
                    | ".gemini"
                    | ".netrc"
                    | ".npmrc"
                    | ".pypirc"
                    | ".gitconfig"
                    | ".git-credentials"
                    | "ntuser.dat"
            ) {
                return true;
            }
            if sub == ".config" && comps.len() >= 4 {
                if matches!(comps[3].as_str(), "berth" | "gh" | "gcloud") {
                    return true;
                }
            }
            if sub == ".local" && comps.len() >= 5 && comps[3] == "state" {
                if matches!(comps[4].as_str(), "berth" | "ags") {
                    return true;
                }
            }
        }
        false
    }

    fn matches_exact_denied_path(&self, p: &Path) -> bool {
        let alt = strip_macos_data_volume(p);
        self.exact_only_denied_paths.iter().any(|d| {
            path_eq_os(p, d) || alt.as_deref().is_some_and(|a| path_eq_os(a, d))
        })
    }

    fn matches_subtree_denied_path(&self, p: &Path) -> bool {
        let alt = strip_macos_data_volume(p);
        self.subtree_denied_paths.iter().any(|d| {
            path_eq_os(p, d) || alt.as_deref().is_some_and(|a| path_eq_os(a, d))
        })
    }

    fn is_dynamic_protected_container(&self, canon_logical: &Path) -> bool {
        let my_home = strip_macos_data_volume(&self.real_home)
            .unwrap_or_else(|| self.real_home.clone());
        let cloud_root = my_home.join("Library").join("CloudStorage");
        if path_starts_with_os(&cloud_root, canon_logical) {
            return true;
        }
        if let Some((_drive, rest)) = self.parse_wsl_drvfs_for_guard(canon_logical) {
            let comps: Vec<String> = rest
                .components()
                .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
                .collect();
            if comps.is_empty() {
                return true; // `/mnt/<drive>` contains Windows & Users
            }
            if comps[0] == "users" {
                if comps.len() <= 2 {
                    return true; // `/mnt/<drive>/Users` or `/mnt/<drive>/Users/<profile>`
                }
                // Granting `/mnt/<drive>/Users/<profile>/.config`, `.local`, or `.local/state`
                // would expose dynamically protected `.config/{berth,gh,gcloud}` or `.local/state/{berth,ags}`!
                if comps.len() == 3 && matches!(comps[2].as_str(), ".config" | ".local") {
                    return true;
                }
                if comps.len() == 4 && comps[2] == ".local" && comps[3] == "state" {
                    return true;
                }
            }
        }
        false
    }

    fn is_other_users_home(&self, canon: &Path) -> bool {
        let p = strip_macos_data_volume(canon).unwrap_or_else(|| canon.to_path_buf());
        let my_home = strip_macos_data_volume(&self.real_home)
            .unwrap_or_else(|| self.real_home.clone());
        for parent in [Path::new("/Users"), Path::new("/home")] {
            if let Ok(rel) = strip_prefix_os(&p, parent) {
                if let Some(first) = rel.components().next() {
                    let candidate_home = parent.join(first.as_os_str());
                    if !path_eq_os(&candidate_home, &my_home)
                        && !first.as_os_str().eq_ignore_ascii_case("Shared")
                    {
                        return true;
                    }
                }
            }
        }
        // On WSL, block other Windows user profiles under `/mnt/<drive>/Users/<profile>`
        // FAIL-CLOSED: require BOTH drive AND active Windows username to match a verified
        // Windows profile root; if unverified, refuse ALL `/mnt/<drive>/Users/<profile>/...`.
        if let Some((drive, rest)) = self.parse_wsl_drvfs_for_guard(&p) {
            let comps: Vec<_> = rest.components().collect();
            if comps.len() >= 2 && comps[0].as_os_str().eq_ignore_ascii_case("Users") {
                let target_win_user = comps[1].as_os_str().to_string_lossy();
                if matches!(
                    target_win_user.to_ascii_lowercase().as_str(),
                    "public" | "default" | "default user" | "all users"
                ) {
                    return true;
                }
                match self.active_wsl_windows_profile() {
                    Some((my_drive, my_win_user)) => {
                        if drive != my_drive || !target_win_user.eq_ignore_ascii_case(&my_win_user)
                        {
                            return true;
                        }
                    }
                    None => return true,
                }
            }
        }
        false
    }
}

/// Computes the Git-aware, safe `WorkspacePlan` for `cwd`.
///
/// - Validates `cwd` against `SensitivePathGuard` first.
/// - Ascends parent directories within the same filesystem (`st_dev`) looking for a
///   `.git` directory, stopping before any denied/unsafe directory (e.g., `$HOME` or `/`).
/// - If `.git` is a pointer file (linked worktree / submodule / external gitdir), sets
///   `has_external_gitdir = true` and keeps `host_root` at that directory without mutating
///   host `.git` or exporting external `commondir`.
pub fn resolve_workspace_plan(
    cwd: &Path,
    guard: &SensitivePathGuard,
) -> Result<WorkspacePlan, BerthError> {
    let (canon_cwd, cwd_id, _) = guard.validate_existing_path(cwd, Some(true), false)?;

    let mut host_root = canon_cwd.clone();
    let mut host_root_id = cwd_id;
    let mut has_external_gitdir = false;

    let mut cur = canon_cwd.as_path();
    loop {
        let git_entry = cur.join(".git");
        if let Ok(git_meta) = fs::symlink_metadata(&git_entry) {
            if git_meta.is_dir() {
                // Only ascend to `cur` if `cur` itself passes the full guard!
                if let Ok((valid_root, valid_id, _)) =
                    guard.validate_existing_path(cur, Some(true), false)
                {
                    host_root = valid_root;
                    host_root_id = valid_id;
                }
                break;
            } else if git_meta.is_file() {
                if let Ok((valid_root, valid_id, _)) =
                    guard.validate_existing_path(cur, Some(true), false)
                {
                    host_root = valid_root;
                    host_root_id = valid_id;
                }
                has_external_gitdir = true;
                break;
            }
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        // Stop ascending across Unix mount boundaries or into protected directories.
        #[cfg(unix)]
        {
            let Ok(pmeta) = fs::metadata(parent) else {
                break;
            };
            if FileIdentity::from_metadata(&pmeta).dev != cwd_id.dev {
                break;
            }
        }
        if guard.validate_existing_path(parent, Some(true), false).is_err() {
            break;
        }
        cur = parent;
    }

    let relative_cwd = canon_cwd
        .strip_prefix(&host_root)
        .unwrap_or_else(|_| Path::new(""))
        .to_path_buf();
    let guest_cwd = if relative_cwd.as_os_str().is_empty() {
        PathBuf::from(GUEST_WORKSPACE_ROOT)
    } else {
        PathBuf::from(GUEST_WORKSPACE_ROOT).join(&relative_cwd)
    };
    let workspace_id = compute_workspace_id(&host_root);

    Ok(WorkspacePlan {
        host_root,
        host_root_id,
        host_cwd: canon_cwd,
        relative_cwd,
        guest_cwd,
        workspace_id,
        has_external_gitdir,
    })
}

pub fn compute_workspace_id(canonical_root: &Path) -> String {
    let mut h = Sha256::new();
    h.update(b"berth-ws-id-v1:");
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        h.update(canonical_root.as_os_str().as_bytes());
    }
    #[cfg(not(unix))]
    {
        h.update(canonical_root.as_os_str().as_encoded_bytes());
    }
    let d = h.finalize();
    d[..6].iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug)]
struct PendingFilePublish {
    alias: String,
    source_identity: FileIdentity,
    tmp_path: PathBuf,
    staged_path: PathBuf,
    guest_path: String,
    generation: u64,
}

#[derive(Debug)]
struct PendingDirBatch {
    next_generation: u64,
    grants: Vec<(LiveDirGrant, FileIdentity)>,
    #[cfg(unix)]
    pinned_fds: Vec<(String, File)>,
    pending_files: Vec<PendingFilePublish>,
}

/// Host-only per-launch mount grant session.
///
/// Owns:
/// - `workspace`: the active project `/workspace` mapping (with kernel-pinned `O_DIRECTORY` fd on Unix)
/// - `staging_dir`: host-only `0700` dir (`<base>/exported`) exported RO as `/mnt/ext/_files`
/// - `staging_work_dir`: host-only `0700` sibling dir (`<base>/work`) NEVER exported to guest,
///   used for atomic file-snapshot writes before `fs::rename` into `staging_dir`
/// - `live_dirs`: committed directories exported as `/mnt/ext/d0001-<slug>` (with pinned `O_DIRECTORY` fds)
/// - `pending_dirs`: two-phase-commit staged directories + mixed-batch files awaiting VirtioFS commit ack
/// - monotonic `generation` counter synchronized with `berth-vz`
pub struct MountSession {
    pub workspace: WorkspacePlan,
    pub staging_dir: PathBuf,
    staging_work_dir: PathBuf,
    guard: SensitivePathGuard,
    #[cfg(unix)]
    #[allow(dead_code)]
    workspace_pinned_fd: Option<File>,
    live_dirs: Vec<LiveDirGrant>,
    live_by_identity: HashMap<FileIdentity, usize>,
    #[cfg(unix)]
    pinned_dir_fds: HashMap<String, File>,
    pending_dirs: Option<PendingDirBatch>,
    file_snapshots: Vec<FileSnapshotGrant>,
    file_by_identity: HashMap<FileIdentity, usize>,
    generation: u64,
}

impl MountSession {
    pub fn new(
        cwd: &Path,
        real_home: &Path,
        state_dir: &Path,
        config_dir: &Path,
        staging_base_dir: PathBuf,
    ) -> Result<Self, BerthError> {
        let staging_dir = staging_base_dir.join("exported");
        let staging_work_dir = staging_base_dir.join("work");
        fs::create_dir_all(&staging_dir)?;
        fs::create_dir_all(&staging_work_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&staging_base_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&staging_work_dir, fs::Permissions::from_mode(0o700));
        }
        let guard = SensitivePathGuard::new(
            real_home,
            state_dir,
            config_dir,
            &[&staging_base_dir, &staging_dir, &staging_work_dir],
        );
        let workspace = resolve_workspace_plan(cwd, &guard)?;
        #[cfg(unix)]
        let workspace_pinned_fd = Some(open_directory_nofollow_verified(
            &workspace.host_root,
            workspace.host_root_id,
        )?);
        Ok(Self {
            workspace,
            staging_dir,
            staging_work_dir,
            guard,
            #[cfg(unix)]
            workspace_pinned_fd,
            live_dirs: Vec::new(),
            live_by_identity: HashMap::new(),
            #[cfg(unix)]
            pinned_dir_fds: HashMap::new(),
            pending_dirs: None,
            file_snapshots: Vec::new(),
            file_by_identity: HashMap::new(),
            generation: 0,
        })
    }

    /// On Linux, returns a kernel-FD-pinned `/proc/<pid>/fd/<fd>` path for `/workspace`,
    /// closing TOCTOU directory-swap races between authorization and `bwrap --bind`.
    #[cfg(target_os = "linux")]
    pub fn pinned_workspace_fd_path(&self) -> Option<PathBuf> {
        use std::os::fd::AsRawFd;
        self.workspace_pinned_fd.as_ref().map(|f| {
            PathBuf::from(format!("/proc/{}/fd/{}", std::process::id(), f.as_raw_fd()))
        })
    }

    /// Clones the kernel-pinned workspace directory descriptor (`O_DIRECTORY | O_NOFOLLOW`)
    /// so subsystems like `win_bridge` pin the exact same inode as `bwrap` (fails closed on error).
    #[cfg(target_os = "linux")]
    pub fn clone_workspace_pinned_fd(&self) -> Result<rustix::fd::OwnedFd, BerthError> {
        let f = self.workspace_pinned_fd.as_ref().ok_or_else(|| {
            BerthError::Io("missing kernel-FD-pinned workspace descriptor for win-bridge".into())
        })?;
        f.try_clone()
            .map(rustix::fd::OwnedFd::from)
            .map_err(|e| BerthError::Io(format!("clone kernel-FD-pinned workspace descriptor: {e}")))
    }

    /// On Linux, returns a kernel-FD-pinned `/proc/<pid>/fd/<fd>` path for a committed
    /// external directory grant, closing TOCTOU directory-swap races before `bwrap` runs.
    #[cfg(target_os = "linux")]
    pub fn pinned_dir_fd_path(&self, alias: &str) -> Option<PathBuf> {
        use std::os::fd::AsRawFd;
        self.pinned_dir_fds.get(alias).map(|f| {
            PathBuf::from(format!("/proc/{}/fd/{}", std::process::id(), f.as_raw_fd()))
        })
    }

    /// Clones a kernel-pinned external directory descriptor (`O_DIRECTORY | O_NOFOLLOW`)
    /// so `bwrap --bind-fd` / `--ro-bind-fd` can bind it across user namespaces.
    #[cfg(target_os = "linux")]
    pub fn clone_dir_pinned_fd(&self, alias: &str) -> Result<rustix::fd::OwnedFd, BerthError> {
        let f = self.pinned_dir_fds.get(alias).ok_or_else(|| {
            BerthError::Io(format!(
                "missing kernel-FD-pinned external mount descriptor for `{alias}`"
            ))
        })?;
        f.try_clone()
            .map(rustix::fd::OwnedFd::from)
            .map_err(|e| {
                BerthError::Io(format!(
                    "clone kernel-FD-pinned external mount descriptor for `{alias}`: {e}"
                ))
            })
    }

    /// Re-verifies that the authorized canonical paths of `/workspace` and every committed
    /// external directory grant still resolve (without symlink swaps) to the exact `(st_dev, st_ino)`
    /// pinned in `MountSession`. Used ONLY as a last-resort fallback on ancient `bwrap < 0.8.0`
    /// running as non-root (where `--bind-fd` is absent and `/proc/<parent>/fd` returns EACCES
    /// across the automatic unprivileged user namespace).
    #[cfg(target_os = "linux")]
    pub fn verify_pinned_mount_identities(&self) -> Result<(), BerthError> {
        let ws_pinned = self.workspace_pinned_fd.as_ref().ok_or_else(|| {
            BerthError::Io("missing kernel-FD-pinned workspace descriptor".into())
        })?;
        let ws_pinned_id = FileIdentity::from_metadata(&ws_pinned.metadata()?);
        if ws_pinned_id != self.workspace.host_root_id {
            return Err(BerthError::InvalidArgument(
                "pinned workspace descriptor identity diverged".into(),
            ));
        }
        let ws_canon = fs::canonicalize(&self.workspace.host_root)?;
        if ws_canon != self.workspace.host_root {
            return Err(BerthError::InvalidArgument(format!(
                "workspace path `{}` changed canonical target (TOCTOU rejected)",
                self.workspace.host_root.display()
            )));
        }
        let _ = open_directory_nofollow_verified(&self.workspace.host_root, ws_pinned_id)?;

        for grant in &self.live_dirs {
            let dir_pinned = self.pinned_dir_fds.get(&grant.alias).ok_or_else(|| {
                BerthError::Io(format!(
                    "missing kernel-FD-pinned external mount descriptor for `{}`",
                    grant.alias
                ))
            })?;
            let dir_pinned_id = FileIdentity::from_metadata(&dir_pinned.metadata()?);
            if dir_pinned_id != grant.identity {
                return Err(BerthError::InvalidArgument(format!(
                    "pinned external mount `{}` descriptor identity diverged",
                    grant.alias
                )));
            }
            let dir_canon = fs::canonicalize(&grant.host_path)?;
            if dir_canon != grant.host_path {
                return Err(BerthError::InvalidArgument(format!(
                    "external mount `{}` changed canonical target (TOCTOU rejected)",
                    grant.host_path.display()
                )));
            }
            let _ = open_directory_nofollow_verified(&grant.host_path, dir_pinned_id)?;
        }
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn guard(&self) -> &SensitivePathGuard {
        &self.guard
    }

    #[cfg(test)]
    pub(crate) fn guard_mut(&mut self) -> &mut SensitivePathGuard {
        &mut self.guard
    }

    pub fn live_dirs(&self) -> &[LiveDirGrant] {
        &self.live_dirs
    }

    pub fn file_snapshots(&self) -> &[FileSnapshotGrant] {
        &self.file_snapshots
    }

    /// Returns the committed directory map for `VZMultipleDirectoryShare` (`tag: "ext"`),
    /// always including `_files -> staging_dir (ro)` plus every committed live directory grant
    /// along with its verified `FileIdentity` (`st_dev`, `st_ino`).
    pub fn ext_share_entries(&self) -> BTreeMap<String, (PathBuf, bool, FileIdentity)> {
        let mut out = BTreeMap::new();
        let staging_id = fs::metadata(&self.staging_dir)
            .map(|m| FileIdentity::from_path_and_metadata(&self.staging_dir, &m))
            .unwrap_or_default();
        out.insert(
            GUEST_FILES_SUBDIR.to_string(),
            (self.staging_dir.clone(), true, staging_id),
        );
        for d in &self.live_dirs {
            out.insert(
                d.alias.clone(),
                (d.host_path.clone(), d.access.is_read_only(), d.identity),
            );
        }
        out
    }

    /// Returns the proposed directory map including any currently staged two-phase-commit
    /// directory grants awaiting `berth-vz` VirtioFS confirmation.
    pub fn ext_share_entries_with_pending(&self) -> BTreeMap<String, (PathBuf, bool, FileIdentity)> {
        let mut out = self.ext_share_entries();
        if let Some(pending) = &self.pending_dirs {
            for (d, id) in &pending.grants {
                out.insert(
                    d.alias.clone(),
                    (d.host_path.clone(), d.access.is_read_only(), *id),
                );
            }
        }
        out
    }

    /// Commits a pending two-phase VirtioFS directory grant batch (and atomically publishes
    /// any mixed-batch staged files from host-only `work/` into RO `exported/`) ONLY AFTER
    /// `berth-vz` confirms `VZMultipleDirectoryShare` updated cleanly on `vmQueue`.
    pub fn commit_pending(&mut self, expected_next_gen: u64) -> Result<(), BerthError> {
        let Some(pending) = self.pending_dirs.take() else {
            return Err(BerthError::InvalidArgument(
                "no pending directory mount commit".into(),
            ));
        };
        if pending.next_generation != expected_next_gen {
            self.pending_dirs = Some(pending);
            return Err(BerthError::InvalidArgument(format!(
                "commit generation mismatch: expected {expected_next_gen}"
            )));
        }
        // Atomically rename any mixed-batch staged files into `exported/` before committing.
        let mut published: Vec<(FileIdentity, PathBuf)> = Vec::new();
        let prev_file_len = self.file_snapshots.len();
        for pf in pending.pending_files {
            if let Err(err) = fs::rename(&pf.tmp_path, &pf.staged_path) {
                let _ = fs::remove_file(&pf.tmp_path);
                self.file_snapshots.truncate(prev_file_len);
                for (fid, sp) in published {
                    self.file_by_identity.remove(&fid);
                    let _ = fs::remove_file(sp);
                }
                return Err(err.into());
            }
            published.push((pf.source_identity, pf.staged_path.clone()));
            let idx = self.file_snapshots.len();
            self.file_snapshots.push(FileSnapshotGrant {
                alias: pf.alias,
                source_identity: pf.source_identity,
                staged_path: pf.staged_path,
                guest_path: pf.guest_path,
                generation: pf.generation,
            });
            self.file_by_identity.insert(pf.source_identity, idx);
        }
        for (grant, id) in pending.grants {
            let idx = self.live_dirs.len();
            self.live_dirs.push(grant);
            self.live_by_identity.insert(id, idx);
        }
        #[cfg(unix)]
        for (alias, fd) in pending.pinned_fds {
            self.pinned_dir_fds.insert(alias, fd);
        }
        self.generation = expected_next_gen;
        Ok(())
    }

    /// Aborts a pending two-phase VirtioFS directory grant batch (deletes any un-published
    /// mixed-batch temp files in host-only `work/` and rolls back without advancing state).
    pub fn abort_pending(&mut self) {
        if let Some(pending) = self.pending_dirs.take() {
            for pf in pending.pending_files {
                let _ = fs::remove_file(&pf.tmp_path);
            }
        }
    }

    /// Explicitly grants a host directory from an OS path (rejecting non-UTF-8 paths fail-closed
    /// and preserving exact whitespace without trimming so trailing-space sibling directories can
    /// NEVER be substituted!).
    pub fn grant_directory_os(
        &mut self,
        raw_path: &Path,
        access: MountAccess,
    ) -> Result<GrantOutcome, BerthError> {
        self.grant_directory_os_with_alias(raw_path, access, None)
    }

    /// Same as `grant_directory_os`, with an optional validated custom alias under `/mnt/ext/<alias>`.
    pub fn grant_directory_os_with_alias(
        &mut self,
        raw_path: &Path,
        access: MountAccess,
        custom_alias: Option<&str>,
    ) -> Result<GrantOutcome, BerthError> {
        let s = raw_path.to_str().ok_or_else(|| {
            BerthError::InvalidArgument(
                "non-UTF-8 host mount path is refused (lossy conversion forbidden)".into(),
            )
        })?;
        let outcome = self.stage_directory_grant_opts(s, access, false, custom_alias)?;
        if outcome.needs_vz_update {
            self.commit_pending(outcome.next_generation)?;
        }
        Ok(outcome)
    }

    /// Explicitly grants a host directory at startup (`--mount`, `--ro-mount`, `--add-dir`),
    /// committing immediately (before VM/bwrap launches).
    pub fn grant_directory(
        &mut self,
        raw_path: &str,
        access: MountAccess,
    ) -> Result<GrantOutcome, BerthError> {
        self.grant_directory_with_alias(raw_path, access, None)
    }

    /// Same as `grant_directory`, with an optional validated custom alias under `/mnt/ext/<alias>`.
    pub fn grant_directory_with_alias(
        &mut self,
        raw_path: &str,
        access: MountAccess,
        custom_alias: Option<&str>,
    ) -> Result<GrantOutcome, BerthError> {
        let outcome = self.stage_directory_grant_opts(raw_path, access, true, custom_alias)?;
        if outcome.needs_vz_update {
            self.commit_pending(outcome.next_generation)?;
        }
        Ok(outcome)
    }

    /// Checks whether a canonicalized host path (file or directory) already resides inside an
    /// existing committed live external mount `/mnt/ext/<alias>`, preferring the most specific
    /// (deepest) live mount if nested.
    fn map_inside_existing_live_dir(&self, canon: &Path) -> Option<(String, MountAccess)> {
        let mut best: Option<(usize, String, MountAccess)> = None;
        for existing in &self.live_dirs {
            if let Ok(rel) = strip_prefix_os(canon, &existing.host_path) {
                let depth = existing.host_path.components().count();
                let guest_path = if rel.as_os_str().is_empty() {
                    format!("{GUEST_EXT_ROOT}/{}", existing.alias)
                } else {
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    format!("{GUEST_EXT_ROOT}/{}/{rel_str}", existing.alias)
                };
                if best.as_ref().is_none_or(|(d, _, _)| depth > *d) {
                    best = Some((depth, guest_path, existing.access));
                }
            }
        }
        best.map(|(_, g, a)| (g, a))
    }

    /// Resolves and immediately commits a single host path (used in tests and non-two-phase callers).
    pub fn resolve_or_grant_host_path(
        &mut self,
        raw_path: &str,
        dir_access: MountAccess,
        enforce_sensitive_basename: bool,
    ) -> Result<GrantOutcome, BerthError> {
        let outcome = self.stage_attach(raw_path, dir_access, enforce_sensitive_basename)?;
        if outcome.needs_vz_update {
            self.commit_pending(outcome.next_generation)?;
        }
        Ok(outcome)
    }

    /// Two-phase live attach: validates target, resolves `/workspace` and already-mounted
    /// `/mnt/ext/<alias>` live paths FIRST (avoiding redundant copies), snapshots external
    /// single files atomically via host-only `staging_work_dir`, or stages a new directory
    /// grant in `pending_dirs` (caller MUST call `commit_pending` or `abort_pending` when
    /// `needs_vz_update` is true).
    pub fn stage_attach(
        &mut self,
        raw_path: &str,
        dir_access: MountAccess,
        enforce_sensitive_basename: bool,
    ) -> Result<GrantOutcome, BerthError> {
        if self.pending_dirs.is_some() {
            return Err(BerthError::InvalidArgument(
                "previous directory mount update is still uncommitted".into(),
            ));
        }
        let expanded = self.guard.parse_and_expand_host_input(raw_path)?;

        // Check lexical workspace containment (strictly rejects workspace symlink escapes!).
        if let Some(ws_guest) = self.map_inside_workspace(&expanded, None, Some(dir_access))? {
            return Ok(GrantOutcome {
                guest_path: ws_guest,
                access: MountAccess::Rw,
                is_file_snapshot: false,
                needs_vz_update: false,
                base_generation: self.generation,
                next_generation: self.generation,
            });
        }

        // Validate against all protected roots, `(st_dev, st_ino)` identities, and other-user homes.
        // Defer sensitive basename check until after checking existing live mounts so files inside
        // already-mounted `/mnt/ext/<alias>` resolve directly without redundant snapshotting.
        let (canon, id, meta) = self.guard.validate_existing_path(&expanded, None, false)?;

        // Re-check canonical workspace containment (e.g., external symlink pointing into workspace).
        if let Ok(rel) = canon.strip_prefix(&self.workspace.host_root) {
            if meta.is_dir() && dir_access == MountAccess::Ro {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing read-only mount `{}` inside writable /workspace",
                    canon.display()
                )));
            }
            let guest_path = if rel.as_os_str().is_empty() {
                GUEST_WORKSPACE_ROOT.to_string()
            } else {
                format!("{GUEST_WORKSPACE_ROOT}/{}", rel.to_string_lossy())
            };
            return Ok(GrantOutcome {
                guest_path,
                access: MountAccess::Rw,
                is_file_snapshot: false,
                needs_vz_update: false,
                base_generation: self.generation,
                next_generation: self.generation,
            });
        }

        if meta.is_file() {
            // If file already resides inside an existing live-mounted `/mnt/ext/<alias>`,
            // rewrite directly to that live path (preserving RW/RO, zero redundant snapshot copy!).
            if let Some((live_guest, live_access)) = self.map_inside_existing_live_dir(&canon) {
                return Ok(GrantOutcome {
                    guest_path: live_guest,
                    access: live_access,
                    is_file_snapshot: false,
                    needs_vz_update: false,
                    base_generation: self.generation,
                    next_generation: self.generation,
                });
            }
            if enforce_sensitive_basename {
                if let Some(name) = canon.file_name().and_then(|n| n.to_str()) {
                    if is_sensitive_filename(name) {
                        return Err(BerthError::InvalidArgument(format!(
                            "refusing sensitive file `{name}` for external attachment"
                        )));
                    }
                }
            }
            self.grant_file_snapshot_validated(&canon, id)
        } else {
            self.stage_live_directory_validated(&canon, id, dir_access, None)
        }
    }

    fn stage_directory_grant_opts(
        &mut self,
        raw_path: &str,
        access: MountAccess,
        trim_ws: bool,
        custom_alias: Option<&str>,
    ) -> Result<GrantOutcome, BerthError> {
        if self.pending_dirs.is_some() {
            return Err(BerthError::InvalidArgument(
                "previous directory mount update is still uncommitted".into(),
            ));
        }
        let expanded = self.guard.parse_and_expand_host_input_opts(raw_path, trim_ws)?;
        if let Some(ws_guest) = self.map_inside_workspace(&expanded, Some(true), Some(access))? {
            return Ok(GrantOutcome {
                guest_path: ws_guest,
                access: MountAccess::Rw,
                is_file_snapshot: false,
                needs_vz_update: false,
                base_generation: self.generation,
                next_generation: self.generation,
            });
        }
        let (canon, id, _) = self.guard.validate_existing_path(&expanded, Some(true), false)?;
        if let Ok(rel) = canon.strip_prefix(&self.workspace.host_root) {
            if access == MountAccess::Ro {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing read-only mount `{}` inside writable /workspace",
                    canon.display()
                )));
            }
            let guest_path = if rel.as_os_str().is_empty() {
                GUEST_WORKSPACE_ROOT.to_string()
            } else {
                format!("{GUEST_WORKSPACE_ROOT}/{}", rel.to_string_lossy())
            };
            return Ok(GrantOutcome {
                guest_path,
                access: MountAccess::Rw,
                is_file_snapshot: false,
                needs_vz_update: false,
                base_generation: self.generation,
                next_generation: self.generation,
            });
        }
        self.stage_live_directory_validated(&canon, id, access, custom_alias)
    }

    fn map_inside_workspace(
        &self,
        expanded: &Path,
        expect_dir: Option<bool>,
        requested_dir_access: Option<MountAccess>,
    ) -> Result<Option<String>, BerthError> {
        let ws_clean = strip_macos_data_volume(&self.workspace.host_root)
            .unwrap_or_else(|| self.workspace.host_root.clone());

        // Walk EVERY component incrementally (resolving symlinks up to 40 hops) and track
        // whether resolution EVER entered `/workspace`. If any subsequent symlink or step
        // transitions from inside `/workspace` to outside `/workspace`, reject immediately
        // regardless of alternate prefix spellings (`/var` vs `/private/var`, symlinked
        // parents, or multi-hop intermediate links)!
        let mut entered_workspace = false;
        let mut resolved = PathBuf::new();
        let mut remaining: std::collections::VecDeque<std::ffi::OsString> = expanded
            .components()
            .filter_map(|c| match c {
                Component::RootDir => {
                    resolved = PathBuf::from("/");
                    None
                }
                Component::Normal(seg) => Some(seg.to_os_string()),
                Component::CurDir => None,
                Component::ParentDir => Some(std::ffi::OsString::from("..")),
                Component::Prefix(p) => {
                    resolved.push(p.as_os_str());
                    None
                }
            })
            .collect();
        let mut symlink_hops = 0usize;
        let mut missing_tail = false;
        // Track remaining components belonging to an in-flight symlink expansion so an
        // absolute symlink pointing BACK into `/workspace` (e.g. `/workspace/a -> /workspace/b`)
        // is not falsely rejected while stepping through `/` -> `/Users` -> `/workspace/b`!
        let mut symlink_expansion_remaining = 0usize;

        while let Some(seg) = remaining.pop_front() {
            if seg == ".." {
                resolved.pop();
            } else {
                resolved.push(&seg);
            }
            if symlink_expansion_remaining > 0 {
                symlink_expansion_remaining -= 1;
            }
            if !missing_tail {
                match fs::symlink_metadata(&resolved) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        symlink_hops += 1;
                        if symlink_hops > 40 {
                            return Err(BerthError::InvalidArgument(format!(
                                "too many symlink hops resolving `{}`",
                                expanded.display()
                            )));
                        }
                        let target = fs::read_link(&resolved).map_err(|e| {
                            BerthError::InvalidArgument(format!(
                                "cannot read symlink `{}`: {e}",
                                resolved.display()
                            ))
                        })?;
                        if target.is_absolute() {
                            resolved = PathBuf::from("/");
                        } else {
                            resolved.pop();
                        }
                        let target_segs: Vec<std::ffi::OsString> = target
                            .components()
                            .filter_map(|c| match c {
                                Component::Normal(s) => Some(s.to_os_string()),
                                Component::ParentDir => Some(std::ffi::OsString::from("..")),
                                _ => None,
                            })
                            .collect();
                        symlink_expansion_remaining += target_segs.len();
                        for ts in target_segs.into_iter().rev() {
                            remaining.push_front(ts);
                        }
                        continue;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        missing_tail = true;
                    }
                }
            }
            if symlink_expansion_remaining == 0 {
                let cur_clean =
                    strip_macos_data_volume(&resolved).unwrap_or_else(|| resolved.clone());
                let currently_inside = strip_prefix_os(&cur_clean, &ws_clean).is_ok();
                if currently_inside {
                    entered_workspace = true;
                } else if entered_workspace {
                    return Err(BerthError::InvalidArgument(format!(
                        "refusing symlink `{}` inside workspace that escapes outside /workspace",
                        expanded.display()
                    )));
                }
            }
        }

        let final_clean = strip_macos_data_volume(&resolved).unwrap_or_else(|| resolved.clone());
        let matched_rel = strip_prefix_os(&final_clean, &ws_clean).ok();
        if let Some(rel) = matched_rel {
            let meta_exists = !missing_tail && fs::symlink_metadata(&resolved).is_ok();
            if expect_dir.is_some() && !meta_exists {
                return Err(BerthError::InvalidArgument(format!(
                    "host path `{}` does not exist",
                    expanded.display()
                )));
            }
            if meta_exists {
                let canon = fs::canonicalize(&resolved).map_err(|e| {
                    BerthError::InvalidArgument(format!(
                        "cannot resolve workspace path `{}`: {e}",
                        expanded.display()
                    ))
                })?;
                if canon.strip_prefix(&self.workspace.host_root).is_err() {
                    return Err(BerthError::InvalidArgument(format!(
                        "refusing symlink `{}` inside workspace that escapes outside /workspace",
                        expanded.display()
                    )));
                }
                let meta = fs::metadata(&canon)?;
                if let Some(want_dir) = expect_dir {
                    if want_dir && !meta.is_dir() {
                        return Err(BerthError::InvalidArgument(format!(
                            "expected directory, got file `{}`",
                            canon.display()
                        )));
                    }
                    if !want_dir && !meta.is_file() {
                        return Err(BerthError::InvalidArgument(format!(
                            "expected regular file, got directory `{}`",
                            canon.display()
                        )));
                    }
                }
                if meta.is_dir() && requested_dir_access == Some(MountAccess::Ro) {
                    return Err(BerthError::InvalidArgument(format!(
                        "refusing read-only mount `{}` inside writable /workspace",
                        canon.display()
                    )));
                }
                let canon_rel = canon
                    .strip_prefix(&self.workspace.host_root)
                    .unwrap_or(rel.as_path());
                let guest_path = if canon_rel.as_os_str().is_empty() {
                    GUEST_WORKSPACE_ROOT.to_string()
                } else {
                    format!("{GUEST_WORKSPACE_ROOT}/{}", canon_rel.to_string_lossy())
                };
                return Ok(Some(guest_path));
            }
            let guest_path = if rel.as_os_str().is_empty() {
                GUEST_WORKSPACE_ROOT.to_string()
            } else {
                format!("{GUEST_WORKSPACE_ROOT}/{}", rel.to_string_lossy())
            };
            return Ok(Some(guest_path));
        }
        Ok(None)
    }

    fn validate_file_for_snapshot(
        &self,
        canon: &Path,
        expected_id: FileIdentity,
    ) -> Result<(File, FileIdentity), BerthError> {
        let src = open_regular_nofollow(canon)?;
        let fmeta = src.metadata()?;
        if !fmeta.is_file() {
            return Err(BerthError::InvalidArgument(format!(
                "refusing non-regular file `{}`",
                canon.display()
            )));
        }
        let open_id = FileIdentity::from_path_and_metadata(canon, &fmeta);
        if open_id != expected_id {
            return Err(BerthError::InvalidArgument(format!(
                "file `{}` changed during authorization (TOCTOU rejected)",
                canon.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fmeta.nlink() > 1 {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing multiply-linked external file `{}` (nlink={})",
                    canon.display(),
                    fmeta.nlink()
                )));
            }
        }
        if fmeta.len() > MAX_SNAPSHOT_FILE_BYTES {
            return Err(BerthError::InvalidArgument(format!(
                "file `{}` exceeds snapshot limit ({} > {} bytes)",
                canon.display(),
                fmeta.len(),
                MAX_SNAPSHOT_FILE_BYTES
            )));
        }
        Ok((src, open_id))
    }

    /// Stages a validated single file into host-only `staging_work_dir` (NEVER visible to guest
    /// until renamed into `staging_dir` on publish/commit). Returns `None` if already cached.
    fn stage_file_into_work_dir(
        &self,
        canon: &Path,
        expected_id: FileIdentity,
        seq: usize,
        generation: u64,
    ) -> Result<Result<PendingFilePublish, String>, BerthError> {
        let (mut src, open_id) = self.validate_file_for_snapshot(canon, expected_id)?;
        if let Some(&idx) = self.file_by_identity.get(&open_id) {
            return Ok(Err(self.file_snapshots[idx].guest_path.clone()));
        }

        let base_name = canon
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file");
        let alias = format!("f{seq:04}-{}", sanitize_alias_filename(base_name));
        let staged_path = self.staging_dir.join(&alias);
        let tmp_path = self
            .staging_work_dir
            .join(format!(".{alias}-{}.tmp", uuid::Uuid::new_v4().simple()));
        struct TempCleanup(Option<PathBuf>);
        impl Drop for TempCleanup {
            fn drop(&mut self) {
                if let Some(p) = self.0.take() {
                    let _ = fs::remove_file(p);
                }
            }
        }
        let mut cleanup = TempCleanup(Some(tmp_path.clone()));

        let mut dst = File::create(&tmp_path)?;
        let mut total: u64 = 0;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_SNAPSHOT_FILE_BYTES {
                drop(dst);
                return Err(BerthError::InvalidArgument(format!(
                    "file `{}` grew beyond snapshot limit during copy",
                    canon.display()
                )));
            }
            dst.write_all(&buf[..n])?;
        }
        dst.sync_all()?;
        drop(dst);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444));
        }
        cleanup.0 = None;
        let guest_path = format!("{GUEST_EXT_ROOT}/{GUEST_FILES_SUBDIR}/{alias}");
        Ok(Ok(PendingFilePublish {
            alias,
            source_identity: open_id,
            tmp_path,
            staged_path,
            guest_path,
            generation,
        }))
    }

    fn grant_file_snapshot_validated(
        &mut self,
        canon: &Path,
        expected_id: FileIdentity,
    ) -> Result<GrantOutcome, BerthError> {
        let seq = self.file_snapshots.len() + 1;
        match self.stage_file_into_work_dir(canon, expected_id, seq, self.generation)? {
            Err(existing_guest) => Ok(GrantOutcome {
                guest_path: existing_guest,
                access: MountAccess::Ro,
                is_file_snapshot: true,
                needs_vz_update: false,
                base_generation: self.generation,
                next_generation: self.generation,
            }),
            Ok(pf) => {
                if let Err(err) = fs::rename(&pf.tmp_path, &pf.staged_path) {
                    let _ = fs::remove_file(&pf.tmp_path);
                    return Err(err.into());
                }
                let guest_path = pf.guest_path.clone();
                let idx = self.file_snapshots.len();
                self.file_snapshots.push(FileSnapshotGrant {
                    alias: pf.alias,
                    source_identity: pf.source_identity,
                    staged_path: pf.staged_path,
                    guest_path: pf.guest_path,
                    generation: pf.generation,
                });
                self.file_by_identity.insert(pf.source_identity, idx);
                Ok(GrantOutcome {
                    guest_path,
                    access: MountAccess::Ro,
                    is_file_snapshot: true,
                    needs_vz_update: false,
                    base_generation: self.generation,
                    next_generation: self.generation,
                })
            }
        }
    }

    fn check_live_dir_against_existing(
        &self,
        canon: &Path,
        id: FileIdentity,
        access: MountAccess,
    ) -> Result<Option<String>, BerthError> {
        // Treat `/workspace` itself as an existing RW grant in BOTH directions by BOTH path
        // prefix AND ancestor `(st_dev, st_ino)` so a bind/alternate-mount path to the same
        // parent inode of `/workspace` can NEVER evade the RO-parent rejection!
        let ws_ancestor_id_hit = {
            #[cfg(unix)]
            {
                self.workspace.host_root.ancestors().any(|anc| {
                    fs::metadata(anc)
                        .map(|m| FileIdentity::from_metadata(&m) == id)
                        .unwrap_or(false)
                }) || canon.ancestors().any(|anc| {
                    fs::metadata(anc)
                        .map(|m| FileIdentity::from_metadata(&m) == self.workspace.host_root_id)
                        .unwrap_or(false)
                })
            }
            #[cfg(not(unix))]
            {
                false
            }
        };
        if (self.workspace.host_root.strip_prefix(canon).is_ok() || ws_ancestor_id_hit)
            && access == MountAccess::Ro
        {
            return Err(BerthError::InvalidArgument(format!(
                "refusing read-only mount `{}` because it overlaps writable /workspace (`{}`)",
                canon.display(),
                self.workspace.host_root.display()
            )));
        }

        // Exact same directory already granted? Reject ANY conflicting permission (RO->RW OR RW->RO)!
        if let Some(&idx) = self.live_by_identity.get(&id) {
            let existing = &self.live_dirs[idx];
            if existing.access != access {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing conflicting {} grant on already-granted {} directory `{}`",
                    access.as_str(),
                    existing.access.as_str(),
                    canon.display()
                )));
            }
            return Ok(Some(format!("{GUEST_EXT_ROOT}/{}", existing.alias)));
        }

        // Check parent/child overlap against ALL existing committed grants (both directions!).
        for existing in &self.live_dirs {
            if let Ok(rel) = canon.strip_prefix(&existing.host_path) {
                if existing.access != access {
                    return Err(BerthError::InvalidArgument(format!(
                        "refusing conflicting {} grant `{}` overlapping existing {} grant `{}`",
                        access.as_str(),
                        canon.display(),
                        existing.access.as_str(),
                        existing.host_path.display()
                    )));
                }
                let guest_path = if rel.as_os_str().is_empty() {
                    format!("{GUEST_EXT_ROOT}/{}", existing.alias)
                } else {
                    format!("{GUEST_EXT_ROOT}/{}/{}", existing.alias, rel.to_string_lossy())
                };
                return Ok(Some(guest_path));
            }
            if existing.host_path.strip_prefix(canon).is_ok() && existing.access != access {
                return Err(BerthError::InvalidArgument(format!(
                    "refusing overlapping directory grant `{}` ({}) conflicting with existing child `{}` ({})",
                    canon.display(),
                    access.as_str(),
                    existing.host_path.display(),
                    existing.access.as_str()
                )));
            }
        }
        Ok(None)
    }

    fn stage_live_directory_validated(
        &mut self,
        canon: &Path,
        id: FileIdentity,
        access: MountAccess,
        custom_alias: Option<&str>,
    ) -> Result<GrantOutcome, BerthError> {
        if let Some(existing_guest) = self.check_live_dir_against_existing(canon, id, access)? {
            return Ok(GrantOutcome {
                guest_path: existing_guest,
                access,
                is_file_snapshot: false,
                needs_vz_update: false,
                base_generation: self.generation,
                next_generation: self.generation,
            });
        }

        #[cfg(unix)]
        let pinned_fd = open_directory_nofollow_verified(canon, id)?;

        let alias = if let Some(raw_alias) = custom_alias {
            let clean = validate_custom_alias(raw_alias)?;
            if self.alias_in_use(&clean) {
                return Err(BerthError::InvalidArgument(format!(
                    "mount alias `{clean}` is already in use by another directory"
                )));
            }
            clean
        } else {
            let base_name = canon
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("dir");
            let slug = sanitize_alias_slug(base_name);
            let mut seq = self.live_dirs.len() + 1;
            loop {
                let cand = format!("d{seq:04}-{slug}");
                if !self.alias_in_use(&cand) {
                    break cand;
                }
                seq += 1;
            }
        };

        let base_generation = self.generation;
        let next_generation = base_generation + 1;
        let grant = LiveDirGrant {
            alias: alias.clone(),
            host_path: canon.to_path_buf(),
            access,
            generation: next_generation,
            identity: id,
        };
        self.pending_dirs = Some(PendingDirBatch {
            next_generation,
            grants: vec![(grant, id)],
            #[cfg(unix)]
            pinned_fds: vec![(alias.clone(), pinned_fd)],
            pending_files: Vec::new(),
        });

        Ok(GrantOutcome {
            guest_path: format!("{GUEST_EXT_ROOT}/{alias}"),
            access,
            is_file_snapshot: false,
            needs_vz_update: true,
            base_generation,
            next_generation,
        })
    }

    fn alias_in_use(&self, alias: &str) -> bool {
        if alias.eq_ignore_ascii_case(GUEST_FILES_SUBDIR) {
            return true;
        }
        if self
            .live_dirs
            .iter()
            .any(|g| g.alias.eq_ignore_ascii_case(alias))
        {
            return true;
        }
        if let Some(pending) = &self.pending_dirs {
            if pending
                .grants
                .iter()
                .any(|(g, _)| g.alias.eq_ignore_ascii_case(alias))
            {
                return true;
            }
        }
        false
    }

    /// Rewrites documented `--add-dir <PATH>` / `--add-dir=<PATH>` startup CLI flags
    /// for `claude`, `codex`, and `agy` into RO guest grants (`/workspace/...` or `/mnt/ext/...`).
    /// Stops option scanning at a bare `--` separator so prompt text is preserved untouched.
    /// Fails closed on a trailing `--add-dir` missing its directory argument.
    pub fn rewrite_startup_add_dirs(
        &mut self,
        agent: &str,
        agent_args: &[String],
    ) -> Result<Vec<String>, BerthError> {
        if !matches!(agent, "claude" | "codex" | "agy") {
            return Ok(agent_args.to_vec());
        }
        let mut out = Vec::with_capacity(agent_args.len());
        let mut i = 0;
        let mut stop_opts = false;
        while i < agent_args.len() {
            let arg = &agent_args[i];
            if stop_opts {
                out.push(arg.clone());
                i += 1;
                continue;
            }
            if arg == "--" {
                stop_opts = true;
                out.push(arg.clone());
                i += 1;
                continue;
            }
            if arg == "--add-dir" {
                if i + 1 >= agent_args.len() {
                    return Err(BerthError::InvalidArgument(
                        "`--add-dir` requires a directory path argument".into(),
                    ));
                }
                let raw = &agent_args[i + 1];
                let grant = self.grant_directory(raw, MountAccess::Ro)?;
                out.push("--add-dir".into());
                out.push(grant.guest_path);
                i += 2;
                continue;
            }
            if let Some(raw) = arg.strip_prefix("--add-dir=") {
                if raw.trim().is_empty() {
                    return Err(BerthError::InvalidArgument(
                        "`--add-dir=` requires a non-empty directory path argument".into(),
                    ));
                }
                let grant = self.grant_directory(raw, MountAccess::Ro)?;
                out.push(format!("--add-dir={}", grant.guest_path));
                i += 1;
                continue;
            }
            out.push(arg.clone());
            i += 1;
        }
        Ok(out)
    }

    /// Atomic host-paste rewriter (convenience wrapper that immediately commits staged dirs).
    pub fn rewrite_host_paste(&mut self, pasted: &str) -> PasteRewriteOutcome {
        let outcome = self.stage_host_paste(pasted);
        if let PasteRewriteOutcome::Rewritten {
            needs_vz_update: true,
            next_generation,
            ..
        } = &outcome
        {
            if let Err(e) = self.commit_pending(*next_generation) {
                self.abort_pending();
                return PasteRewriteOutcome::Blocked {
                    reason: e.to_string(),
                };
            }
        }
        outcome
    }

    /// Two-phase atomic host-side bracketed paste / Finder drag-and-drop processor:
    /// - Supports standalone drops, quoted paths, Windows `C:\...` drive paths on WSL2,
    ///   and mixed prose/multiline pastes (preserving surrounding text verbatim).
    /// - Phase 1 validates EVERY detected host-path span strictly (syntax, quote matching,
    ///   workspace escape, sensitive guard, existing live mounts, file `nlink==1`/size,
    ///   existing & intra-batch dir conflicts) with ZERO filesystem writes and ZERO state mutations.
    /// - Phase 2 publishes single-file snapshots atomically (with rollback on any I/O error)
    ///   and stages any new directory grants in `pending_dirs` awaiting `berth-vz` commit!
    pub fn stage_host_paste(&mut self, pasted: &str) -> PasteRewriteOutcome {
        self.stage_host_paste_with_options(pasted, true)
    }

    fn stage_host_paste_with_options(
        &mut self,
        pasted: &str,
        allow_new_live_dirs: bool,
    ) -> PasteRewriteOutcome {
        if self.pending_dirs.is_some() {
            return PasteRewriteOutcome::Blocked {
                reason: "previous directory mount update is still uncommitted".into(),
            };
        }
        if pasted.trim().is_empty() {
            return PasteRewriteOutcome::Unchanged;
        }
        let spans = match self.scan_host_path_spans(pasted) {
            Ok(s) => s,
            Err(err) => {
                return PasteRewriteOutcome::Blocked {
                    reason: err.to_string(),
                };
            }
        };
        if spans.is_empty() {
            return PasteRewriteOutcome::Unchanged;
        }

        // Phase 1: Validate EVERY span with ZERO mutation!
        enum PlannedSpanKind {
            Workspace(String),
            ExistingLive { guest: String, access: MountAccess },
            File { canon: PathBuf, id: FileIdentity },
            NewDir { alias: String },
        }
        struct PlannedSpan {
            start: usize,
            end: usize,
            kind: PlannedSpanKind,
        }

        let mut planned = Vec::with_capacity(spans.len());
        let mut batch_new_dirs: Vec<(PathBuf, FileIdentity, String)> = Vec::new();
        let next_gen_if_dirs = self.generation + 1;

        for span in &spans {
            let expanded = match self.guard.parse_and_expand_host_input(&span.raw) {
                Ok(p) => p,
                Err(e) => return PasteRewriteOutcome::Blocked { reason: e.to_string() },
            };
            match self.map_inside_workspace(&expanded, None, None) {
                Ok(Some(ws_guest)) => {
                    planned.push(PlannedSpan {
                        start: span.start,
                        end: span.end,
                        kind: PlannedSpanKind::Workspace(ws_guest),
                    });
                    continue;
                }
                Ok(None) => {}
                Err(e) => return PasteRewriteOutcome::Blocked { reason: e.to_string() },
            }

            let (canon, id, meta) = match self.guard.validate_existing_path(&expanded, None, false) {
                Ok(v) => v,
                Err(e) => return PasteRewriteOutcome::Blocked { reason: e.to_string() },
            };
            if let Ok(rel) = canon.strip_prefix(&self.workspace.host_root) {
                let ws_guest = if rel.as_os_str().is_empty() {
                    GUEST_WORKSPACE_ROOT.to_string()
                } else {
                    format!("{GUEST_WORKSPACE_ROOT}/{}", rel.to_string_lossy())
                };
                planned.push(PlannedSpan {
                    start: span.start,
                    end: span.end,
                    kind: PlannedSpanKind::Workspace(ws_guest),
                });
                continue;
            }

            // Check existing live `/mnt/ext/<alias>` mounts BEFORE single-file snapshotting
            // so files/dirs inside already-mounted external folders resolve live with zero copy!
            if let Some((live_guest, live_access)) = self.map_inside_existing_live_dir(&canon) {
                planned.push(PlannedSpan {
                    start: span.start,
                    end: span.end,
                    kind: PlannedSpanKind::ExistingLive {
                        guest: live_guest,
                        access: live_access,
                    },
                });
                continue;
            }

            if meta.is_file() {
                if let Some(name) = canon.file_name().and_then(|n| n.to_str()) {
                    if is_sensitive_filename(name) {
                        return PasteRewriteOutcome::Blocked {
                            reason: format!(
                                "refusing sensitive file `{name}` for external attachment"
                            ),
                        };
                    }
                }
                if let Err(e) = self.validate_file_for_snapshot(&canon, id) {
                    return PasteRewriteOutcome::Blocked { reason: e.to_string() };
                }
                planned.push(PlannedSpan {
                    start: span.start,
                    end: span.end,
                    kind: PlannedSpanKind::File { canon, id },
                });
            } else {
                if !allow_new_live_dirs {
                    return PasteRewriteOutcome::Blocked {
                        reason: format!(
                            "directory `{}` is not mounted in this running Linux/WSL sandbox; press Ctrl+] to save it to persistent mounts, or run: bh mount add \"{}\" --ro (or --rw)",
                            canon.display(),
                            canon.display()
                        ),
                    };
                }
                match self.check_live_dir_against_existing(&canon, id, MountAccess::Ro) {
                    Ok(Some(existing_guest)) => {
                        planned.push(PlannedSpan {
                            start: span.start,
                            end: span.end,
                            kind: PlannedSpanKind::ExistingLive {
                                guest: existing_guest,
                                access: MountAccess::Ro,
                            },
                        });
                    }
                    Ok(None) => {
                        // Reuse if already planned in this same batch (exact or child).
                        let mut reused: Option<String> = None;
                        for (b_path, b_id, b_alias) in &batch_new_dirs {
                            if *b_id == id {
                                reused = Some(format!("{GUEST_EXT_ROOT}/{b_alias}"));
                                break;
                            }
                            if let Ok(rel) = canon.strip_prefix(b_path) {
                                reused = Some(format!(
                                    "{GUEST_EXT_ROOT}/{b_alias}/{}",
                                    rel.to_string_lossy()
                                ));
                                break;
                            }
                        }
                        if let Some(g) = reused {
                            planned.push(PlannedSpan {
                                start: span.start,
                                end: span.end,
                                kind: PlannedSpanKind::ExistingLive {
                                    guest: g,
                                    access: MountAccess::Ro,
                                },
                            });
                        } else {
                            let base_name = canon
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("dir");
                            let slug = sanitize_alias_slug(base_name);
                            let mut seq = self.live_dirs.len() + batch_new_dirs.len() + 1;
                            let alias = loop {
                                let cand = format!("d{seq:04}-{slug}");
                                let taken = self.alias_in_use(&cand)
                                    || batch_new_dirs
                                        .iter()
                                        .any(|(_, _, a)| a.eq_ignore_ascii_case(&cand));
                                if !taken {
                                    break cand;
                                }
                                seq += 1;
                            };
                            batch_new_dirs.push((canon.clone(), id, alias.clone()));
                            planned.push(PlannedSpan {
                                start: span.start,
                                end: span.end,
                                kind: PlannedSpanKind::NewDir { alias },
                            });
                        }
                    }
                    Err(e) => return PasteRewriteOutcome::Blocked { reason: e.to_string() },
                }
            }
        }

        // Phase 2: All spans passed validation!
        // Stage ALL newly copied files privately in `staging_work_dir` FIRST (ZERO visibility
        // in `exported/` while copying or while a mixed dir update awaits VZ commit!), and open
        // pinned `O_DIRECTORY | O_NOFOLLOW` fds for every new directory grant.
        let start_gen = self.generation;
        let has_new_dirs = !batch_new_dirs.is_empty();
        let target_gen = if has_new_dirs { next_gen_if_dirs } else { start_gen };
        let mut staged_files: Vec<PendingFilePublish> = Vec::new();
        let mut staged_file_by_id: HashMap<FileIdentity, String> = HashMap::new();
        let mut replacements: Vec<(usize, usize, String)> = Vec::with_capacity(planned.len());
        let mut notices = Vec::new();

        let cleanup_staged_files = |files: &[PendingFilePublish]| {
            for pf in files {
                let _ = fs::remove_file(&pf.tmp_path);
            }
        };

        for item in planned {
            match item.kind {
                PlannedSpanKind::Workspace(g) => {
                    notices.push(format!("{g} [workspace]"));
                    replacements.push((item.start, item.end, shell_quote_if_needed(&g)));
                }
                PlannedSpanKind::ExistingLive { guest, access } => {
                    notices.push(format!("{guest} [mount ({})]", access.as_str()));
                    replacements.push((item.start, item.end, shell_quote_if_needed(&guest)));
                }
                PlannedSpanKind::NewDir { alias } => {
                    let g = format!("{GUEST_EXT_ROOT}/{alias}");
                    notices.push(format!("{g} [dir (ro)]"));
                    replacements.push((item.start, item.end, shell_quote_if_needed(&g)));
                }
                PlannedSpanKind::File { canon, id } => {
                    if let Some(existing_in_batch) = staged_file_by_id.get(&id) {
                        notices.push(format!("{existing_in_batch} [file snapshot (ro)]"));
                        replacements.push((
                            item.start,
                            item.end,
                            shell_quote_if_needed(existing_in_batch),
                        ));
                        continue;
                    }
                    let seq = self.file_snapshots.len() + staged_files.len() + 1;
                    match self.stage_file_into_work_dir(&canon, id, seq, target_gen) {
                        Ok(Err(existing_guest)) => {
                            notices.push(format!("{existing_guest} [file snapshot (ro)]"));
                            replacements.push((
                                item.start,
                                item.end,
                                shell_quote_if_needed(&existing_guest),
                            ));
                        }
                        Ok(Ok(pf)) => {
                            let g = pf.guest_path.clone();
                            staged_file_by_id.insert(pf.source_identity, g.clone());
                            staged_files.push(pf);
                            notices.push(format!("{g} [file snapshot (ro)]"));
                            replacements.push((item.start, item.end, shell_quote_if_needed(&g)));
                        }
                        Err(err) => {
                            cleanup_staged_files(&staged_files);
                            return PasteRewriteOutcome::Blocked {
                                reason: err.to_string(),
                            };
                        }
                    }
                }
            }
        }

        let (needs_vz_update, next_generation) = if has_new_dirs {
            #[cfg(unix)]
            let mut pinned_fds = Vec::with_capacity(batch_new_dirs.len());
            #[cfg(unix)]
            for (host_path, id, alias) in &batch_new_dirs {
                match open_directory_nofollow_verified(host_path, *id) {
                    Ok(fd) => pinned_fds.push((alias.clone(), fd)),
                    Err(err) => {
                        cleanup_staged_files(&staged_files);
                        return PasteRewriteOutcome::Blocked {
                            reason: err.to_string(),
                        };
                    }
                }
            }
            let grants = batch_new_dirs
                .into_iter()
                .map(|(host_path, id, alias)| {
                    (
                        LiveDirGrant {
                            alias,
                            host_path,
                            access: MountAccess::Ro,
                            generation: next_gen_if_dirs,
                            identity: id,
                        },
                        id,
                    )
                })
                .collect();
            self.pending_dirs = Some(PendingDirBatch {
                next_generation: next_gen_if_dirs,
                grants,
                #[cfg(unix)]
                pinned_fds,
                pending_files: staged_files,
            });
            (true, next_gen_if_dirs)
        } else {
            // File-only batch: ALL copies succeeded privately in `work/`; now publish as a unit.
            let prev_len = self.file_snapshots.len();
            let mut published: Vec<(FileIdentity, PathBuf)> = Vec::new();
            for pf in staged_files {
                if let Err(err) = fs::rename(&pf.tmp_path, &pf.staged_path) {
                    let _ = fs::remove_file(&pf.tmp_path);
                    self.file_snapshots.truncate(prev_len);
                    for (fid, sp) in published {
                        self.file_by_identity.remove(&fid);
                        let _ = fs::remove_file(sp);
                    }
                    return PasteRewriteOutcome::Blocked {
                        reason: err.to_string(),
                    };
                }
                published.push((pf.source_identity, pf.staged_path.clone()));
                let idx = self.file_snapshots.len();
                self.file_snapshots.push(FileSnapshotGrant {
                    alias: pf.alias,
                    source_identity: pf.source_identity,
                    staged_path: pf.staged_path,
                    guest_path: pf.guest_path,
                    generation: pf.generation,
                });
                self.file_by_identity.insert(pf.source_identity, idx);
            }
            (false, start_gen)
        };

        // Reconstruct text preserving all surrounding prose, whitespace, and newlines verbatim!
        let mut rewritten = String::with_capacity(pasted.len());
        let mut cursor = 0usize;
        for (start, end, repl) in replacements {
            rewritten.push_str(&pasted[cursor..start]);
            rewritten.push_str(&repl);
            cursor = end;
        }
        rewritten.push_str(&pasted[cursor..]);

        PasteRewriteOutcome::Rewritten {
            text: rewritten,
            notices,
            needs_vz_update,
            base_generation: start_gen,
            next_generation,
        }
    }

    fn scan_host_path_spans(&self, input: &str) -> Result<Vec<ScannedPathSpan>, BerthError> {
        let mut spans = Vec::new();
        let bytes = input.as_bytes();
        let len = input.len();
        let mut i = 0usize;

        // Check standalone drive-relative path like `C:foo\bar` (only when whole paste is one token
        // so normal Rust/JSON prose like `x:i32` or `a:1` is never false-positived).
        let trimmed = input.trim();
        if !trimmed.is_empty()
            && !trimmed.chars().any(char::is_whitespace)
            && is_standalone_windows_drive_relative(trimmed)
        {
            let start = input.find(trimmed).unwrap_or(0);
            spans.push(ScannedPathSpan {
                start,
                end: start + trimmed.len(),
                raw: trimmed.to_string(),
            });
            return Ok(spans);
        }

        while i < len {
            let ch = input[i..].chars().next().unwrap();
            let at_boundary = is_path_start_boundary(input, i);

            if at_boundary && (ch == '"' || ch == '\'') {
                let quote = ch;
                let inner_start = i + 1;
                let inner_slice = &input[inner_start..];
                let win_literal_backslash =
                    quote == '"' && (is_windows_drive_prefix(inner_slice) || inner_slice.starts_with("\\\\"));
                let mut j = inner_start;
                let mut raw = String::new();
                let mut closed = false;
                while j < len {
                    let c = input[j..].chars().next().unwrap();
                    let clen = c.len_utf8();
                    if c == quote {
                        j += clen;
                        closed = true;
                        break;
                    }
                    if quote == '"' && !win_literal_backslash && c == '\\' {
                        if j + 1 >= len {
                            if self.looks_like_unclosed_host_path(inner_slice) {
                                return Err(BerthError::InvalidArgument(
                                    "dangling backslash escape inside double-quoted host path".into(),
                                ));
                            }
                            j += clen;
                            break;
                        }
                        let next_c = input[j + 1..].chars().next().unwrap();
                        raw.push(next_c);
                        j += 1 + next_c.len_utf8();
                    } else {
                        raw.push(c);
                        j += clen;
                    }
                }
                if !closed {
                    if self.looks_like_unclosed_host_path(inner_slice) {
                        return Err(BerthError::InvalidArgument(
                            "unmatched quote in host path paste".into(),
                        ));
                    }
                    i += ch.len_utf8();
                    continue;
                }
                if !raw.is_empty() && self.looks_like_host_path_candidate(&raw) {
                    spans.push(ScannedPathSpan {
                        start: i,
                        end: j,
                        raw,
                    });
                }
                i = j;
                continue;
            }

            // Unquoted Windows UNC / device path (`\\server\share`, `\\?\C:\...`, `\\.\pipe\...`).
            if at_boundary
                && input[i..].starts_with("\\\\")
                && i + 2 < len
                && !input[i + 2..].starts_with(|c: char| c.is_whitespace() || is_hard_path_delim(c))
            {
                let mut j = i + 2;
                while j < len {
                    let c = input[j..].chars().next().unwrap();
                    if c.is_whitespace() || is_hard_path_delim(c) {
                        break;
                    }
                    j += c.len_utf8();
                }
                spans.push(ScannedPathSpan {
                    start: i,
                    end: j,
                    raw: input[i..j].to_string(),
                });
                i = j;
                continue;
            }

            // Unquoted Windows drive-rooted path (`C:\...`, `D:/...`).
            if at_boundary && is_windows_drive_prefix(&input[i..]) {
                let (end, raw) = self.scan_unquoted_windows_path(input, i);
                spans.push(ScannedPathSpan { start: i, end, raw });
                i = end;
                continue;
            }

            // Unquoted Unix absolute path (`/foo/bar`) or tilde path (`~/...` or standalone `~`).
            if at_boundary
                && ((ch == '/' && (i + 1 >= len || bytes[i + 1] != b'/'))
                    || (ch == '~'
                        && (i + 1 >= len
                            || bytes[i + 1] == b'/'
                            || input[i + 1..].starts_with(|c: char| c.is_whitespace()))))
            {
                let mut j = i;
                let mut raw = String::new();
                while j < len {
                    let c = input[j..].chars().next().unwrap();
                    let clen = c.len_utf8();
                    if c == '\\' {
                        let next_idx = j + clen;
                        if next_idx >= len {
                            if self.looks_like_host_path_candidate(&raw)
                                || self.looks_like_unclosed_host_path(&input[i..])
                            {
                                return Err(BerthError::InvalidArgument(
                                    "dangling trailing backslash in host path paste".into(),
                                ));
                            }
                            break;
                        }
                        let next_c = input[next_idx..].chars().next().unwrap();
                        if next_c == '\n' || next_c == '\r' {
                            break;
                        }
                        raw.push(next_c);
                        j = next_idx + next_c.len_utf8();
                    } else if c.is_whitespace() || is_hard_path_delim(c) {
                        break;
                    } else {
                        raw.push(c);
                        j += clen;
                    }
                }
                let (trimmed_end, trimmed_raw) = trim_unix_span_suffix(input, i, j, raw);
                if !trimmed_raw.is_empty() && self.looks_like_host_path_candidate(&trimmed_raw) {
                    spans.push(ScannedPathSpan {
                        start: i,
                        end: trimmed_end,
                        raw: trimmed_raw,
                    });
                }
                i = j.max(i + ch.len_utf8());
                continue;
            }

            i += ch.len_utf8();
        }

        Ok(spans)
    }

    fn scan_unquoted_windows_path(&self, input: &str, start: usize) -> (usize, String) {
        let len = input.len();
        let mut limit = start;
        let mut cand_ends: Vec<usize> = Vec::new();
        let mut first_ws_end: Option<usize> = None;
        let mut prev_was_ascii_path_char = false;

        while limit < len {
            let c = input[limit..].chars().next().unwrap();
            if matches!(c, '\r' | '\n' | '"' | '\'') || is_hard_path_delim(c) {
                break;
            }
            if c.is_whitespace() {
                if first_ws_end.is_none() {
                    first_ws_end = Some(limit);
                }
                if cand_ends.len() < 12 && cand_ends.last().copied() != Some(limit) {
                    cand_ends.push(limit);
                }
                prev_was_ascii_path_char = false;
            } else {
                // Allow matching `C:\Users\me\img.png帮我看` (ASCII filename immediately followed
                // by CJK prose with no space) while keeping `C:\Users\me\截图.png` intact!
                if prev_was_ascii_path_char
                    && is_cjk_ideograph(c)
                    && cand_ends.len() < 12
                    && cand_ends.last().copied() != Some(limit)
                {
                    cand_ends.push(limit);
                }
                prev_was_ascii_path_char = c.is_ascii() && !c.is_whitespace();
            }
            limit += c.len_utf8();
        }
        if limit > start && cand_ends.last().copied() != Some(limit) {
            cand_ends.push(limit);
        }

        // Probe longest -> shortest candidate prefixes against the actual host filesystem so
        // unquoted Windows paths containing spaces (e.g. `C:\Users\me\My Docs\shot.png 帮我看`)
        // match cleanly without swallowing trailing prose!
        for &raw_end in cand_ends.iter().rev() {
            let mut end = raw_end;
            loop {
                let slice = &input[start..end];
                if let Ok(expanded) = self.guard.parse_and_expand_host_input_opts(slice, false) {
                    if fs::symlink_metadata(&expanded).is_ok() {
                        return (end, slice.to_string());
                    }
                }
                let Some(last) = slice.chars().next_back() else {
                    break;
                };
                if matches!(last, ',' | ';' | '.' | ')' | ']' | '}' | '!' | '?') {
                    end -= last.len_utf8();
                } else {
                    break;
                }
            }
        }

        // Nothing matched on disk (e.g., blocked `AppData` or nonexistent path): take the first
        // whitespace-delimited token (trimmed of trailing sentence punctuation) so security policy
        // still evaluates it fail-closed without eating the user's surrounding sentence.
        let mut fallback_end = first_ws_end.unwrap_or(limit);
        while fallback_end > start + 3 {
            let slice = &input[start..fallback_end];
            let Some(last) = slice.chars().next_back() else {
                break;
            };
            if matches!(last, ',' | ';' | '.' | ')' | ']' | '}' | '!' | '?') {
                fallback_end -= last.len_utf8();
            } else {
                break;
            }
        }
        (fallback_end, input[start..fallback_end].to_string())
    }

    fn looks_like_unclosed_host_path(&self, rest: &str) -> bool {
        let ws_prefix = self.workspace.host_root.to_string_lossy();
        is_windows_drive_prefix(rest)
            || rest.starts_with("\\\\")
            || rest.starts_with("~/")
            || rest.starts_with("/Users/")
            || rest.starts_with("/users/")
            || rest.starts_with("/Volumes/")
            || rest.starts_with("/System/Volumes/Data")
            || rest.starts_with("/private/")
            || rest.starts_with("/home/")
            || rest.starts_with("/root/")
            || rest.starts_with("/mnt/")
            || rest.starts_with("/tmp/")
            || rest.starts_with("/var/")
            || rest.starts_with("/etc/")
            || (!ws_prefix.is_empty() && rest.starts_with(ws_prefix.as_ref()))
    }

    fn looks_like_host_path_candidate(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        // Neutral guest paths are already safe and must pass through untouched!
        if token == GUEST_WORKSPACE_ROOT
            || token.starts_with("/workspace/")
            || token == GUEST_EXT_ROOT
            || token.starts_with("/mnt/ext/")
        {
            return false;
        }
        if is_windows_drive_prefix(token) || token.starts_with("\\\\") {
            return true;
        }
        if token.starts_with("~/") || token == "~" {
            return true;
        }
        if matches!(
            token,
            "/Users"
                | "/users"
                | "/Volumes"
                | "/System/Volumes/Data"
                | "/System/Volumes/Data/Users"
                | "/home"
                | "/root"
                | "/mnt"
        ) || token.starts_with("/Users/")
            || token.starts_with("/users/")
            || token.starts_with("/Volumes/")
            || token.starts_with("/System/Volumes/Data/Users/")
            || token.starts_with("/root/")
        {
            return true;
        }
        let p = Path::new(token);
        if !p.is_absolute() {
            return false;
        }
        // WSL DrvFs paths (`/mnt/<drive>` or `/mnt/<drive>/...` or custom automount root).
        if self.guard.parse_wsl_drvfs_for_guard(p).is_some() {
            return true;
        }
        if self
            .guard
            .home_variants()
            .iter()
            .any(|hv| path_starts_with_os(p, hv))
        {
            return true;
        }
        if path_starts_with_os(p, &self.workspace.host_root) {
            return true;
        }
        if self
            .live_dirs
            .iter()
            .any(|g| path_starts_with_os(p, &g.host_path))
        {
            return true;
        }
        // Neutral guest home `/home/dev/...` (when host home is NOT `/home/dev`) should pass
        // through untouched so users can reference guest config paths like `/home/dev/.codex/config.toml`.
        if token == "/home/dev" || token.starts_with("/home/dev/") {
            return false;
        }
        // For `/home/<user>/...`, match if that user's home actually exists on this host (blocks
        // real sibling users while avoiding false positives on third-party CI stack traces like `/home/runner/...`).
        if let Some(rest) = token.strip_prefix("/home/") {
            if let Some(user) = rest.split('/').next().filter(|s| !s.is_empty()) {
                if Path::new("/home").join(user).exists() {
                    return true;
                }
            }
            return false;
        }
        // Ignore standard guest OS command/library paths and single-component slash commands (`/model`, `/clear`).
        if [
            "/usr/",
            "/bin/",
            "/sbin/",
            "/lib/",
            "/lib64/",
            "/dev/",
        ]
        .iter()
        .any(|pref| token.starts_with(pref))
        {
            return false;
        }
        // Any other multi-component absolute path (e.g. `/tmp/shot.png`, `/data/report.csv`,
        // `/etc/passwd`, `/opt/specs/api.md`) is treated as a host path if it exists on host!
        token[1..].contains('/') && fs::symlink_metadata(p).is_ok()
    }
}

#[derive(Debug, Clone)]
struct ScannedPathSpan {
    start: usize,
    end: usize,
    raw: String,
}

fn is_path_start_boundary(s: &str, byte_idx: usize) -> bool {
    if byte_idx == 0 {
        return true;
    }
    let Some(prev) = s[..byte_idx].chars().next_back() else {
        return true;
    };
    !(prev.is_ascii_alphanumeric() || matches!(prev, '_' | '.' | '/' | ':' | '\\'))
}

fn is_hard_path_delim(c: char) -> bool {
    matches!(
        c,
        '<' | '>'
            | '|'
            | '，'
            | '。'
            | '！'
            | '？'
            | '；'
            | '：'
            | '、'
            | '（'
            | '）'
            | '【'
            | '】'
            | '《'
            | '》'
            | '「'
            | '」'
            | '“'
            | '”'
            | '‘'
            | '’'
    )
}

fn is_cjk_ideograph(c: char) -> bool {
    let cp = c as u32;
    (0x2E80..=0x9FFF).contains(&cp) || (0xF900..=0xFAFF).contains(&cp)
}

fn is_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn is_standalone_windows_drive_relative(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3
        && b[0].is_ascii_uppercase()
        && b[1] == b':'
        && b[2] != b'\\'
        && b[2] != b'/'
        && (s.contains('\\') || s.contains('/'))
}

fn trim_unix_span_suffix(input: &str, start: usize, mut end: usize, mut raw: String) -> (usize, String) {
    // Preserve exact paths if they already exist on disk.
    if fs::symlink_metadata(Path::new(&raw)).is_ok() {
        return (end, raw);
    }
    // Strip trailing compiler/traceback `:line[:col]` suffix if the base path exists on disk.
    if let Some((base, suffix)) = split_trailing_line_col_suffix(&raw) {
        if !base.is_empty()
            && input[start..end].ends_with(suffix)
            && fs::symlink_metadata(Path::new(base)).is_ok()
        {
            end -= suffix.len();
            return (end, base.to_string());
        }
    }
    while end > start + 1 {
        let Some(last_raw) = raw.chars().next_back() else {
            break;
        };
        let Some(last_src) = input[start..end].chars().next_back() else {
            break;
        };
        if last_raw == last_src
            && matches!(last_raw, ')' | ']' | '}' | ',' | ';' | '.' | '!' | '?' | ':')
        {
            raw.pop();
            end -= last_src.len_utf8();
            if fs::symlink_metadata(Path::new(&raw)).is_ok() {
                break;
            }
        } else {
            break;
        }
    }
    (end, raw)
}

fn split_trailing_line_col_suffix(s: &str) -> Option<(&str, &str)> {
    let idx1 = s.rfind(':')?;
    let tail1 = &s[idx1 + 1..];
    if tail1.is_empty() || !tail1.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let before1 = &s[..idx1];
    if let Some(idx2) = before1.rfind(':') {
        let tail2 = &before1[idx2 + 1..];
        if !tail2.is_empty() && tail2.bytes().all(|b| b.is_ascii_digit()) {
            return Some((&s[..idx2], &s[idx2..]));
        }
    }
    Some((before1, &s[idx1..]))
}

/// Splits a macOS Finder drag-and-drop or Cmd+V paste line into individual unescaped paths.
/// Rejects unmatched quotes or trailing unescaped backslash so malformed pastes fail closed.
pub fn split_finder_paste_tokens(input: &str) -> Result<Vec<String>, BerthError> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                let Some(next) = chars.next() else {
                    return Err(BerthError::InvalidArgument(
                        "dangling backslash escape inside double-quoted host path".into(),
                    ));
                };
                cur.push(next);
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                has_token = true;
                let Some(next) = chars.next() else {
                    return Err(BerthError::InvalidArgument(
                        "dangling trailing backslash in host path paste".into(),
                    ));
                };
                cur.push(next);
            }
            w if w.is_ascii_whitespace() => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            other => {
                has_token = true;
                cur.push(other);
            }
        }
    }
    if in_single || in_double {
        return Err(BerthError::InvalidArgument(
            "unmatched quote in host path paste".into(),
        ));
    }
    if has_token {
        out.push(cur);
    }
    Ok(out)
}

pub fn shell_quote_if_needed(path: &str) -> String {
    if path.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.')
    }) {
        path.to_string()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Use exact platform ABI flags via `libc` (`O_NOFOLLOW | O_NONBLOCK` prevents both
        // symlink swap and FIFO blocking before `fstat()`).
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts.open(path)
}

#[cfg(unix)]
fn open_directory_nofollow_verified(
    canon: &Path,
    expected_id: FileIdentity,
) -> Result<File, BerthError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = OpenOptions::new();
    opts.read(true);
    opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    let fd = opts.open(canon).map_err(|e| {
        BerthError::InvalidArgument(format!(
            "failed to pin authorized directory `{}`: {e}",
            canon.display()
        ))
    })?;
    let fmeta = fd.metadata()?;
    if !fmeta.is_dir() {
        return Err(BerthError::InvalidArgument(format!(
            "authorized target `{}` is no longer a directory",
            canon.display()
        )));
    }
    let open_id = FileIdentity::from_metadata(&fmeta);
    if open_id != expected_id {
        return Err(BerthError::InvalidArgument(format!(
            "directory `{}` changed during authorization (TOCTOU rejected)",
            canon.display()
        )));
    }
    Ok(fd)
}

fn parse_wsl_drvfs_path(p: &Path) -> Option<(char, PathBuf)> {
    let mut comps = p.components();
    if comps.next()? != Component::RootDir {
        return None;
    }
    if comps.next()?.as_os_str() != "mnt" {
        return None;
    }
    let drive_str = comps.next()?.as_os_str().to_str()?;
    if drive_str.len() != 1 {
        return None;
    }
    let ch = drive_str.chars().next()?;
    if !ch.is_ascii_alphabetic() {
        return None;
    }
    let mut rest = PathBuf::new();
    for c in comps {
        rest.push(c.as_os_str());
    }
    Some((ch.to_ascii_lowercase(), rest))
}

fn parse_windows_userprofile_path(raw: &str) -> Option<(char, String)> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 4
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = trimmed[3..].replace('\\', "/");
        let mut parts = rest.split('/').filter(|s| !s.is_empty());
        if let (Some(first), Some(user), None) = (parts.next(), parts.next(), parts.next()) {
            if first.eq_ignore_ascii_case("Users")
                && !user.is_empty()
                && user != "."
                && user != ".."
                && !matches!(
                    user.to_ascii_lowercase().as_str(),
                    "public" | "default" | "default user" | "all users"
                )
            {
                return Some((drive, user.to_string()));
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn query_wsl_active_windows_profile() -> Option<(char, String)> {
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;

    static CACHED: OnceLock<Option<(char, String)>> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            // Only invoke Windows interop when running inside WSL2 (never on pure Linux).
            let is_wsl = std::env::var_os("WSL_INTEROP").is_some()
                || Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists()
                || fs::read_to_string("/proc/version")
                    .map(|v| v.to_ascii_lowercase().contains("microsoft"))
                    .unwrap_or(false);
            if !is_wsl {
                return None;
            }
            let cmd_exe = [
                "/mnt/c/Windows/System32/cmd.exe",
                "/mnt/c/WINDOWS/system32/cmd.exe",
            ]
            .into_iter()
            .find(|p| Path::new(p).is_file())?;
            let mut cmd = Command::new(cmd_exe);
            cmd.args(["/d", "/c", "echo %USERPROFILE%"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            if Path::new("/mnt/c").is_dir() {
                cmd.current_dir("/mnt/c");
            }
            let out = cmd.output().ok()?;
            if !out.status.success() {
                return None;
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let Some(profile) = parse_windows_userprofile_path(line) {
                    return Some(profile);
                }
            }
            None
        })
        .clone()
}

fn detect_active_wsl_windows_profile(real_home: &Path) -> Option<(char, String)> {
    // 1) Authoritative: host HOME itself resides on DrvFs `/mnt/<drive>/Users/<user>`
    if let Some((drive, rest)) = parse_wsl_drvfs_path(real_home) {
        let comps: Vec<_> = rest.components().collect();
        if comps.len() >= 2 && comps[0].as_os_str().eq_ignore_ascii_case("Users") {
            return Some((drive, comps[1].as_os_str().to_string_lossy().into_owned()));
        }
    }
    // 2) Authoritative Windows environment variable (`USERPROFILE=C:\Users\<user>`) when exposed.
    if let Ok(up) = std::env::var("USERPROFILE") {
        if let Some(profile) = parse_windows_userprofile_path(&up) {
            return Some(profile);
        }
    }
    // 3) WSL2 default shells (including SSH into WSL distros) do not propagate `USERPROFILE`
    //    into Linux env unless `WSLENV` is customized. Query Windows `cmd.exe` authoritatively
    //    (cached once per process) so projects under the active Windows user's `/mnt/c/Users/<me>/...`
    //    (e.g., OneDrive) work while other Windows profiles remain strictly fail-closed.
    #[cfg(target_os = "linux")]
    {
        if let Some(profile) = query_wsl_active_windows_profile() {
            return Some(profile);
        }
    }
    None
}

fn sanitize_alias_slug(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 28 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "dir".into()
    } else {
        trimmed
    }
}

fn sanitize_alias_filename(raw: &str) -> String {
    const MAX_LEN: usize = 48;
    // Preserve short extensions (e.g. `.png`, `.jpg`, `.pdf`, `.json`) when truncating long names
    // so AI CLIs still recognize file/image media types cleanly.
    let (raw_stem, raw_ext) = match raw.rfind('.') {
        Some(dot) if dot > 0 && dot + 1 < raw.len() => {
            let ext_part = &raw[dot + 1..];
            if ext_part.len() <= 12 && ext_part.bytes().all(|b| b.is_ascii_alphanumeric()) {
                (&raw[..dot], Some(ext_part))
            } else {
                (raw, None)
            }
        }
        _ => (raw, None),
    };
    let clean_part = |s: &str, max_len: usize| -> String {
        let mut out = String::new();
        for ch in s.chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                out.push(ch);
            } else if !out.ends_with('_') && !out.is_empty() {
                out.push('_');
            }
            if out.len() >= max_len {
                break;
            }
        }
        out.trim_matches(|c| c == '.' || c == '_').to_string()
    };
    if let Some(ext) = raw_ext {
        let stem_budget = MAX_LEN.saturating_sub(ext.len() + 1).max(1);
        let stem = clean_part(raw_stem, stem_budget);
        if stem.is_empty() {
            format!("file.{ext}")
        } else {
            format!("{stem}.{ext}")
        }
    } else {
        let cleaned = clean_part(raw, MAX_LEN);
        if cleaned.is_empty() {
            "file".into()
        } else {
            cleaned
        }
    }
}

/// Validates an explicit custom alias for `/mnt/ext/<alias>`.
pub fn validate_custom_alias(raw: &str) -> Result<String, BerthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BerthError::InvalidArgument(
            "mount alias must not be empty".into(),
        ));
    }
    if trimmed.len() > 48 {
        return Err(BerthError::InvalidArgument(format!(
            "mount alias `{trimmed}` exceeds 48-character limit"
        )));
    }
    if trimmed.eq_ignore_ascii_case(GUEST_FILES_SUBDIR) {
        return Err(BerthError::InvalidArgument(format!(
            "mount alias `{GUEST_FILES_SUBDIR}` is reserved for single-file snapshots"
        )));
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err(BerthError::InvalidArgument("mount alias must not be empty".into()));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(BerthError::InvalidArgument(format!(
            "mount alias `{trimmed}` must start with an ASCII letter or digit"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(BerthError::InvalidArgument(format!(
            "mount alias `{trimmed}` may only contain ASCII letters, digits, `-`, and `_`"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn detect_wsl_drive_mounts() -> BTreeMap<char, PathBuf> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = fs::read_to_string("/proc/mounts") {
            return parse_proc_mounts_wsl_drives(&raw);
        }
    }
    BTreeMap::new()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_mounts_wsl_drives(proc_mounts: &str) -> BTreeMap<char, PathBuf> {
    let mut out = BTreeMap::new();
    for line in proc_mounts.lines() {
        let mut fields = line.split_whitespace();
        let (Some(source), Some(mountpoint), Some(fstype), Some(options)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let is_drvfs = fstype == "drvfs"
            || (fstype == "9p" && options.split(',').any(|o| o.starts_with("aname=drvfs")));
        if !is_drvfs {
            continue;
        }
        let drive = extract_drvfs_drive_letter(source).or_else(|| {
            options.split(',').find_map(|opt| {
                opt.split(';').find_map(|sub| {
                    sub.strip_prefix("path=")
                        .and_then(extract_drvfs_drive_letter)
                })
            })
        });
        if let Some(d) = drive {
            let unescaped = unescape_proc_mounts_field(mountpoint);
            out.entry(d).or_insert_with(|| PathBuf::from(unescaped));
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn extract_drvfs_drive_letter(s: &str) -> Option<char> {
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some((b[0] as char).to_ascii_lowercase())
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn unescape_proc_mounts_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\134", "\\")
}

/// Returns the canonical path to Berth's persistent mounts config (`<config_dir>/mounts.json`).
pub fn saved_mounts_path(config_dir: &Path) -> PathBuf {
    config_dir.join("mounts.json")
}

fn acquire_saved_mounts_lock(config_dir: &Path) -> Result<File, BerthError> {
    fs::create_dir_all(config_dir)?;
    let lock_path = config_dir.join(".mounts.lock");
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

pub fn load_saved_mounts(config_dir: &Path) -> Result<SavedMountsConfig, BerthError> {
    let path = saved_mounts_path(config_dir);
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(SavedMountsConfig::default()),
        Err(e) => return Err(e.into()),
    };
    if raw.trim().is_empty() {
        return Ok(SavedMountsConfig::default());
    }
    serde_json::from_str::<SavedMountsConfig>(&raw).map_err(|e| {
        BerthError::InvalidArgument(format!(
            "failed to parse persistent mounts config `{}`: {e}",
            path.display()
        ))
    })
}

fn write_saved_mounts_locked(
    config_dir: &Path,
    cfg: &SavedMountsConfig,
) -> Result<(), BerthError> {
    let path = saved_mounts_path(config_dir);
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| BerthError::Io(e.to_string()))?;
    write_private_file_atomic(&path, &bytes)
}

fn derive_unique_saved_alias(
    canon: &Path,
    existing_aliases: &BTreeSet<String>,
) -> String {
    let base_name = canon
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dir");
    let mut slug = sanitize_alias_slug(base_name);
    if !slug.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        || slug.eq_ignore_ascii_case(GUEST_FILES_SUBDIR)
    {
        slug = format!("dir-{slug}");
    }
    if !existing_aliases.contains(&slug) {
        return slug;
    }
    for n in 2..1000 {
        let cand = format!("{slug}-{n}");
        if !existing_aliases.contains(&cand) {
            return cand;
        }
    }
    format!("{slug}-{}", uuid::Uuid::new_v4().simple())
}

/// Validates and persists an authorized host directory into `<config_dir>/mounts.json`
/// (workspace-scoped by default, or global when `workspace` is `None`).
pub fn add_saved_mount(
    config_dir: &Path,
    guard: &SensitivePathGuard,
    cwd: &Path,
    workspace: Option<&WorkspacePlan>,
    raw_path: &str,
    access: MountAccess,
    custom_alias: Option<&str>,
) -> Result<SavedMountEntry, BerthError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(BerthError::InvalidArgument(
            "mount directory path must not be empty".into(),
        ));
    }
    // Resolve relative CLI paths (e.g. `../shared-lib` or `./docs`) against `cwd` while
    // routing absolute, `~/...`, and Windows `C:\...` paths through `parse_and_expand_host_input`.
    let candidate = if trimmed.starts_with('/')
        || trimmed.starts_with('~')
        || trimmed.starts_with("\\\\")
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
        || trimmed.contains("://")
    {
        guard.parse_and_expand_host_input(trimmed)?
    } else {
        let joined = cwd.join(trimmed);
        fs::canonicalize(&joined).map_err(|e| {
            BerthError::InvalidArgument(format!(
                "host directory `{}` does not exist or cannot be accessed: {e}",
                joined.display()
            ))
        })?
    };

    let (canon, _id, _meta) = guard.validate_existing_path(&candidate, Some(true), false)?;
    let canon_str = canon
        .to_str()
        .ok_or_else(|| {
            BerthError::InvalidArgument(
                "non-UTF-8 host mount path is refused for persistent mounts".into(),
            )
        })?
        .to_string();

    if let Some(ws) = workspace {
        if canon.strip_prefix(&ws.host_root).is_ok() {
            return Err(BerthError::InvalidArgument(format!(
                "`{}` is already inside current /workspace (`{}`); no external mount needed",
                canon.display(),
                ws.host_root.display()
            )));
        }
        if ws.host_root.strip_prefix(&canon).is_ok() && access == MountAccess::Ro {
            return Err(BerthError::InvalidArgument(format!(
                "refusing read-only mount `{}` because it is a parent of writable /workspace (`{}`)",
                canon.display(),
                ws.host_root.display()
            )));
        }
    }

    let _lock = acquire_saved_mounts_lock(config_dir)?;
    let mut cfg = load_saved_mounts(config_dir)?;

    // Gather existing aliases in both global and target workspace to avoid collisions.
    let mut used_aliases: BTreeSet<String> = BTreeSet::new();
    let collect_aliases = |entries: &[SavedMountEntry], skip_path: &str, set: &mut BTreeSet<String>| {
        for e in entries {
            if e.host_path != skip_path {
                if let Some(a) = &e.alias {
                    set.insert(a.to_ascii_lowercase());
                }
            }
        }
    };
    collect_aliases(&cfg.global, &canon_str, &mut used_aliases);
    if let Some(ws) = workspace {
        if let Some(ws_cfg) = cfg.workspaces.get(&ws.workspace_id) {
            collect_aliases(&ws_cfg.mounts, &canon_str, &mut used_aliases);
        }
    }

    let target_list: &mut Vec<SavedMountEntry> = if let Some(ws) = workspace {
        let entry = cfg
            .workspaces
            .entry(ws.workspace_id.clone())
            .or_default();
        entry.host_workspace_root = Some(ws.host_root.to_string_lossy().into_owned());
        &mut entry.mounts
    } else {
        &mut cfg.global
    };

    let existing_idx = target_list.iter().position(|e| e.host_path == canon_str);
    let resolved_alias = match custom_alias {
        Some(raw_alias) => {
            let clean = validate_custom_alias(raw_alias)?;
            if used_aliases.contains(&clean) {
                return Err(BerthError::InvalidArgument(format!(
                    "mount alias `{clean}` is already in use"
                )));
            }
            clean
        }
        None => {
            if let Some(idx) = existing_idx {
                if let Some(prev) = &target_list[idx].alias {
                    prev.clone()
                } else {
                    derive_unique_saved_alias(&canon, &used_aliases)
                }
            } else {
                derive_unique_saved_alias(&canon, &used_aliases)
            }
        }
    };

    let saved = SavedMountEntry {
        host_path: canon_str,
        access,
        alias: Some(resolved_alias),
        added_at: Some(chrono::Utc::now().to_rfc3339()),
    };
    if let Some(idx) = existing_idx {
        target_list[idx] = saved.clone();
    } else {
        target_list.push(saved.clone());
    }
    write_saved_mounts_locked(config_dir, &cfg)?;
    Ok(saved)
}

/// Removes a persistent mount by alias or host path from global or current-workspace scope.
pub fn remove_saved_mount(
    config_dir: &Path,
    guard: &SensitivePathGuard,
    cwd: &Path,
    workspace_id: Option<&str>,
    target: &str,
) -> Result<SavedMountEntry, BerthError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(BerthError::InvalidArgument(
            "mount alias or path to remove must not be empty".into(),
        ));
    }
    let resolved_target_path = guard
        .parse_and_expand_host_input(trimmed)
        .ok()
        .map(|p| fs::canonicalize(&p).unwrap_or(p))
        .or_else(|| fs::canonicalize(cwd.join(trimmed)).ok())
        .map(|p| p.to_string_lossy().into_owned());

    let _lock = acquire_saved_mounts_lock(config_dir)?;
    let mut cfg = load_saved_mounts(config_dir)?;

    let matches_entry = |e: &SavedMountEntry| -> bool {
        if e.alias
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case(trimmed))
        {
            return true;
        }
        if e.host_path == trimmed {
            return true;
        }
        if let Some(rp) = &resolved_target_path {
            if e.host_path == *rp {
                return true;
            }
        }
        false
    };

    let removed = if let Some(ws_id) = workspace_id {
        let Some(ws_cfg) = cfg.workspaces.get_mut(ws_id) else {
            return Err(BerthError::InvalidArgument(format!(
                "no workspace mount matching `{trimmed}` found"
            )));
        };
        let Some(pos) = ws_cfg.mounts.iter().position(matches_entry) else {
            return Err(BerthError::InvalidArgument(format!(
                "no workspace mount matching `{trimmed}` found"
            )));
        };
        let item = ws_cfg.mounts.remove(pos);
        if ws_cfg.mounts.is_empty() {
            cfg.workspaces.remove(ws_id);
        }
        item
    } else {
        let Some(pos) = cfg.global.iter().position(matches_entry) else {
            return Err(BerthError::InvalidArgument(format!(
                "no global mount matching `{trimmed}` found"
            )));
        };
        cfg.global.remove(pos)
    };

    write_saved_mounts_locked(config_dir, &cfg)?;
    Ok(removed)
}

/// Applies saved workspace-scoped + global mounts from `<config_dir>/mounts.json` to an active
/// `MountSession`. Explicit CLI mounts (`--mount`, `--ro-mount`, `--add-dir`) MUST be applied
/// BEFORE calling this helper so CLI flags take precedence; genuinely missing saved targets emit
/// a warning and are skipped without blocking launch, while policy violations are never granted.
pub fn apply_saved_mounts_to_session(
    session: &mut MountSession,
    config_dir: &Path,
) -> SavedMountsApplyReport {
    let mut report = SavedMountsApplyReport::default();
    let cfg = match load_saved_mounts(config_dir) {
        Ok(c) => c,
        Err(e) => {
            report.warnings.push(e.to_string());
            return report;
        }
    };

    let ws_id = session.workspace.workspace_id.clone();
    let mut candidates: Vec<(&str, SavedMountEntry)> = Vec::new();
    if let Some(ws_cfg) = cfg.workspaces.get(&ws_id) {
        for entry in &ws_cfg.mounts {
            candidates.push(("workspace", entry.clone()));
        }
    }
    for entry in &cfg.global {
        candidates.push(("global", entry.clone()));
    }

    for (scope, entry) in candidates {
        let expanded = match session.guard.parse_and_expand_host_input(&entry.host_path) {
            Ok(p) => p,
            Err(e) => {
                report.warnings.push(format!(
                    "skipping invalid {scope} saved mount `{}`: {e}",
                    entry.host_path
                ));
                continue;
            }
        };
        if let Err(err) = fs::symlink_metadata(&expanded) {
            if err.kind() == io::ErrorKind::NotFound {
                report.warnings.push(format!(
                    "skipping missing {scope} saved mount `{}` (path not found)",
                    entry.host_path
                ));
                continue;
            }
        }
        // Verify no symlink swap along `entry.host_path` redirected the saved path to a different
        // target directory since authorization (while staying resilient across WSL2 DrvFs reboots).
        let stored_path = Path::new(&entry.host_path);
        match fs::canonicalize(&expanded) {
            Ok(canon) => {
                if !path_eq_os(&canon, stored_path) {
                    report.warnings.push(format!(
                        "refusing {scope} saved mount `{}` because canonical target changed to `{}` (re-add with `bh mount add` if intentional)",
                        entry.host_path,
                        canon.display()
                    ));
                    continue;
                }
                if canon.strip_prefix(&session.workspace.host_root).is_ok() {
                    continue;
                }
                if let Ok(meta) = fs::metadata(&canon) {
                    let id = FileIdentity::from_path_and_metadata(&canon, &meta);
                    if session.live_by_identity.contains_key(&id) {
                        continue;
                    }
                }
            }
            Err(e) => {
                report.warnings.push(format!(
                    "skipping unreadable {scope} saved mount `{}`: {e}",
                    entry.host_path
                ));
                continue;
            }
        }
        match session.grant_directory_with_alias(
            &entry.host_path,
            entry.access,
            entry.alias.as_deref(),
        ) {
            Ok(outcome) => {
                report.applied.push(format!(
                    "{} ({}) -> {}",
                    outcome.guest_path,
                    entry.access.as_str(),
                    entry.host_path
                ));
            }
            Err(e) => {
                report.warnings.push(format!(
                    "skipping {scope} saved mount `{}`: {e}",
                    entry.host_path
                ));
            }
        }
    }

    report
}

pub fn is_sensitive_filename(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    if lc == ".env"
        || lc.starts_with(".env.")
        || lc.ends_with(".pem")
        || lc.ends_with(".key")
        || lc.ends_with(".p12")
        || lc.ends_with(".pfx")
        || lc.ends_with(".jks")
        || lc.ends_with(".kdbx")
        || lc.starts_with("id_rsa")
        || lc.starts_with("id_ed25519")
        || lc.starts_with("id_ecdsa")
        || lc.starts_with("id_dsa")
        || matches!(
            lc.as_str(),
            ".netrc"
                | ".npmrc"
                | ".pypirc"
                | ".git-credentials"
                | "berth.json"
                | "auth.json"
                | "credentials.json"
                | "cookies.sqlite"
                | "login.keychain-db"
        )
    {
        return true;
    }
    lc.contains("secret") || lc.contains("credential") || lc.contains("private_key")
}

fn best_effort_canonical(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn strip_macos_data_volume(p: &Path) -> Option<PathBuf> {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix("/System/Volumes/Data/") {
        return Some(PathBuf::from(format!("/{rest}")));
    }
    if s == "/System/Volumes/Data" {
        return Some(PathBuf::from("/"));
    }
    None
}

fn path_eq_os(a: &Path, b: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    }
    #[cfg(not(target_os = "macos"))]
    {
        a == b
    }
}

fn path_starts_with_os(path: &Path, base: &Path) -> bool {
    strip_prefix_os(path, base).is_ok()
}

fn strip_prefix_os(path: &Path, base: &Path) -> Result<PathBuf, ()> {
    #[cfg(target_os = "macos")]
    {
        let p_comps: Vec<_> = path.components().collect();
        let b_comps: Vec<_> = base.components().collect();
        if p_comps.len() < b_comps.len() {
            return Err(());
        }
        for (pc, bc) in p_comps.iter().zip(b_comps.iter()) {
            if !pc
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&bc.as_os_str().to_string_lossy())
            {
                return Err(());
            }
        }
        let mut out = PathBuf::new();
        for c in &p_comps[b_comps.len()..] {
            out.push(c.as_os_str());
        }
        Ok(out)
    }
    #[cfg(not(target_os = "macos"))]
    {
        path.strip_prefix(base).map(Path::to_path_buf).map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_fixture() -> (TempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let fake_home = tmp.path().join("home");
        let state = fake_home.join(".local/state/berth");
        let cfg = fake_home.join(".config/berth");
        let staging = tmp.path().join("staging");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(&cfg).unwrap();
        fs::create_dir_all(fake_home.join(".ssh")).unwrap();
        fs::write(fake_home.join(".ssh/id_ed25519"), "SECRET-KEY").unwrap();
        (tmp, fake_home, state, cfg, staging)
    }

    #[test]
    fn workspace_plan_ascends_to_git_root_and_preserves_relative_cwd() {
        let (_tmp, home, state, cfg, staging) = make_fixture();
        let repo = home.join("code/monorepo");
        let sub = repo.join("packages/web");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(&sub).unwrap();

        let session = MountSession::new(&sub, &home, &state, &cfg, staging).unwrap();
        assert_eq!(session.workspace.host_root, fs::canonicalize(&repo).unwrap());
        assert_eq!(session.workspace.relative_cwd, PathBuf::from("packages/web"));
        assert_eq!(
            session.workspace.guest_cwd,
            PathBuf::from("/workspace/packages/web")
        );
        assert!(!session.workspace.has_external_gitdir);
        assert_eq!(session.workspace.workspace_id.len(), 12);
    }

    #[test]
    fn workspace_plan_detects_git_worktree_file_without_exporting_external_gitdir() {
        let (_tmp, home, state, cfg, staging) = make_fixture();
        let wt = home.join("code/wt-feature");
        fs::create_dir_all(&wt).unwrap();
        fs::write(wt.join(".git"), "gitdir: /somewhere/else/.git/worktrees/wt").unwrap();

        let session = MountSession::new(&wt, &home, &state, &cfg, staging).unwrap();
        assert_eq!(session.workspace.host_root, fs::canonicalize(&wt).unwrap());
        assert!(session.workspace.has_external_gitdir);
    }

    #[test]
    fn denylist_blocks_home_ssh_state_symlinks_and_sensitive_basenames() {
        let (_tmp, home, state, cfg, staging) = make_fixture();
        let proj = home.join("code/projA");
        let desktop = home.join("Desktop");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&desktop).unwrap();
        fs::write(desktop.join(".env.production"), "TOKEN=1").unwrap();
        fs::write(desktop.join("notes.txt"), "hello world").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(home.join(".ssh"), desktop.join("innocent-link")).unwrap();
        }

        let mut session = MountSession::new(&proj, &home, &state, &cfg, staging).unwrap();

        // Direct sensitive paths blocked.
        assert!(session.grant_directory(&home.to_string_lossy(), MountAccess::Ro).is_err());
        assert!(session.grant_directory(&home.join(".ssh").to_string_lossy(), MountAccess::Ro).is_err());
        assert!(session.grant_directory(&state.to_string_lossy(), MountAccess::Ro).is_err());
        assert!(session.grant_directory(&cfg.to_string_lossy(), MountAccess::Ro).is_err());
        assert!(session.resolve_or_grant_host_path(&home.join(".ssh/id_ed25519").to_string_lossy(), MountAccess::Ro, true).is_err());
        // Symlink to ~/.ssh blocked!
        #[cfg(unix)]
        assert!(session.grant_directory(&desktop.join("innocent-link").to_string_lossy(), MountAccess::Ro).is_err());
        // Sensitive filename blocked for external file attachment!
        assert!(session.resolve_or_grant_host_path(&desktop.join(".env.production").to_string_lossy(), MountAccess::Ro, true).is_err());
        // Traversal & URI syntax blocked!
        assert!(session.resolve_or_grant_host_path("~/Desktop/../.ssh/id_ed25519", MountAccess::Ro, true).is_err());
        assert!(session.resolve_or_grant_host_path("file:///etc/passwd", MountAccess::Ro, true).is_err());

        // Legitimate single file snapshots into `/mnt/ext/_files/` without exposing sibling `.env.production`!
        let snap = session
            .resolve_or_grant_host_path(&desktop.join("notes.txt").to_string_lossy(), MountAccess::Ro, true)
            .unwrap();
        assert!(snap.is_file_snapshot);
        assert!(!snap.needs_vz_update);
        assert!(snap.guest_path.starts_with("/mnt/ext/_files/f0001-"));
        assert!(session.live_dirs().is_empty(), "file snapshot must not expose parent Desktop dir");
    }

    #[test]
    fn live_directory_grant_rejects_ro_to_rw_upgrade_and_rewrites_finder_pastes() {
        let (_tmp, home, state, cfg, staging) = make_fixture();
        let proj_a = home.join("code/projA");
        let proj_b = home.join("code/My Project B");
        fs::create_dir_all(&proj_a).unwrap();
        fs::create_dir_all(&proj_b).unwrap();
        fs::write(proj_a.join("main.rs"), "fn main(){}").unwrap();
        fs::write(proj_b.join("spec.md"), "# spec").unwrap();

        let mut session = MountSession::new(&proj_a, &home, &state, &cfg, staging).unwrap();

        // Grant proj_b RO -> succeeds and bumps generation 0 -> 1.
        let g1 = session.grant_directory(&proj_b.to_string_lossy(), MountAccess::Ro).unwrap();
        assert!(g1.needs_vz_update);
        assert_eq!(g1.base_generation, 0);
        assert_eq!(g1.next_generation, 1);
        assert!(g1.guest_path.starts_with("/mnt/ext/d0001-"));

        // Implicit RO -> RW upgrade on same dir is rejected!
        assert!(session.grant_directory(&proj_b.to_string_lossy(), MountAccess::Rw).is_err());

        // Finder escaped paste of workspace file maps cleanly to `/workspace/main.rs`!
        let escaped_a = proj_a.join("main.rs").to_string_lossy().replace(' ', "\\ ");
        match session.rewrite_host_paste(&escaped_a) {
            PasteRewriteOutcome::Rewritten { text, needs_vz_update, .. } => {
                assert_eq!(text, "/workspace/main.rs");
                assert!(!needs_vz_update);
            }
            other => panic!("expected Rewritten, got {other:?}"),
        }

        // Finder escaped paste of external directory with spaces maps to existing `/mnt/ext/d0001-...`!
        let escaped_b = proj_b.to_string_lossy().replace(' ', "\\ ");
        match session.rewrite_host_paste(&escaped_b) {
            PasteRewriteOutcome::Rewritten { text, .. } => {
                assert_eq!(text, g1.guest_path);
            }
            other => panic!("expected Rewritten, got {other:?}"),
        }

        // Pasting ~/.ssh/id_ed25519 is BLOCKED so raw host path never reaches guest!
        match session.rewrite_host_paste("~/.ssh/id_ed25519") {
            PasteRewriteOutcome::Blocked { .. } => {}
            other => panic!("expected Blocked, got {other:?}"),
        }

        // Ordinary prose paste passes through untouched!
        assert_eq!(
            session.rewrite_host_paste("hello world please fix the bug"),
            PasteRewriteOutcome::Unchanged
        );
    }

    #[test]
    fn startup_add_dir_rewrites_option_positions_only_before_double_dash() {
        let (_tmp, home, state, cfg, staging) = make_fixture();
        let proj_a = home.join("code/projA");
        let lib_b = home.join("code/shared-lib");
        fs::create_dir_all(&proj_a).unwrap();
        fs::create_dir_all(&lib_b).unwrap();

        let mut session = MountSession::new(&proj_a, &home, &state, &cfg, staging).unwrap();
        let args = vec![
            "--add-dir".into(),
            lib_b.to_string_lossy().into_owned(),
            "-p".into(),
            "hello".into(),
            "--".into(),
            "--add-dir".into(),
            "/etc/passwd".into(),
        ];
        let rewritten = session.rewrite_startup_add_dirs("claude", &args).unwrap();
        assert_eq!(rewritten[0], "--add-dir");
        assert!(rewritten[1].starts_with("/mnt/ext/d0001-"));
        assert_eq!(rewritten[5], "--add-dir");
        assert_eq!(rewritten[6], "/etc/passwd");

        // Trailing `--add-dir` without a value fails closed immediately!
        assert!(
            session
                .rewrite_startup_add_dirs("codex", &["--add-dir".into()])
                .is_err()
        );
    }

    #[test]
    fn adversarial_security_atomicity_twophase_and_conflict_matrix() {
        let (tmp, home, state, cfg, staging) = make_fixture();
        let proj = home.join("code/projA");
        let ext_rw = home.join("code/ext_rw");
        let ext_ro = home.join("code/ext_ro");
        let child_of_rw = ext_rw.join("sub");
        let parent_dir = home.join("code/parent_holder");
        let child_dir = parent_dir.join("child");
        let desktop = home.join("Desktop");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&child_of_rw).unwrap();
        fs::create_dir_all(&ext_ro).unwrap();
        fs::create_dir_all(&child_dir).unwrap();
        fs::create_dir_all(&desktop).unwrap();
        fs::write(desktop.join("ok.txt"), "safe content").unwrap();
        fs::write(desktop.join("secret.env"), "SECRET=1").unwrap();
        fs::write(desktop.join(".env"), "KEY=1").unwrap();
        fs::write(desktop.join("single.txt"), "one").unwrap();

        #[cfg(unix)]
        {
            // Workspace symlink escaping to an otherwise-allowable external dir MUST fail (H2)!
            std::os::unix::fs::symlink(&ext_ro, proj.join("escape-link")).unwrap();
            // Hardlink (nlink == 2) MUST be rejected for single-file snapshot!
            fs::hard_link(desktop.join("single.txt"), desktop.join("hardlink.txt")).unwrap();
        }

        let mut session = MountSession::new(&proj, &home, &state, &cfg, staging).unwrap();

        // H1: RW -> RO exact match, child-of-RW RO, parent-of-RO RW, and RO inside writable /workspace MUST ALL FAIL!
        session
            .grant_directory(&ext_rw.to_string_lossy(), MountAccess::Rw)
            .unwrap();
        assert!(session.grant_directory(&ext_rw.to_string_lossy(), MountAccess::Ro).is_err());
        assert!(session.grant_directory(&child_of_rw.to_string_lossy(), MountAccess::Ro).is_err());
        assert!(session.grant_directory(&proj.to_string_lossy(), MountAccess::Ro).is_err());
        session
            .grant_directory(&child_dir.to_string_lossy(), MountAccess::Ro)
            .unwrap();
        assert!(session.grant_directory(&parent_dir.to_string_lossy(), MountAccess::Rw).is_err());

        // H1: RO grant for a PARENT of writable `/workspace` MUST be rejected!
        let parent_of_ws = proj.parent().unwrap();
        assert!(
            session
                .grant_directory(&parent_of_ws.to_string_lossy(), MountAccess::Ro)
                .is_err(),
            "RO grant on parent of writable /workspace must fail closed"
        );

        // H2: Workspace symlink escape MUST NOT silently create an external grant — including
        // multi-hop intermediate symlinks reached through an alternate symlinked parent prefix!
        #[cfg(unix)]
        {
            let before_dirs = session.live_dirs().len();
            assert!(
                session
                    .resolve_or_grant_host_path(
                        &proj.join("escape-link").to_string_lossy(),
                        MountAccess::Ro,
                        true
                    )
                    .is_err()
            );
            let ws_alias_parent = tmp.path().join("ws-alias-link");
            std::os::unix::fs::symlink(&proj, &ws_alias_parent).unwrap();
            let deep_escape_dir = proj.join("nested_link");
            std::os::unix::fs::symlink(&ext_ro, &deep_escape_dir).unwrap();
            assert!(
                session
                    .resolve_or_grant_host_path(
                        &ws_alias_parent.join("nested_link").join("ro.txt").to_string_lossy(),
                        MountAccess::Ro,
                        true
                    )
                    .is_err(),
                "multi-hop intermediate workspace symlink escape via alternate prefix must be rejected"
            );
            assert_eq!(session.live_dirs().len(), before_dirs);
            // Hardlink nlink == 2 rejected!
            assert!(
                session
                    .resolve_or_grant_host_path(
                        &desktop.join("hardlink.txt").to_string_lossy(),
                        MountAccess::Ro,
                        true
                    )
                    .is_err()
            );
        }

        // H4: Mixed file+dir paste MUST keep staged files invisible in `exported/` until 2PC commit,
        // and `abort_pending()` MUST delete them completely with ZERO exposure!
        let mixed_dir = home.join("mixed_ext_dir");
        fs::create_dir_all(&mixed_dir).unwrap();
        let mixed_paste = format!("{} {}", desktop.join("ok.txt").display(), mixed_dir.display());
        let mixed_gen_before = session.generation();
        match session.stage_host_paste(&mixed_paste) {
            PasteRewriteOutcome::Rewritten { needs_vz_update: true, .. } => {}
            other => panic!("expected Rewritten(needs_vz_update=true) for mixed batch, got {other:?}"),
        }
        assert_eq!(
            fs::read_dir(&session.staging_dir).unwrap().count(),
            0,
            "mixed batch file must NOT enter exported/ before 2PC commit!"
        );
        session.abort_pending();
        assert_eq!(session.generation(), mixed_gen_before);
        assert!(session.file_snapshots().is_empty());
        assert_eq!(fs::read_dir(&session.staging_dir).unwrap().count(), 0);
        assert_eq!(
            fs::read_dir(&session.staging_work_dir).unwrap().count(),
            0,
            "aborted mixed batch must clean staged work/ temp files"
        );

        // H4 + H5: Denied multi-file paste MUST be 100% atomic (zero files published in exported dir, zero gen drift)!
        let gen_before = session.generation();
        let bad_batch = format!(
            "{} {}",
            desktop.join("ok.txt").display(),
            desktop.join(".env").display()
        );
        match session.stage_host_paste(&bad_batch) {
            PasteRewriteOutcome::Blocked { .. } => {}
            other => panic!("expected Blocked for mixed valid+denied batch, got {other:?}"),
        }
        assert_eq!(session.generation(), gen_before);
        assert!(session.file_snapshots().is_empty());
        assert_eq!(
            fs::read_dir(&session.staging_dir).unwrap().count(),
            0,
            "exported staging dir must remain empty after denied batch"
        );

        // H7: Two-phase commit & abort keeps host generation synchronized with Swift!
        let staged = session
            .stage_attach(&ext_ro.to_string_lossy(), MountAccess::Ro, true)
            .unwrap();
        assert!(staged.needs_vz_update);
        assert_eq!(session.generation(), gen_before, "generation must not advance before commit");
        // Another attach while uncommitted fails closed!
        assert!(session.stage_attach(&ext_ro.to_string_lossy(), MountAccess::Ro, true).is_err());
        // Abort rolls back cleanly; re-staging succeeds and commit advances generation!
        session.abort_pending();
        assert_eq!(session.generation(), gen_before);
        let staged2 = session
            .stage_attach(&ext_ro.to_string_lossy(), MountAccess::Ro, true)
            .unwrap();
        assert_eq!(staged2.base_generation, gen_before);
        assert_eq!(staged2.next_generation, gen_before + 1);
        session.commit_pending(staged2.next_generation).unwrap();
        assert_eq!(session.generation(), gen_before + 1);

        // P2: Exact `/Users` paste and unmatched quotes fail closed (Blocked, never Unchanged!).
        match session.rewrite_host_paste("/Users") {
            PasteRewriteOutcome::Blocked { .. } => {}
            other => panic!("expected Blocked for /Users, got {other:?}"),
        }
        match session.rewrite_host_paste("'/Users/alice/unclosed") {
            PasteRewriteOutcome::Blocked { .. } => {}
            other => panic!("expected Blocked for unclosed quote, got {other:?}"),
        }

        // H9: WSL Windows profile policy blocks `/mnt/c/Users`, `/mnt/c/Users/bob`, and `AppData`/`.ssh`.
        let guard = SensitivePathGuard::new(&home, &state, &cfg, &[]);
        assert!(guard.is_dynamic_exact_denied_root(Path::new("/mnt/c/Users")));
        assert!(guard.is_dynamic_exact_denied_root(Path::new("/mnt/c/Users/bob")));
        assert!(guard.is_wsl_windows_sensitive_path(Path::new("/mnt/c/Users/bob/AppData/Roaming")));
        assert!(guard.is_wsl_windows_sensitive_path(Path::new("/mnt/c/Users/bob/.ssh/id_rsa")));
        assert!(!guard.is_dynamic_exact_denied_root(Path::new("/mnt/c/Users/bob/Projects/app")));
        assert!(!guard.is_wsl_windows_sensitive_path(Path::new("/mnt/c/Users/bob/Projects/app")));

        // H18: Distinct raw non-UTF-8 Unix workspace names hash to distinct workspace IDs!
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let p1 = Path::new(OsStr::from_bytes(b"/tmp/proj-\x80"));
            let p2 = Path::new(OsStr::from_bytes(b"/tmp/proj-\x81"));
            assert_ne!(compute_workspace_id(p1), compute_workspace_id(p2));
        }

        // H19: `parse_windows_userprofile_path` validates strict `X:\Users\<user>` roots.
        assert_eq!(
            parse_windows_userprofile_path(r"C:\Users\jesus"),
            Some(('c', "jesus".to_string()))
        );
        assert_eq!(
            parse_windows_userprofile_path(r"  D:\Users\Alice\  "),
            Some(('d', "Alice".to_string()))
        );
        assert_eq!(parse_windows_userprofile_path(r"C:\Users\Public"), None);
        assert_eq!(parse_windows_userprofile_path(r"C:\Users\Default"), None);
        assert_eq!(parse_windows_userprofile_path(r"C:\Users\jesus\Sub"), None);
        assert_eq!(parse_windows_userprofile_path(r"C:\Windows\System32"), None);
        assert_eq!(parse_windows_userprofile_path("%USERPROFILE%"), None);

        // H20: `verify_pinned_mount_identities` succeeds when untouched and fails closed on swap.
        #[cfg(target_os = "linux")]
        {
            session.verify_pinned_mount_identities().unwrap();
            let swap_dir = tmp.path().join("swap-ws-test");
            let swap_alt = tmp.path().join("swap-ws-alt");
            fs::create_dir_all(&swap_dir).unwrap();
            fs::create_dir_all(&swap_alt).unwrap();
            let swap_session = MountSession::new(
                &swap_dir,
                &home,
                &state,
                &cfg,
                tmp.path().join("staging-swap"),
            )
            .unwrap();
            swap_session.verify_pinned_mount_identities().unwrap();
            let moved = tmp.path().join("swap-ws-orig-moved");
            fs::rename(&swap_dir, &moved).unwrap();
            fs::rename(&swap_alt, &swap_dir).unwrap();
            assert!(
                swap_session.verify_pinned_mount_identities().is_err(),
                "directory swap at workspace path must be rejected fail-closed"
            );
        }
    }

    #[test]
    fn proc_mounts_parser_extracts_verified_wsl_drvfs_drives_only() {
        let sample = "\
/dev/sdd / ext4 rw,relatime,discard 0 0
C:\\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\\;uid=0;gid=0 0 0
drvfs /drives/d 9p rw,aname=drvfs;path=D:\\;uid=1000 0 0
E:\\134 /mnt/e drvfs rw,noatime 0 0
share /mnt/other9p 9p rw,trans=virtio 0 0
";
        let drives = parse_proc_mounts_wsl_drives(sample);
        assert_eq!(drives.get(&'c'), Some(&PathBuf::from("/mnt/c")));
        assert_eq!(drives.get(&'d'), Some(&PathBuf::from("/drives/d")));
        assert_eq!(drives.get(&'e'), Some(&PathBuf::from("/mnt/e")));
        assert_eq!(drives.len(), 3);
    }

    #[test]
    fn windows_drive_paths_mixed_chinese_paste_live_mount_precedence_and_security() {
        let (tmp, home, state, cfg, staging) = make_fixture();
        let fake_c = tmp.path().join("fake-drvfs-c");
        let win_user = fake_c.join("Users/jesus");
        let ws = win_user.join("OneDrive/projA");
        let docs = win_user.join("Documents");
        let my_docs = win_user.join("My Docs");
        let live_shared = win_user.join("SharedLib");
        let appdata = win_user.join("AppData/Roaming");
        let other_user = fake_c.join("Users/other/Documents");
        let win_sys = fake_c.join("Windows/System32");
        for d in [&ws, &docs, &my_docs, &live_shared, &appdata, &other_user, &win_sys] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(ws.join("main.rs"), "fn main() {}").unwrap();
        fs::write(docs.join("shot.png"), "PNGDATA").unwrap();
        fs::write(docs.join("截图.png"), "CNPNG").unwrap();
        let long_name = "this-is-a-very-long-wechat-screenshot-filename-2026-12-08-1234567890.png";
        fs::write(docs.join(long_name), "LONGPNG").unwrap();
        fs::write(my_docs.join("a b.png"), "SPACEPNG").unwrap();
        fs::write(live_shared.join("spec.md"), "# live spec").unwrap();
        fs::write(appdata.join("token.txt"), "SECRET").unwrap();
        fs::write(other_user.join("note.txt"), "OTHER").unwrap();
        fs::write(win_sys.join("cmd.exe"), "BIN").unwrap();

        let mut session = MountSession::new(&ws, &home, &state, &cfg, staging).unwrap();
        let mut drive_map = BTreeMap::new();
        drive_map.insert('c', fake_c.clone());
        session
            .guard_mut()
            .set_test_wsl_context(drive_map, Some(('c', "jesus".into())));

        // Mount `live_shared` with custom alias `shared` (RW).
        let g_shared = session
            .grant_directory_with_alias(r"C:\Users\jesus\SharedLib", MountAccess::Rw, Some("shared"))
            .unwrap();
        assert_eq!(g_shared.guest_path, "/mnt/ext/shared");

        // 1) File inside already-mounted live `/mnt/ext/shared` resolves LIVE (ZERO redundant snapshot!).
        match session.stage_host_paste_with_options(r"C:\Users\jesus\SharedLib\spec.md 帮我改下这个文件", false) {
            PasteRewriteOutcome::Rewritten { text, needs_vz_update, .. } => {
                assert_eq!(text, "/mnt/ext/shared/spec.md 帮我改下这个文件");
                assert!(!needs_vz_update);
                assert!(
                    session.file_snapshots().is_empty(),
                    "file inside live mount must NOT be snapshotted into _files/"
                );
            }
            other => panic!("expected Rewritten live path, got {other:?}"),
        }

        // 2) Windows path inside `/workspace` rewrites directly to `/workspace/...`.
        match session.stage_host_paste_with_options(r"请看 C:\Users\jesus\OneDrive\projA\main.rs 的第1行", false) {
            PasteRewriteOutcome::Rewritten { text, .. } => {
                assert_eq!(text, "请看 /workspace/main.rs 的第1行");
            }
            other => panic!("expected Rewritten workspace path, got {other:?}"),
        }

        // 3) Mixed Chinese + unquoted Windows external file -> instant RO snapshot in `/mnt/ext/_files/`.
        match session.stage_host_paste_with_options(r"C:\Users\jesus\Documents\shot.png 帮我看这个图", false) {
            PasteRewriteOutcome::Rewritten { text, .. } => {
                assert_eq!(text, "/mnt/ext/_files/f0001-shot.png 帮我看这个图");
            }
            other => panic!("expected Rewritten external file, got {other:?}"),
        }

        // 4) Unquoted Windows path with spaces + Chinese prose!
        match session.stage_host_paste_with_options(r"C:\Users\jesus\My Docs\a b.png 帮我看这个图", false) {
            PasteRewriteOutcome::Rewritten { text, .. } => {
                assert_eq!(text, "/mnt/ext/_files/f0002-a_b.png 帮我看这个图");
            }
            other => panic!("expected Rewritten space path, got {other:?}"),
        }

        // 5) Quoted Windows paths + multiline prose preserve newlines & Chinese verbatim!
        let multiline = "帮我对比这两张图：\n\"C:\\Users\\jesus\\My Docs\\a b.png\"\n和 \"C:\\Users\\jesus\\Documents\\shot.png\"";
        match session.stage_host_paste_with_options(multiline, false) {
            PasteRewriteOutcome::Rewritten { text, .. } => {
                assert_eq!(
                    text,
                    "帮我对比这两张图：\n/mnt/ext/_files/f0002-a_b.png\n和 /mnt/ext/_files/f0001-shot.png"
                );
            }
            other => panic!("expected Rewritten multiline, got {other:?}"),
        }

        // 6) No-space CJK boundary (`看这个图C:\...\shot.png帮我分析`) & Chinese filename (`截图.png`).
        match session.stage_host_paste_with_options(r"看这个图C:\Users\jesus\Documents\shot.png帮我分析", false) {
            PasteRewriteOutcome::Rewritten { text, .. } => {
                assert_eq!(text, "看这个图/mnt/ext/_files/f0001-shot.png帮我分析");
            }
            other => panic!("expected Rewritten CJK boundary, got {other:?}"),
        }
        match session.stage_host_paste_with_options(r"C:\Users\jesus\Documents\截图.png 看看", false) {
            PasteRewriteOutcome::Rewritten { text, .. } => {
                assert!(text.starts_with("/mnt/ext/_files/f0003-") && text.ends_with(".png 看看"), "got: {text}");
            }
            other => panic!("expected Rewritten CJK filename, got {other:?}"),
        }

        // 7) Long filename (> 48 chars) preserves `.png` extension!
        let long_win = format!(r"C:\Users\jesus\Documents\{long_name}");
        match session.stage_host_paste_with_options(&long_win, false) {
            PasteRewriteOutcome::Rewritten { text, .. } => {
                assert!(text.ends_with(".png"), "extension must be preserved: {text}");
            }
            other => panic!("expected Rewritten long filename, got {other:?}"),
        }

        // 8) Unmounted external directory when live dir staging is disabled returns Blocked with hint!
        match session.stage_host_paste_with_options(r"C:\Users\jesus\Documents", false) {
            PasteRewriteOutcome::Blocked { reason } => {
                assert!(reason.contains("Ctrl+]") && reason.contains("bh mount add"), "reason: {reason}");
            }
            other => panic!("expected Blocked for unmounted dir, got {other:?}"),
        }

        // 9) Security blocks (fail closed — never leak raw host paths!):
        for denied in [
            r"C:\Users\jesus\AppData\Roaming\token.txt 帮我看",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Users\other\Documents\note.txt",
            r"C:\Users\jesus\Documents\..\AppData\Roaming\token.txt",
            r"C:\Users\jesus\Documents\shot.png:Zone.Identifier",
            r"\\server\share\a.txt",
            r"\\?\C:\Users\jesus\Documents\shot.png",
            r"C:relative\foo.txt",
            "帮我看下 ~/.ssh/id_ed25519",
            "\"C:\\Users\\jesus\\unclosed",
        ] {
            match session.stage_host_paste_with_options(denied, false) {
                PasteRewriteOutcome::Blocked { .. } => {}
                other => panic!("expected Blocked for `{denied}`, got {other:?}"),
            }
        }

        // 10) Ordinary prose, slash commands, URLs, neutral guest paths, and CI tracebacks pass Unchanged!
        for safe_prose in [
            "/model",
            "/clear",
            "GET /api/v1/users returned 200",
            "see https://github.com/Users/foo/bar",
            "edit /workspace/src/main.rs and /mnt/ext/shared/spec.md",
            "inspect /home/dev/.codex/config.toml and /usr/bin/python3",
            "let x: i32 = 1; // a:b",
            "panic at /home/nonexistent_ci_runner_xyz/work/lib.rs:42",
        ] {
            assert_eq!(
                session.stage_host_paste_with_options(safe_prose, false),
                PasteRewriteOutcome::Unchanged,
                "expected Unchanged for `{safe_prose}`"
            );
        }
    }

    #[test]
    fn persistent_saved_mounts_crud_aliases_and_cli_precedence() {
        let (_tmp, home, state, cfg, staging) = make_fixture();
        let proj = home.join("code/projA");
        let docs = home.join("code/docs");
        let shared = home.join("code/shared");
        let missing_dir = home.join("code/will_delete");
        for d in [&proj, &docs, &shared, &missing_dir] {
            fs::create_dir_all(d).unwrap();
        }
        let guard = SensitivePathGuard::new(&home, &state, &cfg, &[]);
        let ws = resolve_workspace_plan(&proj, &guard).unwrap();

        // Add workspace RO (auto alias -> `docs`), workspace RW (custom alias -> `lib`), global RO (`missing`).
        let e1 = add_saved_mount(&cfg, &guard, &proj, Some(&ws), &docs.to_string_lossy(), MountAccess::Ro, None).unwrap();
        assert_eq!(e1.alias.as_deref(), Some("docs"));
        assert_eq!(e1.access, MountAccess::Ro);

        let e2 = add_saved_mount(&cfg, &guard, &proj, Some(&ws), &shared.to_string_lossy(), MountAccess::Rw, Some("lib")).unwrap();
        assert_eq!(e2.alias.as_deref(), Some("lib"));
        assert_eq!(e2.access, MountAccess::Rw);

        let e3 = add_saved_mount(&cfg, &guard, &proj, None, &missing_dir.to_string_lossy(), MountAccess::Ro, Some("temp-ref")).unwrap();
        assert_eq!(e3.alias.as_deref(), Some("temp-ref"));

        // Reject reserved `_files`, duplicate alias, `/workspace` itself, and sensitive `~/.ssh`.
        assert!(add_saved_mount(&cfg, &guard, &proj, Some(&ws), &docs.to_string_lossy(), MountAccess::Ro, Some("_files")).is_err());
        assert!(add_saved_mount(&cfg, &guard, &proj, Some(&ws), &docs.to_string_lossy(), MountAccess::Ro, Some("lib")).is_err());
        assert!(add_saved_mount(&cfg, &guard, &proj, Some(&ws), &proj.to_string_lossy(), MountAccess::Ro, None).is_err());
        assert!(add_saved_mount(&cfg, &guard, &proj, Some(&ws), &home.join(".ssh").to_string_lossy(), MountAccess::Ro, None).is_err());

        // Delete `missing_dir` to verify warn-and-skip on launch!
        fs::remove_dir(&missing_dir).unwrap();

        // Symlink-swap attack on a saved mount MUST be refused fail-closed on load!
        #[cfg(unix)]
        {
            let legit = home.join("code/swap_target");
            let decoy = home.join("code/decoy_target");
            fs::create_dir_all(&legit).unwrap();
            fs::create_dir_all(&decoy).unwrap();
            add_saved_mount(&cfg, &guard, &proj, Some(&ws), &legit.to_string_lossy(), MountAccess::Rw, Some("swapped")).unwrap();
            fs::remove_dir(&legit).unwrap();
            std::os::unix::fs::symlink(&decoy, &legit).unwrap();
        }

        // Launch session with explicit CLI RW override on `docs` BEFORE applying saved mounts:
        // explicit CLI flag must take precedence cleanly without conflicting with saved RO `docs`!
        let mut session = MountSession::new(&proj, &home, &state, &cfg, staging).unwrap();
        let cli_docs = session.grant_directory(&docs.to_string_lossy(), MountAccess::Rw).unwrap();
        assert_eq!(cli_docs.access, MountAccess::Rw);

        let report = apply_saved_mounts_to_session(&mut session, &cfg);
        assert_eq!(report.applied.len(), 1, "only non-overridden existing `lib` should apply: {report:?}");
        assert!(report.applied[0].contains("/mnt/ext/lib (rw)"), "{report:?}");
        assert!(report.warnings.iter().any(|w| w.contains("missing")), "missing global mount should warn: {report:?}");
        #[cfg(unix)]
        assert!(
            report.warnings.iter().any(|w| w.contains("canonical target changed")),
            "symlink-swapped saved mount must be refused: {report:?}"
        );

        // Live dirs contain CLI RW `docs` + saved RW `/mnt/ext/lib` (NEVER the symlink-swapped decoy)!
        assert_eq!(session.live_dirs().len(), 2);
        assert!(session.live_dirs().iter().any(|g| g.alias == "lib" && g.access == MountAccess::Rw));
        assert!(!session.live_dirs().iter().any(|g| g.alias == "swapped"));

        // Remove by alias & by path, verify empty workspace entry pruned.
        #[cfg(unix)]
        {
            let rm_sw = remove_saved_mount(&cfg, &guard, &proj, Some(&ws.workspace_id), "swapped").unwrap();
            assert_eq!(rm_sw.alias.as_deref(), Some("swapped"));
        }
        let rm1 = remove_saved_mount(&cfg, &guard, &proj, Some(&ws.workspace_id), "lib").unwrap();
        assert_eq!(rm1.alias.as_deref(), Some("lib"));
        let rm2 = remove_saved_mount(&cfg, &guard, &proj, Some(&ws.workspace_id), &docs.to_string_lossy()).unwrap();
        assert_eq!(rm2.alias.as_deref(), Some("docs"));
        let loaded = load_saved_mounts(&cfg).unwrap();
        assert!(loaded.workspaces.is_empty());
        assert_eq!(loaded.global.len(), 1);
    }
}
