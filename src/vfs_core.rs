//! Platform-independent VFS core shared by Linux FUSE and macOS loopback NFSv3
//! home/root projections.
//!
//! Security and POSIX invariants enforced here (zero `unsafe` code):
//! 1. **Stable node identity**: `nodes_by_id` + `id_by_key` keyed on
//!    `(BackingDomain, BackingKey { dev, ino })` ensure `node_id` and
//!    `generation` survive FD LRU eviction, hardlinks, and intra-domain `rename`.
//! 2. **Dual-layer hidden-path enforcement**: Sensitive host paths (Berth
//!    `config_dir`/`state_dir`, macOS Keychains, host AI state dirs) are blocked
//!    by BOTH pinned `(st_dev, st_ino)` (defeating hardlinks & renames) AND
//!    canonical/normalized path ancestry (preventing creation of not-yet-existent
//!    protected paths).
//! 3. **AI-state root overlay**: Top-level `[".claude", ".claude.json", ".codex",
//!    ".gemini", ".grok"]` entries either redirect transparently to an isolated
//!    `cage_home` (`RedirectToCage`, zero host pollution) or are completely
//!    hidden and blocked (`HideAllAiState`).
//! 4. **Domain boundary enforcement**: Renames/links crossing `HostRoot` <->
//!    `CageOverlay` always return `EXDEV`.
//! 5. **Positional I/O FD cache**: Cached FDs are NEVER opened with `O_APPEND`,
//!    making `read_at`/`write_at` immune to Linux's `pwrite`-on-`O_APPEND` quirk.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use lru::LruCache;

use crate::projection::{
    OsProjectionKind, ProjectionTable, normalize_lexical, os_str_eq, strip_prefix_components,
};

/// Fixed node ID for the virtual filesystem root (`/`).
pub const ROOT_NODE_ID: u64 = 1;

/// Fixed node ID for the synthetic `/.metadata_never_index` file (Spotlight blocker).
pub const SYNTHETIC_NEVER_INDEX_NODE_ID: u64 = 2;

/// First dynamically allocated node ID for discovered backing files and directories.
pub const FIRST_DYNAMIC_NODE_ID: u64 = 100;

/// Top-level AI agent state entries governed by `RootOverlayMode`.
const AI_STATE_ROOT_NAMES: &[&str] = &[".claude", ".claude.json", ".codex", ".gemini", ".grok"];

/// Synthetic Spotlight suppression filename exposed at root when enabled.
const METADATA_NEVER_INDEX_NAME: &str = ".metadata_never_index";

/// Default soft `RLIMIT_NOFILE` target raised before bounding the FD cache.
const DEFAULT_NOFILE_SOFT_TARGET: u64 = 16_384;

/// Raises the process `RLIMIT_NOFILE` soft limit up to `min(hard, target)` (never
/// lowering the current soft limit) and returns the effective soft limit.
pub fn raise_nofile_soft_limit(target: u64) -> u64 {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

        let rlim = getrlimit(Resource::Nofile);
        let Some(cur) = rlim.current else {
            return u64::MAX;
        };
        let desired = match rlim.maximum {
            Some(hard) => target.min(hard),
            None => target,
        };
        if desired <= cur {
            return cur;
        }

        let updated = Rlimit {
            current: Some(desired),
            maximum: rlim.maximum,
        };
        if setrlimit(Resource::Nofile, updated).is_ok() {
            return getrlimit(Resource::Nofile).current.unwrap_or(desired);
        }

        #[cfg(target_os = "macos")]
        {
            // macOS can reject `setrlimit(RLIMIT_NOFILE)` above `OPEN_MAX` (10240)
            // when the hard limit is `RLIM_INFINITY`.
            const MACOS_OPEN_MAX_FALLBACK: u64 = 10_240;
            let fallback = desired.min(MACOS_OPEN_MAX_FALLBACK);
            if fallback > cur {
                let fb = Rlimit {
                    current: Some(fallback),
                    maximum: rlim.maximum,
                };
                if setrlimit(Resource::Nofile, fb).is_ok() {
                    return getrlimit(Resource::Nofile).current.unwrap_or(fallback);
                }
            }
        }

        cur
    }
    #[cfg(not(unix))]
    {
        target
    }
}

fn clamp_fd_cache_capacity(requested: usize, effective_soft_nofile: u64) -> usize {
    if requested == 0 {
        return 0;
    }
    let dynamic_max = (effective_soft_nofile / 2).clamp(32, 512) as usize;
    requested.min(dynamic_max)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BackingKey {
    pub dev: u64,
    pub ino: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackingDomain {
    HostRoot,
    CageOverlay,
}

#[derive(Debug, Clone)]
pub enum RootOverlayMode {
    /// Transparently redirects top-level AI state names to `cage_home/<name>`
    /// under `BackingDomain::CageOverlay`, never touching host `<real_home>/<name>`.
    RedirectToCage(PathBuf),
    /// Hides all top-level AI state names (`ENOENT` on lookup, omitted from
    /// `readdir`, `EACCES` on create/rename).
    HideAllAiState,
}

#[derive(Debug, Clone)]
pub struct VfsCoreConfig {
    pub backing_root: PathBuf,
    pub projection: Arc<ProjectionTable>,
    pub overlay_mode: RootOverlayMode,
    pub hidden_host_paths: Vec<PathBuf>,
    pub synthesize_metadata_never_index: bool,
    pub fd_cache_capacity: usize,
}

#[derive(Debug, Clone)]
pub struct NodeEntry {
    pub node_id: u64,
    pub generation: u64,
    pub domain: BackingDomain,
    pub backing_path: PathBuf,
    pub backing_key: BackingKey,
    pub is_dir: bool,
}

pub struct VfsCore {
    backing_root: PathBuf,
    raw_backing_root: PathBuf,
    projection: Arc<ProjectionTable>,
    overlay_mode: RootOverlayMode,
    raw_cage_home: Option<PathBuf>,
    fs_epoch: u64,
    case_insensitive: bool,
    synthesize_metadata_never_index: bool,
    hidden_keys: HashSet<BackingKey>,
    hidden_abs_paths: Vec<PathBuf>,
    hidden_rel_paths: Vec<PathBuf>,
    nodes_by_id: DashMap<u64, NodeEntry>,
    id_by_key: DashMap<(BackingDomain, BackingKey), u64>,
    next_node_id: AtomicU64,
    fd_cache_enabled: bool,
    fd_cache: Mutex<LruCache<(u64, bool), Arc<File>>>,
}

impl VfsCore {
    /// Creates a new `VfsCore`, pinning hidden host `(st_dev, st_ino)` keys and
    /// initializing the stable root node.
    pub fn new(config: VfsCoreConfig) -> io::Result<Self> {
        let root_meta = fs::metadata(&config.backing_root)?;
        if !root_meta.is_dir() {
            return Err(enotdir());
        }

        let raw_backing_root = normalize_lexical(&config.backing_root);
        let backing_root = canonicalize_best_effort(&config.backing_root);
        let root_key = Self::backing_key_from_meta(&root_meta);

        let (overlay_mode, raw_cage_home) = match config.overlay_mode {
            RootOverlayMode::RedirectToCage(cage_path) => {
                let raw = normalize_lexical(&cage_path);
                let canon = canonicalize_best_effort(&cage_path);
                (RootOverlayMode::RedirectToCage(canon), Some(raw))
            }
            RootOverlayMode::HideAllAiState => (RootOverlayMode::HideAllAiState, None),
        };

        let case_insensitive = config.projection.kind() == OsProjectionKind::MacOsNative;

        let mut hidden_keys: HashSet<BackingKey> = HashSet::new();
        let mut hidden_abs_paths: Vec<PathBuf> = Vec::new();
        let mut hidden_rel_paths: Vec<PathBuf> = Vec::new();

        let mut record_hidden_path = |raw_candidate: &Path| {
            let abs = if raw_candidate.is_absolute() {
                raw_candidate.to_path_buf()
            } else {
                backing_root.join(raw_candidate)
            };

            if let Ok(meta) = fs::symlink_metadata(&abs) {
                let key = Self::backing_key_from_meta(&meta);
                if key != root_key {
                    hidden_keys.insert(key);
                }
            }
            if let Ok(canon) = fs::canonicalize(&abs) {
                if let Ok(meta) = fs::symlink_metadata(&canon) {
                    let key = Self::backing_key_from_meta(&meta);
                    if key != root_key {
                        hidden_keys.insert(key);
                    }
                }
                push_unique_path(&mut hidden_abs_paths, canon.clone(), case_insensitive);
                if let Some((_, rel)) =
                    strip_prefix_components(&canon, &backing_root, case_insensitive)
                {
                    if !rel.as_os_str().is_empty() {
                        push_unique_path(&mut hidden_rel_paths, rel, case_insensitive);
                    }
                }
            }

            let resolved = canonicalize_best_effort(&abs);
            push_unique_path(&mut hidden_abs_paths, resolved.clone(), case_insensitive);
            if let Some((_, rel)) =
                strip_prefix_components(&resolved, &backing_root, case_insensitive)
            {
                if !rel.as_os_str().is_empty() {
                    push_unique_path(&mut hidden_rel_paths, rel, case_insensitive);
                }
            } else if let Some((_, rel)) =
                strip_prefix_components(&normalize_lexical(&abs), &raw_backing_root, case_insensitive)
            {
                if !rel.as_os_str().is_empty() {
                    push_unique_path(&mut hidden_rel_paths, rel, case_insensitive);
                }
            }
        };

        for hp in &config.hidden_host_paths {
            record_hidden_path(hp);
        }

        // Also pin the real host `(dev, ino)` of top-level AI state entries so they
        // cannot be accessed even via pre-existing hardlinks elsewhere under `backing_root`.
        for ai_name in AI_STATE_ROOT_NAMES {
            let host_ai = backing_root.join(ai_name);
            if let Ok(meta) = fs::symlink_metadata(&host_ai) {
                let key = Self::backing_key_from_meta(&meta);
                if key != root_key {
                    hidden_keys.insert(key);
                }
            }
        }

        let raw_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let fs_epoch = if raw_epoch == 0 { 1 } else { raw_epoch };

        let nodes_by_id = DashMap::new();
        let id_by_key = DashMap::new();

        let root_entry = NodeEntry {
            node_id: ROOT_NODE_ID,
            generation: fs_epoch,
            domain: BackingDomain::HostRoot,
            backing_path: backing_root.clone(),
            backing_key: root_key,
            is_dir: true,
        };
        nodes_by_id.insert(ROOT_NODE_ID, root_entry);
        id_by_key.insert((BackingDomain::HostRoot, root_key), ROOT_NODE_ID);

        if config.synthesize_metadata_never_index {
            nodes_by_id.insert(
                SYNTHETIC_NEVER_INDEX_NODE_ID,
                NodeEntry {
                    node_id: SYNTHETIC_NEVER_INDEX_NODE_ID,
                    generation: fs_epoch,
                    domain: BackingDomain::HostRoot,
                    backing_path: backing_root.join(METADATA_NEVER_INDEX_NAME),
                    backing_key: BackingKey {
                        dev: 0,
                        ino: SYNTHETIC_NEVER_INDEX_NODE_ID,
                    },
                    is_dir: false,
                },
            );
        }

        let effective_fd_cache_cap = if config.fd_cache_capacity > 0 {
            let effective_soft_nofile = raise_nofile_soft_limit(DEFAULT_NOFILE_SOFT_TARGET);
            clamp_fd_cache_capacity(config.fd_cache_capacity, effective_soft_nofile)
        } else {
            0
        };
        let fd_cache_enabled = effective_fd_cache_cap > 0;
        let cache_cap = NonZeroUsize::new(effective_fd_cache_cap.max(1)).unwrap();

        Ok(Self {
            backing_root,
            raw_backing_root,
            projection: config.projection,
            overlay_mode,
            raw_cage_home,
            fs_epoch,
            case_insensitive,
            synthesize_metadata_never_index: config.synthesize_metadata_never_index,
            hidden_keys,
            hidden_abs_paths,
            hidden_rel_paths,
            nodes_by_id,
            id_by_key,
            next_node_id: AtomicU64::new(FIRST_DYNAMIC_NODE_ID),
            fd_cache_enabled,
            fd_cache: Mutex::new(LruCache::new(cache_cap)),
        })
    }

    pub fn projection(&self) -> &ProjectionTable {
        &self.projection
    }

    pub fn fs_epoch(&self) -> u64 {
        self.fs_epoch
    }

    pub fn root_node(&self) -> NodeEntry {
        self.nodes_by_id
            .get(&ROOT_NODE_ID)
            .expect("ROOT_NODE_ID must always exist in VfsCore")
            .clone()
    }

    pub fn get_node(&self, node_id: u64) -> Option<NodeEntry> {
        self.nodes_by_id.get(&node_id).map(|r| r.clone())
    }

    pub fn synthesize_metadata_never_index(&self) -> bool {
        self.synthesize_metadata_never_index
    }

    pub fn fd_cache_capacity(&self) -> usize {
        if !self.fd_cache_enabled {
            return 0;
        }
        self.fd_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cap()
            .get()
    }

    pub fn is_synthetic_never_index(&self, parent_id: u64, name: &OsStr) -> bool {
        self.synthesize_metadata_never_index
            && parent_id == ROOT_NODE_ID
            && os_str_eq(name, OsStr::new(METADATA_NEVER_INDEX_NAME), self.case_insensitive)
    }

    /// Returns `true` if the child entry `(parent_id, name, backing_path, key)`
    /// must be hidden from `lookup` and `readdir`.
    pub fn is_hidden_child(
        &self,
        parent_id: u64,
        name: &OsStr,
        backing_path: &Path,
        key: Option<BackingKey>,
    ) -> bool {
        // Entries inside the isolated per-account `CageOverlay` are never hidden
        // by host-side `hidden_host_paths` (even when `cage_home` lives under Berth's
        // own `state_dir`).
        if let Some(parent) = self.get_node(parent_id) {
            if parent.domain == BackingDomain::CageOverlay {
                return false;
            }
        }

        // Top-level AI state entries under `/`:
        // - In `HideAllAiState`: always hidden.
        // - In `RedirectToCage(cage_home)`: hide the host backing entry so host
        //   `readdir("/")` never leaks real host AI state, while allowing the
        //   redirected `cage_home/<name>` entry itself.
        if parent_id == ROOT_NODE_ID && self.is_ai_state_root_name(name) {
            return match &self.overlay_mode {
                RootOverlayMode::HideAllAiState => true,
                RootOverlayMode::RedirectToCage(cage_home) => {
                    !self.is_under_cage_home(backing_path, cage_home)
                }
            };
        }

        let rebased = self.rebase_path(backing_path, BackingDomain::HostRoot);
        if self.is_host_path_hidden_lexical(&rebased) {
            return true;
        }

        let resolved_key = key.or_else(|| {
            fs::symlink_metadata(&rebased)
                .ok()
                .map(|m| Self::backing_key_from_meta(&m))
        });
        if let Some(k) = resolved_key {
            if self.hidden_keys.contains(&k) {
                return true;
            }
        }

        false
    }

    /// Resolves a direct child `name` under `parent_id`, validating name syntax,
    /// handling `.` / `..`, synthetic `.metadata_never_index`, `RootOverlayMode`,
    /// and hidden path + `(dev, ino)` exclusions.
    pub fn lookup_child(&self, parent_id: u64, name: &OsStr) -> io::Result<NodeEntry> {
        validate_lookup_name(name)?;

        let parent = self.get_node(parent_id).ok_or_else(enoent)?;
        if !parent.is_dir {
            return Err(enotdir());
        }

        if name == OsStr::new(".") {
            return Ok(parent);
        }
        if name == OsStr::new("..") {
            return self.lookup_parent_of(&parent);
        }

        if self.is_synthetic_never_index(parent_id, name) {
            return self.get_node(SYNTHETIC_NEVER_INDEX_NODE_ID).ok_or_else(enoent);
        }

        if parent_id == ROOT_NODE_ID && self.is_ai_state_root_name(name) {
            return match &self.overlay_mode {
                RootOverlayMode::HideAllAiState => Err(enoent()),
                RootOverlayMode::RedirectToCage(cage_home) => {
                    let target = cage_home.join(name);
                    self.register_path(target, BackingDomain::CageOverlay)
                }
            };
        }

        let child_path = parent.backing_path.join(name);
        match parent.domain {
            BackingDomain::HostRoot => {
                if self.is_host_path_hidden_lexical(&child_path) {
                    return Err(enoent());
                }
                let meta = fs::symlink_metadata(&child_path)?;
                let key = Self::backing_key_from_meta(&meta);
                if self.is_hidden_child(parent_id, name, &child_path, Some(key)) {
                    return Err(enoent());
                }
                Ok(self.upsert_node(child_path, BackingDomain::HostRoot, key, meta.is_dir()))
            }
            BackingDomain::CageOverlay => {
                self.register_path(child_path, BackingDomain::CageOverlay)
            }
        }
    }

    /// Registers or updates a backing path in the node table using an already-fetched
    /// `fs::Metadata` (avoiding a duplicate `lstat` syscall during `readdirplus`),
    /// preserving its stable `node_id` and `generation` for the same `(domain, BackingKey)`.
    pub fn register_path_with_meta(
        &self,
        backing_path: PathBuf,
        domain: BackingDomain,
        meta: &fs::Metadata,
    ) -> io::Result<NodeEntry> {
        let norm_path = self.rebase_path(&backing_path, domain);
        if domain == BackingDomain::HostRoot
            && norm_path != self.backing_root
            && self.is_host_path_hidden_lexical(&norm_path)
        {
            return Err(enoent());
        }

        let key = Self::backing_key_from_meta(meta);

        if domain == BackingDomain::HostRoot
            && norm_path != self.backing_root
            && self.hidden_keys.contains(&key)
        {
            return Err(enoent());
        }

        Ok(self.upsert_node(norm_path, domain, key, meta.is_dir()))
    }

    /// Registers or updates a backing path in the node table, preserving its
    /// stable `node_id` and `generation` for the same `(domain, BackingKey)`.
    pub fn register_path(
        &self,
        backing_path: PathBuf,
        domain: BackingDomain,
    ) -> io::Result<NodeEntry> {
        let norm_path = self.rebase_path(&backing_path, domain);
        if domain == BackingDomain::HostRoot
            && norm_path != self.backing_root
            && self.is_host_path_hidden_lexical(&norm_path)
        {
            return Err(enoent());
        }

        let meta = fs::symlink_metadata(&norm_path)?;
        self.register_path_with_meta(norm_path, domain, &meta)
    }

    /// Resolves the host/cage target path and domain for creating a new child
    /// (`create`, `mkdir`, `symlink`, `mknod`).
    ///
    /// Blocks hidden Berth paths, synthetic `.metadata_never_index`, and
    /// `HideAllAiState` names with `EACCES` (`PermissionDenied`). Routes
    /// `RedirectToCage` top-level AI state names directly into `cage_home`.
    pub fn resolve_create_target(
        &self,
        parent_id: u64,
        name: &OsStr,
    ) -> io::Result<(PathBuf, BackingDomain)> {
        validate_mutating_child_name(name)?;

        if self.is_synthetic_never_index(parent_id, name) {
            return Err(eacces());
        }

        let parent = self.get_node(parent_id).ok_or_else(enoent)?;
        if !parent.is_dir {
            return Err(enotdir());
        }

        if parent_id == ROOT_NODE_ID && self.is_ai_state_root_name(name) {
            return match &self.overlay_mode {
                RootOverlayMode::HideAllAiState => Err(eacces()),
                RootOverlayMode::RedirectToCage(cage_home) => {
                    Ok((cage_home.join(name), BackingDomain::CageOverlay))
                }
            };
        }

        let target = parent.backing_path.join(name);
        if parent.domain == BackingDomain::HostRoot
            && self.is_hidden_child(parent_id, name, &target, None)
        {
            return Err(eacces());
        }

        Ok((target, parent.domain))
    }

    /// Validates and resolves both endpoints of a `rename` or hard `link` operation.
    ///
    /// Enforces hidden-path exclusions on BOTH endpoints (and prevents moving a
    /// directory that contains hidden Berth paths), and returns `EXDEV` if
    /// `src_domain != dst_domain`.
    pub fn resolve_rename_or_link_pair(
        &self,
        src_parent: u64,
        src_name: &OsStr,
        dst_parent: u64,
        dst_name: &OsStr,
    ) -> io::Result<(PathBuf, PathBuf, BackingDomain)> {
        let (src_path, src_domain) = self.resolve_create_target(src_parent, src_name)?;
        let (dst_path, dst_domain) = self.resolve_create_target(dst_parent, dst_name)?;

        if src_domain == BackingDomain::HostRoot
            && (self.is_ancestor_of_hidden_host_path(&src_path)
                || self.is_ancestor_of_hidden_host_path(&dst_path))
        {
            return Err(eacces());
        }

        if src_domain != dst_domain {
            return Err(exdev());
        }

        Ok((src_path, dst_path, src_domain))
    }

    /// Updates the stored `backing_path` after an intra-domain `rename`, keeping
    /// `node_id` and `generation` completely intact (and rebasing cached
    /// descendants if a directory was renamed).
    pub fn update_path_after_rename(
        &self,
        key: BackingKey,
        domain: BackingDomain,
        new_backing_path: PathBuf,
    ) {
        let norm_new = self.rebase_path(&new_backing_path, domain);
        let Some(id_ref) = self.id_by_key.get(&(domain, key)) else {
            return;
        };
        let node_id = *id_ref;
        drop(id_ref);

        let old_dir_prefix = if let Some(mut entry) = self.nodes_by_id.get_mut(&node_id) {
            let prev = std::mem::replace(&mut entry.backing_path, norm_new.clone());
            if entry.is_dir && prev != norm_new {
                Some(prev)
            } else {
                None
            }
        } else {
            None
        };

        if let Some(old_prefix) = old_dir_prefix {
            let ci = self.case_insensitive;
            for mut item in self.nodes_by_id.iter_mut() {
                if item.node_id == node_id || item.domain != domain {
                    continue;
                }
                if let Some((_, rem)) = strip_prefix_components(&item.backing_path, &old_prefix, ci)
                {
                    if !rem.as_os_str().is_empty() {
                        item.backing_path = norm_new.join(rem);
                    }
                }
            }
        }
    }

    /// Atomically updates stored `backing_path`s after an intra-domain `RENAME_EXCHANGE`
    /// swap (`path_a` <-> `path_b`, where `key_a` was originally at `path_a` and is now
    /// at `path_b`, and `key_b` was originally at `path_b` and is now at `path_a`).
    ///
    /// Rebases all cached descendants of `path_a` <-> `path_b` against their ORIGINAL
    /// prefixes in a single pass so swapped subtrees are never double-swapped.
    pub fn update_paths_after_exchange(
        &self,
        key_a: BackingKey,
        key_b: BackingKey,
        domain: BackingDomain,
        path_a: PathBuf,
        path_b: PathBuf,
    ) {
        let norm_a = self.rebase_path(&path_a, domain);
        let norm_b = self.rebase_path(&path_b, domain);
        if norm_a == norm_b {
            return;
        }

        let node_a_id = self.id_by_key.get(&(domain, key_a)).map(|r| *r);
        let node_b_id = self.id_by_key.get(&(domain, key_b)).map(|r| *r);

        let old_a_prefix = match node_a_id {
            Some(id) => {
                if let Some(mut entry) = self.nodes_by_id.get_mut(&id) {
                    let prev = std::mem::replace(&mut entry.backing_path, norm_b.clone());
                    if entry.is_dir { Some(prev) } else { None }
                } else {
                    Some(norm_a.clone())
                }
            }
            None => Some(norm_a.clone()),
        };

        let old_b_prefix = match node_b_id {
            Some(id) if Some(id) == node_a_id => None,
            Some(id) => {
                if let Some(mut entry) = self.nodes_by_id.get_mut(&id) {
                    let prev = std::mem::replace(&mut entry.backing_path, norm_a.clone());
                    if entry.is_dir { Some(prev) } else { None }
                } else {
                    Some(norm_b.clone())
                }
            }
            None => Some(norm_b.clone()),
        };

        if old_a_prefix.is_none() && old_b_prefix.is_none() {
            return;
        }

        let ci = self.case_insensitive;
        for mut item in self.nodes_by_id.iter_mut() {
            if Some(item.node_id) == node_a_id
                || Some(item.node_id) == node_b_id
                || item.domain != domain
            {
                continue;
            }
            if let Some(ref old_a) = old_a_prefix {
                if let Some((_, rem)) = strip_prefix_components(&item.backing_path, old_a, ci) {
                    if !rem.as_os_str().is_empty() {
                        item.backing_path = norm_b.join(rem);
                        continue;
                    }
                }
            }
            if let Some(ref old_b) = old_b_prefix {
                if let Some((_, rem)) = strip_prefix_components(&item.backing_path, old_b, ci) {
                    if !rem.as_os_str().is_empty() {
                        item.backing_path = norm_a.join(rem);
                    }
                }
            }
        }
    }

    /// Returns all top-level AI overlay names that currently exist in `cage_home`
    /// under `RootOverlayMode::RedirectToCage`, allowing `readdir("/")` to merge
    /// them without duplicates. Returns empty in `HideAllAiState`.
    pub fn synthetic_root_overlay_names(&self) -> Vec<OsString> {
        let RootOverlayMode::RedirectToCage(cage_home) = &self.overlay_mode else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for ai_name in AI_STATE_ROOT_NAMES {
            if fs::symlink_metadata(cage_home.join(ai_name)).is_ok() {
                names.push(OsString::from(ai_name));
            }
        }
        names
    }

    /// Returns a cached `Arc<File>` handle for positional `read_at`/`write_at`.
    ///
    /// Cached descriptors are NEVER opened with `O_APPEND` so positional `pwrite`
    /// writes at the requested offset on both Linux and macOS.
    pub fn open_cached_file(&self, node_id: u64, writable: bool) -> io::Result<Arc<File>> {
        if node_id == SYNTHETIC_NEVER_INDEX_NODE_ID && self.synthesize_metadata_never_index {
            return Err(eacces());
        }

        if self.fd_cache_enabled {
            let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(file) = cache.get(&(node_id, writable)) {
                return Ok(Arc::clone(file));
            }
        }

        let node = self.get_node(node_id).ok_or_else(enoent)?;
        if node.is_dir {
            return Err(eisdir());
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        if writable {
            opts.write(true);
        }
        // Explicitly never O_APPEND: Linux ignores `pwrite` offset on O_APPEND FDs.
        opts.append(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }

        let raw_file = match opts.open(&node.backing_path) {
            Ok(f) => f,
            Err(e) if self.fd_cache_enabled && is_fd_exhaustion_error(&e) => {
                self.evict_half_fd_cache();
                opts.open(&node.backing_path)?
            }
            Err(e) => return Err(e),
        };

        // Verify via `fstat` on the open FD (zero extra path lookup) that the backing
        // path was not atomically replaced by a different inode while evicted.
        let meta = raw_file.metadata()?;
        if Self::backing_key_from_meta(&meta) != node.backing_key {
            return Err(estale());
        }

        let file = Arc::new(raw_file);

        if self.fd_cache_enabled {
            let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.put((node_id, writable), Arc::clone(&file));
        }

        Ok(file)
    }

    /// Evicts approximately half of cached file descriptors (LRU-first) to recover
    /// from `EMFILE`/`ENFILE` descriptor pressure.
    fn evict_half_fd_cache(&self) -> usize {
        let evicted: Vec<Arc<File>> = {
            let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
            let len = cache.len();
            if len == 0 {
                return 0;
            }
            let to_evict = len.div_ceil(2);
            let mut dropped = Vec::with_capacity(to_evict);
            for _ in 0..to_evict {
                if let Some((_, f)) = cache.pop_lru() {
                    dropped.push(f);
                } else {
                    break;
                }
            }
            dropped
        };
        let count = evicted.len();
        drop(evicted);
        count
    }

    /// Opens an uncached `File` handle directly against `backing_path`.
    pub fn open_fresh_file(
        &self,
        backing_path: &Path,
        writable: bool,
        append: bool,
    ) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        if writable {
            opts.write(true);
        }
        if append {
            opts.append(true);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        opts.open(backing_path)
    }

    /// Evicts both read-only and read-write cached FDs for `node_id` without
    /// altering its stable node entry.
    pub fn invalidate_fd(&self, node_id: u64) {
        let mut cache = self.fd_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.pop(&(node_id, false));
        cache.pop(&(node_id, true));
    }

    /// Rewrites a host symlink target read via `readlink` into the virtual namespace.
    pub fn rewrite_readlink(&self, target: &OsStr) -> OsString {
        self.projection.rewrite_symlink_host_to_virtual(target)
    }

    /// Rewrites a virtual symlink target supplied to `symlink` into the host namespace.
    pub fn rewrite_symlink_target(&self, target: &OsStr) -> OsString {
        self.projection.rewrite_symlink_virtual_to_host(target)
    }

    /// Extracts `(st_dev, st_ino)` on Unix platforms.
    pub fn backing_key_from_meta(meta: &fs::Metadata) -> BackingKey {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            BackingKey {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            BackingKey { dev: 0, ino: 0 }
        }
    }

    fn upsert_node(
        &self,
        backing_path: PathBuf,
        domain: BackingDomain,
        key: BackingKey,
        is_dir: bool,
    ) -> NodeEntry {
        // Strict lock order: always acquire `id_by_key` before `nodes_by_id`.
        match self.id_by_key.entry((domain, key)) {
            dashmap::mapref::entry::Entry::Occupied(occ) => {
                let id = *occ.get();
                if let Some(mut existing) = self.nodes_by_id.get_mut(&id) {
                    existing.backing_path = backing_path;
                    existing.is_dir = is_dir;
                    return existing.clone();
                }
                let entry = NodeEntry {
                    node_id: id,
                    generation: self.fs_epoch,
                    domain,
                    backing_path,
                    backing_key: key,
                    is_dir,
                };
                self.nodes_by_id.insert(id, entry.clone());
                entry
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                let id = self.next_node_id.fetch_add(1, Ordering::Relaxed);
                let entry = NodeEntry {
                    node_id: id,
                    generation: self.fs_epoch,
                    domain,
                    backing_path,
                    backing_key: key,
                    is_dir,
                };
                self.nodes_by_id.insert(id, entry.clone());
                vac.insert(id);
                entry
            }
        }
    }

    fn lookup_parent_of(&self, node: &NodeEntry) -> io::Result<NodeEntry> {
        if node.node_id == ROOT_NODE_ID {
            return Ok(self.root_node());
        }
        match node.domain {
            BackingDomain::HostRoot => {
                if node.backing_path == self.backing_root {
                    return Ok(self.root_node());
                }
                let Some(parent_path) = node.backing_path.parent() else {
                    return Ok(self.root_node());
                };
                if parent_path == self.backing_root
                    || strip_prefix_components(parent_path, &self.backing_root, self.case_insensitive)
                        .is_none()
                {
                    return Ok(self.root_node());
                }
                self.register_path(parent_path.to_path_buf(), BackingDomain::HostRoot)
            }
            BackingDomain::CageOverlay => {
                let RootOverlayMode::RedirectToCage(cage_home) = &self.overlay_mode else {
                    return Ok(self.root_node());
                };
                let Some(parent_path) = node.backing_path.parent() else {
                    return Ok(self.root_node());
                };
                // Top-level overlay entry `<cage_home>/.claude`'s parent `..` is `/` (ROOT_NODE_ID),
                // NEVER `<cage_home>` itself.
                if parent_path == cage_home.as_path()
                    || strip_prefix_components(parent_path, cage_home, self.case_insensitive)
                        .is_none()
                {
                    return Ok(self.root_node());
                }
                self.register_path(parent_path.to_path_buf(), BackingDomain::CageOverlay)
            }
        }
    }

    fn is_ai_state_root_name(&self, name: &OsStr) -> bool {
        AI_STATE_ROOT_NAMES
            .iter()
            .any(|ai| os_str_eq(name, OsStr::new(ai), self.case_insensitive))
    }

    fn is_under_cage_home(&self, candidate: &Path, cage_home: &Path) -> bool {
        let norm = normalize_lexical(candidate);
        if strip_prefix_components(&norm, cage_home, self.case_insensitive).is_some() {
            return true;
        }
        if let Some(ref raw_cage) = self.raw_cage_home {
            if strip_prefix_components(&norm, raw_cage, self.case_insensitive).is_some() {
                return true;
            }
        }
        false
    }

    fn rebase_path(&self, path: &Path, domain: BackingDomain) -> PathBuf {
        let norm = normalize_lexical(path);
        match domain {
            BackingDomain::HostRoot => {
                if let Some((_, rem)) =
                    strip_prefix_components(&norm, &self.raw_backing_root, self.case_insensitive)
                {
                    if rem.as_os_str().is_empty() {
                        return self.backing_root.clone();
                    }
                    return self.backing_root.join(rem);
                }
                norm
            }
            BackingDomain::CageOverlay => {
                if let (RootOverlayMode::RedirectToCage(cage_home), Some(raw_cage)) =
                    (&self.overlay_mode, &self.raw_cage_home)
                {
                    if let Some((_, rem)) =
                        strip_prefix_components(&norm, raw_cage, self.case_insensitive)
                    {
                        if rem.as_os_str().is_empty() {
                            return cage_home.clone();
                        }
                        return cage_home.join(rem);
                    }
                }
                norm
            }
        }
    }

    fn is_host_path_hidden_lexical(&self, candidate: &Path) -> bool {
        let ci = self.case_insensitive;
        let norm = self.rebase_path(candidate, BackingDomain::HostRoot);

        if let Some((_, rel)) = strip_prefix_components(&norm, &self.backing_root, ci) {
            if !rel.as_os_str().is_empty() {
                for hidden_rel in &self.hidden_rel_paths {
                    if strip_prefix_components(&rel, hidden_rel, ci).is_some() {
                        return true;
                    }
                }
            }
        }

        for hidden_abs in &self.hidden_abs_paths {
            if strip_prefix_components(&norm, hidden_abs, ci).is_some() {
                return true;
            }
        }

        false
    }

    fn is_ancestor_of_hidden_host_path(&self, candidate: &Path) -> bool {
        let ci = self.case_insensitive;
        let norm = self.rebase_path(candidate, BackingDomain::HostRoot);

        if let Some((_, rel)) = strip_prefix_components(&norm, &self.backing_root, ci) {
            if !rel.as_os_str().is_empty() {
                for hidden_rel in &self.hidden_rel_paths {
                    if strip_prefix_components(hidden_rel, &rel, ci).is_some() {
                        return true;
                    }
                }
            }
        }

        false
    }
}

fn validate_lookup_name(name: &OsStr) -> io::Result<()> {
    let bytes = name.as_encoded_bytes();
    if bytes.is_empty() || bytes.contains(&b'/') || bytes.contains(&b'\0') {
        return Err(einval());
    }
    Ok(())
}

fn validate_mutating_child_name(name: &OsStr) -> io::Result<()> {
    validate_lookup_name(name)?;
    if name == OsStr::new(".") || name == OsStr::new("..") {
        return Err(einval());
    }
    Ok(())
}

/// Canonicalizes the longest existing prefix of `path` and re-appends any
/// non-existent tail components, keeping lexical normalization intact even for
/// paths that do not exist yet on disk.
fn canonicalize_best_effort(path: &Path) -> PathBuf {
    let norm = normalize_lexical(path);
    if let Ok(canon) = fs::canonicalize(&norm) {
        return canon;
    }

    let mut cur = norm.as_path();
    let mut tail: Vec<OsString> = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(fname) = cur.file_name() {
            tail.push(fname.to_os_string());
        }
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut out = canon_parent;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        cur = parent;
    }

    norm
}

fn push_unique_path(list: &mut Vec<PathBuf>, candidate: PathBuf, case_insensitive: bool) {
    let exists = list.iter().any(|p| {
        if !case_insensitive {
            p == &candidate
        } else {
            os_str_eq(p.as_os_str(), candidate.as_os_str(), true)
        }
    });
    if !exists {
        list.push(candidate);
    }
}

fn enoent() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ENOENT)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(io::ErrorKind::NotFound, "no such file or directory")
    }
}

fn eacces() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EACCES)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(io::ErrorKind::PermissionDenied, "permission denied")
    }
}

fn einval() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EINVAL)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid argument")
    }
}

fn enotdir() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ENOTDIR)
    }
    #[cfg(not(unix))]
    {
        io::Error::other("not a directory")
    }
}

fn eisdir() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EISDIR)
    }
    #[cfg(not(unix))]
    {
        io::Error::other("is a directory")
    }
}

fn exdev() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::EXDEV)
    }
    #[cfg(not(unix))]
    {
        io::Error::other("cross-device link")
    }
}

fn estale() -> io::Error {
    #[cfg(unix)]
    {
        io::Error::from_raw_os_error(libc::ESTALE)
    }
    #[cfg(not(unix))]
    {
        io::Error::other("stale file handle")
    }
}

fn is_fd_exhaustion_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(err.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE))
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_linux_projection(home: &Path) -> Arc<ProjectionTable> {
        Arc::new(ProjectionTable::for_linux(home.to_path_buf(), vec![]))
    }

    #[test]
    fn hidden_backing_inode_blocks_hardlink_and_future_creation() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let berth_cfg = home.join(".config/berth");
        let future_hidden = home.join(".local/state/berth");
        fs::create_dir_all(&berth_cfg).unwrap();
        fs::create_dir_all(home.join(".local/state")).unwrap();

        let secret_file = berth_cfg.join("berth.json");
        fs::write(&secret_file, b"{\"token\":\"secret\"}").unwrap();

        // Create a hardlink outside `.config/berth` pointing to the hidden file.
        let hardlink = home.join("sneaky_copy.json");
        fs::hard_link(&secret_file, &hardlink).unwrap();

        let vfs = VfsCore::new(VfsCoreConfig {
            backing_root: home.clone(),
            projection: make_linux_projection(&home),
            overlay_mode: RootOverlayMode::HideAllAiState,
            hidden_host_paths: vec![berth_cfg.clone(), secret_file.clone(), future_hidden.clone()],
            synthesize_metadata_never_index: false,
            fd_cache_capacity: 8,
        })
        .unwrap();

        // Hidden dir cannot be looked up.
        let dot_config = vfs.lookup_child(ROOT_NODE_ID, OsStr::new(".config")).unwrap();
        let err = vfs
            .lookup_child(dot_config.node_id, OsStr::new("berth"))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        // Hardlink to hidden `(dev, ino)` is blocked in BOTH `is_hidden_child` and `lookup_child`.
        assert!(vfs.is_hidden_child(ROOT_NODE_ID, OsStr::new("sneaky_copy.json"), &hardlink, None));
        let err = vfs
            .lookup_child(ROOT_NODE_ID, OsStr::new("sneaky_copy.json"))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        // Not-yet-existent hidden path `.local/state/berth` cannot be created by agents.
        let dot_local = vfs.lookup_child(ROOT_NODE_ID, OsStr::new(".local")).unwrap();
        let dot_state = vfs
            .lookup_child(dot_local.node_id, OsStr::new("state"))
            .unwrap();
        let create_err = vfs
            .resolve_create_target(dot_state.node_id, OsStr::new("berth"))
            .unwrap_err();
        assert_eq!(create_err.kind(), io::ErrorKind::PermissionDenied);

        // Moving an ancestor directory (`.config`) containing a hidden path is also refused.
        let mv_err = vfs
            .resolve_rename_or_link_pair(
                ROOT_NODE_ID,
                OsStr::new(".config"),
                ROOT_NODE_ID,
                OsStr::new("config_stolen"),
            )
            .unwrap_err();
        assert_eq!(mv_err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn redirect_to_cage_zero_host_pollution_and_overlay_readdir() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        // Place cage_home INSIDE hidden state_dir (just like real Linux Berth!).
        let state_dir = home.join(".local/state/berth");
        let cage_home = state_dir.join("cages/acct1");
        fs::create_dir_all(&cage_home).unwrap();

        // Pre-existing real host `.codex` must NEVER be leaked or touched.
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(home.join(".codex/auth.json"), b"REAL_HOST_SECRET").unwrap();

        // Cage has `.claude` only; `.claude.json` and `.codex` do not exist in cage yet.
        fs::create_dir_all(cage_home.join(".claude")).unwrap();
        fs::write(cage_home.join(".claude/settings.json"), b"{}").unwrap();

        let vfs = VfsCore::new(VfsCoreConfig {
            backing_root: home.clone(),
            projection: make_linux_projection(&home),
            overlay_mode: RootOverlayMode::RedirectToCage(cage_home.clone()),
            hidden_host_paths: vec![state_dir.clone()],
            synthesize_metadata_never_index: true,
            fd_cache_capacity: 8,
        })
        .unwrap();

        // Host `.codex` is hidden from host root `readdir`, and lookup returns ENOENT (not in cage).
        assert!(vfs.is_hidden_child(
            ROOT_NODE_ID,
            OsStr::new(".codex"),
            &home.join(".codex"),
            None
        ));
        assert_eq!(
            vfs.lookup_child(ROOT_NODE_ID, OsStr::new(".codex"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );

        // `synthetic_root_overlay_names()` lists ONLY entries existing in `cage_home`.
        assert_eq!(
            vfs.synthetic_root_overlay_names(),
            vec![OsString::from(".claude")]
        );

        // `.claude` resolves inside `CageOverlay` even though `cage_home` is inside hidden `state_dir`.
        let claude_dir = vfs.lookup_child(ROOT_NODE_ID, OsStr::new(".claude")).unwrap();
        assert_eq!(claude_dir.domain, BackingDomain::CageOverlay);
        assert!(claude_dir.is_dir);

        let settings = vfs
            .lookup_child(claude_dir.node_id, OsStr::new("settings.json"))
            .unwrap();
        assert_eq!(settings.domain, BackingDomain::CageOverlay);

        // `..` from top-level overlay `.claude` returns `ROOT_NODE_ID`, NOT `cage_home`!
        let parent_of_claude = vfs
            .lookup_child(claude_dir.node_id, OsStr::new(".."))
            .unwrap();
        assert_eq!(parent_of_claude.node_id, ROOT_NODE_ID);
        assert_eq!(parent_of_claude.domain, BackingDomain::HostRoot);

        // Creating `.claude.json` routes into `cage_home/.claude.json` without touching host!
        let (target_path, domain) = vfs
            .resolve_create_target(ROOT_NODE_ID, OsStr::new(".claude.json"))
            .unwrap();
        assert_eq!(domain, BackingDomain::CageOverlay);
        assert_eq!(target_path, canonicalize_best_effort(&cage_home).join(".claude.json"));
        assert!(!home.join(".claude.json").exists());
        assert!(!home.join(".claude").exists());

        // Synthetic `.metadata_never_index` is returned at root without existing on host.
        assert!(vfs.is_synthetic_never_index(ROOT_NODE_ID, OsStr::new(".metadata_never_index")));
        let never_idx = vfs
            .lookup_child(ROOT_NODE_ID, OsStr::new(".metadata_never_index"))
            .unwrap();
        assert_eq!(never_idx.node_id, SYNTHETIC_NEVER_INDEX_NODE_ID);
        assert!(!home.join(".metadata_never_index").exists());
    }

    #[test]
    fn hide_all_ai_state_blocks_lookup_readdir_create_and_rename() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(home.join(".claude.json"), b"{}").unwrap();
        fs::write(home.join("normal.txt"), b"hello").unwrap();

        let vfs = VfsCore::new(VfsCoreConfig {
            backing_root: home.clone(),
            projection: Arc::new(ProjectionTable::for_macos(home.clone())),
            overlay_mode: RootOverlayMode::HideAllAiState,
            hidden_host_paths: vec![],
            synthesize_metadata_never_index: true,
            fd_cache_capacity: 4,
        })
        .unwrap();

        assert!(vfs.synthetic_root_overlay_names().is_empty());

        for name in AI_STATE_ROOT_NAMES {
            assert!(vfs.is_hidden_child(
                ROOT_NODE_ID,
                OsStr::new(name),
                &home.join(name),
                None
            ));
            assert_eq!(
                vfs.lookup_child(ROOT_NODE_ID, OsStr::new(name))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(
                vfs.resolve_create_target(ROOT_NODE_ID, OsStr::new(name))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                vfs.resolve_rename_or_link_pair(
                    ROOT_NODE_ID,
                    OsStr::new("normal.txt"),
                    ROOT_NODE_ID,
                    OsStr::new(name),
                )
                .unwrap_err()
                .kind(),
                io::ErrorKind::PermissionDenied
            );
        }

        // Case-insensitive APFS bypass attempt (`.CLAUDE`) is also blocked on MacOsNative.
        assert_eq!(
            vfs.lookup_child(ROOT_NODE_ID, OsStr::new(".CLAUDE"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            vfs.resolve_create_target(ROOT_NODE_ID, OsStr::new(".CLAUDE"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn cross_domain_rename_returns_exdev_and_intra_domain_preserves_node_id() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let cage = tmp.path().join("cage");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(cage.join(".claude")).unwrap();
        fs::write(home.join("a.txt"), b"host data").unwrap();
        fs::write(cage.join(".claude/tmp.json"), b"{}").unwrap();

        let vfs = VfsCore::new(VfsCoreConfig {
            backing_root: home.clone(),
            projection: make_linux_projection(&home),
            overlay_mode: RootOverlayMode::RedirectToCage(cage.clone()),
            hidden_host_paths: vec![],
            synthesize_metadata_never_index: false,
            fd_cache_capacity: 4,
        })
        .unwrap();

        let claude = vfs.lookup_child(ROOT_NODE_ID, OsStr::new(".claude")).unwrap();
        let host_file = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("a.txt")).unwrap();

        // Cross-domain rename: CageOverlay -> HostRoot must return EXDEV.
        let cross_err = vfs
            .resolve_rename_or_link_pair(
                claude.node_id,
                OsStr::new("tmp.json"),
                ROOT_NODE_ID,
                OsStr::new("escaped.json"),
            )
            .unwrap_err();
        #[cfg(unix)]
        assert_eq!(cross_err.raw_os_error(), Some(libc::EXDEV));
        #[cfg(not(unix))]
        let _ = cross_err;

        // Cross-domain rename: HostRoot -> CageOverlay must return EXDEV.
        let cross_err2 = vfs
            .resolve_rename_or_link_pair(
                ROOT_NODE_ID,
                OsStr::new("a.txt"),
                ROOT_NODE_ID,
                OsStr::new(".claude.json"),
            )
            .unwrap_err();
        #[cfg(unix)]
        assert_eq!(cross_err2.raw_os_error(), Some(libc::EXDEV));
        #[cfg(not(unix))]
        let _ = cross_err2;

        // Intra-domain rename preserves `node_id` and `generation` while updating `backing_path`.
        let (src, dst, domain) = vfs
            .resolve_rename_or_link_pair(
                ROOT_NODE_ID,
                OsStr::new("a.txt"),
                ROOT_NODE_ID,
                OsStr::new("b.txt"),
            )
            .unwrap();
        assert_eq!(domain, BackingDomain::HostRoot);
        fs::rename(&src, &dst).unwrap();
        vfs.update_path_after_rename(host_file.backing_key, domain, dst.clone());

        let renamed = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("b.txt")).unwrap();
        assert_eq!(renamed.node_id, host_file.node_id);
        assert_eq!(renamed.generation, host_file.generation);
        assert_eq!(renamed.backing_path, dst);
    }

    #[cfg(unix)]
    #[test]
    fn fd_cache_positional_write_not_o_append_and_identity_survives_eviction() {
        use std::os::unix::fs::FileExt;

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join("f1.txt"), b"AAAAAAAAAA").unwrap();
        fs::write(home.join("f2.txt"), b"2222222222").unwrap();
        fs::write(home.join("f3.txt"), b"3333333333").unwrap();

        let vfs = VfsCore::new(VfsCoreConfig {
            backing_root: home.clone(),
            projection: make_linux_projection(&home),
            overlay_mode: RootOverlayMode::HideAllAiState,
            hidden_host_paths: vec![],
            synthesize_metadata_never_index: false,
            fd_cache_capacity: 2,
        })
        .unwrap();

        let n1 = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("f1.txt")).unwrap();
        let n2 = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("f2.txt")).unwrap();
        let n3 = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("f3.txt")).unwrap();

        // Positional write at offset 2 must overwrite bytes 2..5 (NOT append!).
        let fh1 = vfs.open_cached_file(n1.node_id, true).unwrap();
        fh1.write_at(b"BBB", 2).unwrap();
        let mut buf = [0u8; 10];
        fh1.read_at(&mut buf, 0).unwrap();
        assert_eq!(&buf, b"AABBBAAAAA");
        assert_eq!(fs::read(home.join("f1.txt")).unwrap(), b"AABBBAAAAA");

        // Trigger LRU eviction of `n1` by opening `n2` and `n3` with capacity=2.
        let _fh2 = vfs.open_cached_file(n2.node_id, false).unwrap();
        let _fh3 = vfs.open_cached_file(n3.node_id, false).unwrap();
        vfs.invalidate_fd(n1.node_id);

        // Stable `node_id` and `generation` outlive FD eviction.
        let n1_again = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("f1.txt")).unwrap();
        assert_eq!(n1_again.node_id, n1.node_id);
        assert_eq!(n1_again.generation, n1.generation);

        let fh1_reopened = vfs.open_cached_file(n1.node_id, false).unwrap();
        let mut check = [0u8; 3];
        fh1_reopened.read_at(&mut check, 2).unwrap();
        assert_eq!(&check, b"BBB");
    }

    #[test]
    fn bidirectional_symlink_rewriting() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let proj = Arc::new(ProjectionTable::for_macos(PathBuf::from("/Users/alice")));
        let vfs = VfsCore::new(VfsCoreConfig {
            backing_root: home,
            projection: proj,
            overlay_mode: RootOverlayMode::HideAllAiState,
            hidden_host_paths: vec![],
            synthesize_metadata_never_index: false,
            fd_cache_capacity: 4,
        })
        .unwrap();

        assert_eq!(
            vfs.rewrite_readlink(OsStr::new("/Users/alice/code/lib")),
            OsString::from("/Users/Shared/dev/code/lib")
        );
        assert_eq!(
            vfs.rewrite_readlink(OsStr::new("/private/Users/alice/code/lib")),
            OsString::from("/Users/Shared/dev/code/lib")
        );
        assert_eq!(
            vfs.rewrite_symlink_target(OsStr::new("/Users/Shared/dev/code/lib")),
            OsString::from("/Users/alice/code/lib")
        );
        assert_eq!(
            vfs.rewrite_readlink(OsStr::new("../relative/file")),
            OsString::from("../relative/file")
        );
        assert_eq!(
            vfs.rewrite_symlink_target(OsStr::new("../relative/file")),
            OsString::from("../relative/file")
        );
    }

    #[test]
    fn nofile_limit_clamping_and_raise_soft_limit() {
        assert_eq!(clamp_fd_cache_capacity(0, 16_384), 0);
        assert_eq!(clamp_fd_cache_capacity(512, 16_384), 512);
        assert_eq!(clamp_fd_cache_capacity(1024, 16_384), 512);
        assert_eq!(clamp_fd_cache_capacity(512, 256), 128);
        assert_eq!(clamp_fd_cache_capacity(512, 64), 32);
        assert_eq!(clamp_fd_cache_capacity(512, 16), 32);
        assert_eq!(clamp_fd_cache_capacity(8, 16_384), 8);
        assert_eq!(clamp_fd_cache_capacity(512, u64::MAX), 512);

        let effective = raise_nofile_soft_limit(16_384);
        assert!(effective >= 32);
        // Never lowers current limit when called with a smaller target.
        let after_smaller = raise_nofile_soft_limit(16);
        assert!(after_smaller >= effective);
    }

    #[cfg(unix)]
    #[test]
    fn open_cached_file_returns_estale_when_backing_inode_replaced() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let target = home.join("config.txt");
        let replacement = home.join("config.txt.new");
        fs::write(&target, b"original").unwrap();

        let vfs = VfsCore::new(VfsCoreConfig {
            backing_root: home.clone(),
            projection: make_linux_projection(&home),
            overlay_mode: RootOverlayMode::HideAllAiState,
            hidden_host_paths: vec![],
            synthesize_metadata_never_index: false,
            fd_cache_capacity: 8,
        })
        .unwrap();

        let orig = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("config.txt")).unwrap();
        let _fh = vfs.open_cached_file(orig.node_id, false).unwrap();
        vfs.invalidate_fd(orig.node_id);

        // Atomically replace the backing file with a fresh inode at the same path.
        fs::write(&replacement, b"replaced").unwrap();
        fs::rename(&replacement, &target).unwrap();

        let err = vfs.open_cached_file(orig.node_id, false).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ESTALE));
    }

    #[test]
    fn evict_half_fd_cache_reduces_cached_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        for i in 0..4 {
            fs::write(home.join(format!("f{i}.txt")), b"data").unwrap();
        }

        let vfs = VfsCore::new(VfsCoreConfig {
            backing_root: home.clone(),
            projection: make_linux_projection(&home),
            overlay_mode: RootOverlayMode::HideAllAiState,
            hidden_host_paths: vec![],
            synthesize_metadata_never_index: false,
            fd_cache_capacity: 8,
        })
        .unwrap();
        assert_eq!(vfs.fd_cache_capacity(), 8);

        for i in 0..4 {
            let name = format!("f{i}.txt");
            let n = vfs.lookup_child(ROOT_NODE_ID, OsStr::new(&name)).unwrap();
            let _ = vfs.open_cached_file(n.node_id, false).unwrap();
        }
        assert_eq!(vfs.evict_half_fd_cache(), 2);
        assert_eq!(vfs.evict_half_fd_cache(), 1);
        assert_eq!(vfs.evict_half_fd_cache(), 1);
        assert_eq!(vfs.evict_half_fd_cache(), 0);
    }

    #[test]
    fn register_path_with_meta_preserves_identity_and_hides_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let secret_dir = home.join(".config/berth");
        fs::create_dir_all(&secret_dir).unwrap();
        let secret = secret_dir.join("token.json");
        fs::write(&secret, b"secret").unwrap();
        let normal = home.join("hello.txt");
        fs::write(&normal, b"hello").unwrap();

        let vfs = VfsCore::new(VfsCoreConfig {
            backing_root: home.clone(),
            projection: make_linux_projection(&home),
            overlay_mode: RootOverlayMode::HideAllAiState,
            hidden_host_paths: vec![secret_dir.clone()],
            synthesize_metadata_never_index: false,
            fd_cache_capacity: 8,
        })
        .unwrap();

        let normal_meta = fs::symlink_metadata(&normal).unwrap();
        let via_meta = vfs
            .register_path_with_meta(normal.clone(), BackingDomain::HostRoot, &normal_meta)
            .unwrap();
        let via_path = vfs
            .register_path(normal.clone(), BackingDomain::HostRoot)
            .unwrap();
        assert_eq!(via_meta.node_id, via_path.node_id);
        assert_eq!(via_meta.generation, via_path.generation);

        let secret_meta = fs::symlink_metadata(&secret).unwrap();
        let err = vfs
            .register_path_with_meta(secret, BackingDomain::HostRoot, &secret_meta)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn update_paths_after_exchange_rebases_both_subtrees_in_one_pass() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(home.join("dir_a/sub")).unwrap();
        fs::create_dir_all(home.join("dir_b/sub")).unwrap();
        fs::write(home.join("dir_a/sub/from_a.txt"), b"AAA").unwrap();
        fs::write(home.join("dir_b/sub/from_b.txt"), b"BBB").unwrap();
        fs::write(home.join("solo.txt"), b"SOLO").unwrap();

        let vfs = VfsCore::new(VfsCoreConfig {
            backing_root: home.clone(),
            projection: make_linux_projection(&home),
            overlay_mode: RootOverlayMode::HideAllAiState,
            hidden_host_paths: vec![],
            synthesize_metadata_never_index: false,
            fd_cache_capacity: 8,
        })
        .unwrap();

        let dir_a = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("dir_a")).unwrap();
        let sub_a = vfs.lookup_child(dir_a.node_id, OsStr::new("sub")).unwrap();
        let file_a = vfs
            .lookup_child(sub_a.node_id, OsStr::new("from_a.txt"))
            .unwrap();

        let dir_b = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("dir_b")).unwrap();
        let sub_b = vfs.lookup_child(dir_b.node_id, OsStr::new("sub")).unwrap();
        let file_b = vfs
            .lookup_child(sub_b.node_id, OsStr::new("from_b.txt"))
            .unwrap();

        let canon_home = canonicalize_best_effort(&home);
        let path_a = canon_home.join("dir_a");
        let path_b = canon_home.join("dir_b");

        // Swap on disk and update via single-pass exchange.
        let swap_tmp = home.join(".swap_tmp");
        fs::rename(home.join("dir_a"), &swap_tmp).unwrap();
        fs::rename(home.join("dir_b"), home.join("dir_a")).unwrap();
        fs::rename(&swap_tmp, home.join("dir_b")).unwrap();

        vfs.update_paths_after_exchange(
            dir_a.backing_key,
            dir_b.backing_key,
            BackingDomain::HostRoot,
            path_a.clone(),
            path_b.clone(),
        );

        assert_eq!(vfs.get_node(dir_a.node_id).unwrap().backing_path, path_b);
        assert_eq!(vfs.get_node(dir_b.node_id).unwrap().backing_path, path_a);
        assert_eq!(
            vfs.get_node(sub_a.node_id).unwrap().backing_path,
            path_b.join("sub")
        );
        assert_eq!(
            vfs.get_node(file_a.node_id).unwrap().backing_path,
            path_b.join("sub/from_a.txt")
        );
        assert_eq!(
            vfs.get_node(sub_b.node_id).unwrap().backing_path,
            path_a.join("sub")
        );
        assert_eq!(
            vfs.get_node(file_b.node_id).unwrap().backing_path,
            path_a.join("sub/from_b.txt")
        );

        // Also test dir <-> regular-file exchange.
        let solo = vfs.lookup_child(ROOT_NODE_ID, OsStr::new("solo.txt")).unwrap();
        let solo_path = canon_home.join("solo.txt");
        fs::rename(home.join("dir_b"), &swap_tmp).unwrap();
        fs::rename(home.join("solo.txt"), home.join("dir_b")).unwrap();
        fs::rename(&swap_tmp, home.join("solo.txt")).unwrap();

        vfs.update_paths_after_exchange(
            dir_a.backing_key,
            solo.backing_key,
            BackingDomain::HostRoot,
            path_b.clone(),
            solo_path.clone(),
        );

        assert_eq!(vfs.get_node(dir_a.node_id).unwrap().backing_path, solo_path);
        assert_eq!(vfs.get_node(solo.node_id).unwrap().backing_path, path_b);
        assert_eq!(
            vfs.get_node(file_a.node_id).unwrap().backing_path,
            solo_path.join("sub/from_a.txt")
        );
    }
}
