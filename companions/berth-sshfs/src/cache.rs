//! Stable FUSE inode table, write-through metadata cache, and in-flight write barrier.
//!
//! Design invariants:
//! - The internal mutex is NEVER held across any `.await` or kernel `/dev/fuse` write.
//! - Hardlinks share one `ino` with multiple canonical paths (`BTreeSet<String>`).
//! - Unlinked inodes remain addressable until kernel `FUSE_FORGET` drops `nlookup` to `0`.
//! - Write-through semantics: mutations acquire a [`WriteGuard`] from [`InFlightWriteBarrier`]
//!   and only update cached metadata AFTER the remote SFTP RPC commits.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::fuse_wire::{FUSE_ROOT_ID, FuseAttr};
use crate::sftp_wire::{ReaddirPlusEntry, SftpAttrs};

/// Cache TTL and default/forced ownership settings.
#[derive(Debug, Clone)]
pub struct CacheConfig {
    pub attr_ttl: Duration,
    pub entry_ttl: Duration,
    pub dir_ttl: Duration,
    pub default_uid: u32,
    pub default_gid: u32,
    pub force_uid: Option<u32>,
    pub force_gid: Option<u32>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            attr_ttl: Duration::from_secs(1),
            entry_ttl: Duration::from_secs(1),
            dir_ttl: Duration::from_secs(1),
            default_uid: 0,
            default_gid: 0,
            force_uid: None,
            force_gid: None,
        }
    }
}

/// Snapshot returned after inserting or looking up an inode in [`InodeTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InodeSnapshot {
    pub ino: u64,
    pub generation: u64,
    pub rel_path: String,
    pub attr: FuseAttr,
}

/// Lock-free plan of kernel invalidation actions produced by [`InodeTable`].
///
/// The [`InodeTable`] mutex is already released before this struct is returned,
/// so [`crate::notify_worker::NotifyWorker`] can safely write to `/dev/fuse`
/// without risking AB-BA deadlocks with concurrent FUSE lookup/read handlers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InvalPlan {
    pub entry_invals: Vec<(u64, String)>,
    pub inode_invals: Vec<u64>,
}

#[derive(Debug, Clone)]
struct CachedAttr {
    attr: FuseAttr,
    fetched_at: Instant,
}

#[derive(Debug, Clone)]
struct CachedDir {
    entries: Vec<ReaddirPlusEntry>,
    fetched_at: Instant,
}

#[derive(Debug)]
struct InodeEntry {
    generation: u64,
    nlookup: u64,
    paths: BTreeSet<String>,
    primary_path: String,
    unlinked: bool,
    cached_attr: Option<CachedAttr>,
    cached_dir: Option<CachedDir>,
}

struct InodeTableState {
    next_ino: u64,
    next_gen: u64,
    entries: HashMap<u64, InodeEntry>,
    path_to_ino: HashMap<String, u64>,
    children: HashMap<u64, BTreeMap<String, u64>>,
}

/// Thread-safe FUSE inode table and short-lived metadata cache.
pub struct InodeTable {
    remote_root: String,
    config: CacheConfig,
    state: Mutex<InodeTableState>,
}

impl InodeTable {
    /// Creates a new inode table anchored at `remote_root` (e.g. `"/workspace"` or `"/"`).
    #[must_use]
    pub fn new(remote_root: &str, config: CacheConfig) -> Self {
        let remote_root = normalize_remote_root(remote_root);
        let mut entries = HashMap::new();
        let mut path_to_ino = HashMap::new();
        let mut root_paths = BTreeSet::new();
        root_paths.insert("/".to_owned());

        entries.insert(
            FUSE_ROOT_ID,
            InodeEntry {
                generation: 1,
                nlookup: 1,
                paths: root_paths,
                primary_path: "/".to_owned(),
                unlinked: false,
                cached_attr: None,
                cached_dir: None,
            },
        );
        path_to_ino.insert("/".to_owned(), FUSE_ROOT_ID);

        Self {
            remote_root,
            config,
            state: Mutex::new(InodeTableState {
                next_ino: FUSE_ROOT_ID + 1,
                next_gen: 2,
                entries,
                path_to_ino,
                children: HashMap::new(),
            }),
        }
    }

    #[must_use]
    pub fn remote_root(&self) -> &str {
        &self.remote_root
    }

    #[must_use]
    pub fn config(&self) -> &CacheConfig {
        &self.config
    }

    /// Resolves a canonical relative path (e.g. `"/dir/file"`) to the full remote SFTP path.
    #[must_use]
    pub fn to_remote_path(&self, rel_path: &str) -> String {
        join_remote_root(&self.remote_root, rel_path)
    }

    /// Converts an incoming server path (either relative `"/a/b"` or prefixed with `remote_root`)
    /// into a canonical relative path under `"/"`.
    #[must_use]
    pub fn normalize_server_path(&self, server_path: &str) -> String {
        let cleaned = normalize_rel_path(server_path);
        if self.remote_root != "/" {
            if cleaned == self.remote_root {
                return "/".to_owned();
            }
            if let Some(rest) = cleaned.strip_prefix(&self.remote_root)
                && rest.starts_with('/')
            {
                return normalize_rel_path(rest);
            }
        }
        cleaned
    }

    /// Returns the canonical relative path of an inode, if live in the table.
    #[must_use]
    pub fn rel_path(&self, ino: u64) -> Option<String> {
        let state = self.state.lock().ok()?;
        state.entries.get(&ino).map(|e| e.primary_path.clone())
    }

    /// Returns the full remote SFTP path of an inode, if live in the table.
    #[must_use]
    pub fn remote_path(&self, ino: u64) -> Option<String> {
        self.rel_path(ino).map(|rel| self.to_remote_path(&rel))
    }

    /// Computes `(child_rel_path, child_remote_path)` for `(parent_ino, child_name)`.
    pub fn resolve_child(&self, parent_ino: u64, name: &str) -> Result<(String, String), i32> {
        let parent_rel = self.rel_path(parent_ino).ok_or(libc::ENOENT)?;
        let child_rel = canonical_join(&parent_rel, name)?;
        let child_remote = self.to_remote_path(&child_rel);
        Ok((child_rel, child_remote))
    }

    /// Looks up the `ino` currently bound to canonical `rel_path`, if any.
    #[must_use]
    pub fn ino_of_path(&self, rel_path: &str) -> Option<u64> {
        let norm = normalize_rel_path(rel_path);
        self.state
            .lock()
            .ok()
            .and_then(|s| s.path_to_ino.get(&norm).copied())
    }

    /// Returns the current FUSE `nlookup` refcount for `ino` (0 if absent).
    #[must_use]
    pub fn nlookup_of(&self, ino: u64) -> u64 {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.entries.get(&ino).map(|e| e.nlookup))
            .unwrap_or(0)
    }

    /// Returns total live inode entries in the table (including root).
    #[must_use]
    pub fn inode_count(&self) -> usize {
        self.state.lock().map(|s| s.entries.len()).unwrap_or(0)
    }

    /// Returns fresh cached attributes for `ino` if still within `attr_ttl`.
    #[must_use]
    pub fn get_cached_attr(&self, ino: u64) -> Option<FuseAttr> {
        let state = self.state.lock().ok()?;
        let entry = state.entries.get(&ino)?;
        let cached = entry.cached_attr.as_ref()?;
        if cached.fetched_at.elapsed() <= self.config.attr_ttl {
            Some(cached.attr)
        } else {
            None
        }
    }

    /// Converts remote SFTP attributes into [`FuseAttr`] using configured default/forced ownership.
    #[must_use]
    pub fn map_sftp_attr(&self, ino: u64, attrs: &SftpAttrs, link_count: u32) -> FuseAttr {
        FuseAttr::from_sftp(
            ino,
            attrs,
            self.config.default_uid,
            self.config.default_gid,
            self.config.force_uid,
            self.config.force_gid,
            link_count,
        )
    }

    /// Updates cached attributes for an existing `ino` after a remote RPC succeeds.
    pub fn update_attr(&self, ino: u64, attrs: &SftpAttrs) -> Option<FuseAttr> {
        let mut state = self.state.lock().ok()?;
        let entry = state.entries.get_mut(&ino)?;
        let link_count = entry.paths.len().max(1) as u32;
        let fuse_attr = self.map_sftp_attr(ino, attrs, link_count);
        entry.cached_attr = Some(CachedAttr {
            attr: fuse_attr,
            fetched_at: Instant::now(),
        });
        Some(fuse_attr)
    }

    /// Inserts or refreshes a child entry under `parent_ino`, optionally incrementing `nlookup`.
    pub fn lookup_or_insert(
        &self,
        parent_ino: u64,
        name: &str,
        attrs: &SftpAttrs,
        inc_nlookup: bool,
    ) -> Result<InodeSnapshot, i32> {
        let mut state = self.state.lock().map_err(|_| libc::EIO)?;
        let parent_rel = state
            .entries
            .get(&parent_ino)
            .map(|e| e.primary_path.clone())
            .ok_or(libc::ENOENT)?;
        let child_rel = canonical_join(&parent_rel, name)?;

        let ino = if let Some(&existing_ino) = state.path_to_ino.get(&child_rel) {
            existing_ino
        } else {
            let new_ino = state.next_ino;
            state.next_ino += 1;
            let gen_id = state.next_gen;
            state.next_gen += 1;
            let mut paths = BTreeSet::new();
            paths.insert(child_rel.clone());
            state.entries.insert(
                new_ino,
                InodeEntry {
                    generation: gen_id,
                    nlookup: 0,
                    paths,
                    primary_path: child_rel.clone(),
                    unlinked: false,
                    cached_attr: None,
                    cached_dir: None,
                },
            );
            state.path_to_ino.insert(child_rel.clone(), new_ino);
            new_ino
        };

        state
            .children
            .entry(parent_ino)
            .or_default()
            .insert(name.to_owned(), ino);

        let entry = state.entries.get_mut(&ino).ok_or(libc::EIO)?;
        if inc_nlookup {
            entry.nlookup = entry.nlookup.saturating_add(1);
        }
        let link_count = entry.paths.len().max(1) as u32;
        let attr = self.map_sftp_attr(ino, attrs, link_count);
        entry.cached_attr = Some(CachedAttr {
            attr,
            fetched_at: Instant::now(),
        });

        Ok(InodeSnapshot {
            ino,
            generation: entry.generation,
            rel_path: child_rel,
            attr,
        })
    }

    /// Records a newly created hardlink pointing `(new_parent_ino, new_name)` to `existing_ino`.
    pub fn record_hardlink(
        &self,
        existing_ino: u64,
        new_parent_ino: u64,
        new_name: &str,
        attrs: &SftpAttrs,
    ) -> Result<InodeSnapshot, i32> {
        let mut state = self.state.lock().map_err(|_| libc::EIO)?;
        let parent_rel = state
            .entries
            .get(&new_parent_ino)
            .map(|e| e.primary_path.clone())
            .ok_or(libc::ENOENT)?;
        let new_rel = canonical_join(&parent_rel, new_name)?;

        if !state.entries.contains_key(&existing_ino) {
            return Err(libc::ENOENT);
        }

        // Invalidate target parent dir listing.
        if let Some(p) = state.entries.get_mut(&new_parent_ino) {
            p.cached_dir = None;
        }

        state.path_to_ino.insert(new_rel.clone(), existing_ino);
        state
            .children
            .entry(new_parent_ino)
            .or_default()
            .insert(new_name.to_owned(), existing_ino);

        let entry = state.entries.get_mut(&existing_ino).ok_or(libc::ENOENT)?;
        entry.paths.insert(new_rel.clone());
        entry.unlinked = false;
        entry.nlookup = entry.nlookup.saturating_add(1);
        let link_count = entry.paths.len().max(1) as u32;
        let attr = self.map_sftp_attr(existing_ino, attrs, link_count);
        entry.cached_attr = Some(CachedAttr {
            attr,
            fetched_at: Instant::now(),
        });

        Ok(InodeSnapshot {
            ino: existing_ino,
            generation: entry.generation,
            rel_path: new_rel,
            attr,
        })
    }

    /// Records a committed `UNLINK` or `RMDIR`, preserving other hardlinks or open-unlinked inodes.
    pub fn record_unlink(&self, parent_ino: u64, name: &str) -> Option<u64> {
        let mut state = self.state.lock().ok()?;
        let parent_rel = state.entries.get(&parent_ino)?.primary_path.clone();
        let child_rel = canonical_join(&parent_rel, name).ok()?;

        if let Some(p) = state.entries.get_mut(&parent_ino) {
            p.cached_dir = None;
        }
        if let Some(kids) = state.children.get_mut(&parent_ino) {
            kids.remove(name);
        }
        let child_ino = state.path_to_ino.remove(&child_rel)?;

        if let Some(entry) = state.entries.get_mut(&child_ino) {
            entry.paths.remove(&child_rel);
            entry.cached_attr = None;
            entry.cached_dir = None;
            if let Some(next_primary) = entry.paths.iter().next().cloned() {
                entry.primary_path = next_primary;
            } else {
                entry.unlinked = true;
            }
            if entry.nlookup == 0 && entry.unlinked && child_ino != FUSE_ROOT_ID {
                state.entries.remove(&child_ino);
                state.children.remove(&child_ino);
            }
        }
        Some(child_ino)
    }

    /// Records a committed `RENAME` / `posix-rename@openssh.com`, updating path mappings,
    /// replacing any overwritten destination inode, and rewriting directory subtree prefixes.
    pub fn record_rename(
        &self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
    ) -> Result<(), i32> {
        let mut state = self.state.lock().map_err(|_| libc::EIO)?;
        let old_parent_rel = state
            .entries
            .get(&old_parent)
            .map(|e| e.primary_path.clone())
            .ok_or(libc::ENOENT)?;
        let new_parent_rel = state
            .entries
            .get(&new_parent)
            .map(|e| e.primary_path.clone())
            .ok_or(libc::ENOENT)?;
        let old_rel = canonical_join(&old_parent_rel, old_name)?;
        let new_rel = canonical_join(&new_parent_rel, new_name)?;

        if let Some(p) = state.entries.get_mut(&old_parent) {
            p.cached_dir = None;
        }
        if let Some(p) = state.entries.get_mut(&new_parent) {
            p.cached_dir = None;
        }

        if old_rel == new_rel {
            return Ok(());
        }

        // Remove destination entry if overwritten.
        if let Some(replaced_ino) = state.path_to_ino.remove(&new_rel)
            && let Some(entry) = state.entries.get_mut(&replaced_ino)
        {
            entry.paths.remove(&new_rel);
            entry.cached_attr = None;
            if let Some(next_p) = entry.paths.iter().next().cloned() {
                entry.primary_path = next_p;
            } else {
                entry.unlinked = true;
            }
            if entry.nlookup == 0 && entry.unlinked && replaced_ino != FUSE_ROOT_ID {
                state.entries.remove(&replaced_ino);
                state.children.remove(&replaced_ino);
            }
        }

        if let Some(kids) = state.children.get_mut(&old_parent) {
            kids.remove(old_name);
        }

        let Some(moved_ino) = state.path_to_ino.remove(&old_rel) else {
            return Ok(());
        };

        state.path_to_ino.insert(new_rel.clone(), moved_ino);
        state
            .children
            .entry(new_parent)
            .or_default()
            .insert(new_name.to_owned(), moved_ino);

        if let Some(entry) = state.entries.get_mut(&moved_ino) {
            entry.paths.remove(&old_rel);
            entry.paths.insert(new_rel.clone());
            if entry.primary_path == old_rel {
                entry.primary_path = new_rel.clone();
            }
            entry.cached_attr = None;
        }

        // Rewrite cached descendant paths if `old_rel` was a directory.
        let old_prefix = format!("{old_rel}/");
        let new_prefix = format!("{new_rel}/");
        let descendant_moves: Vec<(String, String, u64)> = state
            .path_to_ino
            .iter()
            .filter_map(|(p, &ino)| {
                p.strip_prefix(&old_prefix)
                    .map(|suffix| (p.clone(), format!("{new_prefix}{suffix}"), ino))
            })
            .collect();

        for (from, to, ino) in descendant_moves {
            state.path_to_ino.remove(&from);
            state.path_to_ino.insert(to.clone(), ino);
            if let Some(entry) = state.entries.get_mut(&ino) {
                entry.paths.remove(&from);
                entry.paths.insert(to.clone());
                if entry.primary_path == from {
                    entry.primary_path = to;
                }
                entry.cached_attr = None;
            }
        }

        Ok(())
    }

    /// Processes kernel `FUSE_FORGET` / `FUSE_BATCH_FORGET` refcount release.
    pub fn forget(&self, ino: u64, nlookup: u64) {
        if ino == FUSE_ROOT_ID {
            return;
        }
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let should_remove = if let Some(entry) = state.entries.get_mut(&ino) {
            entry.nlookup = entry.nlookup.saturating_sub(nlookup);
            entry.nlookup == 0
        } else {
            false
        };
        if should_remove && let Some(removed) = state.entries.remove(&ino) {
            state.children.remove(&ino);
            for path in &removed.paths {
                if state.path_to_ino.get(path) == Some(&ino) {
                    state.path_to_ino.remove(path);
                }
                if let Some((parent_rel, child_name)) = split_parent_name(path)
                    && let Some(&parent_ino) = state.path_to_ino.get(parent_rel)
                    && let Some(kids) = state.children.get_mut(&parent_ino)
                    && kids.get(child_name) == Some(&ino)
                {
                    kids.remove(child_name);
                }
            }
        }
    }

    /// Invalidates cached attributes for a single inode.
    pub fn invalidate_attr(&self, ino: u64) {
        if let Ok(mut state) = self.state.lock()
            && let Some(entry) = state.entries.get_mut(&ino)
        {
            entry.cached_attr = None;
        }
    }

    /// Invalidates cached directory listing for a single directory inode.
    pub fn invalidate_dir(&self, ino: u64) {
        if let Ok(mut state) = self.state.lock()
            && let Some(entry) = state.entries.get_mut(&ino)
        {
            entry.cached_dir = None;
        }
    }

    /// Returns a fresh cached directory listing if still within `dir_ttl`.
    #[must_use]
    pub fn get_cached_dir(&self, ino: u64) -> Option<Vec<ReaddirPlusEntry>> {
        let state = self.state.lock().ok()?;
        let entry = state.entries.get(&ino)?;
        let cached = entry.cached_dir.as_ref()?;
        if cached.fetched_at.elapsed() <= self.config.dir_ttl {
            Some(cached.entries.clone())
        } else {
            None
        }
    }

    /// Stores a directory listing snapshot into the short-lived cache.
    pub fn put_cached_dir(&self, ino: u64, entries: Vec<ReaddirPlusEntry>) {
        if let Ok(mut state) = self.state.lock()
            && let Some(entry) = state.entries.get_mut(&ino)
        {
            entry.cached_dir = Some(CachedDir {
                entries,
                fetched_at: Instant::now(),
            });
        }
    }

    /// Plans an inode invalidation for `server_path`, clearing local caches and releasing the lock.
    #[must_use]
    pub fn plan_inode_invalidation(&self, server_path: &str) -> InvalPlan {
        let rel = self.normalize_server_path(server_path);
        let mut plan = InvalPlan::default();
        let Ok(mut state) = self.state.lock() else {
            return plan;
        };
        if let Some(&ino) = state.path_to_ino.get(&rel) {
            if let Some(entry) = state.entries.get_mut(&ino) {
                entry.cached_attr = None;
                entry.cached_dir = None;
            }
            plan.inode_invals.push(ino);
        }
        plan
    }

    /// Plans a dentry (+ optional child inode) invalidation and releases the lock before returning.
    #[must_use]
    pub fn plan_entry_invalidation(
        &self,
        parent: Option<&str>,
        name: Option<&str>,
        full_path: &str,
    ) -> InvalPlan {
        let rel_full = self.normalize_server_path(full_path);
        let (parent_rel, child_name) = match (parent, name) {
            (Some(p), Some(n)) if !p.is_empty() && !n.is_empty() => {
                (self.normalize_server_path(p), n.to_owned())
            }
            _ => match split_parent_name(&rel_full) {
                Some((p, n)) => (p.to_owned(), n.to_owned()),
                None => return self.plan_inode_invalidation(&rel_full),
            },
        };

        let mut plan = InvalPlan::default();
        let Ok(mut state) = self.state.lock() else {
            return plan;
        };

        if let Some(&parent_ino) = state.path_to_ino.get(&parent_rel) {
            if let Some(parent_entry) = state.entries.get_mut(&parent_ino) {
                parent_entry.cached_dir = None;
            }
            plan.entry_invals.push((parent_ino, child_name.clone()));
        }

        if let Some(&child_ino) = state.path_to_ino.get(&rel_full) {
            if let Some(child_entry) = state.entries.get_mut(&child_ino) {
                child_entry.cached_attr = None;
                child_entry.cached_dir = None;
            }
            plan.inode_invals.push(child_ino);
        }

        plan
    }

    /// Plans a subtree-overflow invalidation for `prefix_path`, clearing EVERY cached child
    /// entry and inode under the affected subtree and releasing the lock before returning.
    #[must_use]
    pub fn plan_subtree_overflow_invalidation(&self, prefix_path: &str) -> InvalPlan {
        let norm_prefix = self.normalize_server_path(prefix_path);
        let mut plan = InvalPlan::default();
        let Ok(mut state) = self.state.lock() else {
            return plan;
        };

        let mut affected_inodes = BTreeSet::new();
        let mut entry_pairs = BTreeSet::new();

        for (path, &ino) in &state.path_to_ino {
            if path_matches_subtree(path, &norm_prefix) {
                affected_inodes.insert(ino);
                if let Some((parent_rel, child_name)) = split_parent_name(path)
                    && let Some(&parent_ino) = state.path_to_ino.get(parent_rel)
                {
                    entry_pairs.insert((parent_ino, child_name.to_owned()));
                }
            }
        }

        // Also include every direct child of any affected directory inode.
        let snapshot_inos: Vec<u64> = affected_inodes.iter().copied().collect();
        for dir_ino in snapshot_inos {
            if let Some(kids) = state.children.get(&dir_ino) {
                for (child_name, &child_ino) in kids {
                    entry_pairs.insert((dir_ino, child_name.clone()));
                    affected_inodes.insert(child_ino);
                }
            }
        }

        for &ino in &affected_inodes {
            if let Some(entry) = state.entries.get_mut(&ino) {
                entry.cached_attr = None;
                entry.cached_dir = None;
            }
        }

        plan.entry_invals.extend(entry_pairs);
        plan.inode_invals.extend(affected_inodes);
        plan
    }
}

/// Tracks active mutating remote SFTP RPCs so `pre-drain` barriers wait until every
/// in-flight write has received a committed remote status.
#[derive(Debug, Default)]
pub struct InFlightWriteBarrier {
    state: Mutex<WriteBarrierState>,
    drained: Notify,
}

#[derive(Debug, Default)]
struct WriteBarrierState {
    in_flight: usize,
    total_committed: u64,
}

/// RAII guard for a single active mutating operation.
pub struct WriteGuard {
    barrier: Arc<InFlightWriteBarrier>,
    committed: bool,
}

impl WriteGuard {
    /// Marks the guarded write as remotely committed before dropping.
    pub fn mark_committed(&mut self) {
        self.committed = true;
    }
}

impl Drop for WriteGuard {
    fn drop(&mut self) {
        let became_zero = if let Ok(mut s) = self.barrier.state.lock() {
            s.in_flight = s.in_flight.saturating_sub(1);
            if self.committed {
                s.total_committed = s.total_committed.saturating_add(1);
            }
            s.in_flight == 0
        } else {
            false
        };
        if became_zero {
            self.barrier.drained.notify_waiters();
        }
    }
}

impl InFlightWriteBarrier {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers a new in-flight write and returns an RAII guard that releases on drop.
    #[must_use]
    pub fn begin_write(self: &Arc<Self>) -> WriteGuard {
        if let Ok(mut s) = self.state.lock() {
            s.in_flight = s.in_flight.saturating_add(1);
        }
        WriteGuard {
            barrier: Arc::clone(self),
            committed: false,
        }
    }

    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.state.lock().map(|s| s.in_flight).unwrap_or(0)
    }

    #[must_use]
    pub fn total_committed(&self) -> u64 {
        self.state.lock().map(|s| s.total_committed).unwrap_or(0)
    }

    /// Waits until every currently active write has completed and dropped its [`WriteGuard`].
    pub async fn wait_drained(&self) {
        loop {
            let notified = self.drained.notified();
            if self.in_flight_count() == 0 {
                return;
            }
            notified.await;
        }
    }

    /// Waits for drain with a bounded timeout, returning `true` if drained cleanly.
    pub async fn wait_drained_timeout(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.wait_drained())
            .await
            .is_ok()
    }
}

/// Normalizes a remote root path (no trailing slash unless `"/"`).
#[must_use]
pub fn normalize_remote_root(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_owned();
    }
    normalize_rel_path(trimmed)
}

/// Normalizes any POSIX-style path into canonical `"/a/b"` form (root is `"/"`).
#[must_use]
pub fn normalize_rel_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Joins a canonical parent relative path and a single path component.
pub fn canonical_join(parent_rel: &str, name: &str) -> Result<String, i32> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(libc::EINVAL);
    }
    if parent_rel == "/" {
        Ok(format!("/{name}"))
    } else {
        Ok(format!("{parent_rel}/{name}"))
    }
}

/// Splits a canonical non-root path `"/a/b/c"` into `Some(("/a/b", "c"))`.
#[must_use]
pub fn split_parent_name(rel_path: &str) -> Option<(&str, &str)> {
    if rel_path == "/" || rel_path.is_empty() {
        return None;
    }
    let idx = rel_path.rfind('/')?;
    let name = &rel_path[idx + 1..];
    if name.is_empty() {
        return None;
    }
    let parent = if idx == 0 { "/" } else { &rel_path[..idx] };
    Some((parent, name))
}

/// Joins `remote_root` and a canonical relative path `rel_path`.
#[must_use]
pub fn join_remote_root(remote_root: &str, rel_path: &str) -> String {
    if rel_path == "/" {
        return remote_root.to_owned();
    }
    if remote_root == "/" {
        return rel_path.to_owned();
    }
    format!("{remote_root}{rel_path}")
}

/// Returns `true` if canonical `path` equals `prefix` or is a descendant of `prefix`.
#[must_use]
pub fn path_matches_subtree(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if path == prefix {
        return true;
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}
