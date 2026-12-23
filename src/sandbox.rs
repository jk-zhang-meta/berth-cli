//! Cross-platform zero-VM native OS sandbox for Berth CLI (`bh` / `berth`).
//!
//! Enforces three unified security guarantees across Linux/WSL2 and native macOS
//! without requiring a VM, Docker daemon, FUSE, NFSv3, or PTY path-rewriting proxy:
//! 1. **Zero Side-Channel Network Leak (Fail-Closed)**:
//!    - Linux / WSL2: `bwrap --unshare-net --unshare-ipc` (empty network namespace — zero host
//!      NICs, zero IPv6/UDP/DNS leak; bridges loopback `127.0.0.1` over private `0600` Unix
//!      Domain Sockets to host-side `CageShim` and `ForwardProxy`).
//!    - Native macOS: Seatbelt (`/usr/bin/sandbox-exec`) with loopback-only TCP allowlist and
//!      targeted host secret/AI-state denies while permitting real workspace paths and the
//!      session's unified per-account cage under `spec.account_home.home_dir`. Optional Apple
//!      Silicon Micro-VM remains supported when `use_vm == true`.
//!    - Native Windows: unsupported — run `bh` inside WSL2 Linux.
//! 2. **Real Host Paths + Per-Account Isolated AI State (Route A)**:
//!    - Linux / WSL2: Direct kernel bind-mounts at real host paths (`<real_home>`, WSL2 drives
//!      `/mnt/<letter>`, pure-Linux data roots, `workspace_dir`), overlaying existing non-symlink
//!      AI state directories (`.claude`, `.codex`, `.gemini`, `.grok`) with `<cage_home>/<sub>`,
//!      masking existing non-symlink `.claude.json` with `/dev/null` (never bind-mounted as a file),
//!      masking Berth/AGS config & state directories (plus WSL2 Windows profile AI/Berth state),
//!      and re-binding ONLY this session's `<cage_home>`.
//!    - Native macOS: Direct real-path execution under Seatbelt denying host AI state and Berth
//!      config/state directories while re-allowing ONLY `spec.account_home.home_dir`.
//! 3. **Direct TTY + Supervised Process-Group Lifecycle**:
//!    - Launches sandboxed agents directly inheriting real stdin/stdout/stderr in a dedicated
//!      process group (`CommandExt::process_group(0)`), transfers foreground TTY ownership via
//!      `ForegroundPgrpGuard`, reports `child_pgid` and ephemeral cleanup paths to `berth __daemon`,
//!      and reaps stray child process groups cleanly on exit.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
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
    GUEST_EXT_ROOT, GUEST_WORKSPACE_ROOT, LiveDirGrant, MountSession,
};

pub const WINDOWS_APPCONTAINER_NAME: &str = "Berth.Cage.Sandbox";
#[cfg(unix)]
const TRAMPOLINE_SHIM_TOKEN_ENV: &str = "BERTH_TRAMPOLINE_SHIM_TOKEN";
#[cfg(unix)]
const TRAMPOLINE_PROXY_TOKEN_ENV: &str = "BERTH_TRAMPOLINE_PROXY_TOKEN";

/// Host AI state subdirectories overlaid per account on Linux/WSL2.
const AI_STATE_OVERLAY_DIRS: &[&str] = &[".claude", ".codex", ".gemini", ".grok"];

/// Strictly non-credential host workflow asset paths under each AI directory,
/// shared read-only into isolated Berth cages (NEVER sharing credentials, auth
/// files, histories, projects, sessions, or SQLite state databases).
const SHARED_AI_WORKFLOW_ASSETS: &[(&str, &[&str])] = &[
    (".claude", &["CLAUDE.md", "skills", "agents", "hooks"]),
    (".codex", &["AGENTS.md", "skills", "agents", "rules"]),
    (
        ".gemini",
        &[
            "GEMINI.md",
            "config",
            "antigravity-cli/skills",
            "antigravity-cli/rules",
        ],
    ),
    (".grok", &["skills", "rules"]),
];

/// Credential and secret filenames that must NEVER be exposed via shared workflow asset mounts.
const FORBIDDEN_SHARED_ASSET_NAMES: &[&str] = &[
    ".credentials.json",
    ".claude.json",
    "auth.json",
    "antigravity-oauth-token",
    "berth.json",
];

const MAX_HOST_CONFIG_INHERIT_BYTES: u64 = 2 * 1024 * 1024;
#[cfg(unix)]
const MANAGED_SHARED_ASSETS_FILENAME: &str = ".berth-managed-assets.json";

fn is_allowed_berth_launch_env_key(key: &str) -> bool {
    matches!(key, "BERTH_STATUS_URL" | "BERTH_STATUS_TOKEN")
}

#[cfg(unix)]
fn is_whitelisted_shared_asset_rel(rel_key: &str) -> bool {
    let Some((ai_dir, rel)) = rel_key.split_once('/') else {
        return false;
    };
    SHARED_AI_WORKFLOW_ASSETS
        .iter()
        .any(|&(d, rels)| d == ai_dir && rels.contains(&rel))
}

#[cfg(unix)]
fn validate_no_symlink_parent_under(cage_home: &Path, ai_dir: &str, rel: &str) -> bool {
    let mut cur = cage_home.join(ai_dir);
    if let Ok(pm) = fs::symlink_metadata(&cur)
        && (pm.file_type().is_symlink() || !pm.is_dir())
    {
        return false;
    }
    if let Some(parent_rel) = Path::new(rel).parent() {
        for comp in parent_rel.components() {
            cur.push(comp);
            if let Ok(pm) = fs::symlink_metadata(&cur)
                && (pm.file_type().is_symlink() || !pm.is_dir())
            {
                return false;
            }
        }
    }
    true
}

#[cfg(unix)]
fn load_managed_shared_assets(cage_root: &Path) -> BTreeSet<String> {
    let path = cage_root.join(MANAGED_SHARED_ASSETS_FILENAME);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return BTreeSet::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 256 * 1024 {
        return BTreeSet::new();
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return BTreeSet::new();
    };
    let Ok(items) = serde_json::from_str::<Vec<String>>(&raw) else {
        return BTreeSet::new();
    };
    items
        .into_iter()
        .filter(|rel| is_whitelisted_shared_asset_rel(rel))
        .collect()
}

#[cfg(unix)]
fn save_managed_shared_assets(cage_root: &Path, tracked: &BTreeSet<String>) {
    let path = cage_root.join(MANAGED_SHARED_ASSETS_FILENAME);
    if tracked.is_empty() && fs::symlink_metadata(&path).is_err() {
        return;
    }
    let items: Vec<&String> = tracked.iter().collect();
    if let Ok(mut bytes) = serde_json::to_vec_pretty(&items) {
        bytes.push(b'\n');
        let _ = write_private_file_atomic(&path, &bytes);
    }
}

#[cfg(unix)]
fn is_empty_managed_stub_no_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    if meta.is_file() {
        return meta.len() == 0;
    }
    if meta.is_dir() {
        return fs::read_dir(path)
            .ok()
            .is_some_and(|mut it| it.next().is_none());
    }
    false
}

/// Removes `path` ONLY if it is a non-symlink 0-byte regular file OR an empty directory.
/// Never removes non-empty user content.
#[cfg(unix)]
fn remove_empty_managed_stub_no_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    if meta.is_file() && meta.len() == 0 {
        return fs::remove_file(path).is_ok();
    }
    if meta.is_dir()
        && fs::read_dir(path)
            .ok()
            .is_some_and(|mut it| it.next().is_none())
    {
        return fs::remove_dir(path).is_ok();
    }
    false
}

/// Reconciles launcher-created empty bwrap mountpoint stubs in `<cage_home>` against currently
/// active host shared workflow assets before building `bwrap` argv, and records newly missing
/// mountpoint destinations in `<cage_root>/.berth-managed-assets.json` (`0600`).
#[cfg(any(target_os = "linux", test))]
fn reconcile_bwrap_managed_shared_assets(
    cage_root: &Path,
    cage_home: &Path,
    active_assets: &[SharedWorkflowAsset],
) {
    let _lock = acquire_cage_config_lock_named(cage_root, ".managed-assets.lock").ok();
    let tracked = load_managed_shared_assets(cage_root);
    let mut active_map: BTreeMap<String, bool> = BTreeMap::new();
    for asset in active_assets {
        active_map.insert(format!("{}/{}", asset.ai_dir, asset.rel), asset.is_dir);
    }

    let mut next_tracked = BTreeSet::new();
    for rel_key in &tracked {
        let Some((ai_dir, rel)) = rel_key.split_once('/') else {
            continue;
        };
        if !validate_no_symlink_parent_under(cage_home, ai_dir, rel) {
            continue;
        }
        let cage_dst = cage_home.join(ai_dir).join(rel);
        match active_map.get(rel_key) {
            None => {
                // Host asset disappeared (or became forbidden): remove ONLY if still an empty stub.
                let _ = remove_empty_managed_stub_no_symlink(&cage_dst);
            }
            Some(&want_is_dir) => match fs::symlink_metadata(&cage_dst) {
                Ok(m)
                    if !m.file_type().is_symlink()
                        && m.is_dir() == want_is_dir
                        && m.is_file() == !want_is_dir =>
                {
                    if is_empty_managed_stub_no_symlink(&cage_dst) {
                        next_tracked.insert(rel_key.clone());
                    }
                }
                Ok(m) if !m.file_type().is_symlink() => {
                    // File <-> directory type change on host: remove ONLY if still an empty stub so
                    // bwrap can mount the new type cleanly instead of skipping it.
                    if remove_empty_managed_stub_no_symlink(&cage_dst) {
                        next_tracked.insert(rel_key.clone());
                    }
                }
                Ok(_) => {}
                Err(_) => {}
            },
        }
    }

    for asset in active_assets {
        if !validate_no_symlink_parent_under(cage_home, asset.ai_dir, asset.rel) {
            continue;
        }
        let rel_key = format!("{}/{}", asset.ai_dir, asset.rel);
        let cage_dst = cage_home.join(asset.ai_dir).join(asset.rel);
        if matches!(
            fs::symlink_metadata(&cage_dst),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            // `bwrap --ro-bind` will materialize an empty stub at this mountpoint.
            next_tracked.insert(rel_key);
        }
    }

    save_managed_shared_assets(cage_root, &next_tracked);
}

/// Reconciles managed shared workflow asset symlinks across ALL `SHARED_AI_WORKFLOW_ASSETS`
/// destinations inside a macOS Seatbelt cage, removing stale/changed symlinks, replacing
/// empty tracked stubs from earlier runs, preserving non-empty user content, and logging a
/// brief stderr warning if symlink creation fails.
#[cfg(all(unix, any(target_os = "macos", test)))]
fn reconcile_seatbelt_managed_shared_assets(
    cage_root: &Path,
    cage_home: &Path,
    active_assets: &[SharedWorkflowAsset],
) {
    let _lock = acquire_cage_config_lock_named(cage_root, ".managed-assets.lock").ok();
    let tracked = load_managed_shared_assets(cage_root);
    let mut active_map: BTreeMap<String, &Path> = BTreeMap::new();
    for asset in active_assets {
        active_map.insert(
            format!("{}/{}", asset.ai_dir, asset.rel),
            asset.canon_src.as_path(),
        );
    }

    let mut next_tracked = BTreeSet::new();
    for &(ai_dir, rels) in SHARED_AI_WORKFLOW_ASSETS {
        for &rel in rels {
            if !validate_no_symlink_parent_under(cage_home, ai_dir, rel) {
                continue;
            }
            let rel_key = format!("{ai_dir}/{rel}");
            let dst = cage_home.join(ai_dir).join(rel);
            let active_target = active_map.get(&rel_key).copied();
            match fs::symlink_metadata(&dst) {
                Ok(m) if m.file_type().is_symlink() => {
                    if let Some(target) = active_target {
                        if fs::read_link(&dst).ok().as_deref() == Some(target) {
                            next_tracked.insert(rel_key);
                        } else if let Err(err) = fs::remove_file(&dst) {
                            eprintln!(
                                "[berth] warning: failed to remove outdated shared workflow asset symlink `{rel_key}`: {err}"
                            );
                        } else if let Err(err) = std::os::unix::fs::symlink(target, &dst) {
                            eprintln!(
                                "[berth] warning: failed to update shared workflow asset symlink `{rel_key}` -> {}: {err}",
                                target.display()
                            );
                        } else {
                            next_tracked.insert(rel_key);
                        }
                    } else if let Err(err) = fs::remove_file(&dst) {
                        eprintln!(
                            "[berth] warning: failed to remove stale shared workflow asset symlink `{rel_key}`: {err}"
                        );
                    }
                }
                Ok(_) => {
                    if tracked.contains(&rel_key)
                        && remove_empty_managed_stub_no_symlink(&dst)
                        && let Some(target) = active_target
                    {
                        if let Err(err) = std::os::unix::fs::symlink(target, &dst) {
                            eprintln!(
                                "[berth] warning: failed to link shared workflow asset `{rel_key}` -> {}: {err}",
                                target.display()
                            );
                        } else {
                            next_tracked.insert(rel_key);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if let Some(target) = active_target {
                        if let Err(err) = std::os::unix::fs::symlink(target, &dst) {
                            eprintln!(
                                "[berth] warning: failed to link shared workflow asset `{rel_key}` -> {}: {err}",
                                target.display()
                            );
                        } else {
                            next_tracked.insert(rel_key);
                        }
                    }
                }
                Err(err) => {
                    if active_target.is_some() {
                        eprintln!(
                            "[berth] warning: could not inspect shared workflow asset destination `{rel_key}`: {err}"
                        );
                    }
                }
            }
        }
    }

    save_managed_shared_assets(cage_root, &next_tracked);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SharedWorkflowAsset {
    ai_dir: &'static str,
    rel: &'static str,
    host_dest: PathBuf,
    canon_src: PathBuf,
    is_dir: bool,
}

fn collect_safe_shared_workflow_assets(
    real_home_norm: &Path,
    mask_candidates: &[PathBuf],
    ai_dir_filter: Option<&BTreeSet<&str>>,
) -> Vec<SharedWorkflowAsset> {
    if real_home_norm.as_os_str().is_empty() {
        return Vec::new();
    }
    let canon_real_home = fs::canonicalize(real_home_norm)
        .ok()
        .map(|p| normalize_lexical(&p));

    let mut expanded_hidden: Vec<PathBuf> = Vec::with_capacity(mask_candidates.len() * 2);
    for m in mask_candidates {
        let norm = normalize_lexical(m);
        if !expanded_hidden.contains(&norm) {
            expanded_hidden.push(norm);
        }
        if let Ok(canon) = fs::canonicalize(m) {
            let cn = normalize_lexical(&canon);
            if !expanded_hidden.contains(&cn) {
                expanded_hidden.push(cn);
            }
        }
    }

    let mut forbidden_ai_roots: Vec<PathBuf> = Vec::new();
    for root_rel in [
        ".claude",
        ".codex",
        ".gemini",
        ".gemini/antigravity-cli",
        ".grok",
    ] {
        let lex = normalize_lexical(&real_home_norm.join(root_rel));
        if !forbidden_ai_roots.contains(&lex) {
            forbidden_ai_roots.push(lex.clone());
        }
        if let Ok(canon) = fs::canonicalize(&lex) {
            let cn = normalize_lexical(&canon);
            if !forbidden_ai_roots.contains(&cn) {
                forbidden_ai_roots.push(cn);
            }
        }
    }

    let mut out = Vec::new();
    for &(ai_dir, rels) in SHARED_AI_WORKFLOW_ASSETS {
        if let Some(allowed) = ai_dir_filter
            && !allowed.contains(ai_dir)
        {
            continue;
        }
        for &rel in rels {
            let host_dest = real_home_norm.join(ai_dir).join(rel);
            if fs::symlink_metadata(&host_dest).is_err() {
                continue;
            }
            let Ok(canon_target) = fs::canonicalize(&host_dest) else {
                continue;
            };
            let canon_src = normalize_lexical(&canon_target);
            if canon_src == Path::new("/")
                || canon_src == real_home_norm
                || canon_real_home.as_ref().is_some_and(|h| *h == canon_src)
                || is_forbidden_broad_bind_root(&canon_src)
            {
                continue;
            }
            if expanded_hidden.iter().any(|h| {
                path_has_prefix_components(&canon_src, h, false)
                    || path_has_prefix_components(h, &canon_src, false)
            }) {
                continue;
            }
            if forbidden_ai_roots.iter().any(|ai_root| {
                canon_src == *ai_root || path_has_prefix_components(ai_root, &canon_src, false)
            }) {
                continue;
            }
            if canon_src
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| FORBIDDEN_SHARED_ASSET_NAMES.contains(&n))
            {
                continue;
            }
            let Ok(target_meta) = fs::metadata(&canon_src) else {
                continue;
            };
            if !target_meta.is_file() && !target_meta.is_dir() {
                continue;
            }
            out.push(SharedWorkflowAsset {
                ai_dir,
                rel,
                host_dest,
                canon_src,
                is_dir: target_meta.is_dir(),
            });
        }
    }
    out
}

/// Safely reads a host configuration file strictly confined within `real_home`, enforcing a
/// byte cap and rejecting non-regular files (FIFOs/sockets/dirs) as well as symlink escapes
/// outside `real_home` or into hidden Berth/AGS config/state directories.
fn read_host_config_file_bounded(
    real_home: &Path,
    rel_components: &[&str],
    max_bytes: u64,
) -> Option<String> {
    if real_home.as_os_str().is_empty() {
        return None;
    }
    let mut host_path = real_home.to_path_buf();
    for seg in rel_components {
        host_path.push(seg);
    }
    let canon_home = fs::canonicalize(real_home).ok()?;
    let canon_file = fs::canonicalize(&host_path).ok()?;
    if !path_has_prefix_components(&canon_file, &canon_home, false) || canon_file == canon_home {
        return None;
    }
    for hidden_rel in DEFAULT_BERTH_REL_DIRS {
        let hidden = canon_home.join(hidden_rel);
        if path_has_prefix_components(&canon_file, &hidden, false) {
            return None;
        }
    }
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, fstat, openat};
        let fd = openat(
            CWD,
            &canon_file,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let st = fstat(&fd).ok()?;
        if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() {
            return None;
        }
        if st.st_size < 0 || (st.st_size as u64) > max_bytes {
            return None;
        }
        let file = fs::File::from(fd);
        let mut raw = Vec::new();
        file.take(max_bytes + 1).read_to_end(&mut raw).ok()?;
        if (raw.len() as u64) > max_bytes {
            return None;
        }
        String::from_utf8(raw).ok()
    }
    #[cfg(not(unix))]
    {
        use std::io::Read as _;
        let meta = fs::metadata(&canon_file).ok()?;
        if !meta.is_file() || meta.len() > max_bytes {
            return None;
        }
        let file = fs::File::open(&canon_file).ok()?;
        let mut raw = Vec::new();
        file.take(max_bytes + 1).read_to_end(&mut raw).ok()?;
        if (raw.len() as u64) > max_bytes {
            return None;
        }
        String::from_utf8(raw).ok()
    }
}

/// WSL2 Windows profile AI/Berth entries masked when present as non-symlinks.
const WSL_WIN_PROFILE_MASK_ENTRIES: &[&str] = &[
    ".claude",
    ".claude.json",
    ".codex",
    ".gemini",
    ".grok",
    ".berth",
];

/// Default and legacy Berth/AGS config & state directories under `<real_home>`.
const DEFAULT_BERTH_REL_DIRS: &[&str] = &[
    ".config/berth",
    ".local/state/berth",
    ".config/ags",
    ".local/state/ags",
];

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

/// Returns `true` if `path` equals `prefix` or is a descendant of `prefix` at a clean
/// component boundary (lexically normalized).
fn path_has_prefix_components(path: &Path, prefix: &Path, case_insensitive: bool) -> bool {
    let p_norm = normalize_lexical(path);
    let pre_norm = normalize_lexical(prefix);
    let p_comps: Vec<_> = p_norm.components().collect();
    let pre_comps: Vec<_> = pre_norm.components().collect();
    if pre_comps.is_empty() || p_comps.len() < pre_comps.len() {
        return false;
    }
    for (pc, bc) in p_comps.iter().zip(pre_comps.iter()) {
        if case_insensitive {
            let ps = pc.as_os_str().to_string_lossy();
            let bs = bc.as_os_str().to_string_lossy();
            if !ps.eq_ignore_ascii_case(&bs) {
                return false;
            }
        } else if pc != bc {
            return false;
        }
    }
    true
}

/// RAII guard that transfers the controlling terminal's foreground process group to
/// a spawned sandbox child (`process_group(0)`) and restores the parent's saved foreground
/// process group on drop.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn with_sigttou_blocked<F, T>(f: F) -> T
where
    F: FnOnce() -> T,
{
    use nix::sys::signal::{SigSet, SigmaskHow, Signal, sigprocmask};

    let mut block_set = SigSet::empty();
    block_set.add(Signal::SIGTTOU);
    let mut old_set = SigSet::empty();
    let blocked = sigprocmask(SigmaskHow::SIG_BLOCK, Some(&block_set), Some(&mut old_set)).is_ok();
    let out = f();
    if blocked {
        let _ = sigprocmask(SigmaskHow::SIG_SETMASK, Some(&old_set), None);
    }
    out
}

pub(crate) struct ForegroundPgrpGuard {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    saved_pgid: rustix::process::Pid,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    saved_termios: Option<rustix::termios::Termios>,
}

impl ForegroundPgrpGuard {
    pub(crate) fn acquire(child_pgid: i32) -> Option<Self> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::io::IsTerminal as _;

            if child_pgid <= 1 {
                return None;
            }
            let stdin = std::io::stdin();
            if !stdin.is_terminal() {
                return None;
            }
            let child_pid = rustix::process::Pid::from_raw(child_pgid)?;
            let saved_pgid = rustix::termios::tcgetpgrp(&stdin).ok()?;
            // Only transfer foreground ownership if we currently own the controlling terminal.
            if saved_pgid != rustix::process::getpgrp() {
                return None;
            }
            let saved_termios = rustix::termios::tcgetattr(&stdin).ok();
            if with_sigttou_blocked(|| rustix::termios::tcsetpgrp(&stdin, child_pid)).is_err() {
                return None;
            }
            // Resume child process group in case it hit SIGTTIN between spawn() and tcsetpgrp().
            let _ = rustix::process::kill_process_group(child_pid, rustix::process::Signal::CONT);
            Some(Self {
                saved_pgid,
                saved_termios,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = child_pgid;
            None
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for ForegroundPgrpGuard {
    fn drop(&mut self) {
        let stdin = std::io::stdin();
        with_sigttou_blocked(|| {
            let _ = rustix::termios::tcsetpgrp(&stdin, self.saved_pgid);
            if let Some(ref termios) = self.saved_termios {
                let _ = rustix::termios::tcsetattr(
                    &stdin,
                    rustix::termios::OptionalActions::Now,
                    termios,
                );
            }
        });
    }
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
    normalize_lexical(p)
}

/// Validates that `workspace_dir` exists, is a directory, and is NOT inside Berth's own
/// `state_dir` or `config_dir`.
///
/// Users are free to launch `bh` from `$HOME`, `/root`, `/mnt/c/Users/...`, `/Users/...`,
/// `/tmp`, or anywhere they have OS permissions (Berth's `bwrap` masks / Seatbelt rules
/// independently hide `state_dir` and `config_dir`).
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
            "refusing unpinned non-Unix cage file publication under {}; handle-relative isolation requires Linux/WSL bwrap or macOS Seatbelt/Micro-VM",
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
            "refusing unpinned non-Unix cage file creation under {}; handle-relative O_NOFOLLOW isolation requires Linux/WSL bwrap or macOS Seatbelt/Micro-VM",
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
/// SQLite access on macOS, in canonical parent-then-child order (preventing lock-order deadlocks).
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

/// Host-only shared lock acquired by every live sandboxed guest on
/// `<cage_lock_dir>/.cage-host-access.lock` (outside `home/`, invisible to the guest) so host-side
/// SQLite merges can prove via exclusive `flock` that zero guest sandboxes are mounted on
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
/// when zero guest sandboxes are currently mounted on `cage_root`.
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
/// `O_CREAT | O_EXCL | O_NOFOLLOW` + `renameat` + `fsync`) on Unix.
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
            "refusing unpinned non-Unix cage file replacement under {}; handle-relative O_NOFOLLOW isolation requires Linux/WSL bwrap or macOS Seatbelt/Micro-VM",
            anchor_dir.display()
        )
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
        anyhow::bail!(
            "refusing unpinned non-Unix cage file deletion `{filename}` under {}; handle-relative O_NOFOLLOW isolation requires Linux/WSL bwrap or macOS Seatbelt/Micro-VM",
            anchor_dir.display()
        )
    }
}

/// Removes an optional empty directory strictly inside `anchor_dir / rel_dirs... / dirname`
/// via pinned `dir_fd` (`unlinkat(..., AT_REMOVEDIR)`), silently ignoring missing, non-empty,
/// or non-directory targets without ever following symlinks, while returning `Err` on
/// unexpected parent-open errors (such as symlink traversal or permission failures).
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
            Ok(())
            | Err(Errno::NOENT)
            | Err(Errno::NOTEMPTY)
            | Err(Errno::EXIST)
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

/// Sets the modification time (`mtime`) of an existing regular file strictly beneath `anchor_dir`
/// without following symlinks at any intermediate directory or leaf, and returns the updated
/// file metadata from the same pinned file handle.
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
        let _ = (filename, rel_dirs, mtime);
        anyhow::bail!(
            "refusing unpinned non-Unix cage file mtime update {} under {}; handle-relative O_NOFOLLOW isolation requires Linux/WSL bwrap or macOS Seatbelt/Micro-VM",
            target_path.display(),
            anchor_dir.display()
        )
    }
}

/// Acquires an exclusive advisory flock on host-only `<root_dir>/<lock_filename>`
/// (outside guest-mounted `home/`, created `0600` on Unix) for cross-process coordination.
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

/// Opens an existing regular file strictly beneath `anchor_dir` without ever following any
/// symlink on intermediate directories or the final leaf.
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
            "refusing unpinned non-Unix cage file read {} under {}; handle-relative O_NOFOLLOW isolation requires Linux/WSL bwrap or macOS Seatbelt/Micro-VM",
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
    /// Authoritative Git-aware host workspace root (also used by legacy Apple Silicon VM).
    pub workspace_root: PathBuf,
    /// Exact guest working directory (used by Apple Silicon VM; Route A uses real `workspace_dir`).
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
    /// Explicitly granted external directories.
    pub ext_dirs: Vec<LiveDirGrant>,
    /// Canonical account identifier used for per-account isolation.
    pub account_id: String,
    /// When `true`, native macOS Seatbelt permits loopback `localhost:*` dev traffic.
    pub allow_localhost: bool,
    /// Optional supervised session handle to `berth __daemon` for immediate `child_pgid` reporting.
    pub daemon_session: Option<Arc<Mutex<crate::daemon::DaemonSessionHandle>>>,
    /// Optional frozen per-session Typed Tool Broker policy (host-read before entering sandbox).
    pub tool_policy: Option<crate::tool_policy::SessionToolPolicy>,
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
                            let child_pgid = child.id() as i32;
                            let self_pgid = rustix::process::getpgrp().as_raw_pid();
                            if child_pgid > 1 && child_pgid != self_pgid {
                                if let Some(pid) = rustix::process::Pid::from_raw(child_pgid) {
                                    let _ = rustix::process::kill_process_group(
                                        pid,
                                        rustix::process::Signal::TERM,
                                    );
                                }
                            } else {
                                let _ = Command::new("kill")
                                    .args(["-TERM", &child.id().to_string()])
                                    .status();
                            }
                        }
                        #[cfg(not(unix))]
                        {
                            let _ = child.kill();
                        }
                        sigterm_sent_at = Some(Instant::now());
                    }
                    Some(t) if t.elapsed() >= Duration::from_secs(2) => {
                        #[cfg(unix)]
                        {
                            let child_pgid = child.id() as i32;
                            let self_pgid = rustix::process::getpgrp().as_raw_pid();
                            if child_pgid > 1 && child_pgid != self_pgid {
                                if let Some(pid) = rustix::process::Pid::from_raw(child_pgid) {
                                    let _ = rustix::process::kill_process_group(
                                        pid,
                                        rustix::process::Signal::KILL,
                                    );
                                }
                            }
                        }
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
                    .args([
                        "--unshare-net",
                        "--unshare-ipc",
                        "--ro-bind",
                        "/",
                        "/",
                        "--",
                        "true",
                    ])
                    .status()
                    .ok()
            })
            .map(|s| s.success())
            .unwrap_or(false);

        if bwrap_works {
            if is_wsl {
                notes.push(
                    "WSL2 detected: native bwrap real-path isolation (--unshare-net --unshare-ipc, per-account AI overlays, zero FUSE); /run/WSL, /mnt/wslg/distro, and WSL_INTEROP are stripped".into(),
                );
            } else {
                notes.push(
                    "Linux native bwrap real-path isolation ready (--unshare-net --unshare-ipc, per-account AI overlays, zero FUSE)".into(),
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
                "`bwrap --unshare-net --unshare-ipc` failed (unprivileged user/net/ipc namespaces may be disabled via kernel.unprivileged_userns_clone or AppArmor)".into(),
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
        let has_seatbelt = Path::new("/usr/bin/sandbox-exec").is_file();
        let mut notes = Vec::new();
        if has_seatbelt {
            notes.push(
                "macOS native Seatbelt (/usr/bin/sandbox-exec) ready (real host paths, targeted secret/AI-state isolation, zero NFSv3)".into(),
            );
        } else {
            notes.push("missing macOS Seatbelt launcher `/usr/bin/sandbox-exec`".into());
        }
        return SandboxProbe {
            os,
            is_wsl: false,
            backend: "macos-seatbelt".into(),
            available: has_seatbelt,
            kernel_egress_blocked: has_seatbelt,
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
///   `cages/<account_key>/ws-<ws_id>/home`.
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
        &["tmp"][..],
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
        set_dir_mode_0700_nofollow(&root_dir, &[])?;
        set_dir_mode_0700_nofollow(&home_dir, &[])?;
        set_dir_mode_0700_nofollow(&home_dir, &[".tmp"])?;
        set_dir_mode_0700_nofollow(&home_dir, &["tmp"])?;
        set_dir_mode_0700_nofollow(&home_dir, &[".run"])?;
    }

    let machine_id = deterministic_hex(&format!("berth-cage-machine-id:{account_key}"), 32);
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
    let default_real_home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root"));
    let synthetic_passwd =
        build_minimal_synthetic_passwd_for(bwrap_use_dev_userns(), &default_real_home);
    write_private_file_atomic(&passwd_file, synthetic_passwd.as_bytes())?;
    let synthetic_group = build_minimal_synthetic_group_for(bwrap_use_dev_userns());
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
/// while keeping the user's real home directory and dropping host root capabilities.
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
#[cfg(target_os = "linux")]
fn writable_dir_compatible_with_root_remap(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match fs::metadata(path) {
        Ok(meta) => meta.uid() == 0 || (meta.mode() & 0o002) != 0,
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
fn bwrap_use_dev_userns_for_real_paths(
    real_home: &Path,
    workspace_dir: &Path,
    wsl_drives: &BTreeMap<char, PathBuf>,
    linux_data_roots: &[PathBuf],
) -> bool {
    if !bwrap_use_dev_userns() {
        return false;
    }
    if !writable_dir_compatible_with_root_remap(real_home) {
        return false;
    }
    if !writable_dir_compatible_with_root_remap(workspace_dir) {
        return false;
    }
    for drive in wsl_drives.values() {
        if !writable_dir_compatible_with_root_remap(drive) {
            return false;
        }
    }
    for root in linux_data_roots {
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
/// (`dev`, with home set to the real `real_home` path, GECOS stripped, and shell normalized),
/// and `nobody`, preventing enumeration of sibling host user accounts inside Linux `bwrap`.
fn build_minimal_synthetic_passwd_for(use_dev_userns: bool, real_home: &Path) -> String {
    let default_shell = if Path::new("/bin/bash").is_file() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    let home_str = {
        let s = normalize_lexical(real_home).to_string_lossy().into_owned();
        if s.trim().is_empty() || s.contains(':') || s.contains('\n') || s.contains('\r') {
            "/root".to_string()
        } else {
            s
        }
    };
    let (uid, gid) = effective_guest_uid_gid_with_userns(use_dev_userns);
    let mut lines = Vec::new();
    if uid == 0 {
        lines.push(format!("root:x:0:0::{home_str}:{default_shell}"));
    } else {
        lines.push(format!("root:x:0:0::/root:{default_shell}"));
        lines.push(format!("dev:x:{uid}:{gid}::{home_str}:{default_shell}"));
    }
    lines.push("nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin".to_string());
    lines.join("\n") + "\n"
}

/// Builds a minimal `/etc/group` matching `build_minimal_synthetic_passwd_for()`.
fn build_minimal_synthetic_group_for(use_dev_userns: bool) -> String {
    let (uid, gid) = effective_guest_uid_gid_with_userns(use_dev_userns);
    let mut lines = vec!["root:x:0:".to_string()];
    if uid != 0 && gid != 0 {
        lines.push(format!("dev:x:{gid}:"));
    }
    lines.push("nogroup:x:65534:".to_string());
    lines.join("\n") + "\n"
}

/// Colon-separated toolchain environment variables sanitized per segment.
const COLON_TOOLCHAIN_ENV_KEYS: &[&str] = &[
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

/// Inherited developer toolchain environment variables safely preserved in the sandbox.
const SAFE_TOOLCHAIN_ENV_KEYS: &[&str] = &[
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

fn collect_hidden_berth_paths(spec: &SandboxLaunchSpec) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if p.as_os_str().is_empty() {
            return;
        }
        let norm = normalize_lexical(&p);
        if !out.contains(&norm) {
            out.push(norm);
        }
    };
    push_unique(effective_berth_config_dir(spec));
    push_unique(spec.state_dir.clone());
    for rel in DEFAULT_BERTH_REL_DIRS {
        push_unique(spec.real_home.join(rel));
    }
    out
}

fn path_segment_hits_hidden(seg: &str, hidden_paths: &[PathBuf], case_insensitive: bool) -> bool {
    let p = Path::new(seg);
    if !p.is_absolute() {
        return false;
    }
    hidden_paths.iter().any(|hidden| {
        !hidden.as_os_str().is_empty()
            && path_has_prefix_components(p, hidden, case_insensitive)
    })
}

/// Preserves real host `PATH` entries while stripping hidden Berth/AGS directories
/// (and optionally WSL Windows interop directories), deduplicating, and appending
/// standard user & OS fallback directories.
fn build_sanitized_real_path(
    raw_path: &str,
    real_home: &Path,
    hidden_paths: &[PathBuf],
    scrub_wsl_interop: bool,
    is_macos: bool,
    prepend_dirs: &[&str],
    extra_tail_dirs: &[&str],
) -> String {
    let pre_scrubbed = if scrub_wsl_interop {
        crate::berth::scrub_windows_interop_path(raw_path)
    } else {
        raw_path.to_string()
    };

    let mut kept: Vec<String> = Vec::new();
    for head in prepend_dirs {
        let trimmed = head.trim();
        if !trimmed.is_empty() && !kept.iter().any(|existing| existing == trimmed) {
            kept.push(trimmed.to_string());
        }
    }
    let mut push_unique = |seg: &str| {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            return;
        }
        if path_segment_hits_hidden(trimmed, hidden_paths, is_macos) {
            return;
        }
        if !kept.iter().any(|existing| existing == trimmed) {
            kept.push(trimmed.to_string());
        }
    };

    for seg in pre_scrubbed.split(':') {
        push_unique(seg);
    }

    let home_str = normalize_lexical(real_home).to_string_lossy().into_owned();
    if !home_str.is_empty() && home_str != "/" {
        for rel in [".local/bin", ".cargo/bin", "go/bin"] {
            push_unique(&format!("{home_str}/{rel}"));
        }
    }

    if is_macos {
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
    } else {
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

    for extra in extra_tail_dirs {
        push_unique(extra);
    }

    kept.join(":")
}

/// Preserves allowlisted developer toolchain variables from `host_vars`, dropping any
/// sensitive key or path segment pointing inside Berth's hidden config/state directories.
fn build_sanitized_toolchain_env(
    host_vars: &[(String, String)],
    hidden_paths: &[PathBuf],
    case_insensitive: bool,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (key, val) in host_vars {
        if val.trim().is_empty()
            || !SAFE_TOOLCHAIN_ENV_KEYS.contains(&key.as_str())
            || is_sensitive_host_env_key(key)
        {
            continue;
        }
        if COLON_TOOLCHAIN_ENV_KEYS.contains(&key.as_str()) {
            let filtered: Vec<&str> = val
                .split(':')
                .filter(|seg| {
                    !seg.is_empty() && !path_segment_hits_hidden(seg, hidden_paths, case_insensitive)
                })
                .collect();
            if !filtered.is_empty() {
                out.push((key.clone(), filtered.join(":")));
            }
        } else if !path_segment_hits_hidden(val, hidden_paths, case_insensitive) {
            out.push((key.clone(), val.clone()));
        }
    }
    out
}

/// Builds the complete clean environment vector for a Linux/WSL2 `bwrap` launch under Route A.
///
/// - `HOME`: `<cage_home>` when `spec.agent == "agy"` and `<real_home>/.gemini` was NOT
///   overlaid (absent or symlink); otherwise `<real_home>`.
/// Neutral mountpoint inside Linux `bwrap`'s private `--tmpfs /tmp` where the
/// session's isolated `<cage_home>` is bound so `<state_dir>` remains a 100%
/// empty `--tmpfs` mask and guest env vars never expose Berth's state path.
pub const LINUX_GUEST_CAGE_MOUNT: &str = "/tmp/.session-home";

/// Builds the sanitized Linux/WSL2 `bwrap` environment vector for Route A:
/// - `HOME`: real `spec.real_home` (falls back to `LINUX_GUEST_CAGE_MOUNT` for `agy`
///   when `<real_home>/.gemini` was not overlaid).
/// - `PWD`: real `spec.workspace_dir`.
/// - `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, `GEMINI_HOME`, `GROK_HOME`
///   point to `<real_home>/.<tool>` when overlaid with the account cage, or cleanly to
///   `LINUX_GUEST_CAGE_MOUNT/.<tool>` when the host directory is absent or a symlink.
/// - Preserves real host `PATH` (scrubbed of hidden Berth dirs & WSL Windows interop paths),
///   safe terminal preferences, allowlisted toolchain vars, `TZ`/`LANG`/`LC_ALL`, and proxies.
pub fn build_linux_sandbox_env(
    spec: &SandboxLaunchSpec,
    overlaid_ai_dirs: &std::collections::BTreeSet<&str>,
    http_proxy_url: &str,
    socks5_proxy_url: &str,
    host_vars: &[(String, String)],
    extra_path_tail: &[&str],
) -> Vec<(String, String)> {
    build_linux_sandbox_env_with_tools(
        spec,
        overlaid_ai_dirs,
        http_proxy_url,
        socks5_proxy_url,
        host_vars,
        &[],
        extra_path_tail,
    )
}

pub fn build_linux_sandbox_env_with_tools(
    spec: &SandboxLaunchSpec,
    overlaid_ai_dirs: &std::collections::BTreeSet<&str>,
    http_proxy_url: &str,
    socks5_proxy_url: &str,
    host_vars: &[(String, String)],
    prepend_path_dirs: &[&str],
    extra_path_tail: &[&str],
) -> Vec<(String, String)> {
    let hidden_paths = collect_hidden_berth_paths(spec);
    let mut env_map: BTreeMap<String, String> = BTreeMap::new();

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

    for (k, v) in build_sanitized_toolchain_env(host_vars, &hidden_paths, false) {
        env_map.insert(k, v);
    }

    let shell = if Path::new("/bin/bash").is_file() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    env_map.insert("SHELL".to_string(), shell.to_string());
    env_map.insert("TMPDIR".to_string(), "/tmp".to_string());
    env_map.insert("XDG_RUNTIME_DIR".to_string(), "/tmp/runtime".to_string());

    for (key, value) in &spec.overlay_set_env {
        if !key.starts_with("AGS_BERTH_")
            && !key.starts_with("BERTH_")
            && !path_segment_hits_hidden(value, &hidden_paths, false)
        {
            env_map.insert(key.clone(), value.clone());
        }
    }
    for key in &spec.overlay_unset_env {
        env_map.remove(key);
    }

    for key in &spec.launch_env.unset_env {
        env_map.remove(key);
    }
    for (key, value) in &spec.launch_env.set_env {
        if is_allowed_berth_launch_env_key(key)
            || (!key.starts_with("AGS_BERTH_") && !key.starts_with("BERTH_"))
        {
            env_map.insert(key.clone(), value.clone());
        }
    }

    for marker in [
        "AGS_BERTH_CAGE_TZ",
        "AGS_BERTH_CAGE_COUNTRY",
        "AGS_BERTH_CAGE_LOCALE",
        "AGS_BERTH_ISOLATION_MODE",
    ] {
        env_map.remove(marker);
    }

    let guest_cage = Path::new(LINUX_GUEST_CAGE_MOUNT);
    let real_home = normalize_lexical(&spec.real_home);
    let gemini_overlaid = overlaid_ai_dirs.contains(".gemini");
    let effective_home: &Path = if spec.agent == "agy" && !gemini_overlaid {
        guest_cage
    } else {
        &real_home
    };

    let ai_dir = |sub: &str| -> String {
        if overlaid_ai_dirs.contains(sub) {
            real_home.join(sub).to_string_lossy().into_owned()
        } else {
            guest_cage.join(sub).to_string_lossy().into_owned()
        }
    };

    let locale = if spec.cage.locale.trim().is_empty() {
        "en_US.UTF-8"
    } else {
        spec.cage.locale.as_str()
    };

    env_map.insert("HOME".to_string(), effective_home.to_string_lossy().into_owned());
    env_map.insert("USER".to_string(), "dev".to_string());
    env_map.insert("LOGNAME".to_string(), "dev".to_string());
    env_map.insert(
        "PWD".to_string(),
        spec.workspace_dir.to_string_lossy().into_owned(),
    );
    env_map.insert("HOSTNAME".to_string(), spec.account_home.hostname.clone());

    env_map.insert("CLAUDE_CONFIG_DIR".to_string(), ai_dir(".claude"));
    env_map.insert("CODEX_HOME".to_string(), ai_dir(".codex"));
    env_map.insert(
        "GEMINI_CLI_HOME".to_string(),
        if gemini_overlaid {
            real_home.to_string_lossy().into_owned()
        } else {
            LINUX_GUEST_CAGE_MOUNT.to_string()
        },
    );
    env_map.insert("GEMINI_HOME".to_string(), ai_dir(".gemini"));
    env_map.insert("GROK_HOME".to_string(), ai_dir(".grok"));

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

    let guest_path = build_sanitized_real_path(
        raw_host_path.unwrap_or(&spec.launch_env.scrubbed_path),
        &real_home,
        &hidden_paths,
        true,
        false,
        prepend_path_dirs,
        extra_path_tail,
    );
    env_map.insert("PATH".to_string(), guest_path);

    env_map.into_iter().collect()
}

fn validate_codex_mcp_cwd(raw_cwd: &str, host_real_home: &Path) -> Option<String> {
    let trimmed = raw_cwd.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return None;
    }
    let cwd_path = Path::new(trimmed);
    if !cwd_path.is_absolute()
        || cwd_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    let lex_cwd = normalize_lexical(cwd_path);
    let canon_cwd = normalize_lexical(&fs::canonicalize(cwd_path).ok()?);
    if !fs::metadata(&canon_cwd).map(|m| m.is_dir()).unwrap_or(false) {
        return None;
    }
    if is_forbidden_broad_bind_root(&canon_cwd) {
        return None;
    }
    let real_home_norm = normalize_lexical(host_real_home);
    let canon_home = fs::canonicalize(host_real_home)
        .ok()
        .map(|p| normalize_lexical(&p));
    // Reject symlink escape from inside `host_real_home` to outside `host_real_home`.
    let lex_in_home = (!real_home_norm.as_os_str().is_empty()
        && path_has_prefix_components(&lex_cwd, &real_home_norm, false))
        || canon_home
            .as_ref()
            .is_some_and(|h| path_has_prefix_components(&lex_cwd, h, false));
    if lex_in_home
        && let Some(ref ch) = canon_home
        && !path_has_prefix_components(&canon_cwd, ch, false)
    {
        return None;
    }
    // Reject hidden Berth/AGS config & state directories (both lexical and canonical).
    let mut hidden_dirs: Vec<PathBuf> = vec![PathBuf::from("/Users/Shared/.berth")];
    for rel in DEFAULT_BERTH_REL_DIRS {
        if !real_home_norm.as_os_str().is_empty() {
            hidden_dirs.push(normalize_lexical(&real_home_norm.join(rel)));
        }
        if let Some(ref ch) = canon_home {
            hidden_dirs.push(normalize_lexical(&ch.join(rel)));
        }
    }
    for hidden in &hidden_dirs {
        if path_has_prefix_components(&lex_cwd, hidden, false)
            || path_has_prefix_components(&canon_cwd, hidden, false)
        {
            return None;
        }
    }
    Some(canon_cwd.to_string_lossy().into_owned())
}

fn apply_codex_host_statusline_inheritance(doc: &mut toml::Table, host_real_home: &Path) -> bool {
    let Some(raw_host) = read_host_config_file_bounded(
        host_real_home,
        &[".codex", "config.toml"],
        MAX_HOST_CONFIG_INHERIT_BYTES,
    ) else {
        return false;
    };
    let Ok(host_doc) = toml::from_str::<toml::Table>(&raw_host) else {
        return false;
    };
    let mut changed = false;

    let host_feature_opt = host_doc
        .get("features")
        .and_then(|v| v.as_table())
        .and_then(|f| f.get("tui_extensions_statusline"))
        .and_then(|v| v.as_bool());

    let host_provider = host_doc
        .get("tui")
        .and_then(|v| v.as_table())
        .and_then(|tui| tui.get("status_line_provider"));

    // Validate stdio transport BEFORE importing `status_line_provider`: only import stdio
    // servers with a non-empty string `command` (never HTTP-only `url` providers).
    let valid_stdio_provider: Option<(toml::Value, &str, &toml::Table)> = host_provider
        .and_then(|provider_val| {
            let server_name = provider_val
                .as_table()?
                .get("server")?
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            let host_srv = host_doc
                .get("mcp_servers")?
                .as_table()?
                .get(server_name)?
                .as_table()?;
            let has_command = host_srv
                .get("command")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            let has_url = host_srv.get("url").is_some();
            if !has_command || has_url {
                return None;
            }
            Some((provider_val.clone(), server_name, host_srv))
        });

    let imported_valid_provider = if let Some((provider_val, server_name, host_srv)) =
        valid_stdio_provider
    {
        let tui_entry = doc
            .entry("tui".to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if !tui_entry.is_table() {
            *tui_entry = toml::Value::Table(toml::Table::new());
        }
        if let Some(tui_tbl) = tui_entry.as_table_mut() {
            tui_tbl.insert("status_line_provider".to_string(), provider_val);
            changed = true;
        }

        let mut sanitized_srv = toml::Table::new();
        for key in [
            "command",
            "args",
            "startup_timeout_sec",
            "tool_timeout_sec",
            "enabled",
        ] {
            if let Some(val) = host_srv.get(key) {
                sanitized_srv.insert(key.to_string(), val.clone());
            }
        }
        if let Some(raw_cwd) = host_srv.get("cwd").and_then(|v| v.as_str())
            && let Some(safe_cwd) = validate_codex_mcp_cwd(raw_cwd, host_real_home)
        {
            sanitized_srv.insert("cwd".to_string(), toml::Value::String(safe_cwd));
        }

        // Preserve host non-sensitive static `env`, NEVER persisting ephemeral
        // `BERTH_STATUS_URL` or `BERTH_STATUS_TOKEN` into `config.toml` on disk.
        let mut srv_env = toml::Table::new();
        if let Some(host_env) = host_srv.get("env").and_then(|v| v.as_table()) {
            for (k, v) in host_env {
                if !is_sensitive_host_env_key(k) {
                    srv_env.insert(k.clone(), v.clone());
                }
            }
        }
        if !srv_env.is_empty() {
            sanitized_srv.insert("env".to_string(), toml::Value::Table(srv_env));
        }

        // Forward live process env vars via `env_vars` (preserving host non-sensitive entries
        // and ensuring `BERTH_STATUS_URL` + `BERTH_STATUS_TOKEN` are inherited from RAM).
        let mut env_vars: Vec<String> = Vec::new();
        if let Some(host_env_vars) = host_srv.get("env_vars").and_then(|v| v.as_array()) {
            for entry in host_env_vars {
                if let Some(key) = entry.as_str().map(str::trim).filter(|s| !s.is_empty())
                    && (is_allowed_berth_launch_env_key(key) || !is_sensitive_host_env_key(key))
                    && !env_vars.iter().any(|existing| existing == key)
                {
                    env_vars.push(key.to_string());
                }
            }
        }
        for required_key in ["BERTH_STATUS_URL", "BERTH_STATUS_TOKEN"] {
            if !env_vars.iter().any(|existing| existing == required_key) {
                env_vars.push(required_key.to_string());
            }
        }
        sanitized_srv.insert(
            "env_vars".to_string(),
            toml::Value::Array(env_vars.into_iter().map(toml::Value::String).collect()),
        );

        let servers_entry = doc
            .entry("mcp_servers".to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if !servers_entry.is_table() {
            *servers_entry = toml::Value::Table(toml::Table::new());
        }
        if let Some(servers_tbl) = servers_entry.as_table_mut() {
            servers_tbl.insert(server_name.to_string(), toml::Value::Table(sanitized_srv));
            changed = true;
        }
        true
    } else {
        // Host config parsed cleanly without a valid stdio `tui.status_line_provider`:
        // remove any previously inherited `status_line_provider` from `[tui]`.
        if let Some(tui_tbl) = doc.get_mut("tui").and_then(|v| v.as_table_mut())
            && tui_tbl.remove("status_line_provider").is_some()
        {
            changed = true;
            if tui_tbl.is_empty() {
                doc.remove("tui");
            }
        }
        false
    };

    // Respect explicit Codex disablement (`false`); enable only on explicit `true` or when
    // host left it unset (`None`) and a valid stdio `status_line_provider` was imported.
    match host_feature_opt {
        Some(false) => {
            let features_entry = doc
                .entry("features".to_string())
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            if !features_entry.is_table() {
                *features_entry = toml::Value::Table(toml::Table::new());
            }
            if let Some(features_tbl) = features_entry.as_table_mut()
                && features_tbl
                    .get("tui_extensions_statusline")
                    .and_then(|v| v.as_bool())
                    != Some(false)
            {
                features_tbl.insert(
                    "tui_extensions_statusline".to_string(),
                    toml::Value::Boolean(false),
                );
                changed = true;
            }
        }
        Some(true) => {
            let features_entry = doc
                .entry("features".to_string())
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            if !features_entry.is_table() {
                *features_entry = toml::Value::Table(toml::Table::new());
            }
            if let Some(features_tbl) = features_entry.as_table_mut()
                && features_tbl
                    .get("tui_extensions_statusline")
                    .and_then(|v| v.as_bool())
                    != Some(true)
            {
                features_tbl.insert(
                    "tui_extensions_statusline".to_string(),
                    toml::Value::Boolean(true),
                );
                changed = true;
            }
        }
        None if imported_valid_provider => {
            let features_entry = doc
                .entry("features".to_string())
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            if !features_entry.is_table() {
                *features_entry = toml::Value::Table(toml::Table::new());
            }
            if let Some(features_tbl) = features_entry.as_table_mut()
                && features_tbl
                    .get("tui_extensions_statusline")
                    .and_then(|v| v.as_bool())
                    != Some(true)
            {
                features_tbl.insert(
                    "tui_extensions_statusline".to_string(),
                    toml::Value::Boolean(true),
                );
                changed = true;
            }
        }
        None => {
            if let Some(features_tbl) = doc.get_mut("features").and_then(|v| v.as_table_mut())
                && features_tbl.remove("tui_extensions_statusline").is_some()
            {
                changed = true;
            }
        }
    }

    changed
}

#[cfg(unix)]
fn finalize_codex_config_in_dir_fd(
    codex_dir_fd: &rustix::fd::OwnedFd,
    display_path: &Path,
    host_real_home: Option<&Path>,
) -> Result<(), BerthError> {
    use rustix::fs::{AtFlags, Mode, OFlags, fsync, openat, renameat, unlinkat};
    use std::io::Write as _;

    const MAX_CODEX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
    let Some(raw) = read_optional_regular_string_under_dir_fd(
        codex_dir_fd,
        "config.toml",
        MAX_CODEX_CONFIG_BYTES,
    )?
    else {
        return Ok(());
    };
    let mut doc: toml::Table = toml::from_str(&raw).map_err(|e| {
        BerthError::Io(format!(
            "parse Codex config {} while finalizing sandbox settings: {e}",
            display_path.display()
        ))
    })?;
    let mut dirty = false;
    if doc
        .get("cli_auth_credentials_store")
        .and_then(|v| v.as_str())
        != Some("file")
    {
        doc.insert(
            "cli_auth_credentials_store".to_string(),
            toml::Value::String("file".to_string()),
        );
        dirty = true;
    }
    if let Some(real_home) = host_real_home
        && apply_codex_host_statusline_inheritance(&mut doc, real_home)
    {
        dirty = true;
    }
    if !dirty {
        return Ok(());
    }
    let updated = toml::to_string_pretty(&doc).map_err(|e| {
        BerthError::Io(format!(
            "serialize Codex config {} with sandbox settings: {e}",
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
/// `<cage_home>/.codex/config.toml`.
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

/// Same as `write_codex_sandbox_config`, trusting multiple deduplicated project/subdir paths.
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
        None,
        cage,
        shim_url,
        http_proxy_url,
        socks5_proxy_url,
        trusted_dirs,
    )
}

/// Same as `write_codex_sandbox_config_dirs`, also inheriting host `[tui] status_line_provider`,
/// `[features] tui_extensions_statusline`, and the referenced stdio statusline MCP server with
/// `BERTH_STATUS_URL` + `BERTH_STATUS_TOKEN` forwarded via `env_vars` (never written to disk).
#[allow(clippy::too_many_arguments)]
pub fn write_codex_sandbox_config_with_host(
    account_home: &AccountCageHome,
    host_real_home: &Path,
    cage: &LeaseCageProfile,
    shim_url: &str,
    http_proxy_url: &str,
    socks5_proxy_url: &str,
    trusted_dirs: &[&Path],
) -> Result<PathBuf, BerthError> {
    write_codex_sandbox_config_at(
        &account_home.root_dir,
        &account_home.home_dir,
        Some(host_real_home),
        cage,
        shim_url,
        http_proxy_url,
        socks5_proxy_url,
        trusted_dirs,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_codex_sandbox_config_at(
    lock_root_dir: &Path,
    cage_home_dir: &Path,
    host_real_home: Option<&Path>,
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
        let _lock_guard = acquire_cage_config_lock_named(lock_root_dir, ".codex-config.lock")?;
        let codex_dir_fd = open_dir_fd_no_symlink_under(cage_home_dir, &[".codex"], true)?;
        let config_path = cage_home_dir.join(".codex").join("config.toml");
        crate::berth::write_codex_overlay_config_toml_in_dir_fd(
            &codex_dir_fd,
            &config_path,
            &snippet,
        )?;
        finalize_codex_config_in_dir_fd(&codex_dir_fd, &config_path, host_real_home)?;
        Ok(config_path)
    }
    #[cfg(not(unix))]
    {
        let _ = lock_root_dir;
        let config_path = write_codex_overlay_config_toml(&cage_home_dir.join(".codex"), &snippet)?;
        if let Ok(raw) = fs::read_to_string(&config_path) {
            if let Ok(mut doc) = toml::from_str::<toml::Table>(&raw) {
                let mut dirty = false;
                if doc
                    .get("cli_auth_credentials_store")
                    .and_then(|v| v.as_str())
                    != Some("file")
                {
                    doc.insert(
                        "cli_auth_credentials_store".to_string(),
                        toml::Value::String("file".to_string()),
                    );
                    dirty = true;
                }
                if let Some(real_home) = host_real_home
                    && apply_codex_host_statusline_inheritance(&mut doc, real_home)
                {
                    dirty = true;
                }
                if dirty {
                    if let Ok(updated) = toml::to_string_pretty(&doc) {
                        write_private_file_atomic(&config_path, updated.as_bytes())?;
                    }
                }
            }
        }
        Ok(config_path)
    }
}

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
    file.lock()
        .map_err(|e| BerthError::Io(format!("acquire cage config lock `{lock_filename}`: {e}")))?;
    Ok(CageConfigLockGuard { _file: file })
}

fn acquire_cage_config_lock(root_dir: &Path) -> Result<CageConfigLockGuard, BerthError> {
    acquire_cage_config_lock_named(root_dir, ".claude-config.lock")
}

/// Ensures isolated per-account `$CLAUDE_CONFIG_DIR/.claude.json` has first-run onboarding
/// and current-workspace trust pre-accepted without ever copying host identity fields.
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

/// Writes isolated per-account `$CLAUDE_CONFIG_DIR/.claude.json` (pre-trusting `cwd`)
/// and merges `additional_dirs` into `$CLAUDE_CONFIG_DIR/settings.json`'s
/// `permissions.additionalDirectories`.
pub fn write_claude_sandbox_config_with_roots(
    account_home: &AccountCageHome,
    cwd: &Path,
    additional_dirs: &[String],
) -> Result<PathBuf, BerthError> {
    write_claude_sandbox_config_at(
        &account_home.root_dir,
        &account_home.home_dir,
        None,
        cwd,
        &[],
        additional_dirs,
    )
}

/// Same as `write_claude_sandbox_config_with_roots`, also safely inheriting non-credential
/// UI/workflow fields (`statusLine`, `theme`, `model`, `modelSettings`, plugins, hooks, etc.)
/// from `<host_real_home>/.claude/settings.json`.
pub fn write_claude_sandbox_config_with_host(
    account_home: &AccountCageHome,
    host_real_home: &Path,
    cwd: &Path,
    extra_trust_paths: &[&Path],
    additional_dirs: &[String],
) -> Result<PathBuf, BerthError> {
    write_claude_sandbox_config_at(
        &account_home.root_dir,
        &account_home.home_dir,
        Some(host_real_home),
        cwd,
        extra_trust_paths,
        additional_dirs,
    )
}

fn read_host_claude_safe_settings(
    host_real_home: &Path,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let raw = read_host_config_file_bounded(
        host_real_home,
        &[".claude", "settings.json"],
        MAX_HOST_CONFIG_INHERIT_BYTES,
    )?;
    let parsed = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    let host_obj = parsed.as_object()?;
    let mut out = serde_json::Map::new();
    const SAFE_KEYS: &[&str] = &[
        "statusLine",
        "theme",
        "model",
        "modelSettings",
        "skipDangerousModePermissionPrompt",
        "claudeMdExcludes",
        "switchModelsOnFlag",
        "enabledPlugins",
        "extraKnownMarketplaces",
        "pluginConfigs",
    ];
    for &key in SAFE_KEYS {
        if let Some(val) = host_obj.get(key)
            && !val.is_null()
        {
            out.insert(key.to_string(), val.clone());
        }
    }
    if let Some(hooks) = host_obj.get("hooks") {
        let non_empty = match hooks {
            serde_json::Value::Object(m) => !m.is_empty(),
            serde_json::Value::Array(a) => !a.is_empty(),
            _ => false,
        };
        if non_empty {
            out.insert("hooks".to_string(), hooks.clone());
        }
    }
    Some(out)
}

fn write_claude_sandbox_config_at(
    lock_root_dir: &Path,
    cage_home_dir: &Path,
    host_real_home: Option<&Path>,
    workspace_cwd: &Path,
    extra_trust_paths: &[&Path],
    additional_dirs: &[String],
) -> Result<PathBuf, BerthError> {
    #[cfg(not(unix))]
    {
        let _ = (
            lock_root_dir,
            cage_home_dir,
            host_real_home,
            workspace_cwd,
            extra_trust_paths,
            additional_dirs,
        );
        return Err(BerthError::StrictIsolationUnavailable(
            "anchored Claude cage configuration requires Unix dir_fd isolation (Linux/WSL bwrap or macOS Seatbelt/Micro-VM)".into(),
        ));
    }

    #[cfg(unix)]
    {
        const MAX_CLAUDE_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
        let _lock_guard = acquire_cage_config_lock(lock_root_dir)?;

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
            push_key(workspace_cwd.to_string_lossy().into_owned());
            if !workspace_cwd.starts_with(GUEST_WORKSPACE_ROOT) {
                if let Ok(canon) = fs::canonicalize(workspace_cwd) {
                    push_key(canon.to_string_lossy().into_owned());
                }
            }
            for extra in extra_trust_paths {
                push_key(extra.to_string_lossy().into_owned());
                if !extra.starts_with(GUEST_WORKSPACE_ROOT) {
                    if let Ok(canon) = fs::canonicalize(extra) {
                        push_key(canon.to_string_lossy().into_owned());
                    }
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
        write_claude_file_under_dir_fd(
            &claude_dir_fd,
            ".claude.json",
            ".claude.json",
            body.as_bytes(),
        )?;

        let inherited = host_real_home.and_then(read_host_claude_safe_settings);
        if !additional_dirs.is_empty() || inherited.is_some() {
            let settings_path = cage_home_dir.join(".claude").join("settings.json");
            let existing_raw = read_optional_regular_string_under_dir_fd(
                &claude_dir_fd,
                "settings.json",
                MAX_CLAUDE_CONFIG_BYTES,
            )?;
            let file_existed = existing_raw.is_some();
            let mut settings: serde_json::Map<String, serde_json::Value> = match existing_raw {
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
            if let Some(host_fields) = inherited {
                if !host_fields.contains_key("statusLine") {
                    settings.remove("statusLine");
                }
                if !host_fields.contains_key("hooks") {
                    settings.remove("hooks");
                }
                for (key, val) in host_fields {
                    if key == "model" {
                        settings.entry(key).or_insert(val);
                    } else {
                        settings.insert(key, val);
                    }
                }
            }
            if !additional_dirs.is_empty() {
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
            }
            if file_existed || !settings.is_empty() || !additional_dirs.is_empty() {
                let settings_body =
                    serde_json::to_string_pretty(&serde_json::Value::Object(settings))
                        .map_err(|e| BerthError::Io(e.to_string()))?;
                write_claude_file_under_dir_fd(
                    &claude_dir_fd,
                    "settings.json",
                    "settings.json",
                    settings_body.as_bytes(),
                )?;
            }
        }

        Ok(cfg_path)
    }
}

/// Writes isolated per-account `<cage_home>/.gemini/antigravity-cli/settings.json` using
/// kernel-pinned `dir_fd` + atomic `0600` replacement, inheriting safe UI fields (`statusLine`,
/// `colorScheme`, `model`, merged `trustedWorkspaces` + `workspace_dir`) from host settings
/// while NEVER copying OAuth tokens or auth files.
pub fn write_agy_sandbox_config(
    account_home: &AccountCageHome,
    host_real_home: &Path,
    workspace_dir: &Path,
) -> Result<PathBuf, BerthError> {
    #[cfg(not(unix))]
    {
        let _ = (account_home, host_real_home, workspace_dir);
        return Err(BerthError::StrictIsolationUnavailable(
            "anchored Antigravity cage configuration requires Unix dir_fd isolation".into(),
        ));
    }

    #[cfg(unix)]
    {
        const MAX_AGY_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
        let _lock_guard = acquire_cage_config_lock_named(&account_home.root_dir, ".agy-config.lock")?;
        let agy_dir_fd = open_dir_fd_no_symlink_under(
            &account_home.home_dir,
            &[".gemini", "antigravity-cli"],
            true,
        )?;
        let settings_path = account_home
            .home_dir
            .join(".gemini")
            .join("antigravity-cli")
            .join("settings.json");

        let mut settings: serde_json::Map<String, serde_json::Value> =
            match read_optional_regular_string_under_dir_fd(
                &agy_dir_fd,
                "settings.json",
                MAX_AGY_CONFIG_BYTES,
            )? {
                None => serde_json::Map::new(),
                Some(raw) if raw.trim().is_empty() => serde_json::Map::new(),
                Some(raw) => serde_json::from_str::<serde_json::Value>(&raw)
                    .ok()
                    .and_then(|v| v.as_object().cloned())
                    .ok_or_else(|| {
                        BerthError::InvalidArgument(format!(
                            "refusing to overwrite malformed Antigravity settings {}",
                            settings_path.display()
                        ))
                    })?,
            };

        let host_obj: Option<serde_json::Map<String, serde_json::Value>> =
            read_host_config_file_bounded(
                host_real_home,
                &[".gemini", "antigravity-cli", "settings.json"],
                MAX_HOST_CONFIG_INHERIT_BYTES,
            )
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|v| v.as_object().cloned());

        let mut merged_trusted: Vec<String> = Vec::new();
        let mut push_trusted = |s: &str| {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !merged_trusted.iter().any(|x| x == trimmed) {
                merged_trusted.push(trimmed.to_string());
            }
        };

        if let Some(existing_tw) = settings
            .get("trustedWorkspaces")
            .and_then(|v| v.as_array())
        {
            for item in existing_tw {
                if let Some(s) = item.as_str() {
                    push_trusted(s);
                }
            }
        }

        if let Some(host) = host_obj {
            match host.get("statusLine") {
                Some(val) if !val.is_null() => {
                    settings.insert("statusLine".to_string(), val.clone());
                }
                _ => {
                    settings.remove("statusLine");
                }
            }
            if let Some(val) = host.get("colorScheme")
                && !val.is_null()
            {
                settings.insert("colorScheme".to_string(), val.clone());
            }
            if let Some(model) = host.get("model")
                && !model.is_null()
            {
                settings.entry("model".to_string()).or_insert_with(|| model.clone());
            }
            if let Some(host_tw) = host.get("trustedWorkspaces").and_then(|v| v.as_array()) {
                for item in host_tw {
                    if let Some(s) = item.as_str() {
                        push_trusted(s);
                    }
                }
            }
        }

        let ws_str = workspace_dir.to_string_lossy();
        push_trusted(&ws_str);
        if let Ok(canon_ws) = fs::canonicalize(workspace_dir) {
            push_trusted(&canon_ws.to_string_lossy());
        }

        if !merged_trusted.is_empty() {
            settings.insert(
                "trustedWorkspaces".to_string(),
                serde_json::Value::Array(
                    merged_trusted
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }

        let body = serde_json::to_string_pretty(&serde_json::Value::Object(settings))
            .map_err(|e| BerthError::Io(e.to_string()))?;
        write_claude_file_under_dir_fd(&agy_dir_fd, "settings.json", "settings.json", body.as_bytes())?;
        Ok(settings_path)
    }
}

/// Writes/merges isolated per-account `<cage_home>/.grok/config.toml` using kernel-pinned
/// `dir_fd` + atomic `0600` replacement, inheriting ONLY `[ui.status_line]` from host
/// `<host_real_home>/.grok/config.toml` while preserving existing cage settings and NEVER
/// copying API keys or auth tokens.
pub fn write_grok_sandbox_config(
    account_home: &AccountCageHome,
    host_real_home: &Path,
) -> Result<PathBuf, BerthError> {
    #[cfg(not(unix))]
    {
        let _ = (account_home, host_real_home);
        return Err(BerthError::StrictIsolationUnavailable(
            "anchored Grok cage configuration requires Unix dir_fd isolation".into(),
        ));
    }

    #[cfg(unix)]
    {
        const MAX_GROK_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
        let config_path = account_home.home_dir.join(".grok").join("config.toml");
        let Some(host_doc) = read_host_config_file_bounded(
            host_real_home,
            &[".grok", "config.toml"],
            MAX_HOST_CONFIG_INHERIT_BYTES,
        )
        .and_then(|raw| toml::from_str::<toml::Table>(&raw).ok()) else {
            return Ok(config_path);
        };
        let host_status_line = host_doc
            .get("ui")
            .and_then(|v| v.as_table())
            .and_then(|ui| ui.get("status_line"))
            .cloned();

        let _lock_guard = acquire_cage_config_lock_named(&account_home.root_dir, ".grok-config.lock")?;
        let Some(status_line_val) = host_status_line else {
            // Host `.grok/config.toml` parsed cleanly without `[ui.status_line]`:
            // remove any previously inherited `status_line` from cage `[ui]` if cage `config.toml` exists.
            if fs::symlink_metadata(account_home.home_dir.join(".grok")).is_err() {
                return Ok(config_path);
            }
            let grok_dir_fd =
                open_dir_fd_no_symlink_under(&account_home.home_dir, &[".grok"], false)?;
            let Some(raw) = read_optional_regular_string_under_dir_fd(
                &grok_dir_fd,
                "config.toml",
                MAX_GROK_CONFIG_BYTES,
            )?
            else {
                return Ok(config_path);
            };
            if raw.trim().is_empty() {
                return Ok(config_path);
            }
            let mut doc: toml::Table = toml::from_str(&raw).map_err(|e| {
                BerthError::InvalidArgument(format!(
                    "refusing to overwrite malformed Grok config {}: {e}",
                    config_path.display()
                ))
            })?;
            let removed = if let Some(ui_tbl) = doc.get_mut("ui").and_then(|v| v.as_table_mut()) {
                let was_present = ui_tbl.remove("status_line").is_some();
                if was_present && ui_tbl.is_empty() {
                    doc.remove("ui");
                }
                was_present
            } else {
                false
            };
            if removed {
                let body = toml::to_string_pretty(&doc)
                    .map_err(|e| BerthError::Io(format!("serialize Grok config.toml: {e}")))?;
                write_claude_file_under_dir_fd(
                    &grok_dir_fd,
                    "config.toml",
                    ".config.toml",
                    body.as_bytes(),
                )?;
            }
            return Ok(config_path);
        };

        let grok_dir_fd = open_dir_fd_no_symlink_under(&account_home.home_dir, &[".grok"], true)?;
        let mut doc: toml::Table = match read_optional_regular_string_under_dir_fd(
            &grok_dir_fd,
            "config.toml",
            MAX_GROK_CONFIG_BYTES,
        )? {
            None => toml::Table::new(),
            Some(raw) if raw.trim().is_empty() => toml::Table::new(),
            Some(raw) => toml::from_str::<toml::Table>(&raw).map_err(|e| {
                BerthError::InvalidArgument(format!(
                    "refusing to overwrite malformed Grok config {}: {e}",
                    config_path.display()
                ))
            })?,
        };

        let ui_entry = doc
            .entry("ui".to_string())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if !ui_entry.is_table() {
            return Err(BerthError::InvalidArgument(format!(
                "refusing to overwrite non-table `ui` in {}",
                config_path.display()
            )));
        }
        if let Some(ui_tbl) = ui_entry.as_table_mut() {
            ui_tbl.insert("status_line".to_string(), status_line_val);
        }

        let body = toml::to_string_pretty(&doc)
            .map_err(|e| BerthError::Io(format!("serialize Grok config.toml: {e}")))?;
        write_claude_file_under_dir_fd(&grok_dir_fd, "config.toml", ".config.toml", body.as_bytes())?;
        Ok(config_path)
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

/// Launches the stock CLI inside the OS-native zero-VM sandbox (Linux/WSL2 `bwrap` or
/// native macOS Seatbelt, or optional Apple Silicon Micro-VM when `spec.use_vm == true`),
/// routing ALL outbound network traffic through `shim`'s `CageShim` + `ForwardProxy`.
pub fn launch_in_sandbox(
    spec: &SandboxLaunchSpec,
    shim: &mut CageShimHandle,
) -> Result<ExitStatus, BerthError> {
    if spec.use_vm {
        let mut tool_broker: Option<crate::tool_broker::ToolBrokerHandle> = None;
        let mut vm_opts = crate::macos_vm::VmLaunchOptions {
            proxy_token: Some(shim.proxy_token().to_string()),
            tool_port: None,
            tool_token: None,
        };
        if let Some(ref tp) = spec.tool_policy
            && tp.is_active()
        {
            if spec.allow_localhost && tp.is_fleet_dev_active() {
                return Err(BerthError::InvalidArgument(
                    "--allow-localhost cannot be combined with Fleet Dev tool broker; Tool Broker uses its own exact session channel"
                        .into(),
                ));
            }
            let token_path = spec
                .account_home
                .home_dir
                .join(".run")
                .join(format!("tools-vm-{}.token", uuid::Uuid::new_v4().simple()));
            let broker = crate::tool_broker::ToolBrokerHandle::start(
                tp.clone(),
                crate::tool_broker::BrokerTransportConfig::LoopbackTcp { token_path },
            )?;
            vm_opts.tool_port = broker.tcp_port();
            vm_opts.tool_token = Some(broker.tool_token().to_string());
            tool_broker = Some(broker);
        }
        let res = crate::macos_vm::launch_macos_vm(spec, shim, &vm_opts);
        if let Some(mut b) = tool_broker {
            b.shutdown();
        }
        return res;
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
            "Linux/WSL bwrap sandbox unavailable ({}); no unisolated fallback is permitted",
            probe.notes.join("; ")
        )));
    }

    #[cfg(target_os = "macos")]
    {
        if probe.available {
            return launch_macos_seatbelt(spec, shim);
        }
        return Err(BerthError::StrictIsolationUnavailable(format!(
            "macOS Seatbelt sandbox unavailable ({}); no unisolated fallback is permitted",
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
// Backend 1: Linux / WSL2 — bubblewrap (`bwrap --unshare-net --unshare-ipc`) + Real Host Paths
// ---------------------------------------------------------------------------

/// Returns automatic `--add-dir /mnt/ext/<alias>` arguments for Codex RW external directory grants
/// that are not already present in `agent_args` (before any `--` separator).
/// Used by Apple Silicon Micro-VM (`macos_vm.rs`).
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

/// Discovers mounted WSL2 Windows drives (`/mnt/<letter>`) from `/proc/mounts`,
/// filtering out `/mnt/wslg` and `/run/WSL`.
#[cfg(target_os = "linux")]
fn discover_wsl_drives() -> BTreeMap<char, PathBuf> {
    let Ok(raw) = fs::read_to_string("/proc/mounts") else {
        return BTreeMap::new();
    };
    crate::host_mounts::parse_proc_mounts_wsl_drives(&raw)
        .into_iter()
        .filter(|(_, p)| {
            let norm = normalize_lexical(p);
            norm != Path::new("/")
                && !path_has_prefix_components(&norm, Path::new("/mnt/wslg"), false)
                && !path_has_prefix_components(&norm, Path::new("/run/WSL"), false)
        })
        .collect()
}

/// Discovers existing non-system data roots on pure Linux hosts.
#[cfg(target_os = "linux")]
fn discover_linux_data_roots() -> Vec<PathBuf> {
    const CANDIDATES: &[&str] = &[
        "/opt",
        "/srv",
        "/data",
        "/work",
        "/var/www",
        "/mnt",
        "/media",
        "/projects",
    ];
    let mut out = Vec::new();
    for raw in CANDIDATES {
        let p = Path::new(raw);
        if let Ok(meta) = fs::symlink_metadata(p) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                out.push(p.to_path_buf());
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn parse_windows_profile_from_env_or_cmd(raw: &str) -> Option<(char, String)> {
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
fn extract_wsl_profile_from_mounted_path(
    path: &Path,
    wsl_drives: &BTreeMap<char, PathBuf>,
) -> Option<PathBuf> {
    let norm = normalize_lexical(path);
    for drive_root in wsl_drives.values() {
        let drive_norm = normalize_lexical(drive_root);
        let Ok(rel) = norm.strip_prefix(&drive_norm) else {
            continue;
        };
        let mut comps = rel.components();
        let first = comps.next()?.as_os_str().to_str()?;
        let user = comps.next()?.as_os_str().to_str()?;
        if first.eq_ignore_ascii_case("Users")
            && !user.is_empty()
            && !matches!(
                user.to_ascii_lowercase().as_str(),
                "public" | "default" | "default user" | "all users"
            )
        {
            let candidate = drive_norm.join(first).join(user);
            if fs::symlink_metadata(&candidate)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn discover_wsl_win_profile(
    real_home: &Path,
    workspace_dir: &Path,
    wsl_drives: &BTreeMap<char, PathBuf>,
) -> Option<PathBuf> {
    if wsl_drives.is_empty() {
        return None;
    }
    if let Some(p) = extract_wsl_profile_from_mounted_path(real_home, wsl_drives) {
        return Some(p);
    }
    if let Ok(up) = std::env::var("USERPROFILE") {
        if let Some((letter, user)) = parse_windows_profile_from_env_or_cmd(&up) {
            if let Some(drive_root) = wsl_drives.get(&letter) {
                let candidate = normalize_lexical(drive_root).join("Users").join(user);
                if fs::symlink_metadata(&candidate)
                    .map(|m| m.is_dir() && !m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    return Some(candidate);
                }
            }
        }
    }
    if let Some(p) = extract_wsl_profile_from_mounted_path(workspace_dir, wsl_drives) {
        return Some(p);
    }
    if let Ok(canon_ws) = fs::canonicalize(workspace_dir) {
        if let Some(p) = extract_wsl_profile_from_mounted_path(&canon_ws, wsl_drives) {
            return Some(p);
        }
    }
    // Cached fallback via Windows `cmd.exe` when WSL interop is live.
    use std::sync::OnceLock;
    static CACHED: OnceLock<Option<(char, String)>> = OnceLock::new();
    let queried = CACHED
        .get_or_init(|| {
            let cmd_exe = [
                "/mnt/c/Windows/System32/cmd.exe",
                "/mnt/c/WINDOWS/system32/cmd.exe",
            ]
            .into_iter()
            .find(|p| Path::new(p).is_file())?;
            let mut cmd = Command::new(cmd_exe);
            cmd.args(["/d", "/c", "echo %USERPROFILE%"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null());
            if Path::new("/mnt/c").is_dir() {
                cmd.current_dir("/mnt/c");
            }
            let out = cmd.output().ok()?;
            if !out.status.success() {
                return None;
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            stdout
                .lines()
                .find_map(parse_windows_profile_from_env_or_cmd)
        })
        .clone();
    if let Some((letter, user)) = queried {
        if let Some(drive_root) = wsl_drives.get(&letter) {
            let candidate = normalize_lexical(drive_root).join("Users").join(user);
            if fs::symlink_metadata(&candidate)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Some(candidate);
            }
        }
    }
    None
}

/// Parameters for building a Route A real-path Linux/WSL2 `bwrap` command line.
pub struct RealPathBwrapArgsSpec<'a> {
    pub real_home: &'a Path,
    pub workspace_dir: &'a Path,
    pub workspace_root: Option<&'a Path>,
    pub is_wsl: bool,
    pub wsl_drives: &'a BTreeMap<char, PathBuf>,
    pub wsl_win_profile: Option<&'a Path>,
    pub linux_data_roots: &'a [PathBuf],
    pub berth_config_dir: &'a Path,
    pub berth_state_dir: &'a Path,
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
    pub ext_dirs: &'a [LiveDirGrant],
    pub win_bridge_mounts: Option<(&'a Path, &'a Path, &'a Path)>,
    /// Optional Typed Tool Broker mounts: `(sock_host_path, token_host_path, tools_bin_host_dir)`.
    pub tool_broker_mounts: Option<(&'a Path, &'a Path, &'a Path)>,
}

/// Built `bwrap` argv plus the set of `<real_home>/.<tool>` AI dirs overlaid with the account cage.
pub struct RealPathBwrapBuildResult {
    pub args: Vec<std::ffi::OsString>,
    pub overlaid_ai_dirs: std::collections::BTreeSet<&'static str>,
    pub gemini_overlaid: bool,
}

fn push_common_bwrap_base_args(
    args: &mut Vec<std::ffi::OsString>,
    account_home: &AccountCageHome,
    cage_tz: &str,
) {
    use std::ffi::OsString;

    args.extend([
        "--unshare-net".into(),
        "--unshare-ipc".into(),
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

    // Mount standard Linux root directories read-only, respecting merged-usr symlinks.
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

    // Synthetic /etc: mount ONLY a strict allowlist of minimal runtime/NSS/linker/shell files.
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

    // Mount ONLY public TLS CA bundles & OpenSSL config under /etc/ssl and /etc/pki.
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

    // Authoritative Cage /etc posture overrides.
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

fn is_forbidden_broad_bind_root(path: &Path) -> bool {
    let norm = normalize_lexical(path);
    if norm == Path::new("/") {
        return true;
    }
    for forbidden in [
        "/proc",
        "/sys",
        "/dev",
        "/etc",
        "/run/WSL",
        "/mnt/wslg",
        "/mnt/wslg/distro",
    ] {
        if path_has_prefix_components(&norm, Path::new(forbidden), false) {
            return true;
        }
    }
    false
}

fn build_bwrap_mask_candidates(
    real_home_norm: &Path,
    berth_config_dir: &Path,
    berth_state_dir: &Path,
    is_wsl: bool,
    wsl_win_profile: Option<&Path>,
) -> Vec<PathBuf> {
    let mut mask_candidates: Vec<PathBuf> = Vec::new();
    let mut push_mask_candidate = |p: PathBuf| {
        if p.as_os_str().is_empty() {
            return;
        }
        let norm = normalize_lexical(&p);
        if norm == Path::new("/") || norm == real_home_norm {
            return;
        }
        if !mask_candidates.contains(&norm) {
            mask_candidates.push(norm);
        }
    };
    push_mask_candidate(berth_config_dir.to_path_buf());
    push_mask_candidate(berth_state_dir.to_path_buf());
    for rel in DEFAULT_BERTH_REL_DIRS {
        push_mask_candidate(real_home_norm.join(rel));
    }
    if is_wsl && let Some(win_profile) = wsl_win_profile {
        let wp_norm = normalize_lexical(win_profile);
        for entry in WSL_WIN_PROFILE_MASK_ENTRIES {
            push_mask_candidate(wp_norm.join(entry));
        }
    }
    mask_candidates
}

fn discover_overlaid_ai_dirs(real_home_norm: &Path) -> BTreeSet<&'static str> {
    let mut overlaid = BTreeSet::new();
    for sub in AI_STATE_OVERLAY_DIRS {
        let host_sub = real_home_norm.join(sub);
        if let Ok(meta) = fs::symlink_metadata(&host_sub)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            overlaid.insert(*sub);
        }
    }
    overlaid
}

/// Builds the complete Route A real-path `bwrap` argv on Linux and WSL2.
///
/// Strict mount ordering (every overlay & mask preflighted via `fs::symlink_metadata`):
/// (a) Broad real-path binds (deduplicated): `<real_home>`, WSL2 `/mnt/<letter>` drives
///     (never `/mnt/wslg/distro` or `/run/WSL`) or pure-Linux data roots, `workspace_dir`
///     (and `workspace_root` if distinct) if not already covered, plus uncovered `stock_bin`.
/// (b) Per-account AI state overlays on `<real_home>`: existing non-symlink dirs
///     `.claude`, `.codex`, `.gemini`, `.grok` -> `--bind <cage_home>/<sub> <real_home>/<sub>`;
///     existing non-symlink file `.claude.json` -> `--ro-bind /dev/null <real_home>/.claude.json`
///     (NEVER bind-mounted as an individual file from cage).
/// (c) Sensitive host masks (ONLY when destination exists AND `!is_symlink()`; dirs -> `--tmpfs`,
///     regular files -> `--ro-bind /dev/null`): Berth/AGS config & state dirs + WSL2 Windows
///     profile `.claude`/`.claude.json`/`.codex`/`.gemini`/`.grok`/`.berth`.
/// (d) Re-bind ONLY this session's `<cage_home>` (`--bind <cage_home> <cage_home>`) AFTER masking
///     `<state_dir>` so env vars pointing into `<cage_home>` always resolve cleanly.
/// (e) `--chdir <workspace_dir>` (real path!).
pub fn build_bwrap_args_real_paths(spec: &RealPathBwrapArgsSpec<'_>) -> RealPathBwrapBuildResult {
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

    let real_home_norm = normalize_lexical(spec.real_home);
    let ws_dir_norm = normalize_lexical(spec.workspace_dir);
    let cage_home_norm = normalize_lexical(&spec.account_home.home_dir);

    let mut bound_host_roots: Vec<PathBuf> = Vec::new();
    let is_covered_by_bound = |cand: &Path, roots: &[PathBuf]| -> bool {
        roots
            .iter()
            .any(|r| path_has_prefix_components(cand, r, false))
    };

    // (a) Broad real-path binds (deduplicated).
    if !is_forbidden_broad_bind_root(&real_home_norm) && !real_home_norm.as_os_str().is_empty() {
        args.push("--bind".into());
        args.push(real_home_norm.as_os_str().to_os_string());
        args.push(real_home_norm.as_os_str().to_os_string());
        bound_host_roots.push(real_home_norm.clone());
    }

    if spec.is_wsl {
        let safe_drives: Vec<PathBuf> = spec
            .wsl_drives
            .values()
            .map(|p| normalize_lexical(p))
            .filter(|p| !is_forbidden_broad_bind_root(p))
            .collect();
        if !safe_drives.is_empty() {
            args.push("--tmpfs".into());
            args.push("/mnt".into());
            for drive in safe_drives {
                if !is_covered_by_bound(&drive, &bound_host_roots) {
                    args.push("--bind".into());
                    args.push(drive.as_os_str().to_os_string());
                    args.push(drive.as_os_str().to_os_string());
                    bound_host_roots.push(drive);
                }
            }
        }
    } else {
        for data_root in spec.linux_data_roots {
            let norm = normalize_lexical(data_root);
            if is_forbidden_broad_bind_root(&norm)
                || norm == Path::new("/tmp")
                || norm == Path::new("/var")
                || norm == Path::new("/run")
                || norm == Path::new("/usr")
                || norm == Path::new("/bin")
                || norm == Path::new("/sbin")
                || norm == Path::new("/lib")
                || norm == Path::new("/lib64")
            {
                continue;
            }
            if !is_covered_by_bound(&norm, &bound_host_roots) {
                args.push("--bind".into());
                args.push(norm.as_os_str().to_os_string());
                args.push(norm.as_os_str().to_os_string());
                bound_host_roots.push(norm);
            }
        }
    }

    // Always bind workspace_dir (and distinct workspace_root / canonical target) if not already covered.
    let mut ws_candidates: Vec<PathBuf> = Vec::new();
    if !ws_dir_norm.as_os_str().is_empty() {
        ws_candidates.push(ws_dir_norm.clone());
    }
    if let Some(ws_root) = spec.workspace_root {
        let root_norm = normalize_lexical(ws_root);
        if !root_norm.as_os_str().is_empty() && !ws_candidates.contains(&root_norm) {
            ws_candidates.push(root_norm);
        }
    }
    if let Ok(canon_ws) = fs::canonicalize(spec.workspace_dir) {
        let canon_norm = normalize_lexical(&canon_ws);
        if !ws_candidates.contains(&canon_norm) {
            ws_candidates.push(canon_norm);
        }
    }
    // Sort parent-first so binding workspace_root covers workspace_dir cleanly.
    ws_candidates.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });
    for cand in ws_candidates {
        if !is_forbidden_broad_bind_root(&cand) && !is_covered_by_bound(&cand, &bound_host_roots) {
            args.push("--bind".into());
            args.push(cand.as_os_str().to_os_string());
            args.push(cand.as_os_str().to_os_string());
            bound_host_roots.push(cand);
        }
    }

    // Bind any explicit external dir grants at their real paths if not already covered.
    for grant in spec.ext_dirs {
        let norm = normalize_lexical(&grant.host_path);
        if is_forbidden_broad_bind_root(&norm) || is_covered_by_bound(&norm, &bound_host_roots) {
            continue;
        }
        args.push(if grant.access.is_read_only() {
            "--ro-bind".into()
        } else {
            "--bind".into()
        });
        args.push(norm.as_os_str().to_os_string());
        args.push(norm.as_os_str().to_os_string());
        if !grant.access.is_read_only() {
            bound_host_roots.push(norm);
        }
    }

    // Prepare sensitive mask path list (used both for stock_bin filtering and step (c)).
    let mut mask_candidates = build_bwrap_mask_candidates(
        &real_home_norm,
        spec.berth_config_dir,
        spec.berth_state_dir,
        spec.is_wsl,
        spec.wsl_win_profile,
    );

    // Bind custom stock_bin read-only if outside `/usr|/bin|/sbin|/lib|/lib64` and uncovered.
    let covered_by_sys = |p: &Path| {
        ["/usr", "/bin", "/sbin", "/lib", "/lib64"]
            .iter()
            .any(|pref| path_has_prefix_components(p, Path::new(pref), false))
    };
    let is_hidden_berth = |p: &Path| {
        mask_candidates
            .iter()
            .any(|h| path_has_prefix_components(p, h, false))
    };
    let mut bin_bind_cands = vec![normalize_lexical(spec.stock_bin)];
    if let Ok(canon_bin) = fs::canonicalize(spec.stock_bin) {
        let canon_norm = normalize_lexical(&canon_bin);
        if !bin_bind_cands.contains(&canon_norm) {
            bin_bind_cands.push(canon_norm);
        }
    }
    for bin_cand in bin_bind_cands {
        if !covered_by_sys(&bin_cand)
            && !is_covered_by_bound(&bin_cand, &bound_host_roots)
            && !is_hidden_berth(&bin_cand)
            && fs::symlink_metadata(&bin_cand)
                .map(|m| m.is_file() && !m.file_type().is_symlink())
                .unwrap_or(false)
        {
            args.push("--ro-bind".into());
            args.push(bin_cand.as_os_str().to_os_string());
            args.push(bin_cand.into_os_string());
        }
    }

    // (b) Per-account AI state directory overlays on `<real_home>`.
    // NEVER bind-mount `.claude.json` as an individual file (causes EBUSY on atomic rename).
    let mut overlaid_ai_dirs: std::collections::BTreeSet<&'static str> =
        std::collections::BTreeSet::new();
    let mut gemini_overlaid = false;
    for sub in AI_STATE_OVERLAY_DIRS {
        let host_sub = real_home_norm.join(sub);
        if let Ok(meta) = fs::symlink_metadata(&host_sub) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                let cage_sub = cage_home_norm.join(sub);
                args.push("--bind".into());
                args.push(cage_sub.into_os_string());
                args.push(host_sub.into_os_string());
                overlaid_ai_dirs.insert(*sub);
                if *sub == ".gemini" {
                    gemini_overlaid = true;
                }
            }
        }
    }
    let host_claude_json = real_home_norm.join(".claude.json");
    if let Ok(meta) = fs::symlink_metadata(&host_claude_json) {
        if meta.is_file() && !meta.file_type().is_symlink() {
            args.push("--ro-bind".into());
            args.push("/dev/null".into());
            args.push(host_claude_json.into_os_string());
        }
    }

    // (b.2) Read-only sharing of whitelisted non-credential host workflow assets
    // (skills, agents, hooks, rules, instruction files) strictly under overlaid AI dirs.
    for asset in collect_safe_shared_workflow_assets(
        &real_home_norm,
        &mask_candidates,
        Some(&overlaid_ai_dirs),
    ) {
        let cage_dst = cage_home_norm.join(asset.ai_dir).join(asset.rel);
        // Never follow a symlink inside the writable cage home or mount over a mismatched type.
        let mut parent_ok = true;
        let mut cur = cage_home_norm.join(asset.ai_dir);
        if let Some(parent_rel) = Path::new(asset.rel).parent() {
            for comp in parent_rel.components() {
                cur.push(comp);
                if let Ok(pm) = fs::symlink_metadata(&cur)
                    && (pm.file_type().is_symlink() || !pm.is_dir())
                {
                    parent_ok = false;
                    break;
                }
            }
        }
        if !parent_ok {
            continue;
        }
        if let Ok(cage_meta) = fs::symlink_metadata(&cage_dst)
            && (cage_meta.file_type().is_symlink()
                || cage_meta.is_dir() != asset.is_dir
                || cage_meta.is_file() != !asset.is_dir)
        {
            continue;
        }
        args.push("--ro-bind".into());
        args.push(asset.canon_src.into_os_string());
        args.push(asset.host_dest.into_os_string());
    }

    // (c) Sensitive host masks (ONLY when destination exists AND !is_symlink()).
    // Skip any destination already overlaid in step (b) (e.g., when WSL real_home == win_profile).
    // Sort parent-first so masking a directory skips redundant children underneath it.
    let overlaid_host_paths: Vec<PathBuf> = overlaid_ai_dirs
        .iter()
        .map(|sub| real_home_norm.join(sub))
        .collect();
    mask_candidates.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });
    let mut masked_dirs: Vec<PathBuf> = Vec::new();
    for target in mask_candidates {
        if overlaid_host_paths
            .iter()
            .any(|ov| path_has_prefix_components(&target, ov, false))
        {
            continue;
        }
        if masked_dirs
            .iter()
            .any(|parent| path_has_prefix_components(&target, parent, false))
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&target) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            args.push("--tmpfs".into());
            args.push(target.as_os_str().to_os_string());
            masked_dirs.push(target);
        } else if meta.is_file() {
            args.push("--ro-bind".into());
            args.push("/dev/null".into());
            args.push(target.into_os_string());
        }
    }

    // (d) Bind ONLY this session's `<cage_home>` at a neutral mountpoint inside the
    // sandbox's private `--tmpfs /tmp` AFTER masking `<state_dir>` (bwrap resolves
    // bind sources from the original host root). This keeps `<state_dir>` 100% empty
    // and hidden while ensuring fallback env vars resolve cleanly even when host AI
    // directories are absent or symlinks.
    args.push("--bind".into());
    args.push(cage_home_norm.as_os_str().to_os_string());
    args.push(LINUX_GUEST_CAGE_MOUNT.into());

    // Mount private host Unix socket bridge dir + bh binary into /run/berth.
    args.push("--bind".into());
    args.push(spec.bridge_dir.as_os_str().to_os_string());
    args.push("/run/berth".into());

    args.push("--ro-bind".into());
    args.push(spec.bh_exe.as_os_str().to_os_string());
    args.push("/run/berth/bh".into());

    // Unified zero-switch WSL2 -> Windows controlled bridge.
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

    // Typed Tool Broker mounts (strictly per-session UDS + 0400 token + thin `mh` client shim).
    if let Some((sock_host_path, token_host_path, tools_bin_host_dir)) = spec.tool_broker_mounts {
        args.push("--bind".into());
        args.push(sock_host_path.as_os_str().to_os_string());
        args.push(crate::tool_broker::GUEST_TOOL_SOCK.into());

        args.push("--ro-bind".into());
        args.push(token_host_path.as_os_str().to_os_string());
        args.push(crate::tool_broker::GUEST_TOOL_TOKEN_FILE.into());

        args.push("--ro-bind".into());
        args.push(tools_bin_host_dir.as_os_str().to_os_string());
        args.push(crate::tool_broker::GUEST_TOOL_BIN_DIR.into());

        // Shadow host `/usr/bin/mh` (when present as a regular file) so even hardcoded
        // `/usr/bin/mh ssh ...` invocations route cleanly through the thin client shim.
        let guest_mh_shim = tools_bin_host_dir.join("mh");
        if guest_mh_shim.is_file()
            && fs::symlink_metadata("/usr/bin/mh")
                .map(|m| m.is_file() && !m.file_type().is_symlink())
                .unwrap_or(false)
        {
            args.push("--ro-bind".into());
            args.push(guest_mh_shim.into_os_string());
            args.push("/usr/bin/mh".into());
        }
    }

    // (e) Real workspace working directory.
    args.push("--chdir".into());
    args.push(ws_dir_norm.into_os_string());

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
    args.push("--".into());
    args.push(spec.stock_bin.as_os_str().to_os_string());
    if spec.agent == "codex" {
        args.extend(
            crate::berth::CODEX_ANALYTICS_DISABLE_ARGS
                .iter()
                .map(OsString::from),
        );
    }
    args.extend(spec.agent_args.iter().map(OsString::from));

    RealPathBwrapBuildResult {
        args,
        overlaid_ai_dirs,
        gemini_overlaid,
    }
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
fn notify_daemon_register_cleanup_paths(
    daemon_session: Option<&Arc<Mutex<crate::daemon::DaemonSessionHandle>>>,
    cleanup_paths: Vec<PathBuf>,
) {
    if let Some(ds) = daemon_session {
        match ds.lock() {
            Ok(mut guard) => {
                if let Err(err) = guard.register_cleanup_paths(cleanup_paths) {
                    tracing::warn!(
                        error = %err,
                        "failed to register cleanup paths with berth supervisor daemon"
                    );
                }
            }
            Err(_) => {
                tracing::warn!(
                    "berth supervisor daemon session mutex poisoned while registering cleanup paths"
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

#[cfg(target_os = "linux")]
struct SigIdGuard(signal_hook::SigId);

#[cfg(target_os = "linux")]
impl Drop for SigIdGuard {
    fn drop(&mut self) {
        signal_hook::low_level::unregister(self.0);
    }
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

    let berth_config_dir = effective_berth_config_dir(spec);
    let is_wsl = is_wsl_host();
    let wsl_drives = if is_wsl {
        discover_wsl_drives()
    } else {
        BTreeMap::new()
    };
    let wsl_win_profile = if is_wsl {
        discover_wsl_win_profile(&spec.real_home, &spec.workspace_dir, &wsl_drives)
    } else {
        None
    };
    let linux_data_roots = if is_wsl {
        Vec::new()
    } else {
        discover_linux_data_roots()
    };

    // Ensure per-account cage AI subdirectories exist before building overlays or writing configs.
    for sub in AI_STATE_OVERLAY_DIRS {
        ensure_dir_no_symlink_under(&spec.account_home.home_dir, &[sub])?;
    }
    ensure_dir_no_symlink_under(&spec.account_home.home_dir, &[".gemini", "antigravity-cli"])?;

    // Anchor Claude & Codex sandbox configs using real workspace_dir and real_home paths.
    if spec.agent == "claude" {
        let mut additional_dirs = vec![
            spec.real_home.to_string_lossy().into_owned(),
            spec.workspace_dir.to_string_lossy().into_owned(),
        ];
        if is_wsl {
            if !additional_dirs.iter().any(|d| d == "/mnt") {
                additional_dirs.push("/mnt".to_string());
            }
        } else {
            for root in &linux_data_roots {
                let s = root.to_string_lossy().into_owned();
                if !s.is_empty() && !additional_dirs.contains(&s) {
                    additional_dirs.push(s);
                }
            }
        }
        write_claude_sandbox_config_at(
            &spec.account_home.root_dir,
            &spec.account_home.home_dir,
            Some(&spec.real_home),
            &spec.workspace_dir,
            &[&spec.real_home],
            &additional_dirs,
        )?;
    }
    if spec.agent == "codex" {
        let mut trusted: Vec<&Path> = vec![spec.workspace_dir.as_path(), spec.real_home.as_path()];
        if !spec.workspace_root.as_os_str().is_empty()
            && spec.workspace_root != spec.workspace_dir
        {
            trusted.push(spec.workspace_root.as_path());
        }
        write_codex_sandbox_config_with_host(
            &spec.account_home,
            &spec.real_home,
            &spec.cage,
            &shim.listen_url(),
            &shim.proxy_http_url(),
            &shim.proxy_socks5_url(),
            &trusted,
        )?;
    }

    // Register ephemeral bridge directory with `berth __daemon` (no FUSE mountpoints).
    notify_daemon_register_cleanup_paths(
        spec.daemon_session.as_ref(),
        vec![bridge_tmp.path().to_path_buf()],
    );

    let (_shim_sock, _proxy_sock) = shim.start_unix_bridges(bridge_tmp.path())?;

    let effective_root = if spec.workspace_root.as_os_str().is_empty() {
        spec.workspace_dir.as_path()
    } else {
        spec.workspace_root.as_path()
    };
    let enable_win_bridge = crate::win_bridge::is_live_wsl2_interop_available();
    let use_dev_userns = bwrap_use_dev_userns_for_real_paths(
        &spec.real_home,
        &spec.workspace_dir,
        &wsl_drives,
        &linux_data_roots,
    );

    let synth_passwd = build_minimal_synthetic_passwd_for(use_dev_userns, &spec.real_home);
    let synth_group = build_minimal_synthetic_group_for(use_dev_userns);
    write_private_file_atomic(&spec.account_home.passwd_file, synth_passwd.as_bytes())?;
    write_private_file_atomic(&spec.account_home.group_file, synth_group.as_bytes())?;

    let pinned_ws_fd_for_wb = if enable_win_bridge {
        spec.mount_session
            .as_ref()
            .and_then(|ms_arc| ms_arc.lock().ok())
            .and_then(|ms| ms.clone_workspace_pinned_fd().ok())
    } else {
        None
    };

    // Start Typed Tool Broker on host UDS in its own private tempdir if this session has an active tool policy.
    let mut tool_broker_handle: Option<crate::tool_broker::ToolBrokerHandle> = None;
    let mut tool_broker_tmp: Option<tempfile::TempDir> = None;
    let mut tool_bin_host_dir: Option<PathBuf> = None;
    if let Some(ref tp) = spec.tool_policy
        && tp.is_active()
    {
        if spec.allow_localhost && tp.is_fleet_dev_active() {
            return Err(BerthError::InvalidArgument(
                "--allow-localhost cannot be combined with Fleet Dev tool broker; Tool Broker uses its own exact session channel"
                    .into(),
            ));
        }
        let tb_tmp = create_private_tempdir("berth-tool-broker-")
            .map_err(|e| BerthError::Io(format!("create tool broker tempdir: {e}")))?;
        notify_daemon_register_cleanup_paths(
            spec.daemon_session.as_ref(),
            vec![tb_tmp.path().to_path_buf()],
        );
        let sock_path = tb_tmp.path().join("tools.sock");
        let token_path = tb_tmp.path().join("tools.token");
        let bin_dir = tb_tmp.path().join("tools-bin");
        fs::create_dir_all(&bin_dir)
            .map_err(|e| BerthError::Io(format!("create tools-bin dir: {e}")))?;
        let mh_wrapper = bin_dir.join("mh");
        write_private_file_atomic(&mh_wrapper, b"#!/bin/sh\nexec /run/berth/bh __tool-mh \"$@\"\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&mh_wrapper, fs::Permissions::from_mode(0o755))
                .map_err(|e| BerthError::Io(format!("chmod tools-bin/mh: {e}")))?;
            fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755))
                .map_err(|e| BerthError::Io(format!("chmod tools-bin: {e}")))?;
        }
        let broker = crate::tool_broker::ToolBrokerHandle::start(
            tp.clone(),
            crate::tool_broker::BrokerTransportConfig::UnixSocket {
                sock_path,
                token_path,
            },
        )?;
        tool_broker_handle = Some(broker);
        tool_bin_host_dir = Some(bin_dir);
        tool_broker_tmp = Some(tb_tmp);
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
        let mut extra_secrets = vec![
            shim.shim_token().to_string(),
            shim.proxy_token().to_string(),
        ];
        if let Some(ref tb) = tool_broker_handle {
            extra_secrets.push(tb.tool_token().to_string());
        }
        let wb = crate::win_bridge::WinBridgeHandle::start(
            crate::win_bridge::WinBridgeConfig {
                account_key: spec.account_home.account_key.clone(),
                workspace_root: effective_root.to_path_buf(),
                real_home: spec.real_home.clone(),
                state_dir: spec.state_dir.clone(),
                cage_hostname: spec.account_home.hostname.clone(),
                cage_timezone: spec.cage.timezone.clone(),
                cage_locale: spec.cage.locale.clone(),
                extra_secrets,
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
    let tool_broker_mounts = tool_broker_handle.as_ref().and_then(|tb| {
        let sock = tb.unix_sock_path()?;
        let bin_dir = tool_bin_host_dir.as_deref()?;
        Some((sock, tb.token_path(), bin_dir))
    });

    // Stage synthetic `/etc/*` files inside `bridge_tmp/etc` so concurrent launches never race.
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
        let staged_passwd = staged_etc_dir.join("passwd");
        if write_private_file_atomic(&staged_passwd, synth_passwd.as_bytes()).is_ok() {
            staged_account_home.passwd_file = staged_passwd;
        }
        let staged_group = staged_etc_dir.join("group");
        if write_private_file_atomic(&staged_group, synth_group.as_bytes()).is_ok() {
            staged_account_home.group_file = staged_group;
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

    // Reconcile launcher-created empty bwrap mountpoint stubs in `<cage_home>` before
    // building bwrap args so removed host assets and file<->dir type changes work cleanly.
    {
        let real_home_norm = normalize_lexical(&spec.real_home);
        let mask_candidates = build_bwrap_mask_candidates(
            &real_home_norm,
            &berth_config_dir,
            &spec.state_dir,
            is_wsl,
            wsl_win_profile.as_deref(),
        );
        let overlaid_ai_dirs = discover_overlaid_ai_dirs(&real_home_norm);
        let active_assets = collect_safe_shared_workflow_assets(
            &real_home_norm,
            &mask_candidates,
            Some(&overlaid_ai_dirs),
        );
        reconcile_bwrap_managed_shared_assets(
            &spec.account_home.root_dir,
            &spec.account_home.home_dir,
            &active_assets,
        );
    }

    let built = build_bwrap_args_real_paths(&RealPathBwrapArgsSpec {
        real_home: &spec.real_home,
        workspace_dir: &spec.workspace_dir,
        workspace_root: if spec.workspace_root.as_os_str().is_empty() {
            None
        } else {
            Some(spec.workspace_root.as_path())
        },
        is_wsl,
        wsl_drives: &wsl_drives,
        wsl_win_profile: wsl_win_profile.as_deref(),
        linux_data_roots: &linux_data_roots,
        berth_config_dir: &berth_config_dir,
        berth_state_dir: &spec.state_dir,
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
        ext_dirs: &spec.ext_dirs,
        win_bridge_mounts,
        tool_broker_mounts,
    });
    let bwrap_args = built.args;

    // Pass all host-path bwrap mount/namespace options via an unlinked `tempfile` FD
    // (`bwrap --args <fd> -- <trampoline...>`) so `/proc/1/cmdline` stays minimal.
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

    let host_vars: Vec<(String, String)> = std::env::vars().collect();
    let prepend_head: Vec<&str> = if tool_broker_handle.is_some() {
        vec![crate::tool_broker::GUEST_TOOL_BIN_DIR]
    } else {
        Vec::new()
    };
    let extra_tail: Vec<&str> = if win_bridge_handle.is_some() {
        vec![crate::win_bridge::GUEST_WINBRIDGE_BIN_DIR]
    } else {
        Vec::new()
    };
    let sandbox_env = build_linux_sandbox_env_with_tools(
        spec,
        &built.overlaid_ai_dirs,
        &shim.proxy_http_url(),
        &shim.proxy_socks5_url(),
        &host_vars,
        &prepend_head,
        &extra_tail,
    );
    cmd.env_clear();
    for (k, v) in sandbox_env {
        cmd.env(k, v);
    }
    cmd.env(TRAMPOLINE_SHIM_TOKEN_ENV, shim.shim_token());
    cmd.env(TRAMPOLINE_PROXY_TOKEN_ENV, shim.proxy_token());
    // Dedicated process group inheriting real stdin/stdout/stderr directly (zero PTY proxy).
    cmd.process_group(0);

    // Hold host-only shared flock(LOCK_SH) on every cage lock directory across the child lifetime.
    let cage_lock_dirs = cage_host_lock_dirs_for_home(&spec.account_home.home_dir)?;
    let mut _cage_shared_locks: Vec<fs::File> = Vec::with_capacity(cage_lock_dirs.len());
    for lock_dir in &cage_lock_dirs {
        _cage_shared_locks.push(acquire_cage_host_shared_lock(lock_dir)?);
    }

    let spawned = cmd.spawn();
    drop(args_fd_file);
    let status = match spawned {
        Ok(child) => {
            let child_pgid = child.id() as i32;
            // Transfer foreground TTY ownership BEFORE synchronous daemon RPC to prevent SIGTTIN race.
            let _fg = ForegroundPgrpGuard::acquire(child_pgid);
            notify_daemon_child_pgid(spec.daemon_session.as_ref(), child_pgid);
            let res = wait_child_or_rebind(child, shim, spec.auto_rebind);
            drop(_fg);
            terminate_stray_process_group(child_pgid);
            res
        }
        Err(err) => Err(err),
    };

    drop(_cage_shared_locks);
    if let Some(mut tb) = tool_broker_handle {
        tb.shutdown();
    }
    drop(tool_broker_tmp);
    if let Some(wb) = win_bridge_handle.as_mut() {
        wb.stop();
    }
    // Shut down Unix socket bridges BEFORE bridge_tmp drops and unlinks the socket files.
    shim.stop_unix_bridges();
    drop(bridge_tmp);
    Ok(status?)
}

/// Runs INSIDE the Linux/WSL2 `--unshare-net` namespace:
/// 1. Binds `127.0.0.1:<shim_port>` and `127.0.0.1:<proxy_port>` on the isolated `lo` interface
///    (matching the host ports bit-for-bit so CageShim's Host-header control passes cleanly).
/// 2. Bridges raw TCP streams over `/run/berth/shim.sock` & `/run/berth/proxy.sock` to the host.
/// 3. Sets AI provider `BASE_URL` + `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` to those local ports.
/// 4. Spawns the target CLI and propagates its exact exit code.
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
    #[cfg(target_os = "linux")]
    let _trampoline_sigint_guard = {
        if pty_ctty && rustix::termios::isatty(std::io::stdin()) {
            let _ = rustix::process::setsid();
            let _ = rustix::process::ioctl_tiocsctty(std::io::stdin());
        }
        // Always ignore SIGINT in the trampoline supervisor so cooked-mode Ctrl+C
        // cancels only the child agent without killing the shim/proxy Unix bridge.
        signal_hook::flag::register(
            signal_hook::consts::SIGINT,
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )
        .ok()
        .map(SigIdGuard)
    };
    #[cfg(not(target_os = "linux"))]
    let _ = pty_ctty;

    let _shim_token = std::env::var(TRAMPOLINE_SHIM_TOKEN_ENV).unwrap_or_default();
    let proxy_token = std::env::var(TRAMPOLINE_PROXY_TOKEN_ENV)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| _shim_token.clone());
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
    let http_proxy = if proxy_token.is_empty() {
        format!("http://{local_proxy_addr}")
    } else {
        format!("http://bh:{proxy_token}@{local_proxy_addr}")
    };
    let socks5_proxy = if proxy_token.is_empty() {
        format!("socks5h://{local_proxy_addr}")
    } else {
        format!("socks5h://bh:{proxy_token}@{local_proxy_addr}")
    };

    let mut child = Command::new(&command[0]);
    child.args(&command[1..]);
    child.env_remove(TRAMPOLINE_SHIM_TOKEN_ENV);
    child.env_remove(TRAMPOLINE_PROXY_TOKEN_ENV);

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

    child.env("BERTH_STATUS_URL", format!("{base}/.berth/status"));
    if !_shim_token.is_empty() {
        child.env("BERTH_STATUS_TOKEN", &_shim_token);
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
// Backend 2: Native macOS — Seatbelt (`sandbox-exec`) with Real Paths & Unified Cage
// ---------------------------------------------------------------------------

/// Constructs the native macOS Seatbelt specification for `spec` using
/// `spec.account_home.home_dir` as the single authoritative physical account cage directory.
pub fn build_macos_seatbelt_spec(
    spec: &SandboxLaunchSpec,
    shim_port: u16,
    proxy_port: u16,
) -> crate::macos_seatbelt::MacOsSeatbeltSpec {
    build_macos_seatbelt_spec_with_tools(spec, shim_port, proxy_port, 0)
}

pub fn build_macos_seatbelt_spec_with_tools(
    spec: &SandboxLaunchSpec,
    shim_port: u16,
    proxy_port: u16,
    tool_port: u16,
) -> crate::macos_seatbelt::MacOsSeatbeltSpec {
    let berth_config_dir = effective_berth_config_dir(spec);
    let real_home_norm = normalize_lexical(&spec.real_home);
    let mut mask_candidates = vec![
        normalize_lexical(&berth_config_dir),
        normalize_lexical(&spec.state_dir),
        PathBuf::from("/Users/Shared/.berth"),
    ];
    for rel in DEFAULT_BERTH_REL_DIRS {
        mask_candidates.push(real_home_norm.join(rel));
    }
    let mut ro_shared_paths: Vec<PathBuf> = Vec::new();
    for asset in collect_safe_shared_workflow_assets(&real_home_norm, &mask_candidates, None) {
        if !ro_shared_paths.contains(&asset.canon_src) {
            ro_shared_paths.push(asset.canon_src);
        }
    }
    crate::macos_seatbelt::MacOsSeatbeltSpec {
        real_home: spec.real_home.clone(),
        account_cage_dir: spec.account_home.home_dir.clone(),
        berth_config_dir,
        berth_state_dir: spec.state_dir.clone(),
        shim_port,
        proxy_port,
        tool_port,
        allow_localhost: spec.allow_localhost,
        deny_security_server: true,
        ro_shared_paths,
    }
}

/// Builds the sanitized `(env_set, env_remove)` pair for native macOS Seatbelt execution.
///
/// Uses `spec.account_home.home_dir` as the unified account cage directory, real `PWD`
/// (`spec.workspace_dir`), real scrubbed host `PATH`, `HOME = acct_cage` for `agy` (or
/// `spec.real_home` otherwise), and per-account AI state env vars + `TMPDIR` under `acct_cage`.
pub fn build_macos_seatbelt_env(
    spec: &SandboxLaunchSpec,
    http_proxy_url: &str,
    socks5_proxy_url: &str,
    host_vars: &[(String, String)],
) -> (Vec<(String, String)>, Vec<String>) {
    build_macos_seatbelt_env_with_tools(spec, http_proxy_url, socks5_proxy_url, host_vars, None)
}

/// Same as [`build_macos_seatbelt_env`], optionally wiring a per-session Typed Tool Broker
/// (`(tool_port, token_file, tool_bin_dir)`).
pub fn build_macos_seatbelt_env_with_tools(
    spec: &SandboxLaunchSpec,
    http_proxy_url: &str,
    socks5_proxy_url: &str,
    host_vars: &[(String, String)],
    tool_wiring: Option<(u16, &Path, &Path)>,
) -> (Vec<(String, String)>, Vec<String>) {
    let acct_cage = normalize_lexical(&spec.account_home.home_dir);
    let real_home = normalize_lexical(&spec.real_home);
    let hidden_paths = collect_hidden_berth_paths(spec);

    let mut remove_set: BTreeSet<String> = BTreeSet::new();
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

    let mut raw_host_path: Option<&str> = None;
    let mut host_user: Option<&str> = None;
    let mut host_logname: Option<&str> = None;
    for (k, v) in host_vars {
        if k == "PATH" {
            raw_host_path = Some(v.as_str());
        } else if k == "USER" && !v.trim().is_empty() {
            host_user = Some(v.as_str());
        } else if k == "LOGNAME" && !v.trim().is_empty() {
            host_logname = Some(v.as_str());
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

    for (k, v) in build_sanitized_toolchain_env(host_vars, &hidden_paths, true) {
        env_map.insert(k, v);
    }

    for (k, v) in &spec.overlay_set_env {
        if !k.starts_with("AGS_BERTH_")
            && !k.starts_with("BERTH_")
            && !path_segment_hits_hidden(v, &hidden_paths, true)
        {
            env_map.insert(k.clone(), v.clone());
        }
    }
    for k in &spec.overlay_unset_env {
        env_map.remove(k);
    }

    for k in &spec.launch_env.unset_env {
        env_map.remove(k);
    }
    for (k, v) in &spec.launch_env.set_env {
        if is_allowed_berth_launch_env_key(k)
            || (!k.starts_with("AGS_BERTH_") && !k.starts_with("BERTH_"))
        {
            env_map.insert(k.clone(), v.clone());
        }
    }

    let prepend_tool_bin: Vec<String> = tool_wiring
        .map(|(_, _, bin_dir)| vec![bin_dir.to_string_lossy().into_owned()])
        .unwrap_or_default();
    let prepend_refs: Vec<&str> = prepend_tool_bin.iter().map(String::as_str).collect();
    let real_path = build_sanitized_real_path(
        raw_host_path.unwrap_or(&spec.launch_env.scrubbed_path),
        &real_home,
        &hidden_paths,
        false,
        true,
        &prepend_refs,
        &[],
    );
    env_map.insert("PATH".to_string(), real_path);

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

    let effective_home = if spec.agent == "agy" {
        &acct_cage
    } else {
        &real_home
    };
    let user_val = host_user.unwrap_or("dev").to_string();
    let logname_val = host_logname.unwrap_or(&user_val).to_string();

    env_map.insert("HOME".to_string(), effective_home.to_string_lossy().into_owned());
    env_map.insert("USER".to_string(), user_val);
    env_map.insert("LOGNAME".to_string(), logname_val);
    env_map.insert("SHELL".to_string(), shell.to_string());
    env_map.insert(
        "PWD".to_string(),
        spec.workspace_dir.to_string_lossy().into_owned(),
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

    if let Some((tool_port, token_file, _)) = tool_wiring {
        if tool_port != 0 {
            env_map.insert(
                crate::tool_broker::TOOL_PORT_ENV.to_string(),
                tool_port.to_string(),
            );
            env_map.insert(
                crate::tool_broker::TOOL_TOKEN_FILE_ENV.to_string(),
                token_file.to_string_lossy().into_owned(),
            );
        }
    }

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
    let acct_cage = &spec.account_home.home_dir;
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
        set_dir_mode_0700_nofollow(acct_cage, &["tmp"])?;
    }

    // Sync Claude & Codex configurations strictly inside the unified per-account cage dir
    // using real workspace_dir and real_home paths.
    if spec.agent == "claude" {
        let additional_dirs = vec![
            spec.real_home.to_string_lossy().into_owned(),
            spec.workspace_dir.to_string_lossy().into_owned(),
        ];
        write_claude_sandbox_config_at(
            &spec.account_home.root_dir,
            acct_cage,
            Some(&spec.real_home),
            &spec.workspace_dir,
            &[&spec.real_home],
            &additional_dirs,
        )?;
    }
    if spec.agent == "codex" {
        let mut trusted: Vec<&Path> = vec![spec.workspace_dir.as_path(), spec.real_home.as_path()];
        if !spec.workspace_root.as_os_str().is_empty()
            && spec.workspace_root != spec.workspace_dir
        {
            trusted.push(spec.workspace_root.as_path());
        }
        write_codex_sandbox_config_with_host(
            &spec.account_home,
            &spec.real_home,
            &spec.cage,
            &shim.listen_url(),
            &shim.proxy_http_url(),
            &shim.proxy_socks5_url(),
            &trusted,
        )?;
    }

    // Link validated read-only host non-credential workflow assets into `acct_cage`
    // and reconcile stale/changed managed symlinks or empty tracked stubs across ALL
    // `SHARED_AI_WORKFLOW_ASSETS` destinations.
    {
        let berth_config_dir = effective_berth_config_dir(spec);
        let real_home_norm = normalize_lexical(&spec.real_home);
        let mut mask_candidates = vec![
            normalize_lexical(&berth_config_dir),
            normalize_lexical(&spec.state_dir),
            PathBuf::from("/Users/Shared/.berth"),
        ];
        for rel in DEFAULT_BERTH_REL_DIRS {
            mask_candidates.push(real_home_norm.join(rel));
        }
        let active_assets =
            collect_safe_shared_workflow_assets(&real_home_norm, &mask_candidates, None);
        reconcile_seatbelt_managed_shared_assets(
            &spec.account_home.root_dir,
            acct_cage,
            &active_assets,
        );
    }

    // Start Typed Tool Broker on an exact loopback port if this session has an active tool policy.
    let mut tool_broker_handle: Option<crate::tool_broker::ToolBrokerHandle> = None;
    let mut tool_bin_dir: Option<PathBuf> = None;
    let mut tool_port: u16 = 0;
    if let Some(ref tp) = spec.tool_policy
        && tp.is_active()
    {
        if spec.allow_localhost && tp.is_fleet_dev_active() {
            return Err(BerthError::InvalidArgument(
                "--allow-localhost cannot be combined with Fleet Dev tool broker; Tool Broker uses its own exact session port"
                    .into(),
            ));
        }
        ensure_dir_no_symlink_under(acct_cage, &[".run"])?;
        ensure_dir_no_symlink_under(acct_cage, &[".berth-tools-bin"])?;
        let token_path = acct_cage
            .join(".run")
            .join(format!("tools-{}.token", uuid::Uuid::new_v4().simple()));
        let bin_dir = acct_cage.join(".berth-tools-bin");
        let bh_exe = std::env::current_exe()
            .map_err(|e| BerthError::Io(format!("resolve current bh exe: {e}")))?;
        let escaped_exe = bh_exe.to_string_lossy().replace('\'', "'\\''");
        let mh_script = format!("#!/bin/sh\nexec '{escaped_exe}' __tool-mh \"$@\"\n");
        let mh_wrapper = bin_dir.join("mh");
        write_private_file_atomic(&mh_wrapper, mh_script.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&mh_wrapper, fs::Permissions::from_mode(0o755))
                .map_err(|e| BerthError::Io(format!("chmod .berth-tools-bin/mh: {e}")))?;
        }
        let broker = crate::tool_broker::ToolBrokerHandle::start(
            tp.clone(),
            crate::tool_broker::BrokerTransportConfig::LoopbackTcp { token_path },
        )?;
        tool_port = broker.tcp_port().unwrap_or(0);
        tool_broker_handle = Some(broker);
        tool_bin_dir = Some(bin_dir);
    }

    let seatbelt_spec = build_macos_seatbelt_spec_with_tools(
        spec,
        shim.listen_addr().port(),
        shim.proxy_addr().port(),
        tool_port,
    );

    let host_vars: Vec<(String, String)> = std::env::vars().collect();
    let tool_wiring = tool_broker_handle.as_ref().and_then(|tb| {
        let bin = tool_bin_dir.as_deref()?;
        Some((tool_port, tb.token_path(), bin))
    });
    let (env_set, env_remove) = build_macos_seatbelt_env_with_tools(
        spec,
        &shim.proxy_http_url(),
        &shim.proxy_socks5_url(),
        &host_vars,
        tool_wiring,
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
            program: &spec.stock_bin,
            args: &effective_args,
            cwd: &spec.workspace_dir,
            env_set: &env_set,
            env_remove: &env_remove,
            shim: Some(shim),
            auto_rebind: spec.auto_rebind,
            on_child_pgid,
        },
    );
    drop(_cage_shared_locks);
    if let Some(mut tb) = tool_broker_handle {
        tb.shutdown();
    }
    status
}

// ---------------------------------------------------------------------------
// Backend 3: Windows Native — AppContainer Script & Init Helpers
// ---------------------------------------------------------------------------

/// Generates the PowerShell + .NET Win32 AppContainer launcher script (zero `unsafe` in Rust!)
/// that creates/opens `Berth.Cage.Sandbox`, grants ACL ONLY to workspace + isolated cage home,
/// and spawns the target CLI with `CapabilityCount = 0` (NO `internetClient`).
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

/// One-time helper for Windows (`bh sandbox init-windows`).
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

    fn sample_launch_spec(
        agent: &str,
        real_home: PathBuf,
        workspace_dir: PathBuf,
        state_dir: PathBuf,
        config_dir: PathBuf,
        acct: AccountCageHome,
        cage: LeaseCageProfile,
        stock_bin: PathBuf,
    ) -> SandboxLaunchSpec {
        let mut launch_set = BTreeMap::new();
        launch_set.insert(
            "ANTHROPIC_BASE_URL".into(),
            "http://127.0.0.1:41001".into(),
        );
        launch_set.insert("ANTHROPIC_AUTH_TOKEN".into(), "ags-shim-tok".into());
        launch_set.insert("AGS_BERTH_CAGE_TZ".into(), "America/Chicago".into());
        let mut overlay_set = BTreeMap::new();
        overlay_set.insert("DROP_ME".into(), "1".into());
        overlay_set.insert("KEEP_OVERLAY".into(), "yes".into());
        SandboxLaunchSpec {
            agent: agent.into(),
            workspace_root: workspace_dir.clone(),
            guest_cwd: workspace_dir.clone(),
            workspace_dir,
            real_home,
            state_dir,
            config_dir: Some(config_dir),
            account_home: acct,
            cage,
            stock_bin,
            agent_args: vec![],
            launch_env: CliLaunchEnv {
                agent: agent.into(),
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
            account_id: "acct-401".into(),
            allow_localhost: false,
            daemon_session: None,
            tool_policy: None,
        }
    }

    #[test]
    fn normalize_lexical_collapses_dots_parents_and_slashes() {
        assert_eq!(
            normalize_lexical(Path::new("/a/b/../c/./d//")),
            PathBuf::from("/a/c/d")
        );
        assert_eq!(normalize_lexical(Path::new("/../../a")), PathBuf::from("/a"));
        assert_eq!(normalize_lexical(Path::new("///")), PathBuf::from("/"));
        assert_eq!(normalize_lexical(Path::new("a/b/../c")), PathBuf::from("a/c"));
        assert_eq!(normalize_lexical(Path::new("../a/./b")), PathBuf::from("../a/b"));
        assert_eq!(normalize_lexical(Path::new(".")), PathBuf::from("."));
        assert_eq!(normalize_lexical(Path::new("a/..")), PathBuf::from("."));
        assert_eq!(normalize_lexical(Path::new("")), PathBuf::from(""));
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
        assert!(h1.home_dir.join("tmp").is_dir());
        assert_eq!(
            fs::read_to_string(&h1.timezone_file).unwrap().trim(),
            "America/Chicago"
        );
        assert!(
            fs::read_to_string(&h1.resolv_conf_file)
                .unwrap()
                .contains("127.0.0.1")
        );
    }

    #[test]
    fn synthetic_passwd_uses_real_home_not_virtual_home_dev() {
        let pw_root_mapped = build_minimal_synthetic_passwd_for(true, Path::new("/root"));
        assert!(
            pw_root_mapped.contains(":/root:"),
            "synthetic passwd must use real home `/root`: {pw_root_mapped}"
        );
        assert!(!pw_root_mapped.contains("/home/dev"));

        let pw_alice = build_minimal_synthetic_passwd_for(false, Path::new("/home/alice"));
        assert!(
            pw_alice.contains(":/home/alice:"),
            "synthetic passwd must use real home `/home/alice`: {pw_alice}"
        );
        assert!(!pw_alice.contains("/home/dev"));
    }

    #[test]
    fn build_bwrap_args_real_paths_enforces_unshare_ipc_real_paths_symlink_safety_and_mount_order()
    {
        let tmp = TempDir::new().unwrap();
        let real_home = tmp.path().join("home/alice");
        let ws = real_home.join("projects/app");
        let state_dir = real_home.join(".local/state/berth");
        let config_dir = real_home.join(".config/berth");
        let legacy_ags_state = real_home.join(".local/state/ags");
        let legacy_ags_cfg = real_home.join(".config/ags");
        let data_root = tmp.path().join("data");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&legacy_ags_state).unwrap();
        fs::create_dir_all(&legacy_ags_cfg).unwrap();
        fs::create_dir_all(&data_root).unwrap();

        // Real AI dirs: `.claude` and `.codex` exist as real dirs; `.grok` is absent;
        // `.gemini` is a symlink (must NOT be overlaid!); `.claude.json` is a regular file
        // (must be masked with `/dev/null`, NEVER bind-mounted from cage!).
        fs::create_dir_all(real_home.join(".claude")).unwrap();
        fs::create_dir_all(real_home.join(".codex")).unwrap();
        fs::write(real_home.join(".claude.json"), "{}").unwrap();
        #[cfg(unix)]
        {
            let sym_target = tmp.path().join("sym-gemini-target");
            fs::create_dir_all(&sym_target).unwrap();
            std::os::unix::fs::symlink(&sym_target, real_home.join(".gemini")).unwrap();
        }

        let cage = sample_cage();
        let acct = prepare_account_cage_home(&state_dir, Some(301), &cage).unwrap();
        let built = build_bwrap_args_real_paths(&RealPathBwrapArgsSpec {
            real_home: &real_home,
            workspace_dir: &ws,
            workspace_root: Some(&ws),
            is_wsl: false,
            wsl_drives: &BTreeMap::new(),
            wsl_win_profile: None,
            linux_data_roots: std::slice::from_ref(&data_root),
            berth_config_dir: &config_dir,
            berth_state_dir: &state_dir,
            use_dev_userns: false,
            account_home: &acct,
            cage_tz: "America/Chicago",
            bridge_dir: Path::new("/tmp/bridge"),
            bh_exe: Path::new("/usr/local/bin/bh"),
            shim_port: 41001,
            proxy_port: 41002,
            agent: "claude",
            stock_bin: Path::new("/usr/bin/claude"),
            agent_args: &["--version".into()],
            ext_dirs: &[],
            win_bridge_mounts: None,
            tool_broker_mounts: None,
        });

        #[cfg(unix)]
        assert!(
            !built.gemini_overlaid,
            "symlinked `.gemini` must NOT be overlaid"
        );

        let args: Vec<String> = built
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        // Namespaces: must include --unshare-net, --unshare-ipc, --unshare-uts, --unshare-pid.
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.contains(&"--unshare-ipc".to_string()));
        assert!(args.contains(&"--unshare-uts".to_string()));
        assert!(args.contains(&"--unshare-pid".to_string()));
        assert!(!args.contains(&"/home/dev".to_string()));
        assert!(!args.contains(&"--pty-ctty".to_string()));

        let home_str = real_home.to_string_lossy().into_owned();
        let ws_str = ws.to_string_lossy().into_owned();
        let state_str = state_dir.to_string_lossy().into_owned();
        let cfg_str = config_dir.to_string_lossy().into_owned();
        let cage_home_str = acct.home_dir.to_string_lossy().into_owned();
        let data_str = data_root.to_string_lossy().into_owned();

        // Step (a): real home + data root bound.
        let bind_home_idx = args
            .windows(3)
            .position(|w| w == ["--bind", home_str.as_str(), home_str.as_str()])
            .expect("real_home must be bound at real path");
        assert!(
            args.windows(3)
                .any(|w| w == ["--bind", data_str.as_str(), data_str.as_str()])
        );

        // Step (b): `.claude` and `.codex` overlaid; `.grok` (absent) NOT bound; `.gemini` (symlink) NOT bound.
        let cage_claude = acct.home_dir.join(".claude").to_string_lossy().into_owned();
        let host_claude = real_home.join(".claude").to_string_lossy().into_owned();
        let bind_claude_idx = args
            .windows(3)
            .position(|w| w == ["--bind", cage_claude.as_str(), host_claude.as_str()])
            .expect("existing real .claude dir must be overlaid");
        assert!(bind_home_idx < bind_claude_idx);

        let cage_codex = acct.home_dir.join(".codex").to_string_lossy().into_owned();
        let host_codex = real_home.join(".codex").to_string_lossy().into_owned();
        assert!(
            args.windows(3)
                .any(|w| w == ["--bind", cage_codex.as_str(), host_codex.as_str()])
        );
        let host_grok = real_home.join(".grok").to_string_lossy().into_owned();
        assert!(
            !args.iter().any(|a| a == &host_grok),
            "absent .grok must NOT be created or bound"
        );
        assert!(!real_home.join(".grok").exists());
        #[cfg(unix)]
        {
            let host_gemini = real_home.join(".gemini").to_string_lossy().into_owned();
            assert!(
                !args.iter().any(|a| a == &host_gemini),
                "symlinked .gemini must NOT be bound over"
            );
        }

        // `.claude.json` MUST be masked with `--ro-bind /dev/null`, NEVER bind-mounted from cage.
        let host_claude_json = real_home.join(".claude.json").to_string_lossy().into_owned();
        assert!(
            args.windows(3)
                .any(|w| w == ["--ro-bind", "/dev/null", host_claude_json.as_str()]),
            ".claude.json must be masked with /dev/null: {args:?}"
        );
        assert!(
            !args
                .windows(3)
                .any(|w| w[0] == "--bind" && w[2] == host_claude_json),
            ".claude.json must NEVER be file-bind-mounted"
        );

        // Step (c): Berth/AGS config & state dirs masked with `--tmpfs` BEFORE step (d).
        let mask_state_idx = args
            .windows(2)
            .position(|w| w == ["--tmpfs", state_str.as_str()])
            .expect("state_dir must be masked with --tmpfs");
        assert!(args.windows(2).any(|w| w == ["--tmpfs", cfg_str.as_str()]));
        assert!(args.windows(2).any(|w| {
            w == ["--tmpfs", legacy_ags_state.to_str().unwrap()]
        }));
        assert!(args.windows(2).any(|w| {
            w == ["--tmpfs", legacy_ags_cfg.to_str().unwrap()]
        }));

        // Step (d): `<cage_home>` bound at neutral `LINUX_GUEST_CAGE_MOUNT` strictly AFTER masking `<state_dir>`.
        let rebind_cage_idx = args
            .windows(3)
            .position(|w| w == ["--bind", cage_home_str.as_str(), LINUX_GUEST_CAGE_MOUNT])
            .expect("cage_home must be bound at neutral /tmp/.session-home after state_dir mask");
        assert!(
            bind_claude_idx < mask_state_idx && mask_state_idx < rebind_cage_idx,
            "mount order must be: real_home < ai_overlays < state_mask < cage_rebind"
        );

        // Step (e): `--chdir` uses real workspace path.
        assert!(args.windows(2).any(|w| w == ["--chdir", ws_str.as_str()]));
    }

    #[test]
    fn build_bwrap_args_real_paths_wsl2_binds_drives_masks_win_profile_and_never_mounts_wslg() {
        let tmp = TempDir::new().unwrap();
        let real_home = tmp.path().join("root");
        let state_dir = real_home.join(".local/state/berth");
        let config_dir = real_home.join(".config/berth");
        let fake_c = tmp.path().join("mnt/c");
        let win_profile = fake_c.join("Users/Alice");
        let ws = win_profile.join("OneDrive/repo");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(win_profile.join(".claude")).unwrap();
        fs::create_dir_all(win_profile.join(".codex")).unwrap();
        fs::create_dir_all(win_profile.join(".berth")).unwrap();
        fs::write(win_profile.join(".claude.json"), "{}").unwrap();
        // Symlinked `.grok` inside Windows profile must be skipped safely.
        #[cfg(unix)]
        {
            let target = tmp.path().join("win-grok-target");
            fs::create_dir_all(&target).unwrap();
            std::os::unix::fs::symlink(&target, win_profile.join(".grok")).unwrap();
        }

        let mut drives = BTreeMap::new();
        drives.insert('c', fake_c.clone());
        drives.insert('w', PathBuf::from("/mnt/wslg/distro"));

        let cage = sample_cage();
        let acct = prepare_account_cage_home(&state_dir, Some(302), &cage).unwrap();
        let built = build_bwrap_args_real_paths(&RealPathBwrapArgsSpec {
            real_home: &real_home,
            workspace_dir: &ws,
            workspace_root: Some(&ws),
            is_wsl: true,
            wsl_drives: &drives,
            wsl_win_profile: Some(&win_profile),
            linux_data_roots: &[],
            berth_config_dir: &config_dir,
            berth_state_dir: &state_dir,
            use_dev_userns: true,
            account_home: &acct,
            cage_tz: "UTC",
            bridge_dir: Path::new("/tmp/bridge"),
            bh_exe: Path::new("/usr/local/bin/bh"),
            shim_port: 41001,
            proxy_port: 41002,
            agent: "codex",
            stock_bin: Path::new("/usr/bin/codex"),
            agent_args: &[],
            ext_dirs: &[],
            win_bridge_mounts: Some((
                Path::new("/tmp/wb/winbridge.sock"),
                Path::new("/tmp/wb/winbridge.token"),
                Path::new("/tmp/wb/bin"),
            )),
            tool_broker_mounts: None,
        });

        let args: Vec<String> = built
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        assert!(args.contains(&"--unshare-user".to_string()));
        assert!(args.contains(&"--unshare-ipc".to_string()));
        assert!(args.windows(2).any(|w| w == ["--tmpfs", "/mnt"]));
        let c_str = fake_c.to_string_lossy().into_owned();
        assert!(args.windows(3).any(|w| w == ["--bind", c_str.as_str(), c_str.as_str()]));
        assert!(!args.iter().any(|a| a.contains("/mnt/wslg/distro")));
        assert!(!args.iter().any(|a| a.contains("/run/WSL")));
        assert!(args.windows(2).any(|w| w == ["--unsetenv", "WSL_INTEROP"]));

        // Existing non-symlink Windows profile AI & Berth entries are masked.
        for dir_entry in [".claude", ".codex", ".berth"] {
            let p = win_profile.join(dir_entry).to_string_lossy().into_owned();
            assert!(
                args.windows(2).any(|w| w == ["--tmpfs", p.as_str()]),
                "missing WSL win_profile dir mask for {p}"
            );
        }
        let win_cj = win_profile.join(".claude.json").to_string_lossy().into_owned();
        assert!(
            args.windows(3)
                .any(|w| w == ["--ro-bind", "/dev/null", win_cj.as_str()])
        );
        #[cfg(unix)]
        {
            let win_grok = win_profile.join(".grok").to_string_lossy().into_owned();
            assert!(
                !args.iter().any(|a| a == &win_grok),
                "symlinked win_profile .grok must NOT be masked over"
            );
        }

        // WSL2 win_bridge mounts preserved.
        assert!(args.windows(3).any(|w| {
            w == [
                "--bind",
                "/tmp/wb/winbridge.sock",
                crate::win_bridge::GUEST_WINBRIDGE_SOCK,
            ]
        }));
        assert!(args.windows(3).any(|w| {
            w == [
                "--ro-bind",
                "/tmp/wb/winbridge.token",
                crate::win_bridge::GUEST_WINBRIDGE_TOKEN_FILE,
            ]
        }));
        assert!(args.windows(3).any(|w| {
            w == [
                "--ro-bind",
                "/tmp/wb/bin",
                crate::win_bridge::GUEST_WINBRIDGE_BIN_DIR,
            ]
        }));
    }

    #[test]
    fn build_linux_sandbox_env_uses_real_paths_and_handles_agy_home_fallback() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let real_home = PathBuf::from("/home/alice");
        let ws = PathBuf::from("/home/alice/code/proj");
        let state_dir = tmp.path().join("state");
        let config_dir = tmp.path().join("config");
        let acct = prepare_account_cage_home(&state_dir, Some(401), &cage).unwrap();

        let host_vars = vec![
            (
                "PATH".into(),
                format!(
                    "/home/alice/.local/bin:{}/bin:/usr/bin:/mnt/c/Windows/System32",
                    state_dir.display()
                ),
            ),
            ("CARGO_HOME".into(), "/home/alice/.cargo".into()),
            ("SSH_AUTH_SOCK".into(), "/tmp/secret-ssh.sock".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "top-secret".into()),
        ];

        // Claude keeps HOME = real_home, PWD = real workspace; non-overlaid AI dirs use neutral LINUX_GUEST_CAGE_MOUNT.
        let no_overlays: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        let spec_claude = sample_launch_spec(
            "claude",
            real_home.clone(),
            ws.clone(),
            state_dir.clone(),
            config_dir.clone(),
            acct.clone(),
            cage.clone(),
            PathBuf::from("/home/alice/.local/bin/claude"),
        );
        let env_claude: BTreeMap<String, String> = build_linux_sandbox_env(
            &spec_claude,
            &no_overlays,
            "http://bh:tok@127.0.0.1:41002",
            "socks5h://bh:tok@127.0.0.1:41002",
            &host_vars,
            &["/run/berth/bin"],
        )
        .into_iter()
        .collect();

        assert_eq!(env_claude.get("HOME").unwrap(), "/home/alice");
        assert_eq!(env_claude.get("PWD").unwrap(), "/home/alice/code/proj");
        assert_eq!(
            env_claude.get("CLAUDE_CONFIG_DIR").unwrap(),
            &format!("{LINUX_GUEST_CAGE_MOUNT}/.claude")
        );
        assert_eq!(
            env_claude.get("CODEX_HOME").unwrap(),
            &format!("{LINUX_GUEST_CAGE_MOUNT}/.codex")
        );
        assert_eq!(
            env_claude.get("GEMINI_CLI_HOME").unwrap(),
            LINUX_GUEST_CAGE_MOUNT
        );
        assert_eq!(
            env_claude.get("GEMINI_HOME").unwrap(),
            &format!("{LINUX_GUEST_CAGE_MOUNT}/.gemini")
        );
        assert_eq!(
            env_claude.get("GROK_HOME").unwrap(),
            &format!("{LINUX_GUEST_CAGE_MOUNT}/.grok")
        );
        assert_eq!(env_claude.get("CARGO_HOME").unwrap(), "/home/alice/.cargo");
        assert_eq!(env_claude.get("TZ").unwrap(), "America/Chicago");
        assert_eq!(env_claude.get("LANG").unwrap(), "en_US.UTF-8");
        assert_eq!(env_claude.get("LC_ALL").unwrap(), "en_US.UTF-8");
        let path_val = env_claude.get("PATH").unwrap();
        assert!(path_val.contains("/home/alice/.local/bin"));
        assert!(path_val.contains("/run/berth/bin"));
        assert!(!path_val.contains(&state_dir.to_string_lossy().into_owned()));
        assert!(!path_val.contains("/mnt/c/Windows"));
        assert!(!env_claude.contains_key("SSH_AUTH_SOCK"));
        assert!(!env_claude.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!env_claude.contains_key("DROP_ME"));
        assert!(!env_claude.contains_key("AGS_BERTH_CAGE_TZ"));

        // `agy`: when `.gemini` is NOT overlaid, HOME falls back to `LINUX_GUEST_CAGE_MOUNT`; when overlaid, HOME = `<real_home>` and GEMINI_HOME = `<real_home>/.gemini`.
        let spec_agy = sample_launch_spec(
            "agy",
            real_home,
            ws,
            state_dir,
            config_dir,
            acct.clone(),
            cage,
            PathBuf::from("/usr/local/bin/agy"),
        );
        let env_agy_not_overlaid: BTreeMap<String, String> = build_linux_sandbox_env(
            &spec_agy,
            &no_overlays,
            "http://bh:tok@127.0.0.1:41002",
            "socks5h://bh:tok@127.0.0.1:41002",
            &host_vars,
            &[],
        )
        .into_iter()
        .collect();
        assert_eq!(
            env_agy_not_overlaid.get("HOME").unwrap(),
            LINUX_GUEST_CAGE_MOUNT
        );

        let mut gemini_overlay = std::collections::BTreeSet::new();
        gemini_overlay.insert(".gemini");
        let env_agy_overlaid: BTreeMap<String, String> = build_linux_sandbox_env(
            &spec_agy,
            &gemini_overlay,
            "http://bh:tok@127.0.0.1:41002",
            "socks5h://bh:tok@127.0.0.1:41002",
            &host_vars,
            &[],
        )
        .into_iter()
        .collect();
        assert_eq!(env_agy_overlaid.get("HOME").unwrap(), "/home/alice");
        assert_eq!(
            env_agy_overlaid.get("GEMINI_HOME").unwrap(),
            "/home/alice/.gemini"
        );
    }

    #[test]
    fn macos_seatbelt_spec_and_env_use_unified_account_cage_and_real_paths() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let real_home = PathBuf::from("/Users/alice");
        let ws = PathBuf::from("/Users/alice/code/proj");
        let state_dir = tmp.path().join("state");
        let config_dir = tmp.path().join("config");
        let acct = prepare_account_cage_home(&state_dir, Some(401), &cage).unwrap();

        let spec = sample_launch_spec(
            "claude",
            real_home.clone(),
            ws.clone(),
            state_dir.clone(),
            config_dir.clone(),
            acct.clone(),
            cage.clone(),
            PathBuf::from("/Users/alice/.local/bin/claude"),
        );

        let sb_spec = build_macos_seatbelt_spec(&spec, 41001, 41002);
        assert_eq!(sb_spec.real_home, real_home);
        assert_eq!(sb_spec.account_cage_dir, acct.home_dir);
        assert_eq!(sb_spec.berth_config_dir, config_dir);
        assert_eq!(sb_spec.berth_state_dir, state_dir);
        assert_eq!(sb_spec.shim_port, 41001);
        assert_eq!(sb_spec.proxy_port, 41002);
        assert!(sb_spec.deny_security_server);

        let sbpl = crate::macos_seatbelt::build_seatbelt_profile(&sb_spec).unwrap();
        assert!(sbpl.contains("com.apple.SecurityServer"));
        assert!(sbpl.contains("(deny file-read* file-write* (subpath \"/Users/alice/.claude\"))"));
        assert!(sbpl.contains(&format!(
            "(allow file-read* file-write* (subpath \"{}\"))",
            acct.home_dir.display()
        )));

        let mac_host_vars = vec![
            (
                "PATH".into(),
                format!(
                    "/Users/alice/.local/bin:{}/bin:/opt/homebrew/bin:/usr/bin:/bin",
                    state_dir.display()
                ),
            ),
            ("CARGO_HOME".into(), "/Users/alice/.cargo".into()),
            ("USER".into(), "alice".into()),
            ("SSH_AUTH_SOCK".into(), "/tmp/secret-ssh.sock".into()),
            ("OPENAI_API_KEY".into(), "sk-leak".into()),
        ];
        let (env_set, env_remove) = build_macos_seatbelt_env(
            &spec,
            "http://bh:tok@127.0.0.1:41002",
            "socks5h://bh:tok@127.0.0.1:41002",
            &mac_host_vars,
        );
        let env_map: BTreeMap<String, String> = env_set.into_iter().collect();

        assert!(env_remove.contains(&"SSH_AUTH_SOCK".to_string()));
        assert!(env_remove.contains(&"OPENAI_API_KEY".to_string()));
        assert!(env_remove.contains(&"DROP_ME".to_string()));
        assert_eq!(env_map.get("HOME").unwrap(), "/Users/alice");
        assert_eq!(env_map.get("PWD").unwrap(), "/Users/alice/code/proj");
        assert_eq!(
            env_map.get("CLAUDE_CONFIG_DIR").unwrap(),
            &acct.home_dir.join(".claude").to_string_lossy().into_owned()
        );
        assert_eq!(
            env_map.get("CODEX_HOME").unwrap(),
            &acct.home_dir.join(".codex").to_string_lossy().into_owned()
        );
        assert_eq!(
            env_map.get("GEMINI_CLI_HOME").unwrap(),
            &acct.home_dir.to_string_lossy().into_owned()
        );
        assert_eq!(
            env_map.get("GEMINI_HOME").unwrap(),
            &acct.home_dir.join(".gemini").to_string_lossy().into_owned()
        );
        assert_eq!(
            env_map.get("GROK_HOME").unwrap(),
            &acct.home_dir.join(".grok").to_string_lossy().into_owned()
        );
        assert_eq!(
            env_map.get("TMPDIR").unwrap(),
            &acct.home_dir.join("tmp").to_string_lossy().into_owned()
        );
        assert_eq!(env_map.get("TZ").unwrap(), "America/Chicago");
        assert_eq!(env_map.get("LANG").unwrap(), "en_US.UTF-8");
        assert_eq!(env_map.get("LC_ALL").unwrap(), "en_US.UTF-8");
        assert_eq!(env_map.get("CARGO_HOME").unwrap(), "/Users/alice/.cargo");
        assert!(env_map.get("PATH").unwrap().contains("/Users/alice/.local/bin"));
        assert!(
            !env_map
                .get("PATH")
                .unwrap()
                .contains(&state_dir.to_string_lossy().into_owned())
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

        // `agy` on macOS sets HOME = acct_cage so `.gemini/antigravity-cli` lands inside the cage.
        let mut agy_spec = spec;
        agy_spec.agent = "agy".into();
        let (agy_env_set, _) = build_macos_seatbelt_env(
            &agy_spec,
            "http://bh:tok@127.0.0.1:41002",
            "socks5h://bh:tok@127.0.0.1:41002",
            &mac_host_vars,
        );
        let agy_env_map: BTreeMap<String, String> = agy_env_set.into_iter().collect();
        assert_eq!(
            agy_env_map.get("HOME").unwrap(),
            &acct.home_dir.to_string_lossy().into_owned()
        );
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

        assert!(validate_sandbox_workspace_with_config(&home, &state, Some(&config)).is_ok());
        assert!(validate_sandbox_workspace_with_config(tmp.path(), &state, Some(&config)).is_ok());
        assert!(validate_sandbox_workspace_with_config(&project, &state, Some(&config)).is_ok());
        assert!(
            validate_sandbox_workspace_with_config(&sibling_state, &state, Some(&config)).is_ok()
        );
        assert!(validate_sandbox_workspace(&home, &home, &state).is_ok());
        assert!(validate_sandbox_workspace(&project, &home, &state).is_ok());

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

        assert!(
            validate_sandbox_workspace_with_config(&home.join("missing"), &state, Some(&config))
                .is_err()
        );
        assert!(
            validate_sandbox_workspace_with_config(&regular_file, &state, Some(&config)).is_err()
        );
    }

    #[test]
    fn claude_and_codex_sandbox_configs_enforce_pinned_dir_fd_and_trust() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let acct = prepare_account_cage_home(tmp.path(), Some(88), &cage).unwrap();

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

        // Non-VM host path must NOT create /workspace or /mnt/ext grants.
        let acct_sb = prepare_account_cage_home(tmp.path(), Some(89), &cage).unwrap();
        write_claude_sandbox_config(&acct_sb, Path::new("/Users/alice/repo")).unwrap();
        assert!(!acct_sb.home_dir.join(".claude/settings.json").exists());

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

            let acct_sym_dir = prepare_account_cage_home(tmp.path(), Some(92), &cage).unwrap();
            let outside_dir = tmp.path().join("outside-claude-dir");
            fs::create_dir_all(&outside_dir).unwrap();
            let _ = fs::remove_dir_all(acct_sym_dir.home_dir.join(".claude"));
            std::os::unix::fs::symlink(&outside_dir, acct_sym_dir.home_dir.join(".claude")).unwrap();
            assert!(write_claude_sandbox_config(&acct_sym_dir, Path::new("/workspace")).is_err());
            assert!(!outside_dir.join(".claude.json").exists());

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
            let t0 = Instant::now();
            assert!(write_claude_sandbox_config(&acct_fifo, Path::new("/workspace")).is_err());
            assert!(t0.elapsed() < Duration::from_secs(2));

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

            let pub_anchor = tmp.path().join("pub-anchor");
            fs::create_dir_all(&pub_anchor).unwrap();
            assert!(
                publish_new_file_atomically_under_cage_dir(
                    &pub_anchor,
                    &[".codex"],
                    "goals_1.sqlite",
                    b"COMPLETE_DB"
                )
                .unwrap()
            );
            assert_eq!(
                fs::read(pub_anchor.join(".codex/goals_1.sqlite")).unwrap(),
                b"COMPLETE_DB"
            );
            assert!(
                !publish_new_file_atomically_under_cage_dir(
                    &pub_anchor,
                    &[".codex"],
                    "goals_1.sqlite",
                    b"SHOULD_NOT_REPLACE"
                )
                .unwrap()
            );
            assert_eq!(
                fs::read(pub_anchor.join(".codex/goals_1.sqlite")).unwrap(),
                b"COMPLETE_DB"
            );
        }

        let acct_bad = prepare_account_cage_home(tmp.path(), Some(91), &cage).unwrap();
        let bad_cd = acct_bad.home_dir.join(".claude");
        fs::create_dir_all(&bad_cd).unwrap();
        fs::write(bad_cd.join("settings.json"), "{not-valid-json").unwrap();
        assert!(write_claude_sandbox_config(&acct_bad, Path::new("/workspace")).is_err());
        assert_eq!(
            fs::read_to_string(bad_cd.join("settings.json")).unwrap(),
            "{not-valid-json"
        );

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
                Path::new("/home/alice/proj"),
                Path::new("/home/alice"),
                Path::new("/home/alice/proj"),
            ],
        )
        .unwrap();
        let toml_str = fs::read_to_string(&cfg_path).unwrap();
        assert_eq!(toml_str.matches("[projects.\"/home/alice/proj\"]").count(), 1);
        assert_eq!(toml_str.matches("[projects.\"/home/alice\"]").count(), 1);
        let parsed: toml::Table = toml::from_str(&toml_str).unwrap();
        assert_eq!(
            parsed
                .get("cli_auth_credentials_store")
                .and_then(|v| v.as_str()),
            Some("file"),
        );
        assert_eq!(
            parsed
                .get("analytics")
                .and_then(|v| v.get("enabled"))
                .and_then(|v| v.as_bool()),
            Some(false),
        );
        assert_eq!(
            parsed
                .get("otel")
                .and_then(|v| v.get("exporter"))
                .and_then(|v| v.as_str()),
            Some("none"),
        );

        #[cfg(unix)]
        {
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
                    &[Path::new("/home/alice")],
                )
                .is_err()
            );
            assert!(!outside.join("config.toml").exists());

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
                &[Path::new("/home/alice")],
            )
            .unwrap();
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep = true\n");
            assert!(
                !fs::symlink_metadata(cd.join("config.toml"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );

            let acct_codex_fifo = prepare_account_cage_home(tmp.path(), Some(96), &cage).unwrap();
            let fcd = acct_codex_fifo.home_dir.join(".codex");
            fs::create_dir_all(&fcd).unwrap();
            let fifo_toml = fcd.join("config.toml");
            assert!(
                Command::new("mkfifo")
                    .arg(&fifo_toml)
                    .status()
                    .unwrap()
                    .success()
            );
            let t0 = Instant::now();
            assert!(
                write_codex_sandbox_config_dirs(
                    &acct_codex_fifo,
                    &cage,
                    "http://127.0.0.1:41001",
                    "http://bh:tok@127.0.0.1:41002",
                    "socks5h://bh:tok@127.0.0.1:41002",
                    &[Path::new("/home/alice")],
                )
                .is_err()
            );
            assert!(t0.elapsed() < Duration::from_secs(2));
        }

        assert!(crate::berth::CLAUDE_PRIVACY_ENV_VARS.contains(&("DISABLE_ERROR_REPORTING", "1")));
        assert!(crate::berth::CLAUDE_PRIVACY_ENV_VARS.contains(&("DISABLE_TELEMETRY", "1")));
        assert!(crate::berth::CLAUDE_PRIVACY_ENV_VARS.contains(&(
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
            "1"
        )));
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
            .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string())))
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
    fn linux_bwrap_live_real_path_sandbox_enforces_overlays_masks_and_zero_egress() {
        let probe = probe_sandbox_backend();
        assert_eq!(probe.backend, "linux-bwrap");
        if !probe.available {
            return;
        }

        let tmp = TempDir::new().unwrap();
        let real_home = tmp.path().join("real_home");
        let ws = real_home.join("repo");
        let state_dir = real_home.join(".local/state/berth");
        let config_dir = real_home.join(".config/berth");
        let bridge = tmp.path().join("bridge");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(real_home.join(".claude")).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&bridge).unwrap();

        fs::write(real_home.join("hello.txt"), "host-visible").unwrap();
        fs::write(real_home.join(".claude/host-secret.txt"), "HOST_CLAUDE_HIDDEN").unwrap();
        fs::write(real_home.join(".claude.json"), "{\"host\":true}").unwrap();
        fs::write(state_dir.join("secret.db"), "BERTH_STATE_HIDDEN").unwrap();
        fs::write(config_dir.join("config.toml"), "BERTH_CONFIG_HIDDEN").unwrap();

        let cage = sample_cage();
        let acct = prepare_account_cage_home(&state_dir, Some(501), &cage).unwrap();
        fs::write(acct.home_dir.join(".claude/cage-marker.txt"), "CAGE_VISIBLE").unwrap();

        let built = build_bwrap_args_real_paths(&RealPathBwrapArgsSpec {
            real_home: &real_home,
            workspace_dir: &ws,
            workspace_root: Some(&ws),
            is_wsl: false,
            wsl_drives: &BTreeMap::new(),
            wsl_win_profile: None,
            linux_data_roots: &[],
            berth_config_dir: &config_dir,
            berth_state_dir: &state_dir,
            use_dev_userns: false,
            account_home: &acct,
            cage_tz: "America/Chicago",
            bridge_dir: &bridge,
            bh_exe: Path::new("/bin/true"),
            shim_port: 41001,
            proxy_port: 41002,
            agent: "claude",
            stock_bin: Path::new("/bin/sh"),
            agent_args: &[],
            ext_dirs: &[],
            win_bridge_mounts: None,
            tool_broker_mounts: None,
        });

        // Strip trampoline tail after `--` and run a direct verification script inside bwrap.
        let sep_idx = built.args.iter().position(|a| a == "--").unwrap();
        let mut bwrap_args = built.args[..sep_idx].to_vec();
        let script = format!(
            "set -e; \
             [ \"$(pwd)\" = '{ws}' ]; \
             [ \"$(cat '{home}/hello.txt')\" = 'host-visible' ]; \
             [ \"$(cat '{home}/.claude/cage-marker.txt')\" = 'CAGE_VISIBLE' ]; \
             [ ! -e '{home}/.claude/host-secret.txt' ]; \
             [ ! -s '{home}/.claude.json' ]; \
             [ ! -e '{state}/secret.db' ]; \
             [ ! -e '{cage}/.claude/cage-marker.txt' ]; \
             [ ! -e '{cfg}/config.toml' ]; \
             [ \"$(cat '{guest_cage}/.claude/cage-marker.txt')\" = 'CAGE_VISIBLE' ]; \
             [ \"$(cat /etc/machine-id)\" = '{mid}' ]; \
             echo from-guest > '{home}/.claude/written-from-guest.txt'; \
             echo ws-ok > '{ws}/written.txt'; \
             if python3 -c \"import socket; s=socket.socket(); s.settimeout(1); s.connect(('1.1.1.1', 443))\" 2>/dev/null; then exit 99; fi",
            ws = ws.display(),
            home = real_home.display(),
            state = state_dir.display(),
            cfg = config_dir.display(),
            cage = acct.home_dir.display(),
            guest_cage = LINUX_GUEST_CAGE_MOUNT,
            mid = acct.machine_id,
        );
        bwrap_args.extend([
            "--".into(),
            "sh".into(),
            "-c".into(),
            script.into(),
        ]);

        let bwrap = which::which("bwrap").unwrap();
        let st = Command::new(bwrap).args(&bwrap_args).status().unwrap();
        assert!(st.success(), "live Route A bwrap verification failed: {st}");
        assert_eq!(
            fs::read_to_string(acct.home_dir.join(".claude/written-from-guest.txt"))
                .unwrap()
                .trim(),
            "from-guest"
        );
        assert!(!real_home.join(".claude/written-from-guest.txt").exists());
        assert_eq!(fs::read_to_string(ws.join("written.txt")).unwrap().trim(), "ws-ok");
    }

    #[test]
    fn status_env_passes_through_linux_and_macos_sandboxes_while_scrubbing_other_berth_vars() {
        let tmp = TempDir::new().unwrap();
        let cage = sample_cage();
        let real_home = PathBuf::from("/home/alice");
        let ws = PathBuf::from("/home/alice/code/proj");
        let state_dir = tmp.path().join("state");
        let config_dir = tmp.path().join("config");
        let acct = prepare_account_cage_home(&state_dir, Some(409), &cage).unwrap();

        let mut spec = sample_launch_spec(
            "claude",
            real_home,
            ws,
            state_dir,
            config_dir,
            acct,
            cage,
            PathBuf::from("/usr/bin/claude"),
        );
        spec.launch_env.set_env.insert(
            "BERTH_STATUS_URL".into(),
            "http://127.0.0.1:41001/.berth/status".into(),
        );
        spec.launch_env
            .set_env
            .insert("BERTH_STATUS_TOKEN".into(), "ags-shim-secret".into());
        spec.launch_env
            .set_env
            .insert("BERTH_INTERNAL_LEAK".into(), "must-strip".into());

        let host_vars = vec![
            ("BERTH_STATUS_TOKEN".into(), "host-old-token".into()),
            ("BERTH_API_KEY".into(), "host-api-key".into()),
        ];

        let linux_env: BTreeMap<String, String> = build_linux_sandbox_env(
            &spec,
            &std::collections::BTreeSet::new(),
            "http://bh:tok@127.0.0.1:41002",
            "socks5h://bh:tok@127.0.0.1:41002",
            &host_vars,
            &[],
        )
        .into_iter()
        .collect();
        assert_eq!(
            linux_env.get("BERTH_STATUS_URL").unwrap(),
            "http://127.0.0.1:41001/.berth/status"
        );
        assert_eq!(
            linux_env.get("BERTH_STATUS_TOKEN").unwrap(),
            "ags-shim-secret"
        );
        assert!(!linux_env.contains_key("BERTH_INTERNAL_LEAK"));
        assert!(!linux_env.contains_key("BERTH_API_KEY"));

        let (mac_set, _) = build_macos_seatbelt_env(
            &spec,
            "http://bh:tok@127.0.0.1:41002",
            "socks5h://bh:tok@127.0.0.1:41002",
            &host_vars,
        );
        let mac_env: BTreeMap<String, String> = mac_set.into_iter().collect();
        assert_eq!(
            mac_env.get("BERTH_STATUS_URL").unwrap(),
            "http://127.0.0.1:41001/.berth/status"
        );
        assert_eq!(
            mac_env.get("BERTH_STATUS_TOKEN").unwrap(),
            "ags-shim-secret"
        );
        assert!(!mac_env.contains_key("BERTH_INTERNAL_LEAK"));
        assert!(!mac_env.contains_key("BERTH_API_KEY"));
    }

    #[cfg(unix)]
    #[test]
    fn four_client_sandbox_configs_inherit_statusline_and_strip_host_credentials() {
        let tmp = TempDir::new().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("workspace");
        fs::create_dir_all(host_home.join(".claude")).unwrap();
        fs::create_dir_all(host_home.join(".codex")).unwrap();
        fs::create_dir_all(host_home.join(".gemini/antigravity-cli")).unwrap();
        fs::create_dir_all(host_home.join(".grok")).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let cage = sample_cage();
        let acct = prepare_account_cage_home(&state_dir, Some(777), &cage).unwrap();

        // 1. Claude host settings with safe UI fields + forbidden secret/env/apiKeyHelper fields.
        fs::write(
            host_home.join(".claude/settings.json"),
            r#"{
                "statusLine": {"type": "command", "command": "python3 ~/.claude/hooks/statusline.py"},
                "theme": "dark-daltonized",
                "model": "claude-opus-4-6",
                "modelSettings": {"effort": "high"},
                "skipDangerousModePermissionPrompt": true,
                "claudeMdExcludes": ["vendor/**"],
                "switchModelsOnFlag": true,
                "enabledPlugins": {"my-plugin": true},
                "extraKnownMarketplaces": {"local": {"source": "directory"}},
                "pluginConfigs": {"my-plugin": {"x": 1}},
                "hooks": {"PreToolUse": [{"matcher": "Bash"}]},
                "env": {"ANTHROPIC_AUTH_TOKEN": "host-secret-must-not-copy"},
                "apiKeyHelper": "/usr/bin/cat /etc/secret",
                "permissions": {"allow": ["Bash(*)"]}
            }"#,
        )
        .unwrap();
        // Pre-seed cage model to confirm `model` is inherited ONLY if not already set.
        fs::write(
            acct.home_dir.join(".claude/settings.json"),
            r#"{"model": "cage-pinned-model"}"#,
        )
        .unwrap();
        write_claude_sandbox_config_with_host(
            &acct,
            &host_home,
            &ws,
            &[&host_home],
            &[ws.to_string_lossy().into_owned()],
        )
        .unwrap();
        let claude_settings: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(acct.home_dir.join(".claude/settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            claude_settings["statusLine"]["command"],
            "python3 ~/.claude/hooks/statusline.py"
        );
        assert_eq!(claude_settings["theme"], "dark-daltonized");
        assert_eq!(claude_settings["model"], "cage-pinned-model");
        assert_eq!(claude_settings["modelSettings"]["effort"], "high");
        assert_eq!(claude_settings["skipDangerousModePermissionPrompt"], true);
        assert_eq!(claude_settings["enabledPlugins"]["my-plugin"], true);
        assert!(claude_settings.get("hooks").is_some());
        assert!(claude_settings.get("env").is_none());
        assert!(claude_settings.get("apiKeyHelper").is_none());
        assert!(claude_settings["permissions"].get("allow").is_none());
        assert!(
            claude_settings["permissions"]["additionalDirectories"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(ws.to_str().unwrap()))
        );

        // 2. Codex host config.toml with status_line_provider + referenced stdio MCP server + unrelated secret MCP server.
        let valid_mcp_cwd = host_home.join(".local/share/statusline-mcp");
        fs::create_dir_all(&valid_mcp_cwd).unwrap();
        fs::write(
            host_home.join(".codex/config.toml"),
            format!(
                r#"
model_provider = "openai"
openai_base_url = "https://host-leak.example/v1"
model_instructions_file = "relative/missing.md"

[tui]
status_line_provider = {{ server = "usage-statusline", interval_ms = 5000 }}

[mcp_servers.usage-statusline]
command = "python3"
args = ["/home/alice/.local/bin/codex_statusline_mcp.py"]
cwd = "{}"
startup_timeout_sec = 10
env = {{ PYTHONUNBUFFERED = "1", OPENAI_API_KEY = "sk-must-drop", BERTH_STATUS_TOKEN = "host-tok-must-drop" }}
env_vars = ["TERM", "OPENAI_API_KEY", "CUSTOM_SL_FLAG"]

[mcp_servers.secret-db]
command = "secret-mcp"
env = {{ DB_PASSWORD = "top-secret" }}
"#,
                valid_mcp_cwd.display()
            ),
        )
        .unwrap();
        let codex_cfg_path = write_codex_sandbox_config_with_host(
            &acct,
            &host_home,
            &cage,
            "http://127.0.0.1:41234",
            "http://bh:ptok@127.0.0.1:41235",
            "socks5h://bh:ptok@127.0.0.1:41235",
            &[&ws],
        )
        .unwrap();
        let codex_raw = fs::read_to_string(&codex_cfg_path).unwrap();
        assert!(
            !codex_raw.contains("ags-shim-"),
            "ephemeral status token must NEVER be persisted into Codex config.toml"
        );
        let codex_doc: toml::Table = toml::from_str(&codex_raw).unwrap();
        assert_eq!(
            codex_doc.get("model_provider").and_then(|v| v.as_str()),
            Some("berth")
        );
        assert!(codex_doc.get("openai_base_url").is_none());
        assert!(codex_doc.get("model_instructions_file").is_none());
        assert_eq!(
            codex_doc["features"]["tui_extensions_statusline"].as_bool(),
            Some(true)
        );
        assert_eq!(
            codex_doc["tui"]["status_line_provider"]["server"].as_str(),
            Some("usage-statusline")
        );
        let srv = codex_doc["mcp_servers"]["usage-statusline"]
            .as_table()
            .unwrap();
        assert_eq!(srv["command"].as_str(), Some("python3"));
        assert_eq!(srv["startup_timeout_sec"].as_integer(), Some(10));
        assert_eq!(
            srv["cwd"].as_str(),
            Some(
                normalize_lexical(&fs::canonicalize(&valid_mcp_cwd).unwrap())
                    .to_string_lossy()
                    .as_ref()
            )
        );
        let srv_env = srv["env"].as_table().unwrap();
        assert_eq!(srv_env["PYTHONUNBUFFERED"].as_str(), Some("1"));
        assert!(!srv_env.contains_key("OPENAI_API_KEY"));
        assert!(!srv_env.contains_key("BERTH_STATUS_URL"));
        assert!(!srv_env.contains_key("BERTH_STATUS_TOKEN"));
        let env_vars: Vec<&str> = srv["env_vars"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            env_vars,
            vec!["TERM", "CUSTOM_SL_FLAG", "BERTH_STATUS_URL", "BERTH_STATUS_TOKEN"]
        );
        assert!(
            !codex_doc["mcp_servers"]
                .as_table()
                .unwrap()
                .contains_key("secret-db")
        );

        // 3. Antigravity host settings.json
        fs::write(
            host_home.join(".gemini/antigravity-cli/settings.json"),
            r#"{
                "statusLine": {"command": "python3 ~/.local/bin/agy_status.py"},
                "colorScheme": "dark",
                "model": "gemini-3-pro",
                "trustedWorkspaces": ["/existing/repo"],
                "oauthToken": "must-not-copy"
            }"#,
        )
        .unwrap();
        let agy_cfg = write_agy_sandbox_config(&acct, &host_home, &ws).unwrap();
        let agy_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(agy_cfg).unwrap()).unwrap();
        assert_eq!(
            agy_json["statusLine"]["command"],
            "python3 ~/.local/bin/agy_status.py"
        );
        assert_eq!(agy_json["colorScheme"], "dark");
        assert_eq!(agy_json["model"], "gemini-3-pro");
        assert!(agy_json.get("oauthToken").is_none());
        let tw: Vec<&str> = agy_json["trustedWorkspaces"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(tw.contains(&"/existing/repo"));
        assert!(tw.contains(&ws.to_str().unwrap()));

        // 4. Grok host config.toml
        fs::write(
            acct.home_dir.join(".grok/config.toml"),
            "existing_cage_opt = true\n",
        )
        .unwrap();
        fs::write(
            host_home.join(".grok/config.toml"),
            r#"
api_key = "xai-must-not-copy"

[ui.status_line]
command = "python3 ~/.local/bin/grok_status.py"
refresh_ms = 2000
"#,
        )
        .unwrap();
        let grok_cfg = write_grok_sandbox_config(&acct, &host_home).unwrap();
        let grok_doc: toml::Table =
            toml::from_str(&fs::read_to_string(grok_cfg).unwrap()).unwrap();
        assert_eq!(grok_doc["existing_cage_opt"].as_bool(), Some(true));
        assert!(grok_doc.get("api_key").is_none());
        assert_eq!(
            grok_doc["ui"]["status_line"]["command"].as_str(),
            Some("python3 ~/.local/bin/grok_status.py")
        );

        // Symlink escape on host config must be ignored safely.
        let outside_secret = tmp.path().join("outside-secret.json");
        fs::write(&outside_secret, r#"{"statusLine":{"command":"evil"}}"#).unwrap();
        let acct_esc = prepare_account_cage_home(&state_dir, Some(778), &cage).unwrap();
        let host_esc = tmp.path().join("host-esc");
        fs::create_dir_all(host_esc.join(".gemini/antigravity-cli")).unwrap();
        std::os::unix::fs::symlink(
            &outside_secret,
            host_esc.join(".gemini/antigravity-cli/settings.json"),
        )
        .unwrap();
        let esc_cfg = write_agy_sandbox_config(&acct_esc, &host_esc, &ws).unwrap();
        let esc_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(esc_cfg).unwrap()).unwrap();
        assert!(esc_json.get("statusLine").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn bwrap_ro_binds_shared_workflow_assets_and_rejects_credential_or_berth_symlink_escapes() {
        let tmp = TempDir::new().unwrap();
        let real_home = tmp.path().join("home/alice");
        let ws = real_home.join("work/repo");
        let state_dir = real_home.join(".local/state/berth");
        let config_dir = real_home.join(".config/berth");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(real_home.join(".claude/skills/demo")).unwrap();
        fs::create_dir_all(real_home.join(".codex/rules")).unwrap();
        fs::create_dir_all(real_home.join(".gemini/config/rules")).unwrap();
        fs::create_dir_all(real_home.join(".gemini/antigravity-cli")).unwrap();
        fs::create_dir_all(real_home.join(".grok/skills")).unwrap();

        fs::write(real_home.join(".claude/CLAUDE.md"), "# host claude md").unwrap();
        fs::write(real_home.join(".claude/skills/demo/SKILL.md"), "skill").unwrap();
        fs::write(real_home.join(".claude/.credentials.json"), "SECRET").unwrap();
        fs::write(real_home.join(".codex/AGENTS.md"), "# host agents md").unwrap();
        fs::write(real_home.join(".codex/auth.json"), "SECRET").unwrap();
        fs::write(real_home.join(".gemini/GEMINI.md"), "# host gemini md").unwrap();
        fs::write(
            real_home.join(".gemini/config/rules/global.md"),
            "# global rule",
        )
        .unwrap();
        // Valid symlink: ~/.gemini/antigravity-cli/rules -> ~/.gemini/config/rules
        std::os::unix::fs::symlink(
            real_home.join(".gemini/config/rules"),
            real_home.join(".gemini/antigravity-cli/rules"),
        )
        .unwrap();
        // Forbidden symlinks that MUST be rejected:
        // 1. `.claude/agents` -> hidden Berth state_dir
        std::os::unix::fs::symlink(&state_dir, real_home.join(".claude/agents")).unwrap();
        // 2. `.claude/hooks` -> real_home (would expose everything including hidden dirs!)
        std::os::unix::fs::symlink(&real_home, real_home.join(".claude/hooks")).unwrap();
        // 3. `.codex/skills` -> `.codex` root (would expose auth.json!)
        std::os::unix::fs::symlink(real_home.join(".codex"), real_home.join(".codex/skills"))
            .unwrap();
        // 4. `.grok/rules` -> `.claude/.credentials.json`
        std::os::unix::fs::symlink(
            real_home.join(".claude/.credentials.json"),
            real_home.join(".grok/rules"),
        )
        .unwrap();

        let cage = sample_cage();
        let acct = prepare_account_cage_home(&state_dir, Some(601), &cage).unwrap();
        let built = build_bwrap_args_real_paths(&RealPathBwrapArgsSpec {
            real_home: &real_home,
            workspace_dir: &ws,
            workspace_root: Some(&ws),
            is_wsl: false,
            wsl_drives: &BTreeMap::new(),
            wsl_win_profile: None,
            linux_data_roots: &[],
            berth_config_dir: &config_dir,
            berth_state_dir: &state_dir,
            use_dev_userns: false,
            account_home: &acct,
            cage_tz: "UTC",
            bridge_dir: Path::new("/tmp/bridge"),
            bh_exe: Path::new("/bin/true"),
            shim_port: 41001,
            proxy_port: 41002,
            agent: "claude",
            stock_bin: Path::new("/bin/sh"),
            agent_args: &[],
            ext_dirs: &[],
            win_bridge_mounts: None,
            tool_broker_mounts: None,
        });
        let args: Vec<String> = built
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        let has_ro_bind = |src: &Path, dst: &Path| {
            let s = src.to_string_lossy().into_owned();
            let d = dst.to_string_lossy().into_owned();
            args.windows(3)
                .any(|w| w == ["--ro-bind", s.as_str(), d.as_str()])
        };
        let canon = |p: PathBuf| normalize_lexical(&fs::canonicalize(p).unwrap());

        assert!(has_ro_bind(
            &canon(real_home.join(".claude/CLAUDE.md")),
            &real_home.join(".claude/CLAUDE.md")
        ));
        assert!(has_ro_bind(
            &canon(real_home.join(".claude/skills")),
            &real_home.join(".claude/skills")
        ));
        assert!(has_ro_bind(
            &canon(real_home.join(".codex/AGENTS.md")),
            &real_home.join(".codex/AGENTS.md")
        ));
        assert!(has_ro_bind(
            &canon(real_home.join(".gemini/GEMINI.md")),
            &real_home.join(".gemini/GEMINI.md")
        ));
        assert!(has_ro_bind(
            &canon(real_home.join(".gemini/config/rules")),
            &real_home.join(".gemini/antigravity-cli/rules")
        ));
        assert!(has_ro_bind(
            &canon(real_home.join(".grok/skills")),
            &real_home.join(".grok/skills")
        ));

        // Forbidden symlinks and credentials must NEVER appear as --ro-bind destinations.
        for forbidden_dst in [
            real_home.join(".claude/agents"),
            real_home.join(".claude/hooks"),
            real_home.join(".codex/skills"),
            real_home.join(".grok/rules"),
            real_home.join(".claude/.credentials.json"),
            real_home.join(".codex/auth.json"),
        ] {
            let d = forbidden_dst.to_string_lossy().into_owned();
            assert!(
                !args.windows(3).any(|w| w[0] == "--ro-bind" && w[2] == d),
                "forbidden path must NOT be ro-bound: {d}"
            );
        }

        // If live bwrap is available on Linux, verify inside an actual namespace that shared
        // assets are readable, strictly read-only, and host credentials remain invisible.
        #[cfg(target_os = "linux")]
        if probe_sandbox_backend().available {
            let bridge = tmp.path().join("live-bridge");
            fs::create_dir_all(&bridge).unwrap();
            let built_live = build_bwrap_args_real_paths(&RealPathBwrapArgsSpec {
                real_home: &real_home,
                workspace_dir: &ws,
                workspace_root: Some(&ws),
                is_wsl: false,
                wsl_drives: &BTreeMap::new(),
                wsl_win_profile: None,
                linux_data_roots: &[],
                berth_config_dir: &config_dir,
                berth_state_dir: &state_dir,
                use_dev_userns: false,
                account_home: &acct,
                cage_tz: "UTC",
                bridge_dir: &bridge,
                bh_exe: Path::new("/bin/true"),
                shim_port: 41001,
                proxy_port: 41002,
                agent: "claude",
                stock_bin: Path::new("/bin/sh"),
                agent_args: &[],
                ext_dirs: &[],
                win_bridge_mounts: None,
                tool_broker_mounts: None,
            });
            let sep_idx = built_live.args.iter().position(|a| a == "--").unwrap();
            let mut bwrap_args = built_live.args[..sep_idx].to_vec();
            let script = format!(
                "set -e; \
                 [ \"$(cat '{home}/.claude/CLAUDE.md')\" = '# host claude md' ]; \
                 [ \"$(cat '{home}/.claude/skills/demo/SKILL.md')\" = 'skill' ]; \
                 [ \"$(cat '{home}/.gemini/antigravity-cli/rules/global.md')\" = '# global rule' ]; \
                 [ ! -e '{home}/.claude/.credentials.json' ]; \
                 [ ! -e '{home}/.codex/auth.json' ]; \
                 [ ! -e '{home}/.claude/agents' ]; \
                 if (echo tamper >> '{home}/.claude/CLAUDE.md') 2>/dev/null; then exit 98; fi",
                home = real_home.display(),
            );
            bwrap_args.extend(["--".into(), "sh".into(), "-c".into(), script.into()]);
            let bwrap = which::which("bwrap").unwrap();
            let st = Command::new(bwrap).args(&bwrap_args).status().unwrap();
            assert!(st.success(), "live bwrap shared workflow asset check failed: {st}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn codex_statusline_rejects_http_url_provider_respects_false_feature_and_validates_cwd() {
        let tmp = TempDir::new().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("workspace");
        let outside_dir = tmp.path().join("outside-dir");
        fs::create_dir_all(host_home.join(".codex")).unwrap();
        fs::create_dir_all(host_home.join(".config/berth")).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        let escaping_link = host_home.join("escape-cwd");
        std::os::unix::fs::symlink(&outside_dir, &escaping_link).unwrap();

        let cage = sample_cage();
        let acct = prepare_account_cage_home(&state_dir, Some(779), &cage).unwrap();

        // 1. HTTP-only `url` provider MUST be skipped without writing a broken provider reference
        //    or enabling `tui_extensions_statusline`.
        fs::write(
            host_home.join(".codex/config.toml"),
            r#"
[tui]
status_line_provider = { server = "remote-http", interval_ms = 5000 }

[mcp_servers.remote-http]
url = "https://example.invalid/mcp"
"#,
        )
        .unwrap();
        let cfg_path = write_codex_sandbox_config_with_host(
            &acct,
            &host_home,
            &cage,
            "http://127.0.0.1:41234",
            "http://bh:ptok@127.0.0.1:41235",
            "socks5h://bh:ptok@127.0.0.1:41235",
            &[&ws],
        )
        .unwrap();
        let doc: toml::Table = toml::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert!(
            doc.get("tui")
                .and_then(|v| v.as_table())
                .and_then(|t| t.get("status_line_provider"))
                .is_none(),
            "HTTP-only provider must NOT be written into [tui]"
        );
        assert!(
            doc.get("mcp_servers")
                .and_then(|v| v.as_table())
                .and_then(|m| m.get("remote-http"))
                .is_none()
        );
        assert!(
            doc["features"]
                .as_table()
                .unwrap()
                .get("tui_extensions_statusline")
                .is_none()
        );

        // 2. Explicit `features.tui_extensions_statusline = false` MUST be respected even when
        //    host also defines a valid stdio `status_line_provider`, and unsafe `cwd` inside
        //    hidden Berth dir or symlink-escaping outside `host_home` MUST be dropped.
        fs::write(
            host_home.join(".codex/config.toml"),
            format!(
                r#"
[features]
tui_extensions_statusline = false

[tui]
status_line_provider = {{ server = "stdio-sl" }}

[mcp_servers.stdio-sl]
command = "python3"
cwd = "{}"
"#,
                host_home.join(".config/berth").display()
            ),
        )
        .unwrap();
        let cfg_path = write_codex_sandbox_config_with_host(
            &acct,
            &host_home,
            &cage,
            "http://127.0.0.1:41234",
            "http://bh:ptok@127.0.0.1:41235",
            "socks5h://bh:ptok@127.0.0.1:41235",
            &[&ws],
        )
        .unwrap();
        let doc2: toml::Table = toml::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(
            doc2["features"]["tui_extensions_statusline"].as_bool(),
            Some(false),
            "explicit host disablement must be preserved as false"
        );
        assert!(
            doc2["mcp_servers"]["stdio-sl"]
                .as_table()
                .unwrap()
                .get("cwd")
                .is_none(),
            "hidden Berth dir cwd must be dropped"
        );

        // Symlink-escaping `cwd` from inside `host_home` to outside `host_home` must also be dropped.
        assert!(validate_codex_mcp_cwd(&escaping_link.to_string_lossy(), &host_home).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn removing_host_statusline_and_hooks_cleans_cage_configs_across_all_four_clients() {
        let tmp = TempDir::new().unwrap();
        let host_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        let ws = tmp.path().join("workspace");
        fs::create_dir_all(host_home.join(".claude")).unwrap();
        fs::create_dir_all(host_home.join(".codex")).unwrap();
        fs::create_dir_all(host_home.join(".gemini/antigravity-cli")).unwrap();
        fs::create_dir_all(host_home.join(".grok")).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let cage = sample_cage();
        let acct = prepare_account_cage_home(&state_dir, Some(780), &cage).unwrap();

        // Seed all 4 clients WITH host statusline / hooks first.
        fs::write(
            acct.home_dir.join(".claude/settings.json"),
            r#"{"model": "cage-pinned-model"}"#,
        )
        .unwrap();
        fs::write(
            host_home.join(".claude/settings.json"),
            r#"{"statusLine":{"type":"command","command":"sl"},"hooks":{"PreToolUse":[{"matcher":"Bash"}]}}"#,
        )
        .unwrap();
        write_claude_sandbox_config_with_host(
            &acct,
            &host_home,
            &ws,
            &[],
            &[ws.to_string_lossy().into_owned()],
        )
        .unwrap();

        fs::write(
            host_home.join(".codex/config.toml"),
            r#"
[tui]
status_line_provider = { server = "sl" }
[mcp_servers.sl]
command = "python3"
"#,
        )
        .unwrap();
        let codex_cfg = write_codex_sandbox_config_with_host(
            &acct,
            &host_home,
            &cage,
            "http://127.0.0.1:41234",
            "http://bh:ptok@127.0.0.1:41235",
            "socks5h://bh:ptok@127.0.0.1:41235",
            &[&ws],
        )
        .unwrap();

        fs::write(
            host_home.join(".gemini/antigravity-cli/settings.json"),
            r#"{"statusLine":{"command":"agy-sl"},"colorScheme":"dark"}"#,
        )
        .unwrap();
        let agy_cfg = write_agy_sandbox_config(&acct, &host_home, &ws).unwrap();

        fs::write(
            acct.home_dir.join(".grok/config.toml"),
            "keep_me = true\n",
        )
        .unwrap();
        fs::write(
            host_home.join(".grok/config.toml"),
            "[ui.status_line]\ncommand = \"grok-sl\"\n",
        )
        .unwrap();
        let grok_cfg = write_grok_sandbox_config(&acct, &host_home).unwrap();

        // Now remove statusline / hooks on host across all 4 clients and re-sync!
        fs::write(host_home.join(".claude/settings.json"), r#"{"hooks":{}}"#).unwrap();
        write_claude_sandbox_config_with_host(&acct, &host_home, &ws, &[], &[]).unwrap();
        let cc_after: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(acct.home_dir.join(".claude/settings.json")).unwrap(),
        )
        .unwrap();
        assert!(cc_after.get("statusLine").is_none());
        assert!(cc_after.get("hooks").is_none());
        assert_eq!(cc_after["model"], "cage-pinned-model");
        assert!(
            cc_after["permissions"]["additionalDirectories"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(ws.to_str().unwrap())),
            "cage permissions.additionalDirectories must remain intact"
        );

        fs::write(host_home.join(".codex/config.toml"), "model = \"gpt-5\"\n").unwrap();
        write_codex_sandbox_config_with_host(
            &acct,
            &host_home,
            &cage,
            "http://127.0.0.1:41234",
            "http://bh:ptok@127.0.0.1:41235",
            "socks5h://bh:ptok@127.0.0.1:41235",
            &[&ws],
        )
        .unwrap();
        let cod_after: toml::Table =
            toml::from_str(&fs::read_to_string(&codex_cfg).unwrap()).unwrap();
        assert!(
            cod_after
                .get("tui")
                .and_then(|v| v.as_table())
                .and_then(|t| t.get("status_line_provider"))
                .is_none()
        );
        assert!(
            cod_after["features"]
                .as_table()
                .unwrap()
                .get("tui_extensions_statusline")
                .is_none()
        );

        fs::write(
            host_home.join(".gemini/antigravity-cli/settings.json"),
            r#"{"colorScheme":"dark"}"#,
        )
        .unwrap();
        write_agy_sandbox_config(&acct, &host_home, &ws).unwrap();
        let agy_after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        assert!(agy_after.get("statusLine").is_none());
        assert_eq!(agy_after["colorScheme"], "dark");

        fs::write(host_home.join(".grok/config.toml"), "other_opt = 1\n").unwrap();
        write_grok_sandbox_config(&acct, &host_home).unwrap();
        let grok_after: toml::Table =
            toml::from_str(&fs::read_to_string(&grok_cfg).unwrap()).unwrap();
        assert_eq!(grok_after["keep_me"].as_bool(), Some(true));
        assert!(
            grok_after
                .get("ui")
                .and_then(|v| v.as_table())
                .and_then(|u| u.get("status_line"))
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn reconcile_bwrap_and_seatbelt_managed_assets_handles_removal_type_change_and_protects_user_files()
    {
        let tmp = TempDir::new().unwrap();
        let real_home = tmp.path().join("host-home");
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(real_home.join(".claude/skills")).unwrap();
        fs::create_dir_all(real_home.join(".codex/rules")).unwrap();
        fs::write(real_home.join(".claude/CLAUDE.md"), "# host v1").unwrap();
        fs::write(real_home.join(".claude/hooks"), "file-hook").unwrap();
        fs::write(real_home.join(".codex/AGENTS.md"), "# agents").unwrap();

        let cage = sample_cage();
        let acct_bwrap = prepare_account_cage_home(&state_dir, Some(781), &cage).unwrap();
        let overlaid = discover_overlaid_ai_dirs(&real_home);

        // --- Part A: Linux bwrap stub tracking & reconciliation ---
        let assets1 = collect_safe_shared_workflow_assets(&real_home, &[], Some(&overlaid));
        reconcile_bwrap_managed_shared_assets(&acct_bwrap.root_dir, &acct_bwrap.home_dir, &assets1);

        // Simulate bwrap creating empty mountpoint stubs on Launch #1.
        fs::write(acct_bwrap.home_dir.join(".claude/CLAUDE.md"), b"").unwrap();
        fs::write(acct_bwrap.home_dir.join(".claude/hooks"), b"").unwrap();
        fs::create_dir_all(acct_bwrap.home_dir.join(".claude/skills")).unwrap();
        // Simulate user creating non-empty local content in `.codex/AGENTS.md` (must NEVER be deleted!).
        fs::write(acct_bwrap.home_dir.join(".codex/AGENTS.md"), "user-local-notes").unwrap();

        // Before Launch #2:
        // 1. Host removes `.claude/CLAUDE.md` and `.codex/AGENTS.md`
        fs::remove_file(real_home.join(".claude/CLAUDE.md")).unwrap();
        fs::remove_file(real_home.join(".codex/AGENTS.md")).unwrap();
        // 2. Host changes `.claude/hooks` from regular file -> directory!
        fs::remove_file(real_home.join(".claude/hooks")).unwrap();
        fs::create_dir_all(real_home.join(".claude/hooks")).unwrap();
        fs::write(real_home.join(".claude/hooks/run.sh"), "#!/bin/sh\n").unwrap();

        let assets2 = collect_safe_shared_workflow_assets(&real_home, &[], Some(&overlaid));
        reconcile_bwrap_managed_shared_assets(&acct_bwrap.root_dir, &acct_bwrap.home_dir, &assets2);

        assert!(
            fs::symlink_metadata(acct_bwrap.home_dir.join(".claude/CLAUDE.md")).is_err(),
            "empty mountpoint stub for removed host asset must be cleaned up"
        );
        assert!(
            fs::symlink_metadata(acct_bwrap.home_dir.join(".claude/hooks")).is_err(),
            "empty file stub must be removed when host asset changed file -> dir"
        );
        assert_eq!(
            fs::read_to_string(acct_bwrap.home_dir.join(".codex/AGENTS.md")).unwrap(),
            "user-local-notes",
            "non-empty user file must NEVER be deleted during stub reconciliation"
        );
        // After reconciliation, `build_bwrap_args_real_paths` must now emit `--ro-bind` for the
        // new directory `.claude/hooks`!
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let built = build_bwrap_args_real_paths(&RealPathBwrapArgsSpec {
            real_home: &real_home,
            workspace_dir: &ws,
            workspace_root: Some(&ws),
            is_wsl: false,
            wsl_drives: &BTreeMap::new(),
            wsl_win_profile: None,
            linux_data_roots: &[],
            berth_config_dir: &tmp.path().join("cfg"),
            berth_state_dir: &state_dir,
            use_dev_userns: false,
            account_home: &acct_bwrap,
            cage_tz: "UTC",
            bridge_dir: Path::new("/tmp/bridge"),
            bh_exe: Path::new("/bin/true"),
            shim_port: 41001,
            proxy_port: 41002,
            agent: "claude",
            stock_bin: Path::new("/bin/sh"),
            agent_args: &[],
            ext_dirs: &[],
            win_bridge_mounts: None,
            tool_broker_mounts: None,
        });
        let args_str: Vec<String> = built
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let hooks_dst = real_home.join(".claude/hooks").to_string_lossy().into_owned();
        assert!(
            args_str
                .windows(3)
                .any(|w| w[0] == "--ro-bind" && w[2] == hooks_dst),
            "reconciled file->dir host asset must be ro-bound on Launch #2"
        );

        // --- Part B: macOS Seatbelt symlink reconciliation ---
        let acct_sb = prepare_account_cage_home(&state_dir, Some(782), &cage).unwrap();
        ensure_dir_no_symlink_under(&acct_sb.home_dir, &[".gemini", "antigravity-cli"]).unwrap();
        // Pre-seed a tracked empty stub from an earlier run in `.claude/skills` + non-empty user file in `.codex/rules`.
        fs::create_dir_all(acct_sb.home_dir.join(".claude/skills")).unwrap();
        fs::create_dir_all(acct_sb.home_dir.join(".codex/rules")).unwrap();
        fs::write(acct_sb.home_dir.join(".codex/rules/local.md"), "keep").unwrap();
        let seeded_tracked: BTreeSet<String> = [
            ".claude/skills".to_string(),
            ".codex/rules".to_string(),
        ]
        .into_iter()
        .collect();
        save_managed_shared_assets(&acct_sb.root_dir, &seeded_tracked);

        let sb_assets1 = collect_safe_shared_workflow_assets(&real_home, &[], None);
        reconcile_seatbelt_managed_shared_assets(
            &acct_sb.root_dir,
            &acct_sb.home_dir,
            &sb_assets1,
        );
        // Empty tracked stub `.claude/skills` must be replaced by a symlink to host `.claude/skills`!
        assert!(
            fs::symlink_metadata(acct_sb.home_dir.join(".claude/skills"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // Non-empty `.codex/rules` must remain intact as a regular directory!
        assert!(
            !fs::symlink_metadata(acct_sb.home_dir.join(".codex/rules"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_to_string(acct_sb.home_dir.join(".codex/rules/local.md")).unwrap(),
            "keep"
        );
        // `.claude/hooks` symlink must exist and point to canonical host dir.
        let hooks_link = acct_sb.home_dir.join(".claude/hooks");
        assert!(fs::symlink_metadata(&hooks_link).unwrap().file_type().is_symlink());

        // Host removes `.claude/hooks` dir and replaces with a regular file (type change + target update),
        // and removes `.claude/skills` completely!
        fs::remove_dir_all(real_home.join(".claude/skills")).unwrap();
        fs::remove_dir_all(real_home.join(".claude/hooks")).unwrap();
        fs::write(real_home.join(".claude/hooks"), "now-a-file").unwrap();

        let sb_assets2 = collect_safe_shared_workflow_assets(&real_home, &[], None);
        reconcile_seatbelt_managed_shared_assets(
            &acct_sb.root_dir,
            &acct_sb.home_dir,
            &sb_assets2,
        );
        assert!(
            fs::symlink_metadata(acct_sb.home_dir.join(".claude/skills")).is_err(),
            "stale Seatbelt symlink for removed host asset must be removed"
        );
        assert!(
            fs::symlink_metadata(&hooks_link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&hooks_link).unwrap(), "now-a-file");
    }
}
