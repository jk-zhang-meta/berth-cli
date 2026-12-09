//! Bidirectional, component-boundary-safe host <-> virtual path projection
//! across WSL2, pure Linux, and native macOS.
//!
//! This module is pure, platform-independent, and contains zero `unsafe` code.
//! It maps real host user paths onto neutral virtual paths (`/home/dev` on
//! Linux/WSL2, `/Users/Shared/dev` on macOS) so AI agents and transcripts never
//! observe the host username, while preserving full access to projected drives
//! and non-system data roots.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Virtual home directory projected inside Linux and WSL2 sandboxes.
pub const LINUX_VIRTUAL_HOME: &str = "/home/dev";

/// Virtual home directory projected on native macOS.
pub const MACOS_VIRTUAL_HOME: &str = "/Users/Shared/dev";

/// Root directory under `/Users/Shared` holding per-account macOS cages.
pub const MACOS_CAGES_ROOT: &str = "/Users/Shared/.berth";

/// Top-level Linux system directories excluded from automatic data-root discovery.
const LINUX_SYSTEM_ROOT_DIRS: &[&str] = &[
    "proc",
    "sys",
    "dev",
    "run",
    "etc",
    "usr",
    "bin",
    "sbin",
    "lib",
    "lib64",
    "lib32",
    "libx32",
    "var",
    "tmp",
    "home",
    "root",
    "boot",
    "lost+found",
];

/// Windows `Users/` entries that are system profiles or metadata rather than real user profiles.
const WINDOWS_EXCLUDED_USER_ENTRIES: &[&str] = &[
    "public",
    "default",
    "default user",
    "all users",
    "desktop.ini",
    "defaultuser0",
    "wdagutilityaccount",
];

/// Colon-separated environment variable keys whose components are host paths.
const COLON_LIST_ENV_KEYS: &[&str] = &[
    "PATH",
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

/// Single-path environment variable keys translated via `host_to_virtual`.
const SINGLE_PATH_ENV_KEYS: &[&str] = &[
    "HOME",
    "PWD",
    "OLDPWD",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "NVM_DIR",
    "BUN_INSTALL",
    "PNPM_HOME",
    "VOLTA_HOME",
    "PYENV_ROOT",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "MISE_DATA_DIR",
    "MISE_CONFIG_DIR",
    "GEM_HOME",
    "DENO_INSTALL",
    "SDKMAN_DIR",
    "HOMEBREW_CACHE",
    "TMPDIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "ZDOTDIR",
    "HISTFILE",
    "GOBIN",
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
];

/// Deterministic per-account cage directory on macOS:
/// `/Users/Shared/.berth/c/<16-hex-chars>`, containing zero real username.
pub fn macos_account_cage_dir(account_id: &str) -> PathBuf {
    let hash = blake3::hash(format!("berth-macos-cage-v1:{account_id}").as_bytes());
    let hex = hash.to_hex();
    PathBuf::from(MACOS_CAGES_ROOT)
        .join("c")
        .join(&hex.as_str()[..16])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsProjectionKind {
    Wsl2,
    PureLinux,
    MacOsNative,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectionRuleKind {
    UserHome,
    WindowsUserProfile,
    WindowsDrive,
    LinuxDataRoot,
}

impl ProjectionRuleKind {
    fn tie_break_rank(self) -> u8 {
        match self {
            Self::UserHome => 4,
            Self::WindowsUserProfile => 3,
            Self::WindowsDrive => 2,
            Self::LinuxDataRoot => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionRule {
    pub host_prefix: PathBuf,
    pub virtual_prefix: PathBuf,
    pub kind: ProjectionRuleKind,
}

#[derive(Debug, Clone)]
pub struct ProjectionTable {
    kind: OsProjectionKind,
    real_home: PathBuf,
    virtual_home: PathBuf,
    rules: Vec<ProjectionRule>,
    /// Extra host-only aliases (e.g. macOS `/private/Users/<user>` and
    /// `/System/Volumes/Data/Users/<user>`) used for `host_to_virtual`,
    /// kept separate from `rules` so `virtual_to_host` always returns the
    /// canonical `real_home`.
    host_aliases: Vec<ProjectionRule>,
    wsl_drives: BTreeMap<char, PathBuf>,
    wsl_win_user_profile: Option<(char, PathBuf)>,
    wsl_distro_name: Option<String>,
    linux_data_roots: Vec<PathBuf>,
}

impl ProjectionTable {
    /// Automatically discovers the host OS projection environment starting from `real_home`.
    pub fn discover(real_home: &Path) -> Self {
        if cfg!(target_os = "macos") {
            return Self::for_macos(real_home.to_path_buf());
        }

        // Linux (or other Unix): detect WSL2 via `/proc/version` + `/proc/mounts` DrvFs.
        let is_wsl_kernel = fs::read_to_string("/proc/version")
            .map(|v| is_wsl_proc_version(&v))
            .unwrap_or(false);

        if is_wsl_kernel {
            let win_drives = fs::read_to_string("/proc/mounts")
                .map(|m| parse_proc_mounts_wsl_drives(&m))
                .unwrap_or_default();
            if !win_drives.is_empty() {
                let env_userprofile = std::env::var("USERPROFILE").ok();
                let profile = discover_wsl_win_user_profile(
                    real_home,
                    &win_drives,
                    env_userprofile.as_deref(),
                );
                let mut table = Self::for_wsl2(real_home.to_path_buf(), win_drives, profile);
                if let Ok(distro) = std::env::var("WSL_DISTRO_NAME") {
                    let trimmed = distro.trim();
                    if !trimmed.is_empty() {
                        table.wsl_distro_name = Some(trimmed.to_string());
                    }
                }
                return table;
            }
        }

        let data_roots = discover_linux_data_roots_in(Path::new("/"), real_home);
        Self::for_linux(real_home.to_path_buf(), data_roots)
    }

    /// Deterministic WSL2 constructor for testing or explicit host configuration.
    pub fn for_wsl2(
        real_home: PathBuf,
        win_drives: BTreeMap<char, PathBuf>,
        win_user_profile: Option<(char, PathBuf)>,
    ) -> Self {
        let real_home = normalize_lexical(&real_home);
        let virtual_home = PathBuf::from(LINUX_VIRTUAL_HOME);

        let normalized_drives: BTreeMap<char, PathBuf> = win_drives
            .into_iter()
            .filter(|(c, _)| c.is_ascii_alphabetic())
            .map(|(c, p)| (c.to_ascii_lowercase(), normalize_lexical(&p)))
            .collect();

        let normalized_profile = win_user_profile.and_then(|(c, p)| {
            if c.is_ascii_alphabetic() {
                Some((c.to_ascii_lowercase(), normalize_lexical(&p)))
            } else {
                None
            }
        });

        let mut rules = Vec::new();
        rules.push(ProjectionRule {
            host_prefix: real_home.clone(),
            virtual_prefix: virtual_home.clone(),
            kind: ProjectionRuleKind::UserHome,
        });

        if let Some((letter, ref profile_path)) = normalized_profile {
            let virt_profile = PathBuf::from(format!("/mnt/{letter}/Users/dev"));
            rules.push(ProjectionRule {
                host_prefix: profile_path.clone(),
                virtual_prefix: virt_profile,
                kind: ProjectionRuleKind::WindowsUserProfile,
            });
        }

        for (&letter, mount_path) in &normalized_drives {
            rules.push(ProjectionRule {
                host_prefix: mount_path.clone(),
                virtual_prefix: PathBuf::from(format!("/mnt/{letter}")),
                kind: ProjectionRuleKind::WindowsDrive,
            });
        }

        Self {
            kind: OsProjectionKind::Wsl2,
            real_home,
            virtual_home,
            rules,
            host_aliases: Vec::new(),
            wsl_drives: normalized_drives,
            wsl_win_user_profile: normalized_profile,
            wsl_distro_name: None,
            linux_data_roots: Vec::new(),
        }
    }

    /// Deterministic pure-Linux constructor for testing or explicit host configuration.
    pub fn for_linux(real_home: PathBuf, data_roots: Vec<PathBuf>) -> Self {
        let real_home = normalize_lexical(&real_home);
        let virtual_home = PathBuf::from(LINUX_VIRTUAL_HOME);

        let mut clean_roots: Vec<PathBuf> = Vec::new();
        for root in data_roots {
            let norm = normalize_lexical(&root);
            if !norm.is_absolute()
                || norm == Path::new("/")
                || norm == real_home
                || norm == virtual_home
                || clean_roots.contains(&norm)
            {
                continue;
            }
            clean_roots.push(norm);
        }

        let mut rules = Vec::with_capacity(1 + clean_roots.len());
        rules.push(ProjectionRule {
            host_prefix: real_home.clone(),
            virtual_prefix: virtual_home.clone(),
            kind: ProjectionRuleKind::UserHome,
        });

        for root in &clean_roots {
            rules.push(ProjectionRule {
                host_prefix: root.clone(),
                virtual_prefix: root.clone(),
                kind: ProjectionRuleKind::LinuxDataRoot,
            });
        }

        Self {
            kind: OsProjectionKind::PureLinux,
            real_home,
            virtual_home,
            rules,
            host_aliases: Vec::new(),
            wsl_drives: BTreeMap::new(),
            wsl_win_user_profile: None,
            wsl_distro_name: None,
            linux_data_roots: clean_roots,
        }
    }

    /// Deterministic native-macOS constructor for testing or explicit host configuration.
    pub fn for_macos(real_home: PathBuf) -> Self {
        let real_home = normalize_lexical(&real_home);
        let virtual_home = PathBuf::from(MACOS_VIRTUAL_HOME);

        let rules = vec![ProjectionRule {
            host_prefix: real_home.clone(),
            virtual_prefix: virtual_home.clone(),
            kind: ProjectionRuleKind::UserHome,
        }];

        let mut host_aliases = Vec::new();
        let mut push_alias = |alias: PathBuf| {
            let norm = normalize_lexical(&alias);
            if norm != real_home
                && !host_aliases
                    .iter()
                    .any(|r: &ProjectionRule| r.host_prefix == norm)
            {
                host_aliases.push(ProjectionRule {
                    host_prefix: norm,
                    virtual_prefix: virtual_home.clone(),
                    kind: ProjectionRuleKind::UserHome,
                });
            }
        };

        // Handle `/Users/<user>`, `/private/Users/<user>`, and `/System/Volumes/Data/Users/<user>`.
        if let Some((_, rest)) = strip_prefix_components(&real_home, Path::new("/Users"), true) {
            if rest.components().next().is_some() {
                push_alias(Path::new("/private/Users").join(&rest));
                push_alias(Path::new("/System/Volumes/Data/Users").join(&rest));
            }
        } else if let Some((_, rest)) =
            strip_prefix_components(&real_home, Path::new("/private/Users"), true)
        {
            if rest.components().next().is_some() {
                push_alias(Path::new("/Users").join(&rest));
                push_alias(Path::new("/System/Volumes/Data/Users").join(&rest));
            }
        } else if let Some((_, rest)) =
            strip_prefix_components(&real_home, Path::new("/System/Volumes/Data/Users"), true)
        {
            if rest.components().next().is_some() {
                push_alias(Path::new("/Users").join(&rest));
                push_alias(Path::new("/private/Users").join(&rest));
            }
        }

        // Also support macOS `/var` <-> `/private/var` and `/tmp` <-> `/private/tmp` aliases
        // (common when `real_home` points at a test tempdir on macOS).
        if let Some((_, rest)) = strip_prefix_components(&real_home, Path::new("/private"), true) {
            let unprefixed = Path::new("/").join(&rest);
            if unprefixed.starts_with("/var") || unprefixed.starts_with("/tmp") {
                push_alias(unprefixed);
            }
        } else if real_home.starts_with("/var") || real_home.starts_with("/tmp") {
            if let Ok(rel) = real_home.strip_prefix("/") {
                push_alias(Path::new("/private").join(rel));
            }
        }

        Self {
            kind: OsProjectionKind::MacOsNative,
            real_home,
            virtual_home,
            rules,
            host_aliases,
            wsl_drives: BTreeMap::new(),
            wsl_win_user_profile: None,
            wsl_distro_name: None,
            linux_data_roots: Vec::new(),
        }
    }

    /// Attaches the WSL2 distribution name (e.g. `"Ubuntu"`) so Windows UNC WSL paths
    /// (`\\wsl.localhost\<distro>\...`, `\\wsl$\<distro>\...`) targeting this distro
    /// are transparently rewritten to their projected Linux virtual paths.
    pub fn with_wsl_distro_name(mut self, distro: impl Into<String>) -> Self {
        let d = distro.into();
        let trimmed = d.trim();
        self.wsl_distro_name = (!trimmed.is_empty()).then(|| trimmed.to_string());
        self
    }

    pub fn wsl_distro_name(&self) -> Option<&str> {
        self.wsl_distro_name.as_deref()
    }

    pub fn kind(&self) -> OsProjectionKind {
        self.kind
    }

    pub fn real_home(&self) -> &Path {
        &self.real_home
    }

    pub fn virtual_home(&self) -> &Path {
        &self.virtual_home
    }

    pub fn rules(&self) -> &[ProjectionRule] {
        &self.rules
    }

    pub fn wsl_drives(&self) -> &BTreeMap<char, PathBuf> {
        &self.wsl_drives
    }

    pub fn wsl_win_user_profile(&self) -> Option<(char, &Path)> {
        self.wsl_win_user_profile
            .as_ref()
            .map(|(ch, p)| (*ch, p.as_path()))
    }

    pub fn linux_data_roots(&self) -> &[PathBuf] {
        &self.linux_data_roots
    }

    fn rule_case_insensitive(&self, kind: ProjectionRuleKind) -> bool {
        match self.kind {
            OsProjectionKind::MacOsNative => true,
            OsProjectionKind::Wsl2 => matches!(
                kind,
                ProjectionRuleKind::WindowsUserProfile | ProjectionRuleKind::WindowsDrive
            ),
            OsProjectionKind::PureLinux => false,
        }
    }

    fn match_host_rule(&self, host_path: &Path) -> Option<(&ProjectionRule, PathBuf)> {
        if !host_path.is_absolute() {
            return None;
        }
        let norm = normalize_lexical(host_path);
        let mut best: Option<(usize, u8, &ProjectionRule, PathBuf)> = None;

        for rule in self.rules.iter().chain(self.host_aliases.iter()) {
            let ci = self.rule_case_insensitive(rule.kind);
            if let Some((comp_len, rem)) = strip_prefix_components(&norm, &rule.host_prefix, ci) {
                let rank = rule.kind.tie_break_rank();
                let replace = match &best {
                    None => true,
                    Some((best_len, best_rank, _, _)) => {
                        comp_len > *best_len || (comp_len == *best_len && rank > *best_rank)
                    }
                };
                if replace {
                    best = Some((comp_len, rank, rule, rem));
                }
            }
        }

        best.map(|(_, _, rule, rem)| (rule, rem))
    }

    /// Maps a host filesystem path to its projected virtual path using
    /// component-boundary-safe longest-prefix matching.
    pub fn host_to_virtual(&self, host_path: &Path) -> Option<PathBuf> {
        let (rule, rem) = self.match_host_rule(host_path)?;
        Some(join_remainder(&rule.virtual_prefix, &rem))
    }

    /// Maps a projected virtual path back to its host filesystem path using
    /// component-boundary-safe longest-prefix matching.
    pub fn virtual_to_host(&self, virt_path: &Path) -> Option<PathBuf> {
        if !virt_path.is_absolute() {
            return None;
        }
        let norm = normalize_lexical(virt_path);
        let mut best: Option<(usize, u8, &ProjectionRule, PathBuf)> = None;

        for rule in &self.rules {
            let ci = self.rule_case_insensitive(rule.kind);
            if let Some((comp_len, rem)) = strip_prefix_components(&norm, &rule.virtual_prefix, ci)
            {
                let rank = rule.kind.tie_break_rank();
                let replace = match &best {
                    None => true,
                    Some((best_len, best_rank, _, _)) => {
                        comp_len > *best_len || (comp_len == *best_len && rank > *best_rank)
                    }
                };
                if replace {
                    best = Some((comp_len, rank, rule, rem));
                }
            }
        }

        best.map(|(_, _, rule, rem)| join_remainder(&rule.host_prefix, &rem))
    }

    /// Projects the host startup working directory into the virtual namespace,
    /// falling back to `self.virtual_home()` if outside all projected roots.
    pub fn resolve_startup_cwd(&self, host_cwd: &Path) -> PathBuf {
        self.host_to_virtual(host_cwd)
            .unwrap_or_else(|| self.virtual_home.clone())
    }

    /// Rewrites an absolute host symlink target into the virtual namespace;
    /// keeps relative symlinks and unprojected absolute targets unchanged.
    pub fn rewrite_symlink_host_to_virtual(&self, target: &OsStr) -> OsString {
        let p = Path::new(target);
        if !p.is_absolute() {
            return target.to_os_string();
        }
        match self.host_to_virtual(p) {
            Some(virt) => virt.into_os_string(),
            None => target.to_os_string(),
        }
    }

    /// Rewrites an absolute virtual symlink target back into the host namespace;
    /// keeps relative symlinks and unprojected absolute targets unchanged.
    pub fn rewrite_symlink_virtual_to_host(&self, target: &OsStr) -> OsString {
        let p = Path::new(target);
        if !p.is_absolute() {
            return target.to_os_string();
        }
        match self.virtual_to_host(p) {
            Some(host) => host.into_os_string(),
            None => target.to_os_string(),
        }
    }

    /// Translates host paths inside an environment variable value into their
    /// projected virtual equivalents.
    pub fn translate_env_value(&self, key: &str, val: &str) -> String {
        if val.is_empty() {
            return String::new();
        }

        if COLON_LIST_ENV_KEYS.contains(&key) {
            return val
                .split(':')
                .map(|seg| {
                    if seg.is_empty() {
                        String::new()
                    } else {
                        let p = Path::new(seg);
                        if p.is_absolute() {
                            self.host_to_virtual(p)
                                .map(|v| v.to_string_lossy().into_owned())
                                .unwrap_or_else(|| seg.to_string())
                        } else {
                            seg.to_string()
                        }
                    }
                })
                .collect::<Vec<_>>()
                .join(":");
        }

        let p = Path::new(val);
        if !p.is_absolute() {
            return val.to_string();
        }

        if SINGLE_PATH_ENV_KEYS.contains(&key) {
            return self
                .host_to_virtual(p)
                .map(|v| v.to_string_lossy().into_owned())
                .unwrap_or_else(|| val.to_string());
        }

        // For any other env key, translate if the full value starts with
        // `real_home` (or macOS home alias) or `win_user_profile`.
        if let Some((rule, rem)) = self.match_host_rule(p) {
            if matches!(
                rule.kind,
                ProjectionRuleKind::UserHome | ProjectionRuleKind::WindowsUserProfile
            ) {
                return join_remainder(&rule.virtual_prefix, &rem)
                    .to_string_lossy()
                    .into_owned();
            }
        }

        val.to_string()
    }

    /// Rewrites pasted UTF-8 bytes into the virtual namespace, failing closed
    /// (`Err(())`) on invalid UTF-8.
    pub fn rewrite_pasted_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, ()> {
        let text = std::str::from_utf8(bytes).map_err(|_| ())?;
        Ok(self.rewrite_pasted_text(text).into_bytes())
    }

    /// Returns `true` if a single ASCII byte can begin a rewritable host path
    /// (used by the PTY proxy's non-bracketed burst coalescer to detect
    /// 1-byte-at-a-time drip paste without delaying ordinary keystrokes).
    pub fn is_host_path_starter_byte(&self, b: u8) -> bool {
        match b {
            b'/' | b'"' | b'\'' | b'f' | b'F' => true,
            b'\\' => self.kind == OsProjectionKind::Wsl2,
            b'a'..=b'z' | b'A'..=b'Z' => {
                self.kind == OsProjectionKind::Wsl2
                    && self
                        .wsl_drives
                        .contains_key(&(b as char).to_ascii_lowercase())
            }
            _ => false,
        }
    }

    /// Returns `true` if `buf` (a short unframed burst candidate) could still grow
    /// into a rewritable host path, URI, or WSL UNC path. Non-matching sequences
    /// (e.g. fast-typed `cd`, `cat`, `/help`, `from`, `"hi`) immediately return
    /// `false` so interactive typing incurs zero extra latency.
    pub fn could_be_host_path_prefix(&self, buf: &[u8]) -> bool {
        let Ok(s) = std::str::from_utf8(buf) else {
            return false;
        };
        if s.is_empty() {
            return true;
        }
        let inner = s
            .strip_prefix('"')
            .or_else(|| s.strip_prefix('\''))
            .unwrap_or(s);
        if inner.is_empty() {
            return true;
        }

        // 1) `file:/` or `file://` URI prefix
        if starts_or_prefix_ci(inner, "file://") || starts_or_prefix_ci(inner, "file:/") {
            return true;
        }

        // 2) WSL2 Windows drive (`C:\`, `C:/`), extended drive (`\\?\C:\`), and WSL UNC
        if self.kind == OsProjectionKind::Wsl2 {
            let ib = inner.as_bytes();
            let drive = (ib[0] as char).to_ascii_lowercase();
            if ib[0].is_ascii_alphabetic() && self.wsl_drives.contains_key(&drive) {
                if ib.len() == 1 {
                    return true;
                }
                if ib[1] == b':' {
                    return ib.len() == 2 || ib[2] == b'\\' || ib[2] == b'/';
                }
            }
            if starts_or_prefix_ci(inner, r"\\?\") {
                if inner.len() <= 4 {
                    return true;
                }
                let after = &inner[4..];
                if starts_or_prefix_ci(after, r"UNC\wsl.localhost\")
                    || starts_or_prefix_ci(after, r"UNC\wsl$\")
                {
                    return true;
                }
                let ab = after.as_bytes();
                let d = (ab[0] as char).to_ascii_lowercase();
                if ab[0].is_ascii_alphabetic() && self.wsl_drives.contains_key(&d) {
                    return ab.len() == 1
                        || (ab[1] == b':' && (ab.len() == 2 || ab[2] == b'\\' || ab[2] == b'/'));
                }
            }
            if self.wsl_distro_name.is_some()
                && (starts_or_prefix_ci(inner, r"\\wsl.localhost\")
                    || starts_or_prefix_ci(inner, r"\\wsl$\")
                    || starts_or_prefix_ci(inner, "//wsl.localhost/")
                    || starts_or_prefix_ci(inner, "//wsl$/"))
            {
                return true;
            }
        }

        // 3) Rewritable Unix host prefixes (`/Users/<real>`, `/private/Users/<real>`,
        //    `/home/<real>`, `/root`, `/mnt/c/Users/<WinUser>`, etc.)
        if inner.starts_with('/') {
            for rule in self.rules.iter().chain(self.host_aliases.iter()) {
                if rule.host_prefix == rule.virtual_prefix {
                    continue;
                }
                let prefix_str = rule.host_prefix.to_string_lossy();
                let ci = self.rule_case_insensitive(rule.kind);
                if unix_prefix_matches_or_partial(inner, &prefix_str, ci) {
                    return true;
                }
            }
        }

        false
    }

    /// Returns `true` once `buf` has accumulated a complete confirmed host path
    /// prefix (so a 1-byte-at-a-time drip paste transitions cleanly from candidate
    /// probing into full burst accumulation).
    pub fn has_confirmed_host_path_prefix(&self, buf: &[u8]) -> bool {
        let Ok(s) = std::str::from_utf8(buf) else {
            return false;
        };
        let inner = s
            .strip_prefix('"')
            .or_else(|| s.strip_prefix('\''))
            .unwrap_or(s);
        if inner.len() < 3 {
            return false;
        }
        if starts_with_ascii_ci(inner, "file:/") {
            return true;
        }
        if self.kind == OsProjectionKind::Wsl2 {
            if let Some(drive) = windows_drive_or_ext_prefix(inner) {
                if self.wsl_drives.contains_key(&drive) {
                    return true;
                }
            }
            if self.wsl_distro_name.is_some() && parse_wsl_unc_prefix(inner).is_some() {
                return true;
            }
        }
        if inner.starts_with('/') {
            for rule in self.rules.iter().chain(self.host_aliases.iter()) {
                if rule.host_prefix == rule.virtual_prefix {
                    continue;
                }
                let prefix_str = rule.host_prefix.to_string_lossy();
                let ci = self.rule_case_insensitive(rule.kind);
                if inner.len() >= prefix_str.len()
                    && unix_prefix_matches_or_partial(inner, &prefix_str, ci)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Translates a single path string (Windows drive, `\\?\X:\`, WSL UNC, `file://`,
    /// `file:/`, `~`, Unix absolute, or optional relative path against `host_cwd`) into its
    /// projected virtual path. Preserves literal spaces in filenames and refuses to treat
    /// unsupported Windows drives or foreign WSL UNC paths as POSIX relative paths.
    pub fn translate_single_path_to_virtual(
        &self,
        raw: &str,
        host_cwd: Option<&Path>,
    ) -> Option<PathBuf> {
        if raw.is_empty() {
            return None;
        }
        let unquoted = if raw.len() >= 2
            && ((raw.starts_with('"') && raw.ends_with('"'))
                || (raw.starts_with('\'') && raw.ends_with('\'')))
        {
            &raw[1..raw.len() - 1]
        } else {
            raw
        };
        if unquoted.is_empty() {
            return None;
        }

        // `file://` or `file:/` URI
        if starts_with_ascii_ci(unquoted, "file:/") {
            let decoded = self.file_uri_to_host(unquoted)?;
            return self.host_to_virtual(&decoded).or(Some(decoded));
        }

        // WSL UNC (`\\wsl.localhost\<distro>\...`, `\\wsl$\<distro>\...`): never fall through
        // to `host_cwd.join(...)` for a foreign distro or non-WSL host.
        if parse_wsl_unc_prefix(unquoted).is_some() {
            let host = self.wsl_unc_to_host(unquoted)?;
            return Some(self.host_to_virtual(&host).unwrap_or(host));
        }

        // Windows drive (`C:\...`, `C:/...`, `\\?\C:\...`): never fall through to
        // `host_cwd.join(...)` for an unmapped drive letter or non-WSL host.
        if windows_drive_or_ext_prefix(unquoted).is_some() {
            let host = self.windows_path_to_host(unquoted)?;
            return self.host_to_virtual(&host);
        }

        // Home tilde (`~`, `~/...`)
        let candidate = if unquoted == "~" {
            self.real_home.clone()
        } else if let Some(rest) = unquoted.strip_prefix("~/") {
            self.real_home.join(rest)
        } else {
            let p = Path::new(unquoted);
            if p.is_absolute() {
                p.to_path_buf()
            } else if let Some(cwd) = host_cwd {
                cwd.join(p)
            } else {
                return None;
            }
        };

        self.host_to_virtual(&candidate)
    }

    /// Converts a host Linux path under a mounted WSL drive (`/mnt/c/Users/...`)
    /// to its native Windows `C:\Users\...` form.
    pub fn host_to_windows_path(&self, host_path: &Path) -> Option<String> {
        if self.kind != OsProjectionKind::Wsl2 || !host_path.is_absolute() {
            return None;
        }
        let norm = normalize_lexical(host_path);
        for (&drive, mount_root) in &self.wsl_drives {
            if let Some((_, rem)) = strip_prefix_components(&norm, mount_root, true) {
                let drive_upper = drive.to_ascii_uppercase();
                let mut out = format!("{drive_upper}:\\");
                let mut first = true;
                for comp in rem.components() {
                    if let Component::Normal(seg) = comp {
                        if !first {
                            out.push('\\');
                        }
                        out.push_str(&seg.to_string_lossy());
                        first = false;
                    }
                }
                return Some(out);
            }
        }
        None
    }

    /// Span-based mixed Chinese/English/quoted path rewriter for pasted terminal text.
    ///
    /// - Rewrites `file://` URIs pointing at projected host paths.
    /// - Rewrites WSL UNC paths (`\\wsl.localhost\<distro>\...`, `\\wsl$\<distro>\...`)
    ///   for the active WSL2 distribution.
    /// - Rewrites Windows paths (`C:\Users\<WinUser>\...`, `C:/Users/<WinUser>/...`,
    ///   `\\?\C:\...`, `D:\foo\bar`) ONLY for discovered `wsl_drives`.
    /// - Rewrites Unix absolute host paths (`/Users/<real_user>/...`, `/home/<real_user>/...`,
    ///   `/root/...`, `/mnt/c/Users/<WinUser>/...`, including unquoted paths with spaces on disk)
    ///   to their virtual equivalents.
    /// - Preserves surrounding quotes, CJK prose, whitespace, and never corrupts URLs or `scp` targets.
    pub fn rewrite_pasted_text(&self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }

        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let len = input.len();
        let mut cursor = 0usize;
        let mut i = 0usize;

        while i < len {
            let ch = input[i..].chars().next().unwrap();
            let at_boundary = is_path_start_boundary(input, i, ch);

            // 1) Quoted host path (`"..."` or `'...'`), preserving surrounding quotes.
            if at_boundary && (ch == '"' || ch == '\'') {
                if let Some((end, replacement)) = self.try_rewrite_quoted_span(input, i, ch) {
                    out.push_str(&input[cursor..i]);
                    out.push_str(&replacement);
                    cursor = end;
                    i = end;
                    continue;
                }
                // Not a single quoted host path (e.g. a quoted sentence); advance past the
                // opening quote so any paths nested inside the sentence are still scanned.
                i += ch.len_utf8();
                continue;
            }

            // 2) `file://` or `file:/` URI (`file:///Users/...`, `file:/Users/...`,
            //    `file://localhost/Users/...`, `file:///C:/...`, `file://wsl.localhost/...`).
            if at_boundary && matches!(ch, 'f' | 'F') && starts_with_ascii_ci(&input[i..], "file:/")
            {
                if let Some((end, replacement)) = self.try_rewrite_file_uri(input, i) {
                    if replacement != input[i..end] {
                        out.push_str(&input[cursor..i]);
                        out.push_str(&replacement);
                        cursor = end;
                    }
                    i = end.max(i + 1);
                    continue;
                }
            }

            // 3) Unquoted WSL UNC path (`\\wsl.localhost\<distro>\...`, `\\wsl$\<distro>\...`,
            //    `//wsl.localhost/<distro>/...`, `\\?\UNC\wsl.localhost\<distro>\...`).
            if at_boundary
                && self.kind == OsProjectionKind::Wsl2
                && self.wsl_distro_name.is_some()
                && (ch == '\\' || ch == '/')
                && parse_wsl_unc_prefix(&input[i..]).is_some()
            {
                let (end, raw) = self.scan_unquoted_wsl_unc_path(input, i);
                if let Some(virt) = self.translate_wsl_unc_path(&raw) {
                    if virt != raw {
                        out.push_str(&input[cursor..i]);
                        out.push_str(&virt);
                        cursor = end;
                    }
                }
                i = end.max(i + 1);
                continue;
            }

            // 4) Unquoted Windows drive-rooted path (`C:\...`, `D:/...`, `\\?\C:\...`),
            //    only if drive is discovered.
            if at_boundary {
                if let Some(drive) = windows_drive_or_ext_prefix(&input[i..]) {
                    if self.wsl_drives.contains_key(&drive) {
                        let (end, raw) = self.scan_unquoted_windows_path(input, i);
                        if let Some(virt) = self.translate_windows_path(&raw) {
                            if virt != raw {
                                out.push_str(&input[cursor..i]);
                                out.push_str(&virt);
                                cursor = end;
                            }
                        }
                        i = end.max(i + 1);
                        continue;
                    }
                }
            }

            // 5) Unquoted Unix absolute path (`/foo/bar`, never `//...`).
            if at_boundary && ch == '/' && (i + 1 >= len || bytes[i + 1] != b'/') {
                let (end, raw, has_escapes) = self.scan_unquoted_unix_path(input, i);
                if let Some(virt) = self.translate_unix_path_for_paste(&raw, has_escapes) {
                    if virt != input[i..end] {
                        out.push_str(&input[cursor..i]);
                        out.push_str(&virt);
                        cursor = end;
                    }
                }
                i = end.max(i + 1);
                continue;
            }

            i += ch.len_utf8();
        }

        out.push_str(&input[cursor..]);
        out
    }

    fn try_rewrite_quoted_span(&self, input: &str, start: usize, quote: char) -> Option<(usize, String)> {
        let len = input.len();
        let inner_start = start + quote.len_utf8();
        if inner_start >= len {
            return None;
        }
        let inner_slice = &input[inner_start..];
        let is_file_uri = starts_with_ascii_ci(inner_slice, "file:/");
        let is_wsl_unc = self.kind == OsProjectionKind::Wsl2
            && self.wsl_distro_name.is_some()
            && parse_wsl_unc_prefix(inner_slice).is_some();
        let is_win = !is_wsl_unc && windows_drive_or_ext_prefix(inner_slice).is_some();
        let is_unix = !is_wsl_unc && inner_slice.starts_with('/') && !inner_slice.starts_with("//");
        if !is_file_uri && !is_wsl_unc && !is_win && !is_unix {
            return None;
        }

        let literal_backslash = quote == '"' && (is_win || is_wsl_unc);
        let mut j = inner_start;
        let mut raw = String::new();
        let mut closed = false;

        while j < len {
            let c = input[j..].chars().next().unwrap();
            let clen = c.len_utf8();
            if c == '\n' || c == '\r' {
                return None;
            }
            if c == quote {
                j += clen;
                closed = true;
                break;
            }
            if quote == '"' && !literal_backslash && c == '\\' {
                if j + 1 >= len {
                    return None;
                }
                let next_c = input[j + 1..].chars().next().unwrap();
                raw.push(next_c);
                j += 1 + next_c.len_utf8();
            } else {
                raw.push(c);
                j += clen;
            }
        }

        if !closed || raw.is_empty() {
            return None;
        }
        // Quoted colon-separated Unix path lists (`PATH="/Users/alice/a:/Users/alice/b"`)
        // must fall through to per-segment scanning inside the quotes so every entry is rewritten.
        if is_unix && raw.contains(":/") {
            return None;
        }

        let translated = if is_file_uri {
            let (uri_end, rewritten) = self.try_rewrite_file_uri(&raw, 0)?;
            if uri_end != raw.len() {
                return None;
            }
            if rewritten == raw {
                return Some((j, input[start..j].to_string()));
            }
            rewritten
        } else if is_wsl_unc {
            self.translate_wsl_unc_path(&raw)?
        } else if is_win {
            self.translate_windows_path(&raw)?
        } else {
            let virt = self.host_to_virtual(Path::new(&raw))?;
            let virt_str = virt.to_string_lossy().into_owned();
            if virt_str == raw {
                return Some((j, input[start..j].to_string()));
            }
            virt_str
        };

        let wrapped = if quote == '"' {
            format!("\"{}\"", translated.replace('"', "\\\""))
        } else {
            format!("'{translated}'")
        };
        Some((j, wrapped))
    }

    fn try_rewrite_file_uri(&self, input: &str, start: usize) -> Option<(usize, String)> {
        let slice = &input[start..];
        let scheme_len = if starts_with_ascii_ci(slice, "file://") {
            7
        } else if starts_with_ascii_ci(slice, "file:/") {
            5
        } else {
            return None;
        };
        if slice.len() <= scheme_len {
            return None;
        }
        let mut end = start + scheme_len;
        let mut open_parens = 0usize;
        while end < input.len() {
            let c = input[end..].chars().next().unwrap();
            if c.is_whitespace()
                || matches!(c, '"' | '\'' | ']' | '}' | '<' | '>')
                || is_hard_path_delim(c)
            {
                break;
            }
            if c == '(' {
                open_parens += 1;
            } else if c == ')' {
                if open_parens == 0 {
                    break;
                }
                open_parens -= 1;
            }
            end += c.len_utf8();
        }
        while end > start + scheme_len + 1 {
            let last = input[start..end].chars().next_back()?;
            if matches!(last, ',' | ';' | '.' | '!' | '?') {
                end -= last.len_utf8();
            } else {
                break;
            }
        }
        let raw_uri = &input[start..end];
        let scheme = &raw_uri[..scheme_len];
        let rest = &raw_uri[scheme_len..];
        let (authority, path_and_suffix, is_unc_authority) = if scheme_len == 5 {
            if !rest.starts_with('/') {
                return None;
            }
            ("", rest, false)
        } else if rest.starts_with('/') {
            ("", rest, false)
        } else if starts_with_ascii_ci(rest, "localhost/") {
            (&rest[..9], &rest[9..], false)
        } else if self.kind == OsProjectionKind::Wsl2
            && self.wsl_distro_name.is_some()
            && (starts_with_ascii_ci(rest, "wsl.localhost/") || starts_with_ascii_ci(rest, "wsl$/"))
        {
            ("", rest, true)
        } else {
            return None;
        };

        let suffix_pos = path_and_suffix
            .find(['?', '#'])
            .unwrap_or(path_and_suffix.len());
        let raw_path = &path_and_suffix[..suffix_pos];
        let suffix = &path_and_suffix[suffix_pos..];
        let decoded = percent_decode_utf8(raw_path)?;

        let virt_str = if is_unc_authority {
            let unc = format!("//{decoded}");
            self.translate_wsl_unc_path(&unc)?
        } else if self.kind == OsProjectionKind::Wsl2
            && self.wsl_distro_name.is_some()
            && parse_wsl_unc_prefix(&decoded).is_some()
        {
            self.translate_wsl_unc_path(&decoded)?
        } else if self.kind == OsProjectionKind::Wsl2
            && decoded.starts_with('/')
            && is_windows_drive_prefix(&decoded[1..])
        {
            self.translate_windows_path(&decoded[1..])?
        } else {
            let host = Path::new(&decoded);
            let virt = self.host_to_virtual(host)?;
            let v = virt.to_string_lossy().into_owned();
            if v == decoded {
                return Some((end, raw_uri.to_string()));
            }
            v
        };

        let preserve_raw_non_ascii = raw_path.chars().any(|c| !c.is_ascii());
        let encoded_virt = percent_encode_file_uri_path(&virt_str, preserve_raw_non_ascii);
        Some((end, format!("{scheme}{authority}{encoded_virt}{suffix}")))
    }

    fn file_uri_to_host(&self, raw_uri: &str) -> Option<PathBuf> {
        let scheme_len = if starts_with_ascii_ci(raw_uri, "file://") {
            7
        } else if starts_with_ascii_ci(raw_uri, "file:/") {
            5
        } else {
            return None;
        };
        if raw_uri.len() <= scheme_len {
            return None;
        }
        let rest = &raw_uri[scheme_len..];
        let (path_and_suffix, is_unc_authority) = if scheme_len == 5 {
            if !rest.starts_with('/') {
                return None;
            }
            (rest, false)
        } else if rest.starts_with('/') {
            (rest, false)
        } else if starts_with_ascii_ci(rest, "localhost/") {
            (&rest[9..], false)
        } else if self.kind == OsProjectionKind::Wsl2
            && self.wsl_distro_name.is_some()
            && (starts_with_ascii_ci(rest, "wsl.localhost/") || starts_with_ascii_ci(rest, "wsl$/"))
        {
            (rest, true)
        } else {
            return None;
        };
        let suffix_pos = path_and_suffix
            .find(['?', '#'])
            .unwrap_or(path_and_suffix.len());
        let decoded = percent_decode_utf8(&path_and_suffix[..suffix_pos])?;
        if is_unc_authority {
            return self.wsl_unc_to_host(&format!("//{decoded}"));
        }
        if self.kind == OsProjectionKind::Wsl2
            && self.wsl_distro_name.is_some()
            && parse_wsl_unc_prefix(&decoded).is_some()
        {
            return self.wsl_unc_to_host(&decoded);
        }
        if self.kind == OsProjectionKind::Wsl2
            && decoded.starts_with('/')
            && is_windows_drive_prefix(&decoded[1..])
        {
            return self.windows_path_to_host(&decoded[1..]);
        }
        let p = PathBuf::from(&decoded);
        p.is_absolute().then_some(p)
    }

    fn wsl_unc_to_host(&self, raw: &str) -> Option<PathBuf> {
        if self.kind != OsProjectionKind::Wsl2 {
            return None;
        }
        let expected_distro = self.wsl_distro_name.as_deref()?;
        let (consumed, distro) = parse_wsl_unc_prefix(raw)?;
        if !distro.eq_ignore_ascii_case(expected_distro) {
            return None;
        }
        let rest = &raw[consumed..];
        let mut out = PathBuf::from("/");
        for seg in rest.split(['\\', '/']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            out.push(seg);
        }
        Some(out)
    }

    fn translate_wsl_unc_path(&self, raw: &str) -> Option<String> {
        let host = self.wsl_unc_to_host(raw)?;
        let virt = self.host_to_virtual(&host).unwrap_or(host);
        Some(virt.to_string_lossy().into_owned())
    }

    fn translate_windows_path(&self, raw: &str) -> Option<String> {
        let host = self.windows_path_to_host(raw)?;
        let virt = self.host_to_virtual(&host)?;
        Some(virt.to_string_lossy().into_owned())
    }

    fn windows_path_to_host(&self, raw: &str) -> Option<PathBuf> {
        let stripped = strip_windows_extended_prefix(raw);
        if !is_windows_drive_prefix(stripped) {
            return None;
        }
        let drive = (stripped.as_bytes()[0] as char).to_ascii_lowercase();
        let mount_root = self.wsl_drives.get(&drive)?;
        let rest = &stripped[3..];
        let mut out = mount_root.clone();
        for seg in rest.split(['\\', '/']) {
            if seg.is_empty() || seg == "." {
                continue;
            }
            out.push(seg);
        }
        Some(out)
    }

    fn translate_unix_path_for_paste(&self, raw: &str, has_escapes: bool) -> Option<String> {
        let p = Path::new(raw);
        if !p.is_absolute() {
            return None;
        }
        let virt = self.host_to_virtual(p)?;
        let virt_str = virt.to_string_lossy();
        if virt_str == raw {
            return None;
        }
        if has_escapes {
            Some(escape_unquoted_shell_path(&virt_str))
        } else {
            Some(virt_str.into_owned())
        }
    }

    fn scan_unquoted_wsl_unc_path(&self, input: &str, start: usize) -> (usize, String) {
        const MAX_SPACE_PROBE_BYTES: usize = 512;
        let len = input.len();
        let min_len = parse_wsl_unc_prefix(&input[start..])
            .map(|(n, _)| n)
            .unwrap_or(3);
        let profile_floor = self.match_wsl_unc_profile_prefix(&input[start..]);
        let mut limit = start;
        let mut cand_ends: Vec<usize> = Vec::new();
        let mut first_ws_end: Option<usize> = None;
        let mut prev_was_ascii_path_char = false;

        while limit < len {
            if first_ws_end.is_some() && limit.saturating_sub(start) >= MAX_SPACE_PROBE_BYTES {
                break;
            }
            let c = input[limit..].chars().next().unwrap();
            let in_profile = limit < start + profile_floor;
            if matches!(c, '\r' | '\n' | '"') || (!in_profile && (c == '\'' || is_hard_path_delim(c)))
            {
                break;
            }
            if c.is_whitespace() {
                if !in_profile {
                    if first_ws_end.is_none() {
                        first_ws_end = Some(limit);
                    }
                    if cand_ends.len() < 12 && cand_ends.last().copied() != Some(limit) {
                        cand_ends.push(limit);
                    }
                }
                prev_was_ascii_path_char = false;
            } else {
                if !in_profile
                    && prev_was_ascii_path_char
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

        for &raw_end in cand_ends.iter().rev() {
            let mut end = raw_end;
            loop {
                let slice = &input[start..end];
                if let Some(host) = self.wsl_unc_to_host(slice) {
                    if path_exists_or_with_line_col(&host) {
                        return (end, slice.to_string());
                    }
                }
                let Some(last) = slice.chars().next_back() else {
                    break;
                };
                if end > start + min_len && is_trailing_sentence_punct(last) {
                    end -= last.len_utf8();
                } else {
                    break;
                }
            }
        }

        let mut end = first_ws_end.unwrap_or(limit);
        end = trim_trailing_cjk_after_ext(input, start, end);
        while end > start + min_len {
            let slice = &input[start..end];
            let Some(last) = slice.chars().next_back() else {
                break;
            };
            if is_trailing_sentence_punct(last) {
                end -= last.len_utf8();
            } else {
                break;
            }
        }
        (end, input[start..end].to_string())
    }

    fn scan_unquoted_windows_path(&self, input: &str, start: usize) -> (usize, String) {
        const MAX_SPACE_PROBE_BYTES: usize = 512;
        let len = input.len();
        let min_len = if input[start..].starts_with(r"\\?\") {
            7
        } else {
            3
        };
        let profile_floor = self.match_windows_profile_prefix(&input[start..]);
        let mut limit = start;
        let mut cand_ends: Vec<usize> = Vec::new();
        let mut first_ws_end: Option<usize> = None;
        let mut prev_was_ascii_path_char = false;

        while limit < len {
            if first_ws_end.is_some() && limit.saturating_sub(start) >= MAX_SPACE_PROBE_BYTES {
                break;
            }
            let c = input[limit..].chars().next().unwrap();
            let in_profile = limit < start + profile_floor;
            if matches!(c, '\r' | '\n' | '"') || (!in_profile && (c == '\'' || is_hard_path_delim(c)))
            {
                break;
            }
            if c.is_whitespace() {
                if !in_profile {
                    if first_ws_end.is_none() {
                        first_ws_end = Some(limit);
                    }
                    if cand_ends.len() < 12 && cand_ends.last().copied() != Some(limit) {
                        cand_ends.push(limit);
                    }
                }
                prev_was_ascii_path_char = false;
            } else {
                if !in_profile
                    && prev_was_ascii_path_char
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

        // Probe longest -> shortest candidate prefixes against the actual host filesystem
        // so unquoted Windows paths with spaces (e.g. `C:\Users\me\My Docs\shot.png 帮我看`)
        // match cleanly without swallowing trailing prose.
        for &raw_end in cand_ends.iter().rev() {
            let mut end = raw_end;
            loop {
                let slice = &input[start..end];
                if let Some(host) = self.windows_path_to_host(slice) {
                    if path_exists_or_with_line_col(&host) {
                        return (end, slice.to_string());
                    }
                }
                let Some(last) = slice.chars().next_back() else {
                    break;
                };
                if end > start + min_len && is_trailing_sentence_punct(last) {
                    end -= last.len_utf8();
                } else {
                    break;
                }
            }
        }

        // Fallback when path doesn't exist on disk: stop at first whitespace, strip trailing
        // punctuation and any CJK prose glued immediately after an ASCII file extension.
        let mut end = first_ws_end.unwrap_or(limit);
        end = trim_trailing_cjk_after_ext(input, start, end);
        while end > start + min_len {
            let slice = &input[start..end];
            let Some(last) = slice.chars().next_back() else {
                break;
            };
            if is_trailing_sentence_punct(last) {
                end -= last.len_utf8();
            } else {
                break;
            }
        }
        (end, input[start..end].to_string())
    }

    fn scan_unquoted_unix_path(&self, input: &str, start: usize) -> (usize, String, bool) {
        let len = input.len();
        let mut j = start;
        let mut raw = String::new();
        let mut has_escapes = false;

        // If the slice begins with a configured rewritable host prefix (which may contain
        // spaces or apostrophes like `/mnt/c/Users/John Doe` or `/Users/O'Connor`), advance
        // past that exact prefix before breaking on whitespace or `'`.
        let profile_floor = self.match_rewritable_unix_profile_prefix(&input[start..]);

        while j < len {
            let c = input[j..].chars().next().unwrap();
            let clen = c.len_utf8();
            let in_profile = j < start + profile_floor;
            if c == '\\' {
                let next_idx = j + clen;
                if next_idx >= len {
                    break;
                }
                let next_c = input[next_idx..].chars().next().unwrap();
                if next_c == '\n' || next_c == '\r' {
                    break;
                }
                raw.push(next_c);
                has_escapes = true;
                j = next_idx + next_c.len_utf8();
            } else if c == ':' && j + clen < len && input.as_bytes()[j + clen] == b'/' {
                // Stop before `:/` so colon-separated Unix path lists (`PATH=/root/a:/root/b`)
                // rewrite every segment independently while preserving `file.rs:42:10`.
                break;
            } else if c.is_whitespace() && !in_profile {
                break;
            } else if matches!(c, '\r' | '\n' | '"') || (!in_profile && (c == '\'' || is_hard_path_delim(c)))
            {
                break;
            } else {
                raw.push(c);
                j += clen;
            }
        }

        // For unescaped Unix paths starting with a rewritable host prefix, probe across spaces
        // against the host filesystem (longest -> shortest) just like Windows paths, so
        // Finder "Copy as Pathname" (`/Users/me/My Work/shot 1.png 帮我看`) works verbatim.
        if !has_escapes && self.starts_with_rewritable_unix_prefix(&input[start..]) {
            if let Some((space_end, space_raw)) =
                self.probe_unquoted_unix_path_with_spaces(input, start, j)
            {
                return (space_end, space_raw, false);
            }
        }

        let (end, trimmed_raw) = trim_unix_span_suffix(input, start, j, raw, has_escapes);
        (end, trimmed_raw, has_escapes)
    }

    fn match_windows_profile_prefix(&self, slice: &str) -> usize {
        let Some((drive, ref profile_host)) = self.wsl_win_user_profile else {
            return 0;
        };
        let Some(win_prefix) = self.host_to_windows_path(profile_host) else {
            return 0;
        };
        let ext_offset = if slice.starts_with(r"\\?\") { 4 } else { 0 };
        let body = &slice[ext_offset..];
        if body.len() < win_prefix.len() || !body.is_char_boundary(win_prefix.len()) {
            return 0;
        }
        let body_bytes = body.as_bytes();
        if (body_bytes[0] as char).to_ascii_lowercase() != drive || body_bytes[1] != b':' {
            return 0;
        }
        let matches = body.as_bytes()[..win_prefix.len()]
            .iter()
            .zip(win_prefix.as_bytes())
            .all(|(&a, &b)| {
                a.eq_ignore_ascii_case(&b)
                    || ((a == b'/' || a == b'\\') && (b == b'/' || b == b'\\'))
            });
        if !matches {
            return 0;
        }
        let matched_len = ext_offset + win_prefix.len();
        if slice.len() == matched_len {
            return matched_len;
        }
        let next = slice[matched_len..].chars().next().unwrap();
        if matches!(next, '\\' | '/' | '"' | '\'')
            || next.is_whitespace()
            || is_hard_path_delim(next)
            || is_trailing_sentence_punct(next)
        {
            matched_len
        } else {
            0
        }
    }

    fn match_wsl_unc_profile_prefix(&self, slice: &str) -> usize {
        let Some(expected_distro) = self.wsl_distro_name.as_deref() else {
            return 0;
        };
        let Some((consumed, distro)) = parse_wsl_unc_prefix(slice) else {
            return 0;
        };
        if !distro.eq_ignore_ascii_case(expected_distro) {
            return 0;
        }
        let rest = &slice[consumed..];
        let mut best = 0usize;
        for rule in self.rules.iter().chain(self.host_aliases.iter()) {
            if rule.host_prefix == rule.virtual_prefix {
                continue;
            }
            let prefix_str = rule.host_prefix.to_string_lossy();
            let ci = self.rule_case_insensitive(rule.kind);
            if rest.len() < prefix_str.len() || !rest.is_char_boundary(prefix_str.len()) {
                continue;
            }
            let matches = rest.as_bytes()[..prefix_str.len()]
                .iter()
                .zip(prefix_str.as_bytes())
                .all(|(&a, &b)| {
                    let sep_match = (a == b'/' || a == b'\\') && (b == b'/' || b == b'\\');
                    sep_match || if ci { a.eq_ignore_ascii_case(&b) } else { a == b }
                });
            if !matches {
                continue;
            }
            let candidate_len = consumed + prefix_str.len();
            if slice.len() == candidate_len {
                best = best.max(candidate_len);
            } else {
                let next = slice[candidate_len..].chars().next().unwrap();
                if matches!(next, '\\' | '/' | '"' | '\'')
                    || next.is_whitespace()
                    || is_hard_path_delim(next)
                    || is_trailing_sentence_punct(next)
                {
                    best = best.max(candidate_len);
                }
            }
        }
        best
    }

    fn match_rewritable_unix_profile_prefix(&self, slice: &str) -> usize {
        let mut best = 0usize;
        for rule in self.rules.iter().chain(self.host_aliases.iter()) {
            if rule.host_prefix == rule.virtual_prefix {
                continue;
            }
            let prefix_str = rule.host_prefix.to_string_lossy();
            let ci = self.rule_case_insensitive(rule.kind);
            if starts_with_path_prefix_boundary(slice, &prefix_str, ci) && prefix_str.len() > best {
                best = prefix_str.len();
            }
        }
        best
    }

    fn starts_with_rewritable_unix_prefix(&self, slice: &str) -> bool {
        for rule in self.rules.iter().chain(self.host_aliases.iter()) {
            if rule.host_prefix == rule.virtual_prefix {
                continue;
            }
            let prefix_str = rule.host_prefix.to_string_lossy();
            let ci = self.rule_case_insensitive(rule.kind);
            if starts_with_path_prefix_boundary(slice, &prefix_str, ci) {
                return true;
            }
        }
        false
    }

    fn probe_unquoted_unix_path_with_spaces(
        &self,
        input: &str,
        start: usize,
        single_token_end: usize,
    ) -> Option<(usize, String)> {
        let len = input.len();
        // Only probe if whitespace actually follows within the line.
        if single_token_end >= len {
            return None;
        }
        let next_ch = input[single_token_end..].chars().next()?;
        if !next_ch.is_whitespace() || matches!(next_ch, '\r' | '\n') {
            return None;
        }

        const MAX_SPACE_PROBE_BYTES: usize = 512;
        let mut limit = start;
        let mut cand_ends: Vec<usize> = Vec::new();
        let mut prev_was_ascii_path_char = false;

        while limit < len && limit.saturating_sub(start) < MAX_SPACE_PROBE_BYTES {
            let c = input[limit..].chars().next().unwrap();
            if matches!(c, '\r' | '\n' | '"' | '\'') || is_hard_path_delim(c) {
                break;
            }
            if c.is_whitespace() {
                if limit > single_token_end
                    && cand_ends.len() < 12
                    && cand_ends.last().copied() != Some(limit)
                {
                    cand_ends.push(limit);
                }
                prev_was_ascii_path_char = false;
            } else {
                if limit > single_token_end
                    && prev_was_ascii_path_char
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
        if limit > single_token_end && cand_ends.last().copied() != Some(limit) {
            cand_ends.push(limit);
        }

        for &raw_end in cand_ends.iter().rev() {
            let mut end = raw_end;
            loop {
                let slice = &input[start..end];
                if path_exists_or_with_line_col(Path::new(slice)) {
                    return Some((end, slice.to_string()));
                }
                let Some(last) = slice.chars().next_back() else {
                    break;
                };
                if end > single_token_end && is_trailing_sentence_punct(last) {
                    end -= last.len_utf8();
                } else {
                    break;
                }
            }
        }
        None
    }
}

fn trim_unix_span_suffix(
    input: &str,
    start: usize,
    mut end: usize,
    mut raw: String,
    has_escapes: bool,
) -> (usize, String) {
    if fs::symlink_metadata(Path::new(&raw)).is_ok() {
        return (end, raw);
    }

    if !has_escapes {
        let cjk_trimmed = trim_trailing_cjk_after_ext(input, start, end);
        if cjk_trimmed < end {
            end = cjk_trimmed;
            raw = input[start..end].to_string();
        }
    }

    while end > start + 1 {
        let Some(last_raw) = raw.chars().next_back() else {
            break;
        };
        let Some(last_src) = input[start..end].chars().next_back() else {
            break;
        };
        if last_raw == last_src && is_trailing_sentence_punct(last_raw) {
            // Preserve trailing escaped characters (e.g. `\.`) by checking byte before `last_src`.
            let prev_end = end - last_src.len_utf8();
            if has_escapes
                && prev_end > start
                && input.as_bytes()[prev_end - 1] == b'\\'
            {
                break;
            }
            raw.pop();
            end = prev_end;
            if fs::symlink_metadata(Path::new(&raw)).is_ok() {
                break;
            }
        } else {
            break;
        }
    }

    (end, raw)
}

/// Splits trailing CJK prose glued immediately onto an ASCII file extension
/// (e.g. `C:\Users\me\img.png帮我看` -> `C:\Users\me\img.png`, or
/// `/home/me/报告.md帮我改` -> `/home/me/报告.md`), while preserving Chinese
/// filenames and directory segments such as `C:\Users\me\桌面\截图.png` or
/// `C:\Users\me\v1.2中文名.txt`.
fn trim_trailing_cjk_after_ext(input: &str, start: usize, end: usize) -> usize {
    let slice = &input[start..end];
    let last_sep = slice.rfind(['/', '\\']).map(|idx| idx + 1).unwrap_or(0);
    let tail = &slice[last_sep..];

    let Some(dot_rel) = tail.rfind('.') else {
        return end;
    };
    if dot_rel == 0 {
        return end;
    }
    let after_dot = &tail[dot_rel + 1..];
    let mut ext_len = 0usize;
    let mut cjk_start_rel: Option<usize> = None;

    for (idx, ch) in after_dot.char_indices() {
        if ch.is_ascii_alphanumeric() {
            ext_len += 1;
        } else if is_cjk_ideograph(ch) {
            if (1..=8).contains(&ext_len) {
                cjk_start_rel = Some(idx);
            }
            break;
        } else {
            break;
        }
    }

    if let Some(cjk_rel) = cjk_start_rel {
        // Only trim if there is no later extension/separator in the trailing text.
        let trailing = &after_dot[cjk_rel..];
        if !trailing.contains(['.', '/', '\\']) {
            return start + last_sep + dot_rel + 1 + cjk_rel;
        }
    }

    end
}

fn escape_unquoted_shell_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        if matches!(
            ch,
            ' ' | '\t' | '\\' | '"' | '\'' | '(' | ')' | '[' | ']' | '&' | ';' | '$' | '!' | '*' | '?'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn is_path_start_boundary(s: &str, byte_idx: usize, next_ch: char) -> bool {
    if byte_idx == 0 {
        return true;
    }
    let Some(prev) = s[..byte_idx].chars().next_back() else {
        return true;
    };
    if prev == ':' {
        // Allow colon-separated Unix PATH lists (`PATH=/root/a:/root/b` or `/root/a:/root/b`)
        // without corrupting `scp user@host:/root/a` or `https://...` or `E:/foo`.
        if next_ch == '/' {
            return is_colon_path_list_entry(&s[..byte_idx]);
        }
        return false;
    }
    !(prev.is_ascii_alphanumeric() || matches!(prev, '_' | '.' | '/' | '\\'))
}

fn is_colon_path_list_entry(before_colon_inclusive: &str) -> bool {
    let before = before_colon_inclusive.strip_suffix(':').unwrap_or("");
    if before.is_empty() {
        return false;
    }
    // Find the start of the enclosing whitespace-delimited token (skipping `\ ` escaped spaces).
    let b = before.as_bytes();
    let mut tok_start = before.len();
    for (idx, c) in before.char_indices().rev() {
        if matches!(c, '"' | '\'' | '\r' | '\n') {
            break;
        }
        if c.is_whitespace() && !(idx > 0 && b[idx - 1] == b'\\') {
            break;
        }
        tok_start = idx;
    }
    let whole_token = &before[tok_start..];
    // Never rewrite paths inside a URL like `https://example.test/a:/Users/alice/x`.
    if whole_token.contains("://") {
        return false;
    }
    // Handle `PATH=:/Users/alice/b` (leading empty colon entry after `=`).
    if whole_token.ends_with('=') {
        return true;
    }
    // Find the segment immediately preceding this `:` (delimited by `:` or `=`).
    let seg_start = whole_token
        .rfind([':', '='])
        .map(|i| i + 1)
        .unwrap_or(0);
    let seg = &whole_token[seg_start..];
    // Must itself look like a Unix path (`/foo/bar` or `~/foo`) and not an `scp user@host` spec.
    (seg.starts_with('/') || seg.starts_with("~/")) && !seg.contains('@')
}

fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    let sb = s.as_bytes();
    let pb = prefix.as_bytes();
    sb.len() >= pb.len() && sb[..pb.len()].eq_ignore_ascii_case(pb)
}

fn path_exists_or_with_line_col(path: &Path) -> bool {
    if fs::symlink_metadata(path).is_ok() {
        return true;
    }
    let Some(s) = path.to_str() else {
        return false;
    };
    if let Some(stripped) = strip_line_col_suffix(s) {
        return fs::symlink_metadata(Path::new(stripped)).is_ok();
    }
    false
}

fn strip_line_col_suffix(s: &str) -> Option<&str> {
    // Strip trailing `:line` or `:line:col` where each component is ASCII digits.
    let (head1, tail1) = s.rsplit_once(':')?;
    if tail1.is_empty() || !tail1.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some((head2, tail2)) = head1.rsplit_once(':') {
        if !tail2.is_empty() && tail2.bytes().all(|b| b.is_ascii_digit()) && !head2.is_empty() {
            return Some(head2);
        }
    }
    (!head1.is_empty()).then_some(head1)
}

fn starts_or_prefix_ci(candidate: &str, target: &str) -> bool {
    let cb = candidate.as_bytes();
    let tb = target.as_bytes();
    let min_len = cb.len().min(tb.len());
    cb[..min_len].eq_ignore_ascii_case(&tb[..min_len])
}

fn unix_prefix_matches_or_partial(candidate: &str, prefix: &str, ci: bool) -> bool {
    if candidate.len() <= prefix.len() {
        if !prefix.is_char_boundary(candidate.len()) {
            return false;
        }
        let p = &prefix[..candidate.len()];
        if ci {
            candidate.eq_ignore_ascii_case(p)
        } else {
            candidate == p
        }
    } else {
        starts_with_path_prefix_boundary(candidate, prefix, ci)
    }
}

fn starts_with_path_prefix_boundary(candidate: &str, prefix: &str, ci: bool) -> bool {
    if candidate.len() < prefix.len() || !candidate.is_char_boundary(prefix.len()) {
        return false;
    }
    let head = &candidate[..prefix.len()];
    let eq = if ci {
        head.eq_ignore_ascii_case(prefix)
    } else {
        head == prefix
    };
    if !eq {
        return false;
    }
    if candidate.len() == prefix.len() {
        return true;
    }
    let next = candidate[prefix.len()..].chars().next().unwrap();
    next == '/'
        || next.is_whitespace()
        || matches!(next, '"' | '\'' | ':' | '\\')
        || is_hard_path_delim(next)
        || is_trailing_sentence_punct(next)
}

fn strip_windows_extended_prefix(s: &str) -> &str {
    if s.len() >= 7 && s.starts_with(r"\\?\") && is_windows_drive_prefix(&s[4..]) {
        &s[4..]
    } else {
        s
    }
}

fn windows_drive_or_ext_prefix(s: &str) -> Option<char> {
    let stripped = strip_windows_extended_prefix(s);
    if is_windows_drive_prefix(stripped) {
        Some((stripped.as_bytes()[0] as char).to_ascii_lowercase())
    } else {
        None
    }
}

/// Parses a Windows WSL UNC prefix (`\\wsl.localhost\<distro>`, `\\wsl$\<distro>`,
/// `//wsl.localhost/<distro>`, `//wsl$/<distro>`, `\\?\UNC\wsl.localhost\<distro>`,
/// `\\?\UNC\wsl$\<distro>`) and returns `(bytes_consumed_through_distro, distro_name)`.
fn parse_wsl_unc_prefix(s: &str) -> Option<(usize, &str)> {
    const PREFIXES: &[&str] = &[
        r"\\?\UNC\wsl.localhost\",
        r"\\?\UNC\wsl$\",
        r"\\wsl.localhost\",
        r"\\wsl$\",
        "//wsl.localhost/",
        "//wsl$/",
    ];
    for p in PREFIXES {
        if s.len() > p.len()
            && s.is_char_boundary(p.len())
            && s[..p.len()].eq_ignore_ascii_case(p)
        {
            let rest = &s[p.len()..];
            let distro_end = rest
                .find(|c: char| {
                    matches!(c, '\\' | '/' | '"' | '\'' | '\r' | '\n')
                        || c.is_whitespace()
                        || is_hard_path_delim(c)
                })
                .unwrap_or(rest.len());
            if distro_end == 0 {
                return None;
            }
            let distro = &rest[..distro_end];
            return Some((p.len() + distro_end, distro));
        }
    }
    None
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let b = input.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = (b[i + 1] as char).to_digit(16)?;
            let lo = (b[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn percent_encode_file_uri_path(path: &str, preserve_raw_non_ascii: bool) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    for ch in path.chars() {
        if !ch.is_ascii() && preserve_raw_non_ascii {
            out.push(ch);
            continue;
        }
        let mut buf = [0u8; 4];
        for &byte in ch.encode_utf8(&mut buf).as_bytes() {
            let safe = byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'/' | b'-' | b'.' | b'_' | b'~' | b':' | b'@' | b'!' | b'$' | b'&'
                        | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
                );
            if safe {
                out.push(byte as char);
            } else {
                use std::fmt::Write as _;
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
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

fn is_trailing_sentence_punct(c: char) -> bool {
    matches!(c, ')' | ']' | '}' | ',' | ';' | '.' | '!' | '?' | ':')
}

fn is_cjk_ideograph(c: char) -> bool {
    let cp = c as u32;
    (0x2E80..=0x9FFF).contains(&cp) || (0xF900..=0xFAFF).contains(&cp)
}

fn is_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// Lexically normalizes a path (collapses `.`, resolves `..`, strips redundant slashes)
/// without touching the host filesystem.
pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut normal_depth = 0usize;
    let is_abs = path.is_absolute();

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if normal_depth > 0 {
                    out.pop();
                    normal_depth -= 1;
                } else if !is_abs {
                    out.push("..");
                }
            }
            Component::Normal(s) => {
                out.push(s);
                normal_depth += 1;
            }
        }
    }

    if out.as_os_str().is_empty() && is_abs {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Component-boundary-safe prefix stripping. Returns `(matched_component_count, remainder)`.
pub(crate) fn strip_prefix_components(
    path: &Path,
    prefix: &Path,
    case_insensitive: bool,
) -> Option<(usize, PathBuf)> {
    let p_comps: Vec<Component<'_>> = path.components().collect();
    let b_comps: Vec<Component<'_>> = prefix.components().collect();

    if b_comps.is_empty() || p_comps.len() < b_comps.len() {
        return None;
    }

    for (pc, bc) in p_comps.iter().zip(b_comps.iter()) {
        if !component_eq(*pc, *bc, case_insensitive) {
            return None;
        }
    }

    let mut rem = PathBuf::new();
    for c in &p_comps[b_comps.len()..] {
        rem.push(c.as_os_str());
    }
    Some((b_comps.len(), rem))
}

fn component_eq(a: Component<'_>, b: Component<'_>, case_insensitive: bool) -> bool {
    match (a, b) {
        (Component::RootDir, Component::RootDir) => true,
        (Component::CurDir, Component::CurDir) => true,
        (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(x), Component::Normal(y)) => os_str_eq(x, y, case_insensitive),
        (Component::Prefix(x), Component::Prefix(y)) => {
            os_str_eq(x.as_os_str(), y.as_os_str(), case_insensitive)
        }
        _ => false,
    }
}

pub(crate) fn os_str_eq(a: &OsStr, b: &OsStr, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return a == b;
    }
    let ab = a.as_encoded_bytes();
    let bb = b.as_encoded_bytes();
    ab.len() == bb.len()
        && ab
            .iter()
            .zip(bb.iter())
            .all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
}

fn join_remainder(base: &Path, rem: &Path) -> PathBuf {
    if rem.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(rem)
    }
}

fn is_wsl_proc_version(proc_version: &str) -> bool {
    let lower = proc_version.to_ascii_lowercase();
    lower.contains("microsoft") || lower.contains("wsl")
}

/// Parses `/proc/mounts` for WSL2 DrvFs drive mounts (`9p` with `aname=drvfs` or `drvfs` fstype).
fn parse_proc_mounts_wsl_drives(proc_mounts: &str) -> BTreeMap<char, PathBuf> {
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
        let unescaped = unescape_proc_mounts_field(mountpoint);
        let drive = extract_drvfs_drive_letter(source)
            .or_else(|| {
                options.split(',').find_map(|opt| {
                    opt.split(';').find_map(|sub| {
                        sub.strip_prefix("path=")
                            .and_then(extract_drvfs_drive_letter)
                    })
                })
            })
            .or_else(|| extract_single_letter_mnt_drive(Path::new(&unescaped)));

        if let Some(d) = drive {
            out.entry(d)
                .or_insert_with(|| normalize_lexical(Path::new(&unescaped)));
        }
    }
    out
}

fn extract_drvfs_drive_letter(s: &str) -> Option<char> {
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some((b[0] as char).to_ascii_lowercase())
    } else {
        None
    }
}

fn extract_single_letter_mnt_drive(mountpoint: &Path) -> Option<char> {
    let mut comps = mountpoint.components();
    if comps.next()? != Component::RootDir {
        return None;
    }
    if comps.next()?.as_os_str() != "mnt" {
        return None;
    }
    let drive_os = comps.next()?.as_os_str().to_str()?;
    if comps.next().is_some() || drive_os.len() != 1 {
        return None;
    }
    let ch = drive_os.chars().next()?;
    if ch.is_ascii_alphabetic() {
        Some(ch.to_ascii_lowercase())
    } else {
        None
    }
}

fn unescape_proc_mounts_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn is_excluded_windows_user_entry(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." || name.starts_with('.') {
        return true;
    }
    let lc = name.to_ascii_lowercase();
    WINDOWS_EXCLUDED_USER_ENTRIES.contains(&lc.as_str())
}

fn parse_windows_userprofile_env(raw: &str) -> Option<(char, String)> {
    let trimmed = raw.trim();
    if !is_windows_drive_prefix(trimmed) {
        return None;
    }
    let drive = (trimmed.as_bytes()[0] as char).to_ascii_lowercase();
    let rest = &trimmed[3..];
    let mut parts = rest.split(['\\', '/']).filter(|s| !s.is_empty());
    let first = parts.next()?;
    let user = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !first.eq_ignore_ascii_case("Users") || is_excluded_windows_user_entry(user) {
        return None;
    }
    Some((drive, user.to_string()))
}

fn extract_drvfs_users_profile(
    target: &Path,
    win_drives: &BTreeMap<char, PathBuf>,
) -> Option<(char, PathBuf)> {
    let norm = normalize_lexical(target);
    for (&letter, drive_mount) in win_drives {
        if let Some((_, rem)) = strip_prefix_components(&norm, drive_mount, true) {
            let comps: Vec<Component<'_>> = rem.components().collect();
            if comps.len() >= 2 {
                let first = comps[0].as_os_str().to_string_lossy();
                let user = comps[1].as_os_str().to_string_lossy();
                if first.eq_ignore_ascii_case("Users") && !is_excluded_windows_user_entry(&user) {
                    let profile = drive_mount
                        .join(comps[0].as_os_str())
                        .join(comps[1].as_os_str());
                    return Some((letter, profile));
                }
            }
        }
    }
    None
}

/// Generically detects the active Windows user profile inside WSL2 without
/// hardcoding any user-specific folder names (like `OneDrive`).
fn discover_wsl_win_user_profile(
    real_home: &Path,
    win_drives: &BTreeMap<char, PathBuf>,
    env_userprofile: Option<&str>,
) -> Option<(char, PathBuf)> {
    // 1) `real_home` itself lives under `<drive_mount>/Users/<WinUser>`.
    if let Some(found) = extract_drvfs_users_profile(real_home, win_drives) {
        return Some(found);
    }

    // 2) `USERPROFILE` environment variable (`C:\Users\<WinUser>`).
    if let Some(up) = env_userprofile {
        if let Some((letter, user)) = parse_windows_userprofile_env(up) {
            if let Some(drive_mount) = win_drives.get(&letter) {
                return Some((letter, drive_mount.join("Users").join(user)));
            }
        }
    }

    // 3) Symlinks directly inside `real_home` pointing to `<drive_mount>/Users/<WinUser>/...`.
    if let Ok(entries) = fs::read_dir(real_home) {
        let mut counts: BTreeMap<(char, PathBuf), usize> = BTreeMap::new();
        for ent in entries.flatten() {
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if !ft.is_symlink() {
                continue;
            }
            let Ok(link_target) = fs::read_link(ent.path()) else {
                continue;
            };
            let resolved = if link_target.is_absolute() {
                link_target
            } else {
                real_home.join(link_target)
            };
            if let Some(profile) = extract_drvfs_users_profile(&resolved, win_drives) {
                *counts.entry(profile).or_insert(0) += 1;
            }
        }
        if let Some(((letter, path), _)) = counts
            .into_iter()
            .max_by(|(ka, ca), (kb, cb)| ca.cmp(cb).then_with(|| kb.cmp(ka)))
        {
            return Some((letter, path));
        }
    }

    // 4) Non-system user directory under `<drive_mount>/Users/` (checking C: first).
    let mut ordered_drives: Vec<(char, &PathBuf)> = Vec::with_capacity(win_drives.len());
    if let Some(c_mount) = win_drives.get(&'c') {
        ordered_drives.push(('c', c_mount));
    }
    for (&letter, mount) in win_drives {
        if letter != 'c' {
            ordered_drives.push((letter, mount));
        }
    }

    let home_basename = real_home
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());

    for (letter, drive_mount) in ordered_drives {
        let users_dir = drive_mount.join("Users");
        let Ok(entries) = fs::read_dir(&users_dir) else {
            continue;
        };
        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        for ent in entries.flatten() {
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            // Skip plain files (`desktop.ini`) and Windows junctions/symlinks (`All Users`, `Default User`).
            if !ft.is_dir() {
                continue;
            }
            let name = ent.file_name().to_string_lossy().into_owned();
            if is_excluded_windows_user_entry(&name) {
                continue;
            }
            candidates.push((name, users_dir.join(ent.file_name())));
        }
        if candidates.is_empty() {
            continue;
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        if let Some(ref hb) = home_basename {
            if let Some((_, matched)) = candidates
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(hb))
            {
                return Some((letter, matched.clone()));
            }
        }
        return Some((letter, candidates[0].1.clone()));
    }

    None
}

/// Discovers non-system top-level directories under `root` (normally `/`) on pure Linux.
fn discover_linux_data_roots_in(root: &Path, real_home: &Path) -> Vec<PathBuf> {
    let norm_home = normalize_lexical(real_home);
    let mut roots = Vec::new();

    let Ok(entries) = fs::read_dir(root) else {
        return roots;
    };
    for ent in entries.flatten() {
        let name_os = ent.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name.starts_with('.') || LINUX_SYSTEM_ROOT_DIRS.contains(&name) {
            continue;
        }
        let path = ent.path();
        if fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
            let logical = PathBuf::from("/").join(name);
            if logical != norm_home {
                roots.push(logical);
            }
        }
    }
    roots.sort();
    roots
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_wsl2_table() -> ProjectionTable {
        let mut drives = BTreeMap::new();
        drives.insert('c', PathBuf::from("/mnt/c"));
        drives.insert('d', PathBuf::from("/mnt/d"));
        ProjectionTable::for_wsl2(
            PathBuf::from("/root"),
            drives,
            Some(('c', PathBuf::from("/mnt/c/Users/Alice"))),
        )
    }

    #[test]
    fn macos_cage_dir_is_deterministic_and_username_free() {
        let d1 = macos_account_cage_dir("acct-alpha@example.com");
        let d2 = macos_account_cage_dir("acct-alpha@example.com");
        let d3 = macos_account_cage_dir("acct-beta@example.com");
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);

        let s = d1.to_string_lossy();
        assert!(s.starts_with("/Users/Shared/.berth/c/"));
        let slug = d1.file_name().unwrap().to_str().unwrap();
        assert_eq!(slug.len(), 16);
        assert!(slug.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert!(!s.contains("acct-alpha"));
    }

    #[test]
    fn macos_bidirectional_projection_and_private_alias() {
        let table = ProjectionTable::for_macos(PathBuf::from("/Users/alice"));
        assert_eq!(table.kind(), OsProjectionKind::MacOsNative);
        assert_eq!(table.real_home(), Path::new("/Users/alice"));
        assert_eq!(table.virtual_home(), Path::new(MACOS_VIRTUAL_HOME));

        // Exact home & nested paths
        assert_eq!(
            table.host_to_virtual(Path::new("/Users/alice")),
            Some(PathBuf::from("/Users/Shared/dev"))
        );
        assert_eq!(
            table.host_to_virtual(Path::new("/Users/alice/Projects/app")),
            Some(PathBuf::from("/Users/Shared/dev/Projects/app"))
        );
        // `/private/Users/<user>` alias maps cleanly to virtual home
        assert_eq!(
            table.host_to_virtual(Path::new("/private/Users/alice/Projects/app")),
            Some(PathBuf::from("/Users/Shared/dev/Projects/app"))
        );
        assert_eq!(
            table.host_to_virtual(Path::new("/System/Volumes/Data/Users/alice/work")),
            Some(PathBuf::from("/Users/Shared/dev/work"))
        );
        // Reverse projection always returns canonical `/Users/alice`
        assert_eq!(
            table.virtual_to_host(Path::new("/Users/Shared/dev/Projects/app")),
            Some(PathBuf::from("/Users/alice/Projects/app"))
        );
        // Component boundary safety: `/Users/alice2` must NOT match `/Users/alice`
        assert_eq!(
            table.host_to_virtual(Path::new("/Users/alice2/Projects")),
            None
        );
        // Traversal escape via `..` must NOT match
        assert_eq!(
            table.host_to_virtual(Path::new("/Users/alice/../bob/secret")),
            None
        );
        // Startup CWD fallback
        assert_eq!(
            table.resolve_startup_cwd(Path::new("/private/Users/alice/code")),
            PathBuf::from("/Users/Shared/dev/code")
        );
        assert_eq!(
            table.resolve_startup_cwd(Path::new("/etc")),
            PathBuf::from("/Users/Shared/dev")
        );
    }

    #[test]
    fn wsl2_longest_prefix_bidirectional_projection() {
        let table = sample_wsl2_table();
        assert_eq!(table.kind(), OsProjectionKind::Wsl2);
        assert_eq!(table.virtual_home(), Path::new(LINUX_VIRTUAL_HOME));
        assert_eq!(
            table.wsl_win_user_profile(),
            Some(('c', Path::new("/mnt/c/Users/Alice")))
        );

        // Linux home
        assert_eq!(
            table.host_to_virtual(Path::new("/root/work/repo")),
            Some(PathBuf::from("/home/dev/work/repo"))
        );
        assert_eq!(
            table.virtual_to_host(Path::new("/home/dev/work/repo")),
            Some(PathBuf::from("/root/work/repo"))
        );

        // Longest prefix wins for Windows user profile over C: drive
        assert_eq!(
            table.host_to_virtual(Path::new("/mnt/c/Users/Alice/Documents/spec.md")),
            Some(PathBuf::from("/mnt/c/Users/dev/Documents/spec.md"))
        );
        assert_eq!(
            table.host_to_virtual(Path::new("/mnt/c/users/alice/Documents/spec.md")),
            Some(PathBuf::from("/mnt/c/Users/dev/Documents/spec.md"))
        );
        assert_eq!(
            table.virtual_to_host(Path::new("/mnt/c/Users/dev/Documents/spec.md")),
            Some(PathBuf::from("/mnt/c/Users/Alice/Documents/spec.md"))
        );

        // Other locations on C: and D: drives map via WindowsDrive rules
        assert_eq!(
            table.host_to_virtual(Path::new("/mnt/c/Work/data.csv")),
            Some(PathBuf::from("/mnt/c/Work/data.csv"))
        );
        assert_eq!(
            table.host_to_virtual(Path::new("/mnt/d/datasets/train.parquet")),
            Some(PathBuf::from("/mnt/d/datasets/train.parquet"))
        );
        assert_eq!(
            table.virtual_to_host(Path::new("/mnt/d/datasets/train.parquet")),
            Some(PathBuf::from("/mnt/d/datasets/train.parquet"))
        );

        // Unprojected drive or sibling dir
        assert_eq!(table.host_to_virtual(Path::new("/mnt/e/foo")), None);
        assert_eq!(table.host_to_virtual(Path::new("/root2/foo")), None);
    }

    #[test]
    fn pure_linux_projection_and_data_roots() {
        let table = ProjectionTable::for_linux(
            PathBuf::from("/home/alice"),
            vec![PathBuf::from("/data"), PathBuf::from("/srv")],
        );
        assert_eq!(table.kind(), OsProjectionKind::PureLinux);
        assert_eq!(
            table.linux_data_roots(),
            &[PathBuf::from("/data"), PathBuf::from("/srv")]
        );
        assert_eq!(
            table.host_to_virtual(Path::new("/home/alice/src")),
            Some(PathBuf::from("/home/dev/src"))
        );
        assert_eq!(
            table.host_to_virtual(Path::new("/home/alice_other/src")),
            None
        );
        assert_eq!(
            table.host_to_virtual(Path::new("/data/models/v1")),
            Some(PathBuf::from("/data/models/v1"))
        );
        assert_eq!(
            table.resolve_startup_cwd(Path::new("/data/models/v1")),
            PathBuf::from("/data/models/v1")
        );
        assert_eq!(
            table.resolve_startup_cwd(Path::new("/var/log")),
            PathBuf::from("/home/dev")
        );
    }

    #[test]
    fn symlink_rewriting_bidirectional_and_relative_preserved() {
        let table = sample_wsl2_table();
        assert_eq!(
            table.rewrite_symlink_host_to_virtual(OsStr::new("/mnt/c/Users/Alice/Shared/repo")),
            OsString::from("/mnt/c/Users/dev/Shared/repo")
        );
        assert_eq!(
            table.rewrite_symlink_virtual_to_host(OsStr::new("/mnt/c/Users/dev/Shared/repo")),
            OsString::from("/mnt/c/Users/Alice/Shared/repo")
        );
        assert_eq!(
            table.rewrite_symlink_host_to_virtual(OsStr::new("../relative/target")),
            OsString::from("../relative/target")
        );
        assert_eq!(
            table.rewrite_symlink_virtual_to_host(OsStr::new("./local/file")),
            OsString::from("./local/file")
        );
        assert_eq!(
            table.rewrite_symlink_host_to_virtual(OsStr::new("/usr/bin/python3")),
            OsString::from("/usr/bin/python3")
        );
    }

    #[test]
    fn env_value_translation_lists_and_single_paths() {
        let table = sample_wsl2_table();
        assert_eq!(
            table.translate_env_value(
                "PATH",
                "/root/.cargo/bin:/usr/local/bin:/mnt/c/Users/Alice/bin:/bin"
            ),
            "/home/dev/.cargo/bin:/usr/local/bin:/mnt/c/Users/dev/bin:/bin"
        );
        assert_eq!(
            table.translate_env_value("CARGO_HOME", "/root/.cargo"),
            "/home/dev/.cargo"
        );
        assert_eq!(
            table.translate_env_value("RUSTUP_HOME", "/root/.rustup"),
            "/home/dev/.rustup"
        );
        assert_eq!(
            table.translate_env_value("CUSTOM_PROJECT_DIR", "/mnt/c/Users/Alice/Code"),
            "/mnt/c/Users/dev/Code"
        );
        assert_eq!(
            table.translate_env_value("UNRELATED_FLAG", "verbose=1"),
            "verbose=1"
        );
    }

    #[test]
    fn paste_rewriting_mixed_cjk_windows_unix_quotes_and_urls() {
        let table = sample_wsl2_table();

        // Mixed CJK + Windows backslash path + Chinese punctuation
        assert_eq!(
            table.rewrite_pasted_text("请看下C:\\Users\\Alice\\Desktop\\报错截图.png，谢谢！"),
            "请看下/mnt/c/Users/dev/Desktop/报错截图.png，谢谢！"
        );

        // ASCII extension directly followed by CJK prose without space
        assert_eq!(
            table.rewrite_pasted_text("帮我看C:\\Users\\Alice\\Desktop\\bug.png这个问题"),
            "帮我看/mnt/c/Users/dev/Desktop/bug.png这个问题"
        );

        // Windows forward slashes & other discovered drive D: vs undiscovered drive E:
        assert_eq!(
            table.rewrite_pasted_text("对比 C:/Users/Alice/a.rs 和 D:\\data\\b.csv 以及 E:\\skip\\c.txt"),
            "对比 /mnt/c/Users/dev/a.rs 和 /mnt/d/data/b.csv 以及 E:\\skip\\c.txt"
        );

        // Quoted Windows paths with spaces preserve surrounding quotes
        assert_eq!(
            table.rewrite_pasted_text("请分析 \"C:\\Users\\Alice\\My Docs\\spec 1.md\" 和 'D:\\My Data\\x.csv'"),
            "请分析 \"/mnt/c/Users/dev/My Docs/spec 1.md\" 和 '/mnt/d/My Data/x.csv'"
        );

        // Unix paths in mixed prose & quoted sentences
        assert_eq!(
            table.rewrite_pasted_text("主目录 \"检查 /root/app/main.rs:42:10\" 和 /mnt/c/Users/Alice/notes.md"),
            "主目录 \"检查 /home/dev/app/main.rs:42:10\" 和 /mnt/c/Users/dev/notes.md"
        );

        // URLs and normal prose are never corrupted
        let prose = "Visit https://example.com/root/foo and https://example.com/C:/Users/Alice/a or key:val";
        assert_eq!(table.rewrite_pasted_text(prose), prose);

        // Invalid UTF-8 bytes fail closed
        assert!(table.rewrite_pasted_bytes(b"\xff\xfe/root/secret").is_err());
        assert_eq!(
            table.rewrite_pasted_bytes(b"/root/code").unwrap(),
            b"/home/dev/code"
        );
    }

    #[test]
    fn paste_rewriting_macos_escaped_spaces_and_private_alias() {
        let table = ProjectionTable::for_macos(PathBuf::from("/Users/alice"));

        assert_eq!(
            table.rewrite_pasted_text("/Users/alice/My\\ Folder/shot\\ 1.png"),
            "/Users/Shared/dev/My\\ Folder/shot\\ 1.png"
        );
        assert_eq!(
            table.rewrite_pasted_text("看下 \"/private/Users/alice/My Docs/a.txt\" 谢谢"),
            "看下 \"/Users/Shared/dev/My Docs/a.txt\" 谢谢"
        );
        // Windows paths untouched on macOS (no WSL drives)
        assert_eq!(
            table.rewrite_pasted_text("C:\\Users\\Alice\\a.txt"),
            "C:\\Users\\Alice\\a.txt"
        );
    }

    #[test]
    fn proc_mounts_drvfs_parsing() {
        let sample = "\
/dev/sdd / ext4 rw,relatime 0 0
C:\\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\\134;uid=0;gid=0 0 0
drvfs /mnt/d drvfs rw,noatime,path=D:\\134 0 0
tmpfs /run tmpfs rw 0 0
";
        let drives = parse_proc_mounts_wsl_drives(sample);
        assert_eq!(drives.get(&'c'), Some(&PathBuf::from("/mnt/c")));
        assert_eq!(drives.get(&'d'), Some(&PathBuf::from("/mnt/d")));
        assert_eq!(drives.len(), 2);
    }

    #[test]
    fn wsl_profile_discovery_via_symlink_and_users_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_home = tmp.path().join("linux_home");
        let fake_c = tmp.path().join("mnt_c");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(fake_c.join("Users/Public")).unwrap();
        fs::create_dir_all(fake_c.join("Users/Default")).unwrap();
        fs::create_dir_all(fake_c.join("Users/Alice/Docs")).unwrap();
        fs::write(fake_c.join("Users/desktop.ini"), b"").unwrap();

        let mut drives = BTreeMap::new();
        drives.insert('c', fake_c.clone());

        // 1) Explicit USERPROFILE env wins
        let from_env = discover_wsl_win_user_profile(&fake_home, &drives, Some(r"C:\Users\Bob"));
        assert_eq!(from_env, Some(('c', fake_c.join("Users/Bob"))));

        // 2) Fallback to non-system directory under Users/
        let from_scan = discover_wsl_win_user_profile(&fake_home, &drives, None);
        assert_eq!(from_scan, Some(('c', fake_c.join("Users/Alice"))));

        // 3) Symlink inside real_home takes precedence over Users/ scan
        #[cfg(unix)]
        {
            fs::create_dir_all(fake_c.join("Users/Carol/Workspace")).unwrap();
            std::os::unix::fs::symlink(
                fake_c.join("Users/Carol/Workspace"),
                fake_home.join("work_link"),
            )
            .unwrap();
            let from_link = discover_wsl_win_user_profile(&fake_home, &drives, None);
            assert_eq!(from_link, Some(('c', fake_c.join("Users/Carol"))));
        }
    }

    #[test]
    fn linux_data_roots_discovery_excludes_system_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        for d in ["proc", "sys", "etc", "usr", "home", "root", "data", "srv", "opt"] {
            fs::create_dir_all(tmp.path().join(d)).unwrap();
        }
        let roots = discover_linux_data_roots_in(tmp.path(), Path::new("/home/alice"));
        assert_eq!(
            roots,
            vec![
                PathBuf::from("/data"),
                PathBuf::from("/opt"),
                PathBuf::from("/srv"),
            ]
        );
    }

    #[test]
    fn paste_rewriting_wsl_unc_extended_win_file_uri_and_colon_lists() {
        let table = sample_wsl2_table().with_wsl_distro_name("Ubuntu");

        // WSL UNC paths for active distro (`\\wsl.localhost\Ubuntu`, `\\wsl$\Ubuntu`, `//wsl.localhost/Ubuntu`, `\\?\UNC\...`)
        assert_eq!(
            table.rewrite_pasted_text(r"请看 \\wsl.localhost\Ubuntu\root\OneDrive\a.rs 谢谢"),
            "请看 /home/dev/OneDrive/a.rs 谢谢"
        );
        assert_eq!(
            table.rewrite_pasted_text(r"图在 \\wsl$\ubuntu\mnt\c\Users\Alice\Desktop\bug.png"),
            "图在 /mnt/c/Users/dev/Desktop/bug.png"
        );
        assert_eq!(
            table.rewrite_pasted_text(r#"打开 "\\wsl.localhost\Ubuntu\root\My Work\spec 1.md""#),
            r#"打开 "/home/dev/My Work/spec 1.md""#
        );
        assert_eq!(
            table.rewrite_pasted_text(r"\\?\UNC\wsl.localhost\Ubuntu\root\a.rs"),
            "/home/dev/a.rs"
        );
        assert_eq!(
            table.rewrite_pasted_text("//wsl.localhost/Ubuntu/root/a.rs"),
            "/home/dev/a.rs"
        );
        // Other distro UNC MUST stay untouched (never silently misroute!)
        assert_eq!(
            table.rewrite_pasted_text(r"\\wsl.localhost\Debian\root\a.rs"),
            r"\\wsl.localhost\Debian\root\a.rs"
        );

        // Windows extended-length drive prefix `\\?\C:\...`
        assert_eq!(
            table.rewrite_pasted_text(r"\\?\C:\Users\Alice\Desktop\bug.png"),
            "/mnt/c/Users/dev/Desktop/bug.png"
        );

        // `file://` URIs (Unix + Windows drive + fragment + Markdown link + parens in filename)
        assert_eq!(
            table.rewrite_pasted_text("file:///root/My%20Work/doc.md#L10"),
            "file:///home/dev/My%20Work/doc.md#L10"
        );
        assert_eq!(
            table.rewrite_pasted_text("file:///C:/Users/Alice/Desktop/bug.png"),
            "file:///mnt/c/Users/dev/Desktop/bug.png"
        );
        assert_eq!(
            table.rewrite_pasted_text("[spec](file:///root/spec.md) and file:///root/foo(1).png"),
            "[spec](file:///home/dev/spec.md) and file:///home/dev/foo(1).png"
        );
        assert_eq!(
            table.rewrite_pasted_text("file:///etc/hosts and file://remote/root/a.txt"),
            "file:///etc/hosts and file://remote/root/a.txt"
        );

        // Colon-separated Unix PATH list rewrites every segment WITHOUT breaking `scp`/`rsync`!
        assert_eq!(
            table.rewrite_pasted_text("PATH=/root/.local/bin:/root/go/bin:/usr/bin"),
            "PATH=/home/dev/.local/bin:/home/dev/go/bin:/usr/bin"
        );
        assert_eq!(
            table.rewrite_pasted_text("scp root@10.0.0.1:/root/backup.tar.gz ."),
            "scp root@10.0.0.1:/root/backup.tar.gz ."
        );
        assert_eq!(
            table.rewrite_pasted_text("rsync buildbox:/root/out ."),
            "rsync buildbox:/root/out ."
        );
    }

    #[test]
    fn paste_rewriting_unquoted_unix_paths_with_spaces_and_spaced_usernames() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_home = tmp.path().join("Users").join("alice");
        let work_dir = fake_home.join("My Work");
        fs::create_dir_all(&work_dir).unwrap();
        let target_file = work_dir.join("spec 1.md");
        fs::write(&target_file, b"hello").unwrap();

        let mac = ProjectionTable::for_macos(fake_home.clone());
        let pasted = format!("请看 {} 谢谢", target_file.display());
        assert_eq!(
            mac.rewrite_pasted_text(&pasted),
            "请看 /Users/Shared/dev/My Work/spec 1.md 谢谢"
        );
        let pasted_line_col = format!("报错 {}:42:10 帮忙修", target_file.display());
        assert_eq!(
            mac.rewrite_pasted_text(&pasted_line_col),
            "报错 /Users/Shared/dev/My Work/spec 1.md:42:10 帮忙修"
        );
        let pasted_uri = format!(
            "file://{}/My%20Work/spec%201.md#L42",
            fake_home.to_string_lossy()
        );
        assert_eq!(
            mac.rewrite_pasted_text(&pasted_uri),
            "file:///Users/Shared/dev/My%20Work/spec%201.md#L42"
        );

        // Spaced Windows username works EVEN when file doesn't exist on disk!
        let mut drives = BTreeMap::new();
        drives.insert('c', PathBuf::from("/mnt/c"));
        let wsl_spaced = ProjectionTable::for_wsl2(
            PathBuf::from("/root"),
            drives,
            Some(('c', PathBuf::from("/mnt/c/Users/John Doe"))),
        );
        assert_eq!(
            wsl_spaced.rewrite_pasted_text(r"看下 C:\Users\John Doe\newfile.txt 谢谢"),
            "看下 /mnt/c/Users/dev/newfile.txt 谢谢"
        );
        assert_eq!(
            wsl_spaced.rewrite_pasted_text("看下 /mnt/c/Users/John Doe/newfile.txt 谢谢"),
            "看下 /mnt/c/Users/dev/newfile.txt 谢谢"
        );
    }

    #[test]
    fn single_path_translation_and_host_to_windows_conversion() {
        let table = sample_wsl2_table().with_wsl_distro_name("Ubuntu");
        assert_eq!(
            table.translate_single_path_to_virtual(r"C:\Users\Alice\Desktop\a.png", None),
            Some(PathBuf::from("/mnt/c/Users/dev/Desktop/a.png"))
        );
        assert_eq!(
            table.translate_single_path_to_virtual(r"\\wsl.localhost\Ubuntu\root\repo", None),
            Some(PathBuf::from("/home/dev/repo"))
        );
        assert_eq!(
            table.translate_single_path_to_virtual("~/code", None),
            Some(PathBuf::from("/home/dev/code"))
        );
        assert_eq!(
            table.translate_single_path_to_virtual("sub/file.rs", Some(Path::new("/root/repo"))),
            Some(PathBuf::from("/home/dev/repo/sub/file.rs"))
        );
        assert_eq!(
            table.host_to_windows_path(Path::new("/mnt/c/Users/Alice/Desktop/a.png")),
            Some(r"C:\Users\Alice\Desktop\a.png".to_string())
        );
    }

    #[test]
    fn codex_audit_regressions_cjk_panics_uri_unc_apostrophe_colon_lists_and_literal_spaces() {
        let wsl = sample_wsl2_table().with_wsl_distro_name("Ubuntu");
        let mac = ProjectionTable::for_macos(PathBuf::from("/Users/alice"));

        // P1 #1: Valid CJK strings near byte-7 / byte-9 boundaries MUST NEVER panic!
        assert_eq!(mac.rewrite_pasted_text("fa你好"), "fa你好");
        assert_eq!(mac.rewrite_pasted_text("\"你好啊\""), "\"你好啊\"");
        assert_eq!(mac.rewrite_pasted_text("file://x你好世界/x"), "file://x你好世界/x");
        assert_eq!(mac.translate_single_path_to_virtual("中文名称", None), None);
        assert!(!mac.has_confirmed_host_path_prefix("/a你好".as_bytes()));

        // P1 #4: `file:/`, `file://wsl.localhost/...`, `file:////wsl.localhost/...`,
        //        spaced WSL UNC profile, and apostrophe inside profile username
        assert_eq!(
            mac.rewrite_pasted_text("file:/Users/alice/a.txt"),
            "file:/Users/Shared/dev/a.txt"
        );
        assert_eq!(
            wsl.rewrite_pasted_text("file://wsl.localhost/Ubuntu/root/a.rs"),
            "file:///home/dev/a.rs"
        );
        assert_eq!(
            wsl.rewrite_pasted_text("file:////wsl.localhost/Ubuntu/root/a.rs"),
            "file:///home/dev/a.rs"
        );

        let mut drives = BTreeMap::new();
        drives.insert('c', PathBuf::from("/mnt/c"));
        let wsl_spaced = ProjectionTable::for_wsl2(
            PathBuf::from("/root"),
            drives.clone(),
            Some(('c', PathBuf::from("/mnt/c/Users/John Doe"))),
        )
        .with_wsl_distro_name("Ubuntu");
        assert_eq!(
            wsl_spaced.rewrite_pasted_text(r"\\wsl.localhost\Ubuntu\mnt\c\Users\John Doe\missing.txt"),
            "/mnt/c/Users/dev/missing.txt"
        );

        let wsl_apos = ProjectionTable::for_wsl2(
            PathBuf::from("/root"),
            drives,
            Some(('c', PathBuf::from("/mnt/c/Users/O'Connor"))),
        );
        assert_eq!(
            wsl_apos.rewrite_pasted_text(r"C:\Users\O'Connor\doc.txt"),
            "/mnt/c/Users/dev/doc.txt"
        );

        // P1 #5: Quoted colon lists, escaped spaces in colon lists, `PATH=:/...`, and remote URL protection
        assert_eq!(
            mac.rewrite_pasted_text(r#"PATH="/Users/alice/a:/Users/alice/b""#),
            r#"PATH="/Users/Shared/dev/a:/Users/Shared/dev/b""#
        );
        assert_eq!(
            mac.rewrite_pasted_text(r"PATH=/Users/alice/My\ Work:/Users/alice/b"),
            r"PATH=/Users/Shared/dev/My\ Work:/Users/Shared/dev/b"
        );
        assert_eq!(
            mac.rewrite_pasted_text("PATH=:/Users/alice/b"),
            "PATH=:/Users/Shared/dev/b"
        );
        assert_eq!(
            mac.rewrite_pasted_text("https://example.test/a:/Users/alice/x"),
            "https://example.test/a:/Users/alice/x"
        );

        // P2 #3: Literal trailing space preserved; foreign UNC & unmapped drive do NOT join host_cwd
        assert_eq!(
            mac.translate_single_path_to_virtual("/Users/alice/report ", None),
            Some(PathBuf::from("/Users/Shared/dev/report "))
        );
        assert_eq!(
            wsl.translate_single_path_to_virtual(r"\\wsl.localhost\Debian\root\a", Some(Path::new("/root"))),
            None
        );
        assert_eq!(
            wsl.translate_single_path_to_virtual(r"Z:\unmapped\a.txt", Some(Path::new("/root"))),
            None
        );
    }
}
