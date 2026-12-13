//! Controlled WSL2 -> Windows command bridge for Berth CLI (`bh`).
//!
//! Automatically enabled on live WSL2 Linux hosts running `bwrap --unshare-net`
//! (zero CLI switches required; inactive on non-WSL2 pure Linux and macOS).
//! Supports BOTH NTFS workspaces (`/mnt/<drive>/...`, zero-copy `DirectNtfs`
//! with handle-bound `FILE_ID_INFO` ACLs) AND pure Linux ext4 workspaces
//! (`/root/...`, `/home/...`, `/tmp/...`, `StagedExt4` mirrored into the
//! AppContainer's own private `<AC_FOLDER>\Work` directory via `O_NOFOLLOW`
//! incremental bidirectional sync). Windows AppContainer initialization is
//! lazy on the first `winexec` call (+0ms startup overhead on Linux-only runs).
//! Exposes a non-deletable private `0600` Unix Domain Socket
//! (`/run/berth/winbridge.sock`), `0400` token (`/run/berth/winbridge.token`),
//! and guest `winexec` binary behind three gates:
//!
//! 1. **Gate 1 — Sensitive Info-Probe & Bypass Guard**:
//!    No restrictive dev-tool allowlist (general Windows compilers, build scripts, and
//!    freshly compiled `.exe`s run smoothly), while blocking UNC/device/drive-relative/
//!    ADS paths, WSL/remote escape (`wsl.exe`/`bash.exe`/`ssh.exe`), timezone/locale/
//!    clock probes (`%DATE%`, `%TIME%`, `$PSCulture`, `tzutil`, `Get-TimeZone`,
//!    `Get-Date`, etc.), host network/IP/DNS/direct-web commands, host identity/
//!    registry/env probes, PowerShell/CMD obfuscation (Unicode smart quotes & dashes,
//!    `-EncodedCommand`, `iex`, `FromBase64String`, backticks, carets, string-concat,
//!    attached `/c`, `/k`, `.bat` CVE-2024-24576 metacharacters), and fail-closed
//!    UTF-8/UTF-16 workspace script scanning (including extensionless `.bat`/`.cmd`).
//! 2. **Gate 2 — Kernel Execution & Zero-Network Isolation**:
//!    Runs every Windows child inside a freshly created 128-bit per-session Windows
//!    AppContainer (`Berth.WinBridge.ZeroNet.<acct6>.<rand32>`, `CapabilityCount = 0`,
//!    verified non-loopback-exempt via native Win32 `NetworkIsolationGetAppContainerConfig`),
//!    using an `flock`-serialized, SHA-256-authenticated (checked before EVERY launch
//!    mode, rejecting any cache overlap with workspace or writable mounts), 100% static
//!    x64 C# runner invoked from `/mnt/c/Windows/System32`, with explicit allowlist
//!    UTF-16 `lpEnvironment`, mutable `StringBuilder` `lpCommandLine`, atomic Job Object
//!    assignment (`PROC_THREAD_ATTRIBUTE_JOB_LIST`, `KILL_ON_JOB_CLOSE | ACTIVE_PROCESS`,
//!    no `BREAKAWAY_OK`), `HANDLE_LIST` (stdio only), `CREATE_NO_WINDOW`, pinned
//!    workspace `OwnedFd` (dev/ino verified) + handle-bound Win32 `SetSecurityInfo` ACL
//!    grant/revoke, rollback guard, and dead-session sweep ledger.
//! 3. **Gate 3 — Panic-Free `O(N)` Escape-Aware Output Redaction**:
//!    Uses `aho_corasick` (`LeftmostLongest`, ASCII case-insensitive) + regex for
//!    non-ASCII, SIDs, and arbitrary 2-/4-backslash `\\wsl.localhost\<distro>` prefixes
//!    on the complete bounded buffer without corrupting JSON escapes, redacting workspace
//!    paths (long & 8.3), profile/username/computername/MachineGuid/SIDs/TZ/host IPs &
//!    MACs (including IPv6 link-local and Linux WSL2 IPs), and chaining `Redactor`.

use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;
use std::time::Duration;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::host_mounts::GUEST_WORKSPACE_ROOT;
use crate::redact::{RedactionReport, Redactor};

pub const GUEST_WINBRIDGE_SOCK: &str = "/run/berth/winbridge.sock";
pub const GUEST_WINBRIDGE_TOKEN_FILE: &str = "/run/berth/winbridge.token";
pub const GUEST_WINBRIDGE_BIN_DIR: &str = "/run/berth/bin";
pub const GUEST_WINEXEC_PATH: &str = "/run/berth/bin/winexec";

const MAX_REQ_BYTES: usize = 64 * 1024;
const MAX_ARGS: usize = 256;
/// Per-stream child stdout/stderr cap (512 KiB). Even worst-case Base64/JSON-escaped
/// payloads fit comfortably under `MAX_RUNNER_FRAME_BYTES` & `MAX_CLIENT_RESP_BYTES` (8 MiB).
const MAX_OUTPUT_BYTES: usize = 512 * 1024;
#[cfg(target_os = "linux")]
const MAX_RUNNER_FRAME_BYTES: usize = 8 * 1024 * 1024;
#[cfg(unix)]
const MAX_CLIENT_RESP_BYTES: usize = 8 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_CONCURRENT_EXECS: usize = 2;
#[cfg(target_os = "linux")]
const MAX_ACTIVE_CONNS: usize = 8;
#[cfg(target_os = "linux")]
const SOCKET_READ_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TIMEOUT_SECS: u64 = 120;
const MAX_TIMEOUT_SECS: u64 = 600;
#[cfg(target_os = "linux")]
const MAX_SCRIPT_SCAN_BYTES: u64 = 64 * 1024;

#[cfg(target_os = "linux")]
const WIN_SYSTEM32_WSL: &str = "/mnt/c/Windows/System32";
#[cfg(target_os = "linux")]
const WIN_CSC_WSL: &str = "/mnt/c/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe";
#[cfg(target_os = "linux")]
const WIN_CMD_WSL: &str = "/mnt/c/Windows/System32/cmd.exe";
#[cfg(target_os = "linux")]
const BRIDGE_PROFILE_PREFIX: &str = "Berth.WinBridge.ZeroNet";

/// Returns true ONLY on a genuine WSL2 Linux kernel with live Windows interop available
/// (verifying `/proc/version` or `osrelease`, live `WSL_INTEROP` socket or binfmt_misc
/// `WSLInterop`, and `/mnt/c/Windows/System32/cmd.exe`).
pub fn is_live_wsl2_interop_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        let proc_version = fs::read_to_string("/proc/version")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let osrelease = fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let is_wsl_kernel = proc_version.contains("microsoft")
            || proc_version.contains("wsl")
            || osrelease.contains("microsoft")
            || osrelease.contains("wsl");
        if !is_wsl_kernel {
            return false;
        }
        let has_live_interop = std::env::var_os("WSL_INTEROP")
            .map(PathBuf::from)
            .is_some_and(|p| p.starts_with("/run/WSL/") && p.exists())
            || Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").is_file();
        has_live_interop && Path::new(WIN_CMD_WSL).is_file()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Configuration passed by `sandbox.rs` when starting the WSL2 -> Windows bridge.
#[derive(Debug)]
pub struct WinBridgeConfig {
    pub account_key: String,
    pub workspace_root: PathBuf,
    pub real_home: PathBuf,
    pub state_dir: PathBuf,
    pub cage_hostname: String,
    pub cage_timezone: String,
    pub cage_locale: String,
    /// Additional runtime secrets (e.g. `shim_token`) to scrub from Windows output.
    pub extra_secrets: Vec<String>,
    /// Writable external host mounts (checked against Windows runner cache overlap).
    pub writable_ext_dirs: Vec<PathBuf>,
    /// Optional kernel-pinned `(st_dev, st_ino)` identities for `writable_ext_dirs`
    /// captured at launch time (e.g. from `MountSession`) so late-init overlap checks
    /// still match even if the mount path is renamed/unlinked before first `winexec`.
    #[cfg(target_os = "linux")]
    pub pinned_writable_ext_dev_inos: Vec<(PathBuf, (u64, u64))>,
    /// Optional kernel-pinned workspace directory descriptor shared with `MountSession`.
    #[cfg(target_os = "linux")]
    pub pinned_workspace_fd: Option<rustix::fd::OwnedFd>,
}

/// Wire request sent over `/run/berth/winbridge.sock` by `winexec`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WinBridgeRequest {
    pub token: String,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// Wire response returned over `/run/berth/winbridge.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinBridgeResponse {
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub truncated: bool,
}

/// Reason why Gate 1 blocked a Windows command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDenial {
    pub category: &'static str,
    pub reason: String,
}

impl std::fmt::Display for PolicyDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[winexec policy: {}] {}", self.category, self.reason)
    }
}

/// Host facts captured once at bridge startup for Gate 3 output sanitization.
#[derive(Debug, Clone, Default)]
pub struct WinHostFacts {
    pub win_ws_root: String,
    pub win_ws_short: String,
    pub win_ac_folder: String,
    pub win_ac_folder_short: String,
    pub win_userprofile: String,
    pub win_userprofile_short: String,
    pub win_username: String,
    pub win_computername: String,
    pub win_user_sid: String,
    pub win_ac_sid: String,
    pub win_machine_guid: String,
    pub win_tz_id: String,
    pub win_tz_std: String,
    pub win_tz_dst: String,
    pub wsl_distro_name: String,
    pub linux_real_home: String,
    pub cage_hostname: String,
    pub cage_timezone: String,
    pub host_ips: Vec<String>,
    pub host_macs: Vec<String>,
    pub extra_secrets: Vec<String>,
}

// ---------------------------------------------------------------------------
// Gate 1: Sensitive Info-Probe & Bypass Guard (pure, deterministic)
// ---------------------------------------------------------------------------

const RESERVED_WIN_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_reserved_windows_name(seg: &str) -> bool {
    let trimmed = seg.trim_end_matches(['.', ' ']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let lower = stem.to_ascii_lowercase();
    RESERVED_WIN_NAMES.contains(&lower.as_str())
}

fn is_invalid_windows_segment(seg: &str) -> bool {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.ends_with('.')
        || seg.ends_with(' ')
        || is_reserved_windows_name(seg)
    {
        return true;
    }
    seg.chars().any(|c| {
        (c as u32) < 0x20 || matches!(c, '*' | '?' | '<' | '>' | '"' | '|' | '\\' | ':' | '/')
    })
}

fn normalize_unicode_dashes_and_quotes(input: &str) -> String {
    let mut s = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\u{2018}'..='\u{201B}' => s.push('\''),
            '\u{201C}'..='\u{201F}' => s.push('"'),
            '\u{2010}'..='\u{2015}' | '\u{2212}' => s.push('-'),
            _ => s.push(ch),
        }
    }
    s
}

fn normalize_real_workspace_root(real_ws: Option<&str>) -> Option<&str> {
    let trimmed = real_ws?.trim().trim_end_matches('/');
    if trimmed.len() <= 1
        || !trimmed.starts_with('/')
        || trimmed == GUEST_WORKSPACE_ROOT
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.split('/').any(|seg| seg == "..")
    {
        return None;
    }
    Some(trimmed)
}

fn is_path_prefix_match(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Validates a guest path strictly under `/workspace` and returns its clean relative
/// path segments (rejecting `..`, `\`, `:`, wildcards `*?<>|"`, trailing dots/spaces,
/// control chars, and Windows reserved device names).
pub fn validate_guest_cwd_rel(guest_cwd: &str) -> Result<Vec<String>, PolicyDenial> {
    validate_guest_cwd_rel_for_workspace(guest_cwd, None)
}

/// Validates a guest path strictly under either the configured real `workspace_root`
/// (Route A) or `/workspace` and returns its clean relative path segments (rejecting
/// `..`, `\`, `:`, wildcards `*?<>|"`, trailing dots/spaces, control chars, and
/// Windows reserved device names).
pub fn validate_guest_cwd_rel_for_workspace(
    guest_cwd: &str,
    real_workspace_root: Option<&str>,
) -> Result<Vec<String>, PolicyDenial> {
    if guest_cwd.is_empty()
        || guest_cwd.contains('\0')
        || guest_cwd.contains('\r')
        || guest_cwd.contains('\n')
        || guest_cwd.contains('\\')
        || guest_cwd.contains(':')
    {
        return Err(PolicyDenial {
            category: "path",
            reason: format!("invalid guest cwd `{guest_cwd}`"),
        });
    }
    let normalized = guest_cwd.trim_end_matches('/');
    let real_ws = normalize_real_workspace_root(real_workspace_root);
    let rest = if let Some(ws_root) = real_ws {
        if normalized == ws_root {
            Some("")
        } else {
            normalized
                .strip_prefix(ws_root)
                .and_then(|r| r.strip_prefix('/'))
        }
    } else {
        None
    };
    let rest = match rest {
        Some(r) => r,
        None if normalized == GUEST_WORKSPACE_ROOT => "",
        None => match normalized.strip_prefix("/workspace/") {
            Some(r) => r,
            None => {
                let allowed = real_ws.unwrap_or(GUEST_WORKSPACE_ROOT);
                return Err(PolicyDenial {
                    category: "path",
                    reason: format!("cwd `{guest_cwd}` must stay inside `{allowed}`"),
                });
            }
        },
    };
    let mut segs = Vec::new();
    for seg in rest.split('/').filter(|s| !s.is_empty()) {
        if seg == "." {
            continue;
        }
        if is_invalid_windows_segment(seg) {
            return Err(PolicyDenial {
                category: "path",
                reason: format!("disallowed path component `{seg}` in cwd `{guest_cwd}`"),
            });
        }
        segs.push(seg.to_string());
    }
    Ok(segs)
}

/// Normalizes a command token (splitting on `\`, `/`, and `:`, stripping quotes,
/// PowerShell backticks, CMD carets, Unicode dashes/quotes, and executable extensions).
fn normalize_command_name(raw: &str) -> String {
    let norm = normalize_unicode_dashes_and_quotes(raw);
    let cleaned: String = norm
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '@' | '&' | '.'))
        .chars()
        .filter(|c| !matches!(c, '`' | '^' | '"' | '\''))
        .collect();
    let leaf = cleaned
        .rsplit(['\\', '/', ':'])
        .next()
        .unwrap_or(&cleaned)
        .to_ascii_lowercase();
    for ext in [
        ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".msc", ".cpl",
    ] {
        if let Some(stem) = leaf.strip_suffix(ext) {
            return stem.to_string();
        }
    }
    leaf
}

fn deobfuscate_powershell(input: &str) -> String {
    static CONCAT_RE: OnceLock<Regex> = OnceLock::new();
    let concat_re =
        CONCAT_RE.get_or_init(|| Regex::new(r#"['"]\s*\+\s*['"]"#).expect("valid ps concat regex"));
    let norm = normalize_unicode_dashes_and_quotes(input);
    let mut s = String::with_capacity(norm.len());
    for ch in norm.chars() {
        if ch != '`' {
            s.push(ch);
        }
    }
    let mut prev = s;
    for _ in 0..8 {
        let next = concat_re.replace_all(&prev, "").into_owned();
        if next == prev {
            break;
        }
        prev = next;
    }
    prev = prev.replace("\"\"", "").replace("''", "");
    prev.to_ascii_lowercase()
}

fn deobfuscate_cmd(input: &str) -> String {
    let norm = normalize_unicode_dashes_and_quotes(input);
    let mut no_caret = String::with_capacity(norm.len());
    for ch in norm.chars() {
        if ch != '^' {
            no_caret.push(ch);
        }
    }
    let chars: Vec<char> = no_caret.chars().collect();
    let mut out = String::with_capacity(no_caret.len());
    for i in 0..chars.len() {
        if chars[i] == '"' {
            let prev_id = i > 0 && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '-');
            let next_id = i + 1 < chars.len()
                && (chars[i + 1].is_ascii_alphanumeric() || chars[i + 1] == '-');
            let dup_q =
                (i > 0 && chars[i - 1] == '"') || (i + 1 < chars.len() && chars[i + 1] == '"');
            if (prev_id && next_id) || dup_q {
                continue;
            }
        }
        out.push(chars[i]);
    }
    out.to_ascii_lowercase()
}

fn blocked_command_category(cmd: &str) -> Option<(&'static str, &'static str)> {
    match cmd {
        "wsl" | "wslg" | "wslconfig" | "bash" | "ubuntu" | "debian" | "kali" | "opensuse"
        | "sles" | "arch" | "fedora" | "alpine" => Some((
            "escape",
            "WSL/Linux-interop commands are not permitted under winexec; run Linux tools directly",
        )),
        "ssh" | "scp" | "sftp" | "plink" | "pscp" | "psexec" | "winrm" | "winrs"
        | "enter-pssession" | "invoke-command" | "icm" | "new-pssession" | "new-cimsession"
        | "schtasks" | "at" | "runas" | "mstsc" | "sc" | "net" | "net1" | "mklink" | "fsutil" => {
            Some((
                "network/remote",
                "remote execution, SSH, link/reparse manipulation, and Windows host service/account control commands are blocked",
            ))
        }
        "tzutil"
        | "w32tm"
        | "get-timezone"
        | "set-timezone"
        | "get-culture"
        | "get-uiculture"
        | "get-winsystemlocale"
        | "get-winuserlanguagelist"
        | "get-winhomelocation"
        | "get-geoid"
        | "get-date"
        | "set-date"
        | "time"
        | "date" => Some((
            "timezone/clock",
            "Windows timezone/locale/clock queries are not permitted; use Linux `date` / `locale` instead",
        )),
        "ipconfig"
        | "netsh"
        | "route"
        | "arp"
        | "nbtstat"
        | "netstat"
        | "nslookup"
        | "tracert"
        | "pathping"
        | "ping"
        | "telnet"
        | "ftp"
        | "tftp"
        | "finger"
        | "whois"
        | "dig"
        | "nc"
        | "ncat"
        | "socat"
        | "curl"
        | "wget"
        | "iwr"
        | "irm"
        | "invoke-webrequest"
        | "invoke-restmethod"
        | "start-bitstransfer"
        | "bitsadmin"
        | "certutil"
        | "resolve-dnsname"
        | "test-netconnection"
        | "tnc"
        | "test-connection"
        | "get-netipaddress"
        | "get-netipconfiguration"
        | "get-netipinterface"
        | "get-dnsclientserveraddress"
        | "get-dnsclient"
        | "get-dnsclientcache"
        | "get-netadapter"
        | "get-netroute"
        | "get-netneighbor"
        | "get-nettcpconnection"
        | "get-netudpendpoint"
        | "get-netfirewallrule"
        | "get-netconnectionprofile" => Some((
            "network",
            "Windows network, DNS, and direct web commands are not permitted; use standard Linux network tools instead",
        )),
        "whoami" | "hostname" | "systeminfo" | "wmic" | "msinfo32" | "dxdiag" | "quser"
        | "qwinsta" | "nltest" | "dsregcmd" | "klist" | "gpresult" | "setspn" | "getmac"
        | "get-computerinfo" | "get-localuser" | "get-localgroup" | "get-aduser"
        | "get-ciminstance" | "gcim" | "get-wmiobject" | "gwmi" | "invoke-cimmethod" | "query" => {
            Some((
                "identity",
                "Windows host identity, WMI/CIM, and hardware fingerprint commands are blocked",
            ))
        }
        "invoke-expression" | "iex" | "add-type" => Some((
            "obfuscation",
            "dynamic script evaluation / inline P/Invoke (`Invoke-Expression`, `iex`, `Add-Type`) is blocked",
        )),
        _ => None,
    }
}

const ANYWHERE_BLOCKED_WORDS: &[(&str, &str, &str)] = &[
    ("tzutil", "timezone/clock", "tzutil is blocked"),
    ("w32tm", "timezone/clock", "w32tm is blocked"),
    (
        "get-timezone",
        "timezone/clock",
        "Get-TimeZone is blocked (use Linux `date` in sandbox)",
    ),
    ("set-timezone", "timezone/clock", "Set-TimeZone is blocked"),
    ("get-culture", "timezone/clock", "Get-Culture is blocked"),
    (
        "get-uiculture",
        "timezone/clock",
        "Get-UICulture is blocked",
    ),
    (
        "get-winsystemlocale",
        "timezone/clock",
        "Get-WinSystemLocale is blocked",
    ),
    (
        "get-winuserlanguagelist",
        "timezone/clock",
        "Get-WinUserLanguageList is blocked",
    ),
    (
        "get-winhomelocation",
        "timezone/clock",
        "Get-WinHomeLocation is blocked",
    ),
    ("get-geoid", "timezone/clock", "Get-GeoId is blocked"),
    (
        "get-date",
        "timezone/clock",
        "Get-Date is blocked (use Linux `date` in sandbox)",
    ),
    ("ipconfig", "network", "ipconfig is blocked"),
    ("netsh", "network", "netsh is blocked"),
    ("nslookup", "network", "nslookup is blocked"),
    ("tracert", "network", "tracert is blocked"),
    ("pathping", "network", "pathping is blocked"),
    ("resolve-dnsname", "network", "Resolve-DnsName is blocked"),
    ("get-netipaddress", "network", "Get-NetIPAddress is blocked"),
    (
        "get-netipconfiguration",
        "network",
        "Get-NetIPConfiguration is blocked",
    ),
    (
        "get-dnsclientserveraddress",
        "network",
        "Get-DnsClientServerAddress is blocked",
    ),
    ("get-netadapter", "network", "Get-NetAdapter is blocked"),
    ("get-netroute", "network", "Get-NetRoute is blocked"),
    (
        "invoke-webrequest",
        "network",
        "Invoke-WebRequest is blocked",
    ),
    (
        "invoke-restmethod",
        "network",
        "Invoke-RestMethod is blocked",
    ),
    (
        "start-bitstransfer",
        "network",
        "Start-BitsTransfer is blocked",
    ),
    ("bitsadmin", "network", "bitsadmin is blocked"),
    ("certutil", "network", "certutil is blocked"),
    ("iwr", "network", "iwr (Invoke-WebRequest) is blocked"),
    ("irm", "network", "irm (Invoke-RestMethod) is blocked"),
    ("whoami", "identity", "whoami is blocked"),
    ("systeminfo", "identity", "systeminfo is blocked"),
    ("wmic", "identity", "wmic is blocked"),
    (
        "get-computerinfo",
        "identity",
        "Get-ComputerInfo is blocked",
    ),
    ("get-ciminstance", "identity", "Get-CimInstance is blocked"),
    ("gcim", "identity", "gcim (Get-CimInstance) is blocked"),
    ("get-wmiobject", "identity", "Get-WmiObject is blocked"),
    ("gwmi", "identity", "gwmi (Get-WmiObject) is blocked"),
    (
        "invoke-expression",
        "obfuscation",
        "Invoke-Expression is blocked",
    ),
    ("iex", "obfuscation", "iex (Invoke-Expression) is blocked"),
    ("add-type", "obfuscation", "Add-Type is blocked"),
    ("wsl.exe", "escape", "wsl.exe is blocked"),
    ("bash.exe", "escape", "bash.exe is blocked"),
    ("ubuntu.exe", "escape", "ubuntu.exe is blocked"),
    ("wslg.exe", "escape", "wslg.exe is blocked"),
    ("ssh.exe", "network/remote", "ssh.exe is blocked"),
    ("scp.exe", "network/remote", "scp.exe is blocked"),
    ("sftp.exe", "network/remote", "sftp.exe is blocked"),
    ("curl.exe", "network", "curl.exe is blocked"),
    ("mklink", "escape", "mklink is not permitted under winexec"),
    ("fsutil", "escape", "fsutil is not permitted under winexec"),
];

const BLOCKED_SUBSTRINGS: &[(&str, &str, &str)] = &[
    (
        "frombase64string",
        "obfuscation",
        "FromBase64String is blocked",
    ),
    (
        "scriptblock]::create",
        "obfuscation",
        "[ScriptBlock]::Create is blocked",
    ),
    (
        "scriptblock::create",
        "obfuscation",
        "ScriptBlock::Create is blocked",
    ),
    ("dllimport", "obfuscation", "inline DllImport is blocked"),
    (
        "$psculture",
        "timezone/clock",
        "$PSCulture exposes host locale",
    ),
    (
        "$psuiculture",
        "timezone/clock",
        "$PSUICulture exposes host UI locale",
    ),
    (
        "${psculture}",
        "timezone/clock",
        "${PSCulture} exposes host locale",
    ),
    (
        "${psuiculture}",
        "timezone/clock",
        "${PSUICulture} exposes host UI locale",
    ),
    (
        "timezoneinfo",
        "timezone/clock",
        "System.TimeZoneInfo access is blocked",
    ),
    (
        "currenttimezone",
        "timezone/clock",
        "CurrentTimeZone access is blocked",
    ),
    (
        "cultureinfo",
        "timezone/clock",
        "CultureInfo access is blocked",
    ),
    (
        "regioninfo",
        "timezone/clock",
        "RegionInfo access is blocked",
    ),
    (
        "datetime]::now",
        "timezone/clock",
        "DateTime::Now exposes host local timezone (use Linux `date` or UtcNow)",
    ),
    (
        "datetimeoffset]::now",
        "timezone/clock",
        "DateTimeOffset::Now exposes host local timezone",
    ),
    (
        "gettimezoneinformation",
        "timezone/clock",
        "GetTimeZoneInformation API is blocked",
    ),
    (
        "getdynamictimezoneinformation",
        "timezone/clock",
        "GetDynamicTimeZoneInformation API is blocked",
    ),
    (
        "getuserdefaultlocale",
        "timezone/clock",
        "GetUserDefaultLocale API is blocked",
    ),
    (
        "getsystemdefaultlocale",
        "timezone/clock",
        "GetSystemDefaultLocale API is blocked",
    ),
    (
        "getusergeoid",
        "timezone/clock",
        "GetUserGeoID API is blocked",
    ),
    (
        "timezoneinformation",
        "timezone/clock",
        "TimeZoneInformation registry key is blocked",
    ),
    (
        "control panel/international",
        "timezone/clock",
        "Control Panel\\International registry key is blocked",
    ),
    (
        "nls/language",
        "timezone/clock",
        "Control\\Nls\\Language registry key is blocked",
    ),
    (
        "geo/nation",
        "timezone/clock",
        "Geo\\Nation registry key is blocked",
    ),
    (
        "geo/name",
        "timezone/clock",
        "Geo\\Name registry key is blocked",
    ),
    (
        "net.webclient",
        "network",
        "System.Net.WebClient is blocked",
    ),
    (
        "net.http.httpclient",
        "network",
        "System.Net.Http.HttpClient is blocked",
    ),
    ("httpwebrequest", "network", "HttpWebRequest is blocked"),
    (
        "webrequest]::create",
        "network",
        "WebRequest::Create is blocked",
    ),
    (
        "networkinterface",
        "network",
        "NetworkInterface host enumeration is blocked",
    ),
    (
        "getallnetworkinterfaces",
        "network",
        "GetAllNetworkInterfaces is blocked",
    ),
    (
        "ipglobalproperties",
        "network",
        "IPGlobalProperties host enumeration is blocked",
    ),
    (
        "dns]::gethost",
        "network",
        "System.Net.Dns host lookup is blocked",
    ),
    (
        "getsystemwebproxy",
        "network",
        "GetSystemWebProxy host proxy probe is blocked",
    ),
    (
        "internet settings",
        "network",
        "Windows Internet Settings registry probe is blocked",
    ),
    (
        "tcpip/parameters",
        "network",
        "Tcpip\\Parameters registry probe is blocked",
    ),
    (
        "machineguid",
        "identity",
        "MachineGuid registry probe is blocked",
    ),
    (
        "windows nt/currentversion",
        "identity",
        "Windows NT\\CurrentVersion registry probe is blocked",
    ),
    (
        "/cryptography",
        "identity",
        "Cryptography registry probe is blocked",
    ),
    (
        "computername/computername",
        "identity",
        "ComputerName registry probe is blocked",
    ),
    (
        "computername/activecomputername",
        "identity",
        "ActiveComputerName registry probe is blocked",
    ),
    (
        "hklm/sam",
        "identity",
        "HKLM\\SAM registry probe is blocked",
    ),
    (
        "hklm/security",
        "identity",
        "HKLM\\SECURITY registry probe is blocked",
    ),
    (
        "hkey_local_machine/sam",
        "identity",
        "HKEY_LOCAL_MACHINE\\SAM registry probe is blocked",
    ),
    (
        "hkey_local_machine/security",
        "identity",
        "HKEY_LOCAL_MACHINE\\SECURITY registry probe is blocked",
    ),
    (
        "volatile environment",
        "identity",
        "Volatile Environment registry probe is blocked",
    ),
    (
        "session manager/environment",
        "identity",
        "Session Manager\\Environment registry probe is blocked",
    ),
    (
        "profilelist",
        "identity",
        "ProfileList registry probe is blocked",
    ),
    (
        "shell folders",
        "identity",
        "Shell Folders registry probe is blocked",
    ),
    ("/lxss", "escape", "WSL Lxss registry probe is blocked"),
    (
        "environment]::machinename",
        "identity",
        "Environment::MachineName probe is blocked",
    ),
    (
        "environment]::username",
        "identity",
        "Environment::UserName probe is blocked",
    ),
    (
        "environment]::userdomainname",
        "identity",
        "Environment::UserDomainName probe is blocked",
    ),
    (
        "getfolderpath",
        "identity",
        "Environment.GetFolderPath probe is blocked",
    ),
    (
        "getenvironmentvariables",
        "identity",
        "Environment.GetEnvironmentVariables probe is blocked",
    ),
    (
        "windowsidentity",
        "identity",
        "WindowsIdentity host user probe is blocked",
    ),
    (
        "appdata/local/google",
        "path",
        "host browser profile path is blocked",
    ),
    (
        "appdata/local/microsoft/edge",
        "path",
        "host browser profile path is blocked",
    ),
    (
        "appdata/local/microsoft/credentials",
        "path",
        "Windows credential store path is blocked",
    ),
    (
        "appdata/local/brave",
        "path",
        "host browser profile path is blocked",
    ),
    (
        "appdata/local/berth",
        "path",
        "protected host state path is blocked",
    ),
    (
        "appdata/roaming",
        "path",
        "host AppData\\Roaming path is blocked",
    ),
    (
        "windows/system32/config",
        "path",
        "Windows SAM/SYSTEM registry hive path is blocked",
    ),
    ("windows/ntds", "path", "Windows NTDS path is blocked"),
    (
        "windows/repair",
        "path",
        "Windows repair hive path is blocked",
    ),
    (
        "system32/drivers/etc/hosts",
        "path",
        "Windows host etc\\hosts path is blocked",
    ),
    (
        ".docker/config.json",
        "path",
        "Docker credential file `.docker/config.json` is blocked",
    ),
    (
        "//wsl.localhost",
        "path",
        "WSL UNC path (`\\\\wsl.localhost`) is blocked",
    ),
    ("//wsl$", "path", "WSL UNC path (`\\\\wsl$`) is blocked"),
    (
        "//?/",
        "path",
        "Win32 extended device path (`\\\\?\\`) is blocked",
    ),
    (
        "//./",
        "path",
        "Win32 device namespace path (`\\\\.\\`) is blocked",
    ),
];

const SENSITIVE_DOT_SEGMENTS: &[&str] = &[
    ".ssh",
    ".claude",
    ".codex",
    ".gemini",
    ".berth",
    ".aws",
    ".gnupg",
    ".kube",
    ".azure",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
];

const SENSITIVE_ENV_VARS: &[&str] = &[
    "username",
    "computername",
    "userprofile",
    "userdomain",
    "userdomain_roamingprofile",
    "logonserver",
    "homepath",
    "homedrive",
    "appdata",
    "localappdata",
    "onedrive",
    "onedrivecommercial",
    "onedriveconsumer",
    "wsl_interop",
    "wsl_distro_name",
    "wslenv",
    "sessionname",
    "date",
    "time",
];

const ALLOWED_RAW_WIN_PREFIXES: &[&str] = &[
    "c:/windows/system32/",
    "c:/windows/syswow64/",
    "c:/program files/",
    "c:/program files (x86)/",
];

fn normalize_ps_flag(arg: &str) -> Option<String> {
    let norm = normalize_unicode_dashes_and_quotes(arg);
    let cleaned: String = norm
        .trim()
        .chars()
        .filter(|c| !matches!(c, '`' | '"' | '\''))
        .collect::<String>()
        .to_ascii_lowercase();
    cleaned
        .strip_prefix('-')
        .or_else(|| cleaned.strip_prefix('/'))
        .map(ToString::to_string)
}

fn is_ps_encoded_flag(arg: &str) -> bool {
    let Some(flag) = normalize_ps_flag(arg) else {
        return false;
    };
    if flag == "e" || flag == "ec" {
        return true;
    }
    if flag.len() >= 2 && "encodedcommand".starts_with(&flag) {
        return true;
    }
    if flag.len() >= 9 && "encodedarguments".starts_with(&flag) {
        return true;
    }
    false
}

fn is_ps_command_flag(arg: &str) -> bool {
    let Some(flag) = normalize_ps_flag(arg) else {
        return false;
    };
    !flag.is_empty() && "command".starts_with(&flag)
}

#[cfg(target_os = "linux")]
fn is_ps_file_flag(arg: &str) -> bool {
    let Some(flag) = normalize_ps_flag(arg) else {
        return false;
    };
    !flag.is_empty() && "file".starts_with(&flag)
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || wb.len() > hb.len() {
        return false;
    }
    let is_word_char = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.';
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(word) {
        let idx = start + pos;
        let left_ok = idx == 0 || !is_word_char(hb[idx - 1]);
        let right_idx = idx + wb.len();
        let right_ok = right_idx == hb.len() || !is_word_char(hb[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn has_unc_or_device_path(raw: &str) -> bool {
    let norm = normalize_unicode_dashes_and_quotes(raw);
    let trimmed = norm.trim().trim_matches(|c| matches!(c, '"' | '\''));
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return true;
    }
    static EMBEDDED_UNC_RE: OnceLock<Regex> = OnceLock::new();
    let unc_re = EMBEDDED_UNC_RE.get_or_init(|| {
        Regex::new(
            r#"(?:^|[\s'"=(,;])(?:\\\\[A-Za-z0-9_.?$%-]+|//[A-Za-z0-9_.?$%-]+/[A-Za-z0-9_.$-]+)"#,
        )
        .expect("valid unc regex")
    });
    unc_re.is_match(&norm)
}

/// Validates that `program` contains NO drive-relative prefix (`C:cmd`) and NO NTFS ADS (`foo.exe:stream`).
fn validate_program_colon_syntax(program: &str) -> Result<(), PolicyDenial> {
    let trimmed = program.trim().trim_matches(|c| matches!(c, '"' | '\''));
    if !trimmed.contains(':') {
        return Ok(());
    }
    let bytes = trimmed.as_bytes();
    let valid_abs_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    if !valid_abs_drive {
        return Err(PolicyDenial {
            category: "path",
            reason: format!(
                "drive-relative or NTFS ADS program path `{program}` is blocked; use bare command name or `/workspace/...`"
            ),
        });
    }
    if trimmed[2..].contains(':') {
        return Err(PolicyDenial {
            category: "path",
            reason: format!("NTFS Alternate Data Stream (`:`) in program `{program}` is blocked"),
        });
    }
    Ok(())
}

/// Replaces exact path-boundary occurrences of the configured real workspace prefix
/// (lowercased, forward-slashed) with `/workspace` so downstream `HOST_LINUX_RE` and
/// `/workspace` traversal/ADS checks apply uniformly without allowing sibling or
/// parent paths outside the workspace.
fn canonicalize_real_workspace_in_view(
    slash_view: &str,
    real_ws_lower: &str,
) -> Result<String, PolicyDenial> {
    if real_ws_lower.is_empty() || !slash_view.contains(real_ws_lower) {
        return Ok(slash_view.to_string());
    }
    let mut out = String::with_capacity(slash_view.len());
    let mut cursor = 0usize;
    while let Some(rel_idx) = slash_view[cursor..].find(real_ws_lower) {
        let start = cursor + rel_idx;
        let end = start + real_ws_lower.len();
        let prev_ok = match slash_view[..start].chars().next_back() {
            None => true,
            Some(c) => {
                c.is_whitespace() || matches!(c, '\'' | '"' | '=' | '(' | ',' | ':' | ';')
            }
        };
        if prev_ok {
            if let Some(&next_b) = slash_view.as_bytes().get(end) {
                if next_b == b':' {
                    return Err(PolicyDenial {
                        category: "path",
                        reason: format!(
                            "NTFS Alternate Data Stream (`:`) in `{}` is blocked",
                            &slash_view[start..]
                        ),
                    });
                }
                let next_ok = next_b == b'/'
                    || !(next_b.is_ascii_alphanumeric() || matches!(next_b, b'_' | b'-' | b'.'));
                if next_ok {
                    out.push_str(&slash_view[cursor..start]);
                    out.push_str(GUEST_WORKSPACE_ROOT);
                    cursor = end;
                    continue;
                }
            } else {
                out.push_str(&slash_view[cursor..start]);
                out.push_str(GUEST_WORKSPACE_ROOT);
                cursor = end;
                continue;
            }
        }
        out.push_str(&slash_view[cursor..end]);
        cursor = end;
    }
    out.push_str(&slash_view[cursor..]);
    Ok(out)
}

fn inspect_text_view_with_workspace(
    view: &str,
    real_ws_lower: Option<&str>,
) -> Result<(), PolicyDenial> {
    let slash_view = view.replace('\\', "/");

    if has_unc_or_device_path(view) {
        return Err(PolicyDenial {
            category: "path",
            reason: "UNC network share (`\\\\host\\share`) and Win32 device paths (`\\\\.\\`, `\\\\?\\`) are blocked".into(),
        });
    }

    for (needle, cat, msg) in BLOCKED_SUBSTRINGS {
        if slash_view.contains(needle) {
            return Err(PolicyDenial {
                category: cat,
                reason: (*msg).to_string(),
            });
        }
    }

    for (word, cat, msg) in ANYWHERE_BLOCKED_WORDS {
        if contains_word(view, word) {
            return Err(PolicyDenial {
                category: cat,
                reason: (*msg).to_string(),
            });
        }
    }

    for seg in slash_view.split(|c: char| {
        c == '/' || c.is_whitespace() || matches!(c, '\'' | '"' | ';' | ',' | '=' | '(' | ')')
    }) {
        if SENSITIVE_DOT_SEGMENTS.contains(&seg) {
            return Err(PolicyDenial {
                category: "path",
                reason: format!("sensitive credential/config path `{seg}` is blocked"),
            });
        }
    }

    for var in SENSITIVE_ENV_VARS {
        if view.contains(&format!("$env:{var}"))
            || view.contains(&format!("${{env:{var}}}"))
            || view.contains(&format!("%{var}%"))
            || view.contains(&format!("env:{var}"))
            || (view.contains("getenvironmentvariable") && contains_word(view, var))
        {
            return Err(PolicyDenial {
                category: "identity",
                reason: format!("probing host environment variable `{var}` is blocked"),
            });
        }
    }

    static PS_FMT_CALL_RE: OnceLock<Regex> = OnceLock::new();
    let ps_fmt_call = PS_FMT_CALL_RE
        .get_or_init(|| Regex::new(r#"[&.]\s*\([^)]*-f\b"#).expect("valid ps format call regex"));
    if ps_fmt_call.is_match(view) {
        return Err(PolicyDenial {
            category: "obfuscation",
            reason: "PowerShell format-operator command invocation (`& (... -f ...)`) is blocked"
                .into(),
        });
    }
    if (view.contains("[char]") || view.contains("[char[]]"))
        && (view.contains("join") || view.contains("getstring") || view.contains('&'))
    {
        return Err(PolicyDenial {
            category: "obfuscation",
            reason: "PowerShell `[char]` array string-assembly obfuscation is blocked".into(),
        });
    }

    if (view.contains("hklm:")
        || view.contains("hkcu:")
        || view.contains("hkcr:")
        || view.contains("hku:")
        || view.contains("registry::")
        || view.contains("win32.registry")
        || slash_view.contains("hklm/")
        || slash_view.contains("hkcu/")
        || slash_view.contains("hkey_local_machine/")
        || slash_view.contains("hkey_current_user/"))
        && (slash_view.contains("/environment")
            || slash_view.contains("/onedrive")
            || slash_view.contains("/sam")
            || slash_view.contains("/security")
            || slash_view.contains("/lsa")
            || slash_view.contains("/computername")
            || slash_view.contains("/nls/"))
    {
        return Err(PolicyDenial {
            category: "identity",
            reason: "reading sensitive Windows registry keys is blocked".into(),
        });
    }

    static WIN_DRIVE_RE: OnceLock<Regex> = OnceLock::new();
    let win_drive_re = WIN_DRIVE_RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|[\s'"=(,:;])([a-z]:[/\\][^\r\n'"`;&|()<>]*)"#).unwrap()
    });
    for caps in win_drive_re.captures_iter(&slash_view) {
        let path_str = caps[1].to_ascii_lowercase();
        let has_traversal = path_str.contains("/..") || path_str.contains("../");
        let has_ads = path_str.get(2..).is_some_and(|rest| rest.contains(':'));
        if has_traversal
            || has_ads
            || !ALLOWED_RAW_WIN_PREFIXES
                .iter()
                .any(|pref| path_str.starts_with(pref))
        {
            return Err(PolicyDenial {
                category: "path",
                reason: format!(
                    "raw host Windows path `{}` outside system/toolchain directories is blocked; use `/workspace/...` or relative workspace paths instead",
                    &caps[1]
                ),
            });
        }
    }

    let ws_checked_view = match real_ws_lower {
        Some(ws_lower) => canonicalize_real_workspace_in_view(&slash_view, ws_lower)?,
        None => slash_view,
    };

    static HOST_LINUX_RE: OnceLock<Regex> = OnceLock::new();
    let host_linux_re = HOST_LINUX_RE.get_or_init(|| {
        Regex::new(r#"(?:^|[\s'"=(,:;])(/(?:mnt|root|run/wsl|etc/shadow|proc)(?:/|$|\s|['"]))"#)
            .unwrap()
    });
    if let Some(m) = host_linux_re.captures(&ws_checked_view) {
        return Err(PolicyDenial {
            category: "path",
            reason: format!(
                "host Linux path `{}` is not permitted under winexec; use `/workspace/...`",
                m[1].trim()
            ),
        });
    }

    // Validate every `/workspace/...` reference (blocks `..` escapes AND NTFS ADS `:stream`)
    static WS_PATH_RE: OnceLock<Regex> = OnceLock::new();
    let ws_path_re =
        WS_PATH_RE.get_or_init(|| Regex::new(r#"/workspace(?:/[^\r\n'"`;&|()<>]*)?"#).unwrap());
    for m in ws_path_re.find_iter(&ws_checked_view) {
        let end = m.end();
        if end < ws_checked_view.len() {
            let next_b = ws_checked_view.as_bytes()[end];
            if next_b == b':' {
                return Err(PolicyDenial {
                    category: "path",
                    reason: format!("NTFS Alternate Data Stream (`:`) in `{}` is blocked", m.as_str()),
                });
            }
            if next_b.is_ascii_alphanumeric() || matches!(next_b, b'_' | b'-' | b'.') {
                continue;
            }
        }
        let p = m.as_str();
        let mut depth: i32 = 0;
        for seg in p.strip_prefix("/workspace").unwrap_or("").split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg.contains(':') {
                return Err(PolicyDenial {
                    category: "path",
                    reason: format!("NTFS Alternate Data Stream (`:`) in `{p}` is blocked"),
                });
            }
            if seg == ".." {
                depth -= 1;
                if depth < 0 {
                    return Err(PolicyDenial {
                        category: "path",
                        reason: format!("path traversal escaping `/workspace` in `{p}` is blocked"),
                    });
                }
            } else {
                depth += 1;
            }
        }
    }

    Ok(())
}

fn extract_cmd_payloads(args: &[String]) -> Result<Vec<String>, PolicyDenial> {
    let mut payloads = Vec::new();
    for (idx, arg) in args.iter().enumerate() {
        let norm = normalize_unicode_dashes_and_quotes(arg);
        let trimmed = norm.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower == "/k" || lower == "-k" || lower.starts_with("/k") || lower.starts_with("-k") {
            return Err(PolicyDenial {
                category: "input",
                reason: "`cmd.exe /k` interactive shell mode is blocked; use `/c`".into(),
            });
        }
        if lower == "/c" || lower == "-c" {
            if idx + 1 < args.len() {
                payloads.push(args[idx + 1..].join(" "));
            }
            break;
        }
        if let Some(attached) = trimmed
            .strip_prefix("/c")
            .or_else(|| trimmed.strip_prefix("/C"))
            .or_else(|| trimmed.strip_prefix("-c"))
            .or_else(|| trimmed.strip_prefix("-C"))
        {
            if !attached.is_empty() {
                let cleaned = attached.trim_start_matches(':');
                let mut combined = cleaned.to_string();
                if idx + 1 < args.len() {
                    combined.push(' ');
                    combined.push_str(&args[idx + 1..].join(" "));
                }
                payloads.push(combined);
                break;
            }
        }
    }
    Ok(payloads)
}

fn inspect_shell_segments(view: &str) -> Result<(), PolicyDenial> {
    static SEP_RE: OnceLock<Regex> = OnceLock::new();
    let sep_re =
        SEP_RE.get_or_init(|| Regex::new(r#"&&|\|\||[&|;\r\n()]"#).expect("valid shell sep regex"));
    for raw_seg in sep_re.split(view) {
        let seg = raw_seg.trim();
        if seg.is_empty() {
            continue;
        }
        let mut tokens = seg.split_whitespace();
        let Some(mut first) = tokens.next() else {
            continue;
        };
        if matches!(first, "&" | "." | "@" | "call" | "start") {
            if let Some(next) = tokens.next() {
                first = next;
            }
        }
        // Reject drive-relative (`C:cmd`, `C:reg`) and ADS subcommand heads inside shells!
        let first_unq = first.trim_matches(|c| matches!(c, '"' | '\''));
        let is_ps_static_call = first_unq.starts_with('[')
            && first_unq.contains("]::")
            && !first_unq.replace("::", "").contains(':');
        if first_unq.contains(':')
            && !is_ps_static_call
            && !(first_unq.len() >= 3
                && first_unq.as_bytes()[0].is_ascii_alphabetic()
                && first_unq.as_bytes()[1] == b':'
                && matches!(first_unq.as_bytes()[2], b'\\' | b'/'))
        {
            // Ignore benign PowerShell drive-only cd (`C:`) or PS scope variables (`$x:y` / `env:`)
            if !first_unq.starts_with('$') && first_unq.len() > 2 {
                return Err(PolicyDenial {
                    category: "path",
                    reason: format!("drive-relative or ADS command `{first_unq}` is blocked"),
                });
            }
        }
        let head = normalize_command_name(first);
        if let Some((cat, msg)) = blocked_command_category(&head) {
            return Err(PolicyDenial {
                category: cat,
                reason: format!("blocked command `{head}`: {msg}"),
            });
        }
        if head == "reg" {
            let rest: Vec<&str> = tokens.collect();
            let sub = rest.first().copied().unwrap_or("");
            if matches!(sub, "save" | "export") {
                return Err(PolicyDenial {
                    category: "identity",
                    reason: format!("`reg {sub}` is blocked"),
                });
            }
            let joined = rest.join(" ").replace('\\', "/");
            if joined.contains("environment")
                || joined.contains("timezone")
                || joined.contains("international")
                || joined.contains("machineguid")
                || joined.contains("cryptography")
                || joined.contains("currentversion")
                || joined.contains("onedrive")
                || joined.contains("internet settings")
                || joined.contains("tcpip")
                || joined.contains("geo")
                || joined.contains("lxss")
                || joined.contains("computername")
                || joined.contains("nls/")
                || joined.contains("/sam")
                || joined.contains("/security")
            {
                return Err(PolicyDenial {
                    category: "identity",
                    reason: "reading sensitive Windows registry keys via `reg` is blocked".into(),
                });
            }
        } else if matches!(head.as_str(), "powershell" | "pwsh") {
            for t in tokens {
                if is_ps_encoded_flag(t) {
                    return Err(PolicyDenial {
                        category: "obfuscation",
                        reason: format!("PowerShell encoded command flag `{t}` is blocked"),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Gate 1 entry point: inspects `program`, `args`, and `cwd` for sensitive probes,
/// bypass syntax, UNC/device/drive-relative/ADS paths, `.bat` injection, or path escapes.
pub fn inspect_command_policy(
    program: &str,
    args: &[String],
    cwd: &str,
) -> Result<(), PolicyDenial> {
    inspect_command_policy_for_workspace(program, args, cwd, None)
}

/// Gate 1 entry point accepting either `/workspace` or the configured real `workspace_root`
/// (Route A) while preserving all traversal, ADS, symlink, and host-path checks.
pub fn inspect_command_policy_for_workspace(
    program: &str,
    args: &[String],
    cwd: &str,
    real_workspace_root: Option<&str>,
) -> Result<(), PolicyDenial> {
    let real_ws = normalize_real_workspace_root(real_workspace_root);
    let real_ws_lower = real_ws.map(str::to_ascii_lowercase);
    if program.trim().is_empty()
        || program.contains('\0')
        || program.contains('\r')
        || program.contains('\n')
    {
        return Err(PolicyDenial {
            category: "input",
            reason: "program name is empty or contains invalid control characters".into(),
        });
    }
    if has_unc_or_device_path(program) {
        return Err(PolicyDenial {
            category: "path",
            reason: "UNC network share or Win32 device path in program is blocked".into(),
        });
    }
    validate_program_colon_syntax(program)?;
    if is_reserved_windows_name(
        program
            .rsplit(['\\', '/', ':'])
            .next()
            .unwrap_or(program)
            .trim_matches(|c| matches!(c, '"' | '\'')),
    ) {
        return Err(PolicyDenial {
            category: "path",
            reason: format!("reserved Windows device name `{program}` is blocked"),
        });
    }
    let is_under_workspace = is_path_prefix_match(program, GUEST_WORKSPACE_ROOT)
        || real_ws.is_some_and(|ws| is_path_prefix_match(program, ws));
    if (program.contains('\\') || program.contains('/'))
        && !is_under_workspace
        && (program.contains("..") || program.starts_with('\\'))
    {
        return Err(PolicyDenial {
            category: "path",
            reason: format!("unsafe program path `{program}` is blocked"),
        });
    }

    if args.len() > MAX_ARGS {
        return Err(PolicyDenial {
            category: "input",
            reason: format!("too many arguments ({} > max {MAX_ARGS})", args.len()),
        });
    }
    for a in args {
        if a.contains('\0') {
            return Err(PolicyDenial {
                category: "input",
                reason: "argument contains NUL byte".into(),
            });
        }
    }
    let _ = validate_guest_cwd_rel_for_workspace(cwd, real_ws)?;

    let prog_views = [
        program.to_ascii_lowercase(),
        deobfuscate_powershell(program),
        deobfuscate_cmd(program),
    ];
    for pv in &prog_views {
        let head = normalize_command_name(pv);
        if let Some((cat, msg)) = blocked_command_category(&head) {
            return Err(PolicyDenial {
                category: cat,
                reason: format!("blocked command `{head}`: {msg}"),
            });
        }
        inspect_text_view_with_workspace(pv, real_ws_lower.as_deref())?;
    }

    let canonical_prog = normalize_command_name(program);
    let prog_lower = program.trim().to_ascii_lowercase();
    let is_ps = matches!(canonical_prog.as_str(), "powershell" | "pwsh");
    let is_cmd = canonical_prog == "cmd";
    let is_reg = canonical_prog == "reg";
    let is_batch = prog_lower.ends_with(".bat") || prog_lower.ends_with(".cmd");

    if is_ps {
        for arg in args {
            if is_ps_encoded_flag(arg) {
                return Err(PolicyDenial {
                    category: "obfuscation",
                    reason: format!("PowerShell encoded command flag `{arg}` is blocked"),
                });
            }
        }
    }

    if is_reg {
        let full_reg = format!("reg {}", args.join(" "));
        inspect_shell_segments(&deobfuscate_cmd(&full_reg))?;
    }

    if is_batch {
        if program.chars().any(|c| {
            matches!(
                c,
                '&' | '|' | '<' | '>' | '^' | '%' | '!' | '"' | '\r' | '\n'
            )
        }) {
            return Err(PolicyDenial {
                category: "obfuscation",
                reason: "cmd.exe metacharacters (`&|<>^%!\"` or newlines) are blocked in `.bat`/`.cmd` program paths (CVE-2024-24576)"
                    .into(),
            });
        }
        for arg in args {
            if arg.chars().any(|c| {
                matches!(
                    c,
                    '&' | '|' | '<' | '>' | '^' | '%' | '!' | '"' | '\r' | '\n'
                )
            }) {
                return Err(PolicyDenial {
                    category: "obfuscation",
                    reason: "cmd.exe metacharacters (`&|<>^%!\"` or newlines) are blocked in `.bat`/`.cmd` arguments (CVE-2024-24576)"
                        .into(),
                });
            }
        }
    }

    for arg in args {
        let views = [
            arg.to_ascii_lowercase(),
            deobfuscate_powershell(arg),
            deobfuscate_cmd(arg),
        ];
        for v in &views {
            inspect_text_view_with_workspace(v, real_ws_lower.as_deref())?;
            if is_ps || is_cmd || is_batch {
                inspect_shell_segments(v)?;
            }
        }
    }

    if is_cmd {
        for payload in extract_cmd_payloads(args)? {
            for v in [
                payload.to_ascii_lowercase(),
                deobfuscate_powershell(&payload),
                deobfuscate_cmd(&payload),
            ] {
                inspect_text_view_with_workspace(&v, real_ws_lower.as_deref())?;
                inspect_shell_segments(&v)?;
            }
        }
    }
    if is_ps {
        if let Some(pos) = args.iter().position(|a| is_ps_command_flag(a)) {
            let tail = args[pos + 1..].join(" ");
            for v in [
                tail.to_ascii_lowercase(),
                deobfuscate_powershell(&tail),
                deobfuscate_cmd(&tail),
            ] {
                inspect_text_view_with_workspace(&v, real_ws_lower.as_deref())?;
                inspect_shell_segments(&v)?;
            }
        }
    }

    Ok(())
}

/// Decodes raw script bytes strictly: supports UTF-16 LE BOM (`FF FE`), UTF-16 BE BOM
/// (`FE FF`), UTF-8 BOM (`EF BB BF`), and UTF-8; fails closed on NUL bytes in non-UTF-16
/// files or invalid UTF-8/UTF-16 byte sequences (prevents lossy-decode scan evasion).
pub fn decode_script_bytes_fail_closed(raw: &[u8], label: &str) -> Result<String, PolicyDenial> {
    if raw.starts_with(&[0xFF, 0xFE]) {
        let body = &raw[2..];
        if body.len() % 2 != 0 {
            return Err(PolicyDenial {
                category: "obfuscation",
                reason: format!("malformed odd-length UTF-16 LE script `{label}`"),
            });
        }
        let u16s: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16(&u16s).map_err(|_| PolicyDenial {
            category: "obfuscation",
            reason: format!("invalid UTF-16 LE surrogate in script `{label}`"),
        })?;
        if s.contains('\0') {
            return Err(PolicyDenial {
                category: "obfuscation",
                reason: format!("NUL character inside UTF-16 LE script `{label}`"),
            });
        }
        return Ok(s);
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        let body = &raw[2..];
        if body.len() % 2 != 0 {
            return Err(PolicyDenial {
                category: "obfuscation",
                reason: format!("malformed odd-length UTF-16 BE script `{label}`"),
            });
        }
        let u16s: Vec<u16> = body
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16(&u16s).map_err(|_| PolicyDenial {
            category: "obfuscation",
            reason: format!("invalid UTF-16 BE surrogate in script `{label}`"),
        })?;
        if s.contains('\0') {
            return Err(PolicyDenial {
                category: "obfuscation",
                reason: format!("NUL character inside UTF-16 BE script `{label}`"),
            });
        }
        return Ok(s);
    }
    let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    if slice.contains(&0) {
        return Err(PolicyDenial {
            category: "obfuscation",
            reason: format!("NUL bytes in non-BOM script `{label}` (fail-closed)"),
        });
    }
    std::str::from_utf8(slice)
        .map(ToString::to_string)
        .map_err(|_| PolicyDenial {
            category: "obfuscation",
            reason: format!("non-UTF-8 / binary encoding in script `{label}` (fail-closed)"),
        })
}

/// Scans a small workspace `.ps1`/`.bat`/`.cmd` script file (comment lines stripped)
/// before direct execution via `-File` / positional script / `cmd /c script.bat`.
pub fn inspect_script_content(content: &str, ext_lower: &str) -> Result<(), PolicyDenial> {
    inspect_script_content_for_workspace(content, ext_lower, None)
}

fn inspect_script_content_for_workspace(
    content: &str,
    ext_lower: &str,
    real_workspace_root: Option<&str>,
) -> Result<(), PolicyDenial> {
    let real_ws_lower =
        normalize_real_workspace_root(real_workspace_root).map(str::to_ascii_lowercase);
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if ext_lower == "ps1" && trimmed.starts_with('#') {
            continue;
        }
        if matches!(ext_lower, "bat" | "cmd") {
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("::") || lower == "rem" || lower.starts_with("rem ") {
                continue;
            }
        }
        for v in [
            trimmed.to_ascii_lowercase(),
            deobfuscate_powershell(trimmed),
            deobfuscate_cmd(trimmed),
        ] {
            inspect_text_view_with_workspace(&v, real_ws_lower.as_deref())?;
            inspect_shell_segments(&v)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Workspace Path Mapping (`/workspace/...` or real `workspace_root` -> Windows NTFS path)
// ---------------------------------------------------------------------------

fn validate_and_map_workspace_rel_with_prefix(
    matched: &str,
    prefix: &str,
    win_base: &str,
    #[cfg(unix)] pinned_ws_fd: Option<&rustix::fd::OwnedFd>,
) -> Result<String, PolicyDenial> {
    let rel = matched.strip_prefix(prefix).unwrap_or("");
    let mut clean_segs: Vec<&str> = Vec::new();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if clean_segs.pop().is_none() {
                return Err(PolicyDenial {
                    category: "path",
                    reason: format!("path `{matched}` escapes `{prefix}`"),
                });
            }
            continue;
        }
        if is_invalid_windows_segment(seg) {
            return Err(PolicyDenial {
                category: "path",
                reason: format!("invalid path segment `{seg}` in `{matched}`"),
            });
        }
        clean_segs.push(seg);
    }

    #[cfg(unix)]
    if let Some(ws_fd) = pinned_ws_fd {
        verify_no_host_symlink_escape_fd(ws_fd, &clean_segs)?;
    }

    let mut mapped = win_base.to_string();
    for seg in &clean_segs {
        mapped.push('\\');
        mapped.push_str(seg);
    }
    Ok(mapped)
}

fn translate_embedded_workspace_prefix(
    input: &str,
    prefix: &str,
    re: &Regex,
    win_base: &str,
    #[cfg(unix)] pinned_ws_fd: Option<&rustix::fd::OwnedFd>,
) -> Result<String, PolicyDenial> {
    let mut result = String::with_capacity(input.len());
    let mut last_end = 0usize;
    for m in re.find_iter(input) {
        if m.start() > 0 {
            let prev = input.as_bytes()[m.start() - 1];
            if prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'-' | b'.' | b'/') {
                continue;
            }
        }
        if m.end() < input.len() {
            let next = input.as_bytes()[m.end()];
            if next == b':' {
                return Err(PolicyDenial {
                    category: "path",
                    reason: format!("NTFS Alternate Data Stream (`:`) in `{}` is blocked", m.as_str()),
                });
            }
            if next.is_ascii_alphanumeric() || matches!(next, b'_' | b'-' | b'.') {
                continue;
            }
        }
        let mapped = validate_and_map_workspace_rel_with_prefix(
            m.as_str(),
            prefix,
            win_base,
            #[cfg(unix)]
            pinned_ws_fd,
        )?;
        result.push_str(&input[last_end..m.start()]);
        result.push_str(&mapped);
        last_end = m.end();
    }
    result.push_str(&input[last_end..]);
    Ok(result)
}

pub fn translate_guest_arg_paths(
    arg: &str,
    win_ws_root: &str,
    #[cfg(unix)] pinned_ws_fd: Option<&rustix::fd::OwnedFd>,
    #[cfg(not(unix))] pinned_ws_fd: Option<&()>,
) -> Result<String, PolicyDenial> {
    translate_guest_arg_paths_for_workspace(arg, win_ws_root, None, pinned_ws_fd)
}

pub fn translate_guest_arg_paths_for_workspace(
    arg: &str,
    win_ws_root: &str,
    real_workspace_root: Option<&str>,
    #[cfg(unix)] pinned_ws_fd: Option<&rustix::fd::OwnedFd>,
    #[cfg(not(unix))] _pinned_ws_fd: Option<&()>,
) -> Result<String, PolicyDenial> {
    let win_base = win_ws_root.trim_end_matches(['\\', '/']);
    let real_ws = normalize_real_workspace_root(real_workspace_root);

    let no_shell_meta = !arg
        .chars()
        .any(|c| matches!(c, '\r' | '\n' | ';' | '&' | '|' | '`'));
    if no_shell_meta {
        if let Some(ws_root) = real_ws {
            if is_path_prefix_match(arg, ws_root) {
                return validate_and_map_workspace_rel_with_prefix(
                    arg,
                    ws_root,
                    win_base,
                    #[cfg(unix)]
                    pinned_ws_fd,
                );
            }
        }
        if is_path_prefix_match(arg, GUEST_WORKSPACE_ROOT) {
            return validate_and_map_workspace_rel_with_prefix(
                arg,
                GUEST_WORKSPACE_ROOT,
                win_base,
                #[cfg(unix)]
                pinned_ws_fd,
            );
        }
    }

    let step1 = if let Some(ws_root) = real_ws {
        if arg.contains(ws_root) {
            let pat = format!(r#"{}(?:/[^\s'"`;&|()<>]*)?"#, regex::escape(ws_root));
            if let Ok(real_re) = Regex::new(&pat) {
                translate_embedded_workspace_prefix(
                    arg,
                    ws_root,
                    &real_re,
                    win_base,
                    #[cfg(unix)]
                    pinned_ws_fd,
                )?
            } else {
                arg.to_string()
            }
        } else {
            arg.to_string()
        }
    } else {
        arg.to_string()
    };

    static WS_ARG_RE: OnceLock<Regex> = OnceLock::new();
    let re = WS_ARG_RE.get_or_init(|| Regex::new(r#"/workspace(?:/[^\s'"`;&|()<>]*)?"#).unwrap());
    translate_embedded_workspace_prefix(
        &step1,
        GUEST_WORKSPACE_ROOT,
        re,
        win_base,
        #[cfg(unix)]
        pinned_ws_fd,
    )
}

#[cfg(unix)]
fn verify_no_host_symlink_escape_fd(
    ws_fd: &rustix::fd::OwnedFd,
    rel_segs: &[&str],
) -> Result<(), PolicyDenial> {
    use rustix::fs::{AtFlags, Mode, OFlags, openat, statat};
    use rustix::io::Errno;

    if rel_segs.is_empty() {
        return Ok(());
    }
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut owned_cur: Option<rustix::fd::OwnedFd> = None;

    for (idx, seg) in rel_segs.iter().enumerate() {
        let cur_fd = owned_cur.as_ref().unwrap_or(ws_fd);
        let is_last = idx + 1 == rel_segs.len();
        if is_last {
            match statat(cur_fd, *seg, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    if rustix::fs::FileType::from_raw_mode(st.st_mode).is_symlink() {
                        return Err(PolicyDenial {
                            category: "path",
                            reason: format!(
                                "refusing symlink path component `{seg}` inside `/workspace`"
                            ),
                        });
                    }
                }
                Err(Errno::NOENT) => return Ok(()),
                Err(e) => {
                    return Err(PolicyDenial {
                        category: "path",
                        reason: format!("cannot stat workspace path `{seg}`: {e}"),
                    });
                }
            }
        } else {
            match openat(cur_fd, *seg, dir_flags, Mode::empty()) {
                Ok(next_fd) => owned_cur = Some(next_fd),
                Err(Errno::NOENT) => return Ok(()),
                Err(e) => {
                    return Err(PolicyDenial {
                        category: "path",
                        reason: format!(
                            "refusing symlinked or inaccessible directory `{seg}` inside `/workspace`: {e}"
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Gate 3: Panic-Free O(N) Escape-Aware WinOutputSanitizer (+ chained Redactor)
// ---------------------------------------------------------------------------

pub struct WinOutputSanitizer {
    ascii_ac: Option<AhoCorasick>,
    ascii_replacements: Vec<String>,
    non_ascii_rules: Vec<(Regex, String)>,
    rewritten_slash_re: Regex,
    bare_username_re: Option<Regex>,
    bare_computername_re: Option<Regex>,
    cage_hostname: String,
    redactor: Redactor,
}

impl WinOutputSanitizer {
    pub fn new(facts: &WinHostFacts) -> Self {
        Self::with_guest_paths(facts, GUEST_WORKSPACE_ROOT, "/home/dev")
    }

    /// Builds a Gate 3 sanitizer targeting `guest_ws_root` (e.g. real Route A workspace
    /// `/mnt/c/Users/...` or `/root/...`, or legacy `/workspace`) and `guest_home` (e.g.
    /// real `linux_real_home`, or legacy `/home/dev`).
    pub fn with_guest_paths(
        facts: &WinHostFacts,
        guest_ws_root: &str,
        guest_home: &str,
    ) -> Self {
        let guest_ws = {
            let t = guest_ws_root.trim().trim_end_matches('/');
            if t.is_empty() {
                GUEST_WORKSPACE_ROOT
            } else {
                t
            }
        };
        let guest_home = {
            let t = guest_home.trim().trim_end_matches('/');
            if t.is_empty() { "/home/dev" } else { t }
        };
        let win_cache_dir = format!("{guest_home}/.cache/win");

        let mut ascii_pairs: Vec<(String, String)> = Vec::new();
        let mut non_ascii_pairs: Vec<(String, String)> = Vec::new();

        let mut push_literal = |raw: &str, replacement: &str| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return;
            }
            if trimmed.is_ascii() {
                ascii_pairs.push((trimmed.to_ascii_lowercase(), replacement.to_string()));
            } else {
                non_ascii_pairs.push((trimmed.to_string(), replacement.to_string()));
            }
        };

        let mut push_path_variants = |raw_path: &str, replacement: &str| {
            let trimmed = raw_path.trim().trim_end_matches(['\\', '/']);
            if trimmed.len() < 3 {
                return;
            }
            let bs = trimmed.replace('/', "\\");
            let fs = trimmed.replace('\\', "/");
            let mut variants = vec![
                format!(r"\\?\{bs}"),
                format!(r"//?/{fs}"),
                format!("file:///{fs}"),
                bs.replace('\\', r"\\"),
                bs.clone(),
                fs.clone(),
                urlencoding::encode(&bs).into_owned(),
                urlencoding::encode(&fs).into_owned(),
            ];
            if fs.len() >= 3 && fs.as_bytes()[1] == b':' {
                let drive = &fs[..1];
                let rest_fs = &fs[2..];
                let rest_bs = &bs[2..];
                variants.push(format!("{drive}%3A{rest_fs}"));
                variants.push(format!("{drive}%3A{rest_bs}"));
                variants.push(format!("file:///{drive}%3A{rest_fs}"));
                if rest_fs.contains(' ') {
                    variants.push(format!("{drive}%3A{}", rest_fs.replace(' ', "%20")));
                    variants.push(format!("file:///{drive}%3A{}", rest_fs.replace(' ', "%20")));
                }
                if let Some(after_slash) = rest_bs.strip_prefix('\\') {
                    variants.push(format!("{drive}:/{after_slash}"));
                }
                if let Some(after_slash) = rest_fs.strip_prefix('/') {
                    variants.push(format!("{drive}:\\{after_slash}"));
                }
            }
            if fs.contains(' ') {
                variants.push(fs.replace(' ', "%20"));
                variants.push(bs.replace(' ', "%20"));
                variants.push(format!("file:///{}", fs.replace(' ', "%20")));
            }
            for v in variants {
                push_literal(&v, replacement);
            }
        };

        push_path_variants(&facts.win_ws_root, guest_ws);
        if !facts.win_ws_short.is_empty()
            && !facts.win_ws_short.eq_ignore_ascii_case(&facts.win_ws_root)
        {
            push_path_variants(&facts.win_ws_short, guest_ws);
        }
        push_path_variants(&facts.win_ac_folder, &win_cache_dir);
        // Windows 11 AppContainer automatically redirects `%TEMP%`/`%LOCALAPPDATA%` under
        // `%USERPROFILE%\AppData\Local\Packages\...` into `<AC>\AppData\Local\Packages\<moniker>\AC\...`.
        // Register the doubled form so LeftmostLongest collapses it cleanly to `<guest_home>/.cache/win`!
        if let Some(idx) = facts
            .win_ac_folder
            .to_ascii_lowercase()
            .find(r"\appdata\local\packages\")
        {
            let ac_trim = facts.win_ac_folder.trim_end_matches(['\\', '/']);
            let doubled_ac = format!("{ac_trim}{}", &facts.win_ac_folder[idx..]);
            push_path_variants(&doubled_ac, &win_cache_dir);
            if facts
                .win_ws_root
                .to_ascii_lowercase()
                .starts_with(&format!("{}\\", ac_trim.to_ascii_lowercase()))
            {
                let doubled_ws = format!("{ac_trim}{}", &facts.win_ws_root[idx..]);
                push_path_variants(&doubled_ws, guest_ws);
            }
        }
        if !facts.win_ac_folder_short.is_empty() {
            let ac_trim = facts.win_ac_folder.trim_end_matches(['\\', '/']);
            if facts
                .win_ws_root
                .to_ascii_lowercase()
                .starts_with(&format!("{}\\", ac_trim.to_ascii_lowercase()))
            {
                let rel_suffix = &facts.win_ws_root[ac_trim.len()..];
                let short_ws = format!(
                    "{}{}",
                    facts.win_ac_folder_short.trim_end_matches(['\\', '/']),
                    rel_suffix
                );
                push_path_variants(&short_ws, guest_ws);
            }
            push_path_variants(&facts.win_ac_folder_short, &win_cache_dir);
        }
        push_path_variants(&facts.win_userprofile, guest_home);
        if !facts.win_userprofile.trim().is_empty() {
            push_path_variants(
                &format!(
                    r"{}\AppData\Local\Packages",
                    facts.win_userprofile.trim().trim_end_matches(['\\', '/'])
                ),
                &win_cache_dir,
            );
        }
        if !facts.win_userprofile_short.is_empty() {
            push_path_variants(&facts.win_userprofile_short, guest_home);
        }
        let real_home_trim = facts.linux_real_home.trim().trim_end_matches('/');
        if !real_home_trim.is_empty() && real_home_trim != guest_home {
            push_path_variants(real_home_trim, guest_home);
        }

        if !facts.wsl_distro_name.trim().is_empty() {
            let d = facts.wsl_distro_name.trim();
            for prefix in [
                format!(r"\\?\UNC\wsl.localhost\{d}"),
                format!(r"\\?\UNC\wsl$\{d}"),
                format!(r"\\\\wsl.localhost\\{d}"),
                format!(r"\\\\wsl$\\{d}"),
                format!(r"\\wsl.localhost\{d}"),
                format!(r"\\wsl$\{d}"),
                format!("//wsl.localhost/{d}"),
                format!("//wsl$/{d}"),
            ] {
                push_literal(&prefix, "");
            }
        }

        for sid in [&facts.win_user_sid, &facts.win_ac_sid] {
            let s = sid.trim();
            if s.starts_with("S-1-") && s.len() >= 10 {
                push_literal(s, "[REDACTED_SID]");
            }
        }
        if facts.win_machine_guid.trim().len() >= 16 {
            push_literal(facts.win_machine_guid.trim(), "[REDACTED_GUID]");
        }

        let cage_tz = if facts.cage_timezone.trim().is_empty() {
            "UTC".to_string()
        } else {
            facts.cage_timezone.trim().to_string()
        };
        for tz in [&facts.win_tz_id, &facts.win_tz_std, &facts.win_tz_dst] {
            let t = tz.trim();
            if t.len() >= 4 && !t.eq_ignore_ascii_case(&cage_tz) && !t.eq_ignore_ascii_case("utc") {
                push_literal(t, &cage_tz);
            }
        }

        for ip in &facts.host_ips {
            let t = ip.trim();
            if t.len() >= 4 && !t.starts_with("127.") && t != "::1" {
                push_literal(t, "[REDACTED_IP]");
            }
        }
        for mac in &facts.host_macs {
            let t = mac.trim();
            if t.len() >= 12 {
                push_literal(&t.replace('-', ":"), "[REDACTED_MAC]");
                push_literal(&t.replace(':', "-"), "[REDACTED_MAC]");
            }
        }

        let uname = facts.win_username.trim();
        let guest_ws_lower = guest_ws.to_ascii_lowercase();
        let guest_home_lower = guest_home.to_ascii_lowercase();
        let uname_lower = uname.to_ascii_lowercase();
        let guest_paths_contain_uname = !uname.is_empty()
            && (guest_ws_lower
                .split('/')
                .any(|seg| seg == uname_lower)
                || guest_home_lower
                    .split('/')
                    .any(|seg| seg == uname_lower));
        if !uname.is_empty() && !uname.eq_ignore_ascii_case("dev") && !guest_paths_contain_uname {
            let guest_home_rel = guest_home.trim_start_matches('/');
            for pat in [
                format!(r"users\{uname}"),
                format!("users/{uname}"),
                format!(r"users\\{uname}"),
            ] {
                push_literal(&pat, guest_home_rel);
            }
        }

        for secret in &facts.extra_secrets {
            let s = secret.trim();
            if s.len() >= 8 {
                push_literal(s, "[REDACTED_SECRET]");
            }
        }

        ascii_pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        ascii_pairs.dedup_by(|a, b| a.0 == b.0);
        let (ascii_ac, ascii_replacements) = if ascii_pairs.is_empty() {
            (None, Vec::new())
        } else {
            let pats: Vec<&str> = ascii_pairs.iter().map(|(p, _)| p.as_str()).collect();
            let reps: Vec<String> = ascii_pairs.iter().map(|(_, r)| r.clone()).collect();
            let ac = AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::LeftmostLongest)
                .build(&pats)
                .ok();
            (ac, reps)
        };

        non_ascii_pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        non_ascii_pairs.dedup_by(|a, b| a.0 == b.0);
        let non_ascii_rules: Vec<(Regex, String)> = non_ascii_pairs
            .into_iter()
            .filter_map(|(pat, rep)| {
                Regex::new(&format!("(?i){}", regex::escape(&pat)))
                    .ok()
                    .map(|re| (re, rep))
            })
            .collect();

        let cage_hostname = if facts.cage_hostname.trim().is_empty() {
            "dev-host".to_string()
        } else {
            facts.cage_hostname.trim().to_string()
        };
        let bare_username_re = (!uname.is_empty()
            && uname.len() >= 3
            && !uname.eq_ignore_ascii_case("dev")
            && !guest_paths_contain_uname)
            .then(|| {
                Regex::new(&format!(
                    r"(?i)(^|[^A-Za-z0-9_]){}($|[^A-Za-z0-9_])",
                    regex::escape(uname)
                ))
                .ok()
            })
            .flatten();

        let cname = facts.win_computername.trim();
        let bare_computername_re =
            (!cname.is_empty() && cname.len() >= 2 && !cname.eq_ignore_ascii_case(&cage_hostname))
                .then(|| {
                    Regex::new(&format!(
                        r"(?i)(^|[^A-Za-z0-9_]){}($|[^A-Za-z0-9_])",
                        regex::escape(cname)
                    ))
                    .ok()
                })
                .flatten();

        let mut slash_prefixes = vec![
            win_cache_dir,
            guest_ws.to_string(),
            guest_home.to_string(),
            GUEST_WORKSPACE_ROOT.to_string(),
        ];
        slash_prefixes.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        slash_prefixes.dedup();
        let alt = slash_prefixes
            .iter()
            .map(|p| regex::escape(p))
            .collect::<Vec<_>>()
            .join("|");
        let rewritten_slash_re =
            Regex::new(&format!(r"((?:{alt}))(\\[A-Za-z0-9_.\-\\]+)"))
                .expect("valid rewritten slash regex");

        let berth_cfg = crate::berth::load_config(&crate::berth::BerthPaths::from_env())
            .ok()
            .flatten();
        let redactor = Redactor::from_runtime_environment(berth_cfg.as_ref());

        Self {
            ascii_ac,
            ascii_replacements,
            non_ascii_rules,
            rewritten_slash_re,
            bare_username_re,
            bare_computername_re,
            cage_hostname,
            redactor,
        }
    }

    pub fn sanitize(&self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        let mut out = if let Some(ac) = &self.ascii_ac {
            ac.replace_all(input, &self.ascii_replacements)
        } else {
            input.to_string()
        };

        for (re, rep) in &self.non_ascii_rules {
            out = re.replace_all(&out, rep.as_str()).into_owned();
        }

        // Scrub arbitrary WSL UNC prefixes including 4-backslash JSON-escaped `\\\\wsl.localhost\\<distro>`.
        static ANY_WSL_UNC_RE: OnceLock<Regex> = OnceLock::new();
        let wsl_unc_re = ANY_WSL_UNC_RE.get_or_init(|| {
            Regex::new(
                r#"(?i)(?:\\\\\\\\\?\\\\unc\\\\|\\\\\?\\unc\\|\\\\\\\\|\\\\|//)wsl(?:\.localhost|\$)(?:(?:\\\\|[\\/])[A-Za-z0-9._-]+)?"#,
            )
            .expect("valid wsl unc regex")
        });
        out = wsl_unc_re.replace_all(&out, "").into_owned();

        static ANY_WIN_SID_RE: OnceLock<Regex> = OnceLock::new();
        let sid_re = ANY_WIN_SID_RE.get_or_init(|| {
            Regex::new(r"(?i)S-1-(?:5-21-\d+-\d+-\d+(?:-\d+)?|15-2(?:-\d+){7})")
                .expect("valid sid regex")
        });
        out = sid_re.replace_all(&out, "[REDACTED_SID]").into_owned();

        // Escape-aware slash normalization (never corrupts JSON escapes like `\nnext`, `\r`, `\t`, `\"`, `\\`).
        out = normalize_rewritten_posix_slashes(&out, &self.rewritten_slash_re);

        if let Some(re) = &self.bare_computername_re {
            out = replace_word_regex(&out, re, &self.cage_hostname);
        }
        if let Some(re) = &self.bare_username_re {
            out = replace_word_regex(&out, re, "dev");
        }

        let mut report = RedactionReport::new();
        self.redactor.redact_text(&out, &mut report)
    }
}

fn replace_word_regex(text: &str, re: &Regex, replacement: &str) -> String {
    let mut cur = text.to_string();
    for _ in 0..2 {
        let next = re
            .replace_all(&cur, |caps: &regex::Captures| {
                format!("{}{}{}", &caps[1], replacement, &caps[2])
            })
            .into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

/// Linearly scans `text` for JSON string value byte ranges `[start, end)`:
/// - strings opened by an unescaped `"` whose preceding non-whitespace byte is `:`, `,`, or `[`, OR
/// - standalone top-level JSON strings (opening `"` at start of trimmed text/line and closing `"`
///   followed only by horizontal whitespace before CR/LF/EOF).
/// Tracks backslash escapes (`\"`, `\\`, etc.) so escaped quotes never prematurely close a string,
/// and resets on raw CR/LF so plain-text lines never leak state.
fn find_json_string_value_ranges(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut ranges = Vec::new();
    let mut in_string = false;
    let mut is_value_string = false;
    let mut is_top_level_candidate = false;
    let mut escaped = false;
    let mut str_start = 0usize;
    let mut last_non_ws: Option<u8> = None;

    for (i, &b) in bytes.iter().enumerate() {
        if !in_string {
            if b == b'\n' || b == b'\r' {
                last_non_ws = None;
            } else if b == b'"' {
                in_string = true;
                escaped = false;
                is_value_string = matches!(last_non_ws, Some(b':' | b',' | b'['));
                is_top_level_candidate = last_non_ws.is_none();
                str_start = i + 1;
            } else if !b.is_ascii_whitespace() {
                last_non_ws = Some(b);
            }
        } else if b == b'\n' || b == b'\r' {
            // Raw newlines are illegal inside JSON strings; treat as plain text and reset.
            in_string = false;
            is_value_string = false;
            is_top_level_candidate = false;
            escaped = false;
            last_non_ws = None;
        } else if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            let mut valid_top_level_json_str = false;
            if is_top_level_candidate {
                let rest_of_line_ws = bytes[i + 1..]
                    .iter()
                    .take_while(|&&c| c != b'\n' && c != b'\r')
                    .all(|&c| c == b' ' || c == b'\t');
                if rest_of_line_ws {
                    valid_top_level_json_str =
                        serde_json::from_str::<String>(&text[str_start - 1..=i]).is_ok();
                }
            }
            if is_value_string || valid_top_level_json_str {
                ranges.push((str_start, i));
            }
            in_string = false;
            is_value_string = false;
            is_top_level_candidate = false;
            last_non_ws = Some(b'"');
        }
    }
    if in_string && is_value_string {
        ranges.push((str_start, bytes.len()));
    }
    ranges
}

fn offset_in_ranges(ranges: &[(usize, usize)], pos: usize) -> bool {
    ranges
        .binary_search_by(|&(start, end)| {
            if pos < start {
                std::cmp::Ordering::Greater
            } else if pos >= end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

fn normalize_rewritten_posix_slashes(text: &str, re: &Regex) -> String {
    let json_ranges = find_json_string_value_ranges(text);
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for caps in re.captures_iter(text) {
        let full = caps.get(0).unwrap();
        let prefix = &caps[1];
        let tail = &caps[2];
        out.push_str(&text[last..full.start()]);

        let first_after_bs = tail.as_bytes().get(1).copied().unwrap_or(0);
        let is_json_esc_lead = matches!(
            first_after_bs,
            b'n' | b'r' | b't' | b'b' | b'f' | b'u' | b'"' | b'\\' | b'/'
        );
        if tail.starts_with(r"\\")
            || matches!(tail, r"\n" | r"\r" | r"\t" | r"\b" | r"\f")
            || (is_json_esc_lead && offset_in_ranges(&json_ranges, full.start()))
        {
            out.push_str(full.as_str());
        } else if let Some(rest) = tail.strip_suffix(r"\n") {
            out.push_str(prefix);
            out.push_str(&rest.replace('\\', "/"));
            out.push_str(r"\n");
        } else if let Some(rest) = tail.strip_suffix(r"\r") {
            out.push_str(prefix);
            out.push_str(&rest.replace('\\', "/"));
            out.push_str(r"\r");
        } else if let Some(rest) = tail.strip_suffix(r"\t") {
            out.push_str(prefix);
            out.push_str(&rest.replace('\\', "/"));
            out.push_str(r"\t");
        } else {
            out.push_str(prefix);
            out.push_str(&tail.replace('\\', "/"));
        }
        last = full.end();
    }
    out.push_str(&text[last..]);
    out
}

// ---------------------------------------------------------------------------
// Gate 2: Static Compiled x64 C# AppContainer Runner (ZERO string interpolation!)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
const AC_RUNNER_CS: &str = r#"using System;
using System.Collections.Generic;
using System.IO;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

static class BerthWinBridgeRunner {
    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public bool bInheritHandle;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_CAPABILITIES {
        public IntPtr AppContainerSid;
        public IntPtr Capabilities;
        public uint CapabilityCount;
        public uint Reserved;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct SID_AND_ATTRIBUTES {
        public IntPtr Sid;
        public uint Attributes;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct TRUSTEE {
        public IntPtr pMultipleTrustee;
        public int MultipleTrusteeOperation;
        public int TrusteeForm;
        public int TrusteeType;
        public IntPtr ptstrName;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct EXPLICIT_ACCESS {
        public uint grfAccessPermissions;
        public int grfAccessMode;
        public uint grfInheritance;
        public TRUSTEE Trustee;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFOEX {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct IO_COUNTERS {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION {
        public long TotalUserTime;
        public long TotalKernelTime;
        public long ThisPeriodTotalUserTime;
        public long ThisPeriodTotalKernelTime;
        public uint TotalPageFaultCount;
        public uint TotalProcesses;
        public uint ActiveProcesses;
        public uint TotalTerminatedProcesses;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WIN32_FIND_DATA {
        public uint dwFileAttributes;
        public uint ftCreationTimeLow;
        public uint ftCreationTimeHigh;
        public uint ftLastAccessTimeLow;
        public uint ftLastAccessTimeHigh;
        public uint ftLastWriteTimeLow;
        public uint ftLastWriteTimeHigh;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint dwReserved0;
        public uint dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
        public string cAlternateFileName;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FILE_ID_INFO {
        public ulong VolumeSerialNumber;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] FileId;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FILE_ID_DESCRIPTOR_EX {
        public uint dwSize;
        public int Type;
        public ulong FileIdLow;
        public ulong FileIdHigh;
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    static extern int CreateAppContainerProfile(string name, string display, string desc, IntPtr caps, uint capCount, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    static extern int DeleteAppContainerProfile(string name);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    static extern int GetAppContainerFolderPath(string pszAppContainerSid, out IntPtr ppszPath);
    [DllImport("firewallapi.dll")]
    static extern uint NetworkIsolationGetAppContainerConfig(out uint pdwNumPublicAppCs, out IntPtr appContainerSids);
    [DllImport("ole32.dll")]
    static extern void CoTaskMemFree(IntPtr pv);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertSidToStringSid(IntPtr sid, out IntPtr strSid);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertStringSidToSidW(string strSid, out IntPtr sid);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool EqualSid(IntPtr pSid1, IntPtr pSid2);
    [DllImport("advapi32.dll")]
    static extern IntPtr FreeSid(IntPtr pSid);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint GetSecurityInfo(IntPtr handle, int objType, uint secInfo, IntPtr pSidOwner, IntPtr pSidGroup, out IntPtr pDacl, IntPtr pSacl, out IntPtr ppSecDesc);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint SetEntriesInAclW(uint cCount, ref EXPLICIT_ACCESS pList, IntPtr oldAcl, out IntPtr newAcl);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint SetSecurityInfo(IntPtr handle, int objType, uint secInfo, IntPtr pSidOwner, IntPtr pSidGroup, IntPtr pDacl, IntPtr pSacl);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr hMem);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetProcessHeap();
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool HeapValidate(IntPtr hHeap, uint dwFlags, IntPtr lpMem);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool HeapFree(IntPtr hHeap, uint dwFlags, IntPtr lpMem);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CreatePipe(out IntPtr r, out IntPtr w, ref SECURITY_ATTRIBUTES sa, uint n);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetHandleInformation(IntPtr h, uint mask, uint flags);
    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFileWithSa(string fn, uint acc, uint share, ref SECURITY_ATTRIBUTES sa, uint disp, uint fl, IntPtr tpl);
    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFileW(string fn, uint acc, uint share, IntPtr sa, uint disp, uint fl, IntPtr tpl);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandle(IntPtr hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(IntPtr hFile, int fileInfoClass, IntPtr lpFileInformation, uint dwBufferSize);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenFileById(IntPtr hVolumeHint, ref FILE_ID_DESCRIPTOR_EX lpFileId, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwFlagsAndAttributes);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetShortPathName(string lpszLongPath, StringBuilder lpszShortPath, uint cchBuffer);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr FindFirstFile(string lpFileName, out WIN32_FIND_DATA lpFindFileData);
    [DllImport("kernel32.dll", EntryPoint = "FindNextFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool FindNextFile(IntPtr hFindFile, out WIN32_FIND_DATA lpFindFileData);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool FindClose(IntPtr hFindFile);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool DeleteFileW(string lpFileName);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool RemoveDirectoryW(string lpPathName);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SetFileAttributesW(string lpFileName, uint dwFileAttributes);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateJobObject(IntPtr sa, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetInformationJobObject(IntPtr hJob, int cls, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, uint len);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool QueryInformationJobObject(IntPtr hJob, int cls, out JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info, uint len, out uint retLen);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool InitializeProcThreadAttributeList(IntPtr p, int c, int f, ref IntPtr sz);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateProcThreadAttribute(IntPtr p, uint f, IntPtr attr, IntPtr val, IntPtr sz, IntPtr prev, IntPtr ret);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern void DeleteProcThreadAttributeList(IntPtr p);
    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inh, uint fl, IntPtr env, string dir, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetExitCodeProcess(IntPtr h, out uint rc);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateMutexW(IntPtr lpMutexAttributes, bool bInitialOwner, string lpName);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReleaseMutex(IntPtr hMutex);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetConsoleOutputCP(uint wCodePageID);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetConsoleCP(uint wCodePageID);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SetProcessPreferredUILanguages(uint dwFlags, string pwszLanguagesBuffer, out uint pulNumLanguages);

    static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
    const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    const uint FILE_ATTRIBUTE_READONLY = 0x00000001;
    const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
    const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
    const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
    const uint IO_REPARSE_TAG_CLOUD_MASK = 0xFFFF0FFF;
    const uint IO_REPARSE_TAG_CLOUD_BASE = 0x9000001A;
    const uint READ_CONTROL = 0x00020000;
    const uint WRITE_DAC = 0x00040000;
    const uint FILE_MODIFY_MASK = 0x001301BF;
    const string REVOKED_SIDS_REG_PATH = @"Software\Berth\WinBridge\RevokedSids";
    const string REVOKED_SIDS_MUTEX = @"Local\Berth.WinBridge.RevokedSids";

    static string AclMutexName(string fileId) {
        return @"Local\Berth.WinBridge.Acl." + fileId.Replace(':', '_').ToLowerInvariant();
    }

    static void WithNamedMutex(string mutexName, Action body) {
        IntPtr hMutex = CreateMutexW(IntPtr.Zero, false, mutexName);
        if (hMutex == IntPtr.Zero) {
            throw new Exception("CreateMutexW(" + mutexName + ") failed: win32=" + Marshal.GetLastWin32Error());
        }
        bool acquired = false;
        try {
            uint waitRc = WaitForSingleObject(hMutex, 30000);
            if (waitRc != 0 /* WAIT_OBJECT_0 */ && waitRc != 0x00000080 /* WAIT_ABANDONED */) {
                throw new Exception("WaitForSingleObject(" + mutexName + ") failed: rc=0x" + waitRc.ToString("X"));
            }
            acquired = true;
            body();
        } finally {
            if (acquired) ReleaseMutex(hMutex);
            CloseHandle(hMutex);
        }
    }

    static long UnixEpochSecs() {
        return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
    }

    static bool DoesAppContainerMappingExist(string sidStr) {
        if (string.IsNullOrEmpty(sidStr)) return false;
        using (var rk = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\" + sidStr)) {
            return rk != null;
        }
    }

    /// Synchronized under `Local\Berth.WinBridge.RevokedSids` (always acquired AFTER
    /// `Local\Berth.WinBridge.Acl.<id>` when both are held — cycle-free lock DAG).
    static void RecordRevokedSidTombstone(string sidStr) {
        if (string.IsNullOrEmpty(sidStr)) return;
        WithNamedMutex(REVOKED_SIDS_MUTEX, () => {
            using (var rk = Registry.CurrentUser.CreateSubKey(REVOKED_SIDS_REG_PATH)) {
                if (rk == null) {
                    throw new Exception("failed to open/create HKCU RevokedSids tombstone registry key");
                }
                rk.SetValue(sidStr, UnixEpochSecs().ToString(), RegistryValueKind.String);
            }
        });
    }

    static void RecordRevokedSidUnderWorkspaceMutex(string fileId, string sidStr) {
        WithNamedMutex(AclMutexName(fileId), () => {
            RecordRevokedSidTombstone(sidStr);
        });
    }

    static bool IsSidRevokedTombstonePresent(string sidStr) {
        if (string.IsNullOrEmpty(sidStr)) return false;
        bool present = false;
        WithNamedMutex(REVOKED_SIDS_MUTEX, () => {
            using (var rk = Registry.CurrentUser.OpenSubKey(REVOKED_SIDS_REG_PATH)) {
                present = rk != null && rk.GetValue(sidStr) != null;
            }
        });
        return present;
    }

    static void PruneOldRevokedSidTombstones() {
        try {
            WithNamedMutex(REVOKED_SIDS_MUTEX, () => {
                long nowSecs = UnixEpochSecs();
                using (var rk = Registry.CurrentUser.OpenSubKey(REVOKED_SIDS_REG_PATH, true)) {
                    if (rk == null) return;
                    foreach (string name in rk.GetValueNames()) {
                        // NEVER prune a tombstone while the AppContainer Mappings\<sid> key still exists,
                        // and NEVER delete on null or unparseable timestamps (fail-closed)!
                        if (DoesAppContainerMappingExist(name)) continue;
                        object val = rk.GetValue(name);
                        long ts;
                        if (val != null && long.TryParse(val.ToString(), out ts) && (nowSecs - ts) > 86400) {
                            try { rk.DeleteValue(name, false); } catch {}
                        }
                    }
                }
            });
        } catch {}
    }

    static readonly string[] ALLOWED_SYSTEM_PREFIXES = new string[] {
        @"C:\Windows\System32\",
        @"C:\Windows\SysWOW64\",
        @"C:\Program Files\",
        @"C:\Program Files (x86)\"
    };

    static readonly HashSet<string> RESERVED_DEVICES = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "CON","PRN","AUX","NUL",
        "COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9",
        "LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9"
    };

    static void VerifyAbiSizes() {
        int sSix = Marshal.SizeOf(typeof(STARTUPINFOEX));
        int sSc = Marshal.SizeOf(typeof(SECURITY_CAPABILITIES));
        int sJob = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
        int sJobAcct = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
        int sFd = Marshal.SizeOf(typeof(WIN32_FIND_DATA));
        int sSaa = Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES));
        int sTr = Marshal.SizeOf(typeof(TRUSTEE));
        int sEa = Marshal.SizeOf(typeof(EXPLICIT_ACCESS));
        int sFid = Marshal.SizeOf(typeof(FILE_ID_INFO));
        int sDesc = Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR_EX));
        if (sSix != 112 || sSc != 24 || sJob != 144 || sJobAcct != 48 || sFd != 592
            || sSaa != 16 || sTr != 32 || sEa != 48 || sFid != 24 || sDesc != 24) {
            throw new Exception(string.Format(
                "x64 ABI size mismatch: STARTUPINFOEX={0} SECURITY_CAPABILITIES={1} JOB={2} JOB_ACCT={3} FIND_DATA={4} SID_AND_ATTR={5} TRUSTEE={6} EXPLICIT_ACCESS={7} FILE_ID_INFO={8} FILE_ID_DESCRIPTOR={9}",
                sSix, sSc, sJob, sJobAcct, sFd, sSaa, sTr, sEa, sFid, sDesc));
        }
    }

    static string B64(string s) {
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(s ?? ""));
    }
    static string UnB64(string s) {
        return Encoding.UTF8.GetString(Convert.FromBase64String(s));
    }
    static void Emit(string k, string v) {
        Console.WriteLine(k + "=" + B64(v));
    }

    static bool IsReservedDeviceName(string name) {
        if (string.IsNullOrEmpty(name)) return false;
        string trimmed = name.TrimEnd('.', ' ');
        int dot = trimmed.IndexOf('.');
        string stem = dot >= 0 ? trimmed.Substring(0, dot) : trimmed;
        return RESERVED_DEVICES.Contains(stem);
    }

    static string StripExtendedPrefix(string p) {
        if (string.IsNullOrEmpty(p)) return "";
        if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) {
            return @"\\" + p.Substring(8);
        }
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal)) {
            return p.Substring(4);
        }
        return p;
    }

    static string GetFinalPathFromHandle(IntPtr h) {
        var sb = new StringBuilder(32768);
        uint n = GetFinalPathNameByHandle(h, sb, (uint)sb.Capacity, 0);
        if (n == 0 || n >= sb.Capacity) {
            throw new Exception("GetFinalPathNameByHandle failed: win32=" + Marshal.GetLastWin32Error());
        }
        return StripExtendedPrefix(sb.ToString()).TrimEnd('\\');
    }

    static string GetFileIdFromHandle(IntPtr h) {
        int sz = Marshal.SizeOf(typeof(FILE_ID_INFO));
        IntPtr buf = Marshal.AllocHGlobal(sz);
        try {
            if (!GetFileInformationByHandleEx(h, 18 /* FileIdInfo */, buf, (uint)sz)) {
                throw new Exception("GetFileInformationByHandleEx(FileIdInfo) failed: win32=" + Marshal.GetLastWin32Error());
            }
            ulong vol = unchecked((ulong)Marshal.ReadInt64(buf, 0));
            byte[] fid = new byte[16];
            Marshal.Copy(new IntPtr(buf.ToInt64() + 8), fid, 0, 16);
            var sb = new StringBuilder(49);
            sb.Append(vol.ToString("x16"));
            sb.Append(':');
            for (int i = 0; i < 16; i++) {
                sb.Append(fid[i].ToString("x2"));
            }
            return sb.ToString();
        } finally {
            Marshal.FreeHGlobal(buf);
        }
    }

    static string GetFinalPath(string path) {
        IntPtr h = CreateFileW(path, 0, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (h == INVALID_HANDLE_VALUE) {
            throw new Exception("CreateFileW failed for path: win32=" + Marshal.GetLastWin32Error());
        }
        try {
            return GetFinalPathFromHandle(h);
        } finally {
            CloseHandle(h);
        }
    }

    static string GetShortPath(string path) {
        if (string.IsNullOrEmpty(path)) return "";
        var sb = new StringBuilder(32768);
        uint n = GetShortPathName(path, sb, (uint)sb.Capacity);
        if (n == 0 || n >= sb.Capacity) return "";
        return sb.ToString().TrimEnd('\\');
    }

    static bool IsAllowedCloudReparse(uint tag) {
        return (tag & IO_REPARSE_TAG_CLOUD_MASK) == IO_REPARSE_TAG_CLOUD_BASE;
    }

    static void CheckSingleComponentReparse(string fullPath) {
        WIN32_FIND_DATA fd;
        IntPtr hFind = FindFirstFile(fullPath, out fd);
        if (hFind == INVALID_HANDLE_VALUE) {
            throw new Exception("FindFirstFile failed on path component: win32=" + Marshal.GetLastWin32Error());
        }
        FindClose(hFind);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && !IsAllowedCloudReparse(fd.dwReserved0)) {
            throw new Exception("refusing NTFS symlink/junction/reparse point in path (tag=0x" + fd.dwReserved0.ToString("X8") + ")");
        }
    }

    /// Checks existence, regular-file type, and safe reparse status in ONE `FindFirstFile`
    /// syscall (never follows leaf symlinks/reparse points like `File.Exists`).
    /// Returns `true` if `fullPath` is a safe regular file, `false` if absent/directory,
    /// and throws immediately if `fullPath` is an unsafe symlink/junction/reparse point.
    static bool TryFindSafeRegularFile(string fullPath) {
        WIN32_FIND_DATA fd;
        IntPtr hFind = FindFirstFile(fullPath, out fd);
        if (hFind == INVALID_HANDLE_VALUE) {
            return false;
        }
        FindClose(hFind);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && !IsAllowedCloudReparse(fd.dwReserved0)) {
            throw new Exception("refusing NTFS symlink/junction/reparse point as target file (tag=0x" + fd.dwReserved0.ToString("X8") + ")");
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return false;
        }
        return true;
    }

    static void AssertNoUnsafeReparseFromDriveRoot(string fullPath) {
        string norm = fullPath.TrimEnd('\\');
        if (norm.Length < 2 || norm[1] != ':' || (norm.Length >= 3 && norm[2] != '\\')) {
            throw new Exception("non-local drive path rejected");
        }
        if (norm.Length == 2) return;
        string cur = norm.Substring(0, 2);
        string rest = norm.Substring(3);
        foreach (string seg in rest.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries)) {
            if (seg == "." || seg == ".." || seg.IndexOfAny(new char[] { '*', '?', '<', '>', '"', '|' }) >= 0) {
                throw new Exception("invalid path segment in reparse check");
            }
            cur = cur + @"\" + seg;
            CheckSingleComponentReparse(cur);
        }
    }

    static void AssertNoUnsafeReparseAlongSubpath(string wsRoot, string target) {
        string normWs = wsRoot.TrimEnd('\\');
        string normTarget = target.TrimEnd('\\');
        if (normTarget.Equals(normWs, StringComparison.OrdinalIgnoreCase)) {
            return;
        }
        if (!normTarget.StartsWith(normWs + @"\", StringComparison.OrdinalIgnoreCase)) {
            throw new Exception("target escapes wsRoot lexically");
        }
        string rel = normTarget.Substring(normWs.Length + 1);
        string cur = normWs;
        foreach (string seg in rel.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries)) {
            if (seg == "." || seg == ".." || seg.IndexOfAny(new char[] { '*', '?', '<', '>', '"', '|' }) >= 0) {
                throw new Exception("invalid subpath segment");
            }
            cur = cur + @"\" + seg;
            CheckSingleComponentReparse(cur);
        }
    }

    static void ValidateWorkDirUnderWorkspace(string wsRoot, string workDir, string expectedWsFileId) {
        string normWs = wsRoot.TrimEnd('\\');
        AssertNoUnsafeReparseFromDriveRoot(normWs);
        IntPtr hWs = CreateFileW(normWs, 0, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (hWs == INVALID_HANDLE_VALUE) {
            throw new Exception("CreateFileW failed for workspace root: win32=" + Marshal.GetLastWin32Error());
        }
        string finalWs;
        string actualWsFileId;
        try {
            finalWs = GetFinalPathFromHandle(hWs);
            actualWsFileId = GetFileIdFromHandle(hWs);
        } finally {
            CloseHandle(hWs);
        }
        if (!finalWs.Equals(normWs, StringComparison.OrdinalIgnoreCase)) {
            throw new Exception("workspace root final path diverged from pinned root");
        }
        if (string.IsNullOrEmpty(expectedWsFileId) || !actualWsFileId.Equals(expectedWsFileId, StringComparison.OrdinalIgnoreCase)) {
            throw new Exception("workspace root FILE_ID_INFO diverged from pinned session workspace");
        }
        AssertNoUnsafeReparseAlongSubpath(normWs, workDir);
        string finalWd = GetFinalPath(workDir);
        if (!finalWd.Equals(finalWs, StringComparison.OrdinalIgnoreCase) &&
            !finalWd.StartsWith(finalWs + @"\", StringComparison.OrdinalIgnoreCase)) {
            throw new Exception("final workDir escapes workspace root");
        }
    }

    static bool IsAllowedTrustedDir(string dirPath) {
        string norm = (dirPath ?? "").Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
        if (norm.Length < 3 || norm[1] != ':' || norm[2] != '\\') return false;
        string withSlash = norm + @"\";
        string low = withSlash.ToLowerInvariant();
        if (low.Contains(@"\system32\config") || low.Contains(@"\drivers\etc") || low.Contains("..")) return false;
        if (norm.Equals(@"C:\Windows", StringComparison.OrdinalIgnoreCase)) return true;
        foreach (string pref in ALLOWED_SYSTEM_PREFIXES) {
            if (withSlash.StartsWith(pref, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    static string FilterSemicolonPathList(string raw, string userProfile, bool trustedSystemOnly) {
        string upNorm = (userProfile ?? "").TrimEnd('\\').ToLowerInvariant();
        var kept = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string part in (raw ?? "").Split(';')) {
            string e = (part ?? "").Trim().Trim('"').TrimEnd('\\');
            if (string.IsNullOrEmpty(e)) continue;
            string low = e.ToLowerInvariant();
            if (low.StartsWith(@"\\") || low.StartsWith("//")) continue;
            if (!string.IsNullOrEmpty(upNorm) && low.StartsWith(upNorm)) continue;
            if (low.Contains("onedrive") || low.Contains("windowsapps") || low.Contains(".berth")
                || low.Contains(".ssh") || low.Contains(".claude") || low.Contains(".codex")
                || low.Contains("wsl")) continue;
            if (trustedSystemOnly && !IsAllowedTrustedDir(e)) continue;
            if (seen.Add(e)) kept.Add(e);
        }
        return string.Join(";", kept.ToArray());
    }

    static string BuildSafeWindowsPath(string sysRoot, string userProfile) {
        string raw = Environment.GetEnvironmentVariable("PATH") ?? "";
        string seed = sysRoot + @"\System32;" + sysRoot + ";" + sysRoot + @"\System32\Wbem;"
                    + sysRoot + @"\System32\WindowsPowerShell\v1.0;" + raw;
        return FilterSemicolonPathList(seed, userProfile, true);
    }

    static void VerifySidNotLoopbackExempt(IntPtr targetSid) {
        uint count = 0;
        IntPtr arr = IntPtr.Zero;
        uint err = NetworkIsolationGetAppContainerConfig(out count, out arr);
        if (err != 0) {
            throw new Exception("NetworkIsolationGetAppContainerConfig failed: win32=" + err);
        }
        if (count > 0 && arr == IntPtr.Zero) {
            throw new Exception("NetworkIsolationGetAppContainerConfig returned non-zero count with NULL pointer");
        }
        IntPtr heap = GetProcessHeap();
        try {
            int elemSize = Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES));
            bool matched = false;
            for (uint i = 0; i < count; i++) {
                IntPtr elemPtr = new IntPtr(arr.ToInt64() + i * elemSize);
                var sa = (SID_AND_ATTRIBUTES)Marshal.PtrToStructure(elemPtr, typeof(SID_AND_ATTRIBUTES));
                if (sa.Sid != IntPtr.Zero) {
                    if (EqualSid(sa.Sid, targetSid)) matched = true;
                    if (HeapValidate(heap, 0, sa.Sid)) {
                        HeapFree(heap, 0, sa.Sid);
                    }
                }
            }
            if (matched) {
                throw new Exception("AppContainer SID is unexpectedly loopback-exempt; failing closed");
            }
        } finally {
            if (arr != IntPtr.Zero) {
                HeapFree(heap, 0, arr);
            }
        }
    }

    static bool ParseFileIdHex(string fileIdStr, out string volHex, out ulong fidLo, out ulong fidHi) {
        volHex = "";
        fidLo = 0;
        fidHi = 0;
        if (string.IsNullOrEmpty(fileIdStr) || fileIdStr.Length != 49 || fileIdStr[16] != ':') {
            return false;
        }
        volHex = fileIdStr.Substring(0, 16);
        string fidHex = fileIdStr.Substring(17, 32);
        byte[] bytes = new byte[16];
        for (int i = 0; i < 16; i++) {
            byte b;
            if (!byte.TryParse(fidHex.Substring(i * 2, 2), System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out b)) {
                return false;
            }
            bytes[i] = b;
        }
        fidLo = BitConverter.ToUInt64(bytes, 0);
        fidHi = BitConverter.ToUInt64(bytes, 8);
        return true;
    }

    static void ApplyAclOnHandle(IntPtr hDir, IntPtr sidPtr, string sidStr, string verifiedFileId, bool grant) {
        // Serialize DACL read-modify-write across ALL BERTH_STATE_DIRs, WSL distros, and processes
        // via a Windows kernel Named Mutex keyed strictly by the verified NTFS FILE_ID_INFO!
        WithNamedMutex(AclMutexName(verifiedFileId), () => {
            IntPtr secDesc = IntPtr.Zero;
            IntPtr newDacl = IntPtr.Zero;
            try {
                if (grant) {
                    // Distributed fencing check under the per-workspace Named Mutex:
                    // 1. AppContainer Mappings\<sid> must still exist (deleted by `--cleanup`), AND
                    // 2. Durable per-SID RevokedSids tombstone must NOT exist (written by `--revoke-acl`
                    //    under this exact same mutex even if `--cleanup` transiently failed!).
                    if (!DoesAppContainerMappingExist(sidStr)) {
                        throw new Exception("AppContainer profile mapping absent (fenced against concurrent cleanup); refusing ACL grant");
                    }
                    if (IsSidRevokedTombstonePresent(sidStr)) {
                        throw new Exception("AppContainer SID already revoked (RevokedSids tombstone present); refusing ACL grant");
                    }
                } else {
                    // Record durable per-SID tombstone under the workspace Named Mutex BEFORE releasing it!
                    RecordRevokedSidTombstone(sidStr);
                }
                IntPtr oldDacl;
                uint rc = GetSecurityInfo(hDir, 1 /* SE_FILE_OBJECT */, 4 /* DACL_SECURITY_INFORMATION */, IntPtr.Zero, IntPtr.Zero, out oldDacl, IntPtr.Zero, out secDesc);
                if (rc != 0) throw new Exception("GetSecurityInfo failed: win32=" + rc);
                var ea = new EXPLICIT_ACCESS {
                    grfAccessPermissions = grant ? FILE_MODIFY_MASK : 0u,
                    grfAccessMode = grant ? 1 /* GRANT_ACCESS */ : 4 /* REVOKE_ACCESS */,
                    grfInheritance = grant ? 3u /* OI|CI */ : 0u,
                    Trustee = new TRUSTEE {
                        TrusteeForm = 0 /* TRUSTEE_IS_SID */,
                        TrusteeType = 0,
                        ptstrName = sidPtr
                    }
                };
                rc = SetEntriesInAclW(1, ref ea, oldDacl, out newDacl);
                if (rc != 0) throw new Exception("SetEntriesInAclW failed: win32=" + rc);
                rc = SetSecurityInfo(hDir, 1, 4, IntPtr.Zero, IntPtr.Zero, newDacl, IntPtr.Zero);
                if (rc != 0) throw new Exception("SetSecurityInfo failed: win32=" + rc);
            } finally {
                if (newDacl != IntPtr.Zero) LocalFree(newDacl);
                if (secDesc != IntPtr.Zero) LocalFree(secDesc);
            }
        });
    }

    /// Handle-bound Win32 ACL grant/revoke directly on the open, FILE_ID_INFO-verified workspace handle.
    static int DoWorkspaceAcl(string wsRoot, string sidStr, string expectedFileId, bool grant) {
        string normWs = (wsRoot ?? "").TrimEnd('\\');
        if (string.IsNullOrEmpty(normWs) || normWs.StartsWith(@"\\", StringComparison.Ordinal)) {
            Console.Error.WriteLine("invalid workspace root for ACL update");
            return 2;
        }
        if (string.IsNullOrEmpty(expectedFileId)) {
            Console.Error.WriteLine("missing --expected-file-id for ACL update");
            return 2;
        }
        AssertNoUnsafeReparseFromDriveRoot(normWs);
        IntPtr sidPtr = IntPtr.Zero;
        if (!ConvertStringSidToSidW(sidStr, out sidPtr) || sidPtr == IntPtr.Zero) {
            Console.Error.WriteLine("ConvertStringSidToSidW failed: win32=" + Marshal.GetLastWin32Error());
            return 1;
        }
        IntPtr hDir = CreateFileW(normWs, READ_CONTROL | WRITE_DAC, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (hDir == INVALID_HANDLE_VALUE) {
            int err = Marshal.GetLastWin32Error();
            LocalFree(sidPtr);
            Console.Error.WriteLine("CreateFileW(WRITE_DAC) failed: win32=" + err);
            return 1;
        }
        try {
            string finalPath = GetFinalPathFromHandle(hDir);
            if (!finalPath.Equals(normWs, StringComparison.OrdinalIgnoreCase)) {
                throw new Exception("open workspace handle final path mismatch");
            }
            string actualFileId = GetFileIdFromHandle(hDir);
            if (!actualFileId.Equals(expectedFileId, StringComparison.OrdinalIgnoreCase)) {
                throw new Exception("open workspace handle FILE_ID_INFO mismatch; refusing ACL mutation");
            }
            ApplyAclOnHandle(hDir, sidPtr, sidStr, actualFileId, grant);
            if (grant) {
                Emit("WS_FILE_ID", actualFileId);
            }
            return 0;
        } finally {
            CloseHandle(hDir);
            LocalFree(sidPtr);
        }
    }

    /// Revokes an AppContainer SID ACE by immutable NTFS FILE_ID_INFO via `OpenFileById`
    /// (handles renamed workspaces cleanly). On NTFS, deleted MFT entries return either
    /// `ERROR_FILE_NOT_FOUND` (2) or `ERROR_INVALID_PARAMETER` (87); when `87` is observed,
    /// we self-test `OpenFileById` against the live volume root `volFileId` first so an ABI
    /// or handle error can NEVER be mistaken for absence!
    static int DoRevokeAclById(string volRoot, string sidStr, string expectedFileId) {
        if (string.IsNullOrEmpty(volRoot) || volRoot.Length != 3 || !char.IsLetter(volRoot[0]) || volRoot[1] != ':' || volRoot[2] != '\\') {
            Console.Error.WriteLine("invalid volume root for --revoke-acl-by-id");
            return 2;
        }
        string expectedVolHex;
        ulong fidLo, fidHi;
        if (!ParseFileIdHex(expectedFileId, out expectedVolHex, out fidLo, out fidHi)) {
            Console.Error.WriteLine("malformed --expected-file-id for --revoke-acl-by-id");
            return 2;
        }
        IntPtr sidPtr = IntPtr.Zero;
        if (!ConvertStringSidToSidW(sidStr, out sidPtr) || sidPtr == IntPtr.Zero) {
            Console.Error.WriteLine("ConvertStringSidToSidW failed: win32=" + Marshal.GetLastWin32Error());
            return 1;
        }
        IntPtr hVol = CreateFileW(volRoot, 0, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (hVol == INVALID_HANDLE_VALUE) {
            int err = Marshal.GetLastWin32Error();
            LocalFree(sidPtr);
            Console.Error.WriteLine("CreateFileW volume hint failed: win32=" + err);
            return 1;
        }
        IntPtr hDir = INVALID_HANDLE_VALUE;
        try {
            string volFileId = GetFileIdFromHandle(hVol);
            if (!volFileId.StartsWith(expectedVolHex + ":", StringComparison.OrdinalIgnoreCase)) {
                throw new Exception("volume serial mismatch on " + volRoot + "; refusing OpenFileById");
            }
            var desc = new FILE_ID_DESCRIPTOR_EX {
                dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR_EX)),
                Type = 2 /* ExtendedFileIdType */,
                FileIdLow = fidLo,
                FileIdHigh = fidHi
            };
            hDir = OpenFileById(hVol, ref desc, READ_CONTROL | WRITE_DAC, 7, IntPtr.Zero, FILE_FLAG_BACKUP_SEMANTICS);
            if (hDir == INVALID_HANDLE_VALUE) {
                int err = Marshal.GetLastWin32Error();
                if (err == 2 /* ERROR_FILE_NOT_FOUND */) {
                    RecordRevokedSidUnderWorkspaceMutex(expectedFileId, sidStr);
                    Emit("BY_ID_STATUS", "ABSENT");
                    return 0;
                }
                if (err == 87 /* ERROR_INVALID_PARAMETER — NTFS status for deleted MFT record */) {
                    // Self-test `OpenFileById` ABI & `hVol` against the live volume root first!
                    string vrVolHex;
                    ulong vrLo, vrHi;
                    if (ParseFileIdHex(volFileId, out vrVolHex, out vrLo, out vrHi)) {
                        var vrDesc = new FILE_ID_DESCRIPTOR_EX {
                            dwSize = (uint)Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR_EX)),
                            Type = 2,
                            FileIdLow = vrLo,
                            FileIdHigh = vrHi
                        };
                        IntPtr hProbe = OpenFileById(hVol, ref vrDesc, 0, 7, IntPtr.Zero, FILE_FLAG_BACKUP_SEMANTICS);
                        if (hProbe != INVALID_HANDLE_VALUE) {
                            string probeId = "";
                            try { probeId = GetFileIdFromHandle(hProbe); } finally { CloseHandle(hProbe); }
                            if (probeId.Equals(volFileId, StringComparison.OrdinalIgnoreCase)) {
                                RecordRevokedSidUnderWorkspaceMutex(expectedFileId, sidStr);
                                Emit("BY_ID_STATUS", "ABSENT");
                                return 0;
                            }
                        }
                    }
                }
                Console.Error.WriteLine("OpenFileById failed: win32=" + err);
                return 1;
            }
            string actualFileId = GetFileIdFromHandle(hDir);
            if (!actualFileId.Equals(expectedFileId, StringComparison.OrdinalIgnoreCase)) {
                throw new Exception("OpenFileById returned unexpected FILE_ID_INFO; refusing ACL revoke");
            }
            ApplyAclOnHandle(hDir, sidPtr, sidStr, actualFileId, false);
            Emit("BY_ID_STATUS", "REVOKED");
            return 0;
        } finally {
            if (hDir != INVALID_HANDLE_VALUE) CloseHandle(hDir);
            CloseHandle(hVol);
            LocalFree(sidPtr);
        }
    }

    static void EmitHostProbeFacts() {
        string sysRoot = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
        string userProfile = Environment.GetEnvironmentVariable("USERPROFILE") ?? "";
        string userName = Environment.GetEnvironmentVariable("USERNAME") ?? "";
        string compName = Environment.GetEnvironmentVariable("COMPUTERNAME") ?? "";
        string userSid = "";
        try {
            var id = WindowsIdentity.GetCurrent();
            if (id != null && id.User != null) userSid = id.User.Value;
        } catch {}

        string machineGuid = "";
        try {
            using (var rk = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography")) {
                if (rk != null) {
                    object val = rk.GetValue("MachineGuid");
                    if (val != null) machineGuid = val.ToString();
                }
            }
        } catch {}

        var tz = TimeZoneInfo.Local;
        var ips = new List<string>();
        var macs = new List<string>();
        try {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces()) {
                var phys = ni.GetPhysicalAddress();
                if (phys != null) {
                    byte[] b = phys.GetAddressBytes();
                    if (b.Length == 6) macs.Add(BitConverter.ToString(b));
                }
                var ipProps = ni.GetIPProperties();
                if (ipProps != null) {
                    foreach (var ua in ipProps.UnicastAddresses) {
                        var addr = ua.Address;
                        if (addr == null) continue;
                        if (addr.AddressFamily == AddressFamily.InterNetwork || addr.AddressFamily == AddressFamily.InterNetworkV6) {
                            string s = addr.ToString();
                            int pct = s.IndexOf('%');
                            if (pct > 0) s = s.Substring(0, pct);
                            if (!s.StartsWith("127.") && s != "::1") ips.Add(s);
                        }
                    }
                }
            }
        } catch {}

        string safeInclude = FilterSemicolonPathList(Environment.GetEnvironmentVariable("INCLUDE") ?? "", userProfile, false);
        string safeLib = FilterSemicolonPathList(Environment.GetEnvironmentVariable("LIB") ?? "", userProfile, false);

        Emit("USERPROFILE", userProfile);
        Emit("USERPROFILE_SHORT", GetShortPath(userProfile));
        Emit("USERNAME", userName);
        Emit("COMPUTERNAME", compName);
        Emit("USER_SID", userSid);
        Emit("MACHINE_GUID", machineGuid);
        Emit("TZ_ID", tz.Id);
        Emit("TZ_STD", tz.StandardName);
        Emit("TZ_DST", tz.DaylightName);
        Emit("SYSTEM_ROOT", sysRoot);
        Emit("SAFE_PATH", BuildSafeWindowsPath(sysRoot, userProfile));
        Emit("SAFE_INCLUDE", safeInclude);
        Emit("SAFE_LIB", safeLib);
        Emit("HOST_IPS", string.Join(",", ips.ToArray()));
        Emit("HOST_MACS", string.Join(",", macs.ToArray()));
    }

    static int DoProbe(string wsRoot) {
        if (string.IsNullOrEmpty(wsRoot) || wsRoot.StartsWith(@"\\", StringComparison.Ordinal) || wsRoot.StartsWith("//", StringComparison.Ordinal)) {
            Console.Error.WriteLine("UNC workspace rejected; local NTFS/ReFS drive required");
            return 2;
        }
        AssertNoUnsafeReparseFromDriveRoot(wsRoot);
        IntPtr hWs = CreateFileW(wsRoot, 0, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (hWs == INVALID_HANDLE_VALUE) {
            Console.Error.WriteLine("CreateFileW failed for workspace probe: win32=" + Marshal.GetLastWin32Error());
            return 1;
        }
        string finalWs;
        string wsFileId;
        try {
            finalWs = GetFinalPathFromHandle(hWs);
            wsFileId = GetFileIdFromHandle(hWs);
        } finally {
            CloseHandle(hWs);
        }
        if (finalWs.StartsWith(@"\\", StringComparison.Ordinal) || finalWs.Length < 3 || finalWs[1] != ':' || finalWs[2] != '\\') {
            Console.Error.WriteLine("workspace resolved to non-local path; local NTFS/ReFS drive required");
            return 2;
        }
        string volRoot = finalWs.Substring(0, 3);
        IntPtr hVol = CreateFileW(volRoot, 0, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (hVol == INVALID_HANDLE_VALUE) {
            Console.Error.WriteLine("CreateFileW failed for volume root probe: win32=" + Marshal.GetLastWin32Error());
            return 1;
        }
        string volRootFileId;
        try {
            volRootFileId = GetFileIdFromHandle(hVol);
        } finally {
            CloseHandle(hVol);
        }

        Emit("WS_FINAL", finalWs);
        Emit("WS_FILE_ID", wsFileId);
        Emit("VOL_ROOT_FILE_ID", volRootFileId);
        Emit("WS_SHORT", GetShortPath(finalWs));
        EmitHostProbeFacts();
        return 0;
    }

    static void SafeDeleteDirTreeNoReparse(string dir, int depth) {
        if (depth > 80 || string.IsNullOrEmpty(dir)) return;
        string clean = dir.TrimEnd('\\');
        string ext = clean.StartsWith(@"\\?\") ? clean : @"\\?\" + clean;
        WIN32_FIND_DATA fd;
        IntPtr hSelf = FindFirstFile(ext, out fd);
        if (hSelf == INVALID_HANDLE_VALUE) return;
        FindClose(hSelf);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
                SetFileAttributesW(ext, fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
            }
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) RemoveDirectoryW(ext);
            else DeleteFileW(ext);
            return;
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) SetFileAttributesW(ext, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(ext);
            return;
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
            SetFileAttributesW(ext, fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
        }
        IntPtr hFind = FindFirstFile(ext + @"\*", out fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            try {
                do {
                    string name = fd.cFileName;
                    if (name == "." || name == "..") continue;
                    string child = ext + @"\" + name;
                    bool isReparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                    bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    if (isReparse) {
                        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
                            SetFileAttributesW(child, fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
                        }
                        if (isDir) RemoveDirectoryW(child);
                        else DeleteFileW(child);
                    } else if (isDir) {
                        SafeDeleteDirTreeNoReparse(child, depth + 1);
                    } else {
                        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
                            SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL);
                        }
                        DeleteFileW(child);
                    }
                } while (FindNextFile(hFind, out fd));
            } finally {
                FindClose(hFind);
            }
        }
        if (!RemoveDirectoryW(ext)) {
            SetFileAttributesW(ext, FILE_ATTRIBUTE_DIRECTORY);
            RemoveDirectoryW(ext);
        }
    }

    static int DoInit(string profileName, bool staged) {
        PruneOldRevokedSidTombstones();
        IntPtr sid = IntPtr.Zero;
        int hr = CreateAppContainerProfile(profileName, "Berth WinBridge ZeroNet", "Zero-network controlled Windows bridge", IntPtr.Zero, 0, out sid);
        if (hr != 0 || sid == IntPtr.Zero) {
            Console.Error.WriteLine("CreateAppContainerProfile failed (must be fresh): 0x" + hr.ToString("X"));
            return 1;
        }
        try {
            VerifySidNotLoopbackExempt(sid);

            IntPtr strPtr;
            if (!ConvertSidToStringSid(sid, out strPtr)) {
                Console.Error.WriteLine("ConvertSidToStringSid failed");
                DeleteAppContainerProfile(profileName);
                return 1;
            }
            string sidStr = Marshal.PtrToStringUni(strPtr);
            LocalFree(strPtr);

            IntPtr folderPtr;
            int fhr = GetAppContainerFolderPath(sidStr, out folderPtr);
            if (fhr != 0 || folderPtr == IntPtr.Zero) {
                Console.Error.WriteLine("GetAppContainerFolderPath failed: 0x" + fhr.ToString("X"));
                DeleteAppContainerProfile(profileName);
                return 1;
            }
            string acFolder = Marshal.PtrToStringUni(folderPtr);
            CoTaskMemFree(folderPtr);

            Directory.CreateDirectory(Path.Combine(acFolder, "Temp"));
            Directory.CreateDirectory(Path.Combine(acFolder, "Home"));
            Directory.CreateDirectory(Path.Combine(acFolder, @"AppData\Roaming"));
            Directory.CreateDirectory(Path.Combine(acFolder, @"AppData\Local"));

            Emit("SID", sidStr);
            Emit("AC_FOLDER", acFolder);
            Emit("AC_FOLDER_SHORT", GetShortPath(acFolder));

            if (staged) {
                string acWork = Path.Combine(acFolder, "Work");
                Directory.CreateDirectory(acWork);
                AssertNoUnsafeReparseFromDriveRoot(acWork);
                IntPtr hWork = CreateFileW(acWork, 0, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
                if (hWork == INVALID_HANDLE_VALUE) {
                    throw new Exception("CreateFileW failed for staged AC Work dir: win32=" + Marshal.GetLastWin32Error());
                }
                string finalWork;
                string workFileId;
                try {
                    finalWork = GetFinalPathFromHandle(hWork);
                    workFileId = GetFileIdFromHandle(hWork);
                } finally {
                    CloseHandle(hWork);
                }
                if (finalWork.StartsWith(@"\\", StringComparison.Ordinal) || finalWork.Length < 3 || finalWork[1] != ':' || finalWork[2] != '\\') {
                    throw new Exception("staged AC Work resolved to non-local path");
                }
                if (!finalWork.Equals(acWork.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) {
                    throw new Exception("staged AC Work final path diverged from expected AC folder");
                }
                string volRoot = finalWork.Substring(0, 3);
                IntPtr hVol = CreateFileW(volRoot, 0, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
                if (hVol == INVALID_HANDLE_VALUE) {
                    throw new Exception("CreateFileW failed for staged volume root: win32=" + Marshal.GetLastWin32Error());
                }
                string volRootFileId;
                try {
                    volRootFileId = GetFileIdFromHandle(hVol);
                } finally {
                    CloseHandle(hVol);
                }
                Emit("WS_FINAL", finalWork);
                Emit("WS_SHORT", GetShortPath(finalWork));
                Emit("WS_FILE_ID", workFileId);
                Emit("VOL_ROOT_FILE_ID", volRootFileId);
                EmitHostProbeFacts();
            }
            return 0;
        } catch {
            DeleteAppContainerProfile(profileName);
            throw;
        } finally {
            if (sid != IntPtr.Zero) FreeSid(sid);
        }
    }

    /// Strictly audits `<AC_FOLDER>\Work` using native Win32 `FindFirstFileW`/`FindNextFileW`
    /// and rejects ANY `FILE_ATTRIBUTE_REPARSE_POINT` (ZERO cloud/junction/symlink exemptions!).
    static void AuditStagedWorkNoReparseTree(string dir, int depth) {
        if (depth > 80) {
            throw new Exception("staged AC\\Work exceeded maximum directory depth (80) during reparse audit");
        }
        string clean = dir.TrimEnd('\\');
        string ext = clean.StartsWith(@"\\?\") ? clean : @"\\?\" + clean;
        WIN32_FIND_DATA fd;
        IntPtr hSelf = FindFirstFile(ext, out fd);
        if (hSelf == INVALID_HANDLE_VALUE) {
            throw new Exception("staged AC\\Work vanished during reparse audit: win32=" + Marshal.GetLastWin32Error());
        }
        FindClose(hSelf);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            throw new Exception("reparse point detected on staged AC\\Work root (tag=0x" + fd.dwReserved0.ToString("X8") + ")");
        }
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            throw new Exception("staged AC\\Work root is not a directory");
        }
        IntPtr hFind = FindFirstFile(ext + @"\*", out fd);
        if (hFind == INVALID_HANDLE_VALUE) {
            int err = Marshal.GetLastWin32Error();
            if (err == 2 || err == 18) return;
            throw new Exception("FindFirstFile failed during staged AC\\Work reparse audit: win32=" + err);
        }
        try {
            do {
                string name = fd.cFileName;
                if (name == "." || name == "..") continue;
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    throw new Exception("unsafe NTFS reparse point/junction detected inside staged AC\\Work (tag=0x" + fd.dwReserved0.ToString("X8") + ")");
                }
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    AuditStagedWorkNoReparseTree(ext + @"\" + name, depth + 1);
                }
            } while (FindNextFile(hFind, out fd));
            int findEndErr = Marshal.GetLastWin32Error();
            if (findEndErr != 18 /* ERROR_NO_MORE_FILES */) {
                throw new Exception("FindNextFile failed during staged AC\\Work reparse audit: win32=" + findEndErr);
            }
        } finally {
            FindClose(hFind);
        }
    }

    static void VerifyStagedWorkHandleMatches(string normWork, string expectedFileId) {
        if (string.IsNullOrEmpty(normWork) || string.IsNullOrEmpty(expectedFileId)) {
            throw new Exception("missing workRoot or expected FILE_ID_INFO for staged work audit");
        }
        AssertNoUnsafeReparseFromDriveRoot(normWork);
        IntPtr hWs = CreateFileW(normWork, 0, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (hWs == INVALID_HANDLE_VALUE) {
            throw new Exception("CreateFileW failed for staged work audit: win32=" + Marshal.GetLastWin32Error());
        }
        try {
            string finalPath = GetFinalPathFromHandle(hWs);
            if (!finalPath.Equals(normWork, StringComparison.OrdinalIgnoreCase)) {
                throw new Exception("staged work final path diverged during reparse audit");
            }
            string actualFileId = GetFileIdFromHandle(hWs);
            if (!actualFileId.Equals(expectedFileId, StringComparison.OrdinalIgnoreCase)) {
                throw new Exception("staged work FILE_ID_INFO diverged during reparse audit");
            }
        } finally {
            CloseHandle(hWs);
        }
    }

    static int DoAuditStagedWork(string workRoot, string expectedFileId) {
        string normWork = (workRoot ?? "").TrimEnd('\\');
        if (string.IsNullOrEmpty(normWork) || string.IsNullOrEmpty(expectedFileId)) {
            Console.Error.WriteLine("missing workRoot or --expected-file-id for --audit-staged-work");
            return 2;
        }
        VerifyStagedWorkHandleMatches(normWork, expectedFileId);
        AuditStagedWorkNoReparseTree(normWork, 0);
        VerifyStagedWorkHandleMatches(normWork, expectedFileId);
        Emit("WORK_REPARSE_CLEAN", "1");
        return 0;
    }

    static int DoCleanup(string profileName) {
        // Capture AppContainer folder BEFORE DeleteAppContainerProfile so any staged `AC\Work`
        // and sibling `AC\Temp`/`Home`/`AppData` subtrees (including read-only files/dirs or
        // child-planted junctions) are removed reparse-safely.
        string acFolder = null;
        IntPtr sid = IntPtr.Zero;
        try {
            if (DeriveAppContainerSidFromAppContainerName(profileName, out sid) == 0 && sid != IntPtr.Zero) {
                IntPtr strPtr;
                if (ConvertSidToStringSid(sid, out strPtr)) {
                    string sidStr = Marshal.PtrToStringUni(strPtr);
                    LocalFree(strPtr);
                    IntPtr folderPtr;
                    if (GetAppContainerFolderPath(sidStr, out folderPtr) == 0 && folderPtr != IntPtr.Zero) {
                        acFolder = Marshal.PtrToStringUni(folderPtr);
                        CoTaskMemFree(folderPtr);
                    }
                }
            }
        } catch {} finally {
            if (sid != IntPtr.Zero) FreeSid(sid);
        }

        var safeSubDirs = new List<string>();
        if (!string.IsNullOrEmpty(acFolder)) {
            try {
                string localAppData = (Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? "").TrimEnd('\\');
                string canonLocalAppData = string.IsNullOrEmpty(localAppData) ? "" : GetFinalPath(localAppData);
                string packagesPrefix = string.IsNullOrEmpty(canonLocalAppData) ? "" : (canonLocalAppData + @"\Packages\");
                string canonAcFolder = GetFinalPath(acFolder);
                if (!string.IsNullOrEmpty(packagesPrefix)
                    && canonAcFolder.StartsWith(packagesPrefix, StringComparison.OrdinalIgnoreCase)) {
                    AssertNoUnsafeReparseFromDriveRoot(canonAcFolder);
                    foreach (string sub in new string[] { "Work", "Temp", "Home", "AppData" }) {
                        string subPath = Path.Combine(canonAcFolder, sub);
                        safeSubDirs.Add(subPath);
                        try { SafeDeleteDirTreeNoReparse(subPath, 0); } catch {}
                    }
                }
            } catch {}
        }

        int hr = DeleteAppContainerProfile(profileName);
        foreach (string subPath in safeSubDirs) {
            try { SafeDeleteDirTreeNoReparse(subPath, 0); } catch {}
        }
        // S_OK (0) or ERROR_FILE_NOT_FOUND (0x80070002) / ERROR_PATH_NOT_FOUND (0x80070003) -> deleted
        if (hr == 0 || hr == unchecked((int)0x80070002) || hr == unchecked((int)0x80070003)) {
            return 0;
        }
        Console.Error.WriteLine("DeleteAppContainerProfile failed: 0x" + hr.ToString("X"));
        return 1;
    }

    static string QuoteWin32Arg(string arg) {
        if (arg == null) return "\"\"";
        if (arg.Length > 0 && arg.IndexOfAny(new char[] { ' ', '\t', '\n', '\v', '"' }) < 0) {
            return arg;
        }
        var sb = new StringBuilder();
        sb.Append('"');
        int bs = 0;
        for (int i = 0; i < arg.Length; i++) {
            char c = arg[i];
            if (c == '\\') {
                bs++;
            } else if (c == '"') {
                sb.Append('\\', bs * 2 + 1);
                sb.Append('"');
                bs = 0;
            } else {
                if (bs > 0) { sb.Append('\\', bs); bs = 0; }
                sb.Append(c);
            }
        }
        if (bs > 0) sb.Append('\\', bs * 2);
        sb.Append('"');
        return sb.ToString();
    }

    static string ResolveProgram(string program, string wsRoot, string workDir, string pathEnv) {
        string p = (program ?? "").Trim();
        if (string.IsNullOrEmpty(p)) throw new Exception("empty program");
        // Reject UNC, root-relative, drive-relative (`C:cmd`), NTFS ADS (`foo:bar`), and reserved names BEFORE any I/O!
        if (p.StartsWith(@"\\", StringComparison.Ordinal) || p.StartsWith("//", StringComparison.Ordinal) || p.StartsWith(@"\", StringComparison.Ordinal)) {
            throw new Exception("UNC or root-relative program path rejected before host I/O");
        }
        if (p.Length >= 2 && p[1] == ':' && (p.Length < 3 || (p[2] != '\\' && p[2] != '/'))) {
            throw new Exception("drive-relative program path rejected before host I/O");
        }
        int colonScanStart = (p.Length >= 2 && p[1] == ':') ? 2 : 0;
        if (p.IndexOf(':', colonScanStart) >= 0) {
            throw new Exception("NTFS ADS colon in program path rejected before host I/O");
        }
        if (p.IndexOfAny(new char[] { '*', '?', '<', '>', '"', '|', '\0', '\r', '\n' }) >= 0) {
            throw new Exception("invalid characters in program path");
        }
        string leafName = p.Substring(Math.Max(p.LastIndexOf('\\'), p.LastIndexOf('/')) + 1);
        if (IsReservedDeviceName(leafName)) {
            throw new Exception("reserved Windows device name rejected as program");
        }

        string[] exts = new string[] { "", ".exe", ".com", ".cmd", ".bat" };
        string normWs = wsRoot.TrimEnd('\\');

        if (p.IndexOf('\\') >= 0 || p.IndexOf('/') >= 0 || (p.Length >= 2 && p[1] == ':')) {
            string cand = Path.IsPathRooted(p) ? Path.GetFullPath(p) : Path.GetFullPath(Path.Combine(workDir, p));
            bool inWs = cand.StartsWith(normWs + @"\", StringComparison.OrdinalIgnoreCase);
            bool inSys = IsAllowedTrustedDir(Path.GetDirectoryName(cand) ?? "");
            if (!inWs && !inSys) {
                throw new Exception("program path outside workspace and allowed Windows system/toolchain roots");
            }
            // Validate parent reparse chain strictly BEFORE probing via FindFirstFile (never File.Exists)!
            string parentDir = Path.GetDirectoryName(cand) ?? "";
            if (!string.IsNullOrEmpty(parentDir)) {
                AssertNoUnsafeReparseFromDriveRoot(parentDir);
            }
            foreach (string ext in exts) {
                string full = cand + ext;
                if (TryFindSafeRegularFile(full)) {
                    return full;
                }
            }
            return null;
        }

        // Bare program name: search strictly trusted local PATH dirs (reparse-verified BEFORE FindFirstFile) + workDir.
        var dirs = new List<string>();
        foreach (string d in (pathEnv ?? "").Split(';')) {
            string td = d.Trim().TrimEnd('\\');
            if (!string.IsNullOrEmpty(td) && IsAllowedTrustedDir(td)) {
                dirs.Add(td);
            }
        }
        dirs.Add(workDir.TrimEnd('\\'));

        foreach (string d in dirs) {
            try {
                AssertNoUnsafeReparseFromDriveRoot(d);
            } catch {
                continue;
            }
            foreach (string ext in exts) {
                string full = Path.Combine(d, p + ext);
                if (TryFindSafeRegularFile(full)) {
                    return full;
                }
            }
        }
        return null;
    }

    /// Opens `fullPath` with `FILE_SHARE_READ` ONLY (forbidding concurrent write/delete/rename),
    /// verifies its final handle path, computes its SHA-256 digest on that exact open handle,
    /// and returns the still-open handle in `lockedHandle` so the caller keeps the file pinned
    /// until the AppContainer child exits!
    static string OpenLockedAndComputeSha256(string fullPath, out IntPtr lockedHandle) {
        lockedHandle = IntPtr.Zero;
        string parentDir = Path.GetDirectoryName(fullPath) ?? "";
        if (!string.IsNullOrEmpty(parentDir)) {
            AssertNoUnsafeReparseFromDriveRoot(parentDir);
        }
        if (!TryFindSafeRegularFile(fullPath)) {
            throw new Exception("workspace script missing or unsafe during SHA-256 verification");
        }
        IntPtr h = CreateFileW(fullPath, 0x80000000 /* GENERIC_READ */, 1 /* FILE_SHARE_READ ONLY */, IntPtr.Zero, 3 /* OPEN_EXISTING */, 0, IntPtr.Zero);
        if (h == INVALID_HANDLE_VALUE) {
            throw new Exception("CreateFileW(FILE_SHARE_READ) failed during workspace script SHA-256 verification: win32=" + Marshal.GetLastWin32Error());
        }
        try {
            string finalPath = GetFinalPathFromHandle(h);
            if (!finalPath.Equals(fullPath, StringComparison.OrdinalIgnoreCase)) {
                throw new Exception("workspace script final path diverged during SHA-256 verification");
            }
            using (var sfh = new SafeFileHandle(h, false))
            using (var fs = new FileStream(sfh, FileAccess.Read))
            using (var sha = SHA256.Create()) {
                byte[] hash = sha.ComputeHash(fs);
                var sb = new StringBuilder(64);
                for (int i = 0; i < hash.Length; i++) sb.Append(hash[i].ToString("x2"));
                lockedHandle = h;
                return sb.ToString();
            }
        } catch {
            CloseHandle(h);
            throw;
        }
    }

    static string NormalizePsFlagCs(string arg) {
        if (string.IsNullOrEmpty(arg)) return null;
        var sb = new StringBuilder(arg.Length);
        foreach (char ch in arg.Trim()) {
            if (ch == '`' || ch == '"' || ch == '\'' || (ch >= '\u2018' && ch <= '\u201F')) continue;
            if ((ch >= '\u2010' && ch <= '\u2015') || ch == '\u2212') sb.Append('-');
            else sb.Append(char.ToLowerInvariant(ch));
        }
        string s = sb.ToString();
        if (s.StartsWith("-") || s.StartsWith("/")) return s.Substring(1);
        return null;
    }

    static void CheckRequiredWorkspaceScript(string normWs, string fullPath, Dictionary<string, string> approvedScripts, HashSet<string> verifiedRels, List<IntPtr> pinnedHandles) {
        string canon = Path.GetFullPath(fullPath);
        if (!canon.StartsWith(normWs + @"\", StringComparison.OrdinalIgnoreCase)) {
            return;
        }
        string rel = canon.Substring(normWs.Length + 1).ToLowerInvariant();
        if (verifiedRels.Contains(rel)) {
            return;
        }
        string expectedSha;
        if (!approvedScripts.TryGetValue(rel, out expectedSha)) {
            throw new Exception("unscanned workspace script rejected before execution: " + rel);
        }
        IntPtr hLock;
        string actualSha = OpenLockedAndComputeSha256(canon, out hLock);
        pinnedHandles.Add(hLock);
        if (!actualSha.Equals(expectedSha, StringComparison.OrdinalIgnoreCase)) {
            throw new Exception("workspace script modified after policy scan (SHA-256 mismatch): " + rel);
        }
        verifiedRels.Add(rel);
    }

    static List<string> SplitCmdSegmentsQuoteAwareCs(string src) {
        var segs = new List<string>();
        var cur = new StringBuilder();
        bool inQuotes = false;
        char prev = '\0';
        foreach (char ch in src ?? "") {
            if (ch == '"') {
                inQuotes = !inQuotes;
                cur.Append(ch);
            } else if (!inQuotes && ((ch == '&' && prev != '>') || ch == '|' || ch == ';' || ch == '\r' || ch == '\n')) {
                string s = cur.ToString().Trim();
                if (s.Length > 0) segs.Add(s);
                cur.Length = 0;
            } else {
                cur.Append(ch);
            }
            prev = ch;
        }
        string tail = cur.ToString().Trim();
        if (tail.Length > 0) segs.Add(tail);
        return segs;
    }

    /// Tokenizes a `cmd /c` segment respecting double-quoted paths with spaces (`"my script.bat"`),
    /// stripping unquoted grouping parentheses `(` / `)` so `(evil.bat)` and `if 1==1 (evil.bat)`
    /// expose their inner commands, AND skipping redirection operators + target operands!
    static List<string> SplitCmdWordsSkippingRedirsCs(string seg) {
        var words = new List<string>();
        var cur = new StringBuilder();
        bool inQuotes = false;
        bool skipNextWord = false;
        string s = seg ?? "";
        for (int i = 0; i < s.Length; i++) {
            char ch = s[i];
            if (ch == '"') {
                inQuotes = !inQuotes;
            } else if (!inQuotes && (char.IsWhiteSpace(ch) || ch == '(' || ch == ')')) {
                if (cur.Length > 0) {
                    if (skipNextWord) skipNextWord = false;
                    else words.Add(cur.ToString());
                    cur.Length = 0;
                }
            } else if (!inQuotes && (ch == '<' || ch == '>')) {
                if (cur.Length == 1 && cur[0] >= '0' && cur[0] <= '9') {
                    // Stream-number prefix like `2>` or `1>&2`
                    cur.Length = 0;
                } else if (cur.Length > 0) {
                    if (skipNextWord) skipNextWord = false;
                    else words.Add(cur.ToString());
                    cur.Length = 0;
                }
                if (ch == '>' && i + 1 < s.Length && s[i + 1] == '>') {
                    i++;
                }
                if (i + 2 < s.Length && s[i + 1] == '&' && s[i + 2] >= '0' && s[i + 2] <= '9') {
                    // Self-contained handle duplication like `2>&1` / `1>&2`
                    i += 2;
                    skipNextWord = false;
                } else {
                    skipNextWord = true;
                }
            } else {
                cur.Append(ch);
            }
        }
        if (cur.Length > 0 && !skipNextWord) {
            words.Add(cur.ToString());
        }
        return words;
    }

    static string NormalizeCmdHeadLeafCs(string raw) {
        string w = (raw ?? "").Trim('"', '\'', '@').ToLowerInvariant();
        int slash = Math.Max(w.LastIndexOf('\\'), w.LastIndexOf('/'));
        if (slash >= 0) w = w.Substring(slash + 1);
        if (w.EndsWith(".exe")) w = w.Substring(0, w.Length - 4);
        else if (w.EndsWith(".com")) w = w.Substring(0, w.Length - 4);
        return w;
    }

    static bool IsCmdPathextMutationCs(List<string> toks) {
        for (int i = 0; i < toks.Count; i++) {
            string w = NormalizeCmdHeadLeafCs(toks[i]);
            if (w == "set" || w == "setx") {
                for (int j = i + 1; j < toks.Count; j++) {
                    string arg = toks[j].Trim('"', '\'').ToLowerInvariant();
                    if (arg.StartsWith("/") || arg.StartsWith("-")) continue;
                    if (arg == "pathext" || arg.StartsWith("pathext=")) return true;
                    break;
                }
            }
        }
        return false;
    }

    static bool SegmentChangesCmdDirCs(List<string> toks) {
        for (int i = 0; i < toks.Count; i++) {
            string w = toks[i].Trim('"', '\'', '@').ToLowerInvariant();
            if ((w == "cd" || w == "chdir" || w == "pushd") && i + 1 < toks.Count) {
                return true;
            }
            if (w == "popd"
                || w.StartsWith("cd.") || w.StartsWith(@"cd\") || w.StartsWith("cd/")
                || w.StartsWith("chdir.") || w.StartsWith(@"chdir\") || w.StartsWith("chdir/")) {
                return true;
            }
            if (w.Length == 2 && char.IsLetter(w[0]) && w[1] == ':') return true;
        }
        return false;
    }

    static List<string> ExtractCmdPayloadsCs(List<string> args) {
        var payloads = new List<string>();
        for (int i = 0; i < args.Count; i++) {
            string t = (args[i] ?? "").Trim();
            string low = t.ToLowerInvariant();
            if (low == "/c" || low == "-c") {
                if (i + 1 < args.Count) {
                    var rest = new List<string>();
                    for (int j = i + 1; j < args.Count; j++) rest.Add(args[j] ?? "");
                    payloads.Add(string.Join(" ", rest.ToArray()));
                }
                break;
            }
            if ((low.StartsWith("/c") || low.StartsWith("-c")) && t.Length > 2) {
                string attached = t.Substring(2).TrimStart(':');
                var rest = new List<string>();
                rest.Add(attached);
                for (int j = i + 1; j < args.Count; j++) rest.Add(args[j] ?? "");
                payloads.Add(string.Join(" ", rest.ToArray()));
                break;
            }
        }
        return payloads;
    }

    static void ProbeCmdWorkspaceScriptCandidate(string normWs, string workDir, string rawCand, bool mustBeApproved, Dictionary<string, string> approvedScripts, HashSet<string> verifiedRels, List<IntPtr> pinnedHandles) {
        string clean = (rawCand ?? "").Trim().Trim('"', '\'', '@');
        if (string.IsNullOrEmpty(clean)) return;
        if (!mustBeApproved && (clean.StartsWith("/") || clean.StartsWith("-"))) return;
        if (clean.StartsWith(@"\\") || clean.StartsWith("//")
            || clean.IndexOfAny(new char[] { '*', '?', '<', '>', '"', '|', '\0', '\r', '\n' }) >= 0
            || (mustBeApproved && clean.IndexOfAny(new char[] { '%', '!' }) >= 0)) {
            if (mustBeApproved) {
                throw new Exception("unsafe or ambiguous .bat/.cmd target rejected in cmd /c: " + clean);
            }
            return;
        }
        int colonStart = (clean.Length >= 2 && clean[1] == ':') ? 2 : 0;
        if (clean.IndexOf(':', colonStart) >= 0) {
            if (mustBeApproved) {
                throw new Exception("invalid colon/ADS in .bat/.cmd target rejected in cmd /c: " + clean);
            }
            return;
        }
        string cand;
        try {
            cand = Path.IsPathRooted(clean)
                ? Path.GetFullPath(clean)
                : Path.GetFullPath(Path.Combine(workDir, clean));
        } catch {
            if (mustBeApproved) {
                throw new Exception("malformed .bat/.cmd path rejected in cmd /c: " + clean);
            }
            return;
        }
        if (!cand.StartsWith(normWs + @"\", StringComparison.OrdinalIgnoreCase)) {
            if (mustBeApproved) {
                throw new Exception("explicit .bat/.cmd outside workspace rejected in cmd /c: " + clean);
            }
            return;
        }
        if (mustBeApproved) {
            // Unconditionally require pre-existing Rust approval + FILE_SHARE_READ SHA-256 lock!
            // Closes the absent-at-scan-time race (`echo evil > late.bat && late.bat` or concurrent creation).
            CheckRequiredWorkspaceScript(normWs, cand, approvedScripts, verifiedRels, pinnedHandles);
        } else if (TryFindSafeRegularFile(cand)) {
            CheckRequiredWorkspaceScript(normWs, cand, approvedScripts, verifiedRels, pinnedHandles);
        }
    }

    static void VerifyWorkspaceScriptDigests(string wsRoot, string workDir, string resolvedExe, List<string> args, Dictionary<string, string> approvedScripts, List<IntPtr> pinnedHandles) {
        string normWs = wsRoot.TrimEnd('\\');
        var verifiedRels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        string exeExt = Path.GetExtension(resolvedExe ?? "").ToLowerInvariant();
        if ((exeExt == ".bat" || exeExt == ".cmd") &&
            resolvedExe.StartsWith(normWs + @"\", StringComparison.OrdinalIgnoreCase)) {
            CheckRequiredWorkspaceScript(normWs, resolvedExe, approvedScripts, verifiedRels, pinnedHandles);
        }

        string baseName = Path.GetFileName(resolvedExe ?? "").ToLowerInvariant();
        if (baseName == "cmd.exe") {
            // Close scan-to-exec & absent-at-scan-time races for workspace `.bat`/`.cmd` scripts in `cmd /c`:
            // - Any explicit `.bat`/`.cmd` token (head or arg, skipping leading redirections!) MUST resolve
            //   inside `wsRoot`, exist in `approvedScripts`, and pass `FILE_SHARE_READ` + SHA-256 lock.
            // - Extensionless command heads cannot resolve `.bat`/`.cmd` under `cmd.exe` because `DoExec`
            //   sets `PATHEXT=.COM;.EXE` for `cmd.exe` (and any already-existing `.bat`/`.cmd` is still checked!).
            var cmdSources = new List<string>();
            foreach (string p in ExtractCmdPayloadsCs(args)) {
                cmdSources.Add(p);
                string noCaret = p.Replace("^", "");
                if (noCaret != p) cmdSources.Add(noCaret);
            }
            foreach (string src in cmdSources) {
                bool dirChanged = false;
                foreach (string seg in SplitCmdSegmentsQuoteAwareCs(src)) {
                    var toks = SplitCmdWordsSkippingRedirsCs(seg);
                    if (toks.Count == 0) continue;
                    if (IsCmdPathextMutationCs(toks)) {
                        throw new Exception("mutating PATHEXT inside cmd /c is blocked");
                    }
                    int cmdIdx = 0;
                    if (toks[0].TrimStart('@').Equals("call", StringComparison.OrdinalIgnoreCase) && toks.Count > 1) {
                        cmdIdx = 1;
                    }
                    string first = toks[cmdIdx].Trim('"', '\'', '@');
                    string fl = first.ToLowerInvariant();
                    if (fl.EndsWith(".bat") || fl.EndsWith(".cmd")) {
                        if (dirChanged) {
                            throw new Exception("changing directory (cd/chdir/pushd) before invoking .bat/.cmd in cmd /c is blocked; pass --cwd or invoke the script directly via winexec");
                        }
                        ProbeCmdWorkspaceScriptCandidate(normWs, workDir, first, true, approvedScripts, verifiedRels, pinnedHandles);
                    } else if (!string.IsNullOrEmpty(first) && !first.StartsWith("/") && !first.StartsWith("-")) {
                        ProbeCmdWorkspaceScriptCandidate(normWs, workDir, first + ".bat", false, approvedScripts, verifiedRels, pinnedHandles);
                        ProbeCmdWorkspaceScriptCandidate(normWs, workDir, first + ".cmd", false, approvedScripts, verifiedRels, pinnedHandles);
                    }
                    for (int ti = cmdIdx + 1; ti < toks.Count; ti++) {
                        string tok = toks[ti].Trim('"', '\'');
                        string tl = tok.ToLowerInvariant();
                        if (tl.EndsWith(".bat") || tl.EndsWith(".cmd")) {
                            if (dirChanged) {
                                throw new Exception("changing directory (cd/chdir/pushd) before invoking .bat/.cmd in cmd /c is blocked; pass --cwd or invoke the script directly via winexec");
                            }
                            ProbeCmdWorkspaceScriptCandidate(normWs, workDir, tok, true, approvedScripts, verifiedRels, pinnedHandles);
                        }
                    }
                    if (SegmentChangesCmdDirCs(toks)) {
                        dirChanged = true;
                    }
                }
            }
        }
        if (baseName == "powershell.exe" || baseName == "pwsh.exe") {
            for (int i = 0; i < args.Count; i++) {
                string rawArg = args[i] ?? "";
                string flag = NormalizePsFlagCs(rawArg);
                if (flag != null) {
                    string flagName = flag;
                    string inlineVal = null;
                    int sep = flag.IndexOfAny(new char[] { ':', '=' });
                    if (sep > 0) {
                        flagName = flag.Substring(0, sep);
                        inlineVal = rawArg.Trim().Substring(rawArg.Trim().IndexOfAny(new char[] { ':', '=' }) + 1);
                    }
                    if (flagName.Length >= 1 && "command".StartsWith(flagName)) {
                        break;
                    }
                    if (flagName.Length >= 1 && "file".StartsWith(flagName)) {
                        string sp = inlineVal;
                        if (sp == null && i + 1 < args.Count) {
                            sp = args[++i];
                        }
                        if (!string.IsNullOrEmpty(sp)) {
                            string cleanSp = sp.Trim().Trim('"', '\'');
                            if (!string.IsNullOrEmpty(cleanSp) && !cleanSp.StartsWith(@"\\") && !cleanSp.StartsWith("//")) {
                                string cand = Path.IsPathRooted(cleanSp)
                                    ? Path.GetFullPath(cleanSp)
                                    : Path.GetFullPath(Path.Combine(workDir, cleanSp));
                                if (cand.StartsWith(normWs + @"\", StringComparison.OrdinalIgnoreCase)) {
                                    if (TryFindSafeRegularFile(cand)) {
                                        CheckRequiredWorkspaceScript(normWs, cand, approvedScripts, verifiedRels, pinnedHandles);
                                    } else if (TryFindSafeRegularFile(cand + ".ps1")) {
                                        CheckRequiredWorkspaceScript(normWs, cand + ".ps1", approvedScripts, verifiedRels, pinnedHandles);
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                string trimmed = rawArg.Trim().Trim('"', '\'');
                string low = trimmed.ToLowerInvariant();
                if ((low.EndsWith(".ps1") || low.EndsWith(".bat") || low.EndsWith(".cmd"))
                    && !trimmed.StartsWith(@"\\") && !trimmed.StartsWith("//")) {
                    string cand = Path.IsPathRooted(trimmed)
                        ? Path.GetFullPath(trimmed)
                        : Path.GetFullPath(Path.Combine(workDir, trimmed));
                    if (cand.StartsWith(normWs + @"\", StringComparison.OrdinalIgnoreCase) && TryFindSafeRegularFile(cand)) {
                        CheckRequiredWorkspaceScript(normWs, cand, approvedScripts, verifiedRels, pinnedHandles);
                    }
                }
            }
        }

        // Lock and re-verify every Rust-approved workspace script (covers cmd /c <script> as well)
        // with FILE_SHARE_READ-only handles held open until the AppContainer child exits!
        foreach (var kv in approvedScripts) {
            if (verifiedRels.Contains(kv.Key)) continue;
            string full = Path.GetFullPath(Path.Combine(normWs, kv.Key));
            if (!full.StartsWith(normWs + @"\", StringComparison.OrdinalIgnoreCase)) {
                throw new Exception("approved script path escapes workspace");
            }
            IntPtr hLock;
            string actualSha = OpenLockedAndComputeSha256(full, out hLock);
            pinnedHandles.Add(hLock);
            if (!actualSha.Equals(kv.Value, StringComparison.OrdinalIgnoreCase)) {
                throw new Exception("workspace script modified after policy scan (SHA-256 mismatch): " + kv.Key);
            }
            verifiedRels.Add(kv.Key);
        }
    }

    static string MakeRelativeWithinWorkspace(string wsRoot, string workDir, string targetPath) {
        string normWs = wsRoot.TrimEnd('\\');
        string normWd = workDir.TrimEnd('\\');
        if (targetPath.StartsWith(normWd + @"\", StringComparison.OrdinalIgnoreCase)) {
            return @".\" + targetPath.Substring(normWd.Length + 1);
        }
        if (targetPath.StartsWith(normWs + @"\", StringComparison.OrdinalIgnoreCase) &&
            normWd.StartsWith(normWs + @"\", StringComparison.OrdinalIgnoreCase)) {
            string wdRel = normWd.Substring(normWs.Length + 1);
            int upCount = wdRel.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries).Length;
            var sb = new StringBuilder();
            for (int i = 0; i < upCount; i++) sb.Append(@"..\");
            sb.Append(targetPath.Substring(normWs.Length + 1));
            return sb.ToString();
        }
        return targetPath;
    }

    static string BuildCommandLine(string resolvedExe, string origProgram, string wsRoot, string workDir, List<string> args, out string appPath) {
        string sysRoot = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
        string comSpec = Path.Combine(sysRoot, @"System32\cmd.exe");
        string ext = Path.GetExtension(resolvedExe ?? "").ToLowerInvariant();
        if (ext == ".bat" || ext == ".cmd") {
            char[] cmdMeta = new char[] { '&', '|', '<', '>', '^', '%', '!', '"', '\r', '\n' };
            string batchArg = MakeRelativeWithinWorkspace(wsRoot, workDir, resolvedExe);
            if ((resolvedExe != null && resolvedExe.IndexOfAny(cmdMeta) >= 0)
                || (batchArg != null && batchArg.IndexOfAny(cmdMeta) >= 0)) {
                throw new Exception("cmd.exe metacharacters rejected in resolved .bat/.cmd path (CVE-2024-24576)");
            }
            // CVE-2024-24576 defense even when `.bat`/`.cmd` was resolved from an extensionless program name!
            foreach (var a in args) {
                if (a != null && a.IndexOfAny(cmdMeta) >= 0) {
                    throw new Exception("cmd.exe metacharacters rejected in resolved .bat/.cmd arguments (CVE-2024-24576)");
                }
            }
            appPath = comSpec;
            var parts = new List<string>();
            parts.Add("\"" + batchArg + "\"");
            foreach (var a in args) parts.Add(QuoteWin32Arg(a));
            return "cmd.exe /d /c \"" + string.Join(" ", parts.ToArray()) + "\"";
        }
        appPath = resolvedExe;
        string baseName = Path.GetFileName(resolvedExe ?? origProgram).ToLowerInvariant();
        if (baseName == "cmd.exe") {
            var parts = new List<string>();
            // UNCONDITIONALLY prepend `/d` right after `cmd.exe` (never scan `/c` payload for `/d`!).
            parts.Add("cmd.exe");
            parts.Add("/d");
            for (int i = 0; i < args.Count; i++) {
                string a = args[i];
                if (a.Equals("/d", StringComparison.OrdinalIgnoreCase) && i == 0) {
                    continue;
                }
                if (a.Equals("/c", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Count) {
                    parts.Add("/c");
                    if (i + 2 == args.Count) {
                        string body = args[i + 1];
                        if (body.IndexOfAny(new char[] { ' ', '\t', '&', '|', '<', '>', '^', '"' }) >= 0) {
                            parts.Add("\"" + body + "\"");
                        } else {
                            parts.Add(body);
                        }
                    } else {
                        for (int j = i + 1; j < args.Count; j++) {
                            parts.Add(QuoteWin32Arg(args[j]));
                        }
                    }
                    break;
                }
                parts.Add(QuoteWin32Arg(a));
            }
            return string.Join(" ", parts.ToArray());
        }
        var normal = new List<string>();
        normal.Add(QuoteWin32Arg(resolvedExe));
        foreach (var a in args) normal.Add(QuoteWin32Arg(a));
        return string.Join(" ", normal.ToArray());
    }

    static IntPtr BuildSortedUnicodeEnvBlock(List<string> envLines) {
        var sorted = new List<string>(envLines);
        sorted.Sort((a, b) => {
            int ia = a.IndexOf('=');
            int ib = b.IndexOf('=');
            string ka = ia >= 0 ? a.Substring(0, ia) : a;
            string kb = ib >= 0 ? b.Substring(0, ib) : b;
            return StringComparer.OrdinalIgnoreCase.Compare(ka, kb);
        });
        var sb = new StringBuilder();
        foreach (string line in sorted) {
            sb.Append(line);
            sb.Append('\0');
        }
        sb.Append('\0');
        byte[] bytes = Encoding.Unicode.GetBytes(sb.ToString());
        IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, ptr, bytes.Length);
        return ptr;
    }

    static byte[] ReadPipeCapped(SafeFileHandle handle, int maxBytes, out bool truncated) {
        bool localTrunc = false;
        var ms = new MemoryStream();
        byte[] buf = new byte[16384];
        using (var fs = new FileStream(handle, FileAccess.Read)) {
            int n;
            while ((n = fs.Read(buf, 0, buf.Length)) > 0) {
                int rem = maxBytes - (int)ms.Length;
                if (rem > 0) {
                    int toCopy = Math.Min(rem, n);
                    ms.Write(buf, 0, toCopy);
                    if (toCopy < n) localTrunc = true;
                } else {
                    localTrunc = true;
                }
            }
        }
        truncated = localTrunc;
        return ms.ToArray();
    }

    static string DecodeSmartUtf8(byte[] raw) {
        if (raw == null || raw.Length == 0) return "";
        try {
            var strictUtf8 = new UTF8Encoding(false, true);
            return strictUtf8.GetString(raw);
        } catch (DecoderFallbackException) {
            try {
                return Encoding.Default.GetString(raw);
            } catch {
                return Encoding.UTF8.GetString(raw);
            }
        }
    }

    static void SafeClose(ref IntPtr h) {
        if (h != IntPtr.Zero && h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
            h = IntPtr.Zero;
        }
    }

    static int DoExec() {
        string profile = "";
        string wsRoot = "";
        string wsFileId = "";
        string workDir = "";
        string program = "";
        var args = new List<string>();
        var envLines = new List<string>();
        var approvedScripts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int timeoutMs = 120000;
        int maxOut = 512 * 1024;
        string pathEnv = "";
        bool auditWorkReparse = false;

        string line;
        while ((line = Console.ReadLine()) != null) {
            if (line == "END") break;
            int eq = line.IndexOf('=');
            if (eq <= 0) continue;
            string k = line.Substring(0, eq);
            string v = UnB64(line.Substring(eq + 1));
            switch (k) {
                case "PROFILE": profile = v; break;
                case "WS_ROOT": wsRoot = v; break;
                case "WS_FILE_ID": wsFileId = v; break;
                case "WORK_DIR": workDir = v; break;
                case "PROGRAM": program = v; break;
                case "ARG": args.Add(v); break;
                case "AUDIT_WORK_REPARSE":
                    auditWorkReparse = (v == "1");
                    break;
                case "APPROVED_SCRIPT":
                    int bar = v.LastIndexOf('|');
                    if (bar > 0 && bar + 1 < v.Length) {
                        approvedScripts[v.Substring(0, bar).ToLowerInvariant()] = v.Substring(bar + 1);
                    }
                    break;
                case "ENV":
                    envLines.Add(v);
                    if (v.StartsWith("PATH=", StringComparison.OrdinalIgnoreCase)) {
                        pathEnv = v.Substring(5);
                    }
                    break;
                case "TIMEOUT_MS":
                    int t;
                    if (int.TryParse(v, out t) && t > 0) timeoutMs = t;
                    break;
                case "MAX_OUT":
                    int m;
                    if (int.TryParse(v, out m) && m > 0) maxOut = m;
                    break;
            }
        }

        ValidateWorkDirUnderWorkspace(wsRoot, workDir, wsFileId);

        string resolvedExe = ResolveProgram(program, wsRoot, workDir, pathEnv);
        if (string.IsNullOrEmpty(resolvedExe)) {
            Emit("EXIT", "127");
            Emit("TIMED_OUT", "0");
            Emit("TRUNCATED", "0");
            Emit("WORK_REPARSE_CLEAN", "1");
            Emit("STDOUT", "");
            Emit("STDERR", "program not found on Windows safe PATH: " + program);
            Console.WriteLine("FRAME_END=1");
            return 0;
        }

        IntPtr sid = IntPtr.Zero;
        IntPtr hJob = IntPtr.Zero;
        IntPtr rOut = IntPtr.Zero, wOut = IntPtr.Zero;
        IntPtr rErr = IntPtr.Zero, wErr = IntPtr.Zero;
        IntPtr hNul = IntPtr.Zero;
        IntPtr capsBuf = IntPtr.Zero;
        IntPtr hListBuf = IntPtr.Zero;
        IntPtr jListBuf = IntPtr.Zero;
        IntPtr attrBuf = IntPtr.Zero;
        IntPtr envBlock = IntPtr.Zero;
        IntPtr hProc = IntPtr.Zero;
        IntPtr hThread = IntPtr.Zero;
        bool attrListInitialized = false;
        var pinnedScriptHandles = new List<IntPtr>();

        try {
            VerifyWorkspaceScriptDigests(wsRoot, workDir, resolvedExe, args, approvedScripts, pinnedScriptHandles);

            string appPath;
            string cmdLine = BuildCommandLine(resolvedExe, program, wsRoot, workDir, args, out appPath);
            if (cmdLine.Length > 32000) {
                throw new Exception("command line exceeds Win32 32000-char safety cap");
            }
            var cmdLineBuf = new StringBuilder(cmdLine, cmdLine.Length + 1);
            int hr = DeriveAppContainerSidFromAppContainerName(profile, out sid);
            if (hr != 0 || sid == IntPtr.Zero) throw new Exception("DeriveAppContainerSid failed: 0x" + hr.ToString("X"));

            hJob = CreateJobObject(IntPtr.Zero, null);
            if (hJob == IntPtr.Zero) throw new Exception("CreateJobObject failed: win32=" + Marshal.GetLastWin32Error());

            var jinfo = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            jinfo.BasicLimitInformation.LimitFlags = 0x2000 | 0x0008; // KILL_ON_JOB_CLOSE | ACTIVE_PROCESS (NO BREAKAWAY_OK)
            jinfo.BasicLimitInformation.ActiveProcessLimit = 64;
            if (!SetInformationJobObject(hJob, 9, ref jinfo, (uint)Marshal.SizeOf(jinfo))) {
                throw new Exception("SetInformationJobObject failed: win32=" + Marshal.GetLastWin32Error());
            }

            var sa = new SECURITY_ATTRIBUTES {
                nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)),
                lpSecurityDescriptor = IntPtr.Zero,
                bInheritHandle = true
            };
            if (!CreatePipe(out rOut, out wOut, ref sa, 0)) throw new Exception("CreatePipe stdout failed");
            if (!SetHandleInformation(rOut, 1, 0)) throw new Exception("SetHandleInformation stdout failed");
            if (!CreatePipe(out rErr, out wErr, ref sa, 0)) throw new Exception("CreatePipe stderr failed");
            if (!SetHandleInformation(rErr, 1, 0)) throw new Exception("SetHandleInformation stderr failed");
            hNul = CreateFileWithSa("NUL", 0x80000000, 3, ref sa, 3, 0, IntPtr.Zero);
            if (hNul == INVALID_HANDLE_VALUE) {
                hNul = IntPtr.Zero;
                throw new Exception("CreateFile NUL failed");
            }

            IntPtr[] inheritList = new IntPtr[] { hNul, wOut, wErr };
            hListBuf = Marshal.AllocHGlobal(IntPtr.Size * inheritList.Length);
            Marshal.Copy(inheritList, 0, hListBuf, inheritList.Length);

            IntPtr[] jobList = new IntPtr[] { hJob };
            jListBuf = Marshal.AllocHGlobal(IntPtr.Size);
            Marshal.Copy(jobList, 0, jListBuf, 1);

            var caps = new SECURITY_CAPABILITIES {
                AppContainerSid = sid,
                Capabilities = IntPtr.Zero,
                CapabilityCount = 0,
                Reserved = 0
            };
            int capsSize = Marshal.SizeOf(typeof(SECURITY_CAPABILITIES));
            capsBuf = Marshal.AllocHGlobal(capsSize);
            Marshal.StructureToPtr(caps, capsBuf, false);

            IntPtr attrSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 3, 0, ref attrSize);
            if (attrSize == IntPtr.Zero) throw new Exception("InitializeProcThreadAttributeList size query failed");
            attrBuf = Marshal.AllocHGlobal(attrSize);
            if (!InitializeProcThreadAttributeList(attrBuf, 3, 0, ref attrSize)) {
                throw new Exception("InitializeProcThreadAttributeList failed");
            }
            attrListInitialized = true;

            if (!UpdateProcThreadAttribute(attrBuf, 0, (IntPtr)0x00020009 /* SECURITY_CAPABILITIES */, capsBuf, (IntPtr)capsSize, IntPtr.Zero, IntPtr.Zero)) {
                throw new Exception("UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed: win32=" + Marshal.GetLastWin32Error());
            }
            if (!UpdateProcThreadAttribute(attrBuf, 0, (IntPtr)0x00020002 /* HANDLE_LIST */, hListBuf, (IntPtr)(IntPtr.Size * inheritList.Length), IntPtr.Zero, IntPtr.Zero)) {
                throw new Exception("UpdateProcThreadAttribute(HANDLE_LIST) failed: win32=" + Marshal.GetLastWin32Error());
            }
            if (!UpdateProcThreadAttribute(attrBuf, 0, (IntPtr)0x0002000D /* JOB_LIST */, jListBuf, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) {
                throw new Exception("UpdateProcThreadAttribute(JOB_LIST) failed: win32=" + Marshal.GetLastWin32Error());
            }

            // Whenever the resolved executable is `cmd.exe`, restrict PATHEXT to `.COM;.EXE` so
            // extensionless command names CANNOT resolve a newly created `.bat`/`.cmd` in `workDir`
            // (explicit `.bat`/`.cmd` invocations still work once approved & SHA-256-locked!).
            if (Path.GetFileName(resolvedExe ?? "").Equals("cmd.exe", StringComparison.OrdinalIgnoreCase)) {
                bool replacedPathext = false;
                for (int ei = 0; ei < envLines.Count; ei++) {
                    if (envLines[ei].StartsWith("PATHEXT=", StringComparison.OrdinalIgnoreCase)) {
                        envLines[ei] = "PATHEXT=.COM;.EXE";
                        replacedPathext = true;
                        break;
                    }
                }
                if (!replacedPathext) {
                    envLines.Add("PATHEXT=.COM;.EXE");
                }
            }

            envBlock = BuildSortedUnicodeEnvBlock(envLines);

            var si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(si);
            si.StartupInfo.dwFlags = 0x00000100; // STARTF_USESTDHANDLES
            si.StartupInfo.hStdInput = hNul;
            si.StartupInfo.hStdOutput = wOut;
            si.StartupInfo.hStdError = wErr;
            si.lpAttributeList = attrBuf;

            PROCESS_INFORMATION pi;
            // Atomic Job Object assignment via PROC_THREAD_ATTRIBUTE_JOB_LIST (zero out-of-job window!).
            uint flags = 0x00080000 /* EXTENDED_STARTUPINFO_PRESENT */
                       | 0x00000400 /* CREATE_UNICODE_ENVIRONMENT */
                       | 0x08000000 /* CREATE_NO_WINDOW */;

            bool ok = CreateProcessW(appPath, cmdLineBuf, IntPtr.Zero, IntPtr.Zero, true, flags, envBlock, workDir, ref si, out pi);
            int cpErr = Marshal.GetLastWin32Error();
            SafeClose(ref wOut);
            SafeClose(ref wErr);
            SafeClose(ref hNul);

            if (!ok) {
                throw new Exception("CreateProcessW AppContainer failed: win32=" + cpErr);
            }
            hProc = pi.hProcess;
            hThread = pi.hThread;

            var outSafe = new SafeFileHandle(rOut, true);
            rOut = IntPtr.Zero;
            var errSafe = new SafeFileHandle(rErr, true);
            rErr = IntPtr.Zero;

            byte[] outBytes = new byte[0];
            byte[] errBytes = new byte[0];
            bool outTrunc = false;
            bool errTrunc = false;
            var tOut = new Thread(() => { outBytes = ReadPipeCapped(outSafe, maxOut, out outTrunc); });
            var tErr = new Thread(() => { errBytes = ReadPipeCapped(errSafe, maxOut, out errTrunc); });
            tOut.IsBackground = true;
            tErr.IsBackground = true;
            tOut.Start();
            tErr.Start();

            uint waitRc = WaitForSingleObject(hProc, (uint)timeoutMs);
            bool timedOut = false;
            if (waitRc == 0xFFFFFFFF /* WAIT_FAILED */) {
                int werr = Marshal.GetLastWin32Error();
                TerminateJobObject(hJob, 1);
                throw new Exception("WaitForSingleObject failed: win32=" + werr);
            } else if (waitRc == 0x00000102 /* WAIT_TIMEOUT */) {
                timedOut = true;
                TerminateJobObject(hJob, 124);
                WaitForSingleObject(hProc, 3000);
            }

            uint exitCode = 1;
            if (!GetExitCodeProcess(hProc, out exitCode)) {
                exitCode = timedOut ? 124u : 1u;
            }
            TerminateJobObject(hJob, exitCode);
            bool jobDrained = false;
            DateTime drainDeadline = DateTime.UtcNow.AddMilliseconds(2000);
            uint jobAcctLen = (uint)Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION));
            while (true) {
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION jAcct;
                uint jRetLen;
                if (!QueryInformationJobObject(hJob, 1 /* JobObjectBasicAccountingInformation */, out jAcct, jobAcctLen, out jRetLen)) {
                    break;
                }
                if (jAcct.ActiveProcesses == 0) {
                    jobDrained = true;
                    break;
                }
                if (DateTime.UtcNow >= drainDeadline) {
                    break;
                }
                Thread.Sleep(20);
            }
            SafeClose(ref hJob);
            SafeClose(ref hThread);
            SafeClose(ref hProc);

            tOut.Join(3000);
            tErr.Join(3000);

            // Release pinned script handles BEFORE post-exec Win32 audit & return.
            foreach (IntPtr hs in pinnedScriptHandles) {
                if (hs != IntPtr.Zero && hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
            }
            pinnedScriptHandles.Clear();

            string workReparseClean = "1";
            string workReparseErr = "";
            if (auditWorkReparse) {
                try {
                    if (!jobDrained) {
                        throw new Exception("AppContainer job processes did not drain to zero before post-exec reparse audit");
                    }
                    string normWsAudit = wsRoot.TrimEnd('\\');
                    VerifyStagedWorkHandleMatches(normWsAudit, wsFileId);
                    AuditStagedWorkNoReparseTree(normWsAudit, 0);
                    VerifyStagedWorkHandleMatches(normWsAudit, wsFileId);
                } catch (Exception aex) {
                    workReparseClean = "0";
                    workReparseErr = aex.Message ?? "unsafe reparse point in staged AC\\Work";
                }
            }

            Emit("EXIT", timedOut ? "124" : unchecked((int)exitCode).ToString());
            Emit("TIMED_OUT", timedOut ? "1" : "0");
            Emit("TRUNCATED", (outTrunc || errTrunc) ? "1" : "0");
            Emit("WORK_REPARSE_CLEAN", workReparseClean);
            if (!string.IsNullOrEmpty(workReparseErr)) {
                Emit("WORK_REPARSE_ERR", workReparseErr);
            }
            Emit("STDOUT", DecodeSmartUtf8(outBytes));
            Emit("STDERR", DecodeSmartUtf8(errBytes));
            Console.WriteLine("FRAME_END=1");
            return 0;
        } finally {
            SafeClose(ref hJob);
            SafeClose(ref hThread);
            SafeClose(ref hProc);
            SafeClose(ref wOut);
            SafeClose(ref wErr);
            SafeClose(ref rOut);
            SafeClose(ref rErr);
            SafeClose(ref hNul);
            if (attrListInitialized && attrBuf != IntPtr.Zero) DeleteProcThreadAttributeList(attrBuf);
            if (attrBuf != IntPtr.Zero) Marshal.FreeHGlobal(attrBuf);
            if (capsBuf != IntPtr.Zero) Marshal.FreeHGlobal(capsBuf);
            if (hListBuf != IntPtr.Zero) Marshal.FreeHGlobal(hListBuf);
            if (jListBuf != IntPtr.Zero) Marshal.FreeHGlobal(jListBuf);
            if (envBlock != IntPtr.Zero) Marshal.FreeHGlobal(envBlock);
            if (sid != IntPtr.Zero) FreeSid(sid);
            foreach (IntPtr hs in pinnedScriptHandles) {
                if (hs != IntPtr.Zero && hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
            }
        }
    }

    static int Main(string[] args) {
        try {
            VerifyAbiSizes();
            SetConsoleOutputCP(65001);
            SetConsoleCP(65001);
            Console.OutputEncoding = new UTF8Encoding(false);
            Console.InputEncoding = new UTF8Encoding(false);
            try {
                uint numLangs;
                SetProcessPreferredUILanguages(8 /* MUI_LANGUAGE_NAME */, "en-US\0\0", out numLangs);
            } catch {}

            if (args.Length == 0) {
                Console.Error.WriteLine("missing mode");
                return 2;
            }
            if (args[0] == "--probe" && args.Length == 2) return DoProbe(args[1]);
            if (args[0] == "--init" && args.Length == 2) return DoInit(args[1], false);
            if (args[0] == "--init" && args.Length == 3 && args[2] == "--staged") return DoInit(args[1], true);
            if (args[0] == "--audit-staged-work" && args.Length == 4 && args[2] == "--expected-file-id") return DoAuditStagedWork(args[1], args[3]);
            if (args[0] == "--grant-acl" && args.Length == 5 && args[3] == "--expected-file-id") return DoWorkspaceAcl(args[1], args[2], args[4], true);
            if (args[0] == "--revoke-acl" && args.Length == 5 && args[3] == "--expected-file-id") return DoWorkspaceAcl(args[1], args[2], args[4], false);
            if (args[0] == "--revoke-acl-by-id" && args.Length == 5 && args[3] == "--expected-file-id") return DoRevokeAclById(args[1], args[2], args[4]);
            if (args[0] == "--cleanup" && args.Length == 2) return DoCleanup(args[1]);
            if (args[0] == "--exec" && args.Length == 1) return DoExec();
            Console.Error.WriteLine("invalid arguments");
            return 2;
        } catch (Exception ex) {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }
}
"#;

// ---------------------------------------------------------------------------
// Host-Side Bridge Server (Linux WSL2 only)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod host_server {
    use super::*;
    use crate::berth::BerthError;
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    pub(super) const MAX_STAGED_FILES: usize = 5_000;
    pub(super) const MAX_STAGED_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
    pub(super) const MAX_SINGLE_STAGED_FILE: u64 = 64 * 1024 * 1024;
    pub(super) const MAX_SYNC_BACK_FILES: usize = 5_000;
    pub(super) const MAX_SYNC_BACK_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_STAGED_DEPTH: usize = 64;
    const MAX_WIN_STAGED_PATH_CHARS: usize = 248;
    const STAGED_ALWAYS_HASH_UP_TO_BYTES: u64 = 1024 * 1024;
    const STAGED_TEMP_PREFIX: &str = ".berth-sync-tmp-";
    const STAGED_EXCLUDED_DIRS: &[&str] = &[
        "target",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".next",
        ".nuxt",
        ".cache",
        "dist",
        "build",
    ];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum WorkspaceMode {
        DirectNtfs,
        StagedExt4,
    }

    struct ConcurrencyGate {
        max: usize,
        state: Mutex<usize>,
        cv: Condvar,
    }

    struct ConcurrencyPermit<'a> {
        gate: &'a ConcurrencyGate,
    }

    impl<'a> Drop for ConcurrencyPermit<'a> {
        fn drop(&mut self) {
            if let Ok(mut n) = self.gate.state.lock() {
                *n = n.saturating_sub(1);
                self.gate.cv.notify_one();
            }
        }
    }

    impl ConcurrencyGate {
        fn new(max: usize) -> Self {
            Self {
                max,
                state: Mutex::new(0),
                cv: Condvar::new(),
            }
        }

        fn acquire_timeout(&self, timeout: Duration) -> Option<ConcurrencyPermit<'_>> {
            let deadline = Instant::now() + timeout;
            let mut guard = self.state.lock().ok()?;
            while *guard >= self.max {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return None;
                }
                let (next, res) = self.cv.wait_timeout(guard, rem).ok()?;
                guard = next;
                if res.timed_out() && *guard >= self.max {
                    return None;
                }
            }
            *guard += 1;
            Some(ConcurrencyPermit { gate: self })
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub(super) struct SessionLedgerEntry {
        pub(super) pid: u32,
        pub(super) proc_start_ticks: u64,
        pub(super) profile_name: String,
        pub(super) ac_sid: String,
        pub(super) win_ws_root: String,
        #[serde(default)]
        pub(super) ws_file_id: String,
        #[serde(default)]
        pub(super) staged_ext4: bool,
    }

    struct ActiveWorkerGuard {
        state: Arc<SharedBridgeState>,
    }

    impl Drop for ActiveWorkerGuard {
        fn drop(&mut self) {
            let prev = self.state.active_conns.fetch_sub(1, Ordering::AcqRel);
            if prev == 1 {
                if let Ok(_g) = self.state.workers_zero_mu.lock() {
                    self.state.workers_zero_cv.notify_all();
                }
            }
        }
    }

    struct StartRollbackGuard {
        armed: bool,
        state_dir: PathBuf,
        runner_wsl_path: PathBuf,
        runner_sha256: String,
        profile_name: String,
        ac_sid: Option<String>,
        win_ws_root: Option<String>,
        ws_file_id: String,
        acl_granted: bool,
        ledger_recorded: bool,
    }

    impl StartRollbackGuard {
        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for StartRollbackGuard {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            // Fencing order: delete AppContainer profile mapping FIRST, THEN revoke workspace ACL
            // (so any surviving stale `--grant-acl` helper sees the deleted mapping under the mutex!).
            let prof_ok = cleanup_profile_authenticated(
                &self.state_dir,
                &self.runner_wsl_path,
                &self.runner_sha256,
                &self.profile_name,
                None,
            )
            .is_ok();
            let mut acl_ok = true;
            if self.acl_granted {
                if let (Some(ws), Some(sid)) = (&self.win_ws_root, &self.ac_sid) {
                    acl_ok = revoke_workspace_acl_authenticated(
                        &self.state_dir,
                        &self.runner_wsl_path,
                        &self.runner_sha256,
                        ws,
                        sid,
                        &self.ws_file_id,
                        None,
                    )
                    .is_ok()
                        || revoke_workspace_acl_by_id_authenticated(
                            &self.state_dir,
                            &self.runner_wsl_path,
                            &self.runner_sha256,
                            ws,
                            sid,
                            &self.ws_file_id,
                            None,
                        )
                        .unwrap_or(false);
                }
            }
            if self.ledger_recorded && acl_ok && prof_ok {
                let _ = remove_session_ledger_entry(&self.state_dir, &self.profile_name);
            }
        }
    }

    #[derive(Debug, Clone)]
    pub(super) struct LinuxFileStamp {
        pub(super) dev: u64,
        pub(super) ino: u64,
        pub(super) len: u64,
        pub(super) mtime_sec: i64,
        pub(super) mtime_nsec: i64,
        pub(super) sha256: [u8; 32],
    }

    #[derive(Debug, Clone)]
    pub(super) struct WinFileStamp {
        pub(super) len: u64,
        pub(super) mtime_sec: i64,
        pub(super) mtime_nsec: i64,
        pub(super) sha256: [u8; 32],
    }

    #[derive(Debug, Clone)]
    pub(super) struct StagedFileEntry {
        pub(super) linux: LinuxFileStamp,
        pub(super) win: WinFileStamp,
    }

    pub(super) struct StagedSyncState {
        pub(super) ac_work_fd: rustix::fd::OwnedFd,
        pub(super) ac_work_wsl: PathBuf,
        pub(super) ac_work_dev_ino: (u64, u64),
        pub(super) win_ac_work_len: usize,
        pub(super) synced_files: HashMap<String, StagedFileEntry>,
        pub(super) synced_dirs: BTreeSet<String>,
        pub(super) last_sync_sec: Option<i64>,
        pub(super) needs_reparse_audit: bool,
    }

    pub(super) struct SyncInSnapshot {
        pub(super) pre_exec_files: HashMap<String, StagedFileEntry>,
        pub(super) pre_exec_dirs: BTreeSet<String>,
        pub(super) rel_lower_to_linux_rel: HashMap<String, String>,
        pub(super) skipped_lower: HashSet<String>,
        pub(super) included_prefixes: Vec<Vec<String>>,
        pub(super) warnings: Vec<String>,
    }

    #[derive(Debug, Clone, Copy)]
    pub(super) struct StagedSyncLimits {
        pub(super) max_files: usize,
        pub(super) max_total_bytes: u64,
        pub(super) max_single_file: u64,
    }

    impl StagedSyncLimits {
        pub(super) const SYNC_IN: Self = Self {
            max_files: MAX_STAGED_FILES,
            max_total_bytes: MAX_STAGED_TOTAL_BYTES,
            max_single_file: MAX_SINGLE_STAGED_FILE,
        };
        pub(super) const SYNC_BACK: Self = Self {
            max_files: MAX_SYNC_BACK_FILES,
            max_total_bytes: MAX_SYNC_BACK_BYTES,
            max_single_file: MAX_SINGLE_STAGED_FILE,
        };
    }

    struct InitializedWinEnv {
        profile_name: String,
        ac_sid: String,
        needs_acl: bool,
        runner_wsl_path: PathBuf,
        runner_sha256: String,
        win_ws_root: String,
        ws_file_id: String,
        win_ac_folder: String,
        win_system_root: String,
        win_safe_path: String,
        win_safe_include: String,
        win_safe_lib: String,
        sanitizer: WinOutputSanitizer,
        /// Present ONLY in `StagedExt4` mode; serializes `[audit -> sync_in -> exec -> sync_back]`
        /// (`concurrency = 1`) and holds the pinned `<AC_FOLDER>\Work` directory FD.
        staged: Option<Mutex<StagedSyncState>>,
    }

    enum LazyWinState {
        Uninitialized,
        Ready(Arc<InitializedWinEnv>),
        Failed(String),
        Shutdown,
    }

    struct InitFailure {
        host_error: BerthError,
        guest_message: String,
        is_shutdown: bool,
    }

    struct SharedBridgeState {
        token: String,
        expected_uid: u32,
        state_dir: PathBuf,
        account_key: String,
        canon_ws: PathBuf,
        pinned_ws_dev_ino: (u64, u64),
        pinned_ws_fd: rustix::fd::OwnedFd,
        real_home: PathBuf,
        cage_hostname: String,
        cage_timezone: String,
        extra_secrets: Vec<String>,
        writable_ext_dirs: Vec<(PathBuf, Option<(u64, u64)>)>,
        mode: WorkspaceMode,
        lazy_win: Mutex<LazyWinState>,
        concurrency: ConcurrencyGate,
        active_conns: AtomicUsize,
        workers_zero_mu: Mutex<()>,
        workers_zero_cv: Condvar,
        shutdown: AtomicBool,
    }

    pub struct WinBridgeHandle {
        meta_tmp: tempfile::TempDir,
        sock_host_path: PathBuf,
        token_host_path: PathBuf,
        bin_host_dir: PathBuf,
        state: Arc<SharedBridgeState>,
        accept_thread: Option<JoinHandle<()>>,
        stopped: bool,
    }

    fn read_urandom_hex(n_bytes: usize) -> Result<String, BerthError> {
        let mut raw = vec![0u8; n_bytes];
        let mut f = fs::File::open("/dev/urandom")
            .map_err(|e| BerthError::Io(format!("open /dev/urandom for win-bridge: {e}")))?;
        f.read_exact(&mut raw)
            .map_err(|e| BerthError::Io(format!("read /dev/urandom for win-bridge: {e}")))?;
        let mut hex = String::with_capacity(n_bytes * 2);
        for b in raw {
            hex.push_str(&format!("{b:02x}"));
        }
        Ok(hex)
    }

    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    fn file_sha256_regular_nofollow(path: &Path) -> Result<String, BerthError> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| BerthError::Io(format!("lstat {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "refusing symlink or non-regular runner binary `{}`",
                path.display()
            )));
        }
        let mut f = fs::File::open(path)
            .map_err(|e| BerthError::Io(format!("open {}: {e}", path.display())))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        Ok(hex)
    }

    fn verify_runner_integrity(runner_wsl: &Path, expected_sha256: &str) -> Result<(), BerthError> {
        let actual = file_sha256_regular_nofollow(runner_wsl)?;
        if !ct_eq(actual.as_bytes(), expected_sha256.as_bytes()) {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "AppContainer runner binary `{}` failed SHA-256 authentication; refusing execution",
                runner_wsl.display()
            )));
        }
        Ok(())
    }

    fn join_bounded<T>(handle: JoinHandle<T>, deadline: Instant) -> Option<T> {
        while !handle.is_finished() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        if handle.is_finished() {
            handle.join().ok()
        } else {
            None
        }
    }

    fn run_win_host_cmd_cancellable(
        exe: &str,
        args: &[&str],
        shutdown: Option<&AtomicBool>,
        timeout: Duration,
    ) -> Result<std::process::Output, BerthError> {
        if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(BerthError::Io("bridge is shutting down".into()));
        }
        if !Path::new(exe).is_file() {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "required Windows host tool missing: `{exe}`"
            )));
        }
        if !Path::new(WIN_SYSTEM32_WSL).is_dir() {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "Windows System32 mount `{WIN_SYSTEM32_WSL}` unavailable"
            )));
        }
        let mut child = Command::new(exe)
            .args(args)
            .current_dir(WIN_SYSTEM32_WSL)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| BerthError::Io(format!("spawn `{exe}`: {e}")))?;
        let mut c_out = child.stdout.take();
        let mut c_err = child.stderr.take();
        let out_t = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(ref mut r) = c_out {
                let _ = r.take(2 * 1024 * 1024).read_to_end(&mut buf);
            }
            buf
        });
        let err_t = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(ref mut r) = c_err {
                let _ = r.take(256 * 1024).read_to_end(&mut buf);
            }
            buf
        });

        let deadline = Instant::now() + timeout;
        let status = loop {
            if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
                let _ = child.kill();
                let _ = child.wait();
                let join_deadline = Instant::now() + Duration::from_secs(2);
                let _ = join_bounded(out_t, join_deadline);
                let _ = join_bounded(err_t, join_deadline);
                return Err(BerthError::Io("bridge is shutting down".into()));
            }
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let join_deadline = Instant::now() + Duration::from_secs(2);
                        let _ = join_bounded(out_t, join_deadline);
                        let _ = join_bounded(err_t, join_deadline);
                        return Err(BerthError::Io(format!(
                            "Windows helper `{exe}` timed out after {}s",
                            timeout.as_secs()
                        )));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let join_deadline = Instant::now() + Duration::from_secs(2);
                    let _ = join_bounded(out_t, join_deadline);
                    let _ = join_bounded(err_t, join_deadline);
                    return Err(BerthError::Io(format!("wait `{exe}`: {e}")));
                }
            }
        };
        let join_deadline = Instant::now() + Duration::from_secs(2);
        let stdout = join_bounded(out_t, join_deadline).ok_or_else(|| {
            BerthError::Io(format!(
                "Windows helper `{exe}` stdout reader did not finish within 2s"
            ))
        })?;
        let stderr = join_bounded(err_t, join_deadline).unwrap_or_default();
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    }

    fn is_valid_win_file_id(s: &str) -> bool {
        parse_win_file_id(s).is_some()
    }

    /// Parses `<vol16>:<fid_bytes_32>` emitted by `GetFileIdFromHandle` into
    /// `(volume_serial, fid_lo_le, fid_hi_le)`.
    fn parse_win_file_id(s: &str) -> Option<(u64, u64, u64)> {
        let b = s.as_bytes();
        if b.len() != 49 || b[16] != b':' {
            return None;
        }
        let vol = u64::from_str_radix(&s[..16], 16).ok()?;
        let mut fid = [0u8; 16];
        for i in 0..16 {
            let off = 17 + i * 2;
            fid[i] = u8::from_str_radix(&s[off..off + 2], 16).ok()?;
        }
        let fid_lo = u64::from_le_bytes(fid[0..8].try_into().ok()?);
        let fid_hi = u64::from_le_bytes(fid[8..16].try_into().ok()?);
        Some((vol, fid_lo, fid_hi))
    }

    fn windows_volume_root(win_path: &str) -> Option<String> {
        let b = win_path.as_bytes();
        if b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'\\' | b'/')
        {
            Some(format!("{}:\\", (b[0] as char).to_ascii_uppercase()))
        } else {
            None
        }
    }

    fn acl_lock_name(ws_file_id: &str) -> String {
        let sanitized: String = ws_file_id
            .chars()
            .map(|c| {
                if c.is_ascii_hexdigit() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        format!("acl-{sanitized}.lock")
    }

    /// Authenticates the compiled runner's SHA-256 under the shared `compile.lock`
    /// immediately BEFORE every privileged mode (`--probe`, `--init`, `--audit-staged-work`,
    /// `--grant-acl`, `--revoke-acl`, `--cleanup`).
    fn run_authenticated_runner_cancellable(
        state_dir: &Path,
        runner_wsl: &Path,
        expected_sha256: &str,
        args: &[&str],
        shutdown: Option<&AtomicBool>,
    ) -> Result<std::process::Output, BerthError> {
        if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(BerthError::Io("bridge is shutting down".into()));
        }
        let _runner_lock =
            acquire_host_bridge_lock_cancellable(state_dir, "compile.lock", true, shutdown)?;
        verify_runner_integrity(runner_wsl, expected_sha256)?;
        let runner_str = runner_wsl
            .to_str()
            .ok_or_else(|| BerthError::Io("non-UTF-8 runner path".into()))?;
        run_win_host_cmd_cancellable(runner_str, args, shutdown, Duration::from_secs(45))
    }

    fn audit_staged_work_authenticated(
        state_dir: &Path,
        runner_wsl: &Path,
        runner_sha256: &str,
        win_ac_work: &str,
        expected_file_id: &str,
        shutdown: Option<&AtomicBool>,
    ) -> Result<(), BerthError> {
        let out = run_authenticated_runner_cancellable(
            state_dir,
            runner_wsl,
            runner_sha256,
            &[
                "--audit-staged-work",
                win_ac_work,
                "--expected-file-id",
                expected_file_id,
            ],
            shutdown,
        )?;
        if !out.status.success() {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "staged AC\\Work Win32 reparse audit failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let kv = parse_b64_kv_output(&out.stdout);
        if kv.get("WORK_REPARSE_CLEAN").map(String::as_str) != Some("1") {
            return Err(BerthError::StrictIsolationUnavailable(
                "staged AC\\Work Win32 reparse audit did not confirm clean state".into(),
            ));
        }
        Ok(())
    }

    fn grant_workspace_acl_authenticated(
        state_dir: &Path,
        runner_wsl: &Path,
        runner_sha256: &str,
        win_ws_root: &str,
        ac_sid: &str,
        expected_file_id: &str,
        shutdown: Option<&AtomicBool>,
    ) -> Result<(), BerthError> {
        if !is_valid_win_file_id(expected_file_id) {
            return Err(BerthError::StrictIsolationUnavailable(
                "missing or malformed Windows FILE_ID_INFO for workspace ACL grant".into(),
            ));
        }
        let _acl_lock = acquire_host_bridge_lock_cancellable(
            state_dir,
            &acl_lock_name(expected_file_id),
            false,
            shutdown,
        )?;
        let out = run_authenticated_runner_cancellable(
            state_dir,
            runner_wsl,
            runner_sha256,
            &[
                "--grant-acl",
                win_ws_root,
                ac_sid,
                "--expected-file-id",
                expected_file_id,
            ],
            shutdown,
        )?;
        if !out.status.success() {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "handle-bound SetSecurityInfo ACL grant failed on `{win_ws_root}`: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    fn revoke_workspace_acl_authenticated(
        state_dir: &Path,
        runner_wsl: &Path,
        runner_sha256: &str,
        win_ws_root: &str,
        ac_sid: &str,
        expected_file_id: &str,
        shutdown: Option<&AtomicBool>,
    ) -> Result<(), BerthError> {
        if !is_valid_win_file_id(expected_file_id) {
            return Err(BerthError::Io(
                "missing or malformed Windows FILE_ID_INFO for workspace ACL revoke".into(),
            ));
        }
        let _acl_lock = acquire_host_bridge_lock_cancellable(
            state_dir,
            &acl_lock_name(expected_file_id),
            false,
            shutdown,
        )?;
        let out = run_authenticated_runner_cancellable(
            state_dir,
            runner_wsl,
            runner_sha256,
            &[
                "--revoke-acl",
                win_ws_root,
                ac_sid,
                "--expected-file-id",
                expected_file_id,
            ],
            shutdown,
        )?;
        if !out.status.success() {
            return Err(BerthError::Io(format!(
                "handle-bound SetSecurityInfo ACL revoke failed on `{win_ws_root}` for `{ac_sid}`: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    /// Revokes an AppContainer SID ACE by immutable NTFS `FILE_ID_INFO` via `OpenFileById`
    /// (works even if the workspace directory was renamed). Returns `Ok(true)` ONLY when the
    /// runner confirms `BY_ID_STATUS=REVOKED` or `BY_ID_STATUS=ABSENT` (confirmed Win32
    /// `ERROR_FILE_NOT_FOUND`/`ERROR_INVALID_PARAMETER` on the serial-verified volume).
    fn revoke_workspace_acl_by_id_authenticated(
        state_dir: &Path,
        runner_wsl: &Path,
        runner_sha256: &str,
        win_ws_root: &str,
        ac_sid: &str,
        expected_file_id: &str,
        shutdown: Option<&AtomicBool>,
    ) -> Result<bool, BerthError> {
        if !is_valid_win_file_id(expected_file_id) {
            return Err(BerthError::Io(
                "missing or malformed Windows FILE_ID_INFO for OpenFileById ACL revoke".into(),
            ));
        }
        let vol_root = windows_volume_root(win_ws_root).ok_or_else(|| {
            BerthError::Io(format!(
                "cannot extract Windows drive root from `{win_ws_root}` for OpenFileById"
            ))
        })?;
        let _acl_lock = acquire_host_bridge_lock_cancellable(
            state_dir,
            &acl_lock_name(expected_file_id),
            false,
            shutdown,
        )?;
        let out = run_authenticated_runner_cancellable(
            state_dir,
            runner_wsl,
            runner_sha256,
            &[
                "--revoke-acl-by-id",
                &vol_root,
                ac_sid,
                "--expected-file-id",
                expected_file_id,
            ],
            shutdown,
        )?;
        if !out.status.success() {
            return Err(BerthError::Io(format!(
                "OpenFileById ACL revoke failed on `{vol_root}` (`{expected_file_id}`): {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let kv = parse_b64_kv_output(&out.stdout);
        Ok(matches!(
            kv.get("BY_ID_STATUS").map(String::as_str),
            Some("REVOKED" | "ABSENT")
        ))
    }

    fn cleanup_profile_authenticated(
        state_dir: &Path,
        runner_wsl: &Path,
        runner_sha256: &str,
        profile_name: &str,
        shutdown: Option<&AtomicBool>,
    ) -> Result<(), BerthError> {
        let out = run_authenticated_runner_cancellable(
            state_dir,
            runner_wsl,
            runner_sha256,
            &["--cleanup", profile_name],
            shutdown,
        )?;
        if !out.status.success() {
            return Err(BerthError::Io(format!(
                "DeleteAppContainerProfile failed for `{profile_name}`: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    fn parse_b64_kv_output(raw: &[u8]) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        let text = String::from_utf8_lossy(raw);
        for line in text.lines() {
            let trimmed = line.trim_end_matches('\r');
            if let Some((k, v)) = trimmed.split_once('=') {
                if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(v) {
                    if let Ok(s) = String::from_utf8(decoded) {
                        map.insert(k.to_string(), s);
                    }
                }
            }
        }
        map
    }

    fn is_drvfs_ntfs_path(canon_linux: &Path) -> bool {
        let s = canon_linux.to_string_lossy();
        let bytes = s.as_bytes();
        bytes.len() >= 7
            && s.starts_with("/mnt/")
            && bytes[5].is_ascii_alphabetic()
            && bytes[6] == b'/'
    }

    fn wslpath_to_windows(path: &Path) -> Result<String, BerthError> {
        let out = Command::new("/usr/bin/wslpath")
            .arg("-w")
            .arg(path)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| BerthError::StrictIsolationUnavailable(format!("wslpath failed: {e}")))?;
        if !out.status.success() {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "wslpath -w failed for {}: {}",
                path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn wslpath_to_linux(win_path: &str) -> Result<PathBuf, BerthError> {
        let out = Command::new("/usr/bin/wslpath")
            .args(["-u", win_path])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| BerthError::Io(format!("wslpath -u failed: {e}")))?;
        if !out.status.success() {
            return Err(BerthError::Io(format!(
                "wslpath -u failed for `{win_path}`: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(PathBuf::from(
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
        ))
    }

    fn canonicalize_deepest(path: &Path) -> PathBuf {
        if let Ok(c) = fs::canonicalize(path) {
            return c;
        }
        let mut suffix = Vec::new();
        let mut cur = path;
        while let Some(parent) = cur.parent() {
            if let Some(name) = cur.file_name() {
                suffix.push(name.to_os_string());
            }
            if let Ok(mut base) = fs::canonicalize(parent) {
                for seg in suffix.into_iter().rev() {
                    base.push(seg);
                }
                return base;
            }
            cur = parent;
        }
        path.to_path_buf()
    }

    fn paths_overlap_linux_or_windows(a_linux: &Path, b_linux: &Path) -> bool {
        let ca = canonicalize_deepest(a_linux);
        let cb = canonicalize_deepest(b_linux);
        if ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca) {
            return true;
        }
        // Also compare normalized lowercase paths in case DrvFs case-insensitivity differs.
        let sa = ca
            .to_string_lossy()
            .trim_end_matches('/')
            .to_ascii_lowercase();
        let sb = cb
            .to_string_lossy()
            .trim_end_matches('/')
            .to_ascii_lowercase();
        sa == sb || sa.starts_with(&format!("{sb}/")) || sb.starts_with(&format!("{sa}/"))
    }

    fn collect_ancestor_dev_inos(path: &Path) -> std::collections::HashSet<(u64, u64)> {
        let mut set = std::collections::HashSet::new();
        let mut cur = path.to_path_buf();
        loop {
            if let Ok(meta) = fs::metadata(&cur) {
                set.insert((meta.dev(), meta.ino()));
            }
            if !cur.pop() {
                break;
            }
        }
        set
    }

    fn deepest_existing_dev_ino_and_tail(path: &Path) -> Option<((u64, u64), Vec<String>)> {
        let mut tail = Vec::new();
        let mut cur = path.to_path_buf();
        loop {
            if let Ok(meta) = fs::metadata(&cur) {
                tail.reverse();
                return Some(((meta.dev(), meta.ino()), tail));
            }
            if let Some(name) = cur.file_name() {
                tail.push(name.to_string_lossy().to_ascii_lowercase());
            }
            if !cur.pop() {
                return None;
            }
        }
    }

    fn tails_overlap_ci(a: &[String], b: &[String]) -> bool {
        let n = a.len().min(b.len());
        a[..n] == b[..n]
    }

    fn check_protected_win_dir_no_overlap(
        protected_label: &str,
        protected_roots: &[&Path],
        canon_ws: &Path,
        pinned_ws_dev_ino: (u64, u64),
        writable_ext_dirs: &[(PathBuf, Option<(u64, u64)>)],
    ) -> Result<(), BerthError> {
        let mut protected_ancestors = HashSet::new();
        let mut protected_self_inodes = HashSet::new();
        for p in protected_roots {
            protected_ancestors.extend(collect_ancestor_dev_inos(p));
            if let Ok(meta) = fs::metadata(p) {
                protected_self_inodes.insert((meta.dev(), meta.ino()));
            }
        }
        let primary = protected_roots[0];

        let check_one = |label: &str,
                         mount_path: &Path,
                         extra_self_dev_ino: Option<(u64, u64)>|
         -> Result<(), BerthError> {
            if protected_roots
                .iter()
                .any(|p| paths_overlap_linux_or_windows(p, mount_path))
            {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing win-bridge: {label} `{}` overlaps {protected_label} `{}`",
                    mount_path.display(),
                    primary.display()
                )));
            }
            let mut mount_self_inodes = Vec::new();
            if let Some(di) = extra_self_dev_ino {
                mount_self_inodes.push(di);
            }
            let cur_meta = fs::metadata(mount_path);
            if let Ok(ref meta) = cur_meta {
                mount_self_inodes.push((meta.dev(), meta.ino()));
            }
            for di in &mount_self_inodes {
                if protected_ancestors.contains(di) {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "refusing win-bridge: {label} `{}` shares filesystem identity (dev/ino) with {protected_label} `{}` or an ancestor (blocks 8.3/case/symlink aliases)",
                        mount_path.display(),
                        primary.display()
                    )));
                }
            }
            let mount_ancestors = collect_ancestor_dev_inos(mount_path);
            if !protected_self_inodes.is_disjoint(&mount_ancestors) {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing win-bridge: {label} `{}` resides inside {protected_label} `{}` (dev/ino match)",
                    mount_path.display(),
                    primary.display()
                )));
            }
            if cur_meta.is_err() {
                if let (Some((m_base_di, m_tail)), Some((c_base_di, c_tail))) = (
                    deepest_existing_dev_ino_and_tail(mount_path),
                    deepest_existing_dev_ino_and_tail(primary),
                ) {
                    if m_base_di == c_base_di && tails_overlap_ci(&m_tail, &c_tail) {
                        return Err(BerthError::StrictIsolationUnavailable(format!(
                            "refusing win-bridge: {label} `{}` overlaps {protected_label} `{}` under shared parent inode",
                            mount_path.display(),
                            primary.display()
                        )));
                    }
                }
            }
            Ok(())
        };

        check_one("workspace", canon_ws, Some(pinned_ws_dev_ino))?;
        for (ext, ext_dev_ino) in writable_ext_dirs {
            check_one("writable `--mount`", ext, *ext_dev_ino)?;
        }
        Ok(())
    }

    fn check_runner_cache_no_overlap(
        cache_root_wsl: &Path,
        cache_dir_wsl: &Path,
        packages_root_wsl: &Path,
        canon_ws: &Path,
        pinned_ws_dev_ino: (u64, u64),
        writable_ext_dirs: &[(PathBuf, Option<(u64, u64)>)],
    ) -> Result<(), BerthError> {
        check_protected_win_dir_no_overlap(
            "Windows runner cache",
            &[cache_root_wsl, cache_dir_wsl],
            canon_ws,
            pinned_ws_dev_ino,
            writable_ext_dirs,
        )?;
        check_protected_win_dir_no_overlap(
            "Windows AppContainer Packages directory",
            &[packages_root_wsl],
            canon_ws,
            pinned_ws_dev_ino,
            writable_ext_dirs,
        )?;
        Ok(())
    }

    fn open_host_bridge_lock_file(state_dir: &Path, name: &str) -> Result<fs::File, BerthError> {
        let wb_dir = state_dir.join("win-bridge");
        crate::sandbox::create_private_dir_all_0700(&wb_dir)
            .map_err(|e| BerthError::Io(e.to_string()))?;
        let lock_path = wb_dir.join(name);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
        Ok(file)
    }

    fn acquire_host_bridge_lock_with_timeout(
        state_dir: &Path,
        name: &str,
        shared: bool,
        shutdown: Option<&AtomicBool>,
        timeout: Option<Duration>,
    ) -> Result<fs::File, BerthError> {
        let file = open_host_bridge_lock_file(state_dir, name)?;
        if shutdown.is_none() && timeout.is_none() {
            if shared {
                file.lock_shared()?;
            } else {
                file.lock()?;
            }
            return Ok(file);
        }
        let deadline = timeout.map(|t| Instant::now() + t);
        loop {
            if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
                return Err(BerthError::Io("bridge is shutting down".into()));
            }
            let res = if shared {
                file.try_lock_shared()
            } else {
                file.try_lock()
            };
            match res {
                Ok(()) => return Ok(file),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Err(BerthError::Io(format!(
                            "timed out acquiring win-bridge lock `{name}`"
                        )));
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(BerthError::from(e)),
            }
        }
    }

    fn acquire_host_bridge_lock_cancellable(
        state_dir: &Path,
        name: &str,
        shared: bool,
        shutdown: Option<&AtomicBool>,
    ) -> Result<fs::File, BerthError> {
        acquire_host_bridge_lock_with_timeout(
            state_dir,
            name,
            shared,
            shutdown,
            Some(Duration::from_secs(15)),
        )
    }

    /// Compiles (serialized via host-only exclusive `flock`) or authenticates the cached x64 C#
    /// AppContainer runner binary against a host-only SHA-256 digest under `<state_dir>`,
    /// rejecting any `(st_dev, st_ino)` or lexical overlap between the Windows runner cache
    /// and writable sandbox mounts (including 8.3 short-name and case aliases on DrvFs)!
    fn ensure_authenticated_runner(
        state_dir: &Path,
        canon_ws: &Path,
        pinned_ws_dev_ino: (u64, u64),
        writable_ext_dirs: &[(PathBuf, Option<(u64, u64)>)],
        shutdown: Option<&AtomicBool>,
    ) -> Result<(PathBuf, String), BerthError> {
        if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
            return Err(BerthError::Io("bridge is shutting down".into()));
        }
        if !Path::new(WIN_CSC_WSL).is_file() {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "Windows .NET Framework compiler `{WIN_CSC_WSL}` not found; cannot build AppContainer launcher (refusing unsandboxed fallback)"
            )));
        }

        let _compile_lock =
            acquire_host_bridge_lock_cancellable(state_dir, "compile.lock", false, shutdown)?;
        let wb_state = state_dir.join("win-bridge");

        let out = run_win_host_cmd_cancellable(
            WIN_CMD_WSL,
            &["/d", "/c", "echo %LOCALAPPDATA%"],
            shutdown,
            Duration::from_secs(20),
        )?;
        if !out.status.success() {
            return Err(BerthError::StrictIsolationUnavailable(
                "failed to resolve Windows %LOCALAPPDATA% for AppContainer runner cache".into(),
            ));
        }
        let local_appdata_win = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if local_appdata_win.is_empty() || local_appdata_win.contains('%') {
            return Err(BerthError::StrictIsolationUnavailable(
                "invalid Windows %LOCALAPPDATA% path".into(),
            ));
        }
        let local_appdata_wsl = wslpath_to_linux(&local_appdata_win)?;
        let cache_root_wsl = local_appdata_wsl.join("berth-winbridge");
        let packages_root_wsl = local_appdata_wsl.join("Packages");
        let cache_bin_wsl = cache_root_wsl.join("bin");
        // Scope the runner cache per canonical `state_dir` so `compile.lock`, `.sha256`, and
        // `berth-ac-runner-<hash>.exe` share one unified ownership scope across `BERTH_STATE_DIR`s!
        let canon_state = canonicalize_deepest(&wb_state);
        let state_digest = Sha256::digest(canon_state.to_string_lossy().as_bytes());
        let mut state_hash16 = String::with_capacity(16);
        for b in &state_digest[..8] {
            state_hash16.push_str(&format!("{b:02x}"));
        }
        let cache_dir_wsl = cache_bin_wsl.join(&state_hash16);

        // P0: Refuse startup if Windows runner cache or AppContainer Packages dir (or any ancestor)
        // overlaps workspace_root or any writable ext_dir by `(st_dev, st_ino)` OR lexical path!
        check_runner_cache_no_overlap(
            &cache_root_wsl,
            &cache_dir_wsl,
            &packages_root_wsl,
            canon_ws,
            pinned_ws_dev_ino,
            writable_ext_dirs,
        )?;

        fs::create_dir_all(&cache_dir_wsl)?;
        for dir in [&cache_root_wsl, &cache_bin_wsl, &cache_dir_wsl] {
            let meta = fs::symlink_metadata(dir)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing symlinked or non-directory Windows runner cache `{}`",
                    dir.display()
                )));
            }
        }
        // Re-verify `(st_dev, st_ino)` overlap now that `cache_dir_wsl` definitely exists.
        check_runner_cache_no_overlap(
            &cache_root_wsl,
            &cache_dir_wsl,
            &packages_root_wsl,
            canon_ws,
            pinned_ws_dev_ino,
            writable_ext_dirs,
        )?;

        let mut hasher = Sha256::new();
        hasher.update(AC_RUNNER_CS.as_bytes());
        let digest = hasher.finalize();
        let mut short_hash = String::with_capacity(16);
        for b in &digest[..8] {
            short_hash.push_str(&format!("{b:02x}"));
        }

        let digest_record_path = wb_state.join(format!("runner-{short_hash}.sha256"));
        let canonical_runner = cache_dir_wsl.join(format!("berth-ac-runner-{short_hash}.exe"));

        if let Ok(expected_hex) = fs::read_to_string(&digest_record_path) {
            let expected = expected_hex.trim();
            if expected.len() == 64 {
                if let Ok(actual) = file_sha256_regular_nofollow(&canonical_runner) {
                    if ct_eq(actual.as_bytes(), expected.as_bytes()) {
                        fs::set_permissions(&canonical_runner, fs::Permissions::from_mode(0o555))
                            .map_err(|e| {
                                BerthError::StrictIsolationUnavailable(format!(
                                    "failed enforcing read-only (0555) permissions on cached runner `{}`: {e}",
                                    canonical_runner.display()
                                ))
                            })?;
                        return Ok((canonical_runner, actual));
                    }
                }
            }
        }

        let nonce = read_urandom_hex(8)?;
        let tmp_cs = cache_dir_wsl.join(format!("runner-{nonce}.cs"));
        let tmp_exe = cache_dir_wsl.join(format!("runner-{nonce}.exe"));
        fs::write(&tmp_cs, AC_RUNNER_CS.as_bytes())?;

        let tmp_cs_win = wslpath_to_windows(&tmp_cs)?;
        let tmp_exe_win = wslpath_to_windows(&tmp_exe)?;
        let out_arg = format!("/out:{tmp_exe_win}");
        let compile = run_win_host_cmd_cancellable(
            WIN_CSC_WSL,
            &[
                "/nologo",
                "/optimize+",
                "/platform:x64",
                "/target:exe",
                &out_arg,
                &tmp_cs_win,
            ],
            shutdown,
            Duration::from_secs(60),
        );
        let _ = fs::remove_file(&tmp_cs);
        let compile_out = match compile {
            Ok(o) => o,
            Err(e) => {
                let _ = fs::remove_file(&tmp_exe);
                return Err(e);
            }
        };
        if !compile_out.status.success() || !tmp_exe.is_file() {
            let _ = fs::remove_file(&tmp_exe);
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "failed to compile x64 Windows AppContainer runner via csc.exe: {} {}",
                String::from_utf8_lossy(&compile_out.stdout).trim(),
                String::from_utf8_lossy(&compile_out.stderr).trim()
            )));
        }

        let final_runner = if !canonical_runner.exists() {
            match fs::rename(&tmp_exe, &canonical_runner) {
                Ok(()) => canonical_runner,
                Err(_) => tmp_exe,
            }
        } else {
            let _ = fs::set_permissions(&canonical_runner, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_file(&canonical_runner);
            match fs::rename(&tmp_exe, &canonical_runner) {
                Ok(()) => canonical_runner,
                Err(_) => tmp_exe,
            }
        };

        fs::set_permissions(&final_runner, fs::Permissions::from_mode(0o555)).map_err(|e| {
            BerthError::StrictIsolationUnavailable(format!(
                "failed enforcing read-only (0555) permissions on compiled runner `{}`: {e}",
                final_runner.display()
            ))
        })?;
        let exe_sha = file_sha256_regular_nofollow(&final_runner)?;
        if final_runner == cache_dir_wsl.join(format!("berth-ac-runner-{short_hash}.exe")) {
            let _ = crate::berth::write_private_file_atomic(
                &digest_record_path,
                format!("{exe_sha}\n").as_bytes(),
            );
        }
        Ok((final_runner, exe_sha))
    }

    fn proc_start_ticks(pid: u32) -> Option<u64> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = stat.rfind(')')?;
        let rest = stat.get(rparen + 2..)?;
        rest.split_whitespace().nth(19)?.parse::<u64>().ok()
    }

    /// Loads `sessions.json` fail-closed: returns `Ok(Vec::new())` ONLY when the file does
    /// not exist (`ErrorKind::NotFound`). Corrupt JSON or I/O errors return `Err(...)` so
    /// tracked sessions are NEVER silently wiped or overwritten!
    pub(super) fn load_session_ledger(
        state_dir: &Path,
    ) -> Result<Vec<SessionLedgerEntry>, BerthError> {
        let path = state_dir.join("win-bridge").join("sessions.json");
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(BerthError::Io(format!(
                    "failed reading win-bridge session ledger `{}`: {e}; refusing to overwrite",
                    path.display()
                )));
            }
        };
        serde_json::from_str::<Vec<SessionLedgerEntry>>(&raw).map_err(|e| {
            BerthError::Io(format!(
                "corrupt win-bridge session ledger `{}`: {e}; refusing to overwrite",
                path.display()
            ))
        })
    }

    fn write_session_ledger(
        state_dir: &Path,
        entries: &[SessionLedgerEntry],
    ) -> Result<(), BerthError> {
        let path = state_dir.join("win-bridge").join("sessions.json");
        let bytes = serde_json::to_vec_pretty(entries)
            .map_err(|e| BerthError::Io(format!("serialize win-bridge ledger: {e}")))?;
        crate::berth::write_private_file_atomic(&path, &bytes)
    }

    fn sweep_dead_sessions(
        state_dir: &Path,
        runner_wsl: &Path,
        runner_sha256: &str,
        shutdown: Option<&AtomicBool>,
    ) -> Result<(), BerthError> {
        let _lock =
            acquire_host_bridge_lock_cancellable(state_dir, "sessions.lock", false, shutdown)?;
        let entries = load_session_ledger(state_dir)?;
        if entries.is_empty() {
            return Ok(());
        }
        let orig_len = entries.len();
        let mut live = Vec::with_capacity(entries.len());
        let mut iter = entries.into_iter();
        while let Some(entry) = iter.next() {
            if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
                live.push(entry);
                live.extend(iter);
                if live.len() != orig_len {
                    let _ = write_session_ledger(state_dir, &live);
                }
                return Err(BerthError::Io("bridge is shutting down".into()));
            }
            let still_alive =
                proc_start_ticks(entry.pid).is_some_and(|ticks| ticks == entry.proc_start_ticks);
            if still_alive {
                live.push(entry);
                continue;
            }
            // Distributed fencing order: delete AppContainer profile (`--cleanup`) FIRST so its
            // HKCU `Mappings\<sid>` key disappears before `--revoke-acl` acquires the per-workspace
            // Named Mutex (preventing any stale surviving `--grant-acl` helper from re-granting!).
            let prof_ok = cleanup_profile_authenticated(
                state_dir,
                runner_wsl,
                runner_sha256,
                &entry.profile_name,
                shutdown,
            )
            .is_ok();
            let acl_ok = if entry.staged_ext4 || entry.ac_sid.is_empty() {
                // Staged ext4 uses the AppContainer's own `AC\Work` (no host ACL grant), or
                // process died before AppContainer SID was recorded / ACL was granted.
                true
            } else if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
                false
            } else if is_valid_win_file_id(&entry.ws_file_id) {
                // If old pathname is NotFound (e.g., workspace renamed or deleted), use OpenFileById
                // to revoke the renamed directory's ACE or confirm true NTFS deletion!
                let path_not_found = match wslpath_to_linux(&entry.win_ws_root) {
                    Ok(p) => matches!(
                        fs::symlink_metadata(&p),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    ),
                    Err(_) => false,
                };
                if path_not_found {
                    revoke_workspace_acl_by_id_authenticated(
                        state_dir,
                        runner_wsl,
                        runner_sha256,
                        &entry.win_ws_root,
                        &entry.ac_sid,
                        &entry.ws_file_id,
                        shutdown,
                    )
                    .unwrap_or(false)
                } else {
                    revoke_workspace_acl_authenticated(
                        state_dir,
                        runner_wsl,
                        runner_sha256,
                        &entry.win_ws_root,
                        &entry.ac_sid,
                        &entry.ws_file_id,
                        shutdown,
                    )
                    .is_ok()
                        || revoke_workspace_acl_by_id_authenticated(
                            state_dir,
                            runner_wsl,
                            runner_sha256,
                            &entry.win_ws_root,
                            &entry.ac_sid,
                            &entry.ws_file_id,
                            shutdown,
                        )
                        .unwrap_or(false)
                }
            } else {
                false
            };
            // Retain ledger entry unless BOTH profile delete AND ACL revoke (or confirmed NTFS absence
            // via OpenFileById) succeeded!
            if !acl_ok || !prof_ok {
                live.push(entry);
            }
            if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
                live.extend(iter);
                if live.len() != orig_len {
                    let _ = write_session_ledger(state_dir, &live);
                }
                return Err(BerthError::Io("bridge is shutting down".into()));
            }
        }
        if live.len() != orig_len {
            write_session_ledger(state_dir, &live)?;
        }
        Ok(())
    }

    pub(super) fn record_session_ledger_entry(
        state_dir: &Path,
        entry: SessionLedgerEntry,
        shutdown: Option<&AtomicBool>,
    ) -> Result<(), BerthError> {
        let _lock =
            acquire_host_bridge_lock_cancellable(state_dir, "sessions.lock", false, shutdown)?;
        let mut entries = load_session_ledger(state_dir)?;
        entries.push(entry);
        write_session_ledger(state_dir, &entries)
    }

    fn update_session_ledger_metadata(
        state_dir: &Path,
        profile_name: &str,
        ac_sid: &str,
        win_ws_root: Option<&str>,
        ws_file_id: Option<&str>,
        shutdown: Option<&AtomicBool>,
    ) -> Result<(), BerthError> {
        let _lock =
            acquire_host_bridge_lock_cancellable(state_dir, "sessions.lock", false, shutdown)?;
        let mut entries = load_session_ledger(state_dir)?;
        for entry in &mut entries {
            if entry.profile_name == profile_name {
                entry.ac_sid = ac_sid.to_string();
                if let Some(ws) = win_ws_root {
                    entry.win_ws_root = ws.to_string();
                }
                if let Some(fid) = ws_file_id {
                    entry.ws_file_id = fid.to_string();
                }
            }
        }
        write_session_ledger(state_dir, &entries)
    }

    fn remove_session_ledger_entry(state_dir: &Path, profile_name: &str) -> Result<(), BerthError> {
        // Use a short 2s bounded lock timeout during teardown/rollback (never stalling
        // indefinitely under lock contention; any contended dead-PID entry is cleanly
        // reaped by `sweep_dead_sessions` on next launch).
        let _lock = acquire_host_bridge_lock_with_timeout(
            state_dir,
            "sessions.lock",
            false,
            None,
            Some(Duration::from_secs(2)),
        )?;
        let mut entries = load_session_ledger(state_dir)?;
        let before = entries.len();
        entries.retain(|e| e.profile_name != profile_name);
        if entries.len() != before {
            write_session_ledger(state_dir, &entries)?;
        }
        Ok(())
    }

    fn collect_linux_net_facts(ips: &mut Vec<String>, macs: &mut Vec<String>) {
        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                if let Ok(addr) = fs::read_to_string(entry.path().join("address")) {
                    let a = addr.trim();
                    if a.len() == 17 && a != "00:00:00:00:00:00" {
                        macs.push(a.to_string());
                    }
                }
            }
        }
        if let Ok(trie) = fs::read_to_string("/proc/net/fib_trie") {
            let lines: Vec<&str> = trie.lines().collect();
            for i in 0..lines.len().saturating_sub(1) {
                if lines[i + 1].contains("/32 host LOCAL") {
                    if let Some(ip) = lines[i].split_whitespace().last() {
                        if ip.parse::<std::net::Ipv4Addr>().is_ok() && !ip.starts_with("127.") {
                            ips.push(ip.to_string());
                        }
                    }
                }
            }
        }
        if let Ok(inet6) = fs::read_to_string("/proc/net/if_inet6") {
            for line in inet6.lines() {
                if let Some(hex) = line.split_whitespace().next() {
                    if hex.len() == 32 {
                        let mut octets = [0u8; 16];
                        let mut ok = true;
                        for idx in 0..16 {
                            if let Ok(b) = u8::from_str_radix(&hex[idx * 2..idx * 2 + 2], 16) {
                                octets[idx] = b;
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            let addr = std::net::Ipv6Addr::from(octets);
                            if !addr.is_loopback() {
                                ips.push(addr.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    fn resolve_and_validate_linux_cwd(
        pinned_ws_fd: &rustix::fd::OwnedFd,
        guest_cwd: &str,
        real_workspace_root: Option<&str>,
    ) -> Result<Vec<String>, PolicyDenial> {
        let rel_segs = validate_guest_cwd_rel_for_workspace(guest_cwd, real_workspace_root)?;
        use rustix::fs::{Mode, OFlags, openat};
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut owned_cur: Option<rustix::fd::OwnedFd> = None;
        for seg in &rel_segs {
            let cur_fd = owned_cur.as_ref().unwrap_or(pinned_ws_fd);
            let next_fd = openat(cur_fd, seg.as_str(), dir_flags, Mode::empty()).map_err(|e| {
                PolicyDenial {
                    category: "path",
                    reason: format!(
                        "cwd component `{seg}` does not exist or is a symlink inside workspace: {e}"
                    ),
                }
            })?;
            owned_cur = Some(next_fd);
        }
        Ok(rel_segs)
    }

    fn read_script_fail_closed_under_fd(
        pinned_ws_fd: &rustix::fd::OwnedFd,
        rel_segs: &[String],
    ) -> Result<Option<Vec<u8>>, PolicyDenial> {
        use rustix::fs::{Mode, OFlags, fstat, openat};
        use rustix::io::Errno;

        let Some((filename, dir_segs)) = rel_segs.split_last() else {
            return Ok(None);
        };
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut owned_cur: Option<rustix::fd::OwnedFd> = None;
        for seg in dir_segs {
            let cur_fd = owned_cur.as_ref().unwrap_or(pinned_ws_fd);
            match openat(cur_fd, seg.as_str(), dir_flags, Mode::empty()) {
                Ok(fd) => owned_cur = Some(fd),
                Err(Errno::NOENT) => return Ok(None),
                Err(e) => {
                    return Err(PolicyDenial {
                        category: "path",
                        reason: format!(
                            "fail-closed script scan: unsafe or symlinked directory `{seg}`: {e}"
                        ),
                    });
                }
            }
        }
        let cur_fd = owned_cur.as_ref().unwrap_or(pinned_ws_fd);
        let file_fd = match openat(
            cur_fd,
            filename.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => {
                return Err(PolicyDenial {
                    category: "path",
                    reason: format!(
                        "fail-closed script scan: refusing symlinked or unreadable script `{filename}`: {e}"
                    ),
                });
            }
        };
        let st = fstat(&file_fd).map_err(|e| PolicyDenial {
            category: "path",
            reason: format!("fail-closed script scan: fstat `{filename}` failed: {e}"),
        })?;
        if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() {
            return Err(PolicyDenial {
                category: "path",
                reason: format!("fail-closed script scan: `{filename}` is not a regular file"),
            });
        }
        if st.st_size < 0 || (st.st_size as u64) > MAX_SCRIPT_SCAN_BYTES {
            return Err(PolicyDenial {
                category: "obfuscation",
                reason: format!(
                    "fail-closed script scan: `{filename}` exceeds {MAX_SCRIPT_SCAN_BYTES} byte inspection cap"
                ),
            });
        }
        let mut raw = Vec::new();
        let file = fs::File::from(file_fd);
        file.take(MAX_SCRIPT_SCAN_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| PolicyDenial {
                category: "path",
                reason: format!("fail-closed script scan: reading `{filename}` failed: {e}"),
            })?;
        if (raw.len() as u64) > MAX_SCRIPT_SCAN_BYTES {
            return Err(PolicyDenial {
                category: "obfuscation",
                reason: format!(
                    "fail-closed script scan: `{filename}` exceeded {MAX_SCRIPT_SCAN_BYTES} byte inspection cap"
                ),
            });
        }
        Ok(Some(raw))
    }

    fn strip_real_ws_prefix_ascii_ci<'a>(path: &'a str, ws_root: &str) -> Option<&'a str> {
        let len = ws_root.len();
        if path.len() > len
            && path.is_char_boundary(len)
            && path[..len].eq_ignore_ascii_case(ws_root)
            && path.as_bytes()[len] == b'/'
        {
            Some(&path[len + 1..])
        } else {
            None
        }
    }

    fn normalize_candidate_script_rel(
        cand: &str,
        cwd_segs: &[String],
        real_workspace_root: Option<&str>,
    ) -> Result<Option<Vec<String>>, PolicyDenial> {
        let cleaned = cand
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\''))
            .replace('\\', "/");
        if cleaned.is_empty() {
            return Ok(None);
        }
        let real_ws_rest = normalize_real_workspace_root(real_workspace_root)
            .and_then(|ws| strip_real_ws_prefix_ascii_ci(&cleaned, ws));
        let mut segs: Vec<String> = if let Some(rest) = real_ws_rest {
            rest.split('/')
                .filter(|x| !x.is_empty())
                .map(ToString::to_string)
                .collect()
        } else if let Some(rest) = cleaned.strip_prefix("/workspace/") {
            rest.split('/')
                .filter(|x| !x.is_empty())
                .map(ToString::to_string)
                .collect()
        } else if !cleaned.starts_with('/') && !cleaned.contains(':') {
            let mut v = cwd_segs.to_vec();
            for s in cleaned.split('/').filter(|x| !x.is_empty()) {
                v.push(s.to_string());
            }
            v
        } else {
            return Ok(None);
        };
        let mut normalized: Vec<String> = Vec::with_capacity(segs.len());
        for s in segs.drain(..) {
            if s == "." {
                continue;
            }
            if s == ".." {
                if normalized.pop().is_none() {
                    return Err(PolicyDenial {
                        category: "path",
                        reason: format!("script path `{cand}` escapes `/workspace`"),
                    });
                }
                continue;
            }
            if is_invalid_windows_segment(&s) {
                return Err(PolicyDenial {
                    category: "path",
                    reason: format!("invalid script path component `{s}` in `{cand}`"),
                });
            }
            normalized.push(s);
        }
        if normalized.is_empty() {
            Ok(None)
        } else {
            Ok(Some(normalized))
        }
    }

    fn sha256_hex_bytes(data: &[u8]) -> String {
        let digest = Sha256::digest(data);
        let mut hex = String::with_capacity(64);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    }

    /// Splits a `cmd /c` command string into segments on unquoted `& | ; \r \n`
    /// (preserving `>&` handle redirections such as `2>&1` / `1>&2` inside the segment).
    fn split_cmd_segments_quote_aware(src: &str) -> Vec<String> {
        let mut segs = Vec::new();
        let mut cur = String::new();
        let mut in_quotes = false;
        let mut prev = '\0';
        for ch in src.chars() {
            if ch == '"' {
                in_quotes = !in_quotes;
                cur.push(ch);
            } else if !in_quotes
                && ((ch == '&' && prev != '>') || matches!(ch, '|' | ';' | '\r' | '\n'))
            {
                if !cur.trim().is_empty() {
                    segs.push(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
            } else {
                cur.push(ch);
            }
            prev = ch;
        }
        if !cur.trim().is_empty() {
            segs.push(cur);
        }
        segs
    }

    /// Tokenizes a `cmd /c` segment respecting double-quoted paths with spaces (`"my script.bat"`),
    /// stripping unquoted grouping parentheses `(` / `)` so `(evil.bat)` and `if 1==1 (evil.bat)`
    /// expose their inner commands, AND skipping redirection operators + target operands!
    fn split_cmd_tokens_quote_aware(seg: &str) -> Vec<String> {
        let chars: Vec<char> = seg.chars().collect();
        let mut words = Vec::new();
        let mut cur = String::new();
        let mut in_quotes = false;
        let mut skip_next_word = false;
        let mut i = 0usize;
        while i < chars.len() {
            let ch = chars[i];
            if ch == '"' {
                in_quotes = !in_quotes;
            } else if !in_quotes && (ch.is_whitespace() || matches!(ch, '(' | ')')) {
                if !cur.is_empty() {
                    if skip_next_word {
                        skip_next_word = false;
                        cur.clear();
                    } else {
                        words.push(std::mem::take(&mut cur));
                    }
                }
            } else if !in_quotes && matches!(ch, '<' | '>') {
                if cur.len() == 1 && cur.as_bytes()[0].is_ascii_digit() {
                    cur.clear();
                } else if !cur.is_empty() {
                    if skip_next_word {
                        cur.clear();
                    } else {
                        words.push(std::mem::take(&mut cur));
                    }
                }
                if ch == '>' && i + 1 < chars.len() && chars[i + 1] == '>' {
                    i += 1;
                }
                if i + 2 < chars.len() && chars[i + 1] == '&' && chars[i + 2].is_ascii_digit() {
                    i += 2;
                    skip_next_word = false;
                } else {
                    skip_next_word = true;
                }
            } else {
                cur.push(ch);
            }
            i += 1;
        }
        if !cur.is_empty() && !skip_next_word {
            words.push(cur);
        }
        words
    }

    fn normalize_cmd_head_leaf(raw: &str) -> String {
        let trimmed = raw
            .trim_matches(|c| matches!(c, '"' | '\'' | '@'))
            .to_ascii_lowercase();
        let leaf = trimmed.rsplit(['\\', '/']).next().unwrap_or(&trimmed);
        leaf.strip_suffix(".exe")
            .or_else(|| leaf.strip_suffix(".com"))
            .unwrap_or(leaf)
            .to_string()
    }

    fn is_cmd_pathext_mutation(tokens: &[String]) -> bool {
        for i in 0..tokens.len() {
            let w = normalize_cmd_head_leaf(&tokens[i]);
            if w == "set" || w == "setx" {
                for tok in &tokens[i + 1..] {
                    let arg = tok
                        .trim_matches(|c| matches!(c, '"' | '\''))
                        .to_ascii_lowercase();
                    if arg.starts_with('/') || arg.starts_with('-') {
                        continue;
                    }
                    if arg == "pathext" || arg.starts_with("pathext=") {
                        return true;
                    }
                    break;
                }
            }
        }
        false
    }

    fn segment_changes_cmd_dir(tokens: &[String]) -> bool {
        for (i, tok) in tokens.iter().enumerate() {
            let w = tok
                .trim_matches(|c| matches!(c, '"' | '\'' | '@'))
                .to_ascii_lowercase();
            if matches!(w.as_str(), "cd" | "chdir" | "pushd") && i + 1 < tokens.len() {
                return true;
            }
            if w == "popd"
                || w.starts_with("cd.")
                || w.starts_with(r"cd\")
                || w.starts_with("cd/")
                || w.starts_with("chdir.")
                || w.starts_with(r"chdir\")
                || w.starts_with("chdir/")
            {
                return true;
            }
            if w.len() == 2 && w.as_bytes()[0].is_ascii_alphabetic() && w.as_bytes()[1] == b':' {
                return true;
            }
        }
        false
    }

    fn is_known_system_var_prefix(tok_lower: &str) -> bool {
        tok_lower.starts_with("%systemroot%")
            || tok_lower.starts_with("%windir%")
            || tok_lower.starts_with("%programfiles%")
            || tok_lower.starts_with("%programfiles(x86)%")
    }

    /// Scans all workspace `.ps1`/`.bat`/`.cmd` scripts (including dotted extensionless
    /// names like `tool.v1` -> `tool.v1.bat`/`tool.v1.cmd`, quoted paths with spaces like
    /// `"my script.bat"`, and caret-deobfuscated `cmd /c` payloads) under the pinned workspace FD,
    /// returning `(win_rel_path_lower, sha256_hex)` pairs for `FILE_SHARE_READ` + SHA-256 pinning
    /// right before `CreateProcessW` on Windows!
    #[cfg(test)]
    pub(super) fn maybe_scan_workspace_script(
        pinned_ws_fd: &rustix::fd::OwnedFd,
        cwd_segs: &[String],
        program: &str,
        args: &[String],
    ) -> Result<Vec<(String, String)>, PolicyDenial> {
        maybe_scan_workspace_script_for_workspace(pinned_ws_fd, cwd_segs, program, args, None)
    }

    pub(super) fn maybe_scan_workspace_script_for_workspace(
        pinned_ws_fd: &rustix::fd::OwnedFd,
        cwd_segs: &[String],
        program: &str,
        args: &[String],
        real_workspace_root: Option<&str>,
    ) -> Result<Vec<(String, String)>, PolicyDenial> {
        let mut candidate_paths: Vec<String> = Vec::new();
        let prog_trimmed = program.trim().trim_matches(|c| matches!(c, '"' | '\''));
        let prog_lower = prog_trimmed.to_ascii_lowercase();
        if prog_lower.ends_with(".ps1")
            || prog_lower.ends_with(".bat")
            || prog_lower.ends_with(".cmd")
        {
            candidate_paths.push(prog_trimmed.to_string());
        } else if !prog_trimmed.is_empty() {
            // Even dotted names like `tool.v1` can resolve via PATHEXT to `tool.v1.bat` / `tool.v1.cmd`!
            candidate_paths.push(format!("{prog_trimmed}.bat"));
            candidate_paths.push(format!("{prog_trimmed}.cmd"));
        }

        let norm_prog = normalize_command_name(program);
        if matches!(norm_prog.as_str(), "powershell" | "pwsh") {
            let mut i = 0usize;
            while i < args.len() {
                if is_ps_command_flag(&args[i]) {
                    break;
                }
                let mut file_target: Option<String> = None;
                if is_ps_file_flag(&args[i]) {
                    if let Some(next) = args.get(i + 1) {
                        file_target = Some(next.clone());
                        i += 1;
                    }
                } else if let Some(flag) = normalize_ps_flag(&args[i]) {
                    if let Some(sep) = flag.find([':', '=']) {
                        let flag_name = &flag[..sep];
                        if !flag_name.is_empty() && "file".starts_with(flag_name) {
                            let raw_t = args[i].trim();
                            if let Some(raw_sep) = raw_t.find([':', '=']) {
                                file_target = Some(raw_t[raw_sep + 1..].to_string());
                            }
                        }
                    }
                }
                if let Some(target) = file_target {
                    let t_clean = target.trim().trim_matches(|c| matches!(c, '"' | '\''));
                    let tl = t_clean.to_ascii_lowercase();
                    if tl.ends_with(".ps1") || tl.ends_with(".bat") || tl.ends_with(".cmd") {
                        candidate_paths.push(t_clean.to_string());
                    } else if !t_clean.is_empty() {
                        candidate_paths.push(format!("{t_clean}.ps1"));
                    }
                    i += 1;
                    continue;
                }
                let trimmed = args[i]
                    .trim()
                    .trim_matches(|c| matches!(c, '"' | '\''))
                    .to_ascii_lowercase();
                if trimmed.ends_with(".ps1")
                    || trimmed.ends_with(".bat")
                    || trimmed.ends_with(".cmd")
                {
                    candidate_paths.push(args[i].clone());
                }
                i += 1;
            }
        }
        if norm_prog == "cmd" {
            // Inspect quote-aware command segments ONLY from `extract_cmd_payloads(args)`
            // (and their caret-deobfuscated views) so separate-arg `cmd.exe /c echo %TEMP%`
            // is NEVER mistaken for a `%TEMP%` command head, while `"my script.bat"`, `p^.bat`,
            // `tool.v1`, `%VAR%.bat`, `!VAR!.cmd`, and `cmd.exe /cprobe.bat` are all caught!
            let mut payload_sources: Vec<String> = Vec::new();
            if let Ok(payloads) = extract_cmd_payloads(args) {
                for p in payloads {
                    let deob = deobfuscate_cmd(&p);
                    payload_sources.push(p);
                    payload_sources.push(deob);
                }
            }
            for src in payload_sources {
                let mut dir_changed = false;
                for seg in split_cmd_segments_quote_aware(&src) {
                    let tokens = split_cmd_tokens_quote_aware(&seg);
                    if tokens.is_empty() {
                        continue;
                    }
                    if is_cmd_pathext_mutation(&tokens) {
                        return Err(PolicyDenial {
                            category: "obfuscation",
                            reason: "mutating `PATHEXT` inside `cmd /c` is blocked".into(),
                        });
                    }
                    let mut cmd_idx = 0usize;
                    if tokens[0]
                        .trim_start_matches('@')
                        .eq_ignore_ascii_case("call")
                        && tokens.len() > 1
                    {
                        cmd_idx = 1;
                    }
                    let first = tokens[cmd_idx].trim_matches(|c| matches!(c, '"' | '\'' | '@'));
                    let fl = first.to_ascii_lowercase();
                    // Fail closed on ambiguous shell variable expansion in batch script targets
                    // (`%VAR%.bat`, `!VAR!.bat`) or dynamic command-head expansion (`%a%`).
                    if (first.contains('%') || first.contains('!'))
                        && !is_known_system_var_prefix(&fl)
                    {
                        return Err(PolicyDenial {
                            category: "obfuscation",
                            reason: format!(
                                "ambiguous shell variable expansion in cmd command target `{first}` is blocked"
                            ),
                        });
                    }
                    if fl.ends_with(".bat") || fl.ends_with(".cmd") {
                        if dir_changed {
                            return Err(PolicyDenial {
                                category: "path",
                                reason: "changing directory (`cd`/`chdir`/`pushd`) before invoking `.bat`/`.cmd` inside `cmd /c` is blocked; pass `--cwd /workspace/<sub>` or invoke the batch file directly via `winexec`".into(),
                            });
                        }
                        candidate_paths.push(first.to_string());
                    } else if !first.is_empty()
                        && !first.starts_with('/')
                        && !first.starts_with('-')
                    {
                        candidate_paths.push(format!("{first}.bat"));
                        candidate_paths.push(format!("{first}.cmd"));
                    }
                    let is_ctrl = matches!(fl.as_str(), "if" | "for");
                    for tok in tokens.iter().skip(cmd_idx + 1) {
                        let t = tok.trim_matches(|c| matches!(c, '"' | '\'' | '@'));
                        let tl = t.to_ascii_lowercase();
                        if tl.ends_with(".bat") || tl.ends_with(".cmd") {
                            if t.contains('%') || t.contains('!') {
                                return Err(PolicyDenial {
                                    category: "obfuscation",
                                    reason: format!(
                                        "ambiguous shell variable expansion in batch script target `{t}` is blocked"
                                    ),
                                });
                            }
                            if dir_changed {
                                return Err(PolicyDenial {
                                    category: "path",
                                    reason: "changing directory (`cd`/`chdir`/`pushd`) before invoking `.bat`/`.cmd` inside `cmd /c` is blocked; pass `--cwd /workspace/<sub>` or invoke the batch file directly via `winexec`".into(),
                                });
                            }
                            candidate_paths.push(t.to_string());
                        } else if is_ctrl
                            && !t.is_empty()
                            && !t.starts_with('/')
                            && !t.starts_with('-')
                            && !t.contains('=')
                            && !t.contains('%')
                            && !t.contains('!')
                        {
                            candidate_paths.push(format!("{t}.bat"));
                            candidate_paths.push(format!("{t}.cmd"));
                        }
                    }
                    if segment_changes_cmd_dir(&tokens) {
                        dir_changed = true;
                    }
                }
            }
            // Belt-and-suspenders for raw `.bat`/`.cmd` args outside `/c` (without treating non-head args as heads).
            for a in args {
                for view in [a.as_str(), deobfuscate_cmd(a).as_str()] {
                    let t = view.trim().trim_matches(|c| matches!(c, '"' | '\''));
                    let tl = t.to_ascii_lowercase();
                    if tl.ends_with(".bat") || tl.ends_with(".cmd") {
                        if t.contains('%') || t.contains('!') {
                            return Err(PolicyDenial {
                                category: "obfuscation",
                                reason: format!(
                                    "ambiguous shell variable expansion in batch script target `{t}` is blocked"
                                ),
                            });
                        }
                        candidate_paths.push(t.to_string());
                    }
                }
            }
        }

        let mut approved = BTreeMap::<String, String>::new();
        for cand in candidate_paths {
            let ext = Path::new(cand.trim_matches(|c| matches!(c, '"' | '\'')))
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "ps1" | "bat" | "cmd") {
                continue;
            }
            let Some(rel_segs) =
                normalize_candidate_script_rel(&cand, cwd_segs, real_workspace_root)?
            else {
                continue;
            };
            if let Some(bytes) = read_script_fail_closed_under_fd(pinned_ws_fd, &rel_segs)? {
                let text = decode_script_bytes_fail_closed(&bytes, &cand)?;
                inspect_script_content_for_workspace(&text, &ext, real_workspace_root)?;
                let win_rel_lower = rel_segs.join("\\").to_ascii_lowercase();
                approved.insert(win_rel_lower, sha256_hex_bytes(&bytes));
            }
        }
        Ok(approved.into_iter().collect())
    }

    // -----------------------------------------------------------------------
    // StagedExt4 Safe O_NOFOLLOW Incremental Bidirectional Sync Engine
    // -----------------------------------------------------------------------

    fn now_unix_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn is_always_blocked_staged_segment(seg: &str) -> bool {
        seg.eq_ignore_ascii_case(".git")
            || seg.starts_with(STAGED_TEMP_PREFIX)
            || SENSITIVE_DOT_SEGMENTS
                .iter()
                .any(|s| seg.eq_ignore_ascii_case(s))
            || is_invalid_windows_segment(seg)
    }

    /// NTFS `$UpCase` collation is strictly a 1:1 Unicode code-unit mapping:
    /// characters whose uppercase mapping yields a single char fold to that char
    /// (e.g. `ä` -> `Ä`, Greek `σ` U+03C3 & final sigma `ς` U+03C2 -> `Σ`), whereas
    /// multi-char expansions like `ß` -> `"SS"` remain 1:1 (`ß`) so `ß.txt` and
    /// `SS.txt` do NOT falsely collide!
    fn ntfs_fold_key(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            let mut up = ch.to_uppercase();
            match (up.next(), up.next()) {
                (Some(single), None) => out.push(single),
                _ => out.push(ch),
            }
        }
        out
    }

    fn is_under_exact_prefix(rel: &str, prefixes: &HashSet<String>) -> bool {
        if prefixes.contains(rel) {
            return true;
        }
        for (idx, b) in rel.bytes().enumerate() {
            if b == b'/' && prefixes.contains(&rel[..idx]) {
                return true;
            }
        }
        false
    }

    fn is_default_excluded_staged_dir(seg: &str) -> bool {
        let low = seg.to_lowercase();
        STAGED_EXCLUDED_DIRS.contains(&low.as_str())
    }

    fn is_under_skipped_set(rel_fold: &str, skipped_fold: &HashSet<String>) -> bool {
        if skipped_fold.contains(rel_fold) {
            return true;
        }
        for (idx, b) in rel_fold.bytes().enumerate() {
            if b == b'/' && skipped_fold.contains(&rel_fold[..idx]) {
                return true;
            }
        }
        false
    }

    fn prefix_overlaps_included(rel_segs: &[String], included_prefixes: &[Vec<String>]) -> bool {
        included_prefixes.iter().any(|pref| {
            let n = rel_segs.len().min(pref.len());
            n > 0
                && rel_segs[..n]
                    .iter()
                    .zip(pref[..n].iter())
                    .all(|(a, b)| ntfs_fold_key(a) == ntfs_fold_key(b))
        })
    }

    /// Extracts `(included_prefixes, referenced_paths)` from a `winexec` request:
    /// - `included_prefixes`: `/workspace/...`, `cwd`, and tokens under default-excluded dirs
    ///   (`target/`, `dist/`, `node_modules/`, etc.) used symmetrically for dynamic inclusion
    ///   in BOTH `sync_staged_in` and `sync_staged_back`.
    /// - `referenced_paths`: superset including bare relative `program` (plus `.bat`/`.cmd`/`.exe`)
    ///   and relative arg tokens, checked against `colliding_lower` and `too_long_lower` so
    ///   ambiguous case-colliding targets fail closed even when invoked as bare names.
    #[cfg(test)]
    pub(super) fn extract_workspace_references(
        cwd_segs: &[String],
        program: &str,
        args: &[String],
    ) -> (Vec<Vec<String>>, Vec<Vec<String>>) {
        extract_workspace_references_for_workspace(cwd_segs, program, args, None)
    }

    pub(super) fn extract_workspace_references_for_workspace(
        cwd_segs: &[String],
        program: &str,
        args: &[String],
        real_workspace_root: Option<&str>,
    ) -> (Vec<Vec<String>>, Vec<Vec<String>>) {
        static WS_REF_RE: OnceLock<Regex> = OnceLock::new();
        let ws_re =
            WS_REF_RE.get_or_init(|| Regex::new(r#"/workspace(?:/[^\s'"`;&|()<>]*)?"#).unwrap());
        let real_ws = normalize_real_workspace_root(real_workspace_root);
        let real_ws_re = real_ws.and_then(|ws| {
            Regex::new(&format!(r#"{}(?:/[^\s'"`;&|()<>]*)?"#, regex::escape(ws))).ok()
        });

        let mut included_prefixes: Vec<Vec<String>> = Vec::new();
        let mut referenced_paths: Vec<Vec<String>> = Vec::new();
        if !cwd_segs.is_empty() {
            included_prefixes.push(cwd_segs.to_vec());
            referenced_paths.push(cwd_segs.to_vec());
        }

        let normalize_rel = |raw: &str, base: &[String]| -> Option<Vec<String>> {
            let mut segs = base.to_vec();
            for s in raw.replace('\\', "/").split('/') {
                if s.is_empty() || s == "." {
                    continue;
                }
                if s == ".." {
                    segs.pop()?;
                    continue;
                }
                segs.push(s.to_string());
            }
            (!segs.is_empty()).then_some(segs)
        };

        let prog_clean = program
            .trim()
            .trim_matches(|c| matches!(c, '"' | '\'' | '@'))
            .replace('\\', "/");
        if !prog_clean.is_empty() && !prog_clean.starts_with('/') && !prog_clean.contains(':') {
            if let Some(segs) = normalize_rel(&prog_clean, cwd_segs) {
                if segs.iter().any(|s| is_default_excluded_staged_dir(s)) {
                    included_prefixes.push(segs.clone());
                }
                referenced_paths.push(segs);
            }
            let pl = prog_clean.to_lowercase();
            if !pl.ends_with(".bat") && !pl.ends_with(".cmd") && !pl.ends_with(".exe") {
                for ext in [".bat", ".cmd", ".exe"] {
                    if let Some(segs) = normalize_rel(&format!("{prog_clean}{ext}"), cwd_segs) {
                        referenced_paths.push(segs);
                    }
                }
            }
        }

        for text in std::iter::once(program).chain(args.iter().map(String::as_str)) {
            if let (Some(ws_root), Some(re)) = (real_ws, real_ws_re.as_ref()) {
                for m in re.find_iter(text) {
                    if m.start() > 0 {
                        let prev = text.as_bytes()[m.start() - 1];
                        if prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'-' | b'.' | b'/')
                        {
                            continue;
                        }
                    }
                    if m.end() < text.len() {
                        let next = text.as_bytes()[m.end()];
                        if next.is_ascii_alphanumeric() || matches!(next, b'_' | b'-' | b'.') {
                            continue;
                        }
                    }
                    let rel = m.as_str().strip_prefix(ws_root).unwrap_or("");
                    if let Some(segs) = normalize_rel(rel, &[]) {
                        included_prefixes.push(segs.clone());
                        referenced_paths.push(segs);
                    }
                }
            }
            for m in ws_re.find_iter(text) {
                let rel = m.as_str().strip_prefix("/workspace").unwrap_or("");
                if let Some(segs) = normalize_rel(rel, &[]) {
                    included_prefixes.push(segs.clone());
                    referenced_paths.push(segs);
                }
            }
            for tok in text.split(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\'' | ';' | '&' | '|' | '(' | ')' | '=' | '<' | '>' | ','
                    )
            }) {
                let cleaned = tok
                    .trim()
                    .trim_matches(|c| matches!(c, '"' | '\'' | '@'))
                    .replace('\\', "/");
                if cleaned.is_empty()
                    || cleaned.starts_with('/')
                    || cleaned.starts_with('-')
                    || cleaned.contains(':')
                {
                    continue;
                }
                if let Some(segs) = normalize_rel(&cleaned, cwd_segs) {
                    if segs.iter().any(|s| is_default_excluded_staged_dir(s)) {
                        included_prefixes.push(segs.clone());
                    }
                    referenced_paths.push(segs);
                }
            }
        }
        (included_prefixes, referenced_paths)
    }

    fn read_dir_names_sorted_inner(
        dir_fd: &rustix::fd::OwnedFd,
        reject_non_utf8: bool,
    ) -> Result<Option<Vec<String>>, BerthError> {
        use rustix::fs::{Mode, OFlags, RawDir, openat};
        use rustix::io::Errno;

        let dup_fd = openat(
            dir_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| BerthError::Io(format!("dup directory fd for RawDir: {e}")))?;

        let mut names = Vec::new();
        let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
        'read: loop {
            'resize: {
                let mut iter = RawDir::new(&dup_fd, buf.spare_capacity_mut());
                while let Some(res) = iter.next() {
                    let entry = match res {
                        Ok(e) => e,
                        Err(Errno::INVAL) => break 'resize,
                        Err(e) => {
                            return Err(BerthError::Io(format!("read directory entries: {e}")));
                        }
                    };
                    let raw_bytes = entry.file_name().to_bytes();
                    if raw_bytes == b"." || raw_bytes == b".." {
                        continue;
                    }
                    match std::str::from_utf8(raw_bytes) {
                        Ok(s) => names.push(s.to_string()),
                        Err(_) if reject_non_utf8 => return Ok(None),
                        Err(_) => {}
                    }
                }
                break 'read;
            }
            let next_cap = buf.capacity().saturating_mul(2).min(512 * 1024);
            if next_cap <= buf.capacity() {
                return Err(BerthError::Io(
                    "directory entry exceeds buffer limit".into(),
                ));
            }
            buf.reserve(next_cap - buf.capacity());
        }
        names.sort();
        Ok(Some(names))
    }

    fn read_dir_names_sorted_fd(dir_fd: &rustix::fd::OwnedFd) -> Result<Vec<String>, BerthError> {
        Ok(read_dir_names_sorted_inner(dir_fd, false)?.unwrap_or_default())
    }

    fn sha256_file_capped(
        file: &mut fs::File,
        max_bytes: u64,
        label: &str,
    ) -> Result<([u8; 32], u64), BerthError> {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| BerthError::Io(format!("seek `{label}`: {e}")))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut total = 0u64;
        let mut reader = file.take(max_bytes.saturating_add(1));
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| BerthError::Io(format!("read `{label}`: {e}")))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "staged file `{label}` exceeds {max_bytes}-byte cap"
                )));
            }
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok((out, total))
    }

    fn ensure_dir_nofollow_at(
        parent_fd: &rustix::fd::OwnedFd,
        seg: &str,
        mode: rustix::fs::Mode,
    ) -> Result<rustix::fd::OwnedFd, BerthError> {
        use rustix::fs::{Mode, OFlags, mkdirat, openat};
        use rustix::io::Errno;

        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match openat(parent_fd, seg, dir_flags, Mode::empty()) {
            Ok(fd) => Ok(fd),
            Err(Errno::NOENT) => {
                match mkdirat(parent_fd, seg, mode) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => {
                        return Err(BerthError::Io(format!(
                            "mkdirat `{seg}` during staged sync: {e}"
                        )));
                    }
                }
                openat(parent_fd, seg, dir_flags, Mode::empty()).map_err(|e| {
                    BerthError::StrictIsolationUnavailable(format!(
                        "refusing symlink or non-directory `{seg}` during staged sync: {e}"
                    ))
                })
            }
            Err(e) => Err(BerthError::StrictIsolationUnavailable(format!(
                "refusing symlink or non-directory `{seg}` during staged sync: {e}"
            ))),
        }
    }

    fn make_writable_and_unlink_regular_at(
        dir_fd: &rustix::fd::OwnedFd,
        name: &str,
    ) -> Result<(), BerthError> {
        use rustix::fs::{AtFlags, Mode, OFlags, fchmod, openat, statat, unlinkat};
        use rustix::io::Errno;

        match statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "refusing to unlink non-regular entry `{name}`"
                    )));
                }
            }
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => return Err(BerthError::Io(format!("statat `{name}`: {e}"))),
        }
        match unlinkat(dir_fd, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(Errno::ACCESS | Errno::PERM) => {
                if let Ok(fd) = openat(
                    dir_fd,
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    let _ = fchmod(&fd, Mode::from_raw_mode(0o600));
                }
                match unlinkat(dir_fd, name, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => Ok(()),
                    Err(e) => Err(BerthError::Io(format!("unlinkat `{name}`: {e}"))),
                }
            }
            Err(e) => Err(BerthError::Io(format!("unlinkat `{name}`: {e}"))),
        }
    }

    fn remove_ac_dir_tree_nofollow(
        parent_fd: &rustix::fd::OwnedFd,
        name: &str,
        depth: usize,
    ) -> Result<(), BerthError> {
        use rustix::fs::{AtFlags, Mode, OFlags, fchmod, openat, statat, unlinkat};
        use rustix::io::Errno;

        if depth > MAX_STAGED_DEPTH {
            return Err(BerthError::StrictIsolationUnavailable(
                "exceeded max depth removing stale staged directory".into(),
            ));
        }
        let dir_fd = match openat(
            parent_fd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(()),
            Err(e) => {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing symlinked/non-directory staged entry `{name}`: {e}"
                )));
            }
        };
        let _ = fchmod(&dir_fd, Mode::from_raw_mode(0o700));
        for child in read_dir_names_sorted_fd(&dir_fd)? {
            match statat(&dir_fd, child.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
                    if ft.is_symlink() {
                        return Err(BerthError::StrictIsolationUnavailable(format!(
                            "refusing symlink `{child}` inside staged AC\\Work"
                        )));
                    } else if ft.is_dir() {
                        remove_ac_dir_tree_nofollow(&dir_fd, &child, depth + 1)?;
                    } else {
                        make_writable_and_unlink_regular_at(&dir_fd, &child)?;
                    }
                }
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(BerthError::Io(format!("statat `{child}`: {e}"))),
            }
        }
        drop(dir_fd);
        match unlinkat(parent_fd, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(BerthError::Io(format!("rmdir `{name}`: {e}"))),
        }
    }

    fn verify_staged_ac_work_identity(staged: &StagedSyncState) -> Result<(), BerthError> {
        let fd_st = rustix::fs::fstat(&staged.ac_work_fd).map_err(|e| {
            BerthError::StrictIsolationUnavailable(format!("fstat staged AC\\Work fd failed: {e}"))
        })?;
        if (fd_st.st_dev, fd_st.st_ino) != staged.ac_work_dev_ino {
            return Err(BerthError::StrictIsolationUnavailable(
                "staged AC\\Work descriptor dev/ino diverged from pinned session directory; failing closed"
                    .into(),
            ));
        }
        let path_meta = fs::symlink_metadata(&staged.ac_work_wsl).map_err(|e| {
            BerthError::StrictIsolationUnavailable(format!(
                "staged AC\\Work path disappeared or inaccessible: {e}"
            ))
        })?;
        if path_meta.file_type().is_symlink() || !path_meta.is_dir() {
            return Err(BerthError::StrictIsolationUnavailable(
                "staged AC\\Work path was replaced by symlink or non-directory; failing closed"
                    .into(),
            ));
        }
        if (path_meta.dev(), path_meta.ino()) != staged.ac_work_dev_ino {
            return Err(BerthError::StrictIsolationUnavailable(
                "staged AC\\Work path dev/ino diverged from pinned session directory (rename-swap detected); failing closed"
                    .into(),
            ));
        }
        Ok(())
    }

    fn try_two_step_case_rename_at(
        dir_fd: &rustix::fd::OwnedFd,
        old_leaf: &str,
        new_leaf: &str,
        expect_dir: bool,
        force_same_leaf: bool,
    ) -> Result<(), BerthError> {
        use rustix::fs::{AtFlags, renameat, statat};
        use rustix::io::Errno;

        if !force_same_leaf && old_leaf == new_leaf {
            return Ok(());
        }
        match statat(dir_fd, old_leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
                if ft.is_symlink() {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "refusing symlink `{old_leaf}` in staged AC\\Work"
                    )));
                }
                if expect_dir != ft.is_dir() || (!expect_dir && !ft.is_file()) {
                    return Ok(());
                }
            }
            Err(Errno::NOENT) => return Ok(()),
            Err(_) => return Ok(()),
        }
        let tmp_name = format!("{STAGED_TEMP_PREFIX}{}", read_urandom_hex(8)?);
        if renameat(dir_fd, old_leaf, dir_fd, tmp_name.as_str()).is_ok()
            && renameat(dir_fd, tmp_name.as_str(), dir_fd, new_leaf).is_err()
        {
            let _ = renameat(dir_fd, tmp_name.as_str(), dir_fd, old_leaf);
        }
        Ok(())
    }

    fn prune_untracked_ac_entries_nofollow(
        ac_dir_fd: &rustix::fd::OwnedFd,
        prefix_lower: &str,
        new_lower_files: &HashSet<String>,
        new_lower_dirs: &HashSet<String>,
        depth: usize,
    ) -> Result<(), BerthError> {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, statat};
        use rustix::io::Errno;

        if depth > MAX_STAGED_DEPTH {
            return Err(BerthError::StrictIsolationUnavailable(
                "exceeded max depth pruning staged AC\\Work".into(),
            ));
        }
        for name in read_dir_names_sorted_fd(ac_dir_fd)? {
            let name_fold = ntfs_fold_key(&name);
            let rel_fold = if prefix_lower.is_empty() {
                name_fold
            } else {
                format!("{prefix_lower}/{name_fold}")
            };
            let st = match statat(ac_dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(s) => s,
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(BerthError::Io(format!("statat `{name}` in AC\\Work: {e}"))),
            };
            let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
            if ft.is_symlink() {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing symlink `{name}` inside staged AC\\Work"
                )));
            }
            if ft.is_dir() {
                if !new_lower_dirs.contains(&rel_fold) {
                    remove_ac_dir_tree_nofollow(ac_dir_fd, &name, depth)?;
                } else {
                    let sub_fd = openat(
                        ac_dir_fd,
                        name.as_str(),
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        BerthError::StrictIsolationUnavailable(format!(
                            "refusing symlinked/non-directory `{name}` in staged AC\\Work: {e}"
                        ))
                    })?;
                    prune_untracked_ac_entries_nofollow(
                        &sub_fd,
                        &rel_fold,
                        new_lower_files,
                        new_lower_dirs,
                        depth + 1,
                    )?;
                }
            } else if ft.is_file() {
                if !new_lower_files.contains(&rel_fold) {
                    make_writable_and_unlink_regular_at(ac_dir_fd, &name)?;
                }
            } else {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing non-regular entry `{name}` inside staged AC\\Work"
                )));
            }
        }
        Ok(())
    }

    fn linux_file_matches_pre_exec(
        dir_fd: &rustix::fd::OwnedFd,
        leaf: &str,
        expected: &LinuxFileStamp,
        max_single_bytes: u64,
        label: &str,
    ) -> Result<bool, BerthError> {
        use rustix::fs::{AtFlags, Mode, OFlags, fstat, openat, statat};
        use rustix::io::Errno;

        let st = match statat(dir_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s) => s,
            Err(Errno::NOENT) => return Ok(false),
            Err(e) => return Err(BerthError::Io(format!("statat Linux `{label}`: {e}"))),
        };
        if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "refusing non-regular Linux entry `{label}` during staged sync-back"
            )));
        }
        if st.st_dev != expected.dev
            || st.st_ino != expected.ino
            || (st.st_size.max(0) as u64) != expected.len
            || st.st_mtime as i64 != expected.mtime_sec
            || st.st_mtime_nsec as i64 != expected.mtime_nsec
        {
            return Ok(false);
        }
        if expected.len <= STAGED_ALWAYS_HASH_UP_TO_BYTES {
            let fd = match openat(
                dir_fd,
                leaf,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(f) => f,
                Err(Errno::NOENT) => return Ok(false),
                Err(e) => {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "refusing symlinked/unreadable Linux `{label}` during staged sync-back: {e}"
                    )));
                }
            };
            let fst = fstat(&fd).map_err(|e| BerthError::Io(format!("fstat `{label}`: {e}")))?;
            if !rustix::fs::FileType::from_raw_mode(fst.st_mode).is_file() {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing non-regular Linux entry `{label}` during staged sync-back"
                )));
            }
            if fst.st_dev != expected.dev || fst.st_ino != expected.ino {
                return Ok(false);
            }
            let mut f = fs::File::from(fd);
            let (cur_sha, actual_len) = sha256_file_capped(&mut f, max_single_bytes, label)?;
            return Ok(actual_len == expected.len && cur_sha == expected.sha256);
        }
        Ok(true)
    }

    #[derive(Clone, Copy)]
    enum AtomicPublishGuard<'a> {
        /// Unconditional overwrite (used when mirroring into `AC\Work` on `sync_staged_in`).
        Overwrite,
        /// Brand-new Linux file: kernel-atomic `RENAME_NOREPLACE` (returns `Conflict` on `EEXIST`).
        NoReplace,
        /// Existing pre-exec Linux file: verify `(dev, ino, len, mtime_sec, mtime_nsec)` before
        /// and after kernel-atomic `RENAME_EXCHANGE`.
        ExpectUnchanged(&'a LinuxFileStamp),
    }

    enum AtomicCopyResult {
        Published([u8; 32], u64, rustix::fs::Stat),
        Conflict,
    }

    /// Creates a brand-new regular file inside `AC\Work` strictly via `O_CREAT | O_EXCL | O_NOFOLLOW`.
    /// Returns `Ok(None)` when the kernel/NTFS reports `EEXIST` (live NTFS `$UpCase` alias or
    /// concurrent appearance) WITHOUT touching or truncating the existing entry!
    pub(super) fn create_new_staged_file_excl_at(
        src_file: &mut fs::File,
        dst_dir_fd: &rustix::fd::OwnedFd,
        dst_name: &str,
        final_mode: rustix::fs::Mode,
        max_single_bytes: u64,
        max_remaining_total: u64,
        label: &str,
    ) -> Result<Option<([u8; 32], u64, rustix::fs::Stat)>, BerthError> {
        use rustix::fs::{AtFlags, OFlags, openat, statat, unlinkat};
        use rustix::io::Errno;

        let cap = max_single_bytes.min(max_remaining_total);
        src_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| BerthError::Io(format!("seek `{label}`: {e}")))?;

        let dst_fd = match openat(
            dst_dir_fd,
            dst_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            final_mode,
        ) {
            Ok(fd) => fd,
            Err(Errno::EXIST) => return Ok(None),
            Err(e) => {
                return Err(BerthError::Io(format!(
                    "create_new staged file `{label}`: {e}"
                )));
            }
        };

        let mut dst_file = fs::File::from(dst_fd);
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut copied = 0u64;
        let copy_res: Result<(), BerthError> = (|| {
            let mut reader = src_file.take(cap.saturating_add(1));
            loop {
                let n = reader
                    .read(&mut buf)
                    .map_err(|e| BerthError::Io(format!("read `{label}`: {e}")))?;
                if n == 0 {
                    break;
                }
                copied = copied.saturating_add(n as u64);
                if copied > max_single_bytes {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "staged file `{label}` exceeds {max_single_bytes}-byte single-file cap"
                    )));
                }
                if copied > max_remaining_total {
                    return Err(BerthError::StrictIsolationUnavailable(
                        "staged workspace sync exceeded total byte cap".into(),
                    ));
                }
                hasher.update(&buf[..n]);
                dst_file
                    .write_all(&buf[..n])
                    .map_err(|e| BerthError::Io(format!("write staged file `{label}`: {e}")))?;
            }
            dst_file
                .flush()
                .map_err(|e| BerthError::Io(format!("flush staged file `{label}`: {e}")))?;
            Ok(())
        })();

        drop(dst_file);
        if let Err(err) = copy_res {
            let _ = unlinkat(dst_dir_fd, dst_name, AtFlags::empty());
            return Err(err);
        }

        let win_st = match statat(dst_dir_fd, dst_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(e) => {
                let _ = unlinkat(dst_dir_fd, dst_name, AtFlags::empty());
                return Err(BerthError::Io(format!(
                    "post-create stat staged file `{label}`: {e}"
                )));
            }
        };
        let digest = hasher.finalize();
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&digest);
        Ok(Some((sha, copied, win_st)))
    }

    fn stage_temp_file_at(
        src_file: &mut fs::File,
        dst_dir_fd: &rustix::fd::OwnedFd,
        final_mode: rustix::fs::Mode,
        max_single_bytes: u64,
        max_remaining_total: u64,
        do_fsync: bool,
        is_drvfs_dst: bool,
        label: &str,
    ) -> Result<(String, [u8; 32], u64, rustix::fs::Stat), BerthError> {
        use rustix::fs::{AtFlags, Mode, OFlags, fchmod, fsync, openat, statat, unlinkat};

        let cap = max_single_bytes.min(max_remaining_total);
        src_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| BerthError::Io(format!("seek `{label}`: {e}")))?;

        let tmp_name = format!("{STAGED_TEMP_PREFIX}{}", read_urandom_hex(8)?);
        let create_mode = if is_drvfs_dst {
            final_mode
        } else {
            Mode::from_raw_mode(0o600)
        };
        let tmp_fd = openat(
            dst_dir_fd,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            create_mode,
        )
        .map_err(|e| BerthError::Io(format!("create staged temp `{tmp_name}`: {e}")))?;

        let mut tmp_file = fs::File::from(tmp_fd);
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut copied = 0u64;
        let copy_res: Result<(), BerthError> = (|| {
            let mut reader = src_file.take(cap.saturating_add(1));
            loop {
                let n = reader
                    .read(&mut buf)
                    .map_err(|e| BerthError::Io(format!("read `{label}`: {e}")))?;
                if n == 0 {
                    break;
                }
                copied = copied.saturating_add(n as u64);
                if copied > max_single_bytes {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "staged file `{label}` exceeds {max_single_bytes}-byte single-file cap"
                    )));
                }
                if copied > max_remaining_total {
                    return Err(BerthError::StrictIsolationUnavailable(
                        "staged workspace sync exceeded total byte cap".into(),
                    ));
                }
                hasher.update(&buf[..n]);
                tmp_file
                    .write_all(&buf[..n])
                    .map_err(|e| BerthError::Io(format!("write staged temp for `{label}`: {e}")))?;
            }
            tmp_file
                .flush()
                .map_err(|e| BerthError::Io(format!("flush staged temp for `{label}`: {e}")))?;
            if !is_drvfs_dst {
                let _ = fchmod(&tmp_file, final_mode);
            }
            if do_fsync {
                fsync(&tmp_file)
                    .map_err(|e| BerthError::Io(format!("fsync staged temp for `{label}`: {e}")))?;
            }
            Ok(())
        })();

        drop(tmp_file);
        if let Err(err) = copy_res {
            let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(err);
        }

        let staged_st = match statat(dst_dir_fd, tmp_name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(e) => {
                let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                return Err(BerthError::Io(format!("stat staged temp `{label}`: {e}")));
            }
        };
        let digest = hasher.finalize();
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&digest);
        Ok((tmp_name, sha, copied, staged_st))
    }

    fn copy_file_atomic_at(
        src_file: &mut fs::File,
        dst_dir_fd: &rustix::fd::OwnedFd,
        dst_name: &str,
        final_mode: rustix::fs::Mode,
        max_single_bytes: u64,
        max_remaining_total: u64,
        do_fsync: bool,
        is_drvfs_dst: bool,
        publish_guard: AtomicPublishGuard<'_>,
        label: &str,
    ) -> Result<AtomicCopyResult, BerthError> {
        use rustix::fs::{AtFlags, RenameFlags, renameat, renameat_with, statat, unlinkat};
        use rustix::io::Errno;

        match statat(dst_dir_fd, dst_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
                if !ft.is_file() {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "refusing to overwrite non-regular entry `{label}` during staged sync"
                    )));
                }
                if matches!(publish_guard, AtomicPublishGuard::NoReplace) {
                    return Ok(AtomicCopyResult::Conflict);
                }
            }
            Err(Errno::NOENT) => {
                if matches!(publish_guard, AtomicPublishGuard::ExpectUnchanged(_)) {
                    return Ok(AtomicCopyResult::Conflict);
                }
            }
            Err(e) => return Err(BerthError::Io(format!("statat `{label}`: {e}"))),
        }

        let (tmp_name, sha, copied, staged_st) = stage_temp_file_at(
            src_file,
            dst_dir_fd,
            final_mode,
            max_single_bytes,
            max_remaining_total,
            do_fsync,
            is_drvfs_dst,
            label,
        )?;

        match publish_guard {
            AtomicPublishGuard::NoReplace => {
                // Kernel-atomic RENAME_NOREPLACE: zero race window against concurrent Linux file creation!
                match renameat_with(
                    dst_dir_fd,
                    tmp_name.as_str(),
                    dst_dir_fd,
                    dst_name,
                    RenameFlags::NOREPLACE,
                ) {
                    Ok(()) => {}
                    Err(Errno::EXIST) => {
                        let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                        if let Ok(st) = statat(dst_dir_fd, dst_name, AtFlags::SYMLINK_NOFOLLOW) {
                            if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() {
                                return Err(BerthError::StrictIsolationUnavailable(format!(
                                    "refusing to replace non-regular entry `{label}` during staged sync"
                                )));
                            }
                        }
                        return Ok(AtomicCopyResult::Conflict);
                    }
                    Err(e) => {
                        let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                        return Err(BerthError::Io(format!(
                            "renameat2(NOREPLACE) `{label}`: {e}"
                        )));
                    }
                }
            }
            AtomicPublishGuard::ExpectUnchanged(expected) => {
                // Pre-check destination `(dev, ino, len, mtime)` before swap, then atomically swap
                // via `RENAME_EXCHANGE` and post-verify the swapped-out live inode (eliminating
                // both statat->renameat TOCTOU and same-size/same-mtime rename replacement!).
                match statat(dst_dir_fd, dst_name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => {
                        if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() {
                            let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                            return Err(BerthError::StrictIsolationUnavailable(format!(
                                "refusing to replace non-regular entry `{label}` during staged sync"
                            )));
                        }
                        if st.st_dev != expected.dev
                            || st.st_ino != expected.ino
                            || (st.st_size.max(0) as u64) != expected.len
                            || st.st_mtime as i64 != expected.mtime_sec
                            || st.st_mtime_nsec as i64 != expected.mtime_nsec
                        {
                            let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                            return Ok(AtomicCopyResult::Conflict);
                        }
                    }
                    Err(Errno::NOENT) => {
                        let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                        return Ok(AtomicCopyResult::Conflict);
                    }
                    Err(e) => {
                        let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                        return Err(BerthError::Io(format!("re-stat `{label}`: {e}")));
                    }
                };
                match renameat_with(
                    dst_dir_fd,
                    tmp_name.as_str(),
                    dst_dir_fd,
                    dst_name,
                    RenameFlags::EXCHANGE,
                ) {
                    Ok(()) => {
                        let swapped_ok = match statat(
                            dst_dir_fd,
                            tmp_name.as_str(),
                            AtFlags::SYMLINK_NOFOLLOW,
                        ) {
                            Ok(sst) => {
                                rustix::fs::FileType::from_raw_mode(sst.st_mode).is_file()
                                    && sst.st_dev == expected.dev
                                    && sst.st_ino == expected.ino
                                    && (sst.st_size.max(0) as u64) == expected.len
                                    && sst.st_mtime as i64 == expected.mtime_sec
                                    && sst.st_mtime_nsec as i64 == expected.mtime_nsec
                            }
                            Err(_) => false,
                        };
                        if swapped_ok {
                            let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                        } else {
                            // Microsecond race detected at instant of swap -> restore Linux's entry
                            // atomically and ONLY unlink `tmp_name` if it holds our staged inode!
                            match renameat_with(
                                dst_dir_fd,
                                tmp_name.as_str(),
                                dst_dir_fd,
                                dst_name,
                                RenameFlags::EXCHANGE,
                            ) {
                                Ok(()) => {}
                                Err(Errno::NOENT) => {
                                    let _ = renameat_with(
                                        dst_dir_fd,
                                        tmp_name.as_str(),
                                        dst_dir_fd,
                                        dst_name,
                                        RenameFlags::NOREPLACE,
                                    );
                                }
                                Err(_) => {}
                            }
                            if let Ok(after_st) =
                                statat(dst_dir_fd, tmp_name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                            {
                                if rustix::fs::FileType::from_raw_mode(after_st.st_mode).is_file()
                                    && (after_st.st_dev, after_st.st_ino)
                                        == (staged_st.st_dev, staged_st.st_ino)
                                {
                                    let _ =
                                        unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                                }
                            }
                            return Ok(AtomicCopyResult::Conflict);
                        }
                    }
                    Err(Errno::NOENT) => {
                        let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                        return Ok(AtomicCopyResult::Conflict);
                    }
                    Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {
                        // Fallback for exotic filesystems without `RENAME_EXCHANGE`.
                        if let Err(e) =
                            renameat(dst_dir_fd, tmp_name.as_str(), dst_dir_fd, dst_name)
                        {
                            let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                            return Err(BerthError::Io(format!("renameat `{label}`: {e}")));
                        }
                    }
                    Err(e) => {
                        let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                        return Err(BerthError::Io(format!(
                            "renameat2(EXCHANGE) `{label}`: {e}"
                        )));
                    }
                }
            }
            AtomicPublishGuard::Overwrite => {
                // Re-verify destination is STILL a regular file (or absent) immediately before renameat!
                match statat(dst_dir_fd, dst_name, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() => {
                        let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                        return Err(BerthError::StrictIsolationUnavailable(format!(
                            "refusing to replace non-regular entry `{label}` during staged sync"
                        )));
                    }
                    Ok(_) | Err(Errno::NOENT) => {}
                    Err(e) => {
                        let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                        return Err(BerthError::Io(format!("re-stat `{label}`: {e}")));
                    }
                }
                let ren_res = renameat(dst_dir_fd, tmp_name.as_str(), dst_dir_fd, dst_name);
                if let Err(e) = ren_res {
                    if is_drvfs_dst && matches!(e, Errno::ACCESS | Errno::PERM) {
                        let _ = make_writable_and_unlink_regular_at(dst_dir_fd, dst_name);
                        if let Err(e2) =
                            renameat(dst_dir_fd, tmp_name.as_str(), dst_dir_fd, dst_name)
                        {
                            let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                            return Err(BerthError::Io(format!("renameat `{label}`: {e2}")));
                        }
                    } else {
                        let _ = unlinkat(dst_dir_fd, tmp_name.as_str(), AtFlags::empty());
                        return Err(BerthError::Io(format!("renameat `{label}`: {e}")));
                    }
                }
            }
        }

        let final_st = statat(dst_dir_fd, dst_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| BerthError::Io(format!("post-rename stat `{label}`: {e}")))?;
        Ok(AtomicCopyResult::Published(sha, copied, final_st))
    }

    /// Two-phase safe retirement of a previously synced Linux directory that Windows replaced
    /// with a regular file: verifies the ENTIRE live Linux subtree consists exclusively of
    /// unmodified pre-exec files and pre-exec subdirectories BEFORE unlinking anything, so
    /// symlinks, `.git`, excluded dirs, and concurrently modified/created Linux files are
    /// NEVER touched or lost!
    fn try_retire_unmodified_pre_exec_dir_for_file_replacement(
        pinned_ws_fd: &rustix::fd::OwnedFd,
        dest_dir_fd: &rustix::fd::OwnedFd,
        leaf: &str,
        linux_dir_rel: &str,
        snapshot: &SyncInSnapshot,
        max_single_file: u64,
        retired_files: &mut HashSet<String>,
        retired_dirs: &mut HashSet<String>,
    ) -> Result<bool, BerthError> {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, statat, unlinkat};
        use rustix::io::Errno;

        fn verify_live_subtree(
            dir_fd: &rustix::fd::OwnedFd,
            prefix: &str,
            snapshot: &SyncInSnapshot,
            max_single_file: u64,
            depth: usize,
            verified_files: &mut Vec<String>,
            verified_dirs: &mut Vec<String>,
        ) -> Result<bool, BerthError> {
            if depth > MAX_STAGED_DEPTH {
                return Ok(false);
            }
            // Reject ANY non-UTF-8 raw directory entry before touching/unlinking anything!
            let Some(names) = read_dir_names_sorted_inner(dir_fd, true)? else {
                return Ok(false);
            };
            for name in names {
                let child_rel = format!("{prefix}/{name}");
                let st = match statat(dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(s) => s,
                    Err(Errno::NOENT) => continue,
                    Err(_) => return Ok(false),
                };
                let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
                if ft.is_symlink() {
                    return Ok(false);
                }
                if ft.is_dir() {
                    if !snapshot.pre_exec_dirs.contains(&child_rel) {
                        return Ok(false);
                    }
                    let sub_fd = match openat(
                        dir_fd,
                        name.as_str(),
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        Ok(fd) => fd,
                        Err(_) => return Ok(false),
                    };
                    verified_dirs.push(child_rel.clone());
                    if !verify_live_subtree(
                        &sub_fd,
                        &child_rel,
                        snapshot,
                        max_single_file,
                        depth + 1,
                        verified_files,
                        verified_dirs,
                    )? {
                        return Ok(false);
                    }
                } else if ft.is_file() {
                    let Some(prev_entry) = snapshot.pre_exec_files.get(&child_rel) else {
                        return Ok(false);
                    };
                    match linux_file_matches_pre_exec(
                        dir_fd,
                        &name,
                        &prev_entry.linux,
                        max_single_file,
                        &child_rel,
                    ) {
                        Ok(true) => verified_files.push(child_rel),
                        _ => return Ok(false),
                    }
                } else {
                    return Ok(false);
                }
            }
            Ok(true)
        }

        let root_sub_fd = match openat(
            dest_dir_fd,
            leaf,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(true),
            Err(_) => return Ok(false),
        };
        let mut verified_files = Vec::new();
        let mut verified_dirs = Vec::new();
        let all_clean = verify_live_subtree(
            &root_sub_fd,
            linux_dir_rel,
            snapshot,
            max_single_file,
            0,
            &mut verified_files,
            &mut verified_dirs,
        )?;
        drop(root_sub_fd);
        if !all_clean {
            return Ok(false);
        }

        // Phase 2: remove verified unmodified pre-exec files, then verified subdirs deepest-first.
        for frel in &verified_files {
            let segs: Vec<&str> = frel.split('/').collect();
            let Some((fleaf, fparent)) = segs.split_last() else {
                continue;
            };
            let Some(pfd) = walk_open_parent_dir_nofollow(pinned_ws_fd, fparent)? else {
                continue;
            };
            let Some(prev_entry) = snapshot.pre_exec_files.get(frel) else {
                return Ok(false);
            };
            match linux_file_matches_pre_exec(&pfd, fleaf, &prev_entry.linux, max_single_file, frel)
            {
                Ok(true) => {
                    if unlinkat(&pfd, *fleaf, AtFlags::empty()).is_ok() {
                        retired_files.insert(frel.clone());
                    } else {
                        return Ok(false);
                    }
                }
                _ => return Ok(false),
            }
        }
        verified_dirs.sort_by(|a, b| {
            b.matches('/')
                .count()
                .cmp(&a.matches('/').count())
                .then_with(|| b.cmp(a))
        });
        for drel in &verified_dirs {
            let segs: Vec<&str> = drel.split('/').collect();
            let Some((dleaf, dparent)) = segs.split_last() else {
                continue;
            };
            if let Some(pfd) = walk_open_parent_dir_nofollow(pinned_ws_fd, dparent)? {
                match unlinkat(&pfd, *dleaf, AtFlags::REMOVEDIR) {
                    Ok(()) | Err(Errno::NOENT) => {
                        retired_dirs.insert(drel.clone());
                    }
                    Err(_) => return Ok(false),
                }
            }
        }
        match unlinkat(dest_dir_fd, leaf, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => {
                retired_dirs.insert(linux_dir_rel.to_string());
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    fn walk_open_parent_dir_nofollow(
        root_fd: &rustix::fd::OwnedFd,
        dir_segs: &[&str],
    ) -> Result<Option<rustix::fd::OwnedFd>, BerthError> {
        use rustix::fs::{Mode, OFlags, openat};
        use rustix::io::Errno;

        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut cur: Option<rustix::fd::OwnedFd> = None;
        for seg in dir_segs {
            let parent = cur.as_ref().unwrap_or(root_fd);
            match openat(parent, *seg, dir_flags, Mode::empty()) {
                Ok(next) => cur = Some(next),
                Err(Errno::NOENT) => return Ok(None),
                Err(e) => {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "refusing symlinked/non-directory `{seg}` during staged sync cleanup: {e}"
                    )));
                }
            }
        }
        if let Some(fd) = cur {
            Ok(Some(fd))
        } else {
            openat(root_fd, ".", dir_flags, Mode::empty())
                .map(Some)
                .map_err(|e| BerthError::Io(format!("dup root dir fd: {e}")))
        }
    }

    fn walk_create_parent_dir_nofollow(
        root_fd: &rustix::fd::OwnedFd,
        dir_segs: &[&str],
        mode: rustix::fs::Mode,
    ) -> Result<rustix::fd::OwnedFd, BerthError> {
        use rustix::fs::{Mode, OFlags, openat};

        let mut cur: Option<rustix::fd::OwnedFd> = None;
        for seg in dir_segs {
            let parent = cur.as_ref().unwrap_or(root_fd);
            cur = Some(ensure_dir_nofollow_at(parent, seg, mode)?);
        }
        if let Some(fd) = cur {
            Ok(fd)
        } else {
            openat(
                root_fd,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| BerthError::Io(format!("dup root dir fd: {e}")))
        }
    }

    /// Incrementally mirrors `pinned_ws_fd` (Linux ext4) into `staged.ac_work_fd`
    /// (`<AC_FOLDER>\Work`) strictly via `openat(..., O_NOFOLLOW | O_NONBLOCK)` with
    /// clock-domain-separated stamps, full Unicode case-collision quarantine, case-only
    /// rename preservation, dir<->file replacement, ghost pruning, `.git`/sensitive-dot
    /// blocking, and hard file-count/byte/depth/`MAX_PATH` caps.
    pub(super) fn sync_staged_in(
        pinned_ws_fd: &rustix::fd::OwnedFd,
        staged: &mut StagedSyncState,
        included_prefixes: &[Vec<String>],
        referenced_paths: &[Vec<String>],
        limits: StagedSyncLimits,
        is_drvfs_dst: bool,
    ) -> Result<SyncInSnapshot, BerthError> {
        verify_staged_ac_work_identity(staged)?;

        struct SyncInCtx<'a> {
            prev_files: &'a HashMap<String, StagedFileEntry>,
            prev_dirs: &'a BTreeSet<String>,
            prev_lower_files: HashMap<String, (&'a str, &'a StagedFileEntry)>,
            prev_lower_dirs: HashMap<String, &'a str>,
            last_sync_sec: Option<i64>,
            now_sec: i64,
            win_ac_work_len: usize,
            included_prefixes: &'a [Vec<String>],
            limits: StagedSyncLimits,
            is_drvfs_dst: bool,
            file_count: usize,
            total_bytes: u64,
            new_files: HashMap<String, StagedFileEntry>,
            new_dirs: BTreeSet<String>,
            rel_lower_to_linux_rel: HashMap<String, String>,
            skipped_lower: HashSet<String>,
            colliding_lower: HashSet<String>,
            too_long_lower: HashSet<String>,
            warnings: Vec<String>,
        }

        struct SeenDstEntry {
            leaf: String,
            linux_rel: String,
            rel_lower: String,
            is_dir: bool,
            bytes: u64,
            already_quarantined: bool,
        }

        fn quarantine_live_ntfs_collision(
            ctx: &mut SyncInCtx<'_>,
            earlier: &mut SeenDstEntry,
            second_rel_path: &str,
            second_rel_lower: String,
        ) {
            if !earlier.already_quarantined {
                earlier.already_quarantined = true;
                if earlier.is_dir {
                    let prefix = format!("{}/", earlier.linux_rel);
                    let mut removed_count = 0usize;
                    let mut removed_bytes = 0u64;
                    ctx.new_files.retain(|k, v| {
                        if k.starts_with(&prefix) {
                            removed_count += 1;
                            removed_bytes = removed_bytes.saturating_add(v.linux.len);
                            false
                        } else {
                            true
                        }
                    });
                    ctx.file_count = ctx.file_count.saturating_sub(removed_count);
                    ctx.total_bytes = ctx.total_bytes.saturating_sub(removed_bytes);
                    ctx.new_dirs
                        .retain(|d| d != &earlier.linux_rel && !d.starts_with(&prefix));
                    ctx.rel_lower_to_linux_rel
                        .retain(|_, v| v != &earlier.linux_rel && !v.starts_with(&prefix));
                } else {
                    if ctx.new_files.remove(&earlier.linux_rel).is_some() {
                        ctx.file_count = ctx.file_count.saturating_sub(1);
                        ctx.total_bytes = ctx.total_bytes.saturating_sub(earlier.bytes);
                    }
                    ctx.rel_lower_to_linux_rel.remove(&earlier.rel_lower);
                }
                ctx.skipped_lower.insert(earlier.rel_lower.clone());
                ctx.colliding_lower.insert(earlier.rel_lower.clone());
            }
            ctx.skipped_lower.insert(second_rel_lower.clone());
            ctx.colliding_lower.insert(second_rel_lower);
            ctx.warnings.push(format!(
                "[win-bridge] warning: quarantined NTFS case-colliding entries `/workspace/{}` and `/workspace/{second_rel_path}`",
                earlier.linux_rel
            ));
        }

        fn recurse_in(
            src_dir_fd: &rustix::fd::OwnedFd,
            dst_dir_fd: &rustix::fd::OwnedFd,
            rel_segs: &mut Vec<String>,
            in_excluded_override: bool,
            depth: usize,
            ctx: &mut SyncInCtx<'_>,
        ) -> Result<(), BerthError> {
            use rustix::fs::{AtFlags, Mode, OFlags, fstat, mkdirat, openat, statat};
            use rustix::io::Errno;

            if depth > MAX_STAGED_DEPTH {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "workspace exceeds max staged directory depth ({MAX_STAGED_DEPTH})"
                )));
            }
            let names = read_dir_names_sorted_fd(src_dir_fd)?;

            // Fast pre-filter for per-directory NTFS `$UpCase` collisions BEFORE touching AC\Work;
            // live NTFS `$UpCase` aliases not covered by 1:1 Unicode uppercase (e.g. polytonic
            // Greek `ᾀ.txt` vs `ᾈ.txt`) are additionally caught authoritatively by `seen_dst_inodes`
            // + `O_CREAT | O_EXCL` / `mkdirat` below!
            let mut lower_counts: HashMap<String, usize> = HashMap::with_capacity(names.len());
            for name in &names {
                *lower_counts.entry(ntfs_fold_key(name)).or_insert(0) += 1;
            }
            let mut seen_dst_inodes: HashMap<(u64, u64), SeenDstEntry> = HashMap::new();

            for name in names {
                let name_lower = ntfs_fold_key(&name);
                let rel_path = if rel_segs.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{name}", rel_segs.join("/"))
                };
                let rel_lower = ntfs_fold_key(&rel_path);

                if is_always_blocked_staged_segment(&name) {
                    ctx.skipped_lower.insert(rel_lower);
                    continue;
                }
                if lower_counts.get(&name_lower).copied().unwrap_or(0) > 1 {
                    ctx.skipped_lower.insert(rel_lower.clone());
                    ctx.colliding_lower.insert(rel_lower);
                    continue;
                }
                if ctx.win_ac_work_len + 1 + rel_path.encode_utf16().count()
                    >= MAX_WIN_STAGED_PATH_CHARS
                {
                    ctx.skipped_lower.insert(rel_lower.clone());
                    ctx.too_long_lower.insert(rel_lower);
                    continue;
                }

                let st = match statat(src_dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(s) => s,
                    Err(Errno::NOENT) => continue,
                    Err(e) => {
                        return Err(BerthError::Io(format!(
                            "statat `{rel_path}` during staged sync-in: {e}"
                        )));
                    }
                };
                let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
                if ft.is_symlink() || (!ft.is_dir() && !ft.is_file()) {
                    // Skip symlinks, FIFOs, sockets, char/block devices cleanly!
                    ctx.skipped_lower.insert(rel_lower);
                    continue;
                }

                rel_segs.push(name.clone());
                let excluded_dir = ft.is_dir() && is_default_excluded_staged_dir(&name);
                if in_excluded_override || excluded_dir {
                    if !prefix_overlaps_included(rel_segs, ctx.included_prefixes) {
                        rel_segs.pop();
                        ctx.skipped_lower.insert(rel_lower);
                        continue;
                    }
                }

                if ft.is_dir() {
                    let src_sub = match openat(
                        src_dir_fd,
                        name.as_str(),
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        Ok(fd) => fd,
                        Err(Errno::NOENT | Errno::LOOP | Errno::NOTDIR) => {
                            rel_segs.pop();
                            ctx.skipped_lower.insert(rel_lower);
                            continue;
                        }
                        Err(e) => {
                            rel_segs.pop();
                            return Err(BerthError::Io(format!(
                                "openat dir `{rel_path}` during staged sync-in: {e}"
                            )));
                        }
                    };
                    // Check live destination BEFORE renaming/unlinking/creating so any exotic
                    // NTFS `$UpCase` alias with an already-staged sibling is quarantined safely!
                    let mut dst_exists_as_dir = false;
                    match statat(dst_dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(dst_st) => {
                            let dft = rustix::fs::FileType::from_raw_mode(dst_st.st_mode);
                            if dft.is_symlink() {
                                rel_segs.pop();
                                return Err(BerthError::StrictIsolationUnavailable(format!(
                                    "refusing symlink `{rel_path}` in staged AC\\Work"
                                )));
                            }
                            if let Some(earlier) =
                                seen_dst_inodes.get_mut(&(dst_st.st_dev, dst_st.st_ino))
                            {
                                quarantine_live_ntfs_collision(ctx, earlier, &rel_path, rel_lower);
                                rel_segs.pop();
                                continue;
                            }
                            if dft.is_file() {
                                make_writable_and_unlink_regular_at(dst_dir_fd, &name)?;
                            } else if dft.is_dir() {
                                if !ctx.prev_dirs.contains(&rel_path) {
                                    if let Some(&old_dir_rel) = ctx.prev_lower_dirs.get(&rel_lower)
                                    {
                                        if let Some(old_leaf) = old_dir_rel.rsplit('/').next() {
                                            try_two_step_case_rename_at(
                                                dst_dir_fd, old_leaf, &name, true, false,
                                            )?;
                                        }
                                    } else {
                                        // Normalize NTFS on-disk casing for exotic `$UpCase` dir renames.
                                        try_two_step_case_rename_at(
                                            dst_dir_fd, &name, &name, true, true,
                                        )?;
                                    }
                                }
                                dst_exists_as_dir = true;
                            } else {
                                rel_segs.pop();
                                return Err(BerthError::StrictIsolationUnavailable(format!(
                                    "refusing non-directory `{rel_path}` in staged AC\\Work"
                                )));
                            }
                        }
                        Err(Errno::NOENT) => {
                            if let Some(&old_dir_rel) = ctx.prev_lower_dirs.get(&rel_lower) {
                                if let Some(old_leaf) = old_dir_rel.rsplit('/').next() {
                                    try_two_step_case_rename_at(
                                        dst_dir_fd, old_leaf, &name, true, false,
                                    )?;
                                }
                                if let Ok(dst_st) =
                                    statat(dst_dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                                {
                                    if rustix::fs::FileType::from_raw_mode(dst_st.st_mode).is_dir()
                                    {
                                        dst_exists_as_dir = true;
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            rel_segs.pop();
                            return Err(BerthError::Io(format!(
                                "statat dst dir `{rel_path}` during staged sync-in: {e}"
                            )));
                        }
                    }

                    if !dst_exists_as_dir {
                        match mkdirat(dst_dir_fd, name.as_str(), Mode::from_raw_mode(0o700)) {
                            Ok(()) => {}
                            Err(Errno::EXIST) => {
                                if let Ok(ex_st) =
                                    statat(dst_dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                                {
                                    if let Some(earlier) =
                                        seen_dst_inodes.get_mut(&(ex_st.st_dev, ex_st.st_ino))
                                    {
                                        quarantine_live_ntfs_collision(
                                            ctx, earlier, &rel_path, rel_lower,
                                        );
                                        rel_segs.pop();
                                        continue;
                                    }
                                }
                                rel_segs.pop();
                                return Err(BerthError::StrictIsolationUnavailable(format!(
                                    "unexpected existing entry `{rel_path}` creating staged dir in AC\\Work"
                                )));
                            }
                            Err(e) => {
                                rel_segs.pop();
                                return Err(BerthError::Io(format!(
                                    "mkdirat `{rel_path}` during staged sync-in: {e}"
                                )));
                            }
                        }
                    }

                    let dst_sub = openat(
                        dst_dir_fd,
                        name.as_str(),
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        BerthError::StrictIsolationUnavailable(format!(
                            "refusing symlink or non-directory `{rel_path}` during staged sync: {e}"
                        ))
                    })?;
                    let dst_sub_st = fstat(&dst_sub).map_err(|e| {
                        BerthError::Io(format!("fstat staged dir `{rel_path}`: {e}"))
                    })?;
                    if let Some(earlier) =
                        seen_dst_inodes.get_mut(&(dst_sub_st.st_dev, dst_sub_st.st_ino))
                    {
                        quarantine_live_ntfs_collision(ctx, earlier, &rel_path, rel_lower);
                        rel_segs.pop();
                        continue;
                    }
                    seen_dst_inodes.insert(
                        (dst_sub_st.st_dev, dst_sub_st.st_ino),
                        SeenDstEntry {
                            leaf: name.clone(),
                            linux_rel: rel_path.clone(),
                            rel_lower: rel_lower.clone(),
                            is_dir: true,
                            bytes: 0,
                            already_quarantined: false,
                        },
                    );
                    ctx.rel_lower_to_linux_rel
                        .insert(rel_lower, rel_path.clone());
                    ctx.new_dirs.insert(rel_path);
                    recurse_in(
                        &src_sub,
                        &dst_sub,
                        rel_segs,
                        in_excluded_override || excluded_dir,
                        depth + 1,
                        ctx,
                    )?;
                    rel_segs.pop();
                    continue;
                }

                // Regular file path: open strictly with O_NOFOLLOW | O_NONBLOCK and re-verify S_ISREG!
                rel_segs.pop();
                let src_fd = match openat(
                    src_dir_fd,
                    name.as_str(),
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(Errno::NOENT | Errno::LOOP) => {
                        ctx.skipped_lower.insert(rel_lower);
                        continue;
                    }
                    Err(e) => {
                        return Err(BerthError::Io(format!(
                            "openat file `{rel_path}` during staged sync-in: {e}"
                        )));
                    }
                };
                let src_st = fstat(&src_fd)
                    .map_err(|e| BerthError::Io(format!("fstat `{rel_path}`: {e}")))?;
                if !rustix::fs::FileType::from_raw_mode(src_st.st_mode).is_file() {
                    ctx.skipped_lower.insert(rel_lower);
                    continue;
                }

                // Authoritative live NTFS `$UpCase` check BEFORE mutating or counting this entry!
                match statat(dst_dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(dst_st) => {
                        if rustix::fs::FileType::from_raw_mode(dst_st.st_mode).is_symlink() {
                            return Err(BerthError::StrictIsolationUnavailable(format!(
                                "refusing symlink `{rel_path}` in staged AC\\Work"
                            )));
                        }
                        if let Some(earlier) =
                            seen_dst_inodes.get_mut(&(dst_st.st_dev, dst_st.st_ino))
                        {
                            quarantine_live_ntfs_collision(ctx, earlier, &rel_path, rel_lower);
                            continue;
                        }
                    }
                    Err(Errno::NOENT) => {}
                    Err(e) => {
                        return Err(BerthError::Io(format!(
                            "statat dst `{rel_path}` during staged sync-in: {e}"
                        )));
                    }
                }

                let src_len = src_st.st_size.max(0) as u64;
                if ctx.file_count + 1 > ctx.limits.max_files {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "staged ext4 workspace exceeds max file cap ({} files)",
                        ctx.limits.max_files
                    )));
                }
                if src_len > ctx.limits.max_single_file {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "staged file `{rel_path}` exceeds {}-byte single-file cap",
                        ctx.limits.max_single_file
                    )));
                }
                if ctx.total_bytes.saturating_add(src_len) > ctx.limits.max_total_bytes {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "staged ext4 workspace exceeds {}-byte total size cap",
                        ctx.limits.max_total_bytes
                    )));
                }

                // Handle case-only file rename (`Foo.txt` -> `foo.txt`) cleanly in `AC\Work`!
                let prev_match: Option<&StagedFileEntry> =
                    if let Some(exact) = ctx.prev_files.get(&rel_path) {
                        Some(exact)
                    } else if let Some(&(old_rel, entry)) = ctx.prev_lower_files.get(&rel_lower) {
                        if let Some(old_leaf) = old_rel.rsplit('/').next() {
                            try_two_step_case_rename_at(dst_dir_fd, old_leaf, &name, false, false)?;
                        }
                        Some(entry)
                    } else {
                        None
                    };

                // Re-inspect live destination after case-rename; remove stale directory if replaced.
                let mut dst_st_now: Option<rustix::fs::Stat> =
                    match statat(dst_dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(dst_st) => {
                            let dft = rustix::fs::FileType::from_raw_mode(dst_st.st_mode);
                            if dft.is_symlink() {
                                return Err(BerthError::StrictIsolationUnavailable(format!(
                                    "refusing symlink `{rel_path}` in staged AC\\Work"
                                )));
                            }
                            if let Some(earlier) =
                                seen_dst_inodes.get_mut(&(dst_st.st_dev, dst_st.st_ino))
                            {
                                quarantine_live_ntfs_collision(ctx, earlier, &rel_path, rel_lower);
                                continue;
                            }
                            if dft.is_dir() {
                                remove_ac_dir_tree_nofollow(dst_dir_fd, &name, depth)?;
                                None
                            } else {
                                Some(dst_st)
                            }
                        }
                        Err(Errno::NOENT) => None,
                        Err(e) => {
                            return Err(BerthError::Io(format!(
                                "statat dst `{rel_path}` during staged sync-in: {e}"
                            )));
                        }
                    };

                let mut src_file = fs::File::from(src_fd);
                let mut reused_entry: Option<(StagedFileEntry, (u64, u64))> = None;

                if let (Some(prev), Some(dst_st)) = (prev_match, dst_st_now) {
                    // Check DrvFs destination stamp ONLY against `prev.win`, and Linux stamp ONLY against `prev.linux`!
                    let dft = rustix::fs::FileType::from_raw_mode(dst_st.st_mode);
                    let dst_matches_prev = dft.is_file()
                        && (dst_st.st_size.max(0) as u64) == prev.win.len
                        && dst_st.st_mtime as i64 == prev.win.mtime_sec
                        && dst_st.st_mtime_nsec as i64 == prev.win.mtime_nsec;
                    if dst_matches_prev && src_len == prev.linux.len {
                        let inode_same =
                            src_st.st_dev == prev.linux.dev && src_st.st_ino == prev.linux.ino;
                        let mtime_same = src_st.st_mtime as i64 == prev.linux.mtime_sec
                            && src_st.st_mtime_nsec as i64 == prev.linux.mtime_nsec;
                        let in_racy_window = ctx
                            .last_sync_sec
                            .is_some_and(|ls| ((src_st.st_mtime as i64) - ls).abs() <= 2)
                            || (ctx.now_sec - (src_st.st_mtime as i64)).abs() <= 2
                            || src_st.st_mtime_nsec == 0;
                        let must_hash = !inode_same
                            || !mtime_same
                            || in_racy_window
                            || src_len <= STAGED_ALWAYS_HASH_UP_TO_BYTES;
                        if !must_hash {
                            reused_entry = Some((prev.clone(), (dst_st.st_dev, dst_st.st_ino)));
                        } else {
                            let (cur_sha, actual_len) = sha256_file_capped(
                                &mut src_file,
                                ctx.limits.max_single_file,
                                &rel_path,
                            )?;
                            if actual_len == prev.linux.len && cur_sha == prev.linux.sha256 {
                                reused_entry = Some((
                                    StagedFileEntry {
                                        linux: LinuxFileStamp {
                                            dev: src_st.st_dev,
                                            ino: src_st.st_ino,
                                            len: actual_len,
                                            mtime_sec: src_st.st_mtime as i64,
                                            mtime_nsec: src_st.st_mtime_nsec as i64,
                                            sha256: cur_sha,
                                        },
                                        win: prev.win.clone(),
                                    },
                                    (dst_st.st_dev, dst_st.st_ino),
                                ));
                            }
                        }
                    }
                }

                let (entry, dst_dev_ino) = if let Some((existing, dev_ino)) = reused_entry {
                    (existing, dev_ino)
                } else if dst_st_now.is_none() {
                    let remaining = ctx.limits.max_total_bytes.saturating_sub(ctx.total_bytes);
                    // Brand-new staged file: strictly `O_CREAT | O_EXCL` so NTFS itself acts as
                    // the authoritative `$UpCase` collision oracle without overwriting anything!
                    match create_new_staged_file_excl_at(
                        &mut src_file,
                        dst_dir_fd,
                        &name,
                        Mode::from_raw_mode(0o700),
                        ctx.limits.max_single_file,
                        remaining,
                        &rel_path,
                    )? {
                        Some((sha, copied_len, win_st)) => (
                            StagedFileEntry {
                                linux: LinuxFileStamp {
                                    dev: src_st.st_dev,
                                    ino: src_st.st_ino,
                                    len: copied_len,
                                    mtime_sec: src_st.st_mtime as i64,
                                    mtime_nsec: src_st.st_mtime_nsec as i64,
                                    sha256: sha,
                                },
                                win: WinFileStamp {
                                    len: win_st.st_size.max(0) as u64,
                                    mtime_sec: win_st.st_mtime as i64,
                                    mtime_nsec: win_st.st_mtime_nsec as i64,
                                    sha256: sha,
                                },
                            },
                            (win_st.st_dev, win_st.st_ino),
                        ),
                        None => {
                            if let Ok(ex_st) =
                                statat(dst_dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                            {
                                if let Some(earlier) =
                                    seen_dst_inodes.get_mut(&(ex_st.st_dev, ex_st.st_ino))
                                {
                                    quarantine_live_ntfs_collision(
                                        ctx, earlier, &rel_path, rel_lower,
                                    );
                                    continue;
                                }
                            }
                            return Err(BerthError::StrictIsolationUnavailable(format!(
                                "unexpected existing entry `{rel_path}` creating staged file in AC\\Work"
                            )));
                        }
                    }
                } else {
                    let _ = dst_st_now.take();
                    let remaining = ctx.limits.max_total_bytes.saturating_sub(ctx.total_bytes);
                    // Always create writable/executable mirror files inside AC\Work (never copy 0444 read-only bit!).
                    let AtomicCopyResult::Published(sha, copied_len, win_st) = copy_file_atomic_at(
                        &mut src_file,
                        dst_dir_fd,
                        &name,
                        Mode::from_raw_mode(0o700),
                        ctx.limits.max_single_file,
                        remaining,
                        false,
                        ctx.is_drvfs_dst,
                        AtomicPublishGuard::Overwrite,
                        &rel_path,
                    )?
                    else {
                        unreachable!("AtomicPublishGuard::Overwrite never returns Conflict");
                    };
                    (
                        StagedFileEntry {
                            linux: LinuxFileStamp {
                                dev: src_st.st_dev,
                                ino: src_st.st_ino,
                                len: copied_len,
                                mtime_sec: src_st.st_mtime as i64,
                                mtime_nsec: src_st.st_mtime_nsec as i64,
                                sha256: sha,
                            },
                            win: WinFileStamp {
                                len: win_st.st_size.max(0) as u64,
                                mtime_sec: win_st.st_mtime as i64,
                                mtime_nsec: win_st.st_mtime_nsec as i64,
                                sha256: sha,
                            },
                        },
                        (win_st.st_dev, win_st.st_ino),
                    )
                };
                ctx.file_count += 1;
                ctx.total_bytes = ctx.total_bytes.saturating_add(entry.linux.len);
                seen_dst_inodes.insert(
                    dst_dev_ino,
                    SeenDstEntry {
                        leaf: name,
                        linux_rel: rel_path.clone(),
                        rel_lower: rel_lower.clone(),
                        is_dir: false,
                        bytes: entry.linux.len,
                        already_quarantined: false,
                    },
                );
                ctx.rel_lower_to_linux_rel
                    .insert(rel_lower, rel_path.clone());
                ctx.new_files.insert(rel_path, entry);
            }

            // Immediately unlink any first-seen tombstone whose live NTFS `$UpCase` collision was
            // discovered later in this directory (kept until loop end so 3+ aliases also collide!).
            for entry in seen_dst_inodes.values() {
                if entry.already_quarantined {
                    if entry.is_dir {
                        let _ = remove_ac_dir_tree_nofollow(dst_dir_fd, &entry.leaf, depth);
                    } else {
                        let _ = make_writable_and_unlink_regular_at(dst_dir_fd, &entry.leaf);
                    }
                }
            }
            Ok(())
        }

        let now_sec = now_unix_secs();
        let prev_lower_files: HashMap<String, (&str, &StagedFileEntry)> = staged
            .synced_files
            .iter()
            .map(|(k, v)| (ntfs_fold_key(k), (k.as_str(), v)))
            .collect();
        let prev_lower_dirs: HashMap<String, &str> = staged
            .synced_dirs
            .iter()
            .map(|d| (ntfs_fold_key(d), d.as_str()))
            .collect();
        let mut ctx = SyncInCtx {
            prev_files: &staged.synced_files,
            prev_dirs: &staged.synced_dirs,
            prev_lower_files,
            prev_lower_dirs,
            last_sync_sec: staged.last_sync_sec,
            now_sec,
            win_ac_work_len: staged.win_ac_work_len,
            included_prefixes,
            limits,
            is_drvfs_dst,
            file_count: 0,
            total_bytes: 0,
            new_files: HashMap::new(),
            new_dirs: BTreeSet::new(),
            rel_lower_to_linux_rel: HashMap::new(),
            skipped_lower: HashSet::new(),
            colliding_lower: HashSet::new(),
            too_long_lower: HashSet::new(),
            warnings: Vec::new(),
        };

        let mut rel_segs = Vec::new();
        recurse_in(
            pinned_ws_fd,
            &staged.ac_work_fd,
            &mut rel_segs,
            false,
            0,
            &mut ctx,
        )?;

        // Single-pass live-tree pruning of `AC\Work` BEFORE the fail-closed collision reference
        // check: cleanly removes stale deleted files/dirs, untracked ghost entries (`.git`,
        // colliding names, excluded dirs, timed-out partial files), and retired dir<->file
        // replacements even if this sync-in fails closed on a referenced colliding path!
        let new_lower_files: HashSet<String> =
            ctx.new_files.keys().map(|k| ntfs_fold_key(k)).collect();
        let new_lower_dirs: HashSet<String> =
            ctx.new_dirs.iter().map(|d| ntfs_fold_key(d)).collect();
        prune_untracked_ac_entries_nofollow(
            &staged.ac_work_fd,
            "",
            &new_lower_files,
            &new_lower_dirs,
            0,
        )?;

        // Fail closed if ANY referenced path (including bare relative program/arg tokens)
        // hits a quarantined case-colliding or >MAX_PATH entry!
        for pref in included_prefixes.iter().chain(referenced_paths.iter()) {
            let pref_lower = ntfs_fold_key(&pref.join("/"));
            if is_under_skipped_set(&pref_lower, &ctx.colliding_lower) {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing ambiguous case-colliding path `{}` in staged ext4 workspace",
                    pref.join("/")
                )));
            }
            if is_under_skipped_set(&pref_lower, &ctx.too_long_lower) {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "staged path `{}` exceeds Windows MAX_PATH safety limit",
                    pref.join("/")
                )));
            }
        }

        let SyncInCtx {
            new_files,
            new_dirs,
            rel_lower_to_linux_rel,
            skipped_lower,
            warnings,
            ..
        } = ctx;
        staged.synced_files = new_files.clone();
        staged.synced_dirs = new_dirs.clone();
        staged.last_sync_sec = Some(now_sec);

        Ok(SyncInSnapshot {
            pre_exec_files: new_files,
            pre_exec_dirs: new_dirs,
            rel_lower_to_linux_rel,
            skipped_lower,
            included_prefixes: included_prefixes.to_vec(),
            warnings,
        })
    }

    /// Read-only preflight over a Windows replacement directory in `AC\Work` BEFORE unlinking
    /// the unmodified Linux file it replaces: rejects depth overflows, non-UTF-8 entries,
    /// symlinks/non-regular entries, per-file size caps, and cumulative remaining file-count &
    /// byte caps so any error leaves the original Linux file 100% untouched!
    fn preflight_windows_replacement_dir(
        win_dir_fd: &rustix::fd::OwnedFd,
        win_rel_segs: &mut Vec<String>,
        in_excluded_override: bool,
        depth: usize,
        snapshot: &SyncInSnapshot,
        limits: StagedSyncLimits,
        sim_file_count: &mut usize,
        sim_total_bytes: &mut u64,
    ) -> Result<(), BerthError> {
        use rustix::fs::{AtFlags, Mode, OFlags, fstat, openat, statat};
        use rustix::io::Errno;

        if depth > MAX_STAGED_DEPTH {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "staged AC\\Work replacement dir exceeds max directory depth ({MAX_STAGED_DEPTH})"
            )));
        }
        let Some(names) = read_dir_names_sorted_inner(win_dir_fd, true)? else {
            return Err(BerthError::StrictIsolationUnavailable(
                "refusing non-UTF-8 entry inside staged AC\\Work replacement directory".into(),
            ));
        };
        for name in names {
            if is_always_blocked_staged_segment(&name) {
                continue;
            }
            let win_rel = if win_rel_segs.is_empty() {
                name.clone()
            } else {
                format!("{}/{name}", win_rel_segs.join("/"))
            };
            let rel_lower = ntfs_fold_key(&win_rel);
            if is_under_skipped_set(&rel_lower, &snapshot.skipped_lower) {
                continue;
            }

            let st = match statat(win_dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(s) => s,
                Err(Errno::NOENT) => continue,
                Err(e) => {
                    return Err(BerthError::Io(format!(
                        "preflight statat `{win_rel}` in staged AC\\Work: {e}"
                    )));
                }
            };
            let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
            if ft.is_symlink() {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing symlink/reparse point `{win_rel}` inside staged AC\\Work replacement directory"
                )));
            }
            if !ft.is_dir() && !ft.is_file() {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing non-regular entry `{win_rel}` inside staged AC\\Work replacement directory"
                )));
            }

            win_rel_segs.push(name.clone());
            let excluded_dir = ft.is_dir() && is_default_excluded_staged_dir(&name);
            if in_excluded_override || excluded_dir {
                if !prefix_overlaps_included(win_rel_segs, &snapshot.included_prefixes) {
                    win_rel_segs.pop();
                    continue;
                }
            }

            if ft.is_dir() {
                let child_fd = openat(
                    win_dir_fd,
                    name.as_str(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    BerthError::StrictIsolationUnavailable(format!(
                        "refusing symlinked/non-directory `{win_rel}` in staged AC\\Work replacement directory: {e}"
                    ))
                })?;
                preflight_windows_replacement_dir(
                    &child_fd,
                    win_rel_segs,
                    in_excluded_override || excluded_dir,
                    depth + 1,
                    snapshot,
                    limits,
                    sim_file_count,
                    sim_total_bytes,
                )?;
                win_rel_segs.pop();
                continue;
            }

            win_rel_segs.pop();
            *sim_file_count += 1;
            if *sim_file_count > limits.max_files {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "staged sync-back replacement dir exceeds max file cap ({} files)",
                    limits.max_files
                )));
            }
            let fd = openat(
                win_dir_fd,
                name.as_str(),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                BerthError::StrictIsolationUnavailable(format!(
                    "refusing symlinked/unreadable `{win_rel}` in staged AC\\Work replacement directory: {e}"
                ))
            })?;
            let fst = fstat(&fd).map_err(|e| {
                BerthError::Io(format!("preflight fstat `{win_rel}` in AC\\Work: {e}"))
            })?;
            if !rustix::fs::FileType::from_raw_mode(fst.st_mode).is_file() {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "refusing non-regular entry `{win_rel}` inside staged AC\\Work replacement directory"
                )));
            }
            let flen = fst.st_size.max(0) as u64;
            if flen > limits.max_single_file {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "staged output file `{win_rel}` exceeds {}-byte single-file cap",
                    limits.max_single_file
                )));
            }
            *sim_total_bytes = sim_total_bytes.saturating_add(flen);
            if *sim_total_bytes > limits.max_total_bytes {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "staged sync-back replacement dir exceeds {}-byte total size cap",
                    limits.max_total_bytes
                )));
            }
        }
        Ok(())
    }

    /// Incrementally mirrors changes from `staged.ac_work_fd` (`<AC_FOLDER>\Work`) back into
    /// Linux `pinned_ws_fd` strictly via `O_NOFOLLOW | O_NONBLOCK`, atomic `O_EXCL` temp +
    /// `fchmod` + `fsync` + `renameat`, preserving split-case directory names, checking for
    /// concurrent Linux edits before overwriting or unlinking, refusing symlinks/non-regular
    /// files, `.git`, sensitive dotfiles, and unreferenced excluded dirs, and enforcing hard
    /// file-count & actual-bytes-read caps.
    pub(super) fn sync_staged_back(
        pinned_ws_fd: &rustix::fd::OwnedFd,
        staged: &mut StagedSyncState,
        snapshot: &SyncInSnapshot,
        limits: StagedSyncLimits,
    ) -> Result<Vec<String>, BerthError> {
        verify_staged_ac_work_identity(staged)?;

        struct SyncBackCtx<'a> {
            pinned_ws_fd: &'a rustix::fd::OwnedFd,
            snapshot: &'a SyncInSnapshot,
            now_sec: i64,
            limits: StagedSyncLimits,
            file_count: usize,
            total_bytes: u64,
            seen_linux_files: HashSet<String>,
            seen_linux_dirs: BTreeSet<String>,
            retired_pre_exec_files: HashSet<String>,
            retired_pre_exec_dirs: HashSet<String>,
            preserved_dir_prefixes: HashSet<String>,
            updated_files: HashMap<String, StagedFileEntry>,
            warnings: Vec<String>,
        }

        fn recurse_back(
            win_dir_fd: &rustix::fd::OwnedFd,
            win_rel_segs: &mut Vec<String>,
            linux_rel_segs: &mut Vec<String>,
            in_excluded_override: bool,
            depth: usize,
            ctx: &mut SyncBackCtx<'_>,
        ) -> Result<(), BerthError> {
            use rustix::fs::{
                AtFlags, Mode, OFlags, RenameFlags, fstat, openat, renameat_with, statat, unlinkat,
            };
            use rustix::io::Errno;

            if depth > MAX_STAGED_DEPTH {
                return Err(BerthError::StrictIsolationUnavailable(format!(
                    "staged AC\\Work exceeds max directory depth ({MAX_STAGED_DEPTH}) during sync-back"
                )));
            }
            let names = read_dir_names_sorted_fd(win_dir_fd)?;
            for name in names {
                if is_always_blocked_staged_segment(&name) {
                    continue;
                }
                let win_rel = if win_rel_segs.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{name}", win_rel_segs.join("/"))
                };
                let rel_lower = ntfs_fold_key(&win_rel);
                if is_under_skipped_set(&rel_lower, &ctx.snapshot.skipped_lower) {
                    continue;
                }

                let st = match statat(win_dir_fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(s) => s,
                    Err(Errno::NOENT) => continue,
                    Err(e) => {
                        return Err(BerthError::Io(format!(
                            "statat `{win_rel}` during staged sync-back: {e}"
                        )));
                    }
                };
                let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
                if ft.is_symlink() {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "refusing symlink/reparse point `{win_rel}` inside staged AC\\Work during sync-back"
                    )));
                }
                if !ft.is_dir() && !ft.is_file() {
                    continue;
                }

                // Keep sync-back excluded-dir policy strictly symmetric with sync-in!
                win_rel_segs.push(name.clone());
                let excluded_dir = ft.is_dir() && is_default_excluded_staged_dir(&name);
                if in_excluded_override || excluded_dir {
                    if !prefix_overlaps_included(win_rel_segs, &ctx.snapshot.included_prefixes) {
                        win_rel_segs.pop();
                        continue;
                    }
                }

                if ft.is_dir() {
                    let sub_fd = openat(
                        win_dir_fd,
                        name.as_str(),
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        BerthError::StrictIsolationUnavailable(format!(
                            "refusing symlinked/non-directory `{win_rel}` in staged AC\\Work: {e}"
                        ))
                    })?;
                    let default_linux_dir_rel = if linux_rel_segs.is_empty() {
                        name.clone()
                    } else {
                        format!("{}/{name}", linux_rel_segs.join("/"))
                    };
                    let linux_dir_rel = ctx
                        .snapshot
                        .rel_lower_to_linux_rel
                        .get(&rel_lower)
                        .cloned()
                        .unwrap_or(default_linux_dir_rel);
                    let dir_segs: Vec<&str> = linux_dir_rel.split('/').collect();
                    let Some((leaf, parent_segs)) = dir_segs.split_last() else {
                        win_rel_segs.pop();
                        continue;
                    };
                    let parent_fd = walk_create_parent_dir_nofollow(
                        ctx.pinned_ws_fd,
                        parent_segs,
                        Mode::from_raw_mode(0o755),
                    )?;
                    // Support Windows replacing a previously synced unmodified Linux regular file
                    // with a directory (`foo` -> `foo/bar.txt`) while preserving concurrent edits!
                    if let Ok(dst_st) = statat(&parent_fd, *leaf, AtFlags::SYMLINK_NOFOLLOW) {
                        let dft = rustix::fs::FileType::from_raw_mode(dst_st.st_mode);
                        if dft.is_file() {
                            if let Some(prev_file) = ctx.snapshot.pre_exec_files.get(&linux_dir_rel)
                            {
                                if linux_file_matches_pre_exec(
                                    &parent_fd,
                                    leaf,
                                    &prev_file.linux,
                                    ctx.limits.max_single_file,
                                    &linux_dir_rel,
                                )? {
                                    // Pre-flight validate the ENTIRE Windows replacement directory
                                    // BEFORE unlinking the Linux file so any cap/symlink/type error
                                    // preserves the original Linux file 100% untouched!
                                    let mut sim_files = ctx.file_count;
                                    let mut sim_bytes = ctx.total_bytes;
                                    preflight_windows_replacement_dir(
                                        &sub_fd,
                                        win_rel_segs,
                                        in_excluded_override || excluded_dir,
                                        depth + 1,
                                        ctx.snapshot,
                                        ctx.limits,
                                        &mut sim_files,
                                        &mut sim_bytes,
                                    )?;
                                    if !linux_file_matches_pre_exec(
                                        &parent_fd,
                                        leaf,
                                        &prev_file.linux,
                                        ctx.limits.max_single_file,
                                        &linux_dir_rel,
                                    )? {
                                        ctx.retired_pre_exec_files.insert(linux_dir_rel.clone());
                                        ctx.warnings.push(format!(
                                            "[win-bridge] conflict: preserved concurrent Linux edit to `/workspace/{linux_dir_rel}` (skipped Windows file-to-dir replacement)"
                                        ));
                                        win_rel_segs.pop();
                                        continue;
                                    }
                                    unlinkat(&parent_fd, *leaf, AtFlags::empty()).map_err(|e| {
                                        BerthError::Io(format!(
                                            "unlink pre-exec file `{linux_dir_rel}` for dir replacement: {e}"
                                        ))
                                    })?;
                                    ctx.retired_pre_exec_files.insert(linux_dir_rel.clone());
                                } else {
                                    ctx.retired_pre_exec_files.insert(linux_dir_rel.clone());
                                    ctx.warnings.push(format!(
                                        "[win-bridge] conflict: preserved concurrent Linux edit to `/workspace/{linux_dir_rel}` (skipped Windows file-to-dir replacement)"
                                    ));
                                    win_rel_segs.pop();
                                    continue;
                                }
                            } else {
                                ctx.warnings.push(format!(
                                    "[win-bridge] conflict: preserved concurrently created Linux file `/workspace/{linux_dir_rel}` (skipped Windows directory creation)"
                                ));
                                win_rel_segs.pop();
                                continue;
                            }
                        }
                    }
                    let _ = ensure_dir_nofollow_at(&parent_fd, leaf, Mode::from_raw_mode(0o755))?;
                    let linux_leaf = (*leaf).to_string();
                    ctx.seen_linux_dirs.insert(linux_dir_rel);
                    linux_rel_segs.push(linux_leaf);
                    recurse_back(
                        &sub_fd,
                        win_rel_segs,
                        linux_rel_segs,
                        in_excluded_override || excluded_dir,
                        depth + 1,
                        ctx,
                    )?;
                    linux_rel_segs.pop();
                    win_rel_segs.pop();
                    continue;
                }

                // Regular file inside AC\Work!
                win_rel_segs.pop();
                ctx.file_count += 1;
                if ctx.file_count > ctx.limits.max_files {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "staged sync-back exceeded max file cap ({} files)",
                        ctx.limits.max_files
                    )));
                }

                let ac_file_fd = openat(
                    win_dir_fd,
                    name.as_str(),
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    BerthError::StrictIsolationUnavailable(format!(
                        "refusing symlinked/unreadable `{win_rel}` in staged AC\\Work: {e}"
                    ))
                })?;
                let win_st = fstat(&ac_file_fd)
                    .map_err(|e| BerthError::Io(format!("fstat `{win_rel}` in AC\\Work: {e}")))?;
                if !rustix::fs::FileType::from_raw_mode(win_st.st_mode).is_file() {
                    continue;
                }
                let win_len = win_st.st_size.max(0) as u64;
                if win_len > ctx.limits.max_single_file {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "staged output file `{win_rel}` exceeds {}-byte single-file cap",
                        ctx.limits.max_single_file
                    )));
                }
                if ctx.total_bytes.saturating_add(win_len) > ctx.limits.max_total_bytes {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "staged sync-back exceeded {}-byte total size cap",
                        ctx.limits.max_total_bytes
                    )));
                }

                // Preserve exact original Linux casing (both file leaf AND resolved parent dirs!).
                let default_linux_rel = if linux_rel_segs.is_empty() {
                    name.clone()
                } else {
                    format!("{}/{name}", linux_rel_segs.join("/"))
                };
                let linux_rel = ctx
                    .snapshot
                    .rel_lower_to_linux_rel
                    .get(&rel_lower)
                    .cloned()
                    .unwrap_or(default_linux_rel);
                ctx.seen_linux_files.insert(linux_rel.clone());

                let mut ac_file = fs::File::from(ac_file_fd);
                let prev_opt = ctx.snapshot.pre_exec_files.get(&linux_rel);
                let mut unchanged_entry: Option<StagedFileEntry> = None;

                if let Some(prev) = prev_opt {
                    // Compare strictly within the Windows/DrvFs clock domain (`prev.win`), NEVER ext4!
                    if win_len == prev.win.len {
                        let mtime_same = win_st.st_mtime as i64 == prev.win.mtime_sec
                            && win_st.st_mtime_nsec as i64 == prev.win.mtime_nsec;
                        let in_racy_window = ((win_st.st_mtime as i64) - prev.win.mtime_sec).abs()
                            <= 2
                            || (ctx.now_sec - prev.win.mtime_sec).abs() <= 2
                            || win_st.st_mtime_nsec == 0;
                        let must_hash = !mtime_same
                            || in_racy_window
                            || win_len <= STAGED_ALWAYS_HASH_UP_TO_BYTES;
                        if !must_hash {
                            unchanged_entry = Some(prev.clone());
                        } else {
                            let (cur_sha, actual_len) = sha256_file_capped(
                                &mut ac_file,
                                ctx.limits.max_single_file,
                                &linux_rel,
                            )?;
                            if actual_len == prev.win.len && cur_sha == prev.win.sha256 {
                                unchanged_entry = Some(StagedFileEntry {
                                    linux: prev.linux.clone(),
                                    win: WinFileStamp {
                                        len: actual_len,
                                        mtime_sec: win_st.st_mtime as i64,
                                        mtime_nsec: win_st.st_mtime_nsec as i64,
                                        sha256: cur_sha,
                                    },
                                });
                            }
                        }
                    }
                }

                if let Some(kept) = unchanged_entry {
                    ctx.total_bytes = ctx.total_bytes.saturating_add(kept.win.len);
                    ctx.updated_files.insert(linux_rel, kept);
                    continue;
                }

                // File is NEW or MODIFIED on Windows -> verify no concurrent Linux edit conflict
                // before writing back atomically into `pinned_ws_fd`!
                let segs: Vec<&str> = linux_rel.split('/').collect();
                let Some((leaf, parent_segs)) = segs.split_last() else {
                    continue;
                };
                if parent_segs
                    .iter()
                    .any(|s| is_always_blocked_staged_segment(s))
                    || is_always_blocked_staged_segment(leaf)
                {
                    continue;
                }
                let dest_dir_fd = walk_create_parent_dir_nofollow(
                    ctx.pinned_ws_fd,
                    parent_segs,
                    Mode::from_raw_mode(0o755),
                )?;

                // Preserve existing regular file permissions (stripping setuid/setgid/sticky),
                // default new files to 0644, REFUSE non-regular destinations (symlinks/FIFOs/
                // sockets/devices/untracked dirs), support unmodified pre-exec dir->file
                // replacement, and guard publication against concurrent Linux edits!
                let (preserve_mode, publish_guard) = if let Some(prev) = prev_opt {
                    if !linux_file_matches_pre_exec(
                        &dest_dir_fd,
                        leaf,
                        &prev.linux,
                        ctx.limits.max_single_file,
                        &linux_rel,
                    )? {
                        ctx.warnings.push(format!(
                            "[win-bridge] conflict: preserved concurrent Linux edit to `/workspace/{linux_rel}` (skipped Windows write-back)"
                        ));
                        continue;
                    }
                    match statat(&dest_dir_fd, *leaf, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(dst_st) => {
                            if !rustix::fs::FileType::from_raw_mode(dst_st.st_mode).is_file() {
                                return Err(BerthError::StrictIsolationUnavailable(format!(
                                    "refusing to overwrite non-regular Linux entry `{linux_rel}` during staged sync-back"
                                )));
                            }
                            (
                                Mode::from_raw_mode(dst_st.st_mode & 0o777),
                                AtomicPublishGuard::ExpectUnchanged(&prev.linux),
                            )
                        }
                        Err(Errno::NOENT) => {
                            ctx.warnings.push(format!(
                                "[win-bridge] conflict: preserved concurrent Linux removal of `/workspace/{linux_rel}` (skipped Windows write-back)"
                            ));
                            continue;
                        }
                        Err(e) => {
                            return Err(BerthError::Io(format!(
                                "statat Linux dest `{linux_rel}`: {e}"
                            )));
                        }
                    }
                } else {
                    match statat(&dest_dir_fd, *leaf, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(dst_st) => {
                            let dft = rustix::fs::FileType::from_raw_mode(dst_st.st_mode);
                            if dft.is_dir() && ctx.snapshot.pre_exec_dirs.contains(&linux_rel) {
                                // Windows replaced a previously synced directory with a regular file:
                                // 1) Stage + fsync the replacement file into a sibling temp file FIRST
                                //    so any copy/cap/IO failure leaves the Linux directory untouched!
                                let remaining =
                                    ctx.limits.max_total_bytes.saturating_sub(ctx.total_bytes);
                                let (tmp_name, new_sha, copied_len, _staged_st) =
                                    stage_temp_file_at(
                                        &mut ac_file,
                                        &dest_dir_fd,
                                        Mode::from_raw_mode(0o644),
                                        ctx.limits.max_single_file,
                                        remaining,
                                        true,
                                        false,
                                        &linux_rel,
                                    )?;
                                // 2) Retire the Linux directory ONLY if its entire live subtree is
                                //    exclusively unmodified pre-exec files/subdirs!
                                let retired =
                                    match try_retire_unmodified_pre_exec_dir_for_file_replacement(
                                        ctx.pinned_ws_fd,
                                        &dest_dir_fd,
                                        leaf,
                                        &linux_rel,
                                        ctx.snapshot,
                                        ctx.limits.max_single_file,
                                        &mut ctx.retired_pre_exec_files,
                                        &mut ctx.retired_pre_exec_dirs,
                                    ) {
                                        Ok(v) => v,
                                        Err(err) => {
                                            let _ = unlinkat(
                                                &dest_dir_fd,
                                                tmp_name.as_str(),
                                                AtFlags::empty(),
                                            );
                                            return Err(err);
                                        }
                                    };
                                if !retired {
                                    let _ =
                                        unlinkat(&dest_dir_fd, tmp_name.as_str(), AtFlags::empty());
                                    // Preserve ALL pre-exec files & subdirs inside this conflict-blocked
                                    // directory during the post-walk deletion pass!
                                    ctx.preserved_dir_prefixes.insert(linux_rel.clone());
                                    ctx.warnings.push(format!(
                                        "[win-bridge] conflict: preserved Linux directory `/workspace/{linux_rel}` with untracked or concurrently modified contents (skipped Windows dir-to-file replacement)"
                                    ));
                                    continue;
                                }
                                // 3) Publish the already-staged temp file atomically via RENAME_NOREPLACE!
                                match renameat_with(
                                    &dest_dir_fd,
                                    tmp_name.as_str(),
                                    &dest_dir_fd,
                                    *leaf,
                                    RenameFlags::NOREPLACE,
                                ) {
                                    Ok(()) => {}
                                    Err(Errno::EXIST) => {
                                        let _ = unlinkat(
                                            &dest_dir_fd,
                                            tmp_name.as_str(),
                                            AtFlags::empty(),
                                        );
                                        ctx.warnings.push(format!(
                                            "[win-bridge] conflict: preserved concurrent Linux change to `/workspace/{linux_rel}` (skipped Windows write-back)"
                                        ));
                                        continue;
                                    }
                                    Err(e) => {
                                        let _ = unlinkat(
                                            &dest_dir_fd,
                                            tmp_name.as_str(),
                                            AtFlags::empty(),
                                        );
                                        return Err(BerthError::Io(format!(
                                            "renameat2(NOREPLACE) `{linux_rel}`: {e}"
                                        )));
                                    }
                                }
                                let linux_st =
                                    statat(&dest_dir_fd, *leaf, AtFlags::SYMLINK_NOFOLLOW)
                                        .map_err(|e| {
                                            BerthError::Io(format!(
                                                "post-rename stat `{linux_rel}`: {e}"
                                            ))
                                        })?;
                                ctx.total_bytes = ctx.total_bytes.saturating_add(copied_len);
                                ctx.updated_files.insert(
                                    linux_rel,
                                    StagedFileEntry {
                                        linux: LinuxFileStamp {
                                            dev: linux_st.st_dev,
                                            ino: linux_st.st_ino,
                                            len: linux_st.st_size.max(0) as u64,
                                            mtime_sec: linux_st.st_mtime as i64,
                                            mtime_nsec: linux_st.st_mtime_nsec as i64,
                                            sha256: new_sha,
                                        },
                                        win: WinFileStamp {
                                            len: copied_len,
                                            mtime_sec: win_st.st_mtime as i64,
                                            mtime_nsec: win_st.st_mtime_nsec as i64,
                                            sha256: new_sha,
                                        },
                                    },
                                );
                                continue;
                            } else if !dft.is_file() {
                                return Err(BerthError::StrictIsolationUnavailable(format!(
                                    "refusing to overwrite non-regular Linux entry `{linux_rel}` during staged sync-back"
                                )));
                            } else {
                                ctx.warnings.push(format!(
                                    "[win-bridge] conflict: preserved concurrently created Linux file `/workspace/{linux_rel}` (skipped Windows write-back)"
                                ));
                                continue;
                            }
                        }
                        Err(Errno::NOENT) => {
                            (Mode::from_raw_mode(0o644), AtomicPublishGuard::NoReplace)
                        }
                        Err(e) => {
                            return Err(BerthError::Io(format!(
                                "statat Linux dest `{linux_rel}`: {e}"
                            )));
                        }
                    }
                };

                let remaining = ctx.limits.max_total_bytes.saturating_sub(ctx.total_bytes);
                let (new_sha, copied_len, linux_st) = match copy_file_atomic_at(
                    &mut ac_file,
                    &dest_dir_fd,
                    leaf,
                    preserve_mode,
                    ctx.limits.max_single_file,
                    remaining,
                    true,
                    false,
                    publish_guard,
                    &linux_rel,
                )? {
                    AtomicCopyResult::Published(sha, len, st) => (sha, len, st),
                    AtomicCopyResult::Conflict => {
                        ctx.warnings.push(format!(
                            "[win-bridge] conflict: preserved concurrent Linux change to `/workspace/{linux_rel}` (skipped Windows write-back)"
                        ));
                        continue;
                    }
                };
                ctx.total_bytes = ctx.total_bytes.saturating_add(copied_len);
                ctx.updated_files.insert(
                    linux_rel,
                    StagedFileEntry {
                        linux: LinuxFileStamp {
                            dev: linux_st.st_dev,
                            ino: linux_st.st_ino,
                            len: linux_st.st_size.max(0) as u64,
                            mtime_sec: linux_st.st_mtime as i64,
                            mtime_nsec: linux_st.st_mtime_nsec as i64,
                            sha256: new_sha,
                        },
                        win: WinFileStamp {
                            len: copied_len,
                            mtime_sec: win_st.st_mtime as i64,
                            mtime_nsec: win_st.st_mtime_nsec as i64,
                            sha256: new_sha,
                        },
                    },
                );
            }
            Ok(())
        }

        let now_sec = now_unix_secs();
        let mut ctx = SyncBackCtx {
            pinned_ws_fd,
            snapshot,
            now_sec,
            limits,
            file_count: 0,
            total_bytes: 0,
            seen_linux_files: HashSet::new(),
            seen_linux_dirs: BTreeSet::new(),
            retired_pre_exec_files: HashSet::new(),
            retired_pre_exec_dirs: HashSet::new(),
            preserved_dir_prefixes: HashSet::new(),
            updated_files: HashMap::new(),
            warnings: Vec::new(),
        };

        let mut win_rel_segs = Vec::new();
        let mut linux_rel_segs = Vec::new();
        recurse_back(
            &staged.ac_work_fd,
            &mut win_rel_segs,
            &mut linux_rel_segs,
            false,
            0,
            &mut ctx,
        )?;

        // Delete Linux files ONLY if they were in pre-exec `synced_manifest`, are now absent
        // from `AC\Work`, were not already retired by file<->dir replacement, are NOT under a
        // conflict-preserved directory prefix, are NOT excluded/skipped, AND `statat(SYMLINK_NOFOLLOW)`
        // still matches pre-exec Linux state!
        for (old_rel, old_entry) in &snapshot.pre_exec_files {
            if ctx.seen_linux_files.contains(old_rel)
                || ctx.retired_pre_exec_files.contains(old_rel)
                || is_under_exact_prefix(old_rel, &ctx.preserved_dir_prefixes)
            {
                continue;
            }
            if is_under_skipped_set(&ntfs_fold_key(old_rel), &snapshot.skipped_lower) {
                continue;
            }
            let segs: Vec<&str> = old_rel.split('/').collect();
            let Some((leaf, parent_segs)) = segs.split_last() else {
                continue;
            };
            if parent_segs
                .iter()
                .any(|s| is_always_blocked_staged_segment(s))
                || is_always_blocked_staged_segment(leaf)
            {
                continue;
            }
            if let Some(parent_fd) = walk_open_parent_dir_nofollow(pinned_ws_fd, parent_segs)? {
                match linux_file_matches_pre_exec(
                    &parent_fd,
                    leaf,
                    &old_entry.linux,
                    limits.max_single_file,
                    old_rel,
                ) {
                    Ok(true) => {
                        let _ =
                            rustix::fs::unlinkat(&parent_fd, *leaf, rustix::fs::AtFlags::empty());
                    }
                    Ok(false) => {
                        if rustix::fs::statat(
                            &parent_fd,
                            *leaf,
                            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                        )
                        .is_ok()
                        {
                            ctx.warnings.push(format!(
                                "[win-bridge] conflict: preserved concurrent Linux edit to `/workspace/{old_rel}` (skipped Windows delete)"
                            ));
                        }
                    }
                    Err(_) => {
                        ctx.warnings.push(format!(
                            "[win-bridge] conflict: refused to delete non-regular Linux entry `/workspace/{old_rel}`"
                        ));
                    }
                }
            }
        }

        // Clean up empty directories that existed pre-exec and were removed inside Windows (deepest-first).
        let mut removed_dirs: Vec<String> = snapshot
            .pre_exec_dirs
            .iter()
            .filter(|d| {
                !ctx.seen_linux_dirs.contains(*d)
                    && !ctx.retired_pre_exec_dirs.contains(*d)
                    && !is_under_exact_prefix(d, &ctx.preserved_dir_prefixes)
                    && !is_under_skipped_set(&ntfs_fold_key(d), &snapshot.skipped_lower)
            })
            .cloned()
            .collect();
        removed_dirs.sort_by(|a, b| {
            b.matches('/')
                .count()
                .cmp(&a.matches('/').count())
                .then_with(|| b.cmp(a))
        });
        for old_dir in removed_dirs {
            let segs: Vec<&str> = old_dir.split('/').collect();
            if let Some((leaf, parent_segs)) = segs.split_last() {
                if let Some(parent_fd) = walk_open_parent_dir_nofollow(pinned_ws_fd, parent_segs)? {
                    let _ = rustix::fs::unlinkat(&parent_fd, *leaf, rustix::fs::AtFlags::REMOVEDIR);
                }
            }
        }

        staged.synced_files = ctx.updated_files;
        staged.synced_dirs = ctx.seen_linux_dirs;
        staged.last_sync_sec = Some(now_sec);
        Ok(ctx.warnings)
    }

    // -----------------------------------------------------------------------
    // Lazy Windows Initialization & Cross-OS DrvFs Inode Proof
    // -----------------------------------------------------------------------

    fn sanitize_pre_init_guest_error(err: &BerthError) -> String {
        let low = err.to_string().to_ascii_lowercase();
        if low.contains("shutting down") {
            "bridge is shutting down".into()
        } else if low.contains("runner cache") {
            "Windows bridge initialization failed: workspace or mount overlaps Windows runner cache"
                .into()
        } else if low.contains("packages") {
            "Windows bridge initialization failed: workspace or mount overlaps Windows AppContainer packages directory"
                .into()
        } else if low.contains("csc.exe") || low.contains(".net framework") {
            "Windows bridge initialization failed: Windows .NET Framework compiler unavailable"
                .into()
        } else if low.contains("localappdata") {
            "Windows bridge initialization failed: unable to resolve Windows local app data path"
                .into()
        } else if low.contains("acl") || low.contains("setsecurityinfo") {
            "Windows bridge initialization failed: workspace ACL setup failed".into()
        } else if low.contains("appcontainer") || low.contains("profile") {
            "Windows bridge initialization failed: Windows AppContainer setup failed".into()
        } else {
            "Windows bridge initialization failed (host-side setup error)".into()
        }
    }

    /// Mathematical cross-OS DrvFs inode binding: calibrates DrvFs 9P inode offset from
    /// `/mnt/<drive>` vs `<DRIVE>:\` (`offset == 0 || 2`) and proves
    /// `pinned_fd.st_ino == ws_fid_lo + offset` AND `fstat == metadata`!
    fn verify_drvfs_cross_os_inode_binding(
        canon_drvfs_path: &Path,
        pinned_fd: &rustix::fd::OwnedFd,
        win_final: &str,
        ws_file_id: &str,
        vol_root_file_id: &str,
    ) -> Result<(), BerthError> {
        let fd_st = rustix::fs::fstat(pinned_fd)
            .map_err(|e| BerthError::Io(format!("fstat pinned DrvFs fd: {e}")))?;
        let Some((ws_vol, ws_fid_lo, ws_fid_hi)) = parse_win_file_id(ws_file_id) else {
            return Err(BerthError::StrictIsolationUnavailable(
                "Windows probe did not return a valid FILE_ID_INFO; failing closed".into(),
            ));
        };
        let Some((vr_vol, vr_fid_lo, _vr_fid_hi)) = parse_win_file_id(vol_root_file_id) else {
            return Err(BerthError::StrictIsolationUnavailable(
                "Windows probe did not return a valid volume root FILE_ID_INFO; failing closed"
                    .into(),
            ));
        };
        if ws_vol != vr_vol {
            return Err(BerthError::StrictIsolationUnavailable(
                "FILE_ID_INFO volume serial diverged from drive root; failing closed".into(),
            ));
        }
        let canon_str = canon_drvfs_path.to_string_lossy();
        let linux_drive_letter = canon_str
            .as_bytes()
            .get(5)
            .map(|b| (*b as char).to_ascii_lowercase())
            .unwrap_or_default();
        let win_drive_letter = win_final
            .as_bytes()
            .first()
            .map(|b| (*b as char).to_ascii_lowercase())
            .unwrap_or_default();
        if linux_drive_letter != win_drive_letter {
            return Err(BerthError::StrictIsolationUnavailable(
                "Windows drive letter diverged from pinned Linux DrvFs mount; failing closed"
                    .into(),
            ));
        }
        let linux_drive_root = PathBuf::from(format!("/mnt/{linux_drive_letter}"));
        let drive_root_st_ino = fs::metadata(&linux_drive_root)?.ino();
        let drvfs_ino_offset = drive_root_st_ino.wrapping_sub(vr_fid_lo);
        if drvfs_ino_offset != 0 && drvfs_ino_offset != 2 {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "unexpected DrvFs inode offset ({drvfs_ino_offset}) on `{}`; refusing unverified cross-OS binding",
                linux_drive_root.display()
            )));
        }
        let expected_linux_ino = ws_fid_lo.wrapping_add(drvfs_ino_offset);
        if ws_fid_hi != 0 || expected_linux_ino != fd_st.st_ino {
            return Err(BerthError::StrictIsolationUnavailable(format!(
                "Windows FILE_ID_INFO (`{ws_file_id}`) did not match pinned Linux DrvFs inode (`{}`); failing closed",
                fd_st.st_ino
            )));
        }
        let path_meta = fs::metadata(canon_drvfs_path)?;
        if fd_st.st_dev != path_meta.dev() || fd_st.st_ino != path_meta.ino() {
            return Err(BerthError::StrictIsolationUnavailable(
                "pinned DrvFs descriptor dev/ino diverged from canonical path; failing closed"
                    .into(),
            ));
        }
        Ok(())
    }

    fn build_host_facts_and_sanitizer(
        state: &SharedBridgeState,
        kv: &BTreeMap<String, String>,
        win_ws_root: &str,
        win_ac_folder: &str,
        win_ac_folder_short: &str,
        ac_sid: &str,
        profile_name: &str,
    ) -> WinOutputSanitizer {
        let mut host_ips: Vec<String> = kv
            .get("HOST_IPS")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let mut host_macs: Vec<String> = kv
            .get("HOST_MACS")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        collect_linux_net_facts(&mut host_ips, &mut host_macs);

        let mut extra_secrets = state.extra_secrets.clone();
        extra_secrets.push(profile_name.to_string());

        let facts = WinHostFacts {
            win_ws_root: win_ws_root.to_string(),
            win_ws_short: kv.get("WS_SHORT").cloned().unwrap_or_default(),
            win_ac_folder: win_ac_folder.to_string(),
            win_ac_folder_short: win_ac_folder_short.to_string(),
            win_userprofile: kv.get("USERPROFILE").cloned().unwrap_or_default(),
            win_userprofile_short: kv.get("USERPROFILE_SHORT").cloned().unwrap_or_default(),
            win_username: kv.get("USERNAME").cloned().unwrap_or_default(),
            win_computername: kv.get("COMPUTERNAME").cloned().unwrap_or_default(),
            win_user_sid: kv.get("USER_SID").cloned().unwrap_or_default(),
            win_ac_sid: ac_sid.to_string(),
            win_machine_guid: kv.get("MACHINE_GUID").cloned().unwrap_or_default(),
            win_tz_id: kv.get("TZ_ID").cloned().unwrap_or_default(),
            win_tz_std: kv.get("TZ_STD").cloned().unwrap_or_default(),
            win_tz_dst: kv.get("TZ_DST").cloned().unwrap_or_default(),
            wsl_distro_name: std::env::var("WSL_DISTRO_NAME").unwrap_or_default(),
            linux_real_home: state.real_home.to_string_lossy().into_owned(),
            cage_hostname: state.cage_hostname.clone(),
            cage_timezone: state.cage_timezone.clone(),
            host_ips,
            host_macs,
            extra_secrets,
        };
        let guest_ws = state
            .canon_ws
            .to_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(GUEST_WORKSPACE_ROOT);
        let guest_home = state
            .real_home
            .to_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("/home/dev");
        WinOutputSanitizer::with_guest_paths(&facts, guest_ws, guest_home)
    }

    fn initialize_windows_env(
        state: &SharedBridgeState,
    ) -> Result<(InitializedWinEnv, StartRollbackGuard), BerthError> {
        let check_not_shutdown = || -> Result<(), BerthError> {
            if state.shutdown.load(Ordering::Acquire) {
                Err(BerthError::Io("bridge is shutting down".into()))
            } else {
                Ok(())
            }
        };
        check_not_shutdown()?;

        let (runner_wsl_path, runner_sha256) = ensure_authenticated_runner(
            &state.state_dir,
            &state.canon_ws,
            state.pinned_ws_dev_ino,
            &state.writable_ext_dirs,
            Some(&state.shutdown),
        )?;
        check_not_shutdown()?;

        // Sweep dead/SIGKILLed sessions using ONLY the SHA-256-authenticated runner!
        sweep_dead_sessions(
            &state.state_dir,
            &runner_wsl_path,
            &runner_sha256,
            Some(&state.shutdown),
        )?;
        check_not_shutdown()?;

        let mut acct_h = Sha256::new();
        acct_h.update(state.account_key.as_bytes());
        let acct_dig = acct_h.finalize();
        let acct_hex = format!("{:02x}{:02x}{:02x}", acct_dig[0], acct_dig[1], acct_dig[2]);
        let rand32 = read_urandom_hex(16)?;
        let profile_name = format!("{BRIDGE_PROFILE_PREFIX}.{acct_hex}.{rand32}");
        let my_pid = std::process::id();
        let my_ticks = proc_start_ticks(my_pid).unwrap_or(0);

        match state.mode {
            WorkspaceMode::DirectNtfs => {
                let win_ws_raw = wslpath_to_windows(&state.canon_ws)?;
                if win_ws_raw.starts_with(r"\\")
                    || win_ws_raw.len() < 3
                    || win_ws_raw.as_bytes()[1] != b':'
                {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "DirectNtfs workspace requires a local Windows drive path, got `{win_ws_raw}`"
                    )));
                }
                check_not_shutdown()?;

                let probe_out = run_authenticated_runner_cancellable(
                    &state.state_dir,
                    &runner_wsl_path,
                    &runner_sha256,
                    &["--probe", &win_ws_raw],
                    Some(&state.shutdown),
                )?;
                if !probe_out.status.success() {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "Windows AppContainer workspace probe failed: {}",
                        String::from_utf8_lossy(&probe_out.stderr).trim()
                    )));
                }
                let probe_kv = parse_b64_kv_output(&probe_out.stdout);
                let win_ws_root = probe_kv
                    .get("WS_FINAL")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(win_ws_raw);
                let ws_file_id = probe_kv.get("WS_FILE_ID").cloned().unwrap_or_default();
                let vol_root_file_id = probe_kv
                    .get("VOL_ROOT_FILE_ID")
                    .cloned()
                    .unwrap_or_default();
                verify_drvfs_cross_os_inode_binding(
                    &state.canon_ws,
                    &state.pinned_ws_fd,
                    &win_ws_root,
                    &ws_file_id,
                    &vol_root_file_id,
                )?;
                // Re-verify pinned FD still equals start()-time dev/ino!
                let fd_st_after = rustix::fs::fstat(&state.pinned_ws_fd).map_err(|e| {
                    BerthError::Io(format!("post-probe fstat pinned workspace fd: {e}"))
                })?;
                if (fd_st_after.st_dev, fd_st_after.st_ino) != state.pinned_ws_dev_ino {
                    return Err(BerthError::StrictIsolationUnavailable(
                        "pinned workspace descriptor dev/ino changed during probe; failing closed"
                            .into(),
                    ));
                }

                let win_system_root = probe_kv
                    .get("SYSTEM_ROOT")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| r"C:\Windows".to_string());
                let win_safe_path = probe_kv
                    .get("SAFE_PATH")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        format!(
                            r"{win_system_root}\System32;{win_system_root};{win_system_root}\System32\WindowsPowerShell\v1.0"
                        )
                    });
                let win_safe_include = probe_kv.get("SAFE_INCLUDE").cloned().unwrap_or_default();
                let win_safe_lib = probe_kv.get("SAFE_LIB").cloned().unwrap_or_default();

                check_not_shutdown()?;
                record_session_ledger_entry(
                    &state.state_dir,
                    SessionLedgerEntry {
                        pid: my_pid,
                        proc_start_ticks: my_ticks,
                        profile_name: profile_name.clone(),
                        ac_sid: String::new(),
                        win_ws_root: win_ws_root.clone(),
                        ws_file_id: ws_file_id.clone(),
                        staged_ext4: false,
                    },
                    Some(&state.shutdown),
                )?;

                let mut rollback = StartRollbackGuard {
                    armed: true,
                    state_dir: state.state_dir.clone(),
                    runner_wsl_path: runner_wsl_path.clone(),
                    runner_sha256: runner_sha256.clone(),
                    profile_name: profile_name.clone(),
                    ac_sid: None,
                    win_ws_root: Some(win_ws_root.clone()),
                    ws_file_id: ws_file_id.clone(),
                    acl_granted: false,
                    ledger_recorded: true,
                };

                let init_out = run_authenticated_runner_cancellable(
                    &state.state_dir,
                    &runner_wsl_path,
                    &runner_sha256,
                    &["--init", &profile_name],
                    Some(&state.shutdown),
                )?;
                if !init_out.status.success() {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "failed to create fresh zero-network Windows AppContainer profile `{profile_name}`: {}",
                        String::from_utf8_lossy(&init_out.stderr).trim()
                    )));
                }

                let init_kv = parse_b64_kv_output(&init_out.stdout);
                let ac_sid = init_kv.get("SID").cloned().unwrap_or_default();
                let win_ac_folder = init_kv.get("AC_FOLDER").cloned().unwrap_or_default();
                let win_ac_folder_short =
                    init_kv.get("AC_FOLDER_SHORT").cloned().unwrap_or_default();
                if !ac_sid.starts_with("S-1-15-2-") || win_ac_folder.is_empty() {
                    return Err(BerthError::StrictIsolationUnavailable(
                        "Windows AppContainer profile initialization returned invalid SID/folder"
                            .into(),
                    ));
                }
                rollback.ac_sid = Some(ac_sid.clone());
                update_session_ledger_metadata(
                    &state.state_dir,
                    &profile_name,
                    &ac_sid,
                    None,
                    None,
                    Some(&state.shutdown),
                )?;

                // Arm rollback BEFORE `--grant-acl` so even a mid-grant crash revokes ACL!
                rollback.acl_granted = true;
                grant_workspace_acl_authenticated(
                    &state.state_dir,
                    &runner_wsl_path,
                    &runner_sha256,
                    &win_ws_root,
                    &ac_sid,
                    &ws_file_id,
                    Some(&state.shutdown),
                )?;

                let sanitizer = build_host_facts_and_sanitizer(
                    state,
                    &probe_kv,
                    &win_ws_root,
                    &win_ac_folder,
                    &win_ac_folder_short,
                    &ac_sid,
                    &profile_name,
                );

                Ok((
                    InitializedWinEnv {
                        profile_name,
                        ac_sid,
                        needs_acl: true,
                        runner_wsl_path,
                        runner_sha256,
                        win_ws_root,
                        ws_file_id,
                        win_ac_folder,
                        win_system_root,
                        win_safe_path,
                        win_safe_include,
                        win_safe_lib,
                        sanitizer,
                        staged: None,
                    },
                    rollback,
                ))
            }
            WorkspaceMode::StagedExt4 => {
                check_not_shutdown()?;
                // Write-ahead ledger entry BEFORE `--init --staged` so even SIGKILL is swept!
                record_session_ledger_entry(
                    &state.state_dir,
                    SessionLedgerEntry {
                        pid: my_pid,
                        proc_start_ticks: my_ticks,
                        profile_name: profile_name.clone(),
                        ac_sid: String::new(),
                        win_ws_root: String::new(),
                        ws_file_id: String::new(),
                        staged_ext4: true,
                    },
                    Some(&state.shutdown),
                )?;

                // Declare rollback BEFORE opening `ac_work_fd` so on error `ac_work_fd` drops
                // FIRST and `StartRollbackGuard::drop` runs `--cleanup` with zero open handles!
                let mut rollback = StartRollbackGuard {
                    armed: true,
                    state_dir: state.state_dir.clone(),
                    runner_wsl_path: runner_wsl_path.clone(),
                    runner_sha256: runner_sha256.clone(),
                    profile_name: profile_name.clone(),
                    ac_sid: None,
                    win_ws_root: None,
                    ws_file_id: String::new(),
                    acl_granted: false,
                    ledger_recorded: true,
                };

                let init_out = run_authenticated_runner_cancellable(
                    &state.state_dir,
                    &runner_wsl_path,
                    &runner_sha256,
                    &["--init", &profile_name, "--staged"],
                    Some(&state.shutdown),
                )?;
                if !init_out.status.success() {
                    return Err(BerthError::StrictIsolationUnavailable(format!(
                        "failed to initialize staged zero-network Windows AppContainer profile `{profile_name}`: {}",
                        String::from_utf8_lossy(&init_out.stderr).trim()
                    )));
                }

                let init_kv = parse_b64_kv_output(&init_out.stdout);
                let ac_sid = init_kv.get("SID").cloned().unwrap_or_default();
                let win_ac_folder = init_kv.get("AC_FOLDER").cloned().unwrap_or_default();
                let win_ac_folder_short =
                    init_kv.get("AC_FOLDER_SHORT").cloned().unwrap_or_default();
                let win_ws_root = init_kv.get("WS_FINAL").cloned().unwrap_or_default();
                let ws_file_id = init_kv.get("WS_FILE_ID").cloned().unwrap_or_default();
                let vol_root_file_id = init_kv.get("VOL_ROOT_FILE_ID").cloned().unwrap_or_default();
                if !ac_sid.starts_with("S-1-15-2-")
                    || win_ac_folder.is_empty()
                    || win_ws_root.is_empty()
                    || !is_valid_win_file_id(&ws_file_id)
                {
                    return Err(BerthError::StrictIsolationUnavailable(
                        "staged Windows AppContainer initialization returned invalid SID/AC\\Work metadata"
                            .into(),
                    ));
                }
                let expected_ac_work = format!("{}\\Work", win_ac_folder.trim_end_matches('\\'));
                if !win_ws_root.eq_ignore_ascii_case(&expected_ac_work) {
                    return Err(BerthError::StrictIsolationUnavailable(
                        "staged AC\\Work path diverged from AppContainer folder; failing closed"
                            .into(),
                    ));
                }
                rollback.ac_sid = Some(ac_sid.clone());
                update_session_ledger_metadata(
                    &state.state_dir,
                    &profile_name,
                    &ac_sid,
                    Some(&win_ws_root),
                    Some(&ws_file_id),
                    Some(&state.shutdown),
                )?;

                let ac_folder_wsl = wslpath_to_linux(&win_ac_folder)?;
                let ac_work_wsl = wslpath_to_linux(&win_ws_root)?;
                check_protected_win_dir_no_overlap(
                    "Windows AppContainer directory",
                    &[&ac_folder_wsl, &ac_work_wsl],
                    &state.canon_ws,
                    state.pinned_ws_dev_ino,
                    &state.writable_ext_dirs,
                )?;

                let ac_work_fd = {
                    use rustix::fs::{CWD, Mode, OFlags, openat};
                    openat(
                        CWD,
                        &ac_work_wsl,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        BerthError::StrictIsolationUnavailable(format!(
                            "open staged AC\\Work directory with O_NOFOLLOW: {e}"
                        ))
                    })?
                };
                verify_drvfs_cross_os_inode_binding(
                    &ac_work_wsl,
                    &ac_work_fd,
                    &win_ws_root,
                    &ws_file_id,
                    &vol_root_file_id,
                )?;
                let ac_work_st = rustix::fs::fstat(&ac_work_fd)
                    .map_err(|e| BerthError::Io(format!("fstat staged AC\\Work fd: {e}")))?;
                let ac_work_dev_ino = (ac_work_st.st_dev, ac_work_st.st_ino);

                let win_system_root = init_kv
                    .get("SYSTEM_ROOT")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| r"C:\Windows".to_string());
                let win_safe_path = init_kv
                    .get("SAFE_PATH")
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        format!(
                            r"{win_system_root}\System32;{win_system_root};{win_system_root}\System32\WindowsPowerShell\v1.0"
                        )
                    });
                let win_safe_include = init_kv.get("SAFE_INCLUDE").cloned().unwrap_or_default();
                let win_safe_lib = init_kv.get("SAFE_LIB").cloned().unwrap_or_default();

                let sanitizer = build_host_facts_and_sanitizer(
                    state,
                    &init_kv,
                    &win_ws_root,
                    &win_ac_folder,
                    &win_ac_folder_short,
                    &ac_sid,
                    &profile_name,
                );
                let win_ac_work_len = win_ws_root.trim_end_matches('\\').encode_utf16().count();

                Ok((
                    InitializedWinEnv {
                        profile_name,
                        ac_sid,
                        needs_acl: false,
                        runner_wsl_path,
                        runner_sha256,
                        win_ws_root,
                        ws_file_id,
                        win_ac_folder,
                        win_system_root,
                        win_safe_path,
                        win_safe_include,
                        win_safe_lib,
                        sanitizer,
                        staged: Some(Mutex::new(StagedSyncState {
                            ac_work_fd,
                            ac_work_wsl,
                            ac_work_dev_ino,
                            win_ac_work_len,
                            synced_files: HashMap::new(),
                            synced_dirs: BTreeSet::new(),
                            last_sync_sec: None,
                            needs_reparse_audit: false,
                        })),
                    },
                    rollback,
                ))
            }
        }
    }

    fn ensure_initialized_inner(
        state: &SharedBridgeState,
    ) -> Result<Arc<InitializedWinEnv>, InitFailure> {
        if state.shutdown.load(Ordering::Acquire) {
            return Err(InitFailure {
                host_error: BerthError::Io("bridge is shutting down".into()),
                guest_message: "bridge is shutting down".into(),
                is_shutdown: true,
            });
        }
        let mut guard = state.lazy_win.lock().map_err(|_| InitFailure {
            host_error: BerthError::Io("win-bridge lazy init mutex poisoned".into()),
            guest_message: "Windows bridge internal state error".into(),
            is_shutdown: false,
        })?;
        match &*guard {
            LazyWinState::Ready(env) => return Ok(Arc::clone(env)),
            LazyWinState::Shutdown => {
                return Err(InitFailure {
                    host_error: BerthError::Io("bridge is shutting down".into()),
                    guest_message: "bridge is shutting down".into(),
                    is_shutdown: true,
                });
            }
            LazyWinState::Failed(msg) => {
                return Err(InitFailure {
                    host_error: BerthError::StrictIsolationUnavailable(msg.clone()),
                    guest_message: msg.clone(),
                    is_shutdown: false,
                });
            }
            LazyWinState::Uninitialized => {}
        }

        if state.shutdown.load(Ordering::Acquire) {
            *guard = LazyWinState::Shutdown;
            return Err(InitFailure {
                host_error: BerthError::Io("bridge is shutting down".into()),
                guest_message: "bridge is shutting down".into(),
                is_shutdown: true,
            });
        }

        match initialize_windows_env(state) {
            Ok((env, mut rollback)) => {
                // Re-check shutdown atomically under the same lock BEFORE disarming rollback!
                if state.shutdown.load(Ordering::Acquire) {
                    // Drop `env` FIRST so `ac_work_fd` closes before `rollback` runs `--cleanup`!
                    drop(env);
                    drop(rollback);
                    *guard = LazyWinState::Shutdown;
                    return Err(InitFailure {
                        host_error: BerthError::Io("bridge is shutting down".into()),
                        guest_message: "bridge is shutting down".into(),
                        is_shutdown: true,
                    });
                }
                rollback.disarm();
                let arc = Arc::new(env);
                *guard = LazyWinState::Ready(Arc::clone(&arc));
                Ok(arc)
            }
            Err(err) => {
                let is_shutdown = state.shutdown.load(Ordering::Acquire)
                    || err
                        .to_string()
                        .to_ascii_lowercase()
                        .contains("shutting down");
                let guest_msg = sanitize_pre_init_guest_error(&err);
                if is_shutdown {
                    *guard = LazyWinState::Shutdown;
                } else {
                    // Cache terminal init failure to prevent repeated `csc.exe` retry storms!
                    *guard = LazyWinState::Failed(guest_msg.clone());
                }
                Err(InitFailure {
                    host_error: err,
                    guest_message: guest_msg,
                    is_shutdown,
                })
            }
        }
    }

    fn execute_in_appcontainer(
        state: &SharedBridgeState,
        req: &WinBridgeRequest,
    ) -> WinBridgeResponse {
        if state.shutdown.load(Ordering::Acquire) {
            return WinBridgeResponse {
                ok: false,
                exit_code: 130,
                stdout: String::new(),
                stderr: "[win-bridge] bridge is shutting down\n".into(),
                blocked_reason: Some("bridge shutting down".into()),
                timed_out: false,
                truncated: false,
            };
        }

        let real_ws_str = state.canon_ws.to_str();

        // Fast Gate 1 checks BEFORE lazy Windows initialization (blocks bad probes in <1ms
        // without creating any AppContainer profile!).
        if let Err(denial) =
            inspect_command_policy_for_workspace(&req.program, &req.args, &req.cwd, real_ws_str)
        {
            return WinBridgeResponse {
                ok: false,
                exit_code: 126,
                stdout: String::new(),
                stderr: format!("{denial}\n"),
                blocked_reason: Some(denial.to_string()),
                timed_out: false,
                truncated: false,
            };
        }

        let cwd_segs = match resolve_and_validate_linux_cwd(
            &state.pinned_ws_fd,
            &req.cwd,
            real_ws_str,
        ) {
            Ok(s) => s,
            Err(denial) => {
                return WinBridgeResponse {
                    ok: false,
                    exit_code: 126,
                    stdout: String::new(),
                    stderr: format!("{denial}\n"),
                    blocked_reason: Some(denial.to_string()),
                    timed_out: false,
                    truncated: false,
                };
            }
        };

        let mut approved_scripts = match maybe_scan_workspace_script_for_workspace(
            &state.pinned_ws_fd,
            &cwd_segs,
            &req.program,
            &req.args,
            real_ws_str,
        ) {
            Ok(scripts) => scripts,
            Err(denial) => {
                return WinBridgeResponse {
                    ok: false,
                    exit_code: 126,
                    stdout: String::new(),
                    stderr: format!("{denial}\n"),
                    blocked_reason: Some(denial.to_string()),
                    timed_out: false,
                    truncated: false,
                };
            }
        };

        // Pre-validate guest workspace args against `pinned_ws_fd` (blocks symlinks/escapes
        // BEFORE lazy Windows init!).
        if let Err(denial) = translate_guest_arg_paths_for_workspace(
            &req.program,
            r"C:\__precheck__",
            real_ws_str,
            Some(&state.pinned_ws_fd),
        ) {
            return WinBridgeResponse {
                ok: false,
                exit_code: 126,
                stdout: String::new(),
                stderr: format!("{denial}\n"),
                blocked_reason: Some(denial.to_string()),
                timed_out: false,
                truncated: false,
            };
        }
        for a in &req.args {
            if let Err(denial) = translate_guest_arg_paths_for_workspace(
                a,
                r"C:\__precheck__",
                real_ws_str,
                Some(&state.pinned_ws_fd),
            ) {
                return WinBridgeResponse {
                    ok: false,
                    exit_code: 126,
                    stdout: String::new(),
                    stderr: format!("{denial}\n"),
                    blocked_reason: Some(denial.to_string()),
                    timed_out: false,
                    truncated: false,
                };
            }
        }

        // Lazy Windows AppContainer initialization on first valid `winexec` call!
        let env = match ensure_initialized_inner(state) {
            Ok(e) => e,
            Err(fail) => {
                return WinBridgeResponse {
                    ok: false,
                    exit_code: if fail.is_shutdown { 130 } else { 1 },
                    stdout: String::new(),
                    stderr: format!("[win-bridge] {}\n", fail.guest_message),
                    blocked_reason: if fail.is_shutdown {
                        Some("bridge shutting down".into())
                    } else {
                        None
                    },
                    timed_out: false,
                    truncated: false,
                };
            }
        };

        let mapped_program = match translate_guest_arg_paths_for_workspace(
            &req.program,
            &env.win_ws_root,
            real_ws_str,
            Some(&state.pinned_ws_fd),
        ) {
            Ok(p) => p,
            Err(denial) => {
                return WinBridgeResponse {
                    ok: false,
                    exit_code: 126,
                    stdout: String::new(),
                    stderr: format!("{denial}\n"),
                    blocked_reason: Some(denial.to_string()),
                    timed_out: false,
                    truncated: false,
                };
            }
        };
        let mut mapped_args = Vec::with_capacity(req.args.len());
        for a in &req.args {
            match translate_guest_arg_paths_for_workspace(
                a,
                &env.win_ws_root,
                real_ws_str,
                Some(&state.pinned_ws_fd),
            ) {
                Ok(ma) => mapped_args.push(ma),
                Err(denial) => {
                    return WinBridgeResponse {
                        ok: false,
                        exit_code: 126,
                        stdout: String::new(),
                        stderr: format!("{denial}\n"),
                        blocked_reason: Some(denial.to_string()),
                        timed_out: false,
                        truncated: false,
                    };
                }
            }
        }

        let mut win_work_dir = env.win_ws_root.trim_end_matches('\\').to_string();
        for seg in &cwd_segs {
            win_work_dir.push('\\');
            win_work_dir.push_str(seg);
        }

        let Some(_permit) = state.concurrency.acquire_timeout(Duration::from_secs(5)) else {
            return WinBridgeResponse {
                ok: false,
                exit_code: 126,
                stdout: String::new(),
                stderr: format!(
                    "[win-bridge] too many concurrent Windows executions (max {MAX_CONCURRENT_EXECS})\n"
                ),
                blocked_reason: Some("concurrency limit reached".into()),
                timed_out: false,
                truncated: false,
            };
        };

        // Re-check shutdown immediately AFTER acquiring concurrency permit (closes shutdown race).
        if state.shutdown.load(Ordering::Acquire) {
            return WinBridgeResponse {
                ok: false,
                exit_code: 130,
                stdout: String::new(),
                stderr: "[win-bridge] bridge is shutting down\n".into(),
                blocked_reason: Some("bridge shutting down".into()),
                timed_out: false,
                truncated: false,
            };
        }

        // For `StagedExt4`, serialize the ENTIRE `[audit -> sync_in -> scan -> exec -> sync_back]`
        // cycle under `env.staged` (`concurrency = 1`) with bounded shutdown-aware acquisition
        // so concurrent callers fail fast as `busy` rather than queuing past client timeout!
        let mut staged_guard = match &env.staged {
            Some(mu) => {
                let lock_deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    if state.shutdown.load(Ordering::Acquire) {
                        return WinBridgeResponse {
                            ok: false,
                            exit_code: 130,
                            stdout: String::new(),
                            stderr: "[win-bridge] bridge is shutting down\n".into(),
                            blocked_reason: Some("bridge shutting down".into()),
                            timed_out: false,
                            truncated: false,
                        };
                    }
                    match mu.try_lock() {
                        Ok(g) => break Some(g),
                        Err(std::sync::TryLockError::WouldBlock) => {
                            if Instant::now() >= lock_deadline {
                                return WinBridgeResponse {
                                    ok: false,
                                    exit_code: 126,
                                    stdout: String::new(),
                                    stderr: "[win-bridge] staged workspace mirror is busy with another Windows command; retry after it finishes\n".into(),
                                    blocked_reason: Some("staged workspace busy".into()),
                                    timed_out: false,
                                    truncated: false,
                                };
                            }
                            thread::sleep(Duration::from_millis(25));
                        }
                        Err(std::sync::TryLockError::Poisoned(_)) => {
                            return WinBridgeResponse {
                                ok: false,
                                exit_code: 1,
                                stdout: String::new(),
                                stderr: "[win-bridge] staged workspace sync mutex poisoned\n"
                                    .into(),
                                blocked_reason: None,
                                timed_out: false,
                                truncated: false,
                            };
                        }
                    }
                }
            }
            None => None,
        };
        if state.shutdown.load(Ordering::Acquire) {
            return WinBridgeResponse {
                ok: false,
                exit_code: 130,
                stdout: String::new(),
                stderr: "[win-bridge] bridge is shutting down\n".into(),
                blocked_reason: Some("bridge shutting down".into()),
                timed_out: false,
                truncated: false,
            };
        }

        let mut staged_snapshot: Option<SyncInSnapshot> = None;
        if let Some(staged) = staged_guard.as_deref_mut() {
            // If a prior exec aborted/timed out/detected a reparse point, run Win32 reparse
            // audit BEFORE touching `AC\Work` from Linux!
            if staged.needs_reparse_audit {
                if let Err(err) = audit_staged_work_authenticated(
                    &state.state_dir,
                    &env.runner_wsl_path,
                    &env.runner_sha256,
                    &env.win_ws_root,
                    &env.ws_file_id,
                    Some(&state.shutdown),
                ) {
                    let clean_err = env.sanitizer.sanitize(&err.to_string());
                    return WinBridgeResponse {
                        ok: false,
                        exit_code: 126,
                        stdout: String::new(),
                        stderr: format!("[win-bridge] {clean_err}\n"),
                        blocked_reason: Some("staged AC\\Work reparse audit failed".into()),
                        timed_out: false,
                        truncated: false,
                    };
                }
                staged.needs_reparse_audit = false;
            }

            let (included_prefixes, referenced_paths) = extract_workspace_references_for_workspace(
                &cwd_segs,
                &req.program,
                &req.args,
                real_ws_str,
            );
            let snap = match sync_staged_in(
                &state.pinned_ws_fd,
                staged,
                &included_prefixes,
                &referenced_paths,
                StagedSyncLimits::SYNC_IN,
                true,
            ) {
                Ok(s) => s,
                Err(err) => {
                    let clean_err = env.sanitizer.sanitize(&err.to_string());
                    return WinBridgeResponse {
                        ok: false,
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: format!(
                            "[win-bridge] staged workspace sync-in failed: {clean_err}\n"
                        ),
                        blocked_reason: None,
                        timed_out: false,
                        truncated: false,
                    };
                }
            };

            // Re-scan scripts strictly under `staged.ac_work_fd` (which the bwrap guest cannot
            // access or race!) so `approved_scripts` SHA-256 digests match `AC\Work` bit-for-bit!
            approved_scripts = match maybe_scan_workspace_script_for_workspace(
                &staged.ac_work_fd,
                &cwd_segs,
                &req.program,
                &req.args,
                real_ws_str,
            ) {
                Ok(scripts) => scripts,
                Err(denial) => {
                    return WinBridgeResponse {
                        ok: false,
                        exit_code: 126,
                        stdout: String::new(),
                        stderr: format!("{denial}\n"),
                        blocked_reason: Some(denial.to_string()),
                        timed_out: false,
                        truncated: false,
                    };
                }
            };
            if let Err(denial) =
                resolve_and_validate_linux_cwd(&staged.ac_work_fd, &req.cwd, real_ws_str)
            {
                return WinBridgeResponse {
                    ok: false,
                    exit_code: 126,
                    stdout: String::new(),
                    stderr: format!("{denial}\n"),
                    blocked_reason: Some(denial.to_string()),
                    timed_out: false,
                    truncated: false,
                };
            }
            staged_snapshot = Some(snap);
        }

        let timeout_secs = req
            .timeout_secs
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .clamp(1, MAX_TIMEOUT_SECS);
        let timeout_ms = timeout_secs.saturating_mul(1000);

        let sys_root = &env.win_system_root;
        let sys_drive = sys_root.get(0..2).unwrap_or("C:");
        let ac = env.win_ac_folder.trim_end_matches('\\');
        let mut env_pairs = vec![
            format!(r"APPDATA={ac}\AppData\Roaming"),
            format!(r"ComSpec={sys_root}\System32\cmd.exe"),
            format!("COMPUTERNAME={}", state.cage_hostname),
            "DOTNET_CLI_UI_LANGUAGE=en-US".to_string(),
            format!(r"HOME={ac}\Home"),
            "LANG=en_US.UTF-8".to_string(),
            "LC_ALL=en_US.UTF-8".to_string(),
            format!(r"LOCALAPPDATA={ac}\AppData\Local"),
            "OS=Windows_NT".to_string(),
            format!("PATH={}", env.win_safe_path),
            "PATHEXT=.COM;.EXE;.BAT;.CMD".to_string(),
            format!("SystemDrive={sys_drive}"),
            format!("SystemRoot={sys_root}"),
            format!(r"TEMP={ac}\Temp"),
            format!(r"TMP={ac}\Temp"),
            format!("TZ={}", state.cage_timezone),
            "USERDOMAIN=WORKGROUP".to_string(),
            "USERNAME=dev".to_string(),
            format!(r"USERPROFILE={ac}\Home"),
            "VSLANG=1033".to_string(),
            format!("WINDIR={sys_root}"),
        ];
        if !env.win_safe_include.is_empty() {
            env_pairs.push(format!("INCLUDE={}", env.win_safe_include));
        }
        if !env.win_safe_lib.is_empty() {
            env_pairs.push(format!("LIB={}", env.win_safe_lib));
        }

        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
        let mut payload = String::new();
        payload.push_str(&format!("PROFILE={}\n", b64(&env.profile_name)));
        payload.push_str(&format!("WS_ROOT={}\n", b64(&env.win_ws_root)));
        payload.push_str(&format!("WS_FILE_ID={}\n", b64(&env.ws_file_id)));
        payload.push_str(&format!("WORK_DIR={}\n", b64(&win_work_dir)));
        payload.push_str(&format!("PROGRAM={}\n", b64(&mapped_program)));
        if staged_snapshot.is_some() {
            payload.push_str(&format!("AUDIT_WORK_REPARSE={}\n", b64("1")));
        }
        for a in &mapped_args {
            payload.push_str(&format!("ARG={}\n", b64(a)));
        }
        for (rel_path, sha_hex) in &approved_scripts {
            payload.push_str(&format!(
                "APPROVED_SCRIPT={}\n",
                b64(&format!("{rel_path}|{sha_hex}"))
            ));
        }
        for e in &env_pairs {
            payload.push_str(&format!("ENV={}\n", b64(e)));
        }
        payload.push_str(&format!("TIMEOUT_MS={}\n", b64(&timeout_ms.to_string())));
        payload.push_str(&format!("MAX_OUT={}\n", b64(&MAX_OUTPUT_BYTES.to_string())));
        payload.push_str("END\n");

        // Hold shared `compile.lock` (cancellable on shutdown) across runner SHA-256
        // authentication AND `spawn()`!
        let mut child = {
            let _runner_lock = match acquire_host_bridge_lock_cancellable(
                &state.state_dir,
                "compile.lock",
                true,
                Some(&state.shutdown),
            ) {
                Ok(l) => l,
                Err(_) if state.shutdown.load(Ordering::Acquire) => {
                    return WinBridgeResponse {
                        ok: false,
                        exit_code: 130,
                        stdout: String::new(),
                        stderr: "[win-bridge] bridge is shutting down\n".into(),
                        blocked_reason: Some("bridge shutting down".into()),
                        timed_out: false,
                        truncated: false,
                    };
                }
                Err(_) => {
                    return WinBridgeResponse {
                        ok: false,
                        exit_code: 126,
                        stdout: String::new(),
                        stderr:
                            "[win-bridge] failed to lock runner cache for integrity verification\n"
                                .into(),
                        blocked_reason: Some("runner lock failed".into()),
                        timed_out: false,
                        truncated: false,
                    };
                }
            };
            if verify_runner_integrity(&env.runner_wsl_path, &env.runner_sha256).is_err() {
                return WinBridgeResponse {
                    ok: false,
                    exit_code: 126,
                    stdout: String::new(),
                    stderr: "[win-bridge] AppContainer runner binary integrity check failed; refusing execution\n"
                        .into(),
                    blocked_reason: Some("runner integrity check failed".into()),
                    timed_out: false,
                    truncated: false,
                };
            }
            match Command::new(&env.runner_wsl_path)
                .arg("--exec")
                .current_dir(WIN_SYSTEM32_WSL)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    return WinBridgeResponse {
                        ok: false,
                        exit_code: 1,
                        stdout: String::new(),
                        stderr: format!("[win-bridge] failed to launch AppContainer runner: {e}\n"),
                        blocked_reason: None,
                        timed_out: false,
                        truncated: false,
                    };
                }
            }
        };

        let mut child_stdout = child.stdout.take();
        let mut child_stderr = child.stderr.take();
        let mut child_stdin = child.stdin.take();

        let out_thread = thread::spawn(move || -> std::io::Result<(Vec<u8>, bool)> {
            let mut buf = Vec::new();
            if let Some(ref mut r) = child_stdout {
                r.take((MAX_RUNNER_FRAME_BYTES as u64) + 1)
                    .read_to_end(&mut buf)?;
            }
            let overflowed = buf.len() > MAX_RUNNER_FRAME_BYTES;
            Ok((buf, overflowed))
        });
        let err_thread = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(ref mut r) = child_stderr {
                let _ = r.take(64 * 1024).read_to_end(&mut buf);
            }
            buf
        });
        let in_thread = thread::spawn(move || {
            if let Some(ref mut w) = child_stdin {
                let _ = w.write_all(payload.as_bytes());
                let _ = w.flush();
            }
        });

        let outer_deadline = Instant::now() + Duration::from_secs(timeout_secs + 10);
        let mut outer_timed_out = false;
        let mut cancelled_by_shutdown = false;
        let status = loop {
            if state.shutdown.load(Ordering::Acquire) {
                cancelled_by_shutdown = true;
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) => {
                    if Instant::now() >= outer_deadline {
                        outer_timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break None,
            }
        };

        let join_deadline = Instant::now() + Duration::from_secs(2);
        while (!out_thread.is_finished() || !err_thread.is_finished() || !in_thread.is_finished())
            && Instant::now() < join_deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        let out_read_res: Result<(Vec<u8>, bool), String> = if out_thread.is_finished() {
            match out_thread.join() {
                Ok(Ok(pair)) => Ok(pair),
                Ok(Err(e)) => Err(format!("runner stdout read I/O error: {e}")),
                Err(_) => Err("runner stdout reader thread panicked".into()),
            }
        } else {
            Err("runner stdout reader did not finish within join deadline".into())
        };
        let raw_stderr = if err_thread.is_finished() {
            err_thread.join().unwrap_or_default()
        } else {
            Vec::new()
        };
        if in_thread.is_finished() {
            let _ = in_thread.join();
        }

        if cancelled_by_shutdown {
            if let Some(staged) = staged_guard.as_deref_mut() {
                staged.needs_reparse_audit = true;
            }
            return WinBridgeResponse {
                ok: false,
                exit_code: 130,
                stdout: String::new(),
                stderr: "[win-bridge] command terminated due to bridge shutdown\n".into(),
                blocked_reason: None,
                timed_out: false,
                truncated: false,
            };
        }

        if outer_timed_out {
            if let Some(staged) = staged_guard.as_deref_mut() {
                staged.needs_reparse_audit = true;
            }
            return WinBridgeResponse {
                ok: false,
                exit_code: 124,
                stdout: String::new(),
                stderr: format!(
                    "[win-bridge] command timed out after {timeout_secs}s (outer watchdog killed runner)\n"
                ),
                blocked_reason: None,
                timed_out: true,
                truncated: false,
            };
        }

        if !status.is_some_and(|s| s.success()) {
            if let Some(staged) = staged_guard.as_deref_mut() {
                staged.needs_reparse_audit = true;
            }
            let runner_err = env
                .sanitizer
                .sanitize(&String::from_utf8_lossy(&raw_stderr));
            return WinBridgeResponse {
                ok: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: format!(
                    "[win-bridge] AppContainer runner error: {}\n",
                    runner_err.trim()
                ),
                blocked_reason: None,
                timed_out: false,
                truncated: false,
            };
        }

        // Fail closed on runner stdout I/O error, frame overflow, invalid UTF-8, or missing FRAME_END=1!
        let (raw_stdout, overflowed) = match out_read_res {
            Ok(pair) => pair,
            Err(reason) => {
                if let Some(staged) = staged_guard.as_deref_mut() {
                    staged.needs_reparse_audit = true;
                }
                return WinBridgeResponse {
                    ok: false,
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: format!("[win-bridge] {reason} (fail-closed)\n"),
                    blocked_reason: None,
                    timed_out: false,
                    truncated: false,
                };
            }
        };
        if overflowed {
            if let Some(staged) = staged_guard.as_deref_mut() {
                staged.needs_reparse_audit = true;
            }
            return WinBridgeResponse {
                ok: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: "[win-bridge] runner output frame exceeded safety limit\n".into(),
                blocked_reason: None,
                timed_out: false,
                truncated: true,
            };
        }
        let Ok(raw_frame_text) = std::str::from_utf8(&raw_stdout) else {
            if let Some(staged) = staged_guard.as_deref_mut() {
                staged.needs_reparse_audit = true;
            }
            return WinBridgeResponse {
                ok: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: "[win-bridge] runner response frame was not valid UTF-8 (fail-closed)\n"
                    .into(),
                blocked_reason: None,
                timed_out: false,
                truncated: false,
            };
        };
        let last_non_empty = raw_frame_text
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .rev()
            .find(|l| !l.is_empty());
        if last_non_empty != Some("FRAME_END=1") {
            if let Some(staged) = staged_guard.as_deref_mut() {
                staged.needs_reparse_audit = true;
            }
            return WinBridgeResponse {
                ok: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: "[win-bridge] runner response frame missing FRAME_END=1 terminator (fail-closed)\n"
                    .into(),
                blocked_reason: None,
                timed_out: false,
                truncated: false,
            };
        }

        let kv = parse_b64_kv_output(&raw_stdout);
        let (Some(exit_s), Some(to_s), Some(tr_s), Some(raw_child_stdout), Some(raw_child_stderr)) = (
            kv.get("EXIT"),
            kv.get("TIMED_OUT"),
            kv.get("TRUNCATED"),
            kv.get("STDOUT"),
            kv.get("STDERR"),
        ) else {
            if let Some(staged) = staged_guard.as_deref_mut() {
                staged.needs_reparse_audit = true;
            }
            return WinBridgeResponse {
                ok: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: "[win-bridge] incomplete runner response frame (fail-closed)\n".into(),
                blocked_reason: None,
                timed_out: false,
                truncated: false,
            };
        };

        let Ok(mut exit_code) = exit_s.parse::<i32>() else {
            if let Some(staged) = staged_guard.as_deref_mut() {
                staged.needs_reparse_audit = true;
            }
            return WinBridgeResponse {
                ok: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: "[win-bridge] invalid runner exit code (fail-closed)\n".into(),
                blocked_reason: None,
                timed_out: false,
                truncated: false,
            };
        };
        let timed_out = to_s == "1";
        let truncated = tr_s == "1";

        let clean_stdout = env.sanitizer.sanitize(raw_child_stdout);
        let mut clean_stderr = env.sanitizer.sanitize(raw_child_stderr);
        let mut blocked_reason: Option<String> = None;

        // StagedExt4 sync-back: ONLY run when post-TerminateJobObject Win32 reparse audit
        // explicitly confirmed `WORK_REPARSE_CLEAN == "1"`, the command did NOT time out,
        // and the bridge is not shutting down!
        if let (Some(staged), Some(snap)) = (staged_guard.as_deref_mut(), staged_snapshot.as_ref())
        {
            for warn in &snap.warnings {
                clean_stderr.push_str(warn);
                clean_stderr.push('\n');
            }
            let reparse_clean = kv.get("WORK_REPARSE_CLEAN").map(String::as_str) == Some("1");
            if !reparse_clean {
                staged.needs_reparse_audit = true;
                let audit_detail = kv
                    .get("WORK_REPARSE_ERR")
                    .map(|s| env.sanitizer.sanitize(s))
                    .unwrap_or_else(|| {
                        "unsafe NTFS reparse point/junction in staged AC\\Work".into()
                    });
                clean_stderr.push_str(&format!(
                    "[win-bridge] refusing staged sync-back: {audit_detail}\n"
                ));
                blocked_reason = Some("unsafe reparse point detected in staged AC\\Work".into());
                exit_code = 126;
            } else if timed_out {
                // Skip sync-back on inner timeout so timed-out partial writes never overwrite Linux!
                staged.needs_reparse_audit = true;
                clean_stderr.push_str(
                    "[win-bridge] note: skipped staged workspace sync-back because command timed out\n",
                );
            } else if !state.shutdown.load(Ordering::Acquire) {
                match sync_staged_back(
                    &state.pinned_ws_fd,
                    staged,
                    snap,
                    StagedSyncLimits::SYNC_BACK,
                ) {
                    Ok(warnings) => {
                        for warn in warnings {
                            clean_stderr.push_str(&warn);
                            clean_stderr.push('\n');
                        }
                    }
                    Err(err) => {
                        let clean_err = env.sanitizer.sanitize(&err.to_string());
                        clean_stderr.push_str(&format!(
                            "[win-bridge] staged workspace sync-back failed: {clean_err}\n"
                        ));
                        if exit_code == 0 {
                            exit_code = 1;
                        }
                    }
                }
            }
        }

        WinBridgeResponse {
            ok: exit_code == 0 && !timed_out && blocked_reason.is_none(),
            exit_code,
            stdout: clean_stdout,
            stderr: clean_stderr,
            blocked_reason,
            timed_out,
            truncated,
        }
    }

    fn read_request_with_deadline(stream: &mut UnixStream) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + SOCKET_READ_TIMEOUT;
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 4096];
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("request read deadline exceeded".into());
            }
            let _ = stream.set_read_timeout(Some(rem));
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > MAX_REQ_BYTES {
                        return Err(format!("request exceeds {MAX_REQ_BYTES} byte limit"));
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.contains(&b'\n') {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("failed reading request: {e}")),
            }
        }
        Ok(buf)
    }

    const CLIENT_WRITE_DEADLINE: Duration = Duration::from_secs(1);

    fn handle_client(mut stream: UnixStream, state: &SharedBridgeState) {
        match rustix::net::sockopt::socket_peercred(&stream) {
            Ok(cred) if cred.uid.as_raw() == state.expected_uid => {}
            _ => {
                let _ = write_response_with_deadline(
                    &mut stream,
                    &WinBridgeResponse {
                        ok: false,
                        exit_code: 126,
                        stdout: String::new(),
                        stderr: "[win-bridge] unauthorized peer UID\n".into(),
                        blocked_reason: Some("unauthorized peer UID".into()),
                        timed_out: false,
                        truncated: false,
                    },
                    CLIENT_WRITE_DEADLINE,
                );
                return;
            }
        }

        let buf = match read_request_with_deadline(&mut stream) {
            Ok(b) if b.is_empty() => return,
            Ok(b) => b,
            Err(msg) => {
                let _ = write_response_with_deadline(
                    &mut stream,
                    &WinBridgeResponse {
                        ok: false,
                        exit_code: 126,
                        stdout: String::new(),
                        stderr: format!("[win-bridge] {msg}\n"),
                        blocked_reason: Some(msg),
                        timed_out: false,
                        truncated: false,
                    },
                    CLIENT_WRITE_DEADLINE,
                );
                return;
            }
        };

        let req: WinBridgeRequest = match serde_json::from_slice(&buf) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_response_with_deadline(
                    &mut stream,
                    &WinBridgeResponse {
                        ok: false,
                        exit_code: 126,
                        stdout: String::new(),
                        stderr: format!("[win-bridge] malformed request: {e}\n"),
                        blocked_reason: Some("malformed request".into()),
                        timed_out: false,
                        truncated: false,
                    },
                    CLIENT_WRITE_DEADLINE,
                );
                return;
            }
        };

        if req.token.contains('\0')
            || req.token.contains('\r')
            || req.token.contains('\n')
            || !ct_eq(req.token.as_bytes(), state.token.as_bytes())
        {
            let _ = write_response_with_deadline(
                &mut stream,
                &WinBridgeResponse {
                    ok: false,
                    exit_code: 126,
                    stdout: String::new(),
                    stderr: "[win-bridge] invalid session bridge token\n".into(),
                    blocked_reason: Some("invalid bridge token".into()),
                    timed_out: false,
                    truncated: false,
                },
                CLIENT_WRITE_DEADLINE,
            );
            return;
        }

        let resp = execute_in_appcontainer(state, &req);
        let _ = write_response_with_deadline(&mut stream, &resp, CLIENT_WRITE_DEADLINE);
    }

    /// Writes `resp` on a non-blocking UnixStream under a strict **total wall-clock deadline**
    /// (preventing a slow-reading guest from stalling a worker thread past `stop()`'s drain window).
    fn write_response_with_deadline(
        stream: &mut UnixStream,
        resp: &WinBridgeResponse,
        total_timeout: Duration,
    ) -> std::io::Result<()> {
        let mut bytes =
            serde_json::to_vec(resp).map_err(|e| std::io::Error::other(e.to_string()))?;
        bytes.push(b'\n');
        stream.set_nonblocking(true)?;
        let deadline = Instant::now() + total_timeout;
        let mut written = 0usize;
        while written < bytes.len() {
            if Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "client response write deadline exceeded",
                ));
            }
            match stream.write(&bytes[written..]) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "zero bytes written to client socket",
                    ));
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "client response write deadline exceeded",
                        ));
                    }
                    thread::sleep(rem.min(Duration::from_millis(5)));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    impl WinBridgeHandle {
        /// Starts the local Unix socket bridge in ~1ms with ZERO Windows subprocesses.
        /// Windows AppContainer compilation/initialization is deferred lazily to the first
        /// valid `winexec` request (or an explicit `ensure_initialized()` call).
        pub fn start(cfg: WinBridgeConfig) -> Result<Self, BerthError> {
            if !is_live_wsl2_interop_available() {
                return Err(BerthError::StrictIsolationUnavailable(
                    "win-bridge requires a live WSL2 Linux kernel with active Windows interop"
                        .into(),
                ));
            }

            let canon_ws = fs::canonicalize(&cfg.workspace_root).map_err(|e| {
                BerthError::Io(format!(
                    "canonicalize workspace root {}: {e}",
                    cfg.workspace_root.display()
                ))
            })?;
            let mode = if is_drvfs_ntfs_path(&canon_ws) {
                WorkspaceMode::DirectNtfs
            } else {
                WorkspaceMode::StagedExt4
            };

            // Pin workspace root via OwnedFd AND verify `(st_dev, st_ino)` matches `canon_ws`!
            let pinned_ws_fd = match cfg.pinned_workspace_fd {
                Some(fd) => fd,
                None => {
                    use rustix::fs::{CWD, Mode, OFlags, openat};
                    openat(
                        CWD,
                        &canon_ws,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        BerthError::Io(format!(
                            "pin workspace directory {} with O_NOFOLLOW: {e}",
                            canon_ws.display()
                        ))
                    })?
                }
            };
            let fd_st = rustix::fs::fstat(&pinned_ws_fd)
                .map_err(|e| BerthError::Io(format!("fstat pinned workspace fd: {e}")))?;
            let path_meta = fs::metadata(&canon_ws)?;
            if fd_st.st_dev != path_meta.dev() || fd_st.st_ino != path_meta.ino() {
                return Err(BerthError::StrictIsolationUnavailable(
                    "pinned workspace descriptor dev/ino diverged from canonical workspace path; failing closed".into(),
                ));
            }

            let token = read_urandom_hex(32)?;
            let mut extra_secrets = cfg.extra_secrets;
            extra_secrets.push(token.clone());

            let meta_tmp = crate::sandbox::create_private_tempdir("berth-winbridge-meta-")
                .map_err(|e| BerthError::Io(e.to_string()))?;
            let token_host_path = meta_tmp.path().join("winbridge.token");
            crate::sandbox::write_private_file_0600(&token_host_path, token.as_bytes())
                .map_err(|e| BerthError::Io(e.to_string()))?;
            fs::set_permissions(&token_host_path, fs::Permissions::from_mode(0o400))?;
            let bin_host_dir = meta_tmp.path().join("bin");
            crate::sandbox::create_private_dir_all_0700(&bin_host_dir)
                .map_err(|e| BerthError::Io(e.to_string()))?;
            std::os::unix::fs::symlink("/run/berth/bh", bin_host_dir.join("winexec"))?;

            let sock_host_path = meta_tmp.path().join("winbridge.sock");
            let _ = fs::remove_file(&sock_host_path);
            let listener = UnixListener::bind(&sock_host_path)?;
            fs::set_permissions(&sock_host_path, fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;

            let pinned_ext_map: HashMap<PathBuf, (u64, u64)> =
                cfg.pinned_writable_ext_dev_inos.into_iter().collect();
            let writable_ext_dirs: Vec<(PathBuf, Option<(u64, u64)>)> = cfg
                .writable_ext_dirs
                .into_iter()
                .map(|p| {
                    let di = pinned_ext_map
                        .get(&p)
                        .copied()
                        .or_else(|| fs::metadata(&p).ok().map(|m| (m.dev(), m.ino())));
                    (p, di)
                })
                .collect();

            let expected_uid = rustix::process::getuid().as_raw();
            let state = Arc::new(SharedBridgeState {
                token,
                expected_uid,
                state_dir: cfg.state_dir,
                account_key: cfg.account_key,
                canon_ws,
                pinned_ws_dev_ino: (fd_st.st_dev, fd_st.st_ino),
                pinned_ws_fd,
                real_home: cfg.real_home,
                cage_hostname: cfg.cage_hostname,
                cage_timezone: cfg.cage_timezone,
                extra_secrets,
                writable_ext_dirs,
                mode,
                lazy_win: Mutex::new(LazyWinState::Uninitialized),
                concurrency: ConcurrencyGate::new(MAX_CONCURRENT_EXECS),
                active_conns: AtomicUsize::new(0),
                workers_zero_mu: Mutex::new(()),
                workers_zero_cv: Condvar::new(),
                shutdown: AtomicBool::new(false),
            });

            let accept_state = Arc::clone(&state);
            let accept_thread = thread::Builder::new()
                .name("bh-winbridge-accept".into())
                .spawn(move || {
                    loop {
                        if accept_state.shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        match listener.accept() {
                            Ok((mut stream, _)) => {
                                if accept_state.shutdown.load(Ordering::Acquire) {
                                    break;
                                }
                                let _ = stream.set_nonblocking(false);
                                let admitted = {
                                    let mut cur = accept_state.active_conns.load(Ordering::Acquire);
                                    loop {
                                        if cur >= MAX_ACTIVE_CONNS {
                                            break false;
                                        }
                                        match accept_state.active_conns.compare_exchange_weak(
                                            cur,
                                            cur + 1,
                                            Ordering::AcqRel,
                                            Ordering::Acquire,
                                        ) {
                                            Ok(_) => break true,
                                            Err(observed) => cur = observed,
                                        }
                                    }
                                };
                                if !admitted {
                                    let _ = write_response_with_deadline(
                                        &mut stream,
                                        &WinBridgeResponse {
                                            ok: false,
                                            exit_code: 126,
                                            stdout: String::new(),
                                            stderr: "[win-bridge] connection limit reached\n"
                                                .into(),
                                            blocked_reason: Some("connection limit reached".into()),
                                            timed_out: false,
                                            truncated: false,
                                        },
                                        Duration::from_millis(200),
                                    );
                                    continue;
                                }
                                let st = Arc::clone(&accept_state);
                                let spawn_res = thread::Builder::new()
                                    .name("bh-winbridge-req".into())
                                    .spawn(move || {
                                        let _guard = ActiveWorkerGuard {
                                            state: Arc::clone(&st),
                                        };
                                        handle_client(stream, &st);
                                    });
                                if spawn_res.is_err() {
                                    let prev =
                                        accept_state.active_conns.fetch_sub(1, Ordering::AcqRel);
                                    if prev == 1 {
                                        if let Ok(_g) = accept_state.workers_zero_mu.lock() {
                                            accept_state.workers_zero_cv.notify_all();
                                        }
                                    }
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(25));
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                })
                .map_err(|e| BerthError::Io(format!("spawn win-bridge accept thread: {e}")))?;

            Ok(Self {
                meta_tmp,
                sock_host_path,
                token_host_path,
                bin_host_dir,
                state,
                accept_thread: Some(accept_thread),
                stopped: false,
            })
        }

        /// Eagerly runs Windows AppContainer initialization (normally deferred lazily to the
        /// first `winexec` request). Useful for lifecycle tests and explicit pre-warming.
        pub fn ensure_initialized(&self) -> Result<(), BerthError> {
            ensure_initialized_inner(&self.state)
                .map(|_| ())
                .map_err(|fail| fail.host_error)
        }

        pub fn sock_host_path(&self) -> &Path {
            &self.sock_host_path
        }

        pub fn token_host_path(&self) -> &Path {
            &self.token_host_path
        }

        pub fn bin_host_dir(&self) -> &Path {
            &self.bin_host_dir
        }

        pub fn stop(&mut self) {
            if self.stopped {
                return;
            }
            self.stopped = true;
            self.state.shutdown.store(true, Ordering::Release);
            if let Some(handle) = self.accept_thread.take() {
                let _ = handle.join();
            }

            let mut workers_drained = true;
            if let Ok(mut guard) = self.state.workers_zero_mu.lock() {
                let deadline = Instant::now() + Duration::from_secs(10);
                while self.state.active_conns.load(Ordering::Acquire) > 0 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        workers_drained = false;
                        break;
                    }
                    let Ok((next, _)) = self.state.workers_zero_cv.wait_timeout(guard, rem) else {
                        workers_drained = false;
                        break;
                    };
                    guard = next;
                }
            }

            let _ = fs::remove_file(&self.sock_host_path);

            if !workers_drained {
                // Never mutate workspace ACL or delete the AppContainer profile while a worker
                // is still active — keep the sessions.json ledger entry intact for the next sweep!
                eprintln!(
                    "[berth] warning: win-bridge worker did not drain within 10s; deferring ACL revoke and profile cleanup to next sweep"
                );
                let _ = &self.meta_tmp;
                return;
            }

            let initialized = match self.state.lazy_win.lock() {
                Ok(mut guard) => match std::mem::replace(&mut *guard, LazyWinState::Shutdown) {
                    LazyWinState::Ready(env) => Some(env),
                    LazyWinState::Uninitialized
                    | LazyWinState::Failed(_)
                    | LazyWinState::Shutdown => None,
                },
                Err(_) => None,
            };

            let Some(env) = initialized else {
                // Lazy Windows init never completed; zero Windows teardown needed (<1ms)!
                let _ = &self.meta_tmp;
                return;
            };

            // Clone teardown fields and DROP `env` FIRST so `StagedSyncState.ac_work_fd`
            // closes before `--cleanup` deletes `<AC_FOLDER>\Work` (prevents Win32 sharing violation!).
            let profile_name = env.profile_name.clone();
            let ac_sid = env.ac_sid.clone();
            let needs_acl = env.needs_acl;
            let win_ws_root = env.win_ws_root.clone();
            let ws_file_id = env.ws_file_id.clone();
            let runner_wsl_path = env.runner_wsl_path.clone();
            let runner_sha256 = env.runner_sha256.clone();
            drop(env);

            // Fencing order: delete AppContainer profile FIRST, THEN revoke workspace ACL (if DirectNtfs)!
            let profile_deleted = match cleanup_profile_authenticated(
                &self.state.state_dir,
                &runner_wsl_path,
                &runner_sha256,
                &profile_name,
                None,
            ) {
                Ok(()) => true,
                Err(err) => {
                    eprintln!("[berth] warning: {err}");
                    false
                }
            };
            let acl_revoked = if !needs_acl {
                true
            } else {
                match revoke_workspace_acl_authenticated(
                    &self.state.state_dir,
                    &runner_wsl_path,
                    &runner_sha256,
                    &win_ws_root,
                    &ac_sid,
                    &ws_file_id,
                    None,
                ) {
                    Ok(()) => true,
                    Err(path_err) => {
                        // Fallback to OpenFileById in case workspace was renamed while active!
                        match revoke_workspace_acl_by_id_authenticated(
                            &self.state.state_dir,
                            &runner_wsl_path,
                            &runner_sha256,
                            &win_ws_root,
                            &ac_sid,
                            &ws_file_id,
                            None,
                        ) {
                            Ok(true) => true,
                            Ok(false) => {
                                eprintln!("[berth] warning: {path_err}");
                                false
                            }
                            Err(id_err) => {
                                eprintln!(
                                    "[berth] warning: {path_err}; OpenFileById fallback failed: {id_err}"
                                );
                                false
                            }
                        }
                    }
                }
            };
            // Only remove ledger entry if workers drained AND BOTH profile delete & ACL revoke succeeded!
            if acl_revoked && profile_deleted {
                let _ = remove_session_ledger_entry(&self.state.state_dir, &profile_name);
            }
            let _ = &self.meta_tmp;
        }
    }

    impl Drop for WinBridgeHandle {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

#[cfg(target_os = "linux")]
pub use host_server::WinBridgeHandle;

// ---------------------------------------------------------------------------
// Guest-Side Client (`winexec` / `bh __win-bridge-exec`)
// ---------------------------------------------------------------------------

#[cfg(unix)]
pub fn run_win_bridge_client(args: &[OsString]) -> ExitCode {
    use std::io::BufRead;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    let mut sock_path = PathBuf::from(GUEST_WINBRIDGE_SOCK);
    let mut token_path = PathBuf::from(GUEST_WINBRIDGE_TOKEN_FILE);
    let mut cwd_override: Option<String> = None;
    let mut timeout_secs: Option<u64> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx].to_string_lossy();
        match a.as_ref() {
            "--" => {
                idx += 1;
                break;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: winexec [--cwd /workspace[/sub]] [--timeout SECS] [--] <windows-cmd> [args...]\n\
                     Runs a Windows command inside a restricted zero-network AppContainer.\n\
                     Note: legacy `cmd /c dir` and PowerShell `Get-ChildItem` query `C:\\` root (denied by\n\
                     AppContainer isolation); use Linux `ls` or `[IO.Directory]::GetFiles('.')` for listings."
                );
                return ExitCode::SUCCESS;
            }
            "--cwd" => {
                let Some(val) = args.get(idx + 1) else {
                    eprintln!("[winexec] --cwd requires a path argument");
                    return ExitCode::from(2);
                };
                cwd_override = Some(val.to_string_lossy().into_owned());
                idx += 2;
            }
            "--timeout" => {
                let Some(val) = args.get(idx + 1) else {
                    eprintln!("[winexec] --timeout requires seconds");
                    return ExitCode::from(2);
                };
                match val.to_string_lossy().parse::<u64>() {
                    Ok(secs) if secs >= 1 => timeout_secs = Some(secs.min(MAX_TIMEOUT_SECS)),
                    _ => {
                        eprintln!("[winexec] invalid --timeout value");
                        return ExitCode::from(2);
                    }
                }
                idx += 2;
            }
            "--sock" => {
                let Some(val) = args.get(idx + 1) else {
                    eprintln!("[winexec] --sock requires a path");
                    return ExitCode::from(2);
                };
                sock_path = PathBuf::from(val);
                idx += 2;
            }
            "--token-file" => {
                let Some(val) = args.get(idx + 1) else {
                    eprintln!("[winexec] --token-file requires a path");
                    return ExitCode::from(2);
                };
                token_path = PathBuf::from(val);
                idx += 2;
            }
            _ if a.starts_with("--cwd=") => {
                cwd_override = Some(a.trim_start_matches("--cwd=").to_string());
                idx += 1;
            }
            _ if a.starts_with("--timeout=") => {
                match a.trim_start_matches("--timeout=").parse::<u64>() {
                    Ok(secs) if secs >= 1 => timeout_secs = Some(secs.min(MAX_TIMEOUT_SECS)),
                    _ => {
                        eprintln!("[winexec] invalid --timeout value");
                        return ExitCode::from(2);
                    }
                }
                idx += 1;
            }
            _ => break,
        }
    }

    if idx >= args.len() {
        eprintln!(
            "Usage: winexec [--cwd /workspace[/sub]] [--timeout SECS] [--] <windows-cmd> [args...]"
        );
        return ExitCode::from(2);
    }

    let program = args[idx].to_string_lossy().into_owned();
    let cmd_args: Vec<String> = args[idx + 1..]
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let cwd = cwd_override.unwrap_or_else(|| {
        std::env::current_dir()
            .ok()
            .and_then(|p| p.to_str().map(ToString::to_string))
            .unwrap_or_else(|| GUEST_WORKSPACE_ROOT.to_string())
    });

    let token = match fs::read_to_string(&token_path) {
        Ok(t) => t.trim().to_string(),
        Err(e) => {
            eprintln!(
                "[winexec] Windows bridge is not enabled or token file `{}` is unavailable: {e}",
                token_path.display()
            );
            return ExitCode::from(126);
        }
    };

    let req = WinBridgeRequest {
        token,
        program,
        args: cmd_args,
        cwd,
        timeout_secs,
    };
    let mut payload = match serde_json::to_vec(&req) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[winexec] serialize request failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if payload.len() + 1 > MAX_REQ_BYTES {
        eprintln!("[winexec] request exceeds {MAX_REQ_BYTES} byte limit");
        return ExitCode::from(126);
    }
    payload.push(b'\n');

    let mut stream = match UnixStream::connect(&sock_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "[winexec] cannot connect to Windows bridge socket `{}` (requires live WSL2 Windows interop): {e}",
                sock_path.display()
            );
            return ExitCode::from(126);
        }
    };
    // Ensure a cold first call (`csc.exe` + AppContainer init + initial staged sync)
    // has >= 90s even when the caller passes `--timeout 1`.
    let read_wait = Duration::from_secs(
        timeout_secs
            .unwrap_or(DEFAULT_TIMEOUT_SECS)
            .saturating_add(30)
            .max(90),
    );
    let _ = stream.set_read_timeout(Some(read_wait));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    if let Err(e) = stream.write_all(&payload).and_then(|()| stream.flush()) {
        eprintln!("[winexec] failed sending request: {e}");
        return ExitCode::FAILURE;
    }
    let _ = stream.shutdown(Shutdown::Write);

    let mut resp_bytes = Vec::new();
    let mut reader = std::io::BufReader::new(stream);
    if let Err(e) = reader
        .by_ref()
        .take(MAX_CLIENT_RESP_BYTES as u64)
        .read_until(b'\n', &mut resp_bytes)
    {
        eprintln!("[winexec] failed reading bridge response: {e}");
        return ExitCode::FAILURE;
    }

    let resp: WinBridgeResponse = match serde_json::from_slice(&resp_bytes) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[winexec] invalid bridge response JSON: {e}");
            return ExitCode::FAILURE;
        }
    };

    if !resp.stdout.is_empty() {
        let _ = std::io::stdout().write_all(resp.stdout.as_bytes());
        let _ = std::io::stdout().flush();
    }
    if !resp.stderr.is_empty() {
        let _ = std::io::stderr().write_all(resp.stderr.as_bytes());
        let _ = std::io::stderr().flush();
    }
    if resp.truncated {
        eprintln!(
            "[winexec] note: output was truncated at {} bytes per stream",
            MAX_OUTPUT_BYTES
        );
    }

    if resp.exit_code == 0 {
        ExitCode::SUCCESS
    } else if resp.exit_code > 0 && resp.exit_code <= 255 {
        ExitCode::from(resp.exit_code as u8)
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(not(unix))]
pub fn run_win_bridge_client(_args: &[OsString]) -> ExitCode {
    eprintln!("[winexec] Windows bridge client is only supported inside Linux/WSL2 sandboxes");
    ExitCode::FAILURE
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn gate1_allows_normal_windows_dev_commands_dockerignore_and_echo_slash_d() {
        assert!(inspect_command_policy("cmd.exe", &svec(&["/c", "echo ok"]), "/workspace").is_ok());
        assert!(inspect_command_policy("cmd.exe", &svec(&["/c", "echo /d"]), "/workspace").is_ok());
        assert!(
            inspect_command_policy(
                "powershell.exe",
                &svec(&["-NoProfile", "-Command", "Write-Output (2 + 2)"]),
                "/workspace"
            )
            .is_ok()
        );
        assert!(
            inspect_command_policy(
                "powershell.exe",
                &svec(&[
                    "-NoProfile",
                    "-Command",
                    "Get-Content /workspace/src/main.rs"
                ]),
                "/workspace/src"
            )
            .is_ok()
        );
        assert!(
            inspect_command_policy(
                "cargo.exe",
                &svec(&[
                    "build",
                    "--release",
                    "--manifest-path",
                    "/workspace/Cargo.toml"
                ]),
                "/workspace"
            )
            .is_ok()
        );
        assert!(
            inspect_command_policy(
                "msbuild.exe",
                &svec(&["/nologo", "/p:Configuration=Release", "App.sln"]),
                "/workspace"
            )
            .is_ok()
        );
        assert!(
            inspect_command_policy(
                "/workspace/target/release/myapp.exe",
                &svec(&["--version"]),
                "/workspace"
            )
            .is_ok()
        );
        assert!(
            inspect_command_policy(
                r"C:\Program Files\dotnet\dotnet.exe",
                &svec(&["test", "/workspace/App.csproj"]),
                "/workspace"
            )
            .is_ok()
        );
        assert!(
            inspect_command_policy(
                "powershell.exe",
                &svec(&[
                    "-NoProfile",
                    "-Command",
                    "Get-Content /workspace/.dockerignore"
                ]),
                "/workspace"
            )
            .is_ok()
        );
    }

    #[test]
    fn gate1_blocks_drive_relative_ads_unc_attached_cmd_unicode_dash_env_and_bat_injection() {
        for (prog, args) in [
            // Drive-relative & NTFS ADS bypasses
            ("C:cmd", vec!["/c", "time /t"]),
            ("C:reg", vec!["query", r"HKLM\SAM"]),
            ("C:hostname", vec![]),
            ("C:wsl", vec![]),
            ("/workspace/a.exe:ads", vec![]),
            (r"C:\Windows\System32\cmd.exe:stream", vec![]),
            ("cmd.exe", vec!["/c", "C:hostname"]),
            ("cmd.exe", vec!["/c", "type /workspace/a.exe:ads"]),
            // UNC / SMB / NTLM / Device paths
            (r"\\1.2.3.4\share\evil.exe", vec![]),
            ("//1.2.3.4/share/evil.exe", vec![]),
            (r"\\.\CON", vec![]),
            ("CON", vec![]),
            ("cmd.exe", vec!["/c", r"type \\1.2.3.4\share\x"]),
            // Attached cmd /c and /k rejection
            ("cmd.exe", vec!["/chostname"]),
            ("cmd.exe", vec![r#"/c"time /t""#]),
            ("cmd.exe", vec!["/c:date /t"]),
            ("cmd.exe", vec!["/k", "echo hi"]),
            ("cmd.exe", vec!["/kecho hi"]),
            // %DATE% / %TIME% / $PSCulture / registry backslash forms
            ("cmd.exe", vec!["/c", "echo %DATE% %TIME%"]),
            ("powershell.exe", vec!["-Command", "$PSCulture"]),
            ("powershell.exe", vec!["-Command", "$PSUICulture"]),
            ("reg.exe", vec!["query", r"HKLM\SAM"]),
            ("reg.exe", vec!["query", r"HKLM\SECURITY"]),
            (
                "reg.exe",
                vec![
                    "query",
                    r"HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language",
                ],
            ),
            (
                "reg.exe",
                vec![
                    "query",
                    r"HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName",
                ],
            ),
            // Unicode en-dash / em-dash obfuscation of PowerShell flags
            ("powershell.exe", vec!["\u{2013}ec", "SQBFAFgA"]),
            ("powershell.exe", vec!["\u{2014}EncodedCommand", "SQBFAFgA"]),
            ("powershell.exe", vec!["\u{2013}co", "Get-TimeZone"]),
            // `.bat` / `.cmd` CVE-2024-24576 argument & program-path metacharacter injection
            ("a&p.bat", vec![]),
            ("/workspace/a&p.bat", vec![]),
            ("a%20.cmd", vec![]),
            ("/workspace/build.bat", vec!["foo&whoami"]),
            ("/workspace/build.bat", vec![r#"foo" & calc"#]),
            ("/workspace/build.cmd", vec!["%USERPROFILE%"]),
            ("cmd.exe", vec!["/c", "type .docker\\config.json"]),
            (r"..\..\Windows\System32\whoami.exe", vec![]),
        ] {
            let res = inspect_command_policy(prog, &svec(&args), "/workspace");
            assert!(res.is_err(), "expected block for {prog} {args:?}");
        }
    }

    #[test]
    fn gate1_blocks_timezone_locale_network_identity_and_wsl_escape() {
        for (prog, args) in [
            ("tzutil", vec!["/g"]),
            ("powershell.exe", vec!["-Command", "Get-TimeZone"]),
            ("powershell.exe", vec!["-Command", "G`et-T`imeZone"]),
            ("powershell.exe", vec!["-Command", "Get-Date"]),
            ("ipconfig", vec!["/all"]),
            ("whoami", vec![]),
            ("systeminfo", vec![]),
            ("wmic", vec!["os", "get", "caption"]),
            ("wsl.exe", vec!["--", "id"]),
            ("bash.exe", vec!["-c", "id"]),
            ("ubuntu.exe", vec!["run", "id"]),
            ("powershell.exe", vec!["-EncodedCommand", "SQBFAFgA"]),
            ("powershell.exe", vec!["-Command", "iex 'whoami'"]),
            (
                "powershell.exe",
                vec!["-Command", "[Convert]::FromBase64String('abc')"],
            ),
            (
                "powershell.exe",
                vec!["-Command", "& (\u{2018}tz\u{2019}+\u{2018}util\u{2019}) /g"],
            ),
            ("cmd.exe", vec!["/c", "w^h^o^a^m^i"]),
            (
                "cmd.exe",
                vec!["/c", r"type C:\Users\alice\.ssh\id_ed25519"],
            ),
            (
                "cmd.exe",
                vec!["/c", r"type C:\Program Files\..\..\Windows\win.ini"],
            ),
        ] {
            let res = inspect_command_policy(prog, &svec(&args), "/workspace");
            assert!(res.is_err(), "expected block for {prog} {args:?}");
        }
    }

    #[test]
    fn gate1_rejects_bad_cwd_wildcards_and_reserved_names() {
        assert!(validate_guest_cwd_rel("/workspace").unwrap().is_empty());
        assert_eq!(
            validate_guest_cwd_rel("/workspace/sub/dir").unwrap(),
            vec!["sub", "dir"]
        );
        for bad in [
            "/etc",
            "/workspace/../etc",
            "/workspace/CON",
            "/workspace/nul.txt",
            "/workspace/sub\\dir",
            "/workspace/a:b",
            "/workspace/a*b",
            "/workspace/a?b",
            "/workspace/trailing.",
            "/workspace/trailing ",
        ] {
            assert!(
                validate_guest_cwd_rel(bad).is_err(),
                "expected bad cwd: {bad}"
            );
        }
    }

    #[test]
    fn workspace_path_translation_handles_spaces_boundaries_and_escapes() {
        let mapped_space =
            translate_guest_arg_paths("/workspace/my dir/a.txt", r"C:\Users\alice\proj", None)
                .unwrap();
        assert_eq!(mapped_space, r"C:\Users\alice\proj\my dir\a.txt");

        let untouched_ws2 =
            translate_guest_arg_paths("echo /workspace2/foo", r"C:\Users\alice\proj", None)
                .unwrap();
        assert_eq!(untouched_ws2, "echo /workspace2/foo");

        let mapped_embed = translate_guest_arg_paths(
            "Get-Content /workspace/src/main.rs",
            r"C:\Users\alice\proj",
            None,
        )
        .unwrap();
        assert_eq!(mapped_embed, r"Get-Content C:\Users\alice\proj\src\main.rs");

        assert!(
            translate_guest_arg_paths("/workspace/../../secret", r"C:\Users\alice\proj", None)
                .is_err()
        );
        assert!(
            translate_guest_arg_paths("/workspace/COM1", r"C:\Users\alice\proj", None).is_err()
        );
        assert!(
            translate_guest_arg_paths("/workspace/a.exe:ads", r"C:\Users\alice\proj", None)
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fail_closed_script_scan_catches_utf16_dotslash_extensionless_bat_and_oversized() {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        let tmp = tempfile::TempDir::new().unwrap();
        fs::write(tmp.path().join("probe.ps1"), "Get-TimeZone\n").unwrap();
        fs::write(tmp.path().join("evil.bat"), "@echo off\ntzutil /g\n").unwrap();
        fs::write(tmp.path().join("p.bat"), "@echo off\ntzutil /g\n").unwrap();
        fs::write(tmp.path().join("my script.bat"), "@echo off\ntzutil /g\n").unwrap();
        fs::write(tmp.path().join("tool.v1.bat"), "@echo off\ntzutil /g\n").unwrap();
        fs::write(tmp.path().join("good.v1.bat"), "@echo off\necho ok\n").unwrap();

        // UTF-16 LE BOM PowerShell probe script (`FF FE`)
        let mut utf16le = vec![0xFFu8, 0xFE];
        for u in "Get-TimeZone\r\n".encode_utf16() {
            utf16le.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(tmp.path().join("utf16_probe.ps1"), &utf16le).unwrap();

        // Non-BOM NUL-byte script MUST fail closed!
        fs::write(
            tmp.path().join("nul_script.ps1"),
            b"echo ok\x00Get-TimeZone\n",
        )
        .unwrap();

        // >64 KiB comment-padded script MUST fail closed!
        let mut big = "# ".to_string() + &"a".repeat(70 * 1024) + "\n";
        big.push_str("Get-TimeZone\n");
        fs::write(tmp.path().join("padded.ps1"), &big).unwrap();

        let fd = openat(
            CWD,
            tmp.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();

        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "powershell.exe",
                &svec(&["-fi", "./probe.ps1"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "powershell.exe",
                &svec(&["-File:./probe.ps1"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "powershell.exe",
                &svec(&["./probe.ps1"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "powershell.exe",
                &svec(&["-File", "/workspace/utf16_probe.ps1"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "powershell.exe",
                &svec(&["-File", "/workspace/nul_script.ps1"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "powershell.exe",
                &svec(&["-File", "/workspace/padded.ps1"])
            )
            .is_err()
        );
        // Extensionless + dotted extensionless workspace `.bat` scan (direct + cmd `/c`)
        assert!(host_server::maybe_scan_workspace_script(&fd, &[], "evil", &[]).is_err());
        assert!(
            host_server::maybe_scan_workspace_script(&fd, &[], "/workspace/evil", &[]).is_err()
        );
        assert!(host_server::maybe_scan_workspace_script(&fd, &[], "tool.v1", &[]).is_err());
        assert!(
            host_server::maybe_scan_workspace_script(&fd, &[], "/workspace/tool.v1", &[]).is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "tool.v1"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(&fd, &[], "cmd.exe", &svec(&["/c", "p^.bat"]))
                .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "e^v^i^l.bat"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "> out.txt evil.bat"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "2>err.txt p^.bat"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "1>&2 > out.txt evil.bat"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "(evil.bat)"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "if 1==1 (evil.bat)"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "set PATHEXT=.BAT && good.v1"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", r#"set "PATHEXT=.BAT" && good.v1"#])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "setx.exe PATHEXT .BAT"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", r"C:\Windows\System32\setx.exe PATHEXT .BAT"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "if 1==1 set PATHEXT=.BAT"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "s^e^t PATHEXT=.BAT"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "cd sub && good.v1.bat"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "cd.. && good.v1.bat"])
            )
            .is_err()
        );
        let cond_cd_err = host_server::maybe_scan_workspace_script(
            &fd,
            &[],
            "cmd.exe",
            &svec(&["/c", "if 1==1 cd.. && good.v1.bat"]),
        )
        .unwrap_err();
        assert!(
            cond_cd_err.reason.contains("changing directory"),
            "unexpected error for `if 1==1 cd.. && good.v1.bat`: {:?}",
            cond_cd_err
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "if 1==1 D: && good.v1.bat"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", r#""my script.bat""#])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "%VAR%.bat"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "\"%VAR%.bat\""])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "!VAR!.cmd"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "echo %TEMP%"])
            )
            .is_ok()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "echo", "%TEMP%"])
            )
            .is_ok()
        );
        assert!(
            host_server::maybe_scan_workspace_script(&fd, &[], "cmd.exe", &svec(&["/cevil.bat"]))
                .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(
                &fd,
                &[],
                "cmd.exe",
                &svec(&["/c", "evil.bat&&echo ok"])
            )
            .is_err()
        );
        assert!(
            host_server::maybe_scan_workspace_script(&fd, &[], "cmd.exe", &svec(&["/c", "evil"]))
                .is_err()
        );
        // Benign dotted extensionless `.bat` MUST pass and return its SHA-256 digest!
        let approved = host_server::maybe_scan_workspace_script(&fd, &[], "good.v1", &[]).unwrap();
        assert_eq!(approved.len(), 1);
        assert_eq!(approved[0].0, "good.v1.bat");
        assert_eq!(approved[0].1.len(), 64);
    }

    #[test]
    fn gate3_sanitizer_is_panic_free_preserves_json_escapes_and_4bs_unc() {
        let facts = WinHostFacts {
            win_ws_root: r"C:\Users\Alice\OneDrive\My Work\repo".into(),
            win_ws_short: r"C:\Users\ALICE~1\ONEDRI~1\MYWORK~1\repo".into(),
            win_ac_folder: r"C:\Users\Alice\AppData\Local\Packages\berth.wb\AC".into(),
            win_ac_folder_short: String::new(),
            win_userprofile: r"C:\Users\Alice".into(),
            win_userprofile_short: r"C:\Users\ALICE~1".into(),
            win_username: "Alice".into(),
            win_computername: "WORKSTATION-99".into(),
            win_user_sid: "S-1-5-21-123456789-987654321-111111111-1001".into(),
            win_ac_sid: "S-1-15-2-111-222-333-444-555-666-777".into(),
            win_machine_guid: "11223344-5566-7788-99aa-bbccddeeff00".into(),
            win_tz_id: "China Standard Time".into(),
            win_tz_std: "中国标准时间".into(),
            win_tz_dst: "中国夏令时".into(),
            wsl_distro_name: "Ubuntu".into(),
            linux_real_home: "/home/alice".into(),
            cage_hostname: "dev-a1b2c3".into(),
            cage_timezone: "America/Chicago".into(),
            host_ips: vec!["192.168.31.137".into(), "fe80::1234:5678".into()],
            host_macs: vec!["A0-AD-9F-5C-2F-DB".into()],
            extra_secrets: vec!["super-secret-shim-token-xyz".into()],
        };
        let san = WinOutputSanitizer::new(&facts);

        // 1. Multi-byte UTF-8 case-folding characters (Turkish dotted İ, Kelvin K, emoji) MUST NEVER panic!
        let weird_utf8 = "İK🎉 C:\\Users\\Alice\\OneDrive\\My Work\\repo\\file.rs 🚀 中国标准时间";
        let clean_utf8 = san.sanitize(weird_utf8);
        assert!(
            clean_utf8.contains("/workspace/file.rs"),
            "clean_utf8={clean_utf8}"
        );
        assert!(!clean_utf8.contains("中国标准时间"));

        // 2. JSON escape preservation (including escaped quotes `\"hi\"` BEFORE the rewritten path + `\nnext`!)
        let json_in = r#"{"p":"C:\\Users\\Alice\\OneDrive\\My Work\\repo\nnext","msg":"say \"hi\" at C:\\Users\\Alice\\OneDrive\\My Work\\repo\nnext","u":"\\\\wsl.localhost\\Ubuntu\\root","u2":"\\\\wsl.localhost\\OtherDistro\\root"}"#;
        let json_out = san.sanitize(json_in);
        assert!(
            json_out.contains(r#""p":"/workspace\nnext""#),
            "JSON \\nnext corrupted: {json_out}"
        );
        assert!(
            json_out.contains(r#""msg":"say \"hi\" at /workspace\nnext""#),
            "escaped-quote JSON \\nnext corrupted: {json_out}"
        );
        assert!(
            !json_out.contains("wsl.localhost"),
            "4-backslash UNC leaked: {json_out}"
        );
        assert!(!json_out.contains("Ubuntu"), "distro leaked: {json_out}");
        assert!(
            !json_out.contains("OtherDistro"),
            "other distro leaked: {json_out}"
        );
        assert!(
            serde_json::from_str::<serde_json::Value>(&json_out).is_ok(),
            "invalid JSON after sanitize: {json_out}"
        );

        // Also test exact Codex regression input with shorter workspace root (`C:\Users\Alice\repo`).
        let short_facts = WinHostFacts {
            win_ws_root: r"C:\Users\Alice\repo".into(),
            win_userprofile: r"C:\Users\Alice".into(),
            win_username: "Alice".into(),
            ..Default::default()
        };
        let short_san = WinOutputSanitizer::new(&short_facts);
        let codex_json_in = r#"{"msg":"say \"hi\" at C:\\Users\\Alice\\repo\nnext"}"#;
        let codex_json_out = short_san.sanitize(codex_json_in);
        assert_eq!(
            codex_json_out,
            r#"{"msg":"say \"hi\" at /workspace\nnext"}"#
        );
        assert!(serde_json::from_str::<serde_json::Value>(&codex_json_out).is_ok());

        // Top-level JSON string literals (with and without escaped quotes) preserve `\nnext`
        // while plain-text quoted Windows paths still normalize `\src\main.rs` -> `/src/main.rs`!
        let top_json_in = r#""C:\\Users\\Alice\\repo\nnext""#;
        let top_json_out = short_san.sanitize(top_json_in);
        assert_eq!(top_json_out, r#""/workspace\nnext""#);
        assert!(serde_json::from_str::<serde_json::Value>(&top_json_out).is_ok());

        let top_esc_in = r#""say \"hi\" at C:\\Users\\Alice\\repo\nnext""#;
        let top_esc_out = short_san.sanitize(top_esc_in);
        assert_eq!(top_esc_out, r#""say \"hi\" at /workspace\nnext""#);
        assert!(serde_json::from_str::<serde_json::Value>(&top_esc_out).is_ok());

        let plain_quoted = r#""C:\Users\Alice\repo\src\main.rs""#;
        assert_eq!(
            short_san.sanitize(plain_quoted),
            r#""/workspace/src/main.rs""#
        );
        let plain_quoted_new = r#""C:\Users\Alice\repo\new\sub\file.rs""#;
        assert_eq!(
            short_san.sanitize(plain_quoted_new),
            r#""/workspace/new/sub/file.rs""#
        );

        // 3. Full variant coverage
        let raw = concat!(
            "url=file:///C%3A/Users/Alice/OneDrive/My%20Work/repo/a.rs\n",
            "mix=C:/Users\\Alice\\OneDrive\\My Work\\repo\\b.rs\n",
            "guid=11223344-5566-7788-99aa-bbccddeeff00\n",
            "sid_any=S-1-5-21-999999-888888-777777-500\n",
            "ip6=fe80::1234:5678\n",
            "tok=super-secret-shim-token-xyz\n",
        );
        let clean = san.sanitize(raw);
        assert!(clean.contains("url=/workspace/a.rs"), "clean={clean}");
        assert!(clean.contains("mix=/workspace/b.rs"), "clean={clean}");
        assert!(!clean.contains("11223344-5566"), "clean={clean}");
        assert!(!clean.contains("S-1-5-21-"), "clean={clean}");
        assert!(!clean.contains("fe80::1234:5678"), "clean={clean}");
        assert!(
            !clean.contains("super-secret-shim-token-xyz"),
            "clean={clean}"
        );
    }

    #[test]
    fn request_denies_unknown_fields() {
        let bad = r#"{"token":"a","program":"cmd.exe","args":[],"cwd":"/workspace","extra":1}"#;
        assert!(serde_json::from_str::<WinBridgeRequest>(bad).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn corrupt_session_ledger_fails_closed_without_overwriting() {
        let tmp = tempfile::TempDir::new().unwrap();
        let wb_dir = tmp.path().join("win-bridge");
        fs::create_dir_all(&wb_dir).unwrap();
        let ledger_path = wb_dir.join("sessions.json");
        let corrupt_payload = b"{not valid json [[[";
        fs::write(&ledger_path, corrupt_payload).unwrap();

        assert!(
            host_server::load_session_ledger(tmp.path()).is_err(),
            "corrupt sessions.json MUST fail closed"
        );
        assert!(
            host_server::record_session_ledger_entry(
                tmp.path(),
                host_server::SessionLedgerEntry {
                    pid: 1,
                    proc_start_ticks: 1,
                    profile_name: "Berth.WinBridge.ZeroNet.test".into(),
                    ac_sid: String::new(),
                    win_ws_root: r"C:\Temp\ws".into(),
                    ws_file_id: String::new(),
                    staged_ext4: false,
                },
                None,
            )
            .is_err(),
            "recording into corrupt sessions.json MUST fail closed"
        );
        assert_eq!(
            fs::read(&ledger_path).unwrap(),
            corrupt_payload,
            "corrupt sessions.json bytes MUST NOT be overwritten"
        );
    }

    #[test]
    fn gate3_sanitizer_maps_staged_ac_work_to_workspace_and_redacts_moniker() {
        let profile = "Berth.WinBridge.ZeroNet.abc123.00112233445566778899aabbccddeeff";
        let ac = format!(r"C:\Users\Alice\AppData\Local\Packages\{profile}\AC");
        let work = format!(r"{ac}\Work");
        let facts = WinHostFacts {
            win_ws_root: work.clone(),
            win_ws_short: r"C:\Users\ALICE~1\AppData\Local\Packages\BERTHW~1\AC\Work".into(),
            win_ac_folder: ac.clone(),
            win_ac_folder_short: r"C:\Users\ALICE~1\AppData\Local\Packages\BERTHW~1\AC".into(),
            win_userprofile: r"C:\Users\Alice".into(),
            win_username: "Alice".into(),
            extra_secrets: vec![profile.into()],
            ..Default::default()
        };
        let san = WinOutputSanitizer::new(&facts);
        let raw = format!(
            "cwd={work}\\src\\main.rs\nshort=C:\\Users\\ALICE~1\\AppData\\Local\\Packages\\BERTHW~1\\AC\\Work\\a.txt\ntmp={ac}\\Temp\\x.tmp\ndoubled={ac}\\AppData\\Local\\Packages\\{profile}\\AC\\Work\\z.rs\nbare={profile}\n"
        );
        let clean = san.sanitize(&raw);
        assert!(
            clean.contains("cwd=/workspace/src/main.rs"),
            "clean={clean}"
        );
        assert!(clean.contains("short=/workspace/a.txt"), "clean={clean}");
        assert!(
            clean.contains("tmp=/home/dev/.cache/win/Temp/x.tmp"),
            "clean={clean}"
        );
        assert!(clean.contains("doubled=/workspace/z.rs"), "clean={clean}");
        assert!(clean.contains("bare=[REDACTED_SECRET]"), "clean={clean}");
        assert!(!clean.contains("Alice"), "clean={clean}");
        assert!(!clean.contains(profile), "clean={clean}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn staged_ext4_sync_enforces_exclusions_symlinks_collisions_same_second_edits_and_caps() {
        use rustix::fs::{CWD, Mode, OFlags, fstat, openat};
        use std::collections::{BTreeSet, HashMap};
        use std::os::unix::fs::PermissionsExt as _;

        let linux_tmp = tempfile::TempDir::new().unwrap();
        let win_tmp = tempfile::TempDir::new().unwrap();
        let lroot = linux_tmp.path();
        let wroot = win_tmp.path();

        // Seed Linux workspace with normal files, .git, .ssh, target, symlink, invalid name, and case collision.
        fs::create_dir_all(lroot.join(".git/hooks")).unwrap();
        fs::write(lroot.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(lroot.join(".ssh")).unwrap();
        fs::write(lroot.join(".ssh/id_ed25519"), "SECRET_KEY\n").unwrap();
        fs::create_dir_all(lroot.join("target/debug")).unwrap();
        fs::write(lroot.join("target/debug/junk.bin"), "junk").unwrap();
        fs::create_dir_all(lroot.join("dist")).unwrap();
        fs::write(lroot.join("dist/bundle.js"), "console.log(1)\n").unwrap();
        fs::create_dir_all(lroot.join("sub")).unwrap();
        fs::write(lroot.join("sub/Keep.txt"), "AAAA").unwrap();
        fs::set_permissions(
            lroot.join("sub/Keep.txt"),
            fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        fs::write(lroot.join("del_me.txt"), "delete_soon").unwrap();
        fs::write(lroot.join("Case.txt"), "upper").unwrap();
        fs::write(lroot.join("case.txt"), "lower").unwrap();
        fs::write(lroot.join("bad:name.txt"), "colon_linux_only").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", lroot.join("passwd_link")).unwrap();

        let lfd = openat(
            CWD,
            lroot,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let wfd = openat(
            CWD,
            wroot,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let wst = fstat(&wfd).unwrap();
        let mut staged = host_server::StagedSyncState {
            ac_work_fd: wfd,
            ac_work_wsl: wroot.to_path_buf(),
            ac_work_dev_ino: (wst.st_dev, wst.st_ino),
            win_ac_work_len: 40,
            synced_files: HashMap::new(),
            synced_dirs: BTreeSet::new(),
            last_sync_sec: None,
            needs_reparse_audit: false,
        };

        // 1. Default sync-in: excludes .git, .ssh, target, dist, symlinks, invalid Win names, and case collisions.
        let snap1 = host_server::sync_staged_in(
            &lfd,
            &mut staged,
            &[],
            &[],
            host_server::StagedSyncLimits::SYNC_IN,
            false,
        )
        .unwrap();
        assert!(wroot.join("sub/Keep.txt").is_file());
        assert!(wroot.join("del_me.txt").is_file());
        assert!(!wroot.join(".git").exists());
        assert!(!wroot.join(".ssh").exists());
        assert!(!wroot.join("target").exists());
        assert!(!wroot.join("dist").exists());
        assert!(!wroot.join("passwd_link").exists());
        assert!(!wroot.join("bad:name.txt").exists());
        assert!(!wroot.join("Case.txt").exists() && !wroot.join("case.txt").exists());

        // 2. Simulate Windows edits: same-second same-length edit on Keep.txt, delete del_me.txt,
        // create new file, AND maliciously create `.git/HEAD` + `Case.txt` + unreferenced `build/out.o` inside AC\Work!
        fs::write(wroot.join("sub/Keep.txt"), "BBBB").unwrap();
        fs::remove_file(wroot.join("del_me.txt")).unwrap();
        fs::write(wroot.join("created.txt"), "from_win").unwrap();
        fs::create_dir_all(wroot.join(".git")).unwrap();
        fs::write(wroot.join(".git/HEAD"), "POISONED").unwrap();
        fs::write(wroot.join("Case.txt"), "POISONED_CASE").unwrap();
        fs::create_dir_all(wroot.join("build")).unwrap();
        fs::write(wroot.join("build/out.o"), "UNREFERENCED_EXCLUDED").unwrap();

        let warnings = host_server::sync_staged_back(
            &lfd,
            &mut staged,
            &snap1,
            host_server::StagedSyncLimits::SYNC_BACK,
        )
        .unwrap();
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

        assert_eq!(
            fs::read_to_string(lroot.join("sub/Keep.txt")).unwrap(),
            "BBBB"
        );
        // Preserved original Linux permissions (0o750)!
        assert_eq!(
            fs::metadata(lroot.join("sub/Keep.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o750
        );
        assert!(!lroot.join("del_me.txt").exists());
        assert_eq!(
            fs::read_to_string(lroot.join("created.txt")).unwrap(),
            "from_win"
        );
        // Unreferenced excluded `build/` created by Windows MUST NOT sync back to Linux!
        assert!(!lroot.join("build").exists());
        // Untouched protected/excluded/colliding/invalid Linux entries!
        assert_eq!(
            fs::read_to_string(lroot.join(".git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
        assert_eq!(fs::read_to_string(lroot.join("Case.txt")).unwrap(), "upper");
        assert_eq!(fs::read_to_string(lroot.join("case.txt")).unwrap(), "lower");
        assert_eq!(
            fs::read_to_string(lroot.join("bad:name.txt")).unwrap(),
            "colon_linux_only"
        );
        assert!(
            fs::symlink_metadata(lroot.join("passwd_link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // 3. Same-second same-length Linux edit syncs IN cleanly, dynamic `dist` inclusion works,
        // AND ghost files left in AC\Work (`.git/HEAD`, `Case.txt`, `build/out.o`) are pruned!
        fs::write(lroot.join("sub/Keep.txt"), "CCCC").unwrap();
        let (dyn_prefs, dyn_refs) = host_server::extract_workspace_references(
            &[],
            "cmd.exe",
            &svec(&["/c", "type /workspace/dist/bundle.js"]),
        );
        let _snap2 = host_server::sync_staged_in(
            &lfd,
            &mut staged,
            &dyn_prefs,
            &dyn_refs,
            host_server::StagedSyncLimits::SYNC_IN,
            false,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(wroot.join("sub/Keep.txt")).unwrap(),
            "CCCC"
        );
        assert_eq!(
            fs::read_to_string(wroot.join("dist/bundle.js")).unwrap(),
            "console.log(1)\n"
        );
        assert!(!wroot.join("target").exists());
        assert!(
            !wroot.join(".git").exists(),
            "ghost .git must be pruned from AC\\Work on next sync-in"
        );
        assert!(
            !wroot.join("Case.txt").exists(),
            "ghost Case.txt must be pruned from AC\\Work on next sync-in"
        );
        assert!(
            !wroot.join("build").exists(),
            "ghost build/ must be pruned from AC\\Work on next sync-in"
        );

        // 4. Referencing a case-colliding path (explicit OR bare relative!) fails closed!
        let (col_inc, col_refs) = host_server::extract_workspace_references(
            &[],
            "cmd.exe",
            &svec(&["/c", "type case.txt"]),
        );
        assert!(
            host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &col_inc,
                &col_refs,
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .is_err(),
            "bare relative `type case.txt` must fail closed on colliding files"
        );

        // 5. Symlink planted in AC\Work fails closed on sync-back!
        std::os::unix::fs::symlink("/etc/passwd", wroot.join("evil_win_link")).unwrap();
        assert!(
            host_server::sync_staged_back(
                &lfd,
                &mut staged,
                &snap1,
                host_server::StagedSyncLimits::SYNC_BACK,
            )
            .is_err()
        );
        fs::remove_file(wroot.join("evil_win_link")).unwrap();

        // 6. Byte cap enforcement fails closed!
        let tight = host_server::StagedSyncLimits {
            max_files: 100,
            max_total_bytes: 5,
            max_single_file: 5,
        };
        assert!(host_server::sync_staged_in(&lfd, &mut staged, &[], &[], tight, false).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn staged_ext4_sync_round2_unicode_collision_case_rename_split_dir_dir2file_conflict_and_swap()
    {
        use rustix::fs::{CWD, Mode, OFlags, fstat, openat};
        use std::collections::{BTreeSet, HashMap};

        let make_state = |lroot: &Path, wroot: &Path| {
            let lfd = openat(
                CWD,
                lroot,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let wfd = openat(
                CWD,
                wroot,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let wst = fstat(&wfd).unwrap();
            let staged = host_server::StagedSyncState {
                ac_work_fd: wfd,
                ac_work_wsl: wroot.to_path_buf(),
                ac_work_dev_ino: (wst.st_dev, wst.st_ino),
                win_ac_work_len: 40,
                synced_files: HashMap::new(),
                synced_dirs: BTreeSet::new(),
                last_sync_sec: None,
                needs_reparse_audit: false,
            };
            (lfd, staged)
        };

        // --- A. 1:1 NTFS `$UpCase` collation (`Ä.txt`/`ä.txt`, Greek `σ.txt`/`ς.txt` collide; `ß.txt`/`SS.txt` do NOT!) ---
        {
            let ltmp = tempfile::TempDir::new().unwrap();
            let wtmp = tempfile::TempDir::new().unwrap();
            fs::write(ltmp.path().join("Ä.txt"), "upper_umlaut").unwrap();
            fs::write(ltmp.path().join("ä.txt"), "lower_umlaut").unwrap();
            fs::write(ltmp.path().join("σ.txt"), "greek_sigma").unwrap();
            fs::write(ltmp.path().join("ς.txt"), "greek_final_sigma").unwrap();
            fs::write(ltmp.path().join("ß.txt"), "eszett_only").unwrap();
            fs::write(ltmp.path().join("SS.txt"), "double_s_only").unwrap();
            fs::write(ltmp.path().join("Case.bat"), "@echo off\r\necho U\r\n").unwrap();
            fs::write(ltmp.path().join("case.bat"), "@echo off\r\necho L\r\n").unwrap();
            fs::write(ltmp.path().join("ok.txt"), "clean").unwrap();

            let (lfd, mut staged) = make_state(ltmp.path(), wtmp.path());
            let snap_a = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();
            assert!(wtmp.path().join("ok.txt").is_file());
            // 1:1 NTFS $UpCase keeps `ß.txt` and `SS.txt` completely distinct (both sync cleanly)!
            assert_eq!(
                fs::read_to_string(wtmp.path().join("ß.txt")).unwrap(),
                "eszett_only"
            );
            assert_eq!(
                fs::read_to_string(wtmp.path().join("SS.txt")).unwrap(),
                "double_s_only"
            );
            fs::write(wtmp.path().join("SS.txt"), "double_s_updated").unwrap();
            host_server::sync_staged_back(
                &lfd,
                &mut staged,
                &snap_a,
                host_server::StagedSyncLimits::SYNC_BACK,
            )
            .unwrap();
            assert_eq!(
                fs::read_to_string(ltmp.path().join("ß.txt")).unwrap(),
                "eszett_only",
                "modifying SS.txt MUST NOT touch ß.txt under 1:1 NTFS $UpCase collation"
            );
            assert_eq!(
                fs::read_to_string(ltmp.path().join("SS.txt")).unwrap(),
                "double_s_updated"
            );
            assert!(
                !wtmp.path().join("Ä.txt").exists() && !wtmp.path().join("ä.txt").exists(),
                "Unicode Ä.txt / ä.txt MUST be quarantined on sync-in"
            );
            assert!(
                !wtmp.path().join("σ.txt").exists() && !wtmp.path().join("ς.txt").exists(),
                "Greek σ.txt / ς.txt (both NTFS $UpCase -> Σ.TXT) MUST be quarantined on sync-in"
            );
            // Bare relative reference to `Ä.txt` and `ς.txt` both fail closed!
            for cmd in ["type Ä.txt", "type ς.txt", "type σ.txt"] {
                let (inc_u, ref_u) =
                    host_server::extract_workspace_references(&[], "cmd.exe", &svec(&["/c", cmd]));
                assert!(
                    host_server::sync_staged_in(
                        &lfd,
                        &mut staged,
                        &inc_u,
                        &ref_u,
                        host_server::StagedSyncLimits::SYNC_IN,
                        false,
                    )
                    .is_err(),
                    "`{cmd}` MUST fail closed on NTFS $UpCase colliding files"
                );
            }
            // Bare extensionless program `case` resolves to colliding `case.bat` -> fails closed!
            let (inc_p, ref_p) = host_server::extract_workspace_references(&[], "case", &[]);
            assert!(
                host_server::sync_staged_in(
                    &lfd,
                    &mut staged,
                    &inc_p,
                    &ref_p,
                    host_server::StagedSyncLimits::SYNC_IN,
                    false,
                )
                .is_err()
            );
        }

        // --- B. Case-only rename survival (`Foo.txt` -> `foo.txt` and `Sub/` -> `sub/`) ---
        {
            let ltmp = tempfile::TempDir::new().unwrap();
            let wtmp = tempfile::TempDir::new().unwrap();
            fs::create_dir_all(ltmp.path().join("Sub")).unwrap();
            fs::write(ltmp.path().join("Foo.txt"), "keep_my_data").unwrap();
            fs::write(ltmp.path().join("Sub/Item.txt"), "nested_keep").unwrap();

            let (lfd, mut staged) = make_state(ltmp.path(), wtmp.path());
            let snap1 = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();
            host_server::sync_staged_back(
                &lfd,
                &mut staged,
                &snap1,
                host_server::StagedSyncLimits::SYNC_BACK,
            )
            .unwrap();

            // Case-only rename on Linux, followed by read-only winexec sync cycle!
            fs::rename(ltmp.path().join("Foo.txt"), ltmp.path().join("foo.txt")).unwrap();
            fs::rename(ltmp.path().join("Sub"), ltmp.path().join("sub")).unwrap();

            let snap2 = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();
            assert!(wtmp.path().join("foo.txt").is_file());
            assert!(!wtmp.path().join("Foo.txt").exists());
            assert!(wtmp.path().join("sub/Item.txt").is_file());
            assert!(!wtmp.path().join("Sub").exists());

            host_server::sync_staged_back(
                &lfd,
                &mut staged,
                &snap2,
                host_server::StagedSyncLimits::SYNC_BACK,
            )
            .unwrap();
            assert_eq!(
                fs::read_to_string(ltmp.path().join("foo.txt")).unwrap(),
                "keep_my_data"
            );
            assert_eq!(
                fs::read_to_string(ltmp.path().join("sub/Item.txt")).unwrap(),
                "nested_keep"
            );
        }

        // --- C. Split-case directory preservation (`Src/a.rs` + Windows recreated `src/b.rs` -> `Src/b.rs`) ---
        {
            let ltmp = tempfile::TempDir::new().unwrap();
            let wtmp = tempfile::TempDir::new().unwrap();
            fs::create_dir_all(ltmp.path().join("Src")).unwrap();
            fs::write(ltmp.path().join("Src/a.rs"), "fn a() {}").unwrap();

            let (lfd, mut staged) = make_state(ltmp.path(), wtmp.path());
            let snap = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();

            // Simulate Windows removing `Src` and recreating lowercase `src/b.rs` + `src/a.rs`!
            fs::remove_dir_all(wtmp.path().join("Src")).unwrap();
            fs::create_dir_all(wtmp.path().join("src")).unwrap();
            fs::write(wtmp.path().join("src/a.rs"), "fn a() {}").unwrap();
            fs::write(wtmp.path().join("src/b.rs"), "fn b() {}").unwrap();

            host_server::sync_staged_back(
                &lfd,
                &mut staged,
                &snap,
                host_server::StagedSyncLimits::SYNC_BACK,
            )
            .unwrap();
            assert_eq!(
                fs::read_to_string(ltmp.path().join("Src/b.rs")).unwrap(),
                "fn b() {}"
            );
            assert!(
                !ltmp.path().join("src").exists(),
                "sync-back MUST NOT create split-case duplicate `src/` alongside `Src/`"
            );
        }

        // --- D. Dir-to-file (`sub/child.txt` -> file `sub`) and file-to-dir (`sub` -> `sub/new.txt`) ---
        {
            let ltmp = tempfile::TempDir::new().unwrap();
            let wtmp = tempfile::TempDir::new().unwrap();
            fs::create_dir_all(ltmp.path().join("sub/deep")).unwrap();
            fs::write(ltmp.path().join("sub/deep/child.txt"), "inside_dir").unwrap();

            let (lfd, mut staged) = make_state(ltmp.path(), wtmp.path());
            let _ = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();
            assert!(wtmp.path().join("sub/deep/child.txt").is_file());

            // Replace directory `sub/` with regular file `sub` on Linux!
            fs::remove_dir_all(ltmp.path().join("sub")).unwrap();
            fs::write(ltmp.path().join("sub"), "now_a_file").unwrap();
            let _ = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();
            assert!(wtmp.path().join("sub").is_file());
            assert_eq!(
                fs::read_to_string(wtmp.path().join("sub")).unwrap(),
                "now_a_file"
            );

            // Now replace regular file `sub` back into directory `sub/new.txt`!
            fs::remove_file(ltmp.path().join("sub")).unwrap();
            fs::create_dir_all(ltmp.path().join("sub")).unwrap();
            fs::write(ltmp.path().join("sub/new.txt"), "back_to_dir").unwrap();
            let _ = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();
            assert_eq!(
                fs::read_to_string(wtmp.path().join("sub/new.txt")).unwrap(),
                "back_to_dir"
            );
        }

        // --- E. Concurrent Linux edit conflict preservation (modify, delete, and new-file race) ---
        {
            let ltmp = tempfile::TempDir::new().unwrap();
            let wtmp = tempfile::TempDir::new().unwrap();
            fs::write(ltmp.path().join("mod.txt"), "v0_orig").unwrap();
            fs::write(ltmp.path().join("del.txt"), "v0_orig").unwrap();

            let (lfd, mut staged) = make_state(ltmp.path(), wtmp.path());
            let snap = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();

            // While Windows runs: Linux concurrently edits BOTH files AND creates `new.txt`!
            fs::write(ltmp.path().join("mod.txt"), "LINUX_WINS_MOD").unwrap();
            fs::write(ltmp.path().join("del.txt"), "LINUX_WINS_DEL").unwrap();
            fs::write(ltmp.path().join("new.txt"), "LINUX_WINS_NEW").unwrap();

            // Meanwhile Windows modifies `mod.txt`, deletes `del.txt`, and creates `new.txt`!
            fs::write(wtmp.path().join("mod.txt"), "WIN_STALE_MOD").unwrap();
            fs::remove_file(wtmp.path().join("del.txt")).unwrap();
            fs::write(wtmp.path().join("new.txt"), "WIN_STALE_NEW").unwrap();

            let warnings = host_server::sync_staged_back(
                &lfd,
                &mut staged,
                &snap,
                host_server::StagedSyncLimits::SYNC_BACK,
            )
            .unwrap();
            assert_eq!(
                fs::read_to_string(ltmp.path().join("mod.txt")).unwrap(),
                "LINUX_WINS_MOD"
            );
            assert_eq!(
                fs::read_to_string(ltmp.path().join("del.txt")).unwrap(),
                "LINUX_WINS_DEL"
            );
            assert_eq!(
                fs::read_to_string(ltmp.path().join("new.txt")).unwrap(),
                "LINUX_WINS_NEW"
            );
            assert!(
                warnings.len() == 3 && warnings.iter().all(|w| w.contains("conflict")),
                "expected 3 conflict warnings, got: {warnings:?}"
            );
        }

        // --- F. `AC\Work` rename-swap fails closed on BOTH sync-in and sync-back ---
        {
            let ltmp = tempfile::TempDir::new().unwrap();
            let parent_w = tempfile::TempDir::new().unwrap();
            let w_orig = parent_w.path().join("Work");
            let w_moved = parent_w.path().join("Work_moved");
            fs::create_dir_all(&w_orig).unwrap();
            fs::write(ltmp.path().join("a.txt"), "hi").unwrap();

            let (lfd, mut staged) = make_state(ltmp.path(), &w_orig);
            let snap = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();

            // Rename-swap `Work` with a fresh directory at the same path!
            fs::rename(&w_orig, &w_moved).unwrap();
            fs::create_dir_all(&w_orig).unwrap();

            assert!(
                host_server::sync_staged_back(
                    &lfd,
                    &mut staged,
                    &snap,
                    host_server::StagedSyncLimits::SYNC_BACK,
                )
                .is_err(),
                "rename-swapped AC\\Work MUST fail closed on sync_staged_back"
            );
            assert!(
                host_server::sync_staged_in(
                    &lfd,
                    &mut staged,
                    &[],
                    &[],
                    host_server::StagedSyncLimits::SYNC_IN,
                    false,
                )
                .is_err(),
                "rename-swapped AC\\Work MUST fail closed on sync_staged_in"
            );
        }

        // --- G. Windows file->dir AND dir->file replacements on `sync_staged_back` (clean + conflict safety) ---
        {
            let ltmp = tempfile::TempDir::new().unwrap();
            let wtmp = tempfile::TempDir::new().unwrap();
            fs::write(ltmp.path().join("was_file"), "old_file_data").unwrap();
            fs::create_dir_all(ltmp.path().join("was_dir/deep")).unwrap();
            fs::write(ltmp.path().join("was_dir/deep/item.txt"), "old_dir_item").unwrap();
            // Also seed a directory with a concurrently-edited/untracked Linux file that MUST be preserved!
            fs::create_dir_all(ltmp.path().join("protected_dir")).unwrap();
            fs::write(ltmp.path().join("protected_dir/a.txt"), "orig_a").unwrap();
            fs::write(ltmp.path().join("protected_file"), "orig_f").unwrap();

            let (lfd, mut staged) = make_state(ltmp.path(), wtmp.path());
            let snap = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();

            // 1. Clean replacements on Windows:
            //    - `was_file` -> dir `was_file/child.txt`
            //    - `was_dir/` -> regular file `was_dir`
            fs::remove_file(wtmp.path().join("was_file")).unwrap();
            fs::create_dir_all(wtmp.path().join("was_file")).unwrap();
            fs::write(wtmp.path().join("was_file/child.txt"), "win_dir_child").unwrap();
            fs::remove_dir_all(wtmp.path().join("was_dir")).unwrap();
            fs::write(wtmp.path().join("was_dir"), "win_replaced_dir_with_file").unwrap();

            // 2. Conflicting replacements (Linux concurrently edits `protected_file` and adds `protected_dir/linux_new.txt`):
            fs::write(ltmp.path().join("protected_file"), "LINUX_EDITED_FILE").unwrap();
            fs::write(
                ltmp.path().join("protected_dir/linux_new.txt"),
                "LINUX_ADDED",
            )
            .unwrap();
            fs::remove_file(wtmp.path().join("protected_file")).unwrap();
            fs::create_dir_all(wtmp.path().join("protected_file")).unwrap();
            fs::write(wtmp.path().join("protected_file/x.txt"), "SHOULD_NOT_WRITE").unwrap();
            fs::remove_dir_all(wtmp.path().join("protected_dir")).unwrap();
            fs::write(wtmp.path().join("protected_dir"), "SHOULD_NOT_REPLACE_DIR").unwrap();

            let warnings = host_server::sync_staged_back(
                &lfd,
                &mut staged,
                &snap,
                host_server::StagedSyncLimits::SYNC_BACK,
            )
            .unwrap();

            // Clean Windows file->dir and dir->file both succeeded!
            assert!(ltmp.path().join("was_file").is_dir());
            assert_eq!(
                fs::read_to_string(ltmp.path().join("was_file/child.txt")).unwrap(),
                "win_dir_child"
            );
            assert!(ltmp.path().join("was_dir").is_file());
            assert_eq!(
                fs::read_to_string(ltmp.path().join("was_dir")).unwrap(),
                "win_replaced_dir_with_file"
            );

            // Conflicting Linux entries were 100% preserved — INCLUDING unchanged sibling
            // `protected_dir/a.txt` inside the conflict-blocked directory — with conflict warnings!
            assert!(ltmp.path().join("protected_file").is_file());
            assert_eq!(
                fs::read_to_string(ltmp.path().join("protected_file")).unwrap(),
                "LINUX_EDITED_FILE"
            );
            assert!(ltmp.path().join("protected_dir").is_dir());
            assert_eq!(
                fs::read_to_string(ltmp.path().join("protected_dir/a.txt")).unwrap(),
                "orig_a",
                "unchanged pre-exec sibling inside a conflict-blocked directory MUST survive intact"
            );
            assert_eq!(
                fs::read_to_string(ltmp.path().join("protected_dir/linux_new.txt")).unwrap(),
                "LINUX_ADDED"
            );
            assert!(
                warnings.len() >= 2 && warnings.iter().all(|w| w.contains("conflict")),
                "expected conflict warnings for protected file/dir replacements, got: {warnings:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn staged_ext4_sync_round4_inode_conflict_non_utf8_dir_preflight_and_excl() {
        use rustix::fs::{
            AtFlags, CWD, Mode, OFlags, Timespec, Timestamps, fstat, openat, statat, utimensat,
        };
        use std::collections::{BTreeSet, HashMap};
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let make_state = |lroot: &Path, wroot: &Path| {
            let lfd = openat(
                CWD,
                lroot,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let wfd = openat(
                CWD,
                wroot,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let wst = fstat(&wfd).unwrap();
            let staged = host_server::StagedSyncState {
                ac_work_fd: wfd,
                ac_work_wsl: wroot.to_path_buf(),
                ac_work_dev_ino: (wst.st_dev, wst.st_ino),
                win_ac_work_len: 40,
                synced_files: HashMap::new(),
                synced_dirs: BTreeSet::new(),
                last_sync_sec: None,
                needs_reparse_audit: false,
            };
            (lfd, staged)
        };

        // --- 1. `create_new_staged_file_excl_at` returns `Ok(None)` on `EEXIST` without touching existing file ---
        {
            let tmp = tempfile::TempDir::new().unwrap();
            fs::write(tmp.path().join("src1.txt"), "first_payload").unwrap();
            fs::write(tmp.path().join("src2.txt"), "second_payload").unwrap();
            let dir_fd = openat(
                CWD,
                tmp.path(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let mut f1 = fs::File::open(tmp.path().join("src1.txt")).unwrap();
            let first = host_server::create_new_staged_file_excl_at(
                &mut f1,
                &dir_fd,
                "target.txt",
                Mode::from_raw_mode(0o700),
                1024,
                1024,
                "target.txt",
            )
            .unwrap();
            assert!(first.is_some(), "first O_CREAT|O_EXCL create must succeed");
            let mut f2 = fs::File::open(tmp.path().join("src2.txt")).unwrap();
            let second = host_server::create_new_staged_file_excl_at(
                &mut f2,
                &dir_fd,
                "target.txt",
                Mode::from_raw_mode(0o700),
                1024,
                1024,
                "target.txt",
            )
            .unwrap();
            assert!(
                second.is_none(),
                "second O_CREAT|O_EXCL create on existing entry must return Ok(None)"
            );
            assert_eq!(
                fs::read_to_string(tmp.path().join("target.txt")).unwrap(),
                "first_payload",
                "EEXIST must NOT overwrite or truncate the existing file"
            );
        }

        // --- 2. Pre-exec `(st_dev, st_ino)` catches same-size + exact-mtime rename replacement of >1 MiB file ---
        {
            let ltmp = tempfile::TempDir::new().unwrap();
            let wtmp = tempfile::TempDir::new().unwrap();
            let big_len = 1024 * 1024 + 64;
            fs::write(ltmp.path().join("big.bin"), vec![b'A'; big_len]).unwrap();

            let (lfd, mut staged) = make_state(ltmp.path(), wtmp.path());
            let snap = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();
            let orig_st = statat(&lfd, "big.bin", AtFlags::SYMLINK_NOFOLLOW).unwrap();

            // Linux atomically replaces `big.bin` with a NEW inode of identical size & exact nanosecond mtime!
            let repl_path = ltmp.path().join("big.bin.repl");
            fs::write(&repl_path, vec![b'B'; big_len]).unwrap();
            let ts = Timestamps {
                last_access: Timespec {
                    tv_sec: orig_st.st_atime as _,
                    tv_nsec: orig_st.st_atime_nsec as _,
                },
                last_modification: Timespec {
                    tv_sec: orig_st.st_mtime as _,
                    tv_nsec: orig_st.st_mtime_nsec as _,
                },
            };
            utimensat(&lfd, "big.bin.repl", &ts, AtFlags::SYMLINK_NOFOLLOW).unwrap();
            fs::rename(&repl_path, ltmp.path().join("big.bin")).unwrap();
            let new_st = statat(&lfd, "big.bin", AtFlags::SYMLINK_NOFOLLOW).unwrap();
            assert_ne!(
                new_st.st_ino, orig_st.st_ino,
                "test setup requires distinct inode"
            );
            assert_eq!(new_st.st_size, orig_st.st_size);
            assert_eq!(new_st.st_mtime, orig_st.st_mtime);
            assert_eq!(new_st.st_mtime_nsec, orig_st.st_mtime_nsec);

            // Windows concurrently edits `big.bin` -> MUST detect inode conflict and preserve Linux's `B` bytes!
            fs::write(wtmp.path().join("big.bin"), vec![b'W'; big_len]).unwrap();
            let warnings = host_server::sync_staged_back(
                &lfd,
                &mut staged,
                &snap,
                host_server::StagedSyncLimits::SYNC_BACK,
            )
            .unwrap();
            assert!(
                warnings.iter().any(|w| w.contains("conflict")),
                "expected inode conflict warning on >1 MiB same-size/same-mtime rename, got: {warnings:?}"
            );
            assert_eq!(
                fs::read(ltmp.path().join("big.bin")).unwrap()[0],
                b'B',
                "Linux replacement inode MUST be preserved against Windows write-back"
            );

            // Windows deleting `big.bin` MUST also detect the inode change and preserve Linux's `B` file!
            fs::remove_file(wtmp.path().join("big.bin")).unwrap();
            let warnings_del = host_server::sync_staged_back(
                &lfd,
                &mut staged,
                &snap,
                host_server::StagedSyncLimits::SYNC_BACK,
            )
            .unwrap();
            assert!(
                warnings_del.iter().any(|w| w.contains("conflict")),
                "expected inode conflict warning on Windows delete, got: {warnings_del:?}"
            );
            assert_eq!(
                fs::read(ltmp.path().join("big.bin")).unwrap()[0],
                b'B',
                "Linux replacement inode MUST NOT be deleted by stale Windows removal"
            );
        }

        // --- 3. Non-UTF-8 child blocks Windows dir->file replacement BEFORE deleting any tracked sibling ---
        {
            let ltmp = tempfile::TempDir::new().unwrap();
            let wtmp = tempfile::TempDir::new().unwrap();
            let dir_path = ltmp.path().join("nonutf8_dir");
            fs::create_dir_all(&dir_path).unwrap();
            fs::write(dir_path.join("tracked.txt"), "keep_tracked").unwrap();
            let non_utf8_path = dir_path.join(OsStr::from_bytes(b"bad_\xff.txt"));
            fs::write(&non_utf8_path, "keep_nonutf8").unwrap();

            let (lfd, mut staged) = make_state(ltmp.path(), wtmp.path());
            let snap = host_server::sync_staged_in(
                &lfd,
                &mut staged,
                &[],
                &[],
                host_server::StagedSyncLimits::SYNC_IN,
                false,
            )
            .unwrap();
            assert!(wtmp.path().join("nonutf8_dir/tracked.txt").is_file());

            // Windows replaces `nonutf8_dir/` with a regular file!
            fs::remove_dir_all(wtmp.path().join("nonutf8_dir")).unwrap();
            fs::write(wtmp.path().join("nonutf8_dir"), "WIN_FILE_REPLACEMENT").unwrap();

            let warnings = host_server::sync_staged_back(
                &lfd,
                &mut staged,
                &snap,
                host_server::StagedSyncLimits::SYNC_BACK,
            )
            .unwrap();
            assert!(
                warnings.iter().any(|w| w.contains("conflict")),
                "expected conflict warning for dir with non-UTF-8 child, got: {warnings:?}"
            );
            assert!(dir_path.is_dir(), "Linux directory MUST remain a directory");
            assert_eq!(
                fs::read_to_string(dir_path.join("tracked.txt")).unwrap(),
                "keep_tracked",
                "tracked sibling MUST NOT be unlinked when dir contains a non-UTF-8 entry"
            );
            assert_eq!(
                fs::read_to_string(&non_utf8_path).unwrap(),
                "keep_nonutf8",
                "non-UTF-8 child MUST remain intact"
            );
        }

        // --- 4. Pre-flight validation rejects invalid/oversized Windows replacement dir BEFORE unlinking Linux file ---
        {
            let ltmp = tempfile::TempDir::new().unwrap();
            let wtmp = tempfile::TempDir::new().unwrap();
            fs::write(ltmp.path().join("orig_file"), "PRECIOUS_ORIGINAL").unwrap();

            let tight_limits = host_server::StagedSyncLimits {
                max_files: 10,
                max_total_bytes: 1024,
                max_single_file: 64,
            };
            let (lfd, mut staged) = make_state(ltmp.path(), wtmp.path());
            let snap =
                host_server::sync_staged_in(&lfd, &mut staged, &[], &[], tight_limits, false)
                    .unwrap();

            // 4a. Windows replaces `orig_file` with a dir containing an oversized (>64 byte) child!
            fs::remove_file(wtmp.path().join("orig_file")).unwrap();
            fs::create_dir_all(wtmp.path().join("orig_file")).unwrap();
            fs::write(wtmp.path().join("orig_file/ok.txt"), "small").unwrap();
            fs::write(wtmp.path().join("orig_file/huge.bin"), vec![b'X'; 128]).unwrap();

            assert!(
                host_server::sync_staged_back(&lfd, &mut staged, &snap, tight_limits).is_err(),
                "oversized child in Windows replacement dir MUST abort sync-back"
            );
            assert!(
                ltmp.path().join("orig_file").is_file(),
                "original Linux file MUST remain a regular file when preflight fails on oversized child"
            );
            assert_eq!(
                fs::read_to_string(ltmp.path().join("orig_file")).unwrap(),
                "PRECIOUS_ORIGINAL"
            );

            // 4b. Windows replacement dir containing a symlink MUST also abort BEFORE unlinking `orig_file`!
            fs::remove_file(wtmp.path().join("orig_file/huge.bin")).unwrap();
            std::os::unix::fs::symlink("/etc/passwd", wtmp.path().join("orig_file/evil_link"))
                .unwrap();
            assert!(
                host_server::sync_staged_back(&lfd, &mut staged, &snap, tight_limits).is_err(),
                "symlink in Windows replacement dir MUST abort sync-back"
            );
            assert!(
                ltmp.path().join("orig_file").is_file(),
                "original Linux file MUST remain untouched when preflight rejects symlink"
            );
            assert_eq!(
                fs::read_to_string(ltmp.path().join("orig_file")).unwrap(),
                "PRECIOUS_ORIGINAL"
            );
        }
    }

    #[test]
    fn route_a_real_workspace_cwd_policy_and_translation_preserve_security_guards() {
        let ntfs_ws = "/mnt/c/Users/Alice/repo";
        let ext4_ws = "/root/myproj";

        // 1. CWD validation accepts real workspace root, subdirs, AND legacy `/workspace`.
        assert!(
            validate_guest_cwd_rel_for_workspace(ntfs_ws, Some(ntfs_ws))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            validate_guest_cwd_rel_for_workspace("/mnt/c/Users/Alice/repo/sub/dir", Some(ntfs_ws))
                .unwrap(),
            svec(&["sub", "dir"])
        );
        assert_eq!(
            validate_guest_cwd_rel_for_workspace("/workspace/sub", Some(ntfs_ws)).unwrap(),
            svec(&["sub"])
        );
        assert_eq!(
            validate_guest_cwd_rel_for_workspace("/root/myproj/pkg", Some(ext4_ws)).unwrap(),
            svec(&["pkg"])
        );
        for bad in [
            "/mnt/c/Users/Alice/repo2",
            "/mnt/c/Users/Alice/other",
            "/mnt/c/Users/Alice/repo/../other",
            "/mnt/c/Users/Alice/repo/a:b",
            "/mnt/c/Users/Alice/repo/CON",
            "/root/other",
            "/etc",
        ] {
            assert!(
                validate_guest_cwd_rel_for_workspace(bad, Some(ntfs_ws)).is_err(),
                "expected bad cwd `{bad}` to be rejected"
            );
        }

        // 2. Gate 1 policy allows real workspace paths while blocking sibling/parent/ADS/sensitive paths.
        assert!(
            inspect_command_policy_for_workspace(
                "powershell.exe",
                &svec(&["-Command", "Get-Content /mnt/c/Users/Alice/repo/src/main.rs"]),
                "/mnt/c/Users/Alice/repo/src",
                Some(ntfs_ws),
            )
            .is_ok()
        );
        assert!(
            inspect_command_policy_for_workspace(
                "cmd.exe",
                &svec(&["/c", "type /root/myproj/README.md"]),
                ext4_ws,
                Some(ext4_ws),
            )
            .is_ok()
        );
        for (prog, args) in [
            ("cmd.exe", vec!["/c", "type /mnt/c/Users/Alice/repo2/secret.txt"]),
            ("cmd.exe", vec!["/c", "type /mnt/c/Users/Alice/other/secret.txt"]),
            (
                "cmd.exe",
                vec!["/c", "type /mnt/c/Users/Alice/repo/../../Windows/win.ini"],
            ),
            ("cmd.exe", vec!["/c", "type /mnt/c/Users/Alice/repo/a.exe:ads"]),
            ("cmd.exe", vec!["/c", "type /mnt/c/Users/Alice/repo:ads"]),
            ("cmd.exe", vec!["/c", "type /mnt/c/Users/Alice/repo/.ssh/id_rsa"]),
            ("/mnt/c/Users/Alice/repo/a.exe:ads", vec![]),
            ("cmd.exe", vec!["/c", "type /etc/shadow"]),
        ] {
            assert!(
                inspect_command_policy_for_workspace(prog, &svec(&args), ntfs_ws, Some(ntfs_ws))
                    .is_err(),
                "expected blocked command: {prog} {args:?}"
            );
        }

        // 3. Path translation maps both real workspace paths (including spaces) and `/workspace`.
        assert_eq!(
            translate_guest_arg_paths_for_workspace(
                "/mnt/c/Users/Alice/repo/my dir/a.txt",
                r"C:\Users\Alice\repo",
                Some(ntfs_ws),
                None,
            )
            .unwrap(),
            r"C:\Users\Alice\repo\my dir\a.txt"
        );
        assert_eq!(
            translate_guest_arg_paths_for_workspace(
                "Get-Content /mnt/c/Users/Alice/repo/src/main.rs",
                r"C:\Users\Alice\repo",
                Some(ntfs_ws),
                None,
            )
            .unwrap(),
            r"Get-Content C:\Users\Alice\repo\src\main.rs"
        );
        assert_eq!(
            translate_guest_arg_paths_for_workspace(
                "echo /mnt/c/Users/Alice/repo2/foo",
                r"C:\Users\Alice\repo",
                Some(ntfs_ws),
                None,
            )
            .unwrap(),
            "echo /mnt/c/Users/Alice/repo2/foo"
        );
        assert!(
            translate_guest_arg_paths_for_workspace(
                "/mnt/c/Users/Alice/repo/../../secret",
                r"C:\Users\Alice\repo",
                Some(ntfs_ws),
                None,
            )
            .is_err()
        );
        assert!(
            translate_guest_arg_paths_for_workspace(
                "/mnt/c/Users/Alice/repo/a.exe:ads",
                r"C:\Users\Alice\repo",
                Some(ntfs_ws),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn route_a_gate3_sanitizer_uses_real_workspace_and_home_without_hardcoding_home_dev() {
        let profile = "Berth.WinBridge.ZeroNet.abc123.00112233445566778899aabbccddeeff";
        let ac = format!(r"C:\Users\Alice\AppData\Local\Packages\{profile}\AC");

        // Case 1: DirectNtfs real workspace `/mnt/c/Users/Alice/repo` and real home `/home/alice`
        let ntfs_facts = WinHostFacts {
            win_ws_root: r"C:\Users\Alice\repo".into(),
            win_ac_folder: ac.clone(),
            win_userprofile: r"C:\Users\Alice".into(),
            win_username: "Alice".into(),
            win_computername: "WORKSTATION-99".into(),
            win_user_sid: "S-1-5-21-123456789-987654321-111111111-1001".into(),
            linux_real_home: "/home/alice".into(),
            cage_hostname: "dev-a1b2c3".into(),
            extra_secrets: vec![profile.into()],
            ..Default::default()
        };
        let san = WinOutputSanitizer::with_guest_paths(
            &ntfs_facts,
            "/mnt/c/Users/Alice/repo",
            "/home/alice",
        );
        let raw = format!(
            "ws=C:\\Users\\Alice\\repo\\src\\main.rs\ntmp={ac}\\Temp\\x.tmp\njson={{\"p\":\"C:\\\\Users\\\\Alice\\\\repo\\nnext\"}}\nbare={profile}\n"
        );
        let clean = san.sanitize(&raw);
        assert!(
            clean.contains("ws=/mnt/c/Users/Alice/repo/src/main.rs"),
            "clean={clean}"
        );
        assert!(
            clean.contains("tmp=/home/alice/.cache/win/Temp/x.tmp"),
            "clean={clean}"
        );
        assert!(
            clean.contains(r#"json={"p":"/mnt/c/Users/Alice/repo\nnext"}"#),
            "clean={clean}"
        );
        assert!(clean.contains("bare=[REDACTED_SECRET]"), "clean={clean}");
        assert!(!clean.contains("/home/dev"), "clean={clean}");
        assert!(!clean.contains(profile), "clean={clean}");

        // Case 2: StagedExt4 real workspace `/root/myproj` and real home `/root`
        let work = format!(r"{ac}\Work");
        let ext4_facts = WinHostFacts {
            win_ws_root: work.clone(),
            win_ac_folder: ac.clone(),
            win_userprofile: r"C:\Users\Alice".into(),
            win_username: "Alice".into(),
            linux_real_home: "/root".into(),
            extra_secrets: vec![profile.into()],
            ..Default::default()
        };
        let san_ext4 = WinOutputSanitizer::with_guest_paths(&ext4_facts, "/root/myproj", "/root");
        let raw_ext4 = format!("cwd={work}\\src\\lib.rs\ntmp={ac}\\Temp\\y.tmp\nuser=Alice\n");
        let clean_ext4 = san_ext4.sanitize(&raw_ext4);
        assert!(
            clean_ext4.contains("cwd=/root/myproj/src/lib.rs"),
            "clean_ext4={clean_ext4}"
        );
        assert!(
            clean_ext4.contains("tmp=/root/.cache/win/Temp/y.tmp"),
            "clean_ext4={clean_ext4}"
        );
        assert!(!clean_ext4.contains("/home/dev"), "clean_ext4={clean_ext4}");
        assert!(!clean_ext4.contains("Alice"), "clean_ext4={clean_ext4}");
        assert!(!clean_ext4.contains(profile), "clean_ext4={clean_ext4}");
    }
}
