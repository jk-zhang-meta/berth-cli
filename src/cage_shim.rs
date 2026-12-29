//! Authenticated loopback HTTP/1.1 + SSE Streaming + WebSocket Upgrade
//! (`101 Switching Protocols`) reverse proxy for Berth v2 AGS launches.
//!
//! Enforces all Codex Review Blocker #5.3 security controls:
//! 1. Binds ONLY to `127.0.0.1:<port>` (ephemeral `:0` by default).
//! 2. Independent per-launch random 32-byte hex bearer secrets:
//!    - LLM API shim (`ags-shim-<64hex>`) checked in constant time on every HTTP
//!      request and WebSocket upgrade to `listen_addr`.
//!    - ForwardProxy (`ags-proxy-<64hex>`) checked in constant time on every
//!      HTTP CONNECT / plain HTTP proxy / SOCKS5h connection to `proxy_addr`.
//! 3. Validates `Host` is strictly `127.0.0.1:<port>` or `localhost:<port>`.
//! 4. Rejects ANY request carrying an `Origin` header (`403 Forbidden`).
//! 5. Strictly allowlists provider API prefixes (`/v1/`, `/v1beta/`,
//!    `/responses`, `/messages`, `/models`, `/chat/completions`, plus exact
//!    authenticated `/healthz`).
//! 6. Keeps the real Berth Ed25519 `lease_token` strictly in RAM; strips the
//!    ephemeral shim token and injects upstream Berth headers + fresh
//!    `X-Berth-Operation-ID` per request.
//! 7. Zero-buffered SSE streaming AND full-duplex bidirectional WebSocket
//!    tunneling over both `http://` and `https://` (`rustls`).
//! 8. Pre-commit `409 cage_rebind_required` detection writing ONLY opaque
//!    `RebindSignal` (NEVER `lease_token`) atomically with `0600` perms.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::berth::{
    AGS_VERSION_HEADER_VALUE, BerthError, BerthLeaseStatus, BerthStatusWindow, ClientTransport,
    ParsedUrl, RebindSignal, parse_http_status_code, read_chunked_body, write_private_file_atomic,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REBIND_BODY_BYTES: usize = 1024 * 1024;
const MAX_INGRESS_503_BODY_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_CONNS: usize = 256;
const CLIENT_HEAD_TIMEOUT: Duration = Duration::from_secs(15);

/// Reactive callback invoked by [`CageShim`] when a pre-forward ingress failure occurs.
/// Parameters: `(failed_ingress_node_id, wait_for_result) -> switched_to_new_ingress`.
pub type IngressFailoverHook = Arc<dyn Fn(Option<i64>, bool) -> bool + Send + Sync>;

#[derive(Clone)]
pub struct CageShimConfig {
    pub bind_addr: String,
    pub ingress_url: String,
    pub lease_id: String,
    pub lease_token: String,
    pub work_session_id: String,
    pub cage_tz: String,
    pub cage_country: String,
    pub cage_strict: bool,
    pub rebind_file: Option<PathBuf>,
    pub ready_file: Option<PathBuf>,
    pub upstream_timeout: Duration,
    /// When true, once a `409 cage_rebind_required` is intercepted, immediately
    /// fast-reject subsequent client SDK retry requests with non-retryable HTTP 400
    /// so `bh --auto-rebind` does not wait through 15-30s of SDK exponential backoff.
    pub abort_retries_on_rebind: bool,
    /// Real execution client OS (`"MacOS"` | `"Linux"` | `"Windows"`), version, and arch
    /// (`"arm64"` | `"x64"`). Sent as internal `X-Berth-Exec-*` headers to Landing Edge
    /// (stripped before AI upstream) so Edge aligns User-Agent / headers to the true execution OS.
    pub exec_os: String,
    pub exec_os_version: String,
    pub exec_arch: String,
    /// Optional initially bound account ID from the acquired lease (used for live status tracking).
    pub initial_account_id: Option<i64>,
    /// Canonical platform name (`"anthropic"`, `"openai"`, `"antigravity"`, `"grok"`).
    pub platform: String,
}

impl fmt::Debug for CageShimConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CageShimConfig")
            .field("bind_addr", &self.bind_addr)
            .field("ingress_url", &self.ingress_url)
            .field("lease_id", &self.lease_id)
            .field("lease_token", &"[REDACTED]")
            .field("work_session_id", &self.work_session_id)
            .field("cage_tz", &self.cage_tz)
            .field("cage_country", &self.cage_country)
            .field("cage_strict", &self.cage_strict)
            .field("rebind_file", &self.rebind_file)
            .field("ready_file", &self.ready_file)
            .field("initial_account_id", &self.initial_account_id)
            .field("platform", &self.platform)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyFilePayload {
    pub listen_url: String,
    pub shim_token: String,
}

impl fmt::Debug for ReadyFilePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadyFilePayload")
            .field("listen_url", &self.listen_url)
            .field("shim_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimMetricsSnapshot {
    pub requests_total: u64,
    pub requests_forwarded: u64,
    pub auth_rejected: u64,
    pub forbidden_rejected: u64,
    pub not_found_rejected: u64,
    pub ws_upgrades: u64,
    pub rebind_signals: u64,
    pub last_rebind: Option<RebindSignal>,
    #[serde(default)]
    pub proxy_tunnels_opened: u64,
    #[serde(default)]
    pub proxy_tunnels_rejected: u64,
    #[serde(default)]
    pub proxy_bytes_tx: u64,
    #[serde(default)]
    pub proxy_bytes_rx: u64,
}

struct LeaseSecrets {
    lease_id: String,
    lease_token: String,
    work_session_id: String,
    cage_tz: String,
    cage_country: String,
    cage_strict: bool,
    ingress: ParsedUrl,
    ingress_url_raw: String,
    ingress_node_id: Option<i64>,
}

impl fmt::Debug for LeaseSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseSecrets")
            .field("lease_id", &self.lease_id)
            .field("lease_token", &"[REDACTED]")
            .field(
                "ingress_origin",
                &crate::berth::redact_url_origin(&self.ingress_url_raw),
            )
            .field("ingress_node_id", &self.ingress_node_id)
            .finish()
    }
}

struct ShimMetrics {
    requests_total: AtomicU64,
    requests_forwarded: AtomicU64,
    auth_rejected: AtomicU64,
    forbidden_rejected: AtomicU64,
    not_found_rejected: AtomicU64,
    ws_upgrades: AtomicU64,
    rebind_signals: AtomicU64,
    last_rebind: Mutex<Option<RebindSignal>>,
    proxy_tunnels_opened: AtomicU64,
    proxy_tunnels_rejected: AtomicU64,
    proxy_bytes_tx: AtomicU64,
    proxy_bytes_rx: AtomicU64,
}

impl ShimMetrics {
    fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            requests_forwarded: AtomicU64::new(0),
            auth_rejected: AtomicU64::new(0),
            forbidden_rejected: AtomicU64::new(0),
            not_found_rejected: AtomicU64::new(0),
            ws_upgrades: AtomicU64::new(0),
            rebind_signals: AtomicU64::new(0),
            last_rebind: Mutex::new(None),
            proxy_tunnels_opened: AtomicU64::new(0),
            proxy_tunnels_rejected: AtomicU64::new(0),
            proxy_bytes_tx: AtomicU64::new(0),
            proxy_bytes_rx: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> ShimMetricsSnapshot {
        ShimMetricsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            requests_forwarded: self.requests_forwarded.load(Ordering::Relaxed),
            auth_rejected: self.auth_rejected.load(Ordering::Relaxed),
            forbidden_rejected: self.forbidden_rejected.load(Ordering::Relaxed),
            not_found_rejected: self.not_found_rejected.load(Ordering::Relaxed),
            ws_upgrades: self.ws_upgrades.load(Ordering::Relaxed),
            rebind_signals: self.rebind_signals.load(Ordering::Relaxed),
            last_rebind: self.last_rebind.lock().ok().and_then(|g| g.clone()),
            proxy_tunnels_opened: self.proxy_tunnels_opened.load(Ordering::Relaxed),
            proxy_tunnels_rejected: self.proxy_tunnels_rejected.load(Ordering::Relaxed),
            proxy_bytes_tx: self.proxy_bytes_tx.load(Ordering::Relaxed),
            proxy_bytes_rx: self.proxy_bytes_rx.load(Ordering::Relaxed),
        }
    }
}

struct LiveStatusState {
    lease_id: String,
    account_id: Option<i64>,
    platform: String,
    account_type: String,
    auth_mode: String,
    change_gen: u64,
    central_snapshot: Option<BerthLeaseStatus>,
    central_fetched_at: Option<i64>,
    central_received_at: Option<i64>,
    header_windows: BTreeMap<String, BerthStatusWindow>,
    header_updated_at: BTreeMap<String, i64>,
}

struct LiveStatusCoordinator {
    inner: Mutex<LiveStatusState>,
    notify_cv: Condvar,
    status_revision: AtomicU64,
    status_notify: tokio::sync::Notify,
}

impl LiveStatusCoordinator {
    fn new(lease_id: String, initial_account_id: Option<i64>, platform: String) -> Self {
        Self {
            inner: Mutex::new(LiveStatusState {
                lease_id,
                account_id: initial_account_id.filter(|&id| id > 0),
                platform,
                account_type: String::new(),
                auth_mode: String::new(),
                change_gen: 0,
                central_snapshot: None,
                central_fetched_at: None,
                central_received_at: None,
                header_windows: BTreeMap::new(),
                header_updated_at: BTreeMap::new(),
            }),
            notify_cv: Condvar::new(),
            status_revision: AtomicU64::new(0),
            status_notify: tokio::sync::Notify::new(),
        }
    }

    fn bump_status_revision(&self) {
        self.status_revision.fetch_add(1, Ordering::Release);
        self.status_notify.notify_waiters();
    }

    fn status_revision(&self) -> u64 {
        self.status_revision.load(Ordering::Acquire)
    }

    async fn wait_for_status_update(&self, since_rev: u64) {
        loop {
            let notified = self.status_notify.notified();
            if self.status_revision.load(Ordering::Acquire) != since_rev {
                return;
            }
            notified.await;
            if self.status_revision.load(Ordering::Acquire) != since_rev {
                return;
            }
        }
    }

    fn reset_account_cached_state(guard: &mut LiveStatusState) {
        guard.account_type.clear();
        guard.auth_mode.clear();
        guard.header_windows.clear();
        guard.header_updated_at.clear();
        guard.central_snapshot = None;
        guard.central_fetched_at = None;
        guard.central_received_at = None;
        guard.change_gen = guard.change_gen.wrapping_add(1);
    }

    fn notify_all_waiters(&self) {
        let _guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.notify_cv.notify_all();
        self.status_notify.notify_waiters();
    }

    fn on_lease_updated(&self, new_lease_id: String, new_account_id: Option<i64>) {
        let normalized_acct = new_account_id.filter(|&id| id > 0);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let lease_changed = !new_lease_id.is_empty() && new_lease_id != guard.lease_id;
        let acct_changed = match normalized_acct {
            Some(id) => guard.account_id != Some(id),
            None => lease_changed && guard.account_id.is_some(),
        };
        if lease_changed {
            guard.lease_id = new_lease_id;
        }
        if lease_changed || acct_changed {
            if let Some(id) = normalized_acct {
                guard.account_id = Some(id);
            } else if lease_changed {
                guard.account_id = None;
            }
            Self::reset_account_cached_state(&mut guard);
            self.notify_cv.notify_all();
            drop(guard);
            self.bump_status_revision();
        }
    }

    fn sniff_response_headers(
        &self,
        headers: &[(String, String)],
        now_unix: i64,
        dispatch_lease_id: &str,
        dispatch_gen: u64,
        dispatch_account_id: Option<i64>,
    ) {
        let parsed_acct = find_header_ci(headers, "x-berth-account-id")
            .and_then(|v| v.trim().parse::<i64>().ok())
            .filter(|&id| id > 0);
        let parsed_windows = parse_passive_rate_limit_windows(headers, now_unix);
        if parsed_acct.is_none() && parsed_windows.is_empty() {
            return;
        }
        let mut changed = false;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !dispatch_lease_id.is_empty()
            && !guard.lease_id.is_empty()
            && guard.lease_id != dispatch_lease_id
        {
            return;
        }
        if guard.change_gen != dispatch_gen {
            let Some(resp_acct) = parsed_acct else {
                return;
            };
            if guard.account_id != Some(resp_acct) {
                if dispatch_account_id == Some(resp_acct) {
                    // Delayed response from the pre-switch account: never revert or pollute.
                    return;
                }
                guard.account_id = Some(resp_acct);
                Self::reset_account_cached_state(&mut guard);
                self.notify_cv.notify_all();
                changed = true;
            }
        } else if let Some(new_id) = parsed_acct
            && guard.account_id != Some(new_id)
        {
            guard.account_id = Some(new_id);
            Self::reset_account_cached_state(&mut guard);
            self.notify_cv.notify_all();
            changed = true;
        }
        if !parsed_windows.is_empty() {
            for (key, win) in parsed_windows {
                guard.header_windows.insert(key.clone(), win);
                guard.header_updated_at.insert(key, now_unix);
            }
            changed = true;
        }
        drop(guard);
        if changed {
            self.bump_status_revision();
        }
    }

    fn update_central_status(
        &self,
        lease_id: &str,
        expected_gen: Option<u64>,
        snapshot: BerthLeaseStatus,
        now_unix: i64,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(exp) = expected_gen
            && guard.change_gen != exp
        {
            return;
        }
        if !lease_id.is_empty() && !guard.lease_id.is_empty() && lease_id != guard.lease_id {
            return;
        }
        if let Some(snap_acct) = snapshot.account_id.filter(|&id| id > 0) {
            if guard.account_id.is_some_and(|cur| cur != snap_acct) {
                guard.account_type.clear();
                guard.header_windows.clear();
                guard.header_updated_at.clear();
            }
            guard.account_id = Some(snap_acct);
        }
        if !snapshot.platform.is_empty() {
            guard.platform = snapshot.platform.clone();
        }
        if !snapshot.account_type.is_empty() {
            guard.account_type = snapshot.account_type.clone();
        }
        // Always overwrite `auth_mode` (including `""` for conventional OAuth) so a
        // previous account's `"siwc"` auth mode can never stick after switching.
        guard.auth_mode = snapshot.auth_mode.clone();
        let fetched_ts = if snapshot.fetched_at > 0 {
            snapshot.fetched_at
        } else {
            now_unix
        };
        guard.central_fetched_at = Some(fetched_ts);
        guard.central_received_at = Some(now_unix);
        guard.central_snapshot = Some(snapshot);
        drop(guard);
        self.bump_status_revision();
    }

    fn merged_status(&self, now_unix: i64) -> BerthLeaseStatus {
        const PASSIVE_WINDOW_STALE_SECS: i64 = 1800;

        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut merged = match &guard.central_snapshot {
            Some(snap)
                if guard.account_id.is_none()
                    || snap.account_id.is_none()
                    || snap.account_id == guard.account_id =>
            {
                snap.clone()
            }
            _ => BerthLeaseStatus {
                account_id: guard.account_id,
                platform: guard.platform.clone(),
                account_type: guard.account_type.clone(),
                auth_mode: guard.auth_mode.clone(),
                fetched_at: 0,
                windows: BTreeMap::new(),
                antigravity_quota: BTreeMap::new(),
                resets: None,
            },
        };
        if let Some(acct) = guard.account_id {
            merged.account_id = Some(acct);
        }
        if merged.platform.is_empty() {
            merged.platform = guard.platform.clone();
        }
        if merged.account_type.is_empty() {
            merged.account_type = guard.account_type.clone();
        }
        if merged.auth_mode.is_empty() {
            merged.auth_mode = guard.auth_mode.clone();
        }

        let central_ts = guard.central_fetched_at.unwrap_or(0);
        // Clamp Central's server timestamp to local receive time when comparing against
        // local header timestamps so positive server clock skew never eclipses fresher live headers.
        let central_compare_ts = match (guard.central_fetched_at, guard.central_received_at) {
            (Some(fetched), Some(received)) => fetched.min(received),
            (Some(fetched), None) => fetched,
            _ => 0,
        };
        let mut latest_ts = central_ts;
        for (key, hdr_win) in &guard.header_windows {
            let hdr_ts = guard.header_updated_at.get(key).copied().unwrap_or(0);
            if hdr_win.resets_at.is_some_and(|r| r > 0 && r <= now_unix) {
                continue;
            }
            let central_has_key = merged.windows.contains_key(key);
            if !central_has_key && now_unix.saturating_sub(hdr_ts) > PASSIVE_WINDOW_STALE_SECS {
                continue;
            }
            if !central_has_key || hdr_ts >= central_compare_ts {
                if hdr_ts > latest_ts {
                    latest_ts = hdr_ts;
                }
                let mut combined = hdr_win.clone();
                if combined.resets_at.is_none()
                    && let Some(prev) = merged.windows.get(key)
                {
                    combined.resets_at = prev.resets_at;
                }
                merged.windows.insert(key.clone(), combined);
            }
        }
        // Keep `fetched_at = 0` when no Central snapshot or passive rate-limit
        // observation has ever been received so callers see an explicit unknown
        // state (`stale: true`) instead of fabricating a fresh timestamp.
        merged.fetched_at = latest_ts;
        merged
    }

    fn snapshot_lease_and_gen(&self) -> (String, u64) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (guard.lease_id.clone(), guard.change_gen)
    }

    fn snapshot_dispatch_context(&self) -> (String, u64, Option<i64>) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (guard.lease_id.clone(), guard.change_gen, guard.account_id)
    }

    fn current_lease_id(&self) -> String {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lease_id
            .clone()
    }

    fn account_change_generation(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .change_gen
    }

    fn wait_for_change_or_timeout(
        &self,
        since_gen: u64,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (guard_after, _) = self
            .notify_cv
            .wait_timeout_while(guard, timeout, |st| {
                !stop.load(Ordering::Acquire) && st.change_gen == since_gen
            })
            .unwrap_or_else(|e| e.into_inner());
        if stop.load(Ordering::Acquire) {
            return false;
        }
        guard_after.change_gen != since_gen
    }
}

fn unix_timestamp_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn find_header_ci<'a>(headers: &'a [(String, String)], target: &str) -> Option<&'a str> {
    headers
        .iter()
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

fn parse_reset_timestamp(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<i64>()
        && secs > 0
    {
        return Some(secs);
    }
    chrono::DateTime::parse_from_rfc3339(trimmed)
        .ok()
        .map(|dt| dt.timestamp())
        .filter(|&ts| ts > 0)
}

fn round_percentage(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

fn parse_passive_rate_limit_windows(
    headers: &[(String, String)],
    now_unix: i64,
) -> Vec<(String, BerthStatusWindow)> {
    let mut out = Vec::new();

    // Claude / Anthropic unified rate-limit headers (utilization is 0.0..1.0 fraction).
    const CLAUDE_WINDOWS: &[(&str, &str, &str, i64)] = &[
        (
            "five_hour",
            "anthropic-ratelimit-unified-5h-utilization",
            "anthropic-ratelimit-unified-5h-reset",
            300,
        ),
        (
            "seven_day",
            "anthropic-ratelimit-unified-7d-utilization",
            "anthropic-ratelimit-unified-7d-reset",
            10080,
        ),
        (
            "seven_day_fable",
            "anthropic-ratelimit-unified-7d_oi-utilization",
            "anthropic-ratelimit-unified-7d_oi-reset",
            10080,
        ),
        (
            "seven_day_sonnet",
            "anthropic-ratelimit-unified-7d_sonnet-utilization",
            "anthropic-ratelimit-unified-7d_sonnet-reset",
            10080,
        ),
    ];
    for &(key, util_hdr, reset_hdr, win_mins) in CLAUDE_WINDOWS {
        if let Some(raw_util) = find_header_ci(headers, util_hdr)
            && let Ok(util) = raw_util.trim().parse::<f64>()
            && util.is_finite()
            && util >= 0.0
        {
            let resets_at = find_header_ci(headers, reset_hdr).and_then(parse_reset_timestamp);
            out.push((
                key.to_string(),
                BerthStatusWindow {
                    used_percentage: Some(round_percentage(util * 100.0)),
                    resets_at,
                    window_minutes: Some(win_mins),
                },
            ));
        }
    }

    // Codex / OpenAI rate-limit headers (used-percent is already 0..100).
    const CODEX_SLOTS: &[(&str, &str, &str, &str, &str, i64)] = &[
        (
            "x-codex-primary-used-percent",
            "x-codex-primary-reset-at",
            "x-codex-primary-reset-after-seconds",
            "x-codex-primary-window-minutes",
            "five_hour",
            300,
        ),
        (
            "x-codex-secondary-used-percent",
            "x-codex-secondary-reset-at",
            "x-codex-secondary-reset-after-seconds",
            "x-codex-secondary-window-minutes",
            "seven_day",
            10080,
        ),
    ];
    for &(pct_hdr, reset_at_hdr, reset_after_hdr, mins_hdr, default_key, default_mins) in
        CODEX_SLOTS
    {
        if let Some(raw_pct) = find_header_ci(headers, pct_hdr)
            && let Ok(pct) = raw_pct.trim().parse::<f64>()
            && pct.is_finite()
            && pct >= 0.0
        {
            let parsed_mins = find_header_ci(headers, mins_hdr)
                .and_then(|v| v.trim().parse::<i64>().ok())
                .filter(|&m| m > 0);
            let key = match parsed_mins {
                Some(m) if m <= 1440 => "five_hour",
                Some(_) => "seven_day",
                None => default_key,
            };
            let resets_at = find_header_ci(headers, reset_at_hdr)
                .and_then(parse_reset_timestamp)
                .or_else(|| {
                    find_header_ci(headers, reset_after_hdr)
                        .and_then(|v| v.trim().parse::<i64>().ok())
                        .filter(|&secs| secs >= 0)
                        .map(|secs| now_unix.saturating_add(secs))
                });
            out.push((
                key.to_string(),
                BerthStatusWindow {
                    used_percentage: Some(round_percentage(pct)),
                    resets_at,
                    window_minutes: Some(parsed_mins.unwrap_or(default_mins)),
                },
            ));
        }
    }

    out
}

struct ShimSharedState {
    bound_port: u16,
    shim_token_digest: [u8; 32],
    proxy_token_digest: [u8; 32],
    upstream_timeout: Duration,
    rebind_file: Option<PathBuf>,
    abort_retries_on_rebind: bool,
    exec_os: String,
    exec_os_version: String,
    exec_arch: String,
    rebind_signaled: AtomicBool,
    secrets: RwLock<LeaseSecrets>,
    failover_hook: RwLock<Option<IngressFailoverHook>>,
    live_status: LiveStatusCoordinator,
    metrics: ShimMetrics,
    shutdown: AtomicBool,
    active_conns: AtomicUsize,
}

impl ShimSharedState {
    fn has_failover_hook(&self) -> bool {
        self.failover_hook
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    fn trigger_ingress_failover(&self, failed_node_id: Option<i64>, wait: bool) -> bool {
        let hook = self.failover_hook.read().ok().and_then(|g| g.clone());
        match hook {
            Some(cb) => cb(failed_node_id, wait),
            None => false,
        }
    }
}

fn validate_ingress_url(raw: &str) -> Result<ParsedUrl, BerthError> {
    let ingress = ParsedUrl::parse(raw).map_err(|_| {
        BerthError::InvalidArgument("cage shim received invalid ingress URL".into())
    })?;
    if !ingress.is_https && !is_loopback_host(&ingress.host) {
        let require_tls = std::env::var("BERTH_REQUIRE_TLS_INGRESS")
            .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
        if require_tls {
            return Err(BerthError::InvalidArgument(format!(
                "cage shim refuses non-TLS remote ingress `{}` because BERTH_REQUIRE_TLS_INGRESS is enabled",
                crate::berth::redact_url_origin(raw)
            )));
        }
    }
    Ok(ingress)
}

/// Returns true ONLY when a 502/503 response body carries an authoritative pre-forward
/// ingress/BRT2-hub rejection code (never matching arbitrary text inside provider errors).
fn is_pre_forward_ingress_rejection(status_code: u16, body: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    let trimmed = text.trim();
    if status_code == 502 {
        return trimmed.eq_ignore_ascii_case("tunnel dispatch failed")
            || trimmed.eq_ignore_ascii_case("brt2 hub handoff execute failed");
    }
    if status_code != 503 {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("reverse tunnel hub unavailable") {
        return true;
    }
    let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return false;
    };
    let is_ingress_code = |s: &str| {
        matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "revocation_snapshot_stale" | "edge_node_stale" | "ingress_unavailable"
        )
    };
    if json
        .get("error")
        .and_then(|v| v.as_str())
        .is_some_and(is_ingress_code)
        || json
            .get("code")
            .and_then(|v| v.as_str())
            .is_some_and(is_ingress_code)
        || json
            .get("reason")
            .and_then(|v| v.as_str())
            .is_some_and(is_ingress_code)
    {
        return true;
    }
    if let Some(err_obj) = json.get("error").and_then(|v| v.as_object()) {
        return err_obj
            .get("code")
            .and_then(|v| v.as_str())
            .is_some_and(is_ingress_code)
            || err_obj
                .get("reason")
                .and_then(|v| v.as_str())
                .is_some_and(is_ingress_code);
    }
    false
}

enum ChunkedScan {
    Incomplete,
    Complete(Vec<u8>),
    TooLarge,
    Invalid,
}

/// Scans raw HTTP/1.1 chunked bytes non-destructively to determine whether a complete
/// message fits within `max_decoded_bytes`.
fn try_decode_complete_chunked(raw: &[u8], max_decoded_bytes: usize) -> ChunkedScan {
    let mut pos = 0usize;
    let mut decoded = Vec::new();
    loop {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return ChunkedScan::Incomplete;
        };
        let line_bytes = &raw[pos..pos + rel_crlf];
        let Ok(line_str) = std::str::from_utf8(line_bytes) else {
            return ChunkedScan::Invalid;
        };
        let hex_part = line_str.trim().split(';').next().unwrap_or("").trim();
        let Ok(chunk_size) = usize::from_str_radix(hex_part, 16) else {
            return ChunkedScan::Invalid;
        };
        pos += rel_crlf + 2;
        if chunk_size == 0 {
            // Consume optional trailer lines terminated by an empty CRLF line.
            loop {
                let Some(tr_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
                    return ChunkedScan::Incomplete;
                };
                pos += tr_crlf + 2;
                if tr_crlf == 0 {
                    return ChunkedScan::Complete(decoded);
                }
            }
        }
        if decoded.len().saturating_add(chunk_size) > max_decoded_bytes {
            return ChunkedScan::TooLarge;
        }
        let needed = match pos.checked_add(chunk_size).and_then(|v| v.checked_add(2)) {
            Some(v) => v,
            None => return ChunkedScan::Invalid,
        };
        if raw.len() < needed {
            return ChunkedScan::Incomplete;
        }
        if &raw[pos + chunk_size..pos + chunk_size + 2] != b"\r\n" {
            return ChunkedScan::Invalid;
        }
        decoded.extend_from_slice(&raw[pos..pos + chunk_size]);
        pos = needed;
    }
}

/// Buffers raw wire bytes of a candidate 502/503 error response up to `max_body_bytes`
/// without losing or truncating any bytes if the response is larger than the cap or
/// is passed through to normal streaming.
fn buffer_error_body_for_inspection<R: Read>(
    upstream: &mut R,
    headers: &[(String, String)],
    mut raw_wire: Vec<u8>,
    max_body_bytes: usize,
    early_write_close: bool,
) -> io::Result<(Option<Vec<u8>>, Vec<u8>)> {
    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let mut content_length: Option<usize> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            let Ok(parsed) = v.trim().parse::<usize>() else {
                return Ok((None, raw_wire));
            };
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Ok((None, raw_wire));
            }
            content_length = Some(parsed);
        }
    }

    if is_chunked {
        let max_wire_bytes = max_body_bytes.saturating_add(4096);
        let mut buf = [0u8; 4096];
        loop {
            match try_decode_complete_chunked(&raw_wire, max_body_bytes) {
                ChunkedScan::Complete(decoded) => return Ok((Some(decoded), raw_wire)),
                ChunkedScan::TooLarge | ChunkedScan::Invalid => return Ok((None, raw_wire)),
                ChunkedScan::Incomplete => {}
            }
            if raw_wire.len() >= max_wire_bytes {
                return Ok((None, raw_wire));
            }
            let want = (max_wire_bytes - raw_wire.len()).min(buf.len());
            match upstream.read(&mut buf[..want]) {
                Ok(0) => return Ok((None, raw_wire)),
                Ok(n) => raw_wire.extend_from_slice(&buf[..n]),
                Err(e) if early_write_close && is_early_peer_close_write_error(&e) => {
                    return Ok((None, raw_wire));
                }
                Err(e) => return Err(e),
            }
        }
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Ok((None, raw_wire));
        }
        let mut buf = [0u8; 4096];
        while raw_wire.len() < len {
            let want = (len - raw_wire.len()).min(buf.len());
            match upstream.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => raw_wire.extend_from_slice(&buf[..n]),
                Err(e) if early_write_close && is_early_peer_close_write_error(&e) => break,
                Err(e) => return Err(e),
            }
        }
        if raw_wire.len() >= len {
            return Ok((Some(raw_wire[..len].to_vec()), raw_wire));
        }
        Ok((None, raw_wire))
    } else {
        // Close-delimited: read up to max_body_bytes + 1 so >cap bodies stream verbatim.
        let cap = max_body_bytes.saturating_add(1);
        let mut buf = [0u8; 4096];
        while raw_wire.len() < cap {
            let want = (cap - raw_wire.len()).min(buf.len());
            match upstream.read(&mut buf[..want]) {
                Ok(0) => return Ok((Some(raw_wire.clone()), raw_wire)),
                Ok(n) => raw_wire.extend_from_slice(&buf[..n]),
                Err(e) if early_write_close && is_early_peer_close_write_error(&e) => {
                    return Ok((Some(raw_wire.clone()), raw_wire));
                }
                Err(e) => return Err(e),
            }
        }
        Ok((None, raw_wire))
    }
}

pub struct CageShim;

pub struct CageShimHandle {
    listen_addr: SocketAddr,
    proxy_addr: SocketAddr,
    shim_token: String,
    proxy_token: String,
    state: Arc<ShimSharedState>,
    accept_thread: Option<JoinHandle<()>>,
    proxy_thread: Option<JoinHandle<()>>,
}

impl CageShim {
    pub fn start(config: CageShimConfig) -> Result<CageShimHandle, BerthError> {
        let bind_socket: SocketAddr = config.bind_addr.parse().map_err(|_| {
            BerthError::InvalidArgument(format!(
                "invalid shim bind address `{}` (expected 127.0.0.1:<port>)",
                config.bind_addr
            ))
        })?;
        if bind_socket.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return Err(BerthError::InvalidArgument(format!(
                "cage shim refuses non-loopback bind address `{}` (must be 127.0.0.1:<port>)",
                config.bind_addr
            )));
        }
        if config.lease_token.trim().is_empty() {
            return Err(BerthError::InvalidArgument(
                "lease_token must not be empty".into(),
            ));
        }
        let ingress = validate_ingress_url(&config.ingress_url)?;

        let listener = TcpListener::bind(bind_socket)?;
        let listen_addr = listener.local_addr()?;

        // Companion authenticated Forward Proxy (HTTP CONNECT + SOCKS5h) bound strictly on 127.0.0.1:0.
        let proxy_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
        let proxy_addr = proxy_listener.local_addr()?;

        // Independent 32 random bytes (64 lowercase hex chars) from OS CSPRNG via Uuid::new_v4()
        // for LLM API shim authentication vs ForwardProxy tunnel authentication.
        let shim_token = format!(
            "ags-shim-{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let shim_token_digest = sha256_bytes(shim_token.as_bytes());

        let proxy_token = format!(
            "ags-proxy-{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let proxy_token_digest = sha256_bytes(proxy_token.as_bytes());

        let state = Arc::new(ShimSharedState {
            bound_port: listen_addr.port(),
            shim_token_digest,
            proxy_token_digest,
            upstream_timeout: if config.upstream_timeout.is_zero() {
                Duration::from_secs(30)
            } else {
                config.upstream_timeout
            },
            rebind_file: config.rebind_file.clone(),
            abort_retries_on_rebind: config.abort_retries_on_rebind,
            exec_os: config.exec_os,
            exec_os_version: config.exec_os_version,
            exec_arch: config.exec_arch,
            rebind_signaled: AtomicBool::new(false),
            live_status: LiveStatusCoordinator::new(
                config.lease_id.clone(),
                config.initial_account_id,
                config.platform,
            ),
            secrets: RwLock::new(LeaseSecrets {
                lease_id: config.lease_id,
                lease_token: config.lease_token,
                work_session_id: config.work_session_id,
                cage_tz: config.cage_tz,
                cage_country: config.cage_country,
                cage_strict: config.cage_strict,
                ingress,
                ingress_url_raw: config.ingress_url,
                ingress_node_id: None,
            }),
            failover_hook: RwLock::new(None),
            metrics: ShimMetrics::new(),
            shutdown: AtomicBool::new(false),
            active_conns: AtomicUsize::new(0),
        });

        if let Some(ready_path) = &config.ready_file {
            let payload = ReadyFilePayload {
                listen_url: format!("http://{listen_addr}"),
                shim_token: shim_token.clone(),
            };
            let mut bytes = serde_json::to_vec_pretty(&payload)?;
            bytes.push(b'\n');
            write_private_file_atomic(ready_path, &bytes)?;
        }

        let accept_state = Arc::clone(&state);
        let accept_thread = thread::Builder::new()
            .name("ags-cage-shim-accept".into())
            .spawn(move || accept_loop(listener, accept_state))
            .map_err(|e| BerthError::Io(format!("failed to spawn shim accept thread: {e}")))?;

        let proxy_state = Arc::clone(&state);
        let proxy_thread = thread::Builder::new()
            .name("ags-cage-proxy-accept".into())
            .spawn(move || proxy_accept_loop(proxy_listener, proxy_state))
            .map_err(|e| BerthError::Io(format!("failed to spawn proxy accept thread: {e}")))?;

        Ok(CageShimHandle {
            listen_addr,
            proxy_addr,
            shim_token,
            proxy_token,
            state,
            accept_thread: Some(accept_thread),
            proxy_thread: Some(proxy_thread),
        })
    }
}

#[derive(Clone)]
pub struct LeaseTokenUpdater {
    state: Arc<ShimSharedState>,
}

impl LeaseTokenUpdater {
    pub fn update_lease_token(&self, new_token: String) {
        if let Ok(mut guard) = self.state.secrets.write() {
            guard.lease_token = new_token;
        }
    }

    /// Updates lease credentials atomically and resets cached live status whenever the
    /// lease ID or bound account ID changes.
    pub fn update_lease(
        &self,
        new_lease_id: String,
        new_token: String,
        new_account_id: Option<i64>,
    ) {
        let _ = self.update_lease_and_ingress(new_lease_id, new_token, new_account_id, None);
    }

    /// Atomically updates lease credentials AND upstream ingress endpoint under one write lock
    /// so requests never observe a token signed for Ingress B paired with Ingress A's socket.
    /// Returns `Ok(true)` iff the upstream ingress endpoint actually changed.
    pub fn update_lease_and_ingress(
        &self,
        new_lease_id: String,
        new_token: String,
        new_account_id: Option<i64>,
        new_ingress: Option<(&str, Option<i64>)>,
    ) -> Result<bool, BerthError> {
        let trimmed_lease_id = new_lease_id.trim();
        let trimmed_token = new_token.trim();
        if trimmed_lease_id.is_empty() || trimmed_token.is_empty() {
            return Err(BerthError::InvalidArgument(
                "cage shim refuses empty lease_id or lease_token on lease update".into(),
            ));
        }
        let parsed_new_ingress = match new_ingress {
            Some((raw_url, node_id)) => {
                let trimmed = raw_url.trim();
                if trimmed.is_empty() {
                    return Err(BerthError::InvalidArgument(
                        "cage shim refuses empty ingress URL on lease update".into(),
                    ));
                }
                let parsed = validate_ingress_url(trimmed)?;
                Some((parsed, trimmed.to_string(), node_id.filter(|&id| id > 0)))
            }
            None => None,
        };
        let mut ingress_changed = false;
        if let Ok(mut guard) = self.state.secrets.write() {
            guard.lease_id = trimmed_lease_id.to_string();
            guard.lease_token = trimmed_token.to_string();
            if let Some((parsed, raw_url, node_id)) = parsed_new_ingress {
                if guard.ingress != parsed {
                    ingress_changed = true;
                }
                guard.ingress = parsed;
                guard.ingress_url_raw = raw_url;
                if node_id.is_some() || ingress_changed {
                    guard.ingress_node_id = node_id;
                }
            }
        }
        self.state
            .live_status
            .on_lease_updated(trimmed_lease_id.to_string(), new_account_id);
        Ok(ingress_changed)
    }

    pub fn set_ingress_node_id(&self, node_id: Option<i64>) {
        if let Ok(mut guard) = self.state.secrets.write() {
            guard.ingress_node_id = node_id.filter(|&id| id > 0);
        }
    }

    pub fn current_ingress_url(&self) -> String {
        self.state
            .secrets
            .read()
            .map(|g| g.ingress_url_raw.clone())
            .unwrap_or_default()
    }

    pub fn current_ingress_node_id(&self) -> Option<i64> {
        self.state
            .secrets
            .read()
            .ok()
            .and_then(|g| g.ingress_node_id)
    }

    pub fn set_ingress_failover_hook(&self, hook: IngressFailoverHook) {
        if let Ok(mut guard) = self.state.failover_hook.write() {
            *guard = Some(hook);
        }
    }

    pub fn clear_ingress_failover_hook(&self) {
        if let Ok(mut guard) = self.state.failover_hook.write() {
            *guard = None;
        }
    }

    /// Clears the cached lease token when background renewal is permanently rejected
    /// so the shim fails closed instead of forwarding expired/revoked bearer tokens.
    pub fn revoke_lease_token(&self) {
        if let Ok(mut guard) = self.state.secrets.write() {
            guard.lease_token.clear();
        }
    }
}

/// Clonable handle for synchronizing Berth Central lease status snapshots with `CageShim`'s
/// passive response-header sniffer and reacting immediately to dynamic account switches.
#[derive(Clone)]
pub struct LiveStatusHandle {
    state: Arc<ShimSharedState>,
}

impl LiveStatusHandle {
    pub fn update_central_status(&self, lease_id: &str, snapshot: BerthLeaseStatus) {
        self.state.live_status.update_central_status(
            lease_id,
            None,
            snapshot,
            unix_timestamp_now(),
        );
    }

    pub fn update_central_status_for_gen(
        &self,
        lease_id: &str,
        expected_gen: u64,
        snapshot: BerthLeaseStatus,
    ) {
        self.state.live_status.update_central_status(
            lease_id,
            Some(expected_gen),
            snapshot,
            unix_timestamp_now(),
        );
    }

    pub fn snapshot_lease_and_gen(&self) -> (String, u64) {
        self.state.live_status.snapshot_lease_and_gen()
    }

    pub fn account_change_generation(&self) -> u64 {
        self.state.live_status.account_change_generation()
    }

    pub fn status_revision(&self) -> u64 {
        self.state.live_status.status_revision()
    }

    pub async fn wait_for_status_update(&self, since_rev: u64) {
        self.state
            .live_status
            .wait_for_status_update(since_rev)
            .await;
    }

    pub fn current_lease_id(&self) -> String {
        self.state.live_status.current_lease_id()
    }

    pub fn wait_for_change_or_timeout(
        &self,
        since_gen: u64,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> bool {
        self.state
            .live_status
            .wait_for_change_or_timeout(since_gen, timeout, stop)
    }

    pub fn notify_waiters(&self) {
        self.state.live_status.notify_all_waiters();
    }

    pub fn snapshot_status(&self) -> BerthLeaseStatus {
        self.state.live_status.merged_status(unix_timestamp_now())
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']);
    h.eq_ignore_ascii_case("localhost") || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl CageShimHandle {
    pub fn lease_token_updater(&self) -> LeaseTokenUpdater {
        LeaseTokenUpdater {
            state: Arc::clone(&self.state),
        }
    }

    pub fn status_handle(&self) -> LiveStatusHandle {
        LiveStatusHandle {
            state: Arc::clone(&self.state),
        }
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn listen_url(&self) -> String {
        format!("http://{}", self.listen_addr)
    }

    pub fn proxy_addr(&self) -> SocketAddr {
        self.proxy_addr
    }

    pub fn proxy_http_url(&self) -> String {
        format!("http://bh:{}@{}", self.proxy_token, self.proxy_addr)
    }

    pub fn proxy_socks5_url(&self) -> String {
        format!("socks5h://bh:{}@{}", self.proxy_token, self.proxy_addr)
    }

    pub fn shim_token(&self) -> &str {
        &self.shim_token
    }

    pub fn proxy_token(&self) -> &str {
        &self.proxy_token
    }

    pub fn has_rebind_signal(&self) -> bool {
        self.state.rebind_signaled.load(Ordering::Acquire)
    }

    pub fn metrics(&self) -> ShimMetricsSnapshot {
        self.state.metrics.snapshot()
    }

    pub fn update_lease_token(&self, new_token: String) {
        if let Ok(mut guard) = self.state.secrets.write() {
            guard.lease_token = new_token;
        }
    }

    pub fn update_lease(
        &self,
        new_lease_id: String,
        new_token: String,
        new_account_id: Option<i64>,
    ) {
        self.lease_token_updater()
            .update_lease(new_lease_id, new_token, new_account_id);
    }

    pub fn update_lease_and_ingress(
        &self,
        new_lease_id: String,
        new_token: String,
        new_account_id: Option<i64>,
        new_ingress: Option<(&str, Option<i64>)>,
    ) -> Result<bool, BerthError> {
        self.lease_token_updater().update_lease_and_ingress(
            new_lease_id,
            new_token,
            new_account_id,
            new_ingress,
        )
    }

    pub fn set_ingress_node_id(&self, node_id: Option<i64>) {
        self.lease_token_updater().set_ingress_node_id(node_id);
    }

    pub fn current_ingress_url(&self) -> String {
        self.lease_token_updater().current_ingress_url()
    }

    pub fn shutdown(&mut self) {
        self.state.live_status.notify_all_waiters();
        if !self.state.shutdown.swap(true, Ordering::SeqCst) {
            let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(200));
            let _ = TcpStream::connect_timeout(&self.proxy_addr, Duration::from_millis(200));
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.proxy_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for CageShimHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ActiveConnGuard(Arc<ShimSharedState>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::SeqCst);
    }
}

fn accept_loop(listener: TcpListener, state: Arc<ShimSharedState>) {
    for incoming in listener.incoming() {
        if state.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let Ok(stream) = incoming else {
            if state.shutdown.load(Ordering::SeqCst) {
                break;
            }
            continue;
        };
        if state.shutdown.load(Ordering::SeqCst) {
            let _ = stream.shutdown(Shutdown::Both);
            break;
        }
        let active = state.active_conns.fetch_add(1, Ordering::SeqCst);
        if active >= MAX_CONCURRENT_CONNS {
            state.active_conns.fetch_sub(1, Ordering::SeqCst);
            let mut s = stream;
            let _ = write_simple_response(
                &mut s,
                503,
                "Service Unavailable",
                &[],
                b"{\"error\":\"shim_overloaded\"}",
            );
            continue;
        }
        let conn_state = Arc::clone(&state);
        let _ = thread::Builder::new()
            .name("ags-cage-shim-conn".into())
            .spawn(move || {
                let _guard = ActiveConnGuard(Arc::clone(&conn_state));
                let _ = handle_client_connection(stream, &conn_state);
            });
    }
}

#[derive(Debug)]
struct ParsedRequestHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    trailing: Vec<u8>,
}

type HttpHeadParts = (String, Vec<(String, String)>, Vec<u8>);

trait UpstreamHttpTransport: Read + Write {
    fn read_after_write_error(
        &mut self,
        buf: &mut [u8],
        deadline: Option<std::time::Instant>,
    ) -> io::Result<usize>;
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl UpstreamHttpTransport for ClientTransport {
    fn read_after_write_error(
        &mut self,
        buf: &mut [u8],
        deadline: Option<std::time::Instant>,
    ) -> io::Result<usize> {
        ClientTransport::read_after_write_error(self, buf, deadline)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        ClientTransport::set_read_timeout(self, timeout)
    }
}

struct EarlyCloseReader<'a, T: UpstreamHttpTransport + ?Sized>(&'a mut T);

impl<T: UpstreamHttpTransport + ?Sized> Read for EarlyCloseReader<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_after_write_error(buf, None)
    }
}

fn is_early_peer_close_write_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

fn parse_http_head_from_buf(buf: &[u8], header_end: usize) -> io::Result<HttpHeadParts> {
    let head_bytes = &buf[..header_end];
    let trailing = buf[header_end + 4..].to_vec();
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP headers"))?;
    let mut lines = head_str.split("\r\n");
    let first_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP start line"))?
        .to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP header line",
            ));
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok((first_line, headers, trailing))
}

fn read_http_head_final<T: UpstreamHttpTransport + ?Sized>(
    upstream: &mut T,
    use_early_close_read: bool,
    deadline: Option<std::time::Instant>,
) -> io::Result<Option<HttpHeadParts>> {
    const MAX_INTERIM_RESPONSES: usize = 4;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let mut interim_seen = 0usize;

    loop {
        let header_end = loop {
            if let Some(pos) = find_header_terminator(&buf) {
                break pos;
            }
            if buf.len() >= MAX_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP header section exceeds limit",
                ));
            }
            if let Some(dl) = deadline {
                let rem = dl.saturating_duration_since(std::time::Instant::now());
                if rem.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "early HTTP response probe timed out",
                    ));
                }
                upstream.set_read_timeout(Some(rem))?;
            }
            let n = if use_early_close_read {
                upstream.read_after_write_error(&mut chunk, deadline)?
            } else {
                upstream.read(&mut chunk)?
            };
            if n == 0 {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before HTTP header terminator",
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        };

        let (status_line, headers, trailing) = parse_http_head_from_buf(&buf, header_end)?;
        if let Ok(code) = parse_http_status_code(&status_line)
            && (100..200).contains(&code)
            && code != 101
        {
            interim_seen += 1;
            if interim_seen > MAX_INTERIM_RESPONSES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many interim 1xx HTTP responses",
                ));
            }
            buf = trailing;
            continue;
        }
        return Ok(Some((status_line, headers, trailing)));
    }
}

fn write_request_and_read_http_head<T: UpstreamHttpTransport + ?Sized>(
    upstream: &mut T,
    wire_req: &[u8],
    normal_read_timeout: Duration,
) -> Result<(Option<HttpHeadParts>, bool), (bool, io::Error)> {
    match upstream.write_all(wire_req).and_then(|()| upstream.flush()) {
        Ok(()) => read_http_head_final(upstream, false, None)
            .map(|head| (head, false))
            .map_err(|e| (false, e)),
        Err(write_err) if is_early_peer_close_write_error(&write_err) => {
            // An upstream edge/proxy may reject a request early (e.g., 503
            // revocation_snapshot_stale, 409 cage_rebind_required, 413, 401/403)
            // and close the socket before draining a large request body, causing
            // write_all() to fail with EPIPE/ECONNRESET while the real HTTP error
            // response is already buffered for reading.
            // Use an absolute deadline AND `read_after_write_error` so TLS sockets
            // never retry the dead pending write via `complete_prior_io()`.
            let probe_budget = Duration::from_secs(2).min(normal_read_timeout);
            let probe_deadline = std::time::Instant::now() + probe_budget;
            let recovered = read_http_head_final(upstream, true, Some(probe_deadline));
            let restore_res = upstream.set_read_timeout(Some(normal_read_timeout));
            match (recovered, restore_res) {
                (Ok(Some(parts)), Ok(())) if parse_http_status_code(&parts.0).is_ok() => {
                    Ok((Some(parts), true))
                }
                _ => Err((true, write_err)),
            }
        }
        Err(write_err) => Err((true, write_err)),
    }
}

#[allow(clippy::type_complexity)]
fn read_http_head<R: Read>(
    reader: &mut R,
) -> io::Result<Option<(String, Vec<(String, String)>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        if let Some(pos) = find_header_terminator(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header section exceeds limit",
            ));
        }
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before HTTP header terminator",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let head_bytes = &buf[..header_end];
    let trailing = buf[header_end + 4..].to_vec();
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP headers"))?;
    let mut lines = head_str.split("\r\n");
    let first_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP start line"))?
        .to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP header line",
            ));
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok(Some((first_line, headers, trailing)))
}

fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_request_head(stream: &mut TcpStream) -> io::Result<Option<ParsedRequestHead>> {
    let Some((start_line, headers, trailing)) = read_http_head(stream)? else {
        return Ok(None);
    };
    let mut parts = start_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || target.is_empty()
        || !version.starts_with("HTTP/1.")
        || parts.next().is_some()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP/1.x request line",
        ));
    }
    Ok(Some(ParsedRequestHead {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        trailing,
    }))
}

fn handle_client_connection(mut client: TcpStream, state: &ShimSharedState) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(CLIENT_HEAD_TIMEOUT));
    let _ = client.set_write_timeout(Some(Duration::from_secs(30)));

    let req = match parse_request_head(&mut client) {
        Ok(Some(req)) => req,
        Ok(None) => return Ok(()),
        Err(_) => {
            return write_simple_response(
                &mut client,
                400,
                "Bad Request",
                &[],
                b"{\"error\":\"malformed_http_request\"}",
            );
        }
    };

    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    // Reject absolute-URI proxy-style requests or control characters.
    if !req.target.starts_with('/') || req.target.bytes().any(|b| b.is_ascii_control()) {
        state
            .metrics
            .forbidden_rejected
            .fetch_add(1, Ordering::Relaxed);
        return write_simple_response(
            &mut client,
            403,
            "Forbidden",
            &[],
            b"{\"error\":\"invalid_request_target\"}",
        );
    }

    // Control #2: Strictly validate Host header == 127.0.0.1:<port> or localhost:<port>.
    if !validate_loopback_host(&req.headers, state.bound_port) {
        state
            .metrics
            .forbidden_rejected
            .fetch_add(1, Ordering::Relaxed);
        return write_simple_response(
            &mut client,
            403,
            "Forbidden",
            &[],
            b"{\"error\":\"invalid_host_header\"}",
        );
    }

    // Control #3: Reject ANY request with an Origin header (browser CSRF / DNS rebinding).
    if req
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("origin"))
    {
        state
            .metrics
            .forbidden_rejected
            .fetch_add(1, Ordering::Relaxed);
        return write_simple_response(
            &mut client,
            403,
            "Forbidden",
            &[],
            b"{\"error\":\"origin_header_rejected\"}",
        );
    }

    // Control #1: Per-launch bearer secret (constant-time comparison).
    if !verify_client_auth(&req.headers, &state.shim_token_digest) {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        return write_simple_response(
            &mut client,
            401,
            "Unauthorized",
            &[("WWW-Authenticate", "Bearer realm=\"ags-cage-shim\"")],
            b"{\"error\":\"unauthorized\"}",
        );
    }

    // Control #4: Strict local control routes + provider path allowlist.
    // Exact `/.berth/status` (no query-string bypass or path traversal, GET-only, Bearer-only).
    if req.target == "/.berth/status" {
        if !verify_bearer_auth(&req.headers, &state.shim_token_digest) {
            state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
            return write_simple_response(
                &mut client,
                401,
                "Unauthorized",
                &[("WWW-Authenticate", "Bearer realm=\"ags-cage-shim\"")],
                b"{\"error\":\"unauthorized\"}",
            );
        }
        if req.method != "GET" {
            return write_simple_response(
                &mut client,
                405,
                "Method Not Allowed",
                &[("Allow", "GET"), ("Cache-Control", "no-store")],
                b"{\"error\":\"method_not_allowed\"}",
            );
        }
        let snapshot = state.live_status.merged_status(unix_timestamp_now());
        let body = serde_json::to_vec(&snapshot).unwrap_or_else(|_| b"{}".to_vec());
        return write_simple_response(
            &mut client,
            200,
            "OK",
            &[("Cache-Control", "no-store")],
            &body,
        );
    }

    let path_only = req.target.split('?').next().unwrap_or("");
    if path_only == "/healthz" {
        let lease_id = state
            .secrets
            .read()
            .map(|s| s.lease_id.clone())
            .unwrap_or_default();
        let body = serde_json::json!({
            "ok": true,
            "lease_id": lease_id,
            "rebind_signals": state.metrics.rebind_signals.load(Ordering::Relaxed),
        })
        .to_string();
        return write_simple_response(&mut client, 200, "OK", &[], body.as_bytes());
    }
    if !is_allowed_provider_path(path_only) {
        state
            .metrics
            .not_found_rejected
            .fetch_add(1, Ordering::Relaxed);
        return write_simple_response(
            &mut client,
            404,
            "Not Found",
            &[],
            b"{\"error\":\"path_not_allowed\"}",
        );
    }

    forward_to_upstream(client, req, state)
}

fn validate_loopback_host(headers: &[(String, String)], port: u16) -> bool {
    let mut found: Option<&str> = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host") {
            if found.is_some() {
                // Duplicate Host header is rejected.
                return false;
            }
            found = Some(value.as_str());
        }
    }
    let Some(host) = found else {
        return false;
    };
    let expected_ip = format!("127.0.0.1:{port}");
    let expected_localhost = format!("localhost:{port}");
    host == expected_ip || host.eq_ignore_ascii_case(&expected_localhost)
}

fn verify_bearer_auth(headers: &[(String, String)], expected_digest: &[u8; 32]) -> bool {
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("authorization") {
            let mut parts = value.splitn(2, char::is_whitespace);
            let scheme = parts.next().unwrap_or("");
            let token = parts.next().map(str::trim).unwrap_or("");
            if scheme.eq_ignore_ascii_case("bearer")
                && !token.is_empty()
                && constant_time_eq_digest(&sha256_bytes(token.as_bytes()), expected_digest)
            {
                return true;
            }
        }
    }
    false
}

fn verify_client_auth(headers: &[(String, String)], expected_digest: &[u8; 32]) -> bool {
    for (name, value) in headers {
        let candidate = if name.eq_ignore_ascii_case("authorization") {
            let mut parts = value.splitn(2, char::is_whitespace);
            let scheme = parts.next().unwrap_or("");
            let token = parts.next().map(str::trim).unwrap_or("");
            if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
                Some(token)
            } else {
                None
            }
        } else if name.eq_ignore_ascii_case("x-api-key")
            || name.eq_ignore_ascii_case("x-goog-api-key")
        {
            let token = value.trim();
            if !token.is_empty() { Some(token) } else { None }
        } else {
            None
        };
        if let Some(tok) = candidate
            && constant_time_eq_digest(&sha256_bytes(tok.as_bytes()), expected_digest)
        {
            return true;
        }
    }
    false
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[inline(never)]
fn constant_time_eq_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for idx in 0..32 {
        diff |= a[idx] ^ b[idx];
    }
    diff == 0
}

pub fn is_allowed_provider_path(path: &str) -> bool {
    if path.contains("..") || path.contains('\\') || path.contains("//") {
        return false;
    }
    path.starts_with("/v1/")
        || path.starts_with("/v1beta/")
        || path == "/responses"
        || path.starts_with("/responses/")
        || path == "/messages"
        || path.starts_with("/messages/")
        || path == "/models"
        || path.starts_with("/models/")
        || path == "/chat/completions"
        || path.starts_with("/chat/completions/")
}

fn is_websocket_upgrade_request(headers: &[(String, String)]) -> bool {
    let has_upgrade_ws = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"));
    let has_conn_upgrade = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("connection")
            && v.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
    });
    has_upgrade_ws && has_conn_upgrade
}

fn forward_to_upstream(
    mut client: TcpStream,
    req: ParsedRequestHead,
    state: &ShimSharedState,
) -> io::Result<()> {
    if state.abort_retries_on_rebind && state.rebind_signaled.load(Ordering::Acquire) {
        return write_simple_response(
            &mut client,
            400,
            "Bad Request",
            &[("X-Berth-Action", "cage_rebind_required")],
            b"{\"error\":{\"type\":\"invalid_request_error\",\"code\":\"cage_rebind_in_progress\",\"message\":\"Berth Cage rebind is already in progress\"}}",
        );
    }
    let is_ws = is_websocket_upgrade_request(&req.headers);

    // Read full request body for non-WS requests before dialing or stream it right after headers.
    const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
    let mut content_length: Option<usize> = None;
    let mut has_content_length = false;
    let mut req_chunked = false;
    let mut has_transfer_encoding = false;
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("content-length") {
            let trimmed = v.trim();
            match trimmed.parse::<usize>() {
                Ok(parsed) => {
                    if let Some(prev) = content_length
                        && prev != parsed
                    {
                        return write_simple_response(
                            &mut client,
                            400,
                            "Bad Request",
                            &[],
                            b"{\"error\":\"conflicting_content_length\"}",
                        );
                    }
                    content_length = Some(parsed);
                    has_content_length = true;
                }
                Err(_) => {
                    return write_simple_response(
                        &mut client,
                        400,
                        "Bad Request",
                        &[],
                        b"{\"error\":\"invalid_content_length\"}",
                    );
                }
            }
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
            if v.to_ascii_lowercase().contains("chunked") {
                req_chunked = true;
            }
        }
    }
    if has_content_length && has_transfer_encoding {
        return write_simple_response(
            &mut client,
            400,
            "Bad Request",
            &[],
            b"{\"error\":\"ambiguous_framing_cl_and_te\"}",
        );
    }

    let mut req_body = Vec::new();
    let mut client_ws_trailing = Vec::new();
    if is_ws {
        client_ws_trailing = req.trailing;
    } else if req_chunked {
        let chained = io::Cursor::new(req.trailing).chain(&mut client);
        let mut br = BufReader::new(chained);
        match read_chunked_body(&mut br, MAX_REQUEST_BODY_BYTES) {
            Ok(decoded) => req_body = decoded,
            Err(_) => {
                return write_simple_response(
                    &mut client,
                    400,
                    "Bad Request",
                    &[],
                    b"{\"error\":\"invalid_chunked_request_body\"}",
                );
            }
        }
    } else if let Some(len) = content_length
        && len > 0
    {
        if len > MAX_REQUEST_BODY_BYTES {
            return write_simple_response(
                &mut client,
                413,
                "Payload Too Large",
                &[],
                b"{\"error\":\"request_body_too_large\"}",
            );
        }
        req_body.reserve(len);
        let from_trailing = len.min(req.trailing.len());
        req_body.extend_from_slice(&req.trailing[..from_trailing]);
        let remaining = len - from_trailing;
        if remaining > 0 {
            let start = req_body.len();
            req_body.resize(len, 0);
            client.read_exact(&mut req_body[start..])?;
        }
    }

    // Generate operation ID ONCE across any pre-forward ingress retry so idempotency identity is preserved.
    let op_id = Uuid::new_v4().to_string();

    let (
        mut upstream,
        status_line,
        resp_headers,
        resp_trailing,
        early_write_close,
        status_code,
        cage_tz,
        effective_dispatch_lease_id,
        dispatch_gen,
        dispatch_account_id,
    ) = {
        let mut attempt = 0usize;
        loop {
            let (
                lease_id,
                lease_token,
                work_session_id,
                cage_tz,
                cage_country,
                cage_strict,
                ingress,
                ingress_node_id,
            ) = {
                let guard = state
                    .secrets
                    .read()
                    .map_err(|_| io::Error::other("shim secret lock poisoned"))?;
                (
                    guard.lease_id.clone(),
                    guard.lease_token.clone(),
                    guard.work_session_id.clone(),
                    guard.cage_tz.clone(),
                    guard.cage_country.clone(),
                    guard.cage_strict,
                    guard.ingress.clone(),
                    guard.ingress_node_id,
                )
            };
            if lease_token.is_empty() {
                return write_simple_response(
                    &mut client,
                    503,
                    "Service Unavailable",
                    &[],
                    b"{\"error\":\"lease_token_revoked\"}",
                );
            }
            let (dispatch_lease_id, dispatch_gen, dispatch_account_id) =
                state.live_status.snapshot_dispatch_context();
            let effective_dispatch_lease_id = if !lease_id.is_empty() {
                lease_id.clone()
            } else {
                dispatch_lease_id
            };

            let mut upstream =
                match ClientTransport::connect_direct(&ingress, state.upstream_timeout) {
                    Ok(conn) => conn,
                    Err(err) => {
                        if attempt == 0 && state.trigger_ingress_failover(ingress_node_id, true) {
                            attempt += 1;
                            continue;
                        }
                        let body = serde_json::json!({
                            "error": "upstream_connect_failed",
                            "message": err.to_string(),
                        })
                        .to_string();
                        return write_simple_response(
                            &mut client,
                            502,
                            "Bad Gateway",
                            &[],
                            body.as_bytes(),
                        );
                    }
                };

            let upstream_target = ingress.join_path(&req.target);

            let mut wire_req = Vec::with_capacity(1024 + req_body.len());
            let _ = write!(
                &mut wire_req,
                "{} {} HTTP/1.1\r\nHost: {}\r\n",
                req.method,
                upstream_target,
                ingress.host_header()
            );

            for (name, value) in &req.headers {
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "host"
                        | "authorization"
                        | "x-api-key"
                        | "x-goog-api-key"
                        | "proxy-connection"
                        | "keep-alive"
                        | "te"
                        | "trailer"
                        | "transfer-encoding"
                        | "content-length"
                ) || lower.starts_with("x-berth-")
                {
                    continue;
                }
                if !is_ws && matches!(lower.as_str(), "connection" | "upgrade") {
                    continue;
                }
                let _ = write!(&mut wire_req, "{name}: {value}\r\n");
            }

            if !is_ws {
                wire_req.extend_from_slice(b"Connection: close\r\n");
                if !req_body.is_empty() || content_length.is_some() || req_chunked {
                    let _ = write!(&mut wire_req, "Content-Length: {}\r\n", req_body.len());
                }
            }

            // Inject authoritative Berth upstream headers (Control #6).
            let _ = write!(
                &mut wire_req,
                "Authorization: Bearer {lease_token}\r\n\
                 X-Berth-Lease-ID: {lease_id}\r\n\
                 X-Berth-Work-Session-ID: {work_session_id}\r\n\
                 X-Berth-Cage-TZ: {cage_tz}\r\n\
                 X-Berth-Cage-Country: {cage_country}\r\n\
                 X-Berth-Cage-Strict: {}\r\n\
                 X-Berth-AGS-Version: {AGS_VERSION_HEADER_VALUE}\r\n\
                 X-Berth-Operation-ID: {op_id}\r\n",
                if cage_strict { "true" } else { "false" }
            );
            if !state.exec_os.trim().is_empty() {
                let _ = write!(
                    &mut wire_req,
                    "X-Berth-Exec-OS: {}\r\n",
                    state.exec_os.trim()
                );
            }
            if !state.exec_os_version.trim().is_empty() {
                let _ = write!(
                    &mut wire_req,
                    "X-Berth-Exec-OS-Version: {}\r\n",
                    state.exec_os_version.trim()
                );
            }
            if !state.exec_arch.trim().is_empty() {
                let _ = write!(
                    &mut wire_req,
                    "X-Berth-Exec-Arch: {}\r\n",
                    state.exec_arch.trim()
                );
            }
            wire_req.extend_from_slice(b"\r\n");
            if !is_ws && !req_body.is_empty() {
                wire_req.extend_from_slice(&req_body);
            }

            let ((status_line, resp_headers, resp_trailing), early_write_close) =
                match write_request_and_read_http_head(
                    &mut upstream,
                    &wire_req,
                    state.upstream_timeout,
                ) {
                    Ok((Some(parts), early)) => (parts, early),
                    Err((true, err)) => {
                        if attempt == 0 {
                            let _ = state.trigger_ingress_failover(ingress_node_id, false);
                        }
                        let body = serde_json::json!({
                            "error": "upstream_write_failed",
                            "message": err.to_string(),
                        })
                        .to_string();
                        return write_simple_response(
                            &mut client,
                            502,
                            "Bad Gateway",
                            &[],
                            body.as_bytes(),
                        );
                    }
                    Ok((None, _)) | Err((false, _)) => {
                        if attempt == 0 {
                            let _ = state.trigger_ingress_failover(ingress_node_id, false);
                        }
                        return write_simple_response(
                            &mut client,
                            502,
                            "Bad Gateway",
                            &[],
                            b"{\"error\":\"upstream_invalid_response\"}",
                        );
                    }
                };

            let status_code = parse_http_status_code(&status_line).unwrap_or(502);

            // Inspect bounded pre-forward ingress/BRT2-hub 502/503 rejections (including
            // chunked edge-relayed bodies and WebSocket upgrade rejections) before streaming
            // to the client so we can transparently switch to a healthy ingress once.
            // Any non-matching or >64 KiB body keeps its exact raw wire bytes in `resp_trailing`
            // and falls straight through to normal streaming without truncation.
            let mut resp_trailing = resp_trailing;
            let inspectable_edge_err = matches!(status_code, 502 | 503)
                && attempt == 0
                && req.method != "HEAD"
                && state.has_failover_hook();
            if inspectable_edge_err {
                let inspect_res = if early_write_close {
                    let mut reader = EarlyCloseReader(&mut upstream);
                    buffer_error_body_for_inspection(
                        &mut reader,
                        &resp_headers,
                        resp_trailing,
                        MAX_INGRESS_503_BODY_BYTES,
                        true,
                    )
                } else {
                    buffer_error_body_for_inspection(
                        &mut upstream,
                        &resp_headers,
                        resp_trailing,
                        MAX_INGRESS_503_BODY_BYTES,
                        false,
                    )
                };
                match inspect_res {
                    Ok((Some(decoded_body), raw_wire)) => {
                        if is_pre_forward_ingress_rejection(status_code, &decoded_body)
                            && state.trigger_ingress_failover(ingress_node_id, true)
                        {
                            attempt += 1;
                            continue;
                        }
                        resp_trailing = raw_wire;
                    }
                    Ok((None, raw_wire)) => {
                        resp_trailing = raw_wire;
                    }
                    Err(_) => {
                        return write_simple_response(
                            &mut client,
                            502,
                            "Bad Gateway",
                            &[],
                            b"{\"error\":\"upstream_invalid_response\"}",
                        );
                    }
                }
            }

            break (
                upstream,
                status_line,
                resp_headers,
                resp_trailing,
                early_write_close,
                status_code,
                cage_tz,
                effective_dispatch_lease_id,
                dispatch_gen,
                dispatch_account_id,
            );
        }
    };

    state
        .metrics
        .requests_forwarded
        .fetch_add(1, Ordering::Relaxed);

    // Passive zero-latency status header sniffer (non-intrusive: never mutates/strips headers).
    if status_code != 409 {
        state.live_status.sniff_response_headers(
            &resp_headers,
            unix_timestamp_now(),
            &effective_dispatch_lease_id,
            dispatch_gen,
            dispatch_account_id,
        );
    }

    // Branch 1: WebSocket 101 Switching Protocols bidirectional tunnel.
    if status_code == 101 {
        state.metrics.ws_upgrades.fetch_add(1, Ordering::Relaxed);
        let mut wire_resp = Vec::with_capacity(512);
        let _ = write!(&mut wire_resp, "{status_line}\r\n");
        for (k, v) in &resp_headers {
            let _ = write!(&mut wire_resp, "{k}: {v}\r\n");
        }
        wire_resp.extend_from_slice(b"\r\n");
        client.write_all(&wire_resp)?;
        if !resp_trailing.is_empty() {
            client.write_all(&resp_trailing)?;
        }
        client.flush()?;
        if !client_ws_trailing.is_empty() {
            upstream.write_all(&client_ws_trailing)?;
            upstream.flush()?;
        }
        return run_websocket_tunnel(client, upstream, &state.shutdown);
    }

    // Branch 2: Pre-commit 409 cage_rebind_required inspection (Control #8).
    if status_code == 409 {
        let resp_body_res = if early_write_close {
            let mut reader = EarlyCloseReader(&mut upstream);
            read_bounded_response_body(
                &mut reader,
                &resp_headers,
                resp_trailing,
                MAX_REBIND_BODY_BYTES,
                true,
            )
        } else {
            read_bounded_response_body(
                &mut upstream,
                &resp_headers,
                resp_trailing,
                MAX_REBIND_BODY_BYTES,
                false,
            )
        };
        let resp_body = match resp_body_res {
            Ok(b) => b,
            Err(_) => {
                return write_simple_response(
                    &mut client,
                    502,
                    "Bad Gateway",
                    &[],
                    b"{\"error\":\"upstream_incomplete_rebind_response\"}",
                );
            }
        };
        if let Some(signal) = extract_rebind_signal(&resp_headers, &resp_body, &cage_tz) {
            state.metrics.rebind_signals.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut guard) = state.metrics.last_rebind.lock() {
                *guard = Some(signal.clone());
            }
            if let Some(rebind_path) = &state.rebind_file {
                if let Ok(mut encoded) = serde_json::to_vec_pretty(&signal) {
                    encoded.push(b'\n');
                    let _ = write_private_file_atomic(rebind_path, &encoded);
                }
            }
            state.rebind_signaled.store(true, Ordering::Release);
        }
        let mut wire_resp = Vec::with_capacity(512 + resp_body.len());
        let _ = write!(&mut wire_resp, "{status_line}\r\n");
        for (k, v) in &resp_headers {
            let lower = k.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "connection" | "keep-alive" | "transfer-encoding" | "content-length"
            ) {
                continue;
            }
            let _ = write!(&mut wire_resp, "{k}: {v}\r\n");
        }
        let _ = write!(
            &mut wire_resp,
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        wire_resp.extend_from_slice(&resp_body);
        client.write_all(&wire_resp)?;
        client.flush()?;
        return Ok(());
    }

    // Branch 3: Zero-buffered streaming HTTP/1.1 & SSE forwarding.
    // Bound idle streaming reads (180s) so blackholed WAN sockets fail promptly instead of hanging indefinitely.
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(180)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(60)));

    let mut resp_content_len: Option<usize> = None;
    let mut resp_chunked = false;
    let mut wire_head = Vec::with_capacity(512);
    let _ = write!(&mut wire_head, "{status_line}\r\n");
    for (k, v) in &resp_headers {
        let lower = k.to_ascii_lowercase();
        if lower == "content-length" {
            resp_content_len = v.parse::<usize>().ok();
        } else if lower == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
            resp_chunked = true;
        }
        if matches!(lower.as_str(), "connection" | "keep-alive") {
            continue;
        }
        let _ = write!(&mut wire_head, "{k}: {v}\r\n");
    }
    wire_head.extend_from_slice(b"Connection: close\r\n\r\n");
    client.write_all(&wire_head)?;
    client.flush()?;

    if req.method == "HEAD" || status_code == 204 || status_code == 304 {
        return Ok(());
    }

    if resp_chunked {
        if early_write_close {
            let mut reader = EarlyCloseReader(&mut upstream);
            stream_chunked_passthrough(&mut client, &mut reader, &resp_trailing)?;
        } else {
            stream_chunked_passthrough(&mut client, &mut upstream, &resp_trailing)?;
        }
    } else if let Some(total) = resp_content_len {
        let mut remaining = total;
        if !resp_trailing.is_empty() {
            let take = remaining.min(resp_trailing.len());
            client.write_all(&resp_trailing[..take])?;
            client.flush()?;
            remaining -= take;
        }
        let mut buf = [0u8; 4096];
        while remaining > 0 {
            let want = remaining.min(buf.len());
            let n = if early_write_close {
                upstream.read_after_write_error(&mut buf[..want], None)?
            } else {
                upstream.read(&mut buf[..want])?
            };
            if n == 0 {
                break;
            }
            client.write_all(&buf[..n])?;
            client.flush()?;
            remaining -= n;
        }
    } else {
        if !resp_trailing.is_empty() {
            client.write_all(&resp_trailing)?;
            client.flush()?;
        }
        let mut buf = [0u8; 4096];
        loop {
            let res = if early_write_close {
                upstream.read_after_write_error(&mut buf, None)
            } else {
                upstream.read(&mut buf)
            };
            match res {
                Ok(0) => break,
                Ok(n) => {
                    client.write_all(&buf[..n])?;
                    client.flush()?;
                }
                Err(e) if early_write_close && is_early_peer_close_write_error(&e) => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// Streams HTTP/1.1 chunked responses immediately chunk-by-chunk with zero
/// buffering and stops cleanly on the terminal `0\r\n...\r\n` chunk even if
/// the upstream keeps the TCP socket open.
fn stream_chunked_passthrough<W: Write, R: Read>(
    client: &mut W,
    upstream: &mut R,
    initial: &[u8],
) -> io::Result<()> {
    let chained = io::Cursor::new(initial).chain(upstream);
    let mut reader = BufReader::with_capacity(4096, chained);
    let mut buf = [0u8; 4096];

    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line)?;
        if n == 0 {
            break;
        }
        client.write_all(size_line.as_bytes())?;
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if chunk_size == 0 {
            loop {
                let mut trailer = String::new();
                let tn = reader.read_line(&mut trailer)?;
                if tn == 0 {
                    break;
                }
                client.write_all(trailer.as_bytes())?;
                if trailer.trim().is_empty() {
                    break;
                }
            }
            client.flush()?;
            break;
        }
        let mut left = chunk_size + 2; // chunk bytes + trailing \r\n
        while left > 0 {
            let want = left.min(buf.len());
            let read_n = reader.read(&mut buf[..want])?;
            if read_n == 0 {
                client.flush()?;
                return Ok(());
            }
            client.write_all(&buf[..read_n])?;
            client.flush()?;
            left -= read_n;
        }
    }
    Ok(())
}

fn read_bounded_response_body<R: Read>(
    upstream: &mut R,
    headers: &[(String, String)],
    trailing: Vec<u8>,
    max_bytes: usize,
    early_write_close: bool,
) -> io::Result<Vec<u8>> {
    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let mut content_length: Option<usize> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            let parsed = v.trim().parse::<usize>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid or overflowing Content-Length header",
                )
            })?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "conflicting Content-Length headers",
                ));
            }
            content_length = Some(parsed);
        }
    }

    if is_chunked {
        let chained = io::Cursor::new(trailing).chain(upstream);
        let mut br = BufReader::new(chained);
        read_chunked_body(&mut br, max_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    } else if let Some(len) = content_length {
        if len > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "framed HTTP response exceeds maximum allowed size",
            ));
        }
        let mut body = Vec::with_capacity(len);
        let from_trailing = len.min(trailing.len());
        body.extend_from_slice(&trailing[..from_trailing]);
        let rem = len - from_trailing;
        if rem > 0 {
            let start = body.len();
            body.resize(len, 0);
            upstream.read_exact(&mut body[start..])?;
        }
        Ok(body)
    } else {
        let mut body = trailing;
        if body.len() > max_bytes {
            body.truncate(max_bytes);
            return Ok(body);
        }
        let mut buf = [0u8; 4096];
        while body.len() < max_bytes {
            let want = (max_bytes - body.len()).min(buf.len());
            match upstream.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => body.extend_from_slice(&buf[..n]),
                Err(e) if early_write_close && is_early_peer_close_write_error(&e) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(body)
    }
}

/// Extracts ONLY an opaque `RebindSignal` from a pre-commit HTTP `409` body.
/// Explicitly ignores any secret/token fields even if present in the payload.
pub fn extract_rebind_signal(
    headers: &[(String, String)],
    body: &[u8],
    fallback_current_tz: &str,
) -> Option<RebindSignal> {
    let text = std::str::from_utf8(body).ok()?;
    let header_marked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("x-berth-action") && v.eq_ignore_ascii_case("cage_rebind_required")
    });
    if !header_marked && !text.contains("cage_rebind_required") {
        return None;
    }
    let json: serde_json::Value = serde_json::from_str(text).ok()?;

    // Verify error code matches when structured.
    let err_obj = json.get("error").and_then(|v| v.as_object());
    let code = json
        .get("code")
        .and_then(|v| v.as_str())
        .or_else(|| err_obj.and_then(|e| e.get("code")).and_then(|v| v.as_str()))
        .or_else(|| err_obj.and_then(|e| e.get("type")).and_then(|v| v.as_str()));
    if !header_marked
        && code
            .map(|c| !c.contains("cage_rebind_required"))
            .unwrap_or(false)
    {
        return None;
    }

    let data_obj = json.get("data").and_then(|v| v.as_object());
    let offer = err_obj
        .and_then(|e| e.get("offer").or_else(|| e.get("recommended_cohort")))
        .or_else(|| data_obj.and_then(|d| d.get("recommended_cohort")))
        .or_else(|| json.get("offer").or_else(|| json.get("recommended_cohort")))
        .and_then(|v| v.as_object());
    let offer_cage = offer
        .and_then(|o| o.get("cage"))
        .and_then(|v| v.as_object());

    let pick_str = |keys: &[&str]| -> Option<String> {
        for key in keys {
            if let Some(s) = json.get(*key).and_then(|v| v.as_str())
                && !s.is_empty()
            {
                return Some(s.to_string());
            }
            if let Some(s) = err_obj.and_then(|e| e.get(*key)).and_then(|v| v.as_str())
                && !s.is_empty()
            {
                return Some(s.to_string());
            }
            if let Some(s) = data_obj.and_then(|d| d.get(*key)).and_then(|v| v.as_str())
                && !s.is_empty()
            {
                return Some(s.to_string());
            }
            if let Some(s) = offer.and_then(|o| o.get(*key)).and_then(|v| v.as_str())
                && !s.is_empty()
            {
                return Some(s.to_string());
            }
            if let Some(s) = offer_cage
                .and_then(|c| c.get(*key))
                .and_then(|v| v.as_str())
                && !s.is_empty()
            {
                return Some(s.to_string());
            }
        }
        None
    };

    let rebind_ref = pick_str(&["rebind_ref", "cohort_key"])
        .unwrap_or_else(|| format!("rebind-{}", Uuid::new_v4().simple()));
    let current_cohort_tz =
        pick_str(&["current_cohort_tz"]).unwrap_or_else(|| fallback_current_tz.to_string());
    let recommended_cohort_tz =
        pick_str(&["recommended_cohort_tz", "cohort_timezone", "timezone"]).unwrap_or_default();
    let recommended_country_code = pick_str(&[
        "recommended_country_code",
        "cohort_country_code",
        "country_code",
    ])
    .unwrap_or_default();
    let recommended_locale =
        pick_str(&["recommended_locale", "cohort_locale", "locale"]).unwrap_or_default();
    let recommended_account_id = offer
        .and_then(|o| o.get("account_id"))
        .or_else(|| err_obj.and_then(|e| e.get("account_id")))
        .or_else(|| json.get("account_id"))
        .and_then(|v| v.as_i64())
        .filter(|id| *id > 0);

    let available_cohorts = json
        .get("available_cohorts")
        .or_else(|| err_obj.and_then(|e| e.get("available_cohorts")))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    Some(RebindSignal {
        rebind_ref,
        current_cohort_tz,
        recommended_cohort_tz,
        recommended_country_code,
        recommended_locale,
        recommended_account_id,
        available_cohorts,
    })
}

fn run_websocket_tunnel(
    client: TcpStream,
    upstream: ClientTransport,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    run_counted_tunnel(client, upstream, shutdown, None)
}

fn run_counted_tunnel(
    client: TcpStream,
    upstream: ClientTransport,
    shutdown: &AtomicBool,
    counters: Option<(&AtomicU64, &AtomicU64)>,
) -> io::Result<()> {
    let tx_counter = counters.map(|(tx, _)| tx);
    let rx_counter = counters.map(|(_, rx)| rx);
    match upstream {
        ClientTransport::Plain(upstream_tcp) => {
            let _ = client.set_read_timeout(None);
            let _ = client.set_write_timeout(None);
            let _ = upstream_tcp.set_read_timeout(None);
            let _ = upstream_tcp.set_write_timeout(None);

            let mut c_read = client.try_clone()?;
            let mut u_write = upstream_tcp.try_clone()?;
            let mut u_read = upstream_tcp;
            let mut c_write = client;

            thread::scope(|scope| {
                let c2u = scope.spawn(move || {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = c_read.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        if u_write.write_all(&buf[..n]).is_err() || u_write.flush().is_err() {
                            break;
                        }
                        if let Some(tx) = tx_counter {
                            tx.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                    let _ = u_write.shutdown(Shutdown::Write);
                });

                let mut buf = [0u8; 8192];
                while let Ok(n) = u_read.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if c_write.write_all(&buf[..n]).is_err() || c_write.flush().is_err() {
                        break;
                    }
                    if let Some(rx) = rx_counter {
                        rx.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
                let _ = c_write.shutdown(Shutdown::Write);
                let _ = c2u.join();
            });
            Ok(())
        }
        ClientTransport::Tls(stream_owned) => {
            const TLS_TUNNEL_DEFAULT_WRITE_STALL_CAP: Duration = Duration::from_secs(30);
            let (tls_conn, upstream_tcp) = stream_owned.into_parts();
            let client_tcp = client;
            client_tcp.set_nonblocking(true)?;
            upstream_tcp.set_nonblocking(true)?;
            run_tls_tunnel_loop(
                client_tcp,
                tls_conn,
                upstream_tcp,
                shutdown,
                tx_counter,
                rx_counter,
                TLS_TUNNEL_DEFAULT_WRITE_STALL_CAP,
            )
        }
    }
}

trait TunnelIo: Read + Write {
    fn shutdown_write(&self) {}
    fn shutdown_both(&self) {}
}

impl TunnelIo for TcpStream {
    fn shutdown_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }

    fn shutdown_both(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}

fn run_tls_tunnel_loop<C: TunnelIo, U: TunnelIo>(
    mut client_tcp: C,
    mut tls_conn: rustls::ClientConnection,
    mut upstream_tcp: U,
    shutdown: &AtomicBool,
    tx_counter: Option<&AtomicU64>,
    rx_counter: Option<&AtomicU64>,
    write_stall_cap: Duration,
) -> io::Result<()> {
    const TLS_TUNNEL_PENDING_HIGH_WATER: usize = 256 * 1024;
    const TLS_TUNNEL_EOF_DRAIN_CAP: Duration = Duration::from_secs(5);
    const TLS_TUNNEL_CLIENT_EOF_IDLE_CAP: Duration = Duration::from_secs(30);

    let mut c_buf = [0u8; 8192];
    let mut u_buf = [0u8; 8192];
    let mut pending_to_client: Vec<u8> = Vec::new();
    let mut pending_to_client_off = 0usize;
    let mut idle_polls = 0u32;
    let mut upstream_eof = false;
    let mut client_eof = false;
    let mut client_close_notify_queued = false;
    let mut upstream_write_shutdown = false;
    let mut client_eof_idle_since: Option<Instant> = None;
    let mut write_stall_since: Option<Instant> = None;
    let mut eof_drain_started: Option<Instant> = None;
    let mut terminal_err: Option<io::Error> = None;

    while !shutdown.load(Ordering::Relaxed) {
        let mut progressed = false;

        // 1. Drain pending decrypted bytes to client.
        if pending_to_client_off < pending_to_client.len() {
            match client_tcp.write(&pending_to_client[pending_to_client_off..]) {
                Ok(0) => {
                    terminal_err = Some(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "client closed connection while draining TLS tunnel",
                    ));
                    break;
                }
                Ok(n) => {
                    pending_to_client_off += n;
                    if let Some(rx) = rx_counter {
                        rx.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    if pending_to_client_off == pending_to_client.len() {
                        pending_to_client.clear();
                        pending_to_client_off = 0;
                    } else if pending_to_client_off >= 64 * 1024
                        && pending_to_client_off >= pending_to_client.len() / 2
                    {
                        pending_to_client.drain(..pending_to_client_off);
                        pending_to_client_off = 0;
                    }
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    terminal_err = Some(e);
                    break;
                }
            }
        }

        // 1b. P1-21: Always drain any already-decrypted plaintext sitting inside
        //     rustls BEFORE checking upstream EOF or attempting another `read_tls`
        //     so hitting the 256 KiB high-water mark partway through a TLS record
        //     can NEVER strand trailing decrypted bytes!
        while pending_to_client
            .len()
            .saturating_sub(pending_to_client_off)
            < TLS_TUNNEL_PENDING_HIGH_WATER
        {
            match tls_conn.reader().read(&mut u_buf) {
                Ok(0) => break,
                Ok(n) => {
                    pending_to_client.extend_from_slice(&u_buf[..n]);
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    if terminal_err.is_none() {
                        terminal_err = Some(e);
                    }
                    upstream_eof = true;
                    if eof_drain_started.is_none() {
                        eof_drain_started = Some(Instant::now());
                    }
                    break;
                }
            }
        }

        // Exit cleanly ONLY once upstream closed AND all buffered plaintext
        // has drained to the client (do NOT kill an open upstream response
        // just because the client half-closed its write side!).
        if upstream_eof && pending_to_client_off == pending_to_client.len() {
            break;
        }
        if let Some(started) = eof_drain_started
            && started.elapsed() >= TLS_TUNNEL_EOF_DRAIN_CAP
        {
            if pending_to_client_off < pending_to_client.len() {
                terminal_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TLS tunnel timed out draining buffered downstream bytes after EOF",
                ));
            }
            break;
        }

        // 2. Read plaintext from client -> encrypt into rustls ONLY while
        //    rustls has no backlogged ciphertext waiting to flush upstream!
        if !client_eof && !upstream_eof && !tls_conn.wants_write() {
            match client_tcp.read(&mut c_buf) {
                Ok(0) => {
                    client_eof = true;
                    if client_eof_idle_since.is_none() {
                        client_eof_idle_since = Some(Instant::now());
                    }
                    progressed = true;
                }
                Ok(n) => {
                    if let Err(e) = tls_conn.writer().write_all(&c_buf[..n]) {
                        terminal_err = Some(e);
                        break;
                    }
                    if let Some(tx) = tx_counter {
                        tx.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    progressed = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    terminal_err = Some(e);
                    break;
                }
            }
        }

        // 2b. Forward client half-close to upstream cleanly AFTER all queued
        //     client ciphertext has flushed: emit TLS `close_notify`, flush it,
        //     then half-close the upstream TCP write direction while keeping
        //     upstream response reads open!
        if client_eof && !upstream_eof && !client_close_notify_queued && !tls_conn.wants_write() {
            tls_conn.send_close_notify();
            client_close_notify_queued = true;
            progressed = true;
        }

        // 3. Flush encrypted TLS records to upstream.
        if !upstream_eof {
            match flush_tls_writes(&mut tls_conn, &mut upstream_tcp) {
                Ok(wrote) if wrote > 0 => {
                    progressed = true;
                    write_stall_since = None;
                }
                Ok(_) => {
                    if !tls_conn.wants_write() {
                        write_stall_since = None;
                    } else if write_stall_since.is_none() {
                        write_stall_since = Some(Instant::now());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if tls_conn.wants_write() && write_stall_since.is_none() {
                        write_stall_since = Some(Instant::now());
                    }
                }
                Err(e) => {
                    if terminal_err.is_none() {
                        terminal_err = Some(e);
                    }
                    upstream_eof = true;
                    if eof_drain_started.is_none() {
                        eof_drain_started = Some(Instant::now());
                    }
                    if pending_to_client_off == pending_to_client.len() {
                        break;
                    }
                }
            }
            // R4 P1-10: Enforce a bounded no-progress interval while
            // pending outbound ciphertext cannot drain (even BEFORE
            // client EOF is read!) so a stalled upstream can NEVER pin
            // a tunnel worker forever!
            if let Some(stalled_at) = write_stall_since
                && tls_conn.wants_write()
                && stalled_at.elapsed() >= write_stall_cap
            {
                terminal_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TLS tunnel timed out flushing outbound ciphertext to stalled upstream",
                ));
                break;
            }
        }
        if client_close_notify_queued
            && !upstream_write_shutdown
            && !upstream_eof
            && !tls_conn.wants_write()
        {
            upstream_tcp.shutdown_write();
            upstream_write_shutdown = true;
            progressed = true;
        }

        // 4. Read TLS ciphertext from upstream ONLY while pending downstream
        //    buffer is below the bounded high-water mark (backpressure!).
        let pending_len = pending_to_client
            .len()
            .saturating_sub(pending_to_client_off);
        if !upstream_eof && pending_len < TLS_TUNNEL_PENDING_HIGH_WATER {
            match tls_conn.read_tls(&mut upstream_tcp) {
                Ok(0) => {
                    let _ = tls_conn.process_new_packets();
                    loop {
                        match tls_conn.reader().read(&mut u_buf) {
                            Ok(0) => break,
                            Ok(n) => pending_to_client.extend_from_slice(&u_buf[..n]),
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => break,
                        }
                    }
                    upstream_eof = true;
                    if eof_drain_started.is_none() {
                        eof_drain_started = Some(Instant::now());
                    }
                    if pending_to_client_off == pending_to_client.len() {
                        break;
                    }
                }
                Ok(_) => {
                    progressed = true;
                    if let Err(e) = tls_conn.process_new_packets() {
                        if terminal_err.is_none() {
                            terminal_err = Some(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("TLS packet error: {e}"),
                            ));
                        }
                        upstream_eof = true;
                        if eof_drain_started.is_none() {
                            eof_drain_started = Some(Instant::now());
                        }
                    } else {
                        while pending_to_client
                            .len()
                            .saturating_sub(pending_to_client_off)
                            < TLS_TUNNEL_PENDING_HIGH_WATER
                        {
                            match tls_conn.reader().read(&mut u_buf) {
                                Ok(0) => break,
                                Ok(n) => pending_to_client.extend_from_slice(&u_buf[..n]),
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) => {
                                    if terminal_err.is_none() {
                                        terminal_err = Some(e);
                                    }
                                    upstream_eof = true;
                                    if eof_drain_started.is_none() {
                                        eof_drain_started = Some(Instant::now());
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    if terminal_err.is_none() {
                        terminal_err = Some(e);
                    }
                    upstream_eof = true;
                    if eof_drain_started.is_none() {
                        eof_drain_started = Some(Instant::now());
                    }
                    if pending_to_client_off == pending_to_client.len() {
                        break;
                    }
                }
            }
        }

        if progressed {
            idle_polls = 0;
            // As long as downstream drain is actively making forward progress,
            // extend the idle-stall deadline so slow valid readers are never cut off!
            if eof_drain_started.is_some() {
                eof_drain_started = Some(Instant::now());
            }
            if client_eof_idle_since.is_some() {
                client_eof_idle_since = Some(Instant::now());
            }
        } else {
            if let Some(idle_since) = client_eof_idle_since
                && idle_since.elapsed() >= TLS_TUNNEL_CLIENT_EOF_IDLE_CAP
            {
                break;
            }
            idle_polls = idle_polls.saturating_add(1);
            let delay_ms = if idle_polls < 10 { 1 } else { 5 };
            thread::sleep(Duration::from_millis(delay_ms));
        }
    }

    if terminal_err.is_none()
        && tls_conn.wants_write()
        && let Err(e) = flush_tls_writes(&mut tls_conn, &mut upstream_tcp)
        && e.kind() != io::ErrorKind::WouldBlock
    {
        terminal_err = Some(e);
    }
    client_tcp.shutdown_both();
    upstream_tcp.shutdown_both();
    if let Some(err) = terminal_err {
        return Err(err);
    }
    Ok(())
}

fn flush_tls_writes<U: Write>(
    tls_conn: &mut rustls::ClientConnection,
    upstream_tcp: &mut U,
) -> io::Result<usize> {
    let mut total = 0usize;
    while tls_conn.wants_write() {
        match tls_conn.write_tls(upstream_tcp) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && total > 0 => break,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn write_simple_response(
    client: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut out = Vec::with_capacity(256 + body.len());
    let _ = write!(
        &mut out,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        let _ = write!(&mut out, "{k}: {v}\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    client.write_all(&out)?;
    client.flush()
}

// ---------------------------------------------------------------------------
// Unified Forward Proxy (HTTP CONNECT + Plain HTTP + SOCKS5h -> Berth Landing)
// ---------------------------------------------------------------------------

fn proxy_accept_loop(listener: TcpListener, state: Arc<ShimSharedState>) {
    for incoming in listener.incoming() {
        if state.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let Ok(stream) = incoming else {
            if state.shutdown.load(Ordering::SeqCst) {
                break;
            }
            continue;
        };
        if state.shutdown.load(Ordering::SeqCst) {
            let _ = stream.shutdown(Shutdown::Both);
            break;
        }
        let active = state.active_conns.fetch_add(1, Ordering::SeqCst);
        if active >= MAX_CONCURRENT_CONNS {
            state.active_conns.fetch_sub(1, Ordering::SeqCst);
            state
                .metrics
                .proxy_tunnels_rejected
                .fetch_add(1, Ordering::Relaxed);
            let _ = stream.shutdown(Shutdown::Both);
            continue;
        }
        let conn_state = Arc::clone(&state);
        let _ = thread::Builder::new()
            .name("ags-cage-proxy-conn".into())
            .spawn(move || {
                let _guard = ActiveConnGuard(Arc::clone(&conn_state));
                let _ = handle_forward_proxy_conn(stream, &conn_state);
            });
    }
}

fn handle_forward_proxy_conn(client: TcpStream, state: &ShimSharedState) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(CLIENT_HEAD_TIMEOUT));
    let _ = client.set_write_timeout(Some(Duration::from_secs(30)));

    let mut first = [0u8; 1];
    match client.peek(&mut first) {
        Ok(0) => return Ok(()),
        Ok(_) => {}
        Err(_) => return Ok(()),
    }

    if first[0] == 0x05 {
        return handle_socks5_proxy(client, state);
    }
    handle_http_forward_proxy(client, state)
}

fn open_berth_connect_tunnel(
    target_host_port: &str,
    state: &ShimSharedState,
) -> Result<(ClientTransport, Vec<u8>), (u16, String)> {
    for attempt in 0..2usize {
        let (lease_id, lease_token, work_session_id, ingress, ingress_node_id) = {
            let guard = state
                .secrets
                .read()
                .map_err(|_| (500u16, "shim secret lock poisoned".to_string()))?;
            (
                guard.lease_id.clone(),
                guard.lease_token.clone(),
                guard.work_session_id.clone(),
                guard.ingress.clone(),
                guard.ingress_node_id,
            )
        };
        if lease_token.is_empty() {
            return Err((503u16, "berth lease token revoked".to_string()));
        }

        let mut upstream = match ClientTransport::connect_direct(&ingress, state.upstream_timeout) {
            Ok(conn) => conn,
            Err(e) => {
                if attempt == 0 && state.trigger_ingress_failover(ingress_node_id, true) {
                    continue;
                }
                return Err((502u16, format!("berth ingress connect failed: {e}")));
            }
        };

        let req = format!(
            "CONNECT {target_host_port} HTTP/1.1\r\n\
             Host: {target_host_port}\r\n\
             X-Berth-Lease: {lease_token}\r\n\
             X-Berth-Connect-Target: {target_host_port}\r\n\
             X-Berth-Lease-ID: {lease_id}\r\n\
             X-Berth-Work-Session-ID: {work_session_id}\r\n\
             X-Berth-AGS-Version: {AGS_VERSION_HEADER_VALUE}\r\n\r\n"
        );
        let ((status_line, headers, trailing), early_write_close) =
            match write_request_and_read_http_head(
                &mut upstream,
                req.as_bytes(),
                state.upstream_timeout,
            ) {
                Ok((Some(parts), early)) => (parts, early),
                Ok((None, _)) => {
                    // Post-write EOF is ambiguous (target dial may have started): wake background
                    // failover for future tunnels without blindly re-dialing this target.
                    if attempt == 0 {
                        let _ = state.trigger_ingress_failover(ingress_node_id, false);
                    }
                    return Err((502u16, "berth CONNECT unexpected EOF".to_string()));
                }
                Err((true, e)) => {
                    if attempt == 0 {
                        let _ = state.trigger_ingress_failover(ingress_node_id, false);
                    }
                    return Err((502u16, format!("berth CONNECT write failed: {e}")));
                }
                Err((false, e)) => {
                    if attempt == 0 {
                        let _ = state.trigger_ingress_failover(ingress_node_id, false);
                    }
                    return Err((502u16, format!("berth CONNECT response failed: {e}")));
                }
            };

        let status = parse_http_status_code(&status_line).unwrap_or(502);
        if matches!(status, 502 | 503) && attempt == 0 && state.has_failover_hook() {
            let body_res = if early_write_close {
                let mut reader = EarlyCloseReader(&mut upstream);
                read_bounded_response_body(
                    &mut reader,
                    &headers,
                    trailing,
                    MAX_INGRESS_503_BODY_BYTES,
                    true,
                )
            } else {
                read_bounded_response_body(
                    &mut upstream,
                    &headers,
                    trailing,
                    MAX_INGRESS_503_BODY_BYTES,
                    false,
                )
            };
            if let Ok(body) = body_res
                && is_pre_forward_ingress_rejection(status, &body)
                && state.trigger_ingress_failover(ingress_node_id, true)
            {
                continue;
            }
            return Err((status, format!("berth CONNECT rejected with HTTP {status}")));
        }
        if status != 200 {
            return Err((status, format!("berth CONNECT rejected with HTTP {status}")));
        }
        return Ok((upstream, trailing));
    }
    Err((502u16, "berth CONNECT failover exhausted".to_string()))
}

fn handle_socks5_proxy(mut client: TcpStream, state: &ShimSharedState) -> io::Result<()> {
    // 1. Greeting: VER(1) NMETHODS(1) METHODS(n)
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr)?;
    if hdr[0] != 0x05 || hdr[1] == 0 {
        state
            .metrics
            .proxy_tunnels_rejected
            .fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods)?;
    // Require RFC 1929 Username/Password authentication (0x02).
    if !methods.contains(&0x02) {
        let _ = client.write_all(&[0x05, 0xFF]);
        let _ = client.flush();
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .proxy_tunnels_rejected
            .fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    client.write_all(&[0x05, 0x02])?;
    client.flush()?;

    // 2. RFC 1929 Subnegotiation: VER(1)=0x01 ULEN(1) UNAME PLEN(1) PASSWD
    let mut auth_hdr = [0u8; 2];
    client.read_exact(&mut auth_hdr)?;
    if auth_hdr[0] != 0x01 {
        let _ = client.write_all(&[0x01, 0x01]);
        let _ = client.flush();
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .proxy_tunnels_rejected
            .fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    let mut uname = vec![0u8; auth_hdr[1] as usize];
    client.read_exact(&mut uname)?;
    let mut plen = [0u8; 1];
    client.read_exact(&mut plen)?;
    let mut pass = vec![0u8; plen[0] as usize];
    client.read_exact(&mut pass)?;

    if !constant_time_eq_digest(&sha256_bytes(&pass), &state.proxy_token_digest) {
        let _ = client.write_all(&[0x01, 0x01]);
        let _ = client.flush();
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .proxy_tunnels_rejected
            .fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    client.write_all(&[0x01, 0x00])?;
    client.flush()?;

    // 3. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
    let mut req_hdr = [0u8; 4];
    client.read_exact(&mut req_hdr)?;
    if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
        // Only TCP CONNECT (0x01) is supported (rejects BIND & UDP ASSOCIATE!).
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        let _ = client.flush();
        state
            .metrics
            .proxy_tunnels_rejected
            .fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }

    let host = match req_hdr[3] {
        0x01 => {
            let mut ip4 = [0u8; 4];
            client.read_exact(&mut ip4)?;
            Ipv4Addr::from(ip4).to_string()
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            client.read_exact(&mut dlen)?;
            let mut dom = vec![0u8; dlen[0] as usize];
            client.read_exact(&mut dom)?;
            match String::from_utf8(dom) {
                Ok(s)
                    if !s.is_empty()
                        && !s
                            .bytes()
                            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) =>
                {
                    s
                }
                _ => {
                    let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    let _ = client.flush();
                    state
                        .metrics
                        .proxy_tunnels_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
            }
        }
        // Reject IPv6 (0x04) and unknown address types (IPv4-only / remote-domain policy).
        _ => {
            let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            let _ = client.flush();
            state
                .metrics
                .proxy_tunnels_rejected
                .fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes)?;
    let port = u16::from_be_bytes(port_bytes);
    if port == 0 {
        let _ = client.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        let _ = client.flush();
        state
            .metrics
            .proxy_tunnels_rejected
            .fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    let target = format!("{host}:{port}");

    match open_berth_connect_tunnel(&target, state) {
        Ok((upstream, trailing)) => {
            client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
            if !trailing.is_empty() {
                client.write_all(&trailing)?;
                state
                    .metrics
                    .proxy_bytes_rx
                    .fetch_add(trailing.len() as u64, Ordering::Relaxed);
            }
            client.flush()?;
            state
                .metrics
                .requests_forwarded
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .proxy_tunnels_opened
                .fetch_add(1, Ordering::Relaxed);
            run_counted_tunnel(
                client,
                upstream,
                &state.shutdown,
                Some((&state.metrics.proxy_bytes_tx, &state.metrics.proxy_bytes_rx)),
            )
        }
        Err((status, _)) => {
            state
                .metrics
                .proxy_tunnels_rejected
                .fetch_add(1, Ordering::Relaxed);
            let rep = if status == 403 { 0x02 } else { 0x05 };
            let _ = client.write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            let _ = client.flush();
            Ok(())
        }
    }
}

fn handle_http_forward_proxy(mut client: TcpStream, state: &ShimSharedState) -> io::Result<()> {
    let req = match parse_request_head(&mut client) {
        Ok(Some(req)) => req,
        Ok(None) => return Ok(()),
        Err(_) => {
            state
                .metrics
                .proxy_tunnels_rejected
                .fetch_add(1, Ordering::Relaxed);
            return write_simple_response(
                &mut client,
                400,
                "Bad Request",
                &[],
                b"{\"error\":\"malformed_proxy_request\"}",
            );
        }
    };

    if req
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("origin"))
    {
        state
            .metrics
            .forbidden_rejected
            .fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .proxy_tunnels_rejected
            .fetch_add(1, Ordering::Relaxed);
        return write_simple_response(
            &mut client,
            403,
            "Forbidden",
            &[],
            b"{\"error\":\"origin_header_rejected\"}",
        );
    }

    if !verify_proxy_auth(&req.headers, &state.proxy_token_digest) {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .proxy_tunnels_rejected
            .fetch_add(1, Ordering::Relaxed);
        return write_simple_response(
            &mut client,
            407,
            "Proxy Authentication Required",
            &[("Proxy-Authenticate", "Basic realm=\"berth-cage-proxy\"")],
            b"{\"error\":\"proxy_auth_required\"}",
        );
    }

    if req.method.eq_ignore_ascii_case("CONNECT") {
        let target = req.target.trim();
        if target.is_empty()
            || !target.contains(':')
            || target
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            state
                .metrics
                .proxy_tunnels_rejected
                .fetch_add(1, Ordering::Relaxed);
            return write_simple_response(
                &mut client,
                400,
                "Bad Request",
                &[],
                b"{\"error\":\"invalid_connect_target\"}",
            );
        }
        match open_berth_connect_tunnel(target, state) {
            Ok((mut upstream, upstream_trailing)) => {
                client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
                if !upstream_trailing.is_empty() {
                    client.write_all(&upstream_trailing)?;
                    state
                        .metrics
                        .proxy_bytes_rx
                        .fetch_add(upstream_trailing.len() as u64, Ordering::Relaxed);
                }
                client.flush()?;
                if !req.trailing.is_empty() {
                    upstream.write_all(&req.trailing)?;
                    upstream.flush()?;
                    state
                        .metrics
                        .proxy_bytes_tx
                        .fetch_add(req.trailing.len() as u64, Ordering::Relaxed);
                }
                state
                    .metrics
                    .requests_forwarded
                    .fetch_add(1, Ordering::Relaxed);
                state
                    .metrics
                    .proxy_tunnels_opened
                    .fetch_add(1, Ordering::Relaxed);
                return run_counted_tunnel(
                    client,
                    upstream,
                    &state.shutdown,
                    Some((&state.metrics.proxy_bytes_tx, &state.metrics.proxy_bytes_rx)),
                );
            }
            Err((status, msg)) => {
                state
                    .metrics
                    .proxy_tunnels_rejected
                    .fetch_add(1, Ordering::Relaxed);
                let reason = if status == 403 {
                    "Forbidden"
                } else {
                    "Bad Gateway"
                };
                let body = serde_json::json!({ "error": msg }).to_string();
                return write_simple_response(&mut client, status, reason, &[], body.as_bytes());
            }
        }
    }

    // Plain HTTP proxy request (e.g., `GET http://example.com/path HTTP/1.1`).
    let parsed = match ParsedUrl::parse(&req.target) {
        Ok(p) if !p.is_https => p,
        _ => {
            state
                .metrics
                .proxy_tunnels_rejected
                .fetch_add(1, Ordering::Relaxed);
            return write_simple_response(
                &mut client,
                400,
                "Bad Request",
                &[],
                b"{\"error\":\"plain_proxy_requires_http_url\"}",
            );
        }
    };
    let connect_target = format!("{}:{}", parsed.host, parsed.port);
    let (mut upstream, upstream_trailing) = match open_berth_connect_tunnel(&connect_target, state)
    {
        Ok(pair) => pair,
        Err((status, msg)) => {
            state
                .metrics
                .proxy_tunnels_rejected
                .fetch_add(1, Ordering::Relaxed);
            let reason = if status == 403 {
                "Forbidden"
            } else {
                "Bad Gateway"
            };
            let body = serde_json::json!({ "error": msg }).to_string();
            return write_simple_response(&mut client, status, reason, &[], body.as_bytes());
        }
    };

    let rel_path = if parsed.path_and_query.is_empty() {
        "/".to_string()
    } else {
        parsed.path_and_query.clone()
    };
    let mut wire = Vec::with_capacity(512 + req.trailing.len());
    let _ = write!(
        &mut wire,
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        req.method,
        rel_path,
        parsed.host_header()
    );
    for (k, v) in &req.headers {
        let lk = k.to_ascii_lowercase();
        if matches!(
            lk.as_str(),
            "host" | "proxy-authorization" | "proxy-connection"
        ) {
            continue;
        }
        let _ = write!(&mut wire, "{k}: {v}\r\n");
    }
    wire.extend_from_slice(b"Connection: close\r\n\r\n");
    wire.extend_from_slice(&req.trailing);
    upstream.write_all(&wire)?;
    upstream.flush()?;
    state
        .metrics
        .proxy_bytes_tx
        .fetch_add(wire.len() as u64, Ordering::Relaxed);
    if !upstream_trailing.is_empty() {
        client.write_all(&upstream_trailing)?;
        client.flush()?;
        state
            .metrics
            .proxy_bytes_rx
            .fetch_add(upstream_trailing.len() as u64, Ordering::Relaxed);
    }
    state
        .metrics
        .requests_forwarded
        .fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .proxy_tunnels_opened
        .fetch_add(1, Ordering::Relaxed);
    run_counted_tunnel(
        client,
        upstream,
        &state.shutdown,
        Some((&state.metrics.proxy_bytes_tx, &state.metrics.proxy_bytes_rx)),
    )
}

fn verify_proxy_auth(headers: &[(String, String)], expected_digest: &[u8; 32]) -> bool {
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let mut parts = value.splitn(2, char::is_whitespace);
        let scheme = parts.next().unwrap_or("");
        let creds = parts.next().map(str::trim).unwrap_or("");
        if scheme.eq_ignore_ascii_case("bearer") && !creds.is_empty() {
            if constant_time_eq_digest(&sha256_bytes(creds.as_bytes()), expected_digest) {
                return true;
            }
        } else if scheme.eq_ignore_ascii_case("basic") && !creds.is_empty() {
            if let Some(decoded) = decode_base64_std(creds)
                && let Ok(text) = String::from_utf8(decoded)
                && let Some((_user, pass)) = text.split_once(':')
                && constant_time_eq_digest(&sha256_bytes(pass.as_bytes()), expected_digest)
            {
                return true;
            }
        }
    }
    false
}

fn decode_base64_std(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in bytes {
        if b == b'=' {
            break;
        }
        let v = val(b)?;
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::mpsc;
    use tempfile::TempDir;
    use tungstenite::Message;
    use tungstenite::client::IntoClientRequest;
    use tungstenite::http::HeaderValue;

    fn send_raw_http(addr: SocketAddr, raw: &str) -> String {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(raw.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        resp
    }

    fn base_config(ingress_url: String) -> CageShimConfig {
        CageShimConfig {
            bind_addr: "127.0.0.1:0".into(),
            ingress_url,
            lease_id: "lease_abc".into(),
            lease_token: "bst_real_ed25519_secret_token_do_not_leak".into(),
            work_session_id: "ws_999".into(),
            cage_tz: "Asia/Tokyo".into(),
            cage_country: "JP".into(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: String::new(),
            exec_os_version: String::new(),
            exec_arch: String::new(),
            initial_account_id: None,
            platform: String::new(),
        }
    }

    #[test]
    fn refuses_non_loopback_bind_address() {
        let mut cfg = base_config("http://127.0.0.1:9999".into());
        cfg.bind_addr = "0.0.0.0:0".into();
        let err = CageShim::start(cfg).err().expect("must reject 0.0.0.0");
        assert!(err.to_string().contains("non-loopback"));
    }

    #[test]
    fn security_controls_auth_host_origin_and_path_allowlist() {
        let dir = TempDir::new().unwrap();
        let ready_file = dir.path().join("ready.json");
        let mut cfg = base_config("http://127.0.0.1:9".into());
        cfg.ready_file = Some(ready_file.clone());
        let shim = CageShim::start(cfg).unwrap();
        let addr = shim.listen_addr();
        let port = addr.port();
        let token = shim.shim_token().to_string();

        assert!(token.starts_with("ags-shim-"));
        assert_eq!(token.len(), "ags-shim-".len() + 64);

        // Ready file exists with 0600 perms and contains NO lease_token!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&ready_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let ready_raw = fs::read_to_string(&ready_file).unwrap();
        assert!(!ready_raw.contains("bst_real_ed25519_secret_token_do_not_leak"));
        let ready: ReadyFilePayload = serde_json::from_str(&ready_raw).unwrap();
        assert_eq!(ready.listen_url, shim.listen_url());
        assert_eq!(ready.shim_token, token);

        // 1. Missing token -> 401
        let resp = send_raw_http(
            addr,
            &format!("GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(resp.starts_with("HTTP/1.1 401 "), "got: {resp}");

        // 2. Wrong token -> 401
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer wrong\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 401 "), "got: {resp}");

        // 3. Non-loopback Host -> 403
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /v1/models HTTP/1.1\r\nHost: evil.attacker.com:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 403 "), "got: {resp}");

        // 4. Browser Origin header -> 403
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /v1/models HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 403 "), "got: {resp}");

        // 5. Disallowed path -> 404
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /admin/secrets HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 404 "), "got: {resp}");

        // 6. Traversal path -> 404
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /v1/../admin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 404 "), "got: {resp}");

        // 7. Authenticated /healthz -> 200 (also tests x-api-key and x-goog-api-key!)
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nx-api-key: {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 200 "), "got: {resp}");
        assert!(!resp.contains("bst_real_ed25519_secret_token_do_not_leak"));

        let resp = send_raw_http(
            addr,
            &format!(
                "GET /healthz HTTP/1.1\r\nHost: localhost:{port}\r\nx-goog-api-key: {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 200 "), "got: {resp}");

        let metrics = shim.metrics();
        assert_eq!(metrics.auth_rejected, 2);
        assert_eq!(metrics.forbidden_rejected, 2);
        assert_eq!(metrics.not_found_rejected, 2);
    }

    #[test]
    fn forwarding_injects_lease_headers_and_fresh_operation_id() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_clone = Arc::clone(&captured);

        let up_thread = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = upstream.accept().unwrap();
                let (start, headers, trailing) = read_http_head(&mut s).unwrap().unwrap();
                let mut hdr_dump = format!("{start}\n");
                let mut cl = 0usize;
                for (k, v) in &headers {
                    hdr_dump.push_str(&format!("{}: {}\n", k.to_ascii_lowercase(), v));
                    if k.eq_ignore_ascii_case("content-length") {
                        cl = v.parse().unwrap_or(0);
                    }
                }
                let mut body = trailing;
                if body.len() < cl {
                    let start_len = body.len();
                    body.resize(cl, 0);
                    s.read_exact(&mut body[start_len..]).unwrap();
                }
                captured_clone.lock().unwrap().push(hdr_dump);
                let resp_body = format!("{{\"echo\":{}}}", String::from_utf8_lossy(&body));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                s.write_all(resp.as_bytes()).unwrap();
            }
        });

        let shim = CageShim::start(base_config(format!("http://{upstream_addr}"))).unwrap();
        let addr = shim.listen_addr();
        let port = addr.port();
        let token = shim.shim_token().to_string();

        for i in 0..2 {
            let body = format!("{{\"turn\":{i}}}");
            let raw = format!(
                "POST /v1/responses HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Authorization: Bearer {token}\r\n\
                 X-Berth-Lease-ID: spoofed\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let resp = send_raw_http(addr, &raw);
            assert!(resp.starts_with("HTTP/1.1 200 "), "got: {resp}");
            assert!(resp.contains(&format!("\"turn\":{i}")));
        }

        up_thread.join().unwrap();
        let dumps = captured.lock().unwrap();
        assert_eq!(dumps.len(), 2);
        let mut op_ids = Vec::new();
        for dump in dumps.iter() {
            assert!(
                dump.contains("authorization: Bearer bst_real_ed25519_secret_token_do_not_leak")
            );
            assert!(!dump.contains(&token));
            assert!(dump.contains("x-berth-lease-id: lease_abc"));
            assert!(!dump.contains("spoofed"));
            assert!(dump.contains("x-berth-work-session-id: ws_999"));
            assert!(dump.contains("x-berth-cage-tz: Asia/Tokyo"));
            assert!(dump.contains("x-berth-cage-country: JP"));
            assert!(dump.contains("x-berth-cage-strict: true"));
            assert!(dump.contains("x-berth-ags-version: 2"));
            let op_id = dump
                .lines()
                .find_map(|l| l.strip_prefix("x-berth-operation-id: "))
                .expect("missing X-Berth-Operation-ID");
            assert!(Uuid::parse_str(op_id).is_ok());
            op_ids.push(op_id.to_string());
        }
        assert_ne!(
            op_ids[0], op_ids[1],
            "operation IDs must be unique per request"
        );
    }

    #[test]
    fn sse_streams_chunk_by_chunk_without_buffering() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (tx_seen_chunk1, rx_seen_chunk1) = mpsc::channel::<()>();

        let up_thread = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let _ = read_http_head(&mut s).unwrap();
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
            )
            .unwrap();
            let chunk1 = b"data: chunk-one\n\n";
            write!(s, "{:x}\r\n", chunk1.len()).unwrap();
            s.write_all(chunk1).unwrap();
            s.write_all(b"\r\n").unwrap();
            s.flush().unwrap();

            // Wait until the client has ALREADY received chunk 1 before sending chunk 2!
            // If the shim buffered the SSE response, this wait would time out.
            rx_seen_chunk1
                .recv_timeout(Duration::from_secs(3))
                .expect("client did not receive SSE chunk 1 before chunk 2 was sent");

            let chunk2 = b"data: chunk-two\n\n";
            write!(s, "{:x}\r\n", chunk2.len()).unwrap();
            s.write_all(chunk2).unwrap();
            s.write_all(b"\r\n0\r\n\r\n").unwrap();
            s.flush().unwrap();
        });

        let shim = CageShim::start(base_config(format!("http://{upstream_addr}"))).unwrap();
        let mut client = TcpStream::connect(shim.listen_addr()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let raw = format!(
            "GET /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nAccept: text/event-stream\r\n\r\n",
            shim.listen_addr().port(),
            shim.shim_token()
        );
        client.write_all(raw.as_bytes()).unwrap();
        client.flush().unwrap();

        let mut received = String::new();
        let mut buf = [0u8; 512];
        while !received.contains("data: chunk-one") {
            let n = client.read(&mut buf).unwrap();
            assert!(n > 0, "EOF before chunk 1");
            received.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        tx_seen_chunk1.send(()).unwrap();

        while !received.contains("data: chunk-two") {
            let n = client.read(&mut buf).unwrap();
            assert!(n > 0, "EOF before chunk 2");
            received.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        up_thread.join().unwrap();
    }

    #[test]
    fn websocket_101_bidirectional_tunnel() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let saw_auth = Arc::new(AtomicBool::new(false));
        let saw_auth_clone = Arc::clone(&saw_auth);

        let up_thread = thread::spawn(move || {
            let (stream, _) = upstream.accept().unwrap();
            let mut ws = tungstenite::accept_hdr(
                stream,
                move |req: &tungstenite::handshake::server::Request,
                      resp: tungstenite::handshake::server::Response| {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth == "Bearer bst_real_ed25519_secret_token_do_not_leak" {
                        saw_auth_clone.store(true, Ordering::SeqCst);
                    }
                    Ok(resp)
                },
            )
            .unwrap();

            let msg = ws.read().unwrap();
            assert_eq!(msg.into_text().unwrap().as_str(), "hello-via-shim");
            ws.send(Message::Text("pong-from-ingress".into())).unwrap();
            let _ = ws.close(None);
        });

        let shim = CageShim::start(base_config(format!("http://{upstream_addr}"))).unwrap();
        let ws_url = format!("ws://{}/v1/responses", shim.listen_addr());
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut().insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {}", shim.shim_token())).unwrap(),
        );
        let (mut client_ws, resp) = tungstenite::connect(req).unwrap();
        assert_eq!(resp.status().as_u16(), 101);

        client_ws
            .send(Message::Text("hello-via-shim".into()))
            .unwrap();
        let reply = client_ws.read().unwrap();
        assert_eq!(reply.into_text().unwrap().as_str(), "pong-from-ingress");
        let _ = client_ws.close(None);

        up_thread.join().unwrap();
        assert!(saw_auth.load(Ordering::SeqCst));
        assert_eq!(shim.metrics().ws_upgrades, 1);
    }

    #[test]
    fn precommit_409_rebind_writes_0600_opaque_signal_without_lease_token() {
        let dir = TempDir::new().unwrap();
        let rebind_path = dir.path().join("rebind.json");
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let up_thread = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let _ = read_http_head(&mut s).unwrap();
            let body = serde_json::json!({
                "error": {
                    "code": "cage_rebind_required",
                    "message": "Tokyo cohort exhausted",
                    "rebind_ref": "rb_houston_01",
                    "current_cohort_tz": "Asia/Tokyo",
                    "lease_token": "DECOY_SECRET_MUST_NEVER_BE_WRITTEN",
                    "offer": {
                        "cohort_key": "openai:US:America/Chicago:en_US.UTF-8:linux",
                        "cage": {
                            "timezone": "America/Chicago",
                            "country_code": "US",
                            "locale": "en_US.UTF-8"
                        }
                    },
                    "available_cohorts": ["America/Chicago", "Europe/London"]
                }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 409 Conflict\r\nX-Berth-Action: cage_rebind_required\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).unwrap();
        });

        let mut cfg = base_config(format!("http://{upstream_addr}"));
        cfg.rebind_file = Some(rebind_path.clone());
        let shim = CageShim::start(cfg).unwrap();

        let resp = send_raw_http(
            shim.listen_addr(),
            &format!(
                "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Length: 2\r\n\r\n{{}}",
                shim.listen_addr().port(),
                shim.shim_token()
            ),
        );
        up_thread.join().unwrap();
        assert!(resp.starts_with("HTTP/1.1 409 "), "got: {resp}");
        assert!(resp.contains("cage_rebind_required"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&rebind_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let raw_rebind = fs::read_to_string(&rebind_path).unwrap();
        assert!(!raw_rebind.contains("bst_real_ed25519_secret_token_do_not_leak"));
        assert!(!raw_rebind.contains("DECOY_SECRET_MUST_NEVER_BE_WRITTEN"));
        let sig: RebindSignal = serde_json::from_str(&raw_rebind).unwrap();
        assert_eq!(sig.rebind_ref, "rb_houston_01");
        assert_eq!(sig.current_cohort_tz, "Asia/Tokyo");
        assert_eq!(sig.recommended_cohort_tz, "America/Chicago");
        assert_eq!(sig.recommended_country_code, "US");
        assert_eq!(sig.recommended_locale, "en_US.UTF-8");
        assert_eq!(
            sig.available_cohorts,
            vec!["America/Chicago", "Europe/London"]
        );
        assert_eq!(shim.metrics().rebind_signals, 1);
    }

    fn encode_base64_std(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn wait_for_zero_active_conns(shim: &CageShimHandle) {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while shim.state.active_conns.load(Ordering::SeqCst) > 0
            && std::time::Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn forward_proxy_http_connect_and_socks5h_tunnel_via_berth_ingress() {
        // Mock Berth Ingress Relay accepting `CONNECT host:port` + X-Berth-Lease and echoing payload.
        let ingress_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let ingress_addr = ingress_ln.local_addr().unwrap();
        let seen_targets = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_targets);

        let ingress_thread = thread::spawn(move || {
            for stream in ingress_ln.incoming().take(2) {
                let mut s = stream.unwrap();
                let (line, hdrs, trailing) = read_http_head(&mut s).unwrap().unwrap();
                assert!(line.starts_with("CONNECT "), "expected CONNECT, got {line}");
                let has_lease = hdrs.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("x-berth-lease")
                        && v == "bst_real_ed25519_secret_token_do_not_leak"
                });
                assert!(has_lease, "missing authoritative X-Berth-Lease header");
                let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
                seen_clone.lock().unwrap().push(target);

                s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .unwrap();
                s.flush().unwrap();
                if !trailing.is_empty() {
                    s.write_all(&trailing).unwrap();
                    s.flush().unwrap();
                }
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf)
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]);
                    let _ = s.flush();
                }
            }
        });

        let shim = CageShim::start(base_config(format!("http://{ingress_addr}"))).unwrap();
        let proxy_addr = shim.proxy_addr();
        let proxy_token = shim.proxy_token().to_string();
        assert_ne!(shim.shim_token(), shim.proxy_token());
        assert!(shim.proxy_http_url().contains(&proxy_token));
        assert!(!shim.proxy_http_url().contains(shim.shim_token()));
        assert!(shim.proxy_socks5_url().contains(&proxy_token));
        assert!(!shim.proxy_socks5_url().contains(shim.shim_token()));

        // 1. Unauthenticated HTTP CONNECT MUST return 407 Proxy Authentication Required!
        let unauth = send_raw_http(
            proxy_addr,
            "CONNECT statsig.anthropic.com:443 HTTP/1.1\r\nHost: statsig.anthropic.com:443\r\n\r\n",
        );
        assert!(
            unauth.starts_with("HTTP/1.1 407 "),
            "expected 407, got: {unauth}"
        );

        // 2. Authenticated HTTP CONNECT tunnels full-duplex bytes through Berth Ingress!
        let basic = encode_base64_std(format!("bh:{proxy_token}").as_bytes());
        let mut c1 = TcpStream::connect(proxy_addr).unwrap();
        c1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            c1,
            "CONNECT statsig.anthropic.com:443 HTTP/1.1\r\nHost: statsig.anthropic.com:443\r\nProxy-Authorization: Basic {basic}\r\n\r\n"
        )
        .unwrap();
        c1.flush().unwrap();
        let (st1, _, _) = read_http_head(&mut c1).unwrap().unwrap();
        assert!(st1.contains("200"), "expected 200, got {st1}");
        c1.write_all(b"ping-connect").unwrap();
        c1.flush().unwrap();
        let mut echo1 = [0u8; 12];
        c1.read_exact(&mut echo1).unwrap();
        assert_eq!(&echo1, b"ping-connect");
        drop(c1);

        // 3. Authenticated SOCKS5h (RFC 1928 + RFC 1929 + ATYP=0x03 domain) tunnels cleanly!
        let mut c2 = TcpStream::connect(proxy_addr).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Greeting: VER=5, NMETHODS=1, METHOD=0x02 (user/pass)
        c2.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut method_resp = [0u8; 2];
        c2.read_exact(&mut method_resp).unwrap();
        assert_eq!(method_resp, [0x05, 0x02]);
        // Auth: VER=1, "bh", proxy_token
        let mut auth_msg = vec![0x01, 2, b'b', b'h', proxy_token.len() as u8];
        auth_msg.extend_from_slice(proxy_token.as_bytes());
        c2.write_all(&auth_msg).unwrap();
        let mut auth_resp = [0u8; 2];
        c2.read_exact(&mut auth_resp).unwrap();
        assert_eq!(auth_resp, [0x01, 0x00]);
        // Request: CONNECT domain="api.ipify.org" port=443
        let dom = b"api.ipify.org";
        let mut req_msg = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
        req_msg.extend_from_slice(dom);
        req_msg.extend_from_slice(&443u16.to_be_bytes());
        c2.write_all(&req_msg).unwrap();
        let mut rep = [0u8; 10];
        c2.read_exact(&mut rep).unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], 0x00);
        c2.write_all(b"ping-socks5h").unwrap();
        c2.flush().unwrap();
        let mut echo2 = [0u8; 12];
        c2.read_exact(&mut echo2).unwrap();
        assert_eq!(&echo2, b"ping-socks5h");
        drop(c2);

        ingress_thread.join().unwrap();
        wait_for_zero_active_conns(&shim);

        let targets = seen_targets.lock().unwrap().clone();
        assert_eq!(
            targets,
            vec!["statsig.anthropic.com:443", "api.ipify.org:443"]
        );
        let metrics = shim.metrics();
        assert_eq!(metrics.proxy_tunnels_opened, 2);
        assert_eq!(metrics.proxy_tunnels_rejected, 1);
        assert_eq!(metrics.proxy_bytes_tx, 24);
        assert_eq!(metrics.proxy_bytes_rx, 24);
    }

    #[test]
    fn credential_split_rejects_cross_token_usage_and_tracks_asymmetric_proxy_metrics() {
        let ingress_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let ingress_addr = ingress_ln.local_addr().unwrap();

        let ingress_thread = thread::spawn(move || {
            // 1st upstream CONNECT: reject with 403 to exercise upstream-rejected metric.
            let (mut s1, _) = ingress_ln.accept().unwrap();
            let _ = read_http_head(&mut s1).unwrap();
            s1.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            s1.flush().unwrap();
            drop(s1);

            // 2nd upstream CONNECT: accept and send asymmetric payload sizes (19 TX vs 27 RX).
            let (mut s2, _) = ingress_ln.accept().unwrap();
            let (_, _, trailing) = read_http_head(&mut s2).unwrap().unwrap();
            s2.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            s2.flush().unwrap();
            let mut got = trailing;
            while got.len() < 19 {
                let mut buf = [0u8; 64];
                let n = s2.read(&mut buf).unwrap();
                assert!(n > 0);
                got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(&got[..19], b"client-payload-19ch");
            s2.write_all(b"upstream-response-27bytes!!").unwrap();
            s2.flush().unwrap();
            let _ = s2.shutdown(Shutdown::Write);
        });

        let shim = CageShim::start(base_config(format!("http://{ingress_addr}"))).unwrap();
        let shim_addr = shim.listen_addr();
        let shim_port = shim_addr.port();
        let proxy_addr = shim.proxy_addr();
        let shim_token = shim.shim_token().to_string();
        let proxy_token = shim.proxy_token().to_string();

        assert!(shim_token.starts_with("ags-shim-"));
        assert_eq!(shim_token.len(), "ags-shim-".len() + 64);
        assert!(proxy_token.starts_with("ags-proxy-"));
        assert_eq!(proxy_token.len(), "ags-proxy-".len() + 64);
        assert_ne!(shim_token, proxy_token);
        assert_eq!(
            shim.proxy_http_url(),
            format!("http://bh:{proxy_token}@{proxy_addr}")
        );
        assert_eq!(
            shim.proxy_socks5_url(),
            format!("socks5h://bh:{proxy_token}@{proxy_addr}")
        );

        // 1. proxy_token MUST be rejected on LLM API endpoints (401) across all auth headers.
        for auth_hdr in [
            format!("Authorization: Bearer {proxy_token}"),
            format!("x-api-key: {proxy_token}"),
            format!("x-goog-api-key: {proxy_token}"),
        ] {
            let resp = send_raw_http(
                shim_addr,
                &format!(
                    "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{shim_port}\r\n{auth_hdr}\r\n\r\n"
                ),
            );
            assert!(
                resp.starts_with("HTTP/1.1 401 "),
                "proxy_token must be rejected on LLM shim with 401 (hdr={auth_hdr}), got: {resp}"
            );
        }

        // 2. shim_token MUST be rejected on HTTP ForwardProxy (407) for Basic and Bearer auth.
        let bad_basic = encode_base64_std(format!("bh:{shim_token}").as_bytes());
        let resp_basic = send_raw_http(
            proxy_addr,
            &format!(
                "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {bad_basic}\r\n\r\n"
            ),
        );
        assert!(
            resp_basic.starts_with("HTTP/1.1 407 "),
            "shim_token Basic must be rejected on HTTP proxy with 407, got: {resp_basic}"
        );
        let resp_bearer = send_raw_http(
            proxy_addr,
            &format!(
                "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Bearer {shim_token}\r\n\r\n"
            ),
        );
        assert!(
            resp_bearer.starts_with("HTTP/1.1 407 "),
            "shim_token Bearer must be rejected on HTTP proxy with 407, got: {resp_bearer}"
        );

        // 3. shim_token MUST be rejected on SOCKS5 ForwardProxy (RFC 1929 status != 0x00).
        let mut s5 = TcpStream::connect(proxy_addr).unwrap();
        s5.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s5.write_all(&[0x05, 0x01, 0x02]).unwrap();
        let mut mresp = [0u8; 2];
        s5.read_exact(&mut mresp).unwrap();
        assert_eq!(mresp, [0x05, 0x02]);
        let mut bad_auth = vec![0x01, 2, b'b', b'h', shim_token.len() as u8];
        bad_auth.extend_from_slice(shim_token.as_bytes());
        s5.write_all(&bad_auth).unwrap();
        let mut aresp = [0u8; 2];
        s5.read_exact(&mut aresp).unwrap();
        assert_eq!(aresp, [0x01, 0x01], "shim_token must fail SOCKS5 auth");
        drop(s5);

        // 4. Upstream 403 rejection with valid proxy_token increments proxy_tunnels_rejected.
        let good_basic = encode_base64_std(format!("bh:{proxy_token}").as_bytes());
        let resp_denied = send_raw_http(
            proxy_addr,
            &format!(
                "CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\nProxy-Authorization: Basic {good_basic}\r\n\r\n"
            ),
        );
        assert!(
            resp_denied.starts_with("HTTP/1.1 403 "),
            "expected 403 from upstream, got: {resp_denied}"
        );

        // 5. Valid proxy_token HTTP CONNECT tunnel counts TX (19B) and RX (27B) independently.
        let mut c = TcpStream::connect(proxy_addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            c,
            "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\nProxy-Authorization: Basic {good_basic}\r\n\r\n"
        )
        .unwrap();
        c.flush().unwrap();
        let (st, _, trailing) = read_http_head(&mut c).unwrap().unwrap();
        assert!(st.contains("200"), "expected 200, got: {st}");
        c.write_all(b"client-payload-19ch").unwrap();
        c.flush().unwrap();
        let mut rx_buf = trailing;
        while rx_buf.len() < 27 {
            let mut tmp = [0u8; 64];
            let n = c.read(&mut tmp).unwrap();
            assert!(n > 0);
            rx_buf.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&rx_buf[..27], b"upstream-response-27bytes!!");
        drop(c);

        ingress_thread.join().unwrap();
        wait_for_zero_active_conns(&shim);

        let metrics = shim.metrics();
        // 3 LLM auth rejects + 2 HTTP proxy auth rejects + 1 SOCKS5 auth reject = 6
        assert_eq!(metrics.auth_rejected, 6);
        // 2 HTTP proxy auth rejects + 1 SOCKS5 auth reject + 1 upstream 403 reject = 4
        assert_eq!(metrics.proxy_tunnels_rejected, 4);
        assert_eq!(metrics.proxy_tunnels_opened, 1);
        assert_eq!(metrics.proxy_bytes_tx, 19);
        assert_eq!(metrics.proxy_bytes_rx, 27);
    }

    #[test]
    fn berth_edge_409_recommended_cohort_extracted_and_subsequent_retries_fast_aborted() {
        let upstream_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_ln.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);

        let _up_thread = thread::spawn(move || {
            for stream in upstream_ln.incoming().take(2) {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let mut s = stream.unwrap();
                let _ = read_http_head(&mut s);
                let body = serde_json::json!({
                    "error": {
                        "code": "cage_rebind_required",
                        "message": "No healthy accounts remain in cohort SG/Asia/Singapore",
                        "recommended_cohort": {
                            "account_id": 24,
                            "landing_node_id": 2,
                            "cohort_timezone": "America/Los_Angeles",
                            "cohort_country_code": "US",
                            "cohort_locale": "en_US.UTF-8"
                        }
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 409 Conflict\r\nX-Berth-Action: cage_rebind_required\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        });

        let mut cfg = base_config(format!("http://{upstream_addr}"));
        cfg.cage_tz = "Asia/Singapore".into();
        cfg.abort_retries_on_rebind = true;
        let shim = CageShim::start(cfg).unwrap();
        let token = shim.shim_token().to_string();
        let host = format!("127.0.0.1:{}", shim.listen_addr().port());

        let req_raw = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let resp1 = send_raw_http(shim.listen_addr(), &req_raw);
        assert!(resp1.starts_with("HTTP/1.1 409 "), "resp1={resp1}");
        assert!(shim.has_rebind_signal());
        let sig = shim.metrics().last_rebind.expect("rebind signal captured");
        assert_eq!(sig.recommended_cohort_tz, "America/Los_Angeles");
        assert_eq!(sig.recommended_country_code, "US");
        assert_eq!(sig.recommended_locale, "en_US.UTF-8");
        assert_eq!(sig.recommended_account_id, Some(24));

        // Second request (SDK retry) MUST be fast-rejected locally with HTTP 400 without hitting upstream!
        let resp2 = send_raw_http(shim.listen_addr(), &req_raw);
        assert!(resp2.starts_with("HTTP/1.1 400 "), "resp2={resp2}");
        assert!(resp2.contains("cage_rebind_in_progress"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    }

    fn extract_http_body(raw_resp: &str) -> &str {
        raw_resp
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or("")
    }

    #[test]
    fn berth_status_endpoint_enforces_strict_auth_host_origin_method_and_exact_path() {
        let mut cfg = base_config("http://127.0.0.1:9".into());
        cfg.initial_account_id = Some(26);
        cfg.platform = "anthropic".into();
        let shim = CageShim::start(cfg).unwrap();
        let addr = shim.listen_addr();
        let port = addr.port();
        let token = shim.shim_token().to_string();

        // Missing auth -> 401
        let resp = send_raw_http(
            addr,
            &format!("GET /.berth/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(resp.starts_with("HTTP/1.1 401 "), "got: {resp}");

        // Wrong Bearer -> 401
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /.berth/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer wrong\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 401 "), "got: {resp}");

        // x-api-key alone (not Authorization: Bearer) -> 401
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /.berth/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nx-api-key: {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 401 "), "got: {resp}");

        // Non-loopback Host -> 403
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /.berth/status HTTP/1.1\r\nHost: evil.example:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 403 "), "got: {resp}");

        // Origin header -> 403
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /.berth/status HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: https://evil.example\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 403 "), "got: {resp}");

        // Query string bypass -> 404
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /.berth/status?bypass=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 404 "), "got: {resp}");

        // Non-GET method -> 405
        let resp = send_raw_http(
            addr,
            &format!(
                "POST /.berth/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 405 "), "got: {resp}");

        // Valid GET -> 200 OK with Cache-Control: no-store and zero secret leaks
        let resp = send_raw_http(
            addr,
            &format!(
                "GET /.berth/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        assert!(resp.starts_with("HTTP/1.1 200 "), "got: {resp}");
        assert!(resp.contains("Content-Type: application/json"));
        assert!(resp.contains("Cache-Control: no-store"));
        assert!(!resp.contains("bst_real_ed25519_secret_token_do_not_leak"));
        assert!(!resp.contains(&token));
        let status: BerthLeaseStatus = serde_json::from_str(extract_http_body(&resp)).unwrap();
        assert_eq!(status.account_id, Some(26));
        assert_eq!(status.platform, "anthropic");
        assert_eq!(
            status.fetched_at, 0,
            "fresh shim with no Central poll or header sniff must report fetched_at == 0"
        );
    }

    #[test]
    fn passive_header_sniffer_merges_with_central_and_resets_on_account_switch_or_lease_update() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let now = unix_timestamp_now();
        let reset_5h = now + 7_200;
        let reset_7d = now + 86_400;
        let reset_codex_7d = now + 100_000;

        let _up_thread = thread::spawn(move || {
            // Response 1: Claude 5h/7d/7d_oi headers for account 26
            {
                let (mut s, _) = upstream.accept().unwrap();
                let _ = read_http_head(&mut s);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     X-Berth-Account-ID: 26\r\n\
                     anthropic-ratelimit-unified-5h-utilization: 0.37\r\n\
                     anthropic-ratelimit-unified-5h-reset: {reset_5h}\r\n\
                     anthropic-ratelimit-unified-7d-utilization: 0.61\r\n\
                     anthropic-ratelimit-unified-7d-reset: {reset_7d}\r\n\
                     anthropic-ratelimit-unified-7d_oi-utilization: 0.14\r\n\
                     anthropic-ratelimit-unified-7d_oi-reset: {reset_7d}\r\n\
                     Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
                let _ = s.write_all(resp.as_bytes());
            }
            // Response 2: Dynamic account switch to account 42 with fresh Codex headers
            {
                let (mut s, _) = upstream.accept().unwrap();
                let _ = read_http_head(&mut s);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     X-Berth-Account-ID: 42\r\n\
                     X-Codex-Primary-Used-Percent: 18.5\r\n\
                     X-Codex-Primary-Reset-After-Seconds: 3600\r\n\
                     X-Codex-Primary-Window-Minutes: 300\r\n\
                     X-Codex-Secondary-Used-Percent: 52.0\r\n\
                     X-Codex-Secondary-Reset-At: {reset_codex_7d}\r\n\
                     X-Codex-Secondary-Window-Minutes: 10080\r\n\
                     Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let mut cfg = base_config(format!("http://{upstream_addr}"));
        cfg.initial_account_id = Some(26);
        cfg.platform = "anthropic".into();
        let shim = CageShim::start(cfg).unwrap();
        let addr = shim.listen_addr();
        let port = addr.port();
        let token = shim.shim_token().to_string();
        let status_handle = shim.status_handle();

        // Seed an older Central snapshot (fetched_at = 1000) with resets + antigravity_quota + older 5h=23%.
        let mut central_windows = BTreeMap::new();
        central_windows.insert(
            "five_hour".to_string(),
            BerthStatusWindow {
                used_percentage: Some(23.0),
                resets_at: Some(reset_5h - 200),
                window_minutes: Some(300),
            },
        );
        let mut agy_quota = BTreeMap::new();
        agy_quota.insert(
            "gemini-5h".to_string(),
            crate::berth::BerthAntigravityBucket {
                remaining_fraction: Some(0.82),
                reset_time: Some("2026-12-22T06:00:00Z".into()),
            },
        );
        status_handle.update_central_status(
            "lease_abc",
            BerthLeaseStatus {
                account_id: Some(26),
                platform: "anthropic".into(),
                account_type: "oauth".into(),
                auth_mode: String::new(),
                fetched_at: 1000,
                windows: central_windows,
                antigravity_quota: agy_quota,
                resets: Some(crate::berth::BerthStatusResets {
                    known: true,
                    available_count: Some(2),
                    next_title: Some("Weekly reset".into()),
                    next_expires_at: Some(now + 500_000),
                }),
            },
        );

        let gen0 = status_handle.account_change_generation();

        // Forward request 1 -> sniffs Claude headers (newer than Central fetched_at=1000) and forwards them untouched.
        let r1 = send_raw_http(
            addr,
            &format!(
                "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(r1.starts_with("HTTP/1.1 200 "));
        assert!(r1.contains("anthropic-ratelimit-unified-5h-utilization: 0.37"));
        assert_eq!(status_handle.account_change_generation(), gen0);

        let st1_raw = send_raw_http(
            addr,
            &format!(
                "GET /.berth/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        let st1: BerthLeaseStatus = serde_json::from_str(extract_http_body(&st1_raw)).unwrap();
        assert_eq!(st1.account_id, Some(26));
        // Fresher passive header (37.0) MUST win over older Central (23.0), while Central resets & antigravity_quota remain!
        assert_eq!(st1.windows["five_hour"].used_percentage, Some(37.0));
        assert_eq!(st1.windows["five_hour"].resets_at, Some(reset_5h));
        assert_eq!(st1.windows["seven_day"].used_percentage, Some(61.0));
        assert_eq!(st1.windows["seven_day_fable"].used_percentage, Some(14.0));
        assert_eq!(st1.resets.as_ref().unwrap().available_count, Some(2));
        assert_eq!(
            st1.antigravity_quota["gemini-5h"].remaining_fraction,
            Some(0.82)
        );

        // Forward request 2 -> X-Berth-Account-ID switches 26 -> 42! Must clear Central snapshot + old Claude windows and record new Codex headers!
        let r2 = send_raw_http(
            addr,
            &format!(
                "POST /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(r2.starts_with("HTTP/1.1 200 "));
        let gen1 = status_handle.account_change_generation();
        assert!(gen1 > gen0, "account switch must bump change generation");

        let st2_raw = send_raw_http(
            addr,
            &format!(
                "GET /.berth/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        );
        let st2: BerthLeaseStatus = serde_json::from_str(extract_http_body(&st2_raw)).unwrap();
        assert_eq!(st2.account_id, Some(42));
        assert!(
            st2.resets.is_none(),
            "old account Central resets must be cleared"
        );
        assert!(
            st2.antigravity_quota.is_empty(),
            "old account antigravity_quota must be cleared"
        );
        assert!(
            !st2.windows.contains_key("seven_day_fable"),
            "old account Claude windows must be cleared"
        );
        assert_eq!(st2.windows["five_hour"].used_percentage, Some(18.5));
        assert_eq!(st2.windows["five_hour"].window_minutes, Some(300));
        assert!(st2.windows["five_hour"].resets_at.is_some());
        assert_eq!(st2.windows["seven_day"].used_percentage, Some(52.0));
        assert_eq!(st2.windows["seven_day"].resets_at, Some(reset_codex_7d));

        // Stale Central update from pre-switch gen0 must be ignored!
        status_handle.update_central_status_for_gen(
            "lease_abc",
            gen0,
            BerthLeaseStatus {
                account_id: Some(26),
                fetched_at: 9_999_999_999,
                ..Default::default()
            },
        );
        assert_eq!(status_handle.snapshot_status().account_id, Some(42));

        // Explicit `update_lease` with a new account ID resets cache immediately and bumps generation again.
        shim.update_lease("lease_def".into(), "new_tok".into(), Some(99));
        assert!(status_handle.account_change_generation() > gen1);
        let st3 = status_handle.snapshot_status();
        assert_eq!(st3.account_id, Some(99));
        assert!(st3.windows.is_empty());
        assert!(st3.resets.is_none());
    }

    #[test]
    fn delayed_response_from_previous_account_cannot_revert_switch_or_pollute_windows() {
        let coord = LiveStatusCoordinator::new("lease_1".into(), Some(10), "anthropic".into());
        let (lease_a, gen_a, acct_a) = coord.snapshot_dispatch_context();
        assert_eq!(lease_a, "lease_1");
        assert_eq!(gen_a, 0);
        assert_eq!(acct_a, Some(10));

        let now = 2_000_000_000i64;
        let future_reset = (now + 7200).to_string();

        // Request 2 (also dispatched during gen_a) completes first and establishes account B (20).
        coord.sniff_response_headers(
            &[
                ("X-Berth-Account-ID".into(), "20".into()),
                (
                    "anthropic-ratelimit-unified-5h-utilization".into(),
                    "0.15".into(),
                ),
                (
                    "anthropic-ratelimit-unified-5h-reset".into(),
                    future_reset.clone(),
                ),
            ],
            now,
            &lease_a,
            gen_a,
            acct_a,
        );
        let (_, gen_b) = coord.snapshot_lease_and_gen();
        assert_eq!(gen_b, 1);
        assert_eq!(coord.merged_status(now).account_id, Some(20));
        assert_eq!(
            coord.merged_status(now).windows["five_hour"].used_percentage,
            Some(15.0)
        );

        // Delayed response from account A (10) WITH X-Berth-Account-ID: 10 must be ignored!
        coord.sniff_response_headers(
            &[
                ("X-Berth-Account-ID".into(), "10".into()),
                (
                    "anthropic-ratelimit-unified-5h-utilization".into(),
                    "0.99".into(),
                ),
                (
                    "anthropic-ratelimit-unified-5h-reset".into(),
                    future_reset.clone(),
                ),
                (
                    "anthropic-ratelimit-unified-7d-utilization".into(),
                    "0.88".into(),
                ),
                (
                    "anthropic-ratelimit-unified-7d-reset".into(),
                    future_reset.clone(),
                ),
            ],
            now + 5,
            &lease_a,
            gen_a,
            acct_a,
        );
        let after_delayed_a = coord.merged_status(now + 5);
        assert_eq!(after_delayed_a.account_id, Some(20), "must not revert to A");
        assert_eq!(
            after_delayed_a.windows["five_hour"].used_percentage,
            Some(15.0),
            "must not overwrite B's 5h window"
        );
        assert!(
            !after_delayed_a.windows.contains_key("seven_day"),
            "must not inject A's 7d window into B"
        );
        assert_eq!(coord.account_change_generation(), gen_b);

        // Delayed response WITHOUT X-Berth-Account-ID after generation advanced must also be ignored!
        coord.sniff_response_headers(
            &[
                (
                    "anthropic-ratelimit-unified-5h-utilization".into(),
                    "0.77".into(),
                ),
                (
                    "anthropic-ratelimit-unified-5h-reset".into(),
                    future_reset.clone(),
                ),
            ],
            now + 6,
            &lease_a,
            gen_a,
            acct_a,
        );
        assert_eq!(
            coord.merged_status(now + 6).windows["five_hour"].used_percentage,
            Some(15.0)
        );

        // Concurrent response matching current account B (20) even with older dispatch_gen IS accepted.
        coord.sniff_response_headers(
            &[
                ("X-Berth-Account-ID".into(), "20".into()),
                (
                    "anthropic-ratelimit-unified-5h-utilization".into(),
                    "0.22".into(),
                ),
                (
                    "anthropic-ratelimit-unified-5h-reset".into(),
                    future_reset.clone(),
                ),
            ],
            now + 7,
            &lease_a,
            gen_a,
            acct_a,
        );
        assert_eq!(
            coord.merged_status(now + 7).windows["five_hour"].used_percentage,
            Some(22.0)
        );
        assert_eq!(coord.account_change_generation(), gen_b);

        // Brand-new account C (30) differing from both dispatch A and current B IS allowed to switch.
        coord.sniff_response_headers(
            &[
                ("X-Berth-Account-ID".into(), "30".into()),
                (
                    "anthropic-ratelimit-unified-5h-utilization".into(),
                    "0.05".into(),
                ),
                (
                    "anthropic-ratelimit-unified-5h-reset".into(),
                    future_reset.clone(),
                ),
            ],
            now + 8,
            &lease_a,
            gen_a,
            acct_a,
        );
        let st_c = coord.merged_status(now + 8);
        assert_eq!(st_c.account_id, Some(30));
        assert_eq!(st_c.windows["five_hour"].used_percentage, Some(5.0));
        assert!(coord.account_change_generation() > gen_b);

        // Obsolete lease response is always ignored.
        coord.on_lease_updated("lease_2".into(), Some(40));
        coord.sniff_response_headers(
            &[
                ("X-Berth-Account-ID".into(), "50".into()),
                (
                    "anthropic-ratelimit-unified-5h-utilization".into(),
                    "0.91".into(),
                ),
                ("anthropic-ratelimit-unified-5h-reset".into(), future_reset),
            ],
            now + 9,
            "lease_1",
            gen_b,
            Some(20),
        );
        assert_eq!(coord.merged_status(now + 9).account_id, Some(40));
        assert!(coord.merged_status(now + 9).windows.is_empty());
    }

    #[test]
    fn account_switch_clears_account_type_and_auth_mode_and_accepts_empty_oauth_from_central() {
        let coord = LiveStatusCoordinator::new("lease_siwc".into(), Some(10), "anthropic".into());
        let now = 2_000_000_000i64;
        let (lease_id, gen0) = coord.snapshot_lease_and_gen();

        // Account 10 is SIWC.
        coord.update_central_status(
            &lease_id,
            Some(gen0),
            BerthLeaseStatus {
                account_id: Some(10),
                platform: "anthropic".into(),
                account_type: "oauth".into(),
                auth_mode: "siwc".into(),
                fetched_at: now,
                ..Default::default()
            },
            now,
        );
        let st0 = coord.merged_status(now);
        assert_eq!(st0.account_type, "oauth");
        assert_eq!(st0.auth_mode, "siwc");

        // Switch via passive header to account 20 -> account_type and auth_mode MUST clear immediately!
        coord.sniff_response_headers(
            &[("X-Berth-Account-ID".into(), "20".into())],
            now + 1,
            &lease_id,
            gen0,
            Some(10),
        );
        let st_switched = coord.merged_status(now + 1);
        assert_eq!(st_switched.account_id, Some(20));
        assert!(st_switched.account_type.is_empty());
        assert!(st_switched.auth_mode.is_empty());

        // Central reports account 20 as conventional OAuth (`auth_mode == ""`).
        let (lease_after, gen1) = coord.snapshot_lease_and_gen();
        assert_eq!(gen1, gen0 + 1);
        coord.update_central_status(
            &lease_after,
            Some(gen1),
            BerthLeaseStatus {
                account_id: Some(20),
                platform: "anthropic".into(),
                account_type: "oauth".into(),
                auth_mode: String::new(),
                fetched_at: now + 2,
                ..Default::default()
            },
            now + 2,
        );
        let st_oauth = coord.merged_status(now + 2);
        assert_eq!(st_oauth.account_type, "oauth");
        assert_eq!(st_oauth.auth_mode, "");

        // Even a direct Central transition on the same account from `"siwc"` -> `""` overwrites `auth_mode`.
        coord.update_central_status(
            &lease_after,
            Some(gen1),
            BerthLeaseStatus {
                account_id: Some(20),
                platform: "anthropic".into(),
                account_type: "oauth".into(),
                auth_mode: "siwc".into(),
                fetched_at: now + 3,
                ..Default::default()
            },
            now + 3,
        );
        assert_eq!(coord.merged_status(now + 3).auth_mode, "siwc");
        coord.update_central_status(
            &lease_after,
            Some(gen1),
            BerthLeaseStatus {
                account_id: Some(20),
                platform: "anthropic".into(),
                account_type: "oauth".into(),
                auth_mode: String::new(),
                fetched_at: now + 4,
                ..Default::default()
            },
            now + 4,
        );
        assert_eq!(coord.merged_status(now + 4).auth_mode, "");

        // `on_lease_updated` also clears `account_type` and `auth_mode`.
        coord.update_central_status(
            &lease_after,
            Some(gen1),
            BerthLeaseStatus {
                account_id: Some(20),
                platform: "anthropic".into(),
                account_type: "oauth".into(),
                auth_mode: "siwc".into(),
                fetched_at: now + 5,
                ..Default::default()
            },
            now + 5,
        );
        coord.on_lease_updated("lease_next".into(), Some(30));
        let st_rebound = coord.merged_status(now + 6);
        assert_eq!(st_rebound.account_id, Some(30));
        assert!(st_rebound.account_type.is_empty());
        assert!(st_rebound.auth_mode.is_empty());
    }

    #[test]
    fn merged_status_suppresses_expired_or_stale_passive_windows_and_prefers_newer_passive_over_partial_failure_central()
     {
        let coord = LiveStatusCoordinator::new("lease_exp".into(), Some(26), "anthropic".into());
        let base_t = 2_000_000_000i64;
        let (lease_id, gen0) = coord.snapshot_lease_and_gen();

        // 1. Sniff passive headers at t = base_t + 500:
        //    - five_hour resets at base_t + 1000 (will expire at base_t + 1000)
        //    - seven_day has NO reset timestamp (will be dropped after 1800s if omitted by Central)
        coord.sniff_response_headers(
            &[
                (
                    "anthropic-ratelimit-unified-5h-utilization".into(),
                    "0.65".into(),
                ),
                (
                    "anthropic-ratelimit-unified-5h-reset".into(),
                    (base_t + 1000).to_string(),
                ),
                (
                    "anthropic-ratelimit-unified-7d-utilization".into(),
                    "0.40".into(),
                ),
            ],
            base_t + 500,
            &lease_id,
            gen0,
            Some(26),
        );

        // 2. Partial-failure Central snapshot received at base_t + 600 whose `fetched_at` stayed
        //    at `stale_ts = base_t + 100`, carrying older 5h=20% and omitting 7d.
        let mut stale_central_windows = BTreeMap::new();
        stale_central_windows.insert(
            "five_hour".to_string(),
            BerthStatusWindow {
                used_percentage: Some(20.0),
                resets_at: Some(base_t + 1000),
                window_minutes: Some(300),
            },
        );
        coord.update_central_status(
            &lease_id,
            Some(gen0),
            BerthLeaseStatus {
                account_id: Some(26),
                platform: "anthropic".into(),
                account_type: "oauth".into(),
                auth_mode: String::new(),
                fetched_at: base_t + 100,
                windows: stale_central_windows,
                ..Default::default()
            },
            base_t + 600,
        );

        // At t = base_t + 700 (before reset and within 1800s):
        // Newer passive header (t=base_t+500 > stale Central fetched_at=base_t+100) MUST win!
        let st_live = coord.merged_status(base_t + 700);
        assert_eq!(st_live.windows["five_hour"].used_percentage, Some(65.0));
        assert_eq!(st_live.windows["seven_day"].used_percentage, Some(40.0));

        // At t = base_t + 1000 (5h passive window has reached resets_at):
        // Expired passive 5h MUST be suppressed (falling back to Central's window, not stale passive),
        // while 7d passive (500s old <= 1800s) still appears.
        let st_after_reset = coord.merged_status(base_t + 1000);
        assert_eq!(
            st_after_reset.windows["five_hour"].used_percentage,
            Some(20.0)
        );
        assert_eq!(
            st_after_reset.windows["seven_day"].used_percentage,
            Some(40.0)
        );

        // At t = base_t + 2301 (1801s after passive 7d hdr_ts=base_t+500, Central omits 7d):
        // Stale >30m passive 7d MUST be suppressed!
        let st_stale = coord.merged_status(base_t + 2301);
        assert!(
            !st_stale.windows.contains_key("seven_day"),
            "passive window older than 1800s omitted by Central must be suppressed"
        );
    }

    #[test]
    fn live_status_condvar_wakes_promptly_on_change_and_stop() {
        let coord = Arc::new(LiveStatusCoordinator::new(
            "lease_cv".into(),
            Some(1),
            "openai".into(),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let (_, gen0) = coord.snapshot_lease_and_gen();

        // 1. Account switch wakes waiter immediately.
        let coord_w1 = Arc::clone(&coord);
        let stop_w1 = Arc::clone(&stop);
        let t1 = thread::spawn(move || {
            coord_w1.wait_for_change_or_timeout(gen0, Duration::from_secs(5), &stop_w1)
        });
        thread::sleep(Duration::from_millis(25));
        coord.on_lease_updated("lease_cv".into(), Some(2));
        assert!(
            t1.join().unwrap(),
            "account switch must wake waiter with true"
        );

        // 2. Stop + notify_all_waiters wakes waiter immediately with false.
        let (_, gen1) = coord.snapshot_lease_and_gen();
        let coord_w2 = Arc::clone(&coord);
        let stop_w2 = Arc::clone(&stop);
        let t2 = thread::spawn(move || {
            coord_w2.wait_for_change_or_timeout(gen1, Duration::from_secs(5), &stop_w2)
        });
        thread::sleep(Duration::from_millis(25));
        stop.store(true, Ordering::Release);
        coord.notify_all_waiters();
        assert!(!t2.join().unwrap(), "stop must wake waiter with false");
    }

    #[test]
    fn cage_shim_http_delayed_response_from_account_a_cannot_revert_account_b() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let future_reset = unix_timestamp_now() + 7200;

        let (req1_in_tx, req1_in_rx) = std::sync::mpsc::channel::<()>();
        let (release_req1_tx, release_req1_rx) = std::sync::mpsc::channel::<()>();

        let up_thread = thread::spawn(move || {
            // Connection 1 (slow request for account A=10): hold until connection 2 completes.
            let (mut s1, _) = upstream.accept().unwrap();
            let _ = read_http_head(&mut s1);
            let _ = req1_in_tx.send(());

            // Connection 2 (fast request that switches upstream to account B=20): reply immediately!
            let (mut s2, _) = upstream.accept().unwrap();
            let _ = read_http_head(&mut s2);
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/json\r\n\
                 X-Berth-Account-ID: 20\r\n\
                 anthropic-ratelimit-unified-5h-utilization: 0.12\r\n\
                 anthropic-ratelimit-unified-5h-reset: {future_reset}\r\n\
                 Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            let _ = s2.write_all(resp2.as_bytes());
            drop(s2);

            // Wait until test verified B=20 is active, then release delayed response from A=10!
            let _ = release_req1_rx.recv();
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/json\r\n\
                 X-Berth-Account-ID: 10\r\n\
                 anthropic-ratelimit-unified-5h-utilization: 0.94\r\n\
                 anthropic-ratelimit-unified-5h-reset: {future_reset}\r\n\
                 anthropic-ratelimit-unified-7d-utilization: 0.88\r\n\
                 anthropic-ratelimit-unified-7d-reset: {future_reset}\r\n\
                 Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            let _ = s1.write_all(resp1.as_bytes());
        });

        let mut cfg = base_config(format!("http://{upstream_addr}"));
        cfg.initial_account_id = Some(10);
        cfg.platform = "anthropic".into();
        let shim = CageShim::start(cfg).unwrap();
        let addr = shim.listen_addr();
        let port = addr.port();
        let token = shim.shim_token().to_string();
        let status_handle = shim.status_handle();

        // Dispatch slow Request 1 while shim is on account A=10.
        let tok1 = token.clone();
        let t_req1 = thread::spawn(move || {
            send_raw_http(
                addr,
                &format!(
                    "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok1}\r\nContent-Length: 2\r\n\r\n{{}}"
                ),
            )
        });
        req1_in_rx.recv().unwrap();

        // Dispatch fast Request 2 which completes and switches shim to account B=20.
        let r2 = send_raw_http(
            addr,
            &format!(
                "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(r2.starts_with("HTTP/1.1 200 "));
        let st_b = status_handle.snapshot_status();
        assert_eq!(st_b.account_id, Some(20));
        assert_eq!(st_b.windows["five_hour"].used_percentage, Some(12.0));

        // Now release delayed Request 1 (carrying account A=10 and 94% / 88% windows).
        let _ = release_req1_tx.send(());
        let r1 = t_req1.join().unwrap();
        assert!(r1.starts_with("HTTP/1.1 200 "));
        up_thread.join().unwrap();

        let st_after = status_handle.snapshot_status();
        assert_eq!(
            st_after.account_id,
            Some(20),
            "delayed A response must NOT revert B"
        );
        assert_eq!(
            st_after.windows["five_hour"].used_percentage,
            Some(12.0),
            "delayed A response must NOT overwrite B's 5h window"
        );
        assert!(
            !st_after.windows.contains_key("seven_day"),
            "delayed A response must NOT inject A's 7d window into B"
        );
    }

    #[test]
    fn early_http_503_before_draining_large_request_body_is_forwarded_not_masked_as_502() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let up_thread = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let _ = read_http_head(&mut s).unwrap();
            // Reject immediately without draining the 1 MiB request body and close TCP.
            let body = r#"{"error":{"code":"revocation_snapshot_stale","message":"edge revocation snapshot expired"}}"#;
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).unwrap();
            s.flush().unwrap();
            drop(s);
        });

        let shim = CageShim::start(base_config(format!("http://{upstream_addr}"))).unwrap();
        let large_body = "x".repeat(1024 * 1024);
        let req = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{}",
            shim.listen_addr().port(),
            shim.shim_token(),
            large_body.len(),
            large_body
        );
        let resp = send_raw_http(shim.listen_addr(), &req);
        up_thread.join().unwrap();

        assert!(
            resp.starts_with("HTTP/1.1 503 "),
            "expected recovered 503 instead of 502 Broken pipe, got: {resp}"
        );
        assert!(resp.contains("revocation_snapshot_stale"), "got: {resp}");
    }

    #[test]
    fn early_http_409_rebind_before_draining_large_request_body_signals_rebind() {
        let dir = TempDir::new().unwrap();
        let rebind_path = dir.path().join("rebind-early.json");
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let up_thread = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let _ = read_http_head(&mut s).unwrap();
            let body = serde_json::json!({
                "error": {
                    "code": "cage_rebind_required",
                    "message": "switch cohort",
                    "recommended_cohort": {
                        "account_id": 30,
                        "cohort_timezone": "America/Chicago",
                        "cohort_country_code": "US",
                        "cohort_locale": "en_US.UTF-8"
                    }
                }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 409 Conflict\r\nX-Berth-Action: cage_rebind_required\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).unwrap();
            s.flush().unwrap();
            drop(s);
        });

        let mut cfg = base_config(format!("http://{upstream_addr}"));
        cfg.rebind_file = Some(rebind_path.clone());
        let shim = CageShim::start(cfg).unwrap();
        let large_body = "y".repeat(1024 * 1024);
        let req = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{}",
            shim.listen_addr().port(),
            shim.shim_token(),
            large_body.len(),
            large_body
        );
        let resp = send_raw_http(shim.listen_addr(), &req);
        up_thread.join().unwrap();

        assert!(
            resp.starts_with("HTTP/1.1 409 "),
            "expected recovered 409 instead of 502 Broken pipe, got: {resp}"
        );
        assert!(shim.has_rebind_signal());
        let sig: RebindSignal =
            serde_json::from_str(&fs::read_to_string(&rebind_path).unwrap()).unwrap();
        assert_eq!(sig.recommended_account_id, Some(30));
        assert_eq!(sig.recommended_cohort_tz, "America/Chicago");
    }

    #[test]
    fn hard_close_without_http_response_still_returns_502_upstream_write_failed() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();

        let up_thread = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let _ = read_http_head(&mut s).unwrap();
            // Drop without sending any HTTP response bytes.
            drop(s);
        });

        let shim = CageShim::start(base_config(format!("http://{upstream_addr}"))).unwrap();
        let large_body = "z".repeat(1024 * 1024);
        let req = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{}",
            shim.listen_addr().port(),
            shim.shim_token(),
            large_body.len(),
            large_body
        );
        let resp = send_raw_http(shim.listen_addr(), &req);
        up_thread.join().unwrap();

        assert!(resp.starts_with("HTTP/1.1 502 "), "got: {resp}");
        assert!(
            resp.contains("upstream_write_failed") || resp.contains("upstream_invalid_response"),
            "got: {resp}"
        );
    }

    struct MockEarlyCloseTransport {
        fail_on_flush: bool,
        write_err_kind: io::ErrorKind,
        normal_read_returns_err: bool,
        response_bytes: Vec<u8>,
        read_pos: usize,
        reset_after_eof: bool,
        write_calls: usize,
        early_read_calls: usize,
    }

    impl Read for MockEarlyCloseTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.normal_read_returns_err {
                return Err(io::Error::new(
                    self.write_err_kind,
                    "simulated rustls complete_prior_io write retry error",
                ));
            }
            self.read_after_write_error(buf, None)
        }
    }

    impl Write for MockEarlyCloseTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.write_calls += 1;
            if !self.fail_on_flush {
                return Err(io::Error::new(
                    self.write_err_kind,
                    "deterministic write failure",
                ));
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_on_flush {
                return Err(io::Error::new(
                    self.write_err_kind,
                    "deterministic flush failure",
                ));
            }
            Ok(())
        }
    }

    impl UpstreamHttpTransport for MockEarlyCloseTransport {
        fn read_after_write_error(
            &mut self,
            buf: &mut [u8],
            deadline: Option<std::time::Instant>,
        ) -> io::Result<usize> {
            self.early_read_calls += 1;
            if let Some(dl) = deadline
                && dl
                    .saturating_duration_since(std::time::Instant::now())
                    .is_zero()
            {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded"));
            }
            if self.read_pos >= self.response_bytes.len() {
                if self.reset_after_eof {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "peer RST after response",
                    ));
                }
                return Ok(0);
            }
            let n = (self.response_bytes.len() - self.read_pos).min(buf.len());
            buf[..n].copy_from_slice(&self.response_bytes[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            Ok(n)
        }

        fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn deterministic_write_and_flush_failures_recover_via_early_read_skipping_100_and_tls_prior_io()
    {
        // 1. Write fails with BrokenPipe AND normal Read::read simulates rustls complete_prior_io()
        //    re-throwing BrokenPipe; interim 100 Continue precedes the real close-delimited 409!
        let raw_409 = concat!(
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/1.1 409 Conflict\r\n",
            "X-Berth-Action: cage_rebind_required\r\n",
            "Connection: close\r\n\r\n",
            "{\"error\":{\"code\":\"cage_rebind_required\",\"recommended_cohort\":{\"account_id\":30,\"cohort_timezone\":\"America/Chicago\",\"cohort_country_code\":\"US\",\"cohort_locale\":\"en_US.UTF-8\"}}}"
        );
        let mut mock = MockEarlyCloseTransport {
            fail_on_flush: false,
            write_err_kind: io::ErrorKind::BrokenPipe,
            normal_read_returns_err: true,
            response_bytes: raw_409.as_bytes().to_vec(),
            read_pos: 0,
            reset_after_eof: true,
            write_calls: 0,
            early_read_calls: 0,
        };
        let (head_opt, early) = write_request_and_read_http_head(
            &mut mock,
            b"POST /v1/messages HTTP/1.1\r\nContent-Length: 999999\r\n\r\nbody",
            Duration::from_secs(10),
        )
        .expect("must recover 409 via read_after_write_error even when normal Read fails");
        assert!(early);
        assert!(mock.early_read_calls > 0);
        let (status_line, headers, trailing) = head_opt.unwrap();
        assert_eq!(parse_http_status_code(&status_line).unwrap(), 409);

        // Close-delimited 409 body followed by peer RST must preserve full body instead of failing!
        let mut reader = EarlyCloseReader(&mut mock);
        let body = read_bounded_response_body(
            &mut reader,
            &headers,
            trailing,
            MAX_REBIND_BODY_BYTES,
            true,
        )
        .expect("close-delimited 409 must survive peer RST after body");
        let sig = extract_rebind_signal(&headers, &body, "Asia/Singapore")
            .expect("must extract rebind signal from recovered close-delimited 409");
        assert_eq!(sig.recommended_account_id, Some(30));

        // 2. Flush fails with ConnectionReset on CONNECT -> recovers real 503 status!
        let mut mock_connect = MockEarlyCloseTransport {
            fail_on_flush: true,
            write_err_kind: io::ErrorKind::ConnectionReset,
            normal_read_returns_err: true,
            response_bytes: b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
            read_pos: 0,
            reset_after_eof: false,
            write_calls: 0,
            early_read_calls: 0,
        };
        let (head_opt2, early2) = write_request_and_read_http_head(
            &mut mock_connect,
            b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n",
            Duration::from_secs(10),
        )
        .expect("must recover CONNECT 503 on flush reset");
        assert!(early2);
        let (sl2, _, _) = head_opt2.unwrap();
        assert_eq!(parse_http_status_code(&sl2).unwrap(), 503);

        // 3. Genuine drop with 0 response bytes MUST return Err((true, BrokenPipe)) -> 502!
        let mut mock_drop = MockEarlyCloseTransport {
            fail_on_flush: false,
            write_err_kind: io::ErrorKind::BrokenPipe,
            normal_read_returns_err: true,
            response_bytes: Vec::new(),
            read_pos: 0,
            reset_after_eof: true,
            write_calls: 0,
            early_read_calls: 0,
        };
        let err = write_request_and_read_http_head(
            &mut mock_drop,
            b"POST /v1/messages HTTP/1.1\r\n\r\n",
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(err.0);
        assert_eq!(err.1.kind(), io::ErrorKind::BrokenPipe);

        // 4. Oversized Content-Length and truncated chunked 409 MUST error (triggering 502, never partial rebind!).
        let oversized_headers = vec![(
            "Content-Length".into(),
            (MAX_REBIND_BODY_BYTES + 1).to_string(),
        )];
        let mut empty_src = io::Cursor::new(Vec::<u8>::new());
        assert!(
            read_bounded_response_body(
                &mut empty_src,
                &oversized_headers,
                b"{}".to_vec(),
                MAX_REBIND_BODY_BYTES,
                true,
            )
            .is_err(),
            "oversized Content-Length 409 must be rejected instead of silently truncated"
        );

        let overflowing_headers = vec![(
            "Content-Length".into(),
            "99999999999999999999999999999".into(),
        )];
        let mut empty_src2 = io::Cursor::new(Vec::<u8>::new());
        assert!(
            read_bounded_response_body(
                &mut empty_src2,
                &overflowing_headers,
                b"{}".to_vec(),
                MAX_REBIND_BODY_BYTES,
                true,
            )
            .is_err(),
            "overflowing Content-Length 409 must be rejected instead of treated as close-delimited"
        );

        let chunked_headers = vec![("Transfer-Encoding".into(), "chunked".into())];
        let mut trunc_chunk = io::Cursor::new(b"4\r\n{\"a\"\r\n".to_vec());
        assert!(
            read_bounded_response_body(
                &mut trunc_chunk,
                &chunked_headers,
                Vec::new(),
                MAX_REBIND_BODY_BYTES,
                true,
            )
            .is_err(),
            "chunked 409 missing terminal 0-chunk must be rejected"
        );
    }

    #[test]
    fn cage_shim_fails_over_on_pre_forward_503_and_connect_refused_without_touching_provider_503() {
        // 1. Healthy replacement Ingress B
        let ing_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let ing_b_addr = ing_b.local_addr().unwrap();
        let ing_b_url = format!("http://{ing_b_addr}");
        let b_thread = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = ing_b.accept().unwrap();
                let (_line, headers, _trailing) = read_http_head(&mut s).unwrap().unwrap();
                let auth = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let body = format!(r#"{{"ingress":"B","auth":"{auth}"}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s.write_all(resp.as_bytes()).unwrap();
                s.flush().unwrap();
            }
        });

        // 2. Stale Ingress A returning pre-forward 503 revocation_snapshot_stale, then genuine provider 503
        let ing_a = TcpListener::bind("127.0.0.1:0").unwrap();
        let ing_a_addr = ing_a.local_addr().unwrap();
        let ing_a_url = format!("http://{ing_a_addr}");
        let a_thread = thread::spawn(move || {
            // Req 1: pre-forward ingress stale rejection
            let (mut s1, _) = ing_a.accept().unwrap();
            let _ = read_http_head(&mut s1).unwrap();
            let b1 = r#"{"error":{"code":"revocation_snapshot_stale"}}"#;
            let r1 = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b1.len(),
                b1
            );
            s1.write_all(r1.as_bytes()).unwrap();
            s1.flush().unwrap();
            drop(s1);

            // Req 2 (for provider 503 test): genuine Anthropic overloaded_error 503 -> must NOT failover
            let (mut s2, _) = ing_a.accept().unwrap();
            let _ = read_http_head(&mut s2).unwrap();
            let b2 = r#"{"error":{"type":"overloaded_error","message":"Overloaded"}}"#;
            let r2 = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                b2.len(),
                b2
            );
            s2.write_all(r2.as_bytes()).unwrap();
            s2.flush().unwrap();
        });

        let mut shim = CageShim::start(base_config(ing_a_url.clone())).unwrap();
        shim.set_ingress_node_id(Some(2));
        let updater = shim.lease_token_updater();
        let updater_cb = updater.clone();
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let hook_calls_bg = Arc::clone(&hook_calls);
        let ing_b_url_bg = ing_b_url.clone();
        updater.set_ingress_failover_hook(Arc::new(move |failed_id, wait| {
            assert_eq!(failed_id, Some(2));
            assert!(wait);
            hook_calls_bg.fetch_add(1, Ordering::SeqCst);
            updater_cb
                .update_lease_and_ingress(
                    "lease-1".into(),
                    "tok-ingress-b".into(),
                    Some(26),
                    Some((&ing_b_url_bg, Some(1))),
                )
                .unwrap()
        }));

        let port = shim.listen_addr().port();
        let token = shim.shim_token().to_string();

        // Case 1: Ingress A returns 503 revocation_snapshot_stale -> CageShim switches to B and returns 200 OK!
        let resp = send_raw_http(
            shim.listen_addr(),
            &format!(
                "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(
            resp.starts_with("HTTP/1.1 200 "),
            "expected 200 after failover, got: {resp}"
        );
        assert!(
            resp.contains(r#""ingress":"B""#),
            "must route to ingress B: {resp}"
        );
        assert!(
            resp.contains("Bearer tok-ingress-b"),
            "must atomically pair ingress B with its refreshed token: {resp}"
        );
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
        assert_eq!(shim.current_ingress_url(), ing_b_url);

        // Case 2: Dead/refused TCP port triggers connect failover to Ingress B transparently!
        let dead_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let updater2 = shim.lease_token_updater();
        updater2
            .update_lease_and_ingress(
                "lease-1".into(),
                "tok-dead".into(),
                Some(26),
                Some((&format!("http://{dead_addr}"), Some(2))),
            )
            .unwrap();
        let resp2 = send_raw_http(
            shim.listen_addr(),
            &format!(
                "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(
            resp2.starts_with("HTTP/1.1 200 "),
            "expected 200 after dead-port failover: {resp2}"
        );
        assert!(
            resp2.contains("Bearer tok-ingress-b"),
            "must use refreshed token: {resp2}"
        );
        assert_eq!(hook_calls.load(Ordering::SeqCst), 2);

        // Case 3: Genuine provider 503 overloaded_error MUST pass through verbatim without calling failover hook!
        updater2
            .update_lease_and_ingress(
                "lease-1".into(),
                "tok-a".into(),
                Some(26),
                Some((&ing_a_url, Some(2))),
            )
            .unwrap();
        let resp3 = send_raw_http(
            shim.listen_addr(),
            &format!(
                "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(
            resp3.starts_with("HTTP/1.1 503 "),
            "provider 503 must pass through: {resp3}"
        );
        assert!(
            resp3.contains("overloaded_error"),
            "provider 503 body must be intact: {resp3}"
        );
        assert_eq!(
            hook_calls.load(Ordering::SeqCst),
            2,
            "provider 503 must NOT trigger ingress failover"
        );

        shim.shutdown();
        a_thread.join().unwrap();
        b_thread.join().unwrap();
    }

    #[test]
    fn cage_shim_handles_chunked_502_brt2_ws_503_failover_and_oversized_502_passthrough() {
        // Healthy Ingress B handles 3 failed-over requests:
        // 1) chunked 502 "tunnel dispatch failed"
        // 2) chunked 502 "brt2 hub handoff execute failed"
        // 3) WS upgrade 503 "revocation_snapshot_stale" -> 101 Switching Protocols
        let ing_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let ing_b_addr = ing_b.local_addr().unwrap();
        let ing_b_url = format!("http://{ing_b_addr}");
        let b_thread = thread::spawn(move || {
            for i in 0..3 {
                let (mut stream, _) = ing_b.accept().unwrap();
                let _ = read_http_head(&mut stream).unwrap();
                if i < 2 {
                    let body = format!(r#"{{"ok":true,"via":"B","case":{i}}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                    stream.flush().unwrap();
                } else {
                    let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n";
                    stream.write_all(resp.as_bytes()).unwrap();
                    stream.flush().unwrap();
                    drop(stream);
                }
            }
        });

        let oversized_payload = "X".repeat(MAX_INGRESS_503_BODY_BYTES + 4096);
        let oversized_expected_len = oversized_payload.len();
        let ing_a = TcpListener::bind("127.0.0.1:0").unwrap();
        let ing_a_addr = ing_a.local_addr().unwrap();
        let ing_a_url = format!("http://{ing_a_addr}");
        let a_thread = thread::spawn(move || {
            // Case 1: chunked 502 "tunnel dispatch failed" (no Content-Length)
            let (mut s1, _) = ing_a.accept().unwrap();
            let _ = read_http_head(&mut s1).unwrap();
            let b1 = b"tunnel dispatch failed";
            let r1 = format!(
                "HTTP/1.1 502 Bad Gateway\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                b1.len(),
                std::str::from_utf8(b1).unwrap()
            );
            s1.write_all(r1.as_bytes()).unwrap();
            s1.flush().unwrap();
            drop(s1);

            // Case 2: chunked 502 "brt2 hub handoff execute failed" (no Content-Length)
            let (mut s2, _) = ing_a.accept().unwrap();
            let _ = read_http_head(&mut s2).unwrap();
            let b2 = b"brt2 hub handoff execute failed";
            let r2 = format!(
                "HTTP/1.1 502 Bad Gateway\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                b2.len(),
                std::str::from_utf8(b2).unwrap()
            );
            s2.write_all(r2.as_bytes()).unwrap();
            s2.flush().unwrap();
            drop(s2);

            // Case 3: WebSocket upgrade pre-forward chunked 503 revocation_snapshot_stale
            let (mut s3, _) = ing_a.accept().unwrap();
            let _ = read_http_head(&mut s3).unwrap();
            let b3 = br#"{"code":"revocation_snapshot_stale"}"#;
            let r3 = format!(
                "HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                b3.len(),
                std::str::from_utf8(b3).unwrap()
            );
            s3.write_all(r3.as_bytes()).unwrap();
            s3.flush().unwrap();
            drop(s3);

            // Case 4: Oversized (>64 KiB) chunked provider 502 -> must stream verbatim without failover
            let (mut s4, _) = ing_a.accept().unwrap();
            let _ = read_http_head(&mut s4).unwrap();
            let r4 = format!(
                "HTTP/1.1 502 Bad Gateway\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                oversized_payload.len(),
                oversized_payload
            );
            s4.write_all(r4.as_bytes()).unwrap();
            s4.flush().unwrap();
        });

        let mut shim = CageShim::start(base_config(ing_a_url.clone())).unwrap();
        shim.set_ingress_node_id(Some(2));
        let updater = shim.lease_token_updater();
        let updater_cb = updater.clone();
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let hook_calls_bg = Arc::clone(&hook_calls);
        let ing_b_url_bg = ing_b_url.clone();
        updater.set_ingress_failover_hook(Arc::new(move |_failed_id, wait| {
            assert!(wait);
            hook_calls_bg.fetch_add(1, Ordering::SeqCst);
            updater_cb
                .update_lease_and_ingress(
                    "lease-1".into(),
                    "tok-ingress-b".into(),
                    Some(26),
                    Some((&ing_b_url_bg, Some(1))),
                )
                .unwrap()
        }));

        let port = shim.listen_addr().port();
        let token = shim.shim_token().to_string();

        // Case 1: chunked 502 "tunnel dispatch failed"
        let resp1 = send_raw_http(
            shim.listen_addr(),
            &format!(
                "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(resp1.starts_with("HTTP/1.1 200 "), "case 1: {resp1}");
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);

        // Case 2: chunked 502 "brt2 hub handoff execute failed"
        updater
            .update_lease_and_ingress(
                "lease-1".into(),
                "tok-a".into(),
                Some(26),
                Some((&ing_a_url, Some(2))),
            )
            .unwrap();
        let resp2 = send_raw_http(
            shim.listen_addr(),
            &format!(
                "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(resp2.starts_with("HTTP/1.1 200 "), "case 2: {resp2}");
        assert_eq!(hook_calls.load(Ordering::SeqCst), 2);

        // Case 3: WebSocket upgrade pre-forward chunked 503
        updater
            .update_lease_and_ingress(
                "lease-1".into(),
                "tok-a".into(),
                Some(26),
                Some((&ing_a_url, Some(2))),
            )
            .unwrap();
        let resp3 = send_raw_http(
            shim.listen_addr(),
            &format!(
                "GET /v1/responses HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ),
        );
        assert!(
            resp3.starts_with("HTTP/1.1 101 "),
            "case 3 WS failover: {resp3}"
        );
        assert_eq!(hook_calls.load(Ordering::SeqCst), 3);

        // Case 4: Oversized chunked provider 502 streams verbatim with ZERO truncation and ZERO failover
        updater
            .update_lease_and_ingress(
                "lease-1".into(),
                "tok-a".into(),
                Some(26),
                Some((&ing_a_url, Some(2))),
            )
            .unwrap();
        let resp4 = send_raw_http(
            shim.listen_addr(),
            &format!(
                "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(
            resp4.starts_with("HTTP/1.1 502 "),
            "case 4: {}",
            &resp4[..resp4.len().min(120)]
        );
        assert_eq!(
            resp4.matches('X').count(),
            oversized_expected_len,
            "oversized chunked 502 must stream every byte without truncation"
        );
        assert_eq!(
            hook_calls.load(Ordering::SeqCst),
            3,
            "oversized provider 502 must NOT trigger failover"
        );

        shim.shutdown();
        a_thread.join().unwrap();
        b_thread.join().unwrap();
    }

    #[tokio::test]
    async fn p1_01_p1_03_unknown_initial_status_and_revision_notify_on_updates() {
        let coord = Arc::new(LiveStatusCoordinator::new(
            "lease-rev".into(),
            Some(42),
            "anthropic".into(),
        ));
        let now = 2_000_000_000i64;

        // P1-01: Empty initial snapshot MUST NOT fabricate `fetched_at = now`!
        let initial = coord.merged_status(now);
        assert_eq!(
            initial.fetched_at, 0,
            "unknown initial status must keep fetched_at == 0"
        );
        assert_eq!(coord.status_revision(), 0);

        // P1-03: Passive rate-limit header sniff increments revision and wakes waiters immediately.
        let rev0 = coord.status_revision();
        let waiter_coord = Arc::clone(&coord);
        let waiter = tokio::spawn(async move {
            waiter_coord.wait_for_status_update(rev0).await;
            waiter_coord.status_revision()
        });
        tokio::task::yield_now().await;

        let (lease, gen_now, acct) = coord.snapshot_dispatch_context();
        coord.sniff_response_headers(
            &[
                (
                    "anthropic-ratelimit-unified-5h-utilization".into(),
                    "0.25".into(),
                ),
                (
                    "anthropic-ratelimit-unified-5h-reset".into(),
                    (now + 3600).to_string(),
                ),
            ],
            now,
            &lease,
            gen_now,
            acct,
        );

        let rev1 = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("status revision waiter should wake immediately")
            .unwrap();
        assert!(rev1 > rev0);
        let after_sniff = coord.merged_status(now + 10);
        assert_eq!(after_sniff.fetched_at, now);

        // Central status update also increments revision cleanly.
        let central = BerthLeaseStatus {
            account_id: Some(42),
            platform: "anthropic".into(),
            account_type: "oauth".into(),
            auth_mode: "oauth".into(),
            fetched_at: now + 5,
            ..Default::default()
        };
        coord.update_central_status("lease-rev", Some(gen_now), central, now + 5);
        assert!(coord.status_revision() > rev1);
    }

    #[test]
    fn r4_p1_10_tls_tunnel_terminates_bounded_on_stalled_upstream_before_client_eof() {
        struct EofClient {
            read_called: Arc<AtomicBool>,
        }
        impl Read for EofClient {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                self.read_called.store(true, Ordering::SeqCst);
                Ok(0)
            }
        }
        impl Write for EofClient {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl super::TunnelIo for EofClient {}

        struct StalledUpstream;
        impl Read for StalledUpstream {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
        }
        impl Write for StalledUpstream {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
        }
        impl super::TunnelIo for StalledUpstream {}

        let tls_cfg = crate::berth::build_tls_client_config().unwrap();
        let sni = rustls_pki_types::ServerName::try_from("example.com").unwrap();
        let conn = rustls::ClientConnection::new(tls_cfg, sni).unwrap();
        assert!(conn.wants_write());

        let client_read_called = Arc::new(AtomicBool::new(false));
        let client = EofClient {
            read_called: Arc::clone(&client_read_called),
        };
        let shutdown = AtomicBool::new(false);
        let started = Instant::now();
        let res = super::run_tls_tunnel_loop(
            client,
            conn,
            StalledUpstream,
            &shutdown,
            None,
            None,
            Duration::from_millis(80),
        );

        let err = res.expect_err("stalled outbound TLS tunnel must terminate with TimedOut");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            !client_read_called.load(Ordering::SeqCst),
            "client EOF must stay gated behind tls_conn.wants_write(), proving write_stall_cap fired independently"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stalled TLS tunnel took too long to terminate: {:?}",
            started.elapsed()
        );
    }
}
