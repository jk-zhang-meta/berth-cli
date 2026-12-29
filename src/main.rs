#![forbid(unsafe_code)]

//! berth (`bh`) — Berth CLI & Cross-Agent Session Manager.
//!
//! CLI entry point: parses arguments, dispatches subcommands, renders output.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chrono::{Local, Utc};
use clap::Parser;
use colored::Colorize;
use rayon::prelude::*;
use rich_rust::prelude::{Cell, Column, Console, JustifyMethod, Row, Style, Table};
use tracing_subscriber::EnvFilter;

use berth::budget::ContextBudget;
use berth::discovery::ProviderRegistry;
use berth::environment_runtime::{self, CommandClassification, RuntimeProfile};
use berth::ir::Fidelity;
use berth::launch::{LaunchSpec, SessionTargeting};
use berth::listing_cache::{LoadedRows, Stamp};
use berth::pipeline::{ConversionPipeline, ConversionResult, ConvertOptions};
use berth::providers::{Provider, SessionListing, read_dir_reporting, walk_entry_reporting};
use berth::responses::{
    self, ErrorEnvelope, InfoResponse, ListEnvelope, ListItem, ProviderInfo, ResumeSuccess,
    SkippedSession,
};
use berth::vm::VmBackend as _;

/// Maximum characters per turn snippet in `info --peek` output.
const PEEK_SNIPPET_MAX_CHARS: usize = 200;

/// Berth CLI (`berth` / `bh`) — Cage-isolated AI coding-agent launcher & session manager.
#[derive(Parser, Debug)]
#[command(
    name = "berth",
    version = long_version(),
    about,
    long_about = None,
)]
struct Cli {
    /// Show detailed conversion progress.
    #[arg(long, global = true)]
    verbose: bool,

    /// Show everything including per-message parsing details.
    #[arg(long, global = true)]
    trace: bool,

    /// Output as JSON for machine consumption.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Subcommand, Debug)]
enum RuntimeCommand {
    /// Persist the runtime later launches, list, save, and restore use.
    Use { name: String },
    /// Show the selected runtime.
    Show,
    /// List configured runtimes.
    List,
    /// Stop using a named runtime.
    Clear,
    /// Create or replace a named runtime.
    Add {
        name: String,
        #[arg(long)]
        provider: String,
        #[arg(long)]
        home: PathBuf,
        /// `http://127.0.0.1:port` (local Clash), `pool`, `none`, or `auto`.
        #[arg(long)]
        proxy: Option<String>,
    },
}

#[derive(clap::Subcommand, Debug)]
enum KeyCommand {
    /// List account API keys (with platform/group) and local pinned overrides.
    List,
    /// Pin a local Berth API key for a specific agent/platform (or `default`).
    Set {
        /// Target (`codex`|`claude`|`agy`|`grok`|`openai`|`anthropic`|`antigravity`|`gemini`|`xai`|`default`).
        target: String,
        /// Berth API key (`sk-...`).
        key: String,
    },
    /// Remove a local pinned API key override (`codex`|`claude`|`agy`|`grok`|`default`).
    Unset {
        /// Target to unset.
        target: String,
    },
}

#[derive(clap::Subcommand, Debug)]
enum BerthCommand {
    /// Configure Berth Central gateway and defaults.
    Init {
        /// Berth Central base URL (e.g. https://berth.itachi.fans).
        #[arg(long)]
        url: String,
        /// Berth API key (Bearer token).
        #[arg(long)]
        key: String,
        /// Optional BHE1 management entry addresses (HOST:PORT). Repeatable.
        #[arg(long = "mgmt-entry")]
        mgmt_entry: Vec<String>,
        /// Logical zone preference (auto|cn_mainland|overseas|home_direct).
        #[arg(long, default_value = "auto")]
        zone: String,
        /// Allow plaintext http:// central URL for local tests only.
        #[arg(long)]
        allow_insecure_http_for_tests: bool,
    },
    /// Show redacted Berth config and host Micro-VM capabilities.
    Status,
    /// Remove the saved Berth configuration.
    Clear,
    /// Acquire a Berth Cage Session Lease for a stock CLI.
    Lease {
        /// Target stock CLI (codex|claude|agy|grok).
        #[arg(long)]
        agent: String,
        /// Override Berth API key (`sk-...`) or account key name/ID for this lease.
        #[arg(long)]
        key: Option<String>,
        /// Optional comma-separated account preference queue.
        #[arg(long)]
        account: Option<String>,
        /// Optional work session ID.
        #[arg(long)]
        session_id: Option<String>,
        /// Logical zone preference override (auto|cn_mainland|overseas|home_direct).
        #[arg(long)]
        zone: Option<String>,
        /// Output format (json|shell).
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Run the authenticated loopback HTTP/SSE/WS Cage Shim.
    ///
    /// Reads the Berth Ed25519 lease token from stdin or BERTH_LEASE_TOKEN
    /// so it never appears in process argv (`ps aux`).
    Shim {
        #[arg(long)]
        ingress_url: String,
        #[arg(long)]
        lease_id: String,
        #[arg(long)]
        work_session_id: String,
        #[arg(long)]
        cage_tz: String,
        #[arg(long)]
        cage_country: String,
        #[arg(long)]
        cage_strict: bool,
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: String,
        #[arg(long)]
        rebind_file: Option<PathBuf>,
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },
    /// Acquire a Berth lease, start an in-process Cage Shim, and launch a stock CLI inside Micro-VM.
    Launch {
        /// Target stock CLI (codex|claude|agy|grok).
        #[arg(long)]
        agent: String,
        /// Override Berth API key (`sk-...`) or account key name/ID for this launch.
        #[arg(long)]
        key: Option<String>,
        /// Optional comma-separated account preference queue.
        #[arg(long)]
        account: Option<String>,
        /// Allow agent to access loopback services on localhost.
        #[arg(long)]
        allow_localhost: bool,
        /// Activate specific pre-registered MeshHarbor peers for this session (comma-separated).
        #[arg(long = "allow-mh", value_delimiter = ',')]
        allow_mh: Vec<String>,
        /// Override Typed Tool Broker mode (`off`|`strict-read-only`|`fleet-dev`).
        #[arg(long = "tools-mode")]
        tools_mode: Option<String>,
        /// Disable Typed Tool Broker for this launch.
        #[arg(long = "no-tools")]
        no_tools: bool,
        /// Disable automatic sanitized sync of host workspace sessions into the isolated cage.
        #[arg(long = "no-host-sessions")]
        no_host_sessions: bool,
        /// Optional work session ID.
        #[arg(long)]
        session_id: Option<String>,
        /// Print the launch plan without executing the stock CLI.
        #[arg(long)]
        dry_run: bool,
        /// Automatically rebind and relaunch if upstream signals 409 cage_rebind_required.
        #[arg(long)]
        auto_rebind: bool,
        /// Arguments forwarded verbatim to the stock CLI.
        #[arg(last = true, value_name = "AGENT_ARGS")]
        agent_args: Vec<String>,
    },
}

#[derive(clap::Subcommand, Debug)]
enum VmCommand {
    /// Probe host Micro-VM backend, image store generations, live pins, and companion binaries.
    Status {
        /// Override the Micro-VM image store directory (default: `<state_dir>/vm/images`).
        #[arg(long)]
        store_dir: Option<PathBuf>,
    },
    /// Initialize the Micro-VM image store, download & verify the latest signed generation by default, and check host virtualization prerequisites.
    Init {
        /// Override the Micro-VM image store directory (default: `<state_dir>/vm/images`, or Windows user profile on WSL2).
        #[arg(long)]
        store_dir: Option<PathBuf>,
        /// Optional local generation `manifest.json` to verify and publish offline instead of downloading.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Optional directory containing artifacts referenced by `--manifest` (defaults to manifest parent directory).
        #[arg(long)]
        artifacts_dir: Option<PathBuf>,
        /// Optional Ed25519 public key (PEM or 64-hex) to verify the manifest (independent of `--release-url`; defaults to the compiled-in signing key for downloads).
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Override the signed Micro-VM image release base URL (independent of `--pubkey`; never disables Ed25519 verification).
        #[arg(long, env = "BERTH_VM_IMAGE_URL")]
        release_url: Option<String>,
        /// Initialize an empty image store directory and probe host prerequisites without downloading images.
        #[arg(long)]
        offline: bool,
        /// Allow downloading and activating an older generation than the currently active one.
        #[arg(long)]
        allow_downgrade: bool,
        /// Skip auto-installing/starting the persistent warm-VM host service.
        #[arg(long)]
        skip_service: bool,
    },
    /// Probe Windows / WSL2 Hyper-V HCS (`berth-vmhost` / `berth-bridge.exe`) capabilities.
    #[command(name = "probe-hcs")]
    ProbeHcs,
    /// Gracefully stop one or all persistent warm Micro-VMs (runs guest fstrim, removes disposable root clone, unpins generation ref).
    Stop {
        /// Account key (`acct-30`) or VM ID (`vm-acct-30`) to stop.
        account: Option<String>,
        /// Stop all running warm Micro-VMs.
        #[arg(long)]
        all: bool,
        /// Force stop even if an active session is currently attached.
        #[arg(long)]
        force: bool,
        /// Override the Micro-VM image store directory (default: `<state_dir>/vm/images`).
        #[arg(long)]
        store_dir: Option<PathBuf>,
    },
    /// Manage the persistent host-side warm-VM daemon service (Windows Scheduled Task, macOS LaunchAgent, Linux systemd --user).
    Service {
        #[command(subcommand)]
        action: VmServiceCommand,
    },
    /// Atomically verify and publish a signed immutable Micro-VM generation (downloads latest by default, or publishes a local `--manifest`).
    Update {
        /// Optional path to a local signed generation `manifest.json` (omit to download the latest signed generation).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Directory containing all declared generation artifacts (used with `--manifest`; defaults to manifest parent directory).
        #[arg(long)]
        artifacts_dir: Option<PathBuf>,
        /// Ed25519 public key (PEM or 64-hex) used to verify the manifest (independent of `--release-url`; defaults to compiled-in signing key).
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Override the signed Micro-VM image release base URL (independent of `--pubkey`; never disables Ed25519 verification).
        #[arg(long, env = "BERTH_VM_IMAGE_URL")]
        release_url: Option<String>,
        /// Allow downloading and activating an older generation than the currently active one.
        #[arg(long)]
        allow_downgrade: bool,
        /// Override the Micro-VM image store directory (default: `<state_dir>/vm/images`, or Windows user profile on WSL2).
        #[arg(long)]
        store_dir: Option<PathBuf>,
    },
    /// Atomically roll back to the previous verified Micro-VM generation.
    Rollback {
        /// Override the Micro-VM image store directory (default: `<state_dir>/vm/images`).
        #[arg(long)]
        store_dir: Option<PathBuf>,
        /// Optional Ed25519 public key (PEM or 64-hex) used to verify the rollback target signature.
        #[arg(long)]
        pubkey: Option<PathBuf>,
    },
    /// Garbage-collect unreferenced Micro-VM generations while protecting active, rollback, and live-pinned generations.
    Gc {
        /// Override the Micro-VM image store directory (default: `<state_dir>/vm/images`).
        #[arg(long)]
        store_dir: Option<PathBuf>,
        /// Preview generations that would be removed without deleting files.
        #[arg(long)]
        dry_run: bool,
    },
    /// List all agent adapters registered in `AgentRegistry::builtin()`.
    Agents,
}

#[derive(clap::Subcommand, Debug)]
enum VmServiceCommand {
    /// Install and start the persistent warm-VM host service so VMs stay warm across sessions and pre-warm after host reboot.
    Install {
        /// Register the service definition without starting it immediately.
        #[arg(long)]
        no_start: bool,
        /// Allow UAC elevation prompt on Windows/WSL2 even when stdout is captured by an installer.
        #[arg(long, conflicts_with = "no_elevate")]
        elevate: bool,
        /// Do not prompt for UAC elevation on Windows/WSL2 (print elevated command instead).
        #[arg(long, conflicts_with = "elevate")]
        no_elevate: bool,
        /// Override the Windows Named Pipe path (Windows/WSL2 only).
        #[arg(long)]
        pipe: Option<String>,
        /// Override the Windows owner SID for Named Pipe/key ACLs (Windows/WSL2 only).
        #[arg(long)]
        owner_sid: Option<String>,
        /// Override the state directory used by the Unix warm-VM daemon (macOS/Linux only).
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Uninstall the persistent warm-VM host service (refuses while active sessions exist unless `--force`).
    Uninstall {
        /// Force uninstall even if active Micro-VM sessions are connected.
        #[arg(long)]
        force: bool,
        /// Do not prompt for UAC elevation on Windows/WSL2.
        #[arg(long)]
        no_elevate: bool,
        /// Override the state directory (macOS/Linux only).
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Show persistent warm-VM host service status, reachability, and running warm VM counts.
    Status {
        /// Override the state directory (macOS/Linux only).
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Run the persistent Unix warm-VM host daemon in the foreground (used by macOS LaunchAgent and Linux systemd --user).
    #[command(hide = true)]
    Run {
        /// Override the state directory (`<state_dir>/vm/vmhost.sock`).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Disable startup pre-warming of previously active VMs.
        #[arg(long)]
        no_prewarm: bool,
        /// Maximum number of VMs to pre-warm on daemon startup.
        #[arg(long, default_value_t = berth::vm::DEFAULT_UNIX_MAX_PREWARM_VMS)]
        max_prewarm: usize,
    },
}

#[derive(clap::Subcommand, Debug)]
enum DaemonCommand {
    /// Show status of the background Berth supervisor daemon (`berth __daemon`).
    Status,
    /// Stop the running background Berth supervisor daemon.
    Stop {
        /// Force stop even if active monitored sessions remain.
        #[arg(long)]
        force: bool,
    },
}

#[derive(clap::Subcommand, Debug)]
enum ToolsCommand {
    /// Enable a host-socket tool in tools.toml (currently `mh`/`meshharbor`) with command/peer allowlist & denylist and zero-registration peer auto-discovery.
    Enable {
        /// Tool name (`mh` or `meshharbor`).
        tool: String,
        /// Set global tools mode (`fleet-dev`|`strict-read-only`). Defaults to `fleet-dev` if currently `off`.
        #[arg(long)]
        mode: Option<String>,
        /// Replace allowed MeshHarbor operations (comma-separated or repeatable: status,peers,describe,ssh,ssh_exec,ssh_pty,cp,cp_upload,cp_download,read-only,all).
        #[arg(long = "ops")]
        ops: Vec<String>,
        /// Add denied MeshHarbor operations (denylist always wins; comma-separated or repeatable).
        #[arg(long = "deny-op", visible_alias = "deny-ops")]
        deny_ops: Vec<String>,
        /// Restrict auto-discovered peers to an allowlist (comma-separated or repeatable).
        #[arg(long = "allow-peer", visible_alias = "allow-peers")]
        allow_peers: Vec<String>,
        /// Block specific peer aliases or hex agent_ids (denylist always wins; comma-separated or repeatable).
        #[arg(long = "deny-peer", visible_alias = "deny-peers")]
        deny_peers: Vec<String>,
        /// Restrict default remote SSH username(s) for auto-discovered peers (repeatable).
        #[arg(long = "user")]
        users: Vec<String>,
        /// Remove legacy per-peer static pins under [meshharbor.peers.*] when enabling auto-discovery.
        #[arg(long = "clear-peers")]
        clear_peers: bool,
    },
    /// Disable a host-socket tool in tools.toml (`mh`/`meshharbor`) without erasing its policy rules.
    Disable {
        /// Tool name (`mh` or `meshharbor`).
        tool: String,
    },
    /// Allow MeshHarbor operation(s) and remove them from denied_ops (e.g. `status`, `peers`, `ssh`, `cp_upload`, `cp_download`, `all`).
    #[command(name = "allow-op")]
    AllowOp {
        /// Operation names or shorthands (`ssh`, `cp`, `read-only`, `all`, or comma-separated).
        #[arg(required = true)]
        ops: Vec<String>,
    },
    /// Deny MeshHarbor operation(s) globally across both auto-discovered and pinned peers (denylist always wins).
    #[command(name = "deny-op")]
    DenyOp {
        /// Operation names or shorthands (`ssh_pty`, `cp_upload`, `cp`, `ssh`, etc.).
        #[arg(required = true)]
        ops: Vec<String>,
    },
    /// Allow MeshHarbor peer(s): removes from denied_peers; pass `--only` to restrict allowed_peers, or `--all` to clear allowed_peers.
    #[command(name = "allow-peer")]
    AllowPeer {
        /// Peer alias(es) or hex agent_id(s) (comma-separated or repeatable).
        #[arg(required_unless_present = "all")]
        peers: Vec<String>,
        /// Restrict allowed_peers allowlist to these peer(s) instead of allowing all non-denied peers.
        #[arg(long, conflicts_with = "all")]
        only: bool,
        /// Clear allowed_peers allowlist so any non-self, non-denied peer is reachable.
        #[arg(long, conflicts_with = "only")]
        all: bool,
    },
    /// Deny MeshHarbor peer(s) globally (denylist always wins over allowlist and auto-discovery).
    #[command(name = "deny-peer")]
    DenyPeer {
        /// Peer alias(es) or hex agent_id(s) (comma-separated or repeatable).
        #[arg(required = true)]
        peers: Vec<String>,
    },
    /// Discover a MeshHarbor peer from the local daemon and pin its tenant_id, agent_id, and SSH host key into tools.toml.
    #[command(name = "register-mh")]
    RegisterMh {
        /// MeshHarbor device display name or hex agent ID (e.g. `siat63`, `macbook`).
        peer: String,
        /// Optional alias key stored in tools.toml (defaults to lowercase peer name).
        #[arg(long)]
        alias: Option<String>,
        /// Set global tools mode when saving (`fleet-dev`|`strict-read-only`).
        #[arg(long)]
        mode: Option<String>,
        /// Restrict remote SSH username(s) for this peer (repeatable; defaults to `meshharbor`).
        #[arg(long = "user")]
        users: Vec<String>,
        /// Disable interactive PTY (`mh ssh <peer>` without command) for this peer.
        #[arg(long = "no-pty")]
        no_pty: bool,
        /// Require explicit `--allow-mh <alias>` at launch instead of enabling by default.
        #[arg(long = "no-default")]
        no_default: bool,
    },
    /// List configured Typed Tool Broker policy, command/peer allowlists & denylists, and pinned MeshHarbor peers.
    List,
    /// Remove a statically pinned MeshHarbor peer from tools.toml (and deny its immutable agent_id when auto_discover is enabled unless `--unpin-only` is set).
    Revoke {
        /// Peer alias to remove.
        alias: String,
        /// Only remove the static pin without adding the peer's immutable agent_id to denied_peers.
        #[arg(long = "unpin-only")]
        unpin_only: bool,
    },
    /// Set default Typed Tool Broker mode in tools.toml (`off`|`strict-read-only`|`fleet-dev`).
    #[command(name = "set-mode")]
    SetMode {
        /// Target mode (`off`|`strict-read-only`|`fleet-dev`).
        mode: String,
    },
}

#[derive(clap::Subcommand, Debug)]
enum StoreCommand {
    /// List configured sync stores (`*` marks the active store).
    List,
    /// Add a local, Git/GitHub, or SFTP/SCP sync store.
    Add {
        /// Store name (e.g. `github`, `nas`, `backup`).
        name: String,
        /// Backend kind: `local`, `git`, `sftp`, or `scp`.
        kind: String,
        /// Target path or URL (`ABSOLUTE_DIR`, `https://github.com/...`, `git@...`, `sftp://...`, `scp://...`).
        target: String,
        /// Git branch name (only for `git` stores; default: `berth-vault`).
        #[arg(long, default_value = "berth-vault")]
        branch: String,
        /// SSH identity key file (for `sftp`/`scp` stores).
        #[arg(long)]
        identity_file: Option<PathBuf>,
        /// Pinned SSH known_hosts file (for `sftp`/`scp` stores).
        #[arg(long)]
        known_hosts: Option<PathBuf>,
        /// Encrypt bundles with pure-Rust `age` by default when saving to this store.
        #[arg(long)]
        encrypt: bool,
    },
    /// Make a named store active (`berth` or any added store).
    Use { name: String },
    /// Show details of a store (defaults to the active store).
    Show { name: Option<String> },
    /// Remove a named store (built-in `berth` cannot be removed).
    Remove { name: String },
}

#[derive(clap::Subcommand, Debug)]
enum VaultCommand {
    /// Show Berth Cloud Vault storage quota and usage bar.
    Quota,
    /// List uploaded sessions in Berth Cloud Vault.
    Ls {
        #[arg(long)]
        agent: Option<String>,
        #[arg(short = 'q', long)]
        query: Option<String>,
    },
    /// Rename a cloud session's title.
    Rename { vault_id: String, title: String },
    /// Pin or unpin a cloud session.
    Pin {
        vault_id: String,
        #[arg(long)]
        unpin: bool,
    },
    /// Tombstone-delete a session from Berth Cloud Vault and reclaim quota.
    Rm { vault_id: String },
}

#[derive(clap::Args, Debug)]
struct AgentLaunchArgs {
    /// Override Berth API key (`sk-...`) or account key name/ID for this launch.
    #[arg(long)]
    key: Option<String>,
    /// Optional comma-separated account preference queue.
    #[arg(long)]
    account: Option<String>,
    /// Override logical zone preference (auto|cn_mainland|overseas|home_direct).
    #[arg(long)]
    zone: Option<String>,
    /// Allow agent to access loopback services on localhost.
    #[arg(long)]
    allow_localhost: bool,
    /// Activate specific pre-registered MeshHarbor peers for this session (comma-separated).
    #[arg(long = "allow-mh", value_delimiter = ',')]
    allow_mh: Vec<String>,
    /// Override Typed Tool Broker mode (`off`|`strict-read-only`|`fleet-dev`).
    #[arg(long = "tools-mode")]
    tools_mode: Option<String>,
    /// Disable Typed Tool Broker for this launch.
    #[arg(long = "no-tools")]
    no_tools: bool,
    /// Disable automatic sanitized sync of host workspace sessions into the isolated cage.
    #[arg(long = "no-host-sessions")]
    no_host_sessions: bool,
    /// Optional Berth work session ID (renamed from --session-id to avoid confusion with Claude).
    #[arg(long = "work-session")]
    work_session: Option<String>,
    /// Print the launch plan without executing the stock CLI.
    #[arg(long)]
    dry_run: bool,
    /// Automatically rebind and relaunch if upstream signals 409 cage_rebind_required.
    #[arg(long)]
    auto_rebind: bool,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Sign in to Berth with your account (auto-selects per-platform API keys) or bind an API key.
    #[command(name = "login")]
    Login {
        /// Berth Central base URL (default: https://berth.itachi.fans).
        #[arg(long, default_value = berth::berth::DEFAULT_BERTH_URL)]
        url: String,
        /// Account email for interactive/password login.
        #[arg(long)]
        email: Option<String>,
        /// Read account password from stdin (avoids passing secrets via CLI flags).
        #[arg(long)]
        password_stdin: bool,
        /// Directly bind a Berth API key (`sk-...`) instead of email+password login.
        #[arg(long)]
        key: Option<String>,
        /// With `--key`, pin the key to a specific agent/platform (`codex`|`claude`|`agy`|`grok`|`default`).
        #[arg(long)]
        agent: Option<String>,
        /// Optional BHE1 management entry addresses (HOST:PORT). Repeatable.
        #[arg(long = "mgmt-entry")]
        mgmt_entry: Vec<String>,
        /// Logical zone preference (auto|cn_mainland|overseas|home_direct).
        #[arg(long)]
        zone: Option<String>,
        /// Allow plaintext http:// central URL for local tests only.
        #[arg(long)]
        allow_insecure_http_for_tests: bool,
    },
    /// Sign out of Berth and revoke the saved refresh token.
    #[command(name = "logout")]
    Logout,
    /// Inspect account API keys and manage local per-agent key pins.
    #[command(name = "key")]
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Configure Berth gateway URL, API key, and zone defaults.
    #[command(name = "init")]
    Init {
        /// Berth Central base URL (e.g. https://berth.itachi.fans).
        #[arg(long)]
        url: String,
        /// Berth API key (Bearer token).
        #[arg(long)]
        key: String,
        /// Optional BHE1 management entry addresses (HOST:PORT). Repeatable.
        #[arg(long = "mgmt-entry")]
        mgmt_entry: Vec<String>,
        /// Logical zone preference (auto|cn_mainland|overseas|home_direct).
        #[arg(long, default_value = "auto")]
        zone: String,
        /// Allow plaintext http:// central URL for local tests only.
        #[arg(long)]
        allow_insecure_http_for_tests: bool,
    },
    /// Show redacted Berth configuration and host Micro-VM capabilities.
    #[command(name = "status")]
    Status,
    /// Remove the saved Berth gateway configuration.
    #[command(name = "clear")]
    Clear,
    /// Check for and install signed `berth` (`bh`) CLI releases or configure auto-update.
    #[command(name = "update", alias = "self-update")]
    Update {
        /// Check for a newer version without modifying the binary.
        #[arg(long)]
        check: bool,
        /// Re-download and reinstall even if already on the latest version.
        #[arg(long)]
        force: bool,
        /// Install or roll back to a specific release version/tag (e.g. `v2.3.0`).
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
        /// Show update status, executable path, and auto-update configuration without network I/O.
        #[arg(long)]
        status: bool,
        /// Persist automatic background update mode (`auto`, `notify`, or `off`).
        #[arg(long, value_name = "MODE")]
        auto: Option<String>,
        /// Persist automatic update check interval in hours (1..=720, default: 6).
        #[arg(long = "interval-hours", value_name = "HOURS")]
        interval_hours: Option<u64>,
    },
    /// Internal detached background auto-update worker spawned by interactive commands.
    #[command(name = "__auto-update", hide = true)]
    AutoUpdateWorker,
    /// Measure real local-to-egress latency (`gstatic/generate_204`) through Berth Edge nodes.
    #[command(name = "ping", alias = "probe")]
    Ping {
        /// Filter to a specific landing node name or numeric ID.
        #[arg(long, value_name = "NODE")]
        node: Option<String>,
        /// Force probing through a specific ingress node name or numeric ID (e.g. `po0-gz`, `hyonix-hk`).
        #[arg(long, value_name = "INGRESS")]
        ingress: Option<String>,
        /// Probe every reachable ingress node for each landing node instead of only the fastest.
        #[arg(long)]
        all_ingress: bool,
        /// Prefer HTTPS (:443) browser probe endpoints over direct Edge TCP (:19443).
        #[arg(long)]
        https: bool,
    },
    /// Manage the cross-platform Micro-VM runtime, immutable image store, and agent registry.
    #[command(name = "vm")]
    Vm {
        #[command(subcommand)]
        command: VmCommand,
    },
    /// Run a non-interactive agent turn through the agent-agnostic Micro-VM `ExecOrchestrator`.
    #[command(name = "exec")]
    Exec {
        /// Agent ID or alias registered in `AgentRegistry::builtin()` (e.g. `claude`, `codex`, `agy`, `grok`).
        agent: String,
        /// Host workspace directory to project at `/workspace` (defaults to current working directory).
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Existing guest or host session ID to resume.
        #[arg(long)]
        resume: Option<String>,
        /// Execution privilege tier (`read-only`, `workspace-write`, `full`; default: `read-only`).
        #[arg(long, value_name = "MODE")]
        mode: Option<String>,
        /// Shorthand for `--mode workspace-write`.
        #[arg(long, conflicts_with_all = ["mode", "workstation"])]
        write: bool,
        /// Shorthand for `--mode full` (enables remote `workstation` access).
        #[arg(long, conflicts_with_all = ["mode", "write"])]
        workstation: bool,
        /// Attach a host file into `/tmp/inbox/` via `InboxBroker` (repeatable; refuses symlinks & sensitive paths).
        #[arg(long = "attach", value_name = "FILE")]
        attach: Vec<PathBuf>,
        /// Execution timeout in seconds (default: 300).
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// Atomically write the final answer to a private (`0600`) file.
        #[arg(short = 'o', long = "output", value_name = "FILE")]
        output: Option<PathBuf>,
        /// Override Berth API key (`sk-...`) or account key name/ID.
        #[arg(long)]
        key: Option<String>,
        /// Optional comma-separated account preference queue.
        #[arg(long)]
        account: Option<String>,
        /// Logical zone preference override (auto|cn_mainland|overseas|home_direct).
        #[arg(long)]
        zone: Option<String>,
        /// Print the compiled `ExecPlan` and redacted `GatewayBinding` without booting a VM.
        #[arg(long)]
        dry_run: bool,
        /// Override the Micro-VM image store directory (default: `<state_dir>/vm/images`).
        #[arg(long)]
        store_dir: Option<PathBuf>,
        /// Prompt text (pass `-` or pipe stdin to read prompt from standard input).
        prompt: Option<String>,
        /// Verbatim extra arguments forwarded to the guest agent CLI after `--`.
        #[arg(last = true, value_name = "RAW_ARGS")]
        raw_args: Vec<String>,
    },
    /// Inspect or stop the background Berth session supervisor daemon (`berth __daemon`).
    #[command(name = "daemon")]
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
    /// Manage host-only Typed Tool Broker authorizations (MeshHarbor fleet peers & host key pins).
    #[command(name = "tools")]
    Tools {
        #[command(subcommand)]
        command: ToolsCommand,
    },
    /// Launch unmodified official Codex CLI inside Berth Micro-VM.
    #[command(name = "codex")]
    Codex(AgentLaunchArgs),
    /// Launch unmodified official Claude Code CLI through Berth Cage Shim.
    #[command(name = "claude")]
    Claude(AgentLaunchArgs),
    /// Launch unmodified official Antigravity CLI through Berth Cage Shim.
    #[command(name = "agy")]
    Agy(AgentLaunchArgs),
    /// Launch unmodified official Grok CLI through Berth Cage Shim.
    #[command(name = "grok")]
    Grok(AgentLaunchArgs),
    /// Interactive cross-platform session browser across host, Berth sandboxes, and cloud vault.
    #[command(name = "ls")]
    Ls {
        /// List sessions across all workspaces (default: current directory).
        #[arg(short = 'a', long)]
        all: bool,
        /// Filter by agent (`claude`, `codex`, `agy`, `grok`).
        #[arg(long)]
        agent: Option<String>,
        /// Filter sessions by fuzzy search query.
        #[arg(short = 'q', long)]
        query: Option<String>,
        /// Show only cloud/synced vault sessions.
        #[arg(long)]
        cloud: bool,
        /// Optional workspace directory override.
        dir: Option<PathBuf>,
    },
    /// Package, redact, compress, and upload an important session to Berth Cloud Vault or active store.
    #[command(name = "save")]
    Save {
        /// Session ID to save (or prefix/UUID from `bh ls`).
        session_id: String,
        /// Optional custom title.
        #[arg(long)]
        title: Option<String>,
        /// Optional description / note.
        #[arg(short = 'm', long)]
        description: Option<String>,
        /// Encrypt with pure-Rust `age` (passphrase or managed X25519 identity; hides cloud metadata).
        #[arg(long)]
        encrypt: bool,
        /// Explicit passphrase for `--encrypt` (omit to use managed `~/.config/berth/identity.agekey`).
        #[arg(long)]
        passphrase: Option<String>,
        /// Disable automatic secret redaction (not recommended).
        #[arg(long)]
        no_redact: bool,
        /// Pin this snapshot in the vault.
        #[arg(long)]
        pin: bool,
        /// Override destination store name (`berth` or any store from `bh store`).
        #[arg(long)]
        store: Option<String>,
        /// Disambiguate origin (`host`, `cage:<key>`).
        #[arg(long)]
        from: Option<String>,
    },
    /// Resume a local, cage, or cloud session — optionally converting across agents (`--to`) inside Berth Sandbox.
    #[command(name = "resume")]
    SessionResume {
        /// Session ID or cloud `vault_id` (or `provider/id`).
        session_id: String,
        /// Convert and resume in another agent (`claude`, `codex`, `agy`, `grok`).
        #[arg(long)]
        to: Option<String>,
        /// Override target workspace directory (defaults to current working directory).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Disambiguate source origin (`host`, `cage:<key>`, `cloud`).
        #[arg(long)]
        from: Option<String>,
        /// Passphrase for decrypting an `--encrypt` cloud bundle.
        #[arg(long)]
        passphrase: Option<String>,
        /// Override Berth API key for the resumed launch.
        #[arg(long)]
        key: Option<String>,
        /// Optional comma-separated account preference queue.
        #[arg(long)]
        account: Option<String>,
        /// Override logical zone preference.
        #[arg(long)]
        zone: Option<String>,
        /// Allow agent to access loopback services on localhost.
        #[arg(long)]
        allow_localhost: bool,
        /// Print the resume/conversion plan without launching the agent.
        #[arg(long)]
        dry_run: bool,
        /// Automatically rebind on 409 cage_rebind_required.
        #[arg(long)]
        auto_rebind: bool,
    },
    /// Restore a saved session snapshot from Berth Cloud Vault or active store (optionally launching).
    #[command(name = "restore")]
    Restore {
        /// Cloud `vault_id` or snapshot ID.
        vault_id: String,
        /// Convert into target agent (`claude`, `codex`, `agy`, `grok`).
        #[arg(long)]
        to: Option<String>,
        /// Target workspace directory (defaults to current working directory).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Passphrase for encrypted bundles.
        #[arg(long)]
        passphrase: Option<String>,
        /// Launch the restored session immediately inside Berth Micro-VM.
        #[arg(long)]
        launch: bool,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        zone: Option<String>,
        /// Allow agent to access loopback services on localhost.
        #[arg(long)]
        allow_localhost: bool,
    },
    /// Delete (tombstone) a snapshot from Berth Cloud Vault or active store and reclaim quota.
    #[command(name = "delete")]
    Delete {
        vault_id: String,
        #[arg(long)]
        store: Option<String>,
    },
    /// Manage session sync stores (`berth` cloud vault, `local`, `git`/GitHub, `sftp`/`scp`).
    #[command(name = "store")]
    Store {
        #[command(subcommand)]
        command: Option<StoreCommand>,
    },
    /// Synchronize snapshots and tombstones with the active store (or named store).
    #[command(name = "sync")]
    Sync {
        store: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Push local vault snapshots to the active store (or named store).
    #[command(name = "push")]
    Push {
        store: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Pull remote vault snapshots and tombstones from the active store (or named store).
    #[command(name = "pull")]
    Pull {
        store: Option<String>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Manage Berth Cloud Session Vault (quota, list, rename, pin, delete).
    #[command(name = "vault")]
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// Acquire a Berth Cage Session Lease for a stock CLI.
    #[command(name = "lease")]
    Lease {
        /// Target stock CLI (codex|claude|agy|grok).
        #[arg(long)]
        agent: String,
        /// Override Berth API key (`sk-...`) or account key name/ID for this lease.
        #[arg(long)]
        key: Option<String>,
        /// Optional comma-separated account preference queue.
        #[arg(long)]
        account: Option<String>,
        /// Optional work session ID.
        #[arg(long)]
        session_id: Option<String>,
        /// Logical zone preference override (auto|cn_mainland|overseas|home_direct).
        #[arg(long)]
        zone: Option<String>,
        /// Output format (json|shell).
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Run the authenticated loopback HTTP/SSE/WS Cage Shim.
    #[command(name = "shim", hide = true)]
    Shim {
        #[arg(long)]
        ingress_url: String,
        #[arg(long)]
        lease_id: String,
        #[arg(long)]
        work_session_id: String,
        #[arg(long)]
        cage_tz: String,
        #[arg(long)]
        cage_country: String,
        #[arg(long)]
        cage_strict: bool,
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: String,
        #[arg(long)]
        rebind_file: Option<PathBuf>,
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },
    /// Hidden compatibility alias for legacy `berth` subcommands.
    #[command(name = "berth", hide = true)]
    Berth {
        #[command(subcommand)]
        command: BerthCommand,
    },
    /// Audit or answer an agent-facing OS observation from an environment profile.
    #[command(name = "env")]
    Environment {
        /// JSON environment profile.
        #[arg(long)]
        profile: PathBuf,
        /// Agent adapter name used for audit metadata (codex, claude, gemini).
        #[arg(long, default_value = "generic")]
        agent: String,
        /// Execute a classified passthrough command. Unknown commands remain blocked.
        #[arg(long)]
        run: bool,
        /// Command argv; shell strings are intentionally not accepted.
        #[arg(value_name = "COMMAND", num_args = 1.., allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Serve the versioned environment broker over JSONL stdin/stdout.
    #[command(name = "env-broker", hide = true)]
    EnvironmentBroker {
        /// JSON environment profile.
        #[arg(long)]
        profile: PathBuf,
        /// Provider adapter label carried in audit responses.
        #[arg(long, default_value = "generic")]
        agent: String,
    },

    /// Select the environment profile later `berth codex` / `berth claude` launches use.
    #[command(name = "env-use")]
    EnvUse {
        /// JSON path, `~/.config/ags/environments/NAME.json`, or bundled name
        /// (`tokyo-macos`, `tokyo-linux`, `chicago-macos`).
        profile: String,
    },

    /// Show the selected environment profile and what it can and cannot hide.
    #[command(name = "env-show")]
    EnvShow,

    /// Stop applying an environment profile to launched agents.
    #[command(name = "env-clear")]
    EnvClear,

    /// List bundled, configured, and selected environment profiles.
    #[command(name = "env-list")]
    EnvList,

    /// Materialise the overlay and print shell or JSON for the launcher.
    #[command(name = "env-apply", hide = true)]
    EnvApply {
        #[arg(long)]
        provider: String,
        #[arg(long)]
        profile: Option<PathBuf>,
        #[arg(long, default_value = "shell")]
        format: String,
    },

    /// Named Codex/Claude homes and split HTTP proxies.
    #[command(name = "runtime")]
    Runtime {
        #[command(subcommand)]
        command: RuntimeCommand,
    },

    /// Print shell that rebinds provider homes and optional HTTP proxies.
    #[command(name = "runtime-apply", hide = true)]
    RuntimeApply {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        command: Option<String>,
        #[arg(long, default_value = "homes")]
        intent: String,
        #[arg(long, default_value = "shell")]
        format: String,
    },
    /// Manage encrypted, portable session checkpoints.
    ///
    /// Intercepted before clap sees it (see `main`); listed here only so the
    /// dispatch below stays total.
    #[command(trailing_var_arg = true, disable_help_flag = true, hide = true)]
    Checkpoint {
        /// Arguments passed unchanged to the AGS checkpoint runtime.
        #[arg(value_name = "AGS_ARGS", num_args = 0.., allow_hyphen_values = true)]
        args: Vec<OsString>,
    },

    /// Register a restored rollout in Codex's local thread index.
    #[command(hide = true)]
    CheckpointRegisterCodex {
        session_id: String,
        rollout_path: PathBuf,
        cwd: PathBuf,
    },

    /// Print an embedded checkpoint installer asset.
    #[command(hide = true)]
    CheckpointAsset { name: String },

    /// Convert and resume a session from another provider.
    ///
    /// `--launch` and `--launch-dry-run` are mutually exclusive, and
    /// `--launch-anyway` / `-- <agent flags>` only mean something alongside
    /// one of them.
    #[command(name = "__convert-resume", hide = true, group(clap::ArgGroup::new("launching").args(["launch", "launch_dry_run"])))]
    Resume {
        /// Target provider alias (cc, cod, gmi, agy, cur, cln, aid, amp, opc, gpt).
        target: String,
        /// Session ID to convert.
        session_id: String,

        /// Show what would happen without writing anything.
        #[arg(long)]
        dry_run: bool,

        /// Overwrite existing session in target if it exists.
        #[arg(long)]
        force: bool,

        /// Explicitly specify source provider alias or session file path.
        #[arg(long)]
        source: Option<String>,

        /// Add context messages to help the target agent understand the conversion.
        #[arg(long)]
        enrich: bool,

        /// Cap the transferred history at roughly this many tokens (0 = no cap).
        /// Off unless you pass it: with neither --max-context-tokens nor
        /// --max-tool-output the whole session crosses untrimmed. Applies to
        /// cross-provider conversions on both tracks; the oldest turns are
        /// dropped first and the most recent history is kept. The flat track
        /// also pins the original task message; the structured track keeps a
        /// plain suffix and reports everything it dropped as a loss.
        #[arg(long)]
        max_context_tokens: Option<usize>,

        /// Truncate each tool result/observation to this many characters
        /// (0 = no cap). Off unless you pass it. Tool output is usually the bulk
        /// of a long session, so this often removes the need to drop any turn at
        /// all.
        #[arg(long)]
        max_tool_output: Option<usize>,

        /// Drop the source agent's reasoning traces. Off unless you pass it,
        /// and never implied by the two caps above: a limit on tool output is
        /// not a request to delete reasoning. Worth passing for a cross-agent
        /// handoff, where the target cannot replay another agent's hidden
        /// reasoning anyway and it is the cheapest thing to give up.
        #[arg(long)]
        drop_reasoning: bool,

        /// Accepted, and does nothing: keeping reasoning is the default. It used
        /// to be the opt-in half of an inverted pair, so existing command lines
        /// still work and still get what they asked for. To drop reasoning, say
        /// so with --drop-reasoning.
        #[arg(long, conflicts_with = "drop_reasoning")]
        keep_reasoning: bool,

        /// Start the target agent on the converted session instead of printing
        /// a command to paste.
        ///
        /// On Unix this process is replaced by the agent, so it inherits the
        /// terminal and there is no berth left waiting behind it.
        ///
        /// Aider and Cursor have no way to be pointed at a specific session.
        /// For those the agent is started plain, with a notice naming the file
        /// that was written, because the converted session will not be the one
        /// it opens.
        #[arg(long, conflicts_with = "dry_run")]
        launch: bool,

        /// Convert, then print the exact command `--launch` would run and stop.
        ///
        /// The session is still written; only the agent is not started.
        #[arg(long, conflicts_with = "dry_run")]
        launch_dry_run: bool,

        /// Load an environment-contract profile for the launched provider.
        /// The profile is validated and applied only to the child process.
        #[arg(long, requires = "launching")]
        environment_profile: Option<PathBuf>,

        /// Permit ordinary host commands through the environment broker.
        /// Observation commands remain virtual; unknown/dynamic commands stay blocked.
        #[arg(long, requires = "environment_profile", requires = "launching")]
        environment_host_passthrough: bool,

        /// Launch even when the conversion could not carry part of the
        /// conversation across.
        #[arg(long, requires = "launching")]
        launch_anyway: bool,

        /// Ask the credential pool for this account (email or account key).
        ///
        /// Accepts a comma-separated queue — `a@x.com,b@y.com` — in which case
        /// you are choosing the candidate set and the pool's own scheduler
        /// picks within it, by the same rules it uses on the shared pool
        /// (priority tier first, then quota headroom and risk).
        ///
        /// Per launch, not per machine: two sessions started from the same
        /// directory can name different accounts and neither disturbs the
        /// other's lease. It is a strong preference, not the only option —
        /// when every named account is cooling or out of quota the pool falls
        /// back so the session keeps working, and returns to them once one
        /// recovers.
        #[arg(
            long,
            value_name = "EMAIL",
            requires = "launching",
            conflicts_with = "pick_account"
        )]
        account: Option<String>,

        /// Choose the pool account interactively instead of naming it.
        ///
        /// Lists what this key may ask for **right now**, with how much quota
        /// each account has left — picking blind is how you end up on an
        /// account that is already out and conclude the pin did not work.
        /// Accounts another key holds exclusively are not listed at all.
        ///
        /// Select several (`1,3`) to build a queue; `r` re-reads the list.
        #[arg(long, requires = "launching")]
        pick_account: bool,

        /// Do not consult the session store: read the session named here, write
        /// where told, and record nothing.
        ///
        /// The store exists so that converting back to a provider you started
        /// from can read the original session instead of a degraded copy of it.
        /// That means it may read a session other than the one named — which is
        /// always reported, and which this flag turns off. Also the escape hatch
        /// for a read-only or shared home: nothing here writes outside the
        /// target provider's own session directory.
        #[arg(long)]
        no_store: bool,

        /// Convert the session named here and no other, but still record it.
        ///
        /// The half of `--no-store` a caller usually wants. `--no-store` turns
        /// off two things at once — reading a better incarnation, and writing
        /// down what this conversion produced — and only the first of those is
        /// what "convert exactly this file" asks for. Turning off the second as
        /// well is self-defeating: the record is how a *later* conversion back
        /// to the source provider finds the original instead of a degraded copy
        /// of it, which is the loss the store exists to prevent.
        ///
        /// Use it when the bytes are the point: restoring a checkpoint means
        /// that archive, not whatever else the store has learned since.
        #[arg(long, conflicts_with = "no_store")]
        exact_source: bool,

        /// Flags for the target agent, appended after the resume arguments.
        ///
        /// Refused if one of them is a flag the resume command already sets,
        /// since that would start a different session than the one just
        /// written.
        #[arg(last = true, value_name = "AGENT_ARGS", requires = "launching")]
        agent_args: Vec<String>,
    },

    /// List all discoverable sessions across installed providers.
    List {
        /// Filter by provider slug.
        #[arg(long)]
        provider: Option<String>,

        /// Filter by workspace path.
        #[arg(long)]
        workspace: Option<String>,

        /// List every workspace, not just the one this ran in.
        ///
        /// Without it, and without `--workspace`, the listing is scoped to the
        /// working directory — a default scope rather than a claim, which is
        /// why a session whose workspace cannot be determined is kept. This
        /// asks the other question: everything this machine has, newest first,
        /// wherever it was worked in.
        #[arg(long, conflicts_with = "workspace")]
        all_workspaces: bool,

        /// Maximum sessions to show per provider.
        #[arg(long, default_value = "10")]
        limit: usize,

        /// Sort field (date, messages, provider).
        #[arg(long, default_value = "date")]
        sort: String,

        /// Enrich output with filesystem-derived data (e.g. repo_name from git root).
        #[arg(long)]
        enrich_fs: bool,
    },

    /// Show Berth account, Cloud Vault 1 GiB quota, sandbox status, OR details for a specific session.
    Info {
        /// Optional session ID or file path (omit for Berth account & vault quota overview).
        session: Option<String>,

        /// Enrich output with filesystem-derived data (e.g. repo_name from git root).
        #[arg(long)]
        enrich_fs: bool,

        /// Disambiguate when the same session ID exists in multiple providers:
        /// a provider alias/slug (e.g. `opc`, `cc`) or a direct session file path.
        #[arg(long)]
        source: Option<String>,

        /// Force the reader instead of detecting one: a provider slug or alias
        /// (e.g. `codex`, `claude-code`, `cc`).
        ///
        /// Most useful alongside a path argument, where detection has only the
        /// file's own shape to go on. With a session ID it also decides which
        /// provider is asked to find it. The slug it resolves to is what
        /// `--json` reports as `detected_format`.
        #[arg(long)]
        from: Option<String>,

        /// Append a Transcript Tail section showing the last few turns of the
        /// session (the most recent turns help you recognize a session).
        #[arg(long)]
        peek: bool,

        /// Number of trailing turns to show (implies `--peek`; default 5).
        #[arg(long)]
        peek_lines: Option<usize>,

        /// Emit the few things the user actually typed, head and tail.
        ///
        /// Purpose-built to be handed to a model for summarising: injected
        /// wrapper blocks and client-injected headings are dropped, and only
        /// user turns are kept. `--peek` answers "what happened last"; this
        /// answers "what was this session about" at a fraction of the tokens.
        #[arg(long)]
        digest: bool,
    },

    /// List detected providers and their installation status.
    Providers,

    /// Generate shell completions.
    Completions {
        /// Shell to generate completions for (bash, zsh, fish).
        shell: String,
    },
}

/// Build the long version string with embedded build metadata.
///
/// vergen-gix always emits these env vars (uses placeholders when values are
/// unavailable), so `env!()` is safe here.
fn long_version() -> &'static str {
    concat!(
        env!("CARGO_PKG_VERSION"),
        " (",
        env!("VERGEN_GIT_SHA"),
        " ",
        env!("VERGEN_BUILD_TIMESTAMP"),
        " ",
        env!("VERGEN_CARGO_TARGET_TRIPLE"),
        ")",
    )
}

/// Initialize the tracing subscriber based on CLI flags.
///
/// JSON mode disables tracing so stdout/stderr each remain one parseable
/// envelope. Otherwise priority is `--trace` > `--verbose` > `RUST_LOG` >
/// default (warn).
fn init_tracing(cli: &Cli) {
    let filter = if cli.json {
        EnvFilter::new("off")
    } else if cli.trace {
        EnvFilter::new("berth=trace")
    } else if cli.verbose {
        EnvFilter::new("berth=debug")
    } else {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"))
    };

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_writer(std::io::stderr)
        .init();
}

/// Rewrite ergonomic shorthand target flags into canonical resume commands.
///
/// Supports:
/// - `ags -cc <session-id> ...`
/// - `ags -cod <session-id> ...`
/// - `ags -gmi <session-id> ...`
/// - `ags -agy <session-id> ...`
///
/// Rewritten form:
/// `ags [global-options] resume <target> <session-id> ...`
fn rewrite_shorthand_resume_args(args: Vec<OsString>) -> Vec<OsString> {
    if args.len() < 2 {
        return args;
    }

    let mut shorthand_idx: Option<usize> = None;
    let mut target_alias: Option<&'static str> = None;

    // Only scan option-like tokens before the first positional token.
    // This preserves regular subcommand behavior (e.g., `ags convert list`).
    for (idx, arg) in args.iter().enumerate().skip(1) {
        let raw = arg.to_string_lossy();
        if raw == "--" {
            break;
        }
        if !raw.starts_with('-') {
            break;
        }

        let alias = match raw.as_ref() {
            "-cc" => Some("cc"),
            "-cod" => Some("cod"),
            "-gmi" => Some("gmi"),
            "-agy" => Some("agy"),
            _ => None,
        };

        if let Some(a) = alias {
            shorthand_idx = Some(idx);
            target_alias = Some(a);
            break;
        }
    }

    let (idx, alias) = match (shorthand_idx, target_alias) {
        (Some(i), Some(a)) => (i, a),
        _ => return args,
    };

    let mut rewritten = Vec::with_capacity(args.len() + 1);
    rewritten.push(args[0].clone());

    // Preserve any global options before the shorthand flag.
    rewritten.extend(args.iter().take(idx).skip(1).cloned());

    rewritten.push(OsString::from("__convert-resume"));
    rewritten.push(OsString::from(alias));

    // Preserve the remaining args after shorthand (session id + options).
    rewritten.extend(args.into_iter().skip(idx + 1));

    rewritten
}

/// Splits `args_os()` strictly at the FIRST exact `"--"` delimiter:
/// - `prefix`: `bh` command & options (everything before `--`)
/// - `suffix`: verbatim agent arguments (everything after `--`, never touched by clap)
fn split_at_double_dash(raw: Vec<OsString>) -> (Vec<OsString>, Vec<OsString>) {
    if let Some(pos) = raw.iter().enumerate().skip(1).find_map(|(i, a)| {
        if a == std::ffi::OsStr::new("--") {
            Some(i)
        } else {
            None
        }
    }) {
        let prefix = raw[..pos].to_vec();
        let suffix = raw[pos + 1..].to_vec();
        (prefix, suffix)
    } else {
        (raw, Vec::new())
    }
}

fn os_args_to_strings(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

fn validate_resume_passthrough_args(target_agent: &str, args: &[String]) -> anyhow::Result<()> {
    for arg in args {
        let lower = arg.to_ascii_lowercase();
        if target_agent == "claude"
            && matches!(
                lower.as_str(),
                "-r" | "--resume" | "-c" | "--continue" | "--session-id"
            )
        {
            anyhow::bail!(
                "refusing `{arg}` after `--` on `bh resume`: `bh resume` already targets the converted session"
            );
        }
        if target_agent == "codex" && matches!(lower.as_str(), "resume" | "--last") {
            anyhow::bail!(
                "refusing `{arg}` after `--` on `bh resume`: `bh resume` already targets the converted session"
            );
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let raw: Vec<OsString> = std::env::args_os().collect();
    #[cfg(unix)]
    if raw
        .first()
        .and_then(|a| Path::new(a).file_name())
        .is_some_and(|n| n == "mh")
    {
        return berth::tool_client::run_tool_mh_client(&raw[1..]);
    }
    #[cfg(unix)]
    if raw.get(1).is_some_and(|a| a == "__tool-mh") {
        return berth::tool_client::run_tool_mh_client(&raw[2..]);
    }
    #[cfg(unix)]
    if raw.get(1).is_some_and(|a| a == "__daemon") {
        return run_daemon_early_dispatch(&raw[2..]);
    }
    #[cfg(unix)]
    if raw.len() == 3 && raw[1] == "__internal-merge-codex-goal" {
        match berth::rebind_continue::run_pinned_codex_goal_merge_helper(Path::new(&raw[2])) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[berth] internal pinned codex goal merge failed: {err:#}");
                return ExitCode::FAILURE;
            }
        }
    }
    let (prefix_raw, passthrough_os) = split_at_double_dash(raw);

    let selector = prefix_raw
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, arg)| {
            !matches!(
                arg.to_string_lossy().as_ref(),
                "--json" | "--verbose" | "--trace"
            )
        })
        .map(|(index, arg)| (index, arg.to_string_lossy().into_owned()));
    let first = selector.as_ref().map(|(_, word)| word.clone());

    // Explicit escape hatch for legacy Bash checkpoint commands on Unix only.
    if first.as_deref() == Some("checkpoint") {
        let at = selector.as_ref().map_or(1, |(index, _)| *index);
        let mut legacy: Vec<OsString> = prefix_raw[at + 1..].to_vec();
        if !passthrough_os.is_empty() {
            legacy.push(OsString::from("--"));
            legacy.extend(passthrough_os);
        }
        return cmd_checkpoint(&legacy);
    }

    // Legacy `bh convert <resume|list|info|providers>` compatibility shim,
    // plus backward-compatible 2-positional `ags resume <target> <session_id>` and `-cc/-cod` shorthands.
    let is_shorthand_resume = matches!(first.as_deref(), Some("-cc" | "-cod" | "-gmi" | "-agy"));
    let is_legacy_two_pos_resume = if first.as_deref() == Some("resume") {
        let at = selector.as_ref().map_or(1, |(index, _)| *index);
        let mut has_to = false;
        let mut positional_count = 0usize;
        let mut skip_next = false;
        for tok in prefix_raw.iter().skip(at + 1) {
            let s = tok.to_string_lossy();
            if skip_next {
                skip_next = false;
                continue;
            }
            if s == "--to" || s.starts_with("--to=") {
                has_to = true;
                if s == "--to" {
                    skip_next = true;
                }
                continue;
            }
            if matches!(
                s.as_ref(),
                "--workspace"
                    | "--from"
                    | "--passphrase"
                    | "--key"
                    | "--account"
                    | "--zone"
                    | "--source"
                    | "--max-context-tokens"
                    | "--max-tool-output"
                    | "--environment-profile"
            ) {
                skip_next = true;
                continue;
            }
            if s.starts_with('-') {
                continue;
            }
            positional_count += 1;
        }
        !has_to && positional_count >= 2
    } else {
        false
    };

    let (parse_argv, is_convert_mode) = if first.as_deref() == Some("convert") {
        let at = selector.as_ref().map_or(1, |(index, _)| *index);
        let mut rebuilt = Vec::with_capacity(prefix_raw.len());
        rebuilt.extend(prefix_raw[..at].iter().cloned());
        rebuilt.extend(prefix_raw[at + 1..].iter().cloned());
        if !rebuilt.is_empty() {
            rebuilt[0] = OsString::from("berth convert");
        }
        // Map `bh convert resume ...` -> hidden `__convert-resume` so top-level `bh resume`
        // owns the clean pure-Rust session resume command.
        rebuilt = rewrite_shorthand_resume_args(rebuilt);
        if let Some(sub) = rebuilt
            .iter_mut()
            .skip(1)
            .find(|a| !a.to_string_lossy().starts_with('-'))
        {
            if sub.to_string_lossy() == "resume" {
                *sub = OsString::from("__convert-resume");
            }
        }
        if !passthrough_os.is_empty() {
            rebuilt.push(OsString::from("--"));
            rebuilt.extend(passthrough_os.iter().cloned());
        }
        (rebuilt, true)
    } else if is_shorthand_resume {
        let mut rebuilt = rewrite_shorthand_resume_args(prefix_raw.clone());
        if !passthrough_os.is_empty() {
            rebuilt.push(OsString::from("--"));
            rebuilt.extend(passthrough_os.iter().cloned());
        }
        (rebuilt, true)
    } else if is_legacy_two_pos_resume {
        let at = selector.as_ref().map_or(1, |(index, _)| *index);
        let mut rebuilt = prefix_raw.clone();
        rebuilt[at] = OsString::from("__convert-resume");
        if !passthrough_os.is_empty() {
            rebuilt.push(OsString::from("--"));
            rebuilt.extend(passthrough_os.iter().cloned());
        }
        (rebuilt, true)
    } else if first.as_deref() == Some("berth") {
        let mut rebuilt = prefix_raw.clone();
        if !passthrough_os.is_empty() {
            rebuilt.push(OsString::from("--"));
            rebuilt.extend(passthrough_os.iter().cloned());
        }
        (rebuilt, false)
    } else {
        (prefix_raw.clone(), false)
    };

    let cli = match Cli::try_parse_from(&parse_argv) {
        Ok(c) => c,
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::UnknownArgument | clap::error::ErrorKind::InvalidSubcommand
            ) {
                if let Some(cmd_name) = first.as_deref() {
                    if matches!(
                        cmd_name,
                        "claude" | "codex" | "agy" | "grok" | "exec" | "resume" | "restore"
                    ) {
                        let _ = err.print();
                        eprintln!(
                            "\nhint: arguments for the underlying agent must follow `--`, e.g.:\n  bh {cmd_name} -- <AGENT_ARGS...>"
                        );
                        return ExitCode::from(2);
                    }
                }
            }
            err.exit();
        }
    };

    // Enforce strict `--` rule: reject non-empty suffix on commands that do not launch an agent.
    let accepts_passthrough = is_convert_mode
        || matches!(
            cli.command,
            Command::Codex(_)
                | Command::Claude(_)
                | Command::Agy(_)
                | Command::Grok(_)
                | Command::Exec { .. }
                | Command::SessionResume { .. }
                | Command::Restore { .. }
                | Command::Berth { .. }
                | Command::Resume { .. }
        );
    if !accepts_passthrough && !passthrough_os.is_empty() {
        eprintln!(
            "error: `bh {}` does not launch an agent and does not accept arguments after `--`",
            first.as_deref().unwrap_or("")
        );
        return ExitCode::from(2);
    }

    let passthrough_args = os_args_to_strings(&passthrough_os);
    init_tracing(&cli);

    if matches!(
        cli.command,
        Command::Login { .. }
            | Command::Status
            | Command::Codex(_)
            | Command::Claude(_)
            | Command::Agy(_)
            | Command::Grok(_)
            | Command::Ls { .. }
            | Command::Save { .. }
            | Command::SessionResume { .. }
            | Command::Restore { .. }
            | Command::Ping { .. }
    ) {
        berth::self_update::maybe_auto_update_on_startup(cli.json);
    }

    let result = match cli.command {
        Command::Login {
            url,
            email,
            password_stdin,
            key,
            agent,
            mgmt_entry,
            zone,
            allow_insecure_http_for_tests,
        } => cmd_berth_login(
            url,
            email,
            password_stdin,
            key,
            agent,
            mgmt_entry,
            zone,
            allow_insecure_http_for_tests,
            cli.json,
        ),
        Command::Logout => cmd_berth_logout(cli.json),
        Command::Key { command } => cmd_berth_key(command, cli.json),
        Command::Init {
            url,
            key,
            mgmt_entry,
            zone,
            allow_insecure_http_for_tests,
        } => cmd_berth(
            BerthCommand::Init {
                url,
                key,
                mgmt_entry,
                zone,
                allow_insecure_http_for_tests,
            },
            cli.json,
        ),
        Command::Status => cmd_berth(BerthCommand::Status, cli.json),
        Command::Clear => cmd_berth(BerthCommand::Clear, cli.json),
        Command::Update {
            check,
            force,
            version,
            status,
            auto,
            interval_hours,
        } => cmd_berth_update(
            check,
            force,
            version,
            status,
            auto,
            interval_hours,
            cli.json,
        ),
        Command::AutoUpdateWorker => {
            berth::self_update::run_auto_update_worker();
            Ok(ExitCode::SUCCESS)
        }
        Command::Ping {
            node,
            ingress,
            all_ingress,
            https,
        } => cmd_berth_ping(node, ingress, all_ingress, https, cli.json),
        Command::Vm { command } => cmd_vm(command, cli.json),
        Command::Exec {
            agent,
            cwd,
            resume,
            mode,
            write,
            workstation,
            attach,
            timeout,
            output,
            key,
            account,
            zone,
            dry_run,
            store_dir,
            prompt,
            mut raw_args,
        } => {
            raw_args.extend(passthrough_args.iter().cloned());
            cmd_exec(
                ExecCliArgs {
                    agent,
                    cwd,
                    resume,
                    mode,
                    write,
                    workstation,
                    attach,
                    timeout,
                    output,
                    key,
                    account,
                    zone,
                    dry_run,
                    store_dir,
                    prompt,
                    raw_args,
                },
                cli.json,
            )
        }
        Command::Daemon { command } => cmd_daemon(command, cli.json),
        Command::Tools { command } => cmd_tools(command, cli.json),
        Command::Codex(args) => cmd_top_level_launch("codex", args, &passthrough_args, cli.json),
        Command::Claude(args) => cmd_top_level_launch("claude", args, &passthrough_args, cli.json),
        Command::Agy(args) => cmd_top_level_launch("agy", args, &passthrough_args, cli.json),
        Command::Grok(args) => cmd_top_level_launch("grok", args, &passthrough_args, cli.json),
        Command::Ls {
            all,
            agent,
            query,
            cloud,
            dir,
        } => cmd_ls_native(
            all,
            agent.as_deref(),
            query.as_deref(),
            cloud,
            dir.as_deref(),
            cli.json,
        ),
        Command::Save {
            session_id,
            title,
            description,
            encrypt,
            passphrase,
            no_redact,
            pin,
            store,
            from,
        } => cmd_save_native(
            &session_id,
            title.as_deref(),
            description.as_deref(),
            encrypt,
            passphrase.as_deref(),
            no_redact,
            pin,
            store.as_deref(),
            from.as_deref(),
            cli.json,
        ),
        Command::SessionResume {
            session_id,
            to,
            workspace,
            from,
            passphrase,
            key,
            account,
            zone,
            allow_localhost,
            dry_run,
            auto_rebind,
        } => cmd_session_resume_native(
            &session_id,
            to.as_deref(),
            workspace.as_deref(),
            from.as_deref(),
            passphrase.as_deref(),
            key.as_deref(),
            account.as_deref(),
            zone.as_deref(),
            allow_localhost,
            dry_run,
            auto_rebind,
            &passthrough_args,
            cli.json,
        ),
        Command::Restore {
            vault_id,
            to,
            workspace,
            passphrase,
            launch,
            key,
            account,
            zone,
            allow_localhost,
        } => cmd_restore_native(
            &vault_id,
            to.as_deref(),
            workspace.as_deref(),
            passphrase.as_deref(),
            launch || !passthrough_args.is_empty(),
            key.as_deref(),
            account.as_deref(),
            zone.as_deref(),
            allow_localhost,
            &passthrough_args,
            cli.json,
        ),
        Command::Delete { vault_id, store } => {
            cmd_delete_native(&vault_id, store.as_deref(), cli.json)
        }
        Command::Store { command } => cmd_store_native(command, cli.json),
        Command::Sync { store, dry_run } => cmd_sync_native(
            store.as_deref(),
            berth::vault_sync::SyncDirection::Both,
            dry_run,
            cli.json,
        ),
        Command::Push { store, dry_run } => cmd_sync_native(
            store.as_deref(),
            berth::vault_sync::SyncDirection::PushOnly,
            dry_run,
            cli.json,
        ),
        Command::Pull { store, dry_run } => cmd_sync_native(
            store.as_deref(),
            berth::vault_sync::SyncDirection::PullOnly,
            dry_run,
            cli.json,
        ),
        Command::Vault { command } => cmd_vault_native(command, cli.json),
        Command::Lease {
            agent,
            key,
            account,
            session_id,
            zone,
            format,
        } => cmd_berth(
            BerthCommand::Lease {
                agent,
                key,
                account,
                session_id,
                zone,
                format,
            },
            cli.json,
        ),
        Command::Shim {
            ingress_url,
            lease_id,
            work_session_id,
            cage_tz,
            cage_country,
            cage_strict,
            bind,
            rebind_file,
            ready_file,
        } => cmd_berth(
            BerthCommand::Shim {
                ingress_url,
                lease_id,
                work_session_id,
                cage_tz,
                cage_country,
                cage_strict,
                bind,
                rebind_file,
                ready_file,
            },
            cli.json,
        ),
        Command::Berth { command } => cmd_berth(command, cli.json),
        Command::Environment {
            profile,
            agent,
            run,
            command,
        } => cmd_environment(&profile, &agent, run, &command, cli.json).map(|()| ExitCode::SUCCESS),
        Command::EnvironmentBroker { profile, agent } => {
            cmd_environment_broker(&profile, &agent).map(|()| ExitCode::SUCCESS)
        }
        Command::EnvUse { profile } => cmd_env_use(&profile, cli.json).map(|()| ExitCode::SUCCESS),
        Command::EnvShow => cmd_env_show(cli.json).map(|()| ExitCode::SUCCESS),
        Command::EnvClear => cmd_env_clear(cli.json).map(|()| ExitCode::SUCCESS),
        Command::EnvList => cmd_env_list(cli.json).map(|()| ExitCode::SUCCESS),
        Command::EnvApply {
            provider,
            profile,
            format,
        } => cmd_env_apply(&provider, profile.as_deref(), &format).map(|()| ExitCode::SUCCESS),
        Command::Runtime { command } => cmd_runtime(command, cli.json).map(|()| ExitCode::SUCCESS),
        Command::RuntimeApply {
            name,
            command,
            intent,
            format,
        } => cmd_runtime_apply(name.as_deref(), command.as_deref(), &intent, &format)
            .map(|()| ExitCode::SUCCESS),
        Command::Checkpoint { args } => return cmd_checkpoint(&args),
        Command::CheckpointRegisterCodex {
            session_id,
            rollout_path,
            cwd,
        } => berth::providers::codex::register_restored_thread(&session_id, &rollout_path, &cwd)
            .map(|()| ExitCode::SUCCESS),
        Command::CheckpointAsset { name } => berth::checkpoint_runtime::asset(&name).map_or_else(
            || Err(anyhow::anyhow!("unknown checkpoint asset: {name}")),
            |asset| {
                print!("{asset}");
                Ok(ExitCode::SUCCESS)
            },
        ),
        Command::Resume {
            target,
            session_id,
            dry_run,
            force,
            source,
            enrich,
            max_context_tokens,
            max_tool_output,
            drop_reasoning,
            // Accepted for compatibility and deliberately unread: it names the
            // default, and `conflicts_with` has already refused the one command
            // line where reading it could change an answer.
            keep_reasoning: _,
            launch,
            launch_dry_run,
            environment_profile,
            environment_host_passthrough,
            launch_anyway,
            account,
            pick_account,
            no_store,
            exact_source,
            agent_args,
        } => cmd_resume(
            &target,
            &session_id,
            dry_run,
            force,
            source,
            enrich,
            max_context_tokens,
            max_tool_output,
            drop_reasoning,
            no_store,
            exact_source,
            cli.json,
            LaunchRequest {
                launch,
                dry_run: launch_dry_run,
                anyway: launch_anyway,
                agent_args,
                account,
                pick_account,
                environment_profile,
                environment_host_passthrough,
            },
        ),
        Command::List {
            provider,
            workspace,
            all_workspaces,
            limit,
            sort,
            enrich_fs,
        } => cmd_list(
            provider.as_deref(),
            workspace.as_deref(),
            all_workspaces,
            limit,
            &sort,
            cli.json,
            enrich_fs,
        )
        .map(|()| ExitCode::SUCCESS),
        Command::Info {
            session,
            enrich_fs,
            source,
            from,
            peek,
            peek_lines,
            digest,
        } => match session {
            Some(session_id) => cmd_info(
                &session_id,
                cli.json,
                enrich_fs,
                source,
                from,
                &TranscriptRequest {
                    peek,
                    peek_lines,
                    digest,
                },
            )
            .map(|()| ExitCode::SUCCESS),
            None => cmd_berth_info_overview(cli.json),
        },
        Command::Providers => cmd_providers(cli.json).map(|()| ExitCode::SUCCESS),
        Command::Completions { shell } => cmd_completions(&shell).map(|()| ExitCode::SUCCESS),
    };

    match result {
        Ok(code) => code,
        Err(e) => {
            if cli.json {
                let envelope = ErrorEnvelope::new(error_type_name(&e), format!("{e}"));
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&envelope).unwrap_or_default()
                );
            } else {
                eprintln!("{} {e}", "Error:".red().bold());
            }
            ExitCode::FAILURE
        }
    }
}

fn cmd_environment(
    profile_path: &Path,
    agent: &str,
    run: bool,
    argv: &[String],
    json_mode: bool,
) -> anyhow::Result<()> {
    if argv.is_empty() {
        anyhow::bail!("env requires a command argv")
    }
    let profile = RuntimeProfile::from_json(&std::fs::read_to_string(profile_path)?)?;
    let classification = environment_runtime::classify_command(argv);
    match classification {
        CommandClassification::VirtualObservation(audit) => {
            let result =
                environment_runtime::virtual_observation(&profile.profile, audit.kind, argv);
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                print!("{}", result.stdout);
                if !result.stderr.is_empty() {
                    eprint!("{}", result.stderr);
                }
            }
        }
        CommandClassification::Unknown(audit) => {
            anyhow::bail!(
                "environment command blocked (unknown/dynamic argv): {:?}",
                audit.argv
            )
        }
        CommandClassification::Passthrough(audit) => {
            if !run {
                if json_mode {
                    println!("{}", serde_json::to_string_pretty(&audit)?);
                } else {
                    println!("host-visible command requires --run: {:?}", audit.argv);
                }
                return Ok(());
            }
            let host: Vec<(String, String)> = std::env::vars().collect();
            let env = environment_runtime::AgentEnvironment::from_host(&profile.profile, host);
            let status = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .env_clear()
                .envs(env.as_map())
                .status()?;
            if !status.success() {
                anyhow::bail!("passthrough command exited with {status}");
            }
        }
    }
    let _ = agent;
    Ok(())
}

fn cmd_environment_broker(profile_path: &Path, agent: &str) -> anyhow::Result<()> {
    let profile = RuntimeProfile::from_json(&std::fs::read_to_string(profile_path)?)?;
    let broker = environment_runtime::EnvironmentBroker::new(profile.profile)?
        .with_config(environment_runtime::BrokerConfig::default().deny_host_passthrough());
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = std::io::BufReader::new(stdin.lock());
    let mut output = stdout.lock();
    // Attach the adapter identity without trusting a caller-supplied value.
    // Each request still carries its own id for correlation.
    let mut requests = String::new();
    input.read_to_string(&mut requests)?;
    let requests = requests
        .lines()
        .map(|line| {
            let Ok(mut request) = serde_json::from_str::<environment_runtime::BrokerRequest>(line)
            else {
                return line.to_string();
            };
            request.agent = Some(agent.to_string());
            serde_json::to_string(&request).unwrap_or_else(|_| line.to_string())
        })
        .collect::<Vec<_>>();
    broker.serve_jsonl(std::io::Cursor::new(requests.join("\n")), &mut output)?;
    Ok(())
}

fn cmd_env_use(spec: &str, json_mode: bool) -> anyhow::Result<()> {
    let paths = berth::environment_launch::OverlayPaths::from_env();
    let selection = berth::environment_launch::save_selection(&paths, spec)?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&selection)?);
    } else {
        println!(
            "environment profile {} -> {}",
            selection.profile_id,
            selection.profile_path.display()
        );
        println!("later `berth codex` / `berth claude` launches use this overlay");
    }
    Ok(())
}

fn cmd_env_show(json_mode: bool) -> anyhow::Result<()> {
    let paths = berth::environment_launch::OverlayPaths::from_env();
    let Some(selection) = berth::environment_launch::load_selection(&paths)? else {
        if json_mode {
            println!("{{\"selected\":false}}");
        } else {
            println!("no environment profile selected (berth env-use PATH|NAME)");
        }
        return Ok(());
    };
    let raw = std::fs::read_to_string(&selection.profile_path)?;
    let runtime = RuntimeProfile::from_json(&raw)?;
    let view = runtime.profile.agent_view();
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "selected": true,
                "selection": selection,
                "view": view,
            }))?
        );
        return Ok(());
    }
    println!("selected {}", selection.profile_id);
    println!("  path      {}", selection.profile_path.display());
    println!(
        "  identity  {}@{}",
        view.identity.username, view.identity.hostname
    );
    println!(
        "  os        {:?} {}",
        view.target.os,
        view.target.architecture.as_deref().unwrap_or("-")
    );
    println!("  timezone  {}", view.clock.timezone);
    println!("  locale    {}", view.locale.lc_all);
    println!(
        "  cwd       {} (display only; real workspace is kept)",
        view.paths.cwd
    );
    println!("virtual: USER/HOSTNAME/TZ/LANG and hook-rewritten hostname/uname/date/pwd");
    println!("host-visible: kernel, /proc, gethostname(2), real HOME/PATH/cwd");
    Ok(())
}

fn cmd_env_clear(json_mode: bool) -> anyhow::Result<()> {
    let paths = berth::environment_launch::OverlayPaths::from_env();
    let cleared = berth::environment_launch::clear_selection(&paths)?;
    if json_mode {
        println!("{{\"cleared\":{cleared}}}");
    } else if cleared {
        println!("environment profile selection cleared");
    } else {
        println!("no environment profile was selected");
    }
    Ok(())
}

fn cmd_env_list(json_mode: bool) -> anyhow::Result<()> {
    let paths = berth::environment_launch::OverlayPaths::from_env();
    let rows = berth::environment_launch::list_profiles(&paths)?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    if rows.is_empty() {
        println!("no environment profiles");
        return Ok(());
    }
    for row in rows {
        let mark = if row.selected { "*" } else { " " };
        match row.path {
            Some(path) => println!("{mark} {:<16} {:<8} {path}", row.id, row.source),
            None => println!("{mark} {:<16} {:<8}", row.id, row.source),
        }
    }
    Ok(())
}

fn cmd_runtime(command: RuntimeCommand, json_mode: bool) -> anyhow::Result<()> {
    let paths = berth::agent_runtime::RuntimePaths::from_env();
    match command {
        RuntimeCommand::Use { name } => {
            berth::agent_runtime::save_selection(&paths, &name)?;
            if json_mode {
                println!("{}", serde_json::json!({ "selected": true, "name": name }));
            } else {
                println!(
                    "runtime {name} selected for later berth launches, list, save, and restore"
                );
                println!("this does not hide server IP geolocation");
            }
        }
        RuntimeCommand::Show => {
            let resolved = berth::agent_runtime::resolve(&paths, None)?;
            if json_mode {
                match resolved {
                    Some(resolved) => println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "selected": true,
                            "name": resolved.name,
                            "provider": resolved.runtime.provider,
                            "home": resolved.runtime.home,
                            "proxy_mode": resolved.runtime.proxy_mode,
                            "proxy": resolved.runtime.proxy,
                        }))?
                    ),
                    None => println!("{{\"selected\":false}}"),
                }
                return Ok(());
            }
            let Some(resolved) = resolved else {
                println!("no runtime selected (berth runtime use NAME)");
                return Ok(());
            };
            println!("selected {}", resolved.name);
            println!("  provider     {}", resolved.runtime.provider);
            println!("  home         {}", resolved.runtime.home.display());
            println!("  proxy_mode   {:?}", resolved.runtime.proxy_mode);
            println!(
                "  proxy        {}",
                resolved
                    .runtime
                    .proxy
                    .as_deref()
                    .unwrap_or(match resolved.runtime.proxy_mode {
                        berth::agent_runtime::ProxyMode::Pool => "(pool)",
                        berth::agent_runtime::ProxyMode::Direct => "(direct)",
                        _ => "(auto: pool if configured, else direct)",
                    })
            );
            println!("timezone follows the current egress IP; ambient HTTP(S)_PROXY is stripped");
            println!("does not hide WSL, cwd, device_id, or vendor region policy");
        }
        RuntimeCommand::List => {
            let catalog = berth::agent_runtime::load_catalog(&paths)?;
            let selected = berth::agent_runtime::load_selection(&paths)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "selected": selected,
                        "runtimes": catalog.runtimes,
                    }))?
                );
                return Ok(());
            }
            if catalog.runtimes.is_empty() {
                println!("no runtimes (berth runtime add NAME --provider codex --home PATH)");
                return Ok(());
            }
            for (name, runtime) in catalog.runtimes {
                let mark = if selected.as_deref() == Some(name.as_str()) {
                    "*"
                } else {
                    " "
                };
                println!(
                    "{mark} {:<16} {:<7} {}",
                    name,
                    runtime.provider,
                    runtime.home.display()
                );
            }
        }
        RuntimeCommand::Clear => {
            berth::agent_runtime::clear_selection(&paths)?;
            if json_mode {
                println!("{{\"cleared\":true}}");
            } else {
                println!("runtime selection cleared");
            }
        }
        RuntimeCommand::Add {
            name,
            provider,
            home,
            proxy,
        } => {
            let (proxy_mode, proxy) = match proxy.as_deref() {
                Some(value) => berth::agent_runtime::parse_proxy_flag(value)?,
                None => (berth::agent_runtime::ProxyMode::Auto, None),
            };
            let runtime = berth::agent_runtime::AgentRuntime {
                provider,
                home: home.clone(),
                proxy_mode,
                proxy,
                login_proxy: None,
                egress_proxy: None,
                login_timezone: None,
                egress_timezone: None,
            };
            berth::agent_runtime::add_runtime(&paths, &name, runtime)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::json!({ "added": true, "name": name, "home": home })
                );
            } else {
                println!("runtime {name} -> {}", home.display());
            }
        }
    }
    Ok(())
}

fn cmd_runtime_apply(
    name: Option<&str>,
    command: Option<&str>,
    intent: &str,
    format: &str,
) -> anyhow::Result<()> {
    if format != "shell" {
        anyhow::bail!("runtime-apply format must be shell");
    }
    let paths = berth::agent_runtime::RuntimePaths::from_env();
    let resolved = berth::agent_runtime::resolve(&paths, name)?;
    let intent = berth::agent_runtime::RuntimeIntent::parse(intent)?;
    print!(
        "{}",
        berth::agent_runtime::render_apply(resolved.as_ref(), intent, command)?
    );
    Ok(())
}

fn cmd_env_apply(provider: &str, profile: Option<&Path>, format: &str) -> anyhow::Result<()> {
    let paths = berth::environment_launch::OverlayPaths::from_env();
    let host = berth::environment_launch::LaunchHost::from_process();
    let format = berth::environment_launch::ApplyFormat::parse(format)?;
    let plan = berth::environment_launch::plan_for_provider(&paths, profile, provider, &host)?;
    print!(
        "{}",
        berth::environment_launch::render_apply(Some(&plan), format)?
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_berth_login(
    url: String,
    email: Option<String>,
    password_stdin: bool,
    key: Option<String>,
    agent: Option<String>,
    mgmt_entry: Vec<String>,
    zone: Option<String>,
    allow_insecure_http_for_tests: bool,
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let existing = berth::berth::load_config(&paths).ok().flatten();
    let trimmed_url = url.trim_end_matches('/').to_string();
    let same_origin = existing.as_ref().is_some_and(|c| {
        c.central_url
            .trim()
            .trim_end_matches('/')
            .eq_ignore_ascii_case(&trimmed_url)
    });

    // Fail closed if this host platform is unsupported for Berth Micro-VM.
    berth::berth::resolve_effective_isolation(&paths.state_dir, false)?;

    let zone_preference = zone
        .or_else(|| existing.as_ref().map(|c| c.zone_preference.clone()))
        .unwrap_or_else(|| "auto".to_string());
    let mgmt_entries = if !mgmt_entry.is_empty() {
        mgmt_entry
    } else if same_origin {
        existing
            .as_ref()
            .map(|c| c.mgmt_entries.clone())
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    // Never carry credentials, session tokens, mgmt entries, or insecure-HTTP test exceptions
    // across a Central origin change!
    let mut config = berth::berth::BerthConfig {
        schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
        central_url: trimmed_url,
        api_key: if same_origin {
            existing
                .as_ref()
                .map(|c| c.api_key.clone())
                .unwrap_or_default()
        } else {
            String::new()
        },
        platform_keys: if same_origin {
            existing
                .as_ref()
                .map(|c| c.platform_keys.clone())
                .unwrap_or_default()
        } else {
            Default::default()
        },
        user_session: if same_origin {
            existing.as_ref().and_then(|c| c.user_session.clone())
        } else {
            None
        },
        mgmt_entries,
        zone_preference,
        allow_insecure_http_for_tests: allow_insecure_http_for_tests
            || (same_origin
                && existing
                    .as_ref()
                    .is_some_and(|c| c.allow_insecure_http_for_tests)),
    };
    config.validate_transport()?;

    // Direct API-key mode: `bh login --key sk-... [--agent codex|claude|agy|grok|default]`.
    if let Some(raw_key) = key {
        let trimmed_key = raw_key.trim().to_string();
        if trimmed_key.is_empty() {
            anyhow::bail!("--key must not be empty");
        }
        let target = match agent.as_deref() {
            Some(t) => berth::berth::canonical_key_target(t)?,
            None => "default",
        };
        if target == "default" {
            config.api_key = trimmed_key;
        } else {
            config.platform_keys.insert(target.to_string(), trimmed_key);
        }
        berth::berth::save_config(&paths, &config)?;
        if json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "logged_in": true,
                    "mode": "api_key",
                    "target": target,
                    "central_url": config.central_url,
                    "api_key": config.redacted_api_key(),
                    "platform_keys": config.redacted_platform_keys(),
                    "config_path": paths.config_file,
                }))?
            );
        } else {
            println!(
                "berth API key saved for `{target}` at {}",
                paths.config_file.display()
            );
            println!("  central_url {}", config.central_url);
            if target == "default" {
                println!("  api_key     {}", config.redacted_api_key());
            } else if let Some(fp) = config.redacted_platform_keys().get(target) {
                println!("  {target:<11} {fp}");
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    // Account login mode (email + password + optional 2FA).
    let email = match email
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty())
    {
        Some(e) => e,
        None => {
            if let Ok(env_email) = std::env::var("BERTH_EMAIL")
                && !env_email.trim().is_empty()
            {
                env_email.trim().to_string()
            } else {
                prompt_visible("Berth Email: ")?
            }
        }
    };
    let password = read_login_password(password_stdin)?;

    let session = match berth::berth::login_with_password(&config, &email, &password)? {
        berth::berth::LoginOutcome::Authenticated(s) => s,
        berth::berth::LoginOutcome::Requires2FA {
            temp_token,
            user_email_masked,
        } => {
            let totp_code = if let Ok(code) = std::env::var("BERTH_TOTP_CODE")
                && !code.trim().is_empty()
            {
                code.trim().to_string()
            } else {
                prompt_visible(&format!(
                    "2FA TOTP code for {user_email_masked} (6 digits): "
                ))?
            };
            berth::berth::login_with_2fa(&config, &email, &temp_token, &totp_code)?
        }
    };

    config.user_session = Some(session.clone());
    berth::berth::save_config(&paths, &config)?;

    let remote_keys =
        berth::berth::list_user_api_keys(&config, &session.access_token).unwrap_or_default();
    let redacted_remote: Vec<serde_json::Value> = remote_keys
        .iter()
        .map(|k| {
            serde_json::json!({
                "id": k.id,
                "name": k.name,
                "status": k.status,
                "platform": k.platform(),
                "group_name": k.group.as_ref().map(|g| g.name.as_str()),
                "key_fingerprint": k.redacted_key(),
            })
        })
        .collect();

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "logged_in": true,
                "mode": "user_account",
                "central_url": config.central_url,
                "config_path": paths.config_file,
                "user": {
                    "id": session.user_id,
                    "email": session.email,
                    "role": session.role,
                    "expires_at_unix": session.expires_at_unix,
                    "has_refresh_token": session.refresh_token.is_some(),
                },
                "remote_keys": redacted_remote,
            }))?
        );
    } else {
        println!(
            "logged in to {} as {} (user_id={}, role={})",
            config.central_url, session.email, session.user_id, session.role
        );
        println!("  config      {}", paths.config_file.display());
        if remote_keys.is_empty() {
            println!(
                "  api_keys    none yet (create platform keys on Berth Web; `bh` will auto-pick them per agent)"
            );
        } else {
            println!(
                "  api_keys    {} active key(s) detected:",
                remote_keys.len()
            );
            for k in &remote_keys {
                let plat = k.platform().unwrap_or("ungrouped");
                let grp = k.group.as_ref().map(|g| g.name.as_str()).unwrap_or("-");
                println!(
                    "    - [{plat}] {} (id={}, group={}, {})",
                    k.name,
                    k.id,
                    grp,
                    k.redacted_key()
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn prompt_visible(prompt: &str) -> anyhow::Result<String> {
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        anyhow::bail!("input cannot be empty");
    }
    Ok(trimmed)
}

fn read_login_password(password_stdin: bool) -> anyhow::Result<String> {
    if password_stdin {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let pw = line.trim_end_matches(['\r', '\n']).to_string();
        if pw.is_empty() {
            anyhow::bail!("password read from stdin was empty");
        }
        return Ok(pw);
    }
    if let Ok(env_pw) = std::env::var("BERTH_PASSWORD")
        && !env_pw.is_empty()
    {
        return Ok(env_pw);
    }
    if !std::io::stdin().is_terminal() {
        anyhow::bail!(
            "stdin is not a TTY: pass `--password-stdin` or set `BERTH_PASSWORD` to supply the password safely"
        );
    }

    #[cfg(unix)]
    {
        struct EchoRestore;
        impl Drop for EchoRestore {
            fn drop(&mut self) {
                if let Ok(tty) = std::fs::File::open("/dev/tty") {
                    let _ = std::process::Command::new("stty")
                        .arg("echo")
                        .stdin(tty)
                        .status();
                }
            }
        }
        eprint!("Password: ");
        let _ = std::io::stderr().flush();
        let _guard = if let Ok(tty) = std::fs::File::open("/dev/tty") {
            let _ = std::process::Command::new("stty")
                .arg("-echo")
                .stdin(tty)
                .status();
            Some(EchoRestore)
        } else {
            None
        };
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        drop(_guard);
        eprintln!();
        let pw = line.trim_end_matches(['\r', '\n']).to_string();
        if pw.is_empty() {
            anyhow::bail!("password cannot be empty");
        }
        Ok(pw)
    }
    #[cfg(not(unix))]
    {
        prompt_visible("Password: ")
    }
}

fn cmd_berth_logout(json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let Some(mut config) = berth::berth::load_config(&paths)? else {
        if json_mode {
            println!("{{\"logged_out\":false,\"reason\":\"not_configured\"}}");
        } else {
            println!("not logged in");
        }
        return Ok(ExitCode::SUCCESS);
    };

    let mut revoked_remote = false;
    let mut logged_out_email: Option<String> = None;
    if let Some(session) = config.user_session.take() {
        logged_out_email = Some(session.email.clone());
        revoked_remote = berth::berth::logout_user_session(&config, &session).is_ok();
    }

    let config_removed = if config.has_any_auth() {
        berth::berth::save_config(&paths, &config)?;
        false
    } else {
        berth::berth::clear_config(&paths)?
    };

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "logged_out": true,
                "email": logged_out_email,
                "revoked_remote": revoked_remote,
                "config_removed": config_removed,
            }))?
        );
    } else if let Some(email) = logged_out_email {
        println!(
            "logged out of {email} (remote_revoked={revoked_remote}, config_removed={config_removed})"
        );
    } else {
        println!("no active user session found");
    }
    Ok(ExitCode::SUCCESS)
}

fn print_update_status(
    st: &berth::self_update::UpdateStatus,
    json_mode: bool,
) -> anyhow::Result<()> {
    if json_mode {
        println!("{}", serde_json::to_string_pretty(st)?);
        return Ok(());
    }
    println!("berth update status");
    println!("  current_version   v{}", st.current_version);
    println!("  target            {}", st.target);
    println!("  repo              {}", st.repo);
    println!(
        "  executable        {} (writable={})",
        st.executable.as_deref().unwrap_or("-"),
        st.writable
    );
    println!(
        "  auto_update       {} (source={}, configured={}, interval={}h)",
        st.auto_update_mode.as_str(),
        st.auto_update_source,
        st.configured_mode.as_str(),
        st.interval_hours
    );
    if let Some(ref latest) = st.latest_version {
        let suffix = if st.update_available {
            " (update available — run `bh update`)"
        } else {
            " (up to date)"
        };
        println!("  latest_cached     v{latest}{suffix}");
    } else {
        println!("  latest_cached     (not checked yet)");
    }
    if let (Some(from), Some(to)) = (&st.last_updated_from, &st.last_updated_to) {
        println!("  last_updated      v{from} -> v{to}");
    }
    if let Some(ref err) = st.last_error {
        println!("  last_error        {err}");
    }
    Ok(())
}

fn cmd_berth_update(
    check_only: bool,
    force: bool,
    version: Option<String>,
    status_only: bool,
    auto: Option<String>,
    interval_hours: Option<u64>,
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let configuring = auto.is_some() || interval_hours.is_some();
    if configuring {
        let parsed_mode = match auto.as_deref() {
            Some(raw) => Some(
                berth::self_update::AutoUpdateMode::parse(raw)
                    .map_err(|err| anyhow::anyhow!("{err}"))?,
            ),
            None => None,
        };
        let st = berth::self_update::configure_auto_update(parsed_mode, interval_hours)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        if !check_only && !force && version.is_none() {
            print_update_status(&st, json_mode)?;
            return Ok(ExitCode::SUCCESS);
        }
    } else if status_only {
        let st = berth::self_update::get_update_status();
        print_update_status(&st, json_mode)?;
        return Ok(ExitCode::SUCCESS);
    }

    let res = berth::self_update::run_update_with_options(berth::self_update::UpdateOptions {
        check_only,
        force,
        version,
    })
    .map_err(|err| anyhow::anyhow!("{err}"))?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else if res.updated {
        println!(
            "updated berth v{} -> v{} ({}, sha256={})",
            res.current_version,
            res.latest_version,
            res.target,
            res.sha256.as_deref().unwrap_or("-")
        );
    } else if res.update_available {
        println!(
            "update available: berth v{} -> v{} ({}); run `bh update` to install",
            res.current_version, res.latest_version, res.target
        );
    } else {
        println!(
            "berth v{} ({}) is already up to date",
            res.current_version, res.target
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_berth_ping(
    node: Option<String>,
    ingress: Option<String>,
    all_ingress: bool,
    prefer_https: bool,
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let mut config =
        berth::berth::load_config(&paths)?.ok_or(berth::berth::BerthError::NotConfigured)?;
    let bearer = if let Some(session) =
        berth::berth::ensure_fresh_user_session(&paths, &mut config)?
    {
        session.access_token
    } else if !config.api_key.trim().is_empty() {
        config.api_key.trim().to_string()
    } else {
        anyhow::bail!(
            "no active Berth login session found — run `bh login --url https://berth.itachi.fans`"
        );
    };

    let landing_id_filter = node.as_deref().and_then(|s| s.trim().parse::<i64>().ok());
    let plans = berth::berth::fetch_user_probe_plans(&config, &bearer, landing_id_filter)?;
    let report = berth::berth::run_edge_probe_suite(
        &plans,
        node.as_deref(),
        ingress.as_deref(),
        all_ingress,
        prefer_https,
    );

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(
            if report.results.iter().any(|r| r.ok) || report.results.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            },
        );
    }

    if report.ingress_pings.is_empty() {
        println!("no reachable Berth Edge ingress nodes found");
        return Ok(ExitCode::from(1));
    }

    let ping_summary: Vec<String> = report
        .ingress_pings
        .iter()
        .map(|p| match p.rtt_ms {
            Some(ms) => format!("{}: {}ms", p.ingress_node_name, ms),
            None => format!("{}: fail", p.ingress_node_name),
        })
        .collect();
    if let Some(best) = report.ingress_pings.iter().find(|p| p.rtt_ms.is_some()) {
        println!(
            "Ingress RTT from this host (best: {} {}ms): [{}]",
            best.ingress_node_name,
            best.rtt_ms.unwrap_or(0),
            ping_summary.join(", ")
        );
    } else {
        println!(
            "Ingress RTT from this host (all unreachable): [{}]",
            ping_summary.join(", ")
        );
    }

    if report.results.is_empty() {
        println!("no landing nodes matched (check `bh login` / landing grants or --node filter)");
        return Ok(ExitCode::from(1));
    }

    println!(
        "\n{:<18} {:<16} {:<38} {:>7} {:>7} {:>7} {:>8}  STATUS",
        "LANDING", "EXIT IP", "ROUTE", "TOTAL", "LOCAL", "TUNNEL", "GSTATIC"
    );
    for r in &report.results {
        let route = r.route_hops.join(" -> ");
        let route_short = if route.len() > 38 {
            format!("{}...", &route[..35])
        } else {
            route
        };
        let status = if r.ok {
            format!("{} OK", r.upstream_status)
        } else {
            format!("FAIL ({})", r.error.as_deref().unwrap_or("unknown"))
        };
        println!(
            "{:<18} {:<16} {:<38} {:>5}ms {:>5}ms {:>5}ms {:>6}ms  {}",
            r.landing_node_name,
            if r.exit_ip.is_empty() {
                "-"
            } else {
                &r.exit_ip
            },
            route_short,
            r.total_ms,
            r.client_to_ingress_ms,
            r.tunnel_ms,
            r.upstream_ms,
            status
        );
    }

    Ok(if report.results.iter().any(|r| r.ok) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_berth_key(command: KeyCommand, json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    match command {
        KeyCommand::List => {
            let mut config = berth::berth::load_config(&paths)?
                .ok_or(berth::berth::BerthError::NotConfigured)?;
            let remote_keys = if let Some(session) =
                berth::berth::ensure_fresh_user_session(&paths, &mut config)?
            {
                berth::berth::list_user_api_keys(&config, &session.access_token)?
            } else {
                Vec::new()
            };

            let redacted_remote: Vec<serde_json::Value> = remote_keys
                .iter()
                .map(|k| {
                    serde_json::json!({
                        "id": k.id,
                        "name": k.name,
                        "status": k.status,
                        "platform": k.platform(),
                        "group_id": k.group_id,
                        "group_name": k.group.as_ref().map(|g| g.name.as_str()),
                        "key_fingerprint": k.redacted_key(),
                    })
                })
                .collect();

            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "central_url": config.central_url,
                        "user_email": config.user_session.as_ref().map(|s| s.email.as_str()),
                        "default_api_key": config.redacted_api_key(),
                        "pinned_platform_keys": config.redacted_platform_keys(),
                        "remote_keys": redacted_remote,
                    }))?
                );
            } else {
                println!("Berth keys ({})", config.central_url);
                if let Some(s) = &config.user_session {
                    println!("  account  {} (user_id={})", s.email, s.user_id);
                }
                if !config.api_key.trim().is_empty() {
                    println!("  default  {} (static fallback)", config.redacted_api_key());
                }
                if !config.platform_keys.is_empty() {
                    println!("  local pinned overrides:");
                    for (target, fp) in config.redacted_platform_keys() {
                        println!("    - {target:<10} {fp}");
                    }
                }
                if config.user_session.is_some() {
                    if remote_keys.is_empty() {
                        println!("  account keys: none active");
                    } else {
                        println!("  account keys (auto-selected by agent platform):");
                        for k in &remote_keys {
                            let plat = k.platform().unwrap_or("ungrouped");
                            let grp = k.group.as_ref().map(|g| g.name.as_str()).unwrap_or("-");
                            println!(
                                "    - id={:<4} [{:<11}] {:<20} group={:<16} {}",
                                k.id,
                                plat,
                                k.name,
                                grp,
                                k.redacted_key()
                            );
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        KeyCommand::Set { target, key } => {
            let canonical = berth::berth::canonical_key_target(&target)?;
            let trimmed_key = key.trim().to_string();
            if trimmed_key.is_empty() {
                anyhow::bail!("API key must not be empty");
            }
            let mut config =
                berth::berth::load_config(&paths)?.unwrap_or_else(|| berth::berth::BerthConfig {
                    schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
                    central_url: berth::berth::DEFAULT_BERTH_URL.to_string(),
                    api_key: String::new(),
                    platform_keys: std::collections::BTreeMap::new(),
                    user_session: None,
                    mgmt_entries: Vec::new(),
                    zone_preference: "auto".to_string(),
                    allow_insecure_http_for_tests: false,
                });
            if canonical == "default" {
                config.api_key = trimmed_key;
            } else {
                config
                    .platform_keys
                    .insert(canonical.to_string(), trimmed_key);
            }
            berth::berth::save_config(&paths, &config)?;
            let fp = if canonical == "default" {
                config.redacted_api_key()
            } else {
                config
                    .redacted_platform_keys()
                    .get(canonical)
                    .cloned()
                    .unwrap_or_default()
            };
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "updated": true,
                        "target": canonical,
                        "key_fingerprint": fp,
                    }))?
                );
            } else {
                println!("pinned Berth API key for `{canonical}` ({fp})");
            }
            Ok(ExitCode::SUCCESS)
        }
        KeyCommand::Unset { target } => {
            let canonical = berth::berth::canonical_key_target(&target)?;
            let mut config = berth::berth::load_config(&paths)?
                .ok_or(berth::berth::BerthError::NotConfigured)?;
            let removed = if canonical == "default" {
                let had = !config.api_key.trim().is_empty();
                config.api_key.clear();
                had
            } else {
                config.platform_keys.remove(canonical).is_some()
            };
            if config.has_any_auth() {
                berth::berth::save_config(&paths, &config)?;
            } else {
                let _ = berth::berth::clear_config(&paths)?;
            }
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "removed": removed,
                        "target": canonical,
                    }))?
                );
            } else if removed {
                println!("removed local pinned key for `{canonical}`");
            } else {
                println!("no local pinned key was set for `{canonical}`");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn cmd_berth(command: BerthCommand, json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    match command {
        BerthCommand::Init {
            url,
            key,
            mgmt_entry,
            zone,
            allow_insecure_http_for_tests,
        } => {
            berth::berth::resolve_effective_isolation(&paths.state_dir, false)?;
            let existing = berth::berth::load_config(&paths).ok().flatten();
            let trimmed_url = url.trim_end_matches('/').to_string();
            let same_origin = existing.as_ref().is_some_and(|c| {
                c.central_url
                    .trim()
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case(&trimmed_url)
            });
            let config = berth::berth::BerthConfig {
                schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
                central_url: trimmed_url,
                api_key: key,
                platform_keys: if same_origin {
                    existing
                        .as_ref()
                        .map(|c| c.platform_keys.clone())
                        .unwrap_or_default()
                } else {
                    Default::default()
                },
                user_session: if same_origin {
                    existing.as_ref().and_then(|c| c.user_session.clone())
                } else {
                    None
                },
                mgmt_entries: mgmt_entry,
                zone_preference: zone,
                allow_insecure_http_for_tests,
            };
            berth::berth::save_config(&paths, &config)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "configured": true,
                        "path": paths.config_file,
                        "central_url": config.central_url,
                        "api_key": config.redacted_api_key(),
                        "mgmt_entries": config.mgmt_entries,
                        "zone_preference": config.zone_preference,
                        "isolation": "vm",
                    }))?
                );
            } else {
                println!("berth configured at {}", paths.config_file.display());
                println!("  central_url  {}", config.central_url);
                println!("  api_key      {}", config.redacted_api_key());
                println!("  zone         {}", config.zone_preference);
                println!("  isolation    vm");
                if !config.mgmt_entries.is_empty() {
                    println!("  mgmt_entries {}", config.mgmt_entries.join(", "));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        BerthCommand::Status => {
            let config = berth::berth::load_config(&paths)?;
            let caps = berth::berth::probe_host_isolation_capabilities(None);
            let backend = berth::vm::select_host_backend();
            let backend_name = backend.name();
            let store_dir = berth::berth::resolve_live_vm_store_dir(&paths.state_dir, None);
            let store = berth::vm::ImageStore::open(&store_dir);
            let active_res = store.read_active();
            let active_gen = active_res
                .as_ref()
                .ok()
                .and_then(|opt| opt.as_ref().map(|a| a.active.clone()));
            let vm_ready: Result<berth::berth::IsolationMode, berth::berth::BerthError> =
                berth::berth::resolve_effective_isolation(&paths.state_dir, false).and_then(|m| {
                    let active = match &active_res {
                        Ok(Some(a)) => &a.active,
                        Ok(None) => {
                            return Err(berth::berth::BerthError::StrictIsolationUnavailable(format!(
                                "Micro-VM image store at {} has no active generation; run `berth vm init`",
                                store_dir.display()
                            )));
                        }
                        Err(e) => {
                            return Err(berth::berth::BerthError::StrictIsolationUnavailable(format!(
                                "Micro-VM image store at {} has corrupt active.json ({e}); run `berth vm init`",
                                store_dir.display()
                            )));
                        }
                    };
                    store.check_generation_fast(active).map_err(|e| {
                        berth::berth::BerthError::StrictIsolationUnavailable(format!(
                            "Micro-VM active generation `{active}` failed check ({e}); run `berth vm init` or `berth vm rollback`"
                        ))
                    })?;
                    Ok(m)
                });
            let vm_status_label = match &vm_ready {
                Ok(_) => "image ready (vm; run `bh vm status` to probe hypervisor)".to_string(),
                Err(e) => format!("unavailable ({e})"),
            };
            let tz_report = match &vm_ready {
                Ok(mode) => Some(berth::berth::evaluate_isolation(*mode, "UTC", &caps)?),
                Err(_) => None,
            };
            if json_mode {
                let cfg_json = config.as_ref().map(|c| {
                    serde_json::json!({
                        "schema": c.schema,
                        "central_url": c.central_url,
                        "api_key": c.redacted_api_key(),
                        "platform_keys": c.redacted_platform_keys(),
                        "user_session": c.user_session.as_ref().map(|s| serde_json::json!({
                            "email": s.email,
                            "user_id": s.user_id,
                            "role": s.role,
                            "expires_at_unix": s.expires_at_unix,
                            "has_refresh_token": s.refresh_token.is_some(),
                        })),
                        "mgmt_entries": c.mgmt_entries,
                        "zone_preference": c.zone_preference,
                        "allow_insecure_http_for_tests": c.allow_insecure_http_for_tests,
                    })
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "configured": config.is_some(),
                        "config_path": paths.config_file,
                        "config": cfg_json,
                        "vm_ready": vm_ready.is_ok(),
                        "vm_status": vm_status_label,
                        "vm_backend": {
                            "backend_name": backend_name,
                        },
                        "image_store": store_dir,
                        "active_generation": active_gen,
                        "host_capabilities": caps,
                        "isolation": tz_report,
                    }))?
                );
            } else {
                match config {
                    Some(c) => {
                        println!("berth configured ({})", paths.config_file.display());
                        println!("  central_url     {}", c.central_url);
                        if let Some(s) = &c.user_session {
                            println!(
                                "  user_session    {} (user_id={}, role={})",
                                s.email, s.user_id, s.role
                            );
                        }
                        if !c.api_key.trim().is_empty() {
                            println!("  api_key         {}", c.redacted_api_key());
                        }
                        if !c.platform_keys.is_empty() {
                            let pairs: Vec<String> = c
                                .redacted_platform_keys()
                                .into_iter()
                                .map(|(k, v)| format!("{k}={v}"))
                                .collect();
                            println!("  platform_keys   {}", pairs.join(", "));
                        }
                        println!("  zone_preference {}", c.zone_preference);
                        if !c.mgmt_entries.is_empty() {
                            println!("  mgmt_entries    {}", c.mgmt_entries.join(", "));
                        }
                    }
                    None => {
                        println!(
                            "berth not configured (run `bh login` or `bh init --url URL --key KEY`)"
                        );
                    }
                }
                println!("micro-vm:");
                println!("  status          {vm_status_label}");
                println!("  backend         {backend_name} (run `bh vm status` for full probe)");
                println!("  image_store     {}", store_dir.display());
                println!(
                    "  active_gen      {}",
                    active_gen.as_deref().unwrap_or("<none>")
                );
                println!("host:");
                println!("  os              {}", caps.os);
                println!("  wsl             {}", caps.is_wsl);
                if let Some(ref rep) = tz_report {
                    println!("  strict_eligible {}", rep.strict_eligible);
                } else {
                    println!("  strict_eligible false");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        BerthCommand::Clear => {
            let cleared = berth::berth::clear_config(&paths)?;
            if json_mode {
                println!("{{\"cleared\":{cleared}}}");
            } else if cleared {
                println!("berth configuration removed");
            } else {
                println!("no berth configuration found");
            }
            Ok(ExitCode::SUCCESS)
        }
        BerthCommand::Lease {
            agent,
            key,
            account,
            session_id,
            zone,
            format,
        } => {
            if !matches!(format.as_str(), "json" | "shell") {
                anyhow::bail!("lease format must be `json` or `shell`; got `{format}`");
            }
            let mut config = berth::berth::load_config(&paths)?
                .ok_or(berth::berth::BerthError::NotConfigured)?;
            let effective_zone = resolve_one_shot_zone_override(&config, zone.as_deref())?;
            let canonical_agent = berth::berth::validate_agent_name(&agent)?;
            let effective_iso = berth::berth::resolve_effective_isolation(&paths.state_dir, false)?;
            let resolved_auth = berth::berth::resolve_auth_for_agent(
                &paths,
                &mut config,
                canonical_agent,
                key.as_deref(),
            )?;
            let accounts: Vec<String> = account
                .as_deref()
                .map(|csv| {
                    csv.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let req = berth::berth::LeaseRequest {
                agent: canonical_agent.to_string(),
                work_session_id: session_id,
                account_id: None,
                landing_node_id: None,
                account_preference: accounts,
                zone_preference: effective_zone,
                isolation_mode: effective_iso.wire_lease_mode(),
                cohort_hint: None,
                rebind_ref: None,
                ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.to_string(),
            };
            let (lease, selected_ingress) = berth::berth::acquire_lease_and_select_ingress(
                &paths,
                &mut config,
                &resolved_auth.bearer_token,
                &req,
            )?;
            let mut lease_guard = OwnedLeaseGuard::new(
                config.clone(),
                resolved_auth.bearer_token.clone(),
                lease.lease_id.clone(),
            );
            match format.as_str() {
                "json" => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "lease_id": lease.lease_id,
                            "lease_token": lease.lease_token,
                            "work_session_id": lease.work_session_id,
                            "account_id": lease.account_id,
                            "expires_at": lease.expires_at,
                            "cage": lease.cage,
                            "zone": lease.zone,
                            "selected_ingress": selected_ingress,
                            "auth": {
                                "source": resolved_auth.source,
                                "platform": resolved_auth.platform,
                                "key_name": resolved_auth.key_name,
                                "key_id": resolved_auth.key_id,
                                "group_name": resolved_auth.group_name,
                                "token_fingerprint": resolved_auth.token_fingerprint(),
                            },
                        }))?
                    );
                }
                "shell" => {
                    println!("# ags-berth-lease-v2");
                    println!(
                        "export AGS_BERTH_LEASE_ID={}",
                        berth::berth::posix_single_quote(&lease.lease_id)
                    );
                    println!(
                        "export AGS_BERTH_WORK_SESSION_ID={}",
                        berth::berth::posix_single_quote(&lease.work_session_id)
                    );
                    println!(
                        "export AGS_BERTH_INGRESS_URL={}",
                        berth::berth::posix_single_quote(&selected_ingress.candidate.url)
                    );
                    println!(
                        "export AGS_BERTH_CAGE_TZ={}",
                        berth::berth::posix_single_quote(&lease.cage.timezone)
                    );
                    println!(
                        "export AGS_BERTH_CAGE_COUNTRY={}",
                        berth::berth::posix_single_quote(&lease.cage.country_code)
                    );
                    println!(
                        "export AGS_BERTH_CAGE_LOCALE={}",
                        berth::berth::posix_single_quote(&lease.cage.locale)
                    );
                    println!(
                        "export AGS_BERTH_CAGE_STRICT={}",
                        if lease.cage.strict_mode {
                            "true"
                        } else {
                            "false"
                        }
                    );
                }
                _ => unreachable!("format validated before lease acquisition"),
            }
            lease_guard.disarm();
            Ok(ExitCode::SUCCESS)
        }
        BerthCommand::Shim {
            ingress_url,
            lease_id,
            work_session_id,
            cage_tz,
            cage_country,
            cage_strict,
            bind,
            rebind_file,
            ready_file,
        } => {
            let lease_token = read_lease_token_from_stdin_or_env()?;
            berth::berth::resolve_effective_isolation(&paths.state_dir, false)?;
            let (exec_os, exec_os_version, exec_arch) = detect_exec_os_identity();
            let mut handle = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
                bind_addr: bind,
                ingress_url,
                lease_id,
                lease_token,
                work_session_id,
                cage_tz,
                cage_country,
                cage_strict,
                rebind_file,
                ready_file: ready_file.clone(),
                upstream_timeout: std::time::Duration::from_secs(30),
                abort_retries_on_rebind: false,
                exec_os,
                exec_os_version,
                exec_arch,
                initial_account_id: None,
                platform: String::new(),
            })?;

            if ready_file.is_none() {
                let payload = berth::cage_shim::ReadyFilePayload {
                    listen_url: handle.listen_url(),
                    shim_token: handle.shim_token().to_string(),
                };
                println!("{}", serde_json::to_string(&payload)?);
                let _ = std::io::stdout().flush();
            }

            let term_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            #[cfg(unix)]
            {
                let _ = signal_hook::flag::register(
                    signal_hook::consts::SIGTERM,
                    std::sync::Arc::clone(&term_flag),
                );
                let _ = signal_hook::flag::register(
                    signal_hook::consts::SIGINT,
                    std::sync::Arc::clone(&term_flag),
                );
            }
            while !term_flag.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            handle.shutdown();
            Ok(ExitCode::SUCCESS)
        }
        BerthCommand::Launch {
            agent,
            key,
            account,
            allow_localhost,
            allow_mh,
            tools_mode,
            no_tools,
            no_host_sessions,
            session_id,
            dry_run,
            auto_rebind,
            agent_args,
        } => cmd_berth_launch(
            &paths,
            &agent,
            key.as_deref(),
            account.as_deref(),
            None,
            allow_localhost,
            ToolLaunchCliOptions {
                allow_mh,
                tools_mode,
                no_tools,
            },
            no_host_sessions,
            session_id.as_deref(),
            dry_run,
            auto_rebind,
            &agent_args,
            json_mode,
        ),
    }
}

fn cmd_top_level_launch(
    agent: &str,
    args: AgentLaunchArgs,
    passthrough_args: &[String],
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    cmd_berth_launch(
        &paths,
        agent,
        args.key.as_deref(),
        args.account.as_deref(),
        args.zone.as_deref(),
        args.allow_localhost,
        ToolLaunchCliOptions {
            allow_mh: args.allow_mh,
            tools_mode: args.tools_mode,
            no_tools: args.no_tools,
        },
        args.no_host_sessions,
        args.work_session.as_deref(),
        args.dry_run,
        args.auto_rebind,
        passthrough_args,
        json_mode,
    )
}

fn validate_supported_host_tool(raw: &str) -> anyhow::Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mh" | "meshharbor" => Ok("meshharbor"),
        other => anyhow::bail!(
            "unsupported host-socket tool `{other}` (currently supported: `mh` / `meshharbor`)"
        ),
    }
}

fn split_peer_selectors(inputs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in inputs {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_ascii_lowercase());
            }
        }
    }
    out
}

fn push_unique_ci(list: &mut Vec<String>, item: &str) {
    if !list
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(item))
    {
        list.push(item.to_string());
    }
}

fn remove_ci(list: &mut Vec<String>, item: &str) {
    list.retain(|existing| !existing.eq_ignore_ascii_case(item));
}

fn format_ops_list(ops: &std::collections::BTreeSet<berth::tool_policy::MeshOp>) -> String {
    if ops.is_empty() {
        "(none)".to_string()
    } else {
        ops.iter()
            .map(|o| o.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn cmd_tools(command: ToolsCommand, json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let config_dir = paths
        .config_file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    match command {
        ToolsCommand::Enable {
            tool,
            mode,
            ops,
            deny_ops,
            allow_peers,
            deny_peers,
            users,
            clear_peers,
        } => {
            let canonical_tool = validate_supported_host_tool(&tool)?;
            let mut cfg =
                berth::tool_policy::load_tools_config_verified(&config_dir)?.unwrap_or_default();
            if let Some(m) = mode {
                let parsed_mode = berth::tool_policy::parse_tools_mode(&m)?;
                if parsed_mode == berth::tool_policy::ToolsMode::Off {
                    anyhow::bail!(
                        "`--mode off` cannot be used with `bh tools enable` (use `bh tools disable {canonical_tool}` or `bh tools set-mode off`)"
                    );
                }
                cfg.tools.mode = parsed_mode;
            } else if cfg.tools.mode == berth::tool_policy::ToolsMode::Off {
                cfg.tools.mode = berth::tool_policy::ToolsMode::FleetDev;
            }
            cfg.meshharbor.enabled = true;
            cfg.meshharbor.auto_discover = true;

            if !ops.is_empty() {
                let mut next_allowed = std::collections::BTreeSet::new();
                for spec in &ops {
                    for op in berth::tool_policy::parse_mesh_ops_spec(spec)? {
                        next_allowed.insert(op);
                    }
                }
                // Preserve existing `denied_ops`: explicit un-denying belongs to `bh tools allow-op`.
                cfg.meshharbor.allowed_ops = next_allowed;
            }
            for spec in &deny_ops {
                for op in berth::tool_policy::parse_mesh_ops_spec(spec)? {
                    cfg.meshharbor.denied_ops.insert(op);
                }
            }
            if !allow_peers.is_empty() {
                let selectors = split_peer_selectors(&allow_peers);
                if selectors.is_empty() {
                    anyhow::bail!(
                        "--allow-peer requires at least one non-empty peer alias or agent_id"
                    );
                }
                let mut next_allowed_peers = Vec::new();
                for p in selectors {
                    push_unique_ci(&mut next_allowed_peers, &p);
                }
                // Preserve existing `denied_peers`: explicit un-denying belongs to `bh tools allow-peer`.
                cfg.meshharbor.allowed_peers = next_allowed_peers;
            }
            if !deny_peers.is_empty() {
                let selectors = split_peer_selectors(&deny_peers);
                if selectors.is_empty() {
                    anyhow::bail!(
                        "--deny-peer requires at least one non-empty peer alias or agent_id"
                    );
                }
                // Preserve `allowed_peers` intact: deny-first precedence handles overlap,
                // whereas removing the last entry would turn `allowed_peers = []` into "allow all".
                for p in selectors {
                    push_unique_ci(&mut cfg.meshharbor.denied_peers, &p);
                }
            }
            if !users.is_empty() {
                cfg.meshharbor.allowed_users = users;
            }
            let cleared_count = if clear_peers {
                let n = cfg.meshharbor.peers.len();
                cfg.meshharbor.peers.clear();
                n
            } else {
                0
            };

            let saved_path = berth::tool_policy::save_tools_config_atomic(&config_dir, &cfg)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "tool": canonical_tool,
                        "config_path": saved_path,
                        "mode": cfg.tools.mode,
                        "cleared_static_peers": cleared_count,
                        "meshharbor": cfg.meshharbor,
                    }))?
                );
            } else {
                println!(
                    "Enabled host-socket tool `{canonical_tool}` in {}",
                    saved_path.display()
                );
                println!("  mode             {}", cfg.tools.mode);
                println!("  auto_discover    {}", cfg.meshharbor.auto_discover);
                println!(
                    "  allowed_ops      {}",
                    format_ops_list(&cfg.meshharbor.allowed_ops)
                );
                println!(
                    "  denied_ops       {}",
                    format_ops_list(&cfg.meshharbor.denied_ops)
                );
                println!(
                    "  allowed_peers    {}",
                    if cfg.meshharbor.allowed_peers.is_empty() {
                        "* (all non-self, non-denied peers)".to_string()
                    } else {
                        cfg.meshharbor.allowed_peers.join(", ")
                    }
                );
                println!(
                    "  denied_peers     {}",
                    if cfg.meshharbor.denied_peers.is_empty() {
                        "(none)".to_string()
                    } else {
                        cfg.meshharbor.denied_peers.join(", ")
                    }
                );
                if clear_peers {
                    println!("  cleared_pins     {cleared_count}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsCommand::Disable { tool } => {
            let canonical_tool = validate_supported_host_tool(&tool)?;
            let mut cfg = berth::tool_policy::load_tools_config_verified(&config_dir)?
                .unwrap_or_else(|| {
                    let mut c = berth::tool_policy::ToolsConfigFile::default();
                    c.tools.mode = berth::tool_policy::ToolsMode::Off;
                    c
                });
            cfg.meshharbor.enabled = false;
            let saved_path = berth::tool_policy::save_tools_config_atomic(&config_dir, &cfg)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "tool": canonical_tool,
                        "enabled": false,
                        "config_path": saved_path,
                    }))?
                );
            } else {
                println!(
                    "Disabled host-socket tool `{canonical_tool}` in {}",
                    saved_path.display()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsCommand::AllowOp { ops } => {
            let existing = berth::tool_policy::load_tools_config_verified(&config_dir)?;
            let created_fresh = existing.is_none();
            let mut cfg = existing.unwrap_or_else(|| {
                // Never implicitly enable unrestricted discovery or unrelated ops on first run.
                let mut c = berth::tool_policy::ToolsConfigFile::default();
                c.tools.mode = berth::tool_policy::ToolsMode::Off;
                c.meshharbor.enabled = false;
                c.meshharbor.auto_discover = false;
                c.meshharbor.allowed_ops.clear();
                c
            });
            let mut updated = Vec::new();
            for spec in &ops {
                for op in berth::tool_policy::parse_mesh_ops_spec(spec)? {
                    cfg.meshharbor.allowed_ops.insert(op);
                    cfg.meshharbor.denied_ops.remove(&op);
                    if !updated.contains(&op) {
                        updated.push(op);
                    }
                }
            }
            let saved_path = berth::tool_policy::save_tools_config_atomic(&config_dir, &cfg)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "mode": cfg.tools.mode,
                        "auto_discover": cfg.meshharbor.auto_discover,
                        "allowed_ops": cfg.meshharbor.allowed_ops,
                        "denied_ops": cfg.meshharbor.denied_ops,
                        "config_path": saved_path,
                    }))?
                );
            } else {
                println!(
                    "Allowed MeshHarbor op(s) [{}] in {}",
                    updated
                        .iter()
                        .map(|o| o.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    saved_path.display()
                );
                println!(
                    "  allowed_ops      {}",
                    format_ops_list(&cfg.meshharbor.allowed_ops)
                );
                println!(
                    "  denied_ops       {}",
                    format_ops_list(&cfg.meshharbor.denied_ops)
                );
                if created_fresh || cfg.tools.mode == berth::tool_policy::ToolsMode::Off {
                    println!(
                        "  note             tools mode is `{}` (run `bh tools enable mh` to activate)",
                        cfg.tools.mode
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsCommand::DenyOp { ops } => {
            let mut cfg = berth::tool_policy::load_tools_config_verified(&config_dir)?
                .unwrap_or_else(|| {
                    let mut c = berth::tool_policy::ToolsConfigFile::default();
                    c.tools.mode = berth::tool_policy::ToolsMode::Off;
                    c.meshharbor.enabled = false;
                    c.meshharbor.auto_discover = false;
                    c
                });
            let mut updated = Vec::new();
            for spec in &ops {
                for op in berth::tool_policy::parse_mesh_ops_spec(spec)? {
                    cfg.meshharbor.denied_ops.insert(op);
                    if !updated.contains(&op) {
                        updated.push(op);
                    }
                }
            }
            let saved_path = berth::tool_policy::save_tools_config_atomic(&config_dir, &cfg)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "allowed_ops": cfg.meshharbor.allowed_ops,
                        "denied_ops": cfg.meshharbor.denied_ops,
                        "config_path": saved_path,
                    }))?
                );
            } else {
                println!(
                    "Denied MeshHarbor op(s) [{}] in {}",
                    updated
                        .iter()
                        .map(|o| o.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    saved_path.display()
                );
                println!(
                    "  allowed_ops      {}",
                    format_ops_list(&cfg.meshharbor.allowed_ops)
                );
                println!(
                    "  denied_ops       {}",
                    format_ops_list(&cfg.meshharbor.denied_ops)
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsCommand::AllowPeer { peers, only, all } => {
            let existing = berth::tool_policy::load_tools_config_verified(&config_dir)?;
            let created_fresh = existing.is_none();
            let mut cfg = existing.unwrap_or_else(|| {
                let mut c = berth::tool_policy::ToolsConfigFile::default();
                c.tools.mode = berth::tool_policy::ToolsMode::Off;
                c.meshharbor.enabled = false;
                c.meshharbor.auto_discover = false;
                c
            });
            if all {
                cfg.meshharbor.allowed_peers.clear();
            } else {
                let selectors = split_peer_selectors(&peers);
                if selectors.is_empty() {
                    anyhow::bail!("expected at least one non-empty peer alias or agent_id");
                }
                if only {
                    // `--only` replaces `allowed_peers` instead of appending to prior entries.
                    let mut next_allowed = Vec::new();
                    for p in &selectors {
                        remove_ci(&mut cfg.meshharbor.denied_peers, p);
                        push_unique_ci(&mut next_allowed, p);
                    }
                    cfg.meshharbor.allowed_peers = next_allowed;
                } else {
                    let had_allowlist = !cfg.meshharbor.allowed_peers.is_empty();
                    for p in &selectors {
                        remove_ci(&mut cfg.meshharbor.denied_peers, p);
                        if had_allowlist || created_fresh {
                            push_unique_ci(&mut cfg.meshharbor.allowed_peers, p);
                        }
                    }
                }
            }
            let saved_path = berth::tool_policy::save_tools_config_atomic(&config_dir, &cfg)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "mode": cfg.tools.mode,
                        "auto_discover": cfg.meshharbor.auto_discover,
                        "allowed_peers": cfg.meshharbor.allowed_peers,
                        "denied_peers": cfg.meshharbor.denied_peers,
                        "config_path": saved_path,
                    }))?
                );
            } else {
                println!(
                    "Updated MeshHarbor peer allowlist/denylist in {}",
                    saved_path.display()
                );
                println!(
                    "  allowed_peers    {}",
                    if cfg.meshharbor.allowed_peers.is_empty() {
                        "* (all non-self, non-denied peers)".to_string()
                    } else {
                        cfg.meshharbor.allowed_peers.join(", ")
                    }
                );
                println!(
                    "  denied_peers     {}",
                    if cfg.meshharbor.denied_peers.is_empty() {
                        "(none)".to_string()
                    } else {
                        cfg.meshharbor.denied_peers.join(", ")
                    }
                );
                if created_fresh || cfg.tools.mode == berth::tool_policy::ToolsMode::Off {
                    println!(
                        "  note             tools mode is `{}` (run `bh tools enable mh` to activate)",
                        cfg.tools.mode
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsCommand::DenyPeer { peers } => {
            let selectors = split_peer_selectors(&peers);
            if selectors.is_empty() {
                anyhow::bail!("expected at least one non-empty peer alias or agent_id");
            }
            let mut cfg = berth::tool_policy::load_tools_config_verified(&config_dir)?
                .unwrap_or_else(|| {
                    let mut c = berth::tool_policy::ToolsConfigFile::default();
                    c.tools.mode = berth::tool_policy::ToolsMode::Off;
                    c.meshharbor.enabled = false;
                    c.meshharbor.auto_discover = false;
                    c
                });
            // Do NOT remove from `allowed_peers`: deny-first precedence blocks the peer while
            // preventing removal of the sole allowlisted peer from accidentally opening the allowlist.
            for p in &selectors {
                push_unique_ci(&mut cfg.meshharbor.denied_peers, p);
            }
            let saved_path = berth::tool_policy::save_tools_config_atomic(&config_dir, &cfg)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "allowed_peers": cfg.meshharbor.allowed_peers,
                        "denied_peers": cfg.meshharbor.denied_peers,
                        "config_path": saved_path,
                    }))?
                );
            } else {
                println!(
                    "Denied MeshHarbor peer(s) [{}] in {}",
                    selectors.join(", "),
                    saved_path.display()
                );
                println!(
                    "  denied_peers     {}",
                    cfg.meshharbor.denied_peers.join(", ")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsCommand::RegisterMh {
            peer,
            alias,
            mode,
            users,
            no_pty,
            no_default,
        } => {
            let mut registered = berth::mh_adapter::discover_peer_for_registration_blocking(
                &peer,
                alias.as_deref(),
            )?;
            if !users.is_empty() {
                registered.allowed_users = users;
            }
            if no_pty {
                registered
                    .operations
                    .remove(&berth::tool_policy::MeshOp::SshPty);
            }
            if no_default {
                registered.default_enabled = false;
            }
            let mut cfg =
                berth::tool_policy::load_tools_config_verified(&config_dir)?.unwrap_or_default();
            if let Some(m) = mode {
                cfg.tools.mode = berth::tool_policy::parse_tools_mode(&m)?;
            } else if cfg.tools.mode == berth::tool_policy::ToolsMode::Off {
                cfg.tools.mode = berth::tool_policy::ToolsMode::FleetDev;
            }
            let alias_key = registered.alias.clone();
            cfg.meshharbor
                .peers
                .insert(alias_key.clone(), registered.clone());
            let saved_path = berth::tool_policy::save_tools_config_atomic(&config_dir, &cfg)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "config_path": saved_path,
                        "mode": cfg.tools.mode,
                        "alias": alias_key,
                        "peer": registered,
                    }))?
                );
            } else {
                println!(
                    "Registered MeshHarbor peer `{alias_key}` in {}",
                    saved_path.display()
                );
                println!("  mode             {}", cfg.tools.mode);
                println!("  tenant_id        {}", registered.tenant_id);
                println!("  agent_id         {}", registered.agent_id);
                println!("  host_key_sha256  {}", registered.host_key_sha256);
                println!("  default_enabled  {}", registered.default_enabled);
                println!(
                    "  operations       {}",
                    registered
                        .operations
                        .iter()
                        .map(|o| o.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsCommand::List => {
            let cfg_path = berth::tool_policy::tools_config_path(&config_dir);
            let cfg = berth::tool_policy::load_tools_config_verified(&config_dir)?;
            let state_dir = paths.state_dir.clone();
            let real_home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
            let resolved = berth::tool_policy::resolve_session_tool_policy(
                &berth::tool_policy::PolicyResolveInput {
                    session_id: "tools-list-probe".into(),
                    account_key: "tools-list-probe".into(),
                    config_dir: &config_dir,
                    state_dir: &state_dir,
                    real_home: &real_home,
                    workspace_root: &cwd,
                    cli_no_tools: false,
                    cli_mode_override: None,
                    cli_allow_mh: &[],
                },
            )?;
            let effective_active = resolved.is_active();
            let effective_ops = &resolved.effective_tool_ops;
            let auto_effective = effective_active && resolved.meshharbor_auto.is_some();
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "config_path": cfg_path,
                        "configured": cfg.is_some(),
                        "effective_active": effective_active,
                        "effective_ops": effective_ops.iter().map(|o| o.as_str()).collect::<Vec<_>>(),
                        "auto_discover_active": auto_effective,
                        "active_static_pins": resolved.active_peers.keys().cloned().collect::<Vec<_>>(),
                        "config": cfg,
                    }))?
                );
            } else if let Some(cfg) = cfg {
                println!(
                    "Typed Tool Broker ({}) — mode={}, max_concurrent_ops={}",
                    cfg_path.display(),
                    cfg.tools.mode,
                    cfg.tools.max_concurrent_ops
                );
                println!(
                    "  [meshharbor]     enabled={}, auto_discover={}, auto_discover_active={}, effective_active={}",
                    cfg.meshharbor.enabled,
                    cfg.meshharbor.auto_discover,
                    auto_effective,
                    effective_active
                );
                let active_pins: Vec<&str> =
                    resolved.active_peers.keys().map(String::as_str).collect();
                println!(
                    "  active_pins      {}",
                    if active_pins.is_empty() {
                        "(none)".to_string()
                    } else {
                        active_pins.join(", ")
                    }
                );
                println!(
                    "  allowed_ops      {}",
                    format_ops_list(&cfg.meshharbor.allowed_ops)
                );
                println!(
                    "  denied_ops       {}",
                    format_ops_list(&cfg.meshharbor.denied_ops)
                );
                println!("  effective_ops    {}", format_ops_list(effective_ops));
                println!(
                    "  allowed_peers    {}",
                    if cfg.meshharbor.allowed_peers.is_empty() {
                        "* (all non-self, non-denied peers)".to_string()
                    } else {
                        cfg.meshharbor.allowed_peers.join(", ")
                    }
                );
                println!(
                    "  denied_peers     {}",
                    if cfg.meshharbor.denied_peers.is_empty() {
                        "(none)".to_string()
                    } else {
                        cfg.meshharbor.denied_peers.join(", ")
                    }
                );
                if !cfg.meshharbor.allowed_users.is_empty() {
                    println!(
                        "  allowed_users    {}",
                        cfg.meshharbor.allowed_users.join(", ")
                    );
                }
                if cfg.meshharbor.peers.is_empty() {
                    if auto_effective {
                        println!("  static_pins      (none; live peer auto-discovery active)");
                    } else {
                        println!(
                            "  static_pins      (none; run `bh tools enable mh` or `bh tools register-mh <peer>`)"
                        );
                    }
                } else {
                    println!("  static_pins ({}):", cfg.meshharbor.peers.len());
                    for (alias, peer) in &cfg.meshharbor.peers {
                        let ops: Vec<&str> = peer.operations.iter().map(|o| o.as_str()).collect();
                        println!(
                            "    {alias:<16} default={:<5} agent={} key={} ops=[{}]",
                            peer.default_enabled,
                            peer.agent_id,
                            peer.host_key_sha256,
                            ops.join(",")
                        );
                    }
                }
            } else {
                println!(
                    "No tools.toml configured at {} (run `bh tools enable mh` to enable MeshHarbor auto-discovery).",
                    cfg_path.display()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsCommand::Revoke { alias, unpin_only } => {
            let mut cfg = berth::tool_policy::load_tools_config_verified(&config_dir)?
                .ok_or_else(|| anyhow::anyhow!("no tools.toml found to revoke `{alias}` from"))?;
            let needle = alias.trim().to_ascii_lowercase();
            let key_to_remove = cfg
                .meshharbor
                .peers
                .keys()
                .find(|k| k.to_ascii_lowercase() == needle)
                .cloned();
            let Some(removed_key) = key_to_remove else {
                anyhow::bail!("peer alias `{alias}` is not registered in tools.toml");
            };
            let removed_peer = cfg.meshharbor.peers.remove(&removed_key);
            let mut added_to_denylist = false;
            if cfg.meshharbor.auto_discover && !unpin_only {
                if let Some(peer) = removed_peer.as_ref() {
                    push_unique_ci(
                        &mut cfg.meshharbor.denied_peers,
                        &removed_key.to_ascii_lowercase(),
                    );
                    if !peer.agent_id.trim().is_empty() {
                        push_unique_ci(
                            &mut cfg.meshharbor.denied_peers,
                            &peer.agent_id.trim().to_ascii_lowercase(),
                        );
                    }
                    added_to_denylist = true;
                }
            }
            let saved_path = berth::tool_policy::save_tools_config_atomic(&config_dir, &cfg)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "revoked": removed_key,
                        "added_to_denied_peers": added_to_denylist,
                        "denied_peers": cfg.meshharbor.denied_peers,
                        "config_path": saved_path,
                    }))?
                );
            } else if added_to_denylist {
                println!(
                    "Revoked MeshHarbor peer `{removed_key}` and added its immutable agent_id to denied_peers in {}",
                    saved_path.display()
                );
            } else {
                println!(
                    "Removed static MeshHarbor pin `{removed_key}` from {}",
                    saved_path.display()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        ToolsCommand::SetMode { mode } => {
            let parsed = berth::tool_policy::parse_tools_mode(&mode)?;
            let mut cfg =
                berth::tool_policy::load_tools_config_verified(&config_dir)?.unwrap_or_default();
            cfg.tools.mode = parsed;
            let saved_path = berth::tool_policy::save_tools_config_atomic(&config_dir, &cfg)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "mode": parsed,
                        "config_path": saved_path,
                    }))?
                );
            } else {
                println!(
                    "Updated Typed Tool Broker mode to `{parsed}` in {}",
                    saved_path.display()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust Cross-Platform Session Manager & 4-Backend Vault Commands
// ---------------------------------------------------------------------------

fn resolve_unified_session(
    paths: &berth::berth::BerthPaths,
    selector: &str,
    from_origin: Option<&str>,
    require_local_source: bool,
) -> anyhow::Result<berth::session_hub::UnifiedSessionRow> {
    let (provider_hint, raw_id) = match selector.split_once('/') {
        Some((p, id))
            if !p.is_empty()
                && !id.is_empty()
                && !selector.starts_with('/')
                && !selector.starts_with('.') =>
        {
            (Some(p), id)
        }
        _ => (None, selector),
    };
    if !require_local_source && (raw_id.starts_with("vlt_") || raw_id.starts_with("loc_")) {
        if let Some(orig) = from_origin {
            let want = orig.trim().to_ascii_lowercase();
            if matches!(want.as_str(), "host" | "cage") {
                anyhow::bail!(
                    "immutable vault/store ID `{raw_id}` cannot be combined with `--from {want}` (omit `--from` or use `--from cloud` / `--from store`)"
                );
            }
        }
    }
    let discovery = berth::session_hub::discover_unified_sessions(paths, true, provider_hint);
    let mut matches: Vec<berth::session_hub::UnifiedSessionRow> = discovery
        .rows
        .into_iter()
        .filter(|r| {
            if let Some(orig) = from_origin {
                let want = orig.trim().to_ascii_lowercase();
                if r.origin.short_tag().to_ascii_lowercase() != want {
                    return false;
                }
            }
            r.session_id == raw_id
                || r.vault_id.as_deref() == Some(raw_id)
                || r.session_id.starts_with(raw_id)
                || r.vault_id.as_deref().is_some_and(|v| v.starts_with(raw_id))
        })
        .collect();

    if require_local_source && matches.iter().any(|r| r.source_path.is_some()) {
        matches.retain(|r| r.source_path.is_some());
    }

    // When the caller explicitly requested an immutable vault ID (`vlt_*` or `loc_*`) and did NOT
    // require a live local source (e.g. `bh restore vlt_...` or `bh resume vlt_...`), ALWAYS prefer
    // the immutable CloudVault / LocalStore object over any live Host/Cage session row that inherited
    // the vault_id badge during discovery!
    if !require_local_source {
        let vault_exact: Vec<_> = matches
            .iter()
            .filter(|r| {
                r.vault_id.as_deref() == Some(raw_id)
                    && matches!(
                        r.origin,
                        berth::session_hub::SessionOrigin::CloudVault(_)
                            | berth::session_hub::SessionOrigin::LocalStore(_)
                    )
            })
            .cloned()
            .collect();
        if vault_exact.len() == 1 {
            return Ok(vault_exact.into_iter().next().unwrap());
        }
        if raw_id.starts_with("vlt_") || raw_id.starts_with("loc_") {
            let vault_only: Vec<_> = matches
                .iter()
                .filter(|r| {
                    matches!(
                        r.origin,
                        berth::session_hub::SessionOrigin::CloudVault(_)
                            | berth::session_hub::SessionOrigin::LocalStore(_)
                    )
                })
                .cloned()
                .collect();
            if !vault_only.is_empty() {
                matches = vault_only;
            }
        }
    }

    match matches.len() {
        0 => anyhow::bail!(
            "session `{selector}` not found across host, Berth cages, or Cloud Vault (run `bh ls -a`)"
        ),
        1 => Ok(matches.into_iter().next().unwrap()),
        _ => {
            // 1. Exact vault_id match on an immutable vault record always wins unambiguously.
            if let Some(exact_vault) = matches.iter().find(|r| {
                r.vault_id.as_deref() == Some(raw_id)
                    && matches!(
                        r.origin,
                        berth::session_hub::SessionOrigin::CloudVault(_)
                            | berth::session_hub::SessionOrigin::LocalStore(_)
                    )
            }) {
                return Ok(exact_vault.clone());
            }
            // 2. If only one local host/cage source has exact session_id (and others are vault copies), prefer the live local session.
            let exact_locals: Vec<_> = matches
                .iter()
                .filter(|r| r.session_id == raw_id && r.source_path.is_some())
                .collect();
            if exact_locals.len() == 1 {
                return Ok(exact_locals[0].clone());
            }
            // 3. Otherwise if exact match is unique, pick it.
            let exacts: Vec<_> = matches
                .iter()
                .filter(|r| r.session_id == raw_id || r.vault_id.as_deref() == Some(raw_id))
                .collect();
            if exacts.len() == 1 {
                return Ok(exacts[0].clone());
            }
            let list = matches
                .iter()
                .take(8)
                .map(|r| {
                    format!(
                        "  - {}  [{}]  {}",
                        r.session_id,
                        r.origin.short_tag(),
                        r.display_title()
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            anyhow::bail!(
                "session `{selector}` is ambiguous across multiple origins; disambiguate with `--from host|cage:<key>|cloud`:\n{list}"
            );
        }
    }
}

fn cmd_ls_native(
    all: bool,
    agent: Option<&str>,
    query: Option<&str>,
    cloud: bool,
    dir: Option<&Path>,
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    match berth::session_hub::run_ls_command(&paths, all, dir, agent, query, cloud, json_mode)? {
        berth::session_hub::TuiAction::Quit => Ok(ExitCode::SUCCESS),
        berth::session_hub::TuiAction::Resume { row, target_agent } => {
            let sid = row.vault_id.as_deref().unwrap_or(&row.session_id);
            cmd_session_resume_native(
                sid,
                Some(target_agent),
                dir,
                Some(&row.origin.short_tag()),
                None,
                None,
                None,
                None,
                false,
                false,
                false,
                &[],
                false,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_save_native(
    session_id: &str,
    title: Option<&str>,
    description: Option<&str>,
    encrypt: bool,
    passphrase: Option<&str>,
    no_redact: bool,
    pin: bool,
    store: Option<&str>,
    from: Option<&str>,
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let row = resolve_unified_session(&paths, session_id, from, true)?;
    let src = row.source_path.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "session `{session_id}` is already stored in Cloud Vault ({})",
            row.vault_id.as_deref().unwrap_or("-")
        )
    })?;
    let berth_cfg = berth::berth::load_config(&paths).ok().flatten();
    let final_title = title.unwrap_or(&row.display_title()).to_string();
    let (saved, quota, built) = berth::vault_sync::save_session_file_to_store_anchored(
        &paths,
        berth_cfg.as_ref(),
        &row.provider,
        &row.session_id,
        &row.origin.short_tag(),
        src,
        row.cage_home_root.as_deref(),
        &final_title,
        description.unwrap_or(""),
        &row.workspace,
        &row.git_branch,
        row.message_count,
        encrypt,
        passphrase,
        no_redact,
        store,
        pin,
    )?;

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "saved": saved,
                "quota": quota,
                "redaction": built.manifest.redaction,
            }))?
        );
    } else {
        println!(
            "Saved {} ({} -> {}, {} secrets scrubbed{})",
            saved.vault_id,
            berth::vault_sync::format_bytes_human(saved.raw_bytes),
            berth::vault_sync::format_bytes_human(saved.stored_bytes),
            built.manifest.redaction.total_redactions,
            if saved.encrypted { ", E2EE age" } else { "" },
        );
        if let Some(q) = quota {
            println!(
                "Vault quota: {}",
                berth::vault_sync::render_quota_bar(q.used_bytes, q.quota_bytes, 24)
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

struct PendingSessionMaterialization {
    row: berth::session_hub::UnifiedSessionRow,
    target_agent: &'static str,
    decryption: berth::bundle::BundleDecryption,
    passthrough_args: Vec<String>,
}

/// Combines native resume flags with passthrough CLI args.
/// For Codex, when the caller passes `exec ...` after `--`, emits `codex exec resume <sid> ...`
/// so non-interactive resumed runs work natively!
fn build_resumed_agent_args(
    target_agent: &str,
    native_resume_args: &[String],
    passthrough_args: &[String],
) -> Vec<String> {
    if target_agent == "codex"
        && native_resume_args.first().map(String::as_str) == Some("resume")
        && passthrough_args.first().map(String::as_str) == Some("exec")
    {
        let mut out = Vec::with_capacity(native_resume_args.len() + passthrough_args.len());
        out.push("exec".to_string());
        out.extend(native_resume_args.iter().cloned());
        out.extend(passthrough_args.iter().skip(1).cloned());
        return out;
    }
    let mut out = native_resume_args.to_vec();
    out.extend(passthrough_args.iter().cloned());
    out
}

/// RAII guard ensuring an acquired Berth lease is ALWAYS released on any early error or return.
struct OwnedLeaseGuard {
    config: berth::berth::BerthConfig,
    bearer_token: String,
    lease_id: std::sync::Arc<std::sync::Mutex<String>>,
    released: bool,
}

impl OwnedLeaseGuard {
    fn new(config: berth::berth::BerthConfig, bearer_token: String, lease_id: String) -> Self {
        Self {
            config,
            bearer_token,
            lease_id: std::sync::Arc::new(std::sync::Mutex::new(lease_id)),
            released: false,
        }
    }

    fn lease_id_handle(&self) -> std::sync::Arc<std::sync::Mutex<String>> {
        std::sync::Arc::clone(&self.lease_id)
    }

    /// Disarms automatic release on drop (used when handing off a standalone `bh lease` to caller).
    fn disarm(&mut self) {
        self.released = true;
    }

    /// Releases the Berth Central lease and returns `true` ONLY when `release_lease_with_token`
    /// succeeded (`Ok(())`) or was already confirmed released.
    fn release_now(&mut self) -> bool {
        if self.released {
            return true;
        }
        let current_lease_id = self
            .lease_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match berth::berth::release_lease_with_token(
            &self.config,
            &self.bearer_token,
            &current_lease_id,
        ) {
            Ok(()) => {
                self.released = true;
                true
            }
            Err(_) => false,
        }
    }
}

impl Drop for OwnedLeaseGuard {
    fn drop(&mut self) {
        let _ = self.release_now();
    }
}

/// Optional lease re-acquisition recipe used by [`LeaseRenewalHandle`] when a host sleeps past
/// the 15-minute lease TTL and the server returns `404`/`409`/`410` or structured
/// `403 EDGE_LEASE_REVOKED` on renewal.
///
/// Immutable identity pins (`pinned_account_id`, `pinned_cage_id`, `pinned_landing_node_id`,
/// `expected_region`) guarantee renewal and reacquisition NEVER silently switch account, cage,
/// landing node, or regional profile inside a running Micro-VM.
struct LeaseReacquireSpec {
    lease_id_slot: std::sync::Arc<std::sync::Mutex<String>>,
    base_request: berth::berth::LeaseRequest,
    pinned_account_id: Option<i64>,
    pinned_cage_id: Option<String>,
    pinned_landing_node_id: Option<i64>,
    /// Expected `(timezone, locale, country_code)` bound to the running VM.
    /// Any renewal or re-acquisition returning a different region revokes the
    /// lease token fail-closed so the guest never silently drifts out of sync.
    expected_region: Option<(String, String, String)>,
}

fn lease_region_drifted(
    expected: &(String, String, String),
    cage: &berth::berth::LeaseCageProfile,
) -> bool {
    cage.timezone != expected.0 || cage.locale != expected.1 || cage.country_code != expected.2
}

impl LeaseReacquireSpec {
    /// Returns a reason string if any required immutable VM identity pin is missing,
    /// enforcing fail-closed behavior so automatic reacquisition can never run unpinned.
    fn missing_immutable_pins(&self) -> Option<&'static str> {
        if !self.pinned_account_id.is_some_and(|id| id > 0) {
            return Some("missing pinned_account_id");
        }
        if !self
            .pinned_cage_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            return Some("missing pinned_cage_id");
        }
        if !self.pinned_landing_node_id.is_some_and(|id| id > 0) {
            return Some("missing pinned_landing_node_id");
        }
        None
    }
}

/// Verifies that a renewed or reacquired lease preserves every immutable identity pin
/// (account, cage, landing node, and regional cohort) bound to the running VM.
fn lease_identity_drift_reason(
    spec: &LeaseReacquireSpec,
    resp: &berth::berth::LeaseResponse,
) -> Option<String> {
    if let Some(missing) = spec.missing_immutable_pins() {
        return Some(missing.to_string());
    }
    let expected_acct = spec.pinned_account_id.unwrap();
    if resp.account_id != Some(expected_acct) {
        return Some(format!(
            "account_id shifted ({expected_acct} -> {:?})",
            resp.account_id
        ));
    }
    let expected_cage = spec.pinned_cage_id.as_deref().unwrap().trim();
    if resp.cage.cage_id.trim() != expected_cage {
        return Some(format!(
            "cage_id shifted ({expected_cage} -> {})",
            resp.cage.cage_id
        ));
    }
    let expected_landing = spec.pinned_landing_node_id.unwrap();
    if resp.landing_node_id() != Some(expected_landing) {
        return Some(format!(
            "landing_node_id shifted ({expected_landing} -> {:?})",
            resp.landing_node_id()
        ));
    }
    if let Some(ref expected_region) = spec.expected_region
        && lease_region_drifted(expected_region, &resp.cage)
    {
        return Some(format!(
            "regional profile shifted ({} / {} / {} -> {} / {} / {})",
            expected_region.0,
            expected_region.1,
            expected_region.2,
            resp.cage.timezone,
            resp.cage.locale,
            resp.cage.country_code
        ));
    }
    None
}

/// Returns true ONLY when a 403 renewal body carries the structured `EDGE_LEASE_REVOKED` reason
/// (never matching `EDGE_LEASE_FORBIDDEN` or unstructured text).
fn is_structured_lease_revoked_403(body: &str) -> bool {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(body.trim()) else {
        return false;
    };
    let matches_revoked = |s: &str| s.trim().eq_ignore_ascii_case("EDGE_LEASE_REVOKED");
    if json
        .get("reason")
        .and_then(|v| v.as_str())
        .is_some_and(matches_revoked)
        || json
            .get("code")
            .and_then(|v| v.as_str())
            .is_some_and(matches_revoked)
    {
        return true;
    }
    if let Some(err_obj) = json.get("error").and_then(|v| v.as_object()) {
        return err_obj
            .get("reason")
            .and_then(|v| v.as_str())
            .is_some_and(matches_revoked)
            || err_obj
                .get("code")
                .and_then(|v| v.as_str())
                .is_some_and(matches_revoked);
    }
    false
}

struct RenewalWakeState {
    stop: bool,
    failover_requested: bool,
    exclude_ingress_node_id: Option<i64>,
    last_failed_node_id: Option<i64>,
    failover_generation: u64,
    last_failover_switched: bool,
    last_failover_at: Option<std::time::Instant>,
}

/// Bounded TTL memory of recently failed ingress node IDs so consecutive reactive failovers
/// within a short window avoid ping-ponging between two flaky ingress nodes.
struct RecentFailedIngressMemory {
    ttl: std::time::Duration,
    max_entries: usize,
    entries: Vec<(i64, std::time::Instant)>,
}

impl RecentFailedIngressMemory {
    fn new() -> Self {
        Self {
            ttl: std::time::Duration::from_secs(60),
            max_entries: 8,
            entries: Vec::new(),
        }
    }

    fn prune(&mut self, now: std::time::Instant) {
        self.entries
            .retain(|(_, ts)| now.saturating_duration_since(*ts) < self.ttl);
    }

    fn record_and_collect(&mut self, failed_id: i64, now: std::time::Instant) -> Vec<i64> {
        self.prune(now);
        if failed_id > 0 {
            self.entries.retain(|(id, _)| *id != failed_id);
            self.entries.insert(0, (failed_id, now));
            if self.entries.len() > self.max_entries {
                self.entries.truncate(self.max_entries);
            }
        }
        self.entries.iter().map(|(id, _)| *id).collect()
    }

    fn clear_older_keeping(&mut self, latest_id: Option<i64>) {
        match latest_id.filter(|&id| id > 0) {
            Some(keep) => self.entries.retain(|(id, _)| *id == keep),
            None => self.entries.clear(),
        }
    }
}

/// Background lease-renewal loop that keeps long-running interactive and `exec` agent sessions
/// alive across Berth Central's 15-minute lease expiry, host sleep/wake cycles, and pre-landing
/// ingress node failures by checking wall-clock UTC deadlines on short wake intervals, renewing
/// before expiry, hot-swapping both the lease token and ingress endpoint atomically, and
/// servicing single-flight reactive failover requests from [`CageShim`].
struct LeaseRenewalHandle {
    wake: std::sync::Arc<(std::sync::Mutex<RenewalWakeState>, std::sync::Condvar)>,
    updater: berth::cage_shim::LeaseTokenUpdater,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LeaseRenewalHandle {
    fn start(
        config: berth::berth::BerthConfig,
        bearer_token: String,
        initial_lease_id: String,
        initial_expires_at: String,
        updater: berth::cage_shim::LeaseTokenUpdater,
        reacquire: Option<LeaseReacquireSpec>,
    ) -> anyhow::Result<Self> {
        let wake = std::sync::Arc::new((
            std::sync::Mutex::new(RenewalWakeState {
                stop: false,
                failover_requested: false,
                exclude_ingress_node_id: None,
                last_failed_node_id: None,
                failover_generation: 0,
                last_failover_switched: false,
                last_failover_at: None,
            }),
            std::sync::Condvar::new(),
        ));

        let wake_bg = std::sync::Arc::clone(&wake);
        let updater_bg = updater.clone();
        let thread = std::thread::Builder::new()
            .name("ags-lease-renew".into())
            .spawn(move || {
                let parse_expiry = |exp_str: &str| -> Option<chrono::DateTime<chrono::Utc>> {
                    chrono::DateTime::parse_from_rfc3339(exp_str.trim())
                        .ok()
                        .map(|dt| dt.with_timezone(&chrono::Utc))
                };
                let compute_deadline = |exp_str: &str| -> chrono::DateTime<chrono::Utc> {
                    let now = chrono::Utc::now();
                    let rem_secs = parse_expiry(exp_str)
                        .map(|dt| (dt - now).num_seconds())
                        .unwrap_or(900);
                    let wait_secs = if rem_secs <= 0 {
                        0i64
                    } else if rem_secs <= 10 {
                        3i64
                    } else if rem_secs <= 180 {
                        // Short test lease: renew at ~55% of remaining TTL.
                        ((rem_secs as f64) * 0.55).max(3.0) as i64
                    } else {
                        // Production lease (e.g. 15m): renew 120s before expiry (at ~60-85% TTL).
                        (rem_secs - 120).min((rem_secs * 7) / 10).max(15)
                    };
                    now + chrono::Duration::seconds(wait_secs)
                };
                let finish_failover = |is_failover: bool, switched: bool| {
                    if !is_failover {
                        return;
                    }
                    let (lock, cvar) = &*wake_bg;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    guard.last_failed_node_id = guard.exclude_ingress_node_id;
                    guard.failover_requested = false;
                    guard.exclude_ingress_node_id = None;
                    guard.last_failover_switched = switched;
                    guard.last_failover_at = Some(std::time::Instant::now());
                    guard.failover_generation = guard.failover_generation.wrapping_add(1);
                    cvar.notify_all();
                };
                let release_unwanted_lease = |lease_id: &str| -> bool {
                    for attempt in 0..3 {
                        if berth::berth::release_lease_with_token(
                            &config,
                            &bearer_token,
                            lease_id,
                        )
                        .is_ok()
                        {
                            return true;
                        }
                        if attempt < 2 {
                            std::thread::sleep(std::time::Duration::from_millis(250));
                        }
                    }
                    false
                };
                let apply_lease_update = |resp: &berth::berth::LeaseResponse| -> Result<bool, ()> {
                    if resp.lease_id.trim().is_empty() || resp.lease_token.trim().is_empty() {
                        eprintln!(
                            "[berth] warning: lease response missing lease_id or lease_token; refusing partial credential install"
                        );
                        return Err(());
                    }
                    let Some((url, id, name)) = resp.primary_ingress() else {
                        eprintln!(
                            "[berth] warning: lease response missing valid ingress candidate; refusing partial credential install"
                        );
                        return Err(());
                    };
                    match updater_bg.update_lease_and_ingress(
                        resp.lease_id.trim().to_string(),
                        resp.lease_token.trim().to_string(),
                        resp.account_id,
                        Some((url, id)),
                    ) {
                        Ok(switched) => {
                            if switched {
                                let safe_origin = berth::berth::redact_url_origin(url);
                                if name.is_empty() {
                                    eprintln!(
                                        "[berth] switched pre-landing ingress -> {safe_origin}"
                                    );
                                } else {
                                    eprintln!(
                                        "[berth] switched pre-landing ingress -> {name} ({safe_origin})"
                                    );
                                }
                            }
                            Ok(switched)
                        }
                        Err(err) => {
                            eprintln!(
                                "[berth] warning: rejected invalid renewed ingress endpoint ({err}); refusing partial credential install"
                            );
                            Err(())
                        }
                    }
                };
                let mut current_lease_id = initial_lease_id;
                struct OrphanReleaseGuard {
                    config: berth::berth::BerthConfig,
                    bearer_token: String,
                    wake: std::sync::Arc<(
                        std::sync::Mutex<RenewalWakeState>,
                        std::sync::Condvar,
                    )>,
                    ids: Vec<String>,
                }
                impl OrphanReleaseGuard {
                    fn retry_once(&mut self) {
                        self.ids.retain(|orphan_id| {
                            berth::berth::release_lease_with_token(
                                &self.config,
                                &self.bearer_token,
                                orphan_id,
                            )
                            .is_err()
                        });
                    }
                    fn push_unique(&mut self, id: String) {
                        if !id.is_empty() && !self.ids.iter().any(|existing| existing == &id) {
                            self.ids.push(id);
                        }
                    }
                }
                impl Drop for OrphanReleaseGuard {
                    fn drop(&mut self) {
                        // Unconditionally mark wake state stopped and notify any concurrent
                        // reactive failover waiters on every terminal worker exit.
                        let (lock, cvar) = &*self.wake;
                        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        guard.stop = true;
                        guard.failover_requested = false;
                        guard.exclude_ingress_node_id = None;
                        guard.last_failover_switched = false;
                        cvar.notify_all();
                        drop(guard);
                        for orphan_id in &self.ids {
                            for attempt in 0..3 {
                                if berth::berth::release_lease_with_token(
                                    &self.config,
                                    &self.bearer_token,
                                    orphan_id,
                                )
                                .is_ok()
                                {
                                    break;
                                }
                                if attempt < 2 {
                                    std::thread::sleep(std::time::Duration::from_millis(250));
                                }
                            }
                        }
                    }
                }
                let mut pending_orphans = OrphanReleaseGuard {
                    config: config.clone(),
                    bearer_token: bearer_token.clone(),
                    wake: std::sync::Arc::clone(&wake_bg),
                    ids: Vec::new(),
                };
                let mut recent_failed_ingress = RecentFailedIngressMemory::new();
                let mut renew_deadline = compute_deadline(&initial_expires_at);
                // Cap each Condvar sleep to 15s so wall-clock UTC checks notice macOS/laptop sleep
                // immediately upon wake instead of waiting out the paused monotonic timer.
                const MAX_SLEEP_CHUNK: std::time::Duration = std::time::Duration::from_secs(15);
                loop {
                    // Best-effort retry releasing any previously rejected replacement leases
                    // whose initial DELETE attempts failed due to transient network errors.
                    if !pending_orphans.ids.is_empty() {
                        pending_orphans.retry_once();
                    }
                    let (is_failover, exclude_ingress_id) = loop {
                        let (lock, cvar) = &*wake_bg;
                        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.stop {
                            return;
                        }
                        if guard.failover_requested {
                            break (true, guard.exclude_ingress_node_id);
                        }
                        let now = chrono::Utc::now();
                        if now >= renew_deadline {
                            break (false, None);
                        }
                        let rem = (renew_deadline - now)
                            .to_std()
                            .unwrap_or(std::time::Duration::ZERO);
                        let sleep_for = rem.min(MAX_SLEEP_CHUNK);
                        let (guard_after, _) = cvar
                            .wait_timeout(guard, sleep_for)
                            .unwrap_or_else(|e| e.into_inner());
                        if guard_after.stop {
                            return;
                        }
                        if guard_after.failover_requested {
                            break (true, guard_after.exclude_ingress_node_id);
                        }
                    };
                    // If a concurrent periodic renewal already switched us away from the
                    // failed ingress node, satisfy the coalesced failover request immediately.
                    if is_failover
                        && let (Some(failed), Some(cur)) = (
                            exclude_ingress_id.filter(|&id| id > 0),
                            updater_bg.current_ingress_node_id(),
                        )
                        && cur != failed
                    {
                        finish_failover(true, true);
                        continue;
                    }
                    let mut renew_opts = berth::berth::RenewLeaseRequest::default();
                    if is_failover
                        && let Some(ex_id) = exclude_ingress_id.filter(|&id| id > 0)
                    {
                        renew_opts.exclude_ingress_node_ids = recent_failed_ingress
                            .record_and_collect(ex_id, std::time::Instant::now());
                    } else if let Some(ex_id) = exclude_ingress_id.filter(|&id| id > 0) {
                        renew_opts.exclude_ingress_node_ids.push(ex_id);
                    }
                    if let Some(ref spec) = reacquire {
                        let zp = spec.base_request.zone_preference.trim();
                        if !zp.is_empty() && !zp.eq_ignore_ascii_case("auto") {
                            renew_opts.preferred_zone_slug = Some(zp.to_string());
                        }
                    }
                    let mut renew_res = berth::berth::renew_lease_with_options(
                        &config,
                        &bearer_token,
                        &current_lease_id,
                        &renew_opts,
                    );
                    // If multi-entry exclusion memory exhausted all candidates on Central (503),
                    // drop older remembered IDs (keeping only the latest failed ingress) and retry once
                    // so a previously recovered ingress node can serve immediately.
                    if is_failover
                        && renew_opts.exclude_ingress_node_ids.len() > 1
                        && matches!(
                            renew_res,
                            Err(berth::berth::BerthError::ApiStatus { status: 503, .. })
                        )
                    {
                        recent_failed_ingress.clear_older_keeping(exclude_ingress_id);
                        renew_opts.exclude_ingress_node_ids = exclude_ingress_id
                            .filter(|&id| id > 0)
                            .into_iter()
                            .collect();
                        renew_res = berth::berth::renew_lease_with_options(
                            &config,
                            &bearer_token,
                            &current_lease_id,
                            &renew_opts,
                        );
                    }
                    match renew_res {
                        Ok(renewed) => {
                            if let Some(ref spec) = reacquire
                                && let Some(reason) = lease_identity_drift_reason(spec, &renewed)
                            {
                                updater_bg.revoke_lease_token();
                                finish_failover(is_failover, false);
                                let released = release_unwanted_lease(&renewed.lease_id);
                                if !released
                                    && let Ok(mut slot) = spec.lease_id_slot.lock()
                                {
                                    *slot = renewed.lease_id.clone();
                                }
                                eprintln!(
                                    "[berth] error: lease identity drifted during renewal ({reason}); lease token revoked fail-closed — re-launch session"
                                );
                                return;
                            }
                            match apply_lease_update(&renewed) {
                                Ok(switched) => {
                                    current_lease_id = renewed.lease_id.clone();
                                    if let Some(ref spec) = reacquire
                                        && let Ok(mut slot) = spec.lease_id_slot.lock()
                                    {
                                        *slot = current_lease_id.clone();
                                    }
                                    renew_deadline = compute_deadline(&renewed.expires_at);
                                    let effective_switched = switched
                                        || exclude_ingress_id.filter(|&id| id > 0).is_some_and(
                                            |ex| {
                                                updater_bg
                                                    .current_ingress_node_id()
                                                    .is_some_and(|cur| cur != ex)
                                            },
                                        );
                                    finish_failover(is_failover, effective_switched);
                                }
                                Err(()) => {
                                    finish_failover(is_failover, false);
                                    renew_deadline =
                                        chrono::Utc::now() + chrono::Duration::seconds(5);
                                }
                            }
                        }
                        Err(berth::berth::BerthError::ApiStatus { status, body, .. })
                            if matches!(status, 404 | 409 | 410)
                                || (status == 403 && is_structured_lease_revoked_403(&body)) =>
                        {
                            // Lease expired or was evicted (commonly after laptop sleep or an
                            // extended pre-landing network blip): try transparent re-acquisition
                            // strictly pinned to the EXACT same account, cage, landing, and region.
                            if let Some(ref spec) = reacquire {
                                if let Some(missing) = spec.missing_immutable_pins() {
                                    updater_bg.revoke_lease_token();
                                    finish_failover(is_failover, false);
                                    eprintln!(
                                        "[berth] error: refusing unpinned lease re-acquisition ({missing}); lease token revoked fail-closed — re-launch session"
                                    );
                                    return;
                                }
                                if !pending_orphans.ids.is_empty() {
                                    pending_orphans.retry_once();
                                    if !pending_orphans.ids.is_empty() {
                                        // Do not allocate additional leases while a previously
                                        // rejected replacement lease has not been released yet.
                                        finish_failover(is_failover, false);
                                        renew_deadline =
                                            chrono::Utc::now() + chrono::Duration::seconds(5);
                                        continue;
                                    }
                                }
                                let acc_id = spec.pinned_account_id.unwrap();
                                let land_id = spec.pinned_landing_node_id.unwrap();
                                let mut req = spec.base_request.clone();
                                req.account_id = Some(acc_id);
                                req.account_preference = vec![acc_id.to_string()];
                                req.landing_node_id = Some(land_id);
                                match berth::berth::acquire_lease_with_token(
                                    &config,
                                    &bearer_token,
                                    &req,
                                ) {
                                    Ok(fresh) => {
                                        if let Some(reason) =
                                            lease_identity_drift_reason(spec, &fresh)
                                        {
                                            updater_bg.revoke_lease_token();
                                            finish_failover(is_failover, false);
                                            let released = release_unwanted_lease(&fresh.lease_id);
                                            if !released
                                                && let Ok(mut slot) = spec.lease_id_slot.lock()
                                            {
                                                *slot = fresh.lease_id.clone();
                                            }
                                            eprintln!(
                                                "[berth] error: re-acquired lease identity drifted ({reason}); lease token revoked fail-closed — re-launch session"
                                            );
                                            return;
                                        }
                                        match apply_lease_update(&fresh) {
                                            Ok(switched) => {
                                                current_lease_id = fresh.lease_id.clone();
                                                if let Ok(mut slot) = spec.lease_id_slot.lock() {
                                                    *slot = current_lease_id.clone();
                                                }
                                                renew_deadline =
                                                    compute_deadline(&fresh.expires_at);
                                                let effective_switched = switched
                                                    || exclude_ingress_id
                                                        .filter(|&id| id > 0)
                                                        .is_some_and(|ex| {
                                                            updater_bg
                                                                .current_ingress_node_id()
                                                                .is_some_and(|cur| cur != ex)
                                                        });
                                                finish_failover(is_failover, effective_switched);
                                            }
                                            Err(()) => {
                                                // Immediately release rejected replacement lease;
                                                // treat an unidentified (blank) replacement lease_id
                                                // as terminal fail-closed so we never repeatedly
                                                // allocate untracked leases on Central.
                                                let fresh_id = fresh.lease_id.trim();
                                                if fresh_id.is_empty() {
                                                    updater_bg.revoke_lease_token();
                                                    finish_failover(is_failover, false);
                                                    eprintln!(
                                                        "[berth] error: re-acquired lease returned empty lease_id; refusing further re-acquisition and revoking token fail-closed — re-launch session"
                                                    );
                                                    return;
                                                }
                                                if !release_unwanted_lease(fresh_id) {
                                                    pending_orphans
                                                        .push_unique(fresh_id.to_string());
                                                    if let Ok(mut slot) =
                                                        spec.lease_id_slot.lock()
                                                    {
                                                        *slot = fresh_id.to_string();
                                                    }
                                                }
                                                finish_failover(is_failover, false);
                                                renew_deadline = chrono::Utc::now()
                                                    + chrono::Duration::seconds(5);
                                            }
                                        }
                                        continue;
                                    }
                                    Err(berth::berth::BerthError::ApiStatus {
                                        status: ra_status,
                                        body: ra_body,
                                        ..
                                    }) if matches!(ra_status, 401 | 403) => {
                                        updater_bg.revoke_lease_token();
                                        finish_failover(is_failover, false);
                                        eprintln!(
                                            "[berth] error: lease expired (HTTP {status}) and re-acquisition rejected permanently (HTTP {ra_status}: {ra_body}); lease token revoked — re-launch session"
                                        );
                                        return;
                                    }
                                    Err(berth::berth::BerthError::Json(decode_err)) => {
                                        // A 2xx re-acquisition response that failed JSON decoding
                                        // (e.g. omitted or null lease_id) may already have allocated
                                        // a server-side lease we cannot identify to release; fail
                                        // closed permanently instead of retrying and leaking more.
                                        updater_bg.revoke_lease_token();
                                        finish_failover(is_failover, false);
                                        eprintln!(
                                            "[berth] error: re-acquired lease response could not be decoded ({decode_err}); refusing further re-acquisition and revoking token fail-closed — re-launch session"
                                        );
                                        return;
                                    }
                                    Err(_) => {
                                        // Transient error right after wake or landing temporarily stale:
                                        // fail closed on landing (never switch account) and retry soon.
                                        finish_failover(is_failover, false);
                                        renew_deadline =
                                            chrono::Utc::now() + chrono::Duration::seconds(5);
                                        continue;
                                    }
                                }
                            }
                            updater_bg.revoke_lease_token();
                            finish_failover(is_failover, false);
                            eprintln!(
                                "[berth] error: background lease renewal rejected permanently (HTTP {status}: {body}); lease token revoked — re-launch session"
                            );
                            return;
                        }
                        Err(berth::berth::BerthError::ApiStatus { status, body, .. })
                            if matches!(status, 401 | 403) =>
                        {
                            updater_bg.revoke_lease_token();
                            finish_failover(is_failover, false);
                            eprintln!(
                                "[berth] error: background lease renewal rejected permanently (HTTP {status}: {body}); lease token revoked — re-launch session"
                            );
                            return;
                        }
                        Err(_) => {
                            // Transient network error or 503 EDGE_NODE_STALE: retry promptly.
                            finish_failover(is_failover, false);
                            renew_deadline = chrono::Utc::now() + chrono::Duration::seconds(5);
                        }
                    }
                }
            })
            .map_err(|err| anyhow::anyhow!("failed to spawn background lease renewal thread: {err}"))?;

        // Wire single-flight reactive ingress failover hook ONLY after thread spawn succeeds,
        // guaranteeing no leaked Arc cycle on spawn error.
        let wake_hook = std::sync::Arc::clone(&wake);
        let updater_hook = updater.clone();
        updater.set_ingress_failover_hook(std::sync::Arc::new(move |failed_node_id, wait| {
            const FAILOVER_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(2);
            const FAILOVER_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(6);
            let failed_pos = failed_node_id.filter(|&id| id > 0);
            let deadline = std::time::Instant::now() + FAILOVER_WAIT_TIMEOUT;
            let (lock, cvar) = &*wake_hook;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if guard.stop {
                    return false;
                }
                // Unconditionally detect when another sibling request or periodic renewal already
                // switched us away from `failed_pos`, even outside the short cooldown window.
                let cur_id = updater_hook.current_ingress_node_id();
                if let (Some(failed), Some(cur)) = (failed_pos, cur_id)
                    && cur != failed
                {
                    return true;
                }
                if !guard.failover_requested {
                    if let Some(last_at) = guard.last_failover_at
                        && last_at.elapsed() < FAILOVER_COOLDOWN
                        && guard.last_failed_node_id == failed_pos
                    {
                        return guard.last_failover_switched
                            && (failed_pos.is_none() || cur_id != failed_pos);
                    }
                    let target_gen = guard.failover_generation.wrapping_add(1);
                    guard.failover_requested = true;
                    guard.exclude_ingress_node_id = failed_pos;
                    cvar.notify_all();
                    if !wait {
                        return false;
                    }
                    while !guard.stop && guard.failover_generation < target_gen {
                        let Some(rem) = deadline.checked_duration_since(std::time::Instant::now())
                        else {
                            return false;
                        };
                        let (next_guard, timeout_res) = cvar
                            .wait_timeout(guard, rem)
                            .unwrap_or_else(|e| e.into_inner());
                        guard = next_guard;
                        if timeout_res.timed_out() {
                            return false;
                        }
                    }
                    return !guard.stop
                        && guard.failover_generation >= target_gen
                        && guard.last_failover_switched;
                }

                // Another failover is already in flight. Coalesce ONLY on exact target
                // equality (`Option<i64> == Option<i64>`, never treating `None` as a wildcard);
                // otherwise wait for the in-flight generation and re-evaluate on the next pass.
                let same_target = guard.exclude_ingress_node_id == failed_pos;
                if !wait {
                    return false;
                }
                let target_gen = guard.failover_generation.wrapping_add(1);
                while !guard.stop && guard.failover_generation < target_gen {
                    let Some(rem) = deadline.checked_duration_since(std::time::Instant::now())
                    else {
                        return false;
                    };
                    let (next_guard, timeout_res) = cvar
                        .wait_timeout(guard, rem)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = next_guard;
                    if timeout_res.timed_out() {
                        return false;
                    }
                }
                if same_target {
                    return !guard.stop
                        && guard.failover_generation >= target_gen
                        && guard.last_failover_switched;
                }
                // Different target finished; loop around to check if `cur_id` moved off
                // `failed_pos` or initiate a fresh failover excluding `failed_pos`.
            }
        }));

        Ok(Self {
            wake,
            updater,
            thread: Some(thread),
        })
    }

    fn stop(&mut self) {
        self.updater.clear_ingress_failover_hook();
        let (lock, cvar) = &*self.wake;
        if let Ok(mut g) = lock.lock() {
            g.stop = true;
            cvar.notify_all();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for LeaseRenewalHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Lightweight non-blocking background status refresher that seeds `CageShim`'s
/// `GET /.berth/status` immediately upon launch, refreshes every ~120s, and re-fetches
/// immediately (debounced ~1s) whenever `CageShim` detects a dynamic account switch
/// (`X-Berth-Account-ID`) or lease rebind. Always fails soft with zero terminal noise.
struct StatusRefreshHandle {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    status_handle: berth::cage_shim::LiveStatusHandle,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StatusRefreshHandle {
    fn start(
        config: berth::berth::BerthConfig,
        bearer_token: String,
        status_handle: berth::cage_shim::LiveStatusHandle,
    ) -> Option<Self> {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = std::sync::Arc::clone(&stop);
        let handle_bg = status_handle.clone();
        let thread = std::thread::Builder::new()
            .name("ags-status-refresh".into())
            .spawn(move || {
                const REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(120);
                const SWITCH_DEBOUNCE: std::time::Duration = std::time::Duration::from_secs(1);

                loop {
                    if stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    let (lease_id, gen_before) = handle_bg.snapshot_lease_and_gen();
                    if !lease_id.is_empty()
                        && let Ok(snapshot) = berth::berth::fetch_lease_status_with_token(
                            &config,
                            &bearer_token,
                            &lease_id,
                        )
                    {
                        handle_bg.update_central_status_for_gen(&lease_id, gen_before, snapshot);
                    }
                    if stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    let woke_by_change = handle_bg.wait_for_change_or_timeout(
                        gen_before,
                        REFRESH_INTERVAL,
                        &stop_bg,
                    );
                    if stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                        return;
                    }
                    if woke_by_change {
                        // Brief debounce (~1s) so rapid retries coalesce, still exiting promptly on stop.
                        let (_, cur_gen) = handle_bg.snapshot_lease_and_gen();
                        let _ = handle_bg.wait_for_change_or_timeout(
                            cur_gen,
                            SWITCH_DEBOUNCE,
                            &stop_bg,
                        );
                    }
                }
            })
            .ok()?;
        Some(Self {
            stop,
            status_handle,
            thread: Some(thread),
        })
    }

    fn stop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        self.status_handle.notify_waiters();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for StatusRefreshHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_session_resume_native(
    session_id: &str,
    to: Option<&str>,
    workspace: Option<&Path>,
    from: Option<&str>,
    passphrase: Option<&str>,
    key: Option<&str>,
    account: Option<&str>,
    zone: Option<&str>,
    allow_localhost: bool,
    dry_run: bool,
    auto_rebind: bool,
    passthrough_args: &[String],
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let row = resolve_unified_session(&paths, session_id, from, false)?;
    let target_agent = match to {
        Some(t) => berth::session_hub::canonical_agent_name(t)?,
        None => berth::session_hub::canonical_agent_name(&row.provider)?,
    };
    validate_resume_passthrough_args(target_agent, passthrough_args)?;

    let target_ws = match workspace {
        Some(w) => std::fs::canonicalize(w).unwrap_or_else(|_| w.to_path_buf()),
        None => std::env::current_dir()?,
    };
    let decryption = berth::session_hub::default_decryption_for(&paths, passphrase);

    // If Berth is configured, dry-run reports plan WITHOUT acquiring any lease or writing disk;
    // real launch passes PendingSessionMaterialization into `cmd_berth_launch_inner` so ONE
    // owned lease covers materialization into the exact account cage AND launching the agent!
    if berth::berth::load_config(&paths)?.is_some() {
        if dry_run {
            let isolation_mode = berth::berth::resolve_effective_isolation(&paths.state_dir, true)?;
            let canonical = berth::session_hub::load_canonical_session(&paths, &row, &decryption)?;
            let plan = serde_json::json!({
                "dry_run": true,
                "source_session_id": row.session_id,
                "source_provider": row.provider,
                "source_origin": row.origin.short_tag(),
                "target_agent": target_agent,
                "target_workspace": target_ws,
                "isolation_mode": isolation_mode.to_string(),
                "allow_localhost": allow_localhost,
                "message_count": canonical.messages.len(),
                "passthrough_args": passthrough_args,
            });
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                println!(
                    "Dry-run resume {} ({}) -> {} ({} messages, isolation={})",
                    row.session_id,
                    row.provider,
                    target_agent,
                    canonical.messages.len(),
                    isolation_mode
                );
                println!("  workspace: {}", target_ws.display());
            }
            return Ok(ExitCode::SUCCESS);
        }

        // Ensure launched Micro-VM uses the exact selected workspace directory.
        std::env::set_current_dir(&target_ws)?;
        return cmd_berth_launch_inner(
            &paths,
            target_agent,
            key,
            account,
            zone,
            allow_localhost,
            ToolLaunchCliOptions::default(),
            false,
            None,
            false,
            auto_rebind,
            &[],
            json_mode,
            Some(PendingSessionMaterialization {
                row,
                target_agent,
                decryption,
                passthrough_args: passthrough_args.to_vec(),
            }),
        );
    }

    // Fallback when Berth is NOT configured: dry-run reports plan without writing,
    // otherwise converts into host home and prints resume command.
    let mut canonical = berth::session_hub::load_canonical_session(&paths, &row, &decryption)?;
    canonical.workspace = Some(target_ws.clone());
    if dry_run {
        if json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "dry_run": true,
                    "source_session_id": row.session_id,
                    "source_provider": row.provider,
                    "target_agent": target_agent,
                    "target_workspace": target_ws,
                    "message_count": canonical.messages.len(),
                    "passthrough_args": passthrough_args,
                }))?
            );
        } else {
            println!(
                "Dry-run resume {} ({}) -> {} ({} messages)\n  workspace: {}",
                row.session_id,
                row.provider,
                target_agent,
                canonical.messages.len(),
                target_ws.display()
            );
        }
        return Ok(ExitCode::SUCCESS);
    }
    let registry = ProviderRegistry::default_registry();
    let slug = berth::session_hub::provider_slug_for_agent(target_agent);
    let provider = registry
        .find_by_alias(slug)
        .ok_or_else(|| anyhow::anyhow!("unknown provider `{slug}`"))?;
    let written =
        provider.write_session(&canonical, &berth::providers::WriteOptions { force: false })?;
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "source_provider": row.provider,
                "target_agent": target_agent,
                "target_session_id": written.session_id,
                "resume_command": written.resume_command,
                "written_paths": written.paths,
            }))?
        );
    } else {
        println!(
            "Converted {} -> {} ({})\n  Resume: {}",
            row.provider, target_agent, written.session_id, written.resume_command
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn cmd_restore_native(
    vault_id: &str,
    to: Option<&str>,
    workspace: Option<&Path>,
    passphrase: Option<&str>,
    launch: bool,
    key: Option<&str>,
    account: Option<&str>,
    zone: Option<&str>,
    allow_localhost: bool,
    passthrough_args: &[String],
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    if launch {
        return cmd_session_resume_native(
            vault_id,
            to,
            workspace,
            None,
            passphrase,
            key,
            account,
            zone,
            allow_localhost,
            false,
            false,
            passthrough_args,
            json_mode,
        );
    }
    let paths = berth::berth::BerthPaths::from_env();
    let row = resolve_unified_session(&paths, vault_id, None, false)?;
    let target_agent = match to {
        Some(t) => berth::session_hub::canonical_agent_name(t)?,
        None => berth::session_hub::canonical_agent_name(&row.provider)?,
    };
    let target_ws = match workspace {
        Some(w) => std::fs::canonicalize(w).unwrap_or_else(|_| w.to_path_buf()),
        None => std::env::current_dir()?,
    };
    let decryption = berth::session_hub::default_decryption_for(&paths, passphrase);
    let mut canonical = berth::session_hub::load_canonical_session(&paths, &row, &decryption)?;
    canonical.workspace = Some(target_ws.clone());
    let registry = ProviderRegistry::default_registry();
    let slug = berth::session_hub::provider_slug_for_agent(target_agent);
    let provider = registry
        .find_by_alias(slug)
        .ok_or_else(|| anyhow::anyhow!("unknown provider `{slug}`"))?;
    let written =
        provider.write_session(&canonical, &berth::providers::WriteOptions { force: false })?;
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "restored": true,
                "source_provider": row.provider,
                "target_agent": target_agent,
                "target_session_id": written.session_id,
                "resume_command": written.resume_command,
                "written_paths": written.paths,
            }))?
        );
    } else {
        println!(
            "Restored {} ({} -> {}) as {}\n  Resume: {}",
            vault_id, row.provider, target_agent, written.session_id, written.resume_command
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_delete_native(
    vault_id: &str,
    store: Option<&str>,
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let reg = berth::vault_sync::load_store_registry_checked(&paths)?;
    let active = store.unwrap_or(&reg.active_store);
    let named = reg
        .stores
        .get(active)
        .ok_or_else(|| anyhow::anyhow!("unknown store `{active}`"))?;

    let quota = match &named.backend {
        berth::vault_sync::StoreBackendConfig::Berth => {
            let q = berth::vault_sync::berth_vault_delete_and_purge(&paths, vault_id)?;
            Some(q)
        }
        berth::vault_sync::StoreBackendConfig::Local { path } => {
            let cache =
                berth::vault_sync::store_cache_root_for_backend(&paths, active, &named.backend)?;
            let removed_store = berth::vault_sync::local_dir_delete_if_present(path, vault_id)?;
            let removed_cache = berth::vault_sync::local_dir_delete_if_present(&cache, vault_id)?;
            if !removed_store && !removed_cache {
                anyhow::bail!("session `{vault_id}` not found in local store `{active}`");
            }
            None
        }
        berth::vault_sync::StoreBackendConfig::Git { url, branch } => {
            let cache =
                berth::vault_sync::store_cache_root_for_backend(&paths, active, &named.backend)?;
            berth::vault_sync::local_dir_delete(&cache, vault_id)?;
            let _ = berth::vault_sync::sync_git_store(
                &paths,
                active,
                url,
                branch,
                berth::vault_sync::SyncDirection::PushOnly,
                false,
            )?;
            None
        }
        berth::vault_sync::StoreBackendConfig::Sftp {
            target,
            port,
            remote_dir,
            identity_file,
            known_hosts_file,
        } => {
            let cache =
                berth::vault_sync::store_cache_root_for_backend(&paths, active, &named.backend)?;
            berth::vault_sync::local_dir_delete(&cache, vault_id)?;
            let _ = berth::vault_sync::sync_sftp_store(
                &paths,
                active,
                target,
                *port,
                remote_dir,
                identity_file.as_deref(),
                known_hosts_file.as_deref(),
                berth::vault_sync::SyncDirection::PushOnly,
                false,
            )?;
            None
        }
    };

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "deleted": vault_id,
                "store": active,
                "quota": quota,
            }))?
        );
    } else {
        println!("Tombstoned `{vault_id}` from store `{active}`");
        if let Some(q) = quota {
            println!(
                "Vault quota: {}",
                berth::vault_sync::render_quota_bar(q.used_bytes, q.quota_bytes, 24)
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_store_native(command: Option<StoreCommand>, json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let mut reg = berth::vault_sync::load_store_registry_checked(&paths)?;

    match command.unwrap_or(StoreCommand::List) {
        StoreCommand::List => {
            if json_mode {
                let sanitized = berth::vault_sync::sanitize_store_registry(&reg);
                println!("{}", serde_json::to_string_pretty(&sanitized)?);
            } else {
                for (name, s) in &reg.stores {
                    let mark = if reg.active_store == *name { "*" } else { " " };
                    let enc = if s.encrypt_by_default {
                        " [encrypt]"
                    } else {
                        ""
                    };
                    println!(
                        "{mark} {:<14} {}{enc}",
                        name,
                        berth::session_hub::format_store_backend(&s.backend)
                    );
                }
            }
        }
        StoreCommand::Add {
            name,
            kind,
            target,
            branch,
            identity_file,
            known_hosts,
            encrypt,
        } => {
            let clean_name = name.trim().to_string();
            berth::vault_sync::validate_store_name(&clean_name)?;
            if clean_name == "berth" {
                anyhow::bail!("store name cannot overwrite built-in `berth`");
            }
            let backend = match kind.trim().to_ascii_lowercase().as_str() {
                "local" => {
                    let p = PathBuf::from(&target);
                    if !p.is_absolute() {
                        anyhow::bail!("local store path must be an absolute directory");
                    }
                    berth::vault_sync::StoreBackendConfig::Local { path: p }
                }
                "git" | "github" => {
                    berth::vault_sync::validate_git_remote_args(&target, &branch)?;
                    berth::vault_sync::StoreBackendConfig::Git {
                        url: target,
                        branch,
                    }
                }
                "sftp" | "scp" => {
                    let (host_target, port, remote_dir) =
                        berth::vault_sync::parse_sftp_url(&target)?;
                    berth::vault_sync::StoreBackendConfig::Sftp {
                        target: host_target,
                        port,
                        remote_dir,
                        identity_file,
                        known_hosts_file: known_hosts,
                    }
                }
                other => {
                    anyhow::bail!("unsupported store kind `{other}` (use local, git, sftp, or scp)")
                }
            };
            reg.stores.insert(
                clean_name.clone(),
                berth::vault_sync::NamedStore {
                    name: clean_name.clone(),
                    backend,
                    encrypt_by_default: encrypt,
                },
            );
            berth::vault_sync::save_store_registry(&paths, &reg)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&reg.stores[&clean_name])?
                );
            } else {
                println!(
                    "Added store `{clean_name}` ({}). Activate with `bh store use {clean_name}`.",
                    berth::session_hub::format_store_backend(&reg.stores[&clean_name].backend)
                );
            }
        }
        StoreCommand::Use { name } => {
            if !reg.stores.contains_key(&name) {
                anyhow::bail!("unknown store `{name}` (run `bh store` to list)");
            }
            reg.active_store = name.clone();
            berth::vault_sync::save_store_registry(&paths, &reg)?;
            if json_mode {
                println!("{{\"active_store\":\"{name}\"}}");
            } else {
                println!("Active store set to `{name}`");
            }
        }
        StoreCommand::Show { name } => {
            let target = name.as_deref().unwrap_or(&reg.active_store);
            let s = reg
                .stores
                .get(target)
                .ok_or_else(|| anyhow::anyhow!("unknown store `{target}`"))?;
            if json_mode {
                let sanitized = berth::vault_sync::sanitize_named_store(s);
                println!("{}", serde_json::to_string_pretty(&sanitized)?);
            } else {
                println!("name:    {}", s.name);
                println!("active:  {}", reg.active_store == s.name);
                println!(
                    "backend: {}",
                    berth::session_hub::format_store_backend(&s.backend)
                );
                println!("encrypt: {}", s.encrypt_by_default);
            }
        }
        StoreCommand::Remove { name } => {
            if name == "berth" {
                anyhow::bail!("built-in `berth` cloud store cannot be removed");
            }
            if reg.stores.remove(&name).is_none() {
                anyhow::bail!("unknown store `{name}`");
            }
            if reg.active_store == name {
                reg.active_store = "berth".to_string();
            }
            berth::vault_sync::save_store_registry(&paths, &reg)?;
            if json_mode {
                println!("{{\"removed\":\"{name}\"}}");
            } else {
                println!("Removed store `{name}`");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_sync_native(
    store: Option<&str>,
    direction: berth::vault_sync::SyncDirection,
    dry_run: bool,
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let report = berth::vault_sync::sync_store(&paths, store, direction, dry_run)?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Sync `{}`{}: pulled={}, pushed={}, tombstones={}",
            report.store_name,
            if report.dry_run { " (dry-run)" } else { "" },
            report.pulled,
            report.pushed,
            report.tombstones_applied,
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_vault_native(command: VaultCommand, json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    match command {
        VaultCommand::Quota => {
            let q = berth::vault_sync::berth_vault_quota(&paths)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&q)?);
            } else {
                println!(
                    "Berth Cloud Vault: {}",
                    berth::vault_sync::render_quota_bar(q.used_bytes, q.quota_bytes, 28)
                );
                println!("  items:      {}", q.item_count);
                println!(
                    "  remaining:  {}",
                    berth::vault_sync::format_bytes_human(q.remaining_bytes)
                );
                println!(
                    "  max_item:   {}",
                    berth::vault_sync::format_bytes_human(q.max_item_bytes)
                );
                if q.has_custom_quota {
                    println!("  custom_quota: yes ({})", q.notes);
                }
            }
        }
        VaultCommand::Ls { agent, query } => {
            let (items, quota) =
                berth::vault_sync::berth_vault_list(&paths, agent.as_deref(), query.as_deref())?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "quota": quota,
                        "items": items,
                    }))?
                );
            } else {
                println!(
                    "Berth Cloud Vault: {}  ({} snapshots)",
                    berth::vault_sync::render_quota_bar(quota.used_bytes, quota.quota_bytes, 24),
                    quota.item_count
                );
                if items.is_empty() {
                    println!("  (empty)");
                } else {
                    println!(
                        "{:<22} {:<8} {:<5} {:<10} {}",
                        "VAULT ID", "AGENT", "ENC", "SIZE", "TITLE"
                    );
                    for it in &items {
                        let pin = if it.pinned { "*" } else { " " };
                        let title = if it.encrypted {
                            "[encrypted]".to_string()
                        } else if it.title.trim().is_empty() {
                            it.logical_id.clone()
                        } else {
                            berth::session_hub::sanitize_terminal_text(&it.title)
                        };
                        println!(
                            "{:<22} {:<8} {:<5} {:<10} {}{}",
                            it.vault_id,
                            it.provider,
                            if it.encrypted { "E2EE" } else { "no" },
                            berth::vault_sync::format_bytes_human(it.stored_bytes),
                            pin,
                            title
                        );
                    }
                }
            }
        }
        VaultCommand::Rename { vault_id, title } => {
            let updated =
                berth::vault_sync::berth_vault_patch(&paths, &vault_id, Some(&title), None, None)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!("Renamed `{}` -> `{}`", updated.vault_id, updated.title);
            }
        }
        VaultCommand::Pin { vault_id, unpin } => {
            let updated =
                berth::vault_sync::berth_vault_patch(&paths, &vault_id, None, None, Some(!unpin))?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "{} `{}`",
                    if updated.pinned { "Pinned" } else { "Unpinned" },
                    updated.vault_id
                );
            }
        }
        VaultCommand::Rm { vault_id } => {
            return cmd_delete_native(&vault_id, Some("berth"), json_mode);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_berth_info_overview(json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let cfg = berth::berth::load_config(&paths).ok().flatten();
    let reg = berth::vault_sync::load_store_registry(&paths);
    let vm_caps = berth::vm::select_host_backend().probe_host();
    let quota = berth::vault_sync::berth_vault_quota(&paths).ok();
    let discovery = berth::session_hub::discover_unified_sessions(&paths, false, None);

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "configured": cfg.is_some(),
                "central_url": cfg.as_ref().map(|c| &c.central_url),
                "account_email": cfg.as_ref().and_then(|c| c.user_session.as_ref()).map(|u| &u.email),
                "active_store": reg.active_store,
                "stores_count": reg.stores.len(),
                "vault_quota": quota,
                "micro_vm": vm_caps,
                "local_sessions_discovered": discovery.rows.len(),
            }))?
        );
        return Ok(ExitCode::SUCCESS);
    }

    println!("berth (`bh`) {}", long_version());
    if let Some(c) = cfg {
        println!("  central       {}", c.central_url);
        if let Some(u) = c.user_session {
            println!("  account       {} (role={})", u.email, u.role);
        } else {
            println!("  account       static API key ({})", c.redacted_api_key());
        }
    } else {
        println!("  central       not configured (run `bh login`)");
    }
    if let Some(q) = quota {
        println!(
            "  cloud vault   {} ({} snapshots)",
            berth::vault_sync::render_quota_bar(q.used_bytes, q.quota_bytes, 24),
            q.item_count
        );
    } else {
        println!("  cloud vault   offline / not logged in");
    }
    println!(
        "  active store  {} ({} configured)",
        reg.active_store,
        reg.stores.len()
    );
    println!(
        "  micro-vm      {} (available={})",
        vm_caps.backend_name, vm_caps.available
    );
    println!(
        "  sessions      {} local/cage sessions discovered",
        discovery.rows.len()
    );
    Ok(ExitCode::SUCCESS)
}

fn read_lease_token_from_stdin_or_env() -> anyhow::Result<String> {
    if !std::io::stdin().is_terminal() {
        let mut raw = String::new();
        std::io::stdin().read_to_string(&mut raw)?;
        let trimmed = raw.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    for env_key in ["BERTH_LEASE_TOKEN", "AGS_BERTH_LEASE_TOKEN"] {
        if let Ok(env_val) = std::env::var(env_key) {
            let trimmed = env_val.trim().to_string();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
    }
    anyhow::bail!(
        "missing Berth lease token: pipe it via stdin or set BERTH_LEASE_TOKEN (argv flags are intentionally unsupported)"
    )
}

#[cfg(unix)]
fn run_daemon_early_dispatch(args: &[OsString]) -> ExitCode {
    let mut state_dir: Option<PathBuf> = None;
    let mut idle_grace_secs: u64 = berth::daemon::DEFAULT_IDLE_GRACE_SECS;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--state-dir" {
            i += 1;
            let Some(val) = args.get(i) else {
                eprintln!("[berth] __daemon: missing value for --state-dir");
                return ExitCode::FAILURE;
            };
            state_dir = Some(PathBuf::from(val));
        } else if let Some(s) = arg.to_str() {
            if let Some(val) = s.strip_prefix("--state-dir=") {
                if val.is_empty() {
                    eprintln!("[berth] __daemon: empty value for --state-dir");
                    return ExitCode::FAILURE;
                }
                state_dir = Some(PathBuf::from(val));
            } else if s == "--idle-grace-secs" {
                i += 1;
                let Some(val) = args.get(i).and_then(|v| v.to_str()) else {
                    eprintln!("[berth] __daemon: missing or invalid value for --idle-grace-secs");
                    return ExitCode::FAILURE;
                };
                match val.parse::<u64>() {
                    Ok(secs) => idle_grace_secs = secs,
                    Err(err) => {
                        eprintln!("[berth] __daemon: invalid --idle-grace-secs `{val}`: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else if let Some(val) = s.strip_prefix("--idle-grace-secs=") {
                match val.parse::<u64>() {
                    Ok(secs) => idle_grace_secs = secs,
                    Err(err) => {
                        eprintln!("[berth] __daemon: invalid --idle-grace-secs `{val}`: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                eprintln!("[berth] __daemon: unknown argument `{s}`");
                return ExitCode::FAILURE;
            }
        } else {
            eprintln!("[berth] __daemon: unrecognized non-UTF-8 argument");
            return ExitCode::FAILURE;
        }
        i += 1;
    }

    let resolved_state_dir =
        state_dir.unwrap_or_else(|| berth::berth::BerthPaths::from_env().state_dir);
    match berth::daemon::run_daemon_main(resolved_state_dir, idle_grace_secs) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("[berth] __daemon failed: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn finish_daemon_session_cleanly(
    daemon_session: Option<std::sync::Arc<std::sync::Mutex<berth::daemon::DaemonSessionHandle>>>,
    lease_released: bool,
) {
    let Some(daemon_arc) = daemon_session else {
        return;
    };
    if lease_released && let Ok(mut guard) = daemon_arc.lock() {
        let _ = guard.mark_lease_released();
    }
    if let Ok(mutex) = std::sync::Arc::try_unwrap(daemon_arc)
        && let Ok(handle) = mutex.into_inner()
    {
        let _ = handle.finish_cleanly();
    }
}

#[derive(Debug, Clone, Default)]
struct ToolLaunchCliOptions {
    allow_mh: Vec<String>,
    tools_mode: Option<String>,
    no_tools: bool,
}

#[allow(clippy::too_many_arguments)]
fn cmd_berth_launch(
    paths: &berth::berth::BerthPaths,
    agent: &str,
    key_override: Option<&str>,
    account: Option<&str>,
    zone_override: Option<&str>,
    allow_localhost: bool,
    tool_opts: ToolLaunchCliOptions,
    no_host_sessions: bool,
    session_id: Option<&str>,
    dry_run: bool,
    auto_rebind: bool,
    agent_args: &[String],
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    cmd_berth_launch_inner(
        paths,
        agent,
        key_override,
        account,
        zone_override,
        allow_localhost,
        tool_opts,
        no_host_sessions,
        session_id,
        dry_run,
        auto_rebind,
        agent_args,
        json_mode,
        None,
    )
}

/// Resolves an optional one-shot `--zone` override without mutating the saved
/// `BerthConfig` so token refresh never persists a temporary flag into `berth.json`.
fn resolve_one_shot_zone_override(
    config: &berth::berth::BerthConfig,
    zone_override: Option<&str>,
) -> anyhow::Result<String> {
    match zone_override {
        Some(raw) => {
            let trimmed = raw.trim();
            if !berth::berth::VALID_ZONES.contains(&trimmed) {
                anyhow::bail!(
                    "zone_preference must be one of {}; got `{trimmed}`",
                    berth::berth::VALID_ZONES.join("|")
                );
            }
            Ok(trimmed.to_string())
        }
        None => Ok(config.zone_preference.clone()),
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_berth_launch_inner(
    paths: &berth::berth::BerthPaths,
    agent: &str,
    key_override: Option<&str>,
    account: Option<&str>,
    zone_override: Option<&str>,
    allow_localhost: bool,
    tool_opts: ToolLaunchCliOptions,
    no_host_sessions: bool,
    session_id: Option<&str>,
    dry_run: bool,
    auto_rebind: bool,
    agent_args: &[String],
    json_mode: bool,
    mut pre_materialize: Option<PendingSessionMaterialization>,
) -> anyhow::Result<ExitCode> {
    let mut config =
        berth::berth::load_config(paths)?.ok_or(berth::berth::BerthError::NotConfigured)?;
    let effective_zone = resolve_one_shot_zone_override(&config, zone_override)?;
    let canonical_agent = berth::berth::validate_agent_name(agent)?;
    // Verify host platform eligibility ONCE BEFORE auth/leasing (full ImageStore +
    // host backend readiness is verified below by `preflight_vm_readiness`).
    let isolation_mode = berth::berth::resolve_effective_isolation(&paths.state_dir, false)?;

    let workspace_dir = std::env::current_dir()?;
    let real_home = dirs::home_dir().unwrap_or_else(|| workspace_dir.clone());
    let config_dir = paths
        .config_file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    // Freeze Typed Tool Broker policy strictly BEFORE auth/leasing (fails closed locally on
    // invalid tools.toml, unregistered `--allow-mh` peers, or Fleet Dev + `--allow-localhost` conflict).
    let cli_tools_mode = tool_opts
        .tools_mode
        .as_deref()
        .map(berth::tool_policy::parse_tools_mode)
        .transpose()?;
    let base_tool_policy =
        berth::tool_policy::resolve_session_tool_policy(&berth::tool_policy::PolicyResolveInput {
            session_id: session_id.unwrap_or("pending").to_string(),
            account_key: "pending".to_string(),
            config_dir: &config_dir,
            state_dir: &paths.state_dir,
            real_home: &real_home,
            workspace_root: &workspace_dir,
            cli_no_tools: tool_opts.no_tools,
            cli_mode_override: cli_tools_mode,
            cli_allow_mh: &tool_opts.allow_mh,
        })?;
    if allow_localhost && base_tool_policy.is_fleet_dev_active() {
        anyhow::bail!(
            "--allow-localhost cannot be combined with Fleet Dev tool broker; Tool Broker uses its own exact session port/socket (use --no-tools or --tools-mode strict-read-only if --allow-localhost is required)"
        );
    }

    if workspace_dir.to_str().is_none() {
        anyhow::bail!("non-UTF-8 workspace path is refused before leasing in Micro-VM mode");
    }
    let guest_cwd = PathBuf::from("/workspace");

    // Verify active ImageStore generation + host VmBackend + workspace MountPolicyGuard
    // STRICTLY BEFORE auth/leasing so an uninitialized host NEVER wastes or leaks a lease,
    // and `--dry-run` outputs the complete Micro-VM launch plan without acquiring a lease.
    let vm_ready = preflight_vm_readiness(&paths.state_dir, berth::vm::select_host_backend())?;
    let host_mcp_servers = discover_host_mcp_servers_for_agent(
        canonical_agent,
        &real_home,
        &workspace_dir,
        !tool_opts.no_tools,
    );
    let vm_workspace = std::sync::Arc::new(VmWorkspaceBinding::build_with_mcp(
        &workspace_dir,
        &real_home,
        &paths.state_dir,
        &config_dir,
        false,
        host_mcp_servers,
    )?);
    if dry_run {
        let plan = build_vm_interactive_dry_run_plan(
            canonical_agent,
            &vm_ready,
            &vm_workspace,
            &real_home,
            agent_args,
            allow_localhost,
            auto_rebind,
        )?;
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            print_vm_interactive_dry_run_plan(&plan);
        }
        return Ok(ExitCode::SUCCESS);
    }

    let resolved_auth =
        berth::berth::resolve_auth_for_agent(paths, &mut config, canonical_agent, key_override)?;

    let initial_agent_args = agent_args.to_vec();

    let accounts: Vec<String> = account
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    let mut next_rebind_ref: Option<String> = None;
    let mut next_cohort_hint: Option<String> = None;
    let mut next_accounts = accounts.clone();
    let mut current_session_id = session_id.map(String::from);
    let mut current_args = initial_agent_args.clone();
    let mut pending_handoff: Option<(
        berth::cage_fs::AccountCageHome,
        berth::rebind_continue::DetectedCageSession,
        Option<i64>,
        bool,
    )> = None;
    let max_rebinds = if auto_rebind { 5usize } else { 0usize };

    for attempt in 0..=max_rebinds {
        let req = berth::berth::LeaseRequest {
            agent: canonical_agent.to_string(),
            work_session_id: current_session_id.clone(),
            account_id: None,
            landing_node_id: None,
            account_preference: next_accounts.clone(),
            zone_preference: effective_zone.clone(),
            isolation_mode: isolation_mode.wire_lease_mode(),
            cohort_hint: next_cohort_hint.clone(),
            rebind_ref: next_rebind_ref.clone(),
            ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.to_string(),
        };
        let (lease, selected) = berth::berth::acquire_lease_and_select_ingress(
            paths,
            &mut config,
            &resolved_auth.bearer_token,
            &req,
        )?;
        vm_workspace.set_regional_env(&lease.cage.timezone, &lease.cage.locale);
        let mut lease_guard = OwnedLeaseGuard::new(
            config.clone(),
            resolved_auth.bearer_token.clone(),
            lease.lease_id.clone(),
        );
        current_session_id = Some(lease.work_session_id.clone());
        let account_id = lease
            .account_id
            .filter(|&id| id > 0)
            .map(|id| format!("acct-{id}"))
            .unwrap_or_else(|| lease.cage.cage_id.clone());

        let rebind_dir = tempfile::Builder::new()
            .prefix("ags-berth-rebind-")
            .tempdir()?;
        let rebind_file = rebind_dir.path().join("rebind.json");

        let (exec_os, exec_os_version, exec_arch) = detect_exec_os_identity();
        let platform_name = berth::berth::agent_to_platform(canonical_agent)
            .unwrap_or("unknown")
            .to_string();
        let mut shim = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: selected.candidate.url.clone(),
            lease_id: lease.lease_id.clone(),
            lease_token: lease.lease_token.clone(),
            work_session_id: lease.work_session_id.clone(),
            cage_tz: lease.cage.timezone.clone(),
            cage_country: lease.cage.country_code.clone(),
            cage_strict: true,
            rebind_file: Some(rebind_file.clone()),
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(30),
            abort_retries_on_rebind: auto_rebind,
            exec_os,
            exec_os_version,
            exec_arch,
            initial_account_id: lease.account_id,
            platform: platform_name,
        })?;
        shim.set_ingress_node_id(
            selected
                .candidate
                .node_id
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|&id| id > 0),
        );

        let account_home = berth::cage_fs::prepare_account_cage_home(
            &paths.state_dir,
            lease.account_id,
            &lease.cage,
        )?;

        let uses_host_authoritative = berth::agent_adapter::AgentRegistry::builtin()
            .resolve(canonical_agent)
            .is_some_and(|a| {
                a.session_store().persistence
                    == berth::agent_adapter::SessionPersistenceMode::HostAuthoritativePhantom
            });

        // If launching via `bh resume` / `bh restore --launch`, hydrate the target session into
        // host native storage (for HostAuthoritativePhantom agents) or into THIS exact owned
        // lease's isolated cage home (for GuestAuthoritativeMirror agents like `agy`).
        let mut used_pre_materialize = false;
        if let Some(pending) = pre_materialize.take() {
            used_pre_materialize = true;
            let prepared = if uses_host_authoritative {
                berth::session_hub::materialize_session_into_host(
                    paths,
                    &pending.row,
                    pending.target_agent,
                    &workspace_dir,
                    &real_home,
                    &pending.decryption,
                )
            } else {
                berth::session_hub::materialize_session_into_cage(
                    paths,
                    &pending.row,
                    pending.target_agent,
                    &guest_cwd,
                    &account_home,
                    &real_home,
                    &pending.decryption,
                )
            };
            let prepared = match prepared {
                Ok(p) => p,
                Err(e) => {
                    shim.shutdown();
                    lease_guard.release_now();
                    return Err(e);
                }
            };
            current_args = build_resumed_agent_args(
                pending.target_agent,
                &prepared.native_resume_args,
                &pending.passthrough_args,
            );
            if !json_mode {
                for w in &prepared.warnings {
                    eprintln!("[berth] warning: {w}");
                }
                if uses_host_authoritative {
                    eprintln!(
                        "[berth] resuming {} -> {} ({}) from host native store",
                        pending.row.provider, pending.target_agent, prepared.target_session_id,
                    );
                } else {
                    eprintln!(
                        "[berth] resuming {} -> {} ({}) inside isolated cage `{}`",
                        pending.row.provider,
                        pending.target_agent,
                        prepared.target_session_id,
                        account_home.account_key
                    );
                }
            }
        }

        // Legacy cage-home sync (skipped for HostAuthoritativePhantom agents, which project
        // directly from native host storage into a per-launch ephemeral phantom).
        if attempt == 0
            && !uses_host_authoritative
            && !no_host_sessions
            && berth::session_hub::auto_import_host_sessions_enabled()
            && let Ok(sync_agent) = berth::session_hub::canonical_agent_name(canonical_agent)
        {
            let sync_limit = berth::session_hub::host_session_sync_limit_from_env();
            let protected_resume_id =
                berth::session_hub::extract_explicit_resume_arg(canonical_agent, &current_args)
                    .map(|r| r.session_id);
            let sync_report = berth::session_hub::sync_workspace_host_sessions_into_cage(
                paths,
                sync_agent,
                &workspace_dir,
                &guest_cwd,
                &account_home,
                &real_home,
                sync_limit,
                protected_resume_id.as_deref(),
            );
            if (sync_report.imported > 0 || sync_report.refreshed > 0) && !json_mode {
                if sync_report.refreshed > 0 {
                    eprintln!(
                        "[berth] synced {} host {} session(s) (+{} refreshed) for this workspace into isolated cage `{}`",
                        sync_report.imported,
                        canonical_agent,
                        sync_report.refreshed,
                        account_home.account_key
                    );
                } else {
                    eprintln!(
                        "[berth] synced {} host {} session(s) for this workspace into isolated cage `{}`",
                        sync_report.imported, canonical_agent, account_home.account_key
                    );
                }
            }
        }

        // H1 Auto-Sanitized Host Session Resume (legacy cage-home agents only;
        // HostAuthoritativePhantom resolves & projects native host IDs directly).
        if attempt == 0 && !used_pre_materialize && !uses_host_authoritative {
            match berth::session_hub::auto_import_host_resume_if_needed(
                paths,
                canonical_agent,
                &current_args,
                &guest_cwd,
                &account_home,
                &real_home,
            ) {
                berth::session_hub::AutoHostResumeOutcome::ExpandedCagePrefix {
                    source_prefix,
                    target_session_id,
                    rewritten_args,
                } => {
                    current_args = rewritten_args;
                    if !json_mode {
                        eprintln!(
                            "[berth] expanded cage {canonical_agent} session prefix `{source_prefix}` -> `{target_session_id}` inside isolated cage `{}`",
                            account_home.account_key
                        );
                    }
                }
                berth::session_hub::AutoHostResumeOutcome::MappedSyncedHostSession {
                    source_session_id,
                    target_session_id,
                    rewritten_args,
                } => {
                    current_args = rewritten_args;
                    if !json_mode {
                        eprintln!(
                            "[berth] mapped synced host {canonical_agent} session {source_session_id} -> {target_session_id} inside isolated cage `{}`",
                            account_home.account_key
                        );
                    }
                }
                berth::session_hub::AutoHostResumeOutcome::Imported {
                    source_session_id,
                    target_session_id,
                    rewritten_args,
                    warnings,
                } => {
                    current_args = rewritten_args;
                    if !json_mode {
                        for w in &warnings {
                            eprintln!("[berth] warning: {w}");
                        }
                        eprintln!(
                            "[berth] imported & sanitized host {canonical_agent} session {source_session_id} -> {target_session_id} into isolated cage `{}`",
                            account_home.account_key
                        );
                    }
                }
                berth::session_hub::AutoHostResumeOutcome::Ambiguous {
                    requested_id,
                    match_count,
                } => {
                    if !json_mode {
                        eprintln!(
                            "[berth] warning: ambiguous {canonical_agent} session prefix `{requested_id}` ({match_count} matches); leaving arguments unchanged"
                        );
                    }
                }
                berth::session_hub::AutoHostResumeOutcome::SkippedWithWarning {
                    requested_id,
                    reason,
                } => {
                    if !json_mode {
                        eprintln!(
                            "[berth] warning: could not auto-import host {canonical_agent} session `{requested_id}` into isolated cage ({reason}); leaving arguments unchanged"
                        );
                    }
                }
                berth::session_hub::AutoHostResumeOutcome::Unchanged => {}
            }
        }

        // If we are entering a new Cage after a 409 cross-cohort rebind, cleanly migrate
        // ONLY pure session transcript (+ single-thread goal state) into the new Cage
        // and compute the state-aware continuation argv (never leaking old identity files).
        if let Some((old_home, detected, expected_target_account, prev_used_host_projection)) =
            pending_handoff.take()
        {
            if matches!(
                detected.state,
                berth::rebind_continue::SessionInterruptState::HumanBlockedOrPaused { .. }
            ) && detected.session_id.is_none()
            {
                let decision =
                    berth::rebind_continue::decide_continuation(canonical_agent, &detected);
                eprintln!(
                    "[berth] rebind halted safely (no migration/relaunch): {}",
                    decision.reason
                );
                shim.shutdown();
                lease_guard.release_now();
                return Ok(ExitCode::from(75));
            }
            if let (Some(expected_acct), Some(bound_acct)) =
                (expected_target_account, lease.account_id)
            {
                if bound_acct != 0 && bound_acct != expected_acct {
                    eprintln!(
                        "[berth] rebind target mismatch: expected account {} but lease bound account {}; aborting auto-migration to prevent cross-cage corruption",
                        expected_acct, bound_acct
                    );
                    shim.shutdown();
                    lease_guard.release_now();
                    return Ok(ExitCode::from(75));
                }
            }
            let mut detected = detected;
            let migrated_sid = if prev_used_host_projection {
                // Previous attempt negotiated `session-projection-v1`: session is
                // already durably persisted in host native storage and projected
                // across accounts with `session-owner` stripped.
                detected.session_id.clone()
            } else {
                match berth::rebind_continue::migrate_session_for_rebind_checked(
                    canonical_agent,
                    &old_home,
                    &account_home,
                    &mut detected,
                ) {
                    Ok(sid) => sid,
                    Err(err) => {
                        eprintln!("[berth] error: session migration across cages failed: {err}");
                        eprintln!(
                            "[berth] aborting auto-continue to avoid leaking or dropping session state; resume manually once resolved"
                        );
                        shim.shutdown();
                        lease_guard.release_now();
                        return Ok(ExitCode::from(75));
                    }
                }
            };
            let decision = berth::rebind_continue::decide_continuation(canonical_agent, &detected);
            eprintln!("[berth] rebind continuation: {}", decision.reason);
            current_args = berth::rebind_continue::build_rebind_argv(
                canonical_agent,
                &initial_agent_args,
                migrated_sid.as_deref(),
                &decision,
            );
        }

        let launch_started_at = std::time::SystemTime::now();
        let active_launch_guard = match berth::rebind_continue::CageActiveLaunchGuard::acquire(
            &account_home.root_dir,
            canonical_agent,
        ) {
            Some(g) => Some(g),
            None if canonical_agent == "grok" => {
                shim.shutdown();
                lease_guard.release_now();
                return Err(anyhow::anyhow!(
                    "failed to register Grok cage launch guard under {}; refusing unregistered launch that could race sibling rebinds",
                    account_home.root_dir.display()
                ));
            }
            None => None,
        };
        // Snapshot pre-launch state for BOTH host native storage and legacy cage home
        // so 409 rebind inspection always matches the ACTUAL negotiated transport mode
        // (host-authoritative `session-projection-v1` vs legacy VM mirror fallback).
        let pre_launch_host_codex_paused = if canonical_agent == "codex" {
            berth::rebind_continue::snapshot_codex_paused_goals(&real_home.join(".codex"))
        } else {
            berth::rebind_continue::PreLaunchCodexGoals::known_empty()
        };
        let legacy_mirror_home = paths
            .state_dir
            .join("cages")
            .join(&account_id)
            .join("sessions-mirror")
            .join(canonical_agent);
        let pre_launch_cage_codex_paused = if canonical_agent == "codex" {
            let codex_dir = if legacy_mirror_home.join(".codex").is_dir() {
                legacy_mirror_home.join(".codex")
            } else {
                account_home.home_dir.join(".codex")
            };
            berth::rebind_continue::snapshot_codex_paused_goals(&codex_dir)
        } else {
            berth::rebind_continue::PreLaunchCodexGoals::known_empty()
        };
        let (pre_launch_host_grok_sessions, pre_launch_host_grok_indeterminate) =
            if canonical_agent == "grok" {
                berth::rebind_continue::snapshot_grok_session_ids_checked(&real_home)
            } else {
                (std::collections::BTreeSet::new(), false)
            };
        let (pre_launch_cage_grok_sessions, pre_launch_cage_grok_indeterminate) = if canonical_agent
            == "grok"
        {
            let (mut s1, ind1) =
                berth::rebind_continue::snapshot_grok_session_ids_checked(&account_home.home_dir);
            let (s2, ind2) = if legacy_mirror_home.is_dir() {
                berth::rebind_continue::snapshot_grok_session_ids_checked(&legacy_mirror_home)
            } else {
                (std::collections::BTreeSet::new(), false)
            };
            s1.extend(s2);
            (s1, ind1 || ind2)
        } else {
            (std::collections::BTreeSet::new(), false)
        };
        let (grok_explicit_resume_id, grok_expected_prompt) = if canonical_agent == "grok" {
            berth::rebind_continue::extract_grok_launch_evidence_from_args(&current_args)
        } else {
            (None, None)
        };

        if !json_mode && std::io::stderr().is_terminal() {
            eprintln!(
                "[berth-vm] Micro-VM active ({}) | /workspace -> {} (cwd: {})",
                vm_ready.capabilities.backend_name,
                vm_workspace.workspace_host_path.display(),
                guest_cwd.display()
            );
        }

        // Connect or auto-spawn `berth __daemon` and register this supervised session.
        let daemon_handle: Option<berth::daemon::DaemonSessionHandle> = {
            let reg = berth::daemon::SessionRegistration {
                session_id: format!(
                    "{}-{}",
                    lease.work_session_id,
                    uuid::Uuid::new_v4().simple()
                ),
                berth_pid: std::process::id(),
                child_pgid: None,
                lease_id: Some(lease.lease_id.clone()),
                central_base_url: Some(config.central_url.clone()),
                bearer_token: Some(resolved_auth.bearer_token.clone()),
                cleanup_paths: vec![rebind_dir.path().to_path_buf()],
            };
            let connect_res = std::env::current_exe()
                .map_err(|e| berth::berth::BerthError::Io(format!("resolve current exe: {e}")))
                .and_then(|bh_exe| berth::daemon::connect_or_spawn(&paths.state_dir, &bh_exe))
                .and_then(|client| client.register_session(reg));
            match connect_res {
                Ok(handle) => Some(handle),
                Err(err) => {
                    if !json_mode {
                        eprintln!(
                            "[berth] warning: background supervisor daemon unavailable ({err}); continuing without daemon supervision"
                        );
                    }
                    None
                }
            }
        };
        let daemon_session = daemon_handle.map(|h| std::sync::Arc::new(std::sync::Mutex::new(h)));

        let mut lease_renewer = match LeaseRenewalHandle::start(
            config.clone(),
            resolved_auth.bearer_token.clone(),
            lease.lease_id.clone(),
            lease.expires_at.clone(),
            shim.lease_token_updater(),
            Some(LeaseReacquireSpec {
                lease_id_slot: lease_guard.lease_id_handle(),
                base_request: berth::berth::LeaseRequest {
                    work_session_id: Some(lease.work_session_id.clone()),
                    ..req.clone()
                },
                pinned_account_id: lease.account_id,
                pinned_cage_id: Some(lease.cage.cage_id.clone()),
                pinned_landing_node_id: lease.landing_node_id(),
                expected_region: Some((
                    lease.cage.timezone.clone(),
                    lease.cage.locale.clone(),
                    lease.cage.country_code.clone(),
                )),
            }),
        ) {
            Ok(h) => h,
            Err(err) => {
                shim.shutdown();
                let lease_released = lease_guard.release_now();
                finish_daemon_session_cleanly(daemon_session, lease_released);
                return Err(err);
            }
        };
        let mut status_refresher = StatusRefreshHandle::start(
            config.clone(),
            resolved_auth.bearer_token.clone(),
            shim.status_handle(),
        );
        let attempt_used_host_projection =
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let attempt_effective_resume_id =
            std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let child_exit_code: anyhow::Result<Option<i32>> =
            launch_interactive_vm_session(VmInteractiveLaunchParams {
                ready: &vm_ready,
                workspace: std::sync::Arc::clone(&vm_workspace),
                agent: canonical_agent,
                account_key: &account_id,
                real_home: &real_home,
                cage_home_dir: Some(&account_home.home_dir),
                state_dir: &paths.state_dir,
                cage: &lease.cage,
                agent_args: &current_args,
                shim: &shim,
                // Keep `skip_host_project_in` faithful to explicit user/env setting;
                // `HostSessionProjection::prepare` & `hydrate_legacy_cage_fallback`
                // still project ONLY the single explicitly requested `--resume` target!
                skip_host_project_in: no_host_sessions
                    || !berth::session_hub::auto_import_host_sessions_enabled(),
                used_host_projection_out: Some(std::sync::Arc::clone(
                    &attempt_used_host_projection,
                )),
                effective_resume_id_out: Some(std::sync::Arc::clone(&attempt_effective_resume_id)),
                json_mode,
            })
            .map(Some);
        if let Some(ref mut refresher) = status_refresher {
            refresher.stop();
        }
        lease_renewer.stop();
        let rebind_signal: Option<berth::berth::RebindSignal> = if rebind_file.is_file() {
            std::fs::read_to_string(&rebind_file)
                .ok()
                .and_then(|raw| serde_json::from_str(&raw).ok())
        } else {
            shim.metrics().last_rebind
        };

        shim.shutdown();
        let lease_released = lease_guard.release_now();
        finish_daemon_session_cleanly(daemon_session, lease_released);

        if let Some(signal) = rebind_signal {
            let has_target = !signal.recommended_cohort_tz.trim().is_empty()
                || signal.recommended_account_id.is_some();
            if attempt < max_rebinds && has_target {
                let actual_used_host_projection =
                    attempt_used_host_projection.load(std::sync::atomic::Ordering::SeqCst);
                let legacy_mirror_home = paths
                    .state_dir
                    .join("cages")
                    .join(&account_id)
                    .join("sessions-mirror")
                    .join(canonical_agent);
                let effective_grok_resume = attempt_effective_resume_id
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .or(grok_explicit_resume_id);
                let inspect_home_for_attempt = if actual_used_host_projection {
                    real_home.clone()
                } else if legacy_mirror_home.is_dir() {
                    // Legacy Micro-VM mirror fallback writes guest turns into
                    // `<state_dir>/cages/<acct>/sessions-mirror/<provider>/`.
                    legacy_mirror_home.clone()
                } else {
                    account_home.home_dir.clone()
                };
                let rebind_visible_ws = if actual_used_host_projection {
                    workspace_dir.as_path()
                } else {
                    guest_cwd.as_path()
                };
                let (pre_launch_grok_sessions, pre_launch_grok_indeterminate) =
                    if actual_used_host_projection {
                        (
                            pre_launch_host_grok_sessions,
                            pre_launch_host_grok_indeterminate,
                        )
                    } else {
                        (
                            pre_launch_cage_grok_sessions,
                            pre_launch_cage_grok_indeterminate,
                        )
                    };
                let pre_launch_codex_paused = if actual_used_host_projection {
                    pre_launch_host_codex_paused
                } else {
                    pre_launch_cage_codex_paused
                };
                let grok_evidence = berth::rebind_continue::GrokLaunchEvidence {
                    explicit_resume_id: effective_grok_resume,
                    expected_prompt: grok_expected_prompt,
                    pre_launch_session_ids: pre_launch_grok_sessions,
                    pre_launch_scan_indeterminate: pre_launch_grok_indeterminate,
                    // Fail CLOSED if active_launch_guard failed to acquire: never treat an
                    // unverified launch window as free of concurrent sibling Grok sessions!
                    sibling_launch_overlapped: active_launch_guard
                        .as_ref()
                        .map_or(true, |g| g.sibling_overlapped()),
                };
                // Keep `active_launch_guard` alive THROUGH inspection and re-check overlap AFTER
                // candidate enumeration so a sibling starting during inspection CANNOT slip through!
                let mut detected = berth::rebind_continue::inspect_cage_session_with_evidence(
                    canonical_agent,
                    &inspect_home_for_attempt,
                    rebind_visible_ws,
                    Some(launch_started_at),
                    &pre_launch_codex_paused,
                    &grok_evidence,
                );
                // If legacy mirror had no persisted session match (`Turn1Unpersisted`),
                // fall back to `account_home.home_dir`. NEVER override `HumanBlockedOrPaused`
                // (e.g., ambiguous sessions) with an empty cage!
                let mut handoff_source_home = berth::cage_fs::AccountCageHome {
                    account_key: account_home.account_key.clone(),
                    root_dir: account_home.root_dir.clone(),
                    home_dir: inspect_home_for_attempt.clone(),
                };
                if !actual_used_host_projection
                    && detected.session_id.is_none()
                    && matches!(
                        detected.state,
                        berth::rebind_continue::SessionInterruptState::Turn1Unpersisted
                    )
                    && inspect_home_for_attempt != account_home.home_dir
                {
                    detected = berth::rebind_continue::inspect_cage_session_with_evidence(
                        canonical_agent,
                        &account_home.home_dir,
                        rebind_visible_ws,
                        Some(launch_started_at),
                        &pre_launch_codex_paused,
                        &grok_evidence,
                    );
                    handoff_source_home = account_home;
                }
                let post_inspect_overlapped = active_launch_guard
                    .as_ref()
                    .map_or(true, |g| g.sibling_overlapped());
                berth::rebind_continue::enforce_grok_post_inspect_guard(
                    canonical_agent,
                    &mut detected,
                    &grok_evidence,
                    post_inspect_overlapped,
                );
                drop(active_launch_guard);
                eprintln!(
                    "[berth] cage rebind required ({} -> {}, ref={}); state={:?}; rebinding and relaunching...",
                    signal.current_cohort_tz,
                    signal.recommended_cohort_tz,
                    signal.rebind_ref,
                    detected.state
                );
                next_rebind_ref = Some(signal.rebind_ref);
                next_cohort_hint = (!signal.recommended_cohort_tz.trim().is_empty())
                    .then_some(signal.recommended_cohort_tz);
                if let Some(rec_acct) = signal.recommended_account_id {
                    next_accounts = vec![rec_acct.to_string()];
                }
                pending_handoff = Some((
                    handoff_source_home,
                    detected,
                    signal.recommended_account_id,
                    actual_used_host_projection,
                ));
                std::thread::sleep(std::time::Duration::from_millis(250));
                continue;
            }
            eprintln!(
                "[berth] Berth returned 409 cage_rebind_required (current TZ: {} -> recommended: {} / {} / {}, rebind_ref={})",
                signal.current_cohort_tz,
                signal.recommended_cohort_tz,
                signal.recommended_country_code,
                signal.recommended_locale,
                signal.rebind_ref
            );
            eprintln!(
                "[berth] To continue in the new Cage without timezone split, re-run:\n  bh {canonical_agent} --session-id {} -- --resume",
                lease.work_session_id
            );
            return Ok(ExitCode::from(75));
        }

        let exit_code = child_exit_code?;
        return Ok(exit_code
            .and_then(|c| u8::try_from(c).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from));
    }

    Ok(ExitCode::from(75))
}

fn detect_exec_os_identity() -> (String, String, String) {
    let arch = match std::env::consts::ARCH {
        "aarch64" | "arm64" => "arm64".to_string(),
        _ => "x64".to_string(),
    };
    ("Linux".to_string(), "Debian 13".to_string(), arch)
}

// ---------------------------------------------------------------------------
// Micro-VM CLI (`berth vm ...`) and Agent-Agnostic Exec (`berth exec ...`)
// ---------------------------------------------------------------------------

const VM_COMPANION_BINARIES: &[&str] = &[
    "berth-vmhost",
    "berth-bridge",
    "berth-guestd",
    "berth-sshfs",
    "berth-vz",
];

#[derive(Debug, Clone, serde::Serialize)]
struct CompanionBinaryStatus {
    name: String,
    available: bool,
    path: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct VmStatusReport {
    backend: berth::vm::HostVmCapabilities,
    store_dir: String,
    store_initialized: bool,
    active_generation: Option<String>,
    rollback_generation: Option<String>,
    active_updated_at: Option<String>,
    generations: Vec<String>,
    live_pins: std::collections::BTreeMap<String, String>,
    companions: Vec<CompanionBinaryStatus>,
    #[serde(default)]
    warm_vms: Vec<berth::vm::WarmVmInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_service: Option<serde_json::Value>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct VmStopEntry {
    vm_id: String,
    stopped: bool,
    forced: bool,
    unpinned_ref: bool,
    detail: String,
}

#[derive(Debug, Clone, serde::Serialize)]
struct VmStopReport {
    backend: String,
    stopped: Vec<VmStopEntry>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct VmAgentRow {
    id: &'static str,
    aliases: &'static [&'static str],
    display_name: &'static str,
    platform: &'static str,
    binary_name: &'static str,
    layer2_binary_relpath: &'static str,
    supports_stream_json: bool,
    session_store_kind: berth::agent_adapter::SessionStoreKind,
    session_store_root: &'static str,
}

fn resolve_vm_store_dir(state_dir: &Path, override_dir: Option<&Path>) -> PathBuf {
    berth::berth::resolve_live_vm_store_dir(state_dir, override_dir)
}

fn companion_extra_bin_dirs(state_dir: &Path, store_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs_to_search = Vec::new();
    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
    {
        dirs_to_search.push(exe_dir);
    }
    dirs_to_search.push(state_dir.join("vm").join("bin"));
    if let Some(store) = store_dir
        && let Some(parent) = store.parent()
    {
        dirs_to_search.push(parent.join("bin"));
    }
    #[cfg(windows)]
    if let Some(user_profile) = std::env::var_os("USERPROFILE") {
        let profile = PathBuf::from(user_profile);
        dirs_to_search.push(profile.join(".local").join("bin"));
        dirs_to_search.push(
            profile
                .join(".local")
                .join("state")
                .join("berth")
                .join("vm")
                .join("bin"),
        );
    }
    if berth::vm::detect_wsl2()
        && let Some(win_profile) = berth::vm::resolve_wsl2_windows_profile_mnt()
    {
        dirs_to_search.push(win_profile.join(".local").join("bin"));
        dirs_to_search.push(
            win_profile
                .join(".local")
                .join("state")
                .join("berth")
                .join("vm")
                .join("bin"),
        );
    }
    dirs_to_search
}

fn probe_companion_binary_in(
    name: &str,
    state_dir: &Path,
    store_dir: Option<&Path>,
) -> CompanionBinaryStatus {
    let mut candidates: Vec<String> = vec![name.to_string()];
    if (cfg!(windows) || berth::vm::detect_wsl2()) && !name.to_ascii_lowercase().ends_with(".exe") {
        candidates.push(format!("{name}.exe"));
    }

    let search_dirs = companion_extra_bin_dirs(state_dir, store_dir);

    for cand in &candidates {
        for dir in &search_dirs {
            let p = dir.join(cand);
            if p.is_file() {
                return CompanionBinaryStatus {
                    name: name.to_string(),
                    available: true,
                    path: Some(p.display().to_string()),
                };
            }
        }
        if let Ok(found) = which::which(cand) {
            return CompanionBinaryStatus {
                name: name.to_string(),
                available: true,
                path: Some(found.display().to_string()),
            };
        }
    }

    CompanionBinaryStatus {
        name: name.to_string(),
        available: false,
        path: None,
    }
}

fn resolve_vmhost_exe(state_dir: &Path, store_dir: Option<&Path>) -> Option<PathBuf> {
    probe_companion_binary_in("berth-vmhost.exe", state_dir, store_dir)
        .path
        .or_else(|| probe_companion_binary_in("berth-vmhost", state_dir, store_dir).path)
        .map(PathBuf::from)
}

fn probe_companion_binaries(
    state_dir: &Path,
    store_dir: Option<&Path>,
) -> Vec<CompanionBinaryStatus> {
    VM_COMPANION_BINARIES
        .iter()
        .map(|name| probe_companion_binary_in(name, state_dir, store_dir))
        .collect()
}

fn host_vm_remediation_steps(caps: &berth::vm::HostVmCapabilities) -> Vec<String> {
    let mut steps = Vec::new();
    if let Some(ref r) = caps.remediation
        && !r.trim().is_empty()
    {
        steps.push(r.clone());
    }
    match caps.backend_name {
        "firecracker" => {
            if !caps.kvm_available {
                steps.push(
                    "Enable KVM virtualization in BIOS/UEFI and grant R/W access to /dev/kvm (e.g. `sudo usermod -aG kvm $USER` and re-login)."
                        .to_string(),
                );
            }
            if !caps.available {
                steps.push(
                    "Install the `firecracker` binary into PATH and publish a signed Micro-VM generation via `berth vm init --manifest <manifest.json> --artifacts-dir <dir> --pubkey <pubkey.pem>`."
                        .to_string(),
                );
            }
        }
        "hcs" => {
            if !caps.available {
                steps.push(
                    "On Windows, enable Virtual Machine Platform (`Enable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform`), install & start the `berth-vmhost` service, and ensure `berth-bridge.exe` is in PATH (required for WSL2 interop)."
                        .to_string(),
                );
            }
        }
        "apple-vz" => {
            if !caps.available {
                steps.push(
                    "On Apple Silicon macOS (`aarch64-apple-darwin`), install the `berth-vz` helper signed with `com.apple.security.virtualization` and publish a signed Micro-VM generation via `berth vm init`."
                        .to_string(),
                );
            }
        }
        _ => {}
    }
    steps
}

fn build_vm_status_report(state_dir: &Path, store_dir: &Path) -> anyhow::Result<VmStatusReport> {
    let backend = berth::vm::select_host_backend();
    let backend_caps = backend.probe_host();
    let warm_vms = backend.list_warm_vms_info().unwrap_or_default();
    let store = berth::vm::ImageStore::open(store_dir);
    let active = store.read_active()?;
    let generations = store.list_generations()?;
    let live_pins = if store.refs_dir().is_dir() {
        store.list_refs()?
    } else {
        std::collections::BTreeMap::new()
    };
    let companions = probe_companion_binaries(state_dir, Some(store_dir));

    Ok(VmStatusReport {
        backend: backend_caps,
        store_dir: store_dir.display().to_string(),
        store_initialized: store.generations_dir().is_dir() && store.refs_dir().is_dir(),
        active_generation: active.as_ref().map(|a| a.active.clone()),
        rollback_generation: active.as_ref().and_then(|a| a.previous.clone()),
        active_updated_at: active.as_ref().map(|a| a.updated_at.clone()),
        generations,
        live_pins,
        companions,
        warm_vms,
        host_service: None,
    })
}

fn build_windows_vmhost_service_config(
    state_dir: &Path,
    pipe_override: Option<&str>,
    owner_sid_override: Option<&str>,
) -> anyhow::Result<berth::vm::VmHostServiceConfig> {
    let vmhost_exe = resolve_vmhost_exe(state_dir, None).ok_or_else(|| {
        anyhow::anyhow!(
            "berth-vmhost.exe not found; install Berth Windows companions into %USERPROFILE%\\.local\\bin first"
        )
    })?;
    let vmhost_exe_win = berth::vm::to_windows_path(&vmhost_exe)?;
    let vm_state_win = if cfg!(windows) {
        let profile = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow::anyhow!("USERPROFILE is not set on Windows"))?;
        berth::vm::to_windows_path(
            &profile
                .join(".local")
                .join("state")
                .join("berth")
                .join("vm"),
        )?
    } else if berth::vm::detect_wsl2() {
        let profile = berth::vm::resolve_wsl2_windows_profile_mnt().ok_or_else(|| {
            anyhow::anyhow!("unable to resolve Windows user profile directory from WSL2")
        })?;
        berth::vm::to_windows_path(
            &profile
                .join(".local")
                .join("state")
                .join("berth")
                .join("vm"),
        )?
    } else {
        anyhow::bail!("Windows Scheduled Task configuration requires Windows or WSL2");
    };
    let trimmed_state = vm_state_win.trim_end_matches(['\\', '/']);
    let owner_sid = match owner_sid_override {
        Some(s) => {
            berth::vm::validate_windows_sid(s)?;
            s.to_string()
        }
        None => berth::vm::resolve_windows_user_sid()?,
    };
    let pipe_path = pipe_override
        .map(str::to_string)
        .unwrap_or_else(|| berth::vm::HcsConfig::default().pipe_path);
    berth::vm::validate_local_pipe_path(&pipe_path)?;

    Ok(berth::vm::VmHostServiceConfig {
        vmhost_exe_win,
        pipe_path,
        auth_key_win: format!("{trimmed_state}\\vmhost.key"),
        warm_registry_win: format!("{trimmed_state}\\warm-vms.json"),
        log_file_win: format!("{trimmed_state}\\vmhost.log"),
        owner_sid,
        working_dir_win: trimmed_state.to_string(),
    })
}

fn query_host_service_status_json(state_dir: &Path) -> serde_json::Value {
    if berth::vm::detect_hcs_mode() != berth::vm::HcsExecutionMode::Unsupported {
        let hcs = berth::vm::HcsBackend::new(berth::vm::HcsConfig::default());
        let st = berth::vm::query_vmhost_service_status(&hcs);
        serde_json::to_value(st).unwrap_or(serde_json::Value::Null)
    } else {
        let st = berth::vm::query_unix_vmhost_service_status(state_dir);
        serde_json::to_value(st).unwrap_or(serde_json::Value::Null)
    }
}

fn install_host_vm_service_json(
    state_dir: &Path,
    start_if_stopped: bool,
    allow_uac_elevation: bool,
    pipe_override: Option<&str>,
    owner_sid_override: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    if berth::vm::detect_hcs_mode() != berth::vm::HcsExecutionMode::Unsupported {
        let cfg =
            build_windows_vmhost_service_config(state_dir, pipe_override, owner_sid_override)?;
        let report =
            berth::vm::install_vmhost_scheduled_task(&cfg, start_if_stopped, allow_uac_elevation)?;
        Ok(serde_json::to_value(report)?)
    } else {
        let current_exe = std::env::current_exe()
            .map_err(|e| anyhow::anyhow!("unable to resolve current berth executable path: {e}"))?;
        let report =
            berth::vm::install_unix_vmhost_service(&current_exe, state_dir, start_if_stopped)?;
        Ok(serde_json::to_value(report)?)
    }
}

fn normalize_vm_stop_target_id(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("account / VM ID cannot be empty");
    }
    let vm_id = if trimmed.starts_with("vm-") {
        trimmed.to_string()
    } else {
        format!("vm-{trimmed}")
    };
    berth::vm::validate_safe_id(&vm_id, "vm_id")?;
    Ok(vm_id)
}

fn resolve_account_home_disk_path(
    backend_name: &str,
    state_dir: &Path,
    store: &berth::vm::ImageStore,
    account_key: &str,
) -> PathBuf {
    if backend_name == "hcs" {
        store
            .root()
            .parent()
            .unwrap_or(state_dir)
            .join("accounts")
            .join(account_key)
            .join("home.vhdx")
    } else {
        state_dir
            .join("cages")
            .join(account_key)
            .join("vm")
            .join("home.img")
    }
}

fn send_guest_shutdown_for_stop(
    backend: &std::sync::Arc<dyn berth::vm::VmBackend>,
    handle: &berth::vm::VmHandle,
    home_disk_path: &Path,
    fstrim: bool,
) -> Result<(), berth::vm::VmError> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|e| berth::vm::VmError::Backend {
            backend: backend.name(),
            message: format!("failed building tokio runtime for guest shutdown: {e}"),
        })?;
    rt.block_on(async {
        let open_backend = std::sync::Arc::clone(backend);
        let open_handle = handle.clone();
        let rt_handle = tokio::runtime::Handle::current();
        let open_res = tokio::task::spawn_blocking(move || {
            let _enter = rt_handle.enter();
            open_backend.open_transport(&open_handle)
        })
        .await;
        let transport = match open_res {
            Ok(Ok(t)) => t,
            Ok(Err(err)) => return Err(err),
            Err(join_err) => {
                return Err(berth::vm::VmError::Backend {
                    backend: backend.name(),
                    message: format!("open_transport task failed during vm stop: {join_err}"),
                });
            }
        };
        let send_res = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            transport.send_control(berth_protocol::ControlMessage::Shutdown {
                grace_ms: 3_000,
                fstrim,
            }),
        )
        .await;
        if !matches!(send_res, Ok(Ok(_))) {
            transport.close().await;
            return Err(berth::vm::VmError::SessionSync(format!(
                "refusing non-forced stop of '{}': failed delivering graceful Shutdown to guest; pass --force if safe",
                handle.vm_id
            )));
        }
        // Strictly exceed `berth-guestd`'s 13s phantom drain/refusal window AND
        // require explicit affirmative `__shutdown_ready__` confirmation so an
        // abrupt transport disconnect/EOF/mux error can NEVER be mistaken for
        // completed guest data preservation!
        let wait_budget = if backend.name() == "fake" {
            std::time::Duration::from_secs(2)
        } else {
            std::time::Duration::from_secs(16)
        };
        let outcome = transport
            .wait_for_shutdown_confirmed_or_refused(wait_budget)
            .await;
        let explicit_refusal = transport.unpreserved_data_refusal();
        if outcome.is_ok() {
            let close_wait = if backend.name() == "fake" {
                std::time::Duration::from_millis(200)
            } else {
                std::time::Duration::from_secs(3)
            };
            let _ = transport.wait_for_closed(close_wait).await;
        }
        transport.close().await;
        match outcome {
            Ok(()) => {
                berth::vm::clear_unpreserved_projection_marker(home_disk_path);
                Ok(())
            }
            Err(reason) => {
                let mut marker_note = String::new();
                if let Some(refusal) = explicit_refusal
                    && let Err(m_err) = berth::vm::write_unpreserved_projection_marker(
                        home_disk_path,
                        &handle.vm_id,
                        &refusal,
                    )
                {
                    marker_note = format!("; warning: {m_err}");
                }
                Err(berth::vm::VmError::SessionSync(format!(
                    "refusing non-forced stop of warm VM '{}': guest did not confirm safe Shutdown ({reason}{marker_note}); pass --force if safe",
                    handle.vm_id
                )))
            }
        }
    })
}

fn cleanup_disposable_root_clones(state_dir: &Path, store: &berth::vm::ImageStore, vm_id: &str) {
    let account_key = vm_id.strip_prefix("vm-").unwrap_or(vm_id);
    if berth::vm::validate_safe_id(account_key, "account_key").is_err() {
        return;
    }
    if let Some(store_parent) = store.root().parent() {
        let hcs_home = store_parent
            .join("accounts")
            .join(account_key)
            .join("home.vhdx");
        let hcs_root_rw = berth::vm::disposable_root_vhdx_path_for_home(&hcs_home);
        let _ = std::fs::remove_file(&hcs_root_rw);
    }
    let unix_home = state_dir
        .join("cages")
        .join(account_key)
        .join("vm")
        .join("home.img");
    let unix_root_rw = berth::vm::disposable_root_ext4_path_for_home(&unix_home);
    let _ = std::fs::remove_file(&unix_root_rw);
}

fn stop_warm_vms_with_backend(
    backend: &std::sync::Arc<dyn berth::vm::VmBackend>,
    state_dir: &Path,
    store: &berth::vm::ImageStore,
    account: Option<&str>,
    all: bool,
    force: bool,
) -> anyhow::Result<VmStopReport> {
    if all && account.is_some() {
        anyhow::bail!("specify either an <account> or `--all`, not both");
    }
    if !all && account.is_none() {
        anyhow::bail!("specify an <account> (e.g. `acct-30`) or pass `--all`");
    }

    let live_warm = backend.list_warm_vms_info()?;
    let targets: Vec<(String, Option<berth::vm::WarmVmInfo>)> = if all {
        live_warm
            .into_iter()
            .map(|w| (w.vm_id.clone(), Some(w)))
            .collect()
    } else {
        let vm_id = normalize_vm_stop_target_id(account.unwrap_or_default())?;
        let found = live_warm
            .into_iter()
            .find(|w| w.vm_id.eq_ignore_ascii_case(&vm_id));
        vec![(vm_id, found)]
    };

    let mut stopped_entries = Vec::new();
    for (vm_id, warm_opt) in targets {
        let account_key = vm_id.strip_prefix("vm-").unwrap_or(&vm_id).to_string();
        let home_disk_path =
            resolve_account_home_disk_path(backend.name(), state_dir, store, &account_key);

        if !force
            && let Some(marker_reason) =
                berth::vm::read_unpreserved_projection_marker(&home_disk_path)
        {
            return Err(berth::vm::VmError::SessionSync(format!(
                "refusing non-forced stop of '{vm_id}' due to unresolved projection marker: {marker_reason}; recover session data or pass --force"
            ))
            .into());
        }

        if let Some(ref warm) = warm_opt
            && !force
        {
            if !warm.activity_known {
                return Err(berth::vm::VmError::LockConflict(format!(
                    "refusing non-forced stop of '{}' because the host daemon does not advertise warm_vm (session activity unknown); upgrade berth-vmhost or pass --force",
                    warm.vm_id
                ))
                .into());
            }
            if warm.active_connections > 0 {
                return Err(berth::vm::VmError::LockConflict(format!(
                    "refusing to stop warm VM '{}' while {} active session(s) are connected; close sessions or pass --force",
                    warm.vm_id, warm.active_connections
                ))
                .into());
            }
        }

        let home_dir_exists = home_disk_path.parent().is_some_and(Path::is_dir);

        // If the VM is actively `Prewarming` during a non-forced stop, wait for
        // the prewarm transition to settle and reinspect so we NEVER skip the
        // guest `__shutdown_ready__` handshake and kill a freshly booted VM!
        let mut warm_opt = warm_opt;
        if !force
            && warm_opt
                .as_ref()
                .is_some_and(|w| w.state.eq_ignore_ascii_case("Prewarming"))
        {
            let settle_deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            loop {
                std::thread::sleep(std::time::Duration::from_millis(150));
                warm_opt = backend.inspect_warm_vm(&vm_id)?;
                if !warm_opt
                    .as_ref()
                    .is_some_and(|w| w.state.eq_ignore_ascii_case("Prewarming"))
                {
                    break;
                }
                if std::time::Instant::now() >= settle_deadline {
                    return Err(berth::vm::VmError::LockConflict(format!(
                        "warm VM '{vm_id}' is still pre-warming after 15s; retry shortly or pass --force"
                    ))
                    .into());
                }
            }
            if let Some(ref w) = warm_opt
                && w.active_connections > 0
            {
                return Err(berth::vm::VmError::LockConflict(format!(
                    "refusing to stop warm VM '{}' while {} active session(s) are connected; close sessions or pass --force",
                    w.vm_id, w.active_connections
                ))
                .into());
            }
        }

        let warm_is_running_or_prewarming = warm_opt.as_ref().is_some_and(|w| {
            w.state.eq_ignore_ascii_case("Running") || w.state.eq_ignore_ascii_case("Prewarming")
        });

        // Serialize stop + rootfs cleanup + generation unpin against concurrent CLI
        // launches and direct-backend VMs:
        // - For non-running `Persisted` or absent records on a Unix daemon, acquire
        //   the actual VM-lifetime `<home>.lock` BEFORE mutating daemon state or
        //   touching clones/pins so a live direct VM can NEVER lose its resources!
        // - For `Running`/`Prewarming` VMs, hold `<home>.session.lock` (Unix daemon)
        //   or `<home>.lock` (HCS/other) during non-forced shutdown.
        let mut pre_lifetime_lock: Option<berth::vm::HomeDiskLock> = None;
        let stop_lock = if !force && home_dir_exists {
            if backend.owns_vm_lifetime_disk_lock() {
                if !warm_is_running_or_prewarming {
                    pre_lifetime_lock = Some(berth::vm::HomeDiskLock::acquire(&home_disk_path)?);
                }
                Some(berth::vm::HomeDiskLock::acquire_session(&home_disk_path)?)
            } else if backend.name() == "hcs" || home_disk_path.exists() {
                Some(berth::vm::HomeDiskLock::acquire(&home_disk_path)?)
            } else {
                None
            }
        } else {
            None
        };
        let stop_owner_token = stop_lock
            .as_ref()
            .and_then(berth::vm::HomeDiskLock::owner_token);

        let handle = berth::vm::VmHandle {
            vm_id: vm_id.clone(),
            account_key: account_key.clone(),
            backend_name: backend.name().to_string(),
            generation_id: warm_opt
                .as_ref()
                .and_then(|w| w.generation_id.clone())
                .unwrap_or_default(),
            runtime_id: warm_opt
                .as_ref()
                .map(|w| w.runtime_id.clone())
                .unwrap_or_default(),
            control_endpoint: warm_opt
                .as_ref()
                .and_then(|w| w.control_endpoint.clone())
                .unwrap_or_default(),
            vsock_cid: None,
            vsock_port: berth::vm::DEFAULT_GUESTD_VSOCK_PORT,
            pid: None,
            created_at_unix: 0,
        };

        let (stopped, confirmed_absent, mut detail) = if let Some(ref warm) = warm_opt {
            if !force && warm.state.eq_ignore_ascii_case("Running") {
                send_guest_shutdown_for_stop(backend, &handle, &home_disk_path, true)?;
            }
            // NEVER escalate a non-forced shutdown failure (especially busy/LockConflict
            // or data-preservation refusals) to force_kill; require explicit `--force`.
            if force {
                backend.force_kill(&handle)?;
                berth::vm::clear_unpreserved_projection_marker(&home_disk_path);
                (true, true, "force-stopped warm VM".to_string())
            } else if warm.state.eq_ignore_ascii_case("Persisted") {
                backend.cancel_persisted_warm_vm(&handle)?;
                (true, true, "canceled persisted warm entry".to_string())
            } else {
                backend.shutdown_graceful_for_owner(
                    &handle,
                    true,
                    std::time::Duration::from_secs(5),
                    stop_owner_token,
                )?;
                let msg = if warm.state.eq_ignore_ascii_case("Prewarming") {
                    "canceled persisted warm entry".to_string()
                } else {
                    "gracefully stopped warm VM (with guest fstrim)".to_string()
                };
                (true, true, msg)
            }
        } else if backend.supports_persistent_warm_vm() {
            match backend.cancel_persisted_warm_vm(&handle) {
                Ok(()) => (
                    true,
                    true,
                    "cleared persisted warm VM entry (VM was not running)".to_string(),
                ),
                Err(berth::vm::VmError::LockConflict(msg)) => {
                    return Err(berth::vm::VmError::LockConflict(msg).into());
                }
                Err(berth::vm::VmError::Backend { ref message, .. })
                    if message.to_ascii_lowercase().contains("not managed") =>
                {
                    (false, true, "VM not running".to_string())
                }
                Err(err) => return Err(err.into()),
            }
        } else {
            (false, false, "VM not running".to_string())
        };

        // Hold authoritative exclusive disk ownership (and session ownership on
        // Unix daemons) through rootfs clone removal and generation unpinning —
        // including after `--force` and `Persisted` paths! On `--force`, retry
        // briefly so an abruptly killed CLI process can exit and release its
        // lock; if still held, report pending cleanup explicitly instead of
        // silently stranding refs.
        let mut unpinned_ref = false;
        if stopped || confirmed_absent {
            let need_post_session =
                stop_lock.is_none() && home_dir_exists && backend.owns_vm_lifetime_disk_lock();
            let need_post_disk = pre_lifetime_lock.is_none()
                && (stop_lock.is_none() || backend.owns_vm_lifetime_disk_lock())
                && home_dir_exists;
            let retry_deadline = if force {
                std::time::Instant::now() + std::time::Duration::from_secs(3)
            } else {
                std::time::Instant::now()
            };
            let mut post_session_guard = None;
            let mut post_disk_guard = None;
            loop {
                if need_post_session && post_session_guard.is_none() {
                    post_session_guard =
                        berth::vm::HomeDiskLock::acquire_session(&home_disk_path).ok();
                }
                if need_post_disk && post_disk_guard.is_none() {
                    post_disk_guard = berth::vm::HomeDiskLock::acquire(&home_disk_path).ok();
                }
                let got_session = !need_post_session || post_session_guard.is_some();
                let got_disk = !need_post_disk || post_disk_guard.is_some();
                if (got_session && got_disk) || std::time::Instant::now() >= retry_deadline {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            let owns_cleanup_locks = !home_dir_exists
                || ((pre_lifetime_lock.is_some()
                    || post_disk_guard.is_some()
                    || (!backend.owns_vm_lifetime_disk_lock() && stop_lock.is_some()))
                    && (!backend.owns_vm_lifetime_disk_lock()
                        || stop_lock.is_some()
                        || post_session_guard.is_some()));

            if owns_cleanup_locks {
                cleanup_disposable_root_clones(state_dir, store, &vm_id);
                if store.refs_dir().is_dir() {
                    unpinned_ref = store.release_ref(&vm_id)?;
                }
            } else {
                let pending_msg = format!(
                    "cleanup/unpin pending because another process still holds disk/session lock; re-run `berth vm stop {account_key}` once it exits"
                );
                eprintln!("warning: {vm_id}: {pending_msg}");
                detail.push_str(&format!(" ({pending_msg})"));
            }
            drop(post_disk_guard);
            drop(post_session_guard);
        }
        drop(pre_lifetime_lock);
        drop(stop_lock);

        stopped_entries.push(VmStopEntry {
            vm_id,
            stopped,
            forced: force,
            unpinned_ref,
            detail,
        });
    }

    Ok(VmStopReport {
        backend: backend.name().to_string(),
        stopped: stopped_entries,
    })
}

fn build_vm_agents_report() -> Vec<VmAgentRow> {
    let registry = berth::agent_adapter::AgentRegistry::builtin();
    registry
        .list()
        .into_iter()
        .filter_map(|spec| {
            let adapter = registry.resolve(spec.id)?;
            let store = adapter.session_store();
            Some(VmAgentRow {
                id: spec.id,
                aliases: spec.aliases,
                display_name: spec.display_name,
                platform: spec.platform,
                binary_name: spec.binary_name,
                layer2_binary_relpath: spec.layer2_binary_relpath,
                supports_stream_json: spec.supports_stream_json,
                session_store_kind: store.kind,
                session_store_root: store.guest_root_relpath,
            })
        })
        .collect()
}

fn cmd_vm(command: VmCommand, json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    match command {
        VmCommand::Status { store_dir } => {
            let resolved_store = resolve_vm_store_dir(&paths.state_dir, store_dir.as_deref());
            let mut report = build_vm_status_report(&paths.state_dir, &resolved_store)?;
            report.host_service = Some(query_host_service_status_json(&paths.state_dir));
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("berth vm status");
                println!(
                    "  backend            {} (available={}, platform={}/{}, wsl2={})",
                    report.backend.backend_name,
                    report.backend.available,
                    report.backend.platform,
                    report.backend.arch,
                    report.backend.is_wsl2
                );
                for d in &report.backend.details {
                    println!("    detail           {d}");
                }
                if let Some(ref rem) = report.backend.remediation {
                    println!("    remediation      {rem}");
                }
                if let Some(ref svc) = report.host_service {
                    let installed = svc
                        .get("installed")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let reachable = svc
                        .get("vmhost_reachable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let warm = svc
                        .get("warm_vm")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let multi_session = svc
                        .get("multi_session")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let state = svc
                        .get("task_state")
                        .or_else(|| svc.get("service_state"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown");
                    println!(
                        "  host_service       installed={installed} state={state} reachable={reachable} warm_vm={warm} multi_session={multi_session}"
                    );
                }
                println!("  warm_vms           {}", report.warm_vms.len());
                for vm in &report.warm_vms {
                    println!(
                        "    warm             {} state={} gen={} active={} prewarmed={}",
                        vm.vm_id,
                        vm.state,
                        vm.generation_id.as_deref().unwrap_or("(unknown)"),
                        vm.active_connections,
                        vm.prewarmed
                    );
                }
                println!(
                    "  image_store        {} (initialized={})",
                    report.store_dir, report.store_initialized
                );
                println!(
                    "  active_generation  {}",
                    report.active_generation.as_deref().unwrap_or("(none)")
                );
                println!(
                    "  rollback_gen       {}",
                    report.rollback_generation.as_deref().unwrap_or("(none)")
                );
                println!(
                    "  generations        {}",
                    if report.generations.is_empty() {
                        "(none)".to_string()
                    } else {
                        report.generations.join(", ")
                    }
                );
                println!("  live_pins          {}", report.live_pins.len());
                for (vm_id, gen_id) in &report.live_pins {
                    println!("    pin              {vm_id} -> {gen_id}");
                }
                println!("  companions:");
                for comp in &report.companions {
                    let status = if comp.available {
                        comp.path.as_deref().unwrap_or("available")
                    } else {
                        "missing"
                    };
                    println!("    {:<16} {status}", comp.name);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        VmCommand::Init {
            store_dir,
            manifest,
            artifacts_dir,
            pubkey,
            release_url,
            offline,
            allow_downgrade,
            skip_service,
        } => {
            let custom_store_override = store_dir.is_some();
            let resolved_store = resolve_vm_store_dir(&paths.state_dir, store_dir.as_deref());
            let store = berth::vm::ImageStore::open(&resolved_store);
            std::fs::create_dir_all(store.generations_dir())?;
            std::fs::create_dir_all(store.refs_dir())?;

            let mut published: Option<berth::vm::ActiveGenerationState> = None;
            let mut published_manifest: Option<berth::vm::GenerationManifest> = None;
            let mut already_up_to_date = false;

            if let Some(manifest_path) = manifest {
                let parsed_manifest = berth::vm::GenerationManifest::load_file(&manifest_path)?;
                let loaded_pk = pubkey
                    .as_deref()
                    .map(berth::vm::Ed25519PublicKey::load_file)
                    .transpose()?;
                let art_dir = artifacts_dir
                    .or_else(|| manifest_path.parent().map(Path::to_path_buf))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "unable to determine --artifacts-dir for manifest {}",
                            manifest_path.display()
                        )
                    })?;
                let active_state =
                    store.publish(&parsed_manifest, Some(&art_dir), loaded_pk.as_ref())?;
                published = Some(active_state);
                published_manifest = Some(parsed_manifest);
            } else if !offline {
                if artifacts_dir.is_some() {
                    anyhow::bail!("`--artifacts-dir` can only be used together with `--manifest`");
                }
                let expected_arch = berth::vm::current_host_vm_arch()?;
                let effective_release_url =
                    berth::vm::resolve_release_base_url(release_url.as_deref());
                // `--release-url` and `--pubkey` are strictly independent: overriding the URL
                // never disables Ed25519 verification against the compiled-in signing key.
                let effective_pk = match pubkey.as_deref() {
                    Some(pk_path) => berth::vm::Ed25519PublicKey::load_file(pk_path)?,
                    None => berth::vm::default_vm_image_signing_pubkey()?,
                };
                let dl_opts = berth::vm::DownloadOptions {
                    progress_to_stderr: !json_mode,
                    ..berth::vm::DownloadOptions::default()
                };
                let dl_res = berth::vm::download_and_publish_generation_with_options(
                    &store,
                    &effective_release_url,
                    &effective_pk,
                    expected_arch,
                    allow_downgrade,
                    &dl_opts,
                )?;
                already_up_to_date = dl_res.already_up_to_date;
                published = Some(dl_res.active_state);
                published_manifest = Some(dl_res.manifest);
            }

            let vhdx_acl_report = if let Some(ref pub_manifest) = published_manifest {
                let gen_dir = store.generation_dir(&pub_manifest.generation_id)?;
                let vmhost_bin = resolve_vmhost_exe(&paths.state_dir, Some(&resolved_store));
                berth::vm::apply_hcs_vhdx_ro_acls(
                    &gen_dir,
                    pub_manifest,
                    vmhost_bin.as_deref(),
                    berth::vm::detect_hcs_mode(),
                )?
            } else {
                berth::vm::VhdxAclReport {
                    vhdx_acls_applied: false,
                    files: Vec::new(),
                    warning: None,
                }
            };

            let mut service_install: Option<serde_json::Value> = None;
            let mut service_warning: Option<String> = None;
            if !offline && !skip_service && !custom_store_override {
                let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
                match install_host_vm_service_json(
                    &paths.state_dir,
                    true,
                    interactive && !json_mode,
                    None,
                    None,
                ) {
                    Ok(report) => {
                        if let Some(w) = report.get("warning").and_then(|v| v.as_str()) {
                            service_warning = Some(w.to_string());
                        }
                        service_install = Some(report);
                    }
                    Err(err) => {
                        service_warning = Some(format!(
                            "warm-VM host service setup skipped/deferred: {err}"
                        ));
                    }
                }
            }

            let status = build_vm_status_report(&paths.state_dir, &resolved_store)?;
            let mut remediation_steps = host_vm_remediation_steps(&status.backend);
            if let Some(ref warn_msg) = vhdx_acl_report.warning {
                remediation_steps.push(warn_msg.clone());
            }
            if let Some(ref warn_msg) = service_warning {
                remediation_steps.push(warn_msg.clone());
            }

            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "initialized": true,
                        "store_dir": status.store_dir,
                        "published": published,
                        "already_up_to_date": already_up_to_date,
                        "vhdx_acls_applied": vhdx_acl_report.vhdx_acls_applied,
                        "vhdx_acl_files": vhdx_acl_report.files,
                        "vhdx_acl_warning": vhdx_acl_report.warning,
                        "service_install": service_install,
                        "service_warning": service_warning,
                        "backend": status.backend,
                        "companions": status.companions,
                        "remediation_steps": remediation_steps,
                    }))?
                );
            } else {
                println!("berth vm init: image store ready at {}", status.store_dir);
                if let Some(ref pub_state) = published {
                    let note = if already_up_to_date {
                        " (already up to date)"
                    } else {
                        ""
                    };
                    println!(
                        "  published          {}{} (previous: {})",
                        pub_state.active,
                        note,
                        pub_state.previous.as_deref().unwrap_or("none")
                    );
                }
                if vhdx_acl_report.vhdx_acls_applied {
                    println!(
                        "  vhdx_ro_acls       applied & verified ({} file(s))",
                        vhdx_acl_report.files.len()
                    );
                } else if let Some(ref warn_msg) = vhdx_acl_report.warning {
                    eprintln!("warning: {warn_msg}");
                }
                if let Some(ref svc) = service_install {
                    let installed = svc
                        .get("installed")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let reachable = svc
                        .get("vmhost_reachable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let already = svc
                        .get("already_running")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    println!(
                        "  host_service       installed={installed} reachable={reachable} already_running={already}"
                    );
                }
                println!(
                    "  backend            {} (available={})",
                    status.backend.backend_name, status.backend.available
                );
                if !remediation_steps.is_empty() {
                    println!("  prerequisites / next steps:");
                    for step in &remediation_steps {
                        println!("    - {step}");
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        VmCommand::Stop {
            account,
            all,
            force,
            store_dir,
        } => {
            let resolved_store = resolve_vm_store_dir(&paths.state_dir, store_dir.as_deref());
            let store = berth::vm::ImageStore::open(&resolved_store);
            let backend = berth::vm::select_host_backend();
            let report = stop_warm_vms_with_backend(
                &backend,
                &paths.state_dir,
                &store,
                account.as_deref(),
                all,
                force,
            )?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.stopped.is_empty() {
                println!(
                    "berth vm stop: no running warm VMs found ({})",
                    report.backend
                );
            } else {
                println!("berth vm stop ({}):", report.backend);
                for entry in &report.stopped {
                    println!(
                        "  {:<18} stopped={} unpinned_ref={} ({})",
                        entry.vm_id, entry.stopped, entry.unpinned_ref, entry.detail
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        VmCommand::Service { action } => match action {
            VmServiceCommand::Install {
                no_start,
                elevate,
                no_elevate,
                pipe,
                owner_sid,
                state_dir,
            } => {
                let target_state = state_dir.unwrap_or_else(|| paths.state_dir.clone());
                let interactive = std::io::stdin().is_terminal()
                    && (std::io::stdout().is_terminal() || std::io::stderr().is_terminal());
                let allow_uac = if elevate {
                    true
                } else if no_elevate {
                    false
                } else {
                    interactive && !json_mode
                };
                let report = install_host_vm_service_json(
                    &target_state,
                    !no_start,
                    allow_uac,
                    pipe.as_deref(),
                    owner_sid.as_deref(),
                )?;
                if json_mode {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("berth vm service install: ok");
                    if let Some(name) = report
                        .get("task_name")
                        .or_else(|| report.get("service_name"))
                        .and_then(|v| v.as_str())
                    {
                        println!("  service            {name}");
                    }
                    if let Some(path) = report.get("unit_path").and_then(|v| v.as_str()) {
                        println!("  unit_path          {path}");
                    }
                    if let Some(exe) = report.get("vmhost_exe").and_then(|v| v.as_str()) {
                        println!("  vmhost_exe         {exe}");
                    }
                    if let Some(reg) = report.get("warm_registry").and_then(|v| v.as_str()) {
                        println!("  warm_registry      {reg}");
                    }
                    let installed = report
                        .get("installed")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let reachable = report
                        .get("vmhost_reachable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let warm = report
                        .get("warm_vm")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let multi_session = report
                        .get("multi_session")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let started = report
                        .get("started")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let already = report
                        .get("already_running")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    println!(
                        "  status             installed={installed} reachable={reachable} warm_vm={warm} multi_session={multi_session} started={started} already_running={already}"
                    );
                    if let Some(w) = report.get("warning").and_then(|v| v.as_str()) {
                        eprintln!("warning: {w}");
                    } else if !installed || (!no_start && !reachable) {
                        eprintln!(
                            "warning: warm-VM host service is not active/reachable yet (installed={installed}, reachable={reachable})"
                        );
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            VmServiceCommand::Uninstall {
                force,
                no_elevate,
                state_dir,
            } => {
                let target_state = state_dir.unwrap_or_else(|| paths.state_dir.clone());
                let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
                if berth::vm::detect_hcs_mode() != berth::vm::HcsExecutionMode::Unsupported {
                    let hcs = berth::vm::HcsBackend::new(berth::vm::HcsConfig::default());
                    berth::vm::uninstall_vmhost_scheduled_task(
                        &hcs,
                        force,
                        !no_elevate && interactive && !json_mode,
                    )?;
                } else {
                    berth::vm::uninstall_unix_vmhost_service(&target_state, force)?;
                }
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "uninstalled": true,
                            "force": force,
                        }))?
                    );
                } else {
                    println!("berth vm service uninstall: removed");
                }
                Ok(ExitCode::SUCCESS)
            }
            VmServiceCommand::Status { state_dir } => {
                let target_state = state_dir.unwrap_or_else(|| paths.state_dir.clone());
                let status = query_host_service_status_json(&target_state);
                if json_mode {
                    println!("{}", serde_json::to_string_pretty(&status)?);
                } else {
                    println!("berth vm service status");
                    if let Some(obj) = status.as_object() {
                        for (k, v) in obj {
                            let val = match v {
                                serde_json::Value::String(s) => s.clone(),
                                serde_json::Value::Null => "(none)".to_string(),
                                other => other.to_string(),
                            };
                            println!("  {:<20} {val}", k);
                        }
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            VmServiceCommand::Run {
                state_dir,
                no_prewarm,
                max_prewarm,
            } => {
                if berth::vm::detect_hcs_mode() != berth::vm::HcsExecutionMode::Unsupported {
                    anyhow::bail!(
                        "on Windows/WSL2, run the Windows host daemon `berth-vmhost.exe --serve` (managed via `berth vm service install`)"
                    );
                }
                let target_state = state_dir.unwrap_or_else(|| paths.state_dir.clone());
                let cfg = berth::vm::UnixVmHostDaemonConfig::from_state_dir(
                    &target_state,
                    no_prewarm,
                    max_prewarm,
                );
                let backend = berth::vm::select_direct_host_backend();
                let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                berth::vm::run_unix_vmhost_daemon(backend, cfg, stop_flag, true)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        VmCommand::ProbeHcs => {
            let backend = berth::vm::HcsBackend::new(berth::vm::HcsConfig::default());
            let execution_mode = backend.execution_mode();
            let caps = backend.probe_host();
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "execution_mode": execution_mode,
                        "capabilities": caps,
                    }))?
                );
            } else {
                println!("berth vm probe-hcs");
                println!("  execution_mode     {execution_mode:?}");
                println!("  available          {}", caps.available);
                println!("  hcs_available      {}", caps.hcs_available);
                println!("  is_wsl2            {}", caps.is_wsl2);
                for detail in &caps.details {
                    println!("  detail             {detail}");
                }
                if let Some(ref rem) = caps.remediation {
                    println!("  remediation        {rem}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        VmCommand::Update {
            manifest,
            artifacts_dir,
            pubkey,
            release_url,
            allow_downgrade,
            store_dir,
        } => {
            let resolved_store = resolve_vm_store_dir(&paths.state_dir, store_dir.as_deref());
            let store = berth::vm::ImageStore::open(&resolved_store);

            let (state, published_manifest, already_up_to_date) = if let Some(manifest_path) =
                manifest
            {
                let art_dir = artifacts_dir
                    .or_else(|| manifest_path.parent().map(Path::to_path_buf))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "unable to determine --artifacts-dir for manifest {}",
                            manifest_path.display()
                        )
                    })?;
                let loaded_pk = match pubkey.as_deref() {
                    Some(pk_path) => berth::vm::Ed25519PublicKey::load_file(pk_path)?,
                    None => berth::vm::default_vm_image_signing_pubkey()?,
                };
                let parsed_manifest = berth::vm::GenerationManifest::load_file(&manifest_path)?;
                let state = store.publish(&parsed_manifest, Some(&art_dir), Some(&loaded_pk))?;
                (state, parsed_manifest, false)
            } else {
                if artifacts_dir.is_some() {
                    anyhow::bail!("`--artifacts-dir` can only be used together with `--manifest`");
                }
                let expected_arch = berth::vm::current_host_vm_arch()?;
                let effective_release_url =
                    berth::vm::resolve_release_base_url(release_url.as_deref());
                let effective_pk = match pubkey.as_deref() {
                    Some(pk_path) => berth::vm::Ed25519PublicKey::load_file(pk_path)?,
                    None => berth::vm::default_vm_image_signing_pubkey()?,
                };
                let dl_opts = berth::vm::DownloadOptions {
                    progress_to_stderr: !json_mode,
                    ..berth::vm::DownloadOptions::default()
                };
                let dl_res = berth::vm::download_and_publish_generation_with_options(
                    &store,
                    &effective_release_url,
                    &effective_pk,
                    expected_arch,
                    allow_downgrade,
                    &dl_opts,
                )?;
                (
                    dl_res.active_state,
                    dl_res.manifest,
                    dl_res.already_up_to_date,
                )
            };

            let gen_dir = store.generation_dir(&published_manifest.generation_id)?;
            let vmhost_bin = resolve_vmhost_exe(&paths.state_dir, Some(&resolved_store));
            let vhdx_acl_report = berth::vm::apply_hcs_vhdx_ro_acls(
                &gen_dir,
                &published_manifest,
                vmhost_bin.as_deref(),
                berth::vm::detect_hcs_mode(),
            )?;

            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "active": state.active,
                        "previous": state.previous,
                        "updated_at": state.updated_at,
                        "already_up_to_date": already_up_to_date,
                        "vhdx_acls_applied": vhdx_acl_report.vhdx_acls_applied,
                        "vhdx_acl_files": vhdx_acl_report.files,
                        "vhdx_acl_warning": vhdx_acl_report.warning,
                    }))?
                );
            } else {
                if already_up_to_date {
                    println!(
                        "Micro-VM generation `{}` is already active and verified (previous: {})",
                        state.active,
                        state.previous.as_deref().unwrap_or("none")
                    );
                } else {
                    println!(
                        "published verified Micro-VM generation `{}` (previous: {})",
                        state.active,
                        state.previous.as_deref().unwrap_or("none")
                    );
                }
                if vhdx_acl_report.vhdx_acls_applied {
                    println!(
                        "  vhdx_ro_acls       applied & verified ({} file(s))",
                        vhdx_acl_report.files.len()
                    );
                } else if let Some(ref warn_msg) = vhdx_acl_report.warning {
                    eprintln!("warning: {warn_msg}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        VmCommand::Rollback { store_dir, pubkey } => {
            let resolved_store = resolve_vm_store_dir(&paths.state_dir, store_dir.as_deref());
            let store = berth::vm::ImageStore::open(&resolved_store);
            let loaded_pk = pubkey
                .as_deref()
                .map(berth::vm::Ed25519PublicKey::load_file)
                .transpose()?;
            let state = store.rollback(loaded_pk.as_ref())?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&state)?);
            } else {
                println!(
                    "rolled back Micro-VM active generation to `{}` (previous: {})",
                    state.active,
                    state.previous.as_deref().unwrap_or("none")
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        VmCommand::Gc { store_dir, dry_run } => {
            let resolved_store = resolve_vm_store_dir(&paths.state_dir, store_dir.as_deref());
            let store = berth::vm::ImageStore::open(&resolved_store);
            let report = store.gc(dry_run)?;
            if json_mode {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "dry_run": dry_run,
                        "store_dir": resolved_store,
                        "kept": report.kept,
                        "deleted": report.deleted,
                        "protected": report.protected,
                    }))?
                );
            } else {
                println!(
                    "berth vm gc{} (store: {})",
                    if dry_run { " [dry-run]" } else { "" },
                    resolved_store.display()
                );
                println!("  kept               {}", report.kept.len());
                for g in &report.kept {
                    let reasons = report
                        .protected
                        .get(g)
                        .map(|v| v.join(", "))
                        .unwrap_or_default();
                    println!("    keep             {g} ({reasons})");
                }
                println!("  deleted            {}", report.deleted.len());
                for g in &report.deleted {
                    println!("    delete           {g}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        VmCommand::Agents => {
            let rows = build_vm_agents_report();
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                println!("Registered Micro-VM Agent Adapters ({}):", rows.len());
                for row in &rows {
                    let aliases = if row.aliases.is_empty() {
                        "-".to_string()
                    } else {
                        row.aliases.join(", ")
                    };
                    println!(
                        "  {:<8} {:<16} platform={:<12} bin={:<8} stream_json={:<5} store={:?} aliases=[{}]",
                        row.id,
                        row.display_name,
                        row.platform,
                        row.binary_name,
                        row.supports_stream_json,
                        row.session_store_kind,
                        aliases
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[derive(Debug, Clone)]
struct ExecCliArgs {
    agent: String,
    cwd: Option<PathBuf>,
    resume: Option<String>,
    mode: Option<String>,
    write: bool,
    workstation: bool,
    attach: Vec<PathBuf>,
    timeout: u64,
    output: Option<PathBuf>,
    key: Option<String>,
    account: Option<String>,
    zone: Option<String>,
    dry_run: bool,
    store_dir: Option<PathBuf>,
    prompt: Option<String>,
    raw_args: Vec<String>,
}

fn parse_exec_mode(
    mode_arg: Option<&str>,
    write: bool,
    workstation: bool,
) -> anyhow::Result<berth::agent_adapter::ExecMode> {
    if workstation {
        return Ok(berth::agent_adapter::ExecMode::Full);
    }
    if write {
        return Ok(berth::agent_adapter::ExecMode::WorkspaceWrite);
    }
    match mode_arg
        .unwrap_or("read-only")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "read-only" | "readonly" | "ro" => Ok(berth::agent_adapter::ExecMode::ReadOnly),
        "workspace-write" | "write" | "rw" => Ok(berth::agent_adapter::ExecMode::WorkspaceWrite),
        "full" | "workstation" => Ok(berth::agent_adapter::ExecMode::Full),
        other => anyhow::bail!(
            "invalid --mode `{other}` (expected `read-only`, `workspace-write`, or `full`)"
        ),
    }
}

fn exec_mode_label(mode: berth::agent_adapter::ExecMode) -> &'static str {
    match mode {
        berth::agent_adapter::ExecMode::ReadOnly => "read-only",
        berth::agent_adapter::ExecMode::WorkspaceWrite => "workspace-write",
        berth::agent_adapter::ExecMode::Full => "full",
    }
}

fn should_redact_env_key(key: &str, scrub_keys: &[String]) -> bool {
    let upper = key.to_ascii_uppercase();
    let is_secret_name = upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("KEY")
        || upper.contains("AUTH")
        || upper.contains("PASSWORD")
        || upper.contains("CREDENTIAL");
    if is_secret_name {
        return true;
    }
    let is_plain_url = upper.ends_with("_URL") || upper.ends_with("_BASE");
    !is_plain_url && scrub_keys.iter().any(|s| s.eq_ignore_ascii_case(key))
}

fn redact_env_map(
    env: &std::collections::BTreeMap<String, String>,
    scrub_keys: &[String],
) -> std::collections::BTreeMap<String, String> {
    env.iter()
        .map(|(k, v)| {
            let val = if should_redact_env_key(k, scrub_keys) {
                berth::berth::redact_secret(v)
            } else {
                v.clone()
            };
            (k.clone(), val)
        })
        .collect()
}

fn resolve_exec_prompt(
    positional: Option<String>,
    stdin_is_tty: bool,
    stdin_reader: &mut dyn Read,
    allow_empty: bool,
) -> anyhow::Result<String> {
    if positional.as_deref() == Some("-") {
        let mut buf = String::new();
        stdin_reader.read_to_string(&mut buf)?;
        return Ok(buf);
    }
    if let Some(p) = positional {
        return Ok(p);
    }
    if !stdin_is_tty {
        let mut buf = String::new();
        stdin_reader.read_to_string(&mut buf)?;
        if !buf.is_empty() || allow_empty {
            return Ok(buf);
        }
    }
    if allow_empty {
        return Ok(String::new());
    }
    anyhow::bail!(
        "missing prompt for `berth exec`: pass a positional [PROMPT], pass `-` for stdin, or pipe input on stdin"
    );
}

#[derive(Debug, Clone, serde::Serialize)]
struct SanitizedAttachmentSummary {
    file_id: String,
    filename: String,
    guest_path: String,
    original_name: String,
    size_bytes: u64,
    sha256_hex: String,
    mime: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct WorkspaceMountGrantMetadata {
    export_name: String,
    mount_point: String,
    host_root: String,
    access: &'static str,
    read_only: bool,
    generation: u64,
    root_dev: u64,
    root_ino: u64,
    workstation_mode: &'static str,
    ssh_user: &'static str,
    ssh_endpoint: String,
}

/// Verified host workspace grant + embedded workstation SSH/SFTP runtime bound
/// to a single canonical host directory (`--cwd` or current working directory).
struct VmWorkspaceBinding {
    workspace_host_path: PathBuf,
    mount_grant: berth::workstation::GrantEntry,
    mount_guard: std::sync::Arc<berth::workstation::MountPolicyGuard>,
    sftp_hub: std::sync::Arc<berth::workstation::SftpCoherenceHub>,
    ssh_server: berth::workstation::WorkstationSshServer,
    ssh_client_private_key_openssh: String,
    ssh_host_pubkey_openssh: String,
    ssh_user: &'static str,
    workstation_mode: berth::workstation::WorkstationMode,
}

impl VmWorkspaceBinding {
    #[cfg(test)]
    fn build(
        host_cwd: &Path,
        real_home: &Path,
        state_dir: &Path,
        config_dir: &Path,
        read_only_workspace: bool,
    ) -> anyhow::Result<Self> {
        Self::build_with_mcp(
            host_cwd,
            real_home,
            state_dir,
            config_dir,
            read_only_workspace,
            std::collections::BTreeMap::new(),
        )
    }

    fn build_with_mcp(
        host_cwd: &Path,
        real_home: &Path,
        state_dir: &Path,
        config_dir: &Path,
        read_only_workspace: bool,
        mcp_servers: std::collections::BTreeMap<String, berth::workstation::HostMcpServerSpec>,
    ) -> anyhow::Result<Self> {
        if !host_cwd.is_dir() {
            anyhow::bail!(
                "workspace path is not an existing directory: {}",
                host_cwd.display()
            );
        }
        let sensitive_guard =
            berth::host_mounts::SensitivePathGuard::new(real_home, state_dir, config_dir, &[]);
        let host_fs = berth::workstation::default_host_fs_backend();
        let mount_guard = std::sync::Arc::new(berth::workstation::MountPolicyGuard::new(
            host_fs,
            sensitive_guard,
        ));
        let access = if read_only_workspace {
            berth::host_mounts::MountAccess::Ro
        } else {
            berth::host_mounts::MountAccess::Rw
        };
        let mount_grant = mount_guard
            .add_grant("workspace", host_cwd, access)
            .map_err(|e| {
                anyhow::anyhow!(
                    "workspace mount grant refused for {}: {e}",
                    host_cwd.display()
                )
            })?;
        let workspace_host_path = mount_grant.root.clone();
        let sftp_hub =
            berth::workstation::SftpCoherenceHub::new(std::sync::Arc::clone(&mount_guard));

        let workstation_mode = if read_only_workspace {
            berth::workstation::WorkstationMode::ReadOnly
        } else {
            berth::workstation::WorkstationMode::Standard
        };
        let client_key =
            berth::workstation::generate_ephemeral_ed25519_keypair("berth-workstation-client")?;
        let ssh_client_private_key_openssh = client_key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .map_err(|e| anyhow::anyhow!("encode ephemeral SSH client key: {e}"))?
            .to_string();
        let mut ssh_cfg = berth::workstation::WorkstationSshConfig::new(
            client_key.public_key().clone(),
            workstation_mode,
            std::sync::Arc::clone(&sftp_hub),
            workspace_host_path.clone(),
        )?;
        ssh_cfg.allowed_user = Some("workstation".to_string());
        ssh_cfg.invalidation_subtree = "/workspace".to_string();
        if workstation_mode == berth::workstation::WorkstationMode::Standard {
            ssh_cfg.mcp_servers = mcp_servers;
        }
        let ssh_host_pubkey_openssh = ssh_cfg.host_public_key_openssh()?;
        let ssh_server = berth::workstation::WorkstationSshServer::new(ssh_cfg);

        Ok(Self {
            workspace_host_path,
            mount_grant,
            mount_guard,
            sftp_hub,
            ssh_server,
            ssh_client_private_key_openssh,
            ssh_host_pubkey_openssh,
            ssh_user: "workstation",
            workstation_mode,
        })
    }

    fn mcp_server_names(&self) -> Vec<String> {
        self.ssh_server.mcp_server_names()
    }

    fn mcp_server_timeouts(&self) -> std::collections::BTreeMap<String, Option<f64>> {
        self.ssh_server.mcp_server_timeouts()
    }

    fn metadata(&self) -> WorkspaceMountGrantMetadata {
        WorkspaceMountGrantMetadata {
            export_name: self.mount_grant.export_name.clone(),
            mount_point: "/workspace".to_string(),
            host_root: self.workspace_host_path.display().to_string(),
            access: self.mount_grant.access.as_str(),
            read_only: self.mount_grant.access.is_read_only(),
            generation: self.mount_grant.generation,
            root_dev: self.mount_grant.root_identity.dev,
            root_ino: self.mount_grant.root_identity.ino,
            workstation_mode: self.workstation_mode.as_str(),
            ssh_user: self.ssh_user,
            ssh_endpoint: format!(
                "{}:{}",
                berth::vm::WORKSTATION_SSH_IP,
                berth::vm::WORKSTATION_SSH_PORT
            ),
        }
    }

    fn mount_id(&self) -> String {
        format!("workspace-g{}", self.mount_grant.generation)
    }

    fn set_regional_env(&self, timezone: &str, locale: &str) {
        self.ssh_server
            .set_regional_env(Some(berth::workstation::WorkstationRegionalEnv {
                timezone: timezone.to_string(),
                locale: locale.to_string(),
            }));
    }

    fn build_mount_grant_control_message(
        &self,
        session_id: &str,
    ) -> berth_protocol::ControlMessage {
        berth_protocol::ControlMessage::MountGrant {
            session_id: session_id.to_string(),
            mount_id: self.mount_id(),
            mount_point: "/workspace".to_string(),
            export_name: self.mount_grant.export_name.clone(),
            read_only: self.mount_grant.access.is_read_only(),
            ssh_user: self.ssh_user.to_string(),
            ssh_private_key_openssh: self.ssh_client_private_key_openssh.clone(),
            ssh_host_pubkey_openssh: self.ssh_host_pubkey_openssh.clone(),
        }
    }

    fn build_net_router(
        &self,
        session_id: &str,
        upstream: std::sync::Arc<dyn berth::vm::UpstreamEgressConnector>,
        public_egress_enabled: bool,
    ) -> berth::vm::UserspaceNetRouter {
        let policy = berth::vm::EgressPolicy {
            workstation_ssh_enabled: true,
            public_egress_enabled,
        };
        let ws_connector = std::sync::Arc::new(EmbeddedWorkstationSshConnector {
            server: self.ssh_server.clone(),
        });
        berth::vm::UserspaceNetRouter::new(session_id, policy, ws_connector, upstream)
    }
}

struct EmbeddedWorkstationSshConnector {
    server: berth::workstation::WorkstationSshServer,
}

impl berth::vm::WorkstationConnector for EmbeddedWorkstationSshConnector {
    fn connect_ssh(
        &self,
        _session_id: &str,
    ) -> berth::vm::net_router::BoxFuture<
        'static,
        Result<Box<dyn berth::vm::AsyncByteStream>, berth::vm::VmError>,
    > {
        let server = self.server.clone();
        Box::pin(async move {
            let (client_io, server_io) = tokio::io::duplex(256 * 1024);
            tokio::spawn(async move {
                if let Ok(session) = server.serve_stream(server_io).await {
                    let _ = session.await;
                }
            });
            Ok(Box::new(client_io) as Box<dyn berth::vm::AsyncByteStream>)
        })
    }
}

/// Maximum concurrent blocking DoH HTTP/TLS exchanges across a session.
const MAX_CONCURRENT_DOH_EXCHANGES: usize = 64;

/// Public L4 TCP egress + RFC 8484 DNS-over-HTTPS connector routing guest public
/// flows through `CageShim`'s authenticated HTTP CONNECT ForwardProxy (ZERO TLS
/// MITM; non-DNS UDP strictly rejected fail-closed).
struct CageShimUpstreamConnector {
    proxy_addr: std::net::SocketAddr,
    basic_auth_header: String,
    doh_target: std::net::SocketAddrV4,
    doh_sni: String,
    doh_semaphore: std::sync::Arc<tokio::sync::Semaphore>,
}

impl CageShimUpstreamConnector {
    fn new(proxy_addr: std::net::SocketAddr, proxy_token: &str) -> Self {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("bh:{proxy_token}"));
        Self {
            proxy_addr,
            basic_auth_header: format!("Basic {encoded}"),
            doh_target: std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(1, 1, 1, 1), 443),
            doh_sni: "cloudflare-dns.com".to_string(),
            doh_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_DOH_EXCHANGES,
            )),
        }
    }
}

/// Blocking `TcpStream` wrapper enforcing a single overall wall-clock deadline
/// across CONNECT, TLS handshake, HTTP write, and slow-drip header/body reads.
struct DeadlineTcpStream {
    inner: std::net::TcpStream,
    deadline: std::time::Instant,
}

impl DeadlineTcpStream {
    fn remaining(&self) -> std::io::Result<std::time::Duration> {
        let now = std::time::Instant::now();
        if now >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "DoH exchange wall-clock deadline exceeded",
            ));
        }
        Ok(self.deadline.saturating_duration_since(now))
    }
}

impl std::io::Read for DeadlineTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let rem = self.remaining()?;
        self.inner.set_read_timeout(Some(rem))?;
        self.inner.read(buf)
    }
}

impl std::io::Write for DeadlineTcpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let rem = self.remaining()?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let rem = self.remaining()?;
        self.inner.set_write_timeout(Some(rem))?;
        self.inner.flush()
    }
}

fn doh_tls_client_config() -> Result<std::sync::Arc<rustls::ClientConfig>, berth::vm::VmError> {
    static CONFIG: std::sync::OnceLock<Result<std::sync::Arc<rustls::ClientConfig>, String>> =
        std::sync::OnceLock::new();
    let res = CONFIG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("DoH TLS protocol config error: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(std::sync::Arc::new(cfg))
    });
    match res {
        Ok(cfg) => Ok(std::sync::Arc::clone(cfg)),
        Err(msg) => Err(berth::vm::VmError::Network(msg.clone())),
    }
}

fn read_http_headers_exact<R: std::io::Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, berth::vm::VmError> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = reader
            .read(&mut byte)
            .map_err(|e| berth::vm::VmError::Network(format!("HTTP header read failed: {e}")))?;
        if n == 0 {
            return Err(berth::vm::VmError::Network(
                "unexpected EOF while reading HTTP response headers".into(),
            ));
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(String::from_utf8_lossy(&head).into_owned());
        }
        if head.len() > max_bytes {
            return Err(berth::vm::VmError::Network(format!(
                "HTTP response headers exceeded {max_bytes} bytes"
            )));
        }
    }
}

fn read_crlf_line<R: std::io::Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, berth::vm::VmError> {
    let mut line = Vec::with_capacity(32);
    let mut byte = [0u8; 1];
    loop {
        let n = reader
            .read(&mut byte)
            .map_err(|e| berth::vm::VmError::Network(format!("chunked line read failed: {e}")))?;
        if n == 0 {
            return Err(berth::vm::VmError::Network(
                "unexpected EOF inside chunked HTTP body".into(),
            ));
        }
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return Ok(String::from_utf8_lossy(&line).into_owned());
        }
        if line.len() > max_bytes {
            return Err(berth::vm::VmError::Network(
                "chunked HTTP line exceeded limit".into(),
            ));
        }
    }
}

fn read_doh_http_response<R: std::io::Read>(reader: &mut R) -> Result<Vec<u8>, berth::vm::VmError> {
    const MAX_DOH_BODY_BYTES: usize = 65_507;

    let head = read_http_headers_exact(reader, 16 * 1024)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
    if status_code != "200" {
        return Err(berth::vm::VmError::Network(format!(
            "DoH HTTP response rejected: {status_line}"
        )));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = Some(value.trim().parse::<usize>().map_err(|_| {
                    berth::vm::VmError::Network("invalid DoH Content-Length header".into())
                })?);
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body = if is_chunked {
        let mut out = Vec::new();
        loop {
            let size_line = read_crlf_line(reader, 256)?;
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
                berth::vm::VmError::Network(format!("invalid DoH chunk size '{hex_part}'"))
            })?;
            if chunk_len == 0 {
                // Consume trailing headers until empty CRLF line.
                loop {
                    let trailer = read_crlf_line(reader, 1024)?;
                    if trailer.is_empty() {
                        break;
                    }
                }
                break;
            }
            if out.len().saturating_add(chunk_len) > MAX_DOH_BODY_BYTES {
                return Err(berth::vm::VmError::Network(
                    "DoH chunked response exceeded UDP DNS size cap".into(),
                ));
            }
            let start = out.len();
            out.resize(start + chunk_len, 0);
            reader.read_exact(&mut out[start..]).map_err(|e| {
                berth::vm::VmError::Network(format!("DoH chunk payload read failed: {e}"))
            })?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).map_err(|e| {
                berth::vm::VmError::Network(format!("DoH chunk CRLF read failed: {e}"))
            })?;
            if &crlf != b"\r\n" {
                return Err(berth::vm::VmError::Network(
                    "malformed DoH chunk terminator".into(),
                ));
            }
        }
        out
    } else if let Some(len) = content_length {
        if len > MAX_DOH_BODY_BYTES {
            return Err(berth::vm::VmError::Network(format!(
                "DoH response Content-Length {len} exceeds UDP DNS size cap"
            )));
        }
        let mut out = vec![0u8; len];
        reader.read_exact(&mut out).map_err(|e| {
            berth::vm::VmError::Network(format!("DoH response body read failed: {e}"))
        })?;
        out
    } else {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len().saturating_add(n) > MAX_DOH_BODY_BYTES {
                        return Err(berth::vm::VmError::Network(
                            "DoH response exceeded UDP DNS size cap".into(),
                        ));
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => {
                    return Err(berth::vm::VmError::Network(format!(
                        "DoH response read failed: {e}"
                    )));
                }
            }
        }
        out
    };

    if body.is_empty() {
        return Err(berth::vm::VmError::Network(
            "DoH server returned empty DNS payload".into(),
        ));
    }
    Ok(body)
}

fn doh_exchange_via_connect_proxy(
    proxy_addr: std::net::SocketAddr,
    basic_auth_header: &str,
    doh_target: std::net::SocketAddrV4,
    doh_sni: &str,
    query_payload: &[u8],
    deadline: std::time::Instant,
) -> Result<Vec<u8>, berth::vm::VmError> {
    let now = std::time::Instant::now();
    if now >= deadline {
        return Err(berth::vm::VmError::Timeout(
            "DoH exchange wall-clock deadline exceeded before connect".into(),
        ));
    }
    let connect_timeout = deadline.saturating_duration_since(now);
    let tcp = std::net::TcpStream::connect_timeout(&proxy_addr, connect_timeout)
        .map_err(|e| berth::vm::VmError::Network(format!("DoH proxy connect failed: {e}")))?;
    let _ = tcp.set_nodelay(true);
    let mut tcp = DeadlineTcpStream {
        inner: tcp,
        deadline,
    };

    let connect_req = format!(
        "CONNECT {doh_target} HTTP/1.1\r\nHost: {doh_target}\r\nProxy-Authorization: {basic_auth_header}\r\n\r\n"
    );
    tcp.write_all(connect_req.as_bytes())
        .and_then(|()| tcp.flush())
        .map_err(|e| berth::vm::VmError::Network(format!("DoH proxy CONNECT write: {e}")))?;

    let connect_head = read_http_headers_exact(&mut tcp, 8192)?;
    let status_line = connect_head.lines().next().unwrap_or("");
    let status_ok = status_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code == "200");
    if !status_ok {
        return Err(berth::vm::VmError::Network(format!(
            "DoH proxy CONNECT rejected {doh_target}: {status_line}"
        )));
    }

    let tls_cfg = doh_tls_client_config()?;
    let server_name = rustls::pki_types::ServerName::try_from(doh_sni.to_string())
        .map_err(|e| berth::vm::VmError::Network(format!("invalid DoH SNI '{doh_sni}': {e}")))?;
    let conn = rustls::ClientConnection::new(tls_cfg, server_name)
        .map_err(|e| berth::vm::VmError::Network(format!("DoH TLS init failed: {e}")))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);

    let doh_req_head = format!(
        "POST /dns-query HTTP/1.1\r\n\
         Host: {doh_sni}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        query_payload.len()
    );
    tls.write_all(doh_req_head.as_bytes())
        .and_then(|()| tls.write_all(query_payload))
        .and_then(|()| tls.flush())
        .map_err(|e| berth::vm::VmError::Network(format!("DoH POST write failed: {e}")))?;

    read_doh_http_response(&mut tls)
}

impl berth::vm::UpstreamEgressConnector for CageShimUpstreamConnector {
    fn connect_tcp(
        &self,
        dst: std::net::SocketAddrV4,
    ) -> berth::vm::net_router::BoxFuture<
        'static,
        Result<Box<dyn berth::vm::AsyncByteStream>, berth::vm::VmError>,
    > {
        let proxy_addr = self.proxy_addr;
        let auth = self.basic_auth_header.clone();
        Box::pin(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let connect_timeout = std::time::Duration::from_secs(15);
            let mut stream =
                tokio::time::timeout(connect_timeout, tokio::net::TcpStream::connect(proxy_addr))
                    .await
                    .map_err(|_| {
                        berth::vm::VmError::Timeout(format!("proxy connect to {dst} timed out"))
                    })?
                    .map_err(|e| {
                        berth::vm::VmError::Network(format!("proxy connect failed: {e}"))
                    })?;

            let req = format!(
                "CONNECT {dst} HTTP/1.1\r\nHost: {dst}\r\nProxy-Authorization: {auth}\r\n\r\n"
            );
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| berth::vm::VmError::Network(format!("proxy CONNECT write: {e}")))?;

            let mut head = Vec::with_capacity(128);
            let mut byte = [0u8; 1];
            loop {
                let n = tokio::time::timeout(connect_timeout, stream.read(&mut byte))
                    .await
                    .map_err(|_| {
                        berth::vm::VmError::Timeout(format!(
                            "proxy CONNECT response for {dst} timed out"
                        ))
                    })?
                    .map_err(|e| berth::vm::VmError::Network(format!("proxy CONNECT read: {e}")))?;
                if n == 0 {
                    return Err(berth::vm::VmError::Network(format!(
                        "proxy CONNECT closed before response for {dst}"
                    )));
                }
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
                if head.len() > 8192 {
                    return Err(berth::vm::VmError::Network(
                        "proxy CONNECT response header exceeded 8 KiB".into(),
                    ));
                }
            }
            let head_str = String::from_utf8_lossy(&head);
            let status_line = head_str.lines().next().unwrap_or("");
            let status_ok = status_line
                .split_whitespace()
                .nth(1)
                .is_some_and(|code| code == "200");
            if !status_ok {
                return Err(berth::vm::VmError::Network(format!(
                    "proxy CONNECT rejected {dst}: {status_line}"
                )));
            }
            Ok(Box::new(stream) as Box<dyn berth::vm::AsyncByteStream>)
        })
    }

    fn exchange_udp(
        &self,
        dst: std::net::SocketAddrV4,
        payload: bytes::Bytes,
    ) -> berth::vm::net_router::BoxFuture<'static, Result<Option<bytes::Bytes>, berth::vm::VmError>>
    {
        if dst.port() != 53 {
            return Box::pin(async move {
                Err(berth::vm::VmError::Network(format!(
                    "public UDP egress to {dst} disabled over HTTP CONNECT forward proxy"
                )))
            });
        }
        if payload.is_empty() || payload.len() > 4096 {
            return Box::pin(async move {
                Err(berth::vm::VmError::Network(format!(
                    "invalid DNS query payload length {} for {dst}",
                    payload.len()
                )))
            });
        }

        let proxy_addr = self.proxy_addr;
        let auth = self.basic_auth_header.clone();
        let doh_target = self.doh_target;
        let doh_sni = self.doh_sni.clone();
        let doh_semaphore = std::sync::Arc::clone(&self.doh_semaphore);
        Box::pin(async move {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let wait_budget = deadline.saturating_duration_since(std::time::Instant::now());
            let permit = tokio::time::timeout(wait_budget, doh_semaphore.acquire_owned())
                .await
                .map_err(|_| {
                    berth::vm::VmError::Timeout("DoH concurrency permit queue timed out".into())
                })?
                .map_err(|_| {
                    berth::vm::VmError::Network("DoH concurrency semaphore closed".into())
                })?;
            if std::time::Instant::now() >= deadline {
                return Err(berth::vm::VmError::Timeout(
                    "DoH wall-clock deadline exceeded while waiting for permit".into(),
                ));
            }
            let reply = tokio::task::spawn_blocking(move || {
                // Hold semaphore permit strictly until the blocking socket finishes.
                let _permit = permit;
                doh_exchange_via_connect_proxy(
                    proxy_addr, &auth, doh_target, &doh_sni, &payload, deadline,
                )
            })
            .await
            .map_err(|e| berth::vm::VmError::Network(format!("DoH task join failed: {e}")))??;
            Ok(Some(bytes::Bytes::from(reply)))
        })
    }
}

/// Verified host Micro-VM readiness proof returned BEFORE acquiring any Berth Central lease.
struct VmPreflightReady {
    store_dir: PathBuf,
    store: std::sync::Arc<berth::vm::ImageStore>,
    manifest: berth::vm::GenerationManifest,
    backend: std::sync::Arc<dyn berth::vm::VmBackend>,
    capabilities: berth::vm::HostVmCapabilities,
}

fn preflight_vm_readiness(
    state_dir: &Path,
    backend: std::sync::Arc<dyn berth::vm::VmBackend>,
) -> Result<VmPreflightReady, berth::berth::BerthError> {
    let store_dir = berth::berth::resolve_live_vm_store_dir(state_dir, None);
    let store = berth::vm::ImageStore::open(&store_dir);
    let active = store.read_active().map_err(|e| {
        berth::berth::BerthError::StrictIsolationUnavailable(format!(
            "Micro-VM image store at {} is unreadable ({e}); run `berth vm init` or `berth vm status`",
            store_dir.display()
        ))
    })?;
    let Some(active) = active else {
        return Err(berth::berth::BerthError::StrictIsolationUnavailable(
            format!(
                "Micro-VM image store at {} has no active generation; run `berth vm init`",
                store_dir.display()
            ),
        ));
    };
    let manifest = store.verify_generation_cached(&active.active, None).map_err(|e| {
        berth::berth::BerthError::StrictIsolationUnavailable(format!(
            "Micro-VM active generation `{}` at {} failed verification ({e}); run `berth vm init` or `berth vm rollback`",
            active.active,
            store_dir.display()
        ))
    })?;
    if manifest.base_layer.fs_format.as_deref() != Some("ext4") {
        let actual_fmt = manifest.base_layer.fs_format.as_deref().unwrap_or("erofs");
        return Err(berth::berth::BerthError::StrictIsolationUnavailable(
            format!(
                "Micro-VM active generation `{}` uses read-only `{actual_fmt}` base rootfs which cannot apply strict regional /etc timezone/locale sync; run `berth vm update` to switch to writable ext4",
                active.active
            ),
        ));
    }
    let capabilities = backend.probe_host();
    if !capabilities.available {
        let detail = capabilities
            .remediation
            .clone()
            .unwrap_or_else(|| capabilities.details.join("; "));
        return Err(berth::berth::BerthError::StrictIsolationUnavailable(
            format!(
                "Micro-VM host backend `{}` is unavailable ({detail}); run `berth vm status` or `berth vm init`",
                capabilities.backend_name
            ),
        ));
    }

    Ok(VmPreflightReady {
        store_dir,
        store: std::sync::Arc::new(store),
        manifest,
        backend,
        capabilities,
    })
}

fn build_vm_interactive_dry_run_plan(
    canonical_agent: &str,
    ready: &VmPreflightReady,
    workspace: &VmWorkspaceBinding,
    real_home: &Path,
    agent_args: &[String],
    allow_localhost: bool,
    auto_rebind: bool,
) -> anyhow::Result<serde_json::Value> {
    let registry = berth::agent_adapter::AgentRegistry::builtin();
    let adapter = registry.resolve(canonical_agent).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown agent `{canonical_agent}`; run `berth vm agents` to list registered agents"
        )
    })?;
    let spec = adapter.spec();
    let gateway_ctx = berth::agent_adapter::GatewayContext::new(
        "http://127.0.0.1:0",
        "dry-run-ephemeral-session-token",
        "UTC",
        "en_US.UTF-8",
        "US",
    );
    let mut binding = adapter.gateway_binding(&gateway_ctx);
    binding
        .assert_clean_env()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if binding.set_env.keys().any(|k| {
        k.eq_ignore_ascii_case(berth::vm::HOST_CALL_DEPTH_ENV)
            || berth::agent_adapter::is_forbidden_berth_env_key(k)
    }) {
        anyhow::bail!("adapter attempted to leak forbidden host env key into guest VM");
    }

    let prompt_injection = adapter.prompt_injection();
    let mcp_server_names = workspace.mcp_server_names();
    let mcp_server_timeouts = workspace.mcp_server_timeouts();
    enrich_codex_config_patches(
        spec.id,
        &mut binding.config_patches,
        real_home,
        &mcp_server_timeouts,
    )?;
    let include_hooks = berth::vm::host_hooks_enabled_from_env();
    let mut dry_priority = Vec::new();
    for patch in &binding.config_patches {
        let raw = patch.content.as_bytes();
        use base64::Engine as _;
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(raw);
        let mut sha_hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut sha_hex, "{b:02x}");
        }
        dry_priority.push(berth_protocol::SyncedAssetFile {
            rel_path: patch.guest_path.trim_start_matches('/').to_string(),
            sha256_hex: sha_hex,
            mode: Some(patch.mode),
            data_b64: base64::engine::general_purpose::STANDARD.encode(raw),
        });
    }

    // Validate UserspaceNetRouter & WorkflowAssetProjector wiring without booting a VM or acquiring a lease.
    let _router = workspace.build_net_router(
        "dry-run-interactive",
        std::sync::Arc::new(berth::vm::DisabledEgressConnector),
        false,
    );
    let (dry_bounded_sync, dry_projected_files, dry_diagnostics_count, dry_scan_error) =
        match default_vm_workflow_projector().project(
            real_home,
            &adapter.workflow_assets(),
            "dry-run-interactive",
            2,
        ) {
            Ok(report) => {
                let host_msg =
                    (!report.projected_files.is_empty()).then(|| report.sync_message.clone());
                let (bounded, _, _) = pack_vm_workflow_sync(
                    spec.id,
                    real_home,
                    include_hooks,
                    berth::vm::preserve_host_model_from_env(),
                    &mcp_server_names,
                    dry_priority,
                    host_msg,
                    true,
                    "dry-run-interactive",
                    2,
                )?;
                (
                    bounded,
                    report
                        .projected_files
                        .iter()
                        .map(|f| f.rel_path.clone())
                        .collect::<Vec<_>>(),
                    report.diagnostics.len(),
                    None,
                )
            }
            Err(err) => {
                let bounded = if spec.id == "codex" || !dry_priority.is_empty() {
                    let (b, _, _) = pack_vm_workflow_sync(
                        spec.id,
                        real_home,
                        include_hooks,
                        berth::vm::preserve_host_model_from_env(),
                        &mcp_server_names,
                        dry_priority,
                        None,
                        false,
                        "dry-run-interactive",
                        2,
                    )?;
                    b
                } else {
                    None
                };
                (bounded, Vec::new(), 0usize, Some(err.to_string()))
            }
        };

    let mut argv = vec![spec.binary_name.to_string()];
    argv.extend(prompt_injection.cli_args.iter().cloned());
    argv.extend(agent_args.iter().cloned());
    inject_claude_workstation_cli_args(
        spec.id,
        &mut argv,
        workflow_sync_contains_relpath(
            dry_bounded_sync.as_ref(),
            berth::workstation::GUEST_WORKSTATION_MCP_RELPATH,
        ),
        workflow_sync_contains_relpath(
            dry_bounded_sync.as_ref(),
            berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH,
        ),
    );

    let redacted_set_env = redact_env_map(&binding.set_env, &binding.subprocess_scrub_keys);
    Ok(serde_json::json!({
        "dry_run": true,
        "lease_acquired": false,
        "isolation_mode": "vm",
        "agent": spec.id,
        "agent_display_name": spec.display_name,
        "platform": spec.platform,
        "workspace_host_path": workspace.workspace_host_path.display().to_string(),
        "guest_cwd": "/workspace",
        "mount_grant": workspace.metadata(),
        "backend": {
            "name": ready.capabilities.backend_name,
            "available": ready.capabilities.available,
            "platform": ready.capabilities.platform,
            "arch": ready.capabilities.arch,
            "active_generation": ready.manifest.generation_id,
            "store_dir": ready.store_dir.display().to_string(),
        },
        "workstation": {
            "mode": workspace.workstation_mode.as_str(),
            "ssh_endpoint": format!("{}:{}", berth::vm::WORKSTATION_SSH_IP, berth::vm::WORKSTATION_SSH_PORT),
            "ssh_user": workspace.ssh_user,
            "sftp_coherence": true,
            "host_mcp_servers": mcp_server_names,
        },
        "argv": argv,
        "gateway_binding": {
            "set_env": redacted_set_env,
            "unset_env": binding.unset_env,
            "config_patches": binding.config_patches.iter().map(|p| serde_json::json!({
                "guest_path": p.guest_path,
                "mode": format!("{:#o}", p.mode),
                "write_mode": p.write_mode,
                "bytes": p.content.len(),
            })).collect::<Vec<_>>(),
            "subprocess_scrub_keys": binding.subprocess_scrub_keys,
        },
        "prompt_injection": {
            "cli_args": prompt_injection.cli_args,
            "guest_files": prompt_injection.guest_files.iter().map(|f| serde_json::json!({
                "guest_path": f.guest_path,
                "mode": format!("{:#o}", f.mode),
                "write_mode": f.write_mode,
                "bytes": f.content.len(),
            })).collect::<Vec<_>>(),
        },
        "workflow_assets": {
            "projected_count": dry_projected_files.len(),
            "projected_relpaths": dry_projected_files,
            "diagnostics_count": dry_diagnostics_count,
            "scan_error": dry_scan_error,
        },
        "status_publisher": {
            "channel": "status_push",
            "guest_status_file": berth::agent_adapter::NEUTRAL_STATUS_FILE_PATH,
        },
        "allow_localhost": allow_localhost,
        "auto_rebind": auto_rebind,
        "agent_args": agent_args,
    }))
}

fn print_vm_interactive_dry_run_plan(plan: &serde_json::Value) {
    println!(
        "berth vm interactive dry-run ({})",
        plan["agent"].as_str().unwrap_or("-")
    );
    println!("  lease_acquired     {}", plan["lease_acquired"]);
    println!("  isolation_mode     {}", plan["isolation_mode"]);
    println!(
        "  backend            {} (available={}, active_gen={})",
        plan["backend"]["name"].as_str().unwrap_or("-"),
        plan["backend"]["available"],
        plan["backend"]["active_generation"].as_str().unwrap_or("-")
    );
    println!(
        "  workspace_host     {} -> {}",
        plan["workspace_host_path"].as_str().unwrap_or("-"),
        plan["guest_cwd"].as_str().unwrap_or("/workspace")
    );
    println!(
        "  mount_grant        export={} access={} gen={} dev={} ino={}",
        plan["mount_grant"]["export_name"].as_str().unwrap_or("-"),
        plan["mount_grant"]["access"].as_str().unwrap_or("-"),
        plan["mount_grant"]["generation"],
        plan["mount_grant"]["root_dev"],
        plan["mount_grant"]["root_ino"]
    );
    println!(
        "  workstation        mode={} endpoint={}",
        plan["workstation"]["mode"].as_str().unwrap_or("-"),
        plan["workstation"]["ssh_endpoint"].as_str().unwrap_or("-")
    );
    println!("  argv               {}", plan["argv"]);
    println!(
        "  workflow_assets    projected={} diagnostics={}",
        plan["workflow_assets"]["projected_count"], plan["workflow_assets"]["diagnostics_count"]
    );
    println!(
        "  status_publisher   {} -> {}",
        plan["status_publisher"]["channel"].as_str().unwrap_or("-"),
        plan["status_publisher"]["guest_status_file"]
            .as_str()
            .unwrap_or("-")
    );
}

/// RAII guard ensuring workspace watchers, gateway reverse proxy routes, and
/// background network tasks are ALWAYS cleaned up when a Micro-VM session exits,
/// errors, or times out.
struct VmSessionCleanupGuard {
    sftp_hub: std::sync::Arc<berth::workstation::SftpCoherenceHub>,
    workspace_host_path: PathBuf,
    net_task: Option<tokio::task::JoinHandle<Result<berth::vm::RouterMetrics, berth::vm::VmError>>>,
    gateway_guard: Option<berth::vm::GatewayRouteGuard>,
}

impl Drop for VmSessionCleanupGuard {
    fn drop(&mut self) {
        self.gateway_guard.take();
        if let Some(task) = self.net_task.take() {
            task.abort();
        }
        self.sftp_hub.unwatch_path(&self.workspace_host_path);
    }
}

/// Registers host-side `ChannelKind::Gateway` reverse proxy routing for one
/// Micro-VM session onto the shared `GuestTransport` dispatcher, forwarding
/// authenticated guest HTTP/1.1 + SSE streams to the host loopback `CageShim`.
fn spawn_vm_gateway_proxy(
    transport: berth::vm::GuestTransport,
    expected_session_id: String,
    shim_addr: std::net::SocketAddr,
) -> berth::vm::GatewayRouteGuard {
    transport.register_gateway_route(expected_session_id, shim_addr)
}

/// Host-side live status publisher bridging `CageShim`'s `LiveStatusHandle`
/// to `berth-guestd`'s `StatusPublisher` over `ChannelKind::StatusPush`.
struct VmStatusPublisher {
    transport: berth::vm::GuestTransport,
    status_handle: berth::cage_shim::LiveStatusHandle,
    session_id: String,
    account_label: String,
    workspace_label: String,
    platform: String,
    sequence: std::sync::atomic::AtomicU64,
}

impl VmStatusPublisher {
    fn new(
        transport: berth::vm::GuestTransport,
        status_handle: berth::cage_shim::LiveStatusHandle,
        session_id: impl Into<String>,
        account_label: impl Into<String>,
        workspace_label: impl Into<String>,
        platform: impl Into<String>,
    ) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            transport,
            status_handle,
            session_id: session_id.into(),
            account_label: account_label.into(),
            workspace_label: workspace_label.into(),
            platform: platform.into(),
            sequence: std::sync::atomic::AtomicU64::new(1),
        })
    }

    fn build_snapshot(&self) -> berth::vm::StatusSnapshot {
        let live = self.status_handle.snapshot_status();
        let (_, change_gen) = self.status_handle.snapshot_lease_and_gen();
        let seq = self
            .sequence
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        berth::vm::StatusSnapshot {
            schema_version: 1,
            session_id: self.session_id.clone(),
            lease_generation: change_gen.max(1),
            sequence: seq,
            updated_at_unix: if live.fetched_at > 0 {
                live.fetched_at
            } else {
                now_unix
            },
            expires_at_unix: None,
            stale: live.fetched_at <= 0,
            account_label: live
                .account_id
                .map(|id| format!("acct-{id}"))
                .unwrap_or_else(|| self.account_label.clone()),
            workspace_label: self.workspace_label.clone(),
            platform: if live.platform.is_empty() {
                self.platform.clone()
            } else {
                live.platform.clone()
            },
            account_type: live.account_type.clone(),
            auth_mode: live.auth_mode.clone(),
            payload_json: serde_json::to_value(&live).unwrap_or_else(|_| serde_json::json!({})),
        }
    }

    async fn publish_once(&self) -> Result<u64, berth::vm::VmError> {
        let snap = self.build_snapshot();
        self.transport.push_status(snap).await
    }

    fn spawn_background(
        self: &std::sync::Arc<Self>,
    ) -> (
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let publisher = std::sync::Arc::clone(self);
        let task = tokio::spawn(async move {
            let mut last_gen = publisher.status_handle.account_change_generation();
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(15));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate tick because caller pushes initial snapshot synchronously.
            ticker.tick().await;
            let mut check_gen = tokio::time::interval(std::time::Duration::from_secs(1));
            check_gen.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        if publisher.transport.is_closed() {
                            break;
                        }
                        let _ = publisher.publish_once().await;
                        last_gen = publisher.status_handle.account_change_generation();
                    }
                    _ = check_gen.tick() => {
                        if publisher.transport.is_closed() {
                            break;
                        }
                        let cur_gen = publisher.status_handle.account_change_generation();
                        if cur_gen != last_gen {
                            let _ = publisher.publish_once().await;
                            last_gen = cur_gen;
                        }
                    }
                }
            }
        });
        (stop_tx, task)
    }
}

fn discover_host_mcp_servers_for_agent_with_flag(
    agent_id: &str,
    real_home: &Path,
    workspace_root: &Path,
    enabled: bool,
) -> std::collections::BTreeMap<String, berth::workstation::HostMcpServerSpec> {
    if !enabled {
        return std::collections::BTreeMap::new();
    }
    match agent_id {
        "claude" => berth::workstation::discover_host_claude_mcp_servers(real_home, workspace_root),
        "codex" => berth::workstation::discover_host_codex_mcp_servers(real_home),
        _ => std::collections::BTreeMap::new(),
    }
}

fn discover_host_mcp_servers_for_agent(
    agent_id: &str,
    real_home: &Path,
    workspace_root: &Path,
    enabled: bool,
) -> std::collections::BTreeMap<String, berth::workstation::HostMcpServerSpec> {
    discover_host_mcp_servers_for_agent_with_flag(
        agent_id,
        real_home,
        workspace_root,
        enabled && berth::workstation::host_mcp_enabled_from_env(),
    )
}

/// Enriches adapter-generated `.codex/config.toml` `GuestConfigFile` patches with
/// safe host preferences, mandatory `/workspace` trust, VM built-in statusline,
/// and neutral SSH-bridged host Codex MCP servers. Fails closed on invalid base TOML.
fn enrich_codex_config_patches(
    agent_id: &str,
    patches: &mut [berth::agent_adapter::GuestConfigFile],
    real_home: &Path,
    bridged_mcp_servers: &std::collections::BTreeMap<String, Option<f64>>,
) -> anyhow::Result<()> {
    if agent_id != "codex" {
        return Ok(());
    }
    for patch in patches {
        if patch.guest_path.trim_start_matches('/') == berth::vm::GUEST_CODEX_CONFIG_RELPATH {
            patch.content = berth::vm::build_sanitized_codex_config_toml(
                &patch.content,
                real_home,
                bridged_mcp_servers,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
    }
    Ok(())
}

/// Enriches `.codex/config.toml` inside pre-built `SyncedAssetFile` priority lists
/// (used by `WorkspaceBoundExecDriver` which receives immutable `CompiledExecInvocation`).
/// Fails closed if a mandatory `.codex/config.toml` payload is corrupt or invalid TOML.
fn enrich_codex_priority_assets(
    agent_id: &str,
    priority_files: &mut [berth_protocol::SyncedAssetFile],
    real_home: &Path,
    bridged_mcp_servers: &std::collections::BTreeMap<String, Option<f64>>,
) -> anyhow::Result<()> {
    if agent_id != "codex" {
        return Ok(());
    }
    use base64::Engine as _;
    use sha2::Digest as _;
    for file in priority_files {
        if file.rel_path != berth::vm::GUEST_CODEX_CONFIG_RELPATH {
            continue;
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&file.data_b64)
            .map_err(|e| anyhow::anyhow!("decode base .codex/config.toml asset: {e}"))?;
        let base_toml = String::from_utf8(decoded)
            .map_err(|e| anyhow::anyhow!("base .codex/config.toml asset is not UTF-8: {e}"))?;
        let enriched = berth::vm::build_sanitized_codex_config_toml(
            &base_toml,
            real_home,
            bridged_mcp_servers,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let raw = enriched.as_bytes();
        let digest = sha2::Sha256::digest(raw);
        let mut sha_hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut sha_hex, "{b:02x}");
        }
        file.sha256_hex = sha_hex;
        file.data_b64 = base64::engine::general_purpose::STANDARD.encode(raw);
    }
    Ok(())
}

fn default_vm_workflow_projector() -> berth::vm::WorkflowAssetProjector {
    berth::vm::WorkflowAssetProjector::new(berth::vm::AssetProjectionPolicy {
        allow_all_hooks: berth::vm::host_hooks_enabled_from_env(),
        ..berth::vm::AssetProjectionPolicy::default()
    })
}

/// Builds Tier-0 Claude host assets (sanitized `.claude/workstation-settings.json`,
/// optional host statusline script under `.claude/`, and zero-secret
/// `.claude/workstation-mcp.json`) ready to pack alongside adapter `config_patches`
/// and prompt files.
fn build_claude_host_priority_assets(
    agent_id: &str,
    real_home: &Path,
    include_hooks: bool,
    preserve_host_model: bool,
    mcp_server_names: &[String],
    projected_relpaths: Option<&std::collections::BTreeSet<String>>,
) -> Vec<berth_protocol::SyncedAssetFile> {
    if agent_id != "claude" {
        return Vec::new();
    }
    let mut out = berth::vm::build_sanitized_claude_settings_assets_with_options(
        real_home,
        include_hooks,
        preserve_host_model,
        projected_relpaths,
    )
    .unwrap_or_default();
    if let Some(mcp_json) =
        berth::workstation::build_guest_workstation_mcp_config_json(mcp_server_names)
    {
        use base64::Engine as _;
        use sha2::Digest as _;
        let raw = mcp_json.as_bytes();
        let digest = sha2::Sha256::digest(raw);
        let mut sha_hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut sha_hex, "{b:02x}");
        }
        out.push(berth_protocol::SyncedAssetFile {
            rel_path: berth::workstation::GUEST_WORKSTATION_MCP_RELPATH.to_string(),
            sha256_hex: sha_hex,
            mode: Some(0o444),
            data_b64: base64::engine::general_purpose::STANDARD.encode(raw),
        });
    }
    out
}

/// Packs adapter priority files, optional Claude host settings/MCP assets, and
/// host-projected workflow files into a single 256 KiB-bounded `WorkflowAssetSync`:
/// 1. Post-trim Claude dependency consistency: if 256 KiB frame trimming dropped
///    any projected hook or statusline script, recompiles `workstation-settings.json`
///    strictly against the retained files, recomputes its SHA-256, and re-validates
///    exact serialized frame fit.
/// 2. Mandatory Codex config retention: fails closed if `.codex/config.toml` did
///    not fit in the final serialized frame.
#[allow(clippy::too_many_arguments)]
fn pack_vm_workflow_sync(
    agent_id: &str,
    real_home: &Path,
    include_hooks: bool,
    preserve_host_model: bool,
    mcp_server_names: &[String],
    mut priority_files: Vec<berth_protocol::SyncedAssetFile>,
    host_sync_msg: Option<berth_protocol::ControlMessage>,
    include_claude_host_assets: bool,
    session_id: &str,
    generation: u64,
) -> anyhow::Result<(Option<berth_protocol::ControlMessage>, usize, Vec<String>)> {
    if include_claude_host_assets && agent_id == "claude" {
        let initial_projected: std::collections::BTreeSet<String> = match host_sync_msg.as_ref() {
            Some(berth_protocol::ControlMessage::WorkflowAssetSync { files, .. }) => {
                files.iter().map(|f| f.rel_path.clone()).collect()
            }
            _ => std::collections::BTreeSet::new(),
        };
        priority_files.extend(build_claude_host_priority_assets(
            agent_id,
            real_home,
            include_hooks,
            preserve_host_model,
            mcp_server_names,
            Some(&initial_projected),
        ));
    }

    let priority_paths: std::collections::HashSet<String> =
        priority_files.iter().map(|f| f.rel_path.clone()).collect();
    let (mut bounded, mut synced_count, mut dropped_cap_paths) =
        merge_workflow_sync_files(priority_files, host_sync_msg, session_id, generation);

    // Post-trim Claude dependency consistency: whenever 256 KiB trimming dropped
    // ANY projected asset (hooks, skill scripts, `.claude/*` statuslines, etc.),
    // recompile `workstation-settings.json` strictly against the retained files
    // and revalidate until fixpoint (bounded to 2 passes) so Claude never receives
    // dangling hook or statusLine script paths.
    if include_claude_host_assets
        && agent_id == "claude"
        && !dropped_cap_paths.is_empty()
        && workflow_sync_contains_relpath(
            bounded.as_ref(),
            berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH,
        )
    {
        for _ in 0..2 {
            let Some(berth_protocol::ControlMessage::WorkflowAssetSync { files, .. }) =
                bounded.take()
            else {
                break;
            };
            let mut retained_relpaths = std::collections::BTreeSet::new();
            for f in &files {
                if f.rel_path == berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH
                    || f.rel_path == berth::workstation::GUEST_WORKSTATION_MCP_RELPATH
                {
                    continue;
                }
                retained_relpaths.insert(f.rel_path.clone());
                if let Some(stripped) = f.rel_path.strip_prefix(".claude/") {
                    retained_relpaths.insert(stripped.to_string());
                }
            }
            let recompiled_settings =
                berth::vm::recompile_sanitized_claude_settings_for_retained_assets(
                    real_home,
                    include_hooks,
                    preserve_host_model,
                    &retained_relpaths,
                )
                .unwrap_or(None);

            let mut repacked_priority = Vec::new();
            let mut repacked_host = Vec::new();
            for f in files {
                if f.rel_path == berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH {
                    continue;
                }
                if priority_paths.contains(&f.rel_path) {
                    repacked_priority.push(f);
                } else {
                    repacked_host.push(f);
                }
            }
            if let Some(settings_asset) = recompiled_settings {
                repacked_priority.push(settings_asset);
            }
            let host_msg = (!repacked_host.is_empty()).then_some(
                berth_protocol::ControlMessage::WorkflowAssetSync {
                    session_id: session_id.to_string(),
                    generation,
                    files: repacked_host,
                },
            );
            let (rebounded, resynced, extra_dropped) =
                merge_workflow_sync_files(repacked_priority, host_msg, session_id, generation);
            bounded = rebounded;
            synced_count = resynced;
            if extra_dropped.is_empty() {
                break;
            }
            dropped_cap_paths.extend(extra_dropped);
            dropped_cap_paths.sort();
            dropped_cap_paths.dedup();
            if !workflow_sync_contains_relpath(
                bounded.as_ref(),
                berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH,
            ) {
                break;
            }
        }
    }

    if agent_id == "codex"
        && !workflow_sync_contains_relpath(bounded.as_ref(), berth::vm::GUEST_CODEX_CONFIG_RELPATH)
    {
        anyhow::bail!(
            "mandatory {} could not fit inside the 256 KiB WorkflowAssetSync control frame",
            berth::vm::GUEST_CODEX_CONFIG_RELPATH
        );
    }

    Ok((bounded, synced_count, dropped_cap_paths))
}

async fn cancel_started_guest_session_best_effort(
    transport: &berth::vm::GuestTransport,
    session_id: &str,
) {
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        transport.send_control(berth_protocol::ControlMessage::CancelSession {
            session_id: session_id.to_string(),
        }),
    )
    .await;
}

/// Sends `WorkflowAssetSync` and, when the guest advertises `"workflow-assets"`,
/// issues a side-effect-free `Hello` FIFO completion fence on the same `Control`
/// stream so `berth-guestd` is guaranteed to finish `apply_workflow_assets`
/// (atomically publishing `/run/sys-state/workflow/current`) BEFORE the host
/// opens `Pty`/`Exec` (which releases the guest `start_gate`). Fails closed and
/// sends bounded best-effort `CancelSession` if `berth-guestd` rejects the sync
/// or the completion fence fails/times out.
async fn send_workflow_assets_and_fence(
    control_sub: &mut berth::vm::SessionControlSubscription,
    transport: &berth::vm::GuestTransport,
    session_id: &str,
    sync_msg: berth_protocol::ControlMessage,
    shutdown_rx: &mut Option<tokio::sync::oneshot::Receiver<i32>>,
) -> anyhow::Result<Option<i32>> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);

    let wf_req_id = tokio::select! {
        biased;
        sig_code = wait_opt_shutdown(shutdown_rx) => {
            cancel_started_guest_session_best_effort(transport, session_id).await;
            return Ok(Some(sig_code));
        }
        res = tokio::time::timeout_at(deadline, control_sub.send_control(sync_msg)) => match res {
            Ok(Ok(id)) => id,
            Ok(Err(err)) => {
                cancel_started_guest_session_best_effort(transport, session_id).await;
                return Err(err.into());
            }
            Err(_) => {
                cancel_started_guest_session_best_effort(transport, session_id).await;
                anyhow::bail!("timed out sending WorkflowAssetSync for '{session_id}'");
            }
        },
    };

    if !transport.has_capability("workflow-assets") {
        return Ok(None);
    }

    // `berth-guestd::handle_control_stream` executes all Control messages strictly
    // sequentially in FIFO order. A `Hello` with empty `account_key` has zero side
    // effects on active sessions and returns `HelloAck` strictly AFTER
    // `apply_workflow_assets` completes.
    let fence_msg = berth_protocol::ControlMessage::Hello {
        protocol_version: berth_protocol::PROTOCOL_VERSION,
        vm_epoch: 0,
        account_key: String::new(),
        client_nonce: format!("wf-fence-{session_id}"),
    };
    let fence_id = tokio::select! {
        biased;
        sig_code = wait_opt_shutdown(shutdown_rx) => {
            cancel_started_guest_session_best_effort(transport, session_id).await;
            return Ok(Some(sig_code));
        }
        res = tokio::time::timeout_at(deadline, control_sub.send_control(fence_msg)) => match res {
            Ok(Ok(id)) => id,
            Ok(Err(err)) => {
                cancel_started_guest_session_best_effort(transport, session_id).await;
                return Err(err.into());
            }
            Err(_) => {
                cancel_started_guest_session_best_effort(transport, session_id).await;
                anyhow::bail!(
                    "timed out sending WorkflowAssetSync completion fence for '{session_id}'"
                );
            }
        },
    };

    loop {
        let next_ev = tokio::select! {
            biased;
            sig_code = wait_opt_shutdown(shutdown_rx) => {
                cancel_started_guest_session_best_effort(transport, session_id).await;
                return Ok(Some(sig_code));
            }
            ev = tokio::time::timeout_at(deadline, control_sub.recv()) => ev,
        };
        let Ok(Ok(Some(env))) = next_ev else {
            cancel_started_guest_session_best_effort(transport, session_id).await;
            anyhow::bail!(
                "timed out or reached EOF awaiting guest WorkflowAssetSync completion fence for '{session_id}'"
            );
        };
        match env.payload {
            berth_protocol::ControlMessage::Error { code, message }
                if env.id == wf_req_id || env.id == fence_id =>
            {
                cancel_started_guest_session_best_effort(transport, session_id).await;
                anyhow::bail!("guest rejected WorkflowAssetSync ({code}: {message})");
            }
            berth_protocol::ControlMessage::HelloAck { .. } if env.id == fence_id => {
                return Ok(None);
            }
            berth_protocol::ControlMessage::SessionExited {
                session_id: sid,
                exit_code,
                ..
            } if sid == session_id => {
                return Ok(Some(exit_code));
            }
            _ => {}
        }
    }
}

/// Checks whether a bounded `WorkflowAssetSync` message actually contains a
/// specific projected relative path before injecting CLI flags referencing it.
fn workflow_sync_contains_relpath(
    sync_msg: Option<&berth_protocol::ControlMessage>,
    rel_path: &str,
) -> bool {
    match sync_msg {
        Some(berth_protocol::ControlMessage::WorkflowAssetSync { files, .. }) => {
            files.iter().any(|f| f.rel_path == rel_path)
        }
        _ => false,
    }
}

/// Injects confirmed Claude workstation CLI flags (`--mcp-config` and/or
/// `--settings`) right after `argv[0]` (before `--append-system-prompt-file`
/// and user args so Commander.js's variadic `--mcp-config <configs...>` always
/// terminates cleanly at the immediately following `-` flag and never collides
/// with `--` or positional prompts). Respects explicit user overrides.
fn inject_claude_workstation_cli_args(
    agent_id: &str,
    argv: &mut Vec<String>,
    has_confirmed_mcp: bool,
    has_confirmed_settings: bool,
) {
    if agent_id != "claude" || argv.is_empty() {
        return;
    }
    let has_flag = |flag: &str| {
        let eq_prefix = format!("{flag}=");
        argv.iter()
            .skip(1)
            .take_while(|a| a.as_str() != "--")
            .any(|a| a == flag || a.starts_with(&eq_prefix))
    };
    let need_mcp = has_confirmed_mcp && !has_flag("--mcp-config");
    let need_settings = has_confirmed_settings && !has_flag("--settings");
    let mut insert_at = 1usize;
    if need_mcp {
        argv.insert(insert_at, "--mcp-config".to_string());
        argv.insert(
            insert_at + 1,
            berth::workstation::GUEST_WORKSTATION_MCP_PATH.to_string(),
        );
        insert_at += 2;
    }
    if need_settings {
        argv.insert(insert_at, "--settings".to_string());
        argv.insert(
            insert_at + 1,
            berth::vm::GUEST_WORKSTATION_SETTINGS_PATH.to_string(),
        );
    }
}

fn fit_workflow_sync_to_control_cap_with_priority(
    msg: berth_protocol::ControlMessage,
    priority_paths: &std::collections::HashSet<String>,
) -> (Option<berth_protocol::ControlMessage>, Vec<String>) {
    let berth_protocol::ControlMessage::WorkflowAssetSync {
        session_id,
        generation,
        mut files,
    } = msg
    else {
        return (Some(msg), Vec::new());
    };
    if files.is_empty() {
        return (None, Vec::new());
    }
    // Prioritize adapter config/prompt/settings/MCP files first (tier 0), then
    // CLAUDE.md/AGENTS.md (1), hooks/* & agents/* & rules/* (2), EVERY skills/*/SKILL.md (3),
    // and finally Tier-2 skill references/scripts breadth-first & smallest-first (4)
    // so oversized host skill trees never exceed `berth_protocol::MAX_CONTROL_JSON_BYTES`
    // (256 KiB, matching deployed `gen-20261227-v870` `berth-guestd`) or starve skill discovery.
    files.sort_by_key(|f| {
        let tier = if priority_paths.contains(&f.rel_path) {
            0u8
        } else {
            berth::vm::workflow_asset_priority_tier(&f.rel_path)
        };
        let depth = f.rel_path.matches('/').count();
        (tier, depth, f.data_b64.len(), f.rel_path.clone())
    });

    let cap = berth_protocol::MAX_CONTROL_JSON_BYTES.saturating_sub(4096);
    let mut kept = Vec::new();
    let mut dropped_paths = Vec::new();
    let mut approx_bytes = 256usize;
    for file in files {
        let entry_bytes = file.rel_path.len() + file.sha256_hex.len() + file.data_b64.len() + 128;
        if approx_bytes + entry_bytes > cap {
            dropped_paths.push(file.rel_path);
            continue;
        }
        approx_bytes += entry_bytes;
        kept.push(file);
    }
    if kept.is_empty() {
        dropped_paths.sort();
        return (None, dropped_paths);
    }
    // Final exact serialized-envelope guard against edge rounding.
    while !kept.is_empty() {
        let candidate = berth_protocol::ControlMessage::WorkflowAssetSync {
            session_id: session_id.clone(),
            generation,
            files: kept.clone(),
        };
        let env = berth_protocol::ControlEnvelope::new(1, candidate.clone());
        if env.encode_json_bytes().is_ok() {
            dropped_paths.sort();
            return (Some(candidate), dropped_paths);
        }
        if let Some(popped) = kept.pop() {
            dropped_paths.push(popped.rel_path);
        }
    }
    dropped_paths.sort();
    (None, dropped_paths)
}

/// Combines adapter-owned `config_patches`/extra prompt files (higher priority)
/// with host-projected read-only workflow assets into a SINGLE atomic
/// `WorkflowAssetSync` message so a second generation can never prune adapter
/// config files (such as `.codex/config.toml`).
fn merge_workflow_sync_files(
    priority_files: Vec<berth_protocol::SyncedAssetFile>,
    host_sync_msg: Option<berth_protocol::ControlMessage>,
    session_id: &str,
    generation: u64,
) -> (Option<berth_protocol::ControlMessage>, usize, Vec<String>) {
    let mut priority_paths = std::collections::HashSet::new();
    let mut combined = Vec::new();
    for file in priority_files {
        if priority_paths.insert(file.rel_path.clone()) {
            combined.push(file);
        }
    }
    if let Some(berth_protocol::ControlMessage::WorkflowAssetSync { files, .. }) = host_sync_msg {
        for file in files {
            if !priority_paths.contains(&file.rel_path) {
                combined.push(file);
            }
        }
    }
    if combined.is_empty() {
        return (None, 0, Vec::new());
    }
    let msg = berth_protocol::ControlMessage::WorkflowAssetSync {
        session_id: session_id.to_string(),
        generation,
        files: combined,
    };
    let (bounded, dropped_cap_paths) =
        fit_workflow_sync_to_control_cap_with_priority(msg, &priority_paths);
    let synced_count = match bounded {
        Some(berth_protocol::ControlMessage::WorkflowAssetSync { ref files, .. }) => files.len(),
        _ => 0,
    };
    (bounded, synced_count, dropped_cap_paths)
}

fn is_vm_verbose() -> bool {
    if let Ok(v) = std::env::var("BERTH_VERBOSE") {
        let trimmed = v.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case("0")
            && !trimmed.eq_ignore_ascii_case("false")
        {
            return true;
        }
    }
    if let Ok(v) = std::env::var("RUST_LOG") {
        let lower = v.to_ascii_lowercase();
        if lower.contains("debug") || lower.contains("trace") {
            return true;
        }
    }
    false
}

/// Groups trimmed workflow paths by skill (`skills/<name>`) or top-level directory
/// so frame-cap summaries name what was trimmed instead of an opaque count alone.
fn summarize_trimmed_asset_dirs(dropped_paths: &[String]) -> Vec<String> {
    let mut dirs = std::collections::BTreeSet::new();
    for raw in dropped_paths {
        let stripped = raw
            .strip_prefix(".claude/")
            .or_else(|| raw.strip_prefix(".codex/"))
            .or_else(|| raw.strip_prefix(".gemini/"))
            .or_else(|| raw.strip_prefix(".grok/"))
            .unwrap_or(raw.as_str());
        if let Some(rest) = stripped.strip_prefix("skills/") {
            let skill = rest.split('/').next().unwrap_or(rest);
            if !skill.is_empty() {
                dirs.insert(format!("skills/{skill}"));
                continue;
            }
        }
        if let Some((top, _)) = stripped.split_once('/')
            && !top.is_empty()
        {
            dirs.insert(top.to_string());
            continue;
        }
        if !stripped.is_empty() {
            dirs.insert(stripped.to_string());
        }
    }
    dirs.into_iter().collect()
}

/// Formats a concise one-line summary of skipped host workflow assets so
/// interactive TUI launches never spam hundreds of stderr lines.
fn format_workflow_diagnostics_summary(
    synced_count: usize,
    diagnostics: &[berth::vm::AssetDiagnostic],
    dropped_cap_paths: &[String],
) -> Option<String> {
    let skipped_cap = dropped_cap_paths.len();
    let total_skipped = diagnostics.len() + skipped_cap;
    if total_skipped == 0 {
        return None;
    }
    let mut size_limit = 0usize;
    let mut symlink = 0usize;
    let mut unapproved_hook = 0usize;
    let mut incompatible_runtime = 0usize;
    let mut secret_or_cred = 0usize;
    let mut invalid_path = 0usize;
    for diag in diagnostics {
        match diag.kind {
            berth::vm::AssetDiagnosticKind::SizeLimitExceeded => size_limit += 1,
            berth::vm::AssetDiagnosticKind::SymlinkEscape => symlink += 1,
            berth::vm::AssetDiagnosticKind::UnapprovedHook => unapproved_hook += 1,
            berth::vm::AssetDiagnosticKind::IncompatibleRuntime => incompatible_runtime += 1,
            berth::vm::AssetDiagnosticKind::ForbiddenSecretFile
            | berth::vm::AssetDiagnosticKind::EmbeddedSecret => secret_or_cred += 1,
            berth::vm::AssetDiagnosticKind::InvalidPath => invalid_path += 1,
        }
    }
    let mut parts = Vec::new();
    if size_limit > 0 {
        parts.push(format!("{size_limit} size limit"));
    }
    if skipped_cap > 0 {
        let trimmed_dirs = summarize_trimmed_asset_dirs(dropped_cap_paths);
        if trimmed_dirs.is_empty() {
            parts.push(format!("{skipped_cap} frame budget"));
        } else {
            const MAX_PREVIEW_DIRS: usize = 4;
            let preview = if trimmed_dirs.len() > MAX_PREVIEW_DIRS {
                format!(
                    "{}, +{} more",
                    trimmed_dirs[..MAX_PREVIEW_DIRS].join(", "),
                    trimmed_dirs.len() - MAX_PREVIEW_DIRS
                )
            } else {
                trimmed_dirs.join(", ")
            };
            parts.push(format!("{skipped_cap} frame budget (trimmed: {preview})"));
        }
    }
    if symlink > 0 {
        parts.push(format!("{symlink} symlink"));
    }
    if unapproved_hook > 0 {
        parts.push(format!("{unapproved_hook} unapproved hook"));
    }
    if incompatible_runtime > 0 {
        parts.push(format!("{incompatible_runtime} incompatible runtime"));
    }
    if secret_or_cred > 0 {
        parts.push(format!("{secret_or_cred} secret/credential"));
    }
    if invalid_path > 0 {
        parts.push(format!("{invalid_path} invalid path"));
    }
    Some(format!(
        "[berth-vm] workflow assets: synced {synced_count} file(s), skipped {total_skipped} ({}; set BERTH_VERBOSE=1 for details)",
        parts.join(", ")
    ))
}

/// Awaits OS termination signals (`SIGINT` / `SIGTERM` / `SIGHUP` on Unix, Ctrl-C on non-Unix)
/// so Micro-VM sessions tear down VMs and release `ImageStore` pins cleanly.
async fn wait_for_termination_signal() -> i32 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        async fn recv_opt(sig: &mut Option<tokio::signal::unix::Signal>) {
            match sig.as_mut() {
                Some(s) => {
                    let _ = s.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        }
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        tokio::select! {
            _ = recv_opt(&mut sigint) => 130,
            _ = recv_opt(&mut sigterm) => 143,
            _ = recv_opt(&mut sighup) => 129,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        130
    }
}

/// Shuts down or cleanly detaches all managed VMs.
///
/// When the active backend supports persistent warm VMs (Windows/WSL2 `berth-vmhost`
/// with `warm_vm`, or macOS/Linux `berth vm service`), cleanly detaches the CLI
/// transport and releases the `home.{vhdx,img}.lock` WITHOUT shutting down the
/// warm Micro-VM or unpinning its generation ref. Otherwise escalates through
/// graceful shutdown -> forced teardown while still refusing forced teardown if
/// an unresolved projection recovery blocks safe termination.
async fn shutdown_vm_manager_with_fallback(vm_manager: &berth::vm::VmManager, json_mode: bool) {
    if vm_manager.backend().supports_persistent_warm_vm() && !vm_manager.has_unresolved_projection()
    {
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            vm_manager.detach_all_warm(),
        )
        .await
        {
            Ok(Ok(_)) => return,
            Ok(Err(berth::vm::VmError::SessionSync(msg))) => {
                eprintln!(
                    "[berth-vm] CRITICAL: refusing warm detach to protect unresolved projection data ({msg}); running confirmed drain path"
                );
                // Fall through to confirmed `shutdown_all(true)` which preserves
                // the live transport for the guest drain/recovery handshake and
                // refuses forced teardown if the guest refuses.
            }
            Ok(Err(err)) => {
                if !json_mode {
                    eprintln!("[berth-vm] warning: warm VM detach failed ({err})");
                }
                return;
            }
            Err(_) => {
                if !json_mode {
                    eprintln!("[berth-vm] warning: warm VM detach timed out");
                }
                return;
            }
        }
    }

    // Must strictly exceed `terminate_vm_confirmed`'s unresolved-projection
    // shutdown wait (30s) so the outer timeout never preempts a guest refusal.
    let graceful = tokio::time::timeout(
        std::time::Duration::from_secs(36),
        vm_manager.shutdown_all(true),
    )
    .await;
    let needs_force = match graceful {
        Ok(Ok(_)) => false,
        Ok(Err(berth::vm::VmError::SessionSync(msg))) => {
            eprintln!(
                "[berth-vm] CRITICAL: refusing forced VM teardown to protect unpreserved session data: {msg}"
            );
            false
        }
        Ok(Err(err)) => {
            if vm_manager.has_unresolved_projection() {
                eprintln!(
                    "[berth-vm] CRITICAL: graceful VM shutdown failed ({err}) while projection recovery is unresolved; refusing forced teardown"
                );
                false
            } else {
                if !json_mode {
                    eprintln!(
                        "[berth-vm] warning: graceful VM shutdown failed ({err}); forcing teardown"
                    );
                }
                true
            }
        }
        Err(_) => {
            if vm_manager.has_unresolved_projection() {
                eprintln!(
                    "[berth-vm] CRITICAL: graceful VM shutdown timed out while projection recovery is unresolved; refusing forced teardown to protect volatile tmpfs"
                );
                false
            } else {
                if !json_mode {
                    eprintln!(
                        "[berth-vm] warning: graceful VM shutdown timed out; forcing teardown"
                    );
                }
                true
            }
        }
    };
    if needs_force {
        match tokio::time::timeout(
            std::time::Duration::from_secs(8),
            vm_manager.force_shutdown_all(),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                if !json_mode {
                    eprintln!("[berth-vm] warning: forced VM teardown failed: {err}");
                }
            }
            Err(err) => {
                if !json_mode {
                    eprintln!("[berth-vm] warning: forced VM teardown timed out: {err}");
                }
            }
        }
    }
}

async fn wait_opt_shutdown(rx: &mut Option<tokio::sync::oneshot::Receiver<i32>>) -> i32 {
    match rx.as_mut() {
        Some(r) => match r.await {
            Ok(code) => code,
            Err(_) => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

async fn wait_opt_watch_shutdown(
    rx: &mut Option<tokio::sync::watch::Receiver<Option<i32>>>,
) -> i32 {
    match rx.as_mut() {
        Some(r) => {
            if let Some(code) = *r.borrow() {
                return code;
            }
            loop {
                if r.changed().await.is_err() {
                    return std::future::pending::<i32>().await;
                }
                if let Some(code) = *r.borrow() {
                    return code;
                }
            }
        }
        None => std::future::pending().await,
    }
}

/// Complete workspace-bound request passed into `execute_vm_command` / `ExecOrchestrator`.
struct ExecCommandRequest {
    workspace_host_path: PathBuf,
    mount_grant: berth::workstation::GrantEntry,
    workspace_binding: std::sync::Arc<VmWorkspaceBinding>,
    orchestrated_params: berth::vm::OrchestratedExecParams,
    shim_addr: std::net::SocketAddr,
    upstream: std::sync::Arc<dyn berth::vm::UpstreamEgressConnector>,
    inbox_attachments: Vec<berth::workstation::InboxAttachment>,
    host_home: PathBuf,
    workflow_assets: berth::agent_adapter::WorkflowAssetSpec,
    store_spec: berth::agent_adapter::SessionStoreSpec,
    account_key: String,
    cage_home_dir: Option<PathBuf>,
    priority_resume_id: Option<String>,
    mirror_state_dir: Option<PathBuf>,
    shutdown_rx: Option<tokio::sync::watch::Receiver<Option<i32>>>,
    json_mode: bool,
}

/// `ExecSessionDriver` wiring `MountPolicyGuard` + `GrantEntry` + `SftpCoherenceHub` +
/// `WorkstationSshServer` + `UserspaceNetRouter` + `WorkflowAssetProjector` + `InboxDeliver`
/// directly into `ExecOrchestrator`.
struct WorkspaceBoundExecDriver {
    workspace_host_path: PathBuf,
    mount_grant: berth::workstation::GrantEntry,
    workspace_binding: std::sync::Arc<VmWorkspaceBinding>,
    shim_addr: std::net::SocketAddr,
    upstream: std::sync::Arc<dyn berth::vm::UpstreamEgressConnector>,
    inbox_attachments: Vec<berth::workstation::InboxAttachment>,
    host_home: PathBuf,
    workflow_assets: berth::agent_adapter::WorkflowAssetSpec,
    store_spec: berth::agent_adapter::SessionStoreSpec,
    account_key: String,
    cage_home_dir: Option<PathBuf>,
    priority_resume_id: Option<String>,
    mirror_state_dir: Option<PathBuf>,
    shutdown_rx: Option<tokio::sync::watch::Receiver<Option<i32>>>,
    json_mode: bool,
}

impl berth::vm::ExecSessionDriver for WorkspaceBoundExecDriver {
    fn run_exec<'a>(
        &'a self,
        lease: &'a berth::vm::VmSessionLease,
        invocation: &'a berth::vm::CompiledExecInvocation,
        timeout: std::time::Duration,
    ) -> berth::vm::exec::DriverFuture<'a, Result<berth::vm::RawExecOutput, berth::vm::VmError>>
    {
        Box::pin(async move {
            let mut cleanup = VmSessionCleanupGuard {
                sftp_hub: std::sync::Arc::clone(&self.workspace_binding.sftp_hub),
                workspace_host_path: self.workspace_host_path.clone(),
                net_task: None,
                gateway_guard: Some(spawn_vm_gateway_proxy(
                    lease.transport.clone(),
                    invocation.session_id.clone(),
                    self.shim_addr,
                )),
            };
            let projection_pump_slot: std::sync::Arc<
                std::sync::Mutex<Option<HostProjectionPumpHandle>>,
            > = std::sync::Arc::new(std::sync::Mutex::new(None));
            let used_host_projection =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let pump_slot_inner = std::sync::Arc::clone(&projection_pump_slot);
            let used_proj_inner = std::sync::Arc::clone(&used_host_projection);

            let mut control_sub = lease
                .transport
                .subscribe_session_control(&invocation.session_id)
                .await?;
            let mut shutdown_rx = self.shutdown_rx.clone();

            let fut = async {
                // Verify the workspace grant is still active and anchored at the exact host `--cwd`.
                let verified_grant = self
                    .workspace_binding
                    .mount_guard
                    .verify_grant_generation(
                        &self.mount_grant.export_name,
                        self.mount_grant.generation,
                    )
                    .map_err(|e| {
                        berth::vm::VmError::Exec(format!("workspace mount grant invalid: {e}"))
                    })?;
                if verified_grant.root != self.workspace_host_path {
                    return Err(berth::vm::VmError::Exec(
                        "workspace mount grant root mismatch".into(),
                    ));
                }

                let _ = self
                    .workspace_binding
                    .sftp_hub
                    .watch_export(&self.mount_grant.export_name);

                // Probe guest capabilities BEFORE StartSession so we know whether the
                // VM supports `session-projection-v1` (ephemeral per-session phantom +
                // continuous acknowledged host write-back).
                let mut no_shutdown = None;
                let _ = ensure_guest_capabilities_probed(
                    &mut control_sub,
                    &lease.transport,
                    &invocation.session_id,
                    &self.account_key,
                    self.json_mode,
                    &mut no_shutdown,
                )
                .await;

                let wants_host_projection = self.store_spec.persistence
                    == berth::agent_adapter::SessionPersistenceMode::HostAuthoritativePhantom;
                let use_host_projection = wants_host_projection
                    && lease.transport.has_capability("session-projection-v1");
                let mut fallback_cage_home = self.cage_home_dir.clone();
                let mut fallback_priority_resume = self.priority_resume_id.clone();

                let mut start_msg = invocation.build_start_session_message();
                if wants_host_projection && !use_host_projection {
                    if !self.json_mode {
                        eprintln!(
                            "[berth-vm] note: guest image lacks session-projection-v1; falling back to legacy VM session sync (run `berth vm update` to upgrade)"
                        );
                    }
                    // Lazily hydrate legacy cage home + rewrite explicit --resume ONLY
                    // when talking to an older guest image that lacks session-projection-v1.
                    // Even when auto-import is disabled, still resolve explicit `--resume`!
                    let auto_import = berth::session_hub::auto_import_host_sessions_enabled();
                    if let Some(ref state_dir) = self.mirror_state_dir
                        && (auto_import || fallback_priority_resume.is_some())
                    {
                        let state_owned = state_dir.clone();
                        let acct_owned = self.account_key.clone();
                        let agent_owned = invocation.agent_id.clone();
                        let ws_owned = self.workspace_host_path.clone();
                        let real_home_owned = self.host_home.clone();
                        let req_resume = fallback_priority_resume.clone();
                        let cage_home_hint = fallback_cage_home.clone();
                        let hydrated = tokio::task::spawn_blocking(move || {
                            hydrate_legacy_cage_fallback(
                                &state_owned,
                                &acct_owned,
                                cage_home_hint.as_deref(),
                                &agent_owned,
                                &ws_owned,
                                &real_home_owned,
                                req_resume.as_deref(),
                                auto_import,
                            )
                        })
                        .await
                        .map_err(|e| {
                            berth::vm::VmError::Exec(format!("legacy cage hydrate join: {e}"))
                        })?
                        .map_err(|e| berth::vm::VmError::Exec(e.to_string()))?;
                        let (hydrated_home, mapped_resume) = hydrated;
                        if let Some(h) = hydrated_home {
                            fallback_cage_home = Some(h);
                        }
                        if let (Some(orig), Some(mapped)) = (
                            fallback_priority_resume.as_deref(),
                            mapped_resume.as_deref(),
                        ) && orig != mapped
                        {
                            if let berth_protocol::ControlMessage::StartSession {
                                ref mut argv,
                                ..
                            } = start_msg
                            {
                                rewrite_resume_sid_in_argv(&invocation.agent_id, argv, mapped);
                            }
                            fallback_priority_resume = Some(mapped.to_string());
                        }
                    }
                }

                let mut host_projection = if use_host_projection {
                    used_proj_inner.store(true, std::sync::atomic::Ordering::SeqCst);
                    let state_dir = self
                        .mirror_state_dir
                        .clone()
                        .unwrap_or_else(|| std::env::temp_dir().join("berth-state"));
                    let real_home = self.host_home.clone();
                    let host_ws = self.workspace_host_path.clone();
                    let agent_id = invocation.agent_id.clone();
                    let store_spec = self.store_spec;
                    let priority_resume = self.priority_resume_id.clone();
                    let skip_project_in = !berth::session_hub::auto_import_host_sessions_enabled();
                    let proj = tokio::task::spawn_blocking(move || {
                        berth::vm::HostSessionProjection::prepare(
                            berth::vm::ProjectionPrepareParams {
                                state_dir: &state_dir,
                                real_home: &real_home,
                                host_workspace: &host_ws,
                                agent_id: &agent_id,
                                store_spec,
                                priority_resume_id: priority_resume.as_deref(),
                                skip_project_in,
                            },
                        )
                    })
                    .await
                    .map_err(|e| {
                        berth::vm::VmError::Exec(format!("host session prepare join: {e}"))
                    })?;
                    Some(proj)
                } else {
                    None
                };

                let mcp_server_names = self.workspace_binding.mcp_server_names();
                let mcp_server_timeouts = self.workspace_binding.mcp_server_timeouts();
                let include_hooks = berth::vm::host_hooks_enabled_from_env();
                let mut adapter_priority_files = match invocation.build_session_files_sync_message()
                {
                    Some(berth_protocol::ControlMessage::WorkflowAssetSync { files, .. }) => files,
                    _ => Vec::new(),
                };
                enrich_codex_priority_assets(
                    &invocation.agent_id,
                    &mut adapter_priority_files,
                    &self.host_home,
                    &mcp_server_timeouts,
                )
                .map_err(|e| berth::vm::VmError::Exec(e.to_string()))?;
                let (bounded_sync, has_confirmed_mcp, has_confirmed_settings) =
                    match default_vm_workflow_projector().project(
                        &self.host_home,
                        &self.workflow_assets,
                        &invocation.session_id,
                        1,
                    ) {
                        Ok(report) => {
                            let host_sync_msg =
                                (!report.projected_files.is_empty()).then_some(report.sync_message);
                            let (bounded, _, _) = pack_vm_workflow_sync(
                                &invocation.agent_id,
                                &self.host_home,
                                include_hooks,
                                berth::vm::preserve_host_model_from_env(),
                                &mcp_server_names,
                                adapter_priority_files,
                                host_sync_msg,
                                true,
                                &invocation.session_id,
                                1,
                            )
                            .map_err(|e| berth::vm::VmError::Exec(e.to_string()))?;
                            let has_mcp = workflow_sync_contains_relpath(
                                bounded.as_ref(),
                                berth::workstation::GUEST_WORKSTATION_MCP_RELPATH,
                            );
                            let has_settings = workflow_sync_contains_relpath(
                                bounded.as_ref(),
                                berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH,
                            );
                            (bounded, has_mcp, has_settings)
                        }
                        Err(_) => {
                            // Always sync mandatory adapter gateway config patches (e.g.
                            // `.codex/config.toml` carrying the ephemeral loopback port,
                            // VM statusline, `/workspace` trust, and bridged MCPs);
                            // when no adapter patches exist (e.g. Claude), skip partial
                            // host sync so guestd never prunes unchanged managed assets.
                            if invocation.agent_id == "codex" || !adapter_priority_files.is_empty()
                            {
                                let (bounded, _, _) = pack_vm_workflow_sync(
                                    &invocation.agent_id,
                                    &self.host_home,
                                    include_hooks,
                                    berth::vm::preserve_host_model_from_env(),
                                    &mcp_server_names,
                                    adapter_priority_files,
                                    None,
                                    false,
                                    &invocation.session_id,
                                    1,
                                )
                                .map_err(|e| berth::vm::VmError::Exec(e.to_string()))?;
                                (bounded, false, false)
                            } else {
                                (None, false, false)
                            }
                        }
                    };

                if let berth_protocol::ControlMessage::StartSession {
                    ref mut argv,
                    ref mut ephemeral_session_mount_relpath,
                    ..
                } = start_msg
                {
                    inject_claude_workstation_cli_args(
                        &invocation.agent_id,
                        argv,
                        has_confirmed_mcp,
                        has_confirmed_settings,
                    );
                    if let Some(ref proj) = host_projection {
                        *ephemeral_session_mount_relpath =
                            Some(self.store_spec.guest_root_relpath.to_string());
                        if let Some(orig_sid) = self.priority_resume_id.as_deref()
                            && let Some(mapped_sid) = proj.remap_resume_session_id(orig_sid)
                        {
                            rewrite_resume_sid_in_argv(&invocation.agent_id, argv, mapped_sid);
                        }
                    } else {
                        *ephemeral_session_mount_relpath = None;
                    }
                }
                control_sub.send_control(start_msg).await?;

                let mut early_exit_code: Option<i32> = None;
                let mut stderr_msg = String::new();
                loop {
                    match control_sub.recv().await? {
                        Some(env) => match env.payload {
                            berth_protocol::ControlMessage::SessionStarted {
                                session_id, ..
                            } if session_id == invocation.session_id => break,
                            berth_protocol::ControlMessage::SessionExited {
                                session_id,
                                exit_code,
                                ..
                            } if session_id == invocation.session_id => {
                                early_exit_code = Some(exit_code);
                                break;
                            }
                            berth_protocol::ControlMessage::Error { code, message } => {
                                stderr_msg = format!("{code}: {message}");
                                early_exit_code = Some(1);
                                break;
                            }
                            _ => {}
                        },
                        None => {
                            return Err(berth::vm::VmError::Backend {
                                backend: "transport",
                                message: format!(
                                    "control stream reached EOF before SessionStarted for session '{}'",
                                    invocation.session_id
                                ),
                            });
                        }
                    }
                }

                if early_exit_code.is_none() {
                    // Attach NetFrame -> UserspaceNetRouter -> WorkstationSshServer -> SftpCoherenceHub -> MountPolicyGuard.
                    let net_stream = lease
                        .transport
                        .open_channel(berth_protocol::ChannelKind::NetFrame)
                        .await?;
                    let bind_bytes = serde_json::to_vec(&serde_json::json!({
                        "session_id": invocation.session_id,
                    }))
                    .map_err(|e| berth::vm::VmError::InvalidConfig(e.to_string()))?;
                    net_stream
                        .send_message(bytes::Bytes::from(bind_bytes))
                        .await?;
                    let router = self.workspace_binding.build_net_router(
                        &invocation.session_id,
                        std::sync::Arc::clone(&self.upstream),
                        true,
                    );
                    cleanup.net_task = Some(tokio::spawn(async move {
                        router.run_on_mux_stream(net_stream).await
                    }));

                    // Grant `/workspace` anchored at this session's validated host `--cwd` and await MountGrantAck.
                    let expected_mount_id = self.workspace_binding.mount_id();
                    let mount_msg = self
                        .workspace_binding
                        .build_mount_grant_control_message(&invocation.session_id);
                    control_sub.send_control(mount_msg).await?;

                    loop {
                        match control_sub.recv().await? {
                            Some(env) => match env.payload {
                                berth_protocol::ControlMessage::MountGrantAck {
                                    session_id,
                                    mount_id,
                                    ok,
                                    error,
                                } if session_id == invocation.session_id
                                    && mount_id == expected_mount_id =>
                                {
                                    if !ok {
                                        return Err(berth::vm::VmError::Exec(format!(
                                            "workspace mount grant `{mount_id}` rejected by guest: {}",
                                            error.unwrap_or_else(|| "unknown error".to_string())
                                        )));
                                    }
                                    break;
                                }
                                berth_protocol::ControlMessage::SessionExited {
                                    session_id,
                                    exit_code,
                                    ..
                                } if session_id == invocation.session_id => {
                                    early_exit_code = Some(exit_code);
                                    break;
                                }
                                berth_protocol::ControlMessage::Error { code, message } => {
                                    stderr_msg = format!("{code}: {message}");
                                    early_exit_code = Some(1);
                                    break;
                                }
                                _ => {}
                            },
                            None => {
                                return Err(berth::vm::VmError::Backend {
                                    backend: "transport",
                                    message: format!(
                                        "control stream reached EOF before MountGrantAck for session '{}'",
                                        invocation.session_id
                                    ),
                                });
                            }
                        }
                    }
                }

                if early_exit_code.is_none() {
                    if let Some(sync_msg) = bounded_sync {
                        let mut no_shutdown = None;
                        match send_workflow_assets_and_fence(
                            &mut control_sub,
                            &lease.transport,
                            &invocation.session_id,
                            sync_msg,
                            &mut no_shutdown,
                        )
                        .await
                        {
                            Ok(Some(early_code)) => {
                                return Ok(berth::vm::RawExecOutput {
                                    stdout: String::new(),
                                    stderr: stderr_msg,
                                    exit_code: early_code,
                                });
                            }
                            Ok(None) => {}
                            Err(err) => {
                                return Err(berth::vm::VmError::Exec(format!(
                                    "failed confirming WorkflowAssetSync in guest VM: {err}"
                                )));
                            }
                        }
                    }
                    for att in &self.inbox_attachments {
                        let item = berth::vm::InboxDeliver::from_bytes(
                            &invocation.session_id,
                            &att.file_id,
                            &att.filename,
                            &att.mime,
                            &att.data,
                        );
                        lease.transport.deliver_inbox_confirmed(item).await?;
                    }
                    if let Some(proj) = host_projection.take() {
                        let mut no_shutdown = None;
                        match seed_host_projection_into_guest(
                            &mut control_sub,
                            &lease.transport,
                            &invocation.session_id,
                            &proj,
                            self.json_mode,
                            None,
                            &mut no_shutdown,
                        )
                        .await
                        {
                            Ok(Some(early_code)) => {
                                return Ok(berth::vm::RawExecOutput {
                                    stdout: String::new(),
                                    stderr: stderr_msg,
                                    exit_code: early_code,
                                });
                            }
                            Ok(None) => {}
                            Err(err) => {
                                return Err(berth::vm::VmError::Exec(format!(
                                    "failed seeding host session projection into guest VM: {err}"
                                )));
                            }
                        }
                        match start_host_projection_live_sync(
                            lease.transport.clone(),
                            invocation.session_id.clone(),
                            self.account_key.clone(),
                            invocation.agent_id.clone(),
                            proj,
                            &mut no_shutdown,
                        )
                        .await
                        {
                            Ok(Ok(pump)) => {
                                *pump_slot_inner.lock().expect("pump slot lock") = Some(pump);
                            }
                            Ok(Err(sig_code)) => {
                                return Ok(berth::vm::RawExecOutput {
                                    stdout: String::new(),
                                    stderr: stderr_msg,
                                    exit_code: sig_code,
                                });
                            }
                            Err(err) => {
                                return Err(berth::vm::VmError::SessionSync(format!(
                                    "failed starting host session projection live sync: {err}"
                                )));
                            }
                        }
                    } else if let Some(ref cage_home) = fallback_cage_home {
                        let mut no_shutdown = None;
                        let only_priority =
                            !berth::session_hub::auto_import_host_sessions_enabled();
                        match seed_workspace_sessions_into_guest(
                            &mut control_sub,
                            &lease.transport,
                            &invocation.session_id,
                            &self.account_key,
                            cage_home,
                            &invocation.agent_id,
                            fallback_priority_resume.as_deref(),
                            only_priority,
                            self.json_mode,
                            &mut no_shutdown,
                        )
                        .await
                        {
                            Ok(Some(early_code)) => {
                                return Ok(berth::vm::RawExecOutput {
                                    stdout: String::new(),
                                    stderr: stderr_msg,
                                    exit_code: early_code,
                                });
                            }
                            Ok(None) => {}
                            Err(err) if fallback_priority_resume.is_some() => {
                                return Err(berth::vm::VmError::Exec(format!(
                                    "failed seeding requested --resume session into guest VM: {err}"
                                )));
                            }
                            Err(_) => {}
                        }
                    }

                    let exec_stream = lease
                        .transport
                        .open_channel(berth_protocol::ChannelKind::Exec)
                        .await?;
                    let exec_bind_bytes = serde_json::to_vec(&serde_json::json!({
                        "session_id": invocation.session_id,
                    }))
                    .map_err(|e| berth::vm::VmError::InvalidConfig(e.to_string()))?;
                    exec_stream
                        .send_message(bytes::Bytes::from(exec_bind_bytes))
                        .await?;
                    if let Some(ref stdin_payload) = invocation.plan.stdin_payload {
                        exec_stream
                            .send(bytes::Bytes::copy_from_slice(stdin_payload.as_bytes()))
                            .await?;
                    }
                    exec_stream.finish().await?;

                    let mut stdout_buf = Vec::new();
                    while let Some(chunk) = exec_stream.recv().await? {
                        stdout_buf.extend_from_slice(&chunk);
                    }

                    let mut exit_code: Option<i32> = None;
                    while let Some(env) = control_sub.recv().await? {
                        match env.payload {
                            berth_protocol::ControlMessage::SessionStarted { .. } => {}
                            berth_protocol::ControlMessage::SessionExited {
                                session_id,
                                exit_code: code,
                                ..
                            } if session_id == invocation.session_id => {
                                exit_code = Some(code);
                                break;
                            }
                            berth_protocol::ControlMessage::Error { code, message } => {
                                stderr_msg = format!("{code}: {message}");
                                exit_code = Some(1);
                                break;
                            }
                            _ => {}
                        }
                    }

                    let Some(exit_code) = exit_code else {
                        return Err(berth::vm::VmError::Backend {
                            backend: "transport",
                            message: format!(
                                "control stream reached EOF before receiving SessionExited for session '{}'",
                                invocation.session_id
                            ),
                        });
                    };

                    return Ok(berth::vm::RawExecOutput {
                        stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
                        stderr: stderr_msg,
                        exit_code,
                    });
                }

                Ok(berth::vm::RawExecOutput {
                    stdout: String::new(),
                    stderr: stderr_msg,
                    exit_code: early_exit_code.unwrap_or(1),
                })
            };

            let mut cancelled_or_timed_out = false;
            let res = {
                tokio::pin!(fut);
                tokio::select! {
                    biased;
                    sig_code = wait_opt_watch_shutdown(&mut shutdown_rx) => {
                        cancelled_or_timed_out = true;
                        Ok(berth::vm::RawExecOutput {
                            stdout: String::new(),
                            stderr: String::new(),
                            exit_code: sig_code,
                        })
                    }
                    timed = tokio::time::timeout(timeout, &mut fut) => match timed {
                        Ok(res) => res,
                        Err(_) => {
                            cancelled_or_timed_out = true;
                            Err(berth::vm::VmError::Timeout(format!(
                                "exec session '{}' timed out after {:?}",
                                invocation.session_id, timeout
                            )))
                        }
                    }
                }
            };
            if cancelled_or_timed_out {
                let cancel_timeout = timeout.clamp(
                    std::time::Duration::from_millis(25),
                    std::time::Duration::from_secs(1),
                );
                let _ = tokio::time::timeout(
                    cancel_timeout,
                    lease
                        .transport
                        .send_control(berth_protocol::ControlMessage::CancelSession {
                            session_id: invocation.session_id.clone(),
                        }),
                )
                .await;
                // Wait up to 8s for guestd's clean-exit phantom drain barrier to
                // finish flushing the final turn and emit `SessionExited`.
                let wait_exited = if projection_pump_slot
                    .lock()
                    .expect("pump slot lock")
                    .is_some()
                {
                    std::time::Duration::from_secs(8)
                } else {
                    std::time::Duration::from_millis(600)
                };
                let _ = tokio::time::timeout(wait_exited, async {
                    while let Ok(Some(env)) = control_sub.recv().await {
                        if matches!(
                            env.payload,
                            berth_protocol::ControlMessage::SessionExited {
                                session_id: ref sid,
                                ..
                            } if sid == &invocation.session_id
                        ) {
                            break;
                        }
                    }
                })
                .await;
            }
            // Await host-authoritative projection drain (or legacy mirror pull)
            // OUTSIDE the exec deadline using consistent monotonic budgets:
            // guest ACK (8s) < guest drain barrier (12s) < host drain wait (15s).
            let mut res = res;
            let taken_pump = projection_pump_slot.lock().expect("pump slot lock").take();
            if let Some(pump) = taken_pump {
                let drain_cap = if cancelled_or_timed_out {
                    std::time::Duration::from_secs(6)
                } else {
                    std::time::Duration::from_secs(15)
                };
                let report = pump.finish_and_report(drain_cap, self.json_mode).await;
                if !report.drained
                    && lease.transport.unpreserved_data_refusal().is_some()
                    && let Some(ref state_dir) = self.mirror_state_dir
                {
                    match attempt_host_emergency_phantom_recovery(
                        &lease.transport,
                        state_dir,
                        &invocation.session_id,
                        &self.account_key,
                    )
                    .await
                    {
                        Ok((saved_dir, recovered_sids)) => {
                            lease.transport.clear_unpreserved_data_refusal();
                            for sid in &recovered_sids {
                                lease.transport.mark_projection_resolved(sid);
                            }
                            if !self.json_mode {
                                eprintln!(
                                    "[berth-vm] recovered unpreserved session files durably to {}",
                                    saved_dir.display()
                                );
                            }
                        }
                        Err(rec_err) => {
                            eprintln!(
                                "[berth-vm] CRITICAL: host emergency phantom recovery failed ({rec_err}); keeping VM alive to preserve volatile tmpfs data"
                            );
                        }
                    }
                }
                if !cancelled_or_timed_out && res.is_ok() && !report.drained {
                    let detail = report.error.unwrap_or_else(|| {
                        "host session write-back did not complete SessionProjectionDrained".into()
                    });
                    res = Err(berth::vm::VmError::SessionSync(detail));
                }
            } else if !used_host_projection.load(std::sync::atomic::Ordering::SeqCst)
                && let Some(ref state_dir) = self.mirror_state_dir
            {
                let mirror_cap = if res.is_ok() && !cancelled_or_timed_out {
                    std::time::Duration::from_secs(5)
                } else {
                    std::time::Duration::from_secs(2)
                };
                mirror_guest_sessions_to_host_bounded(
                    &lease.transport,
                    state_dir,
                    &self.account_key,
                    &invocation.agent_id,
                    mirror_cap,
                )
                .await;
            }
            drop(cleanup);
            res
        })
    }
}

async fn execute_vm_command(
    registry: std::sync::Arc<berth::agent_adapter::AgentRegistry>,
    vm_manager: std::sync::Arc<berth::vm::VmManager>,
    cmd_req: ExecCommandRequest,
) -> Result<berth::agent_adapter::ExecResult, berth::vm::VmError> {
    let driver = std::sync::Arc::new(WorkspaceBoundExecDriver {
        workspace_host_path: cmd_req.workspace_host_path,
        mount_grant: cmd_req.mount_grant,
        workspace_binding: cmd_req.workspace_binding,
        shim_addr: cmd_req.shim_addr,
        upstream: cmd_req.upstream,
        inbox_attachments: cmd_req.inbox_attachments,
        host_home: cmd_req.host_home,
        workflow_assets: cmd_req.workflow_assets,
        store_spec: cmd_req.store_spec,
        account_key: cmd_req.account_key,
        cage_home_dir: cmd_req.cage_home_dir,
        priority_resume_id: cmd_req.priority_resume_id,
        mirror_state_dir: cmd_req.mirror_state_dir,
        shutdown_rx: cmd_req.shutdown_rx,
        json_mode: cmd_req.json_mode,
    });
    let orchestrator = berth::vm::ExecOrchestrator::with_driver(registry, vm_manager, driver);
    orchestrator.execute(cmd_req.orchestrated_params).await
}

struct TerminalRawModeGuard {
    active: bool,
}

impl TerminalRawModeGuard {
    fn enter_if_tty() -> Self {
        let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        if is_tty && crossterm::terminal::enable_raw_mode().is_ok() {
            Self { active: true }
        } else {
            Self { active: false }
        }
    }
}

impl Drop for TerminalRawModeGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = crossterm::terminal::disable_raw_mode();
            self.active = false;
        }
    }
}

enum InteractivePtyIo {
    LiveStdio,
    #[cfg(test)]
    Memory {
        input: Vec<u8>,
        output: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    },
}

struct VmInteractiveLaunchParams<'a> {
    ready: &'a VmPreflightReady,
    workspace: std::sync::Arc<VmWorkspaceBinding>,
    agent: &'a str,
    account_key: &'a str,
    real_home: &'a Path,
    cage_home_dir: Option<&'a Path>,
    state_dir: &'a Path,
    cage: &'a berth::berth::LeaseCageProfile,
    agent_args: &'a [String],
    shim: &'a berth::cage_shim::CageShimHandle,
    skip_host_project_in: bool,
    used_host_projection_out: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    effective_resume_id_out: Option<std::sync::Arc<std::sync::Mutex<Option<String>>>>,
    json_mode: bool,
}

fn launch_interactive_vm_session(params: VmInteractiveLaunchParams<'_>) -> anyhow::Result<i32> {
    let registry = std::sync::Arc::new(berth::agent_adapter::AgentRegistry::builtin());
    let mut vm_spec = build_account_vm_spec_from_manifest(
        &params.ready.store,
        &params.ready.manifest,
        params.state_dir,
        params.account_key,
        params.ready.capabilities.backend_name,
    )?;
    vm_spec.regional_profile = Some(berth::vm::RegionalProfile {
        timezone: params.cage.timezone.clone(),
        locale: params.cage.locale.clone(),
        country_code: params.cage.country_code.clone(),
    });
    ensure_vm_home_disk_exists(
        &vm_spec.layers.home_disk_path,
        params.state_dir,
        params.account_key,
        params.ready.capabilities.backend_name,
    )?;
    let vm_manager = std::sync::Arc::new(
        berth::vm::VmManager::new(
            std::sync::Arc::clone(&params.ready.backend),
            berth::vm::VmManagerConfig {
                home_lock_wait_timeout: std::time::Duration::from_secs(5),
                ..berth::vm::VmManagerConfig::default()
            },
        )
        .with_image_store(std::sync::Arc::clone(&params.ready.store)),
    );
    let gateway_ctx = berth::agent_adapter::GatewayContext::new(
        params.shim.listen_url(),
        params.shim.shim_token(),
        &params.cage.timezone,
        &params.cage.locale,
        &params.cage.country_code,
    );
    let upstream: std::sync::Arc<dyn berth::vm::UpstreamEgressConnector> = std::sync::Arc::new(
        CageShimUpstreamConnector::new(params.shim.proxy_addr(), params.shim.proxy_token()),
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<i32>();
        let sig_task = tokio::spawn(async move {
            let code = wait_for_termination_signal().await;
            let _ = shutdown_tx.send(code);
        });
        let res = run_interactive_vm_session_async(
            registry,
            std::sync::Arc::clone(&vm_manager),
            vm_spec,
            params.workspace,
            params.agent,
            params.account_key,
            params.real_home,
            params.cage_home_dir,
            Some(params.state_dir),
            gateway_ctx,
            params.shim.listen_addr(),
            params.shim.status_handle(),
            upstream,
            params.agent_args,
            params.skip_host_project_in,
            params.used_host_projection_out,
            params.effective_resume_id_out,
            params.json_mode,
            InteractivePtyIo::LiveStdio,
            Some(shutdown_rx),
        )
        .await;
        sig_task.abort();
        shutdown_vm_manager_with_fallback(&vm_manager, params.json_mode).await;
        res
    })
}

const MAX_GUEST_SEED_SESSION_FILES: usize = 20;
const MAX_GUEST_SEED_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Raw chunk size per `SeedHomeFileChunk` frame (180 KiB raw -> 240 KiB base64,
/// leaving 16 KiB headroom beneath `MAX_CONTROL_JSON_BYTES = 256 KiB` enforced
/// by deployed `gen-20261227-v870` `berth-guestd`, ~2.8x fewer round-trips than 64 KiB).
const GUEST_SEED_CHUNK_BYTES: usize = 180 * 1024;

/// Single-line interactive stderr progress indicator that clears cleanly before
/// warnings, errors, or raw PTY takeover.
struct InteractiveStderrProgress {
    enabled: bool,
    dirty: bool,
}

impl InteractiveStderrProgress {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            dirty: false,
        }
    }

    fn update(&mut self, status: &str) {
        if !self.enabled {
            return;
        }
        let mut err = std::io::stderr();
        let _ = write!(err, "\r\x1b[2K[berth-vm] {status}");
        let _ = err.flush();
        self.dirty = true;
    }

    fn clear(&mut self) {
        if !self.dirty {
            return;
        }
        let mut err = std::io::stderr();
        let _ = write!(err, "\r\x1b[2K");
        let _ = err.flush();
        self.dirty = false;
    }

    fn eprintln(&mut self, line: &str) {
        self.clear();
        eprintln!("{line}");
    }
}

impl Drop for InteractiveStderrProgress {
    fn drop(&mut self) {
        self.clear();
    }
}

#[derive(Debug, Clone)]
struct SeedableSessionFile {
    rel_path: String,
    host_path: PathBuf,
    size_bytes: u64,
    mtime_secs: Option<i64>,
    is_priority: bool,
}

fn seed_rel_path_matches_resume_id(agent_id: &str, rel_path: &str, resume_id: &str) -> bool {
    let target = resume_id.trim();
    if target.is_empty() {
        return false;
    }
    let parts: Vec<&str> = rel_path.split('/').collect();
    let Some(filename) = parts.last().copied() else {
        return false;
    };
    let stem = filename
        .strip_suffix(".jsonl")
        .or_else(|| filename.strip_suffix(".json"))
        .unwrap_or(filename);
    match agent_id {
        "claude" => stem == target,
        "codex" => stem == target || stem.ends_with(&format!("-{target}")),
        "grok" => {
            // Grok stores transcripts and nested session state (such as
            // `goal/state.json`) under `.grok/sessions/<group>/<session_id>/...`.
            let session_dir_matches = parts.len() >= 5
                && parts[0] == ".grok"
                && parts[1] == "sessions"
                && parts[3] == target;
            let parent_dir_matches = parts
                .len()
                .checked_sub(2)
                .and_then(|idx| parts.get(idx))
                .is_some_and(|dir| *dir == target);
            session_dir_matches
                || parent_dir_matches
                || stem == target
                || stem.ends_with(&format!("-{target}"))
        }
        _ => false,
    }
}

fn trim_seed_candidates_in_place(found: &mut Vec<SeedableSessionFile>) {
    found.sort_by(|a, b| {
        b.is_priority
            .cmp(&a.is_priority)
            .then_with(|| b.mtime_secs.cmp(&a.mtime_secs))
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    found.truncate(MAX_GUEST_SEED_SESSION_FILES);
}

/// Collects up to 20 most recent non-empty regular session history files from
/// `cage_home_dir` for `agent_id` (skipping symlinks, hidden files, and files
/// larger than 16 MiB), always prioritizing an explicit `--resume` target first.
/// When `only_priority` is `true`, unrelated pre-staged cage files are excluded
/// and ONLY the explicit `priority_session_id` (if any) is seeded.
fn collect_seedable_agent_session_files(
    cage_home_dir: &Path,
    agent_id: &str,
    priority_session_id: Option<&str>,
    only_priority: bool,
) -> Vec<SeedableSessionFile> {
    if only_priority && priority_session_id.is_none() {
        return Vec::new();
    }
    let mut found = Vec::new();
    let push_if_valid =
        |found: &mut Vec<SeedableSessionFile>, rel_path: String, host_path: PathBuf| {
            let Ok(meta) = std::fs::symlink_metadata(&host_path) else {
                return;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return;
            }
            let is_priority = priority_session_id
                .is_some_and(|id| seed_rel_path_matches_resume_id(agent_id, &rel_path, id));
            if only_priority && !is_priority {
                return;
            }
            let size_bytes = meta.len();
            if !is_priority && (size_bytes == 0 || size_bytes > MAX_GUEST_SEED_FILE_BYTES) {
                return;
            }
            let mtime_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            found.push(SeedableSessionFile {
                rel_path,
                host_path,
                size_bytes,
                mtime_secs,
                is_priority,
            });
            if found.len() >= MAX_GUEST_SEED_SESSION_FILES * 4 {
                trim_seed_candidates_in_place(found);
            }
        };

    match agent_id {
        "claude" => {
            let dir = cage_home_dir
                .join(".claude")
                .join("projects")
                .join("-workspace");
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') || !name.ends_with(".jsonl") {
                        continue;
                    }
                    push_if_valid(
                        &mut found,
                        format!(".claude/projects/-workspace/{name}"),
                        path,
                    );
                }
            }
        }
        "codex" => {
            let root = cage_home_dir.join(".codex").join("sessions");
            if root.is_dir() {
                for entry in walkdir::WalkDir::new(&root)
                    .follow_links(false)
                    .into_iter()
                    .flatten()
                {
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let path = entry.path();
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') || !name.ends_with(".jsonl") {
                        continue;
                    }
                    let Ok(rel_under_root) = path.strip_prefix(&root) else {
                        continue;
                    };
                    let parts: Option<Vec<&str>> = rel_under_root
                        .components()
                        .map(|c| c.as_os_str().to_str())
                        .collect();
                    let Some(parts) = parts else {
                        continue;
                    };
                    if parts.is_empty() {
                        continue;
                    }
                    push_if_valid(
                        &mut found,
                        format!(".codex/sessions/{}", parts.join("/")),
                        path.to_path_buf(),
                    );
                }
            }
        }
        "grok" => {
            let root = cage_home_dir.join(".grok").join("sessions");
            if root.is_dir() {
                for entry in walkdir::WalkDir::new(&root)
                    .follow_links(false)
                    .into_iter()
                    .flatten()
                {
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let path = entry.path();
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.')
                        || !(name.ends_with(".json") || name.ends_with(".jsonl"))
                    {
                        continue;
                    }
                    let Ok(rel_under_root) = path.strip_prefix(&root) else {
                        continue;
                    };
                    let parts: Option<Vec<&str>> = rel_under_root
                        .components()
                        .map(|c| c.as_os_str().to_str())
                        .collect();
                    let Some(parts) = parts else {
                        continue;
                    };
                    if parts.is_empty() {
                        continue;
                    }
                    push_if_valid(
                        &mut found,
                        format!(".grok/sessions/{}", parts.join("/")),
                        path.to_path_buf(),
                    );
                }
            }
        }
        _ => {}
    }

    trim_seed_candidates_in_place(&mut found);
    found
}

/// Ensures `transport` has probed guest capabilities via `Hello` -> `HelloAck`
/// before sending optional v8.5+ control variants. Returns `Ok(Some(exit_code))`
/// if the session exited or a shutdown signal fired while awaiting `HelloAck`.
async fn ensure_guest_capabilities_probed(
    control_sub: &mut berth::vm::SessionControlSubscription,
    transport: &berth::vm::GuestTransport,
    session_id: &str,
    account_key: &str,
    json_mode: bool,
    shutdown_rx: &mut Option<tokio::sync::oneshot::Receiver<i32>>,
) -> anyhow::Result<Option<i32>> {
    if transport.capabilities_known() {
        return Ok(None);
    }

    let hello_msg = berth_protocol::ControlMessage::Hello {
        protocol_version: berth_protocol::PROTOCOL_VERSION,
        vm_epoch: 1,
        account_key: account_key.to_string(),
        client_nonce: uuid::Uuid::new_v4().simple().to_string(),
    };
    let send_res = tokio::select! {
        biased;
        sig_code = wait_opt_shutdown(shutdown_rx) => {
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                transport.send_control(berth_protocol::ControlMessage::CancelSession {
                    session_id: session_id.to_string(),
                }),
            )
            .await;
            return Ok(Some(sig_code));
        }
        res = control_sub.send_control(hello_msg) => res,
    };
    let Ok(hello_req_id) = send_res else {
        return Ok(None);
    };

    loop {
        let next_ev = tokio::select! {
            biased;
            sig_code = wait_opt_shutdown(shutdown_rx) => {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    transport.send_control(berth_protocol::ControlMessage::CancelSession {
                        session_id: session_id.to_string(),
                    }),
                )
                .await;
                return Ok(Some(sig_code));
            }
            ev = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                control_sub.recv(),
            ) => ev,
        };
        let Ok(Ok(Some(env))) = next_ev else {
            return Ok(None);
        };
        match env.payload {
            berth_protocol::ControlMessage::HelloAck { .. } if env.id == hello_req_id => {
                return Ok(None);
            }
            berth_protocol::ControlMessage::Error { code, message } if env.id == hello_req_id => {
                if !json_mode {
                    eprintln!(
                        "[berth-vm] warning: guest capability probe failed ({code}: {message}); skipping host session seeding"
                    );
                }
                return Ok(None);
            }
            berth_protocol::ControlMessage::Error { code, message } => {
                anyhow::bail!(
                    "Micro-VM session control error during capability probe ({code}): {message}"
                );
            }
            berth_protocol::ControlMessage::SessionExited {
                session_id: sid,
                exit_code,
                ..
            } if sid == session_id => {
                return Ok(Some(exit_code));
            }
            _ => {}
        }
    }
}

/// Streams sanitized workspace host sessions from `cage_home_dir` into guest
/// `/home/dev/` via `SeedHomeFileChunk` before opening PTY. Capability-gated on
/// `HelloAck` `"home-session-seed"` so older guest images never see unknown
/// control variants, and reads incrementally so `"exists"` short-circuits after
/// reading only the first 64 KiB chunk.
#[allow(clippy::too_many_arguments)]
async fn seed_workspace_sessions_into_guest(
    control_sub: &mut berth::vm::SessionControlSubscription,
    transport: &berth::vm::GuestTransport,
    session_id: &str,
    account_key: &str,
    cage_home_dir: &Path,
    agent_id: &str,
    priority_session_id: Option<&str>,
    only_priority: bool,
    json_mode: bool,
    shutdown_rx: &mut Option<tokio::sync::oneshot::Receiver<i32>>,
) -> anyhow::Result<Option<i32>> {
    use base64::Engine as _;
    use sha2::Digest as _;
    use std::io::Read as _;

    let cage_home_owned = cage_home_dir.to_path_buf();
    let agent_owned = agent_id.to_string();
    let priority_owned = priority_session_id.map(str::to_string);
    let candidates = tokio::task::spawn_blocking(move || {
        collect_seedable_agent_session_files(
            &cage_home_owned,
            &agent_owned,
            priority_owned.as_deref(),
            only_priority,
        )
    })
    .await
    .map_err(|e| anyhow::anyhow!("session seed enumeration join error: {e}"))?;
    if candidates.is_empty() {
        return Ok(None);
    }

    if let Some(early_code) = ensure_guest_capabilities_probed(
        control_sub,
        transport,
        session_id,
        account_key,
        json_mode,
        shutdown_rx,
    )
    .await?
    {
        return Ok(Some(early_code));
    }

    if !transport.has_capability("home-session-seed") {
        if !json_mode {
            eprintln!(
                "[berth-vm] warning: guest image does not advertise `home-session-seed`; skipping host session seeding (update VM image with `berth vm update`)"
            );
        }
        return Ok(None);
    }

    let mut seeded = 0usize;
    let mut skipped_existing = 0usize;

    'files: for item in candidates {
        let host_path_open = item.host_path.clone();
        let open_res =
            tokio::task::spawn_blocking(move || -> std::io::Result<(std::fs::File, u64)> {
                let meta = std::fs::symlink_metadata(&host_path_open)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(std::io::Error::other("not a regular file"));
                }
                let file = std::fs::File::open(&host_path_open)?;
                let len = file.metadata()?.len();
                Ok((file, len))
            })
            .await;
        let Ok(Ok((mut file, total_bytes))) = open_res else {
            if item.is_priority {
                anyhow::bail!(
                    "failed opening prioritized `--resume` session file `{}` for VM seeding",
                    item.rel_path
                );
            }
            continue;
        };
        if total_bytes == 0 || total_bytes > MAX_GUEST_SEED_FILE_BYTES {
            if item.is_priority {
                anyhow::bail!(
                    "prioritized `--resume` session file `{}` has invalid size ({total_bytes} bytes; must be 1..={MAX_GUEST_SEED_FILE_BYTES})",
                    item.rel_path
                );
            }
            continue;
        }
        let _ = item.size_bytes;

        let mut hasher = sha2::Sha256::new();
        let mut offset = 0u64;
        while offset < total_bytes {
            let want = (total_bytes - offset).min(GUEST_SEED_CHUNK_BYTES as u64) as usize;
            let read_res = tokio::task::spawn_blocking(move || {
                let mut buf = vec![0u8; want];
                let mut filled = 0usize;
                while filled < want {
                    match file.read(&mut buf[filled..]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                buf.truncate(filled);
                hasher.update(&buf);
                Ok((file, hasher, buf))
            })
            .await;

            let (next_file, next_hasher, chunk) = match read_res {
                Ok(Ok(triple)) => triple,
                _ => {
                    if item.is_priority {
                        anyhow::bail!(
                            "failed reading prioritized `--resume` session file `{}` for VM seeding",
                            item.rel_path
                        );
                    }
                    continue 'files;
                }
            };
            file = next_file;
            hasher = next_hasher;

            if chunk.len() != want {
                if item.is_priority {
                    anyhow::bail!(
                        "prioritized `--resume` session file `{}` changed size during VM seeding",
                        item.rel_path
                    );
                }
                continue 'files;
            }

            let next_offset = offset + chunk.len() as u64;
            let eof = next_offset == total_bytes;
            let sha_hex = if eof {
                let digest = hasher.clone().finalize();
                let mut hex = String::with_capacity(64);
                for b in digest {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{b:02x}");
                }
                hex
            } else {
                String::new()
            };

            let msg = berth_protocol::ControlMessage::SeedHomeFileChunk {
                session_id: session_id.to_string(),
                rel_path: item.rel_path.clone(),
                offset,
                total_bytes,
                sha256_hex: sha_hex,
                mtime_secs: item.mtime_secs,
                data_b64: base64::engine::general_purpose::STANDARD.encode(&chunk),
                eof,
            };

            let send_res = tokio::select! {
                biased;
                sig_code = wait_opt_shutdown(shutdown_rx) => {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        transport.send_control(berth_protocol::ControlMessage::CancelSession {
                            session_id: session_id.to_string(),
                        }),
                    )
                    .await;
                    return Ok(Some(sig_code));
                }
                res = control_sub.send_control(msg) => res,
            };
            let req_id = match send_res {
                Ok(id) => id,
                Err(err) => {
                    if item.is_priority {
                        anyhow::bail!(
                            "failed sending prioritized `--resume` session seed `{}`: {err}",
                            item.rel_path
                        );
                    }
                    if !json_mode {
                        eprintln!("[berth-vm] warning: session seeding stopped ({err})");
                    }
                    return Ok(None);
                }
            };

            loop {
                let next_ev = tokio::select! {
                    biased;
                    sig_code = wait_opt_shutdown(shutdown_rx) => {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_millis(500),
                            transport.send_control(berth_protocol::ControlMessage::CancelSession {
                                session_id: session_id.to_string(),
                            }),
                        )
                        .await;
                        return Ok(Some(sig_code));
                    }
                    ev = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        control_sub.recv(),
                    ) => ev,
                };
                let Ok(Ok(Some(env))) = next_ev else {
                    if item.is_priority {
                        anyhow::bail!(
                            "guest did not acknowledge prioritized `--resume` session seed `{}`",
                            item.rel_path
                        );
                    }
                    if !json_mode {
                        eprintln!(
                            "[berth-vm] warning: guest did not acknowledge session seed for `{}`; continuing launch",
                            item.rel_path
                        );
                    }
                    return Ok(None);
                };
                match env.payload {
                    berth_protocol::ControlMessage::SeedHomeFileAck {
                        session_id: sid,
                        rel_path: rp,
                        status,
                        error,
                    } if env.id == req_id && sid == session_id && rp == item.rel_path => {
                        match status.as_str() {
                            "exists" => {
                                skipped_existing += 1;
                                continue 'files;
                            }
                            "written" => {
                                seeded += 1;
                                continue 'files;
                            }
                            "chunk_ok" => break,
                            _ => {
                                let detail = error.unwrap_or(status);
                                if item.is_priority {
                                    anyhow::bail!(
                                        "prioritized `--resume` session seed `{}` failed inside VM: {detail}",
                                        item.rel_path
                                    );
                                }
                                if !json_mode {
                                    eprintln!(
                                        "[berth-vm] warning: guest skipped session seed `{}` ({detail})",
                                        item.rel_path
                                    );
                                }
                                continue 'files;
                            }
                        }
                    }
                    berth_protocol::ControlMessage::Error { code, message } if env.id == req_id => {
                        if code == "E_UNEXPECTED_MESSAGE"
                            || message.contains("unknown variant")
                            || message.contains("seed_home_file_chunk")
                        {
                            if item.is_priority {
                                anyhow::bail!(
                                    "guest image does not support host session seeding for prioritized `--resume` `{}` ({code}); update VM image with `berth vm update`",
                                    item.rel_path
                                );
                            }
                            if !json_mode {
                                eprintln!(
                                    "[berth-vm] warning: guest image does not support host session seeding ({code}); update VM image with `berth vm update`"
                                );
                            }
                            return Ok(None);
                        }
                        if item.is_priority {
                            anyhow::bail!(
                                "guest rejected prioritized `--resume` session seed `{}` ({code}: {message})",
                                item.rel_path
                            );
                        }
                        if !json_mode {
                            eprintln!(
                                "[berth-vm] warning: guest rejected session seed `{}` ({code}: {message})",
                                item.rel_path
                            );
                        }
                        continue 'files;
                    }
                    berth_protocol::ControlMessage::Error { code, message } => {
                        anyhow::bail!(
                            "Micro-VM session control error during session seeding ({code}): {message}"
                        );
                    }
                    berth_protocol::ControlMessage::SessionExited {
                        session_id: sid,
                        exit_code,
                        ..
                    } if sid == session_id => {
                        return Ok(Some(exit_code));
                    }
                    _ => {}
                }
            }
            offset = next_offset;
        }
    }

    if seeded > 0 && !json_mode {
        eprintln!(
            "[berth-vm] seeded {seeded} workspace {agent_id} session(s) into VM ({skipped_existing} already present)"
        );
    }
    Ok(None)
}

/// Rewrites an explicit resume session ID in `argv` (`argv[0]` is the binary
/// name) using the canonical `session_hub::extract_explicit_resume_arg` +
/// `rewrite_explicit_resume_arg` parser so every supported flag form (including
/// Codex flags between `resume` and `<id>`) is handled identically.
fn rewrite_resume_sid_in_argv(agent_id: &str, argv: &mut Vec<String>, mapped_sid: &str) {
    if argv.len() <= 1 {
        return;
    }
    if let Some(found) = berth::session_hub::extract_explicit_resume_arg(agent_id, &argv[1..])
        && found.session_id != mapped_sid
    {
        let rewritten_tail =
            berth::session_hub::rewrite_explicit_resume_arg(&argv[1..], &found, mapped_sid);
        argv.truncate(1);
        argv.extend(rewritten_tail);
    }
}

/// Lazily hydrates the legacy per-account cage home and resolves an explicit
/// `--resume` target ONLY when connected to an older guest image that does not
/// advertise `session-projection-v1`.
#[allow(clippy::too_many_arguments)]
fn hydrate_legacy_cage_fallback(
    state_dir: &Path,
    account_key: &str,
    cage_home_hint: Option<&Path>,
    agent_id: &str,
    host_workspace: &Path,
    real_home: &Path,
    requested_resume: Option<&str>,
    sync_workspace_sessions: bool,
) -> anyhow::Result<(Option<PathBuf>, Option<String>)> {
    let home_dir = cage_home_hint
        .map(Path::to_path_buf)
        .unwrap_or_else(|| state_dir.join("cages").join(account_key).join("home"));
    let root_dir = home_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| state_dir.join("cages").join(account_key));
    if std::fs::create_dir_all(&home_dir).is_err() {
        return Ok((None, None));
    }
    let account_home = berth::cage_fs::AccountCageHome {
        account_key: account_key.to_string(),
        root_dir,
        home_dir: home_dir.clone(),
    };
    let paths =
        berth::berth::BerthPaths::new(state_dir.join("config.json"), state_dir.to_path_buf());
    let guest_cwd = Path::new("/workspace");
    if sync_workspace_sessions
        && let Ok(sync_agent) = berth::session_hub::canonical_agent_name(agent_id)
    {
        let sync_limit = berth::session_hub::host_session_sync_limit_from_env();
        let _ = berth::session_hub::sync_workspace_host_sessions_into_cage(
            &paths,
            sync_agent,
            host_workspace,
            guest_cwd,
            &account_home,
            real_home,
            sync_limit,
            requested_resume,
        );
    }
    let mut mapped_resume = None;
    if let Some(req) = requested_resume {
        let synthetic_args: Vec<String> = match agent_id {
            "codex" => vec!["resume".to_string(), req.to_string()],
            "agy" => vec!["--conversation".to_string(), req.to_string()],
            _ => vec!["--resume".to_string(), req.to_string()],
        };
        match berth::session_hub::auto_import_host_resume_if_needed(
            &paths,
            agent_id,
            &synthetic_args,
            guest_cwd,
            &account_home,
            real_home,
        ) {
            berth::session_hub::AutoHostResumeOutcome::ExpandedCagePrefix {
                target_session_id,
                ..
            }
            | berth::session_hub::AutoHostResumeOutcome::MappedSyncedHostSession {
                target_session_id,
                ..
            }
            | berth::session_hub::AutoHostResumeOutcome::Imported {
                target_session_id, ..
            } => {
                mapped_resume = Some(target_session_id);
            }
            berth::session_hub::AutoHostResumeOutcome::Ambiguous {
                requested_id,
                match_count,
            } => {
                anyhow::bail!(
                    "ambiguous {agent_id} session prefix `{requested_id}` ({match_count} matches); pass the full session ID"
                );
            }
            berth::session_hub::AutoHostResumeOutcome::SkippedWithWarning { .. }
            | berth::session_hub::AutoHostResumeOutcome::Unchanged => {}
        }
    }
    Ok((Some(home_dir), mapped_resume))
}

/// Streams all prepared host-authoritative [`ProjectedSeedFile`] entries into
/// the guest's per-session ephemeral phantom via `SeedHomeFileChunk`.
async fn seed_host_projection_into_guest(
    control_sub: &mut berth::vm::SessionControlSubscription,
    transport: &berth::vm::GuestTransport,
    session_id: &str,
    projection: &berth::vm::HostSessionProjection,
    json_mode: bool,
    mut progress: Option<&mut InteractiveStderrProgress>,
    shutdown_rx: &mut Option<tokio::sync::oneshot::Receiver<i32>>,
) -> anyhow::Result<Option<i32>> {
    use base64::Engine as _;

    let items = projection.seed_items();
    if items.is_empty() {
        return Ok(None);
    }

    let total_files = items.len();
    let total_payload_bytes: u64 = items.iter().map(|i| i.payload.len() as u64).sum();
    let mut sent_payload_bytes = 0u64;
    let mut seeded = 0usize;
    'files: for (file_idx, item) in items.iter().enumerate() {
        let total_bytes = item.payload.len() as u64;
        if total_bytes == 0 || total_bytes > MAX_GUEST_SEED_FILE_BYTES {
            if item.is_priority {
                anyhow::bail!(
                    "prioritized `--resume` session projection `{}` has invalid size ({total_bytes} bytes)",
                    item.guest_rel_path
                );
            }
            continue;
        }

        if let Some(p) = progress.as_deref_mut() {
            p.update(&format!(
                "seeding sessions ({}/{}, {:.1}/{:.1} MiB)...",
                file_idx + 1,
                total_files,
                sent_payload_bytes as f64 / (1024.0 * 1024.0),
                total_payload_bytes as f64 / (1024.0 * 1024.0),
            ));
        }

        let mut offset = 0usize;
        while offset < item.payload.len() {
            let end = (offset + GUEST_SEED_CHUNK_BYTES).min(item.payload.len());
            let chunk = &item.payload[offset..end];
            let eof = end == item.payload.len();
            let sha_hex = if eof {
                item.sha256_hex.clone()
            } else {
                String::new()
            };

            let msg = berth_protocol::ControlMessage::SeedHomeFileChunk {
                session_id: session_id.to_string(),
                rel_path: item.guest_rel_path.clone(),
                offset: offset as u64,
                total_bytes,
                sha256_hex: sha_hex,
                mtime_secs: item.mtime_secs,
                data_b64: base64::engine::general_purpose::STANDARD.encode(chunk),
                eof,
            };

            let send_res = tokio::select! {
                biased;
                sig_code = wait_opt_shutdown(shutdown_rx) => {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        transport.send_control(berth_protocol::ControlMessage::CancelSession {
                            session_id: session_id.to_string(),
                        }),
                    )
                    .await;
                    return Ok(Some(sig_code));
                }
                res = control_sub.send_control(msg) => res,
            };
            let req_id = match send_res {
                Ok(id) => id,
                Err(err) => {
                    if item.is_priority {
                        anyhow::bail!(
                            "failed sending prioritized `--resume` projection `{}`: {err}",
                            item.guest_rel_path
                        );
                    }
                    if !json_mode {
                        let msg = format!(
                            "[berth-vm] warning: session projection seeding stopped ({err})"
                        );
                        if let Some(p) = progress.as_deref_mut() {
                            p.eprintln(&msg);
                        } else {
                            eprintln!("{msg}");
                        }
                    }
                    return Ok(None);
                }
            };

            loop {
                let next_ev = tokio::select! {
                    biased;
                    sig_code = wait_opt_shutdown(shutdown_rx) => {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_millis(500),
                            transport.send_control(berth_protocol::ControlMessage::CancelSession {
                                session_id: session_id.to_string(),
                            }),
                        )
                        .await;
                        return Ok(Some(sig_code));
                    }
                    ev = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        control_sub.recv(),
                    ) => ev,
                };
                let Ok(Ok(Some(env))) = next_ev else {
                    if item.is_priority {
                        anyhow::bail!(
                            "guest did not acknowledge prioritized `--resume` projection `{}`",
                            item.guest_rel_path
                        );
                    }
                    if !json_mode {
                        let msg = format!(
                            "[berth-vm] warning: guest did not acknowledge session projection `{}`; continuing launch",
                            item.guest_rel_path
                        );
                        if let Some(p) = progress.as_deref_mut() {
                            p.eprintln(&msg);
                        } else {
                            eprintln!("{msg}");
                        }
                    }
                    return Ok(None);
                };
                match env.payload {
                    berth_protocol::ControlMessage::SeedHomeFileAck {
                        session_id: sid,
                        rel_path: rp,
                        status,
                        error,
                    } if env.id == req_id && sid == session_id && rp == item.guest_rel_path => {
                        match status.as_str() {
                            "written" | "exists" => {
                                sent_payload_bytes = sent_payload_bytes.saturating_add(
                                    item.payload.len().saturating_sub(offset) as u64,
                                );
                                seeded += 1;
                                continue 'files;
                            }
                            "chunk_ok" => {
                                sent_payload_bytes =
                                    sent_payload_bytes.saturating_add((end - offset) as u64);
                                if let Some(p) = progress.as_deref_mut() {
                                    p.update(&format!(
                                        "seeding sessions ({}/{}, {:.1}/{:.1} MiB)...",
                                        file_idx + 1,
                                        total_files,
                                        sent_payload_bytes as f64 / (1024.0 * 1024.0),
                                        total_payload_bytes as f64 / (1024.0 * 1024.0),
                                    ));
                                }
                                break;
                            }
                            _ => {
                                let detail = error.unwrap_or(status);
                                if item.is_priority {
                                    anyhow::bail!(
                                        "prioritized `--resume` projection `{}` failed inside VM: {detail}",
                                        item.guest_rel_path
                                    );
                                }
                                if !json_mode {
                                    let msg = format!(
                                        "[berth-vm] warning: guest rejected projection `{}` ({detail})",
                                        item.guest_rel_path
                                    );
                                    if let Some(p) = progress.as_deref_mut() {
                                        p.eprintln(&msg);
                                    } else {
                                        eprintln!("{msg}");
                                    }
                                }
                                continue 'files;
                            }
                        }
                    }
                    berth_protocol::ControlMessage::Error { code, message } if env.id == req_id => {
                        if item.is_priority {
                            anyhow::bail!(
                                "guest rejected prioritized `--resume` projection `{}` ({code}: {message})",
                                item.guest_rel_path
                            );
                        }
                        if !json_mode {
                            let msg = format!(
                                "[berth-vm] warning: guest rejected projection `{}` ({code}: {message})",
                                item.guest_rel_path
                            );
                            if let Some(p) = progress.as_deref_mut() {
                                p.eprintln(&msg);
                            } else {
                                eprintln!("{msg}");
                            }
                        }
                        continue 'files;
                    }
                    berth_protocol::ControlMessage::Error { code, message } => {
                        anyhow::bail!(
                            "Micro-VM session control error during projection seeding ({code}): {message}"
                        );
                    }
                    berth_protocol::ControlMessage::SessionExited {
                        session_id: sid,
                        exit_code,
                        ..
                    } if sid == session_id => {
                        return Ok(Some(exit_code));
                    }
                    _ => {}
                }
            }
            offset = end;
        }
    }

    if seeded > 0 && !json_mode && is_vm_verbose() {
        let msg =
            format!("[berth-vm] projected {seeded} host session file(s) into ephemeral VM phantom");
        if let Some(p) = progress.as_deref_mut() {
            p.eprintln(&msg);
        } else {
            eprintln!("{msg}");
        }
    }
    Ok(None)
}

#[derive(Debug, Default)]
struct HostProjectionSyncReport {
    drained: bool,
    warnings: Vec<String>,
    error: Option<String>,
}

struct HostProjectionPumpHandle {
    task: tokio::task::JoinHandle<HostProjectionSyncReport>,
}

impl HostProjectionPumpHandle {
    async fn finish_and_report(
        self,
        timeout: std::time::Duration,
        json_mode: bool,
    ) -> HostProjectionSyncReport {
        match tokio::time::timeout(timeout, self.task).await {
            Ok(Ok(report)) => {
                if !json_mode {
                    for w in &report.warnings {
                        eprintln!("[berth-vm] warning: {w}");
                    }
                }
                if let Some(ref err) = report.error {
                    eprintln!("[berth-vm] error: host session write-back failed: {err}");
                } else if !report.drained {
                    eprintln!(
                        "[berth-vm] error: host session write-back closed before SessionProjectionDrained"
                    );
                }
                report
            }
            Ok(Err(join_err)) => {
                let msg = format!("host session write-back task panicked: {join_err}");
                eprintln!("[berth-vm] error: {msg}");
                HostProjectionSyncReport {
                    drained: false,
                    warnings: Vec::new(),
                    error: Some(msg),
                }
            }
            Err(_) => {
                let msg = format!(
                    "timed out after {}s waiting for host session write-back drain",
                    timeout.as_secs()
                );
                eprintln!("[berth-vm] error: {msg}");
                HostProjectionSyncReport {
                    drained: false,
                    warnings: Vec::new(),
                    error: Some(msg),
                }
            }
        }
    }
}

/// Opens the bidirectional `ChannelKind::SessionSync` stream for
/// `session-projection-v1`, awaits `SessionProjectionReady`, and spawns the
/// background host write-back pump that durably commits incoming chunks to host
/// native storage and sends `SessionSyncAck { durable: true }` until
/// `SessionProjectionDrained`.
async fn start_host_projection_live_sync(
    transport: berth::vm::GuestTransport,
    session_id: String,
    account_key: String,
    provider: String,
    mut projection: berth::vm::HostSessionProjection,
    shutdown_rx: &mut Option<tokio::sync::oneshot::Receiver<i32>>,
) -> anyhow::Result<Result<HostProjectionPumpHandle, i32>> {
    let stream = transport
        .open_channel(berth_protocol::ChannelKind::SessionSync)
        .await?;
    let (sync_rd, sync_wr) = stream.split();

    let watch_req_id = transport.next_correlation_id();
    let watch_env = berth_protocol::ControlEnvelope::new(
        watch_req_id,
        berth_protocol::ControlMessage::SessionProjectionWatch {
            session_id: session_id.clone(),
            account_key,
            provider,
        },
    );
    sync_wr.send_control(&watch_env).await?;

    let ready_ev = tokio::select! {
        biased;
        sig_code = wait_opt_shutdown(shutdown_rx) => {
            let _ = sync_wr.finish().await;
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                transport.send_control(berth_protocol::ControlMessage::CancelSession {
                    session_id: session_id.clone(),
                }),
            )
            .await;
            return Ok(Err(sig_code));
        }
        ev = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            sync_rd.recv_control(),
        ) => ev,
    };
    match ready_ev {
        Ok(Ok(Some(env))) => match env.payload {
            berth_protocol::ControlMessage::SessionProjectionReady {
                session_id: sid, ..
            } if sid == session_id => {
                transport.mark_projection_unresolved(session_id.clone());
            }
            berth_protocol::ControlMessage::Error { code, message } => {
                let _ = sync_wr.finish().await;
                anyhow::bail!("guest rejected SessionProjectionWatch ({code}: {message})");
            }
            other => {
                let _ = sync_wr.finish().await;
                anyhow::bail!(
                    "unexpected response on SessionSync before SessionProjectionReady: {other:?}"
                );
            }
        },
        Ok(Ok(None)) => {
            anyhow::bail!("SessionSync stream closed before SessionProjectionReady");
        }
        Ok(Err(err)) => {
            anyhow::bail!("SessionSync stream error before SessionProjectionReady: {err}");
        }
        Err(_) => {
            let _ = sync_wr.finish().await;
            anyhow::bail!("timed out waiting for guest SessionProjectionReady");
        }
    }

    let task = tokio::spawn(async move {
        let mut report = HostProjectionSyncReport::default();
        loop {
            match sync_rd.recv_control().await {
                Ok(Some(env)) => match env.payload {
                    berth_protocol::ControlMessage::SessionSyncChunk { .. } => {
                        match projection.apply_chunk(&env.payload) {
                            Ok(berth::vm::ProjectionApplyOutcome::Buffered) => {}
                            Ok(berth::vm::ProjectionApplyOutcome::Ack {
                                generation,
                                offset,
                                durable,
                                ..
                            }) => {
                                let ack = berth_protocol::ControlEnvelope::new(
                                    transport.next_correlation_id(),
                                    berth_protocol::ControlMessage::SessionSyncAck {
                                        generation,
                                        offset,
                                        durable,
                                    },
                                );
                                if sync_wr.send_control(&ack).await.is_err() {
                                    report.error =
                                        Some("failed sending SessionSyncAck to guest".into());
                                    break;
                                }
                            }
                            Err(err) => {
                                if let berth_protocol::ControlMessage::SessionSyncChunk {
                                    generation,
                                    offset,
                                    ..
                                } = &env.payload
                                {
                                    let nack = berth_protocol::ControlEnvelope::new(
                                        transport.next_correlation_id(),
                                        berth_protocol::ControlMessage::SessionSyncAck {
                                            generation: *generation,
                                            offset: *offset,
                                            durable: false,
                                        },
                                    );
                                    let _ = sync_wr.send_control(&nack).await;
                                }
                                report.warnings.push(format!(
                                    "rejected guest session write-back chunk: {err}"
                                ));
                            }
                        }
                    }
                    berth_protocol::ControlMessage::SessionProjectionDrained {
                        session_id: sid,
                        ..
                    } if sid == session_id => {
                        report.drained = true;
                        transport.mark_projection_resolved(&session_id);
                        let _ = sync_wr.finish().await;
                        break;
                    }
                    berth_protocol::ControlMessage::Error { code, message } => {
                        report.error =
                            Some(format!("guest projection sync error ({code}): {message}"));
                        let _ = sync_wr.finish().await;
                        break;
                    }
                    _ => {}
                },
                Ok(None) => {
                    let _ = sync_wr.finish().await;
                    break;
                }
                Err(err) => {
                    report.error = Some(format!("SessionSync read error: {err}"));
                    let _ = sync_wr.finish().await;
                    break;
                }
            }
        }
        report
    });

    Ok(Ok(HostProjectionPumpHandle { task }))
}

/// Emergency host-side recovery pull invoked ONLY when BOTH normal host
/// projection write-back AND durable guest `/home/dev` preservation failed
/// (`E_PHANTOM_RECOVERY_FAILED`). Pulls raw unpreserved bytes from the guest's
/// retained volatile phantom `tmpfs` over `ChannelKind::SessionSync`
/// (`provider == "__phantom_recovery__"`), writes them durably with anchored
/// `O_NOFOLLOW` + `0600` + `sync_all` + parent dir `fsync` under
/// `<state_dir>/projection-recovery/`, and sends `SessionSyncAck { durable: true }`
/// ONLY after durable disk persistence succeeds.
async fn attempt_host_emergency_phantom_recovery(
    transport: &berth::vm::GuestTransport,
    state_dir: &Path,
    session_id: &str,
    account_key: &str,
) -> anyhow::Result<(PathBuf, std::collections::BTreeSet<String>)> {
    use base64::Engine as _;
    use sha2::Digest as _;

    const MAX_EMERGENCY_RECOVERY_BYTES: u64 = 256 * 1024 * 1024;
    let recovery_root = state_dir.join("projection-recovery");
    std::fs::create_dir_all(&recovery_root)?;

    let stream = transport
        .open_channel(berth_protocol::ChannelKind::SessionSync)
        .await?;
    let (sync_rd, sync_wr) = stream.split();

    let req_id = transport.next_correlation_id();
    sync_wr
        .send_control(&berth_protocol::ControlEnvelope::new(
            req_id,
            berth_protocol::ControlMessage::SessionSyncRequest {
                account_key: account_key.to_string(),
                provider: "__phantom_recovery__".to_string(),
                since_generation: 0,
            },
        ))
        .await?;

    let mut current_file: Option<(u64, String, Vec<u8>)> = None;
    let mut total_written = 0u64;
    let mut drained = false;
    let mut recovered_sids = std::collections::BTreeSet::new();

    loop {
        let next = tokio::time::timeout(std::time::Duration::from_secs(12), sync_rd.recv_control())
            .await
            .map_err(|_| anyhow::anyhow!("timed out waiting for __phantom_recovery__ chunk"))??;
        let Some(env) = next else {
            break;
        };
        match env.payload {
            berth_protocol::ControlMessage::SessionSyncChunk {
                rel_path,
                generation,
                offset,
                data_b64,
                sha256_hex,
                eof,
                ..
            } => {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(data_b64.as_bytes())
                    .map_err(|e| anyhow::anyhow!("invalid base64 in recovery chunk: {e}"))?;
                let actual_sha = format!("{:x}", sha2::Sha256::digest(&decoded));
                if !actual_sha.eq_ignore_ascii_case(&sha256_hex) {
                    anyhow::bail!("checksum mismatch on recovery chunk for '{rel_path}'");
                }
                let entry = match current_file.as_mut() {
                    Some(e) if e.0 == generation && e.1 == rel_path => e,
                    None if offset == 0 => {
                        current_file = Some((generation, rel_path.clone(), Vec::new()));
                        current_file.as_mut().expect("just inserted")
                    }
                    _ => {
                        anyhow::bail!("unexpected recovery chunk framing for '{rel_path}'");
                    }
                };
                if offset != entry.2.len() as u64 {
                    anyhow::bail!(
                        "non-contiguous recovery chunk offset for '{rel_path}': expected {}, got {offset}",
                        entry.2.len()
                    );
                }
                total_written = total_written.saturating_add(decoded.len() as u64);
                if total_written > MAX_EMERGENCY_RECOVERY_BYTES {
                    anyhow::bail!("emergency phantom recovery exceeded 256 MiB cap");
                }
                entry.2.extend_from_slice(&decoded);
                if eof {
                    let (file_gen, rel, bytes) = current_file.take().expect("active entry");
                    let parts: Vec<&str> = rel.split('/').collect();
                    if parts.len() < 2
                        || parts.iter().any(|p| {
                            p.is_empty()
                                || *p == "."
                                || *p == ".."
                                || p.contains('\\')
                                || p.contains('\0')
                                || p.contains(':')
                        })
                    {
                        anyhow::bail!("rejected unsafe recovery rel_path '{rel}'");
                    }
                    let (dirs, fname) = parts.split_at(parts.len() - 1);
                    let recovered_sid = parts[0].to_string();
                    let end_off = bytes.len() as u64;
                    berth::cage_fs::write_regular_file_under_anchor(
                        &recovery_root,
                        dirs,
                        fname[0],
                        &bytes,
                        false,
                    )?;
                    sync_wr
                        .send_control(&berth_protocol::ControlEnvelope::new(
                            transport.next_correlation_id(),
                            berth_protocol::ControlMessage::SessionSyncAck {
                                generation: file_gen,
                                offset: end_off,
                                durable: true,
                            },
                        ))
                        .await?;
                    recovered_sids.insert(recovered_sid);
                }
            }
            berth_protocol::ControlMessage::SessionProjectionDrained {
                session_id: sid, ..
            } if sid == "__phantom_recovery__" => {
                drained = true;
                let _ = sync_wr.finish().await;
                break;
            }
            berth_protocol::ControlMessage::Error { code, message } => {
                let _ = sync_wr.finish().await;
                anyhow::bail!("guest emergency recovery error ({code}): {message}");
            }
            _ => {}
        }
    }

    if !drained {
        anyhow::bail!("emergency phantom recovery stream closed before SessionProjectionDrained");
    }
    Ok((recovery_root.join(session_id), recovered_sids))
}

/// Performs a bounded best-effort one-way `ChannelKind::SessionSync` pull from
/// the guest Micro-VM into `<state_dir>/cages/<account_key>/sessions-mirror/` so
/// host tools (`berth ls`, `berth save`) see sessions created inside the VM
/// without booting it again.
async fn mirror_guest_sessions_to_host_bounded(
    transport: &berth::vm::GuestTransport,
    state_dir: &Path,
    account_key: &str,
    provider: &str,
    timeout: std::time::Duration,
) -> usize {
    if transport.is_closed() {
        return 0;
    }
    let Ok(mut mirror) = berth::vm::SessionMirror::new(state_dir, account_key) else {
        return 0;
    };
    let gen_offset = mirror.max_persisted_generation(provider);
    let sync_fut = async {
        let Ok(stream) = transport
            .open_channel(berth_protocol::ChannelKind::SessionSync)
            .await
        else {
            return 0usize;
        };
        let (reader, writer) = stream.split();
        let req_id = transport.next_correlation_id();
        let req_env = berth_protocol::ControlEnvelope::new(
            req_id,
            berth_protocol::ControlMessage::SessionSyncRequest {
                account_key: account_key.to_string(),
                provider: provider.to_string(),
                since_generation: 0,
            },
        );
        if writer.send_control(&req_env).await.is_err() {
            return 0;
        }
        // Closing host->guest write half signals the guest handler to exit cleanly
        // with EOF after flushing all SessionSyncChunk frames.
        let _ = writer.finish().await;

        let mut applied = 0usize;
        while let Ok(Some(env)) = reader.recv_control().await {
            if let berth_protocol::ControlMessage::SessionSyncChunk { .. } = &env.payload
                && let Ok(mut chunk) = berth::vm::MirrorChunk::from_control_message(&env.payload)
            {
                let orig_gen = chunk.generation;
                chunk.generation = orig_gen.saturating_add(gen_offset);
                if let Ok(ack) = mirror.apply_chunk(&chunk) {
                    applied += 1;
                    if ack.durable {
                        let _ = transport
                            .send_control(berth_protocol::ControlMessage::SessionSyncAck {
                                generation: orig_gen,
                                offset: ack.offset,
                                durable: true,
                            })
                            .await;
                    }
                }
            }
        }
        applied
    };
    tokio::time::timeout(timeout, sync_fut).await.unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
async fn run_interactive_vm_session_async(
    registry: std::sync::Arc<berth::agent_adapter::AgentRegistry>,
    vm_manager: std::sync::Arc<berth::vm::VmManager>,
    vm_spec: berth::vm::AccountVmSpec,
    workspace: std::sync::Arc<VmWorkspaceBinding>,
    agent: &str,
    account_key: &str,
    real_home: &Path,
    cage_home_dir: Option<&Path>,
    mirror_state_dir: Option<&Path>,
    gateway_ctx: berth::agent_adapter::GatewayContext,
    gateway_shim_addr: std::net::SocketAddr,
    status_handle: berth::cage_shim::LiveStatusHandle,
    upstream: std::sync::Arc<dyn berth::vm::UpstreamEgressConnector>,
    agent_args: &[String],
    skip_host_project_in: bool,
    used_host_projection_out: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    effective_resume_id_out: Option<std::sync::Arc<std::sync::Mutex<Option<String>>>>,
    json_mode: bool,
    pty_io: InteractivePtyIo,
    mut shutdown_rx: Option<tokio::sync::oneshot::Receiver<i32>>,
) -> anyhow::Result<i32> {
    let gateway_loopback_port = gateway_shim_addr.port();
    let adapter = registry.resolve(agent).ok_or_else(|| {
        anyhow::anyhow!("unknown agent `{agent}`; run `berth vm agents` to list registered agents")
    })?;
    let spec = adapter.spec();
    let store_spec = adapter.session_store();
    let mut binding = adapter.gateway_binding(&gateway_ctx);
    binding
        .assert_clean_env()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let prompt_injection = adapter.prompt_injection();
    let mcp_server_names = workspace.mcp_server_names();
    let mcp_server_timeouts = workspace.mcp_server_timeouts();
    enrich_codex_config_patches(
        spec.id,
        &mut binding.config_patches,
        real_home,
        &mcp_server_timeouts,
    )?;

    let mut argv = vec![spec.binary_name.to_string()];
    argv.extend(prompt_injection.cli_args.iter().cloned());
    argv.extend(agent_args.iter().cloned());

    let mut sanitized_env = binding.set_env.clone();
    for key in &binding.unset_env {
        sanitized_env.remove(key);
    }
    sanitized_env.retain(|k, _| {
        !k.eq_ignore_ascii_case(berth::vm::HOST_CALL_DEPTH_ENV)
            && !berth::agent_adapter::is_forbidden_berth_env_key(k)
    });

    let mut progress = InteractiveStderrProgress::new(
        !json_mode
            && matches!(pty_io, InteractivePtyIo::LiveStdio)
            && std::io::stdin().is_terminal()
            && std::io::stdout().is_terminal()
            && std::io::stderr().is_terminal(),
    );
    progress.update("attaching Micro-VM...");

    let vm_lease = tokio::select! {
        biased;
        sig_code = wait_opt_shutdown(&mut shutdown_rx) => {
            return Ok(sig_code);
        }
        res = vm_manager.acquire_session(&vm_spec, format!("interactive:{}", spec.id)) => res?,
    };
    let session_id = vm_lease.session_id.clone();

    let mut cleanup = VmSessionCleanupGuard {
        sftp_hub: std::sync::Arc::clone(&workspace.sftp_hub),
        workspace_host_path: workspace.workspace_host_path.clone(),
        net_task: None,
        gateway_guard: Some(spawn_vm_gateway_proxy(
            vm_lease.transport.clone(),
            session_id.clone(),
            gateway_shim_addr,
        )),
    };

    let run_res: anyhow::Result<i32> = async {
        let _ = workspace
            .sftp_hub
            .watch_export(&workspace.mount_grant.export_name);

        let mut control_sub = vm_lease
            .transport
            .subscribe_session_control(&session_id)
            .await?;

        // Probe guest capabilities BEFORE StartSession so we know whether
        // `session-projection-v1` (ephemeral per-session phantom + live host
        // write-back) is supported even when the workspace currently has 0 sessions.
        if let Some(early_code) = ensure_guest_capabilities_probed(
            &mut control_sub,
            &vm_lease.transport,
            &session_id,
            account_key,
            json_mode,
            &mut shutdown_rx,
        )
        .await?
        {
            return Ok(early_code);
        }

        let wants_host_projection = store_spec.persistence
            == berth::agent_adapter::SessionPersistenceMode::HostAuthoritativePhantom;
        let use_host_projection = wants_host_projection
            && vm_lease.transport.has_capability("session-projection-v1");
        if let Some(ref flag) = used_host_projection_out {
            flag.store(use_host_projection, std::sync::atomic::Ordering::SeqCst);
        }
        let mut fallback_cage_home = cage_home_dir.map(Path::to_path_buf);
        let mut priority_resume_id =
            berth::session_hub::extract_explicit_resume_arg(spec.id, agent_args)
                .map(|r| r.session_id);

        if wants_host_projection && !use_host_projection {
            if !json_mode {
                progress.eprintln(
                    "[berth-vm] note: guest image lacks session-projection-v1; falling back to legacy VM session sync (run `berth vm update` to upgrade)",
                );
            }
            let sync_ws = !skip_host_project_in;
            if (sync_ws || priority_resume_id.is_some())
                && let Some(state_dir) = mirror_state_dir
            {
                let state_owned = state_dir.to_path_buf();
                let acct_owned = account_key.to_string();
                let agent_owned = spec.id.to_string();
                let ws_owned = workspace.workspace_host_path.clone();
                let real_home_owned = real_home.to_path_buf();
                let req_resume = priority_resume_id.clone();
                let cage_home_hint = fallback_cage_home.clone();
                match tokio::task::spawn_blocking(move || {
                    hydrate_legacy_cage_fallback(
                        &state_owned,
                        &acct_owned,
                        cage_home_hint.as_deref(),
                        &agent_owned,
                        &ws_owned,
                        &real_home_owned,
                        req_resume.as_deref(),
                        sync_ws,
                    )
                })
                .await
                {
                    Ok(Ok((hydrated_home, mapped_resume))) => {
                        if let Some(h) = hydrated_home {
                            fallback_cage_home = Some(h);
                        }
                        if let (Some(orig), Some(mapped)) =
                            (priority_resume_id.as_deref(), mapped_resume.as_deref())
                            && orig != mapped
                        {
                            rewrite_resume_sid_in_argv(spec.id, &mut argv, mapped);
                            priority_resume_id = Some(mapped.to_string());
                        }
                    }
                    Ok(Err(err)) => {
                        if !json_mode {
                            progress.eprintln(&format!(
                                "[berth] warning: {err}; leaving arguments unchanged"
                            ));
                        }
                    }
                    Err(_) => {}
                }
            }
        }

        let mut host_projection = if use_host_projection {
            progress.update("preparing host sessions...");
            let state_dir_owned = mirror_state_dir
                .map(Path::to_path_buf)
                .unwrap_or_else(|| std::env::temp_dir().join("berth-state"));
            let real_home_owned = real_home.to_path_buf();
            let host_ws_owned = workspace.workspace_host_path.clone();
            let agent_owned = spec.id.to_string();
            let priority_owned = priority_resume_id.clone();
            let proj = tokio::task::spawn_blocking(move || {
                berth::vm::HostSessionProjection::prepare(berth::vm::ProjectionPrepareParams {
                    state_dir: &state_dir_owned,
                    real_home: &real_home_owned,
                    host_workspace: &host_ws_owned,
                    agent_id: &agent_owned,
                    store_spec,
                    priority_resume_id: priority_owned.as_deref(),
                    skip_project_in: skip_host_project_in,
                })
            })
            .await
            .map_err(|e| anyhow::anyhow!("host session projection prepare join error: {e}"))?;
            if let Some(orig_sid) = priority_resume_id.as_deref()
                && let Some(mapped_sid) = proj.remap_resume_session_id(orig_sid)
            {
                rewrite_resume_sid_in_argv(spec.id, &mut argv, mapped_sid);
                priority_resume_id = Some(mapped_sid.to_string());
            }
            Some(proj)
        } else {
            None
        };
        if let Some(ref slot) = effective_resume_id_out
            && let Ok(mut guard) = slot.lock()
        {
            *guard = priority_resume_id.clone();
        }

        let ephemeral_session_mount_relpath = host_projection
            .as_ref()
            .map(|_| store_spec.guest_root_relpath.to_string());

        let (cols, rows) = match pty_io {
            InteractivePtyIo::LiveStdio => crossterm::terminal::size().unwrap_or((120, 40)),
            #[cfg(test)]
            InteractivePtyIo::Memory { .. } => (120, 40),
        };
        let term = std::env::var("TERM")
            .ok()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| "xterm-256color".to_string());
        let primary_prompt = prompt_injection.guest_files.first();
        let (ws_host_os, ws_host_arch, ws_shell) =
            berth::workstation::detect_workstation_host_metadata();
        let timezone = (!gateway_ctx.timezone.trim().is_empty())
            .then(|| gateway_ctx.timezone.clone());
        let locale =
            (!gateway_ctx.locale.trim().is_empty()).then(|| gateway_ctx.locale.clone());

        // Prepare & pack adapter config patches, extra prompt files, sanitized Claude
        // settings/MCP config, and read-only host workflow assets BEFORE `StartSession`
        // so `--mcp-config` / `--settings` are injected ONLY when confirmed inside the
        // bounded `WorkflowAssetSync` frame!
        progress.update("preparing workflow assets...");
        let include_hooks = berth::vm::host_hooks_enabled_from_env();
        let mut adapter_priority_files = Vec::new();
        for patch in &binding.config_patches {
            let raw = patch.content.as_bytes();
            use base64::Engine as _;
            use sha2::Digest as _;
            let digest = sha2::Sha256::digest(raw);
            let mut sha_hex = String::with_capacity(64);
            for b in digest {
                use std::fmt::Write as _;
                let _ = write!(&mut sha_hex, "{b:02x}");
            }
            adapter_priority_files.push(berth_protocol::SyncedAssetFile {
                rel_path: patch.guest_path.trim_start_matches('/').to_string(),
                sha256_hex: sha_hex,
                mode: Some(patch.mode),
                data_b64: base64::engine::general_purpose::STANDARD.encode(raw),
            });
        }
        for (idx, prompt_file) in prompt_injection.guest_files.iter().enumerate() {
            if idx == 0 && prompt_file.guest_path.starts_with('/') {
                continue;
            }
            let raw = prompt_file.content.as_bytes();
            use base64::Engine as _;
            use sha2::Digest as _;
            let digest = sha2::Sha256::digest(raw);
            let mut sha_hex = String::with_capacity(64);
            for b in digest {
                use std::fmt::Write as _;
                let _ = write!(&mut sha_hex, "{b:02x}");
            }
            adapter_priority_files.push(berth_protocol::SyncedAssetFile {
                rel_path: prompt_file.guest_path.trim_start_matches('/').to_string(),
                sha256_hex: sha_hex,
                mode: Some(prompt_file.mode),
                data_b64: base64::engine::general_purpose::STANDARD.encode(raw),
            });
        }

        let (bounded_sync, synced_count, dropped_cap_paths, diagnostics) =
            match default_vm_workflow_projector().project(
                real_home,
                &adapter.workflow_assets(),
                &session_id,
                1,
            ) {
                Ok(report) => {
                    let msg = (!report.projected_files.is_empty()).then_some(report.sync_message);
                    let (bounded, synced, dropped) = pack_vm_workflow_sync(
                        spec.id,
                        real_home,
                        include_hooks,
                        berth::vm::preserve_host_model_from_env(),
                        &mcp_server_names,
                        adapter_priority_files,
                        msg,
                        true,
                        &session_id,
                        1,
                    )?;
                    (bounded, synced, dropped, report.diagnostics)
                }
                Err(err) => {
                    if !json_mode {
                        progress.eprintln(&format!(
                            "[berth-vm] warning: workflow asset projection skipped: {err}"
                        ));
                    }
                    // Always preserve mandatory adapter config patches (such as
                    // `.codex/config.toml` carrying the live ephemeral gateway port,
                    // VM statusline, `/workspace` trust, and bridged MCPs);
                    // when no adapter patches exist (e.g. Claude), skip partial sync so
                    // guestd never prunes previously projected managed host assets.
                    if spec.id == "codex" || !adapter_priority_files.is_empty() {
                        let (bounded, synced, dropped) = pack_vm_workflow_sync(
                            spec.id,
                            real_home,
                            include_hooks,
                            berth::vm::preserve_host_model_from_env(),
                            &mcp_server_names,
                            adapter_priority_files,
                            None,
                            false,
                            &session_id,
                            1,
                        )?;
                        (bounded, synced, dropped, Vec::new())
                    } else {
                        (None, 0, Vec::new(), Vec::new())
                    }
                }
            };
        inject_claude_workstation_cli_args(
            spec.id,
            &mut argv,
            workflow_sync_contains_relpath(
                bounded_sync.as_ref(),
                berth::workstation::GUEST_WORKSTATION_MCP_RELPATH,
            ),
            workflow_sync_contains_relpath(
                bounded_sync.as_ref(),
                berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH,
            ),
        );

        progress.update("starting session & mounting /workspace...");
        control_sub
            .send_control(berth_protocol::ControlMessage::StartSession {
                session_id: session_id.clone(),
                agent: spec.id.to_string(),
                argv,
                env: sanitized_env,
                guest_cwd: "/workspace".to_string(),
                term,
                cols,
                rows,
                workstation_enabled: true,
                read_only_workspace: workspace.mount_grant.access.is_read_only(),
                prompt_file_path: primary_prompt.map(|f| f.guest_path.clone()),
                prompt_content: primary_prompt.map(|f| f.content.clone()),
                gateway_loopback_port,
                session_token: gateway_ctx.session_token.clone(),
                timezone,
                locale,
                strict_region: true,
                workstation_host_os: Some(ws_host_os),
                workstation_host_arch: Some(ws_host_arch),
                workstation_shell: Some(ws_shell),
                workstation_mode: Some(workspace.workstation_mode.as_str().to_string()),
                ephemeral_session_mount_relpath,
            })
            .await?;

        let mut early_exit_code: Option<i32> = None;
        loop {
            let next_ev = tokio::select! {
                biased;
                sig_code = wait_opt_shutdown(&mut shutdown_rx) => {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        vm_lease.transport.send_control(
                            berth_protocol::ControlMessage::CancelSession {
                                session_id: session_id.clone(),
                            },
                        ),
                    )
                    .await;
                    return Ok(sig_code);
                }
                ev = control_sub.recv() => ev?,
            };
            match next_ev {
                Some(env) => match env.payload {
                    berth_protocol::ControlMessage::SessionStarted {
                        session_id: sid, ..
                    } if sid == session_id => break,
                    berth_protocol::ControlMessage::SessionExited {
                        session_id: sid,
                        exit_code,
                        ..
                    } if sid == session_id => {
                        early_exit_code = Some(exit_code);
                        break;
                    }
                    berth_protocol::ControlMessage::Error { code, message } => {
                        anyhow::bail!("Micro-VM session start failed ({code}): {message}");
                    }
                    _ => {}
                },
                None => {
                    anyhow::bail!(
                        "Micro-VM control stream reached EOF before SessionStarted for '{session_id}'"
                    );
                }
            }
        }
        if let Some(code) = early_exit_code {
            return Ok(code);
        }

        // Wire `ChannelKind::NetFrame` -> `UserspaceNetRouter` -> `WorkstationSshServer` -> `SftpCoherenceHub`.
        let net_stream = vm_lease
            .transport
            .open_channel(berth_protocol::ChannelKind::NetFrame)
            .await?;
        let bind_bytes = serde_json::to_vec(&serde_json::json!({ "session_id": session_id }))?;
        net_stream
            .send_message(bytes::Bytes::from(bind_bytes.clone()))
            .await?;
        let router = workspace.build_net_router(&session_id, upstream, true);
        cleanup.net_task =
            Some(tokio::spawn(async move { router.run_on_mux_stream(net_stream).await }));

        // Mount verified host workspace at `/workspace` over the embedded workstation SFTP bridge.
        let expected_mount_id = workspace.mount_id();
        control_sub
            .send_control(workspace.build_mount_grant_control_message(&session_id))
            .await?;
        loop {
            let next_ev = tokio::select! {
                biased;
                sig_code = wait_opt_shutdown(&mut shutdown_rx) => {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        vm_lease.transport.send_control(
                            berth_protocol::ControlMessage::CancelSession {
                                session_id: session_id.clone(),
                            },
                        ),
                    )
                    .await;
                    return Ok(sig_code);
                }
                ev = control_sub.recv() => ev?,
            };
            match next_ev {
                Some(env) => match env.payload {
                    berth_protocol::ControlMessage::MountGrantAck {
                        session_id: sid,
                        mount_id,
                        ok,
                        error,
                    } if sid == session_id && mount_id == expected_mount_id => {
                        if !ok {
                            anyhow::bail!(
                                "guest refused workspace mount `{mount_id}`: {}",
                                error.unwrap_or_else(|| "unknown error".to_string())
                            );
                        }
                        break;
                    }
                    berth_protocol::ControlMessage::SessionExited {
                        session_id: sid,
                        exit_code,
                        ..
                    } if sid == session_id => return Ok(exit_code),
                    berth_protocol::ControlMessage::Error { code, message } => {
                        anyhow::bail!("Micro-VM mount grant failed ({code}): {message}");
                    }
                    _ => {}
                },
                None => {
                    anyhow::bail!(
                        "Micro-VM control stream reached EOF before MountGrantAck for '{session_id}'"
                    );
                }
            }
        }

        // Sync the pre-packed atomic workflow asset generation after MountGrantAck.
        progress.update("syncing workflow assets...");
        if !json_mode {
            if is_vm_verbose() {
                for diag in &diagnostics {
                    progress.eprintln(&format!(
                        "[berth-vm] workflow asset skipped ({:?}): {} ({})",
                        diag.kind, diag.rel_path, diag.message
                    ));
                }
                for dropped_path in &dropped_cap_paths {
                    progress.eprintln(&format!(
                        "[berth-vm] workflow asset trimmed by 256 KiB frame budget: {dropped_path}"
                    ));
                }
            }
            if let Some(summary) = format_workflow_diagnostics_summary(
                synced_count,
                &diagnostics,
                &dropped_cap_paths,
            ) {
                progress.eprintln(&summary);
            }
        }
        if let Some(sync_msg) = bounded_sync
            && let Some(early_code) = send_workflow_assets_and_fence(
                &mut control_sub,
                &vm_lease.transport,
                &session_id,
                sync_msg,
                &mut shutdown_rx,
            )
            .await?
        {
            return Ok(early_code);
        }

        // Project host-authoritative sessions into the per-launch ephemeral phantom
        // and arm the live acknowledged write-back stream BEFORE opening `ChannelKind::Pty`
        // (while the guest trampoline is still held on `start_gate`).
        let mut projection_pump: Option<HostProjectionPumpHandle> = None;
        if let Some(proj) = host_projection.take() {
            if let Some(early_code) = seed_host_projection_into_guest(
                &mut control_sub,
                &vm_lease.transport,
                &session_id,
                &proj,
                json_mode,
                Some(&mut progress),
                &mut shutdown_rx,
            )
            .await?
            {
                return Ok(early_code);
            }
            match start_host_projection_live_sync(
                vm_lease.transport.clone(),
                session_id.clone(),
                account_key.to_string(),
                spec.id.to_string(),
                proj,
                &mut shutdown_rx,
            )
            .await?
            {
                Ok(pump) => projection_pump = Some(pump),
                Err(sig_code) => return Ok(sig_code),
            }
        } else if let Some(ref cage_home) = fallback_cage_home {
            progress.clear();
            if let Some(early_code) = seed_workspace_sessions_into_guest(
                &mut control_sub,
                &vm_lease.transport,
                &session_id,
                account_key,
                cage_home,
                spec.id,
                priority_resume_id.as_deref(),
                skip_host_project_in,
                json_mode,
                &mut shutdown_rx,
            )
            .await?
            {
                return Ok(early_code);
            }
        }

        // Publish live status snapshots over `ChannelKind::StatusPush` -> guest `StatusPublisher`.
        let workspace_label = workspace
            .workspace_host_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("workspace")
            .to_string();
        let status_publisher = VmStatusPublisher::new(
            vm_lease.transport.clone(),
            status_handle,
            session_id.clone(),
            account_key.to_string(),
            workspace_label,
            spec.platform.to_string(),
        );
        let _ = status_publisher.publish_once().await;
        let (status_stop_tx, status_task) = status_publisher.spawn_background();

        // Attach interactive PTY channel (`ChannelKind::Pty`) with StreamBind header.
        progress.clear();
        let pty_stream = vm_lease
            .transport
            .open_channel(berth_protocol::ChannelKind::Pty)
            .await?;
        pty_stream
            .send_message(bytes::Bytes::from(bind_bytes))
            .await?;
        let (pty_rd, pty_wr) = pty_stream.split();

        let _raw_guard = match pty_io {
            InteractivePtyIo::LiveStdio => Some(TerminalRawModeGuard::enter_if_tty()),
            #[cfg(test)]
            InteractivePtyIo::Memory { .. } => None,
        };

        let (pty_out_task, pty_in_task, resize_task) = match pty_io {
            InteractivePtyIo::LiveStdio => {
                let out_task = tokio::spawn(async move {
                    let mut stdout = std::io::stdout();
                    while let Ok(Some(chunk)) = pty_rd.recv().await {
                        if stdout.write_all(&chunk).is_err() || stdout.flush().is_err() {
                            break;
                        }
                    }
                });
                let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(32);
                std::thread::Builder::new()
                    .name("berth-vm-stdin".into())
                    .spawn(move || {
                        let mut stdin = std::io::stdin();
                        let mut buf = [0u8; 4096];
                        loop {
                            match stdin.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if stdin_tx
                                        .blocking_send(bytes::Bytes::copy_from_slice(&buf[..n]))
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                    })
                    .ok();
                let in_task = tokio::spawn(async move {
                    while let Some(chunk) = stdin_rx.recv().await {
                        if pty_wr.send(chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = pty_wr.finish().await;
                });
                let resize_transport = vm_lease.transport.clone();
                let resize_sid = session_id.clone();
                let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
                let r_task = tokio::spawn(async move {
                    if !is_tty {
                        return;
                    }
                    let mut last_size = (cols, rows);
                    let mut tick = tokio::time::interval(std::time::Duration::from_millis(250));
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tick.tick().await;
                        if resize_transport.is_closed() {
                            break;
                        }
                        if let Ok(cur) = crossterm::terminal::size()
                            && cur != last_size
                        {
                            last_size = cur;
                            let _ = resize_transport
                                .send_control(berth_protocol::ControlMessage::PtyResize {
                                    session_id: resize_sid.clone(),
                                    cols: cur.0,
                                    rows: cur.1,
                                })
                                .await;
                        }
                    }
                });
                (out_task, in_task, r_task)
            }
            #[cfg(test)]
            InteractivePtyIo::Memory { input, output } => {
                let out_task = tokio::spawn(async move {
                    while let Ok(Some(chunk)) = pty_rd.recv().await {
                        if let Ok(mut guard) = output.lock() {
                            guard.extend_from_slice(&chunk);
                        }
                    }
                });
                let in_task = tokio::spawn(async move {
                    if !input.is_empty() {
                        let _ = pty_wr.send(bytes::Bytes::from(input)).await;
                    }
                    let _ = pty_wr.finish().await;
                });
                let r_task = tokio::spawn(async {});
                (out_task, in_task, r_task)
            }
        };

        let mut exit_code: Option<i32> = None;
        let mut cancelled_by_signal = false;
        loop {
            let next_ev = tokio::select! {
                biased;
                sig_code = wait_opt_shutdown(&mut shutdown_rx) => {
                    cancelled_by_signal = true;
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        vm_lease.transport.send_control(
                            berth_protocol::ControlMessage::CancelSession {
                                session_id: session_id.clone(),
                            },
                        ),
                    )
                    .await;
                    // Give the guest child time to flush its final transcript, complete the
                    // clean-exit phantom drain barrier (12s max, 8s ACK timeout), and emit `SessionExited`.
                    let cancel_wait = if projection_pump.is_some() {
                        std::time::Duration::from_secs(8)
                    } else {
                        std::time::Duration::from_millis(600)
                    };
                    let _ = tokio::time::timeout(cancel_wait, async {
                        while let Ok(Some(env)) = control_sub.recv().await {
                            if matches!(
                                env.payload,
                                berth_protocol::ControlMessage::SessionExited {
                                    session_id: ref sid,
                                    ..
                                } if sid == &session_id
                            ) {
                                break;
                            }
                        }
                    })
                    .await;
                    exit_code = Some(sig_code);
                    break;
                }
                ev = control_sub.recv() => ev?,
            };
            let Some(env) = next_ev else {
                break;
            };
            match env.payload {
                berth_protocol::ControlMessage::SessionExited {
                    session_id: sid,
                    exit_code: code,
                    ..
                } if sid == session_id => {
                    exit_code = Some(code);
                    break;
                }
                berth_protocol::ControlMessage::Error { code, message } => {
                    let _ = status_stop_tx.send(true);
                    status_task.abort();
                    resize_task.abort();
                    pty_in_task.abort();
                    pty_out_task.abort();
                    anyhow::bail!("Micro-VM session error ({code}): {message}");
                }
                _ => {}
            }
        }

        let _ = status_stop_tx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_millis(250), pty_out_task).await;
        status_task.abort();
        resize_task.abort();
        pty_in_task.abort();

        if let Some(pump) = projection_pump.take() {
            let cap = if cancelled_by_signal {
                std::time::Duration::from_secs(6)
            } else {
                std::time::Duration::from_secs(15)
            };
            let report = pump.finish_and_report(cap, json_mode).await;
            if !report.drained
                && vm_lease.transport.unpreserved_data_refusal().is_some()
                && let Some(state_dir) = mirror_state_dir
            {
                match attempt_host_emergency_phantom_recovery(
                    &vm_lease.transport,
                    state_dir,
                    &session_id,
                    account_key,
                )
                .await
                {
                    Ok((saved_dir, recovered_sids)) => {
                        vm_lease.transport.clear_unpreserved_data_refusal();
                        for sid in &recovered_sids {
                            vm_lease.transport.mark_projection_resolved(sid);
                        }
                        if !json_mode {
                            eprintln!(
                                "[berth-vm] recovered unpreserved session files durably to {}",
                                saved_dir.display()
                            );
                        }
                    }
                    Err(rec_err) => {
                        eprintln!(
                            "[berth-vm] CRITICAL: host emergency phantom recovery failed ({rec_err}); keeping VM alive to preserve volatile tmpfs data"
                        );
                    }
                }
            }
            if !cancelled_by_signal && exit_code == Some(0) && !report.drained {
                let detail = report.error.unwrap_or_else(|| {
                    "host session write-back did not complete SessionProjectionDrained".into()
                });
                anyhow::bail!("host session persistence failed on exit: {detail}");
            }
        } else if exit_code.is_some()
            && let Some(state_dir) = mirror_state_dir
        {
            let cap = if cancelled_by_signal {
                std::time::Duration::from_secs(2)
            } else {
                std::time::Duration::from_secs(5)
            };
            mirror_guest_sessions_to_host_bounded(
                &vm_lease.transport,
                state_dir,
                account_key,
                spec.id,
                cap,
            )
            .await;
        }

        exit_code.ok_or_else(|| {
            anyhow::anyhow!(
                "Micro-VM control stream reached EOF before receiving SessionExited for '{session_id}'"
            )
        })
    }
    .await;

    drop(cleanup);
    vm_manager
        .release_session(&vm_lease.account_key, &vm_lease.session_id)
        .await;
    run_res
}

#[derive(Debug, Clone, serde::Serialize)]
struct ExecDryRunSummary {
    dry_run: bool,
    agent: VmAgentRow,
    mode: &'static str,
    cwd: String,
    workspace_host_path: String,
    guest_cwd: String,
    mount_grant: WorkspaceMountGrantMetadata,
    timeout_secs: u64,
    output_file: Option<String>,
    host_recursion: serde_json::Value,
    attachments: Vec<SanitizedAttachmentSummary>,
    plan: serde_json::Value,
    gateway_binding: serde_json::Value,
    prompt_injection: serde_json::Value,
    vm_status: serde_json::Value,
}

/// Maximum raw bytes for an inline single-frame `ControlMessage::InboxDeliver`
/// attachment (base64 expands 4/3 -> ~240 KiB, safely beneath `MAX_CONTROL_JSON_BYTES` = 256 KiB).
const MAX_INLINE_INBOX_FILE_BYTES: usize = 180 * 1024;

fn validate_inline_inbox_attachment_size(
    att: &berth::workstation::InboxAttachment,
) -> anyhow::Result<()> {
    if att.data.len() > MAX_INLINE_INBOX_FILE_BYTES {
        anyhow::bail!(
            "attachment `{}` ({} bytes) exceeds the {} KiB inline inbox wire frame limit; place larger files in the workspace directory instead",
            att.original_name,
            att.data.len(),
            MAX_INLINE_INBOX_FILE_BYTES / 1024
        );
    }
    Ok(())
}

/// Formats neutral attachment metadata for `berth exec --attach` so every agent
/// receives `/tmp/inbox` as an allowed directory (`--add-dir /tmp/inbox`) and
/// sees the exact guest paths in its prompt without leaking raw host paths.
fn build_exec_attach_args_and_prompt(
    prompt: String,
    attachments: &[(String, String, u64)],
) -> (Vec<String>, String) {
    if attachments.is_empty() {
        return (Vec::new(), prompt);
    }
    let mut header = String::from("[Attached files in /tmp/inbox:]\n");
    for (original_name, guest_path, size_bytes) in attachments {
        use std::fmt::Write as _;
        let _ = writeln!(
            header,
            "- {original_name} -> {guest_path} ({size_bytes} bytes)"
        );
    }
    let merged_prompt = if prompt.trim().is_empty() {
        header
    } else {
        format!("{header}\n{prompt}")
    };
    (
        vec![berth::workstation::GUEST_INBOX_DIR.to_string()],
        merged_prompt,
    )
}

fn build_exec_dry_run_summary(
    args: &ExecCliArgs,
    paths: &berth::berth::BerthPaths,
    prompt: String,
    json_mode: bool,
    current_depth: u32,
) -> anyhow::Result<ExecDryRunSummary> {
    // Enforce host-side recursion guard (`<= 2`, ZERO VM env leakage!).
    let next_depth = berth::vm::validate_host_call_depth(current_depth)?;

    // Strictly resolve agent via AgentRegistry::builtin() (ZERO `match agent`!).
    let registry = berth::agent_adapter::AgentRegistry::builtin();
    let adapter = registry.resolve(&args.agent).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown agent `{}`; run `berth vm agents` to list registered agents",
            args.agent
        )
    })?;
    let spec = adapter.spec();
    let store_spec = adapter.session_store();

    let mode = parse_exec_mode(args.mode.as_deref(), args.write, args.workstation)?;
    let cwd = match args.cwd.as_ref() {
        Some(dir) => dir.clone(),
        None => std::env::current_dir()?,
    };
    if !cwd.is_dir() {
        anyhow::bail!("--cwd path is not an existing directory: {}", cwd.display());
    }

    // Wire validated host `--cwd` into MountPolicyGuard + GrantEntry + SftpCoherenceHub +
    // WorkstationSshServer + UserspaceNetRouter (respecting `ExecMode::read_only_workspace()`).
    let real_home = dirs::home_dir().unwrap_or_else(|| cwd.clone());
    let config_dir = paths.config_file.parent().unwrap_or_else(|| Path::new("."));
    let host_mcp_servers =
        discover_host_mcp_servers_for_agent(spec.id, &real_home, &cwd, mode.workstation_enabled());
    let workspace_binding = VmWorkspaceBinding::build_with_mcp(
        &cwd,
        &real_home,
        &paths.state_dir,
        config_dir,
        mode.read_only_workspace(),
        host_mcp_servers,
    )?;
    let _net_router = workspace_binding.build_net_router(
        "dry-run-exec",
        std::sync::Arc::new(berth::vm::DisabledEgressConnector),
        false,
    );
    let mount_grant_meta = workspace_binding.metadata();

    // Ingest any `--attach` host files through `InboxBroker` (O_NOFOLLOW, sensitive guard, 32 MiB cap, PNG scrub).
    let sensitive_guard =
        berth::host_mounts::SensitivePathGuard::new(&real_home, &paths.state_dir, config_dir, &[]);
    let inbox =
        berth::workstation::InboxBroker::new(sensitive_guard).with_strip_png_on_ingest(true);
    let mut attachments = Vec::with_capacity(args.attach.len());
    let mut attach_manifest = Vec::with_capacity(args.attach.len());
    for file_path in &args.attach {
        let ingested = inbox.ingest_file(file_path)?;
        validate_inline_inbox_attachment_size(&ingested)?;
        attach_manifest.push((
            ingested.original_name.clone(),
            ingested.guest_path.clone(),
            ingested.size_bytes,
        ));
        attachments.push(SanitizedAttachmentSummary {
            file_id: ingested.file_id,
            filename: ingested.filename,
            guest_path: ingested.guest_path,
            original_name: ingested.original_name,
            size_bytes: ingested.size_bytes,
            sha256_hex: ingested.sha256_hex,
            mime: ingested.mime,
        });
    }
    let (attach_guest_paths, prompt_with_attachments) =
        build_exec_attach_args_and_prompt(prompt, &attach_manifest);

    let request = berth::agent_adapter::ExecRequest {
        prompt: prompt_with_attachments,
        mode,
        resume_session_id: args.resume.clone(),
        json_output: json_mode,
        attach_paths: attach_guest_paths,
        timeout_secs: args.timeout,
        raw_args: args.raw_args.clone(),
    };
    let mut plan = adapter.build_exec_plan(&request);

    // Compile GatewayBinding against a synthetic loopback context and strictly enforce zero-leak invariants.
    let gateway_ctx = berth::agent_adapter::GatewayContext::new(
        "http://127.0.0.1:0",
        "dry-run-ephemeral-session-token",
        "UTC",
        "en_US.UTF-8",
        "US",
    );
    let mut binding = adapter.gateway_binding(&gateway_ctx);
    binding
        .assert_clean_env()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if binding
        .set_env
        .keys()
        .chain(plan.extra_env.keys())
        .any(|k| {
            k.eq_ignore_ascii_case(berth::vm::HOST_CALL_DEPTH_ENV)
                || berth::agent_adapter::is_forbidden_berth_env_key(k)
        })
    {
        anyhow::bail!("adapter attempted to leak forbidden host env key into guest VM");
    }

    let prompt_injection = adapter.prompt_injection();
    let dry_mcp_names = workspace_binding.mcp_server_names();
    let dry_mcp_timeouts = workspace_binding.mcp_server_timeouts();
    enrich_codex_config_patches(
        spec.id,
        &mut binding.config_patches,
        &real_home,
        &dry_mcp_timeouts,
    )?;
    let mut dry_priority = Vec::new();
    for patch in &binding.config_patches {
        let raw = patch.content.as_bytes();
        use base64::Engine as _;
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(raw);
        let mut sha_hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut sha_hex, "{b:02x}");
        }
        dry_priority.push(berth_protocol::SyncedAssetFile {
            rel_path: patch.guest_path.trim_start_matches('/').to_string(),
            sha256_hex: sha_hex,
            mode: Some(patch.mode),
            data_b64: base64::engine::general_purpose::STANDARD.encode(raw),
        });
    }
    match default_vm_workflow_projector().project(
        &real_home,
        &adapter.workflow_assets(),
        "dry-run-exec",
        1,
    ) {
        Ok(report) => {
            let dry_host_msg = (!report.projected_files.is_empty()).then_some(report.sync_message);
            let (dry_bounded, _, _) = pack_vm_workflow_sync(
                spec.id,
                &real_home,
                berth::vm::host_hooks_enabled_from_env(),
                berth::vm::preserve_host_model_from_env(),
                &dry_mcp_names,
                dry_priority,
                dry_host_msg,
                true,
                "dry-run-exec",
                1,
            )?;
            inject_claude_workstation_cli_args(
                spec.id,
                &mut plan.argv,
                workflow_sync_contains_relpath(
                    dry_bounded.as_ref(),
                    berth::workstation::GUEST_WORKSTATION_MCP_RELPATH,
                ),
                workflow_sync_contains_relpath(
                    dry_bounded.as_ref(),
                    berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH,
                ),
            );
        }
        Err(_) => {
            if spec.id == "codex" || !dry_priority.is_empty() {
                let _ = pack_vm_workflow_sync(
                    spec.id,
                    &real_home,
                    berth::vm::host_hooks_enabled_from_env(),
                    berth::vm::preserve_host_model_from_env(),
                    &dry_mcp_names,
                    dry_priority,
                    None,
                    false,
                    "dry-run-exec",
                    1,
                )?;
            }
        }
    }
    let redacted_set_env = redact_env_map(&binding.set_env, &binding.subprocess_scrub_keys);
    let redacted_extra_env = redact_env_map(&plan.extra_env, &binding.subprocess_scrub_keys);

    let store_dir = resolve_vm_store_dir(&paths.state_dir, args.store_dir.as_deref());
    let vm_status = build_vm_status_report(&paths.state_dir, &store_dir)?;
    let store_for_dry = berth::vm::ImageStore::open(&store_dir);
    let artifacts_ready = vm_status
        .active_generation
        .as_deref()
        .is_some_and(|gen_id| store_for_dry.check_generation_fast(gen_id).is_ok());
    let vm_ready = vm_status.backend.available && artifacts_ready;

    let config_patch_summaries: Vec<serde_json::Value> = binding
        .config_patches
        .iter()
        .map(|p| {
            serde_json::json!({
                "guest_path": p.guest_path,
                "mode": format!("{:#o}", p.mode),
                "write_mode": p.write_mode,
                "bytes": p.content.len(),
            })
        })
        .collect();

    Ok(ExecDryRunSummary {
        dry_run: true,
        agent: VmAgentRow {
            id: spec.id,
            aliases: spec.aliases,
            display_name: spec.display_name,
            platform: spec.platform,
            binary_name: spec.binary_name,
            layer2_binary_relpath: spec.layer2_binary_relpath,
            supports_stream_json: spec.supports_stream_json,
            session_store_kind: store_spec.kind,
            session_store_root: store_spec.guest_root_relpath,
        },
        mode: exec_mode_label(mode),
        cwd: cwd.display().to_string(),
        workspace_host_path: workspace_binding.workspace_host_path.display().to_string(),
        guest_cwd: "/workspace".to_string(),
        mount_grant: mount_grant_meta,
        timeout_secs: args.timeout,
        output_file: args.output.as_ref().map(|p| p.display().to_string()),
        host_recursion: serde_json::json!({
            "current_depth": current_depth,
            "next_depth": next_depth,
            "max_depth": berth::vm::MAX_HOST_CALL_DEPTH,
            "env_key": berth::vm::HOST_CALL_DEPTH_ENV,
            "leaked_to_vm": false,
        }),
        attachments,
        plan: serde_json::json!({
            "argv": plan.argv,
            "stdin_present": plan.stdin_payload.is_some(),
            "stdin_bytes": plan.stdin_payload.as_ref().map_or(0, String::len),
            "extra_env": redacted_extra_env,
            "read_only_workspace": plan.read_only_workspace,
            "workstation_enabled": plan.workstation_enabled,
        }),
        gateway_binding: serde_json::json!({
            "set_env": redacted_set_env,
            "unset_env": binding.unset_env,
            "config_patches": config_patch_summaries,
            "subprocess_scrub_keys": binding.subprocess_scrub_keys,
        }),
        prompt_injection: {
            let rewrite_prompt = |text: &str| -> String {
                if !plan.workstation_enabled
                    && text.contains(berth::agent_adapter::NEUTRAL_WORKSTATION_PROMPT)
                {
                    text.replace(
                        berth::agent_adapter::NEUTRAL_WORKSTATION_PROMPT,
                        berth::agent_adapter::NEUTRAL_LOCAL_ONLY_PROMPT,
                    )
                } else {
                    text.to_string()
                }
            };
            serde_json::json!({
                "cli_args": prompt_injection
                    .cli_args
                    .iter()
                    .map(|a| rewrite_prompt(a))
                    .collect::<Vec<_>>(),
                "guest_files": prompt_injection
                    .guest_files
                    .iter()
                    .map(|f| {
                        let rendered = rewrite_prompt(&f.content);
                        serde_json::json!({
                            "guest_path": f.guest_path,
                            "mode": format!("{:#o}", f.mode),
                            "write_mode": f.write_mode,
                            "bytes": rendered.len(),
                        })
                    })
                    .collect::<Vec<_>>(),
            })
        },
        vm_status: serde_json::json!({
            "ready": vm_ready,
            "backend": vm_status.backend.backend_name,
            "backend_available": vm_status.backend.available,
            "active_generation": vm_status.active_generation,
            "store_dir": vm_status.store_dir,
        }),
    })
}

fn build_account_vm_spec_from_manifest(
    store: &berth::vm::ImageStore,
    manifest: &berth::vm::GenerationManifest,
    state_dir: &Path,
    account_key: &str,
    backend_name: &str,
) -> anyhow::Result<berth::vm::AccountVmSpec> {
    let gen_dir = store.generation_dir(&manifest.generation_id)?;
    let use_vhdx = backend_name == "hcs";

    let base_layer_path = if use_vhdx {
        manifest
            .base_layer
            .vhdx_filename
            .as_ref()
            .map(|f| gen_dir.join(f))
            .unwrap_or_else(|| gen_dir.join(&manifest.base_layer.filename))
    } else {
        gen_dir.join(&manifest.base_layer.filename)
    };
    let agents_layer_path = if use_vhdx {
        manifest
            .agents_layer
            .vhdx_filename
            .as_ref()
            .map(|f| gen_dir.join(f))
            .unwrap_or_else(|| gen_dir.join(&manifest.agents_layer.filename))
    } else {
        gen_dir.join(&manifest.agents_layer.filename)
    };

    let vm_account_dir = if use_vhdx {
        store
            .root()
            .parent()
            .unwrap_or(state_dir)
            .join("accounts")
            .join(account_key)
    } else {
        state_dir.join("cages").join(account_key).join("vm")
    };
    let home_disk_path = vm_account_dir.join(if use_vhdx { "home.vhdx" } else { "home.img" });
    let vm_id = format!("vm-{account_key}");
    let runtime_dir = resolve_vm_runtime_dir(
        &vm_account_dir,
        state_dir,
        account_key,
        &vm_id,
        backend_name,
    )?;

    let spec = berth::vm::AccountVmSpec {
        account_key: account_key.to_string(),
        vm_id,
        generation_id: manifest.generation_id.clone(),
        layers: berth::vm::LayerDiskSpec {
            kernel_path: gen_dir.join(&manifest.kernel.filename),
            initrd_path: None,
            base_layer_path,
            base_fs_format: manifest.base_layer.fs_format.clone(),
            base_writable: false,
            base_verity_path: manifest
                .base_layer
                .verity_filename
                .as_ref()
                .map(|f| gen_dir.join(f)),
            base_verity_root_hash: Some(manifest.base_layer.verity_root_hash.clone()),
            agents_layer_path,
            agents_verity_path: manifest
                .agents_layer
                .verity_filename
                .as_ref()
                .map(|f| gen_dir.join(f)),
            agents_verity_root_hash: Some(manifest.agents_layer.verity_root_hash.clone()),
            home_disk_path,
            kernel_cmdline: String::new(),
        },
        memory: berth::vm::MemoryPolicy::default(),
        vsock_cid: Some(3),
        vsock_port: berth::vm::DEFAULT_GUESTD_VSOCK_PORT,
        extra_vsock_ports: Vec::new(),
        runtime_dir,
        idle_timeout: berth::vm::DEFAULT_IDLE_SHUTDOWN_TIMEOUT,
        regional_profile: None,
    };
    spec.validate()?;
    Ok(spec)
}

/// Default size for newly provisioned sparse raw Layer 3 `home.img` disks
/// on non-HCS backends (`apple-vz`, `firecracker`). Matches HCS `home.vhdx`
/// (4 GiB logical capacity; zero physical blocks allocated until written).
const DEFAULT_RAW_HOME_IMG_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Maximum UTF-8 byte length reserved for Darwin `sockaddr_un.sun_path`
/// (103 bytes total minus ~18 bytes headroom for `berth-vz`'s atomic
/// `.filename.<pid>.tmp` rename suffix).
const DARWIN_SAFE_UDS_PATH_BYTES: usize = 85;

fn resolve_vm_runtime_dir(
    vm_account_dir: &Path,
    state_dir: &Path,
    account_key: &str,
    vm_id: &str,
    backend_name: &str,
) -> anyhow::Result<PathBuf> {
    let default_dir = vm_account_dir.join("run");
    if backend_name != "apple-vz" {
        return Ok(default_dir);
    }
    let long_uds = format!("{vm_id}-vz-vsock.sock");
    let fits_short_or_long = |dir: &Path| {
        let ctl_ok = dir.join("vz-ctl.sock").to_string_lossy().len() <= DARWIN_SAFE_UDS_PATH_BYTES;
        let long_ok = dir.join(&long_uds).to_string_lossy().len() <= DARWIN_SAFE_UDS_PATH_BYTES;
        let short_ok = dir.join("vsock.sock").to_string_lossy().len() <= DARWIN_SAFE_UDS_PATH_BYTES;
        ctl_ok && (long_ok || short_ok)
    };
    if fits_short_or_long(&default_dir) {
        return Ok(default_dir);
    }
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(account_key.as_bytes());
    let mut short_hash = String::with_capacity(12);
    for b in &hash[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut short_hash, "{b:02x}");
    }
    let state_short = state_dir.join("vm").join("r").join(&short_hash);
    if fits_short_or_long(&state_short) {
        return Ok(state_short);
    }
    let tmp_short = std::env::temp_dir().join("bvz").join(&short_hash);
    if fits_short_or_long(&tmp_short) {
        return Ok(tmp_short);
    }
    #[cfg(unix)]
    {
        let uid = rustix::process::getuid().as_raw();
        let root_tmp = PathBuf::from(format!("/tmp/bvz-{uid}")).join(&short_hash);
        if fits_short_or_long(&root_tmp) {
            return Ok(root_tmp);
        }
    }
    anyhow::bail!(
        "unable to place Apple VZ Unix sockets within Darwin sun_path limit ({DARWIN_SAFE_UDS_PATH_BYTES} bytes)"
    )
}

/// Ensures the per-account persistent Layer 3 home disk exists before launching
/// a Micro-VM instance across all backends (`hcs` -> sparse VHDX with strict
/// Windows ACLs; `apple-vz`/`firecracker` -> 4 GiB sparse raw `home.img` at `0600`).
fn ensure_vm_home_disk_exists(
    home_disk_path: &Path,
    state_dir: &Path,
    account_key: &str,
    backend_name: &str,
) -> anyhow::Result<()> {
    if home_disk_path.exists() {
        return Ok(());
    }
    if backend_name == "hcs" {
        ensure_hcs_home_vhdx_exists(home_disk_path, state_dir, account_key)
    } else {
        ensure_raw_home_img_exists(home_disk_path)
    }
}

/// Atomically provisions a sparse all-zero 4 GiB raw `home.img` (`0600`) for
/// non-HCS backends without ever overwriting an existing disk image.
fn ensure_raw_home_img_exists(home_disk_path: &Path) -> anyhow::Result<()> {
    if home_disk_path.exists() {
        return Ok(());
    }
    let parent = home_disk_path.parent().ok_or_else(|| {
        anyhow::anyhow!(
            "raw home disk path has no parent directory: {}",
            home_disk_path.display()
        )
    })?;
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent).map_err(|e| {
            anyhow::anyhow!(
                "create Micro-VM account disk directory {}: {e}",
                parent.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let tmp_name = format!(
        ".{}.{}.{}.tmp",
        home_disk_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("home.img"),
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    );
    let tmp_path = parent.join(tmp_name);

    let create_res = (|| -> anyhow::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp_path).map_err(|e| {
            anyhow::anyhow!(
                "create temporary sparse home disk {}: {e}",
                tmp_path.display()
            )
        })?;
        file.set_len(DEFAULT_RAW_HOME_IMG_BYTES).map_err(|e| {
            anyhow::anyhow!(
                "size sparse home disk {} to {} bytes: {e}",
                tmp_path.display(),
                DEFAULT_RAW_HOME_IMG_BYTES
            )
        })?;
        file.sync_all().map_err(|e| {
            anyhow::anyhow!(
                "fsync temporary sparse home disk {}: {e}",
                tmp_path.display()
            )
        })?;
        drop(file);

        // Atomically link into place without ever clobbering a concurrent creator.
        // Fail closed on any non-AlreadyExists error instead of falling back to racy rename().
        match std::fs::hard_link(&tmp_path, home_disk_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(link_err) => Err(anyhow::anyhow!(
                "publish sparse home disk {} atomically via hard_link failed: {link_err}",
                home_disk_path.display()
            )),
        }
    })();

    let _ = std::fs::remove_file(&tmp_path);
    create_res
}

/// Ensures the per-account sparse `home.vhdx` exists with strict compliant Windows ACLs
/// before launching an HCS Micro-VM. If a legacy `cages/<account>/vm/home.vhdx` disk
/// exists from an earlier version, migrates it safely before falling back to
/// `berth-vmhost.exe --create-vhdx`.
fn ensure_hcs_home_vhdx_exists(
    home_disk_path: &Path,
    state_dir: &Path,
    account_key: &str,
) -> anyhow::Result<()> {
    if home_disk_path.exists() {
        return Ok(());
    }
    if let Some(parent) = home_disk_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            anyhow::anyhow!(
                "create HCS account disk directory {}: {e}",
                parent.display()
            )
        })?;
    }
    // Serialize first-use VHDX creation and legacy migration across concurrent
    // local Berth processes using a dedicated preparation lockfile so two
    // simultaneous starts never race on creation or a shared temp filename.
    let prep_lock_path = home_disk_path.with_extension("vhdx.prep.lock");
    let prep_lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&prep_lock_path)
        .map_err(|e| {
            anyhow::anyhow!(
                "open HCS home disk preparation lock {}: {e}",
                prep_lock_path.display()
            )
        })?;
    let lock_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while prep_lock_file.try_lock().is_err() {
        if std::time::Instant::now() >= lock_deadline {
            anyhow::bail!(
                "timed out waiting for concurrent HCS home disk preparation lock ({})",
                prep_lock_path.display()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if home_disk_path.exists() {
        return Ok(());
    }
    let _prep_lock_guard = prep_lock_file;

    let win_path = berth::vm::to_windows_path(home_disk_path)
        .map_err(|e| anyhow::anyhow!("convert HCS home disk path to Windows path: {e}"))?;

    let resolved_store = resolve_vm_store_dir(state_dir, None);
    let vmhost_bin = resolve_vmhost_exe(state_dir, Some(&resolved_store))
        .map(|p| p.display().to_string())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "berth-vmhost.exe not found in PATH, executable dir, {}/vm/bin, or Windows user profile `.local/bin`; cannot auto-create sparse VHDX '{}'",
                state_dir.display(),
                home_disk_path.display()
            )
        })?;

    // Migrate legacy `<state_dir>/cages/<account>/vm/home.vhdx` if present so
    // upgrading never silently leaves an existing user on an empty home disk.
    let legacy_home_vhdx = state_dir
        .join("cages")
        .join(account_key)
        .join("vm")
        .join("home.vhdx");
    if legacy_home_vhdx != home_disk_path && legacy_home_vhdx.is_file() {
        let migrated = match std::fs::rename(&legacy_home_vhdx, home_disk_path) {
            Ok(()) => true,
            Err(_) => {
                let tmp_path = home_disk_path.with_file_name(format!(
                    ".home.vhdx.migrate.{}.{}.tmp",
                    std::process::id(),
                    uuid::Uuid::new_v4().simple()
                ));
                let copy_res = (|| -> std::io::Result<()> {
                    std::fs::copy(&legacy_home_vhdx, &tmp_path)?;
                    if let Ok(f) = std::fs::File::open(&tmp_path) {
                        let _ = f.sync_all();
                    }
                    std::fs::rename(&tmp_path, home_disk_path)?;
                    Ok(())
                })();
                if let Err(err) = copy_res {
                    let _ = std::fs::remove_file(&tmp_path);
                    anyhow::bail!(
                        "failed to migrate legacy HCS home disk '{}' -> '{}': {err}",
                        legacy_home_vhdx.display(),
                        home_disk_path.display()
                    );
                }
                true
            }
        };
        if migrated {
            let output = std::process::Command::new(&vmhost_bin)
                .args(["--apply-disk-acl", "--path", &win_path])
                .stdin(std::process::Stdio::null())
                .output()
                .map_err(|e| {
                    anyhow::anyhow!(
                        "invoke `{vmhost_bin}` --apply-disk-acl for migrated `{win_path}`: {e}"
                    )
                })?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let stdout = String::from_utf8_lossy(&output.stdout);
                anyhow::bail!(
                    "`{vmhost_bin} --apply-disk-acl --path {win_path}` failed ({}): {} {}",
                    output.status,
                    stderr.trim(),
                    stdout.trim()
                );
            }
            return Ok(());
        }
    }

    let output = std::process::Command::new(&vmhost_bin)
        .args(["--create-vhdx", "--path", &win_path, "--size-mb", "4096"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| {
            anyhow::anyhow!("invoke `{vmhost_bin}` --create-vhdx for `{win_path}`: {e}")
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        anyhow::bail!(
            "`{vmhost_bin} --create-vhdx --path {win_path} --size-mb 4096` failed ({}): {} {}",
            output.status,
            stderr.trim(),
            stdout.trim()
        );
    }
    Ok(())
}

fn cmd_exec(args: ExecCliArgs, json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let current_depth = berth::vm::read_host_call_depth_from_env()?;
    let _next_depth = berth::vm::validate_host_call_depth(current_depth)?;

    let stdin = std::io::stdin();
    let stdin_is_tty = stdin.is_terminal();
    let mut stdin_lock = stdin.lock();
    let prompt = resolve_exec_prompt(
        args.prompt.clone(),
        stdin_is_tty,
        &mut stdin_lock,
        args.dry_run || args.resume.is_some(),
    )?;
    drop(stdin_lock);

    if args.dry_run {
        let summary = build_exec_dry_run_summary(&args, &paths, prompt, json_mode, current_depth)?;
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            println!("berth exec dry-run ({})", summary.agent.id);
            println!(
                "  agent              {} ({}, platform={})",
                summary.agent.display_name, summary.agent.id, summary.agent.platform
            );
            println!(
                "  mode               {} (read_only_workspace={}, workstation_enabled={})",
                summary.mode,
                summary.plan["read_only_workspace"],
                summary.plan["workstation_enabled"]
            );
            println!(
                "  cwd                {} -> {}",
                summary.cwd, summary.guest_cwd
            );
            println!(
                "  workspace_host     {} (export={}, access={}, gen={}, dev={}, ino={}, workstation={})",
                summary.workspace_host_path,
                summary.mount_grant.export_name,
                summary.mount_grant.access,
                summary.mount_grant.generation,
                summary.mount_grant.root_dev,
                summary.mount_grant.root_ino,
                summary.mount_grant.workstation_mode
            );
            println!("  timeout            {}s", summary.timeout_secs);
            println!(
                "  host_recursion     depth={}/{} (next={}, leaked_to_vm=false)",
                summary.host_recursion["current_depth"],
                summary.host_recursion["max_depth"],
                summary.host_recursion["next_depth"]
            );
            println!("  argv               {}", summary.plan["argv"]);
            println!("  attachments        {}", summary.attachments.len());
            for att in &summary.attachments {
                println!(
                    "    inbox            {} -> {} ({} bytes, {})",
                    att.original_name, att.guest_path, att.size_bytes, att.mime
                );
            }
            println!(
                "  vm_ready           {} (backend={}, active_gen={})",
                summary.vm_status["ready"],
                summary.vm_status["backend"],
                summary.vm_status["active_generation"]
                    .as_str()
                    .unwrap_or("(none)")
            );
            if let Some(ref out_file) = summary.output_file {
                println!("  output_file        {out_file} (not written during --dry-run)");
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    // Live execution path: strictly resolve agent via AgentRegistry (ZERO `match agent`!).
    let registry = std::sync::Arc::new(berth::agent_adapter::AgentRegistry::builtin());
    let adapter = registry.resolve(&args.agent).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown agent `{}`; run `berth vm agents` to list registered agents",
            args.agent
        )
    })?;
    let spec = adapter.spec();
    let mode = parse_exec_mode(args.mode.as_deref(), args.write, args.workstation)?;
    let cwd = match args.cwd.as_ref() {
        Some(dir) => dir.clone(),
        None => std::env::current_dir()?,
    };
    if !cwd.is_dir() {
        anyhow::bail!("--cwd path is not an existing directory: {}", cwd.display());
    }

    // Wire validated host `--cwd` into MountPolicyGuard + GrantEntry + SftpCoherenceHub +
    // WorkstationSshServer BEFORE acquiring any VM or Berth Central lease!
    let real_home = dirs::home_dir().unwrap_or_else(|| cwd.clone());
    let config_dir = paths.config_file.parent().unwrap_or_else(|| Path::new("."));
    let host_mcp_servers =
        discover_host_mcp_servers_for_agent(spec.id, &real_home, &cwd, mode.workstation_enabled());
    let workspace_binding = std::sync::Arc::new(VmWorkspaceBinding::build_with_mcp(
        &cwd,
        &real_home,
        &paths.state_dir,
        config_dir,
        mode.read_only_workspace(),
        host_mcp_servers,
    )?);

    // Ingest and validate attachments via InboxBroker before acquiring any VM/lease.
    let sensitive_guard =
        berth::host_mounts::SensitivePathGuard::new(&real_home, &paths.state_dir, config_dir, &[]);
    let inbox =
        berth::workstation::InboxBroker::new(sensitive_guard).with_strip_png_on_ingest(true);
    let mut inbox_attachments = Vec::with_capacity(args.attach.len());
    let mut attach_manifest = Vec::with_capacity(args.attach.len());
    for file_path in &args.attach {
        let ingested = inbox.ingest_file(file_path)?;
        validate_inline_inbox_attachment_size(&ingested)?;
        attach_manifest.push((
            ingested.original_name.clone(),
            ingested.guest_path.clone(),
            ingested.size_bytes,
        ));
        inbox_attachments.push(ingested);
    }
    let (attach_guest_paths, prompt) = build_exec_attach_args_and_prompt(prompt, &attach_manifest);

    // Verify Micro-VM image store & host virtualization backend fail-closed (NEVER bypass isolation!).
    let store_dir = resolve_vm_store_dir(&paths.state_dir, args.store_dir.as_deref());
    let store = berth::vm::ImageStore::open(&store_dir);
    let Some(active) = store.read_active()? else {
        anyhow::bail!(
            "Micro-VM image store at {} has no active generation; run `berth vm init` (or `berth vm status` to inspect prerequisites)",
            store_dir.display(),
        );
    };
    let manifest = store.verify_generation_cached(&active.active, None)?;
    if manifest.base_layer.fs_format.as_deref() != Some("ext4") {
        let actual_fmt = manifest.base_layer.fs_format.as_deref().unwrap_or("erofs");
        anyhow::bail!(
            "Micro-VM active generation `{}` uses read-only `{actual_fmt}` base rootfs which cannot apply strict regional /etc timezone/locale sync; run `berth vm update` to switch to writable ext4",
            active.active
        );
    }

    let backend = berth::vm::select_host_backend();
    let caps = backend.probe_host();
    if !caps.available {
        let rem = caps.remediation.unwrap_or_else(|| caps.details.join("; "));
        anyhow::bail!(
            "Micro-VM backend `{}` is unavailable ({rem}); run `berth vm init` or `berth vm status`",
            caps.backend_name,
        );
    }

    // Acquire Berth lease & start loopback CageShim for the guest's gateway binding.
    let mut config =
        berth::berth::load_config(&paths)?.ok_or(berth::berth::BerthError::NotConfigured)?;
    let effective_zone = resolve_one_shot_zone_override(&config, args.zone.as_deref())?;
    let resolved_auth =
        berth::berth::resolve_auth_for_agent(&paths, &mut config, spec.id, args.key.as_deref())?;
    let accounts: Vec<String> = args
        .account
        .as_deref()
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let lease_req = berth::berth::LeaseRequest {
        agent: spec.id.to_string(),
        work_session_id: args.resume.clone(),
        account_id: None,
        landing_node_id: None,
        account_preference: accounts,
        zone_preference: effective_zone,
        isolation_mode: berth::berth::IsolationMode::Vm.wire_lease_mode(),
        cohort_hint: None,
        rebind_ref: None,
        ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.to_string(),
    };
    let (lease, selected) = berth::berth::acquire_lease_and_select_ingress(
        &paths,
        &mut config,
        &resolved_auth.bearer_token,
        &lease_req,
    )?;
    workspace_binding.set_regional_env(&lease.cage.timezone, &lease.cage.locale);
    let mut lease_guard = OwnedLeaseGuard::new(
        config.clone(),
        resolved_auth.bearer_token.clone(),
        lease.lease_id.clone(),
    );
    let (exec_os, exec_os_version, exec_arch) = detect_exec_os_identity();
    let mut shim = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ingress_url: selected.candidate.url.clone(),
        lease_id: lease.lease_id.clone(),
        lease_token: lease.lease_token.clone(),
        work_session_id: lease.work_session_id.clone(),
        cage_tz: lease.cage.timezone.clone(),
        cage_country: lease.cage.country_code.clone(),
        cage_strict: true,
        rebind_file: None,
        ready_file: None,
        upstream_timeout: std::time::Duration::from_secs(30),
        abort_retries_on_rebind: false,
        exec_os,
        exec_os_version,
        exec_arch,
        initial_account_id: lease.account_id,
        platform: spec.platform.to_string(),
    })?;
    shim.set_ingress_node_id(
        selected
            .candidate
            .node_id
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|&id| id > 0),
    );
    let mut lease_renewer = LeaseRenewalHandle::start(
        config.clone(),
        resolved_auth.bearer_token.clone(),
        lease.lease_id.clone(),
        lease.expires_at.clone(),
        shim.lease_token_updater(),
        Some(LeaseReacquireSpec {
            lease_id_slot: lease_guard.lease_id_handle(),
            base_request: berth::berth::LeaseRequest {
                work_session_id: Some(lease.work_session_id.clone()),
                ..lease_req.clone()
            },
            pinned_account_id: lease.account_id,
            pinned_cage_id: Some(lease.cage.cage_id.clone()),
            pinned_landing_node_id: lease.landing_node_id(),
            expected_region: Some((
                lease.cage.timezone.clone(),
                lease.cage.locale.clone(),
                lease.cage.country_code.clone(),
            )),
        }),
    )?;

    let account_key = lease
        .account_id
        .filter(|&id| id > 0)
        .map(|id| format!("acct-{id}"))
        .unwrap_or_else(|| lease.cage.cage_id.clone());

    // Legacy cage-home `--resume` hydration only for non-host-authoritative agents
    // (such as `agy`); HostAuthoritativePhantom agents resolve & project directly from
    // native host storage.
    let store_spec = adapter.session_store();
    let uses_host_authoritative = store_spec.persistence
        == berth::agent_adapter::SessionPersistenceMode::HostAuthoritativePhantom;
    let mut effective_resume_id = args.resume;
    let mut exec_cage_home_dir: Option<PathBuf> = None;
    if !uses_host_authoritative
        && let Some(ref requested_resume) = effective_resume_id.clone()
        && berth::session_hub::auto_import_host_sessions_enabled()
        && let Ok(account_home) = berth::cage_fs::prepare_account_cage_home(
            &paths.state_dir,
            lease.account_id,
            &lease.cage,
        )
    {
        let guest_cwd_path = Path::new("/workspace");
        if let Ok(sync_agent) = berth::session_hub::canonical_agent_name(spec.id) {
            let sync_limit = berth::session_hub::host_session_sync_limit_from_env();
            let _ = berth::session_hub::sync_workspace_host_sessions_into_cage(
                &paths,
                sync_agent,
                &cwd,
                guest_cwd_path,
                &account_home,
                &real_home,
                sync_limit,
                Some(requested_resume.as_str()),
            );
        }
        let synthetic_resume_args: Vec<String> = match spec.id {
            "codex" => vec!["resume".to_string(), requested_resume.clone()],
            "agy" => vec!["--conversation".to_string(), requested_resume.clone()],
            _ => vec!["--resume".to_string(), requested_resume.clone()],
        };
        match berth::session_hub::auto_import_host_resume_if_needed(
            &paths,
            spec.id,
            &synthetic_resume_args,
            guest_cwd_path,
            &account_home,
            &real_home,
        ) {
            berth::session_hub::AutoHostResumeOutcome::ExpandedCagePrefix {
                target_session_id,
                ..
            }
            | berth::session_hub::AutoHostResumeOutcome::MappedSyncedHostSession {
                target_session_id,
                ..
            }
            | berth::session_hub::AutoHostResumeOutcome::Imported {
                target_session_id, ..
            } => {
                effective_resume_id = Some(target_session_id);
            }
            berth::session_hub::AutoHostResumeOutcome::Ambiguous {
                requested_id,
                match_count,
            } => {
                lease_renewer.stop();
                shim.shutdown();
                lease_guard.release_now();
                anyhow::bail!(
                    "ambiguous {} session prefix `{requested_id}` ({match_count} matches); pass the full session ID",
                    spec.id
                );
            }
            berth::session_hub::AutoHostResumeOutcome::SkippedWithWarning {
                requested_id,
                reason,
            } => {
                if !json_mode {
                    eprintln!(
                        "[berth] warning: could not auto-import host {} session `{requested_id}` into isolated cage ({reason}); passing ID through to guest",
                        spec.id
                    );
                }
            }
            berth::session_hub::AutoHostResumeOutcome::Unchanged => {}
        }
        exec_cage_home_dir = Some(account_home.home_dir);
    }

    let mut vm_spec = build_account_vm_spec_from_manifest(
        &store,
        &manifest,
        &paths.state_dir,
        &account_key,
        caps.backend_name,
    )?;
    vm_spec.regional_profile = Some(berth::vm::RegionalProfile {
        timezone: lease.cage.timezone.clone(),
        locale: lease.cage.locale.clone(),
        country_code: lease.cage.country_code.clone(),
    });
    ensure_vm_home_disk_exists(
        &vm_spec.layers.home_disk_path,
        &paths.state_dir,
        &account_key,
        caps.backend_name,
    )?;
    let gateway_loopback_port = shim.listen_addr().port();
    let gateway_ctx = berth::agent_adapter::GatewayContext::new(
        shim.listen_url(),
        shim.shim_token(),
        &lease.cage.timezone,
        &lease.cage.locale,
        &lease.cage.country_code,
    );

    let vm_manager = std::sync::Arc::new(
        berth::vm::VmManager::new(
            backend,
            berth::vm::VmManagerConfig {
                home_lock_wait_timeout: std::time::Duration::from_secs(args.timeout.clamp(5, 60)),
                ..berth::vm::VmManagerConfig::default()
            },
        )
        .with_image_store(std::sync::Arc::new(store)),
    );
    let upstream: std::sync::Arc<dyn berth::vm::UpstreamEgressConnector> = std::sync::Arc::new(
        CageShimUpstreamConnector::new(shim.proxy_addr(), shim.proxy_token()),
    );
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel::<Option<i32>>(None);
    let shutdown_rx_check = shutdown_rx.clone();
    let cmd_req = ExecCommandRequest {
        workspace_host_path: workspace_binding.workspace_host_path.clone(),
        mount_grant: workspace_binding.mount_grant.clone(),
        workspace_binding: std::sync::Arc::clone(&workspace_binding),
        orchestrated_params: berth::vm::OrchestratedExecParams {
            agent: spec.id.to_string(),
            vm_spec,
            gateway_ctx,
            gateway_loopback_port,
            guest_cwd: "/workspace".to_string(),
            request: berth::agent_adapter::ExecRequest {
                prompt,
                mode,
                resume_session_id: effective_resume_id.clone(),
                json_output: json_mode,
                attach_paths: attach_guest_paths,
                timeout_secs: args.timeout,
                raw_args: args.raw_args,
            },
            timeout_override: None,
            host_call_depth_override: Some(current_depth),
        },
        shim_addr: shim.listen_addr(),
        upstream,
        inbox_attachments,
        host_home: real_home,
        workflow_assets: adapter.workflow_assets(),
        store_spec,
        account_key,
        cage_home_dir: exec_cage_home_dir,
        priority_resume_id: effective_resume_id,
        mirror_state_dir: Some(paths.state_dir.clone()),
        shutdown_rx: Some(shutdown_rx),
        json_mode,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let exec_res = rt.block_on(async {
        let sig_task = tokio::spawn(async move {
            let sig_code = wait_for_termination_signal().await;
            let _ = shutdown_tx.send(Some(sig_code));
        });
        // Await `execute_vm_command` directly (never drop it via an outer select!)
        // so SIGINT/SIGTERM routes through `WorkspaceBoundExecDriver`'s CancelSession
        // + clean-exit phantom drain barrier before VM shutdown.
        let out = execute_vm_command(registry, std::sync::Arc::clone(&vm_manager), cmd_req).await;
        sig_task.abort();
        shutdown_vm_manager_with_fallback(&vm_manager, json_mode).await;
        out
    });

    lease_renewer.stop();
    shim.shutdown();
    lease_guard.release_now();

    if let Some(sig_code) = *shutdown_rx_check.borrow() {
        return Ok(u8::try_from(sig_code)
            .map(ExitCode::from)
            .unwrap_or(ExitCode::FAILURE));
    }

    let result = exec_res?;
    if let Some(ref out_path) = args.output {
        berth::berth::write_private_file_atomic(out_path, result.answer.as_bytes())?;
    }

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else if !result.answer.is_empty() {
        println!("{}", result.answer);
    }

    Ok(u8::try_from(result.exit_code)
        .map(ExitCode::from)
        .unwrap_or(ExitCode::FAILURE))
}

fn cmd_daemon(command: DaemonCommand, json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let sock_path = berth::daemon::daemon_socket_path(&paths.state_dir);

    match command {
        DaemonCommand::Status => match berth::daemon::query_daemon_status(&paths.state_dir) {
            Ok(st) => {
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "running": true,
                            "socket_path": sock_path,
                            "pid": st.pid,
                            "started_at_unix": st.started_at_unix,
                            "uptime_secs": st.uptime_secs,
                            "active_sessions": st.active_sessions,
                            "cleaned_orphans": st.cleaned_orphans,
                            "cleaned_leases": st.cleaned_leases,
                        }))?
                    );
                } else {
                    println!("berth daemon: running");
                    println!("  pid              {}", st.pid);
                    println!("  uptime           {}s", st.uptime_secs);
                    println!("  socket           {}", sock_path.display());
                    println!("  active_sessions  {}", st.active_sessions.len());
                    for s in &st.active_sessions {
                        println!(
                            "    - {} (berth_pid={}, child_pgid={}, lease_id={}, lease_released={})",
                            s.session_id,
                            s.berth_pid,
                            s.child_pgid
                                .map(|p| p.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                            s.lease_id.as_deref().unwrap_or("-"),
                            s.lease_released,
                        );
                    }
                    println!("  cleaned_orphans  {}", st.cleaned_orphans);
                    println!("  cleaned_leases   {}", st.cleaned_leases);
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(_) => {
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "running": false,
                            "socket_path": sock_path,
                            "active_sessions": [],
                            "cleaned_orphans": 0,
                            "cleaned_leases": 0,
                        }))?
                    );
                } else {
                    println!("berth daemon: not running");
                    println!("  socket           {}", sock_path.display());
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        DaemonCommand::Stop { force } => {
            match berth::daemon::stop_daemon_with_reason(&paths.state_dir, force) {
                Ok((true, _)) => {
                    if json_mode {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "running": false,
                                "stopped": true,
                                "force": force,
                            }))?
                        );
                    } else {
                        println!("berth daemon stopped");
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Ok((false, reason)) => {
                    let detail = reason.unwrap_or_else(|| {
                        "active sessions remain; re-run with --force to stop".to_string()
                    });
                    if json_mode {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "running": true,
                                "stopped": false,
                                "force": force,
                                "reason": detail,
                            }))?
                        );
                    } else {
                        println!(
                            "berth daemon not stopped: {detail} (re-run with `bh daemon stop --force`)"
                        );
                    }
                    Ok(ExitCode::from(1))
                }
                Err(err) => {
                    let msg = err.to_string();
                    if !sock_path.exists()
                        || msg.contains("Connection refused")
                        || msg.contains("No such file")
                    {
                        if json_mode {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "running": false,
                                    "stopped": false,
                                    "reason": "not running",
                                }))?
                            );
                        } else {
                            println!("berth daemon is not running");
                        }
                        Ok(ExitCode::SUCCESS)
                    } else {
                        Err(err.into())
                    }
                }
            }
        }
    }
}

#[allow(dead_code)]
fn build_strict_unshare_command(
    overlay_root: &Path,
    stock_bin: &Path,
    agent_args: &[String],
) -> std::process::Command {
    let fs_etc = overlay_root.join("fs").join("etc");
    let mut cmd = std::process::Command::new("unshare");
    cmd.args(["-Ur", "-m", "--propagation", "private", "--", "sh", "-c"]);
    cmd.arg(
        "etc=\"$1\"; bin=\"$2\"; shift 2; \
         [ -f \"$etc/localtime\" ] && mount --bind \"$etc/localtime\" /etc/localtime 2>/dev/null || true; \
         [ -f \"$etc/timezone\" ] && mount --bind \"$etc/timezone\" /etc/timezone 2>/dev/null || true; \
         [ -f \"$etc/hostname\" ] && mount --bind \"$etc/hostname\" /etc/hostname 2>/dev/null || true; \
         exec \"$bin\" \"$@\"",
    );
    cmd.arg("ags-strict-cage");
    cmd.arg(fs_etc);
    cmd.arg(stock_bin);
    cmd.args(agent_args);
    cmd
}

fn cmd_checkpoint(args: &[OsString]) -> ExitCode {
    match berth::checkpoint_runtime::run(args) {
        Ok(status) => status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from),
        Err(error) => {
            eprintln!("{} {error:#}", "Error:".red().bold());
            ExitCode::FAILURE
        }
    }
}

/// Extract a short error type name for JSON output.
fn error_type_name(e: &anyhow::Error) -> &'static str {
    if let Some(ags_err) = e.downcast_ref::<berth::error::AgsError>() {
        match ags_err {
            berth::error::AgsError::SessionNotFound { .. } => "SessionNotFound",
            berth::error::AgsError::AmbiguousSessionId { .. } => "AmbiguousSessionId",
            berth::error::AgsError::UnknownProviderAlias { .. } => "UnknownProviderAlias",
            berth::error::AgsError::ProviderUnavailable { .. } => "ProviderUnavailable",
            berth::error::AgsError::SessionReadError { .. } => "SessionReadError",
            berth::error::AgsError::SessionWriteError { .. } => "SessionWriteError",
            berth::error::AgsError::SessionConflict { .. } => "SessionConflict",
            berth::error::AgsError::ValidationError { .. } => "ValidationError",
            berth::error::AgsError::VerifyFailed { .. } => "VerifyFailed",
        }
    } else {
        "InternalError"
    }
}

// ---------------------------------------------------------------------------
// Command implementations
// ---------------------------------------------------------------------------

/// What the user asked the launcher to do, kept together so the four flags
/// travel as one argument rather than four more booleans.
struct LaunchRequest {
    launch: bool,
    dry_run: bool,
    anyway: bool,
    agent_args: Vec<String>,
    /// `--account`：这次启动点名要池子里的哪个号（邮箱或账号标识）。
    account: Option<String>,
    /// `--pick-account`：不直接给名字，列出来现挑（可多选，组成一个队列）。
    pick_account: bool,
    /// Optional environment contract applied to the provider child.
    environment_profile: Option<PathBuf>,
    /// Whether the provider adapter may execute commands classified as host-visible.
    #[allow(dead_code)]
    environment_host_passthrough: bool,
}

impl LaunchRequest {
    /// Whether a launch was asked for at all, in either form.
    fn wanted(&self) -> bool {
        self.launch || self.dry_run
    }
}

/// The session store, unless `--no-store` said not to.
///
/// A store that will not open is a warning and a `None`, never an error: every
/// conversion this tool did before the store existed still works without one, so
/// a read-only home or a store written by a newer build must not take the tool
/// with it. The failure is printed rather than swallowed, because a silently
/// absent store would look exactly like a store that had nothing to say.
///
/// # Why a dry run will not create one
///
/// `Store::open` creates the store on first use, and `--dry-run` promises to
/// write nothing at all — a promise the store's own manifest broke, caught by
/// `trace_dry_run_omits_atomic_write`. Declining to create it costs a dry run no
/// information: a store that does not exist yet holds no records, so the only
/// thing it could have said is that it had never seen this conversation. An
/// existing store is opened and consulted in full, so `--dry-run` still reports
/// the source a real run would read.
fn open_store(no_store: bool, dry_run: bool) -> Option<berth::store::Store> {
    if no_store {
        return None;
    }
    if dry_run && !berth::store::default_root().is_ok_and(|root| root.join("store.json").is_file())
    {
        return None;
    }
    match berth::store::Store::open() {
        Ok(store) => Some(store),
        Err(error) => {
            eprintln!(
                "{} the session store is unavailable, so this conversion reads exactly the \
                 session named and records nothing: {error}",
                "⚠".yellow()
            );
            None
        }
    }
}

/// Turn one of our record ids into a session the pipeline can resolve.
///
/// `ags resume cc <record-id>` is the point of having our own identifier: one id
/// for a conversation however many providers it has been through. No provider has
/// heard of it, so it is translated here, and the pair returned is `(session_id,
/// source_hint)` — the hint pins the provider so that a native session id that
/// happens to collide across providers cannot be resolved to the wrong one.
///
/// Anything that is not a record id is returned untouched, which is every
/// ordinary invocation.
///
/// # Why the substitution is reported
///
/// The third element is a sentence, present exactly when this function changed
/// the session that gets converted. Without it the redirection was invisible:
/// `print_source_selection` only speaks when the *store* reads something other
/// than what the pipeline was asked for, and by then the pipeline has been asked
/// for the redirected session, so it agrees and says nothing. The user typed one
/// identifier, some other provider's session was converted, and no line of
/// output connected the two.
///
/// That is also the honest answer to record ids and provider session ids sharing
/// a namespace. A record id is a fresh v4 UUID, so a provider session colliding
/// with one is not a case worth designing a `record:` prefix around — it would
/// break the documented `resume <record-id>` form to defend against a 2⁻¹²²
/// event. What was worth fixing is that when the lookup *does* redirect, for any
/// reason, it says so.
fn redirect_record_id(
    store: Option<&berth::store::Store>,
    target: &str,
    session_id: &str,
    source: Option<String>,
) -> (String, Option<String>, Option<String>) {
    let untouched = (session_id.to_string(), source, None);
    let Some(store) = store else {
        return untouched;
    };
    // A `--source` was given explicitly, so the user is naming a provider
    // session and not a record.
    if untouched.1.is_some() {
        return untouched;
    }
    let Ok(Some(record)) = store.get(session_id) else {
        return untouched;
    };
    let registry = ProviderRegistry::default_registry();
    let target_slug = registry
        .find_by_alias(target)
        .map(|provider| provider.slug().to_string())
        .unwrap_or_else(|| target.to_string());
    match berth::launch::session_named_by_record(&record, &target_slug) {
        Some(key) => (
            key.provider_session_id.clone(),
            Some(key.provider.clone()),
            Some(format!(
                "'{session_id}' is a session-store record id, not a provider session; it names \
                 the {} session {} in this conversation, and that is what was converted.",
                key.provider, key.provider_session_id
            )),
        ),
        None => untouched,
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_resume(
    target: &str,
    session_id: &str,
    dry_run: bool,
    force: bool,
    source: Option<String>,
    enrich: bool,
    max_context_tokens: Option<usize>,
    max_tool_output: Option<usize>,
    drop_reasoning: bool,
    no_store: bool,
    exact_source: bool,
    json_mode: bool,
    launch: LaunchRequest,
) -> anyhow::Result<ExitCode> {
    let registry = ProviderRegistry::default_registry();
    let store = open_store(no_store, dry_run);
    // The store may be holding the conversation under our own record id rather
    // than a provider's session id, in which case the positional argument names
    // no session any provider has heard of. Translated before the pipeline runs,
    // so that everything downstream sees an ordinary source session.
    let (session_id, source, redirection) =
        redirect_record_id(store.as_ref(), target, session_id, source);
    let pipeline = ConversionPipeline { registry, store };

    let opts = ConvertOptions {
        dry_run,
        force,
        verbose: false,
        enrich,
        source_hint: source,
        exact_source,
        // Absent flags mean an absent budget. A converter graded on fidelity
        // does not trim a session nobody asked it to trim.
        budget: ContextBudget::requested(max_context_tokens, max_tool_output, drop_reasoning),
    };

    let result = pipeline.convert(target, &session_id, opts)?;

    // Everything the user should be told, in one list, whoever produced it. The
    // record-id redirection happens before the pipeline exists, so it has no
    // other way in.
    let warnings: Vec<String> = redirection
        .iter()
        .cloned()
        .chain(result.warnings.iter().cloned())
        .collect();

    // Resolved before anything is printed, because the JSON envelope carries
    // the command and the envelope is printed first. The error is held rather
    // than propagated for the same reason the missing-agent report is deferred:
    // a launch that cannot be prepared does not undo a conversion that wrote
    // files, and the written paths are the useful part of that output.
    let prepared: Option<(&dyn Provider, anyhow::Result<LaunchSpec>)> =
        launch.wanted().then(|| {
            let provider = pipeline
                .registry
                .find_by_alias(target)
                .expect("convert() already resolved this alias");
            let spec = prepare_launch(provider, &result, &launch);
            (provider, spec)
        });

    // Decided here rather than inside `run_launch`, because the envelope below
    // is printed first and used to say `ok: true` on stdout while the very same
    // invocation put an error envelope on stderr and exited non-zero. A consumer
    // reading stdout was told the run succeeded by the run that failed. Held
    // rather than propagated so that the written paths — the part worth having —
    // stay in the output.
    let launch_error: Option<String> = prepared.as_ref().and_then(|(provider, spec)| match spec {
        Err(error) => Some(format!("{error}")),
        Ok(spec) => launch_blocker(*provider, &result, spec, &launch, json_mode),
    });

    if json_mode {
        let spec = prepared.as_ref().and_then(|(_, spec)| spec.as_ref().ok());
        let response = ResumeSuccess {
            ok: launch_error.is_none(),
            source_provider: result.source_provider.clone(),
            target_provider: result.target_provider.clone(),
            source_session_id: result.canonical_session.session_id.clone(),
            target_session_id: result.written.as_ref().map(|w| w.session_id.clone()),
            written_paths: result
                .written
                .as_ref()
                .map(|w| w.paths.iter().map(|p| p.display().to_string()).collect()),
            resume_command: result.written.as_ref().map(|w| w.resume_command.clone()),
            dry_run: result.written.is_none(),
            fidelity: result.fidelity,
            verified_fidelity: result.verified_fidelity,
            losses: result.losses.clone(),
            launch_command: spec.map(LaunchSpec::display),
            launch_targets_session: spec.map(|s| s.targeting() == SessionTargeting::ById),
            launch_error: launch_error.clone(),
            warnings: warnings.clone(),
            source_selection: result
                .source
                .as_ref()
                .and_then(responses::SourceSelectionJson::of),
        };
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else if let Some(ref written) = result.written {
        println!(
            "{} Converted {} session to {}",
            "✓".green().bold(),
            result.source_provider.cyan(),
            result.target_provider.cyan()
        );
        println!(
            "  {} → {}",
            "Source".dimmed(),
            result.canonical_session.session_id
        );
        print_source_selection(&result);
        println!("  {} → {}", "Target".dimmed(), written.session_id);
        println!(
            "  {} → {}",
            "Messages".dimmed(),
            result.canonical_session.messages.len()
        );
        for path in &written.paths {
            println!("  {} → {}", "Written".dimmed(), path.display());
        }
        for warning in &warnings {
            println!("  {} {warning}", "⚠".yellow());
        }
        println!();
        println!(
            "  {} {}",
            "Resume:".green().bold(),
            written.resume_command.bold()
        );
    } else {
        // Dry run.
        println!(
            "{} Would convert {} session to {}",
            "⊘".cyan().bold(),
            result.source_provider.cyan(),
            result.target_provider.cyan()
        );
        println!(
            "  {} → {} messages",
            "Messages".dimmed(),
            result.canonical_session.messages.len()
        );
        print_source_selection(&result);
        for warning in &warnings {
            println!("  {} {warning}", "⚠".yellow());
        }
    }

    let Some((provider, spec)) = prepared else {
        return Ok(ExitCode::SUCCESS);
    };
    // The envelope already carries this and already says `ok: false`. It is
    // still raised as an error so that the exit code is non-zero and the reason
    // reaches stderr, where a human reading a terminal will find it.
    if let Some(blocker) = launch_error {
        anyhow::bail!("{blocker}");
    }
    run_launch(
        provider,
        &result,
        spec.expect("a spec that failed to resolve is a launch_error"),
        &launch,
        json_mode,
    )
}

/// Say so when the store read a session other than the one that was named.
///
/// Printed only then. When the store agrees with the user there is nothing to
/// tell them, and a line that appears on every conversion is a line nobody reads
/// — which is the same as not printing the one that matters.
fn print_source_selection(result: &ConversionResult) {
    if let Some(selection) = result.source.as_ref().filter(|s| s.overrode()) {
        println!("  {} {}", "⤺".cyan(), selection.line());
    }
}

/// The command a launch would run, resolved without running it.
///
/// Separate from [`run_launch`] because the JSON envelope reports the command
/// and is printed before the launch happens, so the spec has to exist first.
fn prepare_launch(
    provider: &dyn Provider,
    result: &ConversionResult,
    launch: &LaunchRequest,
) -> anyhow::Result<LaunchSpec> {
    // `--launch` and `--launch-dry-run` both conflict with `--dry-run`.
    let written = result
        .written
        .as_ref()
        .expect("a launched conversion is never a dry run");

    // 两个入口刻意分开：一个可选值的参数在 clap 里要么强制 `--account=x` 的写法，
    // 要么和后面的参数产生歧义。两个明确的旗标没有这些坑，帮助信息也更好读。
    //
    // 凭据池是 codext 独有的（`CODEXT_POOL_*` 只有它读）。恢复到别的 Agent 时把
    // 环境变量照样注进去，等于让人以为号钉住了、其实什么都没发生——**静默无视比
    // 报错糟得多**，所以这里直接拒绝。
    if (launch.pick_account || launch.account.is_some()) && !leases_from_pool(provider.slug()) {
        anyhow::bail!(
            "--account/--pick-account only mean something for Codex; {} does not lease from the credential pool",
            provider.name()
        );
    }
    let account = if launch.pick_account {
        Some(pick_pool_account()?)
    } else {
        launch.account.clone()
    };
    let spec = provider
        .launch_spec(&written.session_id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{} cannot be started: its resume form {:?} is not a command line",
                provider.name(),
                written.resume_command
            )
        })?
        .try_passthrough(launch.agent_args.iter().cloned())?;
    let spec = with_pool_account(spec, account.as_deref());
    let paths = berth::environment_launch::OverlayPaths::from_env();
    let host = berth::environment_launch::LaunchHost::from_process();
    let (spec, overlay_root) = berth::environment_launch::apply_to_spec(
        spec,
        &paths,
        launch.environment_profile.as_deref(),
        provider.slug(),
        &host,
    )?;
    let runtime_paths = berth::agent_runtime::RuntimePaths::from_env();
    let explicit = std::env::var("AGS_RUNTIME").ok();
    let resolved = berth::agent_runtime::resolve(&runtime_paths, explicit.as_deref())?;
    if let Some(resolved) = &resolved {
        berth::agent_runtime::provider_matches_command(resolved, Some(provider.slug()))?;
    }
    let intent = berth::agent_runtime::intent_for_agent_args(provider.slug(), &launch.agent_args);
    let proxy_mode = resolved
        .as_ref()
        .map(|resolved| resolved.runtime.proxy_mode)
        .unwrap_or(berth::agent_runtime::ProxyMode::Auto);
    let mut spec = berth::agent_runtime::apply_to_spec(spec, resolved.as_ref(), intent)?;
    let has_proxy = spec.env.iter().any(|(key, _)| key == "HTTPS_PROXY");
    if !has_proxy
        && provider.slug() == "codex"
        && proxy_mode != berth::agent_runtime::ProxyMode::Direct
    {
        if let Some(url) = fetch_pool_issued_proxy() {
            spec = spec
                .with_env("HTTPS_PROXY", &url)
                .with_env("HTTP_PROXY", &url)
                .with_env("https_proxy", &url)
                .with_env("http_proxy", &url);
        }
    }
    let proxy = spec
        .env
        .iter()
        .find(|(key, _)| key == "HTTPS_PROXY")
        .map(|(_, value)| value.clone());
    match berth::agent_runtime::probe_region(proxy.as_deref()) {
        Ok(region) => {
            spec = spec.with_env("TZ", &region.timezone);
            if let Some(code) = region.country_code.as_deref() {
                let lang = berth::agent_runtime::locale_for_country(code);
                spec = spec
                    .with_env("LANG", &lang)
                    .with_env("LC_ALL", &lang)
                    .with_env("LC_TIME", &lang);
            }
            if let Some(overlay_root) = overlay_root.as_ref() {
                berth::environment_launch::sync_overlay_region(
                    overlay_root,
                    &region.timezone,
                    region.country_code.as_deref(),
                )?;
            }
        }
        Err(_) => {
            spec = spec.without_env("TZ");
        }
    }
    Ok(spec)
}

/// 一个号在挑号界面上的名字。
///
/// 发邮箱而不是 account_key：服务端两个都认，而邮箱是人看得懂的那个——它会出现在
/// 日志和后台界面上。
fn account_identity(account: &serde_json::Value) -> String {
    account["email"]
        .as_str()
        .filter(|email| !email.is_empty())
        .unwrap_or_else(|| account["account_key"].as_str().unwrap_or_default())
        .to_string()
}

/// 现在这把密钥能点名要哪些号。
///
/// 走 `curl` 而不是引一个 HTTP 客户端：这是整个二进制里唯一一次网络调用，为它拉
/// 进一棵 TLS 依赖树不值当。服务端那边同样是 shell 出去调 curl（见
/// `services/codex_oauth.py`），理由一致。
///
/// **每次都重新问**，不缓存：能不能点名一个号取决于此刻谁占着它，是会变的。服务
/// 端已经把"此刻被别的密钥独占着"的号排除在外，所以这份列表就是这一刻真能点的
/// 全集——但也仅限这一刻。
fn fetch_pool_accounts() -> anyhow::Result<Vec<serde_json::Value>> {
    let (base_url, key) = pool_config()?;
    let output = std::process::Command::new("curl")
        // 跟随重定向，见 ags 脚本里 `codex_pool_curl_redirect` 的说明：服务端换
        // 端口时不跟随会让这个调用静默失效。`--proto-redir` 封死降级到明文——
        // 请求里带着池子的密钥。
        .args([
            "-sS",
            "--max-time",
            "10",
            "-X",
            "POST",
            "-L",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "3",
        ])
        .arg("-H")
        .arg(format!("X-Codex-Pool-Token: {key}"))
        .arg(format!(
            "{}/x8Rk3Nq6Vd2/accounts",
            base_url.trim_end_matches('/')
        ))
        .output()
        .map_err(|error| anyhow::anyhow!("could not run curl to reach the pool: {error}"))?;
    if !output.status.success() {
        anyhow::bail!(
            "the pool did not answer: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let body: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|error| {
        anyhow::anyhow!("the pool answered with something that is not JSON: {error}")
    })?;
    let accounts = body
        .pointer("/data/accounts")
        .and_then(serde_json::Value::as_array)
        .filter(|rows| !rows.is_empty())
        .ok_or_else(|| anyhow::anyhow!("the pool has no account this key may ask for"))?;
    Ok(accounts.clone())
}

/// 把 `1,3` / `1 3` 这样的输入解析成 0 起的下标，去重、保留写的顺序。
///
/// 顺序不影响调度（队列内部由调度算法定先后，见服务端的 `rank()`），保留它只是
/// 让回显和人写的一致。
fn parse_account_choices(answer: &str, count: usize) -> anyhow::Result<Vec<usize>> {
    let mut picked: Vec<usize> = Vec::new();
    for token in answer
        .split([',', ' ', '\t'])
        .filter(|part| !part.is_empty())
    {
        let choice: usize = token
            .parse()
            .map_err(|_| anyhow::anyhow!("not a number: {token:?}"))?;
        let index = choice
            .checked_sub(1)
            .filter(|index| *index < count)
            .ok_or_else(|| anyhow::anyhow!("no such choice: {choice}"))?;
        if !picked.contains(&index) {
            picked.push(index);
        }
    }
    if picked.is_empty() {
        anyhow::bail!("nothing was selected");
    }
    Ok(picked)
}

/// 让用户从池子里挑号。可以挑**多个**，组成一个队列。
///
/// 队列的含义：你圈定范围，具体用哪个交给调度器——档位、余量、风险那套原样作用
/// 在这个子集上；手上这个跑满了在队列内换，整组都不可用了才回落公共池。
///
/// 挑完会**再问一次池子**才返回。列表和启动之间隔着人打字的时间，一个 Plus 号
/// 完全可能在这几秒里被别的密钥占走；不复核的话，那次启动会静默回落到公共池，
/// 而人以为自己钉住了号——这正是点名功能最怕的失败方式。
fn pick_pool_account() -> anyhow::Result<String> {
    use std::io::Write as _;
    loop {
        let accounts = fetch_pool_accounts()?;
        for (index, account) in accounts.iter().enumerate() {
            let email = account["email"].as_str().unwrap_or("");
            let plan = account["plan"].as_str().unwrap_or("");
            // 余量和可调度状态都印出来：挑号时看不见这两样等于盲选，很容易挑中
            // 一个已经跑满的号，然后以为是指定账号没生效。
            let headroom = account["headroom"].as_f64().unwrap_or(0.0);
            let mark = if account["assigned"].as_bool().unwrap_or(false) {
                " [专属]"
            } else if !account["schedulable"].as_bool().unwrap_or(false) {
                " [冷却中]"
            } else {
                ""
            };
            println!(
                "  {:>2}) {email}  {plan}  余量 {:.0}%{mark}",
                index + 1,
                headroom * 100.0
            );
        }
        print!(
            "选号 [1-{}]，多选用逗号组成队列（如 1,3）；r 重新拉取: ",
            accounts.len()
        );
        std::io::stdout().flush().ok();

        let mut answer = String::new();
        let read = std::io::stdin()
            .read_line(&mut answer)
            .map_err(|error| anyhow::anyhow!("could not read the choice: {error}"))?;
        // 读到 EOF 就必须退出。少了这一条，非交互地跑到这里会在循环里空转。
        if read == 0 {
            anyhow::bail!("no choice was made");
        }
        let answer = answer.trim();
        if answer.eq_ignore_ascii_case("r") {
            continue;
        }
        let picked = match parse_account_choices(answer, accounts.len()) {
            Ok(picked) => picked,
            Err(error) => {
                println!("{error}，重挑。");
                continue;
            }
        };
        let chosen: Vec<String> = picked
            .iter()
            .map(|index| account_identity(&accounts[*index]))
            .collect();

        let fresh = fetch_pool_accounts()?;
        let gone: Vec<&String> = chosen
            .iter()
            .filter(|wanted| {
                !fresh
                    .iter()
                    .any(|account| account_identity(account).eq_ignore_ascii_case(wanted))
            })
            .collect();
        if !gone.is_empty() {
            println!(
                "这几个号刚被占走了，重挑：{}",
                gone.iter()
                    .map(|name| name.as_str())
                    .collect::<Vec<_>>()
                    .join("、")
            );
            continue;
        }
        return Ok(chosen.join(","));
    }
}

fn fetch_pool_issued_proxy() -> Option<String> {
    let (base_url, key) = pool_config().ok()?;
    let output = std::process::Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "8",
            "-L",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "3",
        ])
        .arg("-H")
        .arg(format!("X-Codex-Pool-Token: {key}"))
        .arg(format!(
            "{}/x8Rk3Nq6Vd2/ping",
            base_url.trim_end_matches('/')
        ))
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    berth::agent_runtime::pool_issued_proxy_from_json(&String::from_utf8_lossy(&output.stdout))
}

/// 池子的地址和密钥，来源和 codext 一致：环境变量优先，其次
/// `CODEX_HOME/pool.json`。两边必须同一套，否则挑号问的是一个池子、跑起来连的是
/// 另一个。
fn pool_config() -> anyhow::Result<(String, String)> {
    let from_env = |name: &str| {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let home = std::env::var("CODEX_HOME")
        .map(std::path::PathBuf::from)
        .ok()
        .or_else(|| dirs::home_dir().map(|path| path.join(".codex")));
    let stored = home
        .and_then(|home| std::fs::read_to_string(home.join("pool.json")).ok())
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
    let pick = |name: &str, env: &str| {
        from_env(env).or_else(|| {
            stored
                .as_ref()
                .and_then(|value| value[name].as_str())
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
    };
    match (
        pick("base_url", "CODEXT_POOL_URL"),
        pick("key", "CODEXT_POOL_KEY"),
    ) {
        (Some(base_url), Some(key)) => Ok((base_url, key)),
        _ => anyhow::bail!(
            "no credential pool configured: set CODEXT_POOL_URL and CODEXT_POOL_KEY, \
             or write them into CODEX_HOME/pool.json"
        ),
    }
}

/// Whether this provider takes its credentials from the codext pool.
///
/// Only Codex does: `CODEXT_POOL_*` is read by codext and by nothing else.
/// Kept as a named predicate so the refusal above and any future caller cannot
/// drift apart — and so it is testable without building a whole conversion.
fn leases_from_pool(slug: &str) -> bool {
    slug == "codex"
}

/// 把 `--account` 变成 codext 认得的两个环境变量。
///
/// **两个，不是一个。** `CODEXT_POOL_ACCOUNT` 说的是"这次要哪个号"，而
/// `CODEXT_POOL_DEVICE_ID` 决定服务端按哪条租约认人——codext 的 device_id 默认按
/// **工作目录**取（同一个项目反复调用复用同一条租约），而服务端的租约表在
/// device_id 上有唯一约束。只给账号不给 device_id 的话，同一个目录里开两个点不同
/// 号的会话会撞在同一条租约行上，互相把对方顶掉——那正是"指定账号影响了别的会话"。
///
/// device_id 里塞的是账号的摘要而不是账号本身：这个值会发到服务端、显示在后台
/// 界面上，而账号是邮箱。
///
/// 只动子进程的环境（`Command::env`），当前 shell 和别的会话都不受影响。
fn with_pool_account(spec: LaunchSpec, account: Option<&str>) -> LaunchSpec {
    let Some(account) = account.map(str::trim).filter(|value| !value.is_empty()) else {
        return spec;
    };
    spec.with_env("CODEXT_POOL_ACCOUNT", account).with_env(
        "CODEXT_POOL_DEVICE_ID",
        format!("{}-{}", pool_device_id_base(), short_digest(account)),
    )
}

/// 这次启动的租约身份的前缀：沿用 codext 自己的默认（主机 + 工作目录），只在后面
/// 追加账号摘要。保持前缀一致，后台界面上还看得出这些会话来自同一台机器同一个项目。
fn pool_device_id_base() -> String {
    std::env::var("CODEXT_POOL_DEVICE_ID").unwrap_or_else(|_| {
        let host = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_else(|_| "codext".to_string());
        let workspace = std::env::current_dir()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "unknown".to_string());
        format!("{host}-{}", short_digest(&workspace))
    })
}

/// FNV-1a，和 codext 里那个同一套：够用、不引依赖，也不是安全边界。
fn short_digest(value: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Why this launch is not going to happen, decided before anything is printed.
///
/// `None` means it will. Everything here is a pure function of the conversion
/// and the resolved spec, which is the point: the JSON envelope is printed
/// first and has to be able to say `ok: false`, and it can only do that if the
/// decision is available before the printing rather than made afterwards inside
/// [`run_launch`]. One invocation, one machine-readable object, and an `ok`
/// that means what the exit code means.
///
/// Whether the agent is on `PATH` is included; whether it *starts* is not,
/// because that is not knowable without starting it.
fn launch_blocker(
    provider: &dyn Provider,
    result: &ConversionResult,
    spec: &LaunchSpec,
    launch: &LaunchRequest,
    json_mode: bool,
) -> Option<String> {
    if json_mode && !launch.dry_run {
        return Some(
            "--json cannot be combined with an interactive --launch because process startup \
             cannot be represented as a completed JSON result; use --launch-dry-run to inspect \
             the managed launch"
                .to_string(),
        );
    }

    // A hole in the conversation blocks rather than warns: the agent would
    // start missing history and neither it nor the user would be told. Every
    // grade above this one is a degraded *rendering* of a whole conversation,
    // which is survivable — and since `Fidelity` is ordered best-first, `>=`
    // is "at least this bad" rather than "at least this good".
    //
    // `effective_fidelity` rather than `fidelity`, and the difference is not
    // cosmetic: `fidelity` is the writer's own claim, and a writer that
    // under-reports is exactly the case a refusal exists to survive. When the
    // read-back verifier independently derived a worse grade, the session it
    // examined is the session about to be resumed.
    let grade = result.effective_fidelity();
    if grade >= Fidelity::HistoryIncomplete && !launch.anyway {
        let mut refusal = format!("refusing to launch — {}.", grade.describe());
        // The grade names the category; the losses name the capsules, the
        // counts, and the vendor that sealed them, which is what the user can
        // act on. Only the losses that forced this grade are worth printing
        // here — a dropped-reasoning note alongside a missing-history refusal
        // reads as though the two were comparable.
        for loss in result
            .losses
            .iter()
            .filter(|loss| loss.grade >= Fidelity::HistoryIncomplete)
        {
            refusal.push(' ');
            refusal.push_str(&loss.note);
        }
        // The writer's loss list is what those notes come from, so a refusal
        // driven by the verifier alone would otherwise arrive with no reason
        // attached — and the disagreement is itself the finding.
        if let Some(disagreement) = result.fidelity_disagreement() {
            refusal.push(' ');
            refusal.push_str(&disagreement);
        }
        refusal.push_str(" Pass --launch-anyway to start it regardless.");
        return Some(refusal);
    }

    // A dry run is allowed to describe a launch of an agent that is not
    // installed yet — checking exactly that is one of the things it is for.
    if !launch.dry_run && spec.program_path().is_none() {
        return Some(format!(
            "{} is not installed: `{}` is not on PATH. The session was converted and \
             written; install the agent, then rerun this AGS command. No unmanaged agent \
             was started",
            provider.name(),
            spec.program
        ));
    }
    if !launch.dry_run && (!std::io::stdin().is_terminal() || !std::io::stdout().is_terminal()) {
        return Some(
            "an interactive AGS launch requires a real terminal on stdin and stdout. The session \
             was converted and written; no agent was started."
                .to_string(),
        );
    }
    None
}

/// Start the target agent on the session the conversion just wrote.
///
/// Every reason not to start it has already been decided by
/// [`launch_blocker`], so reaching this function means the launch is happening
/// (or being described, under `--launch-dry-run`).
fn run_launch(
    provider: &dyn Provider,
    result: &ConversionResult,
    spec: LaunchSpec,
    launch: &LaunchRequest,
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let written = result
        .written
        .as_ref()
        .expect("a launched conversion is never a dry run");

    if spec.targeting() == SessionTargeting::NotTargeted {
        launch_line(
            json_mode,
            &format!(
                "{} {} has no way to be pointed at a specific session, so it will start \
                 without resuming the converted one.",
                "⚠".yellow(),
                provider.name()
            ),
        );
        for path in &written.paths {
            launch_line(
                json_mode,
                &format!("  Converted session: {}", path.display()),
            );
        }
    }

    if launch.dry_run {
        launch_line(json_mode, &spec.display());
        return Ok(ExitCode::SUCCESS);
    }

    launch_agent(&spec)
}

/// Emit a launch-time line, unless the JSON envelope already carries it.
///
/// Under `--json` the same information is in `launch_command` and
/// `launch_targets_session`, so printing it again would either corrupt stdout
/// for the callers who asked for parseable output or duplicate it on stderr.
fn launch_line(json_mode: bool, line: &str) {
    if !json_mode {
        println!("{line}");
    }
}

/// Replace this process with the Agent, in the very shell AGS was started from.
///
/// AGS deliberately owns no terminal of its own: the Agent inherits this PTY
/// unchanged, so nothing re-emulates the terminal underneath it.
#[cfg(unix)]
fn launch_agent(spec: &LaunchSpec) -> anyhow::Result<ExitCode> {
    use std::os::unix::process::CommandExt;

    // exec discards anything still buffered, including the written paths.
    let _ = std::io::stdout().flush();
    let error = spec.command().exec();
    Err(anyhow::anyhow!(
        "failed to start `{}`: {error}",
        spec.program
    ))
}

#[cfg(not(unix))]
fn launch_agent(spec: &LaunchSpec) -> anyhow::Result<ExitCode> {
    let _ = std::io::stdout().flush();
    let status = spec
        .command()
        .status()
        .map_err(|error| anyhow::anyhow!("failed to start `{}`: {error}", spec.program))?;
    // A signal death carries no code; reporting it as success would tell a
    // script the session ended cleanly when it was killed.
    Ok(status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .map_or(ExitCode::FAILURE, ExitCode::from))
}

fn cmd_list(
    provider_filter: Option<&str>,
    workspace_filter: Option<&str>,
    all_workspaces: bool,
    limit: usize,
    sort: &str,
    json_mode: bool,
    enrich_fs: bool,
) -> anyhow::Result<()> {
    let registry = ProviderRegistry::default_registry();
    let installed = registry.installed_providers();
    let provider_filter_slug = provider_filter
        .and_then(|filter| registry.find_by_alias(filter).map(|p| p.slug().to_string()))
        .or_else(|| provider_filter.map(|filter| filter.to_ascii_lowercase()));

    /// The shape [`berth::listing_cache`] stores, from its point of view.
    ///
    /// Bump on any change to `SessionSummary` that changes what a field *means*
    /// as well as any change to which fields exist — the cache holds an opaque
    /// string and cannot see either. Rows written under another number are
    /// dropped rather than read.
    const LIST_ROW_VERSION: u32 = 7;

    #[derive(Debug, serde::Serialize, serde::Deserialize)]
    struct SessionSummary {
        session_id: String,
        provider: String,
        title: Option<String>,
        native_name: Option<String>,
        messages: usize,
        workspace: Option<PathBuf>,
        started_at: Option<i64>,
        last_active_at: Option<i64>,
        file_size_bytes: u64,
        unique_user_messages: usize,
        avg_agent_response_chars: f64,
        /// `None` where nothing could count them; see `ListItem::tool_uses`.
        tool_uses: Option<usize>,
        path: PathBuf,
    }

    /// Where a row came from, so a run writes back only what it read.
    enum RowSource {
        /// Answered from the cache. Its file was not opened.
        Cached,
        /// Read from the file, which did not change while it was being read.
        Read(Stamp),
        /// Read from the file, with nothing to bind a cached row to: the file
        /// carried no stamp, or it changed underneath the read. Caching it
        /// would key this row to bytes it does not describe.
        Uncacheable,
    }

    impl SessionSummary {
        fn recency_value(&self) -> i64 {
            self.last_active_at.or(self.started_at).unwrap_or(0)
        }

        fn file_size_kb_rounded(&self) -> u64 {
            ((self.file_size_bytes as f64) / 1024.0).round() as u64
        }

        fn file_size_display(&self) -> String {
            format_with_commas(self.file_size_kb_rounded())
        }

        fn avg_agent_chars_rounded(&self) -> u64 {
            self.avg_agent_response_chars.round() as u64
        }

        fn avg_agent_chars_display(&self) -> String {
            format_with_commas(self.avg_agent_chars_rounded())
        }

        fn started_at_display(&self) -> String {
            self.started_at
                .and_then(chrono::DateTime::<Utc>::from_timestamp_millis)
                .map(|dt| {
                    dt.with_timezone(&Local)
                        .format("%Y-%m-%d %H:%M")
                        .to_string()
                })
                .unwrap_or_else(|| "-".to_string())
        }

        fn last_active_display(&self, now_millis: i64) -> String {
            self.last_active_at
                .map(|timestamp| format_relative_age(timestamp, now_millis))
                .unwrap_or_else(|| "-".to_string())
        }

        fn to_list_item(&self, enrich_fs: bool) -> ListItem {
            let (workspace_name, workspace_name_source) =
                responses::workspace_name_from_path(self.workspace.as_ref());
            let repo_name = if enrich_fs {
                self.workspace
                    .as_ref()
                    .and_then(|ws| berth::discovery::repo_name_from_path(ws))
            } else {
                None
            };
            ListItem {
                schema_version: responses::SCHEMA_VERSION,
                session_id: self.session_id.clone(),
                provider: self.provider.clone(),
                title: self.title.clone(),
                native_name: self.native_name.clone(),
                messages: self.messages,
                workspace: self.workspace.as_ref().map(|w| w.display().to_string()),
                started_at: self.started_at,
                last_active_at: self.last_active_at,
                file_size_bytes: self.file_size_bytes,
                file_size_kb: self.file_size_kb_rounded(),
                unique_user_messages: self.unique_user_messages,
                avg_agent_response_chars: self.avg_agent_response_chars,
                avg_agent_response_chars_rounded: self.avg_agent_chars_rounded(),
                tool_uses: self.tool_uses,
                path: self.path.display().to_string(),
                workspace_name,
                workspace_name_source,
                repo_name,
            }
        }
    }

    fn expand_tilde_path(value: &str) -> PathBuf {
        if let Some(rest) = value.strip_prefix("~/")
            && let Some(home) = dirs::home_dir()
        {
            home.join(rest)
        } else {
            PathBuf::from(value)
        }
    }

    fn system_time_to_epoch_millis(time: std::time::SystemTime) -> Option<i64> {
        time.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|dur| i64::try_from(dur.as_millis()).ok())
    }

    fn file_mtime_millis(path: &Path) -> i64 {
        path.metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(system_time_to_epoch_millis)
            .unwrap_or(0)
    }

    fn file_last_activity_millis(path: &Path) -> Option<i64> {
        path.metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(system_time_to_epoch_millis)
    }

    fn session_activity_millis(
        session: &berth::model::CanonicalSession,
        path: &Path,
    ) -> Option<i64> {
        let conversation_activity = session
            .ended_at
            .or_else(|| {
                session
                    .messages
                    .iter()
                    .filter_map(|msg| msg.timestamp)
                    .max()
            })
            .or(session.started_at);
        let file_activity = file_last_activity_millis(path);
        match (conversation_activity, file_activity) {
            (Some(conversation), Some(file)) => Some(conversation.max(file)),
            (Some(conversation), None) => Some(conversation),
            (None, Some(file)) => Some(file),
            (None, None) => None,
        }
    }

    fn format_relative_age(timestamp_millis: i64, now_millis: i64) -> String {
        let (delta_millis, suffix) = if now_millis >= timestamp_millis {
            (now_millis.saturating_sub(timestamp_millis), "ago")
        } else {
            (timestamp_millis.saturating_sub(now_millis), "from now")
        };
        let total_seconds = u64::try_from(delta_millis / 1000).unwrap_or(0);
        let days = total_seconds / 86_400;
        let hours = (total_seconds % 86_400) / 3_600;
        let minutes = (total_seconds % 3_600) / 60;
        let seconds = total_seconds % 60;
        format!("{days}d {hours:02}h {minutes:02}m {seconds:02}s {suffix}")
    }

    fn format_with_commas(value: u64) -> String {
        let s = value.to_string();
        let mut out = String::with_capacity(s.len() + (s.len() / 3));
        for (i, ch) in s.chars().rev().enumerate() {
            if i > 0 && i % 3 == 0 {
                out.push(',');
            }
            out.push(ch);
        }
        out.chars().rev().collect()
    }

    /// Collapse a native name to a single line and clamp its display width.
    fn truncate_display_name(name: &str, max_len: usize) -> String {
        let collapsed: String = name.split_whitespace().collect::<Vec<_>>().join(" ");
        if max_len == 0 || collapsed.chars().count() <= max_len {
            return collapsed;
        }
        let keep = max_len.saturating_sub(1);
        let truncated: String = collapsed.chars().take(keep).collect();
        format!("{truncated}…")
    }

    fn codex_tool_uses_from_file(path: &Path) -> usize {
        let Ok(file) = std::fs::File::open(path) else {
            return 0;
        };
        let reader = BufReader::new(file);
        let mut count: usize = 0;

        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                continue;
            };
            if entry.get("type").and_then(|v| v.as_str()) != Some("response_item") {
                continue;
            }
            let payload_type = entry
                .pointer("/payload/type")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if matches!(payload_type, "function_call" | "custom_tool_call") {
                count = count.saturating_add(1);
            }
            if let Some(content) = entry.pointer("/payload/content").and_then(|v| v.as_array()) {
                count = count.saturating_add(
                    content
                        .iter()
                        .filter(|block| {
                            block.get("type").and_then(|v| v.as_str()) == Some("tool_use")
                        })
                        .count(),
                );
            }
        }

        count
    }

    fn gemini_tool_uses_from_file(path: &Path) -> usize {
        let Ok(content) = std::fs::read_to_string(path) else {
            return 0;
        };
        let Ok(root) = serde_json::from_str::<serde_json::Value>(&content) else {
            return 0;
        };
        let mut count: usize = 0;
        if let Some(messages) = root.get("messages").and_then(|v| v.as_array()) {
            for msg in messages {
                if let Some(parts) = msg.get("content").and_then(|v| v.as_array()) {
                    count = count.saturating_add(
                        parts
                            .iter()
                            .filter(|part| {
                                part.get("type").and_then(|v| v.as_str()) == Some("tool_use")
                            })
                            .count(),
                    );
                }
                if let Some(tool_calls) = msg.get("toolCalls").and_then(|v| v.as_array()) {
                    count = count.saturating_add(tool_calls.len());
                }
            }
        }
        count
    }

    fn claude_tool_uses_from_file(path: &Path) -> usize {
        let Ok(file) = std::fs::File::open(path) else {
            return 0;
        };
        let reader = BufReader::new(file);
        let mut count: usize = 0;

        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                continue;
            };
            if let Some(content) = entry.pointer("/message/content").and_then(|v| v.as_array()) {
                count = count.saturating_add(
                    content
                        .iter()
                        .filter(|block| {
                            block.get("type").and_then(|v| v.as_str()) == Some("tool_use")
                        })
                        .count(),
                );
            }
        }

        count
    }

    fn factory_tool_uses_from_file(path: &Path) -> usize {
        let Ok(file) = std::fs::File::open(path) else {
            return 0;
        };
        let reader = BufReader::new(file);
        let mut count: usize = 0;

        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                continue;
            };
            if entry.get("type").and_then(|v| v.as_str()) != Some("message") {
                continue;
            }
            if let Some(content) = entry.pointer("/message/content").and_then(|v| v.as_array()) {
                count = count.saturating_add(
                    content
                        .iter()
                        .filter(|block| {
                            matches!(
                                block.get("type").and_then(|v| v.as_str()),
                                Some("tool_use")
                                    | Some("tool_call")
                                    | Some("function_call")
                                    | Some("custom_tool_call")
                            )
                        })
                        .count(),
                );
            }
            if let Some(tool_calls) = entry
                .pointer("/message/toolCalls")
                .and_then(|v| v.as_array())
            {
                count = count.saturating_add(tool_calls.len());
            }
        }

        count
    }

    /// Scan a source file for tool uses, for the providers that have a scanner.
    ///
    /// `None` means "there is no scanner for this provider", which is not the
    /// same claim as `Some(0)`. The arm used to be `_ => 0`, so the seventeen
    /// providers with no scanner reported zero tool uses for every session they
    /// have ever had. A count nothing produced is not a count.
    ///
    /// The wildcard stays, because this matches on a provider slug rather than
    /// on an enum and no exhaustiveness is available to enforce; what changed
    /// is that it now returns the absence rather than inventing a number.
    fn tool_uses_from_source_file(provider_slug: &str, path: &Path) -> Option<usize> {
        match provider_slug {
            "codex" => Some(codex_tool_uses_from_file(path)),
            "gemini" => Some(gemini_tool_uses_from_file(path)),
            "claude-code" => Some(claude_tool_uses_from_file(path)),
            "factory" => Some(factory_tool_uses_from_file(path)),
            _ => None,
        }
    }

    fn message_count_style(message_count: usize) -> Style {
        let style_str = if message_count >= 200 {
            "bold bright_cyan"
        } else if message_count >= 50 {
            "bold cyan"
        } else if message_count >= 10 {
            "bold blue"
        } else {
            "bold dim"
        };
        Style::parse(style_str).unwrap_or_default()
    }

    fn last_active_style(last_active_at: Option<i64>, now_millis: i64) -> Style {
        let Some(last_active_at) = last_active_at else {
            return Style::parse("dim").unwrap_or_default();
        };
        let age_seconds =
            u64::try_from(now_millis.saturating_sub(last_active_at).max(0) / 1000).unwrap_or(0);
        let style_str = if age_seconds < 3_600 {
            "bold bright_green"
        } else if age_seconds < 86_400 {
            "bold green"
        } else if age_seconds < 604_800 {
            "bold yellow"
        } else if age_seconds < 2_592_000 {
            "bold magenta"
        } else {
            "bold dim"
        };
        Style::parse(style_str).unwrap_or_default()
    }

    fn provider_display(provider: &str) -> &str {
        match provider {
            "claude-code" => "Claude Code",
            "codex" => "Codex",
            "gemini" => "Gemini",
            "cursor" => "Cursor",
            "cline" => "Cline",
            "aider" => "Aider",
            "amp" => "Amp",
            "opencode" => "OpenCode",
            "chatgpt" => "ChatGPT",
            "clawdbot" => "ClawdBot",
            "vibe" => "Vibe",
            "factory" => "Factory",
            "openclaw" => "OpenClaw",
            "pi-agent" => "Pi-Agent",
            "kiro" => "Kiro CLI",
            "grok" => "Grok Build",
            _ => provider,
        }
    }

    fn normalize_user_message_for_uniqueness(content: &str) -> Option<String> {
        let normalized = content.split_whitespace().collect::<Vec<_>>().join(" ");
        if normalized.is_empty() {
            None
        } else {
            Some(normalized)
        }
    }

    fn session_metrics(
        provider_slug: &str,
        session: &berth::model::CanonicalSession,
        path: &Path,
    ) -> (u64, usize, f64, Option<usize>) {
        let file_size_bytes = path.metadata().map(|meta| meta.len()).unwrap_or(0);

        let mut unique_user_messages: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut assistant_chars_total: usize = 0;
        let mut assistant_responses: usize = 0;
        let mut canonical_tool_uses: usize = 0;

        for msg in &session.messages {
            canonical_tool_uses = canonical_tool_uses.saturating_add(msg.tool_calls.len());

            if msg.role == berth::model::MessageRole::User
                && let Some(normalized) = normalize_user_message_for_uniqueness(&msg.content)
            {
                unique_user_messages.insert(normalized);
            }

            if msg.role == berth::model::MessageRole::Assistant {
                let char_count = msg.content.chars().count().saturating_add(
                    msg.tool_results
                        .iter()
                        .map(|result| result.content.chars().count())
                        .sum::<usize>(),
                );
                if char_count > 0 {
                    assistant_chars_total = assistant_chars_total.saturating_add(char_count);
                    assistant_responses = assistant_responses.saturating_add(1);
                }
            }
        }

        let avg_agent_response_chars = if assistant_responses > 0 {
            assistant_chars_total as f64 / assistant_responses as f64
        } else {
            0.0
        };

        // A non-zero canonical count is the count. A zero is ambiguous — most
        // flat readers never populate `tool_calls` at all — so it defers to the
        // provider's own scanner, and where there is no scanner the answer is
        // `None`: nothing here established that the session has no tool calls.
        let tool_uses = if canonical_tool_uses > 0 {
            Some(canonical_tool_uses)
        } else {
            tool_uses_from_source_file(provider_slug, path)
        };

        (
            file_size_bytes,
            unique_user_messages.len(),
            avg_agent_response_chars,
            tool_uses,
        )
    }

    fn build_summary(
        provider_slug: &str,
        path: PathBuf,
        session: berth::model::CanonicalSession,
    ) -> SessionSummary {
        let last_active_at = session_activity_millis(&session, &path);
        let (file_size_bytes, unique_user_messages, avg_agent_response_chars, tool_uses) =
            session_metrics(provider_slug, &session, &path);
        let native_name = berth::model::native_name_from_metadata(&session.metadata);

        SessionSummary {
            session_id: session.session_id,
            provider: provider_slug.to_string(),
            title: session.title,
            native_name,
            messages: session.messages.len(),
            workspace: session.workspace,
            started_at: session.started_at,
            last_active_at,
            file_size_bytes,
            unique_user_messages,
            avg_agent_response_chars,
            tool_uses,
            path,
        }
    }

    fn probe_limit_for_sort(limit: usize, sort: &str, workspace_scoped: bool) -> usize {
        if sort == "date" {
            // Cap expensive provider scans while preserving high confidence for
            // "most recent" results. Workspace-scoped lists can use a tighter cap.
            let multiplier = if workspace_scoped { 3 } else { 8 };
            std::cmp::max(limit.saturating_mul(multiplier), 30)
        } else {
            usize::MAX
        }
    }

    /// What a provider's on-disk layout says about the workspace a session
    /// belongs to.
    ///
    /// Three answers, not two, because "this layout encodes no workspace" is a
    /// different fact from "this layout encodes a different workspace". The
    /// `bool` this replaced returned `true` for both, so `true` meant "matches"
    /// for the two providers whose directory names are derived from a
    /// workspace path and "no opinion" for the other fifteen — and the only
    /// thing that could tell those two readings apart was a hardcoded list of
    /// the two slugs, consulted by the caller. Naming the third answer deletes
    /// the list: every provider without a workspace-derived layout reports
    /// [`WorkspaceHint::Unknown`] by falling off the end of the match, which is
    /// exactly what it means.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum WorkspaceHint {
        /// The layout places this session in the filtered workspace.
        Matches,
        /// The layout places this session in some other workspace.
        Differs,
        /// The layout says nothing about which workspace this session is from.
        Unknown,
    }

    fn workspace_path_hint(
        provider_slug: &str,
        path: &Path,
        workspace_filter: Option<&PathBuf>,
    ) -> WorkspaceHint {
        let Some(ws) = workspace_filter else {
            return WorkspaceHint::Unknown;
        };

        match provider_slug {
            "claude-code" => {
                let expected = berth::providers::claude_code::project_dir_key(ws.as_path());
                match path
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                {
                    Some(key) if key == expected => WorkspaceHint::Matches,
                    Some(_) => WorkspaceHint::Differs,
                    // No parent directory to read a project key from.
                    None => WorkspaceHint::Unknown,
                }
            }
            "gemini" => {
                // `tmp/<id>/chats/<file>` — the project directory is the
                // grandparent. Which layout named it, and whether that name or
                // the marker beside it answers, is the provider's to know:
                // testing for a 64-hex directory here reported `Unknown` for
                // every session a current Gemini writes, because 0.52.0 names
                // the directory with a registry slug.
                let by_directory = path.parent().and_then(|p| p.parent()).and_then(|dir| {
                    berth::providers::gemini::project_dir_matches(dir, ws.as_path())
                });
                // Neither marked nor hashed — but the file itself is a second
                // witness, and an independent one: Gemini stamps
                // `SHA256(projectRoot)` into every session header it writes
                // (`chatRecordingService.js:328`). Consulted only here, after
                // the directory has declined, because where the two can
                // disagree the directory is right — see
                // `gemini::session_workspace_hint`.
                //
                // This does not answer for a directory, and the `--workspace`
                // fast path below still refuses to classify a tree from the
                // part of it that happened to classify. It narrows which
                // *sessions* end up in the "workspace could not be determined"
                // count, which before this was every session in any project
                // directory whose marker was missing or unreadable.
                let resolved = by_directory.or_else(|| {
                    berth::providers::gemini::session_workspace_hint(path, ws.as_path())
                });
                match resolved {
                    Some(true) => WorkspaceHint::Matches,
                    Some(false) => WorkspaceHint::Differs,
                    None => WorkspaceHint::Unknown,
                }
            }
            _ => WorkspaceHint::Unknown,
        }
    }

    fn workspace_scoped_listed_sessions(
        provider_slug: &str,
        workspace_filter: Option<&PathBuf>,
    ) -> Option<SessionListing> {
        let ws = workspace_filter?;
        match provider_slug {
            "claude-code" => {
                // Reuse the provider's own resolver so this fast path cannot
                // drift from the env-var precedence the provider implements.
                let claude_home = berth::providers::claude_code::ClaudeCode::home_dir()?;
                let expected_dir = claude_home
                    .join("projects")
                    .join(berth::providers::claude_code::project_dir_key(ws.as_path()));

                let mut listing = SessionListing::default();
                for entry in read_dir_reporting(&expected_dir, &mut listing.unreadable) {
                    let path = entry.path();
                    if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("jsonl")
                    {
                        continue;
                    }
                    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    listing.sessions.push((stem.to_string(), path));
                }
                Some(listing)
            }
            "gemini" => {
                // Reuse the provider's own resolver so this fast path cannot
                // drift from the env-var precedence the provider implements.
                let gemini_home = berth::providers::gemini::Gemini::home_dir()?;
                let tmp_root = gemini_home.join("tmp");

                // One pass over `tmp/`, asking the provider about each project
                // directory, because a workspace can own two of them at once:
                // 0.52.0 migrates by *copying* the pre-0.52.0 `SHA256(ws)`
                // directory into its new slug directory and leaving the
                // original behind. Computing the hash path and stopping there
                // found the frozen copy and hid every session written since —
                // and on a machine with no pre-0.52.0 history it found nothing
                // at all.
                let mut listing = SessionListing::default();
                let mut chats_dirs: Vec<PathBuf> = Vec::new();
                let mut undetermined = false;
                for entry in read_dir_reporting(&tmp_root, &mut listing.unreadable) {
                    let dir = entry.path();
                    let chats = dir.join("chats");
                    if !chats.is_dir() {
                        continue;
                    }
                    match berth::providers::gemini::project_dir_matches(&dir, ws.as_path()) {
                        Some(true) => chats_dirs.push(chats),
                        Some(false) => {}
                        None => undetermined = true,
                    }
                }
                if undetermined {
                    // Hand the whole question to the provider, which will
                    // report its own failures; this scan's are its to find
                    // again rather than to double-report here.
                    //
                    // Any undetermined directory forces this, not just one
                    // that leaves no matches: answering from the directories
                    // that *did* classify would drop the rest without the
                    // caller ever counting them, so `--workspace` would go
                    // back to hiding sessions silently — the failure this
                    // whole path exists downstream of.
                    return None;
                }

                // Same acceptance rule as the provider, for the same reason:
                // gating on `.json` here hid every JSONL session from `list`
                // independently of the reader, so fixing one without the other
                // fixes nothing the user can see. `is_session_file_name` is the
                // provider's, so the two cannot drift apart again.
                //
                // Keyed by the *file* id rather than the session id the body
                // declares, because this fast path exists to avoid opening the
                // files at all. A migrated session is `session-<ts>-<id8>.json`
                // and `session-<ts>-<id8>.jsonl`, which share that key, so the
                // pair still collapses to the `.jsonl`. The same key also
                // collapses the two copies a migration leaves of one session.
                let mut seen: std::collections::HashMap<String, usize> =
                    std::collections::HashMap::new();
                for chats_dir in &chats_dirs {
                    for entry in read_dir_reporting(chats_dir, &mut listing.unreadable) {
                        let path = entry.path();
                        if !path.is_file() {
                            continue;
                        }
                        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                            continue;
                        };
                        if !berth::providers::gemini::is_session_file_name(name) {
                            continue;
                        }
                        let session_id = name
                            .strip_prefix("session-")
                            .map(|rest| {
                                rest.strip_suffix(".jsonl")
                                    .or_else(|| rest.strip_suffix(".json"))
                                    .unwrap_or(rest)
                            })
                            .unwrap_or(name)
                            .to_string();
                        match seen.get(&session_id) {
                            Some(&index) => {
                                let live_is_jsonl = listing.sessions[index]
                                    .1
                                    .extension()
                                    .and_then(|e| e.to_str())
                                    == Some("jsonl");
                                if !live_is_jsonl
                                    && path.extension().and_then(|e| e.to_str()) == Some("jsonl")
                                {
                                    listing.sessions[index].1 = path;
                                }
                            }
                            None => {
                                seen.insert(session_id.clone(), listing.sessions.len());
                                listing.sessions.push((session_id, path));
                            }
                        }
                    }
                }
                Some(listing)
            }
            _ => None,
        }
    }

    let workspace_filter_explicit = workspace_filter.is_some();
    // `--all-workspaces` is the one way to reach an unfiltered listing. The
    // fallback below is what makes the working directory a *default* scope;
    // asking for every workspace has to skip it, not pass it a path that
    // happens to be a prefix of everything — `--workspace /` would also mark
    // the filter explicit, and an explicit filter drops the sessions whose
    // workspace could not be determined, which is the opposite of "everything".
    let workspace_filter = if all_workspaces {
        None
    } else {
        workspace_filter
            .map(expand_tilde_path)
            .or_else(|| std::env::current_dir().ok())
    };
    let workspace_scope = workspace_filter
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "all workspaces".to_string());
    let workspace_scope_label = if workspace_filter_explicit {
        "workspace project (--workspace)"
    } else if all_workspaces {
        "every workspace (--all-workspaces)"
    } else {
        "current working-directory project"
    };
    tracing::debug!(
        provider_filter = ?provider_filter_slug,
        workspace = %workspace_scope,
        scope = %workspace_scope_label,
        sort,
        limit,
        "listing sessions"
    );

    let mut sessions: Vec<SessionSummary> = Vec::new();
    let mut skipped: Vec<SkippedSession> = Vec::new();

    const LIST_PARSE_PARALLEL_THRESHOLD: usize = 256;

    /// What one candidate file became.
    ///
    /// Three outcomes, not two, for the reason [`WorkspaceHint`] has three
    /// answers: "the layout places this file in another workspace" is a
    /// measurement that answers the user's question, and "the reader could not
    /// open it" is a failure to measure anything. The `filter_map` this
    /// replaced returned `None` for both — `read_session(&path).ok()?` — so a
    /// file that could not be parsed left the listing by the same door as a
    /// file that was correctly excluded, and the listing had no way to tell the
    /// user which had happened. One unreadable file must not end the listing,
    /// so a failure is carried out as a value rather than raised.
    enum Candidate {
        /// Read, and belongs in the listing.
        Row(SessionSummary, RowSource),
        /// Excluded on purpose: this provider's layout places it elsewhere.
        Elsewhere,
        /// Found, claimed as a session, and unreadable.
        Unreadable(SkippedSession),
    }

    /// Read one candidate, keeping the reason when it cannot be read.
    fn classify_candidate(
        provider: &dyn Provider,
        provider_slug: &str,
        path: PathBuf,
        workspace_filter: Option<&PathBuf>,
        cached: &LoadedRows,
    ) -> Candidate {
        // Only a positive mismatch skips the parse. `Unknown` is not evidence,
        // so it must not act like one.
        if workspace_path_hint(provider_slug, &path, workspace_filter) == WorkspaceHint::Differs {
            return Candidate::Elsewhere;
        }
        // Taken before the read, and again after it. A row is bound to the
        // bytes it was derived from, so a file appended to *while* it was being
        // parsed has no stamp this row may be stored under: the pre-read stamp
        // names bytes the row already went past, and the post-read one names
        // bytes it never saw.
        let before = Stamp::of(&path);
        if let Some(stamp) = before
            && let Some((cached_stamp, row)) = cached.get_stale(&path)
        {
            match serde_json::from_str::<SessionSummary>(row) {
                Ok(mut summary) => {
                    if cached_stamp == stamp {
                        return Candidate::Row(summary, RowSource::Cached);
                    }
                    // The file only grew, and not by much. Everything the
                    // listing identifies a session by was fixed when it was
                    // written; only the activity time moved, and the stamp
                    // already carries it. See `reusable_after_growth` for what
                    // this trades away and how far.
                    if berth::listing_cache::reusable_after_growth(cached_stamp, stamp) {
                        summary.last_active_at = Some(stamp.mtime_millis);
                        summary.file_size_bytes = stamp.size;
                        return Candidate::Row(summary, RowSource::Cached);
                    }
                }
                Err(error) => {
                    // The row does not decide what is listed, so a row this
                    // build cannot read costs one parse and nothing else.
                    tracing::debug!(path = %path.display(), %error, "unreadable cached listing row");
                }
            }
        }
        match provider.read_session(&path) {
            Ok(session) => {
                let after = Stamp::of(&path);
                let source = match (before, after) {
                    (Some(before), Some(after)) if before == after => RowSource::Read(before),
                    _ => RowSource::Uncacheable,
                };
                Candidate::Row(build_summary(provider_slug, path, session), source)
            }
            Err(error) => Candidate::Unreadable(SkippedSession {
                provider: provider_slug.to_string(),
                path: path.display().to_string(),
                error: format!("{error}"),
            }),
        }
    }

    // Opened before the scan and written after it, because the parses it
    // replaces run in parallel and a `Connection` does not. A cache that will
    // not open is not a failure: `cached` stays empty, nothing is written back,
    // and every candidate is read — which is what this command did before the
    // cache existed.
    let mut cache = match berth::listing_cache::ListingCache::open(LIST_ROW_VERSION) {
        Ok(cache) => Some(cache),
        Err(error) => {
            tracing::debug!(%error, "listing cache unavailable; reading every session");
            None
        }
    };
    let cached = cache
        .as_ref()
        .and_then(|cache| match cache.load() {
            Ok(rows) => Some(rows),
            Err(error) => {
                tracing::debug!(%error, "cannot read the listing cache");
                None
            }
        })
        .unwrap_or_default();
    tracing::debug!(rows = cached.len(), "listing cache loaded");
    let mut fresh_rows: Vec<(PathBuf, Stamp, String)> = Vec::new();
    let mut reused_rows: Vec<PathBuf> = Vec::new();

    /// Route one classified candidate to the listing and to the cache.
    ///
    /// A closure would have to borrow four of this function's locals mutably at
    /// once; a fn taking them is the same code without that argument.
    fn accept(
        candidate: Candidate,
        sessions: &mut Vec<SessionSummary>,
        skipped: &mut Vec<SkippedSession>,
        fresh_rows: &mut Vec<(PathBuf, Stamp, String)>,
        reused_rows: &mut Vec<PathBuf>,
    ) {
        match candidate {
            Candidate::Row(summary, source) => {
                match source {
                    RowSource::Cached => reused_rows.push(summary.path.clone()),
                    RowSource::Read(stamp) => match serde_json::to_string(&summary) {
                        Ok(row) => fresh_rows.push((summary.path.clone(), stamp, row)),
                        Err(error) => {
                            // Not cacheable is not not-listable.
                            tracing::debug!(%error, "listing row could not be cached");
                        }
                    },
                    RowSource::Uncacheable => {}
                }
                sessions.push(summary);
            }
            Candidate::Elsewhere => {}
            Candidate::Unreadable(skip) => skipped.push(skip),
        }
    }

    for provider in &installed {
        tracing::debug!(provider = provider.slug(), "scanning provider for sessions");
        if let Some(filter_slug) = provider_filter_slug.as_deref()
            && provider.slug() != filter_slug
            && provider.cli_alias() != filter_slug
        {
            continue;
        }

        // Prefer list_sessions() for providers that store multiple sessions
        // in a single file/DB (avoids undercounting).
        let scoped_listed =
            workspace_scoped_listed_sessions(provider.slug(), workspace_filter.as_ref());
        if let Some(listing) = scoped_listed.or_else(|| provider.list_sessions()) {
            // The places this provider could not look, before anything is
            // truncated. They are not sessions and must not be subject to the
            // probe limit: a listing capped at 20 rows that silently drops the
            // one directory it was refused is the defect wearing a cap.
            for source in listing.unreadable {
                skipped.push(SkippedSession {
                    provider: provider.slug().to_string(),
                    path: source.path.display().to_string(),
                    error: source.error,
                });
            }

            let mut listed = listing.sessions;
            let probe_limit = probe_limit_for_sort(limit, sort, workspace_filter.is_some());
            if listed.len() > probe_limit {
                listed.sort_by_key(|(_, path)| std::cmp::Reverse(file_mtime_millis(path)));
                listed.truncate(probe_limit);
            }

            let provider_slug = provider.slug().to_string();
            let classify = |path: PathBuf| {
                classify_candidate(
                    *provider,
                    &provider_slug,
                    path,
                    workspace_filter.as_ref(),
                    &cached,
                )
            };
            let parsed: Vec<Candidate> = if listed.len() < LIST_PARSE_PARALLEL_THRESHOLD {
                listed
                    .into_iter()
                    .map(|(_session_id, path)| classify(path))
                    .collect()
            } else {
                listed
                    .into_par_iter()
                    .map(|(_session_id, path)| classify(path))
                    .collect()
            };
            for candidate in parsed {
                accept(
                    candidate,
                    &mut sessions,
                    &mut skipped,
                    &mut fresh_rows,
                    &mut reused_rows,
                );
            }
            continue;
        }

        let mut candidate_paths: Vec<PathBuf> = Vec::new();

        for root in provider.session_roots() {
            let mut unreadable = Vec::new();
            for entry in walkdir::WalkDir::new(&root).max_depth(4) {
                // A subtree the walker was refused used to leave by the same
                // door as a file that is not a session — `filter_map(Result::ok)`
                // — so a provider whose store had become unreadable reported
                // "no sessions" instead of saying so.
                let Some(entry) = walk_entry_reporting(entry, &mut unreadable) else {
                    continue;
                };
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path();
                // The provider's own rule for what it writes, not "every file
                // with a plausible extension". The latter is how ClawdBot's
                // `sessions.json`, Factory's `<sessionId>.settings.json` and
                // Vibe's `meta.json` were rendered as sessions with zero
                // messages.
                if !provider.is_session_path(path) {
                    continue;
                }

                if workspace_path_hint(provider.slug(), path, workspace_filter.as_ref())
                    == WorkspaceHint::Differs
                {
                    continue;
                }

                candidate_paths.push(path.to_path_buf());
            }
            for source in unreadable {
                skipped.push(SkippedSession {
                    provider: provider.slug().to_string(),
                    path: source.path.display().to_string(),
                    error: source.error,
                });
            }
        }

        let probe_limit = probe_limit_for_sort(limit, sort, workspace_filter.is_some());
        if candidate_paths.len() > probe_limit {
            candidate_paths.sort_by_key(|path| std::cmp::Reverse(file_mtime_millis(path)));
            candidate_paths.truncate(probe_limit);
        }

        let provider_slug = provider.slug().to_string();
        let classify = |path: PathBuf| {
            classify_candidate(
                *provider,
                &provider_slug,
                path,
                workspace_filter.as_ref(),
                &cached,
            )
        };
        let parsed: Vec<Candidate> = if candidate_paths.len() < LIST_PARSE_PARALLEL_THRESHOLD {
            candidate_paths.into_iter().map(classify).collect()
        } else {
            candidate_paths.into_par_iter().map(classify).collect()
        };
        for candidate in parsed {
            accept(
                candidate,
                &mut sessions,
                &mut skipped,
                &mut fresh_rows,
                &mut reused_rows,
            );
        }
    }

    // After the scan, and never in its way. Everything below this point renders
    // rows that are already in hand, so a cache that refuses to be written
    // costs the next listing a re-read and costs this one nothing.
    if let Some(cache) = cache.as_mut() {
        if let Err(error) = cache.store(&fresh_rows) {
            tracing::debug!(%error, rows = fresh_rows.len(), "cannot write the listing cache");
        }
        if let Err(error) = cache.touch(&reused_rows) {
            tracing::debug!(%error, rows = reused_rows.len(), "cannot refresh the listing cache");
        }
    }
    tracing::debug!(
        read = fresh_rows.len(),
        reused = reused_rows.len(),
        "listing cache accounting"
    );

    // Sessions no source could place in *any* workspace, counted per provider.
    //
    // Two independent sources can place a session: the workspace its reader
    // recorded, and the provider's on-disk layout. Either saying "this one is
    // in the filtered workspace" keeps it; either saying "this one is
    // elsewhere", with nothing contradicting it, drops it. When both come back
    // `Unknown` the session is *unclassified*, which is not the same as
    // disqualified, and the previous filter collapsed the two: it kept a
    // session only if it had a recorded workspace or its provider appeared in
    // a two-name allowlist. Since the filter falls back to the working
    // directory when `--workspace` is absent, that made every session with no
    // recorded workspace unlistable everywhere — permanently for the four
    // providers that never record one, and per-session for the thirteen whose
    // source file may not carry a `cwd`.
    //
    // What an unclassified session should do depends on whether the user
    // actually asked a workspace question. With an explicit `--workspace X`
    // they did, and "we cannot tell whether this is in X" is not an answer to
    // it, so the session stays out — but the exclusion is now reported instead
    // of silent. Without the flag they asked for a list; the working directory
    // is a default scope, not a claim, and answering it by deleting everything
    // unmeasurable is the silent-default failure this codebase reports `null`
    // to avoid everywhere else.
    let mut unclassified: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    if let Some(filter) = workspace_filter.as_ref() {
        sessions.retain(|s| {
            let recorded = s.workspace.as_ref().map(|w| w.starts_with(filter));
            let hint = workspace_path_hint(&s.provider, &s.path, Some(filter));
            match (recorded, hint) {
                (_, WorkspaceHint::Matches) | (Some(true), _) => true,
                (Some(false), _) | (_, WorkspaceHint::Differs) => false,
                (None, WorkspaceHint::Unknown) => {
                    *unclassified.entry(s.provider.clone()).or_default() += 1;
                    !workspace_filter_explicit
                }
            }
        });
    }

    // Say so. A filter that removes what it could not classify, without
    // mentioning it, is indistinguishable from a provider having no sessions.
    if workspace_filter_explicit && !unclassified.is_empty() {
        let total: usize = unclassified.values().sum();
        let providers: Vec<&str> = unclassified.keys().map(String::as_str).collect();
        eprintln!(
            "{} {total} session(s) hidden by --workspace: their workspace could not be \
             determined ({}). Run without --workspace to include them.",
            "⚠".yellow(),
            providers.join(", ")
        );
    }

    // Say so here too, and for the same reason: a listing that is short because
    // some of it would not parse looks exactly like a listing that is short.
    //
    // # Why stderr, and why only without `--json`
    //
    // stdout is this command's data channel — `--json` callers parse it, and
    // `list` already sends its other two diagnostics (a store that would not
    // open, and sessions hidden by `--workspace`) to stderr. Under `--json` the
    // envelope carries every one of these facts in full, so repeating them on
    // stderr would only duplicate the document, which is the argument
    // [`launch_line`] already makes for the launch line. Under plain `list`
    // there is no envelope, so stderr is the only place left.
    //
    // # Why a count, then examples, then a number
    //
    // The count is the fact that changes what the user believes about the list
    // they just read. The reasons are what make it actionable. Printing every
    // reason is not: a provider whose reader has broken will produce one line
    // per session and bury the listing it was supposed to annotate, so three
    // are shown and the rest are counted, with `--json` named as the place that
    // holds all of them. One broken file is under the cap and names itself,
    // which is the case a user most needs the path for.
    const SKIPPED_EXAMPLES: usize = 3;
    if !skipped.is_empty() && !json_mode {
        let mut by_provider: std::collections::BTreeMap<&str, usize> =
            std::collections::BTreeMap::new();
        for skip in &skipped {
            *by_provider.entry(skip.provider.as_str()).or_default() += 1;
        }
        let counts: Vec<String> = by_provider
            .iter()
            .map(|(provider, count)| format!("{provider}: {count}"))
            .collect();
        eprintln!(
            "{} {} path(s) could not be read; any sessions in them are missing from this \
             listing ({}).",
            "⚠".yellow(),
            skipped.len(),
            counts.join(", ")
        );
        for skip in skipped.iter().take(SKIPPED_EXAMPLES) {
            eprintln!("  {} — {}", skip.path, skip.error);
        }
        if skipped.len() > SKIPPED_EXAMPLES {
            eprintln!(
                "  … and {} more; `berth convert list --json` reports every one.",
                skipped.len() - SKIPPED_EXAMPLES
            );
        }
    }

    let mut sessions_by_provider: std::collections::BTreeMap<String, Vec<SessionSummary>> =
        std::collections::BTreeMap::new();
    for session in sessions {
        sessions_by_provider
            .entry(session.provider.clone())
            .or_default()
            .push(session);
    }

    for provider_sessions in sessions_by_provider.values_mut() {
        match sort {
            "date" => provider_sessions.sort_by_key(|s| std::cmp::Reverse(s.recency_value())),
            "messages" => provider_sessions.sort_by(|a, b| {
                b.messages
                    .cmp(&a.messages)
                    .then_with(|| b.recency_value().cmp(&a.recency_value()))
            }),
            "provider" => provider_sessions.sort_by_key(|s| std::cmp::Reverse(s.recency_value())),
            other => {
                return Err(anyhow::anyhow!(
                    "Unknown sort field '{other}'. Expected one of: date, messages, provider."
                ));
            }
        }
        provider_sessions.truncate(limit);
    }

    let non_empty_group_count = sessions_by_provider
        .values()
        .filter(|sessions| !sessions.is_empty())
        .count();
    let total_sessions_kept: usize = sessions_by_provider.values().map(Vec::len).sum();
    tracing::debug!(
        providers = non_empty_group_count,
        sessions = total_sessions_kept,
        sort,
        limit,
        "list sessions complete"
    );

    if json_mode {
        let mut items: Vec<ListItem> = Vec::new();
        for sessions in sessions_by_provider.values() {
            for session in sessions {
                items.push(session.to_list_item(enrich_fs));
            }
        }
        let envelope = ListEnvelope::new(items, skipped);
        println!("{}", serde_json::to_string_pretty(&envelope)?);
    } else {
        if non_empty_group_count == 0 {
            println!(
                "No sessions found for {} {}. Run {} to check provider status.",
                workspace_scope_label.cyan(),
                workspace_scope.cyan(),
                "berth convert providers".cyan(),
            );
            return Ok(());
        }

        let console = Console::new();
        console.print(&format!(
            "[bold cyan]Project-scoped sessions[/] for [bold]{workspace_scope}[/]"
        ));
        console.print(&format!("[dim]Scope:[/] [bold]{workspace_scope_label}[/]"));
        // "Project-scoped" is a claim, and it is not true of every row here:
        // some readers cannot tell which workspace a session came from, and
        // those are shown rather than dropped. Say which ones, so the heading
        // is not read as a measurement nobody made.
        let unplaced_shown: usize = sessions_by_provider
            .values()
            .flatten()
            .filter(|s| s.workspace.is_none())
            .count();
        if unplaced_shown > 0 {
            console.print(&format!(
                "[dim]Includes[/] [bold]{unplaced_shown}[/] [dim]session(s) that record no \
                 workspace — shown because nothing places them outside this project.[/]"
            ));
        }
        console.print(&format!(
            "[dim]Showing up to[/] [bold]{limit}[/] [dim]most recent sessions per provider[/]"
        ));

        let now_millis = Utc::now().timestamp_millis();

        for (provider_slug, provider_sessions) in &sessions_by_provider {
            if provider_sessions.is_empty() {
                continue;
            }

            let provider = provider_display(provider_slug);
            console.print(&format!(
                "[bold]{}[/]: {} session(s)",
                provider,
                provider_sessions.len()
            ));

            let mut table = Table::new()
                .title(format!(
                    "Top {} Most Recently Active {} Sessions in This Project",
                    provider_sessions.len(),
                    provider
                ))
                .header_style(Style::parse("bold black on bright_white").unwrap_or_default())
                .border_style(Style::parse("cyan").unwrap_or_default())
                .with_column(Column::new("#").justify(JustifyMethod::Right).width(3))
                .with_column(Column::new("Session ID").min_width(36))
                .with_column(Column::new("Name").justify(JustifyMethod::Left).width(24))
                .with_column(Column::new("Msgs").justify(JustifyMethod::Right).width(6))
                .with_column(
                    Column::new("Size KB")
                        .justify(JustifyMethod::Right)
                        .width(8),
                )
                .with_column(
                    Column::new("Unique Users")
                        .justify(JustifyMethod::Right)
                        .width(12),
                )
                .with_column(
                    Column::new("Agent Avg Chars")
                        .justify(JustifyMethod::Right)
                        .width(15),
                )
                .with_column(
                    Column::new("Tool Uses")
                        .justify(JustifyMethod::Right)
                        .width(10),
                )
                .with_column(
                    Column::new("Started")
                        .justify(JustifyMethod::Left)
                        .width(16),
                )
                .with_column(
                    Column::new("Last Active")
                        .justify(JustifyMethod::Left)
                        .min_width(22),
                );

            for (idx, s) in provider_sessions.iter().enumerate() {
                let rank = (idx + 1).to_string();
                let session_id = s.session_id.as_str();
                let native_name = s
                    .native_name
                    .as_deref()
                    .map(|name| truncate_display_name(name, 22))
                    .unwrap_or_default();
                let messages = s.messages.to_string();
                let messages_cell_style = message_count_style(s.messages);
                let size_kb = s.file_size_display();
                let unique_users = format_with_commas(s.unique_user_messages as u64);
                let avg_agent = s.avg_agent_chars_display();
                // `?` rather than `0`: no provider scanner could count these,
                // and a column of zeroes reads as "this agent uses no tools".
                let tool_uses = s
                    .tool_uses
                    .map_or_else(|| "?".to_string(), |n| format_with_commas(n as u64));
                let started = s.started_at_display();
                let last_active = s.last_active_display(now_millis);
                let last_active_cell_style = last_active_style(s.last_active_at, now_millis);
                table.add_row(Row::new(vec![
                    Cell::new(rank.as_str()),
                    Cell::new(session_id),
                    Cell::new(native_name.as_str()),
                    Cell::new(messages.as_str()).style(messages_cell_style),
                    Cell::new(size_kb.as_str()),
                    Cell::new(unique_users.as_str()),
                    Cell::new(avg_agent.as_str()),
                    Cell::new(tool_uses.as_str()),
                    Cell::new(started.as_str()),
                    Cell::new(last_active.as_str()).style(last_active_cell_style),
                ]));
            }

            console.print_renderable(&table);
        }
        console
            .print("[dim]Tip:[/] run [bold]berth convert info <session-id>[/] for full metadata.");
    }

    Ok(())
}

/// What `info` should say about the conversation itself, beyond the counts.
///
/// One struct rather than three more parameters: they arrive together from one
/// command, they are only ever read together, and threading them separately is
/// what pushed this function past what a reader can hold at once.
struct TranscriptRequest {
    /// Show the last few turns (`--peek`).
    peek: bool,
    /// How many trailing turns; implies `peek`.
    peek_lines: Option<usize>,
    /// Emit the user's own turns, head and tail (`--digest`).
    digest: bool,
}

fn cmd_info(
    argument: &str,
    json_mode: bool,
    enrich_fs: bool,
    source: Option<String>,
    from: Option<String>,
    transcript: &TranscriptRequest,
) -> anyhow::Result<()> {
    let TranscriptRequest {
        peek,
        peek_lines,
        digest,
    } = *transcript;
    let registry = ProviderRegistry::default_registry();

    // A path and an ID are told apart by the filesystem, as the help states: an
    // argument that names an existing file is a path, anything else is an ID.
    // The rule cannot be syntactic, because a Codex session ID *is*
    // `2026/07/27/rollout-…` and a rule about separators would eat it.
    //
    // Routing a path through `SourceHint::Path` also fixes what an ID lookup
    // did with one. `Codex::owns_session` joins the argument onto its sessions
    // directory, and joining an absolute path discards the left side — so a
    // Claude transcript handed to `info` as a path resolved as *Codex*, was
    // parsed by the Codex reader, and reported `provider: "codex"` with zero
    // messages for an 18-message session.
    let as_path = Path::new(argument);
    let path_argument = (as_path.is_file() || as_path.parent().is_some_and(Path::is_file))
        .then(|| as_path.to_path_buf());

    // `--from` forces the reader. Resolved up front so an unknown slug fails
    // before anything is parsed, and so the error names the known aliases.
    let forced = from
        .as_deref()
        .map(|alias| {
            registry.find_by_alias(alias).ok_or_else(|| {
                berth::error::AgsError::UnknownProviderAlias {
                    alias: alias.to_string(),
                    known_aliases: registry.known_aliases(),
                }
            })
        })
        .transpose()?;

    let (provider, path): (&dyn Provider, PathBuf) = match (forced, path_argument) {
        // A path plus a forced reader needs no resolution at all.
        (Some(provider), Some(path)) => (provider, path),
        // An ID plus a forced reader: that provider is the one asked to find it.
        (Some(provider), None) => {
            let hint = berth::discovery::SourceHint::Alias(provider.slug().to_string());
            (
                provider,
                registry.resolve_session(argument, Some(&hint))?.path,
            )
        }
        // No forced reader: a path argument outranks `--source`, being the more
        // specific of the two, and otherwise `--source` behaves as it always has.
        (None, path_argument) => {
            let hint = path_argument
                .map(berth::discovery::SourceHint::Path)
                .or_else(|| source.as_deref().map(berth::discovery::SourceHint::parse));
            let resolved = registry.resolve_session(argument, hint.as_ref())?;
            (resolved.provider, resolved.path)
        }
    };

    let session = provider.read_session(&path)?;

    // The two tracks can account for different things, and the difference is
    // reported rather than papered over: a structured reader counts real `Body`
    // variants, a flat one counts what a `CanonicalSession` holds and says
    // `null` for the rest. Which track a provider is on is a property of the
    // provider, so asking costs nothing; the second parse is only paid where it
    // buys a real answer.
    //
    // Both questions are answered from the one IR: `summary` is the whole file
    // and `live_summary` is what the replay fold leaves standing. On the flat
    // track they are the same object, because that track has no fold.
    let (summary, live_summary) = match provider
        .supports_structured_read()
        .then(|| provider.read_session_ir(&path))
        .transpose()?
        .flatten()
    {
        Some(ir) => (
            responses::EventSummary::of_ir(&ir),
            responses::EventSummary::of_live(&ir),
        ),
        None => {
            let flat = responses::EventSummary::of_flat(&session);
            (flat.clone(), flat)
        }
    };

    let native_name = berth::model::native_name_from_metadata(&session.metadata);
    // The tail shows when `--peek` is passed OR `--peek-lines N` is given on its
    // own (the latter implies `--peek`, as the help states); default to 5 turns.
    const DEFAULT_PEEK_LINES: usize = 5;
    let show_tail = peek || peek_lines.is_some();
    // Snippet width: wider for JSON (machine-consumed), tighter for the terminal.
    let transcript_tail = show_tail.then(|| {
        let n = peek_lines.unwrap_or(DEFAULT_PEEK_LINES);
        berth::model::transcript_tail(&session.messages, n, PEEK_SNIPPET_MAX_CHARS)
    });
    // Head and tail of what the user typed. Everything between is overwhelmingly
    // tool traffic.
    //
    // Weighted toward the tail, because the digest's caller asks what the session
    // is *now* doing. A long session drifts — it opens on one task and ends three
    // tasks later — and the name that helps someone resume it is the last one. A
    // head-weighted sample also cannot change: the opening turns are frozen, so
    // every recomputation re-derives the same head-anchored sentence and bills a
    // model call to do it.
    //
    // Two opening turns still earn their place. They are what says *which project*
    // this is, and the first one alone often does not — it is a one-line "look at
    // X" whose substance lands in the next turn.
    const DIGEST_HEAD_TURNS: usize = 2;
    const DIGEST_TAIL_TURNS: usize = 4;
    const DIGEST_TURN_MAX_CHARS: usize = 600;
    let digest = digest.then(|| {
        berth::model::session_digest(
            &session.messages,
            DIGEST_HEAD_TURNS,
            DIGEST_TAIL_TURNS,
            DIGEST_TURN_MAX_CHARS,
        )
    });

    if json_mode {
        let (workspace_name, workspace_name_source) =
            responses::workspace_name_from_path(session.workspace.as_ref());
        let repo_name = if enrich_fs {
            session
                .workspace
                .as_ref()
                .and_then(|ws| berth::discovery::repo_name_from_path(ws))
        } else {
            None
        };
        let response = InfoResponse {
            schema_version: responses::SCHEMA_VERSION,
            session_id: session.session_id.clone(),
            provider: session.provider_slug.clone(),
            detected_format: provider.slug().to_string(),
            title: session.title.clone(),
            native_name: native_name.clone(),
            workspace: session.workspace.as_ref().map(|w| w.display().to_string()),
            messages: session.messages.len(),
            summary,
            live_summary,
            started_at: session.started_at,
            ended_at: session.ended_at,
            model_name: session.model_name.clone(),
            source_path: session.source_path.display().to_string(),
            metadata: session.metadata.clone(),
            workspace_name,
            workspace_name_source,
            repo_name,
            transcript_tail,
            digest,
        };
        println!("{}", serde_json::to_string_pretty(&response)?);
    } else {
        println!("{}\n", "Session Info".bold());
        println!("  {} {}", "ID:".dimmed(), session.session_id.cyan());
        println!("  {} {}", "Provider:".dimmed(), session.provider_slug);
        // Only when it disagrees. Repeating the provider slug on the line below
        // itself is noise; a reader that read the session as something other
        // than what the session says it is, is the whole message.
        if provider.slug() != session.provider_slug {
            println!("  {} {}", "Read as:".dimmed(), provider.slug().yellow());
        }
        if let Some(ref name) = native_name {
            println!("  {} {name}", "Name:".dimmed());
        }
        if let Some(ref title) = session.title {
            println!("  {} {title}", "Title:".dimmed());
        }
        if let Some(ref ws) = session.workspace {
            println!("  {} {}", "Workspace:".dimmed(), ws.display());
        }
        println!("  {} {}", "Messages:".dimmed(), session.messages.len());
        if let Some(ref model) = session.model_name {
            println!("  {} {model}", "Model:".dimmed());
        }
        println!("  {} {}", "Path:".dimmed(), session.source_path.display());

        // Show role breakdown.
        let user_count = session
            .messages
            .iter()
            .filter(|m| m.role == berth::model::MessageRole::User)
            .count();
        let asst_count = session
            .messages
            .iter()
            .filter(|m| m.role == berth::model::MessageRole::Assistant)
            .count();
        println!(
            "  {} {user_count} user, {asst_count} assistant",
            "Roles:".dimmed()
        );

        // `?` where the reader cannot tell, never 0. Zero counts are left out
        // entirely — they say nothing a reader can act on, and the point of the
        // line is what the session has and what cannot be known about it.
        //
        // The second line is shown only when the fold actually removed
        // something. Where they agree, repeating the same numbers under a
        // different label reads as two facts when there is one.
        println!("  {} {}", "Events:".dimmed(), summary.describe());
        if live_summary != summary {
            println!("  {} {}", "Live:".dimmed(), live_summary.describe());
        }

        if let Some(ref tail) = transcript_tail {
            println!(
                "\n{}",
                format!("Transcript Tail (last {} turns)", tail.len()).bold()
            );
            if tail.is_empty() {
                println!("  {}", "(no messages)".dimmed());
            }
            for turn in tail {
                println!("  {} {}", format!("[{}]", turn.role).cyan(), turn.snippet);
            }
        }
    }

    Ok(())
}

fn cmd_providers(json_mode: bool) -> anyhow::Result<()> {
    let registry = ProviderRegistry::default_registry();
    let results = registry.detect_all();

    if json_mode {
        let providers: Vec<ProviderInfo> = results
            .iter()
            .map(|(p, det)| ProviderInfo {
                name: p.name().to_string(),
                slug: p.slug().to_string(),
                alias: p.cli_alias().to_string(),
                installed: det.installed,
                version: det.version.clone(),
                evidence: det.evidence.clone(),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&providers)?);
    } else {
        println!("{}\n", "Detected Providers".bold());
        for (provider, detection) in &results {
            let status = if detection.installed {
                "✓".green().bold().to_string()
            } else {
                "✗".red().bold().to_string()
            };
            println!(
                "  {status} {} ({}) — alias: {}",
                provider.name(),
                provider.slug(),
                provider.cli_alias().cyan()
            );
            for ev in &detection.evidence {
                println!("    {ev}");
            }
        }
    }

    Ok(())
}

fn cmd_completions(shell: &str) -> anyhow::Result<()> {
    use clap::CommandFactory;
    use clap_complete::{Shell, generate};

    let parsed_shell: Shell = shell
        .parse()
        .map_err(|_| anyhow::anyhow!("Unknown shell '{shell}'. Use: bash, zsh, fish"))?;

    let mut cmd = Cli::command();
    generate(parsed_shell, &mut cmd, "ags", &mut std::io::stdout());

    Ok(())
}

#[cfg(test)]
mod pool_account_tests {
    use super::*;

    fn envs(spec: &LaunchSpec) -> std::collections::HashMap<String, String> {
        spec.command()
            .get_envs()
            .filter_map(|(key, value)| {
                Some((
                    key.to_string_lossy().into_owned(),
                    value?.to_string_lossy().into_owned(),
                ))
            })
            .collect()
    }

    fn spec() -> LaunchSpec {
        LaunchSpec::new("codex", ["resume".to_string(), "abc".to_string()])
    }

    #[test]
    fn a_choice_line_may_name_several_accounts() {
        // 多选就是队列：你圈定范围，池子在这个范围里跑它自己那套调度。
        assert_eq!(parse_account_choices("1,3", 4).unwrap(), vec![0, 2]);
        // 空格、混排、重复都容忍——手打的一行不该因为多敲一个空格就报错。
        assert_eq!(parse_account_choices(" 3 , 1 ,3", 4).unwrap(), vec![2, 0]);
        assert_eq!(parse_account_choices("2", 4).unwrap(), vec![1]);
    }

    #[test]
    fn a_choice_line_refuses_what_it_cannot_honour() {
        // 越界和非数字必须报错而不是静默丢掉：静默丢掉会让人以为钉了三个号，
        // 实际只钉住两个，而这种偏差在跑起来之前看不出来。
        for bad in ["0", "5", "x", "1,9", "", "   ", "-1"] {
            assert!(parse_account_choices(bad, 4).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_codex_leases_from_the_pool() {
        // 静默把 CODEXT_POOL_* 注给一个不读它的 Agent，等于让人以为号钉住了。
        assert!(leases_from_pool("codex"));
        for other in ["claude-code", "gemini", "cursor", "aider", ""] {
            assert!(!leases_from_pool(other), "{other}");
        }
    }

    #[test]
    fn no_account_touches_no_environment() {
        assert!(envs(&with_pool_account(spec(), None)).is_empty());
        assert!(envs(&with_pool_account(spec(), Some("   "))).is_empty());
    }

    #[test]
    fn an_account_becomes_both_pool_variables() {
        let env = envs(&with_pool_account(spec(), Some("someone@example.com")));
        assert_eq!(
            env.get("CODEXT_POOL_ACCOUNT").map(String::as_str),
            Some("someone@example.com")
        );
        // 光有账号不够：codext 的 device_id 默认按工作目录取，而服务端的租约表在
        // device_id 上有唯一约束——同一个目录里两个点不同号的会话会撞同一条租约行。
        assert!(env.contains_key("CODEXT_POOL_DEVICE_ID"));
    }

    #[test]
    fn two_accounts_get_two_lease_identities() {
        // 这一条就是"不影响其他会话"：同一个目录、同一把密钥，两个会话的租约身份
        // 必须不同，否则服务端认不出是两个人。
        let first = envs(&with_pool_account(spec(), Some("a@example.com")));
        let second = envs(&with_pool_account(spec(), Some("b@example.com")));
        assert_ne!(
            first.get("CODEXT_POOL_DEVICE_ID"),
            second.get("CODEXT_POOL_DEVICE_ID")
        );
    }

    #[test]
    fn the_same_account_keeps_the_same_lease_identity() {
        // 反复启动同一个号必须复用同一条租约，否则每次启动都留一个幽灵持有者，
        // 把服务端的并发除数抬高、调度算歪。
        let first = envs(&with_pool_account(spec(), Some("a@example.com")));
        let second = envs(&with_pool_account(spec(), Some("a@example.com")));
        assert_eq!(
            first.get("CODEXT_POOL_DEVICE_ID"),
            second.get("CODEXT_POOL_DEVICE_ID")
        );
    }

    #[test]
    fn owned_lease_guard_release_now_returns_true_only_after_confirmed_ok() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock central");
        let port = listener.local_addr().unwrap().port();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = Arc::clone(&calls);

        let srv = std::thread::spawn(move || {
            for attempt in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    calls_srv.fetch_add(1, Ordering::SeqCst);
                    let resp = if attempt == 0 {
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".as_slice()
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                            .as_slice()
                    };
                    let _ = stream.write_all(resp);
                    let _ = stream.flush();
                }
            }
        });

        let cfg = berth::berth::BerthConfig {
            schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
            central_url: format!("http://127.0.0.1:{port}"),
            api_key: String::new(),
            platform_keys: std::collections::BTreeMap::new(),
            user_session: None,
            mgmt_entries: Vec::new(),
            zone_preference: "auto".to_string(),
            allow_insecure_http_for_tests: true,
        };

        let mut guard = OwnedLeaseGuard::new(cfg, "tok-test".into(), "lease-1".into());
        // 1st call hits 503 -> must return false and NOT mark released!
        assert!(!guard.release_now());
        assert!(!guard.released);
        // 2nd call hits 200 OK -> must return true and mark released!
        assert!(guard.release_now());
        assert!(guard.released);
        // 3rd call (already released) -> returns true immediately without another HTTP request!
        assert!(guard.release_now());

        drop(guard);
        srv.join().expect("server thread");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn lease_renewal_handle_auto_reacquires_after_expired_404_and_updates_guard() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock central");
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_srv = Arc::clone(&requests);

        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req_text.lines().next().unwrap_or("").to_string();
                    reqs_srv.lock().unwrap().push(req_text.clone());

                    let resp = if first_line.contains("/renew") {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 13\r\nConnection: close\r\n\r\nlease expired".to_string()
                    } else if first_line.starts_with("DELETE ") {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                            .to_string()
                    } else {
                        let far_exp =
                            (chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
                        let body = serde_json::json!({
                            "lease_id": "lease-reacquired-2",
                            "lease_token": "tok-reacquired-live",
                            "work_session_id": "ws-sleep-test",
                            "account_id": 26,
                            "expires_at": far_exp,
                            "cage": {
                                "cage_id": "cage-26",
                                "timezone": "UTC",
                                "country_code": "US",
                                "locale": "en_US.UTF-8",
                                "strict_mode": true
                            },
                            "zone": {
                                "zone_id": "us",
                                "landing_node_id": 10,
                                "ingress_candidates": [{
                                    "node_id": "edge-1",
                                    "url": "https://edge.example.test",
                                    "weight": 100
                                }]
                            }
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });

        let cfg = berth::berth::BerthConfig {
            schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
            central_url: format!("http://127.0.0.1:{port}"),
            api_key: String::new(),
            platform_keys: std::collections::BTreeMap::new(),
            user_session: None,
            mgmt_entries: Vec::new(),
            zone_preference: "auto".to_string(),
            allow_insecure_http_for_tests: true,
        };
        let mut shim = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: format!("http://127.0.0.1:{port}"),
            lease_id: "lease-initial-1".to_string(),
            lease_token: "tok-initial".to_string(),
            work_session_id: "ws-sleep-test".to_string(),
            cage_tz: "UTC".to_string(),
            cage_country: "US".to_string(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: "Linux".to_string(),
            exec_os_version: "Debian 13".to_string(),
            exec_arch: "x86_64".to_string(),
            initial_account_id: Some(26),
            platform: "anthropic".to_string(),
        })
        .expect("start cage shim");

        let mut guard =
            OwnedLeaseGuard::new(cfg.clone(), "tok-bearer".into(), "lease-initial-1".into());
        let expired_at = (chrono::Utc::now() - chrono::Duration::seconds(5)).to_rfc3339();
        let mut renewer = LeaseRenewalHandle::start(
            cfg,
            "tok-bearer".into(),
            "lease-initial-1".into(),
            expired_at,
            shim.lease_token_updater(),
            Some(LeaseReacquireSpec {
                lease_id_slot: guard.lease_id_handle(),
                base_request: berth::berth::LeaseRequest {
                    agent: "claude".into(),
                    work_session_id: Some("ws-sleep-test".into()),
                    account_id: None,
                    landing_node_id: None,
                    account_preference: Vec::new(),
                    zone_preference: "auto".into(),
                    isolation_mode: berth::berth::IsolationMode::Vm,
                    cohort_hint: None,
                    rebind_ref: None,
                    ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.into(),
                },
                pinned_account_id: Some(26),
                pinned_cage_id: Some("cage-26".to_string()),
                pinned_landing_node_id: Some(10),
                expected_region: Some((
                    "UTC".to_string(),
                    "en_US.UTF-8".to_string(),
                    "US".to_string(),
                )),
            }),
        )
        .expect("start renewer");

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if guard.lease_id_handle().lock().unwrap().as_str() == "lease-reacquired-2" {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert_eq!(
            guard.lease_id_handle().lock().unwrap().as_str(),
            "lease-reacquired-2",
            "renewer should have auto-reacquired a fresh lease on 404"
        );
        renewer.stop();
        shim.shutdown();
        assert!(
            guard.release_now(),
            "guard must release the reacquired lease"
        );
        srv.join().expect("server thread");

        let captured = requests.lock().unwrap();
        assert_eq!(captured.len(), 3, "expected renew -> acquire -> release");
        assert!(captured[0].contains("/renew"), "1st req: {}", captured[0]);
        assert!(
            captured[1].contains("\"26\""),
            "reacquire must pin account 26: {}",
            captured[1]
        );
        assert!(
            captured[2].starts_with("DELETE ") && captured[2].contains("lease-reacquired-2"),
            "3rd req must release new lease id: {}",
            captured[2]
        );
    }

    #[test]
    fn lease_renewal_handle_revokes_token_on_regional_drift_after_reacquire() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock central");
        let port = listener.local_addr().unwrap().port();
        let captured_reqs = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_bg = std::sync::Arc::clone(&captured_reqs);

        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first_line = req_text.lines().next().unwrap_or("").to_string();
                    captured_bg.lock().unwrap().push(first_line.clone());
                    let resp = if first_line.contains("/renew") {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 13\r\nConnection: close\r\n\r\nlease expired".to_string()
                    } else if first_line.contains("/release") || first_line.starts_with("DELETE ") {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string()
                    } else {
                        let far_exp =
                            (chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
                        let body = serde_json::json!({
                            "lease_id": "lease-drifted-la",
                            "lease_token": "tok-drifted-la",
                            "work_session_id": "ws-drift-test",
                            "account_id": 26,
                            "expires_at": far_exp,
                            "cage": {
                                "cage_id": "cage-26",
                                "timezone": "America/Los_Angeles",
                                "country_code": "US",
                                "locale": "en_US.UTF-8",
                                "strict_mode": true
                            },
                            "zone": {
                                "zone_id": "us",
                                "ingress_candidates": [{
                                    "node_id": "edge-la",
                                    "url": "https://edge.example.test",
                                    "weight": 100
                                }]
                            }
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });

        let cfg = berth::berth::BerthConfig {
            schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
            central_url: format!("http://127.0.0.1:{port}"),
            api_key: String::new(),
            platform_keys: std::collections::BTreeMap::new(),
            user_session: None,
            mgmt_entries: Vec::new(),
            zone_preference: "auto".to_string(),
            allow_insecure_http_for_tests: true,
        };
        let mut shim = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: format!("http://127.0.0.1:{port}"),
            lease_id: "lease-sg-1".to_string(),
            lease_token: "tok-sg-1".to_string(),
            work_session_id: "ws-drift-test".to_string(),
            cage_tz: "Asia/Singapore".to_string(),
            cage_country: "SG".to_string(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: "Linux".to_string(),
            exec_os_version: "Debian 13".to_string(),
            exec_arch: "x86_64".to_string(),
            initial_account_id: Some(26),
            platform: "anthropic".to_string(),
        })
        .expect("start cage shim");

        let guard = OwnedLeaseGuard::new(cfg.clone(), "tok-bearer".into(), "lease-sg-1".into());
        let expired_at = (chrono::Utc::now() - chrono::Duration::seconds(5)).to_rfc3339();
        let mut renewer = LeaseRenewalHandle::start(
            cfg,
            "tok-bearer".into(),
            "lease-sg-1".into(),
            expired_at,
            shim.lease_token_updater(),
            Some(LeaseReacquireSpec {
                lease_id_slot: guard.lease_id_handle(),
                base_request: berth::berth::LeaseRequest {
                    agent: "claude".into(),
                    work_session_id: Some("ws-drift-test".into()),
                    account_id: None,
                    landing_node_id: None,
                    account_preference: Vec::new(),
                    zone_preference: "auto".into(),
                    isolation_mode: berth::berth::IsolationMode::Vm,
                    cohort_hint: None,
                    rebind_ref: None,
                    ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.into(),
                },
                pinned_account_id: Some(26),
                pinned_cage_id: Some("cage-26".to_string()),
                pinned_landing_node_id: Some(10),
                expected_region: Some((
                    "Asia/Singapore".to_string(),
                    "en_SG.UTF-8".to_string(),
                    "SG".to_string(),
                )),
            }),
        )
        .expect("start renewer");

        // Renewal thread must release the drifted replacement lease, revoke token, and exit.
        srv.join().expect("server thread");
        renewer.stop();
        let reqs = captured_reqs.lock().unwrap();
        assert_eq!(
            reqs.len(),
            3,
            "expected renew + reacquire + release: {reqs:?}"
        );
        assert!(
            reqs[2].contains("lease-drifted-la"),
            "3rd request MUST release drifted replacement lease 'lease-drifted-la', got: {}",
            reqs[2]
        );
        assert_eq!(
            guard.lease_id_handle().lock().unwrap().as_str(),
            "lease-sg-1",
            "drifted regional lease must NOT replace active lease_id"
        );
        // Verify the shim's lease token was revoked fail-closed by probing a request.
        let mut probe = std::net::TcpStream::connect(shim.listen_addr()).expect("connect shim");
        let _ = probe.write_all(b"GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer dummy\r\nConnection: close\r\n\r\n");
        let mut resp_buf = Vec::new();
        let _ = probe.read_to_end(&mut resp_buf);
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            !resp_str.contains("200 OK"),
            "revoked shim must fail closed, got: {resp_str}"
        );
        shim.shutdown();
        // Prevent guard drop from hitting closed listener.
        std::mem::forget(guard);
    }

    #[test]
    fn lease_renewal_handle_hot_swaps_ingress_on_reactive_failover_and_403_revoked_reacquire() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        // Deterministic gate: Mock Central waits until Ingress B has received and verified
        // `tok-on-b` before serving the 403/reacquire step, preventing race flakes.
        let (ing_b_verified_tx, ing_b_verified_rx) = std::sync::mpsc::channel::<()>();

        // Healthy Ingress B
        let ing_b = TcpListener::bind("127.0.0.1:0").expect("bind ingress B");
        let ing_b_port = ing_b.local_addr().unwrap().port();
        let ing_b_url = format!("http://127.0.0.1:{ing_b_port}");
        let ing_b_srv = std::thread::spawn(move || {
            let (mut s, _) = ing_b.accept().expect("accept B");
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(
                req.contains("Authorization: Bearer tok-on-b"),
                "Ingress B must receive renewed token: {req}"
            );
            let body = r#"{"ok":true,"via":"po0-gz"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
            let _ = ing_b_verified_tx.send(());
        });

        // Dead Ingress A port (immediately closed so connect fails)
        let dead_a = TcpListener::bind("127.0.0.1:0").expect("bind dead A");
        let dead_a_url = format!("http://127.0.0.1:{}", dead_a.local_addr().unwrap().port());
        drop(dead_a);

        // Mock Berth Central:
        // 1) POST /renew with exclude_ingress_node_ids:[2] -> switches ingress to Ingress B!
        // 2) Next POST /renew (gated after Ingress B verifies `tok-on-b`) -> returns 403 EDGE_LEASE_REVOKED
        // 3) POST /api/v1/ags/leases -> reacquires pinned account 26 on Ingress B!
        let central = TcpListener::bind("127.0.0.1:0").expect("bind mock central");
        let central_port = central.local_addr().unwrap().port();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_bg = std::sync::Arc::clone(&captured);
        let ing_b_url_bg = ing_b_url.clone();

        let central_srv = std::thread::spawn(move || {
            let mut renew_count = 0usize;
            for _ in 0..3 {
                let (mut stream, _) = central.accept().expect("accept central");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                captured_bg.lock().unwrap().push(text.clone());
                let resp = if text.contains("/renew") {
                    renew_count += 1;
                    if renew_count == 1 {
                        // Immediate expiry so step 2 connects promptly; step 2 blocks on
                        // `ing_b_verified_rx` so `tok-reacquired-b` cannot race `tok-on-b`.
                        let near_exp =
                            (chrono::Utc::now() - chrono::Duration::seconds(1)).to_rfc3339();
                        let body = serde_json::json!({
                            "lease_id": "lease-1",
                            "lease_token": "tok-on-b",
                            "work_session_id": "ws-failover-test",
                            "account_id": 26,
                            "expires_at": near_exp,
                            "cage": {
                                "cage_id": "cage-26",
                                "timezone": "America/Chicago",
                                "country_code": "US",
                                "locale": "en_US.UTF-8",
                                "strict_mode": true
                            },
                            "zone": {
                                "zone_slug": "cn_mainland",
                                "landing_node_id": 10,
                                "ingress_candidates": [{
                                    "node_id": "1",
                                    "name": "po0-gz",
                                    "url": ing_b_url_bg,
                                    "weight": 100
                                }]
                            }
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        let _ = ing_b_verified_rx.recv_timeout(std::time::Duration::from_secs(5));
                        let body = r#"{"code":403,"reason":"EDGE_LEASE_REVOKED","message":"Edge session lease has been revoked"}"#;
                        format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                } else {
                    let far_exp = (chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
                    let body = serde_json::json!({
                        "lease_id": "lease-reacquired-after-403",
                        "lease_token": "tok-reacquired-b",
                        "work_session_id": "ws-failover-test",
                        "account_id": 26,
                        "expires_at": far_exp,
                        "cage": {
                            "cage_id": "cage-26",
                            "timezone": "America/Chicago",
                            "country_code": "US",
                            "locale": "en_US.UTF-8",
                            "strict_mode": true
                        },
                        "zone": {
                            "zone_slug": "cn_mainland",
                            "landing_node_id": 10,
                            "ingress_candidates": [{
                                "node_id": "1",
                                "name": "po0-gz",
                                "url": ing_b_url_bg,
                                "weight": 100
                            }]
                        }
                    })
                    .to_string();
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let cfg = berth::berth::BerthConfig {
            schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
            central_url: format!("http://127.0.0.1:{central_port}"),
            api_key: String::new(),
            platform_keys: std::collections::BTreeMap::new(),
            user_session: None,
            mgmt_entries: Vec::new(),
            zone_preference: "cn_mainland".to_string(),
            allow_insecure_http_for_tests: true,
        };
        let mut shim = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: dead_a_url,
            lease_id: "lease-1".to_string(),
            lease_token: "tok-on-a".to_string(),
            work_session_id: "ws-failover-test".to_string(),
            cage_tz: "America/Chicago".to_string(),
            cage_country: "US".to_string(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: "Linux".to_string(),
            exec_os_version: "Debian 13".to_string(),
            exec_arch: "x86_64".to_string(),
            initial_account_id: Some(26),
            platform: "anthropic".to_string(),
        })
        .expect("start shim");
        shim.set_ingress_node_id(Some(2));

        let guard = OwnedLeaseGuard::new(cfg.clone(), "tok-bearer".into(), "lease-1".into());
        let far_exp = (chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
        let mut renewer = LeaseRenewalHandle::start(
            cfg,
            "tok-bearer".into(),
            "lease-1".into(),
            far_exp,
            shim.lease_token_updater(),
            Some(LeaseReacquireSpec {
                lease_id_slot: guard.lease_id_handle(),
                base_request: berth::berth::LeaseRequest {
                    agent: "claude".into(),
                    work_session_id: Some("ws-failover-test".into()),
                    account_id: None,
                    landing_node_id: None,
                    account_preference: Vec::new(),
                    zone_preference: "cn_mainland".into(),
                    isolation_mode: berth::berth::IsolationMode::Vm,
                    cohort_hint: None,
                    rebind_ref: None,
                    ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.into(),
                },
                pinned_account_id: Some(26),
                pinned_cage_id: Some("cage-26".to_string()),
                pinned_landing_node_id: Some(10),
                expected_region: Some((
                    "America/Chicago".to_string(),
                    "en_US.UTF-8".to_string(),
                    "US".to_string(),
                )),
            }),
        )
        .expect("start renewer");

        // Trigger request through CageShim while initial ingress A is dead -> reactive failover MUST switch to B!
        let mut conn = std::net::TcpStream::connect(shim.listen_addr()).expect("connect shim");
        let port = shim.listen_addr().port();
        let shim_tok = shim.shim_token();
        let raw_req = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {shim_tok}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        conn.write_all(raw_req.as_bytes()).unwrap();
        let mut resp_buf = String::new();
        conn.read_to_string(&mut resp_buf).unwrap();
        assert!(
            resp_buf.starts_with("HTTP/1.1 200 ") && resp_buf.contains("po0-gz"),
            "request should transparently succeed via Ingress B: {resp_buf}"
        );
        assert_eq!(shim.current_ingress_url(), ing_b_url);

        // Wait for step 2+3 (403 EDGE_LEASE_REVOKED -> pinned same-account reacquire!)
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if guard.lease_id_handle().lock().unwrap().as_str() == "lease-reacquired-after-403" {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert_eq!(
            guard.lease_id_handle().lock().unwrap().as_str(),
            "lease-reacquired-after-403",
            "403 EDGE_LEASE_REVOKED must transparently reacquire pinned account 26"
        );

        renewer.stop();
        shim.shutdown();
        ing_b_srv.join().expect("ingress B thread");
        central_srv.join().expect("central thread");
        let reqs = captured.lock().unwrap();
        assert_eq!(
            reqs.len(),
            3,
            "expected failover renew + 403 renew + reacquire"
        );
        assert!(
            reqs[0].contains("\"exclude_ingress_node_ids\":[2]"),
            "reactive failover renew must exclude failed ingress node 2: {}",
            reqs[0]
        );
        assert!(
            reqs[2].contains("\"account_id\":26") && reqs[2].contains("\"landing_node_id\":10"),
            "403 reacquire must hard-pin account 26 and landing 10: {}",
            reqs[2]
        );
        std::mem::forget(guard);
    }

    #[test]
    fn recent_failed_ingress_memory_dedups_expires_and_resets_cleanly() {
        let mut mem = RecentFailedIngressMemory::new();
        let t0 = std::time::Instant::now();
        assert_eq!(mem.record_and_collect(2, t0), vec![2]);
        assert_eq!(
            mem.record_and_collect(5, t0 + std::time::Duration::from_secs(10)),
            vec![5, 2],
            "second failover must remember earlier failed ingress 2 to prevent A->B->A ping-pong"
        );
        assert_eq!(
            mem.record_and_collect(2, t0 + std::time::Duration::from_secs(20)),
            vec![2, 5],
            "re-recording moves most recent failure to front without duplication"
        );
        // After TTL (60s) from t0+10s, node 5 expires while node 2 (recorded at t0+20s) stays active.
        assert_eq!(
            mem.record_and_collect(7, t0 + std::time::Duration::from_secs(75)),
            vec![7, 2]
        );
        // Clearing older exclusions keeps only the latest failed node.
        mem.clear_older_keeping(Some(7));
        assert_eq!(
            mem.record_and_collect(7, t0 + std::time::Duration::from_secs(76)),
            vec![7]
        );
        // Cap at max_entries (8).
        for id in 10..25 {
            let _ = mem.record_and_collect(id, t0 + std::time::Duration::from_secs(80));
        }
        let collected = mem.record_and_collect(99, t0 + std::time::Duration::from_secs(80));
        assert_eq!(collected.len(), 8);
        assert_eq!(collected[0], 99);
    }

    #[test]
    fn lease_renewal_handle_remembers_failed_ingress_and_recovers_on_all_excluded_503() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        let dead_a_port = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port A");
            l.local_addr().unwrap().port()
        };
        let dead_b_port = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port B");
            l.local_addr().unwrap().port()
        };
        let live_rec_listener = TcpListener::bind("127.0.0.1:0").expect("bind recovered ingress");
        let live_rec_port = live_rec_listener.local_addr().unwrap().port();
        let dead_a_url = format!("http://127.0.0.1:{dead_a_port}");
        let dead_b_url = format!("http://127.0.0.1:{dead_b_port}");
        let live_rec_url = format!("http://127.0.0.1:{live_rec_port}");

        let live_rec_srv = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = live_rec_listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let body = r#"{"ok":true,"via":"recovered-node-2"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let central_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock central");
        let central_port = central_listener.local_addr().unwrap().port();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_bg = std::sync::Arc::clone(&captured);
        let dead_b_url_bg = dead_b_url.clone();
        let live_rec_url_bg = live_rec_url.clone();

        let central_srv = std::thread::spawn(move || {
            let far_exp = (chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
            let responses = [
                (
                    "200 OK",
                    serde_json::json!({
                        "lease_id": "lease-1",
                        "lease_token": "tok-ing-5",
                        "work_session_id": "ws-excl-mem",
                        "account_id": 26,
                        "expires_at": far_exp,
                        "cage": {
                            "cage_id": "cage-26",
                            "timezone": "Asia/Singapore",
                            "country_code": "SG",
                            "locale": "en_SG.UTF-8",
                            "strict_mode": true
                        },
                        "zone": {
                            "zone_slug": "cn_mainland",
                            "landing_node_id": 15,
                            "ingress_candidates": [{
                                "node_id": "5",
                                "name": "hyonix-hk",
                                "url": dead_b_url_bg,
                                "weight": 100
                            }]
                        }
                    })
                    .to_string(),
                ),
                (
                    "503 Service Unavailable",
                    r#"{"code":503,"reason":"EDGE_NO_ROUTE","message":"all ingress excluded"}"#
                        .to_string(),
                ),
                (
                    "200 OK",
                    serde_json::json!({
                        "lease_id": "lease-1",
                        "lease_token": "tok-ing-2-recovered",
                        "work_session_id": "ws-excl-mem",
                        "account_id": 26,
                        "expires_at": far_exp,
                        "cage": {
                            "cage_id": "cage-26",
                            "timezone": "Asia/Singapore",
                            "country_code": "SG",
                            "locale": "en_SG.UTF-8",
                            "strict_mode": true
                        },
                        "zone": {
                            "zone_slug": "cn_mainland",
                            "landing_node_id": 15,
                            "ingress_candidates": [{
                                "node_id": "2",
                                "name": "tencent-sh",
                                "url": live_rec_url_bg,
                                "weight": 100
                            }]
                        }
                    })
                    .to_string(),
                ),
            ];
            for (status_line, body) in responses {
                if let Ok((mut stream, _)) = central_listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    captured_bg
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).to_string());
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });

        let cfg = berth::berth::BerthConfig {
            schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
            central_url: format!("http://127.0.0.1:{central_port}"),
            api_key: String::new(),
            platform_keys: std::collections::BTreeMap::new(),
            user_session: None,
            mgmt_entries: Vec::new(),
            zone_preference: "cn_mainland".to_string(),
            allow_insecure_http_for_tests: true,
        };
        let mut shim = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: dead_a_url,
            lease_id: "lease-1".to_string(),
            lease_token: "tok-init".to_string(),
            work_session_id: "ws-excl-mem".to_string(),
            cage_tz: "Asia/Singapore".to_string(),
            cage_country: "SG".to_string(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: "Linux".to_string(),
            exec_os_version: "Debian 13".to_string(),
            exec_arch: "x86_64".to_string(),
            initial_account_id: Some(26),
            platform: "anthropic".to_string(),
        })
        .expect("start shim");
        shim.set_ingress_node_id(Some(2));
        let updater = shim.lease_token_updater();

        let far_exp = (chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
        let mut renewer = LeaseRenewalHandle::start(
            cfg,
            "tok-bearer".into(),
            "lease-1".into(),
            far_exp,
            updater.clone(),
            None,
        )
        .expect("start renewer");

        let port = shim.listen_addr().port();
        let shim_tok = shim.shim_token();
        let send_req = || {
            let mut conn = std::net::TcpStream::connect(shim.listen_addr()).expect("connect shim");
            let raw_req = format!(
                "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {shim_tok}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            conn.write_all(raw_req.as_bytes()).unwrap();
            let mut resp_buf = String::new();
            conn.read_to_string(&mut resp_buf).unwrap();
            resp_buf
        };

        let r1 = send_req();
        assert!(
            r1.starts_with("HTTP/1.1 502 "),
            "first hop onto dead B should 502: {r1}"
        );
        assert_eq!(updater.current_ingress_node_id(), Some(5));

        let r2 = send_req();
        assert!(
            r2.starts_with("HTTP/1.1 200 ") && r2.contains("recovered-node-2"),
            "second failover must clear older exclusions on 503 and recover via node 2: {r2}"
        );
        assert_eq!(updater.current_ingress_node_id(), Some(2));

        renewer.stop();
        shim.shutdown();
        live_rec_srv.join().expect("live recovered ingress thread");
        central_srv.join().expect("central thread");

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        assert!(
            reqs[0].contains("\"exclude_ingress_node_ids\":[2]"),
            "req0={}",
            reqs[0]
        );
        assert!(
            reqs[1].contains("\"exclude_ingress_node_ids\":[5,2]"),
            "req1={}",
            reqs[1]
        );
        assert!(
            reqs[2].contains("\"exclude_ingress_node_ids\":[5]"),
            "req2={}",
            reqs[2]
        );
    }

    #[test]
    fn lease_renewal_handle_rejects_same_region_account_or_landing_drift_fail_closed() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock central");
        let port = listener.local_addr().unwrap().port();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_bg = std::sync::Arc::clone(&captured);

        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let first = req.lines().next().unwrap_or("").to_string();
                    captured_bg.lock().unwrap().push(first.clone());
                    let resp = if first.contains("/renew") {
                        let body =
                            r#"{"code":403,"reason":"EDGE_LEASE_REVOKED","message":"revoked"}"#;
                        format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else if first.starts_with("DELETE ") {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string()
                    } else {
                        // Server erroneously returns Account 42 in the EXACT SAME timezone/locale/country!
                        let far_exp =
                            (chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
                        let body = serde_json::json!({
                            "lease_id": "lease-wrong-acct-42",
                            "lease_token": "tok-wrong-42",
                            "work_session_id": "ws-id-drift",
                            "account_id": 42,
                            "expires_at": far_exp,
                            "cage": {
                                "cage_id": "cage-42",
                                "timezone": "America/Chicago",
                                "country_code": "US",
                                "locale": "en_US.UTF-8",
                                "strict_mode": true
                            },
                            "zone": {
                                "zone_slug": "cn_mainland",
                                "landing_node_id": 11,
                                "ingress_candidates": [{
                                    "node_id": "1",
                                    "url": "http://127.0.0.1:19443",
                                    "weight": 100
                                }]
                            }
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });

        let cfg = berth::berth::BerthConfig {
            schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
            central_url: format!("http://127.0.0.1:{port}"),
            api_key: String::new(),
            platform_keys: std::collections::BTreeMap::new(),
            user_session: None,
            mgmt_entries: Vec::new(),
            zone_preference: "cn_mainland".to_string(),
            allow_insecure_http_for_tests: true,
        };
        let mut shim = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: format!("http://127.0.0.1:{port}"),
            lease_id: "lease-acct-26".to_string(),
            lease_token: "tok-acct-26".to_string(),
            work_session_id: "ws-id-drift".to_string(),
            cage_tz: "America/Chicago".to_string(),
            cage_country: "US".to_string(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: "Linux".to_string(),
            exec_os_version: "Debian 13".to_string(),
            exec_arch: "x86_64".to_string(),
            initial_account_id: Some(26),
            platform: "anthropic".to_string(),
        })
        .expect("start shim");

        let guard = OwnedLeaseGuard::new(cfg.clone(), "tok-bearer".into(), "lease-acct-26".into());
        let expired_at = (chrono::Utc::now() - chrono::Duration::seconds(5)).to_rfc3339();
        let mut renewer = LeaseRenewalHandle::start(
            cfg,
            "tok-bearer".into(),
            "lease-acct-26".into(),
            expired_at,
            shim.lease_token_updater(),
            Some(LeaseReacquireSpec {
                lease_id_slot: guard.lease_id_handle(),
                base_request: berth::berth::LeaseRequest {
                    agent: "claude".into(),
                    work_session_id: Some("ws-id-drift".into()),
                    account_id: None,
                    landing_node_id: None,
                    account_preference: Vec::new(),
                    zone_preference: "cn_mainland".into(),
                    isolation_mode: berth::berth::IsolationMode::Vm,
                    cohort_hint: None,
                    rebind_ref: None,
                    ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.into(),
                },
                pinned_account_id: Some(26),
                pinned_cage_id: Some("cage-26".to_string()),
                pinned_landing_node_id: Some(10),
                expected_region: Some((
                    "America/Chicago".to_string(),
                    "en_US.UTF-8".to_string(),
                    "US".to_string(),
                )),
            }),
        )
        .expect("start renewer");

        srv.join().expect("central server");
        renewer.stop();
        let reqs = captured.lock().unwrap();
        assert_eq!(
            reqs.len(),
            3,
            "expected renew + reacquire + release: {reqs:?}"
        );
        assert!(
            reqs[2].contains("lease-wrong-acct-42"),
            "must immediately release mismatched account 42 lease: {}",
            reqs[2]
        );
        assert_eq!(
            guard.lease_id_handle().lock().unwrap().as_str(),
            "lease-acct-26",
            "mismatched account/landing lease must NEVER replace active lease_id"
        );
        shim.shutdown();
        std::mem::forget(guard);
    }

    #[test]
    fn lease_renewal_handle_refuses_unpinned_reacquire_and_releases_bad_ingress_lease() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        // Part 1: Missing `pinned_landing_node_id` -> refuses automatic reacquire fail-closed
        // (only 1 request: POST /renew -> 403 EDGE_LEASE_REVOKED; zero POST /api/v1/ags/leases).
        let listener1 = TcpListener::bind("127.0.0.1:0").expect("bind mock central 1");
        let port1 = listener1.local_addr().unwrap().port();
        let seen1 = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen1_bg = std::sync::Arc::clone(&seen1);
        let srv1 = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener1.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let first = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                seen1_bg.lock().unwrap().push(first);
                let body = r#"{"code":403,"reason":"EDGE_LEASE_REVOKED","message":"revoked"}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let cfg1 = berth::berth::BerthConfig {
            schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
            central_url: format!("http://127.0.0.1:{port1}"),
            api_key: String::new(),
            platform_keys: std::collections::BTreeMap::new(),
            user_session: None,
            mgmt_entries: Vec::new(),
            zone_preference: "cn_mainland".to_string(),
            allow_insecure_http_for_tests: true,
        };
        let mut shim1 = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: format!("http://127.0.0.1:{port1}"),
            lease_id: "lease-unpinned".to_string(),
            lease_token: "tok-unpinned".to_string(),
            work_session_id: "ws-unpinned".to_string(),
            cage_tz: "America/Chicago".to_string(),
            cage_country: "US".to_string(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: "Linux".to_string(),
            exec_os_version: "Debian 13".to_string(),
            exec_arch: "x86_64".to_string(),
            initial_account_id: Some(26),
            platform: "anthropic".to_string(),
        })
        .expect("start shim1");
        let guard1 =
            OwnedLeaseGuard::new(cfg1.clone(), "tok-bearer".into(), "lease-unpinned".into());
        let expired = (chrono::Utc::now() - chrono::Duration::seconds(5)).to_rfc3339();
        let mut renewer1 = LeaseRenewalHandle::start(
            cfg1,
            "tok-bearer".into(),
            "lease-unpinned".into(),
            expired.clone(),
            shim1.lease_token_updater(),
            Some(LeaseReacquireSpec {
                lease_id_slot: guard1.lease_id_handle(),
                base_request: berth::berth::LeaseRequest {
                    agent: "claude".into(),
                    work_session_id: Some("ws-unpinned".into()),
                    account_id: None,
                    landing_node_id: None,
                    account_preference: Vec::new(),
                    zone_preference: "cn_mainland".into(),
                    isolation_mode: berth::berth::IsolationMode::Vm,
                    cohort_hint: None,
                    rebind_ref: None,
                    ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.into(),
                },
                pinned_account_id: Some(26),
                pinned_cage_id: Some("cage-26".to_string()),
                pinned_landing_node_id: None,
                expected_region: None,
            }),
        )
        .expect("start renewer1");
        srv1.join().expect("srv1");
        // Wait briefly for the worker thread to exit fail-closed without calling acquire.
        std::thread::sleep(std::time::Duration::from_millis(150));
        renewer1.stop();
        assert_eq!(seen1.lock().unwrap().len(), 1);
        shim1.shutdown();
        std::mem::forget(guard1);

        // Part 2: Reacquire returns empty ingress_candidates -> MUST refuse partial install AND
        // immediately DELETE the freshly minted replacement lease (zero lease leak).
        let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind mock central 2");
        let port2 = listener2.local_addr().unwrap().port();
        let seen2 = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen2_bg = std::sync::Arc::clone(&seen2);
        let srv2 = std::thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut stream, _)) = listener2.accept() {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let first = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    seen2_bg.lock().unwrap().push(first.clone());
                    let resp = if first.contains("/renew") {
                        let body =
                            r#"{"code":403,"reason":"EDGE_LEASE_REVOKED","message":"revoked"}"#;
                        format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else if first.starts_with("DELETE ") {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string()
                    } else {
                        let far_exp =
                            (chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339();
                        let body = serde_json::json!({
                            "lease_id": "lease-empty-ingress",
                            "lease_token": "tok-empty-ingress",
                            "work_session_id": "ws-empty-ingress",
                            "account_id": 26,
                            "expires_at": far_exp,
                            "cage": {
                                "cage_id": "cage-26",
                                "timezone": "America/Chicago",
                                "country_code": "US",
                                "locale": "en_US.UTF-8",
                                "strict_mode": true
                            },
                            "zone": {
                                "zone_slug": "cn_mainland",
                                "landing_node_id": 10,
                                "ingress_candidates": []
                            }
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });
        let cfg2 = berth::berth::BerthConfig {
            schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
            central_url: format!("http://127.0.0.1:{port2}"),
            api_key: String::new(),
            platform_keys: std::collections::BTreeMap::new(),
            user_session: None,
            mgmt_entries: Vec::new(),
            zone_preference: "cn_mainland".to_string(),
            allow_insecure_http_for_tests: true,
        };
        let mut shim2 = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: format!("http://127.0.0.1:{port2}"),
            lease_id: "lease-orig".to_string(),
            lease_token: "tok-orig".to_string(),
            work_session_id: "ws-empty-ingress".to_string(),
            cage_tz: "America/Chicago".to_string(),
            cage_country: "US".to_string(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: "Linux".to_string(),
            exec_os_version: "Debian 13".to_string(),
            exec_arch: "x86_64".to_string(),
            initial_account_id: Some(26),
            platform: "anthropic".to_string(),
        })
        .expect("start shim2");
        let guard2 = OwnedLeaseGuard::new(cfg2.clone(), "tok-bearer".into(), "lease-orig".into());
        let mut renewer2 = LeaseRenewalHandle::start(
            cfg2,
            "tok-bearer".into(),
            "lease-orig".into(),
            expired,
            shim2.lease_token_updater(),
            Some(LeaseReacquireSpec {
                lease_id_slot: guard2.lease_id_handle(),
                base_request: berth::berth::LeaseRequest {
                    agent: "claude".into(),
                    work_session_id: Some("ws-empty-ingress".into()),
                    account_id: None,
                    landing_node_id: None,
                    account_preference: Vec::new(),
                    zone_preference: "cn_mainland".into(),
                    isolation_mode: berth::berth::IsolationMode::Vm,
                    cohort_hint: None,
                    rebind_ref: None,
                    ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.into(),
                },
                pinned_account_id: Some(26),
                pinned_cage_id: Some("cage-26".to_string()),
                pinned_landing_node_id: Some(10),
                expected_region: Some((
                    "America/Chicago".to_string(),
                    "en_US.UTF-8".to_string(),
                    "US".to_string(),
                )),
            }),
        )
        .expect("start renewer2");
        srv2.join().expect("srv2");
        renewer2.stop();
        let reqs2 = seen2.lock().unwrap();
        assert_eq!(
            reqs2.len(),
            3,
            "expected renew + acquire + DELETE: {reqs2:?}"
        );
        assert!(
            reqs2[2].starts_with("DELETE ") && reqs2[2].contains("lease-empty-ingress"),
            "rejected replacement lease must be released immediately: {}",
            reqs2[2]
        );
        assert_eq!(
            guard2.lease_id_handle().lock().unwrap().as_str(),
            "lease-orig",
            "rejected empty-ingress lease must NOT replace active lease_id"
        );
        shim2.shutdown();
        std::mem::forget(guard2);

        // Part 3: Reacquire returns whitespace-only, null, or omitted lease_id ->
        // MUST terminate renewal worker promptly fail-closed, revoke cached shim token,
        // and NEVER issue a second POST /api/v1/ags/leases.
        for (case_name, acquire_body) in [
            (
                "blank_lease_id",
                serde_json::json!({
                    "lease_id": "   ",
                    "lease_token": "tok-blank-id",
                    "work_session_id": "ws-blank-id",
                    "account_id": 26,
                    "expires_at": (chrono::Utc::now() + chrono::Duration::minutes(15)).to_rfc3339(),
                    "cage": {
                        "cage_id": "cage-26",
                        "timezone": "America/Chicago",
                        "country_code": "US",
                        "locale": "en_US.UTF-8",
                        "strict_mode": true
                    },
                    "zone": {
                        "zone_slug": "cn_mainland",
                        "landing_node_id": 10,
                        "ingress_candidates": [{
                            "node_id": "1",
                            "url": "http://127.0.0.1:19443",
                            "weight": 100
                        }]
                    }
                })
                .to_string(),
            ),
            (
                "null_lease_id",
                serde_json::json!({
                    "lease_id": serde_json::Value::Null,
                    "lease_token": "tok-null-id",
                    "work_session_id": "ws-null-id",
                    "account_id": 26
                })
                .to_string(),
            ),
            (
                "omitted_lease_id",
                serde_json::json!({
                    "lease_token": "tok-omitted-id",
                    "work_session_id": "ws-omitted-id",
                    "account_id": 26
                })
                .to_string(),
            ),
        ] {
            let listener3 = TcpListener::bind("127.0.0.1:0").expect("bind mock central 3");
            let port3 = listener3.local_addr().unwrap().port();
            listener3.set_nonblocking(true).expect("nonblocking");
            let seen3 = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
            let seen3_bg = std::sync::Arc::clone(&seen3);
            let stop3 = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop3_bg = std::sync::Arc::clone(&stop3);
            let srv3 = std::thread::spawn(move || {
                while !stop3_bg.load(std::sync::atomic::Ordering::Acquire) {
                    match listener3.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let mut buf = [0u8; 4096];
                            let n = stream.read(&mut buf).unwrap_or(0);
                            let first = String::from_utf8_lossy(&buf[..n])
                                .lines()
                                .next()
                                .unwrap_or("")
                                .to_string();
                            seen3_bg.lock().unwrap().push(first.clone());
                            let resp = if first.contains("/renew") {
                                let body = r#"{"code":403,"reason":"EDGE_LEASE_REVOKED","message":"revoked"}"#;
                                format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                )
                            } else {
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{acquire_body}",
                                    acquire_body.len()
                                )
                            };
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            let cfg3 = berth::berth::BerthConfig {
                schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
                central_url: format!("http://127.0.0.1:{port3}"),
                api_key: String::new(),
                platform_keys: std::collections::BTreeMap::new(),
                user_session: None,
                mgmt_entries: Vec::new(),
                zone_preference: "cn_mainland".to_string(),
                allow_insecure_http_for_tests: true,
            };
            let mut shim3 = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
                bind_addr: "127.0.0.1:0".to_string(),
                ingress_url: format!("http://127.0.0.1:{port3}"),
                lease_id: "lease-orig-3".to_string(),
                lease_token: "tok-orig-3".to_string(),
                work_session_id: "ws-blank-id".to_string(),
                cage_tz: "America/Chicago".to_string(),
                cage_country: "US".to_string(),
                cage_strict: true,
                rebind_file: None,
                ready_file: None,
                upstream_timeout: std::time::Duration::from_secs(5),
                abort_retries_on_rebind: false,
                exec_os: "Linux".to_string(),
                exec_os_version: "Debian 13".to_string(),
                exec_arch: "x86_64".to_string(),
                initial_account_id: Some(26),
                platform: "anthropic".to_string(),
            })
            .expect("start shim3");
            let guard3 =
                OwnedLeaseGuard::new(cfg3.clone(), "tok-bearer".into(), "lease-orig-3".into());
            let expired3 = (chrono::Utc::now() - chrono::Duration::seconds(5)).to_rfc3339();
            let mut renewer3 = LeaseRenewalHandle::start(
                cfg3,
                "tok-bearer".into(),
                "lease-orig-3".into(),
                expired3,
                shim3.lease_token_updater(),
                Some(LeaseReacquireSpec {
                    lease_id_slot: guard3.lease_id_handle(),
                    base_request: berth::berth::LeaseRequest {
                        agent: "claude".into(),
                        work_session_id: Some("ws-blank-id".into()),
                        account_id: None,
                        landing_node_id: None,
                        account_preference: Vec::new(),
                        zone_preference: "cn_mainland".into(),
                        isolation_mode: berth::berth::IsolationMode::Vm,
                        cohort_hint: None,
                        rebind_ref: None,
                        ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.into(),
                    },
                    pinned_account_id: Some(26),
                    pinned_cage_id: Some("cage-26".to_string()),
                    pinned_landing_node_id: Some(10),
                    expected_region: Some((
                        "America/Chicago".to_string(),
                        "en_US.UTF-8".to_string(),
                        "US".to_string(),
                    )),
                }),
            )
            .expect("start renewer3");

            // Bounded termination wait (never hangs if a regression reintroduces retry loops).
            let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let mut finished = false;
            while std::time::Instant::now() < wait_deadline {
                if renewer3.thread.as_ref().is_some_and(|t| t.is_finished()) {
                    finished = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            assert!(
                finished,
                "{case_name}: worker thread must exit promptly fail-closed instead of looping"
            );
            // Explicitly verify shim's cached lease token was revoked fail-closed BEFORE
            // shutting down the mock server (so a 502 connect error can never mask failure).
            let mut probe =
                std::net::TcpStream::connect(shim3.listen_addr()).expect("connect shim3");
            let shim_tok = shim3.shim_token();
            let probe_req = format!(
                "GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {shim_tok}\r\nConnection: close\r\n\r\n",
                shim3.listen_addr().port()
            );
            let _ = probe.write_all(probe_req.as_bytes());
            let mut resp_buf = Vec::new();
            let _ = probe.read_to_end(&mut resp_buf);
            let resp_str = String::from_utf8_lossy(&resp_buf);
            assert!(
                resp_str.starts_with("HTTP/1.1 503 ") && resp_str.contains("lease_token_revoked"),
                "{case_name}: revoked shim must return 503 lease_token_revoked, got: {resp_str}"
            );
            renewer3.stop();
            stop3.store(true, std::sync::atomic::Ordering::Release);
            srv3.join().expect("srv3");
            let reqs3 = seen3.lock().unwrap();
            assert_eq!(
                reqs3.len(),
                2,
                "{case_name}: must NOT issue a second acquire: {reqs3:?}"
            );
            shim3.shutdown();
            std::mem::forget(guard3);
        }
    }
}

#[cfg(test)]
mod vm_and_exec_cli_tests {
    use super::*;
    use std::io::Cursor;

    fn sample_exec_args(agent: &str, prompt: Option<&str>) -> ExecCliArgs {
        ExecCliArgs {
            agent: agent.to_string(),
            cwd: None,
            resume: None,
            mode: None,
            write: false,
            workstation: false,
            attach: Vec::new(),
            timeout: 300,
            output: None,
            key: None,
            account: None,
            zone: None,
            dry_run: true,
            store_dir: None,
            prompt: prompt.map(str::to_string),
            raw_args: Vec::new(),
        }
    }

    #[test]
    fn vm_agents_report_comes_strictly_from_builtin_registry() {
        let rows = build_vm_agents_report();
        let ids: Vec<&str> = rows.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec!["claude", "codex", "agy", "grok"]);
        let claude = rows.iter().find(|r| r.id == "claude").unwrap();
        assert!(claude.aliases.contains(&"cc"));
        assert_eq!(claude.platform, "anthropic");
        assert!(claude.supports_stream_json);
        let agy = rows.iter().find(|r| r.id == "agy").unwrap();
        assert_eq!(
            agy.session_store_kind,
            berth::agent_adapter::SessionStoreKind::SqliteOnlineBackup
        );
    }

    #[test]
    fn vm_status_report_is_read_only_on_missing_store_and_reports_companions() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let store_dir = tmp.path().join("nonexistent-store");

        let report = build_vm_status_report(&state_dir, &store_dir).unwrap();
        assert!(!report.store_initialized);
        assert!(report.active_generation.is_none());
        assert!(report.rollback_generation.is_none());
        assert!(report.generations.is_empty());
        assert!(report.live_pins.is_empty());
        assert!(!store_dir.exists(), "berth vm status must stay read-only");

        let comp_names: Vec<&str> = report.companions.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            comp_names,
            vec![
                "berth-vmhost",
                "berth-bridge",
                "berth-guestd",
                "berth-sshfs",
                "berth-vz",
            ]
        );
    }

    #[test]
    fn exec_claude_dry_run_compiles_plan_redacts_secrets_and_zero_env_leak() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = berth::berth::BerthPaths::new(
            tmp.path().join("config/berth.json"),
            tmp.path().join("state"),
        );
        let ws = tmp.path().join("workspace");
        std::fs::create_dir_all(&ws).unwrap();

        let mut args = sample_exec_args("claude", Some("hello"));
        args.cwd = Some(ws.clone());

        let summary = build_exec_dry_run_summary(&args, &paths, "hello".into(), true, 0).unwrap();
        assert!(summary.dry_run);
        assert_eq!(summary.agent.id, "claude");
        assert_eq!(summary.mode, "read-only");
        assert_eq!(summary.guest_cwd, "/workspace");
        assert_eq!(summary.plan["read_only_workspace"], true);
        assert_eq!(summary.plan["workstation_enabled"], false);
        assert_eq!(summary.host_recursion["current_depth"], 0);
        assert_eq!(summary.host_recursion["next_depth"], 1);
        assert_eq!(summary.host_recursion["leaked_to_vm"], false);

        let argv: Vec<&str> = summary.plan["argv"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(argv.contains(&"claude"));
        assert!(argv.contains(&"-p"));
        assert!(argv.contains(&"stream-json"));
        assert!(argv.contains(&"plan"));

        let set_env = summary.gateway_binding["set_env"].as_object().unwrap();
        for (k, v) in set_env {
            assert!(
                !berth::agent_adapter::is_forbidden_berth_env_key(k),
                "forbidden BERTH_*/AGS_BERTH_* leaked: {k}"
            );
            assert!(
                !k.eq_ignore_ascii_case(berth::vm::HOST_CALL_DEPTH_ENV),
                "_BERTH_HOST_CALL_DEPTH must never leak into guest VM env"
            );
            assert!(
                !v.as_str()
                    .unwrap_or("")
                    .contains("dry-run-ephemeral-session-token"),
                "raw secret token must be redacted in dry-run output for key {k}"
            );
        }
        assert!(
            set_env
                .get("ANTHROPIC_AUTH_TOKEN")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.starts_with("sha256:")),
            "ANTHROPIC_AUTH_TOKEN must be redacted as sha256 fingerprint"
        );
    }

    #[test]
    fn exec_grok_write_dry_run_and_workstation_modes_forward_raw_args() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = berth::berth::BerthPaths::new(
            tmp.path().join("config/berth.json"),
            tmp.path().join("state"),
        );
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let (prefix, suffix) = split_at_double_dash(
            [
                "berth",
                "exec",
                "grok",
                "--write",
                "--dry-run",
                "--json",
                "--",
                "--model",
                "grok-4",
            ]
            .into_iter()
            .map(OsString::from)
            .collect(),
        );
        let parsed = Cli::try_parse_from(&prefix).unwrap();
        assert!(parsed.json);
        let Command::Exec {
            agent,
            write,
            workstation,
            dry_run,
            mode,
            mut raw_args,
            ..
        } = parsed.command
        else {
            panic!("expected Command::Exec");
        };
        assert_eq!(agent, "grok");
        assert!(write);
        assert!(!workstation);
        assert!(dry_run);
        raw_args.extend(os_args_to_strings(&suffix));
        assert_eq!(raw_args, vec!["--model", "grok-4"]);

        let mut args = sample_exec_args(&agent, None);
        args.cwd = Some(ws.clone());
        args.write = write;
        args.mode = mode;
        args.raw_args = raw_args;

        let summary = build_exec_dry_run_summary(&args, &paths, String::new(), true, 1).unwrap();
        assert_eq!(summary.agent.id, "grok");
        assert_eq!(summary.mode, "workspace-write");
        assert_eq!(summary.plan["read_only_workspace"], false);
        assert_eq!(summary.plan["workstation_enabled"], false);
        let argv: Vec<&str> = summary.plan["argv"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(argv.windows(2).any(|w| w == ["--model", "grok-4"]));
        assert!(
            argv.windows(2)
                .any(|w| w == ["--permission-mode", "acceptEdits"])
        );

        // Also test `--workstation` shorthand -> ExecMode::Full.
        let mut ws_args = sample_exec_args("cc", Some("deploy"));
        ws_args.cwd = Some(ws);
        ws_args.workstation = true;
        let full = build_exec_dry_run_summary(&ws_args, &paths, "deploy".into(), false, 2).unwrap();
        assert_eq!(full.agent.id, "claude");
        assert_eq!(full.mode, "full");
        assert_eq!(full.plan["read_only_workspace"], false);
        assert_eq!(full.plan["workstation_enabled"], true);
    }

    #[test]
    fn exec_rejects_recursion_depth_3_and_unknown_agent_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = berth::berth::BerthPaths::new(
            tmp.path().join("config/berth.json"),
            tmp.path().join("state"),
        );
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        let mut args = sample_exec_args("claude", Some("nested"));
        args.cwd = Some(ws.clone());
        let err = build_exec_dry_run_summary(&args, &paths, "nested".into(), true, 3).unwrap_err();
        assert!(
            err.to_string().contains("recursion depth 3"),
            "depth 3 must be rejected fail-closed, got: {err}"
        );

        let mut unknown = sample_exec_args("does-not-exist", Some("hi"));
        unknown.cwd = Some(ws);
        let err_agent =
            build_exec_dry_run_summary(&unknown, &paths, "hi".into(), true, 0).unwrap_err();
        assert!(err_agent.to_string().contains("unknown agent"));
    }

    #[test]
    fn exec_attach_sanitizes_via_inbox_broker_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = berth::berth::BerthPaths::new(
            tmp.path().join("config/berth.json"),
            tmp.path().join("state"),
        );
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let note = ws.join("notes.txt");
        std::fs::write(&note, b"debug report content\n").unwrap();

        let mut args = sample_exec_args("grok", Some("inspect attachment"));
        args.cwd = Some(ws.clone());
        args.attach = vec![note.clone()];

        let summary =
            build_exec_dry_run_summary(&args, &paths, "inspect attachment".into(), true, 0)
                .unwrap();
        assert_eq!(summary.attachments.len(), 1);
        assert!(summary.attachments[0].guest_path.starts_with("/tmp/inbox/"));
        let serialized = serde_json::to_string(&summary.plan).unwrap();
        assert!(
            !serialized.contains(&note.display().to_string()),
            "raw host attachment path must NEVER enter guest ExecPlan"
        );
        assert!(
            serialized.contains("\"/tmp/inbox\""),
            "ExecPlan --add-dir must pass /tmp/inbox directory, not a file path: {serialized}"
        );

        #[cfg(unix)]
        {
            let link = ws.join("link.txt");
            std::os::unix::fs::symlink(&note, &link).unwrap();
            let mut bad_args = sample_exec_args("grok", Some("bad"));
            bad_args.cwd = Some(ws);
            bad_args.attach = vec![link];
            assert!(
                build_exec_dry_run_summary(&bad_args, &paths, "bad".into(), true, 0).is_err(),
                "symlink attachment must fail closed via InboxBroker O_NOFOLLOW"
            );
        }
    }

    #[test]
    fn exec_prompt_resolves_dash_and_piped_stdin_and_cli_parses_vm_subcommands() {
        let mut piped = Cursor::new(b"from stdin".as_slice());
        assert_eq!(
            resolve_exec_prompt(Some("-".into()), true, &mut piped, false).unwrap(),
            "from stdin"
        );
        let mut piped2 = Cursor::new(b"piped body".as_slice());
        assert_eq!(
            resolve_exec_prompt(None, false, &mut piped2, false).unwrap(),
            "piped body"
        );
        let mut empty_tty = Cursor::new(b"".as_slice());
        assert!(resolve_exec_prompt(None, true, &mut empty_tty, false).is_err());

        assert!(Cli::try_parse_from(["berth", "vm", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["berth", "vm", "agents", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["berth", "vm", "probe-hcs", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["berth", "vm", "init"]).is_ok());
        assert!(Cli::try_parse_from(["berth", "vm", "init", "--store-dir", "/tmp/s"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "berth",
                "vm",
                "init",
                "--offline",
                "--release-url",
                "https://mirror.example/vm-images",
                "--allow-downgrade",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["berth", "vm", "update"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "berth",
                "vm",
                "update",
                "--release-url",
                "https://mirror.example/vm-images",
                "--allow-downgrade",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "berth",
                "vm",
                "update",
                "--manifest",
                "m.json",
                "--artifacts-dir",
                "/tmp/a",
                "--pubkey",
                "k.pem",
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["berth", "vm", "rollback", "--store-dir", "/tmp/s"]).is_ok());
        assert!(Cli::try_parse_from(["berth", "vm", "gc", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["berth", "exec", "claude", "--dry-run", "-"]).is_ok());
        assert!(
            Cli::try_parse_from(["berth", "exec", "claude", "--write", "--workstation"]).is_err(),
            "conflicting --write and --workstation must fail closed"
        );
    }

    fn test_sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn publish_verified_test_generation(
        store_dir: &Path,
        stage_dir: &Path,
        gen_id: &str,
    ) -> berth::vm::GenerationManifest {
        std::fs::create_dir_all(stage_dir).unwrap();
        let write_art = |name: &str, data: &[u8]| -> (String, u64, String) {
            std::fs::write(stage_dir.join(name), data).unwrap();
            (name.to_string(), data.len() as u64, test_sha256_hex(data))
        };
        let (k_name, k_sz, k_sha) = write_art("vmlinux", format!("kernel-{gen_id}").as_bytes());
        let (b_name, b_sz, b_sha) = write_art("base.erofs", format!("base-{gen_id}").as_bytes());
        let (a_name, a_sz, a_sha) =
            write_art("agents.erofs", format!("agents-{gen_id}").as_bytes());
        let manifest = berth::vm::GenerationManifest {
            schema_version: berth::vm::GENERATION_SCHEMA_VERSION,
            generation_id: gen_id.to_string(),
            arch: "x86_64".to_string(),
            created_at: "2026-12-23T16:00:00Z".to_string(),
            kernel: berth::vm::KernelArtifact {
                filename: k_name,
                sha256: k_sha,
                size_bytes: k_sz,
            },
            base_layer: berth::vm::BaseLayerArtifact {
                filename: b_name,
                sha256: b_sha,
                verity_root_hash: "1".repeat(64),
                verity_salt: "deadbeef".to_string(),
                data_blocks: 1024,
                size_bytes: b_sz,
                fs_format: Some("ext4".to_string()),
                verity_layout: Some(berth::vm::VerityLayout::Appended),
                verity_filename: None,
                verity_sha256: None,
                verity_size_bytes: None,
                vhdx_filename: None,
                vhdx_sha256: None,
                vhdx_size_bytes: None,
            },
            agents_layer: berth::vm::AgentsLayerArtifact {
                filename: a_name,
                sha256: a_sha,
                verity_root_hash: "2".repeat(64),
                verity_salt: "cafebabe".to_string(),
                data_blocks: 512,
                size_bytes: a_sz,
                agents: vec![berth::vm::AgentManifestEntry {
                    id: "claude".into(),
                    version: "2.1.0".into(),
                    sha256: "3".repeat(64),
                }],
                fs_format: None,
                verity_layout: Some(berth::vm::VerityLayout::Appended),
                verity_filename: None,
                verity_sha256: None,
                verity_size_bytes: None,
                vhdx_filename: None,
                vhdx_sha256: None,
                vhdx_size_bytes: None,
            },
            signature_ed25519_b64: String::new(),
        };
        let store = berth::vm::ImageStore::open(store_dir);
        store.publish(&manifest, Some(stage_dir), None).unwrap();
        manifest
    }

    #[test]
    fn exec_cwd_wiring_produces_distinct_workspace_grants_and_mounts() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = berth::berth::BerthPaths::new(
            tmp.path().join("config/berth.json"),
            tmp.path().join("state"),
        );
        let dir_a = tmp.path().join("dir_a");
        let dir_b = tmp.path().join("dir_b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::write(dir_a.join("marker.txt"), b"from-dir-a").unwrap();
        std::fs::write(dir_b.join("marker.txt"), b"from-dir-b").unwrap();

        // 1. `--dry-run` JSON output for `--cwd dir_a` (read-only) vs `--cwd dir_b` (workspace-write).
        let mut args_a = sample_exec_args("claude", Some("inspect a"));
        args_a.cwd = Some(dir_a.clone());
        let summary_a =
            build_exec_dry_run_summary(&args_a, &paths, "inspect a".into(), true, 0).unwrap();

        let mut args_b = sample_exec_args("claude", Some("edit b"));
        args_b.cwd = Some(dir_b.clone());
        args_b.write = true;
        let summary_b =
            build_exec_dry_run_summary(&args_b, &paths, "edit b".into(), true, 0).unwrap();

        let canon_a = std::fs::canonicalize(&dir_a).unwrap().display().to_string();
        let canon_b = std::fs::canonicalize(&dir_b).unwrap().display().to_string();
        assert_eq!(summary_a.workspace_host_path, canon_a);
        assert_eq!(summary_b.workspace_host_path, canon_b);
        assert_ne!(
            summary_a.workspace_host_path, summary_b.workspace_host_path,
            "two distinct --cwd dirs must produce distinct workspace_host_path"
        );
        assert_ne!(
            summary_a.mount_grant.host_root, summary_b.mount_grant.host_root,
            "two distinct --cwd dirs must produce distinct mount_grant.host_root"
        );
        assert_ne!(
            (
                summary_a.mount_grant.root_dev,
                summary_a.mount_grant.root_ino
            ),
            (
                summary_b.mount_grant.root_dev,
                summary_b.mount_grant.root_ino
            ),
            "distinct --cwd dirs must produce distinct verified file identities"
        );
        assert_eq!(summary_a.mount_grant.export_name, "workspace");
        assert_eq!(summary_a.mount_grant.mount_point, "/workspace");
        assert!(summary_a.mount_grant.read_only);
        assert_eq!(summary_a.mount_grant.access, "ro");
        assert_eq!(summary_a.mount_grant.workstation_mode, "read_only");

        assert!(!summary_b.mount_grant.read_only);
        assert_eq!(summary_b.mount_grant.access, "rw");
        assert_eq!(summary_b.mount_grant.workstation_mode, "standard");

        let json_a = serde_json::to_value(&summary_a).unwrap();
        let json_b = serde_json::to_value(&summary_b).unwrap();
        assert_eq!(json_a["workspace_host_path"], canon_a);
        assert_eq!(json_b["workspace_host_path"], canon_b);
        assert_eq!(json_a["mount_grant"]["read_only"], true);
        assert_eq!(json_b["mount_grant"]["read_only"], false);

        // 2. Live ExecOrchestrator + ExecCommandRequest + WorkspaceBoundExecDriver wiring with FakeVmBackend.
        let store_dir = berth::berth::default_vm_image_store_dir(&paths.state_dir);
        let manifest =
            publish_verified_test_generation(&store_dir, &tmp.path().join("stage"), "gen-exec-1");
        let real_home = tmp.path().join("fake-home");
        std::fs::create_dir_all(&real_home).unwrap();
        let config_dir = paths.config_file.parent().unwrap();
        std::fs::create_dir_all(config_dir).unwrap();

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let run_for_dir = |dir: &Path,
                               acct: &str,
                               mode: berth::agent_adapter::ExecMode,
                               expected_marker: &str| {
                let paths = paths.clone();
                let store_dir = store_dir.clone();
                let manifest = manifest.clone();
                let real_home = real_home.clone();
                let dir = dir.to_path_buf();
                let acct = acct.to_string();
                let expected_marker = expected_marker.to_string();
                async move {
                    let config_dir = paths.config_file.parent().unwrap();
                    let ws_binding = std::sync::Arc::new(
                        VmWorkspaceBinding::build(
                            &dir,
                            &real_home,
                            &paths.state_dir,
                            config_dir,
                            mode.read_only_workspace(),
                        )
                        .unwrap(),
                    );
                    // Prove MountPolicyGuard anchored at THIS exact host `--cwd` serves its marker file
                    // and enforces `ExecMode::read_only_workspace()` on write attempts!
                    let handle = ws_binding
                        .mount_guard
                        .open(
                            "/workspace/marker.txt",
                            berth::workstation::FsOpenFlags::read_only(),
                        )
                        .unwrap();
                    let data = ws_binding.mount_guard.read(handle, 0, 128).unwrap();
                    ws_binding.mount_guard.close(handle).unwrap();
                    assert_eq!(String::from_utf8(data).unwrap(), expected_marker);
                    let write_probe = ws_binding.mount_guard.open(
                        "/workspace/write-probe.txt",
                        berth::workstation::FsOpenFlags::read_write_create(0o644),
                    );
                    if mode.read_only_workspace() {
                        assert_eq!(
                            write_probe.unwrap_err().kind,
                            berth::workstation::FsErrorKind::ReadOnly,
                            "ReadOnly ExecMode must enforce RO MountPolicyGuard on /workspace"
                        );
                    } else {
                        let wh = write_probe.unwrap();
                        ws_binding.mount_guard.close(wh).unwrap();
                    }

                    let seen_mounts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
                    let seen_mounts_hook = std::sync::Arc::clone(&seen_mounts);
                    let seen_net_binds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
                    let seen_net_binds_hook = std::sync::Arc::clone(&seen_net_binds);

                    let fake_backend = std::sync::Arc::new(berth::vm::FakeVmBackend::new());
                    fake_backend.set_guest_hook(std::sync::Arc::new(move |_handle, guest_tr| {
                        let seen_mounts = std::sync::Arc::clone(&seen_mounts_hook);
                        let seen_net_binds = std::sync::Arc::clone(&seen_net_binds_hook);
                        tokio::spawn(async move {
                            let ctrl = guest_tr.accept_channel().await.expect("accept control");
                            assert_eq!(ctrl.channel(), berth_protocol::ChannelKind::Control);
                            let mut start_env = ctrl.recv_control().await.unwrap().unwrap();
                            if matches!(
                                start_env.payload,
                                berth_protocol::ControlMessage::Hello { .. }
                            ) {
                                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                                    start_env.id,
                                    berth_protocol::ControlMessage::HelloAck {
                                        vm_epoch: 1,
                                        guest_version: "test".into(),
                                        capabilities: vec![],
                                    },
                                ))
                                .await
                                .unwrap();
                                start_env = ctrl.recv_control().await.unwrap().unwrap();
                            }
                            let session_id = match start_env.payload {
                                berth_protocol::ControlMessage::StartSession {
                                    session_id, ..
                                } => session_id,
                                other => panic!("expected StartSession, got {other:?}"),
                            };
                            ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                                start_env.id,
                                berth_protocol::ControlMessage::SessionStarted {
                                    session_id: session_id.clone(),
                                    pid: 4242,
                                },
                            ))
                            .await
                            .unwrap();

                            // Accept NetFrame stream & verify StreamBind header.
                            let net_s = guest_tr.accept_channel().await.expect("accept netframe");
                            assert_eq!(net_s.channel(), berth_protocol::ChannelKind::NetFrame);
                            let bind_raw = net_s.recv().await.unwrap().unwrap();
                            let bind_val: serde_json::Value =
                                serde_json::from_slice(&bind_raw).unwrap();
                            seen_net_binds
                                .lock()
                                .unwrap()
                                .push(bind_val["session_id"].as_str().unwrap().to_string());

                            // Receive MountGrant & reply MountGrantAck.
                            let mount_env = ctrl.recv_control().await.unwrap().unwrap();
                            if let berth_protocol::ControlMessage::MountGrant {
                                session_id: msid,
                                mount_id,
                                mount_point,
                                export_name,
                                read_only,
                                ssh_host_pubkey_openssh,
                                ..
                            } = mount_env.payload
                            {
                                seen_mounts.lock().unwrap().push((
                                    msid.clone(),
                                    mount_id.clone(),
                                    mount_point,
                                    export_name,
                                    read_only,
                                    ssh_host_pubkey_openssh,
                                ));
                                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                                    mount_env.id,
                                    berth_protocol::ControlMessage::MountGrantAck {
                                        session_id: msid,
                                        mount_id,
                                        ok: true,
                                        error: None,
                                    },
                                ))
                                .await
                                .unwrap();
                            } else {
                                panic!("expected MountGrant");
                            }

                            // Accept Exec channel (may arrive alongside WorkflowAssetSync on Control)
                            // and verify StreamBind header arrives as frame 1 before stdin payload!
                            let exec_s = guest_tr.accept_channel().await.expect("accept exec");
                            assert_eq!(exec_s.channel(), berth_protocol::ChannelKind::Exec);
                            let exec_bind_raw =
                                exec_s.recv().await.unwrap().expect("exec bind frame");
                            let exec_bind_val: serde_json::Value =
                                serde_json::from_slice(&exec_bind_raw).unwrap();
                            assert_eq!(
                                exec_bind_val["session_id"].as_str(),
                                Some(session_id.as_str())
                            );
                            while let Ok(Some(_)) = exec_s.recv().await {}
                            exec_s
                                .send(bytes::Bytes::from_static(b"ok-from-vm"))
                                .await
                                .unwrap();
                            exec_s.finish().await.unwrap();

                            ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                                99,
                                berth_protocol::ControlMessage::SessionExited {
                                    session_id,
                                    exit_code: 0,
                                    signal: None,
                                },
                            ))
                            .await
                            .unwrap();
                            // Keep guest transport alive until host closes or sends Shutdown so
                            // StreamMux flushes SessionExited cleanly before dropping.
                            while let Ok(Some(env)) = ctrl.recv_control().await {
                                if matches!(
                                    env.payload,
                                    berth_protocol::ControlMessage::Shutdown { .. }
                                ) {
                                    break;
                                }
                            }
                            drop(net_s);
                            guest_tr.close().await;
                        });
                    }));

                    let store = std::sync::Arc::new(berth::vm::ImageStore::open(&store_dir));
                    let vm_spec = build_account_vm_spec_from_manifest(
                        &store,
                        &manifest,
                        &paths.state_dir,
                        &acct,
                        "fake",
                    )
                    .unwrap();
                    let vm_manager = std::sync::Arc::new(
                        berth::vm::VmManager::new(
                            std::sync::Arc::clone(&fake_backend)
                                as std::sync::Arc<dyn berth::vm::VmBackend>,
                            berth::vm::VmManagerConfig::default(),
                        )
                        .with_image_store(store),
                    );
                    let registry =
                        std::sync::Arc::new(berth::agent_adapter::AgentRegistry::builtin());
                    let adapter = registry.resolve("claude").unwrap();
                    let req = ExecCommandRequest {
                        workspace_host_path: ws_binding.workspace_host_path.clone(),
                        mount_grant: ws_binding.mount_grant.clone(),
                        workspace_binding: std::sync::Arc::clone(&ws_binding),
                        orchestrated_params: berth::vm::OrchestratedExecParams {
                            agent: "claude".into(),
                            vm_spec,
                            gateway_ctx: berth::agent_adapter::GatewayContext::new(
                                "http://127.0.0.1:18080",
                                "tok-exec-test",
                                "UTC",
                                "en_US.UTF-8",
                                "US",
                            ),
                            gateway_loopback_port: 18080,
                            guest_cwd: "/workspace".into(),
                            request: berth::agent_adapter::ExecRequest {
                                prompt: "hello".into(),
                                mode,
                                ..Default::default()
                            },
                            timeout_override: Some(std::time::Duration::from_secs(5)),
                            host_call_depth_override: Some(0),
                        },
                        shim_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 18080)),
                        upstream: std::sync::Arc::new(berth::vm::DisabledEgressConnector),
                        inbox_attachments: Vec::new(),
                        host_home: real_home,
                        workflow_assets: adapter.workflow_assets(),
                        store_spec: adapter.session_store(),
                        account_key: "acct-exec-test".to_string(),
                        cage_home_dir: None,
                        priority_resume_id: None,
                        mirror_state_dir: None,
                        shutdown_rx: None,
                        json_mode: true,
                    };

                    let res = execute_vm_command(registry, std::sync::Arc::clone(&vm_manager), req)
                        .await
                        .unwrap();
                    assert_eq!(res.exit_code, 0);
                    vm_manager.shutdown_all(false).await.unwrap();

                    let mounts = seen_mounts.lock().unwrap().clone();
                    let binds = seen_net_binds.lock().unwrap().clone();
                    assert_eq!(mounts.len(), 1);
                    assert_eq!(binds.len(), 1);
                    assert_eq!(mounts[0].0, binds[0]);
                    assert_eq!(mounts[0].2, "/workspace");
                    assert_eq!(mounts[0].3, "workspace");
                    assert_eq!(mounts[0].4, mode.read_only_workspace());
                    mounts[0].5.clone()
                }
            };

            let pubkey_a = run_for_dir(
                &dir_a,
                "acct-a",
                berth::agent_adapter::ExecMode::ReadOnly,
                "from-dir-a",
            )
            .await;
            let pubkey_b = run_for_dir(
                &dir_b,
                "acct-b",
                berth::agent_adapter::ExecMode::WorkspaceWrite,
                "from-dir-b",
            )
            .await;
            assert_ne!(
                pubkey_a, pubkey_b,
                "each exec session must mint its own ephemeral workstation SSH host keypair"
            );
        });
    }

    #[test]
    fn berth_launch_vm_preflight_fails_closed_before_lease_and_runs_interactive_when_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let config_file = tmp.path().join("config/berth.json");
        let paths = berth::berth::BerthPaths::new(config_file, state_dir.clone());

        // Start a local mock Berth Central server counting any lease acquisition attempt.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let central_addr = listener.local_addr().unwrap();
        let lease_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stop_srv = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hits_bg = std::sync::Arc::clone(&lease_hits);
        let stop_bg = std::sync::Arc::clone(&stop_srv);
        listener.set_nonblocking(true).unwrap();
        let srv_handle = std::thread::spawn(move || {
            while !stop_bg.load(std::sync::atomic::Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        let _ = stream.write_all(
                            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
                        );
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let cfg = berth::berth::BerthConfig {
            schema: berth::berth::BERTH_CONFIG_SCHEMA.to_string(),
            central_url: format!("http://{central_addr}"),
            api_key: "sk-test-preflight-key".to_string(),
            platform_keys: Default::default(),
            user_session: None,
            mgmt_entries: Vec::new(),
            zone_preference: "auto".to_string(),
            allow_insecure_http_for_tests: true,
        };
        berth::berth::save_config(&paths, &cfg).unwrap();

        // 1. Uninitialized host MUST fail closed BEFORE calling acquire_lease() (0 HTTP hits!).
        for dry_run in [false, true] {
            let err = cmd_berth_launch_inner(
                &paths,
                "claude",
                None,
                None,
                None,
                false,
                ToolLaunchCliOptions::default(),
                true,
                None,
                dry_run,
                false,
                &[],
                true,
                None,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("berth vm init")
                    || err.to_string().contains("unavailable"),
                "uninitialized vm launch (dry_run={dry_run}) must fail closed with actionable message, got: {err}"
            );
        }
        assert_eq!(
            lease_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "uninitialized vm launch MUST NEVER call acquire_lease()"
        );

        stop_srv.store(true, std::sync::atomic::Ordering::Release);
        let _ = srv_handle.join();

        // 2. Publish a verified generation + prepare workspace + host workflow assets.
        let store_dir = berth::berth::default_vm_image_store_dir(&state_dir);
        let manifest = publish_verified_test_generation(
            &store_dir,
            &tmp.path().join("stage-interactive"),
            "gen-int-1",
        );
        let fake_backend = std::sync::Arc::new(berth::vm::FakeVmBackend::new());
        let ready = preflight_vm_readiness(
            &state_dir,
            std::sync::Arc::clone(&fake_backend) as std::sync::Arc<dyn berth::vm::VmBackend>,
        )
        .expect("verified generation + available backend must pass preflight");
        assert_eq!(ready.manifest.generation_id, manifest.generation_id);
        assert!(ready.capabilities.available);

        let workspace_dir = tmp.path().join("project-ws");
        let real_home = tmp.path().join("user-home");
        std::fs::create_dir_all(&workspace_dir).unwrap();
        std::fs::create_dir_all(real_home.join(".claude")).unwrap();
        std::fs::write(
            real_home.join(".claude").join("CLAUDE.md"),
            b"# Project rules\n",
        )
        .unwrap();

        let ws_binding = std::sync::Arc::new(
            VmWorkspaceBinding::build(
                &workspace_dir,
                &real_home,
                &state_dir,
                paths.config_file.parent().unwrap(),
                false,
            )
            .unwrap(),
        );

        // 3. Dry-run outputs complete Micro-VM launch plan WITHOUT acquiring any lease!
        let dry_plan = build_vm_interactive_dry_run_plan(
            "claude",
            &ready,
            &ws_binding,
            &real_home,
            &["--model".into(), "claude-sonnet-4-5".into()],
            false,
            true,
        )
        .unwrap();
        assert_eq!(dry_plan["dry_run"], true);
        assert_eq!(dry_plan["lease_acquired"], false);
        assert_eq!(dry_plan["isolation_mode"], "vm");
        assert_eq!(dry_plan["agent"], "claude");
        assert_eq!(dry_plan["backend"]["active_generation"], "gen-int-1");
        assert_eq!(
            dry_plan["workspace_host_path"],
            ws_binding.workspace_host_path.display().to_string()
        );
        assert_eq!(dry_plan["mount_grant"]["read_only"], false);
        assert_eq!(dry_plan["workflow_assets"]["projected_count"], 1);
        assert_eq!(
            dry_plan["status_publisher"]["guest_status_file"],
            berth::agent_adapter::NEUTRAL_STATUS_FILE_PATH
        );

        // 4. Interactive launcher wires VmManager + AgentRegistry + WorkstationSshServer +
        //    UserspaceNetRouter + CageShim loopback + WorkflowAssetProjector + VmStatusPublisher!
        let mut shim = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: "http://127.0.0.1:9".to_string(),
            lease_id: "lease-vm-test".to_string(),
            lease_token: "tok-lease-secret".to_string(),
            work_session_id: "ws-vm-test".to_string(),
            cage_tz: "UTC".to_string(),
            cage_country: "US".to_string(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: "Linux".to_string(),
            exec_os_version: "Debian 13".to_string(),
            exec_arch: "x64".to_string(),
            initial_account_id: Some(7),
            platform: "anthropic".to_string(),
        })
        .unwrap();

        let saw_status = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_workflow_asset = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_mount = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_net = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_status_h = std::sync::Arc::clone(&saw_status);
        let saw_asset_h = std::sync::Arc::clone(&saw_workflow_asset);
        let saw_mount_h = std::sync::Arc::clone(&saw_mount);
        let saw_net_h = std::sync::Arc::clone(&saw_net);

        fake_backend.set_guest_hook(std::sync::Arc::new(move |_handle, guest_tr| {
            let saw_status = std::sync::Arc::clone(&saw_status_h);
            let saw_asset = std::sync::Arc::clone(&saw_asset_h);
            let saw_mount = std::sync::Arc::clone(&saw_mount_h);
            let saw_net = std::sync::Arc::clone(&saw_net_h);
            tokio::spawn(async move {
                let ctrl = guest_tr.accept_channel().await.expect("control");
                assert_eq!(ctrl.channel(), berth_protocol::ChannelKind::Control);
                let mut start_env = ctrl.recv_control().await.unwrap().unwrap();
                if matches!(
                    start_env.payload,
                    berth_protocol::ControlMessage::Hello { .. }
                ) {
                    ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                        start_env.id,
                        berth_protocol::ControlMessage::HelloAck {
                            vm_epoch: 1,
                            guest_version: "test".into(),
                            capabilities: vec![],
                        },
                    ))
                    .await
                    .unwrap();
                    start_env = ctrl.recv_control().await.unwrap().unwrap();
                }
                let session_id = match start_env.payload {
                    berth_protocol::ControlMessage::StartSession {
                        session_id,
                        env,
                        workstation_enabled,
                        read_only_workspace,
                        ..
                    } => {
                        assert!(workstation_enabled);
                        assert!(!read_only_workspace);
                        for k in env.keys() {
                            assert!(!berth::agent_adapter::is_forbidden_berth_env_key(k));
                            assert!(!k.eq_ignore_ascii_case(berth::vm::HOST_CALL_DEPTH_ENV));
                        }
                        session_id
                    }
                    other => panic!("expected StartSession, got {other:?}"),
                };
                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    start_env.id,
                    berth_protocol::ControlMessage::SessionStarted {
                        session_id: session_id.clone(),
                        pid: 9001,
                    },
                ))
                .await
                .unwrap();

                // Accept NetFrame stream.
                let net_s = guest_tr.accept_channel().await.expect("netframe");
                assert_eq!(net_s.channel(), berth_protocol::ChannelKind::NetFrame);
                let _ = net_s.recv().await.unwrap().unwrap();
                saw_net.store(true, std::sync::atomic::Ordering::SeqCst);

                // Receive MountGrant & reply MountGrantAck.
                let mount_env = ctrl.recv_control().await.unwrap().unwrap();
                if let berth_protocol::ControlMessage::MountGrant {
                    session_id: msid,
                    mount_id,
                    mount_point,
                    read_only,
                    ..
                } = mount_env.payload
                {
                    assert_eq!(mount_point, "/workspace");
                    assert!(!read_only);
                    saw_mount.store(true, std::sync::atomic::Ordering::SeqCst);
                    ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                        mount_env.id,
                        berth_protocol::ControlMessage::MountGrantAck {
                            session_id: msid,
                            mount_id,
                            ok: true,
                            error: None,
                        },
                    ))
                    .await
                    .unwrap();
                } else {
                    panic!("expected MountGrant");
                }

                // Receive projected workflow assets (CLAUDE.md).
                let asset_env = ctrl.recv_control().await.unwrap().unwrap();
                if let berth_protocol::ControlMessage::WorkflowAssetSync { files, .. } =
                    asset_env.payload
                {
                    if files.iter().any(|f| f.rel_path == "CLAUDE.md") {
                        saw_asset.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                }

                // Accept StatusPush and Pty channels (in either arrival order).
                let mut pty_stream = None;
                for _ in 0..2 {
                    let s = guest_tr.accept_channel().await.expect("aux channel");
                    match s.channel() {
                        berth_protocol::ChannelKind::StatusPush => {
                            let st_env = s.recv_control().await.unwrap().unwrap();
                            if matches!(
                                st_env.payload,
                                berth_protocol::ControlMessage::StatusSnapshot { .. }
                            ) {
                                saw_status.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                        }
                        berth_protocol::ChannelKind::Pty => {
                            pty_stream = Some(s);
                        }
                        other => panic!("unexpected channel {other:?}"),
                    }
                }
                let pty = pty_stream.expect("PTY channel");
                let _bind = pty.recv().await.unwrap().unwrap();
                let mut received = Vec::new();
                while let Ok(Some(chunk)) = pty.recv().await {
                    received.extend_from_slice(&chunk);
                }
                assert_eq!(received, b"hello interactive\n");
                pty.send(bytes::Bytes::from_static(b"guest-pty-echo"))
                    .await
                    .unwrap();
                pty.finish().await.unwrap();

                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    77,
                    berth_protocol::ControlMessage::SessionExited {
                        session_id,
                        exit_code: 0,
                        signal: None,
                    },
                ))
                .await
                .unwrap();
                // Keep guest transport alive until host closes or sends Shutdown so
                // StreamMux flushes SessionExited cleanly before dropping.
                while let Ok(Some(env)) = ctrl.recv_control().await {
                    if matches!(env.payload, berth_protocol::ControlMessage::Shutdown { .. }) {
                        break;
                    }
                }
                drop(net_s);
                guest_tr.close().await;
            });
        }));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let captured_out = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let exit_code = rt.block_on(async {
            let vm_spec = build_account_vm_spec_from_manifest(
                &ready.store,
                &ready.manifest,
                &state_dir,
                "acct-7",
                ready.capabilities.backend_name,
            )
            .unwrap();
            let vm_manager = std::sync::Arc::new(
                berth::vm::VmManager::new(
                    std::sync::Arc::clone(&ready.backend),
                    berth::vm::VmManagerConfig::default(),
                )
                .with_image_store(std::sync::Arc::clone(&ready.store)),
            );
            let registry = std::sync::Arc::new(berth::agent_adapter::AgentRegistry::builtin());
            let gateway_ctx = berth::agent_adapter::GatewayContext::new(
                shim.listen_url(),
                shim.shim_token(),
                "UTC",
                "en_US.UTF-8",
                "US",
            );
            let upstream: std::sync::Arc<dyn berth::vm::UpstreamEgressConnector> =
                std::sync::Arc::new(CageShimUpstreamConnector::new(
                    shim.proxy_addr(),
                    shim.proxy_token(),
                ));
            let code = run_interactive_vm_session_async(
                registry,
                std::sync::Arc::clone(&vm_manager),
                vm_spec,
                std::sync::Arc::clone(&ws_binding),
                "claude",
                "acct-7",
                &real_home,
                None,
                None,
                gateway_ctx,
                shim.listen_addr(),
                shim.status_handle(),
                upstream,
                &[],
                false,
                None,
                None,
                true,
                InteractivePtyIo::Memory {
                    input: b"hello interactive\n".to_vec(),
                    output: std::sync::Arc::clone(&captured_out),
                },
                None,
            )
            .await
            .unwrap();
            vm_manager.shutdown_all(true).await.unwrap();
            code
        });

        shim.shutdown();

        assert_eq!(exit_code, 0);
        assert_eq!(*captured_out.lock().unwrap(), b"guest-pty-echo");
        assert!(saw_net.load(std::sync::atomic::Ordering::SeqCst));
        assert!(saw_mount.load(std::sync::atomic::Ordering::SeqCst));
        assert!(saw_workflow_asset.load(std::sync::atomic::Ordering::SeqCst));
        assert!(saw_status.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn doh_response_parser_and_non_dns_udp_fail_closed() {
        let mut cl_resp = std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 5\r\n\r\n\x12\x34\x81\x80\x00"
                .as_slice(),
        );
        assert_eq!(
            read_doh_http_response(&mut cl_resp).unwrap(),
            vec![0x12, 0x34, 0x81, 0x80, 0x00]
        );

        let mut chunked_resp = std::io::Cursor::new(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n\xab\xcd\xef\r\n2\r\n\x01\x02\r\n0\r\n\r\n"
                .as_slice(),
        );
        assert_eq!(
            read_doh_http_response(&mut chunked_resp).unwrap(),
            vec![0xab, 0xcd, 0xef, 0x01, 0x02]
        );

        let mut err_resp = std::io::Cursor::new(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n\r\nbad".as_slice(),
        );
        assert!(read_doh_http_response(&mut err_resp).is_err());

        // Non-53 UDP must be rejected fail-closed immediately by CageShimUpstreamConnector.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let conn =
            CageShimUpstreamConnector::new(std::net::SocketAddr::from(([127, 0, 0, 1], 1)), "tok");
        let non_dns = rt.block_on(berth::vm::UpstreamEgressConnector::exchange_udp(
            &conn,
            std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(1, 1, 1, 1), 443),
            bytes::Bytes::from_static(b"quic-probe"),
        ));
        assert!(non_dns.is_err());
    }

    #[test]
    fn hcs_account_spec_places_home_vhdx_under_store_parent_accounts_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("win_state").join("vm").join("images");
        let stage_dir = tmp.path().join("stage");
        let manifest = publish_verified_test_generation(&store_dir, &stage_dir, "gen-hcs-layout");
        let store = berth::vm::ImageStore::open(&store_dir);
        let linux_state = tmp.path().join("linux_state");

        let spec =
            build_account_vm_spec_from_manifest(&store, &manifest, &linux_state, "acct-42", "hcs")
                .unwrap();
        assert_eq!(
            spec.layers.home_disk_path,
            tmp.path()
                .join("win_state")
                .join("vm")
                .join("accounts")
                .join("acct-42")
                .join("home.vhdx")
        );
    }

    #[test]
    fn ensure_raw_home_img_exists_creates_sparse_0600_and_never_clobbers_existing() {
        let tmp = tempfile::tempdir().unwrap();
        let disk = tmp
            .path()
            .join("cages")
            .join("acct-9")
            .join("vm")
            .join("home.img");
        ensure_raw_home_img_exists(&disk).unwrap();

        let meta = std::fs::metadata(&disk).unwrap();
        assert_eq!(meta.len(), DEFAULT_RAW_HOME_IMG_BYTES);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        // Replace with sentinel bytes and verify re-running NEVER clobbers existing data.
        std::fs::write(&disk, b"EXISTING_HOME_DATA").unwrap();
        ensure_raw_home_img_exists(&disk).unwrap();
        assert_eq!(std::fs::read(&disk).unwrap(), b"EXISTING_HOME_DATA");
    }

    #[test]
    fn apple_vz_runtime_dir_shortens_when_darwin_sun_path_would_overflow() {
        let tmp = tempfile::tempdir().unwrap();
        let long_state = tmp
            .path()
            .join("Users")
            .join("very-long-macos-username-here")
            .join(".local")
            .join("state")
            .join("berth");
        let long_acct = "cage-12345678-1234-5678-9abc-def012345678";
        let vm_account_dir = long_state.join("cages").join(long_acct).join("vm");
        let vm_id = format!("vm-{long_acct}");

        let resolved =
            resolve_vm_runtime_dir(&vm_account_dir, &long_state, long_acct, &vm_id, "apple-vz")
                .unwrap();
        assert_ne!(resolved, vm_account_dir.join("run"));
        assert!(
            resolved.join("vz-ctl.sock").to_string_lossy().len() <= DARWIN_SAFE_UDS_PATH_BYTES,
            "resolved control socket must fit within Darwin safe sun_path limit: {}",
            resolved.display()
        );
        assert!(
            resolved.join("vsock.sock").to_string_lossy().len() <= DARWIN_SAFE_UDS_PATH_BYTES,
            "resolved vsock socket must fit within Darwin safe sun_path limit: {}",
            resolved.display()
        );
    }

    #[test]
    fn workflow_diagnostics_summary_and_single_sync_merge_preserve_adapter_priority() {
        use berth::vm::{AssetDiagnostic, AssetDiagnosticKind};

        assert!(format_workflow_diagnostics_summary(5, &[], &[]).is_none());

        let diags = vec![
            AssetDiagnostic {
                kind: AssetDiagnosticKind::SizeLimitExceeded,
                rel_path: "skills/huge/a.py".into(),
                message: "too big".into(),
            },
            AssetDiagnostic {
                kind: AssetDiagnosticKind::SizeLimitExceeded,
                rel_path: "skills/huge/b.py".into(),
                message: "too big".into(),
            },
            AssetDiagnostic {
                kind: AssetDiagnosticKind::SymlinkEscape,
                rel_path: "skills/tdd".into(),
                message: "symlink".into(),
            },
            AssetDiagnostic {
                kind: AssetDiagnosticKind::UnapprovedHook,
                rel_path: "hooks/pre.sh".into(),
                message: "unapproved".into(),
            },
            AssetDiagnostic {
                kind: AssetDiagnosticKind::IncompatibleRuntime,
                rel_path: "hooks/scan-guard.mjs".into(),
                message: "node unavailable".into(),
            },
        ];
        let dropped_cap = vec![
            "skills/ppt-master/assets/a.svg".to_string(),
            "skills/ppt-master/assets/b.svg".to_string(),
            "skills/drawio/icons/c.svg".to_string(),
        ];
        let summary = format_workflow_diagnostics_summary(12, &diags, &dropped_cap).unwrap();
        assert!(summary.contains("synced 12 file(s), skipped 8"));
        assert!(summary.contains("2 size limit"));
        assert!(summary.contains("3 frame budget (trimmed: skills/drawio, skills/ppt-master)"));
        assert!(summary.contains("1 symlink"));
        assert!(summary.contains("1 unapproved hook"));
        assert!(summary.contains("1 incompatible runtime"));
        assert!(summary.contains("BERTH_VERBOSE=1"));

        let adapter_file = berth_protocol::SyncedAssetFile {
            rel_path: ".codex/config.toml".into(),
            sha256_hex: "aa".repeat(32),
            mode: Some(0o600),
            data_b64: "YWRhcHRlcg==".into(),
        };
        let colliding_host_file = berth_protocol::SyncedAssetFile {
            rel_path: ".codex/config.toml".into(),
            sha256_hex: "bb".repeat(32),
            mode: Some(0o444),
            data_b64: "aG9zdA==".into(),
        };
        let extra_host_file = berth_protocol::SyncedAssetFile {
            rel_path: "CLAUDE.md".into(),
            sha256_hex: "cc".repeat(32),
            mode: Some(0o444),
            data_b64: "aGk=".into(),
        };
        let host_msg = berth_protocol::ControlMessage::WorkflowAssetSync {
            session_id: "s-merge".into(),
            generation: 1,
            files: vec![colliding_host_file, extra_host_file],
        };
        let (merged, synced_count, dropped_cap_paths) =
            merge_workflow_sync_files(vec![adapter_file], Some(host_msg), "s-merge", 1);
        assert_eq!(synced_count, 2);
        assert!(dropped_cap_paths.is_empty());
        let Some(berth_protocol::ControlMessage::WorkflowAssetSync {
            generation, files, ..
        }) = merged
        else {
            panic!("expected WorkflowAssetSync");
        };
        assert_eq!(generation, 1);
        let cfg = files
            .iter()
            .find(|f| f.rel_path == ".codex/config.toml")
            .unwrap();
        assert_eq!(
            cfg.data_b64, "YWRhcHRlcg==",
            "adapter config must win over host file"
        );
        assert!(files.iter().any(|f| f.rel_path == "CLAUDE.md"));
    }

    #[test]
    fn interactive_vm_termination_signal_cancels_session_and_releases_store_pin() {
        let tmp = tempfile::tempdir().unwrap();
        let store_dir = tmp.path().join("store");
        let stage_dir = tmp.path().join("stage");
        let manifest = publish_verified_test_generation(&store_dir, &stage_dir, "gen-sigterm");
        let store = std::sync::Arc::new(berth::vm::ImageStore::open(&store_dir));
        let ws_dir = tmp.path().join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();
        let real_home = tmp.path().join("home");
        std::fs::create_dir_all(&real_home).unwrap();

        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let vm_spec =
            build_account_vm_spec_from_manifest(&store, &manifest, &state_dir, "acct-sig", "fake")
                .unwrap();
        let vm_id = vm_spec.vm_id.clone();
        let cfg_dir = tmp.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let ws_binding = std::sync::Arc::new(
            VmWorkspaceBinding::build(&ws_dir, &real_home, &state_dir, &cfg_dir, false).unwrap(),
        );

        let saw_cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_cancel_hook = std::sync::Arc::clone(&saw_cancel);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
        let ready_tx_slot = std::sync::Arc::new(std::sync::Mutex::new(Some(ready_tx)));
        let fake = std::sync::Arc::new(berth::vm::FakeVmBackend::new());
        fake.set_guest_hook(std::sync::Arc::new(move |_handle, guest_tr| {
            let saw_cancel = std::sync::Arc::clone(&saw_cancel_hook);
            let ready_tx_slot = std::sync::Arc::clone(&ready_tx_slot);
            tokio::spawn(async move {
                let Some(ctrl) = guest_tr.accept_channel().await else {
                    return;
                };
                let Ok(mut start_env_opt) = ctrl.recv_control().await else {
                    return;
                };
                if let Some(ref env) = start_env_opt
                    && matches!(env.payload, berth_protocol::ControlMessage::Hello { .. })
                {
                    let _ = ctrl
                        .send_control(&berth_protocol::ControlEnvelope::new(
                            env.id,
                            berth_protocol::ControlMessage::HelloAck {
                                vm_epoch: 1,
                                guest_version: "test".into(),
                                capabilities: vec![],
                            },
                        ))
                        .await;
                    start_env_opt = match ctrl.recv_control().await {
                        Ok(next) => next,
                        Err(_) => return,
                    };
                }
                let Some(start_env) = start_env_opt else {
                    return;
                };
                let sid = match start_env.payload {
                    berth_protocol::ControlMessage::StartSession { session_id, .. } => session_id,
                    _ => return,
                };
                let _ = ctrl
                    .send_control(&berth_protocol::ControlEnvelope::new(
                        1,
                        berth_protocol::ControlMessage::SessionStarted {
                            session_id: sid.clone(),
                            pid: 42,
                        },
                    ))
                    .await;
                let _net = guest_tr.accept_channel().await;
                while let Ok(Some(env)) = ctrl.recv_control().await {
                    match env.payload {
                        berth_protocol::ControlMessage::MountGrant {
                            session_id,
                            mount_id,
                            ..
                        } => {
                            let _ = ctrl
                                .send_control(&berth_protocol::ControlEnvelope::new(
                                    2,
                                    berth_protocol::ControlMessage::MountGrantAck {
                                        session_id,
                                        mount_id,
                                        ok: true,
                                        error: None,
                                    },
                                ))
                                .await;
                            // Signal readiness once Pty stream is opened by host.
                            let tr_bg = guest_tr.clone();
                            let ready_bg = std::sync::Arc::clone(&ready_tx_slot);
                            tokio::spawn(async move {
                                while let Some(s) = tr_bg.accept_channel().await {
                                    if s.channel() == berth_protocol::ChannelKind::Pty
                                        && let Some(tx) = ready_bg.lock().unwrap().take()
                                    {
                                        let _ = tx.send(());
                                    }
                                }
                            });
                        }
                        berth_protocol::ControlMessage::CancelSession { session_id }
                            if session_id == sid =>
                        {
                            saw_cancel.store(true, std::sync::atomic::Ordering::SeqCst);
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }));

        let mut shim = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: "http://127.0.0.1:9".to_string(),
            lease_id: "lease-sigterm-test".to_string(),
            lease_token: "tok-lease-secret".to_string(),
            work_session_id: "ws-sigterm-test".to_string(),
            cage_tz: "UTC".to_string(),
            cage_country: "US".to_string(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: "Linux".to_string(),
            exec_os_version: "Debian 13".to_string(),
            exec_arch: "x64".to_string(),
            initial_account_id: Some(7),
            platform: "anthropic".to_string(),
        })
        .unwrap();

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let exit_code = rt.block_on(async {
            let vm_manager = std::sync::Arc::new(
                berth::vm::VmManager::new(
                    std::sync::Arc::clone(&fake) as std::sync::Arc<dyn berth::vm::VmBackend>,
                    berth::vm::VmManagerConfig::default(),
                )
                .with_image_store(std::sync::Arc::clone(&store)),
            );
            let registry = std::sync::Arc::new(berth::agent_adapter::AgentRegistry::builtin());
            let gateway_ctx = berth::agent_adapter::GatewayContext::new(
                shim.listen_url(),
                shim.shim_token(),
                "UTC",
                "en_US.UTF-8",
                "US",
            );
            let upstream: std::sync::Arc<dyn berth::vm::UpstreamEgressConnector> =
                std::sync::Arc::new(CageShimUpstreamConnector::new(
                    shim.proxy_addr(),
                    shim.proxy_token(),
                ));
            let (sig_tx, sig_rx) = tokio::sync::oneshot::channel::<i32>();
            tokio::spawn(async move {
                let _ = ready_rx.await;
                let _ = sig_tx.send(143);
            });
            let code = run_interactive_vm_session_async(
                registry,
                std::sync::Arc::clone(&vm_manager),
                vm_spec,
                ws_binding,
                "claude",
                "acct-sig",
                &real_home,
                None,
                None,
                gateway_ctx,
                shim.listen_addr(),
                shim.status_handle(),
                upstream,
                &[],
                false,
                None,
                None,
                true,
                InteractivePtyIo::Memory {
                    input: Vec::new(),
                    output: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
                },
                Some(sig_rx),
            )
            .await
            .unwrap();
            vm_manager.shutdown_all(true).await.unwrap();
            code
        });
        shim.shutdown();

        assert_eq!(exit_code, 143);
        assert!(
            saw_cancel.load(std::sync::atomic::Ordering::SeqCst),
            "guest must receive CancelSession on SIGTERM"
        );
        assert!(
            store.list_refs().unwrap().is_empty(),
            "ImageStore live pin MUST be released cleanly after SIGTERM teardown"
        );
        assert!(
            !fake.is_running(&vm_id) && !fake.shutdown_records().is_empty(),
            "VM must be shut down cleanly after SIGTERM teardown"
        );
    }

    #[test]
    fn collect_and_seed_workspace_sessions_streams_chunks_short_circuits_exists_and_fails_soft() {
        let tmp = tempfile::tempdir().unwrap();
        let cage_home = tmp.path().join("cage-home");
        let proj = cage_home.join(".claude/projects/-workspace");
        std::fs::create_dir_all(&proj).unwrap();

        let existing_file = proj.join("already-in-vm.jsonl");
        let new_file = proj.join("fresh-host-session.jsonl");
        let empty_file = proj.join("empty-skip.jsonl");
        let hidden_file = proj.join(".hidden.jsonl");

        // Make `existing_file` > 64 KiB (2 chunks) to verify "exists" short-circuits after chunk 0
        // with empty intermediate sha256_hex (never reading/hashing the full file)!
        let large_payload = vec![b'a'; GUEST_SEED_CHUNK_BYTES + 128];
        let multi_new_payload = vec![b'b'; GUEST_SEED_CHUNK_BYTES + 64];
        std::fs::write(&existing_file, &large_payload).unwrap();
        std::fs::write(&new_file, &multi_new_payload).unwrap();
        std::fs::write(&empty_file, b"").unwrap();
        std::fs::write(&hidden_file, b"{}\n").unwrap();

        let collected = collect_seedable_agent_session_files(&cage_home, "claude", None, false);
        assert_eq!(collected.len(), 2, "must ignore empty and hidden files");
        assert!(
            collected
                .iter()
                .all(|c| std::fs::metadata(&c.host_path).unwrap().len() > 0)
        );

        // Verify explicit `--resume <id>` target is prioritized FIRST even among 25 newer files!
        let prio_home = tmp.path().join("prio-home");
        let prio_proj = prio_home.join(".claude/projects/-workspace");
        std::fs::create_dir_all(&prio_proj).unwrap();
        let old_target = prio_proj.join("resume-target-uuid.jsonl");
        std::fs::write(&old_target, b"{\"target\":true}\n").unwrap();
        let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&old_target)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old_time))
            .unwrap();
        for idx in 0..25 {
            std::fs::write(
                prio_proj.join(format!("newer-{idx:02}.jsonl")),
                b"{\"newer\":true}\n",
            )
            .unwrap();
        }
        let prio_collected = collect_seedable_agent_session_files(
            &prio_home,
            "claude",
            Some("resume-target-uuid"),
            false,
        );
        assert_eq!(prio_collected.len(), MAX_GUEST_SEED_SESSION_FILES);
        assert_eq!(
            prio_collected[0].rel_path, ".claude/projects/-workspace/resume-target-uuid.jsonl",
            "explicit --resume target must be placed first even when older than 25 files"
        );
        assert!(prio_collected[0].is_priority);
        assert!(
            seed_rel_path_matches_resume_id(
                "grok",
                ".grok/sessions/grp-1/grok-sess-42/updates.jsonl",
                "grok-sess-42"
            ),
            "Grok resume matching must match the session directory component"
        );
        assert!(
            seed_rel_path_matches_resume_id(
                "grok",
                ".grok/sessions/grp-1/grok-sess-42/summary.json",
                "grok-sess-42"
            ),
            "Grok resume matching must prioritize summary.json in the same session dir"
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. v8.5 guest advertising "home-session-seed": verifies Hello handshake,
            //    incremental empty intermediate sha256_hex, and short-circuit on "exists".
            let (host_tr, guest_tr) = berth::vm::GuestTransport::duplex_pair(256 * 1024).unwrap();

            let seen_chunks = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(
                String,
                u64,
                String,
                bool,
            )>::new()));
            let seen_h = std::sync::Arc::clone(&seen_chunks);

            let guest_task = tokio::spawn(async move {
                let ctrl = guest_tr.accept_channel().await.expect("ctrl");
                while let Ok(Some(env)) = ctrl.recv_control().await {
                    match env.payload {
                        berth_protocol::ControlMessage::Hello { vm_epoch, .. } => {
                            ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                                env.id,
                                berth_protocol::ControlMessage::HelloAck {
                                    vm_epoch,
                                    guest_version: "8.5.0".to_string(),
                                    capabilities: vec![
                                        "mntns".to_string(),
                                        "home-session-seed".to_string(),
                                    ],
                                },
                            ))
                            .await
                            .unwrap();
                        }
                        berth_protocol::ControlMessage::SeedHomeFileChunk {
                            session_id,
                            rel_path,
                            offset,
                            sha256_hex,
                            eof,
                            ..
                        } => {
                            seen_h.lock().unwrap().push((
                                rel_path.clone(),
                                offset,
                                sha256_hex,
                                eof,
                            ));
                            let status = if rel_path.ends_with("already-in-vm.jsonl") {
                                "exists"
                            } else if eof {
                                "written"
                            } else {
                                "chunk_ok"
                            };
                            ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                                env.id,
                                berth_protocol::ControlMessage::SeedHomeFileAck {
                                    session_id,
                                    rel_path,
                                    status: status.to_string(),
                                    error: None,
                                },
                            ))
                            .await
                            .unwrap();
                        }
                        _ => {}
                    }
                }
            });

            let mut sub = host_tr
                .subscribe_session_control("sess-seed-1")
                .await
                .unwrap();
            let mut no_shutdown = None;
            let res = seed_workspace_sessions_into_guest(
                &mut sub,
                &host_tr,
                "sess-seed-1",
                "acct-seed",
                &cage_home,
                "claude",
                None,
                false,
                true,
                &mut no_shutdown,
            )
            .await
            .unwrap();
            assert_eq!(res, None);
            assert!(host_tr.has_capability("home-session-seed"));

            drop(sub);
            host_tr.close().await;
            let _ = guest_task.await;

            // 1b. Unrelated async ControlMessage::Error (e.g. WorkflowAssetSync failure with
            //     a different req_id) MUST propagate as Err instead of being swallowed!
            let (host_tr_err, guest_tr_err) =
                berth::vm::GuestTransport::duplex_pair(256 * 1024).unwrap();
            let err_guest = tokio::spawn(async move {
                let ctrl = guest_tr_err.accept_channel().await.expect("ctrl_err");
                let mut wf_req_id: Option<u64> = None;
                while let Ok(Some(env)) = ctrl.recv_control().await {
                    match env.payload {
                        berth_protocol::ControlMessage::WorkflowAssetSync { .. } => {
                            wf_req_id = Some(env.id);
                        }
                        berth_protocol::ControlMessage::Hello { vm_epoch, .. } => {
                            ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                                env.id,
                                berth_protocol::ControlMessage::HelloAck {
                                    vm_epoch,
                                    guest_version: "8.5.0".to_string(),
                                    capabilities: vec![
                                        "mntns".to_string(),
                                        "home-session-seed".to_string(),
                                    ],
                                },
                            ))
                            .await
                            .unwrap();
                        }
                        berth_protocol::ControlMessage::SeedHomeFileChunk { .. } => {
                            if let Some(async_err_id) = wf_req_id.take() {
                                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                                    async_err_id,
                                    berth_protocol::ControlMessage::Error {
                                        code: "E_WORKFLOW_ASSET".to_string(),
                                        message: "delayed workflow asset failure".to_string(),
                                    },
                                ))
                                .await
                                .unwrap();
                            }
                        }
                        _ => {}
                    }
                }
            });
            let mut sub_err = host_tr_err
                .subscribe_session_control("sess-seed-err")
                .await
                .unwrap();
            let _wf_id = sub_err
                .send_control(berth_protocol::ControlMessage::WorkflowAssetSync {
                    session_id: "sess-seed-err".to_string(),
                    generation: 1,
                    files: Vec::new(),
                })
                .await
                .unwrap();
            let mut no_shutdown_err = None;
            let async_err = seed_workspace_sessions_into_guest(
                &mut sub_err,
                &host_tr_err,
                "sess-seed-err",
                "acct-seed-err",
                &cage_home,
                "claude",
                None,
                false,
                true,
                &mut no_shutdown_err,
            )
            .await
            .expect_err("unrelated workflow error must propagate instead of being swallowed");
            assert!(
                async_err.to_string().contains("E_WORKFLOW_ASSET"),
                "unexpected error: {async_err}"
            );
            drop(sub_err);
            host_tr_err.close().await;
            let _ = err_guest.await;

            {
                let chunks = seen_chunks.lock().unwrap();
                let existing_chunks: Vec<_> = chunks
                    .iter()
                    .filter(|(p, _, _, _)| p.ends_with("already-in-vm.jsonl"))
                    .collect();
                assert_eq!(
                    existing_chunks.len(),
                    1,
                    "already-existing multi-chunk file MUST stop after chunk 0 on 'exists' ack"
                );
                assert!(
                    existing_chunks[0].2.is_empty() && !existing_chunks[0].3,
                    "chunk 0 of multi-chunk file must send empty sha256_hex to avoid full-file read/hash before 'exists'"
                );
                let new_chunks: Vec<_> = chunks
                    .iter()
                    .filter(|(p, _, _, _)| p.ends_with("fresh-host-session.jsonl"))
                    .collect();
                assert_eq!(new_chunks.len(), 2);
                assert!(new_chunks[0].2.is_empty() && !new_chunks[0].3);
                assert_eq!(new_chunks[1].2.len(), 64);
                assert!(new_chunks[1].3);
            }

            // 2. Older v8.4 guestd WITHOUT "home-session-seed" capability:
            //    MUST receive ZERO SeedHomeFileChunk frames so its control stream stays intact!
            let (host_tr2, guest_tr2) = berth::vm::GuestTransport::duplex_pair(64 * 1024).unwrap();
            let saw_seed_on_v84 =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let saw_seed_bg = std::sync::Arc::clone(&saw_seed_on_v84);
            let old_guest = tokio::spawn(async move {
                let ctrl = guest_tr2.accept_channel().await.expect("ctrl2");
                while let Ok(Some(env)) = ctrl.recv_control().await {
                    match env.payload {
                        berth_protocol::ControlMessage::Hello { vm_epoch, .. } => {
                            ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                                env.id,
                                berth_protocol::ControlMessage::HelloAck {
                                    vm_epoch,
                                    guest_version: "8.4.0".to_string(),
                                    capabilities: vec![
                                        "mntns".to_string(),
                                        "workflow-assets".to_string(),
                                    ],
                                },
                            ))
                            .await
                            .unwrap();
                        }
                        berth_protocol::ControlMessage::SeedHomeFileChunk { .. } => {
                            saw_seed_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                        _ => {}
                    }
                }
            });
            let mut sub2 = host_tr2
                .subscribe_session_control("sess-old-guest")
                .await
                .unwrap();
            let mut no_shutdown2 = None;
            let res2 = seed_workspace_sessions_into_guest(
                &mut sub2,
                &host_tr2,
                "sess-old-guest",
                "acct-old",
                &cage_home,
                "claude",
                None,
                false,
                true,
                &mut no_shutdown2,
            )
            .await
            .expect("v8.4 guestd must skip seeding cleanly");
            assert_eq!(res2, None);
            assert!(host_tr2.capabilities_known());
            assert!(!host_tr2.has_capability("home-session-seed"));
            drop(sub2);
            host_tr2.close().await;
            let _ = old_guest.await;
            assert!(
                !saw_seed_on_v84.load(std::sync::atomic::Ordering::SeqCst),
                "older v8.4 guestd without home-session-seed MUST NOT receive any SeedHomeFileChunk"
            );

            // 3. Explicit-only seeding (`only_priority = true`) MUST drop unrelated
            //    previously staged cage sessions!
            let explicit_only = collect_seedable_agent_session_files(
                &cage_home,
                "claude",
                Some("fresh-host-session"),
                true,
            );
            assert_eq!(explicit_only.len(), 1);
            assert!(explicit_only[0].rel_path.ends_with("fresh-host-session.jsonl"));
            assert!(
                collect_seedable_agent_session_files(&cage_home, "claude", None, true).is_empty(),
                "only_priority=true with no explicit resume ID MUST seed zero files"
            );

            // 4. Explicit-only Grok seeding MUST include nested `<sid>/goal/state.json`
            //    for the selected session while excluding unrelated sessions!
            let grok_sel = cage_home.join(".grok/sessions/grp1/grok-target-sid/goal");
            let grok_other = cage_home.join(".grok/sessions/grp1/grok-other-sid/goal");
            std::fs::create_dir_all(&grok_sel).unwrap();
            std::fs::create_dir_all(&grok_other).unwrap();
            std::fs::write(
                cage_home.join(".grok/sessions/grp1/grok-target-sid/chat_history.jsonl"),
                b"{\"role\":\"user\"}\n",
            )
            .unwrap();
            std::fs::write(grok_sel.join("state.json"), b"{\"status\":\"active\"}").unwrap();
            std::fs::write(grok_other.join("state.json"), b"{\"status\":\"other\"}").unwrap();
            let grok_explicit = collect_seedable_agent_session_files(
                &cage_home,
                "grok",
                Some("grok-target-sid"),
                true,
            );
            assert_eq!(grok_explicit.len(), 2);
            assert!(
                grok_explicit
                    .iter()
                    .any(|f| f.rel_path == ".grok/sessions/grp1/grok-target-sid/goal/state.json"),
                "nested Grok goal/state.json MUST match explicit-only resume filter: {grok_explicit:?}"
            );
            assert!(
                grok_explicit
                    .iter()
                    .all(|f| !f.rel_path.contains("grok-other-sid")),
                "unrelated Grok session files MUST be excluded: {grok_explicit:?}"
            );
        });
    }

    #[test]
    fn exec_attach_passes_inbox_dir_and_neutral_manifest_and_session_sync_mirrors_to_hub() {
        // 1. Verify `--attach` builds `/tmp/inbox` directory arg + neutral manifest without leaking host paths.
        let (dirs, merged) = build_exec_attach_args_and_prompt(
            "summarize this".to_string(),
            &[(
                "report.txt".to_string(),
                "/tmp/inbox/att-1-report.txt".to_string(),
                42,
            )],
        );
        assert_eq!(dirs, vec!["/tmp/inbox"]);
        assert!(merged.contains("[Attached files in /tmp/inbox:]"));
        assert!(merged.contains("- report.txt -> /tmp/inbox/att-1-report.txt (42 bytes)"));
        assert!(merged.ends_with("summarize this"));

        // 2. Verify `mirror_guest_sessions_to_host` pulls SessionSyncChunks over ChannelKind::SessionSync
        //    and `session_hub::list_unified_sessions` discovers `.claude/projects/-workspace/<sid>.jsonl`.
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let applied = rt.block_on(async {
            let (host_tr, guest_tr) = berth::vm::GuestTransport::duplex_pair(256 * 1024).unwrap();
            let raw = b"{\"type\":\"user\",\"sessionId\":\"mirrored-sid-1\",\"cwd\":\"/workspace\",\"message\":{\"role\":\"user\",\"content\":\"hello mirrored\"}}\n";
            let sha = {
                use sha2::Digest as _;
                let d = sha2::Sha256::digest(raw);
                d.iter().map(|b| format!("{b:02x}")).collect::<String>()
            };
            let b64 = {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.encode(raw)
            };
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
            let guest_task = tokio::spawn(async move {
                let s = guest_tr.accept_channel().await.expect("session sync stream");
                assert_eq!(s.channel(), berth_protocol::ChannelKind::SessionSync);
                let (reader, writer) = s.split();
                let req = reader.recv_control().await.unwrap().unwrap();
                assert!(matches!(
                    req.payload,
                    berth_protocol::ControlMessage::SessionSyncRequest { .. }
                ));
                let chunk = berth_protocol::ControlMessage::SessionSyncChunk {
                    account_key: "acct-mirror".to_string(),
                    provider: "claude".to_string(),
                    kind: berth_protocol::SyncArtifactKind::Transcript,
                    rel_path: ".claude/projects/-workspace/mirrored-sid-1.jsonl".to_string(),
                    generation: 1,
                    offset: 0,
                    total_bytes: Some(raw.len() as u64),
                    sha256_hex: sha,
                    data_b64: b64,
                    eof: true,
                };
                writer
                    .send_control(&berth_protocol::ControlEnvelope::new(req.id, chunk))
                    .await
                    .unwrap();
                // Wait for host writer EOF, then flush guest->host FIN while keeping guest_tr alive.
                let _ = reader.recv_control().await;
                let _ = writer.finish().await;
                let _ = done_rx.await;
            });

            let count = mirror_guest_sessions_to_host_bounded(
                &host_tr,
                &state_dir,
                "acct-mirror",
                "claude",
                std::time::Duration::from_secs(5),
            )
            .await;
            let _ = done_tx.send(());
            host_tr.close().await;
            let _ = guest_task.await;
            count
        });
        assert_eq!(applied, 1);

        let paths =
            berth::berth::BerthPaths::new(tmp.path().join("config/berth.json"), state_dir.clone());
        let rows =
            berth::session_hub::discover_unified_sessions(&paths, false, Some("claude")).rows;
        assert!(
            rows.iter()
                .any(|r| r.session_id == "mirrored-sid-1" && r.provider == "claude-code"),
            "mirrored guest Claude session under .claude/projects/ must appear in berth ls --all, got: {:?}",
            rows.iter()
                .map(|r| (&r.provider, &r.session_id))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn interactive_vm_host_projection_seeds_watches_writes_back_and_drains_cleanly() {
        use base64::Engine as _;
        use sha2::Digest as _;

        let tmp = tempfile::tempdir().unwrap();
        let ws_dir = tmp.path().join("proj-live");
        let real_home = tmp.path().join("home");
        let state_dir = tmp.path().join("state");
        let cfg_dir = tmp.path().join("cfg");
        let store_dir = tmp.path().join("vm-store");
        std::fs::create_dir_all(&ws_dir).unwrap();
        std::fs::create_dir_all(&real_home).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let ws_canon = std::fs::canonicalize(&ws_dir).unwrap();

        // Pre-seed a native host Claude session with `session-owner` + host cwd.
        let sid = "77777777-7777-4777-8777-777777777777";
        let slug = berth::providers::claude_code::project_dir_key(&ws_canon);
        let pdir = real_home.join(".claude/projects").join(&slug);
        std::fs::create_dir_all(&pdir).unwrap();
        let host_jsonl = pdir.join(format!("{sid}.jsonl"));
        let orig_host = format!(
            "{{\"type\":\"session-owner\",\"accountUuid\":\"host-acct-uuid\",\"sessionId\":\"{sid}\"}}\n\
             {{\"type\":\"user\",\"sessionId\":\"{sid}\",\"cwd\":\"{}\",\"message\":{{\"role\":\"user\",\"content\":\"remember NOVA_777\"}}}}\n",
            ws_canon.display()
        );
        std::fs::write(&host_jsonl, &orig_host).unwrap();

        let ws_binding = std::sync::Arc::new(
            VmWorkspaceBinding::build(&ws_canon, &real_home, &state_dir, &cfg_dir, false).unwrap(),
        );

        let fake_backend = std::sync::Arc::new(berth::vm::FakeVmBackend::new());
        let saw_ephemeral_rel = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let saw_argv = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let saw_seed_payload = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let saw_ack_durable = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_ephemeral_h = std::sync::Arc::clone(&saw_ephemeral_rel);
        let saw_argv_h = std::sync::Arc::clone(&saw_argv);
        let saw_seed_h = std::sync::Arc::clone(&saw_seed_payload);
        let saw_ack_h = std::sync::Arc::clone(&saw_ack_durable);

        fake_backend.set_guest_hook(std::sync::Arc::new(move |_handle, guest_tr| {
            let saw_ephemeral = std::sync::Arc::clone(&saw_ephemeral_h);
            let saw_argv = std::sync::Arc::clone(&saw_argv_h);
            let saw_seed = std::sync::Arc::clone(&saw_seed_h);
            let saw_ack = std::sync::Arc::clone(&saw_ack_h);
            tokio::spawn(async move {
                let ctrl = guest_tr.accept_channel().await.expect("control");
                assert_eq!(ctrl.channel(), berth_protocol::ChannelKind::Control);

                // 1. Must receive Hello BEFORE StartSession!
                let hello_env = ctrl.recv_control().await.unwrap().unwrap();
                assert!(matches!(
                    hello_env.payload,
                    berth_protocol::ControlMessage::Hello { .. }
                ));
                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    hello_env.id,
                    berth_protocol::ControlMessage::HelloAck {
                        vm_epoch: 1,
                        guest_version: "8.7.0-test".into(),
                        capabilities: vec![
                            "home-session-seed".into(),
                            "session-projection-v1".into(),
                        ],
                    },
                ))
                .await
                .unwrap();

                // 2. Receive StartSession with ephemeral_session_mount_relpath + expanded --resume SID!
                let start_env = ctrl.recv_control().await.unwrap().unwrap();
                let session_id = match start_env.payload {
                    berth_protocol::ControlMessage::StartSession {
                        session_id,
                        argv,
                        ephemeral_session_mount_relpath,
                        ..
                    } => {
                        *saw_ephemeral.lock().unwrap() = ephemeral_session_mount_relpath;
                        *saw_argv.lock().unwrap() = argv;
                        session_id
                    }
                    other => panic!("expected StartSession, got {other:?}"),
                };
                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    start_env.id,
                    berth_protocol::ControlMessage::SessionStarted {
                        session_id: session_id.clone(),
                        pid: 777,
                    },
                ))
                .await
                .unwrap();

                // 3. Accept NetFrame + MountGrant.
                let net_s = guest_tr.accept_channel().await.expect("netframe");
                assert_eq!(net_s.channel(), berth_protocol::ChannelKind::NetFrame);
                let _ = net_s.recv().await.unwrap().unwrap();
                let mount_env = ctrl.recv_control().await.unwrap().unwrap();
                if let berth_protocol::ControlMessage::MountGrant {
                    session_id: msid,
                    mount_id,
                    ..
                } = mount_env.payload
                {
                    ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                        mount_env.id,
                        berth_protocol::ControlMessage::MountGrantAck {
                            session_id: msid,
                            mount_id,
                            ok: true,
                            error: None,
                        },
                    ))
                    .await
                    .unwrap();
                } else {
                    panic!("expected MountGrant");
                }

                // 4. Consume optional WorkflowAssetSync, then receive SeedHomeFileChunk!
                let mut seeded_len = 0u64;
                loop {
                    let env = ctrl.recv_control().await.unwrap().unwrap();
                    match env.payload {
                        berth_protocol::ControlMessage::WorkflowAssetSync { .. } => continue,
                        berth_protocol::ControlMessage::SeedHomeFileChunk {
                            session_id: ssid,
                            rel_path,
                            data_b64,
                            eof,
                            ..
                        } => {
                            let bytes = base64::engine::general_purpose::STANDARD
                                .decode(&data_b64)
                                .unwrap();
                            saw_seed.lock().unwrap().extend_from_slice(&bytes);
                            seeded_len += bytes.len() as u64;
                            ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                                env.id,
                                berth_protocol::ControlMessage::SeedHomeFileAck {
                                    session_id: ssid,
                                    rel_path,
                                    status: if eof { "written" } else { "chunk_ok" }.into(),
                                    error: None,
                                },
                            ))
                            .await
                            .unwrap();
                            if eof {
                                break;
                            }
                        }
                        other => panic!("unexpected control before SessionSync: {other:?}"),
                    }
                }

                // 5. Accept SessionSync -> SessionProjectionWatch -> reply SessionProjectionReady!
                let sync_s = guest_tr.accept_channel().await.expect("session sync");
                assert_eq!(sync_s.channel(), berth_protocol::ChannelKind::SessionSync);
                let (sync_rd, sync_wr) = sync_s.split();
                let watch_env = sync_rd.recv_control().await.unwrap().unwrap();
                assert!(matches!(
                    watch_env.payload,
                    berth_protocol::ControlMessage::SessionProjectionWatch { .. }
                ));
                sync_wr
                    .send_control(&berth_protocol::ControlEnvelope::new(
                        watch_env.id,
                        berth_protocol::ControlMessage::SessionProjectionReady {
                            session_id: session_id.clone(),
                            baseline_files: 1,
                        },
                    ))
                    .await
                    .unwrap();

                // 6. Accept StatusPush + Pty in either order.
                let mut pty_s = None;
                for _ in 0..2 {
                    let s = guest_tr.accept_channel().await.expect("channel");
                    match s.channel() {
                        berth_protocol::ChannelKind::StatusPush => {
                            let _ = s.recv_control().await;
                        }
                        berth_protocol::ChannelKind::Pty => {
                            let _ = s.recv().await.unwrap().unwrap();
                            pty_s = Some(s);
                        }
                        other => panic!("unexpected channel {other:?}"),
                    }
                }
                let pty = pty_s.expect("pty stream");
                pty.finish().await.unwrap();

                // 7. Stream a live turn delta + guest session-owner -> expect durable ACK -> Drained -> Exited!
                let new_turn = format!(
                    "{{\"type\":\"session-owner\",\"accountUuid\":\"guest-leaked\",\"sessionId\":\"{sid}\"}}\n\
                     {{\"type\":\"assistant\",\"sessionId\":\"{sid}\",\"cwd\":\"/workspace\",\"message\":{{\"role\":\"assistant\",\"content\":\"ACK_NOVA_777\"}}}}\n"
                );
                let sha = sha2::Sha256::digest(new_turn.as_bytes())
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                sync_wr
                    .send_control(&berth_protocol::ControlEnvelope::new(
                        101,
                        berth_protocol::ControlMessage::SessionSyncChunk {
                            account_key: "acct-proj".into(),
                            provider: "claude".into(),
                            kind: berth_protocol::SyncArtifactKind::Transcript,
                            rel_path: format!(".claude/projects/-workspace/{sid}.jsonl"),
                            generation: 1,
                            offset: seeded_len,
                            total_bytes: Some(seeded_len + new_turn.len() as u64),
                            sha256_hex: sha,
                            data_b64: base64::engine::general_purpose::STANDARD
                                .encode(new_turn.as_bytes()),
                            eof: true,
                        },
                    ))
                    .await
                    .unwrap();

                let ack_env = sync_rd.recv_control().await.unwrap().unwrap();
                if let berth_protocol::ControlMessage::SessionSyncAck { durable, .. } =
                    ack_env.payload
                {
                    saw_ack.store(durable, std::sync::atomic::Ordering::SeqCst);
                } else {
                    panic!("expected SessionSyncAck, got {:?}", ack_env.payload);
                }

                sync_wr
                    .send_control(&berth_protocol::ControlEnvelope::new(
                        102,
                        berth_protocol::ControlMessage::SessionProjectionDrained {
                            session_id: session_id.clone(),
                            synced_chunks: 1,
                            synced_files: 1,
                        },
                    ))
                    .await
                    .unwrap();
                sync_wr.finish().await.unwrap();
                // Wait for host FIN before dropping stream.
                let _ = sync_rd.recv().await;

                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    103,
                    berth_protocol::ControlMessage::SessionExited {
                        session_id,
                        exit_code: 0,
                        signal: None,
                    },
                ))
                .await
                .unwrap();
                // Keep guest transport alive until host closes or sends Shutdown so
                // StreamMux flushes SessionExited cleanly before dropping.
                while let Ok(Some(env)) = ctrl.recv_control().await {
                    if matches!(env.payload, berth_protocol::ControlMessage::Shutdown { .. }) {
                        break;
                    }
                }
                drop(net_s);
                guest_tr.close().await;
            });
        }));

        let mut shim = berth::cage_shim::CageShim::start(berth::cage_shim::CageShimConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ingress_url: "http://127.0.0.1:9".to_string(),
            lease_id: "lease-proj-test".to_string(),
            lease_token: "tok-lease-secret".to_string(),
            work_session_id: "ws-proj-test".to_string(),
            cage_tz: "UTC".to_string(),
            cage_country: "US".to_string(),
            cage_strict: true,
            rebind_file: None,
            ready_file: None,
            upstream_timeout: std::time::Duration::from_secs(5),
            abort_retries_on_rebind: false,
            exec_os: "Linux".to_string(),
            exec_os_version: "Debian 13".to_string(),
            exec_arch: "x64".to_string(),
            initial_account_id: Some(99),
            platform: "anthropic".to_string(),
        })
        .unwrap();

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let exit_code = rt.block_on(async {
            let vm_spec = berth::vm::AccountVmSpec {
                account_key: "acct-proj".to_string(),
                vm_id: "vm-acct-proj".to_string(),
                generation_id: "gen-proj".to_string(),
                layers: berth::vm::LayerDiskSpec {
                    kernel_path: store_dir.join("vmlinux"),
                    initrd_path: None,
                    base_layer_path: store_dir.join("base.ext4"),
                    base_fs_format: Some("ext4".to_string()),
                    base_writable: true,
                    base_verity_path: None,
                    base_verity_root_hash: None,
                    agents_layer_path: store_dir.join("agents.erofs"),
                    agents_verity_path: None,
                    agents_verity_root_hash: None,
                    home_disk_path: store_dir.join("home.ext4"),
                    kernel_cmdline: "console=ttyS0".to_string(),
                },
                memory: berth::vm::MemoryPolicy::default(),
                vsock_cid: Some(3),
                vsock_port: 5000,
                extra_vsock_ports: Vec::new(),
                runtime_dir: tmp.path().join("vm-run"),
                idle_timeout: std::time::Duration::from_secs(30),
                regional_profile: None,
            };
            let vm_manager = std::sync::Arc::new(berth::vm::VmManager::new(
                std::sync::Arc::clone(&fake_backend) as std::sync::Arc<dyn berth::vm::VmBackend>,
                berth::vm::VmManagerConfig::default(),
            ));
            let registry = std::sync::Arc::new(berth::agent_adapter::AgentRegistry::builtin());
            let gateway_ctx = berth::agent_adapter::GatewayContext::new(
                shim.listen_url(),
                shim.shim_token(),
                "UTC",
                "en_US.UTF-8",
                "US",
            );
            let upstream: std::sync::Arc<dyn berth::vm::UpstreamEgressConnector> =
                std::sync::Arc::new(CageShimUpstreamConnector::new(
                    shim.proxy_addr(),
                    shim.proxy_token(),
                ));
            let code = run_interactive_vm_session_async(
                registry,
                std::sync::Arc::clone(&vm_manager),
                vm_spec,
                ws_binding,
                "claude",
                "acct-proj",
                &real_home,
                None,
                Some(&state_dir),
                gateway_ctx,
                shim.listen_addr(),
                shim.status_handle(),
                upstream,
                &["--resume".to_string(), sid[..8].to_string()],
                false,
                None,
                None,
                true,
                InteractivePtyIo::Memory {
                    input: Vec::new(),
                    output: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
                },
                None,
            )
            .await
            .unwrap();
            vm_manager.shutdown_all(true).await.unwrap();
            code
        });
        shim.shutdown();

        assert_eq!(exit_code, 0);
        assert_eq!(
            saw_ephemeral_rel.lock().unwrap().as_deref(),
            Some(".claude/projects")
        );
        let argv_seen = saw_argv.lock().unwrap().clone();
        assert!(
            argv_seen.contains(&sid.to_string()),
            "short --resume prefix must expand to full host SID, got argv={argv_seen:?}"
        );
        let seed_txt = String::from_utf8(saw_seed_payload.lock().unwrap().clone()).unwrap();
        assert!(seed_txt.contains("\"cwd\":\"/workspace\""));
        assert!(!seed_txt.contains("host-acct-uuid"));
        assert!(saw_ack_durable.load(std::sync::atomic::Ordering::SeqCst));

        // Verify host native JSONL has byte-identical original prefix + reverse-rewritten new turn!
        let final_host = std::fs::read_to_string(&host_jsonl).unwrap();
        assert!(
            final_host.starts_with(&orig_host),
            "original host prefix MUST stay byte-identical"
        );
        let appended = &final_host[orig_host.len()..];
        assert!(appended.contains("ACK_NOVA_777"));
        assert!(appended.contains(&format!("\"cwd\":\"{}\"", ws_canon.display())));
        assert!(!appended.contains("guest-leaked"));
        // Legacy sessions-mirror MUST NOT be written in host-authoritative mode!
        assert!(
            !state_dir.join("cages/acct-proj/sessions-mirror").exists(),
            "host-authoritative projection must not write redundant legacy sessions-mirror"
        );
    }

    #[test]
    fn vm_stop_respects_active_sessions_cleans_root_clone_and_unpins_ref() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let store_dir = tmp.path().join("vm-store");
        let store = berth::vm::ImageStore::open(&store_dir);
        std::fs::create_dir_all(store.generations_dir().join("gen-stop")).unwrap();
        std::fs::write(
            store.generations_dir().join("gen-stop/manifest.json"),
            b"{}",
        )
        .unwrap();
        std::fs::create_dir_all(store.refs_dir()).unwrap();
        store.acquire_ref("vm-acct-stop", Some("gen-stop")).unwrap();

        let fake =
            std::sync::Arc::new(berth::vm::FakeVmBackend::new().with_persistent_warm_vm(true));
        let confirm_shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let confirm_clone = std::sync::Arc::clone(&confirm_shutdown);
        fake.set_guest_hook(std::sync::Arc::new(move |_handle, guest_tr| {
            let confirm = std::sync::Arc::clone(&confirm_clone);
            tokio::spawn(async move {
                if let Some(ctrl) = guest_tr.accept_channel().await {
                    while let Ok(Some(env)) = ctrl.recv_control().await {
                        if matches!(env.payload, berth_protocol::ControlMessage::Shutdown { .. }) {
                            if confirm.load(std::sync::atomic::Ordering::Acquire) {
                                let _ = ctrl
                                    .send_control(&berth_protocol::ControlEnvelope::new(
                                        env.id,
                                        berth_protocol::ControlMessage::SessionProjectionDrained {
                                            session_id: "__shutdown_ready__".to_string(),
                                            synced_chunks: 0,
                                            synced_files: 0,
                                        },
                                    ))
                                    .await;
                            }
                            guest_tr.close().await;
                            break;
                        }
                    }
                }
            });
        }));
        let fake_dyn = std::sync::Arc::clone(&fake) as std::sync::Arc<dyn berth::vm::VmBackend>;
        let account_vm_dir = state_dir.join("cages/acct-stop/vm");
        std::fs::create_dir_all(&account_vm_dir).unwrap();
        let home_img = account_vm_dir.join("home.img");
        std::fs::write(&home_img, b"home").unwrap();
        let root_rw = berth::vm::disposable_root_ext4_path_for_home(&home_img);
        std::fs::write(&root_rw, b"clone").unwrap();

        let spec = berth::vm::AccountVmSpec {
            account_key: "acct-stop".into(),
            vm_id: "vm-acct-stop".into(),
            generation_id: "gen-stop".into(),
            layers: berth::vm::LayerDiskSpec {
                kernel_path: tmp.path().join("vmlinux"),
                initrd_path: None,
                base_layer_path: tmp.path().join("base.img"),
                base_fs_format: Some("ext4".into()),
                base_writable: false,
                base_verity_path: None,
                base_verity_root_hash: None,
                agents_layer_path: tmp.path().join("agents.img"),
                agents_verity_path: None,
                agents_verity_root_hash: None,
                home_disk_path: home_img,
                kernel_cmdline: String::new(),
            },
            memory: berth::vm::MemoryPolicy::default(),
            vsock_cid: Some(7),
            vsock_port: berth::vm::DEFAULT_GUESTD_VSOCK_PORT,
            extra_vsock_ports: Vec::new(),
            runtime_dir: tmp.path().join("rt"),
            idle_timeout: std::time::Duration::from_secs(600),
            regional_profile: None,
        };
        fake.ensure_vm(&spec).unwrap();
        assert!(fake.is_running("vm-acct-stop"));

        // Busy warm VM must refuse non-forced stop and keep ref + root clone intact.
        fake.set_active_connections("vm-acct-stop", 1);
        let err = stop_warm_vms_with_backend(
            &fake_dyn,
            &state_dir,
            &store,
            Some("acct-stop"),
            false,
            false,
        )
        .expect_err("busy warm VM must refuse non-forced stop");
        assert!(err.to_string().contains("active session"));
        assert!(fake.is_running("vm-acct-stop"));
        assert!(store.list_refs().unwrap().contains_key("vm-acct-stop"));
        assert!(root_rw.exists());

        // Path traversal / invalid account names must fail closed.
        assert!(
            stop_warm_vms_with_backend(
                &fake_dyn,
                &state_dir,
                &store,
                Some("../escape"),
                false,
                false,
            )
            .is_err()
        );

        // Abrupt transport close WITHOUT explicit `__shutdown_ready__` must fail closed!
        fake.set_active_connections("vm-acct-stop", 0);
        let unconfirmed_err = stop_warm_vms_with_backend(
            &fake_dyn,
            &state_dir,
            &store,
            Some("acct-stop"),
            false,
            false,
        )
        .expect_err("abrupt disconnect without __shutdown_ready__ must refuse non-forced stop");
        assert!(unconfirmed_err.to_string().contains("did not confirm"));
        assert!(fake.is_running("vm-acct-stop"));
        assert!(store.list_refs().unwrap().contains_key("vm-acct-stop"));
        assert!(root_rw.exists());

        // Idle warm VM with explicit `__shutdown_ready__` stops cleanly, removes root clone, and unpins ref.
        confirm_shutdown.store(true, std::sync::atomic::Ordering::Release);
        let report = stop_warm_vms_with_backend(
            &fake_dyn,
            &state_dir,
            &store,
            Some("acct-stop"),
            false,
            false,
        )
        .unwrap();
        assert_eq!(report.stopped.len(), 1);
        assert!(report.stopped[0].stopped);
        assert!(report.stopped[0].unpinned_ref);
        assert!(!fake.is_running("vm-acct-stop"));
        assert!(!store.list_refs().unwrap().contains_key("vm-acct-stop"));
        assert!(!root_rw.exists());

        // Forced stop overrides busy active_connections cleanly.
        store.acquire_ref("vm-acct-stop", Some("gen-stop")).unwrap();
        fake.ensure_vm(&spec).unwrap();
        fake.set_active_connections("vm-acct-stop", 1);
        let forced =
            stop_warm_vms_with_backend(&fake_dyn, &state_dir, &store, None, true, true).unwrap();
        assert_eq!(forced.stopped.len(), 1);
        assert!(forced.stopped[0].forced);
        assert!(!fake.is_running("vm-acct-stop"));
        assert!(!store.list_refs().unwrap().contains_key("vm-acct-stop"));
    }

    #[test]
    fn shutdown_vm_manager_with_fallback_detaches_persistent_warm_vm_without_shutdown() {
        let tmp = tempfile::tempdir().unwrap();
        let fake =
            std::sync::Arc::new(berth::vm::FakeVmBackend::new().with_persistent_warm_vm(true));
        let mgr = berth::vm::VmManager::new(
            std::sync::Arc::clone(&fake) as std::sync::Arc<dyn berth::vm::VmBackend>,
            berth::vm::VmManagerConfig::default(),
        );
        let home_img = tmp.path().join("home.img");
        std::fs::write(&home_img, b"home").unwrap();
        let spec = berth::vm::AccountVmSpec {
            account_key: "acct-warm-main".into(),
            vm_id: "vm-acct-warm-main".into(),
            generation_id: "gen-warm".into(),
            layers: berth::vm::LayerDiskSpec {
                kernel_path: tmp.path().join("vmlinux"),
                initrd_path: None,
                base_layer_path: tmp.path().join("base.img"),
                base_fs_format: Some("ext4".into()),
                base_writable: false,
                base_verity_path: None,
                base_verity_root_hash: None,
                agents_layer_path: tmp.path().join("agents.img"),
                agents_verity_path: None,
                agents_verity_root_hash: None,
                home_disk_path: home_img.clone(),
                kernel_cmdline: String::new(),
            },
            memory: berth::vm::MemoryPolicy::default(),
            vsock_cid: Some(9),
            vsock_port: berth::vm::DEFAULT_GUESTD_VSOCK_PORT,
            extra_vsock_ports: Vec::new(),
            runtime_dir: tmp.path().join("rt"),
            idle_timeout: std::time::Duration::from_secs(600),
            regional_profile: None,
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let _lease = mgr.acquire_session(&spec, "sess-1").await.unwrap();
            assert!(fake.is_running("vm-acct-warm-main"));
            assert!(berth::vm::is_home_disk_lock_held(&home_img));
            shutdown_vm_manager_with_fallback(&mgr, true).await;
        });

        assert!(
            fake.is_running("vm-acct-warm-main"),
            "persistent warm VM MUST stay running after CLI detach"
        );
        assert!(
            !berth::vm::is_home_disk_lock_held(&home_img),
            "home.img.lock MUST be released after CLI detach"
        );
    }

    #[test]
    fn seed_chunk_bytes_fits_gen_v870_control_envelope_cap() {
        use base64::Engine as _;

        // Verify a full `GUEST_SEED_CHUNK_BYTES` chunk encodes AND decodes cleanly
        // beneath `MAX_CONTROL_JSON_BYTES` (256 KiB, enforced by deployed `gen-20261227-v870`).
        let payload = vec![b'z'; GUEST_SEED_CHUNK_BYTES];
        let msg = berth_protocol::ControlMessage::SeedHomeFileChunk {
            session_id: "sess-12345678-1234-4123-8123-1234567890ab".to_string(),
            rel_path: ".claude/projects/-workspace/12345678-1234-4123-8123-1234567890ab/subagents/agent-12345678.jsonl".to_string(),
            offset: 16 * 1024 * 1024 - GUEST_SEED_CHUNK_BYTES as u64,
            total_bytes: 16 * 1024 * 1024,
            sha256_hex: "a".repeat(64),
            mtime_secs: Some(1_798_416_000),
            data_b64: base64::engine::general_purpose::STANDARD.encode(&payload),
            eof: true,
        };
        let env = berth_protocol::ControlEnvelope::new(u64::MAX, msg);
        let wire = env
            .encode_json_bytes()
            .expect("GUEST_SEED_CHUNK_BYTES chunk MUST fit within MAX_CONTROL_JSON_BYTES");
        assert!(wire.len() <= berth_protocol::MAX_CONTROL_JSON_BYTES);
        let decoded = berth_protocol::ControlEnvelope::decode_json_bytes(&wire)
            .expect("deployed guestd must decode chunk cleanly");
        assert_eq!(decoded.id, u64::MAX);
    }

    #[test]
    fn inject_claude_workstation_cli_args_places_before_flags_and_respects_confirmation() {
        let mut argv = vec![
            "claude".to_string(),
            "--append-system-prompt-file".to_string(),
            "/run/sys-state/workstation-prompt.txt".to_string(),
            "fix the bug".to_string(),
        ];
        inject_claude_workstation_cli_args("claude", &mut argv, true, true);
        assert_eq!(
            argv,
            vec![
                "claude",
                "--mcp-config",
                "/run/sys-state/workflow/current/.claude/workstation-mcp.json",
                "--settings",
                "/run/sys-state/workflow/current/.claude/workstation-settings.json",
                "--append-system-prompt-file",
                "/run/sys-state/workstation-prompt.txt",
                "fix the bug",
            ]
        );

        // When neither file survived control frame packing, neither flag is injected.
        let mut unconfirmed = vec![
            "claude".to_string(),
            "--append-system-prompt-file".to_string(),
            "/run/sys-state/workstation-prompt.txt".to_string(),
        ];
        inject_claude_workstation_cli_args("claude", &mut unconfirmed, false, false);
        assert_eq!(unconfirmed.len(), 3);

        // User-supplied `--mcp-config` and `--settings` must NOT be duplicated.
        let mut custom = vec![
            "claude".to_string(),
            "--mcp-config".to_string(),
            "/workspace/my-mcp.json".to_string(),
            "--settings=/workspace/my-settings.json".to_string(),
        ];
        inject_claude_workstation_cli_args("claude", &mut custom, true, true);
        assert_eq!(
            custom
                .iter()
                .filter(|a| a.as_str() == "--mcp-config")
                .count(),
            1
        );
        assert_eq!(
            custom
                .iter()
                .filter(|a| a.starts_with("--settings"))
                .count(),
            1
        );

        // Non-Claude agent untouched.
        let mut codex = vec!["codex".to_string(), "--help".to_string()];
        inject_claude_workstation_cli_args("codex", &mut codex, true, true);
        assert_eq!(codex, vec!["codex", "--help"]);
    }

    #[test]
    fn merge_workflow_sync_files_packs_tier0_and_all_skill_md_before_tier2_under_256k_cap() {
        use base64::Engine as _;

        let mk = |rel: &str, bytes: &[u8]| berth_protocol::SyncedAssetFile {
            rel_path: rel.to_string(),
            sha256_hex: "aa".repeat(32),
            mode: Some(0o444),
            data_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
        };

        let priority = vec![
            mk(
                berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH,
                b"{\"theme\":\"dark\"}",
            ),
            mk(
                berth::workstation::GUEST_WORKSTATION_MCP_RELPATH,
                b"{\"mcpServers\":{\"db\":{\"type\":\"stdio\",\"command\":\"ssh\"}}}",
            ),
        ];
        let mut host_files = vec![
            mk("CLAUDE.md", b"# Rules\n"),
            mk("hooks/pre-tool.sh", b"#!/bin/sh\nexit 0\n"),
            mk("agents/reviewer.md", b"# Reviewer\n"),
        ];
        for i in 0..40 {
            host_files.push(mk(
                &format!("skills/skill-{i:02}/SKILL.md"),
                format!("---\nname: skill-{i:02}\n---\nConcise skill body.\n").as_bytes(),
            ));
        }
        // Oversized Tier-2 reference blobs that collectively exceed 256 KiB.
        let huge = vec![b'S'; 60 * 1024];
        for i in 0..6 {
            host_files.push(mk(&format!("skills/ppt/assets/icons/big-{i}.svg"), &huge));
        }

        let host_msg = berth_protocol::ControlMessage::WorkflowAssetSync {
            session_id: "s-tier".to_string(),
            generation: 1,
            files: host_files,
        };
        let (merged, synced_count, dropped_cap_paths) =
            merge_workflow_sync_files(priority, Some(host_msg), "s-tier", 1);
        assert!(
            !dropped_cap_paths.is_empty(),
            "oversized Tier-2 blobs must spill cleanly"
        );
        assert_eq!(
            summarize_trimmed_asset_dirs(&dropped_cap_paths),
            vec!["skills/ppt".to_string()]
        );
        assert!(workflow_sync_contains_relpath(
            merged.as_ref(),
            berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH
        ));
        assert!(workflow_sync_contains_relpath(
            merged.as_ref(),
            berth::workstation::GUEST_WORKSTATION_MCP_RELPATH
        ));
        let Some(berth_protocol::ControlMessage::WorkflowAssetSync { files, .. }) = merged else {
            panic!("expected WorkflowAssetSync");
        };
        assert_eq!(files.len(), synced_count);
        let rels: std::collections::HashSet<&str> =
            files.iter().map(|f| f.rel_path.as_str()).collect();
        assert!(rels.contains("CLAUDE.md"));
        assert!(rels.contains("hooks/pre-tool.sh"));
        assert!(rels.contains("agents/reviewer.md"));
        for i in 0..40 {
            assert!(
                rels.contains(format!("skills/skill-{i:02}/SKILL.md").as_str()),
                "every SKILL.md must fit ahead of Tier-2 icons"
            );
        }
    }

    #[test]
    fn send_workflow_assets_and_fence_waits_for_hello_ack_and_fails_closed_on_sync_error() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. Success path: guest advertises "workflow-assets", receives WorkflowAssetSync
            //    followed by empty-account Hello fence, replies HelloAck strictly after sync.
            let (host_tr, guest_tr) = berth::vm::GuestTransport::duplex_pair(256 * 1024).unwrap();
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

            let applied = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let applied_guest = std::sync::Arc::clone(&applied);
            let guest_task = tokio::spawn(async move {
                let ctrl = guest_tr.accept_channel().await.unwrap();
                let probe = ctrl.recv_control().await.unwrap().unwrap();
                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    probe.id,
                    berth_protocol::ControlMessage::HelloAck {
                        vm_epoch: 1,
                        guest_version: "gen-20261227-v870".into(),
                        capabilities: vec!["workflow-assets".into()],
                    },
                ))
                .await
                .unwrap();

                let wf = ctrl.recv_control().await.unwrap().unwrap();
                assert!(matches!(
                    wf.payload,
                    berth_protocol::ControlMessage::WorkflowAssetSync { .. }
                ));
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                applied_guest.store(true, std::sync::atomic::Ordering::SeqCst);

                let fence = ctrl.recv_control().await.unwrap().unwrap();
                match fence.payload {
                    berth_protocol::ControlMessage::Hello { account_key, .. } => {
                        assert!(
                            account_key.is_empty(),
                            "fence Hello must be side-effect-free"
                        );
                    }
                    other => panic!("expected Hello fence, got {other:?}"),
                }
                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    fence.id,
                    berth_protocol::ControlMessage::HelloAck {
                        vm_epoch: 1,
                        guest_version: "gen-20261227-v870".into(),
                        capabilities: vec!["workflow-assets".into()],
                    },
                ))
                .await
                .unwrap();
                // Keep the control stream open (like real `berth-guestd`) until
                // the host finishes consuming `HelloAck`, so `MuxStream::drop`
                // does not cancel the in-flight frame.
                let _ = done_rx.await;
            });

            let mut sub = host_tr.subscribe_session_control("sess-f1").await.unwrap();
            let mut no_shutdown = None;
            ensure_guest_capabilities_probed(
                &mut sub,
                &host_tr,
                "sess-f1",
                "acct-1",
                true,
                &mut no_shutdown,
            )
            .await
            .unwrap();
            let sync_msg = berth_protocol::ControlMessage::WorkflowAssetSync {
                session_id: "sess-f1".into(),
                generation: 1,
                files: vec![],
            };
            let res = send_workflow_assets_and_fence(
                &mut sub,
                &host_tr,
                "sess-f1",
                sync_msg,
                &mut no_shutdown,
            )
            .await
            .unwrap();
            assert_eq!(res, None);
            assert!(
                applied.load(std::sync::atomic::Ordering::SeqCst),
                "fence MUST not return until guest finished applying WorkflowAssetSync"
            );
            let _ = done_tx.send(());
            guest_task.await.unwrap();

            // 2. Failure path: guest returns E_WORKFLOW_ASSET for wf_req_id ->
            //    fail closed AND cancel the started guest session so the trampoline
            //    is never left blocked on start_gate!
            let (host_tr2, guest_tr2) = berth::vm::GuestTransport::duplex_pair(256 * 1024).unwrap();
            let (done_tx2, done_rx2) = tokio::sync::oneshot::channel::<()>();
            let saw_cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let saw_cancel_guest = std::sync::Arc::clone(&saw_cancel);
            let guest_task2 = tokio::spawn(async move {
                let ctrl = guest_tr2.accept_channel().await.unwrap();
                let probe = ctrl.recv_control().await.unwrap().unwrap();
                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    probe.id,
                    berth_protocol::ControlMessage::HelloAck {
                        vm_epoch: 1,
                        guest_version: "gen-20261227-v870".into(),
                        capabilities: vec!["workflow-assets".into()],
                    },
                ))
                .await
                .unwrap();
                let wf = ctrl.recv_control().await.unwrap().unwrap();
                ctrl.send_control(&berth_protocol::ControlEnvelope::new(
                    wf.id,
                    berth_protocol::ControlMessage::Error {
                        code: "E_WORKFLOW_ASSET".into(),
                        message: "rejected asset".into(),
                    },
                ))
                .await
                .unwrap();
                // Real `berth-guestd` continues processing the queued fence Hello
                // and then observes the host's best-effort CancelSession for `sess-f2`.
                while let Ok(Some(next)) = ctrl.recv_control().await {
                    match next.payload {
                        berth_protocol::ControlMessage::Hello { .. } => {
                            let _ = ctrl
                                .send_control(&berth_protocol::ControlEnvelope::new(
                                    next.id,
                                    berth_protocol::ControlMessage::HelloAck {
                                        vm_epoch: 1,
                                        guest_version: "gen-20261227-v870".into(),
                                        capabilities: vec!["workflow-assets".into()],
                                    },
                                ))
                                .await;
                        }
                        berth_protocol::ControlMessage::CancelSession { session_id }
                            if session_id == "sess-f2" =>
                        {
                            saw_cancel_guest.store(true, std::sync::atomic::Ordering::SeqCst);
                            break;
                        }
                        _ => {}
                    }
                }
                let _ = done_rx2.await;
            });
            let mut sub2 = host_tr2.subscribe_session_control("sess-f2").await.unwrap();
            ensure_guest_capabilities_probed(
                &mut sub2,
                &host_tr2,
                "sess-f2",
                "acct-1",
                true,
                &mut no_shutdown,
            )
            .await
            .unwrap();
            let err = send_workflow_assets_and_fence(
                &mut sub2,
                &host_tr2,
                "sess-f2",
                berth_protocol::ControlMessage::WorkflowAssetSync {
                    session_id: "sess-f2".into(),
                    generation: 1,
                    files: vec![],
                },
                &mut no_shutdown,
            )
            .await
            .expect_err("E_WORKFLOW_ASSET must fail closed before PTY/Exec launch");
            assert!(err.to_string().contains("E_WORKFLOW_ASSET"));
            let _ = done_tx2.send(());
            guest_task2.await.unwrap();
            assert!(
                saw_cancel.load(std::sync::atomic::Ordering::SeqCst),
                "host MUST cancel started guest session when WorkflowAssetSync fails"
            );
        });
    }

    #[test]
    fn codex_host_mcp_discovery_and_config_enrichment_wire_all_launch_paths() {
        use base64::Engine as _;
        use berth::agent_adapter::{AgentAdapter, CodexAdapter, GatewayContext};
        use sha2::Digest as _;

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(
            home.join(".codex/config.toml"),
            r#"
model = "gpt-5.4-codex"
model_reasoning_effort = "high"
personality = "pragmatic"

[mcp_servers.codegraph]
command = "/opt/host/codegraph"
startup_timeout_sec = 45

[mcp_servers.usage-statusline]
command = "python3"
args = ["/root/.local/share/personal-statusline/codex.py"]
"#,
        )
        .unwrap();

        // 1. Agent-aware host MCP discovery discovers Codex MCPs (excluding usage-statusline)
        //    and respects `enabled = false` without depending on ambient env vars.
        let discovered = discover_host_mcp_servers_for_agent_with_flag("codex", &home, &ws, true);
        assert_eq!(
            discovered.keys().cloned().collect::<Vec<_>>(),
            vec!["codegraph".to_string()]
        );
        assert!(
            discover_host_mcp_servers_for_agent_with_flag("codex", &home, &ws, false).is_empty()
        );

        let timeouts: std::collections::BTreeMap<String, Option<f64>> = discovered
            .iter()
            .map(|(k, v)| (k.clone(), v.startup_timeout_sec))
            .collect();

        // 2. Interactive / dry-run config_patches enrichment.
        let adapter = CodexAdapter;
        let ctx = GatewayContext::new(
            "http://127.0.0.1:41234",
            "tok-0123456789",
            "UTC",
            "en_US.UTF-8",
            "US",
        );
        let mut binding = adapter.gateway_binding(&ctx);
        let raw_base = binding.config_patches[0].content.clone();
        enrich_codex_config_patches("codex", &mut binding.config_patches, &home, &timeouts)
            .unwrap();
        let enriched_str = &binding.config_patches[0].content;
        let parsed: toml::Table = toml::from_str(enriched_str).unwrap();
        assert_eq!(parsed["model_provider"].as_str(), Some("local"));
        assert_eq!(parsed["model_reasoning_effort"].as_str(), Some("high"));
        assert!(parsed.get("model").is_none());
        assert_eq!(
            parsed["projects"]["/workspace"]["trust_level"].as_str(),
            Some("trusted")
        );
        assert_eq!(
            parsed["mcp_servers"]["usage-statusline"]["args"],
            toml::Value::Array(vec![
                toml::Value::String("-B".into()),
                toml::Value::String("-u".into()),
                toml::Value::String("/opt/tools/statusline/codex.py".into()),
            ])
        );
        assert_eq!(
            parsed["mcp_servers"]["codegraph"]["startup_timeout_sec"].as_float(),
            Some(45.0)
        );

        // 3. Exec priority SyncedAssetFile enrichment recomputes valid SHA-256 matching bytes.
        let mut priority = vec![berth_protocol::SyncedAssetFile {
            rel_path: berth::vm::GUEST_CODEX_CONFIG_RELPATH.to_string(),
            sha256_hex: "00".repeat(32),
            mode: Some(0o600),
            data_b64: base64::engine::general_purpose::STANDARD.encode(raw_base.as_bytes()),
        }];
        enrich_codex_priority_assets("codex", &mut priority, &home, &timeouts).unwrap();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&priority[0].data_b64)
            .unwrap();
        assert_eq!(String::from_utf8(decoded.clone()).unwrap(), *enriched_str);
        let expected_sha = format!("{:x}", sha2::Sha256::digest(&decoded));
        assert_eq!(priority[0].sha256_hex, expected_sha);

        // Corrupt base64 AND malformed UTF-8-valid TOML both fail closed.
        let mut corrupt = vec![berth_protocol::SyncedAssetFile {
            rel_path: berth::vm::GUEST_CODEX_CONFIG_RELPATH.to_string(),
            sha256_hex: "00".repeat(32),
            mode: Some(0o600),
            data_b64: "!!!not-valid-base64!!!".to_string(),
        }];
        assert!(enrich_codex_priority_assets("codex", &mut corrupt, &home, &timeouts).is_err());

        let mut malformed_toml = vec![berth_protocol::SyncedAssetFile {
            rel_path: berth::vm::GUEST_CODEX_CONFIG_RELPATH.to_string(),
            sha256_hex: "00".repeat(32),
            mode: Some(0o600),
            data_b64: base64::engine::general_purpose::STANDARD.encode(b"{{{ bad toml"),
        }];
        assert!(
            enrich_codex_priority_assets("codex", &mut malformed_toml, &home, &timeouts).is_err()
        );
    }

    #[test]
    fn pack_vm_workflow_sync_recompiles_claude_settings_when_hook_or_skill_script_trimmed() {
        use base64::Engine as _;

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let claude_dir = home.join(".claude");
        std::fs::create_dir_all(claude_dir.join("hooks")).unwrap();
        std::fs::create_dir_all(claude_dir.join("skills/example/scripts")).unwrap();
        let host_claude_str = claude_dir.display().to_string();

        // Create a tiny hook (fits) plus an oversized Tier-4 skill script (trimmed by 256 KiB cap)
        // referenced by BOTH a hook and `statusLine`!
        let small_hook = b"#!/bin/sh\nexit 0\n";
        let mut huge_skill_script = Vec::from(&b"#!/usr/bin/env python3\n# "[..]);
        huge_skill_script.resize(210 * 1024, b'x');
        std::fs::write(claude_dir.join("hooks/small.sh"), small_hook).unwrap();
        std::fs::write(
            claude_dir.join("skills/example/scripts/status.py"),
            &huge_skill_script,
        )
        .unwrap();
        std::fs::write(
            claude_dir.join("settings.json"),
            serde_json::to_vec(&serde_json::json!({
                "theme": "dark",
                "statusLine": {
                    "type": "command",
                    "command": format!("python3 {host_claude_str}/skills/example/scripts/status.py")
                },
                "hooks": {
                    "PreToolUse": [{
                        "matcher": "Bash",
                        "hooks": [
                            { "type": "command", "command": format!("{host_claude_str}/hooks/small.sh") },
                            { "type": "command", "command": format!("python3 {host_claude_str}/skills/example/scripts/status.py") }
                        ]
                    }]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let mk = |rel: &str, bytes: &[u8]| berth_protocol::SyncedAssetFile {
            rel_path: rel.to_string(),
            sha256_hex: "aa".repeat(32),
            mode: Some(0o555),
            data_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
        };
        let host_msg = berth_protocol::ControlMessage::WorkflowAssetSync {
            session_id: "s-repack".to_string(),
            generation: 1,
            files: vec![
                mk("hooks/small.sh", small_hook),
                mk("skills/example/scripts/status.py", &huge_skill_script),
            ],
        };

        let (bounded, _, dropped) = pack_vm_workflow_sync(
            "claude",
            &home,
            true,
            false,
            &[],
            Vec::new(),
            Some(host_msg),
            true,
            "s-repack",
            1,
        )
        .unwrap();
        assert!(
            dropped
                .iter()
                .any(|p| p == "skills/example/scripts/status.py"),
            "oversized Tier-4 skill script must be trimmed by 256 KiB cap"
        );
        let Some(berth_protocol::ControlMessage::WorkflowAssetSync { files, .. }) = bounded else {
            panic!("expected bounded WorkflowAssetSync");
        };
        let settings_file = files
            .iter()
            .find(|f| f.rel_path == berth::vm::GUEST_WORKSTATION_SETTINGS_RELPATH)
            .expect("workstation-settings.json must survive");
        let parsed: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::STANDARD
                .decode(&settings_file.data_b64)
                .unwrap(),
        )
        .unwrap();
        assert!(
            parsed.get("statusLine").is_none(),
            "statusLine referencing trimmed skill script must be dropped on recompilation"
        );
        let hooks = parsed["hooks"]["PreToolUse"][0]["hooks"]
            .as_array()
            .unwrap();
        assert_eq!(hooks.len(), 1, "trimmed skill script hook must be dropped");
        assert_eq!(hooks[0]["command"], "/home/dev/.claude/hooks/small.sh");

        // Codex MUST fail closed if mandatory `.codex/config.toml` is absent from packed frame.
        let codex_err = pack_vm_workflow_sync(
            "codex",
            &home,
            false,
            false,
            &[],
            Vec::new(),
            None,
            false,
            "s-codex-missing",
            1,
        );
        assert!(
            codex_err.is_err(),
            "Codex launch must fail closed if mandatory .codex/config.toml is missing"
        );
    }
}
