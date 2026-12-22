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
    /// Configure Berth v2 Central gateway and isolation defaults.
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
        /// Client isolation mode (auto|sandbox|seatbelt|vm|strict; macOS defaults to native `seatbelt` (`vm` optional); Linux/WSL uses `bwrap`).
        #[arg(long, default_value = "auto")]
        isolation: String,
        /// Allow plaintext http:// central URL for local tests only.
        #[arg(long)]
        allow_insecure_http_for_tests: bool,
    },
    /// Show redacted Berth v2 config and host isolation capabilities.
    Status,
    /// Remove the saved Berth v2 configuration.
    Clear,
    /// Acquire a Berth v2 Cage Session Lease for a stock CLI.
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
    /// Acquire a Berth v2 lease, start an in-process Cage Shim, and launch a stock CLI.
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
        /// Override isolation mode (auto|sandbox|seatbelt|vm|strict; macOS defaults to native `seatbelt` (`vm` optional); Linux/WSL uses `bwrap`).
        #[arg(long)]
        isolation: Option<String>,
        /// Allow sandboxed agent to access loopback services on localhost.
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
enum SandboxCommand {
    /// Probe native sandbox capabilities (macOS Seatbelt & optional Micro-VM, Linux/WSL2 bwrap).
    #[command(name = "check")]
    Check,
    /// One-time setup on Apple Silicon macOS to initialize the optional hardware-isolated ARM64 Linux Micro-VM (`--isolation vm`).
    #[command(name = "init-vm")]
    InitVm {
        /// Re-download and rebuild the ARM64 Linux Micro-VM image even if already initialized.
        #[arg(long)]
        force: bool,
        /// Skip installing Linux ARM64 official CLIs (`claude`, `codex`, `agy`) during setup.
        #[arg(long)]
        skip_agents: bool,
    },
    /// Legacy Windows AppContainer setup command (native Windows is unsupported; run inside WSL2 Linux).
    #[command(name = "init-windows")]
    InitWindows,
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
    Rename {
        vault_id: String,
        title: String,
    },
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
    /// Override isolation mode (auto|sandbox|seatbelt|vm|strict; macOS defaults to native `seatbelt` (`vm` optional); Linux/WSL uses `bwrap`).
    #[arg(long)]
    isolation: Option<String>,
    /// Allow sandboxed agent to access loopback services on localhost.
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
        /// Client isolation mode (auto|sandbox|seatbelt|vm|strict; macOS defaults to native `seatbelt` (`vm` optional); Linux/WSL uses `bwrap`).
        #[arg(long)]
        isolation: Option<String>,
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
    /// Configure Berth gateway URL, API key, zone, and isolation defaults.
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
        /// Client isolation mode (auto|sandbox|seatbelt|vm|strict; macOS defaults to native `seatbelt` (`vm` optional); Linux/WSL uses `bwrap`).
        #[arg(long, default_value = "auto")]
        isolation: String,
        /// Allow plaintext http:// central URL for local tests only.
        #[arg(long)]
        allow_insecure_http_for_tests: bool,
    },
    /// Show redacted Berth configuration and host isolation capabilities.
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
    /// Inspect or initialize the native Berth sandbox (macOS Seatbelt / optional VM, Linux/WSL2 bwrap).
    #[command(name = "sandbox")]
    Sandbox {
        #[command(subcommand)]
        command: SandboxCommand,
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
    /// Internal trampoline executed inside Linux/WSL2 `--unshare-net` namespaces.
    #[command(name = "__sandbox-trampoline", hide = true)]
    SandboxTrampoline {
        #[arg(long)]
        shim_sock: PathBuf,
        #[arg(long)]
        proxy_sock: PathBuf,
        #[arg(long, default_value_t = 0)]
        shim_port: u16,
        #[arg(long, default_value_t = 0)]
        proxy_port: u16,
        #[arg(long)]
        agent: String,
        #[arg(long)]
        pty_ctty: bool,
        #[arg(last = true, value_name = "CMD")]
        command: Vec<String>,
    },
    /// Launch unmodified official Codex CLI through Berth Cage Shim.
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
        /// Override isolation mode (`auto`|`sandbox`|`seatbelt`|`vm`|`strict`; macOS defaults to native `seatbelt` (`vm` optional); Linux/WSL uses `bwrap`).
        #[arg(long)]
        isolation: Option<String>,
        /// Allow sandboxed agent to access loopback services on localhost.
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
        /// Launch the restored session immediately inside Berth Sandbox.
        #[arg(long)]
        launch: bool,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        zone: Option<String>,
        #[arg(long)]
        isolation: Option<String>,
        /// Allow sandboxed agent to access loopback services on localhost.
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

    /// Select the environment profile later `ags codex` / `ags claude` launches use.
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
        /// terminal and there is no ags left waiting behind it.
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
            && matches!(lower.as_str(), "-r" | "--resume" | "-c" | "--continue" | "--session-id")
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
    if raw
        .first()
        .and_then(|a| Path::new(a).file_name())
        .is_some_and(|n| n == "winexec")
    {
        return berth::win_bridge::run_win_bridge_client(&raw[1..]);
    }
    #[cfg(unix)]
    if raw.get(1).is_some_and(|a| a == "__win-bridge-exec") {
        return berth::win_bridge::run_win_bridge_client(&raw[2..]);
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
    #[cfg(unix)]
    if (raw.len() == 5 || (raw.len() == 7 && raw[5] == "--source-mount"))
        && raw[1] == "__internal-merge-codex-goal"
        && raw[2] == "--pinned-mount"
    {
        let src_mount = if raw.len() == 7 {
            Some(Path::new(&raw[6]))
        } else {
            None
        };
        match berth::rebind_continue::run_bwrap_mounted_codex_goal_merge_helper(
            Path::new(&raw[3]),
            Path::new(&raw[4]),
            src_mount,
        ) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("[berth] internal bwrap-mounted codex goal merge failed: {err:#}");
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
    let is_shorthand_resume = matches!(
        first.as_deref(),
        Some("-cc" | "-cod" | "-gmi" | "-agy")
    );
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
                    | "--isolation"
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
    } else if first.as_deref() == Some("__sandbox-trampoline") {
        let mut rebuilt = prefix_raw.clone();
        if !passthrough_os.is_empty() {
            rebuilt.push(OsString::from("--"));
            rebuilt.extend(passthrough_os.iter().cloned());
        }
        (rebuilt, false)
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
                clap::error::ErrorKind::UnknownArgument
                    | clap::error::ErrorKind::InvalidSubcommand
            ) {
                if let Some(cmd_name) = first.as_deref() {
                    if matches!(
                        cmd_name,
                        "claude" | "codex" | "agy" | "grok" | "resume" | "restore"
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
                | Command::SessionResume { .. }
                | Command::Restore { .. }
                | Command::SandboxTrampoline { .. }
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
            isolation,
            allow_insecure_http_for_tests,
        } => cmd_berth_login(
            url,
            email,
            password_stdin,
            key,
            agent,
            mgmt_entry,
            zone,
            isolation,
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
            isolation,
            allow_insecure_http_for_tests,
        } => cmd_berth(
            BerthCommand::Init {
                url,
                key,
                mgmt_entry,
                zone,
                isolation,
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
        } => cmd_berth_update(check, force, version, status, auto, interval_hours, cli.json),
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
        Command::Sandbox { command } => cmd_sandbox(command, cli.json),
        Command::Daemon { command } => cmd_daemon(command, cli.json),
        Command::Tools { command } => cmd_tools(command, cli.json),
        Command::SandboxTrampoline {
            shim_sock,
            proxy_sock,
            shim_port,
            proxy_port,
            agent,
            pty_ctty,
            command,
        } => berth::sandbox::run_sandbox_trampoline_opts(
            &shim_sock,
            &proxy_sock,
            shim_port,
            proxy_port,
            &agent,
            &command,
            pty_ctty,
        )
        .map_err(anyhow::Error::from),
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
            isolation,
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
            isolation.as_deref(),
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
            isolation,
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
            isolation.as_deref(),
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
            format,
        } => cmd_berth(
            BerthCommand::Lease {
                agent,
                key,
                account,
                session_id,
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
        println!("later `ags codex` / `ags claude` launches use this overlay");
    }
    Ok(())
}

fn cmd_env_show(json_mode: bool) -> anyhow::Result<()> {
    let paths = berth::environment_launch::OverlayPaths::from_env();
    let Some(selection) = berth::environment_launch::load_selection(&paths)? else {
        if json_mode {
            println!("{{\"selected\":false}}");
        } else {
            println!("no environment profile selected (ags env-use PATH|NAME)");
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
                println!("runtime {name} selected for later ags launches, list, save, and restore");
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
                println!("no runtime selected (ags runtime use NAME)");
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
                println!("no runtimes (ags runtime add NAME --provider codex --home PATH)");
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
    isolation: Option<String>,
    allow_insecure_http_for_tests: bool,
    json_mode: bool,
) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    let existing = berth::berth::load_config(&paths).ok().flatten();
    let trimmed_url = url.trim_end_matches('/').to_string();
    let same_origin = existing.as_ref().is_some_and(|c| {
        c.central_url.trim().trim_end_matches('/').eq_ignore_ascii_case(&trimmed_url)
    });

    let isolation_mode = match isolation.as_deref() {
        Some(raw) => {
            let parsed = berth::berth::IsolationMode::parse(raw)?;
            // Reject unsupported/disabled modes (e.g. tz-overlay, or strict on macOS) before saving.
            berth::berth::resolve_effective_isolation(None, Some(parsed), &paths.state_dir, false)?;
            parsed
        }
        None => {
            let prev = existing
                .as_ref()
                .map(|c| c.isolation_mode)
                .unwrap_or(berth::berth::IsolationMode::Auto);
            if berth::berth::resolve_effective_isolation(
                Some(prev),
                None,
                &paths.state_dir,
                false,
            )
            .is_err()
            {
                berth::berth::IsolationMode::Auto
            } else {
                prev
            }
        }
    };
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
        isolation_mode,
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

fn print_update_status(st: &berth::self_update::UpdateStatus, json_mode: bool) -> anyhow::Result<()> {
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
    let mut config = berth::berth::load_config(&paths)?
        .ok_or(berth::berth::BerthError::NotConfigured)?;
    let bearer = if let Some(session) =
        berth::berth::ensure_fresh_user_session(&paths, &mut config)?
    {
        session.access_token
    } else if !config.api_key.trim().is_empty() {
        config.api_key.trim().to_string()
    } else {
        anyhow::bail!("no active Berth login session found — run `bh login --url https://berth.itachi.fans`");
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
        return Ok(if report.results.iter().any(|r| r.ok) || report.results.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        });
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
        println!("Ingress RTT from this host (all unreachable): [{}]", ping_summary.join(", "));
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
            if r.exit_ip.is_empty() { "-" } else { &r.exit_ip },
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
                    isolation_mode: berth::berth::IsolationMode::Auto,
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
            isolation,
            allow_insecure_http_for_tests,
        } => {
            let isolation_mode = berth::berth::IsolationMode::parse(&isolation)?;
            // Fail closed at init time if the requested mode is disallowed on this platform
            // (e.g. `--isolation tz-overlay`, or `--isolation strict` on macOS).
            berth::berth::resolve_effective_isolation(
                None,
                Some(isolation_mode),
                &paths.state_dir,
                false,
            )?;
            let existing = berth::berth::load_config(&paths).ok().flatten();
            let trimmed_url = url.trim_end_matches('/').to_string();
            let same_origin = existing.as_ref().is_some_and(|c| {
                c.central_url.trim().trim_end_matches('/').eq_ignore_ascii_case(&trimmed_url)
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
                isolation_mode,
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
                        "isolation_mode": config.isolation_mode,
                    }))?
                );
            } else {
                println!("berth v2 configured at {}", paths.config_file.display());
                println!("  central_url  {}", config.central_url);
                println!("  api_key      {}", config.redacted_api_key());
                println!("  zone         {}", config.zone_preference);
                println!("  isolation    {}", config.isolation_mode);
                if !config.mgmt_entries.is_empty() {
                    println!("  mgmt_entries {}", config.mgmt_entries.join(", "));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        BerthCommand::Status => {
            let config = berth::berth::load_config(&paths)?;
            let caps = berth::berth::probe_host_isolation_capabilities(None);
            let vm_status = berth::macos_vm::probe_macos_vm(&paths.state_dir);
            let effective_iso = berth::berth::resolve_effective_isolation(
                config.as_ref().map(|c| c.isolation_mode),
                None,
                &paths.state_dir,
                true,
            );
            let effective_iso_label = match &effective_iso {
                Ok(m) => m.to_string(),
                Err(e) => format!("unavailable ({e})"),
            };
            let tz_report = match &effective_iso {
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
                        "isolation_mode": c.isolation_mode,
                        "allow_insecure_http_for_tests": c.allow_insecure_http_for_tests,
                    })
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "configured": config.is_some(),
                        "config_path": paths.config_file,
                        "config": cfg_json,
                        "effective_isolation": effective_iso_label,
                        "macos_vm": vm_status,
                        "host_capabilities": caps,
                        "isolation": tz_report,
                    }))?
                );
            } else {
                match config {
                    Some(c) => {
                        println!("berth v2 configured ({})", paths.config_file.display());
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
                        println!("  isolation_mode  {}", c.isolation_mode);
                        println!("  effective_iso   {effective_iso_label}");
                        if !c.mgmt_entries.is_empty() {
                            println!("  mgmt_entries    {}", c.mgmt_entries.join(", "));
                        }
                    }
                    None => {
                        println!(
                            "berth v2 not configured (run `bh login` or `bh init --url URL --key KEY`)"
                        );
                    }
                }
                let sb_probe = berth::sandbox::probe_sandbox_backend();
                println!("sandbox:");
                println!("  backend         {}", sb_probe.backend);
                println!("  available       {}", sb_probe.available);
                println!("  egress_blocked  {}", sb_probe.kernel_egress_blocked);
                if vm_status.supported {
                    println!("  macos_vm        initialized={}", vm_status.initialized);
                }
                println!("host isolation:");
                println!("  os              {}", caps.os);
                println!("  wsl             {}", caps.is_wsl);
                println!("  wsl_interop     {}", caps.wsl_interop_active);
                println!("  unshare_ur_m    {}", caps.unshare_user_mount_works);
                if let Some(ref rep) = tz_report {
                    println!("  strict_eligible {}", rep.strict_eligible);
                    if !rep.strict_blockers.is_empty() {
                        println!("  strict_blockers {}", rep.strict_blockers.join("; "));
                    }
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
                println!("berth v2 configuration removed");
            } else {
                println!("no berth v2 configuration found");
            }
            Ok(ExitCode::SUCCESS)
        }
        BerthCommand::Lease {
            agent,
            key,
            account,
            session_id,
            format,
        } => {
            let mut config = berth::berth::load_config(&paths)?
                .ok_or(berth::berth::BerthError::NotConfigured)?;
            let canonical_agent = berth::berth::validate_agent_name(&agent)?;
            let effective_iso = berth::berth::resolve_effective_isolation(
                Some(config.isolation_mode),
                None,
                &paths.state_dir,
                true,
            )?;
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
                account_preference: accounts,
                zone_preference: config.zone_preference.clone(),
                isolation_mode: effective_iso.wire_lease_mode(),
                cohort_hint: None,
                rebind_ref: None,
                ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.to_string(),
            };
            let lease =
                berth::berth::acquire_lease_with_token(&config, &resolved_auth.bearer_token, &req)?;
            let selected_ingress =
                berth::berth::select_best_ingress(&lease.zone.ingress_candidates)?;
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
                other => anyhow::bail!("lease format must be `json` or `shell`; got `{other}`"),
            }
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
            let shim_iso = berth::berth::resolve_effective_isolation(
                None,
                None,
                &paths.state_dir,
                false,
            )?;
            let (exec_os, exec_os_version, exec_arch) =
                detect_exec_os_identity(shim_iso, &paths.state_dir);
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
            isolation,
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
            isolation.as_deref(),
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
        args.isolation.as_deref(),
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
    if !list.iter().any(|existing| existing.eq_ignore_ascii_case(item)) {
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
            let mut cfg = berth::tool_policy::load_tools_config_verified(&config_dir)?
                .unwrap_or_default();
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
                println!("  allowed_ops      {}", format_ops_list(&cfg.meshharbor.allowed_ops));
                println!("  denied_ops       {}", format_ops_list(&cfg.meshharbor.denied_ops));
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
                    updated.iter().map(|o| o.as_str()).collect::<Vec<_>>().join(", "),
                    saved_path.display()
                );
                println!("  allowed_ops      {}", format_ops_list(&cfg.meshharbor.allowed_ops));
                println!("  denied_ops       {}", format_ops_list(&cfg.meshharbor.denied_ops));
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
                    updated.iter().map(|o| o.as_str()).collect::<Vec<_>>().join(", "),
                    saved_path.display()
                );
                println!("  allowed_ops      {}", format_ops_list(&cfg.meshharbor.allowed_ops));
                println!("  denied_ops       {}", format_ops_list(&cfg.meshharbor.denied_ops));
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
                println!("Updated MeshHarbor peer allowlist/denylist in {}", saved_path.display());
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
            let mut cfg = berth::tool_policy::load_tools_config_verified(&config_dir)?
                .unwrap_or_default();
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
                println!("Registered MeshHarbor peer `{alias_key}` in {}", saved_path.display());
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
                println!(
                    "  effective_ops    {}",
                    format_ops_list(effective_ops)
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
                        println!("  static_pins      (none; run `bh tools enable mh` or `bh tools register-mh <peer>`)");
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
                    push_unique_ci(&mut cfg.meshharbor.denied_peers, &removed_key.to_ascii_lowercase());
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
            let mut cfg = berth::tool_policy::load_tools_config_verified(&config_dir)?
                .unwrap_or_default();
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
                println!("Updated Typed Tool Broker mode to `{parsed}` in {}", saved_path.display());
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
        Some((p, id)) if !p.is_empty() && !id.is_empty() && !selector.starts_with('/') && !selector.starts_with('.') => {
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
                .map(|r| format!("  - {}  [{}]  {}", r.session_id, r.origin.short_tag(), r.display_title()))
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
        anyhow::anyhow!("session `{session_id}` is already stored in Cloud Vault ({})", row.vault_id.as_deref().unwrap_or("-"))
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
    lease_id: String,
    released: bool,
}

impl OwnedLeaseGuard {
    fn new(config: berth::berth::BerthConfig, bearer_token: String, lease_id: String) -> Self {
        Self {
            config,
            bearer_token,
            lease_id,
            released: false,
        }
    }

    /// Releases the Berth Central lease and returns `true` ONLY when `release_lease_with_token`
    /// succeeded (`Ok(())`) or was already confirmed released.
    fn release_now(&mut self) -> bool {
        if self.released {
            return true;
        }
        match berth::berth::release_lease_with_token(
            &self.config,
            &self.bearer_token,
            &self.lease_id,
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

/// Background lease-renewal loop that keeps long-running interactive agent sessions alive
/// across Berth Central's 15-minute (or shorter) lease expiry by renewing before expiry and
/// updating CageShim's live bearer token atomically.
struct LeaseRenewalHandle {
    stop: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LeaseRenewalHandle {
    fn start(
        config: berth::berth::BerthConfig,
        bearer_token: String,
        lease_id: String,
        initial_expires_at: String,
        updater: berth::cage_shim::LeaseTokenUpdater,
    ) -> anyhow::Result<Self> {
        let stop = std::sync::Arc::new((
            std::sync::Mutex::new(false),
            std::sync::Condvar::new(),
        ));
        let stop_bg = std::sync::Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("ags-lease-renew".into())
            .spawn(move || {
                let compute_wait = |exp_str: &str| -> std::time::Duration {
                    let now = chrono::Utc::now();
                    let rem_secs = chrono::DateTime::parse_from_rfc3339(exp_str.trim())
                        .ok()
                        .map(|dt| (dt.with_timezone(&chrono::Utc) - now).num_seconds())
                        .unwrap_or(900);
                    if rem_secs <= 10 {
                        std::time::Duration::from_secs(3)
                    } else if rem_secs <= 180 {
                        // Short test lease: renew at ~55% of remaining TTL.
                        std::time::Duration::from_secs(((rem_secs as f64) * 0.55).max(3.0) as u64)
                    } else {
                        // Production lease (e.g. 15m): renew 120s before expiry (at ~60-85% TTL).
                        let target = (rem_secs - 120).min((rem_secs * 7) / 10);
                        std::time::Duration::from_secs(target.max(15) as u64)
                    }
                };
                let mut next_wait = compute_wait(&initial_expires_at);
                loop {
                    {
                        let (lock, cvar) = &*stop_bg;
                        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        if *guard {
                            return;
                        }
                        let (guard_after, _) = cvar
                            .wait_timeout(guard, next_wait)
                            .unwrap_or_else(|e| e.into_inner());
                        if *guard_after {
                            return;
                        }
                    }
                    match berth::berth::renew_lease_with_token(&config, &bearer_token, &lease_id) {
                        Ok(renewed) => {
                            updater.update_lease(
                                renewed.lease_id,
                                renewed.lease_token,
                                renewed.account_id,
                            );
                            next_wait = compute_wait(&renewed.expires_at);
                        }
                        Err(berth::berth::BerthError::ApiStatus { status, body, .. })
                            if matches!(status, 401 | 403 | 404 | 409) =>
                        {
                            updater.revoke_lease_token();
                            eprintln!(
                                "[berth] error: background lease renewal rejected permanently (HTTP {status}: {body}); lease token revoked — re-launch session"
                            );
                            return;
                        }
                        Err(_) => {
                            // Transient network error: retry promptly before expiry.
                            next_wait = std::time::Duration::from_secs(5);
                        }
                    }
                }
            })
            .map_err(|err| anyhow::anyhow!("failed to spawn background lease renewal thread: {err}"))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    fn stop(&mut self) {
        let (lock, cvar) = &*self.stop;
        if let Ok(mut g) = lock.lock() {
            *g = true;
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
        self.stop
            .store(true, std::sync::atomic::Ordering::Release);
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
    isolation: Option<&str>,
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
    if let Some(config) = berth::berth::load_config(&paths)? {
        if dry_run {
            let cli_iso = isolation
                .map(berth::berth::IsolationMode::parse)
                .transpose()?;
            let isolation_mode = berth::berth::resolve_effective_isolation(
                Some(config.isolation_mode),
                cli_iso,
                &paths.state_dir,
                true,
            )?;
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

        // Ensure launched sandbox uses the exact selected workspace directory.
        std::env::set_current_dir(&target_ws)?;
        return cmd_berth_launch_inner(
            &paths,
            target_agent,
            key,
            account,
            zone,
            isolation,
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
    let written = provider.write_session(&canonical, &berth::providers::WriteOptions { force: false })?;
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
    isolation: Option<&str>,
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
            isolation,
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
    let written = provider.write_session(&canonical, &berth::providers::WriteOptions { force: false })?;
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
            let cache = berth::vault_sync::store_cache_root_for_backend(&paths, active, &named.backend)?;
            let removed_store = berth::vault_sync::local_dir_delete_if_present(path, vault_id)?;
            let removed_cache = berth::vault_sync::local_dir_delete_if_present(&cache, vault_id)?;
            if !removed_store && !removed_cache {
                anyhow::bail!("session `{vault_id}` not found in local store `{active}`");
            }
            None
        }
        berth::vault_sync::StoreBackendConfig::Git { url, branch } => {
            let cache = berth::vault_sync::store_cache_root_for_backend(&paths, active, &named.backend)?;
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
            let cache = berth::vault_sync::store_cache_root_for_backend(&paths, active, &named.backend)?;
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
                    let enc = if s.encrypt_by_default { " [encrypt]" } else { "" };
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
                    let (host_target, port, remote_dir) = berth::vault_sync::parse_sftp_url(&target)?;
                    berth::vault_sync::StoreBackendConfig::Sftp {
                        target: host_target,
                        port,
                        remote_dir,
                        identity_file,
                        known_hosts_file: known_hosts,
                    }
                }
                other => anyhow::bail!("unsupported store kind `{other}` (use local, git, sftp, or scp)"),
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
                println!("{}", serde_json::to_string_pretty(&reg.stores[&clean_name])?);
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
                println!("backend: {}", berth::session_hub::format_store_backend(&s.backend));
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
            let (items, quota) = berth::vault_sync::berth_vault_list(
                &paths,
                agent.as_deref(),
                query.as_deref(),
            )?;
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
            let updated = berth::vault_sync::berth_vault_patch(
                &paths,
                &vault_id,
                None,
                None,
                Some(!unpin),
            )?;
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
    let sb = berth::sandbox::probe_sandbox_backend();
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
                "sandbox": sb,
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
        "  sandbox       {} (available={}, kernel_egress_blocked={})",
        sb.backend, sb.available, sb.kernel_egress_blocked
    );
    println!("  sessions      {} local/cage sessions discovered", discovery.rows.len());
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
    if lease_released
        && let Ok(mut guard) = daemon_arc.lock()
    {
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
    isolation_override: Option<&str>,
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
        isolation_override,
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

#[allow(clippy::too_many_arguments)]
fn cmd_berth_launch_inner(
    paths: &berth::berth::BerthPaths,
    agent: &str,
    key_override: Option<&str>,
    account: Option<&str>,
    zone_override: Option<&str>,
    isolation_override: Option<&str>,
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
    if let Some(zone) = zone_override {
        config.zone_preference = zone.trim().to_string();
        config.validate()?;
    }
    let canonical_agent = berth::berth::validate_agent_name(agent)?;
    // Resolve effective isolation mode ONCE BEFORE auth/leasing (fails closed locally with
    // zero network calls for unsupported modes, uninitialized optional VM, or native Windows).
    let cli_iso = isolation_override
        .map(berth::berth::IsolationMode::parse)
        .transpose()?;
    let isolation_mode = berth::berth::resolve_effective_isolation(
        Some(config.isolation_mode),
        cli_iso,
        &paths.state_dir,
        true,
    )?;
    let resolved_auth =
        berth::berth::resolve_auth_for_agent(paths, &mut config, canonical_agent, key_override)?;

    let uses_isolated_cage_home = matches!(
        isolation_mode,
        berth::berth::IsolationMode::Sandbox
            | berth::berth::IsolationMode::Seatbelt
            | berth::berth::IsolationMode::Vm
            | berth::berth::IsolationMode::Strict
    );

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
    let base_tool_policy = berth::tool_policy::resolve_session_tool_policy(
        &berth::tool_policy::PolicyResolveInput {
            session_id: session_id.unwrap_or("pending").to_string(),
            account_key: "pending".to_string(),
            config_dir: &config_dir,
            state_dir: &paths.state_dir,
            real_home: &real_home,
            workspace_root: &workspace_dir,
            cli_no_tools: tool_opts.no_tools,
            cli_mode_override: cli_tools_mode,
            cli_allow_mh: &tool_opts.allow_mh,
        },
    )?;
    if allow_localhost && base_tool_policy.is_fleet_dev_active() {
        anyhow::bail!(
            "--allow-localhost cannot be combined with Fleet Dev tool broker; Tool Broker uses its own exact session port/socket (use --no-tools or --tools-mode strict-read-only if --allow-localhost is required)"
        );
    }

    let guest_cwd = if isolation_mode == berth::berth::IsolationMode::Vm {
        if workspace_dir.to_str().is_none() {
            anyhow::bail!("non-UTF-8 workspace path is refused before leasing in Micro-VM mode");
        }
        PathBuf::from("/workspace")
    } else {
        workspace_dir.clone()
    };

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
        berth::sandbox::AccountCageHome,
        berth::rebind_continue::DetectedCageSession,
        Option<i64>,
    )> = None;
    let max_rebinds = if auto_rebind { 5usize } else { 0usize };

    for attempt in 0..=max_rebinds {
        let req = berth::berth::LeaseRequest {
            agent: canonical_agent.to_string(),
            work_session_id: current_session_id.clone(),
            account_preference: next_accounts.clone(),
            zone_preference: config.zone_preference.clone(),
            isolation_mode: isolation_mode.wire_lease_mode(),
            cohort_hint: next_cohort_hint.clone(),
            rebind_ref: next_rebind_ref.clone(),
            ags_version: berth::berth::AGS_VERSION_HEADER_VALUE.to_string(),
        };
        let lease =
            berth::berth::acquire_lease_with_token(&config, &resolved_auth.bearer_token, &req)?;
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

        let selected = berth::berth::select_best_ingress(&lease.zone.ingress_candidates)?;
        let rebind_dir = tempfile::Builder::new()
            .prefix("ags-berth-rebind-")
            .tempdir()?;
        let rebind_file = rebind_dir.path().join("rebind.json");

        let (exec_os, exec_os_version, exec_arch) =
            detect_exec_os_identity(isolation_mode, &paths.state_dir);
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
            cage_strict: lease.cage.strict_mode
                || matches!(
                    isolation_mode,
                    berth::berth::IsolationMode::Strict | berth::berth::IsolationMode::Vm
                ),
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

        let launch_env = berth::berth::build_cli_launch_env(
            canonical_agent,
            &shim.listen_url(),
            shim.shim_token(),
            &lease.cage,
            isolation_mode,
        );
        let launch_env = match launch_env {
            Ok(env) => env,
            Err(err) => {
                shim.shutdown();
                lease_guard.release_now();
                return Err(err.into());
            }
        };

        // Best-effort env-apply overlay synced to the authoritative Cage TZ & country.
        let overlay_paths = berth::environment_launch::OverlayPaths::from_env();
        let launch_host = berth::environment_launch::LaunchHost::from_process();
        let overlay_provider = match canonical_agent {
            "agy" => "gemini",
            other => other,
        };
        let overlay_plan = berth::environment_launch::plan_for_provider(
            &overlay_paths,
            None,
            overlay_provider,
            &launch_host,
        )
        .ok();
        if let Some(plan) = &overlay_plan {
            let _ = berth::environment_launch::sync_overlay_region(
                &plan.overlay_root,
                &lease.cage.timezone,
                Some(&lease.cage.country_code),
            );
            if canonical_agent == "codex"
                && let Some(snippet) = &launch_env.codex_shell_env_policy_toml
            {
                let _ = berth::berth::write_codex_overlay_config_toml(
                    &plan.overlay_root.join("home"),
                    snippet,
                );
            }
        }

        let account_home = berth::sandbox::prepare_account_cage_home(
            &paths.state_dir,
            lease.account_id,
            &lease.cage,
        )?;

        // If launching via `bh resume` / `bh restore --launch`, hydrate the target session into
        // THIS exact owned lease's isolated cage home before launching the CLI!
        let mut used_pre_materialize = false;
        if let Some(pending) = pre_materialize.take() {
            used_pre_materialize = true;
            let prepared = match berth::session_hub::materialize_session_into_cage(
                paths,
                &pending.row,
                pending.target_agent,
                &guest_cwd,
                &account_home,
                &real_home,
                &pending.decryption,
            ) {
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
                eprintln!(
                    "[berth] resuming {} -> {} ({}) inside isolated cage `{}`",
                    pending.row.provider,
                    pending.target_agent,
                    prepared.target_session_id,
                    account_home.account_key
                );
            }
        }
        let sandbox_probe = berth::sandbox::probe_sandbox_backend();
        let daemon_socket = berth::daemon::daemon_socket_path(&paths.state_dir);

        if dry_run {
            let mut redacted_env = launch_env.set_env.clone();
            for secret_key in [
                "OPENAI_API_KEY",
                "ANTHROPIC_AUTH_TOKEN",
                "AGY_LLM_GATEWAY_API_KEY",
                "GEMINI_API_KEY",
                "XAI_API_KEY",
                "GROK_API_KEY",
                "BERTH_STATUS_TOKEN",
            ] {
                if redacted_env.contains_key(secret_key) {
                    redacted_env.insert(secret_key.to_string(), "<ephemeral-shim-token>".into());
                }
            }
            let summary = serde_json::json!({
                "dry_run": true,
                "agent": canonical_agent,
                "auth": {
                    "source": resolved_auth.source,
                    "platform": resolved_auth.platform,
                    "key_name": resolved_auth.key_name,
                    "key_id": resolved_auth.key_id,
                    "group_name": resolved_auth.group_name,
                    "token_fingerprint": resolved_auth.token_fingerprint(),
                },
                "lease_id": lease.lease_id,
                "work_session_id": lease.work_session_id,
                "account_id": account_id,
                "selected_ingress": selected,
                "shim_url": shim.listen_url(),
                "proxy_addr": shim.proxy_addr().to_string(),
                "cage": lease.cage,
                "account_home": account_home.home_dir,
                "cage_home": account_home.home_dir,
                "real_home": real_home,
                "workspace_dir": workspace_dir,
                "workspace_root": workspace_dir,
                "guest_cwd": guest_cwd,
                "isolation_mode": isolation_mode.to_string(),
                "allow_localhost": allow_localhost,
                "auto_host_sessions": !no_host_sessions
                    && berth::session_hub::auto_import_host_sessions_enabled(),
                "daemon_socket": daemon_socket,
                "sandbox": sandbox_probe,
                "isolation": launch_env.isolation,
                "win_bridge": berth::win_bridge::is_live_wsl2_interop_available()
                    && isolation_mode != berth::berth::IsolationMode::Vm,
                "tool_broker": {
                    "active": base_tool_policy.is_active(),
                    "mode": base_tool_policy.mode,
                    "cp_workspace_allowed": base_tool_policy.cp_workspace_allowed,
                    "auto_discover": base_tool_policy.meshharbor_auto.is_some(),
                    "effective_tool_ops": base_tool_policy
                        .effective_tool_ops
                        .iter()
                        .map(|o| o.as_str())
                        .collect::<Vec<_>>(),
                    "allowed_ops": base_tool_policy
                        .effective_tool_ops
                        .iter()
                        .map(|o| o.as_str())
                        .collect::<Vec<_>>(),
                    "denied_ops": base_tool_policy
                        .global_denied_ops
                        .iter()
                        .map(|o| o.as_str())
                        .collect::<Vec<_>>(),
                    "allowed_peers": base_tool_policy
                        .meshharbor_auto
                        .as_ref()
                        .map(|a| a.allowed_peers.clone())
                        .unwrap_or_default(),
                    "cli_allow_peers": base_tool_policy
                        .meshharbor_auto
                        .as_ref()
                        .map(|a| a.cli_allow_peers.clone())
                        .unwrap_or_default(),
                    "denied_peers": base_tool_policy.global_denied_peers.clone(),
                    "active_peers": base_tool_policy.active_peers.keys().cloned().collect::<Vec<_>>(),
                    "static_peer_ops": base_tool_policy
                        .active_peers
                        .iter()
                        .map(|(k, p)| {
                            (
                                k.clone(),
                                p.operations.iter().map(|o| o.as_str()).collect::<Vec<_>>(),
                            )
                        })
                        .collect::<std::collections::BTreeMap<_, _>>(),
                },
                "set_env": redacted_env,
                "unset_env": launch_env.unset_env,
                "codex_shell_env_policy_toml": launch_env.codex_shell_env_policy_toml,
                "overlay_root": overlay_plan.as_ref().map(|p| &p.overlay_root),
                "agent_args": current_args,
            });
            shim.shutdown();
            lease_guard.release_now();
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("berth v2 dry-run ({canonical_agent})");
                println!(
                    "  auth            {} (platform={}, key={}, {})",
                    resolved_auth.source,
                    resolved_auth.platform,
                    resolved_auth.key_name.as_deref().unwrap_or("-"),
                    resolved_auth.token_fingerprint()
                );
                println!("  lease_id        {}", lease.lease_id);
                println!(
                    "  ingress         {} ({})",
                    selected.candidate.node_id, selected.candidate.url
                );
                println!(
                    "  cage            {} / {} / {}",
                    lease.cage.timezone, lease.cage.country_code, lease.cage.locale
                );
                println!(
                    "  isolation_mode  {} (backend={}, kernel_egress_blocked={}, allow_localhost={})",
                    isolation_mode,
                    sandbox_probe.backend,
                    sandbox_probe.kernel_egress_blocked,
                    allow_localhost
                );
                println!("  real_home       {}", real_home.display());
                println!("  workspace_dir   {}", workspace_dir.display());
                println!("  cage_home       {}", account_home.home_dir.display());
                println!("  daemon_socket   {}", daemon_socket.display());
                if berth::win_bridge::is_live_wsl2_interop_available()
                    && isolation_mode != berth::berth::IsolationMode::Vm
                {
                    println!("  win_bridge      enabled (WSL2 AppContainer zero-net; guest command: winexec)");
                }
                if base_tool_policy.is_active() {
                    let peers: Vec<&str> = base_tool_policy
                        .active_peers
                        .keys()
                        .map(String::as_str)
                        .collect();
                    let auto_summary = match &base_tool_policy.meshharbor_auto {
                        Some(auto) => {
                            let peer_scope = if auto.allowed_peers.is_empty() {
                                "*".to_string()
                            } else {
                                auto.allowed_peers.join(",")
                            };
                            let cli_scope = if auto.cli_allow_peers.is_empty() {
                                String::new()
                            } else {
                                format!(", cli_allow=[{}]", auto.cli_allow_peers.join(","))
                            };
                            format!(
                                "auto_discover=on(peers={peer_scope}{cli_scope}, ops=[{}])",
                                auto.operations
                                    .iter()
                                    .map(|o| o.as_str())
                                    .collect::<Vec<_>>()
                                    .join(",")
                            )
                        }
                        None => "auto_discover=off".to_string(),
                    };
                    println!(
                        "  tool_broker     enabled (mode={}, cp_workspace_allowed={}, {}, pins=[{}])",
                        base_tool_policy.mode,
                        base_tool_policy.cp_workspace_allowed,
                        auto_summary,
                        peers.join(", ")
                    );
                } else {
                    println!("  tool_broker     off (mode={})", base_tool_policy.mode);
                }
                println!("  shim_url        {}", shim.listen_url());
                println!("  proxy_addr      {}", shim.proxy_addr());
            }
            return Ok(ExitCode::SUCCESS);
        }

        let stock_bin = if isolation_mode == berth::berth::IsolationMode::Vm {
            // Inside the Apple Silicon ARM64 Linux Micro-VM, the stock CLI binary is resolved
            // from the guest Linux PATH (not the macOS host).
            PathBuf::from(canonical_agent)
        } else {
            match berth::berth::resolve_stock_cli_binary(canonical_agent) {
                Ok(bin) => bin,
                Err(err) => {
                    shim.shutdown();
                    lease_guard.release_now();
                    return Err(err.into());
                }
            }
        };

        // Automatic Sanitized Workspace Host-Session Sync (v7.3.0):
        // Incrementally sync recent host sessions for this workspace into the isolated cage
        // BEFORE H1 explicit `--resume` resolution (preventing duplicate copies) AND strictly
        // BEFORE `launch_started_at` (so `rebind_continue` never confuses untouched imported
        // history with live turns created during this launch).
        if attempt == 0
            && uses_isolated_cage_home
            && !dry_run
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

        // H1 Auto-Sanitized Host Session Resume: when launching directly with an explicit
        // resume session ID that is absent from this isolated cage, first reuse any already-synced
        // cage copy from the sync ledger, otherwise find a unique matching host session,
        // materialize a freshly sanitized copy into this cage (never writing to the host
        // original), and rewrite ONLY the session ID token in `current_args`.
        if attempt == 0 && !used_pre_materialize && uses_isolated_cage_home {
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

        // Sync Antigravity & Grok status-line sandbox configurations before launching.
        if uses_isolated_cage_home && isolation_mode != berth::berth::IsolationMode::Vm {
            if canonical_agent == "agy" {
                berth::sandbox::write_agy_sandbox_config(
                    &account_home,
                    &real_home,
                    &workspace_dir,
                )?;
            } else if canonical_agent == "grok" {
                berth::sandbox::write_grok_sandbox_config(&account_home, &real_home)?;
            }
        }

        // If we are entering a new Cage after a 409 cross-cohort rebind, cleanly migrate
        // ONLY pure session transcript (+ single-thread goal state) into the new Cage
        // and compute the state-aware continuation argv (never leaking old identity files).
        if let Some((old_home, detected, expected_target_account)) = pending_handoff.take() {
            if matches!(
                detected.state,
                berth::rebind_continue::SessionInterruptState::HumanBlockedOrPaused { .. }
            ) && detected.session_id.is_none()
            {
                let decision =
                    berth::rebind_continue::decide_continuation(canonical_agent, &detected);
                eprintln!("[berth] rebind halted safely (no migration/relaunch): {}", decision.reason);
                shim.shutdown();
                lease_guard.release_now();
                return Ok(ExitCode::from(75));
            }
            if let (Some(expected_acct), Some(bound_acct)) = (expected_target_account, lease.account_id) {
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
            let migrated_sid = if uses_isolated_cage_home {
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
            } else {
                detected.session_id.clone()
            };
            let decision =
                berth::rebind_continue::decide_continuation(canonical_agent, &detected);
            eprintln!("[berth] rebind continuation: {}", decision.reason);
            current_args = berth::rebind_continue::build_rebind_argv(
                canonical_agent,
                &initial_agent_args,
                migrated_sid.as_deref(),
                &decision,
            );
        }

        let inspect_home_for_attempt = if uses_isolated_cage_home {
            account_home.home_dir.clone()
        } else {
            real_home.clone()
        };
        let launch_started_at = std::time::SystemTime::now();
        // Acquire active launch guard BEFORE snapshotting pre-existing Grok sessions so NO
        // uncovered window exists between snapshot and guard acquisition! For Grok, registration
        // failure MUST fail closed before launching so no unregistered Grok process can race a
        // healthy sibling's rebind detection!
        let active_launch_guard = if uses_isolated_cage_home {
            match berth::rebind_continue::CageActiveLaunchGuard::acquire(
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
            }
        } else {
            None
        };
        let pre_launch_codex_paused = if canonical_agent == "codex" {
            berth::rebind_continue::snapshot_codex_paused_goals(
                &inspect_home_for_attempt.join(".codex"),
            )
        } else {
            berth::rebind_continue::PreLaunchCodexGoals::known_empty()
        };
        let (pre_launch_grok_sessions, pre_launch_grok_indeterminate) =
            if canonical_agent == "grok" {
                berth::rebind_continue::snapshot_grok_session_ids_checked(&inspect_home_for_attempt)
            } else {
                (std::collections::BTreeSet::new(), false)
            };
        let (grok_explicit_resume_id, grok_expected_prompt) = if canonical_agent == "grok" {
            berth::rebind_continue::extract_grok_launch_evidence_from_args(&current_args)
        } else {
            (None, None)
        };

        if !json_mode && std::io::stderr().is_terminal() {
            if isolation_mode == berth::berth::IsolationMode::Vm {
                eprintln!(
                    "[berth-vm] ARM64 Linux Micro-VM active | /workspace -> {} (cwd: {})",
                    workspace_dir.display(),
                    guest_cwd.display()
                );
            } else if std::io::stdin().is_terminal() {
                eprintln!(
                    "[berth] {} isolation active | cwd: {} | cage: {}",
                    isolation_mode,
                    workspace_dir.display(),
                    account_home.home_dir.display()
                );
            }
        }

        // Every platform MUST execute inside a kernel/hypervisor-enforced network-isolated
        // boundary (macOS native Seatbelt or optional Micro-VM; Linux/WSL2 bwrap).
        // Zero unisolated host launch path exists.
        if !uses_isolated_cage_home {
            shim.shutdown();
            lease_guard.release_now();
            return Err(anyhow::anyhow!(
                "isolation mode `{}` is not permitted; kernel/VM sandbox isolation is mandatory",
                isolation_mode
            ));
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
        let daemon_session =
            daemon_handle.map(|h| std::sync::Arc::new(std::sync::Mutex::new(h)));

        let spec = berth::sandbox::SandboxLaunchSpec {
            agent: canonical_agent.to_string(),
            workspace_dir: workspace_dir.clone(),
            workspace_root: workspace_dir.clone(),
            guest_cwd: guest_cwd.clone(),
            real_home: real_home.clone(),
            state_dir: paths.state_dir.clone(),
            config_dir: Some(config_dir.clone()),
            account_home: account_home.clone(),
            cage: lease.cage.clone(),
            stock_bin,
            agent_args: current_args.clone(),
            launch_env,
            overlay_unset_env: overlay_plan
                .as_ref()
                .map(|p| p.unset_env.clone())
                .unwrap_or_default(),
            overlay_set_env: overlay_plan
                .as_ref()
                .map(|p| p.set_env.iter().cloned().collect())
                .unwrap_or_default(),
            overlay_fs_etc: overlay_plan
                .as_ref()
                .map(|p| p.overlay_root.join("fs").join("etc")),
            auto_rebind,
            use_vm: isolation_mode == berth::berth::IsolationMode::Vm,
            mount_session: None,
            ext_staging_dir: None,
            ext_dirs: Vec::new(),
            account_id: account_id.clone(),
            allow_localhost,
            daemon_session: daemon_session.clone(),
            tool_policy: if base_tool_policy.is_active() {
                let mut per_attempt_policy = base_tool_policy.clone();
                per_attempt_policy.session_id = lease.work_session_id.clone();
                per_attempt_policy.account_key = account_home.account_key.clone();
                Some(per_attempt_policy)
            } else {
                None
            },
        };
        let mut lease_renewer = match LeaseRenewalHandle::start(
            config.clone(),
            resolved_auth.bearer_token.clone(),
            lease.lease_id.clone(),
            lease.expires_at.clone(),
            shim.lease_token_updater(),
        ) {
            Ok(h) => h,
            Err(err) => {
                drop(spec);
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
        let status = berth::sandbox::launch_in_sandbox(&spec, &mut shim)
            .map_err(|e| std::io::Error::other(e.to_string()));
        drop(spec);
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
                let rebind_visible_ws = guest_cwd.as_path();
                let grok_evidence = berth::rebind_continue::GrokLaunchEvidence {
                    explicit_resume_id: grok_explicit_resume_id,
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
                pending_handoff = Some((account_home, detected, signal.recommended_account_id));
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

        let exit_status = status?;
        return Ok(exit_status
            .code()
            .and_then(|c| u8::try_from(c).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from));
    }

    Ok(ExitCode::from(75))
}

fn detect_exec_os_identity(
    isolation_mode: berth::berth::IsolationMode,
    state_dir: &Path,
) -> (String, String, String) {
    if isolation_mode == berth::berth::IsolationMode::Vm {
        let meta = berth::macos_vm::read_vm_guest_meta(state_dir);
        return (meta.os, meta.os_version, meta.arch);
    }
    let arch = match std::env::consts::ARCH {
        "aarch64" | "arm64" => "arm64".to_string(),
        _ => "x64".to_string(),
    };
    match std::env::consts::OS {
        "macos" => {
            let ver = std::process::Command::new("/usr/bin/sw_vers")
                .arg("-productVersion")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "15.3.1".to_string());
            ("MacOS".to_string(), ver, arch)
        }
        "windows" => ("Windows".to_string(), "11".to_string(), arch),
        _ => {
            let distro = std::fs::read_to_string("/etc/os-release")
                .ok()
                .and_then(|raw| {
                    let mut name = None;
                    let mut ver_id = None;
                    for line in raw.lines() {
                        if let Some(v) = line.strip_prefix("NAME=") {
                            name = Some(v.trim_matches('"').trim().to_string());
                        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
                            ver_id = Some(v.trim_matches('"').trim().to_string());
                        }
                    }
                    match (name, ver_id) {
                        (Some(n), Some(v)) if !n.is_empty() && !v.is_empty() => {
                            let short = n.split_whitespace().next().unwrap_or(&n);
                            Some(format!("{short} {v}"))
                        }
                        (Some(n), _) if !n.is_empty() => Some(n),
                        _ => None,
                    }
                })
                .unwrap_or_else(|| "Ubuntu 24.04".to_string());
            ("Linux".to_string(), distro, arch)
        }
    }
}

fn cmd_sandbox(command: SandboxCommand, json_mode: bool) -> anyhow::Result<ExitCode> {
    let paths = berth::berth::BerthPaths::from_env();
    match command {
        SandboxCommand::Check => {
            let probe = berth::sandbox::probe_sandbox_backend();
            let vm_status = berth::macos_vm::probe_macos_vm(&paths.state_dir);
            if json_mode {
                let mut val = serde_json::to_value(&probe)?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("macos_vm".into(), serde_json::to_value(&vm_status)?);
                }
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!("berth sandbox check");
                println!("  os                     {}", probe.os);
                println!("  wsl                    {}", probe.is_wsl);
                println!("  backend                {}", probe.backend);
                println!("  available              {}", probe.available);
                println!("  kernel_egress_blocked  {}", probe.kernel_egress_blocked);
                println!(
                    "  localtime_override     {}",
                    probe.localtime_mount_override
                );
                for note in &probe.notes {
                    println!("  note                   {note}");
                }
                if vm_status.supported {
                    println!("  macos_vm_supported     {}", vm_status.supported);
                    println!("  macos_vm_initialized   {}", vm_status.initialized);
                    println!("  macos_vm_dir           {}", vm_status.vm_dir.display());
                    for note in &vm_status.notes {
                        println!("  macos_vm_note          {note}");
                    }
                }
            }
            Ok(if probe.available || vm_status.initialized {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        SandboxCommand::InitVm { force, skip_agents } => {
            let status = berth::macos_vm::init_macos_vm(&paths.state_dir, force, !skip_agents)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!("Apple Silicon ARM64 Linux Micro-VM ready at {}", status.vm_dir.display());
                println!("Optional Micro-VM ready: run with `--isolation vm` (macOS defaults to native `seatbelt`).");
            }
            Ok(ExitCode::SUCCESS)
        }
        SandboxCommand::InitWindows => {
            berth::sandbox::run_windows_appcontainer_init()?;
            if json_mode {
                println!("{{\"initialized\":true,\"profile\":\"Berth.Cage.Sandbox\"}}");
            } else {
                println!(
                    "Windows AppContainer `{}` initialized with loopback bridge.",
                    berth::sandbox::WINDOWS_APPCONTAINER_NAME
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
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
                "  … and {} more; `ags convert list --json` reports every one.",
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
                "ags convert providers".cyan(),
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
        console.print("[dim]Tip:[/] run [bold]ags convert info <session-id>[/] for full metadata.");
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
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".as_slice()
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
            isolation_mode: berth::berth::IsolationMode::Auto,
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
}
