//! End-to-end integration tests for `berth` (`bh`) CLI subcommands and
//! `plugins/ags/scripts/ags` Berth integration & `codext` retirement.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use tempfile::TempDir;

fn ags_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_berth"))
}

fn ags_script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins/ags/scripts/ags")
}

#[test]
fn cli_berth_init_status_clear_redacts_key_and_enforces_https() {
    let dir = TempDir::new().unwrap();
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");

    // 1. Refuses plain http:// without --allow-insecure-http-for-tests.
    let bad = Command::new(ags_bin())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "berth",
            "init",
            "--url",
            "http://127.0.0.1:8080",
            "--key",
            "sk-berth-super-secret",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "http:// must be rejected by default");

    // 1b. Removed `--isolation` flag and `sandbox` subcommand are rejected at parse time.
    for rejected in [
        &["berth", "init", "--url", "https://berth.example.com", "--key", "sk-x", "--isolation", "vm-v2"][..],
        &["berth", "init", "--url", "https://berth.example.com", "--key", "sk-x", "--isolation", "sandbox"][..],
        &["sandbox", "check"][..],
        &["claude", "--isolation", "vm-v2"][..],
    ] {
        let out = Command::new(ags_bin())
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_STATE_HOME", &xdg_state)
            .args(rejected)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "legacy invocation `{rejected:?}` must be rejected with exit 2"
        );
    }

    // 2. Succeeds with https:// and saves 0600 file.
    let ok = Command::new(ags_bin())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "--json",
            "berth",
            "init",
            "--url",
            "https://berth.example.com",
            "--key",
            "sk-berth-super-secret",
            "--mgmt-entry",
            "203.0.113.10:18443",
            "--zone",
            "cn_mainland",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(!init_stdout.contains("sk-berth-super-secret"));

    let cfg_path = xdg_config.join("berth/berth.json");
    assert!(cfg_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 3. `berth status --json` redacts API key and reports unified Micro-VM backend status.
    let status = Command::new(ags_bin())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["berth", "status", "--json"])
        .output()
        .unwrap();
    assert!(status.status.success());
    let status_stdout = String::from_utf8_lossy(&status.stdout);
    assert!(!status_stdout.contains("sk-berth-super-secret"));
    let parsed: serde_json::Value = serde_json::from_str(&status_stdout).unwrap();
    assert_eq!(parsed["configured"], true);
    assert_eq!(parsed["config"]["zone_preference"], "cn_mainland");
    assert!(parsed["vm_backend"]["backend_name"].is_string());
    assert!(parsed["image_store"].is_string());

    // 4. `berth clear` removes config.
    let clear = Command::new(ags_bin())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["berth", "clear", "--json"])
        .output()
        .unwrap();
    assert!(clear.status.success());
    assert!(!cfg_path.exists());
}

#[test]
fn cli_berth_shim_reads_token_from_stdin_and_writes_0600_ready_file() {
    let dir = TempDir::new().unwrap();
    let ready_file = dir.path().join("shim-ready.json");

    let mut child = Command::new(ags_bin())
        .args([
            "berth",
            "shim",
            "--ingress-url",
            "http://127.0.0.1:9",
            "--lease-id",
            "lease_stdin_test",
            "--work-session-id",
            "ws_stdin",
            "--cage-tz",
            "Europe/London",
            "--cage-country",
            "GB",
            "--ready-file",
            ready_file.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"bst_stdin_secret_never_in_argv\n").unwrap();
    }

    // Wait up to 3s for ready_file to appear.
    let mut ready_raw = None;
    for _ in 0..60 {
        if ready_file.is_file() {
            ready_raw = Some(fs::read_to_string(&ready_file).unwrap());
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let ready_raw = ready_raw.expect("ready_file was not created by berth shim");
    assert!(!ready_raw.contains("bst_stdin_secret_never_in_argv"));
    let ready: serde_json::Value = serde_json::from_str(&ready_raw).unwrap();
    let listen_url = ready["listen_url"].as_str().unwrap();
    let shim_token = ready["shim_token"].as_str().unwrap();

    // Verify authenticated /healthz works on the running CLI shim process.
    let addr: SocketAddr = listen_url.strip_prefix("http://").unwrap().parse().unwrap();
    let mut s = TcpStream::connect(addr).unwrap();
    let req = format!(
        "GET /healthz HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {shim_token}\r\n\r\n"
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 "), "got: {resp}");
    assert!(resp.contains("lease_stdin_test"));
    assert!(!resp.contains("bst_stdin_secret_never_in_argv"));

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn bash_wrapper_retires_codext_forwards_berth_and_honors_berth_cage_tz_without_ipwhois() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    let overlay_dir = dir.path().join("overlay");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&overlay_dir).unwrap();

    for name in ["codext", "codex", "claude", "agy", "grok"] {
        let p = bin_dir.join(name);
        fs::write(&p, format!("#!/bin/sh\necho {name}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    let fake_curl = bin_dir.join("curl");
    fs::write(&fake_curl, "#!/bin/sh\necho CURL_CALLED >&2\nexit 99\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_curl, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fs::write(
        overlay_dir.join("profile.json"),
        r#"{"clock":{"timezone":"UTC","offset_seconds":0},"locale":{"lang":"C","lc_all":"C","lc_time":"C"}}"#,
    )
    .unwrap();

    let berth_fwd = Command::new("bash")
        .arg(ags_script())
        .args(["berth", "status", "--json"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", dir.path().join("cfg"))
        .env("XDG_STATE_HOME", &state)
        .env("AGS_CONVERTER_BINARY", ags_bin())
        .output()
        .unwrap();
    assert!(
        berth_fwd.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&berth_fwd.stderr)
    );
    let fwd_json: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&berth_fwd.stdout)).unwrap();
    assert_eq!(fwd_json["configured"], false);

    let script_text = fs::read_to_string(ags_script()).unwrap();
    let split_marker = "# Forward `ags [global flags] berth";
    let defs_only = script_text
        .split(split_marker)
        .next()
        .expect("berth forward marker missing from plugins/ags/scripts/ags");
    let funcs_file = dir.path().join("ags-funcs.sh");
    fs::write(&funcs_file, defs_only).unwrap();

    let codext_only_dir = dir.path().join("codext-only");
    fs::create_dir_all(&codext_only_dir).unwrap();
    fs::copy(bin_dir.join("codext"), codext_only_dir.join("codext")).unwrap();

    let bash_check = Command::new("bash")
        .arg("-c")
        .arg(
            r#"
set -euo pipefail
source "$1"
printf 'CODEX=%s\n' "$(resolve_agent_binary codex)"
printf 'CLAUDE=%s\n' "$(resolve_agent_binary claude)"
printf 'AGY=%s\n' "$(resolve_agent_binary agy)"
printf 'GROK=%s\n' "$(resolve_agent_binary grok)"

PATH="$2:/usr/bin:/bin" reconcile_codex_binary_name maintain
PATH="$2:/usr/bin:/bin" reconcile_codex_binary_name install
printf 'SYMLINK_CREATED=%s\n' "$([ -e "$2/codex" ] && echo yes || echo no)"

export AGENT_SESSION_DISABLE_GEO=0
export AGS_ENV_OVERLAY="$3"
export AGS_BERTH_CAGE_TZ="America/Chicago"
export AGS_BERTH_CAGE_COUNTRY="US"
export AGS_BERTH_CAGE_LOCALE="en_US.UTF-8"
align_runtime_timezone
printf 'TZ=%s\nLANG=%s\nLC_ALL=%s\nLC_TIME=%s\n' "${TZ:-}" "${LANG:-}" "${LC_ALL:-}" "${LC_TIME:-}"

help_all="$(usage all)"
printf 'HELP_HAS_BERTH=%s\n' "$(grep -Fq 'ags berth init' <<< "$help_all" && echo yes || echo no)"
printf 'HELP_HAS_CODEXT=%s\n' "$(grep -Fq 'codext' <<< "$help_all" && echo yes || echo no)"
"#,
        )
        .arg("ags-bash-unit")
        .arg(&funcs_file)
        .arg(&codext_only_dir)
        .arg(&overlay_dir)
        .env("HOME", &home)
        .env("AGENT_SESSION_STATE_DIR", &state)
        .env(
            "PATH",
            format!(
                "{}:{}",
                bin_dir.display(),
                std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into())
            ),
        )
        .output()
        .unwrap();

    assert!(
        bash_check.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&bash_check.stderr)
    );
    let out = String::from_utf8_lossy(&bash_check.stdout);
    assert!(out.contains(&format!("CODEX={}", bin_dir.join("codex").display())));
    assert!(out.contains(&format!("CLAUDE={}", bin_dir.join("claude").display())));
    assert!(out.contains(&format!("AGY={}", bin_dir.join("agy").display())));
    assert!(out.contains(&format!("GROK={}", bin_dir.join("grok").display())));
    assert!(out.contains("SYMLINK_CREATED=no"));
    assert!(out.contains("TZ=America/Chicago"));
    assert!(out.contains("LANG=en_US.UTF-8"));
    assert!(out.contains("LC_ALL=en_US.UTF-8"));
    assert!(out.contains("LC_TIME=en_US.UTF-8"));
    assert!(out.contains("HELP_HAS_BERTH=yes"));
    assert!(out.contains("HELP_HAS_CODEXT=no"));

    let profile: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(overlay_dir.join("profile.json")).unwrap())
            .unwrap();
    assert_eq!(profile["clock"]["timezone"], "America/Chicago");
    assert_eq!(profile["locale"]["lc_all"], "en_US.UTF-8");
}

#[test]
fn top_level_bh_symlink_init_status_lease_and_clear_work_without_berth_prefix() {
    let dir = TempDir::new().unwrap();
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    let bh_link = bin_dir.join("bh");
    #[cfg(unix)]
    std::os::unix::fs::symlink(ags_bin(), &bh_link).unwrap();
    #[cfg(not(unix))]
    let bh_link = ags_bin();

    let ingress = TcpListener::bind("127.0.0.1:0").unwrap();
    let ingress_addr = ingress.local_addr().unwrap();
    let ing_thread = thread::spawn(move || {
        let (mut s, _) = ingress.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = s.read(&mut buf);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });

    let central = TcpListener::bind("127.0.0.1:0").unwrap();
    let central_addr = central.local_addr().unwrap();
    let cen_thread = thread::spawn(move || {
        let (mut s, _) = central.accept().unwrap();
        let mut reader = BufReader::new(s.try_clone().unwrap());
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        let mut cl = 0usize;
        loop {
            let mut l = String::new();
            reader.read_line(&mut l).unwrap();
            if l.trim().is_empty() {
                break;
            }
            if let Some(v) = l.to_ascii_lowercase().strip_prefix("content-length:") {
                cl = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; cl];
        if cl > 0 {
            reader.read_exact(&mut body).unwrap();
        }
        let req_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(req_json["isolation_mode"], "vm");
        assert!(req_line.starts_with("POST /api/v1/ags/leases "));
        let payload = serde_json::json!({
            "lease_id": "lease_top_level",
            "lease_token": "bst_top_level_token",
            "work_session_id": "ws_top_level",
            "expires_at": "2026-12-01T00:00:00Z",
            "cage": {
                "cage_id": "cage_top_1",
                "gate_epoch": 1,
                "timezone": "America/Chicago",
                "country_code": "US",
                "locale": "en_US.UTF-8",
                "accept_language": "en-US,en;q=0.9",
                "strict_mode": true
            },
            "zone": {
                "zone_slug": "cn_mainland",
                "ingress_candidates": [{
                    "node_id": "1",
                    "name": "po0-gz",
                    "url": format!("http://{ingress_addr}"),
                    "probe_url": format!("http://{ingress_addr}/healthz"),
                    "weight": 100
                }]
            }
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        s.write_all(resp.as_bytes()).unwrap();
    });

    // 1. `bh init --url ... --key ...` (top-level!)
    let init = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "init",
            "--url",
            &format!("http://{central_addr}"),
            "--key",
            "sk-top-level-secret",
            "--zone",
            "cn_mainland",
            "--allow-insecure-http-for-tests",
        ])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "bh init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(xdg_config.join("berth/berth.json").is_file());

    // 2. `bh status --json` (top-level!)
    let st = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(st.status.success());
    let st_json: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_json["configured"], true);
    assert_eq!(st_json["config"]["zone_preference"], "cn_mainland");
    assert!(st_json["vm_backend"]["backend_name"].is_string());

    // 3. `bh codex --dry-run --json` on uninitialized image store fails closed without leasing!
    let dry_uninit = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("BERTH_VM_STORE_DIR", dir.path().join("empty-vm-store"))
        .args(["codex", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(!dry_uninit.status.success());
    assert!(
        String::from_utf8_lossy(&dry_uninit.stderr).contains("berth vm init"),
        "expected vm init guidance, got: {}",
        String::from_utf8_lossy(&dry_uninit.stderr)
    );

    // 4. `bh lease --agent codex --format json` (top-level!) sends wire `isolation_mode: "vm"`.
    let lease = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["lease", "--agent", "codex", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        lease.status.success(),
        "bh lease failed: {}",
        String::from_utf8_lossy(&lease.stderr)
    );
    let lease_json: serde_json::Value = serde_json::from_slice(&lease.stdout).unwrap();
    assert_eq!(lease_json["lease_id"], "lease_top_level");
    assert_eq!(lease_json["cage"]["timezone"], "America/Chicago");

    // 5. `bh clear` (top-level!)
    let clr = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["clear", "--json"])
        .output()
        .unwrap();
    assert!(clr.status.success());
    assert!(!xdg_config.join("berth/berth.json").exists());

    ing_thread.join().unwrap();
    cen_thread.join().unwrap();
}

#[test]
fn cli_bh_login_auto_selects_platform_api_key_for_codex_and_claude_and_logout() {
    let dir = TempDir::new().unwrap();
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    let bh_link = bin_dir.join("bh");
    #[cfg(unix)]
    std::os::unix::fs::symlink(ags_bin(), &bh_link).unwrap();
    #[cfg(not(unix))]
    let bh_link = ags_bin();

    // Mock Ingress answering 4 lease probes.
    let ingress = TcpListener::bind("127.0.0.1:0").unwrap();
    let ingress_addr = ingress.local_addr().unwrap();
    let ing_thread = thread::spawn(move || {
        for _ in 0..4 {
            let (mut s, _) = ingress.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        }
    });

    let lease_auth_headers = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let lease_auth_clone = Arc::clone(&lease_auth_headers);
    let saw_logout = Arc::new(AtomicBool::new(false));
    let saw_logout_clone = Arc::clone(&saw_logout);

    let central = TcpListener::bind("127.0.0.1:0").unwrap();
    let central_addr = central.local_addr().unwrap();
    let cen_thread = thread::spawn(move || {
        // Expected requests:
        // 1. POST /api/v1/auth/login
        // 2. GET /api/v1/keys (post-login summary)
        // 3. GET /api/v1/keys (`bh key list`)
        // 4-5. GET /api/v1/keys + POST /api/v1/ags/leases (bh lease --agent codex)
        // 6-7. GET /api/v1/keys + POST /api/v1/ags/leases (bh lease --agent claude)
        // 8. POST /api/v1/ags/leases (bh lease --agent codex with pinned key)
        // 9. POST /api/v1/ags/leases (bh lease --agent codex with --key oneshot)
        // 10. POST /api/v1/auth/logout
        for _ in 0..10 {
            let (mut s, _) = central.accept().unwrap();
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut auth_header = String::new();
            let mut cl = 0usize;
            loop {
                let mut l = String::new();
                reader.read_line(&mut l).unwrap();
                if l.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = l.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        cl = v.trim().parse().unwrap_or(0);
                    } else if k.trim().eq_ignore_ascii_case("authorization") {
                        auth_header = v.trim().to_string();
                    }
                }
            }
            let mut body = vec![0u8; cl];
            if cl > 0 {
                reader.read_exact(&mut body).unwrap();
            }

            if req_line.starts_with("POST /api/v1/auth/login ") {
                let payload = serde_json::json!({
                    "code": 0,
                    "data": {
                        "access_token": "jwt_user_secret_token",
                        "refresh_token": "rt_user_secret_token",
                        "expires_in": 86400,
                        "token_type": "Bearer",
                        "user": { "id": 7, "email": "alice@example.com", "role": "user" }
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                s.write_all(resp.as_bytes()).unwrap();
            } else if req_line.starts_with("GET /api/v1/keys") {
                assert_eq!(auth_header, "Bearer jwt_user_secret_token");
                let payload = serde_json::json!({
                    "code": 0,
                    "data": {
                        "items": [
                            {
                                "id": 101,
                                "name": "my-openai-key",
                                "key": "sk-openai-user-secret",
                                "status": "active",
                                "group_id": 1,
                                "group": { "id": 1, "name": "OpenAI", "platform": "openai", "status": "active" }
                            },
                            {
                                "id": 102,
                                "name": "my-anthropic-key",
                                "key": "sk-anthropic-user-secret",
                                "status": "active",
                                "group_id": 2,
                                "group": { "id": 2, "name": "Anthropic", "platform": "anthropic", "status": "active" }
                            }
                        ],
                        "total": 2
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                s.write_all(resp.as_bytes()).unwrap();
            } else if req_line.starts_with("POST /api/v1/ags/leases ") {
                lease_auth_clone.lock().unwrap().push(auth_header);
                let payload = serde_json::json!({
                    "lease_id": "lease_login_e2e",
                    "lease_token": "bst_login_e2e",
                    "work_session_id": "ws_login_e2e",
                    "expires_at": "2026-12-01T00:00:00Z",
                    "cage": {
                        "cage_id": "cage_us_1",
                        "gate_epoch": 1,
                        "timezone": "America/Chicago",
                        "country_code": "US",
                        "locale": "en_US.UTF-8",
                        "accept_language": "en-US,en;q=0.9",
                        "strict_mode": true
                    },
                    "zone": {
                        "zone_slug": "overseas",
                        "ingress_candidates": [{
                            "node_id": "1",
                            "name": "hyonix-la",
                            "url": format!("http://{ingress_addr}"),
                            "probe_url": format!("http://{ingress_addr}/healthz"),
                            "weight": 100
                        }]
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                s.write_all(resp.as_bytes()).unwrap();
            } else if req_line.starts_with("POST /api/v1/auth/logout ") {
                let body_str = String::from_utf8_lossy(&body);
                assert!(body_str.contains("rt_user_secret_token"), "logout body: {body_str}");
                saw_logout_clone.store(true, Ordering::SeqCst);
                let payload = r#"{"code":0,"data":{"message":"Logged out successfully"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                s.write_all(resp.as_bytes()).unwrap();
            } else {
                panic!("unexpected central request: {req_line}");
            }
        }
    });

    // 1. `bh login --email alice@example.com --password-stdin`
    let mut login_child = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "login",
            "--json",
            "--url",
            &format!("http://{central_addr}"),
            "--email",
            "alice@example.com",
            "--password-stdin",
            "--allow-insecure-http-for-tests",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    login_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"super-secret-pass\n")
        .unwrap();
    let login_out = login_child.wait_with_output().unwrap();
    assert!(
        login_out.status.success(),
        "bh login failed: {}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    let login_stdout = String::from_utf8_lossy(&login_out.stdout);
    assert!(!login_stdout.contains("jwt_user_secret_token"));
    assert!(!login_stdout.contains("rt_user_secret_token"));
    assert!(!login_stdout.contains("sk-openai-user-secret"));
    assert!(!login_stdout.contains("sk-anthropic-user-secret"));
    let login_json: serde_json::Value = serde_json::from_str(&login_stdout).unwrap();
    assert_eq!(login_json["logged_in"], true);
    assert_eq!(login_json["user"]["email"], "alice@example.com");
    assert_eq!(login_json["remote_keys"].as_array().unwrap().len(), 2);

    // 2. `bh key list --json`
    let kl = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["key", "list", "--json"])
        .output()
        .unwrap();
    assert!(kl.status.success());
    let kl_stdout = String::from_utf8_lossy(&kl.stdout);
    assert!(!kl_stdout.contains("sk-openai-user-secret"));
    assert!(!kl_stdout.contains("sk-anthropic-user-secret"));

    // 3. `bh lease --agent codex --format json` -> auto-selects openai key!
    let codex_lease = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["lease", "--agent", "codex", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        codex_lease.status.success(),
        "codex lease stderr: {}",
        String::from_utf8_lossy(&codex_lease.stderr)
    );
    let codex_json: serde_json::Value = serde_json::from_slice(&codex_lease.stdout).unwrap();
    assert_eq!(codex_json["auth"]["source"], "auto-platform-key");
    assert_eq!(codex_json["auth"]["platform"], "openai");
    assert_eq!(codex_json["auth"]["key_name"], "my-openai-key");

    // 4. `bh lease --agent claude --format json` -> auto-selects anthropic key!
    let claude_lease = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["lease", "--agent", "claude", "--format", "json"])
        .output()
        .unwrap();
    assert!(claude_lease.status.success());
    let claude_json: serde_json::Value = serde_json::from_slice(&claude_lease.stdout).unwrap();
    assert_eq!(claude_json["auth"]["source"], "auto-platform-key");
    assert_eq!(claude_json["auth"]["platform"], "anthropic");
    assert_eq!(claude_json["auth"]["key_name"], "my-anthropic-key");

    // 5. `bh key set codex sk-pinned-override` -> overrides auto-selection!
    let pin = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["key", "set", "codex", "sk-pinned-override", "--json"])
        .output()
        .unwrap();
    assert!(pin.status.success());
    let pinned_lease = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["lease", "--agent", "codex", "--format", "json"])
        .output()
        .unwrap();
    assert!(pinned_lease.status.success());
    let pinned_json: serde_json::Value = serde_json::from_slice(&pinned_lease.stdout).unwrap();
    assert_eq!(pinned_json["auth"]["source"], "pinned-platform-key");

    // 6. One-shot `--key sk-oneshot-override` beats pinned override!
    let oneshot_lease = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "lease",
            "--agent",
            "codex",
            "--key",
            "sk-oneshot-override",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(oneshot_lease.status.success());
    let oneshot_json: serde_json::Value = serde_json::from_slice(&oneshot_lease.stdout).unwrap();
    assert_eq!(oneshot_json["auth"]["source"], "explicit-flag");

    // 7. `bh status --json` shows session email without leaking secrets.
    let status = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(status.status.success());
    let st_out = String::from_utf8_lossy(&status.stdout);
    assert!(!st_out.contains("jwt_user_secret_token"));
    assert!(!st_out.contains("sk-pinned-override"));
    let st_json: serde_json::Value = serde_json::from_str(&st_out).unwrap();
    assert_eq!(st_json["config"]["user_session"]["email"], "alice@example.com");

    // 8. `bh key unset codex` + `bh logout --json` revokes refresh token and clears config!
    let unset = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["key", "unset", "codex", "--json"])
        .output()
        .unwrap();
    assert!(unset.status.success());

    let logout = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["logout", "--json"])
        .output()
        .unwrap();
    assert!(logout.status.success());
    let logout_json: serde_json::Value = serde_json::from_slice(&logout.stdout).unwrap();
    assert_eq!(logout_json["logged_out"], true);
    assert_eq!(logout_json["revoked_remote"], true);
    assert_eq!(logout_json["config_removed"], true);
    assert!(!xdg_config.join("berth/berth.json").exists());

    ing_thread.join().unwrap();
    cen_thread.join().unwrap();
    assert!(saw_logout.load(Ordering::SeqCst));
    assert_eq!(
        *lease_auth_headers.lock().unwrap(),
        vec![
            "Bearer sk-openai-user-secret".to_string(),
            "Bearer sk-anthropic-user-secret".to_string(),
            "Bearer sk-pinned-override".to_string(),
            "Bearer sk-oneshot-override".to_string(),
        ]
    );
}

#[test]
fn cli_strict_double_dash_argument_passing_and_rejection() {
    let dir = TempDir::new().unwrap();
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");

    let bad_flag = Command::new(ags_bin())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["claude", "-p", "hello"])
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(2));
    let bad_stderr = String::from_utf8_lossy(&bad_flag.stderr);
    assert!(
        bad_stderr.contains("bh claude -- <AGENT_ARGS...>"),
        "expected `--` hint, got:\n{bad_stderr}"
    );

    let bad_pos = Command::new(ags_bin())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["codex", "exec", "hello"])
        .output()
        .unwrap();
    assert_eq!(bad_pos.status.code(), Some(2));
    let bad_pos_stderr = String::from_utf8_lossy(&bad_pos.stderr);
    assert!(
        bad_pos_stderr.contains("bh codex -- <AGENT_ARGS...>"),
        "expected `--` hint, got:\n{bad_pos_stderr}"
    );

    let bad_non_launch = Command::new(ags_bin())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["status", "--", "--unexpected"])
        .output()
        .unwrap();
    assert_eq!(bad_non_launch.status.code(), Some(2));
    let non_launch_stderr = String::from_utf8_lossy(&bad_non_launch.stderr);
    assert!(
        non_launch_stderr.contains("does not accept arguments after `--`"),
        "got:\n{non_launch_stderr}"
    );
}

#[test]
fn cli_rejects_removed_mount_sandbox_and_isolation_flags() {
    let dir = TempDir::new().unwrap();
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");

    let rejected_invocations: &[&[&str]] = &[
        &["mount"],
        &["mount", "ls"],
        &["mount", "add", "/tmp"],
        &["mounts"],
        &["sandbox"],
        &["sandbox", "check"],
        &["sandbox", "init-vm"],
        &["sandbox", "init-windows"],
        &["claude", "--mount", "/tmp"],
        &["claude", "--ro-mount", "/tmp"],
        &["claude", "--isolation", "vm-v2"],
        &["claude", "--isolation", "sandbox"],
        &["codex", "--mount", "/tmp"],
        &["codex", "--ro-mount", "/tmp"],
        &["codex", "--isolation", "auto"],
        &["agy", "--mount", "/tmp"],
        &["grok", "--ro-mount", "/tmp"],
        &["berth", "launch", "--agent", "claude", "--mount", "/tmp"],
        &["berth", "launch", "--agent", "codex", "--ro-mount", "/tmp"],
        &["berth", "launch", "--agent", "claude", "--isolation", "vm-v2"],
    ];

    for args in rejected_invocations {
        let out = Command::new(ags_bin())
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_STATE_HOME", &xdg_state)
            .args(*args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "removed CLI invocation `bh {:?}` must be rejected by CLI parser; stdout={}, stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn cli_daemon_status_and_stop_work_cleanly() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");

    let human = Command::new(ags_bin())
        .env("BERTH_STATE_DIR", &state_dir)
        .args(["daemon", "status"])
        .output()
        .unwrap();
    assert!(
        human.status.success(),
        "human daemon status failed: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("not running"), "got:\n{human_stdout}");

    let json_off = Command::new(ags_bin())
        .env("BERTH_STATE_DIR", &state_dir)
        .args(["--json", "daemon", "status"])
        .output()
        .unwrap();
    assert!(json_off.status.success());
    let parsed_off: serde_json::Value = serde_json::from_slice(&json_off.stdout).unwrap();
    assert_eq!(parsed_off["running"], false);
    assert_eq!(parsed_off["active_sessions"], serde_json::json!([]));
    assert!(parsed_off.get("macos_nfs_mounted").is_none());
    assert!(parsed_off.get("macos_nfs_port").is_none());
    assert_eq!(parsed_off["cleaned_orphans"], 0);
    assert_eq!(parsed_off["cleaned_leases"], 0);

    let stop_off = Command::new(ags_bin())
        .env("BERTH_STATE_DIR", &state_dir)
        .args(["--json", "daemon", "stop"])
        .output()
        .unwrap();
    assert!(stop_off.status.success());
    let parsed_stop_off: serde_json::Value = serde_json::from_slice(&stop_off.stdout).unwrap();
    assert_eq!(parsed_stop_off["running"], false);

    #[cfg(unix)]
    {
        let _client = berth::daemon::connect_or_spawn(&state_dir, &ags_bin())
            .expect("connect_or_spawn must start berth __daemon");

        let json_on = Command::new(ags_bin())
            .env("BERTH_STATE_DIR", &state_dir)
            .args(["--json", "daemon", "status"])
            .output()
            .unwrap();
        assert!(json_on.status.success());
        let parsed_on: serde_json::Value = serde_json::from_slice(&json_on.stdout).unwrap();
        assert_eq!(parsed_on["running"], true);
        assert!(parsed_on["pid"].as_u64().unwrap_or(0) > 0);
        assert_eq!(parsed_on["active_sessions"], serde_json::json!([]));
        assert_eq!(parsed_on["cleaned_orphans"], 0);
        assert_eq!(parsed_on["cleaned_leases"], 0);

        let human_on = Command::new(ags_bin())
            .env("BERTH_STATE_DIR", &state_dir)
            .args(["daemon", "status"])
            .output()
            .unwrap();
        assert!(human_on.status.success());
        let human_on_out = String::from_utf8_lossy(&human_on.stdout);
        assert!(human_on_out.contains("berth daemon: running"));
        assert!(human_on_out.contains("pid"));
        assert!(human_on_out.contains("uptime"));
        assert!(human_on_out.contains("active_sessions"));
        assert!(!human_on_out.contains("macos_nfs"));
        assert!(human_on_out.contains("cleaned_orphans"));
        assert!(human_on_out.contains("cleaned_leases"));

        let stop_on = Command::new(ags_bin())
            .env("BERTH_STATE_DIR", &state_dir)
            .args(["--json", "daemon", "stop"])
            .output()
            .unwrap();
        assert!(stop_on.status.success());
        let parsed_stop: serde_json::Value = serde_json::from_slice(&stop_on.stdout).unwrap();
        assert_eq!(parsed_stop["stopped"], true);

        let mut stopped_observed = false;
        for _ in 0..40 {
            let check = Command::new(ags_bin())
                .env("BERTH_STATE_DIR", &state_dir)
                .args(["--json", "daemon", "status"])
                .output()
                .unwrap();
            if check.status.success()
                && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&check.stdout)
                && v["running"] == false
            {
                stopped_observed = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(stopped_observed, "daemon did not shut down cleanly after `bh daemon stop`");
    }
}

#[test]
fn cli_pure_rust_session_ls_save_store_sync_and_resume_dry_run_e2e() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");
    let workspace = dir.path().join("project");
    let local_store_dir = dir.path().join("local-vault-mirror");
    fs::create_dir_all(&workspace).unwrap();

    let cage_claude_proj = xdg_state
        .join("berth/cages/acct_demo/home/.claude/projects/-tmp-project");
    fs::create_dir_all(&cage_claude_proj).unwrap();
    let session_id = "11111111-2222-3333-4444-555555555555";
    let jsonl_path = cage_claude_proj.join(format!("{session_id}.jsonl"));
    let secret_token = "sk-ant-api03-SECRETTOKEN1234567890ABCDEF1234567890";
    let session_body = format!(
        concat!(
            "{{\"type\":\"user\",\"uuid\":\"u1\",\"sessionId\":\"{sid}\",\"cwd\":\"{cwd}\",\"timestamp\":\"2026-11-26T10:00:00Z\",\"message\":{{\"role\":\"user\",\"content\":\"Debug token {tok}\"}}}}\n",
            "{{\"type\":\"assistant\",\"uuid\":\"a1\",\"parentUuid\":\"u1\",\"sessionId\":\"{sid}\",\"cwd\":\"{cwd}\",\"timestamp\":\"2026-11-26T10:00:05Z\",\"message\":{{\"role\":\"assistant\",\"content\":[{{\"type\":\"text\",\"text\":\"I will rotate that secret right away.\"}}]}}}}\n",
            "{{\"type\":\"system\",\"subtype\":\"away_summary\",\"content\":\"Rotate leaked key & harden cage\",\"timestamp\":\"2026-11-26T10:00:10Z\"}}\n"
        ),
        sid = session_id,
        cwd = workspace.to_string_lossy().replace('\\', "\\\\"),
        tok = secret_token
    );
    fs::write(&jsonl_path, &session_body).unwrap();

    let ls_out = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["ls", "-a", "--json"])
        .output()
        .unwrap();
    assert!(ls_out.status.success(), "bh ls failed: {}", String::from_utf8_lossy(&ls_out.stderr));
    let ls_json: serde_json::Value = serde_json::from_slice(&ls_out.stdout).unwrap();
    let sessions = ls_json["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1, "ls output: {ls_json}");
    assert_eq!(sessions[0]["session_id"], session_id);
    assert_eq!(sessions[0]["provider"], "claude-code");
    assert_eq!(sessions[0]["title"], "Rotate leaked key & harden cage");

    let add_store = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "store",
            "add",
            "backup",
            "local",
            local_store_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(add_store.status.success());

    let save_out = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["save", session_id, "--store", "backup", "--json"])
        .output()
        .unwrap();
    assert!(save_out.status.success());
    let save_stdout = String::from_utf8_lossy(&save_out.stdout);
    assert!(!save_stdout.contains(secret_token));
    let save_json: serde_json::Value = serde_json::from_str(&save_stdout).unwrap();
    let vault_id = save_json["saved"]["vault_id"].as_str().unwrap().to_string();
    assert!(save_json["saved"]["redacted"].as_bool().unwrap());
    assert!(save_json["saved"]["redacted_count"].as_i64().unwrap() >= 1);

    let enc_save = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "save",
            session_id,
            "--store",
            "backup",
            "--encrypt",
            "--passphrase",
            "test-pass",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(enc_save.status.success());
    let enc_json: serde_json::Value = serde_json::from_slice(&enc_save.stdout).unwrap();
    assert_eq!(enc_json["saved"]["encrypted"], true);

    let resume_dry = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "resume",
            &vault_id,
            "--to",
            "codex",
            "--workspace",
            workspace.to_str().unwrap(),
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(resume_dry.status.success());
    let resume_json: serde_json::Value = serde_json::from_slice(&resume_dry.stdout).unwrap();
    assert_eq!(resume_json["source_provider"], "claude-code");
    assert_eq!(resume_json["target_agent"], "codex");
    assert_eq!(resume_json["dry_run"], true);

    let del_out = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["delete", &vault_id, "--store", "backup", "--json"])
        .output()
        .unwrap();
    assert!(del_out.status.success());
}

#[cfg(unix)]
#[test]
fn cli_pinned_codex_goal_merge_helper_ignores_parent_dir_replacement() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let codex_dir = home.join(".codex");
    let victim_dir = dir.path().join("victim");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::create_dir_all(&victim_dir).unwrap();

    let seed = |p: &std::path::Path, tid: &str| {
        let conn = rusqlite::Connection::open(p).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE thread_goals (
                thread_id TEXT PRIMARY KEY NOT NULL,
                goal_id TEXT NOT NULL,
                objective TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('active','paused','blocked','usage_limited','budget_limited','complete')),
                token_budget INTEGER,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                time_used_seconds INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE thread_goal_continuation_deferrals (
                thread_id TEXT PRIMARY KEY NOT NULL REFERENCES thread_goals(thread_id) ON DELETE CASCADE
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO thread_goals VALUES (?1, 'g0', 'Seed', 'active', NULL, 0, 0, 1, 2)",
            [tid],
        )
        .unwrap();
    };
    seed(&codex_dir.join("goals_1.sqlite"), "thread-orig");
    seed(&victim_dir.join("goals_1.sqlite"), "thread-victim");

    let lock_dirs = berth::cage_fs::cage_host_lock_dirs_for_home(&home).unwrap();
    let payload = berth::rebind_continue::PinnedCodexGoalMergePayload {
        thread_id: "thread-migrated".into(),
        goal_id: "g-mig".into(),
        objective: "Ship safely".into(),
        target_status: "active".into(),
        token_budget: None,
        tokens_used: 5,
        time_used: 10,
        created_ms: 100,
        updated_ms: 200,
        activate: true,
        expected_goal_id: None,
        expected_status: None,
        expected_updated_at_ms: None,
        expected_full_row: None,
        require_existing_row: false,
        preserve_any_existing_row: false,
        macos_lock_dirs: lock_dirs.clone(),
        verify_source_goal_id: None,
        verify_source_status: None,
        verify_source_updated_at_ms: None,
        output_path: None,
        macos_source_codex_dir: None,
    };

    let payload_path = dir.path().join("merge-payload.json");
    berth::cage_fs::write_private_file_0600(
        &payload_path,
        &serde_json::to_vec(&payload).unwrap(),
    )
    .unwrap();

    // 1. Cross-process shared lock blocks the child merge helper fail-closed.
    let lock_file = lock_dirs[0].join(".cage-host-access.lock");
    let mut holder = Command::new("/usr/bin/python3")
        .arg("-c")
        .arg("import fcntl, os, sys; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); fcntl.flock(fd, fcntl.LOCK_SH); print('LOCKED', flush=True); sys.stdin.read()")
        .arg(&lock_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn cross-process flock holder");
    let mut lock_line = String::new();
    BufReader::new(holder.stdout.take().unwrap())
        .read_line(&mut lock_line)
        .unwrap();
    assert_eq!(lock_line.trim(), "LOCKED");

    let blocked_fd = berth::cage_fs::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
    let blocked_out = Command::new(ags_bin())
        .arg("__internal-merge-codex-goal")
        .arg(&payload_path)
        .stdin(Stdio::from(blocked_fd))
        .output()
        .unwrap();
    assert!(
        !blocked_out.status.success(),
        "child merge helper must fail closed while another holder owns LOCK_SH"
    );
    drop(holder.stdin.take());
    assert!(holder.wait().unwrap().success());

    // 2. Rollback journal carrying a SQLite super-journal trailer is rejected before opening SQLite.
    let host_canary = dir.path().join("dst-canary.txt");
    fs::write(&host_canary, b"\0\0\0\0").unwrap();
    let canary_bytes = host_canary.to_string_lossy().as_bytes().to_vec();
    let cksum: u32 = canary_bytes.iter().map(|&b| u32::from(b)).sum();
    let magic: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    let mut evil_journal = vec![0u8; 512];
    evil_journal[..8].copy_from_slice(&magic);
    evil_journal.extend_from_slice(&canary_bytes);
    evil_journal.extend_from_slice(&(canary_bytes.len() as u32).to_be_bytes());
    evil_journal.extend_from_slice(&cksum.to_be_bytes());
    evil_journal.extend_from_slice(&magic);
    let evil_jpath = codex_dir.join("goals_1.sqlite-journal");
    fs::write(&evil_jpath, &evil_journal).unwrap();

    let evil_fd = berth::cage_fs::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
    let evil_out = Command::new(ags_bin())
        .arg("__internal-merge-codex-goal")
        .arg(&payload_path)
        .stdin(Stdio::from(evil_fd))
        .output()
        .unwrap();
    assert!(!evil_out.status.success());
    assert_eq!(fs::read(&host_canary).unwrap(), b"\0\0\0\0");
    fs::remove_file(&evil_jpath).unwrap();

    // 3. Pin `.codex`, swap `.codex` to a symlink to `victim_dir`, and verify `fchdir(stdin)` commits strictly to the original inode!
    let dir_fd = berth::cage_fs::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
    let moved_dir = home.join(".codex.moved");
    fs::rename(&codex_dir, &moved_dir).unwrap();
    std::os::unix::fs::symlink(&victim_dir, &codex_dir).unwrap();

    let out = Command::new(ags_bin())
        .arg("__internal-merge-codex-goal")
        .arg(&payload_path)
        .stdin(Stdio::from(dir_fd))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pinned helper must succeed via fchdir(stdin) despite parent dir replacement: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let verify_orig = rusqlite::Connection::open(moved_dir.join("goals_1.sqlite")).unwrap();
    let mut orig_ids: Vec<String> = verify_orig
        .prepare("SELECT thread_id FROM thread_goals ORDER BY thread_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .flatten()
        .collect();
    orig_ids.sort();
    assert_eq!(orig_ids, vec!["thread-migrated", "thread-orig"]);

    let verify_victim = rusqlite::Connection::open(victim_dir.join("goals_1.sqlite")).unwrap();
    let victim_ids: Vec<String> = verify_victim
        .prepare("SELECT thread_id FROM thread_goals ORDER BY thread_id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(victim_ids, vec!["thread-victim"]);
}

#[cfg(unix)]
fn build_mock_berth_tar_xz(version_str: &str) -> (Vec<u8>, String) {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    let src = TempDir::new().unwrap();
    let bin = src.path().join("berth");
    fs::write(
        &bin,
        format!("#!/bin/sh\necho 'berth {version_str} (mock-release)'\n"),
    )
    .unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let tar_path = src.path().join("berth.tar.xz");
    let st = Command::new("tar")
        .args(["-cJf"])
        .arg(&tar_path)
        .arg("-C")
        .arg(src.path())
        .arg("berth")
        .status()
        .unwrap();
    assert!(st.success(), "tar -cJf failed");
    let bytes = fs::read(&tar_path).unwrap();
    let sha = format!("{:x}", Sha256::digest(&bytes));
    (bytes, sha)
}

fn clear_proxy_envs(cmd: &mut Command) -> &mut Command {
    for key in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "BERTH_UPDATE_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "CI",
        "BERTH_NO_AUTO_UPDATE",
        "BERTH_AUTO_UPDATE",
        "AGS_UPDATE_CHECK",
        "BERTH_UPDATE_INTERVAL_HOURS",
    ] {
        cmd.env_remove(key);
    }
    cmd
}

#[test]
fn cli_update_status_and_auto_config_persistence() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");

    let mut c1 = Command::new(ags_bin());
    clear_proxy_envs(&mut c1);
    let out1 = c1
        .env("BERTH_STATE_DIR", &state_dir)
        .args(["--json", "update", "--status"])
        .output()
        .unwrap();
    assert!(out1.status.success(), "{}", String::from_utf8_lossy(&out1.stderr));
    let j1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(j1["auto_update_mode"], "auto");
    assert_eq!(j1["auto_update_source"], "config");
    assert_eq!(j1["interval_hours"], 6);

    let mut c2 = Command::new(ags_bin());
    clear_proxy_envs(&mut c2);
    let out2 = c2
        .env("BERTH_STATE_DIR", &state_dir)
        .args(["--json", "update", "--auto", "notify", "--interval-hours", "12"])
        .output()
        .unwrap();
    assert!(out2.status.success(), "{}", String::from_utf8_lossy(&out2.stderr));
    let j2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(j2["auto_update_mode"], "notify");
    assert_eq!(j2["configured_mode"], "notify");
    assert_eq!(j2["interval_hours"], 12);

    let mut c3 = Command::new(ags_bin());
    clear_proxy_envs(&mut c3);
    let out3 = c3
        .env("BERTH_STATE_DIR", &state_dir)
        .env("AGS_UPDATE_CHECK", "0")
        .args(["--json", "update", "--status"])
        .output()
        .unwrap();
    assert!(out3.status.success());
    let j3: serde_json::Value = serde_json::from_slice(&out3.stdout).unwrap();
    assert_eq!(j3["auto_update_mode"], "off");
    assert_eq!(j3["auto_update_source"], "env");
    assert_eq!(j3["configured_mode"], "notify");

    let mut bad = Command::new(ags_bin());
    clear_proxy_envs(&mut bad);
    assert!(
        !bad.env("BERTH_STATE_DIR", &state_dir)
            .args(["update", "--auto", "bogus"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let mut bad_int = Command::new(ags_bin());
    clear_proxy_envs(&mut bad_int);
    assert!(
        !bad_int
            .env("BERTH_STATE_DIR", &state_dir)
            .args(["update", "--interval-hours", "0"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[cfg(unix)]
#[test]
fn cli_update_check_version_pin_and_real_self_replace_via_bh_symlink() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&bin_dir).unwrap();
    let berth_copy = bin_dir.join("berth");
    let bh_link = bin_dir.join("bh");
    fs::copy(ags_bin(), &berth_copy).unwrap();
    symlink(&berth_copy, &bh_link).unwrap();

    let target = berth::self_update::current_target_triple().unwrap().to_string();
    let (latest_tar, latest_sha) = build_mock_berth_tar_xz("9.9.0");
    let (pin_tar, pin_sha) = build_mock_berth_tar_xz("2.2.0");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let target_srv = target.clone();
    let pin_sha_srv = pin_sha.clone();
    let srv = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.split_whitespace().nth(1).unwrap_or("/");
                    let base = format!("http://127.0.0.1:{port}");
                    let archive_name = format!("berth-{target_srv}.tar.xz");
                    let sha_name = format!("{archive_name}.sha256");
                    let (status, body): (&str, Vec<u8>) = match path {
                        p if p.ends_with("/releases/latest") => (
                            "200 OK",
                            serde_json::json!({
                                "tag_name": "v9.9.0",
                                "assets": [
                                    {"name": archive_name, "browser_download_url": format!("{base}/dl/9.9.0.tar.xz")},
                                    {"name": sha_name, "browser_download_url": format!("{base}/dl/9.9.0.sha256")}
                                ]
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        p if p.ends_with("/releases/tags/v2.2.0") => (
                            "200 OK",
                            serde_json::json!({
                                "tag_name": "v2.2.0",
                                "assets": [
                                    {"name": archive_name, "browser_download_url": format!("{base}/dl/2.2.0.tar.xz")},
                                    {"name": sha_name, "browser_download_url": format!("{base}/dl/2.2.0.sha256")}
                                ]
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        "/dl/9.9.0.tar.xz" => ("200 OK", latest_tar.clone()),
                        "/dl/9.9.0.sha256" => ("200 OK", format!("{latest_sha}  berth.tar.xz\n").into_bytes()),
                        "/dl/2.2.0.tar.xz" => ("200 OK", pin_tar.clone()),
                        "/dl/2.2.0.sha256" => ("200 OK", format!("{pin_sha_srv}  berth.tar.xz\n").into_bytes()),
                        _ => ("404 Not Found", b"not found".to_vec()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&body);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let api_base = format!("http://127.0.0.1:{port}");

    let mut chk = Command::new(&bh_link);
    clear_proxy_envs(&mut chk);
    let chk_out = chk
        .env("BERTH_STATE_DIR", &state_dir)
        .env("BERTH_UPDATE_API_BASE", &api_base)
        .args(["--json", "update", "--check"])
        .output()
        .unwrap();
    assert!(chk_out.status.success(), "{}", String::from_utf8_lossy(&chk_out.stderr));
    let chk_json: serde_json::Value = serde_json::from_slice(&chk_out.stdout).unwrap();
    assert_eq!(chk_json["latest_version"], "9.9.0");
    assert_eq!(chk_json["update_available"], true);
    assert_eq!(chk_json["updated"], false);

    let mut pin = Command::new(&bh_link);
    clear_proxy_envs(&mut pin);
    let pin_out = pin
        .env("BERTH_STATE_DIR", &state_dir)
        .env("BERTH_UPDATE_API_BASE", &api_base)
        .env("BERTH_UPDATE_SKIP_COSIGN", "1")
        .args(["--json", "update", "--version", "v2.2.0"])
        .output()
        .unwrap();
    assert!(pin_out.status.success(), "{}", String::from_utf8_lossy(&pin_out.stderr));
    let pin_json: serde_json::Value = serde_json::from_slice(&pin_out.stdout).unwrap();
    assert_eq!(pin_json["updated"], true);
    assert_eq!(pin_json["latest_version"], "2.2.0");
    assert_eq!(pin_json["sha256"], pin_sha);

    assert!(fs::symlink_metadata(&bh_link).unwrap().file_type().is_symlink());
    let ver = Command::new(&bh_link).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(
        String::from_utf8_lossy(&ver.stdout).contains("berth 2.2.0 (mock-release)"),
        "got: {}",
        String::from_utf8_lossy(&ver.stdout)
    );

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}

#[cfg(unix)]
#[test]
fn cli_auto_update_detached_worker_is_nonblocking_and_supports_notify_mode() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    let state_dir = dir.path().join("state");
    let cfg_dir = dir.path().join("config");
    fs::create_dir_all(&bin_dir).unwrap();
    let berth_copy = bin_dir.join("berth");
    fs::copy(ags_bin(), &berth_copy).unwrap();

    let target = berth::self_update::current_target_triple().unwrap().to_string();
    let (tar_bytes, tar_sha) = build_mock_berth_tar_xz("9.9.1");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let target_srv = target.clone();
    let srv = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.split_whitespace().nth(1).unwrap_or("/");
                    let base = format!("http://127.0.0.1:{port}");
                    let archive_name = format!("berth-{target_srv}.tar.xz");
                    let sha_name = format!("{archive_name}.sha256");
                    if path == "/dl/9.9.1.tar.xz" {
                        thread::sleep(Duration::from_millis(450));
                    }
                    let (status, body): (&str, Vec<u8>) = match path {
                        p if p.ends_with("/releases/latest") => (
                            "200 OK",
                            serde_json::json!({
                                "tag_name": "v9.9.1",
                                "assets": [
                                    {"name": archive_name, "browser_download_url": format!("{base}/dl/9.9.1.tar.xz")},
                                    {"name": sha_name, "browser_download_url": format!("{base}/dl/9.9.1.sha256")}
                                ]
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        "/dl/9.9.1.tar.xz" => ("200 OK", tar_bytes.clone()),
                        "/dl/9.9.1.sha256" => ("200 OK", format!("{tar_sha}  berth.tar.xz\n").into_bytes()),
                        _ => ("404 Not Found", b"not found".to_vec()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&body);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let api_base = format!("http://127.0.0.1:{port}");

    let notify_state = dir.path().join("notify-state");
    let mut set_notify = Command::new(&berth_copy);
    clear_proxy_envs(&mut set_notify);
    assert!(
        set_notify
            .env("BERTH_STATE_DIR", &notify_state)
            .args(["update", "--auto", "notify"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let mut worker = Command::new(&berth_copy);
    clear_proxy_envs(&mut worker);
    assert!(
        worker
            .env("BERTH_STATE_DIR", &notify_state)
            .env("BERTH_UPDATE_API_BASE", &api_base)
            .arg("__auto-update")
            .output()
            .unwrap()
            .status
            .success()
    );
    let mut st1 = Command::new(&berth_copy);
    clear_proxy_envs(&mut st1);
    let st1_out = st1
        .env("BERTH_STATE_DIR", &notify_state)
        .env("BERTH_CONFIG_DIR", &cfg_dir)
        .env("BERTH_UPDATE_API_BASE", &api_base)
        .arg("status")
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&st1_out.stderr).contains("new version v9.9.1 available"),
        "expected one-time notify notice, got stderr: {}",
        String::from_utf8_lossy(&st1_out.stderr)
    );
    let mut st2 = Command::new(&berth_copy);
    clear_proxy_envs(&mut st2);
    let st2_out = st2
        .env("BERTH_STATE_DIR", &notify_state)
        .env("BERTH_CONFIG_DIR", &cfg_dir)
        .env("BERTH_UPDATE_API_BASE", &api_base)
        .arg("status")
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&st2_out.stderr).contains("new version v9.9.1 available"));

    let start = std::time::Instant::now();
    let mut fg = Command::new(&berth_copy);
    clear_proxy_envs(&mut fg);
    let _ = fg
        .env("BERTH_STATE_DIR", &state_dir)
        .env("BERTH_CONFIG_DIR", &cfg_dir)
        .env("BERTH_UPDATE_API_BASE", &api_base)
        .env("BERTH_UPDATE_SKIP_COSIGN", "1")
        .arg("status")
        .output()
        .unwrap();
    let fg_elapsed = start.elapsed();
    assert!(
        fg_elapsed < Duration::from_millis(400),
        "foreground command must NOT block on 450ms background update download (took {fg_elapsed:?})"
    );

    let state_file = state_dir.join("update-check.json");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut updated = false;
    while std::time::Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(&state_file)
            && raw.contains("\"last_updated_to\": \"9.9.1\"")
        {
            updated = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        updated,
        "detached background worker did not complete update in 5s; state={:?}",
        fs::read_to_string(&state_file)
    );

    let ver = Command::new(&berth_copy).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(
        String::from_utf8_lossy(&ver.stdout).contains("berth 9.9.1 (mock-release)"),
        "got: {}",
        String::from_utf8_lossy(&ver.stdout)
    );

    stop.store(true, Ordering::Relaxed);
    srv.join().unwrap();
}

#[test]
fn cli_tools_config_management_and_fleet_dev_allow_localhost_mutex() {
    let dir = TempDir::new().unwrap();
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");
    let ws = dir.path().join("project");
    let home = dir.path().join("home");
    fs::create_dir_all(&xdg_config).unwrap();
    fs::create_dir_all(&xdg_state).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&home).unwrap();

    let list0 = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["tools", "list", "--json"])
        .output()
        .unwrap();
    assert!(list0.status.success(), "stderr: {}", String::from_utf8_lossy(&list0.stderr));
    let v0: serde_json::Value =
        serde_json::from_slice(&list0.stdout).expect("valid JSON from tools list");
    assert_eq!(v0["configured"], false);

    let berth_cfg_dir = xdg_config.join("berth");
    fs::create_dir_all(&berth_cfg_dir).unwrap();
    let init = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "init",
            "--url",
            "https://berth.example.test",
            "--key",
            "sk-berth-test-mutex-1234567890",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init stderr: {}", String::from_utf8_lossy(&init.stderr));

    let mut cfg = berth::tool_policy::ToolsConfigFile::default();
    cfg.tools.mode = berth::tool_policy::ToolsMode::FleetDev;
    cfg.meshharbor.peers.insert(
        "siat63".to_string(),
        berth::tool_policy::RegisteredMeshPeer {
            alias: "siat63".to_string(),
            tenant_id: "tenant-1".to_string(),
            agent_id: "deadbeef01".to_string(),
            org: Some("primary".to_string()),
            host_key_sha256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            allowed_users: Vec::new(),
            operations: berth::tool_policy::default_fleet_dev_ops(),
            default_enabled: true,
            max_session_seconds: 3600,
            idle_timeout_seconds: 900,
            max_file_bytes: 512 * 1024 * 1024,
            max_session_transfer_bytes: 2 * 1024 * 1024 * 1024,
            remote_path_prefixes: Vec::new(),
        },
    );
    berth::tool_policy::save_tools_config_atomic(&berth_cfg_dir, &cfg).unwrap();

    let list1 = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["tools", "list", "--json"])
        .output()
        .unwrap();
    assert!(list1.status.success());
    let v1: serde_json::Value = serde_json::from_slice(&list1.stdout).unwrap();
    assert_eq!(v1["configured"], true);
    assert_eq!(v1["config"]["tools"]["mode"], "fleet-dev");
    assert_eq!(v1["config"]["meshharbor"]["peers"]["siat63"]["agent_id"], "deadbeef01");

    // Unregistered `--allow-mh` MUST fail closed BEFORE touching network or VM preflight.
    let bad_peer = Command::new(ags_bin())
        .current_dir(&ws)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["codex", "--allow-mh", "unknown-box", "--dry-run"])
        .output()
        .unwrap();
    assert!(!bad_peer.status.success());
    let bad_peer_err = String::from_utf8_lossy(&bad_peer.stderr);
    assert!(
        bad_peer_err.contains("unknown-box") || bad_peer_err.contains("not registered"),
        "expected fail-closed error, got:\n{bad_peer_err}"
    );

    // Fleet Dev + `--allow-localhost` MUST fail closed locally BEFORE leasing or VM preflight.
    let mutex_fail = Command::new(ags_bin())
        .current_dir(&ws)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["codex", "--allow-localhost", "--dry-run"])
        .output()
        .unwrap();
    assert!(!mutex_fail.status.success());
    let mutex_err = String::from_utf8_lossy(&mutex_fail.stderr);
    assert!(
        mutex_err.contains("--allow-localhost") && mutex_err.contains("Fleet Dev"),
        "expected Fleet Dev mutex error, got:\n{mutex_err}"
    );

    let set_ro = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["tools", "set-mode", "strict-read-only", "--json"])
        .output()
        .unwrap();
    assert!(set_ro.status.success());
    let rev = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["tools", "revoke", "siat63", "--json"])
        .output()
        .unwrap();
    assert!(rev.status.success());
    let loaded = berth::tool_policy::load_tools_config_verified(&berth_cfg_dir)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.tools.mode, berth::tool_policy::ToolsMode::StrictReadOnly);
    assert!(loaded.meshharbor.peers.is_empty());
}

#[cfg(unix)]
#[test]
fn cli_tool_mh_thin_client_rejects_forbidden_subcommands_and_ssh_flags() {
    let cases: &[&[&str]] = &[
        &["__tool-mh", "vpn", "status"],
        &["__tool-mh", "exec", "siat63", "--", "id"],
        &["__tool-mh", "forward", "8080:127.0.0.1:80"],
        &["__tool-mh", "ssh", "-o", "ProxyCommand=id", "siat63"],
        &["__tool-mh", "ssh", "-L", "8080:127.0.0.1:80", "siat63", "id"],
        &["__tool-mh", "ssh", "-D", "1080", "siat63"],
        &["__tool-mh", "ssh", "-i", "/root/.ssh/id_ed25519", "siat63", "id"],
        &["__tool-mh", "ssh", "-F", "/tmp/cfg", "siat63", "id"],
        &["__tool-mh", "cp", "a", "b", "c"],
    ];
    for args in cases {
        let out = Command::new(ags_bin()).args(*args).output().unwrap();
        assert!(
            !out.status.success(),
            "__tool-mh must reject forbidden invocation {args:?}"
        );
    }
    let help = Command::new(ags_bin())
        .args(["__tool-mh", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(help_txt.contains("mh ssh"), "help:\n{help_txt}");
    assert!(help_txt.contains("mh cp"), "help:\n{help_txt}");
}

#[test]
fn tools_cli_command_and_peer_allow_deny_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let run = |args: &[&str]| {
        Command::new(ags_bin())
            .args(args)
            .env("BERTH_CONFIG_DIR", &cfg_dir)
            .env("BERTH_STATE_DIR", &state_dir)
            .output()
            .unwrap()
    };

    let out = run(&[
        "tools",
        "enable",
        "mh",
        "--deny-op",
        "cp_upload",
        "--deny-peer",
        "home-router",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "enable failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let enable_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(enable_json["ok"], true);
    assert_eq!(enable_json["mode"], "fleet-dev");
    assert_eq!(enable_json["meshharbor"]["enabled"], true);
    assert_eq!(enable_json["meshharbor"]["auto_discover"], true);

    assert!(run(&["tools", "deny-op", "ssh_pty"]).status.success());
    assert!(run(&["tools", "allow-op", "cp_upload"]).status.success());
    assert!(run(&["tools", "deny-peer", "prod-db"]).status.success());
    assert!(run(&["tools", "allow-peer", "home-router"]).status.success());
    assert!(run(&["tools", "allow-peer", "--only", "siat63"]).status.success());

    let out = run(&["tools", "list", "--json"]);
    assert!(out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mh = &listed["config"]["meshharbor"];
    assert_eq!(mh["enabled"], true);
    assert_eq!(mh["auto_discover"], true);
    assert_eq!(mh["denied_ops"], serde_json::json!(["ssh_pty"]));
    assert_eq!(mh["denied_peers"], serde_json::json!(["prod-db"]));
    assert_eq!(mh["allowed_peers"], serde_json::json!(["siat63"]));

    assert!(run(&["tools", "allow-peer", "--all"]).status.success());
    assert!(run(&["tools", "disable", "mh"]).status.success());

    let out = run(&["tools", "list", "--json"]);
    assert!(out.status.success());
    let listed2: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed2["config"]["meshharbor"]["enabled"], false);
    assert_eq!(listed2["config"]["meshharbor"]["allowed_peers"], serde_json::json!([]));

    assert!(!run(&["tools", "enable", "docker"]).status.success());
    assert!(!run(&["tools", "enable", "mh", "--mode", "off"]).status.success());
    assert!(!run(&["tools", "enable", "mh", "--allow-peer", " , "]).status.success());
    assert!(!run(&["tools", "enable", "mh", "--deny-peer", ""]).status.success());

    assert!(run(&["tools", "enable", "mh", "--allow-peer", "alpha"]).status.success());
    assert!(run(&["tools", "allow-peer", "--only", "beta"]).status.success());
    let listed3: serde_json::Value =
        serde_json::from_slice(&run(&["tools", "list", "--json"]).stdout).unwrap();
    assert_eq!(listed3["config"]["meshharbor"]["allowed_peers"], serde_json::json!(["beta"]));

    assert!(run(&["tools", "deny-peer", "beta"]).status.success());
    let listed4: serde_json::Value =
        serde_json::from_slice(&run(&["tools", "list", "--json"]).stdout).unwrap();
    assert_eq!(listed4["config"]["meshharbor"]["allowed_peers"], serde_json::json!(["beta"]));
    assert!(
        listed4["config"]["meshharbor"]["denied_peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "beta")
    );

    assert!(
        run(&["tools", "enable", "mh", "--allow-peer", "gamma", "--deny-peer", "gamma"])
            .status
            .success()
    );
    let listed5: serde_json::Value =
        serde_json::from_slice(&run(&["tools", "list", "--json"]).stdout).unwrap();
    assert_eq!(listed5["config"]["meshharbor"]["allowed_peers"], serde_json::json!(["gamma"]));
    assert!(
        listed5["config"]["meshharbor"]["denied_peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "gamma")
    );

    let mut cfg_with_pin = berth::tool_policy::load_tools_config_verified(&cfg_dir)
        .unwrap()
        .unwrap();
    cfg_with_pin.meshharbor.allowed_peers.clear();
    cfg_with_pin.meshharbor.denied_peers.clear();
    cfg_with_pin.meshharbor.peers.insert(
        "pinned-db".into(),
        berth::tool_policy::RegisteredMeshPeer {
            alias: "pinned-db".into(),
            tenant_id: "t1".into(),
            agent_id: "deadbeef1234".into(),
            org: None,
            host_key_sha256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            allowed_users: vec!["ops".into()],
            operations: berth::tool_policy::strict_read_only_ops(),
            default_enabled: true,
            max_session_seconds: 300,
            idle_timeout_seconds: 120,
            max_file_bytes: 1024 * 1024,
            max_session_transfer_bytes: 4 * 1024 * 1024,
            remote_path_prefixes: Vec::new(),
        },
    );
    berth::tool_policy::save_tools_config_atomic(&cfg_dir, &cfg_with_pin).unwrap();
    let rev = run(&["tools", "revoke", "pinned-db", "--json"]);
    assert!(rev.status.success(), "revoke failed: {}", String::from_utf8_lossy(&rev.stderr));
    let rev_json: serde_json::Value = serde_json::from_slice(&rev.stdout).unwrap();
    assert_eq!(rev_json["added_to_denied_peers"], true);
    let rev_denied = rev_json["denied_peers"].as_array().unwrap();
    assert!(rev_denied.iter().any(|v| v == "deadbeef1234"));
    assert!(rev_denied.iter().any(|v| v == "pinned-db"));

    let fresh = tempfile::tempdir().unwrap();
    let fresh_cfg = fresh.path().join("cfg");
    let fresh_state = fresh.path().join("state");
    fs::create_dir_all(&fresh_cfg).unwrap();
    fs::create_dir_all(&fresh_state).unwrap();
    let first_op = Command::new(ags_bin())
        .args(["tools", "allow-op", "status", "--json"])
        .env("BERTH_CONFIG_DIR", &fresh_cfg)
        .env("BERTH_STATE_DIR", &fresh_state)
        .output()
        .unwrap();
    assert!(first_op.status.success());
    let first_json: serde_json::Value = serde_json::from_slice(&first_op.stdout).unwrap();
    assert_eq!(first_json["mode"], "off");
    assert_eq!(first_json["auto_discover"], false);
    assert_eq!(first_json["allowed_ops"], serde_json::json!(["status"]));

    assert!(run(&["tools", "enable", "mh", "--deny-op", "cp_upload", "--deny-peer", "prod-db"]).status.success());
    assert!(run(&["tools", "enable", "mh", "--ops", "all", "--allow-peer", "prod-db,siat63"]).status.success());
    let listed_keep: serde_json::Value =
        serde_json::from_slice(&run(&["tools", "list", "--json"]).stdout).unwrap();
    assert_eq!(listed_keep["effective_active"], true);
    let kept_denied_ops = listed_keep["config"]["meshharbor"]["denied_ops"].as_array().unwrap();
    assert!(kept_denied_ops.iter().any(|v| v == "cp_upload"));
    let kept_denied_peers = listed_keep["config"]["meshharbor"]["denied_peers"].as_array().unwrap();
    assert!(kept_denied_peers.iter().any(|v| v == "prod-db"));
    let eff_ops = listed_keep["effective_ops"].as_array().unwrap();
    assert!(!eff_ops.iter().any(|v| v == "cp_upload"));

    let inactive_dir = tempfile::tempdir().unwrap();
    let inactive_cfg = inactive_dir.path().join("cfg");
    let inactive_state = inactive_dir.path().join("state");
    fs::create_dir_all(&inactive_cfg).unwrap();
    fs::create_dir_all(&inactive_state).unwrap();
    let mut only_opt_in = berth::tool_policy::ToolsConfigFile::default();
    only_opt_in.tools.mode = berth::tool_policy::ToolsMode::FleetDev;
    only_opt_in.meshharbor.enabled = true;
    only_opt_in.meshharbor.auto_discover = false;
    only_opt_in.meshharbor.peers.insert(
        "opt-in-only".into(),
        berth::tool_policy::RegisteredMeshPeer {
            alias: "opt-in-only".into(),
            tenant_id: "t1".into(),
            agent_id: "cafebabe0001".into(),
            org: None,
            host_key_sha256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            allowed_users: Vec::new(),
            operations: berth::tool_policy::default_fleet_dev_ops(),
            default_enabled: false,
            max_session_seconds: 300,
            idle_timeout_seconds: 120,
            max_file_bytes: 1024 * 1024,
            max_session_transfer_bytes: 4 * 1024 * 1024,
            remote_path_prefixes: Vec::new(),
        },
    );
    berth::tool_policy::save_tools_config_atomic(&inactive_cfg, &only_opt_in).unwrap();
    let list_inactive = Command::new(ags_bin())
        .args(["tools", "list", "--json"])
        .env("BERTH_CONFIG_DIR", &inactive_cfg)
        .env("BERTH_STATE_DIR", &inactive_state)
        .output()
        .unwrap();
    assert!(list_inactive.status.success());
    let list_inactive_json: serde_json::Value =
        serde_json::from_slice(&list_inactive.stdout).unwrap();
    assert_eq!(list_inactive_json["effective_active"], false);
    assert_eq!(list_inactive_json["auto_discover_active"], false);
    assert_eq!(list_inactive_json["active_static_pins"], serde_json::json!([]));

    let list_inactive_human = Command::new(ags_bin())
        .args(["tools", "list"])
        .env("BERTH_CONFIG_DIR", &inactive_cfg)
        .env("BERTH_STATE_DIR", &inactive_state)
        .output()
        .unwrap();
    assert!(list_inactive_human.status.success());
    let human_stdout = String::from_utf8_lossy(&list_inactive_human.stdout);
    assert!(human_stdout.contains("auto_discover_active=false"));
    assert!(human_stdout.contains("effective_active=false"));
    assert!(human_stdout.contains("active_pins      (none)"));
}
