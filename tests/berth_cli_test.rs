//! End-to-end integration tests for `ags berth` CLI subcommands and
//! `plugins/ags/scripts/ags` Berth v2 integration & `codext` retirement.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicUsize;
use std::thread;
use std::time::Duration;

use tempfile::TempDir;

fn ags_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_berth"))
}

fn ags_script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins/ags/scripts/ags")
}

#[cfg(not(target_os = "macos"))]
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

    // 1b. Refuses unisolated `tz-overlay` and disabled `seatbelt` on every platform.
    for forbidden in ["tz-overlay", "seatbelt"] {
        let bad_iso = Command::new(ags_bin())
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_STATE_HOME", &xdg_state)
            .args([
                "berth",
                "init",
                "--url",
                "https://berth.example.com",
                "--key",
                "sk-berth-super-secret",
                "--isolation",
                forbidden,
            ])
            .output()
            .unwrap();
        assert!(
            !bad_iso.status.success(),
            "`--isolation {forbidden}` must be rejected on all platforms"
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
            "--isolation",
            "sandbox",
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

    // 3. `ags berth status --json` redacts API key and reports host isolation capabilities.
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
    if berth::sandbox::probe_sandbox_backend().available {
        assert_eq!(parsed["isolation"]["mode"], "sandbox");
    }

    // 4. `ags berth clear` removes config.
    let clear = Command::new(ags_bin())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["berth", "clear", "--json"])
        .output()
        .unwrap();
    assert!(clear.status.success());
    assert!(!cfg_path.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn cli_berth_lease_and_launch_e2e_with_mock_central_ingress_and_stock_codex() {
    if !berth::sandbox::probe_sandbox_backend().available {
        return;
    }
    let dir = TempDir::new().unwrap();
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");
    let home = dir.path().join("home");
    let ws_dir = home.join("workspace");
    fs::create_dir_all(&ws_dir).unwrap();
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::write(home.join(".codex/auth.json"), "{\"access_token\":\"stale-local\"}").unwrap();
    fs::write(home.join(".codex/config.toml"), "model = \"o3\"\n").unwrap();

    // Mock Ingress server answering /healthz and /v1/responses.
    let ingress = TcpListener::bind("127.0.0.1:0").unwrap();
    let ingress_addr = ingress.local_addr().unwrap();
    let saw_real_lease_token = Arc::new(AtomicBool::new(false));
    let saw_real_clone = Arc::clone(&saw_real_lease_token);
    let ingress_thread = thread::spawn(move || {
        // Expect 1 healthz probe (dry-run) + 1 healthz probe (real launch) + 1 /v1/responses call.
        for _ in 0..3 {
            let (mut s, _) = ingress.accept().unwrap();
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut headers = String::new();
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
                headers.push_str(&l);
            }
            if cl > 0 {
                let mut body = vec![0u8; cl];
                reader.read_exact(&mut body).unwrap();
            }
            if req_line.starts_with("GET /healthz ") {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .unwrap();
            } else if req_line.starts_with("POST /v1/responses ") {
                let lower = headers.to_ascii_lowercase();
                if lower.contains("authorization: bearer bst_real_live_lease_token")
                    && lower.contains("x-berth-cage-tz: asia/tokyo")
                    && lower.contains("x-berth-ags-version: 2")
                {
                    saw_real_clone.store(true, Ordering::SeqCst);
                }
                let body = r#"{"ok":true,"from":"berth-edge"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Berth-Account-ID: 26\r\nX-Codex-Primary-Used-Percent: 31.5\r\nX-Codex-Primary-Window-Minutes: 300\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s.write_all(resp.as_bytes()).unwrap();
            }
        }
    });

    // Mock Berth Central server answering 2 POST /api/v1/ags/leases, optional GET /status,
    // and 2 DELETE /api/v1/ags/leases/lease_e2e.
    let central = TcpListener::bind("127.0.0.1:0").unwrap();
    let central_addr = central.local_addr().unwrap();
    let released_count = Arc::new(AtomicUsize::new(0));
    let released_clone = Arc::clone(&released_count);
    let central_thread = thread::spawn(move || {
        for _ in 0..16 {
            if released_clone.load(Ordering::SeqCst) >= 2 {
                break;
            }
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
            if cl > 0 {
                let mut body = vec![0u8; cl];
                reader.read_exact(&mut body).unwrap();
            }
            if req_line.starts_with("POST /api/v1/ags/leases ") {
                let payload = serde_json::json!({
                    "lease_id": "lease_e2e",
                    "lease_token": "bst_real_live_lease_token",
                    "work_session_id": "ws_e2e",
                    "expires_at": "2026-12-01T00:00:00Z",
                    "cage": {
                        "cage_id": "cage_tokyo_e2e",
                        "gate_epoch": 1,
                        "timezone": "Asia/Tokyo",
                        "country_code": "JP",
                        "locale": "ja_JP.UTF-8",
                        "accept_language": "ja-JP,ja;q=0.9",
                        "asn_class": "residential",
                        "strict_mode": false
                    },
                    "zone": {
                        "zone_slug": "cn_mainland",
                        "ingress_candidates": [{
                            "node_id": "gz-1",
                            "name": "GZ Relay",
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
            } else if req_line.starts_with("GET /api/v1/ags/leases/lease_e2e/status ") {
                let payload = serde_json::json!({
                    "code": 0,
                    "data": {
                        "account_id": 26,
                        "platform": "openai",
                        "account_type": "oauth",
                        "fetched_at": 1700000000,
                        "windows": {
                            "five_hour": {
                                "used_percentage": 23.0,
                                "resets_at": 1797997200,
                                "window_minutes": 300
                            }
                        }
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                s.write_all(resp.as_bytes()).unwrap();
            } else if req_line.starts_with("DELETE /api/v1/ags/leases/lease_e2e ") {
                released_clone.fetch_add(1, Ordering::SeqCst);
                s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .unwrap();
            }
        }
    });

    // Configure Berth v2 pointing to mock Central (real bwrap sandbox — zero tz-overlay escape hatch!).
    let init = Command::new(ags_bin())
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "berth",
            "init",
            "--url",
            &format!("http://{central_addr}"),
            "--key",
            "sk-e2e",
            "--isolation",
            "sandbox",
            "--allow-insecure-http-for-tests",
        ])
        .output()
        .unwrap();
    assert!(init.status.success());

    // 1. Dry-run check (never prints real lease token).
    let dry = Command::new(ags_bin())
        .current_dir(&ws_dir)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("AGENT_SESSION_STATE_DIR", &xdg_state)
        .args(["--json", "berth", "launch", "--agent", "codex", "--dry-run"])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "dry-run stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(!dry_out.contains("bst_real_live_lease_token"));
    let canonical_ws = fs::canonicalize(&ws_dir).unwrap_or_else(|_| ws_dir.clone());
    let dry_json: serde_json::Value = serde_json::from_str(&dry_out).unwrap();
    assert_eq!(dry_json["set_env"]["TZ"], "Asia/Tokyo");
    assert_eq!(
        dry_json["set_env"]["BERTH_STATUS_TOKEN"],
        "<ephemeral-shim-token>"
    );
    assert!(
        dry_json["set_env"]["BERTH_STATUS_URL"]
            .as_str()
            .is_some_and(|s| s.ends_with("/.berth/status"))
    );
    assert_eq!(dry_json["isolation"]["mode"], "sandbox");
    assert_eq!(dry_json["isolation_mode"], "sandbox");
    assert_eq!(dry_json["real_home"], home.to_string_lossy().as_ref());
    assert_eq!(dry_json["workspace_dir"], canonical_ws.to_string_lossy().as_ref());
    assert!(dry_json["cage_home"].is_string());
    assert!(dry_json.get("projection_kind").is_none());
    assert!(dry_json.get("virtual_home").is_none());
    assert!(dry_json.get("virtual_cwd").is_none());
    assert!(
        dry_json["daemon_socket"]
            .as_str()
            .is_some_and(|s| s.ends_with("daemon-v2.sock"))
    );

    // 2. Real launch inside bwrap against a fake stock `codex` script that calls the loopback shim!
    let fake_bin_dir = home.join("bin");
    fs::create_dir_all(&fake_bin_dir).unwrap();
    let report_file = ws_dir.join("child-report.txt");
    let fake_codex = fake_bin_dir.join("codex");
    fs::write(
        &fake_codex,
        r#"#!/usr/bin/env bash
set -euo pipefail
{
  echo "ARGS=$*"
  echo "PWD=$(pwd)"
  echo "TZ=${TZ:-}"
  echo "LANG=${LANG:-}"
  echo "LC_ALL=${LC_ALL:-}"
  echo "OPENAI_BASE_URL=${OPENAI_BASE_URL:-}"
  echo "OPENAI_API_KEY=${OPENAI_API_KEY:-}"
  echo "BERTH_STATUS_URL=${BERTH_STATUS_URL:-}"
  echo "BERTH_STATUS_TOKEN=${BERTH_STATUS_TOKEN:-}"
  echo "HTTPS_PROXY=${HTTPS_PROXY:-}"
  echo "NO_PROXY=${NO_PROXY:-}"
  echo "PATH=${PATH:-}"
  echo "CODEX_HOME=${CODEX_HOME:-}"
  echo "AUTH_EXISTS=$([ -e "${CODEX_HOME}/auth.json" ] && echo yes || echo no)"
  echo "CONFIG_HAS_POLICY=$(grep -c 'shell_environment_policy' "${CODEX_HOME}/config.toml" || true)"
} > child-report.txt
curl -fsS -X POST "${OPENAI_BASE_URL}/responses" \
  -H "Authorization: Bearer ${OPENAI_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{"hello":"berth"}' >> child-report.txt
echo "" >> child-report.txt
echo -n "STATUS_JSON=" >> child-report.txt
curl -fsS -H "Authorization: Bearer ${BERTH_STATUS_TOKEN}" "${BERTH_STATUS_URL}" >> child-report.txt
echo "" >> child-report.txt
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let launch = Command::new(ags_bin())
        .current_dir(&ws_dir)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("AGENT_SESSION_STATE_DIR", &xdg_state)
        .env("AGENT_SESSION_CODEX_BINARY", &fake_codex)
        .env("HTTPS_PROXY", "http://10.0.0.1:8888")
        .env("NO_PROXY", "*")
        .env(
            "PATH",
            format!("/mnt/c/Windows/System32:{}", std::env::var("PATH").unwrap_or_default()),
        )
        .args([
            "berth",
            "launch",
            "--agent",
            "codex",
            "--",
            "--model",
            "o3",
        ])
        .output()
        .unwrap();
    assert!(
        launch.status.success(),
        "launch stderr: {}",
        String::from_utf8_lossy(&launch.stderr)
    );

    let _ = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("AGENT_SESSION_STATE_DIR", &xdg_state)
        .args(["daemon", "stop", "--force"])
        .output();

    ingress_thread.join().unwrap();
    central_thread.join().unwrap();

    let report = fs::read_to_string(&report_file).unwrap();
    assert!(
        report.contains("ARGS=-c analytics.enabled=false --model o3"),
        "report:\n{report}"
    );
    assert!(
        report.contains(&format!("PWD={}", canonical_ws.display())),
        "report:\n{report}"
    );
    assert!(report.contains("TZ=Asia/Tokyo"), "report:\n{report}");
    assert!(report.contains("LANG=ja_JP.UTF-8"), "report:\n{report}");
    assert!(report.contains("LC_ALL=ja_JP.UTF-8"), "report:\n{report}");
    assert!(report.contains("OPENAI_API_KEY=ags-shim-"), "report:\n{report}");
    assert!(!report.contains("bst_real_live_lease_token"), "report:\n{report}");
    assert!(!report.contains("10.0.0.1:8888"), "host proxy leaked:\n{report}");
    assert!(report.contains("HTTPS_PROXY=http://bh:ags-proxy-"), "report:\n{report}");
    assert!(!report.contains("HTTPS_PROXY=http://bh:ags-shim-"), "proxy must NOT reuse shim token:\n{report}");
    assert!(report.contains("@127.0.0.1:"), "report:\n{report}");
    assert!(report.contains("NO_PROXY=127.0.0.1,localhost"), "report:\n{report}");
    assert!(
        report.contains(&format!("CODEX_HOME={}/.codex", home.display()))
            || report.contains("CODEX_HOME=/tmp/.session-home/.codex"),
        "report:\n{report}"
    );
    assert!(!report.contains("/state/cages/"), "berth state path leaked:\n{report}");
    assert!(!report.contains("/mnt/c/"), "report:\n{report}");
    assert!(report.contains("AUTH_EXISTS=no"), "report:\n{report}");
    assert!(report.contains("CONFIG_HAS_POLICY=1") || report.contains("CONFIG_HAS_POLICY=2"), "report:\n{report}");
    assert!(report.contains(r#""from":"berth-edge""#), "report:\n{report}");
    assert!(report.contains("BERTH_STATUS_URL=http://127.0.0.1:"), "report:\n{report}");
    assert!(report.contains("/.berth/status"), "report:\n{report}");
    assert!(report.contains("BERTH_STATUS_TOKEN=ags-shim-"), "report:\n{report}");
    assert!(
        report.contains("STATUS_JSON=")
            && report.contains(r#""account_id":26"#)
            && report.contains(r#""used_percentage":31.5"#),
        "live status endpoint failed inside bwrap sandbox:\n{report}"
    );
    assert!(saw_real_lease_token.load(Ordering::SeqCst));
    assert_eq!(released_count.load(Ordering::SeqCst), 2);
}

#[cfg(target_os = "linux")]
#[test]
fn cli_berth_sandbox_full_proxy_and_zero_leak_e2e() {
    if !berth::sandbox::probe_sandbox_backend().available {
        return;
    }

    fn sbx_read_http_head(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while buf.len() < 16 * 1024 {
            match stream.read(&mut byte) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    buf.push(byte[0]);
                    if buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn sbx_write_json(stream: &mut TcpStream, status: u16, body: &str) {
        let resp = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }

    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let workspace = home.join("workspace");
    let xdg_config = home.join(".config");
    let xdg_state = home.join(".local/state");
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    fs::write(home.join(".codex").join("auth.json"), "HOST_CODEX_SECRET").unwrap();

    // Mock Berth Ingress handling BOTH:
    //   1. `GET /healthz`
    //   2. `POST /v1/responses` (main AI API via CageShim -> Unix socket -> exact port!)
    //   3. `CONNECT statsig.anthropic.com:443` (side-channel via ForwardProxy -> Unix socket!)
    let ingress_ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let ingress_addr = ingress_ln.local_addr().unwrap();
    let saw_main_api = Arc::new(AtomicBool::new(false));
    let saw_connect_proxy = Arc::new(AtomicBool::new(false));
    let saw_main_clone = Arc::clone(&saw_main_api);
    let saw_conn_clone = Arc::clone(&saw_connect_proxy);

    let _ingress_thread = thread::spawn(move || {
        for stream in ingress_ln.incoming() {
            let Ok(mut s) = stream else { break };
            let head = sbx_read_http_head(&mut s);
            if head.starts_with("GET /healthz") {
                sbx_write_json(&mut s, 200, r#"{"ok":true}"#);
                continue;
            }
            if head.starts_with("POST /v1/responses") {
                assert!(head.contains("Authorization: Bearer bst_sandbox_live_lease"));
                saw_main_clone.store(true, Ordering::SeqCst);
                sbx_write_json(&mut s, 200, r#"{"sandbox_api":"ok"}"#);
                continue;
            }
            if head.starts_with("CONNECT statsig.anthropic.com:443") {
                assert!(head.contains("X-Berth-Lease: bst_sandbox_live_lease"));
                saw_conn_clone.store(true, Ordering::SeqCst);
                let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                let _ = s.flush();
                let mut req_buf = [0u8; 512];
                let _ = s.read(&mut req_buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nproxied-tunnel",
                );
                let _ = s.flush();
                continue;
            }
            sbx_write_json(&mut s, 404, r#"{"error":"unexpected"}"#);
        }
    });

    // Mock Berth Central returning a Houston America/Chicago lease.
    let central_ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let central_addr = central_ln.local_addr().unwrap();
    let _central_thread = thread::spawn(move || {
        for stream in central_ln.incoming() {
            let Ok(mut s) = stream else { break };
            let head = sbx_read_http_head(&mut s);
            if head.starts_with("POST /api/v1/ags/leases ") {
                let body = format!(
                    r#"{{
                        "lease_id":"lease_sbx_01",
                        "lease_token":"bst_sandbox_live_lease",
                        "work_session_id":"ws_sbx_01",
                        "account_id":901,
                        "expires_at":"2099-01-01T00:00:00Z",
                        "cage":{{"cage_id":"cage_houston","gate_epoch":1,"timezone":"America/Chicago","country_code":"US","locale":"en_US.UTF-8","strict_mode":true}},
                        "zone":{{"zone_slug":"overseas","ingress_candidates":[{{"node_id":"la-1","url":"http://{ingress_addr}","weight":100}}]}}
                    }}"#
                );
                sbx_write_json(&mut s, 200, &body);
            } else if head.starts_with("DELETE /api/v1/ags/leases/") {
                sbx_write_json(&mut s, 200, r#"{"released":true}"#);
            }
        }
    });

    // Init with NEW default `--isolation sandbox`!
    let init = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_CONFIG_DIR")
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .args([
            "init",
            "--url",
            &format!("http://{central_addr}"),
            "--key",
            "sk-sbx-e2e",
            "--allow-insecure-http-for-tests",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init stderr: {}", String::from_utf8_lossy(&init.stderr));

    // Create fake `codex` inside workspace (real-path Route A isolation) testing ALL sandbox guarantees!
    let fake_codex = workspace.join("fake-codex.sh");
    let report_file = workspace.join("sandbox-report.txt");
    fs::write(
        &fake_codex,
        r#"#!/usr/bin/env bash
set -euo pipefail
{
  echo "BACKEND=${BERTH_SANDBOX_BACKEND:-}"
  echo "PWD=$(pwd)"
  echo "TZ=${TZ:-}"
  echo "HOST_AI_HIDDEN=$([ ! -e "$HOME/.codex/auth.json" ] && echo yes || echo no)"
  echo "BERTH_CFG_HIDDEN=$([ ! -e "$HOME/.config/berth/berth.json" ] && echo yes || echo no)"
  echo "BERTH_STATE_HIDDEN=$([ -z "$(ls -A "$HOME/.local/state/berth" 2>/dev/null)" ] && echo yes || echo no)"
  echo "WSL_CLEARED=$([ -z "${WSL_INTEROP:-}" ] && [ -z "${WSL_DISTRO_NAME:-}" ] && echo yes || echo no)"
  echo "RESOLV_CLEAN=$(grep -c '127.0.0.1' /etc/resolv.conf || true)"
  echo "MACHINE_ID_LEN=$(cat /etc/machine-id | tr -d '\n' | wc -c)"
  echo "PROXY_SET=$([ -n "${HTTPS_PROXY:-}" ] && [ -n "${ALL_PROXY:-}" ] && echo yes || echo no)"
  echo "DIRECT_BLOCKED=$(python3 -c "import socket,sys
s=socket.socket()
s.settimeout(1)
try:
    s.connect(('1.1.1.1',443))
    print('no')
except OSError:
    print('yes')
")"
  echo "MAIN_API=$(curl -fsS --noproxy 127.0.0.1 -X POST "${OPENAI_BASE_URL}/responses" -H "Authorization: Bearer ${OPENAI_API_KEY}" -H "Content-Type: application/json" -d '{}')"
  echo "CONNECT_PROXY=$(python3 -c "import os,socket,base64,urllib.parse
u=urllib.parse.urlparse(os.environ['HTTPS_PROXY'])
s=socket.create_connection((u.hostname,u.port),timeout=5)
auth=base64.b64encode((u.username+':'+u.password).encode()).decode()
s.sendall(f'CONNECT statsig.anthropic.com:443 HTTP/1.1\r\nHost: statsig.anthropic.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n'.encode())
hdr=s.recv(4096)
assert b'200' in hdr, hdr
s.sendall(b'GET / HTTP/1.1\r\nHost: statsig.anthropic.com\r\n\r\n')
resp=s.recv(4096).decode()
print(resp.splitlines()[-1])
")"
} > sandbox-report.txt
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let launch = Command::new(ags_bin())
        .current_dir(&workspace)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_CONFIG_DIR")
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .env("AGENT_SESSION_CODEX_BINARY", &fake_codex)
        .env("WSL_INTEROP", "/run/WSL/999_interop")
        .env("WSL_DISTRO_NAME", "Arch")
        .args(["codex"])
        .output()
        .unwrap();
    assert!(
        launch.status.success(),
        "sandbox launch failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&launch.stdout),
        String::from_utf8_lossy(&launch.stderr)
    );

    let _ = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .args(["daemon", "stop", "--force"])
        .output();

    let canonical_ws = fs::canonicalize(&workspace).unwrap_or_else(|_| workspace.clone());
    let report = fs::read_to_string(&report_file).unwrap();
    // Antidetect hardening: BERTH_SANDBOX_* env vars must NOT leak into the child process.
    assert!(report.contains("BACKEND=\n"), "report:\n{report}");
    assert!(
        report.contains(&format!("PWD={}\n", canonical_ws.display())),
        "report:\n{report}"
    );
    assert!(report.contains("TZ=America/Chicago"), "report:\n{report}");
    assert!(report.contains("HOST_AI_HIDDEN=yes"), "report:\n{report}");
    assert!(report.contains("BERTH_CFG_HIDDEN=yes"), "report:\n{report}");
    assert!(report.contains("BERTH_STATE_HIDDEN=yes"), "report:\n{report}");
    assert!(report.contains("WSL_CLEARED=yes"), "report:\n{report}");
    assert!(report.contains("RESOLV_CLEAN=1"), "report:\n{report}");
    assert!(report.contains("MACHINE_ID_LEN=32"), "report:\n{report}");
    assert!(report.contains("PROXY_SET=yes"), "report:\n{report}");
    assert!(report.contains("DIRECT_BLOCKED=yes"), "report:\n{report}");
    assert!(report.contains(r#"MAIN_API={"sandbox_api":"ok"}"#), "report:\n{report}");
    assert!(report.contains("CONNECT_PROXY=proxied-tunnel"), "report:\n{report}");
    assert!(saw_main_api.load(Ordering::SeqCst));
    assert!(saw_connect_proxy.load(Ordering::SeqCst));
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
    let ready_raw = ready_raw.expect("ready_file was not created by ags berth shim");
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

    // Put `codext` alongside official `codex`, `claude`, `agy`, `grok` on PATH.
    for name in ["codext", "codex", "claude", "agy", "grok"] {
        let p = bin_dir.join(name);
        fs::write(&p, format!("#!/bin/sh\necho {name}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    // Trap `curl` so any attempt to contact ipwho.is fails loudly.
    let fake_curl = bin_dir.join("curl");
    fs::write(&fake_curl, "#!/bin/sh\necho CURL_CALLED >&2\nexit 99\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_curl, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Minimal overlay profile.json to verify sync_overlay_timezone updates it.
    fs::write(
        overlay_dir.join("profile.json"),
        r#"{"clock":{"timezone":"UTC","offset_seconds":0},"locale":{"lang":"C","lc_all":"C","lc_time":"C"}}"#,
    )
    .unwrap();

    // 1. Test `plugins/ags/scripts/ags berth status --json` forwards cleanly to Rust binary!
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

    // 2. Test `resolve_agent_binary`, `reconcile_codex_binary_name`, `align_runtime_timezone`,
    //    and `usage`/`usage all` directly by sourcing the script's function definitions.
    let script_text = fs::read_to_string(ags_script()).unwrap();
    let split_marker = "# Forward `ags [global flags] berth";
    let defs_only = script_text
        .split(split_marker)
        .next()
        .expect("berth forward marker missing from plugins/ags/scripts/ags");
    let funcs_file = dir.path().join("ags-funcs.sh");
    fs::write(&funcs_file, defs_only).unwrap();

    // Also create a second bin dir containing ONLY `codext` (no `codex`) to verify
    // `reconcile_codex_binary_name` does NOT symlink `codext` as `codex`.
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

# Ensure reconcile_codex_binary_name NEVER symlinks codext as codex.
PATH="$2:/usr/bin:/bin" reconcile_codex_binary_name maintain
PATH="$2:/usr/bin:/bin" reconcile_codex_binary_name install
printf 'SYMLINK_CREATED=%s\n' "$([ -e "$2/codex" ] && echo yes || echo no)"

# Ensure align_runtime_timezone uses AGS_BERTH_CAGE_TZ directly without calling curl/ipwho.is.
export AGENT_SESSION_DISABLE_GEO=0
export AGS_ENV_OVERLAY="$3"
export AGS_BERTH_CAGE_TZ="America/Chicago"
export AGS_BERTH_CAGE_COUNTRY="US"
export AGS_BERTH_CAGE_LOCALE="en_US.UTF-8"
align_runtime_timezone
printf 'TZ=%s\nLANG=%s\nLC_ALL=%s\nLC_TIME=%s\n' "${TZ:-}" "${LANG:-}" "${LC_ALL:-}" "${LC_TIME:-}"

# Ensure help text advertises `ags berth init` and retires `codext`.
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
    assert!(
        out.contains(&format!("CODEX={}", bin_dir.join("codex").display())),
        "out:\n{out}"
    );
    assert!(
        out.contains(&format!("CLAUDE={}", bin_dir.join("claude").display())),
        "out:\n{out}"
    );
    assert!(
        out.contains(&format!("AGY={}", bin_dir.join("agy").display())),
        "out:\n{out}"
    );
    assert!(
        out.contains(&format!("GROK={}", bin_dir.join("grok").display())),
        "out:\n{out}"
    );
    assert!(out.contains("SYMLINK_CREATED=no"), "out:\n{out}");
    assert!(out.contains("TZ=America/Chicago"), "out:\n{out}");
    assert!(out.contains("LANG=en_US.UTF-8"), "out:\n{out}");
    assert!(out.contains("LC_ALL=en_US.UTF-8"), "out:\n{out}");
    assert!(out.contains("LC_TIME=en_US.UTF-8"), "out:\n{out}");
    assert!(out.contains("HELP_HAS_BERTH=yes"), "out:\n{out}");
    assert!(out.contains("HELP_HAS_CODEXT=no"), "out:\n{out}");

    // Verify sync_overlay_timezone updated profile.json to America/Chicago.
    let profile: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(overlay_dir.join("profile.json")).unwrap())
            .unwrap();
    assert_eq!(profile["clock"]["timezone"], "America/Chicago");
    assert_eq!(profile["locale"]["lc_all"], "en_US.UTF-8");
}

#[test]
fn top_level_bh_symlink_init_status_codex_and_clear_work_without_berth_prefix() {
    let dir = TempDir::new().unwrap();
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // Invoke via `bh` symlink pointing to `berth` binary.
    let bh_link = bin_dir.join("bh");
    #[cfg(unix)]
    std::os::unix::fs::symlink(ags_bin(), &bh_link).unwrap();
    #[cfg(not(unix))]
    let bh_link = ags_bin();

    // Mock Central + Ingress answering 1 dry-run lease + release.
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
        for _ in 0..2 {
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
            if cl > 0 {
                let mut body = vec![0u8; cl];
                reader.read_exact(&mut body).unwrap();
            }
            if req_line.starts_with("POST /api/v1/ags/leases ") {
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
                        "strict_mode": false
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
            } else if req_line.starts_with("DELETE /api/v1/ags/leases/lease_top_level ") {
                s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .unwrap();
            }
        }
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

    // 3. `bh codex --dry-run --json` (top-level!)
    let dry = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["codex", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "bh codex --dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["agent"], "codex");
    assert_eq!(dry_json["cage"]["timezone"], "America/Chicago");
    assert!(dry_json["real_home"].is_string());
    assert!(dry_json["workspace_dir"].is_string());
    assert!(dry_json["cage_home"].is_string());
    assert!(dry_json.get("projection_kind").is_none());
    assert!(dry_json.get("virtual_home").is_none());
    assert!(dry_json.get("virtual_cwd").is_none());
    assert!(dry_json["isolation_mode"].is_string());
    assert!(
        dry_json["daemon_socket"]
            .as_str()
            .is_some_and(|s| s.ends_with("daemon-v2.sock"))
    );

    // 4. `bh clear` (top-level!)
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

    // Mock Ingress answering 4 dry-run probes.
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

    // Mock Berth Central capturing exact Authorization headers sent to POST /api/v1/ags/leases.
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
        // 4. GET /api/v1/keys + POST /api/v1/ags/leases + DELETE (bh codex auto openai key)
        // 5. GET /api/v1/keys + POST /api/v1/ags/leases + DELETE (bh claude auto anthropic key)
        // 6. POST /api/v1/ags/leases + DELETE (bh codex with pinned key)
        // 7. POST /api/v1/ags/leases + DELETE (bh codex with --key oneshot)
        // 8. POST /api/v1/auth/logout
        for _ in 0..14 {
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
                        "strict_mode": false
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
            } else if req_line.starts_with("DELETE /api/v1/ags/leases/lease_login_e2e ") {
                s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .unwrap();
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

    // 3. `bh codex --dry-run --json` -> auto-selects openai key!
    let codex_dry = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["codex", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        codex_dry.status.success(),
        "codex dry-run stderr: {}",
        String::from_utf8_lossy(&codex_dry.stderr)
    );
    let codex_json: serde_json::Value = serde_json::from_slice(&codex_dry.stdout).unwrap();
    assert_eq!(codex_json["auth"]["source"], "auto-platform-key");
    assert_eq!(codex_json["auth"]["platform"], "openai");
    assert_eq!(codex_json["auth"]["key_name"], "my-openai-key");

    // 4. `bh claude --dry-run --json` -> auto-selects anthropic key!
    let claude_dry = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["claude", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(claude_dry.status.success());
    let claude_json: serde_json::Value = serde_json::from_slice(&claude_dry.stdout).unwrap();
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
    let pinned_dry = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["codex", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(pinned_dry.status.success());
    let pinned_json: serde_json::Value = serde_json::from_slice(&pinned_dry.stdout).unwrap();
    assert_eq!(pinned_json["auth"]["source"], "pinned-platform-key");

    // 6. One-shot `--key sk-oneshot-override` beats pinned override!
    let oneshot_dry = Command::new(&bh_link)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["codex", "--key", "sk-oneshot-override", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(oneshot_dry.status.success());
    let oneshot_json: serde_json::Value = serde_json::from_slice(&oneshot_dry.stdout).unwrap();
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

    // 1. Unknown agent flag BEFORE `--` must exit 2 with actionable hint.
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

    // 2. Unexpected positional subcommand BEFORE `--` on `codex` must also exit 2 with hint.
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

    // 3. Non-launching command with non-empty `--` suffix must exit 2.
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
fn cli_rejects_removed_mount_subcommand_and_mount_flags() {
    let dir = TempDir::new().unwrap();
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");

    let rejected_invocations: &[&[&str]] = &[
        &["mount"],
        &["mount", "ls"],
        &["mount", "add", "/tmp"],
        &["mounts"],
        &["claude", "--mount", "/tmp"],
        &["claude", "--ro-mount", "/tmp"],
        &["codex", "--mount", "/tmp"],
        &["codex", "--ro-mount", "/tmp"],
        &["agy", "--mount", "/tmp"],
        &["grok", "--ro-mount", "/tmp"],
        &["berth", "launch", "--agent", "claude", "--mount", "/tmp"],
        &["berth", "launch", "--agent", "codex", "--ro-mount", "/tmp"],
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
            "removed mount CLI invocation `bh {:?}` must be rejected by CLI parser; stdout={}, stderr={}",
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

    // 1. Human `bh daemon status` when daemon is NOT running exits 0 cleanly.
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
    assert!(
        human_stdout.contains("not running"),
        "expected 'not running' in human daemon status, got:\n{human_stdout}"
    );

    // 2. JSON `bh daemon status --json` when daemon is NOT running exits 0 cleanly.
    let json_off = Command::new(ags_bin())
        .env("BERTH_STATE_DIR", &state_dir)
        .args(["--json", "daemon", "status"])
        .output()
        .unwrap();
    assert!(
        json_off.status.success(),
        "json daemon status failed: {}",
        String::from_utf8_lossy(&json_off.stderr)
    );
    let parsed_off: serde_json::Value = serde_json::from_slice(&json_off.stdout).unwrap();
    assert_eq!(parsed_off["running"], false);
    assert_eq!(parsed_off["active_sessions"], serde_json::json!([]));
    assert!(parsed_off.get("macos_nfs_mounted").is_none());
    assert!(parsed_off.get("macos_nfs_port").is_none());
    assert_eq!(parsed_off["cleaned_orphans"], 0);
    assert_eq!(parsed_off["cleaned_leases"], 0);

    // 3. `bh daemon stop --json` when NOT running exits 0 cleanly.
    let stop_off = Command::new(ags_bin())
        .env("BERTH_STATE_DIR", &state_dir)
        .args(["--json", "daemon", "stop"])
        .output()
        .unwrap();
    assert!(
        stop_off.status.success(),
        "daemon stop when not running failed: {}",
        String::from_utf8_lossy(&stop_off.stderr)
    );
    let parsed_stop_off: serde_json::Value = serde_json::from_slice(&stop_off.stdout).unwrap();
    assert_eq!(parsed_stop_off["running"], false);

    // 4. Spawn a live daemon via `connect_or_spawn`, inspect status (human + JSON), then stop it!
    #[cfg(unix)]
    {
        let _client = berth::daemon::connect_or_spawn(&state_dir, &ags_bin())
            .expect("connect_or_spawn must start berth __daemon");

        let json_on = Command::new(ags_bin())
            .env("BERTH_STATE_DIR", &state_dir)
            .args(["--json", "daemon", "status"])
            .output()
            .unwrap();
        assert!(
            json_on.status.success(),
            "json live daemon status failed: {}",
            String::from_utf8_lossy(&json_on.stderr)
        );
        let parsed_on: serde_json::Value = serde_json::from_slice(&json_on.stdout).unwrap();
        assert_eq!(parsed_on["running"], true);
        assert!(parsed_on["pid"].as_u64().unwrap_or(0) > 0);
        assert_eq!(parsed_on["active_sessions"], serde_json::json!([]));
        assert!(parsed_on.get("macos_nfs_mounted").is_none());
        assert!(parsed_on.get("macos_nfs_port").is_none());
        assert_eq!(parsed_on["cleaned_orphans"], 0);
        assert_eq!(parsed_on["cleaned_leases"], 0);

        let human_on = Command::new(ags_bin())
            .env("BERTH_STATE_DIR", &state_dir)
            .args(["daemon", "status"])
            .output()
            .unwrap();
        assert!(human_on.status.success());
        let human_on_out = String::from_utf8_lossy(&human_on.stdout);
        assert!(human_on_out.contains("berth daemon: running"), "got:\n{human_on_out}");
        assert!(human_on_out.contains("pid"), "got:\n{human_on_out}");
        assert!(human_on_out.contains("uptime"), "got:\n{human_on_out}");
        assert!(human_on_out.contains("active_sessions"), "got:\n{human_on_out}");
        assert!(!human_on_out.contains("macos_nfs"), "got:\n{human_on_out}");
        assert!(human_on_out.contains("cleaned_orphans"), "got:\n{human_on_out}");
        assert!(human_on_out.contains("cleaned_leases"), "got:\n{human_on_out}");

        let stop_on = Command::new(ags_bin())
            .env("BERTH_STATE_DIR", &state_dir)
            .args(["--json", "daemon", "stop"])
            .output()
            .unwrap();
        assert!(
            stop_on.status.success(),
            "daemon stop failed: {}",
            String::from_utf8_lossy(&stop_on.stderr)
        );
        let parsed_stop: serde_json::Value = serde_json::from_slice(&stop_on.stdout).unwrap();
        assert_eq!(parsed_stop["stopped"], true);

        // Wait briefly for daemon process to exit and clean up its socket.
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

    // Plant a real Claude session inside a Berth Sandbox cage home (not host $HOME!)
    // to verify multi-home discovery across `state_dir/cages/*/home/.claude/projects/...`.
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

    // 1. `bh ls -a --json` discovers the cage session and picks up the `away_summary` title!
    let ls_out = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["ls", "-a", "--json"])
        .output()
        .unwrap();
    assert!(
        ls_out.status.success(),
        "bh ls failed: {}",
        String::from_utf8_lossy(&ls_out.stderr)
    );
    let ls_json: serde_json::Value = serde_json::from_slice(&ls_out.stdout).unwrap();
    let sessions = ls_json["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1, "ls output: {ls_json}");
    assert_eq!(sessions[0]["session_id"], session_id);
    assert_eq!(sessions[0]["provider"], "claude-code");
    assert_eq!(sessions[0]["title"], "Rotate leaked key & harden cage");

    // 2. Register a local store (`bh store add backup local <dir>`) and verify `bh store ls`.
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
    assert!(
        add_store.status.success(),
        "bh store add failed: {}",
        String::from_utf8_lossy(&add_store.stderr)
    );

    // 3. `bh save <session_id> --store backup --json` saves redacted+zstd `.bhv1` snapshot.
    let save_out = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["save", session_id, "--store", "backup", "--json"])
        .output()
        .unwrap();
    assert!(
        save_out.status.success(),
        "bh save failed: {}",
        String::from_utf8_lossy(&save_out.stderr)
    );
    let save_stdout = String::from_utf8_lossy(&save_out.stdout);
    assert!(!save_stdout.contains(secret_token));
    let save_json: serde_json::Value = serde_json::from_str(&save_stdout).unwrap();
    let vault_id = save_json["saved"]["vault_id"].as_str().unwrap().to_string();
    assert!(save_json["saved"]["redacted"].as_bool().unwrap());
    assert!(save_json["saved"]["redacted_count"].as_i64().unwrap() >= 1);

    // 4. `bh save <session_id> --store backup --encrypt --passphrase test-pass --json` encrypts E2EE.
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
    assert!(
        enc_save.status.success(),
        "bh save --encrypt failed: {}",
        String::from_utf8_lossy(&enc_save.stderr)
    );
    let enc_json: serde_json::Value = serde_json::from_slice(&enc_save.stdout).unwrap();
    assert_eq!(enc_json["saved"]["encrypted"], true);

    // 5. `bh resume <vault_id> --to codex --workspace <ws> --dry-run --json` verifies cross-agent conversion!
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
    assert!(
        resume_dry.status.success(),
        "bh resume --to codex --dry-run failed: {}",
        String::from_utf8_lossy(&resume_dry.stderr)
    );
    let resume_json: serde_json::Value = serde_json::from_slice(&resume_dry.stdout).unwrap();
    assert_eq!(resume_json["source_provider"], "claude-code");
    assert_eq!(resume_json["target_agent"], "codex");
    assert_eq!(resume_json["dry_run"], true);

    // 6. `bh delete <vault_id> --store backup --json` tombstones cleanly.
    let del_out = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args(["delete", &vault_id, "--store", "backup", "--json"])
        .output()
        .unwrap();
    assert!(
        del_out.status.success(),
        "bh delete failed: {}",
        String::from_utf8_lossy(&del_out.stderr)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn cli_berth_bwrap_real_path_isolation_and_cage_discovery_e2e() {
    if !berth::sandbox::probe_sandbox_backend().available {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("canary_host_home_user");
    let xdg_config = home.join(".config");
    let xdg_state = home.join(".local/state");
    let repo_a = home.join("repoA");
    let repo_a_sub = repo_a.join("packages").join("api");
    let sibling_dir = home.join("shared-lib");
    for d in [&home, &xdg_config, &xdg_state, &repo_a_sub, &sibling_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::create_dir_all(repo_a.join(".git")).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::write(home.join(".claude/host-secret.txt"), "HOST_CLAUDE_ONLY").unwrap();
    fs::write(repo_a.join("root-marker.txt"), "ROOT_A_OK").unwrap();
    fs::write(sibling_dir.join("lib.txt"), "SIBLING_OK").unwrap();

    // Stub Berth Central answering lease acquire + release.
    let central = TcpListener::bind("127.0.0.1:0").unwrap();
    let central_addr = central.local_addr().unwrap();
    let _central_srv = thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for stream in central.incoming() {
            let Ok(mut s) = stream else { break };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            if head.starts_with("POST /api/v1/ags/leases") {
                let body = r#"{
                    "lease_id":"lease_proj_01",
                    "lease_token":"tok_proj_01",
                    "work_session_id":"ws_proj_01",
                    "account_id":902,
                    "expires_at":"2099-01-01T00:00:00Z",
                    "cage":{"cage_id":"cage_chi","gate_epoch":1,"timezone":"America/Chicago","country_code":"US","locale":"en_US.UTF-8","strict_mode":true},
                    "zone":{"zone_slug":"overseas","ingress_candidates":[{"node_id":"la-1","url":"http://127.0.0.1:9","weight":100}]}
                }"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            } else if head.starts_with("DELETE /api/v1/ags/leases/") {
                let body = r#"{"released":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        }
    });

    // Init with default `--isolation auto` (resolves to native `bwrap` on Linux).
    let init = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_CONFIG_DIR")
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .args([
            "init",
            "--url",
            &format!("http://{central_addr}"),
            "--key",
            "sk-proj-e2e",
            "--allow-insecure-http-for-tests",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init stderr: {}", String::from_utf8_lossy(&init.stderr));

    // 1) Real bwrap launch from ~/repoA/packages/api with unmodified `--add-dir <sibling_dir>`!
    let fake_cli = repo_a.join("fake-agent.sh");
    fs::write(
        &fake_cli,
        format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
{{
  echo "PWD=$(pwd)"
  echo "HOME=$HOME"
  echo "GEMINI_HOME=${{GEMINI_HOME:-}}"
  echo "ARGS=$*"
  echo "ROOT_MARKER=$(cat "{repo_a}/root-marker.txt")"
  echo "SIBLING_READ=$(cat "{sibling_dir}/lib.txt")"
  echo "SIBLING_WRITE=$(echo persisted > "{sibling_dir}/out.txt" && echo ok)"
  echo "HOST_CLAUDE_HIDDEN=$([ ! -e "$HOME/.claude/host-secret.txt" ] && echo yes || echo no)"
  echo "BERTH_CFG_HIDDEN=$([ ! -e "$HOME/.config/berth/berth.json" ] && echo yes || echo no)"
  echo "BERTH_STATE_HIDDEN=$([ -z "$(ls -A "$HOME/.local/state/berth" 2>/dev/null)" ] && echo yes || echo no)"
}} > "{repo_a}/proj-report.txt"
# Plant a Claude session transcript under `$HOME/.claude` (redirected to isolated cage home!).
mkdir -p "$HOME/.claude/projects/-tmp-repoA"
cat > "$HOME/.claude/projects/-tmp-repoA/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee.jsonl" <<'JSONL'
{{"type":"user","cwd":"{repo_a}","message":{{"role":"user","content":"route-a real-path cage discovery probe"}},"timestamp":"2026-11-28T00:00:00Z"}}
{{"type":"assistant","message":{{"role":"assistant","content":[{{"type":"text","text":"discovered"}}]}},"timestamp":"2026-11-28T00:00:01Z"}}
JSONL
"#,
            repo_a = repo_a.display(),
            sibling_dir = sibling_dir.display(),
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_cli, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let run_a = Command::new(ags_bin())
        .current_dir(&repo_a_sub)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_CONFIG_DIR")
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .env("AGENT_SESSION_CLAUDE_BINARY", &fake_cli)
        .env("GEMINI_HOME", home.join(".gemini-host-canary").to_str().unwrap())
        .args([
            "claude",
            "--",
            "--add-dir",
            sibling_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run_a.status.success(),
        "bwrap run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run_a.stdout),
        String::from_utf8_lossy(&run_a.stderr)
    );

    let canonical_sub = fs::canonicalize(&repo_a_sub).unwrap_or_else(|_| repo_a_sub.clone());
    let report = fs::read_to_string(repo_a.join("proj-report.txt")).unwrap();
    assert!(
        report.contains(&format!("PWD={}\n", canonical_sub.display())),
        "report:\n{report}"
    );
    assert!(
        report.contains(&format!("HOME={}\n", home.display())),
        "report:\n{report}"
    );
    assert!(
        report.contains(&format!("GEMINI_HOME={}/.gemini\n", home.display()))
            || report.contains("GEMINI_HOME=/tmp/.session-home/.gemini\n"),
        "report:\n{report}"
    );
    assert!(!report.contains(".local/state/berth/cages/"), "berth state path leaked:\n{report}");
    assert!(
        report.contains(&format!("ARGS=--add-dir {}\n", sibling_dir.display())),
        "report:\n{report}"
    );
    assert!(report.contains("ROOT_MARKER=ROOT_A_OK\n"), "report:\n{report}");
    assert!(report.contains("SIBLING_READ=SIBLING_OK\n"), "report:\n{report}");
    assert!(report.contains("SIBLING_WRITE=ok\n"), "report:\n{report}");
    assert!(report.contains("HOST_CLAUDE_HIDDEN=yes\n"), "report:\n{report}");
    assert!(report.contains("BERTH_CFG_HIDDEN=yes\n"), "report:\n{report}");
    assert!(report.contains("BERTH_STATE_HIDDEN=yes\n"), "report:\n{report}");
    assert_eq!(fs::read_to_string(sibling_dir.join("out.txt")).unwrap().trim(), "persisted");
    // Host `~/.claude` MUST remain untouched (AI state redirected strictly to isolated cage!).
    assert!(
        !home.join(".claude/projects").exists(),
        "guest writes to $HOME/.claude must NEVER pollute host home"
    );
    assert_eq!(
        fs::read_to_string(home.join(".claude/host-secret.txt")).unwrap(),
        "HOST_CLAUDE_ONLY"
    );

    // 2) Verify `bh ls --all --json` discovers the cage session under `cages/acct-902/home`!
    let ls_out = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_CONFIG_DIR")
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .args(["ls", "--all", "--json"])
        .output()
        .unwrap();
    assert!(ls_out.status.success(), "bh ls stderr: {}", String::from_utf8_lossy(&ls_out.stderr));
    let ls_str = String::from_utf8_lossy(&ls_out.stdout);
    assert!(
        ls_str.contains("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
        "bh ls must discover sessions inside cages/acct-902/home; got:\n{ls_str}"
    );

    let _ = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .args(["daemon", "stop", "--force"])
        .output();
}

#[cfg(target_os = "macos")]
#[test]
fn cli_macos_accepts_seatbelt_and_rejects_tz_overlay_and_strict() {
    let dir = TempDir::new().unwrap();
    let xdg_config = dir.path().join("config");
    let xdg_state = dir.path().join("state");

    for forbidden in ["tz-overlay", "strict"] {
        let out = Command::new(ags_bin())
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_STATE_HOME", &xdg_state)
            .args([
                "berth",
                "init",
                "--url",
                "https://berth.example.com",
                "--key",
                "sk-berth-test",
                "--isolation",
                forbidden,
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "macOS `bh berth init --isolation {forbidden}` must fail closed"
        );
    }

    // Native `seatbelt`, `auto`, and `sandbox` are accepted on macOS!
    for allowed in ["seatbelt", "auto", "sandbox"] {
        let ok = Command::new(ags_bin())
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_STATE_HOME", &xdg_state)
            .args([
                "berth",
                "init",
                "--url",
                "https://berth.example.com",
                "--key",
                "sk-berth-test",
                "--isolation",
                allowed,
            ])
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "macOS `bh berth init --isolation {allowed}` failed: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
    }

    // Opt-in `--isolation vm` remains accepted on Apple Silicon macOS.
    #[cfg(target_arch = "aarch64")]
    {
        let ok_vm = Command::new(ags_bin())
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_STATE_HOME", &xdg_state)
            .args([
                "berth",
                "init",
                "--url",
                "https://berth.example.com",
                "--key",
                "sk-berth-test",
                "--isolation",
                "vm",
            ])
            .output()
            .unwrap();
        assert!(
            ok_vm.status.success(),
            "Apple Silicon macOS `bh berth init --isolation vm` failed: {}",
            String::from_utf8_lossy(&ok_vm.stderr)
        );
    }
}

#[cfg(unix)]
#[test]
fn cli_pinned_codex_goal_merge_helper_ignores_parent_dir_replacement() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let codex_dir = home.join(".codex");
    let victim_dir = dir.path().join("victim");
    std::fs::create_dir_all(&codex_dir).unwrap();
    std::fs::create_dir_all(&victim_dir).unwrap();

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

    // Pin `.codex` directory descriptor BEFORE the attacker races renaming `$HOME/.codex`
    // to `.codex.moved` and replacing `$HOME/.codex` with a symlink to `victim_dir`!
    let dir_fd = berth::sandbox::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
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
        macos_lock_dirs: Vec::new(),
        verify_source_goal_id: None,
        verify_source_status: None,
        verify_source_updated_at_ms: None,
        output_path: None,
        macos_source_codex_dir: None,
        bwrap_source_lock_files: Vec::new(),
        bwrap_source_rel: Vec::new(),
    };

    #[cfg(target_os = "linux")]
    {
        // Phase 1: Attacker renames `.codex` -> `.codex.moved` and symlinks `.codex -> victim_dir`
        // BEFORE `bwrap --bind-fd 0 /db` launches -> bwrap bind-mounts the pinned inode at `/db`
        // inside an isolated `--tmpfs /` namespace and commits strictly to the original inode!
        let moved_dir = home.join(".codex.moved");
        std::fs::rename(&codex_dir, &moved_dir).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &codex_dir).unwrap();
        berth::rebind_continue::spawn_bwrap_pinned_codex_goal_merge(&ags_bin(), dir_fd, &payload)
            .expect("bwrap --bind-fd 0 /db pinned merge must follow pinned inode despite parent dir symlink swap");

        // Restore `.codex` and run Phase 2 under continuous concurrent rename+symlink swaps:
        // EVERY attempt MUST either commit strictly to the pinned inode OR fail closed
        // (`bwrap: Race condition binding dirfd`), and NEVER touch `victim_dir`!
        std::fs::remove_file(&codex_dir).unwrap();
        std::fs::rename(&moved_dir, &codex_dir).unwrap();

        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let codex_bg = codex_dir.clone();
        let moved_bg = home.join(".codex.moved");
        let victim_bg = victim_dir.clone();
        let racer = std::thread::spawn(move || {
            let mut swapped = false;
            while !stop_bg.load(Ordering::Relaxed) {
                if !swapped {
                    if std::fs::rename(&codex_bg, &moved_bg).is_ok() {
                        let _ = std::os::unix::fs::symlink(&victim_bg, &codex_bg);
                        swapped = true;
                    }
                } else {
                    let _ = std::fs::remove_file(&codex_bg);
                    if std::fs::rename(&moved_bg, &codex_bg).is_ok() {
                        swapped = false;
                    }
                }
                std::thread::yield_now();
            }
            if swapped {
                let _ = std::fs::remove_file(&codex_bg);
                let _ = std::fs::rename(&moved_bg, &codex_bg);
            }
        });

        let payload2 = berth::rebind_continue::PinnedCodexGoalMergePayload {
            thread_id: "thread-migrated-race".into(),
            goal_id: "g-mig-race".into(),
            ..payload.clone()
        };
        let mut race_attempts = 0usize;
        for _ in 0..40 {
            if let Ok(fd2) = berth::sandbox::open_dir_fd_pinned(&home, &[".codex"], false) {
                race_attempts += 1;
                // Under active rename/symlink swap, bwrap --bind-fd MUST either merge strictly
                // into the original pinned inode OR fail closed without touching victim_dir!
                let _ = berth::rebind_continue::spawn_bwrap_pinned_codex_goal_merge(
                    &ags_bin(),
                    fd2,
                    &payload2,
                );
                if race_attempts >= 4 {
                    break;
                }
            }
            std::thread::yield_now();
        }
        stop.store(true, Ordering::Relaxed);
        racer.join().unwrap();
        assert!(
            race_attempts >= 1,
            "Linux concurrent swap phase must execute at least one live bwrap merge attempt"
        );

        // Post-race deterministic merge MUST succeed cleanly, proving zero DB corruption!
        let payload3 = berth::rebind_continue::PinnedCodexGoalMergePayload {
            thread_id: "thread-migrated-post-race".into(),
            goal_id: "g-mig-post".into(),
            ..payload.clone()
        };
        let fd3 = berth::sandbox::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
        berth::rebind_continue::spawn_bwrap_pinned_codex_goal_merge(&ags_bin(), fd3, &payload3)
            .expect("post-race deterministic bwrap merge must succeed cleanly");

        let verify_orig = rusqlite::Connection::open(codex_dir.join("goals_1.sqlite")).unwrap();
        let mut orig_ids: Vec<String> = verify_orig
            .prepare("SELECT thread_id FROM thread_goals ORDER BY thread_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .flatten()
            .collect();
        orig_ids.sort();
        assert!(orig_ids.contains(&"thread-orig".to_string()));
        assert!(orig_ids.contains(&"thread-migrated".to_string()));
        assert!(orig_ids.contains(&"thread-migrated-post-race".to_string()));

        // R16/R17 Linux dual-mount `bwrap --bind-fd 0 /db --bind-fd 1 /srcdb` + source cage
        // `.cage-host-access.lock` exclusive flock serialization:
        // 1) When a separate OS process holds `LOCK_SH` on source `.cage-host-access.lock`
        //    (simulating a live concurrent source `bwrap` session!), helper withholds promotion!
        // 2) When source row was paused before promotion, helper withholds and leaves dst `paused`!
        // 3) When source lock is free and source row matches verbatim, helper holds BOTH
        //    `LOCK_EX` on source cage lock AND `BEGIN IMMEDIATE` on `/srcdb/goals_1.sqlite`
        //    across verification and `/db` COMMIT and promotes dst to `active`!
        use std::io::{BufRead, BufReader};
        let src_cage_root = dir.path().join("src-cage-r17");
        let src_home = src_cage_root.join("home");
        let src_codex = src_home.join(".codex");
        std::fs::create_dir_all(&src_codex).unwrap();
        let src_lock_dirs = berth::sandbox::cage_host_lock_dirs_for_home(&src_home).unwrap();
        seed(&src_codex.join("goals_1.sqlite"), "thread-promote-r16");
        {
            let sc = rusqlite::Connection::open(src_codex.join("goals_1.sqlite")).unwrap();
            sc.execute(
                "UPDATE thread_goals SET goal_id = 'g-r16', status = 'usage_limited', updated_at_ms = 2 WHERE thread_id = 'thread-promote-r16'",
                [],
            )
            .unwrap();
            let dc = rusqlite::Connection::open(codex_dir.join("goals_1.sqlite")).unwrap();
            dc.execute(
                "INSERT INTO thread_goals VALUES ('thread-promote-r16', 'g-r16', 'Seed', 'paused', NULL, 0, 0, 1, 2)",
                [],
            )
            .unwrap();
        }
        let promote_payload = berth::rebind_continue::PinnedCodexGoalMergePayload {
            thread_id: "thread-promote-r16".into(),
            goal_id: "g-r16".into(),
            objective: "Seed".into(),
            target_status: "active".into(),
            token_budget: None,
            tokens_used: 0,
            time_used: 0,
            created_ms: 1,
            updated_ms: 2,
            activate: true,
            expected_goal_id: Some("g-r16".into()),
            expected_status: Some("paused".into()),
            expected_updated_at_ms: Some(2),
            expected_full_row: None,
            require_existing_row: true,
            preserve_any_existing_row: false,
            macos_lock_dirs: Vec::new(),
            verify_source_goal_id: Some("g-r16".into()),
            verify_source_status: Some("usage_limited".into()),
            verify_source_updated_at_ms: Some(2),
            output_path: None,
            macos_source_codex_dir: None,
            bwrap_source_lock_files: Vec::new(),
            bwrap_source_rel: vec![".codex".into()],
        };

        // 1) Active cross-process source `bwrap` session holding LOCK_SH MUST block promotion!
        let src_lock_file = src_lock_dirs[0].join(".cage-host-access.lock");
        let mut src_holder = Command::new("/usr/bin/python3")
            .arg("-c")
            .arg("import fcntl, os, sys; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); fcntl.flock(fd, fcntl.LOCK_SH); print('LOCKED', flush=True); sys.stdin.read()")
            .arg(&src_lock_file)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawn source cage LOCK_SH holder");
        let mut lock_line = String::new();
        BufReader::new(src_holder.stdout.take().unwrap())
            .read_line(&mut lock_line)
            .unwrap();
        assert_eq!(lock_line.trim(), "LOCKED");

        let d_fd0 = berth::sandbox::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
        // Bind immutable `src_home` anchor (NOT `.codex`!) so helper acquires LOCK_EX BEFORE resolving `.codex`!
        let s_fd0 = berth::sandbox::open_dir_fd_pinned(&src_home, &[], false).unwrap();
        let withheld_locked = berth::rebind_continue::spawn_bwrap_pinned_codex_goal_merge_with_source(
            &ags_bin(),
            d_fd0,
            Some(s_fd0),
            &src_lock_dirs,
            &promote_payload,
        )
        .unwrap();
        assert!(
            withheld_locked.is_some(),
            "dual-mount bwrap helper MUST withhold promotion while a live source bwrap session holds LOCK_SH"
        );
        drop(src_holder.stdin.take());
        assert!(src_holder.wait().unwrap().success());

        // 2) Source `.codex` directory replaced AFTER opening `src_home` anchor FD and BEFORE
        //    helper acquires LOCK_EX: helper MUST resolve the NEW authoritative `.codex` under
        //    LOCK_EX (seeing `paused`) and withhold promotion!
        let d_fd_rep = berth::sandbox::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
        let s_fd_rep = berth::sandbox::open_dir_fd_pinned(&src_home, &[], false).unwrap();
        let src_codex_old = src_home.join(".codex.superseded");
        let src_codex_new = src_home.join(".codex.replacement");
        std::fs::create_dir_all(&src_codex_new).unwrap();
        seed(&src_codex_new.join("goals_1.sqlite"), "thread-promote-r16");
        {
            let sc_new = rusqlite::Connection::open(src_codex_new.join("goals_1.sqlite")).unwrap();
            sc_new
                .execute(
                    "UPDATE thread_goals SET goal_id = 'g-r16', status = 'paused', updated_at_ms = 99 WHERE thread_id = 'thread-promote-r16'",
                    [],
                )
                .unwrap();
        }
        std::fs::rename(&src_codex, &src_codex_old).unwrap();
        std::fs::rename(&src_codex_new, &src_codex).unwrap();
        let withheld_replaced_dir =
            berth::rebind_continue::spawn_bwrap_pinned_codex_goal_merge_with_source(
                &ags_bin(),
                d_fd_rep,
                Some(s_fd_rep),
                &src_lock_dirs,
                &promote_payload,
            )
            .unwrap();
        assert!(
            withheld_replaced_dir.is_some(),
            "helper resolving .codex AFTER LOCK_EX MUST see replacement .codex directory's paused row and withhold activation"
        );
        let dst_st_after_rep: String = rusqlite::Connection::open(codex_dir.join("goals_1.sqlite"))
            .unwrap()
            .query_row(
                "SELECT status FROM thread_goals WHERE thread_id = 'thread-promote-r16'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(dst_st_after_rep, "paused");

        // 3) Source lock free & authoritative `.codex` matches `(g-r16, usage_limited, 2)` -> promotes!
        {
            let sc = rusqlite::Connection::open(src_codex.join("goals_1.sqlite")).unwrap();
            sc.execute(
                "UPDATE thread_goals SET status = 'usage_limited', updated_at_ms = 2 WHERE thread_id = 'thread-promote-r16'",
                [],
            )
            .unwrap();
        }
        let d_fd2 = berth::sandbox::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
        let s_fd2 = berth::sandbox::open_dir_fd_pinned(&src_home, &[], false).unwrap();
        let ok_res = berth::rebind_continue::spawn_bwrap_pinned_codex_goal_merge_with_source(
            &ags_bin(),
            d_fd2,
            Some(s_fd2),
            &src_lock_dirs,
            &promote_payload,
        )
        .unwrap();
        assert!(ok_res.is_none(), "dual-mount bwrap helper must promote when locked source matches verbatim");
        let dst_st_after_ok: String = rusqlite::Connection::open(codex_dir.join("goals_1.sqlite"))
            .unwrap()
            .query_row(
                "SELECT status FROM thread_goals WHERE thread_id = 'thread-promote-r16'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(dst_st_after_ok, "active");
    }

    #[cfg(not(target_os = "linux"))]
    {
        // On macOS, verify ALL THREE invariants across real OS processes:
        // 1) For a genuine workspace-scoped cage (`<state>/cages/acct-77/ws-proj/home`),
        //    `berth-vz --cage-lock` (via `cage_host_lock_dir_for_home(&ws_cage.home_dir)`) and
        //    the host exclusive merge lock derive the IDENTICAL `.cage-host-access.lock` path!
        // 2) A SEPARATE OS child process holding `flock(LOCK_SH)` on that exact `--cage-lock`
        //    file (simulating `berth-vz` surviving launcher exit!) causes
        //    `try_acquire_cage_host_exclusive_lock` to fail closed cleanly across processes, AND
        // 3) Once that separate VM-owning process exits, the exclusive lock succeeds, a
        //    destination rollback journal carrying a SQLite super-journal trailer is rejected
        //    WITHOUT touching the host canary, and the clean `fchdir(stdin)` helper commits
        //    strictly to the pinned inode!
        use std::io::{BufRead, BufReader};
        let ws_cage_profile = berth::berth::LeaseCageProfile {
            cage_id: "cage-77".into(),
            gate_epoch: 1,
            timezone: "America/Chicago".into(),
            country_code: "US".into(),
            locale: "en_US.UTF-8".into(),
            accept_language: "en-US,en;q=0.9".into(),
            asn_class: "residential_isp".into(),
            strict_mode: true,
        };
        let ws_cage = berth::sandbox::prepare_account_cage_home_for_workspace_with_host_root(
            dir.path(),
            Some(77),
            &ws_cage_profile,
            Some("proj-r13"),
            Some(dir.path()),
        )
        .unwrap();
        let vm_lock_dir = berth::sandbox::cage_host_lock_dir_for_home(&ws_cage.home_dir).unwrap();
        assert_ne!(
            vm_lock_dir, ws_cage.root_dir,
            "workspace-scoped cage lock dir must be <acct>/ws-<id>, distinct from <acct> root_dir"
        );
        let vm_lock_file = vm_lock_dir.join(".cage-host-access.lock");
        let vz_args = berth::macos_vm::build_vz_runtime_args(
            dir.path(),
            &berth::macos_vm::MacosVmMeta::default(),
            dir.path(),
            berth::host_mounts::FileIdentity { dev: 1, ino: 2 },
            &ws_cage.home_dir,
            &vm_lock_file,
            dir.path(),
            41001,
            41002,
            &dir.path().join("console.log"),
            None,
            &[],
            None,
            None,
            0,
        );
        let lock_arg_pos = vz_args
            .iter()
            .position(|a| a == "--cage-lock")
            .expect("build_vz_runtime_args must pass --cage-lock");
        let lock_file = std::path::PathBuf::from(&vz_args[lock_arg_pos + 1]);
        assert_eq!(lock_file, vm_lock_file);

        let mut holder = Command::new("/usr/bin/python3")
            .arg("-c")
            .arg("import fcntl, os, sys; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); fcntl.flock(fd, fcntl.LOCK_SH); print('LOCKED', flush=True); sys.stdin.read()")
            .arg(&lock_file)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawn cross-process flock holder");
        let mut line = String::new();
        let mut reader = BufReader::new(holder.stdout.take().unwrap());
        reader.read_line(&mut line).expect("read LOCKED handshake");
        assert_eq!(line.trim(), "LOCKED", "child holder must confirm LOCK_SH acquired");

        let merge_lock_dirs =
            berth::sandbox::cage_host_lock_dirs_for_home(&ws_cage.home_dir).unwrap();
        assert_eq!(
            merge_lock_dirs.len(),
            2,
            "workspace-scoped cage must lock BOTH legacy R12 account dir and R13+ workspace dir"
        );
        assert!(
            berth::sandbox::try_acquire_cage_host_exclusive_lock(&merge_lock_dirs[1]).is_err(),
            "exclusive cage host lock on workspace-scoped cage must fail closed while separate VM-owning process holds --cage-lock"
        );
        // Release child process (closing stdin lets it exit and kernel drops its flock).
        drop(holder.stdin.take());
        let holder_status = holder.wait().expect("wait for flock holder exit");
        assert!(holder_status.success());

        // Verify surviving R12 account-level shared lock ALSO blocks child `__internal-merge-codex-goal`!
        let legacy_r12_lock_file = merge_lock_dirs[0].join(".cage-host-access.lock");
        let mut r12_holder = Command::new("/usr/bin/python3")
            .arg("-c")
            .arg("import fcntl, os, sys; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); fcntl.flock(fd, fcntl.LOCK_SH); print('LOCKED', flush=True); sys.stdin.read()")
            .arg(&legacy_r12_lock_file)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawn legacy R12 account flock holder");
        let mut r12_line = String::new();
        let mut r12_reader = BufReader::new(r12_holder.stdout.take().unwrap());
        r12_reader.read_line(&mut r12_line).expect("read R12 LOCKED");
        assert_eq!(r12_line.trim(), "LOCKED");

        let mut mac_payload = payload.clone();
        mac_payload.macos_lock_dirs = merge_lock_dirs.clone();
        let mac_payload_path = dir.path().join("mac-payload.json");
        berth::sandbox::write_private_file_0600(
            &mac_payload_path,
            &serde_json::to_vec(&mac_payload).unwrap(),
        )
        .unwrap();

        let blocked_fd = berth::sandbox::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
        let blocked_out = Command::new(ags_bin())
            .arg("__internal-merge-codex-goal")
            .arg(&mac_payload_path)
            .stdin(std::process::Stdio::from(blocked_fd))
            .output()
            .unwrap();
        assert!(
            !blocked_out.status.success(),
            "child merge helper MUST fail closed while a surviving R12 VM holds account-level LOCK_SH"
        );
        drop(r12_holder.stdin.take());
        assert!(r12_holder.wait().unwrap().success());

        // Empty macos_lock_dirs MUST fail closed on macOS!
        let empty_lock_payload_path = dir.path().join("empty-lock-payload.json");
        berth::sandbox::write_private_file_0600(
            &empty_lock_payload_path,
            &serde_json::to_vec(&payload).unwrap(),
        )
        .unwrap();
        let empty_fd = berth::sandbox::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
        let empty_out = Command::new(ags_bin())
            .arg("__internal-merge-codex-goal")
            .arg(&empty_lock_payload_path)
            .stdin(std::process::Stdio::from(empty_fd))
            .output()
            .unwrap();
        assert!(
            !empty_out.status.success(),
            "macOS child merge helper MUST refuse empty macos_lock_dirs"
        );

        // Destination rollback journal carrying a SQLite super-journal trailer MUST be rejected
        // by `__internal-merge-codex-goal` BEFORE opening SQLite read-write!
        let host_canary = dir.path().join("mac-dst-canary.txt");
        std::fs::write(&host_canary, b"\0\0\0\0").unwrap();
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
        std::fs::write(&evil_jpath, &evil_journal).unwrap();

        let evil_fd = berth::sandbox::open_dir_fd_pinned(&home, &[".codex"], false).unwrap();
        let evil_out = Command::new(ags_bin())
            .arg("__internal-merge-codex-goal")
            .arg(&mac_payload_path)
            .stdin(std::process::Stdio::from(evil_fd))
            .output()
            .unwrap();
        assert!(
            !evil_out.status.success(),
            "pinned helper MUST reject destination rollback journal carrying SQLite super-journal trailer"
        );
        assert_eq!(
            std::fs::read(&host_canary).unwrap(),
            b"\0\0\0\0",
            "host canary file must survive destination super-journal rejection byte-for-byte"
        );
        std::fs::remove_file(&evil_jpath).unwrap();

        let moved_dir = home.join(".codex.moved");
        std::fs::rename(&codex_dir, &moved_dir).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &codex_dir).unwrap();

        let out = Command::new(ags_bin())
            .arg("__internal-merge-codex-goal")
            .arg(&mac_payload_path)
            .stdin(std::process::Stdio::from(dir_fd))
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
    }

    // Victim DB behind the swapped `.codex` symlink MUST remain 100% untouched!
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

    // AGS_UPDATE_CHECK=0 must override persisted config to off!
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

    // Invalid mode and out-of-range interval must fail closed.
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

    // 1. `--check` reports update available without touching binary.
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

    // 2. `--version v2.2.0` rolls back / pins explicitly through the `bh` symlink.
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

    // Symlink `bh -> berth` remains intact and now runs the replaced binary!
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
                        // Deliberate latency to prove foreground `bh status` does NOT wait!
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

    // Part A: Notify mode caches latest version without replacing binary, then notifies once.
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
    // Second run must NOT repeat the same version notice.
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

    // Part B: Default Auto mode spawns detached background worker and exits fast without blocking!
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

    // Wait up to 5s for the detached background worker to atomically replace `berth_copy`.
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

#[cfg(unix)]
#[test]
fn cli_berth_allow_localhost_flag_and_dry_run_summary() {
    let probe = berth::sandbox::probe_sandbox_backend();
    if !probe.available {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let xdg_config = tmp.path().join("xdg-config");
    let xdg_state = tmp.path().join("xdg-state");
    let repo = home.join("projects/app");
    let extra_dir = home.join("libs/shared");
    for d in [&home, &xdg_config, &xdg_state, &repo, &extra_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let central = TcpListener::bind("127.0.0.1:0").unwrap();
    let central_addr = central.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let central_thread = thread::spawn(move || {
        let _ = central.set_nonblocking(true);
        while !stop_bg.load(Ordering::Relaxed) {
            match central.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let body = if head.starts_with("POST /api/v1/ags/leases") {
                        r#"{
                            "lease_id":"lease_dry_01",
                            "lease_token":"tok_dry_01",
                            "work_session_id":"ws_dry_01",
                            "account_id":915,
                            "expires_at":"2099-01-01T00:00:00Z",
                            "cage":{"cage_id":"cage_dry","gate_epoch":1,"timezone":"America/Chicago","country_code":"US","locale":"en_US.UTF-8","strict_mode":true},
                            "zone":{"zone_slug":"overseas","ingress_candidates":[{"node_id":"la-1","url":"http://127.0.0.1:9","weight":100}]}
                        }"#
                    } else {
                        r#"{"released":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let init = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_CONFIG_DIR")
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .args([
            "init",
            "--url",
            &format!("http://{central_addr}"),
            "--key",
            "sk-dry-e2e",
            "--allow-insecure-http-for-tests",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init: {}", String::from_utf8_lossy(&init.stderr));

    let expected_home = home.to_string_lossy().into_owned();
    let expected_cwd = fs::canonicalize(&repo)
        .unwrap_or_else(|_| repo.clone())
        .to_string_lossy()
        .into_owned();
    let expected_add_dir = extra_dir.to_string_lossy().into_owned();

    // 1) JSON dry-run with `--allow-localhost` and unmodified `-- --add-dir <host_path>` on top-level & berth launch.
    for args in [
        vec!["--json", "claude", "--allow-localhost", "--dry-run", "--", "--add-dir", extra_dir.to_str().unwrap()],
        vec!["--json", "codex", "--allow-localhost", "--dry-run", "--", "--add-dir", extra_dir.to_str().unwrap()],
        vec!["--json", "berth", "launch", "--agent", "grok", "--allow-localhost", "--dry-run", "--", "--add-dir", extra_dir.to_str().unwrap()],
    ] {
        let out = Command::new(ags_bin())
            .current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_STATE_HOME", &xdg_state)
            .env_remove("BERTH_STATE_DIR")
            .env_remove("AGENT_SESSION_STATE_DIR")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "bh {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["dry_run"], true);
        assert_eq!(v["allow_localhost"], true);
        assert_eq!(v["real_home"], expected_home);
        assert_eq!(v["workspace_dir"], expected_cwd);
        assert!(v["cage_home"].is_string());
        assert!(v.get("projection_kind").is_none());
        assert!(v.get("virtual_home").is_none());
        assert!(v.get("virtual_cwd").is_none());
        assert!(v["isolation_mode"].is_string());
        assert!(
            v["daemon_socket"]
                .as_str()
                .is_some_and(|s| s.ends_with("daemon-v2.sock"))
        );
        assert_eq!(
            v["agent_args"],
            serde_json::json!(["--add-dir", expected_add_dir])
        );
    }

    // 2) Human dry-run shows real_home, workspace_dir, cage_home, isolation_mode, daemon_socket.
    let human = Command::new(ags_bin())
        .current_dir(&repo)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .args(["agy", "--allow-localhost", "--dry-run"])
        .output()
        .unwrap();
    assert!(human.status.success(), "stderr: {}", String::from_utf8_lossy(&human.stderr));
    let human_out = String::from_utf8_lossy(&human.stdout);
    assert!(human_out.contains("real_home"), "got:\n{human_out}");
    assert!(human_out.contains("workspace_dir"), "got:\n{human_out}");
    assert!(human_out.contains("cage_home"), "got:\n{human_out}");
    assert!(!human_out.contains("projection_kind"), "got:\n{human_out}");
    assert!(!human_out.contains("virtual_home"), "got:\n{human_out}");
    assert!(!human_out.contains("virtual_cwd"), "got:\n{human_out}");
    assert!(human_out.contains("isolation_mode"), "got:\n{human_out}");
    assert!(human_out.contains("daemon_socket"), "got:\n{human_out}");
    assert!(human_out.contains("allow_localhost=true"), "got:\n{human_out}");

    // Dry-run MUST NOT auto-spawn the background daemon!
    let daemon_st = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .args(["--json", "daemon", "status"])
        .output()
        .unwrap();
    assert!(daemon_st.status.success());
    let daemon_v: serde_json::Value = serde_json::from_slice(&daemon_st.stdout).unwrap();
    assert_eq!(daemon_v["running"], false, "dry-run must not spawn berth __daemon");

    stop.store(true, Ordering::Relaxed);
    central_thread.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn cli_berth_linux_tty_passthrough_and_real_path_e2e() {
    let probe = berth::sandbox::probe_sandbox_backend();
    if !probe.available {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let xdg_config = tmp.path().join("xdg-config");
    let xdg_state = tmp.path().join("xdg-state");
    let repo = home.join("projects/pty-demo");
    let desktop = home.join("Desktop");
    for d in [&home, &xdg_config, &xdg_state, &repo.join(".git"), &desktop] {
        fs::create_dir_all(d).unwrap();
    }
    let ext_img = desktop.join("bug.png");
    fs::write(&ext_img, b"PNG_TEST_BYTES_123").unwrap();

    // Start local mock Berth Central.
    let central = TcpListener::bind("127.0.0.1:0").unwrap();
    let central_addr = central.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let central_thread = thread::spawn(move || {
        let _ = central.set_nonblocking(true);
        while !stop_bg.load(Ordering::Relaxed) {
            match central.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let body = if head.starts_with("POST /api/v1/ags/leases") {
                        r#"{
                            "lease_id":"lease_pty_01",
                            "lease_token":"tok_pty_01",
                            "work_session_id":"ws_pty_01",
                            "account_id":916,
                            "expires_at":"2099-01-01T00:00:00Z",
                            "cage":{"cage_id":"cage_pty","gate_epoch":1,"timezone":"America/Chicago","country_code":"US","locale":"en_US.UTF-8","strict_mode":true},
                            "zone":{"zone_slug":"overseas","ingress_candidates":[{"node_id":"la-1","url":"http://127.0.0.1:9","weight":100}]}
                        }"#
                    } else {
                        r#"{"released":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let init = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .args([
            "init",
            "--url",
            &format!("http://{central_addr}"),
            "--key",
            "sk-pty-e2e",
            "--allow-insecure-http-for-tests",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init: {}", String::from_utf8_lossy(&init.stderr));

    // Phase 1: Native TTY passthrough, real-path isolation (no `/workspace` island,
    // no `Ctrl+]` mount prompt), `SIGWINCH` resize visibility, and verbatim pasted paths.
    let fake_cli = repo.join("fake-pty-cli.py");
    fs::write(
        &fake_cli,
        r#"#!/usr/bin/env python3
import fcntl, os, struct, sys, termios

is_tty = os.isatty(0)
ctty_ok = False
try:
    fd = os.open("/dev/tty", os.O_RDWR)
    os.close(fd)
    ctty_ok = True
except Exception as e:
    ctty_ok = f"ERR:{e}"

sys.stdout.write("GUEST_READY\n")
sys.stdout.flush()

line1 = sys.stdin.readline().replace("\x1b[200~", "").replace("\x1b[201~", "").strip()
line2 = sys.stdin.readline().replace("\x1b[200~", "").replace("\x1b[201~", "").strip()

rows, cols = struct.unpack("HH", fcntl.ioctl(0, termios.TIOCGWINSZ, b"\x00" * 8)[:4])

guest_path = line1.split()[0] if line1 else ""
file_body = ""
if guest_path and os.path.exists(guest_path):
    with open(guest_path, "rb") as f:
        file_body = f.read().decode("utf-8", errors="replace")

with open("pty-report.txt", "w", encoding="utf-8") as out:
    out.write(f"ISATTY={is_tty}\n")
    out.write(f"CTTY_OK={ctty_ok}\n")
    out.write(f"PWD={os.getcwd()}\n")
    out.write(f"HOME={os.environ.get('HOME', '')}\n")
    out.write(f"WORKSPACE_EXISTS={os.path.exists('/workspace')}\n")
    out.write(f"WINSIZE={rows}x{cols}\n")
    out.write(f"LINE1={line1}\n")
    out.write(f"LINE2={line2}\n")
    out.write(f"FILE_BODY={file_body}\n")
"#,
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_cli, fs::Permissions::from_mode(0o755)).unwrap();
    }

    use rustix::pty::{OpenptFlags, ioctl_tiocgptpeer, openpt, unlockpt};
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let outer_master = openpt(flags).unwrap();
    unlockpt(&outer_master).unwrap();
    let outer_slave = ioctl_tiocgptpeer(&outer_master, flags).unwrap();
    let s_in = rustix::io::dup(&outer_slave).unwrap();
    let s_out = rustix::io::dup(&outer_slave).unwrap();
    let s_err = rustix::io::dup(&outer_slave).unwrap();

    let mut child = Command::new(ags_bin())
        .current_dir(&repo)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("AGENT_SESSION_STATE_DIR", &xdg_state)
        .env("AGENT_SESSION_CLAUDE_BINARY", &fake_cli)
        .args(["claude"])
        .stdin(Stdio::from(s_in))
        .stdout(Stdio::from(s_out))
        .stderr(Stdio::from(s_err))
        .spawn()
        .unwrap();
    drop(outer_slave);

    let cur_fl = rustix::fs::fcntl_getfl(&outer_master).unwrap();
    rustix::fs::fcntl_setfl(&outer_master, cur_fl | rustix::fs::OFlags::NONBLOCK).unwrap();

    let mut captured = Vec::new();
    let mut sent_inputs = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut rbuf = [0u8; 4096];
    while std::time::Instant::now() < deadline {
        match rustix::io::read(&outer_master, &mut rbuf) {
            Ok(0) => break,
            Ok(n) => {
                captured.extend_from_slice(&rbuf[..n]);
                if !sent_inputs && String::from_utf8_lossy(&captured).contains("GUEST_READY") {
                    sent_inputs = true;
                    // Resize outer PTY and signal SIGWINCH to verify window-size propagation.
                    let _ = rustix::termios::tcsetwinsize(
                        &outer_master,
                        rustix::termios::Winsize {
                            ws_row: 42,
                            ws_col: 132,
                            ws_xpixel: 0,
                            ws_ypixel: 0,
                        },
                    );
                    if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
                        let _ = rustix::process::kill_process(pid, rustix::process::Signal::WINCH);
                    }
                    thread::sleep(Duration::from_millis(120));

                    // Paste 1: mixed Chinese + real host path -> forwarded verbatim (zero paste rewriting).
                    let paste1 = format!("\x1b[200~{} 帮我看这个图\x1b[201~\r", ext_img.display());
                    let _ = rustix::io::write(&outer_master, paste1.as_bytes());
                    thread::sleep(Duration::from_millis(120));

                    // Verify `Ctrl+]` does NOT open a legacy mount prompt (forwarded cleanly).
                    let _ = rustix::io::write(&outer_master, b"\x1dDONE_MARKER\r");
                }
            }
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                if let Some(_st) = child.try_wait().unwrap() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(rustix::io::Errno::IO) => break,
            Err(e) => panic!("outer PTY read error: {e}"),
        }
    }
    let st = child.wait().unwrap();
    let transcript = String::from_utf8_lossy(&captured);
    assert!(st.success(), "bh claude PTY child failed ({st}):\n{transcript}");
    assert!(
        !transcript.contains("press Ctrl+] to attach"),
        "legacy Ctrl+] mount prompt must be removed:\n{transcript}"
    );

    let canonical_repo = fs::canonicalize(&repo).unwrap_or_else(|_| repo.clone());
    let report = fs::read_to_string(repo.join("pty-report.txt")).unwrap();
    assert!(report.contains("ISATTY=True\n"), "report:\n{report}");
    assert!(
        report.contains(&format!("PWD={}\n", canonical_repo.display())),
        "expected real cwd inside bwrap:\n{report}"
    );
    assert!(
        report.contains(&format!("HOME={}\n", home.display())),
        "report:\n{report}"
    );
    assert!(
        report.contains("WORKSPACE_EXISTS=False\n"),
        "no /workspace island should exist in Route A real-path isolation:\n{report}"
    );
    assert!(
        report.contains("WINSIZE=42x132\n"),
        "window resize must be visible on guest TTY:\n{report}"
    );
    assert!(
        report.contains(&format!("LINE1={} 帮我看这个图\n", ext_img.display())),
        "mixed paste must pass real host path through verbatim:\n{report}"
    );
    assert!(
        report.contains("DONE_MARKER\n"),
        "Ctrl+] must not hijack input into a mount prompt:\n{report}"
    );
    assert!(report.contains("FILE_BODY=PNG_TEST_BYTES_123\n"), "report:\n{report}");

    // Phase 2: SIGTERM sent to `bh` while running under a TTY MUST leave host termios clean!
    let sleeper_cli = repo.join("fake-pty-sleeper.py");
    fs::write(
        &sleeper_cli,
        r#"#!/usr/bin/env python3
import sys, time
sys.stdout.write("TERM_READY\n")
sys.stdout.flush()
time.sleep(30)
"#,
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sleeper_cli, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let outer_master2 = openpt(flags).unwrap();
    unlockpt(&outer_master2).unwrap();
    let outer_slave2 = ioctl_tiocgptpeer(&outer_master2, flags).unwrap();
    let before_termios = rustix::termios::tcgetattr(&outer_slave2).unwrap();
    assert!(
        before_termios
            .local_modes
            .contains(rustix::termios::LocalModes::ICANON),
        "fresh PTY slave should start in canonical mode"
    );
    let s2_in = rustix::io::dup(&outer_slave2).unwrap();
    let s2_out = rustix::io::dup(&outer_slave2).unwrap();
    let s2_err = rustix::io::dup(&outer_slave2).unwrap();

    let mut child2 = Command::new(ags_bin())
        .current_dir(&repo)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("AGENT_SESSION_STATE_DIR", &xdg_state)
        .env("AGENT_SESSION_CLAUDE_BINARY", &sleeper_cli)
        .args(["claude"])
        .stdin(Stdio::from(s2_in))
        .stdout(Stdio::from(s2_out))
        .stderr(Stdio::from(s2_err))
        .spawn()
        .unwrap();

    let cur_fl2 = rustix::fs::fcntl_getfl(&outer_master2).unwrap();
    rustix::fs::fcntl_setfl(&outer_master2, cur_fl2 | rustix::fs::OFlags::NONBLOCK).unwrap();

    let mut captured2 = Vec::new();
    let mut ready_seen = false;
    let ready_deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < ready_deadline {
        match rustix::io::read(&outer_master2, &mut rbuf) {
            Ok(0) => break,
            Ok(n) => {
                captured2.extend_from_slice(&rbuf[..n]);
                if String::from_utf8_lossy(&captured2).contains("TERM_READY") {
                    ready_seen = true;
                    break;
                }
            }
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                if child2.try_wait().unwrap().is_some() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
    assert!(
        ready_seen,
        "sleeper guest did not reach TERM_READY:\n{}",
        String::from_utf8_lossy(&captured2)
    );

    if let Some(pid2) = rustix::process::Pid::from_raw(child2.id() as i32) {
        rustix::process::kill_process(pid2, rustix::process::Signal::TERM).unwrap();
    }
    let _ = child2.wait().unwrap();

    let after_termios = rustix::termios::tcgetattr(&outer_slave2).unwrap();
    assert!(
        after_termios
            .local_modes
            .contains(rustix::termios::LocalModes::ICANON),
        "SIGTERM must cleanly restore host PTY ICANON mode"
    );
    assert!(
        after_termios
            .local_modes
            .contains(rustix::termios::LocalModes::ECHO),
        "SIGTERM must cleanly restore host PTY ECHO mode"
    );

    let _ = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("AGENT_SESSION_STATE_DIR", &xdg_state)
        .args(["daemon", "stop", "--force"])
        .output();

    stop.store(true, Ordering::Relaxed);
    central_thread.join().unwrap();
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

    // 1. `bh tools list --json` reports unconfigured cleanly.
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

    // 2. Write a valid Berth config + tools.toml with a registered peer.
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

    // 3. Unregistered `--allow-mh` MUST fail closed BEFORE touching network.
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

    // 4. Fleet Dev + `--allow-localhost` MUST fail closed locally BEFORE leasing.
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

    // 5. `bh tools set-mode strict-read-only` and `bh tools revoke siat63`.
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
        &["__tool-mh", "ssh", "-A", "siat63", "id"],
        &["__tool-mh", "ssh", "-T", "siat63"],
        &["__tool-mh", "cp", "-r", "./dir", "siat63:/tmp/"],
        &["__tool-mh", "cp", "a:/tmp/x", "b:/tmp/y"],
        &["__tool-mh", "cp", "./a", "./b"],
    ];
    for args in cases {
        let out = Command::new(ags_bin()).args(*args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected failure for {args:?}, stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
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

#[cfg(target_os = "linux")]
#[test]
fn cli_bwrap_live_tool_broker_uds_and_zero_egress_e2e() {
    if !berth::sandbox::probe_sandbox_backend().available {
        return;
    }
    let tmp = TempDir::new().unwrap();
    let real_home = tmp.path().join("home");
    let ws = real_home.join("proj");
    let state_dir = tmp.path().join("state");
    let config_dir = tmp.path().join("config");
    let bridge_dir = tmp.path().join("bridge");
    let tools_bin = bridge_dir.join("tools-bin");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&tools_bin).unwrap();

    let mh_shim = tools_bin.join("mh");
    fs::write(&mh_shim, "#!/bin/sh\nexec /run/berth/bh __tool-mh \"$@\"\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&mh_shim, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&tools_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut active_peers = std::collections::BTreeMap::new();
    active_peers.insert(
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
            max_session_seconds: 300,
            idle_timeout_seconds: 120,
            max_file_bytes: 1024 * 1024,
            max_session_transfer_bytes: 4 * 1024 * 1024,
            remote_path_prefixes: Vec::new(),
        },
    );
    let policy = berth::tool_policy::SessionToolPolicy {
        session_id: "e2e-bwrap-tools".to_string(),
        account_key: "acct-901".to_string(),
        mode: berth::tool_policy::ToolsMode::FleetDev,
        workspace_root: ws.clone(),
        cp_workspace_allowed: true,
        active_peers,
        meshharbor_auto: None,
        effective_tool_ops: berth::tool_policy::default_fleet_dev_ops(),
        global_denied_ops: std::collections::BTreeSet::new(),
        global_denied_peers: Vec::new(),
        denied_local_paths: vec![config_dir.clone(), state_dir.clone()],
        max_concurrent_ops: 4,
    };

    let sock_path = bridge_dir.join("tools.sock");
    let token_path = bridge_dir.join("tools.token");
    let mut broker = berth::tool_broker::ToolBrokerHandle::start(
        policy,
        berth::tool_broker::BrokerTransportConfig::UnixSocket {
            sock_path: sock_path.clone(),
            token_path: token_path.clone(),
        },
    )
    .unwrap();

    let cage = berth::berth::LeaseCageProfile {
        cage_id: "cage-901".into(),
        gate_epoch: 1,
        timezone: "America/Chicago".into(),
        country_code: "US".into(),
        locale: "en_US.UTF-8".into(),
        accept_language: "en-US,en;q=0.9".into(),
        asn_class: "residential_isp".into(),
        strict_mode: true,
    };
    let acct = berth::sandbox::prepare_account_cage_home(&state_dir, Some(901), &cage).unwrap();
    let bh_exe = ags_bin();
    let built = berth::sandbox::build_bwrap_args_real_paths(&berth::sandbox::RealPathBwrapArgsSpec {
        real_home: &real_home,
        workspace_dir: &ws,
        workspace_root: Some(&ws),
        is_wsl: false,
        wsl_drives: &std::collections::BTreeMap::new(),
        wsl_win_profile: None,
        linux_data_roots: &[],
        berth_config_dir: &config_dir,
        berth_state_dir: &state_dir,
        use_dev_userns: false,
        account_home: &acct,
        cage_tz: "America/Chicago",
        bridge_dir: &bridge_dir,
        bh_exe: &bh_exe,
        shim_port: 41011,
        proxy_port: 41012,
        agent: "claude",
        stock_bin: std::path::Path::new("/bin/sh"),
        agent_args: &[],
        ext_dirs: &[],
        win_bridge_mounts: None,
        tool_broker_mounts: Some((&sock_path, &token_path, &tools_bin)),
    });

    let sep_idx = built.args.iter().position(|a| a == "--").unwrap();
    let mut bwrap_args = built.args[..sep_idx].to_vec();
    let script = format!(
        "set -e; \
         export PATH='{tool_bin}:/usr/bin:/bin'; \
         [ \"$(command -v mh)\" = '{tool_bin}/mh' ]; \
         [ ! -e /run/meshharbor/meshharbor.sock ]; \
         [ ! -e /etc/meshharbor ]; \
         mh --help >/dev/null; \
         if mh ssh -o ProxyCommand=id siat63 2>/tmp/e1; then exit 91; fi; \
         if mh describe unauthorized-host 2>/tmp/e2; then exit 92; fi; \
         grep -q 'TARGET_NOT_ALLOWED' /tmp/e2; \
         if grep -Fq '{bridge}' /tmp/e2; then exit 93; fi; \
         if python3 -c \"import socket; s=socket.socket(); s.settimeout(1); s.connect(('1.1.1.1', 443))\" 2>/dev/null; then exit 94; fi",
        tool_bin = berth::tool_broker::GUEST_TOOL_BIN_DIR,
        bridge = bridge_dir.display(),
    );
    bwrap_args.extend(["--".into(), "sh".into(), "-c".into(), script.into()]);

    let bwrap = which::which("bwrap").unwrap();
    let out = Command::new(bwrap).args(&bwrap_args).output().unwrap();
    broker.shutdown();

    assert!(
        out.status.success(),
        "live bwrap tool broker e2e failed: status={:?}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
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

    // 1) Enable MeshHarbor with auto-discovery + deny cp_upload + deny home-router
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

    // 2) Add another denied op via `deny-op` and restore `cp_upload` via `allow-op`
    let out = run(&["tools", "deny-op", "ssh_pty"]);
    assert!(out.status.success(), "deny-op failed: {}", String::from_utf8_lossy(&out.stderr));
    let out = run(&["tools", "allow-op", "cp_upload"]);
    assert!(out.status.success(), "allow-op failed: {}", String::from_utf8_lossy(&out.stderr));

    // 3) Deny another peer and un-deny `home-router` via `allow-peer`
    let out = run(&["tools", "deny-peer", "prod-db"]);
    assert!(out.status.success(), "deny-peer failed: {}", String::from_utf8_lossy(&out.stderr));
    let out = run(&["tools", "allow-peer", "home-router"]);
    assert!(out.status.success(), "allow-peer failed: {}", String::from_utf8_lossy(&out.stderr));

    // 4) Restrict allowlist with `allow-peer --only siat63`
    let out = run(&["tools", "allow-peer", "--only", "siat63"]);
    assert!(out.status.success(), "allow-peer --only failed: {}", String::from_utf8_lossy(&out.stderr));

    // 5) Inspect via `tools list --json`
    let out = run(&["tools", "list", "--json"]);
    assert!(out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mh = &listed["config"]["meshharbor"];
    assert_eq!(mh["enabled"], true);
    assert_eq!(mh["auto_discover"], true);
    assert_eq!(mh["denied_ops"], serde_json::json!(["ssh_pty"]));
    assert_eq!(mh["denied_peers"], serde_json::json!(["prod-db"]));
    assert_eq!(mh["allowed_peers"], serde_json::json!(["siat63"]));

    // 6) Clear allowlist back to all non-denied peers via `allow-peer --all`
    let out = run(&["tools", "allow-peer", "--all"]);
    assert!(out.status.success());

    // 7) Disable MeshHarbor tool
    let out = run(&["tools", "disable", "mh"]);
    assert!(out.status.success());
    let out = run(&["tools", "list", "--json"]);
    assert!(out.status.success());
    let listed2: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed2["config"]["meshharbor"]["enabled"], false);
    assert_eq!(listed2["config"]["meshharbor"]["allowed_peers"], serde_json::json!([]));

    // 8) Unknown tool name rejected fail-closed
    let bad = run(&["tools", "enable", "docker"]);
    assert!(!bad.status.success());

    // 9) P2-6 & P2-1: `enable --mode off` and empty `--allow-peer ""` / `--deny-peer ","` rejected fail-closed
    assert!(!run(&["tools", "enable", "mh", "--mode", "off"]).status.success());
    assert!(!run(&["tools", "enable", "mh", "--allow-peer", " , "]).status.success());
    assert!(!run(&["tools", "enable", "mh", "--deny-peer", ""]).status.success());

    // 10) P1-4 & P1-5: `allow-peer --only` REPLACES allowed_peers, and denying the sole allowlisted peer
    //     MUST NOT empty `allowed_peers` (which would open unrestricted discovery!).
    assert!(run(&["tools", "enable", "mh", "--allow-peer", "alpha"]).status.success());
    assert!(run(&["tools", "allow-peer", "--only", "beta"]).status.success());
    let listed3: serde_json::Value =
        serde_json::from_slice(&run(&["tools", "list", "--json"]).stdout).unwrap();
    assert_eq!(listed3["config"]["meshharbor"]["allowed_peers"], serde_json::json!(["beta"]));

    // Deny the sole allowlisted peer `beta`: `allowed_peers` MUST remain `["beta"]` (NOT `[]`!).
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

    // Overlapping `enable --allow-peer gamma --deny-peer gamma`: deny wins and allowlist stays `["gamma"]`.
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

    // 11) P1-7: `revoke` under `auto_discover = true` preserves removed peer's immutable agent_id in denied_peers.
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

    // 12) P1-6: First-time `allow-op status` on a fresh config dir keeps mode=off, auto_discover=false,
    //     and sets allowed_ops strictly to ["status"] (never enables unrestricted discovery!).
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

    // 13) Round 2 P1-1: `enable mh --ops all` & `enable mh --allow-peer ...` MUST preserve
    //     existing `denied_ops` and `denied_peers` (only `allow-op`/`allow-peer` clear denials).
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

    // 14) Round 2 P2-3: `tools list --json` derives `effective_active` from resolved session policy
    //     (a config with ONLY a `default_enabled = false` pin and `auto_discover = false` is NOT active!).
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

#[cfg(unix)]
#[test]
fn cli_auto_host_sessions_flag_and_env_opt_out_reflected_in_dry_run_json() {
    let probe = berth::sandbox::probe_sandbox_backend();
    if !probe.available {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let xdg_config = tmp.path().join("xdg-config");
    let xdg_state = tmp.path().join("xdg-state");
    let repo = home.join("projects/sync-test");
    for d in [&home, &xdg_config, &xdg_state, &repo] {
        fs::create_dir_all(d).unwrap();
    }

    let central = TcpListener::bind("127.0.0.1:0").unwrap();
    let central_addr = central.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let central_thread = thread::spawn(move || {
        let _ = central.set_nonblocking(true);
        while !stop_bg.load(Ordering::Relaxed) {
            match central.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let body = if head.starts_with("POST /api/v1/ags/leases") {
                        r#"{
                            "lease_id":"lease_sync_01",
                            "lease_token":"tok_sync_01",
                            "work_session_id":"ws_sync_01",
                            "account_id":922,
                            "expires_at":"2099-01-01T00:00:00Z",
                            "cage":{"cage_id":"cage_sync","gate_epoch":1,"timezone":"UTC","country_code":"US","locale":"en_US.UTF-8","strict_mode":true},
                            "zone":{"zone_slug":"overseas","ingress_candidates":[{"node_id":"la-1","url":"http://127.0.0.1:9","weight":100}]}
                        }"#
                    } else {
                        r#"{"released":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let init = Command::new(ags_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env_remove("BERTH_CONFIG_DIR")
        .env_remove("BERTH_STATE_DIR")
        .env_remove("AGENT_SESSION_STATE_DIR")
        .args([
            "init",
            "--url",
            &format!("http://{central_addr}"),
            "--key",
            "sk-sync-e2e",
            "--allow-insecure-http-for-tests",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "init: {}", String::from_utf8_lossy(&init.stderr));

    let run_dry = |args: &[&str], env_opt_out: Option<&str>| -> serde_json::Value {
        let mut cmd = Command::new(ags_bin());
        cmd.current_dir(&repo)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_STATE_HOME", &xdg_state)
            .env_remove("BERTH_STATE_DIR")
            .env_remove("AGENT_SESSION_STATE_DIR")
            .env_remove("BERTH_AUTO_IMPORT_HOST_SESSIONS");
        if let Some(val) = env_opt_out {
            cmd.env("BERTH_AUTO_IMPORT_HOST_SESSIONS", val);
        }
        let out = cmd.args(args).output().unwrap();
        assert!(
            out.status.success(),
            "bh {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    // Default enabled across top-level launch commands and legacy `berth launch`
    for args in [
        vec!["--json", "claude", "--dry-run"],
        vec!["--json", "codex", "--dry-run"],
        vec!["--json", "agy", "--dry-run"],
        vec!["--json", "grok", "--dry-run"],
        vec!["--json", "berth", "launch", "--agent", "claude", "--dry-run"],
    ] {
        let v = run_dry(&args, None);
        assert_eq!(v["dry_run"], true);
        assert_eq!(v["auto_host_sessions"], true, "expected default true for {args:?}");
    }

    // Explicit `--no-host-sessions` disables auto sync
    for args in [
        vec!["--json", "claude", "--no-host-sessions", "--dry-run"],
        vec!["--json", "codex", "--no-host-sessions", "--dry-run"],
        vec!["--json", "grok", "--no-host-sessions", "--dry-run"],
        vec![
            "--json",
            "berth",
            "launch",
            "--agent",
            "codex",
            "--no-host-sessions",
            "--dry-run",
        ],
    ] {
        let v = run_dry(&args, None);
        assert_eq!(
            v["auto_host_sessions"], false,
            "expected false with --no-host-sessions for {args:?}"
        );
    }

    // `BERTH_AUTO_IMPORT_HOST_SESSIONS=0` disables auto sync without CLI flag
    let v_env = run_dry(&["--json", "claude", "--dry-run"], Some("0"));
    assert_eq!(v_env["auto_host_sessions"], false);

    stop.store(true, Ordering::Relaxed);
    central_thread.join().unwrap();
}
