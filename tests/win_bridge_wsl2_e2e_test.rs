//! Live WSL2 end-to-end verification of the controlled Windows AppContainer bridge (`winexec`).
//!
//! Runs automatically on live WSL2 Linux hosts where `bwrap` and Windows interop are present;
//! cleanly no-ops on non-WSL Linux, macOS, and Windows.

#[cfg(target_os = "linux")]
#[test]
fn wsl2_bwrap_win_bridge_e2e_gates_and_kernel_isolation() {
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    if !berth::win_bridge::is_live_wsl2_interop_available() {
        return;
    }
    let probe = berth::sandbox::probe_sandbox_backend();
    if !probe.available {
        return;
    }
    let bwrap = which::which("bwrap").expect("bwrap available");
    let berth_bin = std::env::var_os("BERTH_E2E_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_berth")));
    assert!(
        berth_bin.is_file(),
        "berth binary missing: {}",
        berth_bin.display()
    );

    let state_tmp = tempfile::TempDir::new().unwrap();

    // 1. Lazy zero-overhead start/stop on ext4 workspace (ZERO Windows interop until first `winexec`!).
    let ext4_lazy_tmp = tempfile::TempDir::new().unwrap();
    let lazy_state_tmp = tempfile::TempDir::new().unwrap();
    let lazy_t0 = Instant::now();
    let mut wb_lazy =
        berth::win_bridge::WinBridgeHandle::start(berth::win_bridge::WinBridgeConfig {
            account_key: "e2e-ext4-lazy".into(),
            workspace_root: ext4_lazy_tmp.path().to_path_buf(),
            real_home: dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root")),
            state_dir: lazy_state_tmp.path().to_path_buf(),
            cage_hostname: "dev-e2e123".into(),
            cage_timezone: "America/Chicago".into(),
            cage_locale: "en_US.UTF-8".into(),
            extra_secrets: vec![],
            writable_ext_dirs: vec![],
            pinned_writable_ext_dev_inos: vec![],
            pinned_workspace_fd: None,
        })
        .expect("lazy WinBridgeHandle::start on ext4 MUST succeed immediately");
    assert!(
        lazy_t0.elapsed() < Duration::from_millis(500),
        "lazy WinBridgeHandle::start took unexpectedly long: {:?}",
        lazy_t0.elapsed()
    );
    assert!(
        !lazy_state_tmp
            .path()
            .join("win-bridge/sessions.json")
            .exists(),
        "lazy start() MUST NOT spawn Windows init or write sessions.json before first winexec"
    );
    let lazy_stop_t0 = Instant::now();
    wb_lazy.stop();
    assert!(
        lazy_stop_t0.elapsed() < Duration::from_millis(500),
        "lazy stop() without winexec took unexpectedly long: {:?}",
        lazy_stop_t0.elapsed()
    );
    assert!(
        !lazy_state_tmp
            .path()
            .join("win-bridge/sessions.json")
            .exists(),
        "lazy stop() without winexec MUST NOT touch Windows or sessions.json"
    );

    // 2. Query Windows host metadata & create a real NTFS workspace under %TEMP%.
    let win_temp_out = Command::new("/mnt/c/Windows/System32/cmd.exe")
        .args([
            "/d",
            "/c",
            "echo %TEMP%&echo %USERPROFILE%&echo %USERNAME%&echo %COMPUTERNAME%&echo %LOCALAPPDATA%",
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .output()
        .expect("query Windows host metadata");
    assert!(win_temp_out.status.success());
    let meta_lines: Vec<String> = String::from_utf8_lossy(&win_temp_out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .collect();
    let win_temp = &meta_lines[0];
    let real_username = &meta_lines[2];
    let real_computername = &meta_lines[3];
    let win_localappdata = &meta_lines[4];

    let wslpath_w = |p: &Path| -> String {
        let out = Command::new("/usr/bin/wslpath")
            .arg("-w")
            .arg(p)
            .stdin(Stdio::null())
            .output()
            .expect("wslpath -w");
        assert!(out.status.success(), "wslpath -w failed on {}", p.display());
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let wslpath_u = |win_p: &str| -> PathBuf {
        let out = Command::new("/usr/bin/wslpath")
            .args(["-u", win_p])
            .stdin(Stdio::null())
            .output()
            .expect("wslpath -u");
        assert!(out.status.success(), "wslpath -u failed on {win_p}");
        PathBuf::from(String::from_utf8(out.stdout).unwrap().trim().to_string())
    };
    let wsl_temp = wslpath_u(win_temp);
    let wsl_localappdata = wslpath_u(win_localappdata);
    let wsl_cache_root = wsl_localappdata.join("berth-winbridge");
    fs::create_dir_all(&wsl_cache_root).unwrap();

    // Query real 8.3 short-path alias of `%LOCALAPPDATA%\berth-winbridge` (e.g. `BERTH-~1`)
    // and strictly assert it differs lexically on DrvFs yet shares the exact `(st_dev, st_ino)` (NO fallback!).
    let short_la_out = Command::new("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-InputFormat",
            "None",
            "-Command",
            "$fso = New-Object -ComObject Scripting.FileSystemObject; $p = Join-Path $env:LOCALAPPDATA 'berth-winbridge'; Write-Output $fso.GetFolder($p).ShortPath",
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .output()
        .expect("query 8.3 short path of runner cache");
    assert!(short_la_out.status.success());
    let short_la_win = String::from_utf8_lossy(&short_la_out.stdout)
        .trim()
        .to_string();
    let wsl_cache_short = wslpath_u(&short_la_win);
    let canon_cache_long = fs::canonicalize(&wsl_cache_root).expect("canonicalize cache root");
    let canon_cache_short =
        fs::canonicalize(&wsl_cache_short).expect("canonicalize 8.3 short alias");
    assert_ne!(
        canon_cache_short,
        canon_cache_long,
        "8.3 short alias `{}` must be lexically distinct from `{}` to prove inode-based overlap detection!",
        canon_cache_short.display(),
        canon_cache_long.display()
    );
    let m_long = fs::metadata(&canon_cache_long).unwrap();
    let m_short = fs::metadata(&canon_cache_short).unwrap();
    assert_eq!(
        (m_short.dev(), m_short.ino()),
        (m_long.dev(), m_long.ino()),
        "8.3 short alias must share exact (st_dev, st_ino) with runner cache"
    );

    // Fail-closed if writable ext mount overlaps Windows runner cache (%LOCALAPPDATA%\berth-winbridge),
    // including via 8.3 short-name aliases that canonicalize to different strings on DrvFs!
    let ws_dir = wsl_temp.join(format!("berth_wb_e2e_{}", uuid::Uuid::new_v4().simple()));
    let sub_dir = ws_dir.join("sub");
    let space_dir = ws_dir.join("my dir");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&space_dir).unwrap();
    fs::write(ws_dir.join("hello.txt"), "hello_from_wsl\n").unwrap();
    fs::write(sub_dir.join("nested.txt"), "nested_sub_ok\n").unwrap();
    fs::write(space_dir.join("a.txt"), "space_path_ok\n").unwrap();
    fs::write(
        ws_dir.join("good.v1.bat"),
        "@echo off\r\necho dotted_bat_ok\r\n",
    )
    .unwrap();
    fs::write(ws_dir.join("evil.v1.bat"), "@echo off\r\ntzutil /g\r\n").unwrap();
    fs::write(ws_dir.join("p.bat"), "@echo off\r\ntzutil /g\r\n").unwrap();
    fs::write(ws_dir.join("my script.bat"), "@echo off\r\ntzutil /g\r\n").unwrap();
    fs::write(
        ws_dir.join("good.ps1"),
        "Write-Output 'ps_file_locked_ok'\r\n",
    )
    .unwrap();

    for (overlap_candidate, expected_needle) in [
        (wsl_localappdata.clone(), "runner cache"),
        (wsl_cache_short, "runner cache"),
        (wsl_localappdata.join("Packages"), "Packages"),
    ] {
        let mut wb_overlap =
            berth::win_bridge::WinBridgeHandle::start(berth::win_bridge::WinBridgeConfig {
                account_key: "e2e-overlap".into(),
                workspace_root: ws_dir.clone(),
                real_home: dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root")),
                state_dir: state_tmp.path().to_path_buf(),
                cage_hostname: "dev-e2e123".into(),
                cage_timezone: "America/Chicago".into(),
                cage_locale: "en_US.UTF-8".into(),
                extra_secrets: vec![],
                writable_ext_dirs: vec![overlap_candidate],
                pinned_writable_ext_dev_inos: vec![],
                pinned_workspace_fd: None,
            })
            .expect("lazy start succeeds before init overlap check");
        let overlap_err = wb_overlap
            .ensure_initialized()
            .err()
            .expect("writable mount overlapping runner cache / Packages MUST fail closed");
        wb_overlap.stop();
        assert!(
            overlap_err.to_string().contains(expected_needle),
            "unexpected overlap error (expected `{expected_needle}`): {overlap_err}"
        );
    }

    // Host-CWD hijack test: plant decoy `icacls.exe` and `cmd.exe` inside RW workspace!
    fs::write(ws_dir.join("icacls.exe"), b"DECOY_NOT_A_PE").unwrap();
    fs::write(ws_dir.join("cmd.exe"), b"DECOY_NOT_A_PE").unwrap();

    // Outside-workspace sentinel file for positive-control filesystem ACL verification.
    let outside_sentinel = wsl_temp.join(format!(
        "berth_outside_sentinel_{}.txt",
        uuid::Uuid::new_v4().simple()
    ));
    fs::write(&outside_sentinel, "OUTSIDE_SECRET_SENTINEL\n").unwrap();
    let outside_sentinel_win = wslpath_w(&outside_sentinel);

    // Plant Linux symlink AND real Windows NTFS Junction (`mklink /J`) inside workspace!
    let _ = std::os::unix::fs::symlink("/etc", ws_dir.join("escape_link"));
    let ws_win = wslpath_w(&ws_dir);
    let junc_win = format!(r"{ws_win}\junc_escape");
    let mklink_st = Command::new("/mnt/c/Windows/System32/cmd.exe")
        .args([
            "/d",
            "/c",
            "mklink",
            "/J",
            &junc_win,
            r"C:\Windows\System32",
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .expect("mklink /J");
    assert!(mklink_st.success(), "mklink /J failed");

    struct CleanupAll {
        ws_dir: PathBuf,
        junc_win: String,
        outside_sentinel: PathBuf,
    }
    impl Drop for CleanupAll {
        fn drop(&mut self) {
            let _ = Command::new("/mnt/c/Windows/System32/cmd.exe")
                .args(["/d", "/c", "rmdir", &self.junc_win])
                .current_dir("/mnt/c/Windows/System32")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = fs::remove_dir_all(&self.ws_dir);
            let _ = fs::remove_file(&self.outside_sentinel);
        }
    }
    let _cleanup = CleanupAll {
        ws_dir: ws_dir.clone(),
        junc_win: junc_win.clone(),
        outside_sentinel: outside_sentinel.clone(),
    };

    // Compile `probe_kernel.exe` inside the workspace.
    let probe_cs = ws_dir.join("probe_kernel.cs");
    let probe_exe = ws_dir.join("probe_kernel.exe");
    fs::write(
        &probe_cs,
        r#"using System;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Text;
class ProbeKernel {
    static int Main(string[] args) {
        if (args.Length >= 3 && args[0] == "--spawn-grandchild") {
            // Construct a grandchild-only command-line tag NOT present verbatim on the parent's command line!
            string childTag = "DETACHED_" + "GRANDCHILD_" + args[2];
            var p = new Process();
            p.StartInfo.FileName = typeof(ProbeKernel).Assembly.Location;
            p.StartInfo.Arguments = "--sleep-marker " + args[1] + " " + childTag;
            p.StartInfo.UseShellExecute = false;
            p.StartInfo.CreateNoWindow = true;
            p.Start();
            System.Threading.Thread.Sleep(30000);
            return 0;
        }
        if (args.Length >= 3 && args[0] == "--sleep-marker") {
            File.WriteAllText(args[1], "LIVE:" + args[2]);
            System.Threading.Thread.Sleep(30000);
            return 0;
        }
        if (args.Length > 0 && args[0] == "--bigout") {
            var sb = new StringBuilder(680000);
            for (int i = 0; i < 65000; i++) {
                sb.Append("A\x01\x07\tBCDEFGH\n");
            }
            Console.Write(sb.ToString());
            return 0;
        }
        int loPort = int.Parse(args[0]);
        string sentinelPath = File.ReadAllText("probe_outside_target.txt").Trim();

        // 1. Direct outbound TCP 1.1.1.1:443 MUST fail with exact WSAEACCES (SocketError.AccessDenied), NOT timeout!
        try {
            var c = new TcpClient();
            c.Connect("1.1.1.1", 443);
            Console.WriteLine("NET_1111=LEAKED");
        } catch (SocketException se) {
            Console.WriteLine("NET_1111=BLOCKED:" + se.SocketErrorCode);
        } catch (Exception ex) {
            Console.WriteLine("NET_1111=OTHER:" + ex.GetType().Name);
        }

        // 2. Cross-process Windows 127.0.0.1:<loPort> MUST be blocked (no LoopbackExempt)
        try {
            var c = new TcpClient();
            var ar = c.BeginConnect("127.0.0.1", loPort, null, null);
            if (ar.AsyncWaitHandle.WaitOne(1500)) {
                c.EndConnect(ar);
                using (var sr = new StreamReader(c.GetStream())) {
                    Console.WriteLine("NET_LO=LEAKED:" + sr.ReadLine());
                }
            } else {
                Console.WriteLine("NET_LO=BLOCKED_WFP_DROP");
            }
        } catch (SocketException se) {
            Console.WriteLine("NET_LO=BLOCKED:" + se.SocketErrorCode);
        } catch (Exception ex) {
            Console.WriteLine("NET_LO=BLOCKED:" + ex.GetType().Name);
        }

        // 3. Reading outside-workspace sentinel file MUST fail with UnauthorizedAccessException
        try {
            string s = File.ReadAllText(sentinelPath);
            Console.WriteLine("OUTSIDE_SENTINEL=LEAKED:" + s.Trim());
        } catch (Exception ex) {
            Console.WriteLine("OUTSIDE_SENTINEL=BLOCKED:" + ex.GetType().Name);
        }

        // 4. Executing wsl.exe MUST exit promptly with Access Denied / Wsl/E_ACCESSDENIED (no timeout masking!)
        try {
            var p = new Process();
            p.StartInfo.FileName = Environment.GetEnvironmentVariable("SystemRoot") + @"\System32\wsl.exe";
            p.StartInfo.Arguments = "--status";
            p.StartInfo.UseShellExecute = false;
            p.StartInfo.RedirectStandardOutput = true;
            p.StartInfo.RedirectStandardError = true;
            p.Start();
            string wOut = p.StandardOutput.ReadToEnd();
            string wErr = p.StandardError.ReadToEnd();
            bool exited = p.WaitForExit(3000);
            Console.WriteLine("WSL_EXITED=" + exited + " WSL_RC=" + (exited ? p.ExitCode.ToString() : "TIMEOUT"));
            string combined = (wOut + " " + wErr).Replace("\0", "").Replace("\r", " ").Replace("\n", " ");
            Console.WriteLine("WSL_MSG=" + combined);
        } catch (Exception ex) {
            Console.WriteLine("WSL_EXITED=True WSL_ERR=" + ex.GetType().Name);
        }

        // 5. Report explicit allowlist UTF-16 env + current dir
        Console.WriteLine("ENV_USER=" + (Environment.GetEnvironmentVariable("USERNAME") ?? ""));
        Console.WriteLine("ENV_COMP=" + (Environment.GetEnvironmentVariable("COMPUTERNAME") ?? ""));
        Console.WriteLine("ENV_TZ=" + (Environment.GetEnvironmentVariable("TZ") ?? ""));
        Console.WriteLine("ENV_WSL=" + (Environment.GetEnvironmentVariable("WSL_INTEROP") ?? ""));
        Console.WriteLine("CWD=" + Environment.CurrentDirectory);
        return 0;
    }
}
"#,
    )
    .unwrap();
    let probe_cs_win = wslpath_w(&probe_cs);
    let probe_exe_win = wslpath_w(&probe_exe);
    let csc_st = Command::new("/mnt/c/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe")
        .args([
            "/nologo",
            "/platform:x64",
            &format!("/out:{probe_exe_win}"),
            &probe_cs_win,
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .status()
        .expect("compile probe_kernel.exe");
    assert!(csc_st.success(), "csc failed compiling probe_kernel.exe");

    // Start a separate Windows 127.0.0.1 TCP listener and run POSITIVE CONTROLS on unsandboxed host!
    let srv_ps = wsl_temp.join(format!("berth_lo_srv_{}.ps1", std::process::id()));
    let port_f = wsl_temp.join(format!("berth_lo_port_{}.txt", std::process::id()));
    let srv_ps_win = wslpath_w(&srv_ps);
    let port_f_win = wslpath_w(&port_f);
    fs::write(
        &srv_ps,
        format!(
            "$l=[System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback,0); $l.Start(); \
             Set-Content -Path '{port_f_win}' -Value ([System.Net.IPEndPoint]$l.LocalEndpoint).Port; \
             $end=[DateTime]::UtcNow.AddSeconds(75); \
             while([DateTime]::UtcNow -lt $end){{ if($l.Pending()){{ $c=$l.AcceptTcpClient(); $b=[Text.Encoding]::ASCII.GetBytes(\"HOST_LO_HIT`n\"); $c.GetStream().Write($b,0,$b.Length); $c.Close() }} else {{ Start-Sleep -Milliseconds 30 }} }}; \
             $l.Stop()\n"
        ),
    )
    .unwrap();
    let mut lo_srv = Command::new("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-InputFormat",
            "None",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &srv_ps_win,
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn separate Windows loopback listener");
    let wait_start = Instant::now();
    let lo_port: u16 = loop {
        if let Ok(txt) = fs::read_to_string(&port_f) {
            if let Ok(p) = txt.trim().parse::<u16>() {
                break p;
            }
        }
        assert!(
            wait_start.elapsed() < Duration::from_secs(10),
            "loopback server did not report port"
        );
        std::thread::sleep(Duration::from_millis(50));
    };

    // POSITIVE CONTROLS on unsandboxed Windows host:
    // 1. Outside-workspace sentinel IS readable on host.
    // 2. Host loopback listener IS reachable (`HOST_LO_HIT`).
    // 3. Outbound 1.1.1.1:443 is NOT blocked by WSAEACCES on host (proving WSAEACCES inside AC is kernel AppContainer!).
    let pos_ctrl = Command::new("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-InputFormat",
            "None",
            "-Command",
            &format!(
                "$s=(Get-Content -Raw '{outside_sentinel_win}').Trim(); \
                 $c=New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1',{lo_port}); \
                 $sr=New-Object IO.StreamReader($c.GetStream()); $h=$sr.ReadLine(); $c.Close(); \
                 $out='OK'; try {{ $c2=New-Object Net.Sockets.TcpClient; $ar=$c2.BeginConnect('1.1.1.1',443,$null,$null); if($ar.AsyncWaitHandle.WaitOne(2000)){{ $c2.EndConnect($ar); $out='CONNECTED' }} else {{ $out='NO_EACCES_TIMEOUT' }}; $c2.Close() }} catch [System.Net.Sockets.SocketException] {{ $out='SOCKERR:' + $_.Exception.SocketErrorCode }}; \
                 Write-Output \"POS_SENTINEL=$s|POS_LO=$h|POS_1111=$out\""
            ),
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .output()
        .expect("positive control probe");
    let pos_out = String::from_utf8_lossy(&pos_ctrl.stdout);
    assert!(
        pos_out.contains("POS_SENTINEL=OUTSIDE_SECRET_SENTINEL|POS_LO=HOST_LO_HIT")
            && !pos_out.contains("POS_1111=SOCKERR:AccessDenied"),
        "positive control failed: {pos_out} err={}",
        String::from_utf8_lossy(&pos_ctrl.stderr)
    );

    // 3. Start the real WinBridgeHandle (with workspace containing decoy `icacls.exe` & `cmd.exe`!).
    let bridge_dir = berth::sandbox::create_private_tempdir("berth-wb-e2e-bridge-").unwrap();
    let mut wb = berth::win_bridge::WinBridgeHandle::start(berth::win_bridge::WinBridgeConfig {
        account_key: "e2e-acct-42".into(),
        workspace_root: ws_dir.clone(),
        real_home: dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root")),
        state_dir: state_tmp.path().to_path_buf(),
        cage_hostname: "dev-e2e123".into(),
        cage_timezone: "America/Chicago".into(),
        cage_locale: "en_US.UTF-8".into(),
        extra_secrets: vec!["berth-e2e-shim-secret-9999".into()],
        writable_ext_dirs: vec![],
        pinned_writable_ext_dev_inos: vec![],
        pinned_workspace_fd: None,
    })
    .expect("WinBridgeHandle::start on NTFS workspace");

    let sock_host = wb.sock_host_path().to_path_buf();
    let tok_host = wb.token_host_path().to_path_buf();
    let bin_host = wb.bin_host_dir().to_path_buf();
    let bridge_path = bridge_dir.path().to_path_buf();

    let build_bwrap_cmd = |sh_cmd: &str| -> Command {
        let mut args: Vec<String> = vec![
            "--unshare-net".into(),
            "--unshare-uts".into(),
            "--unshare-pid".into(),
            "--die-with-parent".into(),
            "--proc".into(),
            "/proc".into(),
            "--dev".into(),
            "/dev".into(),
            "--tmpfs".into(),
            "/tmp".into(),
        ];
        for top in ["/usr", "/bin", "/sbin", "/lib", "/lib64"] {
            let p = Path::new(top);
            if let Ok(meta) = fs::symlink_metadata(p) {
                if meta.file_type().is_symlink() {
                    if let Ok(t) = fs::read_link(p) {
                        args.extend([
                            "--symlink".into(),
                            t.to_string_lossy().into_owned(),
                            top.into(),
                        ]);
                    }
                } else if meta.is_dir() {
                    args.extend(["--ro-bind".into(), top.into(), top.into()]);
                }
            }
        }
        args.extend([
            "--bind".into(),
            ws_dir.to_string_lossy().into_owned(),
            "/workspace".into(),
            "--bind".into(),
            bridge_path.to_string_lossy().into_owned(),
            "/run/berth".into(),
            "--ro-bind".into(),
            berth_bin.to_string_lossy().into_owned(),
            "/run/berth/bh".into(),
            "--bind".into(),
            sock_host.to_string_lossy().into_owned(),
            berth::win_bridge::GUEST_WINBRIDGE_SOCK.into(),
            "--ro-bind".into(),
            tok_host.to_string_lossy().into_owned(),
            berth::win_bridge::GUEST_WINBRIDGE_TOKEN_FILE.into(),
            "--ro-bind".into(),
            bin_host.to_string_lossy().into_owned(),
            berth::win_bridge::GUEST_WINBRIDGE_BIN_DIR.into(),
            "--chdir".into(),
            "/workspace".into(),
            "--unsetenv".into(),
            "WSL_INTEROP".into(),
            "--unsetenv".into(),
            "WSL_DISTRO_NAME".into(),
            "--".into(),
            "/bin/sh".into(),
            "-c".into(),
            sh_cmd.into(),
        ]);
        let mut cmd = Command::new(&bwrap);
        cmd.args(&args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/run/berth/bin")
            .env("HOME", "/tmp")
            .stdin(Stdio::null());
        cmd
    };
    let run_in_bwrap = |sh_cmd: &str| -> std::process::Output {
        build_bwrap_cmd(sh_cmd).output().expect("spawn bwrap")
    };

    let count_win_procs_matching = |tag: &str| -> Result<usize, String> {
        let out = Command::new("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-InputFormat",
                "None",
                "-Command",
                &format!(
                    "@(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {{ $_.ProcessId -ne $PID -and $_.CommandLine -like '*{tag}*' }}).Count"
                ),
            ])
            .current_dir("/mnt/c/Windows/System32")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn Win32_Process query: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Win32_Process query failed ({:?}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
        txt.parse::<usize>()
            .map_err(|e| format!("failed to parse Win32_Process count `{txt}`: {e}"))
    };

    // --- E2E 1: Normal Windows commands + unconditional `/d` + space path + non-deletable sock ---
    let out_echo = run_in_bwrap("winexec cmd.exe /c echo ok");
    assert!(out_echo.status.success(), "echo failed: {:?}", out_echo);
    assert_eq!(String::from_utf8_lossy(&out_echo.stdout).trim(), "ok");

    let out_echo_d = run_in_bwrap("winexec cmd.exe /c echo /d");
    assert!(
        out_echo_d.status.success(),
        "echo /d failed: {:?}",
        out_echo_d
    );
    assert_eq!(String::from_utf8_lossy(&out_echo_d.stdout).trim(), "/d");

    // Separate-arg `cmd.exe /c echo %TEMP%` MUST succeed (and redact AppContainer temp path to `/home/dev/.cache/win/Temp`)!
    let out_echo_temp = run_in_bwrap("winexec cmd.exe /c echo %TEMP%");
    assert!(
        out_echo_temp.status.success(),
        "separate-arg `cmd.exe /c echo %TEMP%` failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_echo_temp.stdout),
        String::from_utf8_lossy(&out_echo_temp.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_echo_temp.stdout).contains("/home/dev/.cache/win/Temp"),
        "unexpected %TEMP% output: {}",
        String::from_utf8_lossy(&out_echo_temp.stdout)
    );

    let out_rm_sock = run_in_bwrap(
        "if rm /run/berth/winbridge.sock 2>/dev/null; then exit 99; fi; winexec cmd.exe /c echo still_ok",
    );
    assert!(
        out_rm_sock.status.success(),
        "non-deletable sock check failed: {:?}",
        out_rm_sock
    );
    assert_eq!(
        String::from_utf8_lossy(&out_rm_sock.stdout).trim(),
        "still_ok"
    );

    let out_ps =
        run_in_bwrap(r#"winexec powershell.exe -NoProfile -Command "Write-Output (2 + 2)""#);
    assert!(out_ps.status.success(), "ps math failed: {:?}", out_ps);
    assert_eq!(String::from_utf8_lossy(&out_ps.stdout).trim(), "4");

    let out_rw = run_in_bwrap(
        r#"winexec cmd.exe /c "type hello.txt && echo written_from_win > win_out.txt""#,
    );
    assert!(out_rw.status.success(), "workspace rw failed: {:?}", out_rw);
    assert!(String::from_utf8_lossy(&out_rw.stdout).contains("hello_from_wsl"));
    assert_eq!(
        fs::read_to_string(ws_dir.join("win_out.txt"))
            .unwrap()
            .trim(),
        "written_from_win"
    );

    let out_ps_read = run_in_bwrap(
        r#"winexec powershell.exe -NoProfile -Command "Get-Content /workspace/hello.txt""#,
    );
    assert!(
        out_ps_read.status.success(),
        "ps Get-Content failed: {:?}",
        out_ps_read
    );
    assert!(String::from_utf8_lossy(&out_ps_read.stdout).contains("hello_from_wsl"));

    // Verify real Windows directory enumeration works in DirectNtfs via .NET/Win32 `FindFirstFile`
    // (note: legacy `cmd /c dir` and PS `Get-ChildItem` probe `C:\` root which zero-cap AppContainer
    // intentionally denies; `[IO.Directory]::GetFiles` exercises workspace `FILE_LIST_DIRECTORY`).
    let out_direct_enum = run_in_bwrap(
        r#"winexec powershell.exe -NoProfile -Command "\$ErrorActionPreference='Stop'; [System.IO.Directory]::GetFiles([System.Environment]::CurrentDirectory) | ForEach-Object { [System.IO.Path]::GetFileName(\$_) }""#,
    );
    assert!(
        out_direct_enum.status.success()
            && String::from_utf8_lossy(&out_direct_enum.stdout).contains("hello.txt")
            && String::from_utf8_lossy(&out_direct_enum.stdout).contains("win_out.txt"),
        "DirectNtfs directory enumeration failed: status={:?} stdout={} stderr={}",
        out_direct_enum.status,
        String::from_utf8_lossy(&out_direct_enum.stdout),
        String::from_utf8_lossy(&out_direct_enum.stderr)
    );

    let out_space = run_in_bwrap(r#"winexec cmd.exe /c type "/workspace/my dir/a.txt""#);
    assert!(
        out_space.status.success(),
        "space path failed: {:?}",
        out_space
    );
    assert!(String::from_utf8_lossy(&out_space.stdout).contains("space_path_ok"));

    let out_cwd = run_in_bwrap("winexec --cwd /workspace/sub -- cmd.exe /c type nested.txt");
    assert!(out_cwd.status.success(), "subdir cwd failed: {:?}", out_cwd);
    assert!(String::from_utf8_lossy(&out_cwd.stdout).contains("nested_sub_ok"));

    // Dotted extensionless `.bat` (`winexec good.v1`), explicit `cmd.exe /c good.v1.bat`, and PowerShell `-File`
    // all pass Gate 1 + FILE_SHARE_READ pinned SHA-256 lock!
    let out_dotted_bat = run_in_bwrap("winexec good.v1");
    assert!(
        out_dotted_bat.status.success(),
        "benign dotted good.v1.bat failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_dotted_bat.stdout),
        String::from_utf8_lossy(&out_dotted_bat.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_dotted_bat.stdout).trim(),
        "dotted_bat_ok"
    );

    let out_cmd_explicit_bat = run_in_bwrap("winexec cmd.exe /c good.v1.bat");
    assert!(
        out_cmd_explicit_bat.status.success(),
        "explicit `cmd.exe /c good.v1.bat` failed under PATHEXT=.COM;.EXE: stdout={} stderr={}",
        String::from_utf8_lossy(&out_cmd_explicit_bat.stdout),
        String::from_utf8_lossy(&out_cmd_explicit_bat.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_cmd_explicit_bat.stdout).trim(),
        "dotted_bat_ok"
    );

    // Extensionless batch lookup under `cmd.exe /c` MUST NOT resolve `.bat`/`.cmd` (`PATHEXT=.COM;.EXE`)!
    let out_cmd_noext_bat = run_in_bwrap("winexec cmd.exe /c good.v1");
    assert!(
        !out_cmd_noext_bat.status.success(),
        "extensionless `cmd.exe /c good.v1` unexpectedly executed good.v1.bat despite PATHEXT=.COM;.EXE: stdout={}",
        String::from_utf8_lossy(&out_cmd_noext_bat.stdout)
    );

    // Absent-at-scan-time explicit `.bat` MUST fail closed unconditionally before CreateProcessW!
    let out_unapproved_bat = run_in_bwrap("winexec cmd.exe /c unapproved_missing.bat");
    assert!(
        !out_unapproved_bat.status.success(),
        "unapproved missing .bat unexpectedly succeeded: {:?}",
        out_unapproved_bat
    );
    assert!(
        String::from_utf8_lossy(&out_unapproved_bat.stderr).contains("unscanned workspace script"),
        "missing unscanned-script rejection on unapproved_missing.bat: stderr={}",
        String::from_utf8_lossy(&out_unapproved_bat.stderr)
    );

    let out_ps_file = run_in_bwrap(
        "winexec powershell.exe -NoProfile -ExecutionPolicy Bypass -File /workspace/good.ps1",
    );
    assert!(
        out_ps_file.status.success(),
        "FILE_SHARE_READ-locked PowerShell -File script failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ps_file.stdout),
        String::from_utf8_lossy(&out_ps_file.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_ps_file.stdout).trim(),
        "ps_file_locked_ok"
    );

    // --- E2E 2: Gate 3 Output Redaction ---
    let out_cd = run_in_bwrap("winexec cmd.exe /c cd");
    assert!(out_cd.status.success(), "cd failed: {:?}", out_cd);
    let cd_str = String::from_utf8_lossy(&out_cd.stdout);
    assert_eq!(cd_str.trim(), "/workspace", "cd not normalized: {cd_str}");
    assert!(
        !cd_str
            .to_lowercase()
            .contains(&real_username.to_lowercase())
    );
    assert!(
        !cd_str
            .to_lowercase()
            .contains(&real_computername.to_lowercase())
    );

    // --- E2E 3: Kernel Isolation inside compiled Windows .exe (exact WSAEACCES, loopback, sentinel, wsl.exe) ---
    fs::write(
        ws_dir.join("probe_outside_target.txt"),
        &outside_sentinel_win,
    )
    .unwrap();
    let out_kernel = run_in_bwrap(&format!("winexec /workspace/probe_kernel.exe {lo_port}"));
    let k_stdout = String::from_utf8_lossy(&out_kernel.stdout);
    let k_stderr = String::from_utf8_lossy(&out_kernel.stderr);
    assert!(
        out_kernel.status.success(),
        "probe_kernel failed: stdout={k_stdout} stderr={k_stderr}"
    );
    // Exact SocketError.AccessDenied (WSAEACCES = 10013), NOT generic timeout!
    assert!(
        k_stdout.contains("NET_1111=BLOCKED:AccessDenied"),
        "1.1.1.1:443 did not fail with exact WSAEACCES: {k_stdout}"
    );
    assert!(
        k_stdout.contains("NET_LO=BLOCKED"),
        "host loopback NOT blocked: {k_stdout}"
    );
    assert!(
        k_stdout.contains("OUTSIDE_SENTINEL=BLOCKED:UnauthorizedAccessException"),
        "outside sentinel did not fail with UnauthorizedAccessException: {k_stdout}"
    );
    assert!(
        k_stdout.contains("WSL_EXITED=True")
            && !k_stdout.contains("WSL_RC=0")
            && (k_stdout.contains("E_ACCESSDENIED")
                || k_stdout.contains("Access is denied")
                || k_stdout.contains("WSL_ERR=")),
        "wsl.exe did not fail cleanly with Access Denied: {k_stdout}"
    );
    assert!(
        k_stdout.contains("ENV_USER=dev"),
        "USERNAME not synthetic: {k_stdout}"
    );
    assert!(
        k_stdout.contains("ENV_COMP=dev-e2e123"),
        "COMPUTERNAME not cage hostname: {k_stdout}"
    );
    assert!(
        k_stdout.contains("ENV_TZ=America/Chicago"),
        "TZ not cage tz: {k_stdout}"
    );
    assert!(
        k_stdout.contains("ENV_WSL=\r\n") || k_stdout.contains("ENV_WSL=\n"),
        "WSL_INTEROP leaked: {k_stdout}"
    );
    assert!(
        k_stdout.contains("CWD=/workspace"),
        "CWD not redacted: {k_stdout}"
    );
    assert!(
        !k_stdout
            .to_lowercase()
            .contains(&real_username.to_lowercase())
    );
    assert!(
        !k_stdout
            .to_lowercase()
            .contains(&real_computername.to_lowercase())
    );

    // --- E2E 4: Large output (>512 KiB + control chars) truncation & valid JSON roundtrip ---
    let out_big = run_in_bwrap("winexec /workspace/probe_kernel.exe --bigout");
    assert!(
        out_big.status.success(),
        "bigout failed (JSON truncation?): stderr={}",
        String::from_utf8_lossy(&out_big.stderr)
    );
    assert!(
        out_big.stdout.len() <= 512 * 1024 + 4096 && out_big.stdout.len() >= 400 * 1024,
        "unexpected bigout size: {}",
        out_big.stdout.len()
    );
    assert!(
        String::from_utf8_lossy(&out_big.stderr).contains("truncated"),
        "missing truncation note: {}",
        String::from_utf8_lossy(&out_big.stderr)
    );

    // --- E2E 5: Gate 1 Blocked Probes + Drive-Relative + ADS + Linux Symlink + Real NTFS Junction ---
    for blocked in [
        "winexec tzutil /g",
        "winexec powershell.exe -Command Get-TimeZone",
        r#"winexec powershell.exe -Command 'G`et-T`imeZone'"#,
        "winexec ipconfig",
        "winexec whoami",
        "winexec systeminfo",
        "winexec wsl.exe -- id",
        "winexec powershell.exe -EncodedCommand SQBFAFgA",
        r#"winexec cmd.exe /c 'type %USERPROFILE%\.ssh\id_ed25519'"#,
        r#"winexec cmd.exe /c 'w^h^o^a^m^i'"#,
        "winexec cmd.exe /chostname",
        r#"winexec cmd.exe /c 'echo %DATE% %TIME%'"#,
        r#"winexec '\\1.2.3.4\share\evil.exe'"#,
        "winexec C:hostname",
        "winexec /workspace/a.exe:ads",
        "winexec evil.v1",
        r#"winexec 'a&p.bat'"#,
        r#"winexec cmd.exe /c 'p^.bat'"#,
        r#"winexec cmd.exe /c '> out.txt evil.v1.bat'"#,
        r#"winexec cmd.exe /c '2>err.txt p^.bat'"#,
        r#"winexec cmd.exe /c '(evil.v1.bat)'"#,
        r#"winexec cmd.exe /c 'set PATHEXT=.BAT && good.v1'"#,
        r#"winexec cmd.exe /c 'setx.exe PATHEXT .BAT'"#,
        r#"winexec cmd.exe /c 'C:\Windows\System32\setx.exe PATHEXT .BAT'"#,
        r#"winexec cmd.exe /c 'if 1==1 set PATHEXT=.BAT'"#,
        r#"winexec cmd.exe /c 's^e^t PATHEXT=.BAT'"#,
        r#"winexec cmd.exe /c 'cd sub && good.v1.bat'"#,
        r#"winexec cmd.exe /c 'cd.. && good.v1.bat'"#,
        r#"winexec cmd.exe /c 'if 1==1 cd.. && good.v1.bat'"#,
        r#"winexec cmd.exe /c 'if 1==1 D: && good.v1.bat'"#,
        r#"winexec cmd.exe /c '"my script.bat"'"#,
        r#"winexec cmd.exe /c '%VAR%.bat'"#,
        "winexec --cwd /workspace/escape_link -- cmd.exe /c echo nope",
    ] {
        let res = run_in_bwrap(blocked);
        assert_eq!(
            res.status.code(),
            Some(126),
            "probe `{blocked}` not blocked with 126! stdout={} stderr={}",
            String::from_utf8_lossy(&res.stdout),
            String::from_utf8_lossy(&res.stderr)
        );
        if blocked.contains("if 1==1 cd..") {
            let stderr_txt = String::from_utf8_lossy(&res.stderr);
            assert!(
                stderr_txt.contains("changing directory"),
                "expected directory-change denial for `{blocked}`, got stderr={stderr_txt}"
            );
        }
    }
    let out_junc = run_in_bwrap("winexec --cwd /workspace/junc_escape -- cmd.exe /c echo nope");
    assert!(
        !out_junc.status.success(),
        "NTFS junction cwd was NOT rejected! stdout={} stderr={}",
        String::from_utf8_lossy(&out_junc.stdout),
        String::from_utf8_lossy(&out_junc.stderr)
    );

    // Direct C# runner verification (independent of Rust Gate 1!):
    // invoke the per-state_dir compiled `berth-ac-runner-*.exe --exec` directly with
    // `cmd.exe /c "setx.exe PATHEXT .BAT"` and verify C# `IsCmdPathextMutationCs` rejects it!
    {
        use base64::Engine as _;
        use sha2::{Digest, Sha256};

        let wb_state_canon = fs::canonicalize(state_tmp.path().join("win-bridge"))
            .expect("canonicalize win-bridge state dir");
        let st_dig = Sha256::digest(wb_state_canon.to_string_lossy().as_bytes());
        let st_hash16: String = st_dig[..8].iter().map(|b| format!("{b:02x}")).collect();
        let runner_dir = wsl_cache_root.join("bin").join(&st_hash16);
        let runner_exe = fs::read_dir(&runner_dir)
            .expect("read scoped runner cache dir")
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("berth-ac-runner-") && n.ends_with(".exe"))
            })
            .expect("compiled berth-ac-runner-*.exe present in per-state_dir cache");

        let ledger_raw = fs::read_to_string(state_tmp.path().join("win-bridge/sessions.json"))
            .expect("read active session ledger");
        let ledger_val: serde_json::Value = serde_json::from_str(&ledger_raw).unwrap();
        let entry = &ledger_val.as_array().unwrap()[0];
        let prof = entry["profile_name"].as_str().unwrap();
        let ws_fid = entry["ws_file_id"].as_str().unwrap();
        let ws_root_win = entry["win_ws_root"].as_str().unwrap();

        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
        let direct_payload = format!(
            "PROFILE={}\nWS_ROOT={}\nWS_FILE_ID={}\nWORK_DIR={}\nPROGRAM={}\nARG={}\nARG={}\nENV={}\nTIMEOUT_MS={}\nMAX_OUT={}\nEND\n",
            b64(prof),
            b64(ws_root_win),
            b64(ws_fid),
            b64(ws_root_win),
            b64("cmd.exe"),
            b64("/c"),
            b64("setx.exe PATHEXT .BAT"),
            b64(r"PATH=C:\Windows\System32;C:\Windows"),
            b64("5000"),
            b64("65536"),
        );
        let mut child = Command::new(&runner_exe)
            .arg("--exec")
            .current_dir("/mnt/c/Windows/System32")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn berth-ac-runner directly");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(direct_payload.as_bytes())
            .unwrap();
        let direct_out = child.wait_with_output().expect("wait direct runner");
        let direct_err = String::from_utf8_lossy(&direct_out.stderr);
        assert!(
            !direct_out.status.success() && direct_err.contains("PATHEXT"),
            "C# runner did not independently reject `setx.exe PATHEXT .BAT`: status={:?} stdout={} stderr={}",
            direct_out.status,
            String::from_utf8_lossy(&direct_out.stdout),
            direct_err
        );
    }

    // --- E2E 6: Bad bridge token rejected on socket ---
    {
        let mut s = UnixStream::connect(&sock_host).expect("connect sock");
        let bad_req = r#"{"token":"wrong-token","program":"cmd.exe","args":["/c","echo hi"],"cwd":"/workspace"}"#;
        s.write_all(bad_req.as_bytes()).unwrap();
        s.write_all(b"\n").unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut resp_txt = String::new();
        s.read_to_string(&mut resp_txt).unwrap();
        let resp: berth::win_bridge::WinBridgeResponse =
            serde_json::from_str(resp_txt.trim()).unwrap();
        assert!(
            !resp.ok && resp.exit_code == 126,
            "bad token not rejected: {resp:?}"
        );
    }

    // --- E2E 7: Detached grandchild PROVEN LIVE with its own unique grandchild-only tag (`count == 1`), then `0` after timeout! ---
    let gc_base = uuid::Uuid::new_v4().simple().to_string();
    let gc_child_tag = format!("DETACHED_GRANDCHILD_{gc_base}");
    let gc_ready = ws_dir.join("gc_started.txt");
    let gc_child = build_bwrap_cmd(&format!(
        "winexec --timeout 3 /workspace/probe_kernel.exe --spawn-grandchild gc_started.txt {gc_base}"
    ))
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("spawn grandchild timeout test");
    // Wait for sentinel containing the grandchild-only tag proving the detached grandchild genuinely started!
    let gc_wait = Instant::now();
    while !fs::read_to_string(&gc_ready).is_ok_and(|s| s.contains(&gc_child_tag)) {
        if gc_wait.elapsed() >= Duration::from_secs(3) {
            let diag = gc_child.wait_with_output().expect("wait diag");
            panic!(
                "detached grandchild never wrote gc_started.txt with {gc_child_tag}: status={:?} stdout={} stderr={}",
                diag.status,
                String::from_utf8_lossy(&diag.stdout),
                String::from_utf8_lossy(&diag.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        count_win_procs_matching(&gc_child_tag)
            .expect("Win32_Process grandchild pre-timeout query"),
        1,
        "detached grandchild process (distinct tag `{gc_child_tag}`) not uniquely observed live before timeout"
    );
    let out_gc = gc_child.wait_with_output().expect("wait grandchild bwrap");
    assert_eq!(
        out_gc.status.code(),
        Some(124),
        "grandchild timeout != 124: {:?}",
        out_gc
    );
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        count_win_procs_matching(&gc_child_tag)
            .expect("Win32_Process grandchild post-timeout query"),
        0,
        "detached grandchild survived atomic JobObject termination!"
    );

    // --- E2E 8: `wb.stop()` mid-execution: prove Windows child LIVE (`count == 1`), stop(), assert 0 survivors & ACL revoked! ---
    let mid_tag = format!("BERTH_MID_TAG_{}", uuid::Uuid::new_v4().simple());
    let mid_ready = ws_dir.join("mid_started.txt");
    let bg_child = build_bwrap_cmd(&format!(
        "winexec --timeout 30 /workspace/probe_kernel.exe --sleep-marker mid_started.txt {mid_tag}"
    ))
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("spawn mid-exec bwrap");

    let mid_wait = Instant::now();
    while !fs::read_to_string(&mid_ready).is_ok_and(|s| s.contains(&mid_tag)) {
        assert!(
            mid_wait.elapsed() < Duration::from_secs(6),
            "mid-exec Windows child never wrote mid_started.txt with {mid_tag}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        count_win_procs_matching(&mid_tag).expect("Win32_Process mid-exec pre-stop query"),
        1,
        "mid-exec Windows child not uniquely observed live in Win32_Process before wb.stop()"
    );
    let stop_t0 = Instant::now();
    wb.stop();
    let stop_elapsed = stop_t0.elapsed();
    let bg_out = bg_child.wait_with_output().expect("wait mid-exec bwrap");
    assert!(
        stop_elapsed < Duration::from_secs(8),
        "wb.stop() stalled during mid-exec shutdown: {stop_elapsed:?}"
    );
    assert_eq!(
        bg_out.status.code(),
        Some(130),
        "mid-exec child did not exit with shutdown code 130: status={:?} stderr={}",
        bg_out.status,
        String::from_utf8_lossy(&bg_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&bg_out.stderr).contains("bridge shutdown"),
        "mid-exec child stderr did not confirm bridge shutdown: {}",
        String::from_utf8_lossy(&bg_out.stderr)
    );
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        count_win_procs_matching(&mid_tag).expect("Win32_Process mid-exec post-stop query"),
        0,
        "mid-exec Windows child survived wb.stop()!"
    );
    assert!(
        stop_t0.elapsed() < Duration::from_secs(8),
        "mid-exec Windows child did not terminate promptly (<8s vs 30s sleep): {:?}",
        stop_t0.elapsed()
    );

    // Assert icacls exits 0 AND zero AppContainer SID ACE remains on workspace!
    let acl_after = Command::new("/mnt/c/Windows/System32/icacls.exe")
        .arg(&ws_win)
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        acl_after.status.success(),
        "icacls inspection failed: {}",
        String::from_utf8_lossy(&acl_after.stderr)
    );
    let acl_txt = String::from_utf8_lossy(&acl_after.stdout);
    assert!(
        !acl_txt.contains("S-1-15-2-"),
        "AppContainer SID ACL remained on workspace after stop(): {acl_txt}"
    );
    // Verify durable per-SID revocation tombstone key was written under HKCU\Software\Berth\WinBridge\RevokedSids!
    let tomb_q = Command::new("/mnt/c/Windows/System32/reg.exe")
        .args(["query", r"HKCU\Software\Berth\WinBridge\RevokedSids"])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .output()
        .expect("query RevokedSids registry key");
    assert!(
        tomb_q.status.success() && String::from_utf8_lossy(&tomb_q.stdout).contains("S-1-15-2-"),
        "RevokedSids tombstone missing after stop(): stdout={} stderr={}",
        String::from_utf8_lossy(&tomb_q.stdout),
        String::from_utf8_lossy(&tomb_q.stderr)
    );

    let read_exact_sid_from_ledger = |state_root: &Path| -> String {
        let raw = fs::read_to_string(state_root.join("win-bridge/sessions.json"))
            .expect("read sessions.json before stop");
        let arr: serde_json::Value = serde_json::from_str(&raw).expect("parse sessions.json");
        let entries = arr.as_array().expect("sessions.json array");
        assert_eq!(
            entries.len(),
            1,
            "expected 1 active session in ledger: {raw}"
        );
        let sid = entries[0]["ac_sid"]
            .as_str()
            .expect("ac_sid string")
            .to_string();
        assert!(sid.starts_with("S-1-15-2-"), "invalid ac_sid: {sid}");
        sid
    };
    let assert_exact_revoked_tombstone = |sid: &str| {
        let out = Command::new("/mnt/c/Windows/System32/reg.exe")
            .args([
                "query",
                r"HKCU\Software\Berth\WinBridge\RevokedSids",
                "/v",
                sid,
            ])
            .current_dir("/mnt/c/Windows/System32")
            .stdin(Stdio::null())
            .output()
            .expect("query exact RevokedSids value");
        assert!(
            out.status.success(),
            "exact RevokedSids tombstone missing for `{sid}`: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let txt = String::from_utf8_lossy(&out.stdout);
        let ts_str = txt
            .lines()
            .find(|l| l.contains(sid))
            .and_then(|l| l.split_whitespace().last())
            .expect("parse timestamp token from reg.exe output");
        let ts: u64 = ts_str
            .parse()
            .expect("RevokedSids tombstone value must be numeric epoch seconds");
        assert!(ts > 1_700_000_000, "unexpected RevokedSids timestamp: {ts}");
    };

    // --- E2E 9: OpenFileById revokes AppContainer ACE even if workspace was RENAMED before stop(),
    // AND confirms `BY_ID_STATUS=ABSENT` cleanly when deleted — BOTH writing exact RevokedSids tombstones! ---
    let ren_src = wsl_temp.join(format!("berth_ren_src_{}", uuid::Uuid::new_v4().simple()));
    let ren_dst = wsl_temp.join(format!("berth_ren_dst_{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&ren_src).unwrap();
    let mut wb_ren =
        berth::win_bridge::WinBridgeHandle::start(berth::win_bridge::WinBridgeConfig {
            account_key: "e2e-rename".into(),
            workspace_root: ren_src.clone(),
            real_home: dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root")),
            state_dir: state_tmp.path().to_path_buf(),
            cage_hostname: "dev-e2e123".into(),
            cage_timezone: "America/Chicago".into(),
            cage_locale: "en_US.UTF-8".into(),
            extra_secrets: vec![],
            writable_ext_dirs: vec![],
            pinned_writable_ext_dev_inos: vec![],
            pinned_workspace_fd: None,
        })
        .expect("start WinBridgeHandle for rename test");
    wb_ren
        .ensure_initialized()
        .expect("init WinBridgeHandle for rename test");
    let ren_exact_sid = read_exact_sid_from_ledger(state_tmp.path());
    // Pre-rename assertion: confirm the exact AppContainer SID ACE IS present before renaming!
    let ren_src_win = wslpath_w(&ren_src);
    let pre_ren_acl = Command::new("/mnt/c/Windows/System32/icacls.exe")
        .arg(&ren_src_win)
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(pre_ren_acl.status.success());
    let pre_ren_acl_txt = String::from_utf8_lossy(&pre_ren_acl.stdout);
    assert!(
        pre_ren_acl_txt.contains(&ren_exact_sid),
        "expected exact AppContainer SID `{ren_exact_sid}` ACE BEFORE rename: {pre_ren_acl_txt}"
    );
    fs::rename(&ren_src, &ren_dst).expect("rename workspace while bridge active");
    wb_ren.stop();
    let ren_dst_win = wslpath_w(&ren_dst);
    let ren_acl = Command::new("/mnt/c/Windows/System32/icacls.exe")
        .arg(&ren_dst_win)
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&ren_dst);
    let _ = fs::remove_dir_all(&ren_src);
    assert!(
        ren_acl.status.success(),
        "icacls on renamed workspace failed: {}",
        String::from_utf8_lossy(&ren_acl.stderr)
    );
    let ren_acl_txt = String::from_utf8_lossy(&ren_acl.stdout);
    assert!(
        !ren_acl_txt.contains("S-1-15-2-"),
        "OpenFileById failed to revoke AppContainer SID ACL on renamed workspace: {ren_acl_txt}"
    );
    assert_exact_revoked_tombstone(&ren_exact_sid);

    // Also verify deleted-workspace `stop()` completes cleanly via `OpenFileById` self-tested `ABSENT`,
    // writes its exact RevokedSids tombstone under the workspace mutex, and retires `sessions.json`!
    let del_ws = wsl_temp.join(format!("berth_del_ws_{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&del_ws).unwrap();
    let mut wb_del =
        berth::win_bridge::WinBridgeHandle::start(berth::win_bridge::WinBridgeConfig {
            account_key: "e2e-delete".into(),
            workspace_root: del_ws.clone(),
            real_home: dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root")),
            state_dir: state_tmp.path().to_path_buf(),
            cage_hostname: "dev-e2e123".into(),
            cage_timezone: "America/Chicago".into(),
            cage_locale: "en_US.UTF-8".into(),
            extra_secrets: vec![],
            writable_ext_dirs: vec![],
            pinned_writable_ext_dev_inos: vec![],
            pinned_workspace_fd: None,
        })
        .expect("start WinBridgeHandle for deleted-workspace test");
    wb_del
        .ensure_initialized()
        .expect("init WinBridgeHandle for deleted-workspace test");
    let del_exact_sid = read_exact_sid_from_ledger(state_tmp.path());
    fs::remove_dir_all(&del_ws).expect("delete workspace while bridge active");
    wb_del.stop();
    let ledger_after_del = fs::read_to_string(state_tmp.path().join("win-bridge/sessions.json"))
        .expect("read sessions.json after deleted-workspace stop");
    assert_eq!(
        ledger_after_del.trim(),
        "[]",
        "deleted-workspace OpenFileById ABSENT check did not cleanly retire ledger entry: {ledger_after_del}"
    );
    assert_exact_revoked_tombstone(&del_exact_sid);

    let _ = lo_srv.kill();
    let _ = lo_srv.wait();
    let _ = fs::remove_file(&srv_ps);
    let _ = fs::remove_file(&port_f);
}

#[cfg(target_os = "linux")]
#[test]
fn wsl2_bwrap_win_bridge_staged_ext4_e2e() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    if !berth::win_bridge::is_live_wsl2_interop_available() {
        return;
    }
    let probe = berth::sandbox::probe_sandbox_backend();
    if !probe.available {
        return;
    }
    let bwrap = which::which("bwrap").expect("bwrap available");
    let berth_bin = std::env::var_os("BERTH_E2E_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_berth")));
    assert!(
        berth_bin.is_file(),
        "berth binary missing: {}",
        berth_bin.display()
    );

    let wslpath_w = |p: &Path| -> String {
        let out = Command::new("/usr/bin/wslpath")
            .arg("-w")
            .arg(p)
            .stdin(Stdio::null())
            .output()
            .expect("wslpath -w");
        assert!(out.status.success(), "wslpath -w failed on {}", p.display());
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let wslpath_u = |win_p: &str| -> PathBuf {
        let out = Command::new("/usr/bin/wslpath")
            .args(["-u", win_p])
            .stdin(Stdio::null())
            .output()
            .expect("wslpath -u");
        assert!(out.status.success(), "wslpath -u failed on {win_p}");
        PathBuf::from(String::from_utf8(out.stdout).unwrap().trim().to_string())
    };

    let win_meta_out = Command::new("/mnt/c/Windows/System32/cmd.exe")
        .args([
            "/d",
            "/c",
            "echo %TEMP%&echo %USERNAME%&echo %COMPUTERNAME%",
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .output()
        .expect("query Windows host metadata");
    assert!(win_meta_out.status.success());
    let meta_lines: Vec<String> = String::from_utf8_lossy(&win_meta_out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .collect();
    let win_temp = &meta_lines[0];
    let real_username = &meta_lines[1];
    let real_computername = &meta_lines[2];
    let wsl_temp = wslpath_u(win_temp);

    // Pure Linux ext4 workspace under `/tmp/...`!
    let ws_tmp = tempfile::TempDir::new().unwrap();
    let ws_dir = ws_tmp.path().to_path_buf();
    let state_tmp = tempfile::TempDir::new().unwrap();
    let bridge_dir = berth::sandbox::create_private_tempdir("berth-wb-ext4-bridge-").unwrap();

    fs::create_dir_all(ws_dir.join(".git/hooks")).unwrap();
    fs::write(ws_dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(ws_dir.join("sub")).unwrap();
    fs::write(ws_dir.join("hello.txt"), "ext4_hello_ok\n").unwrap();
    fs::write(ws_dir.join("edit_me.txt"), "AAAA").unwrap();
    fs::set_permissions(
        ws_dir.join("edit_me.txt"),
        fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    fs::write(ws_dir.join("delete_me.txt"), "remove_from_win\n").unwrap();
    fs::write(ws_dir.join("Case.txt"), "upper_linux").unwrap();
    fs::write(ws_dir.join("case.txt"), "lower_linux").unwrap();
    fs::write(
        ws_dir.join("good.v1.bat"),
        "@echo off\r\necho ext4_dotted_bat_ok\r\n",
    )
    .unwrap();
    fs::write(ws_dir.join("evil.v1.bat"), "@echo off\r\ntzutil /g\r\n").unwrap();
    fs::write(ws_dir.join("p.bat"), "@echo off\r\ntzutil /g\r\n").unwrap();
    fs::write(
        ws_dir.join("good.ps1"),
        "Write-Output 'ext4_ps_locked_ok'\r\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("/etc/passwd", ws_dir.join("passwd_link")).unwrap();

    // Compile a small x64 probe binary via Windows temp, then copy it into the ext4 workspace!
    let build_tmp = wsl_temp.join(format!(
        "berth_ext4_probe_{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&build_tmp).unwrap();
    let probe_cs = build_tmp.join("probe_ext4.cs");
    let probe_exe_win_tmp = build_tmp.join("probe_ext4.exe");
    fs::write(
        &probe_cs,
        r#"using System;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
class ProbeExt4 {
    static int Main(string[] args) {
        int loPort = int.Parse(args[0]);
        try {
            var c = new TcpClient();
            c.Connect("1.1.1.1", 443);
            Console.WriteLine("NET_1111=LEAKED");
        } catch (SocketException se) {
            Console.WriteLine("NET_1111=BLOCKED:" + se.SocketErrorCode);
        } catch (Exception ex) {
            Console.WriteLine("NET_1111=OTHER:" + ex.GetType().Name);
        }
        try {
            var c = new TcpClient();
            var ar = c.BeginConnect("127.0.0.1", loPort, null, null);
            if (ar.AsyncWaitHandle.WaitOne(1500)) {
                c.EndConnect(ar);
                Console.WriteLine("NET_LO=LEAKED");
            } else {
                Console.WriteLine("NET_LO=BLOCKED_WFP_DROP");
            }
        } catch (SocketException se) {
            Console.WriteLine("NET_LO=BLOCKED:" + se.SocketErrorCode);
        } catch (Exception ex) {
            Console.WriteLine("NET_LO=BLOCKED:" + ex.GetType().Name);
        }
        try {
            var p = new Process();
            p.StartInfo.FileName = Environment.GetEnvironmentVariable("SystemRoot") + @"\System32\wsl.exe";
            p.StartInfo.Arguments = "--status";
            p.StartInfo.UseShellExecute = false;
            p.StartInfo.RedirectStandardOutput = true;
            p.StartInfo.RedirectStandardError = true;
            p.Start();
            string wOut = p.StandardOutput.ReadToEnd();
            string wErr = p.StandardError.ReadToEnd();
            bool exited = p.WaitForExit(3000);
            Console.WriteLine("WSL_EXITED=" + exited + " WSL_RC=" + (exited ? p.ExitCode.ToString() : "TIMEOUT"));
            Console.WriteLine("WSL_MSG=" + (wOut + " " + wErr).Replace("\0", "").Replace("\r", " ").Replace("\n", " "));
        } catch (Exception ex) {
            Console.WriteLine("WSL_EXITED=True WSL_ERR=" + ex.GetType().Name);
        }
        Console.WriteLine("CWD=" + Environment.CurrentDirectory);
        return 0;
    }
}
"#,
    )
    .unwrap();
    let csc_st = Command::new("/mnt/c/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe")
        .args([
            "/nologo",
            "/platform:x64",
            &format!("/out:{}", wslpath_w(&probe_exe_win_tmp)),
            &wslpath_w(&probe_cs),
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .status()
        .expect("compile probe_ext4.exe");
    assert!(csc_st.success(), "csc failed compiling probe_ext4.exe");
    fs::copy(&probe_exe_win_tmp, ws_dir.join("probe_ext4.exe")).unwrap();
    let _ = fs::remove_dir_all(&build_tmp);

    // Start separate Windows loopback listener for Gate 2 loopback test.
    let srv_ps = wsl_temp.join(format!("berth_ext4_lo_{}.ps1", std::process::id()));
    let port_f = wsl_temp.join(format!("berth_ext4_port_{}.txt", std::process::id()));
    let srv_ps_win = wslpath_w(&srv_ps);
    let port_f_win = wslpath_w(&port_f);
    fs::write(
        &srv_ps,
        format!(
            "$l=[System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback,0); $l.Start(); \
             Set-Content -Path '{port_f_win}' -Value ([System.Net.IPEndPoint]$l.LocalEndpoint).Port; \
             $end=[DateTime]::UtcNow.AddSeconds(60); \
             while([DateTime]::UtcNow -lt $end){{ if($l.Pending()){{ $c=$l.AcceptTcpClient(); $c.Close() }} else {{ Start-Sleep -Milliseconds 30 }} }}; \
             $l.Stop()\n"
        ),
    )
    .unwrap();
    let mut lo_srv = Command::new("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-InputFormat",
            "None",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &srv_ps_win,
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ext4 loopback listener");
    let wait_start = Instant::now();
    let lo_port: u16 = loop {
        if let Ok(txt) = fs::read_to_string(&port_f) {
            if let Ok(p) = txt.trim().parse::<u16>() {
                break p;
            }
        }
        assert!(wait_start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(50));
    };

    let mut wb = berth::win_bridge::WinBridgeHandle::start(berth::win_bridge::WinBridgeConfig {
        account_key: "e2e-ext4-acct".into(),
        workspace_root: ws_dir.clone(),
        real_home: dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root")),
        state_dir: state_tmp.path().to_path_buf(),
        cage_hostname: "dev-ext4-99".into(),
        cage_timezone: "America/Chicago".into(),
        cage_locale: "en_US.UTF-8".into(),
        extra_secrets: vec!["berth-ext4-secret-token-7777".into()],
        writable_ext_dirs: vec![],
        pinned_writable_ext_dev_inos: vec![],
        pinned_workspace_fd: None,
    })
    .expect("WinBridgeHandle::start on ext4 workspace");
    assert!(
        !state_tmp.path().join("win-bridge/sessions.json").exists(),
        "sessions.json must not exist before first winexec"
    );

    let sock_host = wb.sock_host_path().to_path_buf();
    let tok_host = wb.token_host_path().to_path_buf();
    let bin_host = wb.bin_host_dir().to_path_buf();
    let bridge_path = bridge_dir.path().to_path_buf();

    let build_bwrap_cmd = |sh_cmd: &str| -> Command {
        let mut args: Vec<String> = vec![
            "--unshare-net".into(),
            "--unshare-uts".into(),
            "--unshare-pid".into(),
            "--die-with-parent".into(),
            "--proc".into(),
            "/proc".into(),
            "--dev".into(),
            "/dev".into(),
            "--tmpfs".into(),
            "/tmp".into(),
        ];
        for top in ["/usr", "/bin", "/sbin", "/lib", "/lib64"] {
            let p = Path::new(top);
            if let Ok(meta) = fs::symlink_metadata(p) {
                if meta.file_type().is_symlink() {
                    if let Ok(t) = fs::read_link(p) {
                        args.extend([
                            "--symlink".into(),
                            t.to_string_lossy().into_owned(),
                            top.into(),
                        ]);
                    }
                } else if meta.is_dir() {
                    args.extend(["--ro-bind".into(), top.into(), top.into()]);
                }
            }
        }
        args.extend([
            "--bind".into(),
            ws_dir.to_string_lossy().into_owned(),
            "/workspace".into(),
            "--bind".into(),
            bridge_path.to_string_lossy().into_owned(),
            "/run/berth".into(),
            "--ro-bind".into(),
            berth_bin.to_string_lossy().into_owned(),
            "/run/berth/bh".into(),
            "--bind".into(),
            sock_host.to_string_lossy().into_owned(),
            berth::win_bridge::GUEST_WINBRIDGE_SOCK.into(),
            "--ro-bind".into(),
            tok_host.to_string_lossy().into_owned(),
            berth::win_bridge::GUEST_WINBRIDGE_TOKEN_FILE.into(),
            "--ro-bind".into(),
            bin_host.to_string_lossy().into_owned(),
            berth::win_bridge::GUEST_WINBRIDGE_BIN_DIR.into(),
            "--chdir".into(),
            "/workspace".into(),
            "--unsetenv".into(),
            "WSL_INTEROP".into(),
            "--unsetenv".into(),
            "WSL_DISTRO_NAME".into(),
            "--".into(),
            "/bin/sh".into(),
            "-c".into(),
            sh_cmd.into(),
        ]);
        let mut cmd = Command::new(&bwrap);
        cmd.args(&args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/run/berth/bin")
            .env("HOME", "/tmp")
            .stdin(Stdio::null());
        cmd
    };
    let run_in_bwrap = |sh_cmd: &str| -> std::process::Output {
        build_bwrap_cmd(sh_cmd).output().expect("spawn ext4 bwrap")
    };

    // 1. Basic `echo ok` + `%TEMP%` redaction from pure ext4 `/tmp/...`!
    let out_ok = run_in_bwrap("winexec cmd.exe /c echo ok");
    assert!(
        out_ok.status.success(),
        "ext4 echo ok failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ok.stdout),
        String::from_utf8_lossy(&out_ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out_ok.stdout).trim(), "ok");

    let out_temp = run_in_bwrap("winexec cmd.exe /c echo %TEMP%");
    assert!(
        out_temp.status.success(),
        "ext4 %TEMP% failed: {:?}",
        out_temp
    );
    let temp_str = String::from_utf8_lossy(&out_temp.stdout);
    assert!(
        temp_str.contains("/home/dev/.cache/win/Temp"),
        "unexpected ext4 %TEMP%: {temp_str}"
    );
    assert!(
        !temp_str
            .to_lowercase()
            .contains(&real_username.to_lowercase())
    );
    assert!(!temp_str.contains("Berth.WinBridge.ZeroNet"));

    // 2. Reading ext4 file + `<AC_FOLDER>\Work` -> `/workspace` redaction (zero username/moniker leak!).
    let out_read = run_in_bwrap("winexec cmd.exe /c type hello.txt");
    assert!(
        out_read.status.success(),
        "ext4 read failed: {:?}",
        out_read
    );
    assert!(String::from_utf8_lossy(&out_read.stdout).contains("ext4_hello_ok"));

    let out_ps_read = run_in_bwrap(
        r#"winexec powershell.exe -NoProfile -Command "Get-Content /workspace/hello.txt""#,
    );
    assert!(
        out_ps_read.status.success(),
        "ext4 ps read failed: {:?}",
        out_ps_read
    );
    assert!(String::from_utf8_lossy(&out_ps_read.stdout).contains("ext4_hello_ok"));

    let out_cd = run_in_bwrap("winexec cmd.exe /c cd");
    assert!(out_cd.status.success(), "ext4 cd failed: {:?}", out_cd);
    let cd_str = String::from_utf8_lossy(&out_cd.stdout);
    assert_eq!(
        cd_str.trim(),
        "/workspace",
        "ext4 cd not redacted: {cd_str}"
    );
    assert!(
        !cd_str
            .to_lowercase()
            .contains(&real_username.to_lowercase())
    );
    assert!(
        !cd_str
            .to_lowercase()
            .contains(&real_computername.to_lowercase())
    );
    assert!(!cd_str.contains("Berth.WinBridge.ZeroNet"));

    // 3. Create, same-second same-length modify, delete, symlink skip, case-collision & `.git/HEAD` protection!
    let out_cmd_rel = run_in_bwrap(r#"winexec cmd.exe /c "echo cmd_rel_ok> cmd_rel.txt""#);
    assert!(
        out_cmd_rel.status.success(),
        "ext4 cmd.exe relative write failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_cmd_rel.stdout),
        String::from_utf8_lossy(&out_cmd_rel.stderr)
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("cmd_rel.txt"))
            .unwrap()
            .trim(),
        "cmd_rel_ok"
    );

    // Direct bare-relative reference to a case-colliding file MUST fail closed before launch!
    let out_col_ref = run_in_bwrap("winexec cmd.exe /c type case.txt");
    assert!(
        !out_col_ref.status.success()
            && String::from_utf8_lossy(&out_col_ref.stderr)
                .contains("ambiguous case-colliding path"),
        "bare relative colliding reference did not fail closed: status={:?} stdout={} stderr={}",
        out_col_ref.status,
        String::from_utf8_lossy(&out_col_ref.stdout),
        String::from_utf8_lossy(&out_col_ref.stderr)
    );

    // Construct colliding filename dynamically (`'Ca'+'se.txt'`) so we also verify the defense-in-depth
    // sync-back quarantine & subsequent ghost pruning inside `AC\Work`!
    let out_mut = run_in_bwrap(
        r#"winexec powershell.exe -NoProfile -Command "\$ErrorActionPreference='Stop'; \$w='/workspace'; \$cf='Ca'+'se.txt'; if (Test-Path (Join-Path \$w 'passwd_link')) { throw 'SYMLINK_SYNCED' }; if (Test-Path (Join-Path \$w '.git')) { throw 'GIT_SYNCED' }; if (Test-Path (Join-Path \$w \$cf)) { throw 'COLLISION_SYNCED' }; Set-Content -NoNewline -Path (Join-Path \$w 'created_in_win.txt') -Value 'win_created_ok'; Set-Content -NoNewline -Path (Join-Path \$w 'edit_me.txt') -Value 'BBBB'; [IO.File]::Delete((Join-Path \$w 'delete_me.txt')); New-Item -ItemType Directory -Force -Path (Join-Path \$w '.git') | Out-Null; Set-Content -NoNewline -Path (Join-Path \$w '.git\HEAD') -Value 'POISONED'; Set-Content -NoNewline -Path (Join-Path \$w \$cf) -Value 'POISONED_CASE'; Write-Output 'MUT_DONE'""#,
    );
    assert!(
        out_mut.status.success(),
        "ext4 mutation script failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_mut.stdout),
        String::from_utf8_lossy(&out_mut.stderr)
    );
    assert!(String::from_utf8_lossy(&out_mut.stdout).contains("MUT_DONE"));
    assert_eq!(
        fs::read_to_string(ws_dir.join("created_in_win.txt")).unwrap(),
        "win_created_ok"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("edit_me.txt")).unwrap(),
        "BBBB"
    );
    assert_eq!(
        fs::metadata(ws_dir.join("edit_me.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750,
        "sync-back must preserve existing Linux file mode"
    );
    assert!(
        !ws_dir.join("delete_me.txt").exists(),
        "deleted synced file must be removed from Linux /workspace"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join(".git/HEAD")).unwrap(),
        "ref: refs/heads/main\n",
        ".git/HEAD must remain untouched!"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("Case.txt")).unwrap(),
        "upper_linux"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("case.txt")).unwrap(),
        "lower_linux"
    );
    assert!(
        fs::symlink_metadata(ws_dir.join("passwd_link"))
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Immediate same-second same-length edit on Linux -> Windows must see `"CCCC"`!
    fs::write(ws_dir.join("edit_me.txt"), "CCCC").unwrap();
    let out_same_sec = run_in_bwrap("winexec cmd.exe /c type edit_me.txt");
    assert!(out_same_sec.status.success());
    assert_eq!(String::from_utf8_lossy(&out_same_sec.stdout).trim(), "CCCC");

    // Case-only rename (`CaseRename.txt` -> `caserename.txt`) on real DrvFs MUST survive read-only winexec!
    fs::write(ws_dir.join("CaseRename.txt"), "case_rename_survived").unwrap();
    let out_cr1 = run_in_bwrap("winexec cmd.exe /c type CaseRename.txt");
    assert!(out_cr1.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out_cr1.stdout).trim(),
        "case_rename_survived"
    );
    fs::rename(ws_dir.join("CaseRename.txt"), ws_dir.join("caserename.txt")).unwrap();
    let out_cr2 = run_in_bwrap("winexec cmd.exe /c type caserename.txt");
    assert!(
        out_cr2.status.success(),
        "case-only rename read-only winexec failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_cr2.stdout),
        String::from_utf8_lossy(&out_cr2.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_cr2.stdout).trim(),
        "case_rename_survived"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("caserename.txt")).unwrap(),
        "case_rename_survived",
        "case-only renamed file MUST NOT be deleted on DrvFs sync cycle"
    );

    // Live NTFS `$UpCase` oracle: polytonic Greek `ᾀ.txt` (U+1F80) and `ᾈ.txt` (U+1F88) expand
    // to 2 chars under Rust `.to_uppercase()` (so `ntfs_fold_key` keeps them distinct), yet live
    // Windows NTFS `$UpCase` maps them 1:1 to the same inode! Our `seen_dst_inodes` + `O_CREAT|O_EXCL`
    // oracle MUST quarantine BOTH without overwriting or deleting either Linux file, emit a warning,
    // and fail closed if referenced!
    // Use `$ErrorActionPreference='Stop'` + `[System.IO.Directory]::GetFiles` (never non-terminating
    // `Get-ChildItem`) and assert known clean files ARE enumerated while non-ASCII aliases are absent.
    fs::write(ws_dir.join("\u{1f80}.txt"), "polytonic_lower_linux").unwrap();
    fs::write(ws_dir.join("\u{1f88}.txt"), "polytonic_title_linux").unwrap();
    let out_poly = run_in_bwrap(
        r#"winexec powershell.exe -NoProfile -Command "\$ErrorActionPreference='Stop'; \$names = [System.IO.Directory]::GetFiles([System.Environment]::CurrentDirectory) | ForEach-Object { [System.IO.Path]::GetFileName(\$_) }; if (\$names -notcontains 'caserename.txt') { throw 'MISSING_EXPECTED_FILE' }; if (\$names | Where-Object { \$_ -match '[^\x00-\x7F]' }) { throw 'POLYTONIC_NOT_QUARANTINED' }; Write-Output 'POLY_OK'""#,
    );
    assert!(
        out_poly.status.success() && String::from_utf8_lossy(&out_poly.stdout).contains("POLY_OK"),
        "live NTFS $UpCase polytonic oracle failed: status={:?} stdout={} stderr={}",
        out_poly.status,
        String::from_utf8_lossy(&out_poly.stdout),
        String::from_utf8_lossy(&out_poly.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_poly.stderr).contains("quarantined NTFS case-colliding"),
        "expected NTFS live-oracle quarantine warning in stderr, got: {}",
        String::from_utf8_lossy(&out_poly.stderr)
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("\u{1f80}.txt")).unwrap(),
        "polytonic_lower_linux",
        "ᾀ.txt MUST remain untouched on Linux"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("\u{1f88}.txt")).unwrap(),
        "polytonic_title_linux",
        "ᾈ.txt MUST remain untouched on Linux"
    );
    let out_poly_ref = run_in_bwrap(
        "winexec powershell.exe -NoProfile -Command \"Get-Content /workspace/\u{1f88}.txt\"",
    );
    assert!(
        !out_poly_ref.status.success()
            && String::from_utf8_lossy(&out_poly_ref.stderr)
                .contains("ambiguous case-colliding path"),
        "referencing NTFS-aliased ᾈ.txt MUST fail closed: status={:?} stdout={} stderr={}",
        out_poly_ref.status,
        String::from_utf8_lossy(&out_poly_ref.stdout),
        String::from_utf8_lossy(&out_poly_ref.stderr)
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("\u{1f80}.txt")).unwrap(),
        "polytonic_lower_linux"
    );
    assert_eq!(
        fs::read_to_string(ws_dir.join("\u{1f88}.txt")).unwrap(),
        "polytonic_title_linux"
    );
    fs::remove_file(ws_dir.join("\u{1f80}.txt")).unwrap();
    fs::remove_file(ws_dir.join("\u{1f88}.txt")).unwrap();

    // Timed-out `winexec` partial write in `AC\Work` MUST NOT be published back to Linux `/workspace`!
    let out_timeout_partial = run_in_bwrap(
        r#"winexec --timeout 2 powershell.exe -NoProfile -Command "Set-Content -NoNewline -Path /workspace/timeout_partial.txt -Value 'PARTIAL_DO_NOT_SYNC'; Start-Sleep -Seconds 10""#,
    );
    assert_eq!(
        out_timeout_partial.status.code(),
        Some(124),
        "timed-out winexec did not return 124: status={:?} stdout={} stderr={}",
        out_timeout_partial.status,
        String::from_utf8_lossy(&out_timeout_partial.stdout),
        String::from_utf8_lossy(&out_timeout_partial.stderr)
    );
    assert!(
        !ws_dir.join("timeout_partial.txt").exists(),
        "timed-out partial write MUST NOT sync back to Linux /workspace!"
    );
    // Next clean winexec runs pre-sync audit + prunes ghost `timeout_partial.txt` from AC\Work!
    let out_after_to = run_in_bwrap(
        r#"winexec powershell.exe -NoProfile -Command "if (Test-Path /workspace/timeout_partial.txt) { throw 'GHOST_NOT_PRUNED' }; Write-Output 'AFTER_TO_CLEAN'""#,
    );
    assert!(
        out_after_to.status.success()
            && String::from_utf8_lossy(&out_after_to.stdout).contains("AFTER_TO_CLEAN"),
        "post-timeout ghost file was not pruned: stdout={} stderr={}",
        String::from_utf8_lossy(&out_after_to.stdout),
        String::from_utf8_lossy(&out_after_to.stderr)
    );

    // 4. Gate 1 + benign dotted `good.v1` + `good.ps1` + Gate 2 kernel isolation (`probe_ext4.exe`)!
    for blocked in [
        "winexec tzutil /g",
        "winexec evil.v1",
        "winexec cmd.exe /c evil.v1.bat",
        r#"winexec 'a&p.bat'"#,
        r#"winexec cmd.exe /c 'p^.bat'"#,
        r#"winexec cmd.exe /c 'mklink /J escape C:\Windows'"#,
        "winexec --cwd /workspace/passwd_link -- cmd.exe /c echo nope",
    ] {
        let res = run_in_bwrap(blocked);
        assert_eq!(
            res.status.code(),
            Some(126),
            "ext4 Gate 1 probe `{blocked}` not blocked with 126! stdout={} stderr={}",
            String::from_utf8_lossy(&res.stdout),
            String::from_utf8_lossy(&res.stderr)
        );
    }

    let out_good_bat = run_in_bwrap("winexec good.v1");
    assert!(
        out_good_bat.status.success(),
        "ext4 benign dotted good.v1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_good_bat.stdout),
        String::from_utf8_lossy(&out_good_bat.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_good_bat.stdout).trim(),
        "ext4_dotted_bat_ok"
    );

    let out_good_ps = run_in_bwrap(
        "winexec powershell.exe -NoProfile -ExecutionPolicy Bypass -File /workspace/good.ps1",
    );
    assert!(
        out_good_ps.status.success(),
        "ext4 FILE_SHARE_READ good.ps1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_good_ps.stdout),
        String::from_utf8_lossy(&out_good_ps.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_good_ps.stdout).trim(),
        "ext4_ps_locked_ok"
    );

    let out_kernel = run_in_bwrap(&format!("winexec /workspace/probe_ext4.exe {lo_port}"));
    let k_out = String::from_utf8_lossy(&out_kernel.stdout);
    assert!(
        out_kernel.status.success(),
        "ext4 probe_ext4.exe failed: stdout={k_out} stderr={}",
        String::from_utf8_lossy(&out_kernel.stderr)
    );
    assert!(
        k_out.contains("NET_1111=BLOCKED:AccessDenied"),
        "ext4 1.1.1.1:443 did not fail with AccessDenied: {k_out}"
    );
    assert!(
        k_out.contains("NET_LO=BLOCKED"),
        "ext4 loopback not blocked: {k_out}"
    );
    assert!(
        k_out.contains("WSL_EXITED=True")
            && !k_out.contains("WSL_RC=0")
            && (k_out.contains("E_ACCESSDENIED")
                || k_out.contains("Access is denied")
                || k_out.contains("WSL_ERR=")),
        "ext4 wsl.exe did not fail cleanly with Access Denied: {k_out}"
    );
    assert!(
        k_out.contains("CWD=/workspace"),
        "ext4 CWD not redacted: {k_out}"
    );

    // 5. Win32 native reparse audit catches an NTFS junction planted inside `AC\Work` and refuses sync-back!
    let ledger_raw = fs::read_to_string(state_tmp.path().join("win-bridge/sessions.json"))
        .expect("read ext4 sessions.json");
    let ledger_arr: serde_json::Value = serde_json::from_str(&ledger_raw).unwrap();
    let entry = &ledger_arr.as_array().unwrap()[0];
    assert_eq!(
        entry["staged_ext4"], true,
        "expected staged_ext4=true in ledger: {ledger_raw}"
    );
    let ac_work_win = entry["win_ws_root"].as_str().unwrap().to_string();
    let ac_work_wsl = wslpath_u(&ac_work_win);
    assert!(
        ac_work_wsl.is_dir(),
        "AC\\Work must exist while active: {}",
        ac_work_wsl.display()
    );

    // 5a. Pre-existing NTFS junction in `AC\Work` is caught immediately by `sync_staged_in` O_NOFOLLOW pruner!
    let pre_junc_win = format!(r"{ac_work_win}\planted_junc_pre");
    let pre_junc_st = Command::new("/mnt/c/Windows/System32/cmd.exe")
        .args([
            "/d",
            "/c",
            "mklink",
            "/J",
            &pre_junc_win,
            r"C:\Windows\System32",
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .expect("plant pre-exec NTFS junction in AC\\Work");
    assert!(pre_junc_st.success(), "mklink /J pre-exec failed");

    let out_pre_junc = run_in_bwrap("winexec cmd.exe /c echo blocked_by_sync_in");
    assert!(
        !out_pre_junc.status.success()
            && String::from_utf8_lossy(&out_pre_junc.stderr).contains("refusing symlink"),
        "sync_staged_in pruner did not reject pre-existing junction! stdout={} stderr={}",
        String::from_utf8_lossy(&out_pre_junc.stdout),
        String::from_utf8_lossy(&out_pre_junc.stderr)
    );
    let _ = Command::new("/mnt/c/Windows/System32/cmd.exe")
        .args(["/d", "/c", "rmdir", &pre_junc_win])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status();

    // 5b. NTFS junction planted DURING Windows execution is caught by `DoExec` post-TerminateJobObject
    // Win32 native reparse audit (`WORK_REPARSE_CLEAN=0`, exit 126, sync-back refused!) AND blocks
    // subsequent `winexec` via pre-sync `--audit-staged-work`!
    let planted_junc_win = format!(r"{ac_work_win}\planted_junc");
    let mid_child = build_bwrap_cmd(
        r#"winexec powershell.exe -NoProfile -Command "Set-Content -NoNewline -Path /workspace/after_junc.txt -Value 'SHOULD_NOT_SYNC'; Start-Sleep -Milliseconds 1500""#,
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("spawn mid-exec junction probe");

    let wait_j = Instant::now();
    while !ac_work_wsl.join("after_junc.txt").exists() {
        assert!(
            wait_j.elapsed() < Duration::from_secs(10),
            "mid-exec child never created after_junc.txt in AC\\Work"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let junc_st = Command::new("/mnt/c/Windows/System32/cmd.exe")
        .args([
            "/d",
            "/c",
            "mklink",
            "/J",
            &planted_junc_win,
            r"C:\Windows\System32",
        ])
        .current_dir("/mnt/c/Windows/System32")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .expect("plant mid-exec NTFS junction in AC\\Work");
    assert!(junc_st.success(), "mklink /J into AC\\Work failed");

    let out_junc = mid_child
        .wait_with_output()
        .expect("wait mid-exec junction probe");
    assert_eq!(
        out_junc.status.code(),
        Some(126),
        "DoExec Win32 post-exec reparse audit did not reject mid-exec junction in AC\\Work! stdout={} stderr={}",
        String::from_utf8_lossy(&out_junc.stdout),
        String::from_utf8_lossy(&out_junc.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_junc.stderr).contains("refusing staged sync-back"),
        "missing post-exec sync-back refusal stderr: {}",
        String::from_utf8_lossy(&out_junc.stderr)
    );
    assert!(
        !ws_dir.join("after_junc.txt").exists(),
        "sync-back MUST NOT run when WORK_REPARSE_CLEAN != 1"
    );
    // Subsequent winexec MUST also fail closed via pre-sync `--audit-staged-work` while junction persists!
    let out_junc_recheck = run_in_bwrap("winexec cmd.exe /c echo blocked_by_pre_audit");
    assert_eq!(
        out_junc_recheck.status.code(),
        Some(126),
        "pre-sync --audit-staged-work did not reject lingering junction! stdout={} stderr={}",
        String::from_utf8_lossy(&out_junc_recheck.stdout),
        String::from_utf8_lossy(&out_junc_recheck.stderr)
    );

    // 6. `wb.stop()` safely deletes `AC\Work` (including planted junction without touching target!) & retires `sessions.json`!
    wb.stop();
    assert!(
        !ac_work_wsl.exists(),
        "AC\\Work was not deleted by wb.stop(): {}",
        ac_work_wsl.display()
    );
    let ledger_after = fs::read_to_string(state_tmp.path().join("win-bridge/sessions.json"))
        .expect("read ext4 sessions.json after stop");
    assert_eq!(
        ledger_after.trim(),
        "[]",
        "ext4 sessions.json was not cleanly retired after stop(): {ledger_after}"
    );

    // 7. `stop()` cancellation during first-call lazy init (while blocked on `compile.lock`)
    // MUST abort promptly (<3s), return shutdown exit code 130, and leave zero leaked profile/ledger!
    {
        let cancel_ws = tempfile::TempDir::new().unwrap();
        let cancel_state = tempfile::TempDir::new().unwrap();
        let wb_dir = cancel_state.path().join("win-bridge");
        fs::create_dir_all(&wb_dir).unwrap();
        let compile_lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(wb_dir.join("compile.lock"))
            .unwrap();
        compile_lock_file.lock().unwrap();

        let mut wb_cancel =
            berth::win_bridge::WinBridgeHandle::start(berth::win_bridge::WinBridgeConfig {
                account_key: "e2e-cancel-init".into(),
                workspace_root: cancel_ws.path().to_path_buf(),
                real_home: dirs::home_dir().unwrap_or_else(|| PathBuf::from("/root")),
                state_dir: cancel_state.path().to_path_buf(),
                cage_hostname: "dev-cancel-1".into(),
                cage_timezone: "America/Chicago".into(),
                cage_locale: "en_US.UTF-8".into(),
                extra_secrets: vec![],
                writable_ext_dirs: vec![],
                pinned_writable_ext_dev_inos: vec![],
                pinned_workspace_fd: None,
            })
            .expect("start lazy bridge for cancellation test");

        let sock_c = wb_cancel.sock_host_path().to_path_buf();
        let tok_c = wb_cancel.token_host_path().to_path_buf();
        let client_handle = std::thread::spawn(move || {
            Command::new(&berth_bin)
                .args([
                    "__win-bridge-exec",
                    "--sock",
                    sock_c.to_str().unwrap(),
                    "--token-file",
                    tok_c.to_str().unwrap(),
                    "--",
                    "cmd.exe",
                    "/c",
                    "echo",
                    "should_cancel",
                ])
                .stdin(Stdio::null())
                .output()
                .expect("spawn __win-bridge-exec for lazy-init cancellation")
        });

        // Give the client request time to enter lazy init and wait on `compile.lock`.
        std::thread::sleep(Duration::from_millis(200));
        let stop_cancel_t0 = Instant::now();
        wb_cancel.stop();
        let stop_cancel_elapsed = stop_cancel_t0.elapsed();
        drop(compile_lock_file);

        let cancel_out = client_handle.join().expect("join cancel client");
        assert!(
            stop_cancel_elapsed < Duration::from_secs(3),
            "wb.stop() stalled during first-call lazy init cancellation: {stop_cancel_elapsed:?}"
        );
        assert_eq!(
            cancel_out.status.code(),
            Some(130),
            "cancelled first-call lazy init did not return 130: status={:?} stderr={}",
            cancel_out.status,
            String::from_utf8_lossy(&cancel_out.stderr)
        );
        assert!(
            !cancel_state
                .path()
                .join("win-bridge/sessions.json")
                .exists(),
            "cancelled lazy init must leave zero leaked sessions.json entries"
        );
    }

    let _ = lo_srv.kill();
    let _ = lo_srv.wait();
    let _ = fs::remove_file(&srv_ps);
    let _ = fs::remove_file(&port_f);
}
