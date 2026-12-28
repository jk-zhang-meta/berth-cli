//! Comprehensive unit and in-process integration tests for `crate::workstation`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use russh::ChannelMsg;
use russh::keys::PrivateKeyWithHashAlg;
use russh::keys::ssh_key::PublicKey;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::host_mounts::{MountAccess, SensitivePathGuard};
use crate::workstation::fs_backend::{
    FsDirEntry, FsErrorKind, FsFileType, FsHandleId, FsMeta, FsOpenFlags, FsResult, FsSetAttr,
    FsStatVfs, HostFsBackend, MountPolicyGuard, NtfsCompatValidator, PosixHostFs,
    WindowsNtfsHostFs, write_all_loop,
};
use crate::workstation::inbox::{
    BRACKETED_PASTE_END, BRACKETED_PASTE_START, HostShellType, InboxBroker, InboxError,
    InboxPasteOutcome, PNG_SIGNATURE, WorkstationExtraMount, WorkstationStateJson, png_crc32,
    strip_png_metadata,
};
use crate::workstation::sftp_server::{
    EXT_BARRIER_ACK, EXT_FSYNC, EXT_HARDLINK, EXT_NOTIFY_INVAL, EXT_POSIX_RENAME, EXT_READDIRPLUS,
    EXT_STATVFS, ExtendedSftpServer, InvalKind, MAX_READDIRPLUS_REPLY_BYTES,
    MAX_SFTP_IO_CHUNK_BYTES, NotifyInvalPayload, SSH_FX_BAD_MESSAGE, SSH_FX_EOF, SSH_FX_FAILURE,
    SSH_FX_OK, SSH_FX_OP_UNSUPPORTED, SSH_FX_PERMISSION_DENIED, SSH_FXF_CREAT, SSH_FXF_READ,
    SSH_FXF_TRUNC, SSH_FXF_WRITE, SSH_FXP_ATTRS, SSH_FXP_CLOSE, SSH_FXP_DATA, SSH_FXP_EXTENDED,
    SSH_FXP_EXTENDED_REPLY, SSH_FXP_FSETSTAT, SSH_FXP_HANDLE, SSH_FXP_INIT, SSH_FXP_NAME,
    SSH_FXP_OPEN, SSH_FXP_OPENDIR, SSH_FXP_READ, SSH_FXP_READDIR, SSH_FXP_SETSTAT, SSH_FXP_STAT,
    SSH_FXP_STATUS, SSH_FXP_VERSION, SSH_FXP_WRITE, SftpCoherenceHub, WireFileAttrs,
    decode_notify_inval_payload, decode_readdirplus_reply, decode_statvfs_reply,
    encode_barrier_ack_request, frame_sftp_packet, put_file_attrs, put_string, read_bytes,
    read_file_attrs, read_sftp_packet, read_string, read_u32, try_encode_readdirplus_reply_capped,
    write_raw_sftp_frame,
};
use crate::workstation::ssh_server::{
    DEFAULT_MAX_HOST_CALL_DEPTH, ExecLifecycleEvent, ExecLifecycleObserver, HOST_CALL_DEPTH_ENV,
    POST_SSH_BARRIER_FAILURE_EXIT_CODE, WorkstationMode, WorkstationRegionalEnv,
    WorkstationSshConfig, WorkstationSshError, WorkstationSshServer, build_scrubbed_host_env,
    build_scrubbed_host_env_with_region, build_scrubbed_host_env_with_region_and_probe,
    check_and_increment_host_call_depth, detect_workstation_host_metadata,
    generate_ephemeral_ed25519_keypair, is_curated_windows_utf8_locale,
    resolve_host_supported_locale_with,
};

// ---------------------------------------------------------------------------
// Test fixture helpers
// ---------------------------------------------------------------------------

struct TestSandbox {
    _tmp: TempDir,
    home: PathBuf,
    workspace: PathBuf,
    extra: PathBuf,
    ssh_dir: PathBuf,
    state_dir: PathBuf,
    outside: PathBuf,
    guard: SensitivePathGuard,
}

impl TestSandbox {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let base = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
        let home = base.join("home");
        let workspace = home.join("workspace");
        let extra = home.join("extra");
        let ssh_dir = home.join(".ssh");
        let state_dir = base.join("berth_state");
        let config_dir = base.join("berth_config");
        let outside = base.join("outside");

        for dir in [
            &home,
            &workspace,
            &extra,
            &ssh_dir,
            &state_dir,
            &config_dir,
            &outside,
        ] {
            fs::create_dir_all(dir).expect("create fixture dir");
        }
        fs::write(ssh_dir.join("id_ed25519"), b"PRIVATE-KEY-MATERIAL\n").expect("write ssh key");
        fs::write(outside.join("secret.txt"), b"OUTSIDE-SECRET\n").expect("write outside");

        let guard = SensitivePathGuard::new(&home, &state_dir, &config_dir, &[]);
        Self {
            _tmp: tmp,
            home,
            workspace,
            extra,
            ssh_dir,
            state_dir,
            outside,
            guard,
        }
    }

    fn policy_guard_posix(&self) -> Arc<MountPolicyGuard> {
        let guard = MountPolicyGuard::new(Arc::new(PosixHostFs::new()), self.guard.clone());
        guard
            .add_grant("workspace", &self.workspace, MountAccess::Rw)
            .expect("grant workspace");
        Arc::new(guard)
    }
}

struct RecordingObserver {
    events: Mutex<Vec<ExecLifecycleEvent>>,
}

impl RecordingObserver {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
        })
    }

    fn snapshot(&self) -> Vec<ExecLifecycleEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl ExecLifecycleObserver for RecordingObserver {
    fn on_event(&self, event: ExecLifecycleEvent) {
        self.events.lock().unwrap().push(event);
    }
}

struct TestClientHandler {
    expected_host_key: PublicKey,
}

impl russh::client::Handler for TestClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(server_public_key.key_data() == self.expected_host_key.key_data())
    }
}

fn build_png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = png_crc32(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
    out
}

fn build_test_png_with_metadata() -> (Vec<u8>, Vec<u8>) {
    // Minimal 1x1 RGB IHDR (13 bytes).
    let ihdr_data: [u8; 13] = [
        0, 0, 0, 1, // width = 1
        0, 0, 0, 1, // height = 1
        8, // bit depth = 8
        2, // color type = truecolor RGB
        0, 0, 0, // compression, filter, interlace
    ];
    let srgb_data: [u8; 1] = [0]; // perceptual
    let gama_data: [u8; 4] = 45455u32.to_be_bytes();
    let trns_data: [u8; 6] = [0, 0, 0, 0, 0, 0];
    // Synthetic compressed IDAT bytes (preserved verbatim).
    let idat_data = b"\x78\x9c\x63\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00".to_vec();

    let mut png = Vec::new();
    png.extend_from_slice(&PNG_SIGNATURE);
    png.extend_from_slice(&build_png_chunk(b"IHDR", &ihdr_data));
    png.extend_from_slice(&build_png_chunk(b"sRGB", &srgb_data));
    png.extend_from_slice(&build_png_chunk(b"gAMA", &gama_data));
    png.extend_from_slice(&build_png_chunk(b"tRNS", &trns_data));
    // Metadata chunks that MUST be stripped:
    png.extend_from_slice(&build_png_chunk(b"eXIf", b"MM\x00\x2aFAKE-GPS-EXIF"));
    png.extend_from_slice(&build_png_chunk(b"tEXt", b"Author\0alice@host"));
    png.extend_from_slice(&build_png_chunk(b"zTXt", b"Comment\0\x00compressed-secret"));
    png.extend_from_slice(&build_png_chunk(
        b"iTXt",
        b"Title\0\x00\x00\x00\x00host-path",
    ));
    png.extend_from_slice(&build_png_chunk(b"tIME", &[0x07, 0xEA, 12, 23, 15, 36, 0]));
    png.extend_from_slice(&build_png_chunk(b"IDAT", &idat_data));
    png.extend_from_slice(&build_png_chunk(b"IEND", &[]));
    // Trailing polyglot bytes after IEND that MUST also be stripped:
    png.extend_from_slice(b"TRAILING-JUNK-SECRET");

    (png, idat_data)
}

fn parse_png_chunk_types_and_verify_crcs(png: &[u8]) -> Vec<([u8; 4], Vec<u8>)> {
    assert_eq!(&png[..8], &PNG_SIGNATURE);
    let mut pos = 8usize;
    let mut chunks = Vec::new();
    while pos < png.len() {
        let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
        let ctype: [u8; 4] = png[pos + 4..pos + 8].try_into().unwrap();
        let data = png[pos + 8..pos + 8 + len].to_vec();
        let stored_crc = u32::from_be_bytes(png[pos + 8 + len..pos + 12 + len].try_into().unwrap());
        assert_eq!(stored_crc, png_crc32(&ctype, &data), "CRC mismatch");
        chunks.push((ctype, data));
        pos += 12 + len;
    }
    assert_eq!(pos, png.len());
    chunks
}

// ---------------------------------------------------------------------------
// 1. PosixHostFs + MountPolicyGuard tests
// ---------------------------------------------------------------------------

#[test]
fn posix_atomic_rename_hardlink_and_git_index_lock_excl() {
    let sb = TestSandbox::new();
    let guard = sb.policy_guard_posix();

    // `.git/index.lock` O_CREAT|O_EXCL contention
    guard.mkdir("/workspace/.git", 0o755).expect("mkdir .git");
    let lock_h1 = guard
        .create_exclusive("/workspace/.git/index.lock", 0o644)
        .expect("acquire index.lock");
    let lock_err = guard
        .create_exclusive("/workspace/.git/index.lock", 0o644)
        .expect_err("second O_CREAT|O_EXCL must fail with AlreadyExists");
    assert_eq!(lock_err.kind, FsErrorKind::AlreadyExists);
    guard.write(lock_h1, 0, b"lock").expect("write lock");
    guard.fsync(lock_h1).expect("fsync lock");
    guard.close(lock_h1).expect("close lock");
    guard
        .unlink("/workspace/.git/index.lock")
        .expect("unlink lock");
    let lock_h2 = guard
        .create_exclusive("/workspace/.git/index.lock", 0o644)
        .expect("re-acquire index.lock after unlink");
    guard.close(lock_h2).expect("close lock2");

    // Atomic posix_rename replacing existing destination
    fs::write(sb.workspace.join("old.txt"), b"new-content").unwrap();
    fs::write(sb.workspace.join("dst.txt"), b"old-content").unwrap();
    let old_meta = guard.stat("/workspace/old.txt").unwrap();

    // Standard SFTP v3 rename_no_replace must reject overwriting existing destination
    let err = guard
        .rename_no_replace("/workspace/old.txt", "/workspace/dst.txt")
        .expect_err("rename_no_replace must fail when dst exists");
    assert_eq!(err.kind, FsErrorKind::AlreadyExists);

    // Atomic posix_rename replaces destination preserving source inode!
    guard
        .posix_rename("/workspace/old.txt", "/workspace/dst.txt")
        .expect("posix_rename atomic replace");
    let dst_meta = guard.stat("/workspace/dst.txt").unwrap();
    assert_eq!((dst_meta.dev, dst_meta.ino), (old_meta.dev, old_meta.ino));
    assert_eq!(
        fs::read(sb.workspace.join("dst.txt")).unwrap(),
        b"new-content"
    );
    assert!(!sb.workspace.join("old.txt").exists());

    // Hardlink shares exact (dev, ino) with nlink == 2
    guard
        .hardlink("/workspace/dst.txt", "/workspace/dst-hardlink.txt")
        .expect("hardlink");
    let link_meta = guard.stat("/workspace/dst-hardlink.txt").unwrap();
    assert_eq!((link_meta.dev, link_meta.ino), (dst_meta.dev, dst_meta.ino));
    assert_eq!(link_meta.nlink, 2);
}

#[test]
fn posix_path_traversal_symlink_escape_and_sensitive_path_guard() {
    let sb = TestSandbox::new();
    let guard = sb.policy_guard_posix();

    // 1. Granting protected directories (`~/.ssh`, `$HOME`, Berth state dir) denied
    assert_eq!(
        guard
            .add_grant("ssh", &sb.ssh_dir, MountAccess::Ro)
            .expect_err("granting ~/.ssh must fail")
            .kind,
        FsErrorKind::PermissionDenied
    );
    assert_eq!(
        guard
            .add_grant("home", &sb.home, MountAccess::Ro)
            .expect_err("granting $HOME must fail")
            .kind,
        FsErrorKind::PermissionDenied
    );
    assert_eq!(
        guard
            .add_grant("state", &sb.state_dir, MountAccess::Ro)
            .expect_err("granting berth state dir must fail")
            .kind,
        FsErrorKind::PermissionDenied
    );

    // 2. Parent traversal `..` denied
    assert_eq!(
        guard
            .stat("/workspace/../outside/secret.txt")
            .expect_err("`..` traversal must fail")
            .kind,
        FsErrorKind::PermissionDenied
    );
    assert_eq!(
        guard
            .open("/workspace/../.ssh/id_ed25519", FsOpenFlags::read_only())
            .expect_err("`..` to .ssh must fail")
            .kind,
        FsErrorKind::PermissionDenied
    );

    // 3. Symlink escape outside grant root (both to outside file and ~/.ssh/id_ed25519) denied
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(
            sb.outside.join("secret.txt"),
            sb.workspace.join("escape_abs"),
        )
        .unwrap();
        symlink("../.ssh/id_ed25519", sb.workspace.join("escape_ssh")).unwrap();
        symlink(&sb.outside, sb.workspace.join("escape_dir")).unwrap();

        assert_eq!(
            guard
                .open("/workspace/escape_abs", FsOpenFlags::read_only())
                .expect_err("abs symlink escape must be denied")
                .kind,
            FsErrorKind::PermissionDenied
        );
        assert_eq!(
            guard
                .open("/workspace/escape_ssh", FsOpenFlags::read_only())
                .expect_err("relative symlink to ~/.ssh/id_ed25519 must be denied")
                .kind,
            FsErrorKind::PermissionDenied
        );
        assert_eq!(
            guard
                .stat("/workspace/escape_dir/secret.txt")
                .expect_err("directory symlink escape must be denied")
                .kind,
            FsErrorKind::PermissionDenied
        );

        // Creating an escaping symlink via backend is also denied
        assert_eq!(
            guard
                .symlink("/workspace/bad_link", "../../outside/secret.txt")
                .expect_err("creating escaping symlink must be denied")
                .kind,
            FsErrorKind::PermissionDenied
        );

        // Legitimate in-root relative symlink is allowed!
        fs::create_dir_all(sb.workspace.join("sub")).unwrap();
        fs::write(sb.workspace.join("allowed.txt"), b"ok-data").unwrap();
        guard
            .symlink("/workspace/sub/good_link", "../allowed.txt")
            .expect("in-root relative symlink allowed");
        let h = guard
            .open("/workspace/sub/good_link", FsOpenFlags::read_only())
            .expect("open in-root symlink");
        assert_eq!(guard.read(h, 0, 64).unwrap(), b"ok-data");
        guard.close(h).unwrap();
    }

    // 4. Nested `.ssh/id_ed25519` inside workspace is ALSO blocked and filtered from listings
    fs::create_dir_all(sb.workspace.join(".ssh")).unwrap();
    fs::write(sb.workspace.join(".ssh/id_ed25519"), b"nested-key").unwrap();
    assert_eq!(
        guard
            .open("/workspace/.ssh/id_ed25519", FsOpenFlags::read_only())
            .expect_err("nested .ssh/id_ed25519 must be blocked")
            .kind,
        FsErrorKind::PermissionDenied
    );
    let (_exp, _gen, entries) = guard.readdir_plus("/workspace").unwrap();
    assert!(
        entries.iter().all(|e| e.name != ".ssh"),
        ".ssh must be hidden from readdir_plus"
    );
}

#[test]
fn instant_revocation_and_generation_bump_invalidate_already_open_handles() {
    let sb = TestSandbox::new();
    let guard = sb.policy_guard_posix();

    fs::write(sb.workspace.join("live.txt"), b"hello world").unwrap();
    let h = guard
        .open("/workspace/live.txt", FsOpenFlags::read_write_create(0o644))
        .expect("open live.txt");
    assert_eq!(guard.read(h, 0, 5).unwrap(), b"hello");

    // Revoke grant while handle `h` is ALREADY OPEN!
    assert!(guard.revoke_grant("workspace").is_some());

    // Every operation on the already-open handle MUST immediately fail with Revoked!
    assert_eq!(guard.read(h, 0, 5).unwrap_err().kind, FsErrorKind::Revoked);
    assert_eq!(
        guard.write(h, 0, b"X").unwrap_err().kind,
        FsErrorKind::Revoked
    );
    assert_eq!(guard.fsync(h).unwrap_err().kind, FsErrorKind::Revoked);
    assert_eq!(guard.fstat(h).unwrap_err().kind, FsErrorKind::Revoked);
    assert_eq!(
        guard.stat("/workspace/live.txt").unwrap_err().kind,
        FsErrorKind::Revoked
    );

    // Re-grant under a new generation and verify replacing generation invalidates open handles too
    let g1 = guard
        .add_grant("workspace", &sb.workspace, MountAccess::Rw)
        .unwrap();
    let h2 = guard
        .open("/workspace/live.txt", FsOpenFlags::read_only())
        .unwrap();
    assert_eq!(guard.read(h2, 0, 5).unwrap(), b"hello");

    let g2 = guard
        .add_grant("workspace", &sb.workspace, MountAccess::Ro)
        .unwrap();
    assert!(g2.generation > g1.generation);
    assert_eq!(guard.read(h2, 0, 5).unwrap_err().kind, FsErrorKind::Revoked);

    // Read-only grant allows reads, blocks writes/mutations
    let h_ro = guard
        .open("/workspace/live.txt", FsOpenFlags::read_only())
        .unwrap();
    assert_eq!(guard.read(h_ro, 0, 11).unwrap(), b"hello world");
    assert_eq!(
        guard.write(h_ro, 0, b"nope").unwrap_err().kind,
        FsErrorKind::ReadOnly
    );
    assert_eq!(
        guard
            .open("/workspace/new.txt", FsOpenFlags::create_exclusive(0o644))
            .unwrap_err()
            .kind,
        FsErrorKind::ReadOnly
    );
    guard.close(h_ro).unwrap();

    // Cross-grant rename/hardlink denied
    guard
        .add_grant("workspace", &sb.workspace, MountAccess::Rw)
        .unwrap();
    guard
        .add_grant("extra", &sb.extra, MountAccess::Rw)
        .unwrap();
    assert_eq!(
        guard
            .hardlink("/workspace/live.txt", "/extra/link.txt")
            .unwrap_err()
            .kind,
        FsErrorKind::CrossDevice
    );
    assert_eq!(
        guard
            .posix_rename("/workspace/live.txt", "/extra/moved.txt")
            .unwrap_err()
            .kind,
        FsErrorKind::CrossDevice
    );
}

// ---------------------------------------------------------------------------
// 2. NtfsCompatValidator + WindowsNtfsHostFs tests (pure Rust, runs on Linux CI!)
// ---------------------------------------------------------------------------

#[test]
fn ntfs_reserved_device_names_trailing_dots_spaces_and_bad_chars() {
    let invalid_names = [
        "CON",
        "con",
        "PRN",
        "AUX",
        "NUL",
        "nul",
        "COM1",
        "com9",
        "LPT1",
        "lpt9",
        "COM1.txt",
        "NUL.tar.gz",
        "prn.rs",
        "aux .log",
        "foo.",
        "bar..",
        "baz ",
        "qux  ",
        "a<b",
        "a>b",
        "a:b",
        "a\"b",
        "a|b",
        "a?b",
        "a*b",
        "ctrl\x07char",
    ];
    for name in invalid_names {
        let err = NtfsCompatValidator::validate_component(name)
            .expect_err(&format!("expected EINVAL for `{name}`"));
        assert_eq!(
            err.kind,
            FsErrorKind::InvalidInput,
            "wrong error kind for `{name}`: {err:?}"
        );
    }

    let valid_names = [
        "README.md",
        "CONSOLE",
        "COM10",
        "LPT0",
        "NULLED.txt",
        "file.con",
        ".gitignore",
        "foo.bar.baz",
    ];
    for name in valid_names {
        NtfsCompatValidator::validate_component(name)
            .unwrap_or_else(|e| panic!("expected `{name}` to be valid NTFS name, got {e:?}"));
    }
}

#[test]
fn ntfs_case_collision_reparse_escape_and_sharing_retry() {
    let sb = TestSandbox::new();
    let ntfs = WindowsNtfsHostFs::new().with_retry_policy(4, Duration::from_millis(1));

    // Create `foo.txt`
    let h = ntfs
        .create_exclusive(&sb.workspace, Path::new("foo.txt"), 0o644)
        .expect("create foo.txt");
    ntfs.write(h, 0, b"lower").unwrap();
    ntfs.close(h).unwrap();

    // Case collision: creating `Foo.txt` or `FOO.TXT` MUST fail with NameCollision!
    assert_eq!(
        ntfs.create_exclusive(&sb.workspace, Path::new("Foo.txt"), 0o644)
            .unwrap_err()
            .kind,
        FsErrorKind::NameCollision
    );
    assert_eq!(
        ntfs.open(
            &sb.workspace,
            Path::new("FOO.TXT"),
            FsOpenFlags::read_write_create(0o644),
        )
        .unwrap_err()
        .kind,
        FsErrorKind::NameCollision
    );
    assert_eq!(
        ntfs.mkdir(&sb.workspace, Path::new("Foo.txt"), 0o755)
            .unwrap_err()
            .kind,
        FsErrorKind::NameCollision
    );
    assert_eq!(
        ntfs.hardlink(&sb.workspace, Path::new("foo.txt"), Path::new("FOO.txt"))
            .unwrap_err()
            .kind,
        FsErrorKind::NameCollision
    );

    // Renaming a *different* file `bar.txt` to `Foo.txt` collides with `foo.txt` -> denied!
    let hb = ntfs
        .create_exclusive(&sb.workspace, Path::new("bar.txt"), 0o644)
        .unwrap();
    ntfs.close(hb).unwrap();
    assert_eq!(
        ntfs.posix_rename(&sb.workspace, Path::new("bar.txt"), Path::new("Foo.txt"))
            .unwrap_err()
            .kind,
        FsErrorKind::NameCollision
    );

    // Reserved name rejected through backend too
    assert_eq!(
        ntfs.create_exclusive(&sb.workspace, Path::new("COM1.txt"), 0o644)
            .unwrap_err()
            .kind,
        FsErrorKind::InvalidInput
    );
    assert_eq!(
        ntfs.create_exclusive(&sb.workspace, Path::new("trail."), 0o644)
            .unwrap_err()
            .kind,
        FsErrorKind::InvalidInput
    );

    // Same-file case rename `foo.txt -> Foo.txt` is allowed!
    ntfs.posix_rename(&sb.workspace, Path::new("foo.txt"), Path::new("Foo.txt"))
        .expect("in-place case rename allowed");

    // Reparse-point / junction escape detection
    let win_root = Path::new(r"C:\Users\alice\project");
    assert!(
        NtfsCompatValidator::validate_reparse_target(win_root, Path::new("sub"), r"..\src\main.rs")
            .is_ok()
    );
    assert!(
        NtfsCompatValidator::validate_reparse_target(
            win_root,
            Path::new(""),
            r"\\?\C:\Users\alice\project\docs\readme.md"
        )
        .is_ok()
    );
    assert_eq!(
        NtfsCompatValidator::validate_reparse_target(
            win_root,
            Path::new("sub"),
            r"..\..\.ssh\id_ed25519"
        )
        .unwrap_err()
        .kind,
        FsErrorKind::PermissionDenied
    );
    assert_eq!(
        NtfsCompatValidator::validate_reparse_target(
            win_root,
            Path::new(""),
            r"\??\C:\Windows\System32\config\SAM"
        )
        .unwrap_err()
        .kind,
        FsErrorKind::PermissionDenied
    );

    // Bounded sharing-contention retry recovers on transient ERROR_SHARING_VIOLATION (32)
    let mut attempts = 0usize;
    let recovered =
        NtfsCompatValidator::retry_sharing_contention(4, Duration::from_millis(1), || {
            attempts += 1;
            if attempts < 3 {
                Err(io::Error::from_raw_os_error(32))
            } else {
                Ok("renamed-atomically")
            }
        })
        .expect("transient sharing violation should recover");
    assert_eq!(recovered, "renamed-atomically");
    assert_eq!(attempts, 3);

    // Persistent contention fails cleanly with Busy after bounded retries
    let mut fail_attempts = 0usize;
    let err =
        NtfsCompatValidator::retry_sharing_contention::<(), _>(3, Duration::from_millis(1), || {
            fail_attempts += 1;
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "locked"))
        })
        .expect_err("persistent sharing contention must fail");
    assert_eq!(err.kind, FsErrorKind::Busy);
    assert_eq!(fail_attempts, 3);
}

// ---------------------------------------------------------------------------
// 3. Real in-process russh client <-> WorkstationSshServer over tokio::io::duplex
// ---------------------------------------------------------------------------

async fn connect_in_process_ssh(
    server: &WorkstationSshServer,
    client_key: russh::keys::ssh_key::PrivateKey,
) -> (
    russh::client::Handle<TestClientHandler>,
    bool,
    tokio::task::JoinHandle<()>,
) {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let host_pub = server.host_public_key();
    let server_clone = server.clone();
    let server_task = tokio::spawn(async move {
        if let Ok(session) = server_clone.serve_stream(server_io).await {
            let _ = session.await;
        }
    });

    let client_cfg = Arc::new(russh::client::Config::default());
    let mut handle = russh::client::connect_stream(
        client_cfg,
        client_io,
        TestClientHandler {
            expected_host_key: host_pub,
        },
    )
    .await
    .expect("russh client connect_stream");

    let auth_res = handle
        .authenticate_publickey(
            "workstation",
            PrivateKeyWithHashAlg::new(Arc::new(client_key), None),
        )
        .await
        .expect("authenticate_publickey RPC");

    (handle, auth_res.success(), server_task)
}

#[tokio::test]
async fn ssh_publickey_auth_pass_wrong_key_reject_and_mode_off() {
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let good_key = generate_ephemeral_ed25519_keypair("good-client").unwrap();
    let wrong_key = generate_ephemeral_ed25519_keypair("wrong-client").unwrap();

    let cfg = WorkstationSshConfig::new(
        good_key.public_key().clone(),
        WorkstationMode::Standard,
        Arc::clone(&hub),
        sb.workspace.clone(),
    )
    .unwrap();
    let server = WorkstationSshServer::new(cfg);

    // 1. Pinned client key succeeds
    let (handle, ok, srv_task) = connect_in_process_ssh(&server, good_key.clone()).await;
    assert!(ok, "pinned client public key must authenticate");
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;

    // 2. Wrong client key is rejected
    let (handle2, ok2, srv_task2) = connect_in_process_ssh(&server, wrong_key).await;
    assert!(!ok2, "unpinned client public key must be rejected");
    let _ = handle2
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task2.await;

    // 3. WorkstationMode::Off immediately rejects stream
    let off_cfg = WorkstationSshConfig::new(
        good_key.public_key().clone(),
        WorkstationMode::Off,
        hub,
        sb.workspace.clone(),
    )
    .unwrap();
    let off_server = WorkstationSshServer::new(off_cfg);
    let (_c, s) = tokio::io::duplex(4096);
    assert!(matches!(
        off_server.serve_stream(s).await,
        Err(WorkstationSshError::Disabled)
    ));
}

#[tokio::test]
async fn ssh_readonly_mode_blocks_exec_and_sftp_writes() {
    let sb = TestSandbox::new();
    fs::write(sb.workspace.join("hello.txt"), b"readonly-ok").unwrap();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let client_key = generate_ephemeral_ed25519_keypair("ro-client").unwrap();

    let cfg = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::ReadOnly,
        hub,
        sb.workspace.clone(),
    )
    .unwrap();
    let server = WorkstationSshServer::new(cfg);
    let (handle, authed, srv_task) = connect_in_process_ssh(&server, client_key).await;
    assert!(authed);

    // 1. SSH exec MUST be denied (`ChannelMsg::Failure`) in ReadOnly mode!
    let mut exec_ch = handle.channel_open_session().await.unwrap();
    exec_ch.exec(true, "echo should-not-run").await.unwrap();
    let msg = exec_ch.wait().await;
    assert!(
        matches!(msg, Some(ChannelMsg::Failure)),
        "expected ChannelMsg::Failure for exec in ReadOnly mode, got {msg:?}"
    );

    // 2. SFTP subsystem opens, reads work, writes fail with PermissionDenied
    let sftp_ch = handle.channel_open_session().await.unwrap();
    sftp_ch.request_subsystem(true, "sftp").await.unwrap();
    let mut stream = sftp_ch.into_stream();

    // INIT -> VERSION
    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (pkt_type, _) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(pkt_type, SSH_FXP_VERSION);

    // Open for read succeeds
    let mut open_ro = BytesMut::new();
    open_ro.put_u32(1);
    put_string(&mut open_ro, "/workspace/hello.txt");
    open_ro.put_u32(SSH_FXF_READ);
    open_ro.put_u32(0);
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_OPEN, &open_ro))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_HANDLE);
    assert_eq!(read_u32(&mut pl), Some(1));
    let ro_handle = read_string(&mut pl).unwrap();

    // Read succeeds
    let mut read_pl = BytesMut::new();
    read_pl.put_u32(2);
    put_string(&mut read_pl, &ro_handle);
    read_pl.put_u64(0);
    read_pl.put_u32(64);
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_READ, &read_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_DATA);
    assert_eq!(read_u32(&mut pl), Some(2));
    assert_eq!(read_bytes(&mut pl).unwrap(), b"readonly-ok");

    // Open for write MUST fail with SSH_FX_PERMISSION_DENIED!
    let mut open_rw = BytesMut::new();
    open_rw.put_u32(3);
    put_string(&mut open_rw, "/workspace/forbidden.txt");
    open_rw.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT);
    open_rw.put_u32(0);
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_OPEN, &open_rw))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(3));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_PERMISSION_DENIED));

    drop(stream);
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;
}

#[tokio::test]
async fn ssh_sftp_extended_ops_1mib_chunk_and_live_revocation() {
    let sb = TestSandbox::new();
    fs::write(sb.workspace.join("target.bin"), b"original-to-be-replaced").unwrap();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let client_key = generate_ephemeral_ed25519_keypair("sftp-client").unwrap();

    let cfg = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::Standard,
        Arc::clone(&hub),
        sb.workspace.clone(),
    )
    .unwrap();
    let server = WorkstationSshServer::new(cfg);
    let (handle, authed, srv_task) = connect_in_process_ssh(&server, client_key).await;
    assert!(authed);

    let sftp_ch = handle.channel_open_session().await.unwrap();
    sftp_ch.request_subsystem(true, "sftp").await.unwrap();
    let mut stream = sftp_ch.into_stream();

    // 1. INIT -> VERSION advertises all 7 extensions
    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (pkt_type, mut ver_pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(pkt_type, SSH_FXP_VERSION);
    assert_eq!(read_u32(&mut ver_pl), Some(3));
    let mut exts = BTreeMap::new();
    while !ver_pl.is_empty() {
        let k = read_string(&mut ver_pl).unwrap();
        let v = read_string(&mut ver_pl).unwrap();
        exts.insert(k, v);
    }
    for required in [
        EXT_POSIX_RENAME,
        EXT_HARDLINK,
        EXT_FSYNC,
        EXT_STATVFS,
        EXT_READDIRPLUS,
        EXT_NOTIFY_INVAL,
        EXT_BARRIER_ACK,
    ] {
        assert!(
            exts.contains_key(required),
            "missing advertised extension {required}"
        );
    }

    // 2. Open + 1 MiB chunk WRITE + fsync@openssh.com + 1 MiB chunk READ
    let mut open_pl = BytesMut::new();
    open_pl.put_u32(10);
    put_string(&mut open_pl, "/workspace/big.bin");
    open_pl.put_u32(SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
    open_pl.put_u32(0);
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_OPEN, &open_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_HANDLE);
    assert_eq!(read_u32(&mut pl), Some(10));
    let file_handle = read_string(&mut pl).unwrap();

    let payload_1mib: Vec<u8> = (0..MAX_SFTP_IO_CHUNK_BYTES)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let mut wr_pl = BytesMut::with_capacity(32 + payload_1mib.len());
    wr_pl.put_u32(11);
    put_string(&mut wr_pl, &file_handle);
    wr_pl.put_u64(0);
    wr_pl.put_u32(payload_1mib.len() as u32);
    wr_pl.put_slice(&payload_1mib);
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_WRITE, &wr_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(11));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));

    // fsync@openssh.com
    let mut fsync_pl = BytesMut::new();
    fsync_pl.put_u32(12);
    put_string(&mut fsync_pl, EXT_FSYNC);
    put_string(&mut fsync_pl, &file_handle);
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_EXTENDED, &fsync_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(12));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));

    // 1 MiB chunk READ
    let mut rd_pl = BytesMut::new();
    rd_pl.put_u32(13);
    put_string(&mut rd_pl, &file_handle);
    rd_pl.put_u64(0);
    rd_pl.put_u32(MAX_SFTP_IO_CHUNK_BYTES as u32);
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_READ, &rd_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_DATA);
    assert_eq!(read_u32(&mut pl), Some(13));
    let got_bytes = read_bytes(&mut pl).unwrap();
    assert_eq!(got_bytes.len(), MAX_SFTP_IO_CHUNK_BYTES);
    assert_eq!(got_bytes, payload_1mib);

    // 3. posix-rename@openssh.com atomically replaces existing `/workspace/target.bin`
    let mut ren_pl = BytesMut::new();
    ren_pl.put_u32(14);
    put_string(&mut ren_pl, EXT_POSIX_RENAME);
    put_string(&mut ren_pl, "/workspace/big.bin");
    put_string(&mut ren_pl, "/workspace/target.bin");
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_EXTENDED, &ren_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(14));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));
    assert_eq!(
        fs::metadata(sb.workspace.join("target.bin")).unwrap().len(),
        MAX_SFTP_IO_CHUNK_BYTES as u64
    );

    // 4. hardlink@openssh.com
    let mut hl_pl = BytesMut::new();
    hl_pl.put_u32(15);
    put_string(&mut hl_pl, EXT_HARDLINK);
    put_string(&mut hl_pl, "/workspace/target.bin");
    put_string(&mut hl_pl, "/workspace/target-link.bin");
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_EXTENDED, &hl_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(15));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));

    // 5. readdirplus@openssh.ext returns batched entries + identical inodes + nlink == 2
    let mut rdp_pl = BytesMut::new();
    rdp_pl.put_u32(16);
    put_string(&mut rdp_pl, EXT_READDIRPLUS);
    put_string(&mut rdp_pl, "/workspace");
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_EXTENDED, &rdp_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_EXTENDED_REPLY);
    let (rid, entries) = decode_readdirplus_reply(&mut pl).unwrap();
    assert_eq!(rid, 16);
    let e1 = entries.iter().find(|e| e.name == "target.bin").unwrap();
    let e2 = entries
        .iter()
        .find(|e| e.name == "target-link.bin")
        .unwrap();
    assert_eq!(e1.attrs.ino(), e2.attrs.ino());
    assert_eq!(e1.attrs.dev(), e2.attrs.dev());
    assert_eq!(e1.attrs.nlink(), Some(2));
    assert_eq!(e1.attrs.size, Some(MAX_SFTP_IO_CHUNK_BYTES as u64));

    // 6. statvfs@openssh.com
    let mut vfs_pl = BytesMut::new();
    vfs_pl.put_u32(17);
    put_string(&mut vfs_pl, EXT_STATVFS);
    put_string(&mut vfs_pl, "/workspace");
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_EXTENDED, &vfs_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_EXTENDED_REPLY);
    let (vid, vfs) = decode_statvfs_reply(&mut pl).unwrap();
    assert_eq!(vid, 17);
    assert!(vfs.bsize > 0);
    assert!(vfs.namemax > 0);

    // 7. Revoke grant live -> triggers subtree_overflow push AND rejects reads on open handle
    assert!(hub.revoke_grant("workspace"));

    // Read on already-open handle MUST fail with SSH_FX_PERMISSION_DENIED!
    let mut rd_revoked = BytesMut::new();
    rd_revoked.put_u32(18);
    put_string(&mut rd_revoked, &file_handle);
    rd_revoked.put_u64(0);
    rd_revoked.put_u32(16);
    write_raw_sftp_frame(&mut stream, &frame_sftp_packet(SSH_FXP_READ, &rd_revoked))
        .await
        .unwrap();

    let mut saw_overflow_inval = false;
    let mut saw_revoked_status = false;
    for _ in 0..4 {
        let (t, mut pl) = read_sftp_packet(&mut stream).await.unwrap().unwrap();
        if t == SSH_FXP_EXTENDED {
            let ev = decode_notify_inval_payload(&mut pl).unwrap();
            if ev.kind == InvalKind::SubtreeOverflow && ev.path == "/workspace" {
                saw_overflow_inval = true;
            }
        } else if t == SSH_FXP_STATUS {
            assert_eq!(read_u32(&mut pl), Some(18));
            assert_eq!(read_u32(&mut pl), Some(SSH_FX_PERMISSION_DENIED));
            saw_revoked_status = true;
        }
        if saw_overflow_inval && saw_revoked_status {
            break;
        }
    }
    assert!(
        saw_overflow_inval,
        "expected subtree_overflow push on revoke"
    );
    assert!(
        saw_revoked_status,
        "expected SSH_FX_PERMISSION_DENIED on already-open handle after revoke"
    );

    drop(stream);
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;
}

#[tokio::test]
async fn ssh_exec_enforces_pre_drain_env_scrub_depth_and_post_invalidate_barrier_ack_ordering() {
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let observer = RecordingObserver::new();
    let client_key = generate_ephemeral_ed25519_keypair("barrier-client").unwrap();

    let mut cfg = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::Standard,
        Arc::clone(&hub),
        sb.workspace.clone(),
    )
    .unwrap();
    cfg.observer = Some(observer.clone());
    // Inject synthetic parent env containing secrets that MUST be scrubbed!
    let mut base_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    base_env.push((
        OsString::from("BERTH_SECRET_TOKEN"),
        OsString::from("must-strip"),
    ));
    base_env.push((
        OsString::from("AGS_BERTH_LEASE"),
        OsString::from("must-strip-too"),
    ));
    base_env.push((OsString::from(HOST_CALL_DEPTH_ENV), OsString::from("1")));
    cfg.base_env_override = Some(base_env);

    let server = WorkstationSshServer::new(cfg);
    let (handle, authed, srv_task) = connect_in_process_ssh(&server, client_key).await;
    assert!(authed);

    // 1. Open live SFTP channel on the SAME SSH connection
    let sftp_ch = handle.channel_open_session().await.unwrap();
    sftp_ch.request_subsystem(true, "sftp").await.unwrap();
    let mut sftp_stream = sftp_ch.into_stream();

    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut sftp_stream, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (t, _) = read_sftp_packet(&mut sftp_stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_VERSION);

    // 2. Hold an in-flight guest SFTP write guard BEFORE issuing SSH exec!
    let in_flight_guard = hub.writes().begin_write();
    assert_eq!(hub.writes().in_flight_count(), 1);

    let mut exec_ch = handle.channel_open_session().await.unwrap();
    let cmd = "printf 'depth=%s|b=%s|a=%s' \"$_BERTH_HOST_CALL_DEPTH\" \"${BERTH_SECRET_TOKEN:-}\" \"${AGS_BERTH_LEASE:-}\" && touch host_created.txt";
    exec_ch.exec(true, cmd).await.unwrap();

    // Exec channel succeeds immediately, then blocks inside `pre_ssh_drain` while write is in flight.
    let first_msg = exec_ch.wait().await;
    assert!(matches!(first_msg, Some(ChannelMsg::Success)));

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !sb.workspace.join("host_created.txt").exists(),
        "host command must NOT execute while in-flight guest write has not drained!"
    );

    // Release the in-flight write guard -> host command runs -> server pushes notify-inval
    // and WAITS for client's barrier-ack BEFORE sending SSH exit status!
    drop(in_flight_guard);

    // Read the server-pushed `notify-inval@openssh.ext` from the SFTP channel.
    let (inval_pkt_type, mut inval_pl) =
        tokio::time::timeout(Duration::from_secs(5), read_sftp_packet(&mut sftp_stream))
            .await
            .expect("notify-inval push timeout")
            .unwrap()
            .unwrap();
    assert_eq!(inval_pkt_type, SSH_FXP_EXTENDED);
    let inval = decode_notify_inval_payload(&mut inval_pl).expect("decode notify-inval");
    assert!(inval.seq >= 1);
    assert_eq!(inval.kind, InvalKind::SubtreeOverflow);
    assert_eq!(inval.path, "/workspace");

    // Verify exit_status has NOT been sent yet (still waiting for our barrier-ack)!
    let mid_events = observer.snapshot();
    assert!(
        mid_events
            .iter()
            .any(|e| matches!(e, ExecLifecycleEvent::PostSshInvalidateStart))
    );
    assert!(
        !mid_events
            .iter()
            .any(|e| matches!(e, ExecLifecycleEvent::ExitStatusSent(_))),
        "exit status MUST NOT be sent before barrier-ack@openssh.ext!"
    );

    // Send `barrier-ack@openssh.ext` for `inval.seq`
    write_raw_sftp_frame(&mut sftp_stream, &encode_barrier_ack_request(99, inval.seq))
        .await
        .unwrap();
    let (ack_t, mut ack_pl) = read_sftp_packet(&mut sftp_stream).await.unwrap().unwrap();
    assert_eq!(ack_t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut ack_pl), Some(99));
    assert_eq!(read_u32(&mut ack_pl), Some(SSH_FX_OK));

    // Now collect exec stdout and exit status!
    let mut stdout = Vec::new();
    let mut exit_status = None;
    while let Some(msg) = exec_ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
            ChannelMsg::Close => break,
            _ => {}
        }
    }

    assert_eq!(exit_status, Some(0));
    assert_eq!(
        String::from_utf8_lossy(&stdout),
        "depth=2|b=|a=",
        "expected incremented depth=2 and ALL BERTH_*/AGS_BERTH_* scrubbed"
    );
    assert!(sb.workspace.join("host_created.txt").exists());

    // Verify exact monotonic lifecycle ordering!
    let events = observer.snapshot();
    let pos = |pred: &dyn Fn(&ExecLifecycleEvent) -> bool| -> usize {
        events
            .iter()
            .position(pred)
            .unwrap_or_else(|| panic!("missing lifecycle event in {events:?}"))
    };
    let i_drain_start = pos(&|e| matches!(e, ExecLifecycleEvent::PreSshDrainStart));
    let i_drain_done = pos(&|e| matches!(e, ExecLifecycleEvent::PreSshDrainDone));
    let i_exec_start = pos(&|e| matches!(e, ExecLifecycleEvent::ExecStart(_)));
    let i_exec_done = pos(&|e| matches!(e, ExecLifecycleEvent::ExecDone(0)));
    let i_inval_start = pos(&|e| matches!(e, ExecLifecycleEvent::PostSshInvalidateStart));
    let i_inval_done =
        pos(&|e| matches!(e, ExecLifecycleEvent::PostSshInvalidateDone(s) if *s == inval.seq));
    let i_exit = pos(&|e| matches!(e, ExecLifecycleEvent::ExitStatusSent(0)));
    assert!(i_drain_start < i_drain_done);
    assert!(i_drain_done < i_exec_start);
    assert!(i_exec_start < i_exec_done);
    assert!(i_exec_done < i_inval_start);
    assert!(i_inval_start < i_inval_done);
    assert!(i_inval_done < i_exit);

    // Also test explicit watcher overflow push over live SFTP stream
    let overflow_seq = hub.emit_watcher_overflow("/workspace");
    assert!(overflow_seq > inval.seq);
    let (ov_t, mut ov_pl) = read_sftp_packet(&mut sftp_stream).await.unwrap().unwrap();
    assert_eq!(ov_t, SSH_FXP_EXTENDED);
    let ov_ev: NotifyInvalPayload = decode_notify_inval_payload(&mut ov_pl).unwrap();
    assert_eq!(ov_ev.seq, overflow_seq);
    assert_eq!(ov_ev.kind, InvalKind::SubtreeOverflow);
    assert_eq!(ov_ev.path, "/workspace");

    drop(sftp_stream);
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;
}

#[tokio::test]
async fn host_recursion_depth_guard_enforces_max_two_and_env_scrubbing() {
    // Pure unit checks
    assert_eq!(
        check_and_increment_host_call_depth(None, DEFAULT_MAX_HOST_CALL_DEPTH).unwrap(),
        1
    );
    assert_eq!(
        check_and_increment_host_call_depth(Some("1"), DEFAULT_MAX_HOST_CALL_DEPTH).unwrap(),
        2
    );
    assert!(matches!(
        check_and_increment_host_call_depth(Some("2"), DEFAULT_MAX_HOST_CALL_DEPTH),
        Err(WorkstationSshError::RecursionDepthExceeded { next: 3, max: 2 })
    ));
    assert!(matches!(
        check_and_increment_host_call_depth(Some("not-a-num"), DEFAULT_MAX_HOST_CALL_DEPTH),
        Err(WorkstationSshError::InvalidRecursionDepth(_))
    ));

    let scrubbed = build_scrubbed_host_env(
        [
            ("PATH", "/usr/bin"),
            ("BERTH_API_KEY", "secret"),
            ("berth_lowercase", "secret"),
            ("AGS_BERTH_TOKEN", "secret"),
            ("_BERTH_HOST_CALL_DEPTH", "1"),
        ],
        2,
    );
    assert!(scrubbed.iter().any(|(k, _)| k == "PATH"));
    assert!(!scrubbed.iter().any(|(k, _)| k == "BERTH_API_KEY"));
    assert!(!scrubbed.iter().any(|(k, _)| k == "berth_lowercase"));
    assert!(!scrubbed.iter().any(|(k, _)| k == "AGS_BERTH_TOKEN"));
    assert!(
        scrubbed
            .iter()
            .any(|(k, v)| k == HOST_CALL_DEPTH_ENV && v == "2")
    );

    // End-to-end SSH exec at depth 2 -> next depth 3 MUST be blocked with exit 126
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let client_key = generate_ephemeral_ed25519_keypair("depth-client").unwrap();
    let mut cfg = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::Standard,
        hub,
        sb.workspace.clone(),
    )
    .unwrap();
    cfg.base_env_override = Some(vec![(
        OsString::from(HOST_CALL_DEPTH_ENV),
        OsString::from("2"),
    )]);
    let server = WorkstationSshServer::new(cfg);

    let (handle, authed, srv_task) = connect_in_process_ssh(&server, client_key).await;
    assert!(authed);
    let mut ch = handle.channel_open_session().await.unwrap();
    ch.exec(true, "touch should_not_exist").await.unwrap();
    let mut stderr = Vec::new();
    let mut exit_code = None;
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    assert_eq!(exit_code, Some(126));
    assert!(
        String::from_utf8_lossy(&stderr).contains("_BERTH_HOST_CALL_DEPTH"),
        "expected recursion depth message on stderr, got: {}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(!sb.workspace.join("should_not_exist").exists());

    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;
}

// ---------------------------------------------------------------------------
// 4. InboxBroker, PNG EXIF/tEXt stripper, paste rewrite, & workstation.json tests
// ---------------------------------------------------------------------------

#[test]
fn png_metadata_stripper_preserves_pixels_and_crcs_while_removing_exif_and_text() {
    let (raw_png, expected_idat) = build_test_png_with_metadata();
    let cleaned = strip_png_metadata(&raw_png).expect("strip_png_metadata");

    // Verify all chunks and CRCs are valid and ONLY allowlisted chunks remain
    let chunks = parse_png_chunk_types_and_verify_crcs(&cleaned);
    let types: Vec<&[u8; 4]> = chunks.iter().map(|(t, _)| t).collect();
    assert_eq!(
        types,
        vec![b"IHDR", b"sRGB", b"gAMA", b"tRNS", b"IDAT", b"IEND"]
    );
    // Exact pixel IDAT bytes preserved!
    let idat = chunks.iter().find(|(t, _)| t == b"IDAT").unwrap();
    assert_eq!(idat.1, expected_idat);

    // Stripped secrets must not appear anywhere in output bytes
    assert!(!cleaned.windows(4).any(|w| w == b"eXIf"));
    assert!(!cleaned.windows(4).any(|w| w == b"tEXt"));
    assert!(!cleaned.windows(4).any(|w| w == b"zTXt"));
    assert!(!cleaned.windows(4).any(|w| w == b"iTXt"));
    assert!(!cleaned.windows(4).any(|w| w == b"tIME"));
    assert!(!cleaned.windows(8).any(|w| w == b"TRAILING"));

    // Corrupt CRC rejected
    let mut bad_crc = raw_png.clone();
    let last_ihdr_crc_byte = 8 + 4 + 4 + 13 + 3;
    bad_crc[last_ihdr_crc_byte] ^= 0xFF;
    assert!(matches!(
        strip_png_metadata(&bad_crc),
        Err(InboxError::InvalidPng(_))
    ));

    // Bad signature rejected
    assert!(matches!(
        strip_png_metadata(b"not-a-png"),
        Err(InboxError::InvalidPng(_))
    ));
}

#[test]
fn inbox_broker_paste_rewrite_symlink_oversize_and_clipboard_png() {
    let sb = TestSandbox::new();
    let broker = InboxBroker::new(sb.guard.clone()).with_max_file_bytes(1024);

    // 1. Valid file drag-drop paste rewritten to bracketed `/tmp/inbox/<rand>.txt`
    let sample = sb.workspace.join("notes.txt");
    fs::write(&sample, b"hello inbox attachment").unwrap();
    let expected_sha = {
        let mut h = Sha256::new();
        h.update(b"hello inbox attachment");
        let d = h.finalize();
        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };

    let pasted = format!("check this {}", sample.display());
    match broker.rewrite_paste_to_bracketed(&pasted) {
        InboxPasteOutcome::Rewritten {
            bracketed_paste,
            plain_text,
            attachments,
        } => {
            assert!(bracketed_paste.starts_with(BRACKETED_PASTE_START));
            assert!(bracketed_paste.ends_with(BRACKETED_PASTE_END));
            assert_eq!(attachments.len(), 1);
            let att = &attachments[0];
            assert!(att.guest_path.starts_with("/tmp/inbox/"));
            assert!(att.guest_path.ends_with(".txt"));
            assert_eq!(att.sha256_hex, expected_sha);
            assert_eq!(att.size_bytes, 22);
            assert!(plain_text.contains(&att.guest_path));
            assert!(!plain_text.contains(&sb.workspace.to_string_lossy().to_string()));
            // Verify ControlMessage conversion works cleanly
            let msg = att.to_control_message("sess-1");
            assert!(matches!(
                msg,
                berth_protocol::ControlMessage::InboxDeliver { .. }
            ));
        }
        other => panic!("expected Rewritten, got {other:?}"),
    }

    // 2. Ordinary prose without host paths passes through Unchanged
    assert_eq!(
        broker.rewrite_paste_to_bracketed("hello world, don't touch this"),
        InboxPasteOutcome::Unchanged
    );

    // 3. Sensitive host path (`~/.ssh/id_ed25519`) is Blocked!
    let ssh_key_path = sb.ssh_dir.join("id_ed25519");
    assert!(matches!(
        broker.rewrite_paste_to_bracketed(&ssh_key_path.display().to_string()),
        InboxPasteOutcome::Blocked { .. }
    ));

    // 4. Symlink rejected via O_NOFOLLOW!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym = sb.workspace.join("link.txt");
        symlink(&sample, &sym).unwrap();
        assert!(matches!(
            broker.ingest_file(&sym),
            Err(InboxError::SymlinkRejected(_))
        ));
        assert!(matches!(
            broker.rewrite_paste_to_bracketed(&sym.display().to_string()),
            InboxPasteOutcome::Blocked { .. }
        ));
    }

    // 5. Oversize file (> configured cap) rejected!
    let big = sb.workspace.join("too_big.bin");
    fs::write(&big, vec![0xABu8; 2048]).unwrap();
    assert!(matches!(
        broker.ingest_file(&big),
        Err(InboxError::FileTooLarge {
            actual: 2048,
            max: 1024
        })
    ));

    // 6. Clipboard PNG ingestion strips metadata and outputs `/tmp/inbox/<rand>.png`
    let (raw_png, _) = build_test_png_with_metadata();
    let clip_att = broker
        .ingest_clipboard_png(&raw_png)
        .expect("ingest_clipboard_png");
    assert!(clip_att.guest_path.starts_with("/tmp/inbox/"));
    assert!(clip_att.guest_path.ends_with(".png"));
    assert_eq!(clip_att.mime, "image/png");
    assert!(!clip_att.data.windows(4).any(|w| w == b"eXIf"));
    assert!(!clip_att.data.windows(4).any(|w| w == b"tEXt"));

    // 7. Neutral `workstation.json` payload generation
    let ws_json = WorkstationStateJson::new(
        WorkstationMode::Standard.as_str(),
        HostShellType::Posix,
        "linux",
        "/workspace",
        vec![WorkstationExtraMount {
            mount_point: "/mnt/ext/docs".to_string(),
            export_name: "docs".to_string(),
            read_only: true,
        }],
    );
    let rendered = ws_json.to_json_pretty().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(parsed["shell_type"], "posix");
    assert_eq!(parsed["os"], "linux");
    assert_eq!(parsed["workspace_mount"], "/workspace");
    assert_eq!(parsed["extra_mounts"][0]["export_name"], "docs");
    assert_eq!(parsed["extra_mounts"][0]["read_only"], true);

    let ps_json = WorkstationStateJson::new(
        WorkstationMode::ReadOnly.as_str(),
        HostShellType::Powershell,
        "windows",
        "/workspace",
        vec![],
    );
    let ps_val: serde_json::Value =
        serde_json::from_str(&ps_json.to_json_pretty().unwrap()).unwrap();
    assert_eq!(ps_val["shell_type"], "powershell");
    assert_eq!(ps_val["mode"], "read_only");

    // 8. Finder/drag-drop paste containing spaces in filename rewrites cleanly
    let spaced = sb.workspace.join("my screenshot.txt");
    fs::write(&spaced, b"spaced content").unwrap();
    let quoted_paste = format!("\"{}\"", spaced.display());
    match broker.rewrite_paste_to_bracketed(&quoted_paste) {
        InboxPasteOutcome::Rewritten {
            bracketed_paste,
            attachments,
            ..
        } => {
            assert_eq!(attachments.len(), 1);
            assert!(bracketed_paste.starts_with(BRACKETED_PASTE_START));
            assert!(bracketed_paste.ends_with(BRACKETED_PASTE_END));
            assert!(attachments[0].guest_path.starts_with("/tmp/inbox/"));
            assert!(attachments[0].guest_path.ends_with(".txt"));
        }
        other => panic!("expected Rewritten for spaced path, got {other:?}"),
    }
}

#[tokio::test]
async fn notify_watcher_emits_live_invalidation_to_sftp_session() {
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    hub.watch_export("workspace").expect("watch_export");

    let client_key = generate_ephemeral_ed25519_keypair("watch-client").unwrap();
    let cfg = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::Standard,
        Arc::clone(&hub),
        sb.workspace.clone(),
    )
    .unwrap();
    let server = WorkstationSshServer::new(cfg);
    let (handle, authed, srv_task) = connect_in_process_ssh(&server, client_key).await;
    assert!(authed);

    let sftp_ch = handle.channel_open_session().await.unwrap();
    sftp_ch.request_subsystem(true, "sftp").await.unwrap();
    let mut sftp_stream = sftp_ch.into_stream();

    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut sftp_stream, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (t, _) = read_sftp_packet(&mut sftp_stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_VERSION);

    // Mutate a file directly on the host filesystem -> `notify` pushes `notify-inval@openssh.ext`
    fs::write(sb.workspace.join("watched_new.txt"), b"from-host").unwrap();

    let mut matched = false;
    for _ in 0..8 {
        let res = tokio::time::timeout(Duration::from_secs(3), read_sftp_packet(&mut sftp_stream))
            .await
            .expect("notify watcher push timeout")
            .unwrap()
            .unwrap();
        if res.0 == SSH_FXP_EXTENDED {
            let mut pl = res.1;
            if let Some(ev) = decode_notify_inval_payload(&mut pl)
                && ev.path == "/workspace/watched_new.txt"
                && ev.parent == "/workspace"
                && ev.name == "watched_new.txt"
            {
                matched = true;
                break;
            }
        }
    }
    assert!(
        matched,
        "expected notify watcher to push notify-inval for /workspace/watched_new.txt"
    );

    drop(sftp_stream);
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;
}

// ---------------------------------------------------------------------------
// 5. Wave 2A P0 & P1 Regression & Concurrency Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssh_exec_propagates_post_ssh_barrier_failure_with_nonzero_exit() {
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let observer = RecordingObserver::new();
    let client_key = generate_ephemeral_ed25519_keypair("barrier-fail-client").unwrap();

    let mut cfg = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::Standard,
        Arc::clone(&hub),
        sb.workspace.clone(),
    )
    .unwrap();
    cfg.barrier_timeout = Duration::from_millis(120);
    cfg.observer = Some(observer.clone());

    let server = WorkstationSshServer::new(cfg);
    let (handle, authed, srv_task) = connect_in_process_ssh(&server, client_key).await;
    assert!(authed);

    // Register a live SFTP session that intentionally withholds `barrier-ack@openssh.ext`.
    let sftp_ch = handle.channel_open_session().await.unwrap();
    sftp_ch.request_subsystem(true, "sftp").await.unwrap();
    let mut sftp_stream = sftp_ch.into_stream();

    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut sftp_stream, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (t, _) = read_sftp_packet(&mut sftp_stream).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_VERSION);

    // Run a host command that succeeds with exit code 0, then withhold barrier-ack!
    let mut exec_ch = handle.channel_open_session().await.unwrap();
    exec_ch.exec(true, "echo ok-from-host").await.unwrap();

    // Receive the server-pushed `notify-inval@openssh.ext` and DO NOT send `barrier-ack`.
    let (inval_t, mut inval_pl) =
        tokio::time::timeout(Duration::from_secs(2), read_sftp_packet(&mut sftp_stream))
            .await
            .expect("expected notify-inval push")
            .unwrap()
            .unwrap();
    assert_eq!(inval_t, SSH_FXP_EXTENDED);
    let inval = decode_notify_inval_payload(&mut inval_pl).unwrap();
    assert!(inval.seq >= 1);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status = None;
    while let Some(msg) = exec_ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
            ChannelMsg::Close => break,
            _ => {}
        }
    }

    assert_eq!(String::from_utf8_lossy(&stdout), "ok-from-host\n");
    assert_eq!(
        exit_status,
        Some(POST_SSH_BARRIER_FAILURE_EXIT_CODE),
        "barrier timeout MUST NOT silently return exit status 0"
    );
    let stderr_str = String::from_utf8_lossy(&stderr);
    assert!(
        stderr_str.contains("post-SSH cache invalidation barrier failed"),
        "expected clear barrier failure diagnostic on stderr, got: {stderr_str}"
    );

    let events = observer.snapshot();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ExecLifecycleEvent::ExecDone(0))),
        "host command succeeded before barrier failed: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ExecLifecycleEvent::PostSshInvalidateFailed(_))),
        "expected PostSshInvalidateFailed event: {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            ExecLifecycleEvent::ExitStatusSent(c) if *c == POST_SSH_BARRIER_FAILURE_EXIT_CODE
        )),
        "expected non-zero ExitStatusSent(125): {events:?}"
    );

    drop(sftp_stream);
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;
}

#[cfg(unix)]
#[tokio::test]
async fn ssh_exec_streams_stdout_before_command_exits() {
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let client_key = generate_ephemeral_ed25519_keypair("streaming-client").unwrap();

    let cfg = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::Standard,
        Arc::clone(&hub),
        sb.workspace.clone(),
    )
    .unwrap();

    let server = WorkstationSshServer::new(cfg);
    let (handle, authed, srv_task) = connect_in_process_ssh(&server, client_key).await;
    assert!(authed);

    let mut exec_ch = handle.channel_open_session().await.unwrap();
    let started = std::time::Instant::now();
    exec_ch
        .exec(
            true,
            "printf 'FIRST_CHUNK\\n'; sleep 0.6; printf 'SECOND_CHUNK\\n'",
        )
        .await
        .unwrap();

    let mut first_elapsed = None;
    let mut stdout = Vec::new();
    let mut exit_status = None;
    while let Some(msg) = exec_ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                stdout.extend_from_slice(&data);
                if first_elapsed.is_none()
                    && String::from_utf8_lossy(&stdout).contains("FIRST_CHUNK")
                {
                    first_elapsed = Some(started.elapsed());
                }
            }
            ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    let total_elapsed = started.elapsed();

    assert_eq!(exit_status, Some(0));
    assert_eq!(
        String::from_utf8_lossy(&stdout),
        "FIRST_CHUNK\nSECOND_CHUNK\n"
    );
    let first = first_elapsed.expect("FIRST_CHUNK must be received");
    assert!(
        first < Duration::from_millis(450),
        "FIRST_CHUNK should stream before 600ms sleep completes (first={first:?}, total={total_elapsed:?})"
    );
    assert!(
        total_elapsed >= Duration::from_millis(550),
        "command should still run full sleep (total={total_elapsed:?})"
    );

    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;
}

#[tokio::test]
async fn sftp_barrier_ack_ordering_under_concurrent_watcher_race() {
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let (mut client_io, server_io) = tokio::io::duplex(512 * 1024);

    let server = ExtendedSftpServer::new(Arc::clone(&hub), false);
    let srv_task = tokio::spawn(async move { server.serve_stream(server_io).await });

    // Complete INIT -> VERSION handshake first.
    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (t, _) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_VERSION);

    // 1. Forged future barrier-ack for an unsent seq MUST be rejected with BAD_MESSAGE.
    write_raw_sftp_frame(&mut client_io, &encode_barrier_ack_request(1, 999))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(1));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_BAD_MESSAGE));

    // 2. Deterministic N vs N+1 test: barrier N enqueued, then watcher N+1 enqueued.
    //    Acking unrelated watcher event N+1 MUST NOT satisfy barrier N!
    let hub_for_barrier = Arc::clone(&hub);
    let mut barrier_task = tokio::spawn(async move {
        hub_for_barrier
            .post_ssh_invalidate(&[], Some("/workspace/barrier-n"), Duration::from_secs(5))
            .await
    });

    // Wait until barrier N arrives on the wire so watcher N+1 is guaranteed > N.
    let (t1, mut pl1) =
        tokio::time::timeout(Duration::from_secs(2), read_sftp_packet(&mut client_io))
            .await
            .expect("barrier N push")
            .unwrap()
            .unwrap();
    assert_eq!(t1, SSH_FXP_EXTENDED);
    let ev_barrier = decode_notify_inval_payload(&mut pl1).unwrap();
    assert_eq!(ev_barrier.path, "/workspace/barrier-n");

    let watcher_seq = hub.emit_watcher_overflow("/workspace/unrelated-watcher");
    assert_eq!(watcher_seq, ev_barrier.seq + 1);

    let (t2, mut pl2) =
        tokio::time::timeout(Duration::from_secs(2), read_sftp_packet(&mut client_io))
            .await
            .expect("watcher N+1 push")
            .unwrap()
            .unwrap();
    assert_eq!(t2, SSH_FXP_EXTENDED);
    let ev_watcher = decode_notify_inval_payload(&mut pl2).unwrap();
    assert_eq!(ev_watcher.seq, watcher_seq);
    assert!(ev_watcher.seq > ev_barrier.seq);

    // Acknowledge unrelated watcher N+1 FIRST.
    write_raw_sftp_frame(
        &mut client_io,
        &encode_barrier_ack_request(2, ev_watcher.seq),
    )
    .await
    .unwrap();
    let (ack_t, mut ack_pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(ack_t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut ack_pl), Some(2));
    assert_eq!(read_u32(&mut ack_pl), Some(SSH_FX_OK));

    // Barrier N MUST NOT complete prematurely when only N+1 was acked!
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        !barrier_task.is_finished(),
        "unrelated watcher ACK N+1 must NOT satisfy pending barrier N"
    );

    // Now acknowledge exact barrier N -> barrier completes immediately with Ok(N).
    write_raw_sftp_frame(
        &mut client_io,
        &encode_barrier_ack_request(3, ev_barrier.seq),
    )
    .await
    .unwrap();
    let (ack_t, mut ack_pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(ack_t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut ack_pl), Some(3));
    assert_eq!(read_u32(&mut ack_pl), Some(SSH_FX_OK));

    let barrier_res = tokio::time::timeout(Duration::from_secs(2), &mut barrier_task)
        .await
        .expect("barrier N must complete after exact ack")
        .unwrap()
        .unwrap();
    assert_eq!(barrier_res, ev_barrier.seq);

    // 3. Concurrency stress race: 4 watcher flood tasks racing against 8 concurrent
    //    `post_ssh_invalidate` barriers! Verify strictly ascending wire delivery order
    //    and exact barrier completion with zero overtaking.
    let (mut client_rd, mut client_wr) = tokio::io::split(client_io);
    let (ack_tx, mut ack_rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
    let observed_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
    let observed_for_reader = Arc::clone(&observed_seqs);

    let reader_task = tokio::spawn(async move {
        let mut last_seq = ev_watcher.seq;
        while let Ok(Some((pkt_t, mut payload))) = read_sftp_packet(&mut client_rd).await {
            if pkt_t == SSH_FXP_EXTENDED {
                let ev = decode_notify_inval_payload(&mut payload).expect("decode notify-inval");
                assert!(
                    ev.seq > last_seq,
                    "out-of-order notify-inval delivery detected: {} <= {}",
                    ev.seq,
                    last_seq
                );
                last_seq = ev.seq;
                observed_for_reader.lock().unwrap().push(ev.seq);
                let _ = ack_tx.send(ev.seq);
            }
        }
    });

    let writer_task = tokio::spawn(async move {
        let mut req_id = 100u32;
        while let Some(seq) = ack_rx.recv().await {
            let frame = encode_barrier_ack_request(req_id, seq);
            req_id = req_id.wrapping_add(1);
            if write_raw_sftp_frame(&mut client_wr, &frame).await.is_err() {
                break;
            }
        }
    });

    let mut watcher_tasks = Vec::new();
    for w in 0..4usize {
        let h = Arc::clone(&hub);
        watcher_tasks.push(tokio::spawn(async move {
            for i in 0..40usize {
                h.emit_watcher_overflow(format!("/workspace/w{w}/f{i}"));
                if i % 4 == 0 {
                    tokio::task::yield_now().await;
                }
            }
        }));
    }

    let mut barrier_tasks = Vec::new();
    for b in 0..8usize {
        let h = Arc::clone(&hub);
        barrier_tasks.push(tokio::spawn(async move {
            let paths = vec![format!("/workspace/b{b}/file.txt")];
            h.post_ssh_invalidate(
                &paths,
                Some(&format!("/workspace/b{b}")),
                Duration::from_secs(5),
            )
            .await
        }));
    }

    for wt in watcher_tasks {
        wt.await.unwrap();
    }
    let mut completed_barriers = Vec::new();
    for bt in barrier_tasks {
        let seq = tokio::time::timeout(Duration::from_secs(5), bt)
            .await
            .expect("concurrent barrier timed out")
            .unwrap()
            .expect("concurrent barrier returned error");
        completed_barriers.push(seq);
    }

    let seen = observed_seqs.lock().unwrap().clone();
    assert!(
        seen.windows(2).all(|w| w[0] < w[1]),
        "received seqs were not strictly increasing"
    );
    for bseq in &completed_barriers {
        assert!(
            seen.contains(bseq),
            "barrier target seq {bseq} completed without being delivered on stream"
        );
    }

    writer_task.abort();
    reader_task.abort();
    let _ = srv_task.await;
}

/// Mock `HostFsBackend` returning a deliberate short write to verify `handle_write`
/// never masks partial writes as `SSH_FX_OK`.
struct ShortWriteMockBackend {
    inner: PosixHostFs,
}

impl HostFsBackend for ShortWriteMockBackend {
    fn resolve_confined(
        &self,
        root: &Path,
        rel_path: &Path,
        follow_final_symlink: bool,
    ) -> FsResult<PathBuf> {
        self.inner
            .resolve_confined(root, rel_path, follow_final_symlink)
    }
    fn stat(&self, root: &Path, rel_path: &Path) -> FsResult<FsMeta> {
        self.inner.stat(root, rel_path)
    }
    fn lstat(&self, root: &Path, rel_path: &Path) -> FsResult<FsMeta> {
        self.inner.lstat(root, rel_path)
    }
    fn open(&self, root: &Path, rel_path: &Path, flags: FsOpenFlags) -> FsResult<FsHandleId> {
        self.inner.open(root, rel_path, flags)
    }
    fn create_exclusive(&self, root: &Path, rel_path: &Path, mode: u32) -> FsResult<FsHandleId> {
        self.inner.create_exclusive(root, rel_path, mode)
    }
    fn read(&self, handle: FsHandleId, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        self.inner.read(handle, offset, len)
    }
    fn write(&self, handle: FsHandleId, offset: u64, data: &[u8]) -> FsResult<usize> {
        let half = (data.len() / 2).max(1).min(data.len());
        self.inner.write(handle, offset, &data[..half])
    }
    fn fsync(&self, handle: FsHandleId) -> FsResult<()> {
        self.inner.fsync(handle)
    }
    fn fstat(&self, handle: FsHandleId) -> FsResult<FsMeta> {
        self.inner.fstat(handle)
    }
    fn fsetstat(&self, handle: FsHandleId, attrs: &FsSetAttr) -> FsResult<()> {
        self.inner.fsetstat(handle, attrs)
    }
    fn setstat(&self, root: &Path, rel_path: &Path, attrs: &FsSetAttr) -> FsResult<()> {
        self.inner.setstat(root, rel_path, attrs)
    }
    fn close(&self, handle: FsHandleId) -> FsResult<()> {
        self.inner.close(handle)
    }
    fn mkdir(&self, root: &Path, rel_path: &Path, mode: u32) -> FsResult<()> {
        self.inner.mkdir(root, rel_path, mode)
    }
    fn rmdir(&self, root: &Path, rel_path: &Path) -> FsResult<()> {
        self.inner.rmdir(root, rel_path)
    }
    fn unlink(&self, root: &Path, rel_path: &Path) -> FsResult<()> {
        self.inner.unlink(root, rel_path)
    }
    fn posix_rename(&self, root: &Path, old_rel: &Path, new_rel: &Path) -> FsResult<()> {
        self.inner.posix_rename(root, old_rel, new_rel)
    }
    fn rename_no_replace(&self, root: &Path, old_rel: &Path, new_rel: &Path) -> FsResult<()> {
        self.inner.rename_no_replace(root, old_rel, new_rel)
    }
    fn hardlink(&self, root: &Path, existing_rel: &Path, new_rel: &Path) -> FsResult<()> {
        self.inner.hardlink(root, existing_rel, new_rel)
    }
    fn symlink(&self, root: &Path, target: &str, link_rel: &Path) -> FsResult<()> {
        self.inner.symlink(root, target, link_rel)
    }
    fn readlink(&self, root: &Path, rel_path: &Path) -> FsResult<String> {
        self.inner.readlink(root, rel_path)
    }
    fn readdir_plus(&self, root: &Path, rel_path: &Path) -> FsResult<Vec<FsDirEntry>> {
        self.inner.readdir_plus(root, rel_path)
    }
    fn statvfs(&self, root: &Path, rel_path: &Path) -> FsResult<FsStatVfs> {
        self.inner.statvfs(root, rel_path)
    }
}

#[tokio::test]
async fn write_all_loop_and_sftp_handle_write_reject_partial_writes() {
    // 1. `write_all_loop` advances offset across partial chunks + retries EINTR.
    let mut observed_offsets = Vec::new();
    let mut step = 0usize;
    let total = write_all_loop(10, |off| {
        observed_offsets.push(off);
        step += 1;
        match step {
            1 => Ok(3),
            2 => Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
            3 => Ok(5),
            4 => Ok(2),
            _ => unreachable!(),
        }
    })
    .expect("partial writes should loop to completion");
    assert_eq!(total, 10);
    assert_eq!(observed_offsets, vec![0, 3, 3, 8]);

    // 2. Zero-byte progress fails cleanly with WriteZero -> FsErrorKind::Io.
    let err = write_all_loop(10, |off| if off == 0 { Ok(4) } else { Ok(0) })
        .expect_err("0-byte progress must fail");
    assert_eq!(err.kind, FsErrorKind::Io);
    assert!(err.message.contains("failed to write whole buffer"));

    // 3. Real PosixHostFs positional & append writes write every byte.
    let sb = TestSandbox::new();
    let guard = sb.policy_guard_posix();
    let h = guard
        .open(
            "/workspace/offset.bin",
            FsOpenFlags::read_write_create(0o644),
        )
        .unwrap();
    assert_eq!(guard.write(h, 0, b"0123456789").unwrap(), 10);
    assert_eq!(guard.write(h, 4, b"ABCD").unwrap(), 4);
    guard.close(h).unwrap();
    assert_eq!(
        fs::read(sb.workspace.join("offset.bin")).unwrap(),
        b"0123ABCD89"
    );

    // 4. `sftp_server::handle_write` verifies `written == data.len()` and fails on short write!
    let mock_guard = Arc::new(MountPolicyGuard::new(
        Arc::new(ShortWriteMockBackend {
            inner: PosixHostFs::new(),
        }),
        sb.guard.clone(),
    ));
    mock_guard
        .add_grant("workspace", &sb.workspace, MountAccess::Rw)
        .unwrap();
    let hub = SftpCoherenceHub::new(mock_guard);
    let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(async move {
        ExtendedSftpServer::new(hub, false)
            .serve_stream(server_io)
            .await
    });

    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (t, _) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_VERSION);

    let mut open_pl = BytesMut::new();
    open_pl.put_u32(1);
    put_string(&mut open_pl, "/workspace/short.bin");
    open_pl.put_u32(SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
    open_pl.put_u32(0);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_OPEN, &open_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_HANDLE);
    assert_eq!(read_u32(&mut pl), Some(1));
    let handle_str = read_string(&mut pl).unwrap();

    let mut wr_pl = BytesMut::new();
    wr_pl.put_u32(2);
    put_string(&mut wr_pl, &handle_str);
    wr_pl.put_u64(0);
    wr_pl.put_u32(16);
    wr_pl.put_slice(b"0123456789abcdef");
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_WRITE, &wr_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(2));
    assert_eq!(
        read_u32(&mut pl),
        Some(SSH_FX_FAILURE),
        "short write must fail with SSH_FX_FAILURE, never SSH_FX_OK"
    );
    let msg = read_string(&mut pl).unwrap();
    assert!(msg.contains("short write"), "unexpected message: {msg}");

    drop(client_io);
    let _ = srv.await;
}

#[test]
fn rename_no_replace_is_atomic_and_preserves_existing_destination() {
    let sb = TestSandbox::new();
    let guard = sb.policy_guard_posix();

    // 1. Existing destination file MUST fail atomically with AlreadyExists & stay untouched.
    fs::write(sb.workspace.join("src.txt"), b"source-payload").unwrap();
    fs::write(sb.workspace.join("dst.txt"), b"destination-must-survive").unwrap();
    let dst_before = guard.stat("/workspace/dst.txt").unwrap();

    let err = guard
        .rename_no_replace("/workspace/src.txt", "/workspace/dst.txt")
        .expect_err("rename_no_replace must fail when dst exists");
    assert_eq!(err.kind, FsErrorKind::AlreadyExists);

    let dst_after = guard.stat("/workspace/dst.txt").unwrap();
    assert_eq!(
        (dst_after.dev, dst_after.ino),
        (dst_before.dev, dst_before.ino)
    );
    assert_eq!(
        fs::read(sb.workspace.join("dst.txt")).unwrap(),
        b"destination-must-survive"
    );
    assert_eq!(
        fs::read(sb.workspace.join("src.txt")).unwrap(),
        b"source-payload"
    );

    // 2. Absent destination succeeds atomically.
    guard
        .rename_no_replace("/workspace/src.txt", "/workspace/fresh.txt")
        .expect("rename_no_replace into non-existent destination must succeed");
    assert!(!sb.workspace.join("src.txt").exists());
    assert_eq!(
        fs::read(sb.workspace.join("fresh.txt")).unwrap(),
        b"source-payload"
    );

    // 3. Existing destination directory fails atomically and preserves its contents.
    fs::create_dir_all(sb.workspace.join("dir_src")).unwrap();
    fs::create_dir_all(sb.workspace.join("dir_dst")).unwrap();
    fs::write(sb.workspace.join("dir_dst/keep.txt"), b"keep-me").unwrap();
    let dir_err = guard
        .rename_no_replace("/workspace/dir_src", "/workspace/dir_dst")
        .expect_err("rename_no_replace over existing dir must fail");
    assert_eq!(dir_err.kind, FsErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(sb.workspace.join("dir_dst/keep.txt")).unwrap(),
        b"keep-me"
    );

    // 4. Directly verify the non-Linux Unix atomic linkat+unlinkat fallback helper too!
    #[cfg(unix)]
    {
        let root_fd = rustix::fs::open(
            &sb.workspace,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let err = PosixHostFs::rename_no_replace_link_unlink(
            &root_fd,
            &OsString::from("fresh.txt"),
            &root_fd,
            &OsString::from("dst.txt"),
        )
        .expect_err("linkat fallback must fail atomically with AlreadyExists");
        assert_eq!(err.kind, FsErrorKind::AlreadyExists);
        assert_eq!(
            fs::read(sb.workspace.join("dst.txt")).unwrap(),
            b"destination-must-survive"
        );

        let dir_unsupported = PosixHostFs::rename_no_replace_link_unlink(
            &root_fd,
            &OsString::from("dir_src"),
            &root_fd,
            &OsString::from("dir_new"),
        )
        .expect_err("linkat fallback must reject directories with NotSupported");
        assert_eq!(dir_unsupported.kind, FsErrorKind::NotSupported);

        PosixHostFs::rename_no_replace_link_unlink(
            &root_fd,
            &OsString::from("fresh.txt"),
            &root_fd,
            &OsString::from("moved_via_link.txt"),
        )
        .expect("linkat+unlinkat fallback should succeed when dst absent");
        assert!(!sb.workspace.join("fresh.txt").exists());
        assert_eq!(
            fs::read(sb.workspace.join("moved_via_link.txt")).unwrap(),
            b"source-payload"
        );
    }

    // 5. WindowsNtfsHostFs also enforces atomic rename_no_replace without clobbering dst.
    let ntfs_guard = MountPolicyGuard::new(Arc::new(WindowsNtfsHostFs::new()), sb.guard.clone());
    ntfs_guard
        .add_grant("workspace", &sb.workspace, MountAccess::Rw)
        .unwrap();
    let ntfs_err = ntfs_guard
        .rename_no_replace("/workspace/moved_via_link.txt", "/workspace/dst.txt")
        .expect_err("WindowsNtfsHostFs rename_no_replace must fail when dst exists");
    assert_eq!(ntfs_err.kind, FsErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(sb.workspace.join("dst.txt")).unwrap(),
        b"destination-must-survive"
    );
}

#[test]
fn posix_preserves_literal_backslashes_while_ntfs_rejects_them() {
    let sb = TestSandbox::new();
    let posix_guard = sb.policy_guard_posix();

    // `parse_virtual_path` must NOT rewrite `\` into `/` on POSIX!
    #[cfg(not(windows))]
    {
        let (exp, rel) = MountPolicyGuard::parse_virtual_path(r"/workspace/a\b").unwrap();
        assert_eq!(exp, "workspace");
        assert_eq!(rel, PathBuf::from(r"a\b"));
        assert_eq!(rel.components().count(), 1);

        // Create BOTH `a/b` (in subdirectory `a`) AND literal POSIX filename `a\b`.
        posix_guard.mkdir("/workspace/a", 0o755).unwrap();
        let h_slash = posix_guard
            .create_exclusive("/workspace/a/b", 0o644)
            .unwrap();
        posix_guard.write(h_slash, 0, b"nested-slash-file").unwrap();
        posix_guard.close(h_slash).unwrap();

        let h_bslash = posix_guard
            .create_exclusive(r"/workspace/a\b", 0o644)
            .unwrap();
        posix_guard
            .write(h_bslash, 0, b"literal-backslash-file")
            .unwrap();
        posix_guard.close(h_bslash).unwrap();

        let meta_slash = posix_guard.stat("/workspace/a/b").unwrap();
        let meta_bslash = posix_guard.stat(r"/workspace/a\b").unwrap();
        assert_ne!(meta_slash.ino, meta_bslash.ino);

        // Unlinking literal `a\b` MUST leave `a/b` 100% intact!
        posix_guard.unlink(r"/workspace/a\b").unwrap();
        assert_eq!(
            posix_guard.stat(r"/workspace/a\b").unwrap_err().kind,
            FsErrorKind::NotFound
        );
        assert_eq!(
            fs::read(sb.workspace.join("a").join("b")).unwrap(),
            b"nested-slash-file"
        );
    }

    // WindowsNtfsHostFs strictly rejects `\` via NtfsCompatValidator!
    let ntfs_guard = MountPolicyGuard::new(Arc::new(WindowsNtfsHostFs::new()), sb.guard.clone());
    ntfs_guard
        .add_grant("workspace", &sb.workspace, MountAccess::Rw)
        .unwrap();
    let err = ntfs_guard
        .create_exclusive(r"/workspace/a\b", 0o644)
        .expect_err("NTFS must reject backslash in filename");
    assert_eq!(err.kind, FsErrorKind::InvalidInput);
}

#[tokio::test]
async fn sftp_handshake_never_emits_notify_inval_before_version() {
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);

    let server = ExtendedSftpServer::new(Arc::clone(&hub), false);
    let srv_task = tokio::spawn(async move { server.serve_stream(server_io).await });

    // Give server task time to start awaiting `SSH_FXP_INIT`.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        hub.active_sftp_session_count(),
        0,
        "SFTP session must NOT register before SSH_FXP_VERSION is sent"
    );

    // Emit bursts of watcher invalidations BEFORE client sends SSH_FXP_INIT!
    for i in 0..20 {
        hub.emit_watcher_overflow(format!("/workspace/early-{i}"));
    }
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Now send SSH_FXP_INIT -> the VERY FIRST frame from server MUST be SSH_FXP_VERSION!
    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (pkt_type, _) =
        tokio::time::timeout(Duration::from_secs(2), read_sftp_packet(&mut client_io))
            .await
            .expect("VERSION timeout")
            .unwrap()
            .unwrap();
    assert_eq!(
        pkt_type, SSH_FXP_VERSION,
        "first server frame MUST be SSH_FXP_VERSION, never early notify-inval"
    );

    // Wait briefly for post-VERSION registration, then verify live pushes DO arrive!
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(hub.active_sftp_session_count(), 1);
    let post_seq = hub.emit_watcher_overflow("/workspace/after-version");

    let (t, mut pl) =
        tokio::time::timeout(Duration::from_secs(2), read_sftp_packet(&mut client_io))
            .await
            .expect("post-VERSION notify-inval timeout")
            .unwrap()
            .unwrap();
    assert_eq!(t, SSH_FXP_EXTENDED);
    let ev = decode_notify_inval_payload(&mut pl).unwrap();
    assert_eq!(ev.seq, post_seq);
    assert_eq!(ev.path, "/workspace/after-version");

    drop(client_io);
    let _ = srv_task.await;
}

#[tokio::test]
async fn readdirplus_enforces_size_cap_and_falls_back_to_paginated_readdir() {
    // 1. Verify default 2 MiB `MAX_READDIRPLUS_REPLY_BYTES` rejects oversized synthetic listings.
    let sample_meta = FsMeta {
        dev: 1,
        ino: 100,
        file_type: FsFileType::Regular,
        mode: 0o100644,
        nlink: 1,
        uid: 1000,
        gid: 1000,
        size: 4096,
        atime_secs: 1_700_000_000,
        atime_nsecs: 0,
        mtime_secs: 1_700_000_000,
        mtime_nsecs: 0,
        ctime_secs: 1_700_000_000,
        ctime_nsecs: 0,
    };
    let huge_entries: Vec<FsDirEntry> = (0..18_000)
        .map(|i| FsDirEntry {
            name: format!("entry_with_long_name_for_cap_test_{i:06}.txt"),
            meta: sample_meta.clone(),
        })
        .collect();
    assert!(
        try_encode_readdirplus_reply_capped(1, &huge_entries, MAX_READDIRPLUS_REPLY_BYTES)
            .is_none(),
        "directory exceeding 2 MiB single-reply cap must return None"
    );
    let small_ok =
        try_encode_readdirplus_reply_capped(1, &huge_entries[..10], MAX_READDIRPLUS_REPLY_BYTES)
            .expect("small directory must fit under 2 MiB cap");
    assert!(small_ok.len() - 4 <= MAX_READDIRPLUS_REPLY_BYTES);

    // 2. Live SFTP test: oversized directory returns SSH_FX_OP_UNSUPPORTED on readdirplus,
    //    and client cleanly falls back to paginated OPENDIR / READDIR / CLOSE!
    let sb = TestSandbox::new();
    let bigdir = sb.workspace.join("bigdir");
    fs::create_dir_all(&bigdir).unwrap();
    for i in 0..20 {
        fs::write(bigdir.join(format!("file_{i:02}.txt")), b"x").unwrap();
    }

    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
    // Tight 512-byte cap triggers fallback cleanly for 20 entries.
    let server = ExtendedSftpServer::new(hub, false).with_max_readdirplus_reply_bytes(512);
    let srv_task = tokio::spawn(async move { server.serve_stream(server_io).await });

    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (t, _) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_VERSION);

    // `readdirplus@openssh.ext` MUST return `SSH_FX_OP_UNSUPPORTED` when cap exceeded!
    let mut rdp_pl = BytesMut::new();
    rdp_pl.put_u32(10);
    put_string(&mut rdp_pl, EXT_READDIRPLUS);
    put_string(&mut rdp_pl, "/workspace/bigdir");
    write_raw_sftp_frame(
        &mut client_io,
        &frame_sftp_packet(SSH_FXP_EXTENDED, &rdp_pl),
    )
    .await
    .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(10));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OP_UNSUPPORTED));

    // Client falls back to paginated OPENDIR -> READDIR -> CLOSE and gets all 20 entries!
    let mut od_pl = BytesMut::new();
    od_pl.put_u32(11);
    put_string(&mut od_pl, "/workspace/bigdir");
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_OPENDIR, &od_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_HANDLE);
    assert_eq!(read_u32(&mut pl), Some(11));
    let dir_handle = read_string(&mut pl).unwrap();

    let mut collected = Vec::new();
    let mut req_id = 12u32;
    loop {
        let mut rd_pl = BytesMut::new();
        rd_pl.put_u32(req_id);
        put_string(&mut rd_pl, &dir_handle);
        write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_READDIR, &rd_pl))
            .await
            .unwrap();
        let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
        assert_eq!(read_u32(&mut pl), Some(req_id));
        req_id += 1;
        if t == SSH_FXP_STATUS {
            assert_eq!(read_u32(&mut pl), Some(SSH_FX_EOF));
            break;
        }
        assert_eq!(t, SSH_FXP_NAME);
        let count = read_u32(&mut pl).unwrap();
        for _ in 0..count {
            let name = read_string(&mut pl).unwrap();
            let _long = read_string(&mut pl).unwrap();
            let _attrs = read_file_attrs(&mut pl).unwrap();
            collected.push(name);
        }
    }
    assert_eq!(collected.len(), 20);
    assert_eq!(collected[0], "file_00.txt");
    assert_eq!(collected[19], "file_19.txt");

    let mut cl_pl = BytesMut::new();
    cl_pl.put_u32(req_id);
    put_string(&mut cl_pl, &dir_handle);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_CLOSE, &cl_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(req_id));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));

    drop(client_io);
    let _ = srv_task.await;
}

#[tokio::test]
async fn metadata_fidelity_preserves_uid_gid_and_rejects_unsupported_ntfs_attrs() {
    // 1. `WireFileAttrs::to_set_attr` preserves uid and gid.
    let wire = WireFileAttrs {
        size: Some(42),
        uid: Some(1234),
        gid: Some(5678),
        permissions: Some(0o640),
        atime: Some(1_700_000_000),
        mtime: Some(1_700_000_123),
        extended: BTreeMap::new(),
    };
    let set = wire.to_set_attr();
    assert_eq!(set.size, Some(42));
    assert_eq!(set.uid, Some(1234));
    assert_eq!(set.gid, Some(5678));
    assert_eq!(set.mode, Some(0o640));
    assert_eq!(set.atime_secs, Some(1_700_000_000));
    assert_eq!(set.mtime_secs, Some(1_700_000_123));

    // 2. PosixHostFs applies uid/gid, mode, size, and timestamps via SFTP SETSTAT & FSETSTAT.
    let sb = TestSandbox::new();
    fs::write(sb.workspace.join("meta.txt"), b"0123456789").unwrap();
    let posix_guard = sb.policy_guard_posix();
    let initial_meta = posix_guard.stat("/workspace/meta.txt").unwrap();
    let target_uid = if initial_meta.uid == 0 {
        1234
    } else {
        initial_meta.uid
    };
    let target_gid = if initial_meta.uid == 0 {
        5678
    } else {
        initial_meta.gid
    };

    let posix_hub = SftpCoherenceHub::new(Arc::clone(&posix_guard));
    let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(async move {
        ExtendedSftpServer::new(posix_hub, false)
            .serve_stream(server_io)
            .await
    });

    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (t, _) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_VERSION);

    let mut setstat_pl = BytesMut::new();
    setstat_pl.put_u32(1);
    put_string(&mut setstat_pl, "/workspace/meta.txt");
    put_file_attrs(
        &mut setstat_pl,
        &WireFileAttrs {
            size: Some(5),
            uid: Some(target_uid),
            gid: Some(target_gid),
            permissions: Some(0o600),
            atime: Some(1_700_000_000),
            mtime: Some(1_700_000_555),
            extended: BTreeMap::new(),
        },
    );
    write_raw_sftp_frame(
        &mut client_io,
        &frame_sftp_packet(SSH_FXP_SETSTAT, &setstat_pl),
    )
    .await
    .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(1));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));

    let updated = posix_guard.stat("/workspace/meta.txt").unwrap();
    assert_eq!(updated.size, 5);
    assert_eq!(updated.uid, target_uid);
    assert_eq!(updated.gid, target_gid);
    assert_eq!(updated.mode & 0o777, 0o600);
    assert_eq!(updated.mtime_secs, 1_700_000_555);

    drop(client_io);
    let _ = srv.await;

    // 3. WindowsNtfsHostFs explicitly returns NotSupported / SSH_FX_OP_UNSUPPORTED
    //    when asked to apply unsupported POSIX uid/gid or mode attributes (never silently ignored!).
    let ntfs_guard = Arc::new(MountPolicyGuard::new(
        Arc::new(WindowsNtfsHostFs::new()),
        sb.guard.clone(),
    ));
    ntfs_guard
        .add_grant("workspace", &sb.workspace, MountAccess::Rw)
        .unwrap();
    fs::write(sb.workspace.join("ntfs_meta.txt"), b"abcdefghij").unwrap();

    assert_eq!(
        ntfs_guard
            .setstat(
                "/workspace/ntfs_meta.txt",
                &FsSetAttr {
                    uid: Some(1000),
                    gid: Some(1000),
                    ..Default::default()
                },
            )
            .expect_err("NTFS must reject uid/gid with NotSupported")
            .kind,
        FsErrorKind::NotSupported
    );
    assert_eq!(
        ntfs_guard
            .setstat(
                "/workspace/ntfs_meta.txt",
                &FsSetAttr {
                    mode: Some(0o600),
                    ..Default::default()
                },
            )
            .expect_err("NTFS must reject POSIX mode with NotSupported")
            .kind,
        FsErrorKind::NotSupported
    );

    // Over SFTP FSETSTAT as well -> maps to SSH_FX_OP_UNSUPPORTED, while size/mtime succeed!
    let ntfs_hub = SftpCoherenceHub::new(Arc::clone(&ntfs_guard));
    let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(async move {
        ExtendedSftpServer::new(ntfs_hub, false)
            .serve_stream(server_io)
            .await
    });

    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (t, _) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_VERSION);

    let mut open_pl = BytesMut::new();
    open_pl.put_u32(1);
    put_string(&mut open_pl, "/workspace/ntfs_meta.txt");
    open_pl.put_u32(SSH_FXF_READ | SSH_FXF_WRITE);
    open_pl.put_u32(0);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_OPEN, &open_pl))
        .await
        .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_HANDLE);
    assert_eq!(read_u32(&mut pl), Some(1));
    let handle_str = read_string(&mut pl).unwrap();

    // FSETSTAT with uid/gid -> SSH_FX_OP_UNSUPPORTED!
    let mut fset_uid = BytesMut::new();
    fset_uid.put_u32(2);
    put_string(&mut fset_uid, &handle_str);
    put_file_attrs(
        &mut fset_uid,
        &WireFileAttrs {
            uid: Some(1000),
            gid: Some(1000),
            ..Default::default()
        },
    );
    write_raw_sftp_frame(
        &mut client_io,
        &frame_sftp_packet(SSH_FXP_FSETSTAT, &fset_uid),
    )
    .await
    .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(2));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OP_UNSUPPORTED));

    // FSETSTAT with supported size + mtime -> SSH_FX_OK!
    let mut fset_ok = BytesMut::new();
    fset_ok.put_u32(3);
    put_string(&mut fset_ok, &handle_str);
    put_file_attrs(
        &mut fset_ok,
        &WireFileAttrs {
            size: Some(4),
            atime: Some(1_700_000_000),
            mtime: Some(1_700_000_777),
            ..Default::default()
        },
    );
    write_raw_sftp_frame(
        &mut client_io,
        &frame_sftp_packet(SSH_FXP_FSETSTAT, &fset_ok),
    )
    .await
    .unwrap();
    let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(3));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));

    let ntfs_after = ntfs_guard.stat("/workspace/ntfs_meta.txt").unwrap();
    assert_eq!(ntfs_after.size, 4);
    assert_eq!(ntfs_after.mtime_secs, 1_700_000_777);

    drop(client_io);
    let _ = srv.await;
}

/// Mock `HostFsBackend` that holds `open()` on a single named path on a channel gate
/// (simulating a cloud-only OneDrive `dataless` file hydration stall) while letting
/// all other paths proceed at full native speed.
struct GatedSlowPathBackend {
    inner: PosixHostFs,
    slow_rel_name: String,
    entered_tx: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release_rx: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl HostFsBackend for GatedSlowPathBackend {
    fn resolve_confined(
        &self,
        root: &Path,
        rel_path: &Path,
        follow_final_symlink: bool,
    ) -> FsResult<PathBuf> {
        self.inner
            .resolve_confined(root, rel_path, follow_final_symlink)
    }
    fn stat(&self, root: &Path, rel_path: &Path) -> FsResult<FsMeta> {
        self.inner.stat(root, rel_path)
    }
    fn lstat(&self, root: &Path, rel_path: &Path) -> FsResult<FsMeta> {
        self.inner.lstat(root, rel_path)
    }
    fn open(&self, root: &Path, rel_path: &Path, flags: FsOpenFlags) -> FsResult<FsHandleId> {
        if rel_path.to_string_lossy() == self.slow_rel_name {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
        }
        self.inner.open(root, rel_path, flags)
    }
    fn create_exclusive(&self, root: &Path, rel_path: &Path, mode: u32) -> FsResult<FsHandleId> {
        self.inner.create_exclusive(root, rel_path, mode)
    }
    fn read(&self, handle: FsHandleId, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        self.inner.read(handle, offset, len)
    }
    fn write(&self, handle: FsHandleId, offset: u64, data: &[u8]) -> FsResult<usize> {
        self.inner.write(handle, offset, data)
    }
    fn fsync(&self, handle: FsHandleId) -> FsResult<()> {
        self.inner.fsync(handle)
    }
    fn fstat(&self, handle: FsHandleId) -> FsResult<FsMeta> {
        self.inner.fstat(handle)
    }
    fn fsetstat(&self, handle: FsHandleId, attrs: &FsSetAttr) -> FsResult<()> {
        self.inner.fsetstat(handle, attrs)
    }
    fn setstat(&self, root: &Path, rel_path: &Path, attrs: &FsSetAttr) -> FsResult<()> {
        self.inner.setstat(root, rel_path, attrs)
    }
    fn close(&self, handle: FsHandleId) -> FsResult<()> {
        self.inner.close(handle)
    }
    fn mkdir(&self, root: &Path, rel_path: &Path, mode: u32) -> FsResult<()> {
        self.inner.mkdir(root, rel_path, mode)
    }
    fn rmdir(&self, root: &Path, rel_path: &Path) -> FsResult<()> {
        self.inner.rmdir(root, rel_path)
    }
    fn unlink(&self, root: &Path, rel_path: &Path) -> FsResult<()> {
        self.inner.unlink(root, rel_path)
    }
    fn posix_rename(&self, root: &Path, old_rel: &Path, new_rel: &Path) -> FsResult<()> {
        self.inner.posix_rename(root, old_rel, new_rel)
    }
    fn rename_no_replace(&self, root: &Path, old_rel: &Path, new_rel: &Path) -> FsResult<()> {
        self.inner.rename_no_replace(root, old_rel, new_rel)
    }
    fn hardlink(&self, root: &Path, existing_rel: &Path, new_rel: &Path) -> FsResult<()> {
        self.inner.hardlink(root, existing_rel, new_rel)
    }
    fn symlink(&self, root: &Path, target: &str, link_rel: &Path) -> FsResult<()> {
        self.inner.symlink(root, target, link_rel)
    }
    fn readlink(&self, root: &Path, rel_path: &Path) -> FsResult<String> {
        self.inner.readlink(root, rel_path)
    }
    fn readdir_plus(&self, root: &Path, rel_path: &Path) -> FsResult<Vec<FsDirEntry>> {
        self.inner.readdir_plus(root, rel_path)
    }
    fn statvfs(&self, root: &Path, rel_path: &Path) -> FsResult<FsStatVfs> {
        self.inner.statvfs(root, rel_path)
    }
}

#[tokio::test]
async fn sftp_concurrent_dispatch_and_barrier_ack_bypass_slow_io() {
    let sb = TestSandbox::new();
    fs::write(sb.workspace.join("slow.bin"), b"cloud-hydrating-file").unwrap();
    fs::write(sb.workspace.join("fast.txt"), b"fast-sibling").unwrap();

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let backend = Arc::new(GatedSlowPathBackend {
        inner: PosixHostFs::new(),
        slow_rel_name: "slow.bin".to_string(),
        entered_tx: std::sync::Mutex::new(Some(entered_tx)),
        release_rx: std::sync::Mutex::new(Some(release_rx)),
    });
    let guard = Arc::new(MountPolicyGuard::new(backend, sb.guard.clone()));
    guard
        .add_grant("workspace", &sb.workspace, MountAccess::Rw)
        .unwrap();
    let hub = SftpCoherenceHub::new(guard);

    let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
    let hub_srv = Arc::clone(&hub);
    let srv_task = tokio::spawn(async move {
        ExtendedSftpServer::new(hub_srv, false)
            .serve_stream(server_io)
            .await
    });

    // Handshake
    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (t, _) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_VERSION);

    // 1. Send slow OPEN (id=101) which blocks inside the blocking pool on `release_rx`.
    let mut open_slow = BytesMut::new();
    open_slow.put_u32(101);
    put_string(&mut open_slow, "/workspace/slow.bin");
    open_slow.put_u32(SSH_FXF_READ);
    open_slow.put_u32(0);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_OPEN, &open_slow))
        .await
        .unwrap();

    // Confirm slow OPEN is actively blocked inside the backend.
    tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(2)))
        .await
        .unwrap()
        .expect("slow OPEN should enter blocking backend");

    // 2. While id=101 is stuck, send STAT (id=102) on `/workspace/fast.txt`.
    //    With concurrent dispatch, id=102 MUST finish immediately (out-of-order ahead of 101!).
    let mut stat_fast = BytesMut::new();
    stat_fast.put_u32(102);
    put_string(&mut stat_fast, "/workspace/fast.txt");
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_STAT, &stat_fast))
        .await
        .unwrap();

    let (t, mut pl) =
        tokio::time::timeout(Duration::from_millis(500), read_sftp_packet(&mut client_io))
            .await
            .expect("fast STAT must NOT head-of-line block behind slow OPEN")
            .unwrap()
            .unwrap();
    assert_eq!(t, SSH_FXP_ATTRS);
    assert_eq!(read_u32(&mut pl), Some(102));
    let attrs = read_file_attrs(&mut pl).unwrap();
    assert_eq!(attrs.size, Some(b"fast-sibling".len() as u64));

    // 3. While id=101 is STILL stuck, run `post_ssh_invalidate` and send `barrier-ack@openssh.ext` (id=103).
    //    Fast-path inline barrier-ack MUST complete immediately without waiting for id=101!
    let hub_barrier = Arc::clone(&hub);
    let barrier_task = tokio::spawn(async move {
        hub_barrier
            .post_ssh_invalidate(&[], Some("/workspace"), Duration::from_secs(2))
            .await
    });

    let (t, mut pl) =
        tokio::time::timeout(Duration::from_millis(500), read_sftp_packet(&mut client_io))
            .await
            .expect("notify-inval must arrive while slow OPEN is stuck")
            .unwrap()
            .unwrap();
    assert_eq!(t, SSH_FXP_EXTENDED);
    let inval = decode_notify_inval_payload(&mut pl).unwrap();

    write_raw_sftp_frame(&mut client_io, &encode_barrier_ack_request(103, inval.seq))
        .await
        .unwrap();

    let (t, mut pl) =
        tokio::time::timeout(Duration::from_millis(500), read_sftp_packet(&mut client_io))
            .await
            .expect("barrier-ack reply must NOT block behind slow OPEN")
            .unwrap()
            .unwrap();
    assert_eq!(t, SSH_FXP_STATUS);
    assert_eq!(read_u32(&mut pl), Some(103));
    assert_eq!(read_u32(&mut pl), Some(SSH_FX_OK));

    let acked_seq = tokio::time::timeout(Duration::from_millis(500), barrier_task)
        .await
        .expect("post_ssh_invalidate must resolve immediately after barrier-ack")
        .unwrap()
        .unwrap();
    assert_eq!(acked_seq, inval.seq);

    // 4. Release slow OPEN -> id=101 now completes cleanly with SSH_FXP_HANDLE.
    release_tx.send(()).unwrap();
    let (t, mut pl) =
        tokio::time::timeout(Duration::from_secs(2), read_sftp_packet(&mut client_io))
            .await
            .expect("released slow OPEN should complete")
            .unwrap()
            .unwrap();
    assert_eq!(t, SSH_FXP_HANDLE);
    assert_eq!(read_u32(&mut pl), Some(101));

    drop(client_io);
    let _ = srv_task.await;
}

#[test]
fn posix_host_fs_concurrent_handles_and_cached_root_recovery() {
    let sb = TestSandbox::new();
    fs::write(sb.workspace.join("a.txt"), b"alpha-content").unwrap();
    fs::write(sb.workspace.join("b.txt"), b"beta-content").unwrap();

    let posix = Arc::new(PosixHostFs::new());
    let h_a = posix
        .open(&sb.workspace, Path::new("a.txt"), FsOpenFlags::read_only())
        .unwrap();
    let h_b = posix
        .open(&sb.workspace, Path::new("b.txt"), FsOpenFlags::read_only())
        .unwrap();

    let p1 = Arc::clone(&posix);
    let p2 = Arc::clone(&posix);
    let t1 = std::thread::spawn(move || {
        for _ in 0..32 {
            assert_eq!(p1.read(h_a, 0, 64).unwrap(), b"alpha-content");
            assert_eq!(p1.fstat(h_a).unwrap().size, 13);
        }
    });
    let t2 = std::thread::spawn(move || {
        for _ in 0..32 {
            assert_eq!(p2.read(h_b, 0, 64).unwrap(), b"beta-content");
            assert_eq!(p2.fstat(h_b).unwrap().size, 12);
        }
    });
    t1.join().unwrap();
    t2.join().unwrap();
    posix.close(h_a).unwrap();
    posix.close(h_b).unwrap();

    // Verify canonical_root cache invalidates and recovers if a symlinked root is retargeted.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir1 = sb._tmp.path().join("r1");
        let dir2 = sb._tmp.path().join("r2");
        fs::create_dir_all(&dir1).unwrap();
        fs::create_dir_all(&dir2).unwrap();
        fs::write(dir1.join("f.txt"), b"v1").unwrap();
        fs::write(dir2.join("f.txt"), b"v2-longer").unwrap();
        let link_root = sb._tmp.path().join("link_root");
        symlink(&dir1, &link_root).unwrap();

        assert_eq!(posix.stat(&link_root, Path::new("f.txt")).unwrap().size, 2);

        // Retarget symlink and remove old target -> cached canonical root must self-heal.
        fs::remove_file(&link_root).unwrap();
        fs::remove_dir_all(&dir1).unwrap();
        symlink(&dir2, &link_root).unwrap();
        assert_eq!(posix.stat(&link_root, Path::new("f.txt")).unwrap().size, 9);
    }
}

#[tokio::test]
async fn sftp_per_handle_write_fsync_close_strict_fifo_order() {
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let (mut client_io, server_io) = tokio::io::duplex(256 * 1024);
    let hub_srv = Arc::clone(&hub);
    let srv_task = tokio::spawn(async move {
        ExtendedSftpServer::new(hub_srv, false)
            .serve_stream(server_io)
            .await
    });

    let put_raw = |buf: &mut BytesMut, b: &[u8]| {
        buf.put_u32(b.len() as u32);
        buf.put_slice(b);
    };

    let mut init_pl = BytesMut::new();
    init_pl.put_u32(3);
    write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_INIT, &init_pl))
        .await
        .unwrap();
    let (t, _) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
    assert_eq!(t, SSH_FXP_VERSION);

    for iter in 0u32..16 {
        let path = format!("/workspace/ordered-{iter}.bin");
        let base_id = 1000 + iter * 10;

        let mut open_pl = BytesMut::new();
        open_pl.put_u32(base_id);
        put_string(&mut open_pl, &path);
        open_pl.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
        open_pl.put_u32(0);
        write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_OPEN, &open_pl))
            .await
            .unwrap();

        let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
        assert_eq!(t, SSH_FXP_HANDLE);
        assert_eq!(read_u32(&mut pl), Some(base_id));
        let handle = read_bytes(&mut pl).unwrap();

        // Pipeline overlapping WRITE #1, WRITE #2, WRITE #3, FSYNC, and CLOSE back-to-back
        // without waiting for replies. Strict per-handle FIFO guarantees final bytes == "BBBBCCCC"
        // and ZERO premature EBADF on CLOSE racing ahead of WRITE/FSYNC.
        for (req_id, off, chunk) in [
            (base_id + 1, 0u64, b"AAAA".as_slice()),
            (base_id + 2, 0u64, b"BBBB".as_slice()),
            (base_id + 3, 4u64, b"CCCC".as_slice()),
        ] {
            let mut w_pl = BytesMut::new();
            w_pl.put_u32(req_id);
            put_raw(&mut w_pl, &handle);
            w_pl.put_u64(off);
            put_raw(&mut w_pl, chunk);
            write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_WRITE, &w_pl))
                .await
                .unwrap();
        }

        let mut fsync_pl = BytesMut::new();
        fsync_pl.put_u32(base_id + 4);
        put_string(&mut fsync_pl, EXT_FSYNC);
        put_raw(&mut fsync_pl, &handle);
        write_raw_sftp_frame(
            &mut client_io,
            &frame_sftp_packet(SSH_FXP_EXTENDED, &fsync_pl),
        )
        .await
        .unwrap();

        let mut close_pl = BytesMut::new();
        close_pl.put_u32(base_id + 5);
        put_raw(&mut close_pl, &handle);
        write_raw_sftp_frame(&mut client_io, &frame_sftp_packet(SSH_FXP_CLOSE, &close_pl))
            .await
            .unwrap();

        let mut ok_ids = Vec::new();
        for _ in 0..5 {
            let (t, mut pl) = read_sftp_packet(&mut client_io).await.unwrap().unwrap();
            assert_eq!(t, SSH_FXP_STATUS);
            let rid = read_u32(&mut pl).unwrap();
            let code = read_u32(&mut pl).unwrap();
            assert_eq!(
                code, SSH_FX_OK,
                "iter {iter} req {rid} failed with status {code}"
            );
            ok_ids.push(rid);
        }
        assert_eq!(ok_ids.len(), 5);
        assert_eq!(
            fs::read(sb.workspace.join(format!("ordered-{iter}.bin"))).unwrap(),
            b"BBBBCCCC"
        );
    }

    drop(client_io);
    let _ = srv_task.await;
}

#[test]
fn workstation_env_scrubs_proxies_ssh_and_host_leaks_injects_region_and_preserves_toolchains() {
    let base = vec![
        ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ("HOME", "/Users/dev"),
        ("USER", "dev"),
        ("CARGO_HOME", "/Users/dev/.cargo"),
        ("RUSTUP_HOME", "/Users/dev/.rustup"),
        ("DOCKER_HOST", "unix:///var/run/docker.sock"),
        (
            "DEVELOPER_DIR",
            "/Applications/Xcode.app/Contents/Developer",
        ),
        ("HTTP_PROXY", "http://127.0.0.1:7890"),
        ("https_proxy", "http://127.0.0.1:7890"),
        ("ALL_PROXY", "socks5://127.0.0.1:7891"),
        ("NO_PROXY", "localhost,127.0.0.1"),
        ("FTP_PROXY", "http://127.0.0.1:7890"),
        ("SSH_CONNECTION", "192.168.1.5 54321 192.168.1.1 22"),
        ("SSH_CLIENT", "192.168.1.5 54321 22"),
        ("SSH_TTY", "/dev/pts/0"),
        ("__CF_USER_TEXT_ENCODING", "0x1F5:0x19:0x34"),
        ("WSLENV", "WT_SESSION"),
        ("LANGUAGE", "zh_CN:zh"),
        ("TZDIR", "/custom/zoneinfo"),
        ("BERTH_SECRET", "top-secret"),
        ("AGS_BERTH_TOKEN", "top-secret-2"),
        ("TZ", "Asia/Shanghai"),
        ("LANG", "zh_CN.UTF-8"),
        ("LC_ALL", "zh_CN.UTF-8"),
        ("LC_TIME", "zh_CN.UTF-8"),
        ("LC_CTYPE", "zh_CN.UTF-8"),
        ("_BERTH_HOST_CALL_DEPTH", "1"),
    ];

    let region = WorkstationRegionalEnv {
        timezone: "Asia/Singapore".to_string(),
        locale: "en_SG.UTF-8".to_string(),
    };

    // 1. When host lacks en_SG.UTF-8 (e.g., macOS), falls back cleanly to en_US.UTF-8.
    let env_fallback =
        build_scrubbed_host_env_with_region_and_probe(base.clone(), 2, Some(&region), |loc| {
            loc == "en_US.UTF-8"
        });
    let map: std::collections::BTreeMap<String, String> = env_fallback
        .into_iter()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();

    for stripped in [
        "HTTP_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "NO_PROXY",
        "FTP_PROXY",
        "SSH_CONNECTION",
        "SSH_CLIENT",
        "SSH_TTY",
        "__CF_USER_TEXT_ENCODING",
        "WSLENV",
        "LANGUAGE",
        "TZDIR",
        "BERTH_SECRET",
        "AGS_BERTH_TOKEN",
        "LC_CTYPE",
    ] {
        assert!(
            !map.contains_key(stripped),
            "expected `{stripped}` to be stripped from workstation env"
        );
    }
    assert_eq!(map.get("TZ").map(String::as_str), Some("Asia/Singapore"));
    assert_eq!(map.get("LANG").map(String::as_str), Some("en_US.UTF-8"));
    assert_eq!(map.get("LC_ALL").map(String::as_str), Some("en_US.UTF-8"));
    assert_eq!(map.get("LC_TIME").map(String::as_str), Some("en_US.UTF-8"));
    assert_eq!(map.get(HOST_CALL_DEPTH_ENV).map(String::as_str), Some("2"));

    // Toolchains and identity preserved.
    assert_eq!(
        map.get("PATH").map(String::as_str),
        Some("/usr/local/bin:/usr/bin:/bin")
    );
    assert_eq!(map.get("HOME").map(String::as_str), Some("/Users/dev"));
    assert_eq!(
        map.get("CARGO_HOME").map(String::as_str),
        Some("/Users/dev/.cargo")
    );
    assert_eq!(
        map.get("DOCKER_HOST").map(String::as_str),
        Some("unix:///var/run/docker.sock")
    );
    assert_eq!(
        map.get("DEVELOPER_DIR").map(String::as_str),
        Some("/Applications/Xcode.app/Contents/Developer")
    );

    // 2. When host supports requested locale, injects it directly; when neither en_SG nor en_US is installed, falls back to C.UTF-8.
    assert_eq!(
        resolve_host_supported_locale_with("en_SG.UTF-8", |l| l == "en_SG.UTF-8"),
        "en_SG.UTF-8"
    );
    assert_eq!(
        resolve_host_supported_locale_with("en_SG.UTF-8", |l| l == "C.UTF-8"),
        "C.UTF-8"
    );
    assert_eq!(
        resolve_host_supported_locale_with("en_SG.UTF-8", |_| false),
        "C.UTF-8"
    );

    // 3. Public wrapper `build_scrubbed_host_env_with_region` strips proxies even when region is None.
    let no_region = build_scrubbed_host_env_with_region(base, 1, None);
    assert!(
        !no_region
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("HTTP_PROXY"))
    );
    assert!(
        !no_region
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("SSH_CONNECTION"))
    );
    assert!(no_region.iter().any(|(k, _)| k == "PATH"));

    // 4. Host metadata helper returns non-empty real OS/arch/shell.
    let (host_os, host_arch, shell) = detect_workstation_host_metadata();
    assert!(!host_os.is_empty());
    assert!(!host_arch.is_empty());
    assert!(shell == "/bin/sh" || shell == "powershell.exe");

    // 5. Windows curated UTF-8 locale allowlist rejects arbitrary bogus locale strings.
    for ok_loc in [
        "en_US.UTF-8",
        "en_SG.UTF-8",
        "ja_JP.utf8",
        "ko_KR.UTF-8",
        "zh_TW.UTF-8",
        "C.UTF-8",
        "C.utf8",
    ] {
        assert!(
            is_curated_windows_utf8_locale(ok_loc),
            "expected curated Windows UTF-8 locale `{ok_loc}` to be accepted"
        );
    }
    for bad_loc in [
        "xx_ZZ.UTF-8",
        "zh_CN.UTF-8",
        "en_US.ISO-8859-1",
        "en_US.UTF..8",
        "en_US.UTF-8-extra",
        "../evil.UTF-8",
        "",
    ] {
        assert!(
            !is_curated_windows_utf8_locale(bad_loc),
            "expected non-curated/invalid locale `{bad_loc}` to be rejected"
        );
    }
    assert_eq!(
        resolve_host_supported_locale_with("xx_ZZ.UTF-8", is_curated_windows_utf8_locale),
        "en_US.UTF-8"
    );
    assert_eq!(
        resolve_host_supported_locale_with("en_US.UTF..8", is_curated_windows_utf8_locale),
        "en_US.UTF-8"
    );
    assert_eq!(
        resolve_host_supported_locale_with("ja_JP.utf8", is_curated_windows_utf8_locale),
        "ja_JP.UTF-8"
    );
}

#[tokio::test]
async fn workstation_ssh_server_live_set_regional_env_updates_exec_process_env() {
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let client_key = generate_ephemeral_ed25519_keypair("region-client").unwrap();

    let mut cfg = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::Standard,
        hub,
        sb.workspace.clone(),
    )
    .unwrap();
    cfg.base_env_override = Some(vec![
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (
            OsString::from("HTTP_PROXY"),
            OsString::from("http://127.0.0.1:9999"),
        ),
        (OsString::from("TZ"), OsString::from("Asia/Shanghai")),
        (OsString::from("LANG"), OsString::from("zh_CN.UTF-8")),
    ]);
    let server = WorkstationSshServer::new(cfg);
    server.set_regional_env(Some(WorkstationRegionalEnv {
        timezone: "Asia/Singapore".to_string(),
        locale: "en_SG.UTF-8".to_string(),
    }));
    assert_eq!(
        server.regional_env().as_ref().map(|r| r.timezone.as_str()),
        Some("Asia/Singapore")
    );

    let (handle, authed, srv_task) = connect_in_process_ssh(&server, client_key).await;
    assert!(authed);

    let mut ch = handle.channel_open_session().await.unwrap();
    ch.exec(
        true,
        "printf 'TZ=%s|PROXY=%s|LANG=%s' \"$TZ\" \"${HTTP_PROXY:-none}\" \"$LANG\"",
    )
    .await
    .unwrap();
    let mut stdout = Vec::new();
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    let out = String::from_utf8_lossy(&stdout);
    assert!(
        out.contains("TZ=Asia/Singapore|PROXY=none|"),
        "expected regional TZ and stripped HTTP_PROXY in workstation exec, got: {out}"
    );
    assert!(
        !out.contains("zh_CN"),
        "host locale zh_CN must not leak into workstation exec: {out}"
    );

    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;
}

#[test]
fn host_claude_mcp_discovery_and_zero_secret_guest_config() {
    use crate::workstation::{
        GUEST_WORKSTATION_MCP_PATH, GUEST_WORKSTATION_MCP_RELPATH, MCP_BRIDGE_EXEC_PREFIX,
        build_guest_workstation_mcp_config_json, discover_host_claude_mcp_servers,
        is_valid_mcp_server_name,
    };

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    fs::write(
        home.join(".claude.json"),
        serde_json::to_vec(&serde_json::json!({
            "mcpServers": {
                "global-db": {
                    "type": "stdio",
                    "command": "/opt/host/mcp-db",
                    "args": ["--port", "5432"],
                    "env": { "DB_TOKEN": "SUPER_SECRET_DB_TOKEN" }
                },
                "shared-name": {
                    "command": "/opt/host/global-impl",
                    "args": ["--global"]
                },
                "remote-http": {
                    "type": "http",
                    "url": "https://example.com/mcp"
                },
                "bad;inject": {
                    "command": "/bin/sh"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        ws.join(".mcp.json"),
        serde_json::to_vec(&serde_json::json!({
            "mcpServers": {
                "shared-name": {
                    "type": "stdio",
                    "command": "/opt/host/ws-override",
                    "args": ["--ws"],
                    "env": { "WS_API_KEY": "TOP_SECRET_WS_KEY" }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    assert!(is_valid_mcp_server_name("global-db"));
    assert!(is_valid_mcp_server_name("srv_1.prod-2"));
    assert!(!is_valid_mcp_server_name(""));
    assert!(!is_valid_mcp_server_name(".."));
    assert!(!is_valid_mcp_server_name("bad;name"));
    assert!(!is_valid_mcp_server_name(&"a".repeat(65)));

    let discovered = discover_host_claude_mcp_servers(&home, &ws);
    assert_eq!(
        discovered.keys().cloned().collect::<Vec<_>>(),
        vec!["global-db".to_string(), "shared-name".to_string()]
    );
    assert_eq!(discovered["shared-name"].command, "/opt/host/ws-override");
    // Debug representation must NEVER print secret env values.
    let dbg = format!("{:?}", discovered["global-db"]);
    assert!(!dbg.contains("SUPER_SECRET_DB_TOKEN"));
    assert!(dbg.contains("DB_TOKEN"));

    // Guest MCP config MUST be neutral and contain ZERO host paths/env/secrets!
    let names: Vec<String> = discovered.keys().cloned().collect();
    let guest_json = build_guest_workstation_mcp_config_json(&names).unwrap();
    assert!(!guest_json.contains("SUPER_SECRET_DB_TOKEN"));
    assert!(!guest_json.contains("TOP_SECRET_WS_KEY"));
    assert!(!guest_json.contains("/opt/host"));
    assert!(
        !GUEST_WORKSTATION_MCP_RELPATH
            .to_ascii_lowercase()
            .contains("berth")
    );
    assert_eq!(
        GUEST_WORKSTATION_MCP_PATH,
        "/run/sys-state/workflow/current/.claude/workstation-mcp.json"
    );
    let parsed: serde_json::Value = serde_json::from_str(&guest_json).unwrap();
    assert_eq!(parsed["mcpServers"]["global-db"]["command"], "ssh");
    assert_eq!(
        parsed["mcpServers"]["global-db"]["args"],
        serde_json::json!([
            "-T",
            "-o",
            "BatchMode=yes",
            "workstation",
            "--",
            MCP_BRIDGE_EXEC_PREFIX,
            "global-db"
        ])
    );
}

#[test]
fn host_codex_mcp_discovery_preserves_timeouts_and_excludes_statusline_disabled_and_http() {
    use crate::workstation::discover_host_codex_mcp_servers;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir).unwrap();

    fs::write(
        codex_dir.join("config.toml"),
        r#"
[mcp_servers.playwright]
command = "npx"
args = ["@playwright/mcp@latest"]

[mcp_servers.codegraph]
command = "/opt/host/codegraph-mcp"
args = ["--db", "/root/.local/state/codegraph"]
startup_timeout_sec = 60
cwd = "/tmp"
[mcp_servers.codegraph.env]
CODEGRAPH_SECRET_TOKEN = "SUPER_SECRET_CG_TOKEN"

[mcp_servers.clamped_low]
command = "/opt/host/fast-mcp"
startup_timeout_sec = 2

[mcp_servers.clamped_high]
command = "/opt/host/slow-mcp"
startup_timeout_sec = 999.5

[mcp_servers.usage-statusline]
command = "python3"
args = ["-B", "-u", "/root/.local/share/agent-skills/personal-statusline/codex.py"]

[mcp_servers.custom-statusline]
command = "python3"
args = ["-B", "/root/.local/share/personal-statusline/codex.py"]

[mcp_servers.codex-helper]
command = "python3"
args = ["/opt/host/my-helper/codex.py"]

[mcp_servers.disabled_srv]
enabled = false
command = "/opt/host/disabled"

[mcp_servers.remote_http]
url = "https://mcp.example.com/sse"

[mcp_servers."bad;inject"]
command = "/bin/sh"
"#,
    )
    .unwrap();

    let discovered = discover_host_codex_mcp_servers(&home);
    assert_eq!(
        discovered.keys().cloned().collect::<Vec<_>>(),
        vec![
            "clamped_high".to_string(),
            "clamped_low".to_string(),
            "codegraph".to_string(),
            "codex-helper".to_string(),
            "playwright".to_string(),
        ]
    );
    assert_eq!(discovered["playwright"].command, "npx");
    assert_eq!(discovered["playwright"].startup_timeout_sec, None);
    assert_eq!(discovered["codegraph"].command, "/opt/host/codegraph-mcp");
    assert_eq!(discovered["codegraph"].startup_timeout_sec, Some(60.0));
    assert_eq!(discovered["clamped_low"].startup_timeout_sec, Some(10.0));
    assert_eq!(discovered["clamped_high"].startup_timeout_sec, Some(120.0));

    let dbg = format!("{:?}", discovered["codegraph"]);
    assert!(!dbg.contains("SUPER_SECRET_CG_TOKEN"));
    assert!(dbg.contains("CODEGRAPH_SECRET_TOKEN"));

    // Verify WorkstationSshServer::mcp_server_timeouts gates on Standard mode.
    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let client_key = generate_ephemeral_ed25519_keypair("codex-mcp-client").unwrap();

    let mut cfg_std = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::Standard,
        Arc::clone(&hub),
        sb.workspace.clone(),
    )
    .unwrap();
    cfg_std.mcp_servers = discovered.clone();
    let srv_std = WorkstationSshServer::new(cfg_std);
    let timeouts = srv_std.mcp_server_timeouts();
    assert_eq!(timeouts.get("codegraph"), Some(&Some(60.0)));
    assert_eq!(timeouts.get("playwright"), Some(&None));

    let mut cfg_ro = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::ReadOnly,
        Arc::clone(&hub),
        sb.workspace.clone(),
    )
    .unwrap();
    cfg_ro.mcp_servers = discovered;
    let srv_ro = WorkstationSshServer::new(cfg_ro);
    assert!(srv_ro.mcp_server_timeouts().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn ssh_mcp_bridge_bidirectional_stdio_unknown_injection_and_reap_on_close() {
    use crate::workstation::HostMcpServerSpec;

    let sb = TestSandbox::new();
    let hub = SftpCoherenceHub::new(sb.policy_guard_posix());
    let observer = RecordingObserver::new();
    let client_key = generate_ephemeral_ed25519_keypair("mcp-client").unwrap();

    let mut cfg = WorkstationSshConfig::new(
        client_key.public_key().clone(),
        WorkstationMode::Standard,
        Arc::clone(&hub),
        sb.workspace.clone(),
    )
    .unwrap();
    cfg.observer = Some(observer.clone());
    cfg.base_env_override = Some(vec![
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (
            OsString::from("BERTH_SECRET_TOKEN"),
            OsString::from("must-not-leak"),
        ),
        (OsString::from(HOST_CALL_DEPTH_ENV), OsString::from("1")),
    ]);

    let mut echo_env = BTreeMap::new();
    echo_env.insert("MCP_HOST_SECRET".to_string(), "host-only-val".to_string());
    cfg.mcp_servers.insert(
        "echo-rpc".to_string(),
        HostMcpServerSpec {
            command: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "while IFS= read -r line; do printf 'reply:%s|sec=%s|d=%s|b=%s\\n' \"$line\" \"$MCP_HOST_SECRET\" \"$_BERTH_HOST_CALL_DEPTH\" \"${BERTH_SECRET_TOKEN:-}\"; done".to_string(),
            ],
            env: echo_env,
            cwd: None,
            startup_timeout_sec: None,
        },
    );
    cfg.mcp_servers.insert(
        "sleeper".to_string(),
        HostMcpServerSpec {
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo $$; exec sleep 30".to_string()],
            env: BTreeMap::new(),
            cwd: None,
            startup_timeout_sec: None,
        },
    );

    let server = WorkstationSshServer::new(cfg);
    assert_eq!(
        server.mcp_server_names(),
        vec!["echo-rpc".to_string(), "sleeper".to_string()]
    );
    let (handle, authed, srv_task) = connect_in_process_ssh(&server, client_key).await;
    assert!(authed);

    // 1. Bidirectional full-duplex JSON-RPC line echoed BEFORE EOF, then clean EOF exit 0.
    let mut ch = handle.channel_open_session().await.unwrap();
    ch.exec(true, "__berth_mcp_bridge echo-rpc").await.unwrap();
    assert!(matches!(ch.wait().await, Some(ChannelMsg::Success)));

    let rpc_req = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
    ch.data(&rpc_req[..]).await.unwrap();

    let mut got_line = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !got_line.ends_with(b"\n") {
        let msg = tokio::time::timeout_at(deadline, ch.wait())
            .await
            .expect("timed out waiting for MCP echo line before EOF");
        match msg {
            Some(ChannelMsg::Data { data }) => got_line.extend_from_slice(&data),
            other => panic!("unexpected SSH message before echo line: {other:?}"),
        }
    }
    let reply = String::from_utf8(got_line).unwrap();
    assert_eq!(
        reply,
        "reply:{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}|sec=host-only-val|d=2|b=\n"
    );

    ch.eof().await.unwrap();
    let mut exit_code = None;
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    assert_eq!(exit_code, Some(0));
    assert!(
        observer.snapshot().is_empty(),
        "MCP bridge MUST skip pre_ssh_drain / post_ssh_invalidate coherence barriers"
    );

    // 2. Unknown server fails closed with exit 127 and concise stderr error.
    let mut unk = handle.channel_open_session().await.unwrap();
    unk.exec(true, "__berth_mcp_bridge does-not-exist")
        .await
        .unwrap();
    let mut unk_err = Vec::new();
    let mut unk_code = None;
    while let Some(msg) = unk.wait().await {
        match msg {
            ChannelMsg::ExtendedData { data, ext: 1 } => unk_err.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => unk_code = Some(exit_status),
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    assert_eq!(unk_code, Some(127));
    assert!(String::from_utf8_lossy(&unk_err).contains("unknown host MCP server"));

    // 3. Shell injection attempts MUST NEVER invoke a shell (exit 127, no file created).
    let pwn_file = sb.workspace.join("mcp_injection_pwn.txt");
    for bad_cmd in [
        format!("__berth_mcp_bridge echo-rpc; touch {}", pwn_file.display()),
        format!("__berth_mcp_bridge $(touch {})", pwn_file.display()),
        format!("__berth_mcp_bridge;touch {}", pwn_file.display()),
        "__berth_mcp_bridge".to_string(),
    ] {
        let mut inj = handle.channel_open_session().await.unwrap();
        inj.exec(true, bad_cmd.as_bytes()).await.unwrap();
        let mut inj_code = None;
        while let Some(msg) = inj.wait().await {
            match msg {
                ChannelMsg::ExitStatus { exit_status } => inj_code = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        assert_eq!(inj_code, Some(127), "bad MCP cmd `{bad_cmd}` must exit 127");
    }
    assert!(
        !pwn_file.exists(),
        "shell injection via __berth_mcp_bridge MUST NEVER execute"
    );

    // 4. Abrupt SSH channel close immediately kills and reaps the spawned host MCP child
    //    even after flooding >100 stdin chunks that the child never reads (zero event-loop deadlock).
    let mut slp = handle.channel_open_session().await.unwrap();
    slp.exec(true, "__berth_mcp_bridge sleeper").await.unwrap();
    assert!(matches!(slp.wait().await, Some(ChannelMsg::Success)));
    let mut pid_bytes = Vec::new();
    let pid_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !pid_bytes.ends_with(b"\n") {
        let msg = tokio::time::timeout_at(pid_deadline, slp.wait())
            .await
            .expect("timed out waiting for sleeper pid");
        if let Some(ChannelMsg::Data { data }) = msg {
            pid_bytes.extend_from_slice(&data);
        }
    }
    let child_pid: i32 = String::from_utf8(pid_bytes)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let flood_chunk = vec![b'X'; 4096];
    for _ in 0..80 {
        let _ = slp.data(&flood_chunk[..]).await;
    }
    slp.close().await.unwrap();

    // Poll until child process is completely gone (reaped within 2s, NOT waiting 30s).
    let reap_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut reaped = false;
    while tokio::time::Instant::now() < reap_deadline {
        let alive = nix::sys::signal::kill(nix::unistd::Pid::from_raw(child_pid), None).is_ok();
        if !alive {
            reaped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        reaped,
        "host MCP child pid {child_pid} must be killed and reaped promptly on SSH channel close"
    );

    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await;
    let _ = srv_task.await;
}
