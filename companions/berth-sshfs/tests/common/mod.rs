//! Shared in-process mock SFTP v3 + vendor-extensions server for integration tests.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use berth_sshfs::sftp_client::read_framed_packet;
use berth_sshfs::sftp_wire::*;

#[derive(Debug, Clone)]
pub struct MockNode {
    pub is_dir: bool,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub data: Arc<Mutex<Vec<u8>>>,
    pub symlink_target: Option<String>,
    pub mtime: u32,
}

impl MockNode {
    pub fn file(content: &[u8]) -> Self {
        Self {
            is_dir: false,
            mode: libc::S_IFREG | 0o644,
            uid: 1000,
            gid: 1000,
            data: Arc::new(Mutex::new(content.to_vec())),
            symlink_target: None,
            mtime: 1_700_000_000,
        }
    }

    pub fn dir() -> Self {
        Self {
            is_dir: true,
            mode: libc::S_IFDIR | 0o755,
            uid: 1000,
            gid: 1000,
            data: Arc::new(Mutex::new(Vec::new())),
            symlink_target: None,
            mtime: 1_700_000_000,
        }
    }

    pub fn symlink(target: &str) -> Self {
        Self {
            is_dir: false,
            mode: libc::S_IFLNK | 0o777,
            uid: 1000,
            gid: 1000,
            data: Arc::new(Mutex::new(target.as_bytes().to_vec())),
            symlink_target: Some(target.to_owned()),
            mtime: 1_700_000_000,
        }
    }

    pub fn with_owner(mut self, uid: u32, gid: u32) -> Self {
        self.uid = uid;
        self.gid = gid;
        self
    }

    pub fn with_mode(mut self, mode: u32) -> Self {
        self.mode = mode;
        self
    }

    pub fn to_attrs(&self, nlink: u32) -> SftpAttrs {
        let size = if self.is_dir {
            4096
        } else {
            self.data.lock().unwrap().len() as u64
        };
        SftpAttrs {
            size: Some(size),
            uid: Some(self.uid),
            gid: Some(self.gid),
            permissions: Some(self.mode),
            atime: Some(self.mtime),
            mtime: Some(self.mtime),
            extended: vec![("nlink".to_owned(), nlink.to_be_bytes().to_vec())],
        }
    }
}

#[derive(Debug, Clone)]
pub struct MockServerOptions {
    pub advertise_extensions: bool,
    pub advertise_readdirplus: bool,
    /// When true, READ/WRITE requests are delayed in reverse order to test out-of-order demux.
    pub reorder_io: bool,
    pub io_delay: Duration,
    /// When set, any `SSH_FXP_WRITE` at this exact offset fails with `SSH_FX_FAILURE`.
    pub fail_write_at_offset: Option<u64>,
}

impl Default for MockServerOptions {
    fn default() -> Self {
        Self {
            advertise_extensions: true,
            advertise_readdirplus: true,
            reorder_io: false,
            io_delay: Duration::ZERO,
            fail_write_at_offset: None,
        }
    }
}

#[derive(Default)]
pub struct MockServerState {
    pub nodes: BTreeMap<String, MockNode>,
    pub open_files: HashMap<Vec<u8>, String>,
    pub open_dirs: HashMap<Vec<u8>, (String, bool)>,
    pub next_handle: u32,
    pub default_uid: u32,
    pub default_gid: u32,
    pub lstat_count: usize,
    pub stat_count: usize,
    pub fsync_count: usize,
    pub standard_rename_count: usize,
    pub posix_rename_count: usize,
    pub hardlink_count: usize,
    pub readdirplus_count: usize,
    pub standard_readdir_count: usize,
    pub setstat_log: Vec<SftpAttrs>,
    pub write_chunks: Vec<(u64, usize)>,
    pub barrier_acks: Vec<u64>,
    pub ack_event_log: Vec<(u64, std::time::Instant)>,
}

impl MockServerState {
    pub fn with_root() -> Self {
        Self::with_root_owner(1000, 1000)
    }

    pub fn with_root_owner(uid: u32, gid: u32) -> Self {
        let mut s = Self {
            default_uid: uid,
            default_gid: gid,
            ..Self::default()
        };
        s.nodes
            .insert("/".to_owned(), MockNode::dir().with_owner(uid, gid));
        s
    }

    pub fn put_file(&mut self, path: &str, data: &[u8]) {
        self.nodes.insert(
            path.to_owned(),
            MockNode::file(data).with_owner(self.default_uid, self.default_gid),
        );
    }

    pub fn put_file_mode(&mut self, path: &str, data: &[u8], mode: u32) {
        self.nodes.insert(
            path.to_owned(),
            MockNode::file(data)
                .with_owner(self.default_uid, self.default_gid)
                .with_mode(mode),
        );
    }

    pub fn put_dir(&mut self, path: &str) {
        self.nodes.insert(
            path.to_owned(),
            MockNode::dir().with_owner(self.default_uid, self.default_gid),
        );
    }

    pub fn put_dir_mode(&mut self, path: &str, mode: u32) {
        self.nodes.insert(
            path.to_owned(),
            MockNode::dir()
                .with_owner(self.default_uid, self.default_gid)
                .with_mode(mode),
        );
    }

    pub fn read_file(&self, path: &str) -> Option<Vec<u8>> {
        self.nodes.get(path).map(|n| n.data.lock().unwrap().clone())
    }

    fn alloc_handle(&mut self) -> SftpHandle {
        self.next_handle += 1;
        // Intentionally use raw 4-byte binary handles including >0x7f bytes (like OpenSSH).
        let raw = (0x8000_0000u32 | self.next_handle).to_be_bytes().to_vec();
        SftpHandle(raw)
    }

    fn list_children(&self, dir_path: &str) -> Vec<ReaddirPlusEntry> {
        let prefix = if dir_path == "/" {
            "/".to_owned()
        } else {
            format!("{}/", dir_path.trim_end_matches('/'))
        };
        let mut out = Vec::new();
        for (p, node) in &self.nodes {
            if p == dir_path {
                continue;
            }
            if let Some(rest) = p.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(ReaddirPlusEntry {
                    filename: rest.to_owned(),
                    attrs: node.to_attrs(1),
                });
            }
        }
        out
    }
}

/// Shared handle to observe and drive the in-process mock SFTP server.
#[derive(Clone)]
pub struct MockServerHandle {
    pub state: Arc<Mutex<MockServerState>>,
    pub push_tx: mpsc::UnboundedSender<SftpPacket>,
    pub active_io: Arc<AtomicUsize>,
    pub max_observed_io: Arc<AtomicUsize>,
}

impl MockServerHandle {
    pub fn push_notify_inval(&self, notif: &InvalNotification) {
        let pkt = encode_notify_inval_packet(notif).unwrap();
        let _ = self.push_tx.send(pkt);
    }

    /// Pushes using the exact `SSH_FXP_EXTENDED(id=0, "notify-inval@openssh.ext", ssh_string(json))`
    /// wire encoding emitted by `src/workstation/sftp_server.rs`.
    pub fn push_notify_inval_extended_frame(&self, notif: &InvalNotification) {
        let json = serde_json::to_string(notif).unwrap();
        let data = encode_single_string_payload(&json);
        let pkt = SftpPacket::Extended {
            id: 0,
            request: EXT_NOTIFY_INVAL.to_owned(),
            data,
        };
        let _ = self.push_tx.send(pkt);
    }
}

/// Spawns a mock SFTP server task over any `AsyncRead + AsyncWrite` stream.
pub fn spawn_mock_sftp_server<S>(
    stream: S,
    initial_state: MockServerState,
    opts: MockServerOptions,
) -> MockServerHandle
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let state = Arc::new(Mutex::new(initial_state));
    let (push_tx, mut push_rx) = mpsc::unbounded_channel::<SftpPacket>();
    let active_io = Arc::new(AtomicUsize::new(0));
    let max_observed_io = Arc::new(AtomicUsize::new(0));

    let handle = MockServerHandle {
        state: Arc::clone(&state),
        push_tx: push_tx.clone(),
        active_io: Arc::clone(&active_io),
        max_observed_io: Arc::clone(&max_observed_io),
    };

    tokio::spawn(async move {
        let (mut rd, mut wr) = tokio::io::split(stream);

        // Expect SSH_FXP_INIT
        let init = match read_framed_packet(&mut rd).await {
            Ok(p) => p,
            Err(_) => return,
        };
        if !matches!(init, SftpPacket::Init { .. }) {
            return;
        }

        let mut extensions = HashMap::new();
        if opts.advertise_extensions {
            extensions.insert(EXT_POSIX_RENAME.to_owned(), "1".to_owned());
            extensions.insert(EXT_HARDLINK.to_owned(), "1".to_owned());
            extensions.insert(EXT_FSYNC.to_owned(), "1".to_owned());
            extensions.insert(EXT_STATVFS.to_owned(), "2".to_owned());
            extensions.insert(EXT_NOTIFY_INVAL.to_owned(), "1".to_owned());
            extensions.insert(EXT_BARRIER_ACK.to_owned(), "1".to_owned());
        }
        if opts.advertise_readdirplus {
            extensions.insert(EXT_READDIRPLUS.to_owned(), "1".to_owned());
        }
        let ver = SftpPacket::Version {
            version: SFTP_VERSION_3,
            extensions,
        };
        if wr.write_all(&ver.encode_framed().unwrap()).await.is_err() {
            return;
        }
        let _ = wr.flush().await;

        let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<Bytes>();

        // Writer task merges RPC replies and unsolicited server-push packets.
        let writer_task = tokio::spawn(async move {
            loop {
                let framed = tokio::select! {
                    Some(b) = reply_rx.recv() => b,
                    Some(pkt) = push_rx.recv() => pkt.encode_framed().unwrap(),
                    else => break,
                };
                if wr.write_all(&framed).await.is_err() {
                    break;
                }
                let _ = wr.flush().await;
            }
        });

        let mut seq_counter = 0u64;
        while let Ok(pkt) = read_framed_packet(&mut rd).await {
            seq_counter += 1;
            let state = Arc::clone(&state);
            let reply_tx = reply_tx.clone();
            let opts = opts.clone();
            let active_io = Arc::clone(&active_io);
            let max_observed_io = Arc::clone(&max_observed_io);
            let seq = seq_counter;

            tokio::spawn(async move {
                let is_io = matches!(pkt, SftpPacket::Read { .. } | SftpPacket::Write { .. });
                if is_io {
                    let cur = active_io.fetch_add(1, Ordering::AcqRel) + 1;
                    max_observed_io.fetch_max(cur, Ordering::AcqRel);
                    if opts.reorder_io {
                        // Earlier requests sleep longer so later requests finish out-of-order.
                        let delay_ms = (5u64.saturating_sub(seq % 5)) * 8;
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    } else if !opts.io_delay.is_zero() {
                        tokio::time::sleep(opts.io_delay).await;
                    }
                }

                let reply = handle_mock_packet(&state, &opts, pkt);

                if is_io {
                    active_io.fetch_sub(1, Ordering::AcqRel);
                }

                if let Some(pkt) = reply {
                    let _ = reply_tx.send(pkt.encode_framed().unwrap());
                }
            });
        }

        drop(reply_tx);
        writer_task.abort();
    });

    handle
}

fn status_ok(id: u32) -> SftpPacket {
    SftpPacket::Status {
        id,
        code: SftpStatusCode::Ok,
        message: "ok".to_owned(),
        language: String::new(),
    }
}

fn status_err(id: u32, code: SftpStatusCode, msg: &str) -> SftpPacket {
    SftpPacket::Status {
        id,
        code,
        message: msg.to_owned(),
        language: String::new(),
    }
}

fn handle_mock_packet(
    state: &Arc<Mutex<MockServerState>>,
    opts: &MockServerOptions,
    pkt: SftpPacket,
) -> Option<SftpPacket> {
    let mut s = state.lock().unwrap();
    match pkt {
        SftpPacket::Open {
            id,
            filename,
            pflags,
            attrs,
        } => {
            if !s.nodes.contains_key(&filename) {
                if (pflags & SSH_FXF_CREAT) != 0 {
                    let mut node = MockNode::file(&[]).with_owner(s.default_uid, s.default_gid);
                    if let Some(m) = attrs.permissions {
                        node.mode = libc::S_IFREG | (m & 0o7777);
                    }
                    s.nodes.insert(filename.clone(), node);
                } else {
                    return Some(status_err(id, SftpStatusCode::NoSuchFile, "no such file"));
                }
            } else if (pflags & SSH_FXF_CREAT) != 0 && (pflags & SSH_FXF_EXCL) != 0 {
                return Some(status_err(id, SftpStatusCode::Failure, "file exists"));
            }
            if (pflags & SSH_FXF_TRUNC) != 0
                && let Some(node) = s.nodes.get(&filename)
            {
                node.data.lock().unwrap().clear();
            }
            let handle = s.alloc_handle();
            s.open_files.insert(handle.0.clone(), filename);
            Some(SftpPacket::Handle { id, handle })
        }
        SftpPacket::Close { id, handle } => {
            s.open_files.remove(&handle.0);
            s.open_dirs.remove(&handle.0);
            Some(status_ok(id))
        }
        SftpPacket::Read {
            id,
            handle,
            offset,
            len,
        } => {
            let Some(path) = s.open_files.get(&handle.0).cloned() else {
                return Some(status_err(id, SftpStatusCode::Failure, "bad handle"));
            };
            let Some(node) = s.nodes.get(&path) else {
                return Some(status_err(id, SftpStatusCode::NoSuchFile, "missing"));
            };
            let buf = node.data.lock().unwrap();
            let off = offset as usize;
            if off >= buf.len() {
                return Some(status_err(id, SftpStatusCode::Eof, "eof"));
            }
            let end = (off + len as usize).min(buf.len());
            Some(SftpPacket::Data {
                id,
                data: Bytes::copy_from_slice(&buf[off..end]),
            })
        }
        SftpPacket::Write {
            id,
            handle,
            offset,
            data,
        } => {
            s.write_chunks.push((offset, data.len()));
            if opts.fail_write_at_offset == Some(offset) {
                return Some(status_err(
                    id,
                    SftpStatusCode::Failure,
                    "simulated write failure",
                ));
            }
            let Some(path) = s.open_files.get(&handle.0).cloned() else {
                return Some(status_err(id, SftpStatusCode::Failure, "bad handle"));
            };
            let Some(node) = s.nodes.get(&path) else {
                return Some(status_err(id, SftpStatusCode::NoSuchFile, "missing"));
            };
            let mut buf = node.data.lock().unwrap();
            let off = offset as usize;
            let end = off + data.len();
            if end > buf.len() {
                buf.resize(end, 0);
            }
            buf[off..end].copy_from_slice(&data);
            Some(status_ok(id))
        }
        SftpPacket::Lstat { id, path } => {
            s.lstat_count += 1;
            match s.nodes.get(&path) {
                Some(node) => Some(SftpPacket::Attrs {
                    id,
                    attrs: node.to_attrs(1),
                }),
                None => Some(status_err(id, SftpStatusCode::NoSuchFile, "no such file")),
            }
        }
        SftpPacket::Stat { id, path } => {
            s.stat_count += 1;
            match s.nodes.get(&path) {
                Some(node) => Some(SftpPacket::Attrs {
                    id,
                    attrs: node.to_attrs(1),
                }),
                None => Some(status_err(id, SftpStatusCode::NoSuchFile, "no such file")),
            }
        }
        SftpPacket::Fstat { id, handle } => {
            let Some(path) = s.open_files.get(&handle.0).cloned() else {
                return Some(status_err(id, SftpStatusCode::Failure, "bad handle"));
            };
            match s.nodes.get(&path) {
                Some(node) => Some(SftpPacket::Attrs {
                    id,
                    attrs: node.to_attrs(1),
                }),
                None => Some(status_err(id, SftpStatusCode::NoSuchFile, "missing")),
            }
        }
        SftpPacket::Setstat { id, path, attrs } => {
            s.setstat_log.push(attrs.clone());
            let Some(node) = s.nodes.get_mut(&path) else {
                return Some(status_err(id, SftpStatusCode::NoSuchFile, "no such file"));
            };
            if let Some(sz) = attrs.size {
                node.data.lock().unwrap().resize(sz as usize, 0);
            }
            if let Some(perm) = attrs.permissions {
                node.mode = (node.mode & libc::S_IFMT) | (perm & 0o7777);
            }
            if let Some(uid) = attrs.uid {
                node.uid = uid;
            }
            if let Some(gid) = attrs.gid {
                node.gid = gid;
            }
            if let Some(mt) = attrs.mtime {
                node.mtime = mt;
            }
            Some(status_ok(id))
        }
        SftpPacket::Fsetstat { id, handle, attrs } => {
            s.setstat_log.push(attrs.clone());
            let Some(path) = s.open_files.get(&handle.0).cloned() else {
                return Some(status_err(id, SftpStatusCode::Failure, "bad handle"));
            };
            let Some(node) = s.nodes.get_mut(&path) else {
                return Some(status_err(id, SftpStatusCode::NoSuchFile, "no such file"));
            };
            if let Some(sz) = attrs.size {
                node.data.lock().unwrap().resize(sz as usize, 0);
            }
            if let Some(perm) = attrs.permissions {
                node.mode = (node.mode & libc::S_IFMT) | (perm & 0o7777);
            }
            if let Some(uid) = attrs.uid {
                node.uid = uid;
            }
            if let Some(gid) = attrs.gid {
                node.gid = gid;
            }
            if let Some(mt) = attrs.mtime {
                node.mtime = mt;
            }
            Some(status_ok(id))
        }
        SftpPacket::Opendir { id, path } => {
            if !s.nodes.get(&path).is_some_and(|n| n.is_dir) {
                return Some(status_err(id, SftpStatusCode::NoSuchFile, "not a dir"));
            }
            let handle = s.alloc_handle();
            s.open_dirs.insert(handle.0.clone(), (path, false));
            Some(SftpPacket::Handle { id, handle })
        }
        SftpPacket::Readdir { id, handle } => {
            s.standard_readdir_count += 1;
            let Some((path, done)) = s.open_dirs.get_mut(&handle.0) else {
                return Some(status_err(id, SftpStatusCode::Failure, "bad dir handle"));
            };
            if *done {
                return Some(status_err(id, SftpStatusCode::Eof, "eof"));
            }
            let dir_path = path.clone();
            *done = true;
            let entries = s
                .list_children(&dir_path)
                .into_iter()
                .map(|e| SftpNameEntry {
                    longname: e.filename.clone(),
                    filename: e.filename,
                    attrs: e.attrs,
                })
                .collect();
            Some(SftpPacket::Name { id, entries })
        }
        SftpPacket::Remove { id, filename } => {
            if s.nodes.remove(&filename).is_some() {
                Some(status_ok(id))
            } else {
                Some(status_err(id, SftpStatusCode::NoSuchFile, "no such file"))
            }
        }
        SftpPacket::Mkdir { id, path, attrs } => {
            if s.nodes.contains_key(&path) {
                return Some(status_err(id, SftpStatusCode::Failure, "file exists"));
            }
            let mut node = MockNode::dir().with_owner(s.default_uid, s.default_gid);
            if let Some(m) = attrs.permissions {
                node.mode = libc::S_IFDIR | (m & 0o7777);
            }
            s.nodes.insert(path, node);
            Some(status_ok(id))
        }
        SftpPacket::Rmdir { id, path } => {
            if !s.list_children(&path).is_empty() {
                return Some(status_err(
                    id,
                    SftpStatusCode::Failure,
                    "directory not empty",
                ));
            }
            if s.nodes.remove(&path).is_some() {
                Some(status_ok(id))
            } else {
                Some(status_err(id, SftpStatusCode::NoSuchFile, "no such file"))
            }
        }
        SftpPacket::Realpath { id, path } => {
            let norm = berth_sshfs::cache::normalize_rel_path(&path);
            let attrs = s
                .nodes
                .get(&norm)
                .map(|n| n.to_attrs(1))
                .unwrap_or_default();
            Some(SftpPacket::Name {
                id,
                entries: vec![SftpNameEntry {
                    filename: norm.clone(),
                    longname: norm,
                    attrs,
                }],
            })
        }
        SftpPacket::Rename {
            id,
            oldpath,
            newpath,
        } => {
            s.standard_rename_count += 1;
            if s.nodes.contains_key(&newpath) {
                return Some(status_err(id, SftpStatusCode::Failure, "file exists"));
            }
            if let Some(node) = s.nodes.remove(&oldpath) {
                s.nodes.insert(newpath, node);
                Some(status_ok(id))
            } else {
                Some(status_err(id, SftpStatusCode::NoSuchFile, "no such file"))
            }
        }
        SftpPacket::Readlink { id, path } => {
            if let Some(target) = s
                .nodes
                .get(&path)
                .and_then(|n| n.symlink_target.as_ref())
                .cloned()
            {
                Some(SftpPacket::Name {
                    id,
                    entries: vec![SftpNameEntry {
                        filename: target.clone(),
                        longname: target,
                        attrs: SftpAttrs::default(),
                    }],
                })
            } else {
                Some(status_err(id, SftpStatusCode::NoSuchFile, "not a symlink"))
            }
        }
        SftpPacket::Symlink {
            id,
            linkpath,
            targetpath,
        } => {
            let node = MockNode::symlink(&targetpath).with_owner(s.default_uid, s.default_gid);
            s.nodes.insert(linkpath, node);
            Some(status_ok(id))
        }
        SftpPacket::Extended { id, request, data } => match request.as_str() {
            EXT_POSIX_RENAME => {
                s.posix_rename_count += 1;
                let (oldpath, newpath) = decode_two_paths_payload(&data).unwrap();
                if let Some(node) = s.nodes.remove(&oldpath) {
                    s.nodes.insert(newpath, node);
                    Some(status_ok(id))
                } else {
                    Some(status_err(id, SftpStatusCode::NoSuchFile, "no such file"))
                }
            }
            EXT_HARDLINK => {
                s.hardlink_count += 1;
                let (oldpath, newpath) = decode_two_paths_payload(&data).unwrap();
                if let Some(existing) = s.nodes.get(&oldpath).cloned() {
                    // Shares the same underlying Arc<Mutex<Vec<u8>>>!
                    s.nodes.insert(newpath, existing);
                    Some(status_ok(id))
                } else {
                    Some(status_err(id, SftpStatusCode::NoSuchFile, "no such file"))
                }
            }
            EXT_FSYNC => {
                let handle = decode_handle_payload(&data).unwrap();
                if s.open_files.contains_key(&handle.0) {
                    s.fsync_count += 1;
                    Some(status_ok(id))
                } else {
                    Some(status_err(id, SftpStatusCode::Failure, "bad handle"))
                }
            }
            EXT_STATVFS => {
                let _path = decode_single_string_payload(&data).unwrap();
                let info = StatvfsInfo {
                    bsize: 4096,
                    frsize: 4096,
                    blocks: 1_000_000,
                    bfree: 500_000,
                    bavail: 450_000,
                    files: 100_000,
                    ffree: 90_000,
                    favail: 90_000,
                    fsid: 0x4242,
                    flag: 0,
                    namemax: 255,
                };
                Some(SftpPacket::ExtendedReply {
                    id,
                    data: encode_statvfs_reply(&info),
                })
            }
            EXT_READDIRPLUS => {
                s.readdirplus_count += 1;
                let dir_path = decode_single_string_payload(&data).unwrap();
                if !s.nodes.get(&dir_path).is_some_and(|n| n.is_dir) {
                    return Some(status_err(id, SftpStatusCode::NoSuchFile, "not a dir"));
                }
                let entries = s.list_children(&dir_path);
                Some(SftpPacket::ExtendedReply {
                    id,
                    data: encode_readdirplus_reply(&entries),
                })
            }
            EXT_BARRIER_ACK => {
                let seq = decode_barrier_ack_payload(&data).unwrap();
                s.barrier_acks.push(seq);
                s.ack_event_log.push((seq, std::time::Instant::now()));
                Some(status_ok(id))
            }
            _ => Some(status_err(
                id,
                SftpStatusCode::OpUnsupported,
                "unsupported extension",
            )),
        },
        _ => None,
    }
}
