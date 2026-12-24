//! Local IPC between UI ⇄ agent ⇄ netd.
//!
//! Newline-delimited JSON over a Unix socket (Windows named pipes later):
//!
//!   → {"id": 1, "method": "status", "args": {}}
//!   ← {"id": 1, "ok": {...}}      or   {"id": 1, "error": {"kind": "...", "message": "..."}}
//!
//! `subscribe` turns a connection into an event stream: `{"event": {...}}`
//! lines until it closes. Method names and arguments are exactly the FFI's,
//! so a front end can embed the core or talk to a running agent with the same
//! code. Who may connect is decided per connection from the peer's
//! credentials (plus the socket file's mode).

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::{Error, Kind, Result};

const MAX_LINE: usize = 1 << 20;

/// Who is on the other end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
}

/// Serves one kind of daemon (agent or netd).
pub trait Handler: Send + Sync {
    fn call(&self, peer: Peer, method: &str, args: &Value) -> Result<Value>;
    /// Event stream for `subscribe`; None = not offered.
    fn subscribe(&self, _peer: Peer) -> Option<Receiver<Value>> {
        None
    }
}

pub fn error_json(e: &Error) -> Value {
    json!({"kind": e.kind.as_str(), "message": e.message})
}

fn kind_from(s: &str) -> Kind {
    match s {
        "login_needed" => Kind::LoginNeeded,
        "denied" => Kind::Denied,
        "throttled" => Kind::Throttled,
        "invalid" => Kind::Invalid,
        "io" => Kind::Io,
        _ => Kind::Unavailable,
    }
}

#[cfg(unix)]
pub use unix::*;

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    #[cfg(target_os = "linux")]
    pub fn peer_of(s: &UnixStream) -> std::io::Result<Peer> {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: valid fd and out buffer of the right size.
        let r = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut _,
                &mut len,
            )
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Peer {
            uid: cred.uid,
            gid: cred.gid,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn peer_of(s: &UnixStream) -> std::io::Result<Peer> {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: valid fd and out pointers.
        if unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Peer { uid, gid })
    }

    /// Bind `path` (replacing a stale socket) with file mode `mode`.
    pub fn listen(path: &Path, mode: u32) -> Result<UnixListener> {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)
                .map_err(|e| Error::new(Kind::Io, format!("{}: {e}", d.display())))?;
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => {
                let probe =
                    socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
                        .map_err(|e| Error::new(Kind::Io, e.to_string()))?;
                probe
                    .set_nonblocking(true)
                    .map_err(|e| Error::new(Kind::Io, e.to_string()))?;
                let address = socket2::SockAddr::unix(path)
                    .map_err(|e| Error::new(Kind::Io, e.to_string()))?;
                match probe.connect(&address) {
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
                    _ => {
                        return Err(Error::new(
                            Kind::Io,
                            format!("socket already in use or unavailable: {}", path.display()),
                        ))
                    }
                }
                std::fs::remove_file(path).map_err(|e| {
                    Error::new(
                        Kind::Io,
                        format!("remove stale socket {}: {e}", path.display()),
                    )
                })?;
            }
            Ok(_) => {
                return Err(Error::new(
                    Kind::Io,
                    format!("refusing to replace non-socket {}", path.display()),
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::new(Kind::Io, format!("{}: {e}", path.display()))),
        }
        let l = UnixListener::bind(path)
            .map_err(|e| Error::new(Kind::Io, format!("bind {}: {e}", path.display())))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| Error::new(Kind::Io, e.to_string()))?;
        Ok(l)
    }

    /// Accept forever; one thread per connection. `authorize` sees the peer
    /// before any byte is read.
    pub fn serve(
        l: UnixListener,
        handler: Arc<dyn Handler>,
        authorize: Arc<dyn Fn(Peer) -> bool + Send + Sync>,
    ) {
        for conn in l.incoming() {
            let Ok(s) = conn else { continue };
            let (h, auth) = (handler.clone(), authorize.clone());
            std::thread::spawn(move || {
                let Ok(peer) = peer_of(&s) else { return };
                if !auth(peer) {
                    let mut s = s;
                    let _ = writeln!(
                        s,
                        "{}",
                        json!({"id": null, "error": {"kind": "denied", "message": format!("uid {} may not use this socket", peer.uid)}})
                    );
                    return;
                }
                let _ = connection(s, peer, h.as_ref());
            });
        }
    }

    fn connection(s: UnixStream, peer: Peer, h: &dyn Handler) -> std::io::Result<()> {
        let mut w = s.try_clone()?;
        let mut r = BufReader::new(s);
        loop {
            let mut line = String::new();
            if (&mut r).take(MAX_LINE as u64 + 1).read_line(&mut line)? == 0 {
                return Ok(());
            }
            if line.len() > MAX_LINE {
                writeln!(
                    w,
                    "{}",
                    json!({"id": null, "error": {"kind": "invalid", "message": "request too large"}})
                )?;
                return Ok(());
            }
            let req: Value = match serde_json::from_str(&line) {
                Ok(v) => v,
                Err(e) => {
                    writeln!(
                        w,
                        "{}",
                        json!({"id": null, "error": {"kind": "invalid", "message": format!("bad JSON: {e}")}})
                    )?;
                    continue;
                }
            };
            let id = req.get("id").cloned().unwrap_or(Value::Null);
            let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
            let args = req.get("args").cloned().unwrap_or_else(|| json!({}));
            if method == "subscribe" {
                let Some(rx) = h.subscribe(peer) else {
                    writeln!(
                        w,
                        "{}",
                        json!({"id": id, "error": {"kind": "invalid", "message": "no events here"}})
                    )?;
                    continue;
                };
                writeln!(w, "{}", json!({"id": id, "ok": {"subscribed": true}}))?;
                for ev in rx {
                    writeln!(w, "{}", json!({"event": ev}))?; // a write error = the subscriber left
                }
                return Ok(());
            }
            let resp = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                h.call(peer, method, &args)
            })) {
                Ok(Ok(v)) => json!({"id": id, "ok": v}),
                Ok(Err(e)) => json!({"id": id, "error": error_json(&e)}),
                Err(_) => {
                    json!({"id": id, "error": {"kind": "invalid", "message": "internal panic"}})
                }
            };
            writeln!(w, "{resp}")?;
        }
    }

    /// Client side: one short connection per call (stateless, no shared state
    /// to get wrong between threads); `subscribe` keeps its own connection.
    #[derive(Clone, Debug)]
    pub struct IpcClient {
        pub path: PathBuf,
        pub timeout: Duration,
    }

    impl IpcClient {
        pub fn new(path: impl Into<PathBuf>) -> IpcClient {
            IpcClient {
                path: path.into(),
                timeout: Duration::from_secs(60),
            }
        }

        fn connect(&self) -> Result<UnixStream> {
            let s = UnixStream::connect(&self.path).map_err(|e| {
                Error::new(Kind::Unavailable, format!("{}: {e}", self.path.display()))
            })?;
            s.set_read_timeout(Some(self.timeout))
                .map_err(|e| Error::new(Kind::Unavailable, e.to_string()))?;
            s.set_write_timeout(Some(self.timeout))
                .map_err(|e| Error::new(Kind::Unavailable, e.to_string()))?;
            Ok(s)
        }

        pub fn call(&self, method: &str, args: &Value) -> Result<Value> {
            let mut s = self.connect()?;
            // A server that refuses this peer answers at once and closes, so
            // the write can fail (EPIPE) with its answer already waiting:
            // read it before reporting the write error.
            let wrote = writeln!(s, "{}", json!({"id": 1, "method": method, "args": args}));
            let mut line = String::new();
            let read = BufReader::new(&s)
                .take(MAX_LINE as u64 + 1)
                .read_line(&mut line);
            match (wrote, read) {
                (_, Ok(n)) if n > 0 => decode_frame(&line),
                (Err(e), _) => Err(Error::new(Kind::Unavailable, e.to_string())),
                (Ok(()), Err(e)) => Err(Error::new(Kind::Unavailable, e.to_string())),
                (Ok(()), Ok(_)) => Err(Error::new(
                    Kind::Unavailable,
                    "connection closed without an answer",
                )),
            }
        }

        pub fn subscribe(&self) -> Result<Events> {
            let mut s = self.connect()?;
            writeln!(s, "{}", json!({"id": 1, "method": "subscribe", "args": {}}))
                .map_err(|e| Error::new(Kind::Unavailable, e.to_string()))?;
            let mut r = BufReader::new(s);
            let mut line = String::new();
            (&mut r)
                .take(MAX_LINE as u64 + 1)
                .read_line(&mut line)
                .map_err(|e| Error::new(Kind::Unavailable, e.to_string()))?;
            decode_frame(&line)?;
            Ok(Events {
                r,
                pending: Vec::new(),
            })
        }
    }

    pub struct Events {
        r: BufReader<UnixStream>,
        pending: Vec<u8>,
    }

    impl Events {
        /// Next event, or Ok(None) on timeout.
        pub fn next(&mut self, timeout: Duration) -> Result<Option<Value>> {
            self.r
                .get_ref()
                .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))
                .map_err(|e| Error::new(Kind::Unavailable, e.to_string()))?;
            // read_until preserves bytes already consumed if a timeout occurs.
            // Decode UTF-8/JSON only once the entire newline-delimited frame
            // arrives (even a multibyte character can straddle two reads).
            let remaining = MAX_LINE + 1 - self.pending.len();
            let read = (&mut self.r)
                .take(remaining as u64)
                .read_until(b'\n', &mut self.pending);
            match read {
                Ok(0) => Err(Error::new(Kind::Unavailable, "event stream closed")),
                Ok(_) => {
                    if self.pending.len() > MAX_LINE || !self.pending.ends_with(b"\n") {
                        self.pending.clear();
                        let _ = self.r.get_ref().shutdown(std::net::Shutdown::Both);
                        return Err(Error::new(Kind::Unavailable, "invalid event frame length"));
                    }
                    let v: Value = serde_json::from_slice(&std::mem::take(&mut self.pending))
                        .map_err(|e| Error::new(Kind::Unavailable, e.to_string()))?;
                    v.get("event")
                        .cloned()
                        .map(Some)
                        .ok_or_else(|| Error::new(Kind::Unavailable, "missing event"))
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    Ok(None)
                }
                Err(e) => Err(Error::new(Kind::Unavailable, e.to_string())),
            }
        }
    }

    #[cfg(test)]
    mod event_tests {
        use super::*;

        #[test]
        fn listener_preserves_running_server_socket() {
            let path = std::env::temp_dir().join(format!(
                "portti-ipc-live-{}-{}.sock",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let original = listen(&path, 0o600).unwrap();
            let duplicate = listen(&path, 0o600);
            let refused = duplicate.is_err();
            original.set_nonblocking(true).unwrap();
            let client = UnixStream::connect(&path).unwrap();
            let connected_to_original = original.accept().is_ok();
            drop(duplicate);
            drop(client);
            drop(original);
            std::fs::remove_file(path).unwrap();
            assert!(
                refused,
                "a running server must not lose its socket to another listener"
            );
            assert!(
                connected_to_original,
                "clients must still reach the original listener"
            );
        }

        #[test]
        fn listener_preserves_non_socket_paths() {
            let dir = std::env::temp_dir().join(format!(
                "portti-ipc-bind-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir(&dir).unwrap();
            let path = dir.join("agent.sock");
            std::fs::write(&path, b"existing data").unwrap();
            let result = listen(&path, 0o600);
            assert!(
                result.is_err(),
                "a regular file must not be replaced by a socket"
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"existing data");
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink("missing-target", &path).unwrap();
            assert!(listen(&path, 0o600).is_err());
            assert_eq!(
                std::fs::read_link(&path).unwrap(),
                Path::new("missing-target")
            );
            std::fs::remove_file(&path).unwrap();
            // A leftover socket from an exited server remains recoverable.
            drop(UnixListener::bind(&path).unwrap());
            let listener = listen(&path, 0o600).unwrap();
            drop(listener);
            std::fs::remove_dir_all(dir).unwrap();
        }

        #[test]
        fn blocked_request_write_respects_timeout() {
            let path = std::env::temp_dir().join(format!(
                "portti-ipc-write-{}-{}.sock",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let listener = UnixListener::bind(&path).unwrap();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let server = std::thread::spawn(move || {
                let (_stream, _) = listener.accept().unwrap();
                release_rx.recv().unwrap(); // keep the socket open without reading
            });
            let client = IpcClient {
                path: path.clone(),
                timeout: Duration::from_millis(30),
            };
            let (result_tx, result_rx) = std::sync::mpsc::channel();
            let caller = std::thread::spawn(move || {
                result_tx
                    .send(client.call("apply", &json!({"data": "x".repeat(900_000)})))
                    .unwrap();
            });
            let result = result_rx.recv_timeout(Duration::from_secs(1));
            release_tx.send(()).unwrap();
            server.join().unwrap();
            caller.join().unwrap();
            std::fs::remove_file(path).unwrap();
            assert!(
                result.is_ok(),
                "the write must time out while the server is still connected"
            );
            assert_eq!(result.unwrap().unwrap_err().kind, Kind::Unavailable);
        }

        #[test]
        fn rejects_oversized_event() {
            let (mut sender, receiver) = UnixStream::pair().unwrap();
            let mut events = Events {
                r: BufReader::new(receiver),
                pending: Vec::new(),
            };
            let writer = std::thread::spawn(move || {
                let _ = sender.write_all(&vec![b'x'; MAX_LINE + 1]);
            });
            assert_eq!(
                events.next(Duration::from_secs(1)).unwrap_err().message,
                "invalid event frame length"
            );
            writer.join().unwrap();
        }

        #[test]
        fn event_survives_timeout_in_middle_of_line() {
            let (mut sender, receiver) = UnixStream::pair().unwrap();
            let mut events = Events {
                r: BufReader::new(receiver),
                pending: Vec::new(),
            };
            sender.write_all(b"{\"event\":{\"text\":\"").unwrap();
            // Also split a UTF-8 code point between reads.
            sender.write_all(&[0xe3]).unwrap();
            assert_eq!(events.next(Duration::from_millis(20)).unwrap(), None);
            sender.write_all(&[0x81, 0x82]).unwrap();
            sender.write_all(b"\"}}\n").unwrap();
            assert_eq!(
                events.next(Duration::from_secs(1)).unwrap(),
                Some(json!({"text":"あ"}))
            );
        }
    }
}

fn decode_frame(line: &str) -> Result<Value> {
    if line.len() > MAX_LINE || !line.ends_with('\n') {
        return Err(Error::new(Kind::Unavailable, "invalid answer frame length"));
    }
    decode(line)
}

fn decode(line: &str) -> Result<Value> {
    if line.is_empty() {
        return Err(Error::new(Kind::Unavailable, "connection closed"));
    }
    let v: Value = serde_json::from_str(line)
        .map_err(|e| Error::new(Kind::Unavailable, format!("bad answer: {e}")))?;
    if let Some(e) = v.get("error") {
        return Err(Error::new(
            kind_from(e["kind"].as_str().unwrap_or("")),
            e["message"].as_str().unwrap_or("").to_string(),
        ));
    }
    v.get("ok")
        .cloned()
        .ok_or_else(|| Error::new(Kind::Unavailable, "missing answer"))
}

/// Is `uid` allowed by group `gid` (primary or supplementary member)?
#[cfg(unix)]
pub fn in_group(peer: Peer, gid: u32) -> bool {
    if peer.gid == gid {
        return true;
    }
    // SAFETY: getpwuid/getgrgid return pointers into static storage; this runs
    // under a process-wide lock-free assumption acceptable for a daemon that
    // only reads them here. Copies are taken before returning.
    unsafe {
        let pw = libc::getpwuid(peer.uid);
        let gr = libc::getgrgid(gid);
        if pw.is_null() || gr.is_null() {
            return false;
        }
        if (*pw).pw_gid == gid {
            return true;
        }
        let name = std::ffi::CStr::from_ptr((*pw).pw_name).to_owned();
        let mut m = (*gr).gr_mem;
        while !m.is_null() && !(*m).is_null() {
            if std::ffi::CStr::from_ptr(*m) == name.as_c_str() {
                return true;
            }
            m = m.add(1);
        }
    }
    false
}

/// Resolve a user or group name to its id.
#[cfg(unix)]
pub fn uid_of(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: NUL-terminated name; pointer read immediately.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    (!pw.is_null()).then(|| unsafe { (*pw).pw_uid })
}

#[cfg(unix)]
pub fn gid_of(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: as above.
    let gr = unsafe { libc::getgrnam(c.as_ptr()) };
    (!gr.is_null()).then(|| unsafe { (*gr).gr_gid })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Echo(Mutex<Option<std::sync::mpsc::Sender<Value>>>);

    impl Handler for Echo {
        fn call(&self, peer: Peer, method: &str, args: &Value) -> Result<Value> {
            match method {
                "echo" => Ok(json!({"args": args, "uid": peer.uid})),
                "boom" => panic!("handler panic"),
                "emit" => {
                    if let Some(tx) = self.0.lock().unwrap().as_ref() {
                        tx.send(json!({"n": args["n"]})).ok();
                    }
                    Ok(Value::Null)
                }
                _ => Err(Error::new(
                    Kind::Invalid,
                    format!("unknown method {method:?}"),
                )),
            }
        }
        fn subscribe(&self, _: Peer) -> Option<Receiver<Value>> {
            let (tx, rx) = std::sync::mpsc::channel();
            *self.0.lock().unwrap() = Some(tx);
            Some(rx)
        }
    }

    #[test]
    fn rejects_invalid_answer_frames() {
        assert_eq!(decode_frame("{\"ok\":null}\n").unwrap(), Value::Null);
        assert!(decode_frame("{\"ok\":null}").is_err());
        assert!(decode_frame("{}\n").is_err());
        let oversized = format!("{{\"ok\":null}}{}\n", " ".repeat(MAX_LINE));
        assert!(decode_frame(&oversized).is_err());
    }

    #[test]
    fn round_trip() {
        let dir = std::env::temp_dir().join(format!("portti-ipc-{}", std::process::id()));
        let path = dir.join("t.sock");
        let l = listen(&path, 0o600).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let me = unsafe { libc::getuid() };
        let h: Arc<dyn Handler> = Arc::new(Echo(Mutex::new(None)));
        std::thread::spawn(move || serve(l, h, Arc::new(move |p: Peer| p.uid == me)));
        let c = IpcClient::new(&path);
        let v = c.call("echo", &json!({"x": 1})).unwrap();
        assert_eq!(
            (v["args"]["x"].as_i64(), v["uid"].as_u64()),
            (Some(1), Some(me as u64)),
            "peer uid seen by the server"
        );
        assert_eq!(c.call("nope", &json!({})).unwrap_err().kind, Kind::Invalid);
        assert_eq!(
            c.call("boom", &json!({})).unwrap_err().message,
            "internal panic"
        );
        let mut ev = c.subscribe().unwrap();
        assert_eq!(
            ev.next(Duration::from_millis(50)).unwrap(),
            None,
            "timeout = no event"
        );
        c.call("emit", &json!({"n": 7})).unwrap();
        assert_eq!(ev.next(Duration::from_secs(2)).unwrap().unwrap()["n"], 7);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unauthorized_peer() {
        let dir = std::env::temp_dir().join(format!("portti-ipc-deny-{}", std::process::id()));
        let path = dir.join("t.sock");
        let l = listen(&path, 0o600).unwrap();
        let h: Arc<dyn Handler> = Arc::new(Echo(Mutex::new(None)));
        std::thread::spawn(move || serve(l, h, Arc::new(|_: Peer| false)));
        assert_eq!(
            IpcClient::new(&path)
                .call("echo", &json!({}))
                .unwrap_err()
                .kind,
            Kind::Denied
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
