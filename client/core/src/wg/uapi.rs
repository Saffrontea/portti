//! Userspace WireGuard through the cross-platform userspace API ("UAPI",
//! https://www.wireguard.com/xplatform/): `set=1`/`get=1` key=value text over
//! `<socket_dir>/<ifname>.sock`. GotaTun, wireguard-go and boringtun all
//! speak it, so one backend drives any of them.
//!
//! Starting the implementation is the only implementation-specific part:
//! `spawn` (e.g. `["gotatun", "{if}"]`) is run when the socket is missing.

use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{Backend, Cidr, Config, Key, PeerStatus, Status};
use crate::{Error, Kind, Result};

pub struct Uapi {
    pub socket_dir: PathBuf,
    /// Command to start the userspace implementation; "{if}" is replaced.
    pub spawn: Option<Vec<String>>,
}

impl Uapi {
    pub fn new(socket_dir: impl Into<PathBuf>) -> Uapi {
        Uapi {
            socket_dir: socket_dir.into(),
            spawn: None,
        }
    }

    fn socket(&self, ifname: &str) -> PathBuf {
        self.socket_dir.join(format!("{ifname}.sock"))
    }
}

/// The `set=1` request for `cfg` (exact: replaces peers and allowed IPs).
pub fn encode_set(cfg: &Config) -> String {
    let mut s = String::from("set=1\n");
    s += &format!("private_key={}\n", cfg.private_key.to_hex());
    if let Some(p) = cfg.listen_port {
        s += &format!("listen_port={p}\n");
    }
    s += "replace_peers=true\n";
    for p in &cfg.peers {
        s += &format!("public_key={}\n", p.public_key.to_hex());
        if let Some(e) = p.endpoint {
            s += &format!("endpoint={e}\n"); // SocketAddr prints [v6]:port
        }
        if let Some(k) = p.persistent_keepalive {
            s += &format!("persistent_keepalive_interval={k}\n");
        }
        s += "replace_allowed_ips=true\n";
        for a in &p.allowed_ips {
            s += &format!("allowed_ip={a}\n");
        }
    }
    s += "\n";
    s
}

fn bad(what: &str) -> Error {
    Error::new(Kind::Unavailable, format!("uapi: {what}"))
}

/// Parse a `get=1` answer (ends with `errno=N`).
pub fn decode_get(text: &str) -> Result<Status> {
    let mut st = Status::default();
    let mut peer: Option<PeerStatus> = None;
    let mut errno = None;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or_else(|| bad("malformed line"))?;
        match k {
            "errno" => errno = Some(v.parse::<i32>().map_err(|_| bad("errno"))?),
            "private_key" => st.public_key = Some(Key::from_hex(v)?.public()),
            "listen_port" => st.listen_port = Some(v.parse().map_err(|_| bad("listen_port"))?),
            "public_key" => {
                if let Some(p) = peer.take() {
                    st.peers.push(p);
                }
                peer = Some(PeerStatus {
                    public_key: Some(Key::from_hex(v)?),
                    ..Default::default()
                });
            }
            _ => {
                let Some(p) = peer.as_mut() else { continue }; // interface keys we do not use (fwmark)
                match k {
                    "endpoint" => {
                        p.endpoint = Some(v.parse::<SocketAddr>().map_err(|_| bad("endpoint"))?)
                    }
                    "allowed_ip" => p.allowed_ips.push(v.parse::<Cidr>()?),
                    "last_handshake_time_sec" => {
                        p.last_handshake = Some(
                            v.parse::<u64>()
                                .map_err(|_| bad("last_handshake_time_sec"))?,
                        )
                        .filter(|t| *t != 0)
                    }
                    "rx_bytes" => p.rx_bytes = v.parse().map_err(|_| bad("rx_bytes"))?,
                    "tx_bytes" => p.tx_bytes = v.parse().map_err(|_| bad("tx_bytes"))?,
                    "persistent_keepalive_interval" => {
                        p.persistent_keepalive = Some(
                            v.parse()
                                .map_err(|_| bad("persistent_keepalive_interval"))?,
                        )
                        .filter(|k| *k != 0)
                    }
                    _ => {} // preshared_key, protocol_version, last_handshake_time_nsec
                }
            }
        }
    }
    if let Some(p) = peer.take() {
        st.peers.push(p);
    }
    match errno {
        Some(0) => Ok(st),
        Some(e) => Err(bad(&format!("errno {e}"))),
        None => Err(bad("no errno")),
    }
}

#[cfg(unix)]
fn exchange(path: &std::path::Path, req: &str) -> Result<String> {
    let mut s = std::os::unix::net::UnixStream::connect(path)
        .map_err(|e| bad(&format!("{}: {e}", path.display())))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| bad(&e.to_string()))?;
    let started = Instant::now();
    let mut remaining = req.as_bytes();
    while !remaining.is_empty() {
        let timeout = Duration::from_secs(5)
            .checked_sub(started.elapsed())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| bad("request write timed out"))?;
        s.set_write_timeout(Some(timeout))
            .map_err(|e| bad(&e.to_string()))?;
        match s.write(remaining) {
            Ok(0) => return Err(bad("connection closed during request")),
            Ok(n) => remaining = &remaining[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(bad(&e.to_string())),
        }
    }
    // the answer ends with an empty line after errno=
    let mut out = String::new();
    let mut r = BufReader::new(s);
    let mut saw_errno = false;
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).map_err(|e| bad(&e.to_string()))? == 0 {
            return Err(bad("connection closed before end of reply"));
        }
        if line == "\n" {
            if !saw_errno {
                return Err(bad("reply ended without errno"));
            }
            out += &line;
            return Ok(out);
        }
        if saw_errno {
            return Err(bad("data after errno"));
        }
        saw_errno = line.starts_with("errno=");
        out += &line;
    }
}

#[cfg(not(unix))]
fn exchange(_: &std::path::Path, _: &str) -> Result<String> {
    Err(Error::new(
        Kind::Invalid,
        "uapi: named pipes not implemented yet",
    ))
}

impl Backend for Uapi {
    fn kind(&self) -> &'static str {
        "userspace-uapi"
    }

    fn ensure(&self, ifname: &str) -> Result<()> {
        let sock = self.socket(ifname);
        if sock.exists() {
            return Ok(());
        }
        let Some(cmd) = &self.spawn else {
            return Err(bad(&format!(
                "{} missing and no implementation to start",
                sock.display()
            )));
        };
        let args: Vec<String> = cmd.iter().map(|a| a.replace("{if}", ifname)).collect();
        let (program, arguments) = args
            .split_first()
            .filter(|(program, _)| !program.is_empty())
            .ok_or_else(|| bad("implementation command is empty"))?;
        std::process::Command::new(program)
            .args(arguments)
            .spawn()
            .map_err(|e| bad(&format!("start {}: {e}", args[0])))?;
        let t = Instant::now();
        while !sock.exists() {
            if t.elapsed() > Duration::from_secs(5) {
                return Err(bad("implementation did not create its socket"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }

    fn set(&self, ifname: &str, cfg: &Config) -> Result<()> {
        let out = exchange(&self.socket(ifname), &encode_set(cfg))?;
        match out.lines().find_map(|l| l.strip_prefix("errno=")) {
            Some("0") => Ok(()),
            Some(e) => Err(bad(&format!("set: errno {e}"))),
            None => Err(bad("set: no errno")),
        }
    }

    fn get(&self, ifname: &str) -> Result<Option<Status>> {
        let sock = self.socket(ifname);
        if !sock.exists() {
            return Ok(None);
        }
        decode_get(&exchange(&sock, "get=1\n\n")?).map(Some)
    }

    /// UAPI has no "delete": removing the socket is the convention the
    /// implementations watch for; the tun interface itself is the OS layer's.
    fn destroy(&self, ifname: &str) -> Result<()> {
        match std::fs::remove_file(self.socket(ifname)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(bad(&e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Peer;
    use super::*;

    #[cfg(unix)]
    #[test]
    fn exchange_write_times_out_without_peer_reading() {
        let path = std::env::temp_dir().join(format!(
            "portti-uapi-write-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            release_rx.recv().unwrap();
        });
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let socket = path.clone();
        let caller = std::thread::spawn(move || {
            result_tx
                .send(exchange(&socket, &"x".repeat(900_000)))
                .unwrap();
        });
        let result = result_rx.recv_timeout(Duration::from_secs(8));
        release_tx.send(()).unwrap();
        server.join().unwrap();
        caller.join().unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(
            result.is_ok(),
            "UAPI write must time out before the server disconnects"
        );
        assert!(result.unwrap().is_err());
    }

    #[test]
    fn malformed_status_values_are_errors() {
        assert!(decode_get("listen_port=invalid\nerrno=0\n\n").is_err());
        assert!(decode_get("listen_port=65536\nerrno=0\n\n").is_err());
        for field in [
            "endpoint",
            "last_handshake_time_sec",
            "rx_bytes",
            "tx_bytes",
            "persistent_keepalive_interval",
        ] {
            let reply = format!(
                "public_key={}\n{field}=invalid\nerrno=0\n\n",
                Key([2; 32]).to_hex()
            );
            assert!(
                decode_get(&reply).is_err(),
                "invalid {field} must not be defaulted"
            );
        }
        let reply = format!("listen_port=0\npublic_key={}\nlast_handshake_time_sec=0\nrx_bytes=0\ntx_bytes=0\npersistent_keepalive_interval=0\nerrno=0\n\n", Key([2; 32]).to_hex());
        let status = decode_get(&reply).unwrap();
        assert_eq!(status.peers[0].rx_bytes, 0);
        assert!(status.peers[0].last_handshake.is_none());
        assert!(status.peers[0].persistent_keepalive.is_none());
    }

    fn cfg() -> Config {
        Config {
            private_key: Key([1; 32]),
            listen_port: None,
            peers: vec![Peer {
                public_key: Key([2; 32]),
                endpoint: Some("10.1.0.1:51820".parse().unwrap()),
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                persistent_keepalive: Some(25),
            }],
        }
    }

    #[test]
    fn empty_spawn_command_is_an_error() {
        let dir = std::env::temp_dir().join(format!("portti-uapi-empty-{}", std::process::id()));
        for command in [vec![], vec![String::new()]] {
            let backend = Uapi {
                socket_dir: dir.clone(),
                spawn: Some(command),
            };
            assert_eq!(
                backend.ensure("wg0").unwrap_err().message,
                "uapi: implementation command is empty"
            );
        }
    }

    #[test]
    fn set_request() {
        let s = encode_set(&cfg());
        assert_eq!(
            s,
            format!(
                "set=1\nprivate_key={}\nreplace_peers=true\npublic_key={}\nendpoint=10.1.0.1:51820\npersistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=0.0.0.0/0\n\n",
                "01".repeat(32),
                "02".repeat(32)
            )
        );
    }

    #[test]
    fn get_answer() {
        let text = format!(
            "private_key={}\nlisten_port=51820\nfwmark=0\npublic_key={}\npreshared_key={}\nprotocol_version=1\nendpoint=[fd00::1]:51820\nlast_handshake_time_sec=1797181063\nlast_handshake_time_nsec=5\ntx_bytes=10\nrx_bytes=20\npersistent_keepalive_interval=25\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npublic_key={}\nlast_handshake_time_sec=0\nallowed_ip=10.9.0.0/24\nerrno=0\n\n",
            "01".repeat(32),
            "02".repeat(32),
            "00".repeat(32),
            "03".repeat(32)
        );
        let st = decode_get(&text).unwrap();
        assert_eq!(st.public_key, Some(Key([1; 32]).public()));
        assert_eq!(st.listen_port, Some(51820));
        assert_eq!(st.peers.len(), 2);
        assert_eq!(
            st.peers[0].endpoint,
            Some("[fd00::1]:51820".parse().unwrap())
        );
        assert_eq!(st.peers[0].last_handshake, Some(1797181063));
        assert_eq!((st.peers[0].rx_bytes, st.peers[0].tx_bytes), (20, 10));
        assert_eq!(st.peers[0].allowed_ips.len(), 2);
        assert_eq!(st.peers[1].last_handshake, None, "0 = never");
        assert!(decode_get("errno=22\n\n").is_err());
        assert!(decode_get("listen_port=1\n").is_err(), "no errno");
    }

    #[cfg(unix)]
    #[test]
    fn truncated_reply_is_not_successful() {
        use std::os::unix::net::UnixListener;
        let dir =
            std::env::temp_dir().join(format!("portti-uapi-truncated-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let l = UnixListener::bind(dir.join("wgt0.sock")).unwrap();
        let server = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap() == 0 || line == "\n" {
                    break;
                }
            }
            // Connection dies before the required empty terminating line.
            c.write_all(b"errno=0\n").unwrap();
        });
        let result = Uapi::new(&dir).set("wgt0", &cfg());
        server.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(result.is_err());
    }

    /// A fake userspace implementation on a real unix socket.
    #[cfg(unix)]
    #[test]
    fn over_a_socket() {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("portti-uapi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let l = UnixListener::bind(dir.join("wgt0.sock")).unwrap();
        let state = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let st2 = state.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let mut c = c.unwrap();
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut req = String::new();
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap() == 0 || line == "\n" {
                        break;
                    }
                    req += &line;
                }
                if req.starts_with("set=1") {
                    *st2.lock().unwrap() = req;
                    c.write_all(b"errno=0\n\n").unwrap();
                } else {
                    let set = st2.lock().unwrap().clone();
                    let mut ans: String = set
                        .lines()
                        .filter(|l| !l.starts_with("set=") && !l.starts_with("replace_"))
                        .map(|l| format!("{l}\n"))
                        .collect();
                    ans += "errno=0\n\n";
                    c.write_all(ans.as_bytes()).unwrap();
                }
            }
        });
        let b = Uapi::new(&dir);
        b.ensure("wgt0").unwrap();
        assert!(b.ensure("nope0").is_err(), "no socket, nothing to start");
        b.set("wgt0", &cfg()).unwrap();
        let st = b.get("wgt0").unwrap().unwrap();
        assert_eq!(st.peers[0].public_key, Some(Key([2; 32])));
        assert_eq!(st.peers[0].allowed_ips[0].to_string(), "0.0.0.0/0");
        b.destroy("wgt0").unwrap();
        assert!(b.get("wgt0").unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
