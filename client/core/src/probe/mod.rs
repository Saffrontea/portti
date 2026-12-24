//! Same-port path probes: does the peer-to-peer path work, while traffic
//! still goes over the relay? (Tailscale's disco does this on its own socket;
//! here the data path stays in the kernel's WireGuard.)
//!
//! A probe looks to every NAT and firewall on the way exactly like the
//! tunnel's own packets: it is sent from WireGuard's listen port (raw socket,
//! netd is root) to the peer's direct endpoint. The answer arrives at
//! WireGuard's port too; WireGuard drops it as garbage, and netd reads it with
//! BPF (a filter passes only our probes, not the tunnel's data). Both ends
//! probe each other, so each side's packet filter opens for the other
//! (hole punching), without timing from the control plane.
//!
//! Wire format (61 bytes; WireGuard messages start with 1..4, ours with 'Z'):
//!   "ZLP1" | kind (1 ping, 2 pong) | sender public key (32) | nonce (8) | mac (16)
//! mac = HMAC-SHA256(k, everything before it)[..16], k = SHA-256("portti-probe-v1"
//! || X25519(own private, peer public)): both ends derive it from the
//! WireGuard keys they already have; nobody else can make a valid probe.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use aws_lc_rs::{digest, hmac};

pub const MAGIC: &[u8; 4] = b"ZLP1";
pub const LEN: usize = 4 + 1 + 32 + 8 + 16;
pub const PING: u8 = 1;
pub const PONG: u8 = 2;

pub fn probe_key(own_private: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    let s = x25519_dalek::StaticSecret::from(*own_private);
    let dh = s.diffie_hellman(&x25519_dalek::PublicKey::from(*peer_public));
    let mut c = digest::Context::new(&digest::SHA256);
    c.update(b"portti-probe-v1");
    c.update(dh.as_bytes());
    c.finish().as_ref().try_into().unwrap()
}

pub fn encode(kind: u8, sender: &[u8; 32], nonce: [u8; 8], key: &[u8; 32]) -> Vec<u8> {
    let mut b = Vec::with_capacity(LEN);
    b.extend_from_slice(MAGIC);
    b.push(kind);
    b.extend_from_slice(sender);
    b.extend_from_slice(&nonce);
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), &b);
    b.extend_from_slice(&tag.as_ref()[..16]);
    b
}

pub struct Probe {
    pub kind: u8,
    pub sender: [u8; 32],
    pub nonce: [u8; 8],
}

/// Parse and authenticate; `key_for` gives the probe key for a sender.
pub fn decode(b: &[u8], key_for: impl Fn(&[u8; 32]) -> Option<[u8; 32]>) -> Option<Probe> {
    if b.len() != LEN || &b[..4] != MAGIC || !(b[4] == PING || b[4] == PONG) {
        return None;
    }
    let sender: [u8; 32] = b[5..37].try_into().ok()?;
    let key = key_for(&sender)?;
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), &b[..45]);
    // constant time compare of the truncated tag
    if tag.as_ref()[..16]
        .iter()
        .zip(&b[45..])
        .fold(0u8, |d, (x, y)| d | (x ^ y))
        != 0
    {
        return None;
    }
    Some(Probe {
        kind: b[4],
        sender,
        nonce: b[37..45].try_into().ok()?,
    })
}

/// A UDP datagram (header + payload) from `src_port`; checksum 0 (allowed in
/// IPv4, and NATs keep it 0).
pub fn udp_datagram(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(8 + payload.len());
    d.extend_from_slice(&src_port.to_be_bytes());
    d.extend_from_slice(&dst_port.to_be_bytes());
    d.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(payload);
    d
}

/// From an Ethernet frame: (source, destination port, UDP payload) of an
/// unfragmented IPv4/UDP packet.
pub fn parse_frame(f: &[u8]) -> Option<(SocketAddrV4, u16, &[u8])> {
    if f.len() < 14 || f[12..14] != [0x08, 0x00] {
        return None;
    }
    parse_ip(&f[14..])
}

/// The classic BPF program: IPv4, UDP, not a fragment, destination port
/// `port`, payload starting with 'Z'. Instructions as (code, jt, jf, k).
pub fn filter(port: u16) -> Vec<(u16, u8, u8, u32)> {
    vec![
        (0x28, 0, 0, 12),              // 0 ldh [12]          ethertype
        (0x15, 0, 10, 0x0800),         // 1 jeq IPv4 else drop
        (0x30, 0, 0, 23),              // 2 ldb [23]          protocol
        (0x15, 0, 8, 17),              // 3 jeq UDP
        (0x28, 0, 0, 20),              // 4 ldh [20]          fragment offset
        (0x45, 6, 0, 0x1fff),          // 5 jset -> drop
        (0xb1, 0, 0, 14),              // 6 ldxb 4*([14]&0xf) IP header length
        (0x48, 0, 0, 16),              // 7 ldh [x+16]        UDP destination port
        (0x15, 0, 3, u32::from(port)), // 8 jeq port
        (0x50, 0, 0, 22),              // 9 ldb [x+22]        first payload byte
        (0x15, 0, 1, u32::from(b'Z')), // 10 jeq 'Z'
        (0x06, 0, 0, 0xffff),          // 11 accept
        (0x06, 0, 0, 0),               // 12 drop
    ]
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Delivers a received probe: (source, UDP payload).
pub type Sink = Arc<dyn Fn(SocketAddrV4, &[u8]) + Send + Sync>;

/// Capture per interface (or address): (WireGuard port it filters for, where
/// probes go). Shared by the platform backends.
type Captures<K> = Mutex<HashMap<K, (u16, Arc<Mutex<Sink>>)>>;

/// Pings awaiting their pong: nonce -> (peer public key, sent at).
type Pending = HashMap<[u8; 8], ([u8; 32], u64)>;

/// How probes leave and arrive on this platform / backend. Everything else
/// (format, keys, decisions) is shared.
pub trait ProbeIo: Send + Sync {
    fn kind(&self) -> &'static str;
    /// Send `payload` to `to` so that it looks like WireGuard's own packet
    /// (from `wg_port`).
    fn send(&self, wg_port: u16, to: SocketAddrV4, payload: &[u8]);
    /// Make sure probes arriving for `wg_port` on the way towards `peer`
    /// reach `sink` (idempotent: called on every tick).
    fn listen(&self, peer: SocketAddrV4, wg_port: u16, sink: Sink) -> std::io::Result<()>;
}

/// The probe I/O for a kernel WireGuard on this OS.
pub fn kernel_io() -> std::io::Result<Arc<dyn ProbeIo>> {
    os::io()
}

/// Probing state for one WireGuard interface (own key, listen port).
pub struct Prober {
    own_private: [u8; 32],
    own_public: [u8; 32],
    port: u16,
    io: Arc<dyn ProbeIo>,
    keys: Mutex<HashMap<[u8; 32], [u8; 32]>>, // peer public -> probe key
    sent: Mutex<Pending>,
    pongs: Mutex<HashMap<[u8; 32], u64>>,
    /// Who to ping, and where (set on every netd tick; pinged by our own
    /// thread every 2 s, so slow ticks do not thin out the probes).
    targets: Mutex<Vec<([u8; 32], SocketAddrV4)>>,
    /// pings sent, pings answered, pongs accepted, pongs refused (unknown /
    /// expired nonce), for diagnosis.
    pub counters: [std::sync::atomic::AtomicU64; 4],
}

impl Prober {
    pub fn new(own_private: [u8; 32], port: u16, io: Arc<dyn ProbeIo>) -> Arc<Prober> {
        let own_public =
            *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(own_private))
                .as_bytes();
        Arc::new(Prober {
            own_private,
            own_public,
            port,
            io,
            keys: Mutex::new(HashMap::new()),
            sent: Mutex::new(HashMap::new()),
            pongs: Mutex::new(HashMap::new()),
            targets: Mutex::new(vec![]),
            counters: Default::default(),
        })
    }

    /// Start pinging the targets every `every` (the thread ends when the
    /// prober is dropped).
    pub fn start_pinger(self: &Arc<Self>, every: std::time::Duration) {
        let weak = Arc::downgrade(self);
        std::thread::spawn(move || loop {
            std::thread::sleep(every);
            let Some(me) = weak.upgrade() else { return };
            let t = me.targets.lock().unwrap().clone();
            for (peer, to) in t {
                me.ping(&peer, to);
            }
        });
    }

    pub fn set_targets(&self, t: Vec<([u8; 32], SocketAddrV4)>) {
        *self.targets.lock().unwrap() = t;
    }

    pub fn io_kind(&self) -> &'static str {
        self.io.kind()
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The peers probes may come from / go to.
    pub fn set_peers(&self, peers: &[[u8; 32]]) {
        let mut k = self.keys.lock().unwrap();
        k.retain(|p, _| peers.contains(p));
        for p in peers {
            if !k.contains_key(p) {
                k.insert(*p, probe_key(&self.own_private, p));
            }
        }
    }

    fn send(&self, to: SocketAddrV4, payload: &[u8]) {
        self.io.send(self.port, to, payload);
    }

    pub fn ping(&self, peer: &[u8; 32], to: SocketAddrV4) {
        let Some(key) = self.keys.lock().unwrap().get(peer).copied() else {
            return;
        };
        let mut nonce = [0u8; 8];
        if getrandom::getrandom(&mut nonce).is_err() {
            return;
        }
        let t = now();
        let mut sent = self.sent.lock().unwrap();
        sent.retain(|_, (_, at)| t.saturating_sub(*at) < 10);
        sent.insert(nonce, (*peer, t));
        drop(sent);
        self.send(to, &encode(PING, &self.own_public, nonce, &key));
        self.count(0);
    }

    fn count(&self, i: usize) {
        self.counters[i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Counters and targets, for status.
    pub fn status(&self) -> serde_json::Value {
        let c: Vec<u64> = self
            .counters
            .iter()
            .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            .collect();
        serde_json::json!({"io": self.io.kind(), "port": self.port, "pings_sent": c[0], "pings_answered": c[1], "pongs_accepted": c[2], "pongs_refused": c[3],
            "targets": self.targets.lock().unwrap().iter().map(|(_, a)| a.to_string()).collect::<Vec<_>>()})
    }

    /// When the peer last answered one of our pings over the direct path.
    pub fn last_pong(&self, peer: &[u8; 32]) -> Option<u64> {
        self.pongs.lock().unwrap().get(peer).copied()
    }

    /// A probe arrived (from BPF): answer pings, record pongs.
    pub fn received(&self, from: SocketAddrV4, payload: &[u8]) {
        let keys = self.keys.lock().unwrap().clone();
        let Some(p) = decode(payload, |s| keys.get(s).copied()) else {
            return;
        };
        match p.kind {
            PING => {
                self.send(
                    from,
                    &encode(PONG, &self.own_public, p.nonce, &keys[&p.sender]),
                );
                self.count(1);
            }
            _ => {
                let ok = self
                    .sent
                    .lock()
                    .unwrap()
                    .remove(&p.nonce)
                    .is_some_and(|(peer, at)| peer == p.sender && now().saturating_sub(at) < 10);
                if ok {
                    self.pongs.lock().unwrap().insert(p.sender, now());
                }
                self.count(if ok { 2 } else { 3 });
            }
        }
    }

    /// Make sure probes coming from the direction of `peer` reach us.
    pub fn listen_toward(self: &Arc<Self>, peer: SocketAddrV4) -> std::io::Result<()> {
        let me = self.clone();
        self.io.listen(
            peer,
            self.port,
            Arc::new(move |src, payload| me.received(src, payload)),
        )
    }
}

/// The local address and interface the kernel would use towards `peer`
/// (a connected UDP socket asks the routing table; nothing is sent).
pub fn local_toward(peer: SocketAddrV4) -> std::io::Result<(Ipv4Addr, Option<String>)> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0")?;
    s.connect(peer)?;
    let std::net::SocketAddr::V4(l) = s.local_addr()? else {
        return Err(std::io::Error::other("no IPv4 route"));
    };
    Ok((*l.ip(), os::ifname_of(*l.ip())))
}

/// From an IPv4 packet (no link header): (source, destination port, UDP
/// payload) of an unfragmented UDP datagram.
pub fn parse_ip(ip: &[u8]) -> Option<(SocketAddrV4, u16, &[u8])> {
    if ip.len() < 20 + 8 {
        return None;
    }
    let hl = usize::from(ip[0] & 0x0f) * 4;
    if ip[0] >> 4 != 4
        || ip[9] != 17
        || u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff != 0
        || ip.len() < hl + 8
    {
        return None;
    }
    let udp = &ip[hl..];
    let src = SocketAddrV4::new(
        Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
        u16::from_be_bytes([udp[0], udp[1]]),
    );
    let len = usize::from(u16::from_be_bytes([udp[4], udp[5]])).clamp(8, udp.len());
    Some((src, u16::from_be_bytes([udp[2], udp[3]]), &udp[8..len]))
}

/// The same filter for capture that starts at the IP header (Linux
/// AF_PACKET datagram sockets): offsets shifted by the Ethernet header.
pub fn filter_ip(port: u16) -> Vec<(u16, u8, u8, u32)> {
    vec![
        (0x30, 0, 0, 9),               // 0 ldb [9]           protocol
        (0x15, 0, 8, 17),              // 1 jeq UDP
        (0x28, 0, 0, 6),               // 2 ldh [6]           fragment offset
        (0x45, 6, 0, 0x1fff),          // 3 jset -> drop
        (0xb1, 0, 0, 0),               // 4 ldxb 4*([0]&0xf)
        (0x48, 0, 0, 2),               // 5 ldh [x+2]         UDP destination port
        (0x15, 0, 3, u32::from(port)), // 6 jeq port
        (0x50, 0, 0, 8),               // 7 ldb [x+8]         first payload byte
        (0x15, 0, 1, u32::from(b'Z')), // 8 jeq 'Z'
        (0x06, 0, 0, 0xffff),          // 9 accept
        (0x06, 0, 0, 0),               // 10 drop
    ]
}

/// A tiny interpreter of the instructions our filters use (tests).
#[cfg(test)]
pub fn run_filter(prog: &[(u16, u8, u8, u32)], p: &[u8]) -> u32 {
    let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
    let h = |o: usize| u32::from(u16::from_be_bytes([p[o], p[o + 1]]));
    loop {
        let (code, jt, jf, k) = prog[pc];
        pc += 1;
        match code {
            0x28 => a = h(k as usize),
            0x30 => a = u32::from(p[k as usize]),
            0xb1 => x = 4 * u32::from(p[k as usize] & 0xf),
            0x48 => a = h((x + k) as usize),
            0x50 => a = u32::from(p[(x + k) as usize]),
            0x15 => pc += if a == k { jt } else { jf } as usize,
            0x45 => pc += if a & k != 0 { jt } else { jf } as usize,
            0x06 => return k,
            _ => panic!("op {code:#x}"),
        }
    }
}

#[cfg(any(target_os = "freebsd", target_os = "macos"))]
#[path = "bsd.rs"]
mod os;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod os;
#[cfg(windows)]
#[path = "windows.rs"]
mod os;
#[cfg(not(any(
    target_os = "freebsd",
    target_os = "macos",
    target_os = "linux",
    windows
)))]
mod os {
    pub fn io() -> std::io::Result<std::sync::Arc<dyn super::ProbeIo>> {
        Err(std::io::Error::other(
            "path probes: not implemented on this platform",
        ))
    }
    pub fn ifname_of(_: std::net::Ipv4Addr) -> Option<String> {
        None
    }
}

#[cfg(unix)]
pub(crate) mod rawsend {
    //! Raw UDP send from a chosen source port (IP header by the kernel).
    use std::net::SocketAddrV4;

    pub struct RawUdp(i32);

    impl RawUdp {
        #[allow(dead_code)] // used by the Linux I/O
        pub fn fd(&self) -> i32 {
            self.0
        }

        pub fn open() -> std::io::Result<RawUdp> {
            // SAFETY: plain socket(2).
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_UDP) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(RawUdp(fd))
        }

        pub fn send(&self, from_port: u16, to: SocketAddrV4, payload: &[u8]) {
            let d = super::udp_datagram(from_port, to.port(), payload);
            // SAFETY: zeroed sockaddr_in is valid; fields set below.
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            #[cfg(any(target_os = "freebsd", target_os = "macos"))]
            {
                sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            }
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from(*to.ip()).to_be(),
            };
            // SAFETY: valid buffer and sockaddr for their sizes.
            unsafe {
                libc::sendto(
                    self.0,
                    d.as_ptr().cast(),
                    d.len(),
                    libc::MSG_DONTWAIT,
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                );
            }
        }
    }

    /// Interface name holding a local IPv4 address.
    pub fn ifname_of(ip: std::net::Ipv4Addr) -> Option<String> {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: getifaddrs/freeifaddrs pair; we only read the list.
        unsafe {
            if libc::getifaddrs(&mut ifap) != 0 {
                return None;
            }
            let mut p = ifap;
            let mut found = None;
            while !p.is_null() {
                let a = (*p).ifa_addr;
                if !a.is_null() && i32::from((*a).sa_family) == libc::AF_INET {
                    let sin = &*(a as *const libc::sockaddr_in);
                    if u32::from_be(sin.sin_addr.s_addr) == u32::from(ip) {
                        found = Some(
                            std::ffi::CStr::from_ptr((*p).ifa_name)
                                .to_string_lossy()
                                .into_owned(),
                        );
                        break;
                    }
                }
                p = (*p).ifa_next;
            }
            libc::freeifaddrs(ifap);
            found
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_authenticate_both_ways() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let pub_of = |k: &[u8; 32]| {
            *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*k)).as_bytes()
        };
        let (pa, pb) = (pub_of(&a), pub_of(&b));
        let kab = probe_key(&a, &pb);
        assert_eq!(kab, probe_key(&b, &pa), "both ends derive the same key");
        let m = encode(PING, &pa, [7; 8], &kab);
        assert_eq!(
            (m.len(), m[0]),
            (LEN, b'Z'),
            "never a WireGuard message (1..4)"
        );
        let p = decode(&m, |s| (*s == pa).then_some(kab)).expect("valid");
        assert_eq!((p.kind, p.nonce), (PING, [7; 8]));
        let mut bad = m.clone();
        bad[40] ^= 1;
        assert!(decode(&bad, |_| Some(kab)).is_none(), "tampered");
        assert!(
            decode(&m, |_| Some(probe_key(&[3; 32], &pb))).is_none(),
            "someone else's key"
        );
        assert!(decode(&m, |_| None).is_none(), "unknown sender");
    }

    #[test]
    fn frames_and_filter() {
        let payload = encode(PONG, &[9; 32], [1; 8], &[5; 32]);
        let udp = udp_datagram(36375, 40005, &payload);
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&[0x08, 0x00]);
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 4, 10, 1, 0, 10,
        ]; // DF set, no fragment
        ip.extend_from_slice(&udp);
        f.extend_from_slice(&ip);
        let (src, dport, pl) = parse_frame(&f).expect("parsed");
        assert_eq!(
            (src.to_string(), dport, pl.len(), pl[0]),
            ("10.0.0.4:36375".into(), 40005, LEN, b'Z')
        );
        let run = run_filter;
        assert_eq!(run(&filter(40005), &f), 0xffff, "our probe passes");
        assert_eq!(run(&filter(40006), &f), 0, "other port");
        let mut wgmsg = f.clone();
        wgmsg[14 + 20 + 8] = 4; // a WireGuard data message
        assert_eq!(
            run(&filter(40005), &wgmsg),
            0,
            "tunnel data stays in the kernel"
        );
        let mut frag = f.clone();
        frag[14 + 7] = 1; // a later fragment (offset != 0): no UDP header in it
        assert_eq!(run(&filter(40005), &frag), 0);
        assert!(parse_frame(&frag).is_none());
        // the same verdicts from the IP-level filter (Linux)
        assert_eq!(run(&filter_ip(40005), &f[14..]), 0xffff);
        assert_eq!(run(&filter_ip(40005), &wgmsg[14..]), 0);
        assert_eq!(run(&filter_ip(40005), &frag[14..]), 0);
        assert_eq!(run(&filter_ip(1), &f[14..]), 0);
    }
}
