//! Connect broker.
//!
//! The sandboxed worker cannot resolve names or connect(2). It asks the
//! broker (the unsandboxed, unprivileged parent) over a SOCK_SEQPACKET
//! socketpair; the broker dials and passes the connected socket back with
//! SCM_RIGHTS. The broker enforces its own floor regardless of policy:
//! only allowed ports, only public addresses (no SSRF into portti/LAN).
//!
//! Private Access apps (an org's `private_apps`, mode inspect, HTTP(S)
//! ports) are the other exception: the broker reads them from the policy
//! file itself (re-read when it changes), so the sandboxed worker cannot
//! widen what may be dialed; an app name dials the app's own address, no
//! DNS. Apps belong to orgs and orgs may use the same private addresses in
//! their own routing tables: the worker says which org a dial is for, and
//! the broker dials that org's app in that org's FIB (SO_SETFIB).
//!
//! Internal services are reached through *routes* (see services.rs): the
//! worker names a route, never an address; the broker resolves the route's
//! host and dials its fixed port, whatever address that is. Client-driven
//! dials never consult routes, so the floor above still holds for them.
//!
//! QUIC (transparent UDP/443) needs two kinds of UDP socket, both connected:
//! one towards the origin (same floor as TCP, port 443 only), and one per
//! client flow, bound to the transparent QUIC address (shared with the
//! listener by SO_REUSEPORT) and connected to the client. The worker needs
//! the latter because capability mode forbids sendto(2) with an address; the
//! broker only makes it from that one address and towards a non-public one.
//!
//! request:  id u64 LE | kind u8 | port u16 LE | text (utf-8)
//!           kind 0 TCP dial, text = "<org id> <host>" ("-" = no org) · 1 route dial, text = route name
//!           kind 2 UDP dial, text = host · 3 UDP reply socket, text = client ip:port (port field 0)
//! response: id u64 LE | status u16 LE (0 = ok, fd attached) | message (utf-8)

use std::collections::HashMap;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::ops::Deref;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};

use crate::apps::{private_target, PrivateApp};

/// An org's apps, as the broker needs them: where to dial them.
struct OrgApps {
    id: String,
    fib: u32,
    apps: Vec<PrivateApp>,
}
use crate::event;
use crate::services::Route;

/// The private apps, as the policy file currently says.
pub struct PolicyApps {
    path: std::path::PathBuf,
    cache: Mutex<AppsCache>,
}

struct AppsCache {
    mtime: Option<std::time::SystemTime>, // of the file the apps were read from
    apps: Arc<Vec<OrgApps>>,
    error: Option<String>, // the last failure reported (once until it changes)
}

impl PolicyApps {
    pub fn new(path: impl Into<std::path::PathBuf>) -> PolicyApps {
        PolicyApps {
            path: path.into(),
            cache: Mutex::new(AppsCache {
                mtime: None,
                apps: Arc::new(Vec::new()),
                error: None,
            }),
        }
    }

    /// The apps of the file as it is now. A file that cannot be read or
    /// parsed keeps the apps read last (none at first: no private app is
    /// reachable), and says so once per distinct failure.
    fn current(&self) -> Arc<Vec<OrgApps>> {
        let mut c = self.cache.lock().unwrap();
        let read = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .map_err(|e| format!("{}: {e}", self.path.display()))
            .and_then(|mtime| {
                if Some(mtime) == c.mtime {
                    return Ok(None);
                }
                let t = std::fs::read_to_string(&self.path)
                    .map_err(|e| format!("{}: {e}", self.path.display()))?;
                crate::policy::Policy::parse(&t).map(|p| Some((mtime, p)))
            });
        match read {
            Ok(None) => {}
            Ok(Some((mtime, p))) => {
                c.mtime = Some(mtime);
                c.apps = Arc::new(
                    p.orgs
                        .into_iter()
                        .map(|o| OrgApps {
                            id: o.id,
                            fib: o.fib,
                            apps: o.private_apps,
                        })
                        .collect(),
                );
                if c.error.take().is_some() {
                    event("broker_policy_readable", json!({"orgs": c.apps.len()}));
                }
            }
            Err(e) => {
                if c.error.as_deref() != Some(e.as_str()) {
                    let kept = if c.mtime.is_some() {
                        "previous apps"
                    } else {
                        "none (no private app reachable)"
                    };
                    event(
                        "broker_policy_unreadable",
                        json!({"error": e, "kept": kept}),
                    );
                    c.error = Some(e);
                }
            }
        }
        c.apps.clone()
    }

    /// The address (and FIB) to dial for `org`'s app at host:port, if it is one.
    pub fn target(&self, org: &str, host: &str, port: u16) -> Option<(std::net::Ipv4Addr, u32)> {
        let all = self.current();
        let o = all.iter().find(|o| o.id == org)?;
        private_target(&o.apps, host, port).map(|ip| (ip, o.fib))
    }
}

pub type Routes = std::collections::BTreeMap<String, Route>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum Kind {
    Tcp = 0,
    Route = 1,
    Udp = 2,
    UdpReply = 3,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Kind> {
        [Kind::Tcp, Kind::Route, Kind::Udp, Kind::UdpReply]
            .into_iter()
            .find(|k| *k as u8 == b)
    }
}

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const REPLY_TIMEOUT: Duration = Duration::from_secs(25);
pub const ALLOWED_PORTS: &[u16] = &[80, 443];
pub const UDP_PORTS: &[u16] = &[443];
const MAX_MSG: usize = 512;

pub type DialError = (u16, String);

/// The org field of a dial request for a connection of no org.
const NO_ORG: &str = "-";

// ---------- seqpacket + SCM_RIGHTS ----------

pub fn socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: fds is a valid 2-element out array.
    let r = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if r == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both fds were just created and are owned by nobody else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// One message is one record: FreeBSD SOCK_SEQPACKET ends a record only at
/// MSG_EOR (send(2)); without it, messages queued before the peer reads
/// arrive joined, as on a stream.
pub(crate) fn send_msg(fd: RawFd, data: &[u8], pass: Option<RawFd>) -> io::Result<()> {
    let mut cbuf = [0u64; 8]; // aligned control buffer, >= CMSG_SPACE(sizeof(int))
                              // SAFETY: msghdr/iovec/cmsg are filled per sendmsg(2)/cmsg(3); buffers outlive the call.
    unsafe {
        let mut iov = libc::iovec {
            iov_base: data.as_ptr() as *mut _,
            iov_len: data.len(),
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if let Some(f) = pass {
            msg.msg_control = cbuf.as_mut_ptr() as *mut _;
            msg.msg_controllen = libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::c_int, f);
        }
        if libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL | libc::MSG_EOR) == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Ok((0, None)) means the peer closed.
pub(crate) fn recv_msg(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    let mut cbuf = [0u64; 8];
    // SAFETY: as in send_msg; received fds are taken into OwnedFd exactly once.
    unsafe {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut _,
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut _;
        msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
        let n = libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n == -1 {
            return Err(io::Error::last_os_error());
        }
        let mut passed = None;
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let f = std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const libc::c_int);
                passed = Some(OwnedFd::from_raw_fd(f));
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated broker message",
            ));
        }
        // a whole record, or the framing is broken: never parse part of one
        if n > 0 && msg.msg_flags & libc::MSG_EOR == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "broker message without a record end (MSG_EOR)",
            ));
        }
        Ok((n as usize, passed))
    }
}

fn encode_req(id: u64, kind: Kind, port: u16, text: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(11 + text.len());
    v.extend(id.to_le_bytes());
    v.push(kind as u8);
    v.extend(port.to_le_bytes());
    v.extend(text.as_bytes());
    v
}

fn decode_req(b: &[u8]) -> Option<(u64, Kind, u16, String)> {
    if b.len() < 11 {
        return None;
    }
    let id = u64::from_le_bytes(b[..8].try_into().ok()?);
    let kind = Kind::from_u8(b[8])?;
    let port = u16::from_le_bytes(b[9..11].try_into().ok()?);
    let text = std::str::from_utf8(&b[11..]).ok()?.to_string();
    Some((id, kind, port, text))
}

fn encode(id: u64, num: u16, text: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(10 + text.len());
    v.extend(id.to_le_bytes());
    v.extend(num.to_le_bytes());
    v.extend(text.as_bytes());
    v
}

fn decode(b: &[u8]) -> Option<(u64, u16, String)> {
    if b.len() < 10 {
        return None;
    }
    let id = u64::from_le_bytes(b[..8].try_into().ok()?);
    let num = u16::from_le_bytes(b[8..10].try_into().ok()?);
    let text = std::str::from_utf8(&b[10..]).ok()?.to_string();
    Some((id, num, text))
}

// ---------- broker side (parent) ----------

pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_broadcast()
                || a.is_multicast()
                || a.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || o[0] >= 240)
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = a.segments();
            !(a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80) // link local
        }
    }
}

/// `origin.connect` value for a failed dial or TLS handshake (LOGGING.md,
/// "Connect values"), from the broker's answer.
pub fn connect_failure(status: u16, msg: &str) -> &'static str {
    if msg.starts_with("resolve ") {
        "dns"
    } else if status == 403 {
        "denied"
    } else if msg.starts_with("broker:")
        || msg.starts_with("reply socket")
        || msg.starts_with("route ")
        || status == 400
    {
        "internal"
    } else if msg.starts_with("upstream TLS handshake") || msg.starts_with("upstream ssl") {
        if msg.contains("certificate verify failed") {
            "tls_verify"
        } else {
            "tls"
        }
    } else if status == 504 {
        "timeout"
    } else if msg.contains("refused") {
        "refused"
    } else {
        "unreachable"
    }
}

fn public_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, DialError> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| (502, format!("resolve {host}: {e}")))?
        .collect();
    let public: Vec<SocketAddr> = addrs
        .iter()
        .copied()
        .filter(|a| is_public(a.ip()))
        .collect();
    if public.is_empty() {
        return Err((
            403,
            format!("broker: {host} resolves to no public address ({addrs:?})"),
        ));
    }
    Ok(public)
}

fn dial(apps: &PolicyApps, text: &str, port: u16) -> Result<TcpStream, DialError> {
    if !ALLOWED_PORTS.contains(&port) {
        return Err((403, format!("broker: port {port} not allowed")));
    }
    let Some((org, host)) = text.split_once(' ') else {
        return Err((400, "broker: dial request without an org".into()));
    };
    if let Some((ip, fib)) = (org != NO_ORG)
        .then(|| apps.target(org, host, port))
        .flatten()
    {
        let a = SocketAddr::new(ip.into(), port);
        if fib == 0 {
            return connect_any(host, port, vec![a]);
        }
        return connect_in_fib(a, fib).map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut => (504, format!("timeout connecting to {a} (fib {fib})")),
            _ => (502, format!("cannot reach {a} (fib {fib}): {e}")),
        });
    }
    connect_any(host, port, public_addrs(host, port)?)
}

/// connect(2) to `a` from routing table `fib` (SO_SETFIB before connecting:
/// the route lookup happens at connect). Non-blocking connect + poll, so
/// the dial times out like `TcpStream::connect_timeout`.
#[cfg(target_os = "freebsd")]
fn connect_in_fib(a: SocketAddr, fib: u32) -> io::Result<TcpStream> {
    let SocketAddr::V4(v4) = a else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "IPv4 only"));
    };
    // SAFETY: plain socket syscalls on an fd owned by `fd` from here on;
    // sockaddr_in is fully initialised before use.
    unsafe {
        let raw = libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(raw);
        let f = fib as libc::c_int;
        if libc::setsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_SETFIB,
            &f as *const _ as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut sin: libc::sockaddr_in = std::mem::zeroed();
        sin.sin_len = size_of::<libc::sockaddr_in>() as u8;
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_port = v4.port().to_be();
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from(*v4.ip()).to_be(),
        };
        if libc::connect(
            raw,
            &sin as *const _ as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(e);
            }
            let mut p = libc::pollfd {
                fd: raw,
                events: libc::POLLOUT,
                revents: 0,
            };
            match libc::poll(&mut p, 1, DIAL_TIMEOUT.as_millis() as libc::c_int) {
                0 => return Err(io::Error::from(io::ErrorKind::TimedOut)),
                n if n < 0 => return Err(io::Error::last_os_error()),
                _ => {}
            }
            let mut err: libc::c_int = 0;
            let mut len = size_of::<libc::c_int>() as libc::socklen_t;
            if libc::getsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut err as *mut _ as *mut libc::c_void,
                &mut len,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if err != 0 {
                return Err(io::Error::from_raw_os_error(err));
            }
        }
        let s = TcpStream::from(fd);
        s.set_nonblocking(false)?;
        Ok(s)
    }
}

#[cfg(not(target_os = "freebsd"))]
fn connect_in_fib(_a: SocketAddr, _fib: u32) -> io::Result<TcpStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "FIBs are FreeBSD's",
    ))
}

/// A UDP socket connected to the origin: same floor as TCP, QUIC port only.
/// Private apps are not reached over UDP. Connecting UDP cannot fail on an
/// unreachable address, so there is no trying in turn: IPv4 first.
fn dial_udp(host: &str, port: u16) -> Result<OwnedFd, DialError> {
    if !UDP_PORTS.contains(&port) {
        return Err((403, format!("broker: udp port {port} not allowed")));
    }
    let public = public_addrs(host, port)?;
    let a = public.iter().find(|a| a.is_ipv4()).unwrap_or(&public[0]);
    let any: SocketAddr = if a.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let s = UdpSocket::bind(any).map_err(|e| (502, format!("udp socket: {e}")))?;
    s.connect(a)
        .map_err(|e| (502, format!("udp connect {a}: {e}")))?;
    Ok(s.into())
}

/// A client flow's reply socket: bound to the transparent QUIC address,
/// connected to the client, which must not be a public address.
pub(crate) fn udp_reply(local: Option<SocketAddrV4>, client: &str) -> Result<OwnedFd, DialError> {
    let local = local.ok_or((403, "broker: no transparent QUIC address".to_string()))?;
    let c: SocketAddrV4 = client
        .parse()
        .map_err(|_| (400, format!("broker: bad client address {client:?}")))?;
    if is_public(IpAddr::V4(*c.ip())) || c.port() == 0 {
        return Err((
            403,
            format!("broker: reply socket only towards a client address, not {c}"),
        ));
    }
    let fd = udp_shared(local).map_err(|e| (502, format!("reply socket {local}: {e}")))?;
    let sa = sockaddr_v4(c);
    // SAFETY: fd is a fresh socket we own; sa is a valid sockaddr_in.
    let r = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            &sa as *const _ as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as _,
        )
    };
    if r == -1 {
        return Err((
            502,
            format!("reply socket connect {c}: {}", io::Error::last_os_error()),
        ));
    }
    Ok(fd)
}

fn sockaddr_v4(a: SocketAddrV4) -> libc::sockaddr_in {
    // SAFETY: sockaddr_in is plain data; all-zero is a valid starting value.
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    {
        sa.sin_len = size_of::<libc::sockaddr_in>() as u8;
    }
    sa.sin_family = libc::AF_INET as _;
    sa.sin_port = a.port().to_be();
    sa.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(a.ip().octets()),
    };
    sa
}

/// A UDP socket bound to `local` with SO_REUSEPORT. The transparent QUIC
/// listener and every flow's reply socket share the address this way; the
/// kernel delivers a flow's datagrams to its connected socket (exact match
/// before wildcard). All of them must be created by the same uid: FreeBSD
/// refuses to share a port with another user's socket.
pub fn udp_shared(local: SocketAddrV4) -> io::Result<OwnedFd> {
    // SAFETY: plain socket syscalls; the fd is owned by the OwnedFd at once.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let one: libc::c_int = 1;
        if libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            &one as *const _ as *const _,
            size_of::<libc::c_int>() as _,
        ) == -1
        {
            return Err(io::Error::last_os_error());
        }
        let sa = sockaddr_v4(local);
        if libc::bind(
            fd.as_raw_fd(),
            &sa as *const _ as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as _,
        ) == -1
        {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
}

/// Dial a configured route by name. Any address its name resolves to is
/// allowed: the route itself (admin-defined, fixed port) is the permission.
fn dial_route(routes: &Routes, name: &str) -> Result<TcpStream, DialError> {
    let r = routes
        .get(name)
        .ok_or_else(|| (403, format!("broker: no route {name:?}")))?;
    let addrs: Vec<SocketAddr> = (r.host.as_str(), r.port)
        .to_socket_addrs()
        .map_err(|e| (502, format!("route {name}: resolve {}: {e}", r.host)))?
        .collect();
    if addrs.is_empty() {
        return Err((502, format!("route {name}: {} has no address", r.host)));
    }
    connect_any(&r.host, r.port, addrs)
}

fn connect_any(host: &str, port: u16, addrs: Vec<SocketAddr>) -> Result<TcpStream, DialError> {
    let mut last = (502, format!("cannot reach {host}:{port}"));
    for a in addrs {
        match TcpStream::connect_timeout(&a, DIAL_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                last = (504, format!("timeout connecting to {a}"))
            }
            Err(e) => last = (502, format!("cannot reach {a}: {e}")),
        }
    }
    Err(last)
}

/// Serve the worker until it goes away. Each request is dialed on its own thread.
/// `udp_rcvbuf` is set on every UDP socket handed out: the worker's socket
/// budget (main.rs, udp_budget) assumes exactly that receive buffer.
pub fn serve(
    sock: OwnedFd,
    routes: Routes,
    apps: PolicyApps,
    quic_local: Option<SocketAddrV4>,
    udp_rcvbuf: Option<u64>,
) -> io::Result<()> {
    let routes = Arc::new(routes);
    let apps = Arc::new(apps);
    let sock = Arc::new(sock);
    let send_lock = Arc::new(Mutex::new(()));
    let mut buf = [0u8; MAX_MSG];
    loop {
        let (n, _) = recv_msg(sock.as_raw_fd(), &mut buf)?;
        if n == 0 {
            return Ok(()); // worker exited
        }
        let Some((id, kind, port, host)) = decode_req(&buf[..n]) else {
            event("broker_bad_request", json!({}));
            continue;
        };
        let (sock, send_lock, routes, apps) = (
            sock.clone(),
            send_lock.clone(),
            routes.clone(),
            apps.clone(),
        );
        std::thread::spawn(move || {
            let res: Result<OwnedFd, DialError> = match kind {
                Kind::Tcp => dial(&apps, &host, port).map(OwnedFd::from),
                Kind::Route => dial_route(&routes, &host).map(OwnedFd::from),
                Kind::Udp => dial_udp(&host, port).and_then(|fd| sized(fd, udp_rcvbuf)),
                Kind::UdpReply => udp_reply(quic_local, &host).and_then(|fd| sized(fd, udp_rcvbuf)),
            };
            let _g = send_lock.lock().unwrap();
            let r = match res {
                Ok(s) => send_msg(sock.as_raw_fd(), &encode(id, 0, ""), Some(s.as_raw_fd())),
                Err((status, msg)) => send_msg(sock.as_raw_fd(), &encode(id, status, &msg), None),
            };
            if let Err(e) = r {
                event("broker_send_failed", json!({"error": e.to_string()}));
            }
        });
    }
}

/// Give a UDP socket the receive buffer the budget assumed; without one
/// (no budget) the worker asks for no UDP socket, so this one is refused.
fn sized(fd: OwnedFd, rcvbuf: Option<u64>) -> Result<OwnedFd, DialError> {
    let h = rcvbuf.ok_or((503, "broker: no UDP socket budget".to_string()))?;
    crate::mbuf::set_rcvbuf(&fd, h)
        .map_err(|e| (502, format!("broker: udp SO_RCVBUF {h}: {e}")))?;
    Ok(fd)
}

// ---------- worker side (child) ----------

type Pending = Mutex<HashMap<u64, oneshot::Sender<Result<OwnedFd, DialError>>>>;

pub struct Client {
    sock: OwnedFd,
    next: AtomicU64,
    pending: Arc<Pending>,
    udp: UdpBudget,
}

/// The status of a refusal because the UDP socket budget is full: the
/// worker's own limit, not the origin's (inspect.rs keeps the origin's h3).
pub const UDP_BUDGET_FULL: u16 = 503;

/// One permit per UDP socket the worker holds (see `Udp`).
struct UdpBudget {
    sem: Arc<Semaphore>,
    limit: usize,
}

impl UdpBudget {
    /// Clamped down to what a tokio semaphore holds, which only lowers the budget.
    fn new(sockets: u64) -> UdpBudget {
        let limit = usize::try_from(sockets)
            .map_or(Semaphore::MAX_PERMITS, |n| n.min(Semaphore::MAX_PERMITS));
        UdpBudget {
            sem: Arc::new(Semaphore::new(limit)),
            limit,
        }
    }

    /// Taken before asking the broker; never waits: a full budget is an error.
    fn permit(&self) -> Result<OwnedSemaphorePermit, DialError> {
        self.sem.clone().try_acquire_owned().map_err(|_| {
            (
                UDP_BUDGET_FULL,
                format!("broker: UDP socket budget full ({} sockets)", self.limit),
            )
        })
    }
}

/// A UDP socket from the broker. It holds one permit of the worker's UDP
/// socket budget until it is dropped, so the budget counts open sockets.
pub struct Udp {
    sock: tokio::net::UdpSocket,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Deref for Udp {
    type Target = tokio::net::UdpSocket;
    fn deref(&self) -> &tokio::net::UdpSocket {
        &self.sock
    }
}

impl Udp {
    /// A socket outside the budget, for tests that make their own.
    #[cfg(test)]
    pub fn unbudgeted(sock: tokio::net::UdpSocket) -> Udp {
        Udp {
            sock,
            _permit: None,
        }
    }
}

impl Client {
    /// Starts a reader thread. If the broker goes away the worker exits:
    /// it cannot do anything useful without it. `udp_sockets`: how many UDP
    /// sockets the worker may hold at once.
    pub fn start(sock: OwnedFd, udp_sockets: u64) -> io::Result<Arc<Client>> {
        let pending: Arc<Pending> = Arc::new(Mutex::new(HashMap::new()));
        let reader = sock.try_clone()?;
        let p = pending.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; MAX_MSG];
            loop {
                match recv_msg(reader.as_raw_fd(), &mut buf) {
                    Ok((0, _)) => {
                        event("broker_gone", json!({}));
                        std::process::exit(1);
                    }
                    Ok((n, fd)) => {
                        let Some((id, status, msg)) = decode(&buf[..n]) else {
                            continue;
                        };
                        let res = match (status, fd) {
                            (0, Some(fd)) => Ok(fd),
                            (0, None) => Err((502, "broker: ok without a socket".to_string())),
                            (s, _) => Err((s, msg)),
                        };
                        if let Some(tx) = p.lock().unwrap().remove(&id) {
                            let _ = tx.send(res); // requester may have timed out
                        }
                    }
                    Err(e) => {
                        event("broker_recv_failed", json!({"error": e.to_string()}));
                        std::process::exit(1);
                    }
                }
            }
        });
        Ok(Arc::new(Client {
            sock,
            next: AtomicU64::new(1),
            pending,
            udp: UdpBudget::new(udp_sockets),
        }))
    }

    /// `org`: the org the connection belongs to ("" = none): its private
    /// apps may be dialed (in its FIB), nobody else's.
    pub async fn connect(
        &self,
        org: &str,
        host: &str,
        port: u16,
    ) -> Result<tokio::net::TcpStream, DialError> {
        let text = format!("{} {host}", if org.is_empty() { NO_ORG } else { org });
        tcp(self.request(Kind::Tcp, &text, port).await?)
    }

    /// Connect to an internal service through a route defined in the services file.
    pub async fn route(&self, name: &str) -> Result<tokio::net::TcpStream, DialError> {
        tcp(self.request(Kind::Route, name, 0).await?)
    }

    /// A UDP socket connected to `host:port` (QUIC towards the origin).
    pub async fn udp(&self, host: &str, port: u16) -> Result<Udp, DialError> {
        let permit = self.udp.permit()?;
        Ok(Udp {
            sock: udp(self.request(Kind::Udp, host, port).await?)?,
            _permit: Some(permit),
        })
    }

    /// A UDP socket from the transparent QUIC address, connected to `client`.
    pub async fn udp_reply(&self, client: SocketAddrV4) -> Result<Udp, DialError> {
        let permit = self.udp.permit()?;
        Ok(Udp {
            sock: udp(self.request(Kind::UdpReply, &client.to_string(), 0).await?)?,
            _permit: Some(permit),
        })
    }

    /// UDP sockets that can still be had now.
    pub fn udp_available(&self) -> usize {
        self.udp.sem.available_permits()
    }

    async fn request(&self, kind: Kind, host: &str, port: u16) -> Result<OwnedFd, DialError> {
        if host.len() > MAX_MSG - 11 {
            return Err((400, "host name too long".into()));
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        if let Err(e) = send_msg(
            self.sock.as_raw_fd(),
            &encode_req(id, kind, port, host),
            None,
        ) {
            self.pending.lock().unwrap().remove(&id);
            return Err((502, format!("broker: {e}")));
        }
        let res = match tokio::time::timeout(REPLY_TIMEOUT, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err((502, "broker: request dropped".to_string())),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                Err((504, "broker: no reply".to_string()))
            }
        };
        res
    }
}

fn tcp(fd: OwnedFd) -> Result<tokio::net::TcpStream, DialError> {
    // SAFETY: the broker passed a connected TCP socket we now own.
    let s = unsafe { TcpStream::from_raw_fd(fd.into_raw_fd()) };
    s.set_nonblocking(true).map_err(|e| (502, e.to_string()))?;
    tokio::net::TcpStream::from_std(s).map_err(|e| (502, e.to_string()))
}

fn udp(fd: OwnedFd) -> Result<tokio::net::UdpSocket, DialError> {
    let s = UdpSocket::from(fd);
    s.set_nonblocking(true).map_err(|e| (502, e.to_string()))?;
    tokio::net::UdpSocket::from_std(s).map_err(|e| (502, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses() {
        for a in [
            "10.0.0.3",
            "10.1.0.1",
            "192.168.64.1",
            "127.0.0.1",
            "172.16.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "100.64.0.1",
            "224.0.0.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.3",
        ] {
            assert!(!is_public(a.parse().unwrap()), "{a} must not be public");
        }
        for a in [
            "8.8.8.8",
            "192.50.199.250",
            "104.20.23.154",
            "2001:4860:4860::8888",
        ] {
            assert!(is_public(a.parse().unwrap()), "{a} must be public");
        }
    }

    #[test]
    fn wire_format() {
        assert_eq!(
            decode(&encode(7, 443, "www.freebsd.org")),
            Some((7, 443, "www.freebsd.org".into()))
        );
        assert_eq!(decode(b"short"), None);
        assert_eq!(
            decode_req(&encode_req(9, Kind::UdpReply, 0, "10.1.0.5:5000")),
            Some((9, Kind::UdpReply, 0, "10.1.0.5:5000".into()))
        );
        let mut bad = encode_req(9, Kind::Tcp, 443, "x");
        bad[8] = 7;
        assert_eq!(decode_req(&bad), None);
    }

    #[test]
    fn fd_passing() {
        let (a, b) = socketpair().unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        send_msg(a.as_raw_fd(), &encode(1, 0, ""), Some(s.as_raw_fd())).unwrap();
        let mut buf = [0u8; 64];
        let (n, fd) = recv_msg(b.as_raw_fd(), &mut buf).unwrap();
        assert_eq!(decode(&buf[..n]), Some((1, 0, String::new())));
        let got = unsafe { TcpStream::from_raw_fd(fd.unwrap().into_raw_fd()) };
        assert_eq!(got.peer_addr().unwrap(), s.peer_addr().unwrap());
    }

    #[test]
    fn broker_floor() {
        let none = PolicyApps::new("/nonexistent");
        assert_eq!(dial(&none, "- example.com", 22).unwrap_err().0, 403);
        assert_eq!(dial(&none, "- 127.0.0.1", 443).unwrap_err().0, 403);
    }

    #[test]
    fn connect_failures() {
        assert_eq!(
            connect_failure(
                502,
                "resolve nx.example: failed to lookup address information"
            ),
            "dns"
        );
        assert_eq!(
            connect_failure(403, "broker: port 25 not allowed"),
            "denied"
        );
        assert_eq!(
            connect_failure(504, "timeout connecting to 192.0.2.1:443"),
            "timeout"
        );
        assert_eq!(connect_failure(504, "broker: no reply"), "internal");
        assert_eq!(
            connect_failure(
                502,
                "cannot reach 192.0.2.1:443: Connection refused (os error 61)"
            ),
            "refused"
        );
        assert_eq!(
            connect_failure(
                502,
                "cannot reach 192.0.2.1:443: No route to host (os error 65)"
            ),
            "unreachable"
        );
        assert_eq!(
            connect_failure(
                502,
                "upstream TLS handshake: error:0A000086:SSL routines::certificate verify failed"
            ),
            "tls_verify"
        );
        assert_eq!(
            connect_failure(502, "upstream TLS handshake: unexpected EOF"),
            "tls"
        );
    }

    /// A permit per socket, never waited for, returned when the socket goes.
    #[test]
    fn udp_budget_counts_open_sockets() {
        // (not through Client::start: its reader exits the process when the peer closes)
        let b = UdpBudget::new(1);
        let p = b.permit().unwrap();
        assert_eq!(b.sem.available_permits(), 0);
        assert_eq!(
            b.permit().unwrap_err().0,
            UDP_BUDGET_FULL,
            "full budget refuses at once"
        );
        drop(p);
        assert_eq!(b.sem.available_permits(), 1);
        assert_eq!(
            UdpBudget::new(0).permit().unwrap_err().0,
            503,
            "no budget, no socket"
        );
        assert_eq!(
            UdpBudget::new(u64::MAX).limit,
            Semaphore::MAX_PERMITS,
            "clamped down"
        );
    }

    #[test]
    fn udp_sockets_get_the_budgeted_rcvbuf() {
        let fd = sized(UdpSocket::bind("127.0.0.1:0").unwrap().into(), Some(12_345)).unwrap();
        assert_eq!(crate::mbuf::get_rcvbuf(&fd).unwrap(), 12_345);
        assert_eq!(
            sized(UdpSocket::bind("127.0.0.1:0").unwrap().into(), None)
                .unwrap_err()
                .0,
            503
        );
    }

    /// FreeBSD SOCK_SEQPACKET delimits records only at MSG_EOR (send(2));
    /// without it, queued requests arrive as one. Three sent before any is
    /// read must come back as three, each with its own fd.
    #[test]
    fn queued_messages_stay_separate() {
        let (a, b) = socketpair().unwrap();
        let f = [
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        ];
        send_msg(a.as_raw_fd(), &encode(1, 0, "one"), Some(f[0].as_raw_fd())).unwrap();
        send_msg(a.as_raw_fd(), &encode(2, 403, "two"), None).unwrap();
        send_msg(
            a.as_raw_fd(),
            &encode(3, 0, "three"),
            Some(f[1].as_raw_fd()),
        )
        .unwrap();
        let mut buf = [0u8; MAX_MSG];
        let mut got = vec![];
        for _ in 0..3 {
            let (n, fd) = recv_msg(b.as_raw_fd(), &mut buf).unwrap();
            let fd = fd.map(|fd| UdpSocket::from(fd).local_addr().unwrap());
            got.push((decode(&buf[..n]).unwrap(), fd));
        }
        assert_eq!(
            got,
            vec![
                ((1, 0, "one".into()), Some(f[0].local_addr().unwrap())),
                ((2, 403, "two".into()), None),
                ((3, 0, "three".into()), Some(f[1].local_addr().unwrap())),
            ]
        );
    }

    #[test]
    fn udp_floor() {
        assert_eq!(dial_udp("example.com", 80).unwrap_err().0, 403);
        assert_eq!(dial_udp("127.0.0.1", 443).unwrap_err().0, 403);
        let local: SocketAddrV4 = "127.0.0.1:0".parse().unwrap();
        assert_eq!(udp_reply(None, "127.0.0.1:5000").unwrap_err().0, 403);
        assert_eq!(
            udp_reply(Some(local), "8.8.8.8:5000").unwrap_err().0,
            403,
            "never towards a public address"
        );
        assert_eq!(udp_reply(Some(local), "127.0.0.1:0").unwrap_err().0, 403);
        assert_eq!(udp_reply(Some(local), "nonsense").unwrap_err().0, 400);
    }

    /// The listener and a flow's reply socket share the address; the flow's
    /// datagrams go to its connected socket, others still to the listener,
    /// and replies come from the shared address.
    #[test]
    fn reply_socket_shares_the_listener_address() {
        let l = UdpSocket::from(udp_shared("127.0.0.1:0".parse().unwrap()).unwrap());
        let SocketAddr::V4(local) = l.local_addr().unwrap() else {
            panic!()
        };
        let (c1, c2) = (
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            UdpSocket::bind("127.0.0.1:0").unwrap(),
        );
        let SocketAddr::V4(c1a) = c1.local_addr().unwrap() else {
            panic!()
        };
        let r = UdpSocket::from(udp_reply(Some(local), &c1a.to_string()).unwrap());
        for s in [&l, &r, &c1] {
            s.set_read_timeout(Some(Duration::from_millis(500)))
                .unwrap();
        }
        let mut b = [0u8; 8];
        c1.send_to(b"a", local).unwrap();
        assert_eq!(
            r.recv(&mut b).unwrap(),
            1,
            "flow datagram on the reply socket"
        );
        c2.send_to(b"bb", local).unwrap();
        assert_eq!(
            l.recv_from(&mut b).unwrap(),
            (2, c2.local_addr().unwrap()),
            "other clients on the listener"
        );
        r.send(b"ccc").unwrap();
        assert_eq!(
            c1.recv_from(&mut b).unwrap(),
            (3, SocketAddr::V4(local)),
            "reply from the shared address"
        );
    }

    #[test]
    fn routes() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let mut rt = Routes::new();
        rt.insert(
            "svc".into(),
            Route {
                host: "localhost".into(),
                port,
            },
        );
        // a route may reach a private address: that is what it is for
        let s = dial_route(&rt, "svc").unwrap();
        assert_eq!(s.peer_addr().unwrap().port(), port);
        assert_eq!(dial_route(&rt, "other").unwrap_err().0, 403);
        // but the same address as a client dial is still refused
        assert_eq!(
            dial(&PolicyApps::new("/nonexistent"), "- localhost", port)
                .unwrap_err()
                .0,
            403
        );
    }

    #[test]
    fn private_apps_from_the_policy_file() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _ = l; // nothing listens on 127.0.0.2:80; the point is what may be *tried*
        let dir = std::env::temp_dir().join(format!("ptproxy-broker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("policy.json");
        std::fs::write(
            &path,
            r#"{"default":"allow","orgs":[
              {"id":"oaa","name":"A","fib":0,"private_apps":[{"name":"wiki","hosts":["wiki.corp"],"addrs":["127.0.0.2/32"],"ports":[80],"connector":"dc1","mode":"inspect"}]},
              {"id":"obb","name":"B","fib":0,"private_apps":[]}]}"#,
        )
        .unwrap();
        let apps = PolicyApps::new(&path);
        assert_eq!(
            apps.target("oaa", "wiki.corp", 80),
            Some(("127.0.0.2".parse().unwrap(), 0))
        );
        assert_eq!(
            apps.target("obb", "wiki.corp", 80),
            None,
            "another org's app"
        );
        // a private address that is the org's app is tried (connection refused = 502), others refused by the floor (403)
        assert_eq!(dial(&apps, "oaa wiki.corp", 80).unwrap_err().0, 502);
        assert_eq!(dial(&apps, "oaa 127.0.0.3", 80).unwrap_err().0, 403);
        assert_eq!(
            dial(&apps, "obb 127.0.0.2", 80).unwrap_err().0,
            403,
            "not obb's app"
        );
        assert_eq!(
            dial(&apps, "- 127.0.0.2", 80).unwrap_err().0,
            403,
            "no org: no apps"
        );
        assert_eq!(
            dial(&apps, "127.0.0.2", 80).unwrap_err().0,
            400,
            "the org field is required"
        );
        // the policy changes: the app is gone, so is the exception
        std::thread::sleep(std::time::Duration::from_millis(1100)); // mtime granularity
        std::fs::write(
            &path,
            r#"{"default":"allow","orgs":[{"id":"oaa","name":"A"}]}"#,
        )
        .unwrap();
        assert_eq!(
            dial(&apps, "oaa wiki.corp", 80).unwrap_err().0,
            502,
            "unresolvable name now, not the app"
        );
        assert_eq!(apps.target("oaa", "wiki.corp", 80), None);
        // unreadable (gone, a directory it cannot search, garbage): the apps read last stay
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(&path, r#"{"default":"allow","orgs":[{"id":"oaa","name":"A","fib":0,"private_apps":[{"name":"wiki","hosts":["wiki.corp"],"addrs":["127.0.0.2/32"],"ports":[80],"connector":"dc1","mode":"inspect"}]}]}"#).unwrap();
        assert!(apps.target("oaa", "wiki.corp", 80).is_some());
        std::fs::remove_file(&path).unwrap();
        assert!(
            apps.target("oaa", "wiki.corp", 80).is_some(),
            "kept while the file is gone"
        );
        assert!(
            apps.cache
                .lock()
                .unwrap()
                .error
                .as_deref()
                .unwrap_or("")
                .contains("policy.json"),
            "the failure is noted"
        );
        std::fs::write(&path, "{garbage").unwrap();
        assert!(
            apps.target("oaa", "wiki.corp", 80).is_some(),
            "kept while the file is garbage"
        );
        std::fs::write(
            &path,
            r#"{"default":"allow","orgs":[{"id":"oaa","name":"A"}]}"#,
        )
        .unwrap();
        assert_eq!(
            apps.target("oaa", "wiki.corp", 80),
            None,
            "read again once readable"
        );
        assert!(apps.cache.lock().unwrap().error.is_none());
        let fresh = PolicyApps::new(dir.join("missing.json"));
        assert_eq!(
            fresh.target("oaa", "wiki.corp", 80),
            None,
            "never read: no apps"
        );
        assert!(
            fresh.cache.lock().unwrap().error.is_some(),
            "and it says so"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
