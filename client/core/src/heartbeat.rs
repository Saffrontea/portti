//! Round-trip heartbeats for direct peers: ICMP echo to the peer's tunnel
//! address, through the tunnel (so over the path in use: direct or relay).
//! Only an answer proves the path works both ways; a peer's keepalives only
//! prove that its packets reach us.
//!
//! One raw ICMP socket (netd is root / Administrator); a reader thread
//! records, per source address, when the last echo reply with our
//! identifier arrived. Raw ICMP sockets hand up the IP header on every OS we
//! target (BSD, macOS, Linux, Windows); only the socket calls differ (`sys`).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

pub struct Heartbeat {
    fd: sys::Fd,
    id: u16,
    seq: AtomicU16,
    replies: Mutex<HashMap<Ipv4Addr, u64>>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn checksum(b: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for c in b.chunks(2) {
        s += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// An echo request (type 8) with our identifier.
pub fn echo_request(id: u16, seq: u16) -> Vec<u8> {
    let mut p = vec![8, 0, 0, 0];
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(b"portti-heartbeat");
    let c = checksum(&p);
    p[2..4].copy_from_slice(&c.to_be_bytes());
    p
}

/// From a received IPv4 packet: the source of an echo reply (type 0) with id.
pub fn reply_from(pkt: &[u8], id: u16) -> Option<Ipv4Addr> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let hl = usize::from(pkt[0] & 0x0f) * 4;
    let icmp = pkt.get(hl..)?;
    if icmp.len() < 8 || icmp[0] != 0 || u16::from_be_bytes([icmp[4], icmp[5]]) != id {
        return None;
    }
    Some(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]))
}

impl Heartbeat {
    /// Needs root (raw socket). The reader thread lives as long as the process.
    pub fn start() -> std::io::Result<Arc<Heartbeat>> {
        let fd = sys::icmp_socket()?;
        let hb = Arc::new(Heartbeat {
            fd,
            id: (std::process::id() & 0xffff) as u16,
            seq: AtomicU16::new(0),
            replies: Mutex::new(HashMap::new()),
        });
        let r = hb.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            loop {
                let n = sys::recv(r.fd, &mut buf);
                if n == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                }
                if let Some(src) = reply_from(&buf[..n], r.id) {
                    r.replies.lock().unwrap().insert(src, now());
                }
            }
        });
        Ok(hb)
    }

    pub fn ping(&self, dst: Ipv4Addr) {
        sys::send(
            self.fd,
            &echo_request(self.id, self.seq.fetch_add(1, Ordering::Relaxed)),
            dst,
        );
    }

    /// When the last reply from `ip` arrived (unix seconds).
    pub fn last_reply(&self, ip: Ipv4Addr) -> Option<u64> {
        self.replies.lock().unwrap().get(&ip).copied()
    }
}

#[cfg(unix)]
mod sys {
    use std::net::Ipv4Addr;

    pub type Fd = i32;

    pub fn icmp_socket() -> std::io::Result<Fd> {
        // SAFETY: plain socket(2).
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(fd)
    }

    /// Bytes received (0 on error).
    pub fn recv(fd: Fd, buf: &mut [u8]) -> usize {
        // SAFETY: buf is valid for its length.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        n.max(0) as usize
    }

    pub fn send(fd: Fd, p: &[u8], dst: Ipv4Addr) {
        // SAFETY: zeroed sockaddr_in is valid; fields set below.
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        #[cfg(any(target_os = "freebsd", target_os = "macos"))]
        {
            sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from(dst).to_be(),
        };
        // SAFETY: valid buffer and sockaddr for their sizes.
        unsafe {
            libc::sendto(
                fd,
                p.as_ptr().cast(),
                p.len(),
                libc::MSG_DONTWAIT,
                (&sa as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
        }
    }
}

#[cfg(windows)]
mod sys {
    use std::net::Ipv4Addr;

    use windows_sys::Win32::Networking::WinSock as ws;

    pub type Fd = ws::SOCKET;

    pub fn icmp_socket() -> std::io::Result<Fd> {
        let _ = std::net::UdpSocket::bind("127.0.0.1:0"); // Winsock initialised
                                                          // SAFETY: plain socket().
        let s = unsafe { ws::socket(ws::AF_INET as i32, ws::SOCK_RAW, ws::IPPROTO_ICMP) };
        if s == ws::INVALID_SOCKET {
            // SAFETY: no arguments.
            return Err(std::io::Error::from_raw_os_error(unsafe {
                ws::WSAGetLastError()
            }));
        }
        Ok(s)
    }

    pub fn recv(fd: Fd, buf: &mut [u8]) -> usize {
        // SAFETY: buf is valid for its length.
        let n = unsafe { ws::recv(fd, buf.as_mut_ptr(), buf.len() as i32, 0) };
        n.max(0) as usize
    }

    pub fn send(fd: Fd, p: &[u8], dst: Ipv4Addr) {
        let sa = ws::SOCKADDR_IN {
            sin_family: ws::AF_INET,
            sin_port: 0,
            sin_addr: ws::IN_ADDR {
                S_un: ws::IN_ADDR_0 {
                    S_addr: u32::from(dst).to_be(),
                },
            },
            sin_zero: [0; 8],
        };
        // SAFETY: valid buffer and sockaddr for their sizes.
        unsafe {
            ws::sendto(
                fd,
                p.as_ptr(),
                p.len() as i32,
                0,
                (&sa as *const ws::SOCKADDR_IN).cast(),
                std::mem::size_of::<ws::SOCKADDR_IN>() as i32,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_packets() {
        let p = echo_request(0x1234, 7);
        assert_eq!(checksum(&p), 0, "checksum covers the packet");
        // a reply as the kernel hands it to a raw socket: IPv4 header + ICMP
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 10, 2, 0, 2, 10, 2, 0, 3,
        ];
        let mut icmp = p.clone();
        icmp[0] = 0;
        ip.extend_from_slice(&icmp);
        assert_eq!(reply_from(&ip, 0x1234), Some(Ipv4Addr::new(10, 2, 0, 2)));
        assert_eq!(reply_from(&ip, 0x9999), None, "someone else's ping");
        let mut req = ip.clone();
        req[20] = 8;
        assert_eq!(reply_from(&req, 0x1234), None, "a request is not a reply");
    }
}
