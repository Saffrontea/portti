//! Linux: raw UDP out, AF_PACKET in (datagram sockets: the capture starts at
//! the IP header; a classic BPF filter attached with SO_ATTACH_FILTER keeps
//! everything but our probes in the kernel).
//!
//! If WireGuard runs with a fwmark and policy routing (wg-quick), the probes
//! must carry the same mark to take the underlay: `PORTTI_PROBE_FWMARK`.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use super::rawsend::RawUdp;
use super::{Captures, ProbeIo, Sink};

pub fn ifname_of(ip: Ipv4Addr) -> Option<String> {
    super::rawsend::ifname_of(ip)
}

pub fn io() -> io::Result<Arc<dyn ProbeIo>> {
    let raw = RawUdp::open()?;
    if let Some(mark) = std::env::var("PORTTI_PROBE_FWMARK")
        .ok()
        .and_then(|m| m.parse::<u32>().ok())
    {
        raw.set_mark(mark)?;
    }
    Ok(Arc::new(Linux {
        raw,
        caps: Mutex::new(HashMap::new()),
    }))
}

impl RawUdp {
    fn set_mark(&self, mark: u32) -> io::Result<()> {
        // SAFETY: setsockopt with a u32 argument.
        let r = unsafe {
            libc::setsockopt(
                self.fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast(),
                4,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

struct Linux {
    raw: RawUdp,
    caps: Captures<String>,
}

impl ProbeIo for Linux {
    fn kind(&self) -> &'static str {
        "raw+af_packet"
    }

    fn send(&self, wg_port: u16, to: SocketAddrV4, payload: &[u8]) {
        self.raw.send(wg_port, to, payload);
    }

    fn listen(&self, peer: SocketAddrV4, wg_port: u16, sink: Sink) -> io::Result<()> {
        let (_, ifname) = super::local_toward(peer)?;
        let ifname =
            ifname.ok_or_else(|| io::Error::other(format!("no interface towards {peer}")))?;
        let mut caps = self.caps.lock().unwrap();
        if let Some((port, s)) = caps.get(&ifname) {
            if *port == wg_port {
                *s.lock().unwrap() = sink;
                return Ok(());
            }
        }
        let fd = open(&ifname, &super::filter_ip(wg_port))?;
        let slot = Arc::new(Mutex::new(sink));
        caps.insert(ifname, (wg_port, slot.clone()));
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 2048];
            loop {
                // SAFETY: zeroed sockaddr_ll is valid; recvfrom fills it.
                let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                let mut len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                // SAFETY: buffers valid for their sizes.
                let n = unsafe {
                    libc::recvfrom(
                        fd,
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        0,
                        (&mut sll as *mut libc::sockaddr_ll).cast(),
                        &mut len,
                    )
                };
                if n <= 0 {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                }
                if sll.sll_pkttype == libc::PACKET_OUTGOING {
                    continue; // our own probes on the way out
                }
                if let Some((src, dport, payload)) = super::parse_ip(&buf[..n as usize]) {
                    if dport == wg_port {
                        let s = slot.lock().unwrap().clone();
                        s(src, payload);
                    }
                }
            }
        });
        Ok(())
    }
}

fn open(ifname: &str, prog: &[(u16, u8, u8, u32)]) -> io::Result<i32> {
    let proto = (libc::ETH_P_IP as u16).to_be();
    let name =
        std::ffi::CString::new(ifname).map_err(|_| io::Error::other("bad interface name"))?;
    // SAFETY: socket/setsockopt/bind on our own descriptor with properly
    // sized arguments.
    unsafe {
        let ifindex = libc::if_nametoindex(name.as_ptr());
        if ifindex == 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, i32::from(proto));
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fail = |fd| {
            let e = io::Error::last_os_error();
            libc::close(fd);
            Err(e)
        };
        let mut insns: Vec<libc::sock_filter> = prog
            .iter()
            .map(|&(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k })
            .collect();
        let p = libc::sock_fprog {
            len: insns.len() as u16,
            filter: insns.as_mut_ptr(),
        };
        if libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&p as *const libc::sock_fprog).cast(),
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        ) < 0
        {
            return fail(fd);
        }
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = proto;
        sll.sll_ifindex = ifindex as i32;
        if libc::bind(
            fd,
            (&sll as *const libc::sockaddr_ll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        ) < 0
        {
            return fail(fd);
        }
        Ok(fd)
    }
}
