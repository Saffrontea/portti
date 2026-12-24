//! FreeBSD / macOS: raw UDP out, BPF in (one capture per interface, with a
//! kernel filter so only our probes are copied up).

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
    Ok(Arc::new(Bsd {
        raw: RawUdp::open()?,
        caps: Mutex::new(HashMap::new()),
    }))
}

struct Bsd {
    raw: RawUdp,
    /// interface -> (port it filters for, where probes go)
    caps: Captures<String>,
}

impl ProbeIo for Bsd {
    fn kind(&self) -> &'static str {
        "raw+bpf"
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
                *s.lock().unwrap() = sink; // the newest prober gets them
                return Ok(());
            }
        }
        let fd = open(&ifname, &super::filter(wg_port))?;
        let slot = Arc::new(Mutex::new(sink));
        caps.insert(ifname, (wg_port, slot.clone()));
        std::thread::spawn(move || {
            read_loop(fd, |frame| {
                if let Some((src, dport, payload)) = super::parse_frame(frame) {
                    if dport == wg_port {
                        let s = slot.lock().unwrap().clone();
                        s(src, payload);
                    }
                }
            })
        });
        Ok(())
    }
}

/// /dev/bpf is cloning on FreeBSD; macOS has numbered devices.
fn open_dev() -> io::Result<i32> {
    let names =
        std::iter::once("/dev/bpf".to_string()).chain((0..64).map(|i| format!("/dev/bpf{i}")));
    let mut last = io::Error::other("no bpf device");
    for n in names {
        let c = std::ffi::CString::new(n).unwrap();
        // SAFETY: plain open(2).
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY) };
        if fd >= 0 {
            return Ok(fd);
        }
        last = io::Error::last_os_error();
        if last.raw_os_error() == Some(libc::ENOENT) && cfg!(target_os = "freebsd") {
            break;
        }
    }
    Err(last)
}

pub fn open(ifname: &str, prog: &[(u16, u8, u8, u32)]) -> io::Result<i32> {
    let fd = open_dev()?;
    // SAFETY: ioctl(2)s on our own descriptor with properly sized arguments.
    unsafe {
        let fail = |fd| {
            let e = io::Error::last_os_error();
            libc::close(fd);
            Err(e)
        };
        let mut ifr: libc::ifreq = std::mem::zeroed();
        for (i, b) in ifname.bytes().take(libc::IFNAMSIZ - 1).enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }
        if libc::ioctl(fd, libc::BIOCSETIF, &ifr) < 0 {
            return fail(fd);
        }
        let one: libc::c_uint = 1;
        if libc::ioctl(fd, libc::BIOCIMMEDIATE, &one) < 0 {
            return fail(fd);
        }
        let mut dlt: libc::c_uint = 0;
        if libc::ioctl(fd, libc::BIOCGDLT, &mut dlt) < 0 || dlt != 1 {
            libc::close(fd);
            return Err(io::Error::other(format!(
                "{ifname}: not Ethernet (dlt {dlt})"
            )));
        }
        let mut insns: Vec<libc::bpf_insn> = prog
            .iter()
            .map(|&(code, jt, jf, k)| libc::bpf_insn { code, jt, jf, k })
            .collect();
        let p = libc::bpf_program {
            bf_len: insns.len() as libc::c_uint,
            bf_insns: insns.as_mut_ptr(),
        };
        if libc::ioctl(fd, libc::BIOCSETF, &p) < 0 {
            return fail(fd);
        }
    }
    Ok(fd)
}

pub fn read_loop(fd: i32, mut f: impl FnMut(&[u8])) {
    let mut blen: libc::c_uint = 0;
    // SAFETY: ioctl with a properly sized out argument.
    unsafe { libc::ioctl(fd, libc::BIOCGBLEN, &mut blen) };
    let mut buf = vec![0u8; (blen as usize).max(4096)];
    loop {
        // SAFETY: buf is valid for its length.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            std::thread::sleep(std::time::Duration::from_millis(200));
            continue;
        }
        let n = n as usize;
        let mut off = 0;
        while off + std::mem::size_of::<libc::bpf_hdr>() <= n {
            // SAFETY: in bounds (checked above); the header may be unaligned.
            let h: libc::bpf_hdr =
                unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off).cast()) };
            let start = off + h.bh_hdrlen as usize;
            let end = start + h.bh_caplen as usize;
            if end > n {
                break;
            }
            f(&buf[start..end]);
            // BPF_WORDALIGN: long on FreeBSD, int32 on macOS
            let al = if cfg!(target_os = "macos") {
                4
            } else {
                std::mem::size_of::<libc::c_long>()
            };
            off += (h.bh_hdrlen as usize + h.bh_caplen as usize + al - 1) & !(al - 1);
        }
    }
}
