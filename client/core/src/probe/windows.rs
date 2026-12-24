//! Windows (wireguard-nt): raw UDP out; in, a raw IP socket with SIO_RCVALL
//! on the interface's address (Windows has no BPF: every packet of that
//! interface comes up and is filtered here — the cost of using only what the
//! OS ships; Npcap/WinDivert would filter in the kernel). Needs Administrator,
//! as netd does anyway.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Networking::WinSock as ws;

use super::{Captures, ProbeIo, Sink};

pub fn ifname_of(_: Ipv4Addr) -> Option<String> {
    None // captures are per address on Windows
}

fn sockaddr(ip: Ipv4Addr, port: u16) -> ws::SOCKADDR_IN {
    ws::SOCKADDR_IN {
        sin_family: ws::AF_INET,
        sin_port: port.to_be(),
        sin_addr: ws::IN_ADDR {
            S_un: ws::IN_ADDR_0 {
                S_addr: u32::from(ip).to_be(),
            },
        },
        sin_zero: [0; 8],
    }
}

fn last_err() -> io::Error {
    // SAFETY: no arguments.
    io::Error::from_raw_os_error(unsafe { ws::WSAGetLastError() })
}

pub fn io() -> io::Result<Arc<dyn ProbeIo>> {
    // std::net initialises Winsock; make sure it happened
    let _ = std::net::UdpSocket::bind("127.0.0.1:0");
    // SAFETY: plain socket().
    let raw = unsafe { ws::socket(ws::AF_INET as i32, ws::SOCK_RAW, ws::IPPROTO_UDP) };
    if raw == ws::INVALID_SOCKET {
        return Err(last_err());
    }
    Ok(Arc::new(Win {
        raw,
        caps: Mutex::new(HashMap::new()),
    }))
}

struct Win {
    raw: ws::SOCKET,
    caps: Captures<Ipv4Addr>,
}

impl ProbeIo for Win {
    fn kind(&self) -> &'static str {
        "raw+rcvall"
    }

    fn send(&self, wg_port: u16, to: SocketAddrV4, payload: &[u8]) {
        let d = super::udp_datagram(wg_port, to.port(), payload);
        let sa = sockaddr(*to.ip(), 0);
        // SAFETY: valid buffer and sockaddr for their sizes.
        unsafe {
            ws::sendto(
                self.raw,
                d.as_ptr(),
                d.len() as i32,
                0,
                (&sa as *const ws::SOCKADDR_IN).cast(),
                std::mem::size_of::<ws::SOCKADDR_IN>() as i32,
            );
        }
    }

    fn listen(&self, peer: SocketAddrV4, wg_port: u16, sink: Sink) -> io::Result<()> {
        let (local, _) = super::local_toward(peer)?;
        let mut caps = self.caps.lock().unwrap();
        if let Some((port, s)) = caps.get(&local) {
            if *port == wg_port {
                *s.lock().unwrap() = sink;
                return Ok(());
            }
        }
        // SAFETY: socket/bind/WSAIoctl on our own socket with properly sized
        // arguments.
        let s = unsafe {
            let s = ws::socket(ws::AF_INET as i32, ws::SOCK_RAW, ws::IPPROTO_IP);
            if s == ws::INVALID_SOCKET {
                return Err(last_err());
            }
            let sa = sockaddr(local, 0);
            if ws::bind(
                s,
                (&sa as *const ws::SOCKADDR_IN).cast(),
                std::mem::size_of::<ws::SOCKADDR_IN>() as i32,
            ) != 0
            {
                let e = last_err();
                ws::closesocket(s);
                return Err(e);
            }
            let on: u32 = ws::RCVALL_ON as u32;
            let mut ret = 0u32;
            if ws::WSAIoctl(
                s,
                ws::SIO_RCVALL,
                (&on as *const u32).cast(),
                4,
                std::ptr::null_mut(),
                0,
                &mut ret,
                std::ptr::null_mut(),
                None,
            ) != 0
            {
                let e = last_err();
                ws::closesocket(s);
                return Err(e);
            }
            s
        };
        let slot = Arc::new(Mutex::new(sink));
        caps.insert(local, (wg_port, slot.clone()));
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65535];
            loop {
                // SAFETY: buf is valid for its length.
                let n = unsafe { ws::recv(s, buf.as_mut_ptr(), buf.len() as i32, 0) };
                if n <= 0 {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                }
                if let Some((src, dport, payload)) = super::parse_ip(&buf[..n as usize]) {
                    if dport == wg_port && payload.first() == Some(&b'Z') {
                        let f = slot.lock().unwrap().clone();
                        f(src, payload);
                    }
                }
            }
        });
        Ok(())
    }
}
