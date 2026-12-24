//! Userspace WireGuard with GotaTun (Mullvad's Rust implementation, a fork of
//! BoringTun), embedded in this process.
//!
//! GotaTun runs on its own tokio runtime; it creates the tun interface and
//! serves the standard UAPI socket (`/var/run/wireguard/<if>.sock`). From then
//! on it is configured exactly like any userspace WireGuard: through
//! [`super::uapi::Uapi`]. So a caller of [`super::Backend`] cannot tell it from
//! the kernel's wg — only `kind()` says.

use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use gotatun::device::uapi::UapiServer;
use gotatun::device::{Device, DeviceBuilder};
use gotatun::packet::{Packet, PacketBufPool};
use gotatun::tun::tun_async_device::TunDevice;
use gotatun::udp::socket::{UdpSocket, UdpSocketFactory};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};

use crate::probe::{ProbeIo, Sink};

use super::uapi::Uapi;
use super::{Backend, Config, Status};
use crate::{Error, Kind, Result};

/// GotaTun's UAPI socket directory (fixed by the library).
pub const SOCK_DIR: &str = "/var/run/wireguard";

type Transports = (TapFactory, TunDevice, TunDevice);

pub struct GotaTun {
    rt: tokio::runtime::Runtime,
    devices: Mutex<HashMap<String, Device<Transports>>>,
    uapi: Uapi,
    tap: Arc<ProbeTap>,
}

// ---- path probes on WireGuard's own socket ----
//
// Here the probes need no raw socket and no capture: GotaTun's UDP layer is
// pluggable, so the socket is wrapped. Received datagrams that are probes
// ('Z', see crate::probe) are taken out before WireGuard sees them; probes
// are sent from the very same socket. Identical on every OS GotaTun runs on.

/// Shared between the wrapped socket and the prober.
pub struct ProbeTap {
    socket: Mutex<Option<UdpSocket>>,
    sink: Mutex<Option<Sink>>,
    rt: tokio::runtime::Handle,
}

fn v4(a: SocketAddr) -> Option<SocketAddrV4> {
    match a {
        SocketAddr::V4(a) => Some(a),
        SocketAddr::V6(a) => a
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddrV4::new(ip, a.port())),
    }
}

impl ProbeTap {
    /// A probe for us: hand it over (true), or leave it to WireGuard.
    fn take(&self, p: &[u8], from: SocketAddr) -> bool {
        if p.len() != crate::probe::LEN || p[0] != b'Z' {
            return false;
        }
        if let (Some(f), Some(src)) = (self.sink.lock().unwrap().clone(), v4(from)) {
            f(src, p);
        }
        true
    }
}

impl ProbeIo for ProbeTap {
    fn kind(&self) -> &'static str {
        "gotatun-socket"
    }

    fn send(&self, _wg_port: u16, to: SocketAddrV4, payload: &[u8]) {
        let Some(s) = self.socket.lock().unwrap().clone() else {
            return;
        };
        let pkt = Packet::copy_from(payload);
        self.rt.spawn(async move {
            let _ = s.send_to(pkt, SocketAddr::V4(to)).await;
        });
    }

    fn listen(&self, _peer: SocketAddrV4, _wg_port: u16, sink: Sink) -> std::io::Result<()> {
        *self.sink.lock().unwrap() = Some(sink);
        Ok(())
    }
}

pub struct TapFactory {
    inner: UdpSocketFactory,
    tap: Arc<ProbeTap>,
}

impl UdpTransportFactory for TapFactory {
    type Send = UdpSocket;
    type Recv = TapRecv;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> std::io::Result<(UdpSocket, TapRecv)> {
        let (s, r) = self.inner.bind(params).await?;
        *self.tap.socket.lock().unwrap() = Some(s.clone());
        Ok((
            s,
            TapRecv {
                inner: r,
                tap: self.tap.clone(),
            },
        ))
    }
}

pub struct TapRecv {
    inner: UdpSocket,
    tap: Arc<ProbeTap>,
}

impl UdpRecv for TapRecv {
    type RecvManyBuf = <UdpSocket as UdpRecv>::RecvManyBuf;

    async fn recv_from(
        &mut self,
        pool: &mut PacketBufPool,
    ) -> std::io::Result<(Packet, SocketAddr)> {
        loop {
            let (p, from) = self.inner.recv_from(pool).await?;
            if !self.tap.take(&p, from) {
                return Ok((p, from));
            }
        }
    }

    async fn recv_many_from(
        &mut self,
        buf: &mut Self::RecvManyBuf,
        pool: &mut PacketBufPool,
        packets: &mut Vec<(Packet, SocketAddr)>,
    ) -> std::io::Result<()> {
        let before = packets.len();
        self.inner.recv_many_from(buf, pool, packets).await?;
        let tap = &self.tap;
        let mut i = before;
        while i < packets.len() {
            if tap.take(&packets[i].0, packets[i].1) {
                packets.remove(i);
            } else {
                i += 1;
            }
        }
        Ok(())
    }

    fn enable_udp_gro(&self) -> std::io::Result<()> {
        self.inner.enable_udp_gro()
    }
}

fn err(what: &str, e: impl std::fmt::Display) -> Error {
    Error::new(Kind::Io, format!("gotatun {what}: {e}"))
}

impl GotaTun {
    pub fn new() -> Result<GotaTun> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("gotatun")
            .enable_all()
            .build()
            .map_err(|e| err("runtime", e))?;
        let tap = Arc::new(ProbeTap {
            socket: Mutex::new(None),
            sink: Mutex::new(None),
            rt: rt.handle().clone(),
        });
        Ok(GotaTun {
            rt,
            devices: Mutex::new(HashMap::new()),
            uapi: Uapi::new(SOCK_DIR),
            tap,
        })
    }
}

impl Backend for GotaTun {
    fn kind(&self) -> &'static str {
        "userspace-gotatun"
    }

    fn probe_io(&self) -> Option<Arc<dyn ProbeIo>> {
        Some(self.tap.clone())
    }

    fn ensure(&self, ifname: &str) -> Result<()> {
        if !super::valid_ifname(ifname) {
            return Err(Error::new(Kind::Invalid, "bad interface name"));
        }
        let mut devs = self.devices.lock().unwrap();
        if devs.contains_key(ifname) {
            return Ok(());
        }
        let name = ifname.to_string();
        let udp = TapFactory {
            inner: UdpSocketFactory::default(),
            tap: self.tap.clone(),
        };
        let dev = self.rt.block_on(async move {
            // only root may talk to the socket (netd is root; nobody else needs it)
            let uapi = UapiServer::default_unix_socket(&name, None, None)
                .map_err(|e| err("uapi socket", e))?;
            DeviceBuilder::new()
                .with_udp(udp)
                .create_tun(&name)
                .map_err(|e| err("tun", e))?
                .with_uapi(uapi)
                .build()
                .await
                .map_err(|e| err("device", e))
        })?;
        devs.insert(ifname.to_string(), dev);
        Ok(())
    }

    fn set(&self, ifname: &str, cfg: &Config) -> Result<()> {
        self.uapi.set(ifname, cfg)
    }

    fn get(&self, ifname: &str) -> Result<Option<Status>> {
        if !self.devices.lock().unwrap().contains_key(ifname) {
            return Ok(None);
        }
        self.uapi.get(ifname)
    }

    fn destroy(&self, ifname: &str) -> Result<()> {
        let dev = self.devices.lock().unwrap().remove(ifname);
        if let Some(d) = dev {
            self.rt.block_on(d.stop());
        }
        self.uapi.destroy(ifname)
    }
}
