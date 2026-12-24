//! WireGuard, independent of where it runs.
//!
//! One typed model ([`Config`] to apply, [`Status`] to read) and one trait
//! ([`Backend`]) with two kinds of implementation:
//!
//! - kernel: the OS's wg (FreeBSD wg(4) via wg(8) here; Linux netlink and
//!   Windows wireguard-nt later),
//! - userspace: anything speaking the cross-platform userspace API ("UAPI",
//!   the text protocol on `/var/run/wireguard/<if>.sock`) — GotaTun,
//!   wireguard-go, boringtun.
//!
//! Callers build a `Config` and call `set`; they never know which one is
//! underneath. Addresses and routes are not WireGuard's business: see
//! [`crate::net`].

#[cfg(feature = "gotatun")]
pub mod gotatun;
pub mod tool;
pub mod uapi;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::{Error, Kind, Result};

/// A 32-byte WireGuard key (public or private).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Key(pub [u8; 32]);

impl Key {
    pub fn from_base64(s: &str) -> Result<Key> {
        let v = B64
            .decode(s.trim())
            .map_err(|_| Error::new(Kind::Invalid, "key: not base64"))?;
        Ok(Key(v.try_into().map_err(|_| {
            Error::new(Kind::Invalid, "key: not 32 bytes")
        })?))
    }
    pub fn from_hex(s: &str) -> Result<Key> {
        let s = s.trim();
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::new(Kind::Invalid, "key: not 64 hex digits"));
        }
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|_| Error::new(Kind::Invalid, "key: bad hex"))?;
        }
        Ok(Key(k))
    }
    pub fn to_base64(&self) -> String {
        B64.encode(self.0)
    }
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
    /// The public key of this private key.
    pub fn public(&self) -> Key {
        Key(*x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(self.0)).as_bytes())
    }
}

impl fmt::Debug for Key {
    // never print key material in logs or panics
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({}…)", &self.to_base64()[..8])
    }
}

/// An IP network in CIDR form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl FromStr for Cidr {
    type Err = Error;
    fn from_str(s: &str) -> Result<Cidr> {
        let bad = || Error::new(Kind::Invalid, format!("bad CIDR {s:?}"));
        let (a, p) = s.trim().split_once('/').ok_or_else(bad)?;
        let addr: IpAddr = a.parse().map_err(|_| bad())?;
        let prefix: u8 = p.parse().map_err(|_| bad())?;
        if prefix > if addr.is_ipv4() { 32 } else { 128 } {
            return Err(bad());
        }
        Ok(Cidr { addr, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Peer {
    pub public_key: Key,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<Cidr>,
    pub persistent_keepalive: Option<u16>,
}

/// Desired state of one interface. `set` makes the interface match it
/// exactly: peers not listed are removed.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub private_key: Key,
    pub listen_port: Option<u16>,
    pub peers: Vec<Peer>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PeerStatus {
    pub public_key: Option<Key>,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<Cidr>,
    /// Seconds since the epoch; None = never.
    pub last_handshake: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Status {
    pub public_key: Option<Key>,
    pub listen_port: Option<u16>,
    pub peers: Vec<PeerStatus>,
}

impl Status {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "public_key": self.public_key.map(|k| k.to_base64()),
            "listen_port": self.listen_port,
            "peers": self.peers.iter().map(|p| serde_json::json!({
                "public_key": p.public_key.map(|k| k.to_base64()),
                "endpoint": p.endpoint.map(|e| e.to_string()),
                "allowed_ips": p.allowed_ips.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
                "last_handshake": p.last_handshake,
                "rx_bytes": p.rx_bytes,
                "tx_bytes": p.tx_bytes,
            })).collect::<Vec<_>>(),
        })
    }
}

/// One way of running WireGuard. Same calls for kernel and userspace.
pub trait Backend: Send + Sync {
    fn kind(&self) -> &'static str;
    /// Path probes through this backend's own socket (userspace backends);
    /// None = use the OS's raw socket + capture (kernel WireGuard).
    fn probe_io(&self) -> Option<std::sync::Arc<dyn crate::probe::ProbeIo>> {
        None
    }
    /// Make sure the interface exists (create it if needed).
    fn ensure(&self, ifname: &str) -> Result<()>;
    /// Apply `cfg` exactly (replaces peers).
    fn set(&self, ifname: &str, cfg: &Config) -> Result<()>;
    /// Current state; Ok(None) if the interface does not exist.
    fn get(&self, ifname: &str) -> Result<Option<Status>>;
    fn destroy(&self, ifname: &str) -> Result<()>;
}

/// A backend by name: "kernel" (this OS's in-tree wg) or "gotatun" (userspace,
/// built with feature `gotatun`).
pub fn backend(name: &str) -> Result<Box<dyn Backend>> {
    match name {
        "kernel" => kernel_backend()
            .ok_or_else(|| Error::new(Kind::Invalid, "no kernel WireGuard on this OS")),
        #[cfg(feature = "gotatun")]
        "gotatun" => Ok(Box::new(gotatun::GotaTun::new()?)),
        _ => Err(Error::new(
            Kind::Invalid,
            format!("WireGuard backend {name:?} not available in this build"),
        )),
    }
}

/// The kernel backend where this OS has one in-tree; None = needs userspace.
pub fn kernel_backend() -> Option<Box<dyn Backend>> {
    if cfg!(target_os = "freebsd") {
        Some(Box::new(tool::WgTool {
            os: tool::Os::FreeBsd,
        }))
    } else if cfg!(target_os = "linux") {
        Some(Box::new(tool::WgTool {
            os: tool::Os::Linux,
        }))
    } else {
        None
    }
}

pub fn valid_ifname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 15 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_hex_keys() {
        let unicode = format!("aé{}", "0".repeat(61));
        assert_eq!(unicode.len(), 64);
        assert!(Key::from_hex(&unicode).is_err());
        assert!(Key::from_hex(&format!("+1{}", "0".repeat(62))).is_err());
    }

    #[test]
    fn keys_and_cidrs() {
        let k = Key::from_base64("fFeGxsIvOWAj/FdemF/b46R3ioixwFwzv4bkgroKqnA=").unwrap();
        assert_eq!(Key::from_hex(&k.to_hex()).unwrap(), k);
        assert!(
            !format!("{k:?}").contains(&k.to_base64()),
            "Debug must not print the whole key"
        );
        assert!(Key::from_base64("short").is_err());
        assert_eq!(
            "10.2.0.3/32".parse::<Cidr>().unwrap().to_string(),
            "10.2.0.3/32"
        );
        assert_eq!("::/0".parse::<Cidr>().unwrap().prefix, 0);
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("10.0.0.0".parse::<Cidr>().is_err());
    }
}
