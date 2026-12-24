//! Device enrollment and the tunnel.
//!
//! Enrollment: make an X25519 key pair here, send only the public key with the
//! admin's one-time code to the portal (`/v1/enroll`, relayed to ptctl), keep
//! what comes back (address, gateway key, endpoint) with the private key.
//!
//! The tunnel is behind [`Tunnel`]: kernel WireGuard where the OS has it
//! (FreeBSD here; Linux / Windows wireguard-nt later), a userspace
//! implementation (GotaTun) where it does not (macOS, iOS, Android).

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{net, wg, Error, Kind, Result};

/// Peer-to-peer configuration pulled from the control plane (Private Access
/// direct mode): extra WireGuard peers and, on a connector, who may reach what.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Direct {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub peers: Vec<DirectPeer>,
    #[serde(default)]
    pub rules: Vec<DirectRule>,
    #[serde(default)]
    pub apps: Vec<AppInfo>,
    /// Device: the resolver while the tunnel is up (private app names).
    #[serde(default)]
    pub dns: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DirectPeer {
    pub public_key: String,
    #[serde(default)]
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub keepalive: u16,
    #[serde(default)]
    pub name: String,
    /// The encrypted relay to use when peer-to-peer does not work; empty =
    /// the admin allowed no fallback (the app is then simply unreachable).
    #[serde(default)]
    pub relay: String,
    /// Connector side: the path the device last reported, and when.
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub path_at: i64,
    /// The direct apps this peer carries.
    #[serde(default)]
    pub apps: Vec<String>,
    /// The peer's tunnel address (heartbeats go there).
    #[serde(default)]
    pub tunnel_ip: String,
    /// Set by `effective` (not from the server): the direct candidate when
    /// `endpoint` was replaced by the relay.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub direct_endpoint: String,
}

/// A private app the owner may use (device side), for per-app status.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AppInfo {
    pub name: String,
    pub mode: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub proto: String,
    #[serde(default)]
    pub connector: String,
    #[serde(default)]
    pub relay: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DirectRule {
    pub src: String,
    pub dst: Vec<String>,
    pub proto: String,
    pub ports: Vec<u16>,
    pub app: String,
}

impl Direct {
    /// Everything that ends up in commands must look like addresses/keys/names.
    pub fn check(&self) -> Result<()> {
        let ok = |s: &str| {
            s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=.:_-".contains(&b))
        };
        for p in &self.peers {
            if !(p.tunnel_ip.is_empty() || p.tunnel_ip.parse::<std::net::Ipv4Addr>().is_ok())
                || !ok(&p.public_key)
                || !ok(&p.endpoint)
                || !ok(&p.relay)
                || !(p.relay.is_empty() || p.relay.parse::<std::net::SocketAddr>().is_ok())
                || p.allowed_ips
                    .iter()
                    .any(|a| !ok(a) || a.parse::<wg::Cidr>().is_err())
            {
                return Err(Error::new(Kind::Unavailable, "direct config: bad peer"));
            }
        }
        if !self.dns.is_empty() && self.dns.parse::<std::net::IpAddr>().is_err() {
            return Err(Error::new(Kind::Unavailable, "direct config: bad dns"));
        }
        for r in &self.rules {
            if !ok(&r.src)
                || !ok(&r.app)
                || !(r.proto == "tcp" || r.proto == "udp")
                || r.dst.iter().any(|d| d.parse::<wg::Cidr>().is_err())
                || r.src.parse::<std::net::IpAddr>().is_err()
            {
                return Err(Error::new(Kind::Unavailable, "direct config: bad rule"));
            }
        }
        Ok(())
    }
}

// ---- which path each direct peer takes ----
//
// Liveness: direct peers keep each other alive every few seconds (policy
// keepalive 5 s), so while a path works this side's received bytes for the
// peer grow at least that often. No growth for DEAD seconds = the path is
// dead. (netd samples every 2 s.)
//
// A device tries peer-to-peer first. If the peer has a relay (the admin
// allowed one for its apps) and the direct path is not alive within
// TRY_DIRECT seconds of taking it, it moves to the relay. It goes back to
// direct when the direct candidate changes or the relay is withdrawn (and,
// later, when a probe proves the direct path). Without a relay it stays on
// direct and the app is reported unreachable: no silent fallback anywhere.
//
// A connector detects the same way and moves to the relay on its own (both
// ends see the same silence), or when the device reports the relay. It goes
// back to direct only on a device report of "direct" newer than its own move:
// the device decides; a connector's firewall only lets back what it sent to,
// so it must follow, not lead.

/// Seconds a path gets to come alive before it is given up.
pub const TRY_DIRECT: u64 = 15;
/// No packet from the peer for this long: the path is dead.
pub const DEAD: u64 = 15;
/// A probe answer received after leaving the direct path, and at most this
/// old, proves it. Generous on purpose: decisions run on netd's tick, which
/// can be late (a userspace backend's UAPI can take seconds); if the path
/// broke again meanwhile, the heartbeat sends the peer back within DEAD.
pub const PROBE_FRESH: u64 = 20;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PathState {
    /// direct | relay
    pub path: String,
    /// When this path was taken (unix seconds).
    pub since: u64,
    /// The direct endpoint this decision was made for.
    pub candidate: String,
}

pub type Paths = BTreeMap<String, PathState>;

/// Liveness: peer public key -> when bytes from it last arrived (unix
/// seconds; None = not since this process started watching).
pub type Liveness = HashMap<String, Option<u64>>;

fn alive(ps: &PathState, last: Option<u64>, now: u64) -> bool {
    last.is_some_and(|t| t >= ps.since && now.saturating_sub(t) < DEAD)
}

/// Decide each direct peer's path from the last decision and liveness.
///
/// `probes`: when each peer last answered a same-port probe over the direct
/// path (None = this platform cannot probe: a device then retries direct
/// only when the candidate changes).
///
/// `actual`: the endpoint WireGuard uses now. WireGuard roams to where the
/// peer's packets come from: if the connector moved to the relay first, a
/// device whose decision is still "direct" is in fact on the relay — it
/// adopts that (and starts probing), except right after it chose direct
/// itself (the connector needs a moment to follow).
pub fn plan_paths(
    direct: &Direct,
    old: &Paths,
    live: &Liveness,
    probes: Option<&Liveness>,
    actual: &HashMap<String, String>,
    now: u64,
) -> Paths {
    let device = direct.role == "device";
    let mut out = Paths::new();
    for p in &direct.peers {
        let cand = p.endpoint.clone();
        let last = live.get(&p.public_key).copied().flatten();
        let take = |path: &str| PathState {
            path: path.into(),
            since: now,
            candidate: cand.clone(),
        };
        let relay_ok = !p.relay.is_empty();
        let st = match old.get(&p.public_key) {
            _ if !relay_ok => match old.get(&p.public_key) {
                Some(o) if o.path == "direct" && o.candidate == cand => o.clone(),
                _ => take("direct"),
            },
            Some(o) if o.path == "direct" => {
                let gave_up = !alive(o, last, now) && now.saturating_sub(o.since) >= TRY_DIRECT;
                let roamed = device
                    && actual.get(&p.public_key) == Some(&p.relay)
                    && now.saturating_sub(o.since) >= TRY_DIRECT;
                if (!device && p.path == "relay") || gave_up || roamed {
                    take("relay")
                } else if o.candidate != cand {
                    take("direct")
                } else {
                    o.clone()
                }
            }
            Some(o) => {
                // on the relay
                let back =
                    if !device {
                        p.path == "direct" && p.path_at > o.since as i64
                    } else if let Some(pr) = probes {
                        // proven: the direct path answered since we left it
                        !cand.is_empty()
                            && pr.get(&p.public_key).copied().flatten().is_some_and(|t| {
                                t >= o.since && now.saturating_sub(t) <= PROBE_FRESH
                            })
                    } else {
                        o.candidate != cand && !cand.is_empty()
                    };
                if back {
                    take("direct")
                } else {
                    PathState {
                        candidate: cand.clone(),
                        ..o.clone()
                    }
                }
            }
            None if cand.is_empty() || (!device && p.path == "relay") => take("relay"),
            None => take("direct"),
        };
        out.insert(p.public_key.clone(), st);
    }
    out
}

/// The configuration to apply: peers on the relay get the relay as endpoint
/// (the direct candidate is kept aside: its underlay route stays, for probes).
pub fn effective(direct: &Direct, paths: &Paths) -> Direct {
    let mut d = direct.clone();
    for p in &mut d.peers {
        p.direct_endpoint = p.endpoint.clone();
        if paths.get(&p.public_key).is_some_and(|s| s.path == "relay") && !p.relay.is_empty() {
            p.endpoint = p.relay.clone();
        }
    }
    d
}

/// What this side tells the control plane about its direct peers. `actual`:
/// the endpoint WireGuard uses now (it can roam), by peer key.
pub fn path_report(
    direct: &Direct,
    paths: &Paths,
    live: &Liveness,
    actual: &HashMap<String, String>,
    now: u64,
) -> Value {
    let mut peers = serde_json::Map::new();
    for p in &direct.peers {
        let Some(ps) = paths.get(&p.public_key) else {
            continue;
        };
        let last = live.get(&p.public_key).copied().flatten();
        let ep = actual.get(&p.public_key).cloned().unwrap_or_default();
        // a device reports its decision (the connector follows it); a
        // connector reports where it actually sends
        let path = if direct.role != "device" && !p.relay.is_empty() && ep == p.relay {
            "relay"
        } else {
            ps.path.as_str()
        };
        peers.insert(
            p.public_key.clone(),
            json!({"path": path, "up": alive(ps, last, now), "since": ps.since, "last_rx_age": last.map(|t| now.saturating_sub(t)), "endpoint": ep}),
        );
    }
    json!({ "peers": peers })
}

/// Per app, in the words a person needs: how it is reached now, or why not.
///   state: inspected | direct | relay | connecting | unreachable
///   reason (when not plainly working): tunnel_down | no_connector |
///   connector_not_seen | trying_direct | trying_relay | p2p_failed_no_relay | relay_failed
/// `actual`: the endpoint WireGuard uses now per peer — it roams to where
/// authenticated packets come from (the other side may have moved to the
/// relay first), so it, not the decision, says which path traffic takes.
pub fn app_status(
    direct: &Direct,
    paths: &Paths,
    live: &Liveness,
    actual: &HashMap<String, String>,
    tunnel_up: bool,
    now: u64,
) -> Vec<Value> {
    let mut out = vec![];
    for a in &direct.apps {
        let mut v = json!({"name": a.name, "mode": a.mode, "hosts": a.hosts, "addrs": a.addrs, "ports": a.ports, "relay_allowed": a.relay});
        let (state, reason) = if !tunnel_up {
            ("unreachable", "tunnel_down")
        } else if a.mode == "inspect" {
            ("inspected", "")
        } else {
            match direct.peers.iter().find(|p| p.apps.contains(&a.name)) {
                None => ("unreachable", "no_connector"),
                Some(p) if p.endpoint.is_empty() && p.relay.is_empty() => {
                    ("unreachable", "connector_not_seen")
                }
                Some(p) => match paths.get(&p.public_key) {
                    None => ("connecting", "trying_direct"),
                    Some(ps) => {
                        let last = live.get(&p.public_key).copied().flatten();
                        let trying = now.saturating_sub(ps.since) < TRY_DIRECT;
                        let on_relay = ps.path == "relay"
                            || (!p.relay.is_empty() && actual.get(&p.public_key) == Some(&p.relay));
                        match (
                            alive(ps, last, now),
                            if on_relay { "relay" } else { "direct" },
                            trying,
                        ) {
                            (true, "relay", _) => ("relay", ""),
                            (true, _, _) => ("direct", ""),
                            (false, "relay", true) => ("connecting", "trying_relay"),
                            (false, "relay", false) => ("unreachable", "relay_failed"),
                            (false, _, true) => ("connecting", "trying_direct"),
                            (false, _, false) if p.relay.is_empty() => {
                                ("unreachable", "p2p_failed_no_relay")
                            }
                            (false, _, false) => ("connecting", "trying_relay"),
                        }
                    }
                },
            }
        };
        v["state"] = json!(state);
        if !reason.is_empty() {
            v["reason"] = json!(reason);
        }
        out.push(v);
    }
    out
}

/// What enrollment returned, plus this device's public key. The private key
/// is not here: it stays with whoever runs the tunnel (netd, or the embedded
/// core on platforms without a separate privileged process).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Device {
    /// The org the device is enrolled in (its id; the name is for display).
    pub org_id: String,
    pub org_name: String,
    pub user: String,
    pub address: String, // "10.2.0.3/24"
    pub gateway: String, // "10.2.0.1"
    pub endpoint: String,
    pub server_public_key: String,
    #[serde(default)]
    pub dns: String,
    pub allowed_ips: String,
    pub public_key: String,
    /// Route everything through the tunnel (a user's device). False for an
    /// app connector: it keeps its own default route and only reaches the
    /// tunnel net through the gateway.
    #[serde(default = "yes")]
    pub default_route: bool,
}

fn yes() -> bool {
    true
}

impl Device {
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

pub struct KeyPair {
    pub private: String,
    pub public: String,
}

/// A fresh WireGuard key pair (base64, as `wg genkey | wg pubkey`).
pub fn generate_key() -> Result<KeyPair> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| Error::new(Kind::Io, format!("random: {e}")))?;
    Ok(key_pair(b))
}

/// Public key for a 32-byte private key (clamped as X25519 requires).
pub fn key_pair(private: [u8; 32]) -> KeyPair {
    let secret = x25519_dalek::StaticSecret::from(private);
    let public = x25519_dalek::PublicKey::from(&secret);
    KeyPair {
        private: B64.encode(secret.to_bytes()),
        public: B64.encode(public.as_bytes()),
    }
}

pub fn valid_code(code: &str) -> bool {
    code.len() == 32
        && code
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// An org id as ptctl makes them (policy idRe): what identifies an org.
pub fn valid_org_id(s: &str) -> bool {
    (3..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Values from the server end up in commands and files: only address/base64
/// characters are accepted (the org name is display text, kept as is).
pub fn check_device(d: &Device) -> Result<()> {
    if !valid_org_id(&d.org_id) {
        return Err(Error::new(
            Kind::Unavailable,
            format!("enrollment answer: bad org_id {:?}", d.org_id),
        ));
    }
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=.:_-,".contains(&b))
    };
    for (k, v) in [
        ("address", &d.address),
        ("gateway", &d.gateway),
        ("endpoint", &d.endpoint),
        ("server_public_key", &d.server_public_key),
        ("allowed_ips", &d.allowed_ips),
    ] {
        if !ok(v) {
            return Err(Error::new(
                Kind::Unavailable,
                format!("enrollment answer: bad {k} {v:?}"),
            ));
        }
    }
    let addr: wg::Cidr = d.address.parse()?;
    let gateway = parse_gateway(&d.gateway)?;
    net::check_peer_family(addr, Some(gateway))?;
    d.endpoint
        .parse::<std::net::SocketAddr>()
        .map_err(|_| Error::new(Kind::Unavailable, "enrollment answer: bad endpoint"))?;
    wg::Key::from_base64(&d.server_public_key)?;
    for cidr in d.allowed_ips.split(',') {
        cidr.trim().parse::<wg::Cidr>()?;
    }
    if !d.dns.is_empty() && (!ok(&d.dns) || d.dns.parse::<std::net::IpAddr>().is_err()) {
        return Err(Error::new(Kind::Unavailable, "enrollment answer: bad dns"));
    }
    Ok(())
}

fn parse_gateway(gateway: &str) -> Result<std::net::IpAddr> {
    gateway.parse().map_err(|_| {
        Error::new(
            Kind::Invalid,
            format!("gateway {gateway:?}: not an IP address"),
        )
    })
}

// ---- storage (private: holds the device key) ----

pub struct DeviceStore {
    pub path: PathBuf,
}

impl DeviceStore {
    pub fn load(&self) -> Result<Option<Device>> {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| Error::new(Kind::Io, format!("{}: {e}", self.path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::new(
                Kind::Io,
                format!("{}: {e}", self.path.display()),
            )),
        }
    }

    pub fn save(&self, d: &Device) -> Result<()> {
        crate::state::write_private_atomic(
            &self.path,
            &serde_json::to_vec_pretty(d).map_err(|e| Error::new(Kind::Io, e.to_string()))?,
        )
    }
}

// ---- the tunnel: WireGuard (any backend) + the OS network side ----

/// Brings an enrolled device's tunnel up and down. Which WireGuard runs it
/// (kernel or userspace) is the backend's business; addresses and routes are
/// the network layer's. Both are swappable (tests, other platforms).
pub struct Tunnel {
    pub ifname: String,
    pub wg: Option<Box<dyn wg::Backend>>,
    pub net: Box<dyn net::NetConfig>,
    /// Where the default route before `up` is remembered (restored by `down`).
    pub prev_route: PathBuf,
}

impl Tunnel {
    pub fn platform(ifname: &str, state_dir: PathBuf) -> Tunnel {
        Tunnel {
            ifname: ifname.to_string(),
            wg: wg::kernel_backend(),
            net: net::default_net(),
            prev_route: state_dir.join("prev-default"),
        }
    }

    /// This platform's network side with a chosen WireGuard backend.
    pub fn with_backend(ifname: &str, state_dir: PathBuf, wg: Box<dyn wg::Backend>) -> Tunnel {
        Tunnel {
            ifname: ifname.to_string(),
            wg: Some(wg),
            net: net::default_net(),
            prev_route: state_dir.join("prev-default"),
        }
    }

    fn backend(&self) -> Result<&dyn wg::Backend> {
        self.wg.as_deref().ok_or_else(|| {
            Error::new(
                Kind::Invalid,
                "no WireGuard backend for this platform yet (userspace: GotaTun via UAPI)",
            )
        })
    }

    /// The WireGuard config an enrolled device stands for, plus direct peers
    /// (only those with a known endpoint: no endpoint, no peer-to-peer).
    pub fn wg_config(d: &Device, private_key: &wg::Key, direct: &Direct) -> Result<wg::Config> {
        let endpoint = d
            .endpoint
            .parse()
            .map_err(|_| Error::new(Kind::Invalid, format!("endpoint {:?}", d.endpoint)))?;
        let allowed_ips = d
            .allowed_ips
            .split(',')
            .map(|c| c.trim().parse::<wg::Cidr>())
            .collect::<Result<Vec<_>>>()?;
        let mut peers = vec![wg::Peer {
            public_key: wg::Key::from_base64(&d.server_public_key)?,
            endpoint: Some(endpoint),
            allowed_ips,
            persistent_keepalive: Some(25),
        }];
        for p in &direct.peers {
            let Ok(ep) = p.endpoint.parse() else { continue };
            peers.push(wg::Peer {
                public_key: wg::Key::from_base64(&p.public_key)?,
                endpoint: Some(ep),
                allowed_ips: p
                    .allowed_ips
                    .iter()
                    .map(|a| a.parse())
                    .collect::<Result<Vec<_>>>()?,
                persistent_keepalive: (p.keepalive > 0).then_some(p.keepalive),
            });
        }
        Ok(wg::Config {
            private_key: *private_key,
            listen_port: None,
            peers,
        })
    }

    /// Read recovery state without treating unexpected read failures as
    /// missing files: losing that state can leave the host without a route.
    fn route_state(path: &std::path::Path) -> Result<Option<String>> {
        match std::fs::read_to_string(path) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::new(Kind::Io, format!("{}: {e}", path.display()))),
        }
    }

    fn remove_route_state(path: &std::path::Path) -> Result<()> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::new(Kind::Io, format!("{}: {e}", path.display()))),
        }
    }

    /// Point direct peers at the underlay and drop routes no longer needed.
    /// Record all potentially installed routes before changing the OS so
    /// down (or a retry) can clean up even after a partial failure.
    fn sync_underlay(&self, direct: &Direct, underlay: Option<&str>) -> Result<()> {
        let routes_file = self.prev_route.with_file_name("direct-routes");
        let had: Vec<String> = Self::route_state(&routes_file)?
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect();
        let mut want = vec![];
        if let Some(gw) = underlay {
            for p in &direct.peers {
                for e in [&p.endpoint, &p.direct_endpoint, &p.relay] {
                    if let Ok(ep) = e.parse::<std::net::SocketAddr>() {
                        let ip = ep.ip().to_string();
                        if !want.contains(&ip) {
                            want.push(ip);
                        }
                    }
                }
            }
            let mut recorded = had.clone();
            recorded.extend(want.iter().filter(|ip| !had.contains(ip)).cloned());
            if !recorded.is_empty() {
                crate::state::write_private_atomic(&routes_file, recorded.join("\n").as_bytes())?;
            }
            for ip in &want {
                self.net.host_route(ip, Some(gw))?;
            }
        }
        for h in had.iter().filter(|h| !want.contains(h)) {
            self.net.host_route(h, None)?;
        }
        if want.is_empty() {
            Self::remove_route_state(&routes_file)
        } else {
            crate::state::write_private_atomic(&routes_file, want.join("\n").as_bytes())
        }
    }

    fn restore_underlay(&self) -> Result<Value> {
        let mut restored = Value::Null;
        if let Some(prev) = Self::route_state(&self.prev_route)? {
            let prev = prev.trim();
            if !prev.is_empty() {
                self.net.set_default(prev)?;
                restored = json!(prev);
            }
        }
        self.sync_underlay(&Direct::default(), None)?;
        Self::remove_route_state(&self.prev_route)?;
        Ok(restored)
    }

    pub fn up(&self, d: &Device, private_key: &wg::Key) -> Result<Value> {
        self.up_with(d, private_key, &Direct::default())
    }

    pub fn up_with(&self, d: &Device, private_key: &wg::Key, direct: &Direct) -> Result<Value> {
        let b = self.backend()?;
        direct.check()?;
        let mut cfg = Self::wg_config(d, private_key, direct)?;
        let addr: wg::Cidr = d.address.parse()?;
        let peer = parse_gateway(&d.gateway)?;
        net::check_peer_family(addr, Some(peer))?;
        let mut underlay = Self::route_state(&self.prev_route)?;
        if d.default_route {
            let current = self.net.default_gateway()?;
            // Keep the original gateway across updates, even if the tunnel
            // gateway changed. When starting from an absent interface and a
            // working default, refresh any state left by older clients.
            if underlay.is_none()
                || (b.get(&self.ifname)?.is_none()
                    && current.as_ref().is_some_and(|g| g != &d.gateway))
            {
                let original = current.filter(|g| g != &d.gateway).unwrap_or_default();
                crate::state::write_private_atomic(&self.prev_route, original.as_bytes())?;
                underlay = Some(original);
            }
        } else {
            self.restore_underlay()?;
            // DNS restoration can fail after restore_underlay removed its
            // recovery files. Retry it independently of the route backup.
            self.net.set_dns(
                &self.ifname,
                None,
                &self.prev_route.with_file_name("prev-resolv.conf"),
            )?;
        }
        b.ensure(&self.ifname)?;
        // Keep the port the interface already listens on: `set` replaces the
        // whole configuration, and a new random port would move this end's
        // endpoint, which the control plane then re-announces to peers, which
        // re-applies... Only a fresh interface gets a port from the OS.
        cfg.listen_port = b.get(&self.ifname)?.and_then(|st| st.listen_port);
        b.set(&self.ifname, &cfg)?;
        self.net.configure(&self.ifname, addr, Some(peer))?;
        if direct.role == "connector" || !direct.rules.is_empty() {
            self.net
                .set_peer_filter(&self.ifname, &d.gateway, &direct.rules)?;
        }
        let ndirect = direct
            .peers
            .iter()
            .filter(|p| !p.endpoint.is_empty())
            .count();
        if !d.default_route {
            return Ok(
                json!({"backend": b.kind(), "net": self.net.kind(), "interface": self.ifname, "address": d.address, "default_via": null, "direct_peers": ndirect}),
            );
        }
        self.sync_underlay(
            direct,
            underlay.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        )?;
        self.net.set_default(&d.gateway)?;
        // the tunnel's resolver (answers private app names for this device)
        let saved = self.prev_route.with_file_name("prev-resolv.conf");
        let dns = if direct.dns.is_empty() {
            None
        } else {
            Some(direct.dns.as_str())
        };
        let dns_err = self
            .net
            .set_dns(&self.ifname, dns, &saved)
            .err()
            .map(|e| e.message);
        Ok(
            json!({"backend": b.kind(), "net": self.net.kind(), "interface": self.ifname, "address": d.address, "default_via": d.gateway, "direct_peers": ndirect, "dns": direct.dns, "dns_error": dns_err}),
        )
    }

    pub fn down(&self) -> Result<Value> {
        let b = self.backend()?;
        b.destroy(&self.ifname)?;
        let dns = self.net.set_dns(
            &self.ifname,
            None,
            &self.prev_route.with_file_name("prev-resolv.conf"),
        );
        let restored = self.restore_underlay()?;
        dns?;
        Ok(
            json!({"backend": b.kind(), "interface": self.ifname, "down": true, "default_via": restored}),
        )
    }

    /// How path probes travel here: the backend's own socket, or the OS's.
    pub fn probe_io(&self) -> Result<std::sync::Arc<dyn crate::probe::ProbeIo>> {
        match self.backend()?.probe_io() {
            Some(io) => Ok(io),
            None => crate::probe::kernel_io()
                .map_err(|e| Error::new(Kind::Io, format!("probe I/O: {e}"))),
        }
    }

    /// The interface's UDP port (None when down).
    pub fn listen_port(&self) -> Result<Option<u16>> {
        Ok(self
            .backend()?
            .get(&self.ifname)?
            .and_then(|st| st.listen_port))
    }

    /// Per peer: received bytes and the endpoint in use (None when the
    /// interface is down).
    pub fn peer_counters(&self) -> Result<Option<HashMap<String, (u64, String)>>> {
        let b = self.backend()?;
        Ok(b.get(&self.ifname)?.map(|st| {
            st.peers
                .iter()
                .filter_map(|p| {
                    p.public_key.map(|k| {
                        (
                            k.to_base64(),
                            (
                                p.rx_bytes,
                                p.endpoint.map(|e| e.to_string()).unwrap_or_default(),
                            ),
                        )
                    })
                })
                .collect()
        }))
    }

    pub fn status(&self) -> Result<Value> {
        let Some(b) = self.wg.as_deref() else {
            return Ok(json!({"backend": null, "up": false}));
        };
        Ok(match b.get(&self.ifname)? {
            Some(st) => {
                json!({"backend": b.kind(), "interface": self.ifname, "up": true, "wg": st.to_json()})
            }
            None => json!({"backend": b.kind(), "interface": self.ifname, "up": false}),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> [u8; 32] {
        let mut b = [0u8; 32];
        for (i, c) in b.iter_mut().enumerate() {
            *c = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        b
    }

    #[test]
    fn rfc7748_vector() {
        // RFC 7748 §6.1, Alice
        let kp = key_pair(hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        assert_eq!(
            B64.decode(&kp.public).unwrap(),
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        let a = generate_key().unwrap();
        let b = generate_key().unwrap();
        assert_ne!(a.private, b.private);
        assert_eq!(B64.decode(&a.public).unwrap().len(), 32);
    }

    #[test]
    fn codes_and_answers() {
        assert!(valid_code("0123456789abcdef0123456789abcdef"));
        assert!(!valid_code("0123456789ABCDEF0123456789abcdef"));
        assert!(!valid_code("short"));
        let mut d = Device {
            org_id: "oaaa00000001".into(),
            org_name: "Acme".into(),
            user: "alice".into(),
            address: "10.2.0.3/24".into(),
            gateway: "10.2.0.1".into(),
            endpoint: "10.1.0.1:51820".into(),
            server_public_key: "fFeGxsIvOWAj/FdemF/b46R3ioixwFwzv4bkgroKqnA=".into(),
            dns: "10.1.0.1".into(),
            allowed_ips: "0.0.0.0/0".into(),
            public_key: String::new(),
            default_route: true,
        };
        assert!(check_device(&d).is_ok());
        for (field, value) in [
            ("address", "10.2.0.3/99"),
            ("endpoint", "not-an-endpoint"),
            ("server_public_key", "abc"),
            ("allowed_ips", "10.2.0.1/99"),
            ("dns", "not-an-ip"),
            ("gateway", "2001:db8::1"),
        ] {
            let mut answer = d.to_json();
            answer[field] = json!(value);
            let invalid: Device = serde_json::from_value(answer).unwrap();
            assert!(
                check_device(&invalid).is_err(),
                "invalid {field} must be rejected before saving enrollment"
            );
        }
        d.endpoint = "10.1.0.1:51820; rm -rf /".into();
        assert!(check_device(&d).is_err());
        d.endpoint = "10.1.0.1:51830".into();
        d.org_id = "../etc".into();
        assert!(check_device(&d).is_err(), "org ids are ids");
        assert!(valid_org_id("o1a2b3c4d5e6f") && !valid_org_id("Acme Corp") && !valid_org_id("ab"));
    }

    #[test]
    fn direct_peers_and_rules() {
        let d = Device {
            org_id: "oaaa00000001".into(),
            org_name: "Acme".into(),
            user: "alice".into(),
            address: "10.2.0.3/24".into(),
            gateway: "10.2.0.1".into(),
            endpoint: "10.1.0.1:51820".into(),
            server_public_key: wg::Key([9; 32]).to_base64(),
            dns: String::new(),
            allowed_ips: "0.0.0.0/0".into(),
            public_key: String::new(),
            default_route: true,
        };
        let direct = Direct {
            version: "v1".into(),
            role: "device".into(),
            peers: vec![
                DirectPeer {
                    public_key: wg::Key([3; 32]).to_base64(),
                    endpoint: "10.0.0.4:50000".into(),
                    allowed_ips: vec!["10.4.0.20/32".into()],
                    keepalive: 25,
                    name: "connector dc1".into(),
                    relay: String::new(),
                    path: String::new(),
                    path_at: 0,
                    apps: vec![],
                    tunnel_ip: String::new(),
                    direct_endpoint: String::new(),
                },
                DirectPeer {
                    public_key: wg::Key([4; 32]).to_base64(),
                    endpoint: String::new(),
                    allowed_ips: vec!["10.5.0.0/24".into()],
                    keepalive: 25,
                    name: "not seen yet".into(),
                    relay: String::new(),
                    path: String::new(),
                    path_at: 0,
                    apps: vec![],
                    tunnel_ip: String::new(),
                    direct_endpoint: String::new(),
                },
            ],
            rules: vec![],
            apps: vec![],
            dns: String::new(),
        };
        direct.check().unwrap();
        let cfg = Tunnel::wg_config(&d, &wg::Key([1; 32]), &direct).unwrap();
        assert_eq!(
            cfg.peers.len(),
            2,
            "gateway + the one direct peer with an endpoint"
        );
        assert_eq!(cfg.peers[1].allowed_ips[0].to_string(), "10.4.0.20/32");
        assert_eq!(
            cfg.peers[0].allowed_ips[0].to_string(),
            "0.0.0.0/0",
            "the gateway still gets the rest"
        );

        let con = Direct {
            version: "v2".into(),
            role: "connector".into(),
            peers: vec![],
            rules: vec![DirectRule {
                src: "10.2.0.3".into(),
                dst: vec!["10.4.0.20/32".into()],
                proto: "tcp".into(),
                ports: vec![5432, 80],
                app: "files".into(),
            }],
            apps: vec![],
            dns: String::new(),
        };
        con.check().unwrap();
        let mut bad = con.clone();
        bad.rules[0].app = "x\" ; pass in all #".into();
        assert!(bad.check().is_err(), "values reaching pf must be plain");
        let mut bad = direct.clone();
        bad.peers[0].endpoint = "10.0.0.4:1 ; rm".into();
        assert!(bad.check().is_err());
    }

    fn peer(key: u8, relay: &str, apps: &[&str]) -> DirectPeer {
        DirectPeer {
            public_key: wg::Key([key; 32]).to_base64(),
            endpoint: "10.0.0.4:50000".into(),
            allowed_ips: vec!["10.4.0.20/32".into()],
            keepalive: 5,
            name: String::new(),
            relay: relay.into(),
            path: String::new(),
            path_at: 0,
            apps: apps.iter().map(|s| s.to_string()).collect(),
            tunnel_ip: "10.2.0.2".into(),
            direct_endpoint: String::new(),
        }
    }

    fn app(name: &str, mode: &str, relay: bool) -> AppInfo {
        AppInfo {
            name: name.into(),
            mode: mode.into(),
            hosts: vec![],
            addrs: vec![],
            ports: vec![],
            proto: "tcp".into(),
            connector: "dc1".into(),
            relay,
        }
    }

    #[test]
    fn device_paths_fall_back_only_to_an_allowed_relay() {
        let k = |b: u8| wg::Key([b; 32]).to_base64();
        let d = Direct {
            version: "v".into(),
            role: "device".into(),
            peers: vec![peer(3, "10.0.0.2:41000", &["files"]), peer(4, "", &["db2"])],
            rules: vec![],
            apps: vec![
                app("files", "direct", true),
                app("db2", "direct", false),
                app("wiki", "inspect", false),
            ],
            dns: String::new(),
        };
        let mut live = Liveness::new();
        let t0 = 1000;
        let p = plan_paths(&d, &Paths::new(), &live, None, &HashMap::new(), t0);
        assert!(
            p.values().all(|s| s.path == "direct" && s.since == t0),
            "direct first: {p:?}"
        );
        let none = HashMap::new();
        let st = |p: &Paths, live: &Liveness, now| {
            app_status(&d, p, live, &none, true, now)
                .iter()
                .map(|v| {
                    format!(
                        "{}={}/{}",
                        v["name"].as_str().unwrap(),
                        v["state"].as_str().unwrap(),
                        v["reason"].as_str().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(
            st(&p, &live, t0 + 1),
            "files=connecting/trying_direct db2=connecting/trying_direct wiki=inspected/"
        );
        // alive: direct
        live.insert(k(3), Some(t0 + 2));
        live.insert(k(4), Some(t0 + 2));
        assert_eq!(plan_paths(&d, &p, &live, None, &HashMap::new(), t0 + 5), p);
        assert_eq!(
            st(&p, &live, t0 + 5),
            "files=direct/ db2=direct/ wiki=inspected/"
        );
        // silence: dead after DEAD; the relay-allowed peer moves, the other is unreachable
        let now = t0 + 2 + DEAD;
        let p2 = plan_paths(&d, &p, &live, None, &HashMap::new(), now);
        assert_eq!(p2[&k(3)].path, "relay");
        assert_eq!(p2[&k(4)].path, "direct", "no relay allowed: no fallback");
        assert_eq!(
            st(&p2, &live, now),
            "files=connecting/trying_relay db2=unreachable/p2p_failed_no_relay wiki=inspected/"
        );
        let eff = effective(&d, &p2);
        assert_eq!(
            (
                eff.peers[0].endpoint.as_str(),
                eff.peers[0].direct_endpoint.as_str()
            ),
            ("10.0.0.2:41000", "10.0.0.4:50000")
        );
        assert_eq!(eff.peers[1].endpoint, "10.0.0.4:50000");
        let actual: HashMap<String, String> = [(k(3), "10.0.0.2:41000".to_string())].into();
        let r = path_report(&d, &p2, &live, &actual, now);
        assert_eq!(
            (
                r["peers"][k(3)]["path"].as_str(),
                r["peers"][k(3)]["up"].as_bool()
            ),
            (Some("relay"), Some(false))
        );
        // relay comes alive; stays there
        live.insert(k(3), Some(now + 3));
        let p3 = plan_paths(&d, &p2, &live, None, &HashMap::new(), now + 5);
        assert_eq!(p3[&k(3)].path, "relay");
        assert!(st(&p3, &live, now + 5).starts_with("files=relay/"));
        // relay dead too, after its grace: unreachable, says so
        assert!(st(&p3, &live, now + 3 + DEAD + TRY_DIRECT)
            .starts_with("files=unreachable/relay_failed"));
        // roamed: the connector went to the relay first; the device follows
        // (not within TRY_DIRECT of its own choice of direct)
        let roam: HashMap<String, String> = [(k(3), "10.0.0.2:41000".to_string())].into();
        let alive_now: Liveness = [(k(3), Some(t0 + 4))].into();
        assert_eq!(
            plan_paths(&d, &p, &alive_now, None, &roam, t0 + 5)[&k(3)].path,
            "direct",
            "just chose direct: wait for the connector"
        );
        let alive_later: Liveness = [(k(3), Some(t0 + TRY_DIRECT + 4))].into();
        assert_eq!(
            plan_paths(&d, &p, &alive_later, None, &roam, t0 + TRY_DIRECT + 5)[&k(3)].path,
            "relay",
            "on the relay in fact: adopt it, probe"
        );
        // and its report is its decision, even while WireGuard roamed
        assert_eq!(
            path_report(&d, &p, &alive_now, &roam, t0 + 5)["peers"][k(3)]["path"],
            "direct"
        );
        // with probes: back to direct only once the direct path answered
        let mut pr = Liveness::new();
        assert_eq!(
            plan_paths(&d, &p3, &live, Some(&pr), &HashMap::new(), now + 10)[&k(3)].path,
            "relay",
            "no answer: stay"
        );
        pr.insert(k(3), Some(now - 5));
        assert_eq!(
            plan_paths(&d, &p3, &live, Some(&pr), &HashMap::new(), now + 10)[&k(3)].path,
            "relay",
            "an answer from before the move"
        );
        pr.insert(k(3), Some(now + 9));
        assert_eq!(
            plan_paths(&d, &p3, &live, Some(&pr), &HashMap::new(), now + 10)[&k(3)].path,
            "direct",
            "proven"
        );
        // a late decision still counts an answer that came in meanwhile
        assert_eq!(
            plan_paths(&d, &p3, &live, Some(&pr), &HashMap::new(), now + 9 + 12)[&k(3)].path,
            "direct",
            "12 s late tick"
        );
        assert_eq!(
            plan_paths(
                &d,
                &p3,
                &live,
                Some(&pr),
                &HashMap::new(),
                now + 9 + PROBE_FRESH + 1
            )[&k(3)]
                .path,
            "relay",
            "too old"
        );
        let mut d3 = d.clone();
        d3.peers[0].endpoint = "10.0.0.4:50009".into();
        assert_eq!(
            plan_paths(
                &d3,
                &p3,
                &live,
                Some(&Liveness::new()),
                &HashMap::new(),
                now + 10
            )[&k(3)]
                .path,
            "relay",
            "with probes a new candidate alone proves nothing"
        );
        // without probes: a new direct candidate: try direct again
        let mut d2 = d.clone();
        d2.peers[0].endpoint = "10.0.0.4:50001".into();
        assert_eq!(
            plan_paths(&d2, &p3, &live, None, &HashMap::new(), now + 10)[&k(3)].path,
            "direct"
        );
        // the tunnel itself down
        assert!(!st(&p, &live, t0).contains("wiki=unreachable/tunnel_down"));
        assert!(app_status(&d, &p, &live, &none, false, t0)
            .iter()
            .all(|v| v["reason"] == "tunnel_down"));
        // the connector moved first and WireGuard roamed: say relay, as traffic goes
        let roamed: HashMap<String, String> = [(k(3), "10.0.0.2:41000".to_string())].into();
        assert_eq!(
            app_status(&d, &p, &live, &roamed, true, t0 + 5)[0]["state"],
            "relay"
        );
        // a relay endpoint must be an address
        let mut bad = d.clone();
        bad.peers[0].relay = "relay.example:1".into();
        assert!(bad.check().is_err());
    }

    #[test]
    fn connector_follows_the_device_back() {
        let k = |b: u8| wg::Key([b; 32]).to_base64();
        let mut c = Direct {
            version: "v".into(),
            role: "connector".into(),
            peers: vec![peer(1, "10.0.0.2:41001", &["files"])],
            rules: vec![],
            apps: vec![],
            dns: String::new(),
        };
        let mut live = Liveness::new();
        let t0 = 1000;
        let p = plan_paths(&c, &Paths::new(), &live, None, &HashMap::new(), t0);
        assert_eq!(p[&k(1)].path, "direct");
        // own detection: silence -> relay
        live.insert(k(1), Some(t0 + 1));
        let p2 = plan_paths(&c, &p, &live, None, &HashMap::new(), t0 + 1 + DEAD);
        assert_eq!(p2[&k(1)].path, "relay");
        // an old "direct" report does not bring it back; a newer one does
        c.peers[0].path = "direct".into();
        c.peers[0].path_at = (t0 + 5) as i64;
        assert_eq!(
            plan_paths(&c, &p2, &live, None, &HashMap::new(), t0 + 30)[&k(1)].path,
            "relay"
        );
        c.peers[0].path_at = (t0 + 1 + DEAD + 10) as i64;
        assert_eq!(
            plan_paths(&c, &p2, &live, None, &HashMap::new(), t0 + 40)[&k(1)].path,
            "direct"
        );
        // told the device is on the relay: go there at once
        c.peers[0].path = "relay".into();
        assert_eq!(
            plan_paths(&c, &p, &live, None, &HashMap::new(), t0 + 2)[&k(1)].path,
            "relay"
        );
        // a candidate change while on the relay does not pull a connector back
        c.peers[0].path = String::new();
        c.peers[0].endpoint = "10.0.0.2:5".into();
        assert_eq!(
            plan_paths(&c, &p2, &live, None, &HashMap::new(), t0 + 50)[&k(1)].path,
            "relay"
        );
    }
}
