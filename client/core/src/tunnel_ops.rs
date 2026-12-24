//! The privileged half: everything that needs root or the device's private
//! key, behind one small interface.
//!
//! [`LocalTunnel`] does it in-process (what portti-netd runs, and what an
//! embedded core uses where the OS already separates privilege, e.g. a mobile
//! VPN extension). [`NetdTunnel`] asks portti-netd over IPC. The agent cannot
//! tell them apart, and in neither case does the private key leave the side
//! that runs the tunnel: `keygen` returns only the public key.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::device::{self, Device, Direct, Tunnel};
use crate::ipc::IpcClient;
use crate::state::write_private_atomic;
use crate::{wg, Error, Kind, Result};

pub trait TunnelOps: Send + Sync {
    /// Make (or with `replace`, remake) the device key; returns the public key.
    /// `replace`: make a new key pair for an enrollment. It only becomes the
    /// device's key when a device enrolled with it is applied: a refused or
    /// failed enrollment leaves the current key (and the tunnel) alone.
    fn keygen(&self, replace: bool) -> Result<String>;
    /// Bring the tunnel up for `d` (must match the current key) and remember it.
    fn apply(&self, d: &Device) -> Result<Value>;
    /// Re-apply the remembered device if it was up (boot, after a crash).
    fn reapply(&self) -> Result<Value>;
    fn down(&self) -> Result<Value>;
    fn status(&self) -> Result<Value>;
    /// Apply peer-to-peer configuration from the control plane (keeps it for
    /// re-apply); no-op if the version did not change.
    fn set_direct(&self, direct: &Direct) -> Result<Value>;
}

#[derive(Serialize, Deserialize)]
struct Saved {
    device: Device,
    up: bool,
    #[serde(default)]
    direct: Direct,
    /// Which path each direct peer is on (decided here, see device::plan_paths).
    #[serde(default)]
    paths: device::Paths,
}

fn read_key(path: &std::path::Path) -> Result<Option<wg::Key>> {
    match std::fs::read_to_string(path) {
        Ok(s) => wg::Key::from_base64(&s).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::new(Kind::Io, format!("{}: {e}", path.display()))),
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct LocalTunnel {
    key_path: PathBuf,
    /// A key made for an enrollment in progress (see `TunnelOps::keygen`).
    pending_path: PathBuf,
    saved_path: PathBuf,
    tunnel: Tunnel,
    /// One change at a time (IPC calls and the watcher).
    op: Mutex<()>,
    /// Per peer: received bytes last seen, and when they last grew.
    rx: Mutex<HashMap<String, (u64, Option<u64>)>>,
    /// Paths taken before this process started get a fresh grace period
    /// (there is no liveness history from before).
    started: u64,
    /// Round-trip heartbeats (netd, as root); without them liveness falls
    /// back to "bytes from the peer grew" (one-way evidence only).
    hb: Option<Arc<crate::heartbeat::Heartbeat>>,
    /// Same-port probes of the direct path while on the relay (netd only;
    /// made once the interface's port is known, remade if it changes).
    probing: bool,
    prober: Mutex<Option<Arc<crate::probe::Prober>>>,
    probe_err: Mutex<String>,
}

impl LocalTunnel {
    /// `dir` holds the private key (`wg.key`) and the last applied device.
    pub fn new(dir: impl Into<PathBuf>, tunnel: Tunnel) -> LocalTunnel {
        let dir = dir.into();
        LocalTunnel {
            key_path: dir.join("wg.key"),
            pending_path: dir.join("wg.key.pending"),
            saved_path: dir.join("tunnel.json"),
            tunnel,
            op: Mutex::new(()),
            rx: Mutex::new(HashMap::new()),
            started: unix_now(),
            hb: None,
            probing: false,
            prober: Mutex::new(None),
            probe_err: Mutex::new(String::new()),
        }
    }

    /// Probe direct paths while on the relay (needs root: raw socket, BPF).
    pub fn with_probes(mut self) -> Self {
        self.probing = true;
        self
    }

    /// Keep the prober in step with the interface and peers, and ping the
    /// direct candidate of every peer currently on the relay. Errors are
    /// logged once per change (no probes = no automatic return).
    fn probe_tick(&self, s: &Saved) {
        if !self.probing {
            return;
        }
        let r = (|| -> Result<()> {
            let port = self
                .tunnel
                .listen_port()?
                .ok_or_else(|| Error::new(Kind::Unavailable, "no listen port"))?;
            let key = self
                .key()?
                .ok_or_else(|| Error::new(Kind::Invalid, "no device key"))?;
            let mut g = self.prober.lock().unwrap();
            if g.as_ref().is_none_or(|p| p.port() != port) {
                let p = crate::probe::Prober::new(key.0, port, self.tunnel.probe_io()?);
                p.start_pinger(std::time::Duration::from_secs(2));
                eprintln!("portti-netd: probes via {} on port {port}", p.io_kind());
                *g = Some(p);
            }
            let pr = g.clone().unwrap();
            drop(g);
            let mut peers = vec![];
            for p in s.direct.peers.iter().filter(|p| !p.relay.is_empty()) {
                peers.push((wg::Key::from_base64(&p.public_key)?.0, p));
            }
            pr.set_peers(&peers.iter().map(|(k, _)| *k).collect::<Vec<_>>());
            let mut targets = vec![];
            for (pk, p) in peers {
                let Ok(std::net::SocketAddr::V4(to)) = p.endpoint.parse::<std::net::SocketAddr>()
                else {
                    continue;
                };
                // answer probes arriving from this peer's direction (always),
                // ask only while on the relay
                pr.listen_toward(to).map_err(|e| {
                    Error::new(Kind::Io, format!("probe capture towards {to}: {e}"))
                })?;
                if s.paths
                    .get(&p.public_key)
                    .is_some_and(|ps| ps.path == "relay")
                {
                    targets.push((pk, to));
                }
            }
            pr.set_targets(targets);
            Ok(())
        })();
        let msg = r.err().map(|e| e.to_string()).unwrap_or_default();
        let mut last = self.probe_err.lock().unwrap();
        if *last != msg {
            eprintln!(
                "portti-netd: probes: {}",
                if msg.is_empty() { "ok" } else { &msg }
            );
            *last = msg;
        }
    }

    fn probe_answers(&self, direct: &Direct) -> Option<device::Liveness> {
        let pr = self.prober.lock().unwrap().clone()?;
        Some(
            direct
                .peers
                .iter()
                .filter_map(|p| {
                    wg::Key::from_base64(&p.public_key)
                        .ok()
                        .map(|k| (p.public_key.clone(), pr.last_pong(&k.0)))
                })
                .collect(),
        )
    }

    /// Use round-trip heartbeats for liveness.
    pub fn with_heartbeat(mut self, hb: Arc<crate::heartbeat::Heartbeat>) -> Self {
        self.hb = Some(hb);
        self
    }

    /// Sample the peers' counters: liveness and the endpoints in use.
    fn sample(
        &self,
        direct: &Direct,
        now: u64,
    ) -> (device::Liveness, HashMap<String, String>, bool) {
        let Ok(Some(c)) = self.tunnel.peer_counters() else {
            return (Default::default(), Default::default(), false);
        };
        let mut rx = self.rx.lock().unwrap();
        rx.retain(|k, _| c.contains_key(k));
        let mut live = device::Liveness::new();
        let mut eps = HashMap::new();
        for (k, (bytes, ep)) in c {
            let e = rx.entry(k.clone()).or_insert((bytes, None));
            if bytes > e.0 {
                e.1 = Some(now);
            }
            e.0 = bytes; // also after a reset (peer re-added): no growth claimed
            live.insert(k.clone(), e.1);
            eps.insert(k, ep);
        }
        if let Some(hb) = &self.hb {
            for p in &direct.peers {
                if let Ok(ip) = p.tunnel_ip.parse() {
                    live.insert(p.public_key.clone(), hb.last_reply(ip));
                }
            }
        }
        (live, eps, true)
    }

    /// Decide paths again (and apply if they changed). `direct`: a new
    /// configuration from the control plane, or None to keep the current one.
    fn step(&self, direct: Option<&Direct>) -> Result<Value> {
        let _g = self.op.lock().unwrap();
        let Some(mut s) = self.saved()? else {
            return Err(Error::new(Kind::Invalid, "not enrolled"));
        };
        let direct = direct.cloned().unwrap_or_else(|| s.direct.clone());
        let now = unix_now();
        let (live, actual, _) = if s.up {
            self.sample(&direct, now)
        } else {
            Default::default()
        };
        let mut old = s.paths.clone();
        for p in old.values_mut() {
            p.since = p.since.max(self.started);
        }
        let probes = self.probe_answers(&direct);
        let paths = device::plan_paths(&direct, &old, &live, probes.as_ref(), &actual, now);
        let before = device::effective(&s.direct, &s.paths);
        let after = device::effective(&direct, &paths);
        let switched: Vec<Value> = paths
            .iter()
            .filter(|(k, p)| s.paths.get(*k).is_some_and(|o| o.path != p.path))
            .map(|(k, p)| json!({"peer": k, "path": p.path}))
            .collect();
        for sw in &switched {
            eprintln!("portti-netd: direct peer {} -> {}", sw["peer"], sw["path"]);
        }
        let changed = s.direct != direct || before != after;
        let r = if s.up && before != after {
            let key = self
                .key()?
                .ok_or_else(|| Error::new(Kind::Invalid, "no device key"))?;
            self.tunnel.up_with(&s.device, &key, &after)?
        } else {
            Value::Null
        };
        if changed || s.paths != paths {
            s.direct = direct.clone();
            s.paths = paths;
            self.save(&s)?;
        }
        Ok(
            json!({"changed": changed, "version": direct.version, "switched": switched, "tunnel": r}),
        )
    }

    /// The watcher's tick (netd runs it every 2 s): liveness -> paths.
    pub fn watch(&self) -> Result<Value> {
        match self.saved()? {
            Some(s) if s.up && !s.direct.peers.is_empty() => {
                if let Some(hb) = &self.hb {
                    for p in &s.direct.peers {
                        if let Ok(ip) = p.tunnel_ip.parse() {
                            hb.ping(ip); // the answer is looked at on the next tick
                        }
                    }
                }
                self.probe_tick(&s);
                self.step(None)
            }
            _ => Ok(Value::Null),
        }
    }

    fn key(&self) -> Result<Option<wg::Key>> {
        read_key(&self.key_path)
    }

    fn saved(&self) -> Result<Option<Saved>> {
        match std::fs::read(&self.saved_path) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| Error::new(Kind::Io, e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::new(Kind::Io, e.to_string())),
        }
    }

    fn save(&self, s: &Saved) -> Result<()> {
        write_private_atomic(
            &self.saved_path,
            &serde_json::to_vec_pretty(s).map_err(|e| Error::new(Kind::Io, e.to_string()))?,
        )
    }

    /// Caller holds `op` across reading the saved state and applying it.
    fn apply_locked(&self, d: &Device) -> Result<Value> {
        device::check_device(d)?;
        let current = self
            .key()?
            .ok_or_else(|| Error::new(Kind::Invalid, "no device key (keygen first)"))?;
        let replacing = current.public().to_base64() != d.public_key;
        let key = if replacing {
            // Keep the working key until the new configuration is applied.
            match read_key(&self.pending_path)? {
                Some(p) if p.public().to_base64() == d.public_key => p,
                _ => {
                    return Err(Error::new(
                        Kind::Invalid,
                        "device was enrolled with a different key",
                    ))
                }
            }
        } else {
            current
        };
        let saved = self.saved()?;
        // A direct configuration belongs to one enrollment. A fresh key or
        // identity must pull its own peers, paths, DNS and access rules.
        let same_device = saved.as_ref().is_some_and(|s| s.device == *d);
        let (direct, paths) = saved
            .as_ref()
            .filter(|_| same_device)
            .map(|s| (s.direct.clone(), s.paths.clone()))
            .unwrap_or_default();
        let r = self
            .tunnel
            .up_with(d, &key, &device::effective(&direct, &paths))?;
        // Save first: if key promotion fails, reapply can still find the
        // matching key in the pending file and retry the promotion.
        self.save(&Saved {
            device: d.clone(),
            up: true,
            direct,
            paths,
        })?;
        if replacing {
            std::fs::rename(&self.pending_path, &self.key_path)
                .map_err(|e| Error::new(Kind::Io, format!("{}: {e}", self.key_path.display())))?;
        }
        if !same_device {
            self.rx.lock().unwrap().clear();
            *self.prober.lock().unwrap() = None;
        }
        Ok(r)
    }
}

impl TunnelOps for LocalTunnel {
    fn keygen(&self, replace: bool) -> Result<String> {
        let _g = self.op.lock().unwrap();
        if !replace {
            if let Some(k) = self.key()? {
                return Ok(k.public().to_base64());
            }
        }
        let kp = device::generate_key()?;
        // a first key is the key; a replacement waits for its enrollment
        let path = if self.key()?.is_some() {
            &self.pending_path
        } else {
            &self.key_path
        };
        write_private_atomic(path, format!("{}\n", kp.private).as_bytes())?;
        Ok(kp.public)
    }

    fn apply(&self, d: &Device) -> Result<Value> {
        let _g = self.op.lock().unwrap();
        self.apply_locked(d)
    }

    fn reapply(&self) -> Result<Value> {
        let _g = self.op.lock().unwrap();
        match self.saved()? {
            Some(s) if s.up => self.apply_locked(&s.device),
            Some(_) => Ok(json!({"reapplied": false, "reason": "down"})),
            None => Ok(json!({"reapplied": false, "reason": "nothing configured"})),
        }
    }

    fn down(&self) -> Result<Value> {
        let _g = self.op.lock().unwrap();
        let r = self.tunnel.down()?;
        if let Some(mut s) = self.saved()? {
            s.up = false;
            self.save(&s)?;
        }
        Ok(r)
    }

    fn status(&self) -> Result<Value> {
        let mut v = self.tunnel.status()?;
        v["key"] = json!(self.key()?.map(|k| k.public().to_base64()));
        let saved = self.saved()?;
        v["configured"] = json!(saved.as_ref().map(|s| s.device.address.clone()));
        let now = unix_now();
        let (live, eps, up) = match &saved {
            Some(s) => self.sample(&s.direct, now),
            None => Default::default(),
        };
        let probes = self.prober.lock().unwrap().as_ref().map(|p| p.status());
        v["direct"] = json!(saved.map(|s| {
            let rep = device::path_report(&s.direct, &s.paths, &live, &eps, now);
            json!({"version": s.direct.version, "role": s.direct.role, "report": rep, "probes": probes,
                   "apps": device::app_status(&s.direct, &s.paths, &live, &eps, s.up && up, now),
                   "peers": s.direct.peers.iter().map(|p| json!({"name": p.name, "public_key": p.public_key, "endpoint": p.endpoint, "relay": p.relay, "allowed_ips": p.allowed_ips, "apps": p.apps, "now": rep["peers"][&p.public_key]})).collect::<Vec<_>>()})
        }));
        Ok(v)
    }

    /// Called on every pull (also when nothing changed): paths are
    /// re-decided too.
    fn set_direct(&self, direct: &Direct) -> Result<Value> {
        direct.check()?;
        self.step(Some(direct))
    }
}

/// The same operations, performed by portti-netd.
pub struct NetdTunnel {
    pub ipc: IpcClient,
}

impl TunnelOps for NetdTunnel {
    fn keygen(&self, replace: bool) -> Result<String> {
        let v = self.ipc.call("keygen", &json!({"replace": replace}))?;
        v["public_key"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| Error::new(Kind::Unavailable, "netd: no public_key"))
    }
    fn apply(&self, d: &Device) -> Result<Value> {
        self.ipc.call("apply", &json!({"device": d}))
    }
    fn reapply(&self) -> Result<Value> {
        self.ipc.call("reapply", &json!({}))
    }
    fn down(&self) -> Result<Value> {
        self.ipc.call("down", &json!({}))
    }
    fn status(&self) -> Result<Value> {
        self.ipc.call("status", &json!({}))
    }
    fn set_direct(&self, direct: &Direct) -> Result<Value> {
        self.ipc.call("set_direct", &json!({"direct": direct}))
    }
}

/// portti-netd's request handler: exactly the TunnelOps surface, typed.
pub fn netd_dispatch(t: &dyn TunnelOps, method: &str, args: &Value) -> Result<Value> {
    match method {
        "hello" => Ok(json!({"service": "portti-netd", "protocol": 1, "version": crate::VERSION})),
        "keygen" => Ok(
            json!({"public_key": t.keygen(args.get("replace").and_then(|r| r.as_bool()).unwrap_or(false))?}),
        ),
        "apply" => {
            let d: Device =
                serde_json::from_value(args.get("device").cloned().unwrap_or(Value::Null))
                    .map_err(|e| Error::new(Kind::Invalid, format!("device: {e}")))?;
            t.apply(&d)
        }
        "reapply" => t.reapply(),
        "set_direct" => {
            let d: Direct =
                serde_json::from_value(args.get("direct").cloned().unwrap_or(Value::Null))
                    .map_err(|e| Error::new(Kind::Invalid, format!("direct: {e}")))?;
            t.set_direct(&d)
        }
        "down" => t.down(),
        "status" => t.status(),
        _ => Err(Error::new(
            Kind::Invalid,
            format!("netd: unknown method {method:?}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reapply_reads_state_only_after_prior_operation_finishes() {
        let dir = std::env::temp_dir().join(format!("portti-reapply-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tunnel = Arc::new(LocalTunnel::new(
            &dir,
            Tunnel {
                ifname: "wg0".into(),
                wg: None,
                net: Box::new(crate::net::Unsupported),
                prev_route: dir.join("prev-default"),
            },
        ));
        let guard = tunnel.op.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = tunnel.clone();
        let thread = std::thread::spawn(move || tx.send(worker.reapply()).unwrap());
        // A preceding operation is still updating the state. Reapply must
        // wait rather than decide from the currently absent saved file.
        let early = rx.recv_timeout(std::time::Duration::from_millis(100));
        std::fs::write(&tunnel.saved_path, b"incomplete state").unwrap();
        drop(guard);
        let result = match early {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap()
            }
            Err(error) => panic!("reapply worker disconnected: {error}"),
        };
        thread.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            result.is_err(),
            "reapply must read the state left by the preceding operation"
        );
    }
}
