//! portti-netd — the privileged half of the portti client (root).
//!
//! Owns the device's WireGuard private key (generated here, never sent out)
//! and the tunnel: wg backend + interface address + default route. Accepts
//! only the agent's uid (and root) on its socket, only typed tunnel
//! operations, and does no network I/O of its own. On start it re-applies the
//! last tunnel that was up.
//!
//!   portti-netd [--socket /var/run/portti/netd.sock] [--dir /var/db/portti/netd]
//!             [--wg-if wg0] [--wg-backend kernel|gotatun] [--agent _portti]
//!
//! `gotatun` runs WireGuard in this process (userspace; FreeBSD names its tun
//! `tunN`, e.g. --wg-if tun10); needs a build with feature `gotatun`.

use std::sync::Arc;

use portti_client_core::device::Tunnel;
use portti_client_core::ipc::{self, Handler, Peer};
use portti_client_core::tunnel_ops::{netd_dispatch, LocalTunnel, TunnelOps};
use serde_json::Value;

struct Netd(Arc<LocalTunnel>);

impl Handler for Netd {
    fn call(&self, peer: Peer, method: &str, args: &Value) -> portti_client_core::Result<Value> {
        let r = netd_dispatch(&*self.0, method, args);
        if method == "status" && r.is_ok() {
            return r; // the agent polls it
        }
        eprintln!(
            "portti-netd: uid {} {method}: {}",
            peer.uid,
            match &r {
                Ok(_) => "ok".to_string(),
                Err(e) => e.to_string(),
            }
        );
        r
    }
}

fn die(msg: String) -> ! {
    eprintln!("portti-netd: {msg}");
    std::process::exit(1);
}

fn main() {
    let mut socket = "/var/run/portti/netd.sock".to_string();
    let mut dir = "/var/db/portti/netd".to_string();
    let mut wg_if = "wg0".to_string();
    let mut agent = "_portti".to_string();
    let mut backend = "kernel".to_string();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .unwrap_or_else(|| die(format!("{a} needs a value")))
        };
        match a.as_str() {
            "--socket" => socket = val(),
            "--dir" => dir = val(),
            "--wg-if" => wg_if = val(),
            "--agent" => agent = val(),
            "--wg-backend" => backend = val(),
            _ => die(format!("unknown argument {a}")),
        }
    }
    if !portti_client_core::wg::valid_ifname(&wg_if) {
        die("bad --wg-if".into());
    }
    {
        use std::os::unix::fs::DirBuilderExt;
        let _ = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir);
    }
    // One writer per state directory: a running daemon must keep its key and
    // saved configuration consistent.
    {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(format!("{dir}/netd.lock"))
            .unwrap_or_else(|e| die(format!("{dir}/netd.lock: {e}")));
        use std::os::fd::AsRawFd;
        // SAFETY: flock on a descriptor we own; it is leaked on purpose so the
        // lock lives as long as the process.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            die(format!("another portti-netd is running for {dir}"));
        }
        std::mem::forget(lock);
    }
    let wg = portti_client_core::wg::backend(&backend).unwrap_or_else(|e| die(e.to_string()));
    let kind = wg.kind();
    let tunnel = LocalTunnel::new(&dir, Tunnel::with_backend(&wg_if, dir.clone().into(), wg));

    let agent_uid = ipc::uid_of(&agent).unwrap_or_else(|| die(format!("no user {agent:?}")));
    let l =
        ipc::listen(std::path::Path::new(&socket), 0o600).unwrap_or_else(|e| die(e.to_string()));
    // the socket belongs to the agent's user (connect needs write permission)
    let cpath = std::ffi::CString::new(socket.clone()).unwrap();
    // SAFETY: NUL-terminated path; -1 keeps the group.
    if unsafe { libc::chown(cpath.as_ptr(), agent_uid, u32::MAX) } != 0 {
        die(format!(
            "chown {socket}: {}",
            std::io::Error::last_os_error()
        ));
    }
    match tunnel.reapply() {
        Ok(v) => eprintln!("portti-netd: start: reapply {v}"),
        Err(e) => eprintln!("portti-netd: start: reapply failed: {e}"),
    }
    eprintln!("portti-netd {}: listening on {socket} for uid {agent_uid} ({agent}) and root, {wg_if} ({kind}), state {dir}", portti_client_core::VERSION);
    let tunnel = match portti_client_core::heartbeat::Heartbeat::start() {
        Ok(hb) => tunnel.with_heartbeat(hb).with_probes(),
        Err(e) => {
            eprintln!(
                "portti-netd: heartbeats unavailable ({e}): liveness from received bytes only"
            );
            tunnel
        }
    };
    let tunnel = Arc::new(tunnel);
    {
        // the path watcher: liveness of direct peers -> direct / relay
        let t = tunnel.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            if let Err(e) = t.watch() {
                eprintln!("portti-netd: watch: {e}");
            }
        });
    }
    ipc::serve(
        l,
        Arc::new(Netd(tunnel)),
        Arc::new(move |p: Peer| p.uid == agent_uid || p.uid == 0),
    );
}
