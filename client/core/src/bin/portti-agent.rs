//! portti-agent — the unprivileged half of the portti client.
//!
//! Runs the client core (IdP tokens, token exchange, enrollment over HTTP),
//! keeps the person's session alive by itself, asks portti-netd for anything
//! privileged, and serves front ends (CLI, GUI) on its socket with the same
//! methods as the FFI, plus `subscribe` for events. Front ends may connect if
//! they are root, this user, or in the front-end group.
//!
//!   portti-agent [--socket /var/run/portti/agent/agent.sock] [--netd /var/run/portti/netd.sock]
//!              [--state /var/db/portti/agent/client.json] [--portal login.portti]
//!              [--org-id ID]   (the org this client is installed for: an org id)
//!              [--ca /usr/local/share/certs/portti-root.pem] [--group portti] [--every 30]

use std::sync::Arc;
use std::time::Duration;

use portti_client_core::agent::Agent;
use portti_client_core::ipc::{self, Peer};
use portti_client_core::{Client, Config};
use serde_json::json;

fn die(msg: String) -> ! {
    eprintln!("portti-agent: {msg}");
    std::process::exit(1);
}

fn main() {
    let mut socket = "/var/run/portti/agent/agent.sock".to_string();
    let mut netd = "/var/run/portti/netd.sock".to_string();
    let mut state = "/var/db/portti/agent/client.json".to_string();
    let mut portal = "login.portti".to_string();
    let mut ca = "/usr/local/share/certs/portti-root.pem".to_string();
    let mut group = "portti".to_string();
    let mut every = 30u64;
    let mut org: Option<String> = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .unwrap_or_else(|| die(format!("{a} needs a value")))
        };
        match a.as_str() {
            "--socket" => socket = val(),
            "--netd" => netd = val(),
            "--state" => state = val(),
            "--portal" => portal = val(),
            "--ca" => ca = val(),
            "--group" => group = val(),
            "--every" => every = val().parse().unwrap_or_else(|_| die("bad --every".into())),
            "--org-id" => org = Some(val()),
            _ => die(format!("unknown argument {a}")),
        }
    }
    let cfg: Config = serde_json::from_value(json!({"portal": portal, "ca_path": ca, "state_path": state, "netd_socket": netd, "org_id": org}))
        .unwrap_or_else(|e| die(e.to_string()));
    let client = Client::new(cfg).unwrap_or_else(|e| die(e.to_string()));
    let gid = ipc::gid_of(&group).unwrap_or_else(|| die(format!("no group {group:?}")));
    // SAFETY: plain getters.
    let me = unsafe { libc::getuid() };

    let l =
        ipc::listen(std::path::Path::new(&socket), 0o660).unwrap_or_else(|e| die(e.to_string()));
    let cpath = std::ffi::CString::new(socket.clone()).unwrap();
    // SAFETY: NUL-terminated path; -1 keeps the owner. Needs this user in the group.
    if unsafe { libc::chown(cpath.as_ptr(), u32::MAX, gid) } != 0 {
        die(format!(
            "chgrp {socket} {group}: {}",
            std::io::Error::last_os_error()
        ));
    }

    let agent = Agent::new(client);
    let a2 = agent.clone();
    std::thread::spawn(move || a2.run(Duration::from_secs(every.max(5))));
    eprintln!("portti-agent {}: uid {me}, listening on {socket} for group {group} ({gid}), netd {netd}, portal {portal}, org {}", portti_client_core::VERSION, org.as_deref().unwrap_or("(not fixed)"));
    ipc::serve(
        l,
        agent,
        Arc::new(move |p: Peer| p.uid == 0 || p.uid == me || ipc::in_group(p, gid)),
    );
}
