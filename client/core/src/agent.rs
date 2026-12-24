//! portti-agent: the unprivileged daemon. Runs the client core (IdP tokens,
//! exchange, enrollment over HTTP), keeps the person's session alive on its
//! own, and serves front ends over IPC with the same methods as the FFI.
//! Tunnel operations go to portti-netd (`netd_socket` in the config).

use std::collections::HashMap;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crate::ipc::{Handler, Peer};
use crate::{Client, Result};

pub struct Agent {
    pub client: Client,
    subs: Mutex<Vec<SyncSender<Value>>>,
    last: Mutex<String>,
    /// Per app "state/reason", and per direct peer its path, as last seen.
    apps: Mutex<(HashMap<String, String>, HashMap<String, String>)>,
}

impl Agent {
    pub fn new(client: Client) -> Arc<Agent> {
        Arc::new(Agent {
            client,
            subs: Mutex::new(Vec::new()),
            last: Mutex::new(String::new()),
            apps: Mutex::new(Default::default()),
        })
    }

    /// Send without blocking; disconnect departed or stalled subscribers.
    pub fn emit(&self, ev: Value) {
        self.subs
            .lock()
            .unwrap()
            .retain(|tx| tx.try_send(ev.clone()).is_ok());
    }

    /// One keep-alive step; events only on change (and on every renewal).
    pub fn step(&self, margin: u64) {
        let (key, ev) = match self.client.tick(margin) {
            Ok(t) => {
                let action = t["action"].as_str().unwrap_or("").to_string();
                let key = format!("{action}|{}", t["needed"]["host"].as_str().unwrap_or(""));
                (
                    key,
                    json!({"type": "tick", "action": action, "needed": t.get("needed").cloned().unwrap_or(Value::Null), "status": t.get("status").cloned().unwrap_or(Value::Null)}),
                )
            }
            Err(e) => (
                format!("error|{}", e.kind.as_str()),
                json!({"type": "tick", "action": "error", "error": crate::ipc::error_json(&e)}),
            ),
        };
        let mut last = self.last.lock().unwrap();
        if *last != key || ev["action"] == "renewed" {
            *last = key;
            drop(last);
            self.emit(ev);
        }
    }

    /// Watch the apps (cheap: one local IPC call): an event per app whose
    /// state changed, and an immediate report to the control plane when a
    /// direct peer changed path (the other side follows a device's move).
    pub fn watch_apps(&self) {
        let Ok(v) = self.client.apps() else { return };
        let mut apps = HashMap::new();
        for a in v["apps"].as_array().into_iter().flatten() {
            let name = a["name"].as_str().unwrap_or("").to_string();
            apps.insert(
                name,
                format!(
                    "{}/{}",
                    a["state"].as_str().unwrap_or(""),
                    a["reason"].as_str().unwrap_or("")
                ),
            );
        }
        let mut paths = HashMap::new();
        for (k, p) in v["report"]["peers"].as_object().into_iter().flatten() {
            paths.insert(
                k.clone(),
                format!("{}/{}", p["path"].as_str().unwrap_or(""), p["up"]),
            );
        }
        let mut last = self.apps.lock().unwrap();
        let mut events = vec![];
        for a in v["apps"].as_array().into_iter().flatten() {
            let name = a["name"].as_str().unwrap_or("");
            let was = last.0.get(name).cloned();
            if was.as_deref() != apps.get(name).map(String::as_str) {
                events.push(json!({"type": "app", "name": name, "state": a["state"], "reason": a["reason"], "relay_allowed": a["relay_allowed"], "was": was}));
            }
        }
        let report = !last.1.is_empty() && last.1 != paths;
        *last = (apps, paths);
        drop(last);
        for e in events {
            self.emit(e);
        }
        if report {
            if let Err(e) = self.client.sync_direct() {
                eprintln!("portti-agent: report: {e}");
            }
        }
    }

    pub fn run(self: Arc<Self>, every: Duration) {
        let margin = 2 * every.as_secs() + 30;
        let fast = Duration::from_secs(3);
        let n = (every.as_secs() / fast.as_secs()).max(1);
        let mut i = 0;
        loop {
            if i % n == 0 {
                self.step(margin);
            }
            self.watch_apps();
            i += 1;
            std::thread::sleep(fast);
        }
    }
}

impl Handler for Agent {
    fn call(&self, _peer: Peer, method: &str, args: &Value) -> Result<Value> {
        let r = match method {
            "hello" => {
                Ok(json!({"service": "portti-agent", "protocol": 1, "version": crate::VERSION}))
            }
            _ => self.client.dispatch(method, args),
        };
        if r.is_ok()
            && matches!(
                method,
                "login" | "logout" | "session" | "enroll" | "up" | "down"
            )
        {
            self.emit(json!({"type": "changed", "by": method}));
            self.last.lock().unwrap().clear(); // next tick reports afresh
        }
        r
    }

    fn subscribe(&self, _peer: Peer) -> Option<Receiver<Value>> {
        let (tx, rx) = sync_channel(64);
        self.subs.lock().unwrap().push(tx);
        Some(rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stalled_subscriber_does_not_accumulate_unbounded_events() {
        let cfg = serde_json::from_value(json!({"portal": "http://127.0.0.1", "allow_plain_http": true, "state_path": "/tmp/portti-agent-unused-state"})).unwrap();
        let agent = Agent::new(Client::new(cfg).unwrap());
        let peer = Peer { uid: 0, gid: 0 };
        let stalled = agent.subscribe(peer).unwrap();
        let active = agent.subscribe(peer).unwrap();
        for n in 0..1000 {
            agent.emit(json!({"sequence": n}));
            assert_eq!(active.try_recv().unwrap()["sequence"], n);
        }
        let queued = stalled.try_iter().count();
        assert!(
            queued < 1000,
            "a stalled subscriber must have a bounded queue"
        );
        assert!(matches!(
            stalled.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
        agent.emit(json!({"still_active": true}));
        assert_eq!(active.try_recv().unwrap()["still_active"], true);
    }
}
