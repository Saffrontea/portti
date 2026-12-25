//! Core against a fake portal (plain HTTP, `allow_plain_http`), through the
//! Rust API and through the C ABI.

use std::ffi::{CStr, CString};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use portti_client_core::device::{Device, Direct, Tunnel};
use portti_client_core::ffi::{
    portti_client_call, portti_client_free, portti_client_new, portti_core_version,
    portti_string_free,
};
use portti_client_core::tunnel_ops::{netd_dispatch, LocalTunnel, TunnelOps};
use portti_client_core::{net, wg};
use portti_client_core::{Client, Config, Kind};
use serde_json::{json, Value};

type Log = Arc<Mutex<Vec<String>>>;

/// A WireGuard backend that remembers what it was told.
struct FakeWg(Log, Arc<Mutex<Option<wg::Config>>>);

impl wg::Backend for FakeWg {
    fn kind(&self) -> &'static str {
        "fake-wg"
    }
    fn ensure(&self, ifname: &str) -> portti_client_core::Result<()> {
        self.0.lock().unwrap().push(format!("ensure {ifname}"));
        Ok(())
    }
    fn set(&self, ifname: &str, cfg: &wg::Config) -> portti_client_core::Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(format!("set {ifname} peers={}", cfg.peers.len()));
        *self.1.lock().unwrap() = Some(cfg.clone());
        Ok(())
    }
    fn get(&self, _: &str) -> portti_client_core::Result<Option<wg::Status>> {
        Ok(self.1.lock().unwrap().as_ref().map(|c| wg::Status {
            public_key: Some(c.private_key.public()),
            listen_port: None,
            peers: vec![],
        }))
    }
    fn destroy(&self, ifname: &str) -> portti_client_core::Result<()> {
        self.0.lock().unwrap().push(format!("destroy {ifname}"));
        *self.1.lock().unwrap() = None;
        Ok(())
    }
}

struct FakeNet(Log, Arc<Mutex<Option<String>>>, Option<&'static str>);

impl net::NetConfig for FakeNet {
    fn kind(&self) -> &'static str {
        "fake-net"
    }
    fn configure(
        &self,
        ifname: &str,
        addr: wg::Cidr,
        _peer: Option<std::net::IpAddr>,
    ) -> portti_client_core::Result<()> {
        self.0.lock().unwrap().push(format!("addr {ifname} {addr}"));
        Ok(())
    }
    fn default_gateway(&self) -> portti_client_core::Result<Option<String>> {
        Ok(self.1.lock().unwrap().clone())
    }
    fn set_default(&self, gw: &str) -> portti_client_core::Result<()> {
        self.0.lock().unwrap().push(format!("default {gw}"));
        *self.1.lock().unwrap() = Some(gw.to_string());
        Ok(())
    }
    fn host_route(&self, ip: &str, gw: Option<&str>) -> portti_client_core::Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(format!("host {ip} {}", gw.unwrap_or("remove")));
        if gw.is_some() && self.2 == Some(ip) {
            return Err(portti_client_core::Error::new(
                Kind::Io,
                "simulated host route failure",
            ));
        }
        Ok(())
    }
    fn set_dns(
        &self,
        _: &str,
        server: Option<&str>,
        _: &std::path::Path,
    ) -> portti_client_core::Result<()> {
        if server.is_none() && self.2 == Some("dns-once") {
            let mut log = self.0.lock().unwrap();
            let first = !log.iter().any(|line| line == "dns restore");
            log.push("dns restore".into());
            if first {
                return Err(portti_client_core::Error::new(
                    Kind::Io,
                    "transient DNS restore failure",
                ));
            }
        }
        if server.is_none() && self.2 == Some("dns") {
            return Err(portti_client_core::Error::new(
                Kind::Io,
                "simulated DNS restore failure",
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Portal {
    revoked: AtomicBool,
    refreshes: AtomicU64,
    exchanges: AtomicU64,
    session: Mutex<Option<u64>>, // expires_in of the current session
    enrolled_key: Mutex<Option<String>>,
    login_org: Mutex<Option<String>>, // org_id of the last password login
}

fn respond(s: &mut std::net::TcpStream, status: u16, body: &str) {
    let reason = if status < 300 { "OK" } else { "Err" };
    let _ = write!(s, "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
}

fn serve(p: Arc<Portal>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let mut s = conn.unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let (method, path) = {
                let mut it = line.split_whitespace();
                (
                    it.next().unwrap_or("").to_string(),
                    it.next().unwrap_or("").to_string(),
                )
            };
            let (mut len, mut auth, mut typ, mut ua) =
                (0usize, String::new(), String::new(), String::new());
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                let (k, v) = h.split_once(':').unwrap();
                match k.to_ascii_lowercase().as_str() {
                    "content-length" => len = v.trim().parse().unwrap(),
                    "authorization" => auth = v.trim().to_string(),
                    "x-subject-token-type" => typ = v.trim().to_string(),
                    "user-agent" => ua = v.trim().to_string(),
                    _ => {}
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let b: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            // every request of the core names it: anything else fails the test that made it
            if ua != portti_client_core::api::USER_AGENT {
                respond(
                    &mut s,
                    400,
                    &json!({ "error": format!("user agent {ua:?}") }).to_string(),
                );
                continue;
            }
            let idp = json!({"user":"u1","id_token":"idtok","token_type":"urn:portti:params:oauth:token-type:id_token","expires_in":900,"refresh_token":"rt1","refresh_expires_in":3600}).to_string();
            match (method.as_str(), path.as_str()) {
                ("POST", "/v1/idp/token") => {
                    let ok = match b["grant_type"].as_str() {
                        Some("password") => {
                            *p.login_org.lock().unwrap() =
                                b.get("org_id").and_then(|o| o.as_str()).map(str::to_string);
                            b["user"] == "alice" && b["password"] == "pw"
                        }
                        Some("refresh_token") => {
                            b["refresh_token"] == "rt1" && !p.revoked.load(Ordering::SeqCst) && {
                                p.refreshes.fetch_add(1, Ordering::SeqCst);
                                true
                            }
                        }
                        _ => false,
                    };
                    if ok {
                        respond(&mut s, 200, &idp)
                    } else {
                        respond(&mut s, 401, r#"{"error":"authentication failed"}"#)
                    }
                }
                ("POST", "/v1/session") => {
                    if auth == "Bearer idtok"
                        && typ == "urn:portti:params:oauth:token-type:id_token"
                    {
                        p.exchanges.fetch_add(1, Ordering::SeqCst);
                        *p.session.lock().unwrap() = Some(600);
                        respond(
                            &mut s,
                            200,
                            r#"{"user":"alice","level":"user","channel":"wg","expires_in":600}"#,
                        )
                    } else {
                        respond(&mut s, 401, r#"{"error":"identity token rejected"}"#)
                    }
                }
                ("GET", "/v1/session") => {
                    let body = match *p.session.lock().unwrap() {
                        Some(e) => {
                            json!({"channel":"wg","user":"alice","level":"user","expires_in":e,"needed":null})
                        }
                        None => {
                            json!({"channel":"wg","user":"alice","level":"device","expires_in":null,"needed":{"host":"github.com","at":1}})
                        }
                    };
                    respond(&mut s, 200, &body.to_string())
                }
                ("POST", "/v1/enroll") => {
                    let key_ok = b["public_key"].as_str().is_some_and(|k| k.len() == 44);
                    // the code is of org oaaa00000001 (ptctl refuses it to a client of another org)
                    let org_ok = b.get("org_id").is_none_or(|o| o == "oaaa00000001");
                    if b["code"] == "0123456789abcdef0123456789abcdef" && key_ok && org_ok {
                        *p.enrolled_key.lock().unwrap() =
                            b["public_key"].as_str().map(str::to_string);
                        respond(
                            &mut s,
                            200,
                            r#"{"org_id":"oaaa00000001","org_name":"Acme","user":"alice","address":"10.2.0.3/24","gateway":"10.2.0.1","endpoint":"10.1.0.1:51830","server_public_key":"fFeGxsIvOWAj/FdemF/b46R3ioixwFwzv4bkgroKqnA=","dns":"10.2.0.1","allowed_ips":"0.0.0.0/0"}"#,
                        )
                    } else if !org_ok {
                        respond(
                            &mut s,
                            403,
                            r#"{"error":"this enrollment code is for another org than this client's"}"#,
                        )
                    } else {
                        respond(
                            &mut s,
                            403,
                            r#"{"error":"invalid or expired enrollment code"}"#,
                        )
                    }
                }
                ("DELETE", "/v1/session") => {
                    *p.session.lock().unwrap() = None;
                    let _ = write!(s, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                }
                _ => respond(&mut s, 404, r#"{"error":"not found"}"#),
            }
        }
    });
    format!("http://{addr}")
}

fn config(base: &str, dir: &std::path::Path) -> Config {
    serde_json::from_value(
        json!({"portal": base, "state_path": dir.join("client.json"), "allow_plain_http": true}),
    )
    .unwrap()
}

#[test]
fn rust_api_flow() {
    let p = Arc::new(Portal::default());
    let base = serve(p.clone());
    let dir = tempdir();
    let now = Arc::new(AtomicU64::new(1_800_000_000));
    let n = now.clone();
    let c = Client::new(config(&base, &dir))
        .unwrap()
        .with_clock(move || n.load(Ordering::SeqCst));

    assert_eq!(c.session().unwrap_err().kind, Kind::LoginNeeded);
    assert_eq!(c.login("alice", "nope").unwrap_err().kind, Kind::Denied);
    c.login("alice", "pw").unwrap();
    assert_eq!(c.session().unwrap()["level"], "user");
    assert_eq!(p.exchanges.load(Ordering::SeqCst), 1);

    // close to the identity token's end: refreshed at the IdP before the exchange
    now.fetch_add(850, Ordering::SeqCst);
    c.session().unwrap();
    assert_eq!(p.refreshes.load(Ordering::SeqCst), 1);

    // tick: healthy -> ok; session gone -> renewed
    assert_eq!(c.tick(90).unwrap()["action"], "ok");
    *p.session.lock().unwrap() = None;
    assert_eq!(c.tick(90).unwrap()["action"], "renewed");

    // IdP revoked: state dropped, login_needed surfaced with the gateway's hint
    p.revoked.store(true, Ordering::SeqCst);
    now.fetch_add(900, Ordering::SeqCst);
    *p.session.lock().unwrap() = None;
    let t = c.tick(90).unwrap();
    assert_eq!(t["action"], "login_needed");
    assert_eq!(t["needed"]["host"], "github.com");
    assert!(!dir.join("client.json").exists(), "state must be dropped");

    // https is required unless explicitly allowed for tests
    let mut cfg = config(&base, &dir);
    cfg.allow_plain_http = false;
    assert_eq!(Client::new(cfg).err().unwrap().kind, Kind::Invalid);
}

#[cfg(unix)]
#[test]
fn state_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let p = Arc::new(Portal::default());
    let base = serve(p);
    let dir = tempdir();
    let c = Client::new(config(&base, &dir)).unwrap();
    c.login("alice", "pw").unwrap();
    let mode = std::fs::metadata(dir.join("client.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn c_abi() {
    let p = Arc::new(Portal::default());
    let base = serve(p);
    let dir = tempdir();
    unsafe {
        assert_eq!(
            CStr::from_ptr(portti_core_version()).to_str().unwrap(),
            env!("CARGO_PKG_VERSION")
        );

        let mut err = std::ptr::null_mut();
        let bad = CString::new(r#"{"portal":"x"}"#).unwrap();
        assert!(portti_client_new(bad.as_ptr(), &mut err).is_null());
        let e: Value = serde_json::from_str(CStr::from_ptr(err).to_str().unwrap()).unwrap();
        assert_eq!(e["error"]["kind"], "invalid");
        portti_string_free(err);

        let cfg = CString::new(serde_json::to_string(&json!({"portal": base, "state_path": dir.join("c.json"), "allow_plain_http": true})).unwrap()).unwrap();
        let c = portti_client_new(cfg.as_ptr(), std::ptr::null_mut());
        assert!(!c.is_null());
        let call = |m: &str, a: Option<&str>| -> Value {
            let m = CString::new(m).unwrap();
            let a = a.map(|a| CString::new(a).unwrap());
            let r = portti_client_call(
                c,
                m.as_ptr(),
                a.as_ref().map_or(std::ptr::null(), |a| a.as_ptr()),
            );
            let v = serde_json::from_str(CStr::from_ptr(r).to_str().unwrap()).unwrap();
            portti_string_free(r);
            v
        };
        assert_eq!(call("session", None)["error"]["kind"], "login_needed");
        assert_eq!(
            call("login", Some(r#"{"user":"alice","password":"pw"}"#))["ok"]["user"],
            "alice"
        );
        assert_eq!(call("session", None)["ok"]["level"], "user");
        assert_eq!(call("status", None)["ok"]["local"]["user"], "alice");
        assert_eq!(call("nope", None)["error"]["kind"], "invalid");
        assert_eq!(call("login", Some("{not json"))["error"]["kind"], "invalid");
        assert_eq!(
            call("login", Some(r#"{"user":"alice"}"#))["error"]["kind"],
            "invalid"
        );
        assert_eq!(call("logout", None)["ok"]["logged_out"], true);
        portti_client_free(c);
        // a NULL handle is an error envelope, not a crash
        let r = portti_client_call(std::ptr::null(), c"status".as_ptr(), std::ptr::null());
        assert!(!r.is_null());
        let v: Value = serde_json::from_str(CStr::from_ptr(r).to_str().unwrap()).unwrap();
        assert_eq!(v["error"]["kind"], "invalid");
        portti_string_free(r);
    }
}

fn tempdir() -> std::path::PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    loop {
        let d = std::env::temp_dir().join(format!(
            "portti-core-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        match std::fs::create_dir(&d) {
            Ok(()) => return d,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("create test directory: {e}"),
        }
    }
}

#[test]
fn enrollment() {
    let p = Arc::new(Portal::default());
    let base = serve(p.clone());
    let dir = tempdir();
    let log: Log = Default::default();
    let applied = Arc::new(Mutex::new(None));
    let route = Arc::new(Mutex::new(Some("10.1.0.1".to_string())));
    let tunnel = Tunnel {
        ifname: "wg0".into(),
        wg: Some(Box::new(FakeWg(log.clone(), applied.clone()))),
        net: Box::new(FakeNet(log.clone(), route.clone(), None)),
        prev_route: dir.join("prev-default"),
    };
    let c = Client::new(config(&base, &dir))
        .unwrap()
        .with_tunnel(Box::new(LocalTunnel::new(dir.join("netd"), tunnel)));

    assert_eq!(
        c.device().unwrap_err().kind,
        Kind::Invalid,
        "not enrolled yet"
    );
    assert_eq!(
        c.enroll("not-a-code", true).unwrap_err().kind,
        Kind::Invalid
    );
    assert_eq!(
        c.enroll("ffffffffffffffffffffffffffffffff", true)
            .unwrap_err()
            .kind,
        Kind::Denied
    );
    assert!(log.lock().unwrap().is_empty(), "no tunnel on failure");

    let r = c.enroll("0123456789abcdef0123456789abcdef", true).unwrap();
    assert_eq!(r["device"]["address"], "10.2.0.3/24");
    assert_eq!(r["tunnel"]["backend"], "fake-wg");
    // only the public key travelled; the backend got the matching private key
    let sent = p.enrolled_key.lock().unwrap().clone().unwrap();
    assert_eq!(r["device"]["public_key"], sent);
    assert!(
        r["device"].get("private_key").is_none(),
        "private key must not be shown"
    );
    let cfg = applied.lock().unwrap().clone().unwrap();
    assert_eq!(cfg.private_key.public().to_base64(), sent);
    assert_eq!(
        cfg.peers[0].public_key.to_base64(),
        "fFeGxsIvOWAj/FdemF/b46R3ioixwFwzv4bkgroKqnA="
    );
    assert_eq!(cfg.peers[0].endpoint.unwrap().to_string(), "10.1.0.1:51830");
    assert_eq!(cfg.peers[0].allowed_ips[0].to_string(), "0.0.0.0/0");
    assert_eq!(cfg.peers[0].persistent_keepalive, Some(25));
    assert_eq!(
        *log.lock().unwrap(),
        [
            "ensure wg0",
            "set wg0 peers=1",
            "addr wg0 10.2.0.3/24",
            "default 10.2.0.1"
        ]
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("prev-default"))
            .unwrap()
            .trim(),
        "10.1.0.1"
    );

    // the agent side keeps no private key; the tunnel side keeps it 0600
    let saved: Value =
        serde_json::from_slice(&std::fs::read(dir.join("device.json")).unwrap()).unwrap();
    assert_eq!(saved["public_key"], sent);
    assert!(saved.get("private_key").is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(dir.join("netd/wg.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    assert_eq!(
        (saved["org_id"].as_str(), saved["org_name"].as_str()),
        (Some("oaaa00000001"), Some("Acme"))
    );
    // logins name the enrolled org
    c.login("alice", "pw").unwrap();
    assert_eq!(p.login_org.lock().unwrap().as_deref(), Some("oaaa00000001"));

    let d = c.device().unwrap();
    assert!(d["device"].get("private_key").is_none());
    assert_eq!(d["tunnel"]["wg"]["public_key"], sent);

    // a refused enrollment (a wrong code, another org's code) leaves the
    // device's key alone: the tunnel still comes up with it
    let key0 = std::fs::read_to_string(dir.join("netd/wg.key")).unwrap();
    assert_eq!(
        c.enroll("ffffffffffffffffffffffffffffffff", true)
            .unwrap_err()
            .kind,
        Kind::Denied
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("netd/wg.key")).unwrap(),
        key0,
        "key replaced by a refused enrollment"
    );
    c.up().unwrap();
    // a successful re-enrollment makes the new key the device's
    let r2 = c.enroll("0123456789abcdef0123456789abcdef", true).unwrap();
    assert_ne!(
        std::fs::read_to_string(dir.join("netd/wg.key")).unwrap(),
        key0
    );
    assert!(!dir.join("netd/wg.key.pending").exists());
    assert_eq!(
        applied
            .lock()
            .unwrap()
            .clone()
            .unwrap()
            .private_key
            .public()
            .to_base64(),
        r2["device"]["public_key"].as_str().unwrap()
    );
    let n = log.lock().unwrap().len();

    // down: interface gone, previous default route back
    c.down().unwrap();
    assert_eq!(
        log.lock().unwrap()[n..],
        ["destroy wg0", "default 10.1.0.1"]
    );
    assert_eq!(c.device().unwrap()["tunnel"]["up"], false);
}

/// The whole privilege-separated chain in one process:
/// FFI (remote mode) → agent socket → Agent(Client) → netd socket → LocalTunnel(fake wg/net).
#[cfg(unix)]
/// A client installed for one org (its id fixed) refuses other orgs' codes
/// (ptctl refuses them too) and names its org on login before enrolling.
#[test]
fn installed_org() {
    let p = Arc::new(Portal::default());
    let base = serve(p.clone());
    let fake = |dir: &std::path::Path| {
        let log = Arc::new(Mutex::new(Vec::new()));
        Tunnel {
            ifname: "wg0".into(),
            wg: Some(Box::new(FakeWg(log.clone(), Arc::new(Mutex::new(None))))),
            net: Box::new(FakeNet(log, Arc::new(Mutex::new(None)), None)),
            prev_route: dir.join("prev-default"),
        }
    };
    let cfg = |dir: &std::path::Path, org: &str| -> Config {
        serde_json::from_value(json!({"portal": base, "state_path": dir.join("client.json"), "allow_plain_http": true, "org_id": org})).unwrap()
    };
    assert!(
        Client::new(cfg(&tempdir(), "Acme Corp")).is_err(),
        "org names are not org ids"
    );

    let dir = tempdir();
    let c = Client::new(cfg(&dir, "obbb00000002"))
        .unwrap()
        .with_tunnel(Box::new(LocalTunnel::new(dir.join("netd"), fake(&dir))));
    assert_eq!(
        c.enroll("0123456789abcdef0123456789abcdef", true)
            .unwrap_err()
            .kind,
        Kind::Denied,
        "a code of another org"
    );
    assert!(!dir.join("device.json").exists());
    c.login("alice", "pw").unwrap();
    assert_eq!(p.login_org.lock().unwrap().as_deref(), Some("obbb00000002"));
    assert_eq!(c.status().unwrap()["installed_org"], "obbb00000002");

    let dir = tempdir();
    let c = Client::new(cfg(&dir, "oaaa00000001"))
        .unwrap()
        .with_tunnel(Box::new(LocalTunnel::new(dir.join("netd"), fake(&dir))));
    let r = c.enroll("0123456789abcdef0123456789abcdef", false).unwrap();
    assert_eq!(r["device"]["org_id"], "oaaa00000001");
    assert_eq!(c.status().unwrap()["enrolled_org"]["name"], "Acme");
}

#[test]
fn privilege_separation_over_ipc() {
    use portti_client_core::agent::Agent;
    use portti_client_core::ipc::{self, Handler, Peer};

    struct Netd(LocalTunnel, Log);
    impl Handler for Netd {
        fn call(&self, _: Peer, method: &str, args: &Value) -> portti_client_core::Result<Value> {
            self.1.lock().unwrap().push(format!("netd {method}"));
            netd_dispatch(&self.0, method, args)
        }
    }

    let p = Arc::new(Portal::default());
    let base = serve(p.clone());
    let dir = tempdir();
    let log: Log = Default::default();
    let applied = Arc::new(Mutex::new(None));
    let tunnel = Tunnel {
        ifname: "wg0".into(),
        wg: Some(Box::new(FakeWg(log.clone(), applied.clone()))),
        net: Box::new(FakeNet(log.clone(), Arc::new(Mutex::new(None)), None)),
        prev_route: dir.join("prev-default"),
    };
    let me = unsafe { libc::getuid() };
    let only_me = Arc::new(move |p: Peer| p.uid == me);

    // netd
    let netd_sock = dir.join("netd.sock");
    let l = ipc::listen(&netd_sock, 0o600).unwrap();
    let netd: Arc<dyn Handler> = Arc::new(Netd(
        LocalTunnel::new(dir.join("netd"), tunnel),
        log.clone(),
    ));
    let a = only_me.clone();
    std::thread::spawn(move || ipc::serve(l, netd, a));

    // agent (its tunnel operations go to netd)
    let mut cfg = config(&base, &dir.join("agent"));
    cfg.netd_socket = Some(netd_sock.display().to_string());
    let agent = Agent::new(Client::new(cfg).unwrap());
    let agent_sock = dir.join("agent.sock");
    let l = ipc::listen(&agent_sock, 0o600).unwrap();
    let h: Arc<dyn Handler> = agent.clone();
    std::thread::spawn(move || ipc::serve(l, h, only_me));

    // a front end through the FFI, remote mode
    unsafe {
        let cfg = CString::new(json!({"agent_socket": agent_sock}).to_string()).unwrap();
        let mut err = std::ptr::null_mut();
        let c = portti_client_new(cfg.as_ptr(), &mut err);
        assert!(!c.is_null(), "remote client");
        let call = |m: &str, a: &str| -> Value {
            let (m, a) = (CString::new(m).unwrap(), CString::new(a).unwrap());
            let r = portti_client_call(c, m.as_ptr(), a.as_ptr());
            let v = serde_json::from_str(CStr::from_ptr(r).to_str().unwrap()).unwrap();
            portti_string_free(r);
            v
        };
        assert_eq!(
            call("next_event", r#"{"timeout_ms": 20}"#)["ok"]["event"],
            Value::Null,
            "subscribed, nothing yet"
        );

        let r = call("enroll", r#"{"code":"0123456789abcdef0123456789abcdef"}"#);
        assert_eq!(r["ok"]["device"]["address"], "10.2.0.3/24", "{r}");
        // keygen and apply happened in netd; the key never came over
        let l = log.lock().unwrap().clone();
        assert_eq!(
            l[..2],
            ["netd keygen", "netd apply"],
            "key made in netd first, then applied there"
        );
        assert!(
            l.contains(&"netd apply".to_string()) && l.contains(&"set wg0 peers=1".to_string()),
            "{l:?}"
        );
        let sent = p.enrolled_key.lock().unwrap().clone().unwrap();
        assert_eq!(
            applied
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .private_key
                .public()
                .to_base64(),
            sent
        );
        assert!(
            !std::fs::read_to_string(dir.join("agent/device.json"))
                .unwrap()
                .contains("private"),
            "agent holds no private key"
        );
        assert!(dir.join("netd/wg.key").exists());

        // the agent told the front end something changed
        assert_eq!(
            call("next_event", r#"{"timeout_ms": 2000}"#)["ok"]["event"]["by"],
            "enroll"
        );

        // login through the agent, then the agent's own keep-alive step
        assert_eq!(
            call("login", r#"{"user":"alice","password":"pw"}"#)["ok"]["user"],
            "alice"
        );
        assert_eq!(
            call("next_event", r#"{"timeout_ms": 2000}"#)["ok"]["event"]["by"],
            "login"
        );
        agent.step(90);
        let ev = call("next_event", r#"{"timeout_ms": 2000}"#);
        assert_eq!(ev["ok"]["event"]["type"], "tick", "{ev}");
        assert_eq!(call("device", "{}")["ok"]["tunnel"]["key"], sent);
        assert_eq!(call("down", "{}")["ok"]["down"], true);
        portti_client_free(c);

        // no agent: the remote client fails early
        let bad = CString::new(json!({"agent_socket": dir.join("nope.sock")}).to_string()).unwrap();
        assert!(portti_client_new(bad.as_ptr(), &mut err).is_null());
        portti_string_free(err);
    }
}

#[test]
fn reenrollment_replaces_direct_config_only_on_success() {
    let dir = tempdir();
    let log: Log = Default::default();
    let applied = Arc::new(Mutex::new(None));
    let tunnel = Tunnel {
        ifname: "wg0".into(),
        wg: Some(Box::new(FakeWg(log.clone(), applied.clone()))),
        net: Box::new(FakeNet(
            log,
            Arc::new(Mutex::new(Some("10.1.0.1".into()))),
            None,
        )),
        prev_route: dir.join("prev-default"),
    };
    let t = LocalTunnel::new(&dir, tunnel);
    let first = Device {
        org_id: "oaaa".into(),
        org_name: "A".into(),
        user: "alice".into(),
        address: "10.2.0.3/24".into(),
        gateway: "10.2.0.1".into(),
        endpoint: "10.1.0.1:51830".into(),
        server_public_key: wg::Key([3; 32]).to_base64(),
        dns: String::new(),
        allowed_ips: "0.0.0.0/0".into(),
        public_key: t.keygen(true).unwrap(),
        default_route: true,
    };
    t.apply(&first).unwrap();
    let direct: Direct = serde_json::from_value(json!({
        "version": "old", "role": "device", "dns": "10.2.0.1",
        "peers": [{"public_key": wg::Key([4; 32]).to_base64(), "endpoint": "10.1.0.5:50000",
                   "allowed_ips": ["10.4.0.10/32"], "keepalive": 5}]
    }))
    .unwrap();
    t.set_direct(&direct).unwrap();
    t.reapply().unwrap();
    assert_eq!(applied.lock().unwrap().as_ref().unwrap().peers.len(), 2);
    let old_key = std::fs::read(dir.join("wg.key")).unwrap();
    let old_saved = std::fs::read(dir.join("tunnel.json")).unwrap();
    let mut second = first.clone();
    second.public_key = t.keygen(true).unwrap();
    second.org_id = "obbb".into();
    second.endpoint = "invalid".into();
    assert!(t.apply(&second).is_err());
    assert_eq!(
        std::fs::read(dir.join("wg.key")).unwrap(),
        old_key,
        "failed apply must keep the working key"
    );
    assert_eq!(std::fs::read(dir.join("tunnel.json")).unwrap(), old_saved);
    t.reapply().unwrap();
    second.endpoint = "10.1.0.1:51831".into();
    t.apply(&second).unwrap();
    assert_eq!(
        applied.lock().unwrap().as_ref().unwrap().peers.len(),
        1,
        "new enrollment must not inherit the old direct peers"
    );
    let saved: Value =
        serde_json::from_slice(&std::fs::read(dir.join("tunnel.json")).unwrap()).unwrap();
    assert_eq!(saved["direct"]["peers"], json!([]));
    assert_eq!(saved["direct"]["dns"], "");
    assert_eq!(saved["paths"], json!({}));
    assert!(!dir.join("wg.key.pending").exists());
}

#[test]
fn tunnel_restores_underlay_after_gateway_change_and_down() {
    let dir = tempdir();
    let log: Log = Default::default();
    let route = Arc::new(Mutex::new(Some("192.0.2.1".into())));
    let tunnel = Tunnel {
        ifname: "wg0".into(),
        wg: Some(Box::new(FakeWg(log.clone(), Arc::new(Mutex::new(None))))),
        net: Box::new(FakeNet(log.clone(), route.clone(), Some("203.0.113.9"))),
        prev_route: dir.join("prev-default"),
    };
    let key = wg::Key([2; 32]);
    let mut d = Device {
        org_id: "oaaa".into(),
        org_name: "A".into(),
        user: "alice".into(),
        address: "10.2.0.3/24".into(),
        gateway: "10.2.0.1".into(),
        endpoint: "192.0.2.5:51830".into(),
        server_public_key: wg::Key([3; 32]).to_base64(),
        dns: String::new(),
        allowed_ips: "0.0.0.0/0".into(),
        public_key: key.public().to_base64(),
        default_route: true,
    };
    let direct: Direct = serde_json::from_value(json!({
        "version": "one", "role": "device",
        "peers": [{"public_key": wg::Key([4; 32]).to_base64(), "endpoint": "198.51.100.5:50000",
                   "allowed_ips": ["10.4.0.10/32"]}]
    }))
    .unwrap();
    tunnel.up_with(&d, &key, &direct).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("prev-default"))
            .unwrap()
            .trim(),
        "192.0.2.1"
    );
    d.gateway = "10.3.0.1".into();
    d.address = "10.3.0.3/24".into();
    tunnel.up_with(&d, &key, &direct).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("prev-default"))
            .unwrap()
            .trim(),
        "192.0.2.1",
        "the old tunnel gateway must not replace the underlay"
    );
    tunnel.down().unwrap();
    assert_eq!(route.lock().unwrap().as_deref(), Some("192.0.2.1"));
    assert!(log
        .lock()
        .unwrap()
        .iter()
        .any(|line| line == "host 198.51.100.5 remove"));
    assert!(!dir.join("prev-default").exists());
    assert!(!dir.join("direct-routes").exists());

    // Switching to a connector restores the device's underlay too.
    tunnel.up_with(&d, &key, &direct).unwrap();
    d.default_route = false;
    tunnel.up_with(&d, &key, &Direct::default()).unwrap();
    assert_eq!(route.lock().unwrap().as_deref(), Some("192.0.2.1"));
    assert!(!dir.join("direct-routes").exists());
    assert!(!dir.join("prev-default").exists());
    tunnel.down().unwrap();
    d.default_route = true;

    // A second connection can be on a different underlay.
    *route.lock().unwrap() = Some("192.0.2.254".into());
    tunnel.up_with(&d, &key, &direct).unwrap();
    tunnel.down().unwrap();
    assert_eq!(route.lock().unwrap().as_deref(), Some("192.0.2.254"));

    // If setting a later route fails, down can still remove the routes
    // installed earlier in the same update.
    let mut failed = direct.clone();
    failed.peers[0].relay = "203.0.113.9:50001".into();
    log.lock().unwrap().clear();
    assert!(tunnel.up_with(&d, &key, &failed).is_err());
    assert!(std::fs::read_to_string(dir.join("direct-routes"))
        .unwrap()
        .contains("198.51.100.5"));
    tunnel.down().unwrap();
    assert!(log
        .lock()
        .unwrap()
        .iter()
        .any(|line| line == "host 198.51.100.5 remove"));
    assert!(!dir.join("direct-routes").exists());
    assert_eq!(route.lock().unwrap().as_deref(), Some("192.0.2.254"));
}

#[test]
fn down_reports_dns_failure_after_restoring_underlay() {
    let dir = tempdir();
    let log: Log = Default::default();
    let route = Arc::new(Mutex::new(Some("10.2.0.1".into())));
    let tunnel = Tunnel {
        ifname: "wg0".into(),
        wg: Some(Box::new(FakeWg(log.clone(), Arc::new(Mutex::new(None))))),
        net: Box::new(FakeNet(log, route.clone(), Some("dns"))),
        prev_route: dir.join("prev-default"),
    };
    std::fs::write(&tunnel.prev_route, "192.0.2.1").unwrap();
    let error = tunnel.down().unwrap_err();
    assert!(error.to_string().contains("simulated DNS restore failure"));
    assert_eq!(route.lock().unwrap().as_deref(), Some("192.0.2.1"));
    assert!(!tunnel.prev_route.exists());
}

#[cfg(unix)]
#[test]
fn second_netd_refuses_a_locked_state_dir() {
    use std::os::fd::AsRawFd;
    let dir = tempdir();
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("netd.lock"))
        .unwrap();
    // SAFETY: the file descriptor remains owned here until after the child exits.
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_portti-netd"))
        .arg("--dir")
        .arg(&dir)
        .arg("--socket")
        .arg(dir.join("netd.sock"))
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "a second netd must not run while one owns the state"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("another portti-netd is running"));
    assert!(!dir.join("wg.key").exists());
}

#[test]
fn invalid_gateway_does_not_mutate_tunnel_or_recovery_state() {
    let dir = tempdir();
    let log: Log = Default::default();
    let applied = Arc::new(Mutex::new(None));
    let route = Arc::new(Mutex::new(Some("192.0.2.1".into())));
    let tunnel = Tunnel {
        ifname: "wg0".into(),
        wg: Some(Box::new(FakeWg(log.clone(), applied.clone()))),
        net: Box::new(FakeNet(log.clone(), route.clone(), None)),
        prev_route: dir.join("prev-default"),
    };
    let key = wg::Key([2; 32]);
    let mut device = Device {
        org_id: "oaaa".into(),
        org_name: "A".into(),
        user: "alice".into(),
        address: "10.2.0.3/24".into(),
        gateway: "10.2.0.1".into(),
        endpoint: "192.0.2.5:51830".into(),
        server_public_key: wg::Key([3; 32]).to_base64(),
        dns: String::new(),
        allowed_ips: "0.0.0.0/0".into(),
        public_key: key.public().to_base64(),
        default_route: true,
    };
    tunnel.up(&device, &key).unwrap();
    let before = applied.lock().unwrap().clone();
    let recovery = std::fs::read(&tunnel.prev_route).unwrap();
    log.lock().unwrap().clear();
    device.gateway = "not-an-ip".into();
    device.endpoint = "192.0.2.6:51830".into();
    assert!(portti_client_core::device::check_device(&device).is_err());
    assert!(tunnel.up(&device, &key).is_err());
    assert!(log.lock().unwrap().is_empty());
    assert_eq!(*applied.lock().unwrap(), before);
    assert_eq!(route.lock().unwrap().as_deref(), Some("10.2.0.1"));
    assert_eq!(std::fs::read(&tunnel.prev_route).unwrap(), recovery);
    device.gateway = "2001:db8::1".into();
    assert!(tunnel.up(&device, &key).is_err());
    assert!(log.lock().unwrap().is_empty());
    assert_eq!(*applied.lock().unwrap(), before);
    assert_eq!(std::fs::read(&tunnel.prev_route).unwrap(), recovery);
}

#[test]
fn connector_transition_retries_dns_after_route_was_restored() {
    let dir = tempdir();
    let log: Log = Default::default();
    let route = Arc::new(Mutex::new(Some("192.0.2.1".into())));
    let tunnel = Tunnel {
        ifname: "wg0".into(),
        wg: Some(Box::new(FakeWg(log.clone(), Arc::new(Mutex::new(None))))),
        net: Box::new(FakeNet(log.clone(), route.clone(), Some("dns-once"))),
        prev_route: dir.join("prev-default"),
    };
    let key = wg::Key([2; 32]);
    let mut device = Device {
        org_id: "oaaa".into(),
        org_name: "A".into(),
        user: "alice".into(),
        address: "10.2.0.3/24".into(),
        gateway: "10.2.0.1".into(),
        endpoint: "192.0.2.5:51830".into(),
        server_public_key: wg::Key([3; 32]).to_base64(),
        dns: String::new(),
        allowed_ips: "0.0.0.0/0".into(),
        public_key: key.public().to_base64(),
        default_route: true,
    };
    let direct = Direct {
        dns: "10.2.0.1".into(),
        ..Default::default()
    };
    tunnel.up_with(&device, &key, &direct).unwrap();
    device.default_route = false;
    assert!(tunnel.up(&device, &key).is_err());
    assert!(!tunnel.prev_route.exists());
    assert_eq!(route.lock().unwrap().as_deref(), Some("192.0.2.1"));
    tunnel.up(&device, &key).unwrap();
    assert_eq!(
        log.lock()
            .unwrap()
            .iter()
            .filter(|line| *line == "dns restore")
            .count(),
        2,
        "the retry must restore DNS even after the default route backup was removed"
    );
}
