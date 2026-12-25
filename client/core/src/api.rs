//! Talking to the gateway portal: native IdP, token exchange, session status.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::device::{self, Device, DeviceStore, Tunnel};
use crate::ipc::IpcClient;
use crate::state::{FileStore, SecretStore, State};
use crate::tunnel_ops::{LocalTunnel, NetdTunnel, TunnelOps};
use crate::{Error, Kind, Result};

/// What the client core sends as User-Agent (to ptctl, ptauth through the portal, ptorg).
pub const USER_AGENT: &str = concat!("portti-client/", env!("CARGO_PKG_VERSION"));

pub const TOKEN_TYPE_NATIVE_ID: &str = "urn:portti:params:oauth:token-type:id_token";
/// Refresh the identity token when less than this is left.
const ID_MARGIN: u64 = 60;

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Portal host ("login.portti") or full base URL.
    pub portal: String,
    /// PEM of the portti root CA (or `ca_path`). The portal must verify against it.
    #[serde(default)]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub ca_path: Option<String>,
    /// Where the IdP tokens are kept (FileStore).
    pub state_path: String,
    /// Where the enrolled device (incl. its private key) is kept; default:
    /// `device.json` next to `state_path`.
    #[serde(default)]
    pub device_path: Option<String>,
    /// portti-netd's socket: tunnel operations go there (privilege separation).
    /// Unset = in-process (embedded core, tests, single-process platforms).
    #[serde(default)]
    pub netd_socket: Option<String>,
    /// Tunnel interface name (in-process mode).
    #[serde(default = "default_wg_if")]
    pub wg_if: String,
    /// The org this client is installed for (its id, fixed at install):
    /// enrollment codes of another org are refused, and logins name it.
    /// Unset = whatever org the enrollment code is for.
    #[serde(default)]
    pub org_id: Option<String>,
    /// Tests only: allow an `http://` portal.
    #[serde(default)]
    pub allow_plain_http: bool,
}

fn default_wg_if() -> String {
    "wg0".into()
}

pub struct Client {
    base: String,
    org_id: Option<String>,
    agent: ureq::Agent,
    /// TLS settings, to build an agent that reaches the portal through the tunnel.
    tls: Option<Arc<rustls::ClientConfig>>,
    store: Box<dyn SecretStore>,
    devices: DeviceStore,
    tunnel: Box<dyn TunnelOps>,
    now: Box<dyn Fn() -> u64 + Send + Sync>,
    /// Serializes token refresh / state writes.
    lock: Mutex<()>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// rustls under ureq. ureq's own glue (its "tls" feature) would force
/// rustls's ring provider into the build; this one uses whatever provider the
/// config was built with. rustls 0.23 reads a close_notify as Ok(0) and a
/// TCP close without one as an error by itself.
struct Tls(Arc<rustls::ClientConfig>);

struct TlsStream(rustls::StreamOwned<rustls::ClientConnection, Box<dyn ureq::ReadWrite>>);

impl std::fmt::Debug for TlsStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsStream")
            .field("io", self.0.get_ref())
            .finish()
    }
}

impl std::io::Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl std::io::Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl ureq::ReadWrite for TlsStream {
    fn socket(&self) -> Option<&std::net::TcpStream> {
        self.0.get_ref().socket()
    }
}

impl ureq::TlsConnector for Tls {
    fn connect(
        &self,
        dns_name: &str,
        mut io: Box<dyn ureq::ReadWrite>,
    ) -> std::result::Result<Box<dyn ureq::ReadWrite>, ureq::Error> {
        let bad = |what: &str, e: &dyn std::fmt::Display| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{what}: {e}"))
        };
        let name = dns_name.trim_start_matches('[').trim_end_matches(']'); // IPv6 literals come bracketed
        let sni = rustls::pki_types::ServerName::try_from(name)
            .map_err(|e| bad("TLS server name", &e))?
            .to_owned();
        let mut conn =
            rustls::ClientConnection::new(self.0.clone(), sni).map_err(|e| bad("TLS", &e))?;
        conn.complete_io(&mut io)?; // the handshake, as ureq's glue does
        Ok(Box::new(TlsStream(rustls::StreamOwned::new(conn, io))))
    }
}

fn tls_config(pem: &str) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut pem.as_bytes()) {
        let c = c.map_err(|e| Error::new(Kind::Invalid, format!("CA PEM: {e}")))?;
        roots
            .add(c)
            .map_err(|e| Error::new(Kind::Invalid, format!("CA: {e}")))?;
    }
    if roots.is_empty() {
        return Err(Error::new(Kind::Invalid, "CA PEM has no certificate"));
    }
    // aws-lc-rs: its defaults offer X25519MLKEM768 first (post-quantum), as
    // the gateway's OpenSSL does
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::new(Kind::Invalid, e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

impl Client {
    pub fn new(cfg: Config) -> Result<Client> {
        let candidate = if cfg.portal.contains("://") {
            cfg.portal.clone()
        } else {
            format!("https://{}", cfg.portal)
        };
        let url = ureq::get(&candidate)
            .request_url()
            .map_err(|e| Error::new(Kind::Invalid, format!("portal URL: {e}")))?;
        match url.scheme() {
            "https" => {}
            "http" if cfg.allow_plain_http => {}
            _ => {
                return Err(Error::new(
                    Kind::Invalid,
                    "portal must be https (http requires allow_plain_http)",
                ))
            }
        }
        let base = url.as_url().as_str().trim_end_matches('/').to_string();
        let mut b = ureq::AgentBuilder::new()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(20))
            .redirects(0);
        let mut tls = None;
        if base.starts_with("https://") {
            let pem = match (&cfg.ca_pem, &cfg.ca_path) {
                (Some(p), _) => p.clone(),
                (None, Some(path)) => std::fs::read_to_string(path)
                    .map_err(|e| Error::new(Kind::Invalid, format!("{path}: {e}")))?,
                (None, None) => {
                    return Err(Error::new(Kind::Invalid, "ca_pem or ca_path is required"))
                }
            };
            let t = Arc::new(tls_config(&pem)?);
            tls = Some(t.clone());
            b = b.tls_connector(Arc::new(Tls(t)));
        }
        let state_path = std::path::PathBuf::from(&cfg.state_path);
        let dir = state_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        let device_path = cfg
            .device_path
            .clone()
            .map(Into::into)
            .unwrap_or_else(|| dir.join("device.json"));
        if cfg.wg_if.is_empty()
            || cfg.wg_if.len() > 15
            || !cfg.wg_if.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(Error::new(Kind::Invalid, "wg_if: 1-15 alphanumerics"));
        }
        if let Some(o) = &cfg.org_id {
            if !device::valid_org_id(o) {
                return Err(Error::new(
                    Kind::Invalid,
                    "org_id: an org id (lower-case letters, digits, - and _; 3-64)",
                ));
            }
        }
        Ok(Client {
            base,
            org_id: cfg.org_id.clone(),
            agent: b.build(),
            tls,
            store: Box::new(FileStore { path: state_path }),
            devices: DeviceStore { path: device_path },
            tunnel: match &cfg.netd_socket {
                Some(sock) => Box::new(NetdTunnel {
                    ipc: IpcClient::new(sock),
                }),
                None => Box::new(LocalTunnel::new(
                    dir.clone(),
                    Tunnel::platform(&cfg.wg_if, dir),
                )),
            },
            now: Box::new(unix_now),
            lock: Mutex::new(()),
        })
    }

    /// Tests / embedders: different tunnel operations.
    pub fn with_tunnel(mut self, t: Box<dyn TunnelOps>) -> Self {
        self.tunnel = t;
        self
    }

    /// Tests: a fixed clock.
    pub fn with_clock(mut self, now: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.now = Box::new(now);
        self
    }

    // ---- HTTP ----

    fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        headers: &[(&str, &str)],
    ) -> Result<(u16, Value)> {
        let mut req = self.agent.request(method, &format!("{}{path}", self.base));
        for (k, v) in headers {
            req = req.set(k, v);
        }
        let res = match body {
            Some(b) => req
                .set("Content-Type", "application/json")
                .send_string(&b.to_string()),
            None => req.call(),
        };
        let resp = match res {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(Error::new(Kind::Unavailable, e.to_string())),
        };
        let status = resp.status();
        let text = resp
            .into_string()
            .map_err(|e| Error::new(Kind::Unavailable, e.to_string()))?;
        let v = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        Ok((status, v))
    }

    /// Like `call`, but the portal's name resolves to the gateway's tunnel
    /// address, so the request travels inside the tunnel and the gateway can
    /// tell which WireGuard peer is asking (a connector's normal route to the
    /// portal is the public side). TLS is still verified for the portal name.
    fn call_via_tunnel(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value)> {
        let url = self
            .agent
            .request(method, &format!("{}{path}", self.base))
            .request_url()
            .map_err(|e| Error::new(Kind::Invalid, format!("portal URL: {e}")))?;
        let host = url.host().trim_start_matches('[').trim_end_matches(']');
        let Some(d) = self
            .devices
            .load()?
            .filter(|_| host.parse::<std::net::IpAddr>().is_err())
        else {
            return self.call(method, path, body, &[]); // portal given by address: nothing to re-resolve
        };
        let gw: std::net::IpAddr = d
            .gateway
            .parse()
            .map_err(|_| Error::new(Kind::Invalid, "device gateway"))?;
        let port = url
            .as_url()
            .port_or_known_default()
            .ok_or_else(|| Error::new(Kind::Invalid, "portal URL has no supported port"))?;
        let mut b = ureq::AgentBuilder::new()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(20))
            .redirects(0)
            .resolver(
                move |_: &str| -> std::io::Result<Vec<std::net::SocketAddr>> {
                    Ok(vec![std::net::SocketAddr::new(gw, port)])
                },
            );
        if let Some(t) = &self.tls {
            b = b.tls_connector(Arc::new(Tls(t.clone())));
        }
        let req = b.build().request(method, &format!("{}{path}", self.base));
        let res = match body {
            Some(v) => req
                .set("Content-Type", "application/json")
                .send_string(&v.to_string()),
            None => req.call(),
        };
        let resp = match res {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(Error::new(Kind::Unavailable, e.to_string())),
        };
        let status = resp.status();
        let text = resp
            .into_string()
            .map_err(|e| Error::new(Kind::Unavailable, e.to_string()))?;
        Ok((
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        ))
    }

    fn failure(status: u16, v: &Value, what: &str) -> Error {
        let msg = v
            .get("error")
            .and_then(|e| e.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| v.to_string());
        let kind = match status {
            401 | 403 => Kind::Denied,
            429 => Kind::Throttled,
            400 => Kind::Invalid,
            _ => Kind::Unavailable,
        };
        Error::new(kind, format!("{what}: {status}: {msg}"))
    }

    // ---- IdP ----

    fn store_idp(&self, user: &str, v: &Value) -> Result<State> {
        let now = (self.now)();
        let g = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let expires = |k: &str| {
            let lifetime = v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
            now.checked_add(lifetime).ok_or_else(|| {
                Error::new(
                    Kind::Unavailable,
                    format!("IdP answer: {k} exceeds supported expiration"),
                )
            })
        };
        let s = State {
            user: user.to_string(),
            id_token: g("id_token"),
            token_type: g("token_type"),
            id_exp: expires("expires_in")?,
            refresh_token: g("refresh_token"),
            refresh_exp: expires("refresh_expires_in")?,
        };
        if s.id_token.is_empty() || s.refresh_token.is_empty() {
            return Err(Error::new(Kind::Unavailable, "IdP answer without tokens"));
        }
        self.store.save(&s)?;
        Ok(s)
    }

    /// The org logins name: the one this client is installed for, else the
    /// one it is enrolled in (None: the user types "name@<login domain>").
    fn login_org(&self) -> Result<Option<String>> {
        if self.org_id.is_some() {
            return Ok(self.org_id.clone());
        }
        Ok(self.devices.load()?.map(|d| d.org_id))
    }

    /// Password login at the native IdP. Stores the IdP tokens.
    pub fn login(&self, user: &str, password: &str) -> Result<Value> {
        if user.is_empty() {
            return Err(Error::new(Kind::Invalid, "user is required"));
        }
        let mut body = json!({"grant_type": "password", "user": user, "password": password});
        if let Some(o) = self.login_org()? {
            body["org_id"] = json!(o);
        }
        let _g = self.lock.lock().unwrap();
        let (st, v) = self.call("POST", "/v1/idp/token", Some(&body), &[])?;
        if st != 200 {
            return Err(Self::failure(st, &v, "login"));
        }
        let s = self.store_idp(user, &v)?;
        Ok(json!({"user": s.user, "identity_expires_in": s.id_exp.saturating_sub((self.now)())}))
    }

    /// A usable identity token, refreshed at the IdP when about to expire.
    /// Caller holds `lock` through the subsequent session exchange.
    fn identity_locked(&self) -> Result<State> {
        let s = self
            .store
            .load()?
            .ok_or_else(|| Error::new(Kind::LoginNeeded, "not logged in"))?;
        let now = (self.now)();
        if s.id_exp > now.saturating_add(ID_MARGIN) {
            return Ok(s);
        }
        if s.refresh_token.is_empty() || s.refresh_exp <= now {
            self.store.clear()?;
            return Err(Error::new(Kind::LoginNeeded, "IdP session expired"));
        }
        let (st, v) = self.call(
            "POST",
            "/v1/idp/token",
            Some(&json!({"grant_type": "refresh_token", "refresh_token": s.refresh_token})),
            &[],
        )?;
        if st == 401 {
            self.store.clear()?; // revoked or expired: only a login helps
            return Err(Error::new(Kind::LoginNeeded, "IdP session ended"));
        }
        if st != 200 {
            return Err(Self::failure(st, &v, "refresh"));
        }
        self.store_idp(&s.user, &v)
    }

    // ---- gateway session ----

    /// Exchange the identity token for a person's session on this device's channel.
    pub fn session(&self) -> Result<Value> {
        let _g = self.lock.lock().unwrap();
        let s = self.identity_locked()?;
        let typ = if s.token_type.is_empty() {
            TOKEN_TYPE_NATIVE_ID
        } else {
            &s.token_type
        };
        let auth = format!("Bearer {}", s.id_token);
        let (st, v) = self.call(
            "POST",
            "/v1/session",
            None,
            &[("Authorization", &auth), ("X-Subject-Token-Type", typ)],
        )?;
        if st != 200 {
            return Err(Self::failure(st, &v, "session"));
        }
        Ok(v)
    }

    /// What the gateway sees for this device, plus local token state.
    pub fn status(&self) -> Result<Value> {
        let (st, mut v) = self.call("GET", "/v1/session", None, &[])?;
        if st != 200 {
            return Err(Self::failure(st, &v, "status"));
        }
        if !v.is_object() {
            return Err(Error::new(
                Kind::Unavailable,
                "status: expected a JSON object",
            ));
        }
        let now = (self.now)();
        let local = match self.store.load()? {
            Some(s) => {
                json!({"user": s.user, "identity_expires_in": s.id_exp.saturating_sub(now), "idp_session_expires_in": s.refresh_exp.saturating_sub(now)})
            }
            None => Value::Null,
        };
        v["local"] = local;
        let dev = self.devices.load()?;
        v["installed_org"] = json!(self.org_id);
        v["enrolled_org"] = match dev {
            Some(d) => json!({"id": d.org_id, "name": d.org_name}),
            None => Value::Null,
        };
        Ok(v)
    }

    /// End the session on this channel and forget the IdP tokens.
    pub fn logout(&self) -> Result<Value> {
        let _g = self.lock.lock().unwrap();
        let response = self.call("DELETE", "/v1/session", None, &[]);
        self.store.clear()?;
        let (st, v) = response?;
        if st != 204 && st != 200 {
            return Err(Self::failure(st, &v, "logout"));
        }
        Ok(json!({"logged_out": true}))
    }

    /// One keep-alive step (a front end calls it periodically): re-exchange
    /// when the session is missing or ends within `margin` seconds. Returns
    /// `{action, status}` where action is ok | renewed | login_needed |
    /// no_channel | error.
    /// Pull the direct (peer-to-peer) configuration for this device or
    /// connector and hand it to the tunnel side (which ignores an unchanged
    /// version).
    pub fn sync_direct(&self) -> Result<Value> {
        if self.devices.load()?.is_none() {
            return Ok(json!({"enrolled": false}));
        }
        // report which path each direct peer is on, and pull in the same request
        let report = || {
            self.tunnel
                .status()
                .ok()
                .map(|v| v["direct"]["report"].clone())
                .filter(Value::is_object)
        };
        let (st, v) = self.call_via_tunnel("POST", "/v1/device/config", report().as_ref())?;
        if st != 200 {
            return Err(Self::failure(st, &v, "device config"));
        }
        let d: device::Direct = serde_json::from_value(v)
            .map_err(|e| Error::new(Kind::Unavailable, format!("device config: {e}")))?;
        let r = self.tunnel.set_direct(&d)?;
        if r["switched"].as_array().is_some_and(|a| !a.is_empty()) {
            // tell the control plane now: the other side follows a device to the relay
            let _ = self.call_via_tunnel("POST", "/v1/device/config", report().as_ref());
        }
        Ok(r)
    }

    pub fn tick(&self, margin: u64) -> Result<Value> {
        let direct = self
            .sync_direct()
            .map_err(|e| json!({"kind": e.kind.as_str(), "message": e.message}));
        let st = self.status()?;
        if st.get("channel").is_none_or(Value::is_null) {
            return Ok(json!({"action": "no_channel", "status": st}));
        }
        if let Ok(d) = &direct {
            if d["changed"] == true {
                return Ok(json!({"action": "direct_changed", "direct": d, "status": st}));
            }
        }
        let level = st.get("level").and_then(|l| l.as_str()).unwrap_or("");
        let left = st.get("expires_in").and_then(|e| e.as_u64()).unwrap_or(0);
        if level == "user" && left > margin {
            return Ok(json!({"action": "ok", "status": st}));
        }
        match self.session() {
            Ok(_) => Ok(json!({"action": "renewed", "status": self.status()?})),
            Err(e) if e.kind == Kind::LoginNeeded => Ok(
                json!({"action": "login_needed", "needed": st.get("needed").cloned().unwrap_or(Value::Null), "status": st}),
            ),
            Err(e) => Ok(
                json!({"action": "error", "error": {"kind": e.kind.as_str(), "message": e.message}, "status": st}),
            ),
        }
    }

    // ---- device ----

    /// Enroll this device with an admin's one-time code. A new key pair is made
    /// by the tunnel side (netd); only the public key comes here and is sent.
    /// Brings the tunnel up unless `up` is false.
    pub fn enroll(&self, code: &str, up: bool) -> Result<Value> {
        if !device::valid_code(code) {
            return Err(Error::new(
                Kind::Invalid,
                "enrollment code: 32 lower-case hex digits",
            ));
        }
        let public_key = self.tunnel.keygen(true)?;
        let mut body = json!({"code": code, "public_key": public_key});
        if let Some(o) = &self.org_id {
            body["org_id"] = json!(o); // ptctl refuses a code of another org
        }
        let (st, v) = self.call(
            "POST",
            "/v1/enroll",
            Some(&body),
            &[("Accept", "application/json")],
        )?;
        if st != 200 {
            return Err(Self::failure(st, &v, "enroll"));
        }
        let g = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        if let Some(o) = &self.org_id {
            if g("org_id") != *o {
                return Err(Error::new(
                    Kind::Invalid,
                    format!(
                        "enrolled into org {:?}, but this client is installed for {o:?}",
                        g("org_id")
                    ),
                ));
            }
        }
        let d = Device {
            org_id: g("org_id"),
            org_name: g("org_name"),
            user: g("user"),
            address: g("address"),
            gateway: g("gateway"),
            endpoint: g("endpoint"),
            server_public_key: g("server_public_key"),
            dns: g("dns"),
            allowed_ips: g("allowed_ips"),
            public_key,
            default_route: v
                .get("default_route")
                .and_then(|x| x.as_bool())
                .unwrap_or(true),
        };
        device::check_device(&d)?;
        self.devices.save(&d)?;
        let mut out = json!({"device": d.to_json()});
        if up {
            out["tunnel"] = self.tunnel.apply(&d)?;
        }
        Ok(out)
    }

    fn enrolled(&self) -> Result<Device> {
        self.devices
            .load()?
            .ok_or_else(|| Error::new(Kind::Invalid, "not enrolled (enroll CODE)"))
    }

    pub fn device(&self) -> Result<Value> {
        let d = self.enrolled()?;
        Ok(json!({"device": d.to_json(), "tunnel": self.tunnel.status()?}))
    }

    /// Per private app: how it is reached now, or why not (see
    /// device::app_status), plus each direct peer's report.
    pub fn apps(&self) -> Result<Value> {
        let st = self.tunnel.status()?;
        Ok(
            json!({"apps": st["direct"]["apps"].as_array().cloned().unwrap_or_default(), "report": st["direct"]["report"].clone()}),
        )
    }

    pub fn up(&self) -> Result<Value> {
        self.tunnel.apply(&self.enrolled()?)
    }

    pub fn down(&self) -> Result<Value> {
        self.tunnel.down()
    }

    /// The JSON command surface shared by FFI and the agent's IPC.
    pub fn dispatch(&self, method: &str, args: &Value) -> Result<Value> {
        let s = |k: &str| args.get(k).and_then(|v| v.as_str()).unwrap_or("");
        match method {
            "login" => {
                let password = args
                    .get("password")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| Error::new(Kind::Invalid, "password is required"))?;
                self.login(s("user"), password)
            }
            "session" => self.session(),
            "status" => self.status(),
            "logout" => self.logout(),
            "tick" => self.tick(args.get("margin").and_then(|m| m.as_u64()).unwrap_or(90)),
            "enroll" => self.enroll(
                s("code"),
                args.get("up").and_then(|u| u.as_bool()).unwrap_or(true),
            ),
            "device" => self.device(),
            "up" => self.up(),
            "down" => self.down(),
            "sync_direct" => self.sync_direct(),
            "apps" => self.apps(),
            _ => Err(Error::new(
                Kind::Invalid,
                format!("unknown method {method:?}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portal_scheme_validation_uses_parsed_url() {
        let config = |portal: &str, allow: bool| {
            serde_json::from_value(json!({
            "portal": portal, "allow_plain_http": allow, "state_path": "/tmp/portti-unused-config-state"
        })).unwrap()
        };
        for portal in [
            "http://example.test",
            "HTTP://example.test",
            "HtTp://example.test",
            "ftp://example.test",
            "http://example.test:99999",
        ] {
            assert!(
                Client::new(config(portal, false)).is_err(),
                "accepted invalid portal: {portal}"
            );
        }
        for portal in ["http://example.test", "HTTP://example.test"] {
            let client = Client::new(config(portal, true)).unwrap();
            assert_eq!(client.base, "http://example.test");
        }
        assert!(Client::new(config("ftp://example.test", true)).is_err());
    }

    #[test]
    fn logout_forgets_identity_after_transport_failure() {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let portal = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            // Close without an HTTP response, after receiving the request.
        });
        let dir = std::env::temp_dir().join(format!(
            "portti-logout-transport-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cfg = serde_json::from_value(json!({"portal": portal, "allow_plain_http": true, "state_path": dir.join("identity.json")})).unwrap();
        let client = Client::new(cfg).unwrap().with_clock(|| 100);
        client.store_idp("alice", &json!({"id_token": "identity", "refresh_token": "refresh", "expires_in": 900, "refresh_expires_in": 3600})).unwrap();
        assert_eq!(client.logout().unwrap_err().kind, Kind::Unavailable);
        server.join().unwrap();
        let saved = client.store.load().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            saved.is_none(),
            "a failed remote logout must still forget local tokens"
        );
        assert_eq!(client.session().unwrap_err().kind, Kind::LoginNeeded);
    }

    #[test]
    fn status_rejects_non_object_responses() {
        use std::io::{BufRead, BufReader, Write};
        for body in [
            "[]",
            "true",
            "42",
            "\"unexpected\"",
            "null",
            "not JSON",
            "{}",
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let portal = format!("http://{}", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                }
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            });
            let dir = std::env::temp_dir().join(format!(
                "portti-status-type-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let cfg = serde_json::from_value(json!({"portal": portal, "allow_plain_http": true, "state_path": dir.join("identity.json")})).unwrap();
            let client = Client::new(cfg).unwrap();
            let result = client.status();
            server.join().unwrap();
            if body == "{}" {
                assert!(result.unwrap().is_object());
            } else {
                assert_eq!(
                    result.unwrap_err().kind,
                    Kind::Unavailable,
                    "response: {body}"
                );
            }
        }
    }

    #[test]
    fn tunnel_api_uses_configured_port() {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("POST /v1/device/config "));
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .unwrap();
        });
        let dir = std::env::temp_dir().join(format!(
            "portti-api-port-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cfg = serde_json::from_value(json!({"portal": format!("http://portal.invalid:{port}"), "allow_plain_http": true, "state_path": dir.join("identity.json")})).unwrap();
        let client = Client::new(cfg).unwrap();
        let device = serde_json::from_value(json!({"org_id": "oaaa", "org_name": "A", "user": "alice", "address": "10.2.0.3/24", "gateway": "127.0.0.1", "endpoint": "192.0.2.1:51820", "server_public_key": crate::wg::Key([3; 32]).to_base64(), "allowed_ips": "0.0.0.0/0", "public_key": crate::wg::Key([2; 32]).public().to_base64()})).unwrap();
        client.devices.save(&device).unwrap();
        assert_eq!(
            client
                .call_via_tunnel("POST", "/v1/device/config", None)
                .unwrap()
                .0,
            200
        );
        server.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn logout_waits_for_inflight_session_exchange() {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::mpsc;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let portal = format!("http://{}", listener.local_addr().unwrap());
        let (seen_tx, seen_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release = Arc::new(Mutex::new(release_rx));
        let server = std::thread::spawn(move || {
            let mut workers = vec![];
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let seen = seen_tx.clone();
                let release = release.clone();
                workers.push(std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let post = line.starts_with("POST ");
                    loop {
                        line.clear();
                        reader.read_line(&mut line).unwrap();
                        if line == "\r\n" || line.is_empty() {
                            break;
                        }
                    }
                    seen.send(post).unwrap();
                    if post {
                        release.lock().unwrap().recv().unwrap();
                    }
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .unwrap();
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        let dir = std::env::temp_dir().join(format!(
            "portti-logout-race-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cfg = serde_json::from_value(json!({"portal": portal, "allow_plain_http": true, "state_path": dir.join("identity.json")})).unwrap();
        let client = Arc::new(Client::new(cfg).unwrap().with_clock(|| 100));
        client.store_idp("alice", &json!({"id_token": "identity", "refresh_token": "refresh", "expires_in": 900, "refresh_expires_in": 3600})).unwrap();
        let c = client.clone();
        let session = std::thread::spawn(move || c.session());
        assert!(seen_rx.recv_timeout(Duration::from_secs(5)).unwrap());
        let c = client.clone();
        let logout = std::thread::spawn(move || c.logout());
        let early = seen_rx.recv_timeout(Duration::from_millis(100));
        release_tx.send(()).unwrap();
        session.join().unwrap().unwrap();
        logout.join().unwrap().unwrap();
        server.join().unwrap();
        assert!(client.store.load().unwrap().is_none());
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            matches!(early, Err(mpsc::RecvTimeoutError::Timeout)),
            "logout must wait until session creation has completed"
        );
    }

    #[test]
    fn overflowing_token_lifetime_preserves_saved_identity() {
        let dir = std::env::temp_dir().join(format!(
            "portti-idp-expiry-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let cfg = serde_json::from_value(json!({"portal": "http://127.0.0.1", "allow_plain_http": true, "state_path": dir.join("identity.json")})).unwrap();
        let client = Client::new(cfg).unwrap().with_clock(|| 100);
        let valid = json!({"id_token": "identity", "refresh_token": "refresh", "expires_in": 900, "refresh_expires_in": 3600});
        let original = client.store_idp("alice", &valid).unwrap();
        for field in ["expires_in", "refresh_expires_in"] {
            let mut invalid = valid.clone();
            invalid[field] = json!(u64::MAX);
            assert!(client.store_idp("bob", &invalid).is_err());
            assert_eq!(client.store.load().unwrap().unwrap(), original);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
