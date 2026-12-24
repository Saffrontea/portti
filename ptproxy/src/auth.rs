//! ptauth client and the gateway's session table.
//!
//! ptproxy never checks passwords. The portal hands what the user typed to
//! ptauth (through the broker route), gets back an Ed25519-signed access token
//! bound to the *channel* the user came over (`cnf.chn`), verifies it with
//! ptauth's published keys and keeps `channel -> user` until it expires.
//!
//! A channel is what the gateway can vouch for about where traffic came from
//! (see `Origin::channel`): a WireGuard peer key, or — only where the
//! policy still allows it — a bare IP. User identity is never bound to an
//! address the network cannot authenticate.
//!
//! Groups are not in the token; they come from the policy by user name.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use openssl::pkey::{Id, PKey, Public};
use openssl::sign::Verifier;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::broker;
use crate::event;
use crate::services::AuthSettings;

const CALL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE: usize = 64 * 1024;
const KEYS_EVERY: Duration = Duration::from_secs(600);
const KEYS_RETRY: Duration = Duration::from_secs(15);
/// Unknown kid: refetch at most this often (a new key after ptauth rotation).
const KEYS_MIN_GAP: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq)]
pub enum AuthError {
    Denied,
    Throttled,
    Unavailable(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthError::Denied => write!(f, "authentication failed"),
            AuthError::Throttled => write!(f, "too many failed attempts"),
            AuthError::Unavailable(m) => write!(f, "auth service unavailable: {m}"),
        }
    }
}

#[derive(Deserialize, Debug)]
pub struct Claims {
    pub iss: String,
    pub sub: String,
    pub cnf: Cnf,
    pub exp: u64,
    #[serde(default)]
    pub jti: String,
    /// The token itself (verified): what the broker is shown to prove who
    /// a connection is (broker.rs), never logged.
    #[serde(skip)]
    pub raw: String,
}

/// RFC 7800 confirmation: the channel the token may be used over.
#[derive(Deserialize, Debug)]
pub struct Cnf {
    pub chn: String,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    #[serde(default)]
    typ: String,
}

/// JWS "typ" of access tokens (RFC 9068); ptauth's identity tokens differ.
const TYP_ACCESS: &str = "at+jwt";
/// subject_token_type of ptauth's own identity tokens.
pub const TOKEN_TYPE_NATIVE_ID: &str = "urn:portti:params:oauth:token-type:id_token";
/// How long a "login needed" note stays visible to the client agent.
const NEEDED_FOR: u64 = 300;

#[derive(Deserialize)]
struct LoginResp {
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    refresh_expires_in: u64,
}

/// What the portal needs after a login or refresh.
pub struct Granted {
    pub user: String,
    pub expires_unix: u64,
    pub refresh_token: String,
    pub refresh_max_age: u64,
}

#[derive(Clone)]
struct Session {
    user: String,
    exp: u64,
    /// the access token (for the broker's own check of private app dials)
    token: String,
}

pub struct Auth {
    pub cfg: AuthSettings,
    broker: Arc<broker::Client>,
    keys: RwLock<HashMap<String, PKey<Public>>>,
    keys_fetched: Mutex<Option<Instant>>,
    sessions: Mutex<HashMap<String, Session>>, // channel -> session
    /// (client ip, sha384(user:secret)) -> (user, exp): Basic proxy auth cache.
    basic: Mutex<HashMap<(String, [u8; 48]), Session>>,
    /// channel -> (when, host) a rule needing a person was hit without one.
    needed: Mutex<HashMap<String, (u64, String)>>,
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Auth {
    pub fn new(cfg: AuthSettings, broker: Arc<broker::Client>) -> Arc<Auth> {
        Arc::new(Auth {
            cfg,
            broker,
            keys: RwLock::new(HashMap::new()),
            keys_fetched: Mutex::new(None),
            sessions: Mutex::new(HashMap::new()),
            basic: Mutex::new(HashMap::new()),
            needed: Mutex::new(HashMap::new()),
        })
    }

    /// Background upkeep: fetch keys (retrying until ptauth answers), prune.
    pub async fn run(self: Arc<Self>) {
        loop {
            let ok = match self.fetch_keys().await {
                Ok(n) => {
                    event(
                        "auth_keys_loaded",
                        json!({"keys": n, "route": self.cfg.route}),
                    );
                    true
                }
                Err(e) => {
                    event(
                        "auth_keys_unavailable",
                        json!({"error": e, "route": self.cfg.route}),
                    );
                    false
                }
            };
            self.prune();
            tokio::time::sleep(if ok { KEYS_EVERY } else { KEYS_RETRY }).await;
        }
    }

    fn prune(&self) {
        let now = now_unix();
        self.sessions.lock().unwrap().retain(|_, s| s.exp > now);
        self.basic.lock().unwrap().retain(|_, s| s.exp > now);
        self.needed
            .lock()
            .unwrap()
            .retain(|_, (t, _)| *t + NEEDED_FOR > now);
    }

    pub fn note_needed(&self, channel: &str, host: &str) {
        self.needed
            .lock()
            .unwrap()
            .insert(channel.to_string(), (now_unix(), host.to_string()));
    }

    /// The most recent "login needed" for this channel, if recent.
    pub fn needed(&self, channel: &str) -> Option<(u64, String)> {
        let n = self.needed.lock().unwrap().get(channel).cloned()?;
        (n.0 + NEEDED_FOR > now_unix()).then_some(n)
    }

    /// The user (id, the token's `sub`) logged in over `channel`, if the
    /// session is still valid.
    pub fn session_user(&self, channel: &str) -> Option<String> {
        let s = self.sessions.lock().unwrap().get(channel).cloned()?;
        (s.exp > now_unix()).then_some(s.user)
    }

    /// The access token of the session on `channel`, if still valid.
    pub fn session_token(&self, channel: &str) -> Option<String> {
        let s = self.sessions.lock().unwrap().get(channel).cloned()?;
        (s.exp > now_unix()).then_some(s.token)
    }

    pub fn session_expiry(&self, channel: &str) -> Option<u64> {
        let s = self.sessions.lock().unwrap().get(channel).cloned()?;
        (s.exp > now_unix()).then_some(s.exp)
    }

    pub fn end_session(&self, channel: &str) {
        self.sessions.lock().unwrap().remove(channel);
    }

    /// Record a person's session on a channel (after the caller's checks).
    pub fn install_session(&self, channel: &str, c: &Claims, how: &str) {
        let (sub, exp) = (c.sub.as_str(), c.exp);
        self.sessions.lock().unwrap().insert(
            channel.to_string(),
            Session {
                user: sub.to_string(),
                exp,
                token: c.raw.clone(),
            },
        );
        self.needed.lock().unwrap().remove(channel);
        event(
            "auth_session",
            json!({"channel": channel, "user": sub, "exp": exp, "via": how}),
        );
    }

    // ---- ptauth calls ----

    async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value), String> {
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let auth = format!("Authorization: Bearer {}\r\n", self.cfg.token);
        let raw = route_http(
            &self.broker,
            &self.cfg.route,
            method,
            path,
            &auth,
            body.as_bytes(),
        )
        .await?;
        parse_response(&raw)
    }

    /// Token exchange: a client's identity token (from ptauth's IdP, later any
    /// registered IdP) -> access token bound to `channel`. Verified here like
    /// any access token; NOT installed (the caller checks device ownership).
    pub async fn exchange(
        &self,
        subject_token: &str,
        subject_type: &str,
        channel: &str,
    ) -> Result<Claims, AuthError> {
        let body = json!({"subject_token": subject_token, "subject_token_type": subject_type, "channel": channel});
        let (status, v) = self
            .call("POST", "/v1/exchange", Some(body))
            .await
            .map_err(AuthError::Unavailable)?;
        if status == 400 {
            return Err(AuthError::Denied); // unsupported token type: the client's fault
        }
        if status != 200 {
            return Err(Self::status_error(status, &v));
        }
        let tok = v["access_token"]
            .as_str()
            .ok_or_else(|| AuthError::Unavailable("no access_token".into()))?;
        self.verify(tok, channel)
            .await
            .map_err(AuthError::Unavailable)
    }

    /// Relay a client's IdP token request to ptauth (password or refresh
    /// grant). `source` is set here, never taken from the client.
    pub async fn relay_idp(&self, mut req: Value, source: &str) -> Result<RawResponse, String> {
        let obj = req.as_object_mut().ok_or("expected a JSON object")?;
        obj.insert("source".into(), json!(source));
        let auth = format!("Authorization: Bearer {}\r\n", self.cfg.token);
        let raw = route_http(
            &self.broker,
            &self.cfg.route,
            "POST",
            "/v1/idp/token",
            &auth,
            req.to_string().as_bytes(),
        )
        .await?;
        raw_response(&raw)
    }

    /// A device's or connector's direct (peer-to-peer) configuration from ptorg,
    /// for the channel this gateway authenticated.
    /// `report`: the requester's path report (POST), or None to only pull.
    pub async fn relay_device_config(
        &self,
        channel: &str,
        report: Option<&[u8]>,
    ) -> Result<RawResponse, String> {
        let route = self
            .cfg
            .org_route
            .as_deref()
            .ok_or("org_route is not configured")?;
        let tok = self
            .cfg
            .org_token
            .as_deref()
            .ok_or("org_token_file is not configured")?;
        let extra = format!("Authorization: Bearer {tok}\r\nX-Portti-Channel: {channel}\r\n");
        let (method, body) = match report {
            Some(b) => ("POST", b),
            None => ("GET", &b""[..]),
        };
        let raw = route_http(
            &self.broker,
            route,
            method,
            "/api/device-config",
            &extra,
            body,
        )
        .await?;
        raw_response(&raw)
    }

    /// Relay a device enrollment to ptorg over the org route, verbatim
    /// (the one-time code in the body is the only credential).
    pub async fn relay_enroll(&self, body: &[u8], accept: &str) -> Result<RawResponse, String> {
        let route = self
            .cfg
            .org_route
            .as_deref()
            .ok_or("enrollment is not configured")?;
        let accept: String = accept
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(128)
            .collect();
        let extra = format!("Accept: {accept}\r\n");
        let raw = route_http(&self.broker, route, "POST", "/api/enroll", &extra, body).await?;
        raw_response(&raw)
    }

    async fn fetch_keys(&self) -> Result<usize, String> {
        *self.keys_fetched.lock().unwrap() = Some(Instant::now());
        let (status, v) = self.call("GET", "/v1/keys", None).await?;
        if status != 200 {
            return Err(format!("keys: HTTP {status}"));
        }
        let keys = keys_from_jwks(&v)?;
        let n = keys.len();
        *self.keys.write().unwrap() = keys;
        Ok(n)
    }

    /// Verify an access token's signature, issuer, expiry and channel binding.
    pub async fn verify(&self, token: &str, channel: &str) -> Result<Claims, String> {
        let kid = token_kid(token)?;
        let known = self.keys.read().unwrap().contains_key(&kid);
        if !known {
            let recent = self
                .keys_fetched
                .lock()
                .unwrap()
                .is_some_and(|t| t.elapsed() < KEYS_MIN_GAP);
            if !recent {
                self.fetch_keys().await?;
            }
        }
        let keys = self.keys.read().unwrap();
        let pk = keys
            .get(&kid)
            .ok_or_else(|| format!("token: unknown kid {kid}"))?;
        let c = verify_token(token, pk, now_unix())?;
        if c.cnf.chn != channel {
            return Err(format!(
                "token: bound to {}, used over {channel}",
                c.cnf.chn
            ));
        }
        Ok(c)
    }

    fn status_error(status: u16, v: &Value) -> AuthError {
        match status {
            401 => AuthError::Denied,
            429 => AuthError::Throttled,
            _ => AuthError::Unavailable(format!(
                "HTTP {status}: {}",
                v["error"].as_str().unwrap_or("")
            )),
        }
    }

    /// Install a session from a ptauth login/refresh response.
    async fn grant(&self, status: u16, v: Value, channel: &str) -> Result<Granted, AuthError> {
        if status != 200 {
            return Err(Self::status_error(status, &v));
        }
        let r: LoginResp = serde_json::from_value(v)
            .map_err(|e| AuthError::Unavailable(format!("bad response: {e}")))?;
        let c = self
            .verify(&r.access_token, channel)
            .await
            .map_err(AuthError::Unavailable)?;
        self.install_session(channel, &c, "portal");
        Ok(Granted {
            user: c.sub,
            expires_unix: c.exp,
            refresh_token: r.refresh_token,
            refresh_max_age: r.refresh_expires_in,
        })
    }

    /// `user`: the user's id (or `UNKNOWN_LOGIN`); `typed`: what the person
    /// typed (ptauth throttles names of nobody by it).
    pub async fn login_password(
        &self,
        user: &str,
        typed: &str,
        password: &str,
        channel: &str,
    ) -> Result<Granted, AuthError> {
        let body = json!({"method": "password", "user": user, "login": typed, "secret": password, "channel": channel, "refresh": true});
        let (status, v) = self
            .call("POST", "/v1/login", Some(body))
            .await
            .map_err(AuthError::Unavailable)?;
        self.grant(status, v, channel).await
    }

    pub async fn refresh(&self, refresh_token: &str, channel: &str) -> Result<Granted, AuthError> {
        let body = json!({"refresh_token": refresh_token, "channel": channel});
        let (status, v) = self
            .call("POST", "/v1/refresh", Some(body))
            .await
            .map_err(AuthError::Unavailable)?;
        self.grant(status, v, channel).await
    }

    pub async fn logout(&self, refresh_token: &str, channel: &str) {
        self.end_session(channel);
        if !refresh_token.is_empty() {
            if let Err(e) = self
                .call(
                    "POST",
                    "/v1/logout",
                    Some(json!({"refresh_token": refresh_token})),
                )
                .await
            {
                event(
                    "auth_logout_failed",
                    json!({"channel": channel, "error": e}),
                );
            }
        }
        event("auth_logout", json!({"channel": channel}));
    }

    /// Basic proxy credentials (explicit mode): the "token" method, no session
    /// table entry (the credentials identify this connection only, so they
    /// need no trusted channel), cached per source until expiry. The user
    /// id and the access token (bound to `ip:<ip>`).
    pub async fn basic(
        &self,
        user: &str,
        typed: &str,
        secret: &str,
        ip: &str,
    ) -> Result<(String, String), AuthError> {
        let channel = format!("ip:{ip}");
        let digest: [u8; 48] = Sha384::digest(format!("{user}:{secret}").as_bytes()).into();
        let key = (ip.to_string(), digest);
        if let Some(s) = self.basic.lock().unwrap().get(&key) {
            if s.exp > now_unix() {
                return Ok((s.user.clone(), s.token.clone()));
            }
        }
        let body = json!({"method": "token", "user": user, "login": typed, "secret": secret, "channel": channel});
        let (status, v) = self
            .call("POST", "/v1/login", Some(body))
            .await
            .map_err(AuthError::Unavailable)?;
        if status != 200 {
            return Err(Self::status_error(status, &v));
        }
        let tok = v["access_token"]
            .as_str()
            .ok_or_else(|| AuthError::Unavailable("no access_token".into()))?;
        let c = self
            .verify(tok, &channel)
            .await
            .map_err(AuthError::Unavailable)?;
        self.basic.lock().unwrap().insert(
            key,
            Session {
                user: c.sub.clone(),
                exp: c.exp,
                token: c.raw.clone(),
            },
        );
        Ok((c.sub, c.raw))
    }
}

/// ptauth's published keys (JWKS: OKP / Ed25519), by key id.
pub(crate) fn keys_from_jwks(v: &Value) -> Result<HashMap<String, PKey<Public>>, String> {
    let mut keys = HashMap::new();
    for k in v["keys"].as_array().ok_or("keys: no array")? {
        if k["kty"] != "OKP" || k["crv"] != "Ed25519" {
            continue;
        }
        let (Some(kid), Some(x)) = (k["kid"].as_str(), k["x"].as_str()) else {
            continue;
        };
        let raw = B64URL.decode(x).map_err(|e| format!("key {kid}: {e}"))?;
        let pk = PKey::public_key_from_raw_bytes(&raw, Id::ED25519)
            .map_err(|e| format!("key {kid}: {e}"))?;
        keys.insert(kid.to_string(), pk);
    }
    if keys.is_empty() {
        return Err("keys: none usable".into());
    }
    Ok(keys)
}

/// Key id of an access token (rejects other token types up front).
pub(crate) fn token_kid(token: &str) -> Result<String, String> {
    let h = token.split('.').next().ok_or("token: malformed")?;
    let h: Header =
        serde_json::from_slice(&B64URL.decode(h).map_err(|_| "token: malformed header")?)
            .map_err(|_| "token: malformed header")?;
    if h.alg != "EdDSA" {
        return Err(format!("token: alg {}", h.alg));
    }
    if h.typ != TYP_ACCESS {
        return Err(format!("token: type {:?} is not an access token", h.typ));
    }
    Ok(h.kid)
}

/// Signature (Ed25519 over "header.payload"), issuer and expiry.
pub fn verify_token(token: &str, pk: &PKey<Public>, now: u64) -> Result<Claims, String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("token: malformed".into());
    }
    let sig = B64URL
        .decode(parts[2])
        .map_err(|_| "token: malformed signature")?;
    let signed = &token[..parts[0].len() + 1 + parts[1].len()];
    let mut v = Verifier::new_without_digest(pk).map_err(|e| e.to_string())?;
    if !v.verify_oneshot(&sig, signed.as_bytes()).unwrap_or(false) {
        return Err("token: bad signature".into());
    }
    let c: Claims = serde_json::from_slice(
        &B64URL
            .decode(parts[1])
            .map_err(|_| "token: malformed payload")?,
    )
    .map_err(|e| format!("token: claims: {e}"))?;
    if c.iss != "ptauth" {
        return Err(format!("token: issuer {}", c.iss));
    }
    if c.sub.is_empty() {
        return Err("token: no subject".into());
    }
    if now >= c.exp {
        return Err("token: expired".into());
    }
    let mut c = c;
    c.raw = token.to_string();
    Ok(c)
}

/// What ptproxy sends as User-Agent on its own requests (to ptauth and ptorg).
/// Requests it relays for clients keep the client's.
pub const USER_AGENT: &str = concat!("ptproxy/", env!("CARGO_PKG_VERSION"), " (portti)");

pub(crate) fn route_head(method: &str, path: &str, route: &str, extra: &str, len: usize) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {route}\r\nUser-Agent: {USER_AGENT}\r\n{extra}Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    )
}

/// One HTTP/1.1 request over a broker route (`Connection: close`), whole
/// response returned raw. `extra` = complete header lines.
async fn route_http(
    broker: &broker::Client,
    route: &str,
    method: &str,
    path: &str,
    extra: &str,
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let fut = async {
        let mut s = broker.route(route).await.map_err(|(_, m)| m)?;
        let head = route_head(method, path, route, extra, body.len());
        s.write_all(head.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        s.write_all(body).await.map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        (&mut s)
            .take(MAX_RESPONSE as u64 + 1)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| e.to_string())?;
        if buf.len() > MAX_RESPONSE {
            return Err("response too large".into());
        }
        Ok(buf)
    };
    tokio::time::timeout(CALL_TIMEOUT, fut)
        .await
        .map_err(|_| "timeout".to_string())?
}

pub struct RawResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

fn raw_response(buf: &[u8]) -> Result<RawResponse, String> {
    let mut hs = [httparse::EMPTY_HEADER; 32];
    let mut r = httparse::Response::new(&mut hs);
    let n = match r.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return Err("malformed response".into()),
    };
    let header = |name: &str| {
        r.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| String::from_utf8_lossy(h.value).into_owned())
    };
    let mut body = buf[n..].to_vec();
    if header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        body = dechunk(&body).ok_or("malformed chunked body")?;
    }
    Ok(RawResponse {
        status: r.code.unwrap_or(502),
        content_type: header("content-type").unwrap_or_else(|| "application/json".into()),
        body,
    })
}

/// Minimal HTTP/1.1 response parser (Content-Length, chunked or to EOF).
pub(crate) fn parse_response(buf: &[u8]) -> Result<(u16, Value), String> {
    let mut hs = [httparse::EMPTY_HEADER; 32];
    let mut r = httparse::Response::new(&mut hs);
    let n = match r.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return Err("malformed response".into()),
    };
    let status = r.code.unwrap_or(0);
    let chunked = r.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("transfer-encoding") && h.value.eq_ignore_ascii_case(b"chunked")
    });
    let mut body = buf[n..].to_vec();
    if chunked {
        body = dechunk(&body).ok_or("malformed chunked body")?;
    }
    let v = if body.iter().all(|b| b.is_ascii_whitespace()) {
        Value::Null
    } else {
        serde_json::from_slice(&body).map_err(|e| format!("body: {e}"))?
    };
    Ok((status, v))
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let i = b.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(
            std::str::from_utf8(&b[..i]).ok()?.split(';').next()?.trim(),
            16,
        )
        .ok()?;
        b = &b[i + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::pkey::Private;
    use openssl::sign::Signer;

    #[test]
    fn route_head_names_ptproxy() {
        let h = route_head(
            "POST",
            "/v1/login",
            "ptauth",
            "Authorization: Bearer t\r\n",
            2,
        );
        assert!(
            h.starts_with("POST /v1/login HTTP/1.1\r\nHost: ptauth\r\n"),
            "{h}"
        );
        assert!(
            h.contains(&format!(
                "\r\nUser-Agent: ptproxy/{} (portti)\r\nAuthorization: Bearer t\r\n",
                env!("CARGO_PKG_VERSION")
            )),
            "{h}"
        );
        assert!(
            h.ends_with("Content-Length: 2\r\nConnection: close\r\n\r\n"),
            "{h}"
        );
    }

    fn sign(k: &PKey<Private>, kid: &str, claims: Value) -> String {
        sign_typ(k, kid, "at+jwt", claims)
    }

    fn sign_typ(k: &PKey<Private>, kid: &str, typ: &str, claims: Value) -> String {
        let h = B64URL.encode(json!({"alg":"EdDSA","typ":typ,"kid":kid}).to_string());
        let p = B64URL.encode(claims.to_string());
        let input = format!("{h}.{p}");
        let sig = Signer::new_without_digest(k)
            .unwrap()
            .sign_oneshot_to_vec(input.as_bytes())
            .unwrap();
        format!("{input}.{}", B64URL.encode(sig))
    }

    #[test]
    fn tokens() {
        let k = PKey::generate_ed25519().unwrap();
        let pk =
            PKey::public_key_from_raw_bytes(&k.raw_public_key().unwrap(), Id::ED25519).unwrap();
        let t = sign(
            &k,
            "k1",
            json!({"iss":"ptauth","sub":"alice","cnf":{"chn":"ip:10.1.0.10"},"exp":2000,"jti":"j"}),
        );
        assert_eq!(token_kid(&t).unwrap(), "k1");
        // an identity token (ptauth IdP) is not an access token
        let id = sign_typ(
            &k,
            "k1",
            "portti-id+jwt",
            json!({"iss":"ptauth","sub":"alice","aud":"ptauth-exchange","exp":2000}),
        );
        assert!(token_kid(&id).unwrap_err().contains("not an access token"));
        let c = verify_token(&t, &pk, 1000).unwrap();
        assert_eq!(
            (c.sub.as_str(), c.cnf.chn.as_str()),
            ("alice", "ip:10.1.0.10")
        );
        assert!(verify_token(&t, &pk, 2000).unwrap_err().contains("expired"));
        // swap in another payload under the same signature
        let other = sign(
            &k,
            "k1",
            json!({"iss":"ptauth","sub":"root","cnf":{"chn":"ip:10.1.0.10"},"exp":2000}),
        );
        let p: Vec<&str> = t.split('.').collect();
        let forged = format!("{}.{}.{}", p[0], other.split('.').nth(1).unwrap(), p[2]);
        assert!(verify_token(&forged, &pk, 1000)
            .unwrap_err()
            .contains("signature"));
        let k2 = PKey::generate_ed25519().unwrap();
        assert!(verify_token(
            &sign(
                &k2,
                "k1",
                json!({"iss":"ptauth","sub":"a","cnf":{"chn":"ip:x"},"exp":2000})
            ),
            &pk,
            1000
        )
        .is_err());
        assert!(verify_token(
            &sign(
                &k,
                "k1",
                json!({"iss":"evil","sub":"a","cnf":{"chn":"ip:x"},"exp":2000})
            ),
            &pk,
            1000
        )
        .unwrap_err()
        .contains("issuer"));
    }

    #[test]
    fn responses() {
        let (s, v) =
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"a\":\"b\"}\n\n")
                .unwrap();
        assert_eq!((s, v["a"].as_str()), (200, Some("b")));
        let (s, v) = parse_response(b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"e\"\r\n5\r\n:\"x\"}\r\n0\r\n\r\n").unwrap();
        assert_eq!((s, v["e"].as_str()), (401, Some("x")));
        let (s, v) = parse_response(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        assert_eq!((s, v), (204, Value::Null));
        assert!(parse_response(b"garbage").is_err());
    }
}
