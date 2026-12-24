//! Access records, as designed in LOGGING.md: one record per client
//! connection (`conn`), HTTP exchange (`request`), uninspected connection or
//! QUIC flow (`flow`) and origin connection (`upstream`). Each record has a
//! flat summary and a part per party (`client`, `proxy`, `origin`); the
//! fields of the previous format (`action`, `error`, `method`, …) are still
//! written next to them while ptctl moves over (migration step 1).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

use serde_json::{json, Map, Value};

use crate::{now_ms, policy};

// ---------- ids ----------

static PROC: OnceLock<u64> = OnceLock::new();
static SEQ: AtomicU64 = AtomicU64::new(0);

/// Seed the per-process part of ids (call once, before the sandbox).
pub fn init_ids(seed: &[u8]) {
    let mut v = 0u64;
    for b in seed.iter().take(8) {
        v = v << 8 | *b as u64;
    }
    let _ = PROC.set(v);
}

/// Time-ordered id (ULID-like, Crockford base32, 26 characters): 48 bits of
/// milliseconds, 48 bits chosen per process, a 32-bit counter. Ids sort by
/// time across processes and gateways, and never repeat within a process.
pub fn new_id() -> String {
    id_at(now_ms(), SEQ.fetch_add(1, Ordering::Relaxed))
}

fn id_at(ms: u64, seq: u64) -> String {
    const MASK48: u128 = (1 << 48) - 1;
    let proc = *PROC.get_or_init(|| std::process::id() as u64 ^ now_ms().rotate_left(29));
    let v: u128 =
        ((ms as u128 & MASK48) << 80) | ((proc as u128 & MASK48) << 32) | (seq as u32) as u128;
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    (0..26)
        .rev()
        .map(|i| ALPHABET[((v >> (i * 5)) & 31) as usize] as char)
        .collect()
}

// ---------- vocabulary ----------

/// `client.end` / `origin.end` values that mean "did not finish normally".
fn abnormal(end: &str) -> bool {
    matches!(end, "cancel" | "closed" | "reset" | "timeout" | "error")
}

/// Key exchange group: the IANA codepoint (what to match on) and its name
/// (for people; nbtls G1/G2).
fn group_name(g: Option<u16>) -> Value {
    g.and_then(nbtls::group_name)
        .map_or(Value::Null, |n| n.into())
}

fn tls_version(v: &str) -> Option<&str> {
    (!v.is_empty()).then(|| v.strip_prefix("TLSv").unwrap_or(v))
}

fn some_str(s: &str) -> Value {
    if s.is_empty() {
        Value::Null
    } else {
        Value::String(s.to_string())
    }
}

/// How one side of a request ended: (end, code), the record's `end` and `code`.
pub type End = (&'static str, Option<String>);

/// End of an h3 stream, from its error.
pub fn h3_end(e: &h3::error::StreamError) -> End {
    use h3::error::{Code, StreamError};
    match e {
        StreamError::RemoteTerminate { code, .. } => (
            if *code == Code::H3_REQUEST_CANCELLED {
                "cancel"
            } else {
                "reset"
            },
            Some(code.to_string()),
        ),
        StreamError::StreamError { code, .. } => ("error", Some(code.to_string())),
        // h3 0.0.8 does not let the other variants be matched outside the
        // crate: read what it says
        _ => {
            let t = e.to_string();
            match t.strip_prefix("Connection error: ") {
                Some(c) => conn_text_end(c, e.is_h3_no_error()),
                None if t.starts_with("Remote is closing") => ("closed", None),
                None => ("error", None),
            }
        }
    }
}

/// End of an h3 connection, from its error.
pub fn h3_conn_end(e: &h3::error::ConnectionError) -> End {
    conn_text_end(&e.to_string(), e.is_h3_no_error())
}

fn conn_text_end(t: &str, no_error: bool) -> End {
    if let Some(code) = t.strip_prefix("Remote error: ApplicationClose: ") {
        // 0 is no HTTP/3 code, but what QUIC libraries close with by default
        return (
            if no_error || code == "0x0" {
                "closed"
            } else {
                "reset"
            },
            Some(code.to_string()),
        );
    }
    match t {
        "Timeout" | "Remote error: Timeout" => ("timeout", None),
        // h3 reports the peer closing its control stream as a local error
        _ if t.starts_with("Local error") && t.contains("H3_CLOSED_CRITICAL_STREAM") => {
            ("closed", Some("H3_CLOSED_CRITICAL_STREAM".into()))
        }
        _ if t.starts_with("Local error") && (no_error || t.contains("H3_NO_ERROR")) => {
            ("complete", None)
        } // closed from our side
        _ => ("error", None),
    }
}

/// `client.end` for a connection that failed with this message (ptproxy's own
/// messages about what the client did); empty when it is not the client's.
fn client_failure(e: &str) -> &'static str {
    const TIMEOUT: &[&str] = &[
        "header timeout",
        "client TLS handshake timeout",
        "client QUIC handshake timeout",
        "ClientHello timeout",
    ];
    const CLOSED: &[&str] = &[
        "client closed before end of header",
        "client closed before ClientHello",
        "client closed the connection",
    ];
    const ERROR: &[&str] = &[
        "client TLS handshake",
        "client QUIC handshake",
        "header too large",
        "malformed request",
        "not a TLS ClientHello",
        "ClientHello too large",
        "ClientHello not complete",
        "CRYPTO data differs",
        "frame not allowed",
        "not a long header",
        "direct connection to the transparent port",
        "direct datagram to the transparent port",
        "transparent mode is IPv4 only",
        "data pipelined after CONNECT",
        "SNI ",
        "bad CONNECT target",
        "bad host in URL",
        "not a proxy request",
    ];
    if TIMEOUT.contains(&e) {
        "timeout"
    } else if CLOSED.contains(&e) {
        "closed"
    } else if ERROR.iter().any(|p| e.starts_with(p)) {
        "error"
    } else {
        ""
    }
}

/// End of a QUIC connection, from quinn.
pub fn quic_end(e: &quinn::ConnectionError) -> End {
    use quinn::ConnectionError as E;
    match e {
        E::TimedOut => ("timeout", None),
        E::ApplicationClosed(c) => {
            let code = h3::error::Code::from(c.error_code.into_inner());
            (
                if code == h3::error::Code::H3_NO_ERROR {
                    "closed"
                } else {
                    "reset"
                },
                Some(code.to_string()),
            )
        }
        E::ConnectionClosed(c) => ("error", Some(format!("{:?}", c.error_code))),
        E::Reset => ("reset", None),
        E::LocallyClosed => ("complete", None),
        _ => ("error", None),
    }
}

/// An end observed on a peer, carried through a body error.
#[derive(Debug)]
pub struct PeerEnd {
    pub end: &'static str,
    pub code: Option<String>,
    pub msg: String,
}

impl std::fmt::Display for PeerEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for PeerEnd {}

/// How the origin's side of a body ended, from the error its body returned.
pub fn body_error_end(e: &(dyn std::error::Error + 'static)) -> End {
    if let Some(p) = e.downcast_ref::<PeerEnd>() {
        return (p.end, p.code.clone());
    }
    if let Some(h) = e.downcast_ref::<hyper::Error>() {
        if h.is_incomplete_message() {
            return ("closed", None);
        }
        if h.is_timeout() {
            return ("timeout", None);
        }
    }
    ("reset", None)
}

// ---------- conn / request / flow ----------

/// The record being filled in for one unit. Empty strings and `None` are
/// written as `null` ("unknown is unknown").
#[derive(Default, Clone)]
pub struct Access {
    /// conn | request | flow
    pub kind: &'static str,
    /// flow only: open | close | refused (set when written)
    pub phase: Option<&'static str>,
    pub id: String,
    /// The client connection a request (or a CONNECT flow) belongs to.
    pub conn: Option<String>,
    pub ts_ms: u64,
    pub started: Option<Instant>,

    pub mode: &'static str,
    /// Client address.
    pub client: String,
    /// The org the connection belongs to (id; empty = none).
    pub org: String,
    /// The user's name (for people reading logs) and stable id (for
    /// looking the user up again: names are only unique within an org).
    pub user: String,
    pub user_id: String,
    /// Identity level of `user`: "device" or "user" (empty = anonymous).
    pub level: &'static str,
    /// How identity could be carried for this client: "wg", "ip" or empty.
    pub channel: &'static str,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path: String,

    /// Legacy decision word (allow, block, auth, portal, fallback, error).
    pub action: &'static str,
    pub rule: String,
    pub policy_version: u64,
    /// The host's URL categories (ids) and the category database version.
    pub categories: Vec<String>,
    pub catdb: Option<String>,
    /// warn rules: "shown" (the page), "continued" (past an ack),
    /// "unshowable" (not inspected: blocked instead).
    pub warn: Option<&'static str>,
    /// inspected | bypass | portal | empty (= none)
    pub tls: &'static str,
    pub http: &'static str,
    pub tls_version: &'static str,
    pub ktls: &'static str,
    /// Client-facing key exchange group, IANA codepoint (inspected TLS/QUIC).
    pub tls_group: Option<u16>,
    /// Groups the client's ClientHello carried key shares for (GREASE left
    /// out); known wherever ptproxy reads the ClientHello, inspected or not.
    pub key_shares: Option<Vec<u16>>,
    /// The access token behind Basic credentials on this connection (shown to
    /// the broker with private app dials). Never written to the record.
    pub cred_token: Option<std::sync::Arc<str>>,
    /// The protocol a request was upgraded to (HTTP/1.1 Upgrade: "websocket").
    pub upgrade: Option<&'static str>,
    /// Whether that ClientHello named a server (SNI); None where none was read.
    /// Without one, transparent TLS/QUIC to inspect gets a leaf for the IP.
    pub sni: Option<bool>,
    pub upstream_http: &'static str,
    pub upstream_tls_version: &'static str,
    pub upstream_ktls: &'static str,
    pub upstream_tls_group: Option<u16>,

    /// Status line sent to the client; `None` when none was (or ptproxy cannot know).
    pub status: Option<u16>,
    /// Client-side bytes: received from it / written towards it.
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// Free text for people (`proxy.message`, legacy `error`).
    pub error: Option<String>,

    /// Client protocol when not the HTTP version (tls, quic, tcp).
    pub proto: &'static str,
    pub client_end: &'static str,
    pub client_code: Option<String>,
    /// none | complete | partial
    pub request_body: &'static str,
    /// origin | local
    pub response: &'static str,
    /// cap | internal | shutdown
    pub cut: Option<&'static str>,
    /// The middleware that answered instead of the origin (or replaced its response).
    pub middleware: Option<&'static str>,
    /// What DLP saw in the request body (`proxy.dlp`).
    pub dlp: Option<std::sync::Arc<crate::dlp::DlpState>>,

    pub origin_conn: Option<String>,
    pub connect: &'static str,
    pub origin_status: Option<u16>,
    pub origin_end: &'static str,
    pub origin_code: Option<String>,
    pub origin_bytes_out: Option<u64>,
    pub origin_bytes_in: Option<u64>,

    pub ended_by: Option<&'static str>,
    /// conn only: requests it carried.
    pub requests: Option<u64>,

    /// `user` came from credentials on this connection (Basic proxy auth),
    /// not from the client address: inspected requests keep it as is.
    pub cred_user: bool,
    /// This record was written.
    pub emitted: bool,
    /// flow: its `open` record was written.
    pub flow_opened: bool,
    /// ptproxy's reply could not be written (the client was gone).
    pub unsent: bool,
}

impl Access {
    /// A new client connection's record.
    pub fn begin(mode: &'static str, client: String) -> Access {
        Access {
            kind: "conn",
            id: new_id(),
            ts_ms: now_ms(),
            started: Some(Instant::now()),
            mode,
            client,
            ..Default::default()
        }
    }

    /// A request on connection `self` (which is the connection's record).
    pub fn request(&self) -> Access {
        let mut r = self.clone();
        r.kind = "request";
        r.id = new_id();
        r.conn = Some(self.id.clone());
        r.ts_ms = now_ms();
        r.started = Some(Instant::now());
        r.error = None;
        r.emitted = false;
        r.requests = None;
        r
    }

    pub fn set_who(&mut self, w: &policy::Who) {
        self.org = w.org.map(|o| o.id.clone()).unwrap_or_default();
        (self.user, self.user_id, self.level) = match (w.user, w.level) {
            (Some(u), Some(l)) => (u.name.clone(), u.id.clone(), l.as_str()),
            _ => (String::new(), String::new(), ""),
        };
    }

    /// The org and user this was logged with, looked up again in `pol`.
    pub fn who<'p>(&self, pol: &'p policy::Policy) -> policy::Who<'p> {
        policy::Who::lookup(pol, &self.org, &self.user_id, self.level())
    }

    pub fn level(&self) -> Option<policy::Level> {
        match self.level {
            "user" => Some(policy::Level::User),
            "device" => Some(policy::Level::Device),
            _ => None,
        }
    }

    pub fn decision(&self) -> Option<&'static str> {
        match self.action {
            a @ ("allow" | "block" | "warn" | "auth" | "portal" | "fallback") => Some(a),
            _ => None,
        }
    }

    /// The party whose action ended this first (see LOGGING.md "Who ended it").
    fn derived_ended_by(&self) -> Option<&'static str> {
        if self.phase == Some("open") {
            return None;
        }
        if self.cut.is_some() {
            return Some("proxy");
        }
        if self.kind != "conn" {
            match self.connect {
                "dns" | "denied" | "internal" => return Some("proxy"),
                "refused" | "unreachable" | "timeout" | "tls_verify" | "tls" => {
                    return Some("origin")
                }
                _ => {}
            }
            if matches!(
                self.decision(),
                Some("block" | "warn" | "auth" | "fallback")
            ) {
                return Some("proxy");
            }
            // an origin's "cancel" is ours (the client stopped): not the origin's doing
            if self.origin_end != "cancel" && abnormal(self.origin_end) {
                return Some("origin");
            }
        }
        if abnormal(self.client_end) {
            return Some("client");
        }
        Some("none")
    }

    pub fn record(&self, duration_ms: u64) -> Value {
        let open = self.phase == Some("open");
        let mut m = Map::new();
        let kind = if self.kind.is_empty() {
            "conn"
        } else {
            self.kind
        };
        m.insert("type".into(), "access".into());
        m.insert("kind".into(), kind.into());
        m.insert("phase".into(), self.phase.into());
        m.insert("id".into(), self.id.clone().into());
        m.insert("conn".into(), self.conn.clone().into());
        m.insert("ts_ms".into(), self.ts_ms.into());
        m.insert(
            "duration_ms".into(),
            if open {
                Value::Null
            } else {
                duration_ms.into()
            },
        );
        m.insert("mode".into(), some_str(self.mode));
        m.insert("org".into(), some_str(&self.org));
        m.insert("user".into(), some_str(&self.user));
        m.insert("client_addr".into(), some_str(&self.client));
        m.insert("host".into(), some_str(&self.host));
        m.insert("path".into(), some_str(&self.path));
        m.insert("decision".into(), self.decision().into());
        m.insert("status".into(), self.status.into());
        m.insert(
            "ended_by".into(),
            self.ended_by.or_else(|| self.derived_ended_by()).into(),
        );
        m.insert("bytes_up".into(), self.bytes_up.into());
        m.insert("bytes_down".into(), self.bytes_down.into());
        if let Some(n) = self.requests {
            m.insert("requests".into(), n.into());
        }

        let proto = if !self.http.is_empty() && kind != "flow" {
            self.http
        } else {
            self.proto
        };
        m.insert(
            "client".into(),
            json!({
                "addr": self.client, "channel": some_str(self.channel), "org": some_str(&self.org),
                "user": some_str(&self.user), "user_id": some_str(&self.user_id), "level": some_str(self.level),
                "proto": some_str(proto), "tls": tls_version(self.tls_version), "ktls": some_str(self.ktls),
                "group": self.tls_group, "group_name": group_name(self.tls_group), "key_shares": self.key_shares,
                "sni": self.sni,
                "method": some_str(&self.method), "host": some_str(&self.host), "path": some_str(&self.path),
                "request_body": some_str(self.request_body),
                "end": some_str(self.client_end), "code": self.client_code,
                "bytes_in": self.bytes_up, "bytes_out": self.bytes_down,
            }),
        );
        m.insert(
            "proxy".into(),
            json!({
                "decision": self.decision(), "rule": some_str(&self.rule),
                "policy_version": (self.policy_version != 0).then_some(self.policy_version),
                "categories": (!self.categories.is_empty()).then_some(&self.categories), "catdb": self.catdb, "warn": self.warn,
                "tls": if self.tls.is_empty() { "none" } else { self.tls },
                "response": some_str(self.response), "cut": self.cut, "middleware": self.middleware,
                "upgrade": self.upgrade,
                "dlp": self.dlp.as_ref().map(|d| d.record()), "message": self.error,
            }),
        );
        let origin = if kind == "conn" {
            Value::Null
        } else {
            json!({
                "host": some_str(&self.host), "port": self.port, "conn": self.origin_conn,
                "connect": some_str(self.connect), "proto": some_str(self.upstream_http),
                "tls": tls_version(self.upstream_tls_version), "ktls": some_str(self.upstream_ktls),
                "group": self.upstream_tls_group, "group_name": group_name(self.upstream_tls_group),
                "status": self.origin_status, "end": some_str(self.origin_end), "code": self.origin_code,
                "bytes_out": self.origin_bytes_out, "bytes_in": self.origin_bytes_in,
            })
        };
        m.insert("origin".into(), origin);
        Value::Object(m)
    }

    /// Write this record.
    pub fn emit(&mut self) {
        let d = self
            .started
            .map(|t| t.elapsed().as_millis() as u64)
            .unwrap_or(0);
        println!("{}", self.record(d));
        self.emitted = true;
    }

    /// Write a relayed flow's `open` record (right after the decision).
    pub fn flow_open(&mut self) {
        let mut o = self.clone();
        o.phase = Some("open");
        o.emit();
        self.flow_opened = true;
    }

    /// This connection's record becomes the record of the one exchange
    /// (`request`) or CONNECT `flow` in it; the connection keeps its id.
    pub fn into_unit(&mut self, kind: &'static str) {
        if self.kind == "conn" && self.conn.is_none() {
            self.conn = Some(std::mem::replace(&mut self.id, new_id()));
        }
        self.kind = kind;
    }

    /// Back to being the connection's record (a CONNECT that is inspected:
    /// the requests inside are the exchanges).
    pub fn into_conn(&mut self) {
        if let Some(c) = self.conn.take() {
            self.id = c;
        }
        self.kind = "conn";
        self.proto = "";
    }

    /// Answered by ptproxy itself with `status`, origin not needed (unless a
    /// connect value was already set, e.g. a failed dial).
    pub fn local(&mut self, status: u16) {
        // nginx: the client left before the status line went out
        self.status = Some(if self.unsent { 499 } else { status });
        self.response = "local";
        if self.connect.is_empty() {
            self.connect = "not_attempted";
        }
        if self.client_end.is_empty() {
            self.client_end = "complete";
        }
    }

    /// ptproxy's own reply was written (`Ok(bytes)`) or not.
    pub fn sent(&mut self, r: std::io::Result<u64>) {
        match r {
            Ok(n) => self.bytes_down += n,
            Err(e) => {
                (self.client_end, self.client_code) = crate::http::io_end(&e);
                self.unsent = true;
            }
        }
    }

    /// A flow refused at its decision: nothing relayed, nothing sent.
    pub fn refuse(&mut self) {
        self.kind = "flow";
        self.connect = "not_attempted";
    }

    /// A connection failed with `e`: the message, and how the client's side
    /// ended when the error says so.
    pub fn fail(&mut self, e: String) {
        if self.client_end.is_empty() {
            self.client_end = client_failure(&e);
        }
        // Nothing on the client's side or the origin's explains it: ptproxy's own
        // (no /dev/pf, no gateway CA, broker, natlook…).
        if self.client_end.is_empty()
            && self.connect.is_empty()
            && self.origin_end.is_empty()
            && self.cut.is_none()
        {
            self.cut = Some("internal");
        }
        self.error = Some(e);
    }

    /// Write what is left of a client connection's records when it is done.
    /// A transparent connection that was not looked into is the flow itself;
    /// anything else is a `conn`, with the exchange or CONNECT flow in it.
    pub fn finish_connection(mut self) {
        if self.kind == "flow" {
            self.phase = Some(if self.flow_opened { "close" } else { "refused" });
            if self.conn.is_none() {
                if !self.emitted {
                    self.emit();
                }
                return;
            }
        }
        if self.kind == "conn" || self.kind.is_empty() {
            if !self.emitted {
                self.emit();
            }
            return;
        }
        if !self.emitted {
            self.emit();
        }
        let mut conn = self.clone();
        conn.id = self.conn.take().unwrap_or_else(new_id);
        conn.conn = None;
        conn.kind = "conn";
        conn.phase = None;
        conn.clear_exchange();
        conn.requests = Some(1);
        conn.emit();
    }

    /// Drop what belongs to the exchange, not to the connection carrying it.
    pub fn clear_exchange(&mut self) {
        self.status = None;
        self.path.clear();
        self.response = "";
        self.request_body = "";
        self.client_end = "";
        self.client_code = None;
        self.ended_by = None;
        self.error = None;
        self.cut = None;
        self.middleware = None;
        self.dlp = None;
        self.action = ""; // the decision was about the exchange
        self.rule.clear();
    }
}

// ---------- upstream ----------

/// One connection ptproxy opened (or tried to open) to an origin.
#[derive(Clone)]
pub struct Upstream {
    pub id: String,
    /// The client connection it was opened for.
    pub conn: Option<String>,
    pub ts_ms: u64,
    pub started: Instant,
    pub host: String,
    pub port: u16,
    pub proto: &'static str,
    pub tls_version: &'static str,
    pub ktls: &'static str,
    pub tls_group: Option<u16>,
    pub connect: &'static str,
    pub end: &'static str,
    pub code: Option<String>,
    pub message: Option<String>,
    /// ptproxy ended it on purpose (a DLP block aborting the request on it).
    pub cut_by_proxy: bool,
}

impl Upstream {
    pub fn begin(conn: &str, host: &str, port: u16, proto: &'static str) -> Upstream {
        Upstream {
            id: new_id(),
            conn: Some(conn.to_string()),
            ts_ms: now_ms(),
            started: Instant::now(),
            host: host.to_string(),
            port,
            proto,
            tls_version: "",
            ktls: "",
            tls_group: None,
            connect: "",
            end: "",
            code: None,
            message: None,
            cut_by_proxy: false,
        }
    }

    pub fn record(&self, duration_ms: u64) -> Value {
        let ended_by = match (self.connect, self.end) {
            _ if self.cut_by_proxy => "proxy",
            ("dns" | "denied" | "internal", _) => "proxy",
            ("ok", "complete") => "none",
            ("ok", "") => "none",
            ("ok", _) => "origin",
            _ => "origin",
        };
        json!({
            "type": "access", "kind": "upstream", "phase": null, "id": self.id, "conn": self.conn,
            "ts_ms": self.ts_ms, "duration_ms": duration_ms, "mode": null, "org": null, "user": null, "client_addr": null,
            "host": self.host, "path": null, "decision": null, "status": null, "ended_by": ended_by,
            "bytes_up": null, "bytes_down": null,
            "client": null,
            "proxy": {"message": self.message},
            "origin": {
                "host": self.host, "port": self.port, "conn": self.id, "connect": some_str(self.connect),
                "proto": some_str(self.proto), "tls": tls_version(self.tls_version), "ktls": some_str(self.ktls),
                "group": self.tls_group, "group_name": group_name(self.tls_group),
                "status": null, "end": some_str(self.end), "code": self.code, "bytes_out": null, "bytes_in": null,
            },
        })
    }

    pub fn emit(&self) {
        println!("{}", self.record(self.started.elapsed().as_millis() as u64));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_sort_by_time_and_do_not_repeat() {
        init_ids(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let a = id_at(1_700_000_000_000, 5);
        let b = id_at(1_700_000_000_000, 6);
        let c = id_at(1_700_000_000_001, 0);
        assert_eq!(a.len(), 26);
        assert!(a < b && b < c);
        let n: std::collections::HashSet<String> = (0..1000).map(|_| new_id()).collect();
        assert_eq!(n.len(), 1000);
    }

    fn base() -> Access {
        Access::begin("transparent", "10.2.0.3".into())
    }

    #[test]
    fn who_ended_it() {
        let ended = |a: &Access| a.record(0)["ended_by"].as_str().map(str::to_string);
        let mut r = base().request();
        r.action = "allow";
        r.client_end = "complete";
        r.origin_end = "complete";
        assert_eq!(ended(&r).as_deref(), Some("none"));
        r.client_end = "cancel";
        r.origin_end = "cancel"; // stopped by us because the client stopped
        assert_eq!(ended(&r).as_deref(), Some("client"));
        r.origin_end = "reset";
        r.client_end = "reset";
        assert_eq!(ended(&r).as_deref(), Some("origin"));
        r.cut = Some("cap");
        assert_eq!(ended(&r).as_deref(), Some("proxy"));
        let mut d = base().request();
        d.connect = "dns";
        assert_eq!(
            ended(&d).as_deref(),
            Some("proxy"),
            "resolution is the gateway's job"
        );
        d.connect = "refused";
        assert_eq!(ended(&d).as_deref(), Some("origin"));
        let mut b = base().request();
        b.action = "block";
        b.connect = "not_attempted";
        assert_eq!(ended(&b).as_deref(), Some("proxy"));
    }

    #[test]
    fn h3_connection_ends() {
        assert_eq!(
            conn_text_end("Remote error: ApplicationClose: H3_NO_ERROR", true),
            ("closed", Some("H3_NO_ERROR".into()))
        );
        assert_eq!(
            conn_text_end("Remote error: ApplicationClose: H3_INTERNAL_ERROR", false).0,
            "reset"
        );
        assert_eq!(conn_text_end("Remote error: Timeout", false).0, "timeout");
        assert_eq!(conn_text_end("Timeout", false).0, "timeout");
        assert_eq!(
            conn_text_end(
                "Local error: Application { code: H3_NO_ERROR, reason: \"\" }",
                true
            )
            .0,
            "complete"
        );
        assert_eq!(
            conn_text_end(
                "Local error: Application { code: H3_CLOSED_CRITICAL_STREAM, reason: \"x\" }",
                false
            )
            .0,
            "closed"
        );
    }

    #[test]
    fn whose_failure() {
        let mut a = base();
        a.fail("ClientHello timeout".into());
        assert_eq!((a.client_end, a.cut), ("timeout", None));
        let mut b = base();
        b.fail("client TLS handshake: alert 48 (does the client trust portti Root CA?)".into());
        assert_eq!((b.client_end, b.cut), ("error", None));
        let mut c = base();
        c.fail("natlook: Operation not permitted".into());
        assert_eq!(
            (c.client_end, c.cut),
            ("", Some("internal")),
            "ptproxy's own"
        );
        let mut d = base().request();
        d.connect = "dns";
        d.fail("resolve nx.example: no address".into());
        assert_eq!(d.cut, None, "explained by the origin side");
        assert_eq!(
            conn_text_end("Remote error: ApplicationClose: 0x0", false).0,
            "closed"
        );
    }

    #[test]
    fn own_replies() {
        let mut a = base().request();
        a.sent(Ok(187));
        a.local(403);
        assert_eq!(
            (a.status, a.bytes_down, a.client_end),
            (Some(403), 187, "complete")
        );
        let mut b = base().request();
        b.sent(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)));
        b.local(403);
        assert_eq!(
            (b.status, b.bytes_down, b.client_end),
            (Some(499), 0, "closed"),
            "nothing reached the client"
        );
    }

    #[test]
    fn unknown_is_null() {
        let mut f = base();
        f.kind = "flow";
        f.phase = Some("open");
        let v = f.record(5);
        assert!(v["status"].is_null());
        assert!(v["ended_by"].is_null());
        assert!(v["duration_ms"].is_null());
        assert!(v["origin"]["status"].is_null());
        assert_eq!(v["proxy"]["tls"], "none");
        let c = base().record(0);
        assert!(c["origin"].is_null(), "a conn has no origin part");
        assert_eq!(c["client_addr"], "10.2.0.3");
        assert_eq!(c["client"]["addr"], "10.2.0.3");
    }

    #[test]
    fn request_belongs_to_its_conn() {
        let c = base();
        let r = c.request();
        assert_eq!(r.conn.as_deref(), Some(c.id.as_str()));
        assert_ne!(r.id, c.id);
        assert_eq!(r.record(0)["kind"], "request");
    }
}
