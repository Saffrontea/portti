//! TLS inspection with HTTP/1.1 keep-alive and HTTP/2 (hyper) on both sides;
//! HTTP/3 clients (quic_inspect.rs) and plain HTTP (`serve_plain`) are
//! handled by the same per-request code, middlewares included.
//!
//! client ──TLS (minted leaf, ALPN h2|http/1.1)── ptproxy ──TLS (verified, ALPN)── origin
//!
//! Every request (h1) / stream (h2) is evaluated against the current policy
//! (host + path + user) and logged on its own line when its response body
//! ends. Upstream: one multiplexed h2 connection per client connection, or a
//! small pool of h1 connections.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{HeaderMap, HeaderValue, HOST};
use http::{Request, Response, StatusCode, Uri, Version};
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::body::{Body, Frame, SizeHint};
use hyper::client::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::borrow::BorrowMut;
use std::os::fd::{AsFd, AsRawFd};
use tokio::net::TcpStream;

use crate::access::{End, Upstream};
use crate::http::{block_page, split_host_port, uri_origin_path};
use crate::policy::{Action, Req};
use crate::{Access, Ctx};
use ptproxy_mw::{Requested, Scheme};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type RespBody = BoxBody<Bytes, BoxError>;
/// A client's request body, whichever protocol it came over.
pub type ReqBody = BoxBody<Bytes, BoxError>;
/// A request body as it goes upstream (counted; maybe through DLP).
type UpBody = ReqBody;
/// An idle upstream HTTP/1 connection, by the upstream it goes to.
type IdleH1 = (String, http1::SendRequest<UpBody>);

const MAX_LOGGED_PATH: usize = 256;
const MAX_IDLE_H1: usize = 8;
/// HTTP/1.1 requests at once to the origin, per client connection (each on
/// a connection of its own; like a browser's per-host limit): the rest wait
/// for one to finish. So an h2 client's streams fan out to an h1 origin in
/// parallel, but never to an unbounded number of connections.
const MAX_H1_INFLIGHT: usize = 8;
/// Connection-specific headers: never forwarded (and illegal in h2).
const HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn strip_hop(h: &mut HeaderMap) {
    // Connection can nominate additional hop-by-hop fields. Collect all
    // values before removing the Connection header itself.
    let nominated: Vec<http::header::HeaderName> = ["connection", "proxy-connection"]
        .iter()
        .flat_map(|name| h.get_all(*name).iter())
        .flat_map(|value| value.as_bytes().split(|&b| b == b','))
        .filter_map(|name| http::header::HeaderName::from_bytes(name.trim_ascii()).ok())
        .collect();
    for name in nominated {
        h.remove(name);
    }
    for name in HOP {
        h.remove(*name);
    }
}

fn authority_matches(uri: &Uri, headers: &HeaderMap, host: &str, port: u16) -> bool {
    let matches = |a: &str| split_host_port(a, port).is_some_and(|(h, p)| h == host && p == port);
    if uri.authority().is_some_and(|a| !matches(a.as_str())) {
        return false;
    }
    let mut values = headers.get_all(HOST).iter();
    match values.next() {
        Some(value) => values.next().is_none() && value.to_str().ok().is_some_and(matches),
        None => true, // an HTTP/1.0 origin-form request can omit Host
    }
}

fn format_authority(host: &str, port: u16, scheme: Scheme) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let default = if scheme == Scheme::Https { 443 } else { 80 };
    if port == default {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Lets policy rules match on an inspected request's headers.
impl crate::policy::HeaderSource for HeaderMap {
    fn header_values(&self, name: &str) -> Vec<String> {
        self.get_all(name)
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .collect()
    }
}

pub async fn serve<T>(
    client: T,
    host: String,
    port: u16,
    ctx: Arc<Ctx>,
    log: &mut Access,
) -> Result<(), String>
where
    T: BorrowMut<TcpStream> + Unpin + Send,
{
    log.tls = "inspected";
    // the client's socket, shown to the broker with private app dials
    let client_fd = client
        .borrow()
        .as_fd()
        .try_clone_to_owned()
        .ok()
        .map(Arc::new);
    // TLS and HTTP run on an owned dup of the socket (the caller's stays
    // untouched): an upgraded connection (WebSocket) outlives this call
    let client = owned_dup(client.borrow())?;
    let tls = ctx.tls.accept(&host, client).await?;
    log.ktls = tls.ktls();
    log.tls_version = tls.version();
    log.tls_group = tls.group();
    let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
    log.http = if h2 { "h2" } else { "h1" };

    let conn = Conn::new(host, port, ctx, log.clone(), Scheme::Https, None, client_fd);
    let c = conn.clone();
    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
        let c = c.clone();
        async move {
            Ok::<_, Infallible>(
                c.handle(req.map(|b| b.map_err(BoxError::from).boxed()))
                    .await,
            )
        }
    });
    let io = TokioIo::new(tls);
    let res = if h2 {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .serve_connection(io, svc)
            .await
    } else {
        hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(30))
            .keep_alive(true)
            .serve_connection(io, svc)
            .with_upgrades()
            .await
    };
    conn.release_client();
    conn.account(log);
    match res {
        Ok(()) => log.client_end = "closed",
        Err(e) => {
            log.client_end = match () {
                // quiet between requests: a keep-alive that ran out, not a client failing
                _ if e.is_timeout() && conn.served() > 0 => "idle",
                _ if e.is_timeout() => "timeout",
                _ if e.is_incomplete_message() || e.is_canceled() => "closed",
                _ => "error",
            };
            log.error = Some(format!("client connection: {e}"));
        }
    }
    Ok(())
}

/// One plain HTTP request whose policy decision the front end already
/// made (`log` is that request's record, with the decision). `head` is what
/// the front end read from `client` (the request head and maybe body
/// bytes): hyper reads it again. One request per connection, as each
/// request on a proxy connection may name another host: the response says
/// `Connection: close`.
/// `warn`: the front end decided on a warn page for this request (not yet acked).
pub async fn serve_plain(
    client: &mut TcpStream,
    head: Vec<u8>,
    host: String,
    port: u16,
    ctx: Arc<Ctx>,
    log: &mut Access,
    warn: Option<crate::urlfilter::Pending>,
) -> Result<(), String> {
    log.into_conn(); // the request inside is the exchange
    let client_fd = client.as_fd().try_clone_to_owned().ok().map(Arc::new);
    let conn = Conn::new(host, port, ctx, log.clone(), Scheme::Http, warn, client_fd);
    log.clear_exchange();
    let c = conn.clone();
    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
        let c = c.clone();
        async move {
            Ok::<_, Infallible>(
                c.handle(req.map(|b| b.map_err(BoxError::from).boxed()))
                    .await,
            )
        }
    });
    let io = TokioIo::new(Rewind {
        head,
        pos: 0,
        inner: owned_dup(client)?,
    });
    let res = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .keep_alive(false)
        .serve_connection(io, svc)
        .with_upgrades()
        .await;
    conn.release_client();
    conn.account(log);
    match res {
        Ok(()) => log.client_end = "closed",
        Err(e) => {
            log.client_end = if e.is_incomplete_message() || e.is_canceled() {
                "closed"
            } else {
                "error"
            };
            log.error = Some(format!("client connection: {e}"));
        }
    }
    Ok(())
}

/// Both sides of a WebSocket after the 101, counted as they go (also when
/// one side breaks off). Origin to client is copied. Client to origin is
/// copied too, or, with `scan`, parsed and scanned (ws.rs): a block, or a
/// stream that is no WebSocket, closes both sides (1008 / 1002).
async fn relay<C, O>(c: C, o: O, scan: WsScan, log: &mut Access)
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    O: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[cfg(feature = "dlp")]
    let mut up = scan.map(|(rules, st)| (crate::ws::UpScan::new(rules, st.clone()), st));
    #[cfg(not(feature = "dlp"))]
    let mut up: Option<(std::convert::Infallible, ())> = scan.map(|never| match never {});
    let (mut cr, mut cw) = tokio::io::split(c);
    let (mut or, mut ow) = tokio::io::split(o);
    let (mut cbuf, mut obuf) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
    let (mut c_open, mut o_open) = (true, true);
    let (mut c_in, mut o_out, mut down) = (0u64, 0u64, 0u64);
    let mut fail: Option<String> = None;
    while c_open || o_open {
        tokio::select! {
            r = cr.read(&mut cbuf), if c_open => match r {
                Ok(0) => {
                    c_open = false;
                    let _ = ow.shutdown().await;
                }
                Ok(n) => {
                    c_in += n as u64;
                    #[cfg(feature = "dlp")]
                    let fed = match &mut up {
                        Some((u, _)) => u.feed(&cbuf[..n]),
                        None => Ok(cbuf[..n].to_vec()),
                    };
                    #[cfg(not(feature = "dlp"))]
                    let fed: Result<Vec<u8>, std::convert::Infallible> = match &mut up {
                        Some((never, _)) => match *never {},
                        None => Ok(cbuf[..n].to_vec()),
                    };
                    match fed {
                        Ok(b) => {
                            if let Err(e) = ow.write_all(&b).await {
                                fail = Some(format!("origin: {e}"));
                                break;
                            }
                            o_out += b.len() as u64;
                        }
                        #[cfg(feature = "dlp")]
                        Err(stop) => {
                            let st = &up.as_ref().expect("only a scanner stops").1;
                            let _ = cw.write_all(&crate::ws::close(stop.code, &stop.reason, false)).await;
                            let _ = ow.write_all(&crate::ws::close(stop.code, &stop.reason, true)).await;
                            let _ = (cw.shutdown().await, ow.shutdown().await);
                            match stop.rule {
                                Some(rule) => {
                                    st.set_blocked(&rule);
                                    log.action = "block";
                                    log.rule = rule;
                                }
                                None => fail = Some(stop.reason),
                            }
                            (log.client_end, log.origin_end) = ("closed", "cancel");
                            break;
                        }
                    }
                }
                Err(e) => {
                    fail = Some(format!("client: {e}"));
                    break;
                }
            },
            r = or.read(&mut obuf), if o_open => match r {
                Ok(0) => {
                    o_open = false;
                    let _ = cw.shutdown().await;
                }
                Ok(n) => {
                    if let Err(e) = cw.write_all(&obuf[..n]).await {
                        fail = Some(format!("client: {e}"));
                        break;
                    }
                    down += n as u64;
                }
                Err(e) => {
                    fail = Some(format!("origin: {e}"));
                    break;
                }
            },
        }
    }
    (log.bytes_up, log.bytes_down) = (c_in, down);
    log.origin_bytes_out = Some(o_out);
    match fail {
        Some(e) => {
            log.error = Some(format!("websocket: {e}"));
            if log.client_end.is_empty() {
                (log.client_end, log.origin_end) = ("error", "cancel");
            }
        }
        None if log.client_end.is_empty() => {
            (log.client_end, log.origin_end) = ("closed", "closed")
        }
        None => {}
    }
}

/// A second descriptor for the client's socket, owned (an upgraded
/// connection is handed to a task that outlives the call).
fn owned_dup(s: &TcpStream) -> Result<TcpStream, String> {
    let fd = s
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("dup: {e}"))?;
    let std = std::net::TcpStream::from(fd);
    std.set_nonblocking(true).map_err(|e| e.to_string())?;
    TcpStream::from_std(std).map_err(|e| e.to_string())
}

/// A socket with bytes already read from it put back in front.
struct Rewind {
    head: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl tokio::io::AsyncRead for Rewind {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.head.len() {
            let n = buf.remaining().min(self.head.len() - self.pos);
            let from = self.pos;
            buf.put_slice(&self.head[from..from + n]);
            self.pos += n;
            if self.pos == self.head.len() {
                self.head = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Rewind {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// An upstream connection in use, with its `upstream` record's id.
enum Proto {
    Unknown,
    H2(String, http2::SendRequest<UpBody>),
    H1,
    H3(String, H3Up),
}

enum Fresh {
    H2(http2::SendRequest<UpBody>),
    H1(http1::SendRequest<UpBody>),
    H3(H3Up),
}

/// An HTTP/3 connection to the origin (multiplexed like h2).
#[derive(Clone)]
struct H3Up {
    send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    closed: Arc<std::sync::atomic::AtomicBool>,
}

const H3_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Why ptproxy closed an h1 upstream connection (it cannot be reused after
/// either): 0 = it did not, CUT_READ, CUT_DLP. Its `upstream` record says so.
pub type H1Cut = Arc<std::sync::atomic::AtomicU8>;
/// We stopped reading a response body (the exchange is over for us).
pub const CUT_READ: u8 = 1;
/// DLP stopped the request body being sent on it.
pub const CUT_DLP: u8 = 2;

/// How long a request whose body DLP stopped may take to fail on its own.
const DLP_GRACE: Duration = Duration::from_secs(1);
/// How long an origin's h3 is not tried again after it failed.
const H3_BROKEN: Duration = Duration::from_secs(300);

/// Why an upstream h3 attempt failed. Only the origin's failures mark its
/// h3 broken (H3_BROKEN); a full UDP socket budget is ours, so that request
/// alone goes over TCP.
enum H3Fail {
    Local(String),
    Origin(String),
}

impl From<String> for H3Fail {
    fn from(m: String) -> H3Fail {
        H3Fail::Origin(m)
    }
}
/// Longest an Alt-Svc advertisement is believed (its `ma` may be longer).
const ALT_SVC_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
const ALT_SVC_MAX_ENTRIES: usize = 4096;

/// What origins said about HTTP/3 (RFC 7838 Alt-Svc), per host:port. Only
/// an alternative on the same host is taken (`h3=":443"`): another host would
/// be another policy name.
#[derive(Default)]
pub struct AltSvc {
    m: Mutex<std::collections::HashMap<(String, u16), AltEntry>>,
}

#[derive(Clone, Copy)]
struct AltEntry {
    /// h3 offered on this port, until then.
    h3: Option<(u16, Instant)>,
    broken_until: Option<Instant>,
}

impl AltSvc {
    /// Port to use h3 on for `host:port`, if offered and not failing.
    fn h3(&self, host: &str, port: u16) -> Option<u16> {
        let m = self.m.lock().unwrap();
        let e = m.get(&(host.to_string(), port))?;
        let now = Instant::now();
        if e.broken_until.is_some_and(|b| b > now) {
            return None;
        }
        e.h3.filter(|(_, until)| *until > now).map(|(p, _)| p)
    }

    fn broken(&self, host: &str, port: u16) {
        let mut m = self.m.lock().unwrap();
        if let Some(e) = m.get_mut(&(host.to_string(), port)) {
            e.broken_until = Some(Instant::now() + H3_BROKEN);
        }
    }

    /// Take note of a response's Alt-Svc header(s).
    fn learn(&self, host: &str, port: u16, headers: &HeaderMap) {
        let mut offer = None;
        let mut seen = false;
        for v in headers.get_all(http::header::ALT_SVC) {
            let Ok(v) = v.to_str() else { continue };
            seen = true;
            if let Some(o) = parse_alt_svc_h3(v) {
                offer = Some(o);
                break;
            }
        }
        if !seen {
            return;
        }
        let mut m = self.m.lock().unwrap();
        let key = (host.to_string(), port);
        match offer {
            Some(Some((p, ma))) => {
                if m.len() >= ALT_SVC_MAX_ENTRIES && !m.contains_key(&key) {
                    m.clear();
                }
                let e = m.entry(key).or_insert(AltEntry {
                    h3: None,
                    broken_until: None,
                });
                e.h3 = Some((p, Instant::now() + ma.min(ALT_SVC_MAX_AGE)));
            }
            Some(None) => {
                m.remove(&key); // "clear"
            }
            None => {}
        }
    }
}

/// From one Alt-Svc value: `Some(Some((port, max_age)))` for a same-host h3
/// alternative, `Some(None)` for `clear`, `None` when it offers no such h3.
fn parse_alt_svc_h3(v: &str) -> Option<Option<(u16, Duration)>> {
    if v.trim() == "clear" {
        return Some(None);
    }
    for alt in v.split(',') {
        let mut parts = alt.split(';').map(str::trim);
        let Some((proto, auth)) = parts.next().and_then(|p| p.split_once('=')) else {
            continue;
        };
        if proto.trim() != "h3" {
            continue;
        }
        let auth = auth.trim().trim_matches('"');
        let Some(port) = auth.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()) else {
            continue;
        };
        let mut ma = Duration::from_secs(86400);
        for p in parts {
            if let Some(x) = p
                .strip_prefix("ma=")
                .and_then(|x| x.trim_matches('"').parse::<u64>().ok())
            {
                ma = Duration::from_secs(x);
            }
        }
        if ma.is_zero() {
            continue;
        }
        return Some(Some((port, ma)));
    }
    None
}

/// One inspected client connection: its requests, its upstream connection(s).
pub struct Conn {
    host: String,
    port: u16,
    /// Https: inspected TLS (the client's and the origin's). Http: plain
    /// HTTP, where the front end has already decided on the policy.
    scheme: Scheme,
    ctx: Arc<Ctx>,
    base: Access,
    proto: tokio::sync::Mutex<Proto>,
    h1_idle: Arc<Mutex<Vec<IdleH1>>>,
    /// MAX_H1_INFLIGHT: a permit per HTTP/1.1 request in flight
    h1_slots: Arc<tokio::sync::Semaphore>,
    requests: AtomicU64,
    /// Client-side bytes of all requests: (in, out).
    totals: Arc<(AtomicU64, AtomicU64)>,
    /// Upstream connections outliving this one were closed by us.
    alive: Arc<()>,
    up_ktls: Mutex<(&'static str, &'static str, Option<u16>)>, // (ktls, version, group) of the most recent upstream connection
    /// h1 upstream connections whose response we stopped reading (which
    /// closes them): by `upstream` id.
    h1_cut: Mutex<std::collections::HashMap<String, H1Cut>>,
    /// Plain HTTP: a warn page the front end decided on.
    warn: Option<crate::urlfilter::Pending>,
    /// The client's socket (a dup), shown to the broker, which decides from
    /// it who may reach which private app. None (QUIC, or the client
    /// connection is over: `release_client`): public dials only.
    client_fd: Mutex<Option<Arc<std::os::fd::OwnedFd>>>,
}

/// A continue form is small.
const MAX_CONTINUE_FORM: usize = 4096;

/// A whole small body; None if it fails or exceeds `max`.
async fn read_small(mut body: UpBody, max: usize) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    while let Some(f) = body.frame().await {
        if let Ok(d) = f.ok()?.into_data() {
            v.extend_from_slice(&d);
            if v.len() > max {
                return None;
            }
        }
    }
    Some(v)
}

fn text(status: u16, body: String) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    r.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// What the client's side did, as seen by whoever writes the response to it
/// (h3 knows the stream's codes; hyper does not tell).
#[derive(Default)]
pub struct ClientNote {
    state: Mutex<(Option<End>, bool)>,
}

impl ClientNote {
    /// The client's side ended this way while its response was written.
    pub fn ended(&self, end: End) {
        self.state.lock().unwrap().0 = Some(end);
    }
    /// The status line could not be sent (the client was gone).
    pub fn unsent(&self) {
        self.state.lock().unwrap().1 = true;
    }
}

/// A request's body as it is passed on: bytes, and whether it ended.
#[derive(Default)]
pub struct ReqStats {
    n: AtomicU64,
    done: std::sync::atomic::AtomicBool,
}

impl ReqStats {
    fn body(&self) -> &'static str {
        match (
            self.done.load(Ordering::Relaxed),
            self.n.load(Ordering::Relaxed),
        ) {
            (true, 0) => "none",
            (true, _) => "complete",
            (false, _) => "partial",
        }
    }
}

/// How handling a request turned out, before its body is passed on.
enum Outcome {
    Local(Response<Full<Bytes>>),
    Origin(http::response::Parts, RespBody, Option<(u64, String)>),
    /// The origin switched protocols (101, WebSocket): its side, to be
    /// joined with the client's once both have upgraded; the DLP the
    /// client's messages go through, if any applies.
    Upgrade(http::response::Parts, hyper::upgrade::OnUpgrade, WsScan),
}

/// The DLP rules a WebSocket's client messages are scanned with (ws.rs).
#[cfg(feature = "dlp")]
type WsScan = Option<(
    Vec<Arc<ptproxy_mw_dlp::CompiledRule>>,
    Arc<crate::dlp::DlpState>,
)>;
#[cfg(not(feature = "dlp"))]
type WsScan = Option<std::convert::Infallible>;

/// An HTTP/1.1 WebSocket handshake (RFC 6455 4.1): GET, `Connection:
/// upgrade`, `Upgrade: websocket`. Other upgrades (h2c, ...) are not carried:
/// their headers are hop-by-hop and dropped as before.
fn is_websocket(method: &http::Method, version: Version, h: &HeaderMap) -> bool {
    let token = |name: http::header::HeaderName, want: &str| {
        h.get_all(name).iter().any(|v| {
            v.as_bytes()
                .split(|&b| b == b',')
                .any(|t| t.trim_ascii().eq_ignore_ascii_case(want.as_bytes()))
        })
    };
    method == http::Method::GET
        && version == Version::HTTP_11
        && token(http::header::CONNECTION, "upgrade")
        && token(http::header::UPGRADE, "websocket")
}

/// A request that failed on the way to the origin.
struct SendErr {
    status: u16,
    msg: String,
    connect: &'static str,
    up: Option<String>,
    origin_end: &'static str,
    origin_code: Option<String>,
}

impl SendErr {
    fn connect(status: u16, msg: String, up: Option<String>) -> SendErr {
        let connect = crate::broker::connect_failure(status, &msg);
        SendErr {
            status,
            msg,
            connect,
            up,
            origin_end: "",
            origin_code: None,
        }
    }
    /// Failed on connection `up` (`connect`: ok when opened for this request, else reused).
    fn on(up: &str, connect: &'static str, msg: String, end: End) -> SendErr {
        SendErr {
            status: 502,
            msg,
            connect,
            up: Some(up.to_string()),
            origin_end: end.0,
            origin_code: end.1,
        }
    }
}

/// A request's record until a response for it exists: if the client goes
/// away first (hyper drops the handler), it is written with 499.
struct Unanswered(Option<Access>);

impl Drop for Unanswered {
    fn drop(&mut self) {
        if let Some(mut l) = self.0.take() {
            l.status = Some(499);
            l.client_end = if l.http == "h1" { "closed" } else { "cancel" };
            if l.connect == "pending" {
                l.connect = ""; // the client left while we were getting a connection
                l.origin_end = "cancel";
            }
            l.emit();
        }
    }
}

impl Conn {
    /// The client connection is over: let go of its socket (a dup kept here
    /// would keep it open while anything still holds this Conn).
    pub fn release_client(&self) {
        self.client_fd.lock().unwrap().take();
    }

    /// `base`: the connection's record; each request is a record of its own.
    pub fn new(
        host: String,
        port: u16,
        ctx: Arc<Ctx>,
        base: Access,
        scheme: Scheme,
        warn: Option<crate::urlfilter::Pending>,
        client_fd: Option<Arc<std::os::fd::OwnedFd>>,
    ) -> Arc<Conn> {
        Arc::new(Conn {
            host,
            port,
            scheme,
            ctx,
            base,
            proto: tokio::sync::Mutex::new(Proto::Unknown),
            h1_idle: Arc::new(Mutex::new(Vec::new())),
            h1_slots: Arc::new(tokio::sync::Semaphore::new(MAX_H1_INFLIGHT)),
            requests: AtomicU64::new(0),
            totals: Arc::new((AtomicU64::new(0), AtomicU64::new(0))),
            alive: Arc::new(()),
            up_ktls: Mutex::new(("", "", None)),
            h1_cut: Mutex::new(std::collections::HashMap::new()),
            warn,
            client_fd: Mutex::new(client_fd),
        })
    }

    /// Requests handled so far (each wrote its own record).
    pub fn served(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    /// Put the connection's totals into its record.
    pub fn account(&self, log: &mut Access) {
        log.requests = Some(self.served());
        log.bytes_up = self.totals.0.load(Ordering::Relaxed);
        log.bytes_down = self.totals.1.load(Ordering::Relaxed);
    }

    fn authority(&self) -> String {
        format_authority(&self.host, self.port, self.scheme)
    }

    /// Policy, upstream, response rules and logging for one request.
    pub async fn handle(self: &Arc<Self>, req: Request<ReqBody>) -> Response<RespBody> {
        self.handle_noted(req, None).await
    }

    /// As `handle`; `note` is where the caller tells how the client's side
    /// ended while the response was written.
    pub async fn handle_noted(
        self: &Arc<Self>,
        req: Request<ReqBody>,
        note: Option<Arc<ClientNote>>,
    ) -> Response<RespBody> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let mut log = self.base.request();
        log.method = req.method().to_string();
        log.http = match req.version() {
            Version::HTTP_3 => "h3",
            Version::HTTP_2 => "h2",
            _ => "h1",
        };
        // Canonical (http::canonical_path): what policy evaluates is what the
        // origin gets; a path origins could read in different ways is refused.
        let path = uri_origin_path(req.uri());
        log.path = match &path {
            Ok(p) => p.as_str(),
            Err(_) => req.uri().path(),
        }
        .chars()
        .take(MAX_LOGGED_PATH)
        .collect();
        let stats = Arc::new(ReqStats::default());
        let (mut parts, body) = req.into_parts();
        let client_up = if is_websocket(&parts.method, parts.version, &parts.headers) {
            parts.extensions.remove::<hyper::upgrade::OnUpgrade>()
        } else {
            None
        };
        let body = Counted {
            inner: body,
            stats: stats.clone(),
        }
        .boxed();
        let req = Request::from_parts(parts, body);

        let mut pending = Unanswered(Some(log));
        let out = match &path {
            Ok(p) => self.decide(req, p, pending.0.as_mut().unwrap()).await,
            Err(e) => {
                let log = pending.0.as_mut().unwrap();
                log.action = "block";
                log.rule = "bad-path".into();
                log.error = Some(e.to_string());
                self.local(log, text(400, format!("ptproxy: {e}\n")))
            }
        };
        let log = pending.0.take().unwrap();
        let (parts, body, cap) = match out {
            Outcome::Local(resp) => {
                let (parts, body) = resp.into_parts();
                (parts, body.map_err(|never| match never {}).boxed(), None)
            }
            Outcome::Origin(parts, body, cap) => (parts, body, cap),
            Outcome::Upgrade(parts, origin_up, scan) => {
                return self.tunnel(log, parts, client_up, origin_up, scan);
            }
        };
        let mut log = log;
        log.status = Some(parts.status.as_u16());
        let done = body.is_end_stream();
        let body = Logged {
            inner: body,
            down: 0,
            done,
            req: stats,
            log: Some(log),
            cap,
            totals: self.totals.clone(),
            note,
        };
        Response::from_parts(parts, body.boxed())
    }

    async fn decide(
        self: &Arc<Self>,
        req: Request<UpBody>,
        path: &str,
        log: &mut Access,
    ) -> Outcome {
        // All authority fields must agree with the origin selected for
        // this connection. Never silently ignore malformed or conflicting
        // Host values or an explicitly different port.
        if !authority_matches(req.uri(), req.headers(), &self.host, self.port) {
            log.action = "block";
            log.rule = "authority-mismatch".into();
            return self.local(
                log,
                text(
                    421,
                    format!(
                        "ptproxy: request authority does not match {}\n",
                        self.authority()
                    ),
                ),
            );
        }
        if req.method() == http::Method::POST
            && path.split('?').next() == Some(crate::urlfilter::CONTINUE_PATH)
        {
            return self.continue_form(req, log).await;
        }
        if self.scheme == Scheme::Http {
            if let Some(w) = &self.warn {
                // decided by the front end; acked meanwhile (another tab)?
                if !self.ctx.urlf.acked(
                    &log.org,
                    &crate::urlfilter::who_key(log),
                    &w.rule,
                    &self.host,
                ) {
                    log.warn = Some("shown");
                    let page = self.ctx.urlf.page(
                        log,
                        &self.host,
                        &w.rule,
                        w.ttl,
                        &crate::urlfilter::display(&log.categories),
                        path,
                    );
                    return self.local(log, page);
                }
                log.action = "allow";
                log.warn = Some("continued");
            }
            return self.forward(req, path, log).await; // decided by the front end
        }

        let pol = self.ctx.policy();
        log.policy_version = pol.version;
        // Address-based identity is looked up per request: a login (or an
        // expiry) on the portal applies to connections that are already open.
        if !self.base.cred_user {
            log.set_who(&self.ctx.identity(&pol, &log.client));
        }
        if log.org.is_empty() && pol.require_auth {
            if let Some(a) = self.ctx.portal_usable(&pol, &log.client) {
                log.action = "auth";
                log.rule = "portal".into();
                let original = format!("https://{}{path}", self.authority());
                return self.local(
                    log,
                    crate::portal::unauthenticated(&a, req.method(), &original),
                );
            }
        }
        let who = log.who(&pol);
        let user = who.user;
        let rules = pol.scope(who.org);
        let cats = self.ctx.categories(rules, &self.host, log);
        let d = pol
            .evaluate_app(who.org, &self.host, "tcp", self.port, user)
            .unwrap_or_else(|| {
                rules.evaluate(
                    &self.host,
                    &cats,
                    Req::new(Some(path), req.method().as_str(), req.headers()),
                    user,
                )
            });
        log.rule = d.rule.to_string();
        log.action = d.action.as_str();
        if d.unavailable {
            log.error = Some("category database unavailable (fail-closed)".into());
        }
        if d.action == Action::Warn {
            if !self.ctx.urlf.acked(
                &log.org,
                &crate::urlfilter::who_key(log),
                d.rule,
                &self.host,
            ) {
                log.warn = Some("shown");
                let page = self.ctx.urlf.page(
                    log,
                    &self.host,
                    d.rule,
                    d.warn_ttl,
                    &crate::urlfilter::display(&log.categories),
                    path,
                );
                return self.local(log, page);
            }
            log.action = "allow";
            log.warn = Some("continued");
        }
        if d.action == Action::Block {
            let page = block_page(
                &self.host,
                Some(&log.path),
                user.map(|u| u.name.as_str()),
                d.rule,
                pol.version,
            );
            return self.local(log, text(403, page));
        }
        if d.unmet(log.level()) {
            log.action = "auth";
            self.ctx.note_needed(&pol, &log.client, &self.host);
            let original = format!("https://{}{path}", self.authority());
            return match self.ctx.portal_usable(&pol, &log.client) {
                Some(a) => self.local(
                    log,
                    crate::portal::unauthenticated(&a, req.method(), &original),
                ),
                None => self.local(
                    log,
                    text(
                        403,
                        "ptproxy: this destination requires a user login\n".into(),
                    ),
                ),
            };
        }
        drop(pol);
        self.forward(req, path, log).await
    }

    /// An allowed request: middlewares, the origin, the response head
    /// through the middlewares and then the response rules.
    async fn forward(&self, req: Request<UpBody>, path: &str, log: &mut Access) -> Outcome {
        let version = req.version();
        let (mut parts, body) = req.into_parts();
        // decided like any request; carried on an HTTP/1.1 connection of its own
        let ws = is_websocket(&parts.method, version, &parts.headers);
        let mut state = http::Extensions::new();
        let mut up_path = path.to_string();
        if !self.ctx.mw.is_empty() {
            // origin-form, whatever the client sent (absolute-form on h2/h3 and when proxied)
            if let Ok(u) = path.parse::<Uri>() {
                parts.uri = u;
            }
            let answered = match self.ctx.mw.request(&mut parts, &self.mw_cx(log)) {
                Requested::Forward => None,
                Requested::Answered(a) => Some(a),
            };
            if let Some(a) = answered {
                log.middleware = Some(a.by);
                return self.local(log, a.response.map(Full::new));
            }
            state = std::mem::take(&mut parts.extensions);
            // a middleware may have rewritten it: canonical again, or refused
            up_path = match uri_origin_path(&parts.uri) {
                Ok(p) => p,
                Err(e) => {
                    log.error = Some(format!("middleware path: {e}"));
                    return self.local(log, text(500, format!("ptproxy: middleware path: {e}\n")));
                }
            };
        }

        // DLP for a WebSocket: what the client sends after the 101 is scanned
        // per message (ws.rs), by every rule in scope whatever its methods.
        #[cfg_attr(not(feature = "dlp"), allow(unused_mut))]
        let mut ws_scan: WsScan = None;
        if ws {
            let prepared = {
                let pol = self.ctx.policy();
                let who = log.who(&pol);
                let rs = pol.scope(who.org);
                let cats = self
                    .ctx
                    .phase_categories(rs, &self.host, rs.dlp_by_category);
                crate::dlp::prepare_ws(&rs.dlp_for(&self.host, &cats, path, None, who.user))
            };
            match prepared {
                crate::dlp::WsPrepared::None => {}
                crate::dlp::WsPrepared::Refuse(rule, st) => {
                    log.dlp = Some(st);
                    return self.dlp_block(log, rule);
                }
                #[cfg(feature = "dlp")]
                crate::dlp::WsPrepared::Scan(rules, st) => {
                    // no extension (permessage-deflate): the scanner reads messages as sent
                    parts.headers.remove("sec-websocket-extensions");
                    log.dlp = Some(st.clone());
                    ws_scan = Some((rules, st));
                }
            }
        }

        // DLP: the body as it goes upstream (after the middlewares).
        #[cfg_attr(not(feature = "dlp"), allow(unused_mut))]
        let mut body = body;
        #[cfg_attr(not(feature = "dlp"), allow(unused_mut))]
        let mut dlp_watch: Option<Arc<crate::dlp::DlpState>> = None;
        if !body.is_end_stream() {
            let prepared = {
                let pol = self.ctx.policy();
                let who = log.who(&pol);
                let rs = pol.scope(who.org);
                let cats = self
                    .ctx
                    .phase_categories(rs, &self.host, rs.dlp_by_category);
                let rules = rs.dlp_for(
                    &self.host,
                    &cats,
                    path,
                    Some(parts.method.as_str()),
                    who.user,
                );
                crate::dlp::prepare(&rules, &parts.headers)
            };
            match prepared {
                crate::dlp::Prepared::None => {}
                crate::dlp::Prepared::Refuse(rule, st) => {
                    log.dlp = Some(st);
                    return self.dlp_block(log, rule);
                }
                crate::dlp::Prepared::Unscanned(st) => log.dlp = Some(st),
                #[cfg(feature = "dlp")]
                crate::dlp::Prepared::Scan(scanner, st) => {
                    body = crate::dlp::DlpBody::new(body, scanner, st.clone()).boxed();
                    log.dlp = Some(st.clone());
                    dlp_watch = Some(st);
                }
            }
        }
        let req = Request::from_parts(parts, body);

        log.connect = "pending"; // for a client that leaves while we connect
        let sent = match &dlp_watch {
            None => self.send(req, &up_path, None, ws).await,
            Some(st) => {
                // A blocked body fails the upstream request; if that does not
                // end it (an h3 origin may not answer a reset), stop waiting.
                let send = self.send(req, &up_path, Some(st.as_ref()), ws);
                tokio::pin!(send);
                tokio::select! {
                    r = &mut send => r,
                    rule = async {
                        let r = st.wait_blocked().await;
                        tokio::time::sleep(DLP_GRACE).await;
                        r
                    } => Err(SendErr { status: 403, msg: format!("request body blocked by dlp rule {rule}"), connect: "ok", up: None, origin_end: "cancel", origin_code: None }),
                }
            }
        };
        if let Some(rule) = log.dlp.as_ref().and_then(|d| d.blocked_rule()) {
            match &sent {
                Ok((_, up_http, up, fresh)) => {
                    (log.upstream_http, log.origin_conn) = (*up_http, Some(up.clone()));
                    log.connect = if *fresh { "ok" } else { "reused" };
                }
                Err(e) => (log.connect, log.origin_conn) = (e.connect, e.up.clone()),
            }
            log.origin_end = "cancel";
            return self.dlp_block(log, rule);
        }
        match sent {
            Ok((resp, up_http, up, fresh)) => {
                log.upstream_http = up_http;
                log.origin_conn = Some(up);
                log.connect = if fresh { "ok" } else { "reused" };
                log.response = "origin";
                (
                    log.upstream_ktls,
                    log.upstream_tls_version,
                    log.upstream_tls_group,
                ) = *self.up_ktls.lock().unwrap();
                let (mut parts, body) = resp.into_parts();
                log.origin_status = Some(parts.status.as_u16());
                if self.scheme == Scheme::Https {
                    self.ctx
                        .alt_svc
                        .learn(&self.host, self.port, &parts.headers);
                }
                if !self.ctx.mw.is_empty() {
                    if let Some(a) = self.ctx.mw.response(&mut parts, &self.mw_cx(log), &state) {
                        log.middleware = Some(a.by);
                        log.origin_end = "cancel"; // its body is not read
                        drop(body);
                        return self.local(log, a.response.map(Full::new));
                    }
                }

                // Response phase: evaluate the head (as the middlewares left it) against response_rules.
                enum Rd {
                    Pass,
                    Block(String),
                    Cap(u64, String),
                }
                let decision = {
                    let pol = self.ctx.policy();
                    let who = log.who(&pol);
                    let ct = parts
                        .headers
                        .get(http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok());
                    let cl = parts
                        .headers
                        .get(http::header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok());
                    let info = crate::policy::Resp {
                        status: parts.status.as_u16(),
                        content_type: ct,
                        content_length: cl,
                    };
                    let rs = pol.scope(who.org);
                    let cats = self
                        .ctx
                        .phase_categories(rs, &self.host, rs.response_by_category);
                    match rs.evaluate_response(&self.host, &cats, Some(path), who.user, &info) {
                        crate::policy::RespAction::Pass => Rd::Pass,
                        crate::policy::RespAction::Block { rule } => Rd::Block(rule.to_string()),
                        crate::policy::RespAction::Cap { limit, rule } => {
                            Rd::Cap(limit, rule.to_string())
                        }
                    }
                };

                let cap = match decision {
                    Rd::Block(rule) => {
                        log.action = "block";
                        log.rule = rule;
                        log.origin_end = "cancel"; // its body is not read
                        let who = (!log.user.is_empty()).then_some(log.user.clone());
                        let page = block_page(
                            &self.host,
                            Some(&log.path),
                            who.as_deref(),
                            &log.rule,
                            log.policy_version,
                        );
                        drop(body);
                        return self.local(log, text(403, page));
                    }
                    Rd::Cap(limit, rule) => Some((limit, rule)),
                    Rd::Pass => None,
                };

                strip_hop(&mut parts.headers);
                parts.version = version;
                if ws && parts.status == StatusCode::SWITCHING_PROTOCOLS {
                    if ws_scan.is_some() && parts.headers.contains_key("sec-websocket-extensions") {
                        // not offered: the messages could not be read as sent
                        log.origin_end = "cancel";
                        log.error = Some(
                            "websocket: the origin chose an extension ptproxy did not offer".into(),
                        );
                        drop(body);
                        return self.local(
                            log,
                            text(502, "ptproxy: websocket extension not offered\n".into()),
                        );
                    }
                    if let Some(up) = parts.extensions.remove::<hyper::upgrade::OnUpgrade>() {
                        parts.headers.insert(
                            http::header::CONNECTION,
                            HeaderValue::from_static("upgrade"),
                        );
                        parts
                            .headers
                            .insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
                        log.upgrade = Some("websocket");
                        drop(body);
                        return Outcome::Upgrade(parts, up, ws_scan);
                    }
                }
                Outcome::Origin(parts, body, cap)
            }
            Err(e) => {
                log.connect = e.connect;
                log.origin_conn = e.up;
                (log.origin_end, log.origin_code) = (e.origin_end, e.origin_code);
                log.error = Some(e.msg.clone());
                self.local(log, text(e.status, format!("ptproxy: {}\n", e.msg)))
            }
        }
    }

    /// An idle pooled HTTP/1.1 connection still open, if there is one.
    fn idle_h1(&self) -> Option<(String, http1::SendRequest<UpBody>)> {
        let mut v = self.h1_idle.lock().unwrap();
        while let Some((id, s)) = v.pop() {
            if !s.is_closed() {
                return Some((id, s));
            }
        }
        None
    }

    /// A WebSocket handshake to the origin over a connection of its own.
    async fn send_ws(
        &self,
        parts: http::request::Parts,
        body: UpBody,
        path: &str,
    ) -> Result<(Response<RespBody>, &'static str, String, bool), SendErr> {
        let (sender, up) = self.connect_any(true).await?;
        let failed = |what: &str, e: &dyn std::fmt::Display| {
            SendErr::on(&up, "ok", format!("upstream {what}: {e}"), ("reset", None))
        };
        let Fresh::H1(mut s) = sender else {
            return Err(failed("websocket", &"origin not on HTTP/1.1"));
        };
        let mut headers = parts.headers;
        strip_hop(&mut headers);
        headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("upgrade"),
        );
        headers.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(
            HOST,
            HeaderValue::from_str(&self.authority()).map_err(|e| failed("host", &e))?,
        );
        let mut r = Request::builder()
            .method(parts.method)
            .uri(path)
            .version(Version::HTTP_11)
            .body(body)
            .map_err(|e| failed("request", &e))?;
        *r.headers_mut() = headers;
        s.ready().await.map_err(|e| failed("h1", &e))?;
        let resp = s.send_request(r).await.map_err(|e| failed("h1", &e))?;
        Ok((
            resp.map(|b| b.map_err(BoxError::from).boxed()),
            "h1",
            up,
            true,
        ))
    }

    /// The origin answered 101: once the client's side has switched too,
    /// relay bytes both ways until either ends; the request's record is
    /// written then, with what went each way.
    fn tunnel(
        &self,
        mut log: Access,
        parts: http::response::Parts,
        client_up: Option<hyper::upgrade::OnUpgrade>,
        origin_up: hyper::upgrade::OnUpgrade,
        scan: WsScan,
    ) -> Response<RespBody> {
        log.status = Some(parts.status.as_u16());
        let empty = || {
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed()
        };
        let Some(client_up) = client_up else {
            // hyper offers every HTTP/1.1 request the upgrade: not expected
            log.error = Some("websocket: the client side cannot switch protocols".into());
            log.status = Some(502);
            (log.client_end, log.origin_end) = ("error", "cancel");
            log.emit();
            let mut r = Response::new(empty());
            *r.status_mut() = StatusCode::BAD_GATEWAY;
            return r;
        };
        let totals = self.totals.clone();
        tokio::spawn(async move {
            let joined = tokio::try_join!(
                async { client_up.await.map_err(|e| format!("client upgrade: {e}")) },
                async { origin_up.await.map_err(|e| format!("origin upgrade: {e}")) },
            );
            match joined {
                Ok((c, o)) => relay(TokioIo::new(c), TokioIo::new(o), scan, &mut log).await,
                Err(e) => {
                    log.error = Some(e);
                    (log.client_end, log.origin_end) = ("error", "cancel");
                }
            }
            log.origin_bytes_in = Some(log.bytes_down);
            totals.0.fetch_add(log.bytes_up, Ordering::Relaxed);
            totals.1.fetch_add(log.bytes_down, Ordering::Relaxed);
            log.emit();
        });
        Response::from_parts(parts, empty())
    }

    /// A request body stopped by DLP rule `rule`: the client gets the block page.
    fn dlp_block(&self, log: &mut Access, rule: String) -> Outcome {
        log.action = "block";
        log.rule = rule;
        let who = (!log.user.is_empty()).then_some(log.user.clone());
        let page = block_page(
            &self.host,
            Some(&log.path),
            who.as_deref(),
            &log.rule,
            log.policy_version,
        );
        self.local(log, text(403, page))
    }

    /// What a middleware is told about this exchange.
    fn mw_cx<'a>(&'a self, log: &'a Access) -> ptproxy_mw::Cx<'a> {
        let level = match log.level {
            "user" => Some(ptproxy_mw::Level::User),
            "device" => Some(ptproxy_mw::Level::Device),
            _ => None,
        };
        ptproxy_mw::Cx {
            request_id: &log.id,
            client_addr: &log.client,
            org: (!log.org.is_empty()).then_some(log.org.as_str()),
            user: level
                .filter(|_| !log.user_id.is_empty())
                .map(|level| ptproxy_mw::User {
                    id: &log.user_id,
                    name: &log.user,
                    level,
                }),
            scheme: self.scheme,
            host: &self.host,
            port: self.port,
            rule: &log.rule,
            policy_version: log.policy_version,
        }
    }

    /// The continue button of a warn page (urlfilter.rs): verify, record
    /// the ack, send the browser back to where it was going.
    async fn continue_form(&self, req: Request<UpBody>, log: &mut Access) -> Outcome {
        log.action = "warn";
        let ok_type = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"));
        let body = match read_small(req.into_body(), MAX_CONTINUE_FORM).await {
            Some(b) if ok_type => String::from_utf8(b).unwrap_or_default(),
            _ => return self.local(log, text(400, "ptproxy: bad continue form\n".into())),
        };
        match self.ctx.urlf.accept(log, &self.host, &body) {
            Ok((rule, ret)) => {
                log.rule = rule;
                log.warn = Some("accepted");
                let mut r = Response::new(Full::new(Bytes::new()));
                *r.status_mut() = StatusCode::SEE_OTHER;
                if let Ok(v) = HeaderValue::from_str(&ret) {
                    r.headers_mut().insert(http::header::LOCATION, v);
                }
                self.local(log, r)
            }
            Err(e) => {
                log.warn = Some("rejected");
                log.error = Some(format!("continue: {e}"));
                self.local(log, text(403, format!("ptproxy: continue refused: {e}\n")))
            }
        }
    }

    /// A locally generated response.
    fn local(&self, log: &mut Access, resp: Response<Full<Bytes>>) -> Outcome {
        log.response = "local";
        if log.connect.is_empty() {
            log.connect = "not_attempted";
        }
        Outcome::Local(resp)
    }

    /// h3 if the origin offered it (and it has not been failing), else TLS
    /// over TCP with h2 or h1. Each attempt is an `upstream` record.
    async fn connect(&self) -> Result<(Fresh, String), SendErr> {
        self.connect_any(false).await
    }

    /// `h1_only`: an HTTP/1.1 upgrade (WebSocket): TCP, ALPN http/1.1.
    async fn connect_any(&self, h1_only: bool) -> Result<(Fresh, String), SendErr> {
        if h1_only {
            return self.connect_tcp(true).await;
        }
        // A private app (or address) is dialed over TCP only: the broker
        // carries no private UDP (that is pf's, anchor portti/pa).
        let private = {
            let pol = self.ctx.policy();
            pol.evaluate_app(pol.org(&self.base.org), &self.host, "tcp", self.port, None)
                .is_some()
        };
        let h3 = (self.scheme == Scheme::Https && !private)
            .then(|| {
                self.ctx
                    .alt_svc
                    .h3(&self.host, self.port)
                    .zip(self.ctx.tls.quic_client())
            })
            .flatten();
        if let Some((port, tls)) = h3 {
            let mut u = Upstream::begin(&self.base.id, &self.host, port, "h3");
            match self.connect_h3(port, tls, &mut u).await {
                Ok(s) => return Ok((Fresh::H3(s), u.id)),
                // our own limit, not the origin's h3: TCP this time only
                Err(H3Fail::Local(e)) => {
                    u.message = Some(format!("{e}; TCP this time"));
                    u.emit();
                }
                Err(H3Fail::Origin(e)) => {
                    self.ctx.alt_svc.broken(&self.host, self.port);
                    u.message = Some(format!(
                        "{e}; h3 not tried again for {} s, TCP instead",
                        H3_BROKEN.as_secs()
                    ));
                    u.emit();
                }
            }
        }
        self.connect_tcp(false).await
    }

    async fn connect_h3(
        &self,
        port: u16,
        tls: openssl::ssl::SslContext,
        u: &mut Upstream,
    ) -> Result<H3Up, H3Fail> {
        let sock = self
            .ctx
            .broker
            .udp(&self.host, port)
            .await
            .map_err(|(s, m)| {
                u.connect = crate::broker::connect_failure(s, &m);
                if s == crate::broker::UDP_BUDGET_FULL {
                    H3Fail::Local(m)
                } else {
                    H3Fail::Origin(m)
                }
            })?;
        u.connect = "internal";
        let fs = crate::quic_inspect::FlowSocket::connected(sock).map_err(|e| e.to_string())?;
        let peer = fs.peer();
        let ep = quinn::Endpoint::new_with_abstract_socket(
            nbtls_quinn::endpoint_config(),
            None,
            Arc::new(fs),
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| format!("endpoint: {e}"))?;
        let cfg = nbtls_quinn::client_config(tls).map_err(|e| format!("client config: {e}"))?;
        let connecting = ep
            .connect_with(cfg, peer, &self.host)
            .map_err(|e| e.to_string())?;
        u.connect = "timeout";
        let qc = tokio::time::timeout(H3_CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| "QUIC handshake timeout".to_string())?
            .map_err(|e| {
                u.connect = match &e {
                    quinn::ConnectionError::TimedOut => "timeout",
                    quinn::ConnectionError::ConnectionClosed(_)
                    | quinn::ConnectionError::ApplicationClosed(_) => "tls",
                    _ => "unreachable",
                };
                e.to_string()
            })?;
        u.connect = "ok";
        u.tls_version = "TLSv1.3";
        u.tls_group = crate::quic_inspect::group(&qc);
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(qc))
            .await
            .map_err(|e| {
                u.end = "error";
                format!("h3: {e}")
            })?;
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let c = closed.clone();
        let alive = Arc::downgrade(&self.alive);
        let mut rec = u.clone();
        tokio::spawn(async move {
            let _ep = ep; // the endpoint lives as long as the connection
            let e = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            c.store(true, Ordering::Relaxed);
            (rec.end, rec.code) = if alive.upgrade().is_none() {
                ("complete", None)
            } else {
                crate::access::h3_conn_end(&e)
            };
            rec.emit();
        });
        *self.up_ktls.lock().unwrap() = ("", "TLSv1.3", u.tls_group);
        Ok(H3Up { send, closed })
    }

    async fn connect_tcp(&self, h1_only: bool) -> Result<(Fresh, String), SendErr> {
        let mut u = Upstream::begin(&self.base.id, &self.host, self.port, "");
        let fail = |u: &mut Upstream, status: u16, msg: String| {
            u.connect = crate::broker::connect_failure(status, &msg);
            u.message = Some(msg.clone());
            u.emit();
            SendErr::connect(status, msg, Some(u.id.clone()))
        };
        // held for the call: the dup stays open until the broker has it
        let client = self.client_fd.lock().unwrap().clone();
        let tcp = match self
            .ctx
            .connect(
                client.as_ref().map(|f| f.as_raw_fd()),
                &self.base,
                &self.host,
                self.port,
            )
            .await
        {
            Ok(t) => t,
            Err((s, m)) => return Err(fail(&mut u, s, m)),
        };
        if self.scheme == Scheme::Http {
            u.connect = "ok";
            u.proto = "h1";
            return self.handshake(TokioIo::new(tcp), false, u).await;
        }
        let tls = match self.ctx.tls.connect(tcp, &self.host, h1_only).await {
            Ok(t) => t,
            Err(m) => return Err(fail(&mut u, 502, m)),
        };
        u.connect = "ok";
        (u.ktls, u.tls_version, u.tls_group) = (tls.ktls(), tls.version(), tls.group());
        *self.up_ktls.lock().unwrap() = (tls.ktls(), tls.version(), tls.group());
        let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
        u.proto = if h2 { "h2" } else { "h1" };
        self.handshake(TokioIo::new(tls), h2, u).await
    }

    /// HTTP over a connection just opened (`u` is its record).
    async fn handshake<I>(
        &self,
        io: I,
        h2: bool,
        mut u: Upstream,
    ) -> Result<(Fresh, String), SendErr>
    where
        I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let id = u.id.clone();
        let alive = Arc::downgrade(&self.alive);
        let cut: H1Cut = Arc::new(std::sync::atomic::AtomicU8::new(0));
        if !h2 {
            self.h1_cut.lock().unwrap().insert(id.clone(), cut.clone());
        }
        let watch = move |mut u: Upstream, r: Result<(), hyper::Error>| {
            let why = cut.load(Ordering::Relaxed);
            (u.end, u.code) = match &r {
                _ if why == CUT_DLP => ("cancel", None), // we aborted the request
                Ok(()) if alive.upgrade().is_none() => ("complete", None),
                Ok(()) if why == CUT_READ => ("complete", None), // we stopped reading
                Ok(()) => ("closed", None),
                Err(e) if e.is_timeout() => ("timeout", None),
                Err(_) => ("reset", None),
            };
            if why == CUT_DLP {
                u.cut_by_proxy = true;
                u.message = Some("closed by ptproxy: DLP stopped the request body".into());
            } else if let Err(e) = r {
                u.message = Some(e.to_string());
            }
            u.emit();
        };
        if h2 {
            let (s, conn) = match http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .handshake(io)
                .await
            {
                Ok(x) => x,
                Err(e) => {
                    u.end = "error";
                    u.message = Some(format!("upstream h2: {e}"));
                    u.emit();
                    return Err(SendErr::on(
                        &id,
                        "ok",
                        format!("upstream h2: {e}"),
                        ("error", None),
                    ));
                }
            };
            tokio::spawn(async move { watch(u, conn.await) });
            Ok((Fresh::H2(s), id))
        } else {
            let (s, conn) = match http1::handshake(io).await {
                Ok(x) => x,
                Err(e) => {
                    u.end = "error";
                    u.message = Some(format!("upstream h1: {e}"));
                    u.emit();
                    return Err(SendErr::on(
                        &id,
                        "ok",
                        format!("upstream h1: {e}"),
                        ("error", None),
                    ));
                }
            };
            // with_upgrades: a 101 hands the connection to the caller (WebSocket)
            tokio::spawn(async move { watch(u, conn.with_upgrades().await) });
            Ok((Fresh::H1(s), id))
        }
    }

    /// Ok: the response, the upstream protocol, the `upstream` record id,
    /// whether the connection was opened for this request.
    async fn send(
        &self,
        req: Request<UpBody>,
        path: &str,
        dlp: Option<&crate::dlp::DlpState>,
        ws: bool,
    ) -> Result<(Response<RespBody>, &'static str, String, bool), SendErr> {
        let (parts, body) = req.into_parts();
        if ws {
            // a fresh HTTP/1.1 connection, never pooled (a 101 takes it over)
            return self.send_ws(parts, body, path).await;
        }
        let mut h1_permit: Option<tokio::sync::OwnedSemaphorePermit> = None;

        // The lock is held across a connect only while the origin's protocol
        // is unknown (or its h2/h3 connection is gone): the requests behind
        // wait to share what it finds. An h1 origin takes one connection per
        // request in flight: those are opened outside the lock, in parallel,
        // up to MAX_H1_INFLIGHT.
        enum Pick {
            Use(Fresh, String),
            H1,
            Connect,
        }
        let mut proto = self.proto.lock().await;
        let pick = match &*proto {
            Proto::H2(id, s) if !s.is_closed() => Pick::Use(Fresh::H2(s.clone()), id.clone()),
            Proto::H3(id, s) if !s.closed.load(Ordering::Relaxed) => {
                Pick::Use(Fresh::H3(s.clone()), id.clone())
            }
            Proto::H1 => Pick::H1,
            _ => Pick::Connect,
        };
        let proto_of = |s: &Fresh, up: &String| match s {
            Fresh::H2(s) => Proto::H2(up.clone(), s.clone()),
            Fresh::H1(_) => Proto::H1,
            Fresh::H3(s) => Proto::H3(up.clone(), s.clone()),
        };
        let (sender, up, fresh) = match pick {
            Pick::Use(s, id) => {
                drop(proto);
                (s, id, false)
            }
            Pick::Connect => {
                let (s, up) = self.connect().await?;
                *proto = proto_of(&s, &up);
                drop(proto);
                (s, up, true)
            }
            Pick::H1 => {
                drop(proto);
                let permit = self
                    .h1_slots
                    .clone()
                    .acquire_owned()
                    .await
                    .expect("never closed");
                h1_permit = Some(permit);
                match self.idle_h1() {
                    Some((id, s)) => (Fresh::H1(s), id, false),
                    None => {
                        let (s, up) = self.connect().await?;
                        if !matches!(s, Fresh::H1(_)) {
                            // the origin moved on (h2 offered now, or h3 learned)
                            *self.proto.lock().await = proto_of(&s, &up);
                        }
                        (s, up, true)
                    }
                }
            }
        };
        if matches!(sender, Fresh::H1(_)) && h1_permit.is_none() {
            // the request that found the origin speaks h1 counts too
            h1_permit = self.h1_slots.clone().acquire_owned().await.ok();
        }

        let how = if fresh { "ok" } else { "reused" };
        let failed = |what: &str, e: &dyn std::fmt::Display| {
            SendErr::on(&up, how, format!("upstream {what}: {e}"), ("reset", None))
        };
        let mut headers = parts.headers;
        strip_hop(&mut headers);
        match sender {
            Fresh::H2(mut s) => {
                headers.remove(HOST); // carried as :authority
                let uri: Uri = format!("https://{}{path}", self.authority())
                    .parse()
                    .map_err(|e| failed("uri", &e))?;
                let mut r = Request::builder()
                    .method(parts.method)
                    .uri(uri)
                    .version(Version::HTTP_2)
                    .body(body)
                    .map_err(|e| failed("request", &e))?;
                *r.headers_mut() = headers;
                s.ready().await.map_err(|e| failed("h2", &e))?;
                let resp = s.send_request(r).await.map_err(|e| failed("h2", &e))?;
                Ok((
                    resp.map(|b| b.map_err(BoxError::from).boxed()),
                    "h2",
                    up,
                    fresh,
                ))
            }
            Fresh::H1(mut s) => {
                headers.insert(
                    HOST,
                    HeaderValue::from_str(&self.authority()).map_err(|e| failed("host", &e))?,
                );
                let mut r = Request::builder()
                    .method(parts.method)
                    .uri(path)
                    .version(Version::HTTP_11)
                    .body(body)
                    .map_err(|e| failed("request", &e))?;
                *r.headers_mut() = headers;
                s.ready().await.map_err(|e| failed("h1", &e))?;
                let cut = self.h1_cut.lock().unwrap().get(&up).cloned();
                if let (Some(d), Some(c)) = (dlp, &cut) {
                    d.on_connection(c.clone()); // a block closes this connection
                }
                let resp = s.send_request(r).await.map_err(|e| failed("h1", &e))?;
                // back to the pool once this response body has been consumed;
                // its slot is free then too
                let idle = self.h1_idle.clone();
                let id = up.clone();
                let permit = h1_permit.take();
                tokio::spawn(async move {
                    let _permit = permit;
                    if s.ready().await.is_ok() {
                        let mut v = idle.lock().unwrap();
                        if v.len() < MAX_IDLE_H1 {
                            v.push((id, s));
                        }
                    }
                });
                Ok((
                    resp.map(|b| {
                        MarkCut {
                            inner: b.map_err(BoxError::from).boxed(),
                            cut,
                            done: false,
                        }
                        .boxed()
                    }),
                    "h1",
                    up,
                    fresh,
                ))
            }
            Fresh::H3(mut s) => {
                headers.remove(HOST); // carried as :authority
                let uri: Uri = format!("https://{}{path}", self.authority())
                    .parse()
                    .map_err(|e| failed("uri", &e))?;
                let mut r = Request::builder()
                    .method(parts.method)
                    .uri(uri)
                    .version(Version::HTTP_3)
                    .body(())
                    .map_err(|e| failed("request", &e))?;
                *r.headers_mut() = headers;
                let h3_failed = |e: h3::error::StreamError| {
                    SendErr::on(
                        &up,
                        how,
                        format!("upstream h3: {e}"),
                        crate::access::h3_end(&e),
                    )
                };
                let stream = s.send.send_request(r).await.map_err(h3_failed)?;
                let (mut tx, mut rx) = stream.split();
                tokio::spawn(async move {
                    let mut body = body;
                    while let Some(f) = body.frame().await {
                        let ok = match f {
                            Ok(f) => match f.into_data() {
                                Ok(d) => tx.send_data(d).await.is_ok(),
                                Err(f) => match f.into_trailers() {
                                    Ok(t) => tx.send_trailers(t).await.is_ok(),
                                    Err(_) => true,
                                },
                            },
                            Err(_) => {
                                tx.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                                return;
                            }
                        };
                        if !ok {
                            return;
                        }
                    }
                    let _ = tx.finish().await;
                });
                let resp = rx.recv_response().await.map_err(h3_failed)?;
                let hint = crate::quic_inspect::length_hint(resp.headers());
                let (btx, brx) = tokio::sync::mpsc::channel(crate::quic_inspect::BODY_QUEUE);
                tokio::spawn(async move {
                    use bytes::Buf;
                    loop {
                        match rx.recv_data().await {
                            Ok(Some(mut b)) => {
                                if btx
                                    .send(Ok(Frame::data(b.copy_to_bytes(b.remaining()))))
                                    .await
                                    .is_err()
                                {
                                    rx.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                                    return; // client went away
                                }
                            }
                            Ok(None) => {
                                if let Ok(Some(t)) = rx.recv_trailers().await {
                                    let _ = btx.send(Ok(Frame::trailers(t))).await;
                                }
                                return;
                            }
                            Err(e) => {
                                let (end, code) = crate::access::h3_end(&e);
                                let pe = crate::access::PeerEnd {
                                    end,
                                    code,
                                    msg: format!("upstream h3 body: {e}"),
                                };
                                let _ = btx.send(Err(Box::new(pe) as BoxError)).await;
                                return;
                            }
                        }
                    }
                });
                Ok((
                    resp.map(|()| crate::quic_inspect::ChanBody::new(brx, hint).boxed()),
                    "h3",
                    up,
                    fresh,
                ))
            }
        }
    }
}

/// An h1 response body: if dropped before its end, its connection is
/// closed by us (hyper cannot reuse it), which its `upstream` record says.
struct MarkCut {
    inner: RespBody,
    cut: Option<H1Cut>,
    done: bool,
}

impl Body for MarkCut {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let r = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(r, Poll::Ready(None)) || self.inner.is_end_stream() {
            self.done = true;
        }
        r
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for MarkCut {
    fn drop(&mut self) {
        if !self.done && !self.inner.is_end_stream() {
            if let Some(c) = &self.cut {
                let _ = c.compare_exchange(0, CUT_READ, Ordering::Relaxed, Ordering::Relaxed);
            }
        }
    }
}

/// Counts DATA bytes of a body (request side) and notes its end.
pub struct Counted<B> {
    inner: B,
    stats: Arc<ReqStats>,
}

impl<B: Body<Data = Bytes> + Unpin> Body for Counted<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let r = Pin::new(&mut self.inner).poll_frame(cx);
        match &r {
            Poll::Ready(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    self.stats.n.fetch_add(d.len() as u64, Ordering::Relaxed);
                }
                if self.inner.is_end_stream() {
                    self.stats.done.store(true, Ordering::Relaxed);
                }
            }
            Poll::Ready(None) => self.stats.done.store(true, Ordering::Relaxed),
            _ => {}
        }
        r
    }
    fn is_end_stream(&self) -> bool {
        let e = self.inner.is_end_stream();
        if e {
            self.stats.done.store(true, Ordering::Relaxed);
        }
        e
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Response body that counts bytes, enforces a response-rule size cap, and
/// writes the request's record when it is finished or dropped (client went
/// away).
struct Logged {
    inner: RespBody,
    down: u64,
    /// The whole body was handed on.
    done: bool,
    req: Arc<ReqStats>,
    log: Option<Access>,
    /// `(limit, rule)`: abort the body once more than `limit` bytes are sent.
    cap: Option<(u64, String)>,
    totals: Arc<(AtomicU64, AtomicU64)>,
    note: Option<Arc<ClientNote>>,
}

impl Body for Logged {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    self.down += d.len() as u64;
                }
                if let Some((limit, rule)) = self.cap.clone() {
                    if self.down > limit {
                        let msg = format!("response exceeded max_bytes {limit}");
                        if let Some(l) = self.log.as_mut() {
                            l.action = "block";
                            l.rule = rule;
                            l.cut = Some("cap");
                            (l.client_end, l.origin_end) = ("reset", "cancel");
                            l.error = Some(msg.clone());
                        }
                        return Poll::Ready(Some(Err(msg.into())));
                    }
                }
                if self.inner.is_end_stream() {
                    self.done = true;
                }
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Ready(Some(Err(be))) => {
                if let Some(l) = self.log.as_mut() {
                    (l.origin_end, l.origin_code) = crate::access::body_error_end(&*be);
                    l.client_end = "reset"; // by us: the body is cut
                    l.error = Some(format!("upstream body: {be}"));
                }
                Poll::Ready(Some(Err(be)))
            }
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Logged {
    fn drop(&mut self) {
        let Some(mut l) = self.log.take() else { return };
        // DLP may stop the upload after the origin already answered
        if let Some(rule) = l.dlp.as_ref().and_then(|d| d.blocked_rule()) {
            if l.action != "block" {
                l.action = "block";
                l.rule = rule;
            }
        }
        let (note_end, unsent) = self
            .note
            .as_ref()
            .map(|n| n.state.lock().unwrap().clone())
            .unwrap_or_default();
        if unsent {
            l.status = Some(499);
        }
        let from_origin = l.response == "origin";
        if self.done || self.inner.is_end_stream() {
            if l.client_end.is_empty() {
                l.client_end = "complete";
            }
            if from_origin && l.origin_end.is_empty() {
                l.origin_end = "complete";
            }
        } else if l.client_end.is_empty() {
            // the client stopped reading before the end
            (l.client_end, l.client_code) =
                note_end.unwrap_or((if l.http == "h1" { "closed" } else { "cancel" }, None));
            if from_origin && l.origin_end.is_empty() {
                l.origin_end = "cancel";
            }
        }
        l.bytes_down = self.down;
        l.bytes_up = self.req.n.load(Ordering::Relaxed);
        l.request_body = self.req.body();
        if from_origin {
            l.origin_bytes_out = Some(l.bytes_up);
            l.origin_bytes_in = Some(self.down);
        }
        // through DLP, the origin got what DLP passed on, not what the client sent
        if let Some(n) = l.dlp.as_ref().and_then(|d| d.released()) {
            if matches!(l.connect, "ok" | "reused") {
                l.origin_bytes_out = Some(n);
            }
        }
        self.totals.0.fetch_add(l.bytes_up, Ordering::Relaxed);
        self.totals.1.fetch_add(l.bytes_down, Ordering::Relaxed);
        l.emit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only an HTTP/1.1 GET with Connection: upgrade and Upgrade: websocket
    /// (tokens, any case, in lists) is carried as a WebSocket.
    #[test]
    fn websocket_handshakes() {
        let h = |pairs: &[(&str, &str)]| {
            let mut m = HeaderMap::new();
            for (n, v) in pairs {
                m.append(
                    http::header::HeaderName::from_bytes(n.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            }
            m
        };
        let ws = h(&[
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "WebSocket"),
        ]);
        assert!(is_websocket(&http::Method::GET, Version::HTTP_11, &ws));
        assert!(!is_websocket(&http::Method::POST, Version::HTTP_11, &ws));
        assert!(!is_websocket(&http::Method::GET, Version::HTTP_2, &ws));
        assert!(
            !is_websocket(
                &http::Method::GET,
                Version::HTTP_11,
                &h(&[("upgrade", "websocket")])
            ),
            "no Connection: upgrade"
        );
        assert!(!is_websocket(
            &http::Method::GET,
            Version::HTTP_11,
            &h(&[("connection", "upgrade"), ("upgrade", "h2c")])
        ));
    }

    #[test]
    fn rejects_conflicting_request_authorities() {
        let uri: Uri = "https://example.com:8443/a".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert(HOST, HeaderValue::from_static("example.com:8443"));
        assert!(authority_matches(&uri, &h, "example.com", 8443));
        assert!(!authority_matches(&uri, &h, "example.com", 443));
        h.insert(HOST, HeaderValue::from_static("other.example:8443"));
        assert!(!authority_matches(&uri, &h, "example.com", 8443));
        h.insert(HOST, HeaderValue::from_static("example.com:bad"));
        assert!(!authority_matches(&uri, &h, "example.com", 8443));
        h.insert(HOST, HeaderValue::from_static("example.com:8443"));
        h.append(HOST, HeaderValue::from_static("other.example"));
        assert!(!authority_matches(&uri, &h, "example.com", 8443));
        assert_eq!(
            format_authority("2001:db8::1", 443, Scheme::Https),
            "[2001:db8::1]"
        );
        assert_eq!(
            format_authority("2001:db8::1", 8443, Scheme::Https),
            "[2001:db8::1]:8443"
        );
    }

    #[test]
    fn removes_connection_nominated_headers() {
        let mut h = HeaderMap::new();
        h.append(
            "connection",
            HeaderValue::from_static("keep-alive, X-Private"),
        );
        h.append("connection", HeaderValue::from_static("x-other"));
        h.insert("x-private", HeaderValue::from_static("hop"));
        h.insert("x-other", HeaderValue::from_static("hop"));
        h.insert("x-end-to-end", HeaderValue::from_static("keep"));
        strip_hop(&mut h);
        assert!(!h.contains_key("connection"));
        assert!(!h.contains_key("x-private"));
        assert!(!h.contains_key("x-other"));
        assert!(h.contains_key("x-end-to-end"));
    }

    #[test]
    fn alt_svc_values() {
        let d = |s| Some(Some((443u16, Duration::from_secs(s))));
        assert_eq!(
            parse_alt_svc_h3(r#"h3=":443"; ma=2592000,h3-29=":443"; ma=2592000"#),
            d(2592000)
        );
        assert_eq!(
            parse_alt_svc_h3(r#"h3-29=":443", h3=":443""#),
            d(86400),
            "default max age"
        );
        assert_eq!(parse_alt_svc_h3("clear"), Some(None));
        assert_eq!(parse_alt_svc_h3(r#"h2="alt.example:443""#), None);
        assert_eq!(
            parse_alt_svc_h3(r#"h3="other.example:443"; ma=60"#),
            None,
            "another host is another policy name"
        );
        assert_eq!(parse_alt_svc_h3(r#"h3=":443"; ma=0"#), None);
        assert_eq!(
            parse_alt_svc_h3(r#"h3=":8443"; ma=60"#),
            Some(Some((8443, Duration::from_secs(60))))
        );
    }

    #[test]
    fn alt_svc_cache() {
        let a = AltSvc::default();
        let mut h = HeaderMap::new();
        assert_eq!(a.h3("x.example", 443), None);
        h.insert(
            http::header::ALT_SVC,
            HeaderValue::from_static(r#"h3=":443"; ma=60"#),
        );
        a.learn("x.example", 443, &h);
        assert_eq!(a.h3("x.example", 443), Some(443));
        assert_eq!(a.h3("y.example", 443), None);
        a.learn("x.example", 443, &HeaderMap::new()); // no header: no change
        assert_eq!(a.h3("x.example", 443), Some(443));
        a.broken("x.example", 443);
        assert_eq!(a.h3("x.example", 443), None, "not retried while broken");
        h.insert(http::header::ALT_SVC, HeaderValue::from_static("clear"));
        a.learn("x.example", 443, &h);
        assert!(a.m.lock().unwrap().is_empty());
    }
}
