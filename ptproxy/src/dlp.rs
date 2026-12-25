//! Request-body DLP (policy `dlp_rules`): the innermost layer of
//! `Conn::forward`, after the middlewares, right before the origin.
//!
//! The body is passed on as it is scanned (ptproxy_mw_dlp::Scanner holds back
//! the bytes a match could still start in). When a block rule fires the body
//! fails: hyper aborts the upstream request (h1: connection closed, h2:
//! RST_STREAM, h3: stream reset) and the client gets a 403 page. Bytes of the
//! match never reach the origin; bytes before it may have.
//!
//! Without the `dlp` feature nothing is scanned: a request with a body in the
//! scope of a block rule is refused (`dlp:unavailable`), monitor-only scopes
//! pass and say so in the record.

use std::sync::{Arc, Mutex};

use http::header::{HeaderMap, CONTENT_ENCODING};
use serde_json::{json, Value};

use crate::policy::{DlpAction, DlpRule};

/// What DLP saw on one request: written by the body (while hyper sends it),
/// read by the request's record.
#[derive(Default)]
pub struct DlpState {
    s: Mutex<Summary>,
    blocked: tokio::sync::Notify,
    /// The h1 upstream connection the body goes over: a block closes it,
    /// and its record must say that ptproxy did.
    conn: Mutex<Option<crate::inspect::H1Cut>>,
}

#[derive(Default, Clone)]
struct Summary {
    /// Rules that fired (or, refused before scanning, the deciding rule).
    rules: Vec<String>,
    action: Option<&'static str>,
    blocked: Option<String>,
    findings: Vec<(String, u64)>,
    scanned: u64,
    /// Bytes handed on towards the origin (it got at most these).
    released: u64,
    complete: bool,
    undecoded: bool,
    unavailable: bool,
}

impl DlpState {
    fn refused(rule: &str, undecoded: bool, unavailable: bool) -> Arc<DlpState> {
        let s = Summary {
            rules: vec![rule.to_string()],
            action: Some("block"),
            blocked: Some(rule.to_string()),
            undecoded,
            unavailable,
            ..Default::default()
        };
        Arc::new(DlpState {
            s: Mutex::new(s),
            ..Default::default()
        })
    }

    fn unscanned(undecoded: bool, unavailable: bool) -> Arc<DlpState> {
        Arc::new(DlpState {
            s: Mutex::new(Summary {
                undecoded,
                unavailable,
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    /// The body goes over this h1 upstream connection.
    pub fn on_connection(&self, cut: crate::inspect::H1Cut) {
        *self.conn.lock().unwrap() = Some(cut);
    }

    /// The DLP view of a WebSocket's messages so far (ws.rs).
    #[cfg(feature = "dlp")]
    pub fn websocket(
        &self,
        scanned: u64,
        released: u64,
        findings: Vec<(String, u64)>,
        fired: &[(String, ptproxy_mw_dlp::Action)],
    ) {
        let mut s = self.s.lock().unwrap();
        s.scanned = scanned;
        s.released = released;
        s.findings = findings;
        s.rules = fired.iter().map(|(n, _)| n.clone()).collect();
        s.action = fired.iter().map(|(_, a)| *a).max().map(|a| a.as_str());
    }

    /// A block rule stopped a WebSocket (ws.rs).
    pub fn set_blocked(&self, rule: &str) {
        let mut s = self.s.lock().unwrap();
        s.blocked = Some(rule.to_string());
        s.action = Some("block");
        drop(s);
        self.blocked.notify_waiters();
    }

    /// Bytes passed on towards the origin; None when the body was not scanned.
    pub fn released(&self) -> Option<u64> {
        let s = self.s.lock().unwrap();
        (!s.unavailable && !s.undecoded).then_some(s.released)
    }

    /// The rule that stopped the body, if one did.
    pub fn blocked_rule(&self) -> Option<String> {
        self.s.lock().unwrap().blocked.clone()
    }

    /// Resolves once a block rule fired.
    pub async fn wait_blocked(&self) -> String {
        loop {
            let n = self.blocked.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if let Some(r) = self.blocked_rule() {
                return r;
            }
            n.await;
        }
    }

    /// `proxy.dlp` in the access record (detectors and counts only).
    pub fn record(&self) -> Value {
        let s = self.s.lock().unwrap();
        let findings: Vec<Value> = s
            .findings
            .iter()
            .map(|(d, c)| json!({"detector": d, "count": c}))
            .collect();
        json!({
            "rules": s.rules, "action": s.action, "findings": findings, "scanned": s.scanned, "released": s.released,
            "complete": s.complete, "undecoded": s.undecoded, "unavailable": s.unavailable,
        })
    }
}

/// What to do with a request body.
pub enum Prepared {
    /// No DLP rule applies.
    None,
    /// Refuse it now (403), before anything is sent upstream.
    Refuse(String, Arc<DlpState>),
    /// Send it unscanned, recording why.
    Unscanned(Arc<DlpState>),
    /// Send it through this scanner.
    #[cfg(feature = "dlp")]
    Scan(Box<ptproxy_mw_dlp::Scanner>, Arc<DlpState>),
}

/// How a WebSocket's messages are handled (`rules`: `Ruleset::dlp_for`
/// with no method). There is no Content-Encoding to refuse: ptproxy does
/// not let an extension (permessage-deflate) be negotiated where it scans.
pub enum WsPrepared {
    None,
    /// Refuse the handshake (403): a block rule applies and this ptproxy has no DLP.
    #[cfg_attr(feature = "dlp", allow(dead_code))]
    Refuse(String, Arc<DlpState>),
    #[cfg(feature = "dlp")]
    Scan(Vec<Arc<ptproxy_mw_dlp::CompiledRule>>, Arc<DlpState>),
}

pub fn prepare_ws(rules: &[&DlpRule]) -> WsPrepared {
    if rules.is_empty() {
        return WsPrepared::None;
    }
    #[cfg(feature = "dlp")]
    {
        let compiled = rules.iter().filter_map(|r| r.compiled.clone()).collect();
        WsPrepared::Scan(compiled, Arc::new(DlpState::default()))
    }
    #[cfg(not(feature = "dlp"))]
    match rules.iter().find(|r| r.action == DlpAction::Block) {
        Some(_) => WsPrepared::Refuse(
            "dlp:unavailable".into(),
            DlpState::refused("dlp:unavailable", false, true),
        ),
        None => WsPrepared::None,
    }
}

/// The rules for this request (`rules`, from `Ruleset::dlp_for`) and its
/// headers decide how its body is handled.
pub fn prepare(rules: &[&DlpRule], headers: &HeaderMap) -> Prepared {
    if rules.is_empty() {
        return Prepared::None;
    }
    let block = rules
        .iter()
        .find(|r| r.action == DlpAction::Block)
        .map(|r| r.name.as_str());
    let encoded = headers.get_all(CONTENT_ENCODING).iter().any(|v| {
        v.to_str().map_or(true, |s| {
            s.split(',')
                .any(|c| !c.trim().is_empty() && !c.trim().eq_ignore_ascii_case("identity"))
        })
    });
    #[cfg(not(feature = "dlp"))]
    {
        let _ = encoded; // no engine: no body is scanned, encoded or not
        match block {
            Some(_) => Prepared::Refuse(
                "dlp:unavailable".into(),
                DlpState::refused("dlp:unavailable", false, true),
            ),
            None => Prepared::Unscanned(DlpState::unscanned(false, true)),
        }
    }
    #[cfg(feature = "dlp")]
    {
        if encoded {
            // compressed bodies are not decoded: a block rule cannot vouch for them
            return match block {
                Some(r) => Prepared::Refuse(r.to_string(), DlpState::refused(r, true, false)),
                None => Prepared::Unscanned(DlpState::unscanned(true, false)),
            };
        }
        let urlencoded = headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| {
                c.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });
        let compiled = rules.iter().filter_map(|r| r.compiled.clone()).collect();
        Prepared::Scan(
            Box::new(ptproxy_mw_dlp::Scanner::new(compiled, urlencoded)),
            Arc::new(DlpState::default()),
        )
    }
}

#[cfg(feature = "dlp")]
pub use scan::DlpBody;

#[cfg(feature = "dlp")]
mod scan {
    use super::*;
    use std::pin::Pin;
    use std::task::{ready, Context, Poll};

    use bytes::Bytes;
    use hyper::body::{Body, Frame, SizeHint};
    use ptproxy_mw_dlp::{Scanner, Step};

    use crate::inspect::{BoxError, ReqBody};

    #[derive(Debug)]
    struct Blocked(String);

    impl std::fmt::Display for Blocked {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "request body blocked by dlp rule {}", self.0)
        }
    }

    impl std::error::Error for Blocked {}

    /// A request body passed on only as far as it has been scanned.
    pub struct DlpBody {
        inner: ReqBody,
        scanner: Box<Scanner>,
        state: Arc<DlpState>,
        trailers: Option<HeaderMap>,
        done: bool,
        /// Raw bytes inside the scanner, not yet passed on.
        held: u64,
    }

    impl DlpBody {
        pub fn new(inner: ReqBody, scanner: Box<Scanner>, state: Arc<DlpState>) -> DlpBody {
            DlpBody {
                inner,
                scanner,
                state,
                trailers: None,
                done: false,
                held: 0,
            }
        }

        /// Copy the scanner's view into the shared state; Err if it blocked.
        fn note(&mut self, step: Step, complete: bool) -> Result<Vec<u8>, BoxError> {
            let mut s = self.state.s.lock().unwrap();
            s.scanned = self.scanner.scanned();
            s.findings = self.scanner.findings();
            let fired = self.scanner.fired();
            s.rules = fired.iter().map(|(n, _)| n.to_string()).collect();
            s.action = fired.iter().map(|(_, a)| *a).max().map(|a| a.as_str());
            s.complete = complete;
            match step {
                Step::Pass(b) => {
                    s.released += b.len() as u64;
                    Ok(b)
                }
                Step::Blocked(r) => {
                    s.blocked = Some(r.clone());
                    drop(s);
                    if let Some(c) = self.state.conn.lock().unwrap().as_ref() {
                        c.store(
                            crate::inspect::CUT_DLP,
                            std::sync::atomic::Ordering::Relaxed,
                        );
                    }
                    self.done = true;
                    self.trailers = None;
                    self.state.blocked.notify_waiters();
                    Err(Box::new(Blocked(r)))
                }
            }
        }

        fn finish(&mut self) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            self.done = true;
            let step = self.scanner.finish();
            match self.note(step, true) {
                Err(e) => Poll::Ready(Some(Err(e))),
                Ok(b) => {
                    self.held = 0;
                    if !b.is_empty() {
                        Poll::Ready(Some(Ok(Frame::data(Bytes::from(b)))))
                    } else {
                        Poll::Ready(self.trailers.take().map(|t| Ok(Frame::trailers(t))))
                    }
                }
            }
        }
    }

    impl Body for DlpBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            let this = &mut *self;
            if this.done {
                return Poll::Ready(this.trailers.take().map(|t| Ok(Frame::trailers(t))));
            }
            loop {
                match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                    Some(Ok(f)) => match f.into_data() {
                        Ok(d) => {
                            let step = this.scanner.push(&d);
                            let out = this.note(step, false);
                            match out {
                                Err(e) => return Poll::Ready(Some(Err(e))),
                                Ok(b) => {
                                    this.held = this.held + d.len() as u64 - b.len() as u64;
                                    if !b.is_empty() {
                                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(b)))));
                                    }
                                }
                            }
                        }
                        Err(f) => {
                            if let Ok(t) = f.into_trailers() {
                                this.trailers = Some(t);
                            }
                            return this.finish();
                        }
                    },
                    Some(Err(e)) => return Poll::Ready(Some(Err(e))),
                    None => return this.finish(),
                }
            }
        }

        fn is_end_stream(&self) -> bool {
            self.done && self.trailers.is_none()
        }

        fn size_hint(&self) -> SizeHint {
            if self.done {
                return SizeHint::with_exact(0);
            }
            // what is left: the client's remainder plus what we hold
            let inner = self.inner.size_hint();
            let mut h = SizeHint::new();
            h.set_lower(inner.lower() + self.held);
            if let Some(u) = inner.upper() {
                h.set_upper(u + self.held);
            }
            h
        }
    }
}
