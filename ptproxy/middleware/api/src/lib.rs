//! ptproxy middleware API.
//!
//! A middleware sees every HTTP exchange ptproxy can look into (plain HTTP,
//! inspected TLS h1/h2, inspected QUIC h3) **after policy allowed it** and
//! before it goes to the origin, and the origin's response head on the way
//! back, before `response_rules` are applied. Blocked requests, portal
//! redirects and tunnelled/bypassed traffic never reach a middleware.
//!
//! Middlewares are chained like axum layers: `on_request` runs in the order
//! they were added, `on_response` in reverse (the first added is outermost).
//!
//! ```
//! use ptproxy_mw::{on_request, Flow, Stack};
//! let stack = Stack::new().with(on_request("tag", |req, _cx| {
//!     req.headers.insert("x-tag", ptproxy_mw::http::HeaderValue::from_static("1"));
//!     Flow::Continue
//! }));
//! assert_eq!(stack.names(), vec!["tag"]);
//! ```
//!
//! What a middleware may change: method, path and query (`uri`), headers,
//! and on the way back status and headers. It cannot change where the
//! request goes (host, port, scheme are fixed by the connection), and the
//! policy is **not** evaluated again after it: a middleware is trusted code,
//! compiled in.
//!
//! ptproxy's worker runs in Capsicum capability mode: a middleware cannot open
//! files or sockets while handling a request. Read whatever it needs when it
//! is built (ptproxy builds the stack before entering the sandbox).

pub use bytes;
use bytes::Bytes;
pub use http;
use http::{request, response, Extensions, Response};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

/// How sure ptproxy is of who the user is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Known from the client's device (its channel), no login.
    Device,
    /// A person authenticated (portal session, proxy credentials).
    User,
}

#[derive(Clone, Copy, Debug)]
pub struct User<'a> {
    /// Stable id (use this to refer to the user).
    pub id: &'a str,
    /// Display name, unique only within its org.
    pub name: &'a str,
    pub level: Level,
}

/// What ptproxy knows about the exchange.
#[derive(Clone, Copy, Debug)]
pub struct Cx<'a> {
    /// The id of this exchange's access record.
    pub request_id: &'a str,
    pub client_addr: &'a str,
    /// The org's id, if the client belongs to one.
    pub org: Option<&'a str>,
    pub user: Option<User<'a>>,
    pub scheme: Scheme,
    /// The origin: normalized host name (or address) and port.
    pub host: &'a str,
    pub port: u16,
    /// The policy rule that allowed the request.
    pub rule: &'a str,
    pub policy_version: u64,
}

/// What to do after a hook.
pub enum Flow {
    /// Go on (to the next middleware, then the origin / the client).
    Continue,
    /// Answer with this response instead. From `on_request`: the origin is
    /// not contacted; from `on_response`: the origin's body is discarded.
    /// Middlewares added before this one still see it in `on_response`.
    Respond(Response<Bytes>),
}

pub trait Middleware: Send + Sync + 'static {
    /// Short name, for logs (`proxy.middleware` names who answered).
    fn name(&self) -> &'static str;

    /// The request as it will go upstream. `req.uri` is in origin-form
    /// (`/path?query`). `req.extensions` is per-exchange state that comes
    /// back to `on_response`.
    fn on_request(&self, _req: &mut request::Parts, _cx: &Cx<'_>) -> Flow {
        Flow::Continue
    }

    /// The response head as it will go to the client. `state` holds the
    /// request's extensions as the `on_request` hooks left them.
    fn on_response(&self, _resp: &mut response::Parts, _cx: &Cx<'_>, _state: &Extensions) -> Flow {
        Flow::Continue
    }
}

/// A local response, and the middleware that made it.
pub struct Answer {
    pub by: &'static str,
    pub response: Response<Bytes>,
}

/// The chain ptproxy runs. Build it with `Stack::new().with(..).with(..)`.
#[derive(Default)]
pub struct Stack {
    layers: Vec<Box<dyn Middleware>>,
}

/// Where a request left the chain.
pub enum Requested {
    /// All `on_request` hooks ran: send the request upstream.
    Forward,
    /// A middleware answered (its answer already went back through the
    /// `on_response` hooks of the ones before it).
    Answered(Answer),
}

impl Stack {
    pub fn new() -> Stack {
        Stack::default()
    }

    /// Add `m` inside the ones added so far.
    pub fn with(mut self, m: impl Middleware) -> Stack {
        self.layers.push(Box::new(m));
        self
    }

    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.layers.iter().map(|m| m.name()).collect()
    }

    /// Run the `on_request` hooks. `req.extensions` then holds the state
    /// for `response`.
    pub fn request(&self, req: &mut request::Parts, cx: &Cx<'_>) -> Requested {
        for (i, m) in self.layers.iter().enumerate() {
            if let Flow::Respond(r) = m.on_request(req, cx) {
                return Requested::Answered(self.back(
                    i,
                    Answer {
                        by: m.name(),
                        response: r,
                    },
                    cx,
                    &req.extensions,
                ));
            }
        }
        Requested::Forward
    }

    /// Run the `on_response` hooks on the origin's response head. `Some`: a
    /// middleware replaced it (the origin's body is to be dropped).
    pub fn response(
        &self,
        resp: &mut response::Parts,
        cx: &Cx<'_>,
        state: &Extensions,
    ) -> Option<Answer> {
        for (i, m) in self.layers.iter().enumerate().rev() {
            if let Flow::Respond(r) = m.on_response(resp, cx, state) {
                return Some(self.back(
                    i,
                    Answer {
                        by: m.name(),
                        response: r,
                    },
                    cx,
                    state,
                ));
            }
        }
        None
    }

    /// `a`, made by layer `i`, through the `on_response` of layers `i-1..0`.
    /// A later replacement takes over (and is credited).
    fn back(&self, mut i: usize, mut a: Answer, cx: &Cx<'_>, state: &Extensions) -> Answer {
        while i > 0 {
            i -= 1;
            let m = &self.layers[i];
            let (mut parts, body) = a.response.into_parts();
            match m.on_response(&mut parts, cx, state) {
                Flow::Continue => a.response = Response::from_parts(parts, body),
                Flow::Respond(r) => {
                    a = Answer {
                        by: m.name(),
                        response: r,
                    }
                }
            }
        }
        a
    }
}

/// A middleware from a function on the request.
pub fn on_request<F>(name: &'static str, f: F) -> OnRequest<F>
where
    F: Fn(&mut request::Parts, &Cx<'_>) -> Flow + Send + Sync + 'static,
{
    OnRequest { name, f }
}

/// A middleware from a function on the response head.
pub fn on_response<F>(name: &'static str, f: F) -> OnResponse<F>
where
    F: Fn(&mut response::Parts, &Cx<'_>, &Extensions) -> Flow + Send + Sync + 'static,
{
    OnResponse { name, f }
}

pub struct OnRequest<F> {
    name: &'static str,
    f: F,
}

impl<F> Middleware for OnRequest<F>
where
    F: Fn(&mut request::Parts, &Cx<'_>) -> Flow + Send + Sync + 'static,
{
    fn name(&self) -> &'static str {
        self.name
    }
    fn on_request(&self, req: &mut request::Parts, cx: &Cx<'_>) -> Flow {
        (self.f)(req, cx)
    }
}

pub struct OnResponse<F> {
    name: &'static str,
    f: F,
}

impl<F> Middleware for OnResponse<F>
where
    F: Fn(&mut response::Parts, &Cx<'_>, &Extensions) -> Flow + Send + Sync + 'static,
{
    fn name(&self) -> &'static str {
        self.name
    }
    fn on_response(&self, resp: &mut response::Parts, cx: &Cx<'_>, state: &Extensions) -> Flow {
        (self.f)(resp, cx, state)
    }
}

/// A plain-text local response (for `Flow::Respond`).
pub fn text(status: http::StatusCode, body: impl Into<String>) -> Response<Bytes> {
    let mut r = Response::new(Bytes::from(body.into()));
    *r.status_mut() = status;
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderValue, Request, StatusCode};
    use std::sync::{Arc, Mutex};

    fn cx() -> Cx<'static> {
        Cx {
            request_id: "r1",
            client_addr: "10.2.0.3",
            org: None,
            user: None,
            scheme: Scheme::Https,
            host: "example.org",
            port: 443,
            rule: "default",
            policy_version: 1,
        }
    }

    /// Records the order hooks ran in.
    fn tracer(
        name: &'static str,
        log: Arc<Mutex<Vec<String>>>,
        answer_req: bool,
        answer_resp: bool,
    ) -> impl Middleware {
        struct T(&'static str, Arc<Mutex<Vec<String>>>, bool, bool);
        impl Middleware for T {
            fn name(&self) -> &'static str {
                self.0
            }
            fn on_request(&self, req: &mut request::Parts, _: &Cx<'_>) -> Flow {
                self.1.lock().unwrap().push(format!("req:{}", self.0));
                req.extensions.insert(self.0.to_string());
                if self.2 {
                    Flow::Respond(text(StatusCode::IM_A_TEAPOT, self.0))
                } else {
                    Flow::Continue
                }
            }
            fn on_response(&self, resp: &mut response::Parts, _: &Cx<'_>, _: &Extensions) -> Flow {
                self.1.lock().unwrap().push(format!("resp:{}", self.0));
                resp.headers
                    .append("x-seen", HeaderValue::from_static(self.0));
                if self.3 {
                    Flow::Respond(text(StatusCode::FORBIDDEN, self.0))
                } else {
                    Flow::Continue
                }
            }
        }
        T(name, log, answer_req, answer_resp)
    }

    fn req() -> request::Parts {
        Request::new(()).into_parts().0
    }

    fn resp() -> response::Parts {
        Response::new(()).into_parts().0
    }

    #[test]
    fn onion_order() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let s = Stack::new()
            .with(tracer("a", log.clone(), false, false))
            .with(tracer("b", log.clone(), false, false));
        let mut r = req();
        assert!(matches!(s.request(&mut r, &cx()), Requested::Forward));
        let mut p = resp();
        assert!(s.response(&mut p, &cx(), &r.extensions).is_none());
        assert_eq!(*log.lock().unwrap(), ["req:a", "req:b", "resp:b", "resp:a"]);
        let seen: Vec<_> = p
            .headers
            .get_all("x-seen")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(seen, ["b", "a"]);
    }

    #[test]
    fn answer_from_request_goes_back_through_outer_layers_only() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let s = Stack::new()
            .with(tracer("a", log.clone(), false, false))
            .with(tracer("b", log.clone(), true, false))
            .with(tracer("c", log.clone(), false, false));
        let Requested::Answered(a) = s.request(&mut req(), &cx()) else {
            panic!("expected an answer")
        };
        assert_eq!(a.by, "b");
        assert_eq!(a.response.status(), StatusCode::IM_A_TEAPOT);
        assert_eq!(a.response.headers().get("x-seen").unwrap(), "a");
        assert_eq!(*log.lock().unwrap(), ["req:a", "req:b", "resp:a"]);
    }

    #[test]
    fn replacement_on_response_is_credited_and_seen_outward() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let s = Stack::new()
            .with(tracer("a", log.clone(), false, false))
            .with(tracer("b", log.clone(), false, true));
        let a = s
            .response(&mut resp(), &cx(), &Extensions::new())
            .expect("b replaces");
        assert_eq!(a.by, "b");
        assert_eq!(a.response.status(), StatusCode::FORBIDDEN);
        assert_eq!(a.response.headers().get("x-seen").unwrap(), "a");
        assert_eq!(*log.lock().unwrap(), ["resp:b", "resp:a"]);
    }

    #[test]
    fn state_reaches_on_response() {
        let s = Stack::new()
            .with(on_request("put", |r, _| {
                r.extensions.insert(7u32);
                Flow::Continue
            }))
            .with(on_response("get", |p, _, st| {
                p.status = if st.get::<u32>() == Some(&7) {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::BAD_REQUEST
                };
                Flow::Continue
            }));
        let mut r = req();
        s.request(&mut r, &cx());
        let mut p = resp();
        s.response(&mut p, &cx(), &r.extensions);
        assert_eq!(p.status, StatusCode::ACCEPTED);
    }
}
