//! The middleware chain, built once at start (before the sandbox).
//!
//! Like axum's `.layer(..)`: add a function with `on_request` /
//! `on_response`, or anything implementing `ptproxy_mw::Middleware` (from a
//! crate: add it to Cargo.toml as an optional dependency behind a feature).
//! The first added is the outermost. Each line is switched by a cargo
//! feature (`cargo build --features mw-via,mw-nosniff`).
//!
//! Every exchange ptproxy looks into goes through the chain after policy
//! allowed it and before the origin (see the ptproxy-mw crate docs).

#[allow(unused_imports)]
use ptproxy_mw::{http, on_request, on_response, Flow, Stack};

pub fn stack() -> Stack {
    #[allow(unused_mut)]
    let mut s = Stack::new();
    #[cfg(feature = "mw-via")]
    {
        s = s.with(ptproxy_mw_via::Via::new("ptproxy"));
    }
    #[cfg(feature = "mw-request-id")]
    {
        // The origin can log it; the access record has the same id.
        s = s.with(on_request("request-id", |req, cx| {
            if let Ok(v) = http::HeaderValue::from_str(cx.request_id) {
                req.headers.insert("x-request-id", v);
            }
            Flow::Continue
        }));
    }
    #[cfg(feature = "mw-nosniff")]
    {
        s = s.with(on_response("nosniff", |resp, _cx, _state| {
            resp.headers
                .entry("x-content-type-options")
                .or_insert(http::HeaderValue::from_static("nosniff"));
            Flow::Continue
        }));
    }
    #[cfg(feature = "mw-no-trace")]
    {
        // TRACE echoes the request (cookies, Authorization) back: answer it here.
        s = s.with(on_request("no-trace", |req, _cx| {
            if req.method != http::Method::TRACE {
                return Flow::Continue;
            }
            let mut r = ptproxy_mw::text(
                http::StatusCode::METHOD_NOT_ALLOWED,
                "ptproxy: TRACE is not forwarded\n",
            );
            r.headers_mut().insert(
                http::header::ALLOW,
                http::HeaderValue::from_static("GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS"),
            );
            Flow::Respond(r)
        }));
    }
    s
}
