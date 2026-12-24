//! HTTP(S) serving and bearer tokens, shared by ptcollect and ptquery.
//!
//! Tokens: the service's API tokens (portti-apitoken, `<data>/tokens.json`,
//! the same store and token format as ptctl's and ptauth's): a client is let
//! in with a working token of the service's role; who it is is the token's
//! name (ptcollect: the node id). The store is reread when it changes, so
//! issuing or revoking (`<service> token ...` on the host) needs no restart.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use openssl::ssl::{Ssl, SslAcceptor, SslFiletype, SslMethod};
pub use portti_apitoken::Token;
use tokio::net::TcpListener;

pub type Body = Full<Bytes>;
pub type Handler = Arc<
    dyn Fn(Request<Incoming>) -> Pin<Box<dyn Future<Output = Response<Body>> + Send>> + Send + Sync,
>;

pub struct Tokens {
    store: portti_apitoken::Store,
    role: &'static str,
    service: &'static str,
    refused: Mutex<(i64, u32, u32)>, // minute, logged in it, not logged
}

/// Refusals logged per minute (the rest are counted into the next line).
const REFUSALS_LOGGED: u32 = 20;

impl Tokens {
    /// The tokens of `service` in `data`/tokens.json, letting in `role`.
    pub fn open(service: &'static str, data: &Path, role: &'static str) -> Result<Self, String> {
        let store = portti_apitoken::Store::open(data.join("tokens.json"), &[role])
            .map_err(|e| e.to_string())?;
        Ok(Tokens {
            store,
            role,
            service,
            refused: Mutex::new((0, 0, 0)),
        })
    }

    /// The client whose token `req` carries (`Authorization: Bearer`), if
    /// that token works here. Refusals are logged (by token id, or the
    /// fingerprint of something that is no token; never the token).
    pub fn check<B>(&self, req: &Request<B>) -> Option<Token> {
        let tok = bearer(req)?;
        let r = self.store.verify(tok, portti_apitoken::now());
        match r {
            Ok(t) if t.role == self.role => Some(t),
            Ok(t) => {
                self.refuse(&format!("{}: role {}", t.id, t.role));
                None
            }
            Err(portti_apitoken::Error::Format) => {
                self.refuse(&format!(
                    "not an API token (fp {})",
                    portti_apitoken::fingerprint(tok)
                ));
                None
            }
            Err(e) => {
                self.refuse(&e.to_string());
                None
            }
        }
    }

    fn refuse(&self, why: &str) {
        let minute = portti_apitoken::now() / 60;
        let mut r = self.refused.lock().unwrap();
        if r.0 != minute {
            *r = (minute, 0, r.2);
        }
        if r.1 >= REFUSALS_LOGGED {
            r.2 += 1;
            return;
        }
        r.1 += 1;
        let skipped = std::mem::take(&mut r.2);
        let more = if skipped > 0 {
            format!(" ({skipped} refusals before not logged)")
        } else {
            String::new()
        };
        eprintln!("{}: refused token: {why}{more}", self.service);
    }

    /// Writes last-use times every minute, for as long as the runtime runs.
    pub fn spawn_flush(self: &Arc<Self>) {
        let t = self.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                iv.tick().await;
                let f = t.clone();
                if let Ok(Err(e)) =
                    tokio::task::spawn_blocking(move || f.store.flush(portti_apitoken::now(), 60))
                        .await
                {
                    eprintln!("{}: tokens: last use not written: {e}", t.service);
                }
            }
        });
    }
}

/// The bearer token a request carries.
pub fn bearer<B>(req: &Request<B>) -> Option<&str> {
    let tok = req
        .headers()
        .get(hyper::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?
        .trim();
    (!tok.is_empty()).then_some(tok)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn json<T: serde::Serialize>(status: StatusCode, v: &T) -> Response<Body> {
    let b = serde_json::to_vec(v).unwrap_or_default();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(b)))
        .expect("valid response")
}

pub fn error(status: StatusCode, msg: &str) -> Response<Body> {
    json(status, &serde_json::json!({ "error": msg }))
}

/// The request body, at most `limit` bytes.
pub async fn body(req: Request<Incoming>, limit: usize) -> Result<Bytes, Response<Body>> {
    match Limited::new(req.into_body(), limit).collect().await {
        Ok(c) => Ok(c.to_bytes()),
        Err(e) => Err(error(StatusCode::BAD_REQUEST, &format!("body: {e}"))),
    }
}

/// A query parameter's value (no percent-decoding: ids and numbers only).
pub fn param<'a, B>(req: &'a Request<B>, name: &str) -> Option<&'a str> {
    req.uri()
        .query()?
        .split('&')
        .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
}

pub struct Tls {
    pub cert_chain: PathBuf,
    pub key: PathBuf,
}

/// Serve `handler` on `addr` forever, over TLS if `tls` is given.
pub async fn run(addr: SocketAddr, tls: Option<Tls>, handler: Handler) -> std::io::Result<()> {
    let acceptor = match tls {
        Some(t) => {
            let mut b =
                SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).map_err(io)?;
            b.set_certificate_chain_file(&t.cert_chain).map_err(io)?;
            b.set_private_key_file(&t.key, SslFiletype::PEM)
                .map_err(io)?;
            b.check_private_key().map_err(io)?;
            Some(Arc::new(b.build()))
        }
        None => None,
    };
    let listener = TcpListener::bind(addr).await?;
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("accept: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let handler = handler.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let h = handler.clone();
                async move { Ok::<_, Infallible>(h(req).await) }
            });
            let conn = hyper::server::conn::http1::Builder::new();
            let res = match acceptor {
                Some(a) => {
                    let ssl = match Ssl::new(a.context()) {
                        Ok(s) => s,
                        Err(e) => return eprintln!("{peer}: {e}"),
                    };
                    let mut s = match tokio_openssl::SslStream::new(ssl, sock) {
                        Ok(s) => s,
                        Err(e) => return eprintln!("{peer}: {e}"),
                    };
                    let hs = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        Pin::new(&mut s).accept(),
                    )
                    .await;
                    match hs {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => return eprintln!("{peer}: TLS handshake: {e}"),
                        Err(_) => return eprintln!("{peer}: TLS handshake: timeout"),
                    }
                    conn.serve_connection(TokioIo::new(s), svc).await
                }
                None => conn.serve_connection(TokioIo::new(sock), svc).await,
            };
            if let Err(e) = res {
                if !e.is_incomplete_message() {
                    eprintln!("{peer}: {e}");
                }
            }
        });
    }
}

fn io<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let dir = std::env::temp_dir().join(format!("ptlog-serve-tok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let host = portti_apitoken::Store::open(dir.join("tokens.json"), &["node"]).unwrap();
        let (_, gw) = host
            .create("ptgw", "node", "host", None, portti_apitoken::now())
            .unwrap();
        let t = Tokens::open("test", &dir, "node").unwrap();
        let req = |h: &str| {
            Request::builder()
                .header("authorization", h)
                .body(())
                .unwrap()
        };
        assert_eq!(
            t.check(&req(&format!("Bearer {gw}")))
                .map(|t| t.name)
                .as_deref(),
            Some("ptgw")
        );
        assert!(t.check(&req("Bearer nope")).is_none());
        assert!(t.check(&req("Bearer ")).is_none());
        assert!(t.check(&req(&gw)).is_none());
        assert!(t.check(&Request::builder().body(()).unwrap()).is_none());
        // revoked on the host: refused at once
        let id = portti_apitoken::parse_id(&gw).unwrap().to_string();
        host.delete(&id, None).unwrap();
        assert!(t.check(&req(&format!("Bearer {gw}"))).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn params() {
        let r = Request::builder()
            .uri("/v1/ingest?x=1&source=ptproxy")
            .body(())
            .unwrap();
        assert_eq!(param(&r, "source"), Some("ptproxy"));
        assert_eq!(param(&r, "sourc"), None);
        assert_eq!(param(&r, "y"), None);
    }
}
