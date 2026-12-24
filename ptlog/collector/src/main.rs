//! ptcollect: receives log lines from logpush on every node and stores them
//! as they are (see docs/log-platform.md). It never interprets a line.
//!
//!   POST /v1/ingest?source=<id>   NDJSON of ptlog_store::Record, one source
//!                                 per request; 200 only once on disk
//!   GET  /v1/position?source=<id> where the stored lines of that source end
//!
//! The node is the name of the API token the request carries (role node,
//! `ptcollect token create -role node -name <node>` on ptlog), never a field
//! of the request.

mod writer;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper::{Method, StatusCode};
use ptlog_serve::{error, json, param, Handler, Tls, Tokens};
use ptlog_store::{now_ms, valid_id, Record, HOUR_MS, MAX_INGEST_BODY};
use writer::Writer;

struct Args {
    listen: SocketAddr,
    root: PathBuf,
    data: PathBuf,
    tls: Option<Tls>,
    retain_hours: i64,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        listen: "10.0.0.6:6514".parse().unwrap(),
        root: "/var/db/ptlog/raw".into(),
        data: DATA.into(),
        tls: None,
        retain_hours: 24 * 14,
    };
    let (mut cert, mut key) = (None, None);
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let mut v = || it.next().ok_or(format!("{k}: value missing"));
        match k.as_str() {
            "--listen" => a.listen = v()?.parse().map_err(|e| format!("--listen: {e}"))?,
            "--root" => a.root = v()?.into(),
            "--data" => a.data = v()?.into(),
            "--tls-cert" => cert = Some(PathBuf::from(v()?)),
            "--tls-key" => key = Some(PathBuf::from(v()?)),
            "--retain-hours" => {
                a.retain_hours = v()?.parse().map_err(|e| format!("--retain-hours: {e}"))?
            }
            _ => return Err(format!("unknown argument {k}")),
        }
    }
    a.tls = match (cert, key) {
        (Some(cert_chain), Some(key)) => Some(Tls { cert_chain, key }),
        (None, None) => None,
        _ => return Err("--tls-cert and --tls-key go together".into()),
    };
    Ok(a)
}

const DATA: &str = "/var/db/ptcollect";
const ROLE: &str = "node";

fn main() {
    portti_apitoken::run_cli_if_asked(DATA, &[ROLE]);
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ptcollect: {e}");
            std::process::exit(2);
        }
    };
    let w = match Writer::open(&a.root) {
        Ok(w) => Arc::new(Mutex::new(w)),
        Err(e) => {
            eprintln!("ptcollect: store {}: {e}", a.root.display());
            std::process::exit(1);
        }
    };
    eprintln!(
        "ptcollect: listen {} ({}), store {}, tokens {}/tokens.json, keep {}h",
        a.listen,
        if a.tls.is_some() { "TLS" } else { "plain" },
        a.root.display(),
        a.data.display(),
        a.retain_hours
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let pw = w.clone();
        let keep = a.retain_hours * HOUR_MS;
        tokio::spawn(async move {
            loop {
                let pw = pw.clone();
                let r =
                    tokio::task::spawn_blocking(move || pw.lock().unwrap().prune(now_ms() - keep))
                        .await;
                match r {
                    Ok(Ok(n)) if n > 0 => eprintln!("ptcollect: pruned {n} hours"),
                    Ok(Err(e)) => eprintln!("ptcollect: prune: {e}"),
                    _ => {}
                }
                tokio::time::sleep(Duration::from_secs(600)).await;
            }
        });
        let tokens = match Tokens::open("ptcollect", &a.data, ROLE) {
            Ok(t) => Arc::new(t),
            Err(e) => {
                eprintln!("ptcollect: tokens: {e}");
                std::process::exit(1);
            }
        };
        tokens.spawn_flush();
        let handler: Handler = Arc::new(move |req| {
            let w = w.clone();
            let tokens = tokens.clone();
            Box::pin(async move {
                let Some(node) = tokens.check(&req).map(|t| t.name) else {
                    return error(StatusCode::UNAUTHORIZED, "token");
                };
                if !valid_id(&node) {
                    return error(StatusCode::FORBIDDEN, "token name is not a valid node id");
                }
                let source = match param(&req, "source") {
                    Some(s) if valid_id(s) => s.to_owned(),
                    _ => return error(StatusCode::BAD_REQUEST, "source"),
                };
                match (req.method().clone(), req.uri().path()) {
                    (Method::POST, "/v1/ingest") => {
                        let body = match ptlog_serve::body(req, MAX_INGEST_BODY).await {
                            Ok(b) => b,
                            Err(r) => return r,
                        };
                        let mut recs = Vec::new();
                        for (i, l) in body.split(|&c| c == b'\n').enumerate() {
                            if l.iter().all(u8::is_ascii_whitespace) {
                                continue;
                            }
                            match serde_json::from_slice::<Record>(l) {
                                Ok(r) => recs.push(r),
                                Err(e) => {
                                    return error(
                                        StatusCode::BAD_REQUEST,
                                        &format!("line {}: {e}", i + 1),
                                    )
                                }
                            }
                        }
                        let (n, s) = (node.clone(), source.clone());
                        let r = tokio::task::spawn_blocking(move || {
                            w.lock().unwrap().ingest(&n, &s, &recs, now_ms())
                        })
                        .await;
                        match r {
                            Ok(Ok(o)) => json(StatusCode::OK, &o),
                            Ok(Err(e)) if e.kind() == std::io::ErrorKind::InvalidData => {
                                error(StatusCode::BAD_REQUEST, &e.to_string())
                            }
                            Ok(Err(e)) => {
                                eprintln!("ptcollect: store {node}/{source}: {e}");
                                error(StatusCode::INTERNAL_SERVER_ERROR, "store")
                            }
                            Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
                        }
                    }
                    (Method::GET, "/v1/position") => {
                        let p = w.lock().unwrap().position(&node, &source);
                        json(StatusCode::OK, &p)
                    }
                    _ => error(StatusCode::NOT_FOUND, "not found"),
                }
            })
        });
        if let Err(e) = ptlog_serve::run(a.listen, a.tls, handler).await {
            eprintln!("ptcollect: {e}");
            std::process::exit(1);
        }
    });
}
