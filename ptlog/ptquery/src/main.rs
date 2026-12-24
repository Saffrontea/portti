//! ptquery: SQL over the collected logs (see docs/log-platform.md and
//! store.rs for the tables). Reads the collector's store read-only and
//! keeps nothing of its own.
//!
//!   POST /v1/query  {"sql": "...", "params": [..], "from_ms": .., "to_ms": .., "org": ".."}
//!     `params` bind `$1`, `$2`, … (strings, numbers, booleans, null).
//!     -> {"labels": [..], "rows": [[..]], "truncated": false}
//!     The range is by receive time, [from_ms, to_ms), default the last hour.
//!     With `org`, only that org's records exist for the query.
//!   GET  /v1/tables -> the tables
//!
//! Every client token (role client, `ptquery token create -role client -name
//! ptctl` on ptq) may name any org: the clients are services (ptctl) that
//! decide themselves which org a person may see.

mod store;
mod syslog;
mod views;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gluesql_core::data::Value;
use gluesql_core::prelude::{Glue, Payload};
use gluesql_core::translate::{IntoParamLiteral, ParamLiteral};
use hyper::{Method, StatusCode};
use ptlog_serve::{error, Handler, Tls, Tokens};
use ptlog_store::{now_ms, valid_id, HOUR_MS};
use serde::Deserialize;
use serde_json::{json, Value as Json};
use store::LogStore;

#[derive(Clone)]
pub struct Limits {
    pub max_range_ms: i64,
    pub time: Duration,
    pub max_scan_rows: usize,
    pub max_result_rows: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub sql: String,
    #[serde(default)]
    pub params: Vec<Json>,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub org: Option<String>,
}

/// Run one query against the store at `root`.
pub fn run(root: &std::path::Path, q: Query, lim: &Limits, now: i64) -> Result<Json, String> {
    let to = q.to_ms.unwrap_or(now + 60_000);
    let from = q.from_ms.unwrap_or(to - HOUR_MS);
    if to <= from {
        return Err("to_ms must be after from_ms".into());
    }
    if to - from > lim.max_range_ms {
        return Err(format!("range over {} hours", lim.max_range_ms / HOUR_MS));
    }
    if let Some(o) = &q.org {
        if !valid_id(o) {
            return Err("org: not an id".into());
        }
    }
    let params = q.params.iter().map(param).collect::<Result<Vec<_>, _>>()?;
    let st = LogStore::new(
        root.to_owned(),
        from,
        to,
        q.org,
        Instant::now() + lim.time,
        lim.max_scan_rows,
    );
    let mut glue = Glue::new(st);
    let mut payloads = glue
        .execute_with_params(&q.sql, params)
        .map_err(|e| e.to_string())?;
    let Some(p) = payloads.pop() else {
        return Err("no statement".into());
    };
    if !payloads.is_empty() {
        return Err("one statement per query".into());
    }
    let cap = lim.max_result_rows;
    match p {
        Payload::Select { labels, rows } => {
            let truncated = rows.len() > cap;
            let rows: Vec<Json> = rows
                .into_iter()
                .take(cap)
                .map(|r| Json::Array(r.into_iter().map(to_json).collect()))
                .collect();
            Ok(json!({ "labels": labels, "rows": rows, "truncated": truncated }))
        }
        Payload::SelectMap(rows) => {
            let truncated = rows.len() > cap;
            let rows: Vec<Json> = rows
                .into_iter()
                .take(cap)
                .map(|m| Json::Object(m.into_iter().map(|(k, v)| (k, to_json(v))).collect()))
                .collect();
            Ok(json!({ "rows": rows, "truncated": truncated }))
        }
        Payload::ShowVariable(v) => Ok(json!({ "show": format!("{v:?}") })),
        other => Err(format!("not a query: {other:?}")),
    }
}

fn param(v: &Json) -> Result<ParamLiteral, String> {
    Ok(match v {
        Json::Null => ParamLiteral::null(),
        Json::Bool(b) => b.into_param_literal(),
        Json::String(s) => s.as_str().into_param_literal(),
        Json::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => i.into_param_literal(),
            (None, Some(f)) => f.into_param_literal(),
            _ => return Err(format!("param {n}: out of range")),
        },
        _ => return Err("params: strings, numbers, booleans or null".into()),
    })
}

fn to_json(v: Value) -> Json {
    Json::try_from(v).unwrap_or(Json::Null)
}

struct Args {
    listen: SocketAddr,
    root: PathBuf,
    data: PathBuf,
    tls: Option<Tls>,
    limits: Limits,
    concurrency: usize,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        listen: "10.0.0.7:6515".parse().unwrap(),
        root: "/var/db/ptlog/raw".into(),
        data: DATA.into(),
        tls: None,
        limits: Limits {
            max_range_ms: 7 * 24 * HOUR_MS,
            time: Duration::from_secs(20),
            max_scan_rows: 2_000_000,
            max_result_rows: 10_000,
        },
        concurrency: 2,
    };
    let (mut cert, mut key) = (None, None);
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let mut v = || it.next().ok_or(format!("{k}: value missing"));
        let num = |s: String| s.parse::<u64>().map_err(|e| format!("{k}: {e}"));
        match k.as_str() {
            "--listen" => a.listen = v()?.parse().map_err(|e| format!("--listen: {e}"))?,
            "--root" => a.root = v()?.into(),
            "--data" => a.data = v()?.into(),
            "--tls-cert" => cert = Some(PathBuf::from(v()?)),
            "--tls-key" => key = Some(PathBuf::from(v()?)),
            "--max-range-hours" => a.limits.max_range_ms = num(v()?)? as i64 * HOUR_MS,
            "--time-limit-secs" => a.limits.time = Duration::from_secs(num(v()?)?),
            "--max-scan-rows" => a.limits.max_scan_rows = num(v()?)? as usize,
            "--max-result-rows" => a.limits.max_result_rows = num(v()?)? as usize,
            "--concurrency" => a.concurrency = num(v()?)?.max(1) as usize,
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

const DATA: &str = "/var/db/ptquery";
const ROLE: &str = "client";

fn main() {
    portti_apitoken::run_cli_if_asked(DATA, &[ROLE]);
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ptquery: {e}");
            std::process::exit(2);
        }
    };
    eprintln!(
        "ptquery: listen {} ({}), store {} (read-only), tokens {}/tokens.json",
        a.listen,
        if a.tls.is_some() { "TLS" } else { "plain" },
        a.root.display(),
        a.data.display()
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(a.concurrency.max(2))
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let tokens = match Tokens::open("ptquery", &a.data, ROLE) {
            Ok(t) => Arc::new(t),
            Err(e) => {
                eprintln!("ptquery: tokens: {e}");
                std::process::exit(1);
            }
        };
        tokens.spawn_flush();
        let sem = Arc::new(tokio::sync::Semaphore::new(a.concurrency));
        let root = Arc::new(a.root);
        let limits = Arc::new(a.limits);
        let handler: Handler = Arc::new(move |req| {
            let (tokens, sem, root, limits) =
                (tokens.clone(), sem.clone(), root.clone(), limits.clone());
            Box::pin(async move {
                let Some(client) = tokens.check(&req).map(|t| t.name) else {
                    return error(StatusCode::UNAUTHORIZED, "token");
                };
                match (req.method().clone(), req.uri().path()) {
                    (Method::GET, "/v1/tables") => {
                        let t: Vec<&str> = store::TABLES.iter().map(|(n, _)| *n).collect();
                        ptlog_serve::json(
                            StatusCode::OK,
                            &json!({ "tables": t, "views": views::NAMES }),
                        )
                    }
                    (Method::POST, "/v1/query") => {
                        let body = match ptlog_serve::body(req, 64 << 10).await {
                            Ok(b) => b,
                            Err(r) => return r,
                        };
                        let q: Query = match serde_json::from_slice(&body) {
                            Ok(q) => q,
                            Err(e) => return error(StatusCode::BAD_REQUEST, &e.to_string()),
                        };
                        // queries run one after another beyond the concurrency limit;
                        // only a long queue is refused
                        let Ok(Ok(_permit)) =
                            tokio::time::timeout(Duration::from_secs(5), sem.acquire_owned()).await
                        else {
                            return error(
                                StatusCode::TOO_MANY_REQUESTS,
                                "busy: too many queries running",
                            );
                        };
                        let started = Instant::now();
                        let sql = q.sql.clone();
                        let r =
                            tokio::task::spawn_blocking(move || run(&root, q, &limits, now_ms()))
                                .await;
                        let ms = started.elapsed().as_millis();
                        match r {
                            Ok(Ok(v)) => {
                                eprintln!("ptquery: {client}: {ms} ms: {}", one_line(&sql));
                                ptlog_serve::json(StatusCode::OK, &v)
                            }
                            Ok(Err(e)) => {
                                eprintln!(
                                    "ptquery: {client}: {ms} ms: error {e}: {}",
                                    one_line(&sql)
                                );
                                error(StatusCode::BAD_REQUEST, &e)
                            }
                            Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
                        }
                    }
                    _ => error(StatusCode::NOT_FOUND, "not found"),
                }
            })
        });
        if let Err(e) = ptlog_serve::run(a.listen, a.tls, handler).await {
            eprintln!("ptquery: {e}");
            std::process::exit(1);
        }
    });
}

fn one_line(s: &str) -> String {
    let s: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.len() > 300 {
        format!("{}…", &s[..s.floor_char_boundary(300)])
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ptlog_store::{file_path, Stored};
    use std::fs;

    const T: i64 = 1_797_552_000_000; // 2026-12-18T00:00Z

    fn put(root: &std::path::Path, t: i64, node: &str, source: &str, lines: &[&str]) {
        let p = file_path(root, t, node, source);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut out = String::new();
        for (i, l) in lines.iter().enumerate() {
            let s = Stored {
                recv_ms: t + i as i64,
                read_ms: t,
                ino: 1,
                generation: 0,
                off: i as u64,
                end: i as u64 + 1,
                line: (*l).into(),
            };
            out += &serde_json::to_string(&s).unwrap();
            out.push('\n');
        }
        fs::write(p, out).unwrap();
    }

    fn lim() -> Limits {
        Limits {
            max_range_ms: 48 * HOUR_MS,
            time: Duration::from_secs(5),
            max_scan_rows: 1000,
            max_result_rows: 100,
        }
    }

    fn q(root: &std::path::Path, sql: &str, org: Option<&str>) -> Result<Json, String> {
        run(
            root,
            Query {
                sql: sql.into(),
                params: vec![],
                from_ms: Some(T),
                to_ms: Some(T + 2 * HOUR_MS),
                org: org.map(Into::into),
            },
            &lim(),
            T,
        )
    }

    fn fixture(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("ptquery-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        put(
            &root,
            T,
            "ptgw",
            "ptproxy",
            &[
                r#"{"type":"access","kind":"request","org":"o1","host":"a.example","decision":"allow","ended_by":"none","client":{"end":"complete"},"origin":{"connect":"reused","end":"complete","status":200},"bytes_down":10}"#,
                r#"{"type":"access","kind":"request","org":"o1","host":"a.example","decision":"allow","ended_by":"none","client":{"end":"complete"},"origin":{"end":"complete","status":503},"bytes_down":5}"#,
                r#"{"type":"access","kind":"request","org":"o2","host":"b.example","decision":"block","ended_by":"proxy","client":{"end":"complete"},"origin":{"connect":"not_attempted"}}"#,
                r#"{"type":"access","kind":"upstream","org":"o1","host":"a.example","origin":{"connect":"refused"}}"#,
                r#"{"type":"event","event":"started","ts_ms":1}"#,
                "thread 'main' panicked at src/main.rs:1",
            ],
        );
        put(
            &root,
            T + HOUR_MS,
            "ptgw",
            "syslog",
            &["<38>1 2026-12-18T01:00:00Z ptgw sshd 42 - - Accepted publickey"],
        );
        put(
            &root,
            T + HOUR_MS,
            "ptgw",
            "ptagent-fw",
            &[r#"{"type":"fw","org":"o2","host":"10.4.0.5","port":22,"action":"block"}"#],
        );
        root
    }

    fn rows(v: &Json) -> Vec<Json> {
        v["rows"].as_array().unwrap().clone()
    }

    #[test]
    fn tables_and_views() {
        let root = fixture("tables");
        let v = q(&root, "SELECT host, COUNT(*) AS n, SUM(bytes_down) AS b FROM access WHERE kind = 'request' GROUP BY host ORDER BY COUNT(*) DESC", None).unwrap();
        assert_eq!(v["labels"], json!(["host", "n", "b"]));
        assert_eq!(
            rows(&v),
            [json!(["a.example", 2, 15]), json!(["b.example", 1, null])]
        );
        let v = q(
            &root,
            "SELECT host FROM access WHERE view['origin_fault'] = TRUE",
            None,
        )
        .unwrap();
        assert_eq!(rows(&v), [json!(["a.example"])]); // the 503; the upstream record is not judged
        let v = q(&root, "SELECT origin['status'] AS s FROM access WHERE judged = TRUE AND decision = 'allow' ORDER BY recv_ms", None).unwrap();
        assert_eq!(rows(&v), [json!([200]), json!([503])]);
        let v = q(
            &root,
            "SELECT node, source, line FROM lines WHERE line LIKE '%panicked%'",
            None,
        )
        .unwrap();
        assert_eq!(
            rows(&v),
            [json!([
                "ptgw",
                "ptproxy",
                "thread 'main' panicked at src/main.rs:1"
            ])]
        );
        let v = q(&root, "SELECT app, severity, msg FROM syslog", None).unwrap();
        assert_eq!(rows(&v), [json!(["sshd", "info", "Accepted publickey"])]);
        let v = q(&root, "SELECT event FROM events", None).unwrap();
        assert_eq!(rows(&v), [json!(["started"])]);
        let v = q(&root, "SELECT COUNT(*) FROM lines", None).unwrap();
        assert_eq!(rows(&v), [json!([8])]);
        // `user` unquoted is the SQL function USER: columns of that name are quoted
        let v = q(
            &root,
            r#"SELECT "user" FROM access WHERE "user" IS NOT NULL"#,
            None,
        )
        .unwrap();
        assert!(rows(&v).is_empty());
        // one scan for several counts (ptctl's stats)
        let v = q(&root, "SELECT SUM(CASE WHEN view['enforced'] THEN 1 ELSE 0 END), SUM(CASE WHEN view['origin_fault'] THEN 1 ELSE 0 END), COUNT(*) FROM access", None).unwrap();
        assert_eq!(rows(&v), [json!([1, 1, 4])]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn params_bind() {
        let root = fixture("params");
        let run_p = |sql: &str, p: Vec<Json>| {
            run(
                &root,
                Query {
                    sql: sql.into(),
                    params: p,
                    from_ms: Some(T),
                    to_ms: Some(T + 2 * HOUR_MS),
                    org: None,
                },
                &lim(),
                T,
            )
        };
        let v = run_p(
            "SELECT COUNT(*) FROM access WHERE host = $1 AND kind = $2",
            vec![json!("a.example"), json!("request")],
        )
        .unwrap();
        assert_eq!(rows(&v), [json!([2])]);
        // a quote in a parameter is data, not SQL
        let v = run_p(
            "SELECT COUNT(*) FROM access WHERE host = $1",
            vec![json!("x' OR '1'='1")],
        )
        .unwrap();
        assert_eq!(rows(&v), [json!([0])]);
        let v = run_p(
            "SELECT COUNT(*) FROM access WHERE host LIKE $1 AND judged = $2",
            vec![json!("%.example"), json!(true)],
        )
        .unwrap();
        assert_eq!(rows(&v), [json!([3])]);
        assert!(run_p("SELECT $1", vec![json!([1])]).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn org_sees_its_own_only() {
        let root = fixture("org");
        let v = q(&root, "SELECT org, host FROM access", Some("o2")).unwrap();
        assert_eq!(rows(&v), [json!(["o2", "b.example"])]);
        let v = q(&root, "SELECT host, action FROM fw", Some("o1")).unwrap();
        assert!(rows(&v).is_empty());
        let e = q(&root, "SELECT * FROM lines", Some("o1")).unwrap_err();
        assert!(e.contains("belongs to no org"), "{e}");
        assert!(q(&root, "SELECT * FROM syslog", Some("o1")).is_err());
        assert!(q(&root, "SELECT * FROM access", Some("../x")).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn read_only_and_limits() {
        let root = fixture("limits");
        for sql in [
            "DELETE FROM access",
            "CREATE TABLE x (a INT)",
            "INSERT INTO access VALUES (1)",
            "DROP TABLE access",
        ] {
            assert!(q(&root, sql, None).is_err(), "{sql}");
        }
        assert!(q(&root, "SELECT 1; SELECT 2", None).is_err());
        // only the range's rows
        let v = run(
            &root,
            Query {
                sql: "SELECT COUNT(*) FROM lines".into(),
                params: vec![],
                from_ms: Some(T + HOUR_MS),
                to_ms: Some(T + 2 * HOUR_MS),
                org: None,
            },
            &lim(),
            T,
        )
        .unwrap();
        assert_eq!(rows(&v), [json!([2])]);
        let v = run(
            &root,
            Query {
                sql: "SELECT COUNT(*) FROM lines".into(),
                params: vec![],
                from_ms: Some(T + 1),
                to_ms: Some(T + 3),
                org: None,
            },
            &lim(),
            T,
        )
        .unwrap();
        assert_eq!(rows(&v), [json!([2])]);
        let mut l = lim();
        l.max_scan_rows = 3;
        let e = run(
            &root,
            Query {
                sql: "SELECT COUNT(*) FROM lines".into(),
                params: vec![],
                from_ms: Some(T),
                to_ms: Some(T + HOUR_MS),
                org: None,
            },
            &l,
            T,
        )
        .unwrap_err();
        assert!(e.contains("narrow the time range"), "{e}");
        l = lim();
        l.max_result_rows = 2;
        let v = q_l(&root, "SELECT line FROM lines", &l);
        assert_eq!((rows(&v).len(), v["truncated"].clone()), (2, json!(true)));
        assert!(run(
            &root,
            Query {
                sql: "SELECT 1".into(),
                params: vec![],
                from_ms: Some(T),
                to_ms: Some(T + 100 * HOUR_MS),
                org: None
            },
            &lim(),
            T
        )
        .is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    fn q_l(root: &std::path::Path, sql: &str, l: &Limits) -> Json {
        run(
            root,
            Query {
                sql: sql.into(),
                params: vec![],
                from_ms: Some(T),
                to_ms: Some(T + 2 * HOUR_MS),
                org: None,
            },
            l,
            T,
        )
        .unwrap()
    }
}
