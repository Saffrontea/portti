//! Property tests (proptest): the front ends must decide alike for the same
//! destination, and the Go mirror in ptctl (internal/policy) must decide like
//! ptproxy. The last test writes vectors for the Go side
//! (`PORTTI_VECTORS_OUT=/path cargo test vectors`; Go: `PORTTI_VECTORS=/path go test ./internal/policy -run RustVectors`).

use std::collections::BTreeMap;

use proptest::prelude::*;
use serde_json::json;

use crate::apps::private_target;
use crate::policy::{Action, CatSet, HeaderSource, Policy, Req};

const ORG: &str = "oaaa";

/// A minimal TLS record carrying a ClientHello with `host` as SNI.
fn hello(host: &str) -> Vec<u8> {
    let name = host.as_bytes();
    let mut sni = Vec::new();
    sni.extend((name.len() as u16 + 3).to_be_bytes());
    sni.push(0);
    sni.extend((name.len() as u16).to_be_bytes());
    sni.extend(name);
    let mut exts = Vec::new();
    exts.extend(0u16.to_be_bytes());
    exts.extend((sni.len() as u16).to_be_bytes());
    exts.extend(&sni);
    let mut body = vec![3, 3];
    body.extend([0u8; 32]);
    body.push(0);
    body.extend(2u16.to_be_bytes());
    body.extend([0x13, 0x01]);
    body.extend([1, 0]);
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(&exts);
    let mut hs = vec![1];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(&body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(&hs);
    rec
}

struct H(BTreeMap<String, String>);
impl HeaderSource for H {
    fn header_values(&self, name: &str) -> Vec<String> {
        self.0.get(name).cloned().into_iter().collect()
    }
}

/// Host names as clients send them: mixed case, maybe a trailing dot.
fn client_host() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec!["a", "www.a", "x.www.a", "b", "api.b"]),
        prop::sample::select(vec!["com", "org"]),
        any::<bool>(),
        any::<u8>(),
    )
        .prop_map(|(l, t, dot, case)| {
            let h: String = format!("{l}.{t}")
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if case >> (i % 8) & 1 == 1 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect();
            if dot {
                h + "."
            } else {
                h
            }
        })
}

fn rule() -> impl Strategy<Value = serde_json::Value> {
    let hosts = prop::sample::subsequence(
        vec!["*", "a.com", "*.a.com", "b.org", "*.b.org", "www.a.com"],
        1..3,
    );
    let paths = prop::option::of(prop::sample::subsequence(vec!["/x*", "/y", "/"], 1..2));
    let methods = prop::option::of(prop::sample::subsequence(
        vec!["GET", "POST", "CONNECT"],
        1..2,
    ));
    let headers = prop::option::of(prop::sample::select(vec![
        ("user-agent", "*curl*"),
        ("x-k", ""),
        ("user-agent", "mozilla*"),
    ]));
    let who = prop::sample::select(vec![
        (vec![], vec![]),
        (vec!["alice"], vec![]),
        (vec![], vec!["eng"]),
        (vec!["bob"], vec!["eng"]),
    ]);
    let except = prop::option::of((
        prop::sample::select(vec!["www.a.com", "*.a.com", "api.b.org"]),
        prop::option::of(prop::sample::select(vec!["/x*", "/y"])),
    ));
    (any::<bool>(), hosts, paths, methods, headers, who, except).prop_map(|(allow, hosts, paths, methods, headers, (users, groups), except)| {
        let mut r = json!({"name": "", "action": if allow { "allow" } else { "block" }, "hosts": hosts});
        if let Some(p) = paths {
            r["paths"] = json!(p);
        }
        if let Some(m) = methods {
            r["methods"] = json!(m);
        }
        if let Some((n, v)) = headers {
            r["request_headers"] = json!({ n: v });
        }
        if !users.is_empty() {
            r["users"] = json!(users);
        }
        if !groups.is_empty() {
            r["groups"] = json!(groups);
        }
        if let Some((h, p)) = except {
            r["except"] = match p {
                Some(p) => json!([{"hosts": [h], "paths": [p]}]),
                None => json!([{"hosts": [h]}]),
            };
        }
        r
    })
}

/// An org's ruleset document (top level: no org traffic, default allow).
fn org_policy() -> impl Strategy<Value = serde_json::Value> {
    (prop::collection::vec(rule(), 1..5), any::<bool>()).prop_map(|(mut rules, allow)| {
        for (i, r) in rules.iter_mut().enumerate() {
            r["name"] = json!(format!("r{i}"));
        }
        json!({"default": "allow", "orgs": [{"id": ORG, "name": "Test", "default": if allow { "allow" } else { "block" },
            "groups": [{"id": "g-eng", "name": "eng"}, {"id": "g-sales", "name": "sales"}],
            "users": [{"id": "u-alice", "name": "alice", "groups": ["eng"]}, {"id": "u-bob", "name": "bob", "groups": ["sales"]}],
            "rules": rules}]})
    })
}

fn headers() -> impl Strategy<Value = BTreeMap<String, String>> {
    prop::collection::btree_map(
        prop::sample::select(vec!["user-agent".to_string(), "x-k".to_string()]),
        prop::sample::select(vec![
            "curl/8.4".to_string(),
            "Mozilla/5.0".to_string(),
            String::new(),
        ]),
        0..3,
    )
}

fn user() -> impl Strategy<Value = Option<&'static str>> {
    prop::sample::select(vec![None, Some("alice"), Some("bob")])
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, failure_persistence: None, ..ProptestConfig::default() })]

    /// The name a transparent (SNI) front end uses for a destination is the
    /// one the explicit front end uses for `CONNECT name:443`.
    #[test]
    fn sni_name_is_connect_name(host in client_host()) {
        let sni = crate::sni::parse_record(&hello(&host)).and_then(|h| h.server_name);
        let connect = crate::http::split_host_port(&format!("{host}:443"), 443).map(|(h, _)| h);
        prop_assert!(sni.is_some());
        prop_assert_eq!(sni, connect, "SNI vs CONNECT for {:?}", host);
    }

    /// A connection-level decision (CONNECT / SNI: nothing of the requests
    /// inside is visible) that is not `inner` is final: every request inside
    /// is decided the same. And it is never more permissive than a request
    /// inside: a connection is not let through where a request would be blocked.
    #[test]
    fn flow_decision_is_sound(doc in org_policy(), host in client_host(), path in prop::sample::select(vec!["/", "/x", "/x/1?q", "/y", "/z"]),
                              method in prop::sample::select(vec!["GET", "POST", "CONNECT"]), hdrs in headers(), u in user()) {
        let p = Policy::parse(&doc.to_string()).unwrap();
        let o = p.org(ORG);
        let user = u.and_then(|n| o.unwrap().user(n));
        let host = crate::policy::normalize_host(&host);
        let rules = p.scope(o);
        let h = H(hdrs);
        let flow = rules.evaluate(&host, &CatSet::default(), Req::host_only(), user);
        let inside = rules.evaluate(&host, &CatSet::default(), Req::new(Some(path), method, &h), user);
        if !flow.inner {
            // the same outcome (the deciding rule's name may differ: both say so)
            prop_assert_eq!((flow.action, flow.require_user), (inside.action, inside.require_user), "flow {} vs request {}: policy {}", flow.rule, inside.rule, doc);
        }
        let rank = |a: Action| match a { Action::Allow => 0, Action::Warn => 1, Action::Block => 2 };
        prop_assert!(rank(flow.action) >= rank(inside.action), "flow {:?}/{} more permissive than request {:?}/{}: policy {}", flow.action, flow.rule, inside.action, inside.rule, doc);
    }

    /// Apps sharing an address: the L7 decision (evaluate_app) allows exactly
    /// when an app serving that port allows the user, and the broker dials
    /// whenever it allows.
    #[test]
    fn app_by_port(apps in prop::collection::vec((prop::sample::subsequence(vec![80u16, 443], 1..3), prop::sample::select(vec![vec![], vec!["alice"], vec!["bob"]])), 1..4),
                   port in prop::sample::select(vec![80u16, 443]), u in prop::sample::select(vec!["alice", "bob"])) {
        let list: Vec<_> = apps.iter().enumerate().map(|(i, (ports, users))| json!({"name": format!("app{i}"), "addrs": ["10.4.0.10/32"], "ports": ports,
            "connector": "dc1", "mode": "inspect", "users": users})).collect();
        let doc = json!({"default": "allow", "orgs": [{"id": ORG, "name": "Test", "default": "allow",
            "users": [{"id": "u-alice", "name": "alice"}, {"id": "u-bob", "name": "bob"}], "private_apps": list}]});
        let p = Policy::parse(&doc.to_string()).unwrap();
        let o = p.org(ORG);
        let user = o.unwrap().user(u);
        let want = apps.iter().any(|(ports, users)| ports.contains(&port) && (users.is_empty() || users.contains(&u)));
        let d = p.evaluate_app(o, "10.4.0.10", "tcp", port, user).unwrap();
        prop_assert_eq!(d.action == Action::Allow, want, "apps {:?} port {} user {} -> {}", apps, port, u, d.rule);
        if d.action == Action::Allow {
            prop_assert!(private_target(&o.unwrap().private_apps, "10.4.0.10", port).is_some());
        }
        // no app of these is udp: QUIC to the address is refused, never carried
        prop_assert_eq!(p.evaluate_app(o, "10.4.0.10", "udp", 443, user).map(|d| d.action), Some(Action::Block));
    }
}

/// Vectors for the Go mirror: policy, request, ptproxy's decision. Written
/// only when PORTTI_VECTORS_OUT names a file.
#[test]
fn vectors() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
    let Ok(out) = std::env::var("PORTTI_VECTORS_OUT") else {
        return;
    };
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::deterministic_rng(RngAlgorithm::ChaCha),
    );
    // canonical paths and patterns (http.rs): pieces that canonicalising
    // looks at, glued in random orders
    let piece = prop::sample::select(vec![
        "/",
        "a",
        "x",
        ".",
        "..",
        "%2e",
        "%2E%2e",
        "%61",
        "%2F",
        "%5c",
        "%00",
        "%",
        "%4",
        "%zz",
        "%e6%97%a5",
        "日",
        "\\",
        "*",
        ";b",
        "~",
        "%7E",
        "%20",
        "-",
    ]);
    let pstrat = prop::collection::vec(piece, 1..8);
    let mut lines = String::new();
    for _ in 0..3000 {
        let parts = pstrat.new_tree(&mut runner).unwrap().current();
        let raw = format!("/{}", parts.concat());
        let (c, e) = match crate::http::canonical_path(&raw) {
            Ok(c) => (c, false),
            Err(_) => (String::new(), true),
        };
        let (pc, pe) = match crate::http::canonical_pattern(&raw) {
            Ok(c) => (c, false),
            Err(_) => (String::new(), true),
        };
        let v = json!({"kind": "path", "path": raw, "canonical": c, "error": e, "pattern": pc, "pattern_error": pe});
        lines.push_str(&v.to_string());
        lines.push('\n');
    }
    let path = prop::option::of(prop::sample::select(vec!["/", "/x", "/x/1?q", "/y", "/z"]));
    let method = prop::option::of(prop::sample::select(vec!["GET", "POST", "CONNECT", "get"]));
    let strat = (org_policy(), client_host(), path, method, headers(), user());
    for _ in 0..3000 {
        let (doc, host, path, method, hdrs, u) = strat.new_tree(&mut runner).unwrap().current();
        let p = Policy::parse(&doc.to_string()).unwrap();
        let o = p.org(ORG);
        let user = u.and_then(|n| o.unwrap().user(n));
        let h = H(hdrs.clone());
        let req = match method {
            Some(m) => Req::new(path, m, &h),
            None => Req {
                path,
                method: None,
                headers: None,
            },
        };
        // as the front ends call it: the name already normalized
        let d = p.scope(o).evaluate(
            &crate::policy::normalize_host(&host),
            &CatSet::default(),
            req,
            user,
        );
        let v = json!({"policy": doc, "host": host, "path": path.unwrap_or(""), "method": method.unwrap_or(""),
            "headers": if method.is_some() { json!(hdrs) } else { json!(null) }, "user": u.unwrap_or(""),
            "action": d.action.as_str(), "rule": d.rule, "inner": d.inner});
        lines.push_str(&v.to_string());
        lines.push('\n');
    }
    // private apps (a policy Go accepts: connector, tunnel, a name on one /32,
    // direct and inspect never sharing an address)
    let app = (
        prop::sample::select(vec!["tcp", "udp"]),
        prop::sample::subsequence(vec![80u16, 443, 5432], 1..3),
        prop::sample::select(vec![vec![], vec!["alice"], vec!["bob"]]),
        prop::sample::select(vec![vec![], vec!["eng"]]),
    );
    let astrat = (
        prop::collection::vec(app, 1..4),
        any::<bool>(),
        prop::sample::select(vec![
            "10.4.0.10",
            "wiki.corp",
            "10.4.0.20",
            "10.4.0.11",
            "8.8.8.8",
            "example.org",
        ]),
        prop::sample::select(vec!["tcp", "udp"]),
        prop::sample::select(vec![80u16, 443, 5432]),
        user(),
    );
    for _ in 0..3000 {
        let (apps, direct, host, proto, port, u) = astrat.new_tree(&mut runner).unwrap().current();
        let mut list: Vec<_> = apps.iter().enumerate().map(|(i, (pr, ports, users, groups))| {
            let mut a = json!({"name": format!("app{i}"), "addrs": ["10.4.0.10/32"], "proto": pr, "ports": ports, "connector": "dc1", "mode": "inspect", "users": users, "groups": groups});
            if i == 0 {
                a["hosts"] = json!(["wiki.corp"]);
            }
            a
        }).collect();
        if direct {
            list.push(json!({"name": "files", "addrs": ["10.4.0.20/32"], "proto": "tcp", "ports": [80, 5432], "connector": "dc1", "mode": "direct", "groups": ["eng"]}));
        }
        let doc = json!({"default": "allow", "wireguard": {"endpoint_host": "10.1.0.1"}, "orgs": [{"id": ORG, "name": "Test", "default": "allow",
            "wireguard": {"ifname": "pt1", "net": "10.2.0.0/24", "port": 51830},
            "groups": [{"id": "g-eng", "name": "eng"}], "users": [{"id": "u-alice", "name": "alice", "groups": ["eng"]}, {"id": "u-bob", "name": "bob"}],
            "connectors": [{"name": "dc1", "ip": "10.2.0.2", "wg_key": "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M=", "routes": ["10.4.0.0/24"]}],
            "private_apps": list}]});
        let p = Policy::parse(&doc.to_string()).unwrap();
        let o = p.org(ORG);
        let user = u.and_then(|n| o.unwrap().user(n));
        let d = p.evaluate_app(o, host, proto, port, user);
        let v = json!({"kind": "app", "policy": doc, "host": host, "proto": proto, "port": port, "user": u.unwrap_or(""),
            "action": d.as_ref().map_or("", |d| d.action.as_str()), "rule": d.as_ref().map_or("", |d| d.rule), "ok": d.is_some()});
        lines.push_str(&v.to_string());
        lines.push('\n');
    }
    std::fs::write(&out, lines).unwrap();
}
