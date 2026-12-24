//! Verdicts on ptproxy access records (ptproxy/LOGGING.md "Views"). The
//! records hold facts per party (client, proxy, origin); whether something
//! was a failure, and whose, is decided here, by these rules, and shows in
//! the `access` table as `judged` and `view['<name>']`.

use serde_json::Value;

/// The views, in the order they are reported.
pub const NAMES: [&str; 6] = [
    "proxy_fault",
    "origin_fault",
    "enforced",
    "client_abandoned",
    "client_broken",
    "user_impact",
];

fn s<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    let mut v = v;
    for p in path {
        v = &v[p];
    }
    v.as_str().unwrap_or("")
}

/// Only records that stand for an outcome are judged: requests, flows that
/// ended or were refused, and connections (which fail on their own, e.g. a
/// client that does not trust the CA).
pub fn judged(r: &Value) -> bool {
    match s(r, &["kind"]) {
        "request" | "conn" => true,
        "flow" => matches!(s(r, &["phase"]), "close" | "refused"),
        _ => false,
    }
}

/// The views a judged record is in.
pub fn views(r: &Value) -> Vec<&'static str> {
    if !judged(r) {
        return Vec::new();
    }
    let kind = s(r, &["kind"]);
    let connect = s(r, &["origin", "connect"]);
    let oend = s(r, &["origin", "end"]);
    let cut = s(r, &["proxy", "cut"]);
    let cend = s(r, &["client", "end"]);
    let code = s(r, &["client", "code"]);
    let ended_by = s(r, &["ended_by"]);
    let decision = s(r, &["decision"]);
    let ostatus = r["origin"]["status"].as_i64().unwrap_or(0);

    let proxy = cut == "internal" || connect == "dns" || connect == "internal";
    let origin = matches!(
        connect,
        "refused" | "unreachable" | "timeout" | "tls_verify" | "tls"
    ) || oend == "reset"
        || oend == "timeout"
        || ostatus >= 500;
    let mut v = Vec::new();
    if proxy {
        v.push("proxy_fault");
    }
    if origin {
        v.push("origin_fault");
    }
    // warn: a confirmation page instead of the destination (until continued)
    if decision == "block" || decision == "warn" || decision == "auth" || cut == "cap" {
        v.push("enforced");
    }
    // a connection the client closed is how connections end: only exchanges
    // and flows are "abandoned"
    if kind != "conn" && ended_by == "client" && (cend == "cancel" || cend == "closed") {
        v.push("client_abandoned");
    }
    if (cend == "error" || cend == "reset")
        && ended_by == "client"
        && code != "CANCEL"
        && code != "H3_REQUEST_CANCELLED"
    {
        v.push("client_broken");
    }
    if proxy || origin || cend == "timeout" {
        v.push("user_impact");
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // the LOGGING.md scenarios, by number
    #[test]
    fn scenarios() {
        let cases = [
            (
                1,
                json!({"kind":"request","decision":"allow","ended_by":"none","client":{"end":"complete"},"origin":{"connect":"reused","end":"complete","status":200}}),
                vec![],
            ),
            (
                2,
                json!({"kind":"request","decision":"allow","ended_by":"none","client":{"end":"complete"},"origin":{"end":"complete","status":503}}),
                vec!["origin_fault", "user_impact"],
            ),
            (
                3,
                json!({"kind":"request","decision":"block","ended_by":"proxy","client":{"end":"complete"},"origin":{"connect":"not_attempted"}}),
                vec!["enforced"],
            ),
            (
                3,
                json!({"kind":"request","decision":"warn","ended_by":"proxy","proxy":{"warn":"shown"},"client":{"end":"complete"},"origin":{"connect":"not_attempted"}}),
                vec!["enforced"],
            ),
            (
                6,
                json!({"kind":"request","decision":"allow","ended_by":"proxy","proxy":{"cut":"cap"},"client":{"end":"reset"},"origin":{"end":"cancel"}}),
                vec!["enforced"],
            ),
            (
                7,
                json!({"kind":"request","ended_by":"client","client":{"end":"cancel","code":"H3_REQUEST_CANCELLED"},"origin":{"end":"cancel"}}),
                vec!["client_abandoned"],
            ),
            (
                10,
                json!({"kind":"request","ended_by":"client","client":{"end":"timeout"},"origin":{"end":"cancel"}}),
                vec!["user_impact"],
            ),
            (
                12,
                json!({"kind":"request","ended_by":"proxy","client":{"end":"complete"},"origin":{"connect":"dns"}}),
                vec!["proxy_fault", "user_impact"],
            ),
            (
                13,
                json!({"kind":"request","ended_by":"origin","origin":{"connect":"tls_verify"}}),
                vec!["origin_fault", "user_impact"],
            ),
            (
                17,
                json!({"kind":"conn","ended_by":"client","client":{"end":"error","code":"unknown_ca"},"origin":{"end":"not_reached"}}),
                vec!["client_broken"],
            ),
            (
                19,
                json!({"kind":"flow","phase":"close","ended_by":"none","client":{"end":"idle"},"origin":{"end":"idle"}}),
                vec![],
            ),
            (
                20,
                json!({"kind":"flow","phase":"close","ended_by":"client","client":{"end":"closed"},"origin":{"end":"complete"}}),
                vec!["client_abandoned"],
            ),
            (
                21,
                json!({"kind":"request","ended_by":"client","client":{"end":"error"},"origin":{"connect":"not_attempted"}}),
                vec!["client_broken"],
            ),
        ];
        for (n, r, want) in cases {
            assert_eq!(views(&r), want, "scenario {n}");
        }
        // not judged: a flow that opened, an upstream connection
        assert!(!judged(
            &json!({"kind":"flow","phase":"open","origin":{"status":503}})
        ));
        assert!(views(&json!({"kind":"upstream","origin":{"connect":"refused"}})).is_empty());
        // a client closing its connection is not "abandoned"
        assert!(
            views(&json!({"kind":"conn","ended_by":"client","client":{"end":"closed"}})).is_empty()
        );
    }
}
