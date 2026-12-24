//! Adds `Via: <proto> <pseudonym>` to every request ptproxy sends upstream
//! (RFC 9110 §7.6.3: an intermediary forwarding a message sends Via).
//! The protocol is what the client spoke to ptproxy, appended after any
//! Via the client sent.
//!
//! ```
//! let stack = ptproxy_mw::Stack::new().with(ptproxy_mw_via::Via::new("ptproxy"));
//! assert_eq!(stack.names(), vec!["via"]);
//! ```

use ptproxy_mw::http::{request, HeaderValue, Version};
use ptproxy_mw::{Cx, Flow, Middleware};

pub struct Via {
    pseudonym: String,
}

impl Via {
    /// `pseudonym`: how this proxy names itself (a token; not a host name,
    /// which would tell origins about the internal network).
    pub fn new(pseudonym: &str) -> Via {
        Via {
            pseudonym: pseudonym.to_string(),
        }
    }
}

impl Middleware for Via {
    fn name(&self) -> &'static str {
        "via"
    }

    fn on_request(&self, req: &mut request::Parts, _cx: &Cx<'_>) -> Flow {
        let proto = match req.version {
            Version::HTTP_10 => "1.0",
            Version::HTTP_2 => "2",
            Version::HTTP_3 => "3",
            _ => "1.1",
        };
        if let Ok(v) = HeaderValue::from_str(&format!("{proto} {}", self.pseudonym)) {
            req.headers.append("via", v);
        }
        Flow::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ptproxy_mw::http::Request;
    use ptproxy_mw::{Requested, Scheme, Stack};

    #[test]
    fn appends_after_the_clients_via() {
        let cx = Cx {
            request_id: "r",
            client_addr: "10.2.0.3",
            org: None,
            user: None,
            scheme: Scheme::Https,
            host: "h",
            port: 443,
            rule: "default",
            policy_version: 1,
        };
        let (mut p, ()) = Request::builder()
            .version(Version::HTTP_2)
            .header("via", "1.1 corp")
            .body(())
            .unwrap()
            .into_parts();
        assert!(matches!(
            Stack::new().with(Via::new("ptproxy")).request(&mut p, &cx),
            Requested::Forward
        ));
        let v: Vec<_> = p
            .headers
            .get_all("via")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(v, ["1.1 corp", "2 ptproxy"]);
    }
}
