//! URL categories at run time: the category tries this gateway holds, and
//! `warn` rules (a page the user may continue past).
//!
//! Warn: the page carries a form to `CONTINUE_PATH` on the same origin
//! (works for explicit, transparent and inspected traffic alike, no portal
//! needed). Its fields are the rule, a lifetime, an expiry and a MAC (key:
//! random per worker) over those and what the proxy knows itself — org,
//! who (user id, else the client address), host. A continue that comes from
//! someone else, for another host, or late, does not verify. A verified one
//! records an ack (org, who, rule, host) until the lifetime ends; acks live
//! in this worker's memory only (a restart forgets them).

use crate::access::Access;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Response, StatusCode};
use ptcatdb::store::Db;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const CONTINUE_PATH: &str = "/.well-known/ptproxy/continue";
/// A warn page's continue button works this long.
const FORM_LIFETIME: u64 = 600;
const MAX_ACKS: usize = 10_000;

#[derive(Hash, PartialEq, Eq, Clone)]
struct AckKey {
    org: String,
    who: String,
    rule: String,
    host: String,
}

pub struct UrlFilter {
    db: RwLock<Option<Arc<Db>>>,
    key: [u8; 32],
    acks: Mutex<HashMap<AckKey, Instant>>,
}

/// A warn the front end decided on, for the plain HTTP request it hands on.
#[derive(Clone)]
pub struct Pending {
    pub rule: String,
    pub ttl: u64,
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hmac(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    k[..32].copy_from_slice(key);
    let (mut i, mut o) = (Sha256::new(), Sha256::new());
    i.update(k.map(|b| b ^ 0x36));
    i.update(msg);
    o.update(k.map(|b| b ^ 0x5c));
    o.update(i.finalize());
    o.finalize().into()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Constant-time equality of two strings of the same length.
fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// Who an ack belongs to: the user (by id), else the client address (a
/// device's tunnel address is bound to its key).
pub fn who_key(log: &Access) -> String {
    if log.user_id.is_empty() {
        format!("ip:{}", log.client)
    } else {
        format!("u:{}", log.user_id)
    }
}

impl UrlFilter {
    pub fn new() -> UrlFilter {
        let mut key = [0u8; 32];
        openssl::rand::rand_bytes(&mut key).expect("random key");
        UrlFilter {
            db: RwLock::new(None),
            key,
            acks: Mutex::new(HashMap::new()),
        }
    }

    pub fn db(&self) -> Option<Arc<Db>> {
        self.db.read().unwrap().clone()
    }

    pub fn set_db(&self, db: Option<Arc<Db>>) {
        *self.db.write().unwrap() = db;
    }

    fn mac(&self, org: &str, who: &str, host: &str, rule: &str, ttl: u64, exp: u64) -> String {
        let msg = format!("ptproxy-continue\0{org}\0{who}\0{host}\0{rule}\0{ttl}\0{exp}");
        hex(&hmac(&self.key, msg.as_bytes()))
    }

    pub fn acked(&self, org: &str, who: &str, rule: &str, host: &str) -> bool {
        let k = AckKey {
            org: org.into(),
            who: who.into(),
            rule: rule.into(),
            host: host.into(),
        };
        let mut a = self.acks.lock().unwrap();
        match a.get(&k) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                a.remove(&k);
                false
            }
            None => false,
        }
    }

    fn ack(&self, k: AckKey, ttl: u64) {
        let mut a = self.acks.lock().unwrap();
        let now = Instant::now();
        if a.len() >= MAX_ACKS {
            a.retain(|_, until| *until > now);
        }
        if a.len() >= MAX_ACKS {
            // still full: drop the one closest to its end
            if let Some(k) = a.iter().min_by_key(|(_, u)| **u).map(|(k, _)| k.clone()) {
                a.remove(&k);
            }
        }
        a.insert(k, now + Duration::from_secs(ttl));
    }

    /// The warn page for `log`'s request (403: the request did not go on).
    pub fn page(
        &self,
        log: &Access,
        host: &str,
        rule: &str,
        ttl: u64,
        categories: &[String],
        return_to: &str,
    ) -> Response<Full<Bytes>> {
        let exp = now_s() + FORM_LIFETIME;
        let mac = self.mac(&log.org, &who_key(log), host, rule, ttl, exp);
        let esc = crate::portal::esc;
        let cats = if categories.is_empty() {
            String::new()
        } else {
            format!("<p>Category: <b>{}</b></p>", esc(&categories.join(", ")))
        };
        let body = format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Caution: {h}</title>\
             <style>body{{font:16px system-ui,sans-serif;max-width:40em;margin:3em auto;padding:0 1em}}button{{font-size:1em;padding:.5em 1.2em}}code{{background:#eee;padding:0 .2em}}</style></head>\
             <body><h1>Caution</h1><p>The policy asks you to confirm before visiting <code>{h}</code>.</p>{cats}<p>Rule: <code>{r}</code>. If you continue, this site is allowed for {mins} minutes and the visit is recorded.</p>\
             <form method=\"post\" action=\"{CONTINUE_PATH}\"><input type=\"hidden\" name=\"rule\" value=\"{r}\"><input type=\"hidden\" name=\"ttl\" value=\"{ttl}\">\
             <input type=\"hidden\" name=\"exp\" value=\"{exp}\"><input type=\"hidden\" name=\"mac\" value=\"{mac}\"><input type=\"hidden\" name=\"return\" value=\"{ret}\">\
             <button type=\"submit\">Continue</button></form></body></html>",
            h = esc(host),
            r = esc(rule),
            mins = ttl / 60,
            ret = esc(return_to),
        );
        let mut r = Response::new(Full::new(Bytes::from(body)));
        *r.status_mut() = StatusCode::FORBIDDEN;
        let h = r.headers_mut();
        h.insert("content-type", "text/html; charset=utf-8".parse().unwrap());
        h.insert("cache-control", "no-store".parse().unwrap());
        r
    }

    /// A continue form (urlencoded body). Ok(rule, where to go) when it
    /// verifies for this org / who / host; the ack is then recorded.
    pub fn accept(
        &self,
        log: &Access,
        host: &str,
        form: &str,
    ) -> Result<(String, String), &'static str> {
        let f = |k: &str| crate::portal::form_value(form, k);
        let (Some(rule), Some(ttl), Some(exp), Some(mac)) =
            (f("rule"), f("ttl"), f("exp"), f("mac"))
        else {
            return Err("incomplete form");
        };
        let (Ok(ttl), Ok(exp)) = (ttl.parse::<u64>(), exp.parse::<u64>()) else {
            return Err("bad form");
        };
        let who = who_key(log);
        if !ct_eq(&mac, &self.mac(&log.org, &who, host, &rule, ttl, exp)) {
            return Err("does not verify (another user, host or gateway)");
        }
        if exp < now_s() {
            return Err("expired: reload the page");
        }
        let ret = f("return")
            .filter(|r| r.starts_with('/') && !r.starts_with("//") && !r.contains(['\r', '\n']))
            .unwrap_or_else(|| "/".into());
        self.ack(
            AckKey {
                org: log.org.clone(),
                who,
                rule: rule.clone(),
                host: host.into(),
            },
            ttl,
        );
        Ok((rule, ret))
    }
}

/// Category ids as people read them (taxonomy names; custom ids as they are).
pub fn display(ids: &[String]) -> Vec<String> {
    let t = ptcatdb::taxonomy();
    ids.iter()
        .map(|id| {
            t.index(id)
                .map(|i| t.categories[i].name.clone())
                .unwrap_or_else(|| id.clone())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(user_id: &str, client: &str) -> Access {
        let mut a = Access::begin("test", client.into());
        a.org = "oaaa".into();
        a.user_id = user_id.into();
        a
    }

    fn form_of(resp: &Response<Full<Bytes>>) -> String {
        use http_body_util::BodyExt;
        let b = futures_lite_block(resp.body().clone().collect())
            .unwrap()
            .to_bytes();
        let s = String::from_utf8(b.to_vec()).unwrap();
        let field = |n: &str| {
            let k = format!("name=\"{n}\" value=\"");
            let i = s.find(&k).unwrap() + k.len();
            s[i..i + s[i..].find('"').unwrap()].to_string()
        };
        format!(
            "rule={}&ttl={}&exp={}&mac={}&return=%2Fx",
            field("rule"),
            field("ttl"),
            field("exp"),
            field("mac")
        )
    }

    fn futures_lite_block<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn continue_verifies_only_for_the_same_who_and_host() {
        let u = UrlFilter::new();
        let alice = log("u-a", "10.1.0.10");
        let page = u.page(
            &alice,
            "games.example",
            "warn-games",
            3600,
            &["Games".into()],
            "/x",
        );
        assert_eq!(page.status(), 403);
        let form = form_of(&page);
        assert!(
            u.accept(&log("u-b", "10.1.0.10"), "games.example", &form)
                .is_err(),
            "another user"
        );
        assert!(
            u.accept(&alice, "other.example", &form).is_err(),
            "another host"
        );
        assert!(
            u.accept(
                &alice,
                "games.example",
                &form.replace("ttl=3600", "ttl=999999")
            )
            .is_err(),
            "tampered ttl"
        );
        assert!(!u.acked("oaaa", "u:u-a", "warn-games", "games.example"));
        let (rule, ret) = u.accept(&alice, "games.example", &form).unwrap();
        assert_eq!((rule.as_str(), ret.as_str()), ("warn-games", "/x"));
        assert!(u.acked("oaaa", "u:u-a", "warn-games", "games.example"));
        assert!(!u.acked("oaaa", "u:u-b", "warn-games", "games.example"));
        // another gateway (key) does not accept it
        assert!(UrlFilter::new()
            .accept(&alice, "games.example", &form)
            .is_err());
    }

    #[test]
    fn ack_store_is_bounded() {
        let u = UrlFilter::new();
        for i in 0..MAX_ACKS + 5 {
            u.ack(
                AckKey {
                    org: "o".into(),
                    who: format!("ip:{i}"),
                    rule: "r".into(),
                    host: "h".into(),
                },
                60,
            );
        }
        assert!(u.acks.lock().unwrap().len() <= MAX_ACKS);
    }
}
