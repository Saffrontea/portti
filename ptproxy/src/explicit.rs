//! Explicit proxy front end: absolute-form HTTP and CONNECT.
//!
//! Identity: Basic proxy credentials (checked by ptauth when the portal is
//! configured) > portal session / registered device > anonymous. Without one
//! under `require_auth`: plain HTTP is sent to the portal, an inspectable
//! CONNECT is opened and each request inside is sent there, anything else
//! gets 407 (CLI tools can still answer that with credentials).

use base64::Engine;
use std::os::fd::AsRawFd;
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::auth::AuthError;
use crate::http::{self, reply, reply_with};
use crate::policy::{self, Action, Level, Req, TlsMode};
use crate::{inspect, portal, sni, urlfilter, Access, Ctx, CA_UNAVAILABLE};

async fn bad_request(client: &mut TcpStream, log: &mut Access, why: &str) -> Result<(), String> {
    log.sent(reply(client, 400, "Bad Request", &format!("ptproxy: {why}\n")).await);
    if log.kind == "conn" {
        log.into_unit("request");
    }
    log.client_end = "error";
    log.local(400);
    Err(why.to_string())
}

async fn auth_required(client: &mut TcpStream, log: &mut Access, why: &str) -> Result<(), String> {
    let r = reply_with(
        client,
        407,
        "Proxy Authentication Required",
        "Proxy-Authenticate: Basic realm=\"portti\"\r\n",
        &format!("ptproxy: {why}\n"),
    )
    .await;
    log.sent(r);
    log.action = "auth";
    log.local(407);
    log.error = Some(why.to_string());
    Ok(())
}

/// `Basic base64(user:token)` -> (user, token)
pub fn parse_basic(v: &[u8]) -> Option<(String, String)> {
    let v = std::str::from_utf8(v).ok()?.trim();
    let (scheme, data) = v.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(data.trim())
        .ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (u, t) = s.split_once(':')?;
    Some((u.to_string(), t.to_string()))
}

pub async fn serve(client: &mut TcpStream, ctx: &Arc<Ctx>, log: &mut Access) -> Result<(), String> {
    log.mode = "explicit";
    let req = match http::read_request(client).await? {
        Some(r) => r,
        None => return bad_request(client, log, "malformed request").await,
    };
    log.method = req.method.clone();

    let is_connect = req.method.eq_ignore_ascii_case("CONNECT");
    // The exchange on this connection: a request, or a CONNECT flow (which
    // becomes the connection's own business again if it is inspected).
    log.into_unit(if is_connect { "flow" } else { "request" });
    if is_connect {
        log.proto = "tcp";
    } else {
        log.http = "h1";
    }
    let (host, port) = if is_connect {
        match http::split_host_port(&req.target, 443) {
            Some(hp) => hp,
            None => return bad_request(client, log, "bad CONNECT target").await,
        }
    } else if let Some(rest) = req.target.strip_prefix("http://") {
        let authority = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
        match http::split_host_port(authority, 80) {
            Some(hp) => hp,
            None => return bad_request(client, log, "bad host in URL").await,
        }
    } else {
        return bad_request(
            client,
            log,
            "not a proxy request (expected absolute http:// URL or CONNECT)",
        )
        .await;
    };
    let path = if is_connect {
        None
    } else {
        match http::origin_path(&req.target) {
            Some(p) => Some(p),
            None => return bad_request(client, log, "bad HTTP request target").await,
        }
    };
    log.host = host.clone();
    log.port = port;

    // The login portal is answered here, before identity and policy.
    if let Some(a) = ctx.portal_for(&host) {
        log.action = "portal";
        log.rule = "portal".into();
        if is_connect {
            if !req.leftover().is_empty() {
                return Err("data pipelined after CONNECT before 200".into());
            }
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .map_err(|e| e.to_string())?;
            log.into_conn();
            return portal::serve_tls(&mut *client, a, ctx.clone(), log).await;
        }
        let to = portal::https_redirect(&a);
        log.sent(
            reply_with(
                client,
                302,
                "Found",
                &format!("Location: {to}\r\n"),
                &format!("See {to}\n"),
            )
            .await,
        );
        log.local(302);
        return Ok(());
    }

    let pol = ctx.policy();
    log.policy_version = pol.version;

    // Wrong credentials are always rejected; missing ones only when required.
    // The name is "alice" where the origin already tells the org, else
    // "alice@<login domain>"; a user of another org than the origin's is
    // refused like a wrong password.
    let mut unauth_inspect = false;
    let origin_org = pol.origin_of(&log.client).org;
    let mut cred_token = None;
    let who: policy::Who = match req.header("proxy-authorization").map(parse_basic) {
        Some(Some((name, token))) => {
            let found = match &ctx.auth {
                // ptauth keys credentials by user id; a name of nobody (or an
                // id typed as a name) goes as UNKNOWN_LOGIN: same cost, fails.
                Some(a) => match a
                    .basic(
                        pol.resolve_login(&name, origin_org)
                            .map_or(policy::UNKNOWN_LOGIN, |(_, u)| u.id.as_str()),
                        &name,
                        &token,
                        &log.client,
                    )
                    .await
                {
                    Ok((sub, tok)) => {
                        cred_token = Some(tok);
                        pol.user_by_id(&sub)
                            .filter(|(o, _)| origin_org.is_none_or(|x| x.id == o.id))
                    }
                    Err(AuthError::Unavailable(e)) => {
                        log.sent(
                            reply(
                                client,
                                503,
                                "Service Unavailable",
                                "ptproxy: authentication service unavailable\n",
                            )
                            .await,
                        );
                        log.action = "auth";
                        log.local(503);
                        return Err(e);
                    }
                    Err(_) => None,
                },
                None => None, // credentials are checked by ptauth only
            };
            match found {
                Some((o, u)) => {
                    log.cred_user = true;
                    log.cred_token = cred_token.map(std::sync::Arc::from);
                    let w = policy::Who {
                        org: Some(o),
                        user: Some(u),
                        level: Some(Level::User),
                    }; // credentials on this connection: a person
                    log.set_who(&w);
                    w
                }
                None => {
                    log.user = name;
                    return auth_required(client, log, "invalid proxy credentials").await;
                }
            }
        }
        Some(None) => return auth_required(client, log, "unsupported Proxy-Authorization").await,
        None => match ctx.identity(&pol, &log.client) {
            w if w.org.is_some() => {
                log.set_who(&w);
                w
            }
            w if !pol.require_auth => w,
            _ => match ctx.portal_usable(&pol, &log.client) {
                Some(a) if !is_connect => {
                    let to = portal::login_url(&a, &req.target);
                    log.sent(
                        reply_with(
                            client,
                            302,
                            "Found",
                            &format!("Location: {to}\r\n"),
                            &format!("Login required: {to}\n"),
                        )
                        .await,
                    );
                    log.action = "auth";
                    log.rule = "portal".into();
                    log.local(302);
                    return Ok(());
                }
                // Inside an inspected tunnel every request is sent to the portal.
                Some(_)
                    if ctx.tls.ready()
                        && pol
                            .ruleset
                            .tls_mode(&host, &ctx.categories(&pol.ruleset, &host, log))
                            == TlsMode::Inspect =>
                {
                    unauth_inspect = true;
                    policy::Who::default()
                }
                _ => return auth_required(client, log, "proxy authentication required").await,
            },
        },
    };
    let user = who.user;
    let rules = pol.scope(who.org);
    if unauth_inspect {
        drop(pol);
        log.action = "auth";
        log.rule = "portal".into();
        return connect_inspect(client, &req, host, port, ctx, log).await;
    }

    if let Some(p) = &path {
        log.path = p.chars().take(256).collect();
    }
    let cats = ctx.categories(rules, &host, log);
    let wants_inspect = is_connect && rules.tls_mode(&host, &cats) == TlsMode::Inspect;
    if wants_inspect && !ctx.tls.ready() {
        // policy says inspect: without a CA that is an error, never a tunnel
        log.action = "block";
        log.rule = CA_UNAVAILABLE.into();
        log.error = Some("gateway CA unavailable: inspection required (fail-closed)".into());
        let body = format!("ptproxy: {host} is inspected, and inspection is unavailable now (gateway CA not loaded)\n");
        log.sent(reply(client, 503, "Service Unavailable", &body).await);
        log.local(503);
        return Ok(());
    }
    let inspectable = wants_inspect;
    // (Req borrows a non-Sync header view: keep it out of the async state)
    // A CONNECT's own method and headers are not the requests inside: it is
    // decided at connection level, like a transparent TLS flow.
    let d = pol
        .evaluate_app(who.org, &host, "tcp", port, user)
        .unwrap_or_else(|| match &path {
            Some(p) => rules.evaluate(
                &host,
                &cats,
                Req::new(Some(p.as_str()), &req.method, &req),
                user,
            ),
            None => rules.evaluate(&host, &cats, Req::host_only(), user),
        });
    log.rule = d.rule.to_string();
    log.action = d.action.as_str();
    if d.unavailable {
        log.error = Some("category database unavailable (fail-closed)".into());
    }
    let mut warn = None;
    if d.action == Action::Warn {
        if ctx
            .urlf
            .acked(&log.org, &urlfilter::who_key(log), d.rule, &host)
        {
            log.action = "allow";
            log.warn = Some("continued");
        } else if !is_connect {
            warn = Some(urlfilter::Pending {
                rule: d.rule.to_string(),
                ttl: d.warn_ttl,
            }); // the page comes from the request handler
        } else if inspectable {
            drop(pol);
            return connect_inspect(client, &req, host, port, ctx, log).await; // each request gets the page
        } else {
            log.action = "block";
            log.warn = Some("unshowable");
            let body = format!("ptproxy: {host} needs a confirmation that cannot be shown here (not inspected); rule {}\n", d.rule);
            log.sent(reply(client, 403, "Forbidden", &body).await);
            log.local(403);
            return Ok(());
        }
    }
    if d.action == Action::Block && d.inner && inspectable {
        // an exception of the rule may apply to the requests inside
        drop(pol);
        return connect_inspect(client, &req, host, port, ctx, log).await;
    }
    if d.action == Action::Block {
        let body = http::block_page(
            &host,
            path.as_deref(),
            user.map(|u| u.name.as_str()),
            d.rule,
            pol.version,
        );
        log.sent(reply(client, 403, "Forbidden", &body).await);
        log.local(403);
        return Ok(());
    }
    if d.unmet(log.level()) {
        // The rule wants a person, not just a device: log in "only when needed".
        log.action = "auth";
        ctx.note_needed(&pol, &log.client, &host);
        match ctx.portal_usable(&pol, &log.client) {
            Some(a) if !is_connect => {
                let to = portal::login_url(&a, &req.target);
                log.sent(
                    reply_with(
                        client,
                        302,
                        "Found",
                        &format!("Location: {to}\r\n"),
                        &format!("Login required: {to}\n"),
                    )
                    .await,
                );
                log.local(302);
                return Ok(());
            }
            // inside the inspected tunnel each request is gated (and redirected) again
            Some(_) if inspectable => {
                drop(pol);
                return connect_inspect(client, &req, host, port, ctx, log).await;
            }
            _ => return auth_required(client, log, "this destination requires a user login").await,
        }
    }

    if inspectable {
        drop(pol);
        return connect_inspect(client, &req, host, port, ctx, log).await;
    }
    if is_connect {
        log.tls = "bypass";
        log.flow_open();
    }
    drop(pol);
    if !is_connect {
        return inspect::serve_plain(client, req.into_raw(), host, port, ctx.clone(), log, warn)
            .await;
    }

    let mut upstream = match ctx
        .connect(Some(client.as_raw_fd()), log, &host, port)
        .await
    {
        Ok(s) => s,
        Err((status, msg)) => {
            log.sent(
                reply(
                    client,
                    status,
                    http::reason(status),
                    &format!("ptproxy: {msg}\n"),
                )
                .await,
            );
            log.connect = crate::broker::connect_failure(status, &msg);
            log.local(status);
            return Err(msg);
        }
    };
    log.connect = "ok";
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    log.status = Some(200); // the CONNECT's own answer, really sent
    http::tunnel(client, &mut upstream, req.leftover(), log).await
}

/// Answer CONNECT with 200 and inspect the TLS inside.
async fn connect_inspect(
    client: &mut TcpStream,
    req: &http::Request,
    host: String,
    port: u16,
    ctx: &Arc<Ctx>,
    log: &mut Access,
) -> Result<(), String> {
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    log.into_conn(); // the requests inside are the exchanges
    if !req.leftover().is_empty() {
        return Err("data pipelined after CONNECT before 200".into());
    }
    let hello = sni::peek_hello(client).await?;
    let ch = sni::parse_record(&hello);
    log.key_shares = ch.as_ref().and_then(|h| h.key_shares.clone());
    log.sni = ch.as_ref().map(|h| h.server_name.is_some());
    if let Some(name) = ch.and_then(|h| h.server_name) {
        if name != host {
            log.tls = "inspected";
            log.action = "block";
            log.rule = "sni-mismatch".into();
            return Err(format!("SNI {name} does not match CONNECT {host}"));
        }
    }
    inspect::serve(&mut *client, host, port, ctx.clone(), log).await
}

#[cfg(test)]
mod tests {
    use super::parse_basic;

    #[test]
    fn basic_auth() {
        // "alice:s3cr:et" -- the token may contain ':'
        assert_eq!(
            parse_basic(b"Basic YWxpY2U6czNjcjpldA=="),
            Some(("alice".into(), "s3cr:et".into()))
        );
        assert_eq!(
            parse_basic(b"basic YWxpY2U6czNjcjpldA=="),
            Some(("alice".into(), "s3cr:et".into()))
        );
        assert_eq!(parse_basic(b"Bearer abc"), None);
        assert_eq!(parse_basic(b"Basic !!!"), None);
        assert_eq!(parse_basic(b"Basic YWxpY2U="), None); // no ':'
    }
}
