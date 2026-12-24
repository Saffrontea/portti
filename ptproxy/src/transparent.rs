//! Transparent front end: connections arrive via pf `rdr`; the original
//! destination comes from DIOCNATLOOK. Identity = portal session or
//! registered device (by client address). Without one under `require_auth`,
//! HTTP and inspectable TLS are sent to the login portal; bypassed TLS is
//! closed (there is nothing to redirect with).
//!
//! The name used for policy (Host header / TLS SNI) is also the name we
//! connect to, resolved on the gateway; the client's chosen IP is ignored.
//! Otherwise a client could present an allowed name while connecting to a
//! blocked address.

use std::net::{SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::sync::Arc;

use tokio::net::TcpStream;

use crate::http::{self, reply, reply_with};
use crate::policy::{Action, Req, TlsMode};
use crate::{inspect, natlook, portal, sni, urlfilter, Access, Ctx};

fn v4(a: SocketAddr) -> Option<SocketAddrV4> {
    match a {
        SocketAddr::V4(v) => Some(v),
        SocketAddr::V6(_) => None,
    }
}

pub async fn serve(
    client: &mut TcpStream,
    peer: SocketAddr,
    ctx: &Arc<Ctx>,
    log: &mut Access,
) -> Result<(), String> {
    log.mode = "transparent";
    log.proto = "tcp";
    let local = client.local_addr().map_err(|e| e.to_string())?;
    let pf = ctx.pf.as_ref().ok_or("transparent mode needs /dev/pf")?;
    let (Some(p4), Some(l4)) = (v4(peer), v4(local)) else {
        return Err("transparent mode is IPv4 only".into());
    };
    let orig =
        natlook::lookup(pf, natlook::Proto::Tcp, p4, l4).map_err(|e| format!("natlook: {e}"))?;
    if orig == l4 {
        return Err("direct connection to the transparent port".into());
    }
    log.host = orig.ip().to_string();
    log.port = orig.port();

    if orig.port() == 80 {
        serve_http(client, orig, ctx, log).await
    } else {
        serve_tls(client, orig, ctx, log).await
    }
}

async fn serve_http(
    client: &mut TcpStream,
    orig: SocketAddrV4,
    ctx: &Arc<Ctx>,
    log: &mut Access,
) -> Result<(), String> {
    let req = match http::read_request(client).await? {
        Some(r) => r,
        None => {
            log.sent(reply(client, 400, "Bad Request", "ptproxy: malformed request\n").await);
            log.into_unit("request");
            log.http = "h1";
            log.client_end = "error";
            log.local(400);
            return Err("malformed request".into());
        }
    };
    log.into_unit("request");
    log.http = "h1";
    log.method = req.method.clone();
    let host = req
        .header("host")
        .and_then(|h| std::str::from_utf8(h).ok())
        .and_then(|h| http::split_host_port(h, orig.port()))
        .map(|(h, _)| h)
        .unwrap_or_else(|| orig.ip().to_string());
    log.host = host.clone();
    let Some(path) = http::origin_path(&req.target) else {
        log.sent(
            reply(
                client,
                400,
                "Bad Request",
                "ptproxy: bad HTTP request target\n",
            )
            .await,
        );
        log.client_end = "error";
        log.local(400);
        return Err("bad HTTP request target".into());
    };
    log.path = path.chars().take(256).collect();

    if let Some(a) = ctx.portal_for(&host) {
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
        log.action = "portal";
        log.rule = "portal".into();
        log.local(302);
        return Ok(());
    }

    let pol = ctx.policy();
    log.policy_version = pol.version;
    let who = ctx.identity(&pol, &log.client);
    log.set_who(&who);
    let user = who.user;
    let rules = pol.scope(who.org);
    if who.org.is_none() && pol.require_auth {
        if let Some(a) = ctx.portal_usable(&pol, &log.client) {
            let to = portal::login_url(&a, &format!("http://{host}{path}"));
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
        log.sent(
            reply(
                client,
                403,
                "Forbidden",
                "ptproxy: unregistered device (authentication required)\n",
            )
            .await,
        );
        log.action = "auth";
        log.local(403);
        log.error = Some("unregistered device".into());
        return Ok(());
    }
    let cats = ctx.categories(rules, &host, log);
    let d = pol
        .evaluate_app(who.org, &host, "tcp", orig.port(), user)
        .unwrap_or_else(|| {
            rules.evaluate(&host, &cats, Req::new(Some(&path), &req.method, &req), user)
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
        } else {
            warn = Some(urlfilter::Pending {
                rule: d.rule.to_string(),
                ttl: d.warn_ttl,
            }); // the page comes from the request handler
        }
    }
    if d.action == Action::Block {
        let body = http::block_page(
            &host,
            Some(&log.path),
            user.map(|u| u.name.as_str()),
            d.rule,
            pol.version,
        );
        log.sent(reply(client, 403, "Forbidden", &body).await);
        log.local(403);
        return Ok(());
    }
    if d.unmet(log.level()) {
        log.action = "auth";
        ctx.note_needed(&pol, &log.client, &host);
        if let Some(a) = ctx.portal_usable(&pol, &log.client) {
            let to = portal::login_url(&a, &format!("http://{host}{path}"));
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
        } else {
            log.sent(
                reply(
                    client,
                    403,
                    "Forbidden",
                    "ptproxy: this destination requires a user login\n",
                )
                .await,
            );
            log.local(403);
        }
        return Ok(());
    }
    drop(pol);
    inspect::serve_plain(
        client,
        req.into_raw(),
        host,
        orig.port(),
        ctx.clone(),
        log,
        warn,
    )
    .await
}

async fn serve_tls(
    client: &mut TcpStream,
    orig: SocketAddrV4,
    ctx: &Arc<Ctx>,
    log: &mut Access,
) -> Result<(), String> {
    log.method = "TLS".into();
    let hello = sni::peek_hello(client).await?; // stays in the socket
    let ch = sni::parse_record(&hello).unwrap_or_default();
    log.key_shares = ch.key_shares;
    log.sni = Some(ch.server_name.is_some());
    let name = ch.server_name;
    let host = name.clone().unwrap_or_else(|| orig.ip().to_string());
    log.host = host.clone();

    if let Some(a) = name.as_deref().and_then(|n| ctx.portal_for(n)) {
        return portal::serve_tls(&mut *client, a, ctx.clone(), log).await;
    }

    let pol = ctx.policy();
    log.policy_version = pol.version;
    let who = ctx.identity(&pol, &log.client);
    log.set_who(&who);
    let user = who.user;
    let rules = pol.scope(who.org);
    let cats = ctx.categories(rules, &host, log);
    // Without SNI the host is the destination IP: inspected with a leaf for
    // that IP (clients that connect by address verify it; one that left SNI
    // out and checks a name fails the handshake here, before any origin is
    // dialed), never tunnelled for want of a name. tls_inspection.bypass
    // with the IP exempts an old client that relies on the origin's default
    // certificate.
    let wants_inspect = rules.tls_mode(&host, &cats) == TlsMode::Inspect;
    if wants_inspect && !ctx.tls.ready() {
        // policy says inspect: without a CA that is an error, never a tunnel
        log.action = "block";
        log.rule = crate::CA_UNAVAILABLE.into();
        log.proto = "tls";
        log.error = Some("gateway CA unavailable: inspection required (fail-closed)".into());
        log.refuse();
        return Ok(());
    }
    let inspectable = wants_inspect;
    if who.org.is_none() && pol.require_auth {
        // Inspectable: open it, every request inside goes to the portal.
        if ctx.portal_usable(&pol, &log.client).is_some() && inspectable {
            drop(pol);
            log.action = "auth";
            log.rule = "portal".into();
            return inspect::serve(&mut *client, host, orig.port(), ctx.clone(), log).await;
        }
        // No identity, no inspection: just close.
        log.action = "auth";
        log.proto = "tls";
        log.refuse();
        log.error = Some("unregistered device".into());
        return Ok(());
    }

    // Inspect (needs SNI to mint a leaf): blocks then get a real page.
    if inspectable {
        drop(pol);
        return inspect::serve(&mut *client, host, orig.port(), ctx.clone(), log).await;
    }
    log.tls = "bypass";
    log.proto = "tls";
    let d = pol
        .evaluate_app(who.org, &host, "tcp", orig.port(), user)
        .unwrap_or_else(|| rules.evaluate(&host, &cats, Req::host_only(), user));
    log.rule = d.rule.to_string();
    log.action = d.action.as_str();
    if d.unavailable {
        log.error = Some("category database unavailable (fail-closed)".into());
    }
    if d.action == Action::Warn {
        if ctx
            .urlf
            .acked(&log.org, &urlfilter::who_key(log), d.rule, &host)
        {
            log.action = "allow";
            log.warn = Some("continued");
        } else {
            // not inspected: no page to show it on
            log.action = "block";
            log.warn = Some("unshowable");
            log.refuse();
            return Ok(());
        }
    }
    if d.action == Action::Block {
        log.refuse();
        return Ok(()); // not inspected: dropping the connection is the block
    }
    if d.unmet(log.level()) {
        // Not inspected: nothing to redirect with. Closing it, and the agent
        // (ptclient) learns from the portal that a login is needed.
        log.action = "auth";
        log.refuse();
        ctx.note_needed(&pol, &log.client, &host);
        return Ok(());
    }
    drop(pol);

    log.kind = "flow";
    log.flow_open();
    let target = name.unwrap_or_else(|| orig.ip().to_string());
    let mut upstream = match ctx
        .connect(Some(client.as_raw_fd()), log, &target, orig.port())
        .await
    {
        Ok(s) => s,
        Err((status, msg)) => {
            log.connect = crate::broker::connect_failure(status, &msg);
            return Err(msg);
        }
    };
    http::tunnel(client, &mut upstream, &[], log).await // ClientHello is still in the socket
}
