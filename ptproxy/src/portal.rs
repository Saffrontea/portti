//! Login portal, served by ptproxy itself at `auth.portal_host`.
//!
//! Any connection for that name (Host / SNI / CONNECT, explicit or
//! transparent) is answered here instead of being proxied; its TLS leaf is
//! minted from the gateway CA like any inspected host.
//!
//!   GET  /           login form; or, with a valid refresh cookie, a silent
//!                    refresh and a bounce back to `?return=`
//!   POST /login      user + password -> ptauth -> session for this client IP
//!   POST /refresh    (portal.js, while the tab is open) rotate the cookie
//!   POST /logout     end the session here and at ptauth
//!   POST /v1/enroll  device enrollment, relayed to ptorg (works without a
//!                    channel: it is how a device gets one)
//!
//! Client agent API (ptclient; JSON):
//!   POST   /v1/idp/token  ptauth's IdP: {grant_type: password|refresh_token, ...}
//!                         -> identity token + IdP refresh token (no channel)
//!   POST   /v1/session    Authorization: Bearer <identity token> -> token
//!                         exchange; a person's session on this channel
//!   GET    /v1/session    {channel, user, level, expires_in, needed}
//!   DELETE /v1/session    end the session on this channel
//!
//! Unauthenticated web traffic is sent here with `?return=<original URL>`.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::borrow::BorrowMut;
use tokio::net::TcpStream;

use crate::auth::{now_unix, Auth, AuthError, Granted};
use crate::{Access, Ctx};

const COOKIE_NAME: &str = "__Host-portti_session";
const MAX_FORM: usize = 8 * 1024;
const MAX_RETURN: usize = 2048;

// ---------- entry points ----------

/// TLS connection for the portal name: terminate and serve.
pub async fn serve_tls<T>(
    client: T,
    auth: Arc<Auth>,
    ctx: Arc<Ctx>,
    log: &mut Access,
) -> Result<(), String>
where
    T: BorrowMut<TcpStream> + Unpin + Send,
{
    log.tls = "portal";
    log.action = "portal";
    log.rule = "portal".into();
    if !ctx.tls.ready() {
        return Err("portal needs the gateway CA (not loaded)".into());
    }
    let tls = ctx.tls.accept(&auth.cfg.portal_host, client).await?;
    log.tls_version = tls.version();
    log.tls_group = tls.group();
    let h2 = tls.ssl().selected_alpn_protocol() == Some(b"h2");
    log.http = if h2 { "h2" } else { "h1" };
    let ip = log.client.clone();
    // the org (and person) the client is, like any connection: portal
    // records are the org's too
    log.set_who(&ctx.identity(&ctx.policy(), &ip));
    let base = log.clone();
    let served = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let n = served.clone();
    let svc = service_fn(move |req: Request<Incoming>| {
        let (auth, ctx, ip) = (auth.clone(), ctx.clone(), ip.clone());
        n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // each portal page is a request record (its body is small and whole)
        let mut rl = base.request();
        rl.method = req.method().to_string();
        rl.path = req.uri().path().chars().take(256).collect();
        async move {
            let resp = handle(&auth, &ctx, &ip, req).await;
            // after the request: a login or logout on it shows
            rl.set_who(&ctx.identity(&ctx.policy(), &ip));
            rl.bytes_down = hyper::body::Body::size_hint(resp.body())
                .exact()
                .unwrap_or(0);
            rl.local(resp.status().as_u16());
            rl.emit();
            Ok::<_, Infallible>(resp)
        }
    });
    let io = TokioIo::new(tls);
    let r = if h2 {
        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .serve_connection(io, svc)
            .await
    } else {
        hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(30))
            .serve_connection(io, svc)
            .await
    };
    log.requests = Some(served.load(std::sync::atomic::Ordering::Relaxed));
    match r {
        Ok(()) => log.client_end = "closed",
        Err(e) => {
            log.client_end = match () {
                _ if e.is_timeout() && log.requests.unwrap_or(0) > 0 => "idle", // keep-alive ran out
                _ if e.is_timeout() => "timeout",
                _ => "closed",
            };
            log.error = Some(format!("portal: {e}"));
        }
    }
    Ok(())
}

/// Where to send an unauthenticated request for `original` (absolute URL).
pub fn login_url(auth: &Auth, original: &str) -> String {
    format!(
        "https://{}/?return={}",
        auth.cfg.portal_host,
        pct_encode(original)
    )
}

/// Plain-HTTP answer for the portal name: always move to https.
pub fn https_redirect(auth: &Auth) -> String {
    format!("https://{}/", auth.cfg.portal_host)
}

/// Response to an unauthenticated request inside an inspected connection.
/// GET/HEAD get a redirect; anything else gets 511 (RFC 6585) with a link,
/// since a redirect would silently turn e.g. a POST into a GET.
pub fn unauthenticated(auth: &Auth, method: &Method, original: &str) -> Response<Full<Bytes>> {
    let url = login_url(auth, original);
    let (status, body) = if method == Method::GET || method == Method::HEAD {
        (StatusCode::FOUND, format!("Login required: {url}\n"))
    } else {
        (
            StatusCode::NETWORK_AUTHENTICATION_REQUIRED,
            format!("Network authentication required. Log in at {url}\n"),
        )
    };
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&url) {
        h.insert(LOCATION, v);
    }
    r
}

// ---------- handlers ----------

async fn handle(auth: &Auth, ctx: &Ctx, ip: &str, req: Request<Incoming>) -> Response<Full<Bytes>> {
    // Sessions are bound to the channel this client arrives over, never to
    // a bare address unless the policy allows that.
    // The origin also names the org (device, connector, site): there a
    // bare user name is enough to log in.
    let (channel, owner, origin_org) = {
        let pol = ctx.policy();
        let og = pol.origin_of(ip);
        (
            og.channel(ip),
            og.device.map(|d| d.user.clone()),
            og.org.map(|o| o.id.clone()),
        )
    };
    let origin_org = origin_org.as_deref();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let cookie = session_cookie(&req);
    let method = req.method().clone();

    // Cross-site POSTs are refused: the cookie is SameSite=Lax, and Origin
    // (when sent) must be this portal.
    if method == Method::POST && !same_origin(auth, &req) {
        return page(
            StatusCode::FORBIDDEN,
            "Forbidden",
            "<p>Cross-site request refused.</p>",
            None,
        );
    }

    if path == "/v1/enroll" {
        return enroll(auth, ip, req).await;
    }
    if path == "/v1/idp/token" {
        return idp_token(auth, ctx, ip, channel.as_deref(), origin_org, req).await;
    }
    if path == "/v1/device/config" {
        // devices by their channel; connectors by theirs (configuration only)
        let ch = channel
            .clone()
            .or_else(|| ctx.policy().connector_channel(ip));
        return device_config(auth, ip, ch.as_deref(), req).await;
    }
    if path == "/v1/session" {
        return api_session(
            auth,
            ctx,
            ip,
            channel.as_deref(),
            origin_org,
            owner.as_deref(),
            req,
        )
        .await;
    }

    let Some(channel) = channel else {
        if path == "/portal.js" {
            return empty(StatusCode::NOT_FOUND, None);
        }
        return page(
            StatusCode::FORBIDDEN,
            "Login not available here",
            "<p>This network path cannot carry a login: your address is not authenticated by the network.</p>\n<p class=\"muted\">Connect through your device's WireGuard tunnel, or use proxy credentials.</p>",
            None,
        );
    };

    match (method, path.as_str()) {
        (Method::GET | Method::HEAD, "/") => {
            let ret = form_value(&query, "return").and_then(|r| valid_return(auth, &r));
            if let Some(sub) = auth.session_user(&channel) {
                if let Some(r) = ret {
                    return redirect(&r, None);
                }
                let name = ctx
                    .policy()
                    .user_by_id(&sub)
                    .map_or(sub.clone(), |(_, u)| u.name.clone());
                return status_page(auth, &channel, &name);
            }
            if let Some(rt) = cookie {
                match auth.refresh(&rt, &channel).await {
                    Ok(g) => return redirect(ret.as_deref().unwrap_or("/"), Some(set_cookie(&g))),
                    Err(_) => {
                        return login_page(
                            auth,
                            ret.as_deref(),
                            None,
                            StatusCode::OK,
                            Some(clear_cookie()),
                        )
                    }
                }
            }
            login_page(auth, ret.as_deref(), None, StatusCode::OK, None)
        }
        (Method::GET, "/portal.js") => {
            let mut r = Response::new(Full::new(Bytes::from_static(PORTAL_JS.as_bytes())));
            r.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/javascript; charset=utf-8"),
            );
            r.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        (Method::POST, "/login") => {
            let form = match read_form(req).await {
                Ok(f) => f,
                Err(r) => return r,
            };
            let user = form_value(&form, "user").unwrap_or_default();
            let password = form_value(&form, "password").unwrap_or_default();
            let ret = form_value(&form, "return").and_then(|r| valid_return(auth, &r));
            let found = resolve_login(
                ctx,
                &user,
                origin_org,
                form_value(&form, "org_id").as_deref(),
            );
            if let (Some(o), Some((_, u))) = (owner.as_deref(), &found) {
                if o != u.1 {
                    return login_page(
                        auth,
                        ret.as_deref(),
                        Some("This device is registered to another user."),
                        StatusCode::FORBIDDEN,
                        None,
                    );
                }
            }
            // ptauth keys credentials by id; a name of nobody (or another
            // org's id typed as a name) goes as UNKNOWN_LOGIN: same cost, fails.
            let id = found.map_or(crate::policy::UNKNOWN_LOGIN.to_string(), |(id, _)| id);
            match auth.login_password(&id, &user, &password, &channel).await {
                Ok(g) => redirect(ret.as_deref().unwrap_or("/"), Some(set_cookie(&g))),
                Err(AuthError::Denied) => login_page(
                    auth,
                    ret.as_deref(),
                    Some("User name or password is incorrect."),
                    StatusCode::UNAUTHORIZED,
                    None,
                ),
                Err(AuthError::Throttled) => login_page(
                    auth,
                    ret.as_deref(),
                    Some("Too many failed attempts. Try again in a few minutes."),
                    StatusCode::TOO_MANY_REQUESTS,
                    None,
                ),
                Err(AuthError::Unavailable(e)) => {
                    crate::event(
                        "portal_auth_unavailable",
                        serde_json::json!({"client": ip, "channel": channel, "error": e}),
                    );
                    login_page(
                        auth,
                        ret.as_deref(),
                        Some("The login service is unavailable. Try again later."),
                        StatusCode::SERVICE_UNAVAILABLE,
                        None,
                    )
                }
            }
        }
        (Method::POST, "/refresh") => {
            let Some(rt) = cookie else {
                return empty(StatusCode::UNAUTHORIZED, None);
            };
            match auth.refresh(&rt, &channel).await {
                Ok(g) => empty(StatusCode::NO_CONTENT, Some(set_cookie(&g))),
                Err(AuthError::Unavailable(_)) => empty(StatusCode::SERVICE_UNAVAILABLE, None),
                Err(_) => empty(StatusCode::UNAUTHORIZED, Some(clear_cookie())),
            }
        }
        (Method::POST, "/logout") => {
            auth.logout(cookie.as_deref().unwrap_or(""), &channel).await;
            redirect("/", Some(clear_cookie()))
        }
        _ => page(
            StatusCode::NOT_FOUND,
            "Not found",
            "<p><a href=\"/\">Back to login</a></p>",
            None,
        ),
    }
}

fn json_resp(status: StatusCode, v: serde_json::Value) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(v.to_string())));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn read_json(req: Request<Incoming>) -> Result<serde_json::Value, Response<Full<Bytes>>> {
    let body = Limited::new(req.into_body(), 8192)
        .collect()
        .await
        .map_err(|_| {
            json_resp(
                StatusCode::PAYLOAD_TOO_LARGE,
                serde_json::json!({"error": "body too large"}),
            )
        })?;
    serde_json::from_slice(&body.to_bytes()).map_err(|_| {
        json_resp(
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": "expected JSON"}),
        )
    })
}

/// The user a typed login name means, as (id, (org id, name)): the org is
/// the origin's, or the one the client is fixed to (`org_id`, from its
/// install), or the login domain typed after "@". Conflicting orgs: nobody.
fn resolve_login(
    ctx: &Ctx,
    login: &str,
    origin_org: Option<&str>,
    org_id: Option<&str>,
) -> Option<(String, (String, String))> {
    let pol = ctx.policy();
    let org_id = org_id.filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (origin_org, org_id) {
        if a != b {
            return None;
        }
    }
    let known = match origin_org.or(org_id) {
        Some(id) => Some(pol.org(id)?),
        None => None,
    };
    pol.resolve_login(login, known)
        .map(|(o, u)| (u.id.clone(), (o.id.clone(), u.name.clone())))
}

/// ptauth's IdP for client agents. Needs no channel (an identity token says
/// who, not where). User names are mapped to ids here, like the portal does
/// (`org_id`: the org the client is fixed to; see `resolve_login`).
async fn idp_token(
    auth: &Auth,
    ctx: &Ctx,
    ip: &str,
    channel: Option<&str>,
    origin_org: Option<&str>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    if req.method() != Method::POST {
        return empty(StatusCode::METHOD_NOT_ALLOWED, None);
    }
    let mut body = match read_json(req).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let org_id = body
        .as_object_mut()
        .and_then(|m| m.remove("org_id"))
        .and_then(|v| v.as_str().map(str::to_string));
    if let Some(name) = body
        .get("user")
        .and_then(|u| u.as_str())
        .map(str::to_string)
    {
        let id = resolve_login(ctx, &name, origin_org, org_id.as_deref())
            .map_or(crate::policy::UNKNOWN_LOGIN.to_string(), |(id, _)| id);
        body["user"] = serde_json::json!(id);
        body["login"] = serde_json::json!(name);
    }
    let source = channel
        .map(str::to_string)
        .unwrap_or_else(|| format!("ip:{ip}"));
    match auth.relay_idp(body, &source).await {
        Ok(r) => {
            let mut resp = Response::new(Full::new(Bytes::from(r.body)));
            *resp.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_GATEWAY);
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => {
            crate::event(
                "portal_idp_failed",
                serde_json::json!({"client": ip, "error": e}),
            );
            json_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"error": "auth service unavailable"}),
            )
        }
    }
}

/// A person's session on this channel, from an identity token (token exchange).
async fn api_session(
    auth: &Auth,
    ctx: &Ctx,
    ip: &str,
    channel: Option<&str>,
    origin_org: Option<&str>,
    owner: Option<&str>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let Some(channel) = channel else {
        if method == Method::GET {
            return json_resp(
                StatusCode::OK,
                serde_json::json!({"channel": null, "org": origin_org, "user": null, "level": null}),
            );
        }
        return json_resp(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "this network path cannot carry a session (connect through WireGuard)"}),
        );
    };
    let kind = channel.split(':').next().unwrap_or("");
    match method {
        Method::GET => {
            let pol = ctx.policy();
            let who = ctx.identity(&pol, ip);
            let needed = auth
                .needed(channel)
                .map(|(at, host)| serde_json::json!({"host": host, "at": at}));
            json_resp(
                StatusCode::OK,
                serde_json::json!({
                    "channel": kind,
                    "org": who.org.map(|o| o.id.as_str()),
                    "org_name": who.org.map(|o| o.name.as_str()),
                    "user": who.user.map(|u| u.name.as_str()),
                    "level": who.level.map(|l| l.as_str()),
                    "expires_in": auth.session_expiry(channel).map(|e| e.saturating_sub(now_unix())),
                    "needed": needed,
                }),
            )
        }
        Method::POST => {
            let bearer = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::trim)
                .map(str::to_string);
            let Some(token) = bearer else {
                return json_resp(
                    StatusCode::UNAUTHORIZED,
                    serde_json::json!({"error": "Authorization: Bearer <identity token> required"}),
                );
            };
            let typ = req
                .headers()
                .get("x-subject-token-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(crate::auth::TOKEN_TYPE_NATIVE_ID)
                .to_string();
            let c = match auth.exchange(&token, &typ, channel).await {
                Ok(c) => c,
                Err(AuthError::Unavailable(e)) => {
                    crate::event(
                        "portal_exchange_failed",
                        serde_json::json!({"client": ip, "error": e}),
                    );
                    return json_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        serde_json::json!({"error": "auth service unavailable"}),
                    );
                }
                Err(AuthError::Throttled) => {
                    return json_resp(
                        StatusCode::TOO_MANY_REQUESTS,
                        serde_json::json!({"error": "too many failed attempts"}),
                    )
                }
                Err(AuthError::Denied) => {
                    return json_resp(
                        StatusCode::UNAUTHORIZED,
                        serde_json::json!({"error": "identity token rejected"}),
                    )
                }
            };
            let name = {
                let pol = ctx.policy();
                match pol.user_by_id(&c.sub) {
                    None => {
                        return json_resp(
                            StatusCode::FORBIDDEN,
                            serde_json::json!({"error": "unknown user"}),
                        )
                    }
                    Some((o, _)) if origin_org.is_some_and(|x| x != o.id) => {
                        return json_resp(
                            StatusCode::FORBIDDEN,
                            serde_json::json!({"error": "this network path belongs to another org"}),
                        )
                    }
                    Some((_, u)) if owner.is_some_and(|o| o != u.name) => {
                        return json_resp(
                            StatusCode::FORBIDDEN,
                            serde_json::json!({"error": "this device is registered to another user"}),
                        )
                    }
                    Some((_, u)) => u.name.clone(),
                }
            };
            auth.install_session(channel, &c.sub, c.exp, "exchange");
            json_resp(
                StatusCode::OK,
                serde_json::json!({"user": name, "level": "user", "channel": kind, "expires_in": c.exp.saturating_sub(now_unix())}),
            )
        }
        Method::DELETE => {
            auth.end_session(channel);
            crate::event(
                "auth_logout",
                serde_json::json!({"channel": channel, "via": "client"}),
            );
            empty(StatusCode::NO_CONTENT, None)
        }
        _ => empty(StatusCode::METHOD_NOT_ALLOWED, None),
    }
}

/// Direct (peer-to-peer) configuration for this WireGuard device / connector.
/// POST carries the requester's report of its direct peers' paths (relayed
/// verbatim: ptorg validates it); GET only pulls.
async fn device_config(
    auth: &Auth,
    ip: &str,
    channel: Option<&str>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    if method != Method::GET && method != Method::POST {
        return empty(StatusCode::METHOD_NOT_ALLOWED, None);
    }
    let Some(ch) = channel.filter(|c| c.starts_with("wg:")) else {
        return json_resp(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "only for WireGuard devices and connectors"}),
        );
    };
    let body = if method == Method::POST {
        match Limited::new(req.into_body(), 16 * 1024).collect().await {
            Ok(b) => Some(b.to_bytes()),
            Err(_) => return empty(StatusCode::PAYLOAD_TOO_LARGE, None),
        }
    } else {
        None
    };
    match auth.relay_device_config(ch, body.as_deref()).await {
        Ok(r) => {
            let mut resp = Response::new(Full::new(Bytes::from(r.body)));
            *resp.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_GATEWAY);
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => {
            crate::event(
                "portal_device_config_failed",
                serde_json::json!({"client": ip, "error": e}),
            );
            json_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"error": "control plane unavailable"}),
            )
        }
    }
}

/// Relay `{code, public_key}` to ptorg. The private key never passes here.
async fn enroll(auth: &Auth, ip: &str, req: Request<Incoming>) -> Response<Full<Bytes>> {
    if req.method() != Method::POST {
        return empty(StatusCode::METHOD_NOT_ALLOWED, None);
    }
    let accept = req
        .headers()
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let body = match Limited::new(req.into_body(), 4096).collect().await {
        Ok(b) => b.to_bytes(),
        Err(_) => return empty(StatusCode::PAYLOAD_TOO_LARGE, None),
    };
    match auth.relay_enroll(&body, &accept).await {
        Ok(r) => {
            crate::event(
                "portal_enroll",
                serde_json::json!({"client": ip, "status": r.status}),
            );
            let mut resp = Response::new(Full::new(Bytes::from(r.body)));
            *resp.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let h = resp.headers_mut();
            h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Ok(v) = HeaderValue::from_str(&r.content_type) {
                h.insert(CONTENT_TYPE, v);
            }
            resp
        }
        Err(e) => {
            crate::event(
                "portal_enroll_failed",
                serde_json::json!({"client": ip, "error": e}),
            );
            empty(StatusCode::SERVICE_UNAVAILABLE, None)
        }
    }
}

async fn read_form(req: Request<Incoming>) -> Result<String, Response<Full<Bytes>>> {
    let ct = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct.starts_with("application/x-www-form-urlencoded") {
        return Err(page(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Bad request",
            "<p>Expected a form.</p>",
            None,
        ));
    }
    let body = Limited::new(req.into_body(), MAX_FORM)
        .collect()
        .await
        .map_err(|_| {
            page(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Bad request",
                "<p>Form too large.</p>",
                None,
            )
        })?;
    String::from_utf8(body.to_bytes().to_vec()).map_err(|_| {
        page(
            StatusCode::BAD_REQUEST,
            "Bad request",
            "<p>Bad form encoding.</p>",
            None,
        )
    })
}

fn same_origin(auth: &Auth, req: &Request<Incoming>) -> bool {
    match req.headers().get("origin").and_then(|v| v.to_str().ok()) {
        None => true, // old clients; the Lax cookie still protects session actions
        Some(o) => o == format!("https://{}", auth.cfg.portal_host),
    }
}

fn session_cookie(req: &Request<Incoming>) -> Option<String> {
    for v in req.headers().get_all(COOKIE) {
        for kv in v.to_str().ok()?.split(';') {
            if let Some((k, val)) = kv.trim().split_once('=') {
                if k == COOKIE_NAME && !val.is_empty() && val.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn set_cookie(g: &Granted) -> String {
    // Lax, not Strict: the silent refresh happens on a cross-site redirect
    // (some site -> portal), which is a top-level GET navigation.
    format!(
        "{COOKIE_NAME}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        g.refresh_token, g.refresh_max_age
    )
}

fn clear_cookie() -> String {
    format!("{COOKIE_NAME}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0")
}

/// Only absolute http(s) URLs elsewhere, without control characters.
fn valid_return(auth: &Auth, r: &str) -> Option<String> {
    if r.len() > MAX_RETURN || r.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return None;
    }
    let rest = r
        .strip_prefix("https://")
        .or_else(|| r.strip_prefix("http://"))?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return None;
    }
    let host = crate::http::split_host_port(authority, 443).map(|(h, _)| h)?;
    (host != auth.cfg.portal_host).then(|| r.to_string())
}

// ---------- responses ----------

fn base(
    status: StatusCode,
    ct: &'static str,
    body: String,
    cookie: Option<String>,
) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(ct));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'"),
    );
    if let Some(c) = cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        h.insert(SET_COOKIE, c);
    }
    r
}

fn empty(status: StatusCode, cookie: Option<String>) -> Response<Full<Bytes>> {
    base(status, "text/plain; charset=utf-8", String::new(), cookie)
}

fn redirect(to: &str, cookie: Option<String>) -> Response<Full<Bytes>> {
    let mut r = base(
        StatusCode::SEE_OTHER,
        "text/plain; charset=utf-8",
        format!("See {to}\n"),
        cookie,
    );
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(LOCATION, v);
    }
    r
}

fn page(
    status: StatusCode,
    title: &str,
    inner: &str,
    cookie: Option<String>,
) -> Response<Full<Bytes>> {
    let body = format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{t} · portti</title>
<style>
 body{{font:16px/1.5 system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f5f7;color:#1d2330}}
 main{{background:#fff;padding:2rem 2.25rem;border-radius:12px;box-shadow:0 1px 3px #0002;width:min(22rem,90vw)}}
 h1{{font-size:1.25rem;margin:0 0 1rem}} label{{display:block;font-size:.875rem;margin:.75rem 0 .25rem}}
 input{{width:100%;box-sizing:border-box;padding:.55rem .65rem;border:1px solid #c5cad3;border-radius:6px;font:inherit}}
 button{{margin-top:1.25rem;width:100%;padding:.6rem;border:0;border-radius:6px;background:#2453c7;color:#fff;font:inherit;cursor:pointer}}
 .err{{background:#fdecec;color:#9b1c1c;padding:.5rem .75rem;border-radius:6px;font-size:.9rem}}
 .muted{{color:#5b6475;font-size:.875rem}} code{{font-size:.875rem}}
 @media (prefers-color-scheme:dark){{body{{background:#14171c;color:#e4e7ec}}main{{background:#1d2129;box-shadow:none}}input{{background:#14171c;color:inherit;border-color:#3a414e}}.muted{{color:#98a1b2}}.err{{background:#3b1d1d;color:#f5b5b5}}}}
</style></head><body><main><h1>{t}</h1>{inner}</main></body></html>
"#,
        t = esc(title)
    );
    base(status, "text/html; charset=utf-8", body, cookie)
}

fn login_page(
    auth: &Auth,
    ret: Option<&str>,
    error: Option<&str>,
    status: StatusCode,
    cookie: Option<String>,
) -> Response<Full<Bytes>> {
    let err = error
        .map(|e| format!("<p class=\"err\" role=\"alert\">{}</p>", esc(e)))
        .unwrap_or_default();
    let dest = ret
        .map(|r| {
            format!(
                "<p class=\"muted\">You will continue to <code>{}</code>.</p>",
                esc(&shorten(r))
            )
        })
        .unwrap_or_default();
    let inner = format!(
        r#"{err}<form method="post" action="/login">
<input type="hidden" name="return" value="{ret}">
<label for="user">User name</label><input id="user" name="user" autocomplete="username" autocapitalize="none" required autofocus>
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Log in</button></form>{dest}
<p class="muted">Network access on this network requires login ({host}).</p>"#,
        ret = esc(ret.unwrap_or("")),
        host = esc(&auth.cfg.portal_host),
    );
    page(status, "Log in to portti", &inner, cookie)
}

fn status_page(auth: &Auth, channel: &str, user: &str) -> Response<Full<Bytes>> {
    let left = auth
        .session_expiry(channel)
        .map(|e| e.saturating_sub(now_unix()))
        .unwrap_or(0);
    let via = match channel.split_once(':') {
        Some(("wg", k)) => format!(
            "WireGuard device <code>{}…</code>",
            esc(&k[..k.len().min(8)])
        ),
        Some((_, a)) => format!(
            "address <code>{}</code> (not authenticated by the network)",
            esc(a)
        ),
        None => esc(channel),
    };
    let inner = format!(
        r#"<p>Logged in as <strong>{u}</strong> via {via}.</p>
<p class="muted" id="state" data-left="{left}">Keep this tab open to stay logged in; it renews your session automatically.</p>
<form method="post" action="/logout"><button type="submit">Log out</button></form>
<script src="/portal.js"></script>"#,
        u = esc(user),
    );
    page(StatusCode::OK, "You are online", &inner, None)
}

/// Renews the session a minute before the access token runs out.
const PORTAL_JS: &str = r#"(function () {
  var el = document.getElementById("state");
  if (!el) return;
  function schedule(sec) { setTimeout(renew, Math.max(10, sec - 60) * 1000); }
  function renew() {
    fetch("/refresh", { method: "POST", credentials: "same-origin" }).then(function (r) {
      if (r.status === 204) { schedule(600); return; }
      if (r.status === 401) { location.href = "/"; return; }
      setTimeout(renew, 30000); // service unavailable: retry
    }, function () { setTimeout(renew, 30000); });
  }
  schedule(parseInt(el.dataset.left, 10) || 600);
})();
"#;

fn shorten(s: &str) -> String {
    if s.chars().count() <= 80 {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(79).collect::<String>())
    }
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

// ---------- URL encoding ----------

pub fn pct_encode(s: &str) -> String {
    let mut o = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// application/x-www-form-urlencoded decoding ('+' is a space).
fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// First value of `key` in a query string / urlencoded form.
pub fn form_value(form: &str, key: &str) -> Option<String> {
    form.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (pct_decode(k)? == key).then(|| pct_decode(v)).flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::AuthSettings;

    fn auth() -> Arc<Auth> {
        let (a, b) = crate::broker::socketpair().unwrap();
        // The client exits the process when the broker end closes: keep it open.
        std::mem::forget(b);
        let client = crate::broker::Client::start(a, 0).unwrap();
        Auth::new(
            AuthSettings {
                route: "ptauth".into(),
                token: "x".repeat(16),
                portal_host: "login.portti".into(),
                org_route: None,
                org_token: None,
            },
            client,
        )
    }

    #[test]
    fn encoding() {
        let u = "https://example.com/a b?x=1&y=é";
        assert_eq!(pct_decode(&pct_encode(u)).unwrap(), u);
        assert_eq!(
            form_value("user=alice&password=p%40ss+word&return=", "password").unwrap(),
            "p@ss word"
        );
        assert_eq!(form_value("user=alice", "password"), None);
        assert_eq!(form_value("a=%zz", "a"), None);
        assert_eq!(
            esc(r#"<a href="x">'&"#),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;"
        );
    }

    #[test]
    fn return_urls() {
        let a = auth();
        assert_eq!(
            valid_return(&a, "https://example.com/x?y").as_deref(),
            Some("https://example.com/x?y")
        );
        assert!(valid_return(&a, "http://example.com:8080/").is_some());
        for bad in [
            "javascript:alert(1)",
            "//evil.example/",
            "/local",
            "https://login.portti/?return=x", // loop
            "https://user@evil.example/",
            "https://a.example/\r\nSet-Cookie: x",
            "https:///nohost",
        ] {
            assert_eq!(valid_return(&a, bad), None, "{bad}");
        }
        assert_eq!(
            login_url(&a, "http://x.example/a?b=c"),
            "https://login.portti/?return=http%3A%2F%2Fx.example%2Fa%3Fb%3Dc"
        );
    }

    #[test]
    fn unauthenticated_responses() {
        let a = auth();
        let r = unauthenticated(&a, &Method::GET, "https://x.example/");
        assert_eq!(r.status(), 302);
        assert!(r.headers()[LOCATION]
            .to_str()
            .unwrap()
            .starts_with("https://login.portti/?return="));
        assert_eq!(
            unauthenticated(&a, &Method::POST, "https://x.example/").status(),
            511
        );
    }
}
