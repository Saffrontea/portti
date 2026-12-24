//! ptproxy — portti data plane.
//!
//! Two front ends share one policy:
//! - explicit (`--listen`): HTTP absolute-form + CONNECT, Basic proxy auth
//! - transparent (`--transparent`): pf `rdr`ed TCP, original dst via DIOCNATLOOK
//! - transparent QUIC (`--transparent-quic`): pf `rdr`ed UDP/443, policy from
//!   the Initial packets' SNI, relayed or dropped (see quic.rs)
//! - portal only (`--portal-listen`): the login portal on a public address,
//!   for clients outside corp (app connectors enrolling); never proxies
//!
//! With `--services FILE` (see services.rs) it also serves the login portal:
//! unauthenticated web traffic is sent there, credentials go to ptauth via a
//! broker route, and the resulting session (client IP -> user) is an identity
//! like a registered device.
//!
//! Process layout (FreeBSD privilege separation):
//!
//!   root: open /dev/pf, bind listeners, open the policy and TLS directories
//!    └ fork ── broker (parent): drop to --user; resolve + connect on request,
//!    │         hand sockets back with SCM_RIGHTS (only ports 80/443, only public IPs)
//!    └──────── worker (child): drop to --user, narrow fds, cap_enter(2);
//!              all request handling (incl. TLS inspection) happens here
//!
//! Every connection yields one JSON line on stdout (`"type":"access"`);
//! operational events are JSON too (`"type":"event"`).

mod access;
mod apps;
mod auth;
mod broker;
mod dlp;
mod explicit;
mod http;
mod inspect;
mod mbuf;
mod middleware;
mod natlook;
mod policy;
mod portal;
#[cfg(test)]
mod proptests;
mod quic;
mod quic_inspect;
mod sandbox;
mod services;
mod sni;
mod tls;
mod transparent;
mod urlfilter;

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::net::{TcpListener, TcpStream};

pub use access::Access;
use policy::Policy;

const RELOAD_INTERVAL: Duration = Duration::from_secs(2);
const TLS_RELOAD_INTERVAL: Duration = Duration::from_secs(10);
const BUNDLE_NAME: &CStr = c"gateway.pem";

pub struct Ctx {
    policy: RwLock<Arc<Policy>>,
    pub pf: Option<File>,
    broker: Arc<broker::Client>,
    pub tls: tls::Tls,
    /// Login portal + ptauth sessions; None without an `auth` services entry.
    pub auth: Option<Arc<auth::Auth>>,
    /// Origins that offered HTTP/3 (Alt-Svc), and those where it failed.
    pub alt_svc: inspect::AltSvc,
    /// Run on every allowed exchange ptproxy looks into (middleware.rs).
    pub mw: ptproxy_mw::Stack,
    /// URL categories held here, warn acks (urlfilter.rs).
    pub urlf: urlfilter::UrlFilter,
}

impl Ctx {
    /// Snapshot of the current policy; the lock is held only for the clone.
    pub fn policy(&self) -> Arc<Policy> {
        self.policy.read().unwrap().clone()
    }

    /// A host's categories in `rules`, from the tries held now; written
    /// into `log`.
    pub fn categories(
        &self,
        rules: &policy::Ruleset,
        host: &str,
        log: &mut access::Access,
    ) -> policy::CatSet {
        let db = self.urlf.db();
        let c = rules.classify(db.as_deref(), host);
        log.categories = rules.category_ids(&policy::CatSet { missing: 0, ..c });
        log.catdb = db.map(|d| d.version.clone());
        c
    }

    /// A host's categories for the response or DLP phase, looked up only
    /// when that phase has rules scoped by category (`need`): with the
    /// policy of that phase, whose category bits may differ from the
    /// request's if a new policy came in between.
    pub fn phase_categories(
        &self,
        rules: &policy::Ruleset,
        host: &str,
        need: bool,
    ) -> policy::CatSet {
        if !need {
            return policy::CatSet::default();
        }
        rules.classify(self.urlf.db().as_deref(), host)
    }

    /// UDP sockets the worker can still hold (mbuf-derived budget).
    pub fn broker_udp_available(&self) -> usize {
        self.broker.udp_available()
    }

    /// Upstream connection via the broker (the worker cannot connect itself),
    /// for a connection of `org` (id, "" = none).
    pub async fn connect(
        &self,
        org: &str,
        host: &str,
        port: u16,
    ) -> Result<TcpStream, (u16, String)> {
        self.broker.connect(org, host, port).await
    }

    /// Who a connection without credentials is, from where it comes from:
    /// its origin (device, connector, site) gives the org; a portal session
    /// on its channel gives a person, else the channel's device gives the
    /// device's owner. Nothing known: no org, no user.
    ///
    /// Level: a session means a person authenticated on this channel
    /// (`User`); a device alone is `Device`. A session never carries a user
    /// of another org than the origin's, nor anyone but a device's owner.
    pub fn identity<'p>(&self, pol: &'p Policy, ip: &str) -> policy::Who<'p> {
        let og = pol.origin_of(ip);
        if let Some(ch) = og.channel(ip) {
            if let Some(sub) = self.auth.as_ref().and_then(|a| a.session_user(&ch)) {
                if let Some((o, u)) = pol.user_by_id(&sub) {
                    let same_org = og.org.is_none_or(|x| x.id == o.id);
                    let owner = og.device.is_none_or(|d| d.user == u.name);
                    if same_org && owner {
                        return policy::Who {
                            org: Some(o),
                            user: Some(u),
                            level: Some(policy::Level::User),
                        };
                    }
                }
            }
        }
        let user = og.org.zip(og.device).and_then(|(o, d)| o.user(&d.user));
        policy::Who {
            org: og.org,
            user,
            level: user.map(|_| policy::Level::Device),
        }
    }

    /// Remember that this client hit a rule needing a person, so its agent
    /// (ptclient, via GET login.portti/v1/session) can ask for a login.
    pub fn note_needed(&self, pol: &Policy, ip: &str, host: &str) {
        if let (Some(a), Some(ch)) = (&self.auth, pol.origin_of(ip).channel(ip)) {
            a.note_needed(&ch, host);
        }
    }

    /// The portal, if one is configured and this client's channel can hold a
    /// session (sending anyone else there would only show a dead end).
    pub fn portal_usable(&self, pol: &Policy, ip: &str) -> Option<Arc<auth::Auth>> {
        pol.origin_of(ip).channel(ip)?;
        self.auth.clone()
    }

    /// The portal, if this host name is it.
    pub fn portal_for(&self, host: &str) -> Option<Arc<auth::Auth>> {
        self.auth
            .as_ref()
            .filter(|a| a.cfg.portal_host == host)
            .cloned()
    }
}

struct Args {
    listen: SocketAddr,
    transparent: Option<SocketAddr>,
    transparent_quic: Option<std::net::SocketAddrV4>,
    portal_listen: Option<SocketAddr>,
    pf: String,
    policy: String,
    user: String,
    tls_dir: String,
    trust_dir: String,
    services: Option<String>,
    /// per leg: client = alice↔ptgw (ptgw is TLS server), upstream = ptgw↔origin (ptgw is TLS client)
    legs: tls::Legs,
    /// HTTP/3 towards origins that advertise it (Alt-Svc), for inspected traffic.
    upstream_h3: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut listen = "127.0.0.1:3128".to_string();
    let mut transparent = None;
    let mut transparent_quic = None;
    let mut portal_listen = None;
    let mut pf = "/dev/pf".to_string();
    let mut policy = "/usr/local/etc/ptproxy/policy.json".to_string();
    let mut user = "ptproxy".to_string();
    let mut tls_dir = "/usr/local/etc/ptproxy/tls".to_string();
    let mut trust_dir = "/etc/ssl/certs".to_string();
    let mut legs = tls::Legs::default();
    let mut services = None;
    let mut upstream_h3 = true;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--listen" => listen = val()?,
            "--transparent" => transparent = Some(val()?),
            "--transparent-quic" => transparent_quic = Some(val()?),
            "--portal-listen" => portal_listen = Some(val()?),
            "--pf" => pf = val()?,
            "--policy" => policy = val()?,
            "--user" => user = val()?,
            "--tls-dir" => tls_dir = val()?,
            "--trust-dir" => trust_dir = val()?,
            "--services" => services = Some(val()?),
            "--client-ktls" => legs.client_ktls = tls::parse_ktls(&val()?)?,
            "--upstream-ktls" => legs.upstream_ktls = tls::parse_ktls(&val()?)?,
            "--client-tls-max" => legs.client_tls_max = tls::parse_tls_max(&val()?)?,
            "--upstream-tls-max" => legs.upstream_tls_max = tls::parse_tls_max(&val()?)?,
            "--upstream-h3" => {
                upstream_h3 = match val()?.as_str() {
                    "on" => true,
                    "off" => false,
                    v => return Err(format!("--upstream-h3 must be on or off, not {v}")),
                }
            }
            _ => return Err(format!("unknown argument: {a}")),
        }
    }
    let listen = listen.parse().map_err(|e| format!("bad --listen: {e}"))?;
    let transparent = transparent
        .map(|t| t.parse())
        .transpose()
        .map_err(|e| format!("bad --transparent: {e}"))?;
    let transparent_quic = transparent_quic
        .map(|t| t.parse())
        .transpose()
        .map_err(|e| format!("bad --transparent-quic (IPv4 ADDR:PORT): {e}"))?;
    let portal_listen = portal_listen
        .map(|t| t.parse())
        .transpose()
        .map_err(|e| format!("bad --portal-listen: {e}"))?;
    Ok(Args {
        listen,
        transparent,
        transparent_quic,
        portal_listen,
        pf,
        policy,
        user,
        tls_dir,
        trust_dir,
        services,
        legs,
        upstream_h3,
    })
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn event(name: &str, extra: serde_json::Value) {
    let mut v =
        json!({"type": "event", "ts_ms": now_ms(), "pid": std::process::id(), "event": name});
    if let (Some(m), serde_json::Value::Object(x)) = (v.as_object_mut(), extra) {
        m.extend(x);
    }
    println!("{v}");
}

fn die(msg: String) -> ! {
    event("fatal", json!({"error": msg})); // stdout is the daemon(8) log
    eprintln!("ptproxy: {msg}");
    std::process::exit(1);
}

/// Open `name` relative to a directory descriptor (works in capability mode).
fn open_at(dir: &File, name: &CStr) -> io::Result<File> {
    // SAFETY: valid dirfd and NUL-terminated name; the new fd is owned by the File.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn policy_mtime(dir: &File, name: &CStr) -> Option<SystemTime> {
    open_at(dir, name)
        .and_then(|f| f.metadata())
        .and_then(|m| m.modified())
        .ok()
}

fn load_policy(dir: &File, name: &CStr) -> Result<Policy, String> {
    let mut s = String::new();
    open_at(dir, name)
        .and_then(|mut f| f.read_to_string(&mut s))
        .map_err(|e| format!("{}: {e}", name.to_string_lossy()))?;
    Policy::parse(&s)
}

fn load_gateway(dir: &File) -> Result<tls::Gateway, String> {
    let mut pem = Vec::new();
    open_at(dir, BUNDLE_NAME)
        .and_then(|mut f| f.read_to_end(&mut pem))
        .map_err(|e| format!("gateway.pem: {e}"))?;
    tls::Gateway::from_bundle(&pem)
}

/// Returns the error (if any) so callers can avoid repeating the same event.
fn install_gateway(ctx_tls: &tls::Tls, dir: &File, last_err: Option<&str>) -> Option<String> {
    match load_gateway(dir) {
        Ok(gw) => {
            event(
                "tls_ca_loaded",
                json!({"subject": gw.subject, "not_after_unix": gw.not_after_unix()}),
            );
            ctx_tls.set_gateway(gw);
            None
        }
        Err(e) => {
            if last_err != Some(e.as_str()) {
                event(
                    "tls_ca_unavailable",
                    json!({"error": e, "effect": "TLS is tunnelled, not inspected"}),
                );
            }
            Some(e)
        }
    }
}

fn std_listener(addr: SocketAddr) -> std::net::TcpListener {
    let l = std::net::TcpListener::bind(addr).unwrap_or_else(|e| die(format!("bind {addr}: {e}")));
    l.set_nonblocking(true)
        .unwrap_or_else(|e| die(format!("{addr}: {e}")));
    l
}

/// The transparent QUIC socket. Made as the account's uid: the broker, which
/// runs as that uid, binds every flow's reply socket to the same address, and
/// FreeBSD shares a port only between sockets of one user.
fn quic_listener(
    addr: std::net::SocketAddrV4,
    account: Option<&sandbox::Account>,
) -> std::net::UdpSocket {
    // SAFETY: seteuid back and forth while single-threaded; root's real uid allows the return.
    let as_user = |uid: Option<libc::uid_t>| {
        if let Some(u) = uid {
            if unsafe { libc::seteuid(u) } == -1 {
                die(format!("seteuid({u}): {}", io::Error::last_os_error()));
            }
        }
    };
    as_user(account.map(|a| a.uid));
    let s = broker::udp_shared(addr);
    as_user(account.map(|_| 0));
    let s = std::net::UdpSocket::from(s.unwrap_or_else(|e| die(format!("bind udp {addr}: {e}"))));
    s.set_nonblocking(true)
        .unwrap_or_else(|e| die(format!("{addr}: {e}")));
    size_quic_listener(&s, addr);
    s
}

/// Share of each mbuf zone the transparent QUIC listener may pin at worst.
/// Every new flow's Initials queue here until its reply socket exists; the
/// default (net.inet.udp.recvspace, ~33 Initials) drops a burst of handshakes.
const QUIC_LISTENER_SHARE: u64 = 16;

/// Raise the listener's receive buffer as far as its worst case fits in
/// 1/QUIC_LISTENER_SHARE of the mbuf pools (see mbuf.rs); never lower it.
/// A failure leaves the default and is logged: QUIC still works.
fn size_quic_listener(s: &std::net::UdpSocket, addr: std::net::SocketAddrV4) {
    let r = mbuf::Pools::read().and_then(|p| {
        let before = mbuf::get_rcvbuf(s)?;
        let overflow = || io::Error::other(format!("mbuf budget overflows u64 ({p:?})"));
        let want = p.rcvbuf(QUIC_LISTENER_SHARE).ok_or_else(overflow)?;
        if want > before {
            mbuf::set_rcvbuf(s, want)?;
        }
        let got = mbuf::get_rcvbuf(s)?;
        let (m, c) = p.worst(got).ok_or_else(overflow)?;
        Ok(json!({"addr": addr.to_string(), "default": before, "rcvbuf": got, "share": format!("1/{QUIC_LISTENER_SHARE}"),
            "worst_mbufs": m, "nmbufs": p.mbufs, "worst_clusters": c, "nmbclusters": p.clusters}))
    });
    match r {
        Ok(v) => event("quic_rcvbuf", v),
        Err(e) => event(
            "quic_rcvbuf_failed",
            json!({"addr": addr.to_string(), "error": e.to_string(), "effect": "default receive buffer"}),
        ),
    }
}

/// Share of each mbuf zone that all of the worker's UDP sockets together
/// may pin at worst (a relayed QUIC flow holds two, an inspected one its
/// reply socket and maybe an h3 upstream, a TCP request with h3 upstream one).
const UDP_FLOW_SHARE: u64 = 4;

/// How many UDP sockets the worker may hold, and the receive buffer they
/// get (net.inet.udp.recvspace, set explicitly so the budget's assumption
/// holds). No budget, no UDP sockets: QUIC is then not intercepted (clients
/// fall back to TCP) and upstream h3 is not tried.
fn udp_budget() -> (u64, Option<u64>) {
    let r = mbuf::Pools::read().and_then(|p| {
        let overflow = || io::Error::other(format!("mbuf budget overflows u64 or has a 0 ({p:?})"));
        let h = p.udp_recvspace;
        let n = p.sockets(UDP_FLOW_SHARE, h).ok_or_else(overflow)?;
        let (m, c) = p.worst(h).ok_or_else(overflow)?;
        Ok((n, h, json!({"sockets": n, "rcvbuf": h, "share": format!("1/{UDP_FLOW_SHARE}"),
            "worst_mbufs_each": m, "nmbufs": p.mbufs, "worst_clusters_each": c, "nmbclusters": p.clusters})))
    });
    match r {
        Ok((n, h, v)) => {
            event("udp_budget", v);
            (n, Some(h))
        }
        Err(e) => {
            event(
                "udp_budget_failed",
                json!({"error": e.to_string(), "effect": "no UDP sockets: QUIC not intercepted, no h3 upstream"}),
            );
            (0, None)
        }
    }
}

fn main() {
    let args = parse_args().unwrap_or_else(|e| {
        eprintln!("ptproxy: {e}\nusage: ptproxy [--listen ADDR:PORT] [--transparent ADDR:PORT] [--transparent-quic ADDR:PORT] [--pf /dev/pf] [--portal-listen ADDR:PORT] [--policy FILE] [--user NAME] [--services FILE]\n  [--client-ktls off|tls12|full] [--upstream-ktls off|tls12|full] [--client-tls-max 1.2|1.3] [--upstream-tls-max 1.2|1.3] [--upstream-h3 on|off]\n  (ktls default tls12 = only TLS 1.2 sessions; full is experimental)");
        std::process::exit(2);
    });

    // ---- privileged setup: everything that needs root or the filesystem ----
    let p = Path::new(&args.policy);
    let dir_path = p
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = CString::new(
        p.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    )
    .unwrap_or_else(|e| die(format!("bad --policy: {e}")));
    let dir = File::open(dir_path).unwrap_or_else(|e| die(format!("{}: {e}", dir_path.display())));
    let tls_dir = File::open(&args.tls_dir).ok(); // may not exist until ptagent got a CA
    let pol = load_policy(&dir, &name).unwrap_or_else(|e| die(e));
    let services = match &args.services {
        Some(p) => services::Services::load(Path::new(p)).unwrap_or_else(|e| die(e)),
        None => services::Services::default(),
    };
    let auth_cfg = services.auth_settings().unwrap_or_else(|e| die(e));
    let account = (!args.user.is_empty())
        .then(|| sandbox::lookup_user(&args.user).unwrap_or_else(|e| die(e.to_string())));
    let pf = (args.transparent.is_some() || args.transparent_quic.is_some())
        .then(|| natlook::open(&args.pf).unwrap_or_else(|e| die(format!("{}: {e}", args.pf))));
    let explicit = std_listener(args.listen);
    let transparent = args.transparent.map(std_listener);
    let quic_l = args
        .transparent_quic
        .map(|a| quic_listener(a, account.as_ref()));
    let portal_l = args.portal_listen.map(std_listener);
    if portal_l.is_some() && auth_cfg.is_none() {
        die("--portal-listen needs an auth entry in --services".into());
    }
    let (udp_sockets, udp_rcvbuf) = udp_budget();
    let (worker_sock, broker_sock) =
        broker::socketpair().unwrap_or_else(|e| die(format!("socketpair: {e}")));

    io::stdout().flush().ok();
    // SAFETY: single-threaded at this point; both sides continue with plain code.
    match unsafe { libc::fork() } {
        -1 => die(format!("fork: {}", io::Error::last_os_error())),
        0 => {
            drop(broker_sock);
            worker(
                args,
                account,
                worker_sock,
                udp_sockets,
                dir,
                tls_dir,
                name,
                pol,
                pf,
                explicit,
                transparent,
                quic_l,
                portal_l,
                auth_cfg,
            )
        }
        child => {
            drop((
                worker_sock,
                dir,
                tls_dir,
                pf,
                explicit,
                transparent,
                quic_l,
                portal_l,
                auth_cfg,
            ));
            run_broker(
                account,
                broker_sock,
                child,
                services.routes,
                args.policy.clone(),
                args.transparent_quic,
                udp_rcvbuf,
            )
        }
    }
}

fn run_broker(
    account: Option<sandbox::Account>,
    sock: OwnedFd,
    worker_pid: libc::pid_t,
    routes: broker::Routes,
    policy: String,
    quic_local: Option<std::net::SocketAddrV4>,
    udp_rcvbuf: Option<u64>,
) -> ! {
    // SIGTERM/SIGINT (rc stop) → stop the worker and wait for it, so that when
    // the broker (the pidfile process) is gone the listeners are closed too.
    // Block them in every thread first; one thread takes them with sigwait.
    // SAFETY: plain signal-mask calls on a zero-initialized sigset_t.
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };
    std::thread::spawn(move || {
        let mut sig = 0;
        // SAFETY: valid set and out pointer; worker_pid is our child.
        unsafe {
            libc::sigwait(&set, &mut sig);
            event(
                "broker_stopping",
                json!({"signal": sig, "worker_pid": worker_pid}),
            );
            libc::kill(worker_pid, libc::SIGTERM);
            let mut status = 0;
            libc::waitpid(worker_pid, &mut status, 0);
        }
        event("stopped", json!({}));
        std::process::exit(0);
    });
    if let Some(a) = &account {
        sandbox::drop_privileges(a).unwrap_or_else(|e| die(e.to_string()));
    }
    // SAFETY: getuid has no preconditions.
    let route_view: serde_json::Value = routes
        .iter()
        .map(|(n, r)| (n.clone(), json!(format!("{}:{}", r.host, r.port))))
        .collect();
    event(
        "broker_started",
        json!({"worker_pid": worker_pid, "uid": unsafe { libc::getuid() }, "routes": route_view}),
    );
    let r = broker::serve(
        sock,
        routes,
        broker::PolicyApps::new(policy),
        quic_local,
        udp_rcvbuf,
    );
    let mut status = 0;
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(worker_pid, &mut status, 0) };
    event(
        "worker_exited",
        json!({"status": status, "broker": r.err().map(|e| e.to_string())}),
    );
    std::process::exit(1);
}

#[allow(clippy::too_many_arguments)]
fn worker(
    args: Args,
    account: Option<sandbox::Account>,
    sock: OwnedFd,
    udp_sockets: u64,
    dir: File,
    tls_dir: Option<File>,
    name: CString,
    pol: Policy,
    pf: Option<File>,
    explicit: std::net::TcpListener,
    transparent: Option<std::net::TcpListener>,
    quic_l: Option<std::net::UdpSocket>,
    portal_l: Option<std::net::TcpListener>,
    auth_cfg: Option<services::AuthSettings>,
) -> ! {
    if let Some(a) = &account {
        sandbox::drop_privileges(a).unwrap_or_else(|e| die(e.to_string()));
    }
    let broker = broker::Client::start(sock, udp_sockets)
        .unwrap_or_else(|e| die(format!("broker client: {e}")));

    // TLS: trust store and RNG must be ready before cap_enter.
    let (tls, trusted) = tls::Tls::new(Path::new(&args.trust_dir), args.legs, args.upstream_h3)
        .unwrap_or_else(|e| die(e));
    let mut seed = [0u8; 32];
    openssl::rand::rand_bytes(&mut seed).unwrap_or_else(|e| die(format!("rand: {e}")));
    access::init_ids(&seed);
    event(
        "tls_trust_loaded",
        json!({"certificates": trusted, "dir": args.trust_dir, "legs": args.legs.describe()}),
    );
    if args.legs.client_ktls == nbtls::Ktls::Full || args.legs.upstream_ktls == nbtls::Ktls::Full {
        event(
            "experimental",
            json!({"feature": "ktls full", "risk": "a TLS 1.3 KeyUpdate ends the session (FreeBSD KTLS cannot rekey; nbtls K4)", "legs": args.legs.describe()}),
        );
    }
    let tls_err = match &tls_dir {
        Some(d) => install_gateway(&tls, d, None),
        None => {
            event(
                "tls_ca_unavailable",
                json!({"error": format!("{}: not found", args.tls_dir)}),
            );
            None
        }
    };

    // Narrow what each kept descriptor may do. Listening/accepted sockets are
    // left as-is: capability mode already forbids bind/connect, and accepted
    // sockets inherit the listener's rights (tokio needs kevent/fcntl/ioctl).
    #[cfg(target_os = "freebsd")]
    {
        use libc::{CAP_FSTAT, CAP_IOCTL, CAP_LOOKUP, CAP_MMAP_R, CAP_READ, CAP_SEEK, CAP_WRITE};
        let r = (|| -> io::Result<()> {
            if let Some(pf) = &pf {
                sandbox::limit(pf.as_raw_fd(), &[CAP_IOCTL], "/dev/pf")?;
                sandbox::limit_ioctls(pf.as_raw_fd(), &[natlook::DIOCNATLOOK], "/dev/pf")?;
            }
            // CAP_MMAP_R: category tries may be mmap'd (catdb/ is under it)
            sandbox::limit(
                dir.as_raw_fd(),
                &[CAP_LOOKUP, CAP_READ, CAP_FSTAT, CAP_SEEK, CAP_MMAP_R],
                "policy dir",
            )?;
            if let Some(t) = &tls_dir {
                sandbox::limit(
                    t.as_raw_fd(),
                    &[CAP_LOOKUP, CAP_READ, CAP_FSTAT, CAP_SEEK],
                    "tls dir",
                )?;
            }
            sandbox::limit(1, &[CAP_WRITE, CAP_FSTAT], "stdout")?;
            sandbox::limit(2, &[CAP_WRITE, CAP_FSTAT], "stderr")?;
            sandbox::limit(0, &[CAP_FSTAT], "stdin")?;
            Ok(())
        })();
        r.unwrap_or_else(|e| die(e.to_string()));
    }

    // How much of the category tries may sit on the heap (else mmap): from this host.
    let cat_budget = match ptcatdb::store::Budget::of_host() {
        Ok(b) => {
            event("catdb_budget", json!(b));
            b
        }
        Err(e) => {
            event(
                "catdb_budget_failed",
                json!({"error": e.to_string(), "effect": "category tries are mmap'd"}),
            );
            ptcatdb::store::Budget {
                bytes: 0,
                physmem: 0,
                share: ptcatdb::store::BUDGET_SHARE,
            }
        }
    };
    let cat_dir = dir
        .try_clone()
        .unwrap_or_else(|e| die(format!("policy dir: {e}")));

    // Middlewares read what they need now: in the sandbox they cannot.
    let mw = middleware::stack();
    event("middleware", json!({"chain": mw.names()}));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| die(format!("runtime: {e}")));
    sandbox::enter().unwrap_or_else(|e| die(e.to_string()));
    event(
        "sandboxed",
        json!({
            "capability_mode": sandbox::in_capability_mode(),
            // SAFETY: getuid has no preconditions.
            "uid": unsafe { libc::getuid() },
            "probe_open_etc_passwd": sandbox::probe_open("/etc/passwd"),
        }),
    );
    event(
        "policy_loaded",
        json!({"version": pol.version, "orgs": pol.orgs.len(), "rules": pol.ruleset.rules.len() + pol.orgs.iter().map(|o| o.ruleset.rules.len()).sum::<usize>()}),
    );
    dlp_check(&pol);

    let auth = auth_cfg.map(|cfg| {
        event(
            "portal_enabled",
            json!({"portal_host": cfg.portal_host, "auth_route": cfg.route}),
        );
        auth::Auth::new(cfg, broker.clone())
    });
    let ctx = Arc::new(Ctx {
        policy: RwLock::new(Arc::new(pol)),
        pf,
        broker,
        tls,
        auth: auth.clone(),
        alt_svc: inspect::AltSvc::default(),
        mw,
        urlf: urlfilter::UrlFilter::new(),
    });
    // the tries before the first connection: the policy may name categories
    let cats = Arc::new(CatWatch {
        dir: cat_dir,
        budget: cat_budget,
        last: std::sync::Mutex::new(None),
    });
    cats.refresh(&ctx);
    rt.block_on(async move {
        if let Some(a) = auth {
            tokio::spawn(a.run());
        }
        let explicit = TcpListener::from_std(explicit).unwrap_or_else(|e| die(e.to_string()));
        event(
            "listening",
            json!({"mode": "explicit", "addr": args.listen.to_string()}),
        );
        if let Some(t) = transparent {
            let t = TcpListener::from_std(t).unwrap_or_else(|e| die(e.to_string()));
            event(
                "listening",
                json!({"mode": "transparent", "addr": args.transparent.map(|a| a.to_string())}),
            );
            tokio::spawn(accept_loop(t, ctx.clone(), Front::Transparent));
        }
        if let (Some(q), Some(addr)) = (quic_l, args.transparent_quic) {
            let q = tokio::net::UdpSocket::from_std(q).unwrap_or_else(|e| die(e.to_string()));
            event(
                "listening",
                json!({"mode": "transparent-quic", "addr": addr.to_string()}),
            );
            tokio::spawn(quic::serve(q, addr, ctx.clone()));
        }
        if let Some(p) = portal_l {
            let p = TcpListener::from_std(p).unwrap_or_else(|e| die(e.to_string()));
            event(
                "listening",
                json!({"mode": "portal", "addr": args.portal_listen.map(|a| a.to_string())}),
            );
            tokio::spawn(accept_loop(p, ctx.clone(), Front::Portal));
        }
        tokio::spawn(watch_categories(cats.clone(), ctx.clone()));
        tokio::spawn(watch_policy(dir, name, cats, ctx.clone()));
        if let Some(t) = tls_dir {
            tokio::spawn(watch_tls(t, ctx.clone(), tls_err));
        }
        accept_loop(explicit, ctx, Front::Explicit).await;
    });
    std::process::exit(0);
}

#[derive(Clone, Copy)]
enum Front {
    Explicit,
    Transparent,
    Portal,
}

async fn accept_loop(listener: TcpListener, ctx: Arc<Ctx>, front: Front) {
    loop {
        match listener.accept().await {
            Ok((sock, peer)) => {
                tokio::spawn(handle(sock, peer, ctx.clone(), front));
            }
            Err(e) => {
                event("accept_error", json!({"error": e.to_string()}));
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Poll the policy file (via the directory fd); swap it in when it changes and parses.
/// A new policy may name categories ptagent placed just before it: the
/// category tries are refreshed first, so the policy never runs a moment
/// without them (block rules would match every host meanwhile).
async fn watch_policy(dir: File, name: CString, cats: Arc<CatWatch>, ctx: Arc<Ctx>) {
    let mut last = policy_mtime(&dir, &name);
    loop {
        tokio::time::sleep(RELOAD_INTERVAL).await;
        let m = policy_mtime(&dir, &name);
        if m == last {
            continue;
        }
        last = m;
        match load_policy(&dir, &name) {
            Ok(p) => {
                cats.refresh_quiet(&ctx);
                event(
                    "policy_loaded",
                    json!({"version": p.version, "orgs": p.orgs.len()}),
                );
                dlp_check(&p);
                categories_check(&p, ctx.urlf.db().as_deref());
                *ctx.policy.write().unwrap() = Arc::new(p);
            }
            Err(e) => event(
                "policy_reload_failed",
                json!({"error": e, "kept": "previous"}),
            ),
        }
    }
}

const CATDB_CURRENT: &CStr = c"catdb/current.json";

/// The category tries ptagent placed (`catdb/current.json` and the version
/// directory it names): loaded when it changes; on failure the previous
/// ones stay. Shared by its own watcher and the policy watcher.
struct CatWatch {
    dir: File,
    budget: ptcatdb::store::Budget,
    last: std::sync::Mutex<Option<SystemTime>>,
}

impl CatWatch {
    /// Reload if current.json changed (logged); whether it did.
    fn refresh_quiet(&self, ctx: &Ctx) -> bool {
        let mut last = self.last.lock().unwrap();
        let m = policy_mtime(&self.dir, CATDB_CURRENT);
        if m == *last {
            return false;
        }
        *last = m;
        match load_categories(&self.dir, &self.budget) {
            Ok(Some(db)) => {
                event(
                    "categories_loaded",
                    json!({"version": db.version, "storage": db.storage, "categories": db.info()}),
                );
                ctx.urlf.set_db(Some(Arc::new(db)));
            }
            Ok(None) => ctx.urlf.set_db(None),
            Err(e) => event(
                "categories_load_failed",
                json!({"error": e, "kept": ctx.urlf.db().map(|d| d.version.clone())}),
            ),
        }
        true
    }

    /// As refresh_quiet, then report categories the current policy lacks.
    fn refresh(&self, ctx: &Ctx) {
        if self.refresh_quiet(ctx) {
            categories_check(&ctx.policy(), ctx.urlf.db().as_deref());
        }
    }
}

async fn watch_categories(cats: Arc<CatWatch>, ctx: Arc<Ctx>) {
    loop {
        tokio::time::sleep(RELOAD_INTERVAL).await;
        cats.refresh(&ctx);
    }
}

fn load_categories(
    dir: &File,
    budget: &ptcatdb::store::Budget,
) -> Result<Option<ptcatdb::store::Db>, String> {
    let mut s = String::new();
    match open_at(dir, CATDB_CURRENT) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("catdb/current.json: {e}")),
        Ok(mut f) => f
            .read_to_string(&mut s)
            .map_err(|e| format!("catdb/current.json: {e}"))?,
    };
    let cur: ptcatdb::store::Current =
        serde_json::from_str(&s).map_err(|e| format!("catdb/current.json: {e}"))?;
    let db = ptcatdb::store::Db::open(&cur, budget, |p| {
        let c = CString::new(format!("catdb/{p}"))
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        open_at(dir, &c)
    })?;
    Ok(Some(db))
}

/// Categories a policy names whose tries are not here: say so (block rules
/// naming them match every host until they are).
fn categories_check(p: &Policy, db: Option<&ptcatdb::store::Db>) {
    let held = db.map_or(0, |d| d.loaded());
    let wanted = p
        .orgs
        .iter()
        .fold(p.ruleset.wanted, |m, o| m | o.ruleset.wanted);
    let missing = wanted & !held;
    if missing != 0 {
        let ids = p.ruleset.category_ids(&policy::CatSet {
            pre: missing,
            custom: 0,
            missing: 0,
        });
        event(
            "categories_unavailable",
            json!({"version": p.version, "catdb": db.map(|d| d.version.clone()), "missing": ids, "effect": "block rules (requests, responses) and DLP block/monitor rules naming them match every host"}),
        );
    }
}

/// A policy with DLP rules on a ptproxy built without them: say so (requests
/// in a block rule's scope with a body are refused, see dlp.rs).
fn dlp_check(p: &Policy) {
    if !cfg!(feature = "dlp") && p.has_dlp_rules() {
        event(
            "dlp_unavailable",
            json!({"version": p.version, "effect": "bodies in a block rule's scope are refused (built without the dlp feature)"}),
        );
    }
}

/// Pick up a renewed gateway CA bundle (ptagent replaces it atomically).
/// While no CA is usable, keep retrying: a permission fix does not change mtime.
async fn watch_tls(dir: File, ctx: Arc<Ctx>, mut last_err: Option<String>) {
    let mut last = policy_mtime(&dir, BUNDLE_NAME);
    loop {
        tokio::time::sleep(TLS_RELOAD_INTERVAL).await;
        let m = policy_mtime(&dir, BUNDLE_NAME);
        if m != last || !ctx.tls.ready() {
            last = m;
            last_err = install_gateway(&ctx.tls, &dir, last_err.as_deref());
        }
    }
}

async fn handle(mut client: TcpStream, peer: SocketAddr, ctx: Arc<Ctx>, front: Front) {
    let mut log = Access::begin("", peer.ip().to_string());
    log.channel = ctx.policy().origin_of(&log.client).channel_kind();
    let res = match front {
        Front::Transparent => transparent::serve(&mut client, peer, &ctx, &mut log).await,
        Front::Explicit => explicit::serve(&mut client, &ctx, &mut log).await,
        // Whatever name the client asks for, only the portal answers here
        // (its certificate is the portal's), and nothing is ever proxied.
        Front::Portal => {
            log.mode = "portal";
            log.host = ctx
                .auth
                .as_ref()
                .map(|a| a.cfg.portal_host.clone())
                .unwrap_or_default();
            match ctx.auth.clone() {
                Some(a) => portal::serve_tls(&mut client, a, ctx.clone(), &mut log).await,
                None => Err("no portal configured".into()),
            }
        }
    };
    if let Err(e) = res {
        log.fail(e);
    }
    log.finish_connection();
}
