//! Policy: host rules + users. First matching rule wins; otherwise `default`.
//!
//! Patterns: `example.com` (exact), `*.example.com` (subdomains only), `*` (any).
//! A rule with `users`/`groups` applies only to an authenticated user listed
//! there (or in one of those groups); a rule with neither applies to everyone.
//! A rule with `paths` (`/exact` or `/prefix*`, query ignored), `methods` or
//! `request_headers` only matches requests that satisfy them. At connection
//! level (CONNECT / SNI) they are not visible: such a rule may apply to the
//! requests inside, and `evaluate` returns the most restrictive outcome left
//! open, marked `inner` (inspect and decide per request, else that outcome).
//! `tls_inspection`: `bypass` list wins, then `inspect` list, then `default`.
//!
//! Tenancy: `orgs` each hold a directory (users, devices, sites, connectors),
//! private apps and their own ruleset. A connection belongs to an org by
//! where it comes from (`origin_of`: a device's or connector's tunnel
//! address, a site's sources) or by who authenticated (the user's id);
//! one tied to no org is decided by the top-level ruleset. Orgs are named by
//! id only (`name` is display text, not unique); `login_domain` is what a
//! person types (`alice@acme.example`).
//! `dlp_rules`: request-body scans (see dlp.rs): every rule whose scope
//! matches applies, in order, up to the first matching `allow` (which
//! exempts the request from the rules after it).
//! URL categories (ptcatdb, the crate catdb): a rule matches a host by
//! `hosts` or by `categories` (ids: predefined, or the ruleset's
//! `custom_categories`). A host's categories: the ruleset's `recategorize`
//! (first match, replaces), else the category tries the gateway holds, else
//! `uncategorized`; `site_aliases` (top level: everywhere; an org's: added
//! for it) make domains one site. A category the policy names whose trie is
//! not held makes a `block` rule naming it match (fail-closed).
//! `response_rules` and `dlp_rules` are scoped the same way (`hosts` and/or
//! `categories`); with a category's trie missing, a block or monitor rule
//! naming it applies and an allow (exemption) does not.
//! `except` on a rule: where one matches (host, and path if it has paths)
//! the rule does not apply and evaluation goes on. `warn`: a page the user
//! may continue past (urlfilter.rs).
//! Mirrored by ptctl/internal/policy (Go) — keep both in sync. ptctl
//! validates; this side only normalizes what matching depends on.

pub use ptcatdb::classify::{CatSet, CustomCategory, Overrides, Recategorize};
pub use ptcatdb::host::matches;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    #[default]
    Block,
    /// A page the user may continue past (request rules only).
    Warn,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Block => "block",
            Action::Warn => "warn",
        }
    }
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    #[default]
    Bypass,
    Inspect,
}

#[derive(Deserialize, Debug, Default)]
pub struct TlsInspection {
    #[serde(default)]
    pub default: TlsMode,
    #[serde(default)]
    pub inspect: Vec<String>,
    #[serde(default)]
    pub bypass: Vec<String>,
    /// By category, after the host lists: bypass first, then inspect.
    #[serde(default)]
    pub inspect_categories: Vec<String>,
    #[serde(default)]
    pub bypass_categories: Vec<String>,
    #[serde(skip)]
    inspect_cats: CatSet,
    #[serde(skip)]
    bypass_cats: CatSet,
}

/// Where a rule does not apply: hosts (matched against the host and its
/// site aliases) and, optionally, paths (only seen on plain HTTP and
/// inspected TLS).
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Except {
    pub hosts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

pub const WARN_TTL_DEFAULT: u64 = 3600;

#[derive(Deserialize, Debug)]
pub struct Rule {
    pub name: String,
    pub action: Action,
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Category ids: the rule also matches hosts in any of them.
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub except: Vec<Except>,
    /// `warn`: how long a continue lasts (seconds).
    #[serde(default)]
    pub warn_ttl: Option<u64>,
    #[serde(skip)]
    cats: CatSet,
    #[serde(default)]
    pub paths: Vec<String>,
    /// HTTP methods (upper-cased). Non-empty = the rule only matches those
    /// methods, and only where a method is visible (skipped at CONNECT/SNI).
    #[serde(default)]
    pub methods: Vec<String>,
    /// Request-header conditions: lower-cased name -> value pattern. All must
    /// match. Value pattern: `*substr*` / `prefix*` / `*suffix` / exact
    /// (ASCII case-insensitive); `""` or `*` = header present with any value.
    /// Non-empty = only matches where request headers are visible.
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    /// `"user"`: this allow rule needs a person authenticated (portal login,
    /// token exchange, proxy credentials), not just a device. Unmet = the
    /// client is sent to log in instead.
    #[serde(default)]
    pub require: Option<String>,
}

/// How strongly a connection's identity is established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// A registered device (WireGuard key, or a bare address under ip_bound).
    Device,
    /// A person authenticated on this channel / connection.
    User,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Device => "device",
            Level::User => "user",
        }
    }
}

/// A response-phase rule: evaluated after the upstream response head arrives
/// (only where the response is visible: plain HTTP and inspected TLS). Scope is
/// `hosts` + optional `paths`/`users`/`groups`; response conditions are
/// `content_types`, `status`, and `max_bytes`. First match wins; no match = pass.
#[derive(Deserialize, Debug)]
pub struct ResponseRule {
    pub name: String,
    pub action: Action,
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Category ids: the rule also applies to hosts in any of them.
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(skip)]
    cats: CatSet,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    /// MIME patterns against `Content-Type` (value before `;`): `type/subtype`,
    /// `type/*`, `*` / `*/*`. Case-insensitive.
    #[serde(default)]
    pub content_types: Vec<String>,
    /// Status matchers: `"NNN"` exact or `"Nxx"` class (e.g. `"5xx"`).
    #[serde(default)]
    pub status: Vec<String>,
    /// Body size cap. Exceeding it blocks: a clean 403 when Content-Length is
    /// known, otherwise the stream is aborted mid-flight.
    #[serde(default)]
    pub max_bytes: Option<u64>,
}

/// What is known about an upstream response when a response rule is evaluated.
pub struct Resp<'a> {
    pub status: u16,
    pub content_type: Option<&'a str>,
    pub content_length: Option<u64>,
}

/// Outcome of the response phase.
pub enum RespAction<'a> {
    /// Forward the response unchanged.
    Pass,
    /// Replace the response with a 403 block page (head not yet forwarded).
    Block { rule: &'a str },
    /// Forward but cap the body at `limit`; abort if exceeded.
    Cap { limit: u64, rule: &'a str },
}

/// Directory entry. `id` is stable (token `sub`, ptauth's credential key);
/// `name` is what rules and devices refer to. Credentials live in ptauth.
#[derive(Deserialize, Debug)]
pub struct User {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub groups: Vec<String>,
}

/// Registered device: connections from `ip` are attributed to `user` when no
/// credentials are presented. With `wg_key`, `ip` is the device's WireGuard
/// tunnel address, bound to that key by wg(4): channel `wg:<key>`. Without
/// it the device is a bare IP (`ip:<ip>`), honoured only under
/// `identity.ip_bound`.
#[derive(Deserialize, Debug)]
pub struct Device {
    pub ip: String,
    pub user: String,
    #[serde(default)]
    pub wg_key: Option<String>,
}

impl Device {
    pub fn channel(&self) -> String {
        match &self.wg_key {
            Some(k) => format!("wg:{k}"),
            None => format!("ip:{}", self.ip),
        }
    }
}

/// What may carry a user's identity.
#[derive(Deserialize, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// Bare source addresses may carry users (IP-only devices, portal sessions
    /// keyed by IP). Spoofable and shared behind NAT: legacy, off by default.
    #[serde(default)]
    pub ip_bound: bool,
}

fn block() -> Action {
    Action::Block
}

fn yes() -> bool {
    true
}

fn cat_bits(o: &Overrides, ids: &[String], what: &str) -> Result<CatSet, String> {
    let mut s = CatSet::default();
    for id in ids {
        match o.bit(id) {
            Some((true, b)) => s.pre |= b,
            Some((false, b)) => s.custom |= b,
            None => return Err(format!("policy: {what}: unknown category {id:?}")),
        }
    }
    Ok(s)
}

fn hits(a: &CatSet, b: &CatSet) -> bool {
    a.pre & b.pre != 0 || a.custom & b.custom != 0
}

/// Whether a response or DLP rule's scope takes a host: by its hosts, its
/// categories, or (`strict`: a rule that blocks or scans) a category it
/// names whose trie is missing — fail-closed.
fn in_scope(hosts: &[String], rule: &CatSet, host: &str, cats: &CatSet, strict: bool) -> bool {
    hosts.iter().any(|p| matches(p, host))
        || hits(rule, cats)
        || (strict && rule.pre & cats.missing != 0)
}

/// What decides traffic: an org's, or the top-level one (traffic of no org,
/// where users and groups are never named).
#[derive(Deserialize, Debug, Default)]
pub struct Ruleset {
    #[serde(default = "block")]
    pub default: Action,
    #[serde(default)]
    pub tls_inspection: TlsInspection,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub response_rules: Vec<ResponseRule>,
    #[serde(default)]
    pub dlp_rules: Vec<DlpRule>,
    #[serde(default)]
    pub custom_categories: Vec<CustomCategory>,
    #[serde(default)]
    pub recategorize: Vec<Recategorize>,
    /// Groups of domains that are one site. At the top level they apply to
    /// every ruleset; an org's are added for that org.
    #[serde(default)]
    pub site_aliases: Vec<Vec<String>>,
    #[serde(skip)]
    pub overrides: Overrides,
    /// Predefined categories this ruleset names (looked up per host).
    #[serde(skip)]
    pub wanted: u64,
    /// Some response / DLP rule is scoped by category: those phases need the
    /// host's categories (`classify`); otherwise they take an empty set.
    #[serde(skip)]
    pub response_by_category: bool,
    #[serde(skip)]
    pub dlp_by_category: bool,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum DlpAction {
    /// Exempt: rules after it do not apply.
    Allow,
    /// Record what was found, pass the body on.
    Monitor,
    /// Stop the upload when found (the client gets 403).
    Block,
}

/// A request-body scan: scope like a response rule (+ `methods`), what to
/// look for (`detectors`, `patterns`, `keywords`), how many findings fire it.
#[derive(Deserialize, Debug)]
pub struct DlpRule {
    pub name: String,
    pub action: DlpAction,
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Category ids: the rule also applies to hosts in any of them.
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(skip)]
    cats: CatSet,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    /// credit_card | my_number | secrets
    #[serde(default)]
    pub detectors: Vec<String>,
    #[serde(default)]
    pub patterns: Vec<DlpPattern>,
    /// Case-insensitive literals.
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default = "one")]
    pub min_matches: u64,
    /// Ready to scan with (block/monitor rules; built at parse time).
    #[cfg(feature = "dlp")]
    #[serde(skip)]
    pub compiled: Option<std::sync::Arc<ptproxy_mw_dlp::CompiledRule>>,
}

#[derive(Deserialize, Debug)]
pub struct DlpPattern {
    pub name: String,
    pub regex: String,
    #[serde(default)]
    pub max_len: Option<usize>,
}

fn one() -> u64 {
    1
}

/// A network of an org reached over a fixed path (GRE/IPsec from a branch,
/// plain routing, or kind "wg": a WireGuard site-to-site peer of the org's
/// tunnel, whose router has the tunnel address `ip`): traffic from `sources`
/// (and from `ip`) is the org's. Never a user.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub name: String,
    #[serde(default)]
    pub kind: String,
    pub sources: Vec<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub wg_key: Option<String>,
    #[serde(skip)]
    nets: Vec<(u32, u32)>,
}

impl Site {
    pub fn contains(&self, ip: std::net::Ipv4Addr) -> bool {
        let v = u32::from(ip);
        self.nets.iter().any(|(net, mask)| v & mask == *net)
    }
}

/// A tenant. `id` is how everything refers to it; `name` is display text.
#[derive(Deserialize, Debug)]
pub struct Org {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub login_domain: Option<String>,
    /// The org's routing table on the gateway (broker dials its private
    /// apps there).
    #[serde(default)]
    pub fib: u32,
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(default)]
    pub devices: Vec<Device>,
    #[serde(default)]
    pub sites: Vec<Site>,
    #[serde(default)]
    pub connectors: Vec<Connector>,
    #[serde(default)]
    pub private_apps: Vec<crate::apps::PrivateApp>,
    #[serde(flatten)]
    pub ruleset: Ruleset,
}

#[derive(Deserialize, Debug)]
pub struct Policy {
    #[serde(default)]
    pub version: u64,
    /// Traffic of no org (no device, site, session or credentials) must
    /// authenticate: portal, 407, or refused. On unless the policy says
    /// `false`, which lets the top-level ruleset decide anonymous traffic (a
    /// guest network): an explicit choice, never what an omission means.
    #[serde(default = "yes")]
    pub require_auth: bool,
    #[serde(default)]
    pub identity: Identity,
    #[serde(flatten)]
    pub ruleset: Ruleset,
    #[serde(default)]
    pub orgs: Vec<Org>,
}

/// What goes to ptauth for a login name that resolves to nobody: never what
/// was typed, which could be another org's user id (ptauth keys credentials by
/// id, so passing it on would log in, or lock out, a user of another org).
/// A valid name that is no id: the check costs ptauth the same and fails.
pub const UNKNOWN_LOGIN: &str = "unknown";

/// Who a connection is: its org (None = no org: the top-level ruleset), the
/// user if one is known, and how strongly that user is established.
#[derive(Default, Clone, Copy)]
pub struct Who<'p> {
    pub org: Option<&'p Org>,
    pub user: Option<&'p User>,
    pub level: Option<Level>,
}

impl<'p> Who<'p> {
    /// Re-resolve a `Who` from the ids it was logged with (an org id and a
    /// user id; "" = none), in `pol` (possibly a newer policy).
    pub fn lookup(pol: &'p Policy, org: &str, user: &str, level: Option<Level>) -> Who<'p> {
        let org = (!org.is_empty()).then(|| pol.org(org)).flatten();
        let user = org.and_then(|o| (!user.is_empty()).then(|| o.user_by_id(user)).flatten());
        Who {
            org,
            user,
            level: user.and(level),
        }
    }
}

/// What a connection's source address says about it (`Policy::origin_of`).
#[derive(Default, Clone, Copy)]
pub struct Origin<'p> {
    /// None = tied to no org (top-level ruleset).
    pub org: Option<&'p Org>,
    /// A device whose address this is (it may carry its user).
    pub device: Option<&'p Device>,
    /// An app connector's tunnel address (never an identity).
    pub connector: Option<&'p Connector>,
    pub site: Option<&'p Site>,
    /// Under `identity.ip_bound`, a bare address is a channel too.
    pub ip_bound: bool,
}

impl Origin<'_> {
    /// What a user session from there is bound to; None = nothing from
    /// there may carry a user (no session, no device).
    pub fn channel(&self, ip: &str) -> Option<String> {
        match self.device {
            Some(d) => Some(d.channel()),
            None if self.ip_bound && self.connector.is_none() => Some(format!("ip:{ip}")),
            None => None,
        }
    }
    /// For logs: how identity could be carried ("wg", "ip" or "").
    pub fn channel_kind(&self) -> &'static str {
        match (self.device, self.ip_bound && self.connector.is_none()) {
            (Some(d), _) if d.wg_key.is_some() => "wg",
            (Some(_), _) | (None, true) => "ip",
            _ => "",
        }
    }
}

/// A Private Access app connector: a WireGuard peer (its tunnel address is
/// bound to its key) that carries no user identity.
#[derive(Deserialize, Debug)]
pub struct Connector {
    pub name: String,
    pub ip: String,
    pub wg_key: String,
}

pub struct Decision<'a> {
    pub action: Action,
    pub rule: &'a str,
    /// The matched rule requires a person (`require: "user"`).
    pub require_user: bool,
    /// At connection level: the request inside may be decided otherwise (a
    /// path exception of the rule, or a warn page): inspect it when possible.
    pub inner: bool,
    /// `warn`: seconds a continue lasts.
    pub warn_ttl: u64,
    /// Matched only because a category it names is not held (fail-closed).
    pub unavailable: bool,
}

impl<'a> Decision<'a> {
    pub fn new(action: Action, rule: &'a str, require_user: bool) -> Self {
        Decision {
            action,
            rule,
            require_user,
            inner: false,
            warn_ttl: 0,
            unavailable: false,
        }
    }
}

impl Decision<'_> {
    /// The rule demands more than `level` gives: log in instead of acting.
    pub fn unmet(&self, level: Option<Level>) -> bool {
        self.require_user && level != Some(Level::User)
    }
}

/// Case-insensitive lookup of a request header: the values of all its field
/// lines, in order (empty: absent). `name` is already lower-cased.
pub trait HeaderSource {
    fn header_values(&self, name: &str) -> Vec<String>;
}

/// What is known about a request when a rule is evaluated. `path`/`method`/
/// `headers` are `None` at connection level (CONNECT / SNI), where rules that
/// constrain them may or may not apply (see `Ruleset::evaluate`).
#[derive(Clone, Copy, Default)]
pub struct Req<'a> {
    pub path: Option<&'a str>,
    pub method: Option<&'a str>,
    pub headers: Option<&'a dyn HeaderSource>,
}

impl<'a> Req<'a> {
    pub fn host_only() -> Self {
        Req::default()
    }
    pub fn path(path: &'a str) -> Self {
        Req {
            path: Some(path),
            method: None,
            headers: None,
        }
    }
    /// A fully visible request. Takes `&impl HeaderSource` so the `&dyn`
    /// coercion happens at this call (a function argument), not at a struct
    /// literal where it would not apply.
    pub fn new(path: Option<&'a str>, method: &'a str, headers: &'a dyn HeaderSource) -> Self {
        Req {
            path,
            method: Some(method),
            headers: Some(headers),
        }
    }
}

/// Identity scope shared by request and response rules: empty users+groups =
/// everyone; otherwise an authenticated user named there or in one of the groups.
pub fn identity_matches(users: &[String], groups: &[String], user: Option<&User>) -> bool {
    if users.is_empty() && groups.is_empty() {
        return true;
    }
    match user {
        None => false,
        Some(u) => users.contains(&u.name) || groups.iter().any(|g| u.groups.contains(g)),
    }
}

impl Rule {
    fn applies_to(&self, user: Option<&User>) -> bool {
        identity_matches(&self.users, &self.groups, user)
    }

    /// Request-detail matchers (paths/methods/headers): `No` as soon as a
    /// visible dimension does not match, `Unknown` when a constrained one is
    /// not visible (connection level), else `Yes`.
    fn matches_request(&self, req: &Req) -> Fit {
        let mut unknown = false;
        if !self.paths.is_empty() {
            match req.path {
                None => unknown = true,
                Some(p) if self.paths.iter().any(|pat| path_matches(pat, p)) => {}
                Some(_) => return Fit::No,
            }
        }
        if !self.methods.is_empty() {
            match req.method {
                None => unknown = true,
                Some(m) if self.methods.iter().any(|pat| pat.eq_ignore_ascii_case(m)) => {}
                Some(_) => return Fit::No,
            }
        }
        if !self.request_headers.is_empty() {
            match req.headers {
                None => unknown = true,
                Some(h) => {
                    for (name, pat) in &self.request_headers {
                        if !header_values_match(pat, &h.header_values(name)) {
                            return Fit::No;
                        }
                    }
                }
            }
        }
        if unknown {
            Fit::Unknown
        } else {
            Fit::Yes
        }
    }
}

/// Whether a rule applies to what is known of a request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fit {
    Yes,
    No,
    /// It depends on what is not visible here (path/method/headers at connection level).
    Unknown,
}

/// The decision `d` reached, given the outcomes passed over as unknown
/// (`open`: the strictest, and whether they differ among themselves).
fn settle<'a>(d: Decision<'a>, open: Option<(Decision<'a>, bool)>) -> Decision<'a> {
    let Some((m, mixed)) = open else { return d };
    if !mixed && m.action == d.action && m.require_user == d.require_user {
        return d;
    }
    let mut out = if strictness(&m) > strictness(&d) {
        m
    } else {
        d
    };
    out.inner = true;
    out
}

/// How restrictive an outcome is (for connection-level decisions that
/// cannot be told apart: the most restrictive one is taken).
fn strictness(d: &Decision) -> u8 {
    match d.action {
        Action::Allow if d.require_user => 1,
        Action::Allow => 0,
        Action::Warn => 2,
        Action::Block => 3,
    }
}

impl Policy {
    pub fn load(path: &Path) -> Result<Policy, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Policy, String> {
        let mut p: Policy = serde_json::from_str(text).map_err(|e| format!("policy: {e}"))?;
        p.ruleset.prepare(&[])?;
        let global = p.ruleset.site_aliases.clone();
        for o in &mut p.orgs {
            o.prepare(&global).map_err(|e| {
                format!("policy: org {}: {}", o.id, e.trim_start_matches("policy: "))
            })?;
        }
        Ok(p)
    }

    pub fn org(&self, id: &str) -> Option<&Org> {
        self.orgs.iter().find(|o| o.id == id)
    }

    /// Any DLP rule anywhere (a ptproxy without the `dlp` feature must say so).
    pub fn has_dlp_rules(&self) -> bool {
        !self.ruleset.dlp_rules.is_empty()
            || self.orgs.iter().any(|o| !o.ruleset.dlp_rules.is_empty())
    }

    /// The org a person names by its login domain.
    pub fn org_by_login_domain(&self, d: &str) -> Option<&Org> {
        let d = normalize_host(d);
        (!d.is_empty())
            .then(|| {
                self.orgs
                    .iter()
                    .find(|o| o.login_domain.as_deref() == Some(d.as_str()))
            })
            .flatten()
    }

    /// A user (and its org) by the stable id, across orgs.
    pub fn user_by_id(&self, id: &str) -> Option<(&Org, &User)> {
        self.orgs
            .iter()
            .find_map(|o| o.user_by_id(id).map(|u| (o, u)))
    }

    /// The user a typed login name means: `alice` (only where the org is
    /// already `known`) or `alice@<login domain>` (refused if it names an
    /// org other than `known`). Mirrors Go `ResolveLogin`.
    pub fn resolve_login<'p>(
        &'p self,
        login: &str,
        known: Option<&'p Org>,
    ) -> Option<(&'p Org, &'p User)> {
        let (name, domain) = login.trim().split_once('@').unwrap_or((login.trim(), ""));
        let o = if domain.is_empty() {
            known?
        } else {
            let d = self.org_by_login_domain(domain)?;
            if known.is_some_and(|k| k.id != d.id) {
                return None;
            }
            d
        };
        o.user(name).map(|u| (o, u))
    }

    /// Whether a device may attribute traffic to its user.
    pub fn effective(&self, d: &Device) -> bool {
        d.wg_key.is_some() || self.identity.ip_bound
    }

    /// Mirrors Go `OriginOf`: device first, then connector, then site.
    pub fn origin_of(&self, ip: &str) -> Origin<'_> {
        let ip_bound = self.identity.ip_bound;
        for o in &self.orgs {
            if let Some(d) = o.devices.iter().find(|d| d.ip == ip && self.effective(d)) {
                return Origin {
                    org: Some(o),
                    device: Some(d),
                    ip_bound,
                    ..Default::default()
                };
            }
            if let Some(c) = o.connectors.iter().find(|c| c.ip == ip) {
                return Origin {
                    org: Some(o),
                    connector: Some(c),
                    ip_bound,
                    ..Default::default()
                };
            }
        }
        if let Ok(a) = ip.parse::<std::net::Ipv4Addr>() {
            for o in &self.orgs {
                if let Some(s) = o.sites.iter().find(|s| s.contains(a)) {
                    return Origin {
                        org: Some(o),
                        site: Some(s),
                        ip_bound,
                        ..Default::default()
                    };
                }
            }
        }
        Origin {
            ip_bound,
            ..Default::default()
        }
    }

    /// Who a connection from `ip` is, on what can be proven about it: where
    /// it comes from (device, connector, site) and, optionally, a verified
    /// access token's subject and channel. A token counts when its user is of
    /// the origin's org (or the origin has none) and it is bound either to
    /// the origin's channel, held by the device's owner (a portal session),
    /// or to `ip:<ip>` (Basic proxy credentials on this connection). Else
    /// the device's owner, else nobody. The worker decides with it
    /// (`Ctx::identity`), and the broker again, from the client socket it is
    /// handed and the token it verifies itself (broker.rs).
    pub fn who_proven(&self, ip: &str, token: Option<(&str, &str)>) -> Who<'_> {
        let og = self.origin_of(ip);
        if let Some((sub, chn)) = token {
            if let Some((o, u)) = self.user_by_id(sub) {
                let same_org = og.org.is_none_or(|x| x.id == o.id);
                let session = og.channel(ip).as_deref() == Some(chn)
                    && og.device.is_none_or(|d| d.user == u.name);
                let basic = chn == format!("ip:{ip}");
                if same_org && (session || basic) {
                    return Who {
                        org: Some(o),
                        user: Some(u),
                        level: Some(Level::User),
                    };
                }
            }
        }
        let user = og.org.zip(og.device).and_then(|(o, d)| o.user(&d.user));
        Who {
            org: og.org,
            user,
            level: user.map(|_| Level::Device),
        }
    }

    /// The channel of a connector at tunnel address `ip` (only for its own
    /// configuration; never an identity for policy).
    pub fn connector_channel(&self, ip: &str) -> Option<String> {
        self.orgs
            .iter()
            .flat_map(|o| &o.connectors)
            .find(|c| c.ip == ip)
            .map(|c| format!("wg:{}", c.wg_key))
    }

    /// The org and user a device address stands for.
    pub fn device_user(&self, ip: &str) -> Option<(&Org, &User)> {
        let og = self.origin_of(ip);
        let o = og.org?;
        o.user(&og.device?.user).map(|u| (o, u))
    }

    /// The ruleset that decides traffic of `org` (None = the top level).
    pub fn scope<'p>(&'p self, org: Option<&'p Org>) -> &'p Ruleset {
        org.map_or(&self.ruleset, |o| &o.ruleset)
    }

    /// A connection to a Private Access app is decided by the app (its
    /// access list, ports, mode), not by the general rules. None = not an
    /// app. Apps are the org's: traffic of no org reaches none, and any
    /// private address is refused here by name, rather than left to the
    /// broker's floor (which would log as allowed). Several apps may share
    /// an address: those serving `proto`/`port` decide (any that allows);
    /// if none does, the first app at that host refuses it (`app:<name>:port`).
    pub fn evaluate_app(
        &self,
        org: Option<&Org>,
        host: &str,
        proto: &str,
        port: u16,
        user: Option<&User>,
    ) -> Option<Decision<'_>> {
        let org = org.and_then(|o| self.org(&o.id));
        if let Some(o) = org {
            // the apps serving this proto/port at host: one that allows decides,
            // else the first of them refuses (as pf passes for any app's
            // rule at L4); none serving it: the first app at host refuses it
            let mut first = None;
            let mut refused = None;
            for a in o.private_apps.iter().filter(|a| a.matches(host)) {
                if a.serves(proto, port) {
                    let d = a.decide(true, user);
                    if d.action == Action::Allow {
                        return Some(d);
                    }
                    refused.get_or_insert(d);
                }
                first.get_or_insert(a);
            }
            if let Some(d) = refused {
                return Some(d);
            }
            if let Some(a) = first {
                return Some(a.decide(false, user));
            }
        }
        match normalize_host(host).parse::<std::net::IpAddr>() {
            Ok(ip) if !crate::broker::is_public(ip) => {
                Some(Decision::new(Action::Block, "private:not-an-app", false))
            }
            _ => None,
        }
    }
}

impl Org {
    fn prepare(&mut self, global_aliases: &[Vec<String>]) -> Result<(), String> {
        self.ruleset.prepare(global_aliases)?;
        for a in &mut self.private_apps {
            a.prepare()?;
        }
        for d in &mut self.devices {
            d.ip = d.ip.trim().to_string();
            if let Some(k) = &mut d.wg_key {
                use base64::Engine;
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(k.trim())
                    .map_err(|_| format!("device {}: bad wg_key", d.ip))?;
                if raw.len() != 32 {
                    return Err(format!("device {}: wg_key must be 32 bytes", d.ip));
                }
                *k = base64::engine::general_purpose::STANDARD.encode(raw);
            }
        }
        for s in &mut self.sites {
            s.nets = s
                .sources
                .iter()
                .map(|x| {
                    crate::apps::parse_prefix(x)
                        .ok_or_else(|| format!("site {}: bad source {x:?}", s.name))
                })
                .collect::<Result<_, _>>()?;
            if let Some(ip) = &s.ip {
                let a: std::net::Ipv4Addr = ip
                    .parse()
                    .map_err(|_| format!("site {}: bad ip {ip:?}", s.name))?;
                s.nets.push((u32::from(a), u32::MAX));
            }
        }
        if let Some(d) = &mut self.login_domain {
            *d = normalize_host(d);
        }
        Ok(())
    }

    pub fn user_by_id(&self, id: &str) -> Option<&User> {
        self.users.iter().find(|u| u.id == id)
    }

    pub fn user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.name == name)
    }
}

impl Ruleset {
    /// `global_aliases`: the top level's `site_aliases` (empty for the top level itself).
    fn prepare(&mut self, global_aliases: &[Vec<String>]) -> Result<(), String> {
        let spec = ptcatdb::classify::Spec {
            custom_categories: self.custom_categories.clone(),
            recategorize: self.recategorize.clone(),
            site_aliases: global_aliases
                .iter()
                .chain(&self.site_aliases)
                .cloned()
                .collect(),
        };
        self.overrides = Overrides::new(&spec).map_err(|e| format!("policy: {e}"))?;
        let mut wanted = 0u64;
        for r in &mut self.rules {
            r.cats = cat_bits(&self.overrides, &r.categories, &format!("rule {}", r.name))?;
            wanted |= r.cats.pre;
            if r.hosts.is_empty() && r.categories.is_empty() {
                return Err(format!(
                    "policy: rule {}: needs hosts or categories",
                    r.name
                ));
            }
            match (r.action, r.warn_ttl) {
                (Action::Warn, None) => r.warn_ttl = Some(WARN_TTL_DEFAULT),
                (Action::Warn, Some(t)) if (60..=7 * 86400).contains(&t) => {}
                (Action::Warn, Some(_)) => {
                    return Err(format!(
                        "policy: rule {}: warn_ttl must be 60..604800",
                        r.name
                    ))
                }
                (_, Some(_)) => {
                    return Err(format!(
                        "policy: rule {}: warn_ttl is for warn rules",
                        r.name
                    ))
                }
                _ => {}
            }
            for e in &mut r.except {
                if e.hosts.is_empty() {
                    return Err(format!("policy: rule {}: an except needs hosts", r.name));
                }
                for h in &mut e.hosts {
                    *h = normalize_host(h);
                }
                canon_paths(&mut e.paths, &format!("rule {} except", r.name))?;
            }
            canon_paths(&mut r.paths, &format!("rule {}", r.name))?;
            match r.require.as_deref() {
                None => {}
                Some("user") if r.action == Action::Allow => {}
                Some(_) => {
                    return Err(format!(
                        "policy: rule {}: require must be \"user\", on an allow rule",
                        r.name
                    ))
                }
            }
            for h in &mut r.hosts {
                *h = normalize_host(h);
            }
            for m in &mut r.methods {
                *m = m.trim().to_ascii_uppercase();
            }
            if !r.request_headers.is_empty() {
                r.request_headers = r
                    .request_headers
                    .iter()
                    .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.clone()))
                    .collect();
            }
        }
        for h in self
            .tls_inspection
            .inspect
            .iter_mut()
            .chain(self.tls_inspection.bypass.iter_mut())
        {
            *h = normalize_host(h);
        }
        self.tls_inspection.inspect_cats = cat_bits(
            &self.overrides,
            &self.tls_inspection.inspect_categories,
            "tls_inspection",
        )?;
        self.tls_inspection.bypass_cats = cat_bits(
            &self.overrides,
            &self.tls_inspection.bypass_categories,
            "tls_inspection",
        )?;
        wanted |= self.tls_inspection.inspect_cats.pre | self.tls_inspection.bypass_cats.pre;
        for r in &mut self.response_rules {
            if r.action == Action::Warn {
                return Err(format!(
                    "policy: response rule {}: warn is for request rules",
                    r.name
                ));
            }
            if r.hosts.is_empty() && r.categories.is_empty() {
                return Err(format!(
                    "policy: response rule {}: needs hosts or categories",
                    r.name
                ));
            }
            r.cats = cat_bits(
                &self.overrides,
                &r.categories,
                &format!("response rule {}", r.name),
            )?;
            wanted |= r.cats.pre;
            self.response_by_category |= !r.categories.is_empty();
            for h in &mut r.hosts {
                *h = normalize_host(h);
            }
            for c in &mut r.content_types {
                *c = c.trim().to_ascii_lowercase();
            }
            for s in &mut r.status {
                *s = s.trim().to_ascii_lowercase();
            }
            canon_paths(&mut r.paths, &format!("response rule {}", r.name))?;
        }
        for r in &mut self.dlp_rules {
            if r.hosts.is_empty() && r.categories.is_empty() {
                return Err(format!(
                    "policy: dlp rule {}: needs hosts or categories",
                    r.name
                ));
            }
            r.cats = cat_bits(
                &self.overrides,
                &r.categories,
                &format!("dlp rule {}", r.name),
            )?;
            wanted |= r.cats.pre;
            self.dlp_by_category |= !r.categories.is_empty();
            for h in &mut r.hosts {
                *h = normalize_host(h);
            }
            for m in &mut r.methods {
                *m = m.trim().to_ascii_uppercase();
            }
            canon_paths(&mut r.paths, &format!("dlp rule {}", r.name))?;
            // the findings before the Nth would already be out (ptctl refuses it too)
            if r.action == DlpAction::Block && r.min_matches > 1 {
                return Err(format!(
                    "policy: dlp rule {}: min_matches > 1 is for monitor rules (a block rule stops at its first finding)",
                    r.name
                ));
            }
            #[cfg(feature = "dlp")]
            {
                use ptproxy_mw_dlp::{Action as A, CompiledRule, Pattern};
                let action = match r.action {
                    DlpAction::Allow => None,
                    DlpAction::Monitor => Some(A::Monitor),
                    DlpAction::Block => Some(A::Block),
                };
                if let Some(a) = action {
                    let pats: Vec<Pattern> = r
                        .patterns
                        .iter()
                        .map(|p| Pattern {
                            name: p.name.clone(),
                            regex: p.regex.clone(),
                            max_len: p.max_len,
                        })
                        .collect();
                    let c = CompiledRule::compile(
                        &r.name,
                        a,
                        &r.detectors,
                        &pats,
                        &r.keywords,
                        r.min_matches,
                    )
                    .map_err(|e| format!("policy: {e}"))?;
                    r.compiled = Some(std::sync::Arc::new(c));
                }
            }
        }
        self.wanted = wanted;
        Ok(())
    }

    /// The DLP rules for a request body: every matching one, in order, up
    /// to the first matching `allow` (which exempts from the rest). `cats`:
    /// the host's categories (empty unless `dlp_by_category`). `method`:
    /// None for WebSocket messages, which carry data upstream whatever the
    /// handshake's method: block/monitor rules apply regardless of their
    /// `methods`, and only an `allow` without `methods` exempts them.
    pub fn dlp_for(
        &self,
        host: &str,
        cats: &CatSet,
        path: &str,
        method: Option<&str>,
        user: Option<&User>,
    ) -> Vec<&DlpRule> {
        let mut v = Vec::new();
        for r in &self.dlp_rules {
            if !identity_matches(&r.users, &r.groups, user)
                || !in_scope(&r.hosts, &r.cats, host, cats, r.action != DlpAction::Allow)
            {
                continue;
            }
            if !r.paths.is_empty() && !r.paths.iter().any(|p| path_matches(p, path)) {
                continue;
            }
            if !r.methods.is_empty() {
                match method {
                    Some(m) if r.methods.iter().any(|x| x.eq_ignore_ascii_case(m)) => {}
                    Some(_) => continue,
                    None if r.action == DlpAction::Allow => continue,
                    None => {}
                }
            }
            if r.action == DlpAction::Allow {
                break;
            }
            v.push(r);
        }
        v
    }

    /// A host's categories here (`db`: the tries the gateway holds). Looks
    /// up what this ruleset names, and whatever else is held (for logs).
    pub fn classify(&self, db: Option<&ptcatdb::store::Db>, host: &str) -> CatSet {
        self.overrides
            .classify(db, host, self.wanted | db.map_or(0, |d| d.loaded()))
    }

    /// Category ids of a set, for logs and pages.
    pub fn category_ids(&self, c: &CatSet) -> Vec<String> {
        self.overrides.ids(c)
    }

    /// `req` carries what is known (path/method/headers are absent at the
    /// connection level). `cats`: the host's categories (`classify`).
    /// A rule whose request conditions (or path exception) cannot be seen
    /// here may or may not apply to the requests inside: evaluation goes on,
    /// and if the outcomes it leaves open differ, the most restrictive one is
    /// returned with `inner` (inspect and decide per request; where that is
    /// impossible the restrictive outcome stands). So a connection is never
    /// let through where a request inside would be blocked, and an `allow`
    /// with invisible conditions never grants anything at connection level.
    pub fn evaluate(
        &self,
        host: &str,
        cats: &CatSet,
        req: Req,
        user: Option<&User>,
    ) -> Decision<'_> {
        let mut names: Option<Vec<String>> = None;
        // outcomes of rules passed over as Unknown: (any differs from the first, the strictest)
        let mut open: Option<(Decision<'_>, bool)> = None;
        for r in &self.rules {
            if !r.applies_to(user) {
                continue;
            }
            let by_host = r.hosts.iter().any(|p| matches(p, host));
            let by_cat = hits(&r.cats, cats);
            let unavailable = r.action == Action::Block && r.cats.pre & cats.missing != 0;
            if !(by_host || by_cat || unavailable) {
                continue;
            }
            let mut fit = r.matches_request(&req);
            if fit == Fit::No {
                continue;
            }
            // exceptions: the host (or one of its aliases) and, if given, the path
            if !r.except.is_empty() {
                let names = names.get_or_insert_with(|| self.overrides.names(host));
                let mut skip = false;
                for e in r
                    .except
                    .iter()
                    .filter(|e| e.hosts.iter().any(|p| names.iter().any(|n| matches(p, n))))
                {
                    if e.paths.is_empty() {
                        skip = true;
                    } else {
                        match req.path {
                            Some(p) if e.paths.iter().any(|pat| path_matches(pat, p)) => {
                                skip = true
                            }
                            Some(_) => {}
                            None => fit = Fit::Unknown, // decided per request, where the path is seen
                        }
                    }
                }
                if skip {
                    continue;
                }
            }
            let mut d = Decision::new(r.action, &r.name, r.require.is_some());
            d.inner = r.action == Action::Warn;
            d.warn_ttl = r.warn_ttl.unwrap_or(0);
            d.unavailable = unavailable && !by_host && !by_cat;
            if fit == Fit::Unknown {
                open = Some(match open {
                    None => (d, false),
                    Some((m, mixed)) => {
                        let mixed =
                            mixed || m.action != d.action || m.require_user != d.require_user;
                        (
                            if strictness(&d) > strictness(&m) {
                                d
                            } else {
                                m
                            },
                            mixed,
                        )
                    }
                });
                continue;
            }
            return settle(d, open);
        }
        settle(Decision::new(self.default, "default", false), open)
    }

    /// Response phase: first matching rule wins, else `Pass`. `path` is the
    /// request path (known wherever the response is visible). `max_bytes` is a
    /// classifier (`body > max_bytes`): decided now when Content-Length is
    /// known, otherwise deferred to a streaming `Cap`. `cats`: the host's
    /// categories (empty unless `response_by_category`).
    pub fn evaluate_response(
        &self,
        host: &str,
        cats: &CatSet,
        path: Option<&str>,
        user: Option<&User>,
        resp: &Resp,
    ) -> RespAction<'_> {
        let ct = resp.content_type.map(normalize_content_type);
        for r in &self.response_rules {
            if !identity_matches(&r.users, &r.groups, user)
                || !in_scope(&r.hosts, &r.cats, host, cats, r.action == Action::Block)
            {
                continue;
            }
            if !r.paths.is_empty() {
                match path {
                    Some(p) if r.paths.iter().any(|pat| path_matches(pat, p)) => {}
                    _ => continue,
                }
            }
            if !r.content_types.is_empty() {
                match ct.as_deref() {
                    Some(c)
                        if r.content_types
                            .iter()
                            .any(|pat| content_type_matches(pat, c)) => {}
                    _ => continue,
                }
            }
            if !r.status.is_empty() && !r.status.iter().any(|s| status_matches(s, resp.status)) {
                continue;
            }
            // Scope and head-known classifiers match.
            if r.action == Action::Allow {
                return RespAction::Pass; // whitelist: exempt from later rules
            }
            match r.max_bytes {
                None => return RespAction::Block { rule: &r.name },
                Some(limit) => match resp.content_length {
                    Some(cl) if cl > limit => return RespAction::Block { rule: &r.name },
                    Some(_) => continue, // body small enough: this rule does not fire
                    None => {
                        return RespAction::Cap {
                            limit,
                            rule: &r.name,
                        }
                    }
                },
            }
        }
        RespAction::Pass
    }

    /// Host lists first (bypass, inspect), then categories (bypass, inspect).
    pub fn tls_mode(&self, host: &str, cats: &CatSet) -> TlsMode {
        let t = &self.tls_inspection;
        if t.bypass.iter().any(|p| matches(p, host)) {
            TlsMode::Bypass
        } else if t.inspect.iter().any(|p| matches(p, host)) {
            TlsMode::Inspect
        } else if hits(&t.bypass_cats, cats) {
            TlsMode::Bypass
        } else if hits(&t.inspect_cats, cats) {
            TlsMode::Inspect
        } else {
            t.default
        }
    }
}

/// Path patterns in the form requests are compared in (`http::canonical_pattern`).
fn canon_paths(v: &mut [String], what: &str) -> Result<(), String> {
    for p in v {
        *p = crate::http::canonical_pattern(p).map_err(|e| format!("policy: {what}: {e}"))?;
    }
    Ok(())
}

/// `path` is canonical (`http::canonical_path`, as every request path is
/// before it is evaluated) and `pattern` too (`canon_paths`, at load): so
/// a plain comparison sees through `//`, `%73`, `/x/../`. `/exact` or
/// `/prefix*`; query string and fragment are ignored.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    let p = path.split(['?', '#']).next().unwrap_or("");
    match pattern.strip_suffix('*') {
        Some(prefix) => p.starts_with(prefix),
        None => p == pattern,
    }
}

/// Header value match: `*substr*` / `prefix*` / `*suffix` / exact, ASCII
/// case-insensitive. `""` and `*` match any value (presence is tested by the
/// caller, which only calls this once the header exists).
/// A header (all its field lines) against a value pattern: present, and the
/// pattern matches one field line or one comma-separated element of one.
/// Origins see every line, and may read them as one list, so a harmless
/// value placed first (or first in a list) hides nothing from a block rule.
pub fn header_values_match(pattern: &str, values: &[String]) -> bool {
    values.iter().any(|v| {
        header_value_matches(pattern, v)
            || (v.contains(',')
                && v.split(',')
                    .any(|e| header_value_matches(pattern, e.trim())))
    })
}

pub fn header_value_matches(pattern: &str, value: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    let pat = pattern.to_ascii_lowercase();
    let val = value.to_ascii_lowercase();
    let core = pat.trim_matches('*');
    match (pat.starts_with('*'), pat.ends_with('*')) {
        (true, true) => val.contains(core),
        (true, false) => val.ends_with(core),
        (false, true) => val.starts_with(core),
        (false, false) => val == core,
    }
}

/// `Content-Type` value reduced to its lower-cased MIME type (drops parameters).
pub fn normalize_content_type(v: &str) -> String {
    v.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// MIME match: `*` / `*/*` (any), `type/*` (prefix), or exact. `ct` is already
/// normalized (see `normalize_content_type`); the pattern is lower-cased here.
pub fn content_type_matches(pattern: &str, ct: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat == "*" || pat == "*/*" {
        return true;
    }
    match pat.strip_suffix("/*") {
        Some(prefix) => {
            let (ct_type, _) = ct.split_once('/').unwrap_or((ct, ""));
            ct_type == prefix
        }
        None => ct == pat,
    }
}

/// Status match: `"NNN"` exact or `"Nxx"` class (e.g. `"5xx"` = 500..=599).
pub fn status_matches(pattern: &str, status: u16) -> bool {
    let p = pattern.trim();
    if let Some(d) = p.strip_suffix("xx").or_else(|| p.strip_suffix("XX")) {
        match d.parse::<u16>() {
            Ok(n) if (1..=9).contains(&n) => return status / 100 == n,
            _ => return false,
        }
    }
    p.parse::<u16>().map(|n| n == status).unwrap_or(false)
}

/// Lowercase and drop a trailing dot so `Example.COM.` == `example.com`.
pub fn normalize_host(h: &str) -> String {
    h.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ORG: &str = "oaaa";
    pub const NOCATS: CatSet = CatSet {
        pre: 0,
        custom: 0,
        missing: 0,
    };

    /// A policy with top-level members `top` (must set "default") and one
    /// org "oaaa" whose members are `org`, written as policy documents are
    /// (only the org's id and name and the enclosing array are added).
    fn in_org(top: &str, org: &str) -> String {
        let sep = if org.is_empty() { "" } else { "," };
        format!(r#"{{{top},"orgs":[{{"id":"{TEST_ORG}","name":"Test"{sep}{org}}}]}}"#)
    }

    fn org(p: &Policy) -> &Org {
        p.org(TEST_ORG).unwrap()
    }

    /// Test header source: lower-cased name -> value.
    struct H(Vec<(&'static str, &'static str)>);
    impl HeaderSource for H {
        fn header_values(&self, name: &str) -> Vec<String> {
            self.0
                .iter()
                .filter(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
                .collect()
        }
    }
    /// A GET "/" request carrying the given headers (coercion to &dyn happens here).
    fn with(h: &H) -> Req<'_> {
        Req::new(Some("/"), "GET", h)
    }

    /// Every field line of a header counts, and every element of a comma
    /// list in one: a harmless value placed first hides nothing.
    #[test]
    fn request_headers_see_every_line() {
        let p = Policy::parse(&in_org(
            r#""default":"allow""#,
            r#""default":"allow","rules":[
                {"name":"no-admin","action":"block","hosts":["*"],"request_headers":{"x-role":"admin"}},
                {"name":"no-curl","action":"block","hosts":["*"],"request_headers":{"user-agent":"curl*"}}]"#,
        ))
        .unwrap();
        let rs = &org(&p).ruleset;
        let rule = |h: H| {
            rs.evaluate("x.example", &NOCATS, Req::new(Some("/"), "GET", &h), None)
                .rule
        };
        assert_eq!(rule(H(vec![("x-role", "user")])), "default");
        assert_eq!(
            rule(H(vec![("x-role", "user"), ("x-role", "admin")])),
            "no-admin",
            "second line"
        );
        assert_eq!(
            rule(H(vec![("x-role", "user, admin")])),
            "no-admin",
            "list element"
        );
        assert_eq!(rule(H(vec![("x-role", "user,admin")])), "no-admin");
        assert_eq!(
            rule(H(vec![
                ("user-agent", "Mozilla/5.0"),
                ("user-agent", "curl/8")
            ])),
            "no-curl"
        );
        assert_eq!(
            rule(H(vec![("x-role", "administrator")])),
            "default",
            "exact is exact"
        );
    }

    #[test]
    fn header_value_patterns() {
        assert!(header_value_matches("", "anything"));
        assert!(header_value_matches("*", ""));
        assert!(header_value_matches("*curl*", "curl/8.4.0"));
        assert!(
            header_value_matches("*CURL*", "curl/8.4.0"),
            "case-insensitive"
        );
        assert!(header_value_matches("curl*", "curl/8.4.0"));
        assert!(!header_value_matches("curl*", "libcurl/8"));
        assert!(header_value_matches("*json", "application/json"));
        assert!(!header_value_matches("*json", "application/jsonx"));
        assert!(header_value_matches("application/json", "application/json"));
        assert!(!header_value_matches("application/json", "application/xml"));
    }

    #[test]
    fn dlp_scope() {
        let p = Policy::parse(&in_org(
            r#""default":"allow""#,
            r#""default":"allow","users":[{"id":"u-a","name":"alice","groups":["eng"]},{"id":"u-b","name":"bob"}],
               "dlp_rules":[
                 {"name":"ok-upload","action":"allow","hosts":["upload.example.org"],"paths":["/approved*"]},
                 {"name":"eng-watch","action":"monitor","hosts":["*"],"groups":["eng"],"detectors":["secrets"]},
                 {"name":"cards","action":"block","hosts":["*.example.org","example.org"],"methods":["post","put"],"detectors":["credit_card"],
                  "patterns":[{"name":"conf","regex":"社外秘","max_len":16}],"keywords":["Falcon"]},
                 {"name":"bulk-watch","action":"monitor","hosts":["bulk.example"],"detectors":["credit_card"],"min_matches":3}]"#,
        ))
        .unwrap();
        let o = org(&p);
        let (alice, bob) = (o.user("alice"), o.user("bob"));
        let names = |h: &str, path: &str, m: &str, u| {
            o.ruleset
                .dlp_for(h, &CatSet::default(), path, Some(m), u)
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names("example.org", "/", "POST", alice),
            ["eng-watch", "cards"]
        );
        assert_eq!(
            names("example.org", "/", "POST", bob),
            ["cards"],
            "groups scope"
        );
        assert_eq!(
            names("example.org", "/", "GET", bob),
            Vec::<&str>::new(),
            "methods scope (case-insensitive)"
        );
        // WebSocket messages (no method): the POST/PUT rule applies to them too
        let ws = |h: &str, u| {
            o.ruleset
                .dlp_for(h, &CatSet::default(), "/", None, u)
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ws("example.org", bob),
            ["cards"],
            "methods do not exempt messages"
        );
        assert_eq!(names("other.net", "/", "POST", alice), ["eng-watch"]);
        assert_eq!(
            names("upload.example.org", "/approved/x", "POST", alice),
            Vec::<&str>::new(),
            "allow exempts from later rules"
        );
        assert_eq!(names("upload.example.org", "/other", "PUT", bob), ["cards"]);
        assert!(p.has_dlp_rules());
        assert!(!Policy::parse(r#"{"default":"allow"}"#)
            .unwrap()
            .has_dlp_rules());
        #[cfg(feature = "dlp")]
        {
            let bad = |rule: &str| {
                Policy::parse(&in_org(
                    r#""default":"allow""#,
                    &format!(r#""dlp_rules":[{rule}]"#),
                ))
                .unwrap_err()
            };
            assert!(bad(r#"{"name":"x","action":"block","hosts":["*"],"patterns":[{"name":"p","regex":"("}]}"#).contains("pattern p"));
            assert!(
                bad(r#"{"name":"x","action":"block","hosts":["*"],"detectors":["ssn"]}"#)
                    .contains("unknown detector")
            );
            assert!(
                bad(r#"{"name":"x","action":"monitor","hosts":["*"]}"#).contains("needs detectors")
            );
            assert!(
                o.ruleset.dlp_rules[0].compiled.is_none(),
                "allow rules scan nothing"
            );
            assert!(o.ruleset.dlp_rules[2].compiled.is_some());
        }
    }

    #[test]
    fn methods_and_headers() {
        let p = Policy::parse(&in_org(
            r#""default":"block""#,
            r#""default":"allow","rules":[
                {"name":"no-post","action":"block","hosts":["api.example"],"methods":["post","put"]},
                {"name":"no-curl","action":"block","hosts":["*"],"request_headers":{"User-Agent":"*curl*"}},
                {"name":"has-x","action":"block","hosts":["h.example"],"request_headers":{"x-flag":""}}
            ]"#,
        ))
        .unwrap();
        let rs = &org(&p).ruleset;
        // methods normalized to upper-case, matched case-insensitively
        assert_eq!(rs.rules[0].methods, vec!["POST", "PUT"]);
        let none = H(vec![]);
        let get = Req::new(Some("/"), "GET", &none);
        let post = Req::new(Some("/"), "POST", &none);
        assert_eq!(
            rs.evaluate("api.example", &NOCATS, get, None).rule,
            "default"
        );
        assert_eq!(
            rs.evaluate("api.example", &NOCATS, post, None).rule,
            "no-post"
        );
        // connection level (no method, no headers): a block that may apply
        // inside is the outcome, decided per request where inspected
        let d = rs.evaluate("api.example", &NOCATS, Req::host_only(), None);
        assert_eq!(
            (d.action, d.rule, d.inner),
            (Action::Block, "no-post", true)
        );

        // request_headers: name lower-cased, value globbed, all must match
        let curl = H(vec![("user-agent", "curl/8.4.0")]);
        let fox = H(vec![("user-agent", "Mozilla/5.0")]);
        assert_eq!(
            rs.evaluate("anything.test", &NOCATS, with(&curl), None)
                .rule,
            "no-curl"
        );
        assert_eq!(
            rs.evaluate("anything.test", &NOCATS, with(&fox), None).rule,
            "default"
        );
        // headers not visible (connection level): it may apply inside
        let d = rs.evaluate("anything.test", &NOCATS, Req::host_only(), None);
        assert_eq!(
            (d.action, d.rule, d.inner),
            (Action::Block, "no-curl", true)
        );
        // a visible dimension that does not match settles it even then
        let d = rs.evaluate(
            "api.example",
            &NOCATS,
            Req {
                path: None,
                method: Some("GET"),
                headers: Some(&fox),
            },
            None,
        );
        assert_eq!(
            (d.action, d.rule, d.inner),
            (Action::Allow, "default", false)
        );

        // presence-only ("") matches any value but requires the header
        let present = H(vec![("x-flag", "0")]);
        let absent = H(vec![("y", "1")]);
        assert_eq!(
            rs.evaluate("h.example", &NOCATS, with(&present), None).rule,
            "has-x"
        );
        assert_eq!(
            rs.evaluate("h.example", &NOCATS, with(&absent), None).rule,
            "default"
        );
    }

    #[test]
    fn content_type_and_status_patterns() {
        assert!(content_type_matches("*", "application/json"));
        assert!(content_type_matches("*/*", "application/json"));
        assert!(content_type_matches("application/*", "application/json"));
        assert!(!content_type_matches("application/*", "text/json"));
        assert!(content_type_matches("application/zip", "application/zip"));
        assert!(!content_type_matches("application/zip", "application/json"));
        assert_eq!(
            normalize_content_type("Application/JSON; charset=utf-8"),
            "application/json"
        );

        assert!(status_matches("403", 403));
        assert!(!status_matches("403", 404));
        assert!(status_matches("5xx", 500));
        assert!(status_matches("5xx", 599));
        assert!(!status_matches("5xx", 499));
        assert!(status_matches("2xx", 204));
        assert!(!status_matches("xx", 200));
    }

    #[test]
    fn response_rules_eval() {
        let p = Policy::parse(&in_org(
            r#""default":"allow""#,
            r#""response_rules":[
                {"name":"no-exe","action":"block","hosts":["*"],"content_types":["application/octet-stream"]},
                {"name":"ok-small-zip","action":"allow","hosts":["cdn.example"],"content_types":["application/zip"]},
                {"name":"cap-zip","action":"block","hosts":["*"],"content_types":["application/zip"],"max_bytes":1000},
                {"name":"no-5xx","action":"block","hosts":["flaky.example"],"status":["5xx"]}
            ]"#,
        ))
        .unwrap();
        let rs = &org(&p).ruleset;
        let resp = |status, ct: Option<&'static str>, cl| Resp {
            status,
            content_type: ct,
            content_length: cl,
        };

        // content-type block
        let d = rs.evaluate_response(
            "x.test",
            &CatSet::default(),
            Some("/"),
            None,
            &resp(200, Some("application/octet-stream"), None),
        );
        assert!(matches!(d, RespAction::Block { rule } if rule == "no-exe"));
        // pass when nothing matches
        assert!(matches!(
            rs.evaluate_response(
                "x.test",
                &CatSet::default(),
                Some("/"),
                None,
                &resp(200, Some("text/html"), None)
            ),
            RespAction::Pass
        ));
        // allow short-circuits the later cap rule (whitelist)
        assert!(matches!(
            rs.evaluate_response(
                "cdn.example",
                &CatSet::default(),
                Some("/"),
                None,
                &resp(200, Some("application/zip"), Some(99999))
            ),
            RespAction::Pass
        ));
        // cap rule: Content-Length over the limit -> clean block
        assert!(
            matches!(rs.evaluate_response("y.test", &CatSet::default(), Some("/"), None, &resp(200, Some("application/zip"), Some(5000))),
            RespAction::Block { rule } if rule == "cap-zip")
        );
        // under the limit -> passes (rule does not fire)
        assert!(matches!(
            rs.evaluate_response(
                "y.test",
                &CatSet::default(),
                Some("/"),
                None,
                &resp(200, Some("application/zip"), Some(10))
            ),
            RespAction::Pass
        ));
        // unknown length -> streaming cap
        assert!(
            matches!(rs.evaluate_response("y.test", &CatSet::default(), Some("/"), None, &resp(200, Some("application/zip"), None)),
            RespAction::Cap { limit, rule } if limit == 1000 && rule == "cap-zip")
        );
        // status class
        assert!(
            matches!(rs.evaluate_response("flaky.example", &CatSet::default(), Some("/"), None, &resp(503, None, None)),
            RespAction::Block { rule } if rule == "no-5xx")
        );
        assert!(matches!(
            rs.evaluate_response(
                "flaky.example",
                &CatSet::default(),
                Some("/"),
                None,
                &resp(200, None, None)
            ),
            RespAction::Pass
        ));
    }

    #[test]
    fn patterns() {
        assert!(matches("example.com", "example.com"));
        assert!(!matches("example.com", "www.example.com"));
        assert!(matches("*.example.com", "www.example.com"));
        assert!(matches("*.example.com", "a.b.example.com"));
        assert!(!matches("*.example.com", "example.com"));
        assert!(!matches("*.example.com", "badexample.com"));
        assert!(matches("*", "anything"));
    }

    #[test]
    fn first_match_wins() {
        let p = Policy::parse(&in_org(
            r#""version":3,"default":"block""#,
            r#""default":"allow","rules":[
                {"name":"allow-docs","action":"allow","hosts":["docs.Example.com."]},
                {"name":"block-ex","action":"block","hosts":["example.com","*.example.com"]}
            ]"#,
        ))
        .unwrap();
        assert_eq!(p.version, 3);
        assert!(
            p.require_auth,
            "omitted: traffic of no org must authenticate"
        );
        assert!(
            !Policy::parse(r#"{"require_auth":false}"#)
                .unwrap()
                .require_auth
        );
        let rs = &org(&p).ruleset;
        let d = rs.evaluate("docs.example.com", &NOCATS, Req::host_only(), None);
        assert_eq!((d.action, d.rule), (Action::Allow, "allow-docs"));
        let d = rs.evaluate("www.example.com", &NOCATS, Req::host_only(), None);
        assert_eq!((d.action, d.rule), (Action::Block, "block-ex"));
        let d = rs.evaluate("freebsd.org", &NOCATS, Req::host_only(), None);
        assert_eq!((d.action, d.rule), (Action::Allow, "default"));
        assert_eq!(
            p.ruleset
                .evaluate("freebsd.org", &NOCATS, Req::host_only(), None)
                .action,
            Action::Block,
            "top level: its own default"
        );
    }

    #[test]
    fn users_and_identity_rules() {
        let p = Policy::parse(&in_org(
            r#""version":1,"default":"block","require_auth":true"#,
            r#""default":"block",
                "groups":[{"id":"g-eng","name":"eng"},{"id":"g-sales","name":"sales"}],
                "users":[{"id":"u1aaa","name":"alice","groups":["eng"]},
                         {"id":"u2bbb","name":"bob","groups":["sales"]}],
                "rules":[
                  {"name":"eng-github","action":"allow","hosts":["github.com"],"groups":["eng"]},
                  {"name":"bob-only","action":"allow","hosts":["crm.example"],"users":["bob"]},
                  {"name":"everyone","action":"allow","hosts":["*.freebsd.org"]}
                ]"#,
        ))
        .unwrap();
        assert!(p.require_auth);
        let o = org(&p);
        let a = o.user_by_id("u1aaa");
        let b = o.user("bob");
        assert_eq!(a.map(|u| u.name.as_str()), Some("alice"));
        assert!(
            o.user_by_id("alice").is_none(),
            "ids and names are distinct"
        );
        assert!(
            Policy::parse(&in_org(r#""default":"allow""#, r#""users":[{"name":"x"}]"#)).is_err(),
            "id is required"
        );

        let rs = &o.ruleset;
        assert_eq!(
            rs.evaluate("github.com", &NOCATS, Req::host_only(), a).rule,
            "eng-github"
        );
        assert_eq!(
            rs.evaluate("github.com", &NOCATS, Req::host_only(), b).rule,
            "default"
        );
        assert_eq!(
            rs.evaluate("github.com", &NOCATS, Req::host_only(), None)
                .rule,
            "default"
        );
        assert_eq!(
            rs.evaluate("crm.example", &NOCATS, Req::host_only(), b)
                .rule,
            "bob-only"
        );
        assert_eq!(
            rs.evaluate("crm.example", &NOCATS, Req::host_only(), a)
                .action,
            Action::Block
        );
        assert_eq!(
            rs.evaluate("www.freebsd.org", &NOCATS, Req::host_only(), None)
                .rule,
            "everyone"
        );
    }

    /// A block rule fires at its first finding: one that would only fire at
    /// the Nth would have let the first ones out, and is refused.
    #[test]
    fn dlp_block_needs_one_finding() {
        let doc = |a: &str, n: u64| {
            format!(
                r#"{{"default":"allow","dlp_rules":[{{"name":"r","action":"{a}","hosts":["x"],"detectors":["credit_card"],"min_matches":{n}}}]}}"#
            )
        };
        assert!(Policy::parse(&doc("block", 2)).is_err());
        assert!(Policy::parse(&doc("block", 1)).is_ok());
        assert!(Policy::parse(&doc("monitor", 2)).is_ok());
    }

    /// Spellings of one path an origin reads as the same resource are one
    /// path to the rules: requests are evaluated in canonical form
    /// (`uri_origin_path`), patterns are canonical from load on.
    #[test]
    fn path_spellings_are_one_path() {
        let p = Policy::parse(&in_org(
            r#""default":"block""#,
            r#""default":"block",
                "rules":[{"name":"no-advisories","action":"block","hosts":["github.com"],"paths":["/%73ecurity/advisories*"]},
                         {"name":"gh","action":"allow","hosts":["github.com"]},
                         {"name":"public","action":"allow","hosts":["files.example"],"paths":["/public*"]}]"#,
        ))
        .unwrap();
        let rs = &org(&p).ruleset;
        assert_eq!(rs.rules[0].paths, ["/security/advisories*"]);
        let none = H(vec![]);
        for (host, raw, want) in [
            ("github.com", "/security/advisories/", "no-advisories"),
            ("github.com", "//security/advisories/", "no-advisories"),
            ("github.com", "/%73ecurity/advisories/", "no-advisories"),
            ("github.com", "/x/../security/advisories/", "no-advisories"),
            (
                "github.com",
                "/x/%2e%2e/security//advisories",
                "no-advisories",
            ),
            ("github.com", "/security/x", "gh"),
            ("files.example", "/public/a", "public"),
            ("files.example", "/public/../admin", "default"),
            ("files.example", "/public//../admin", "default"),
        ] {
            let path = crate::http::uri_origin_path(&raw.parse().unwrap()).unwrap();
            let d = rs.evaluate(host, &NOCATS, Req::new(Some(&path), "GET", &none), None);
            assert_eq!(d.rule, want, "{host}{raw} (as {path})");
        }
        for bad in ["//a*", "/a//b", "/a/./b", "/a/../b", "/a%2F*"] {
            let doc = format!(
                r#"{{"default":"allow","rules":[{{"name":"r","action":"block","hosts":["x"],"paths":["{bad}"]}}]}}"#
            );
            assert!(Policy::parse(&doc).is_err(), "pattern {bad}");
        }
    }

    /// Transparent TLS without SNI is decided under the destination IP: an
    /// IP in `bypass` is how such a destination is exempted from inspection.
    #[test]
    fn tls_mode_by_address() {
        let p = Policy::parse(
            r#"{"default":"allow","tls_inspection":{"default":"inspect","bypass":["203.0.113.5"]}}"#,
        )
        .unwrap();
        assert_eq!(p.ruleset.tls_mode("203.0.113.5", &NOCATS), TlsMode::Bypass);
        assert_eq!(p.ruleset.tls_mode("203.0.113.6", &NOCATS), TlsMode::Inspect);
    }

    #[test]
    fn paths_and_tls_mode() {
        let p = Policy::parse(&in_org(
            r#""default":"allow""#,
            r#""default":"allow",
                "tls_inspection":{"default":"bypass","inspect":["*.Example.org","example.org"],"bypass":["bank.example.org"]},
                "rules":[{"name":"no-admin","action":"block","hosts":["example.org"],"paths":["/admin*","/login"]}]"#,
        ))
        .unwrap();
        let rs = &org(&p).ruleset;
        let d = rs.evaluate("example.org", &NOCATS, Req::host_only(), None);
        assert_eq!(
            (d.action, d.rule, d.inner),
            (Action::Block, "no-admin", true),
            "without a path: may apply inside (inspect, else block)"
        );
        assert_eq!(
            rs.evaluate("example.org", &NOCATS, Req::path("/admin/users?x=1"), None)
                .rule,
            "no-admin"
        );
        assert_eq!(
            rs.evaluate("example.org", &NOCATS, Req::path("/login?next=/"), None)
                .rule,
            "no-admin"
        );
        assert_eq!(
            rs.evaluate("example.org", &NOCATS, Req::path("/login2"), None)
                .rule,
            "default"
        );
        assert_eq!(
            rs.evaluate("example.org", &NOCATS, Req::path("/"), None)
                .rule,
            "default"
        );
        assert_eq!(rs.tls_mode("www.example.org", &NOCATS), TlsMode::Inspect);
        assert_eq!(
            rs.tls_mode("bank.example.org", &NOCATS),
            TlsMode::Bypass,
            "bypass wins"
        );
        assert_eq!(
            rs.tls_mode("www.freebsd.org", &NOCATS),
            TlsMode::Bypass,
            "default"
        );
        assert_eq!(
            Policy::parse(r#"{"default":"allow"}"#)
                .unwrap()
                .ruleset
                .tls_mode("x", &NOCATS),
            TlsMode::Bypass
        );
    }

    #[test]
    fn devices() {
        let p = Policy::parse(&in_org(
            r#""default":"allow","identity":{"ip_bound":true}"#,
            r#""users":[{"id":"u-alice","name":"alice"}],"devices":[{"ip":"10.1.0.10","user":"alice"}]"#,
        ))
        .unwrap();
        assert_eq!(
            p.device_user("10.1.0.10")
                .map(|(o, u)| (o.id.as_str(), u.name.as_str())),
            Some((TEST_ORG, "alice"))
        );
        assert!(p.device_user("10.1.0.99").is_none());
    }

    /// Same cases as ptctl/internal/policy TestChannels.
    #[test]
    fn channels() {
        let key = format!("{}=", "A".repeat(43));
        let doc = |ip_bound: bool| {
            in_org(
                &format!(
                    r#""default":"allow","identity":{{"ip_bound":{ip_bound}}},"wireguard":{{"endpoint_host":"10.1.0.1"}}"#
                ),
                &format!(
                    r#""wireguard":{{"ifname":"pt1","net":"10.2.0.0/24","port":51830}},
                    "users":[{{"id":"u-alice","name":"alice"}},{{"id":"u-bob","name":"bob"}}],
                    "devices":[{{"ip":"10.2.0.10","user":"alice","wg_key":" {key} "}},{{"ip":"10.1.0.11","user":"bob"}}]"#
                ),
            )
        };
        let p = Policy::parse(&doc(false)).unwrap();
        let og = p.origin_of("10.2.0.10");
        assert_eq!(og.channel("10.2.0.10"), Some(format!("wg:{key}")));
        assert_eq!(
            (og.channel_kind(), og.org.map(|o| o.id.as_str())),
            ("wg", Some(TEST_ORG))
        );
        assert_eq!(p.device_user("10.2.0.10").unwrap().1.name, "alice");
        let og = p.origin_of("10.1.0.11");
        assert!(
            og.channel("10.1.0.11").is_none() && og.org.is_none(),
            "bare-IP device needs ip_bound"
        );
        assert!(p.device_user("10.1.0.11").is_none());
        assert!(p.origin_of("10.1.0.99").channel("10.1.0.99").is_none());
        let p = Policy::parse(&doc(true)).unwrap();
        assert_eq!(
            p.origin_of("10.1.0.11").channel("10.1.0.11").as_deref(),
            Some("ip:10.1.0.11")
        );
        assert_eq!(p.device_user("10.1.0.11").unwrap().1.name, "bob");
        let og = p.origin_of("10.1.0.99");
        assert_eq!(
            (
                og.channel("10.1.0.99").as_deref(),
                og.device.is_none(),
                og.channel_kind()
            ),
            (Some("ip:10.1.0.99"), true, "ip")
        );
        let bad_key = in_org(
            r#""default":"allow""#,
            r#""users":[{"id":"u-a","name":"a"}],"devices":[{"ip":"10.2.0.1","user":"a","wg_key":"abc"}]"#,
        );
        assert!(Policy::parse(&bad_key).is_err());
        assert!(Policy::parse(r#"{"default":"allow","identity":{"ip":true}}"#).is_err());
    }

    /// Same cases as ptctl/internal/policy TestRequire.
    #[test]
    fn require_levels() {
        let p = Policy::parse(&in_org(
            r#""default":"allow""#,
            r#""default":"allow","users":[{"id":"u-alice","name":"alice"}],
                "rules":[{"name":"hr","action":"allow","hosts":["hr.example"],"require":"user"},
                         {"name":"x","action":"block","hosts":["x.example"]}]"#,
        ))
        .unwrap();
        let o = org(&p);
        let d = o
            .ruleset
            .evaluate("hr.example", &NOCATS, Req::host_only(), o.user("alice"));
        assert!(d.require_user);
        assert!(d.unmet(None) && d.unmet(Some(Level::Device)) && !d.unmet(Some(Level::User)));
        assert!(!o
            .ruleset
            .evaluate("x.example", &NOCATS, Req::host_only(), None)
            .unmet(None));
        assert!(
            !o.ruleset
                .evaluate("other", &NOCATS, Req::host_only(), None)
                .require_user
        );
        for bad in [
            r#""rules":[{"name":"r","action":"allow","hosts":["a"],"require":"mfa"}]"#,
            r#""rules":[{"name":"r","action":"block","hosts":["a"],"require":"user"}]"#,
        ] {
            assert!(Policy::parse(&in_org(r#""default":"allow""#, bad)).is_err());
        }
    }

    /// Same cases as ptctl/internal/policy TestOrgs (the parts ptproxy decides).
    #[test]
    fn orgs() {
        let key = |c: char| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode([c as u8; 32])
        };
        let p = Policy::parse(&format!(
            r#"{{"version":1,"default":"block","require_auth":true,
            "rules":[{{"name":"anon-docs","action":"allow","hosts":["docs.example"]}}],
            "orgs":[
             {{"id":"oaaa","name":"Same Name","login_domain":"ACME.example","fib":1,
              "users":[{{"id":"u-alice","name":"alice","groups":["eng"]}},{{"id":"u-bob-a","name":"bob","groups":[]}}],
              "devices":[{{"ip":"10.2.1.2","user":"alice","wg_key":"{a}"}}],
              "sites":[{{"name":"hq","kind":"ip","sources":["10.1.0.0/24"]}},
                       {{"name":"branch","kind":"wg","sources":["10.5.1.0/24"],"ip":"10.2.1.9","wg_key":"{s}"}}],
              "connectors":[{{"name":"dc","ip":"10.2.1.3","wg_key":"{c}","routes":["10.4.0.0/24"]}}],
              "private_apps":[{{"name":"wiki","hosts":["wiki.corp"],"addrs":["10.4.0.10"],"ports":[80],"connector":"dc","mode":"inspect","groups":["eng"]}}],
              "default":"allow",
              "rules":[{{"name":"eng-only","action":"allow","hosts":["git.example"],"groups":["eng"]}},{{"name":"no-git","action":"block","hosts":["git.example"]}}]}},
             {{"id":"obbb","name":"Same Name","login_domain":"beta.example","fib":2,
              "users":[{{"id":"u-bob-b","name":"bob","groups":["eng"]}}],
              "devices":[{{"ip":"10.2.2.2","user":"bob","wg_key":"{b}"}}],
              "connectors":[{{"name":"dc","ip":"10.2.2.3","wg_key":"{d}","routes":["10.4.0.0/24"]}}],
              "private_apps":[{{"name":"wiki","hosts":["wiki.corp"],"addrs":["10.4.0.10"],"ports":[80],"connector":"dc","mode":"inspect"}}]}}]}}"#,
            a = key('A'),
            b = key('B'),
            c = key('C'),
            d = key('D'),
            s = key('S')
        ))
        .unwrap();
        let (a, b) = (p.org("oaaa").unwrap(), p.org("obbb").unwrap());
        // a wg site: its prefixes and its router's tunnel address are the org's, never a user
        for ip in ["10.5.1.77", "10.2.1.9"] {
            let og = p.origin_of(ip);
            assert_eq!(
                (
                    og.org.map(|o| o.id.as_str()),
                    og.site.map(|s| s.name.as_str()),
                    og.channel(ip)
                ),
                (Some("oaaa"), Some("branch"), None),
                "{ip}"
            );
        }
        assert_eq!(a.name, b.name, "names need not be unique");
        assert_eq!(
            p.org_by_login_domain("acme.EXAMPLE.")
                .map(|o| o.id.as_str()),
            Some("oaaa")
        );
        assert_eq!(
            p.user_by_id("u-bob-b")
                .map(|(o, u)| (o.id.as_str(), u.name.as_str())),
            Some(("obbb", "bob"))
        );
        assert_eq!(
            p.resolve_login("bob@beta.example", None)
                .map(|(_, u)| u.id.as_str()),
            Some("u-bob-b")
        );
        assert_eq!(
            p.resolve_login("bob", Some(a)).map(|(_, u)| u.id.as_str()),
            Some("u-bob-a")
        );
        assert!(p.resolve_login("bob", None).is_none());
        assert!(
            p.resolve_login("bob@beta.example", Some(a)).is_none(),
            "the origin's org wins"
        );
        // an id is not a login name, in its own org or another
        assert!(
            p.resolve_login("u-bob-b", Some(b)).is_none()
                && p.resolve_login("u-alice", Some(b)).is_none()
        );
        assert!(p.resolve_login(UNKNOWN_LOGIN, Some(a)).is_none());
        // origins
        let og = p.origin_of("10.2.2.2");
        assert_eq!(
            (og.org.map(|o| o.id.as_str()), og.device.is_some()),
            (Some("obbb"), true)
        );
        let og = p.origin_of("10.1.0.77");
        assert_eq!(
            (
                og.org.map(|o| o.id.as_str()),
                og.site.map(|s| s.name.as_str()),
                og.channel("10.1.0.77")
            ),
            (Some("oaaa"), Some("hq"), None)
        );
        assert!(p.origin_of("192.0.2.1").org.is_none());
        assert!(
            p.origin_of("10.2.1.3").connector.is_some()
                && p.origin_of("10.2.1.3").channel("10.2.1.3").is_none()
        );
        // rulesets
        let alice = a.user("alice");
        assert_eq!(
            p.scope(Some(a))
                .evaluate("git.example", &NOCATS, Req::host_only(), alice)
                .rule,
            "eng-only"
        );
        assert_eq!(
            p.scope(Some(a))
                .evaluate("git.example", &NOCATS, Req::host_only(), None)
                .rule,
            "no-git"
        );
        assert_eq!(
            p.scope(None)
                .evaluate("git.example", &NOCATS, Req::host_only(), None)
                .action,
            Action::Block
        );
        assert_eq!(
            p.scope(None)
                .evaluate("docs.example", &NOCATS, Req::host_only(), None)
                .rule,
            "anon-docs"
        );
        // apps: each org's own; none for traffic of no org
        let d = |o: Option<&Org>, u: Option<&User>| {
            p.evaluate_app(o, "wiki.corp", "tcp", 80, u)
                .map(|d| (d.action, d.rule.to_string()))
        };
        assert_eq!(d(Some(a), alice), Some((Action::Allow, "app:wiki".into())));
        assert_eq!(
            d(Some(a), a.user("bob")),
            Some((Action::Block, "app:wiki".into())),
            "beta's bob is in eng, acme's is not"
        );
        assert_eq!(
            d(Some(b), b.user("bob")),
            Some((Action::Allow, "app:wiki".into()))
        );
        assert_eq!(d(None, None), None, "no org: wiki.corp is just a name");
        assert_eq!(
            p.evaluate_app(None, "10.4.0.10", "tcp", 80, None)
                .map(|d| d.rule),
            Some("private:not-an-app")
        );
        // who, looked up again from logged ids
        let w = Who::lookup(&p, "obbb", "u-bob-b", Some(Level::User));
        assert_eq!(
            (w.org.map(|o| o.id.as_str()), w.user.map(|u| u.id.as_str())),
            (Some("obbb"), Some("u-bob-b"))
        );
        assert!(
            Who::lookup(&p, "oaaa", "u-bob-b", Some(Level::User))
                .user
                .is_none(),
            "a user id of another org"
        );
    }
}

#[cfg(test)]
mod category_tests {
    use super::*;
    use ptcatdb::store::{Budget, CurFile, Current, Db};

    /// A held database with `gambling` and `games` tries (and nothing else).
    fn db(dir: &str) -> (Db, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("ptproxy-cat-{dir}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let v = "0123456789abcdef";
        std::fs::create_dir_all(d.join(v)).unwrap();
        let mut cur = Current {
            version: v.into(),
            ..Default::default()
        };
        for (id, hosts) in [
            ("gambling", vec!["casino.example", "lotto.example"]),
            ("games", vec!["play.example"]),
        ] {
            let mut ks: Vec<Vec<u8>> = hosts
                .iter()
                .map(|h| ptcatdb::host::key(h).unwrap())
                .collect();
            ks.sort();
            let b = ptcatdb::trie::write(|| ks.iter().map(|k| (k.as_slice(), true)));
            std::fs::write(d.join(v).join(format!("{id}.trie")), &b).unwrap();
            cur.categories.insert(
                id.into(),
                CurFile {
                    file: format!("{id}.trie"),
                    sha256: String::new(),
                    bytes: b.len() as u64,
                },
            );
        }
        let db = Db::open(
            &cur,
            &Budget {
                bytes: 1 << 30,
                physmem: 0,
                share: 1,
            },
            |p| std::fs::File::open(d.join(p)),
        )
        .unwrap();
        (db, d)
    }

    fn rules(js: &str) -> Policy {
        Policy::parse(&format!(r#"{{"default":"allow",{js}}}"#)).unwrap()
    }

    #[test]
    fn category_rules_except_and_warn() {
        let (db, dir) = db("rules");
        let p = rules(
            r#""custom_categories":[{"id":"partner","name":"Partner"}],
               "recategorize":[{"hosts":["*.partner.example"],"categories":["partner"]}],
               "site_aliases":[["casino.example","casino.test"]],
               "rules":[
                 {"name":"no-gambling","action":"block","categories":["gambling"],
                  "except":[{"hosts":["lotto.example"]},{"hosts":["casino.test"],"paths":["/help*"]}]},
                 {"name":"warn-games","action":"warn","categories":["games"],"warn_ttl":600},
                 {"name":"partners","action":"block","categories":["partner"],"hosts":["extra.example"]}
               ],
               "tls_inspection":{"default":"inspect","bypass_categories":["gambling"],"inspect":["casino.example"]}"#,
        );
        let rs = &p.ruleset;
        let cats = |h: &str| rs.classify(Some(&db), h);
        let ev = |h: &str, path: Option<&str>| {
            let c = cats(h);
            let d = rs.evaluate(
                h,
                &c,
                Req {
                    path,
                    method: None,
                    headers: None,
                },
                None,
            );
            (d.action, d.rule.to_string(), d.inner)
        };
        assert_eq!(
            ev("www.casino.example", Some("/")),
            (Action::Block, "no-gambling".into(), false)
        );
        assert_eq!(
            ev("lotto.example", None),
            (Action::Allow, "default".into(), false),
            "except without paths: skipped everywhere"
        );
        // alias class: casino.test is casino.example's site; its except has paths
        assert_eq!(
            ev("casino.test", Some("/help/x")),
            (Action::Allow, "default".into(), false)
        );
        assert_eq!(
            ev("casino.test", Some("/play")),
            (Action::Block, "no-gambling".into(), false)
        );
        assert_eq!(
            ev("casino.test", None),
            (Action::Block, "no-gambling".into(), true),
            "connection level: decided inside when inspected"
        );
        assert!(
            ev("casino.example", None).2,
            "an exception written for an alias applies to the same name in the class"
        );
        assert_eq!(
            ev("casino.example", Some("/help")),
            (Action::Allow, "default".into(), false)
        );
        assert!(
            !ev("www.casino.example", None).2,
            "www.casino.test is not casino.test"
        );
        let d = rs.evaluate(
            "play.example",
            &cats("play.example"),
            Req::host_only(),
            None,
        );
        assert_eq!((d.action, d.warn_ttl, d.inner), (Action::Warn, 600, true));
        assert_eq!(
            ev("a.partner.example", None).1,
            "partners",
            "custom category via recategorize"
        );
        assert_eq!(ev("extra.example", None).1, "partners", "hosts still match");
        assert_eq!(ev("plain.example", None).1, "default");
        assert_eq!(rs.category_ids(&cats("casino.test")), ["gambling"]);
        // tls: host lists before categories
        assert_eq!(
            rs.tls_mode("casino.example", &cats("casino.example")),
            TlsMode::Inspect
        );
        assert_eq!(
            rs.tls_mode("lotto.example", &cats("lotto.example")),
            TlsMode::Bypass
        );
        assert_eq!(
            rs.tls_mode("plain.example", &cats("plain.example")),
            TlsMode::Inspect
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_tries_fail_closed_for_block_only() {
        let (db, dir) = db("missing");
        let p = rules(
            r#""rules":[{"name":"warn-social","action":"warn","categories":["social"]},{"name":"no-adult","action":"block","categories":["adult"]}]"#,
        );
        let rs = &p.ruleset;
        let c = rs.classify(Some(&db), "anything.example");
        assert_eq!(c.missing.count_ones(), 2, "social and adult are not held");
        let d = rs.evaluate("anything.example", &c, Req::host_only(), None);
        assert_eq!(
            (d.action, d.rule, d.unavailable),
            (Action::Block, "no-adult", true)
        );
        let c = rs.classify(None, "anything.example");
        assert_eq!(
            rs.evaluate("anything.example", &c, Req::host_only(), None)
                .rule,
            "no-adult"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn response_and_dlp_rules_by_category() {
        let (db, dir) = db("phases");
        let p = rules(
            r#""custom_categories":[{"id":"partner"}],
               "recategorize":[{"hosts":["*.partner.example"],"categories":["partner"]}],
               "response_rules":[
                 {"name":"games-ok","action":"allow","categories":["games"],"content_types":["*"]},
                 {"name":"no-exe","action":"block","categories":["gambling","partner"],"hosts":["dl.example"],"content_types":["application/x-msdownload"]},
                 {"name":"adult-big","action":"block","categories":["adult"],"max_bytes":1000}
               ],
               "dlp_rules":[
                 {"name":"partner-ok","action":"allow","categories":["partner"]},
                 {"name":"social-skip","action":"allow","categories":["social"]},
                 {"name":"gamble-cards","action":"block","categories":["gambling"],"detectors":["credit_card"]},
                 {"name":"secrets","action":"monitor","hosts":["*"],"detectors":["secrets"]}
               ]"#,
        );
        let rs = &p.ruleset;
        assert!(rs.response_by_category && rs.dlp_by_category);
        let resp = |status, ct: Option<&'static str>, cl| Resp {
            status,
            content_type: ct,
            content_length: cl,
        };
        let exe = resp(200, Some("application/x-msdownload"), Some(10));
        let small = resp(200, Some("text/html"), Some(10));
        let big = resp(200, Some("text/html"), Some(5000));
        let rule = |h: &str, r: &Resp| match rs.evaluate_response(
            h,
            &rs.classify(Some(&db), h),
            Some("/"),
            None,
            r,
        ) {
            RespAction::Pass => "pass".to_string(),
            RespAction::Block { rule } | RespAction::Cap { rule, .. } => rule.to_string(),
        };
        assert_eq!(
            rule("www.casino.example", &exe),
            "no-exe",
            "by a predefined category"
        );
        assert_eq!(rule("a.partner.example", &exe), "no-exe", "by a custom one");
        assert_eq!(rule("dl.example", &exe), "no-exe", "hosts still match");
        assert_eq!(rule("plain.example", &exe), "pass");
        assert_eq!(
            rule("play.example", &exe),
            "pass",
            "the games allow comes first"
        );
        // adult is not held: the block applies everywhere (fail-closed), the games allow still wins for games
        assert_eq!(rule("plain.example", &big), "adult-big");
        assert_eq!(
            rule("plain.example", &small),
            "pass",
            "max_bytes still decides"
        );
        assert_eq!(rule("play.example", &big), "pass");
        let dlp = |h: &str| {
            rs.dlp_for(h, &rs.classify(Some(&db), h), "/", Some("POST"), None)
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(dlp("casino.example"), ["gamble-cards", "secrets"]);
        assert_eq!(
            dlp("a.partner.example"),
            Vec::<&str>::new(),
            "a custom-category exemption"
        );
        assert_eq!(
            dlp("plain.example"),
            ["secrets"],
            "social is not held: its exemption does not apply"
        );
        // without the category lookup (an empty set) only hosts and fail-closed blocks count
        assert_eq!(
            rs.dlp_for(
                "casino.example",
                &CatSet::default(),
                "/",
                Some("POST"),
                None
            )
            .len(),
            1
        );
        // a ruleset with no category-scoped phases needs no lookup
        let q = rules(
            r#""response_rules":[{"name":"r","action":"block","hosts":["a"],"status":["5xx"]}],"dlp_rules":[{"name":"d","action":"block","hosts":["a"],"keywords":["k"]}]"#,
        );
        assert!(!q.ruleset.response_by_category && !q.ruleset.dlp_by_category);
        assert_eq!(q.ruleset.wanted, 0);
        assert_ne!(
            rs.wanted & rs.classify(Some(&db), "x").missing,
            0,
            "adult and social are wanted"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_bad_category_policies() {
        for js in [
            r#""rules":[{"name":"x","action":"block","categories":["nope"]}]"#,
            r#""rules":[{"name":"x","action":"block"}]"#,
            r#""rules":[{"name":"x","action":"allow","hosts":["a"],"warn_ttl":600}]"#,
            r#""rules":[{"name":"x","action":"warn","hosts":["a"],"warn_ttl":5}]"#,
            r#""rules":[{"name":"x","action":"block","hosts":["a"],"except":[{"hosts":[]}]}]"#,
            r#""response_rules":[{"name":"x","action":"warn","hosts":["a"],"status":["5xx"]}]"#,
            r#""response_rules":[{"name":"x","action":"block","status":["5xx"]}]"#,
            r#""response_rules":[{"name":"x","action":"block","categories":["nope"],"status":["5xx"]}]"#,
            r#""dlp_rules":[{"name":"x","action":"block","detectors":["secrets"]}]"#,
            r#""dlp_rules":[{"name":"x","action":"block","categories":["nope"],"detectors":["secrets"]}]"#,
            r#""tls_inspection":{"bypass_categories":["nope"]}"#,
            r#""custom_categories":[{"id":"games"}]"#,
        ] {
            assert!(
                Policy::parse(&format!(r#"{{"default":"allow",{js}}}"#)).is_err(),
                "{js}"
            );
        }
        // an org sees the top level's aliases and its own custom categories
        let p = Policy::parse(
            r#"{"default":"allow","site_aliases":[["a.example","b.example"]],
                "orgs":[{"id":"oaaa","custom_categories":[{"id":"mine"}],"recategorize":[{"hosts":["a.example"],"categories":["mine"]}],
                         "rules":[{"name":"r","action":"block","categories":["mine"]}]}]}"#,
        )
        .unwrap();
        let rs = &p.org("oaaa").unwrap().ruleset;
        let c = rs.classify(None, "www.b.example");
        assert_eq!(
            rs.evaluate("www.b.example", &c, Req::host_only(), None)
                .rule,
            "default",
            "recategorize names a.example exactly; www.b is www.a, not it"
        );
        let c = rs.classify(None, "b.example");
        assert_eq!(
            rs.evaluate("b.example", &c, Req::host_only(), None).rule,
            "r",
            "via the global alias class"
        );
    }
}
