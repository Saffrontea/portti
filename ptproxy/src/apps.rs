//! Private Access applications (policy `private_apps`), mirroring
//! ptctl/internal/policy/apps.go.
//!
//! ptproxy's part: HTTP(S) to an app in `inspect` mode is decided by the app's
//! access list (not the general rules), and only then may the broker dial its
//! private address. `direct` apps are never carried by the gateway.

use std::net::Ipv4Addr;

use serde::Deserialize;

use crate::policy::{identity_matches, normalize_host, Action, Decision, User};

#[derive(Deserialize, Debug, Clone)]
pub struct PrivateApp {
    pub name: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    pub addrs: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(default)]
    pub proto: String,
    pub connector: String,
    pub mode: String,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub require: Option<String>,
    /// Rule names for logs, made once at parse time (Decision borrows them).
    #[serde(skip)]
    names: [String; 4], // allow, port, anonymous, direct-only
    #[serde(skip)]
    nets: Vec<(u32, u32)>, // (network, mask)
}

pub(crate) fn parse_prefix(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once('/').unwrap_or((s, "32"));
    let ip: Ipv4Addr = a.trim().parse().ok()?;
    let bits: u32 = b.trim().parse().ok()?;
    if bits > 32 {
        return None;
    }
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    Some((u32::from(ip) & mask, mask))
}

impl PrivateApp {
    pub fn prepare(&mut self) -> Result<(), String> {
        for h in &mut self.hosts {
            *h = normalize_host(h);
        }
        if self.proto.is_empty() {
            self.proto = "tcp".into();
        }
        self.nets = self
            .addrs
            .iter()
            .map(|a| {
                parse_prefix(a)
                    .ok_or_else(|| format!("policy: private app {}: bad addr {a:?}", self.name))
            })
            .collect::<Result<_, _>>()?;
        let n = &self.name;
        self.names = [
            format!("app:{n}"),
            format!("app:{n}:port"),
            format!("app:{n}:anonymous"),
            format!("app:{n}:direct-only"),
        ];
        Ok(())
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        self.nets.iter().any(|(net, mask)| v & mask == *net)
    }

    /// Does `host` (a name or an IPv4 literal) mean this app?
    pub fn matches(&self, host: &str) -> bool {
        let h = normalize_host(host);
        self.hosts.contains(&h) || h.parse::<Ipv4Addr>().is_ok_and(|ip| self.contains(ip))
    }

    /// The single address a name stands for (validated by ptctl: hosts ⇒ one /32).
    pub fn address(&self) -> Option<Ipv4Addr> {
        let (net, mask) = *self.nets.first()?;
        (mask == u32::MAX).then(|| Ipv4Addr::from(net))
    }

    /// This app is what `proto`/`port` at its address is.
    pub fn serves(&self, proto: &str, port: u16) -> bool {
        self.proto == proto && self.ports.contains(&port)
    }

    /// Mirrors Go `AppAllows`. `served`: the connection's proto/port is this
    /// app's (`serves`).
    pub fn decide(&self, served: bool, user: Option<&User>) -> Decision<'_> {
        let require_user = self.require.as_deref() == Some("user");
        let (action, i) = if self.mode != "inspect" {
            (Action::Block, 3)
        } else if !served {
            (Action::Block, 1)
        } else if user.is_none() {
            (Action::Block, 2)
        } else if !identity_matches(&self.users, &self.groups, user) {
            (Action::Block, 0)
        } else {
            (Action::Allow, 0)
        };
        Decision::new(
            action,
            &self.names[i],
            require_user && action == Action::Allow,
        )
    }
}

/// What the broker may dial privately: a host:port that is an `inspect` app's
/// HTTP(S). Returns the address to dial.
pub fn private_target(apps: &[PrivateApp], host: &str, port: u16) -> Option<Ipv4Addr> {
    let h = normalize_host(host);
    for a in apps {
        if a.mode != "inspect"
            || a.proto != "tcp"
            || !a.ports.contains(&port)
            || !(port == 80 || port == 443)
        {
            continue;
        }
        if a.hosts.contains(&h) {
            return a.address();
        }
        if let Ok(ip) = h.parse::<Ipv4Addr>() {
            if a.contains(ip) {
                return Some(ip);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Req;

    /// Same cases as ptctl/internal/policy TestPrivateApps.
    #[test]
    fn private_apps() {
        let p = crate::policy::Policy::parse(
            r#"{"default":"block","orgs":[{"id":"oaaa","name":"Test",
                "groups":[{"id":"g-eng","name":"eng"},{"id":"g-sales","name":"sales"}],
                "users":[{"id":"u-alice","name":"alice","groups":["eng"]},{"id":"u-bob","name":"bob","groups":["sales"]}],
                "private_apps":[
                  {"name":"wiki","hosts":["Wiki.Corp."],"addrs":["10.4.0.10/32"],"ports":[80],"connector":"dc1","mode":"inspect","groups":["eng"],"require":"user"},
                  {"name":"db","addrs":["10.4.0.10/32"],"ports":[5432],"connector":"dc1","mode":"inspect","users":["alice"]},
                  {"name":"files","addrs":["10.4.0.20/32"],"ports":[445],"connector":"dc1","mode":"direct"}]}]}"#,
        )
        .unwrap();
        let o = p.org("oaaa");
        let (alice, bob) = (o.unwrap().user("alice"), o.unwrap().user("bob"));
        let d = |host: &str, port: u16, u: Option<&User>| {
            let d = p.evaluate_app(o, host, "tcp", port, u).expect("an app");
            (d.action, d.rule.to_string(), d.require_user)
        };
        assert_eq!(
            d("wiki.corp", 80, alice),
            (Action::Allow, "app:wiki".into(), true)
        );
        assert_eq!(
            d("10.4.0.10", 80, alice).1,
            "app:wiki",
            "by address: first app with it"
        );
        assert_eq!(
            d("wiki.corp", 80, bob),
            (Action::Block, "app:wiki".into(), false)
        );
        assert_eq!(d("wiki.corp", 81, alice).1, "app:wiki:port");
        assert_eq!(d("wiki.corp", 80, None).1, "app:wiki:anonymous");
        assert_eq!(d("10.4.0.20", 445, alice).1, "app:files:direct-only");
        assert_eq!(
            d("10.4.0.10", 5432, alice),
            (Action::Allow, "app:db".into(), false),
            "shared address: the app serving the port"
        );
        assert_eq!(d("10.4.0.10", 5432, bob).1, "app:db");
        assert_eq!(
            p.evaluate_app(o, "wiki.corp", "udp", 80, alice)
                .map(|d| (d.action, d.rule)),
            Some((Action::Block, "app:wiki:port")),
            "tcp app: not over udp"
        );
        assert!(p.evaluate_app(o, "example.org", "tcp", 80, alice).is_none());
        assert_eq!(d("10.4.0.11", 80, alice).1, "private:not-an-app");
        assert!(
            p.evaluate_app(o, "8.8.8.8", "tcp", 443, alice).is_none(),
            "public literals: general rules"
        );
        // not an app: the general rules decide as before
        assert_eq!(
            p.scope(o)
                .evaluate(
                    "example.org",
                    &crate::policy::CatSet::default(),
                    Req::host_only(),
                    alice
                )
                .rule,
            "default"
        );

        assert_eq!(
            private_target(&o.unwrap().private_apps, "WIKI.corp", 80),
            Some("10.4.0.10".parse().unwrap())
        );
        assert_eq!(
            private_target(&o.unwrap().private_apps, "10.4.0.10", 80),
            Some("10.4.0.10".parse().unwrap())
        );
        assert_eq!(
            private_target(&o.unwrap().private_apps, "10.4.0.10", 5432),
            None,
            "L4 is pf's, not the broker's"
        );
        assert_eq!(
            private_target(&o.unwrap().private_apps, "10.4.0.20", 445),
            None,
            "direct apps never"
        );
        assert_eq!(
            private_target(&o.unwrap().private_apps, "10.4.0.11", 80),
            None
        );
    }
}
