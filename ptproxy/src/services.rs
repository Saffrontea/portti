//! Services file (`--services FILE`): internal routes and the login portal.
//!
//! Read once by root before the fork, so both halves get the same view:
//! the broker learns which internal names it may dial, the worker learns
//! which route reaches ptauth and the gateway token to present there, and
//! which route reaches the org plane (ptorg: enrollments, direct
//! configuration) with the gateway's agent token there.
//!
//! ```json
//! {
//!   "routes": {
//!     "ptauth": {"host": "ptauth.portti.internal", "port": 8443},
//!     "ptorg": {"host": "ptorg.portti.internal", "port": 8090}
//!   },
//!   "auth": {
//!     "route": "ptauth",
//!     "token_file": "/usr/local/etc/ptproxy/ptauth.token",
//!     "portal_host": "login.portti",
//!     "org_route": "ptorg",
//!     "org_token_file": "/usr/local/etc/ptagent/ptorg.token"
//!   }
//! }
//! ```
//!
//! A route is the only way to reach a non-public address: the worker asks
//! the broker for it *by route name* (never by host), the broker resolves the
//! route's host name (DNS on the gateway) and connects to its fixed port.
//! Client-driven dials never consult routes and keep the public-only floor.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::policy::normalize_host;

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub host: String,
    pub port: u16,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub route: String,
    pub token_file: String,
    pub portal_host: String,
    /// Route to the org plane (ptorg): the portal relays device enrollment
    /// (`/v1/enroll`) and devices' direct configuration there.
    #[serde(default)]
    pub org_route: Option<String>,
    /// ptorg's agent token (the gateway's own credential there): the portal
    /// relays a device's direct configuration request with it, vouching for
    /// the requester's channel.
    #[serde(default)]
    pub org_token_file: Option<String>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Services {
    #[serde(default)]
    pub routes: BTreeMap<String, Route>,
    #[serde(default)]
    pub auth: Option<AuthConfig>,
}

/// Auth settings with the token already read (the worker cannot open files).
#[derive(Debug, Clone)]
pub struct AuthSettings {
    pub route: String,
    pub token: String,
    pub portal_host: String,
    pub org_route: Option<String>,
    pub org_token: Option<String>,
}

fn valid_route_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

impl Services {
    pub fn parse(s: &str) -> Result<Services, String> {
        let mut sv: Services = serde_json::from_str(s).map_err(|e| format!("services: {e}"))?;
        for (name, r) in sv.routes.iter_mut() {
            if !valid_route_name(name) {
                return Err(format!("services: route name {name:?}: use [a-z0-9_-]"));
            }
            r.host = normalize_host(&r.host);
            if r.host.is_empty() || r.host.contains('*') {
                return Err(format!("services: route {name}: bad host"));
            }
            if r.port == 0 {
                return Err(format!("services: route {name}: port must be 1-65535"));
            }
        }
        if let Some(a) = &mut sv.auth {
            if !sv.routes.contains_key(&a.route) {
                return Err(format!(
                    "services: auth.route {:?} is not a defined route",
                    a.route
                ));
            }
            if let Some(r) = &a.org_route {
                if !sv.routes.contains_key(r) {
                    return Err(format!(
                        "services: auth.org_route {r:?} is not a defined route"
                    ));
                }
            }
            a.portal_host = normalize_host(&a.portal_host);
            if a.portal_host.is_empty() || a.portal_host.contains('*') {
                return Err("services: auth.portal_host: bad host".into());
            }
        }
        Ok(sv)
    }

    pub fn load(path: &Path) -> Result<Services, String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Services::parse(&s)
    }

    pub fn auth_settings(&self) -> Result<Option<AuthSettings>, String> {
        let Some(a) = &self.auth else { return Ok(None) };
        let tok =
            std::fs::read_to_string(&a.token_file).map_err(|e| format!("{}: {e}", a.token_file))?;
        let token = tok.trim().to_string();
        if token.len() < 16 || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!(
                "{}: token must be >= 16 printable chars",
                a.token_file
            ));
        }
        let org_token = match &a.org_token_file {
            Some(f) => Some(
                std::fs::read_to_string(f)
                    .map_err(|e| format!("{f}: {e}"))?
                    .trim()
                    .to_string(),
            ),
            None => None,
        };
        Ok(Some(AuthSettings {
            route: a.route.clone(),
            token,
            portal_host: a.portal_host.clone(),
            org_route: a.org_route.clone(),
            org_token,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        let s = Services::parse(
            r#"{"routes":{"ptauth":{"host":"PtAuth.Portti.Internal.","port":8443}},
                "auth":{"route":"ptauth","token_file":"/x","portal_host":"Login.Portti"}}"#,
        )
        .unwrap();
        assert_eq!(
            s.routes["ptauth"],
            Route {
                host: "ptauth.portti.internal".into(),
                port: 8443
            }
        );
        assert_eq!(s.auth.unwrap().portal_host, "login.portti");
        assert!(Services::parse("{}").unwrap().routes.is_empty());
        for bad in [
            r#"{"routes":{"Bad Name":{"host":"a","port":1}}}"#,
            r#"{"routes":{"a":{"host":"*.x","port":1}}}"#,
            r#"{"routes":{"a":{"host":"x","port":0}}}"#,
            r#"{"routes":{"a":{"host":"x","port":1,"tls":true}}}"#,
            r#"{"auth":{"route":"nope","token_file":"/x","portal_host":"login.portti"}}"#,
            r#"{"routes":{"a":{"host":"x","port":1}},"auth":{"route":"a","token_file":"/x","portal_host":"l","org_route":"nope"}}"#,
        ] {
            assert!(Services::parse(bad).is_err(), "{bad}");
        }
    }
}
