//! TLS for inspection, on the base system's OpenSSL.
//!
//! - Gateway CA (intermediate + key) comes from ptagent's bundle.
//! - Leaf certificates are minted per host, signed by the gateway CA, and
//!   cached; all leaves share one in-memory key.
//! - Upstream connections are verified against the system trust store,
//!   loaded into memory before cap_enter (no file access afterwards).

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    select_next_proto, AlpnError, Ssl, SslAcceptor, SslConnector, SslContext, SslMethod, SslVersion,
};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use std::borrow::BorrowMut;
use tokio::net::TcpStream;

/// TLS I/O (socket BIO, KTLS, error classification) is nbtls's job
/// (../../nbtls/nbtls, verified separately); this module only builds the SSL objects.
pub use nbtls::TlsStream;

/// Per-leg TLS settings. client = alice↔ptgw (ptgw is the TLS server),
/// upstream = ptgw↔origin (ptgw is the TLS client).
#[derive(Clone, Copy, Debug)]
pub struct Legs {
    pub client_ktls: nbtls::Ktls,
    pub upstream_ktls: nbtls::Ktls,
    pub client_tls_max: SslVersion,
    pub upstream_tls_max: SslVersion,
}

impl Default for Legs {
    fn default() -> Legs {
        // KTLS only where it cannot be broken by a KeyUpdate (TLS 1.2); TLS 1.3 allowed.
        Legs {
            client_ktls: nbtls::Ktls::Tls12,
            upstream_ktls: nbtls::Ktls::Tls12,
            client_tls_max: SslVersion::TLS1_3,
            upstream_tls_max: SslVersion::TLS1_3,
        }
    }
}

impl Legs {
    pub fn describe(&self) -> serde_json::Value {
        let v = |x: SslVersion| {
            if x == SslVersion::TLS1_2 {
                "1.2"
            } else {
                "1.3"
            }
        };
        serde_json::json!({
            "client": {"ktls": format!("{:?}", self.client_ktls).to_lowercase(), "tls_max": v(self.client_tls_max)},
            "upstream": {"ktls": format!("{:?}", self.upstream_ktls).to_lowercase(), "tls_max": v(self.upstream_tls_max)},
        })
    }
}

pub fn parse_ktls(s: &str) -> Result<nbtls::Ktls, String> {
    match s {
        "off" => Ok(nbtls::Ktls::Off),
        "tls12" => Ok(nbtls::Ktls::Tls12),
        "full" => Ok(nbtls::Ktls::Full),
        v => Err(format!(
            "ktls must be off, tls12 or full (experimental), not {v}"
        )),
    }
}

pub fn parse_tls_max(s: &str) -> Result<SslVersion, String> {
    match s {
        "1.2" => Ok(SslVersion::TLS1_2),
        "1.3" => Ok(SslVersion::TLS1_3),
        v => Err(format!("tls max must be 1.2 or 1.3, not {v}")),
    }
}

const LEAF_LIFETIME: i64 = 7 * 24 * 3600;
const LEAF_CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
const LEAF_CACHE_MAX: usize = 2048;
/// Offered to clients and origins alike, h2 preferred.
const ALPN: &[u8] = b"\x02h2\x08http/1.1";
/// Offered to QUIC clients of inspected hosts.
const H3_ALPN: &[u8] = b"\x02h3";

fn e<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> String + '_ {
    move |err| format!("{what}: {err}")
}

pub struct Gateway {
    inter: X509,
    key: PKey<Private>,
    not_after: i64,
    pub subject: String,
}

impl Gateway {
    /// Bundle = intermediate cert, root cert, PKCS#8 key (as written by ptagent).
    pub fn from_bundle(pem: &[u8]) -> Result<Gateway, String> {
        let certs = X509::stack_from_pem(pem).map_err(e("bundle certs"))?;
        let inter = certs.into_iter().next().ok_or("bundle: no certificate")?;
        let key = PKey::private_key_from_pem(pem).map_err(e("bundle key"))?;
        if !inter.public_key().map_err(e("bundle"))?.public_eq(&key) {
            return Err("bundle: key does not match the gateway certificate".into());
        }
        let epoch = Asn1Time::from_unix(0).map_err(e("time"))?;
        let d = epoch.diff(inter.not_after()).map_err(e("time"))?;
        let not_after = d.days as i64 * 86400 + d.secs as i64;
        let subject = inter
            .subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .and_then(|c| c.data().to_string().ok())
            .unwrap_or_default();
        Ok(Gateway {
            inter,
            key,
            not_after,
            subject,
        })
    }

    pub fn not_after_unix(&self) -> i64 {
        self.not_after
    }
}

/// One minted leaf, as a TCP acceptor and as a QUIC (h3) server context.
#[derive(Clone)]
struct Leaf {
    tcp: Arc<SslAcceptor>,
    quic: SslContext,
}

struct State {
    gw: Option<Arc<Gateway>>,
    leaves: HashMap<String, (Instant, Leaf)>,
}

pub struct Tls {
    legs: Legs,
    leaf_key: PKey<Private>,
    connector: SslConnector,
    /// QUIC (h3) towards origins: TLS 1.3, same trust store, ALPN h3.
    /// None when upstream TLS is capped at 1.2 or h3 upstream is off.
    quic_client: Option<SslContext>,
    state: Mutex<State>,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Tls {
    /// Must run before cap_enter: reads the trust store from `trust_dir`.
    pub fn new(trust_dir: &Path, legs: Legs, upstream_h3: bool) -> Result<(Tls, usize), String> {
        openssl::init();
        let mut certs = Vec::new();
        for ent in std::fs::read_dir(trust_dir).map_err(e(&trust_dir.display().to_string()))? {
            let Ok(ent) = ent else { continue };
            let Ok(pem) = std::fs::read(ent.path()) else {
                continue;
            };
            certs.extend(X509::stack_from_pem(&pem).unwrap_or_default());
        }
        let store = || -> Result<(openssl::x509::store::X509Store, usize), String> {
            let mut st = X509StoreBuilder::new().map_err(e("store"))?;
            let n = certs
                .iter()
                .filter(|c| st.add_cert((*c).clone()).is_ok())
                .count();
            Ok((st.build(), n))
        };
        let (st, n) = store()?;
        if n == 0 {
            return Err(format!(
                "no trusted certificates in {}",
                trust_dir.display()
            ));
        }
        let quic_client = if upstream_h3 && legs.upstream_tls_max == SslVersion::TLS1_3 {
            let mut q = SslContext::builder(SslMethod::tls_client()).map_err(e("quic client"))?;
            q.set_cert_store(store()?.0);
            q.set_min_proto_version(Some(SslVersion::TLS1_3))
                .map_err(e("quic client"))?;
            q.set_verify(openssl::ssl::SslVerifyMode::PEER);
            q.set_alpn_protos(H3_ALPN).map_err(e("quic client"))?;
            Some(q.build())
        } else {
            None
        };
        let mut b = SslConnector::builder(SslMethod::tls_client()).map_err(e("connector"))?;
        b.set_cert_store(st);
        b.set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(e("connector"))?;
        b.set_max_proto_version(Some(legs.upstream_tls_max))
            .map_err(e("connector"))?;
        b.set_alpn_protos(ALPN).map_err(e("connector"))?;
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(e("leaf key"))?;
        let leaf_key = PKey::from_ec_key(EcKey::generate(&group).map_err(e("leaf key"))?)
            .map_err(e("leaf key"))?;
        let tls = Tls {
            legs,
            leaf_key,
            connector: b.build(),
            quic_client,
            state: Mutex::new(State {
                gw: None,
                leaves: HashMap::new(),
            }),
        };
        Ok((tls, n))
    }

    pub fn set_gateway(&self, gw: Gateway) {
        let mut st = self.state.lock().unwrap();
        st.gw = Some(Arc::new(gw));
        st.leaves.clear(); // minted by the previous CA
    }

    pub fn ready(&self) -> bool {
        self.state
            .lock()
            .unwrap()
            .gw
            .as_ref()
            .is_some_and(|g| g.not_after > now_unix())
    }

    /// Acceptor presenting a leaf for `host` (cached).
    pub fn acceptor(&self, host: &str) -> Result<Arc<SslAcceptor>, String> {
        Ok(self.leaf(host)?.tcp)
    }

    /// TLS context for an inspected QUIC connection (TLS 1.3, ALPN h3),
    /// presenting the same leaf for `host` as TCP does (cached).
    pub fn quic_context(&self, host: &str) -> Result<SslContext, String> {
        Ok(self.leaf(host)?.quic)
    }

    fn leaf(&self, host: &str) -> Result<Leaf, String> {
        let gw = {
            let st = self.state.lock().unwrap();
            if let Some((t, l)) = st.leaves.get(host) {
                if t.elapsed() < LEAF_CACHE_TTL {
                    return Ok(l.clone());
                }
            }
            st.gw.clone().ok_or("no gateway CA")?
        };
        let leaf = self.mint(&gw, host).map_err(e("mint leaf"))?;
        let mut b =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).map_err(e("acceptor"))?;
        b.set_private_key(&self.leaf_key).map_err(e("acceptor"))?;
        b.set_certificate(&leaf).map_err(e("acceptor"))?;
        b.add_extra_chain_cert(gw.inter.clone())
            .map_err(e("acceptor"))?;
        b.check_private_key().map_err(e("acceptor"))?;
        b.set_alpn_select_callback(|_, client| {
            select_next_proto(ALPN, client).ok_or(AlpnError::NOACK)
        });
        b.set_max_proto_version(Some(self.legs.client_tls_max))
            .map_err(e("acceptor"))?;
        let tcp = Arc::new(b.build());
        let mut q = SslContext::builder(SslMethod::tls_server()).map_err(e("quic context"))?;
        q.set_min_proto_version(Some(SslVersion::TLS1_3))
            .map_err(e("quic context"))?;
        q.set_private_key(&self.leaf_key)
            .map_err(e("quic context"))?;
        q.set_certificate(&leaf).map_err(e("quic context"))?;
        q.add_extra_chain_cert(gw.inter.clone())
            .map_err(e("quic context"))?;
        q.check_private_key().map_err(e("quic context"))?;
        q.set_alpn_select_callback(|_, client| {
            select_next_proto(H3_ALPN, client).ok_or(AlpnError::NOACK)
        });
        let l = Leaf {
            tcp,
            quic: q.build(),
        };
        let mut st = self.state.lock().unwrap();
        if st.leaves.len() >= LEAF_CACHE_MAX {
            st.leaves.clear();
        }
        st.leaves
            .insert(host.to_string(), (Instant::now(), l.clone()));
        Ok(l)
    }

    fn mint(&self, gw: &Gateway, host: &str) -> Result<X509, openssl::error::ErrorStack> {
        let now = now_unix();
        let mut b = X509Builder::new()?;
        b.set_version(2)?;
        let mut serial = BigNum::new()?;
        serial.rand(127, MsbOption::MAYBE_ZERO, false)?;
        let serial = serial.to_asn1_integer()?;
        b.set_serial_number(&serial)?;
        let mut name = X509NameBuilder::new()?;
        name.append_entry_by_text("O", "portti inspected")?;
        if host.len() <= 64 {
            name.append_entry_by_text("CN", host)?;
        }
        let name = name.build();
        b.set_subject_name(&name)?;
        b.set_issuer_name(gw.inter.subject_name())?;
        b.set_pubkey(&self.leaf_key)?;
        let not_before = Asn1Time::from_unix(now - 3600)?;
        let not_after = Asn1Time::from_unix((now + LEAF_LIFETIME).min(gw.not_after))?;
        b.set_not_before(&not_before)?;
        b.set_not_after(&not_after)?;
        b.append_extension(BasicConstraints::new().critical().build()?)?;
        b.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
        b.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
        let san = {
            let ctx = b.x509v3_context(Some(&gw.inter), None);
            let mut s = SubjectAlternativeName::new();
            if host.parse::<IpAddr>().is_ok() {
                s.ip(host);
            } else {
                s.dns(host);
            }
            s.build(&ctx)?
        };
        b.append_extension(san)?;
        let ski = SubjectKeyIdentifier::new().build(&b.x509v3_context(Some(&gw.inter), None))?;
        b.append_extension(ski)?;
        let aki = AuthorityKeyIdentifier::new()
            .keyid(false)
            .build(&b.x509v3_context(Some(&gw.inter), None))?;
        b.append_extension(aki)?;
        b.sign(&gw.key, MessageDigest::sha256())?;
        Ok(b.build())
    }

    /// TLS context for QUIC (h3) to origins; nbtls-quinn sets SNI and the
    /// hostname check per connection. None: h3 upstream is not used.
    pub fn quic_client(&self) -> Option<SslContext> {
        self.quic_client.clone()
    }

    /// TLS to the origin with SNI + hostname verification.
    pub async fn connect(
        &self,
        tcp: TcpStream,
        host: &str,
    ) -> Result<TlsStream<TcpStream>, String> {
        let ssl = self
            .connector
            .configure()
            .and_then(|c| c.into_ssl(host))
            .map_err(e("upstream ssl"))?;
        // nbtls's error text carries OpenSSL's reason, e.g. "certificate verify failed"
        TlsStream::connect(ssl, tcp, self.legs.upstream_ktls)
            .await
            .map_err(|err| format!("upstream TLS handshake: {err}"))
    }

    /// Server-side TLS handshake with a client, presenting a leaf for `host`.
    pub async fn accept<T>(&self, host: &str, tcp: T) -> Result<TlsStream<T>, String>
    where
        T: BorrowMut<TcpStream> + Unpin,
    {
        let acceptor = self.acceptor(host)?;
        let ssl = Ssl::new(acceptor.context()).map_err(e("client ssl"))?;
        match tokio::time::timeout(
            Duration::from_secs(10),
            TlsStream::accept(ssl, tcp, self.legs.client_ktls),
        )
        .await
        {
            Err(_) => Err("client TLS handshake timeout".into()),
            Ok(Err(err)) => Err(format!(
                "client TLS handshake: {err} (does the client trust portti Root CA?)"
            )),
            Ok(Ok(s)) => Ok(s),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a throwaway root + gateway CA bundle in memory.
    fn bundle() -> (Vec<u8>, X509) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let mk_key = || PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let (rk, ik) = (mk_key(), mk_key());
        let name = |cn: &str| {
            let mut n = X509NameBuilder::new().unwrap();
            n.append_entry_by_text("CN", cn).unwrap();
            n.build()
        };
        let ca = |subject: &str,
                  issuer: &openssl::x509::X509NameRef,
                  pubk: &PKey<Private>,
                  signk: &PKey<Private>| {
            let mut b = X509Builder::new().unwrap();
            b.set_version(2).unwrap();
            b.set_subject_name(&name(subject)).unwrap();
            b.set_issuer_name(issuer).unwrap();
            b.set_pubkey(pubk).unwrap();
            b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
                .unwrap();
            b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            b.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
                .unwrap();
            b.sign(signk, MessageDigest::sha256()).unwrap();
            b.build()
        };
        let root = ca("test root", &name("test root"), &rk, &rk);
        let inter = ca("test gw", root.subject_name(), &ik, &rk);
        let mut pem = inter.to_pem().unwrap();
        pem.extend(root.to_pem().unwrap());
        pem.extend(ik.private_key_to_pem_pkcs8().unwrap());
        (pem, root)
    }

    #[test]
    fn mint_verifies_against_root() {
        let (pem, root) = bundle();
        let gw = Gateway::from_bundle(&pem).unwrap();
        assert_eq!(gw.subject, "test gw");
        let dir = std::env::temp_dir().join(format!("ptproxy-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("root.pem"), root.to_pem().unwrap()).unwrap();
        let (tls, n) = Tls::new(&dir, Legs::default(), true).unwrap();
        assert_eq!(n, 1);
        let leaf = tls.mint(&gw, "www.example.org").unwrap();
        // verify leaf -> gateway -> root
        let mut sb = X509StoreBuilder::new().unwrap();
        sb.add_cert(root).unwrap();
        let store = sb.build();
        let mut chain = openssl::stack::Stack::new().unwrap();
        chain.push(gw.inter.clone()).unwrap();
        let mut ctx = openssl::x509::X509StoreContext::new().unwrap();
        let ok = ctx
            .init(&store, &leaf, &chain, |c| c.verify_cert())
            .unwrap();
        assert!(ok, "leaf must chain to root");
        let san = leaf.subject_alt_names().unwrap();
        assert_eq!(
            san.iter().next().unwrap().dnsname(),
            Some("www.example.org")
        );
        // ip leaf
        let ipleaf = tls.mint(&gw, "192.0.2.1").unwrap();
        assert!(ipleaf
            .subject_alt_names()
            .unwrap()
            .iter()
            .next()
            .unwrap()
            .ipaddress()
            .is_some());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn bundle_key_mismatch_rejected() {
        let (pem, _) = bundle();
        let (other, _) = bundle();
        // certs from one bundle, key from another
        let mut mixed: Vec<u8> = Vec::new();
        for c in X509::stack_from_pem(&pem).unwrap() {
            mixed.extend(c.to_pem().unwrap());
        }
        mixed.extend(
            PKey::private_key_from_pem(&other)
                .unwrap()
                .private_key_to_pem_pkcs8()
                .unwrap(),
        );
        assert!(Gateway::from_bundle(&mixed).is_err());
    }
}
