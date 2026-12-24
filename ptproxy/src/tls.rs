//! TLS for inspection, on the base system's OpenSSL.
//!
//! - Leaf certificates come from the signer process (signer.rs), which alone
//!   holds the gateway CA key; here: the intermediate certificate it reports,
//!   the leaves per host (cached), and the one in-memory key they all share.
//! - Upstream connections are verified against the system trust store,
//!   loaded into memory before cap_enter (no file access afterwards).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    select_next_proto, AlpnError, Ssl, SslAcceptor, SslConnector, SslContext, SslMethod, SslVersion,
};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::X509;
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

const LEAF_CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
const LEAF_CACHE_MAX: usize = 2048;
/// Offered to clients and origins alike, h2 preferred.
const ALPN: &[u8] = b"\x02h2\x08http/1.1";
/// Offered to QUIC clients of inspected hosts.
const H3_ALPN: &[u8] = b"\x02h3";

fn e<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> String + '_ {
    move |err| format!("{what}: {err}")
}

/// One minted leaf, as a TCP acceptor and as a QUIC (h3) server context.
#[derive(Clone)]
struct Leaf {
    tcp: Arc<SslAcceptor>,
    quic: SslContext,
}

struct State {
    ca: Option<crate::signer::CaInfo>,
    leaves: HashMap<String, (Instant, Leaf)>,
}

pub struct Tls {
    legs: Legs,
    leaf_key: PKey<Private>,
    signer: Arc<crate::signer::Client>,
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
    pub fn new(
        trust_dir: &Path,
        legs: Legs,
        upstream_h3: bool,
        signer: Arc<crate::signer::Client>,
    ) -> Result<(Tls, usize), String> {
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
            signer,
            connector: b.build(),
            quic_client,
            state: Mutex::new(State {
                ca: None,
                leaves: HashMap::new(),
            }),
        };
        Ok((tls, n))
    }

    /// The leaf key, for the signer (registered once, at start).
    pub fn leaf_spki(&self) -> Result<Vec<u8>, String> {
        self.leaf_key.public_key_to_der().map_err(e("leaf key"))
    }

    /// The CA the signer reports; leaves of an older one are dropped.
    pub fn set_ca(&self, ca: crate::signer::CaInfo) {
        let mut st = self.state.lock().unwrap();
        if st.ca.as_ref().map(|c| c.gen) != Some(ca.gen) {
            st.leaves.clear(); // minted by the previous CA
        }
        st.ca = Some(ca);
    }

    pub fn ready(&self) -> bool {
        self.state
            .lock()
            .unwrap()
            .ca
            .as_ref()
            .is_some_and(|c| c.not_after > now_unix())
    }

    /// Acceptor presenting a leaf for `host` (cached).
    pub async fn acceptor(&self, host: &str) -> Result<Arc<SslAcceptor>, String> {
        Ok(self.leaf(host).await?.tcp)
    }

    /// TLS context for an inspected QUIC connection (TLS 1.3, ALPN h3),
    /// presenting the same leaf for `host` as TCP does (cached).
    pub async fn quic_context(&self, host: &str) -> Result<SslContext, String> {
        Ok(self.leaf(host).await?.quic)
    }

    async fn leaf(&self, host: &str) -> Result<Leaf, String> {
        {
            let st = self.state.lock().unwrap();
            if let Some((t, l)) = st.leaves.get(host) {
                if t.elapsed() < LEAF_CACHE_TTL {
                    return Ok(l.clone());
                }
            }
            if st.ca.is_none() {
                return Err("no gateway CA".into());
            }
        }
        let (ca, leaf) = self.signer.leaf(host).await?;
        let mut b =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).map_err(e("acceptor"))?;
        b.set_private_key(&self.leaf_key).map_err(e("acceptor"))?;
        b.set_certificate(&leaf).map_err(e("acceptor"))?;
        b.add_extra_chain_cert(ca.inter.clone())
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
        q.add_extra_chain_cert(ca.inter.clone())
            .map_err(e("quic context"))?;
        q.check_private_key().map_err(e("quic context"))?;
        q.set_alpn_select_callback(|_, client| {
            select_next_proto(H3_ALPN, client).ok_or(AlpnError::NOACK)
        });
        let l = Leaf {
            tcp,
            quic: q.build(),
        };
        self.set_ca(ca);
        let mut st = self.state.lock().unwrap();
        if st.leaves.len() >= LEAF_CACHE_MAX {
            st.leaves.clear();
        }
        st.leaves
            .insert(host.to_string(), (Instant::now(), l.clone()));
        Ok(l)
    }

    /// TLS context for QUIC (h3) to origins; nbtls-quinn sets SNI and the
    /// hostname check per connection. None: h3 upstream is not used.
    pub fn quic_client(&self) -> Option<SslContext> {
        self.quic_client.clone()
    }

    /// TLS to the origin with SNI + hostname verification.
    /// `h1_only`: offer only http/1.1 (an HTTP/1.1 Upgrade, e.g. WebSocket).
    pub async fn connect(
        &self,
        tcp: TcpStream,
        host: &str,
        h1_only: bool,
    ) -> Result<TlsStream<TcpStream>, String> {
        let ssl = self
            .connector
            .configure()
            .and_then(|mut c| {
                if h1_only {
                    c.set_alpn_protos(b"\x08http/1.1")?;
                }
                c.into_ssl(host)
            })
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
        let acceptor = self.acceptor(host).await?;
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
