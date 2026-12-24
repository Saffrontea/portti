//! Leaf certificate signing, in a process of its own.
//!
//! The worker parses everything clients and origins send, so it must not
//! hold the gateway CA key: taken over, it would give the key away, and the
//! key signs certificates every client trusts. The signer is the only
//! process that reads `gateway.pem`: forked from root before anything else
//! is opened, it runs as its own account (`--signer-user`; ptagent makes the
//! bundle readable by that group only), with ptrace and core dumps off, in
//! capability mode, holding just the TLS directory and its end of a
//! SOCK_SEQPACKET pair with the worker. It answers three requests and signs
//! nothing it did not build itself:
//!
//! - key: the worker's leaf public key (SPKI DER), once, before anything
//!   else; every leaf is for this key;
//! - status: the current CA (intermediate certificate, not_after), reloading
//!   the bundle when it changed;
//! - leaf: a certificate for one host name or IP address (no wildcard),
//!   serverAuth, at most `LEAF_LIFETIME` and never past the CA.
//!
//! A worker taken over can still get leaves for names of its choice while
//! it runs (it can read what passes through it anyway); it never gets the
//! CA key, and every leaf it got is in the log (`leaf_issued`, by the signer).
//!
//! request:  id u64 LE | op u8 (0 key, 1 status, 2 leaf) | body (SPKI DER / - / host)
//! response: id u64 LE | ok u8 (1 ok, 0 error) | body
//!           ok:    gen u64 LE | not_after i64 LE | inter len u32 LE | inter DER | leaf DER (op 2)
//!           error: utf-8 text

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, PKeyRef, Private, Public};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use serde_json::json;
use tokio::sync::oneshot;

use crate::broker::{recv_msg, send_msg};
use crate::event;

/// A leaf's lifetime at most (and never past the CA).
pub const LEAF_LIFETIME: i64 = 7 * 24 * 3600;
const MAX_MSG: usize = 16 * 1024;
const MAX_HOST: usize = 253;
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

const OP_KEY: u8 = 0;
const OP_STATUS: u8 = 1;
const OP_LEAF: u8 = 2;

fn e<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> String + '_ {
    move |err| format!("{what}: {err}")
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The gateway CA: only ever in the signer.
pub struct Gateway {
    pub inter: X509,
    key: PKey<Private>,
    pub not_after: i64,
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
}

/// What the signer certifies: one DNS name (letters, digits, `-`, `_`,
/// dot-separated labels; no `*`) or one IP address.
pub fn valid_host(h: &str) -> bool {
    if h.parse::<IpAddr>().is_ok() {
        return true;
    }
    !h.is_empty()
        && h.len() <= MAX_HOST
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// A leaf for `host`, for `leaf_key`, signed by `gw`.
pub fn mint(
    gw: &Gateway,
    leaf_key: &PKeyRef<Public>,
    host: &str,
    now: i64,
) -> Result<X509, openssl::error::ErrorStack> {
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
    b.set_pubkey(leaf_key)?;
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

// ---------- signer side ----------

/// The signer's state: the TLS directory, the CA loaded from it, the key.
pub struct Server {
    dir: Option<File>,
    gw: Option<Gateway>,
    /// bumped on every CA (re)load: the worker drops leaves of older ones
    gen: u64,
    mtime: Option<SystemTime>,
    last_err: Option<String>,
    key: Option<PKey<Public>>,
}

impl Server {
    pub fn new(dir: Option<File>) -> Server {
        let mut s = Server {
            dir,
            gw: None,
            gen: 0,
            mtime: None,
            last_err: None,
            key: None,
        };
        if s.dir.is_none() {
            event(
                "tls_ca_unavailable",
                json!({"error": "TLS directory not found at start", "effect": "TLS to inspect is refused (rule ca-unavailable)"}),
            );
        }
        s.reload();
        s
    }

    /// Load the bundle when it changed (or while no CA is usable: a
    /// permission fix does not change mtime). A failed load keeps the CA
    /// there was.
    fn reload(&mut self) {
        let Some(dir) = &self.dir else { return };
        let m = crate::policy_mtime(dir, crate::BUNDLE_NAME);
        let usable = self.gw.as_ref().is_some_and(|g| g.not_after > now_unix());
        if m == self.mtime && usable {
            return;
        }
        self.mtime = m;
        let mut pem = Vec::new();
        let r = crate::open_at(dir, crate::BUNDLE_NAME)
            .and_then(|mut f| f.read_to_end(&mut pem))
            .map_err(|e| format!("gateway.pem: {e}"))
            .and_then(|_| Gateway::from_bundle(&pem));
        pem.fill(0);
        match r {
            Ok(gw) => {
                event(
                    "tls_ca_loaded",
                    json!({"subject": gw.subject, "not_after_unix": gw.not_after}),
                );
                self.gw = Some(gw);
                self.gen += 1;
                self.last_err = None;
            }
            Err(err) => {
                if self.last_err.as_deref() != Some(err.as_str()) {
                    event(
                        "tls_ca_unavailable",
                        json!({"error": err, "effect": "TLS to inspect is refused (rule ca-unavailable)"}),
                    );
                }
                self.last_err = Some(err);
            }
        }
    }

    fn ca(&self) -> Result<(&Gateway, Vec<u8>), String> {
        let gw = self.gw.as_ref().ok_or("no gateway CA")?;
        let mut v = Vec::new();
        v.extend(self.gen.to_le_bytes());
        v.extend(gw.not_after.to_le_bytes());
        let der = gw.inter.to_der().map_err(e("intermediate"))?;
        v.extend((der.len() as u32).to_le_bytes());
        v.extend(der);
        Ok((gw, v))
    }

    /// One request: the reply body, or why not.
    pub fn handle(&mut self, op: u8, body: &[u8]) -> Result<Vec<u8>, String> {
        match op {
            OP_KEY => {
                if self.key.is_some() {
                    return Err("leaf key already registered".into());
                }
                let k = PKey::public_key_from_der(body).map_err(e("leaf key"))?;
                self.key = Some(k);
                Ok(Vec::new())
            }
            OP_STATUS => {
                self.reload();
                Ok(self.ca()?.1)
            }
            OP_LEAF => {
                let key = self.key.as_ref().ok_or("no leaf key registered")?;
                let host = std::str::from_utf8(body).map_err(|_| "host: not utf-8")?;
                if !valid_host(host) {
                    return Err(format!("host {host:?}: not one name or address"));
                }
                let now = now_unix();
                let (gw, mut v) = self.ca()?;
                if gw.not_after <= now {
                    return Err("gateway CA expired".into());
                }
                let leaf = mint(gw, key, host, now).map_err(e("mint leaf"))?;
                let serial = leaf
                    .serial_number()
                    .to_bn()
                    .and_then(|b| b.to_hex_str().map(|s| s.to_string()))
                    .unwrap_or_default();
                event(
                    "leaf_issued",
                    json!({"host": host, "serial": serial, "not_after_unix": (now + LEAF_LIFETIME).min(gw.not_after)}),
                );
                v.extend(leaf.to_der().map_err(e("leaf"))?);
                Ok(v)
            }
            x => Err(format!("unknown op {x}")),
        }
    }
}

/// Answer the worker until it goes away (then exit).
pub fn serve(sock: OwnedFd, mut srv: Server) -> ! {
    let mut buf = vec![0u8; MAX_MSG];
    loop {
        let n = match recv_msg(sock.as_raw_fd(), &mut buf) {
            Ok((0, _)) => std::process::exit(0),
            Ok((n, _)) => n,
            Err(err) => {
                event("signer_recv_failed", json!({"error": err.to_string()}));
                std::process::exit(1);
            }
        };
        if n < 9 {
            continue;
        }
        let id = &buf[..8];
        let mut out = id.to_vec();
        match srv.handle(buf[8], &buf[9..n]) {
            Ok(b) => {
                out.push(1);
                out.extend(b);
            }
            Err(err) => {
                out.push(0);
                out.extend(err.as_bytes());
            }
        }
        if let Err(err) = send_msg(sock.as_raw_fd(), &out, None) {
            event("signer_send_failed", json!({"error": err.to_string()}));
            std::process::exit(1);
        }
    }
}

// ---------- worker side ----------

/// The CA as the worker knows it: no key.
#[derive(Clone)]
pub struct CaInfo {
    pub gen: u64,
    pub not_after: i64,
    pub inter: X509,
}

fn parse_ca(b: &[u8]) -> Result<(CaInfo, &[u8]), String> {
    let bad = || "signer: bad reply".to_string();
    if b.len() < 20 {
        return Err(bad());
    }
    let gen = u64::from_le_bytes(b[..8].try_into().map_err(|_| bad())?);
    let not_after = i64::from_le_bytes(b[8..16].try_into().map_err(|_| bad())?);
    let n = u32::from_le_bytes(b[16..20].try_into().map_err(|_| bad())?) as usize;
    let der = b.get(20..20 + n).ok_or_else(bad)?;
    let inter = X509::from_der(der).map_err(e("signer: intermediate"))?;
    Ok((
        CaInfo {
            gen,
            not_after,
            inter,
        },
        &b[20 + n..],
    ))
}

type Pending = Mutex<HashMap<u64, oneshot::Sender<Result<Vec<u8>, String>>>>;

pub struct Client {
    sock: OwnedFd,
    next: AtomicU64,
    pending: Arc<Pending>,
}

impl Client {
    /// Starts a reader thread; without the signer the worker exits.
    pub fn start(sock: OwnedFd) -> io::Result<Arc<Client>> {
        let pending: Arc<Pending> = Arc::new(Mutex::new(HashMap::new()));
        let reader = sock.try_clone()?;
        let p = pending.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; MAX_MSG];
            loop {
                match recv_msg(reader.as_raw_fd(), &mut buf) {
                    Ok((0, _)) => {
                        event("signer_gone", json!({}));
                        std::process::exit(1);
                    }
                    Ok((n, _)) if n >= 9 => {
                        let id = u64::from_le_bytes(buf[..8].try_into().unwrap());
                        let body = buf[9..n].to_vec();
                        let r = if buf[8] == 1 {
                            Ok(body)
                        } else {
                            Err(format!("signer: {}", String::from_utf8_lossy(&body)))
                        };
                        if let Some(tx) = p.lock().unwrap().remove(&id) {
                            let _ = tx.send(r);
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        event("signer_recv_failed", json!({"error": err.to_string()}));
                        std::process::exit(1);
                    }
                }
            }
        });
        Ok(Arc::new(Client {
            sock,
            next: AtomicU64::new(1),
            pending,
        }))
    }

    fn send(
        &self,
        op: u8,
        body: &[u8],
    ) -> Result<oneshot::Receiver<Result<Vec<u8>, String>>, String> {
        if body.len() > MAX_MSG - 9 {
            return Err("signer: request too long".into());
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let mut m = id.to_le_bytes().to_vec();
        m.push(op);
        m.extend(body);
        if let Err(err) = send_msg(self.sock.as_raw_fd(), &m, None) {
            self.pending.lock().unwrap().remove(&id);
            return Err(format!("signer: {err}"));
        }
        Ok(rx)
    }

    async fn call(&self, op: u8, body: &[u8]) -> Result<Vec<u8>, String> {
        let rx = self.send(op, body)?;
        match tokio::time::timeout(REPLY_TIMEOUT, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("signer: request dropped".into()),
            Err(_) => Err("signer: no reply".into()),
        }
    }

    /// Register the leaf key (once, at start, outside the runtime).
    pub fn register_key(&self, spki: &[u8]) -> Result<(), String> {
        let rx = self.send(OP_KEY, spki)?;
        rx.blocking_recv()
            .map_err(|_| "signer: request dropped".to_string())?
            .map(|_| ())
    }

    /// The current CA (the signer reloads the bundle when it changed).
    pub fn status_blocking(&self) -> Result<CaInfo, String> {
        let rx = self.send(OP_STATUS, &[])?;
        let b = rx
            .blocking_recv()
            .map_err(|_| "signer: request dropped".to_string())??;
        Ok(parse_ca(&b)?.0)
    }

    pub async fn status(&self) -> Result<CaInfo, String> {
        let b = self.call(OP_STATUS, &[]).await?;
        Ok(parse_ca(&b)?.0)
    }

    /// A leaf for `host` and the CA that signed it.
    pub async fn leaf(&self, host: &str) -> Result<(CaInfo, X509), String> {
        let b = self.call(OP_LEAF, host.as_bytes()).await?;
        let (ca, rest) = parse_ca(&b)?;
        let leaf = X509::from_der(rest).map_err(e("signer: leaf"))?;
        Ok((ca, leaf))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::x509::store::X509StoreBuilder;

    fn key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    /// Build a throwaway root + gateway CA bundle in memory.
    pub fn bundle() -> (Vec<u8>, X509) {
        let (rk, ik) = (key(), key());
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

    /// A TLS directory holding a fresh bundle; (dir, its root, path to remove).
    pub fn tls_dir() -> (File, X509, std::path::PathBuf) {
        let (pem, root) = bundle();
        let p = std::env::temp_dir().join(format!(
            "ptproxy-signer-{}-{:x}",
            std::process::id(),
            rand_suffix()
        ));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("gateway.pem"), pem).unwrap();
        (File::open(&p).unwrap(), root, p)
    }

    fn rand_suffix() -> u64 {
        let mut b = [0u8; 8];
        openssl::rand::rand_bytes(&mut b).unwrap();
        u64::from_le_bytes(b)
    }

    fn verify(root: &X509, inter: &X509, leaf: &X509) -> bool {
        let mut sb = X509StoreBuilder::new().unwrap();
        sb.add_cert(root.clone()).unwrap();
        let store = sb.build();
        let mut chain = openssl::stack::Stack::new().unwrap();
        chain.push(inter.clone()).unwrap();
        let mut ctx = openssl::x509::X509StoreContext::new().unwrap();
        ctx.init(&store, leaf, &chain, |c| c.verify_cert()).unwrap()
    }

    #[test]
    fn mint_verifies_against_root() {
        let (pem, root) = bundle();
        let gw = Gateway::from_bundle(&pem).unwrap();
        assert_eq!(gw.subject, "test gw");
        let lk = key();
        let pubk = PKey::public_key_from_der(&lk.public_key_to_der().unwrap()).unwrap();
        let leaf = mint(&gw, &pubk, "www.example.org", now_unix()).unwrap();
        assert!(verify(&root, &gw.inter, &leaf), "leaf must chain to root");
        let san = leaf.subject_alt_names().unwrap();
        assert_eq!(
            san.iter().next().unwrap().dnsname(),
            Some("www.example.org")
        );
        let ipleaf = mint(&gw, &pubk, "192.0.2.1", now_unix()).unwrap();
        assert!(ipleaf
            .subject_alt_names()
            .unwrap()
            .iter()
            .next()
            .unwrap()
            .ipaddress()
            .is_some());
    }

    #[test]
    fn bundle_key_mismatch_rejected() {
        let (pem, _) = bundle();
        let (other, _) = bundle();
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

    /// What a worker can ask the signer for: leaves for one name or address,
    /// for the key it registered first and only that one; no wildcard, no
    /// second key, nothing before a key; never the CA key.
    #[test]
    fn signer_signs_only_what_it_builds() {
        let (dir, root, path) = tls_dir();
        let mut s = Server::new(Some(dir));
        assert!(s.handle(OP_LEAF, b"a.example").is_err(), "no key yet");
        let lk = key();
        s.handle(OP_KEY, &lk.public_key_to_der().unwrap()).unwrap();
        assert!(
            s.handle(OP_KEY, &key().public_key_to_der().unwrap())
                .is_err(),
            "a second key"
        );
        let r = s.handle(OP_LEAF, b"a.example").unwrap();
        let (ca, rest) = parse_ca(&r).unwrap();
        let leaf = X509::from_der(rest).unwrap();
        assert!(verify(&root, &ca.inter, &leaf));
        assert!(
            leaf.public_key().unwrap().public_eq(&lk),
            "for the registered key"
        );
        for bad in [
            "*.example",
            "*",
            "a..example",
            "",
            "a example",
            "a/b",
            "a\0b",
            "a".repeat(64).as_str(),
            format!("{}.x", "a.".repeat(130)).as_str(),
        ] {
            assert!(s.handle(OP_LEAF, bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert!(s.handle(9, b"").is_err());
        // a renewed bundle is picked up on status, with a new generation
        let (pem2, root2) = bundle();
        std::thread::sleep(Duration::from_millis(1100)); // mtime granularity
        std::fs::write(path.join("gateway.pem"), pem2).unwrap();
        let (ca2, _) = parse_ca(&s.handle(OP_STATUS, b"").unwrap()).unwrap();
        assert_eq!(ca2.gen, ca.gen + 1);
        let r2 = s.handle(OP_LEAF, b"a.example").unwrap();
        let (_, rest) = parse_ca(&r2).unwrap();
        assert!(verify(&root2, &ca2.inter, &X509::from_der(rest).unwrap()));
        std::fs::remove_dir_all(path).ok();
    }

    /// The worker's client against a signer on the other end of a pair.
    #[tokio::test(flavor = "multi_thread")]
    async fn client_and_signer_over_a_pair() {
        let (dir, root, path) = tls_dir();
        let (w, s) = crate::broker::socketpair().unwrap();
        std::thread::spawn(move || serve(s, Server::new(Some(dir))));
        let c = Client::start(w).unwrap();
        let lk = key();
        let c2 = c.clone();
        let spki = lk.public_key_to_der().unwrap();
        tokio::task::spawn_blocking(move || c2.register_key(&spki))
            .await
            .unwrap()
            .unwrap();
        let ca = c.status().await.unwrap();
        let (ca2, leaf) = c.leaf("www.example.org").await.unwrap();
        assert_eq!(ca.gen, ca2.gen);
        assert!(verify(&root, &ca.inter, &leaf));
        assert!(c.leaf("*.example.org").await.is_err());
        std::fs::remove_dir_all(path).ok();
    }
}
