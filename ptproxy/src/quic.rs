//! Transparent QUIC (UDP/443, pf `rdr`): policy from the SNI of the client's
//! Initial packets, then either relay the flow as is or drop it.
//!
//! The Initial packets are protected with keys anyone can derive from the
//! connection ID on the wire (RFC 9001 §5.2), so the ClientHello can be read
//! without taking part in the connection: nbtls `initial_open` removes the
//! protection on a copy, the CRYPTO frames are reassembled (a post-quantum
//! ClientHello spans two packets, and clients reorder frames on purpose),
//! and the SNI decides as for TLS over TCP. The datagrams themselves are
//! forwarded untouched.
//!
//! - bypass, allowed: relay the flow (one UDP socket towards the origin
//!   resolved from the SNI, one connected back to the client: see broker.rs).
//! - inspected host: ptproxy is the client's HTTP/3 server (quic_inspect.rs); each
//!   request is evaluated like one over TCP.
//! - bypass, blocked or login needed; unregistered without the portal; the
//!   portal's own name: drop. Browsers then use TCP.
//!
//! Records (LOGGING.md): a relayed flow writes `flow` `open` as soon as it is
//! decided and `close` when it goes idle; a dropped one is `flow` `refused`;
//! an inspected one is a `conn` with its requests. A flow is one client address. It carries one connection: a client Initial
//! with a connection ID that is neither the first one nor one the server gave
//! is dropped, so a decided flow cannot start a second connection with
//! another SNI towards the same origin.

use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nbtls::quic::{self, Version};
use nbtls::Role;
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::policy::{Action, Req, TlsMode};
use crate::{event, natlook, sni, Access, Ctx};

/// RFC 9000 §14.1: a client's datagrams carrying Initial packets are at least this long.
const MIN_INITIAL_DATAGRAM: usize = 1200;
const MAX_DATAGRAM: usize = 65535;
/// Most CRYPTO bytes taken for a ClientHello.
const MAX_HELLO: usize = 16 * 1024;
/// Datagrams held while the ClientHello is incomplete.
const MAX_PENDING: usize = 16;
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// No datagram in either direction for this long ends a relayed flow (its
/// record is written when it is decided, and again when it ends).
const IDLE: Duration = Duration::from_secs(60);
/// A dropped flow's later datagrams are dropped without a look for this long.
const TOMBSTONE: Duration = Duration::from_secs(30);
const MAX_FLOWS: usize = 4096;
const QUEUE: usize = 64;

// ---------- wire ----------

fn varint(b: &mut &[u8]) -> Option<u64> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for &x in &b[1..len] {
        v = v << 8 | x as u64;
    }
    *b = &b[len..];
    Some(v)
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if b.len() < n {
        return None;
    }
    let (h, t) = b.split_at(n);
    *b = t;
    Some(h)
}

/// Connection IDs of a long-header packet: (version, dcid, scid).
fn long_header(p: &[u8]) -> Option<(u32, &[u8], &[u8])> {
    let mut b = p;
    if take(&mut b, 1)?[0] & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
    let dl = take(&mut b, 1)?[0] as usize;
    let dcid = take(&mut b, dl).filter(|_| dl <= 20)?;
    let sl = take(&mut b, 1)?[0] as usize;
    let scid = take(&mut b, sl).filter(|_| sl <= 20)?;
    Some((version, dcid, scid))
}

/// A QUIC v1 Initial (long header, type 0).
fn is_initial(p: &[u8]) -> bool {
    p.first().is_some_and(|b| b & 0xf0 == 0xc0) && long_header(p).is_some_and(|(v, ..)| v == 1)
}

/// The CRYPTO stream of the Initial packets, as far as the ClientHello goes.
/// Bytes sent twice must be the same: otherwise what is checked here and
/// what the server reads could differ.
#[derive(Default)]
pub struct Crypto {
    buf: Vec<u8>,
    have: Vec<bool>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    Incomplete,
    /// The whole ClientHello was seen (None: it is not one, or too large).
    Done(Option<sni::ClientHello>),
}

impl Crypto {
    fn add(&mut self, off: u64, data: &[u8]) -> Result<(), &'static str> {
        let end = off
            .checked_add(data.len() as u64)
            .filter(|&e| e <= MAX_HELLO as u64)
            .ok_or("ClientHello too large")? as usize;
        let off = off as usize;
        if self.buf.len() < end {
            self.buf.resize(end, 0);
            self.have.resize(end, false);
        }
        for (i, &d) in data.iter().enumerate() {
            let j = off + i;
            if self.have[j] && self.buf[j] != d {
                return Err("CRYPTO data differs from an earlier copy");
            }
            self.buf[j] = d;
            self.have[j] = true;
        }
        Ok(())
    }

    pub fn hello(&self) -> Hello {
        let prefix = self.have.iter().take_while(|&&h| h).count();
        let b = &self.buf[..prefix];
        if b.first().is_some_and(|&t| t != 0x01) {
            return Hello::Done(None); // not a ClientHello
        }
        if b.len() < 4 {
            return Hello::Incomplete;
        }
        let total = 4 + u32::from_be_bytes([0, b[1], b[2], b[3]]) as usize;
        if total > MAX_HELLO {
            return Hello::Done(None);
        }
        if b.len() < total {
            return Hello::Incomplete;
        }
        Hello::Done(sni::parse_handshake(&b[..total]))
    }

    /// Frames of a decrypted client Initial payload (RFC 9000 §17.2.2: only
    /// these are allowed there).
    fn frames(&mut self, mut p: &[u8]) -> Result<(), &'static str> {
        const BAD: &str = "malformed Initial frame";
        while let Some(&t) = p.first() {
            p = &p[1..];
            match t {
                0x00 | 0x01 => {} // PADDING, PING
                0x02 | 0x03 => {
                    // ACK: largest, delay, range count, first range, ranges, [ECN counts]
                    let (_, _, n) = (
                        varint(&mut p).ok_or(BAD)?,
                        varint(&mut p).ok_or(BAD)?,
                        varint(&mut p).ok_or(BAD)?,
                    );
                    varint(&mut p).ok_or(BAD)?;
                    for _ in 0..n {
                        varint(&mut p).ok_or(BAD)?;
                        varint(&mut p).ok_or(BAD)?;
                    }
                    if t == 0x03 {
                        for _ in 0..3 {
                            varint(&mut p).ok_or(BAD)?;
                        }
                    }
                }
                0x06 => {
                    let off = varint(&mut p).ok_or(BAD)?;
                    let len = varint(&mut p).ok_or(BAD)?;
                    let data = take(&mut p, usize::try_from(len).map_err(|_| BAD)?).ok_or(BAD)?;
                    self.add(off, data)?;
                }
                0x1c => return Err("client closed the connection"),
                _ => return Err("frame not allowed in an Initial packet"),
            }
        }
        Ok(())
    }

    /// The client Initial packets of one datagram for connection `dcid`
    /// (coalesced packets of other types are skipped). A packet that does not
    /// open is ignored: anyone can send one from a spoofed address.
    pub fn absorb(&mut self, dgram: &[u8], dcid: &[u8]) -> Result<(), &'static str> {
        let mut copy = dgram.to_vec();
        let mut off = 0;
        while off < copy.len()
            && is_initial(&copy[off..])
            && long_header(&copy[off..]).is_some_and(|(_, d, _)| d == dcid)
        {
            match quic::initial_open(Version::V1, Some(dcid), Role::Client, &mut copy[off..]) {
                Ok(i) => {
                    let (a, b) = (off + i.payload.start, off + i.payload.end);
                    self.frames(&copy[a..b])?;
                    off += i.packet_len;
                }
                Err(_) => break,
            }
        }
        Ok(())
    }
}

// ---------- flows ----------

enum Entry {
    Live(mpsc::Sender<Vec<u8>>),
    Dropped(Instant),
}

#[derive(Default)]
struct Table {
    flows: HashMap<SocketAddrV4, Entry>,
    live: usize,
    /// New flows refused since the last sweep: the UDP socket budget was full.
    over_budget: u64,
}

/// UDP sockets a new flow may need: the reply socket, and the origin's
/// (relayed) or an h3 upstream (inspected).
const FLOW_SOCKETS: usize = 2;

type Shared = Arc<Mutex<Table>>;

/// Removes (or tombstones) the flow when its task ends, however it ends.
struct Guard {
    table: Shared,
    src: SocketAddrV4,
    tombstone: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let mut t = self.table.lock().unwrap();
        t.live -= 1;
        if self.tombstone {
            t.flows
                .insert(self.src, Entry::Dropped(Instant::now() + TOMBSTONE));
        } else {
            t.flows.remove(&self.src);
        }
    }
}

/// Receive on the transparent QUIC address. `local` is the address it is
/// bound to (the pf rdr target), needed for DIOCNATLOOK.
pub async fn serve(sock: UdpSocket, local: SocketAddrV4, ctx: Arc<Ctx>) {
    let table: Shared = Arc::default();
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut last_sweep = Instant::now();
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(e) => {
                event("quic_recv_error", json!({"error": e.to_string()}));
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let SocketAddr::V4(src) = src else { continue };
        let d = &buf[..n];
        let mut t = table.lock().unwrap();
        let now = Instant::now();
        if now.duration_since(last_sweep) > TOMBSTONE {
            t.flows
                .retain(|_, e| !matches!(e, Entry::Dropped(until) if *until <= now));
            last_sweep = now;
            if t.over_budget > 0 {
                // the client falls back to TCP; one record per sweep, not per Initial
                event(
                    "quic_over_budget",
                    json!({"refused_initials": t.over_budget, "live": t.live, "udp_available": ctx.broker_udp_available()}),
                );
                t.over_budget = 0;
            }
        }
        match t.flows.get(&src) {
            // until the reply socket exists (and stragglers after that)
            Some(Entry::Live(tx)) => {
                let _ = tx.try_send(d.to_vec());
                continue;
            }
            Some(Entry::Dropped(until)) if *until > now => continue,
            _ => {}
        }
        // Only a client's first flight starts a flow.
        if n < MIN_INITIAL_DATAGRAM || !is_initial(d) || t.live >= MAX_FLOWS {
            continue;
        }
        // Checked, not reserved: a flow that loses the race fails on its own.
        if ctx.broker_udp_available() < FLOW_SOCKETS {
            t.over_budget = t.over_budget.saturating_add(1); // a log count: saturating is enough
            continue;
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        t.flows.insert(src, Entry::Live(tx));
        t.live += 1;
        let guard = Guard {
            table: table.clone(),
            src,
            tombstone: true,
        };
        tokio::spawn(flow(d.to_vec(), rx, local, guard, ctx.clone()));
    }
}

async fn flow(
    first: Vec<u8>,
    rx: mpsc::Receiver<Vec<u8>>,
    local: SocketAddrV4,
    mut guard: Guard,
    ctx: Arc<Ctx>,
) {
    let src = guard.src;
    let mut log = Access::begin("transparent", src.ip().to_string());
    log.method = "QUIC".into();
    log.proto = "quic";
    log.channel = ctx.policy().origin_of(&log.client).channel_kind();
    if let Err(e) = run(first, rx, local, &mut guard, &ctx, &mut log).await {
        log.fail(e);
    }
    // inspected: a `conn` (its requests wrote their own records); relayed or
    // refused: the `flow` itself; failed before a decision: a `conn`
    log.finish_connection();
}

async fn run(
    first: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    local: SocketAddrV4,
    guard: &mut Guard,
    ctx: &Arc<Ctx>,
    log: &mut Access,
) -> Result<(), String> {
    let src = guard.src;
    let pf = ctx.pf.as_ref().ok_or("transparent mode needs /dev/pf")?;
    let orig = natlook::lookup(pf, natlook::Proto::Udp, src, local)
        .map_err(|e| format!("natlook: {e}"))?;
    if orig == local {
        return Err("direct datagram to the transparent port".into());
    }
    log.host = orig.ip().to_string();
    log.port = orig.port();

    // ---- the ClientHello ----
    let dcid = long_header(&first)
        .map(|(_, d, _)| d.to_vec())
        .ok_or("not a long header")?;
    let mut crypto = Crypto::default();
    let mut pending = vec![first];
    crypto.absorb(&pending[0], &dcid)?;
    let deadline = tokio::time::Instant::now() + HELLO_TIMEOUT;
    let ch = loop {
        if let Hello::Done(ch) = crypto.hello() {
            break ch.unwrap_or_default();
        }
        if pending.len() >= MAX_PENDING {
            return Err("ClientHello not complete".into());
        }
        let d = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .map_err(|_| "ClientHello timeout")?
            .ok_or("flow closed")?;
        crypto.absorb(&d, &dcid)?;
        pending.push(d);
    };
    log.key_shares = ch.key_shares;
    log.sni = Some(ch.server_name.is_some());
    let name = ch.server_name;
    let host = name.clone().unwrap_or_else(|| orig.ip().to_string());
    log.host = host.clone();

    // ---- policy (as for TLS over TCP, transparent.rs) ----
    if name.as_deref().is_some_and(|n| ctx.portal_for(n).is_some()) {
        log.action = "fallback";
        log.rule = "portal".into();
        log.refuse();
        return Ok(());
    }
    let pol = ctx.policy();
    log.policy_version = pol.version;
    let who = ctx.identity(&pol, &log.client);
    log.set_who(&who);
    let user = who.user;
    let rules = pol.scope(who.org);
    // Private addresses: UDP to an app that declares it is pf's (anchor
    // portti/pa takes it out of this rdr and passes it like any L4 app), never
    // carried here. What still arrives (a tcp-only app, no app at all) is
    // refused before anything else: the client falls back to TCP.
    if let Some(d) = pol.evaluate_app(who.org, &host, "udp", orig.port(), user) {
        log.rule = d.rule.to_string();
        log.action = "block";
        if d.action == Action::Allow {
            log.error =
                Some("udp app reached ptproxy (pf portti/pa should carry it, no rdr)".into());
        }
        log.refuse();
        return Ok(());
    }
    let cats = ctx.categories(rules, &host, log);
    // without SNI: a leaf for the destination IP, as over TCP (transparent.rs)
    let inspect = rules.tls_mode(&host, &cats) == TlsMode::Inspect;
    if inspect && !ctx.tls.ready() {
        // policy says inspect: without a CA that is an error, never relayed
        log.action = "block";
        log.rule = crate::CA_UNAVAILABLE.into();
        log.error = Some("gateway CA unavailable: inspection required (fail-closed)".into());
        log.refuse();
        return Ok(());
    }
    if who.org.is_none()
        && pol.require_auth
        && !(inspect && ctx.portal_usable(&pol, &log.client).is_some())
    {
        log.action = "auth";
        log.refuse();
        log.error = Some("unregistered device".into());
        return Ok(());
    }
    if inspect {
        // Terminated here; each request is evaluated (and, without a login,
        // sent to the portal) as over TCP.
        drop(pol);
        let down = ctx.broker.udp_reply(src).await.map_err(|(_, m)| m)?;
        guard.tombstone = false;
        let fs = crate::quic_inspect::FlowSocket::new(down, src, orig, pending, rx);
        return crate::quic_inspect::serve(fs, host, orig.port(), ctx.clone(), log).await;
    }
    log.tls = "bypass";
    let d = rules.evaluate(&host, &cats, Req::host_only(), user); // apps: decided above
    log.rule = d.rule.to_string();
    log.action = d.action.as_str();
    if d.unavailable {
        log.error = Some("category database unavailable (fail-closed)".into());
    }
    if d.action == Action::Warn {
        if ctx
            .urlf
            .acked(&log.org, &crate::urlfilter::who_key(log), d.rule, &host)
        {
            log.action = "allow";
            log.warn = Some("continued");
        } else {
            log.action = "block";
            log.warn = Some("unshowable");
            log.refuse();
            return Ok(());
        }
    }
    if d.action == Action::Block {
        log.refuse();
        return Ok(());
    }
    if d.unmet(log.level()) {
        log.action = "auth";
        log.refuse();
        ctx.note_needed(&pol, &log.client, &host);
        return Ok(());
    }
    drop(pol);

    // ---- relay ----
    // Logged now: a QUIC flow only ends when it goes idle.
    log.kind = "flow";
    log.flow_open();
    let up = ctx.broker.udp(&host, orig.port()).await.map_err(|(s, m)| {
        log.connect = crate::broker::connect_failure(s, &m);
        m
    })?;
    let down = ctx.broker.udp_reply(src).await.map_err(|(_, m)| {
        log.cut = Some("internal");
        m
    })?;
    log.connect = "ok";
    guard.tombstone = false;
    // what is relayed is opaque: it ends when it goes quiet
    let r = relay(&pending, &up, &down, &mut rx, src, dcid, log).await;
    log.origin_bytes_out = Some(log.bytes_up);
    log.origin_bytes_in = Some(log.bytes_down);
    r
}

async fn relay(
    pending: &[Vec<u8>],
    up: &tokio::net::UdpSocket,
    down: &tokio::net::UdpSocket,
    rx: &mut mpsc::Receiver<Vec<u8>>,
    src: SocketAddrV4,
    dcid: Vec<u8>,
    log: &mut Access,
) -> Result<(), String> {
    for d in pending {
        up.send(d)
            .await
            .map_err(|e| format!("upstream send: {e}"))?;
        log.bytes_up += d.len() as u64;
    }
    let mut cids: Vec<Vec<u8>> = vec![dcid];
    let (mut ub, mut db) = (vec![0u8; MAX_DATAGRAM], vec![0u8; MAX_DATAGRAM]);
    loop {
        let from_client = tokio::select! {
            r = up.recv(&mut ub) => {
                let n = r.map_err(|e| {
                    log.origin_end = "reset";
                    format!("upstream recv: {e}")
                })?;
                note_server_cids(&ub[..n], &mut cids);
                if down.send(&ub[..n]).await.is_ok() {
                    log.bytes_down += n as u64;
                }
                None
            }
            r = down.recv_from(&mut db) => {
                let (n, from) = r.map_err(|e| {
                    log.client_end = "reset";
                    format!("client recv: {e}")
                })?;
                // datagrams of others can be queued from before the socket was connected
                (from == SocketAddr::V4(src)).then(|| db[..n].to_vec())
            }
            r = rx.recv() => Some(r.ok_or("flow closed")?),
            _ = tokio::time::sleep(IDLE) => {
                (log.client_end, log.origin_end) = ("idle", "idle");
                return Ok(());
            }
        };
        let Some(d) = from_client.filter(|d| client_datagram_allowed(d, &cids)) else {
            continue;
        };
        if up.send(&d).await.is_ok() {
            log.bytes_up += d.len() as u64;
        }
    }
}

/// Connection IDs the server chose (long-header SCIDs: Initial, Handshake,
/// Retry). A client may address Initial packets to them.
fn note_server_cids(dgram: &[u8], cids: &mut Vec<Vec<u8>>) {
    if let Some((_, _, scid)) = long_header(dgram) {
        if cids.len() < 8 && !cids.iter().any(|c| c == scid) {
            cids.push(scid.to_vec());
        }
    }
}

/// A client Initial must belong to this flow's connection.
fn client_datagram_allowed(dgram: &[u8], cids: &[Vec<u8>]) -> bool {
    !is_initial(dgram) || long_header(dgram).is_some_and(|(_, d, _)| cids.iter().any(|c| c == d))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client Initial for `dcid` carrying `frames`, padded to 1200 bytes,
    /// protected with nbtls QK7 (the opening side is QK6).
    fn initial(dcid: &[u8], pn: u32, frames: &[u8]) -> Vec<u8> {
        let mut payload = frames.to_vec();
        let mut hdr = vec![0xc3, 0, 0, 0, 1, dcid.len() as u8];
        hdr.extend(dcid);
        hdr.push(0); // scid
        hdr.push(0); // token
        let fixed = hdr.len() + 2 + 4 + 16; // length (2-byte varint), pn, tag
        payload.resize(payload.len().max(1200 - fixed), 0);
        let len = (4 + payload.len() + 16) as u16;
        hdr.extend((0x4000 | len).to_be_bytes());
        let pn_off = hdr.len();
        hdr.extend(pn.to_be_bytes());
        let tag = quic::initial_seal(
            Version::V1,
            dcid,
            Role::Client,
            pn as u64,
            &hdr,
            &mut payload,
        )
        .unwrap();
        let mut pkt = hdr;
        pkt.extend(&payload);
        pkt.extend(tag);
        let sample: [u8; 16] = pkt[pn_off + 4..pn_off + 20].try_into().unwrap();
        let mask = quic::initial_hp_mask(Version::V1, dcid, Role::Client, &sample).unwrap();
        pkt[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            pkt[pn_off + i] ^= mask[1 + i];
        }
        pkt
    }

    fn crypto_frame(off: usize, data: &[u8]) -> Vec<u8> {
        let mut f = vec![0x06];
        f.extend((0x8000_0000u32 | off as u32).to_be_bytes());
        f.extend((0x4000u16 | data.len() as u16).to_be_bytes());
        f.extend(data);
        f
    }

    /// A ClientHello handshake message with `host` as SNI and `extra` filler
    /// bytes in another extension (to make it span packets).
    fn client_hello(host: &str, extra: usize) -> Vec<u8> {
        let name = host.as_bytes();
        let mut sni = Vec::new();
        sni.extend((name.len() as u16 + 3).to_be_bytes());
        sni.push(0);
        sni.extend((name.len() as u16).to_be_bytes());
        sni.extend(name);
        let mut exts = Vec::new();
        exts.extend(0x0033u16.to_be_bytes()); // key_share-sized filler first
        exts.extend((extra as u16).to_be_bytes());
        exts.extend(vec![0xab; extra]);
        exts.extend(0u16.to_be_bytes());
        exts.extend((sni.len() as u16).to_be_bytes());
        exts.extend(&sni);
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(0);
        body.extend(2u16.to_be_bytes());
        body.extend([0x13, 0x01]);
        body.extend([1, 0]);
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend(&exts);
        let mut hs = vec![1];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(&body);
        hs
    }

    const DCID: &[u8] = &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    /// The SNI of a complete ClientHello.
    fn sni_of(h: Hello) -> Option<String> {
        match h {
            Hello::Done(Some(c)) => c.server_name,
            _ => None,
        }
    }

    #[test]
    fn varints() {
        for (b, v) in [
            (&[0x25][..], 37),
            (&[0x7b, 0xbd][..], 15293),
            (&[0x9d, 0x7f, 0x3e, 0x7d][..], 494878333),
        ] {
            let mut s = b;
            assert_eq!(varint(&mut s), Some(v));
            assert!(s.is_empty());
        }
        assert_eq!(varint(&mut &[0x40][..]), None);
    }

    #[test]
    fn one_packet_hello() {
        let hs = client_hello("WWW.Example.org", 100);
        let mut c = Crypto::default();
        c.absorb(&initial(DCID, 0, &crypto_frame(0, &hs)), DCID)
            .unwrap();
        assert_eq!(sni_of(c.hello()).as_deref(), Some("www.example.org"));
    }

    /// Two datagrams, frames out of order within and across packets, a PING
    /// and an ACK in between (as Chrome does), the second packet first.
    #[test]
    fn hello_across_packets_out_of_order() {
        let hs = client_hello("quic.example.net", 1500);
        let (a, rest) = hs.split_at(300);
        let (b, c) = rest.split_at(700);
        let mut f1 = crypto_frame(300, b);
        f1.extend([0x01]);
        f1.extend(crypto_frame(0, a));
        let mut f2 = vec![0x02, 0x00, 0x00, 0x00, 0x00];
        f2.extend(crypto_frame(1000, c));
        let (p1, p2) = (initial(DCID, 0, &f1), initial(DCID, 1, &f2));
        let mut cr = Crypto::default();
        cr.absorb(&p2, DCID).unwrap();
        assert_eq!(cr.hello(), Hello::Incomplete);
        cr.absorb(&p1, DCID).unwrap();
        assert_eq!(sni_of(cr.hello()).as_deref(), Some("quic.example.net"));
    }

    #[test]
    fn retransmission_must_match() {
        let hs = client_hello("a.example", 10);
        let mut cr = Crypto::default();
        cr.absorb(&initial(DCID, 0, &crypto_frame(0, &hs[..20])), DCID)
            .unwrap();
        cr.absorb(&initial(DCID, 1, &crypto_frame(0, &hs[..20])), DCID)
            .unwrap(); // same bytes: fine
        let mut other = hs[..20].to_vec();
        other[10] ^= 1;
        assert!(cr
            .absorb(&initial(DCID, 2, &crypto_frame(0, &other)), DCID)
            .is_err());
    }

    #[test]
    fn what_is_ignored_and_what_is_refused() {
        let hs = client_hello("a.example", 10);
        let good = initial(DCID, 0, &crypto_frame(0, &hs));
        // tampered (not authentic) or for another connection: ignored
        let mut bad = good.clone();
        bad[100] ^= 1;
        let mut cr = Crypto::default();
        cr.absorb(&bad, DCID).unwrap();
        cr.absorb(&initial(&[1, 2, 3, 4], 0, &crypto_frame(0, &hs)), DCID)
            .unwrap();
        assert_eq!(cr.hello(), Hello::Incomplete);
        // a frame a client may not send in an Initial: refused
        let mut stream = crypto_frame(0, &hs);
        stream.extend([0x08, 0x00, 0x00]);
        assert!(Crypto::default()
            .absorb(&initial(DCID, 0, &stream), DCID)
            .is_err());
        // beyond the size limit
        assert!(Crypto::default()
            .absorb(&initial(DCID, 0, &crypto_frame(MAX_HELLO, b"x")), DCID)
            .is_err());
        // not a ClientHello at all: decided, no name
        let mut cr = Crypto::default();
        cr.absorb(&initial(DCID, 0, &crypto_frame(0, &[2, 0, 0, 1, 0])), DCID)
            .unwrap();
        assert_eq!(cr.hello(), Hello::Done(None));
    }

    #[test]
    fn coalesced_packets() {
        let hs = client_hello("c.example", 10);
        let mut d = initial(DCID, 0, &crypto_frame(0, &hs[..30]));
        let p2 = initial(DCID, 1, &crypto_frame(30, &hs[30..]));
        d.extend(&p2);
        d.extend([0x40, 1, 2, 3]); // trailing short-header junk
        let mut cr = Crypto::default();
        cr.absorb(&d, DCID).unwrap();
        assert_eq!(sni_of(cr.hello()).as_deref(), Some("c.example"));
    }

    #[test]
    fn one_connection_per_flow() {
        let hs = client_hello("a.example", 10);
        let mut cids = vec![DCID.to_vec()];
        assert!(client_datagram_allowed(
            &initial(DCID, 2, &crypto_frame(0, &hs)),
            &cids
        ));
        let other = initial(&[9; 8], 0, &crypto_frame(0, &hs));
        assert!(
            !client_datagram_allowed(&other, &cids),
            "a new connection on a decided flow"
        );
        // the server's chosen ID (from its Initial) becomes allowed
        let mut server = vec![0xc0, 0, 0, 0, 1, 8];
        server.extend(DCID);
        server.push(4);
        server.extend([5, 6, 7, 8]);
        note_server_cids(&server, &mut cids);
        assert!(client_datagram_allowed(
            &initial(&[5, 6, 7, 8], 3, &crypto_frame(0, &hs)),
            &cids
        ));
        assert!(
            client_datagram_allowed(&[0x40, 5, 6, 7, 8, 0, 0], &cids),
            "short header"
        );
    }
}
