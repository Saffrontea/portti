//! QUIC inspection: ptproxy is the HTTP/3 server of an inspected host's QUIC
//! flow (quinn on nbtls-quinn, the leaf minted for the SNI), and every
//! request goes through the same code as h1/h2 (inspect.rs `Conn::handle`):
//! policy per request, the origin over TCP (h2/h1), response rules, one
//! record per request.
//!
//! client ──QUIC (minted leaf, ALPN h3)── ptproxy ──TLS/TCP (h2|h1)── origin
//!
//! Capability mode forbids sendto(2) with an address, which quinn's own
//! socket uses for every datagram. So each flow gets its own endpoint over
//! [`FlowSocket`]: the flow's connected reply socket (send(2)), plus the
//! datagrams that arrived on the shared listener before it existed.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{Request, Version};
use http_body_util::{BodyExt, Empty};
use hyper::body::{Body, Frame, SizeHint};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::ReadBuf;
use tokio::sync::mpsc;

use crate::access::End;
use crate::inspect::{BoxError, ClientNote, Conn, ReqBody};
use crate::{Access, Ctx};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const BODY_QUEUE: usize = 8;

// ---------- the flow's socket, for quinn ----------

/// One client flow as quinn's socket. Datagrams go to and come from `peer`
/// only; `local` is the address the client sent to (the origin's).
pub struct FlowSocket {
    sock: crate::broker::Udp,
    peer: SocketAddr,
    local: SocketAddr,
    /// Already received: the ClientHello datagrams, then whatever the
    /// listener still passes on.
    early: Mutex<Early>,
}

/// Datagrams queued before quinn reads, and the listener's channel for more.
type Early = (VecDeque<Vec<u8>>, Option<mpsc::Receiver<Vec<u8>>>);

impl fmt::Debug for FlowSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowSocket")
            .field("peer", &self.peer)
            .field("local", &self.local)
            .finish()
    }
}

impl FlowSocket {
    pub fn new(
        sock: crate::broker::Udp,
        peer: SocketAddrV4,
        local: SocketAddrV4,
        pending: Vec<Vec<u8>>,
        rx: mpsc::Receiver<Vec<u8>>,
    ) -> FlowSocket {
        FlowSocket {
            sock,
            peer: SocketAddr::V4(peer),
            local: SocketAddr::V4(local),
            early: Mutex::new((pending.into(), Some(rx))),
        }
    }

    /// A socket the broker connected to an origin (h3 upstream).
    pub fn connected(sock: crate::broker::Udp) -> io::Result<FlowSocket> {
        let (peer, local) = (sock.peer_addr()?, sock.local_addr()?);
        Ok(FlowSocket {
            sock,
            peer,
            local,
            early: Mutex::new((VecDeque::new(), None)),
        })
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    fn deliver(&self, d: &[u8], bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> usize {
        let n = d.len().min(bufs[0].len());
        bufs[0][..n].copy_from_slice(&d[..n]);
        meta[0] = RecvMeta {
            addr: self.peer,
            len: n,
            stride: n,
            ecn: None,
            dst_ip: Some(self.local.ip()),
        };
        1
    }
}

impl AsyncUdpSocket for FlowSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller(self))
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        if t.destination != self.peer {
            return Ok(()); // this socket reaches its client only; quinn treats it as sent
        }
        let seg = t.segment_size.unwrap_or(t.contents.len()).max(1);
        for d in t.contents.chunks(seg) {
            match self.sock.try_send(d) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
                // As quinn-udp does: any other error (ENOBUFS, EHOSTUNREACH,
                // EPERM from pf, ...) is a lost datagram, left to QUIC's own
                // loss recovery and timeouts. Returned, it would stop quinn's
                // endpoint and so the connection.
                Err(_) => {}
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        {
            let mut e = self.early.lock().unwrap();
            if let Some(d) = e.0.pop_front() {
                return Poll::Ready(Ok(self.deliver(&d, bufs, meta)));
            }
            if let Some(rx) = e.1.as_mut() {
                if let Poll::Ready(Some(d)) = rx.poll_recv(cx) {
                    return Poll::Ready(Ok(self.deliver(&d, bufs, meta)));
                }
            }
        }
        loop {
            let mut rb = ReadBuf::new(&mut bufs[0]);
            match self.sock.poll_recv_from(cx, &mut rb) {
                Poll::Ready(Ok(from)) => {
                    if from != self.peer {
                        continue; // queued before the socket was connected
                    }
                    let n = rb.filled().len();
                    meta[0] = RecvMeta {
                        addr: self.peer,
                        len: n,
                        stride: n,
                        ecn: None,
                        dst_ip: Some(self.local.ip()),
                    };
                    return Poll::Ready(Ok(1));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

struct Poller(Arc<FlowSocket>);

impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Poller")
    }
}

impl UdpPoller for Poller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.sock.poll_send_ready(cx)
    }
}

// ---------- request bodies from h3 ----------

/// A body read from an h3 stream by a task, through a channel.
pub struct ChanBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, BoxError>>,
    hint: SizeHint,
}

/// Exact size from a Content-Length header, if there is one.
pub fn length_hint(h: &http::HeaderMap) -> SizeHint {
    h.get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(SizeHint::with_exact)
        .unwrap_or_default()
}

impl ChanBody {
    pub fn new(rx: mpsc::Receiver<Result<Frame<Bytes>, BoxError>>, hint: SizeHint) -> ChanBody {
        ChanBody { rx, hint }
    }
}

impl Body for ChanBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.rx.poll_recv(cx)
    }
    fn size_hint(&self) -> SizeHint {
        self.hint
    }
}

// ---------- the connection ----------

/// Serve one inspected QUIC flow until the client's connection ends.
/// `log` is the flow's line: written by the caller only if no request was
/// served (each request writes its own).
pub async fn serve(
    fs: FlowSocket,
    host: String,
    port: u16,
    ctx: Arc<Ctx>,
    log: &mut Access,
) -> Result<(), String> {
    log.tls = "inspected";
    log.http = "h3";
    log.tls_version = "TLSv1.3";
    let tls = ctx.tls.quic_context(&host).await?;
    let mut sc = nbtls_quinn::server_config(tls).map_err(|e| format!("quic server config: {e}"))?;
    sc.migration(false); // one flow = one client address
    let ep = quinn::Endpoint::new_with_abstract_socket(
        nbtls_quinn::endpoint_config(),
        Some(sc),
        Arc::new(fs),
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| format!("quic endpoint: {e}"))?;

    // the handshake first: its group belongs on the connection's record and
    // on every request's
    let (r, served) = match accept(&ep).await {
        Ok(qc) => {
            log.tls_group = group(&qc);
            let conn = Conn::new(
                host,
                port,
                ctx,
                log.clone(),
                ptproxy_mw::Scheme::Https,
                None,
                None, // no client socket to show the broker: public dials only
            );
            let r = run(qc, &conn).await;
            conn.account(log);
            (r, conn.served())
        }
        Err(e) => {
            log.requests = Some(0); // as before: an inspected connection that served none
            (Err(e), 0)
        }
    };
    ep.close(0u32.into(), b"");
    match r {
        Ok(()) => log.client_end = "closed",
        Err(e) => {
            if !matches!(e.end.0, "closed" | "complete") {
                log.error = Some(e.msg); // a clean close needs no words
            }
            (log.client_end, log.client_code) = e.end;
        }
    }
    if log.client_end == "timeout" && served > 0 {
        log.client_end = "idle"; // quiet after its requests: the idle timeout, not a failure
    }
    Ok(())
}

/// How a client's QUIC connection ended, when not by a clean close.
struct Ended {
    end: End,
    msg: String,
}

/// The negotiated key exchange group of a QUIC connection on nbtls-quinn.
pub fn group(qc: &quinn::Connection) -> Option<u16> {
    qc.handshake_data()?
        .downcast::<nbtls_quinn::HandshakeData>()
        .ok()?
        .group
}

/// The client's connection: its QUIC handshake.
async fn accept(ep: &quinn::Endpoint) -> Result<quinn::Connection, Ended> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let inc = ep.accept().await.ok_or(Ended {
            end: ("error", None),
            msg: "endpoint closed".into(),
        })?;
        inc.await.map_err(|e| Ended {
            end: crate::access::quic_end(&e),
            msg: format!("client QUIC handshake: {e} (does the client trust portti Root CA?)"),
        })
    })
    .await
    .map_err(|_| Ended {
        end: ("timeout", None),
        msg: "client QUIC handshake timeout".into(),
    })?
}

/// HTTP/3 on the client's connection until it ends.
async fn run(qc: quinn::Connection, conn: &Arc<Conn>) -> Result<(), Ended> {
    let mut h3c: h3::server::Connection<h3_quinn::Connection, Bytes> = h3::server::builder()
        .build(h3_quinn::Connection::new(qc))
        .await
        .map_err(|e| Ended {
            end: crate::access::h3_conn_end(&e),
            msg: format!("h3: {e}"),
        })?;
    loop {
        match h3c.accept().await {
            Ok(Some(resolver)) => {
                let conn = conn.clone();
                tokio::spawn(async move {
                    if let Ok((req, stream)) = resolver.resolve_request().await {
                        request(conn, req, stream).await;
                    }
                });
            }
            Ok(None) => return Ok(()),
            Err(e) if e.is_h3_no_error() => return Ok(()),
            Err(e) => {
                return Err(Ended {
                    end: crate::access::h3_conn_end(&e),
                    msg: format!("h3 connection: {e}"),
                })
            }
        }
    }
}

async fn request(
    conn: Arc<Conn>,
    req: Request<()>,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) {
    let (mut send, mut recv) = stream.split();
    // A request without a body (GET) has its stream finished right after the
    // headers: then the upstream request has no body either (h1 would
    // otherwise send a chunked one).
    let body: ReqBody = match recv.recv_data().await {
        Ok(None) => Empty::new().map_err(|never| match never {}).boxed(),
        first => {
            let hint = length_hint(req.headers());
            let (tx, rx) = mpsc::channel(BODY_QUEUE);
            tokio::spawn(async move {
                let mut next = first;
                loop {
                    match next {
                        Ok(Some(mut b)) => {
                            if tx
                                .send(Ok(Frame::data(b.copy_to_bytes(b.remaining()))))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Ok(None) => {
                            if let Ok(Some(t)) = recv.recv_trailers().await {
                                let _ = tx.send(Ok(Frame::trailers(t))).await;
                            }
                            return;
                        }
                        Err(e) => {
                            let _ = tx.send(Err(format!("client body: {e}").into())).await;
                            return;
                        }
                    }
                    next = recv.recv_data().await;
                }
            });
            ChanBody { rx, hint }.boxed()
        }
    };
    let (mut parts, ()) = req.into_parts();
    parts.version = Version::HTTP_3;
    let note = Arc::new(ClientNote::default());
    let resp = conn
        .handle_noted(Request::from_parts(parts, body), Some(note.clone()))
        .await;

    let (parts, mut body) = resp.into_parts();
    if let Err(e) = send
        .send_response(http::Response::from_parts(parts, ()))
        .await
    {
        note.unsent();
        note.ended(crate::access::h3_end(&e));
        return;
    }
    while let Some(f) = body.frame().await {
        let sent = match f {
            Ok(f) => match f.into_data() {
                Ok(d) => send.send_data(d).await,
                Err(f) => match f.into_trailers() {
                    Ok(t) => send.send_trailers(t).await,
                    Err(_) => Ok(()),
                },
            },
            Err(_) => {
                send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                return;
            }
        };
        if let Err(e) = sent {
            note.ended(crate::access::h3_end(&e));
            return; // client went away; dropping the body writes the record
        }
    }
    if let Err(e) = send.finish().await {
        note.ended(crate::access::h3_end(&e));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::Asn1Time;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::ssl::{
        select_next_proto, AlpnError, SslContext, SslMethod, SslVerifyMode, SslVersion,
    };
    use openssl::x509::extension::SubjectAlternativeName;
    use openssl::x509::{X509Builder, X509NameBuilder};
    use std::os::fd::OwnedFd;
    use tokio::net::UdpSocket;

    fn contexts() -> (SslContext, SslContext) {
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut n = X509NameBuilder::new().unwrap();
        n.append_entry_by_text("CN", "inspected.test").unwrap();
        let n = n.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&n).unwrap();
        b.set_issuer_name(&n).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns("inspected.test")
            .build(&b.x509v3_context(None, None))
            .unwrap();
        b.append_extension(san).unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = b.build();
        let mut s = SslContext::builder(SslMethod::tls_server()).unwrap();
        s.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        s.set_private_key(&key).unwrap();
        s.set_certificate(&cert).unwrap();
        s.set_alpn_select_callback(|_, c| select_next_proto(b"\x02h3", c).ok_or(AlpnError::NOACK));
        let mut c = SslContext::builder(SslMethod::tls_client()).unwrap();
        c.cert_store_mut().add_cert(cert).unwrap();
        c.set_verify(SslVerifyMode::PEER);
        c.set_alpn_protos(b"\x02h3").unwrap();
        (s.build(), c.build())
    }

    /// The way a flow reaches quinn: its first datagram (and any before the
    /// reply socket existed) taken from the shared listener and injected,
    /// the rest on the connected reply socket; replies by send(2) only.
    /// A quinn client does a handshake and a 1 MiB echo through it.
    #[tokio::test(flavor = "multi_thread")]
    async fn flow_socket_carries_a_quic_connection() {
        let (sctx, cctx) = contexts();
        let l = std::net::UdpSocket::from(
            crate::broker::udp_shared("127.0.0.1:0".parse().unwrap()).unwrap(),
        );
        let SocketAddr::V4(local) = l.local_addr().unwrap() else {
            panic!()
        };
        l.set_nonblocking(true).unwrap();
        let l = UdpSocket::from_std(l).unwrap();

        let mut cep = quinn::Endpoint::new(
            nbtls_quinn::endpoint_config(),
            None,
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        cep.set_default_client_config(nbtls_quinn::client_config(cctx).unwrap());
        let client = tokio::spawn(async move {
            let c = cep
                .connect(SocketAddr::V4(local), "inspected.test")
                .unwrap()
                .await
                .unwrap();
            let (mut tx, mut rx) = c.open_bi().await.unwrap();
            let data: Vec<u8> = (0..1 << 20).map(|i| (i % 251) as u8).collect();
            let d2 = data.clone();
            let w = tokio::spawn(async move {
                tx.write_all(&d2).await.unwrap();
                tx.finish().unwrap();
            });
            let back = rx.read_to_end(2 << 20).await.unwrap();
            w.await.unwrap();
            assert_eq!(back, data);
            c.close(0u32.into(), b"");
            cep.wait_idle().await;
        });

        // the listener's part: first datagram(s), then hand over to the flow
        let mut buf = vec![0u8; 65535];
        let (n, from) = l.recv_from(&mut buf).await.unwrap();
        let SocketAddr::V4(peer) = from else { panic!() };
        let pending = vec![buf[..n].to_vec()];
        let reply: OwnedFd = crate::broker::udp_reply(Some(local), &peer.to_string()).unwrap();
        let reply = std::net::UdpSocket::from(reply);
        reply.set_nonblocking(true).unwrap();
        let (tx, rx) = mpsc::channel(64);
        let fwd = tokio::spawn(async move {
            let mut b = vec![0u8; 65535];
            while let Ok((n, f)) = l.recv_from(&mut b).await {
                if f == from && tx.send(b[..n].to_vec()).await.is_err() {
                    return;
                }
            }
        });
        let fs = FlowSocket::new(
            crate::broker::Udp::unbudgeted(UdpSocket::from_std(reply).unwrap()),
            peer,
            local,
            pending,
            rx,
        );
        let ep = quinn::Endpoint::new_with_abstract_socket(
            nbtls_quinn::endpoint_config(),
            Some(nbtls_quinn::server_config(sctx).unwrap()),
            Arc::new(fs),
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let c = ep.accept().await.unwrap().await.unwrap();
        let (mut stx, mut srx) = c.accept_bi().await.unwrap();
        let got = srx.read_to_end(2 << 20).await.unwrap();
        stx.write_all(&got).await.unwrap();
        stx.finish().unwrap();
        tokio::time::timeout(Duration::from_secs(10), client)
            .await
            .expect("client finished")
            .unwrap();
        fwd.abort();
    }
}
