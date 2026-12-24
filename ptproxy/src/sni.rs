//! Minimal TLS ClientHello parser: the SNI host name and the key_share groups.

use std::time::Duration;

use tokio::net::TcpStream;

pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HELLO: usize = 16 * 1024 + 5;

/// Peek (MSG_PEEK) at the first TLS record without consuming it, so the
/// socket can be handed to OpenSSL (socket BIO / KTLS) or spliced as-is.
/// Returns early with what is there if it is not a handshake record.
pub async fn peek_hello(s: &TcpStream) -> Result<Vec<u8>, String> {
    let peek = async {
        let mut buf = vec![0u8; MAX_HELLO];
        loop {
            let n = s.peek(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("client closed before ClientHello".to_string());
            }
            let have = &buf[..n];
            match record_len(have) {
                Some(len) if n >= len || have[0] != 0x16 => return Ok(have.to_vec()),
                _ if n >= MAX_HELLO => return Ok(have.to_vec()),
                // peek returns at once while data is buffered: wait for more
                _ => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    };
    tokio::time::timeout(HELLO_TIMEOUT, peek)
        .await
        .map_err(|_| "ClientHello timeout".to_string())?
}

/// What ptproxy reads from a ClientHello.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClientHello {
    /// The first host_name entry of server_name, normalized like every name
    /// the policy sees (lowercased, no trailing dot); None when there is none
    /// or it is not a host name.
    pub server_name: Option<String>,
    /// The groups the client sent key shares for (key_share), in its order,
    /// GREASE values (RFC 8701) left out: what it tries first, e.g. 4588 =
    /// X25519MLKEM768. None without a key_share extension (no TLS 1.3).
    pub key_shares: Option<Vec<u16>>,
}

/// Parse a buffer that starts with a TLS record holding a ClientHello.
pub fn parse_record(buf: &[u8]) -> Option<ClientHello> {
    let mut r = Reader(buf);
    // record header
    if r.u8()? != 0x16 {
        return None; // not a handshake record
    }
    r.skip(2)?; // legacy record version
    let rec_len = r.u16()? as usize;
    parse_handshake(r.take(rec_len.min(r.0.len()))?)
}

/// Same, for a buffer that starts with the handshake message (QUIC carries
/// it in CRYPTO frames, without TLS records). None if it is not a
/// ClientHello up to its extensions; extensions are read as far as they are
/// well-formed (what came before a malformed one is kept).
pub fn parse_handshake(buf: &[u8]) -> Option<ClientHello> {
    let mut r = Reader(buf);
    // handshake header
    if r.u8()? != 0x01 {
        return None; // not ClientHello
    }
    let hs_len = r.u24()? as usize;
    let mut r = Reader(r.take(hs_len.min(r.0.len()))?);
    r.skip(2 + 32)?; // client_version + random
    let sid = r.u8()? as usize;
    r.skip(sid)?;
    let cs = r.u16()? as usize;
    r.skip(cs)?;
    let comp = r.u8()? as usize;
    r.skip(comp)?;
    let ext_len = r.u16()? as usize;
    let mut exts = Reader(r.take(ext_len.min(r.0.len()))?);
    let mut h = ClientHello::default();
    while !exts.0.is_empty() {
        let Some((typ, body)) = exts
            .u16()
            .zip(exts.u16())
            .and_then(|(t, len)| Some((t, exts.take(len as usize)?)))
        else {
            break;
        };
        match typ {
            0 if h.server_name.is_none() => h.server_name = host_name(body),
            51 if h.key_shares.is_none() => h.key_shares = Some(key_share_groups(body)),
            _ => {}
        }
    }
    Some(h)
}

/// server_name extension body: the first host_name, if it is one.
fn host_name(body: &[u8]) -> Option<String> {
    let mut e = Reader(body);
    let list_len = e.u16()? as usize;
    let mut list = Reader(e.take(list_len)?);
    while !list.0.is_empty() {
        let name_type = list.u8()?;
        let n = list.u16()? as usize;
        let name = list.take(n)?;
        if name_type == 0 {
            let s = std::str::from_utf8(name).ok()?;
            if !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return None;
            }
            // as every other name the policy sees (policy::normalize_host):
            // "example.com." is example.com, for rules and for the leaf
            let s = crate::policy::normalize_host(s);
            return (!s.is_empty()).then_some(s);
        }
    }
    None
}

/// RFC 8701: 0x0A0A, 0x1A1A, … 0xFAFA.
fn grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// key_share extension body of a ClientHello: the groups of its entries, as
/// far as they are well-formed, GREASE left out.
fn key_share_groups(body: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    let mut e = Reader(body);
    let Some(list) = e.u16().and_then(|n| e.take(n as usize)) else {
        return out;
    };
    let mut list = Reader(list);
    while let Some((g, _)) = list
        .u16()
        .zip(list.u16().and_then(|n| list.take(n as usize)))
    {
        if !grease(g) {
            out.push(g);
        }
    }
    out
}

/// Length of the first TLS record if `buf` holds at least its header.
pub fn record_len(buf: &[u8]) -> Option<usize> {
    (buf.len() >= 5).then(|| 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Option<u32> {
        self.take(3)
            .map(|b| u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal ClientHello carrying `host` as SNI.
    fn hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let mut sni = Vec::new();
        sni.extend((name.len() as u16 + 3).to_be_bytes()); // server_name_list length
        sni.push(0); // host_name
        sni.extend((name.len() as u16).to_be_bytes());
        sni.extend(name);
        let mut exts = Vec::new();
        exts.extend(0x000au16.to_be_bytes()); // some other extension first
        exts.extend(2u16.to_be_bytes());
        exts.extend([0, 0]);
        exts.extend(0u16.to_be_bytes()); // server_name
        exts.extend((sni.len() as u16).to_be_bytes());
        exts.extend(&sni);
        let mut body = Vec::new();
        body.extend([3, 3]);
        body.extend([0u8; 32]);
        body.push(0); // session id
        body.extend(2u16.to_be_bytes());
        body.extend([0x13, 0x01]);
        body.extend([1, 0]); // compression
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend(&exts);
        let mut hs = vec![1];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(&body);
        let mut rec = vec![0x16, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(&hs);
        rec
    }

    fn name(buf: &[u8]) -> Option<String> {
        parse_record(buf).and_then(|h| h.server_name)
    }

    #[test]
    fn extracts_sni() {
        let h = hello("WWW.FreeBSD.org");
        assert_eq!(record_len(&h), Some(h.len()));
        assert_eq!(name(&h).as_deref(), Some("www.freebsd.org"));
        assert_eq!(
            parse_handshake(&h[5..])
                .and_then(|h| h.server_name)
                .as_deref(),
            Some("www.freebsd.org")
        );
        assert_eq!(
            parse_record(&h).unwrap().key_shares,
            None,
            "no key_share: no TLS 1.3"
        );
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(parse_record(b"GET / HTTP/1.1\r\n\r\n"), None);
        let h = hello("www.example.com");
        assert_eq!(name(&h[..h.len() - 4]), None); // truncated
        assert_eq!(name(&hello("bad host")), None);
        assert_eq!(record_len(&h[..3]), None);
    }

    /// A real ClientHello from OpenSSL with key shares for X25519MLKEM768
    /// and x25519 (its defaults), and one with GREASE entries spliced in.
    #[test]
    fn key_shares() {
        let hello = openssl_hello("pq.example");
        let h = parse_record(&hello).unwrap();
        assert_eq!(h.server_name.as_deref(), Some("pq.example"));
        assert_eq!(h.key_shares, Some(vec![4588, 29]));
        // GREASE first, as browsers do, and a group after a malformed entry is not read
        let mut ks = Vec::new();
        for (g, len) in [(0x2a2au16, 1u16), (4588, 1216), (29, 32)] {
            ks.extend(g.to_be_bytes());
            ks.extend(len.to_be_bytes());
            ks.extend(std::iter::repeat_n(0u8, len as usize));
        }
        let mut body = (ks.len() as u16).to_be_bytes().to_vec();
        body.extend(&ks);
        assert_eq!(key_share_groups(&body), vec![4588, 29]);
        // the last entry cut inside the list: the entries before it are kept
        let cut = &ks[..ks.len() - 1];
        let mut short = (cut.len() as u16).to_be_bytes().to_vec();
        short.extend(cut);
        assert_eq!(key_share_groups(&short), vec![4588], "malformed last entry");
        // the list length beyond the extension: nothing is read
        assert_eq!(key_share_groups(&body[..body.len() - 1]), Vec::<u16>::new());
        assert!(grease(0x0a0a) && grease(0xfafa) && !grease(0x11ec) && !grease(0x0a1a));
    }

    /// OpenSSL's own ClientHello (defaults: OpenSSL 3.5) for `host`, as the
    /// first TLS record it writes.
    fn openssl_hello(host: &str) -> Vec<u8> {
        use std::io::{Read, Write};
        #[derive(Debug)]
        struct Sink(Vec<u8>);
        impl Read for Sink {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::WouldBlock.into())
            }
        }
        impl Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let ctx = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_client())
            .unwrap()
            .build();
        let mut ssl = openssl::ssl::Ssl::new(&ctx).unwrap();
        ssl.set_hostname(host).unwrap();
        let mut sink = Sink(Vec::new());
        let r = ssl.connect(&mut sink);
        assert!(
            r.is_err(),
            "no server: the handshake stops after ClientHello"
        );
        let out = match r {
            Err(openssl::ssl::HandshakeError::WouldBlock(m)) => m.get_ref().0.clone(),
            Err(e) => panic!("{e}"),
            Ok(_) => unreachable!(),
        };
        out[..record_len(&out).unwrap()].to_vec()
    }
}
