//! A minimal blocking HTTP/1.1 client for the collector: one request per
//! connection (`Connection: close`), body read to EOF. TLS via base OpenSSL,
//! verifying the collector's certificate (name or IP address) against the
//! configured CA.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

pub struct Collector {
    tls: Option<SslConnector>,
    host: String,
    port: u16,
    token: String,
}

const TIMEOUT: Duration = Duration::from_secs(30);

impl Collector {
    /// `url`: `https://host:port` (or `http://` for tests); `ca`: PEM file.
    pub fn new(url: &str, ca: Option<&Path>, token: &str) -> Result<Self, String> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!("collector {url}: https:// or http:// expected"));
        };
        let rest = rest.trim_end_matches('/');
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) => (
                h.trim_start_matches('[').trim_end_matches(']'),
                p.parse().map_err(|e| format!("port: {e}"))?,
            ),
            None => (rest, if tls { 443 } else { 80 }),
        };
        let tls = if tls {
            let mut b =
                SslConnector::builder(SslMethod::tls_client()).map_err(|e| e.to_string())?;
            if let Some(ca) = ca {
                b.set_ca_file(ca)
                    .map_err(|e| format!("{}: {e}", ca.display()))?;
            }
            b.set_verify(SslVerifyMode::PEER);
            Some(b.build())
        } else {
            None
        };
        Ok(Collector {
            tls,
            host: host.into(),
            port,
            token: token.trim().into(),
        })
    }

    /// POST `body` to `path`; the status and the response body.
    pub fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
        let addr = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| format!("{}: {e}", self.host))?
            .next()
            .ok_or_else(|| format!("{}: no address", self.host))?;
        let tcp = TcpStream::connect_timeout(&addr, TIMEOUT)
            .map_err(|e| format!("connect {addr}: {e}"))?;
        tcp.set_read_timeout(Some(TIMEOUT)).ok();
        tcp.set_write_timeout(Some(TIMEOUT)).ok();
        let head = request_head(path, &self.host, &self.token, body.len());
        let mut resp = Vec::new();
        let eof = match &self.tls {
            Some(c) => {
                let mut s = c
                    .connect(&self.host, tcp)
                    .map_err(|e| format!("TLS {}: {e}", self.host))?;
                s.write_all(head.as_bytes())
                    .and_then(|_| s.write_all(body))
                    .map_err(|e| format!("send: {e}"))?;
                read_all(&mut s, &mut resp)?
            }
            None => {
                let mut s = tcp;
                s.write_all(head.as_bytes())
                    .and_then(|_| s.write_all(body))
                    .map_err(|e| format!("send: {e}"))?;
                read_all(&mut s, &mut resp)?
            }
        };
        parse_response(&resp, eof)
    }
}

/// Whether a clean EOF was seen. A TLS close without close_notify may
/// still contain a complete Content-Length-framed response.
fn read_all<R: Read>(r: &mut R, out: &mut Vec<u8>) -> Result<bool, String> {
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > 1 << 20 {
                    return Err("response too large".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // The parser may accept this only if Content-Length proves
            // the complete response was received.
            Err(_) if !out.is_empty() => return Ok(false),
            Err(e) => return Err(format!("receive: {e}")),
        }
    }
}

/// Status and body of a complete HTTP/1.1 response (Content-Length or to EOF).
fn parse_response(b: &[u8], eof: bool) -> Result<(u16, Vec<u8>), String> {
    let end = b
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("incomplete response")?;
    let head = std::str::from_utf8(&b[..end]).map_err(|_| "response head not UTF-8")?;
    let mut lines = head.split("\r\n");
    let mut status_line = lines.next().ok_or("no status line")?.split_whitespace();
    if !matches!(status_line.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err("invalid HTTP version".into());
    }
    let status: u16 = status_line
        .next()
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or("invalid status line")?;
    let mut len = None;
    for line in lines {
        let (k, v) = line.split_once(':').ok_or("malformed response header")?;
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err("unsupported response transfer encoding".into());
        }
        if k.eq_ignore_ascii_case("content-length") {
            let v = v.trim();
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid Content-Length".into());
            }
            let n = v.parse::<usize>().map_err(|_| "invalid Content-Length")?;
            if len.is_some_and(|prev| prev != n) {
                return Err("conflicting Content-Length".into());
            }
            len = Some(n);
        }
    }
    let body = &b[end + 4..];
    match len {
        Some(n) if body.len() != n => Err("response body length mismatch".into()),
        None if !eof => Err("response interrupted before EOF".into()),
        _ => Ok((status, body.to_vec())),
    }
}

/// What logpush sends as User-Agent.
pub const USER_AGENT: &str = concat!("logpush/", env!("CARGO_PKG_VERSION"), " (portti)");

fn request_head(path: &str, host: &str, token: &str, len: usize) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/x-ndjson\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_names_logpush() {
        let h = request_head("/v1/ingest", "10.0.0.6", "t", 3);
        assert!(
            h.starts_with("POST /v1/ingest HTTP/1.1\r\nHost: 10.0.0.6\r\n"),
            "{h}"
        );
        assert!(
            h.contains(&format!(
                "\r\nUser-Agent: logpush/{} (portti)\r\n",
                env!("CARGO_PKG_VERSION")
            )),
            "{h}"
        );
        assert!(
            h.ends_with("Content-Length: 3\r\nConnection: close\r\n\r\n"),
            "{h}"
        );
    }

    #[test]
    fn responses() {
        let r = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}";
        assert_eq!(parse_response(r, true).unwrap(), (200, b"{}".to_vec()));
        assert_eq!(parse_response(r, false).unwrap(), (200, b"{}".to_vec()));
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n\r\n{}", false).is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n{}", true).is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n", true).is_err());
        assert_eq!(
            parse_response(b"HTTP/1.1 401 Unauthorized\r\n\r\nno", true)
                .unwrap()
                .0,
            401
        );
    }

    #[test]
    fn rejects_invalid_response_framing() {
        for bad in [
            &b"NOTHTTP 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: invalid\r\n\r\n{}"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\n{}"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}extra"[..],
        ] {
            assert!(
                parse_response(bad, true).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn urls() {
        let c = Collector::new("http://10.0.0.6:6514/", None, "t\n").unwrap();
        assert_eq!(
            (c.host.as_str(), c.port, c.token.as_str()),
            ("10.0.0.6", 6514, "t")
        );
        assert!(Collector::new("ftp://x", None, "t").is_err());
    }
}
