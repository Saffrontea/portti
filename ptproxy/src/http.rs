//! HTTP/1.x plumbing shared by the explicit and transparent front ends.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::access::End;
use crate::policy::normalize_host;
use crate::Access;

pub const MAX_HEAD: usize = 64 * 1024;
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, Vec<u8>)>,
    head_len: usize,
    buf: Vec<u8>,
}

impl Request {
    /// Bytes read past the header (start of a body or a pipelined request).
    pub fn leftover(&self) -> &[u8] {
        &self.buf[self.head_len..]
    }

    /// Everything read from the client: the head, then whatever followed.
    pub fn into_raw(self) -> Vec<u8> {
        self.buf
    }

    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
}

/// Lets policy rules match on this request's headers (case-insensitive;
/// non-UTF-8 values are lossily decoded, which is fine for matching).
impl crate::policy::HeaderSource for Request {
    fn header_value(&self, name: &str) -> Option<String> {
        self.header(name)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }
}

/// Ok(None) means the bytes were not a valid HTTP request head.
pub async fn read_request<S: AsyncRead + Unpin>(s: &mut S) -> Result<Option<Request>, String> {
    let (head_len, buf) = timeout(HEAD_TIMEOUT, read_head(s))
        .await
        .map_err(|_| "header timeout".to_string())??;
    let mut hs = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut hs);
    match req.parse(&buf[..head_len]) {
        Ok(httparse::Status::Complete(n)) if n == head_len => {}
        _ => return Ok(None),
    }
    let headers = req
        .headers
        .iter()
        .map(|h| (h.name.to_string(), h.value.to_vec()))
        .collect();
    let method = req.method.unwrap_or("").to_string();
    let target = req.path.unwrap_or("").to_string();
    Ok(Some(Request {
        method,
        target,
        headers,
        head_len,
        buf,
    }))
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Result<(usize, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        let n = s.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("client closed before end of header".into());
        }
        let from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let head_len = from + i + 4;
            if head_len > MAX_HEAD {
                return Err("header too large".into());
            }
            return Ok((head_len, buf));
        }
        if buf.len() > MAX_HEAD {
            return Err("header too large".into());
        }
    }
}

/// Ok: bytes written (head and body).
pub async fn reply<S: AsyncWrite + Unpin>(
    client: &mut S,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<u64> {
    reply_with(client, status, reason, "", body).await
}

/// `extra` is zero or more complete header lines, each ending in CRLF.
pub async fn reply_with<S: AsyncWrite + Unpin>(
    client: &mut S,
    status: u16,
    reason: &str,
    extra: &str,
    body: &str,
) -> std::io::Result<u64> {
    let msg = format!(
        "HTTP/1.1 {status} {reason}\r\n{extra}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(msg.as_bytes()).await?;
    let _ = client.shutdown().await;
    Ok(msg.len() as u64)
}

pub fn block_page(
    host: &str,
    path: Option<&str>,
    user: Option<&str>,
    rule: &str,
    version: u64,
) -> String {
    format!(
        "Blocked by portti policy.\nhost: {host}\n{}user: {}\nrule: {rule}\npolicy version: {version}\n",
        path.map(|p| format!("path: {p}\n")).unwrap_or_default(),
        user.unwrap_or("(anonymous)")
    )
}

pub fn reason(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        504 => "Gateway Timeout",
        _ => "Bad Gateway",
    }
}

/// Parse the plain HTTP request target exactly as hyper will parse it.
/// Only origin-form, asterisk-form and absolute HTTP URLs are supported.
pub fn origin_path(target: &str) -> Option<String> {
    if target.contains('#') {
        return None;
    }
    let uri: ::http::Uri = target.parse().ok()?;
    if target.starts_with('/') || target == "*" || uri.scheme_str() == Some("http") {
        Some(uri_origin_path(&uri))
    } else {
        None
    }
}

/// The same path and query are evaluated by policy and sent to the origin.
/// A query on an absolute URL without a path still has an origin path of /.
pub fn uri_origin_path(uri: &::http::Uri) -> String {
    let path = uri.path();
    let path = if path.is_empty() { "/" } else { path };
    match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_string(),
    }
}

/// `end` / `code` for an I/O error on one side (LOGGING.md "End values").
pub fn io_end(e: &std::io::Error) -> End {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::ConnectionReset => ("reset", Some("ECONNRESET".into())),
        K::BrokenPipe => ("closed", Some("EPIPE".into())),
        K::TimedOut => ("timeout", Some("ETIMEDOUT".into())),
        K::UnexpectedEof => ("closed", None),
        _ => ("reset", None),
    }
}

/// Splice two sockets until both sides are done. `prefix` was already read
/// from the client and goes upstream first. Records which side ended first
/// and how (FIN or reset), and the bytes each way.
pub async fn tunnel(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    prefix: &[u8],
    log: &mut Access,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    log.connect = "ok";
    if let Err(e) = upstream.write_all(prefix).await {
        (log.origin_end, log.origin_code) = io_end(&e);
        log.error = Some(format!("upstream write: {e}"));
        return Ok(());
    }
    let (up_n, down_n) = (AtomicU64::new(prefix.len() as u64), AtomicU64::new(0));
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let a = pump(&mut cr, &mut uw, &up_n);
    let b = pump(&mut ur, &mut cw, &down_n);
    tokio::pin!(a, b);
    // Some(Ok) = reader's FIN; Some(Err((reader_side, e)))
    let (mut ra, mut rb): (Option<Pumped>, Option<Pumped>) = (None, None);
    let mut first = None;
    while ra.is_none() || rb.is_none() {
        tokio::select! {
            r = &mut a, if ra.is_none() => {
                first.get_or_insert('c');
                let stop = r.is_err();
                ra = Some(r);
                if stop { break }
            }
            r = &mut b, if rb.is_none() => {
                first.get_or_insert('o');
                let stop = r.is_err();
                rb = Some(r);
                if stop { break }
            }
        }
    }
    let (up_n, down_n) = (up_n.load(Relaxed), down_n.load(Relaxed));
    log.bytes_up = up_n;
    log.bytes_down = down_n;
    log.origin_bytes_out = Some(up_n);
    log.origin_bytes_in = Some(down_n);
    // a: client -> origin; b: origin -> client
    let fin = |who: char| {
        if first == Some(who) {
            "closed"
        } else {
            "complete"
        }
    };
    for (r, reader, writer) in [(&ra, 'c', 'o'), (&rb, 'o', 'c')] {
        let (side, end) = match r {
            None => continue,
            Some(Ok(())) => (reader, (fin(reader), None)),
            Some(Err((true, e))) => (reader, io_end(e)),
            Some(Err((false, e))) => (writer, io_end(e)),
        };
        if let Some(Err((_, e))) = r {
            log.error = Some(e.to_string());
        }
        if side == 'c' {
            (log.client_end, log.client_code) = end;
        } else {
            (log.origin_end, log.origin_code) = end;
        }
    }
    Ok(())
}

/// Err((true, e)): reading failed; Err((false, e)): writing failed.
type Pumped = Result<(), (bool, std::io::Error)>;

async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
    n: &std::sync::atomic::AtomicU64,
) -> Pumped {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let k = r.read(&mut buf).await.map_err(|e| (true, e))?;
        if k == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        w.write_all(&buf[..k]).await.map_err(|e| (false, e))?;
        n.fetch_add(k as u64, std::sync::atomic::Ordering::Relaxed);
    }
}

/// `host`, `host:port`, `[v6]`, `[v6]:port` -> (normalized host, port)
pub fn split_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    let parse_port = |p: &str| -> Option<u16> {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        rest[..end].parse::<std::net::Ipv6Addr>().ok()?;
        let port = match after.strip_prefix(':') {
            Some(p) => parse_port(p)?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        (&rest[..end], port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) => (h, parse_port(p)?),
            None => (s, default_port),
        }
    };
    if !s.starts_with('[')
        && !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    let host = normalize_host(host);
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port() {
        assert_eq!(
            split_host_port("Example.com:8443", 443),
            Some(("example.com".into(), 8443))
        );
        assert_eq!(
            split_host_port("example.com", 80),
            Some(("example.com".into(), 80))
        );
        assert_eq!(split_host_port("[::1]:443", 80), Some(("::1".into(), 443)));
        assert_eq!(split_host_port("[::1]", 80), Some(("::1".into(), 80)));
        assert_eq!(split_host_port("x:0", 80), None);
        assert_eq!(split_host_port(":80", 80), None);
        assert_eq!(split_host_port("x:abc", 80), None);
        for invalid in [
            "::1",
            "[example.com]",
            "example.com:+80",
            "user@example.com",
            "example.com/path",
            "example.com ",
            "example.com:80#x",
        ] {
            assert_eq!(split_host_port(invalid, 80), None, "{invalid}");
        }
    }

    #[tokio::test]
    async fn enforces_header_limit_at_terminator() {
        let prefix = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Fill: ";
        let mut exact = prefix.to_vec();
        exact.resize(MAX_HEAD - 4, b'a');
        exact.extend_from_slice(b"\r\n\r\n");
        exact.extend_from_slice(b"body");
        assert!(read_request(&mut exact.as_slice()).await.unwrap().is_some());
        let mut oversized = prefix.to_vec();
        oversized.resize(MAX_HEAD - 3, b'a');
        oversized.extend_from_slice(b"\r\n\r\n");
        assert!(read_request(&mut oversized.as_slice()).await.is_err());
    }

    #[test]
    fn paths() {
        for (target, expected) in [
            ("/a?b", "/a?b"),
            ("http://h/x/y", "/x/y"),
            ("http://h?q=1", "/?q=1"),
            ("http://h", "/"),
            ("*", "*"),
        ] {
            assert_eq!(origin_path(target).as_deref(), Some(expected));
            assert_eq!(uri_origin_path(&target.parse().unwrap()), expected);
        }
        for target in ["", "https://h/secret", "h:80", "/a#fragment"] {
            assert!(origin_path(target).is_none(), "{target}");
        }
    }
}
