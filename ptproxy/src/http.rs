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
    fn header_values(&self, name: &str) -> Vec<String> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .collect()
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
        uri_origin_path(&uri).ok()
    } else {
        None
    }
}

/// The same path and query are evaluated by policy and sent to the origin.
/// A query on an absolute URL without a path still has an origin path of /.
/// The path is canonical ([`canonical_path`]); the query is passed as it is.
pub fn uri_origin_path(uri: &::http::Uri) -> Result<String, &'static str> {
    let path = uri.path();
    let path = match path {
        "" => "/".to_string(),
        "*" => "*".to_string(),
        p => canonical_path(p)?,
    };
    Ok(match uri.query() {
        Some(q) => format!("{path}?{q}"),
        None => path,
    })
}

/// RFC 3986 unreserved: an escape of one of these means the byte itself.
fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn hexval(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Re-encode one path: `%XX` of an unreserved byte decoded, every other
/// escape kept with upper-case hex, bytes outside printable ASCII escaped.
/// Refused (one path that origins read in different ways): an escaped `/`,
/// `\` or NUL, a raw `\`, control bytes, a `%` that is not an escape.
fn reencode(p: &str) -> Result<String, &'static str> {
    let b = p.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'%' {
            let v = match (
                b.get(i + 1).and_then(|&x| hexval(x)),
                b.get(i + 2).and_then(|&x| hexval(x)),
            ) {
                (Some(h), Some(l)) => h << 4 | l,
                _ => return Err("bad percent-escape in path"),
            };
            match v {
                b'/' | b'\\' | 0 => return Err("ambiguous escape in path (%2F, %5C or %00)"),
                v if unreserved(v) => out.push(v as char),
                v => out.push_str(&format!("%{v:02X}")),
            }
            i += 3;
            continue;
        }
        match c {
            b'\\' => return Err("backslash in path"),
            0..=0x1f | 0x7f => return Err("control character in path"),
            0x80.. => out.push_str(&format!("%{c:02X}")),
            c => out.push(c as char),
        }
        i += 1;
    }
    Ok(out)
}

/// The one form of a request path that policy evaluates and the origin
/// gets: re-encoded ([`reencode`]), empty segments (`//`) removed, `.` and
/// `..` resolved (never above the root); a trailing `/` is kept. So
/// `//a/`, `/%61/` and `/x/../a/` are all `/a/`.
pub fn canonical_path(p: &str) -> Result<String, &'static str> {
    if !p.starts_with('/') {
        return Err("path must start with /");
    }
    let enc = reencode(p)?;
    let segs: Vec<&str> = enc.split('/').collect();
    let mut out: Vec<&str> = Vec::new();
    let mut trailing = false;
    for (i, s) in segs.iter().enumerate().skip(1) {
        let last = i == segs.len() - 1;
        match *s {
            "" => trailing = last,
            "." => trailing = last,
            ".." => {
                out.pop();
                trailing = last;
            }
            s => {
                out.push(s);
                trailing = false;
            }
        }
    }
    let mut r = String::with_capacity(enc.len());
    for s in &out {
        r.push('/');
        r.push_str(s);
    }
    if trailing || out.is_empty() {
        r.push('/');
    }
    Ok(r)
}

/// A policy path pattern (`/exact` or `/prefix*`) in the form requests are
/// compared in: re-encoded like [`canonical_path`]. One that canonicalising
/// would change in structure (`//`, a whole `.` or `..` segment) is an error,
/// so a pattern means what it says; a prefix may end in a partial segment
/// (`/a/.*` matches `/a/.git`).
pub fn canonical_pattern(pat: &str) -> Result<String, String> {
    let (prefix, star) = match pat.strip_suffix('*') {
        Some(p) => (p, "*"),
        None => (pat, ""),
    };
    if !prefix.starts_with('/') {
        return Err(format!("path {pat:?}: must start with /"));
    }
    if prefix.contains('*') {
        return Err(format!("path {pat:?}: \"*\" only at the end"));
    }
    let enc = reencode(prefix).map_err(|e| format!("path {pat:?}: {e}"))?;
    let segs: Vec<&str> = enc.split('/').collect();
    for (i, s) in segs.iter().enumerate().skip(1) {
        let last = i == segs.len() - 1;
        let whole = !last || star.is_empty();
        if (s.is_empty() && !last) || (whole && (*s == "." || *s == "..")) {
            return Err(format!(
                "path {pat:?}: not canonical (no \"//\", \".\" or \"..\" segments)"
            ));
        }
    }
    Ok(format!("{enc}{star}"))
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
            assert_eq!(
                uri_origin_path(&target.parse().unwrap()).as_deref(),
                Ok(expected)
            );
        }
        for target in [
            "",
            "https://h/secret",
            "h:80",
            "/a#fragment",
            "/a%2Fb",
            "/a%5cb",
        ] {
            assert!(origin_path(target).is_none(), "{target}");
        }
    }

    /// Spellings of one path an origin may read as the same resource come
    /// out as one form; the query is left alone.
    #[test]
    fn canonical_paths() {
        for (raw, want) in [
            ("/", "/"),
            ("/security/advisories/", "/security/advisories/"),
            ("//security/advisories/", "/security/advisories/"),
            ("/%73ecurity/advisories/", "/security/advisories/"),
            ("/%2e%2E/security/advisories", "/security/advisories"),
            ("/x/../security/advisories/", "/security/advisories/"),
            ("/x/%2e%2e/security/advisories/", "/security/advisories/"),
            ("/./security//./advisories", "/security/advisories"),
            ("/public/../admin", "/admin"),
            ("/public//../admin", "/admin"),
            ("/../../a", "/a"),
            ("/a/..", "/"),
            ("/a/.", "/a/"),
            ("/a/b/..", "/a/"),
            ("/a%3fb", "/a%3Fb"),
            ("/a%20b", "/a%20b"),
            ("/%7euser", "/~user"),
            ("/日本", "/%E6%97%A5%E6%9C%AC"),
            ("/%e6%97%a5", "/%E6%97%A5"),
            ("/.well-known/x", "/.well-known/x"),
            ("/a;b=1/c", "/a;b=1/c"),
        ] {
            assert_eq!(canonical_path(raw).as_deref(), Ok(want), "{raw}");
            assert_eq!(
                canonical_path(want).as_deref(),
                Ok(want),
                "idempotent: {want}"
            );
        }
        for bad in [
            "/a%2fb", "/a%2Fb", "/a%5Cb", "/a%00", "/a\\b", "/a%", "/a%4", "/a%zz", "/a\tb", "a",
        ] {
            assert!(canonical_path(bad).is_err(), "{bad}");
        }
        assert_eq!(
            uri_origin_path(&"/x/../a?q=/../b".parse().unwrap()).as_deref(),
            Ok("/a?q=/../b")
        );
    }

    #[test]
    fn canonical_patterns() {
        for (raw, want) in [
            ("/security/advisories*", "/security/advisories*"),
            ("/%73ecurity*", "/security*"),
            ("/日本*", "/%E6%97%A5%E6%9C%AC*"),
            ("/a/", "/a/"),
            ("/a/.*", "/a/.*"),
            ("/a/..*", "/a/..*"),
            ("/*", "/*"),
        ] {
            assert_eq!(canonical_pattern(raw).as_deref(), Ok(want), "{raw}");
        }
        for bad in [
            "//a*", "/a//b", "/a/./b", "/a/../b", "/a/.", "/a/..", "/a%2F*", "/a*b", "a*",
        ] {
            assert!(canonical_pattern(bad).is_err(), "{bad}");
        }
    }
}
