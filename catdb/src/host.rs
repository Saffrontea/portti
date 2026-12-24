//! Host names as the tries see them.
//!
//! A host is lower-cased and loses a trailing dot. Its labels are read in
//! reverse (`www.example.com` → `com`, `example`, `www`). An IP literal is
//! one label (it cannot collide with a name: name labels have no `.`/`:`),
//! so it only ever matches itself.

pub fn normalize(h: &str) -> String {
    let h = h.trim().trim_end_matches('.');
    let h = h
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(h);
    h.to_ascii_lowercase()
}

pub fn is_ip(h: &str) -> bool {
    h.parse::<std::net::IpAddr>().is_ok()
}

/// A normalized host's labels, last first. Empty labels (`a..b`) make the
/// host invalid: None.
pub fn rev_labels(h: &str) -> Option<Vec<&[u8]>> {
    if h.is_empty() || h.len() > 253 {
        return None;
    }
    if is_ip(h) {
        return Some(vec![h.as_bytes()]);
    }
    let v: Vec<&[u8]> = h.rsplit('.').map(str::as_bytes).collect();
    if v.iter()
        .any(|l| l.is_empty() || l.len() > 63 || l.contains(&0))
    {
        return None;
    }
    Some(v)
}

/// The build key of a host: reversed labels joined by NUL. NUL sorts below
/// every label byte, so a host's descendants follow it contiguously.
pub fn key(h: &str) -> Option<Vec<u8>> {
    let labels = rev_labels(h)?;
    let mut k = Vec::with_capacity(h.len());
    for (i, l) in labels.iter().enumerate() {
        if i > 0 {
            k.push(0);
        }
        k.extend_from_slice(l);
    }
    Some(k)
}

/// `a` is `b` or an ancestor of it, as keys.
pub fn key_covers(a: &[u8], b: &[u8]) -> bool {
    b.starts_with(a) && (b.len() == a.len() || b[a.len()] == 0)
}

/// `suffix` is `host` or a parent domain of it (`example.com` of
/// `www.example.com`). IP literals only cover themselves.
pub fn covers(suffix: &str, host: &str) -> bool {
    host == suffix
        || (!is_ip(host)
            && host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

/// Policy host patterns: `example.com` (exact), `*.example.com` (subdomains
/// only), `*` (any). Both sides normalized. ptproxy's rules use this too.
pub fn matches(pattern: &str, host: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.';
    }
    host == pattern
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_cover() {
        assert_eq!(key("www.example.com").unwrap(), b"com\0example\0www");
        assert_eq!(key("10.0.0.1").unwrap(), b"10.0.0.1");
        assert!(key("a..b").is_none());
        assert!(key_covers(b"com\0example", b"com\0example\0www"));
        assert!(!key_covers(b"com\0example", b"com\0examples"));
        assert!(covers("example.com", "a.example.com"));
        assert!(!covers("example.com", "badexample.com"));
        assert!(!covers("0.0.1", "10.0.0.1"));
        assert_eq!(normalize(" WWW.Example.COM. "), "www.example.com");
        assert_eq!(normalize("[::1]"), "::1");
    }
}
