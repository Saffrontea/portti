//! Parses syslog messages as syslogd forwards them: RFC 5424 (`syslogd -O
//! rfc5424`) or the traditional BSD format (RFC 3164). Anything else is kept
//! as the message, `format: "unparsed"`.

use serde_json::Value;

pub const FACILITIES: [&str; 24] = [
    "kern",
    "user",
    "mail",
    "daemon",
    "auth",
    "syslog",
    "lpr",
    "news",
    "uucp",
    "cron",
    "authpriv",
    "ftp",
    "ntp",
    "security",
    "console",
    "solaris-cron",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
];
pub const SEVERITIES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

fn nil(s: &str) -> Value {
    if s == "-" {
        Value::Null
    } else {
        Value::String(s.into())
    }
}

/// The fields of one message.
pub fn parse(line: &str) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    let Some((pri, rest)) = line.strip_prefix('<').and_then(|l| l.split_once('>')) else {
        m.insert("format".into(), "unparsed".into());
        m.insert("msg".into(), line.into());
        return m;
    };
    let Ok(pri) = pri.parse::<u8>() else {
        m.insert("format".into(), "unparsed".into());
        m.insert("msg".into(), line.into());
        return m;
    };
    if pri > 191 {
        m.insert("format".into(), "unparsed".into());
        m.insert("msg".into(), line.into());
        return m;
    }
    m.insert("facility".into(), FACILITIES[(pri >> 3) as usize].into());
    m.insert("severity".into(), SEVERITIES[(pri & 7) as usize].into());
    if let Some(r) = rest.strip_prefix("1 ") {
        // VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD [SP MSG]
        let mut it = r.splitn(6, ' ');
        let (ts, host, app, pid, msgid, tail) = (
            it.next().unwrap_or("-"),
            it.next().unwrap_or("-"),
            it.next().unwrap_or("-"),
            it.next().unwrap_or("-"),
            it.next().unwrap_or("-"),
            it.next().unwrap_or(""),
        );
        let (sd, msg) = split_sd(tail);
        m.insert("format".into(), "rfc5424".into());
        m.insert("time".into(), nil(ts));
        m.insert("hostname".into(), nil(host));
        m.insert("app".into(), nil(app));
        m.insert("procid".into(), nil(pid));
        m.insert("msgid".into(), nil(msgid));
        m.insert("sd".into(), nil(sd));
        m.insert(
            "msg".into(),
            msg.strip_prefix('\u{feff}').unwrap_or(msg).into(),
        );
        return m;
    }
    // BSD: "Mmm dd hh:mm:ss host tag[pid]: msg" (host may be missing)
    m.insert("format".into(), "rfc3164".into());
    let (ts, r) = if rest.len() >= 16 && rest.as_bytes()[15] == b' ' && rest.as_bytes()[3] == b' ' {
        (Some(&rest[..15]), &rest[16..])
    } else {
        (None, rest)
    };
    m.insert("time".into(), ts.map_or(Value::Null, |t| t.into()));
    let (host, r) = match r.split_once(' ') {
        Some((h, r)) if !h.ends_with(':') && !h.contains('[') => (Some(h), r),
        _ => (None, r),
    };
    m.insert("hostname".into(), host.map_or(Value::Null, |h| h.into()));
    let (tag, msg) = match r.split_once(": ") {
        Some((t, msg)) if !t.contains(' ') => (Some(t), msg),
        _ => (None, r),
    };
    let (app, pid) = match tag {
        Some(t) => match t.strip_suffix(']').and_then(|t| t.split_once('[')) {
            Some((a, p)) => (Some(a), Some(p)),
            None => (Some(t), None),
        },
        None => (None, None),
    };
    m.insert("app".into(), app.map_or(Value::Null, |a| a.into()));
    m.insert("procid".into(), pid.map_or(Value::Null, |p| p.into()));
    m.insert("msgid".into(), Value::Null);
    m.insert("sd".into(), Value::Null);
    m.insert("msg".into(), msg.into());
    m
}

/// STRUCTURED-DATA (`-` or `[...]...`) and the message after it.
fn split_sd(s: &str) -> (&str, &str) {
    if let Some(r) = s.strip_prefix("- ") {
        return ("-", r);
    }
    if s == "-" {
        return ("-", "");
    }
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i] == b'[' {
        let mut quoted = false;
        i += 1;
        while i < b.len() {
            match b[i] {
                b'\\' if quoted => i += 1,
                b'"' => quoted = !quoted,
                b']' if !quoted => break,
                _ => {}
            }
            i += 1;
        }
        i += 1; // past ']'
    }
    let i = i.min(s.len());
    (&s[..i], s[i..].strip_prefix(' ').unwrap_or(&s[i..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(m: &serde_json::Map<String, Value>, k: &str) -> Value {
        m.get(k).cloned().unwrap_or(Value::Null)
    }

    #[test]
    fn rfc5424() {
        let m = parse(
            r#"<38>1 2026-12-18T02:10:39.123+09:00 ptgw sshd 4242 - [origin ip="10.0.0.2"][x a="b\"]"] Accepted publickey for alice"#,
        );
        assert_eq!(get(&m, "format"), "rfc5424");
        assert_eq!(get(&m, "facility"), "auth");
        assert_eq!(get(&m, "severity"), "info");
        assert_eq!(get(&m, "hostname"), "ptgw");
        assert_eq!(get(&m, "app"), "sshd");
        assert_eq!(get(&m, "procid"), "4242");
        assert_eq!(get(&m, "msgid"), Value::Null);
        assert_eq!(get(&m, "sd"), r#"[origin ip="10.0.0.2"][x a="b\"]"]"#);
        assert_eq!(get(&m, "msg"), "Accepted publickey for alice");
        let m = parse("<13>1 - - - - - -");
        assert_eq!((get(&m, "app"), get(&m, "msg")), (Value::Null, "".into()));
    }

    #[test]
    fn rfc3164() {
        let m = parse("<13>Dec 18 02:10:39 build e2etest: hello from logger");
        assert_eq!(get(&m, "format"), "rfc3164");
        assert_eq!(get(&m, "time"), "Dec 18 02:10:39");
        assert_eq!(get(&m, "hostname"), "build");
        assert_eq!(get(&m, "app"), "e2etest");
        assert_eq!(get(&m, "msg"), "hello from logger");
        let m = parse("<30>Dec  8 01:00:00 cron[123]: (root) CMD (x)");
        assert_eq!(get(&m, "hostname"), Value::Null);
        assert_eq!(
            (get(&m, "app"), get(&m, "procid")),
            ("cron".into(), "123".into())
        );
        assert_eq!(get(&m, "facility"), "daemon");
    }

    #[test]
    fn unparsed() {
        assert_eq!(get(&parse("no pri"), "format"), "unparsed");
        assert_eq!(get(&parse("<999>x"), "format"), "unparsed");
        assert_eq!(get(&parse("<200>x"), "msg"), "<200>x");
    }
}
