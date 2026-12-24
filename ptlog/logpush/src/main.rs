//! logpush: runs on every node and pushes the node's logs to ptcollect (see
//! docs/log-platform.md): the log files it is told about, and the base
//! system's syslog, which syslogd forwards to it over loopback UDP.
//!
//! At least once: a batch's position is saved only after the collector
//! answered 200 (which it does once the lines are on disk); a batch that got
//! no answer is sent again and the collector drops what it already has.

mod push;
mod syslog;
mod tail;

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use ptlog_store::{now_ms, valid_id, IngestOutcome, MAX_INGEST_BODY};
use serde::Deserialize;
use tail::{Decode, Tailer};

const MAX_BATCH: usize = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// `https://10.0.0.6:6514`
    collector: String,
    token_file: PathBuf,
    /// CA the collector's certificate must chain to
    ca_file: Option<PathBuf>,
    #[serde(default = "default_state")]
    state_dir: PathBuf,
    #[serde(default)]
    files: Vec<FileSource>,
    /// "end": a file that exists at the first start (no saved position) is
    /// sent from its end, not its start (installing logpush next to old logs)
    #[serde(default)]
    first_start: FirstStart,
    syslog: Option<SyslogSource>,
}

#[derive(Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum FirstStart {
    #[default]
    Begin,
    End,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSource {
    source: String,
    path: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyslogSource {
    /// `127.0.0.1:5514`
    listen: String,
    #[serde(default = "default_spool_max")]
    spool_max_bytes: u64,
}

fn default_state() -> PathBuf {
    "/var/db/logpush".into()
}

fn default_spool_max() -> u64 {
    16 << 20
}

const SYSLOG_SOURCE: &str = "syslog";

fn load(path: &Path) -> Result<Config, String> {
    let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let c: Config = serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut seen = std::collections::HashSet::new();
    let syslog = c.syslog.as_ref().map(|_| SYSLOG_SOURCE);
    for s in c.files.iter().map(|f| f.source.as_str()).chain(syslog) {
        if !valid_id(s) {
            return Err(format!("source {s:?}: not a valid id"));
        }
        if !seen.insert(s) {
            return Err(format!("source {s:?} twice"));
        }
    }
    Ok(c)
}

fn main() {
    let mut cfg_path = PathBuf::from("/usr/local/etc/logpush/config.json");
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match (a.as_str(), it.next()) {
            ("--config", Some(v)) => cfg_path = v.into(),
            _ => {
                eprintln!("usage: logpush [--config file]");
                std::process::exit(2);
            }
        }
    }
    if let Err(e) = run(&cfg_path) {
        eprintln!("logpush: {e}");
        std::process::exit(1);
    }
}

fn run(cfg_path: &Path) -> Result<(), String> {
    let cfg = load(cfg_path)?;
    let token = std::fs::read_to_string(&cfg.token_file)
        .map_err(|e| format!("{}: {e}", cfg.token_file.display()))?;
    let collector = push::Collector::new(&cfg.collector, cfg.ca_file.as_deref(), &token)?;
    std::fs::create_dir_all(&cfg.state_dir)
        .map_err(|e| format!("{}: {e}", cfg.state_dir.display()))?;

    let mut tailers = Vec::new();
    for f in &cfg.files {
        tailers.push(match cfg.first_start {
            FirstStart::Begin => Tailer::new(&f.source, &f.path, &cfg.state_dir, Decode::Raw),
            FirstStart::End => {
                Tailer::new_from_end(&f.source, &f.path, &cfg.state_dir, Decode::Raw)
                    .map_err(|e| format!("{}: {e}", f.path.display()))?
            }
        });
    }
    let spool = match &cfg.syslog {
        Some(s) => {
            let sock =
                UdpSocket::bind(&s.listen).map_err(|e| format!("syslog {}: {e}", s.listen))?;
            let path = cfg.state_dir.join("syslog.spool");
            let sp = syslog::Spool::open(&path, s.spool_max_bytes)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let t = Tailer::new(SYSLOG_SOURCE, sp.path(), &cfg.state_dir, Decode::JsonString);
            sp.acked(t.pos.ino, t.pos.off)
                .map_err(|e| format!("spool: {e}"))?;
            tailers.push(t);
            let rx = sp.clone();
            std::thread::spawn(move || syslog::receive(sock, rx));
            Some(sp)
        }
        None => None,
    };
    eprintln!(
        "logpush: {} file sources{}, to {}",
        cfg.files.len(),
        cfg.syslog
            .as_ref()
            .map(|s| format!(" + syslog on {}", s.listen))
            .unwrap_or_default(),
        cfg.collector
    );

    let mut failing = vec![false; tailers.len()];
    let mut reported_drops = 0;
    loop {
        let mut busy = false;
        for (i, t) in tailers.iter_mut().enumerate() {
            match ship_one(&collector, t) {
                Ok(n) => {
                    if failing[i] {
                        eprintln!("logpush: {}: recovered", t.source);
                        failing[i] = false;
                    }
                    busy |= n > 0;
                    if t.source == SYSLOG_SOURCE {
                        if let Some(sp) = &spool {
                            if let Err(e) = sp.acked(t.pos.ino, t.pos.off) {
                                eprintln!("logpush: spool: {e}");
                            }
                        }
                    }
                }
                Err(e) => {
                    if !failing[i] {
                        eprintln!("logpush: {}: {e}", t.source); // once per failure, not per retry
                        failing[i] = true;
                    }
                }
            }
        }
        if let Some(sp) = &spool {
            let d = sp.dropped.load(Ordering::Relaxed);
            if d != reported_drops {
                eprintln!("logpush: syslog spool full: {} datagrams dropped so far", d);
                reported_drops = d;
            }
        }
        if !busy {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

/// Push one batch of `t`; how many lines were acknowledged.
fn ship_one(c: &push::Collector, t: &mut Tailer) -> Result<usize, String> {
    let recs = t
        .read(MAX_BATCH, now_ms())
        .map_err(|e| format!("read: {e}"))?;
    if recs.is_empty() {
        return Ok(0);
    }
    let mut body = Vec::with_capacity(MAX_BATCH + 4096);
    let mut line = Vec::new();
    let mut sent = 0;
    for r in &recs {
        line.clear();
        serde_json::to_writer(&mut line, r).map_err(|e| e.to_string())?;
        line.push(b'\n');
        if line.len() > MAX_INGEST_BODY - body.len() {
            break;
        }
        body.extend_from_slice(&line);
        sent += 1;
    }
    if sent == 0 {
        return Err(format!(
            "log line at {} exceeds collector's {} byte limit",
            recs[0].off, MAX_INGEST_BODY
        ));
    }
    let (status, resp) = c.post(&format!("/v1/ingest?source={}", t.source), &body)?;
    if status != 200 {
        return Err(format!(
            "collector: {status} {}",
            String::from_utf8_lossy(&resp).trim()
        ));
    }
    let ack: IngestOutcome = serde_json::from_slice(&resp)
        .map_err(|e| format!("invalid collector acknowledgement: {e}"))?;
    if ack.stored.checked_add(ack.duplicate) != Some(sent) {
        return Err(format!(
            "collector acknowledged {} stored + {} duplicate of {sent} records",
            ack.stored, ack.duplicate
        ));
    }
    t.ack(&recs[sent - 1]).map_err(|e| format!("state: {e}"))?;
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    #[test]
    fn incomplete_ack_does_not_advance_position() {
        let dir = std::env::temp_dir().join(format!("logpush-ack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("a.log");
        std::fs::write(&log, "a\nb\n").unwrap();
        let mut t = Tailer::new("a", &log, &dir, Decode::Raw);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = push::Collector::new(
            &format!("http://{}", listener.local_addr().unwrap()),
            None,
            "test",
        )
        .unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut len = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(v) = line.strip_prefix("Content-Length: ") {
                    len = v.trim().parse().unwrap();
                }
            }
            reader.read_exact(&mut vec![0; len]).unwrap();
            let ack = r#"{"stored":1,"duplicate":0}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                ack.len(),
                ack
            )
            .unwrap();
        });
        let sent = ship_one(&c, &mut t);
        server.join().unwrap();
        assert!(sent.is_err());
        assert_eq!(t.pos.off, 0);
        assert_eq!(t.read(MAX_BATCH, 2).unwrap().len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn short_lines_are_batched_by_encoded_size() {
        let dir = std::env::temp_dir().join(format!("logpush-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("a.log");
        std::fs::write(&log, "a\n".repeat(100_000)).unwrap();
        let mut t = Tailer::new("a", &log, &dir, Decode::Raw);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = push::Collector::new(
            &format!("http://{}", listener.local_addr().unwrap()),
            None,
            "test",
        )
        .unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut len = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(v) = line.strip_prefix("Content-Length: ") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let status = if len <= MAX_INGEST_BODY {
                "200 OK"
            } else {
                "413 Payload Too Large"
            };
            let received = body.iter().filter(|&&b| b == b'\n').count();
            let ack = serde_json::to_vec(&IngestOutcome {
                stored: received / 2,
                duplicate: received - received / 2,
            })
            .unwrap();
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n",
                ack.len()
            )
            .unwrap();
            stream.write_all(&ack).unwrap();
            received
        });
        let sent = ship_one(&c, &mut t);
        let received = server.join().unwrap();
        assert_eq!(sent.unwrap(), received);
        assert!(received > 0 && received < 100_000);
        assert_eq!(t.pos.off, received as u64 * 2);
        let rest = t.read(MAX_BATCH, 2).unwrap();
        assert_eq!(rest.first().unwrap().off, t.pos.off);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
