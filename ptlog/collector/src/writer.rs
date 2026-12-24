//! Appends received lines to the store, at most once per position.
//!
//! Per (node, source) the collector remembers the file (inode, generation) and offset the
//! last stored line ended at. logpush retries a batch it got no answer for, so
//! a line whose position is before that offset in the same file was stored
//! already and is dropped. A different inode or generation is a new file at the sender
//! (rotation or truncation): its lines are taken from wherever they start.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ptlog_store::{file_path, IngestOutcome, Record, Stored};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pos {
    pub ino: u64,
    #[serde(default)]
    pub generation: u64,
    pub end: u64,
}

pub struct Writer {
    root: PathBuf,
    pos: HashMap<(String, String), Pos>,
}

impl Writer {
    pub fn open(root: &Path) -> io::Result<Self> {
        fs::create_dir_all(root.join(".state"))?;
        let mut pos = HashMap::new();
        for n in fs::read_dir(root.join(".state"))? {
            let n = n?;
            let Some(node) = n.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !ptlog_store::valid_id(&node) || !n.file_type()?.is_dir() {
                continue;
            }
            for f in fs::read_dir(n.path())? {
                let f = f?;
                let name = f.file_name();
                let Some(source) = name.to_str().and_then(|s| s.strip_suffix(".json")) else {
                    continue;
                };
                if let Ok(p) = serde_json::from_slice::<Pos>(&fs::read(f.path())?) {
                    pos.insert((node.clone(), source.to_owned()), p);
                }
            }
        }
        Ok(Writer {
            root: root.to_owned(),
            pos,
        })
    }

    pub fn position(&self, node: &str, source: &str) -> Option<Pos> {
        self.pos.get(&(node.to_owned(), source.to_owned())).copied()
    }

    /// Store `recs` (in the order logpush read them) as received at `now_ms`.
    /// Returns only after the data is on disk; the position is saved after
    /// that, so a crash in between stores a line twice, never loses one.
    pub fn ingest(
        &mut self,
        node: &str,
        source: &str,
        recs: &[Record],
        now_ms: i64,
    ) -> io::Result<IngestOutcome> {
        let key = (node.to_owned(), source.to_owned());
        let mut cur = self.pos.get(&key).copied();
        let mut out = IngestOutcome::default();
        let mut buf = Vec::new();
        for r in recs {
            if r.end <= r.off {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("line at {} ends at {}", r.off, r.end),
                ));
            }
            if matches!(cur, Some(p) if p.ino == r.ino && p.generation == r.generation && r.off < p.end)
            {
                out.duplicate += 1;
                continue;
            }
            let s = Stored {
                recv_ms: now_ms,
                read_ms: r.read_ms,
                ino: r.ino,
                generation: r.generation,
                off: r.off,
                end: r.end,
                line: r.line.clone(),
            };
            serde_json::to_writer(&mut buf, &s)?;
            buf.push(b'\n');
            cur = Some(Pos {
                ino: r.ino,
                generation: r.generation,
                end: r.end,
            });
            out.stored += 1;
        }
        if out.stored == 0 {
            return Ok(out);
        }
        let path = file_path(&self.root, now_ms, node, source);
        let dir = path.parent().expect("file has a parent");
        fs::create_dir_all(dir)?;
        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)?;
        repair_tail(&mut f)?;
        f.write_all(&buf)?;
        f.sync_all()?;
        // Sync the file's directory even if it already existed: this may
        // be a new source in an existing node, or a retry of a failed sync.
        sync_dirs(&self.root, dir)?;
        let p = cur.expect("stored something");
        let state = self.root.join(".state").join(node);
        fs::create_dir_all(&state)?;
        write_atomic(
            &state.join(format!("{source}.json")),
            &serde_json::to_vec(&p)?,
        )?;
        sync_dirs(&self.root, &state)?;
        self.pos.insert(key, p);
        Ok(out)
    }

    /// Remove hours that ended before `before_ms`. Returns how many.
    pub fn prune(&self, before_ms: i64) -> io::Result<usize> {
        let mut n = 0;
        for day in fs::read_dir(&self.root)? {
            let day = day?;
            let Some(dname) = day.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if dname.starts_with('.') || !day.file_type()?.is_dir() {
                continue;
            }
            for hour in fs::read_dir(day.path())? {
                let hour = hour?;
                let Some(start) = hour
                    .file_name()
                    .to_str()
                    .and_then(|h| ptlog_store::parse_hour_rel(&dname, h))
                else {
                    continue;
                };
                if start + ptlog_store::HOUR_MS <= before_ms {
                    fs::remove_dir_all(hour.path())?;
                    n += 1;
                }
            }
            if fs::read_dir(day.path())?.next().is_none() {
                fs::remove_dir(day.path())?;
            }
        }
        Ok(n)
    }
}

/// Remove only an uncommitted trailing fragment left by a failed append.
/// Every committed NDJSON record ends in a newline. Leaving a fragment
/// would join it with the next complete record and make both unreadable.
fn repair_tail(f: &mut File) -> io::Result<()> {
    let mut end = f.metadata()?.len();
    if end == 0 {
        return Ok(());
    }
    let mut last = [0u8; 1];
    f.seek(SeekFrom::End(-1))?;
    f.read_exact(&mut last)?;
    if last[0] == b'\n' {
        return Ok(());
    }
    let mut buf = [0u8; 8192];
    while end > 0 {
        let n = end.min(buf.len() as u64) as usize;
        let start = end - n as u64;
        f.seek(SeekFrom::Start(start))?;
        f.read_exact(&mut buf[..n])?;
        if let Some(i) = buf[..n].iter().rposition(|&b| b == b'\n') {
            return f.set_len(start + i as u64 + 1);
        }
        end = start;
    }
    f.set_len(0)
}

/// fsync every directory from `dir` up to `root`: new directory entries are
/// durable only once their parents are synced.
fn sync_dirs(root: &Path, dir: &Path) -> io::Result<()> {
    let mut d = Some(dir);
    while let Some(p) = d {
        File::open(p)?.sync_all()?;
        if p == root {
            break;
        }
        d = p.parent();
    }
    Ok(())
}

fn write_atomic(path: &Path, b: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(b)?;
    f.sync_all()?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(ino: u64, off: u64, line: &str) -> Record {
        Record {
            ino,
            generation: 0,
            off,
            end: off + line.len() as u64 + 1,
            read_ms: 7,
            line: line.into(),
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("ptcollect-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    fn lines(root: &Path, t: i64, node: &str, src: &str) -> Vec<Stored> {
        fs::read_to_string(file_path(root, t, node, src))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    const T: i64 = 1_797_552_000_000; // 2026-12-18T00:00Z

    #[test]
    fn retry_is_dropped_and_rotation_starts_over() {
        let root = tmp("dedupe");
        let mut w = Writer::open(&root).unwrap();
        let a = rec(1, 0, "a");
        let b = rec(1, 2, "b");
        assert_eq!(
            w.ingest("ptgw", "ptproxy", &[a.clone(), b.clone()], T)
                .unwrap(),
            IngestOutcome {
                stored: 2,
                duplicate: 0
            }
        );
        // the ack got lost: logpush sends the same batch plus one more line
        let c = rec(1, 4, "c");
        assert_eq!(
            w.ingest("ptgw", "ptproxy", &[a.clone(), b, c], T + 1)
                .unwrap(),
            IngestOutcome {
                stored: 1,
                duplicate: 2
            }
        );
        // rotated: a new inode starts at 0 again
        assert_eq!(
            w.ingest("ptgw", "ptproxy", &[rec(2, 0, "d")], T + 2)
                .unwrap()
                .stored,
            1
        );
        // same positions from another node or source are not duplicates
        assert_eq!(
            w.ingest("ptcp", "ptproxy", std::slice::from_ref(&a), T + 3)
                .unwrap()
                .stored,
            1
        );
        assert_eq!(w.ingest("ptgw", "ptagent", &[a], T + 3).unwrap().stored, 1);
        let got: Vec<_> = lines(&root, T, "ptgw", "ptproxy")
            .into_iter()
            .map(|s| (s.ino, s.off, s.line, s.recv_ms))
            .collect();
        assert_eq!(
            got,
            [
                (1, 0, "a".into(), T),
                (1, 2, "b".into(), T),
                (1, 4, "c".into(), T + 1),
                (2, 0, "d".into(), T + 2)
            ]
        );
        // positions survive a restart
        let w2 = Writer::open(&root).unwrap();
        assert_eq!(
            w2.position("ptgw", "ptproxy"),
            Some(Pos {
                ino: 2,
                generation: 0,
                end: 2
            })
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn truncation_generation_is_not_a_retry() {
        let root = tmp("truncate");
        let mut w = Writer::open(&root).unwrap();
        let old = rec(1, 0, "old long line");
        w.ingest("ptgw", "ptproxy", &[old], T).unwrap();
        let new: Record = serde_json::from_value(serde_json::json!({
            "ino": 1, "generation": 1, "off": 0, "end": 4, "read_ms": 8, "line": "new"
        }))
        .unwrap();
        assert_eq!(
            w.ingest("ptgw", "ptproxy", std::slice::from_ref(&new), T)
                .unwrap()
                .stored,
            1
        );
        drop(w);
        let mut w = Writer::open(&root).unwrap();
        assert_eq!(w.ingest("ptgw", "ptproxy", &[new], T).unwrap().duplicate, 1);
        assert_eq!(
            lines(&root, T, "ptgw", "ptproxy")
                .into_iter()
                .map(|s| s.line)
                .collect::<Vec<_>>(),
            ["old long line", "new"]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn retry_after_partial_append_preserves_complete_lines() {
        let root = tmp("partial-append");
        let mut w = Writer::open(&root).unwrap();
        w.ingest("ptgw", "ptproxy", &[rec(1, 0, "old")], T).unwrap();
        let path = file_path(&root, T, "ptgw", "ptproxy");
        // A previous write failed partway through an NDJSON record.
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"recv_ms\":")
            .unwrap();
        drop(w);
        let mut w = Writer::open(&root).unwrap();
        w.ingest("ptgw", "ptproxy", &[rec(1, 4, "new")], T).unwrap();
        assert_eq!(
            lines(&root, T, "ptgw", "ptproxy")
                .into_iter()
                .map(|s| s.line)
                .collect::<Vec<_>>(),
            ["old", "new"]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn retry_after_partial_first_append() {
        let root = tmp("partial-first");
        let mut w = Writer::open(&root).unwrap();
        let path = file_path(&root, T, "ptgw", "ptproxy");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"{\"recv_ms\":").unwrap();
        w.ingest("ptgw", "ptproxy", &[rec(1, 0, "new")], T).unwrap();
        assert_eq!(
            lines(&root, T, "ptgw", "ptproxy")
                .into_iter()
                .map(|s| s.line)
                .collect::<Vec<_>>(),
            ["new"]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn hours_and_prune() {
        let root = tmp("prune");
        let mut w = Writer::open(&root).unwrap();
        w.ingest("ptgw", "syslog", &[rec(1, 0, "x")], T).unwrap();
        w.ingest(
            "ptgw",
            "syslog",
            &[rec(1, 2, "y")],
            T + ptlog_store::HOUR_MS,
        )
        .unwrap();
        assert_eq!(lines(&root, T, "ptgw", "syslog").len(), 1);
        assert_eq!(
            lines(&root, T + ptlog_store::HOUR_MS, "ptgw", "syslog").len(),
            1
        );
        assert_eq!(w.prune(T + ptlog_store::HOUR_MS).unwrap(), 1); // the first hour ended
        assert!(!file_path(&root, T, "ptgw", "syslog").exists());
        assert!(file_path(&root, T + ptlog_store::HOUR_MS, "ptgw", "syslog").exists());
        assert!(root.join(".state/ptgw/syslog.json").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn bad_record_stores_nothing() {
        let root = tmp("bad");
        let mut w = Writer::open(&root).unwrap();
        let mut bad = rec(1, 2, "b");
        bad.end = 2;
        assert!(w
            .ingest("ptgw", "ptproxy", &[rec(1, 0, "a"), bad], T)
            .is_err());
        assert!(!file_path(&root, T, "ptgw", "ptproxy").exists());
        assert_eq!(w.position("ptgw", "ptproxy"), None);
        fs::remove_dir_all(&root).unwrap();
    }
}
