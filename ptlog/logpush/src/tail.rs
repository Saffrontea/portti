//! Follows one log file and hands out its complete lines with their positions.
//!
//! The file is kept open, so a rotation (newsyslog renames the file and a new
//! one appears under the name) loses nothing: the old file is read to its end
//! before the new one is opened. The writer may go on writing to the old file
//! for a moment (daemon(8) reopens its log only on SIGHUP), so the switch waits
//! until the old file has not grown for [`SETTLE_MS`]. A file that shrank was truncated and is read
//! from 0 again. The position of the last line the collector acknowledged is
//! saved after every acknowledgement (inode + generation + offset), so a restart continues
//! there if the file is still the same one.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};

use ptlog_store::Record;
use serde::{Deserialize, Serialize};

/// How a line of the file becomes the line that is shipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decode {
    /// as written (made valid UTF-8)
    Raw,
    /// each line is a JSON string (the syslog spool): ship its value
    JsonString,
}

/// How long a replaced file must stay unchanged before it counts as finished.
pub const SETTLE_MS: i64 = 3000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pos {
    pub ino: u64,
    #[serde(default)]
    pub generation: u64,
    pub off: u64,
}

pub struct Tailer {
    pub source: String,
    path: PathBuf,
    state: PathBuf,
    decode: Decode,
    open: Option<(File, u64)>,    // file, inode
    replaced: Option<(u64, i64)>, // the open file is no longer under the path: (size, since)
    /// acknowledged position
    pub pos: Pos,
}

impl Tailer {
    pub fn new(source: &str, path: &Path, state_dir: &Path, decode: Decode) -> Self {
        let state = state_dir.join(format!("{source}.json"));
        let pos = fs::read(&state)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Tailer {
            source: source.into(),
            path: path.into(),
            state,
            decode,
            open: None,
            replaced: None,
            pos,
        }
    }

    /// Like [`Tailer::new`], but a file that is already there and has no
    /// saved position is taken from its end (after its last complete line):
    /// what it held before logpush was installed is not sent. A file that
    /// appears later is read from its start as usual.
    pub fn new_from_end(
        source: &str,
        path: &Path,
        state_dir: &Path,
        decode: Decode,
    ) -> io::Result<Self> {
        let mut t = Self::new(source, path, state_dir, decode);
        if t.state.exists() {
            return Ok(t);
        }
        let f = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(t),
            Err(e) => return Err(e),
        };
        let m = f.metadata()?;
        let off = after_last_newline(&f, m.len())?;
        t.reset(m.ino(), off)?;
        Ok(t)
    }

    /// Up to about `max` bytes of complete lines after the acknowledged
    /// position (at least one line if there is one). Empty when there is
    /// nothing new. Does not move the position: see [`Tailer::ack`].
    pub fn read(&mut self, max: usize, now_ms: i64) -> io::Result<Vec<Record>> {
        loop {
            if self.open.is_none() && !self.reopen()? {
                return Ok(Vec::new());
            }
            let (f, ino) = self.open.as_ref().expect("open");
            let ino = *ino;
            let size = f.metadata()?.len();
            if size < self.pos.off {
                // truncated in place
                self.reset(ino, 0)?;
                continue;
            }
            let finished = if self.path_ino()? == Some(ino) {
                self.replaced = None;
                false
            } else {
                match self.replaced {
                    Some((s, since)) if s == size => now_ms - since >= SETTLE_MS,
                    _ => {
                        self.replaced = Some((size, now_ms));
                        false
                    }
                }
            };
            let recs = self.lines(f, ino, size, max, finished, now_ms)?;
            if !recs.is_empty() {
                return Ok(recs);
            }
            if finished {
                // the old file is read to its end: go on with the new one
                self.open = None;
                self.replaced = None;
                if self.reopen()? {
                    continue;
                }
            }
            return Ok(Vec::new());
        }
    }

    /// The collector stored everything up to and including `last`.
    pub fn ack(&mut self, last: &Record) -> io::Result<()> {
        self.save_pos(Pos {
            ino: last.ino,
            generation: last.generation,
            off: last.end,
        })
    }

    /// Start a new generation before sending any lines. Persist even an
    /// offset of zero so a restart after a lost collector ACK retries with
    /// the same identity.
    fn reset(&mut self, ino: u64, off: u64) -> io::Result<()> {
        let generation = self.pos.generation.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "file generation exhausted")
        })?;
        self.save_pos(Pos {
            ino,
            generation,
            off,
        })
    }

    fn save_pos(&mut self, pos: Pos) -> io::Result<()> {
        let tmp = self.state.with_extension("tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&serde_json::to_vec(&pos)?)?;
        f.sync_all()?;
        fs::rename(&tmp, &self.state)?;
        File::open(self.state.parent().expect("state has parent"))?.sync_all()?;
        self.pos = pos;
        Ok(())
    }

    fn path_ino(&self) -> io::Result<Option<u64>> {
        match fs::metadata(&self.path) {
            Ok(m) => Ok(Some(m.ino())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Open the file under the path; false if there is none.
    fn reopen(&mut self) -> io::Result<bool> {
        let f = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let ino = f.metadata()?.ino();
        if ino != self.pos.ino {
            self.reset(ino, 0)?; // another file than the saved position's
        }
        self.open = Some((f, ino));
        Ok(true)
    }

    fn lines(
        &self,
        f: &File,
        ino: u64,
        size: u64,
        max: usize,
        finished: bool,
        now_ms: i64,
    ) -> io::Result<Vec<Record>> {
        let mut out = Vec::new();
        let off = self.pos.off;
        if off >= size {
            return Ok(out);
        }
        let mut want = max.max(1);
        loop {
            let n = (size - off).min(want as u64) as usize;
            let mut buf = vec![0; n];
            f.read_exact_at(&mut buf, off)?;
            let mut start = 0;
            while let Some(i) = buf[start..].iter().position(|&c| c == b'\n') {
                let line = &buf[start..start + i];
                out.push(self.record(
                    ino,
                    off + start as u64,
                    off + (start + i + 1) as u64,
                    line,
                    now_ms,
                ));
                start += i + 1;
            }
            if start > 0 {
                return Ok(out); // at most one chunk of complete lines per call
            }
            if (n as u64) < size - off {
                want *= 2; // a line longer than the chunk: read more of it
                continue;
            }
            // only an unfinished line is left: it is complete only if the
            // file was replaced (nothing more will be written to it)
            if finished {
                out.push(self.record(ino, off, size, &buf, now_ms));
            }
            return Ok(out);
        }
    }

    fn record(&self, ino: u64, off: u64, end: u64, line: &[u8], now_ms: i64) -> Record {
        let line = match self.decode {
            Decode::Raw => String::from_utf8_lossy(line).into_owned(),
            Decode::JsonString => serde_json::from_slice::<String>(line)
                .unwrap_or_else(|_| String::from_utf8_lossy(line).into_owned()),
        };
        Record {
            ino,
            generation: self.pos.generation,
            off,
            end,
            read_ms: now_ms,
            line,
        }
    }
}

/// Offset just past the last newline before `size` (0 if there is none).
fn after_last_newline(f: &File, size: u64) -> io::Result<u64> {
    let mut end = size;
    let mut buf = vec![0u8; 64 << 10];
    while end > 0 {
        let n = end.min(buf.len() as u64) as usize;
        let start = end - n as u64;
        f.read_exact_at(&mut buf[..n], start)?;
        if let Some(i) = buf[..n].iter().rposition(|&c| c == b'\n') {
            return Ok(start + i as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("logpush-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn append(p: &Path, s: &str) {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .unwrap()
            .write_all(s.as_bytes())
            .unwrap();
    }

    fn take(t: &mut Tailer) -> Vec<String> {
        take_at(t, 1)
    }

    fn take_at(t: &mut Tailer, now: i64) -> Vec<String> {
        let mut all = Vec::new();
        loop {
            let r = t.read(8, now).unwrap();
            if r.is_empty() {
                return all;
            }
            t.ack(r.last().unwrap()).unwrap();
            all.extend(r.into_iter().map(|r| r.line));
        }
    }

    #[test]
    fn partial_lines_wait() {
        let d = dir("partial");
        let log = d.join("a.log");
        let mut t = Tailer::new("a", &log, &d, Decode::Raw);
        assert!(take(&mut t).is_empty()); // no file yet
        append(&log, "one\ntw");
        assert_eq!(take(&mut t), ["one"]);
        append(&log, "o\nthree is longer than a chunk\n");
        assert_eq!(take(&mut t), ["two", "three is longer than a chunk"]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn unacked_lines_come_again() {
        let d = dir("unacked");
        let log = d.join("a.log");
        append(&log, "1\n2\n");
        let mut t = Tailer::new("a", &log, &d, Decode::Raw);
        let r = t.read(1024, 1).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!((r[1].off, r[1].end), (2, 4));
        assert_eq!(t.read(1024, 1).unwrap(), r); // the push failed: same lines again
        t.ack(&r[0]).unwrap();
        // a restart continues after the acknowledged line
        let mut t2 = Tailer::new("a", &log, &d, Decode::Raw);
        assert_eq!(take(&mut t2), ["2"]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rotation_reads_the_old_file_to_its_end() {
        let d = dir("rotate");
        let log = d.join("a.log");
        append(&log, "a\n");
        let mut t = Tailer::new("a", &log, &d, Decode::Raw);
        assert_eq!(take(&mut t), ["a"]);
        append(&log, "b\nunfinished"); // written, then the file is rotated
        fs::rename(&log, d.join("a.log.0")).unwrap();
        append(&log, "c\n");
        assert_eq!(take_at(&mut t, 1000), ["b"]);
        // the writer had not reopened yet: more goes to the old file
        append(&d.join("a.log.0"), " now\n");
        assert_eq!(take_at(&mut t, 1000 + SETTLE_MS), ["unfinished now"]);
        assert!(take_at(&mut t, 1000 + 2 * SETTLE_MS - 1).is_empty()); // it grew: wait again
        append(&d.join("a.log.0"), "tail");
        assert!(take_at(&mut t, 1000 + 3 * SETTLE_MS).is_empty());
        assert_eq!(take_at(&mut t, 1000 + 4 * SETTLE_MS), ["tail", "c"]);
        let ino = fs::metadata(&log).unwrap().ino();
        assert_eq!(
            t.pos,
            Pos {
                ino,
                generation: 2,
                off: 2
            }
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn truncation_starts_over() {
        let d = dir("trunc");
        let log = d.join("a.log");
        append(&log, "aaaa\nbbbb\n");
        let mut t = Tailer::new("a", &log, &d, Decode::Raw);
        assert_eq!(take(&mut t), ["aaaa", "bbbb"]);
        fs::write(&log, "c\n").unwrap();
        assert_eq!(take(&mut t), ["c"]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn failed_checkpoint_does_not_advance_ack() {
        let d = dir("ack-failure");
        let log = d.join("a.log");
        append(&log, "one\ntwo\n");
        let mut t = Tailer::new("a", &log, &d, Decode::Raw);
        let batch = t.read(1024, 1).unwrap();
        let before = t.pos;
        let tmp = d.join("a.tmp");
        fs::create_dir(&tmp).unwrap(); // force checkpoint write failure
        assert!(t.ack(batch.last().unwrap()).is_err());
        assert_eq!(t.pos, before);
        fs::remove_dir(tmp).unwrap();
        assert_eq!(t.read(1024, 1).unwrap(), batch);
        t.ack(batch.last().unwrap()).unwrap();
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn legacy_checkpoint_keeps_offset() {
        let d = dir("legacy");
        let log = d.join("a.log");
        append(&log, "old\nnew\n");
        let ino = fs::metadata(&log).unwrap().ino();
        fs::write(d.join("a.json"), format!("{{\"ino\":{ino},\"off\":4}}")).unwrap();
        let mut t = Tailer::new("a", &log, &d, Decode::Raw);
        let r = t.read(1024, 1).unwrap();
        assert_eq!((r[0].generation, r[0].line.as_str()), (0, "new"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn truncation_generation_survives_lost_ack_and_restart() {
        let d = dir("trunc-retry");
        let log = d.join("a.log");
        append(&log, "old long line\n");
        let mut t = Tailer::new("a", &log, &d, Decode::Raw);
        let first = t.read(1024, 1).unwrap();
        t.ack(&first[0]).unwrap();
        fs::write(&log, "new\n").unwrap();
        let second = t.read(1024, 2).unwrap();
        assert_eq!(first[0].ino, second[0].ino);
        assert!(second[0].generation > first[0].generation);
        drop(t);
        let mut t = Tailer::new("a", &log, &d, Decode::Raw);
        assert_eq!(t.read(1024, 2).unwrap(), second);
        t.ack(&second[0]).unwrap();
        assert!(t.read(1024, 3).unwrap().is_empty());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn restart_on_another_file_starts_at_zero() {
        let d = dir("other");
        let log = d.join("a.log");
        append(&log, "old\n");
        let mut t = Tailer::new("a", &log, &d, Decode::Raw);
        assert_eq!(take(&mut t), ["old"]);
        drop(t);
        // replaced while logpush was not running; the old file stays (renamed),
        // so the new one cannot get its inode
        fs::rename(&log, d.join("a.log.0")).unwrap();
        append(&log, "new\n");
        let mut t = Tailer::new("a", &log, &d, Decode::Raw);
        assert_eq!(take(&mut t), ["new"]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn from_end_skips_what_was_there() {
        let d = dir("fromend");
        let log = d.join("a.log");
        append(&log, "old 1\nold 2\nunfinish");
        let mut t = Tailer::new_from_end("a", &log, &d, Decode::Raw).unwrap();
        append(&log, "ed\nnew\n");
        assert_eq!(take(&mut t), ["unfinished", "new"]);
        // the saved position wins on the next start
        append(&log, "later\n");
        let mut t = Tailer::new_from_end("a", &log, &d, Decode::Raw).unwrap();
        assert_eq!(take(&mut t), ["later"]);
        // a file that is not there yet is read from its start once it appears
        let b = d.join("b.log");
        let mut t = Tailer::new_from_end("b", &b, &d, Decode::Raw).unwrap();
        append(&b, "first\n");
        assert_eq!(take(&mut t), ["first"]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn json_string_lines_are_decoded() {
        let d = dir("json");
        let log = d.join("spool");
        append(&log, "\"<13>1 - host app - - - multi\\nline\"\n");
        let mut t = Tailer::new("syslog", &log, &d, Decode::JsonString);
        assert_eq!(take(&mut t), ["<13>1 - host app - - - multi\nline"]);
        fs::remove_dir_all(&d).unwrap();
    }
}
