//! Base-system syslog: syslogd forwards to logpush over UDP on loopback
//! (FreeBSD's syslogd forwards only over UDP). Each datagram is appended to a
//! spool file as one JSON string line and shipped from there by a [`Tailer`]
//! like any log file, so a collector outage loses nothing until the spool is
//! full. Then new datagrams are dropped (and counted): the oldest unsent ones
//! are kept.
//!
//! [`Tailer`]: crate::tail::Tailer

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::UdpSocket;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub struct Spool {
    path: PathBuf,
    max: u64,
    file: Mutex<File>,
    /// (inode, offset) acknowledged by the collector, set by the shipper
    acked: Mutex<(u64, u64)>,
    pub dropped: AtomicU64,
}

impl Spool {
    pub fn open(path: &Path, max: u64) -> io::Result<Arc<Self>> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Arc::new(Spool {
            path: path.into(),
            max,
            file: Mutex::new(file),
            acked: Mutex::new((0, 0)),
            dropped: AtomicU64::new(0),
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one datagram (unless the unsent part is over the limit).
    pub fn push(&self, datagram: &[u8]) -> io::Result<()> {
        let mut line = serde_json::to_vec(&String::from_utf8_lossy(trim_newline(datagram)))?;
        line.push(b'\n');
        let mut f = self.file.lock().unwrap();
        let m = f.metadata()?;
        let (ino, off) = *self.acked.lock().unwrap();
        let unsent = if ino == m.ino() {
            m.len().saturating_sub(off)
        } else {
            m.len()
        };
        if unsent + line.len() as u64 > self.max {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        f.write_all(&line)
    }

    /// The shipper's acknowledged position. When everything was sent and the
    /// file has grown past half the limit, start a new file: the tailer still
    /// holds the old one, finds it read to the end and moves on.
    pub fn acked(&self, ino: u64, off: u64) -> io::Result<()> {
        *self.acked.lock().unwrap() = (ino, off);
        let mut f = self.file.lock().unwrap();
        let m = f.metadata()?;
        if m.ino() == ino && m.len() == off && off > self.max / 2 {
            let tmp = self.path.with_extension("new");
            let _ = fs::remove_file(&tmp);
            let nf = OpenOptions::new()
                .create_new(true)
                .append(true)
                .open(&tmp)?;
            fs::rename(&tmp, &self.path)?;
            *f = nf;
        }
        Ok(())
    }
}

fn trim_newline(b: &[u8]) -> &[u8] {
    let mut b = b;
    while let [rest @ .., b'\n' | b'\r' | 0] = b {
        b = rest;
    }
    b
}

/// Receive datagrams on `sock` into `spool` forever.
pub fn receive(sock: UdpSocket, spool: Arc<Spool>) {
    let mut buf = vec![0u8; 65536];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => {
                if let Err(e) = spool.push(&buf[..n]) {
                    eprintln!("logpush: syslog spool: {e}");
                    std::thread::sleep(std::time::Duration::from_secs(1));
                }
            }
            Err(e) => {
                eprintln!("logpush: syslog recv: {e}");
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tail::{Decode, Tailer};

    #[test]
    fn spool_limits_and_rotates() {
        let d = std::env::temp_dir().join(format!("logpush-spool-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let sp = Spool::open(&d.join("syslog.spool"), 64).unwrap();
        let mut t = Tailer::new("syslog", sp.path(), &d, Decode::JsonString);
        sp.push(b"<13>1 2026-12-18T01:00:00Z ptgw sshd 1 - - one\n")
            .unwrap(); // 47 bytes as a line
        sp.push(b"<13>1 2026-12-18T01:00:01Z ptgw sshd 1 - - two")
            .unwrap(); // would pass 64: dropped
        assert_eq!(sp.dropped.load(Ordering::Relaxed), 1);
        let r = t.read(4096, 1).unwrap();
        assert_eq!(
            r.iter().map(|r| r.line.as_str()).collect::<Vec<_>>(),
            ["<13>1 2026-12-18T01:00:00Z ptgw sshd 1 - - one"]
        );
        let ino0 = r[0].ino;
        t.ack(&r[0]).unwrap();
        sp.acked(r[0].ino, r[0].end).unwrap(); // all sent, over half the limit: new file
        assert_ne!(fs::metadata(sp.path()).unwrap().ino(), ino0);
        sp.push(b"three").unwrap();
        let r = t.read(4096, 1).unwrap(); // old file not yet settled
        assert!(r.is_empty());
        let r = t.read(4096, 1 + crate::tail::SETTLE_MS).unwrap();
        assert_eq!(
            r.iter().map(|r| r.line.as_str()).collect::<Vec<_>>(),
            ["three"]
        );
        assert_ne!(r[0].ino, ino0);
        assert_eq!(r[0].off, 0);
        fs::remove_dir_all(&d).unwrap();
    }
}
