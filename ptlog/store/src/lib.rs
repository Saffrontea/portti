//! The log store shared by logpush (sender), ptcollect (writer) and ptquery
//! (reader): the ingest wire format, the stored envelope and the directory
//! layout. See docs/log-platform.md.
//!
//! Layout: `<root>/<YYYY-MM-DD>/<HH>/<node>/<source>.jsonl` (UTC, by the
//! collector's receive time), one [`Stored`] per line. Names starting with
//! `.` under `<root>` are not hours (the collector keeps its state there).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// One line as logpush sends it: where it was in its file and what it said.
/// `end` is the offset just past the line's newline, i.e. where the next line
/// starts (the line text may have been made valid UTF-8, so its length is not
/// the byte count).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub ino: u64,
    /// Sender's file generation; distinguishes a truncation from a retry.
    #[serde(default)]
    pub generation: u64,
    pub off: u64,
    pub end: u64,
    pub read_ms: i64,
    pub line: String,
}

/// A collector acknowledgement covers every submitted record, either
/// newly persisted or already present from a previous attempt.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestOutcome {
    pub stored: usize,
    pub duplicate: usize,
}

/// One line as the collector stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stored {
    pub recv_ms: i64,
    pub read_ms: i64,
    pub ino: u64,
    /// Sender's file generation; distinguishes a truncation from a retry.
    #[serde(default)]
    pub generation: u64,
    pub off: u64,
    pub end: u64,
    pub line: String,
}

/// Node and source ids end up as path components: lower-case letters,
/// digits, `_`, `-`, `.`; must start with a letter or digit; 1–63 bytes.
pub fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && !b[0].is_ascii_uppercase()
        && b.iter().all(|&c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-' || c == b'.'
        })
}

/// Maximum encoded NDJSON ingest request accepted by the collector.
pub const MAX_INGEST_BODY: usize = 4 << 20;

pub const HOUR_MS: i64 = 3_600_000;

/// Start of the hour `ms` falls in.
pub fn hour_floor(ms: i64) -> i64 {
    ms.div_euclid(HOUR_MS) * HOUR_MS
}

/// `YYYY-MM-DD/HH` of the hour `ms` falls in (UTC).
pub fn hour_rel(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let hour = ms.rem_euclid(86_400_000) / HOUR_MS;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}/{hour:02}")
}

/// Inverse of [`hour_rel`]: the hour's start in ms, if `rel` names one.
pub fn parse_hour_rel(day: &str, hour: &str) -> Option<i64> {
    let p: Vec<&str> = day.split('-').collect();
    if p.len() != 3 || p[0].len() != 4 || p[1].len() != 2 || p[2].len() != 2 || hour.len() != 2 {
        return None;
    }
    let (y, m, d) = (p[0].parse().ok()?, p[1].parse().ok()?, p[2].parse().ok()?);
    let h: i64 = hour.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || !(0..24).contains(&h) {
        return None;
    }
    let days = days_from_civil(y, m, d);
    let ms = days * 86_400_000 + h * HOUR_MS;
    (hour_rel(ms) == format!("{day}/{hour}")).then_some(ms) // rejects 02-31 etc.
}

pub fn hour_dir(root: &Path, ms: i64) -> PathBuf {
    root.join(hour_rel(ms))
}

pub fn file_path(root: &Path, ms: i64, node: &str, source: &str) -> PathBuf {
    hour_dir(root, ms)
        .join(node)
        .join(format!("{source}.jsonl"))
}

/// A stored file found by [`files_between`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFile {
    pub hour_ms: i64,
    pub node: String,
    pub source: String,
    pub path: PathBuf,
}

/// Every stored file of the hours overlapping `[from_ms, to_ms)`, oldest hour
/// first, then by node and source. Missing hours are skipped.
pub fn files_between(root: &Path, from_ms: i64, to_ms: i64) -> std::io::Result<Vec<StoredFile>> {
    let mut out = Vec::new();
    if to_ms <= from_ms {
        return Ok(out);
    }
    let mut h = hour_floor(from_ms);
    while h < to_ms {
        let dir = hour_dir(root, h);
        let mut nodes = match std::fs::read_dir(&dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).collect::<Vec<_>>(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        nodes.sort_by_key(|e| e.file_name());
        for n in nodes {
            let Some(node) = n.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !valid_id(&node) {
                continue;
            }
            let mut files = std::fs::read_dir(n.path())?
                .filter_map(|e| e.ok())
                .collect::<Vec<_>>();
            files.sort_by_key(|e| e.file_name());
            for f in files {
                let name = f.file_name();
                let Some(source) = name.to_str().and_then(|s| s.strip_suffix(".jsonl")) else {
                    continue;
                };
                if valid_id(source) {
                    out.push(StoredFile {
                        hour_ms: h,
                        node: node.clone(),
                        source: source.to_owned(),
                        path: f.path(),
                    });
                }
            }
        }
        h += HOUR_MS;
    }
    Ok(out)
}

// Howard Hinnant's civil date algorithms (proleptic Gregorian, days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hours() {
        assert_eq!(hour_rel(0), "1970-01-01/00");
        // 2026-12-18T01:42:12Z
        let t = 1_797_558_132_000;
        assert_eq!(hour_rel(t), "2026-12-18/01");
        assert_eq!(parse_hour_rel("2026-12-18", "01"), Some(hour_floor(t)));
        assert_eq!(hour_rel(951_782_400_000), "2000-02-29/00"); // leap day
        assert_eq!(parse_hour_rel("2026-02-31", "00"), None);
        assert_eq!(parse_hour_rel("2026-12-18", "24"), None);
        assert_eq!(parse_hour_rel("2026-1-18", "01"), None);
        for days in [-1000i64, 0, 59, 60, 11_000, 20_805, 40_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
    }

    #[test]
    fn ids() {
        for ok in ["ptgw", "ptproxy", "ptagent-fw", "a.b_c", "0"] {
            assert!(valid_id(ok), "{ok}");
        }
        for bad in [
            "",
            ".state",
            "..",
            "a/b",
            "Ptgw",
            "-x",
            "a b",
            &"x".repeat(64),
        ] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn listing() {
        let root = std::env::temp_dir().join(format!("ptlog-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let h1 = 1_797_552_000_000; // 2026-12-18T00:00Z
        for (h, node, src) in [
            (h1, "ptgw", "ptproxy"),
            (h1, "ptcp", "ptctl"),
            (h1 + HOUR_MS, "ptgw", "syslog"),
        ] {
            let p = file_path(&root, h, node, src);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "").unwrap();
        }
        std::fs::create_dir_all(root.join(".state/ptgw")).unwrap();
        std::fs::write(hour_dir(&root, h1).join("ptgw/notes.txt"), "").unwrap();
        let all = files_between(&root, h1 + 5, h1 + 2 * HOUR_MS).unwrap();
        let names: Vec<_> = all
            .iter()
            .map(|f| (f.hour_ms, f.node.as_str(), f.source.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                (h1, "ptcp", "ptctl"),
                (h1, "ptgw", "ptproxy"),
                (h1 + HOUR_MS, "ptgw", "syslog")
            ]
        );
        assert_eq!(
            files_between(&root, h1 + HOUR_MS, h1 + HOUR_MS + 1)
                .unwrap()
                .len(),
            1
        );
        assert!(files_between(&root, h1, h1).unwrap().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
