//! Browsing a category: its explicit entries page by page, and what changed
//! between two versions. For the console (ptctl), not the data path.
//!
//! Pages are in key order (labels last first: `com`, `com.example`,
//! `com.example.www`, `net`, ...) and resume after the last host of the
//! previous page, so a page costs its own size plus a seek, wherever it is.

use crate::host::{normalize, rev_labels};
use crate::trie::{host_of, Trie};
use serde::Serialize;

pub const MAX_LIMIT: usize = 1000;
/// Keys taken from each version per merge step of a diff.
const CHUNK: usize = 4096;
/// Entries a diff page looks at, at most (~0.1 s on the dev machine,
/// measured 2026-12-23: 4.6M in 3.5 s): a page may end short, with `next`
/// set, so one request never holds the database for long.
pub const MAX_SCAN: u64 = 200_000;

#[derive(Serialize, Debug, PartialEq)]
pub struct ListEntry {
    pub host: String,
    /// false: an exception below an entry that is in.
    #[serde(rename = "in")]
    pub is_in: bool,
}

#[derive(Serialize, Debug)]
pub struct ListPage {
    pub entries: Vec<ListEntry>,
    /// Pass as `after` for the next page; None: this was the last.
    pub next: Option<String>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Change {
    pub host: String,
    pub was: bool,
    pub now: bool,
}

#[derive(Serialize, Debug)]
pub struct DiffPage {
    pub changes: Vec<Change>,
    pub next: Option<String>,
    /// Entries of either version looked at for this page (MAX_SCAN at most:
    /// then `next` may be set with fewer than `limit` changes).
    pub scanned: u64,
}

/// A host argument, normalized and checked ("" = none).
fn host_arg(h: &str) -> Result<Option<String>, String> {
    let h = normalize(h);
    if h.is_empty() {
        return Ok(None);
    }
    rev_labels(&h).ok_or_else(|| format!("bad host {h:?}"))?;
    Ok(Some(h))
}

fn limit_of(limit: usize) -> usize {
    limit.clamp(1, MAX_LIMIT)
}

/// One page of `t`'s entries under `under`, after `after`.
pub fn list(t: &Trie, under: &str, after: &str, limit: usize) -> Result<ListPage, String> {
    let (u, a) = (host_arg(under)?, host_arg(after)?);
    let ul = u.as_deref().and_then(rev_labels).unwrap_or_default();
    let al = a.as_deref().and_then(rev_labels);
    let limit = limit_of(limit);
    let mut entries = Vec::new();
    let mut more = false;
    t.walk(&ul, al.as_deref(), |k, v| {
        if entries.len() == limit {
            more = true;
            return false;
        }
        entries.push(ListEntry {
            host: host_of(k),
            is_in: v,
        });
        true
    });
    let next = if more {
        entries.last().map(|e| e.host.clone())
    } else {
        None
    };
    Ok(ListPage { entries, next })
}

/// Up to CHUNK keys of `t` under `ul`, after `al`; true when there are more.
fn chunk<'a>(t: &Trie<'a>, ul: &[&[u8]], al: Option<&[&[u8]]>) -> (Vec<Vec<&'a [u8]>>, bool) {
    let mut v = Vec::new();
    let mut more = false;
    t.walk(ul, al, |k, _| {
        if v.len() == CHUNK {
            more = true;
            return false;
        }
        v.push(k.to_vec());
        true
    });
    (v, more)
}

/// Hosts whose decision differs between `old` and `new` (None: the version
/// lacks the category, everything is out), under `under`, after `after`.
/// Only the suffixes either version lists explicitly are compared, and one
/// is reported only when it changes differently from its parent: a change
/// at `example.com` stands for everything below it that changes alike.
pub fn diff(
    old: Option<&Trie>,
    new: Option<&Trie>,
    under: &str,
    after: &str,
    limit: usize,
) -> Result<DiffPage, String> {
    diff_capped(old, new, under, after, limit, MAX_SCAN)
}

fn diff_capped(
    old: Option<&Trie>,
    new: Option<&Trie>,
    under: &str,
    after: &str,
    limit: usize,
    max_scan: u64,
) -> Result<DiffPage, String> {
    let (u, a) = (host_arg(under)?, host_arg(after)?);
    let ul = u.as_deref().and_then(rev_labels).unwrap_or_default();
    let mut cursor: Option<Vec<&[u8]>> = a.as_deref().and_then(rev_labels);
    let limit = limit_of(limit);
    let mut page = DiffPage {
        changes: Vec::new(),
        next: None,
        scanned: 0,
    };
    let get = |t: Option<&Trie>, k: &[&[u8]]| t.is_some_and(|t| t.contains(k));
    loop {
        let (o, om) = old
            .map(|t| chunk(t, &ul, cursor.as_deref()))
            .unwrap_or_default();
        let (n, nm) = new
            .map(|t| chunk(t, &ul, cursor.as_deref()))
            .unwrap_or_default();
        // keys up to `bound` are complete in both chunks
        let bound = match (om, nm) {
            (true, true) => Some(o.last().unwrap().clone().min(n.last().unwrap().clone())),
            (true, false) => Some(o.last().unwrap().clone()),
            (false, true) => Some(n.last().unwrap().clone()),
            (false, false) => None,
        };
        let (mut i, mut j) = (0, 0);
        let mut last: Option<&Vec<&[u8]>> = cursor.as_ref();
        loop {
            let k = match (o.get(i), n.get(j)) {
                (Some(x), Some(y)) if x == y => {
                    i += 1;
                    j += 1;
                    x
                }
                (Some(x), Some(y)) if x < y => {
                    i += 1;
                    x
                }
                (Some(x), None) => {
                    i += 1;
                    x
                }
                (_, Some(y)) => {
                    j += 1;
                    y
                }
                (None, None) => break,
            };
            if bound.as_ref().is_some_and(|b| k > b) {
                break;
            }
            if page.scanned == max_scan {
                // resume after the last key looked at (k is not yet)
                page.next = last.map(|k| host_of(k));
                return Ok(page);
            }
            page.scanned += 1;
            last = Some(k);
            let (was, now) = (get(old, k), get(new, k));
            let parent = &k[..k.len() - 1];
            if was != now && (get(old, parent), get(new, parent)) != (was, now) {
                if page.changes.len() == limit {
                    page.next = page.changes.last().map(|c| c.host.clone());
                    return Ok(page);
                }
                page.changes.push(Change {
                    host: host_of(k),
                    was,
                    now,
                });
            }
        }
        if bound.is_none() {
            return Ok(page);
        }
        cursor = bound;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::key;
    use crate::trie::write;

    fn trie(hosts: &[(&str, bool)]) -> Vec<u8> {
        let mut ks: Vec<(Vec<u8>, bool)> =
            hosts.iter().map(|(h, v)| (key(h).unwrap(), *v)).collect();
        ks.sort();
        write(|| ks.iter().map(|(k, v)| (k.as_slice(), *v)))
    }

    #[test]
    fn list_pages() {
        let b = trie(&[
            ("example.com", true),
            ("ok.example.com", false),
            ("casino.net", true),
            ("a.com", true),
        ]);
        let t = Trie::parse(&b).unwrap();
        let p = list(&t, "", "", 2).unwrap();
        assert_eq!(
            p.entries
                .iter()
                .map(|e| e.host.as_str())
                .collect::<Vec<_>>(),
            ["a.com", "example.com"]
        );
        assert_eq!(p.next.as_deref(), Some("example.com"));
        let p = list(&t, "", "example.com", 2).unwrap();
        assert_eq!(
            p.entries,
            [
                ListEntry {
                    host: "ok.example.com".into(),
                    is_in: false
                },
                ListEntry {
                    host: "casino.net".into(),
                    is_in: true
                }
            ]
        );
        assert_eq!(p.next, None);
        let p = list(&t, "Example.COM.", "", 10).unwrap();
        assert_eq!(p.entries.len(), 2);
        assert!(list(&t, "a..b", "", 1).is_err());
    }

    #[test]
    fn diff_reports_changed_decisions() {
        let old = trie(&[
            ("example.com", true),
            ("ok.example.com", false),
            ("gone.net", true),
            ("same.org", true),
        ]);
        let new = trie(&[
            ("example.com", true),
            ("new.jp", true),
            ("same.org", true),
            ("sub.same.org", true),
            ("ok.example.com", true),
        ]);
        let (o, n) = (Trie::parse(&old).unwrap(), Trie::parse(&new).unwrap());
        let d = diff(Some(&o), Some(&n), "", "", 100).unwrap();
        let got: Vec<(&str, bool, bool)> = d
            .changes
            .iter()
            .map(|c| (c.host.as_str(), c.was, c.now))
            .collect();
        // sub.same.org: listed in new, but same.org already decided it in old
        assert_eq!(
            got,
            [
                ("ok.example.com", false, true),
                ("new.jp", false, true),
                ("gone.net", true, false)
            ]
        ); // key order: com, jp, net
           // paged by one
        let mut all = Vec::new();
        let mut after = String::new();
        loop {
            let p = diff(Some(&o), Some(&n), "", &after, 1).unwrap();
            all.extend(p.changes.into_iter().map(|c| c.host));
            match p.next {
                Some(x) => after = x,
                None => break,
            }
        }
        assert_eq!(all, ["ok.example.com", "new.jp", "gone.net"]);
        // a category missing from one version
        let d = diff(None, Some(&n), "", "", 100).unwrap();
        let got: Vec<&str> = d.changes.iter().map(|c| c.host.as_str()).collect();
        assert_eq!(got, ["example.com", "new.jp", "same.org"]); // the rest change with their parents
        let d = diff(Some(&o), Some(&n), "net", "", 100).unwrap();
        assert_eq!(
            d.changes,
            [Change {
                host: "gone.net".into(),
                was: true,
                now: false
            }]
        );
    }

    #[test]
    fn diff_across_chunks() {
        // more keys than one chunk, a change every 1000th
        let hs: Vec<String> = (0..3 * CHUNK + 7).map(|i| format!("h{i:06}.com")).collect();
        let old: Vec<(&str, bool)> = hs.iter().map(|h| (h.as_str(), true)).collect();
        let new: Vec<(&str, bool)> = hs
            .iter()
            .enumerate()
            .filter(|(i, _)| i % 1000 != 0)
            .map(|(_, h)| (h.as_str(), true))
            .collect();
        let (ob, nb) = (trie(&old), trie(&new));
        let (o, n) = (Trie::parse(&ob).unwrap(), Trie::parse(&nb).unwrap());
        let d = diff(Some(&o), Some(&n), "", "", MAX_LIMIT).unwrap();
        let want: Vec<String> = hs.iter().step_by(1000).cloned().collect();
        assert_eq!(
            d.changes.iter().map(|c| c.host.clone()).collect::<Vec<_>>(),
            want
        );
        assert_eq!(d.scanned, hs.len() as u64);
        assert!(d.next.is_none());
        // capped scans: pages end early and resume where they stopped
        for cap in [7, 999, 1000, 4096, 5000] {
            let mut got = Vec::new();
            let mut after = String::new();
            let mut scanned = 0;
            loop {
                let p = diff_capped(Some(&o), Some(&n), "", &after, MAX_LIMIT, cap).unwrap();
                assert!(p.scanned <= cap);
                scanned += p.scanned;
                got.extend(p.changes.into_iter().map(|c| c.host));
                match p.next {
                    Some(x) => after = x,
                    None => break,
                }
            }
            assert_eq!(got, want, "cap {cap}");
            assert_eq!(scanned, hs.len() as u64, "cap {cap}");
        }
    }
}
