//! Feed + global corrections → one trie per category + manifest.
//!
//! Memory: every host of the feed is held once, as a key in one arena per
//! category, plus a u32 per key for its sorted order. The feed is streamed
//! (one line at a time). An arena is sized before its lists are read: a key
//! is never longer than the line it comes from (normalizing only drops or
//! keeps bytes), so a list of `size` bytes needs at most `size + 1` (one
//! length byte per key, against the line's newline; +1 for a last line
//! without one). Everything after that (the union for `uncategorized`,
//! merging corrections, pruning) streams over those arenas; `trie::write_to`
//! keeps its label table and the finished nodes (exact bounds) and writes
//! straight to the file.
//!
//! Corrections (`[{host, categories}]`) decide their host and everything
//! below it: the feed's entries there are dropped, and the host is *in*
//! exactly the categories listed (empty = none).

use crate::{host, taxonomy, trie};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::path::{Path, PathBuf};

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct Correction {
    pub host: String,
    pub categories: Vec<String>,
}

#[derive(Deserialize, Debug)]
pub struct Request {
    /// UT1 `blacklists.tar.gz`.
    pub feed: PathBuf,
    /// Versions are written under it as `<version>/`.
    pub out_dir: PathBuf,
    #[serde(default)]
    pub corrections: Vec<Correction>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct CatInfo {
    pub file: String,
    pub sha256: String,
    pub bytes: u64,
    /// Entries the trie decides explicitly (after pruning).
    pub entries: u32,
    pub nodes: u32,
    /// Hosts the feed listed for it (before pruning).
    pub feed_hosts: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Manifest {
    pub format: u32,
    /// Content hash (of every trie): equal content, equal version.
    pub version: String,
    pub feed_sha256: String,
    pub corrections: usize,
    pub categories: BTreeMap<String, CatInfo>,
    /// UT1 lists the taxonomy neither maps nor ignores (their hosts are not used).
    pub unmapped: Vec<String>,
    /// Feed lines that are no host name.
    pub invalid_lines: u64,
}

/// Keys of one category, in one arena: `[len][key]` each.
#[derive(Default)]
struct KeySet {
    bytes: Vec<u8>,
    /// capacity reserved for the lists read so far (`reserve` before each)
    bound: usize,
    n: usize,
    /// sorted, unique (offsets into bytes)
    order: Vec<u32>,
}

impl KeySet {
    /// A list of `size` bytes follows: room for every key it can give.
    fn reserve(&mut self, size: u64) {
        self.bound += size as usize + 1;
        self.bytes.reserve_exact(self.bound - self.bytes.len());
        assert!(
            self.bound <= u32::MAX as usize,
            "ptcatdb: category arena over 4 GiB"
        );
    }
    fn push(&mut self, k: &[u8]) {
        debug_assert!(k.len() <= 255);
        assert!(
            self.bytes.len() + 1 + k.len() <= self.bound,
            "ptcatdb: key arena exceeded its bound (a key longer than its line?)"
        );
        self.bytes.push(k.len() as u8);
        self.bytes.extend_from_slice(k);
        self.n += 1;
    }
    fn get(&self, off: u32) -> &[u8] {
        let o = off as usize;
        &self.bytes[o + 1..o + 1 + self.bytes[o] as usize]
    }
    fn seal(&mut self) {
        let mut o: Vec<u32> = Vec::with_capacity(self.n);
        let mut p = 0usize;
        while p < self.bytes.len() {
            o.push(p as u32);
            p += 1 + self.bytes[p] as usize;
        }
        o.sort_unstable_by(|&a, &b| self.get(a).cmp(self.get(b)));
        o.dedup_by(|a, b| self.get(*a) == self.get(*b));
        self.order = o;
    }
    fn iter(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.order.iter().map(|&i| self.get(i))
    }
}

/// Sorted union of sorted unique streams.
struct Union<'a> {
    heap: BinaryHeap<std::cmp::Reverse<(&'a [u8], usize)>>,
    its: Vec<Box<dyn Iterator<Item = &'a [u8]> + 'a>>,
    last: Option<&'a [u8]>,
}

impl<'a> Union<'a> {
    fn new(mut its: Vec<Box<dyn Iterator<Item = &'a [u8]> + 'a>>) -> Self {
        let mut heap = BinaryHeap::new();
        for (i, it) in its.iter_mut().enumerate() {
            if let Some(k) = it.next() {
                heap.push(std::cmp::Reverse((k, i)));
            }
        }
        Union {
            heap,
            its,
            last: None,
        }
    }
}

impl<'a> Iterator for Union<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        while let Some(std::cmp::Reverse((k, i))) = self.heap.pop() {
            if let Some(n) = self.its[i].next() {
                self.heap.push(std::cmp::Reverse((n, i)));
            }
            if self.last != Some(k) {
                self.last = Some(k);
                return Some(k);
            }
        }
        None
    }
}

/// Feed keys (all *in*) merged with corrections, minimized: an entry a
/// nearer ancestor already decides is dropped; under a correction the feed
/// is dropped.
fn entries<'a>(
    feed: impl Iterator<Item = &'a [u8]> + 'a,
    corr: &'a [(Vec<u8>, bool)],
    value: impl Fn(usize) -> bool + 'a,
) -> impl Iterator<Item = (&'a [u8], bool)> + 'a {
    let mut feed = feed.peekable();
    let mut ci = 0usize;
    // (key, value, is_correction) of the entries above the current key
    let mut stack: Vec<(&'a [u8], bool, bool)> = Vec::new();
    std::iter::from_fn(move || loop {
        let take_corr = match (feed.peek(), corr.get(ci)) {
            (None, None) => return None,
            (Some(_), None) => false,
            (None, Some(_)) => true,
            (Some(f), Some((c, _))) => c.as_slice() <= *f,
        };
        let (k, v, is_corr) = if take_corr {
            let (c, _) = &corr[ci];
            let v = value(ci);
            ci += 1;
            if feed.peek() == Some(&c.as_slice()) {
                feed.next(); // the correction replaces the feed's own entry
            }
            (c.as_slice(), v, true)
        } else {
            (feed.next().unwrap(), true, false)
        };
        while stack
            .last()
            .is_some_and(|(a, _, _)| !host::key_covers(a, k))
        {
            stack.pop();
        }
        if !is_corr && stack.iter().any(|e| e.2) {
            continue; // below a correction
        }
        let inherited = stack.last().is_some_and(|e| e.1);
        if v == inherited {
            if is_corr {
                stack.push((k, v, true)); // still hides the feed below it
            }
            continue;
        }
        stack.push((k, v, is_corr));
        return Some((k, v));
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn build(req: &Request) -> Result<Manifest, String> {
    let tax = taxonomy();
    let unc = tax.uncategorized();
    let mut sets: Vec<KeySet> = (0..tax.categories.len())
        .map(|_| KeySet::default())
        .collect();
    let mut unmapped = BTreeSet::new();
    let mut invalid = 0u64;
    let mut feed_hosts = vec![0u64; tax.categories.len()];

    let file =
        std::fs::File::open(&req.feed).map_err(|e| format!("feed {}: {e}", req.feed.display()))?;
    let mut hasher = Sha256::new();
    let reader = HashingReader {
        inner: file,
        hasher: &mut hasher,
    };
    let mut target: Option<usize> = None; // the category the current list goes to
    crate::feed::read_ut1(reader, |it| match it {
        crate::feed::Item::File { list, size } => {
            target = match tax.ut1_target(list) {
                Ok(t) => t,
                Err(crate::UnknownList) => {
                    unmapped.insert(list.to_string());
                    None
                }
            };
            if let Some(i) = target {
                sets[i].reserve(size);
            }
        }
        crate::feed::Item::Line(line) => {
            if let Some(i) = target {
                match host::key(&host::normalize(line)) {
                    Some(k) => {
                        sets[i].push(&k);
                        feed_hosts[i] += 1;
                    }
                    None => invalid += 1,
                }
            }
        }
    })
    .map_err(|e| format!("feed: {e}"))?;
    let feed_sha256 = hex(&hasher.finalize());
    for s in &mut sets {
        s.seal();
    }

    // corrections: sorted by key, one per host, known categories only
    let mut corr: Vec<(Vec<u8>, BTreeSet<usize>)> = Vec::new();
    for c in &req.corrections {
        let h = host::normalize(&c.host);
        let k = host::key(&h).ok_or_else(|| format!("correction: bad host {:?}", c.host))?;
        let mut cats = BTreeSet::new();
        for id in &c.categories {
            match tax.index(id) {
                Some(i) if i != unc => cats.insert(i),
                _ => return Err(format!("correction {h}: unknown category {id:?}")),
            };
        }
        corr.push((k, cats));
    }
    corr.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(w) = corr.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(format!(
            "correction: host {:?} twice",
            String::from_utf8_lossy(&w[0].0).replace('\0', ".")
        ));
    }
    let corr_keys: Vec<(Vec<u8>, bool)> = corr.iter().map(|(k, _)| (k.clone(), false)).collect();
    let corr = &corr;

    // write into a fresh directory, named by content once known
    std::fs::create_dir_all(&req.out_dir).map_err(|e| format!("{}: {e}", req.out_dir.display()))?;
    let tmp = req.out_dir.join(format!(".build-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let res = (|| {
        let mut cats = BTreeMap::new();
        let mut version = Sha256::new();
        for (i, c) in tax.categories.iter().enumerate() {
            let file = format!("{}.trie", c.id);
            let path = tmp.join(&file);
            let f = std::fs::File::create(&path).map_err(|e| format!("{file}: {e}"))?;
            let mut w = HashingWriter {
                inner: std::io::BufWriter::with_capacity(1 << 20, f),
                hasher: Sha256::new(),
            };
            let st = if i == unc {
                let mk_union = || {
                    Union::new(
                        sets.iter()
                            .enumerate()
                            .filter(|(j, _)| *j != unc)
                            .map(|(_, s)| Box::new(s.iter()) as Box<dyn Iterator<Item = &[u8]>>)
                            .collect(),
                    )
                };
                trie::write_to(
                    || entries(mk_union(), &corr_keys, |ci| !corr[ci].1.is_empty()),
                    &mut w,
                )
            } else {
                trie::write_to(
                    || {
                        entries(sets[i].iter(), &corr_keys, move |ci| {
                            corr[ci].1.contains(&i)
                        })
                    },
                    &mut w,
                )
            };
            let st = st
                .and_then(|st| std::io::Write::flush(&mut w.inner).map(|_| st))
                .map_err(|e| format!("{file}: {e}"))?;
            let sha = hex(&w.hasher.finalize());
            // read back (mapped: no copy on the heap) and checked as ptproxy will
            let back = std::fs::File::open(&path).map_err(|e| format!("{file}: {e}"))?;
            crate::store::Loaded::load(back, crate::store::Storage::Mmap)
                .map_err(|e| format!("{}: wrote a bad trie: {e}", c.id))?;
            version.update(c.id.as_bytes());
            version.update(b"\0");
            version.update(sha.as_bytes());
            let fh = if i == unc {
                feed_hosts.iter().sum()
            } else {
                feed_hosts[i]
            };
            cats.insert(
                c.id.clone(),
                CatInfo {
                    file,
                    sha256: sha,
                    bytes: st.bytes,
                    entries: st.entries,
                    nodes: st.nodes,
                    feed_hosts: fh,
                },
            );
        }
        let version = hex(&version.finalize()[..8]);
        let m = Manifest {
            format: trie::FORMAT,
            version: version.clone(),
            feed_sha256,
            corrections: corr.len(),
            categories: cats,
            unmapped: unmapped.into_iter().collect(),
            invalid_lines: invalid,
        };
        let js = serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?;
        std::fs::write(tmp.join("manifest.json"), js).map_err(|e| format!("manifest: {e}"))?;
        let dst = req.out_dir.join(&version);
        if dst.exists() {
            std::fs::remove_dir_all(&tmp).map_err(|e| e.to_string())?; // same content already there
        } else {
            std::fs::rename(&tmp, &dst).map_err(|e| format!("{}: {e}", dst.display()))?;
        }
        Ok(m)
    })();
    if res.is_err() {
        let _ = std::fs::remove_dir_all(&tmp);
    }
    res
}

/// A version's manifest.
pub fn read_manifest(dir: &Path) -> Result<Manifest, String> {
    let b =
        std::fs::read(dir.join("manifest.json")).map_err(|e| format!("{}: {e}", dir.display()))?;
    serde_json::from_slice(&b).map_err(|e| format!("manifest: {e}"))
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: std::io::Write> std::io::Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct HashingReader<'h, R> {
    inner: R,
    hasher: &'h mut Sha256,
}

impl<R: std::io::Read> std::io::Read for HashingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::feed::tests::tar_gz;
    use crate::UNCATEGORIZED;

    pub fn sample(dir: &Path, corrections: Vec<Correction>) -> (Manifest, PathBuf) {
        let gz = tar_gz(&[
            (
                "blacklists/gambling/domains",
                "casino.example\nbet.example\nwww.bet.example\nBAD..host\n",
                b'0',
            ),
            (
                "blacklists/arjel/domains",
                "lotto.example\ncasino.example\n",
                b'0',
            ),
            (
                "blacklists/social_networks/domains",
                "social.example\n",
                b'0',
            ),
            ("blacklists/games/domains", "play.example\n", b'0'),
            ("blacklists/newlist/domains", "x.example\n", b'0'),
        ]);
        std::fs::create_dir_all(dir).unwrap();
        let feed = dir.join("feed.tar.gz");
        std::fs::write(&feed, gz).unwrap();
        let out = dir.join("out");
        let m = build(&Request {
            feed,
            out_dir: out.clone(),
            corrections,
        })
        .unwrap();
        let v = out.join(&m.version);
        (m, v)
    }

    fn t(v: &Path, id: &str) -> Vec<u8> {
        std::fs::read(v.join(format!("{id}.trie"))).unwrap()
    }

    pub fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ptcatdb-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn builds_merged_pruned_tries() {
        let d = tmpdir("build");
        let (m, v) = sample(&d, vec![]);
        assert_eq!(m.unmapped, ["newlist"]);
        assert_eq!(m.invalid_lines, 1);
        let g = t(&v, "gambling");
        let g = trie::Trie::parse(&g).unwrap();
        for h in ["casino.example", "lotto.example", "a.bet.example"] {
            assert!(g.contains_host(h), "{h}");
        }
        assert!(!g.contains_host("social.example"));
        // casino twice (two lists), www.bet below bet: 3 entries
        assert_eq!(g.entries(), 3);
        assert_eq!(m.categories["gambling"].feed_hosts, 5);
        let any = t(&v, UNCATEGORIZED);
        let any = trie::Trie::parse(&any).unwrap();
        assert!(
            any.contains_host("play.example")
                && any.contains_host("social.example")
                && !any.contains_host("plain.example")
        );
        // deterministic: same input, same version
        let (m2, _) = sample(&d, vec![]);
        assert_eq!(m.version, m2.version);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn corrections_decide_their_subtree() {
        let d = tmpdir("corr");
        let corr = vec![
            Correction {
                host: "bet.example".into(),
                categories: vec!["games".into()],
            },
            Correction {
                host: "ok.casino.example".into(),
                categories: vec![],
            },
        ];
        let (m, v) = sample(&d, corr);
        assert_eq!(m.corrections, 2);
        let g = t(&v, "gambling");
        let g = trie::Trie::parse(&g).unwrap();
        assert!(!g.contains_host("bet.example") && !g.contains_host("www.bet.example"));
        assert!(g.contains_host("casino.example") && !g.contains_host("x.ok.casino.example"));
        let games = t(&v, "games");
        let games = trie::Trie::parse(&games).unwrap();
        assert!(games.contains_host("www.bet.example"));
        let any = t(&v, UNCATEGORIZED);
        let any = trie::Trie::parse(&any).unwrap();
        assert!(any.contains_host("bet.example") && !any.contains_host("ok.casino.example"));
        let bad = build(&Request {
            feed: d.join("feed.tar.gz"),
            out_dir: d.join("o2"),
            corrections: vec![Correction {
                host: "a.example".into(),
                categories: vec!["nope".into()],
            }],
        });
        assert!(bad.is_err());
        if let Ok(st) = std::fs::read_to_string("/proc/self/status") {
            println!(
                "{}",
                st.lines()
                    .filter(|l| l.starts_with("VmHWM"))
                    .collect::<String>()
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod scale {
    use super::*;
    use crate::feed::tests::tar_gz;

    /// `cargo test --release -- --ignored --nocapture scale`: sizes and time
    /// for N synthetic hosts (PTCATDB_SCALE, default 2_000_000).
    #[test]
    #[ignore]
    fn scale() {
        let n: usize = std::env::var("PTCATDB_SCALE")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(2_000_000);
        let mut s = String::with_capacity(n * 20);
        let mut x = 12345u64;
        for i in 0..n {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let tld = ["com", "net", "org", "fr", "ru", "de"][(x >> 60) as usize % 6];
            if i % 5 == 0 {
                s.push_str(&format!("www.site{:x}.{tld}\n", x >> 20));
            } else {
                s.push_str(&format!("site{:x}.{tld}\n", x >> 20));
            }
        }
        let d = tests::tmpdir("scale");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("feed.tar.gz"),
            tar_gz(&[("blacklists/adult/domains", &s, b'0')]),
        )
        .unwrap();
        drop(s);
        let t0 = std::time::Instant::now();
        let m = build(&Request {
            feed: d.join("feed.tar.gz"),
            out_dir: d.join("out"),
            corrections: vec![],
        })
        .unwrap();
        let a = &m.categories["adult"];
        println!(
            "hosts {n}: {:?}, adult trie {} bytes ({:.1} B/host), {} entries, {} nodes",
            t0.elapsed(),
            a.bytes,
            a.bytes as f64 / n as f64,
            a.entries,
            a.nodes
        );
        if let Ok(st) = std::fs::read_to_string("/proc/self/status") {
            println!(
                "{}",
                st.lines()
                    .filter(|l| l.starts_with("VmHWM"))
                    .collect::<String>()
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
