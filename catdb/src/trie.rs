//! One category's trie: file format, zero-copy reader, writer.
//!
//! Labels go last first (`com` → `example` → `www`). A node may carry a
//! value: *in* ("this suffix and below are in the category") or *out* (an
//! exception below an *in*). A lookup returns the value of the deepest node
//! on the host's path that has one; none = not in the category.
//!
//! Built minimal: entries a nearer ancestor already decides are dropped, and
//! nodes with the same value and the same edges are one node (identical
//! subtrees are shared; the equivalence classes come from hashing finished
//! nodes, children before parents). Two leaves are fixed: node 0 = *in*,
//! node 1 = *out*.
//!
//! Layout, all u32 little-endian:
//! ```text
//! header   magic "ZCAT", format(1), n_labels, label_bytes, n_nodes, n_edges, root, entries
//! offsets  n_labels+1 (into the label blob; labels sorted bytewise, unique)
//! blob     label_bytes, padded to 4
//! nodes    n_nodes × (first_edge, count | value << 30)   value: 0 none, 1 in, 2 out
//! edges    n_edges × (label, child)                       sorted by label per node
//! ```
//! A child's id is below its parent's (or a leaf), which `parse` checks, so
//! any file that parses is a DAG and every lookup ends.

use crate::fixed::Fixed;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

pub const MAGIC: &[u8; 4] = b"ZCAT";
pub const FORMAT: u32 = 1;
const HEADER: usize = 32;
const VAL_SHIFT: u32 = 30;
const COUNT_MASK: u32 = (1 << VAL_SHIFT) - 1;
const LEAF_IN: u32 = 0;
const LEAF_OUT: u32 = 1;

fn rd(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// A parsed trie over borrowed bytes.
#[derive(Clone, Copy)]
pub struct Trie<'a> {
    offsets: &'a [u8],
    blob: &'a [u8],
    nodes: &'a [u8],
    edges: &'a [u8],
    n_labels: usize,
    n_nodes: usize,
    root: u32,
    entries: u32,
}

impl<'a> Trie<'a> {
    /// Checks the whole structure once, so lookups need no checks.
    pub fn parse(b: &'a [u8]) -> Result<Trie<'a>, String> {
        if b.len() < HEADER || &b[0..4] != MAGIC {
            return Err("trie: bad magic".into());
        }
        if rd(b, 4) != FORMAT {
            return Err(format!("trie: format {} (want {FORMAT})", rd(b, 4)));
        }
        let (n_labels, label_bytes, n_nodes, n_edges) = (
            rd(b, 8) as usize,
            rd(b, 12) as usize,
            rd(b, 16) as usize,
            rd(b, 20) as usize,
        );
        let (root, entries) = (rd(b, 24), rd(b, 28));
        let off_len = (n_labels + 1).checked_mul(4).ok_or("trie: size")?;
        let blob_len = label_bytes.checked_add(3).ok_or("trie: size")? & !3;
        let nodes_len = n_nodes.checked_mul(8).ok_or("trie: size")?;
        let edges_len = n_edges.checked_mul(8).ok_or("trie: size")?;
        let total = [HEADER, off_len, blob_len, nodes_len, edges_len]
            .iter()
            .try_fold(0usize, |a, x| a.checked_add(*x))
            .ok_or("trie: size")?;
        if total != b.len() {
            return Err(format!("trie: {} bytes, header says {total}", b.len()));
        }
        let mut p = HEADER;
        let offsets = &b[p..p + off_len];
        p += off_len;
        let blob = &b[p..p + label_bytes];
        p += blob_len;
        let nodes = &b[p..p + nodes_len];
        p += nodes_len;
        let edges = &b[p..p + edges_len];
        let t = Trie {
            offsets,
            blob,
            nodes,
            edges,
            n_labels,
            n_nodes,
            root,
            entries,
        };
        // labels: offsets monotonic, in range, sorted and unique
        if rd(offsets, 0) != 0 || rd(offsets, n_labels * 4) as usize != label_bytes {
            return Err("trie: label offsets".into());
        }
        if (0..n_labels).any(|i| rd(offsets, i * 4) > rd(offsets, i * 4 + 4)) {
            return Err("trie: label offsets".into());
        }
        for i in 1..n_labels {
            if t.label(i - 1) >= t.label(i) {
                return Err("trie: labels not sorted".into());
            }
        }
        if n_nodes < 2 || root as usize >= n_nodes {
            return Err("trie: nodes".into());
        }
        for n in 0..n_nodes {
            let (start, meta) = (rd(nodes, n * 8) as usize, rd(nodes, n * 8 + 4));
            let (count, val) = ((meta & COUNT_MASK) as usize, meta >> VAL_SHIFT);
            if val > 2 || start.checked_add(count).is_none_or(|e| e > n_edges) {
                return Err(format!("trie: node {n}"));
            }
            if n < 2 && (count != 0 || val != if n == 0 { 1 } else { 2 }) {
                return Err("trie: leaves".into());
            }
            let mut prev = None;
            for e in start..start + count {
                let (l, c) = (rd(edges, e * 8), rd(edges, e * 8 + 4));
                if l as usize >= n_labels || prev.is_some_and(|p| p >= l) {
                    return Err(format!("trie: node {n} edges"));
                }
                if c >= 2 && c as usize >= n {
                    return Err(format!("trie: node {n}: child {c} not below it"));
                }
                prev = Some(l);
            }
        }
        Ok(t)
    }

    fn label(&self, i: usize) -> &'a [u8] {
        &self.blob[rd(self.offsets, i * 4) as usize..rd(self.offsets, i * 4 + 4) as usize]
    }

    fn label_id(&self, l: &[u8]) -> Option<u32> {
        let (mut lo, mut hi) = (0usize, self.n_labels);
        while lo < hi {
            let mid = (lo + hi) / 2;
            match self.label(mid).cmp(l) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid as u32),
            }
        }
        None
    }

    fn node(&self, n: u32) -> (usize, usize, u32) {
        let i = n as usize * 8;
        let meta = rd(self.nodes, i + 4);
        (
            rd(self.nodes, i) as usize,
            (meta & COUNT_MASK) as usize,
            meta >> VAL_SHIFT,
        )
    }

    fn child(&self, start: usize, count: usize, label: u32) -> Option<u32> {
        let (mut lo, mut hi) = (start, start + count);
        while lo < hi {
            let mid = (lo + hi) / 2;
            match rd(self.edges, mid * 8).cmp(&label) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(rd(self.edges, mid * 8 + 4)),
            }
        }
        None
    }

    /// Whether a host (its labels last first, see `host::rev_labels`) is in.
    pub fn contains(&self, labels: &[&[u8]]) -> bool {
        let mut node = self.root;
        let mut res = false;
        let mut it = labels.iter();
        loop {
            let (start, count, val) = self.node(node);
            match val {
                1 => res = true,
                2 => res = false,
                _ => {}
            }
            let Some(l) = it.next() else { return res };
            if count == 0 {
                return res;
            }
            let Some(lid) = self.label_id(l) else {
                return res;
            };
            match self.child(start, count, lid) {
                Some(c) => node = c,
                None => return res,
            }
        }
    }

    pub fn contains_host(&self, host: &str) -> bool {
        crate::host::rev_labels(host).is_some_and(|l| self.contains(&l))
    }

    /// Entries after minimization (what the trie decides explicitly).
    pub fn entries(&self) -> u32 {
        self.entries
    }
    pub fn nodes(&self) -> usize {
        self.n_nodes
    }
}

/// One explicit entry of a trie: a suffix (labels last first) and its value
/// (true = in, false = an exception).
pub type Entry<'a> = (Vec<&'a [u8]>, bool);

impl<'a> Trie<'a> {
    fn label_lower_bound(&self, l: &[u8]) -> u32 {
        let (mut lo, mut hi) = (0usize, self.n_labels);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if self.label(mid) < l {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo as u32
    }

    /// First edge of a node whose label id is >= `label`.
    fn edge_lower_bound(&self, start: usize, count: usize, label: u32) -> usize {
        let (mut lo, mut hi) = (start, start + count);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if rd(self.edges, mid * 8) < label {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// The entries under `under` (labels last first; empty = all), in key
    /// order (parents first, siblings bytewise), strictly after `after` if
    /// given (a key from an earlier call: the next page). `f` returns false
    /// to stop. Cost: the depth of `after` to seek, then the entries visited.
    pub fn walk(
        &self,
        under: &[&[u8]],
        after: Option<&[&[u8]]>,
        mut f: impl FnMut(&[&'a [u8]], bool) -> bool,
    ) {
        // descend to `under`
        let mut node = self.root;
        let mut path: Vec<&'a [u8]> = Vec::new();
        for l in under {
            let (start, count, _) = self.node(node);
            let Some(lid) = self.label_id(l) else { return };
            let Some(c) = self.child(start, count, lid) else {
                return;
            };
            path.push(self.label(lid as usize));
            node = c;
        }
        // frames: (node, next edge, end); path[i] is the label taken from frame i-1
        let base = path.len();
        let mut stack: Vec<(u32, usize, usize)> = Vec::new();
        let (start, count, val) = self.node(node);
        match after.filter(|a| a.len() >= base && a[..base] == *under) {
            Some(a) => {
                // seek: everything up to and including `after` is skipped
                let mut n = node;
                let mut d = base;
                loop {
                    let (start, count, _) = self.node(n);
                    if d == a.len() {
                        stack.push((n, start, start + count)); // `after` itself: its children follow it
                        break;
                    }
                    let lb = self.label_lower_bound(a[d]);
                    let e = self.edge_lower_bound(start, count, lb);
                    let exact = e < start + count
                        && rd(self.edges, e * 8) == lb
                        && self.label(lb as usize) == a[d];
                    if !exact {
                        stack.push((n, e, start + count));
                        break;
                    }
                    stack.push((n, e + 1, start + count));
                    let c = rd(self.edges, e * 8 + 4);
                    path.push(self.label(lb as usize));
                    n = c;
                    d += 1;
                }
            }
            None if after.is_some_and(|a| a > under) => return, // after the whole subtree
            None => {
                if val != 0 && !f(&path, val == 1) {
                    return;
                }
                stack.push((node, start, start + count));
            }
        }
        while let Some(top) = stack.last_mut() {
            if top.1 == top.2 {
                stack.pop();
                if path.len() > base {
                    path.pop();
                }
                continue;
            }
            let e = top.1;
            top.1 += 1;
            let (l, c) = (rd(self.edges, e * 8), rd(self.edges, e * 8 + 4));
            // the path holds one label per frame below the base frame
            path.truncate(base + stack.len() - 1);
            path.push(self.label(l as usize));
            let (cs, cc, cv) = self.node(c);
            if cv != 0 && !f(&path, cv == 1) {
                return;
            }
            stack.push((c, cs, cs + cc));
        }
    }
}

/// A key as a host name (labels first to last).
pub fn host_of(labels: &[&[u8]]) -> String {
    let v: Vec<&str> = labels
        .iter()
        .rev()
        .map(|l| std::str::from_utf8(l).unwrap_or("?"))
        .collect();
    v.join(".")
}

/// What `write_to` wrote.
#[derive(Clone, Copy, Debug)]
pub struct Stats {
    pub bytes: u64,
    pub nodes: u32,
    pub entries: u32,
}

/// Writes a trie from entries `(key, in)` in strictly increasing key order
/// (keys as `host::key`) into a Vec (tests, small tries).
pub fn write<'k, I, F>(entries: F) -> Vec<u8>
where
    I: Iterator<Item = (&'k [u8], bool)>,
    F: Fn() -> I,
{
    let mut v = Vec::new();
    write_to(entries, &mut v).expect("writing to a Vec");
    v
}

/// Writes a trie from entries `(key, in)` in strictly increasing key order
/// (keys as `host::key`) to `out`. `entries` is called twice: the first
/// pass collects the labels and the exact bounds of everything the second
/// pass builds (so nothing there grows past what was reserved); nothing per
/// entry is held in between. The bytes go out as they are produced.
pub fn write_to<'k, I, F, W>(entries: F, out: &mut W) -> std::io::Result<Stats>
where
    I: Iterator<Item = (&'k [u8], bool)>,
    F: Fn() -> I,
    W: std::io::Write,
{
    // 1. labels (sorted, unique) and the bounds, from a dry run of the
    //    structure. The label count is not known before: the table grows
    //    only when sorting out duplicates leaves it more than 3/4 full.
    let mut labels: Vec<&'k [u8]> = Vec::with_capacity(1 << 16);
    let mut prev: Vec<&'k [u8]> = Vec::new();
    let mut pending: Vec<u32> = vec![0]; // edges each node on the path holds so far
    let (mut stack, mut max_stack, mut pushed, mut internal, mut n_entries) =
        (0usize, 0usize, 0usize, 0usize, 0u32);
    let collapse = |pending: &mut Vec<u32>,
                    to: usize,
                    stack: &mut usize,
                    max_stack: &mut usize,
                    internal: &mut usize| {
        while pending.len() > to {
            let c = pending.pop().unwrap() as usize;
            *stack -= c; // its edges leave the stack ...
            if c > 0 {
                *internal += 1;
            }
            *pending.last_mut().unwrap() += 1; // ... and it becomes an edge of its parent
            *stack += 1;
            *max_stack = (*max_stack).max(*stack);
        }
    };
    for (k, _) in entries() {
        let ls: Vec<&'k [u8]> = k.split(|&b| b == 0).collect();
        for &l in &ls {
            if labels.len() == labels.capacity() {
                labels.sort_unstable();
                labels.dedup();
                if labels.len() > labels.capacity() / 4 * 3 {
                    labels.reserve_exact(labels.capacity());
                }
            }
            labels.push(l);
        }
        let cp = prev.iter().zip(&ls).take_while(|(a, b)| a == b).count();
        assert!(
            cp < ls.len() && (prev.is_empty() || ls > prev),
            "trie::write: keys must increase"
        );
        collapse(
            &mut pending,
            cp + 1,
            &mut stack,
            &mut max_stack,
            &mut internal,
        );
        pending.extend(std::iter::repeat_n(0, ls.len() - cp));
        pushed += ls.len() - cp;
        prev = ls;
        n_entries += 1;
    }
    collapse(&mut pending, 1, &mut stack, &mut max_stack, &mut internal);
    drop(prev);
    labels.sort_unstable();
    labels.dedup();
    let lid = |l: &[u8]| labels.binary_search(&l).expect("label collected") as u32;

    // 2. structure: sorted insertion, finishing nodes as soon as no later
    //    entry can reach them (children before parents). The edges of the
    //    nodes on the path sit on one stack (a node's are on top while it is
    //    finished). Bounds: every node made is one pushed in the dry run (+
    //    the two leaves and the root), and so is every edge written; the
    //    stack peaks where the dry run's did; only internal nodes register.
    let mut b = Builder {
        nodes: Fixed::new(pushed + 3, "trie nodes"),
        edges: Fixed::new(pushed, "trie edges"),
        register: HashMap::with_capacity(internal),
    };
    b.nodes.push((0, 1 << VAL_SHIFT));
    b.nodes.push((0, 2 << VAL_SHIFT));
    let mut st: Fixed<(u32, u32)> = Fixed::new(max_stack, "trie edge stack");
    // (label, value, where its edges start on the stack)
    let mut path: Vec<(u32, u32, usize)> = vec![(0, 0, 0)];
    let mut prev: Vec<u32> = Vec::new();
    let pop = |path: &mut Vec<(u32, u32, usize)>, st: &mut Fixed<(u32, u32)>, b: &mut Builder| {
        let (label, val, start) = path.pop().unwrap();
        let id = b.finish(val, &st.as_slice()[start..]);
        st.truncate(start);
        st.push((label, id));
    };
    for (k, v) in entries() {
        let ls: Vec<u32> = k.split(|&b| b == 0).map(lid).collect();
        let cp = prev.iter().zip(&ls).take_while(|(a, b)| a == b).count();
        while path.len() > cp + 1 {
            pop(&mut path, &mut st, &mut b);
        }
        for &l in &ls[cp..] {
            path.push((l, 0, st.len()));
        }
        path.last_mut().unwrap().1 = if v { 1 } else { 2 };
        prev = ls;
    }
    while path.len() > 1 {
        pop(&mut path, &mut st, &mut b);
    }
    // the root is a node of its own even when it equals another (it is the entry point)
    let (_, rval, _) = path.pop().unwrap();
    let root = b.push(rval, st.as_slice());
    drop(st);

    // 3. bytes, straight out
    let label_bytes: usize = labels.iter().map(|l| l.len()).sum();
    let mut n = 0u64;
    let mut put = |out: &mut W, b: &[u8]| -> std::io::Result<()> {
        n += b.len() as u64;
        out.write_all(b)
    };
    let mut hdr = [0u8; HEADER];
    hdr[0..4].copy_from_slice(MAGIC);
    for (i, x) in [
        FORMAT,
        labels.len() as u32,
        label_bytes as u32,
        b.nodes.len() as u32,
        b.edges.len() as u32,
        root,
        n_entries,
    ]
    .iter()
    .enumerate()
    {
        hdr[4 + i * 4..8 + i * 4].copy_from_slice(&x.to_le_bytes());
    }
    put(out, &hdr)?;
    let mut off = 0u32;
    put(out, &off.to_le_bytes())?;
    for l in &labels {
        off += l.len() as u32;
        put(out, &off.to_le_bytes())?;
    }
    for l in &labels {
        put(out, l)?;
    }
    put(out, &[0u8; 3][..(4 - label_bytes % 4) % 4])?;
    for (s, m) in b.nodes.as_slice() {
        put(out, &s.to_le_bytes())?;
        put(out, &m.to_le_bytes())?;
    }
    for (l, c) in b.edges.as_slice() {
        put(out, &l.to_le_bytes())?;
        put(out, &c.to_le_bytes())?;
    }
    Ok(Stats {
        bytes: n,
        nodes: b.nodes.len() as u32,
        entries: n_entries,
    })
}

struct Builder {
    nodes: Fixed<(u32, u32)>,
    edges: Fixed<(u32, u32)>,
    /// hash of (value, edges) → nodes with that hash
    register: HashMap<u64, Vec<u32>>,
}

impl Builder {
    fn push(&mut self, val: u32, edges: &[(u32, u32)]) -> u32 {
        let id = self.nodes.len() as u32;
        assert!(
            edges.len() <= COUNT_MASK as usize,
            "trie: node with too many edges"
        );
        self.nodes.push((
            self.edges.len() as u32,
            edges.len() as u32 | val << VAL_SHIFT,
        ));
        self.edges.extend_from_slice(edges);
        id
    }

    /// The node for (val, edges): a leaf, an equal node already finished, or a new one.
    fn finish(&mut self, val: u32, edges: &[(u32, u32)]) -> u32 {
        if edges.is_empty() {
            return if val == 1 { LEAF_IN } else { LEAF_OUT };
        }
        let mut h = std::collections::hash_map::DefaultHasher::new();
        val.hash(&mut h);
        edges.hash(&mut h);
        let h = h.finish();
        if let Some(c) = self.register.get(&h) {
            for &id in c {
                let (s, m) = self.nodes[id as usize];
                if m >> VAL_SHIFT == val
                    && (m & COUNT_MASK) as usize == edges.len()
                    && self.edges.as_slice()[s as usize..s as usize + edges.len()] == *edges
                {
                    return id;
                }
            }
        }
        let id = self.push(val, edges);
        self.register.entry(h).or_default().push(id);
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::key;

    fn build(hosts: &[(&str, bool)]) -> Vec<u8> {
        let mut ks: Vec<(Vec<u8>, bool)> =
            hosts.iter().map(|(h, v)| (key(h).unwrap(), *v)).collect();
        ks.sort();
        write(|| ks.iter().map(|(k, v)| (k.as_slice(), *v)))
    }

    #[test]
    fn suffix_semantics_and_exceptions() {
        let b = build(&[
            ("example.com", true),
            ("ok.example.com", false),
            ("bad.ok.example.com", true),
            ("10.0.0.1", true),
        ]);
        let t = Trie::parse(&b).unwrap();
        assert!(t.contains_host("example.com"));
        assert!(t.contains_host("www.example.com"));
        assert!(!t.contains_host("ok.example.com"));
        assert!(!t.contains_host("x.ok.example.com"));
        assert!(t.contains_host("bad.ok.example.com"));
        assert!(t.contains_host("z.bad.ok.example.com"));
        assert!(!t.contains_host("com"));
        assert!(!t.contains_host("badexample.com"));
        assert!(!t.contains_host("other.org"));
        assert!(t.contains_host("10.0.0.1"));
        assert!(!t.contains_host("0.0.1"));
    }

    #[test]
    fn identical_subtrees_are_shared() {
        // a.x.com / b.x.com and a.y.com / b.y.com: the x and y nodes are equal
        let b = build(&[
            ("a.x.com", true),
            ("b.x.com", true),
            ("a.y.com", true),
            ("b.y.com", true),
        ]);
        let t = Trie::parse(&b).unwrap();
        // leaves(2) + one shared {a,b} node + com + root
        assert_eq!(t.nodes(), 5);
        for h in ["a.x.com", "b.y.com", "q.a.y.com"] {
            assert!(t.contains_host(h), "{h}");
        }
        assert!(!t.contains_host("c.x.com"));
    }

    #[test]
    fn empty_and_corrupt() {
        let b = write(std::iter::empty);
        let t = Trie::parse(&b).unwrap();
        assert!(!t.contains_host("example.com"));
        let good = build(&[("example.com", true), ("a.b.c", true)]);
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0xff;
            if let Ok(t) = Trie::parse(&bad) {
                // still a DAG: lookups end
                t.contains_host("example.com");
                t.contains_host("x.a.b.c");
            }
        }
        assert!(Trie::parse(&good[..good.len() - 4]).is_err());
    }
}

#[cfg(test)]
mod prop {
    use super::*;
    use crate::host::{covers, key};

    /// Small LCG: deterministic, no dependency.
    pub struct Lcg(pub u64);
    impl Lcg {
        pub fn next(&mut self, n: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) % n
        }
        pub fn host(&mut self, labels: &[&str]) -> String {
            let n = 1 + self.next(3) as usize;
            let mut v: Vec<&str> = (0..n)
                .map(|_| labels[self.next(labels.len() as u64) as usize])
                .collect();
            v.push(["com", "net", "jp"][self.next(3) as usize]);
            v.join(".")
        }
    }

    fn walked(
        t: &Trie,
        under: &[&[u8]],
        after: Option<&[&[u8]]>,
        limit: usize,
    ) -> Vec<(String, bool)> {
        let mut v = Vec::new();
        t.walk(under, after, |k, val| {
            v.push((host_of(k), val));
            v.len() < limit
        });
        v
    }

    #[test]
    fn walk_lists_entries_in_key_order_with_seek() {
        let labels = ["a", "b", "ab", "www", "x-y", "example", "e"];
        for seed in 0..40 {
            let mut r = Lcg(seed);
            let mut entries: std::collections::BTreeMap<Vec<u8>, (String, bool)> =
                Default::default();
            for _ in 0..(1 + r.next(60)) {
                let h = r.host(&labels);
                entries.insert(key(&h).unwrap(), (h, r.next(4) != 0));
            }
            let want: Vec<(String, bool)> = entries.values().cloned().collect();
            let b = write(|| entries.iter().map(|(k, (_, v))| (k.as_slice(), *v)));
            let t = Trie::parse(&b).unwrap();
            assert_eq!(walked(&t, &[], None, usize::MAX), want, "seed {seed}");
            // pages of 3 give the same list
            let mut paged = Vec::new();
            let mut cur: Option<String> = None;
            loop {
                let after = cur.as_deref().map(|h| crate::host::rev_labels(h).unwrap());
                let page = walked(&t, &[], after.as_deref(), 3);
                if page.is_empty() {
                    break;
                }
                cur = Some(page.last().unwrap().0.clone());
                paged.extend(page);
            }
            assert_eq!(paged, want, "seed {seed} paged");
            // seeking from a key that is not an entry
            for _ in 0..20 {
                let h = r.host(&labels);
                let k = key(&h).unwrap();
                let after = crate::host::rev_labels(&h).unwrap();
                let exp: Vec<(String, bool)> = entries
                    .range::<Vec<u8>, _>((std::ops::Bound::Excluded(k), std::ops::Bound::Unbounded))
                    .map(|(_, v)| v.clone())
                    .collect();
                assert_eq!(
                    walked(&t, &[], Some(&after), usize::MAX),
                    exp,
                    "seed {seed} after {h}"
                );
            }
            // under a suffix: it and its descendants only, also paged
            for u in ["com", "example.com", "a.jp", "nope.net"] {
                let ul = crate::host::rev_labels(u).unwrap();
                let exp: Vec<(String, bool)> =
                    want.iter().filter(|(h, _)| covers(u, h)).cloned().collect();
                assert_eq!(
                    walked(&t, &ul, None, usize::MAX),
                    exp,
                    "seed {seed} under {u}"
                );
                if exp.len() > 1 {
                    let first = crate::host::rev_labels(&exp[0].0).unwrap();
                    assert_eq!(
                        walked(&t, &ul, Some(&first), usize::MAX),
                        exp[1..].to_vec(),
                        "seed {seed} under {u} after first"
                    );
                }
                // an `after` past the subtree: nothing; before it: all
                assert!(walked(&t, &ul, Some(&[b"zzz".as_slice()]), usize::MAX).is_empty());
                assert_eq!(walked(&t, &ul, Some(&[b"0".as_slice()]), usize::MAX), exp);
            }
        }
    }

    #[test]
    fn agrees_with_naive_deepest_entry() {
        let labels = ["a", "b", "ab", "www", "x-y", "example", "e"];
        for seed in 0..40 {
            let mut r = Lcg(seed);
            let mut entries: std::collections::BTreeMap<String, bool> = Default::default();
            for _ in 0..(5 + r.next(60)) {
                let h = r.host(&labels);
                let v = r.next(4) != 0;
                entries.insert(h, v);
            }
            // naive: the deepest listed suffix decides
            let naive = |h: &str| {
                entries
                    .iter()
                    .filter(|(e, _)| covers(e, h))
                    .max_by_key(|(e, _)| e.len())
                    .is_some_and(|(_, v)| *v)
            };
            let mut ks: Vec<(Vec<u8>, bool)> =
                entries.iter().map(|(h, v)| (key(h).unwrap(), *v)).collect();
            ks.sort();
            // the builder expects minimized input (build::entries does it); feed it raw here:
            // raw input is valid too, the result must still agree
            let b = write(|| ks.iter().map(|(k, v)| (k.as_slice(), *v)));
            let t = Trie::parse(&b).unwrap();
            for _ in 0..300 {
                let h = r.host(&labels);
                assert_eq!(t.contains_host(&h), naive(&h), "seed {seed} host {h}");
            }
        }
    }
}
