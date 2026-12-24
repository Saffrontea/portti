//! ptproxy DLP engine: streaming detectors for request bodies.
//!
//! A [`Scanner`] is fed the body chunk by chunk and says which bytes may be
//! passed on. It holds back the last [`Scanner::raw_hold`] bytes: every detector
//! has a longest match it can make, and a match that is not complete yet
//! always starts inside the held bytes. So when a detector fires, **no byte
//! of the match has been released** (bytes before it have). A rule that
//! blocks then stops the body: nothing more is released.
//!
//! What it reports is the detector and a count, never the matched text.
//!
//! Detectors:
//! - `credit_card`: 13–19 digits, single spaces or hyphens between digits,
//!   first digit 2–6, Luhn check.
//! - `my_number`: Japan's Individual Number, 12 digits (`123456789018` or
//!   `1234 5678 9018`), check digit per the 個人番号 rule.
//! - `secrets`: PEM private keys, AWS access key ids, GitHub, Slack and
//!   Google API tokens (reported as `secrets:<kind>`).
//! - per rule: `pattern:<rule>:<name>` (a regex, longest match `max_len`)
//!   and `keyword:<rule>` (case-insensitive literals).
//!
//! `application/x-www-form-urlencoded` bodies are scanned after `%XX`/`+`
//! decoding (state is kept across chunks); anything else as raw bytes.

use std::sync::{Arc, OnceLock};

use regex::bytes::Regex;

pub const DETECTORS: &[&str] = &["credit_card", "my_number", "secrets"];
pub const DEFAULT_MAX_LEN: usize = 256;
pub const MAX_MAX_LEN: usize = 4096;

/// Bytes before the window kept for context (word boundaries, separators).
const CTX: usize = 8;
/// Longest card candidate: 19 digits and 18 separators.
const CARD_MAX: usize = 37;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    Monitor,
    Block,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Monitor => "monitor",
            Action::Block => "block",
        }
    }
}

/// A rule's own regex.
#[derive(Clone, Debug)]
pub struct Pattern {
    pub name: String,
    pub regex: String,
    /// Longest match it is expected to make (the hold-back guarantee holds
    /// up to this length). Default DEFAULT_MAX_LEN.
    pub max_len: Option<usize>,
}

#[derive(Clone)]
enum Kind {
    Card,
    MyNumber,
    Re(Arc<Regex>),
}

#[derive(Clone)]
struct Probe {
    id: Arc<str>,
    kind: Kind,
    max_len: usize,
}

/// A rule ready to scan with: what it looks for and what it does.
pub struct CompiledRule {
    pub name: String,
    pub action: Action,
    min_matches: u64,
    probes: Vec<Probe>,
}

impl std::fmt::Debug for CompiledRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<&str> = self.probes.iter().map(|p| &*p.id).collect();
        f.debug_struct("CompiledRule")
            .field("name", &self.name)
            .field("action", &self.action)
            .field("min_matches", &self.min_matches)
            .field("probes", &ids)
            .finish()
    }
}

fn secrets() -> &'static [Probe] {
    static S: OnceLock<Vec<Probe>> = OnceLock::new();
    S.get_or_init(|| {
        [
            ("pem_private_key", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----", 64),
            // (?-u:\b): an ASCII word boundary, so a key right next to
            // Japanese text (キーはAKIA…です) still has its boundaries
            ("aws_access_key", r"(?-u:\b)(?:AKIA|ASIA)[0-9A-Z]{16}(?-u:\b)", 22),
            ("github_token", r"(?-u:\b)gh[pousr]_[A-Za-z0-9]{36}(?-u:\b)", 42),
            ("github_token", r"(?-u:\b)github_pat_[A-Za-z0-9_]{82}(?-u:\b)", 95),
            ("slack_token", r"(?-u:\b)xox[abprs]-[A-Za-z0-9-]{10,200}", 210),
            ("google_api_key", r"(?-u:\b)AIza[0-9A-Za-z_-]{35}", 41),
        ]
        .into_iter()
        .map(|(kind, re, max_len)| Probe { id: format!("secrets:{kind}").into(), kind: Kind::Re(Arc::new(Regex::new(re).expect("built-in regex"))), max_len })
        .collect()
    })
}

impl CompiledRule {
    pub fn compile(
        name: &str,
        action: Action,
        detectors: &[String],
        patterns: &[Pattern],
        keywords: &[String],
        min_matches: u64,
    ) -> Result<CompiledRule, String> {
        let mut probes = Vec::new();
        for d in detectors {
            match d.as_str() {
                "credit_card" => probes.push(Probe {
                    id: "credit_card".into(),
                    kind: Kind::Card,
                    max_len: CARD_MAX,
                }),
                "my_number" => probes.push(Probe {
                    id: "my_number".into(),
                    kind: Kind::MyNumber,
                    max_len: 14,
                }),
                "secrets" => probes.extend(secrets().iter().cloned()),
                x => {
                    return Err(format!(
                        "dlp rule {name}: unknown detector {x:?} (known: {})",
                        DETECTORS.join(", ")
                    ))
                }
            }
        }
        for p in patterns {
            let max_len = p.max_len.unwrap_or(DEFAULT_MAX_LEN);
            if max_len == 0 || max_len > MAX_MAX_LEN {
                return Err(format!(
                    "dlp rule {name}: pattern {}: max_len must be 1..={MAX_MAX_LEN}",
                    p.name
                ));
            }
            let re = re2_ascii(&p.regex)
                .and_then(|r| Regex::new(&r).map_err(|e| e.to_string()))
                .map_err(|e| format!("dlp rule {name}: pattern {}: {e}", p.name))?;
            probes.push(Probe {
                id: format!("pattern:{name}:{}", p.name).into(),
                kind: Kind::Re(Arc::new(re)),
                max_len,
            });
        }
        if !keywords.is_empty() {
            if keywords.iter().any(|k| k.is_empty()) {
                return Err(format!("dlp rule {name}: empty keyword"));
            }
            let max_len = keywords.iter().map(|k| k.len()).max().unwrap_or(1);
            if max_len > MAX_MAX_LEN {
                return Err(format!(
                    "dlp rule {name}: keyword longer than {MAX_MAX_LEN} bytes"
                ));
            }
            let alt: Vec<String> = keywords.iter().map(|k| regex::escape(k)).collect();
            let re = Regex::new(&format!("(?i)(?:{})", alt.join("|")))
                .map_err(|e| format!("dlp rule {name}: keywords: {e}"))?;
            probes.push(Probe {
                id: format!("keyword:{name}").into(),
                kind: Kind::Re(Arc::new(re)),
                max_len,
            });
        }
        if probes.is_empty() {
            return Err(format!(
                "dlp rule {name}: needs detectors, patterns or keywords"
            ));
        }
        // The guarantee covers the finding that fires a rule; with N > 1 the
        // findings before the Nth would already have been released.
        if action == Action::Block && min_matches > 1 {
            return Err(format!(
                "dlp rule {name}: min_matches > 1 is for monitor rules (a block rule stops at its first finding)"
            ));
        }
        Ok(CompiledRule {
            name: name.to_string(),
            action,
            min_matches: min_matches.max(1),
            probes,
        })
    }
}

/// A rule's regex with the meaning ptctl validated it with (Go's regexp,
/// RE2): `\d`, `\w`, `\s`, `\b` and `\B` are ASCII there, Unicode in Rust's
/// regex, where `\b` would see no boundary between は and AKIA… and `\d`
/// would match full-width digits. Rewritten on the syntax tree (never on
/// the text), everything else kept as written.
fn re2_ascii(pattern: &str) -> Result<String, String> {
    use regex_syntax::ast::{
        parse::Parser, visit, Assertion, AssertionKind, Ast, ClassPerl, ClassPerlKind,
        ClassSetItem, Visitor,
    };
    fn perl(c: &ClassPerl) -> &'static str {
        // \x20, not a space: also right under (?x)
        match (&c.kind, c.negated) {
            (ClassPerlKind::Digit, false) => r"[0-9]",
            (ClassPerlKind::Digit, true) => r"[^0-9]",
            (ClassPerlKind::Word, false) => r"[0-9A-Za-z_]",
            (ClassPerlKind::Word, true) => r"[^0-9A-Za-z_]",
            (ClassPerlKind::Space, false) => r"[\t\n\f\r\x20]",
            (ClassPerlKind::Space, true) => r"[^\t\n\f\r\x20]",
        }
    }
    fn boundary(a: &Assertion) -> Option<&'static str> {
        match a.kind {
            AssertionKind::WordBoundary => Some(r"(?-u:\b)"),
            AssertionKind::NotWordBoundary => Some(r"(?-u:\B)"),
            _ => None,
        }
    }
    struct Edits(Vec<(usize, usize, &'static str)>);
    impl Visitor for Edits {
        type Output = Vec<(usize, usize, &'static str)>;
        type Err = std::convert::Infallible;
        fn finish(self) -> Result<Self::Output, Self::Err> {
            Ok(self.0)
        }
        fn visit_pre(&mut self, ast: &Ast) -> Result<(), Self::Err> {
            match ast {
                Ast::ClassPerl(c) => self
                    .0
                    .push((c.span.start.offset, c.span.end.offset, perl(c))),
                Ast::Assertion(a) => {
                    if let Some(r) = boundary(a) {
                        self.0.push((a.span.start.offset, a.span.end.offset, r));
                    }
                }
                _ => {}
            }
            Ok(())
        }
        fn visit_class_set_item_pre(&mut self, item: &ClassSetItem) -> Result<(), Self::Err> {
            if let ClassSetItem::Perl(c) = item {
                // a nested class: [a\d] -> [a[0-9]]
                self.0
                    .push((c.span.start.offset, c.span.end.offset, perl(c)));
            }
            Ok(())
        }
    }
    let ast = Parser::new().parse(pattern).map_err(|e| e.to_string())?;
    let mut edits = match visit(&ast, Edits(Vec::new())) {
        Ok(e) => e,
        Err(never) => match never {},
    };
    edits.sort_by_key(|e| e.0);
    let mut out = String::with_capacity(pattern.len() + 16 * edits.len());
    let mut at = 0;
    for (s, e, r) in edits {
        out.push_str(&pattern[at..s]);
        out.push_str(r);
        at = e;
    }
    out.push_str(&pattern[at..]);
    Ok(out)
}

/// What to do with the bytes fed so far./// What to do with the bytes fed so far.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Pass these bytes on (possibly none yet).
    Pass(Vec<u8>),
    /// A block rule fired: stop; release nothing more.
    Blocked(String),
}

/// Streaming scan of one body against some rules.
pub struct Scanner {
    probes: Vec<Probe>,
    /// Each rule, the probes it counts, whether it has fired.
    rules: Vec<(Arc<CompiledRule>, Vec<usize>, bool)>,
    hold: usize,
    raw_hold: usize,
    /// Decoded bytes not yet dropped from the window, and the absolute
    /// (decoded) offset of win[0].
    win: Vec<u8>,
    win_abs: u64,
    ctx: Vec<u8>,
    /// Raw bytes not yet released.
    raw: Vec<u8>,
    counts: Vec<u64>,
    /// Per probe: matches starting before this offset were already counted.
    next_from: Vec<u64>,
    decoder: Option<UrlDecoder>,
    blocked: Option<String>,
    scanned: u64,
    finished: bool,
}

impl Scanner {
    /// `urlencoded`: the body is `application/x-www-form-urlencoded`.
    pub fn new(rules: Vec<Arc<CompiledRule>>, urlencoded: bool) -> Scanner {
        let mut probes: Vec<Probe> = Vec::new();
        let mut uses = Vec::new();
        for r in rules {
            let mut idx = Vec::new();
            for p in &r.probes {
                // built-in detectors are shared between rules: scanned once
                let i = match probes.iter().position(|q| same_probe(q, p)) {
                    Some(i) => i,
                    None => {
                        probes.push(p.clone());
                        probes.len() - 1
                    }
                };
                if !idx.contains(&i) {
                    idx.push(i);
                }
            }
            uses.push((r, idx, false));
        }
        let longest = probes.iter().map(|p| p.max_len).max().unwrap_or(1);
        let hold = longest + 2; // + the byte after a match (boundary) and one spare
        let n = probes.len();
        Scanner {
            probes,
            rules: uses,
            hold,
            raw_hold: if urlencoded { 3 * hold + 2 } else { hold },
            win: Vec::new(),
            win_abs: 0,
            ctx: Vec::new(),
            raw: Vec::new(),
            counts: vec![0; n],
            next_from: vec![0; n],
            decoder: urlencoded.then(UrlDecoder::default),
            blocked: None,
            scanned: 0,
            finished: false,
        }
    }

    /// Raw bytes held back at most (besides a chunk's worth in flight).
    pub fn raw_hold(&self) -> usize {
        self.raw_hold
    }

    pub fn push(&mut self, chunk: &[u8]) -> Step {
        if let Some(r) = &self.blocked {
            return Step::Blocked(r.clone());
        }
        self.scanned += chunk.len() as u64;
        self.raw.extend_from_slice(chunk);
        match &mut self.decoder {
            Some(d) => {
                let out = d.feed(chunk);
                self.win.extend_from_slice(&out);
            }
            None => self.win.extend_from_slice(chunk),
        }
        self.detect(false);
        if let Some(r) = &self.blocked {
            return Step::Blocked(r.clone());
        }
        // slide the window, keeping `hold` decoded bytes
        if self.win.len() > self.hold {
            let n = self.win.len() - self.hold;
            let mut c = std::mem::take(&mut self.ctx);
            c.extend_from_slice(&self.win[..n]);
            let keep = c.len().saturating_sub(CTX);
            self.ctx = c.split_off(keep);
            self.win.drain(..n);
            self.win_abs += n as u64;
        }
        let out = if self.raw.len() > self.raw_hold {
            let n = self.raw.len() - self.raw_hold;
            self.raw.drain(..n).collect()
        } else {
            Vec::new()
        };
        Step::Pass(out)
    }

    /// The body ended: decide on what is held, then release it.
    pub fn finish(&mut self) -> Step {
        if let Some(r) = &self.blocked {
            return Step::Blocked(r.clone());
        }
        if !self.finished {
            self.finished = true;
            if let Some(d) = &mut self.decoder {
                let out = d.flush();
                self.win.extend_from_slice(&out);
            }
            self.detect(true);
        }
        if let Some(r) = &self.blocked {
            return Step::Blocked(r.clone());
        }
        Step::Pass(std::mem::take(&mut self.raw))
    }

    /// Bytes fed so far.
    pub fn scanned(&self) -> u64 {
        self.scanned
    }

    /// Detectors that found something, with counts (never the matches).
    pub fn findings(&self) -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = Vec::new();
        for (p, c) in self.probes.iter().zip(&self.counts) {
            if *c == 0 {
                continue;
            }
            match v.iter_mut().find(|(id, _)| **id == *p.id) {
                Some(e) => e.1 += c,
                None => v.push((p.id.to_string(), *c)),
            }
        }
        v
    }

    /// Rules that fired so far, in rule order.
    pub fn fired(&self) -> Vec<(&str, Action)> {
        self.rules
            .iter()
            .filter(|r| r.2)
            .map(|r| (r.0.name.as_str(), r.0.action))
            .collect()
    }

    fn detect(&mut self, last: bool) {
        let mut buf = self.ctx.clone();
        let base = self.win_abs - self.ctx.len() as u64;
        let from = self.ctx.len();
        buf.extend_from_slice(&self.win);
        for i in 0..self.probes.len() {
            let hits = match &self.probes[i].kind {
                Kind::Card => digit_hits(&buf, from, last, DigitKind::Card),
                Kind::MyNumber => digit_hits(&buf, from, last, DigitKind::MyNumber),
                Kind::Re(re) => {
                    let mut v = Vec::new();
                    for m in re.find_iter(&buf) {
                        if m.start() < from {
                            continue;
                        }
                        if !last && m.end() == buf.len() {
                            break; // may go on in the next chunk
                        }
                        v.push((m.start(), m.end()));
                    }
                    v
                }
            };
            for (s, e) in hits {
                let (s, e) = (base + s as u64, base + e as u64);
                if s >= self.next_from[i] {
                    self.counts[i] += 1;
                    self.next_from[i] = e;
                }
            }
        }
        for (rule, idx, fired) in &mut self.rules {
            if *fired {
                continue;
            }
            let n: u64 = idx.iter().map(|&i| self.counts[i]).sum();
            if n >= rule.min_matches {
                *fired = true;
                if rule.action == Action::Block && self.blocked.is_none() {
                    self.blocked = Some(rule.name.clone());
                }
            }
        }
    }
}

/// The same detector (built-ins are shared between rules; a rule's own
/// patterns have ids of their own).
fn same_probe(a: &Probe, b: &Probe) -> bool {
    a.id == b.id
        && match (&a.kind, &b.kind) {
            (Kind::Card, Kind::Card) | (Kind::MyNumber, Kind::MyNumber) => true,
            (Kind::Re(x), Kind::Re(y)) => Arc::ptr_eq(x, y),
            _ => false,
        }
}

#[derive(Clone, Copy, PartialEq)]
enum DigitKind {
    Card,
    MyNumber,
}

fn is_d(b: u8) -> bool {
    b.is_ascii_digit()
}

fn is_sep(b: u8) -> bool {
    b == b' ' || b == b'-'
}

/// Digit-run candidates in `buf` starting at or after `from`: (start, end).
/// A candidate starts where the previous byte is not a digit and ends where
/// the next is not; single separators may sit between digits. Without
/// `last`, a candidate that may still grow past the end is left for later.
fn digit_hits(buf: &[u8], from: usize, last: bool, kind: DigitKind) -> Vec<(usize, usize)> {
    let n = buf.len();
    let max_digits = if kind == DigitKind::Card { 19 } else { 12 };
    let mut out = Vec::new();
    let mut s = from;
    while s < n {
        let start_ok = is_d(buf[s])
            && (s == 0 || !is_d(buf[s - 1]))
            && (kind == DigitKind::Card || !(s >= 2 && is_sep(buf[s - 1]) && is_d(buf[s - 2])));
        if !start_ok {
            s += 1;
            continue;
        }
        let mut digits = [0u8; 19];
        let (mut nd, mut groups, mut cur) = (0usize, [0usize; 19], 0usize);
        let mut ng = 0usize;
        let mut i = s;
        let mut best = None;
        loop {
            digits[nd] = buf[i] - b'0';
            nd += 1;
            cur += 1;
            i += 1;
            if i == n {
                if last && valid(kind, &digits[..nd], &groups[..ng], cur) {
                    best = Some(i);
                }
                break; // not last: may grow; left for later unless `best`
            }
            let next = buf[i];
            if !is_d(next) {
                let end_ok =
                    kind == DigitKind::Card || !(is_sep(next) && i + 1 < n && is_d(buf[i + 1]));
                let unsure = kind == DigitKind::MyNumber && is_sep(next) && i + 1 == n && !last;
                if end_ok && !unsure && valid(kind, &digits[..nd], &groups[..ng], cur) {
                    best = Some(i);
                }
            }
            if nd == max_digits {
                break;
            }
            if is_d(next) {
                continue;
            }
            if is_sep(next) && i + 1 < n && is_d(buf[i + 1]) {
                groups[ng] = cur;
                ng += 1;
                cur = 0;
                i += 1;
                continue;
            }
            break;
        }
        match best {
            Some(e) => {
                out.push((s, e));
                s = e;
            }
            None => s += 1,
        }
    }
    out
}

fn valid(kind: DigitKind, d: &[u8], groups: &[usize], last_group: usize) -> bool {
    match kind {
        DigitKind::Card => (13..=19).contains(&d.len()) && (2..=6).contains(&d[0]) && luhn(d),
        DigitKind::MyNumber => {
            d.len() == 12
                && (groups.is_empty() || (groups == [4, 4] && last_group == 4))
                && my_number_ok(d)
        }
    }
}

pub fn luhn(d: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, &x) in d.iter().rev().enumerate() {
        let mut v = x as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

/// 個人番号の検査用数字: P_n is the n-th digit from the right of the first
/// eleven, Q_n = n+1 (n ≤ 6) or n−5 (n ≥ 7); remainder ≤ 1 → 0, else 11 − r.
pub fn my_number_ok(d: &[u8]) -> bool {
    if d.len() != 12 {
        return false;
    }
    let mut sum = 0u32;
    for n in 1..=11usize {
        let p = d[11 - n] as u32;
        let q = if n <= 6 { n as u32 + 1 } else { n as u32 - 5 };
        sum += p * q;
    }
    let r = sum % 11;
    let check = if r <= 1 { 0 } else { 11 - r };
    d[11] as u32 == check
}

/// `application/x-www-form-urlencoded` decoding across chunk boundaries.
#[derive(Default)]
struct UrlDecoder {
    pending: Vec<u8>,
}

fn hex(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|v| v as u8)
}

impl UrlDecoder {
    fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(chunk.len());
        for &b in chunk {
            if !self.pending.is_empty() {
                self.pending.push(b);
                if hex(b).is_none() {
                    out.append(&mut self.pending); // not an escape: as it is
                } else if self.pending.len() == 3 {
                    out.push(hex(self.pending[1]).unwrap() * 16 + hex(self.pending[2]).unwrap());
                    self.pending.clear();
                }
                continue;
            }
            match b {
                b'%' => self.pending.push(b),
                b'+' => out.push(b' '),
                _ => out.push(b),
            }
        }
        out
    }

    fn flush(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, action: Action, det: &[&str]) -> Arc<CompiledRule> {
        Arc::new(
            CompiledRule::compile(
                name,
                action,
                &det.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                &[],
                &[],
                1,
            )
            .unwrap(),
        )
    }

    /// Feed `body` in chunks of `sizes` (cycled); returns (released bytes,
    /// blocked rule, released count when blocked).
    fn run(s: &mut Scanner, body: &[u8], sizes: &[usize]) -> (Vec<u8>, Option<String>) {
        let mut out = Vec::new();
        let mut i = 0;
        let mut k = 0;
        while i < body.len() {
            let n = sizes[k % sizes.len()].min(body.len() - i);
            k += 1;
            match s.push(&body[i..i + n]) {
                Step::Pass(b) => out.extend(b),
                Step::Blocked(r) => return (out, Some(r)),
            }
            i += n;
        }
        match s.finish() {
            Step::Pass(b) => out.extend(b),
            Step::Blocked(r) => return (out, Some(r)),
        }
        (out, None)
    }

    #[test]
    fn check_digits() {
        let d = |s: &str| s.bytes().map(|b| b - b'0').collect::<Vec<_>>();
        assert!(luhn(&d("4111111111111111")));
        assert!(!luhn(&d("4111111111111112")));
        assert!(luhn(&d("378282246310005")));
        assert!(my_number_ok(&d("123456789018")));
        assert!(!my_number_ok(&d("123456789012")));
    }

    fn detects(det: &str, body: &str) -> bool {
        let mut s = Scanner::new(vec![rule("r", Action::Block, &[det])], false);
        run(&mut s, body.as_bytes(), &[usize::MAX]).1.is_some()
    }

    #[test]
    fn cards() {
        assert!(detects("credit_card", "card=4111111111111111&x=1"));
        assert!(detects("credit_card", "4111 1111 1111 1111"));
        assert!(detects("credit_card", "4111-1111-1111-1111 exp 2026"));
        assert!(
            detects("credit_card", "order 2024 4111 1111 1111 1111"),
            "a card after another number"
        );
        assert!(
            detects("credit_card", "4111 1111 1111 1111 2024"),
            "a number after the card"
        );
        assert!(detects("credit_card", "amex 3782 822463 10005."));
        assert!(!detects("credit_card", "4111111111111112"));
        assert!(
            !detects("credit_card", "94111111111111111"),
            "inside a longer number"
        );
        assert!(!detects("credit_card", "1111111111111117"), "first digit 1");
        assert!(
            !detects("credit_card", "4111  1111 1111 1111"),
            "double space"
        );
    }

    #[test]
    fn my_numbers() {
        assert!(detects("my_number", "番号: 123456789018 です"));
        assert!(detects("my_number", "1234 5678 9018"));
        assert!(detects("my_number", "1234-5678-9018"));
        assert!(!detects("my_number", "123456789012"));
        assert!(!detects("my_number", "1234567890185"), "13 digits");
        assert!(
            !detects("my_number", "1234 5678 9018 1234"),
            "part of a longer grouped number"
        );
        assert!(!detects("my_number", "12 3456 789018"), "odd grouping");
    }

    #[test]
    fn secrets_found_and_named() {
        let mut s = Scanner::new(vec![rule("r", Action::Monitor, &["secrets"])], false);
        let body = b"key=AKIAIOSFODNN7EXAMPLE\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc\ntok ghp_0123456789abcdefghijABCDEFGHIJ012345 end";
        assert_eq!(run(&mut s, body, &[7]).1, None, "monitor never blocks");
        let f = s.findings();
        for id in [
            "secrets:aws_access_key",
            "secrets:pem_private_key",
            "secrets:github_token",
        ] {
            assert!(f.iter().any(|(i, c)| i == id && *c == 1), "{id} in {f:?}");
        }
        assert_eq!(s.fired(), vec![("r", Action::Monitor)]);
        assert!(!detects("secrets", "AKIAIOSFODNN7EXAMPL"), "too short");
    }

    /// Secrets next to Japanese text: Unicode \b saw no boundary between
    /// は/で and the key.
    #[test]
    fn secrets_next_to_japanese() {
        for body in [
            "key: AKIAIOSFODNN7EXAMPLE です",
            "キーはAKIAIOSFODNN7EXAMPLEです",
            "token: ghp_0123456789abcdefghijABCDEFGHIJ012345です",
            "鍵ghp_0123456789abcdefghijABCDEFGHIJ012345",
            "xoxb-0123456789-abcdefで",
            "値AIzaSyA-0123456789abcdefghijklmnopqrstuで",
        ] {
            assert!(detects("secrets", body), "{body}");
        }
        assert!(
            !detects("secrets", "XAKIAIOSFODNN7EXAMPLE"),
            "still a boundary"
        );
        assert!(
            !detects("secrets", "AKIAIOSFODNN7EXAMPLE1"),
            "still a boundary"
        );
    }

    /// A rule's own regex means what Go's regexp (which ptctl validates
    /// with) makes of it: \b \B \d \w \s are ASCII.
    #[test]
    fn rule_regex_has_re2_meaning() {
        for (pat, want) in [
            (r"\bID-\d{4}\b", r"(?-u:\b)ID-[0-9]{4}(?-u:\b)"),
            (
                r"[\d\s]+\W\B",
                r"[[0-9][\t\n\f\r\x20]]+[^0-9A-Za-z_](?-u:\B)",
            ),
            (r"\\d\pL[^\w]", r"\\d\pL[^[0-9A-Za-z_]]"),
            (r"(?x) \d \s", r"(?x) [0-9] [\t\n\f\r\x20]"),
            ("社外秘", "社外秘"),
        ] {
            assert_eq!(re2_ascii(pat).as_deref(), Ok(want), "{pat}");
        }
        let hit = |pat: &str, body: &str| {
            let p = vec![Pattern {
                name: "p".into(),
                regex: pat.into(),
                max_len: Some(64),
            }];
            let r = Arc::new(CompiledRule::compile("r", Action::Block, &[], &p, &[], 1).unwrap());
            run(&mut Scanner::new(vec![r], false), body.as_bytes(), &[3])
                .1
                .is_some()
        };
        assert!(hit(r"\bID-\d{4}\b", "番号はID-1234です"));
        assert!(
            !hit(r"\d{4}", "１２３４"),
            "full-width digits are not \\d in Go"
        );
        assert!(!hit(r"\w{3}", "日本語"), "\\w is ASCII in Go");
        assert!(hit(r"(?x) ID \s \d", "ID 7"));
    }

    #[test]
    fn patterns_and_keywords() {
        let p = vec![Pattern {
            name: "conf".into(),
            regex: "社外秘|CONFIDENTIAL".into(),
            max_len: Some(32),
        }];
        let r = Arc::new(
            CompiledRule::compile("c", Action::Block, &[], &p, &["Project Falcon".into()], 1)
                .unwrap(),
        );
        for body in [
            "これは社外秘です",
            "x CONFIDENTIAL y",
            "about project FALCON.",
        ] {
            let mut s = Scanner::new(vec![r.clone()], false);
            assert_eq!(
                run(&mut s, body.as_bytes(), &[3]).1.as_deref(),
                Some("c"),
                "{body}"
            );
        }
        let mut s = Scanner::new(vec![r], false);
        assert_eq!(run(&mut s, b"nothing here", &[3]).1, None);
        assert!(CompiledRule::compile(
            "bad",
            Action::Block,
            &[],
            &[Pattern {
                name: "x".into(),
                regex: "(".into(),
                max_len: None
            }],
            &[],
            1
        )
        .is_err());
        assert!(
            CompiledRule::compile("bad", Action::Block, &["nope".into()], &[], &[], 1).is_err()
        );
        assert!(CompiledRule::compile("bad", Action::Block, &[], &[], &[], 1).is_err());
    }

    /// min_matches counts findings for monitor rules; a block rule with
    /// more than one is refused (the first findings would already be out).
    #[test]
    fn min_matches() {
        let r = Arc::new(
            CompiledRule::compile(
                "bulk",
                Action::Monitor,
                &["credit_card".into()],
                &[],
                &[],
                3,
            )
            .unwrap(),
        );
        let mut s = Scanner::new(vec![r.clone()], false);
        run(&mut s, b"4111111111111111 4012888888881881", &[5]);
        assert!(s.fired().is_empty());
        let mut s = Scanner::new(vec![r], false);
        let body = b"4111111111111111 4012888888881881 378282246310005";
        assert_eq!(
            run(&mut s, body, &[5]),
            (body.to_vec(), None),
            "monitor passes all"
        );
        assert_eq!(s.fired(), vec![("bulk", Action::Monitor)]);
        let e = CompiledRule::compile("b", Action::Block, &["credit_card".into()], &[], &[], 2)
            .unwrap_err();
        assert!(e.contains("monitor"), "{e}");
        assert!(
            CompiledRule::compile("b", Action::Block, &["credit_card".into()], &[], &[], 1).is_ok()
        );
    }

    /// The guarantee: whatever the chunking, the match is found and none of
    /// its bytes were released before the block.
    #[test]
    fn no_byte_of_a_match_leaves_whatever_the_split() {
        let cases: &[(&str, &[u8], usize)] = &[
            ("credit_card", b"4111 1111 1111 1111", 0),
            ("my_number", b"1234 5678 9018", 0),
            ("secrets", b"-----BEGIN RSA PRIVATE KEY-----", 0),
            ("secrets", b"AKIAIOSFODNN7EXAMPLE", 0),
        ];
        for &(det, needle, _) in cases {
            let prefix = vec![b'a'; 300];
            for at in [0usize, 1, 5, 40, 299] {
                let mut body = prefix[..at].to_vec();
                body.push(b' ');
                let start = body.len();
                body.extend_from_slice(needle);
                body.extend_from_slice(b" tail tail tail");
                for size in [1usize, 2, 3, 7, 13, 64, 1000] {
                    let mut s = Scanner::new(vec![rule("r", Action::Block, &[det])], false);
                    let (out, blocked) = run(&mut s, &body, &[size]);
                    assert_eq!(blocked.as_deref(), Some("r"), "{det} at {at} size {size}");
                    assert!(
                        out.len() <= start,
                        "{det} at {at} size {size}: released {} > match start {start}",
                        out.len()
                    );
                    assert_eq!(
                        out,
                        body[..out.len()],
                        "released bytes are the body's prefix"
                    );
                }
            }
        }
    }

    #[test]
    fn clean_body_passes_unchanged() {
        let body: Vec<u8> = (0..20000u32)
            .map(|i| b"abc 123-45 xyz\n"[i as usize % 15])
            .collect();
        for sizes in [&[1usize][..], &[7, 1, 300], &[4096]] {
            let mut s = Scanner::new(
                vec![rule(
                    "r",
                    Action::Block,
                    &["credit_card", "my_number", "secrets"],
                )],
                false,
            );
            let (out, blocked) = run(&mut s, &body, sizes);
            assert_eq!(blocked, None);
            assert_eq!(out, body);
            assert_eq!(s.scanned(), body.len() as u64);
        }
    }

    #[test]
    fn urlencoded_is_decoded_across_chunks() {
        let body = b"name=a&card=4111%201111%201111%201111&x=%E7%A4%BE%E5%A4%96%E7%A7%98";
        for size in [1usize, 2, 3, 5, 1000] {
            let mut s = Scanner::new(vec![rule("r", Action::Block, &["credit_card"])], true);
            let (out, blocked) = run(&mut s, body, &[size]);
            assert_eq!(blocked.as_deref(), Some("r"), "size {size}");
            assert!(out.len() <= 12, "size {size}: released {}", out.len()); // "name=a&card=" precedes it
        }
        let p = vec![Pattern {
            name: "conf".into(),
            regex: "社外秘".into(),
            max_len: Some(16),
        }];
        let r = Arc::new(CompiledRule::compile("c", Action::Block, &[], &p, &[], 1).unwrap());
        let mut s = Scanner::new(vec![r], true);
        assert_eq!(
            run(&mut s, body, &[2]).1.as_deref(),
            Some("c"),
            "percent-encoded UTF-8"
        );
        let mut s = Scanner::new(vec![rule("r", Action::Block, &["credit_card"])], true);
        let plain = b"a=%zz&b=100%&c=1+2";
        let (out, blocked) = run(&mut s, plain, &[1]);
        assert_eq!(
            (out.as_slice(), blocked),
            (&plain[..], None),
            "raw bytes are passed on, not the decoded ones"
        );
    }

    #[test]
    fn shared_detectors_and_strongest_action() {
        let m = rule("watch", Action::Monitor, &["credit_card"]);
        let b = rule("stop", Action::Block, &["credit_card", "secrets"]);
        let mut s = Scanner::new(vec![m, b], false);
        assert_eq!(
            run(&mut s, b"4111111111111111", &[4]).1.as_deref(),
            Some("stop")
        );
        assert_eq!(
            s.findings(),
            vec![("credit_card".to_string(), 1)],
            "counted once"
        );
        assert_eq!(
            s.fired(),
            vec![("watch", Action::Monitor), ("stop", Action::Block)]
        );
    }
}
