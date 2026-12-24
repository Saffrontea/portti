//! WebSocket messages from the client through DLP (RFC 6455).
//!
//! A WebSocket is the HTTP request body by other means: what the client
//! sends upstream after the 101. Where DLP rules apply (`Ruleset::dlp_for`
//! with no method), every message the client sends is scanned like a
//! request body, one scanner per message: the frames are parsed, unmasked,
//! fed to the scanner, and what it releases goes on as fragments of the
//! same message, masked again (an intermediary may refragment a message
//! that uses no extension, RFC 6455 5.4; ptproxy removes
//! `Sec-WebSocket-Extensions` from the handshake, so there is none). So the
//! scanner's guarantee holds per message: no byte of a match reaches the
//! origin, and nothing more of the connection after a block (both sides
//! get close 1008). Memory held: the scanner's hold-back, never a message.
//!
//! Control frames (ping, pong, close) are passed as they came. Anything
//! that is not a well-formed client frame stream (unmasked frame, RSV bits,
//! a control frame over 125 bytes, a continuation with no message, a new
//! message inside one) ends the connection with close 1002.
//!
//! Origin to client is not changed (and not scanned: DLP is about what
//! leaves).

use std::sync::Arc;

use ptproxy_mw_dlp::{CompiledRule, Scanner, Step};

use crate::dlp::DlpState;

/// Why the relay stops: the close code for both sides, and the DLP rule
/// that blocked, if one did.
#[derive(Debug, PartialEq)]
pub struct Stop {
    pub code: u16,
    pub reason: String,
    pub rule: Option<String>,
}

impl Stop {
    fn protocol(why: &str) -> Stop {
        Stop {
            code: 1002,
            reason: format!("ptproxy: {why}"),
            rule: None,
        }
    }
}

struct Msg {
    scanner: Scanner,
    opcode: u8,
    /// a fragment of it has gone out (the next ones are continuations)
    started: bool,
}

struct Frame {
    remaining: u64,
    mask: [u8; 4],
    off: usize,
    fin: bool,
}

/// The client-to-origin direction of one WebSocket under DLP.
pub struct UpScan {
    rules: Vec<Arc<CompiledRule>>,
    state: Arc<DlpState>,
    buf: Vec<u8>,
    msg: Option<Msg>,
    frame: Option<Frame>,
    /// findings and fired rules of the messages before this one
    findings: Vec<(String, u64)>,
    fired: Vec<(String, ptproxy_mw_dlp::Action)>,
    scanned: u64,
    released: u64,
}

impl UpScan {
    pub fn new(rules: Vec<Arc<CompiledRule>>, state: Arc<DlpState>) -> UpScan {
        UpScan {
            rules,
            state,
            buf: Vec::new(),
            msg: None,
            frame: None,
            findings: Vec::new(),
            fired: Vec::new(),
            scanned: 0,
            released: 0,
        }
    }

    /// Bytes from the client: what may go to the origin now, or why the
    /// connection stops (nothing more goes then).
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<u8>, Stop> {
        self.buf.extend_from_slice(input);
        let mut out = Vec::new();
        let mut at = 0;
        let r = self.parse(&mut at, &mut out);
        self.buf.drain(..at);
        self.publish();
        r.map(|()| out)
    }

    fn parse(&mut self, at: &mut usize, out: &mut Vec<u8>) -> Result<(), Stop> {
        loop {
            if let Some(f) = &mut self.frame {
                let avail = self.buf.len() - *at;
                let n = (f.remaining.min(avail as u64)) as usize;
                if n == 0 && f.remaining > 0 {
                    return Ok(());
                }
                let mut data = self.buf[*at..*at + n].to_vec();
                for (i, b) in data.iter_mut().enumerate() {
                    *b ^= f.mask[(f.off + i) % 4];
                }
                f.off = (f.off + n) % 4;
                f.remaining -= n as u64;
                *at += n;
                let (end, fin) = (f.remaining == 0, f.fin);
                let step = self
                    .msg
                    .as_mut()
                    .expect("a data frame is in a message")
                    .scanner
                    .push(&data);
                self.scanned += n as u64;
                self.emit(step, false, out)?;
                if end {
                    self.frame = None;
                    if fin {
                        let step = self.msg.as_mut().unwrap().scanner.finish();
                        self.emit(step, true, out)?;
                    }
                }
                continue;
            }
            // a frame header
            let b = &self.buf[*at..];
            if b.len() < 2 {
                return Ok(());
            }
            let (b0, b1) = (b[0], b[1]);
            let (fin, rsv, opcode) = (b0 & 0x80 != 0, b0 & 0x70, b0 & 0x0f);
            if rsv != 0 {
                return Err(Stop::protocol("RSV bits without an extension"));
            }
            if b1 & 0x80 == 0 {
                return Err(Stop::protocol("unmasked client frame"));
            }
            let (len, hlen) = match b1 & 0x7f {
                126 if b.len() >= 4 => (u16::from_be_bytes([b[2], b[3]]) as u64, 4),
                127 if b.len() >= 10 => (u64::from_be_bytes(b[2..10].try_into().unwrap()), 10),
                126 | 127 => return Ok(()),
                n => (n as u64, 2),
            };
            if b.len() < hlen + 4 {
                return Ok(());
            }
            let mask: [u8; 4] = b[hlen..hlen + 4].try_into().unwrap();
            let head = hlen + 4;
            match opcode {
                0x8..=0xA => {
                    if len > 125 || !fin {
                        return Err(Stop::protocol("bad control frame"));
                    }
                    let total = head + len as usize;
                    if b.len() < total {
                        return Ok(());
                    }
                    out.extend_from_slice(&b[..total]); // as it came
                    *at += total;
                }
                0x1 | 0x2 => {
                    if self.msg.is_some() {
                        return Err(Stop::protocol("a new message inside a fragmented one"));
                    }
                    self.msg = Some(Msg {
                        scanner: Scanner::new(self.rules.clone(), false),
                        opcode,
                        started: false,
                    });
                    *at += head;
                    self.frame = Some(Frame {
                        remaining: len,
                        mask,
                        off: 0,
                        fin,
                    });
                    if len == 0 {
                        self.frame.as_mut().unwrap().remaining = 0;
                        self.end_empty_frame(fin, out)?;
                    }
                }
                0x0 => {
                    if self.msg.is_none() {
                        return Err(Stop::protocol("continuation without a message"));
                    }
                    *at += head;
                    self.frame = Some(Frame {
                        remaining: len,
                        mask,
                        off: 0,
                        fin,
                    });
                    if len == 0 {
                        self.end_empty_frame(fin, out)?;
                    }
                }
                _ => return Err(Stop::protocol("reserved opcode")),
            }
        }
    }

    /// A data frame with no payload: only its FIN matters.
    fn end_empty_frame(&mut self, fin: bool, out: &mut Vec<u8>) -> Result<(), Stop> {
        self.frame = None;
        if fin {
            let step = self.msg.as_mut().unwrap().scanner.finish();
            self.emit(step, true, out)?;
        }
        Ok(())
    }

    /// What the scanner released, as one fragment (the message's last when
    /// `last`); a block stops everything.
    fn emit(&mut self, step: Step, last: bool, out: &mut Vec<u8>) -> Result<(), Stop> {
        let data = match step {
            Step::Pass(d) => d,
            Step::Blocked(rule) => {
                // counted once: into the connection's, then gone
                self.fold_message();
                self.msg = None;
                return Err(Stop {
                    code: 1008,
                    reason: format!("ptproxy: blocked by dlp rule {rule}"),
                    rule: Some(rule),
                });
            }
        };
        if data.is_empty() && !last {
            return Ok(());
        }
        let m = self.msg.as_mut().unwrap();
        let opcode = if m.started { 0 } else { m.opcode };
        m.started = true;
        self.released += data.len() as u64;
        out.extend(frame(last, opcode, &data, Some(mask_key())));
        if last {
            self.fold_message();
            self.msg = None;
        }
        Ok(())
    }

    /// Add the finished message's findings to the connection's.
    fn fold_message(&mut self) {
        let Some(m) = &self.msg else { return };
        for (id, c) in m.scanner.findings() {
            match self.findings.iter_mut().find(|(i, _)| *i == id) {
                Some(e) => e.1 += c,
                None => self.findings.push((id, c)),
            }
        }
        for (name, a) in m.scanner.fired() {
            if !self.fired.iter().any(|(n, _)| n == name) {
                self.fired.push((name.to_string(), a));
            }
        }
    }

    /// The connection's DLP view so far, for its record.
    fn publish(&self) {
        let mut findings = self.findings.clone();
        let mut fired = self.fired.clone();
        if let Some(m) = &self.msg {
            for (id, c) in m.scanner.findings() {
                match findings.iter_mut().find(|(i, _)| *i == id) {
                    Some(e) => e.1 += c,
                    None => findings.push((id, c)),
                }
            }
            for (name, a) in m.scanner.fired() {
                if !fired.iter().any(|(n, _)| n == name) {
                    fired.push((name.to_string(), a));
                }
            }
        }
        self.state
            .websocket(self.scanned, self.released, findings, &fired);
    }
}

fn mask_key() -> [u8; 4] {
    let mut k = [0u8; 4];
    if openssl::rand::rand_bytes(&mut k).is_err() {
        k = [0x5a, 0xa5, 0x3c, 0xc3]; // masking is no secrecy; any key is valid
    }
    k
}

/// One frame (`mask`: client to server).
pub fn frame(fin: bool, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 14);
    v.push(if fin { 0x80 } else { 0 } | opcode);
    let m = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => v.push(m | n as u8),
        n if n <= u16::MAX as usize => {
            v.push(m | 126);
            v.extend((n as u16).to_be_bytes());
        }
        n => {
            v.push(m | 127);
            v.extend((n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(k) => {
            v.extend(k);
            v.extend(payload.iter().enumerate().map(|(i, b)| b ^ k[i % 4]));
        }
        None => v.extend_from_slice(payload),
    }
    v
}

/// A close frame with `code` and `reason` (`to_origin`: masked).
pub fn close(code: u16, reason: &str, to_origin: bool) -> Vec<u8> {
    let mut p = code.to_be_bytes().to_vec();
    p.extend(reason.as_bytes().iter().take(123));
    frame(true, 0x8, &p, to_origin.then(mask_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ptproxy_mw_dlp::{Action, Pattern};

    fn rules(action: Action) -> Vec<Arc<CompiledRule>> {
        let p = vec![Pattern {
            name: "conf".into(),
            regex: "社外秘".into(),
            max_len: Some(16),
        }];
        vec![Arc::new(
            CompiledRule::compile("cards", action, &["credit_card".into()], &p, &[], 1).unwrap(),
        )]
    }

    /// A client frame stream: (fin, opcode, payload) masked with fixed keys.
    fn client(frames: &[(bool, u8, &[u8])]) -> Vec<u8> {
        let mut v = Vec::new();
        for (i, (fin, op, p)) in frames.iter().enumerate() {
            v.extend(frame(*fin, *op, p, Some([i as u8 + 1, 7, 9, 200])));
        }
        v
    }

    /// Parse what goes to the origin back into messages (and control frames).
    fn messages(mut b: &[u8]) -> Vec<(u8, Vec<u8>)> {
        type Msg = (u8, Vec<u8>);
        let (mut out, mut cur): (Vec<Msg>, Option<Msg>) = (Vec::new(), None);
        while !b.is_empty() {
            let (fin, op) = (b[0] & 0x80 != 0, b[0] & 0x0f);
            assert!(b[1] & 0x80 != 0, "frames to the origin are masked");
            let (len, h) = match b[1] & 0x7f {
                126 => (u16::from_be_bytes([b[2], b[3]]) as usize, 4),
                127 => (
                    u64::from_be_bytes(b[2..10].try_into().unwrap()) as usize,
                    10,
                ),
                n => (n as usize, 2),
            };
            let k = &b[h..h + 4];
            let p: Vec<u8> = b[h + 4..h + 4 + len]
                .iter()
                .enumerate()
                .map(|(i, x)| x ^ k[i % 4])
                .collect();
            b = &b[h + 4 + len..];
            if op >= 8 {
                out.push((op, p));
                continue;
            }
            match (&mut cur, op) {
                (None, 1 | 2) => cur = Some((op, p)),
                (Some(c), 0) => c.1.extend(p),
                _ => panic!("bad fragment order"),
            }
            if fin {
                out.push(cur.take().unwrap());
            }
        }
        out
    }

    fn run(
        r: Vec<Arc<CompiledRule>>,
        stream: &[u8],
        split: usize,
    ) -> (Vec<u8>, Option<Stop>, Arc<DlpState>) {
        let st = Arc::new(DlpState::default());
        let mut u = UpScan::new(r, st.clone());
        let mut out = Vec::new();
        for c in stream.chunks(split) {
            match u.feed(c) {
                Ok(b) => out.extend(b),
                Err(s) => return (out, Some(s), st),
            }
        }
        (out, None, st)
    }

    /// Clean messages arrive whole and in order, however they were cut and
    /// fragmented; pings pass as they came.
    #[test]
    fn clean_messages_pass() {
        let stream = client(&[
            (true, 1, b"hello"),
            (false, 2, b"bin"),
            (true, 0, &[0u8; 300]),
            (true, 9, b"ping"),
            (true, 1, b""),
            (true, 1, "日本語のテキスト".as_bytes()),
        ]);
        for split in [1, 3, 7, 64, 100_000] {
            let (out, stop, _) = run(rules(Action::Block), &stream, split);
            assert_eq!(stop, None);
            let mut big = b"bin".to_vec();
            big.extend([0u8; 300]);
            assert_eq!(
                messages(&out),
                vec![
                    (1, b"hello".to_vec()),
                    (2, big),
                    (9, b"ping".to_vec()),
                    (1, vec![]),
                    (1, "日本語のテキスト".as_bytes().to_vec())
                ],
                "split {split}"
            );
        }
    }

    /// A card number in a message (whole, or across fragments) is stopped
    /// before any of its bytes reaches the origin; monitor only counts.
    #[test]
    fn a_match_never_reaches_the_origin() {
        for frames in [
            vec![(true, 1u8, &b"pay with 4111 1111 1111 1111 thanks"[..])],
            vec![
                (false, 1, &b"pay with 4111 11"[..]),
                (true, 0, &b"11 1111 1111 thanks"[..]),
            ],
            vec![(true, 1, &b"ok"[..]), (true, 1, "これは社外秘".as_bytes())],
        ] {
            let stream = client(&frames);
            for split in [1, 5, 4096] {
                let (out, stop, st) = run(rules(Action::Block), &stream, split);
                let stop = stop.expect("blocked");
                assert_eq!((stop.code, stop.rule.as_deref()), (1008, Some("cards")));
                let sent = String::from_utf8_lossy(&messages_lenient(&out)).into_owned();
                assert!(!sent.contains("4111"), "no byte of the card: {sent:?}");
                assert!(!sent.contains("社外秘"), "{sent:?}");
                assert!(st.record()["rules"].to_string().contains("cards"));
            }
        }
        let stream = client(&[(true, 1, b"pay with 4111 1111 1111 1111")]);
        let (_, _, st) = run(rules(Action::Block), &stream, 3);
        assert_eq!(
            st.record()["findings"],
            serde_json::json!([{"detector": "credit_card", "count": 1}]),
            "a blocked message's findings counted once"
        );
        let (out, stop, st) = run(rules(Action::Monitor), &stream, 3);
        assert_eq!(stop, None);
        assert_eq!(
            messages(&out),
            vec![(1, b"pay with 4111 1111 1111 1111".to_vec())]
        );
        assert!(st.record()["findings"].to_string().contains("credit_card"));
    }

    /// The unmasked payload bytes of whatever (complete) frames went out.
    fn messages_lenient(mut b: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        while b.len() >= 6 {
            let len = (b[1] & 0x7f) as usize;
            if len >= 126 || b.len() < 6 + len {
                break;
            }
            let k = &b[2..6];
            v.extend(b[6..6 + len].iter().enumerate().map(|(i, x)| x ^ k[i % 4]));
            b = &b[6 + len..];
        }
        v
    }

    #[test]
    fn malformed_streams_end_with_1002() {
        let unmasked = frame(true, 1, b"hi", None);
        let mut rsv = client(&[(true, 1, b"hi")]);
        rsv[0] |= 0x40;
        let cont = client(&[(true, 0, b"x")]);
        let nested = client(&[(false, 1, b"a"), (true, 2, b"b")]);
        let big_ping = client(&[(true, 9, &[0u8; 126])]);
        for (s, why) in [
            (unmasked, "unmasked"),
            (rsv, "rsv"),
            (cont, "continuation"),
            (nested, "nested"),
            (big_ping, "control > 125"),
        ] {
            let (_, stop, _) = run(rules(Action::Block), &s, 4096);
            assert_eq!(stop.map(|s| s.code), Some(1002), "{why}");
        }
    }
}
