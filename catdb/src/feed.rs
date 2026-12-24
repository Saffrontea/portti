//! Reading a UT1 blacklists archive (`blacklists.tar.gz`): for every regular
//! file `<list>/domains`, each line is a host of that list. `urls` files are
//! not read (categories are by domain only); symlinks (UT1's English aliases
//! of its lists) are skipped so nothing is counted twice.
//!
//! A small ustar reader (with GNU long names and pax paths): no tar crate.
//! Files are streamed line by line (a list can be tens of MB): nothing but
//! one line is held.

use std::io::{self, BufRead, Read};

/// Longest line read; longer ones are skipped (no host is that long).
const MAX_LINE: u64 = 4096;

pub enum Item<'a> {
    /// A `<list>/domains` file starts; `size` bytes of lines follow.
    File { list: &'a str, size: u64 },
    /// One line of it (trimmed, not empty, not a comment).
    Line(&'a str),
}

/// Calls `f` for every `<list>/domains` file and each of its lines.
pub fn read_ut1<R: Read>(gz: R, mut f: impl FnMut(Item)) -> io::Result<()> {
    let mut r = flate2::read::GzDecoder::new(gz);
    let mut hdr = [0u8; 512];
    let mut long_name: Option<String> = None;
    loop {
        if !read_block(&mut r, &mut hdr)? {
            return Ok(()); // clean end without the zero blocks
        }
        if hdr.iter().all(|&b| b == 0) {
            return Ok(());
        }
        let size = octal(&hdr[124..136]).ok_or_else(|| bad("tar: size"))?;
        let kind = hdr[156];
        let name = match long_name.take() {
            Some(n) => n,
            None => {
                let base = cstr(&hdr[0..100]);
                let prefix = if &hdr[257..262] == b"ustar" {
                    cstr(&hdr[345..500])
                } else {
                    String::new()
                };
                if prefix.is_empty() {
                    base
                } else {
                    format!("{prefix}/{base}")
                }
            }
        };
        match kind {
            b'L' | b'x' => {
                if size > 1 << 16 {
                    return Err(bad("tar: long name / pax header too large"));
                }
                let data = read_data(&mut r, size)?;
                long_name = if kind == b'L' {
                    Some(cstr(&data))
                } else {
                    pax_path(&data)
                };
            }
            b'0' | 0 => {
                let parts: Vec<&str> = name
                    .trim_start_matches("./")
                    .split('/')
                    .filter(|p| !p.is_empty())
                    .collect();
                let list = (parts.len() >= 2 && parts[parts.len() - 1] == "domains")
                    .then(|| parts[parts.len() - 2].to_string());
                match list {
                    Some(list) => {
                        f(Item::File { list: &list, size });
                        lines(&mut (&mut r).take(size), &mut f)?;
                        skip(&mut r, (512 - size % 512) % 512)?;
                    }
                    None => skip(&mut r, size.div_ceil(512) * 512)?,
                }
            }
            _ => skip(&mut r, size.div_ceil(512) * 512)?,
        }
    }
}

/// The lines of one file, each handed on as it is read.
fn lines<R: Read>(r: &mut R, f: &mut impl FnMut(Item)) -> io::Result<()> {
    let mut br = io::BufReader::with_capacity(64 << 10, r);
    let mut line = Vec::with_capacity(256);
    loop {
        line.clear();
        let n = (&mut br).take(MAX_LINE).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        if line.last() != Some(&b'\n') && n as u64 == MAX_LINE {
            // too long: drop the rest of it
            loop {
                line.clear();
                let m = (&mut br).take(MAX_LINE).read_until(b'\n', &mut line)?;
                if m == 0 || line.last() == Some(&b'\n') {
                    break;
                }
            }
            continue;
        }
        if let Ok(s) = std::str::from_utf8(&line) {
            let s = s.trim();
            if !s.is_empty() && !s.starts_with('#') {
                f(Item::Line(s));
            }
        }
    }
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

fn read_block<R: Read>(r: &mut R, b: &mut [u8; 512]) -> io::Result<bool> {
    let mut n = 0;
    while n < 512 {
        match r.read(&mut b[n..])? {
            0 if n == 0 => return Ok(false),
            0 => return Err(bad("tar: truncated header")),
            k => n += k,
        }
    }
    Ok(true)
}

fn read_data<R: Read>(r: &mut R, size: u64) -> io::Result<Vec<u8>> {
    let mut v = vec![0u8; size as usize];
    r.read_exact(&mut v)?;
    let pad = (512 - size % 512) % 512;
    io::copy(&mut r.take(pad), &mut io::sink())?;
    Ok(v)
}

fn skip<R: Read>(r: &mut R, total: u64) -> io::Result<()> {
    let n = io::copy(&mut r.take(total), &mut io::sink())?;
    if n != total {
        return Err(bad("tar: truncated"));
    }
    Ok(())
}

fn octal(f: &[u8]) -> Option<u64> {
    if f[0] & 0x80 != 0 {
        // base-256 (GNU, large files)
        return f[1..]
            .iter()
            .try_fold(0u64, |a, &b| a.checked_mul(256)?.checked_add(b as u64));
    }
    let s = std::str::from_utf8(f)
        .ok()?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn pax_path(data: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(data).ok()?;
    s.lines().find_map(|l| {
        l.split_once(' ')
            .and_then(|(_, kv)| kv.strip_prefix("path="))
            .map(str::to_string)
    })
}

#[cfg(test)]
pub mod tests {
    use std::io::Write;

    /// A ustar archive (gzip) of `(path, contents, kind)`.
    pub fn tar_gz(files: &[(&str, &str, u8)]) -> Vec<u8> {
        let mut t = Vec::new();
        for (path, data, kind) in files {
            let mut h = [0u8; 512];
            h[..path.len()].copy_from_slice(path.as_bytes());
            h[100..107].copy_from_slice(b"0000644");
            h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
            h[136..147].copy_from_slice(b"00000000000");
            h[156] = *kind;
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            h[148..156].copy_from_slice(b"        ");
            let sum: u32 = h.iter().map(|&b| b as u32).sum();
            h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            t.extend_from_slice(&h);
            t.extend_from_slice(data.as_bytes());
            t.resize(t.len().div_ceil(512) * 512, 0);
        }
        t.resize(t.len() + 1024, 0);
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(&t).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn reads_domains_files_only() {
        let gz = tar_gz(&[
            (
                "blacklists/gambling/domains",
                "casino.example\n# c\n\nbet.example\n",
                b'0',
            ),
            ("blacklists/gambling/urls", "casino.example/x\n", b'0'),
            ("blacklists/gambling_en/domains", "", b'2'),
            ("blacklists/press/domains", "news.example\n", b'0'),
        ]);
        let mut got = Vec::new();
        let mut list = String::new();
        super::read_ut1(&gz[..], |it| match it {
            super::Item::File { list: l, size } => {
                list = l.to_string();
                got.push(format!("{l}({size})"));
            }
            super::Item::Line(h) => got.push(format!("{list}:{h}")),
        })
        .unwrap();
        assert_eq!(
            got,
            [
                "gambling(32)",
                "gambling:casino.example",
                "gambling:bet.example",
                "press(13)",
                "press:news.example"
            ]
        );
        // a line past MAX_LINE is skipped, the next one is read
        let long = format!("{}\nok.example\n", "a".repeat(5000));
        let gz = tar_gz(&[("blacklists/x/domains", &long, b'0')]);
        let mut lines = Vec::new();
        super::read_ut1(&gz[..], |it| {
            if let super::Item::Line(h) = it {
                lines.push(h.to_string())
            }
        })
        .unwrap();
        assert_eq!(lines, ["ok.example"]);
    }
}
