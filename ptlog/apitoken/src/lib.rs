//! portti API tokens, the Rust side of ptctl's `internal/apitoken` (same file,
//! same tokens): every credential of a service's API is a token with an id,
//! a name, a role, who issued it, an optional expiry and its last use; the
//! store keeps its SHA-384, never the token. A token is
//! `portti_<id>_<43 base64url chars>` (256 random bits); the id finds the
//! entry, the hash is compared in constant time.
//!
//! The store is one JSON file (0600, owned like its directory) written
//! atomically under an exclusive flock(2) on `<file>.lock`, so the host
//! command (`<service> token ...`, [`cli`]) and the running service can both
//! change it; the service rereads it when the file is not the one it read.

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

/// What the store says about one token (never the token itself).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub id: String,
    pub name: String,
    pub role: String,
    pub created_at: String,
    pub created_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

impl Token {
    /// Whether the token no longer works at `now` (unix seconds).
    pub fn expired(&self, now: i64) -> bool {
        self.expires_at
            .as_deref()
            .and_then(parse_time)
            .is_some_and(|e| now >= e)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    name: String,
    role: String,
    created_at: String,
    created_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_at: Option<String>,
    sha384: String,
}

impl Entry {
    fn token(&self) -> Token {
        Token {
            id: self.id.clone(),
            name: self.name.clone(),
            role: self.role.clone(),
            created_at: self.created_at.clone(),
            created_by: self.created_by.clone(),
            expires_at: self.expires_at.clone(),
            last_used_at: self.last_used_at.clone(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileData {
    tokens: Vec<Entry>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a token of this kind at all.
    Format,
    /// No such token (never issued, or revoked); its id.
    Unknown(String),
    /// The id exists, the rest is wrong.
    Secret(Box<Token>),
    Expired(Box<Token>),
    Io(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Format => write!(f, "not an API token"),
            Error::Unknown(id) => write!(f, "{id}: no such token (revoked?)"),
            Error::Secret(t) => write!(f, "{}: wrong token", t.id),
            Error::Expired(t) => write!(f, "{}: token expired", t.id),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

/// Checks the tokens a delete would leave; `Err(why)` refuses the delete.
pub type DeleteGuard<'a> = &'a dyn Fn(&[Token]) -> Result<(), String>;

/// The id a token names (no lookup).
pub fn parse_id(secret: &str) -> Option<&str> {
    let rest = secret.strip_prefix("portti_")?;
    let (id, tail) = rest.split_at_checked(13)?;
    let tail = tail.strip_prefix('_')?;
    (valid_id(id)
        && tail.len() == 43
        && tail
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some(id)
}

/// Whether s has the form of a token id: "t" and 12 lowercase hex digits.
pub fn valid_id(s: &str) -> bool {
    s.len() == 13
        && s.starts_with('t')
        && s[1..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hash(secret: &str) -> String {
    hex(&Sha384::digest(secret.as_bytes()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Ties repeated uses of a token not in the store together, for a log line:
/// the first 12 hex digits of its SHA-384.
pub fn fingerprint(secret: &str) -> String {
    hash(secret)[..12].to_string()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether one token of `role` works at `now` (unix seconds).
pub fn usable(list: &[Token], role: &str, now: i64) -> bool {
    list.iter().any(|t| t.role == role && !t.expired(now))
}

/// 1..64 printable characters, no surrounding space.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.trim() == n && n.chars().all(|c| !c.is_control())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    mtime: (i64, i64),
    size: u64,
}

fn stamp(m: &std::fs::Metadata) -> Stamp {
    Stamp {
        dev: m.dev(),
        ino: m.ino(),
        mtime: (m.mtime(), m.mtime_nsec()),
        size: m.size(),
    }
}

struct Inner {
    loaded: bool,
    by_id: BTreeMap<String, Entry>,
    stamp: Option<Stamp>,
    used: HashMap<String, i64>, // last uses (unix minute starts) not written yet
    flushed: i64,
}

/// One service's tokens.
pub struct Store {
    path: PathBuf,
    roles: Vec<String>,
    inner: Mutex<Inner>,
}

struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl Store {
    /// Opens (the file need not exist yet) the store at `path`, for tokens
    /// of `roles`.
    pub fn open(path: impl Into<PathBuf>, roles: &[&str]) -> Result<Store, Error> {
        if roles.is_empty() {
            return Err(Error::Io("no roles".into()));
        }
        let s = Store {
            path: path.into(),
            roles: roles.iter().map(|r| r.to_string()).collect(),
            inner: Mutex::new(Inner {
                loaded: false,
                by_id: BTreeMap::new(),
                stamp: None,
                used: HashMap::new(),
                flushed: 0,
            }),
        };
        if let Some(dir) = s.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| s.io(e))?;
        }
        {
            let mut i = s.inner.lock().unwrap();
            s.load(&mut i)?;
        }
        Ok(s)
    }

    pub fn roles(&self) -> &[String] {
        &self.roles
    }

    fn io(&self, e: impl std::fmt::Display) -> Error {
        Error::Io(format!("{}: {e}", self.path.display()))
    }

    /// The directory's owner, when root writes (the host command): a service
    /// running as its own user can still read and replace the file.
    fn own_like_dir(&self, f: &File) -> Result<(), Error> {
        if unsafe { libc::geteuid() } != 0 {
            return Ok(());
        }
        let dir = self.path.parent().unwrap_or(Path::new("."));
        let m = std::fs::metadata(dir).map_err(|e| self.io(e))?;
        std::os::unix::fs::fchown(f, Some(m.uid()), Some(m.gid())).map_err(|e| self.io(e))
    }

    fn lock(&self, how: i32) -> Result<Lock, Error> {
        let mut p = self.path.clone().into_os_string();
        p.push(".lock");
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&p)
            .map_err(|e| self.io(e))?;
        self.own_like_dir(&f)?;
        if unsafe { libc::flock(f.as_raw_fd(), how) } != 0 {
            return Err(self.io(std::io::Error::last_os_error()));
        }
        Ok(Lock(f))
    }

    /// Rereads the file when it is not the one read last.
    fn load(&self, i: &mut Inner) -> Result<(), Error> {
        match std::fs::metadata(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if i.loaded && !i.by_id.is_empty() {
                    return Err(self.io("gone"));
                }
                i.loaded = true;
                Ok(())
            }
            Err(e) => Err(self.io(e)),
            Ok(m) if i.stamp == Some(stamp(&m)) => Ok(()),
            Ok(_) => {
                let _l = self.lock(libc::LOCK_SH)?;
                self.read(i)
            }
        }
    }

    /// Reads the file (lock held).
    fn read(&self, i: &mut Inner) -> Result<(), Error> {
        let f = match File::open(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                i.loaded = true;
                return Ok(());
            }
            r => r.map_err(|e| self.io(e))?,
        };
        let m = f.metadata().map_err(|e| self.io(e))?;
        let d: FileData =
            serde_json::from_reader(std::io::BufReader::new(f)).map_err(|e| self.io(e))?;
        let mut next = BTreeMap::new();
        for e in d.tokens {
            if !valid_id(&e.id) || e.sha384.len() != 96 || !self.roles.contains(&e.role) {
                return Err(self.io(format!("bad entry {:?} (role {:?})", e.id, e.role)));
            }
            next.insert(e.id.clone(), e);
        }
        i.by_id = next;
        i.stamp = Some(stamp(&m));
        i.loaded = true;
        Ok(())
    }

    /// Changes the store under the cross-process lock: the file is reread
    /// first, so a change made meanwhile elsewhere is kept.
    fn update<T>(
        &self,
        f: impl FnOnce(&mut BTreeMap<String, Entry>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut i = self.inner.lock().unwrap();
        let _l = self.lock(libc::LOCK_EX)?;
        i.stamp = None;
        self.read(&mut i)?;
        let mut next = i.by_id.clone();
        for (id, t) in &i.used {
            if let Some(e) = next.get_mut(id) {
                if e.last_used_at
                    .as_deref()
                    .and_then(parse_time)
                    .is_none_or(|u| *t > u)
                {
                    e.last_used_at = Some(format_time(*t));
                }
            }
        }
        let out = f(&mut next)?;
        self.write(&mut i, next)?;
        i.used.clear();
        Ok(out)
    }

    fn write(&self, i: &mut Inner, m: BTreeMap<String, Entry>) -> Result<(), Error> {
        let d = FileData {
            tokens: m.values().cloned().collect(),
        };
        let mut b = serde_json::to_vec_pretty(&d).map_err(|e| self.io(e))?;
        b.push(b'\n');
        let dir = self.path.parent().unwrap_or(Path::new("."));
        let mut rnd = [0u8; 6];
        openssl::rand::rand_bytes(&mut rnd).map_err(|e| self.io(e))?;
        let tmp = dir.join(format!(".tokens-{}", hex(&rnd)));
        let res = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| self.io(e))?;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| self.io(e))?;
            self.own_like_dir(&f)?;
            f.write_all(&b).map_err(|e| self.io(e))?;
            f.sync_all().map_err(|e| self.io(e))?;
            std::fs::rename(&tmp, &self.path).map_err(|e| self.io(e))?;
            if let Ok(d) = File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(())
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res?;
        let st = std::fs::metadata(&self.path).map_err(|e| self.io(e))?;
        i.by_id = m;
        i.stamp = Some(stamp(&st));
        Ok(())
    }

    /// Finds the token `secret` names, at `now` (unix seconds).
    pub fn verify(&self, secret: &str, now: i64) -> Result<Token, Error> {
        let id = parse_id(secret).ok_or(Error::Format)?;
        let mut i = self.inner.lock().unwrap();
        self.load(&mut i)?;
        let e = i
            .by_id
            .get(id)
            .ok_or_else(|| Error::Unknown(id.to_string()))?;
        if !ct_eq(hash(secret).as_bytes(), e.sha384.as_bytes()) {
            return Err(Error::Secret(Box::new(e.token())));
        }
        let t = e.token();
        if t.expired(now) {
            return Err(Error::Expired(Box::new(t)));
        }
        let minute = now - now.rem_euclid(60);
        if t.last_used_at
            .as_deref()
            .and_then(parse_time)
            .is_none_or(|u| minute > u)
        {
            let u = i.used.entry(id.to_string()).or_insert(minute);
            *u = (*u).max(minute);
        }
        Ok(t)
    }

    /// Writes pending last-use times, at most every `every` seconds (call
    /// it from a ticker; a crash loses at most that much).
    pub fn flush(&self, now: i64, every: i64) -> Result<(), Error> {
        {
            let i = self.inner.lock().unwrap();
            if i.used.is_empty() || now - i.flushed < every {
                return Ok(());
            }
        }
        let r = self.update(|_| Ok(()));
        self.inner.lock().unwrap().flushed = now;
        r
    }

    /// Every token, oldest first, with its last use as known now.
    pub fn list(&self) -> Result<Vec<Token>, Error> {
        let mut i = self.inner.lock().unwrap();
        self.load(&mut i)?;
        let mut out: Vec<Token> = i
            .by_id
            .values()
            .map(|e| {
                let mut t = e.token();
                if let Some(u) = i.used.get(&e.id) {
                    t.last_used_at = Some(format_time(*u));
                }
                t
            })
            .collect();
        out.sort_by(|a, b| {
            (parse_time(&a.created_at), &a.id).cmp(&(parse_time(&b.created_at), &b.id))
        });
        Ok(out)
    }

    /// Issues a token; the returned secret is the only copy.
    pub fn create(
        &self,
        name: &str,
        role: &str,
        by: &str,
        expires: Option<i64>,
        now: i64,
    ) -> Result<(Token, String), Error> {
        if !valid_name(name) {
            return Err(Error::Io("name: 1..64 printable characters".into()));
        }
        if !self.roles.iter().any(|r| r == role) {
            return Err(Error::Io(format!(
                "role must be one of {}",
                self.roles.join(", ")
            )));
        }
        if by.is_empty() || by.len() > 128 {
            return Err(Error::Io("created_by: 1..128 characters".into()));
        }
        if expires.is_some_and(|e| e <= now) {
            return Err(Error::Io("expires_at is not in the future".into()));
        }
        let mut idb = [0u8; 6];
        let mut sec = [0u8; 32];
        openssl::rand::rand_bytes(&mut idb).map_err(|e| Error::Io(e.to_string()))?;
        openssl::rand::rand_bytes(&mut sec).map_err(|e| Error::Io(e.to_string()))?;
        let id = format!("t{}", hex(&idb));
        let secret = format!("portti_{id}_{}", b64url(&sec));
        let e = Entry {
            id: id.clone(),
            name: name.into(),
            role: role.into(),
            created_at: format_time(now),
            created_by: by.into(),
            expires_at: expires.map(format_time),
            last_used_at: None,
            sha384: hash(&secret),
        };
        let t = e.token();
        self.update(move |m| {
            if m.contains_key(&id) {
                return Err(Error::Io("token id collision; try again".into()));
            }
            m.insert(id, e);
            Ok(())
        })?;
        Ok((t, secret))
    }

    /// Revokes a token, at once for every process using the store. `guard`
    /// sees the tokens that would remain and can refuse.
    pub fn delete(&self, id: &str, guard: Option<DeleteGuard<'_>>) -> Result<Option<Token>, Error> {
        self.update(|m| {
            let Some(e) = m.get(id) else { return Ok(None) };
            let t = e.token();
            if let Some(g) = guard {
                let rest: Vec<Token> = m
                    .values()
                    .filter(|o| o.id != id)
                    .map(Entry::token)
                    .collect();
                g(&rest).map_err(Error::Io)?;
            }
            m.remove(id);
            Ok(Some(t))
        })
    }
}

fn b64url(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for k in 0..=c.len() {
            s.push(A[(n >> (18 - 6 * k) & 63) as usize] as char);
        }
    }
    s
}

/// Unix seconds as RFC 3339 UTC ("2026-12-23T10:44:22Z"), as Go writes a
/// time truncated to the second.
pub fn format_time(t: i64) -> String {
    let (days, secs) = (t.div_euclid(86400), t.rem_euclid(86400));
    // civil from days (H. Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// RFC 3339 to unix seconds: "YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)".
pub fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(r) = rest.strip_prefix('.') {
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        rest = &r[n..];
    }
    let off = match rest {
        "Z" | "z" => 0,
        _ if rest.len() == 6
            && (rest.starts_with('+') || rest.starts_with('-'))
            && &rest[3..4] == ":" =>
        {
            let v = rest[1..3].parse::<i64>().ok()? * 3600 + rest[4..6].parse::<i64>().ok()? * 60;
            if rest.starts_with('-') {
                -v
            } else {
                v
            }
        }
        _ => return None,
    };
    // days from civil (H. Hinnant)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2.rem_euclid(400);
    let mp = if mo > 2 { mo - 3 } else { mo + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + mi * 60 + se - off)
}

/// Unix seconds now.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A Go-style duration of whole units: "720h", "90m", "30s", "1h30m".
fn parse_duration(s: &str) -> Option<i64> {
    let (mut total, mut n, mut any) = (0i64, String::new(), false);
    for c in s.chars() {
        if c.is_ascii_digit() {
            n.push(c);
            continue;
        }
        let unit = match c {
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => return None,
        };
        total = total.checked_add(n.parse::<i64>().ok()?.checked_mul(unit)?)?;
        n.clear();
        any = true;
    }
    (any && n.is_empty()).then_some(total)
}

/// A service's `token` subcommand, run on the host (as root: the file keeps
/// the directory's owner):
///
///   token create -role R -name N [-expires 720h]   the token on stdout (only there)
///   token list
///   token delete ID
///   token verify [-role R] [-name N]               token on stdin; exit 0 if it works
///
/// Every subcommand takes -data DIR (the service's data directory, holding
/// tokens.json). Returns the exit code.
pub fn cli(prog: &str, args: &[String], default_data: &str, roles: &[&str]) -> i32 {
    let usage = || {
        eprintln!("usage: {prog} token create|list|delete|verify [-data DIR] [-role R] [-name N] [-expires DUR] [ID]");
        2
    };
    let Some((cmd, rest)) = args.split_first() else {
        return usage();
    };
    let (mut data, mut role, mut name, mut expires, mut pos) = (
        default_data.to_string(),
        String::new(),
        String::new(),
        0i64,
        Vec::new(),
    );
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let flag = a.trim_start_matches('-');
        if a.starts_with('-') {
            let Some(v) = it.next() else { return usage() };
            match flag {
                "data" => data = v.clone(),
                "role" => role = v.clone(),
                "name" => name = v.clone(),
                "expires" => match parse_duration(v) {
                    Some(d) => expires = d,
                    None => return usage(),
                },
                _ => return usage(),
            }
        } else {
            pos.push(a.clone());
        }
    }
    let fail = |e: &dyn std::fmt::Display| {
        eprintln!("{prog} token {cmd}: {e}");
        1
    };
    let s = match Store::open(Path::new(&data).join("tokens.json"), roles) {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    let t0 = now();
    match cmd.as_str() {
        "create" if pos.is_empty() => {
            match s.create(
                &name,
                &role,
                "host",
                (expires > 0).then_some(t0 + expires),
                t0,
            ) {
                Ok((t, secret)) => {
                    println!("{secret}");
                    eprintln!("issued {} ({}, role {})", t.id, t.name, t.role);
                    0
                }
                Err(e) => fail(&e),
            }
        }
        "list" if pos.is_empty() => match s.list() {
            Ok(list) => {
                println!(
                    "{:<14} {:<8} {:<20} {:<21} {:<24} {:<21} LAST USED",
                    "ID", "ROLE", "NAME", "CREATED", "BY", "EXPIRES"
                );
                for t in list {
                    let exp = match &t.expires_at {
                        Some(e) if t.expired(t0) => format!("{e} (expired)"),
                        Some(e) => e.clone(),
                        None => "-".into(),
                    };
                    println!(
                        "{:<14} {:<8} {:<20} {:<21} {:<24} {:<21} {}",
                        t.id,
                        t.role,
                        t.name,
                        t.created_at,
                        t.created_by,
                        exp,
                        t.last_used_at.as_deref().unwrap_or("-")
                    );
                }
                0
            }
            Err(e) => fail(&e),
        },
        "delete" if pos.len() == 1 && valid_id(&pos[0]) => match s.delete(&pos[0], None) {
            Ok(Some(t)) => {
                eprintln!("revoked {} ({}, role {})", t.id, t.name, t.role);
                0
            }
            Ok(None) => fail(&Error::Unknown(pos[0].clone())),
            Err(e) => fail(&e),
        },
        "verify" if pos.is_empty() => {
            let mut line = String::new();
            if let Err(e) = std::io::stdin().read_line(&mut line) {
                return fail(&e);
            }
            match s.verify(line.trim(), t0) {
                Ok(t) if !role.is_empty() && t.role != role => {
                    fail(&format!("{} has role {}, not {role}", t.id, t.role))
                }
                Ok(t) if !name.is_empty() && t.name != name => {
                    fail(&format!("{} is named {:?}, not {name:?}", t.id, t.name))
                }
                Ok(t) => {
                    println!("{}", t.id);
                    0
                }
                Err(e) => fail(&e),
            }
        }
        _ => usage(),
    }
}

/// Runs [`cli`] and exits when the process was started as `<prog> token ...`.
pub fn run_cli_if_asked(default_data: &str, roles: &[&str]) {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some("token") {
        return;
    }
    let prog = args[0].rsplit('/').next().unwrap_or("service").to_string();
    std::process::exit(cli(&prog, &args[2..], default_data, roles));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("portti-apitoken-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn times() {
        assert_eq!(format_time(1798022662), "2026-12-23T10:44:22Z");
        assert_eq!(parse_time("2026-12-23T10:44:22Z"), Some(1798022662));
        assert_eq!(parse_time("2026-12-23T19:44:22+09:00"), Some(1798022662));
        assert_eq!(
            parse_time("2026-12-23T10:44:22.123456789Z"),
            Some(1798022662)
        );
        assert_eq!(
            parse_time("2000-02-29T00:00:00Z")
                .map(format_time)
                .as_deref(),
            Some("2000-02-29T00:00:00Z")
        );
        assert_eq!(format_time(0), "1970-01-01T00:00:00Z");
        for bad in [
            "",
            "2026-12-23",
            "2026-13-01T00:00:00Z",
            "2026-12-23T10:44:22",
            "2026-12-23T10:44:22.Z",
        ] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
        assert_eq!(parse_duration("720h"), Some(720 * 3600));
        assert_eq!(parse_duration("1h30m"), Some(5400));
        assert_eq!(parse_duration("5"), None);
        assert_eq!(parse_duration("3d"), None);
    }

    #[test]
    fn b64() {
        assert_eq!(b64url(b"\xfb\xff"), "-_8");
        assert_eq!(b64url(&[0u8; 32]).len(), 43);
    }

    /// A store as ptctl's Go code writes it reads here, and its token works.
    #[test]
    fn reads_what_go_writes() {
        let d = tmp("go");
        let secret = "portti_t0123456789ab_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        std::fs::write(
            d.join("tokens.json"),
            format!(
                r#"{{
  "tokens": [
    {{
      "id": "t0123456789ab",
      "name": "ptgw",
      "role": "node",
      "created_at": "2026-12-23T10:44:22Z",
      "created_by": "host",
      "last_used_at": "2026-12-23T10:44:00Z",
      "sha384": "{}"
    }}
  ]
}}
"#,
                hash(secret)
            ),
        )
        .unwrap();
        let s = Store::open(d.join("tokens.json"), &["node"]).unwrap();
        let t = s.verify(secret, 1798022700).unwrap();
        assert_eq!((t.name.as_str(), t.role.as_str()), ("ptgw", "node"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tokens() {
        let d = tmp("store");
        let path = d.join("tokens.json");
        let s = Store::open(&path, &["node", "client"]).unwrap();
        let now = 1798022400;
        let (t, secret) = s.create("ptgw", "node", "host", None, now).unwrap();
        assert_eq!(parse_id(&secret), Some(t.id.as_str()));
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains(&secret) && !raw.contains(&secret[19..]) && raw.contains(&hash(&secret))
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        assert_eq!(s.verify(&secret, now + 90).unwrap().id, t.id);
        let mut wrong = secret.clone();
        wrong.pop();
        wrong.push(if secret.ends_with('A') { 'B' } else { 'A' });
        assert!(matches!(s.verify(&wrong, now), Err(Error::Secret(x)) if x.id == t.id));
        assert_eq!(s.verify("not-a-token", now), Err(Error::Format));
        assert_eq!(
            s.verify(&format!("portti_t000000000000_{}", "A".repeat(43)), now),
            Err(Error::Unknown("t000000000000".into()))
        );

        // last use: in memory, then flushed
        assert_eq!(
            s.list().unwrap()[0].last_used_at.as_deref(),
            Some(format_time(now + 60).as_str())
        );
        s.flush(now + 120, 60).unwrap();
        let again = Store::open(&path, &["node", "client"]).unwrap();
        assert!(again.list().unwrap()[0].last_used_at.is_some());

        // expiry
        let (_, short) = s
            .create("ptctl", "client", "host", Some(now + 3600), now)
            .unwrap();
        assert!(s.verify(&short, now + 3599).is_ok());
        assert!(matches!(
            s.verify(&short, now + 3600),
            Err(Error::Expired(_))
        ));

        // bad input
        for (n, r, by) in [
            ("", "node", "host"),
            (" x", "node", "host"),
            ("a\nb", "node", "host"),
            ("x", "root", "host"),
            ("x", "node", ""),
        ] {
            assert!(s.create(n, r, by, None, now).is_err(), "{n:?} {r:?} {by:?}");
        }
        assert!(s.create("x", "node", "host", Some(now), now).is_err());

        // another process changes the file: seen at the next lookup
        let host = Store::open(&path, &["node", "client"]).unwrap();
        let (h, hsecret) = host.create("dc1", "node", "host", None, now).unwrap();
        assert_eq!(s.verify(&hsecret, now).unwrap().id, h.id);
        host.delete(&t.id, None).unwrap();
        assert_eq!(s.verify(&secret, now), Err(Error::Unknown(t.id.clone())));

        // guard
        let guard = |rest: &[Token]| {
            if usable(rest, "client", now) {
                Ok(())
            } else {
                Err("last client".to_string())
            }
        };
        let short_id = parse_id(&short).unwrap().to_string();
        assert!(s.delete(&short_id, Some(&guard)).is_err());
        assert_eq!(s.delete("t999999999999", Some(&guard)).unwrap(), None);
        assert_eq!(
            s.delete(&h.id, None).unwrap().map(|t| t.name),
            Some("dc1".into())
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
