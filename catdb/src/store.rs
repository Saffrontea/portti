//! Holding tries: on the heap or mmap'd, decided per load from a budget the
//! host gives (not a constant of one machine). Both are read the same way:
//! `Trie` over the bytes, zero-copy.

use crate::taxonomy;
use crate::trie::Trie;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};

/// What a gateway holds (`catdb/current.json`, written by ptagent): a version
/// and the categories of it that are present (those its policy names).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct Current {
    pub version: String,
    pub categories: BTreeMap<String, CurFile>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct CurFile {
    pub file: String,
    pub sha256: String,
    pub bytes: u64,
}

impl From<&crate::build::Manifest> for Current {
    fn from(m: &crate::build::Manifest) -> Self {
        Current {
            version: m.version.clone(),
            categories: m
                .categories
                .iter()
                .map(|(id, c)| {
                    (
                        id.clone(),
                        CurFile {
                            file: c.file.clone(),
                            sha256: c.sha256.clone(),
                            bytes: c.bytes,
                        },
                    )
                })
                .collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Storage {
    Heap,
    Mmap,
}

/// Memory the tries may take on the heap: a share of physical memory.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Budget {
    pub bytes: u64,
    pub physmem: u64,
    /// 1/share of physmem
    pub share: u64,
}

pub const BUDGET_SHARE: u64 = 16;

impl Budget {
    pub fn of_host() -> io::Result<Budget> {
        let physmem = physmem()?;
        Ok(Budget {
            bytes: physmem / BUDGET_SHARE,
            physmem,
            share: BUDGET_SHARE,
        })
    }
    /// Heap when the tries fit twice (old and new are both held while a
    /// version replaces another), else mmap (pages come and go with the
    /// page cache).
    pub fn storage_for(&self, total: u64) -> Storage {
        if total.saturating_mul(2) <= self.bytes {
            Storage::Heap
        } else {
            Storage::Mmap
        }
    }
}

#[cfg(target_os = "freebsd")]
fn physmem() -> io::Result<u64> {
    let mut v: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: valid NUL-terminated name, out pointer and length for a u64 sysctl.
    let r = unsafe {
        libc::sysctlbyname(
            c"hw.physmem".as_ptr(),
            &mut v as *mut u64 as *mut libc::c_void,
            &mut len,
            std::ptr::null(),
            0,
        )
    };
    if r == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(v)
}

#[cfg(not(target_os = "freebsd"))]
fn physmem() -> io::Result<u64> {
    // SAFETY: sysconf has no memory preconditions.
    let (pages, size) = unsafe {
        (
            libc::sysconf(libc::_SC_PHYS_PAGES),
            libc::sysconf(libc::_SC_PAGESIZE),
        )
    };
    if pages <= 0 || size <= 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pages as u64 * size as u64)
}

enum Backing {
    Heap(#[allow(dead_code)] Box<[u8]>),
    Mmap(*mut libc::c_void, usize),
}

// SAFETY: the mapping is read-only and owned by this value alone.
unsafe impl Send for Backing {}
unsafe impl Sync for Backing {}

impl Drop for Backing {
    fn drop(&mut self) {
        if let Backing::Mmap(p, len) = *self {
            // SAFETY: p/len are exactly what mmap returned.
            unsafe { libc::munmap(p, len) };
        }
    }
}

/// One category's trie, with what holds its bytes.
pub struct Loaded {
    // `trie` borrows `backing`'s bytes: declared first so it is dropped first.
    trie: Trie<'static>,
    _backing: Backing,
    pub bytes: u64,
}

impl Loaded {
    pub fn load(mut f: File, storage: Storage) -> Result<Loaded, String> {
        let len = f.metadata().map_err(|e| e.to_string())?.len() as usize;
        let backing = match storage {
            Storage::Heap => {
                let mut v = Vec::with_capacity(len);
                f.read_to_end(&mut v).map_err(|e| e.to_string())?;
                Backing::Heap(v.into_boxed_slice())
            }
            Storage::Mmap => {
                use std::os::fd::AsRawFd;
                if len == 0 {
                    return Err("empty trie file".into());
                }
                // SAFETY: a private read-only mapping of a file we hold open; the
                // files are replaced by rename (never rewritten in place), so the
                // mapped bytes do not change under us.
                let p = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        len,
                        libc::PROT_READ,
                        libc::MAP_SHARED,
                        f.as_raw_fd(),
                        0,
                    )
                };
                if p == libc::MAP_FAILED {
                    return Err(format!("mmap: {}", io::Error::last_os_error()));
                }
                Backing::Mmap(p, len)
            }
        };
        let bytes: &[u8] = match &backing {
            Backing::Heap(b) => b,
            // SAFETY: the mapping is len bytes, readable, alive as long as backing.
            Backing::Mmap(p, len) => unsafe { std::slice::from_raw_parts(*p as *const u8, *len) },
        };
        // SAFETY: the bytes live in `backing` (a boxed slice or a mapping: they
        // never move), which this value owns and drops after `trie`.
        let bytes: &'static [u8] = unsafe { std::mem::transmute::<&[u8], &'static [u8]>(bytes) };
        let trie = Trie::parse(bytes)?;
        Ok(Loaded {
            trie,
            _backing: backing,
            bytes: len as u64,
        })
    }

    pub fn trie(&self) -> &Trie<'_> {
        &self.trie
    }
}

/// The tries of one version a gateway holds, by taxonomy index.
pub struct Db {
    pub version: String,
    pub storage: Storage,
    tries: Vec<Option<Loaded>>,
}

#[derive(Serialize)]
pub struct LoadedInfo {
    pub id: String,
    pub bytes: u64,
    pub nodes: usize,
    pub entries: u32,
}

impl Db {
    /// Loads every category `cur` lists, opening files with `open` (a path
    /// or an `openat` under a sandbox). Unknown ids are an error.
    pub fn open(
        cur: &Current,
        budget: &Budget,
        open: impl Fn(&str) -> io::Result<File>,
    ) -> Result<Db, String> {
        if cur.version.len() != 16
            || !cur
                .version
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(format!("catdb: bad version {:?}", cur.version));
        }
        let tax = taxonomy();
        let total: u64 = cur.categories.values().map(|c| c.bytes).sum();
        let storage = budget.storage_for(total);
        let mut tries: Vec<Option<Loaded>> = (0..tax.categories.len()).map(|_| None).collect();
        for (id, c) in &cur.categories {
            let i = tax
                .index(id)
                .ok_or_else(|| format!("catdb: unknown category {id:?}"))?;
            if c.file.contains('/') || c.file.starts_with('.') {
                return Err(format!("catdb: bad file name {:?}", c.file));
            }
            let f = open(&format!("{}/{}", cur.version, c.file))
                .map_err(|e| format!("catdb {}: {e}", c.file))?;
            tries[i] =
                Some(Loaded::load(f, storage).map_err(|e| format!("catdb {}: {e}", c.file))?);
        }
        Ok(Db {
            version: cur.version.clone(),
            storage,
            tries,
        })
    }

    /// Some(in?) for a loaded category; None = not held here.
    pub fn contains(&self, idx: usize, labels: &[&[u8]]) -> Option<bool> {
        self.tries
            .get(idx)?
            .as_ref()
            .map(|l| l.trie().contains(labels))
    }

    /// The trie of a category held here.
    pub fn trie(&self, idx: usize) -> Option<&Trie<'_>> {
        self.tries.get(idx)?.as_ref().map(Loaded::trie)
    }

    /// Bits of the categories held.
    pub fn loaded(&self) -> u64 {
        self.tries
            .iter()
            .enumerate()
            .filter(|(_, t)| t.is_some())
            .fold(0, |m, (i, _)| m | 1 << i)
    }

    pub fn info(&self) -> Vec<LoadedInfo> {
        let tax = taxonomy();
        self.tries
            .iter()
            .enumerate()
            .filter_map(|(i, t)| {
                t.as_ref().map(|l| LoadedInfo {
                    id: tax.categories[i].id.clone(),
                    bytes: l.bytes,
                    nodes: l.trie().nodes(),
                    entries: l.trie().entries(),
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::tests::{sample, tmpdir};

    #[test]
    fn heap_and_mmap_answer_alike() {
        let d = tmpdir("store");
        let (m, v) = sample(&d, vec![]);
        let cur = Current::from(&m);
        let out = v.parent().unwrap().to_path_buf();
        let open = |p: &str| File::open(out.join(p));
        let big = Budget {
            bytes: u64::MAX / 4,
            physmem: 0,
            share: 1,
        };
        let small = Budget {
            bytes: 0,
            physmem: 0,
            share: 1,
        };
        let a = Db::open(&cur, &big, open).unwrap();
        let b = Db::open(&cur, &small, open).unwrap();
        assert_eq!((a.storage, b.storage), (Storage::Heap, Storage::Mmap));
        let g = taxonomy().index("gambling").unwrap();
        for h in ["casino.example", "x.lotto.example", "social.example"] {
            let l = crate::host::rev_labels(h).unwrap();
            assert_eq!(a.contains(g, &l), b.contains(g, &l), "{h}");
        }
        assert_eq!(
            a.loaded().count_ones() as usize,
            taxonomy().categories.len()
        );
        assert!(Budget::of_host().unwrap().physmem > 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
