//! ptcatdb: build and inspect URL category databases by hand (ptctl does the
//! same through the C ABI).
//!   ptcatdb build FEED.tar.gz OUT_DIR [CORRECTIONS.json]   → manifest (JSON)
//!   ptcatdb lookup VERSION_DIR HOST [SPEC.json]            → categories (JSON)
//!   ptcatdb current VERSION_DIR ID...                      → a gateway's current.json for those ids
//!   ptcatdb list VERSION_DIR ID [UNDER [AFTER [LIMIT]]]    → a page of the category's entries
//!   ptcatdb diff OLD_DIR NEW_DIR ID [UNDER [AFTER [LIMIT]]] → a page of its changes

use ptcatdb::build::{build, read_manifest, Correction, Request};
use ptcatdb::classify::{Overrides, Spec};
use ptcatdb::store::{Budget, Current, Db};
use std::path::PathBuf;
use std::process::exit;

/// Peak resident set size (kB on Linux and FreeBSD).
fn peak_rss_kb() -> i64 {
    // SAFETY: getrusage fills the struct; zeroed is a valid initial value.
    unsafe {
        let mut u: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut u);
        u.ru_maxrss as i64
    }
}

fn die(m: impl std::fmt::Display) -> ! {
    eprintln!("ptcatdb: {m}");
    exit(1)
}

fn open(dir: &str) -> Db {
    let dir = PathBuf::from(dir);
    let m = read_manifest(&dir).unwrap_or_else(|e| die(e));
    let parent = dir
        .parent()
        .unwrap_or_else(|| die("no parent directory"))
        .to_path_buf();
    let budget = Budget::of_host().unwrap_or_else(|e| die(e));
    Db::open(&Current::from(&m), &budget, |p| {
        std::fs::File::open(parent.join(p))
    })
    .unwrap_or_else(|e| die(e))
}

/// UNDER AFTER LIMIT from a[i..] ("" / 100 when absent).
fn page_args(a: &[String], i: usize) -> (&str, &str, usize) {
    let s = |k: usize| a.get(i + k).map(String::as_str).unwrap_or("");
    (s(0), s(1), s(2).parse().unwrap_or(100))
}

fn index(id: &str) -> usize {
    ptcatdb::taxonomy()
        .index(id)
        .unwrap_or_else(|| die(format!("unknown category {id:?}")))
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("build") if a.len() >= 4 => {
            let corrections: Vec<Correction> = match a.get(4) {
                Some(p) => serde_json::from_slice(&std::fs::read(p).unwrap_or_else(|e| die(e))).unwrap_or_else(|e| die(e)),
                None => vec![],
            };
            let t0 = std::time::Instant::now();
            let m = build(&Request { feed: PathBuf::from(&a[2]), out_dir: PathBuf::from(&a[3]), corrections }).unwrap_or_else(|e| die(e));
            eprintln!("built in {:?}, peak RSS {} kB", t0.elapsed(), peak_rss_kb());
            println!("{}", serde_json::to_string_pretty(&m).unwrap());
        }
        Some("lookup") if a.len() >= 4 => {
            let dir = PathBuf::from(&a[2]);
            let m = read_manifest(&dir).unwrap_or_else(|e| die(e));
            let parent = dir.parent().unwrap_or_else(|| die("no parent directory")).to_path_buf();
            let budget = Budget::of_host().unwrap_or_else(|e| die(e));
            let db = Db::open(&Current::from(&m), &budget, |p| std::fs::File::open(parent.join(p))).unwrap_or_else(|e| die(e));
            let spec: Spec = match a.get(4) {
                Some(p) => serde_json::from_slice(&std::fs::read(p).unwrap_or_else(|e| die(e))).unwrap_or_else(|e| die(e)),
                None => Spec::default(),
            };
            let o = Overrides::new(&spec).unwrap_or_else(|e| die(e));
            let s = o.classify(Some(&db), &a[3], db.loaded());
            println!("{}", serde_json::json!({"host": a[3], "categories": o.ids(&s), "storage": db.storage}));
        }
        Some("current") if a.len() >= 3 => {
            let m = read_manifest(&PathBuf::from(&a[2])).unwrap_or_else(|e| die(e));
            let mut c = Current::from(&m);
            c.categories.retain(|id, _| a[3..].contains(id));
            println!("{}", serde_json::to_string_pretty(&c).unwrap());
        }
        Some("list") if a.len() >= 4 => {
            let db = open(&a[2]);
            let (under, after, limit) = page_args(&a, 4);
            let t0 = std::time::Instant::now();
            let t = db.trie(index(&a[3])).unwrap_or_else(|| die("category not in this version"));
            let p = ptcatdb::browse::list(t, under, after, limit).unwrap_or_else(|e| die(e));
            eprintln!("listed in {:?}", t0.elapsed());
            println!("{}", serde_json::to_string_pretty(&p).unwrap());
        }
        Some("diff") if a.len() >= 5 => {
            let (old, new) = (open(&a[2]), open(&a[3]));
            let (under, after, limit) = page_args(&a, 5);
            let i = index(&a[4]);
            let t0 = std::time::Instant::now();
            let p = ptcatdb::browse::diff(old.trie(i), new.trie(i), under, after, limit).unwrap_or_else(|e| die(e));
            eprintln!("diffed in {:?}", t0.elapsed());
            println!("{}", serde_json::to_string_pretty(&p).unwrap());
        }
        _ => die("usage: ptcatdb build FEED OUT_DIR [CORRECTIONS.json] | lookup VERSION_DIR HOST [SPEC.json] | current VERSION_DIR ID... | list VERSION_DIR ID [UNDER [AFTER [LIMIT]]] | diff OLD_DIR NEW_DIR ID [UNDER [AFTER [LIMIT]]]"),
    }
}
