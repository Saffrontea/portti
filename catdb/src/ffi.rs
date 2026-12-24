//! C ABI for ptctl (cgo). Requests and answers are JSON strings; every
//! string returned is freed with `ptcatdb_free`. See include/ptcatdb.h.

use crate::build::{build, read_manifest, Request};
use crate::classify::{Overrides, Spec};
use crate::store::{Budget, Current, Db};
use crate::taxonomy;
use serde::Deserialize;
use serde_json::{json, Value};
use std::ffi::{c_char, CStr, CString};
use std::path::PathBuf;
use std::sync::OnceLock;

fn out(v: Value) -> *mut c_char {
    CString::new(v.to_string())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `p` is NULL or a NUL-terminated string that outlives `'a`.
unsafe fn input<'a>(p: *const c_char) -> Result<&'a str, String> {
    if p.is_null() {
        return Err("null argument".into());
    }
    // SAFETY: the caller passes a NUL-terminated string that outlives the call.
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .map_err(|_| "argument is not UTF-8".into())
}

fn guarded(f: impl FnOnce() -> Result<Value, String>) -> *mut c_char {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(v)) => out(json!({ "ok": v })),
        Ok(Err(e)) => out(json!({ "error": e })),
        Err(_) => out(json!({ "error": "ptcatdb: internal panic" })),
    }
}

/// The taxonomy (`categories.json`), static: do not free.
#[no_mangle]
pub extern "C" fn ptcatdb_taxonomy() -> *const c_char {
    static S: OnceLock<CString> = OnceLock::new();
    taxonomy();
    S.get_or_init(|| CString::new(crate::TAXONOMY_JSON).unwrap())
        .as_ptr()
}

/// `{"feed": path, "out_dir": path, "corrections": [...]}` →
/// `{"ok": manifest}` | `{"error": msg}`.
///
/// # Safety
/// `req` is NULL or a NUL-terminated string valid for the call.
#[no_mangle]
pub unsafe extern "C" fn ptcatdb_build(req: *const c_char) -> *mut c_char {
    guarded(|| {
        let r: Request =
            serde_json::from_str(unsafe { input(req) }?).map_err(|e| format!("request: {e}"))?;
        let m = build(&r)?;
        serde_json::to_value(m).map_err(|e| e.to_string())
    })
}

/// A version directory's manifest: `{"ok": manifest}` | `{"error": msg}`.
///
/// # Safety
/// `dir` is NULL or a NUL-terminated string valid for the call.
#[no_mangle]
pub unsafe extern "C" fn ptcatdb_manifest(dir: *const c_char) -> *mut c_char {
    guarded(|| {
        serde_json::to_value(read_manifest(&PathBuf::from(unsafe { input(dir) }?))?)
            .map_err(|e| e.to_string())
    })
}

pub struct Handle {
    db: Db,
}

/// Opens every category of version directory `dir` (`<out_dir>/<version>`),
/// on the heap or mmap'd per this host's budget. NULL on error, with the
/// message in `*err` (free it).
///
/// # Safety
/// `dir` is NULL or a NUL-terminated string valid for the call; `err` is NULL or valid for a write.
#[no_mangle]
pub unsafe extern "C" fn ptcatdb_open(dir: *const c_char, err: *mut *mut c_char) -> *mut Handle {
    let r = std::panic::catch_unwind(|| -> Result<(Db, Budget), String> {
        let dir = PathBuf::from(unsafe { input(dir) }?);
        let m = read_manifest(&dir)?;
        let parent = dir.parent().ok_or("no parent directory")?.to_path_buf();
        let budget = Budget::of_host().map_err(|e| format!("budget: {e}"))?;
        let db = Db::open(&Current::from(&m), &budget, |p| {
            std::fs::File::open(parent.join(p))
        })?;
        Ok((db, budget))
    });
    match r {
        Ok(Ok((db, _))) => Box::into_raw(Box::new(Handle { db })),
        Ok(Err(e)) => {
            if !err.is_null() {
                // SAFETY: caller passes a valid out pointer or NULL.
                unsafe {
                    *err = CString::new(e)
                        .map(CString::into_raw)
                        .unwrap_or(std::ptr::null_mut())
                };
            }
            std::ptr::null_mut()
        }
        Err(_) => std::ptr::null_mut(),
    }
}

/// Facts about an open database: version, storage, budget, categories.
///
/// # Safety
/// `h` is NULL or a handle from `ptcatdb_open` not yet closed.
#[no_mangle]
pub unsafe extern "C" fn ptcatdb_info(h: *const Handle) -> *mut c_char {
    guarded(|| {
        // SAFETY: NULL or a handle from ptcatdb_open not yet closed.
        let h = unsafe { h.as_ref() }.ok_or("no database")?;
        Ok(
            json!({"version": h.db.version, "storage": h.db.storage, "budget": Budget::of_host().ok(), "categories": h.db.info()}),
        )
    })
}

/// # Safety
/// `h` is NULL or a handle from `ptcatdb_open`, closed once.
#[no_mangle]
pub unsafe extern "C" fn ptcatdb_close(h: *mut Handle) {
    if !h.is_null() {
        // SAFETY: from ptcatdb_open, closed once.
        drop(unsafe { Box::from_raw(h) });
    }
}

#[derive(Deserialize)]
struct ClassifyReq {
    host: String,
    #[serde(default)]
    spec: Spec,
}

/// `{"host": h, "spec": {custom_categories, recategorize, site_aliases}}` →
/// `{"ok": {"categories": [...], "missing": [...], "names": [...]}}` (names:
/// the host and what it is called under its site aliases). `h` may be NULL (no
/// database: every category is missing).
///
/// # Safety
/// `h` is NULL or a live handle from `ptcatdb_open`; `req` is NULL or a NUL-terminated string valid for the call.
#[no_mangle]
pub unsafe extern "C" fn ptcatdb_classify(h: *const Handle, req: *const c_char) -> *mut c_char {
    guarded(|| {
        let r: ClassifyReq =
            serde_json::from_str(unsafe { input(req) }?).map_err(|e| format!("request: {e}"))?;
        let o = Overrides::new(&r.spec)?;
        // SAFETY: NULL or a live handle.
        let db = unsafe { h.as_ref() }.map(|h| &h.db);
        let all = (1u64 << taxonomy().categories.len()) - 1;
        let s = o.classify(db, &r.host, all);
        let h = crate::host::normalize(&r.host);
        Ok(json!({"categories": o.ids(&s), "missing": o.missing_ids(&s), "names": o.names(&h)}))
    })
}

#[derive(Deserialize)]
struct BrowseReq {
    category: String,
    #[serde(default)]
    under: String,
    #[serde(default)]
    after: String,
    #[serde(default)]
    limit: usize,
}

/// A predefined category's index for browsing (its trie as stored).
fn browse_index(id: &str) -> Result<usize, String> {
    if id == crate::UNCATEGORIZED {
        return Err("uncategorized has no list (it is every host not in another category)".into());
    }
    taxonomy()
        .index(id)
        .ok_or_else(|| format!("unknown category {id:?}"))
}

/// `{"category": id, "under": host?, "after": host?, "limit": n}` →
/// `{"ok": {"entries": [{"host", "in"}], "next": host|null}}`: the
/// category's explicit entries in key order (see browse.rs).
///
/// # Safety
/// `h` is NULL or a live handle from `ptcatdb_open`; `req` is NULL or a NUL-terminated string valid for the call.
#[no_mangle]
pub unsafe extern "C" fn ptcatdb_list(h: *const Handle, req: *const c_char) -> *mut c_char {
    guarded(|| {
        let r: BrowseReq =
            serde_json::from_str(unsafe { input(req) }?).map_err(|e| format!("request: {e}"))?;
        let i = browse_index(&r.category)?;
        // SAFETY: NULL or a live handle.
        let db = &unsafe { h.as_ref() }.ok_or("no database")?.db;
        let t = db
            .trie(i)
            .ok_or_else(|| format!("category {} is not in this version", r.category))?;
        serde_json::to_value(crate::browse::list(t, &r.under, &r.after, r.limit)?)
            .map_err(|e| e.to_string())
    })
}

/// Same request → `{"ok": {"changes": [{"host", "was", "now"}], "next",
/// "scanned"}}`: what changed in the category from version `old` to `new`.
///
/// # Safety
/// `old` and `new` are live handles from `ptcatdb_open` (or NULL); `req` is NULL or a NUL-terminated string valid for the call.
#[no_mangle]
pub unsafe extern "C" fn ptcatdb_diff(
    old: *const Handle,
    new: *const Handle,
    req: *const c_char,
) -> *mut c_char {
    guarded(|| {
        let r: BrowseReq =
            serde_json::from_str(unsafe { input(req) }?).map_err(|e| format!("request: {e}"))?;
        let i = browse_index(&r.category)?;
        // SAFETY: NULL or live handles.
        let (o, n) = unsafe {
            (
                old.as_ref().ok_or("no old database")?,
                new.as_ref().ok_or("no new database")?,
            )
        };
        serde_json::to_value(crate::browse::diff(
            o.db.trie(i),
            n.db.trie(i),
            &r.under,
            &r.after,
            r.limit,
        )?)
        .map_err(|e| e.to_string())
    })
}

/// Validates a spec: `{"ok": null}` | `{"error": msg}`.
///
/// # Safety
/// `spec` is NULL or a NUL-terminated string valid for the call.
#[no_mangle]
pub unsafe extern "C" fn ptcatdb_check_spec(spec: *const c_char) -> *mut c_char {
    guarded(|| {
        let s: Spec =
            serde_json::from_str(unsafe { input(spec) }?).map_err(|e| format!("spec: {e}"))?;
        Overrides::new(&s)?;
        Ok(Value::Null)
    })
}

/// # Safety
/// `s` is NULL or a string this library returned, freed once.
#[no_mangle]
pub unsafe extern "C" fn ptcatdb_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: a string this library returned, freed once.
        drop(unsafe { CString::from_raw(s) });
    }
}
