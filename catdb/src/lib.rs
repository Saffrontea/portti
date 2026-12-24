//! portti URL categories.
//!
//! The database is one file per category: a trie over the host's labels in
//! reverse order (`com` → `example` → `www`), where a node may say "this
//! suffix and everything below it is (or is not) in the category" (see
//! [`trie`]). A policy only needs the tries of the categories it names, so a
//! gateway holds only those, and a rule's state is fixed by its categories'
//! tries alone.
//!
//! - [`taxonomy`]: the fixed category ids (`categories.json`, shared by
//!   ptproxy and ptctl through this crate).
//! - [`build`]: UT1 feed + global corrections → tries + manifest (ptctl).
//! - [`store`]: a trie on the heap or mmap'd, chosen by the caller's budget.
//! - [`classify`]: host → categories under an org's overrides (recategorize,
//!   custom categories, site aliases via union-find).
//! - [`browse`]: a category's entries page by page, and the diff of two
//!   versions (console).
//! - [`ffi`]: the C ABI ptctl calls through cgo.

pub mod browse;
pub mod build;
pub mod classify;
pub mod feed;
pub mod ffi;
pub mod fixed;
pub mod host;
pub mod store;
pub mod trie;
pub mod uf;

use serde::Deserialize;
use std::sync::OnceLock;

/// The taxonomy file, as shipped.
pub const TAXONOMY_JSON: &str = include_str!("../categories.json");

/// Pseudo-category: hosts in no category at all. Its trie holds the union of
/// every category ("categorized at all"); lookups invert it.
pub const UNCATEGORIZED: &str = "uncategorized";

#[derive(Deserialize, Debug, Clone)]
pub struct Category {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub ut1: Vec<String>,
}

/// A UT1 list the taxonomy neither maps nor ignores.
#[derive(Debug, PartialEq, Eq)]
pub struct UnknownList;

#[derive(Deserialize, Debug)]
pub struct Taxonomy {
    pub categories: Vec<Category>,
    #[serde(default)]
    pub ut1_ignored: Vec<String>,
}

impl Taxonomy {
    /// Bit index of a predefined category id.
    pub fn index(&self, id: &str) -> Option<usize> {
        self.categories.iter().position(|c| c.id == id)
    }
    pub fn uncategorized(&self) -> usize {
        self.index(UNCATEGORIZED)
            .expect("taxonomy has uncategorized")
    }
    /// The portti id a UT1 list belongs to (None: ignored).
    pub fn ut1_target(&self, ut1: &str) -> Result<Option<usize>, UnknownList> {
        if let Some(i) = self
            .categories
            .iter()
            .position(|c| c.ut1.iter().any(|u| u == ut1))
        {
            return Ok(Some(i));
        }
        if self.ut1_ignored.iter().any(|u| u == ut1) {
            return Ok(None);
        }
        Err(UnknownList)
    }
    fn check(&self) -> Result<(), String> {
        if self.categories.len() > 63 {
            return Err("taxonomy: more than 63 categories".into());
        }
        let mut seen_id = std::collections::HashSet::new();
        let mut seen_ut1 = std::collections::HashMap::new();
        for c in &self.categories {
            if !valid_id(&c.id) || !seen_id.insert(c.id.as_str()) {
                return Err(format!("taxonomy: bad or duplicate id {:?}", c.id));
            }
            for u in &c.ut1 {
                if let Some(prev) = seen_ut1.insert(u.as_str(), c.id.as_str()) {
                    return Err(format!(
                        "taxonomy: UT1 list {u:?} merged into both {prev} and {}",
                        c.id
                    ));
                }
                if self.ut1_ignored.contains(u) {
                    return Err(format!("taxonomy: UT1 list {u:?} both mapped and ignored"));
                }
            }
        }
        if !seen_id.contains(UNCATEGORIZED) {
            return Err("taxonomy: no uncategorized".into());
        }
        Ok(())
    }
}

/// The shipped taxonomy (checked once; a broken file is a build bug).
pub fn taxonomy() -> &'static Taxonomy {
    static T: OnceLock<Taxonomy> = OnceLock::new();
    T.get_or_init(|| {
        let t: Taxonomy = serde_json::from_str(TAXONOMY_JSON).expect("categories.json parses");
        t.check().expect("categories.json is consistent");
        t
    })
}

/// Category ids (predefined and custom): `[a-z0-9_]{1,32}`.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    #[test]
    fn taxonomy_is_consistent() {
        let t = super::taxonomy();
        assert!(t.index("gambling").is_some());
        assert_eq!(t.ut1_target("arjel"), Ok(t.index("gambling")));
        assert_eq!(t.ut1_target("liste_blanche"), Ok(None));
        assert_eq!(t.ut1_target("no-such-list"), Err(super::UnknownList));
    }
}
