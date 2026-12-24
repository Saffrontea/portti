//! Host → categories under a ruleset's overrides.
//!
//! Order: `recategorize` (first entry that matches decides, replacing what
//! the database says) → the database's tries → `uncategorized` when in none.
//!
//! Site aliases: `site_aliases` lists groups of domains that are one site
//! (`example.com` ~ `example.co.jp`). Overlapping groups are merged into
//! classes (union-find). A host under a member belongs to its class: it has
//! every member's categories, and a `recategorize` entry naming any member
//! applies to it.

use crate::store::Db;
use crate::uf::UnionFind;
use crate::{host, taxonomy, valid_id, UNCATEGORIZED};
use serde::Deserialize;

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct CustomCategory {
    pub id: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Recategorize {
    pub hosts: Vec<String>,
    pub categories: Vec<String>,
}

/// What classification depends on, as a policy states it (the ruleset's
/// own, with the global `site_aliases` added by the caller).
#[derive(Deserialize, Debug, Clone, Default)]
pub struct Spec {
    #[serde(default)]
    pub custom_categories: Vec<CustomCategory>,
    #[serde(default)]
    pub recategorize: Vec<Recategorize>,
    #[serde(default)]
    pub site_aliases: Vec<Vec<String>>,
}

/// Categories of a host: predefined (taxonomy bits), custom (bits by
/// position in `custom_categories`), and predefined ones asked for that are
/// not held here (`missing`: the caller decides what that means).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CatSet {
    pub pre: u64,
    pub custom: u64,
    pub missing: u64,
}

impl CatSet {
    pub fn is_empty(&self) -> bool {
        self.pre == 0 && self.custom == 0
    }
}

struct Recat {
    patterns: Vec<String>,
    set: CatSet,
}

/// A ruleset's overrides, prepared.
#[derive(Default)]
pub struct Overrides {
    custom: Vec<String>,
    custom_names: Vec<String>,
    recat: Vec<Recat>,
    /// alias members (normalized) and the class each is in
    members: Vec<String>,
    class_of: Vec<u32>,
    classes: Vec<Vec<u32>>,
}

pub const MAX_CUSTOM: usize = 64;

impl std::fmt::Debug for Overrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Overrides")
            .field("custom", &self.custom)
            .field("recategorize", &self.recat.len())
            .field("alias_members", &self.members.len())
            .finish()
    }
}

impl Overrides {
    pub fn new(spec: &Spec) -> Result<Overrides, String> {
        let tax = taxonomy();
        if spec.custom_categories.len() > MAX_CUSTOM {
            return Err(format!("more than {MAX_CUSTOM} custom categories"));
        }
        let mut custom = Vec::new();
        for c in &spec.custom_categories {
            if !valid_id(&c.id) || tax.index(&c.id).is_some() || custom.contains(&c.id) {
                return Err(format!(
                    "custom category {:?}: bad, predefined or duplicate id",
                    c.id
                ));
            }
            custom.push(c.id.clone());
        }
        let custom_names = spec
            .custom_categories
            .iter()
            .map(|c| {
                if c.name.is_empty() {
                    c.id.clone()
                } else {
                    c.name.clone()
                }
            })
            .collect();
        let mut o = Overrides {
            custom,
            custom_names,
            ..Default::default()
        };
        for r in &spec.recategorize {
            if r.hosts.is_empty() {
                return Err("recategorize: no hosts".into());
            }
            let mut set = CatSet::default();
            for id in &r.categories {
                match o.bit(id) {
                    Some((true, b)) if id != UNCATEGORIZED => set.pre |= b,
                    Some((false, b)) => set.custom |= b,
                    _ => return Err(format!("recategorize: unknown category {id:?}")),
                }
            }
            if set.is_empty() {
                set.pre = 1 << tax.uncategorized();
            }
            o.recat.push(Recat {
                patterns: r.hosts.iter().map(|h| host::normalize(h)).collect(),
                set,
            });
        }
        // aliases: members are domains; overlapping groups merge
        let mut members: Vec<String> = Vec::new();
        let mut groups: Vec<Vec<u32>> = Vec::new();
        for g in &spec.site_aliases {
            if g.len() < 2 {
                return Err("site_aliases: a group needs two domains or more".into());
            }
            let mut ids = Vec::new();
            for m in g {
                let m = host::normalize(m);
                if host::key(&m).is_none() || m.contains('*') {
                    return Err(format!("site_aliases: bad domain {m:?}"));
                }
                let i = match members.iter().position(|x| *x == m) {
                    Some(i) => i,
                    None => {
                        members.push(m);
                        members.len() - 1
                    }
                };
                ids.push(i as u32);
            }
            groups.push(ids);
        }
        let mut uf = UnionFind::new(members.len());
        for g in &groups {
            for w in g.windows(2) {
                uf.union(w[0], w[1]);
            }
        }
        let classes = uf.classes();
        let mut class_of = vec![0u32; members.len()];
        for (ci, c) in classes.iter().enumerate() {
            for &m in c {
                class_of[m as usize] = ci as u32;
            }
        }
        o.members = members;
        o.class_of = class_of;
        o.classes = classes;
        Ok(o)
    }

    /// (predefined?, bit) of a category id here.
    pub fn bit(&self, id: &str) -> Option<(bool, u64)> {
        if let Some(i) = taxonomy().index(id) {
            return Some((true, 1 << i));
        }
        self.custom
            .iter()
            .position(|c| c == id)
            .map(|i| (false, 1 << i))
    }

    pub fn ids(&self, s: &CatSet) -> Vec<String> {
        let tax = taxonomy();
        let mut v: Vec<String> = (0..64)
            .filter(|i| s.pre & 1 << i != 0)
            .filter_map(|i| tax.categories.get(i).map(|c| c.id.clone()))
            .collect();
        v.extend(
            (0..64)
                .filter(|i| s.custom & 1 << i != 0)
                .filter_map(|i| self.custom.get(i).cloned()),
        );
        v
    }

    /// Display names (taxonomy names, custom categories' names).
    pub fn names_of(&self, s: &CatSet) -> Vec<String> {
        let tax = taxonomy();
        let mut v: Vec<String> = (0..64)
            .filter(|i| s.pre & 1 << i != 0)
            .filter_map(|i| tax.categories.get(i).map(|c| c.name.clone()))
            .collect();
        v.extend(
            (0..64)
                .filter(|i| s.custom & 1 << i != 0)
                .filter_map(|i| self.custom_names.get(i).cloned()),
        );
        v
    }

    /// The host and what it is called under each other member of its site
    /// class: `www.b.example`, with `a.example` ~ `b.example`, is also
    /// `www.a.example` (the member covering it, the longest, is swapped).
    /// Patterns keep their meaning: `a.example` matches `b.example` itself,
    /// `*.a.example` its subdomains. Normalized host in.
    pub fn names(&self, h: &str) -> Vec<String> {
        let mut v = vec![h.to_string()];
        let best = self
            .members
            .iter()
            .enumerate()
            .filter(|(_, m)| host::covers(m, h))
            .max_by_key(|(_, m)| m.len());
        if let Some((i, m)) = best {
            let prefix = &h[..h.len() - m.len()]; // "" or "www."
            for &o in &self.classes[self.class_of[i] as usize] {
                if o as usize != i {
                    v.push(format!("{prefix}{}", self.members[o as usize]));
                }
            }
        }
        v
    }

    pub fn missing_ids(&self, s: &CatSet) -> Vec<String> {
        self.ids(&CatSet {
            pre: s.missing,
            custom: 0,
            missing: 0,
        })
    }

    /// Categories of `host`. `wanted`: predefined bits to look up in the
    /// database (others are not looked at; recategorize answers whole).
    pub fn classify(&self, db: Option<&Db>, host_name: &str, wanted: u64) -> CatSet {
        let h = host::normalize(host_name);
        let names = self.names(&h);
        for r in &self.recat {
            if names
                .iter()
                .any(|n| r.patterns.iter().any(|p| host::matches(p, n)))
            {
                return r.set;
            }
        }
        if host::rev_labels(&h).is_none() {
            return CatSet {
                pre: 1 << taxonomy().uncategorized(),
                ..Default::default()
            };
        }
        let lists: Vec<Vec<&[u8]>> = names.iter().filter_map(|n| host::rev_labels(n)).collect();
        let unc = taxonomy().uncategorized();
        let mut s = CatSet::default();
        for i in (0..64).filter(|i| wanted & 1 << i != 0) {
            let hit = db.and_then(|d| {
                lists
                    .iter()
                    .map(|l| d.contains(i, l))
                    .try_fold(false, |a, r| r.map(|x| a || x))
            });
            match hit {
                None => s.missing |= 1 << i,
                // the uncategorized trie is "categorized at all"
                Some(x) if (i == unc) != x => s.pre |= 1 << i,
                Some(_) => {}
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::tests::{sample, tmpdir};
    use crate::store::{Budget, Current, Db};

    fn spec(js: &str) -> Spec {
        serde_json::from_str(js).unwrap()
    }

    fn all() -> u64 {
        (1u64 << taxonomy().categories.len()) - 1
    }

    #[test]
    fn recategorize_aliases_and_db() {
        let d = tmpdir("classify");
        let (m, v) = sample(&d, vec![]);
        let out = v.parent().unwrap().to_path_buf();
        let db = Db::open(
            &Current::from(&m),
            &Budget {
                bytes: u64::MAX / 4,
                physmem: 0,
                share: 1,
            },
            |p| std::fs::File::open(out.join(p)),
        )
        .unwrap();
        let o = Overrides::new(&spec(
            r#"{"custom_categories":[{"id":"partner","name":"Partner"}],
                "recategorize":[{"hosts":["*.partner.example"],"categories":["partner"]},{"hosts":["social.example"],"categories":[]}],
                "site_aliases":[["casino.example","casino-mirror.test"],["casino-mirror.test","casino.jp"]]}"#,
        ))
        .unwrap();
        let ids = |h: &str| o.ids(&o.classify(Some(&db), h, all()));
        assert_eq!(ids("www.casino.example"), ["gambling"]);
        // aliases: class merged across two groups, categories of the class
        assert_eq!(ids("casino.jp"), ["gambling"]);
        assert_eq!(ids("x.casino-mirror.test"), ["gambling"]);
        assert_eq!(ids("a.partner.example"), ["partner"]);
        assert_eq!(ids("social.example"), ["uncategorized"]);
        assert_eq!(ids("plain.example"), ["uncategorized"]);
        assert_eq!(ids("play.example"), ["games"]);
        // recategorize on any member applies to the class
        let o2 = Overrides::new(&spec(r#"{"recategorize":[{"hosts":["casino.jp","*.casino.jp"],"categories":["games"]}],"site_aliases":[["casino.example","casino.jp"]]}"#)).unwrap();
        assert_eq!(
            o2.ids(&o2.classify(Some(&db), "www.casino.example", all())),
            ["games"]
        );
        assert_eq!(
            o2.ids(&o2.classify(Some(&db), "casino.example", all())),
            ["games"]
        );
        assert_eq!(
            o2.names("www.casino.example"),
            ["www.casino.example", "www.casino.jp"]
        );
        // nothing loaded: every wanted bit is missing
        let s = o.classify(
            None,
            "casino.example",
            1 << taxonomy().index("gambling").unwrap(),
        );
        assert_eq!(o.missing_ids(&s), ["gambling"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rejects_bad_specs() {
        for js in [
            r#"{"custom_categories":[{"id":"gambling"}]}"#,
            r#"{"custom_categories":[{"id":"Bad Id"}]}"#,
            r#"{"recategorize":[{"hosts":["a.example"],"categories":["nope"]}]}"#,
            r#"{"recategorize":[{"hosts":[],"categories":[]}]}"#,
            r#"{"site_aliases":[["only.example"]]}"#,
            r#"{"site_aliases":[["*.a.example","b.example"]]}"#,
        ] {
            assert!(Overrides::new(&spec(js)).is_err(), "{js}");
        }
    }
}
