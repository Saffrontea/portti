//! The collector's store, read-only, as GlueSQL tables (schemaless: every
//! row is one document). A [`LogStore`] is made per query: it covers one
//! time range (by receive time; only the hours overlapping it are read) and
//! optionally one org (then only that org's records exist for the query).
//!
//! | table    | from source  | rows |
//! |----------|--------------|------|
//! | `lines`  | every source | every stored line: `recv_ms`, `read_ms`, `node`, `source`, `line` |
//! | `access` | `ptproxy`     | `type: access` records + `node`, `recv_ms`, `judged`, `view` (see views.rs) |
//! | `events` | `ptproxy`     | `type: event` records + `node`, `recv_ms` |
//! | `fw`     | `ptagent-fw`  | firewall records + `node`, `recv_ms` |
//! | `syslog` | `syslog`     | parsed messages (syslog.rs) + `node`, `recv_ms` |
//!
//! `lines` and `syslog` hold the gateway's own logs, which belong to no org:
//! a query for an org gets an error for them, not an empty table.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::time::Instant;

use gluesql_core::data::{Key, Schema, Value};
use gluesql_core::error::{Error, Result};
use gluesql_core::store::{
    AlterTable, CustomFunction, CustomFunctionMut, Index, IndexMut, Metadata, NativeQuery, Planner,
    RowIter, ScanColumns, Store, StoreMut, Transaction,
};
use ptlog_store::{files_between, Stored};
use serde_json::Value as Json;

use crate::{syslog, views};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    Lines,
    Access,
    Events,
    Fw,
    Syslog,
}

pub const TABLES: [(&str, Table); 5] = [
    ("access", Table::Access),
    ("events", Table::Events),
    ("fw", Table::Fw),
    ("lines", Table::Lines),
    ("syslog", Table::Syslog),
];

impl Table {
    fn by_name(n: &str) -> Option<Table> {
        TABLES
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(n))
            .map(|(_, t)| *t)
    }

    fn source(self) -> Option<&'static str> {
        match self {
            Table::Lines => None,
            Table::Access | Table::Events => Some("ptproxy"),
            Table::Fw => Some("ptagent-fw"),
            Table::Syslog => Some("syslog"),
        }
    }

    fn per_org(self) -> bool {
        matches!(self, Table::Access | Table::Events | Table::Fw)
    }
}

pub struct LogStore {
    pub root: PathBuf,
    pub from_ms: i64,
    pub to_ms: i64,
    pub org: Option<String>,
    pub deadline: Instant,
    /// rows a query may scan in all (over all its tables)
    pub max_rows: usize,
    scanned: std::cell::Cell<usize>,
}

impl LogStore {
    pub fn new(
        root: PathBuf,
        from_ms: i64,
        to_ms: i64,
        org: Option<String>,
        deadline: Instant,
        max_rows: usize,
    ) -> Self {
        LogStore {
            root,
            from_ms,
            to_ms,
            org,
            deadline,
            max_rows,
            scanned: std::cell::Cell::new(0),
        }
    }

    fn schema(name: &str) -> Schema {
        Schema {
            table_name: name.to_owned(),
            column_defs: None,
            indexes: vec![],
            engine: None,
            foreign_keys: vec![],
            comment: None,
        }
    }

    fn rows(&self, t: Table) -> Result<impl Iterator<Item = Result<(Key, Vec<Value>)>> + '_> {
        if self.org.is_some() && !t.per_org() {
            return Err(Error::StorageMsg(format!(
                "table {} belongs to no org",
                name(t)
            )));
        }
        let files = files_between(&self.root, self.from_ms, self.to_ms)
            .map_err(|e| Error::StorageMsg(format!("store: {e}")))?;
        let files: Vec<_> = files
            .into_iter()
            .filter(|f| t.source().is_none_or(|s| f.source == s))
            .collect();
        let mut n: i64 = 0;
        Ok(files.into_iter().flat_map(move |f| {
            let lines: Box<dyn Iterator<Item = std::io::Result<String>>> = match File::open(&f.path)
            {
                Ok(fh) => Box::new(BufReader::new(fh).lines()),
                Err(e) => Box::new(std::iter::once(Err(e))),
            };
            let node = f.node.clone();
            let source = f.source.clone();
            lines.filter_map(move |l| {
                let l = match l {
                    Ok(l) => l,
                    Err(e) => {
                        return Some(Err(Error::StorageMsg(format!("{}: {e}", f.path.display()))))
                    }
                };
                if let Err(e) = self.tick() {
                    return Some(Err(e));
                }
                let s: Stored = serde_json::from_str(&l).ok()?;
                if s.recv_ms < self.from_ms || s.recv_ms >= self.to_ms {
                    return None;
                }
                let doc = self.doc(t, &node, &source, s)?;
                n += 1;
                Some(Ok((Key::I64(n), vec![Value::Map(doc)])))
            })
        }))
    }

    fn tick(&self) -> Result<()> {
        let n = self.scanned.get() + 1;
        self.scanned.set(n);
        if n > self.max_rows {
            return Err(Error::StorageMsg(format!(
                "more than {} rows to scan: narrow the time range",
                self.max_rows
            )));
        }
        if n.is_multiple_of(1024) && Instant::now() > self.deadline {
            return Err(Error::StorageMsg("time limit reached".into()));
        }
        Ok(())
    }

    /// The row for one stored line in table `t`, if it is one of its rows.
    fn doc(
        &self,
        t: Table,
        node: &str,
        source: &str,
        s: Stored,
    ) -> Option<BTreeMap<String, Value>> {
        let mut m: serde_json::Map<String, Json> = match t {
            Table::Lines => {
                let mut m = serde_json::Map::new();
                m.insert("source".into(), source.into());
                m.insert("read_ms".into(), s.read_ms.into());
                m.insert("line".into(), s.line.into());
                m
            }
            Table::Syslog => syslog::parse(&s.line),
            Table::Access | Table::Events | Table::Fw => {
                let Json::Object(mut m) = serde_json::from_str::<Json>(&s.line).ok()? else {
                    return None;
                };
                let typ = m.get("type").and_then(Json::as_str).unwrap_or("");
                let want = match t {
                    Table::Access => "access",
                    Table::Events => "event",
                    _ => "fw",
                };
                if typ != want {
                    return None;
                }
                if let Some(org) = &self.org {
                    if m.get("org").and_then(Json::as_str) != Some(org.as_str()) {
                        return None;
                    }
                }
                if t == Table::Access {
                    let r = Json::Object(m);
                    let v = views::views(&r);
                    let judged = views::judged(&r);
                    let Json::Object(mut back) = r else {
                        unreachable!()
                    };
                    let view: serde_json::Map<String, Json> = views::NAMES
                        .iter()
                        .map(|n| ((*n).to_owned(), Json::Bool(v.contains(n))))
                        .collect();
                    back.insert("judged".into(), judged.into());
                    back.insert("view".into(), Json::Object(view));
                    m = back;
                }
                m
            }
        };
        // attested by the collector: they win over a field of the same name
        m.insert("node".into(), node.into());
        m.insert("recv_ms".into(), s.recv_ms.into());
        use gluesql_core::data::value::BTreeMapJsonExt;
        BTreeMap::try_from_json_map(m).ok()
    }
}

fn name(t: Table) -> &'static str {
    TABLES
        .iter()
        .find(|(_, x)| *x == t)
        .map(|(n, _)| *n)
        .unwrap_or("?")
}

impl Store for LogStore {
    fn fetch_schema(&self, table_name: &str) -> Result<Option<Schema>> {
        Ok(Table::by_name(table_name).map(|_| Self::schema(&table_name.to_ascii_lowercase())))
    }

    fn fetch_all_schemas(&self) -> Result<Vec<Schema>> {
        Ok(TABLES.iter().map(|(n, _)| Self::schema(n)).collect())
    }

    fn fetch_data(&self, table_name: &str, key: &Key) -> Result<Option<Vec<Value>>> {
        let Some(t) = Table::by_name(table_name) else {
            return Ok(None);
        };
        for r in self.rows(t)? {
            let (k, row) = r?;
            if &k == key {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    fn scan_data<'a>(&'a self, table_name: &str, _columns: ScanColumns<'_>) -> Result<RowIter<'a>> {
        // schemaless: always whole documents
        let t = Table::by_name(table_name)
            .ok_or_else(|| Error::StorageMsg(format!("no table {table_name}")))?;
        Ok(Box::new(self.rows(t)?))
    }
}

// Read-only: the defaults refuse every change.
impl StoreMut for LogStore {}
impl Index for LogStore {}
impl IndexMut for LogStore {}
impl AlterTable for LogStore {}
impl Transaction for LogStore {}
impl Metadata for LogStore {}
impl CustomFunction for LogStore {}
impl CustomFunctionMut for LogStore {}
impl NativeQuery for LogStore {}
impl Planner for LogStore {}
