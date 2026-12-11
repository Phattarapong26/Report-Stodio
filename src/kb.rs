//! Local knowledge map (SQLite).
//!
//! Everything the adapters fetch lands here, keyed by the identifiers a DAST
//! finding can actually offer: a CWE number, or a library + version. The report
//! step never talks to the network, it only reads this database, so a report can
//! be rebuilt offline and every claim in it can be traced back to a stored row.

use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

pub const SCHEMA: &str = r#"
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS kev (
    cve         TEXT PRIMARY KEY,
    vendor      TEXT,
    product     TEXT,
    name        TEXT,
    date_added  TEXT,
    ransomware  TEXT,
    cwes        TEXT,
    source      TEXT
);
CREATE INDEX IF NOT EXISTS kev_cwe ON kev(cwes);
CREATE TABLE IF NOT EXISTS cve (
    id          TEXT PRIMARY KEY,
    cvss        REAL,
    severity    TEXT,
    published   TEXT,
    description TEXT,
    cwes        TEXT,
    source      TEXT
);
CREATE TABLE IF NOT EXISTS osv (
    id          TEXT,
    package     TEXT,
    version     TEXT,
    aliases     TEXT,
    summary     TEXT,
    severity    TEXT,
    PRIMARY KEY (id, package, version)
);
CREATE TABLE IF NOT EXISTS vex (
    cve     TEXT,
    product TEXT,
    status  TEXT,
    source  TEXT,
    PRIMARY KEY (cve, product, source)
);
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"#;

#[derive(Debug, Clone, serde::Serialize)]
pub struct KevHit {
    pub cve: String,
    pub vendor: String,
    pub product: String,
    pub name: String,
    pub date_added: String,
    pub ransomware: String,
    pub source: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CveRow {
    pub id: String,
    pub cvss: Option<f64>,
    pub severity: String,
    pub published: String,
    pub description: String,
    pub cwes: Vec<u32>,
    pub source: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct OsvHit {
    pub id: String,
    pub package: String,
    pub version: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub severity: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VexRow {
    pub cve: String,
    pub product: String,
    pub status: String,
    pub source: String,
}

pub struct Kb {
    pub conn: Connection,
}

impl Kb {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(dir);
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Kb { conn })
    }

    pub fn meta_get(&self, key: &str) -> Option<String> {
        self.conn
            .query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
    }

    pub fn meta_set(&self, key: &str, value: &str) {
        let _ = self.conn.execute(
            "INSERT INTO meta(key,value) VALUES(?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        );
    }

    pub fn counts(&self) -> Vec<(String, i64)> {
        let mut out = Vec::new();
        for t in ["kev", "cve", "osv", "vex"] {
            let n: i64 = self
                .conn
                .query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get(0))
                .unwrap_or(0);
            out.push((t.to_string(), n));
        }
        out
    }

    // ---------------------------------------------------------------- writes
    pub fn put_kev(
        &self,
        cve: &str,
        vendor: &str,
        product: &str,
        name: &str,
        date_added: &str,
        ransomware: &str,
        cwes: &[u32],
        source: &str,
    ) -> rusqlite::Result<()> {
        let cwe_s = cwes.iter().map(|c| format!("CWE-{c}")).collect::<Vec<_>>().join(",");
        self.conn.execute(
            "INSERT INTO kev(cve,vendor,product,name,date_added,ransomware,cwes,source)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(cve) DO UPDATE SET
               vendor=excluded.vendor, product=excluded.product, name=excluded.name,
               date_added=excluded.date_added, ransomware=excluded.ransomware,
               cwes=excluded.cwes, source=excluded.source",
            params![cve, vendor, product, name, date_added, ransomware, cwe_s, source],
        )?;
        Ok(())
    }

    pub fn put_cve(&self, c: &CveRow) -> rusqlite::Result<()> {
        let cwe_s = c.cwes.iter().map(|x| format!("CWE-{x}")).collect::<Vec<_>>().join(",");
        self.conn.execute(
            "INSERT INTO cve(id,cvss,severity,published,description,cwes,source)
             VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(id) DO UPDATE SET
               cvss=excluded.cvss, severity=excluded.severity, published=excluded.published,
               description=excluded.description, cwes=excluded.cwes, source=excluded.source",
            params![c.id, c.cvss, c.severity, c.published, c.description, cwe_s, c.source],
        )?;
        Ok(())
    }

    pub fn put_osv(&self, o: &OsvHit) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO osv(id,package,version,aliases,summary,severity)
             VALUES(?1,?2,?3,?4,?5,?6)
             ON CONFLICT(id,package,version) DO UPDATE SET
               aliases=excluded.aliases, summary=excluded.summary, severity=excluded.severity",
            params![o.id, o.package, o.version, o.aliases.join(","), o.summary, o.severity],
        )?;
        Ok(())
    }

    pub fn put_vex(&self, v: &VexRow) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO vex(cve,product,status,source) VALUES(?1,?2,?3,?4)
             ON CONFLICT(cve,product,source) DO UPDATE SET status=excluded.status",
            params![v.cve, v.product, v.status, v.source],
        )?;
        Ok(())
    }

    // ---------------------------------------------------------------- reads
    pub fn kev_by_cwe(&self, cwe: u32) -> Vec<KevHit> {
        let pat = format!("%CWE-{cwe}%");
        let mut st = match self.conn.prepare(
            "SELECT cve,vendor,product,name,date_added,ransomware,source
             FROM kev WHERE cwes LIKE ?1 ORDER BY date_added DESC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = st.query_map(params![pat], |r| {
            Ok(KevHit {
                cve: r.get(0)?,
                vendor: r.get(1)?,
                product: r.get(2)?,
                name: r.get(3)?,
                date_added: r.get(4)?,
                ransomware: r.get(5)?,
                source: r.get(6)?,
            })
        });
        rows.map(|r| r.filter_map(|x| x.ok()).collect()).unwrap_or_default()
    }

    pub fn cve_get(&self, id: &str) -> Option<CveRow> {
        self.conn
            .query_row(
                "SELECT id,cvss,severity,published,description,cwes,source FROM cve WHERE id=?1",
                params![id],
                |r| {
                    let cwes: String = r.get(5)?;
                    Ok(CveRow {
                        id: r.get(0)?,
                        cvss: r.get(1)?,
                        severity: r.get(2)?,
                        published: r.get(3)?,
                        description: r.get(4)?,
                        cwes: cwes
                            .split(',')
                            .filter_map(|s| s.trim().trim_start_matches("CWE-").parse().ok())
                            .collect(),
                        source: r.get(6)?,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn osv_for(&self, package: &str, version: &str) -> Vec<OsvHit> {
        let mut st = match self.conn.prepare(
            "SELECT id,package,version,aliases,summary,severity FROM osv
             WHERE package=?1 AND version=?2 ORDER BY id",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = st.query_map(params![package, version], |r| {
            let aliases: String = r.get(3)?;
            Ok(OsvHit {
                id: r.get(0)?,
                package: r.get(1)?,
                version: r.get(2)?,
                aliases: aliases.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
                summary: r.get(4)?,
                severity: r.get(5)?,
            })
        });
        rows.map(|r| r.filter_map(|x| x.ok()).collect()).unwrap_or_default()
    }

    pub fn vex_for(&self, cve: &str) -> Vec<VexRow> {
        let mut st = match self.conn.prepare(
            "SELECT cve,product,status,source FROM vex WHERE cve=?1 ORDER BY source",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = st.query_map(params![cve], |r| {
            Ok(VexRow {
                cve: r.get(0)?,
                product: r.get(1)?,
                status: r.get(2)?,
                source: r.get(3)?,
            })
        });
        rows.map(|r| r.filter_map(|x| x.ok()).collect()).unwrap_or_default()
    }
}
