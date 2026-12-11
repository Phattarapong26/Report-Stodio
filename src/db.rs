//! PostgreSQL persistence for Report Studio (organizations + report history).
//!
//! Uses synchronous `postgres` crate with a mutex-guarded `Client` (and
//! automatic reconnect if the connection drops). If `DATABASE_URL` is not set,
//! callers fall back to in-memory storage.

use crate::pipeline::FindingView;
use postgres::{Client, NoTls};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub location: String,
    #[serde(default = "default_icon")]
    pub icon: String,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default)]
    pub report_count: i64,
    #[serde(default)]
    pub created_at: String,
}

fn default_icon() -> String {
    "building-2".into()
}

fn default_status() -> String {
    "Active".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct OrgInput {
    pub name: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub location: String,
    #[serde(default = "default_icon")]
    pub icon: String,
    #[serde(default = "default_status")]
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportRecord {
    pub id: String,
    pub org_id: Option<String>,
    pub org_name: Option<String>,
    pub title: String,
    pub target_url: String,
    pub style: String,
    pub status: String,
    pub started: String,
    pub finished: Option<String>,
    pub environment: String,
    pub findings: Vec<FindingView>,
    pub llm_used: usize,
    pub template_used: usize,
    pub docx: Option<String>,
    pub pdf: Option<String>,
    pub error: Option<String>,
    pub messages: Vec<String>,
    pub kb_rows: Vec<(String, i64)>,
}

#[derive(Clone)]
pub struct Db {
    url: String,
    conn: Arc<Mutex<Client>>,
}

impl Db {
    pub fn connect(url: &str) -> Result<Self, String> {
        let client = Client::connect(url, NoTls).map_err(|e| format!("postgres connect: {e}"))?;
        let db = Db {
            url: url.to_string(),
            conn: Arc::new(Mutex::new(client)),
        };
        db.migrate()?;
        Ok(db)
    }

    pub fn from_env() -> Option<Result<Self, String>> {
        let url = std::env::var("DATABASE_URL").ok().filter(|s| !s.trim().is_empty())?;
        Some(Self::connect(&url))
    }

    fn with_client<F, T>(&self, mut f: F) -> Result<T, String>
    where
        F: FnMut(&mut Client) -> Result<T, postgres::Error>,
    {
        let mut guard = self.conn.lock().unwrap();
        if guard.is_closed() {
            *guard = Client::connect(&self.url, NoTls).map_err(|e| format!("postgres reconnect: {e}"))?;
        }
        match f(&mut guard) {
            Ok(v) => Ok(v),
            Err(e) => {
                // Retry once on connection reset
                if guard.is_closed() {
                    if let Ok(new_c) = Client::connect(&self.url, NoTls) {
                        *guard = new_c;
                        return f(&mut guard).map_err(|err| format!("postgres: {err}"));
                    }
                }
                Err(format!("postgres: {e}"))
            }
        }
    }

    pub fn migrate(&self) -> Result<(), String> {
        self.with_client(|c| {
            c.batch_execute(
                "
                CREATE TABLE IF NOT EXISTS organizations (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    subtitle TEXT NOT NULL DEFAULT '',
                    email TEXT NOT NULL DEFAULT '',
                    phone TEXT NOT NULL DEFAULT '',
                    location TEXT NOT NULL DEFAULT '',
                    icon TEXT NOT NULL DEFAULT 'building-2',
                    status TEXT NOT NULL DEFAULT 'Active',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );

                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    org_id TEXT REFERENCES organizations(id) ON DELETE SET NULL,
                    title TEXT NOT NULL DEFAULT '',
                    target_url TEXT NOT NULL DEFAULT '',
                    style TEXT NOT NULL DEFAULT 'ncsa',
                    status TEXT NOT NULL,
                    started TEXT NOT NULL,
                    finished TEXT,
                    environment TEXT NOT NULL DEFAULT '',
                    findings JSONB NOT NULL DEFAULT '[]'::jsonb,
                    llm_used INT NOT NULL DEFAULT 0,
                    template_used INT NOT NULL DEFAULT 0,
                    docx_path TEXT,
                    pdf_path TEXT,
                    error TEXT,
                    messages JSONB NOT NULL DEFAULT '[]'::jsonb,
                    kb_rows JSONB NOT NULL DEFAULT '[]'::jsonb,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );

                CREATE INDEX IF NOT EXISTS idx_reports_org_id ON reports(org_id);
                CREATE INDEX IF NOT EXISTS idx_reports_created_at ON reports(created_at DESC);
                ",
            )
        })
    }

    // --------------------------------------------------------- Organizations

    pub fn list_orgs(&self) -> Result<Vec<Organization>, String> {
        self.with_client(|c| {
            let rows = c.query(
                "SELECT o.id, o.name, o.subtitle, o.email, o.phone, o.location, o.icon, o.status,
                        COUNT(r.id) AS report_count,
                        to_char(o.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created_at
                 FROM organizations o
                 LEFT JOIN reports r ON r.org_id = o.id
                 GROUP BY o.id
                 ORDER BY o.created_at DESC",
                &[],
            )?;
            Ok(rows
                .into_iter()
                .map(|r| Organization {
                    id: r.get("id"),
                    name: r.get("name"),
                    subtitle: r.get("subtitle"),
                    email: r.get("email"),
                    phone: r.get("phone"),
                    location: r.get("location"),
                    icon: r.get("icon"),
                    status: r.get("status"),
                    report_count: r.get("report_count"),
                    created_at: r.get("created_at"),
                })
                .collect())
        })
    }

    pub fn get_org(&self, id: &str) -> Result<Option<Organization>, String> {
        self.with_client(|c| {
            let row = c.query_opt(
                "SELECT o.id, o.name, o.subtitle, o.email, o.phone, o.location, o.icon, o.status,
                        COUNT(r.id) AS report_count,
                        to_char(o.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created_at
                 FROM organizations o
                 LEFT JOIN reports r ON r.org_id = o.id
                 WHERE o.id = $1
                 GROUP BY o.id",
                &[&id],
            )?;
            Ok(row.map(|r| Organization {
                id: r.get("id"),
                name: r.get("name"),
                subtitle: r.get("subtitle"),
                email: r.get("email"),
                phone: r.get("phone"),
                location: r.get("location"),
                icon: r.get("icon"),
                status: r.get("status"),
                report_count: r.get("report_count"),
                created_at: r.get("created_at"),
            }))
        })
    }

    pub fn create_org(&self, id: &str, inp: &OrgInput) -> Result<Organization, String> {
        let name = inp.name.trim();
        let icon = if inp.icon.trim().is_empty() { "building-2" } else { inp.icon.trim() };
        let status = if inp.status.trim().is_empty() { "Active" } else { inp.status.trim() };
        self.with_client(|c| {
            c.execute(
                "INSERT INTO organizations (id, name, subtitle, email, phone, location, icon, status)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &id,
                    &name,
                    &inp.subtitle.trim(),
                    &inp.email.trim(),
                    &inp.phone.trim(),
                    &inp.location.trim(),
                    &icon,
                    &status,
                ],
            )?;
            Ok(())
        })?;
        self.get_org(id)?.ok_or_else(|| "created org not found".into())
    }

    pub fn update_org(&self, id: &str, inp: &OrgInput) -> Result<Option<Organization>, String> {
        let name = inp.name.trim();
        let icon = if inp.icon.trim().is_empty() { "building-2" } else { inp.icon.trim() };
        let status = if inp.status.trim().is_empty() { "Active" } else { inp.status.trim() };
        let affected = self.with_client(|c| {
            c.execute(
                "UPDATE organizations
                 SET name = $2, subtitle = $3, email = $4, phone = $5, location = $6,
                     icon = $7, status = $8, updated_at = NOW()
                 WHERE id = $1",
                &[
                    &id,
                    &name,
                    &inp.subtitle.trim(),
                    &inp.email.trim(),
                    &inp.phone.trim(),
                    &inp.location.trim(),
                    &icon,
                    &status,
                ],
            )
        })?;
        if affected == 0 {
            return Ok(None);
        }
        self.get_org(id)
    }

    pub fn delete_org(&self, id: &str) -> Result<bool, String> {
        let affected = self.with_client(|c| c.execute("DELETE FROM organizations WHERE id = $1", &[&id]))?;
        Ok(affected > 0)
    }

    // --------------------------------------------------------------- Reports

    pub fn insert_report(&self, r: &ReportRecord) -> Result<(), String> {
        let findings = serde_json::to_value(&r.findings).unwrap_or_else(|_| serde_json::json!([]));
        let messages = serde_json::to_value(&r.messages).unwrap_or_else(|_| serde_json::json!([]));
        let kb_rows = serde_json::to_value(&r.kb_rows).unwrap_or_else(|_| serde_json::json!([]));
        let llm_used = r.llm_used as i32;
        let template_used = r.template_used as i32;
        self.with_client(|c| {
            c.execute(
                "INSERT INTO reports
                    (id, org_id, title, target_url, style, status, started, finished,
                     environment, findings, llm_used, template_used, docx_path, pdf_path,
                     error, messages, kb_rows)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
                &[
                    &r.id,
                    &r.org_id,
                    &r.title,
                    &r.target_url,
                    &r.style,
                    &r.status,
                    &r.started,
                    &r.finished,
                    &r.environment,
                    &findings,
                    &llm_used,
                    &template_used,
                    &r.docx,
                    &r.pdf,
                    &r.error,
                    &messages,
                    &kb_rows,
                ],
            )?;
            Ok(())
        })
    }

    pub fn update_report(&self, r: &ReportRecord) -> Result<(), String> {
        let findings = serde_json::to_value(&r.findings).unwrap_or_else(|_| serde_json::json!([]));
        let messages = serde_json::to_value(&r.messages).unwrap_or_else(|_| serde_json::json!([]));
        let kb_rows = serde_json::to_value(&r.kb_rows).unwrap_or_else(|_| serde_json::json!([]));
        let llm_used = r.llm_used as i32;
        let template_used = r.template_used as i32;
        self.with_client(|c| {
            c.execute(
                "UPDATE reports
                 SET title = $2, target_url = $3, status = $4, finished = $5,
                     environment = $6, findings = $7, llm_used = $8, template_used = $9,
                     docx_path = $10, pdf_path = $11, error = $12, messages = $13, kb_rows = $14
                 WHERE id = $1",
                &[
                    &r.id,
                    &r.title,
                    &r.target_url,
                    &r.status,
                    &r.finished,
                    &r.environment,
                    &findings,
                    &llm_used,
                    &template_used,
                    &r.docx,
                    &r.pdf,
                    &r.error,
                    &messages,
                    &kb_rows,
                ],
            )?;
            Ok(())
        })
    }

    pub fn list_reports(&self, org_id: Option<&str>) -> Result<Vec<ReportRecord>, String> {
        self.with_client(|c| {
            let rows = match org_id {
                Some(oid) => c.query(
                    "SELECT r.*, o.name AS org_name
                     FROM reports r
                     LEFT JOIN organizations o ON o.id = r.org_id
                     WHERE r.org_id = $1
                     ORDER BY r.created_at DESC",
                    &[&oid],
                )?,
                None => c.query(
                    "SELECT r.*, o.name AS org_name
                     FROM reports r
                     LEFT JOIN organizations o ON o.id = r.org_id
                     ORDER BY r.created_at DESC",
                    &[],
                )?,
            };
            Ok(rows.into_iter().map(row_to_report).collect())
        })
    }

    pub fn get_report(&self, id: &str) -> Result<Option<ReportRecord>, String> {
        self.with_client(|c| {
            let row = c.query_opt(
                "SELECT r.*, o.name AS org_name
                 FROM reports r
                 LEFT JOIN organizations o ON o.id = r.org_id
                 WHERE r.id = $1",
                &[&id],
            )?;
            Ok(row.map(row_to_report))
        })
    }

    pub fn delete_report(&self, id: &str) -> Result<bool, String> {
        let affected = self.with_client(|c| c.execute("DELETE FROM reports WHERE id = $1", &[&id]))?;
        Ok(affected > 0)
    }
}

fn row_to_report(r: postgres::Row) -> ReportRecord {
    let findings_v: serde_json::Value = r.get("findings");
    let messages_v: serde_json::Value = r.get("messages");
    let kb_v: serde_json::Value = r.get("kb_rows");
    let llm_used: i32 = r.get("llm_used");
    let template_used: i32 = r.get("template_used");
    ReportRecord {
        id: r.get("id"),
        org_id: r.get("org_id"),
        org_name: r.get("org_name"),
        title: r.get("title"),
        target_url: r.get("target_url"),
        style: r.get("style"),
        status: r.get("status"),
        started: r.get("started"),
        finished: r.get("finished"),
        environment: r.get("environment"),
        findings: serde_json::from_value(findings_v).unwrap_or_default(),
        llm_used: llm_used.max(0) as usize,
        template_used: template_used.max(0) as usize,
        docx: r.get("docx_path"),
        pdf: r.get("pdf_path"),
        error: r.get("error"),
        messages: serde_json::from_value(messages_v).unwrap_or_default(),
        kb_rows: serde_json::from_value(kb_v).unwrap_or_default(),
    }
}
