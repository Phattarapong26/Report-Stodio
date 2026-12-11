//! The pipeline, callable from the CLI and from the web front end.
//!
//! Same code path for both, so a report produced by the UI is the same report the
//! CLI produces: parse -> knowledge map -> grounding -> Thai text -> layout.

use crate::adapters;
use crate::grounding;
use crate::kb::Kb;
use crate::llm;
use crate::model::Scan;
use crate::render::{self, Enrichment, Entry};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct JobOpts {
    pub out_dir: PathBuf,
    pub kb_path: PathBuf,
    pub renderer: PathBuf,
    pub style: String,
    pub consent_date: Option<String>,
    pub scan_from: Option<String>,
    pub scan_to: Option<String>,
    pub evidence: Option<PathBuf>,
    pub use_llm: bool,
    pub offline: bool,
    pub no_pdf: bool,
    pub dry_run: bool,
}

impl JobOpts {
    pub fn new(out_dir: PathBuf) -> Self {
        JobOpts {
            out_dir,
            kb_path: std::env::var("VA_KB_PATH").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("kb.sqlite")),
            renderer: render::default_renderer_dir(),
            style: "ncsa".into(),
            consent_date: None,
            scan_from: None,
            scan_to: None,
            evidence: None,
            use_llm: true,
            offline: false,
            no_pdf: false,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingView {
    pub title: String,
    pub severity: String,
    pub cwe: Option<u32>,
    pub cwe_name: String,
    pub source: String,
    #[serde(default)]
    pub description: String,
    pub impact: String,
    pub resolution: Vec<String>,
    pub endpoints: Vec<String>,
    pub kev: usize,
    pub cves: Vec<String>,
    pub notes: Vec<String>,
    pub has_evidence: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobOut {
    pub environment: String,
    pub target_url: String,
    pub findings: Vec<FindingView>,
    pub llm_used: usize,
    pub template_used: usize,
    pub enrich_path: PathBuf,
    pub docx: Option<PathBuf>,
    pub pdf: Option<PathBuf>,
    pub kb_rows: Vec<(String, i64)>,
    pub messages: Vec<String>,
}

/// Run everything. `scan_text` is the raw JSON the user uploaded.
pub fn run(scan_text: &str, o: &JobOpts) -> Result<JobOut, String> {
    let scan: Scan = serde_json::from_str(scan_text).map_err(|e| format!("JSON ไม่ถูกต้อง: {e}"))?;
    let kb = Kb::open(&o.kb_path).map_err(|e| format!("เปิดฐานความรู้ไม่ได้: {e}"))?;
    let mut messages = Vec::new();

    if !o.offline {
        if let Err(e) = sync_bulk(&kb, None, &mut messages) {
            messages.push(format!("sync: {e}"));
        }
    }

    let lib_path = o
        .renderer
        .parent()
        .map(|p| p.join("assets/th_library.json"))
        .unwrap_or_else(|| PathBuf::from("vendor/assets/th_library.json"));
    let library = llm::Library::load(&lib_path);
    let client = if o.use_llm { llm::Client::from_env() } else { None };
    if o.use_llm && client.is_none() {
        messages.push("ไม่ได้ตั้ง VA_LLM_URL — ใช้ข้อความจาก template".into());
    }

    std::fs::create_dir_all(&o.out_dir).map_err(|e| format!("สร้างโฟลเดอร์ไม่ได้: {e}"))?;
    let model_name = client.as_ref().map(|c| c.model.clone()).unwrap_or_else(|| "-".to_string());
    let mut enr = Enrichment::new(&model_name);
    let mut views = Vec::new();
    let mut llm_used = 0;
    let mut template_used = 0;

    for f in scan.ordered() {
        let g = grounding::build_for_target(
            &kb,
            f,
            &scan.scan_summary.environment_details.environment_url,
            &scan.report_header.environment_name,
        );
        let (polished, why) = match &client {
            Some(c) => match c.polish(&g) {
                Ok(p) => {
                    llm_used += 1;
                    (p, None)
                }
                Err(e) => {
                    let p = library.get(&f.title).unwrap_or_else(|| llm::Library::from_tool(&g, &f.resolution));
                    (p, Some(e))
                }
            },
            None => (
                library.get(&f.title).unwrap_or_else(|| llm::Library::from_tool(&g, &f.resolution)),
                None,
            ),
        };
        if !polished.source.starts_with("llm:") {
            template_used += 1;
        }
        if let Some(w) = &why {
            messages.push(format!("{}: {}", f.title, w));
        }
        views.push(FindingView {
            title: f.title.clone(),
            severity: f.severity().to_string(),
            cwe: g.cwe,
            cwe_name: g.cwe_name.clone(),
            source: polished.source.clone(),
            description: if polished.description.trim().is_empty() {
                g.tool_description.clone()
            } else {
                polished.description.clone()
            },
            impact: polished.impact.clone(),
            resolution: polished.resolution.clone(),
            endpoints: g.endpoints.clone(),
            kev: g.kev.len(),
            cves: g.cves.iter().map(|c| c.id.clone()).collect(),
            notes: g.notes.clone(),
            has_evidence: f.results.iter().any(|r| !r.evidence.trim().is_empty()),
        });
        enr.findings.insert(
            f.title.clone(),
            Entry {
                description: polished.description,
                impact: polished.impact,
                resolution: polished.resolution,
                source: polished.source,
                facts: serde_json::to_value(&g).ok(),
            },
        );
    }
    let enrich_path = o.out_dir.join("enrichment.json");
    enr.write(&enrich_path)?;

    let (docx, pdf) = if o.dry_run {
        (None, None)
    } else {
        let ropts = render::RenderOpts {
            style: o.style.clone(),
            consent_date: o.consent_date.clone(),
            scan_from: o.scan_from.clone(),
            scan_to: o.scan_to.clone(),
            evidence: o.evidence.clone(),
            no_pdf: o.no_pdf,
        };
        let out = render::render(&o.out_dir, &o.renderer, &enrich_path, &ropts, scan_text)?;
        (Some(out.docx), out.pdf)
    };

    Ok(JobOut {
        environment: scan.report_header.environment_name.clone(),
        target_url: scan.scan_summary.environment_details.environment_url.clone(),
        findings: views,
        llm_used,
        template_used,
        enrich_path,
        docx,
        pdf,
        kb_rows: kb.counts(),
        messages,
    })
}

struct HttpCapture {
    status: u16,
    status_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

fn is_noisy_header(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "nel"
            | "report-to"
            | "cf-ray"
            | "cf-cache-status"
            | "age"
            | "etag"
            | "vary"
            | "transfer-encoding"
            | "connection"
            | "date"
            | "expires"
            | "last-modified"
            | "pragma"
            | "cache-control"
    )
}

fn read_capture(resp: ureq::Response) -> HttpCapture {
    use std::io::Read;
    let status = resp.status();
    let status_line = format!("HTTP/1.1 {} {}", status, resp.status_text());
    let mut headers = Vec::new();
    for name in resp.headers_names() {
        if let Some(val) = resp.header(&name) {
            headers.push((name.to_ascii_lowercase(), val.to_string()));
        }
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let mut buf = Vec::new();
    let _ = resp.into_reader().take(128 * 1024).read_to_end(&mut buf);
    let body = String::from_utf8_lossy(&buf).to_string();
    HttpCapture {
        status,
        status_line,
        headers,
        body,
    }
}

/// Probe target endpoints from `scan.json` over HTTP(S) to capture real request/response
/// security headers and matching body snippets as `evidence.json`.
pub fn probe_evidence(scan_text: &str) -> Result<serde_json::Value, String> {
    use std::collections::HashMap;
    use std::time::Duration;

    let scan: Scan = serde_json::from_str(scan_text).map_err(|e| format!("JSON ไม่ถูกต้อง: {e}"))?;
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(8))
        .redirects(3)
        .build();

    let mut cache: HashMap<String, Result<HttpCapture, String>> = HashMap::new();
    let mut out = serde_json::Map::new();

    for f in scan.ordered() {
        let eps = f.endpoints();
        if eps.is_empty() {
            continue;
        }
        // Try up to 3 endpoints; prefer a non-404 response.
        let mut chosen_url: Option<String> = None;
        let mut chosen_status: u16 = 0;
        for u in eps.iter().take(3) {
            if !cache.contains_key(u) && cache.len() < 16 {
                let res = match agent
                    .get(u)
                    .set("User-Agent", "ReportStudio-EvidenceProbe/1.0")
                    .call()
                {
                    Ok(resp) => Ok(read_capture(resp)),
                    Err(ureq::Error::Status(_, resp)) => Ok(read_capture(resp)),
                    Err(e) => Err(e.to_string()),
                };
                cache.insert(u.clone(), res);
            }
            if let Some(Ok(cap)) = cache.get(u) {
                if chosen_url.is_none() || (chosen_status == 404 && cap.status != 404) {
                    chosen_url = Some(u.clone());
                    chosen_status = cap.status;
                }
                if cap.status != 404 {
                    break;
                }
            }
        }

        let Some(url) = chosen_url else {
            continue;
        };
        let Some(Ok(cap)) = cache.get(&url) else {
            continue;
        };

        let mut lines = Vec::new();
        lines.push(format!("GET {url} HTTP/1.1"));
        lines.push(cap.status_line.clone());
        for (k, v) in &cap.headers {
            if !is_noisy_header(k) {
                lines.push(format!("{k}: {v}"));
            }
        }

        let mut highlight = Vec::new();
        let mut needle = f
            .results
            .iter()
            .map(|r| r.evidence.trim())
            .find(|s| !s.is_empty())
            .map(|s| s.to_string());

        let title_l = f.title.to_ascii_lowercase();
        if needle.is_none() && (title_l.contains("js") || title_l.contains("library")) {
            for kw in ["Bootstrap v", "jQuery v", "jquery", "bootstrap"] {
                if cap.body.contains(kw) {
                    needle = Some(kw.to_string());
                    break;
                }
            }
        } else if needle.is_none() && title_l.contains("csrf") {
            if cap.body.contains("<form") {
                needle = Some("<form".to_string());
            }
        } else if needle.is_none() && title_l.contains("error") {
            for kw in ["Fatal error", "Warning:", "Parse error", "Exception", "Stack trace"] {
                if cap.body.contains(kw) {
                    needle = Some(kw.to_string());
                    break;
                }
            }
        }

        if let Some(ref nd) = needle {
            let body_lines: Vec<&str> = cap.body.lines().collect();
            if let Some(pos) = body_lines.iter().position(|l| l.contains(nd.as_str())) {
                lines.push(String::new());
                let start = pos.saturating_sub(1);
                let end = (pos + 5).min(body_lines.len());
                for bl in &body_lines[start..end] {
                    let trimmed: String = bl.chars().take(180).collect();
                    lines.push(trimmed);
                }
                highlight.push(nd.clone());
            }
        } else if title_l.contains("error") && cap.status >= 500 {
            let body_lines: Vec<&str> = cap.body.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).take(4).collect();
            if !body_lines.is_empty() {
                lines.push(String::new());
                for bl in body_lines {
                    lines.push(bl.chars().take(180).collect());
                }
            }
        }

        // Targeted header check & clear Thai note
        let hdr_val = |name: &str| -> Option<String> {
            cap.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
        };
        let note = if title_l.contains("content security policy") || title_l.contains("csp") {
            match hdr_val("content-security-policy") {
                Some(v) => {
                    highlight.push(format!("content-security-policy: {v}"));
                    format!("ตรวจสอบซ้ำที่ {url} ({}) — ปัจจุบันพบ Content-Security-Policy แล้ว", cap.status_line)
                }
                None => format!("ตรวจสอบซ้ำที่ {url} ({}) — ยืนยันว่าไม่พบ header Content-Security-Policy ใน Response", cap.status_line),
            }
        } else if title_l.contains("clickjacking") || title_l.contains("x-frame-options") {
            match hdr_val("x-frame-options") {
                Some(v) => {
                    highlight.push(format!("x-frame-options: {v}"));
                    format!("ตรวจสอบซ้ำที่ {url} ({}) — ปัจจุบันพบ X-Frame-Options แล้ว", cap.status_line)
                }
                None => format!("ตรวจสอบซ้ำที่ {url} ({}) — ยืนยันว่าไม่พบ header X-Frame-Options ใน Response", cap.status_line),
            }
        } else if title_l.contains("strict-transport-security") || title_l.contains("hsts") {
            match hdr_val("strict-transport-security") {
                Some(v) => {
                    highlight.push(format!("strict-transport-security: {v}"));
                    format!("ตรวจสอบซ้ำที่ {url} ({}) — ปัจจุบันพบ Strict-Transport-Security แล้ว ({v})", cap.status_line)
                }
                None => format!("ตรวจสอบซ้ำที่ {url} ({}) — ยืนยันว่าไม่พบ header Strict-Transport-Security ใน Response", cap.status_line),
            }
        } else if title_l.contains("x-content-type-options") {
            match hdr_val("x-content-type-options") {
                Some(v) => {
                    highlight.push(format!("x-content-type-options: {v}"));
                    format!("ตรวจสอบซ้ำที่ {url} ({}) — ปัจจุบันพบ X-Content-Type-Options แล้ว ({v})", cap.status_line)
                }
                None => format!("ตรวจสอบซ้ำที่ {url} ({}) — ยืนยันว่าไม่พบ header X-Content-Type-Options ใน Response", cap.status_line),
            }
        } else {
            format!("ตรวจสอบซ้ำด้วย HTTP GET ที่ {url} ({})", cap.status_line)
        };

        if highlight.is_empty() {
            highlight.push(cap.status_line.clone());
        }

        out.insert(
            f.title.clone(),
            serde_json::json!({
                "note": note,
                "lines": lines,
                "highlight": highlight,
            }),
        );
    }

    Ok(serde_json::Value::Object(out))
}

/// Bulk sources, refreshed when older than `VA_KB_TTL_HOURS` (default 24).
pub fn sync_bulk(kb: &Kb, only: Option<Vec<String>>, log: &mut Vec<String>) -> Result<(), String> {
    let ttl: i64 = std::env::var("VA_KB_TTL_HOURS").ok().and_then(|v| v.parse().ok()).unwrap_or(24);
    let want = only.unwrap_or_else(adapters::enabled);
    for a in adapters::registry() {
        if !a.is_bulk() || !want.iter().any(|w| w == a.name()) {
            continue;
        }
        let key = format!("sync:{}", a.name());
        let fresh = kb
            .meta_get(&key)
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(&v).ok())
            .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_hours() < ttl)
            .unwrap_or(false);
        if fresh {
            continue;
        }
        match a.sync_bulk(kb) {
            Ok(n) => {
                kb.meta_set(&key, &chrono::Utc::now().to_rfc3339());
                log.push(format!("synced {}: {n} records", a.name()));
            }
            Err(e) => log.push(format!("{}: {e}", a.name())),
        }
    }
    Ok(())
}

/// Copy `vendor/fonts/*.ttf` into the user font dir and register a fontconfig
/// alias so "TH SarabunPSK" (the name the report uses) resolves to the real PSK
/// file instead of being substituted by whatever Thai font happens to be installed.
pub fn ensure_fonts(fonts_dir: &Path) -> Vec<String> {
    let mut log = Vec::new();
    if std::env::var("VA_NO_FONT_SETUP").map(|v| !v.is_empty() && v != "0").unwrap_or(false) {
        log.push("font setup skipped (VA_NO_FONT_SETUP)".into());
        return log;
    }
    if !fonts_dir.is_dir() {
        return log;
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    // Respect XDG: fontconfig looks in $XDG_DATA_HOME/fonts, which is often not
    // ~/.local/share/fonts on this kind of sandbox.
    let data_home = std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| format!("{home}/.local/share"));
    let user_fonts = PathBuf::from(&data_home).join("fonts");
    let _ = std::fs::create_dir_all(&user_fonts);
    let mut copied = 0;
    if let Ok(rd) = std::fs::read_dir(fonts_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("ttf") {
                continue;
            }
            let dst = user_fonts.join(p.file_name().unwrap_or_default());
            let same = std::fs::metadata(&dst)
                .map(|m| m.len() == std::fs::metadata(&p).map(|x| x.len()).unwrap_or(0))
                .unwrap_or(false);
            if !same && std::fs::copy(&p, &dst).is_ok() {
                copied += 1;
            }
        }
    }
    if copied > 0 {
        log.push(format!("installed {copied} font file(s) into {}", user_fonts.display()));
    }
    // Self-contained config: include the system rules, then add the bundled
    // directory and map the name the docx uses onto the real family. Written next to
    // the fonts (not into the user's ~/.config) and handed to the renderer through
    // FONTCONFIG_FILE, so an existing alias that points at a substitute font cannot
    // change how the report renders.
    let dir = std::fs::canonicalize(fonts_dir).unwrap_or_else(|_| fonts_dir.to_path_buf());
    let conf = dir.join("fontconfig.conf");
    let want = format!(
        r#"<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig>
  <include ignore_missing="yes">/etc/fonts/fonts.conf</include>
  <dir>{}</dir>
  <alias binding="same">
    <family>TH SarabunPSK</family>
    <prefer><family>TH Sarabun PSK</family></prefer>
  </alias>
  <alias binding="same">
    <family>THSarabunPSK</family>
    <prefer><family>TH Sarabun PSK</family></prefer>
  </alias>
</fontconfig>
"#,
        dir.display()
    );
    if std::fs::read_to_string(&conf).ok().as_deref() != Some(want.as_str())
        && std::fs::write(&conf, &want).is_ok()
    {
        log.push(format!("wrote {}", conf.display()));
    }
    if copied > 0 {
        let _ = std::process::Command::new("fc-cache").arg("-f").output();
    }
    log
}
