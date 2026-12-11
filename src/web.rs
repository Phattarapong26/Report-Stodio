//! Web front end: Report Studio API + embedded SPA (`ui.html`).
//!
//! Stores organizations and report history in PostgreSQL when `DATABASE_URL`
//! is configured, with an in-memory fallback for standalone/local runs.

use crate::db::{Db, OrgInput, Organization, ReportRecord};
use crate::pipeline::{self, JobOpts, JobOut};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const INDEX: &str = include_str!("ui.html");

#[derive(Clone)]
struct AppState {
    db: Option<Db>,
    jobs: Arc<Mutex<HashMap<String, ReportRecord>>>,
    orgs: Arc<Mutex<HashMap<String, Organization>>>,
}

pub fn serve(addr: &str, opts: JobOpts, fonts_dir: PathBuf) -> Result<(), String> {
    let db = match Db::from_env() {
        Some(Ok(d)) => {
            println!("postgres: connected");
            Some(d)
        }
        Some(Err(e)) => {
            eprintln!("warning: {e} — falling back to in-memory store");
            None
        }
        None => {
            println!("postgres: DATABASE_URL not set — using in-memory store");
            None
        }
    };
    let state = AppState {
        db,
        jobs: Arc::new(Mutex::new(HashMap::new())),
        orgs: Arc::new(Mutex::new(HashMap::new())),
    };
    let listener = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
    let local = listener.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| addr.into());
    println!("Report Studio web: http://{local}");
    println!("  ui:   http://{local}/");
    println!("  api:  http://{local}/api/jobs");
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let state = state.clone();
        let opts = opts.clone();
        let fonts = fonts_dir.clone();
        std::thread::spawn(move || {
            if let Err(e) = handle(stream, state, opts, fonts) {
                eprintln!("request: {e}");
            }
        });
    }
    Ok(())
}

fn handle(mut s: TcpStream, state: AppState, opts: JobOpts, fonts: PathBuf) -> Result<(), String> {
    let mut reader = BufReader::new(s.try_clone().map_err(|e| e.to_string())?);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_path, String::new()),
    };

    let mut len = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h).unwrap_or(0) == 0 {
            break;
        }
        let t = h.trim();
        if t.is_empty() {
            break;
        }
        if let Some(v) = t.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            respond(&mut s, 200, "text/html; charset=utf-8", INDEX.as_bytes())
        }
        ("GET", p) if p.starts_with("/fonts/") => {
            let name = p.trim_start_matches("/fonts/");
            if name.contains("..") || name.contains('/') {
                return respond(&mut s, 400, "text/plain", b"bad name");
            }
            match std::fs::read(fonts.join(name)) {
                Ok(b) => respond(&mut s, 200, "font/ttf", &b),
                Err(_) => respond(&mut s, 404, "text/plain", b"no font"),
            }
        }

        // ----------------------------------------------------- Organizations
        ("GET", "/api/organizations") => {
            let list = if let Some(db) = &state.db {
                db.list_orgs().unwrap_or_default()
            } else {
                let mut v: Vec<Organization> = state.orgs.lock().unwrap().values().cloned().collect();
                v.sort_by(|a, b| b.created_at.cmp(&a.created_at));
                v
            };
            let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
            respond(&mut s, 200, "application/json", json.as_bytes())
        }
        ("POST", "/api/organizations") => {
            let inp = match serde_json::from_slice::<OrgInput>(&body) {
                Ok(v) if !v.name.trim().is_empty() => v,
                _ => {
                    return respond(
                        &mut s,
                        400,
                        "application/json",
                        br#"{"error":"organization name is required"}"#,
                    )
                }
            };
            let id = new_id("org");
            let created = if let Some(db) = &state.db {
                match db.create_org(&id, &inp) {
                    Ok(o) => o,
                    Err(e) => return json_err(&mut s, 500, &e),
                }
            } else {
                let o = Organization {
                    id: id.clone(),
                    name: inp.name.trim().to_string(),
                    subtitle: inp.subtitle.trim().to_string(),
                    email: inp.email.trim().to_string(),
                    phone: inp.phone.trim().to_string(),
                    location: inp.location.trim().to_string(),
                    icon: if inp.icon.trim().is_empty() { "building-2".into() } else { inp.icon.trim().to_string() },
                    status: if inp.status.trim().is_empty() { "Active".into() } else { inp.status.trim().to_string() },
                    report_count: 0,
                    created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                };
                state.orgs.lock().unwrap().insert(id, o.clone());
                o
            };
            let json = serde_json::to_string(&created).unwrap_or_else(|_| "{}".into());
            respond(&mut s, 201, "application/json", json.as_bytes())
        }
        ("GET", p) if p.starts_with("/api/organizations/") => {
            let id = p.trim_start_matches("/api/organizations/");
            let org = if let Some(db) = &state.db {
                db.get_org(id).ok().flatten()
            } else {
                state.orgs.lock().unwrap().get(id).cloned()
            };
            match org {
                Some(o) => {
                    let json = serde_json::to_string(&o).unwrap_or_else(|_| "{}".into());
                    respond(&mut s, 200, "application/json", json.as_bytes())
                }
                None => respond(&mut s, 404, "application/json", br#"{"error":"organization not found"}"#),
            }
        }
        ("PUT", p) if p.starts_with("/api/organizations/") => {
            let id = p.trim_start_matches("/api/organizations/");
            let inp = match serde_json::from_slice::<OrgInput>(&body) {
                Ok(v) if !v.name.trim().is_empty() => v,
                _ => {
                    return respond(
                        &mut s,
                        400,
                        "application/json",
                        br#"{"error":"organization name is required"}"#,
                    )
                }
            };
            let updated = if let Some(db) = &state.db {
                match db.update_org(id, &inp) {
                    Ok(o) => o,
                    Err(e) => return json_err(&mut s, 500, &e),
                }
            } else {
                let mut map = state.orgs.lock().unwrap();
                map.get_mut(id).map(|o| {
                    o.name = inp.name.trim().to_string();
                    o.subtitle = inp.subtitle.trim().to_string();
                    o.email = inp.email.trim().to_string();
                    o.phone = inp.phone.trim().to_string();
                    o.location = inp.location.trim().to_string();
                    if !inp.icon.trim().is_empty() {
                        o.icon = inp.icon.trim().to_string();
                    }
                    if !inp.status.trim().is_empty() {
                        o.status = inp.status.trim().to_string();
                    }
                    o.clone()
                })
            };
            match updated {
                Some(o) => {
                    let json = serde_json::to_string(&o).unwrap_or_else(|_| "{}".into());
                    respond(&mut s, 200, "application/json", json.as_bytes())
                }
                None => respond(&mut s, 404, "application/json", br#"{"error":"organization not found"}"#),
            }
        }
        ("DELETE", p) if p.starts_with("/api/organizations/") => {
            let id = p.trim_start_matches("/api/organizations/");
            let ok = if let Some(db) = &state.db {
                db.delete_org(id).unwrap_or(false)
            } else {
                state.orgs.lock().unwrap().remove(id).is_some()
            };
            if ok {
                respond(&mut s, 200, "application/json", br#"{"ok":true}"#)
            } else {
                respond(&mut s, 404, "application/json", br#"{"error":"organization not found"}"#)
            }
        }

        // ------------------------------------------------------ Probe Evidence
        ("POST", "/api/probe-evidence") => {
            let wrap: serde_json::Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(_) => return json_err(&mut s, 400, "body is not valid JSON"),
            };
            let scan_text = wrap.get("scan").and_then(|v| v.as_str()).unwrap_or("");
            if scan_text.trim().is_empty() {
                return json_err(&mut s, 400, "no scan JSON in request");
            }
            match pipeline::probe_evidence(scan_text) {
                Ok(v) => {
                    let json = serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into());
                    respond(&mut s, 200, "application/json", json.as_bytes())
                }
                Err(e) => json_err(&mut s, 400, &e),
            }
        }

        // ------------------------------------------------------ Run / Reports
        ("POST", "/api/run") => {
            let text = String::from_utf8_lossy(&body).to_string();
            if text.trim().is_empty() {
                return respond(&mut s, 400, "application/json", br#"{"error":"empty body"}"#);
            }
            let wrap: serde_json::Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => {
                    return respond(
                        &mut s,
                        400,
                        "application/json",
                        br#"{"error":"body is not valid JSON"}"#,
                    )
                }
            };
            let scan_text = wrap
                .get("scan")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if scan_text.trim().is_empty() {
                return respond(
                    &mut s,
                    400,
                    "application/json",
                    br#"{"error":"no scan JSON in request"}"#,
                );
            }
            let id = new_id("job");
            let dir = opts.out_dir.join(&id);
            let org_id = wrap
                .get("org_id")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let title = wrap
                .get("title")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();

            let mut o = opts.clone();
            o.out_dir = dir.clone();
            if let Some(st) = wrap.get("style").and_then(|v| v.as_str()) {
                o.style = st.to_string();
            }
            if let Some(c) = wrap.get("consent").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                o.consent_date = Some(c.to_string());
            }
            if let Some(sf) = wrap.get("scan_from").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                o.scan_from = Some(sf.to_string());
            }
            if let Some(st) = wrap.get("scan_to").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                o.scan_to = Some(st.to_string());
            }
            if let Some(b) = wrap.get("llm").and_then(|v| v.as_bool()) {
                o.use_llm = b;
            }
            let auto_probe = wrap
                .get("auto_probe")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if let Some(ev) = wrap.get("evidence").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                if serde_json::from_str::<serde_json::Value>(ev).is_ok() {
                    let _ = std::fs::create_dir_all(&dir);
                    let p = dir.join("evidence.json");
                    if std::fs::write(&p, ev).is_ok() {
                        o.evidence = Some(p);
                    }
                }
            }

            let job = ReportRecord {
                id: id.clone(),
                org_id,
                org_name: None,
                title,
                target_url: String::new(),
                style: o.style.clone(),
                status: "running".into(),
                started: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                finished: None,
                environment: String::new(),
                findings: vec![],
                llm_used: 0,
                template_used: 0,
                docx: None,
                pdf: None,
                error: None,
                messages: vec![],
                kb_rows: vec![],
            };
            state.jobs.lock().unwrap().insert(id.clone(), job.clone());
            if let Some(db) = &state.db {
                if let Err(e) = db.insert_report(&job) {
                    eprintln!("db insert_report: {e}");
                }
            }

            let st = state.clone();
            let job_id = id.clone();
            std::thread::spawn(move || {
                if o.evidence.is_none() && auto_probe {
                    if let Ok(ev_val) = pipeline::probe_evidence(&scan_text) {
                        if ev_val.as_object().map(|m| !m.is_empty()).unwrap_or(false) {
                            let _ = std::fs::create_dir_all(&o.out_dir);
                            let p = o.out_dir.join("evidence.json");
                            if let Ok(s) = serde_json::to_string_pretty(&ev_val) {
                                if std::fs::write(&p, s).is_ok() {
                                    o.evidence = Some(p);
                                }
                            }
                        }
                    }
                }
                let res: Result<JobOut, String> = pipeline::run(&scan_text, &o);
                let finished = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                let updated = {
                    let mut map = st.jobs.lock().unwrap();
                    if let Some(j) = map.get_mut(&job_id) {
                        j.finished = Some(finished);
                        match res {
                            Ok(out) => {
                                j.status = "done".into();
                                if j.title.is_empty() {
                                    j.title = out.environment.clone();
                                }
                                j.environment = out.environment;
                                j.target_url = out.target_url;
                                j.findings = out.findings;
                                j.llm_used = out.llm_used;
                                j.template_used = out.template_used;
                                j.docx = out.docx.map(|p| p.to_string_lossy().to_string());
                                j.pdf = out.pdf.map(|p| p.to_string_lossy().to_string());
                                j.messages = out.messages;
                                j.kb_rows = out.kb_rows;
                            }
                            Err(e) => {
                                j.status = "failed".into();
                                j.error = Some(e);
                            }
                        }
                        Some(j.clone())
                    } else {
                        None
                    }
                };
                if let (Some(db), Some(rec)) = (&st.db, updated) {
                    if let Err(e) = db.update_report(&rec) {
                        eprintln!("db update_report: {e}");
                    }
                }
            });
            let json = serde_json::json!({"id": id}).to_string();
            respond(&mut s, 202, "application/json", json.as_bytes())
        }
        ("GET", "/api/jobs") => {
            let org_filter = query_param(&query, "org_id");
            let list = if let Some(db) = &state.db {
                db.list_reports(org_filter.as_deref()).unwrap_or_default()
            } else {
                let map = state.jobs.lock().unwrap();
                let mut v: Vec<ReportRecord> = map
                    .values()
                    .filter(|j| org_filter.as_ref().map(|o| j.org_id.as_deref() == Some(o.as_str())).unwrap_or(true))
                    .cloned()
                    .collect();
                v.sort_by(|a, b| b.started.cmp(&a.started));
                v
            };
            let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
            respond(&mut s, 200, "application/json", json.as_bytes())
        }
        ("DELETE", p) if p.starts_with("/api/job/") => {
            let id = p.trim_start_matches("/api/job/");
            state.jobs.lock().unwrap().remove(id);
            let ok = if let Some(db) = &state.db {
                db.delete_report(id).unwrap_or(false)
            } else {
                true
            };
            let _ = std::fs::remove_dir_all(opts.out_dir.join(id));
            if ok {
                respond(&mut s, 200, "application/json", br#"{"ok":true}"#)
            } else {
                respond(&mut s, 404, "application/json", br#"{"error":"no such job"}"#)
            }
        }
        ("GET", p) if p.starts_with("/api/job/") => {
            let rest = p.trim_start_matches("/api/job/");
            let (id, what) = match rest.split_once('/') {
                Some((a, b)) => (a, Some(b)),
                None => (rest, None),
            };
            let job = {
                let in_mem = state.jobs.lock().unwrap().get(id).cloned();
                match in_mem {
                    Some(j) if j.status == "running" => Some(j),
                    _ => state
                        .db
                        .as_ref()
                        .and_then(|db| db.get_report(id).ok().flatten())
                        .or(in_mem),
                }
            };
            let Some(job) = job else {
                return respond(&mut s, 404, "application/json", br#"{"error":"no such job"}"#);
            };
            match what {
                None => {
                    let json = serde_json::to_string(&job).unwrap_or_else(|_| "{}".into());
                    respond(&mut s, 200, "application/json", json.as_bytes())
                }
                Some("docx") | Some("pdf") => {
                    let src = if what == Some("docx") { job.docx.clone() } else { job.pdf.clone() };
                    match src.and_then(|p| std::fs::read(p).ok()) {
                        Some(bytes) => {
                            let name = if what == Some("docx") { "report.docx" } else { "report.pdf" };
                            download(&mut s, name, &bytes)
                        }
                        None => respond(&mut s, 404, "text/plain", "not ready".as_bytes()),
                    }
                }
                Some("enrichment") => {
                    let p = opts.out_dir.join(id).join("enrichment.json");
                    match std::fs::read(p) {
                        Ok(b) => respond(&mut s, 200, "application/json", &b),
                        Err(_) => respond(&mut s, 404, "text/plain", b"none"),
                    }
                }
                Some(_) => respond(&mut s, 404, "text/plain", b"unknown"),
            }
        }
        ("GET", p) if p.starts_with("/api/font-check") => {
            let out = std::process::Command::new("fc-match").arg("TH SarabunPSK").output();
            let txt = out
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_else(|e| format!("fc-match failed: {e}"));
            respond(&mut s, 200, "text/plain; charset=utf-8", txt.as_bytes())
        }
        _ => respond(&mut s, 404, "text/plain", b"not found"),
    }
}

fn query_param(q: &str, key: &str) -> Option<String> {
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn new_id(prefix: &str) -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("{prefix}-{n}")
}

fn json_err(s: &mut TcpStream, code: u16, msg: &str) -> Result<(), String> {
    let body = serde_json::json!({"error": msg}).to_string();
    respond(s, code, "application/json", body.as_bytes())
}

fn respond(s: &mut TcpStream, code: u16, ct: &str, body: &[u8]) -> Result<(), String> {
    let head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        if code < 400 { "OK" } else { "ERR" },
        body.len()
    );
    s.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(body).map_err(|e| e.to_string())?;
    let _ = s.flush();
    Ok(())
}

fn download(s: &mut TcpStream, name: &str, body: &[u8]) -> Result<(), String> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(body).map_err(|e| e.to_string())?;
    let _ = s.flush();
    Ok(())
}

/// Used by `doctor`.
pub fn font_status(fonts_dir: &Path) -> String {
    let n = std::fs::read_dir(fonts_dir)
        .map(|rd| rd.flatten().filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("ttf")).count())
        .unwrap_or(0);
    let m = std::process::Command::new("fc-match").arg("TH SarabunPSK").output();
    let resolved = m
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    format!("{n} bundled ttf | fc-match TH SarabunPSK -> {resolved}")
}

/// Path helper shared with main.rs.
pub fn fonts_dir(renderer: &Path) -> PathBuf {
    renderer
        .parent()
        .map(|p| p.join("fonts"))
        .unwrap_or_else(|| PathBuf::from("vendor/fonts"))
}
