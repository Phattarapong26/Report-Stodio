//! va-report — CxDAST scan JSON to a ready Thai VA report (.docx + .pdf).
//!
//! Pipeline: parse -> knowledge map (6 adapters, SQLite) -> grounding per finding
//! -> Thai text (local Qwen, validated, template fallback) -> layout (vendor
//! renderer) -> .docx + .pdf. `serve` puts the same pipeline behind a local web UI.
//!
//! Exit codes: 0 ok, 1 error, 2 usage.

mod adapters;
mod cwe;
mod db;
mod grounding;
mod kb;
mod llm;
mod model;
mod pipeline;
mod render;
mod web;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::exit;

const USAGE: &str = "\
va-report — CxDAST / DAST scan JSON -> Thai VA report (.docx + .pdf)

USAGE
  va-report serve [options]                 web UI: import JSON, view, export docx/pdf
  va-report build <scan.json> [options]     full pipeline from the command line
  va-report map <scan.json> [--kb P]        show the knowledge match per finding
  va-report kb sync [--only a,b] [--kb P]   refresh bulk sources into the knowledge map
  va-report kb stats [--kb P]               row counts and last sync
  va-report doctor                          check fonts, renderer, python, soffice, llm, kb

BUILD OPTIONS
  --out DIR              output directory (default ./va_out)
  --style ncsa|aeon      ncsa (default) = NCSA/สกมช. VA template, aeon = TLP:AMBER
  --consent-date STR     consent date printed in 1.1 (the scan JSON has no such field)
  --scan-from STR        scan window start, when the report covers several scans
  --scan-to STR          scan window end
  --evidence FILE        evidence.json (HTTP response proof, kept apart from scan data)
  --kb PATH              knowledge map file (default ./kb.sqlite, or $VA_KB_PATH)
  --renderer DIR         vendor/scripts directory (default: next to the binary)
  --no-llm               skip the local LLM, use the template library
  --offline              never touch the network (no adapter lookups)
  --no-pdf               docx only
  --dry-run              write enrichment JSON, do not render

SERVE OPTIONS
  --addr 127.0.0.1:8787  listen address (default localhost only)
  plus every build option above as the default for each job

ENV
  VA_KB_ENABLE=cisa-kev,nvd,cvelistv5,osv,csaf,vulncheck   (default cisa-kev,nvd)
  VA_KEV_URL VA_NVD_URL VA_NVD_KEY VA_CVELISTV5_URL VA_OSV_URL VA_CSAF_URL
  VA_CSAF_MAX_ADVISORIES VA_VULNCHECK_KEV_URL VA_VULNCHECK_TOKEN
  VA_LLM_URL=http://127.0.0.1:8080/v1  VA_LLM_MODEL=qwen2.5-7b-instruct  VA_LLM_KEY
  VA_PYTHON=python3  VA_RENDERER=./vendor/scripts
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        println!("{USAGE}");
        exit(if args.is_empty() { 2 } else { 0 });
    }
    let code = match args[0].as_str() {
        "serve" => cmd_serve(&args[1..]),
        "build" => cmd_build(&args[1..]),
        "map" => cmd_map(&args[1..]),
        "kb" => cmd_kb(&args[1..]),
        "doctor" => cmd_doctor(),
        other => {
            eprintln!("unknown command `{other}`\n\n{USAGE}");
            2
        }
    };
    exit(code);
}

// ------------------------------------------------------------------- helpers
struct Opts {
    positional: Vec<String>,
    flags: HashMap<String, String>,
    bools: HashSet<String>,
}

fn parse(args: &[String]) -> Opts {
    let mut o = Opts { positional: vec![], flags: HashMap::new(), bools: HashSet::new() };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(name) = a.strip_prefix("--") {
            let (k, inline) = match name.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (name.to_string(), None),
            };
            match inline {
                Some(v) => {
                    o.flags.insert(k, v);
                }
                None => {
                    let takes_value = !matches!(k.as_str(), "no-llm" | "offline" | "dry-run" | "no-pdf" | "help");
                    if takes_value && i + 1 < args.len() {
                        o.flags.insert(k, args[i + 1].clone());
                        i += 1;
                    } else {
                        o.bools.insert(k);
                    }
                }
            }
        } else {
            o.positional.push(a.clone());
        }
        i += 1;
    }
    o
}

fn kb_path(o: &Opts) -> PathBuf {
    o.flags
        .get("kb")
        .map(PathBuf::from)
        .or_else(|| std::env::var("VA_KB_PATH").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("kb.sqlite"))
}

fn renderer_dir(o: &Opts) -> PathBuf {
    o.flags.get("renderer").map(PathBuf::from).unwrap_or_else(render::default_renderer_dir)
}

/// Build the job options from CLI flags; `serve` reuses it as per-job defaults.
fn job_opts(o: &Opts) -> pipeline::JobOpts {
    let mut j = pipeline::JobOpts::new(
        o.flags.get("out").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("va_out")),
    );
    j.kb_path = kb_path(o);
    j.renderer = renderer_dir(o);
    if let Some(s) = o.flags.get("style") {
        j.style = s.clone();
    }
    j.consent_date = o.flags.get("consent-date").cloned();
    j.scan_from = o.flags.get("scan-from").cloned();
    j.scan_to = o.flags.get("scan-to").cloned();
    j.evidence = o.flags.get("evidence").map(PathBuf::from);
    j.use_llm = !o.bools.contains("no-llm");
    j.offline = o.bools.contains("offline");
    j.no_pdf = o.bools.contains("no-pdf");
    j.dry_run = o.bools.contains("dry-run");
    j
}

fn load_scan(path: &str) -> Result<model::Scan, String> {
    let txt = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    serde_json::from_str(&txt).map_err(|e| format!("parse {path}: {e}"))
}

fn setup_fonts(renderer: &std::path::Path) -> Vec<String> {
    pipeline::ensure_fonts(&web::fonts_dir(renderer))
}

// --------------------------------------------------------------------- build
fn cmd_build(args: &[String]) -> i32 {
    let o = parse(args);
    let Some(scan_path) = o.positional.first() else {
        eprintln!("build: missing <scan.json>\n\n{USAGE}");
        return 2;
    };
    let opts = job_opts(&o);
    for m in setup_fonts(&opts.renderer) {
        println!("{m}");
    }
    let text = match std::fs::read_to_string(scan_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: read {scan_path}: {e}");
            return 1;
        }
    };
    match pipeline::run(&text, &opts) {
        Ok(out) => {
            println!(
                "scan: {} | findings: {} | llm: {} | template: {} | kb: {}",
                out.environment,
                out.findings.len(),
                out.llm_used,
                out.template_used,
                opts.kb_path.display()
            );
            for m in &out.messages {
                println!("  · {m}");
            }
            println!("enrichment: {}", out.enrich_path.display());
            if let Some(d) = &out.docx {
                println!("docx: {}", d.display());
            }
            if let Some(p) = &out.pdf {
                println!("pdf : {}", p.display());
            }
            if opts.dry_run {
                println!("dry-run: renderer not called");
            }
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

// --------------------------------------------------------------------- serve
fn cmd_serve(args: &[String]) -> i32 {
    let o = parse(args);
    let opts = job_opts(&o);
    for m in setup_fonts(&opts.renderer) {
        println!("{m}");
    }
    let addr = o.flags.get("addr").cloned().unwrap_or_else(|| "127.0.0.1:8787".into());
    if !addr.starts_with("127.0.0.1") && !addr.starts_with("localhost") {
        eprintln!("note: serving on {addr} without authentication — keep it on a trusted network");
    }
    let fonts = web::fonts_dir(&opts.renderer);
    match web::serve(&addr, opts, fonts) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

// ----------------------------------------------------------------------- map
fn cmd_map(args: &[String]) -> i32 {
    let o = parse(args);
    let Some(scan_path) = o.positional.first() else {
        eprintln!("map: missing <scan.json>");
        return 2;
    };
    let scan = match load_scan(scan_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let kb = match kb::Kb::open(&kb_path(&o)) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: open kb: {e}");
            return 1;
        }
    };
    for f in scan.ordered() {
        let g = grounding::build_for_target(
            &kb,
            f,
            &scan.scan_summary.environment_details.environment_url,
            &scan.report_header.environment_name,
        );
        println!(
            "\n{:<9} {}\n  CWE: {}{}\n  endpoints: {}",
            f.severity(),
            f.title,
            g.cwe.map(|c| c.to_string()).unwrap_or_else(|| "-".into()),
            if g.cwe_name.is_empty() { String::new() } else { format!(" ({})", g.cwe_name) },
            g.endpoints.len()
        );
        if let Some((p, v)) = &g.library {
            println!("  library: {p} {v}");
        }
        if !g.kev.is_empty() {
            println!("  KEV: {} รายการ เช่น {}", g.kev.len(), g.kev[0].cve);
        }
        if !g.osv.is_empty() {
            println!("  OSV: {} รายการ เช่น {}", g.osv.len(), g.osv[0].id);
        }
        if !g.cves.is_empty() {
            println!("  CVE: {}", g.cves.iter().map(|c| c.id.clone()).collect::<Vec<_>>().join(", "));
        }
        if !g.vex_not_affected.is_empty() {
            println!("  VEX not_affected: {}", g.vex_not_affected.join(", "));
        }
        for n in &g.notes {
            println!("  note: {n}");
        }
    }
    0
}

// ------------------------------------------------------------------------ kb
fn cmd_kb(args: &[String]) -> i32 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("");
    let o = parse(&args[1.min(args.len())..]);
    let path = kb_path(&o);
    let kb = match kb::Kb::open(&path) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: open kb {}: {e}", path.display());
            return 1;
        }
    };
    match sub {
        "sync" => {
            let only = o
                .flags
                .get("only")
                .map(|v| v.split(',').map(|s| s.trim().to_string()).collect::<Vec<_>>());
            let mut log = Vec::new();
            match pipeline::sync_bulk(&kb, only, &mut log) {
                Ok(()) => {
                    for m in log {
                        println!("  {m}");
                    }
                    println!("kb: {}", path.display());
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "stats" => {
            for (t, n) in kb.counts() {
                println!("{t:<5} {n}");
            }
            for k in ["sync:cisa-kev", "sync:vulncheck", "sync:csaf"] {
                if let Some(v) = kb.meta_get(k) {
                    println!("{k} = {v}");
                }
            }
            0
        }
        _ => {
            eprintln!("kb: use `kb sync` or `kb stats`");
            2
        }
    }
}

// -------------------------------------------------------------------- doctor
fn cmd_doctor() -> i32 {
    let renderer = render::default_renderer_dir();
    println!("renderer: {}", renderer.display());
    println!(
        "  make_ncsa_report.py: {}",
        if renderer.join("make_ncsa_report.py").exists() { "ok" } else { "MISSING" }
    );
    println!(
        "  assets/th_library.json: {}",
        if renderer.parent().map(|p| p.join("assets/th_library.json").exists()).unwrap_or(false) {
            "ok"
        } else {
            "MISSING"
        }
    );
    let fonts = web::fonts_dir(&renderer);
    println!("fonts: {}", fonts.display());
    println!("  {}", web::font_status(&fonts));
    for (label, cmd) in [("python3", "python3"), ("soffice", "soffice"), ("fc-cache", "fc-cache")] {
        let ok = std::process::Command::new(cmd)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        println!("{label}: {}", if ok { "ok" } else { "not found" });
    }
    let kb_file = std::env::var("VA_KB_PATH").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("kb.sqlite"));
    match kb::Kb::open(&kb_file) {
        Ok(kb) => {
            let c = kb.counts();
            println!(
                "kb {}: {}",
                kb_file.display(),
                c.iter().map(|(t, n)| format!("{t}={n}")).collect::<Vec<_>>().join(" ")
            );
        }
        Err(e) => println!("kb {}: {e}", kb_file.display()),
    }
    println!("kb enabled: {}", adapters::enabled().join(","));
    match llm::Client::from_env() {
        Some(c) => match c.ping() {
            Ok(s) => println!("llm {} ({}): {s}", c.base, c.model),
            Err(e) => println!("llm {}: unreachable ({e})", c.base),
        },
        None => println!("llm: not configured (VA_LLM_URL unset) — template text will be used"),
    }
    0
}
