//! Report rendering.
//!
//! The layout engine is the Python renderer from the `va-scan-report` skill, shipped
//! in `vendor/`. It is what produced the reviewed 16-page NCSA document, so calling
//! it keeps the output byte-for-byte familiar instead of growing a second, drifting
//! implementation. This crate owns everything upstream of layout: parsing, the
//! knowledge map, the grounding, and the Thai text.

use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct Enrichment {
    pub generated_at: String,
    pub model: String,
    pub findings: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub impact: String,
    pub resolution: Vec<String>,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub facts: Option<serde_json::Value>,
}

impl Enrichment {
    pub fn new(model: &str) -> Self {
        Enrichment {
            generated_at: chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%:z").to_string(),
            model: model.to_string(),
            findings: BTreeMap::new(),
        }
    }

    pub fn write(&self, path: &Path) -> Result<(), String> {
        let txt = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, txt).map_err(|e| format!("write {}: {e}", path.display()))
    }
}

/// Locate `vendor/scripts` next to the binary, or one level up (cargo run).
pub fn default_renderer_dir() -> PathBuf {
    if let Ok(p) = std::env::var("VA_RENDERER") {
        return PathBuf::from(p);
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
    for base in [exe.parent().map(|p| p.to_path_buf()), exe.parent().and_then(|p| p.parent().map(|q| q.to_path_buf()))]
        .into_iter()
        .flatten()
    {
        for cand in [base.join("vendor/scripts"), base.join("../vendor/scripts"), base.join("scripts")] {
            if cand.join("make_ncsa_report.py").exists() {
                return cand.canonicalize().unwrap_or(cand);
            }
        }
    }
    PathBuf::from("vendor/scripts")
}

pub struct RenderOpts {
    pub style: String,
    pub consent_date: Option<String>,
    pub scan_from: Option<String>,
    pub scan_to: Option<String>,
    pub evidence: Option<PathBuf>,
    pub no_pdf: bool,
}

pub struct RenderOut {
    pub docx: PathBuf,
    pub pdf: Option<PathBuf>,
    pub stdout: String,
}

/// `scan_text` is written next to the outputs so the renderer, the enrichment file
/// and the exported report always refer to the exact same upload.
pub fn render(
    out_dir: &Path,
    renderer: &Path,
    enrich: &Path,
    opts: &RenderOpts,
    scan_text: &str,
) -> Result<RenderOut, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| format!("mkdir {}: {e}", out_dir.display()))?;
    let scan = out_dir.join("scan.json");
    std::fs::write(&scan, scan_text).map_err(|e| format!("write scan.json: {e}"))?;
    let scan = scan.as_path();
    let py = std::env::var("VA_PYTHON").unwrap_or_else(|_| "python3".into());
    let script = if opts.style == "aeon" {
        renderer.join("make_report.py")
    } else {
        renderer.join("make_ncsa_report.py")
    };
    if !script.exists() {
        return Err(format!(
            "renderer not found: {} (set VA_RENDERER to the vendor/scripts directory)",
            script.display()
        ));
    }
    let mut cmd = Command::new(py);
    cmd.arg(&script).arg(scan).arg(out_dir);
    // Render with the bundled TH SarabunPSK even if the host has no PSK installed.
    let fontconf = renderer
        .parent()
        .map(|p| p.join("fonts/fontconfig.conf"))
        .filter(|p| p.exists());
    if let Some(fc) = &fontconf {
        cmd.env("FONTCONFIG_FILE", fc);
    }
    if opts.style != "aeon" {
        if let Some(d) = &opts.consent_date {
            cmd.arg("--consent-date").arg(d);
        }
        if let Some(d) = &opts.scan_from {
            cmd.arg("--scan-from").arg(d);
        }
        if let Some(d) = &opts.scan_to {
            cmd.arg("--scan-to").arg(d);
        }
        if enrich.exists() {
            cmd.arg("--enrich").arg(enrich);
        }
        if let Some(ev) = &opts.evidence {
            if ev.exists() {
                cmd.arg("--evidence").arg(ev);
            }
        }
        if opts.no_pdf {
            cmd.arg("--no-pdf");
        }
    }
    let out = cmd.output().map_err(|e| format!("spawn renderer: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() {
        return Err(format!(
            "renderer failed ({}):\n{}\n{}",
            out.status,
            stdout,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let docx = find_with_ext(out_dir, "docx")
        .ok_or_else(|| format!("renderer produced no .docx in {}", out_dir.display()))?;
    let pdf = find_with_ext(out_dir, "pdf");
    Ok(RenderOut { docx, pdf, stdout })
}

fn find_with_ext(dir: &Path, ext: &str) -> Option<PathBuf> {
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) != Some(ext) {
            continue;
        }
        let t = e.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
        if best.as_ref().map(|(bt, _)| t > *bt).unwrap_or(true) {
            best = Some((t, p));
        }
    }
    best.map(|(_, p)| p)
}
