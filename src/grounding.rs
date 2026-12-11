//! Turning a DAST finding into grounded facts.
//!
//! A DAST finding gives a CWE and a list of URLs. That is thin. The knowledge map
//! adds: whether this class is exploited in the wild (KEV, matched by CWE), which
//! CVEs are known for a library version in the page (OSV), and what those CVEs
//! actually are (NVD / cvelistV5), plus any vendor VEX saying "not affected".
//!
//! The result is a `Grounding` per finding: a closed set of facts. The LLM may
//! only restate these; anything else is rejected in `llm::validate`.

use crate::adapters;
use crate::cwe;
use crate::kb::{CveRow, Kb};
use crate::model::Finding;
use serde::Serialize;

#[derive(Debug, Clone, Serialize, Default)]
pub struct Grounding {
    pub target_name: String,
    pub target_url: String,
    pub title: String,
    pub severity: String,
    pub cwe: Option<u32>,
    pub cwe_name: String,
    pub cwe_name_th: String,
    pub endpoints: Vec<String>,
    pub tool_description: String,
    pub kev: Vec<KevFact>,
    pub cves: Vec<CveFact>,
    pub osv: Vec<OsvFact>,
    pub vex_not_affected: Vec<String>,
    pub library: Option<(String, String)>,
    pub kev_direct: bool,
    pub notes: Vec<String>,
}

#[cfg(test)]
impl Grounding {
    pub fn cve_facts_for_test(&mut self, items: Vec<(&str, f64)>) {
        for (id, cvss) in items {
            self.cves.push(CveFact {
                id: id.to_string(),
                cvss: Some(cvss),
                severity: "MEDIUM".into(),
                summary: "test".into(),
            });
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct KevFact {
    pub cve: String,
    pub product: String,
    pub name: String,
    pub date_added: String,
    pub ransomware: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CveFact {
    pub id: String,
    pub cvss: Option<f64>,
    pub severity: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OsvFact {
    pub id: String,
    pub summary: String,
    pub severity: String,
}

/// `.../assets/js/jquery-2.1.1.js` -> ("jquery", "2.1.1")
pub fn parse_library(url: &str) -> Option<(String, String)> {
    let file = url.rsplit('/').next()?.split('?').next()?;
    let stem = file
        .trim_end_matches(".js")
        .trim_end_matches(".min")
        .trim_end_matches(".js");
    let parts: Vec<&str> = stem.split('-').collect();
    if parts.len() < 2 {
        return None;
    }
    let ver = parts.last()?;
    let dots = ver.matches('.').count();
    if dots < 1 || !ver.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        return None;
    }
    if !ver.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return None;
    }
    let name = parts[..parts.len() - 1].join("-").to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    Some((name, ver.to_string()))
}

/// Build the fact set for one finding, doing on-demand lookups when a source is
/// enabled. Network failures degrade to `notes`, never to a failed report.
pub fn build(kb: &Kb, f: &Finding) -> Grounding {
    build_for_target(kb, f, "", "")
}

/// Build the fact set for one finding with target context, doing on-demand lookups
/// when a source is enabled. Network failures degrade to `notes`, never to a failed report.
pub fn build_for_target(kb: &Kb, f: &Finding, target_url: &str, target_name: &str) -> Grounding {
    let mut g = Grounding {
        target_name: target_name.to_string(),
        target_url: target_url.to_string(),
        title: f.title.clone(),
        severity: f.severity().to_string(),
        cwe: f.cwe_id(),
        cwe_name: f.cwe_id().map(cwe::name).unwrap_or("").to_string(),
        cwe_name_th: f.cwe_id().map(cwe::name_th).unwrap_or("").to_string(),
        endpoints: f.endpoints().into_iter().take(8).collect(),
        tool_description: first_sentences(&f.description, 400),
        ..Default::default()
    };

    // 1) KEV by CWE: the strongest "this is real" signal a DAST finding can carry,
    //    but only when the class is narrow enough for the match to mean something.
    g.kev_direct = g.cwe.map(cwe::is_specific).unwrap_or(false);
    if let Some(c) = g.cwe {
        for h in kb.kev_by_cwe(c).into_iter().take(5) {
            g.kev.push(KevFact {
                cve: h.cve.clone(),
                product: format!("{} {}", h.vendor, h.product).trim().to_string(),
                name: h.name.clone(),
                date_added: h.date_added.clone(),
                ransomware: h.ransomware.clone(),
                source: h.source.clone(),
            });
        }
    }

    // 2) A library coordinate in the page: OSV advisories, then CVE details.
    let lib = g.endpoints.iter().find_map(|u| parse_library(u));
    if let Some((pkg, ver)) = lib.clone() {
        if adapters::is_enabled("osv") {
            if let Err(e) = adapters::registry()
                .iter()
                .find(|a| a.name() == "osv")
                .map(|a| a.lookup_package(kb, &pkg, &ver))
                .unwrap_or(Ok(0))
            {
                g.notes.push(format!("osv: {e}"));
            }
        }
        for o in kb.osv_for(&pkg, &ver).into_iter().take(12) {
            g.osv.push(OsvFact {
                id: o.id.clone(),
                summary: o.summary.clone(),
                severity: o.severity.clone(),
            });
            for alias in o.aliases.iter().filter(|a| a.starts_with("CVE-")) {
                push_cve(&mut g, kb, alias);
            }
        }
        g.library = Some((pkg, ver));
    }

    // 3) VEX: a vendor saying "not affected" removes a false positive.
    for c in g.cves.clone() {
        for v in kb.vex_for(&c.id) {
            if v.status == "not_affected" && !g.vex_not_affected.contains(&c.id) {
                g.vex_not_affected.push(c.id.clone());
            }
        }
    }

    if g.cves.is_empty() && g.kev.is_empty() && g.cwe.is_some() {
        g.notes.push(
            "ไม่พบ CVE ที่ตรงกับรายการนี้ในฐานความรู้ (DAST รายงานเป็นคลาสช่องโหว่ ไม่ใช่ CVE)".into(),
        );
    }
    g
}

fn push_cve(g: &mut Grounding, kb: &Kb, id: &str) {
    if g.cves.iter().any(|c| c.id == id) {
        return;
    }
    if let Some(row) = kb.cve_get(id) {
        g.cves.push(cve_fact(&row));
        return;
    }
    for name in ["nvd", "cvelistv5"] {
        if !adapters::is_enabled(name) {
            continue;
        }
        let hit = adapters::registry()
            .iter()
            .find(|a| a.name() == name)
            .map(|a| a.lookup_cve(kb, id));
        if let Some(Ok(true)) = hit {
            if let Some(row) = kb.cve_get(id) {
                g.cves.push(cve_fact(&row));
                return;
            }
        }
    }
}

fn cve_fact(r: &CveRow) -> CveFact {
    CveFact {
        id: r.id.clone(),
        cvss: r.cvss,
        severity: r.severity.clone(),
        summary: first_sentences(&r.description, 240),
    }
}

/// The tool writes long paragraphs; the model only needs the opening claim.
pub fn first_sentences(s: &str, max: usize) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        return flat;
    }
    let cut: String = flat.chars().take(max).collect();
    match cut.rfind(['.', ' ']) {
        Some(i) => format!("{}…", &cut[..i]),
        None => format!("{cut}…"),
    }
}

/// Facts as a compact block for the prompt. Only what the model is allowed to use.
pub fn prompt_facts(g: &Grounding) -> String {
    let mut out = String::new();
    if !g.target_name.is_empty() {
        out.push_str(&format!("ระบบเป้าหมาย: {}\n", g.target_name));
    }
    if !g.target_url.is_empty() {
        out.push_str(&format!("URL เป้าหมายหลัก: {}\n", g.target_url));
    }
    out.push_str(&format!("หัวข้อ: {}\nระดับความเสี่ยง: {}\n", g.title, g.severity));
    if let Some(c) = g.cwe {
        out.push_str(&format!("CWE-{c}: {} ({})\n", g.cwe_name, g.cwe_name_th));
    }
    if !g.endpoints.is_empty() {
        out.push_str(&format!("ปลายทาง: {}\n", g.endpoints.join(", ")));
    }
    out.push_str(&format!("คำอธิบายจากเครื่องมือ: {}\n", g.tool_description));
    if let Some((p, v)) = &g.library {
        out.push_str(&format!("ไลบรารีที่พบในหน้า: {p} เวอร์ชัน {v}\n"));
    }
    if !g.kev.is_empty() {
        out.push_str(if g.kev_direct {
            "KEV (ช่องโหว่ประเภทเดียวกันถูกใช้โจมตีจริง):\n"
        } else {
            "KEV (CVE ที่ถูกจัดอยู่ใน CWE หมวดกว้างเดียวกัน — ใช้เป็นบริบท ไม่ใช่หลักฐานตรง):\n"
        });
        for k in &g.kev {
            out.push_str(&format!(
                "  - {} {} ({}) เพิ่มเมื่อ {} แรนซัมแวร์={}\n",
                k.cve, k.product, k.name, k.date_added, k.ransomware
            ));
        }
    }
    if !g.osv.is_empty() {
        out.push_str("OSV:\n");
        for o in &g.osv {
            out.push_str(&format!("  - {} {} [{}]\n", o.id, o.summary, o.severity));
        }
    }
    if !g.cves.is_empty() {
        out.push_str("CVE ที่เกี่ยวข้อง:\n");
        for c in &g.cves {
            let cvss = c.cvss.map(|v| format!(" CVSS {v}")).unwrap_or_default();
            out.push_str(&format!("  - {}{} {}: {}\n", c.id, cvss, c.severity, c.summary));
        }
    }
    if !g.vex_not_affected.is_empty() {
        out.push_str(&format!(
            "VEX ระบุว่าไม่ได้รับผลกระทบ: {}\n",
            g.vex_not_affected.join(", ")
        ));
    }
    for n in &g.notes {
        out.push_str(&format!("หมายเหตุ: {n}\n"));
    }
    out
}

/// Every CVE id the model is allowed to print.
pub fn allowed_cves(g: &Grounding) -> Vec<String> {
    let mut v: Vec<String> = g.cves.iter().map(|c| c.id.clone()).collect();
    v.extend(g.kev.iter().map(|k| k.cve.clone()));
    v.sort();
    v.dedup();
    v
}
