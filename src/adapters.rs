//! Knowledge adapters.
//!
//! Six sources, matching the adapter table the team already runs:
//!
//! | adapter      | cost | default | what it adds to a DAST finding            |
//! |--------------|------|---------|-------------------------------------------|
//! | cisa-kev     | free | on      | "this CWE/CVE is exploited in the wild"   |
//! | nvd          | free | on      | CVSS, CWE, English description            |
//! | cvelistv5    | free | off     | CNA-sourced CVE record + Vulnrichment KEV |
//! | osv          | free | off     | library advisories, incl. MAL-* packages  |
//! | csaf         | free | off     | vendor advisory + VEX `not affected`      |
//! | vulncheck    | paid | off     | faster/wider KEV                          |
//!
//! Every endpoint is an env var, so turning a free source on is configuration,
//! not code: `VA_KB_ENABLE=cisa-kev,nvd,osv`.

use crate::kb::{CveRow, Kb, OsvHit, VexRow};
use serde_json::Value;
use std::time::Duration;

pub type AResult<T> = Result<T, String>;

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

fn url_of(k: &str, default: &str) -> String {
    env(k).unwrap_or_else(|| default.to_string())
}

fn timeout() -> Duration {
    Duration::from_secs(env("VA_HTTP_TIMEOUT").and_then(|v| v.parse().ok()).unwrap_or(30))
}

fn http_get_json(url: &str) -> AResult<Value> {
    let resp = ureq::get(url)
        .timeout(timeout())
        .set("User-Agent", "va-report/0.1 (+knowledge-sync)")
        .call()
        .map_err(|e| format!("GET {url}: {e}"))?;
    resp.into_json::<Value>().map_err(|e| format!("decode {url}: {e}"))
}

/// `CWE-89`, `cwe-89`, `89` -> 89
pub fn parse_cwe(s: &str) -> Option<u32> {
    let t = s.trim().trim_start_matches("CWE-").trim_start_matches("cwe-");
    t.parse().ok()
}

pub trait Adapter {
    fn name(&self) -> &'static str;
    fn cost(&self) -> &'static str {
        "free"
    }
    /// A full dump that can be synced ahead of time.
    fn is_bulk(&self) -> bool {
        false
    }
    fn sync_bulk(&self, _kb: &Kb) -> AResult<usize> {
        Ok(0)
    }
    /// Fetch one CVE into the cache. Returns whether anything was stored.
    fn lookup_cve(&self, _kb: &Kb, _cve: &str) -> AResult<bool> {
        Ok(false)
    }
    /// Fetch advisories for a library coordinate.
    fn lookup_package(&self, _kb: &Kb, _pkg: &str, _ver: &str) -> AResult<usize> {
        Ok(0)
    }
}

// ------------------------------------------------------------------ CISA KEV
pub struct CisaKev;

impl Adapter for CisaKev {
    fn name(&self) -> &'static str {
        "cisa-kev"
    }
    fn is_bulk(&self) -> bool {
        true
    }
    fn sync_bulk(&self, kb: &Kb) -> AResult<usize> {
        let url = url_of(
            "VA_KEV_URL",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        );
        let v = http_get_json(&url)?;
        let list = v
            .get("vulnerabilities")
            .and_then(|x| x.as_array())
            .ok_or("cisa-kev: no `vulnerabilities` array")?;
        let mut n = 0;
        for e in list {
            let cve = e.get("cveID").and_then(|x| x.as_str()).unwrap_or("");
            if cve.is_empty() {
                continue;
            }
            let cwes: Vec<u32> = e
                .get("cwes")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|c| c.as_str())
                        .filter_map(parse_cwe)
                        .collect()
                })
                .unwrap_or_default();
            let _ = kb.put_kev(
                cve,
                e.get("vendorProject").and_then(|x| x.as_str()).unwrap_or(""),
                e.get("product").and_then(|x| x.as_str()).unwrap_or(""),
                e.get("vulnerabilityName").and_then(|x| x.as_str()).unwrap_or(""),
                e.get("dateAdded").and_then(|x| x.as_str()).unwrap_or(""),
                e.get("knownRansomwareCampaignUse").and_then(|x| x.as_str()).unwrap_or(""),
                &cwes,
                "cisa-kev",
            );
            n += 1;
        }
        Ok(n)
    }
}

// --------------------------------------------------------------- VulnCheck
pub struct VulnCheckKev;

impl Adapter for VulnCheckKev {
    fn name(&self) -> &'static str {
        "vulncheck"
    }
    fn cost(&self) -> &'static str {
        "paid"
    }
    fn is_bulk(&self) -> bool {
        true
    }
    fn sync_bulk(&self, kb: &Kb) -> AResult<usize> {
        let token = env("VA_VULNCHECK_TOKEN").ok_or("vulncheck: VA_VULNCHECK_TOKEN is not set")?;
        let url = url_of("VA_VULNCHECK_KEV_URL", "https://api.vulncheck.com/v3/index/vulncheck-kev");
        let resp = ureq::get(&url)
            .timeout(timeout())
            .set("Authorization", &format!("Bearer {token}"))
            .set("Accept", "application/json")
            .call()
            .map_err(|e| format!("GET {url}: {e}"))?;
        let v: Value = resp.into_json().map_err(|e| format!("decode vulncheck: {e}"))?;
        let list = v
            .get("data")
            .or_else(|| v.get("vulnerabilities"))
            .and_then(|x| x.as_array())
            .ok_or("vulncheck: unexpected payload")?;
        let mut n = 0;
        for e in list {
            let cve = e
                .get("cve")
                .or_else(|| e.get("cveID"))
                .and_then(|x| x.as_str())
                .unwrap_or("");
            if cve.is_empty() {
                continue;
            }
            let cwes: Vec<u32> = e
                .get("cwes")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|c| c.as_str()).filter_map(parse_cwe).collect())
                .unwrap_or_default();
            let _ = kb.put_kev(
                cve,
                e.get("vendorProject").and_then(|x| x.as_str()).unwrap_or(""),
                e.get("product").and_then(|x| x.as_str()).unwrap_or(""),
                e.get("vulnerabilityName").or_else(|| e.get("name")).and_then(|x| x.as_str()).unwrap_or(""),
                e.get("dateAdded").and_then(|x| x.as_str()).unwrap_or(""),
                "",
                &cwes,
                "vulncheck",
            );
            n += 1;
        }
        Ok(n)
    }
}

// ----------------------------------------------------------------------- NVD
pub struct Nvd;

impl Adapter for Nvd {
    fn name(&self) -> &'static str {
        "nvd"
    }
    fn lookup_cve(&self, kb: &Kb, cve: &str) -> AResult<bool> {
        if kb.cve_get(cve).is_some() {
            return Ok(false);
        }
        let base = url_of("VA_NVD_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0");
        let url = format!("{base}?cveId={cve}");
        let mut req = ureq::get(&url).timeout(timeout()).set("User-Agent", "va-report/0.1");
        if let Some(k) = env("VA_NVD_KEY") {
            req = req.set("apiKey", &k);
        }
        let v: Value = match req.call() {
            Ok(r) => r.into_json().map_err(|e| format!("decode nvd: {e}"))?,
            Err(e) => return Err(format!("GET nvd {cve}: {e}")),
        };
        let item = match v
            .get("vulnerabilities")
            .and_then(|x| x.as_array())
            .and_then(|a| a.first())
            .and_then(|x| x.get("cve"))
        {
            Some(c) => c,
            None => return Ok(false),
        };
        let desc = item
            .get("descriptions")
            .and_then(|x| x.as_array())
            .and_then(|a| a.iter().find(|d| d.get("lang").and_then(|l| l.as_str()) == Some("en")))
            .and_then(|d| d.get("value"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let mut cvss = None;
        let mut sev = String::new();
        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
            if let Some(m) = item
                .get("metrics")
                .and_then(|x| x.get(key))
                .and_then(|x| x.as_array())
                .and_then(|a| a.first())
            {
                cvss = m
                    .get("cvssData")
                    .and_then(|d| d.get("baseScore"))
                    .and_then(|x| x.as_f64());
                sev = m
                    .get("cvssData")
                    .and_then(|d| d.get("baseSeverity"))
                    .or_else(|| m.get("baseSeverity"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if cvss.is_some() {
                    break;
                }
            }
        }
        let cwes: Vec<u32> = item
            .get("weaknesses")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|w| w.get("description").and_then(|d| d.as_array()))
                    .flatten()
                    .filter_map(|d| d.get("value").and_then(|v| v.as_str()))
                    .filter_map(parse_cwe)
                    .collect()
            })
            .unwrap_or_default();
        kb.put_cve(&CveRow {
            id: cve.to_string(),
            cvss,
            severity: sev,
            published: item
                .get("published")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            description: desc,
            cwes,
            source: "nvd".into(),
        })
        .map_err(|e| e.to_string())?;
        Ok(true)
    }
}

// --------------------------------------------------------------- cvelistV5
pub struct CveListV5;

fn cvelist_url(base: &str, cve: &str) -> Option<String> {
    let mut it = cve.split('-');
    it.next()?;
    let year = it.next()?;
    let num: u32 = it.next()?.parse().ok()?;
    Some(format!("{}/{}/{year}/{}xxx/{cve}.json", base.trim_end_matches('/'), year, num / 1000))
}

impl Adapter for CveListV5 {
    fn name(&self) -> &'static str {
        "cvelistv5"
    }
    fn lookup_cve(&self, kb: &Kb, cve: &str) -> AResult<bool> {
        if kb.cve_get(cve).is_some() {
            return Ok(false);
        }
        let base = url_of(
            "VA_CVELISTV5_URL",
            "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves",
        );
        let url = cvelist_url(&base, cve).ok_or_else(|| format!("cvelistv5: bad id {cve}"))?;
        let v = http_get_json(&url)?;
        let cna = v
            .get("containers")
            .and_then(|c| c.get("cna"))
            .ok_or("cvelistv5: no cna container")?;
        let desc = cna
            .get("descriptions")
            .and_then(|x| x.as_array())
            .and_then(|a| a.iter().find(|d| d.get("lang").and_then(|l| l.as_str()) == Some("en")))
            .and_then(|d| d.get("value"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let mut cwes: Vec<u32> = Vec::new();
        if let Some(pt) = cna.get("problemTypes").and_then(|x| x.as_array()) {
            for p in pt {
                if let Some(ds) = p.get("descriptions").and_then(|x| x.as_array()) {
                    for d in ds {
                        if let Some(c) = d.get("cweId").and_then(|x| x.as_str()).and_then(parse_cwe) {
                            if !cwes.contains(&c) {
                                cwes.push(c);
                            }
                        }
                    }
                }
            }
        }
        let mut cvss = None;
        let mut sev = String::new();
        if let Some(m) = cna.get("metrics").and_then(|x| x.as_array()) {
            for e in m {
                if let Some(s) = e
                    .get("cvssV3_1")
                    .or_else(|| e.get("cvssV3_0"))
                    .and_then(|d| d.get("baseScore"))
                    .and_then(|x| x.as_f64())
                {
                    cvss = Some(s);
                    sev = e
                        .get("cvssV3_1")
                        .or_else(|| e.get("cvssV3_0"))
                        .and_then(|d| d.get("baseSeverity"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    break;
                }
            }
        }
        // CISA Vulnrichment marks exploited-in-the-wild records inside the ADP container.
        if let Some(adp) = v
            .get("containers")
            .and_then(|c| c.get("adp"))
            .and_then(|x| x.as_array())
        {
            for a in adp {
                let has_kev = a
                    .get("metrics")
                    .and_then(|m| m.as_array())
                    .map(|ms| {
                        ms.iter().any(|m| {
                            m.get("other")
                                .and_then(|o| o.get("type"))
                                .and_then(|t| t.as_str())
                                .map(|t| t.eq_ignore_ascii_case("ssvc"))
                                .unwrap_or(false)
                        })
                    })
                    .unwrap_or(false);
                if has_kev {
                    let _ = kb.put_kev(cve, "", "", "CISA Vulnrichment: exploited", "", "", &cwes, "cvelistv5");
                }
            }
        }
        kb.put_cve(&CveRow {
            id: cve.to_string(),
            cvss,
            severity: sev,
            published: v
                .get("cveMetadata")
                .and_then(|m| m.get("datePublished"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            description: desc,
            cwes,
            source: "cvelistv5".into(),
        })
        .map_err(|e| e.to_string())?;
        Ok(true)
    }
}

// ----------------------------------------------------------------------- OSV
pub struct Osv;

impl Adapter for Osv {
    fn name(&self) -> &'static str {
        "osv"
    }
    fn lookup_package(&self, kb: &Kb, pkg: &str, ver: &str) -> AResult<usize> {
        if !kb.osv_for(pkg, ver).is_empty() {
            return Ok(0);
        }
        let url = url_of("VA_OSV_URL", "https://api.osv.dev/v1/query");
        let body = serde_json::json!({
            "package": {"name": pkg, "ecosystem": "npm"},
            "version": ver
        });
        let resp = ureq::post(&url)
            .timeout(timeout())
            .set("User-Agent", "va-report/0.1")
            .send_json(body)
            .map_err(|e| format!("POST osv {pkg}@{ver}: {e}"))?;
        let v: Value = resp.into_json().map_err(|e| format!("decode osv: {e}"))?;
        let list = v.get("vulns").and_then(|x| x.as_array()).cloned().unwrap_or_default();
        let mut n = 0;
        for e in list {
            let id = e.get("id").and_then(|x| x.as_str()).unwrap_or("");
            if id.is_empty() {
                continue;
            }
            let aliases: Vec<String> = e
                .get("aliases")
                .and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str()).map(String::from).collect())
                .unwrap_or_default();
            let sev = e
                .get("database_specific")
                .and_then(|d| d.get("severity"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let hit = OsvHit {
                id: id.to_string(),
                package: pkg.to_string(),
                version: ver.to_string(),
                aliases,
                summary: e.get("summary").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                severity: sev,
            };
            let _ = kb.put_osv(&hit);
            n += 1;
        }
        Ok(n)
    }
}

// ---------------------------------------------------------------------- CSAF
pub struct Csaf;

impl Adapter for Csaf {
    fn name(&self) -> &'static str {
        "csaf"
    }
    /// `VA_CSAF_URL` points at a CSAF advisory index (`distributions[]` or a plain
    /// array of advisory URLs). Advisories are capped by `VA_CSAF_MAX_ADVISORIES`
    /// so a first sync stays small; VEX `known_not_affected` is what we keep.
    fn sync_bulk(&self, kb: &Kb) -> AResult<usize> {
        let base = env("VA_CSAF_URL").ok_or("csaf: VA_CSAF_URL is not set")?;
        let cap: usize = env("VA_CSAF_MAX_ADVISORIES").and_then(|v| v.parse().ok()).unwrap_or(20);
        let index = http_get_json(&base)?;
        let urls: Vec<String> = if let Some(a) = index.as_array() {
            a.iter().filter_map(|x| x.as_str()).map(String::from).collect()
        } else if let Some(d) = index.get("distributions").and_then(|x| x.as_array()) {
            d.iter()
                .flat_map(|e| {
                    e.get("directory_url")
                        .and_then(|x| x.as_str())
                        .map(|s| vec![s.to_string()])
                        .unwrap_or_default()
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut n = 0;
        for u in urls.into_iter().take(cap) {
            let doc = match http_get_json(&u) {
                Ok(d) => d,
                Err(_) => continue,
            };
            let product_status = doc
                .get("vulnerabilities")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default();
            for v in product_status {
                let cve = v
                    .get("cve")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if cve.is_empty() {
                    continue;
                }
                for (k, label) in [
                    ("known_not_affected", "not_affected"),
                    ("known_affected", "affected"),
                    ("fixed", "fixed"),
                ] {
                    let has = v
                        .get("product_status")
                        .and_then(|p| p.get(k))
                        .and_then(|x| x.as_array())
                        .map(|a| !a.is_empty())
                        .unwrap_or(false);
                    if has {
                        let _ = kb.put_vex(&VexRow {
                            cve: cve.clone(),
                            product: u.clone(),
                            status: label.into(),
                            source: "csaf".into(),
                        });
                        n += 1;
                    }
                }
            }
        }
        Ok(n)
    }
}

// ------------------------------------------------------------------ registry
pub fn registry() -> Vec<Box<dyn Adapter>> {
    vec![
        Box::new(CisaKev),
        Box::new(Nvd),
        Box::new(CveListV5),
        Box::new(Osv),
        Box::new(Csaf),
        Box::new(VulnCheckKev),
    ]
}

/// `VA_KB_ENABLE=cisa-kev,nvd` wins; otherwise the default-on sources.
pub fn enabled() -> Vec<String> {
    match env("VA_KB_ENABLE") {
        Some(v) => v.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect(),
        None => vec!["cisa-kev".into(), "nvd".into()],
    }
}

pub fn is_enabled(name: &str) -> bool {
    enabled().iter().any(|e| e == name)
}
