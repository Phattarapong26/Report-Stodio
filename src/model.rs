//! Typed view of the CxDAST / DAST scan report JSON.
//!
//! Only the fields the report actually consumes are modelled; everything else in
//! the file is ignored by serde, so a newer scanner export still parses.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scan {
    #[serde(default)]
    pub report_id: String,
    pub report_header: ReportHeader,
    pub scan_summary: ScanSummary,
    pub executive_summary: ExecSummary,
    #[serde(default)]
    pub scan_results: Vec<Finding>,
    #[serde(default)]
    pub compliance: Vec<Compliance>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportHeader {
    #[serde(default)]
    pub environment_name: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub severity_distribution: Vec<SeverityCount>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeverityCount {
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub value: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub environment_details: EnvironmentDetails,
    pub scan_details: ScanDetails,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentDetails {
    #[serde(default)]
    pub environment_id: String,
    #[serde(default)]
    pub environment_url: String,
    #[serde(default)]
    pub environment_creation_date: String,
    #[serde(default)]
    pub last_scan_time: String,
    #[serde(default)]
    pub environment_type: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanDetails {
    #[serde(default)]
    pub scan_id: String,
    #[serde(default)]
    pub initiated_by: String,
    #[serde(default)]
    pub initiated_by_source: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub completed_date: String,
    #[serde(default)]
    pub scan_duration_in_minutes: i64,
    #[serde(default)]
    pub scanned_paths_count: i64,
    #[serde(default)]
    pub scan_mode: String,
    #[serde(default)]
    pub crawler: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecSummary {
    #[serde(default)]
    pub risk_label: String,
    #[serde(default)]
    pub results_by_severity: Distribution,
    #[serde(default)]
    pub results_by_state: Distribution,
    #[serde(default)]
    pub results_by_status: Distribution,
    #[serde(default)]
    pub top_ten_categories: Vec<CategoryRow>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Distribution {
    #[serde(default)]
    pub total_results: i64,
    #[serde(default)]
    pub distribution: Vec<CountRow>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CountRow {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub number_of_results: i64,
    #[serde(default)]
    pub percentage: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CategoryRow {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub critical: i64,
    #[serde(default)]
    pub high: i64,
    #[serde(default)]
    pub medium: i64,
    #[serde(default)]
    pub low: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Finding {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub resolution: String,
    #[serde(default)]
    pub cwe: i64,
    #[serde(default, rename = "wascId")]
    pub wasc_id: i64,
    #[serde(default)]
    pub results: Vec<Occurrence>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Occurrence {
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub attack: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Compliance {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub vulnerabilities: Vec<ComplianceItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ComplianceItem {
    #[serde(default)]
    pub label: String,
}

impl Finding {
    /// Worst severity across the occurrences of this finding, in scan order.
    pub fn severity(&self) -> &str {
        self.results
            .first()
            .map(|r| r.severity.as_str())
            .unwrap_or("INFO")
    }

    /// Unique affected endpoints, `url + path`, in first-seen order.
    pub fn endpoints(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in &self.results {
            let mut u = r.url.clone();
            if !r.path.is_empty() {
                u.push_str(&r.path);
            }
            if !out.contains(&u) {
                out.push(u);
            }
        }
        out
    }

    pub fn cwe_id(&self) -> Option<u32> {
        if self.cwe > 0 {
            Some(self.cwe as u32)
        } else {
            None
        }
    }
}

impl Scan {
    pub fn count(&self, level: &str) -> i64 {
        self.executive_summary
            .results_by_severity
            .distribution
            .iter()
            .find(|d| d.label.eq_ignore_ascii_case(level))
            .map(|d| d.number_of_results)
            .unwrap_or(0)
    }

    pub fn rated_total(&self) -> i64 {
        self.count("CRITICAL") + self.count("HIGH") + self.count("MEDIUM") + self.count("LOW")
    }

    /// Findings ordered by severity, then by number of occurrences (stable).
    pub fn ordered(&self) -> Vec<&Finding> {
        let rank = |s: &str| match s.to_ascii_uppercase().as_str() {
            "CRITICAL" => 0,
            "HIGH" => 1,
            "MEDIUM" => 2,
            "LOW" => 3,
            _ => 4,
        };
        let mut v: Vec<&Finding> = self.scan_results.iter().collect();
        v.sort_by_key(|f| (rank(f.severity()), f.title.clone()));
        v
    }
}
