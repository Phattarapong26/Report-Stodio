//! Local LLM polish (Qwen through any OpenAI-compatible endpoint).
//!
//! Two rules the rest of the system depends on:
//!   1. The model only restates facts in `Grounding`. `validate` rejects output
//!      that invents a CVE, adds markdown, or drifts outside length limits.
//!   2. If anything goes wrong (no endpoint, bad JSON, rejected output) the
//!      caller falls back to the template library, so a report always ships.
//!
//! Point it at llama.cpp / Ollama / vLLM:
//!   VA_LLM_URL=http://127.0.0.1:8080/v1  VA_LLM_MODEL=qwen2.5-7b-instruct

use crate::grounding::{allowed_cves, prompt_facts, Grounding};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Polished {
    #[serde(default)]
    pub description: String,
    pub impact: String,
    pub resolution: Vec<String>,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Deserialize)]
struct ChatResp {
    choices: Vec<Choice>,
}
#[derive(Debug, Deserialize)]
struct Choice {
    message: Msg,
}
#[derive(Debug, Deserialize)]
struct Msg {
    content: String,
}

pub struct Client {
    pub base: String,
    pub model: String,
    api_key: Option<String>,
    timeout: Duration,
}

impl Client {
    pub fn from_env() -> Option<Self> {
        let base = std::env::var("VA_LLM_URL").ok().filter(|s| !s.trim().is_empty())?;
        let model = std::env::var("VA_LLM_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "qwen2.5-7b-instruct".into());
        Some(Client {
            base: base.trim_end_matches('/').to_string(),
            model,
            api_key: std::env::var("VA_LLM_KEY").ok().filter(|s| !s.trim().is_empty()),
            timeout: Duration::from_secs(
                std::env::var("VA_LLM_TIMEOUT").ok().and_then(|v| v.parse().ok()).unwrap_or(180),
            ),
        })
    }

    pub fn ping(&self) -> Result<String, String> {
        let url = format!("{}/models", self.base);
        let resp = ureq::get(&url)
            .timeout(Duration::from_secs(10))
            .call()
            .map_err(|e| format!("{url}: {e}"))?;
        let v: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
        let n = v.get("data").and_then(|d| d.as_array()).map(|a| a.len()).unwrap_or(0);
        Ok(format!("{n} model(s) advertised"))
    }

    fn chat(&self, system: &str, user: &str) -> Result<String, String> {
        let url = format!("{}/chat/completions", self.base);
        let body = serde_json::json!({
            "model": self.model,
            "temperature": 0.2,
            "max_tokens": 900,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user}
            ]
        });
        let mut req = ureq::post(&url).timeout(self.timeout).set("Content-Type", "application/json");
        if let Some(k) = &self.api_key {
            req = req.set("Authorization", &format!("Bearer {k}"));
        }
        let resp = req.send_json(body).map_err(|e| format!("{url}: {e}"))?;
        let parsed: ChatResp = resp.into_json().map_err(|e| format!("decode: {e}"))?;
        parsed
            .choices
            .first()
            .map(|c| c.message.content.clone())
            .ok_or_else(|| "empty choices".to_string())
    }

    /// Ask for Thai impact + resolution for one finding, then validate hard.
    /// Retries once with the validation error if the first reply fails checks.
    pub fn polish(&self, g: &Grounding) -> Result<Polished, String> {
        let system = "คุณเป็นนักวิเคราะห์ความปลอดภัยไซเบอร์ของหน่วยงานรัฐไทย \
เขียนเนื้อหารายงานตรวจสอบช่องโหว่ (VA) เป็นภาษาไทยเชิงเทคนิคที่ผู้ดูแลระบบอ่านแล้วลงมือแก้ได้ \
กติกาเด็ดขาด: ห้ามประดิษฐ์ข้อมูลเพิ่ม ห้ามระบุ CVE หรือตัวเลขที่ไม่ปรากฏในข้อเท็จจริงที่ให้มา \
ห้ามมีอักษรจีนหรือภาษาอื่นที่ไม่ใช่ไทย/อังกฤษเด็ดขาด (ใช้ศัพท์เทคนิคหรือชื่อ path/header ภาษาอังกฤษได้เท่าที่จำเป็น) \
ห้ามใช้ markdown หรือสัญลักษณ์ * # ` และตอบเป็น JSON เท่านั้นตามรูปแบบที่กำหนด";
        let base_user = format!(
            "ข้อเท็จจริงจากผลสแกนและฐานความรู้:\n{facts}\n\n\
จงเขียนเป็น JSON ตาม schema นี้เท่านั้น:\n\
{{\"description\":\"...\",\"impact\":\"...\",\"resolution\":[\"...\",\"...\"]}}\n\n\
เงื่อนไข:\n\
- description: ภาษาไทย 2-4 ประโยค อธิบายรายละเอียดทางเทคนิคของช่องโหว่นี้และจุดที่ตรวจพบในระบบเป้าหมายจริง (ระบุชื่อโดเมนหรือ path ของปลายทางที่พบ)\n\
- impact: ภาษาไทย 2-3 ประโยค อธิบายผลกระทบที่เกิดกับระบบเป้าหมายจริง โดยระบุชื่อโดเมนหรือ path ของปลายทางที่พบ (ห้ามใช้คำกว้าง ๆ อย่าง 'ปลายทางที่ระบุ' หรือ 'ระบบนี้' แทนชื่อจริง) และอ้างอิง CWE\n\
- resolution: ภาษาไทย 4-6 ข้อ แต่ละข้อต้องมีคำอธิบายภาษาไทยกำกับเสมอ (ห้ามเขียนแค่ชื่อ header หรือค่า config ภาษาอังกฤษล้วน) และระบุให้สอดคล้องกับไฟล์/ปลายทางของเป้าหมายนั้น\n\
- ถ้ามีข้อมูล KEV ให้บอกว่าช่องโหว่ประเภทนี้ถูกใช้โจมตีจริง\n\
- ถ้ามี CVE ให้ระบุได้เฉพาะ CVE ที่อยู่ในข้อเท็จจริงเท่านั้น\n\
- ถ้ามี VEX ระบุว่าไม่ได้รับผลกระทบ ให้เขียนถึงข้อจำกัดนั้นด้วย\n\
- ห้ามมีอักษรจีน ห้ามมี markdown ห้ามมีเครื่องหมาย * หรือ # หรือ backtick",
            facts = prompt_facts(g)
        );

        let mut prompt = base_user.clone();
        let mut last_err = String::new();
        for attempt in 0..2 {
            let raw = self.chat(system, &prompt)?;
            let parsed = extract_json(&raw)
                .ok_or_else(|| format!("no JSON object in reply: {}", clip(&raw, 160)))
                .and_then(|json| {
                    let mut p: Polished = serde_json::from_str(&json)
                        .map_err(|e| format!("bad schema: {e} :: {}", clip(&json, 160)))?;
                    p.source = format!("llm:{}", self.model);
                    validate(&p, g)?;
                    Ok(p)
                });
            match parsed {
                Ok(p) => return Ok(p),
                Err(e) => {
                    last_err = e;
                    if attempt == 0 {
                        prompt = format!(
                            "{base_user}\n\nหมายเหตุ: คำตอบก่อนหน้าไม่ผ่านการตรวจสอบ ({last_err}) \
กรุณาแก้ไขให้เป็นภาษาไทยล้วน ห้ามมีอักษรจีน ทุกข้อใน resolution ต้องมีคำอธิบายภาษาไทย และตอบเฉพาะ JSON"
                        );
                    }
                }
            }
        }
        Err(last_err)
    }
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn extract_json(s: &str) -> Option<String> {
    let start = s.find('{')?;
    let end = s.rfind('}')?;
    if end <= start {
        return None;
    }
    Some(s[start..=end].to_string())
}

fn has_thai(s: &str) -> bool {
    s.chars().any(|c| ('\u{0E00}'..='\u{0E7F}').contains(&c))
}

fn has_cjk(s: &str) -> bool {
    s.chars().any(|c| {
        ('\u{3000}'..='\u{30FF}').contains(&c)
            || ('\u{3400}'..='\u{4DBF}').contains(&c)
            || ('\u{4E00}'..='\u{9FFF}').contains(&c)
            || ('\u{F900}'..='\u{FAFF}').contains(&c)
            || ('\u{AC00}'..='\u{D7AF}').contains(&c)
            || ('\u{FF00}'..='\u{FFEF}').contains(&c)
    })
}

/// The guard that makes "LLM wrote it" safe to publish.
pub fn validate(p: &Polished, g: &Grounding) -> Result<(), String> {
    let desc = p.description.trim();
    let dn = desc.chars().count();
    if dn < 40 || dn > 1200 {
        return Err(format!("description length {dn} outside 40..1200"));
    }
    if !has_thai(desc) {
        return Err("description is not Thai".into());
    }
    let impact = p.impact.trim();
    let n = impact.chars().count();
    if n < 40 || n > 900 {
        return Err(format!("impact length {n} outside 40..900"));
    }
    if !has_thai(impact) {
        return Err("impact is not Thai".into());
    }
    if p.resolution.len() < 3 || p.resolution.len() > 8 {
        return Err(format!("resolution has {} items (need 3..8)", p.resolution.len()));
    }
    for (i, r) in p.resolution.iter().enumerate() {
        let c = r.trim().chars().count();
        if c < 12 || c > 240 {
            return Err(format!("resolution[{i}] length {c} outside 12..240"));
        }
        if !has_thai(r) {
            return Err(format!("resolution[{i}] is not Thai"));
        }
    }
    let all = format!("{} {} {}", desc, impact, p.resolution.join(" "));
    if has_cjk(&all) {
        return Err("non-Thai CJK characters leaked".into());
    }
    for bad in ["**", "```", "##", "* ", "# "] {
        if all.contains(bad) {
            return Err(format!("markdown leaked: {bad}"));
        }
    }
    // No invented identifiers: every CVE printed must exist in the fact set.
    let allowed = allowed_cves(g);
    let mut i = 0;
    let bytes: Vec<char> = all.chars().collect();
    while i + 3 < bytes.len() {
        if bytes[i..].starts_with(&['C', 'V', 'E', '-']) {
            let id: String = bytes[i..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == '-').collect();
            if !allowed.iter().any(|a| a == &id) {
                return Err(format!("invented identifier {id}"));
            }
            i += id.chars().count();
        } else {
            i += 1;
        }
    }
    Ok(())
}

// ------------------------------------------------------------- fallback text
/// Template library (`assets/th_library.json`), identical to the text the Python
/// renderer used, so a report with no LLM reads exactly as before.
#[derive(Debug, Default)]
pub struct Library {
    map: HashMap<String, LibEntry>,
}

#[derive(Debug, Deserialize)]
struct LibEntry {
    #[serde(default)]
    impact: String,
    #[serde(default)]
    fix: Vec<String>,
}

impl Library {
    pub fn load(path: &std::path::Path) -> Self {
        let mut map = HashMap::new();
        if let Ok(txt) = std::fs::read_to_string(path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                if let Some(obj) = v.as_object() {
                    for (k, e) in obj {
                        if let Ok(entry) = serde_json::from_value::<LibEntry>(e.clone()) {
                            map.insert(k.clone(), entry);
                        }
                    }
                }
            }
        }
        Library { map }
    }

    pub fn get(&self, title: &str) -> Option<Polished> {
        self.map.get(title).map(|e| Polished {
            description: String::new(),
            impact: e.impact.clone(),
            resolution: e.fix.clone(),
            source: "template".into(),
        })
    }

    /// Last resort: split the scanner's own English resolution into bullets.
    pub fn from_tool(g: &Grounding, tool_resolution: &str) -> Polished {
        let mut resolution: Vec<String> = tool_resolution
            .lines()
            .map(|l| l.trim())
            .filter(|l| l.len() > 12)
            .take(6)
            .map(|l| l.to_string())
            .collect();
        if resolution.is_empty() {
            resolution.push(format!(
                "แก้ไขตามคำแนะนำของเครื่องมือสำหรับ {}",
                if g.cwe_name.is_empty() { g.title.clone() } else { g.cwe_name.clone() }
            ));
        }
        Polished {
            description: String::new(),
            impact: if g.tool_description.is_empty() {
                format!("เครื่องมือตรวจพบ{}ที่ปลายทางที่ระบุ", g.title)
            } else {
                g.tool_description.clone()
            },
            resolution,
            source: "tool".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grounding::Grounding;

    fn g_with_cve() -> Grounding {
        let mut g = Grounding::default();
        g.title = "Vulnerable JS Library".into();
        g.cwe = Some(1395);
        g.cve_facts_for_test(vec![("CVE-2019-11358", 6.1)]);
        g
    }

    fn ok_payload() -> Polished {
        Polished {
            description: "ตรวจพบการใช้งานไลบรารี jQuery เวอร์ชันเก่าที่มีช่องโหว่ด้านความปลอดภัยในระบบเป้าหมาย ซึ่งอาจเปิดโอกาสให้โจมตีฝั่งผู้ใช้ได้".into(),
            impact: "จากผลสแกนพบไลบรารี jQuery เวอร์ชันเก่าที่มีช่องโหว่ที่รู้จัก ซึ่งอาจถูกใช้ทำ XSS กับผู้ใช้ที่เปิดหน้าเว็บนี้".into(),
            resolution: vec![
                "อัปเกรด jQuery เป็นเวอร์ชัน 3.7 ขึ้นไปและทดสอบปลั๊กอินที่ใช้งานอยู่".into(),
                "ตรวจสอบไฟล์ทั้งหมดที่โหลด jQuery ว่าอ้างเวอร์ชันเดียวกัน".into(),
                "เพิ่มขั้นตอนสแกนไลบรารีในไปป์ไลน์ก่อน deploy ทุกครั้ง".into(),
            ],
            source: "llm:test".into(),
        }
    }

    #[test]
    fn accepts_grounded_thai() {
        assert!(validate(&ok_payload(), &g_with_cve()).is_ok());
    }

    #[test]
    fn rejects_invented_cve() {
        let mut p = ok_payload();
        p.impact.push_str(" เกี่ยวข้องกับ CVE-2021-99999");
        let e = validate(&p, &g_with_cve()).unwrap_err();
        assert!(e.contains("invented"), "{e}");
    }

    #[test]
    fn accepts_a_cve_that_is_in_the_facts() {
        let mut p = ok_payload();
        p.impact.push_str(" เช่น CVE-2019-11358");
        assert!(validate(&p, &g_with_cve()).is_ok());
    }

    #[test]
    fn rejects_markdown() {
        let mut p = ok_payload();
        p.resolution[0].push_str(" **สำคัญ**");
        let e = validate(&p, &g_with_cve()).unwrap_err();
        assert!(e.contains("markdown"), "{e}");
    }

    #[test]
    fn rejects_english_only() {
        let mut p = ok_payload();
        p.impact = "The library is old and has known vulnerabilities that can be exploited".into();
        let e = validate(&p, &g_with_cve()).unwrap_err();
        assert!(e.contains("Thai"), "{e}");
    }

    #[test]
    fn rejects_too_few_steps() {
        let mut p = ok_payload();
        p.resolution.truncate(2);
        assert!(validate(&p, &g_with_cve()).is_err());
    }

    #[test]
    fn rejects_chinese_characters() {
        let mut p = ok_payload();
        p.impact.push_str(" และอาจทำให้系统ถูกโจมตี");
        let e = validate(&p, &g_with_cve()).unwrap_err();
        assert!(e.contains("CJK"), "{e}");
    }
}
