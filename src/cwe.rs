//! CWE names for the classes a DAST scan actually reports.
//!
//! Kept local and static on purpose: the report must read the same offline, and
//! a CWE name is not a fact that needs refreshing.

pub fn name(cwe: u32) -> &'static str {
    match cwe {
        22 => "Path Traversal",
        77 => "Command Injection",
        78 => "OS Command Injection",
        79 => "Cross-site Scripting (XSS)",
        89 => "SQL Injection",
        90 => "LDAP Injection",
        91 => "XML Injection",
        94 => "Code Injection",
        95 => "Eval Injection",
        113 => "HTTP Request Smuggling",
        116 => "Encoding Mismatch",
        200 => "Exposure of Sensitive Information",
        209 => "Information Exposure Through Error Message",
        269 => "Improper Privilege Management",
        287 => "Improper Authentication",
        295 => "Improper Certificate Validation",
        306 => "Missing Authentication for Critical Function",
        311 => "Missing Encryption of Sensitive Data",
        319 => "Cleartext Transmission of Sensitive Information",
        326 => "Inadequate Encryption Strength",
        327 => "Use of a Broken or Risky Cryptographic Algorithm",
        345 => "Insufficient Verification of Data Authenticity",
        352 => "Cross-Site Request Forgery (CSRF)",
        384 => "Session Fixation",
        400 => "Uncontrolled Resource Consumption",
        434 => "Unrestricted Upload of File with Dangerous Type",
        444 => "Inconsistent Interpretation of HTTP Requests",
        601 => "Open Redirect",
        611 => "Improper Restriction of XML External Entity Reference",
        613 => "Insufficient Session Expiration",
        614 => "Sensitive Cookie Without Secure/HttpOnly",
        693 => "Protection Mechanism Failure",
        778 => "Insufficient Logging",
        829 => "Inclusion of Functionality from Untrusted Control Sphere",
        863 => "Incorrect Authorization",
        918 => "Server-Side Request Forgery (SSRF)",
        942 => "Permissive Cross-domain Policy",
        1004 => "Sensitive Cookie Without HttpOnly",
        1021 => "Improper Restriction of Rendered UI Layers (Clickjacking)",
        1104 => "Use of Broken or Risky Cryptographic Algorithm",
        1275 => "Insecure Download of Executable Code",
        1321 => "Prototype Pollution",
        1395 => "Use of Component with Known Vulnerabilities",
        _ => "",
    }
}

/// Classes where a KEV hit for the same CWE is direct evidence about this issue.
/// Generic buckets (693, 1021, 345, 829, 311, 319, 1395) collect unrelated CVEs, so
/// a hit there is context, not proof, and the prompt must say so.
pub fn is_specific(cwe: u32) -> bool {
    matches!(
        cwe,
        22 | 77 | 78 | 79 | 89 | 90 | 91 | 94 | 95 | 113 | 116 | 287 | 306 | 352 | 384
            | 400 | 434 | 444 | 601 | 611 | 613 | 614 | 863 | 918 | 942 | 1004 | 1321
    )
}

/// Thai label used in the report cards; falls back to the English name.
pub fn name_th(cwe: u32) -> &'static str {
    match cwe {
        89 => "การแทรกคำสั่ง SQL",
        79 => "การแทรกสคริปต์ข้ามไซต์ (XSS)",
        352 => "การปลอมคำขอข้ามไซต์ (CSRF)",
        693 => "ความล้มเหลวของกลไกป้องกัน",
        1021 => "การฝังหน้าเว็บซ้อน (Clickjacking)",
        345 => "การตรวจสอบความถูกต้องของข้อมูลไม่เพียงพอ",
        1395 => "การใช้ไลบรารีที่มีช่องโหว่ที่รู้จัก",
        829 => "การดึงโค้ดจากแหล่งที่ควบคุมไม่ได้",
        311 => "การส่งข้อมูลสำคัญโดยไม่เข้ารหัส",
        319 => "การส่งข้อมูลผ่านช่องทางที่ไม่เข้ารหัส",
        614 => "คุกกี้ที่ขาด Secure/HttpOnly",
        _ => "",
    }
}
