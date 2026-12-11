"""CxDAST scan JSON -> VA report .docx (house template).

Every fact in the report is read from the scan JSON: environment, scan parameters,
severity/state/status distributions, the tool's own aggregates, every finding with
its CWE/WASC, affected URLs, evidence and the tool's description. The only hand
written text is the Thai analyst layer (impact / remediation / retest), keyed by
vulnerability title, and it falls back to the tool's own description+resolution for
titles it does not know.

usage:  make_report.py scan.json outdir [evidence.json]
        make_report.py scan.json outdir --no-render
"""
import json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
INK, MUT = "111111", "595959"
L, W = 62.6, 483.8
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVTH = {"CRITICAL": "วิกฤต", "HIGH": "สูง", "MEDIUM": "กลาง", "LOW": "ต่ำ", "INFO": "ข้อมูล"}
SEV = {"CRITICAL": "8B0000", "HIGH": "C00000", "MEDIUM": "E07B00", "LOW": "2E6DA4", "INFO": "767171"}

THMON = ["", "มกราคม", "กุมภาพันธ์", "มีนาคม", "เมษายน", "พฤษภาคม", "มิถุนายน", "กรกฎาคม",
         "สิงหาคม", "กันยายน", "ตุลาคม", "พฤศจิกายน", "ธันวาคม"]


def thai_dt(iso, with_time=True):
    """2026-12-08T09:54:18Z -> 8 ธันวาคม 2569 เวลา 16:54 น. (UTC+7)"""
    m = re.match(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})", iso or "")
    if not m:
        return "-"
    y, mo, d, hh, mm = (int(x) for x in m.groups())
    hh = (hh + 7) % 24
    s = f"{d} {THMON[mo]} {y + 543}"
    return f"{s} เวลา {hh:02d}:{mm:02d} น." if with_time else s


def runs(t, b=False, c=INK, sz=15.49, mono=False, fn=None, hl=False):
    return [dict(t=t, b=b, mono=mono, sz=sz, c=c, hl=hl,
                 fn=fn or ("DejaVuSansMono" if mono else "THSarabunNew"))]


class Doc:
    def __init__(self):
        self.pages, self.cur = [], []

    def page(self):
        if self.cur:
            self.pages.append(self.cur)
        self.cur = []

    def add(self, b):
        self.cur.append(b)

    def p(self, text, sz=15.49, bold=False, sb=0, c=INK, mono=False):
        self.add(dict(k="p", y=0, h=0, sb=sb, x=L, x1=L + W, sz=sz, bullet=False, bold=bold,
                      mono=mono, runs=runs(text, bold, c, sz, mono), nl=1, xf=L))

    def h1(self, text, sb=16):
        self.add(dict(k="p", y=0, h=0, sb=sb, x=L, x1=L + W, sz=16.5, bullet=False, bold=True,
                      mono=False, runs=runs(text, True, INK, 16.5), nl=1, xf=L))

    def h2(self, text, sb=12):
        self.add(dict(k="p", y=0, h=0, sb=sb, x=L, x1=L + W, sz=15.49, bullet=False, bold=True,
                      mono=False, runs=runs(text, True, INK, 15.49), nl=1, xf=L))

    def bullet(self, text, sb=3):
        self.add(dict(k="p", y=0, h=0, sb=sb, x=L + 25.5, x1=L + W, sz=15.49, bullet=True,
                      bold=False, mono=False, runs=runs(text), nl=1, xf=L + 25.5))

    def note(self, text, sb=8):
        self.add(dict(k="note", y=0, h=0, sb=sb, runs=runs(text, False, "333333", 13.0), text=text))

    def table(self, widths, rows, sb=8, header=True, line="888888"):
        xs = [round(L + sum(widths[:i]), 1) for i in range(len(widths) + 1)]
        body = []
        for row in rows:
            cells = []
            for c in row:
                if isinstance(c, str):
                    c = {"t": c}
                sz = c.get("sz", 13.2)
                rr = c.get("r") or runs(c["t"], c.get("b", False), c.get("c", INK), sz, c.get("mono", False))
                cells.append(dict(runs=rr, text=c["t"], al=c.get("al", "left")))
            body.append(cells)
        self.add(dict(k="table", key="t", xs=xs, rows=body, y=0, h=0, sb=sb,
                      header=header, plain=False, line_color=line))

    def code(self, title, lines, note="", sb=8, hl=None):
        hl = hl or []

        def hl_runs(t):
            out, rest = [], t
            while True:
                hit = next(((rest.find(h), h) for h in hl if h in rest), None)
                if not hit:
                    return out + runs(rest, False, INK, 8.4, True)
                i, h = hit
                if i:
                    out += runs(rest[:i], False, INK, 8.4, True)
                out += runs(h, False, INK, 8.4, True, hl=True)
                rest = rest[i + len(h):]

        LH = 10.2
        self.add(dict(k="code", key="c", y0=0, y=0, h=len(lines) * LH + 4.6, sb=sb,
                      title=runs(title, True, INK, 9.49, True),
                      note=runs(note, False, "777777", 8.5) if note else [],
                      lines=[dict(n="", runs=hl_runs(t), y=i * LH) for i, t in enumerate(lines)],
                      nlines=len(lines)))


def meta_row(k, v, sz=13.2):
    return [{"t": k, "b": True, "sz": sz}, {"t": v, "sz": sz}]


# ---------------------------------------------------------------- analyst layer
# Thai text per vulnerability title. Unknown titles fall back to the tool's own
# description (impact) and resolution (remediation) so any scan still renders.
LIB = {
 "SQL Injection": dict(
   impact="หากยืนยันได้ ผู้โจมตีสามารถอ่าน แก้ไข หรือลบข้อมูลในฐานข้อมูลของระบบได้ และอาจข้ามการตรวจสอบสิทธิ์ "
          "หรือดึงข้อมูลบัญชีผู้ดูแลระบบออกไปได้",
   fix=["เปลี่ยนทุกคำสั่ง SQL ที่รับค่าจากผู้ใช้เป็น parameterized query หรือ prepared statement",
        "ตรวจชนิดข้อมูลและรูปแบบที่ฝั่งเซิร์ฟเวอร์ ไม่พึ่งการตรวจฝั่ง client",
        "จำกัดสิทธิ์บัญชีฐานข้อมูลให้เหลือเท่าที่จำเป็น และไม่ใช้บัญชี sa หรือ db-owner",
        "ปิดการแสดงข้อความ error ของฐานข้อมูลออกสู่หน้าจอ และบันทึก log ฝั่งเซิร์ฟเวอร์แทน",
        "ระหว่างรอแก้ไข ให้เพิ่มกฎ WAF เฉพาะ endpoint นี้เป็นมาตรการชั่วคราว",
        "ยืนยันซ้ำด้วยมือบน staging ก่อนปิดรายการ แล้ว retest ด้วย DAST อีกครั้ง"],
   retest=["ทดสอบด้วย sqlmap หรือ Burp Repeater โดยใช้เพย์โหลดชุดเดียวกับที่ DAST ใช้ แล้วดูว่าผลตอบสนอง "
           "เปลี่ยนตาม payload จริงหรือไม่",
           "หลังแก้ไข ให้ retest ที่ endpoint เดิมและตรวจว่าไม่มีข้อความ error ของฐานข้อมูลหลุดออกมา"]),
 "Absence of Anti-CSRF Tokens": dict(
   impact="ฟอร์มที่ไม่มีโทเคนยืนยันคำขอทำให้เว็บไซต์อื่นหลอกให้ผู้ใช้ที่ล็อกอินอยู่ส่งคำขอโดยไม่ตั้งใจได้ "
          "หากรูปแบบฟอร์มเดียวกันถูกใช้ในหน้าจัดการเนื้อหาหรือหน้าผู้ดูแล ผลกระทบจะรุนแรงกว่าหน้าค้นหาธรรมดา",
   fix=["เพิ่ม CSRF token แบบผูกกับ session ในทุกฟอร์มที่เปลี่ยนสถานะ",
        "ตั้งค่า cookie ของ session เป็น SameSite=Lax หรือ Strict และ Secure",
        "ตรวจสอบ Origin หรือ Referer header ฝั่งเซิร์ฟเวอร์สำหรับคำขอ POST ที่เปลี่ยนข้อมูล",
        "หลีกเลี่ยงการใช้ GET กับคำสั่งที่เปลี่ยนแปลงข้อมูล"],
   retest=["curl -s '<หน้าเป้าหมาย>' | grep -i -E 'csrf|token' ต้องพบ hidden input ของโทเคน",
           "ทดสอบส่ง POST จากโดเมนอื่นขณะล็อกอินอยู่ ต้องถูกปฏิเสธ"]),
 "Content Security Policy (CSP) Header Not Set": dict(
   impact="เมื่อไม่มี CSP เบราว์เซอร์จะอนุญาตให้รันสคริปต์จากที่ใดก็ได้ หากมีช่องโหว่ XSS จุดเดียว "
          "ผู้โจมตีก็รันสคริปต์ขโมย session หรือแก้เนื้อหาเว็บได้ทันทีโดยไม่มีชั้นป้องกันใดขวาง",
   fix=["เริ่มจาก Content-Security-Policy-Report-Only เพื่อเก็บรายงานก่อน แล้วจึงบังคับใช้จริง",
        "กำหนด script-src ให้เหลือ 'self' และ CDN ที่ระบุชื่อไว้ หลีกเลี่ยง unsafe-inline และ unsafe-eval",
        "เพิ่ม object-src 'none', base-uri 'self' และ frame-ancestors 'self'",
        "ย้ายสคริปต์ inline ที่จำเป็นออกเป็นไฟล์ภายนอกหรือใช้ nonce/hash"],
   retest=["curl -sI <URL> | grep -i content-security-policy ต้องได้ค่าที่มี script-src และ frame-ancestors",
           "ตรวจแท็บ Console ของเบราว์เซอร์ว่าไม่มี violation ที่ทำให้ฟังก์ชันหลักของเว็บเสีย"]),
 "Missing Anti-clickjacking Header": dict(
   impact="หน้าเว็บสามารถถูกฝังใน iframe ของเว็บไซต์อื่นได้ ผู้โจมตีอาจหลอกให้ผู้ใช้คลิกปุ่มในบริบทที่ถูกซ่อน "
          "ซึ่งกระทบหน้าจัดการเนื้อหาหรือหน้าที่ต้องยืนยันตัวตน",
   fix=["ตั้งค่า X-Frame-Options: SAMEORIGIN ในทุก response",
        "กำหนด frame-ancestors 'self' ใน CSP เพื่อรองรับเบราว์เซอร์รุ่นใหม่",
        "หลีกเลี่ยง DENY เฉพาะกรณีที่ไม่มีหน้าใดต้องถูกฝังในโดเมนเดียวกัน"],
   retest=["curl -sI <URL> | grep -i -E 'x-frame-options|content-security-policy'",
           "ทดสอบฝังหน้าเว็บใน iframe จากโดเมนอื่น ต้องไม่แสดงผล"]),
 "Sub Resource Integrity Attribute Missing": dict(
   impact="เบราว์เซอร์ไม่ตรวจสอบว่าไฟล์จาก CDN ถูกแก้ไขหรือไม่ หาก CDN ถูกบุกรุกหรือ DNS ถูกชี้ผิด "
          "สคริปต์อันตรายจะรันในโดเมนของหน่วยงานและเข้าถึง cookie รวมถึงข้อมูลผู้ใช้ได้",
   fix=["เพิ่มแอตทริบิวต์ integrity (SHA-384) และ crossorigin=\"anonymous\" ให้ทุกไฟล์ที่โหลดจาก CDN",
        "ตรึงเวอร์ชันของไลบรารี (หลีกเลี่ยง @latest หรือ rc) เพื่อให้ค่า hash คงที่",
        "พิจารณา self-host ไลบรารีที่สำคัญแทนการพึ่ง CDN ภายนอก",
        "ตรวจสอบว่า CDN ที่ใช้มีนโยบายความปลอดภัยและ SLA ที่ชัดเจน"],
   retest=["ดู view-source แล้วตรวจว่าแท็ก script/link ที่ชี้ไป CDN มี integrity= และ crossorigin= ครบ",
           "ทดสอบแก้ไขไฟล์บน CDN จำลอง ต้องถูกเบราว์เซอร์บล็อก"]),
 "Vulnerable JS Library": dict(
   impact="ไลบรารี JavaScript เวอร์ชันเก่ามีช่องโหว่ที่ได้รับ CVE หลายรายการ เช่น DOM-based XSS "
          "เมื่อนำ html ที่มาจากผู้ใช้ไปใช้กับเมธอดของไลบรารี ถ้าถูกเรียกจากทุกหน้า พื้นผิวโจมตีจะกว้างมาก",
   fix=["อัปเกรดไลบรารีเป็นเวอร์ชันที่ยังได้รับการสนับสนุน",
        "ตรวจสอบปลั๊กอินที่ผูกกับเวอร์ชันเก่าว่าทำงานกับเวอร์ชันใหม่ได้",
        "สแกนซอร์สโค้ดหาการเรียก .html(), .append() และ $.parseHTML() ที่รับข้อมูลจากผู้ใช้ แล้วเปลี่ยนไปใช้ text() หรือ sanitize",
        "กำหนดกระบวนการติดตาม CVE ของไลบรารีฝั่ง client อย่างสม่ำเสมอ"],
   retest=["เรียกไฟล์ไลบรารีจากเว็บแล้วตรวจ header เวอร์ชัน ต้องไม่พบเวอร์ชันที่หมดอายุ",
           "สแกนไลบรารีฝั่ง client ซ้ำด้วย retire.js หรือ OWASP Dependency-Check"]),
 "Cross-Domain JavaScript Source File Inclusion": dict(
   impact="สคริปต์จากโดเมนภายนอกทำงานด้วยสิทธิ์เดียวกับเว็บไซต์ สร้างความเสี่ยงจากห่วงโซ่อุปทาน "
          "และทำให้ CSP ที่จะเพิ่มในอนาคตซับซ้อนขึ้น",
   fix=["ทบทวนสคริปต์ภายนอกทุกรายการว่าจำเป็นต่อการใช้งานจริงหรือไม่",
        "self-host สคริปต์ที่จำเป็น และเพิ่ม SRI สำหรับส่วนที่ยังต้องโหลดจาก CDN",
        "บันทึกรายการโดเมนภายนอกที่อนุญาตไว้ในนโยบาย และตรวจทานเป็นระยะ"],
   retest=["grep รายการโดเมนภายนอกในหน้าแรกด้วย curl แล้วเทียบกับนโยบายที่อนุมัติ",
           "ตรวจว่าโดเมนที่เหลืออยู่ในรายการที่อนุญาตเท่านั้น"]),
 "Secure Pages Include Mixed Content": dict(
   impact="หน้าเว็บที่โหลดผ่าน HTTPS แต่ดึงทรัพยากรผ่าน http:// ทำให้ผู้ที่อยู่ในเส้นทางเครือข่ายเปลี่ยนเนื้อหา "
          "หรือแทรกข้อมูลได้ และเบราว์เซอร์จะขึ้นคำเตือนว่าไม่ปลอดภัยเต็มรูปแบบ",
   fix=["เปลี่ยน URL ของทรัพยากรเป็น https:// และติดตั้งใบรับรองที่ถูกต้องบนเซิร์ฟเวอร์ปลายทาง",
        "กำหนด Content-Security-Policy upgrade-insecure-requests เพื่อบังคับให้เบราว์เซอร์อัปเกรดคำขอ",
        "แก้ไขที่ระบบหลังบ้านให้สร้างลิงก์แบบ relative หรือ https ตั้งแต่ต้นทาง"],
   retest=["curl -s <URL> | grep -o 'http://[^\"]*' ต้องไม่เหลือ resource ที่เป็น http://",
           "ตรวจแท็บ Console ว่าไม่มีคำเตือน Mixed Content"]),
 "Strict-Transport-Security Header Not Set": dict(
   impact="ไม่มีการบังคับให้เบราว์เซอร์ใช้ HTTPS ตลอด ทำให้ผู้โจมตีในเครือข่ายเดียวกัน downgrade "
          "การเชื่อมต่อและดักอ่าน cookie หรือข้อมูลที่ส่งได้",
   fix=["ตั้งค่า Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "เริ่มจาก max-age สั้นก่อน แล้วค่อยเพิ่มเมื่อมั่นใจว่าทุก subdomain ใช้ HTTPS ได้",
        "ตรวจสอบว่าไม่มี subdomain ที่ยังให้บริการเฉพาะ HTTP ก่อนใส่ includeSubDomains"],
   retest=["curl -sI <URL> | grep -i strict-transport-security ต้องได้ max-age ตามที่กำหนด",
           "ทดสอบเรียกผ่าน http:// แล้วต้องถูก redirect ไป https:// ทุกครั้ง"]),
 "X-Content-Type-Options Header Missing": dict(
   impact="เบราว์เซอร์อาจเดาชนิดไฟล์เอง (MIME sniffing) ทำให้ไฟล์ที่ผู้ใช้อัปโหลดถูกตีความเป็น HTML หรือ "
          "สคริปต์และรันได้ ซึ่งนำไปสู่ XSS",
   fix=["ตั้งค่า X-Content-Type-Options: nosniff ในทุก response รวมถึงไฟล์ static",
        "กำหนด Content-Type ที่ถูกต้องสำหรับไฟล์ทุกชนิดที่ให้บริการ",
        "ตรวจสอบการอัปโหลดไฟล์ว่าจำกัดชนิดและตรวจเนื้อหาไฟล์ ไม่ไว้ใจนามสกุลไฟล์"],
   retest=["curl -sI <URL> | grep -i x-content-type-options ต้องได้ nosniff",
           "ตรวจไฟล์ static ทุกชนิด รวมถึงไฟล์ที่ผู้ใช้อัปโหลด"]),
 "Modern Web Application": dict(
   impact="เป็นข้อมูลเชิงบริบท ไม่ใช่ช่องโหว่ ตัวสแกนรายงานว่าเว็บไซต์เป็นแอปพลิเคชันที่เรนเดอร์ด้วย JavaScript "
          "ซึ่งมีผลต่อความครอบคลุมของการ crawl",
   fix=["ใช้เป็นข้อมูลประกอบการวางแผนสแกนครั้งถัดไป เช่น การเพิ่ม authenticated scan หรือ API scan",
        "ตรวจสอบว่าฟังก์ชันที่ทำงานด้วย JavaScript ถูกทดสอบครบถ้วน มิฉะนั้นบาง endpoint อาจไม่ถูก crawl"],
   retest=["ไม่ต้องตรวจซ้ำ เป็นข้อมูลประกอบ"]),
}

OPS = ("CSP", "Content Security Policy", "Anti-clickjacking", "Strict-Transport", "X-Content-Type",
       "Mixed Content")


def first_sentence(t, n=190):
    t = re.sub(r"\s+", " ", (t or "").strip())
    m = re.split(r"(?<=[.!?])\s", t)
    s = m[0] if m else t
    return s if len(s) <= n else s[:n - 1].rstrip() + "…"


# ---------------------------------------------------------------- build
def build(D, toc=None, evidence=None):
    rh = D.get("reportHeader", {})
    env = D["scanSummary"]["environmentDetails"]
    sd = D["scanSummary"]["scanDetails"]
    es = D.get("executiveSummary", {})
    S = D.get("scanResults", [])
    dist = {x["label"]: x["numberOfResults"] for x in es.get("resultsBySeverity", {}).get("distribution", [])}
    pctd = {x["label"]: x["percentage"] for x in es.get("resultsBySeverity", {}).get("distribution", [])}
    TOT = es.get("resultsBySeverity", {}).get("totalResults", len(S))
    sysname = rh.get("environmentName") or env.get("environmentUrl", "")
    url = env.get("environmentUrl", "")
    order = sorted(range(len(S)), key=lambda i: (SEV_ORDER.get(S[i]["results"][0]["severity"], 9), i))
    toc = toc or {}
    doc = Doc()

    # ---------- cover
    doc.p("รายงานผลการตรวจสอบช่องโหว่ความปลอดภัย", sz=16.5, bold=True, sb=0)
    doc.p("Vulnerability Assessment Scan Report", sz=16.5, bold=True, sb=2)
    doc.p(f"{sysname} ({url})", sz=15.49, sb=0, c="444444")
    doc.table([150, 333.8], [
        meta_row("หน่วยงานที่ตรวจสอบ", sysname),
        meta_row("ระบบที่ตรวจสอบ", f"{url} ({env.get('environmentType','WEB')})"),
        meta_row("ประเภทการตรวจสอบ", "Dynamic Application Security Testing (DAST) แบบ Black-box"),
        meta_row("เครื่องมือ", "Checkmarx DAST (CxDAST) ผ่านแพลตฟอร์มของ ThaiCERT"),
        meta_row("Scan ID", sd.get("scanId", "-")),
        meta_row("Environment ID", env.get("environmentId", "-")),
        meta_row("วันที่สแกน", thai_dt(sd.get("completedDate")) or "-"),
        meta_row("ระยะเวลา / หน้าที่ถูก crawl",
                 f"{sd.get('scanDurationInMinutes','-')} นาที / {sd.get('scannedPathsCount','-')} paths"),
        meta_row("โหมดการสแกน", f"{sd.get('scanMode','-')} (crawler: {sd.get('crawler','-')})"),
        meta_row("ผู้ริเริ่มการสแกน", f"{sd.get('initiatedBy','-')} ({sd.get('initiatedBySource','-')})"),
        meta_row("สถานะการสแกน", f"{sd.get('status','-')}"),
        meta_row("ระดับการเปิดเผย", "TLP:AMBER - จำกัดเฉพาะผู้ที่เกี่ยวข้องภายในและ ThaiCERT"),
    ], sb=14, header=False)
    doc.table([340, 143.8],
              [[{"t": "สารบัญ", "b": True, "sz": 12.5}, {"t": "หน้า", "b": True, "sz": 12.5, "al": "center"}]] +
              [[{"t": a, "sz": 12.5}, {"t": toc.get(a, "-"), "sz": 12.5, "al": "center"}]
               for a in ("1. บทสรุปผู้บริหาร", "2. ขอบเขตและระเบียบวิธีการตรวจสอบ",
                         "3. สรุปผลการตรวจสอบทั้งหมด", "4. รายละเอียดช่องโหว่ที่ตรวจพบ",
                         "5. แผนการแก้ไขตามลำดับความสำคัญ", "ภาคผนวก")], sb=12, header=False)
    doc.p(f"ผลการตรวจสอบโดยสรุป: พบจุดที่ต้องตรวจสอบทั้งสิ้น {TOT} รายการ จำแนกเป็นระดับสูง "
          f"{dist.get('HIGH',0)} / กลาง {dist.get('MEDIUM',0)} / ต่ำ {dist.get('LOW',0)} / "
          f"ข้อมูล {dist.get('INFO',0)} และระดับวิกฤต {dist.get('CRITICAL',0)} "
          f"เครื่องมือประเมินภาพรวมที่ระดับ {es.get('riskLabel','-')} "
          f"รายการทั้งหมดมีสถานะ {', '.join(x['label'] for x in es.get('resultsByState',{}).get('distribution',[]))} "
          "คือตรวจพบโดยเครื่องมืออัตโนมัติและยังต้องยืนยันด้วยมือก่อนสรุปว่าใช้โจมตีได้จริง", sb=14)
    doc.note("เอกสารนี้จัดชั้นเป็น TLP:AMBER ห้ามเผยแพร่ต่อสาธารณะหรือส่งต่อนอกหน่วยงานและ ThaiCERT "
             "หากต้องส่งต่อให้แจ้งผู้รับทราบข้อจำกัดเดียวกันนี้", sb=12)

    # ---------- 1. executive summary
    doc.page()
    doc.h1("1. บทสรุปผู้บริหาร", sb=0)
    doc.p(f"การตรวจสอบครั้งนี้เป็นการสแกนแบบ DAST จากภายนอก (black-box) กับระบบ {url} "
          f"เครื่องมือ crawl ได้ {sd.get('scannedPathsCount','-')} เส้นทาง ใช้เวลา "
          f"{sd.get('scanDurationInMinutes','-')} นาที ในโหมด {sd.get('scanMode','-')} "
          "ผลที่ได้จึงสะท้อนสิ่งที่มองเห็นได้จากอินเทอร์เน็ต ไม่ครอบคลุมพื้นที่หลังการเข้าสู่ระบบ "
          "หรือช่องโหว่เชิงตรรกะทางธุรกิจ")
    states = ", ".join(f"{x['label']} ({x['numberOfResults']} รายการ)"
                       for x in es.get("resultsByState", {}).get("distribution", []))
    stat = ", ".join(f"{x['label']} ({x['numberOfResults']} รายการ)"
                     for x in es.get("resultsByStatus", {}).get("distribution", []))
    doc.p(f"เครื่องมือประเมินภาพรวมที่ระดับ {es.get('riskLabel','-')} โดยพบ {TOT} รายการ "
          f"ในจำนวนนี้เป็นระดับสูง {dist.get('HIGH',0)} รายการ ระดับกลาง {dist.get('MEDIUM',0)} รายการ "
          f"ระดับต่ำ {dist.get('LOW',0)} รายการ และข้อมูลประกอบ {dist.get('INFO',0)} รายการ "
          f"สถานะการตรวจสอบของทุกรายการคือ {states or '-'} และสถานะงานคือ {stat or '-'} "
          "กล่าวคือเป็นผลจากเครื่องมือที่ยังต้องผ่านการยืนยันด้วยมือ")
    doc.h2("1.1 สรุปจำนวนรายการตามระดับความรุนแรง")
    rows = [[{"t": "ระดับความรุนแรง"}, {"t": "จำนวน"}, {"t": "สัดส่วน"}]]
    for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if not dist.get(lvl) and lvl == "CRITICAL":
            continue
        rows.append([{"t": f"{SEVTH[lvl]} ({lvl})", "c": SEV[lvl], "b": True},
                     {"t": str(dist.get(lvl, 0)), "al": "center"},
                     {"t": f"{pctd.get(lvl, 0)}%", "al": "center"}])
    rows.append([{"t": "รวม", "b": True}, {"t": str(TOT), "al": "center", "b": True},
                 {"t": "100%", "al": "center", "b": True}])
    doc.table([150, 80, 90], rows, sb=8)
    doc.h2("1.2 ประเด็นที่ควรให้ความสำคัญ")
    hi = [S[i] for i in order if S[i]["results"][0]["severity"] in ("CRITICAL", "HIGH")]
    for r in hi:
        eps_ = sorted({x["url"] + x.get("path", "") for x in r["results"]})
        doc.bullet(f"{r['title']} ({SEVTH[r['results'][0]['severity']]}) ที่ "
                   f"{', '.join(eps_[:2])}{' และอื่น ๆ' if len(eps_) > 2 else ''} "
                   f"ต้องยืนยันด้วยมือและแก้ไขก่อนรายการอื่น")
    med = [S[i]["title"] for i in order if S[i]["results"][0]["severity"] == "MEDIUM"]
    if med:
        doc.bullet(f"รายการระดับกลาง {len(med)} รายการ ส่วนใหญ่เป็นปัญหาการตั้งค่าความปลอดภัยของส่วนหัว HTTP "
                   "และการพึ่งพาไลบรารีจากบุคคลที่สาม ซึ่งแก้ไขได้ด้วยการปรับคอนฟิกและอัปเดตเวอร์ชัน")
    low = [S[i]["title"] for i in order if S[i]["results"][0]["severity"] == "LOW"]
    if low:
        doc.bullet(f"รายการระดับต่ำ {len(low)} รายการ เป็นเรื่องการตั้งค่าและความถูกต้องของเนื้อหา "
                   "ที่ปรับปรุงได้เร็ว แต่ยังเป็นพื้นที่สุดท้ายที่ผู้โจมตีใช้ประกอบการโจมตี")
    doc.note(f"ข้อจำกัดสำคัญ: รายการทั้ง {TOT} รายการยังไม่ผ่านการยืนยันด้วยมือ "
             "ตัวเลขในรายงานนี้คือผลจากเครื่องมือ ณ วันที่สแกน ควรทำ retest หลังแก้ไขทุกรายการ", sb=10)

    # ---------- 1.3 tool aggregates
    doc.page()
    doc.h2("1.3 ตารางสรุปตามที่เครื่องมือรายงาน", sb=0)
    cats = es.get("topTenCategories") or []
    if cats:
        rows = [[{"t": "หมวดหมู่ช่องโหว่"}, {"t": "วิกฤต"}, {"t": "สูง"}, {"t": "กลาง"}, {"t": "ต่ำ"}]]
        for c in cats:
            rows.append([{"t": c["label"], "sz": 12.0},
                         {"t": str(c.get("critical", 0)), "al": "center", "sz": 12.0},
                         {"t": str(c.get("high", 0)), "al": "center", "sz": 12.0},
                         {"t": str(c.get("medium", 0)), "al": "center", "sz": 12.0},
                         {"t": str(c.get("low", 0)), "al": "center", "sz": 12.0}])
        doc.table([288, 48, 40, 52, 55.8], rows, sb=6)
    urls = es.get("topTenVulnerableUrls") or []
    if urls:
        doc.p("URL ที่มีจำนวนรายการพบมากที่สุด", sb=10, sz=13.2, c=MUT)
        rows = [[{"t": "URL"}, {"t": "วิกฤต"}, {"t": "สูง"}, {"t": "กลาง"}, {"t": "ต่ำ"}]]
        for c in urls:
            rows.append([{"t": c["label"], "sz": 10.5, "mono": True},
                         {"t": str(c.get("critical", 0)), "al": "center", "sz": 11.5},
                         {"t": str(c.get("high", 0)), "al": "center", "sz": 11.5},
                         {"t": str(c.get("medium", 0)), "al": "center", "sz": 11.5},
                         {"t": str(c.get("low", 0)), "al": "center", "sz": 11.5}])
        doc.table([308, 44, 38, 46, 47.8], rows, sb=4)

    # ---------- 2. scope + 3. summary table
    doc.h1("2. ขอบเขตและระเบียบวิธีการตรวจสอบ", sb=16)
    doc.h2("2.1 ขอบเขต", sb=6)
    doc.p(f"เป้าหมายคือ {url} เครื่องมือ crawl ได้ {sd.get('scannedPathsCount','-')} เส้นทาง "
          f"โดยเริ่มสแกน {thai_dt(env.get('environmentCreationDate'))} และเสร็จสิ้น "
          f"{thai_dt(sd.get('completedDate'))} รวม {sd.get('scanDurationInMinutes','-')} นาที")
    doc.h2("2.2 ระเบียบวิธี", sb=10)
    doc.bullet("ตรวจแบบ black-box DAST ไม่มีการเข้าถึงซอร์สโค้ด ฐานข้อมูล หรือเซิร์ฟเวอร์")
    doc.bullet(f"crawl แบบ {sd.get('crawler','-')} (รัน JavaScript) เพื่อให้ครอบคลุมหน้าที่เรนเดอร์ด้วยสคริปต์")
    doc.bullet(f"โหมด {sd.get('scanMode','-')} คือสมดุลระหว่างความครอบคลุมกับความเสี่ยงที่กระทบระบบจริง")
    doc.bullet("จำแนกตาม CWE/WASC และแมปกับ OWASP Top 10, PCI, HIPAA และ WSTG ตามที่เครื่องมือรายงาน")
    doc.h2("2.3 ข้อจำกัดของการตรวจสอบ", sb=10)
    doc.bullet("ไม่ครอบคลุมพื้นที่หลังการเข้าสู่ระบบ และฟังก์ชันที่ต้องยืนยันตัวตน")
    doc.bullet("ไม่ครอบคลุมช่องโหว่เชิงตรรกะทางธุรกิจ การตรวจสอบสิทธิ์ระดับแถวข้อมูล และ API ภายใน")
    doc.bullet("ไม่ใช่การทดสอบเจาะระบบเต็มรูปแบบ ไม่มีการโจมตีแบบกำหนดเป้าหมายเฉพาะเจาะจง")
    doc.bullet("ผลจากการสแกนอัตโนมัติอาจมี false positive และ false negative ต้องยืนยันด้วยมือ")
    doc.page()
    doc.h1("3. สรุปผลการตรวจสอบทั้งหมด", sb=0)
    rows = [[{"t": "ID"}, {"t": "รายการที่ตรวจพบ"}, {"t": "ระดับ"}, {"t": "จุด"}, {"t": "CWE"}, {"t": "สถานะ"}]]
    for n, i in enumerate(order, 1):
        r = S[i]
        sev = r["results"][0]["severity"]
        rows.append([{"t": f"VA-{n:02d}", "b": True, "sz": 12.0},
                     {"t": r["title"], "sz": 12.0},
                     {"t": SEVTH[sev], "c": SEV[sev], "b": True, "al": "center", "sz": 12.0},
                     {"t": str(len(r["results"])), "al": "center", "sz": 12.0},
                     {"t": str(r.get("cwe")) if r.get("cwe", -1) > 0 else "-", "al": "center", "sz": 12.0},
                     {"t": r["results"][0]["state"], "al": "center", "sz": 11.5}])
    doc.table([40, 200, 48, 34, 40, 121.8], rows, sb=8)
    doc.p("ตารางข้างต้นเรียงตามระดับความรุนแรง รายละเอียดของแต่ละรายการอยู่ในหัวข้อ 4", sb=6, sz=13.2, c=MUT)

    # ---------- 4. findings
    doc.h1("4. รายละเอียดช่องโหว่ที่ตรวจพบ", sb=16)
    doc.p("แต่ละรายการประกอบด้วยข้อมูลระบุตัวตน ระดับความรุนแรง มาตรฐานอ้างอิง จุดที่ตรวจพบ หลักฐาน "
          "ผลกระทบ และแนวทางแก้ไข โดยเรียงจากระดับความรุนแรงมากไปน้อย", sb=6)
    for n, i in enumerate(order, 1):
        r = S[i]
        sev = r["results"][0]["severity"]
        lib = LIB.get(r["title"])
        doc.page()
        doc.h1(f"4.{n} VA-{n:02d}  {r['title']}", sb=0)
        doc.table([150, 333.8], [
            [{"t": "ระดับความรุนแรง", "b": True, "sz": 13.2},
             {"t": f"{SEVTH[sev]} ({sev})", "c": SEV[sev], "b": True, "sz": 13.2}],
            meta_row("มาตรฐานอ้างอิง", f"CWE-{r.get('cwe','-')} / WASC-{r.get('wascId','-')}"),
            meta_row("จำนวนจุดที่พบ", f"{len(r['results'])} URL"),
            meta_row("สถานะ", f"{r['results'][0]['state']} ({r['results'][0]['status']})"),
            meta_row("คำอธิบายจากเครื่องมือ", first_sentence(r.get("description")) or "-", sz=12.0),
        ], sb=6, header=False)
        doc.h2("จุดที่ตรวจพบ", sb=8)
        seen, er = set(), []
        for x in r["results"]:
            k = (x["method"], x["url"] + x.get("path", ""))
            if k in seen:
                continue
            seen.add(k)
            er.append((x["method"], x["url"] + x.get("path", ""), x.get("evidence", "")))
        has_ev = any((e or "").strip() for _, _, e in er)
        if has_ev:
            rows = [[{"t": "Method", "al": "center"}, {"t": "URL / path"}, {"t": "หลักฐาน (บางส่วน)"}]]
            for m, u, ev in er:
                ev = (ev or "").replace("\n", " ").strip()
                rows.append([{"t": m, "al": "center", "sz": 12.0},
                             {"t": u, "sz": 11.5, "mono": True},
                             {"t": ev[:62] + ("..." if len(ev) > 62 else ""), "sz": 11.0, "mono": True}])
            doc.table([50, 225, 208.8], rows, sb=4)
        else:
            rows = [[{"t": "Method", "al": "center"}, {"t": "URL / path"}]]
            for m, u, ev in er:
                rows.append([{"t": m, "al": "center", "sz": 12.0},
                             {"t": u, "sz": 11.5, "mono": True}])
            doc.table([50, 433.8], rows, sb=4)
        doc.h2("ผลกระทบ", sb=10)
        doc.p(lib["impact"] if lib else
              (first_sentence(r.get("description"), 600) or "เครื่องมือไม่ได้ให้คำอธิบายเพิ่มเติม"))
        doc.h2("แนวทางแก้ไข", sb=10)
        fix = lib["fix"] if lib else [x for x in re.split(r"\n+", (r.get("resolution") or "")) if x.strip()][:6]
        for x in fix:
            doc.bullet(x.rstrip("."))
        doc.h2("การตรวจสอบซ้ำ (retest)", sb=10)
        for x in (lib["retest"] if lib else ["retest ด้วย DAST ที่ endpoint เดิมหลังแก้ไข"]):
            doc.bullet(x)

    # ---------- 5. roadmap
    doc.page()
    doc.h1("5. แผนการแก้ไขตามลำดับความสำคัญ", sb=0)
    doc.p("ลำดับด้านล่างอิงจากระดับความรุนแรงที่เครื่องมือรายงาน รายการที่ใช้เวลาน้อยแต่ลดพื้นผิวโจมตีได้มาก "
          "ควรทำก่อนแม้จะมีระดับต่ำกว่า", sb=6)
    rows = [[{"t": "ระยะเวลา"}, {"t": "รายการ"}, {"t": "งานที่ต้องทำ"}, {"t": "ผู้รับผิดชอบหลัก"}]]
    for n, i in enumerate(order, 1):
        r = S[i]
        sev = r["results"][0]["severity"]
        when = "เร่งด่วน 0-7 วัน" if sev in ("CRITICAL", "HIGH") else (
            "สั้น 1-4 สัปดาห์" if sev == "MEDIUM" else "กลาง 1-3 เดือน")
        col = {"เร่งด่วน": "C00000", "สั้น": "E07B00", "กลาง": "2E6DA4"}[when.split()[0]]
        lib = LIB.get(r["title"])
        task = (lib["fix"][0] if lib else first_sentence(r.get("resolution"), 110)).rstrip(".")
        owner = "ทีมดูแลระบบ/ops" if any(k in r["title"] for k in OPS) else "ทีมพัฒนาเว็บ"
        if r["title"] == "Modern Web Application":
            owner = "ทีมความปลอดภัย"
        rows.append([{"t": when, "c": col, "b": True, "sz": 12.0},
                     {"t": f"VA-{n:02d}", "b": True, "sz": 12.0},
                     {"t": task, "sz": 12.0}, {"t": owner, "sz": 12.0}])
    doc.table([92, 46, 268, 77.8], rows, sb=8)
    doc.note("การปิดรายการควรมีหลักฐานประกอบ (commit, ค่าคอนฟิกก่อน-หลัง, ผล retest) "
             "และควรสแกนซ้ำด้วยโหมดเดียวกันเพื่อให้เทียบผลได้", sb=10)

    # ---------- appendix
    doc.page()
    doc.h1("ภาคผนวก ก. พารามิเตอร์การสแกน", sb=0)
    doc.table([150, 333.8], [
        meta_row("Scan ID", sd.get("scanId", "-")),
        meta_row("Environment ID", env.get("environmentId", "-")),
        meta_row("URL เป้าหมาย", url),
        meta_row("ประเภท environment", env.get("environmentType", "-")),
        meta_row("วันที่สร้าง environment", thai_dt(env.get("environmentCreationDate"), False)),
        meta_row("สแกนล่าสุด", thai_dt(env.get("lastScanTime"))),
        meta_row("เสร็จสิ้นการสแกน", thai_dt(sd.get("completedDate"))),
        meta_row("ระยะเวลา", f"{sd.get('scanDurationInMinutes','-')} นาที"),
        meta_row("จำนวน path ที่ crawl", str(sd.get("scannedPathsCount", "-"))),
        meta_row("โหมด / crawler", f"{sd.get('scanMode','-')} / {sd.get('crawler','-')}"),
        meta_row("สถานะ", sd.get("status", "-")),
        meta_row("จัดกลุ่มผลตาม", env.get("groupedBy", "-")),
        meta_row("Report ID", D.get("reportId", "-")),
    ], sb=8, header=False)
    comp = D.get("compliance") or []
    if comp:
        doc.page()
        doc.h1("ภาคผนวก ข. การแมปกับมาตรฐานและกรอบอ้างอิง", sb=0)
        doc.p("รายการด้านล่างคือการแมปที่เครื่องมือรายงานไว้ในผลสแกน", sb=4)
        rows = [[{"t": "มาตรฐาน / กรอบอ้างอิง"}, {"t": "รายการที่ถูกแมป (จำนวน)"}]]
        for c in comp:
            vul = ", ".join(v["label"] for v in c.get("vulnerabilities", []))
            rows.append([{"t": c.get("name", "-"), "b": True, "sz": 11.0},
                         {"t": vul or "-", "sz": 10.5}])
        doc.table([120, 363.8], rows, sb=8)
    doc.h1("ภาคผนวก ค. ข้อจำกัดความรับผิดชอบ", sb=16)
    doc.p("รายงานนี้จัดทำจากผลการสแกนอัตโนมัติของเครื่องมือ CxDAST ผ่านแพลตฟอร์ม ThaiCERT ณ วันที่ระบุ "
          "ผลลัพธ์อาจเปลี่ยนแปลงได้เมื่อระบบมีการแก้ไขหรือปรับโครงสร้าง การระบุว่าเป็นช่องโหว่หรือไม่ "
          "ต้องผ่านการยืนยันด้วยมือและ retest ทุกครั้ง รายงานนี้ไม่ใช่การรับรองความปลอดภัยของระบบ "
          "และไม่ใช่ผลการทดสอบเจาะระบบเต็มรูปแบบ")

    # ---------- optional evidence annex
    if evidence:
        doc.page()
        doc.h1("ภาคผนวก ง. ผลการตรวจทานเพิ่มเติม (ไม่อยู่ในข้อมูลสแกน)", sb=0)
        if evidence.get("intro"):
            doc.p(evidence["intro"])
        if evidence.get("rows"):
            rows = [[{"t": "ข้อ"}, {"t": "รายการ"}, {"t": "ผลการตรวจทาน"}]]
            for key, title, res, col in evidence["rows"]:
                rows.append([{"t": key, "b": True, "sz": 12.0}, {"t": title, "sz": 12.0},
                             {"t": res, "c": col, "sz": 12.0}])
            doc.table([46, 190, 247.8], rows, sb=6)
        for b in evidence.get("blocks", []):
            doc.h2(b["title"], sb=12)
            doc.code(b.get("cmd", ""), b["lines"], note=b.get("note", ""), hl=b.get("hl"), sb=4)
        if evidence.get("note"):
            doc.note(evidence["note"], sb=10)

    return doc.pages + ([doc.cur] if doc.cur else [])


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return
    src, outdir = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    rest = [a for a in sys.argv[3:] if not a.startswith("--")]
    no_render = "--no-render" in sys.argv
    ev = json.load(open(rest[0])) if rest else None
    D = json.load(open(src))
    os.makedirs(outdir, exist_ok=True)
    name = (D.get("reportHeader", {}).get("environmentName") or "report").replace(" ", "_")
    out_name = f"VA_Scan_Report_{name}.docx"
    meta = dict(page_w=595.3, page_h=841.9, ml=56.7, mr=42.2, mt=81.7, mb=47.0,
                txt_l=5.7, txt_w=484.7, header_text="ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ",
                footer_left="{page} | Page", footer_right="TLP : AMBER", tlp_color="FFC000",
                badge_xy=[482.2, 28.5], badge_wh=[70.6, 26.3], out_name=out_name)
    layout_path = os.path.join(outdir, "layout.json")

    def write(pages):
        json.dump(dict(meta=meta, pages=pages), open(layout_path, "w"), ensure_ascii=False, indent=1)

    pages = build(D, evidence=ev)
    write(pages)
    print(f"pass 1: {len(pages)} pages")
    if no_render:
        return
    subprocess.run([sys.executable, os.path.join(HERE, "build.py"), layout_path], check=True)
    pdf = os.path.join(outdir, os.path.splitext(out_name)[0] + ".pdf")
    if os.path.exists(pdf):
        os.remove(pdf)
    subprocess.run(["soffice", "--headless", "--convert-to", "pdf",
                    os.path.join(outdir, out_name), "--outdir", outdir],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # second pass: real page numbers in the TOC
    import pymupdf
    doc = pymupdf.open(pdf)
    keys = {"1. บทสรุปผู้บริหาร": "1. บทสรุปผู้บริหาร",
            "2. ขอบเขตและระเบียบวิธีการตรวจสอบ": "2. ขอบเขตและระเบียบวิธีการตรวจสอบ",
            "3. สรุปผลการตรวจสอบทั้งหมด": "3. สรุปผลการตรวจสอบทั้งหมด",
            "4. รายละเอียดช่องโหว่ที่ตรวจพบ": "4. รายละเอียดช่องโหว่ที่ตรวจพบ",
            "5. แผนการแก้ไขตามลำดับความสำคัญ": "5. แผนการแก้ไขตามลำดับความสำคัญ",
            "ภาคผนวก": "ภาคผนวก ก. พารามิเตอร์การสแกน"}
    toc = {}
    for label, needle in keys.items():
        for i in range(2, len(doc) + 1):          # page 1 is the cover and repeats the TOC
            if needle in doc[i - 1].get_text():
                toc[label] = str(i)
                break
    if toc:
        write(build(D, toc=toc, evidence=ev))
        subprocess.run([sys.executable, os.path.join(HERE, "build.py"), layout_path], check=True)
        os.remove(pdf)
        subprocess.run(["soffice", "--headless", "--convert-to", "pdf",
                        os.path.join(outdir, out_name), "--outdir", outdir],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("pass 2: TOC", toc)
    print("docx:", os.path.join(outdir, out_name))


if __name__ == "__main__":
    main()
