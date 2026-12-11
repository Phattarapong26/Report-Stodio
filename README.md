# va-report (Rust)

CxDAST / DAST scan JSON → รายงาน VA ภาษาไทยพร้อมใช้ (`.docx` + `.pdf`) หน้าตาแบบ สกมช. ฟอนต์ TH SarabunPSK ทั้งเล่ม

ระบบทำสามอย่างที่ skill Python ทำไม่ได้:

1. **Knowledge map** — ดึงข้อมูลจาก adapter 6 ตัวเก็บลง SQLite แล้วแมปกับ finding แต่ละรายการ
2. **Grounding** — แปลง finding ที่มีแค่ CWE กับ URL ให้เป็นชุดข้อเท็จจริงปิด (KEV / CVE / OSV / VEX)
3. **LLM polish** — ให้ Qwen ที่รันในเครื่องเขียน Impact/Resolution ภาษาไทยจากข้อเท็จจริงนั้น พร้อมตัวตรวจที่ปฏิเสธข้อความที่อ้างข้อมูลนอกรายการ

มีสองทางเรียกใช้ที่ใช้ไปป์ไลน์เดียวกัน: CLI และหน้าเว็บ (`serve`)

```
scan.json ──parse──> findings ──grounding──> facts ──LLM──> ไทยที่ตรวจแล้ว ──vendor──> docx + pdf
                                    ▲
                          kb.sqlite (6 adapters)
```

## ติดตั้ง

```bash
unzip va-report-rs.zip && cd va-rs
./install.sh                   # ฟอนต์ + ตรวจเครื่องมือ
# หรือ
cargo build --release
```

`install.sh` ติดตั้ง `vendor/fonts/*.ttf` ลง `~/.local/share/fonts` และเขียน fontconfig alias
ให้ `TH SarabunPSK` (ชื่อที่เอกสารเรียก) ชี้ไปที่ไฟล์ PSK จริง — ตัวไบนารีก็ทำเองทุกครั้งที่รัน
ถ้าไม่ต้องการ alias ที่ระบบ ตั้ง `VA_NO_FONT_SETUP=1`

ต้องมี `python3` และ `soffice` (LibreOffice) สำหรับขั้น layout, `fc-cache` สำหรับฟอนต์
ไบนารีที่แนบเป็น Linux x86_64

## หน้าบ้าน

```bash
./target/release/va-report serve               # http://127.0.0.1:8787
./target/release/va-report serve --addr 0.0.0.0:8787
```

- **นำเข้า**: ลากไฟล์ JSON มาวาง เลือกเทมเพลต ใส่วันที่ยินยอม และวาง `evidence.json` ได้
- **ผลลัพธ์**: ตาราง finding พร้อมระดับความเสี่ยง แหล่งข้อความ (`llm:…` / `template`) และสถานะหลักฐาน
  กดแต่ละแถวเพื่อดูผลกระทบ/แนวทางแก้ไข/CWE/KEV/CVE
- **export**: ปุ่มดาวน์โหลด `.docx`, `.pdf` และ `enrichment.json` ของงานนั้น

งานแต่ละครั้งแยกโฟลเดอร์ใต้ `--out` (`job-<millis>/`) เก็บ `scan.json`, `enrichment.json`,
`evidence.json` และไฟล์รายงานที่ผลิต ตรวจย้อนได้ทั้งหมด

API ที่หน้าเว็บใช้ (เรียกจากสคริปต์ก็ได้):

| method | path | |
|---|---|---|
| POST | `/api/run` | body `{scan, style, consent, evidence, llm}` → `{id}` |
| GET | `/api/job/<id>` | สถานะ + findings |
| GET | `/api/job/<id>/docx\|pdf\|enrichment` | ดาวน์โหลด |
| GET | `/api/jobs` | งานทั้งหมด |

ไม่มี authentication — bind `127.0.0.1` ไว้ตามค่าเริ่มต้น ถ้าเปิดวงกว้างต้องมี reverse proxy กั้นเอง

## ใช้งานผ่าน CLI

```bash
./target/release/va-report kb sync --only cisa-kev,nvd,osv
./target/release/va-report map scan.json
VA_LLM_URL=http://127.0.0.1:8080/v1 VA_LLM_MODEL=qwen2.5-7b-instruct \
./target/release/va-report build scan.json --out va_out \
  --consent-date "5 พฤศจิกายน พ.ศ. 2569"
```

| option | ความหมาย |
|---|---|
| `--style ncsa\|aeon` | `ncsa` (ค่าเริ่มต้น) = เทมเพลต สกมช. / `aeon` = TLP:AMBER เดิม |
| `--evidence FILE` | หลักฐาน response แนบเป็นไฟล์แยก ไม่ปนกับข้อมูลสแกน |
| `--offline` | ห้ามแตะเน็ต ใช้แค่ที่อยู่ใน kb |
| `--no-llm` | ข้าม LLM ใช้ template |
| `--dry-run` | เขียน `enrichment.json` แต่ไม่ render |
| `--consent-date` | วันที่ยินยอมให้ทดสอบ (JSON ไม่มีฟิลด์นี้) |
| `--scan-from/--scan-to` | ช่วงวันที่สแกน เมื่อรายงานครอบหลายรอบ |
| `--no-pdf` | ออกเฉพาะ docx |

## ฟอนต์

ทุก run ในเอกสารถูกบังคับเป็น `TH SarabunPSK` พร้อมขนาดชัดเจน (`enforce_fonts()` ใน renderer)
ไม่พึ่งการสืบทอดจาก style เพราะบางโปรแกรมอ่านเฉพาะ `w:rFonts` แล้วตกไปใช้ฟอนต์อื่น
ตรวจแล้ว: 809/809 runs, PDF ฝังเฉพาะ `THSarabunPSK-Regular/Bold`

ถ้าฟอนต์ในเครื่องยังเป็นตัวอื่น `doctor` จะฟ้องทันที:

```
fonts: vendor/fonts
  4 bundled ttf | fc-match TH SarabunPSK -> THSarabunPSK-Regular.ttf: "TH Sarabun PSK" "Regular"
```

## Adapter 6 ตัว

เปิด/ปิดด้วย `VA_KB_ENABLE` (ค่าเริ่มต้น `cisa-kev,nvd`) ทุกตัวชี้ URL ผ่าน env ได้

| adapter | ค่าใช้จ่าย | ค่าเริ่มต้น | ให้อะไรกับ finding |
|---|---|---|---|
| `cisa-kev` | ฟรี | เปิด | CVE ที่ถูกใช้โจมตีจริง แมปด้วย CWE |
| `nvd` | ฟรี | เปิด | CVSS, CWE, คำอธิบาย |
| `cvelistv5` | ฟรี | ปิด | CVE จาก CNA + CISA Vulnrichment |
| `osv` | ฟรี | ปิด | advisory ของไลบรารี (jquery 2.1.1 → 4 CVE) |
| `csaf` | ฟรี | ปิด | advisory + VEX `not_affected` |
| `vulncheck` | เสียเงิน | ปิด | KEV ที่กว้างและเร็วกว่า |

## หลักฐานและไฮไลต์

CxDAST export **ไม่มี request/response** — occurrence มีแค่ `method`, `url`, `path`, `attack`
(รหัสเพย์โหลด เช่น `283-2`) และ `evidence` (ข้อความสั้น) ช่อง `evidence` ว่างสำหรับ
SQL Injection, CSP, clickjacking, HSTS และ X-Content-Type-Options ในไฟล์ตัวอย่าง

ระบบจึงทำสองอย่างแยกกัน:

1. **แถว Evidence ในทุกการ์ด** แสดงข้อความที่เครื่องมือบันทึกไว้จริง และถ้าไม่มีจะขึ้นแดงว่า
   "ไฟล์ผลสแกนไม่มีข้อมูล request/response … ยังยืนยันด้วยหลักฐานไม่ได้" ไม่มีการสร้างขึ้นเอง
2. **แถบเหลือง (FFE84D)** ไฮไลต์ *referent* ที่รายการนั้นอ้างถึง โดยตัดจากข้อความตรงตัว:
   ค่าของ `src=` / `href=` / `action=` ถ้ามี ไม่งั้นใช้ค่าที่อยู่ในเครื่องหมายคำพูด ถ้าไม่มีเลยคือชื่อไฟล์
   (`referent()` ใน `make_ncsa_report.py`) — ไม่มี keyword list และไม่มีการตีความว่าคำไหนสำคัญ

ถ้าต้องการหลักฐานจริง ให้วาง `evidence.json` (`{"<ชื่อ finding>": {"note":…, "lines":[…], "highlight":[…]}}`)
ไฮไลต์ในไฟล์นั้นใช้การจับ substring ตรงตัวเหมือนกัน

> หมายเหตุเรื่องเทคนิคเรขาคณิต: การลอกตำแหน่งไฮไลต์จาก filled rect สี #FFE84D ใน PDF
> (±0.02/0.03/0.05 ต่อ channel, ขยาย 1pt, ทดสอบจุดกึ่งกลาง span) ใช้กับกรณี **แปลง PDF ที่มี
> ไฮไลต์อยู่แล้วกลับเป็น docx** ซึ่งไม่รู้ offset ของตัวอักษร อยู่ใน skill `amber-pdf-to-docx`
> ส่วนระบบนี้เป็นผู้สร้างเอกสารเอง จึงรู้ตำแหน่งตัวอักษรตั้งแต่ต้น การจับ substring ตรงตัว
> ให้ผลแบบ binary เหมือนกัน (ทับทั้ง span หรือไม่ทับเลย) โดยไม่ต้องใช้เรขาคณิต

## LLM และการกันข้อความหลุด

`llm::validate` ปฏิเสธผลลัพธ์ถ้า:

- Impact/Resolution ไม่ใช่ภาษาไทย หรือความยาวออกนอกช่วง
- มี markdown (`**`, `#`, backtick)
- **อ้าง CVE ที่ไม่อยู่ในชุดข้อเท็จจริง**
- จำนวนข้อแนะนำน้อยกว่า 3 หรือมากกว่า 8

ถ้าถูกปฏิเสธหรือ endpoint ล่ม ระบบ fallback เป็น template แล้วพิมพ์เหตุผลออกทาง stderr

## โครงสร้าง

```
src/model.rs       CxDAST JSON (serde)
src/kb.rs          SQLite: kev / cve / osv / vex / meta
src/adapters.rs    adapter 6 ตัว + registry + VA_KB_ENABLE
src/grounding.rs   finding → ชุดข้อเท็จจริง + prompt block + รายการ CVE ที่อนุญาต
src/llm.rs         client + prompt + validate + template fallback
src/pipeline.rs    ไปป์ไลน์เดียวที่ CLI และเว็บเรียกใช้ + ensure_fonts()
src/render.rs      enrichment.json → vendor/scripts → docx/pdf
src/web.rs         HTTP server (std only) + jobs
src/ui.html        หน้าเว็บ (TH SarabunPSK 16px, @font-face จาก /fonts/)
src/main.rs        CLI: serve / build / map / kb / doctor
vendor/scripts     renderer (ชุดเดียวกับ skill va-scan-report)
vendor/assets      โลโก้ ปก th_library.json
vendor/fonts       THSarabunPSK Regular/Bold/Italic/BoldItalic
tests/fake_qwen.py endpoint ปลอม 3 โหมด
```

## ทดสอบ

```bash
cargo test                                   # 6 เทสต์ของ validator
python3 tests/fake_qwen.py 8099 &            # MODE=good|evil|bad
VA_LLM_URL=http://127.0.0.1:8099/v1 ./target/release/va-report build scan.json --out /tmp/o
./target/release/va-report serve &           # แล้วเปิด http://127.0.0.1:8787
```

## ข้อจำกัด

- ไบนารีที่แนบเป็น Linux x86_64; `--enrich` มีผลกับ `--style ncsa` เท่านั้น
- `csaf` ต้องชี้ `VA_CSAF_URL` ไปที่ index ที่ชี้ไฟล์ advisory ตรง ๆ
- KEV แมปด้วย CWE: หมวดแคบ (89/79/352) ถือเป็นหลักฐานตรง หมวดกว้าง (693/1021/345/829) ถือเป็นบริบท
- รายงานยังต้องมีคนตรวจก่อนส่ง และการยืนยันช่องโหว่ต้องมาจากการทดสอบที่มี authorization
