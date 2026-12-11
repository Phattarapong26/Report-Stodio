#!/usr/bin/env python3
"""CxDAST scan JSON -> Thai VA report in the NCSA (สกมช.) house style.

    make_ncsa_report.py scan.json outdir [--org "ชื่อหน่วยงาน"] [--consent-date "5 พฤศจิกายน พ.ศ. 2569"]
                                         [--scan-from "16 พฤศจิกายน 2569"] [--scan-to "4 ธันวาคม 2569"]
                                         [--evidence evidence.json] [--no-pdf]

Every number, URL, severity and sentence about a finding is read from the JSON.
The few facts the JSON cannot know (consent date, scan window) come from flags and
are left out of the text when not supplied.
"""
import argparse, copy, glob, io, json, os, re, subprocess, sys
from datetime import datetime, timezone, timedelta

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ROW_HEIGHT_RULE
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_TAB_ALIGNMENT, WD_TAB_LEADER, WD_LINE_SPACING
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import qn, nsdecls
from docx.shared import Pt, Cm, RGBColor, Emu, Inches

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(os.path.dirname(HERE), "assets")

FONT = "TH SarabunPSK"          # falls back to TH Sarabun New when rendering on Linux
FONT_FALLBACK = "TH SarabunPSK"   # the report is PSK only; no substitute font
RED_TXT = "EE0000"
SEV_FILL = {"HIGH": "FF0000", "CRITICAL": "C00000", "MEDIUM": "FFC000", "LOW": "92D050", "INFO": "BDD7EE"}
SEV_EN = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Info"}
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
LINE_PT = 20.9
FOOTER_TEXT = "กิจกรรมการจัดตั้งห้องปฏิบัติการความมั่นคงปลอดภัยไซเบอร์ (Cyber Security Lab)"
CLASSIFICATION = "ลับมาก"
TH_MONTHS = ["", "มกราคม", "กุมภาพันธ์", "มีนาคม", "เมษายน", "พฤษภาคม", "มิถุนายน", "กรกฎาคม",
             "สิงหาคม", "กันยายน", "ตุลาคม", "พฤศจิกายน", "ธันวาคม"]
TH_DIGITS = str.maketrans("0123456789", "๐๑๒๓๔๕๖๗๘๙")


# ------------------------------------------------------------------ low-level helpers
def rfonts(rPr, name=FONT):
    rf = rPr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts")
        rPr.insert(0, rf)
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rf.set(qn(a), name)


def run(p, text, sz=16, bold=False, color=None, font=FONT, italic=False, shade=None):
    r = p.add_run(text)
    r.font.size = Pt(sz)
    r.font.bold = bold
    r.font.italic = italic
    rPr = r._element.get_or_add_rPr()
    rfonts(rPr, font)
    szcs = OxmlElement("w:szCs")
    szcs.set(qn("w:val"), str(int(sz * 2)))
    rPr.append(szcs)
    if bold:
        bcs = OxmlElement("w:bCs")
        rPr.append(bcs)
    if color:
        r.font.color.rgb = RGBColor.from_string(color)
    if shade:
        sh = OxmlElement("w:shd")
        sh.set(qn("w:val"), "clear")
        sh.set(qn("w:color"), "auto")
        sh.set(qn("w:fill"), shade)
        rPr.append(sh)
    return r


def fmt(p, before=0, after=0, line=None, align=None, left=None, first=None, keep_next=False, keep_lines=False):
    pf = p.paragraph_format
    pf.space_before = Pt(before)
    pf.space_after = Pt(after)
    if line:
        # template uses a fixed ~21pt pitch for 16pt text; "line" is a multiplier of that
        pf.line_spacing_rule = WD_LINE_SPACING.EXACTLY
        pf.line_spacing = Pt(LINE_PT * line)
    if align is not None:
        p.alignment = align
    if left is not None:
        pf.left_indent = Pt(left)
    if first is not None:
        pf.first_line_indent = Pt(first)
    pf.keep_with_next = keep_next
    pf.keep_together = keep_lines
    return p


def shade(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr()
    for old in tcPr.findall(qn("w:shd")):
        tcPr.remove(old)
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:color"), "auto")
    sh.set(qn("w:fill"), fill)
    tcPr.append(sh)
    _order_tcpr(tcPr)


TCPR_ORDER = ["cnfStyle", "tcW", "gridSpan", "hMerge", "vMerge", "tcBorders", "shd", "noWrap", "tcMar",
              "textDirection", "tcFitText", "vAlign", "hideMark"]


def _order_tcpr(tcPr):
    kids = list(tcPr)
    kids.sort(key=lambda e: TCPR_ORDER.index(e.tag.split('}')[1]) if e.tag.split('}')[1] in TCPR_ORDER else 99)
    for k in kids:
        tcPr.remove(k)
    for k in kids:
        tcPr.append(k)


def valign(cell, v="center"):
    tcPr = cell._tc.get_or_add_tcPr()
    for old in tcPr.findall(qn("w:vAlign")):
        tcPr.remove(old)
    va = OxmlElement("w:vAlign")
    va.set(qn("w:val"), v)
    tcPr.append(va)
    _order_tcpr(tcPr)


def cell_mar(cell, top=0, left=100, bottom=0, right=100):
    tcPr = cell._tc.get_or_add_tcPr()
    for old in tcPr.findall(qn("w:tcMar")):
        tcPr.remove(old)
    m = OxmlElement("w:tcMar")
    for k, v in (("top", top), ("left", left), ("bottom", bottom), ("right", right)):
        e = OxmlElement(f"w:{k}")
        e.set(qn("w:w"), str(v))
        e.set(qn("w:type"), "dxa")
        m.append(e)
    tcPr.append(m)
    _order_tcpr(tcPr)


def table_borders(tbl, sz=4, color="000000", inside=True):
    tblPr = tbl._tbl.tblPr
    for old in tblPr.findall(qn("w:tblBorders")):
        tblPr.remove(old)
    b = OxmlElement("w:tblBorders")
    for e in ("top", "left", "bottom", "right") + (("insideH", "insideV") if inside else ()):
        el = OxmlElement(f"w:{e}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), str(sz))
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        b.append(el)
    # schema order: tblStyle tblpPr tblOverlap bidiVisual tblStyleRowBandSize tblStyleColBandSize tblW jc
    #               tblCellSpacing tblInd tblBorders shd tblLayout tblCellMar tblLook
    anchor = None
    for tag in ("w:shd", "w:tblLayout", "w:tblCellMar", "w:tblLook"):
        anchor = tblPr.find(qn(tag))
        if anchor is not None:
            break
    if anchor is not None:
        anchor.addprevious(b)
    else:
        tblPr.append(b)


def fixed_layout(tbl, widths_pt):
    tbl.autofit = False
    tblPr = tbl._tbl.tblPr
    lay = tblPr.find(qn("w:tblLayout"))
    if lay is None:
        lay = OxmlElement("w:tblLayout")
        look = tblPr.find(qn("w:tblLook"))
        (look.addprevious(lay) if look is not None else tblPr.append(lay))
    lay.set(qn("w:type"), "fixed")
    tw = tblPr.find(qn("w:tblW"))
    if tw is None:
        tw = OxmlElement("w:tblW")
        tblPr.insert(1, tw)
    tw.set(qn("w:type"), "dxa")
    tw.set(qn("w:w"), str(int(sum(widths_pt) * 20)))
    grid = tbl._tbl.tblGrid
    for gc, w in zip(grid.findall(qn("w:gridCol")), widths_pt):
        gc.set(qn("w:w"), str(int(w * 20)))
    for row in tbl.rows:
        for c, w in zip(row.cells, widths_pt):
            c.width = Pt(w)


def row_cant_split(row):
    trPr = row._tr.get_or_add_trPr()
    e = OxmlElement("w:cantSplit")
    trPr.append(e)


def repeat_header(row):
    trPr = row._tr.get_or_add_trPr()
    e = OxmlElement("w:tblHeader")
    trPr.append(e)


def clear(cell):
    p = cell.paragraphs[0]
    for r in list(p.runs):
        r._element.getparent().remove(r._element)
    return p


def cell_text(cell, text, sz=16, bold=False, color=None, align=None, line=1.0, after=0, font=FONT):
    p = clear(cell)
    fmt(p, 0, after, line, align)
    run(p, text, sz, bold, color, font)
    return p


def add_field(p, instr, sz=10, color=None, bold=False):
    def _r():
        r = p.add_run()
        r.font.size = Pt(sz)
        rPr = r._element.get_or_add_rPr()
        rfonts(rPr)
        if color:
            r.font.color.rgb = RGBColor.from_string(color)
        return r
    r1 = _r(); fc = OxmlElement("w:fldChar"); fc.set(qn("w:fldCharType"), "begin"); r1._element.append(fc)
    r2 = _r(); it = OxmlElement("w:instrText"); it.set(qn("xml:space"), "preserve"); it.text = f" {instr} "; r2._element.append(it)
    r3 = _r(); fc = OxmlElement("w:fldChar"); fc.set(qn("w:fldCharType"), "separate"); r3._element.append(fc)
    r4 = _r(); t = OxmlElement("w:t"); t.text = "1"; r4._element.append(t)
    r5 = _r(); fc = OxmlElement("w:fldChar"); fc.set(qn("w:fldCharType"), "end"); r5._element.append(fc)


def page_border_bottom(p, sz=18, color="000000"):
    pPr = p._p.get_or_add_pPr()
    bd = OxmlElement("w:pBdr")
    b = OxmlElement("w:bottom")
    b.set(qn("w:val"), "single"); b.set(qn("w:sz"), str(sz)); b.set(qn("w:space"), "1"); b.set(qn("w:color"), color)
    bd.append(b)
    # pBdr must come before shd/tabs/spacing/ind/jc
    anchor = None
    for tag in ("w:shd", "w:tabs", "w:spacing", "w:ind", "w:jc", "w:rPr"):
        anchor = pPr.find(qn(tag))
        if anchor is not None:
            break
    (anchor.addprevious(bd) if anchor is not None else pPr.append(bd))


def load_library():
    try:
        return json.load(open(os.path.join(ASSETS, "th_library.json"), encoding="utf-8"))
    except Exception:
        return {}


# ------------------------------------------------------------------ data layer (JSON only)
def th_date(dt, with_time=False):
    dt = dt.astimezone(timezone(timedelta(hours=7)))
    s = f"{dt.day} {TH_MONTHS[dt.month]} {dt.year + 543}"
    return s + (f" เวลา {dt:%H:%M} น." if with_time else "")


def parse_ts(s):
    s = re.sub(r"(\.\d{6})\d+", r"\1", s.replace("Z", "+00:00"))
    return datetime.fromisoformat(s)


class Scan:
    def __init__(self, path):
        d = json.load(open(path, encoding="utf-8"))
        self.raw = d
        self.org = d["reportHeader"]["environmentName"]
        env = d["scanSummary"]["environmentDetails"]
        sd = d["scanSummary"]["scanDetails"]
        self.url = env["environmentUrl"]
        self.env_id = env["environmentId"]
        self.scan_id = sd["scanId"]
        self.paths = sd["scannedPathsCount"]
        self.minutes = sd["scanDurationInMinutes"]
        self.mode = sd["scanMode"]
        self.completed = parse_ts(sd["completedDate"])
        self.started = self.completed - timedelta(minutes=self.minutes)
        self.created = parse_ts(d["reportHeader"]["createdAt"])
        self.findings = []
        for r in d["scanResults"]:
            sev = r["results"][0]["severity"].upper()
            urls, seen = [], set()
            for x in r["results"]:
                u = (x["url"].rstrip("/") + x.get("path", "")) if x.get("path") else x["url"]
                if u not in seen:
                    seen.add(u)
                    urls.append(u)
            self.findings.append(dict(title=r["title"], sev=sev, desc=r["description"].strip(),
                                      res=r["resolution"].strip(), cwe=r.get("cwe"), wasc=r.get("wascId"),
                                      urls=urls, n=len(r["results"]), results=r["results"]))
        order = {s: i for i, s in enumerate(SEV_ORDER)}
        self.findings.sort(key=lambda f: order.get(f["sev"], 9))
        self.dist = {x["label"].upper(): x["numberOfResults"]
                     for x in d["executiveSummary"]["resultsBySeverity"]["distribution"]}
        self.total = d["executiveSummary"]["resultsBySeverity"]["totalResults"]
        self.owasp = {}
        for c in d.get("compliance", []):
            if c["name"] == "OWASP_2021":
                self.owasp = {v["label"]: v for v in c["vulnerabilities"]}

    def count(self, sev):
        return self.dist.get(sev, 0)


# ------------------------------------------------------------------ OWASP 2021 category per finding title
# CxDAST's compliance block lists which findings belong to OWASP_2021 but not WHICH category,
# so the category names are mapped here by CWE/title. Unknown titles are left unmapped (shown as "-").
OWASP_BY_TITLE = {
    "SQL Injection": "A03:2021-Injection",
    "Absence of Anti-CSRF Tokens": "A01:2021-Broken Access Control",
    "Content Security Policy (CSP) Header Not Set": "A05:2021-Security Misconfiguration",
    "Missing Anti-clickjacking Header": "A05:2021-Security Misconfiguration",
    "Sub Resource Integrity Attribute Missing": "A08:2021-Software and Data Integrity Failures",
    "Vulnerable JS Library": "A06:2021-Vulnerable and Outdated Components",
    "Cross-Domain JavaScript Source File Inclusion": "A08:2021-Software and Data Integrity Failures",
    "Secure Pages Include Mixed Content": "A02:2021-Cryptographic Failures",
    "Strict-Transport-Security Header Not Set": "A05:2021-Security Misconfiguration",
    "X-Content-Type-Options Header Missing": "A05:2021-Security Misconfiguration",
}
OWASP_TOP10 = ["A01:2021-Broken Access Control", "A02:2021-Cryptographic Failures", "A03:2021-Injection",
               "A04:2021-Insecure Design", "A05:2021-Security Misconfiguration",
               "A06:2021-Vulnerable and Outdated Components",
               "A07:2021-Identification and Authentication Failures",
               "A08:2021-Software and Data Integrity Failures",
               "A09:2021-Security Logging and Monitoring Failures", "A10:2021-Server-Side Request Forgery"]


# ------------------------------------------------------------------ document furniture
def furniture(section, first=False):
    """header 'ลับมาก' (red, centred) + footer (activity name | หน้า N + rule + ลับมาก)"""
    for kind in ("header", "footer"):
        part = getattr(section, ("first_page_" if first else "") + kind)
        part.is_linked_to_previous = False
    hdr = section.first_page_header if first else section.header
    p = hdr.paragraphs[0]
    fmt(p, 0, 0, 1.0, WD_ALIGN_PARAGRAPH.CENTER)
    run(p, CLASSIFICATION, 18, True, RED_TXT)

    ftr = section.first_page_footer if first else section.footer
    p0 = ftr.paragraphs[0]
    fmt(p0, 0, 0, 1.0)
    p0.paragraph_format.tab_stops.add_tab_stop(Pt(468), WD_TAB_ALIGNMENT.RIGHT)
    run(p0, FOOTER_TEXT, 10, False, "000000")
    run(p0, "\t", 10)
    run(p0, "หน้า ", 10, False, "323E4F")
    return ftr, p0


def finish_footer(ftr, p0, field_instr):
    add_field(p0, field_instr, 10, "323E4F")
    page_border_bottom(p0, 18)
    p1 = ftr.add_paragraph()
    fmt(p1, 4, 0, 1.0, WD_ALIGN_PARAGRAPH.CENTER)
    run(p1, CLASSIFICATION, 18, True, RED_TXT)


def numbering(section, fmt_name, start):
    sp = section._sectPr
    for old in sp.findall(qn("w:pgNumType")):
        sp.remove(old)
    pg = OxmlElement("w:pgNumType")
    if fmt_name:
        pg.set(qn("w:fmt"), fmt_name)
    pg.set(qn("w:start"), str(start))
    # schema order: ... pgSz pgMar paperSrc pgBorders lnNumType pgNumType cols ...
    cols = sp.find(qn("w:cols"))
    (cols.addprevious(pg) if cols is not None else sp.append(pg))


def set_section_geometry(section):
    section.page_width = Pt(612)
    section.page_height = Pt(792)
    section.left_margin = section.right_margin = Pt(72)
    section.top_margin = Pt(72)
    section.bottom_margin = Pt(72)
    section.header_distance = Pt(36)
    section.footer_distance = Pt(36)


def new_section(doc, fmt_name=None, start=1, first=False):
    sec = doc.add_section(WD_SECTION.NEW_PAGE)
    set_section_geometry(sec)
    sec.different_first_page_header_footer = False
    ftr, p0 = furniture(sec, first=False)
    finish_footer(ftr, p0, "PAGE")
    numbering(sec, fmt_name, start)
    return sec


# ------------------------------------------------------------------ building blocks
class Builder:
    def __init__(self, scan, opt):
        self.s = scan
        self.o = opt
        self.doc = Document()
        self._setup()
        self.toc = []                        # (level, text, bookmark)
        self._bm = 0

    def _setup(self):
        d = self.doc
        st = d.styles["Normal"]
        st.font.name = FONT
        st.font.size = Pt(16)
        rPr = st.element.get_or_add_rPr()
        rfonts(rPr)
        szcs = OxmlElement("w:szCs"); szcs.set(qn("w:val"), "32"); rPr.append(szcs)
        st.paragraph_format.space_after = Pt(0)
        st.paragraph_format.space_before = Pt(0)
        sec = d.sections[0]
        set_section_geometry(sec)
        sec.different_first_page_header_footer = False
        ftr, p0 = furniture(sec)
        finish_footer(ftr, p0, "PAGE")       # cover keeps the same furniture as the template (no number shown on p1 of its own)
        numbering(sec, None, 1)

    # --- bookmarks for TOC page refs
    def bookmark(self, p, name):
        self._bm += 1
        s = OxmlElement("w:bookmarkStart"); s.set(qn("w:id"), str(self._bm)); s.set(qn("w:name"), name)
        e = OxmlElement("w:bookmarkEnd"); e.set(qn("w:id"), str(self._bm))
        p._p.insert(1 if p._p.pPr is not None else 0, s)
        p._p.append(e)

    def h1(self, text, bm=None, before=0):
        p = self.doc.add_paragraph()
        fmt(p, before, 6, 1.0, keep_next=True)
        run(p, text, 16, True)
        if bm:
            self.bookmark(p, bm); self.toc.append((1, text, bm))
        return p

    def h2(self, text, bm=None, before=8, indent=0):
        p = self.doc.add_paragraph()
        fmt(p, before, 4, 1.0, left=indent, keep_next=True)
        run(p, text, 16, True)
        if bm:
            self.bookmark(p, bm); self.toc.append((2, text, bm))
        return p

    def h3(self, text, bm=None, before=6, indent=0):
        p = self.doc.add_paragraph()
        fmt(p, before, 4, 1.0, left=indent, keep_next=True)
        run(p, text, 16, True)
        if bm:
            self.bookmark(p, bm); self.toc.append((3, text, bm))
        return p

    def para(self, text, indent_first=36, align=WD_ALIGN_PARAGRAPH.THAI_JUSTIFY, after=0, left=0, sz=16, bold=False, color=None):
        p = self.doc.add_paragraph()
        fmt(p, 0, after, 1.0, align, left=left, first=indent_first)
        run(p, text, sz, bold, color)
        return p

    def blank(self, pts=8):
        p = self.doc.add_paragraph(); fmt(p, 0, 0, 1.0)
        p.paragraph_format.line_spacing_rule = WD_LINE_SPACING.EXACTLY
        p.paragraph_format.line_spacing = Pt(pts)
        return p

    def page_break(self):
        p = self.doc.add_paragraph(); fmt(p, 0, 0, 1.0)
        p.add_run().add_break(WD_BREAK.PAGE)

    # --- cover
    def cover(self):
        d = self.doc
        # the supplied logo already carries the Thai agency name; only the English line is typeset
        # logo + English agency line: fixed to the page at the template's coordinates (x=135, y=82)
        p = d.add_paragraph(); fmt(p, 0, 0, 1.0)
        r = p.add_run()
        pic = r.add_picture(os.path.join(ASSETS, "ncsa_logo.png"), width=Pt(345), height=Pt(92.7))
        self._anchor_page(r, pic, x_pt=133, y_pt=80, behind=False)
        for _ in range(4):
            self.blank(21)
        p = d.add_paragraph(); fmt(p, 0, 0, 1.0, WD_ALIGN_PARAGRAPH.CENTER)
        run(p, "National Cyber Security Agency", 16, False, "000000")
        self.blank(6)
        for ln in ("รายงานผลการประเมินจุดอ่อน และช่องโหว่", "สำหรับ Web Application"):
            p = d.add_paragraph(); fmt(p, 0, 4, 1.0, WD_ALIGN_PARAGRAPH.CENTER); run(p, ln, 20, True)
        self.blank(26)
        p = d.add_paragraph(); fmt(p, 0, 0, 1.0, WD_ALIGN_PARAGRAPH.CENTER)
        run(p, self.s.org, 20, True)
        p = d.add_paragraph(); fmt(p, 0, 0, 1.0)
        r = p.add_run()
        pic = r.add_picture(os.path.join(ASSETS, "cover_art_crop.png"), width=Pt(619), height=Pt(468))
        self._anchor_page(r, pic, x_pt=0, y_pt=369)

    def _anchor_page(self, run_, pic, x_pt, y_pt, behind=True):
        """turn the inline picture into a page-anchored, behind-text floating picture"""
        inline = run_._element.find(".//" + qn("wp:inline"))
        cx, cy = inline.find(qn("wp:extent")).get("cx"), inline.find(qn("wp:extent")).get("cy")
        graphic = inline.find(qn("a:graphic"))
        docpr = inline.find(qn("wp:docPr"))
        docpr.set("id", "901" if behind else "902")
        anchor = parse_xml(
            f'<wp:anchor {nsdecls("wp", "a", "pic", "r")} distT="0" distB="0" distL="0" distR="0" simplePos="0" '
            f'relativeHeight="0" behindDoc="{1 if behind else 0}" locked="0" layoutInCell="1" allowOverlap="1">'
            f'<wp:simplePos x="0" y="0"/>'
            f'<wp:positionH relativeFrom="page"><wp:posOffset>{int(Pt(x_pt))}</wp:posOffset></wp:positionH>'
            f'<wp:positionV relativeFrom="page"><wp:posOffset>{int(Pt(y_pt))}</wp:posOffset></wp:positionV>'
            f'<wp:extent cx="{cx}" cy="{cy}"/><wp:effectExtent l="0" t="0" r="0" b="0"/><wp:wrapNone/>'
            f'<wp:docPr id="{901 if behind else 902}" name="Cover image {901 if behind else 902}"/><wp:cNvGraphicFramePr/></wp:anchor>')
        anchor.append(graphic)
        inline.getparent().replace(inline, anchor)

    # --- TOC (filled after a first render so page numbers are real)
    def toc_page(self, pages):
        d = self.doc
        p = d.add_paragraph(); fmt(p, 0, 10, 1.0, WD_ALIGN_PARAGRAPH.CENTER); run(p, "สารบัญ", 20, True)
        p = d.add_paragraph(); fmt(p, 0, 4, 1.0, WD_ALIGN_PARAGRAPH.RIGHT); run(p, "หน้า", 16, True)
        for level, text, bm in self.toc_spec:
            p = d.add_paragraph()
            fmt(p, 0, 6, 1.0, left=(level - 1) * 12)
            p.paragraph_format.tab_stops.add_tab_stop(Pt(468), WD_TAB_ALIGNMENT.RIGHT)
            run(p, text, 16)
            run(p, "\t", 16)
            run(p, str(pages.get(bm, "")), 16)


# ------------------------------------------------------------------ content sections
def sev_cell(cell, sev, sz=16, label=None):
    shade(cell, SEV_FILL[sev])
    valign(cell, "center")
    cell_text(cell, label or SEV_EN[sev], sz, True, None, WD_ALIGN_PARAGRAPH.CENTER)


LIB = load_library()
ENRICH = {}          # {"model": str, "findings": {title: {impact, resolution, source}}}


REFERENT_ATTR = re.compile(r'(?:src|href|action)\s*=\s*"[^"]*"', re.I)
REFERENT_QUOTED = re.compile(r'"([^"]{4,})"')


def referent(text):
    """The token this finding points at inside the tool's own evidence string.

    Deliberately mechanical: an attribute that carries the reference, else the first
    quoted value, else a bare file name. No keyword lists, no judgement about what
    the finding "means".
    """
    m = REFERENT_ATTR.search(text)
    if m:
        return m.group(0)
    m = REFERENT_QUOTED.search(text)
    if m:
        return m.group(1)
    if re.search(r"\.js\b", text):
        return text.strip()
    return ""


def shaded_runs(p, text, ref, sz=16, font=None):
    """Write `text`, shading `ref` where it occurs (exact substring, first hit)."""
    font = font or FONT
    if not ref or ref not in text:
        run(p, text, sz, font=font)
        return
    i = text.find(ref)
    if i:
        run(p, text[:i], sz, font=font)
    run(p, ref, sz, True, None, font, shade="FFE84D")
    if text[i + len(ref):]:
        run(p, text[i + len(ref):], sz, font=font)


class Sections(Builder):
    # ---------------- 1. executive summary
    def exec_summary(self):
        s, o = self.s, self.o
        self.h1("1. บทสรุปผู้บริหาร", "s1")
        para = self.para
        para("สำนักงานคณะกรรมการการรักษาความมั่นคงปลอดภัยไซเบอร์แห่งชาติ มีภารกิจในการกำหนดนโยบาย แผน มาตรการ "
             "และกลไกด้านการรักษาความมั่นคงปลอดภัยไซเบอร์ของประเทศ ตามพระราชบัญญัติการรักษาความมั่นคงปลอดภัยไซเบอร์ "
             "พ.ศ. 2562 ตลอดจนประสานการปฏิบัติงานร่วมกับหน่วยงานภาครัฐ ภาคเอกชน และหน่วยงานโครงสร้างพื้นฐานสำคัญ"
             "ทางสารสนเทศ เพื่อให้การเฝ้าระวัง การป้องกัน การรับมือ และการฟื้นฟูจากภัยคุกคามทางไซเบอร์เป็นไป"
             "อย่างมีประสิทธิภาพ เป็นเอกภาพ และต่อเนื่อง")
        para("ภายใต้มาตรา 22 แห่งพระราชบัญญัติดังกล่าว กำหนดให้สำนักงานคณะกรรมการการรักษาความมั่นคงปลอดภัยไซเบอร์"
             "แห่งชาติ จัดตั้งศูนย์ประสานการรักษาความมั่นคงปลอดภัยระบบคอมพิวเตอร์แห่งชาติเป็นหน่วยงานภายใน เพื่อทำหน้าที่"
             "เฝ้าระวังความเสี่ยง ติดตาม วิเคราะห์ ประมวลผลข้อมูล และแจ้งเตือนภัยคุกคามทางไซเบอร์ รวมถึงให้ความช่วยเหลือ "
             "ให้คำแนะนำ และสนับสนุนหน่วยงานที่เกี่ยวข้องในการตอบสนองต่อเหตุการณ์ การฟื้นฟูระบบภายหลังเกิดเหตุ "
             "การดำเนินงานด้านนิติวิทยาศาสตร์ดิจิทัล การตรวจพิสูจน์พยานหลักฐานทางดิจิทัล และการสนับสนุนการสืบสวนสอบสวน"
             "ที่เกี่ยวข้องกับภัยคุกคามทางไซเบอร์")
        consent_dt = o.get("consent_date") or th_date(datetime.now(timezone(timedelta(hours=7))))
        para(f"เมื่อวันที่ {consent_dt} {s.org}ได้มีความประสงค์ให้มีการทดสอบการประเมินความเสี่ยง และช่องโหว่"
                 "ระบบโปรแกรมประยุกต์บนเว็บไซต์ โดยได้ยินยอม และอนุญาตให้ศูนย์ประสานการรักษาความมั่นคงปลอดภัยระบบ"
                 "คอมพิวเตอร์แห่งชาติ ภายใต้สำนักงานคณะกรรมการการรักษาความมั่นคงปลอดภัยไซเบอร์แห่งชาติ เข้าดำเนินการ"
                 "ทดสอบ และประเมินจุดอ่อนของระบบ")
        n = len(s.findings)
        rated = s.count("CRITICAL") + s.count("HIGH") + s.count("MEDIUM") + s.count("LOW")
        info = (f" (ระดับ High {s.count('HIGH')} / Medium {s.count('MEDIUM')} / Low {s.count('LOW')}"
                f"{' และข้อมูลประกอบ Info ' + str(s.count('INFO')) + ' รายการ' if s.count('INFO') else ''})")
        para(f"จากผลการทดสอบเว็บไซต์ {s.url} พบว่ามีช่องโหว่ที่ตรวจพบ จำนวน {rated} ช่องโหว่{info} "
             "โดยรายงานฉบับนี้ใช้การจำลองการโจมตีเสมือนจริงเพื่อค้นหาช่องโหว่ตามมาตรฐานสากล เช่น OWASP Top 10 "
             "เพื่อให้ทราบถึงช่องโหว่ที่แท้จริงในระบบ Web Application และสามารถจัดลำดับความสำคัญในการแก้ไขได้ทันท่วงที")
        para(f"ดังนั้น {s.org}เร่งดำเนินการแก้ไข และปรับปรุงประเด็นที่ตรวจพบตามข้อเสนอแนะในรายงานฉบับนี้ "
             "เพื่อลดความเสี่ยง และผลกระทบที่อาจเกิดขึ้นจากภัยคุกคามทางไซเบอร์ เพิ่มประสิทธิภาพในการป้องกัน "
             "และรับมือเหตุการณ์ ตลอดจนสร้างความเชื่อมั่นให้แก่หน่วยงานภาครัฐ ภาคเอกชน และประชาชนได้อย่างมั่นคงและยั่งยืน")
        self.page_break()
        self.h2("1.1 วัตถุประสงค์ของรายงาน", "s11", before=0)
        para("1) เพื่อค้นหา และระบุจุดอ่อน/ช่องโหว่ทางเทคนิคของ Web Application ที่ใช้งานอยู่จริงในปัจจุบัน", 36)
        para("2) เพื่อติดตามสถานะการแก้ไขช่องโหว่ (Vulnerability Management) จากเดือนที่ผ่านมาให้เป็นไปตามนโยบายความปลอดภัย", 36)
        self.blank(10)
        self.h2("1.2 ขอบเขตของรายงาน", "s12")
        top = [SEV_EN[k] for k in ("CRITICAL", "HIGH") if s.count(k)]
        found = ("ผลการประเมินพบช่องโหว่ระดับ " + " และ ".join(top) + " ซึ่งส่งผลต่อระดับความเสี่ยง (Risk Rating) ในภาพรวมขององค์กร ") if top else \
                "ผลการประเมินไม่พบช่องโหว่ระดับวิกฤตและสูง "
        para("รายงานฉบับนี้สรุปสถานะความมั่นคงปลอดภัยของระบบ Web Application โดยใช้เทคโนโลยี DAST "
             "(Dynamic Application Security Testing) ในการจำลองการโจมตีเสมือนจริงเพื่อค้นหาช่องโหว่ตามมาตรฐานสากล "
             f"เช่น OWASP Top 10 {found}รายงานนี้ได้ระบุแนวทางการแก้ไข (Remediation) เพื่อให้ทีมพัฒนาดำเนินการปิดช่องโหว่ "
             "เพื่อลดความเสี่ยงจากการถูกโจมตีทางไซเบอร์และการรั่วไหลของข้อมูล", 36)
        self.blank(10)
        self.h2("1.3 ผลที่คาดว่าจะได้รับ", "s13")
        for t in ("1) ทราบถึงช่องโหว่ที่แท้จริงในระบบ Web Application และสามารถจัดลำดับความสำคัญในการแก้ไขได้ทันท่วงที",
                  "2) ลดความเสี่ยงจากการถูกโจมตีผ่านช่องโหว่ยอดนิยม เช่น SQL Injection หรือ XSS",
                  "3) มีหลักฐานยืนยันความปลอดภัย (Security Compliance) ตามมาตรฐานสากลเพื่อสร้างความเชื่อมั่นในการให้บริการ"):
            self.para(t, 36)

    # ---------------- 2. risk levels
    def risk_levels(self):
        d = self.doc
        self.h1("2. ระดับความเสี่ยงช่องโหว่", "s2", before=0)
        self.para("เป็นมาตรฐานสำหรับประเมินความรุนแรงของช่องโหว่ของระบบคอมพิวเตอร์ ซึ่งอยู่ภายใต้การดูแลของ NIST "
                  "(National Institute of Standards and Technology) มีตัวชี้วัดจากการประเมินของผู้เชี่ยวชาญ "
                  "เป็นช่วงคะแนนตั้งแต่ 0 – 10", 36, left=0)
        self.blank(20)
        t = d.add_table(rows=3, cols=1)
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        fixed_layout(t, [140])
        table_borders(t, 4, "000000", inside=True)
        for r, (lbl, fill) in zip(t.rows, (("High 7 - 10", "EE0000"), ("Medium 4 - 6.9", "FFC000"), ("Low 0 - 3.9", "92D050"))):
            r.height = Pt(72); r.height_rule = WD_ROW_HEIGHT_RULE.EXACTLY
            c = r.cells[0]; shade(c, fill); valign(c, "center")
            cell_text(c, lbl, 16, True, None, WD_ALIGN_PARAGRAPH.CENTER)
        self.blank(26)
        p = d.add_paragraph(); fmt(p, 0, 4, 1.0, keep_next=True); run(p, "แสดงคำอธิบายระดับความเสี่ยง", 16, True)
        t = d.add_table(rows=4, cols=2)
        fixed_layout(t, [150, 318])
        table_borders(t, 4, "000000")
        rows = [("ระดับความเสี่ยง", "รายละเอียด"),
                ("ความเสี่ยงระดับสูง", "มีความเสี่ยงต่อการบุกรุกได้โดยง่าย ผู้บุกรุกสามารถใช้ช่องโหว่ที่ตรวจพบ โจมตีระบบและสามารถควบคุมระบบได้ทั้งหมด ต้องแก้ไขโดยเร่งด่วน"),
                ("ความเสี่ยงระดับปานกลาง", "ความเสี่ยงระดับปานกลาง เป็นช่องโหว่ที่ผู้บุกรุกไม่สามารถเจาะเข้าสู่ระบบได้จากการใช้ประโยชน์ของช่องโหว่ระดับปานกลาง แต่ช่องโหว่ ดังกล่าวอาจพัฒนาเป็นช่องโหว่ที่มีความรุนแรงได้ในอนาคต ต้องแก้ไข"),
                ("ความเสี่ยงระดับต่ำ", "ความเสี่ยงระดับต่ำ เป็นข้อมูลพื้นฐานทั้งหมดของระบบ ผู้โจมตีไม่สามารถโจมตีช่องโหว่ระดับนี้ได้ แต่จะเป็นข้อมูลให้ผู้บุกรุกใช้เป็นข้อมูลในการโจมตีด้วยเทคนิคอื่น ๆ ควรแก้ไข")]
        for i, (r, (a, b)) in enumerate(zip(t.rows, rows)):
            row_cant_split(r)
            for c, txt, w in ((r.cells[0], a, True), (r.cells[1], b, i == 0)):
                cell_mar(c, 20, 100, 20, 100)
                cell_text(c, txt, 16, w)
            if i == 0:
                pass

    # ---------------- 3. results
    def results(self):
        s, d = self.s, self.doc
        self.h1("3. ผลการประเมินจุดอ่อนและช่องโหว่", "s3", before=0)
        self.h2("3.1 รายงานสรุปผู้บริหาร (Executive Management)", "s31", before=2, indent=12)
        p = d.add_paragraph(); fmt(p, 4, 2, 1.0, WD_ALIGN_PARAGRAPH.CENTER); run(p, "สรุปจำนวนช่องโหว่ทั้งหมด", 16, True)
        self.pie_chart()
        p = d.add_paragraph(); fmt(p, 6, 8, 1.0, WD_ALIGN_PARAGRAPH.CENTER)
        win = self.scan_window()
        if win:
            run(p, f"ดำเนินการสแกนเมื่อวันที่ {win}", 16)
        self.h2("3.2 สรุปสิ่งที่ตรวจพบตามระดับความเสี่ยง (Risk level)", "s32", before=4, indent=12)
        self.h3("3.2.1 จำนวนช่องโหว่ที่ตรวจพบ", "s321", indent=24)
        self.count_table([(s.url, [s.count("HIGH"), s.count("MEDIUM"), s.count("LOW")])], "ระบบงาน")
        self.page_break()
        self.h3("3.2.2 รายละเอียดช่องโหว่ที่ตรวจพบ", "s322", before=0, indent=24)
        self.findings_table()
        self.h2("3.3 หน่วยงานผู้ขอรับการทดสอบ", "s33", before=10, indent=12)
        self.para(s.org, 0, left=36, align=WD_ALIGN_PARAGRAPH.LEFT)
        self.h2("3.4 ระบบที่ขอรับการทดสอบ", "s34", before=6, indent=12)
        p = d.add_paragraph(); fmt(p, 0, 0, 1.0, left=54, first=-18)
        run(p, "•  ", 12); run(p, s.url, 16)

    def scan_window(self):
        o, s = self.o, self.s
        if o.get("scan_from") and o.get("scan_to"):
            return f"{o['scan_from']} ถึง {o['scan_to']}"
        a, b = th_date(s.started), th_date(s.completed)
        return a if a == b else f"{a} ถึง {b}"

    # --- native pie chart (editable in Word) --------------------------------------------------
    def pie_chart(self):
        s = self.s
        cats = [(SEV_EN[k], s.count(k), SEV_FILL[k]) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if s.count(k)]
        from docx.opc.constants import RELATIONSHIP_TYPE as RT
        from docx.opc.packuri import PackURI
        from docx.opc.part import Part
        n = len(cats)
        pts = "".join(f'<c:pt idx="{i}"><c:v>{c[0]}</c:v></c:pt>' for i, c in enumerate(cats))
        vals = "".join(f'<c:pt idx="{i}"><c:v>{c[1]}</c:v></c:pt>' for i, c in enumerate(cats))
        dpts = "".join(
            f'<c:dPt><c:idx val="{i}"/><c:bubble3D val="0"/><c:spPr><a:solidFill><a:srgbClr val="{c[2]}"/></a:solidFill>'
            f'<a:ln w="19050"><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:ln></c:spPr></c:dPt>'
            for i, c in enumerate(cats))
        xml = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<c:roundedCorners val="0"/>
<c:chart><c:autoTitleDeleted val="1"/><c:plotArea><c:layout/>
<c:pieChart><c:varyColors val="1"/>
<c:ser><c:idx val="0"/><c:order val="0"/>
<c:tx><c:strRef><c:f>Sheet1!$B$1</c:f><c:strCache><c:ptCount val="1"/><c:pt idx="0"><c:v>Findings by risk level</c:v></c:pt></c:strCache></c:strRef></c:tx>
{dpts}
<c:dLbls><c:spPr><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill><a:ln><a:solidFill><a:srgbClr val="BFBFBF"/></a:solidFill></a:ln></c:spPr>
<c:txPr><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="1000"><a:solidFill><a:srgbClr val="404040"/></a:solidFill><a:latin typeface="{FONT}"/><a:cs typeface="{FONT}"/></a:defRPr></a:pPr><a:endParaRPr lang="en-US"/></a:p></c:txPr>
<c:dLblPos val="outEnd"/><c:showLegendKey val="0"/><c:showVal val="0"/><c:showCatName val="1"/><c:showSerName val="0"/><c:showPercent val="1"/><c:showBubbleSize val="0"/><c:separator>
</c:separator><c:showLeaderLines val="1"/></c:dLbls>
<c:cat><c:strRef><c:f>Sheet1!$A$2:$A${n+1}</c:f><c:strCache><c:ptCount val="{n}"/>{pts}</c:strCache></c:strRef></c:cat>
<c:val><c:numRef><c:f>Sheet1!$B$2:$B${n+1}</c:f><c:numCache><c:formatCode>General</c:formatCode><c:ptCount val="{n}"/>{vals}</c:numCache></c:numRef></c:val>
</c:ser><c:firstSliceAng val="0"/></c:pieChart></c:plotArea>
<c:legend><c:legendPos val="b"/><c:overlay val="0"/><c:txPr><a:bodyPr/><a:lstStyle/><a:p><a:pPr><a:defRPr sz="1200"><a:latin typeface="{FONT}"/><a:cs typeface="{FONT}"/></a:defRPr></a:pPr><a:endParaRPr lang="en-US"/></a:p></c:txPr></c:legend>
<c:plotVisOnly val="1"/><c:dispBlanksAs val="gap"/></c:chart>
<c:spPr><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill><a:ln w="9525"><a:solidFill><a:srgbClr val="000000"/></a:solidFill></a:ln></c:spPr>
</c:chartSpace>'''
        pkg = self.doc.part.package
        part = Part(PackURI("/word/charts/chart1.xml"),
                    "application/vnd.openxmlformats-officedocument.drawingml.chart+xml", xml.encode("utf-8"), pkg)
        rid = self.doc.part.relate_to(part, "http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart")
        cx, cy = int(Pt(468) * 1), int(Pt(262))
        inline = parse_xml(f'''<wp:inline {nsdecls("wp")} xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<wp:extent cx="{cx}" cy="{cy}"/><wp:effectExtent l="0" t="0" r="0" b="0"/>
<wp:docPr id="900" name="Chart 1"/><wp:cNvGraphicFramePr/>
<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/chart"><c:chart r:id="{rid}"/></a:graphicData></a:graphic></wp:inline>''')
        p = self.doc.add_paragraph(); fmt(p, 4, 4, None, WD_ALIGN_PARAGRAPH.CENTER)
        dr = OxmlElement("w:drawing"); dr.append(inline)
        r = p.add_run(); r._element.append(dr)

    def count_table(self, rows, first_col):
        d = self.doc
        t = d.add_table(rows=3 + len(rows), cols=5)
        fixed_layout(t, [207, 65, 65, 65, 66])
        table_borders(t, 4, "000000")
        # header rows
        top = t.rows[0]
        a = top.cells[0].merge(t.rows[1].cells[0])
        cell_text(a, first_col, 16, True, None, WD_ALIGN_PARAGRAPH.CENTER); valign(a, "center")
        b = top.cells[1].merge(top.cells[4])
        pb = clear(b); fmt(pb, 0, 0, 1.0, WD_ALIGN_PARAGRAPH.CENTER); run(pb, "จำนวนประเด็นที่ตรวจพบตามระดับความเสี่ยง", 16, True)
        valign(b, "center")
        sub = t.rows[1]
        c = sub.cells[1].merge(sub.cells[4])
        cell_text(c, "No. of finding issue by risk level", 16, False, None, WD_ALIGN_PARAGRAPH.CENTER)
        hdr = t.rows[2]
        for cell, (lbl, fill) in zip(hdr.cells[1:], (("High", "FF0000"), ("Medium", "FFC000"), ("Low", "92D050"), ("Total", None))):
            if fill:
                shade(cell, fill)
            cell_text(cell, lbl, 16, True, None, WD_ALIGN_PARAGRAPH.CENTER)
            valign(cell, "center")
        cell_text(hdr.cells[0], "", 16)
        # the first column spans rows 0-1 only; row 2 left cell stays blank-bordered like the template
        for ri, (name, vals) in enumerate(rows):
            r = t.rows[3 + ri]
            row_cant_split(r)
            cell_text(r.cells[0], name, 16)
            tot = sum(vals)
            for c, v in zip(r.cells[1:], vals + [tot]):
                cell_text(c, str(v), 16, bold=(name == "Total"), align=WD_ALIGN_PARAGRAPH.CENTER)
        return t

    def findings_table(self):
        s, d = self.s, self.doc
        t = d.add_table(rows=1 + len(s.findings), cols=3)
        fixed_layout(t, [167, 60, 241])
        table_borders(t, 4, "000000")
        h = t.rows[0]
        repeat_header(h)
        for c, txt in zip(h.cells, ("ระบบงาน", "ระดับ\nความเสี่ยง", "สิ่งที่พบ")):
            valign(c, "center")
            p = clear(c); fmt(p, 0, 0, 1.0, WD_ALIGN_PARAGRAPH.CENTER)
            for i, ln in enumerate(txt.split("\n")):
                if i:
                    p.add_run().add_break()
                run(p, ln, 16, True)
        first = t.rows[1].cells[0].merge(t.rows[len(s.findings)].cells[0])
        valign(first, "center")
        cell_text(first, s.url, 16)
        for r, f in zip(t.rows[1:], s.findings):
            row_cant_split(r)
            sev_cell(r.cells[1], f["sev"])
            cell_text(r.cells[2], f["title"], 16)
            cell_mar(r.cells[2], 0, 100, 0, 100)
        return t

    # ---------------- 3.5 affected items: one card per finding, data straight from JSON
    def cards(self, evidence=None):
        s, d = self.s, self.doc
        self.h2("3.5 รายการที่ได้รับผลกระทบ", "s35", before=0, indent=12)
        p = d.add_paragraph(); fmt(p, 0, 6, 1.0, WD_ALIGN_PARAGRAPH.THAI_JUSTIFY, left=12)
        model = (ENRICH or {}).get("model")
        who = (f"เรียบเรียงโดยแบบจำลองภาษา {model} จากฐานความรู้ (KEV/NVD/OSV/CSAF) "
               f"และผ่านการตรวจว่าไม่มีการอ้างข้อมูลนอกรายการที่พบ") if model and model != "-" else \
              "เรียบเรียงโดยผู้วิเคราะห์"
        run(p, "หมายเหตุแหล่งข้อมูล: ระดับความเสี่ยงและ URL ในแต่ละรายการดึงจากผลสแกนของเครื่องมือโดยตรง "
               f"ส่วน Description, Impact และ Resolution ภาษาไทย{who} "
               "แถบเหลืองในช่อง Evidence ไฮไลต์เฉพาะคำที่รายการนั้นอ้างถึง (ค่าของ src/href/action หรือค่าที่อยู่ในเครื่องหมายคำพูด) "
               "โดยตัดจากข้อความตรงตัว ไม่ได้ตีความว่าเป็นคำสำคัญ", 14, False, "595959")
        for i, f in enumerate(s.findings):
            if i:
                self.blank(10)
            self.card(f, (evidence or {}).get(f["title"]))

    def card(self, f, ev):
        d = self.doc
        lib = LIB.get(f["title"])
        en = ENRICH.get("findings", {}).get(f["title"])
        rows = [("Finding (สิ่งที่พบ)", "title"), ("URL (ที่อยู่เว็บไซต์)", "urls"),
                ("Description\n(รายละเอียด)", "desc")]
        if lib or en:
            rows += [("Impact\n(ผลกระทบ)", "impact"), ("Resolution\n(แนวทางการแก้ไข)", "fix")]
        else:
            rows += [("Resolution\n(แนวทางการแก้ไข)", "res")]
        rows.append(("Evidence\n(หลักฐานจากผลสแกน)", "scan_ev"))
        if ev:
            rows.append(("Remark\n(ข้อมูลเพิ่มเติม)", "ev"))
        t = d.add_table(rows=1 + len(rows), cols=4)
        fixed_layout(t, [118, 86, 64, 200])
        table_borders(t, 4, "000000")
        # row 0: Severity | <sev> | OWASP Type | <value>
        r0 = t.rows[0]
        row_cant_split(r0)
        c0, c1, c2, c3 = r0.cells
        self._label(c0, "Severity\n(ระดับความเสี่ยง)")
        sev_cell(c1, f["sev"])
        self._label(c2, "OWASP\nType", center=True)
        in_owasp = f["title"] in self.s.owasp
        cell_text(c3, OWASP_BY_TITLE.get(f["title"], "") if in_owasp else "", 16)
        for c in (c0, c2, c3):
            valign(c, "center")
        for r, (label, key) in zip(t.rows[1:], rows):
            a = r.cells[0]
            b = r.cells[1].merge(r.cells[3])
            self._label(a, label)
            valign(a, "top")
            self._body(b, f, key, ev, en)
            cell_mar(b, 20, 100, 20, 100)
        return t

    def _label(self, cell, text, center=False):
        p = clear(cell)
        fmt(p, 0, 0, 1.0, WD_ALIGN_PARAGRAPH.CENTER if center else None)
        cell_mar(cell, 20, 100, 20, 100)
        lines = text.split("\n")
        for i, ln in enumerate(lines):
            if i:
                p.add_run().add_break()
            run(p, ln, 16, bold=(i == 0))

    def _body(self, cell, f, key, ev, en=None):
        p = clear(cell)
        fmt(p, 0, 0, 1.0, WD_ALIGN_PARAGRAPH.THAI_JUSTIFY if key in ("desc", "res") else None)
        if key == "title":
            run(p, f["title"], 16)
        elif key == "urls":
            shown = f["urls"][:6]
            for i, u in enumerate(shown):
                if i:
                    p = cell.add_paragraph(); fmt(p, 0, 0, 1.0)
                run(p, u, 16)
            if len(f["urls"]) > len(shown):
                p = cell.add_paragraph(); fmt(p, 0, 0, 1.0)
                run(p, f"และอีก {len(f['urls']) - len(shown)} URL (รวม {len(f['urls'])} URL)", 16, False, "595959")
        elif key == "impact":
            run(p, (en or {}).get("impact") or LIB[f["title"]]["impact"], 16)
        elif key == "fix":
            fx = (en or {}).get("resolution") or LIB[f["title"]]["fix"]
            for i, t in enumerate(fx, 1):
                if i > 1:
                    p = cell.add_paragraph(); fmt(p, 0, 0, 1.0, WD_ALIGN_PARAGRAPH.THAI_JUSTIFY)
                run(p, f"{i}. {t}", 16)
        elif key in ("desc", "res"):
            text = (((en or {}).get("description") or "").strip() or f[key]) if key == "desc" else f[key]
            paras = [x.strip() for x in text.split("\n") if x.strip()]
            for i, t in enumerate(paras):
                if i:
                    p = cell.add_paragraph(); fmt(p, 0, 0, 1.0, WD_ALIGN_PARAGRAPH.THAI_JUSTIFY)
                run(p, t, 16)
        elif key == "scan_ev":
            evs = [(x.get("evidence") or "").strip() for x in f.get("results", [])]
            evs = [e for e in evs if e][:3]
            if not evs:
                run(p, "ไฟล์ผลสแกนไม่มีข้อมูล request/response สำหรับรายการนี้ "
                       "(ช่อง evidence ว่าง) จึงยังยืนยันด้วยหลักฐานไม่ได้", 16, False, "B91C1C")
            else:
                for i, e in enumerate(evs):
                    if i:
                        p = cell.add_paragraph(); fmt(p, 0, 0, 1.0)
                    shaded_runs(p, e, referent(e), 14)
        elif key == "ev":
            self._evidence(cell, ev)

    def _evidence(self, cell, ev):
        """ev = {"note": str, "lines": [...], "highlight": [substr,...]}  (kept separate from scan data)"""
        p = clear(cell)
        fmt(p, 0, 2, 1.0)
        if ev.get("note"):
            run(p, ev["note"], 16)
            p = cell.add_paragraph(); fmt(p, 0, 0, 1.0)
        hl = ev.get("highlight", [])
        for ln in ev.get("lines", []):
            rest = ln
            while rest:
                hit = next(((rest.find(h), h) for h in hl if h in rest), None)
                if not hit:
                    run(p, rest, 10, font=FONT_FALLBACK); break
                i, h = hit
                if i:
                    run(p, rest[:i], 10, font=FONT_FALLBACK)
                run(p, h, 10, True, None, FONT_FALLBACK, shade="FFE84D")
                rest = rest[i + len(h):]
            p = cell.add_paragraph(); fmt(p, 0, 0, 1.0)
        cell._tc.remove(p._p)

    # ---------------- 3.6 OWASP Top 10 table from JSON
    def owasp_table(self):
        s, d = self.s, self.doc
        self.h2("3.6 สรุปภาพรวมช่องโหว่ตาม OWASP Top 10", "s36", before=0, indent=12)
        tally = {k: [0, 0, 0] for k in OWASP_TOP10}
        unmapped = 0
        for f in s.findings:
            cat = OWASP_BY_TITLE.get(f["title"])
            idx = {"HIGH": 0, "CRITICAL": 0, "MEDIUM": 1, "LOW": 2}.get(f["sev"])
            if cat in tally and idx is not None:
                tally[cat][idx] += 1
            elif idx is not None:
                unmapped += 1
        t = d.add_table(rows=3 + len(OWASP_TOP10) + 1, cols=5)
        fixed_layout(t, [207, 65, 65, 65, 66])
        table_borders(t, 4, "000000")
        a = t.rows[0].cells[0].merge(t.rows[1].cells[0]); cell_text(a, "OWASP Top 10", 16, True, None, WD_ALIGN_PARAGRAPH.CENTER); valign(a, "center")
        b = t.rows[0].cells[1].merge(t.rows[0].cells[4]); cell_text(b, "จำนวนประเด็นที่ตรวจพบตามระดับความเสี่ยง", 16, True, None, WD_ALIGN_PARAGRAPH.CENTER)
        c = t.rows[1].cells[1].merge(t.rows[1].cells[4]); cell_text(c, "No. of finding issue by risk level", 16, False, None, WD_ALIGN_PARAGRAPH.CENTER)
        for cell, (lbl, fill) in zip(t.rows[2].cells[1:], (("High", "FF0000"), ("Medium", "FFC000"), ("Low", "92D050"), ("Total", None))):
            if fill:
                shade(cell, fill)
            cell_text(cell, lbl, 16, True, None, WD_ALIGN_PARAGRAPH.CENTER)
        grand = [0, 0, 0]
        for r, name in zip(t.rows[3:], OWASP_TOP10):
            row_cant_split(r)
            v = tally[name]
            cell_text(r.cells[0], name, 16)
            for cell, x in zip(r.cells[1:], v + [sum(v)]):
                cell_text(cell, str(x), 16, align=WD_ALIGN_PARAGRAPH.CENTER)
            grand = [g + x for g, x in zip(grand, v)]
        last = t.rows[-1]
        cell_text(last.cells[0], "Total", 16, True)
        for cell, x in zip(last.cells[1:], grand + [sum(grand)]):
            cell_text(cell, str(x), 16, True, None, WD_ALIGN_PARAGRAPH.CENTER)
        if unmapped:
            p = d.add_paragraph(); fmt(p, 6, 0, 1.0)
            run(p, f"หมายเหตุ: มี {unmapped} รายการที่ยังไม่ได้จัดเข้าหมวด OWASP Top 10", 14, False, "595959")


# ------------------------------------------------------------------ assemble
# Word is strict about child order inside property blocks (LibreOffice is not).  A file that renders
# fine in LibreOffice can still be rejected by Word as "unreadable content".  Sort every block into
# schema order and make drawing ids unique before saving.
SCHEMA_ORDER = {
    "pPr": "pStyle keepNext keepLines pageBreakBefore framePr widowControl numPr suppressLineNumbers pBdr shd tabs suppressAutoHyphens kinsoku wordWrap overflowPunct topLinePunct autoSpaceDE autoSpaceDN bidi adjustRightInd snapToGrid spacing ind contextualSpacing mirrorIndents suppressOverlap jc textDirection textAlignment textboxTightWrap outlineLvl divId cnfStyle rPr sectPr pPrChange".split(),
    "tcPr": "cnfStyle tcW gridSpan hMerge vMerge tcBorders shd noWrap tcMar textDirection tcFitText vAlign hideMark".split(),
    "tblPr": "tblStyle tblpPr tblOverlap bidiVisual tblStyleRowBandSize tblStyleColBandSize tblW jc tblCellSpacing tblInd tblBorders shd tblLayout tblCellMar tblLook tblCaption tblDescription".split(),
    "rPr": "rStyle rFonts b bCs i iCs caps smallCaps strike dstrike outline shadow emboss imprint noProof snapToGrid vanish webHidden color spacing w kern position sz szCs highlight u effect bdr shd fitText vertAlign rtl cs em lang eastAsianLayout specVanish oMath".split(),
    "trPr": "cnfStyle divId gridBefore gridAfter wBefore wAfter cantSplit trHeight tblHeader tblCellSpacing jc hidden".split(),
    "sectPr": "headerReference footerReference footnotePr endnotePr type pgSz pgMar paperSrc pgBorders lnNumType pgNumType cols formProt vAlign noEndnote titlePg textDirection bidi rtlGutter docGrid printerSettings".split(),
}


def normalise(doc):
    W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    parts = [doc.element]
    for sec in doc.sections:
        for part in (sec.header, sec.footer, sec.first_page_header, sec.first_page_footer):
            try:
                parts.append(part._element)
            except Exception:
                pass
    n = 0
    for root in parts:
        for name, order in SCHEMA_ORDER.items():
            pos = {k: i for i, k in enumerate(order)}
            for el in root.iter(W + name):
                kids = list(el)
                key = lambda e: pos.get(e.tag.split("}")[1], 999) if isinstance(e.tag, str) else 999
                srt = sorted(kids, key=key)       # stable
                if srt != kids:
                    for k in kids:
                        el.remove(k)
                    for k in srt:
                        el.append(k)
                    n += 1
    # unique wp:docPr ids across body + headers + footers
    WP = "{http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing}"
    nid = 1
    for root in parts:
        for dp in root.iter(WP + "docPr"):
            dp.set("id", str(nid)); nid += 1
    return n


def build(scan, opt, pages=None, evidence=None):
    b = Sections(scan, opt)
    b.toc_spec = [(1, "1. บทสรุปผู้บริหาร", "s1"), (2, "1.1 วัตถุประสงค์ของรายงาน", "s11"),
                  (2, "1.2 ขอบเขตของรายงาน", "s12"), (2, "1.3 ผลที่คาดว่าจะได้รับ", "s13"),
                  (1, "2. ระดับความเสี่ยงช่องโหว่", "s2"), (1, "3. ผลการประเมินจุดอ่อนและช่องโหว่", "s3"),
                  (2, "3.1 รายงานสรุปผู้บริหาร (Executive Management)", "s31"),
                  (2, "3.2 สรุปสิ่งที่ตรวจพบตามระดับความเสี่ยง (Risk level)", "s32"),
                  (3, "3.2.1 จำนวนช่องโหว่ที่ตรวจพบ", "s321"), (3, "3.2.2 รายละเอียดช่องโหว่ที่ตรวจพบ", "s322"),
                  (2, "3.3 หน่วยงานผู้ขอรับการทดสอบ", "s33"), (2, "3.4 ระบบที่ขอรับการทดสอบ", "s34"),
                  (2, "3.5 รายการที่ได้รับผลกระทบ", "s35"), (2, "3.6 สรุปภาพรวมช่องโหว่ตาม OWASP Top 10", "s36")]
    # section 1: cover (no number shown)  -> section 2: TOC (ก, ข ...) -> section 3: body (1, 2 ...)
    b.cover()
    new_section(b.doc, "thaiLetters", 1)
    b.toc_page(pages or {})
    new_section(b.doc, "decimal", 1)
    b.exec_summary()
    b.page_break()
    b.risk_levels()
    b.page_break()
    b.results()
    b.page_break()
    b.cards(evidence)
    b.page_break()
    b.owasp_table()
    return b


def ensure_font_alias():
    """The template names TH SarabunPSK. Machines without it should render with TH Sarabun New
    (same metrics) rather than whatever fontconfig picks (Laksaman is ~15% wider and breaks pagination)."""
    conf = os.path.expanduser("~/.config/fontconfig/fonts.conf")
    if os.path.exists(conf) and "TH SarabunPSK" in open(conf).read():
        return
    os.makedirs(os.path.dirname(conf), exist_ok=True)
    open(conf, "w").write("""<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig><alias binding="same"><family>TH SarabunPSK</family>
<prefer><family>TH Sarabun New</family></prefer></alias></fontconfig>
""")
    subprocess.run(["fc-cache", "-f"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def render_pdf(docx_path, outdir):
    ensure_font_alias()
    subprocess.run(["soffice", "--headless", "--convert-to", "pdf", docx_path, "--outdir", outdir],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return os.path.splitext(docx_path)[0] + ".pdf"


def measure_pages(pdf_path, toc_spec):
    """page number printed in the footer (body restarts at 1 after the cover and TOC)"""
    import pymupdf
    doc = pymupdf.open(pdf_path)
    first_body = None
    for i, pg in enumerate(doc):
        if "1. บทสรุปผู้บริหาร" in pg.get_text() and "สารบัญ" not in pg.get_text() and i >= 2:
            first_body = i
            break
    out = {}
    for level, text, bm in toc_spec:
        for i in range(first_body or 0, len(doc)):
            if text in doc[i].get_text():
                out[bm] = i - (first_body or 0) + 1
                break
    return out


def enforce_fonts(doc, default_pt=16):
    """Every run must carry TH SarabunPSK and an explicit size.

    Runs that rely on the Normal style inherit correctly in Word, but some viewers
    (and any exporter that reads w:rFonts only) fall back to another font, so the
    document is made explicit rather than dependent on style inheritance.
    """
    def fix(paras):
        for p in paras:
            for r in p.runs:
                rPr = r._element.get_or_add_rPr()
                rfonts(rPr, FONT)
                if r.font.size is None:
                    r.font.size = Pt(default_pt)
                    szcs = OxmlElement("w:szCs")
                    szcs.set(qn("w:val"), str(int(default_pt * 2)))
                    rPr.append(szcs)

    def walk_tables(tables):
        for t in tables:
            for row in t.rows:
                for c in row.cells:
                    fix(c.paragraphs)
                    walk_tables(c.tables)

    fix(doc.paragraphs)
    walk_tables(doc.tables)
    for sec in doc.sections:
        for part in (sec.header, sec.footer, sec.first_page_header, sec.first_page_footer):
            if part is None:
                continue
            fix(part.paragraphs)
            walk_tables(part.tables)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("json")
    ap.add_argument("outdir")
    ap.add_argument("--consent-date")
    ap.add_argument("--scan-from")
    ap.add_argument("--scan-to")
    ap.add_argument("--evidence")
    ap.add_argument("--enrich", help="JSON from va-report (Rust): per-finding Thai impact/resolution")
    ap.add_argument("--no-pdf", action="store_true")
    a = ap.parse_args()
    os.makedirs(a.outdir, exist_ok=True)
    scan = Scan(a.json)
    opt = dict(consent_date=a.consent_date, scan_from=a.scan_from, scan_to=a.scan_to)
    ev = json.load(open(a.evidence, encoding="utf-8")) if a.evidence else None
    global ENRICH
    ENRICH = json.load(open(a.enrich, encoding="utf-8")) if a.enrich else {}
    if ENRICH:
        print(f"enrich: {len(ENRICH.get('findings', {}))} findings, model={ENRICH.get('model','-')}")
    name = f"VA_Report_NCSA_{re.sub(r'[^A-Za-z0-9]+', '_', re.sub(r'https?://', '', scan.url)).strip('_')}.docx"
    path = os.path.join(a.outdir, name)
    pages = {}
    for rnd in range(2 if not a.no_pdf else 1):
        b = build(scan, opt, pages, ev)
        normalise(b.doc)
        enforce_fonts(b.doc)
        b.doc.save(path)
        if a.no_pdf:
            break
        pdf = render_pdf(path, a.outdir)
        pages = measure_pages(pdf, b.toc_spec)
        print(f"pass {rnd + 1}: toc pages {pages}")
    print("docx:", path)
    if not a.no_pdf:
        print("pdf :", os.path.splitext(path)[0] + ".pdf")


if __name__ == "__main__":
    main()
