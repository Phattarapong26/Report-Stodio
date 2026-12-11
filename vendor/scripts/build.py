"""layout.json -> .docx  (generic renderer; see SKILL.md)"""
import json, os, sys
from docx import Document
from docx.shared import Pt, Emu, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING, WD_TAB_ALIGNMENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.section import WD_SECTION
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
import assets

OUT = os.path.dirname(os.path.abspath(__file__))
LAYOUT_PATH = sys.argv[1] if len(sys.argv) > 1 else os.path.join(OUT, "layout.json")
_raw = json.load(open(LAYOUT_PATH))
META = _raw.get("meta", {}) if isinstance(_raw, dict) else {}
MODEL = _raw["pages"] if isinstance(_raw, dict) else _raw
ADIR = os.path.dirname(os.path.abspath(LAYOUT_PATH))


def apath(p):
    return p if os.path.isabs(p) else os.path.join(ADIR, p)


PAGE_W, PAGE_H = META.get("page_w", 595.3), META.get("page_h", 841.9)
ML, MR = META.get("ml", 56.7), META.get("mr", 42.2)
MT, MB = META.get("mt", 81.7), META.get("mb", 47.0)
BODY_W = PAGE_W - ML - MR          # 496.4
TXT_L = META.get("txt_l", 5.7)     # body text left offset from margin
TXT_W = META.get("txt_w", 484.7)
HDR_TEXT = META.get("header_text", "")
BADGE_XY = META.get("badge_xy", [482.2, 28.5])
BADGE_WH = META.get("badge_wh", [70.6, 26.3])
FTR_LEFT = META.get("footer_left", "{page} | Page")
FTR_RIGHT = META.get("footer_right", "TLP : AMBER")
TLP_COLOR = META.get("tlp_color", "FFC000")
HDR_RULE = META.get("header_rule", "444444")
FTR_RULE = META.get("footer_rule", "CCCCCC")
FONTMAP = META.get("fonts", {})
THAI = META.get("thai", "TH Sarabun New")
MONO = META.get("mono", "DejaVu Sans Mono")
SANS = META.get("sans", "Liberation Sans")
INK = META.get("ink", "111111")

ADV = {15.49: 18.0, 16.5: 19.2, 16.0: 18.6, 15.0: 17.4, 13.5: 15.7,
       13.2: 15.7, 13.0: 15.7, 12.19: 15.0, 10.5: 12.2, 9.49: 11.4,
       8.5: 11.4, 8.4: 11.2, 10.0: 12.0}


def adv(sz):
    return ADV.get(round(sz, 2), round(sz * 1.162, 1))


# ---------- low level helpers ----------
def set_run(run, sz=None, bold=None, color=INK, font=THAI, hl=None, italic=None):
    if sz:
        run.font.size = Pt(sz)
        rPr0 = run._element.get_or_add_rPr()
        szcs = rPr0.find(qn("w:szCs"))
        if szcs is None:
            szcs = OxmlElement("w:szCs")
            rPr0.append(szcs)
        szcs.set(qn("w:val"), str(int(round(sz * 2))))
    if bold is not None:
        run.font.bold = bold
    if italic is not None:
        run.font.italic = italic
    if color:
        run.font.color.rgb = RGBColor.from_string(color.upper())
    rPr = run._element.get_or_add_rPr()
    rf = rPr.get_or_add_rFonts()
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rf.set(qn(a), font)
    if hl:
        sh = OxmlElement("w:shd")
        sh.set(qn("w:val"), "clear")
        sh.set(qn("w:color"), "auto")
        sh.set(qn("w:fill"), hl)
        rPr.append(sh)
    return run


def para_fmt(p, before=0, after=0, line=None, align=None, left=None, first=None,
             keep=False, tabs=None, atleast=False):
    pf = p.paragraph_format
    pf.space_before = Pt(before)
    pf.space_after = Pt(after)
    if line:
        pf.line_spacing = Pt(line)
        pf.line_spacing_rule = WD_LINE_SPACING.AT_LEAST if atleast else WD_LINE_SPACING.EXACTLY
    if align is not None:
        p.alignment = align
    if left is not None:
        pf.left_indent = Pt(left)
    if first is not None:
        pf.first_line_indent = Pt(first)
    if keep:
        pf.keep_with_next = True
    if tabs:
        for pos, kind in tabs:
            pf.tab_stops.add_tab_stop(Pt(pos), kind)
    return p


def p_border(p, edge="bottom", color="444444", sz=6, space=1):
    pPr = p._p.get_or_add_pPr()
    bdr = pPr.find(qn("w:pBdr"))
    if bdr is None:
        bdr = OxmlElement("w:pBdr")
        pPr.append(bdr)
    el = OxmlElement(f"w:{edge}")
    el.set(qn("w:val"), "single")
    el.set(qn("w:sz"), str(sz))
    el.set(qn("w:space"), str(space))
    el.set(qn("w:color"), color)
    bdr.append(el)


def shade_para(p, fill):
    pPr = p._p.get_or_add_pPr()
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:color"), "auto")
    sh.set(qn("w:fill"), fill)
    pPr.append(sh)


TBLPR_ORDER = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize",
               "tblStyleColBandSize", "tblW", "jc", "tblCellSpacing", "tblInd", "tblBorders",
               "shd", "tblLayout", "tblCellMar", "tblLook", "tblCaption", "tblDescription"]


def tblpr_insert(tblPr, el):
    tag = el.tag.split("}")[1]
    idx = TBLPR_ORDER.index(tag)
    for child in list(tblPr):
        ctag = child.tag.split("}")[1]
        if ctag in TBLPR_ORDER and TBLPR_ORDER.index(ctag) > idx:
            child.addprevious(el)
            return el
    tblPr.append(el)
    return el


TCPR_ORDER = ["cnfStyle", "tcW", "gridSpan", "hMerge", "vMerge", "tcBorders", "shd",
              "noWrap", "tcMar", "textDirection", "tcFitText", "vAlign", "hideMark"]


def insert_ordered(parent, el):
    tag = el.tag.split("}")[1]
    idx = TCPR_ORDER.index(tag)
    for child in list(parent):
        ctag = child.tag.split("}")[1]
        if ctag in TCPR_ORDER and TCPR_ORDER.index(ctag) > idx:
            child.addprevious(el)
            return el
    parent.append(el)
    return el


def shade_cell(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr()
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:color"), "auto")
    sh.set(qn("w:fill"), fill)
    insert_ordered(tcPr, sh)


def cell_borders(cell, color="888888", sz=6, edges=("top", "left", "bottom", "right"), none=False):
    tcPr = cell._tc.get_or_add_tcPr()
    b = tcPr.find(qn("w:tcBorders"))
    if b is None:
        b = OxmlElement("w:tcBorders")
        insert_ordered(tcPr, b)
    for e in edges:
        el = OxmlElement(f"w:{e}")
        el.set(qn("w:val"), "nil" if none else "single")
        el.set(qn("w:sz"), str(sz))
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        b.append(el)


def cell_margins(cell, top=2.2, left=5.4, bottom=2.2, right=5.4):
    tcPr = cell._tc.get_or_add_tcPr()
    mar = OxmlElement("w:tcMar")
    for k, v in (("top", top), ("left", left), ("bottom", bottom), ("right", right)):
        el = OxmlElement(f"w:{k}")
        el.set(qn("w:w"), str(int(v * 20)))
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    insert_ordered(tcPr, mar)


def table_indent(tbl, pts):
    tblPr = tbl._tbl.tblPr
    ind = OxmlElement("w:tblInd")
    ind.set(qn("w:w"), str(int(pts * 20)))
    ind.set(qn("w:type"), "dxa")
    tblpr_insert(tblPr, ind)


def table_cell_mar(tbl, top=0, left=0, bottom=0, right=0):
    tblPr = tbl._tbl.tblPr
    mar = OxmlElement("w:tblCellMar")
    for k, v in (("top", top), ("left", left), ("bottom", bottom), ("right", right)):
        el = OxmlElement(f"w:{k}")
        el.set(qn("w:w"), str(int(v * 20)))
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    tblpr_insert(tblPr, mar)


def vcenter(cell):
    tcPr = cell._tc.get_or_add_tcPr()
    va = OxmlElement("w:vAlign")
    va.set(qn("w:val"), "center")
    insert_ordered(tcPr, va)


def table_fixed(tbl, widths):
    tblPr = tbl._tbl.tblPr
    lay = tblPr.find(qn("w:tblLayout"))
    if lay is None:
        lay = OxmlElement("w:tblLayout")
        tblpr_insert(tblPr, lay)
    lay.set(qn("w:type"), "fixed")
    tw = tblPr.find(qn("w:tblW"))
    if tw is not None:
        tw.set(qn("w:type"), "dxa")
        tw.set(qn("w:w"), str(int(sum(widths) * 20)))
    for row in tbl.rows:
        for i, w in enumerate(widths):
            row.cells[i].width = Pt(w)
    grid = tbl._tbl.tblGrid
    for i, gc in enumerate(grid.findall(qn("w:gridCol"))):
        gc.set(qn("w:w"), str(int(widths[i] * 20)))


def row_height(row, pts, exact=False):
    trPr = row._tr.get_or_add_trPr()
    h = OxmlElement("w:trHeight")
    h.set(qn("w:val"), str(int(pts * 20)))
    h.set(qn("w:hRule"), "exact" if exact else "atLeast")
    trPr.append(h)


def no_split(row):
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:cantSplit")
    trPr.append(el)


FONTMAP = {"THSarabunNew": "TH Sarabun New", "THSarabunNew-Bold": "TH Sarabun New",
           "LiberationSans": "Liberation Sans", "LiberationSans-Bold": "Liberation Sans",
           "DejaVuSansMono": "DejaVu Sans Mono", "DejaVuSansMono-Bold": "DejaVu Sans Mono",
           "NotoSansThai-Regular": "TH Sarabun New"}


def add_runs(p, runs, base_sz=15.49):
    for r in runs:
        txt = r["t"]
        if not txt:
            continue
        run = p.add_run(txt)
        set_run(run, sz=r.get("sz") or base_sz, bold=r.get("b", False),
                color=r.get("c", INK), font=FONTMAP.get(r.get("fn"), MONO if r.get("mono") else THAI),
                hl="FFE84D" if r.get("hl") else None)


def clear_cell(cell):
    p = cell.paragraphs[0]
    for r in list(p.runs):
        r._element.getparent().remove(r._element)
    return p


def page_break(doc):
    p = doc.add_paragraph()
    para_fmt(p, line=1)
    run = p.add_run()
    br = OxmlElement("w:br")
    br.set(qn("w:type"), "page")
    run._element.append(br)
    return p


# ---------- header / footer ----------
def float_picture(run, x_pt, y_pt):
    drawing = run._element.find(qn("w:drawing"))
    inline = drawing[0]
    anchor = OxmlElement("wp:anchor")
    for k, v in (("distT", "0"), ("distB", "0"), ("distL", "0"), ("distR", "0"),
                 ("simplePos", "0"), ("relativeHeight", "251658240"), ("behindDoc", "0"),
                 ("locked", "0"), ("layoutInCell", "1"), ("allowOverlap", "1")):
        anchor.set(k, v)
    sp = OxmlElement("wp:simplePos")
    sp.set("x", "0")
    sp.set("y", "0")
    ph = OxmlElement("wp:positionH")
    ph.set("relativeFrom", "page")
    po = OxmlElement("wp:posOffset")
    po.text = str(int(x_pt * 12700))
    ph.append(po)
    pv = OxmlElement("wp:positionV")
    pv.set("relativeFrom", "page")
    po2 = OxmlElement("wp:posOffset")
    po2.text = str(int(y_pt * 12700))
    pv.append(po2)
    children = list(inline)
    for el in children:
        inline.remove(el)
    anchor.append(sp)
    anchor.append(ph)
    anchor.append(pv)
    wraps = (qn("wp:wrapNone"), qn("wp:wrapSquare"), qn("wp:wrapTight"),
             qn("wp:wrapThrough"), qn("wp:wrapTopAndBottom"))
    for el in children:
        if el.tag in wraps:
            continue                      # wrapNone is required by CT_Anchor; add our own
        if el.tag == qn("wp:docPr"):
            anchor.append(OxmlElement("wp:wrapNone"))
        anchor.append(el)
    if anchor.find(qn("wp:wrapNone")) is None:
        anchor.append(OxmlElement("wp:wrapNone"))
    drawing.remove(inline)
    drawing.append(anchor)
    return anchor


def build_header(section, badge_png):
    hdr = section.header
    hdr.is_linked_to_previous = False
    p = hdr.paragraphs[0]
    para_fmt(p, before=0, after=0, line=14.0, tabs=[(BODY_W, WD_TAB_ALIGNMENT.RIGHT)])
    set_run(p.add_run(HDR_TEXT), sz=12, color=INK)
    p.add_run("\t")
    run = p.add_run()
    run.add_picture(badge_png, width=Pt(BADGE_WH[0]), height=Pt(BADGE_WH[1]))
    float_picture(run, BADGE_XY[0], BADGE_XY[1])
    # rule under header
    p2 = hdr.add_paragraph()
    para_fmt(p2, before=2.0, after=0, line=1)
    p_border(p2, "bottom", HDR_RULE, 8, 0)
    p2.add_run("").font.size = Pt(1)


def build_footer(section):
    ftr = section.footer
    ftr.is_linked_to_previous = False
    p0 = ftr.paragraphs[0]
    para_fmt(p0, before=0, after=0, line=1)
    tbl = ftr.add_table(rows=1, cols=2, width=Pt(BODY_W))
    tbl.autofit = False
    table_fixed(tbl, [420.0, 76.4])
    table_indent(tbl, 0)
    table_cell_mar(tbl, 0, 0, 0, 0)
    tblPr = tbl._tbl.tblPr
    bd = OxmlElement("w:tblBorders")
    el = OxmlElement("w:top")
    el.set(qn("w:val"), "single")
    el.set(qn("w:sz"), "6")
    el.set(qn("w:space"), "0")
    el.set(qn("w:color"), FTR_RULE)
    bd.append(el)
    for e in ("left", "bottom", "right", "insideH", "insideV"):
        x = OxmlElement(f"w:{e}")
        x.set(qn("w:val"), "nil")
        bd.append(x)
    tblpr_insert(tblPr, bd)
    c1, c2 = tbl.rows[0].cells
    for c in (c1, c2):
        cell_margins(c, 6.0, 0, 0, 0)
    p1 = clear_cell(c1)
    para_fmt(p1, before=0, after=0, line=13.0)
    r = p1.add_run()
    set_run(r, sz=10, bold=True, font=SANS)
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), " PAGE ")
    inner = OxmlElement("w:r")
    rPr = OxmlElement("w:rPr")
    rf = OxmlElement("w:rFonts")
    for a in ("w:ascii", "w:hAnsi"):
        rf.set(qn(a), SANS)
    rPr.append(rf)
    szel = OxmlElement("w:sz")
    szel.set(qn("w:val"), "20")
    rPr.append(szel)
    inner.append(rPr)
    t = OxmlElement("w:t")
    t.text = "1"
    inner.append(t)
    fld.append(inner)
    p1._p.append(fld)
    set_run(p1.add_run(FTR_LEFT.replace("{page}", "")), sz=10, font=SANS)
    p2 = clear_cell(c2)
    para_fmt(p2, before=0, after=0, line=13.0, align=WD_ALIGN_PARAGRAPH.RIGHT)
    sp = p2.add_run("  ")
    set_run(sp, sz=10, font=SANS, hl="000000")
    r2 = p2.add_run(FTR_RIGHT)
    set_run(r2, sz=10, bold=True, color=TLP_COLOR, font=SANS, hl="000000")
    sp2 = p2.add_run("  ")
    set_run(sp2, sz=10, font=SANS, hl="000000")
    return tbl


# ---------- block renderers ----------
def render_para(doc, b, space_before=0):
    sz = b["sz"]
    p = doc.add_paragraph()
    line = adv(sz)
    if b["mono"]:
        left, first, align = TXT_L, 0, None
    elif sz == 13.5:
        left, first, align = TXT_L, 0, WD_ALIGN_PARAGRAPH.CENTER
    elif b.get("bullet"):
        left, first, align = TXT_L + 25.5, -13.7, None
    elif b["x"] >= 300 and b["x1"] > 500:
        left, first, align = TXT_L, 0, WD_ALIGN_PARAGRAPH.RIGHT
    elif b.get("xf", b["x"]) >= 70:
        left, first, align = TXT_L, 25.5, None
    else:
        left, first, align = TXT_L, 0, None
    tabs = [(TXT_L + 25.5, WD_TAB_ALIGNMENT.LEFT)] if b.get("bullet") else None
    para_fmt(p, before=space_before, after=0, line=line, align=align,
             left=left, first=first, tabs=tabs)
    if b.get("bullet"):
        r = p.add_run("•")
        set_run(r, sz=sz * 0.72, color=INK)
        p.add_run("\t")
    add_runs(p, b["runs"], base_sz=sz)
    return p


def render_table(doc, b, space_before=0):
    xs = b["xs"]
    widths = [xs[i + 1] - xs[i] for i in range(len(xs) - 1)]
    rows = b["rows"]
    sz = 13.2
    for r in rows:
        for c in r:
            for run in c["runs"]:
                if run["sz"]:
                    sz = run["sz"]
                    break
            break
        break
    tbl = doc.add_table(rows=len(rows), cols=len(widths))
    tbl.alignment = WD_TABLE_ALIGNMENT.LEFT
    tbl.autofit = False
    table_fixed(tbl, widths)
    table_indent(tbl, xs[0] - ML)
    table_cell_mar(tbl)
    ys = b.get("ys") or []
    for i, r in enumerate(rows):
        row = tbl.rows[i]
        no_split(row)
        if i + 1 < len(ys):
            row_height(row, ys[i + 1] - ys[i])
        for j, c in enumerate(r):
            cell = row.cells[j]
            plain = b.get("plain")
            hdr = b.get("header", True)
            shade_cell(cell, "E8E8E8" if (i == 0 and hdr) else "FFFFFF")
            cell_borders(cell, color=b.get("line_color", "888888"), none=plain)
            cell_margins(cell, top=0, left=0, bottom=0, right=0)
            vcenter(cell)
            p = clear_cell(cell)
            csz = max([r["sz"] for r in c["runs"]], default=sz)
            para_fmt(p, before=space_before if (i == 0 and j == 0) else 0,
                     after=0, line=adv(csz), left=5.4)
            p.paragraph_format.right_indent = Pt(5.4)
            if i == 0 and b.get("header", True):
                for run in c["runs"]:
                    run["b"] = True
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            elif c.get("al") == "center":
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_runs(p, c["runs"], base_sz=sz)
    return tbl


def render_code(doc, b, space_before=0):
    lines = b["lines"]
    n = len(lines)
    tbl = doc.add_table(rows=1 + n, cols=2)
    tbl.autofit = False
    table_fixed(tbl, [19.9, 463.9])
    table_indent(tbl, 5.9)
    table_cell_mar(tbl, 0, 0, 0, 0)
    tblPr = tbl._tbl.tblPr
    bd = OxmlElement("w:tblBorders")
    for e in ("top", "left", "bottom", "right"):
        el = OxmlElement(f"w:{e}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "24")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "000000")
        bd.append(el)
    for e in ("insideH", "insideV"):
        el = OxmlElement(f"w:{e}")
        el.set(qn("w:val"), "nil")
        bd.append(el)
    tblpr_insert(tblPr, bd)

    # title row
    trow = tbl.rows[0]
    no_split(trow)
    row_height(trow, 16.6, exact=True)
    for tc in trow.cells:
        cell_margins(tc, 0, 0, 0, 0)
        shade_cell(tc, "F2F2F2")
        tcp = tc._tc.get_or_add_tcPr()
        tb = OxmlElement("w:tcBorders")
        for e, col, sz in (("bottom", "D6D6D6", 6), ("top", "FFFFFF", 0),
                           ("left", "FFFFFF", 0), ("right", "FFFFFF", 0)):
            el = OxmlElement(f"w:{e}")
            if sz:
                el.set(qn("w:val"), "single")
                el.set(qn("w:sz"), str(sz))
                el.set(qn("w:space"), "0")
                el.set(qn("w:color"), col)
            else:
                el.set(qn("w:val"), "nil")
            tb.append(el)
        insert_ordered(tcp, tb)
    p = clear_cell(trow.cells[1])
    para_fmt(p, before=space_before, after=0, line=16.6, left=-13.5,
             tabs=[(457.7, WD_TAB_ALIGNMENT.RIGHT)])
    r = p.add_run()
    r.add_picture(apath("dots.png"), width=Pt(31.5), height=Pt(7.5))
    for run in b["title"]:
        rr = p.add_run(run["t"])
        set_run(rr, sz=9.49, bold=True, font=MONO)
    p.add_run("\t")
    for run in b["note"]:
        rr = p.add_run(run["t"])
        set_run(rr, sz=8.5, font=THAI, color="777777")

    ys = [l["y"] for l in lines]
    bottom = b["y0"] + b["h"] - 4.6
    for i, ln in enumerate(lines):
        row = tbl.rows[i + 1]
        no_split(row)
        h = (ys[i + 1] - ys[i]) if i + 1 < n else (bottom - ys[i])
        row_height(row, h, exact=True)
        c1, c2 = row.cells[0], row.cells[1]
        cell_margins(c1, 0, 0, 0, 0)
        cell_margins(c2, 0, 6.1, 0, 0)
        tcp = c1._tc.get_or_add_tcPr()
        bb = OxmlElement("w:tcBorders")
        for e, col in (("right", "EDEDED"), ("top", "FFFFFF"), ("left", "FFFFFF"), ("bottom", "FFFFFF")):
            el = OxmlElement(f"w:{e}")
            if e == "right":
                el.set(qn("w:val"), "single")
                el.set(qn("w:sz"), "6")
                el.set(qn("w:space"), "0")
                el.set(qn("w:color"), col)
            else:
                el.set(qn("w:val"), "nil")
            bb.append(el)
        insert_ordered(tcp, bb)
        p1 = clear_cell(c1)
        para_fmt(p1, before=0, after=0, line=h, align=WD_ALIGN_PARAGRAPH.RIGHT)
        r1 = p1.add_run(ln["n"])
        set_run(r1, sz=8.4, font=MONO, color="999999")
        p2 = clear_cell(c2)
        para_fmt(p2, before=0, after=0, line=h)
        for run in ln["runs"]:
            rr = p2.add_run(run["t"])
            set_run(rr, sz=8.4, font=MONO, color=INK, hl="FFE84D" if run.get("hl") else None)
    return tbl


def render_note(doc, b, space_before=0):
    tbl = doc.add_table(rows=1, cols=1)
    tbl.autofit = False
    tbl.alignment = WD_TABLE_ALIGNMENT.LEFT
    table_fixed(tbl, [484.6])
    table_indent(tbl, 62.2 - ML)
    table_cell_mar(tbl, 0, 0, 0, 0)
    cell = tbl.rows[0].cells[0]
    cell_margins(cell, top=2.0, left=6.7, bottom=2.0, right=6.0)
    tcPr = cell._tc.get_or_add_tcPr()
    b_ = OxmlElement("w:tcBorders")
    for e, col, sz in (("top", "FFFFFF", 0), ("bottom", "FFFFFF", 0), ("right", "FFFFFF", 0), ("left", "FFC000", 18)):
        el = OxmlElement(f"w:{e}")
        el.set(qn("w:val"), "single" if sz else "nil")
        if sz:
            el.set(qn("w:sz"), str(sz))
            el.set(qn("w:space"), "0")
            el.set(qn("w:color"), col)
        b_.append(el)
    insert_ordered(tcPr, b_)
    shade_cell(cell, "FAF9F0")
    p = clear_cell(cell)
    para_fmt(p, before=space_before, after=0, line=15.7)
    add_runs(p, b["runs"], base_sz=13.0)
    return tbl


def render_sha(doc, b, space_before=0):
    widths = [131.8, 113.3, 125.6, 110.3]
    tbl = doc.add_table(rows=len(b["rows"]), cols=4)
    tbl.autofit = False
    tbl.alignment = WD_TABLE_ALIGNMENT.LEFT
    table_fixed(tbl, widths)
    table_indent(tbl, 9.4)
    table_cell_mar(tbl, 0, 0, 0, 0)
    for i, r in enumerate(b["rows"]):
        row = tbl.rows[i]
        no_split(row)
        row_height(row, 12.2)
        for j in range(4):
            cell = row.cells[j]
            cell_margins(cell, top=0, left=0, bottom=0, right=0)
            tcPr = cell._tc.get_or_add_tcPr()
            bb = OxmlElement("w:tcBorders")
            for e in ("top", "left", "bottom", "right"):
                el = OxmlElement(f"w:{e}")
                el.set(qn("w:val"), "nil")
                bb.append(el)
            insert_ordered(tcPr, bb)
            p = clear_cell(cell)
            para_fmt(p, before=space_before if (i == 0 and j == 0) else 0,
                     after=0, line=12.2)
            r_ = p.add_run(r[j])
            set_run(r_, sz=8.5, font=MONO)
    return tbl


def render_img(doc, b, space_before=0):
    p = doc.add_paragraph()
    para_fmt(p, before=space_before, after=0, line=1, left=62.6 - ML, atleast=True)
    p.add_run().add_picture(apath(b["path"]), width=Pt(b["w"]), height=Pt(b["h"]))
    return p


# ---------- final schema normalisation (Word is stricter than LibreOffice) ----------
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
PPR_ORDER = ("pStyle keepNext keepLines pageBreakBefore framePr widowControl numPr "
             "suppressLineNumbers pBdr shd tabs suppressAutoHyphens kinsoku wordWrap "
             "overflowPunct topLinePunct autoSpaceDE autoSpaceDN bidi adjustRightInd "
             "snapToGrid spacing ind contextualSpacing mirrorIndents suppressOverlap jc "
             "textDirection textAlignment textboxTightWrap outlineLvl divId cnfStyle rPr "
             "sectPr pPrChange").split()
RPR_ORDER = ("rStyle rFonts b bCs i iCs caps smallCaps strike dstrike outline shadow "
             "emboss imprint noProof snapToGrid vanish webHidden color spacing w kern "
             "position sz szCs highlight u effect bdr shd fitText vertAlign rtl cs em "
             "lang eastAsianLayout specVanish oMath").split()
TRPR_ORDER = ("cnfStyle divId gridBefore gridAfter wBefore wAfter cantSplit trHeight "
              "tblHeader tblCellSpacing jc hidden ins del trPrChange").split()


def _reorder(el, order):
    o = {n: i for i, n in enumerate(order)}
    kids = [c for c in el if isinstance(c.tag, str) and c.tag.startswith(W)]
    if not kids:
        return
    pos = [o.get(c.tag.split("}")[1], 999) for c in kids]
    if pos != sorted(pos):
        for c, p in sorted(zip(kids, pos), key=lambda t: t[1]):
            el.remove(c)
            el.append(c)


def normalise(doc):
    body = doc.element.body
    parts = [body]
    for s in doc.sections:
        for hf in (s.header, s.footer, s.first_page_header, s.first_page_footer):
            try:
                parts.append(hf._element)
            except Exception:
                pass
    n = 0
    for root in parts:
        for tag, order in (("pPr", PPR_ORDER), ("rPr", RPR_ORDER), ("trPr", TRPR_ORDER)):
            for el in root.iter(W + tag):
                _reorder(el, order)
        for el in root.iter(W + "tblPr"):
            _reorder(el, TBLPR_ORDER)
        for el in root.iter(W + "tcPr"):
            _reorder(el, TCPR_ORDER)
        for d in root.iter(qn("wp:docPr")):
            n += 1
            d.set("id", str(n))
    return n


def main():
    badge_png = assets.badge(ADIR, META.get("badge_colors"), META.get("badge_wh", [70.6, 26.3]))
    assets.dots(ADIR, META.get("dots_colors"), META.get("dots_wh", [31.5, 7.5]))
    doc = Document()
    st = doc.styles["Normal"]
    st.font.size = Pt(15.49)
    st.font.name = THAI
    rp = st.element.get_or_add_rPr()
    zcs = OxmlElement("w:szCs")
    zcs.set(qn("w:val"), "31")
    rp.append(zcs)
    rf = st.element.get_or_add_rPr().get_or_add_rFonts()
    for a in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rf.set(qn(a), THAI)
    st.paragraph_format.space_before = Pt(0)
    st.paragraph_format.space_after = Pt(0)

    sec = doc.sections[0]
    sec.page_width = Pt(PAGE_W)
    sec.page_height = Pt(PAGE_H)
    sec.left_margin = Pt(ML)
    sec.right_margin = Pt(MR)
    sec.top_margin = Pt(MT)
    sec.bottom_margin = Pt(MB)
    sec.header_distance = Pt(28.5)
    sec.footer_distance = Pt(25)

    build_header(sec, badge_png)
    build_footer(sec)

    for pi, items in enumerate(MODEL):
        if pi > 0:
            page_break(doc)
        prev_bottom = None
        for b in items:
            sb = b.get("sb")
            if sb is None:
                sb = 0
                if prev_bottom is not None:
                    sb = max(0, round(b["y"] - prev_bottom, 1))
            k = b["k"]
            if k in ("table", "code", "sha") and sb > 0:
                sp = doc.add_paragraph()
                para_fmt(sp, before=0, after=0, line=sb)
                sb = 0
            if k == "p":
                render_para(doc, b, sb)
            elif k == "table":
                render_table(doc, b, sb)
            elif k == "code":
                render_code(doc, b, sb)
            elif k == "note":
                render_note(doc, b, sb)
            elif k == "sha":
                render_sha(doc, b, sb)
            elif k == "img":
                render_img(doc, b, sb)
            prev_bottom = b["y"] + b.get("h", 0)
    normalise(doc)
    out = os.path.join(ADIR, META.get("out_name", "report.docx"))
    doc.save(out)
    print("saved", out)


if __name__ == "__main__":
    main()
