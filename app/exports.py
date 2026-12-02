"""Downloadable reports: PDF (reportlab), Excel (openpyxl) and CSV.

All times are rendered in the configured time zone (Pacific by default). Resource changes are
colored like the dashboard: increases in blue, decreases in red. Headers use the configured brand color.
"""
from __future__ import annotations

import csv
import io
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape
from zoneinfo import ZoneInfo

DEFAULT_BRAND = "1F4E79"
RED = "C62828"
BLUE = "1F6FD1"
BLACK = "1F2933"
MUTED = "5F6B7A"
CAT_COLORS = {"Create": "1E7F5C", "Delete": "C62828", "Hardware": "1F6FD1", "Snapshot": "6E3FA3", "Reconfigure": "8A8F98"}


def brand_of(meta: dict) -> str:
    return (meta.get("accent") or "#" + DEFAULT_BRAND).lstrip("#").upper()
CAT_LABELS = {"Create": "VMs created", "Delete": "VMs deleted", "Hardware": "Hardware changes",
              "Snapshot": "Snapshot operations", "Reconfigure": "Other reconfig"}
ORDER = ["Create", "Delete", "Hardware", "Snapshot", "Reconfigure"]
SHARES = {"low": 1, "normal": 2, "custom": 2.5, "high": 3}


# ----------------------------------------------------------------------------- helpers
def tz_label(tz: str) -> str:
    return "Pacific" if tz == "America/Los_Angeles" else tz


def to_local(ts: str, tz: str) -> datetime:
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).astimezone(ZoneInfo(tz))


def _amount(s):
    if s is None:
        return None
    s = str(s).strip()
    if s in ("", "-", "—") or s.lower() == "unknown":
        return None
    if s.lower() == "unlimited":
        return float("inf")
    if s.lower() in SHARES:
        return SHARES[s.lower()]
    m = re.match(r"^(-?\d[\d,]*(?:\.\d+)?)\s*(TB|GB|MB|KB)?", s, re.I)
    if not m:
        return None
    return float(m[1].replace(",", "")) * {"TB": 1048576, "GB": 1024, "MB": 1, "KB": 1 / 1024}[(m[2] or "MB").upper()]


def direction(change: dict) -> str:
    """'up' / 'down' / '' - uses the stored Direction, or infers it for older records."""
    d = change.get("Direction")
    if d in ("up", "down"):
        return d
    if d == "same":
        return ""
    item = str(change.get("Item", ""))
    if item.endswith(" added"):
        return "up"
    if item.endswith(" removed"):
        return "down"
    b, a = _amount(change.get("Before")), _amount(change.get("After"))
    if b is None or a is None or a == b:
        return ""
    return "up" if a > b else "down"


def overall_direction(r: dict) -> str:
    dirs = {direction(c) for c in r.get("Changes") or []} - {""}
    return dirs.pop() if len(dirs) == 1 else ""


def change_text(r: dict, arrows: bool = True) -> str:
    if r.get("Changes"):
        parts = []
        for c in r["Changes"]:
            d = direction(c)
            mark = {"up": " ▲", "down": " ▼"}.get(d, "") if arrows else {"up": " (increased)", "down": " (decreased)"}.get(d, "")
            parts.append(f"{c['Item']}: {c['Before']} → {c['After']}{mark}")
        return "; ".join(parts)
    return r.get("Summary") or r.get("Action") or ""


def local_details(details: dict, tz: str) -> dict:
    out = {}
    for k, v in (details or {}).items():
        if k.endswith(" (UTC)") and v:
            try:
                out[k[:-6]] = to_local(str(v).replace(" ", "T"), tz).strftime("%Y-%m-%d %H:%M %Z")
                continue
            except Exception:
                pass
        out[k] = v
    return out


_FORMULA = re.compile(r"^[=+@\t\r]|^-[^\s\d]")


def safe_cell(v):
    """Neutralise spreadsheet formula injection (VM names etc. are user-controlled)."""
    if isinstance(v, str) and _FORMULA.match(v):
        return "'" + v
    return v


def summarize(records: list[dict]) -> dict:
    counts = Counter(r["Category"] for r in records)
    by_user: dict = defaultdict(Counter)
    by_vc: dict = defaultdict(Counter)
    for r in records:
        by_user[r.get("User") or "(unknown)"][r["Category"]] += 1
        by_vc[r.get("vCenter") or ""][r["Category"]] += 1
    return {"counts": counts,
            "users": sorted(by_user.items(), key=lambda kv: -sum(kv[1].values())),
            "vcenters": sorted(by_vc.items(), key=lambda kv: -sum(kv[1].values()))}


# ----------------------------------------------------------------------------- CSV
def build_csv(records: list[dict], tz: str, vc_labels: dict | None = None) -> bytes:
    vc_labels = vc_labels or {}
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([f"Time ({tz_label(tz)})", "Time (UTC)", "vCenter", "Datacenter", "Cluster", "Host", "Category", "Event",
                "Admin", "VM", "Status", "Change", "Direction", "Config before", "Config after", "Details", "vCenter message"])
    for r in records:
        d = overall_direction(r)
        w.writerow([safe_cell(x) for x in [
            to_local(r["TimeUtc"], tz).strftime("%Y-%m-%d %H:%M:%S"), r["TimeUtc"],
            vc_labels.get(r.get("vCenter"), r.get("vCenter")), r.get("Datacenter"), r.get("Cluster"), r.get("Host"),
            r.get("Category"), r.get("Action"), r.get("User"), r.get("VM"), r.get("Status"),
            change_text(r, arrows=False), {"up": "Increased", "down": "Decreased"}.get(d, ""),
            r.get("BeforeText"), r.get("AfterText"),
            " | ".join(f"{k}: {v}" for k, v in local_details(r.get("Details"), tz).items()), r.get("Message")]])
    return buf.getvalue().encode("utf-8-sig")


# ----------------------------------------------------------------------------- Excel
def build_xlsx(records: list[dict], meta: dict) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter

    tz = meta["timezone"]
    vc_labels = meta.get("vc_labels", {})
    wb = Workbook()
    hdr_fill = PatternFill("solid", fgColor=brand_of(meta))
    hdr_font = Font(bold=True, color="FFFFFF")
    thin = Side(style="thin", color="E6E3DD")
    border = Border(bottom=thin)
    wrap = Alignment(wrap_text=True, vertical="top")
    top = Alignment(vertical="top")

    def header(ws, row, cols):
        for i, c in enumerate(cols, 1):
            cell = ws.cell(row=row, column=i, value=c)
            cell.fill, cell.font = hdr_fill, hdr_font
            cell.alignment = Alignment(vertical="center")

    # ---- Summary
    ws = wb.active
    ws.title = "Summary"
    ws["A1"] = f"{meta['org_name']} · {meta['title']}" if meta.get("org_name") else meta["title"]
    ws["A1"].font = Font(bold=True, size=16, color="FFFFFF")
    ws["A1"].fill = hdr_fill
    ws.merge_cells("A1:G1")
    ws.row_dimensions[1].height = 28
    info = [("Report", meta.get("label") or "Export"), ("Range", meta["range_text"]),
            ("vCenter", meta.get("scope_text") or "All vCenters"), ("Filters", meta.get("filters_text") or "None"),
            ("Events", len(records)), ("Generated", meta["generated"]), ("Time zone", f"{tz_label(tz)} ({tz})")]
    for i, (k, v) in enumerate(info, 3):
        ws.cell(row=i, column=1, value=k).font = Font(bold=True, color=MUTED)
        ws.cell(row=i, column=2, value=safe_cell(v))
    s = summarize(records)
    row = len(info) + 4
    header(ws, row, ["Category", "Count"])
    for c in ORDER:
        if c == "Reconfigure" and not s["counts"].get(c):
            continue
        row += 1
        ws.cell(row=row, column=1, value=CAT_LABELS[c]).font = Font(bold=True, color=CAT_COLORS[c])
        ws.cell(row=row, column=2, value=s["counts"].get(c, 0))
    for title, rows, lab in (("vCenter", s["vcenters"], vc_labels), ("Admin", s["users"], {})):
        if title == "vCenter" and len(rows) < 2:
            continue
        row += 2
        header(ws, row, [title, "Created", "Deleted", "Hardware", "Snapshots", "Total"])
        for name, cnt in rows:
            row += 1
            vals = [lab.get(name, name), cnt.get("Create", 0), cnt.get("Delete", 0), cnt.get("Hardware", 0),
                    cnt.get("Snapshot", 0), sum(cnt.values())]
            for i, v in enumerate(vals, 1):
                ws.cell(row=row, column=i, value=safe_cell(v)).border = border
            ws.cell(row=row, column=6).font = Font(bold=True)
    ws.column_dimensions["A"].width = 34
    ws.column_dimensions["B"].width = 60
    for col in "CDEFG":
        ws.column_dimensions[col].width = 12

    # ---- Events
    ev = wb.create_sheet("Events")
    cols = [f"Time ({tz_label(tz)})", "vCenter", "Category", "Event", "Admin", "VM", "Cluster", "Host", "Status",
            "Change", "Direction", "Config before", "Config after", "Details"]
    widths = [17, 18, 12, 24, 26, 22, 18, 22, 9, 48, 11, 48, 48, 50]
    header(ev, 1, cols)
    for i, r in enumerate(records, 2):
        d = overall_direction(r)
        vals = [to_local(r["TimeUtc"], tz).replace(tzinfo=None), vc_labels.get(r.get("vCenter"), r.get("vCenter")),
                r.get("Category"), r.get("Action"), r.get("User"), r.get("VM"), r.get("Cluster"), r.get("Host"),
                r.get("Status"), change_text(r), {"up": "Increased", "down": "Decreased"}.get(d, ""),
                r.get("BeforeText"), r.get("AfterText"),
                "\n".join(f"{k}: {v}" for k, v in local_details(r.get("Details"), tz).items())]
        for j, v in enumerate(vals, 1):
            cell = ev.cell(row=i, column=j, value=safe_cell(v))
            cell.alignment = wrap if j in (10, 12, 13, 14) else top
        ev.cell(row=i, column=1).number_format = "yyyy-mm-dd hh:mm"
        ev.cell(row=i, column=3).font = Font(bold=True, color=CAT_COLORS.get(r.get("Category"), BLACK))
        if d:
            color = BLUE if d == "up" else RED
            ev.cell(row=i, column=10).font = Font(bold=True, color=color)
            ev.cell(row=i, column=11).font = Font(bold=True, color=color)
        if r.get("Status") not in (None, "success", "ok"):
            ev.cell(row=i, column=9).font = Font(bold=True, color=RED)
    for j, wdt in enumerate(widths, 1):
        ev.column_dimensions[get_column_letter(j)].width = wdt
    ev.freeze_panes = "A2"
    ev.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{max(1, len(records) + 1)}"

    # ---- Resource changes (one row per CPU / memory / disk change)
    ch = wb.create_sheet("Resource changes")
    ccols = [f"Time ({tz_label(tz)})", "vCenter", "Admin", "VM", "Area", "Item", "Before", "After", "Direction"]
    header(ch, 1, ccols)
    row = 1
    for r in records:
        for c in r.get("Changes") or []:
            row += 1
            d = direction(c)
            vals = [to_local(r["TimeUtc"], tz).replace(tzinfo=None), vc_labels.get(r.get("vCenter"), r.get("vCenter")),
                    r.get("User"), r.get("VM"), c.get("Area"), c.get("Item"), c.get("Before"), c.get("After"),
                    {"up": "Increased ▲", "down": "Decreased ▼"}.get(d, "")]
            for j, v in enumerate(vals, 1):
                ch.cell(row=row, column=j, value=safe_cell(v)).alignment = top
            ch.cell(row=row, column=1).number_format = "yyyy-mm-dd hh:mm"
            if d:
                color = BLUE if d == "up" else RED
                for j in (8, 9):
                    ch.cell(row=row, column=j).font = Font(bold=True, color=color)
    for j, wdt in enumerate([17, 18, 26, 22, 9, 26, 22, 30, 14], 1):
        ch.column_dimensions[get_column_letter(j)].width = wdt
    ch.freeze_panes = "A2"
    ch.auto_filter.ref = f"A1:I{max(1, row)}"

    for sheet in wb.worksheets:                    # print nicely: landscape, fit all columns on the page width
        sheet.page_setup.orientation = "landscape"
        sheet.page_setup.fitToWidth = 1
        sheet.page_setup.fitToHeight = 0
        sheet.sheet_properties.pageSetUpPr.fitToPage = True
        sheet.print_title_rows = "1:1" if sheet.title != "Summary" else None
        sheet.oddFooter.center.text = f"{meta.get('org_name') or meta['title']} · Page &P of &N"
    wb.properties.title = meta["title"]
    wb.properties.creator = meta.get("org_name") or meta["title"]
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


# ----------------------------------------------------------------------------- PDF
_FONT_DIRS = ["/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu"]


def _register_fonts():
    """Use DejaVu (has ▲ ▼ and → glyphs) when available, otherwise built-in Helvetica/Times."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    for d in _FONT_DIRS:
        p = Path(d)
        if (p / "DejaVuSans.ttf").is_file() and (p / "DejaVuSans-Bold.ttf").is_file():
            try:
                if "DejaVu" not in pdfmetrics.getRegisteredFontNames():
                    pdfmetrics.registerFont(TTFont("DejaVu", str(p / "DejaVuSans.ttf")))
                    pdfmetrics.registerFont(TTFont("DejaVu-Bold", str(p / "DejaVuSans-Bold.ttf")))
                    serif = p / "DejaVuSerif-Bold.ttf"
                    pdfmetrics.registerFont(TTFont("DejaVuSerif-Bold", str(serif if serif.is_file() else p / "DejaVuSans-Bold.ttf")))
                return "DejaVu", "DejaVu-Bold", "DejaVuSerif-Bold", True
            except Exception:
                break
    return "Helvetica", "Helvetica-Bold", "Times-Bold", False


def build_pdf(records: list[dict], meta: dict, max_rows: int = 3000) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import landscape, letter
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import LongTable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    tz = meta["timezone"]
    vc_labels = meta.get("vc_labels", {})
    brand = brand_of(meta)
    font, bold, serif, unicode_ok = _register_fonts()
    up_mark, down_mark = (" ▲", " ▼") if unicode_ok else (" (+)", " (−)")
    arrow = " → " if unicode_ok else " -> "
    C = lambda h: colors.HexColor("#" + h)  # noqa: E731

    st = {
        "title": ParagraphStyle("t", fontName=serif, fontSize=18, leading=22, textColor=C(BLACK)),
        "sub": ParagraphStyle("s", fontName=font, fontSize=9, leading=12, textColor=C(MUTED)),
        "h2": ParagraphStyle("h", fontName=serif, fontSize=12, leading=15, spaceBefore=8, spaceAfter=4, textColor=C(BLACK)),
        "cell": ParagraphStyle("c", fontName=font, fontSize=7.5, leading=9.5, textColor=C(BLACK)),
        "small": ParagraphStyle("m", fontName=font, fontSize=6.5, leading=8.5, textColor=C(MUTED)),
        "th": ParagraphStyle("th", fontName=bold, fontSize=7.5, leading=9.5, textColor=colors.white),
        "kpi_n": ParagraphStyle("kn", fontName=serif, fontSize=20, leading=23, textColor=C(BLACK)),
        "kpi_l": ParagraphStyle("kl", fontName=font, fontSize=8, leading=10, textColor=C(MUTED)),
    }
    P = lambda text, s="cell": Paragraph(text, st[s])  # noqa: E731
    E = lambda v: xml_escape("" if v is None else str(v))  # noqa: E731

    buf = io.BytesIO()
    page = landscape(letter)
    doc = SimpleDocTemplate(buf, pagesize=page, leftMargin=0.45 * inch, rightMargin=0.45 * inch,
                            topMargin=0.85 * inch, bottomMargin=0.55 * inch,
                            title=f"{meta['title']} - {meta.get('label') or 'Report'}", author=meta.get("org_name") or meta["title"])

    def decorate(canvas, _doc):
        w, h = page
        canvas.saveState()
        canvas.setFillColor(C(brand))
        canvas.rect(0, h - 0.5 * inch, w, 0.5 * inch, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont(serif, 15)
        canvas.drawString(0.45 * inch, h - 0.33 * inch, meta.get("org_name") or meta["title"])
        if meta.get("org_name"):
            canvas.setFont(font, 8)
            canvas.drawRightString(w - 0.45 * inch, h - 0.31 * inch, meta["title"])
        canvas.setFillColor(C(MUTED))
        canvas.setFont(font, 7)
        canvas.drawString(0.45 * inch, 0.3 * inch,
                          f"Generated {meta['generated']} · All times {tz_label(tz)} · {meta.get('scope_text') or 'All vCenters'}")
        canvas.drawRightString(w - 0.45 * inch, 0.3 * inch, f"Page {_doc.page}")
        canvas.restoreState()

    s = summarize(records)
    story = [P(E(f"{meta['title']} — {meta.get('label') or 'Report'}"), "title"), Spacer(1, 3),
             P(E(meta["range_text"]), "sub"),
             P(f"<b>vCenter:</b> {E(meta.get('scope_text') or 'All vCenters')}"
               + (f" &nbsp;·&nbsp; <b>Filters:</b> {E(meta['filters_text'])}" if meta.get("filters_text") else "")
               + f" &nbsp;·&nbsp; <b>Events:</b> {len(records):,}", "sub"), Spacer(1, 10)]

    # KPI cards
    cats = [c for c in ORDER if c != "Reconfigure" or s["counts"].get(c)]
    kpi = Table([[[P(f"{s['counts'].get(c, 0):,}", "kpi_n"), P(E(CAT_LABELS[c]), "kpi_l")] for c in cats]],
                colWidths=[(page[0] - 0.9 * inch) / len(cats)] * len(cats))
    kst = [("BACKGROUND", (0, 0), (-1, -1), C("F9FAFB")), ("BOX", (0, 0), (-1, -1), 0.5, C("E3E8EF")),
           ("INNERGRID", (0, 0), (-1, -1), 6, colors.white), ("TOPPADDING", (0, 0), (-1, -1), 7),
           ("BOTTOMPADDING", (0, 0), (-1, -1), 7), ("LEFTPADDING", (0, 0), (-1, -1), 10)]
    for i, c in enumerate(cats):
        kst.append(("LINEBEFORE", (i, 0), (i, 0), 3, C(CAT_COLORS[c])))
    kpi.setStyle(TableStyle(kst))
    story += [kpi, Spacer(1, 6)]

    def count_table(title, rows, labels):
        data = [[P(title, "th")] + [P(x, "th") for x in ("Created", "Deleted", "Hardware", "Snapshots", "Total")]]
        for name, cnt in rows:
            data.append([P(E(labels.get(name, name))), *[P(str(cnt.get(k, 0))) for k in ("Create", "Delete", "Hardware", "Snapshot")],
                         P(f"<b>{sum(cnt.values())}</b>")])
        t = Table(data, colWidths=[3.2 * inch] + [0.9 * inch] * 5, repeatRows=1, hAlign="LEFT")
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), C(brand)),
                               ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, C("F9FAFB")]),
                               ("LINEBELOW", (0, 1), (-1, -1), 0.25, C("E3E8EF")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    if len(s["vcenters"]) > 1:
        story += [P("Changes by vCenter", "h2"), count_table("vCenter", s["vcenters"], vc_labels)]
    if s["users"]:
        story += [P("Changes by admin", "h2"), count_table("Admin", s["users"][:25], {})]

    # Events table
    multi = len({r.get("vCenter") for r in records}) > 1
    story.append(P("Event details" + (f" (first {max_rows:,} of {len(records):,})" if len(records) > max_rows else ""), "h2"))
    story.append(P(f'<font color="#{BLUE}"><b>{up_mark.strip()} Increased</b></font> &nbsp;&nbsp; '
                   f'<font color="#{RED}"><b>{down_mark.strip()} Decreased</b></font>', "small"))
    story.append(Spacer(1, 3))
    heads = ["Time", "Event", "Admin"] + (["vCenter"] if multi else []) + ["VM", "Change", "Before", "After"]
    avail = page[0] - 0.9 * inch
    fixed = [0.95, 1.25, 1.25] + ([0.95] if multi else []) + [1.15]
    rest = (avail / inch - sum(fixed))
    widths = [w * inch for w in fixed] + [rest * 0.40 * inch, rest * 0.30 * inch, rest * 0.30 * inch]
    data = [[P(h, "th") for h in heads]]
    for r in records[:max_rows]:
        t = to_local(r["TimeUtc"], tz)
        cat_col = CAT_COLORS.get(r.get("Category"), BLACK)
        ev = f'<font color="#{cat_col}"><b>{E(r.get("Action"))}</b></font>'
        if r.get("Status") not in (None, "success", "ok"):
            ev += f'<br/><font color="#{RED}"><b>{E(str(r["Status"]).upper())}</b></font>'
        if r.get("Changes"):
            lines = []
            for c in r["Changes"]:
                d = direction(c)
                col = BLUE if d == "up" else RED if d == "down" else BLACK
                mark = up_mark if d == "up" else down_mark if d == "down" else ""
                lines.append(f"<b>{E(c['Item'])}</b>: {E(c['Before'])}{arrow}<font color=\"#{col}\"><b>{E(c['After'])}{mark}</b></font>")
            chg = "<br/>".join(lines)
        else:
            chg = E(r.get("Summary") or "")
            err = (r.get("Details") or {}).get("Error")
            if err:
                chg += f'<br/><font color="#{RED}">{E(err)}</font>'
        row = [P(f"{t:%Y-%m-%d}<br/>{t:%H:%M %Z}"), P(ev), P(E(r.get("User")))]
        if multi:
            row.append(P(E(vc_labels.get(r.get("vCenter"), r.get("vCenter")))))
        row += [P(f"<b>{E(r.get('VM'))}</b><br/><font color=\"#{MUTED}\">{E(r.get('Cluster') or '')}</font>"),
                P(chg), P(E(r.get("BeforeText")), "small"), P(E(r.get("AfterText")), "small")]
        data.append(row)
    if len(data) == 1:
        data.append([P("No VM creation, deletion, hardware or snapshot changes in this period.")] + [P("")] * (len(heads) - 1))
    table = LongTable(data, colWidths=widths, repeatRows=1)
    table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), C(brand)),
                               ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, C("F9FAFB")]),
                               ("LINEBELOW", (0, 1), (-1, -1), 0.25, C("E3E8EF")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    story.append(table)
    if len(records) > max_rows:
        story += [Spacer(1, 6), P(f"Showing the first {max_rows:,} of {len(records):,} events. "
                                  "Download the Excel or CSV export for the complete list.", "sub")]
    doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return buf.getvalue()
