"""Report outputs: CSV, standalone HTML dashboard, and SMTP email."""
from __future__ import annotations

import base64
import csv
import io
import json
import logging
import mimetypes
import smtplib
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import make_msgid
from pathlib import Path
from zoneinfo import ZoneInfo

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .config import Report, Settings, parse_window
from .db import DB
from .model import iso

log = logging.getLogger("vcaudit.reports")
HERE = Path(__file__).parent
env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(["html"]))

CAT_COLORS = {"Create": "#1E7F5C", "Delete": "#C62828", "Hardware": "#1F6FD1", "Snapshot": "#6E3FA3", "Reconfigure": "#8A8F98"}
CAT_LABELS = {"Create": "VMs created", "Delete": "VMs deleted", "Hardware": "Hardware changes",
              "Snapshot": "Snapshot operations", "Reconfigure": "Other reconfig"}
LOGO_NAMES = ["logo.svg", "logo.png", "logo.jpg", "logo.webp"]


def find_logo(s: Settings) -> Path | None:
    """Logo uploaded in the app (/data/branding) wins over the mounted ./branding folder."""
    for d in (Path(s.data_dir) / "branding", Path(s.branding_dir)):
        for n in LOGO_NAMES:
            p = d / n
            if p.is_file():
                return p
    return None


def _data_uri(p: Path) -> str:
    mt = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
    return f"data:{mt};base64,{base64.b64encode(p.read_bytes()).decode()}"


def local(ts: str, tz: str) -> str:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(ZoneInfo(tz)).strftime("%Y-%m-%d %H:%M")


# ------------------------------------------------------------------------- CSV
def _tzname(tz: str) -> str:
    return "Pacific" if tz == "America/Los_Angeles" else tz


def _local_details(details: dict, tz: str) -> dict:
    """Show stored '... (UTC)' timestamps in the report time zone."""
    out = {}
    for k, v in details.items():
        if k.endswith(" (UTC)") and v:
            try:
                out[k[:-6]] = local(str(v).replace(" ", "T"), tz) + f" {_tzname(tz)}"
                continue
            except Exception:
                pass
        out[k] = v
    return out



def to_csv(records: list[dict], tz: str) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([f"Time ({_tzname(tz)})", "Time (UTC)", "vCenter", "Datacenter", "Cluster", "Host", "Category", "Action", "User",
                "VM", "Status", "Change", "Config before", "Config after", "Details", "Message"])
    for r in records:
        w.writerow([local(r["TimeUtc"], tz), r["TimeUtc"], r["vCenter"], r["Datacenter"], r["Cluster"], r["Host"],
                    r["Category"], r["Action"], r["User"], r["VM"], r["Status"], r["Summary"], r["BeforeText"],
                    r["AfterText"], " | ".join(f"{k}: {v}" for k, v in _local_details(r.get("Details") or {}, tz).items()), r["Message"]])
    return buf.getvalue()


# ------------------------------------------------------------------------- dashboard
def render_dashboard(s: Settings, embedded: dict | None = None) -> str:
    """embedded=None -> live mode (fetches /api). Otherwise a self-contained snapshot."""
    logo = find_logo(s)
    fonts = {}
    if embedded is not None:
        fd = HERE / "static" / "fonts"
        fonts = {n: _data_uri(fd / f) for n, f in [
            ("sans", "source-sans-3-latin-wght-normal.woff2"),
            ("sans_italic", "source-sans-3-latin-wght-italic.woff2"),
            ("serif", "source-serif-4-latin-wght-normal.woff2")] if (fd / f).is_file()}
        logo_url = _data_uri(logo) if logo else ""
    else:
        logo_url = f"branding/{logo.name}" if logo else ""
    data_json = "null" if embedded is None else json.dumps(embedded, default=str).replace("</", "<\\/")
    return env.get_template("dashboard.html").render(
        title=s.title, org_name=s.org_name, logo_url=logo_url, fonts=fonts, data_json=data_json,
        live=embedded is None, timezone=s.timezone, accent=s.accent_color)


def vcenter_meta(s: Settings, records: list[dict], scope: list[str] | None = None) -> list[dict]:
    names = list(dict.fromkeys((scope or [v.name for v in s.vcenters]) + sorted({r["vCenter"] for r in records})))
    labels = {v.name: v for v in s.vcenters}
    return [{"name": n, "label": labels[n].display if n in labels else n, "site": labels[n].site if n in labels else ""}
            for n in names]


def snapshot_payload(s: Settings, records: list[dict], start: datetime, end: datetime, label: str,
                     scope: list[str] | None = None) -> dict:
    tz = ZoneInfo(s.timezone)
    return {"meta": {"title": s.title, "orgName": s.org_name, "vCenters": vcenter_meta(s, records, scope),
                     "scope": scope or [],
                     "startUtc": iso(start), "endUtc": iso(end), "label": label,
                     "rangeText": f"{start.astimezone(tz):%a %d %b %Y %H:%M} – {end.astimezone(tz):%a %d %b %Y %H:%M}",
                     "generated": datetime.now(tz).strftime("%Y-%m-%d %H:%M %Z")},
            "events": records}


# ------------------------------------------------------------------------- email
def render_email(s: Settings, records: list[dict], start: datetime, end: datetime, name: str, logo_cid: str | None,
                 scope: list[str] | None = None) -> str:
    tz = ZoneInfo(s.timezone)
    counts = Counter(r["Category"] for r in records)
    vcs = vcenter_meta(s, records, scope)
    by_vc: dict = {v["name"]: Counter() for v in vcs}
    for r in records:
        by_vc.setdefault(r["vCenter"], Counter())[r["Category"]] += 1
    vc_rows = [{**v, "c": by_vc.get(v["name"], Counter())} for v in vcs]
    by_user: dict = defaultdict(Counter)
    for r in records:
        by_user[r["User"]][r["Category"]] += 1
    users = sorted(by_user.items(), key=lambda kv: -sum(kv[1].values()))
    rows = []
    for r in records[: s.max_rows_in_email]:
        rows.append({**r, "local": local(r["TimeUtc"], s.timezone), "color": CAT_COLORS.get(r["Category"], "#4D4F53")})
    return env.get_template("email.html").render(
        s=s, name=name, counts=counts, users=users, rows=rows, vc_rows=vc_rows, multi_vc=len(vcs) > 1,
        vc_labels={v["name"]: v["label"] for v in vcs},
        scope_text=", ".join(v["label"] for v in vcs if not scope or v["name"] in scope) if scope else "All vCenters", total=len(records), cat_colors=CAT_COLORS,
        cat_labels=CAT_LABELS, logo_cid=logo_cid[1:-1] if logo_cid else None,
        range_text=f"{start.astimezone(tz):%a %d %b %Y %H:%M} – {end.astimezone(tz):%a %d %b %Y %H:%M %Z}",
        generated=datetime.now(tz).strftime("%Y-%m-%d %H:%M %Z"),
        dashboard_url=s.base_url.rstrip("/") + "/" if s.base_url else None)


def _smtp_send(s: Settings, msg: EmailMessage, rcpts: list[str]) -> None:
    smtp_cls = smtplib.SMTP_SSL if s.smtp_ssl else smtplib.SMTP
    with smtp_cls(s.smtp_host, s.smtp_port, timeout=60) as smtp:
        if s.smtp_starttls and not s.smtp_ssl:
            smtp.starttls()
        if s.smtp_user and s.smtp_password:
            smtp.login(s.smtp_user, s.smtp_password)
        smtp.send_message(msg, to_addrs=rcpts)


def _headers(s: Settings, msg: EmailMessage, to: list[str], cc: list[str] | None) -> None:
    from email.utils import formataddr
    if not s.smtp_host:
        raise RuntimeError("No SMTP relay host configured (Settings → Email & reports)")
    if not s.smtp_from or s.smtp_from.endswith("@localhost"):
        raise RuntimeError("No sender address configured (Settings → Email & reports)")
    msg["From"] = formataddr((s.smtp_from_name, s.smtp_from)) if s.smtp_from_name else s.smtp_from
    msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    if s.smtp_reply_to:
        msg["Reply-To"] = s.smtp_reply_to


def send_test_email(s: Settings, to: list[str]) -> dict:
    """Plain test message using the current SMTP settings."""
    if not to:
        raise RuntimeError("Enter a recipient")
    msg = EmailMessage()
    msg["Subject"] = f"{s.subject_prefix} Test email".strip()
    _headers(s, msg, to, None)
    msg.set_content(f"This is a test email from {s.title} ({s.org_name}).\n\nRelay: {s.smtp_host}:{s.smtp_port} "
                    f"({'SSL' if s.smtp_ssl else 'STARTTLS' if s.smtp_starttls else 'no TLS'})"
                    f"{', authenticated as ' + s.smtp_user if s.smtp_user else ''}.\nIf you can read this, email reports will work.")
    _smtp_send(s, msg, list(to))
    log.info("Test email sent to %s", to)
    return {"status": "sent"}


def send_report(s: Settings, db: DB, start: datetime, end: datetime, to: list[str], cc: list[str] | None = None,
                name: str = "Custom", send_when_empty: bool = True, vcenters: list[str] | None = None,
                formats: list[str] | None = None) -> dict:
    if not to:
        raise RuntimeError("No recipients")
    scope = [v for v in (vcenters or []) if v]
    formats = formats or ["html", "csv"]
    records = db.query_events(start=iso(start), end=iso(end), vcenter=",".join(scope) or None, limit=100000)
    if not records and not send_when_empty:
        log.info("Report '%s': no events, skipped", name)
        return {"status": "skipped", "events": 0}
    tz = ZoneInfo(s.timezone)
    counts = Counter(r["Category"] for r in records)
    summary = ", ".join(f"{counts[c]} {k}" for c, k in
                        [("Create", "created"), ("Delete", "deleted"), ("Hardware", "hardware"), ("Snapshot", "snapshot")]
                        if counts.get(c)) or "no changes"

    msg = EmailMessage()
    labels = {v.name: v.display for v in s.vcenters}
    scope_tag = f" [{', '.join(labels.get(x, x) for x in scope)}]" if scope else ""
    msg["Subject"] = (f"{s.subject_prefix}{scope_tag} {name}: {start.astimezone(tz):%d %b %H:%M} – "
                      f"{end.astimezone(tz):%d %b %H:%M} · {summary}").strip()
    _headers(s, msg, to, cc)
    logo = find_logo(s)
    logo_cid = make_msgid(domain="vcaudit") if logo and logo.suffix.lower() in (".png", ".jpg") else None
    html = render_email(s, records, start, end, name, logo_cid, scope)
    msg.set_content(f"{name} vCenter change report: {summary}. Open the HTML version or the attachments.")
    msg.add_alternative(html, subtype="html")
    if logo_cid:
        msg.get_payload()[1].add_related(logo.read_bytes(), maintype="image",
                                         subtype="png" if logo.suffix.lower() == ".png" else "jpeg", cid=logo_cid)
    stamp = f"{start.astimezone(tz):%Y%m%d-%H%M}_to_{end.astimezone(tz):%Y%m%d-%H%M}"
    from . import exports
    meta = {"title": s.title, "org_name": s.org_name, "timezone": s.timezone, "label": name, "accent": s.accent_color,
            "range_text": f"{start.astimezone(tz):%a %b %d, %Y %I:%M %p} – {end.astimezone(tz):%a %b %d, %Y %I:%M %p %Z}",
            "scope_text": ", ".join(labels.get(x, x) for x in scope) if scope else "All vCenters", "filters_text": "",
            "vc_labels": labels, "generated": datetime.now(tz).strftime("%Y-%m-%d %H:%M %Z")}
    if "pdf" in formats:
        msg.add_attachment(exports.build_pdf(records, meta), maintype="application", subtype="pdf", filename=f"vcenter-changes_{stamp}.pdf")
    if "xlsx" in formats:
        msg.add_attachment(exports.build_xlsx(records, meta), maintype="application",
                           subtype="vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename=f"vcenter-changes_{stamp}.xlsx")
    if "csv" in formats:
        msg.add_attachment(exports.build_csv(records, s.timezone, labels), maintype="text", subtype="csv",
                           filename=f"vcenter-changes_{stamp}.csv")
    if "html" in formats:
        msg.add_attachment(render_dashboard(s, snapshot_payload(s, records, start, end, name, scope)).encode(),
                           maintype="text", subtype="html", filename=f"vcenter-changes_{stamp}.html")
    _smtp_send(s, msg, list(to) + list(cc or []))
    log.info("Report '%s' (%s) sent to %s (%d events)", name, scope or "all vCenters", to, len(records))
    return {"status": "sent", "events": len(records)}


def run_scheduled_report(s: Settings, db: DB, rep: Report) -> dict:
    from .appsettings import window_bounds
    try:
        start, end = window_bounds(rep.window, s.timezone)
    except Exception:
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=parse_window(rep.window))
    return send_report(s, db, start, end, rep.to, rep.cc, rep.name, rep.send_when_empty, rep.vcenters,
                       getattr(rep, "formats", None))
