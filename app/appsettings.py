"""All application settings editable in the app (Settings page).

Precedence: built-in defaults  <  config.yaml / .env (optional bootstrap)  <  values saved in the app.
Each section is stored as JSON in ``app_settings`` under ``cfg.<section>``; secrets (SMTP password,
SAML SP private key) are stored encrypted under their own keys.
"""
from __future__ import annotations

import copy
import re
import uuid
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo, available_timezones

from .config import Report, Settings

EMAIL_RX = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")
TIME_RX = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
WEEKDAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
WINDOWS = {"24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days",
           "prev_week": "Previous calendar week (Mon–Sun)", "prev_month": "Previous calendar month",
           "prev_3_months": "Previous 3 calendar months"}
SECTIONS = ("general", "collection", "smtp", "reports", "auth", "saml")


class SettingsError(ValueError):
    pass


# ----------------------------------------------------------------------------- helpers
def _emails(v) -> list[str]:
    if isinstance(v, str):
        v = re.split(r"[,;\s]+", v)
    out = [x.strip() for x in (v or []) if str(x).strip()]
    bad = [x for x in out if not EMAIL_RX.match(x)]
    if bad:
        raise SettingsError(f"Invalid email address: {', '.join(bad)}")
    return out


def _lines(v) -> list[str]:
    if isinstance(v, str):
        v = re.split(r"[\n,;]+", v)
    return [str(x).strip() for x in (v or []) if str(x).strip()]


def _int(v, lo, hi, name):
    try:
        i = int(v)
        assert lo <= i <= hi
        return i
    except Exception:
        raise SettingsError(f"{name} must be a number between {lo} and {hi}")


def _color(v: str) -> str:
    v = (v or "").strip()
    if not re.fullmatch(r"#[0-9A-Fa-f]{6}", v):
        raise SettingsError("Brand color must be a hex color like #1F4E79")
    return v.upper()


def freq_to_cron(f: dict) -> str:
    t = (f or {}).get("type", "daily")
    if t == "cron":
        cron = (f.get("cron") or "").strip()
        if len(cron.split()) != 5:
            raise SettingsError("Custom schedule must be a 5-field cron expression, e.g. '0 7 * * mon-fri'")
        return cron
    m = TIME_RX.match((f.get("time") or "07:00").strip())
    if not m:
        raise SettingsError("Time must be HH:MM (24-hour), e.g. 07:00")
    hh, mm = int(m[1]), int(m[2])
    if t == "daily":
        return f"{mm} {hh} * * *"
    if t == "weekdays":
        return f"{mm} {hh} * * mon-fri"
    if t == "weekly":
        wd = (f.get("weekday") or "mon").lower()[:3]
        if wd not in WEEKDAYS:
            raise SettingsError("Weekday must be one of " + ", ".join(WEEKDAYS))
        return f"{mm} {hh} * * {wd}"
    if t == "monthly":
        return f"{mm} {hh} {_int(f.get('day', 1), 1, 28, 'Day of month')} * *"
    raise SettingsError(f"Unknown frequency type '{t}'")


def describe_frequency(f: dict) -> str:
    t = (f or {}).get("type", "daily")
    tm = f.get("time", "07:00")
    return {"daily": f"Every day at {tm}", "weekdays": f"Weekdays (Mon–Fri) at {tm}",
            "weekly": f"Every {(f.get('weekday') or 'mon').capitalize()} at {tm}",
            "monthly": f"Monthly on day {f.get('day', 1)} at {tm}", "cron": f"Cron: {f.get('cron', '')}"}.get(t, t)


def window_bounds(window: str, tz: str, now: datetime | None = None) -> tuple[datetime, datetime]:
    """Report period for a window code, computed in the report time zone."""
    z = ZoneInfo(tz)
    now = (now or datetime.now(z)).astimezone(z)
    if window in ("prev_month", "prev_3_months"):
        n = 1 if window == "prev_month" else 3
        first_this = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        y, m = first_this.year, first_this.month - n
        while m < 1:
            m += 12
            y -= 1
        return first_this.replace(year=y, month=m), first_this - timedelta(seconds=1)
    if window == "prev_week":
        monday = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
        return monday - timedelta(days=7), monday - timedelta(seconds=1)
    m = re.fullmatch(r"(\d+)([hdw])", window or "")
    if not m:
        raise SettingsError(f"Unknown report window '{window}'")
    delta = {"h": timedelta(hours=1), "d": timedelta(days=1), "w": timedelta(weeks=1)}[m[2]] * int(m[1])
    return now - delta, now


# ----------------------------------------------------------------------------- per-section validation
def validate(section: str, d: dict, s: Settings) -> dict:
    d = d or {}
    if section == "general":
        tz = (d.get("timezone") or "America/Los_Angeles").strip()
        if tz not in available_timezones():
            raise SettingsError(f"Unknown time zone '{tz}' (e.g. America/Los_Angeles)")
        base = (d.get("base_url") or "").strip().rstrip("/")
        if base and not re.match(r"^https?://[^\s/]+(:\d+)?(/.*)?$", base):
            raise SettingsError("Dashboard URL must look like https://vcaudit.example.com")
        return {"title": (d.get("title") or "vCenter Change Audit").strip()[:80],
                "org_name": (d.get("org_name") or "").strip()[:80],
                "accent_color": _color(d.get("accent_color") or "#1F4E79"),
                "timezone": tz, "base_url": base,
                "retention_days": _int(d.get("retention_days", 365), 7, 3650, "Retention (days)")}
    if section == "collection":
        return {"interval_minutes": _int(d.get("interval_minutes", 15), 1, 1440, "Collection interval (minutes)"),
                "backfill_days": _int(d.get("backfill_days", 30), 1, 365, "Backfill (days)"),
                "overlap_minutes": _int(d.get("overlap_minutes", 10), 0, 240, "Overlap (minutes)"),
                "max_parallel": _int(d.get("max_parallel", 4), 1, 32, "Parallel vCenters"),
                "include_system_events": bool(d.get("include_system_events", False)),
                "include_non_hardware_reconfig": bool(d.get("include_non_hardware_reconfig", False)),
                "exclude_users": _lines(d.get("exclude_users")), "include_users": _lines(d.get("include_users"))}
    if section == "smtp":
        sec = d.get("security", "none")
        if sec not in ("none", "starttls", "ssl"):
            raise SettingsError("Security must be none, starttls or ssl")
        host = (d.get("host") or "").strip()
        if host and not re.match(r"^[A-Za-z0-9.-]+$", host):
            raise SettingsError("Relay host must be a host name, e.g. smtp.example.com")
        frm = (d.get("from") or "").strip()
        if frm and not EMAIL_RX.match(frm):
            raise SettingsError("Sender address must be an email address")
        return {"host": host, "port": _int(d.get("port", 25), 1, 65535, "Port"), "security": sec,
                "from": frm, "from_name": (d.get("from_name") or "").strip()[:80],
                "reply_to": ",".join(_emails(d.get("reply_to") or "")),
                "username": (d.get("username") or "").strip(),
                "subject_prefix": (d.get("subject_prefix") or "[vCenter Audit]").strip()[:40],
                "max_rows_in_email": _int(d.get("max_rows_in_email", 300), 10, 5000, "Rows in email body")}
    if section == "reports":
        out = []
        names = set()
        valid_vcs = {v.name for v in s.vcenters}
        for r in d.get("reports", d if isinstance(d, list) else []):
            name = (r.get("name") or "").strip()
            if not name:
                raise SettingsError("Every report needs a name")
            if name.lower() in names:
                raise SettingsError(f"Duplicate report name '{name}'")
            names.add(name.lower())
            freq = r.get("frequency") or {"type": "daily", "time": "07:00"}
            freq_to_cron(freq)                                           # validates
            window = r.get("window") or "24h"
            window_bounds(window, "UTC")                                  # validates
            to = _emails(r.get("to"))
            if r.get("enabled", True) and not to:
                raise SettingsError(f"Report '{name}' needs at least one recipient")
            vcs = [x for x in (r.get("vcenters") or []) if x]
            unknown = [x for x in vcs if x not in valid_vcs]
            if unknown:
                raise SettingsError(f"Report '{name}': unknown vCenter(s) {unknown}")
            out.append({"id": r.get("id") or uuid.uuid4().hex[:10], "name": name[:80], "enabled": bool(r.get("enabled", True)),
                        "frequency": freq, "window": window, "to": to, "cc": _emails(r.get("cc")), "vcenters": vcs,
                        "send_when_empty": bool(r.get("send_when_empty", True)),
                        "formats": [f for f in (r.get("formats") or ["html", "csv"]) if f in ("html", "csv", "xlsx", "pdf")]})
        return {"reports": out}
    if section == "auth":
        mode = d.get("mode", "basic")
        if mode not in ("basic", "saml", "header", "none"):
            raise SettingsError("Sign-in method must be basic, saml, header or none")
        return {"mode": mode, "header": (d.get("header") or "X-Remote-User").strip(),
                "admin_users": _lines(d.get("admin_users")),
                "session_hours": _int(d.get("session_hours", 8), 1, 168, "Session length (hours)")}
    if section == "saml":
        def url(k, req=False):
            v = (d.get(k) or "").strip()
            if v and not v.startswith("https://") and not v.startswith("http://"):
                raise SettingsError(f"{k.replace('_', ' ')} must be a URL")
            if req and not v:
                raise SettingsError(f"{k.replace('_', ' ')} is required")
            return v
        cert = re.sub(r"-----(BEGIN|END) CERTIFICATE-----|\s", "", d.get("idp_cert") or "")
        return {"idp_metadata_url": url("idp_metadata_url"), "idp_entity_id": (d.get("idp_entity_id") or "").strip(),
                "idp_sso_url": url("idp_sso_url"), "idp_slo_url": url("idp_slo_url"), "idp_cert": cert,
                "sp_entity_id": (d.get("sp_entity_id") or "").strip(),
                "username_attr": (d.get("username_attr") or "").strip(),          # empty = NameID
                "display_name_attr": (d.get("display_name_attr") or "displayName").strip(),
                "groups_attr": (d.get("groups_attr") or "groups").strip(),
                "allowed_users": _lines(d.get("allowed_users")), "allowed_groups": _lines(d.get("allowed_groups")),
                "admin_users": _lines(d.get("admin_users")), "admin_groups": _lines(d.get("admin_groups")),
                "sign_requests": bool(d.get("sign_requests", True)),
                "want_assertions_signed": bool(d.get("want_assertions_signed", True)),
                "button_label": (d.get("button_label") or "Sign in with SSO").strip()[:60]}
    raise SettingsError(f"Unknown settings section '{section}'")


# ----------------------------------------------------------------------------- effective values
def from_settings(section: str, s: Settings) -> dict:
    """Current effective values of a section (for the UI and as the base for saving)."""
    if section == "general":
        return {"title": s.title, "org_name": s.org_name, "timezone": s.timezone, "base_url": s.base_url,
                "retention_days": s.retention_days, "accent_color": s.accent_color}
    if section == "collection":
        return {k: getattr(s, k) for k in ("interval_minutes", "backfill_days", "overlap_minutes", "max_parallel",
                                           "include_system_events", "include_non_hardware_reconfig",
                                           "exclude_users", "include_users")}
    if section == "smtp":
        return {"host": s.smtp_host, "port": s.smtp_port,
                "security": "ssl" if s.smtp_ssl else "starttls" if s.smtp_starttls else "none",
                "from": s.smtp_from, "from_name": getattr(s, "smtp_from_name", ""), "reply_to": getattr(s, "smtp_reply_to", ""),
                "username": s.smtp_user or "", "subject_prefix": getattr(s, "subject_prefix", "[vCenter Audit]"),
                "max_rows_in_email": s.max_rows_in_email}
    if section == "reports":
        return {"reports": [{"id": r.id or uuid.uuid5(uuid.NAMESPACE_URL, r.name).hex[:10], "name": r.name, "enabled": r.enabled,
                             "frequency": r.frequency or {"type": "cron", "cron": r.cron}, "window": r.window, "to": r.to,
                             "cc": r.cc, "vcenters": r.vcenters, "send_when_empty": r.send_when_empty,
                             "formats": r.formats or ["html", "csv"]} for r in s.reports]}
    if section == "auth":
        return {"mode": s.auth_mode, "header": s.auth_header, "admin_users": s.admin_users,
                "session_hours": getattr(s, "session_hours", 8)}
    if section == "saml":
        return copy.deepcopy(getattr(s, "saml", {}) or {})
    raise SettingsError(section)


def apply(section: str, v: dict, s: Settings) -> None:
    """Write validated section values onto the live Settings object."""
    if section == "general":
        s.title, s.org_name, s.timezone, s.base_url, s.retention_days = (
            v["title"], v["org_name"], v["timezone"], v["base_url"], v["retention_days"])
        s.accent_color = v.get("accent_color") or "#1F4E79"
    elif section == "collection":
        for k, val in v.items():
            setattr(s, k, val)
    elif section == "smtp":
        s.smtp_host, s.smtp_port, s.smtp_from = v["host"], v["port"], v["from"] or s.smtp_from
        s.smtp_ssl, s.smtp_starttls = v["security"] == "ssl", v["security"] == "starttls"
        s.smtp_from_name, s.smtp_reply_to, s.subject_prefix = v["from_name"], v["reply_to"], v["subject_prefix"]
        s.smtp_user = v["username"] or None
        s.max_rows_in_email = v["max_rows_in_email"]
    elif section == "reports":
        s.reports = []
        for r in v["reports"]:
            rep = Report(name=r["name"], cron=freq_to_cron(r["frequency"]), window=r["window"], to=r["to"], cc=r["cc"],
                         send_when_empty=r["send_when_empty"], enabled=r["enabled"], vcenters=r["vcenters"])
            rep.id, rep.frequency, rep.formats = r["id"], r["frequency"], r["formats"]
            s.reports.append(rep)
    elif section == "auth":
        s.auth_mode, s.auth_header, s.admin_users, s.session_hours = v["mode"], v["header"], v["admin_users"], v["session_hours"]
    elif section == "saml":
        s.saml = copy.deepcopy(v)
