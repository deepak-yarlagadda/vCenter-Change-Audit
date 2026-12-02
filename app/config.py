"""Settings: YAML file (CONFIG_FILE, default /config/config.yaml) + environment / Docker secrets."""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

log = logging.getLogger("vcaudit.config")


def secret(name: str | None, default: str | None = None) -> str | None:
    """Read a secret from env var NAME, NAME_FILE, or /run/secrets/<name lowercase>."""
    if not name:
        return default
    if os.environ.get(name):
        return os.environ[name]
    f = os.environ.get(f"{name}_FILE") or f"/run/secrets/{name.lower()}"
    if Path(f).is_file():
        return Path(f).read_text().strip()
    return default


def _valid_tz(name: str) -> str:
    """Pacific is the default; an invalid zone name falls back to it instead of crashing."""
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(name)
        return name
    except Exception:
        logging.getLogger("vcaudit.config").error("CONFIG: unknown timezone %r - using America/Los_Angeles", name)
        return "America/Los_Angeles"


def parse_window(w: str) -> int:
    """'24h' | '7d' | '30m' -> minutes."""
    m = re.fullmatch(r"\s*(\d+)\s*([mhdw])\s*", str(w))
    if not m:
        raise ValueError(f"Bad window '{w}' (use e.g. 24h, 7d)")
    return int(m[1]) * {"m": 1, "h": 60, "d": 1440, "w": 10080}[m[2]]


@dataclass
class VCenter:
    name: str
    host: str
    port: int = 443
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    verify_ssl: bool = True
    label: str = ""            # friendly display name, e.g. "Production"
    site: str = ""             # optional grouping, e.g. "Datacenter East"
    enabled: bool = True
    username_source: str | None = None
    password_source: str | None = None
    source: str = "config"     # "config" (config.yaml) or "ui" (added on the dashboard vCenters page)
    cred_mode: str = ""

    @property
    def display(self) -> str:
        return self.label or self.name


@dataclass
class Report:
    name: str
    cron: str
    window: str = "24h"
    to: list[str] = field(default_factory=list)
    cc: list[str] = field(default_factory=list)
    send_when_empty: bool = True
    enabled: bool = True
    vcenters: list[str] = field(default_factory=list)   # empty = all vCenters
    id: str = ""
    frequency: dict = field(default_factory=dict)       # friendly schedule from the app (daily/weekly/monthly/cron)
    formats: list[str] = field(default_factory=lambda: ["html", "csv"])


@dataclass
class Settings:
    title: str = "vCenter Change Audit"
    org_name: str = ""                 # optional, shown in the header next to/instead of a logo
    accent_color: str = "#1F4E79"      # brand color (header, buttons, reports)
    timezone: str = "America/Los_Angeles"
    base_url: str = ""
    data_dir: str = "/data"
    branding_dir: str = "/branding"
    retention_days: int = 365
    vcenters: list[VCenter] = field(default_factory=list)
    interval_minutes: int = 15
    max_parallel: int = 4
    backfill_days: int = 30
    overlap_minutes: int = 10
    include_system_events: bool = False
    include_non_hardware_reconfig: bool = False
    exclude_users: list[str] = field(default_factory=list)
    include_users: list[str] = field(default_factory=list)
    reports: list[Report] = field(default_factory=list)
    smtp_host: str = ""
    smtp_port: int = 25
    smtp_starttls: bool = False
    smtp_ssl: bool = False
    smtp_user: str | None = None
    smtp_password: str | None = field(default=None, repr=False)
    smtp_from: str = "vcenter-audit@localhost"
    smtp_from_name: str = ""
    smtp_reply_to: str = ""
    subject_prefix: str = "[vCenter Audit]"
    auth_mode: str = "basic"         # basic | saml | header | none
    auth_header: str = "X-Remote-User"
    basic_user: str | None = None
    basic_password: str | None = field(default=None, repr=False)
    api_token: str | None = field(default=None, repr=False)
    admin_users: list[str] = field(default_factory=list)   # header/SSO mode: who may manage vCenters
    session_hours: int = 8
    saml: dict = field(default_factory=dict)
    max_rows_in_email: int = 300
    demo: bool = False

    @property
    def db_path(self) -> str:
        return str(Path(self.data_dir) / "vcaudit.db")


def load_settings() -> Settings:
    path = os.environ.get("CONFIG_FILE", "/config/config.yaml")
    raw: dict = {}
    if Path(path).is_file():
        raw = yaml.safe_load(Path(path).read_text()) or {}
    app = raw.get("app", {}) or {}
    col = raw.get("collection", {}) or {}
    smtp = raw.get("smtp", {}) or {}
    auth = raw.get("auth", {}) or {}

    s = Settings(
        title=app.get("title", Settings.title),
        org_name=app.get("org_name", Settings.org_name),
        accent_color=app.get("accent_color", Settings.accent_color),
        timezone=_valid_tz(app.get("timezone") or "America/Los_Angeles"),   # Pacific unless config says otherwise
        base_url=app.get("base_url", ""),
        data_dir=os.environ.get("DATA_DIR", app.get("data_dir", "/data")),
        branding_dir=os.environ.get("BRANDING_DIR", app.get("branding_dir", "/branding")),
        retention_days=int(os.environ.get("RETENTION_DAYS", app.get("retention_days", 365))),
        interval_minutes=int(col.get("interval_minutes", 15)),
        max_parallel=int(col.get("max_parallel", 4)),
        backfill_days=int(col.get("backfill_days", 30)),
        overlap_minutes=int(col.get("overlap_minutes", 10)),
        include_system_events=bool(col.get("include_system_events", False)),
        include_non_hardware_reconfig=bool(col.get("include_non_hardware_reconfig", False)),
        exclude_users=list(col.get("exclude_users", []) or []),
        include_users=list(col.get("include_users", []) or []),
        smtp_host=smtp.get("host", ""),
        smtp_port=int(smtp.get("port", 25)),
        smtp_starttls=bool(smtp.get("starttls", False)),
        smtp_ssl=bool(smtp.get("ssl", False)),
        smtp_user=secret(smtp.get("username_env"), smtp.get("username")),
        smtp_password=secret(smtp.get("password_env")),
        smtp_from=smtp.get("from", "vcenter-audit@localhost"),
        # demo/preview without a config file: open dashboard; real installs default to a login
        auth_mode=auth.get("mode", "none" if os.environ.get("DEMO_MODE", "").lower() in ("1", "true", "yes") else "basic"),
        auth_header=auth.get("header", "X-Remote-User"),
        basic_user=secret(auth.get("basic_user_env", "AUDIT_BASIC_USER")),
        basic_password=secret(auth.get("basic_password_env", "AUDIT_BASIC_PASSWORD")),
        api_token=secret(auth.get("api_token_env", "AUDIT_API_TOKEN")),
        admin_users=[str(x) for x in (auth.get("admin_users") or [])],
        session_hours=int(auth.get("session_hours", 8)),
        saml=dict(raw.get("saml", {}) or {}),
        smtp_from_name=smtp.get("from_name", ""),
        max_rows_in_email=int(raw.get("max_rows_in_email", 300)),
        demo=os.environ.get("DEMO_MODE", "").lower() in ("1", "true", "yes"),
    )
    # vcenter_defaults: shared settings (e.g. one read-only service account for all vCenters);
    # any key can be overridden per vCenter.
    defaults = raw.get("vcenter_defaults", {}) or {}
    seen = set()
    for item in raw.get("vcenters", []) or []:
        v = {**defaults, **(item or {})}
        name = v.get("name") or v["host"]
        if name in seen:
            log.error("CONFIG: duplicate vCenter name '%s' - second entry ignored. Give each vCenter a unique 'name'.", name)
            continue
        seen.add(name)
        s.vcenters.append(VCenter(
            name=name, host=v["host"], port=int(v.get("port", 443)),
            # per-vCenter env var -> literal 'username' -> shared VCENTER_USER / VCENTER_PASSWORD fallback
            username=secret(v.get("username_env")) or v.get("username") or secret("VCENTER_USER"),
            password=secret(v.get("password_env")) or secret("VCENTER_PASSWORD"),
            verify_ssl=bool(v.get("verify_ssl", True)),
            label=v.get("label", "") or "", site=v.get("site", "") or "",
            enabled=bool(v.get("enabled", True)),
        ))
        vc = s.vcenters[-1]
        vc.username_source = (v.get("username_env") if secret(v.get("username_env")) else
                              "username" if v.get("username") else "VCENTER_USER")
        vc.password_source = v.get("password_env") if secret(v.get("password_env")) else "VCENTER_PASSWORD"
        env_name = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
        for field_, want, src, ok in (("username_env", v.get("username_env"), vc.username_source, vc.username),
                                      ("password_env", v.get("password_env"), vc.password_source, vc.password)):
            if not want or want == src or not ok:
                continue
            if not env_name.match(str(want)):
                # value is not a variable name (someone put the real username/password here) - never log it
                log.warning("CONFIG: vCenter '%s': '%s' must be the NAME of an environment variable (e.g. %s), "
                            "not the value itself - using %s from .env instead", name, field_,
                            "VCENTER_USER" if field_ == "username_env" else "VCENTER_PASSWORD", src)
            else:
                log.warning("CONFIG: vCenter '%s': %s is empty - using %s instead", name, want, src)
        missing = [what for what, val in (("username", vc.username), ("password", vc.password)) if not val]
        if missing and vc.enabled:
            hint = (f"set {v.get('username_env') or '<username_env>'} / {v.get('password_env') or '<password_env>'} in .env, "
                    "then run 'docker compose up -d'")
            log.error("CONFIG: vCenter '%s' has no %s (%s)", name, " or ".join(missing), hint)
    for r in raw.get("reports", []) or []:
        s.reports.append(Report(name=r["name"], cron=r["cron"], window=r.get("window", "24h"),
                                to=list(r.get("to", []) or []), cc=list(r.get("cc", []) or []),
                                send_when_empty=bool(r.get("send_when_empty", True)),
                                enabled=bool(r.get("enabled", True)),
                                vcenters=list(r.get("vcenters", []) or [])))
    names = {v.name for v in s.vcenters}
    # A config mistake in a report must not stop the service: log it, drop the bad names, and
    # disable the report only if none of its vCenters exist.
    # Reports may refer to a vCenter by its name, host (FQDN) or label (case-insensitive).
    alias = {}
    for v in s.vcenters:
        for key in (v.name, v.host, v.label):
            if key:
                alias.setdefault(str(key).strip().lower(), v.name)
    for r in s.reports:
        resolved = [alias.get(str(x).strip().lower()) for x in r.vcenters]
        unknown = [x for x, n in zip(r.vcenters, resolved) if n is None]
        r.vcenters = list(dict.fromkeys(n for n in resolved if n))
        if not unknown:
            continue
        if r.vcenters:
            log.warning("CONFIG: report '%s' lists unknown vCenter(s) %s - ignored; still sending for %s. "
                        "Valid names: %s", r.name, unknown, r.vcenters, sorted(names))
        else:
            r.enabled = False
            log.error("CONFIG: report '%s' lists only unknown vCenter(s) %s - report DISABLED. "
                      "Use a 'name' from the vcenters list: %s", r.name, unknown, sorted(names))
    return s
