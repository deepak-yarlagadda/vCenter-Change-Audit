"""FastAPI web app + background scheduler."""
from __future__ import annotations

import base64
import logging
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .config import load_settings, parse_window
from .db import DB
from .model import iso
from .reports import find_logo, render_dashboard, run_scheduled_report, send_report, snapshot_payload
from .service import collect_all, seed_demo
from .vcstore import AdminError, VCenterRegistry, test_connection, trust_vcenter_ca

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("vcaudit")

S = load_settings()
db = DB(S.db_path)
scheduler = BackgroundScheduler(timezone=S.timezone)
registry: VCenterRegistry | None = None   # created at startup (merges config.yaml + dashboard-managed vCenters)
HERE = Path(__file__).parent


def _parse_dt(v: str | None, default: datetime | None = None) -> datetime | None:
    if not v:
        return default
    dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _schedule() -> None:
    global registry
    if S.demo:
        seed_demo(db)
        if not S.vcenters:  # friendly labels for the synthetic vCenters (not polled)
            from .config import VCenter
            S.vcenters = [VCenter(n, n, label=l, site=st, enabled=False) for n, l, st in [
                ("vcsa-prod.example.com", "Production", "Datacenter East"),
                ("vcsa-research.example.com", "Research", "Datacenter West"),
                ("vcsa-dev.example.com", "Dev / Test", "Datacenter East")]]
    registry = VCenterRegistry(S, db)       # applies app settings + merges config.yaml / app vCenters
    db.purge(S.retention_days)
    _reschedule(first=True)
    scheduler.start()
    for j in scheduler.get_jobs():
        log.info("Scheduled %s -> next run %s", j.id, j.next_run_time)


def _purge_job() -> None:
    db.purge(S.retention_days)


def _reschedule(first: bool = False) -> None:
    """(Re)register collection, retention and report jobs from the current settings - called after every save."""
    for j in scheduler.get_jobs():
        if j.id in ("collect", "purge") or j.id.startswith("report:"):
            j.remove()
    scheduler.add_job(collect_all, "interval", args=[S, db], minutes=S.interval_minutes, id="collect",
                      next_run_time=datetime.now(timezone.utc) + timedelta(seconds=10 if first else 60),
                      max_instances=1, coalesce=True)
    scheduler.add_job(_purge_job, CronTrigger(hour=2, minute=15, timezone=S.timezone), id="purge",
                      max_instances=1, coalesce=True)
    for rep in S.reports:
        if not rep.enabled:
            continue
        try:
            scheduler.add_job(run_scheduled_report, CronTrigger.from_crontab(rep.cron, timezone=S.timezone),
                              args=[S, db, rep], id=f"report:{rep.name}", max_instances=1, coalesce=True,
                              misfire_grace_time=3600)
        except Exception as ex:  # bad cron/window: skip this report, keep the service running
            log.error("Report '%s' not scheduled (cron=%r): %s", rep.name, rep.cron, ex)
    if not first:
        for j in scheduler.get_jobs():
            if j.id.startswith("report:"):
                log.info("Scheduled %s -> next run %s", j.id, j.next_run_time)


@asynccontextmanager
async def lifespan(_: FastAPI):
    log.info("vCenter Change Audit %s starting (vCenters: %s, auth: %s, demo: %s)",
             __version__, [v.name for v in S.vcenters], S.auth_mode, S.demo)
    _schedule()
    yield
    scheduler.shutdown(wait=False)


app = FastAPI(title="vCenter Change Audit", version=__version__, lifespan=lifespan,
              docs_url="/api/docs", openapi_url="/api/openapi.json")
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")


# ----------------------------------------------------------------------------- auth
class Ident(str):
    """The signed-in user (a str, so existing code keeps working) plus how they signed in."""
    def __new__(cls, name: str, admin: bool | None = None, via: str = "", groups=(), display: str = ""):
        o = str.__new__(cls, name)
        o.admin, o.via, o.groups, o.display = admin, via, list(groups), display or name
        return o


UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}


def _setup_needed() -> bool:
    """Fresh install: no dashboard login in the app and none in .env -> show the first-run setup page."""
    return registry is not None and not registry.login_hash and not S.basic_user


def current_user(request: Request) -> str:
    from .saml import COOKIE, read_session
    authz = request.headers.get("authorization", "")
    if S.api_token and authz.lower().startswith("bearer ") and secrets.compare_digest(authz[7:].strip(), S.api_token):
        return Ident("api-token", admin=True, via="token")
    sess = read_session(registry, request.cookies.get(COOKIE), S.session_hours) if S.auth_mode in ("saml", "basic", "header") else None
    if sess:
        # cookie sessions: block cross-site form posts (CSRF) - the dashboard always sends this header
        if request.method in UNSAFE and request.headers.get("x-requested-with") != "vca":
            raise HTTPException(403, "Missing X-Requested-With header")
        return Ident(sess["u"], admin=sess.get("a"), via=sess.get("via", "saml"), groups=sess.get("g", []), display=sess.get("n", ""))
    if S.auth_mode == "basic" and _setup_needed():
        raise HTTPException(401, "First-run setup required: create the administrator account", headers={"X-Setup": "1"})
    if S.auth_mode == "basic":
        if authz.lower().startswith("basic "):
            try:
                u, _, p = base64.b64decode(authz[6:]).decode().partition(":")
                app_login = registry.check_login(u, p) if registry else None   # login set in the app wins
                if app_login:
                    return Ident(u, admin=True, via="basic")
                if app_login is None and S.basic_user and secrets.compare_digest(u, S.basic_user) \
                        and secrets.compare_digest(p, S.basic_password or ""):
                    return Ident(u, admin=True, via="basic")
            except Exception:
                pass
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": 'Basic realm="vCenter Audit"'})
    if S.auth_mode == "header":
        u = request.headers.get(S.auth_header)
        if not u:
            raise HTTPException(401, f"Missing {S.auth_header} header (expected from the SSO reverse proxy)")
        return Ident(u, via="header")
    if S.auth_mode == "saml":
        raise HTTPException(401, "Sign in required", headers={"X-Login": "login"})
    return Ident("anonymous", via="none")


def admin_status(user: str) -> tuple[bool, str]:
    """Who may change settings (vCenters, accounts, email, sign-in)."""
    if user == "api-token":
        return True, ""
    if getattr(user, "admin", None) is not None and getattr(user, "via", "") in ("saml", "local", "basic"):
        return bool(user.admin), "" if user.admin else "Your account is not a vCenter Audit administrator (Settings → Sign-in → Administrators)"
    if S.auth_mode == "basic":
        return True, ""                                   # the single dashboard login is the administrator
    if S.auth_mode == "header":
        ok = user.lower() in {u.lower() for u in S.admin_users}
        return ok, "" if ok else "Your account is not listed in auth.admin_users in config.yaml"
    return False, "Managing vCenters requires a login: set auth.mode to basic or header in config.yaml"


def require_admin(user: str = Depends(current_user)) -> str:
    ok, why = admin_status(user)
    if not ok:
        raise HTTPException(403, why)
    return user


def require_write(user: str = Depends(current_user)) -> str:
    if S.auth_mode == "none" and S.api_token and user != "api-token":
        raise HTTPException(403, "API token required for this action")
    return user


# ----------------------------------------------------------------------------- pages
@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok", "version": __version__}


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index(request: Request):
    if S.auth_mode == "basic" and _setup_needed():
        return _setup_page()
    try:
        current_user(request)
    except HTTPException as ex:
        if S.auth_mode == "saml" and ex.status_code == 401:
            return RedirectResponse("login?next=/", status_code=302)
        raise
    return HTMLResponse(render_dashboard(S))


# ----------------------------------------------------------------------------- sign-in pages
_fail: dict[str, list[float]] = {}


def _login_page(next_: str = "/", message: str = "", bad: bool = False, status: int = 200) -> HTMLResponse:
    from .reports import env as jenv
    from .saml import saml_ready
    logo = find_logo(S)
    saml_ok = S.auth_mode == "saml" and saml_ready(S, registry)[0]
    html = jenv.get_template("login.html").render(
        title=S.title, org_name=S.org_name, logo_url=f"branding/{logo.name}" if logo else "", next=next_ if next_.startswith("/") else "/",
        saml=saml_ok, saml_label=(S.saml or {}).get("button_label") or "Sign in with SSO", accent=S.accent_color,
        local=S.auth_mode == "saml", message=message, bad=bad)
    return HTMLResponse(html, status_code=status, headers={"Cache-Control": "no-store"})


def _setup_page() -> HTMLResponse:
    from .reports import env as jenv
    return HTMLResponse(jenv.get_template("login.html").render(
        title=S.title, org_name=S.org_name, logo_url="", next="/", saml=False, local=False, setup=True, accent=S.accent_color,
        message="Welcome! Create the administrator account. Everything else (vCenters, email, reports, SAML) "
                "is then configured in Settings.", bad=False), headers={"Cache-Control": "no-store"})


class SetupReq(BaseModel):
    username: str
    password: str


@app.post("/api/setup", include_in_schema=False)
def first_run_setup(req: SetupReq):
    if not _setup_needed():
        raise HTTPException(409, "Setup has already been completed")
    _admin_call(registry.set_login, req.username, req.password, "first-run setup")
    log.info("First-run setup: administrator '%s' created", req.username)
    return {"ok": True}


@app.get("/login", response_class=HTMLResponse, include_in_schema=False)
def login_page(next: str = "/", error: str = "", signed_out: int = 0):
    if S.auth_mode != "saml":
        return RedirectResponse("./", status_code=302)
    return _login_page(next, "You have been signed out." if signed_out else error, bad=bool(error))


class LocalLogin(BaseModel):
    username: str
    password: str


@app.post("/api/auth/local-login", include_in_schema=False)
def local_login(req: LocalLogin, request: Request):
    """Break-glass administrator sign-in when SAML is the sign-in method (uses the dashboard login)."""
    import time as _t

    from .saml import COOKIE, make_session
    if S.auth_mode != "saml":
        raise HTTPException(400, "Local sign-in is only used together with SAML")
    ip = request.client.host if request.client else "?"
    now = _t.time()
    _fail[ip] = [t for t in _fail.get(ip, []) if now - t < 300]
    if len(_fail[ip]) >= 5:
        raise HTTPException(429, "Too many attempts - wait 5 minutes")
    res = registry.check_login(req.username, req.password)
    ok = res if res is not None else bool(S.basic_user and secrets.compare_digest(req.username, S.basic_user)
                                         and secrets.compare_digest(req.password, S.basic_password or ""))
    if not ok:
        _fail[ip].append(now)
        log.warning("Failed local sign-in for %r from %s", req.username, ip)
        raise HTTPException(401, "Wrong username or password")
    tok = make_session(registry, {"user": req.username, "name": req.username, "admin": True, "via": "local"}, S.session_hours)
    resp = JSONResponse({"ok": True})
    resp.set_cookie(COOKIE, tok, max_age=S.session_hours * 3600, httponly=True, samesite="lax",
                    secure=S.base_url.startswith("https://"), path="/")
    log.info("Local administrator %s signed in from %s", req.username, ip)
    return resp


@app.get("/logout", include_in_schema=False)
def logout():
    from .saml import COOKIE
    resp = RedirectResponse("login?signed_out=1" if S.auth_mode == "saml" else "./", status_code=302)
    resp.delete_cookie(COOKIE, path="/")
    return resp


@app.get("/saml/metadata", include_in_schema=False)
def saml_metadata():
    from .saml import SamlError, metadata_xml
    try:
        return Response(metadata_xml(S, registry), media_type="application/samlmetadata+xml",
                        headers={"Content-Disposition": 'inline; filename="vcenter-audit-sp-metadata.xml"'})
    except SamlError as ex:
        raise HTTPException(400, str(ex))


@app.get("/saml/login", include_in_schema=False)
def saml_login(next: str = "/", test: int = 0):
    from .saml import SamlError, login_redirect
    relay = "__test__" if test else (next if next.startswith("/") and not next.startswith("//") else "/")
    try:
        return RedirectResponse(login_redirect(S, registry, relay), status_code=302)
    except SamlError as ex:
        return _login_page(next, f"SAML is not configured correctly: {ex}", bad=True, status=500)


@app.post("/saml/acs", include_in_schema=False)
async def saml_acs(request: Request):
    from urllib.parse import parse_qs

    from .saml import COOKIE, SamlError, make_session, process_response
    body = (await request.body()).decode("utf-8", "replace")
    post = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
    relay = post.get("RelayState", "/")
    try:
        ident = process_response(S, registry, post)
    except SamlError as ex:
        log.warning("SAML sign-in failed: %s", ex)
        if relay == "__test__":
            return _saml_test_page(None, str(ex))
        return _login_page("/", f"Sign-in failed: {ex}", bad=True, status=401)
    if relay == "__test__":
        return _saml_test_page(ident, "")
    if not ident["allowed"]:
        log.warning("SAML user %s is not allowed (groups: %s)", ident["user"], ident["groups"])
        return _login_page("/", f"{ident['user']} is not allowed to use this dashboard. Ask an administrator to add you.", bad=True, status=403)
    tok = make_session(registry, {**ident, "via": "saml"}, S.session_hours)
    dest = relay if relay.startswith("/") and not relay.startswith("//") else "/"
    resp = RedirectResponse("." + dest if dest != "/" else "./", status_code=302)
    resp.set_cookie(COOKIE, tok, max_age=S.session_hours * 3600, httponly=True, samesite="lax",
                    secure=S.base_url.startswith("https://"), path="/")
    log.info("SAML sign-in: %s (admin=%s)", ident["user"], ident["admin"])
    return resp


def _saml_test_page(ident: dict | None, error: str) -> HTMLResponse:
    from html import escape as h
    if ident:
        rows = "".join(f"<tr><td>{h(k)}</td><td>{h(', '.join(map(str, v)))}</td></tr>" for k, v in sorted(ident["attributes"].items()))
        body = (f"<h1 style='color:#175E54'>✓ SAML sign-in works</h1><table>"
                f"<tr><th>Username (as used by the app)</th><td><b>{h(ident['user'])}</b></td></tr>"
                f"<tr><th>Display name</th><td>{h(ident['name'])}</td></tr><tr><th>Groups</th><td>{h(', '.join(ident['groups']) or '(none)')}</td></tr>"
                f"<tr><th>Allowed to sign in</th><td>{'Yes' if ident['allowed'] else '<b style=color:#B1040E>No</b>'}</td></tr>"
                f"<tr><th>Administrator</th><td>{'Yes' if ident['admin'] else 'No'}</td></tr>"
                f"<tr><th>NameID</th><td>{h(str(ident['nameid']))}</td></tr></table>"
                f"<h2>All attributes released by the IdP</h2><table>{rows or '<tr><td>(none)</td></tr>'}</table>"
                "<p>If the username or groups are empty, adjust the attribute names in Settings → Sign-in. "
                "No session was created by this test. You can close this tab.</p>")
    else:
        body = f"<h1 style='color:#B1040E'>✗ SAML sign-in failed</h1><p>{h(error)}</p>"
    css = ("body{font:15px/1.5 'Source Sans 3',Helvetica,Arial,sans-serif;max-width:900px;margin:30px auto;padding:0 16px;color:#2E2D29}"
           "table{border-collapse:collapse;width:100%;margin:10px 0}td,th{border-bottom:1px solid #E6E3DD;padding:6px 8px;text-align:left;"
           "vertical-align:top;font-size:14px;word-break:break-all}th{width:32%;color:#6B6A66}")
    return HTMLResponse(f"<!doctype html><meta charset=utf-8><title>SAML test</title><style>{css}</style>{body}",
                        headers={"Cache-Control": "no-store"})


@app.get("/branding/{name}", include_in_schema=False)
def branding(name: str, _: str = Depends(current_user)):
    logo = find_logo(S)
    if not logo or logo.name != name:
        raise HTTPException(404)
    return FileResponse(logo, headers={"Cache-Control": "max-age=300", "Content-Security-Policy": "script-src 'none'; sandbox",
                                       "X-Content-Type-Options": "nosniff"})


# ----------------------------------------------------------------------------- API
def _filters(start: str | None, end: str | None, days: int | None):
    e = _parse_dt(end, datetime.now(timezone.utc))
    st = _parse_dt(start) or (e - timedelta(days=days) if days else None)
    return st, e


def _vcenter_list() -> list[dict]:
    """Configured vCenters (plus any that only exist in stored data) with collection status."""
    status = db.vcenter_status()
    out = []
    for v in S.vcenters:
        st = status.pop(v.name, {})
        out.append({"name": v.name, "label": v.display, "site": v.site, "host": v.host, "enabled": v.enabled,
                    "source": getattr(v, "source", "config"), **st})
    for name, st in status.items():  # removed from config but still has history (or demo data)
        out.append({"name": name, "label": name, "site": "", "host": name, "enabled": False, "historical": True, **st})
    return out


@app.get("/api/meta")
def meta(user: str = Depends(current_user)):
    return {"title": S.title, "orgName": S.org_name, "timezone": S.timezone, "user": getattr(user, "display", user) or user,
            "via": getattr(user, "via", ""), "authMode": S.auth_mode,
            "vCenters": _vcenter_list(),
            "users": db.distinct("user"), "categories": db.distinct("category"),
            "interval": S.interval_minutes, "retentionDays": S.retention_days, "demo": S.demo,
            "smtp": bool(S.smtp_host), "canAdmin": admin_status(user)[0], "adminReason": admin_status(user)[1],
            "reports": [{"name": r.name, "cron": r.cron, "window": r.window, "to": r.to, "vcenters": r.vcenters}
                        for r in S.reports]}


@app.get("/api/vcenters")
def vcenters(_: str = Depends(current_user)):
    """Per-vCenter status: last run / last success / errors / events stored / VMs in inventory."""
    return _vcenter_list()


@app.get("/api/events")
def events(start: str | None = None, end: str | None = None, days: int | None = Query(None, ge=1, le=3650),
           q: str | None = None, category: str | None = None, user: str | None = None, vcenter: str | None = None,
           vm: str | None = None, limit: int = Query(5000, le=200000), _: str = Depends(current_user)):
    st, e = _filters(start, end, days)
    rows = db.query_events(iso(st) if st else None, iso(e), q, category, user, vcenter, vm, limit)
    return {"start": iso(st) if st else None, "end": iso(e), "count": len(rows), "events": rows}


EXPORT_TYPES = {
    "csv": ("text/csv; charset=utf-8", "csv"),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"),
    "pdf": ("application/pdf", "pdf"),
}


def _export_meta(st: datetime | None, e: datetime, scope: list[str], label: str, filters_text: str, rows: list) -> dict:
    from zoneinfo import ZoneInfo
    tz = ZoneInfo(S.timezone)
    labels = {v.name: v.display for v in S.vcenters}
    if st is None:
        st = min((datetime.fromisoformat(r["TimeUtc"].replace("Z", "+00:00")) for r in rows), default=e)
    return {"title": S.title, "org_name": S.org_name, "timezone": S.timezone, "label": label or "Export", "accent": S.accent_color,
            "range_text": f"{st.astimezone(tz):%a %b %d, %Y %I:%M %p} – {e.astimezone(tz):%a %b %d, %Y %I:%M %p %Z}",
            "scope_text": ", ".join(labels.get(x, x) for x in scope) if scope else "All vCenters",
            "filters_text": filters_text or "", "vc_labels": labels,
            "generated": datetime.now(tz).strftime("%Y-%m-%d %H:%M %Z"), "start": st, "end": e}


def _export_response(fmt: str, rows: list[dict], meta: dict) -> Response:
    from zoneinfo import ZoneInfo

    from . import exports
    if fmt not in EXPORT_TYPES:
        raise HTTPException(400, "format must be one of: pdf, xlsx, csv")
    if fmt == "csv":
        body = exports.build_csv(rows, S.timezone, meta["vc_labels"])
    elif fmt == "xlsx":
        body = exports.build_xlsx(rows, meta)
    else:
        body = exports.build_pdf(rows, meta)
    tz = ZoneInfo(S.timezone)
    name = f"vcenter-changes_{meta['start'].astimezone(tz):%Y%m%d-%H%M}_to_{meta['end'].astimezone(tz):%Y%m%d-%H%M}.{EXPORT_TYPES[fmt][1]}"
    return Response(body, media_type=EXPORT_TYPES[fmt][0],
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@app.get("/api/export.html")
def export_html(start: str | None = None, end: str | None = None, days: int | None = 7, q: str | None = None,
                category: str | None = None, user: str | None = None, vcenter: str | None = None,
                _: str = Depends(current_user)):
    st, e = _filters(start, end, days)
    rows = db.query_events(iso(st) if st else None, iso(e), q, category, user, vcenter, None, 100000)
    scope = [x for x in (vcenter or "").split(",") if x]
    html = render_dashboard(S, snapshot_payload(S, rows, st or (e - timedelta(days=7)), e, "Export", scope))
    return HTMLResponse(html, headers={"Content-Disposition": 'attachment; filename="vcenter-changes.html"'})


@app.get("/api/export.{fmt}")
def export_get(fmt: str, start: str | None = None, end: str | None = None, days: int | None = None, q: str | None = None,
               category: str | None = None, user: str | None = None, vcenter: str | None = None,
               _: str = Depends(current_user)):
    """Download as pdf / xlsx / csv (html is handled by /api/export.html)."""
    if fmt == "html":
        return export_html(start, end, days or 7, q, category, user, vcenter, _)
    st, e = _filters(start, end, days)
    rows = db.query_events(iso(st) if st else None, iso(e), q, category, user, vcenter, None, 200000)
    scope = [x for x in (vcenter or "").split(",") if x]
    filt = ", ".join(f"{k}={v}" for k, v in (("search", q), ("type", category), ("admin", user)) if v)
    return _export_response(fmt, rows, _export_meta(st, e, scope, "Export", filt, rows))


class ExportReq(BaseModel):
    format: str = "pdf"                 # pdf | xlsx | csv
    start: str | None = None
    end: str | None = None
    vcenters: list[str] = []
    ids: list[str] | None = None        # exact rows shown on the dashboard (after search / filters)
    label: str = "Dashboard export"
    filters: str = ""                   # human-readable description of the active filters


@app.post("/api/export")
def export_post(req: ExportReq, _: str = Depends(current_user)):
    """Used by the dashboard Download menu: exports exactly what is on screen."""
    st, e = _filters(req.start, req.end, None)
    rows = db.query_events(iso(st) if st else None, iso(e), None, None, None, ",".join(req.vcenters) or None, None, 200000)
    if req.ids is not None:
        wanted = set(req.ids)
        rows = [r for r in rows if r["Id"] in wanted]
    return _export_response(req.format.lower(), rows, _export_meta(st, e, req.vcenters, req.label, req.filters, rows))


@app.get("/api/runs")
def runs(limit: int = 50, _: str = Depends(current_user)):
    return db.recent_runs(limit)


class CollectReq(BaseModel):
    start: str | None = None
    end: str | None = None
    vcenters: list[str] = []   # empty = all enabled vCenters


@app.post("/api/collect")
def collect(req: CollectReq | None = None, user: str = Depends(require_write)):
    if not any(v.enabled for v in S.vcenters):
        raise HTTPException(400, "No enabled vCenters configured")
    req = req or CollectReq()
    log.info("Manual collection requested by %s", user)
    try:
        return collect_all(S, db, _parse_dt(req.start), _parse_dt(req.end), req.vcenters or None)
    except ValueError as ex:
        raise HTTPException(400, str(ex))


class SendReq(BaseModel):
    to: list[str]
    cc: list[str] = []
    start: str | None = None
    end: str | None = None
    days: int | None = 1
    name: str = "Custom"
    vcenters: list[str] = []   # empty = all vCenters


@app.post("/api/reports/send")
def send(req: SendReq, user: str = Depends(require_write)):
    st, e = _filters(req.start, req.end, req.days)
    log.info("Report email requested by %s -> %s (vCenters: %s)", user, req.to, req.vcenters or "all")
    try:
        return send_report(S, db, st, e, req.to, req.cc, req.name, vcenters=req.vcenters)
    except Exception as ex:
        raise HTTPException(500, str(ex))


# ----------------------------------------------------------------------------- vCenter administration
class VCenterIn(BaseModel):
    name: str | None = None
    host: str = ""
    port: int = 443
    label: str = ""
    site: str = ""
    verify_ssl: bool = True
    enabled: bool = True
    cred_mode: str = "shared"          # shared = VCENTER_USER/VCENTER_PASSWORD from .env; custom = account below
    username: str | None = None
    password: str | None = None        # write-only; blank on edit = keep the stored password
    existing: str | None = None        # (test only) reuse the stored password of this vCenter


def _admin_call(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except AdminError as ex:
        raise HTTPException(ex.status, str(ex))


def _collect_soon(name: str) -> None:
    """Collect one vCenter right away in the background (after add / enable)."""
    scheduler.add_job(collect_all, args=[S, db], kwargs={"names": [name]}, id=f"collect-now:{name}",
                      replace_existing=True, misfire_grace_time=600)


@app.get("/api/admin/vcenters")
def admin_list(_: str = Depends(require_admin)):
    return {"vcenters": registry.public_list(), "secretKey": registry.box.source if registry._box else None}


@app.post("/api/admin/vcenters", status_code=201)
def admin_add(req: VCenterIn, user: str = Depends(require_admin)):
    v = _admin_call(registry.add, req.model_dump(), user)
    if v.enabled:
        _collect_soon(v.name)
    return {"added": v.name, "collecting": v.enabled}


@app.put("/api/admin/vcenters/{name:path}")
def admin_update(name: str, req: VCenterIn, user: str = Depends(require_admin)):
    v = _admin_call(registry.update, name, req.model_dump(), user)
    if v.enabled:
        _collect_soon(v.name)
    return {"updated": v.name}


@app.delete("/api/admin/vcenters/{name:path}")
def admin_delete(name: str, purge: bool = False, user: str = Depends(require_admin)):
    return _admin_call(registry.delete, name, user, purge)


@app.post("/api/admin/vcenters/test")
def admin_test(req: VCenterIn, _: str = Depends(require_admin)):
    user, pwd = req.username, req.password
    if req.cred_mode == "shared":
        user, pwd, _src = registry.shared_account()
    elif req.existing and not pwd:                       # editing: test with the stored password
        v = next((x for x in S.vcenters if x.name == req.existing), None)
        if v:
            user, pwd = user or v.username, v.password
    host = (req.host or "").strip().lower()
    if not host:
        raise HTTPException(400, "Enter the vCenter host name")
    return test_connection(S, host, int(req.port or 443), req.verify_ssl, user, pwd)


@app.post("/api/admin/vcenters/{name:path}/revert")
def admin_revert(name: str, user: str = Depends(require_admin)):
    """Undo app changes to a config.yaml vCenter (or restore one removed in the app)."""
    return _admin_call(registry.revert, name, user)


# ---- accounts & access (instead of editing .env)
@app.get("/api/admin/settings")
def admin_settings(_: str = Depends(require_admin)):
    return registry.settings_public()


class SharedReq(BaseModel):
    username: str | None = None
    password: str | None = None       # blank = keep
    clear: bool = False               # true = use VCENTER_USER / VCENTER_PASSWORD from .env again


@app.put("/api/admin/settings/shared-account")
def admin_shared(req: SharedReq, user: str = Depends(require_admin)):
    _admin_call(registry.set_shared, req.username, req.password, user, req.clear)
    for v in S.vcenters:                                     # re-collect vCenters that use the shared account
        if v.enabled and v.cred_mode == "shared":
            _collect_soon(v.name)
    return registry.settings_public()["shared"]


class LoginReq(BaseModel):
    username: str
    password: str
    current_password: str


@app.put("/api/admin/settings/login")
def admin_login(req: LoginReq, request: Request, user: str = Depends(require_admin)):
    if S.auth_mode != "basic":
        raise HTTPException(400, "The dashboard login is only used when auth.mode is 'basic'")
    authz = request.headers.get("authorization", "")
    cur = base64.b64decode(authz[6:]).decode().partition(":")[2] if authz.lower().startswith("basic ") else ""
    if not secrets.compare_digest(cur, req.current_password):
        raise HTTPException(403, "Current password is incorrect")
    _admin_call(registry.set_login, req.username, req.password, user)
    return {"changed": True, "username": req.username}


@app.delete("/api/admin/settings/login")
def admin_login_reset(user: str = Depends(require_admin)):
    registry.clear_login(user)
    return {"reset": True}


@app.post("/api/admin/settings/api-token")
def admin_token(user: str = Depends(require_admin)):
    return {"token": registry.regenerate_token(user)}     # shown once


@app.delete("/api/admin/settings/api-token")
def admin_token_clear(user: str = Depends(require_admin)):
    registry.clear_token(user)
    return registry.settings_public()["apiToken"]


class SmtpReq(BaseModel):
    username: str | None = None
    password: str | None = None
    clear: bool = False


@app.put("/api/admin/settings/smtp")
def admin_smtp(req: SmtpReq, user: str = Depends(require_admin)):
    registry.set_smtp(req.username, req.password, user, req.clear)
    return registry.settings_public()["smtp"]


# ---- all other settings (general, collection, email, reports, sign-in, SAML)
SECTION_NAMES = ("general", "collection", "smtp", "reports", "auth", "saml")


@app.get("/api/admin/settings/section/{section}")
def admin_section_get(section: str, _: str = Depends(require_admin)):
    if section not in SECTION_NAMES:
        raise HTTPException(404)
    out = registry.section(section)
    if section == "smtp":
        out["hasPassword"] = bool(S.smtp_password)
    if section == "reports":
        from .appsettings import WINDOWS, describe_frequency
        for r in out["values"]["reports"]:
            r["describe"] = describe_frequency(r["frequency"])
            job = scheduler.get_job(f"report:{r['name']}")
            r["nextRun"] = job.next_run_time.isoformat() if job and job.next_run_time else None
        out["windows"] = WINDOWS
    return out


@app.put("/api/admin/settings/section/{section}")
def admin_section_put(section: str, body: dict, user: str = Depends(require_admin)):
    if section not in SECTION_NAMES:
        raise HTTPException(404)
    if section == "auth" and body.get("mode") == "saml":
        from .saml import saml_ready
        ok, why = saml_ready(S, registry)
        if not ok:
            raise HTTPException(400, f"SAML isn't ready: {why}. Configure and test it first (Sign-in tab).")
        if not (registry.login_hash or S.basic_user):
            raise HTTPException(400, "Set a dashboard login first (Accounts & access). It stays available as the "
                                     "local administrator sign-in if SAML ever fails.")
    out = _admin_call(registry.save_section, section, body, user)
    if section in ("general", "collection", "reports"):
        _reschedule()
    return admin_section_get(section, user)


@app.delete("/api/admin/settings/section/{section}")
def admin_section_reset(section: str, user: str = Depends(require_admin)):
    if section not in SECTION_NAMES:
        raise HTTPException(404)
    registry.reset_section(section, user)
    _reschedule()
    return admin_section_get(section, user)


class SmtpPw(BaseModel):
    password: str | None = None
    clear: bool = False


@app.put("/api/admin/settings/smtp-password")
def admin_smtp_pw(req: SmtpPw, user: str = Depends(require_admin)):
    registry.set_smtp_password(req.password, user, req.clear)
    return {"hasPassword": bool(S.smtp_password)}


class TestMail(BaseModel):
    to: list[str]


@app.post("/api/admin/settings/smtp/test")
def admin_smtp_test(req: TestMail, _: str = Depends(require_admin)):
    from .reports import send_test_email
    try:
        return send_test_email(S, req.to)
    except Exception as ex:
        raise HTTPException(502, f"Sending failed: {ex}")


@app.post("/api/admin/reports/{rid}/send")
def admin_report_send(rid: str, user: str = Depends(require_admin)):
    rep = next((r for r in S.reports if r.id == rid or r.name == rid), None)
    if not rep:
        raise HTTPException(404, "Report not found - save it first")
    try:
        res = run_scheduled_report(S, db, rep)
    except Exception as ex:
        raise HTTPException(502, f"Sending failed: {ex}")
    log.info("Report '%s' sent now by %s", rep.name, user)
    return res


class LogoReq(BaseModel):
    filename: str
    data: str            # base64


@app.put("/api/admin/settings/logo")
def admin_logo(req: LogoReq, user: str = Depends(require_admin)):
    ext = Path(req.filename).suffix.lower()
    if ext not in (".svg", ".png", ".jpg", ".jpeg", ".webp"):
        raise HTTPException(400, "Logo must be SVG, PNG, JPG or WebP")
    try:
        raw = base64.b64decode(req.data.split(",")[-1], validate=True)
    except Exception:
        raise HTTPException(400, "Invalid file data")
    if len(raw) > 1_000_000:
        raise HTTPException(400, "Logo must be smaller than 1 MB")
    d = Path(S.data_dir) / "branding"
    d.mkdir(parents=True, exist_ok=True)
    for old in d.glob("logo.*"):
        old.unlink()
    (d / f"logo{'.jpg' if ext == '.jpeg' else ext}").write_bytes(raw)
    log.info("Logo uploaded by %s", user)
    return {"logo": True}


@app.delete("/api/admin/settings/logo")
def admin_logo_delete(user: str = Depends(require_admin)):
    for old in (Path(S.data_dir) / "branding").glob("logo.*"):
        old.unlink()
    return {"logo": False}


@app.get("/api/admin/saml")
def admin_saml_info(_: str = Depends(require_admin)):
    from .saml import cert_info, saml_ready, sp_keypair, sp_urls
    out = {"urls": sp_urls(S), "baseUrlSet": bool(S.base_url), "ready": False, "reason": "", "idp": {}}
    if S.base_url:
        cert, _k = sp_keypair(registry)
        out["spCert"] = cert_info(cert)
        out["ready"], out["reason"] = saml_ready(S, registry)
        if out["ready"]:
            from .saml import idp_config
            idp = idp_config(S, registry)
            certs = [idp["x509cert"]] if idp.get("x509cert") else (idp.get("x509certMulti", {}).get("signing") or [])
            out["idp"] = {"entityId": idp.get("entityId"), "sso": idp.get("singleSignOnService", {}).get("url"), "certs": len(certs)}
    else:
        out["reason"] = "Set the Dashboard URL in Settings → General first"
    return out


@app.post("/api/admin/saml/refresh-metadata")
def admin_saml_refresh(_: str = Depends(require_admin)):
    from .saml import SamlError, idp_config
    try:
        idp = idp_config(S, registry, refresh=True)
    except SamlError as ex:
        raise HTTPException(400, str(ex))
    return {"entityId": idp.get("entityId"), "sso": idp.get("singleSignOnService", {}).get("url")}


@app.post("/api/admin/saml/regenerate-sp-cert")
def admin_saml_regen(user: str = Depends(require_admin)):
    from .saml import cert_info, sp_keypair
    cert, _k = sp_keypair(registry, regenerate=True)
    log.info("SAML SP certificate regenerated by %s", user)
    return cert_info(cert)


@app.post("/api/admin/sessions/end-all")
def admin_end_sessions(user: str = Depends(require_admin)):
    from .saml import end_all_sessions
    end_all_sessions(registry, user)
    return {"ok": True}


class TrustReq(BaseModel):
    host: str
    port: int = 443


@app.post("/api/admin/vcenters/trust-ca")
def admin_trust(req: TrustReq, user: str = Depends(require_admin)):
    certs = _admin_call(trust_vcenter_ca, S, req.host.strip().lower(), int(req.port or 443))
    log.info("CA certificates of %s trusted by %s", req.host, user)
    return {"trusted": certs}


@app.exception_handler(HTTPException)
async def http_exc(_: Request, exc: HTTPException):
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))
