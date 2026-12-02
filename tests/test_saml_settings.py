"""End-to-end: app-managed settings + SAML sign-in with a signed response from a test IdP."""
import base64
import datetime as dt
import importlib
import uuid
import zlib
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

BASIC = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}
BASE = "https://vcaudit.example.com"
IDP = "https://idp.test.example.com/"


def make_client(tmp_path, monkeypatch):
    cfg = tmp_path / "config.yaml"
    cfg.write_text("auth: {mode: basic}\n")
    for k, v in {"CONFIG_FILE": str(cfg), "DATA_DIR": str(tmp_path / "data"), "BRANDING_DIR": str(tmp_path / "b"),
                 "AUDIT_BASIC_USER": "admin", "AUDIT_BASIC_PASSWORD": "pw"}.items():
        monkeypatch.setenv(k, v)
    for k in ("AUDIT_SECRET_KEY", "DEMO_MODE", "AUDIT_API_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    import app.main as m
    importlib.reload(m)
    m.collect_all = lambda *a, **k: {}
    return m, TestClient(m.app, base_url="https://testserver")


def test_all_settings_editable_in_app_and_applied_live(tmp_path, monkeypatch):
    m, c = make_client(tmp_path, monkeypatch)
    with c:
        g = c.get("/api/admin/settings/section/general", headers=BASIC).json()
        assert g["source"] == "file" and g["values"]["timezone"] == "America/Los_Angeles"
        r = c.put("/api/admin/settings/section/general", headers=BASIC, json={**g["values"], "title": "Ops vCenter Audit",
                                                                            "base_url": BASE + "/", "retention_days": 400})
        assert r.status_code == 200, r.text
        assert m.S.title == "Ops vCenter Audit" and m.S.base_url == BASE and m.S.retention_days == 400
        assert c.put("/api/admin/settings/section/general", headers=BASIC, json={"timezone": "Mars/Base"}).status_code == 400
        # collection interval -> rescheduled
        col = c.get("/api/admin/settings/section/collection", headers=BASIC).json()["values"]
        c.put("/api/admin/settings/section/collection", headers=BASIC, json={**col, "interval_minutes": 5,
                                                                            "exclude_users": "CORP\\svc-backup*\nCORP\\svc-veeam*"})
        assert m.S.interval_minutes == 5 and m.S.exclude_users == ["CORP\\svc-backup*", "CORP\\svc-veeam*"]
        assert m.scheduler.get_job("collect").trigger.interval.total_seconds() == 300
        # SMTP: host, port, TLS, sender, login
        r = c.put("/api/admin/settings/section/smtp", headers=BASIC, json={
            "host": "smtp.example.com", "port": 587, "security": "starttls", "from": "vcenter-audit@example.com",
            "from_name": "Ops vCenter Audit", "reply_to": "vmware-team@example.com", "username": "relay-svc"})
        assert r.status_code == 200, r.text
        c.put("/api/admin/settings/smtp-password", headers=BASIC, json={"password": "relaypw"})
        assert (m.S.smtp_host, m.S.smtp_port, m.S.smtp_starttls, m.S.smtp_user, m.S.smtp_password) == \
            ("smtp.example.com", 587, True, "relay-svc", "relaypw")
        assert c.put("/api/admin/settings/section/smtp", headers=BASIC, json={"from": "not-an-email"}).status_code == 400
        # reports with friendly frequency -> cron jobs
        r = c.put("/api/admin/settings/section/reports", headers=BASIC, json={"reports": [
            {"name": "Daily", "frequency": {"type": "daily", "time": "07:30"}, "window": "24h", "to": "a@example.com"},
            {"name": "Monthly", "frequency": {"type": "monthly", "day": 1, "time": "08:00"}, "window": "prev_month",
             "to": ["a@example.com", "b@example.com"], "formats": ["pdf", "xlsx"]},
            {"name": "Weekly", "frequency": {"type": "weekly", "weekday": "mon", "time": "07:00"}, "window": "prev_week",
             "to": "a@example.com", "enabled": False}]})
        assert r.status_code == 200, r.text
        reps = {x["name"]: x for x in r.json()["values"]["reports"]}
        assert reps["Monthly"]["describe"] == "Monthly on day 1 at 08:00" and reps["Monthly"]["nextRun"]
        assert str(m.scheduler.get_job("report:Daily").trigger).startswith("cron[month='*', day='*', day_of_week='*', hour='7', minute='30'")
        assert m.scheduler.get_job("report:Weekly") is None            # disabled
        bad = c.put("/api/admin/settings/section/reports", headers=BASIC, json={"reports": [{"name": "X", "to": "nope"}]})
        assert bad.status_code == 400
        # settings survive a restart and reset returns to the file values
    m2, c2 = make_client(tmp_path, monkeypatch)
    with c2:
        assert m2.S.smtp_host == "smtp.example.com" and m2.S.title == "Ops vCenter Audit" and len(m2.S.reports) == 3
        c2.delete("/api/admin/settings/section/general", headers=BASIC)
        assert m2.S.title == "vCenter Change Audit"


def test_window_bounds_calendar():
    from app.appsettings import window_bounds
    now = dt.datetime(2026, 12, 2, 7, 0, tzinfo=dt.timezone(dt.timedelta(hours=-8)))
    s, e = window_bounds("prev_month", "America/Los_Angeles", now)
    assert (s.strftime("%Y-%m-%d %H:%M"), e.strftime("%Y-%m-%d %H:%M:%S")) == ("2026-11-01 00:00", "2026-11-30 23:59:59")
    s, e = window_bounds("prev_week", "America/Los_Angeles", now)                       # Wed Dec 2 -> Nov 23..29
    assert (s.strftime("%m-%d %a"), e.strftime("%m-%d %a")) == ("11-23 Mon", "11-29 Sun")
    s, e = window_bounds("prev_3_months", "America/Los_Angeles", now)
    assert s.strftime("%Y-%m-%d") == "2026-09-01"


# ----------------------------------------------------------------------------- SAML
def _idp_keypair():
    from app.saml import generate_keypair
    return generate_keypair("idp.test.example.com")


def _signed_response(cert, key, sp_entity, user="jdoe@example.com", groups=("vmware-admins",), audience=None):
    from onelogin.saml2.constants import OneLogin_Saml2_Constants as K
    from onelogin.saml2.utils import OneLogin_Saml2_Utils as U
    now = dt.datetime.now(dt.timezone.utc)
    f = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    aid = "_" + uuid.uuid4().hex
    attrs = "".join(f'<saml:AttributeValue>{g}</saml:AttributeValue>' for g in groups)
    assertion = f"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" Version="2.0" IssueInstant="{f(now)}">
<saml:Issuer>{IDP}</saml:Issuer>
<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient">AAdzZWNyZXQx</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{f(now + dt.timedelta(minutes=5))}" Recipient="{BASE}/saml/acs"/></saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotBefore="{f(now - dt.timedelta(minutes=1))}" NotOnOrAfter="{f(now + dt.timedelta(minutes=5))}"><saml:AudienceRestriction><saml:Audience>{audience or sp_entity}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AuthnStatement AuthnInstant="{f(now)}" SessionIndex="_s1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
<saml:AttributeStatement>
<saml:Attribute Name="urn:oid:1.3.6.1.4.1.5923.1.1.1.6" FriendlyName="eduPersonPrincipalName"><saml:AttributeValue>{user}</saml:AttributeValue></saml:Attribute>
<saml:Attribute Name="urn:oid:2.16.840.1.113730.3.1.241" FriendlyName="displayName"><saml:AttributeValue>Jane Doe</saml:AttributeValue></saml:Attribute>
<saml:Attribute Name="urn:oid:1.3.6.1.4.1.5923.1.1.1.7" FriendlyName="eduPersonEntitlement">{attrs}</saml:Attribute>
</saml:AttributeStatement></saml:Assertion>"""
    signed = U.add_sign(assertion, key, cert, sign_algorithm=K.RSA_SHA256, digest_algorithm=K.SHA256)
    signed = signed.decode() if isinstance(signed, bytes) else signed
    signed = signed.split("?>", 1)[-1] if signed.startswith("<?xml") else signed
    resp = f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_{uuid.uuid4().hex}" Version="2.0" IssueInstant="{f(now)}" Destination="{BASE}/saml/acs"><saml:Issuer>{IDP}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{signed}</samlp:Response>"""
    return base64.b64encode(resp.encode()).decode()


@pytest.fixture()
def saml_app(tmp_path, monkeypatch):
    m, c = make_client(tmp_path, monkeypatch)
    cert, key = _idp_keypair()
    with c:
        g = c.get("/api/admin/settings/section/general", headers=BASIC).json()["values"]
        c.put("/api/admin/settings/section/general", headers=BASIC, json={**g, "base_url": BASE})
        r = c.put("/api/admin/settings/section/saml", headers=BASIC, json={
            "idp_entity_id": IDP, "idp_sso_url": IDP + "idp/profile/SAML2/Redirect/SSO", "idp_cert": cert,
            "allowed_groups": "vcenter-audit-users", "admin_groups": "vmware-admins",
            # "Shibboleth / eduPerson" preset (the test IdP releases eduPerson attributes)
            "username_attr": "urn:oid:1.3.6.1.4.1.5923.1.1.1.6", "display_name_attr": "urn:oid:2.16.840.1.113730.3.1.241",
            "groups_attr": "urn:oid:1.3.6.1.4.1.5923.1.1.1.7"})
        assert r.status_code == 200, r.text
        yield m, c, cert, key


def test_saml_metadata_login_and_signed_response(saml_app):
    m, c, cert, key = saml_app
    info = c.get("/api/admin/saml", headers=BASIC).json()
    assert info["ready"] and info["urls"]["acs"] == BASE + "/saml/acs" and info["spCert"]["sha256"]
    md = c.get("/saml/metadata").text
    assert "EntityDescriptor" in md and BASE + "/saml/acs" in md and "X509Certificate" in md
    # switch sign-in method to SAML
    auth = c.get("/api/admin/settings/section/auth", headers=BASIC).json()["values"]
    assert c.put("/api/admin/settings/section/auth", headers=BASIC, json={**auth, "mode": "saml"}).status_code == 200
    # unauthenticated -> login page; API -> 401
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith("login")
    assert "Sign in with SSO" in c.get("/login").text
    assert c.get("/api/meta").status_code == 401
    # SP-initiated login: signed AuthnRequest via HTTP-Redirect
    r = c.get("/saml/login?next=/", follow_redirects=False)
    loc = urlparse(r.headers["location"])
    q = parse_qs(loc.query)
    assert loc.netloc == "idp.test.example.com" and "Signature" in q and q["RelayState"] == ["/"]
    req_xml = zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15).decode()
    assert f'AssertionConsumerServiceURL="{BASE}/saml/acs"' in req_xml
    # IdP posts a signed response -> session cookie -> dashboard works, user is admin via group
    sp_entity = info["urls"]["entity_id"]
    r = c.post("/saml/acs", content=f"SAMLResponse={_q(_signed_response(cert, key, sp_entity))}&RelayState=%2F",
               headers={"Content-Type": "application/x-www-form-urlencoded"}, follow_redirects=False)
    assert r.status_code == 302, r.text[:500]
    meta = c.get("/api/meta").json()
    assert meta["user"] == "Jane Doe" and meta["via"] == "saml" and meta["canAdmin"] is True
    assert c.get("/").status_code == 200
    # CSRF: cookie-authenticated POST without the dashboard header is rejected
    assert c.post("/api/admin/sessions/end-all").status_code == 403
    assert c.post("/api/admin/sessions/end-all", headers={"X-Requested-With": "vca"}).status_code == 200
    assert c.get("/api/meta").status_code == 401                         # all sessions ended


def test_saml_rejects_bad_signature_wrong_audience_and_unauthorized_users(saml_app):
    m, c, cert, key = saml_app
    sp = c.get("/api/admin/saml", headers=BASIC).json()["urls"]["entity_id"]
    auth = c.get("/api/admin/settings/section/auth", headers=BASIC).json()["values"]
    c.put("/api/admin/settings/section/auth", headers=BASIC, json={**auth, "mode": "saml"})
    other_cert, other_key = _idp_keypair()                               # signed by a different key
    post = lambda b64: c.post("/saml/acs", content=f"SAMLResponse={_q(b64)}&RelayState=%2F",  # noqa: E731
                              headers={"Content-Type": "application/x-www-form-urlencoded"}, follow_redirects=False)
    assert post(_signed_response(other_cert, other_key, sp)).status_code == 401
    assert post(_signed_response(cert, key, sp, audience="https://evil.example/")).status_code == 401
    r = post(_signed_response(cert, key, sp, user="visitor@example.com", groups=("students",)))
    assert r.status_code == 403 and "not allowed" in r.text
    r = post(_signed_response(cert, key, sp, user="user@example.com", groups=("vcenter-audit-users",)))
    assert r.status_code == 302
    meta = c.get("/api/meta").json()
    assert meta["canAdmin"] is False and c.get("/api/admin/settings", headers={"X-Requested-With": "vca"}).status_code == 403


def test_saml_test_mode_and_local_admin_fallback(saml_app):
    m, c, cert, key = saml_app
    sp = c.get("/api/admin/saml", headers=BASIC).json()["urls"]["entity_id"]
    r = c.post("/saml/acs", content=f"SAMLResponse={_q(_signed_response(cert, key, sp))}&RelayState=__test__",
               headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert "SAML sign-in works" in r.text and "jdoe@example.com" in r.text and "vca_session" not in r.headers.get("set-cookie", "")
    auth = c.get("/api/admin/settings/section/auth", headers=BASIC).json()["values"]
    c.put("/api/admin/settings/section/auth", headers=BASIC, json={**auth, "mode": "saml"})
    bad = c.post("/api/auth/local-login", json={"username": "admin", "password": "x"}, headers={"X-Requested-With": "vca"})
    assert bad.status_code == 401
    ok = c.post("/api/auth/local-login", json={"username": "admin", "password": "pw"}, headers={"X-Requested-With": "vca"})
    assert ok.status_code == 200 and c.get("/api/meta").json()["canAdmin"] is True
    assert c.get("/logout", follow_redirects=False).status_code == 302


def _q(s):
    from urllib.parse import quote
    return quote(s, safe="")


def test_first_run_setup_without_config_or_env(tmp_path, monkeypatch):
    for k in ("AUDIT_BASIC_USER", "AUDIT_BASIC_PASSWORD", "VCENTER_USER", "VCENTER_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("CONFIG_FILE", str(tmp_path / "missing.yaml"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("BRANDING_DIR", str(tmp_path / "b"))
    monkeypatch.delenv("DEMO_MODE", raising=False)
    import app.main as m
    importlib.reload(m)
    m.collect_all = lambda *a, **k: {}
    with TestClient(m.app) as c:
        assert m.S.auth_mode == "basic"
        r = c.get("/")
        assert r.status_code == 200 and "Create administrator" in r.text
        assert c.get("/api/meta").status_code == 401
        assert c.post("/api/setup", json={"username": "ops-admin", "password": "short"}).status_code == 400
        assert c.post("/api/setup", json={"username": "ops-admin", "password": "a-long-password-1"}).status_code == 200
        assert c.post("/api/setup", json={"username": "x", "password": "another-password-2"}).status_code == 409
        auth = {"Authorization": "Basic " + base64.b64encode(b"ops-admin:a-long-password-1").decode()}
        assert c.get("/api/meta", headers=auth).json()["canAdmin"] is True
        # configure a vCenter with the app's shared account entirely in the app
        c.put("/api/admin/settings/shared-account", headers=auth, json={"username": "svc@vsphere.local", "password": "p"})
        assert c.post("/api/admin/vcenters", headers=auth, json={"name": "VC1", "host": "vc1.example.com"}).status_code == 201
        assert next(v for v in m.S.vcenters if v.name == "VC1").password == "p"



def test_generic_defaults_use_nameid_and_groups(tmp_path, monkeypatch):
    """Out of the box (no preset): username = NameID, groups = 'groups' attribute (Okta / Google style)."""
    m, c = make_client(tmp_path, monkeypatch)
    cert, key = _idp_keypair()
    with c:
        g = c.get("/api/admin/settings/section/general", headers=BASIC).json()["values"]
        assert g["org_name"] == "" and g["accent_color"] == "#1F4E79"
        c.put("/api/admin/settings/section/general", headers=BASIC, json={**g, "base_url": BASE, "accent_color": "#0a7d4f"})
        assert m.S.accent_color == "#0A7D4F" and "--brand:#0A7D4F" in c.get("/", headers=BASIC).text
        c.put("/api/admin/settings/section/saml", headers=BASIC, json={"idp_entity_id": IDP, "idp_sso_url": IDP + "sso", "idp_cert": cert})
        sp = c.get("/api/admin/saml", headers=BASIC).json()["urls"]["entity_id"]
        r = c.post("/saml/acs", content=f"SAMLResponse={_q(_signed_response(cert, key, sp))}&RelayState=__test__",
                   headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert "AAdzZWNyZXQx" in r.text and "Sign in with SSO" not in r.text   # NameID used as the username
