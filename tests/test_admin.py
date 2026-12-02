import base64
import datetime as dt
import importlib
import io
import sqlite3
import zipfile

import pytest
from fastapi.testclient import TestClient

AUTH = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}


def make_client(tmp_path, monkeypatch, mode="basic", extra=""):
    cfg = tmp_path / "config.yaml"
    cfg.write_text(f"""
auth: {{mode: {mode}, admin_users: ["CORP\\\\boss"]}}
vcenters:
  - {{name: Config VC, host: cfg.example.com, username: svc, enabled: false}}
{extra}""")
    monkeypatch.setenv("CONFIG_FILE", str(cfg))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("BRANDING_DIR", str(tmp_path / "b"))
    monkeypatch.setenv("AUDIT_BASIC_USER", "admin")
    monkeypatch.setenv("AUDIT_BASIC_PASSWORD", "pw")
    monkeypatch.setenv("VCENTER_USER", "shared@vsphere.local")
    monkeypatch.setenv("VCENTER_PASSWORD", "sharedpw")
    monkeypatch.delenv("AUDIT_SECRET_KEY", raising=False)
    monkeypatch.delenv("DEMO_MODE", raising=False)
    import app.main as m
    importlib.reload(m)
    m.collect_all = lambda *a, **k: {}          # never contact a real vCenter from tests
    return m, TestClient(m.app)


def test_add_edit_delete_vcenter_with_encrypted_password(tmp_path, monkeypatch):
    m, c = make_client(tmp_path, monkeypatch)
    with c:
        assert c.get("/api/meta", headers=AUTH).json()["canAdmin"] is True
        r = c.post("/api/admin/vcenters", headers=AUTH, json={
            "name": "Dev/UAT", "host": "DevVC01.example.com", "label": "Dev / UAT", "site": "DC East",
            "cred_mode": "custom", "username": "dev-svc@vsphere.local", "password": "S3cr3t$pw"})
        assert r.status_code == 201, r.text
        # stored encrypted, never returned
        raw = sqlite3.connect(m.S.db_path).execute("SELECT password_enc, host FROM vcenters_ui").fetchone()
        assert raw[0] and "S3cr3t" not in raw[0] and raw[1] == "devvc01.example.com"
        lst = c.get("/api/admin/vcenters", headers=AUTH).json()["vcenters"]
        assert "S3cr3t$pw" not in str(lst)
        dev = next(v for v in lst if v["name"] == "Dev/UAT")
        assert dev["source"] == "ui" and dev["hasPassword"] and dev["username"] == "dev-svc@vsphere.local"
        # live in the collector list with the decrypted password
        live = next(v for v in m.S.vcenters if v.name == "Dev/UAT")
        assert live.password == "S3cr3t$pw" and live.enabled
        # appears in the dashboard vCenter list
        assert any(v["name"] == "Dev/UAT" and v["source"] == "ui" for v in c.get("/api/meta", headers=AUTH).json()["vCenters"])
        # edit with blank password keeps it (name containing "/")
        r = c.put("/api/admin/vcenters/Dev/UAT", headers=AUTH, json={
            "host": "devvc01.example.com", "label": "Dev", "cred_mode": "custom", "username": "dev-svc@vsphere.local",
            "password": "", "enabled": False})
        assert r.status_code == 200, r.text
        live = next(v for v in m.S.vcenters if v.name == "Dev/UAT")
        assert live.password == "S3cr3t$pw" and live.label == "Dev" and not live.enabled
        # switch to shared account
        c.put("/api/admin/vcenters/Dev/UAT", headers=AUTH, json={"host": "devvc01.example.com", "cred_mode": "shared"})
        live = next(v for v in m.S.vcenters if v.name == "Dev/UAT")
        assert live.username == "shared@vsphere.local" and live.password == "sharedpw"
        # duplicates and read-only config entries
        assert c.post("/api/admin/vcenters", headers=AUTH, json={"name": "dev/uat", "host": "x.example.com"}).status_code == 409
        assert c.post("/api/admin/vcenters", headers=AUTH, json={"name": "Other", "host": "devvc01.example.com"}).status_code == 409
        assert c.post("/api/admin/vcenters", headers=AUTH, json={"name": "Bad", "host": "not a host!"}).status_code == 400
        assert c.post("/api/admin/vcenters", headers=AUTH, json={"name": "NoPw", "host": "n.example.com",
                                                                 "cred_mode": "custom", "username": "u"}).status_code == 400
        # delete + purge
        con = sqlite3.connect(m.S.db_path)
        con.execute("INSERT INTO events (id, time_utc, vcenter, doc) VALUES ('Dev/UAT|1', '2026-11-01T00:00:00Z', 'Dev/UAT', '{}')")
        con.commit()
        r = c.delete("/api/admin/vcenters/Dev/UAT?purge=true", headers=AUTH).json()
        assert r == {"deleted": "Dev/UAT", "eventsPurged": 1}
        assert not any(v.name == "Dev/UAT" for v in m.S.vcenters)


def test_vcenters_survive_restart_and_key_file(tmp_path, monkeypatch):
    m, c = make_client(tmp_path, monkeypatch)
    with c:
        c.post("/api/admin/vcenters", headers=AUTH, json={"name": "VDI", "host": "vdi.example.com",
                                                          "cred_mode": "custom", "username": "u", "password": "p1"})
    assert (tmp_path / "data" / "secret.key").is_file()
    m2, c2 = make_client(tmp_path, monkeypatch)      # "restart"
    with c2:
        v = next(v for v in m2.S.vcenters if v.name == "VDI")
        assert v.password == "p1"


def test_admin_permissions(tmp_path, monkeypatch):
    m, c = make_client(tmp_path, monkeypatch, mode="header")
    with c:
        assert c.get("/api/admin/vcenters", headers={"X-Remote-User": "CORP\\jdoe"}).status_code == 403
        assert c.get("/api/admin/vcenters", headers={"X-Remote-User": "corp\\BOSS"}).status_code == 200
        assert c.get("/api/meta", headers={"X-Remote-User": "CORP\\jdoe"}).json()["canAdmin"] is False
    m, c = make_client(tmp_path, monkeypatch, mode="none")
    with c:
        assert c.get("/api/admin/vcenters").status_code == 403


def test_test_connection_endpoint_uses_shared_or_stored_creds(tmp_path, monkeypatch):
    m, c = make_client(tmp_path, monkeypatch)
    seen = {}

    def fake(s, host, port, verify, user, pwd):
        seen.update(host=host, user=user, pwd=pwd)
        return {"ok": True, "product": "VMware vCenter Server 9.0", "vms": 12}
    with c:
        m.test_connection = fake
        r = c.post("/api/admin/vcenters/test", headers=AUTH, json={"host": "a.example.com", "cred_mode": "shared"}).json()
        assert r["ok"] and seen == {"host": "a.example.com", "user": "shared@vsphere.local", "pwd": "sharedpw"}
        c.post("/api/admin/vcenters", headers=AUTH, json={"name": "B", "host": "b.example.com", "cred_mode": "custom",
                                                          "username": "bu", "password": "bpw"})
        c.post("/api/admin/vcenters/test", headers=AUTH, json={"host": "b.example.com", "cred_mode": "custom",
                                                               "username": "bu", "existing": "B"})
        assert seen["pwd"] == "bpw"


def _cert(cn, ca=True, code_signing=False):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if code_signing:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
    return b.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def test_trust_ca_downloads_and_is_used_by_ssl_context(tmp_path, monkeypatch):
    import urllib.request

    from app.vcstore import ssl_context
    m, c = make_client(tmp_path, monkeypatch)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("certs/lin/aaaa1111.0", _cert("CA, CN=vdivc01, dc=vsphere,dc=local"))
        z.writestr("certs/lin/aaaa1111.r0", b"crl")
        z.writestr("certs/lin/bbbb2222.0", _cert("Entrust Code Signing CA", code_signing=True))
        z.writestr("certs/win/aaaa1111.0.crt", b"ignored")

    class Resp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): pass
    monkeypatch.setattr(urllib.request, "urlopen", lambda url, timeout, context: Resp(buf.getvalue()))
    with c:
        r = c.post("/api/admin/vcenters/trust-ca", headers=AUTH, json={"host": "vc01.example.com"})
        assert r.status_code == 200, r.text
        trusted = r.json()["trusted"]
        assert len(trusted) == 1 and "vdivc01" in trusted[0]["subject"] and len(trusted[0]["sha256"]) == 95
    pems = list((tmp_path / "data" / "certs").glob("*.pem"))
    assert len(pems) == 1 and pems[0].name.startswith("vc01.example.com-")
    ctx = ssl_context(True, tmp_path / "data" / "certs")
    assert any("vdivc01" in str(cert.get("subject")) for cert in ctx.get_ca_certs())


def test_config_vcenter_can_be_edited_removed_and_reverted_in_app(tmp_path, monkeypatch):
    extra = """  - {name: Env VC, host: env.example.com, username_env: VCENTER_USER, password_env: VCENTER_PASSWORD}
  - {name: Own VC, host: own.example.com, username_env: OWN_USER, password_env: OWN_PW}"""
    monkeypatch.setenv("OWN_USER", "own@vsphere.local")
    monkeypatch.setenv("OWN_PW", "ownpw")
    m, c = make_client(tmp_path, monkeypatch, extra=extra)
    get = lambda n: next(v for v in m.S.vcenters if v.name == n)  # noqa: E731
    with c:
        lst = {v["name"]: v for v in c.get("/api/admin/vcenters", headers=AUTH).json()["vcenters"]}
        assert lst["Env VC"]["source"] == "config" and lst["Env VC"]["cred_mode"] == "shared"
        assert lst["Own VC"]["cred_mode"] == "custom" and lst["Own VC"]["username"] == "own@vsphere.local"
        # edit label only -> keeps its .env password (encrypted into the app)
        r = c.put("/api/admin/vcenters/Own VC", headers=AUTH, json={"host": "own.example.com", "label": "Own (edited)",
                                                                   "cred_mode": "custom", "username": "own@vsphere.local"})
        assert r.status_code == 200, r.text
        assert get("Own VC").label == "Own (edited)" and get("Own VC").password == "ownpw" and get("Own VC").source == "config+app"
        # change its password in the app
        c.put("/api/admin/vcenters/Own VC", headers=AUTH, json={"host": "own.example.com", "cred_mode": "custom",
                                                               "username": "new@vsphere.local", "password": "newpw"})
        assert (get("Own VC").username, get("Own VC").password) == ("new@vsphere.local", "newpw")
        # revert to config.yaml
        assert c.post("/api/admin/vcenters/Own VC/revert", headers=AUTH).status_code == 200
        assert get("Own VC").password == "ownpw" and get("Own VC").source == "config"
        # remove a config.yaml vCenter (hidden), then restore it
        assert c.delete("/api/admin/vcenters/Env VC", headers=AUTH).status_code == 200
        assert not any(v.name == "Env VC" for v in m.S.vcenters)
        lst = {v["name"]: v for v in c.get("/api/admin/vcenters", headers=AUTH).json()["vcenters"]}
        assert lst["Env VC"]["source"] == "removed"
        c.post("/api/admin/vcenters/Env VC/revert", headers=AUTH)
        assert get("Env VC").enabled


def test_shared_account_set_in_app_overrides_env(tmp_path, monkeypatch):
    extra = "  - {name: Env VC, host: env.example.com, username_env: VCENTER_USER, password_env: VCENTER_PASSWORD}"
    m, c = make_client(tmp_path, monkeypatch, extra=extra)
    get = lambda n: next(v for v in m.S.vcenters if v.name == n)  # noqa: E731
    with c:
        c.post("/api/admin/vcenters", headers=AUTH, json={"name": "UI VC", "host": "ui.example.com", "cred_mode": "shared"})
        assert get("Env VC").username == "shared@vsphere.local" and get("UI VC").password == "sharedpw"
        s = c.get("/api/admin/settings", headers=AUTH).json()["shared"]
        assert s["source"] == ".env" and s["username"] == "shared@vsphere.local"
        r = c.put("/api/admin/settings/shared-account", headers=AUTH, json={"username": "svc-vcaudit@vsphere.local", "password": "Pw1"})
        assert r.status_code == 200 and r.json()["source"] == "app" and "Pw1" not in r.text
        for n in ("Env VC", "UI VC"):
            assert (get(n).username, get(n).password) == ("svc-vcaudit@vsphere.local", "Pw1")
        raw = sqlite3.connect(m.S.db_path).execute("SELECT value FROM app_settings WHERE key='shared.password'").fetchone()[0]
        assert "Pw1" not in raw
        # blank password keeps it
        c.put("/api/admin/settings/shared-account", headers=AUTH, json={"username": "other@vsphere.local", "password": ""})
        assert (get("UI VC").username, get("UI VC").password) == ("other@vsphere.local", "Pw1")
        # back to .env
        c.put("/api/admin/settings/shared-account", headers=AUTH, json={"clear": True})
        assert get("Env VC").password == "sharedpw"


def test_dashboard_login_api_token_and_smtp_in_app(tmp_path, monkeypatch):
    m, c = make_client(tmp_path, monkeypatch)
    with c:
        bad = c.put("/api/admin/settings/login", headers=AUTH, json={"username": "ops-admin", "password": "short", "current_password": "pw"})
        assert bad.status_code == 400
        wrong = c.put("/api/admin/settings/login", headers=AUTH, json={"username": "ops-admin", "password": "a-long-password-1", "current_password": "x"})
        assert wrong.status_code == 403
        ok = c.put("/api/admin/settings/login", headers=AUTH, json={"username": "ops-admin", "password": "a-long-password-1", "current_password": "pw"})
        assert ok.status_code == 200
        new = {"Authorization": "Basic " + base64.b64encode(b"ops-admin:a-long-password-1").decode()}
        assert c.get("/api/meta", headers=AUTH).status_code == 401          # old .env login no longer works
        assert c.get("/api/meta", headers=new).status_code == 200
        raw = sqlite3.connect(m.S.db_path).execute("SELECT value FROM app_settings WHERE key='login.password_hash'").fetchone()[0]
        assert raw.startswith("pbkdf2_sha256$") and "a-long-password" not in raw
        # API token: regenerate -> works as Bearer; old env token (none) irrelevant
        tok = c.post("/api/admin/settings/api-token", headers=new).json()["token"]
        assert len(tok) == 64
        assert c.get("/api/admin/vcenters", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
        assert c.get("/api/admin/settings", headers=new).json()["apiToken"]["source"] == "app"
        # SMTP login
        r = c.put("/api/admin/settings/smtp", headers=new, json={"username": "relay-user", "password": "relaypw"})
        assert r.json()["username"] == "relay-user" and r.json()["hasPassword"] and m.S.smtp_password == "relaypw"
        # recovery: reset login to .env
        assert c.delete("/api/admin/settings/login", headers=new).status_code == 200
        assert c.get("/api/meta", headers=AUTH).status_code == 200
