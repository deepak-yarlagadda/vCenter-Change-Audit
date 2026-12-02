import importlib
import os

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("CONFIG_FILE", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("BRANDING_DIR", str(tmp_path / "branding"))
    import app.main as m
    importlib.reload(m)
    with TestClient(m.app) as c:
        yield c


def test_dashboard_and_api(client):
    r = client.get("/")
    assert r.status_code == 200 and "vCenter Change Audit" in r.text and "const EMBEDDED = null" in r.text
    ev = client.get("/api/events", params={"days": 30}).json()
    assert ev["count"] > 50
    assert client.get("/api/events", params={"days": 30, "q": "snapshot"}).json()["count"] > 0
    assert client.get("/api/meta").json()["demo"] is True
    assert client.get("/api/export.csv", params={"days": 30}).text.count("\n") > 50
    html = client.get("/api/export.html", params={"days": 30}).text
    assert "data:font/woff2;base64" in html and '"events": [' in html
    assert client.get("/healthz").json()["status"] == "ok"


def test_email_report_builds(tmp_path, monkeypatch):
    import smtplib
    from datetime import datetime, timedelta, timezone
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CONFIG_FILE", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("BRANDING_DIR", str(tmp_path / "b"))
    from app.config import load_settings
    from app.db import DB
    from app.reports import send_report
    from app.service import seed_demo
    sent = {}

    class FakeSMTP:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def send_message(self, msg, to_addrs=None): sent["msg"], sent["to"] = msg, to_addrs

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    s = load_settings(); s.smtp_host = "smtp.test"; s.smtp_from = "audit@example.com"
    db = DB(s.db_path); seed_demo(db)
    end = datetime.now(timezone.utc)
    res = send_report(s, db, end - timedelta(days=7), end, ["a@example.com"], ["b@example.com"], "Weekly")
    msg = sent["msg"]
    assert res["status"] == "sent" and sent["to"] == ["a@example.com", "b@example.com"]
    assert msg["Subject"].startswith("[vCenter Audit] Weekly")
    names = [p.get_filename() for p in msg.iter_attachments()]
    assert any(n.endswith(".csv") for n in names) and any(n.endswith(".html") for n in names)
