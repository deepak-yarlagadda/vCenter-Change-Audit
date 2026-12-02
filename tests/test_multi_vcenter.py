import importlib
import smtplib
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.config import Settings, VCenter, load_settings


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DEMO_MODE", "true")
    monkeypatch.setenv("CONFIG_FILE", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("BRANDING_DIR", str(tmp_path / "b"))
    import app.main as m
    importlib.reload(m)
    with TestClient(m.app) as c:
        yield c


def test_events_filter_by_one_or_many_vcenters(client):
    allv = client.get("/api/events", params={"days": 60}).json()["events"]
    names = {e["vCenter"] for e in allv}
    assert names == {"vcsa-prod.example.com", "vcsa-research.example.com", "vcsa-dev.example.com"}
    one = client.get("/api/events", params={"days": 60, "vcenter": "vcsa-dev.example.com"}).json()["events"]
    assert one and {e["vCenter"] for e in one} == {"vcsa-dev.example.com"}
    two = client.get("/api/events", params={"days": 60, "vcenter": "vcsa-dev.example.com,vcsa-research.example.com"}).json()
    assert {e["vCenter"] for e in two["events"]} == {"vcsa-dev.example.com", "vcsa-research.example.com"}
    assert len(two["events"]) < len(allv)
    vcs = client.get("/api/vcenters").json()
    assert len(vcs) == 3 and all(v["events"] > 0 and v["lastRun"]["status"] == "ok" for v in vcs)
    html = client.get("/api/export.html", params={"days": 60, "vcenter": "vcsa-dev.example.com"}).text
    assert '"scope": ["vcsa-dev.example.com"]' in html


def test_parallel_collection_isolates_failures(tmp_path, monkeypatch):
    import app.service as svc
    from app.db import DB
    calls = []

    def fake(s, db, vc, start, end):
        calls.append(vc.name)
        time.sleep(0.2)
        if vc.name == "bad":
            raise ConnectionError("vCenter unreachable")
        return 3

    monkeypatch.setattr(svc, "collect_vcenter", fake)
    s = Settings(data_dir=str(tmp_path), max_parallel=4, vcenters=[
        VCenter("a", "a.local"), VCenter("bad", "bad.local"), VCenter("c", "c.local"), VCenter("off", "off.local", enabled=False)])
    t0 = time.time()
    res = svc.collect_all(s, DB(s.db_path))
    assert time.time() - t0 < 0.5                         # ran in parallel, not 3 x 0.2s
    assert res["a"] == {"status": "ok", "added": 3} and res["c"]["status"] == "ok"
    assert res["bad"]["status"] == "error" and "unreachable" in res["bad"]["error"]
    assert "off" not in res and "off" not in calls
    assert set(svc.collect_all(s, DB(s.db_path), names=["c"])) == {"c"}
    with pytest.raises(ValueError):
        svc.collect_all(s, DB(s.db_path), names=["nope"])


def test_config_defaults_and_validation(tmp_path, monkeypatch):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("""
vcenter_defaults: {username_env: U, password_env: P, verify_ssl: false}
vcenters:
  - {name: prod, host: p.local, label: Production}
  - {name: dev, host: d.local, username_env: DU}
reports:
  - {name: R, cron: "0 7 * * *", vcenters: [dev], to: [x@y]}
""")
    monkeypatch.setenv("CONFIG_FILE", str(cfg))
    monkeypatch.setenv("U", "svc"); monkeypatch.setenv("P", "pw"); monkeypatch.setenv("DU", "devsvc")
    s = load_settings()
    assert [(v.name, v.display, v.username, v.password, v.verify_ssl) for v in s.vcenters] == [
        ("prod", "Production", "svc", "pw", False), ("dev", "dev", "devsvc", "pw", False)]
    assert s.reports[0].vcenters == ["dev"]
    # unknown vCenter in a report must not crash startup: report is disabled instead
    cfg.write_text(cfg.read_text().replace("vcenters: [dev]", "vcenters: [typo]"))
    s = load_settings()
    assert s.reports[0].enabled is False and s.reports[0].vcenters == []
    # partially valid list keeps the valid names
    cfg.write_text(cfg.read_text().replace("vcenters: [typo]", "vcenters: [typo, prod]"))
    s = load_settings()
    assert s.reports[0].enabled and s.reports[0].vcenters == ["prod"]


def test_scoped_email(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CONFIG_FILE", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("BRANDING_DIR", str(tmp_path / "b"))
    from app.db import DB
    from app.reports import send_report
    from app.service import seed_demo
    sent = {}

    class FakeSMTP:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def send_message(self, msg, to_addrs=None): sent["msg"] = msg

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    s = load_settings(); s.smtp_host = "smtp.test"; s.smtp_from = "audit@example.com"
    db = DB(s.db_path); seed_demo(db)
    end = datetime.now(timezone.utc)
    res = send_report(s, db, end - timedelta(days=30), end, ["a@x"], name="Research", vcenters=["vcsa-research.example.com"])
    assert res["status"] == "sent"
    assert "[vcsa-research.example.com]" in sent["msg"]["Subject"]
    html = sent["msg"].get_body(("html",)).get_content()
    assert "vcsa-research.example.com" in html and "vcsa-prod.example.com" not in html
