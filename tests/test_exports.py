import importlib
import io

import pytest
from fastapi.testclient import TestClient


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


def test_get_exports_all_formats(client):
    for fmt, magic, ctype in (("pdf", b"%PDF", "application/pdf"), ("xlsx", b"PK", "spreadsheetml"), ("csv", "﻿".encode(), "text/csv")):
        r = client.get(f"/api/export.{fmt}", params={"days": 60})
        assert r.status_code == 200, (fmt, r.text[:200])
        assert r.content.startswith(magic) and ctype in r.headers["content-type"]
        assert f'.{fmt}"' in r.headers["content-disposition"]
    assert client.get("/api/export.docx", params={"days": 7}).status_code == 400
    assert client.get("/api/export.html", params={"days": 7}).status_code == 200


def test_post_export_respects_dashboard_selection(client):
    from openpyxl import load_workbook
    ev = client.get("/api/events", params={"days": 60}).json()["events"]
    pick = [e for e in ev if e["Category"] == "Hardware"][:5]
    r = client.post("/api/export", json={"format": "xlsx", "ids": [e["Id"] for e in pick], "label": "Last month",
                                         "filters": "type Hardware", "start": "2026-01-01T00:00:00Z"})
    assert r.status_code == 200
    wb = load_workbook(io.BytesIO(r.content))
    assert wb.sheetnames == ["Summary", "Events", "Resource changes"]
    rows = list(wb["Events"].iter_rows(min_row=2, values_only=True))
    assert len(rows) == 5 and {x[2] for x in rows} == {"Hardware"}
    assert wb["Events"]["A1"].value == "Time (Pacific)"
    summary = {row[0].value: row[1].value for row in wb["Summary"].iter_rows(min_row=3, max_row=9)}
    assert summary["Filters"] == "type Hardware" and summary["Events"] == 5
    ch = list(wb["Resource changes"].iter_rows(min_row=2, values_only=True))
    assert ch and all(x[8] in ("Increased ▲", "Decreased ▼", "") for x in ch)
    # increased values are blue, decreased are red
    for row in wb["Resource changes"].iter_rows(min_row=2):
        if row[8].value.startswith("Increased"):
            assert row[7].font.color.rgb.endswith("1F6FD1")
        elif row[8].value.startswith("Decreased"):
            assert row[7].font.color.rgb.endswith("C62828")
    vc = ev[0]["vCenter"]
    r = client.post("/api/export", json={"format": "pdf", "vcenters": [vc], "start": "2026-01-01T00:00:00Z"})
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and len(r.content) > 5000


def test_formula_injection_neutralised():
    from app.exports import build_csv, safe_cell
    assert safe_cell("=HYPERLINK(\"x\")") == "'=HYPERLINK(\"x\")"
    assert safe_cell("-") == "-" and safe_cell("- 5") == "- 5" and safe_cell("web01") == "web01"
    rec = {"TimeUtc": "2026-11-20T18:00:00Z", "vCenter": "vc", "Category": "Create", "Action": "VM created",
           "User": "x", "VM": "=cmd|' /C calc'!A0", "Changes": [], "Details": {}, "Summary": "s"}
    assert "'=cmd" in build_csv([rec], "America/Los_Angeles").decode("utf-8-sig")
