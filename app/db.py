"""SQLite persistence: events, last-known VM configuration, collection runs, checkpoints."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .model import iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, time_utc TEXT NOT NULL, vcenter TEXT, datacenter TEXT, cluster TEXT, host TEXT,
    category TEXT, action TEXT, user TEXT, vm TEXT, vm_id TEXT, status TEXT, summary TEXT,
    before_text TEXT, after_text TEXT, search TEXT, doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_events_time ON events(time_utc);
CREATE INDEX IF NOT EXISTS ix_events_user ON events(user);
CREATE INDEX IF NOT EXISTS ix_events_vm ON events(vm);
CREATE INDEX IF NOT EXISTS ix_events_vc_time ON events(vcenter, time_utc);
CREATE TABLE IF NOT EXISTS vm_last_known (
    vcenter TEXT, moref TEXT, name TEXT, captured_utc TEXT, doc TEXT, PRIMARY KEY (vcenter, moref)
);
CREATE TABLE IF NOT EXISTS checkpoints (vcenter TEXT PRIMARY KEY, last_end_utc TEXT);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, started_utc TEXT, finished_utc TEXT, vcenter TEXT,
    window_start TEXT, window_end TEXT, status TEXT, events_added INTEGER, vms INTEGER, error TEXT
);
"""


class DB:
    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._lock = threading.Lock()
        with self.conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def conn(self):
        c = sqlite3.connect(self.path, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        try:
            yield c
            c.commit()
        finally:
            c.close()

    # ---------------------------------------------------------------- events
    def insert_events(self, records: list[dict]) -> int:
        added = 0
        with self._lock, self.conn() as c:
            for r in records:
                search = " ".join(str(x or "") for x in (
                    r["VM"], r["User"], r["Action"], r["Summary"], r["Cluster"], r["Host"],
                    r["BeforeText"], r["AfterText"], json.dumps(r["Details"]))).lower()
                cur = c.execute(
                    "INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (r["Id"], r["TimeUtc"], r["vCenter"], r["Datacenter"], r["Cluster"], r["Host"], r["Category"],
                     r["Action"], r["User"], r["VM"], r["VMId"], r["Status"], r["Summary"], r["BeforeText"],
                     r["AfterText"], search, json.dumps(r, default=str)))
                added += cur.rowcount
        return added

    def query_events(self, start: str | None = None, end: str | None = None, q: str | None = None,
                     category: str | None = None, user: str | None = None, vcenter: str | None = None,
                     vm: str | None = None, limit: int = 5000) -> list[dict]:
        sql, args = "SELECT doc FROM events WHERE 1=1", []
        if start:
            sql += " AND time_utc >= ?"; args.append(start)
        if end:
            sql += " AND time_utc <= ?"; args.append(end)
        if category:
            cats = [x for x in category.split(",") if x]
            sql += f" AND category IN ({','.join('?' * len(cats))})"; args += cats
        if user:
            sql += " AND user = ?"; args.append(user)
        if vcenter:  # one name or a comma-separated list
            vcs = [x.strip() for x in vcenter.split(",") if x.strip()]
            sql += f" AND vcenter IN ({','.join('?' * len(vcs))})"; args += vcs
        if vm:
            sql += " AND vm LIKE ?"; args.append(vm.replace("*", "%"))
        for term in (q or "").lower().split():
            sql += " AND search LIKE ?"; args.append(f"%{term}%")
        sql += " ORDER BY time_utc DESC LIMIT ?"; args.append(limit)
        with self.conn() as c:
            return [json.loads(r["doc"]) for r in c.execute(sql, args)]

    def distinct(self, col: str) -> list[str]:
        assert col in ("user", "vcenter", "category")
        with self.conn() as c:
            return [r[0] for r in c.execute(f"SELECT DISTINCT {col} FROM events WHERE {col} IS NOT NULL ORDER BY 1")]

    def purge(self, retention_days: int) -> None:
        cut = iso(datetime.now(timezone.utc) - timedelta(days=retention_days))
        with self._lock, self.conn() as c:
            c.execute("DELETE FROM events WHERE time_utc < ?", (cut,))
            c.execute("DELETE FROM runs WHERE started_utc < ?", (cut,))

    # ---------------------------------------------------------------- inventory
    def save_inventory(self, vcenter: str, inv: dict) -> None:
        with self._lock, self.conn() as c:
            c.executemany("INSERT OR REPLACE INTO vm_last_known VALUES (?,?,?,?,?)",
                          [(vcenter, k, v.get("Name"), v.get("CapturedUtc"), json.dumps(v)) for k, v in inv.items()])

    def last_known(self, vcenter: str) -> dict:
        with self.conn() as c:
            return {r["moref"]: json.loads(r["doc"])
                    for r in c.execute("SELECT moref, doc FROM vm_last_known WHERE vcenter = ?", (vcenter,))}

    # ---------------------------------------------------------------- checkpoints / runs
    def checkpoint(self, vcenter: str) -> str | None:
        with self.conn() as c:
            r = c.execute("SELECT last_end_utc FROM checkpoints WHERE vcenter = ?", (vcenter,)).fetchone()
            return r[0] if r else None

    def set_checkpoint(self, vcenter: str, end_utc: str) -> None:
        with self._lock, self.conn() as c:
            c.execute("INSERT OR REPLACE INTO checkpoints VALUES (?,?)", (vcenter, end_utc))

    def log_run(self, **kw) -> None:
        cols = ["started_utc", "finished_utc", "vcenter", "window_start", "window_end", "status", "events_added", "vms", "error"]
        with self._lock, self.conn() as c:
            c.execute(f"INSERT INTO runs ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", [kw.get(k) for k in cols])

    def recent_runs(self, limit: int = 20) -> list[dict]:
        with self.conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,))]

    def vcenter_status(self) -> dict[str, dict]:
        """Per-vCenter: last run, last successful run, last error, total events stored, VMs in latest inventory."""
        out: dict[str, dict] = {}
        with self.conn() as c:
            for r in c.execute("""SELECT r.* FROM runs r JOIN (SELECT vcenter, MAX(id) mid FROM runs GROUP BY vcenter) m
                                  ON r.id = m.mid"""):
                out.setdefault(r["vcenter"], {})["lastRun"] = dict(r)
            for r in c.execute("SELECT vcenter, MAX(finished_utc) f FROM runs WHERE status='ok' GROUP BY vcenter"):
                out.setdefault(r["vcenter"], {})["lastOk"] = r["f"]
            for r in c.execute("SELECT vcenter, COUNT(*) n, MIN(time_utc) first, MAX(time_utc) last FROM events GROUP BY vcenter"):
                out.setdefault(r["vcenter"], {}).update(events=r["n"], firstEvent=r["first"], lastEvent=r["last"])
            for r in c.execute("""SELECT vcenter, COUNT(*) n FROM vm_last_known v
                                  WHERE captured_utc = (SELECT MAX(captured_utc) FROM vm_last_known WHERE vcenter = v.vcenter)
                                  GROUP BY vcenter"""):
                out.setdefault(r["vcenter"], {})["vms"] = r["n"]
        return out

