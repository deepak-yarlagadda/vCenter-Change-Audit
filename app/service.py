"""Collection orchestration (incremental, checkpointed)."""
from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from .config import Settings, VCenter
from .db import DB
from .model import build_records, complete_before_after, iso

log = logging.getLogger("vcaudit.service")
_vc_locks: dict[str, threading.Lock] = {}


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def collect_vcenter(s: Settings, db: DB, vc: VCenter, start: datetime | None = None, end: datetime | None = None) -> int:
    from .collector import VCenterClient, event_to_raw  # imported lazily so demo/tests don't need a vCenter

    end = end or datetime.now(timezone.utc)
    if start is None:
        cp = db.checkpoint(vc.name)
        start = _parse(cp) - timedelta(minutes=s.overlap_minutes) if cp else end - timedelta(days=s.backfill_days)
    started = iso(datetime.now(timezone.utc))
    try:
        if not vc.username or not vc.password:
            missing = " and ".join(x for x, val in (("username", vc.username), ("password", vc.password)) if not val)
            raise RuntimeError(
                f"No vCenter {missing} for '{vc.name}'. config.yaml expects env vars "
                f"{vc.username_source or '(username_env not set)'} / {vc.password_source or '(password_env not set)'} - "
                "add them to .env and run 'docker compose up -d'")
        from pathlib import Path
        with VCenterClient(vc.host, vc.username, vc.password, vc.port, vc.verify_ssl,
                           extra_ca_dir=Path(s.data_dir) / "certs") as cli:
            live = cli.inventory()
            raws = [event_to_raw(e) for e in cli.events(start, end)]
            try:
                tasks = cli.tasks(start, end)
            except Exception as ex:  # task history may be restricted / aged out
                log.warning("[%s] task history unavailable: %s", vc.name, ex)
                tasks = {}
        last = db.last_known(vc.name)
        recs = build_records(raws, tasks, vc.name, live, last,
                             exclude_users=s.exclude_users, include_users=s.include_users,
                             include_system=s.include_system_events,
                             include_other_reconfig=s.include_non_hardware_reconfig)
        complete_before_after(recs, live, last)
        db.save_inventory(vc.name, live)
        added = db.insert_events(recs)
        db.set_checkpoint(vc.name, iso(end))
        db.log_run(started_utc=started, finished_utc=iso(datetime.now(timezone.utc)), vcenter=vc.name,
                   window_start=iso(start), window_end=iso(end), status="ok", events_added=added, vms=len(live))
        log.info("[%s] %d raw events -> %d user changes (%d new), %d VMs", vc.name, len(raws), len(recs), added, len(live))
        return added
    except Exception as ex:
        log.exception("[%s] collection failed", vc.name)
        db.log_run(started_utc=started, finished_utc=iso(datetime.now(timezone.utc)), vcenter=vc.name,
                   window_start=iso(start), window_end=iso(end), status="error", events_added=0, error=str(ex)[:2000])
        raise


def collect_all(s: Settings, db: DB, start: datetime | None = None, end: datetime | None = None,
                names: list[str] | None = None) -> dict:
    """Collect from every enabled vCenter (or only `names`) in parallel.

    Each vCenter has its own lock and checkpoint, so a slow or unreachable vCenter never blocks the others.
    """
    targets = [v for v in s.vcenters if v.enabled and (not names or v.name in names)]
    if names:
        unknown = set(names) - {v.name for v in s.vcenters}
        if unknown:
            raise ValueError(f"Unknown vCenter(s): {sorted(unknown)}")
    result: dict = {}

    def one(vc: VCenter):
        lock = _vc_locks.setdefault(vc.name, threading.Lock())
        if not lock.acquire(blocking=False):
            return vc.name, {"status": "busy"}
        try:
            return vc.name, {"status": "ok", "added": collect_vcenter(s, db, vc, start, end)}
        except Exception as ex:
            return vc.name, {"status": "error", "error": str(ex)}
        finally:
            lock.release()

    if targets:
        with ThreadPoolExecutor(max_workers=max(1, min(s.max_parallel, len(targets))), thread_name_prefix="collect") as pool:
            for name, res in pool.map(one, targets):
                result[name] = res
    db.purge(s.retention_days)
    return result


def seed_demo(db: DB) -> None:
    from .demo import demo_records_multi
    total = 0
    for vc, recs, live in demo_records_multi():
        db.save_inventory(vc, live)
        total += db.insert_events(recs)
        db.log_run(started_utc=iso(datetime.now(timezone.utc)), finished_utc=iso(datetime.now(timezone.utc)), vcenter=vc,
                   window_start=None, window_end=None, status="ok", events_added=len(recs), vms=len(live))
    log.info("Demo mode: seeded %d synthetic events", total)
