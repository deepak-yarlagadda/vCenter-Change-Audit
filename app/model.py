"""Pure (vCenter-independent) logic: parse vCenter change diffs and rebuild VM
configuration before/after every change.

The collector converts pyVmomi objects into plain "raw" dicts, so everything
here is unit-testable without a vCenter.

Raw event dict:
    key, type, created (aware datetime, UTC), chain_id, user, vm_name, vm_id,
    datacenter, cluster, host, message,
    config_changes: {"modified": str, "added": str, "deleted": str} | None,
    spec: {num_cpus, cores_per_socket, memory_mb, cpu_hot_add, mem_hot_add,
           cpu_res, cpu_lim, mem_res, mem_lim,
           disks: [{op, key, label, kb, file}]} | None,
    source_vm, src_template,
    task: {description_id, entity_type, entity_id, entity_name} | None
Task dict (keyed by chain id): state, error, complete_time, snapshot_id
Inventory dict (keyed by VM moref): see collector.inventory()
"""
from __future__ import annotations

import copy
import fnmatch
import re
from datetime import datetime, timezone
from typing import Any

STATE_FIELDS = [
    "NumCPU", "CoresPerSocket", "MemoryMB",
    "CpuReservationMHz", "CpuLimitMHz", "CpuShares",
    "MemReservationMB", "MemLimitMB", "MemShares",
    "CpuHotAdd", "MemHotAdd",
]

FIELD_MAP = [
    (r"hardware\.numCPU$", "NumCPU", "CPU", "vCPU"),
    (r"hardware\.numCoresPerSocket$", "CoresPerSocket", "CPU", "Cores per socket"),
    (r"hardware\.memoryMB$", "MemoryMB", "Memory", "Memory"),
    (r"cpuAllocation\.reservation$", "CpuReservationMHz", "CPU", "CPU reservation (MHz)"),
    (r"cpuAllocation\.limit$", "CpuLimitMHz", "CPU", "CPU limit (MHz)"),
    (r"cpuAllocation\.shares\.(level|shares)$", "CpuShares", "CPU", "CPU shares"),
    (r"memoryAllocation\.reservation$", "MemReservationMB", "Memory", "Memory reservation (MB)"),
    (r"memoryAllocation\.limit$", "MemLimitMB", "Memory", "Memory limit (MB)"),
    (r"memoryAllocation\.shares\.(level|shares)$", "MemShares", "Memory", "Memory shares"),
    (r"cpuHotAddEnabled$", "CpuHotAdd", "CPU", "CPU hot add"),
    (r"memoryHotAddEnabled$", "MemHotAdd", "Memory", "Memory hot add"),
]
_FIELD_RX = [(re.compile(rx), f, a, l) for rx, f, a, l in FIELD_MAP]

SNAPSHOT_TASKS = {
    "VirtualMachine.createSnapshot": "Snapshot created",
    "VirtualMachine.createSnapshotEx": "Snapshot created",
    "VirtualMachineSnapshot.remove": "Snapshot deleted",
    "VirtualMachine.removeAllSnapshots": "All snapshots deleted",
    "VirtualMachineSnapshot.revert": "Reverted to snapshot",
    "VirtualMachine.revertToCurrentSnapshot": "Reverted to current snapshot",
    "VirtualMachine.consolidateDisks": "Snapshot disks consolidated",
}
CREATE_PRIORITY = {"VmDeployedEvent": 4, "VmClonedEvent": 3, "VmCreatedEvent": 2, "VmRegisteredEvent": 1}
CREATE_ACTION = {
    "VmDeployedEvent": "VM deployed from template",
    "VmClonedEvent": "VM cloned",
    "VmCreatedEvent": "VM created",
    "VmRegisteredEvent": "VM registered",
}
EVENT_TYPES = ["VmCreatedEvent", "VmClonedEvent", "VmDeployedEvent", "VmRegisteredEvent",
               "VmRemovedEvent", "VmReconfiguredEvent", "TaskEvent"]


# --------------------------------------------------------------------------- formatting
def iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fmt_gb_kb(kb) -> str:
    if kb is None:
        return "?"
    gb = float(kb) / 1048576
    return f"{gb:,.0f} GB" if gb >= 1 and abs(gb - round(gb)) < 0.01 else f"{gb:,.2f} GB"


def fmt_mem_mb(mb) -> str:
    if mb is None:
        return "?"
    gb = float(mb) / 1024
    return f"{gb:,.0f} GB" if abs(gb - round(gb)) < 0.01 else f"{gb:,.2f} GB"


def empty_state() -> dict:
    s = {f: None for f in STATE_FIELDS}
    s["Disks"] = {}
    return s


def state_from_inventory(inv: dict | None) -> dict | None:
    if not inv:
        return None
    s = empty_state()
    for f in STATE_FIELDS:
        s[f] = inv.get(f)
    for k, d in (inv.get("Disks") or {}).items():
        s["Disks"][str(k)] = {"Label": d.get("Label"), "CapacityKB": d.get("CapacityKB"), "File": d.get("File")}
    return s


def format_state(s: dict | None) -> str:
    if not s:
        return ""
    cpu = f"{s['NumCPU'] if s.get('NumCPU') is not None else '?'} vCPU"
    if s.get("CoresPerSocket") is not None:
        cpu += f" ({s['CoresPerSocket']} core{'s' if s['CoresPerSocket'] != 1 else ''}/socket)"
    parts = [cpu, f"RAM {fmt_mem_mb(s.get('MemoryMB'))}"]
    disks = s.get("Disks") or {}
    if disks:
        total = sum(float(d["CapacityKB"]) for d in disks.values() if d.get("CapacityKB"))
        items = [f"{d.get('Label') or 'Disk ' + k} {fmt_gb_kb(d.get('CapacityKB'))}"
                 for k, d in sorted(disks.items(), key=lambda kv: int(kv[0]))]
        parts.append(f"Disks: {', '.join(items)} (total {fmt_gb_kb(total)})")
    alloc = []
    if s.get("CpuReservationMHz"):
        alloc.append(f"CPU res {s['CpuReservationMHz']} MHz")
    if s.get("CpuLimitMHz") is not None and s["CpuLimitMHz"] >= 0:
        alloc.append(f"CPU limit {s['CpuLimitMHz']} MHz")
    if s.get("MemReservationMB"):
        alloc.append(f"Mem res {s['MemReservationMB']} MB")
    if s.get("MemLimitMB") is not None and s["MemLimitMB"] >= 0:
        alloc.append(f"Mem limit {s['MemLimitMB']} MB")
    if alloc:
        parts.append(", ".join(alloc))
    return " | ".join(parts)


_SHARES_RANK = {"low": 1, "normal": 2, "custom": 2.5, "high": 3}


def direction(field: str, old, new) -> str:
    """'up' (increase), 'down' (decrease), 'same', or '' when not comparable (e.g. booleans)."""
    if old is None or new is None or isinstance(old, bool) or isinstance(new, bool):
        return ""
    if "Limit" in field:
        old = float("inf") if old == -1 else old
        new = float("inf") if new == -1 else new
    if "Shares" in field:
        old, new = _SHARES_RANK.get(str(old).lower()), _SHARES_RANK.get(str(new).lower())
    if not isinstance(old, (int, float)) or not isinstance(new, (int, float)):
        return ""
    return "up" if new > old else "down" if new < old else "same"


def _fmt_field(field: str, v) -> str:
    if v is None:
        return "unknown"
    if field == "MemoryMB":
        return fmt_mem_mb(v)
    if "Limit" in field and v == -1:
        return "Unlimited"
    if isinstance(v, bool):
        return "Enabled" if v else "Disabled"
    return str(v)


# --------------------------------------------------------------------------- parsing
_SPLIT_RX = re.compile(r";\s*(?=(?:config\.)?[A-Za-z]+[\w.()]*\s*:)")
_MOD_RX = re.compile(r"^(?P<p>[A-Za-z][\w.()\[\]-]*)\s*:\s*(?P<o>.*?)\s*->\s*(?P<n>.*?)\s*;?\s*$")
_DEV_RX = re.compile(r"hardware\.device\((?P<k>-?\d+)\)\s*:\s*(?P<body>.*?)(?=(?:config\.)?hardware\.device\(-?\d+\)\s*:|\Z)", re.S)
_DISKMOD_RX = re.compile(r"hardware\.device\((?P<k>-?\d+)\)\.capacityIn(?P<u>KB|Bytes)$")


def typed(v: str | None):
    if v is None:
        return None
    v = v.strip().strip('"').strip("'")
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    if v == "true":
        return True
    if v == "false":
        return False
    if v in ("", "<unset>"):
        return None
    return v


def parse_modified(text: str | None) -> list[dict]:
    items = []
    if not text or not text.strip():
        return items
    for line in re.split(r"\r?\n", text):
        for part in _SPLIT_RX.split(line):
            p = part.strip()
            if not p:
                continue
            m = _MOD_RX.match(p)
            if m:
                items.append({"path": m["p"], "old": m["o"], "new": m["n"], "old_known": True})
    return items


def parse_devices(text: str | None) -> list[dict]:
    res = []
    if not text or not text.strip():
        return res
    for m in _DEV_RX.finditer(text):
        body = m["body"]
        lm = re.search(r'label\s*=\s*"([^"]*)"', body)
        kbm = re.search(r"capacityInKB\s*=\s*(\d+)", body)
        bm = re.search(r"capacityInBytes\s*=\s*(\d+)", body)
        fm = re.search(r'fileName\s*=\s*"([^"]*)"', body)
        label = lm.group(1) if lm else ""
        kb = int(bm.group(1)) // 1024 if bm else (int(kbm.group(1)) if kbm else None)
        file = fm.group(1) if fm else ""
        is_disk = label.lower().startswith("hard disk") or (kb is not None and (file.endswith(".vmdk") or not label))
        res.append({"key": m["k"], "label": label or None, "kb": kb, "file": file or None, "is_disk": is_disk})
    return res


def _spec_changes(spec: dict | None) -> tuple[list, list, list]:
    mod, added, deleted = [], [], []
    if not spec:
        return mod, added, deleted

    def add(path, new):
        mod.append({"path": path, "old": None, "new": str(new).lower() if isinstance(new, bool) else str(new), "old_known": False})

    for key, path in [("num_cpus", "config.hardware.numCPU"), ("cores_per_socket", "config.hardware.numCoresPerSocket"),
                      ("memory_mb", "config.hardware.memoryMB")]:
        if spec.get(key):
            add(path, spec[key])
    for key, path in [("cpu_hot_add", "config.cpuHotAddEnabled"), ("mem_hot_add", "config.memoryHotAddEnabled"),
                      ("cpu_res", "config.cpuAllocation.reservation"), ("cpu_lim", "config.cpuAllocation.limit"),
                      ("mem_res", "config.memoryAllocation.reservation"), ("mem_lim", "config.memoryAllocation.limit")]:
        if spec.get(key) is not None:
            add(path, spec[key])
    for d in spec.get("disks") or []:
        e = {"key": str(d.get("key")), "label": d.get("label"), "kb": d.get("kb"), "file": d.get("file"), "is_disk": True}
        if d.get("op") == "add":
            added.append(e)
        elif d.get("op") == "remove":
            deleted.append(e)
        elif d.get("kb"):
            add(f"config.hardware.device({d.get('key')}).capacityInKB", d["kb"])
    return mod, added, deleted


def hardware_changeset(raw: dict) -> dict:
    cc = raw.get("config_changes")
    if cc and (cc.get("modified") or cc.get("added") or cc.get("deleted")):
        mod = parse_modified(cc.get("modified"))
        added = [d for d in parse_devices(cc.get("added")) if d["is_disk"]]
        deleted = [d for d in parse_devices(cc.get("deleted")) if d["is_disk"]]
        source = "configChanges"
    else:
        mod, added, deleted = _spec_changes(raw.get("spec"))
        source = "configSpec"
    fields, disk_mods, other = [], {}, []
    for i in mod:
        hit = next((x for x in _FIELD_RX if x[0].search(i["path"])), None)
        if hit:
            fields.append({"field": hit[1], "area": hit[2], "label": hit[3],
                           "old": typed(i["old"]), "new": typed(i["new"]), "old_known": i["old_known"]})
            continue
        dm = _DISKMOD_RX.search(i["path"])
        if dm:
            div = 1024 if dm["u"] == "Bytes" else 1
            o, n = typed(i["old"]), typed(i["new"])
            o = o // div if isinstance(o, int) else o
            n = n // div if isinstance(n, int) else n
            if dm["k"] not in disk_mods or div == 1024:
                disk_mods[dm["k"]] = {"key": dm["k"], "old": o, "new": n, "old_known": i["old_known"]}
            continue
        other.append(i)
    return {"fields": fields, "disk_mods": list(disk_mods.values()), "added": added,
            "deleted": deleted, "other": other, "source": source}


# --------------------------------------------------------------------------- users
def user_excluded(user: str | None, exclude: list[str], include: list[str], include_system: bool) -> bool:
    if not user:
        return not include_system
    u = user.lower()
    if any(fnmatch.fnmatchcase(u, p.lower()) for p in exclude):
        return True
    if include:
        return not any(fnmatch.fnmatchcase(u, p.lower()) for p in include)
    return False


# --------------------------------------------------------------------------- records
def _new_record(raw: dict, vcenter: str, category: str, action: str) -> dict:
    return {
        "Id": f"{vcenter}|{raw['key']}",
        "TimeUtc": iso(raw["created"]),
        "vCenter": vcenter,
        "Datacenter": raw.get("datacenter"),
        "Cluster": raw.get("cluster"),
        "Host": raw.get("host"),
        "Category": category,
        "Action": action,
        "User": raw.get("user"),
        "VM": raw.get("vm_name"),
        "VMId": raw.get("vm_id"),
        "Status": "success",
        "Summary": "",
        "Changes": [],
        "Before": None,
        "After": None,
        "BeforeText": "",
        "AfterText": "",
        "Details": {},
        "Message": raw.get("message") or "",
        "_chain": raw.get("chain_id"),
        "_type": raw.get("type"),
        "_hw": None,
    }


def build_records(raws: list[dict], tasks: dict, vcenter: str, live: dict, last_known: dict,
                  exclude_users: list[str] | None = None, include_users: list[str] | None = None,
                  include_system: bool = False, include_other_reconfig: bool = False) -> list[dict]:
    exclude_users = exclude_users or []
    include_users = include_users or []
    chain_desc = {r["chain_id"]: r["task"]["description_id"] for r in raws if r.get("type") == "TaskEvent" and r.get("task")}
    records: list[dict] = []
    create_seen: dict[str, dict] = {}

    for raw in sorted(raws, key=lambda r: r["created"]):
        if user_excluded(raw.get("user"), exclude_users, include_users, include_system):
            continue
        t = raw.get("type")

        if t in CREATE_PRIORITY:
            r = _new_record(raw, vcenter, "Create", CREATE_ACTION[t])
            if t == "VmClonedEvent" and raw.get("source_vm"):
                r["Details"]["Source VM"] = raw["source_vm"]
            if t == "VmDeployedEvent" and raw.get("src_template"):
                r["Details"]["Source template"] = raw["src_template"]
            dk = f"{r['VMId']}|{raw.get('chain_id')}"
            prev = create_seen.get(dk)
            if prev:
                if CREATE_PRIORITY[t] <= CREATE_PRIORITY[prev["_type"]]:
                    continue
                records.remove(prev)
            create_seen[dk] = r
            records.append(r)

        elif t == "VmRemovedEvent":
            desc = chain_desc.get(raw.get("chain_id"))
            action = {"VirtualMachine.unregister": "VM removed from inventory",
                      "VirtualMachine.destroy": "VM deleted from disk"}.get(desc, "VM deleted")
            records.append(_new_record(raw, vcenter, "Delete", action))

        elif t == "VmReconfiguredEvent":
            hw = hardware_changeset(raw)
            is_hw = bool(hw["fields"] or hw["disk_mods"] or hw["added"] or hw["deleted"])
            if not is_hw and not include_other_reconfig:
                continue
            r = _new_record(raw, vcenter, "Hardware" if is_hw else "Reconfigure", "VM reconfigured")
            r["_hw"] = hw
            r["Details"]["Diff source"] = hw["source"]
            if hw["other"] and include_other_reconfig:
                r["Details"]["Other changes"] = "\n".join(f"{o['path']}: {o['old']} -> {o['new']}" for o in hw["other"][:15])
            records.append(r)

        elif t == "TaskEvent" and raw.get("task") and raw["task"].get("description_id") in SNAPSHOT_TASKS:
            task = raw["task"]
            r = _new_record(raw, vcenter, "Snapshot", SNAPSHOT_TASKS[task["description_id"]])
            if not r["VM"] and task.get("entity_type") == "VirtualMachine":
                r["VM"] = task.get("entity_name")
            if not r["VMId"] and task.get("entity_type") == "VirtualMachine":
                r["VMId"] = task.get("entity_id")
            snap_id = None
            if task.get("entity_type") == "VirtualMachineSnapshot":
                snap_id = task.get("entity_id")
                r["Details"]["Snapshot"] = task.get("entity_name")
            ti = tasks.get(raw.get("chain_id"))
            if ti:
                r["Status"] = ti.get("state") or "unknown"
                if ti.get("error"):
                    r["Details"]["Error"] = ti["error"]
                if ti.get("complete_time"):
                    r["Details"]["Completed (UTC)"] = iso(ti["complete_time"])
                if ti.get("snapshot_id"):
                    snap_id = ti["snapshot_id"]
            else:
                r["Status"] = "unknown"
            if snap_id and r["VMId"]:
                for src in (live.get(r["VMId"]), last_known.get(r["VMId"])):
                    hit = next((s for s in (src or {}).get("Snapshots", []) if s.get("MoRef") == snap_id), None)
                    if hit:
                        r["Details"]["Snapshot"] = hit.get("Name")
                        if hit.get("Description"):
                            r["Details"]["Snapshot description"] = hit["Description"]
                        r["Details"]["Memory included"] = "Yes" if hit.get("Memory") else "No"
                        r["Details"]["Quiesced"] = "Yes" if hit.get("Quiesced") else "No"
                        if r["Action"] != "Snapshot created":
                            r["Details"]["Snapshot created (UTC)"] = hit.get("CreateTimeUtc")
                        break
            if "Snapshot" not in r["Details"] and r["Action"] == "Snapshot created" and live.get(r["VMId"] or ""):
                t0 = raw["created"]
                best = None
                for s in live[r["VMId"]].get("Snapshots", []):
                    try:
                        ct = datetime.fromisoformat(s["CreateTimeUtc"].replace("Z", "+00:00"))
                    except Exception:
                        continue
                    d = abs((ct - t0).total_seconds())
                    if d < 600 and (best is None or d < best[0]):
                        best = (d, s)
                if best:
                    r["Details"]["Snapshot"] = best[1].get("Name")
                    if best[1].get("Description"):
                        r["Details"]["Snapshot description"] = best[1]["Description"]
            records.append(r)
    return records


def complete_before_after(records: list[dict], live: dict, last_known: dict) -> None:
    """Walk each VM's events newest -> oldest, rebuilding the full configuration."""
    by_vm: dict[str, list[dict]] = {}
    for r in records:
        if r.get("VMId"):
            by_vm.setdefault(r["VMId"], []).append(r)

    for vm_id, group in by_vm.items():
        inv = live.get(vm_id) or last_known.get(vm_id)
        state = state_from_inventory(inv)
        for r in sorted(group, key=lambda x: x["TimeUtc"], reverse=True):
            if inv:
                r["Cluster"] = r["Cluster"] or inv.get("Cluster")
                r["Host"] = r["Host"] or inv.get("Host")
                r["VM"] = r["VM"] or inv.get("Name")
            cat = r["Category"]
            if cat == "Create":
                r["After"], r["Before"] = copy.deepcopy(state), None
                src = r["Details"].get("Source VM") or r["Details"].get("Source template")
                r["Summary"] = r["Action"] + (f" from {src}" if src else "")
                state = None
            elif cat == "Delete":
                r["Before"], r["After"] = copy.deepcopy(state), None
                if not state:
                    r["Details"]["Note"] = ("VM was never captured in inventory; previous configuration unknown. "
                                            "Keep the collector running so every VM is cached before deletion.")
                r["Summary"] = r["Action"]
            elif cat == "Snapshot":
                r["Before"], r["After"] = copy.deepcopy(state), copy.deepcopy(state)
                snap = r["Details"].get("Snapshot")
                r["Summary"] = r["Action"] + (f": '{snap}'" if snap else "")
            else:
                hw = r["_hw"]
                after = copy.deepcopy(state) if state else empty_state()
                changes = []
                for f in hw["fields"]:
                    if f["new"] is not None:
                        after[f["field"]] = f["new"]
                for dm in hw["disk_mods"]:
                    after["Disks"].setdefault(dm["key"], {"Label": None, "CapacityKB": None, "File": None})
                    if dm["new"] is not None:
                        after["Disks"][dm["key"]]["CapacityKB"] = dm["new"]
                for a in hw["added"]:
                    k = a["key"]
                    if int(k) < 0:  # temporary key from ConfigSpec -> newest disk with same size
                        cands = sorted((dk for dk, d in after["Disks"].items() if d.get("CapacityKB") == a["kb"]),
                                       key=int, reverse=True)
                        if cands:
                            k = cands[0]
                    after["Disks"].setdefault(k, {"Label": a["label"], "CapacityKB": a["kb"], "File": a["file"]})
                    a["resolved_key"] = k
                for d in hw["deleted"]:
                    after["Disks"].pop(d["key"], None)

                before = copy.deepcopy(after)
                for f in hw["fields"]:
                    old = f["old"] if f["old_known"] else None
                    before[f["field"]] = old
                    changes.append({"Area": f["area"], "Item": f["label"], "Direction": direction(f["field"], old, f["new"]),
                                    "Before": _fmt_field(f["field"], old), "After": _fmt_field(f["field"], f["new"])})
                for dm in hw["disk_mods"]:
                    lbl = after["Disks"][dm["key"]].get("Label") or f"Disk {dm['key']}"
                    old = dm["old"] if dm["old_known"] else None
                    before["Disks"][dm["key"]]["CapacityKB"] = old
                    changes.append({"Area": "Disk", "Item": f"{lbl} size", "Direction": direction("Disk", old, dm["new"]),
                                    "Before": "unknown" if old is None else fmt_gb_kb(old), "After": fmt_gb_kb(dm["new"])})
                for a in hw["added"]:
                    k = a["resolved_key"]
                    lbl = (after["Disks"].get(k) or {}).get("Label") or a["label"] or "New disk"
                    before["Disks"].pop(k, None)
                    changes.append({"Area": "Disk", "Item": f"{lbl} added", "Direction": "up", "Before": "-",
                                    "After": fmt_gb_kb(a["kb"]) + (f" ({a['file']})" if a.get("file") else "")})
                for d in hw["deleted"]:
                    lbl = d["label"] or f"Disk {d['key']}"
                    before["Disks"][d["key"]] = {"Label": d["label"], "CapacityKB": d["kb"], "File": d["file"]}
                    changes.append({"Area": "Disk", "Item": f"{lbl} removed", "Direction": "down",
                                    "Before": fmt_gb_kb(d["kb"]) + (f" ({d['file']})" if d.get("file") else ""), "After": "-"})
                r["Changes"] = changes
                r["Before"], r["After"] = before, after
                r["Summary"] = "; ".join(f"{c['Item']}: {c['Before']} -> {c['After']}"
                                            + {"up": " (increased)", "down": " (decreased)"}.get(c["Direction"], "")
                                            for c in changes) or "Non-hardware reconfiguration"
                areas = list(dict.fromkeys(c["Area"] for c in changes))
                if areas:
                    r["Action"] = " / ".join(areas) + " changed"
                state = before
            r["BeforeText"] = format_state(r["Before"])
            r["AfterText"] = format_state(r["After"])

    for r in records:
        r["Summary"] = r["Summary"] or r["Action"]
        for k in ("_chain", "_type", "_hw"):
            r.pop(k, None)
