"""Synthetic vCenter activity for DEMO_MODE / UI testing.

Builds raw events in the same shape (and configChanges text format) that the
pyVmomi collector produces, then runs them through the real model pipeline.
"""
from __future__ import annotations

import copy
import random
from datetime import datetime, timedelta, timezone

from .model import build_records, complete_before_after, iso

USERS = ["CORP\\jdoe", "CORP\\apatel", "VSPHERE.LOCAL\\Administrator", "CORP\\mlee", "CORP\\kchen",
         "VSPHERE.LOCAL\\vpxd-extension-1a2b"]  # last one is filtered as a solution user
CLUSTERS = ["East-Prod", "East-Dev", "West-Research"]
TEMPLATES = ["tmpl-rhel9", "tmpl-win2022", "tmpl-ubuntu2404"]


def _vm(name, i, cpu, mem, disks):
    return {"MoRef": f"vm-{100 + i}", "Name": name, "NumCPU": cpu, "CoresPerSocket": 1 if cpu <= 2 else 2,
            "MemoryMB": mem, "CpuReservationMHz": 0, "CpuLimitMHz": -1, "CpuShares": "normal",
            "MemReservationMB": 0, "MemLimitMB": -1, "MemShares": "normal", "CpuHotAdd": False, "MemHotAdd": True,
            "Cluster": random.choice(CLUSTERS), "Host": f"esx{random.randint(1, 12):02d}.example.com",
            "Disks": {str(2000 + n): {"Label": f"Hard disk {n + 1}", "CapacityKB": gb * 1048576,
                                      "File": f"[vsan-east] {name}/{name}{'' if n == 0 else '_' + str(n)}.vmdk"}
                      for n, gb in enumerate(disks)},
            "Snapshots": [], "PowerState": "poweredOn"}


def generate(vcenter: str = "vcsa-prod.example.com", days: int = 45, seed: int = 7, names: list[str] | None = None,
             clusters: list[str] | None = None, n_events: int = 220):
    global CLUSTERS
    if clusters:
        CLUSTERS = clusters
    random.seed(seed)
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    names = names or ["web-portal01", "web-portal02", "erp-db01", "erp-app03", "jenkins-ci02", "ad-dc-test01",
             "k8s-worker07", "fileshare02", "oracle-dev01", "splunk-idx02", "gitlab-runner04", "crm-app01"]
    vms = {f"vm-{100 + i}": _vm(n, i, random.choice([2, 4, 8]), random.choice([4096, 8192, 16384, 32768]),
                                [random.choice([60, 80, 100])] + random.sample([100, 200, 500, 1000], random.randint(0, 2)))
           for i, n in enumerate(names)}
    last_known: dict = {}
    raws: list[dict] = []
    key = [50000]
    chain = [90000]

    def ev(t, typ, vm, user, **kw):
        key[0] += 1
        chain[0] += 1
        r = {"key": key[0], "type": typ, "created": t, "chain_id": kw.pop("chain", chain[0]), "user": user,
             "vm_name": vm["Name"], "vm_id": vm["MoRef"], "datacenter": "DC-East", "cluster": vm["Cluster"],
             "host": vm["Host"], "message": kw.pop("message", ""), "config_changes": None, "spec": None,
             "source_vm": None, "src_template": None, "task": None}
        r.update(kw)
        raws.append(r)
        return r

    times = sorted(now - timedelta(minutes=random.randint(10, days * 1440)) for _ in range(n_events))
    next_id = 200
    for t in times:
        live = [v for v in vms.values()]
        vm = random.choice(live)
        user = random.choice(USERS)
        kind = random.choices(["cpu", "mem", "disk_grow", "disk_add", "snap", "snap_del", "create", "delete"],
                              [14, 12, 9, 5, 18, 8, 5, 3])[0]
        if kind == "cpu":
            old = vm["NumCPU"]
            new = max(old // 2, 1) if (old >= 4 and random.random() < .35) else min(old * 2, 32)
            if old == new:
                continue
            mod = f"config.hardware.numCPU: {old} -> {new}; \n"
            if new > 2 and vm["CoresPerSocket"] == 1:
                mod += f"config.hardware.numCoresPerSocket: 1 -> 2; \n"
                vm["CoresPerSocket"] = 2
            vm["NumCPU"] = new
            ev(t, "VmReconfiguredEvent", vm, user, config_changes={"modified": mod, "added": "", "deleted": ""},
               message=f"Reconfigured {vm['Name']} on {vm['Host']} in DC-East.\n\nModified:\n\n{mod}")
        elif kind == "mem":
            old = vm["MemoryMB"]
            new = old // 2 if (old >= 65536 or (old >= 16384 and random.random() < .35)) else old * 2
            vm["MemoryMB"] = new
            mod = f"config.hardware.memoryMB: {old} -> {new}; \n"
            if random.random() < .25:
                mod += f"config.memoryAllocation.reservation: {vm['MemReservationMB']} -> {new // 2}; \n"
                vm["MemReservationMB"] = new // 2
            ev(t, "VmReconfiguredEvent", vm, user, config_changes={"modified": mod, "added": "", "deleted": ""},
               message=f"Reconfigured {vm['Name']} on {vm['Host']} in DC-East.\n\nModified:\n\n{mod}")
        elif kind == "disk_grow":
            k = random.choice(list(vm["Disks"]))
            old = vm["Disks"][k]["CapacityKB"]
            new = old + random.choice([20, 50, 100]) * 1048576
            vm["Disks"][k]["CapacityKB"] = new
            mod = (f"config.hardware.device({k}).capacityInKB: {old} -> {new}; \n"
                   f"config.hardware.device({k}).capacityInBytes: {old * 1024} -> {new * 1024}; \n")
            ev(t, "VmReconfiguredEvent", vm, user, config_changes={"modified": mod, "added": "", "deleted": ""},
               message=f"Reconfigured {vm['Name']} on {vm['Host']} in DC-East.\n\nModified:\n\n{mod}")
        elif kind == "disk_add":
            k = str(max(int(x) for x in vm["Disks"]) + 1)
            n = len(vm["Disks"])
            gb = random.choice([100, 250, 500])
            f = f"[vsan-east] {vm['Name']}/{vm['Name']}_{n}.vmdk"
            vm["Disks"][k] = {"Label": f"Hard disk {n + 1}", "CapacityKB": gb * 1048576, "File": f}
            added = (f'config.hardware.device({k}): (key = {k}, deviceInfo = (label = "Hard disk {n + 1}", '
                     f'summary = "{gb * 1048576:,} KB"), backing = (fileName = "{f}", diskMode = "persistent"), '
                     f'controllerKey = 1000, unitNumber = {n}, capacityInKB = {gb * 1048576}, '
                     f'capacityInBytes = {gb * 1073741824}); \n')
            ev(t, "VmReconfiguredEvent", vm, user, config_changes={"modified": "", "added": added, "deleted": ""},
               message=f"Reconfigured {vm['Name']} on {vm['Host']} in DC-East.\n\nAdded:\n\n{added}")
        elif kind == "snap":
            name = random.choice(["pre-patch", "before-upgrade", "CHG0041872", "pre-kernel-update", "backup-test"])
            sid = f"snapshot-{random.randint(1000, 9999)}"
            mem = random.random() < .3
            vm["Snapshots"].append({"Name": name, "Description": "Pre-change snapshot (SNOW CHG ticket)",
                                    "MoRef": sid, "CreateTimeUtc": iso(t + timedelta(seconds=20)),
                                    "Quiesced": not mem, "Memory": mem})
            r = ev(t, "TaskEvent", vm, user, message="Task: Create virtual machine snapshot",
                   task={"description_id": "VirtualMachine.createSnapshot", "entity_type": "VirtualMachine",
                         "entity_id": vm["MoRef"], "entity_name": vm["Name"]})
            failed = random.random() < .07
            _tasks[r["chain_id"]] = {"state": "error" if failed else "success",
                                     "error": "Insufficient disk space on datastore 'vsan-east'." if failed else None,
                                     "complete_time": t + timedelta(seconds=40), "snapshot_id": None if failed else sid}
            if failed:
                vm["Snapshots"].pop()
        elif kind == "snap_del":
            if not vm["Snapshots"]:
                continue
            s = vm["Snapshots"].pop(0)
            last_known.setdefault(vm["MoRef"], copy.deepcopy(vm))["Snapshots"].append(s)
            r = ev(t, "TaskEvent", vm, user, message="Task: Remove snapshot",
                   task={"description_id": "VirtualMachineSnapshot.remove", "entity_type": "VirtualMachineSnapshot",
                         "entity_id": s["MoRef"], "entity_name": s["Name"]})
            _tasks[r["chain_id"]] = {"state": "success", "error": None, "complete_time": t, "snapshot_id": None}
        elif kind == "create":
            next_id += 1
            name = f"{random.choice(['ml-gpu', 'web-stage', 'api-gw', 'research-hpc'])}{next_id - 200:02d}"
            nvm = _vm(name, next_id, random.choice([2, 4]), random.choice([8192, 16384]), [random.choice([60, 100])])
            vms[nvm["MoRef"]] = nvm
            tpl = random.choice(TEMPLATES)
            ev(t, "VmDeployedEvent", nvm, user, src_template=tpl,
               message=f"Template {tpl} deployed to {name} on host {nvm['Host']}")
        elif kind == "delete":
            if len(vms) < 8:
                continue
            last_known[vm["MoRef"]] = copy.deepcopy(vm)
            del vms[vm["MoRef"]]
            c = chain[0] + 1
            raws.append({"key": key[0] + 1, "type": "TaskEvent", "created": t, "chain_id": c, "user": user,
                         "vm_name": vm["Name"], "vm_id": vm["MoRef"], "datacenter": "DC-East", "cluster": vm["Cluster"],
                         "host": vm["Host"], "message": "Task: Delete virtual machine", "config_changes": None,
                         "spec": None, "source_vm": None, "src_template": None,
                         "task": {"description_id": "VirtualMachine.destroy", "entity_type": "VirtualMachine",
                                  "entity_id": vm["MoRef"], "entity_name": vm["Name"]}})
            key[0] += 1
            ev(t + timedelta(seconds=5), "VmRemovedEvent", vm, user, chain=c, message=f"Removed {vm['Name']} on {vm['Host']}")
    return raws, vms, last_known, vcenter


_tasks: dict = {}


DEMO_VCENTERS = [
    ("vcsa-prod.example.com", 7, 200, ["East-Prod", "East-DMZ"],
     ["web-portal01", "web-portal02", "erp-db01", "erp-app03", "ad-dc01", "fileshare02", "splunk-idx02",
      "crm-app01", "api-gw01", "web-cms02"]),
    ("vcsa-research.example.com", 11, 120, ["West-Research", "West-GPU"],
     ["hpc-login02", "ml-gpu07", "research-hpc03", "analytics-db01", "jupyter-hub01", "slurm-ctl01"]),
    ("vcsa-dev.example.com", 19, 90, ["East-Dev"],
     ["jenkins-ci02", "gitlab-runner04", "k8s-worker07", "oracle-dev01", "ad-dc-test01", "web-stage03"]),
]


def demo_records_multi(exclude_users=None):
    """Synthetic data for three vCenters."""
    out = []
    for vc, seed, n, clusters, names in DEMO_VCENTERS:
        _tasks.clear()
        raws, live, last_known, _ = generate(vc, seed=seed, names=names, clusters=clusters, n_events=n)
        recs = build_records(raws, _tasks, vc, live, last_known,
                             exclude_users=exclude_users or ["VSPHERE.LOCAL\\vpxd-extension-*"])
        complete_before_after(recs, live, last_known)
        out.append((vc, recs, live))
    return out


def demo_records(exclude_users=None):
    _tasks.clear()
    raws, live, last_known, vc = generate()
    recs = build_records(raws, _tasks, vc, live, last_known,
                         exclude_users=exclude_users or ["VSPHERE.LOCAL\\vpxd-extension-*"])
    complete_before_after(recs, live, last_known)
    return recs, live
