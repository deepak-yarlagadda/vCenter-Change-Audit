from datetime import datetime, timedelta, timezone

import pytest
from pyVmomi import vim

from app.collector import event_to_raw
from app.model import build_records, complete_before_after, parse_devices, parse_modified

NOW = datetime(2026, 11, 12, 18, 0, tzinfo=timezone.utc)


def inv_vm(cpu=4, mem=16384, disks=None):
    disks = disks or {"2000": 60}
    return {"vm-1": {"MoRef": "vm-1", "Name": "web01", "NumCPU": cpu, "CoresPerSocket": 2, "MemoryMB": mem,
                     "CpuReservationMHz": 0, "CpuLimitMHz": -1, "MemReservationMB": 0, "MemLimitMB": -1,
                     "Disks": {k: {"Label": f"Hard disk {i + 1}", "CapacityKB": gb * 1048576, "File": None}
                               for i, (k, gb) in enumerate(disks.items())},
                     "Snapshots": [{"Name": "pre-patch", "MoRef": "snapshot-9", "CreateTimeUtc": "2026-11-12T17:00:20Z",
                                    "Description": "CHG123", "Memory": False, "Quiesced": True}],
                     "Cluster": "Prod", "Host": "esx01"}}


def vm_arg():
    return vim.event.VmEventArgument(name="web01", vm=vim.VirtualMachine("vm-1"))


def reconf(key, t, modified="", added="", deleted="", user="CORP\\jdoe"):
    return vim.event.VmReconfiguredEvent(
        key=key, chainId=key, createdTime=t, userName=user, vm=vm_arg(), fullFormattedMessage="Reconfigured web01",
        configSpec=vim.vm.ConfigSpec(),
        configChanges=vim.event.ChangesInfoEventArgument(modified=modified, added=added, deleted=deleted))


def test_parse_modified_multi_and_single_line():
    items = parse_modified("config.hardware.numCPU: 2 -> 4; \nconfig.hardware.memoryMB: 4096 -> 8192; ")
    assert [(i["path"], i["old"], i["new"]) for i in items] == [
        ("config.hardware.numCPU", "2", "4"), ("config.hardware.memoryMB", "4096", "8192")]
    assert len(parse_modified("config.hardware.numCPU: 2 -> 4; config.hardware.memoryMB: 4096 -> 8192;")) == 2


def test_parse_added_disk():
    txt = ('config.hardware.device(2001): (key = 2001, deviceInfo = (label = "Hard disk 2", summary = "x"), '
           'backing = (fileName = "[ds] web01/web01_1.vmdk"), capacityInKB = 104857600, capacityInBytes = 107374182400); \n'
           'config.hardware.device(4001): (key = 4001, deviceInfo = (label = "Network adapter 2"), macAddress = "x"); ')
    d = parse_devices(txt)
    assert d[0]["is_disk"] and d[0]["kb"] == 104857600 and d[0]["label"] == "Hard disk 2"
    assert not d[1]["is_disk"]


def test_chained_reconfig_rebuilds_full_before_after():
    # Final (live) state: 8 vCPU, 32 GB, disk 100 GB + new 200 GB disk
    live = inv_vm(cpu=8, mem=32768, disks={"2000": 100, "2001": 200})
    events = [
        reconf(1, NOW - timedelta(hours=5), "config.hardware.numCPU: 4 -> 8; \nconfig.hardware.memoryMB: 16384 -> 32768; "),
        reconf(2, NOW - timedelta(hours=3), "config.hardware.device(2000).capacityInKB: 62914560 -> 104857600; \n"
                                            "config.hardware.device(2000).capacityInBytes: 64424509440 -> 107374182400; "),
        reconf(3, NOW - timedelta(hours=1), added='config.hardware.device(2001): (key = 2001, deviceInfo = (label = "Hard disk 2", '
                                                  'summary = "x"), capacityInKB = 209715200); '),
        reconf(4, NOW, "config.annotation: \"a\" -> \"b\"; "),  # non-hardware -> ignored
    ]
    recs = build_records([event_to_raw(e) for e in events], {}, "vc", live, {})
    complete_before_after(recs, live, {})
    assert len(recs) == 3
    first, second, third = sorted(recs, key=lambda r: r["TimeUtc"])
    assert first["Before"]["NumCPU"] == 4 and first["After"]["NumCPU"] == 8
    assert first["Before"]["MemoryMB"] == 16384 and first["Action"] == "CPU / Memory changed"
    assert first["Before"]["Disks"]["2000"]["CapacityKB"] == 60 * 1048576 and "2001" not in first["Before"]["Disks"]
    assert second["Changes"][0]["Before"] == "60 GB" and second["Changes"][0]["After"] == "100 GB"
    assert third["Changes"][0]["Item"] == "Hard disk 2 added" and "2001" not in third["Before"]["Disks"]
    assert "8 vCPU" in third["AfterText"] and "total 300 GB" in third["AfterText"]


def test_delete_uses_last_known_and_classifies_destroy():
    last = inv_vm()
    t = vim.event.TaskEvent(key=10, chainId=77, createdTime=NOW, userName="CORP\\apatel", vm=vm_arg(),
                            info=vim.TaskInfo(descriptionId="VirtualMachine.destroy", entity=vim.VirtualMachine("vm-1"),
                                              entityName="web01", key="task-1", task=vim.Task("task-1"), state="success",
                                              cancelled=False, cancelable=False, reason=vim.TaskReasonUser(userName="x"),
                                              queueTime=NOW, eventChainId=77))
    r = vim.event.VmRemovedEvent(key=11, chainId=77, createdTime=NOW + timedelta(seconds=3),
                                 userName="CORP\\apatel", vm=vm_arg())
    recs = build_records([event_to_raw(t), event_to_raw(r)], {}, "vc", {}, last)
    complete_before_after(recs, {}, last)
    assert len(recs) == 1 and recs[0]["Action"] == "VM deleted from disk"
    assert recs[0]["Before"]["NumCPU"] == 4 and recs[0]["After"] is None


def test_snapshot_name_from_task_result_and_user_filter():
    live = inv_vm()
    te = vim.event.TaskEvent(key=20, chainId=88, createdTime=NOW - timedelta(hours=1), userName="CORP\\mlee", vm=vm_arg(),
                             info=vim.TaskInfo(descriptionId="VirtualMachine.createSnapshot", entity=vim.VirtualMachine("vm-1"),
                                               entityName="web01", key="task-2", task=vim.Task("task-2"), state="queued",
                                               cancelled=False, cancelable=False, reason=vim.TaskReasonUser(userName="x"),
                                               queueTime=NOW, eventChainId=88))
    sysev = reconf(21, NOW, "config.hardware.numCPU: 2 -> 4; ", user="VSPHERE.LOCAL\\vpxd-extension-abc")
    tasks = {88: {"state": "success", "error": None, "complete_time": NOW, "snapshot_id": "snapshot-9"}}
    recs = build_records([event_to_raw(te), event_to_raw(sysev)], tasks, "vc", live, {},
                         exclude_users=["VSPHERE.LOCAL\\vpxd-extension-*"])
    complete_before_after(recs, live, {})
    assert len(recs) == 1
    r = recs[0]
    assert r["Category"] == "Snapshot" and r["Details"]["Snapshot"] == "pre-patch" and r["Status"] == "success"
    assert r["Summary"] == "Snapshot created: 'pre-patch'" and r["After"]["NumCPU"] == 4


def test_demo_pipeline_runs():
    from app.demo import demo_records
    recs, _ = demo_records()
    assert len(recs) > 50
    cats = {r["Category"] for r in recs}
    assert {"Create", "Hardware", "Snapshot"} <= cats
    assert not any(r["User"].startswith("VSPHERE.LOCAL\\vpxd") for r in recs)
    hw = [r for r in recs if r["Category"] == "Hardware"]
    assert all(r["Changes"] and "unknown" not in r["Summary"] for r in hw)


def test_direction_marks_increase_and_decrease():
    from app.model import direction
    assert direction("MemoryMB", 65536, 32768) == "down"
    assert direction("MemoryMB", 32768, 65536) == "up"
    assert direction("CpuLimitMHz", 2000, -1) == "up"          # limited -> unlimited
    assert direction("MemShares", "high", "normal") == "down"
    assert direction("CpuHotAdd", False, True) == ""             # booleans are neutral
    live = inv_vm(cpu=2, mem=32768)
    ev = reconf(30, NOW, "config.hardware.memoryMB: 65536 -> 32768; \nconfig.hardware.numCPU: 4 -> 2; ")
    recs = build_records([event_to_raw(ev)], {}, "vc", live, {})
    complete_before_after(recs, live, {})
    dirs = {c["Item"]: c["Direction"] for c in recs[0]["Changes"]}
    assert dirs == {"Memory": "down", "vCPU": "down"}
    assert "(decreased)" in recs[0]["Summary"]


def test_unknown_vcenter_object_types_deserialize():
    """vCenter 8/9 TaskEvents can reference ContentLibrary (unknown to pyVmomi) - must not crash."""
    import app.collector  # noqa: F401  (installs the tolerant type lookup)
    from pyVmomi import SoapAdapter, VmomiSupport
    ev = ('<returnval xsi:type="TaskEvent"><key>{k}</key><chainId>{k}</chainId><createdTime>2026-11-29T10:00:00Z</createdTime>'
          '<userName>CORP\\\\jdoe</userName><fullFormattedMessage>m</fullFormattedMessage><info><key>task-{k}</key>'
          '<task type="Task">task-{k}</task><name>Sync</name><descriptionId>{d}</descriptionId><entity type="{t}">{e}</entity>'
          '<entityName>n</entityName><state>success</state><cancelled>false</cancelled><cancelable>false</cancelable>'
          '<reason xsi:type="TaskReasonUser"><userName>x</userName></reason><queueTime>2026-11-29T10:00:00Z</queueTime>'
          '<eventChainId>{k}</eventChainId></info></returnval>')
    body = (ev.format(k=1, d="com.vmware.content.Library.sync", t="ContentLibrary", e="lib-1")
            + ev.format(k=2, d="VirtualMachine.createSnapshot", t="VirtualMachine", e="vm-7"))
    xml = ('<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
           'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body><ReadNextEventsResponse xmlns="urn:vim25">'
           + body + '</ReadNextEventsResponse></soapenv:Body></soapenv:Envelope>')
    stub = SoapAdapter.SoapStubAdapter("localhost", version=VmomiSupport.newestVersions.GetName("vim"))
    events = SoapAdapter.SoapResponseDeserializer(stub).Deserialize(xml.encode(), VmomiSupport.GetVmodlType("vim.event.Event[]"))
    raws = [event_to_raw(e) for e in events]
    assert raws[0]["task"]["entity_type"] == "ContentLibrary"
    recs = build_records(raws, {}, "vc", {}, {})
    assert len(recs) == 1 and recs[0]["Category"] == "Snapshot"   # library task ignored, snapshot kept


def test_read_page_skips_unreadable_items():
    from app.collector import _read_page
    items = iter([ValueError("bad"), ["e1"], KeyError("ContentLibrary"), ["e2"], []])

    def read(maxCount):
        if maxCount > 1:
            raise KeyError("ContentLibrary")
        x = next(items)
        if isinstance(x, Exception):
            raise x
        return x
    assert _read_page(read, 1000, "event") == ["e1", "e2"]
