"""vCenter access via pyVmomi (works with vCenter 7, 8 and 9 / VCF 9)."""
from __future__ import annotations

import logging
import ssl
from datetime import datetime, timedelta, timezone

from pyVim.connect import Disconnect, SmartConnect
from pyVmomi import SoapAdapter, VmomiSupport, vim, vmodl

from .model import EVENT_TYPES, iso

log = logging.getLogger("vcaudit.collector")


# --------------------------------------------------------------------------- pyVmomi compatibility
# Newer vCenter features (Content Library, Supervisor/vSphere Pods, ...) return managed-object
# references whose types pyVmomi does not define, e.g. a TaskEvent whose entity is
# <entity type="ContentLibrary">. pyVmomi then fails the whole page with KeyError('ContentLibrary').
# Register any unknown type on the fly as a ManagedEntity subclass so it deserializes normally.
_orig_guess = SoapAdapter.GuessWsdlType
_registered: set[str] = set()


def _tolerant_guess(name):
    try:
        return _orig_guess(name)
    except KeyError:
        if not name or not name[0].isalpha():
            raise
        vmodl_name = f"vim.{name}"
        if name not in _registered:
            VmomiSupport.CreateAndLoadManagedType(vmodl_name, name, "vim.ManagedEntity", "vim.version.version1", [], [])
            _registered.add(name)
            log.info("pyVmomi: registered unknown vCenter object type '%s'", name)
        return VmomiSupport.GetVmodlType(vmodl_name)


SoapAdapter.GuessWsdlType = _tolerant_guess


def _tname(obj) -> str:
    return type(obj).__name__.split(".")[-1]


def _moid(obj):
    return getattr(obj, "_moId", None) if obj is not None else None


class VCenterClient:
    def __init__(self, host: str, user: str, password: str, port: int = 443, verify_ssl: bool = True,
                 extra_ca_dir=None):
        self.host, self.user, self.password, self.port, self.verify = host, user, password, port, verify_ssl
        self.extra_ca_dir = extra_ca_dir   # CAs trusted from the dashboard (/data/certs), used without a rebuild
        self.si = None

    def __enter__(self):
        from .vcstore import ssl_context
        ctx = ssl_context(self.verify, self.extra_ca_dir)
        self.si = SmartConnect(host=self.host, user=self.user, pwd=self.password, port=self.port, sslContext=ctx)
        return self

    def __exit__(self, *exc):
        try:
            if self.si:
                Disconnect(self.si)
        except Exception:  # pragma: no cover
            pass

    # ------------------------------------------------------------------ property collector
    def _retrieve(self, obj_type, paths: list[str]) -> dict[str, dict]:
        content = self.si.content
        view = content.viewManager.CreateContainerView(content.rootFolder, [obj_type], True)
        try:
            pc = vmodl.query.PropertyCollector
            ts = pc.TraversalSpec(name="tv", path="view", skip=False, type=vim.view.ContainerView)
            ospec = pc.ObjectSpec(obj=view, skip=True, selectSet=[ts])
            pspec = pc.PropertySpec(type=obj_type, pathSet=paths, all=False)
            fspec = pc.FilterSpec(objectSet=[ospec], propSet=[pspec])
            collector = content.propertyCollector
            res = collector.RetrievePropertiesEx([fspec], pc.RetrieveOptions(maxObjects=500))
            out: dict[str, dict] = {}
            while res:
                for oc in res.objects:
                    out[oc.obj._moId] = {p.name: p.val for p in (oc.propSet or [])}
                if not res.token:
                    break
                res = collector.ContinueRetrievePropertiesEx(res.token)
            return out
        finally:
            view.Destroy()

    # ------------------------------------------------------------------ inventory
    def inventory(self) -> dict[str, dict]:
        crs = self._retrieve(vim.ComputeResource, ["name"])
        hosts = self._retrieve(vim.HostSystem, ["name", "parent"])
        host_map = {mid: {"Name": p.get("name"), "Cluster": (crs.get(_moid(p.get("parent"))) or {}).get("name")}
                    for mid, p in hosts.items()}
        paths = ["name", "config.hardware.numCPU", "config.hardware.numCoresPerSocket", "config.hardware.memoryMB",
                 "config.hardware.device", "config.instanceUuid", "config.guestFullName", "config.template",
                 "config.cpuHotAddEnabled", "config.memoryHotAddEnabled", "config.cpuAllocation",
                 "config.memoryAllocation", "runtime.powerState", "runtime.host", "snapshot"]
        now = iso(datetime.now(timezone.utc))
        inv: dict[str, dict] = {}
        for mid, p in self._retrieve(vim.VirtualMachine, paths).items():
            if "config.hardware.numCPU" not in p:
                continue  # inaccessible / orphaned
            disks = {}
            for d in p.get("config.hardware.device") or []:
                if isinstance(d, vim.vm.device.VirtualDisk):
                    kb = d.capacityInBytes // 1024 if getattr(d, "capacityInBytes", None) else d.capacityInKB
                    disks[str(d.key)] = {"Label": d.deviceInfo.label if d.deviceInfo else None, "CapacityKB": kb,
                                         "File": getattr(d.backing, "fileName", None)}
            ca, ma = p.get("config.cpuAllocation"), p.get("config.memoryAllocation")
            h = host_map.get(_moid(p.get("runtime.host"))) or {}
            snaps = []
            if p.get("snapshot"):
                snaps = list(_flatten_snapshots(p["snapshot"].rootSnapshotList))
            inv[mid] = {
                "MoRef": mid, "Name": p.get("name"), "InstanceUuid": p.get("config.instanceUuid"),
                "GuestOS": p.get("config.guestFullName"), "Template": bool(p.get("config.template")),
                "PowerState": str(p.get("runtime.powerState")), "Host": h.get("Name"), "Cluster": h.get("Cluster"),
                "NumCPU": p.get("config.hardware.numCPU"), "CoresPerSocket": p.get("config.hardware.numCoresPerSocket"),
                "MemoryMB": p.get("config.hardware.memoryMB"),
                "CpuReservationMHz": getattr(ca, "reservation", None), "CpuLimitMHz": getattr(ca, "limit", None),
                "CpuShares": str(ca.shares.level) if ca is not None and ca.shares else None,
                "MemReservationMB": getattr(ma, "reservation", None), "MemLimitMB": getattr(ma, "limit", None),
                "MemShares": str(ma.shares.level) if ma is not None and ma.shares else None,
                "CpuHotAdd": p.get("config.cpuHotAddEnabled"), "MemHotAdd": p.get("config.memoryHotAddEnabled"),
                "Disks": disks, "Snapshots": snaps, "CapturedUtc": now,
            }
        return inv

    # ------------------------------------------------------------------ events / tasks
    def events(self, start: datetime, end: datetime) -> list:
        spec = vim.event.EventFilterSpec(eventTypeId=EVENT_TYPES,
                                         time=vim.event.EventFilterSpec.ByTime(beginTime=start, endTime=end))
        col = self.si.content.eventManager.CreateCollectorForEvents(filter=spec)
        out = []
        try:
            col.RewindCollector()
            while True:
                page = _read_page(col.ReadNextEvents, 1000, "event")
                if not page:
                    break
                out.extend(page)
        finally:
            try:
                col.DestroyCollector()
            except Exception:
                pass
        return out

    def tasks(self, start: datetime, end: datetime) -> dict:
        spec = vim.TaskFilterSpec(time=vim.TaskFilterSpec.ByTime(
            timeType=vim.TaskFilterSpec.TimeOption.queuedTime,
            beginTime=start - timedelta(minutes=5), endTime=end + timedelta(minutes=5)))
        col = self.si.content.taskManager.CreateCollectorForTasks(filter=spec)
        out = {}
        try:
            col.RewindCollector()
            while True:
                page = _read_page(col.ReadNextTasks, 1000, "task")
                if not page:
                    break
                for t in page:
                    if t.eventChainId:
                        out[t.eventChainId] = task_to_dict(t)
        finally:
            try:
                col.DestroyCollector()
            except Exception:
                pass
        return out


def _read_page(read, size: int, what: str) -> list:
    """Read one page; if it cannot be deserialized, read it one item at a time and skip bad items."""
    try:
        return read(maxCount=size)
    except Exception as ex:
        log.warning("Could not read a page of %ss (%s) - retrying one at a time", what, ex)
    out, failures = [], 0
    for _ in range(size):
        try:
            item = read(maxCount=1)
        except Exception as ex:
            failures += 1
            log.warning("Skipped one unreadable %s: %s", what, ex)
            if failures >= 25:
                raise RuntimeError(f"Too many unreadable {what}s in a row; last error: {ex}") from ex
            continue
        if not item:
            break
        failures = 0
        out.extend(item)
    return out


def _flatten_snapshots(lst):
    for s in lst or []:
        yield {"Name": s.name, "Description": s.description, "MoRef": _moid(s.snapshot),
               "CreateTimeUtc": iso(s.createTime), "Quiesced": bool(s.quiesced),
               "Memory": str(s.state) == "poweredOn"}
        yield from _flatten_snapshots(s.childSnapshotList)


def task_to_dict(t) -> dict:
    res = t.result
    return {
        "state": str(t.state),
        "error": t.error.localizedMessage if t.error else None,
        "complete_time": t.completeTime,
        "snapshot_id": _moid(res) if isinstance(res, vim.vm.Snapshot) else None,
    }


def event_to_raw(e) -> dict:
    """Convert a pyVmomi event into the plain dict consumed by model.build_records."""
    raw = {
        "key": e.key, "type": _tname(e), "created": e.createdTime, "chain_id": e.chainId,
        "user": e.userName, "message": e.fullFormattedMessage,
        "vm_name": e.vm.name if getattr(e, "vm", None) else None,
        "vm_id": _moid(e.vm.vm) if getattr(e, "vm", None) and e.vm.vm else None,
        "datacenter": e.datacenter.name if getattr(e, "datacenter", None) else None,
        "cluster": e.computeResource.name if getattr(e, "computeResource", None) else None,
        "host": e.host.name if getattr(e, "host", None) else None,
        "config_changes": None, "spec": None, "source_vm": None, "src_template": None, "task": None,
    }
    if isinstance(e, vim.event.VmReconfiguredEvent):
        cc = getattr(e, "configChanges", None)
        if cc:
            raw["config_changes"] = {"modified": cc.modified, "added": cc.added, "deleted": cc.deleted}
        raw["spec"] = spec_to_dict(e.configSpec)
    elif isinstance(e, vim.event.VmClonedEvent) and e.sourceVm:
        raw["source_vm"] = e.sourceVm.name
    elif isinstance(e, vim.event.VmDeployedEvent) and e.srcTemplate:
        raw["src_template"] = e.srcTemplate.name
    elif isinstance(e, vim.event.TaskEvent) and e.info:
        raw["task"] = {"description_id": e.info.descriptionId, "entity_type": _tname(e.info.entity) if e.info.entity else None,
                       "entity_id": _moid(e.info.entity), "entity_name": e.info.entityName}
        # vSphere names the snapshot entity "vim.vm.Snapshot"
        if raw["task"]["entity_type"] == "Snapshot":
            raw["task"]["entity_type"] = "VirtualMachineSnapshot"
    return raw


def spec_to_dict(spec) -> dict | None:
    if spec is None:
        return None
    ca, ma = spec.cpuAllocation, spec.memoryAllocation
    disks = []
    for dc in spec.deviceChange or []:
        d = dc.device
        if isinstance(d, vim.vm.device.VirtualDisk):
            kb = d.capacityInBytes // 1024 if getattr(d, "capacityInBytes", None) else d.capacityInKB
            disks.append({"op": str(dc.operation) if dc.operation else "edit", "key": d.key,
                          "label": d.deviceInfo.label if d.deviceInfo else None, "kb": kb,
                          "file": getattr(d.backing, "fileName", None) if d.backing else None})
    return {
        "num_cpus": spec.numCPUs, "cores_per_socket": spec.numCoresPerSocket, "memory_mb": spec.memoryMB,
        "cpu_hot_add": spec.cpuHotAddEnabled, "mem_hot_add": spec.memoryHotAddEnabled,
        "cpu_res": ca.reservation if ca else None, "cpu_lim": ca.limit if ca else None,
        "mem_res": ma.reservation if ma else None, "mem_lim": ma.limit if ma else None,
        "disks": disks,
    }
