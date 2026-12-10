from collections.abc import Callable
import gzip
import json
import logging
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

from preprocessing.hmm_sequences import EVENT_VOCAB
from preprocessing.process_grouper import LIFECYCLE_EVENT_TYPES, ProcessInstance, group_events_by_process

logger = logging.getLogger(__name__)

SYSMON_EVENT_TYPES = {
    1: "ProcessCreate",
    2: "FileWrite",      # FileCreateTime -> canonical HMM token
    3: "NetworkConnect",
    5: "ProcessTerminate",
    6: "ImageLoad",      # DriverLoad -> canonical HMM token
    7: "ImageLoad",
    8: "RemoteThread",
    10: "ProcessAccess",
    11: "FileCreate",
    12: "RegistryWrite",  # Registry object create/delete
    13: "RegistryWrite",
    14: "RegistryWrite",  # RegistryRename -> canonical HMM token
    15: "FileCreate",     # FileCreateStreamHash -> canonical HMM token
    22: "DnsQuery",
    23: "FileDelete",
    26: "FileDelete",     # FileDeleteDetected -> canonical HMM token
}

ETW_PROVIDER_EVENT_TYPES = {
    ("Microsoft-Windows-Kernel-Process", 1): "ProcessCreate",
    ("Microsoft-Windows-Kernel-Process", 2): "ProcessTerminate",
    ("Microsoft-Windows-Kernel-Process", 5): "ImageLoad",
    ("Microsoft-Windows-Kernel-File", 10): "FileCreate",
    ("Microsoft-Windows-Kernel-File", 11): "FileDelete",
    ("Microsoft-Windows-Kernel-File", 12): "FileCreate",
    ("Microsoft-Windows-Kernel-File", 15): "FileRead",
    ("Microsoft-Windows-Kernel-File", 16): "FileWrite",
    ("Microsoft-Windows-Kernel-File", 26): "FileDelete",
    ("Microsoft-Windows-Kernel-Registry", 1): "RegistryWrite",
    ("Microsoft-Windows-Kernel-Registry", 2): "RegistryRead",
    ("Microsoft-Windows-Kernel-Registry", 3): "RegistryWrite",
    ("Microsoft-Windows-Kernel-Registry", 4): "RegistryRead",
    ("Microsoft-Windows-Kernel-Registry", 5): "RegistryWrite",
    ("Microsoft-Windows-Kernel-Registry", 6): "RegistryWrite",
    ("Microsoft-Windows-Kernel-Registry", 7): "RegistryRead",
    ("Microsoft-Windows-Kernel-Network", 10): "NetworkConnect",
    ("Microsoft-Windows-Kernel-Network", 12): "NetworkConnect",
    ("Microsoft-Windows-Kernel-Network", 15): "NetworkConnect",
    ("Microsoft-Windows-DNS-Client", 3006): "DnsQuery",
    ("Microsoft-Windows-DNS-Client", 3008): "DnsQuery",
    ("Microsoft-Windows-Security-Auditing", 4688): "ProcessCreate",
    ("Microsoft-Windows-Security-Auditing", 4689): "ProcessTerminate",
    ("Microsoft-Windows-Security-Auditing", 4656): "FileRead",
    ("Microsoft-Windows-Security-Auditing", 4657): "RegistryWrite",
    ("Microsoft-Windows-Security-Auditing", 4663): "FileRead",
    ("Microsoft-Windows-Security-Auditing", 5156): "NetworkConnect",
    ("Microsoft-Windows-Security-Auditing", 5158): "NetworkConnect",
    ("Microsoft-Windows-PowerShell", 4103): "ProcessCreate",
    ("Microsoft-Windows-PowerShell", 4104): "ProcessCreate",
}

CAPE_API_TO_EVENT = {
    "CreateProcessInternalW": (1, "ProcessCreate"),
    "NtCreateUserProcess": (1, "ProcessCreate"),
    "ShellExecuteExW": (1, "ProcessCreate"),
    "LdrLoadDll": (7, "ImageLoad"),
    "LdrGetDllHandle": (7, "ImageLoad"),
    "NtCreateFile": (11, "FileCreate"),
    "CreateFileW": (11, "FileCreate"),
    "NtReadFile": (1101, "FileRead"),
    "ReadFile": (1101, "FileRead"),
    "NtWriteFile": (1102, "FileWrite"),
    "WriteFile": (1102, "FileWrite"),
    "DeleteFileW": (23, "FileDelete"),
    "DeleteFileA": (23, "FileDelete"),
    "NtDeleteFile": (23, "FileDelete"),
    "RegOpenKeyExW": (12, "RegistryRead"),
    "RegOpenKeyExA": (12, "RegistryRead"),
    "NtOpenKey": (12, "RegistryRead"),
    "NtQueryValueKey": (12, "RegistryRead"),
    "RegQueryValueExW": (12, "RegistryRead"),
    "RegQueryValueExA": (12, "RegistryRead"),
    "RegSetValueExW": (13, "RegistryWrite"),
    "RegSetValueExA": (13, "RegistryWrite"),
    "NtSetValueKey": (13, "RegistryWrite"),
    "RegCreateKeyExW": (13, "RegistryWrite"),
    "connect": (3, "NetworkConnect"),
    "WSAConnect": (3, "NetworkConnect"),
    "InternetConnectA": (3, "NetworkConnect"),
    "InternetConnectW": (3, "NetworkConnect"),
    "HttpOpenRequestA": (3, "NetworkConnect"),
    "HttpOpenRequestW": (3, "NetworkConnect"),
    "send": (3, "NetworkConnect"),
    "WSASend": (3, "NetworkConnect"),
    "DnsQuery_A": (22, "DnsQuery"),
    "DnsQuery_W": (22, "DnsQuery"),
    "getaddrinfo": (22, "DnsQuery"),
    "GetAddrInfoW": (22, "DnsQuery"),
    "NtOpenProcess": (10, "ProcessAccess"),
    "OpenProcess": (10, "ProcessAccess"),
    "WriteProcessMemory": (10, "ProcessAccess"),
    "NtWriteVirtualMemory": (10, "ProcessAccess"),
    "CreateRemoteThread": (8, "RemoteThread"),
    "CreateRemoteThreadEx": (8, "RemoteThread"),
    "NtCreateThreadEx": (8, "RemoteThread"),
}


def empty_normalized_event() -> dict[str, Any]:
    """Return a normalized event template matching Section 4 schema."""
    return {
        "session_id": None,
        "timestamp": None,
        "event_id": None,
        "event_type": None,
        "source_pid": None,
        "process_start_time": None,
        "process_name": None,
        "process_path": None,
        "parent_pid": None,
        "parent_name": None,
        "user": None,
        "integrity_level": None,
        "command_line": None,
        "target_pid": None,
        "target_process_name": None,
        "file_path": None,
        "registry_key": None,
        "destination_ip": None,
        "destination_port": None,
        "protocol": None,
        "bytes_sent": None,
        "bytes_received": None,
        "loaded_module": None,
        "label": "benign",
        "family": "Benign",
    }


def _parse_int(val: Any) -> int | None:
    """Parse decimal or hex (``0x...``) integer strings safely."""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    text = str(val).strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _basename(path: str | None) -> str | None:
    if not path:
        return None
    return path.replace("/", "\\").rsplit("\\", 1)[-1] or None


def normalize_sysmon_record(
    raw: dict[str, Any],
    session_id: str = "local",
    label: str = "unknown",
) -> dict[str, Any]:
    """Normalize a raw Sysmon collector record into the Section 4 schema."""
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    event_id = _parse_int(raw.get("event_id")) or 0
    event_type = SYSMON_EVENT_TYPES.get(event_id, f"SysmonEvent_{event_id}")

    src_pid = _parse_int(
        data.get("ProcessId")
        or data.get("SourceProcessId")
        or raw.get("execution_pid")
    )
    tgt_pid = _parse_int(data.get("TargetProcessId"))
    dst_port = _parse_int(data.get("DestinationPort"))
    parent_pid = _parse_int(data.get("ParentProcessId"))

    image = data.get("Image") or data.get("SourceImage")
    proc_name = _basename(image) or data.get("ProcessName")
    parent_image = data.get("ParentImage")
    parent_name = _basename(parent_image) or data.get("ParentName")
    target_image = data.get("TargetImage")
    target_name = _basename(target_image)

    proc_guid = (
        data.get("ProcessGuid")
        or data.get("SourceProcessGuid")
        or raw.get("process_start_time")
        or (f"pid_{src_pid}_{proc_name or 'unknown'}" if src_pid is not None else "0")
    )

    rec = empty_normalized_event()
    rec.update({
        "session_id": session_id,
        "timestamp": raw.get("timestamp") or data.get("UtcTime"),
        "event_id": event_id,
        "event_type": event_type,
        "source_pid": src_pid,
        "process_start_time": proc_guid,
        "process_name": proc_name,
        "process_path": image,
        "parent_pid": parent_pid,
        "parent_name": parent_name,
        "user": data.get("User"),
        "integrity_level": data.get("IntegrityLevel"),
        "command_line": data.get("CommandLine"),
        "target_pid": tgt_pid,
        "target_process_name": target_name,
        "file_path": data.get("TargetFilename"),
        "registry_key": data.get("TargetObject"),
        "destination_ip": data.get("DestinationIp") or data.get("QueryName"),
        "destination_port": dst_port,
        "protocol": data.get("Protocol"),
        "loaded_module": data.get("ImageLoaded"),
        "label": label,
        "family": "Benign" if label == "benign" else "Unknown",
    })
    return rec


def normalize_etw_record(
    raw: dict[str, Any],
    session_id: str = "local",
    label: str = "unknown",
) -> dict[str, Any]:
    """Normalize a raw Windows ETW / Security / PowerShell / snapshot record into Section 4 schema."""
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    provider = str(raw.get("provider") or "")
    event_id = _parse_int(raw.get("event_id")) or 0

    event_type = raw.get("event_type") or ETW_PROVIDER_EVENT_TYPES.get((provider, event_id))

    # Refine Security Auditing object-access events (4656 / 4663) by ObjectType & AccessMask
    if provider == "Microsoft-Windows-Security-Auditing" and event_id in (4656, 4663):
        obj_type = str(data.get("ObjectType") or "").lower()
        access_mask = _parse_int(data.get("AccessMask")) or 0
        is_delete = bool(access_mask & 0x10000)
        is_write = bool(access_mask & (0x2 | 0x4 | 0x100 | 0x40000))
        if "key" in obj_type or "registry" in obj_type:
            event_type = "RegistryWrite" if (is_write or is_delete) else "RegistryRead"
        else:
            if is_delete:
                event_type = "FileDelete"
            elif is_write:
                event_type = "FileWrite"
            else:
                event_type = "FileRead"

    if not event_type:
        event_type = f"ETWEvent_{event_id}"

    # Extract PID / Parent PID across Security 4688, Kernel ETW, PowerShell, and live snapshot
    if provider == "Microsoft-Windows-Security-Auditing" and event_id == 4688:
        src_pid = _parse_int(data.get("NewProcessId") or raw.get("execution_pid"))
        parent_pid = _parse_int(data.get("ProcessId"))
        image = data.get("NewProcessName")
        parent_image = data.get("ParentProcessName")
    else:
        src_pid = _parse_int(
            data.get("ProcessId")
            or data.get("ProcessID")
            or data.get("ClientProcessId")
            or raw.get("execution_pid")
        )
        parent_pid = _parse_int(data.get("ParentProcessId") or data.get("ParentProcessID"))
        image = (
            data.get("Image")
            or data.get("ImageName")
            or data.get("ProcessName")
            or data.get("Application")
        )
        parent_image = data.get("ParentImage") or data.get("ParentProcessName")

    proc_name = _basename(data.get("ProcessName")) or _basename(image)
    if not proc_name and provider == "Microsoft-Windows-PowerShell":
        proc_name = "powershell.exe"
    parent_name = _basename(data.get("ParentName")) or _basename(parent_image)

    start_time = (
        raw.get("process_start_time")
        or data.get("CreateTime")
        or data.get("ProcessGuid")
        or (f"pid_{src_pid}_{proc_name or 'unknown'}" if src_pid is not None else "0")
    )

    file_path = (
        data.get("TargetFilename")
        or data.get("FileName")
        or (data.get("ObjectName") if "File" in event_type else None)
    )
    reg_key = (
        data.get("TargetObject")
        or data.get("KeyName")
        or (data.get("ObjectName") if "Registry" in event_type else None)
    )
    loaded_module = data.get("ImageLoaded") or (
        data.get("ImageName") if event_type == "ImageLoad" else None
    )
    dst_ip = (
        data.get("DestinationIp")
        or data.get("DestAddress")
        or data.get("daddr")
        or data.get("QueryName")
    )
    dst_port = _parse_int(
        data.get("DestinationPort") or data.get("DestPort") or data.get("dport")
    )

    rec = empty_normalized_event()
    rec.update({
        "session_id": session_id,
        "timestamp": raw.get("timestamp"),
        "event_id": event_id,
        "event_type": event_type,
        "source_pid": src_pid,
        "process_start_time": str(start_time),
        "process_name": proc_name,
        "process_path": image,
        "parent_pid": parent_pid,
        "parent_name": parent_name,
        "user": data.get("User") or data.get("SubjectUserName"),
        "integrity_level": data.get("IntegrityLevel"),
        "command_line": data.get("CommandLine") or data.get("ScriptBlockText"),
        "file_path": file_path,
        "registry_key": reg_key,
        "destination_ip": dst_ip,
        "destination_port": dst_port,
        "protocol": data.get("Protocol"),
        "loaded_module": loaded_module,
        "label": label,
        "family": "Benign" if label == "benign" else "Unknown",
    })
    return rec


def normalize_host_record(
    raw: dict[str, Any],
    session_id: str = "local",
    label: str = "unknown",
) -> dict[str, Any]:
    """Route a raw local host log record (Sysmon or ETW) to the proper normalizer."""
    source = str(raw.get("source") or "").lower()
    if source == "sysmon":
        return normalize_sysmon_record(raw, session_id=session_id, label=label)
    return normalize_etw_record(raw, session_id=session_id, label=label)


def _get_arg(arguments: list[dict[str, Any]], *names: str) -> Any:
    lowered = {n.lower() for n in names}
    for arg in arguments or []:
        if isinstance(arg, dict) and str(arg.get("name", "")).lower() in lowered:
            return arg.get("value")
    return None


def parse_cape_report(
    report: dict[str, Any],
    sample_id: str,
    label: str = "malware",
) -> list[dict[str, Any]]:
    """Normalize a labeled CAPEv2 report to common events."""
    family = report.get("avclass_detection")
    if not family or str(family).strip().lower() in ("(n/a)", "n/a", "none", ""):
        detections = report.get("detections")
        if isinstance(detections, list) and detections and isinstance(detections[0], dict):
            family = detections[0].get("family") or "Unknown"
        else:
            family = "Unknown"

    behavior = report.get("behavior") or {}
    processes = behavior.get("processes") or []

    pid_to_name: dict[int, str] = {}
    for p in processes:
        if not isinstance(p, dict):
            continue
        pid = p.get("process_id")
        if isinstance(pid, int):
            pid_to_name[pid] = p.get("process_name") or "unknown.exe"

    normalized: list[dict[str, Any]] = []

    process_keys = set()
    for process_index, proc in enumerate(processes):
        if not isinstance(proc, dict):
            continue
        pid = _parse_int(proc.get("process_id"))
        if pid is None or pid <= 0:
            continue
        proc_name = proc.get("process_name") or "unknown.exe"
        proc_path = proc.get("module_path")
        parent_pid = _parse_int(proc.get("parent_id"))
        parent_name = pid_to_name.get(parent_pid)
        first_seen = str(proc.get("first_seen") or "0")
        start_identity = first_seen
        if first_seen == "0" or (str(pid), first_seen) in process_keys:
            start_identity = f"{first_seen}#cape-process-{process_index}"
        process_keys.add((str(pid), first_seen))
        environ = proc.get("environ") if isinstance(proc.get("environ"), dict) else {}
        cmd_line = environ.get("CommandLine") if isinstance(environ, dict) else None

        # Initial process start observation
        start_evt = empty_normalized_event()
        start_evt.update({
            "session_id": sample_id,
            "timestamp": first_seen,
            "call_index": -1,
            "event_id": 1,
            "event_type": "ProcessCreate",
            "source_pid": pid,
            "process_start_time": start_identity,
            "process_name": proc_name,
            "process_path": proc_path,
            "parent_pid": parent_pid,
            "parent_name": parent_name,
            "command_line": cmd_line,
            "label": label,
            "family": "Benign" if label == "benign" else str(family),
        })
        normalized.append(start_evt)

        for call_index, call in enumerate(proc.get("calls") or []):
            if not isinstance(call, dict):
                continue
            api = call.get("api", "")
            mapped = CAPE_API_TO_EVENT.get(api)
            if mapped is None:
                continue
            event_id, event_type = mapped
            args = call.get("arguments") or []

            evt = empty_normalized_event()
            evt.update({
                "session_id": sample_id,
                "timestamp": str(call.get("timestamp") or first_seen),
                "call_index": call_index,
                "event_id": event_id,
                "event_type": event_type,
                "source_pid": pid,
                "process_start_time": start_identity,
                "process_name": proc_name,
                "process_path": proc_path,
                "parent_pid": parent_pid,
                "parent_name": parent_name,
                "command_line": cmd_line,
                "label": label,
                "family": "Benign" if label == "benign" else str(family),
            })

            if event_type in ("FileCreate", "FileRead", "FileWrite", "FileDelete"):
                evt["file_path"] = _get_arg(args, "FileName", "ObjectAttributes", "ExistingFileName")
            elif event_type in ("RegistryRead", "RegistryWrite"):
                evt["registry_key"] = _get_arg(args, "FullName", "SubKey", "KeyName", "ValueName")
            elif event_type == "ImageLoad":
                evt["loaded_module"] = _get_arg(args, "FileName", "ModuleName", "BaseName")
            elif event_type in ("NetworkConnect", "DnsQuery"):
                evt["destination_ip"] = _get_arg(args, "ip", "ServerName", "Name", "NodeName", "hostname")
                port = _get_arg(args, "port", "ServerPort")
                evt["destination_port"] = int(port) if port and str(port).isdigit() else None
            elif event_type in ("ProcessAccess", "RemoteThread"):
                tpid = _get_arg(args, "ProcessId", "Identifier")
                if tpid and str(tpid).isdigit():
                    evt["target_pid"] = int(tpid)
                    evt["target_process_name"] = pid_to_name.get(int(tpid))

            normalized.append(evt)

    return normalized


def load_cape_dataset(dataset_dir: str | Path = "dataset") -> list[dict[str, Any]]:
    """Load and normalize all valid CAPEv2 reports in dataset_dir."""
    path = Path(dataset_dir)
    all_events: list[dict[str, Any]] = []
    for file_path in sorted(path.glob("*.json")):
        if file_path.stat().st_size == 0:
            continue
        try:
            with file_path.open("r", encoding="utf-8") as f:
                report = json.load(f)
            all_events.extend(parse_cape_report(report, file_path.stem[:12]))
        except (json.JSONDecodeError, OSError):
            continue
    return all_events


COMPACT_SUFFIX = ".argus-v1.json.gz"


def write_compact_report(target: Path, traces: list[ProcessInstance]) -> None:
    """Verify and atomically publish the compact training representation."""
    rows = [
        [trace.source_pid, trace.process_start_time, trace.process_name, trace.family,
         [event["event_type"] for event in trace.events],
         {"parent_pid": trace.parent_pid, "parent_process_start_time": trace.parent_process_start_time}]
        for trace in traces
    ]
    payload = json.dumps(rows, separators=(",", ":")).encode()
    with NamedTemporaryFile(dir=target.parent, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        temporary.write_bytes(gzip.compress(payload))
        if gzip.decompress(temporary.read_bytes()) != payload:
            raise OSError(f"Verification failed for {target}")
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)


def read_cape_traces(path: Path, label: str, min_events: int, max_events: int) -> list[ProcessInstance]:
    if path.name.endswith(COMPACT_SUFFIX):
        session = path.name.removesuffix(COMPACT_SUFFIX)
        rows = json.loads(gzip.decompress(path.read_bytes()))
        traces = []
        for row in rows:
            if not isinstance(row, list) or len(row) < 5 or not isinstance(row[4], list):
                continue
            pid, start, name, family, kinds, *metadata = row
            pid = _parse_int(pid)
            if pid is None or pid <= 0:
                continue
            clean_kinds = [kind for kind in kinds if isinstance(kind, str) and kind in EVENT_VOCAB][:max_events]
            if len(clean_kinds) < min_events or LIFECYCLE_EVENT_TYPES.issuperset(clean_kinds):
                continue
            parent = metadata[0] if metadata and isinstance(metadata[0], dict) else {}
            traces.append(ProcessInstance(
                session, pid, str(start or "0"), str(name or "unknown.exe"), label=label,
                family=str(family or "Unknown") if label == "malware" else "Benign",
                events=[{"event_type": kind} for kind in clean_kinds],
                parent_pid=_parse_int(parent.get("parent_pid")),
                parent_process_start_time=parent.get("parent_process_start_time"),
            ))
        return traces

    with path.open(encoding="utf-8") as stream:
        events = parse_cape_report(json.load(stream), path.stem, label=label)
    traces = group_events_by_process(events, min_events, max_events)
    for trace in traces:
        trace.events = [{"event_type": event["event_type"]} for event in trace.events]
    return traces


def load_cape_instances(
    dataset_dir: str | Path = "dataset",
    label: str = "malware",
    min_events: int = 3,
    max_events: int = 2000,
    max_files: int | None = None,
    progress_callback: Callable[[int, int, int], None] | None = None,
) -> list[ProcessInstance]:
    """Load, group, and compact CAPEv2 traces one report at a time."""
    path = Path(dataset_dir)
    if not path.exists():
        return []

    reports = {item.stem: item for item in path.glob("*.json")}
    if max_events <= 2000:
        for item in path.glob(f"*{COMPACT_SUFFIX}"):
            reports.setdefault(item.name.removesuffix(COMPACT_SUFFIX), item)
    files = [reports[key] for key in sorted(reports)]
    if max_files is not None and max_files > 0:
        files = files[:max_files]

    total_files = len(files)
    all_instances: list[ProcessInstance] = []
    skipped = 0

    for idx, file_path in enumerate(files, start=1):
        try:
            all_instances.extend(read_cape_traces(file_path, label, min_events, max_events))
        except (OSError, EOFError, ValueError, AttributeError, TypeError) as error:
            skipped += 1
            logger.warning("Skipping unreadable report %s: %s", file_path, error)
        finally:
            if progress_callback is not None:
                progress_callback(idx, total_files, len(all_instances))

    if skipped:
        logger.warning("Skipped %d unreadable report(s) under %s", skipped, path)

    all_instances.sort(key=lambda inst: inst.instance_key)
    return all_instances
