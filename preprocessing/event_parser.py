import json
from pathlib import Path
from typing import Any

SYSMON_EVENT_TYPES = {
    1: "ProcessCreate",
    2: "FileCreateTime",
    3: "NetworkConnect",
    5: "ProcessTerminate",
    7: "ImageLoad",
    8: "RemoteThread",
    10: "ProcessAccess",
    11: "FileCreate",
    12: "RegistryRead",
    13: "RegistryWrite",
    14: "RegistryRename",
    22: "DnsQuery",
    23: "FileDelete",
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


def normalize_sysmon_record(raw: dict[str, Any], session_id: str = "local") -> dict[str, Any]:
    """Normalize a raw Sysmon collector record into the Section 4 schema."""
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    event_id = int(raw.get("event_id", 0))
    event_type = SYSMON_EVENT_TYPES.get(event_id, f"SysmonEvent_{event_id}")

    src_pid = data.get("ProcessId") or data.get("SourceProcessId")
    tgt_pid = data.get("TargetProcessId")
    dst_port = data.get("DestinationPort")
    parent_pid = data.get("ParentProcessId")

    image = data.get("Image") or data.get("SourceImage")
    proc_name = image.split("\\")[-1] if image else None
    parent_image = data.get("ParentImage")
    parent_name = parent_image.split("\\")[-1] if parent_image else None
    target_image = data.get("TargetImage")
    target_name = target_image.split("\\")[-1] if target_image else None

    rec = empty_normalized_event()
    rec.update({
        "session_id": session_id,
        "timestamp": raw.get("timestamp") or data.get("UtcTime"),
        "event_id": event_id,
        "event_type": event_type,
        "source_pid": int(src_pid) if src_pid and str(src_pid).isdigit() else None,
        "process_start_time": data.get("ProcessGuid") or raw.get("process_start_time"),
        "process_name": proc_name,
        "process_path": image,
        "parent_pid": int(parent_pid) if parent_pid and str(parent_pid).isdigit() else None,
        "parent_name": parent_name,
        "user": data.get("User"),
        "integrity_level": data.get("IntegrityLevel"),
        "command_line": data.get("CommandLine"),
        "target_pid": int(tgt_pid) if tgt_pid and str(tgt_pid).isdigit() else None,
        "target_process_name": target_name,
        "file_path": data.get("TargetFilename"),
        "registry_key": data.get("TargetObject"),
        "destination_ip": data.get("DestinationIp"),
        "destination_port": int(dst_port) if dst_port and str(dst_port).isdigit() else None,
        "protocol": data.get("Protocol"),
        "loaded_module": data.get("ImageLoaded"),
    })
    return rec


def _get_arg(arguments: list[dict[str, Any]], *names: str) -> Any:
    lowered = {n.lower() for n in names}
    for arg in arguments or []:
        if str(arg.get("name", "")).lower() in lowered:
            return arg.get("value")
    return None


def parse_cape_report(
    report: dict[str, Any],
    sample_id: str,
    label: str = "malware",
) -> list[dict[str, Any]]:
    """Normalize a CAPEv2 sandbox JSON report into Section 4 event records per process.

    `label` tags the emitted events (e.g. "malware" for known-bad training samples,
    "benign" for known-good submissions). The model never uses it for scoring.
    """
    family = report.get("avclass_detection")
    if not family:
        detections = report.get("detections") or []
        family = detections[0].get("family", "Unknown") if detections else "Unknown"

    behavior = report.get("behavior") or {}
    processes = behavior.get("processes") or []

    pid_to_name: dict[int, str] = {}
    for p in processes:
        pid = p.get("process_id")
        if isinstance(pid, int):
            pid_to_name[pid] = p.get("process_name") or "unknown.exe"

    normalized: list[dict[str, Any]] = []

    for proc in processes:
        pid = proc.get("process_id")
        proc_name = proc.get("process_name") or "unknown.exe"
        proc_path = proc.get("module_path")
        parent_pid = proc.get("parent_id")
        parent_name = pid_to_name.get(parent_pid)
        first_seen = str(proc.get("first_seen") or "0")
        environ = proc.get("environ") if isinstance(proc.get("environ"), dict) else {}
        cmd_line = environ.get("CommandLine") if isinstance(environ, dict) else None

        # Initial process start observation
        start_evt = empty_normalized_event()
        start_evt.update({
            "session_id": sample_id,
            "timestamp": first_seen,
            "event_id": 1,
            "event_type": "ProcessCreate",
            "source_pid": pid,
            "process_start_time": first_seen,
            "process_name": proc_name,
            "process_path": proc_path,
            "parent_pid": parent_pid,
            "parent_name": parent_name,
            "command_line": cmd_line,
            "label": label,
            "family": str(family),
        })
        normalized.append(start_evt)

        for call in proc.get("calls") or []:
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
                "event_id": event_id,
                "event_type": event_type,
                "source_pid": pid,
                "process_start_time": first_seen,
                "process_name": proc_name,
                "process_path": proc_path,
                "parent_pid": parent_pid,
                "parent_name": parent_name,
                "command_line": cmd_line,
                "label": label,
                "family": str(family),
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
