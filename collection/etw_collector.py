"""Windows ETW (Event Tracing for Windows) and native telemetry extractor.

Extracts process-level telemetry directly from a Windows host without external
C++ extensions by combining:
1. Live kernel ETW capture (``logman`` + PowerShell ``Get-WinEvent -Path``)
   for ``Microsoft-Windows-Kernel-Process`` and ``Microsoft-Windows-Kernel-Network``.
2. ETW-backed Windows Event Log channels (``Security`` process/file/registry/network
   audit events, ``Microsoft-Windows-PowerShell/Operational``, and
   ``Microsoft-Windows-DNS-Client/Operational``).
3. Built-in Windows live process telemetry snapshot (``Get-CimInstance Win32_Process``,
   loaded DLLs via ``Get-Process``, and active connections via ``Get-NetTCPConnection``)
   as an automatic fallback when running without Administrator rights or Sysmon.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from collection.sysmon_collector import (
    parse_events_xml_blob,
    query_windows_channel,
)

RAW_OUTPUT = Path("data/raw/etw_events.jsonl")
HOSTNAME = socket.gethostname()

ETW_PROVIDER_EVENT_MAP: dict[tuple[str, int], str] = {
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
    ("Microsoft-Windows-Kernel-Registry", 4): "RegistryRead",
    ("Microsoft-Windows-Kernel-Registry", 5): "RegistryWrite",
    ("Microsoft-Windows-Kernel-Registry", 6): "RegistryWrite",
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

_ETW_CHANNELS: list[tuple[str, str]] = [
    (
        "Security",
        "*[System[(EventID=4688 or EventID=4689 or EventID=4657 or EventID=4663 or EventID=5156 or EventID=5158)]]",
    ),
    (
        "Microsoft-Windows-PowerShell/Operational",
        "*[System[(EventID=4103 or EventID=4104)]]",
    ),
    (
        "Microsoft-Windows-DNS-Client/Operational",
        "*[System[(EventID=3006 or EventID=3008)]]",
    ),
]


def write_etw_jsonl(records: list[dict[str, Any]], output_path: Path = RAW_OUTPUT) -> Path:
    """Persist extracted ETW records to a JSONL file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")
    return output_path


def load_etw_jsonl(file_path: str | Path = RAW_OUTPUT) -> list[dict[str, Any]]:
    """Load ETW records from a JSONL file."""
    path = Path(file_path)
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def _capture_live_kernel_etw(
    max_events: int = 500,
    capture_seconds: float = 2.0,
) -> tuple[list[dict[str, Any]], str | None]:
    """Capture a short live kernel ETW trace via built-in ``logman`` and read it back.

    Requires Administrator privileges on Windows. Returns ``(events, error_or_none)``.
    """
    session_name = f"ArgusETW_{uuid.uuid4().hex[:8]}"
    tmp_dir = Path(tempfile.gettempdir())
    etl_path = tmp_dir / f"{session_name}.etl"
    xml_path = tmp_dir / f"{session_name}.xml"

    duration = max(0.5, min(float(capture_seconds), 10.0))

    try:
        start = subprocess.run(
            [
                "logman",
                "start",
                session_name,
                "-p",
                "Microsoft-Windows-Kernel-Process",
                "0x50",
                "-o",
                str(etl_path),
                "-ow",
                "-ets",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        if start.returncode != 0:
            err = (start.stderr or start.stdout or "").strip()
            return [], f"logman start failed (Administrator privileges required): {err}"

        # Best-effort: attach kernel network provider to the same trace session.
        subprocess.run(
            [
                "logman",
                "update",
                session_name,
                "-p",
                "Microsoft-Windows-Kernel-Network",
                "0x10",
                "-ets",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        time.sleep(duration)

        subprocess.run(
            ["logman", "stop", session_name, "-ets"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

        if not etl_path.exists() or etl_path.stat().st_size == 0:
            return [], "ETW trace completed but produced an empty .etl file."

        # Read .etl events cleanly via PowerShell Get-WinEvent (respects -MaxEvents).
        safe_etl = str(etl_path).replace("'", "''")
        ps_cmd = (
            f"Get-WinEvent -Path '{safe_etl}' -Oldest -MaxEvents {max_events} "
            f"-ErrorAction Stop | ForEach-Object {{ $_.ToXml() }}"
        )
        ps_proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
            check=False,
        )
        if ps_proc.returncode == 0 and ps_proc.stdout.strip():
            return parse_events_xml_blob(ps_proc.stdout, source="etw"), None

        # Fallback: convert .etl -> XML using built-in tracerpt.exe.
        tr_proc = subprocess.run(
            ["tracerpt", str(etl_path), "-o", str(xml_path), "-of", "XML", "-y"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            check=False,
        )
        if tr_proc.returncode == 0 and xml_path.exists():
            xml_text = xml_path.read_text(encoding="utf-8", errors="replace")
            events = parse_events_xml_blob(xml_text, source="etw")
            return events[:max_events], None

        err = (ps_proc.stderr or tr_proc.stderr or "Unable to parse .etl trace").strip()
        return [], f"ETW .etl decode failed: {err}"
    except Exception as exc:
        return [], f"Live ETW capture error: {exc}"
    finally:
        # Always guarantee the trace session is stopped and temporary files are removed.
        try:
            subprocess.run(
                ["logman", "stop", session_name, "-ets"],
                capture_output=True,
                timeout=10,
                check=False,
            )
        except Exception:
            pass
        for tmp_file in (etl_path, xml_path):
            try:
                if tmp_file.exists():
                    os.remove(tmp_file)
            except OSError:
                pass


def _extract_etw_event_channels(
    max_events: int = 500,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Query native Windows ETW-backed event log channels (Security, PowerShell, DNS)."""
    collected: list[dict[str, Any]] = []
    channel_reports: list[dict[str, Any]] = []
    per_channel_limit = max(50, max_events // len(_ETW_CHANNELS))

    for channel, xpath in _ETW_CHANNELS:
        events, method, errors = query_windows_channel(
            channel,
            max_events=per_channel_limit,
            xpath=xpath,
            source="etw",
        )
        collected.extend(events)
        channel_reports.append({
            "channel": channel,
            "status": "ok" if method is not None else "unavailable",
            "method": method,
            "events_extracted": len(events),
            "errors": errors if method is None else [],
        })

    return collected, channel_reports


def extract_windows_process_telemetry(
    max_processes: int = 40,
    output_path: Path = RAW_OUTPUT,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fallback Windows collector using built-in PowerShell (no Sysmon or Admin required).

    Collects live process creation metadata, loaded DLLs (``ImageLoad``), and
    active TCP network connections (``NetworkConnect``) for running processes on
    the local Windows machine.
    """
    if sys.platform != "win32":
        return [], {
            "source": "windows_process_snapshot",
            "status": "unavailable",
            "events_extracted": 0,
            "error": "Windows host required.",
        }

    ps_script = f"""
$ErrorActionPreference = 'SilentlyContinue'
$procs = Get-CimInstance Win32_Process | Select-Object -First {int(max_processes)} ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate
$netMap = @{{}}
foreach ($c in (Get-NetTCPConnection -State Established,Listen,SynSent)) {{
    $k = [string]$c.OwningProcess
    if (-not $netMap.ContainsKey($k)) {{ $netMap[$k] = @() }}
    $netMap[$k] += @{{ ip = $c.RemoteAddress; port = [int]$c.RemotePort }}
}}
$out = foreach ($p in $procs) {{
    $mods = @()
    try {{
        $gp = Get-Process -Id $p.ProcessId -ErrorAction Stop
        $mods = @($gp.Modules | Select-Object -First 15 -ExpandProperty FileName)
    }} catch {{}}
    $created = if ($p.CreationDate) {{ $p.CreationDate.ToUniversalTime().ToString('o') }} else {{ (Get-Date).ToUniversalTime().ToString('o') }}
    [PSCustomObject]@{{
        pid = [int]$p.ProcessId
        ppid = [int]$p.ParentProcessId
        name = $p.Name
        path = $p.ExecutablePath
        cmdline = $p.CommandLine
        start_time = $created
        modules = $mods
        connections = if ($netMap.ContainsKey([string]$p.ProcessId)) {{ $netMap[[string]$p.ProcessId] }} else {{ @() }}
    }}
}}
$out | ConvertTo-Json -Depth 4 -Compress
""".strip()

    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            err = (proc.stderr or proc.stdout or "No output from PowerShell").strip()
            return [], {
                "source": "windows_process_snapshot",
                "status": "failed",
                "events_extracted": 0,
                "error": err,
            }

        raw_json = json.loads(proc.stdout)
        proc_items = raw_json if isinstance(raw_json, list) else [raw_json]
    except Exception as exc:
        return [], {
            "source": "windows_process_snapshot",
            "status": "failed",
            "events_extracted": 0,
            "error": str(exc),
        }

    pid_to_name = {
        int(item["pid"]): str(item.get("name") or "unknown.exe")
        for item in proc_items
        if isinstance(item, dict) and item.get("pid") is not None
    }

    now_iso = datetime.now(timezone.utc).isoformat()
    records: list[dict[str, Any]] = []

    for item in proc_items:
        if not isinstance(item, dict):
            continue
        pid = item.get("pid")
        if pid is None:
            continue
        ppid = item.get("ppid")
        pname = item.get("name") or "unknown.exe"
        ppath = item.get("path")
        cmdline = item.get("cmdline")
        start_time = str(item.get("start_time") or now_iso)
        parent_name = pid_to_name.get(int(ppid)) if ppid is not None else None

        base_meta = {
            "computer": HOSTNAME,
            "source": "etw_live_snapshot",
            "provider": "Microsoft-Windows-Kernel-Process",
            "process_start_time": start_time,
            "execution_pid": pid,
        }

        records.append({
            **base_meta,
            "event_id": 1,
            "event_type": "ProcessCreate",
            "timestamp": start_time,
            "data": {
                "ProcessId": pid,
                "ParentProcessId": ppid,
                "ParentName": parent_name,
                "Image": ppath or pname,
                "ProcessName": pname,
                "CommandLine": cmdline,
            },
        })

        for idx, mod_path in enumerate(item.get("modules") or []):
            if not mod_path:
                continue
            records.append({
                **base_meta,
                "event_id": 5,
                "event_type": "ImageLoad",
                "timestamp": f"{start_time}#m{idx:03d}",
                "data": {
                    "ProcessId": pid,
                    "ParentProcessId": ppid,
                    "ParentName": parent_name,
                    "Image": ppath or pname,
                    "ProcessName": pname,
                    "ImageLoaded": mod_path,
                },
            })

        for idx, conn in enumerate(item.get("connections") or []):
            if not isinstance(conn, dict):
                continue
            records.append({
                **base_meta,
                "provider": "Microsoft-Windows-Kernel-Network",
                "event_id": 10,
                "event_type": "NetworkConnect",
                "timestamp": f"{now_iso}#n{idx:03d}",
                "data": {
                    "ProcessId": pid,
                    "ParentProcessId": ppid,
                    "ParentName": parent_name,
                    "Image": ppath or pname,
                    "ProcessName": pname,
                    "DestinationIp": conn.get("ip"),
                    "DestinationPort": conn.get("port"),
                    "Protocol": "tcp",
                },
            })

    write_etw_jsonl(records, output_path=output_path)
    read_back = load_etw_jsonl(output_path)

    return read_back, {
        "source": "windows_process_snapshot",
        "status": "ok",
        "events_extracted": len(read_back),
        "output_file": str(output_path),
    }


def extract_etw_events(
    max_events: int = 1000,
    capture_seconds: float = 2.0,
    output_path: Path = RAW_OUTPUT,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Extract ETW logs from the local Windows machine, persist to JSONL, and read back."""
    if sys.platform != "win32":
        return [], {
            "source": "etw",
            "status": "unavailable",
            "events_extracted": 0,
            "output_file": str(output_path),
            "kernel_etw_error": "Live ETW extraction requires a Windows host.",
            "channels": [],
        }

    all_events: list[dict[str, Any]] = []

    # 1. Short live kernel ETW trace (succeeds when running as Administrator)
    kernel_events, kernel_error = _capture_live_kernel_etw(
        max_events=max_events // 2,
        capture_seconds=capture_seconds,
    )
    all_events.extend(kernel_events)

    # 2. Native Windows ETW-backed Event Log channels (Security, PowerShell, DNS)
    channel_events, channel_reports = _extract_etw_event_channels(
        max_events=max_events,
    )
    all_events.extend(channel_events)

    if all_events:
        write_etw_jsonl(all_events, output_path=output_path)
        read_back = load_etw_jsonl(output_path)
    else:
        read_back = []

    any_channel_ok = any(ch["status"] == "ok" for ch in channel_reports)
    status = "ok" if (len(read_back) > 0 or kernel_error is None or any_channel_ok) else "failed"

    return read_back, {
        "source": "etw",
        "status": status,
        "events_extracted": len(read_back),
        "kernel_etw_events": len(kernel_events),
        "kernel_etw_error": kernel_error,
        "channels": channel_reports,
        "output_file": str(output_path),
    }


if __name__ == "__main__":
    extracted, report = extract_etw_events()
    print(json.dumps(report, indent=2))
