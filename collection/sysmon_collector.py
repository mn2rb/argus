"""On-demand Windows Sysmon log extractor.

Extracts recent events from ``Microsoft-Windows-Sysmon/Operational`` on a
Windows host using ``pywin32`` (``win32evtlog``) with automatic fallbacks to
Windows built-in ``wevtutil.exe`` and PowerShell ``Get-WinEvent`` so extraction
works even if ``pywin32`` is unavailable or fails.
"""

from __future__ import annotations

import json
import re
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

try:
    import win32evtlog
except ImportError:
    win32evtlog = None

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
RAW_OUTPUT = Path("data/raw/sysmon_events.jsonl")
HOSTNAME = socket.gethostname()
BATCH_SIZE = 100

_XML_DECL_RE = re.compile(r"<\?xml[^>]*\?>", re.IGNORECASE)


def _local_name(tag: str) -> str:
    """Strip XML namespace prefix from an ElementTree tag."""
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _find_child(parent: ET.Element | None, name: str) -> ET.Element | None:
    if parent is None:
        return None
    for child in parent:
        if _local_name(child.tag) == name:
            return child
    return None


def _find_child_text(parent: ET.Element | None, name: str, default: str = "") -> str:
    elem = _find_child(parent, name)
    if elem is None or elem.text is None:
        return default
    return elem.text.strip()


def parse_event_xml(xml_str: str, source: str = "sysmon") -> tuple[int, dict[str, Any]]:
    """Parse a single Windows Event XML element into ``(record_id, event_dict)``."""
    root = ET.fromstring(xml_str)
    return parse_event_element(root, source=source)


def parse_event_element(root: ET.Element, source: str = "sysmon") -> tuple[int, dict[str, Any]]:
    """Parse an ElementTree ``<Event>`` node into ``(record_id, event_dict)``."""
    system = _find_child(root, "System")

    raw_record_id = _find_child_text(system, "EventRecordID", "0")
    record_id = int(raw_record_id) if raw_record_id.isdigit() else 0

    raw_event_id = _find_child_text(system, "EventID", "0")
    event_id = int(raw_event_id) if raw_event_id.isdigit() else 0

    computer = _find_child_text(system, "Computer", HOSTNAME) or HOSTNAME

    provider_elem = _find_child(system, "Provider")
    provider = provider_elem.attrib.get("Name", "") if provider_elem is not None else ""

    channel = _find_child_text(system, "Channel", CHANNEL)

    time_elem = _find_child(system, "TimeCreated")
    timestamp = time_elem.attrib.get("SystemTime", "") if time_elem is not None else ""

    exec_elem = _find_child(system, "Execution")
    execution_pid = exec_elem.attrib.get("ProcessID") if exec_elem is not None else None

    data: dict[str, str] = {}
    event_data = _find_child(root, "EventData")
    if event_data is not None:
        for idx, item in enumerate(event_data):
            if _local_name(item.tag) != "Data":
                continue
            key = item.attrib.get("Name") or f"field_{idx}"
            data[key] = (item.text or "").strip()

    user_data = _find_child(root, "UserData")
    if user_data is not None and not data:
        for child in user_data.iter():
            if child is user_data:
                continue
            key = _local_name(child.tag)
            if child.text and child.text.strip():
                data[key] = child.text.strip()

    event_dict: dict[str, Any] = {
        "record_id": record_id,
        "computer": computer,
        "event_id": event_id,
        "timestamp": timestamp,
        "source": source,
        "provider": provider,
        "channel": channel,
        "execution_pid": execution_pid,
        "data": data,
    }
    return record_id, event_dict


def parse_events_xml_blob(xml_blob: str, source: str = "sysmon") -> list[dict[str, Any]]:
    """Parse concatenated Windows ``<Event>...</Event>`` XML output safely."""
    cleaned = xml_blob.lstrip("\ufeff").strip()
    if not cleaned:
        return []
    cleaned = _XML_DECL_RE.sub("", cleaned).strip()
    if not cleaned:
        return []

    wrapped = f"<Events>{cleaned}</Events>"
    try:
        root = ET.fromstring(wrapped)
        events: list[dict[str, Any]] = []
        for child in root.iter():
            if _local_name(child.tag) == "Event":
                _, parsed = parse_event_element(child, source=source)
                events.append(parsed)
        return events
    except ET.ParseError:
        # Fallback: parse individual <Event ...>...</Event> blocks one by one.
        events = []
        for match in re.finditer(r"<Event\b[^>]*>.*?</Event>", cleaned, flags=re.DOTALL):
            try:
                _, parsed = parse_event_xml(match.group(0), source=source)
                events.append(parsed)
            except ET.ParseError:
                continue
        return events


def query_channel_via_win32evtlog(
    channel: str,
    max_events: int = 1000,
    xpath: str = "*",
    source: str = "sysmon",
) -> list[dict[str, Any]]:
    """Query the most recent ``max_events`` from a Windows Event Log channel via pywin32."""
    if win32evtlog is None:
        raise RuntimeError("pywin32 (win32evtlog) is not installed.")

    flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
    query_handle = win32evtlog.EvtQuery(channel, flags, xpath)
    events: list[dict[str, Any]] = []
    try:
        while len(events) < max_events:
            batch_limit = min(BATCH_SIZE, max_events - len(events))
            handles = win32evtlog.EvtNext(query_handle, batch_limit)
            if not handles:
                break
            for handle in handles:
                try:
                    xml_str = win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)
                    _, parsed = parse_event_xml(xml_str, source=source)
                    events.append(parsed)
                finally:
                    try:
                        win32evtlog.EvtClose(handle)
                    except Exception:
                        pass
    finally:
        try:
            win32evtlog.EvtClose(query_handle)
        except Exception:
            pass

    events.reverse()  # chronological order (oldest -> newest)
    return events


def query_channel_via_wevtutil(
    channel: str,
    max_events: int = 1000,
    xpath: str = "*",
    source: str = "sysmon",
    timeout: int = 30,
) -> list[dict[str, Any]]:
    """Query the most recent ``max_events`` from a Windows Event Log channel via wevtutil.exe."""
    cmd = [
        "wevtutil",
        "qe",
        channel,
        f"/c:{max_events}",
        "/rd:true",
        "/f:xml",
    ]
    if xpath and xpath != "*":
        cmd.append(f"/q:{xpath}")

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"wevtutil failed (exit {proc.returncode}): {err}")

    events = parse_events_xml_blob(proc.stdout, source=source)
    events.reverse()
    return events


def query_channel_via_powershell(
    channel: str,
    max_events: int = 1000,
    xpath: str = "*",
    source: str = "sysmon",
    timeout: int = 30,
) -> list[dict[str, Any]]:
    """Query the most recent ``max_events`` from a Windows Event Log channel via Get-WinEvent."""
    safe_channel = channel.replace("'", "''")
    if xpath and xpath != "*":
        safe_xpath = xpath.replace("'", "''")
        ps_cmd = (
            f"Get-WinEvent -LogName '{safe_channel}' -FilterXPath '{safe_xpath}' "
            f"-MaxEvents {max_events} -ErrorAction Stop | ForEach-Object {{ $_.ToXml() }}"
        )
    else:
        ps_cmd = (
            f"Get-WinEvent -LogName '{safe_channel}' -MaxEvents {max_events} "
            f"-ErrorAction Stop | ForEach-Object {{ $_.ToXml() }}"
        )

    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"PowerShell Get-WinEvent failed (exit {proc.returncode}): {err}")

    events = parse_events_xml_blob(proc.stdout, source=source)
    events.reverse()
    return events


def query_windows_channel(
    channel: str,
    max_events: int = 1000,
    xpath: str = "*",
    source: str = "sysmon",
) -> tuple[list[dict[str, Any]], str | None, list[str]]:
    """Extract events from a Windows Event Log channel trying pywin32 -> wevtutil -> PowerShell."""
    errors: list[str] = []
    methods = (
        ("win32evtlog", query_channel_via_win32evtlog),
        ("wevtutil", query_channel_via_wevtutil),
        ("powershell", query_channel_via_powershell),
    )
    for method_name, fn in methods:
        try:
            events = fn(channel, max_events=max_events, xpath=xpath, source=source)
            return events, method_name, errors
        except Exception as exc:
            errors.append(f"{method_name}: {exc}")
    return [], None, errors


def write_raw_jsonl(events: list[dict[str, Any]], output_path: Path = RAW_OUTPUT) -> Path:
    """Persist extracted raw events to a JSONL file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        for evt in events:
            f.write(json.dumps(evt) + "\n")
    return output_path


def load_sysmon_jsonl(file_path: str | Path = RAW_OUTPUT) -> list[dict[str, Any]]:
    """Read raw Sysmon events back from a JSONL file."""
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


def check_sysmon() -> bool:
    """Check whether Sysmon's operational event channel is accessible on this host."""
    if sys.platform != "win32":
        return False
    events, method, _ = query_windows_channel(CHANNEL, max_events=1, source="sysmon")
    return method is not None or len(events) > 0


def extract_sysmon_events(
    max_events: int = 1000,
    output_path: Path = RAW_OUTPUT,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Extract recent Sysmon logs from the local Windows machine, save to JSONL, and read back."""
    if sys.platform != "win32":
        return [], {
            "source": "sysmon",
            "channel": CHANNEL,
            "status": "unavailable",
            "method": None,
            "events_extracted": 0,
            "output_file": str(output_path),
            "errors": ["Sysmon live extraction requires a Windows host."],
        }

    events, method, errors = query_windows_channel(
        CHANNEL,
        max_events=max_events,
        source="sysmon",
    )

    if method is None:
        return [], {
            "source": "sysmon",
            "channel": CHANNEL,
            "status": "failed",
            "method": None,
            "events_extracted": 0,
            "output_file": str(output_path),
            "errors": errors,
        }

    write_raw_jsonl(events, output_path=output_path)
    read_back = load_sysmon_jsonl(output_path)

    return read_back, {
        "source": "sysmon",
        "channel": CHANNEL,
        "status": "ok",
        "method": method,
        "events_extracted": len(read_back),
        "output_file": str(output_path),
        "errors": errors,
    }


if __name__ == "__main__":
    extracted, status = extract_sysmon_events()
    print(json.dumps(status, indent=2))
