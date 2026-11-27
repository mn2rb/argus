"""ETW (Event Tracing for Windows) collector interface.

Note: Sysmon provides process, image-load, file, registry, network, and
cross-process telemetry, but does not capture every raw NT system call.
When finer-grained kernel/API events are required, this module ingests
ETW provider traces (Microsoft-Windows-Kernel-Process, Kernel-File,
Kernel-Registry, Kernel-Network) exported to JSON/JSONL.
"""

import json
from pathlib import Path
from typing import Any

ETW_PROVIDER_EVENT_MAP = {
    ("Microsoft-Windows-Kernel-Process", 1): "ProcessCreate",
    ("Microsoft-Windows-Kernel-Process", 2): "ProcessTerminate",
    ("Microsoft-Windows-Kernel-Process", 5): "ImageLoad",
    ("Microsoft-Windows-Kernel-File", 12): "FileCreate",
    ("Microsoft-Windows-Kernel-File", 15): "FileRead",
    ("Microsoft-Windows-Kernel-File", 16): "FileWrite",
    ("Microsoft-Windows-Kernel-File", 11): "FileDelete",
    ("Microsoft-Windows-Kernel-Registry", 1): "RegistryCreate",
    ("Microsoft-Windows-Kernel-Registry", 2): "RegistryRead",
    ("Microsoft-Windows-Kernel-Registry", 5): "RegistryWrite",
    ("Microsoft-Windows-Kernel-Network", 10): "NetworkConnect",
}


def load_etw_jsonl(file_path: str | Path) -> list[dict[str, Any]]:
    """Load pre-collected ETW records from a JSONL file."""
    path = Path(file_path)
    if not path.exists():
        return []
    records = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records
