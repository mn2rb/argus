import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from math import isfinite
from typing import Any


LIFECYCLE_EVENT_TYPES = frozenset({"ProcessCreate", "ProcessTerminate"})


@dataclass
class ProcessInstance:
    """Represents a single process execution grouped by (session_id, source_pid, process_start_time)."""

    session_id: str
    source_pid: int
    process_start_time: str
    process_name: str
    process_path: str | None = None
    parent_pid: int | None = None
    parent_name: str | None = None
    integrity_level: str | None = None
    label: str = "benign"
    family: str = "Benign"
    events: list[dict[str, Any]] = field(default_factory=list)
    parent_process_start_time: str | None = None

    @property
    def instance_key(self) -> tuple[str, int, str]:
        return (self.session_id, self.source_pid, self.process_start_time)


def _event_order(event: dict[str, Any]) -> tuple[int, float]:
    # CAPEv2 provides the order of calls within each process.
    call_index = event.get("call_index")
    if isinstance(call_index, int):
        return (0, call_index)

    timestamp = str(event["timestamp"])
    try:
        value = float(timestamp)
    except ValueError:
        try:
            parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            value = parsed.timestamp()
        except (ValueError, OverflowError, OSError):
            return (2, 0)
    return (1, value) if isfinite(value) else (2, 0)


def group_events_by_process(
    events: list[dict[str, Any]],
    min_events: int = 3,
    max_events: int | None = 2000,
) -> list[ProcessInstance]:
    """Group bounded, deduplicated traces with at least one behavioral event."""
    grouped: dict[tuple[str, int, str], list[dict[str, Any]]] = defaultdict(list)

    for evt in events:
        kind = evt.get("event_type")
        if not isinstance(kind, str) or not kind.strip() or evt.get("timestamp") in (None, ""):
            continue
        session_id = str(evt.get("session_id") or "default")
        try:
            pid = int(evt.get("source_pid") or 0)
        except (TypeError, ValueError, OverflowError):
            continue
        if pid <= 0:
            continue
        start_time = str(evt.get("process_start_time") or "0")
        grouped[(session_id, pid, start_time)].append(evt)

    instances: list[ProcessInstance] = []
    for (session_id, pid, start_time), evts in grouped.items():
        evts.sort(key=_event_order)
        clipped = []
        seen = set()
        for event in evts:
            identity = json.dumps(event, sort_keys=True, default=str)
            if identity not in seen:
                seen.add(identity)
                clipped.append(event)
                if len(clipped) == max_events:
                    break
        if len(clipped) < min_events or not any(
            event["event_type"] not in LIFECYCLE_EVENT_TYPES for event in clipped
        ):
            continue
        first = clipped[0]
        instances.append(
            ProcessInstance(
                session_id=session_id,
                source_pid=pid,
                process_start_time=start_time,
                process_name=str(first.get("process_name") or "unknown.exe"),
                process_path=first.get("process_path"),
                parent_pid=first.get("parent_pid"),
                parent_name=first.get("parent_name"),
                integrity_level=first.get("integrity_level"),
                label=str(first.get("label") or "benign"),
                family=str(first.get("family") or "Benign"),
                events=clipped,
                parent_process_start_time=first.get("parent_process_start_time"),
            )
        )

    instances.sort(key=lambda inst: inst.instance_key)
    return instances
