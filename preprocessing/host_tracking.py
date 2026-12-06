"""Attribute Windows telemetry to process lifetimes before grouping it."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import re
from typing import Any

from preprocessing.event_parser import normalize_host_record
from preprocessing.hmm_sequences import EVENT_VOCAB


_START_MATCH_WINDOW = timedelta(milliseconds=250)


def parse_timestamp(value: str) -> datetime:
    value = re.sub(r"\.(\d+)", lambda match: "." + match[1].ljust(6, "0")[:6], value)
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return timestamp.replace(tzinfo=timestamp.tzinfo or timezone.utc).astimezone(timezone.utc)


@dataclass
class _Lifetime:
    first_seen: datetime
    start: datetime | None = None
    ended: datetime | None = None
    name: str | None = None
    parent: "_Lifetime | None" = None
    parent_pid: int | None = None
    guid: str | None = None
    start_sources: set[str] = field(default_factory=set)
    selected: bool = False

    @property
    def key(self) -> str:
        return (self.start or self.first_seen).isoformat()


def track_host_events(
    records: list[dict[str, Any]],
    session_id: str,
    *,
    label: str = "unknown",
    started: datetime | None = None,
    ended: datetime | None = None,
    root_pid: int | None = None,
) -> list[dict[str, Any]]:
    """Resolve overlapping collector records and optionally keep a launched process tree."""
    ordered = []
    for raw in records:
        event = normalize_host_record(raw, session_id=session_id, label=label)
        pid = event["source_pid"]
        kind = event["event_type"]
        if not pid or pid < 0 or kind not in EVENT_VOCAB:
            continue
        try:
            time = parse_timestamp(str(event["timestamp"]))
        except ValueError:
            continue
        if (started is not None and time < started) or (ended is not None and time > ended):
            continue
        priority = 0 if kind == "ProcessCreate" else 2 if kind == "ProcessTerminate" else 1
        ordered.append((time, priority, raw, event))
    ordered.sort(key=lambda row: (row[0], row[1]))

    active: dict[int, _Lifetime] = {}
    identities: dict[tuple[int, str], _Lifetime] = {}
    observed_pids: set[int] = set()
    roots: set[int] = set()
    if root_pid is not None and started is not None:
        active[root_pid] = _Lifetime(started, selected=True)
        roots.add(root_pid)
    attributed = []
    for time, _, raw, event in ordered:
        pid = event["source_pid"]
        kind = event["event_type"]
        data = raw.get("data")
        if not isinstance(data, dict):
            data = {}
        identity = str(event["process_start_time"])
        if identity.startswith("{"):
            identity = identity.casefold()
        strong_id = identity if identity not in ("0", "None") and not identity.startswith("pid_") else None
        source = str(raw.get("provider") or raw.get("source") or "")
        guid = strong_id if strong_id and strong_id.startswith("{") else None
        is_creation = kind == "ProcessCreate" and source != "Microsoft-Windows-PowerShell"
        current = active.get(pid)
        lifetime = identities.get((pid, strong_id)) if strong_id else None
        name = event["process_name"]
        parent_pid = event["parent_pid"]

        if lifetime is None and is_creation:
            matching_start = (
                current is not None and current.start is not None
                and time - current.start <= _START_MATCH_WINDOW
                and source not in current.start_sources
                and (not name or not current.name or name.casefold() == current.name.casefold())
                and (not parent_pid or not current.parent_pid or parent_pid == current.parent_pid)
                and (not guid or not current.guid or guid == current.guid)
                and (bool(name and current.name) or bool(parent_pid and current.parent_pid))
            )
            first_start = (
                current is not None and current.start is None
                and (pid not in observed_pids or time - current.first_seen <= _START_MATCH_WINDOW)
                and (not guid or not current.guid or guid == current.guid)
            )
            if current is not None and (matching_start or first_start):
                lifetime = current
            else:
                if current is not None:
                    current.ended = time
                lifetime = _Lifetime(time)
            if lifetime.start is None:
                lifetime.start = time
            lifetime.start_sources.add(source)
            parent_guid = data.get("ParentProcessGuid")
            if parent_pid and parent_pid != pid:
                parent = active.get(parent_pid)
                if parent_guid:
                    parent_guid = str(parent_guid).casefold()
                    parent = identities.get((parent_pid, parent_guid)) or parent
                    if parent is not None and parent.guid not in (None, parent_guid):
                        parent = None
                if parent is not None and (parent.ended is None or time <= parent.ended):
                    lifetime.parent = parent
                lifetime.parent_pid = parent_pid
            if pid == root_pid and pid not in roots:
                lifetime.selected = True
                roots.add(pid)
            lifetime.selected |= lifetime.parent is not None and lifetime.parent.selected
            active[pid] = lifetime
        elif lifetime is None:
            if current is None and pid in observed_pids and strong_id is None:
                continue
            if current is not None and guid and current.guid and guid != current.guid:
                current.ended = time
                current = None
            lifetime = current or _Lifetime(time)
            active[pid] = lifetime

        if lifetime.ended is not None and time > lifetime.ended:
            continue
        if strong_id:
            identities[pid, strong_id] = lifetime
        lifetime.guid = lifetime.guid or guid
        lifetime.name = lifetime.name or name
        observed_pids.add(pid)
        attributed.append((event, lifetime, time))
        if kind == "ProcessTerminate" and active.get(pid) is lifetime:
            lifetime.ended = time
            del active[pid]

    events = []
    for event, lifetime, time in attributed:
        if root_pid is not None and not lifetime.selected:
            continue
        event["timestamp"] = time.isoformat(timespec="microseconds")
        event["process_start_time"] = lifetime.key
        event["process_name"] = lifetime.name or event["process_name"]
        event["parent_pid"] = lifetime.parent_pid or event["parent_pid"]
        if lifetime.parent is not None:
            event["parent_name"] = lifetime.parent.name or event["parent_name"]
        event["parent_process_start_time"] = lifetime.parent.key if lifetime.parent else None
        events.append(event)
    return events
