"""Convert an unlabeled AAU MalData export into a staged Argus report."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from preprocessing.event_parser import COMPACT_SUFFIX, normalize_sysmon_record, write_compact_report
from preprocessing.hmm_sequences import EVENT_VOCAB
from preprocessing.process_grouper import group_events_by_process


def import_report(source: Path, output: Path) -> tuple[Path, int]:
    payload = source.read_bytes()
    session = "aau-maldata-" + sha256(payload).hexdigest()
    rows = json.loads(payload)["hits"]["events"]
    events = []
    for hit in rows:
        record = hit["_source"]
        event = record["event"]
        if event.get("provider") != "Microsoft-Windows-Sysmon":
            continue
        process = record.get("process") or {}
        identity = process.get("entity_id")
        pid = process.get("pid")
        if not identity or not pid:
            continue
        parent = process.get("parent") or {}
        data = {
            **(record["winlog"].get("event_data") or {}),
            "ProcessGuid": identity,
            "ProcessId": pid,
            "Image": process.get("executable"),
            "ProcessName": process.get("name"),
            "ParentProcessId": parent.get("pid"),
        }
        normalized = normalize_sysmon_record({
            "timestamp": record.get("@timestamp"),
            "event_id": event.get("code"),
            "data": data,
        }, session_id=session)
        if normalized["event_type"] in EVENT_VOCAB:
            normalized["parent_process_start_time"] = parent.get("entity_id")
            events.append(normalized)

    traces = group_events_by_process(events)
    if not traces:
        raise ValueError("No usable Sysmon process traces in the export.")
    target = output / "unlabeled" / (session + COMPACT_SUFFIX)
    target.parent.mkdir(parents=True, exist_ok=True)
    write_compact_report(target, traces)
    return target, len(traces)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path,
                        default=Path("dataset/data/workon/AAU_MalData_Synthetic.json"))
    parser.add_argument("--output", type=Path, default=Path("dataset/data"))
    args = parser.parse_args()
    try:
        target, count = import_report(args.source, args.output)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(1, f"AAU MalData import failed: {error}\n")
    print(f"Staged {count} unlabeled traces in {target}")


if __name__ == "__main__":
    main()
