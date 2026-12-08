"""Import RADAR's raw Sysmon CSV archives into the Argus training folders."""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime
from io import TextIOWrapper
import json
from pathlib import Path, PurePosixPath
import re
from zipfile import BadZipFile, ZipFile

from preprocessing.event_parser import COMPACT_SUFFIX, SYSMON_EVENT_TYPES, write_compact_report
from preprocessing.hmm_sequences import EVENT_VOCAB
from preprocessing.process_grouper import LIFECYCLE_EVENT_TYPES, ProcessInstance


ARCHIVES = (
    ("benign", Path("goodware/goodware-logs.zip"), "0"),
    ("malware", Path("ransomware/ransomware-logs-raw.zip"), "1"),
)
REQUIRED_COLUMNS = {"@timestamp", "event.code", "process.executable", "target-class"}
SAMPLE_NAME = re.compile(r"(.+)-([a-fA-F0-9]{64})")


def read_traces(rows: csv.DictReader, session: str, label: str, family: str,
                expected_class: str, counts: Counter) -> list[ProcessInstance]:
    if not REQUIRED_COLUMNS.issubset(rows.fieldnames or []):
        raise ValueError("missing required RADAR CSV columns")

    by_executable = defaultdict(list)
    for row in rows:
        if row["target-class"] != expected_class:
            raise ValueError(f"class disagrees with the source archive in {session}")
        executable = (row["process.executable"] or "").strip().replace("/", "\\").lower()
        event_type = SYSMON_EVENT_TYPES.get(int(row["event.code"] or 0))
        if executable in ("", "-") or event_type not in EVENT_VOCAB:
            counts["unmapped_rows"] += 1
            continue
        timestamp = datetime.strptime(row["@timestamp"], "%b %d, %Y @ %H:%M:%S.%f")
        by_executable[executable].append((timestamp, event_type))

    traces = []
    for synthetic_pid, (executable, events) in enumerate(sorted(by_executable.items()), start=1):
        if len(events) < 3:
            continue
        events.sort(key=lambda event: event[0])
        kinds = [kind for _, kind in events[:2000]]
        if LIFECYCLE_EVENT_TYPES.issuperset(kinds):
            continue
        traces.append(ProcessInstance(
            session_id=session,
            source_pid=synthetic_pid,
            process_start_time="radar-executable",
            process_name=executable.rsplit("\\", 1)[-1],
            label=label,
            family=family,
            events=[{"event_type": kind} for kind in kinds],
        ))
    return traces


def import_reports(source: Path, output: Path) -> dict[str, Counter]:
    counts_by_label = {}
    reports = {}
    seen = set()
    for label, archive_path, expected_class in ARCHIVES:
        counts = counts_by_label[label] = Counter()
        with ZipFile(source / archive_path) as archive:
            for member in sorted(archive.infolist(), key=lambda entry: entry.filename):
                name = PurePosixPath(member.filename)
                if member.is_dir() or name.suffix.lower() != ".csv":
                    continue
                if label == "malware":
                    match = SAMPLE_NAME.fullmatch(name.stem)
                    if match is None:
                        raise ValueError(f"missing ransomware sample hash in {name}")
                    family, sample_hash = match.groups()
                    sample_hash = sample_hash.lower()
                    session = f"radar-{sample_hash}"
                    if session in seen:
                        raise ValueError(f"duplicate RADAR sample {sample_hash}")
                    existing = (
                        output / folder / (sample_hash + suffix)
                        for folder in ("benign", "malware")
                        for suffix in (".json", COMPACT_SUFFIX)
                    )
                    if any(path.exists() for path in existing):
                        counts["existing_samples"] += 1
                        continue
                else:
                    family = "Benign"
                    session = "radar-goodware"
                    if session in seen:
                        raise ValueError("expected one RADAR goodware CSV")
                seen.add(session)
                try:
                    with archive.open(member) as stream, TextIOWrapper(stream, encoding="utf-8-sig") as csv_file:
                        traces = read_traces(csv.DictReader(csv_file), session, label, family,
                                             expected_class, counts)
                except (ValueError, TypeError, csv.Error) as error:
                    raise ValueError(f"{archive_path}:{name}: {error}") from error
                if not traces:
                    counts["empty_reports"] += 1
                    continue
                other_label = "malware" if label == "benign" else "benign"
                filename = session + COMPACT_SUFFIX
                if (output / other_label / filename).exists():
                    raise ValueError(f"{session} already exists under {other_label}")
                reports[output / label / filename] = traces
                counts["reports"] += 1
                counts["traces"] += len(traces)

    for path, traces in reports.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        write_compact_report(path, traces)
    return counts_by_label


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="Path to the RADAR release's Raw logs directory.")
    parser.add_argument("--output", type=Path, default=Path("dataset/data"))
    args = parser.parse_args()
    source = args.source
    if source is None:
        matches = list((args.output / "workon").rglob("Raw logs"))
        if len(matches) != 1:
            parser.error("Pass --source to select a single RADAR Raw logs directory.")
        source = matches[0]

    try:
        counts = import_reports(source, args.output)
    except (OSError, ValueError, BadZipFile) as error:
        parser.exit(1, f"RADAR import failed: {error}\n")
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    main()
