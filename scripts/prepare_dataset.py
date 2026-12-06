"""Arrange CAPEv2 reports into compact, labeled training folders."""

import argparse
from collections import Counter
import json
from pathlib import Path

from preprocessing.event_parser import (
    COMPACT_SUFFIX,
    parse_cape_report,
    read_cape_traces,
    write_compact_report,
)
from preprocessing.process_grouper import group_events_by_process


def prepare(source: Path, output: Path, labels: dict[str, str], winmet: bool) -> Counter:
    reports = {path.name.removesuffix(COMPACT_SUFFIX): path for path in source.glob(f"*{COMPACT_SUFFIX}")}
    reports.update({path.stem: path for path in source.glob("*.json")})
    for label in ("benign", "malware"):
        (output / label).mkdir(parents=True, exist_ok=True)

    counts = Counter()
    for report_id, path in sorted(reports.items()):
        label = labels.get(report_id)
        try:
            if path.suffix == ".json":
                with path.open(encoding="utf-8") as stream:
                    report = json.load(stream)
                embedded = str(report.get("label", "")).strip().lower()
                if label and embedded in ("benign", "malware") and label != embedded:
                    raise ValueError("manifest and report labels disagree")
                if embedded in ("benign", "malware"):
                    label = embedded
                events = parse_cape_report(report, report_id)
                traces = group_events_by_process(events)
            else:
                traces = read_cape_traces(path, "malware", 3, 2000)

            families = {trace.family.strip().lower() for trace in traces}
            if label is None and (winmet or families - {"", "unknown", "none", "n/a", "(n/a)", "benign"}):
                label = "malware"
            if label is None or not traces:
                counts["unlabeled" if traces else "empty"] += 1
                continue

            filename = report_id + COMPACT_SUFFIX
            other_label = "malware" if label == "benign" else "benign"
            if (output / other_label / filename).exists():
                raise ValueError("the report already exists under the opposite label")
            write_compact_report(output / label / filename, traces)
            counts[label] += 1
        except (OSError, EOFError, ValueError, AttributeError, TypeError) as error:
            print(f"Skipped {path.name}: {error}")
            counts["errors"] += 1
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("dataset"))
    parser.add_argument("--output", type=Path, help="Defaults to data/ inside the source folder.")
    parser.add_argument("--labels", type=Path, help='JSON mapping report IDs to "benign" or "malware".')
    parser.add_argument("--winmet", action="store_true", help="The input is from the WinMET malware collection.")
    args = parser.parse_args()
    if not args.source.is_dir():
        parser.error("--source must be a directory of CAPEv2 reports")
    try:
        labels = json.loads(args.labels.read_bytes()) if args.labels else {}
        if not isinstance(labels, dict) or any(label not in ("benign", "malware") for label in labels.values()):
            raise ValueError('Expected a JSON object mapping report IDs to "benign" or "malware".')
    except (OSError, ValueError) as error:
        parser.error(str(error))
    counts = prepare(args.source, args.output or args.source / "data", labels, args.winmet)
    print(json.dumps({key: counts[key] for key in ("benign", "malware", "unlabeled", "empty", "errors")}))
    if counts["errors"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
