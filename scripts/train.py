"""Train and compare Argus detectors using labeled CAPEv2 reports."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

from evaluation.compare_models import train_and_compare
from models.model_io import save_model_artifact
from preprocessing.event_parser import (
    COMPACT_SUFFIX,
    load_cape_instances,
    read_cape_traces,
    write_compact_report,
)
from server.ml_service import resolve_model_path


def compact_reports(directory: Path, delete_originals: bool) -> None:
    for source in sorted(directory.glob("*.json")):
        try:
            traces = read_cape_traces(source, "malware", 1, 2000)
        except (ValueError, TypeError, AttributeError) as error:
            print(f"Skipped {source}: {error}")
            continue
        if not traces:
            continue
        target = source.with_suffix(COMPACT_SUFFIX)
        write_compact_report(target, traces)
        if delete_originals:
            source.unlink()
        print(target)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--malware-dir", type=Path, default=Path("dataset/data/malware"))
    parser.add_argument("--benign-dir", type=Path, default=Path("dataset/data/benign"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--compact", type=Path)
    parser.add_argument("--delete-originals", action="store_true")
    args = parser.parse_args()
    if args.compact is not None:
        if not args.compact.is_dir():
            parser.error("--compact requires a report directory.")
        return compact_reports(args.compact, args.delete_originals)
    if args.delete_originals:
        parser.error("--delete-originals requires --compact.")

    benign = load_cape_instances(args.benign_dir, label="benign")
    sessions = sorted({instance.session_id for instance in benign})
    if len(sessions) < 3:
        parser.error(f"Need three usable benign CAPEv2 reports in {args.benign_dir}.")

    malware = load_cape_instances(args.malware_dir, label="malware")
    if not malware:
        parser.error(f"No usable malware CAPEv2 traces in {args.malware_dir}.")
    if set(sessions).intersection(instance.session_id for instance in malware):
        parser.error("Overlapping report IDs.")

    train_end = max(1, int(len(sessions) * 0.6))
    validation_end = train_end + max(1, int(len(sessions) * 0.2))
    splits = [sessions[:train_end], sessions[train_end:validation_end], sessions[validation_end:]]
    train, validation, test = ([item for item in benign if item.session_id in split] for split in splits)

    report, detectors = train_and_compare(train, validation, test + malware, return_detectors=True)
    f1 = {
        "hmm": report["SemiSupervised_HMM"]["f1_score"],
        "dbscan": report["Unsupervised_DBSCAN"]["f1_score"],
    }
    selected = max(f1, key=f1.__getitem__)
    path = save_model_artifact(
        {
            "selected_model": selected,
            "detector": detectors[selected],
            "selection_reason": "Highest held-out F1",
            "benchmark_f1": f1,
            "trained_at": datetime.now(timezone.utc).isoformat(),
        },
        resolve_model_path(model_path=args.output),
    )
    print(json.dumps({**report, "selected_model": selected, "artifact_path": str(path)}, indent=2))


if __name__ == "__main__":
    main()
