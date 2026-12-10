"""Write a reproducible manifest for the local Argus training corpus.

The manifest records report IDs, file hashes, and usable trace/event counts so
a report or notebook can be tied to an exact local snapshot without committing
the raw telemetry. It intentionally stays outside the model artifact.
"""

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path

from preprocessing.event_parser import COMPACT_SUFFIX, read_cape_traces


def _file_hash(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def describe_folder(folder: Path, label: str) -> dict:
    reports = {path.stem: path for path in folder.glob("*.json")}
    for path in folder.glob(f"*{COMPACT_SUFFIX}"):
        reports.setdefault(path.name.removesuffix(COMPACT_SUFFIX), path)
    files = [reports[key] for key in sorted(reports)]
    sessions = set()
    traces = 0
    events = 0
    entries = []
    for path in files:
        trace_list = read_cape_traces(path, label, 3, 2000)
        sessions.update(trace.session_id for trace in trace_list)
        traces += len(trace_list)
        events += sum(len(trace.events) for trace in trace_list)
        entries.append(
            {
                "report": path.name,
                "sha256": _file_hash(path),
                "bytes": path.stat().st_size,
                "traces": len(trace_list),
                "events": sum(len(trace.events) for trace in trace_list),
            }
        )
    return {
        "folder": str(folder),
        "label": label,
        "files": len(files),
        "sessions": len(sessions),
        "traces": traces,
        "events": events,
        "reports": entries,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("dataset/data"))
    parser.add_argument("--output", type=Path, default=Path("dataset/manifest.json"))
    args = parser.parse_args()

    folders = []
    for label in ("benign", "malware", "unlabeled"):
        folder = args.data_dir / label
        if folder.is_dir():
            folders.append(describe_folder(folder, label))

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_dir": str(args.data_dir),
        "folders": folders,
        "totals": {
            "files": sum(item["files"] for item in folders),
            "traces": sum(item["traces"] for item in folders),
            "events": sum(item["events"] for item in folders),
        },
        "counts_by_folder": {
            Path(item["folder"]).name: item["traces"] for item in folders
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(
        f"Wrote {args.output} | "
        f"{manifest['totals']['files']} files, "
        f"{manifest['totals']['traces']:,} traces, "
        f"{manifest['totals']['events']:,} events"
    )


if __name__ == "__main__":
    main()
