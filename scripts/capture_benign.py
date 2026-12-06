"""Capture normal Windows process activity and save it for Argus training."""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from collection.etw_collector import extract_etw_events
from collection.sysmon_collector import extract_sysmon_events
from preprocessing.event_parser import COMPACT_SUFFIX, write_compact_report
from preprocessing.host_tracking import track_host_events
from preprocessing.process_grouper import group_events_by_process


DEFAULT_CAPTURE_SECONDS = 15 * 60
DEFAULT_MAX_EVENTS = 100_000


def capture(command: list[str], output_dir: Path, seconds: float, max_events: int) -> Path:
    session = f"benign_{uuid4().hex}"
    process = None
    launch_error = None
    started = None

    def start_capture() -> None:
        nonlocal process, launch_error, started
        started = datetime.now(timezone.utc)
        if command:
            try:
                process = subprocess.Popen(command)
            except OSError as error:
                launch_error = error
        if launch_error is None:
            print(f"Recording Windows activity for {seconds:g} seconds.", flush=True)

    with TemporaryDirectory() as scratch:
        etw, etw_status = extract_etw_events(
            max_events=max_events,
            capture_seconds=seconds,
            output_path=Path(scratch) / "etw.jsonl",
            on_capture_start=start_capture,
            include_file_registry=True,
        )
        if started is None:
            start_capture()
            if launch_error is None:
                time.sleep(seconds)
        if launch_error is not None:
            raise launch_error
        assert started is not None
        sysmon, sysmon_status = extract_sysmon_events(
            max_events=max_events, output_path=Path(scratch) / "sysmon.jsonl"
        )

    if etw_status.get("kernel_etw_error"):
        print(f"Kernel ETW: {etw_status['kernel_etw_error']}", file=sys.stderr)
    if (etw_status.get("kernel_etw_at_limit") or len(sysmon) >= max_events
            or any(channel.get("at_limit") for channel in etw_status.get("channels", []))):
        print("A collector reached its event limit. Increase --max-events or shorten the capture.",
              file=sys.stderr)

    ended = started + timedelta(seconds=seconds)
    records = track_host_events(
        sysmon + etw,
        session,
        label="benign",
        started=started,
        ended=ended,
        root_pid=process.pid if process is not None else None,
    )

    traces = group_events_by_process(records, min_events=1, max_events=None)
    if not traces:
        scope = f" for the process tree rooted at PID {process.pid}" if process is not None else ""
        raise RuntimeError(
            f"No usable process traces{scope}. Sysmon status: {sysmon_status['status']}. "
            f"ETW status: {etw_status['status']}. Try a workload with more observable activity, "
            "increase --max-events, or check collector permissions and configuration."
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / (session + COMPACT_SUFFIX)
    write_compact_report(target, traces)
    coverage = Counter(event["event_type"] for trace in traces for event in trace.events)
    print(f"Saved {len(traces)} process traces with {sum(coverage.values())} events.", flush=True)
    for kind, count in sorted(coverage.items()):
        print(f"  {kind}: {count}")
    missing = {"FileRead", "FileWrite", "RegistryRead", "RegistryWrite", "DnsQuery"} - coverage.keys()
    if missing:
        print("Event types absent in this session: " + ", ".join(sorted(missing)), file=sys.stderr)
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=float, default=DEFAULT_CAPTURE_SECONDS,
                        help="Capture duration in seconds (default: 900).")
    parser.add_argument("--max-events", type=int, default=DEFAULT_MAX_EVENTS,
                        help="Collector event budget (default: 100000).")
    parser.add_argument("--output-dir", type=Path, default=Path("dataset/data/benign"))
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Optional executable and arguments after -- to capture its process tree.")
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if sys.platform != "win32":
        parser.error("Live Sysmon and ETW capture requires Windows.")
    if not 0.5 <= args.seconds <= DEFAULT_CAPTURE_SECONDS or args.max_events < 10:
        parser.error("Use --seconds between 0.5 and 900 and --max-events of at least 10.")
    try:
        target = capture(command, args.output_dir, args.seconds, args.max_events)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    print(target)


if __name__ == "__main__":
    main()
