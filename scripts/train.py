"""Train and compare Argus detectors using labeled CAPEv2 reports."""

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path

from evaluation.compare_models import train_and_compare
from models.model_io import save_model_artifact
from preprocessing.event_parser import (
    COMPACT_SUFFIX,
    load_cape_instances,
    read_cape_traces,
    write_compact_report,
)
from preprocessing.trace_outliers import trim_benign_length_outliers
from server.ml_service import resolve_model_path


logger = logging.getLogger(__name__)


def _session_fingerprint(instances) -> str:
    """Stable identifier for the report/session set used by a training run."""
    digest = hashlib.sha256()
    for session in sorted({instance.session_id for instance in instances}):
        digest.update(session.encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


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
    parser.add_argument("--cuda", action="store_true", help="Use CUDA for HMM fitting and DBSCAN neighborhoods.")
    parser.add_argument("--hmm-states", type=int, nargs="+", default=[2, 4, 6],
                        help="Hidden-state counts to compare on benign calibration data.")
    parser.add_argument("--hmm-percentile", type=float,
                        help="Use benign-only threshold calibration at this percentile.")
    parser.add_argument("--trim-benign-length-outliers", action="store_true",
                        help="Trim unusually long traces from the benign fit split.")
    parser.add_argument("--compact", type=Path)
    parser.add_argument("--delete-originals", action="store_true")
    args = parser.parse_args()
    if args.compact is not None:
        if not args.compact.is_dir():
            parser.error("--compact requires a report directory.")
        if args.cuda:
            parser.error("--cuda is available for training only.")
        return compact_reports(args.compact, args.delete_originals)
    if args.delete_originals:
        parser.error("--delete-originals requires --compact.")

    if any(states < 1 for states in args.hmm_states):
        parser.error("--hmm-states requires positive integers.")
    if args.hmm_percentile is not None and not 0 < args.hmm_percentile < 100:
        parser.error("--hmm-percentile must be between 0 and 100.")

    if args.cuda:
        from models.cuda_training import require_cuda

        try:
            torch = require_cuda()
        except RuntimeError as error:
            parser.error(str(error))

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                        datefmt="%H:%M:%S")

    if args.cuda:
        logger.info("CUDA training device: %s", torch.cuda.get_device_name())

    def load_reports(directory: Path, label: str):
        def progress(processed: int, total: int, traces: int) -> None:
            if processed == total or processed % 250 == 0:
                logger.info("Loaded %s reports %d/%d | %d usable traces", label, processed, total, traces)

        logger.info("Reading %s reports from %s", label, directory)
        return load_cape_instances(directory, label=label, progress_callback=progress)

    benign = load_reports(args.benign_dir, "benign")
    sessions = sorted({instance.session_id for instance in benign})
    if len(sessions) < 3:
        parser.error(f"Need three usable benign CAPEv2 reports in {args.benign_dir}.")

    malware = load_reports(args.malware_dir, "malware")
    if not malware:
        parser.error(f"No usable malware CAPEv2 traces in {args.malware_dir}.")
    if set(sessions).intersection(instance.session_id for instance in malware):
        parser.error("Overlapping report IDs.")

    by_session = defaultdict(list)
    for trace in benign:
        by_session[trace.session_id].append(trace)
    event_coverage = {
        session: len({event["event_type"] for trace in traces for event in trace.events})
        for session, traces in by_session.items()
    }
    # Spread the observed event coverage across partitions while keeping sessions intact.
    ordered = sorted(sessions, key=lambda session: (event_coverage[session],
                                                   len(by_session[session]), session))
    partitions = ("fit", "calibration", "test", "fit", "fit")
    split_sessions = {partition: [] for partition in partitions}
    for index, session in enumerate(ordered):
        split_sessions[partitions[index % len(partitions)]].append(session)
    split_traces = {
        partition: [trace for session in group for trace in by_session[session]]
        for partition, group in split_sessions.items()
    }
    for partition, traces in split_traces.items():
        logger.info("Benign %s | %d traces across %d sessions",
                    partition, len(traces), len(split_sessions[partition]))
    malware_calibration = []
    malware_test = malware
    malware_sessions = sorted({trace.session_id for trace in malware})
    if args.hmm_percentile is None:
        if len(malware_sessions) < 2:
            parser.error("Need two usable malware reports for calibration and testing, or use --hmm-percentile.")
        # Take roughly one report in five for calibration, keeping all its traces together.
        calibration_ids = set(malware_sessions[::5])
        malware_calibration = [trace for trace in malware if trace.session_id in calibration_ids]
        malware_test = [trace for trace in malware if trace.session_id not in calibration_ids]
        logger.info("Malware split | calibration %d traces (%d reports) | test %d traces (%d reports)",
                    len(malware_calibration), len(calibration_ids),
                    len(malware_test), len(malware_sessions) - len(calibration_ids))

    benign_fit = split_traces["fit"]
    if args.trim_benign_length_outliers:
        benign_fit, removed, limit = trim_benign_length_outliers(benign_fit)
        if limit is not None:
            logger.info("Benign fit trimming removed %d traces above %.1f events", len(removed), limit)
        else:
            logger.info("Benign fit trimming skipped because a stable length fence was unavailable")

    report, detectors = train_and_compare(
        benign_fit, split_traces["calibration"], split_traces["test"] + malware_test,
        return_detectors=True,
        cuda=args.cuda,
        hmm_states=tuple(dict.fromkeys(args.hmm_states)),
        hmm_percentile=args.hmm_percentile or 95.0,
        malware_calibration=malware_calibration,
    )
    f1 = {
        "hmm": report["SemiSupervised_HMM"]["f1_score"],
        "dbscan": report["Unsupervised_DBSCAN"]["f1_score"],
    }
    selected = max(f1, key=f1.__getitem__)
    logger.warning(
        "Model selection uses the held-out test set (F1 HMM %.4f, DBSCAN %.4f); "
        "treat the exported benchmark as optimistic until a locked test split is used.",
        f1["hmm"],
        f1["dbscan"],
    )
    path = save_model_artifact(
        {
            "selected_model": selected,
            "detector": detectors[selected],
            "selection_reason": "Highest held-out F1",
            "selection_data": "held-out test set",
            "benchmark_f1": f1,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "dataset": {
                "benign_sessions": len(sessions),
                "malware_sessions": len(malware_sessions),
                "benign_fingerprint": _session_fingerprint(benign),
                "malware_fingerprint": _session_fingerprint(malware),
                "counts": report["counts"],
            },
        },
        resolve_model_path(model_path=args.output),
    )
    logger.info("Exported %s to %s", selected.upper(), path)
    print(json.dumps({**report, "selected_model": selected, "artifact_path": str(path)}, indent=2))


if __name__ == "__main__":
    main()
