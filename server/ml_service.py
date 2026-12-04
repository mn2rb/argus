"""ML service: frozen Semi-Supervised Categorical HMM for local host log scanning.

The Semi-Supervised Categorical HMM is used as the production inference model
because it outperforms Unsupervised DBSCAN across every accuracy metric on the
Argus benchmark (Precision: 96.67% vs 93.10%, Recall: 74.36% vs 69.23%,
F1: 84.06% vs 79.41%, FPR: 5.56% vs 11.11%).

Models are trained ONCE at server startup on labeled benign baseline traces
only. Extracted host logs are strictly inference-only and never modify the
trained HMM parameters or threshold.
"""

from __future__ import annotations

import json
import platform
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from collection.etw_collector import (
    extract_etw_events,
    extract_windows_process_telemetry,
)
from collection.sysmon_collector import extract_sysmon_events
from detection.hmm_detector import SemiSupervisedHMMDetector
from main import ensure_benign_baseline, split_benign_by_session
from models.hmm_model import SemiSupervisedProcessHMM
from preprocessing.event_parser import (
    normalize_host_record,
    parse_cape_report,
)
from preprocessing.hmm_sequences import instance_to_sequence
from preprocessing.process_grouper import ProcessInstance, group_events_by_process

BENIGN_BASELINE_PATH = Path("data/benign/benign_baseline.jsonl")
BENIGN_CAPE_DIR = Path("data/benign_cape")  # optional known-good CAPEv2 reports (training only)


@dataclass
class ArgusHMMService:
    """Frozen trained Semi-Supervised HMM service (inference-only after startup)."""

    hmm_detector: SemiSupervisedHMMDetector

    def score_instances(self, instances: list[ProcessInstance]) -> dict[str, Any]:
        """Score grouped ProcessInstance traces with the frozen Semi-Supervised HMM."""
        if not instances:
            return {
                "model": {
                    "name": "SemiSupervised_HMM",
                    "threshold": round(self.hmm_detector.threshold, 4),
                    "avg_latency_ms": 0.0,
                },
                "summary": {
                    "total_processes": 0,
                    "anomalous_processes": 0,
                    "benign_processes": 0,
                    "any_malware": False,
                },
                "processes": [],
                "warning": (
                    "No process executions met the minimum event threshold for scoring."
                ),
            }

        preds, scores, avg_latency_ms = self.hmm_detector.predict(instances)

        process_results: list[dict[str, Any]] = []
        for inst, pred, score in zip(instances, preds, scores):
            is_malware = bool(int(pred) == 1)
            seq = instance_to_sequence(inst)
            process_results.append({
                "pid": inst.source_pid,
                "process_name": inst.process_name,
                "process_path": inst.process_path,
                "parent_pid": inst.parent_pid,
                "parent_name": inst.parent_name,
                "process_start_time": inst.process_start_time,
                "num_events": len(inst.events),
                "sequence_length": len(seq),
                "anomaly_score": round(float(score), 4),
                "prediction": int(pred),
                "verdict": "malware" if is_malware else "benign",
            })

        # Surface highest-anomaly processes first
        process_results.sort(key=lambda item: item["anomaly_score"], reverse=True)

        anomalous_count = sum(1 for p in process_results if p["prediction"] == 1)
        total = len(process_results)

        return {
            "model": {
                "name": "SemiSupervised_HMM",
                "threshold": round(self.hmm_detector.threshold, 4),
                "avg_latency_ms": round(float(avg_latency_ms), 4),
            },
            "summary": {
                "total_processes": total,
                "anomalous_processes": anomalous_count,
                "benign_processes": total - anomalous_count,
                "any_malware": anomalous_count > 0,
            },
            "processes": process_results,
        }

    def scan_local_machine(
        self,
        max_events: int = 1000,
        min_events: int = 3,
        max_events_per_process: int = 2000,
        etw_capture_seconds: float = 2.0,
    ) -> dict[str, Any]:
        """Extract local host Sysmon + ETW logs, normalize, group, and score with HMM."""
        hostname = socket.gethostname()

        # 1. Extract and read back Sysmon + ETW logs from the local computer
        sysmon_raw, sysmon_status = extract_sysmon_events(max_events=max_events)
        etw_raw, etw_status = extract_etw_events(
            max_events=max_events,
            capture_seconds=etw_capture_seconds,
        )

        raw_records = sysmon_raw + etw_raw
        normalized = [
            normalize_host_record(rec, session_id=str(rec.get("computer") or hostname))
            for rec in raw_records
        ]
        instances = group_events_by_process(
            normalized,
            min_events=min_events,
            max_events=max_events_per_process,
        )

        # 2. Automatic Windows fallback if Sysmon & privileged ETW yielded no process traces
        snapshot_status: dict[str, Any] | None = None
        if not instances and sys.platform == "win32":
            snap_raw, snapshot_status = extract_windows_process_telemetry()
            if snap_raw:
                raw_records.extend(snap_raw)
                normalized.extend(
                    normalize_host_record(rec, session_id=str(rec.get("computer") or hostname))
                    for rec in snap_raw
                )
                instances = group_events_by_process(
                    normalized,
                    min_events=min_events,
                    max_events=max_events_per_process,
                )

        # 3. Score grouped process instances with the frozen Semi-Supervised HMM
        scoring = self.score_instances(instances)

        response: dict[str, Any] = {
            "host": {
                "hostname": hostname,
                "platform": platform.platform(),
            },
            "extraction": {
                "sysmon": sysmon_status,
                "etw": etw_status,
                "fallback_snapshot": snapshot_status,
            },
            "pipeline": {
                "raw_events_read": len(raw_records),
                "normalized_events": len(normalized),
                "processes_grouped": len(instances),
                "min_events": min_events,
            },
            **scoring,
        }
        return response


def train_hmm_service(
    benign_path: Path = BENIGN_BASELINE_PATH,
    benign_cape_dir: Path = BENIGN_CAPE_DIR,
) -> ArgusHMMService:
    """Train and calibrate the Semi-Supervised Categorical HMM once at startup."""
    benign_events = ensure_benign_baseline(output_path=benign_path)

    if benign_cape_dir.exists():
        for report_path in sorted(benign_cape_dir.glob("*.json")):
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            benign_events += parse_cape_report(
                report, sample_id=report_path.stem[:12], label="benign"
            )

    benign_instances = [
        inst for inst in group_events_by_process(benign_events) if inst.label == "benign"
    ]
    benign_train, benign_val, _ = split_benign_by_session(benign_instances)

    hmm = SemiSupervisedProcessHMM(n_components=4, n_iter=15).fit(benign_train)
    hmm_detector = SemiSupervisedHMMDetector(hmm, percentile=95.0)
    hmm_detector.calibrate_threshold(benign_val)

    return ArgusHMMService(hmm_detector=hmm_detector)
