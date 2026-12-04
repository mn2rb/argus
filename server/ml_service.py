"""ML service for local host log scanning with .env-configurable model selection.

Supported values for ``ARGUS_MODEL`` (or ``MODEL``) in ``.env``:
- ``best`` (default): Benchmarks Semi-Supervised HMM vs Unsupervised DBSCAN at
  startup (when ``dataset/`` is available) and freezes the highest-F1 model.
- ``hmm``: Forces the Semi-Supervised Categorical HMM.
- ``dbscan``: Forces the Unsupervised DBSCAN density detector.

Models are trained ONCE at server startup on training data only. Extracted
host logs are strictly inference-only and never mutate model parameters.
"""

from __future__ import annotations

import json
import os
import platform
import socket
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from collection.etw_collector import (
    extract_etw_events,
    extract_windows_process_telemetry,
)
from collection.sysmon_collector import extract_sysmon_events
from detection.dbscan_detector import UnsupervisedDBSCANDetector
from detection.hmm_detector import SemiSupervisedHMMDetector
from evaluation.compare_models import train_and_compare
from main import ensure_benign_baseline, split_benign_by_session
from models.dbscan_model import UnsupervisedProcessDBSCAN
from models.hmm_model import SemiSupervisedProcessHMM
from preprocessing.dbscan_features import DBSCANFeatureExtractor
from preprocessing.event_parser import (
    load_cape_dataset,
    normalize_host_record,
    parse_cape_report,
)
from preprocessing.hmm_sequences import instance_to_sequence
from preprocessing.process_grouper import ProcessInstance, group_events_by_process

BENIGN_BASELINE_PATH = Path("data/benign/benign_baseline.jsonl")
BENIGN_CAPE_DIR = Path("data/benign_cape")  # optional known-good CAPEv2 reports (training only)
DATASET_DIR = Path("dataset")               # optional CAPEv2 malware reports for `best` selection
ENV_PATH = Path(".env")

_MODEL_ALIASES: dict[str, str] = {
    "best": "best",
    "auto": "best",
    "hmm": "hmm",
    "semisupervised_hmm": "hmm",
    "semi_supervised_hmm": "hmm",
    "dbscan": "dbscan",
    "unsupervised_dbscan": "dbscan",
}


def load_dotenv_file(env_path: Path = ENV_PATH) -> None:
    """Load key=value pairs from ``.env`` without overriding existing environment variables."""
    try:
        from dotenv import load_dotenv

        load_dotenv(dotenv_path=env_path, override=False)
        return
    except ImportError:
        pass

    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)


def resolve_configured_model(env_path: Path = ENV_PATH) -> str:
    """Read and validate ``ARGUS_MODEL`` (or ``MODEL``) from environment / ``.env``."""
    load_dotenv_file(env_path)
    raw = (os.getenv("ARGUS_MODEL") or os.getenv("MODEL") or "best").strip().lower()
    normalized = _MODEL_ALIASES.get(raw)
    if normalized is None:
        raise ValueError(
            f"Unsupported model '{raw}' in ARGUS_MODEL/MODEL. "
            "Valid options are: 'best', 'hmm', 'dbscan'."
        )
    return normalized


@dataclass
class ArgusScannerService:
    """Frozen trained scanner service (inference-only after startup)."""

    configured_model: str
    selected_model: str  # "hmm" or "dbscan"
    selection_reason: str
    hmm_detector: SemiSupervisedHMMDetector | None = None
    dbscan_detector: UnsupervisedDBSCANDetector | None = None
    benchmark_f1: dict[str, float] | None = None

    def _model_metadata(self, avg_latency_ms: float) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "configured": self.configured_model,
            "selection_reason": self.selection_reason,
            "avg_latency_ms": round(float(avg_latency_ms), 4),
        }
        if self.selected_model == "hmm" and self.hmm_detector is not None:
            meta["name"] = "SemiSupervised_HMM"
            meta["threshold"] = round(self.hmm_detector.threshold, 4)
        elif self.selected_model == "dbscan" and self.dbscan_detector is not None:
            meta["name"] = "Unsupervised_DBSCAN"
            meta["eps"] = self.dbscan_detector.model.eps
            meta["min_samples"] = self.dbscan_detector.model.min_samples
        if self.benchmark_f1 is not None:
            meta["benchmark_f1"] = self.benchmark_f1
        return meta

    def score_instances(self, instances: list[ProcessInstance]) -> dict[str, Any]:
        """Score grouped ProcessInstance traces with the selected frozen model."""
        if not instances:
            return {
                "model": self._model_metadata(0.0),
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

        if self.selected_model == "hmm":
            assert self.hmm_detector is not None
            preds, scores, avg_latency_ms = self.hmm_detector.predict(instances)
        elif self.selected_model == "dbscan":
            assert self.dbscan_detector is not None
            t0 = time.perf_counter()
            X = self.dbscan_detector.extractor.transform(instances)
            scores = self.dbscan_detector.model.anomaly_scores(X)
            preds = (scores > self.dbscan_detector.model.eps).astype(int)
            avg_latency_ms = ((time.perf_counter() - t0) * 1000.0) / max(len(instances), 1)
        else:
            raise RuntimeError(f"Unknown selected model: {self.selected_model}")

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
            "model": self._model_metadata(avg_latency_ms),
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
        """Extract local host Sysmon + ETW logs, normalize, group, and score with the configured model."""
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

        # 3. Score grouped process instances with the frozen configured model
        scoring = self.score_instances(instances)

        return {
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


def _train_hmm(
    benign_train: list[ProcessInstance],
    benign_val: list[ProcessInstance],
) -> SemiSupervisedHMMDetector:
    hmm = SemiSupervisedProcessHMM(n_components=4, n_iter=15).fit(benign_train)
    detector = SemiSupervisedHMMDetector(hmm, percentile=95.0)
    detector.calibrate_threshold(benign_val)
    return detector


def _train_dbscan(
    benign_train: list[ProcessInstance],
    benign_val: list[ProcessInstance],
) -> UnsupervisedDBSCANDetector:
    extractor = DBSCANFeatureExtractor()
    model = UnsupervisedProcessDBSCAN(eps=3.5, min_samples=3)
    detector = UnsupervisedDBSCANDetector(extractor, model)
    X_train = extractor.fit_transform(benign_train + benign_val)
    model.fit_predict(X_train)
    return detector


def train_scanner_service(
    model_choice: str | None = None,
    benign_path: Path = BENIGN_BASELINE_PATH,
    benign_cape_dir: Path = BENIGN_CAPE_DIR,
    dataset_dir: Path = DATASET_DIR,
    env_path: Path = ENV_PATH,
) -> ArgusScannerService:
    """Train and freeze the model specified by ``ARGUS_MODEL`` in ``.env``."""
    configured = (
        _MODEL_ALIASES.get(model_choice.strip().lower())
        if model_choice is not None
        else resolve_configured_model(env_path)
    )
    if configured is None:
        raise ValueError(
            f"Unsupported model '{model_choice}'. Valid options are: 'best', 'hmm', 'dbscan'."
        )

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
    benign_train, benign_val, benign_test = split_benign_by_session(benign_instances)

    benchmark_f1: dict[str, float] | None = None

    if configured == "best":
        malware_instances: list[ProcessInstance] = []
        if dataset_dir.exists():
            malware_events = load_cape_dataset(dataset_dir)
            malware_instances = group_events_by_process(malware_events)

        if malware_instances:
            report = train_and_compare(
                benign_train, benign_val, benign_test + malware_instances
            )
            hmm_metrics = report["SemiSupervised_HMM"]
            dbscan_metrics = report["Unsupervised_DBSCAN"]
            benchmark_f1 = {
                "SemiSupervised_HMM": hmm_metrics["f1_score"],
                "Unsupervised_DBSCAN": dbscan_metrics["f1_score"],
            }
            hmm_rank = (
                hmm_metrics["f1_score"],
                hmm_metrics["precision"],
                -hmm_metrics["false_positive_rate"],
            )
            dbscan_rank = (
                dbscan_metrics["f1_score"],
                dbscan_metrics["precision"],
                -dbscan_metrics["false_positive_rate"],
            )
            if hmm_rank >= dbscan_rank:
                selected = "hmm"
                reason = (
                    f"auto-selected highest F1 on benchmark "
                    f"(HMM={hmm_metrics['f1_score']} vs DBSCAN={dbscan_metrics['f1_score']})"
                )
            else:
                selected = "dbscan"
                reason = (
                    f"auto-selected highest F1 on benchmark "
                    f"(DBSCAN={dbscan_metrics['f1_score']} vs HMM={hmm_metrics['f1_score']})"
                )
        else:
            selected = "hmm"
            reason = (
                "defaulted to benchmark winner SemiSupervised_HMM "
                "(dataset/ not present for live comparison)"
            )
    else:
        selected = configured
        reason = f"explicitly configured via ARGUS_MODEL={configured}"

    if selected == "hmm":
        return ArgusScannerService(
            configured_model=configured,
            selected_model="hmm",
            selection_reason=reason,
            hmm_detector=_train_hmm(benign_train, benign_val),
            benchmark_f1=benchmark_f1,
        )

    return ArgusScannerService(
        configured_model=configured,
        selected_model="dbscan",
        selection_reason=reason,
        dbscan_detector=_train_dbscan(benign_train, benign_val),
        benchmark_f1=benchmark_f1,
    )
