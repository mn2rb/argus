"""ML service for local host log scanning backed by an exported Argus model (.joblib).

Training and model comparison happen offline in ``scripts/train.py`` using
prepared reports and benign Windows captures. At server startup (``main.py`` / ``server/server.py``), this module
loads the exported best model from disk (``ARGUS_MODEL_PATH``, defaulting to
``models/best_model.joblib``) and runs inference-only scoring on live Sysmon and
ETW logs collected from the local computer.
"""

from __future__ import annotations

from collections import Counter
import os
import platform
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from collection.etw_collector import extract_etw_events
from collection.sysmon_collector import extract_sysmon_events
from detection.dbscan_detector import UnsupervisedDBSCANDetector
from detection.hmm_detector import SemiSupervisedHMMDetector
from models.model_io import DEFAULT_MODEL_PATH, load_model_artifact
from preprocessing.host_tracking import track_host_events
from preprocessing.hmm_sequences import instance_to_sequence
from preprocessing.process_grouper import ProcessInstance, group_events_by_process

ENV_PATH = Path(".env")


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


def resolve_model_path(
    model_path: str | Path | None = None,
    env_path: Path = ENV_PATH,
) -> Path:
    """Resolve the exported .joblib model path from argument, environment/.env, or default."""
    if model_path is not None:
        return Path(model_path)
    load_dotenv_file(env_path)
    configured = (os.getenv("ARGUS_MODEL_PATH") or "").strip()
    return Path(configured) if configured else DEFAULT_MODEL_PATH


@dataclass
class ArgusScannerService:
    """Frozen scanner service loaded from an exported .joblib artifact (inference-only)."""

    selected_model: str  # "hmm" or "dbscan"
    selection_reason: str
    model_path: str
    hmm_detector: SemiSupervisedHMMDetector | None = None
    dbscan_detector: UnsupervisedDBSCANDetector | None = None
    benchmark_f1: dict[str, float] | None = None
    trained_at: str | None = None

    def _model_metadata(self, avg_latency_ms: float) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "artifact_path": self.model_path,
            "selection_reason": self.selection_reason,
            "avg_latency_ms": round(float(avg_latency_ms), 4),
        }
        if self.trained_at:
            meta["trained_at"] = self.trained_at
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
        """Score grouped ProcessInstance traces with the loaded exported model."""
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

        encode_sequence = instance_to_sequence
        if self.selected_model == "hmm":
            assert self.hmm_detector is not None
            encode_sequence = self.hmm_detector.model.encode_sequence
            preds, scores, avg_latency_ms = self.hmm_detector.predict(instances)
        elif self.selected_model == "dbscan":
            assert self.dbscan_detector is not None
            preds, scores, avg_latency_ms = self.dbscan_detector.predict(instances)
        else:
            raise RuntimeError(f"Unknown selected model: {self.selected_model}")

        process_results: list[dict[str, Any]] = []
        for inst, pred, score in zip(instances, preds, scores):
            is_malware = bool(int(pred) == 1)
            seq = encode_sequence(inst)
            composition = Counter(event["event_type"] for event in inst.events)
            process_results.append({
                "pid": inst.source_pid,
                "process_name": inst.process_name,
                "process_path": inst.process_path,
                "parent_pid": inst.parent_pid,
                "parent_name": inst.parent_name,
                "parent_process_start_time": inst.parent_process_start_time,
                "process_start_time": inst.process_start_time,
                "num_events": len(inst.events),
                "sequence_length": len(seq),
                "anomaly_score": round(float(score), 4),
                "prediction": int(pred),
                "verdict": "malware" if is_malware else "benign",
                "event_composition": dict(sorted(composition.items())),
                "first_events": [event["event_type"] for event in inst.events[:20]],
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
        include_file_registry: bool = True,
    ) -> dict[str, Any]:
        """Extract local host Sysmon + ETW logs, normalize, group, and score with the loaded model."""
        hostname = socket.gethostname()

        # 1. Extract and read back Sysmon + ETW logs from the local computer
        sysmon_raw, sysmon_status = extract_sysmon_events(max_events=max_events)
        etw_raw, etw_status = extract_etw_events(
            max_events=max_events,
            capture_seconds=etw_capture_seconds,
            include_file_registry=include_file_registry,
        )

        raw_records = sysmon_raw + etw_raw
        normalized = track_host_events(raw_records, session_id=hostname)
        instances = group_events_by_process(
            normalized,
            min_events=min_events,
            max_events=max_events_per_process,
        )

        scoring = self.score_instances(instances)

        return {
            "host": {
                "hostname": hostname,
                "platform": platform.platform(),
            },
            "extraction": {
                "sysmon": sysmon_status,
                "etw": etw_status,
            },
            "pipeline": {
                "raw_events_read": len(raw_records),
                "normalized_events": len(normalized),
                "processes_grouped": len(instances),
                "min_events": min_events,
                "include_file_registry": include_file_registry,
            },
            **scoring,
        }


def load_scanner_service(
    model_path: str | Path | None = None,
    env_path: Path = ENV_PATH,
) -> ArgusScannerService:
    """Load the pre-trained exported best model (.joblib) for live host scanning."""
    resolved_path = resolve_model_path(model_path=model_path, env_path=env_path)
    artifact = load_model_artifact(resolved_path)

    selected = artifact["selected_model"]
    detector = artifact["detector"]

    if selected == "hmm":
        return ArgusScannerService(
            selected_model="hmm",
            selection_reason=str(artifact.get("selection_reason") or "loaded from exported artifact"),
            model_path=str(resolved_path),
            hmm_detector=detector,
            benchmark_f1=artifact.get("benchmark_f1"),
            trained_at=artifact.get("trained_at"),
        )

    return ArgusScannerService(
        selected_model="dbscan",
        selection_reason=str(artifact.get("selection_reason") or "loaded from exported artifact"),
        model_path=str(resolved_path),
        dbscan_detector=detector,
        benchmark_f1=artifact.get("benchmark_f1"),
        trained_at=artifact.get("trained_at"),
    )
