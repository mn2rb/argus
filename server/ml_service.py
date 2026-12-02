"""ML service: trained Argus models (Semi-Supervised HMM + Unsupervised DBSCAN).

CAPEv2 note
-----------
CAPEv2 sandbox reports are used here ONLY as **training data** for the benign
baseline (i.e. reports of known-good executions, `label="benign"`). A user's
submitted sample is NEVER used to train. On POST /predict the sample is parsed,
grouped, and scored as-is against the already-trained frozen model; the sample
does not influence `(pi, A, B)`, `tau`, the DBSCAN `eps`/`min_samples`, the
fitted `StandardScaler`, the TF-IDF vocabulary, or the DBSCAN core samples.
"""
from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from detection.dbscan_detector import UnsupervisedDBSCANDetector
from detection.hmm_detector import SemiSupervisedHMMDetector
from main import ensure_benign_baseline, split_benign_by_session
from models.dbscan_model import UnsupervisedProcessDBSCAN
from models.hmm_model import SemiSupervisedProcessHMM
from preprocessing.dbscan_features import DBSCANFeatureExtractor
from preprocessing.event_parser import load_cape_dataset, parse_cape_report
from preprocessing.process_grouper import ProcessInstance, group_events_by_process

BENIGN_BASELINE_PATH = Path("data/benign/benign_baseline.jsonl")
BENIGN_CAPE_DIR = Path("data/benign_cape")  # optional: known-good CAPEv2 reports (training only)
TRAINING_MALWARE_DIR = Path("dataset")       # training only; NEVER includes user samples


@dataclass
class ArgusModels:
    """Frozen trained models produced once at startup (inference-only afterwards)."""

    hmm_detector: SemiSupervisedHMMDetector
    dbscan_detector: UnsupervisedDBSCANDetector

    def _unlabeled_matrix(self, pool: list[ProcessInstance]) -> np.ndarray:
        """Score against already-fitted transformers; never refit on user data."""
        return self.dbscan_detector.extractor.transform(pool)

    def predict_instances(
        self,
        instances: list[ProcessInstance],
        include_hmm: bool = True,
        include_dbscan: bool = True,
    ) -> dict[str, Any]:
        """Score an isolated list of processes. Nothing here mutates the trained model."""
        results: dict[str, Any] = {
            "n_processes": len(instances),
            "process_instances": [
                {
                    "instance_key": list(i.instance_key),
                    "process_name": i.process_name,
                    "num_events": len(i.events),
                    "label": i.label,
                    "family": i.family,
                }
                for i in instances
            ],
        }

        if not instances:
            results["warning"] = (
                "No process execution produced (events empty, or every trace had < min_events=3 events)."
            )
            return results

        if include_hmm:
            hmm_preds, hmm_scores, hmm_latency = self.hmm_detector.predict(instances)
            results["SemiSupervised_HMM"] = {
                "predictions": hmm_preds.astype(int).tolist(),
                "anomaly_scores": [round(float(s), 4) for s in hmm_scores],
                "threshold": round(self.hmm_detector.threshold, 4),
                "any_malware": bool(hmm_preds.any()),
                "avg_latency_ms": round(hmm_latency, 4),
            }

        if include_dbscan:
            X = self._unlabeled_matrix(instances)
            model = self.dbscan_detector.model
            # Score WITHOUT refitting clustering on user data: reuse trained core samples.
            db_preds = self._predict_dbscan(X)
            db_scores = model.anomaly_scores(X)
            results["Unsupervised_DBSCAN"] = {
                "predictions": db_preds.astype(int).tolist(),
                "anomaly_scores": [round(float(s), 4) for s in db_scores],
                "eps": model.eps,
                "min_samples": model.min_samples,
                "any_malware": bool(db_preds.any()),
            }

        return results

    def _predict_dbscan(self, X: np.ndarray) -> np.ndarray:
        """Noise prediction against FROZEN core samples (no refit on user data)."""
        model = self.dbscan_detector.model
        if model.core_samples_ is None or len(model.core_samples_) == 0:
            return np.zeros(X.shape[0], dtype=int)
        from sklearn.metrics import pairwise_distances

        dists = pairwise_distances(X, model.core_samples_, metric="euclidean")
        # noise (-1) <=> min distance to any core sample > eps  <=> anomaly 1
        return (np.min(dists, axis=1) > model.eps).astype(int)


def train_models(
    benign_path: Path = BENIGN_BASELINE_PATH,
    benign_cape_dir: Path = BENIGN_CAPE_DIR,
    training_malware_dir: Path = TRAINING_MALWARE_DIR,
) -> ArgusModels:
    """Train once at startup.

    - HMM: labeled benign CAPEv2/baseline traces ONLY + validation threshold.
    - DBSCAN feature extractor + clustering: fit ONLY on the training baseline.
    """
    # ---- benign training events -------------------------------------------------
    benign_events = ensure_benign_baseline(output_path=benign_path)

    # Optional known-good CAPEv2 reports (TRAINING ONLY, never user submissions)
    if benign_cape_dir.exists():
        # Known-good CAPEv2 reports are TRAINING-ONLY. Label their events benign.
        for report_path in sorted(benign_cape_dir.glob("*.json")):
            import json

            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            benign_events += parse_cape_report(
                report, sample_id=report_path.stem[:12], label="benign"
            )

    benign_instances = group_events_by_process(benign_events)
    benign_instances = [i for i in benign_instances if i.label == "benign"]

    benign_train, benign_val, _benign_test = split_benign_by_session(benign_instances)

    # ---- HMM: fit on labeled benign ONLY + calibrate tau on benign validation --
    hmm = SemiSupervisedProcessHMM(n_components=4, n_iter=15).fit(benign_train)
    hmm_detector = SemiSupervisedHMMDetector(hmm, percentile=95.0)
    hmm_detector.calibrate_threshold(benign_val)

    # ---- DBSCAN: fit transformer + clustering ONLY on training baseline ---------
    extractor = DBSCANFeatureExtractor()
    model = UnsupervisedProcessDBSCAN(eps=3.5, min_samples=3)
    dbscan_detector = UnsupervisedDBSCANDetector(extractor, model)

    train_pool = benign_train + benign_val  # training data only; no test, no user samples
    X_train = extractor.fit_transform(train_pool)
    model.fit_predict(X_train)

    return ArgusModels(hmm_detector=hmm_detector, dbscan_detector=dbscan_detector)


def instances_from_cape(
    report: dict[str, Any],
    sample_id: str,
    min_events: int = 3,
    max_events: int = 2000,
) -> list[ProcessInstance]:
    """CAPEv2 report -> normalized events -> grouped processes. NEVER trains; score-only."""
    events = parse_cape_report(report, sample_id=sample_id, label="unknown")  # label ignored at scoring
    return group_events_by_process(events, min_events=min_events, max_events=max_events)


def instances_from_events(
    events: list[dict[str, Any]],
    min_events: int = 3,
    max_events: int = 2000,
) -> list[ProcessInstance]:
    """Already-normalized 25-field events -> grouped processes. NEVER trains; score-only."""
    return group_events_by_process(events, min_events=min_events, max_events=max_events)


def instances_from_events_jsonl(
    jsonl_text: str,
    min_events: int = 3,
    max_events: int = 2000,
) -> list[ProcessInstance]:
    """JSONL of normalized events -> grouped processes. NEVER trains; score-only."""
    import json

    events = [json.loads(line) for line in jsonl_text.splitlines() if line.strip()]
    return instances_from_events(events, min_events=min_events, max_events=max_events)
