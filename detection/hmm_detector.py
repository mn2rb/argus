import time
import numpy as np
from models.hmm_model import SemiSupervisedProcessHMM
from preprocessing.process_grouper import ProcessInstance


class SemiSupervisedHMMDetector:
    """Semi-Supervised HMM detector.

    Trains on labeled benign sequences and calibrates its negative log-likelihood
    threshold on a held-out labeled benign validation set.
    """

    def __init__(self, model: SemiSupervisedProcessHMM, percentile: float = 95.0):
        self.model = model
        self.percentile = percentile
        self.threshold: float = 0.0

    def calibrate_threshold(self, labeled_benign_val: list[ProcessInstance]) -> float:
        benign_only = [inst for inst in labeled_benign_val if inst.label == "benign"]
        scores = [self.model.anomaly_score(inst) for inst in benign_only]
        self.threshold = float(np.percentile(scores, self.percentile)) if scores else 0.0
        return self.threshold

    def predict(self, instances: list[ProcessInstance]) -> tuple[np.ndarray, np.ndarray, float]:
        """Return (binary_predictions, anomaly_scores, avg_latency_ms)."""
        t0 = time.perf_counter()
        scores = np.array([self.model.anomaly_score(inst) for inst in instances], dtype=float)
        preds = (scores > self.threshold).astype(int)
        elapsed_ms = ((time.perf_counter() - t0) * 1000.0) / max(len(instances), 1)
        return preds, scores, elapsed_ms
