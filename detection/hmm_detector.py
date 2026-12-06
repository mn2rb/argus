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

    def calibrate_threshold(
        self,
        labeled_benign_val: list[ProcessInstance],
        labeled_malware_val: list[ProcessInstance] | None = None,
    ) -> float:
        benign_only = [inst for inst in labeled_benign_val if inst.label == "benign"]
        scores = [self.model.anomaly_score(inst) for inst in benign_only]
        if labeled_malware_val:
            malware_scores = [self.model.anomaly_score(inst) for inst in labeled_malware_val
                              if inst.label == "malware"]
            if not scores or not malware_scores:
                raise ValueError("Labeled threshold calibration requires both classes.")

            benign = np.sort(scores)
            malware = np.sort(malware_scores)
            observed = np.unique(np.concatenate((benign, malware)))
            thresholds = np.concatenate(([np.nextafter(observed[0], -np.inf)], observed))
            true_negative_rate = np.searchsorted(benign, thresholds, side="right") / len(benign)
            false_negative_rate = np.searchsorted(malware, thresholds, side="right") / len(malware)
            # Balanced accuracy gives each class equal weight. Prefer fewer false alarms on ties.
            quality = (true_negative_rate + (1 - false_negative_rate)) / 2
            best = np.flatnonzero(np.isclose(quality, quality.max(), rtol=0, atol=1e-12))[-1]
            self.threshold = float(thresholds[best])
            return self.threshold

        self.threshold = float(np.percentile(scores, self.percentile)) if scores else 0.0
        return self.threshold

    def predict(self, instances: list[ProcessInstance]) -> tuple[np.ndarray, np.ndarray, float]:
        """Return (binary_predictions, anomaly_scores, avg_latency_ms)."""
        t0 = time.perf_counter()
        scores = np.array([self.model.anomaly_score(inst) for inst in instances], dtype=float)
        preds = (scores > self.threshold).astype(int)
        elapsed_ms = ((time.perf_counter() - t0) * 1000.0) / max(len(instances), 1)
        return preds, scores, elapsed_ms
