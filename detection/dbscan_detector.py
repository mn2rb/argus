import time
import numpy as np
from models.dbscan_model import UnsupervisedProcessDBSCAN
from preprocessing.dbscan_features import DBSCANFeatureExtractor
from preprocessing.process_grouper import ProcessInstance


class UnsupervisedDBSCANDetector:
    """Unsupervised DBSCAN detector.

    Operates on unlabeled fixed-length numerical feature vectors without ground-truth
    labels during clustering. Dense clusters (label >= 0) form normal behavior cores;
    isolated points (label == -1 / distance > eps) are flagged as anomalies.
    """

    def __init__(
        self,
        extractor: DBSCANFeatureExtractor,
        model: UnsupervisedProcessDBSCAN,
    ):
        self.extractor = extractor
        self.model = model

    def fit(self, instances: list[ProcessInstance], *, cuda: bool = False) -> None:
        self.model.fit_predict(self.extractor.fit_transform(instances), cuda=cuda)

    def predict(self, instances: list[ProcessInstance]) -> tuple[np.ndarray, np.ndarray, float]:
        started = time.perf_counter()
        scores = self.model.anomaly_scores(self.extractor.transform(instances))
        latency = (time.perf_counter() - started) * 1000 / max(len(instances), 1)
        return (scores > self.model.eps).astype(int), scores, latency

    def fit_predict_unlabeled(
        self,
        unlabeled_pool: list[ProcessInstance],
        eval_count: int,
    ) -> tuple[np.ndarray, np.ndarray, float]:
        """Run purely unsupervised DBSCAN on the unlabeled pool and return predictions for the last eval_count instances."""
        t0 = time.perf_counter()
        X_all = self.extractor.fit_transform(unlabeled_pool)
        all_preds = self.model.fit_predict(X_all)
        all_scores = self.model.anomaly_scores(X_all)
        elapsed_ms = ((time.perf_counter() - t0) * 1000.0) / max(len(unlabeled_pool), 1)

        return all_preds[-eval_count:], all_scores[-eval_count:], elapsed_ms
