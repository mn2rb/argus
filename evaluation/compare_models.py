from typing import Any
from detection.dbscan_detector import UnsupervisedDBSCANDetector
from detection.hmm_detector import SemiSupervisedHMMDetector
from evaluation.metrics import compute_metrics
from models.dbscan_model import UnsupervisedProcessDBSCAN
from models.hmm_model import SemiSupervisedProcessHMM
from preprocessing.dbscan_features import DBSCANFeatureExtractor
from preprocessing.process_grouper import ProcessInstance


def train_and_compare(
    benign_train: list[ProcessInstance],
    benign_val: list[ProcessInstance],
    test_instances: list[ProcessInstance],
    *,
    return_detectors: bool = False,
) -> dict[str, Any] | tuple[dict[str, Any], dict[str, Any]]:
    """Fit both detectors on reference traces and score the same held-out traces."""
    # 1. Semi-Supervised Categorical HMM (uses labeled benign train + labeled benign val)
    hmm_model = SemiSupervisedProcessHMM(n_components=4, n_iter=15).fit(benign_train)
    hmm_detector = SemiSupervisedHMMDetector(hmm_model, percentile=95.0)
    hmm_threshold = hmm_detector.calibrate_threshold(benign_val)
    hmm_preds, _, hmm_latency = hmm_detector.predict(test_instances)
    hmm_report = compute_metrics(test_instances, hmm_preds, hmm_latency)
    hmm_report["learning_paradigm"] = "Semi-Supervised (trained & calibrated on labeled benign sequences)"
    hmm_report["threshold"] = round(hmm_threshold, 4)

    # 2. Unsupervised DBSCAN (uses NO labels; clusters unlabeled fixed-length numerical vectors)
    unlabeled_pool = benign_train + benign_val
    extractor = DBSCANFeatureExtractor()
    dbscan_model = UnsupervisedProcessDBSCAN(eps=3.5, min_samples=3)
    dbscan_detector = UnsupervisedDBSCANDetector(extractor, dbscan_model)
    dbscan_detector.fit(unlabeled_pool)
    dbscan_preds, _, dbscan_latency = dbscan_detector.predict(test_instances)
    dbscan_report = compute_metrics(test_instances, dbscan_preds, dbscan_latency)
    dbscan_report["learning_paradigm"] = "Unsupervised (density clustering on unlabeled feature vectors, noise = -1)"
    dbscan_report["eps"] = dbscan_model.eps
    dbscan_report["min_samples"] = dbscan_model.min_samples

    report = {
        "counts": {
            "labeled_benign_train_for_hmm": len(benign_train),
            "labeled_benign_val_for_hmm": len(benign_val),
            "unlabeled_pool_for_dbscan": len(unlabeled_pool),
            "eval_test_total": len(test_instances),
            "eval_test_benign": sum(1 for i in test_instances if i.label == "benign"),
            "eval_test_malware": sum(1 for i in test_instances if i.label == "malware"),
        },
        "SemiSupervised_HMM": hmm_report,
        "Unsupervised_DBSCAN": dbscan_report,
    }

    if return_detectors:
        return report, {"hmm": hmm_detector, "dbscan": dbscan_detector}
    return report
