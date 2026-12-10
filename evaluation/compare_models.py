import logging
from time import perf_counter
from typing import Any
from detection.dbscan_detector import UnsupervisedDBSCANDetector
from detection.hmm_detector import SemiSupervisedHMMDetector
from evaluation.metrics import compute_metrics
from models.dbscan_model import UnsupervisedProcessDBSCAN
from models.hmm_model import SemiSupervisedProcessHMM
from preprocessing.dbscan_features import DBSCANFeatureExtractor
from preprocessing.process_grouper import ProcessInstance


logger = logging.getLogger(__name__)


def train_and_compare(
    benign_train: list[ProcessInstance],
    benign_val: list[ProcessInstance],
    test_instances: list[ProcessInstance],
    *,
    return_detectors: bool = False,
    cuda: bool = False,
    hmm_states: tuple[int, ...] = (4,),
    hmm_percentile: float = 95.0,
    malware_calibration: list[ProcessInstance] | None = None,
    selection_instances: list[ProcessInstance] | None = None,
) -> dict[str, Any] | tuple[dict[str, Any], dict[str, Any]]:
    """Fit both detectors, score selection for model choice, and score test for reporting."""
    # 1. Semi-Supervised Categorical HMM (uses labeled benign train + labeled benign val)
    if not benign_val:
        raise ValueError("HMM calibration requires benign validation traces.")
    best_loss = float("inf")
    hmm_model = None
    for states in hmm_states:
        candidate = SemiSupervisedProcessHMM(n_components=states).fit(benign_train, cuda=cuda)
        loss = sum(candidate.anomaly_score(trace) for trace in benign_val) / len(benign_val)
        logger.info("HMM %d states | mean benign calibration loss %.6f", states, loss)
        if loss < best_loss:
            best_loss = loss
            hmm_model = candidate
    if hmm_model is None:
        raise ValueError("No HMM candidate produced a finite calibration score.")
    logger.info("HMM selected %d hidden states", hmm_model.n_components)
    hmm_detector = SemiSupervisedHMMDetector(hmm_model, percentile=hmm_percentile)
    logger.info("HMM calibrating on %d benign and %d malware traces",
                len(benign_val), len(malware_calibration or []))
    hmm_threshold = hmm_detector.calibrate_threshold(benign_val, malware_calibration)
    logger.info("HMM scoring %d test traces | threshold %.4f", len(test_instances), hmm_threshold)
    hmm_preds, _, hmm_latency = hmm_detector.predict(test_instances)
    hmm_report = compute_metrics(test_instances, hmm_preds, hmm_latency)
    hmm_report["learning_paradigm"] = (
        "Benign-only HMM fit with labeled benign and malware threshold calibration"
        if malware_calibration else "Benign-only HMM fit and threshold calibration"
    )
    hmm_report["hidden_states"] = hmm_model.n_components
    hmm_report["epochs"] = hmm_model.n_iter
    if malware_calibration:
        hmm_report["calibration_objective"] = "Balanced accuracy"
    else:
        hmm_report["calibration_percentile"] = hmm_percentile
    hmm_report["threshold"] = round(hmm_threshold, 4)
    logger.info("HMM test | F1 %.4f | recall %.4f | false positive rate %.4f",
                hmm_report["f1_score"], hmm_report["recall"], hmm_report["false_positive_rate"])

    # 2. Unsupervised DBSCAN (uses NO labels; clusters unlabeled fixed-length numerical vectors)
    unlabeled_pool = benign_train + benign_val
    extractor = DBSCANFeatureExtractor()
    dbscan_model = UnsupervisedProcessDBSCAN(eps=3.5, min_samples=3)
    dbscan_detector = UnsupervisedDBSCANDetector(extractor, dbscan_model)
    logger.info("DBSCAN fitting %d reference traces | eps %.1f | min_samples %d",
                len(unlabeled_pool), dbscan_model.eps, dbscan_model.min_samples)
    started = perf_counter()
    dbscan_detector.fit(unlabeled_pool, cuda=cuda)
    labels = dbscan_model.cluster_labels_
    logger.info("DBSCAN fit finished in %.2fs | %d clusters | %d noise traces",
                perf_counter() - started, len(set(labels) - {-1}), (labels == -1).sum())
    logger.info("DBSCAN scoring %d test traces", len(test_instances))
    dbscan_preds, _, dbscan_latency = dbscan_detector.predict(test_instances)
    dbscan_report = compute_metrics(test_instances, dbscan_preds, dbscan_latency)
    dbscan_report["learning_paradigm"] = "Unsupervised (density clustering on unlabeled feature vectors, noise = -1)"
    dbscan_report["eps"] = dbscan_model.eps
    dbscan_report["min_samples"] = dbscan_model.min_samples
    logger.info("DBSCAN test | F1 %.4f | recall %.4f | false positive rate %.4f",
                dbscan_report["f1_score"], dbscan_report["recall"], dbscan_report["false_positive_rate"])

    validation_report = None
    if selection_instances:
        logger.info("Selecting the exported model on %d validation traces", len(selection_instances))
        hmm_val_preds, _, hmm_val_latency = hmm_detector.predict(selection_instances)
        hmm_val_report = compute_metrics(selection_instances, hmm_val_preds, hmm_val_latency)
        dbscan_val_preds, _, dbscan_val_latency = dbscan_detector.predict(selection_instances)
        dbscan_val_report = compute_metrics(selection_instances, dbscan_val_preds, dbscan_val_latency)
        validation_report = {
            "counts": {
                "eval_selection_total": len(selection_instances),
                "eval_selection_benign": sum(1 for i in selection_instances if i.label == "benign"),
                "eval_selection_malware": sum(1 for i in selection_instances if i.label == "malware"),
            },
            "SemiSupervised_HMM": hmm_val_report,
            "Unsupervised_DBSCAN": dbscan_val_report,
        }
        logger.info("Validation | HMM F1 %.4f | DBSCAN F1 %.4f",
                    hmm_val_report["f1_score"], dbscan_val_report["f1_score"])

    report = {
        "counts": {
            "labeled_benign_train_for_hmm": len(benign_train),
            "labeled_benign_val_for_hmm": len(benign_val),
            "labeled_malware_val_for_hmm": len(malware_calibration or []),
            "unlabeled_pool_for_dbscan": len(unlabeled_pool),
            "eval_test_total": len(test_instances),
            "eval_test_benign": sum(1 for i in test_instances if i.label == "benign"),
            "eval_test_malware": sum(1 for i in test_instances if i.label == "malware"),
        },
        "SemiSupervised_HMM": hmm_report,
        "Unsupervised_DBSCAN": dbscan_report,
    }
    if validation_report is not None:
        report["counts"].update(validation_report["counts"])
        report["validation"] = validation_report

    if return_detectors:
        return report, {"hmm": hmm_detector, "dbscan": dbscan_detector}
    return report
