import numpy as np

from evaluation.compare_models import train_and_compare
from models.dbscan_model import UnsupervisedProcessDBSCAN
from preprocessing.dbscan_features import DBSCANFeatureExtractor
from preprocessing.process_grouper import ProcessInstance


def _trace(pid, label, events, family=None):
    return ProcessInstance(
        session_id=f"session-{pid}",
        source_pid=pid,
        process_start_time=str(pid),
        process_name="sample.exe",
        label=label,
        family=family or ("Benign" if label == "benign" else "TestFam"),
        events=[{"event_type": event} for event in events],
    )


def _benign(count, offset=0):
    base = [
        "ProcessCreate",
        "ImageLoad",
        "FileRead",
        "FileWrite",
        "RegistryRead",
        "RegistryWrite",
        "FileRead",
        "FileWrite",
    ]
    return [_trace(offset + i, "benign", base) for i in range(count)]


def test_dbscan_detector_fit_predict():
    reference = _benign(12)
    extractor = DBSCANFeatureExtractor()
    model = UnsupervisedProcessDBSCAN(eps=1.0, min_samples=2)
    from detection.dbscan_detector import UnsupervisedDBSCANDetector

    detector = UnsupervisedDBSCANDetector(extractor, model)
    detector.fit(reference)
    preds, scores, latency = detector.predict(reference[:3])

    assert preds.shape == (3,)
    assert scores.shape == (3,)
    assert np.isfinite(latency)
    assert model.core_samples_ is not None


def test_train_and_compare_report_shape():
    benign_train = _benign(8)
    benign_val = _benign(4, offset=100)
    selection = _benign(2, offset=150) + [
        _trace(301, "malware", ["ProcessCreate", "NetworkConnect", "RemoteThread"] * 4)
    ]
    test = _benign(2, offset=200) + [
        _trace(300, "malware", ["ProcessCreate", "NetworkConnect", "RemoteThread"] * 4)
    ]

    report = train_and_compare(
        benign_train,
        benign_val,
        test,
        hmm_states=(2,),
        hmm_percentile=95.0,
        selection_instances=selection,
    )

    assert set(report) >= {"counts", "SemiSupervised_HMM", "Unsupervised_DBSCAN", "validation"}
    assert report["counts"]["eval_test_total"] == 3
    assert report["counts"]["eval_selection_total"] == 3
    assert 0.0 <= report["SemiSupervised_HMM"]["f1_score"] <= 1.0
    assert 0.0 <= report["Unsupervised_DBSCAN"]["f1_score"] <= 1.0
    assert 0.0 <= report["validation"]["SemiSupervised_HMM"]["f1_score"] <= 1.0
    assert 0.0 <= report["validation"]["Unsupervised_DBSCAN"]["f1_score"] <= 1.0
