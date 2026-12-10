import numpy as np

from evaluation.metrics import compute_metrics
from preprocessing.process_grouper import ProcessInstance


def _trace(pid, label, family=None):
    return ProcessInstance(
        session_id="s",
        source_pid=pid,
        process_start_time=str(pid),
        process_name="sample.exe",
        label=label,
        family=family or ("Benign" if label == "benign" else "Fam"),
        events=[{"event_type": "FileRead"}, {"event_type": "FileWrite"}, {"event_type": "RegistryRead"}],
    )


def test_confusion_matrix_metrics():
    instances = [
        _trace(1, "malware"),
        _trace(2, "malware"),
        _trace(3, "benign"),
        _trace(4, "benign"),
    ]
    preds = np.array([1, 0, 1, 0])

    metrics = compute_metrics(instances, preds, latency_ms=1.5)

    assert metrics["confusion"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1}
    assert metrics["precision"] == 0.5
    assert metrics["recall"] == 0.5
    assert metrics["f1_score"] == 0.5
    assert metrics["false_positive_rate"] == 0.5
    assert metrics["avg_latency_ms"] == 1.5
