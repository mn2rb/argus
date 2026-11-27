from collections import defaultdict
from typing import Any
import numpy as np
from preprocessing.process_grouper import ProcessInstance


def compute_metrics(
    instances: list[ProcessInstance],
    preds: np.ndarray,
    latency_ms: float,
) -> dict[str, Any]:
    """Compute Precision, Recall, F1, FPR, latency, and per-family detection breakdown."""
    y_true = np.array([1 if inst.label == "malware" else 0 for inst in instances], dtype=int)

    tp = int(np.sum((preds == 1) & (y_true == 1)))
    fp = int(np.sum((preds == 1) & (y_true == 0)))
    tn = int(np.sum((preds == 0) & (y_true == 0)))
    fn = int(np.sum((preds == 0) & (y_true == 1)))

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    by_family: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "flagged": 0})
    for inst, pred in zip(instances, preds):
        fam = inst.family
        by_family[fam]["total"] += 1
        by_family[fam]["flagged"] += int(pred)

    family_rates = {
        fam: f"{counts['flagged']}/{counts['total']} ({(counts['flagged'] / counts['total']) * 100:.1f}%)"
        for fam, counts in sorted(by_family.items())
    }

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "avg_latency_ms": round(latency_ms, 4),
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "by_family": family_rates,
    }
