"""Serialization helpers for exporting and loading trained Argus models (.joblib)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import joblib
import sklearn

DEFAULT_MODEL_PATH = Path("models/best_model.joblib")
ARTIFACT_FORMAT_VERSION = 2

logger = logging.getLogger(__name__)


def _version_matches(trained: str | None, installed: str) -> bool:
    """Compare the serialized estimator version with the runtime one."""
    if not trained:
        return True
    trained_parts = trained.split(".")
    installed_parts = installed.split(".")
    # Patch releases are binary compatible for the estimators used by Argus.
    return trained_parts[:2] == installed_parts[:2]


def save_model_artifact(artifact: dict[str, Any], output_path: str | Path = DEFAULT_MODEL_PATH) -> Path:
    """Atomically save a trained Argus model artifact using joblib compression."""
    target = Path(output_path)
    if target.suffix != ".joblib":
        target = target.with_suffix(".joblib")
    target.parent.mkdir(parents=True, exist_ok=True)

    payload = {
        **artifact,
        "format_version": ARTIFACT_FORMAT_VERSION,
        "sklearn_version": sklearn.__version__,
    }

    tmp_path = target.with_suffix(target.suffix + ".tmp")
    joblib.dump(payload, tmp_path, compress=3)
    tmp_path.replace(target)
    return target


def load_model_artifact(model_path: str | Path = DEFAULT_MODEL_PATH) -> dict[str, Any]:
    """Load and validate an exported Argus .joblib model artifact."""
    path = Path(model_path)
    if not path.exists():
        raise FileNotFoundError(
            f"Exported model file not found at '{path}'. "
            "Run 'python -m scripts.train' first to train, compare, and export the best model."
        )

    artifact = joblib.load(path)
    if not isinstance(artifact, dict) or "selected_model" not in artifact or "detector" not in artifact:
        raise ValueError(
            f"Invalid Argus model artifact at '{path}'. Expected a dict with 'selected_model' and 'detector'."
        )
    if artifact.get("format_version") != ARTIFACT_FORMAT_VERSION:
        raise ValueError(f"Model at '{path}' uses an older or unsupported format. Run python -m scripts.train to re-export it.")
    if artifact["selected_model"] not in ("hmm", "dbscan"):
        raise ValueError(
            f"Unsupported model type '{artifact['selected_model']}' in artifact '{path}'."
        )

    trained_version = artifact.get("sklearn_version")
    if not _version_matches(trained_version, sklearn.__version__):
        logger.warning(
            "Artifact '%s' was trained with scikit-learn %s but this runtime has %s. "
            "Re-export the model with 'python -m scripts.train' for reproducible scoring.",
            path,
            trained_version,
            sklearn.__version__,
        )
    return artifact
