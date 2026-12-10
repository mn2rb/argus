from pathlib import Path

import joblib
import pytest

from models.model_io import ARTIFACT_FORMAT_VERSION, load_model_artifact, save_model_artifact


def test_save_and_load_roundtrip(tmp_path: Path):
    target = tmp_path / "model.joblib"
    saved = save_model_artifact(
        {
            "selected_model": "dbscan",
            "detector": {"kind": "dummy"},
            "benchmark_f1": {"hmm": 0.1, "dbscan": 0.9},
        },
        target,
    )

    artifact = load_model_artifact(saved)

    assert artifact["selected_model"] == "dbscan"
    assert artifact["format_version"] == ARTIFACT_FORMAT_VERSION
    assert "sklearn_version" in artifact


def test_missing_artifact_raises(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        load_model_artifact(tmp_path / "missing.joblib")


def test_old_format_raises(tmp_path: Path):
    target = tmp_path / "old.joblib"
    joblib.dump({"selected_model": "dbscan", "detector": {}, "format_version": 1}, target)

    with pytest.raises(ValueError, match="older or unsupported"):
        load_model_artifact(target)
