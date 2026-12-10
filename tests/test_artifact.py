import warnings
from pathlib import Path

from models.model_io import load_model_artifact


def test_shipped_reference_artifact_loads():
    path = Path(__file__).resolve().parents[1] / "models" / "best_model.joblib"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        artifact = load_model_artifact(path)

    assert artifact["selected_model"] in ("hmm", "dbscan")
    assert artifact["format_version"] == 2
    assert "detector" in artifact
