import numpy as np

from preprocessing.dbscan_features import DBSCANFeatureExtractor
from preprocessing.process_grouper import ProcessInstance


def _trace(pid, kind):
    return ProcessInstance(
        session_id="s",
        source_pid=pid,
        process_start_time=str(pid),
        process_name=f"{kind}.exe",
        events=[{"event_type": event} for event in (kind, "FileRead", "FileWrite")],
    )


def test_feature_width_and_scaling():
    kinds = ["FileRead", "FileWrite", "RegistryRead", "NetworkConnect"]
    reference = [_trace(index, kind) for index, kind in enumerate(kinds * 3)]
    extractor = DBSCANFeatureExtractor()
    matrix = extractor.fit_transform(reference)

    assert matrix.shape == (len(reference), 46)
    assert extractor.feature_width == 46
    np.testing.assert_allclose(matrix.mean(axis=0), 0, atol=1e-9)

    transformed = extractor.transform(reference[:2])
    assert transformed.shape == (2, 46)
    assert np.isfinite(transformed).all()
