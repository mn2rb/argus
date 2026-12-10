import math

import numpy as np

from models.hmm_model import SemiSupervisedProcessHMM
from preprocessing.process_grouper import ProcessInstance


def _trace(pid, events):
    return ProcessInstance(
        session_id="s",
        source_pid=pid,
        process_start_time=str(pid),
        process_name="sample.exe",
        label="benign",
        events=[{"event_type": event} for event in events],
    )


def test_hmm_fits_benign_sequences_and_scores():
    traces = [
        _trace(1, ["ProcessCreate", "FileRead", "FileWrite", "FileRead"] * 2),
        _trace(2, ["ProcessCreate", "FileRead", "RegistryRead", "FileWrite"] * 2),
        _trace(3, ["ProcessCreate", "NetworkConnect", "FileWrite"] * 2),
    ]
    model = SemiSupervisedProcessHMM(n_components=2, n_iter=2, max_repeat=2)
    model.fit(traces)

    np.testing.assert_allclose(model.startprob_.sum(), 1.0)
    np.testing.assert_allclose(model.transmat_.sum(axis=1), 1.0)
    np.testing.assert_allclose(model.emissionprob_.sum(axis=1), 1.0)
    score = model.anomaly_score(traces[0])
    assert math.isfinite(score)
    assert score >= 0
