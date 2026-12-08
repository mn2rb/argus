"""Optional trace-length trimming for the benign fitting partition."""

import numpy as np

from preprocessing.process_grouper import ProcessInstance


def trim_benign_length_outliers(
    traces: list[ProcessInstance],
) -> tuple[list[ProcessInstance], list[ProcessInstance], float | None]:
    """Remove the upper tail beyond Q3 + 1.5 IQR using log event counts."""
    if len(traces) < 4:
        return traces, [], None

    lengths = np.log1p([len(trace.events) for trace in traces])
    q1, q3 = np.quantile(lengths, [0.25, 0.75])
    if q1 == q3:
        return traces, [], None

    fence = q3 + 1.5 * (q3 - q1)
    kept, removed = [], []
    for trace, length in zip(traces, lengths):
        (kept if length <= fence else removed).append(trace)
    return kept, removed, float(np.expm1(fence))
