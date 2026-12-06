from itertools import groupby, islice

import numpy as np
from preprocessing.process_grouper import ProcessInstance

# 1-based canonical vocabulary (Section 6); 0-based index used internally by CategoricalHMM
EVENT_VOCAB: dict[str, int] = {
    "ProcessCreate": 1,
    "ImageLoad": 2,
    "FileCreate": 3,
    "FileRead": 4,
    "FileWrite": 5,
    "FileDelete": 6,
    "RegistryRead": 7,
    "RegistryWrite": 8,
    "NetworkConnect": 9,
    "DnsQuery": 10,
    "ProcessAccess": 11,
    "RemoteThread": 12,
    "ProcessTerminate": 13,
}

NUM_EVENT_TYPES = len(EVENT_VOCAB)


def instance_to_sequence(instance: ProcessInstance, max_repeat: int | None = None) -> list[int]:
    """Convert a ProcessInstance into an ordered list of 0-based integer observation IDs."""
    seq = []
    for evt in instance.events:
        etype = evt.get("event_type", "")
        token_1based = EVENT_VOCAB.get(etype)
        if token_1based is not None:
            seq.append(token_1based - 1)
    if max_repeat is None:
        return seq
    # Keep short bursts and transitions while limiting the weight of long identical runs.
    return [token for _, run in groupby(seq) for token in islice(run, max_repeat)]


def build_hmm_dataset(
    instances: list[ProcessInstance], max_repeat: int | None = None
) -> tuple[np.ndarray, list[int]]:
    """Concatenate multiple process sequences and return (X, lengths) for CategoricalHMM."""
    all_tokens: list[int] = []
    lengths: list[int] = []

    for inst in instances:
        seq = instance_to_sequence(inst, max_repeat)
        if not seq:
            continue
        all_tokens.extend(seq)
        lengths.append(len(seq))

    if not all_tokens:
        return np.empty((0, 1), dtype=int), []

    X = np.array(all_tokens, dtype=int).reshape(-1, 1)
    return X, lengths
