from collections import Counter
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler

from preprocessing.process_grouper import ProcessInstance

FREQUENCY_EVENT_TYPES = (
    "ProcessCreate",
    "ImageLoad",
    "FileCreate",
    "FileRead",
    "FileWrite",
    "FileDelete",
    "RegistryRead",
    "RegistryWrite",
    "NetworkConnect",
    "ProcessAccess",
    "RemoteThread",
)

STANDARD_PARENTS = {
    ("explorer.exe", "chrome.exe"): 1.0,
    ("explorer.exe", "notepad.exe"): 1.0,
    ("explorer.exe", "cmd.exe"): 1.0,
    ("services.exe", "svchost.exe"): 1.0,
    ("services.exe", "SearchIndexer.exe"): 1.0,
    ("svchost.exe", "RuntimeBroker.exe"): 1.0,
    ("svchost.exe", "backgroundTaskHost.exe"): 1.0,
}


def _extract_numeric_and_context(inst: ProcessInstance) -> list[float]:
    total = max(len(inst.events), 1)
    counts = Counter(e.get("event_type") for e in inst.events)

    # A. Event frequency features (normalized per 100 events)
    freq_features = [
        (counts[etype] / total) * 100.0 for etype in FREQUENCY_EVENT_TYPES
    ]

    # C. Process-context features
    child_procs = sum(1 for e in inst.events if e.get("event_type") == "ProcessCreate") - 1
    child_procs = max(0, child_procs)

    distinct_files = len({e["file_path"] for e in inst.events if e.get("file_path")})
    distinct_reg = len({e["registry_key"] for e in inst.events if e.get("registry_key")})
    distinct_net = len({
        (e.get("destination_ip"), e.get("destination_port"))
        for e in inst.events
        if e.get("destination_ip") or e.get("destination_port")
    })
    cross_proc = counts["ProcessAccess"] + counts["RemoteThread"]

    elevated = 1.0 if str(inst.integrity_level or "").lower() in ("high", "system") else 0.0
    parent_pair = (
        str(inst.parent_name or "").lower(),
        str(inst.process_name or "").lower(),
    )
    known_parent_child = STANDARD_PARENTS.get(parent_pair, 0.0)

    context_features = [
        float(child_procs),
        float(distinct_files),
        float(distinct_reg),
        float(distinct_net),
        float(cross_proc),
        float(np.log1p(total)),
        elevated,
        known_parent_child,
    ]

    return freq_features + context_features


def _instance_to_token_doc(inst: ProcessInstance) -> str:
    return " ".join(str(e.get("event_type")) for e in inst.events if e.get("event_type"))


class DBSCANFeatureExtractor:
    """Combines normalized event frequencies, TF-IDF sequence bigrams, and process context."""

    def __init__(self, max_ngram_features: int = 35):
        self.tfidf = TfidfVectorizer(
            ngram_range=(2, 2),
            token_pattern=r"[^ ]+",
            max_features=max_ngram_features,
        )
        self.scaler = StandardScaler()
        self._fitted = False

    def fit_transform(self, benign_train: list[ProcessInstance]) -> np.ndarray:
        """Fit TF-IDF and StandardScaler on benign training instances ONLY."""
        base = np.array([_extract_numeric_and_context(inst) for inst in benign_train], dtype=float)
        docs = [_instance_to_token_doc(inst) for inst in benign_train]
        ngrams = self.tfidf.fit_transform(docs).toarray()
        combined = np.hstack([base, ngrams])
        self._fitted = True
        return self.scaler.fit_transform(combined)

    def transform(self, instances: list[ProcessInstance]) -> np.ndarray:
        """Transform validation/test process instances using learned benign parameters."""
        if not self._fitted:
            raise RuntimeError("Call fit_transform on benign training data first.")
        base = np.array([_extract_numeric_and_context(inst) for inst in instances], dtype=float)
        docs = [_instance_to_token_doc(inst) for inst in instances]
        ngrams = self.tfidf.transform(docs).toarray()
        combined = np.hstack([base, ngrams])
        return self.scaler.transform(combined)
