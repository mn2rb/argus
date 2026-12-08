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

def _event_rates(instance: ProcessInstance) -> list[float]:
    counts = Counter(event["event_type"] for event in instance.events)
    total = max(len(instance.events), 1)
    return [100.0 * counts[event_type] / total for event_type in FREQUENCY_EVENT_TYPES]


def _instance_to_token_doc(inst: ProcessInstance) -> str:
    return " ".join(str(e.get("event_type")) for e in inst.events if e.get("event_type"))


class DBSCANFeatureExtractor:
    """Standardize event rates and TF-IDF bigrams into a fixed-width vector."""

    def __init__(self, max_ngram_features: int = 35):
        self.feature_width = len(FREQUENCY_EVENT_TYPES) + max_ngram_features
        self.tfidf = TfidfVectorizer(
            ngram_range=(2, 2),
            token_pattern=r"[^ ]+",
            max_features=max_ngram_features,
        )
        self.scaler = StandardScaler()
        self._fitted = False

    def _pad_features(self, features: np.ndarray) -> np.ndarray:
        # Older fitted artifacts have core points at their original feature width.
        width = getattr(self, "feature_width", features.shape[1])
        return np.pad(features, ((0, 0), (0, width - features.shape[1])))

    def fit_transform(self, benign_train: list[ProcessInstance]) -> np.ndarray:
        """Fit TF-IDF and StandardScaler on benign training instances ONLY."""
        base = np.array([_event_rates(inst) for inst in benign_train], dtype=float)
        docs = [_instance_to_token_doc(inst) for inst in benign_train]
        ngrams = self.tfidf.fit_transform(docs).toarray()
        combined = np.hstack([base, ngrams])
        self._fitted = True
        return self._pad_features(self.scaler.fit_transform(combined))

    def transform(self, instances: list[ProcessInstance]) -> np.ndarray:
        """Transform validation/test process instances using learned benign parameters."""
        if not self._fitted:
            raise RuntimeError("Call fit_transform on benign training data first.")
        if not instances:
            width = getattr(self, "feature_width", self.scaler.n_features_in_)
            return np.empty((0, width), dtype=float)
        base = np.array([_event_rates(inst) for inst in instances], dtype=float)
        docs = [_instance_to_token_doc(inst) for inst in instances]
        ngrams = self.tfidf.transform(docs).toarray()
        combined = np.hstack([base, ngrams])
        return self._pad_features(self.scaler.transform(combined))
