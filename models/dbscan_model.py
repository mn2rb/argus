import numpy as np
from sklearn.cluster import DBSCAN
from sklearn.metrics import pairwise_distances


class UnsupervisedProcessDBSCAN:
    """Unsupervised DBSCAN model clustering unlabeled fixed-length process feature vectors.

    Why Unsupervised:
    - Takes unlabeled fixed-length numerical feature vectors X (no class labels used).
    - Groups dense regions into normal clusters (label >= 0) and isolates sparse
      outlier executions as noise (label == -1) based purely on spatial density
      (eps and min_samples).
    - Data Fed: Fixed-length 54-D numerical vector per process execution
      (11 normalized event rates + 35 TF-IDF sequence bigrams + 8 process-context metrics).
    """

    def __init__(self, eps: float = 3.5, min_samples: int = 3):
        self.eps = eps
        self.min_samples = min_samples
        self.dbscan = DBSCAN(eps=eps, min_samples=min_samples)
        self.core_samples_: np.ndarray | None = None
        self.cluster_labels_: np.ndarray | None = None

    def fit_predict(self, X_unlabeled: np.ndarray) -> np.ndarray:
        """Cluster unlabeled feature vectors; return binary anomaly flags (1 if noise == -1 else 0)."""
        self.cluster_labels_ = self.dbscan.fit_predict(X_unlabeled)
        if len(self.dbscan.components_) > 0:
            self.core_samples_ = self.dbscan.components_.copy()
        else:
            self.core_samples_ = X_unlabeled.copy()
        return (self.cluster_labels_ == -1).astype(int)

    def anomaly_scores(self, X: np.ndarray) -> np.ndarray:
        """Compute minimum Euclidean distance from each vector in X to discovered core samples."""
        if self.core_samples_ is None:
            raise RuntimeError("DBSCAN model must be fitted before computing distances.")
        dists = pairwise_distances(X, self.core_samples_, metric="euclidean")
        return np.min(dists, axis=1)
