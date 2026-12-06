import numpy as np
from sklearn.cluster import DBSCAN
from sklearn.neighbors import NearestNeighbors


class UnsupervisedProcessDBSCAN:
    """Unsupervised DBSCAN model clustering unlabeled fixed-length process feature vectors.

    Why Unsupervised:
    - Takes unlabeled fixed-length numerical feature vectors X (no class labels used).
    - Groups dense regions into normal clusters (label >= 0) and isolates sparse
      outlier executions as noise (label == -1) based purely on spatial density
      (eps and min_samples).
    - Data Fed: Fixed-length 54-D numerical vector per process execution
      (11 normalized event rates + up to 35 TF-IDF sequence bigrams).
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
        self.core_samples_ = self.dbscan.components_.copy()
        return (self.cluster_labels_ == -1).astype(int)

    def anomaly_scores(self, X: np.ndarray) -> np.ndarray:
        """Compute minimum Euclidean distance from each vector in X to discovered core samples."""
        if self.core_samples_ is None:
            raise RuntimeError("DBSCAN model must be fitted before computing distances.")
        if len(X) == 0:
            return np.empty(0, dtype=float)
        if len(self.core_samples_) == 0:
            return np.full(len(X), self.eps + 1.0)
        nn = NearestNeighbors(n_neighbors=1, metric="euclidean")
        nn.fit(self.core_samples_)
        dists, _ = nn.kneighbors(X)
        return dists.ravel()
