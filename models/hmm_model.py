import numpy as np
from preprocessing.hmm_sequences import NUM_EVENT_TYPES, build_hmm_dataset, instance_to_sequence
from preprocessing.process_grouper import ProcessInstance


class SemiSupervisedProcessHMM:
    """Semi-Supervised Categorical HMM trained exclusively on labeled benign sequences.

    Why Semi-Supervised:
    - Requires labeled normal (benign) process execution traces during training to
      learn baseline transition (A) and emission (B) probability matrices.
    - Uses labeled benign validation sequences to calibrate the decision threshold.
    - Data Fed: Variable-length, time-ordered categorical event sequences O = (e_1, ..., e_T)
      with explicit sequence boundary `lengths`.
    """

    def __init__(
        self,
        n_components: int = 4,
        n_features: int = NUM_EVENT_TYPES,
        n_iter: int = 15,
        smoothing: float = 1e-3,
        random_state: int = 42,
    ):
        self.n_components = n_components
        self.n_features = n_features
        self.n_iter = n_iter
        self.smoothing = smoothing
        self.random_state = random_state

        self.startprob_: np.ndarray | None = None
        self.transmat_: np.ndarray | None = None
        self.emissionprob_: np.ndarray | None = None

    def fit(self, labeled_benign_instances: list[ProcessInstance]) -> "SemiSupervisedProcessHMM":
        benign_only = [inst for inst in labeled_benign_instances if inst.label == "benign"]
        X, lengths = build_hmm_dataset(benign_only)
        if len(lengths) == 0:
            raise ValueError("SemiSupervisedProcessHMM requires labeled benign sequences.")

        rng = np.random.default_rng(self.random_state)
        K = self.n_components
        V = self.n_features

        startprob = rng.dirichlet(np.ones(K))
        transmat = rng.dirichlet(np.ones(K), size=K)
        emissionprob = rng.dirichlet(np.ones(V), size=K)

        sequences: list[np.ndarray] = []
        idx = 0
        flat = X.ravel()
        for L in lengths:
            sequences.append(flat[idx : idx + L])
            idx += L

        for _ in range(self.n_iter):
            start_acc = np.full(K, self.smoothing)
            trans_acc = np.full((K, K), self.smoothing)
            emit_acc = np.full((K, V), self.smoothing)

            for seq in sequences:
                T = len(seq)
                alpha, scales = self._forward_scaled(seq, startprob, transmat, emissionprob)
                beta = self._backward_scaled(seq, transmat, emissionprob, scales)

                gamma = alpha * beta
                gamma /= np.maximum(gamma.sum(axis=1, keepdims=True), 1e-12)

                start_acc += gamma[0]
                for t in range(T):
                    emit_acc[:, seq[t]] += gamma[t]

                if T > 1:
                    for t in range(T - 1):
                        xi = (
                            alpha[t][:, None]
                            * transmat
                            * (emissionprob[:, seq[t + 1]] * beta[t + 1])[None, :]
                        )
                        xi_sum = xi.sum()
                        if xi_sum > 0:
                            trans_acc += xi / xi_sum

            startprob = start_acc / start_acc.sum()
            transmat = trans_acc / trans_acc.sum(axis=1, keepdims=True)
            emissionprob = emit_acc / emit_acc.sum(axis=1, keepdims=True)

        self.startprob_ = startprob
        self.transmat_ = transmat
        self.emissionprob_ = emissionprob
        return self

    @staticmethod
    def _forward_scaled(
        seq: np.ndarray,
        startprob: np.ndarray,
        transmat: np.ndarray,
        emissionprob: np.ndarray,
    ) -> tuple[np.ndarray, np.ndarray]:
        T = len(seq)
        K = len(startprob)
        alpha = np.zeros((T, K))
        scales = np.zeros(T)

        alpha[0] = startprob * emissionprob[:, seq[0]]
        scales[0] = max(alpha[0].sum(), 1e-300)
        alpha[0] /= scales[0]

        for t in range(1, T):
            alpha[t] = (alpha[t - 1] @ transmat) * emissionprob[:, seq[t]]
            scales[t] = max(alpha[t].sum(), 1e-300)
            alpha[t] /= scales[t]

        return alpha, scales

    @staticmethod
    def _backward_scaled(
        seq: np.ndarray,
        transmat: np.ndarray,
        emissionprob: np.ndarray,
        scales: np.ndarray,
    ) -> np.ndarray:
        T = len(seq)
        K = transmat.shape[0]
        beta = np.zeros((T, K))
        beta[-1] = 1.0 / scales[-1]

        for t in range(T - 2, -1, -1):
            beta[t] = (transmat @ (emissionprob[:, seq[t + 1]] * beta[t + 1])) / scales[t]

        return beta

    def log_probability(self, instance: ProcessInstance) -> float:
        if self.startprob_ is None or self.transmat_ is None or self.emissionprob_ is None:
            raise RuntimeError("HMM must be fitted before scoring.")
        seq = np.array(instance_to_sequence(instance), dtype=int)
        if len(seq) == 0:
            return 0.0
        _, scales = self._forward_scaled(seq, self.startprob_, self.transmat_, self.emissionprob_)
        return float(np.sum(np.log(scales)))

    def anomaly_score(self, instance: ProcessInstance) -> float:
        """Return length-normalized negative log-likelihood: -log_prob / num_events."""
        seq = instance_to_sequence(instance)
        if not seq:
            return 0.0
        log_prob = self.log_probability(instance)
        return float(-log_prob / len(seq))
