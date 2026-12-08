import logging
from time import perf_counter

import numpy as np
from preprocessing.hmm_sequences import NUM_EVENT_TYPES, build_hmm_dataset, instance_to_sequence
from preprocessing.process_grouper import ProcessInstance


logger = logging.getLogger(__name__)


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
        n_iter: int = 50,
        smoothing: float = 1e-3,
        random_state: int = 42,
        max_repeat: int = 16,
    ):
        self.n_components = n_components
        self.n_features = n_features
        self.n_iter = n_iter
        self.smoothing = smoothing
        self.random_state = random_state
        self.max_repeat = max_repeat

        self.startprob_: np.ndarray | None = None
        self.transmat_: np.ndarray | None = None
        self.emissionprob_: np.ndarray | None = None

    def fit(self, labeled_benign_instances: list[ProcessInstance], *, cuda: bool = False) -> "SemiSupervisedProcessHMM":
        benign_only = [inst for inst in labeled_benign_instances if inst.label == "benign"]
        max_repeat = getattr(self, "max_repeat", None)
        X, lengths = build_hmm_dataset(benign_only, max_repeat)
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

        if cuda:
            from models.cuda_training import hmm_batches, hmm_expectations, require_cuda

            torch = require_cuda()
            batches = list(hmm_batches(torch, sequences, device="cuda"))
            startprob, transmat, emissionprob = (
                torch.as_tensor(values, device="cuda")
                for values in (startprob, transmat, emissionprob)
            )

        logger.info("HMM fit on %d benign traces and %d events with %d hidden states | repeat cap %s",
                    len(lengths), X.size, K, max_repeat)
        for epoch in range(1, self.n_iter + 1):
            logger.info("HMM epoch %d/%d started", epoch, self.n_iter)
            started = perf_counter()
            if cuda:
                start_acc, trans_acc, emit_acc, log_likelihood = hmm_expectations(
                    torch, batches, startprob, transmat, emissionprob, self.smoothing,
                )
            else:
                log_likelihood = 0.0
                start_acc = np.full(K, self.smoothing)
                trans_acc = np.full((K, K), self.smoothing)
                emit_acc = np.full((K, V), self.smoothing)

                for seq in sequences:
                    T = len(seq)
                    alpha, scales = self._forward_scaled(seq, startprob, transmat, emissionprob)
                    log_likelihood += float(np.log(scales).sum())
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
            transmat = trans_acc / trans_acc.sum(1)[:, None]
            emissionprob = emit_acc / emit_acc.sum(1)[:, None]
            logger.info(
                "HMM epoch %d/%d finished in %.2fs | pre-update mean log likelihood per event %.6f",
                epoch, self.n_iter, perf_counter() - started, log_likelihood / X.size,
            )

        if cuda:
            startprob, transmat, emissionprob = (
                values.cpu().numpy() for values in (startprob, transmat, emissionprob)
            )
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
        beta[-1] = 1.0

        for t in range(T - 2, -1, -1):
            beta[t] = (transmat @ (emissionprob[:, seq[t + 1]] * beta[t + 1])) / scales[t + 1]

        return beta

    def encode_sequence(self, instance: ProcessInstance) -> list[int]:
        # Artifacts trained before repeat limiting retain their original encoding.
        return instance_to_sequence(instance, getattr(self, "max_repeat", None))

    def _sequence_log_probability(self, sequence: list[int]) -> float:
        if self.startprob_ is None or self.transmat_ is None or self.emissionprob_ is None:
            raise RuntimeError("HMM must be fitted before scoring.")
        if not sequence:
            return 0.0
        _, scales = self._forward_scaled(
            np.asarray(sequence, dtype=int), self.startprob_, self.transmat_, self.emissionprob_,
        )
        return float(np.log(scales).sum())

    def log_probability(self, instance: ProcessInstance) -> float:
        return self._sequence_log_probability(self.encode_sequence(instance))

    def anomaly_score(self, instance: ProcessInstance) -> float:
        """Return length-normalized negative log likelihood."""
        sequence = self.encode_sequence(instance)
        if not sequence:
            return 0.0
        return -self._sequence_log_probability(sequence) / len(sequence)
