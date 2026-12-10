# Semi-Supervised Hidden Markov Model (HMM)

## Why Semi-Supervised
- **Labeled Benign Training Only**: Unlike DBSCAN (which clusters unlabeled data), the HMM requires a clean, **labeled benign training set** ($y = \text{benign}$) to learn the baseline state-transition matrix $A$ and observation-emission matrix $B$ of normal Windows processes.
- **Labeled Threshold Calibration**: Uses a separate held-out benign calibration set plus, when available, labeled malware calibration traces. The default trainer selects the cutoff that maximizes balanced accuracy ($\tfrac12(\mathrm{TPR}+\mathrm{TNR})$); `--hmm-percentile 95` switches to the 95th percentile of benign scores.

## Features & How Data Is Fed (`preprocessing/hmm_sequences.py`)
The HMM **does not receive aggregated counts or fixed-length feature vectors**. It is fed **variable-length, time-ordered categorical event sequences** per process instance `(session_id, source_pid, process_start_time)`:

1. **Sequential Categorical Feature ($O^{(i)}$)**:
   - Ordered stream of discrete `event_type` tokens:
     $$O^{(i)} = [o_1, o_2, \dots, o_{T_i}], \quad o_t \in \{1, \dots, 13\}$$
   - Vocabulary:
     `1: ProcessCreate`, `2: ImageLoad`, `3: FileCreate`, `4: FileRead`, `5: FileWrite`, `6: FileDelete`, `7: RegistryRead`, `8: RegistryWrite`, `9: NetworkConnect`, `10: DnsQuery`, `11: ProcessAccess`, `12: RemoteThread`, `13: ProcessTerminate`.

2. **How Data Is Fed into `SemiSupervisedProcessHMM`**:
   - **Training (`fit`)**: Concatenated 1-D integer token array `X` of shape `(sum(T_i), 1)` paired with `lengths = [T_1, T_2, ..., T_N]` so Baum-Welch EM resets hidden state posteriors at the boundary of every process execution.
   - **Scoring (`predict`)**: Each unseen process trace $O = (o_1, \dots, o_T)$ is evaluated via the scaled Forward algorithm to compute $\log P(O \mid \lambda_{\text{benign}})$, normalized by trace length $T$:
     $$\text{anomaly\_score}(O) = \frac{-\log P(O \mid \lambda_{\text{benign}})}{T}$$
   - Flagged as anomalous (`1`) when $\text{anomaly\_score}(O) > \tau$.
