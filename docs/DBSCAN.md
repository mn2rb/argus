# Unsupervised DBSCAN Model

## Why Unsupervised
- **No Labels Required**: Unlike the Semi-Supervised HMM (which must be trained exclusively on labeled benign traces), DBSCAN operates on **unlabeled process execution vectors** without using class labels (`benign` vs `malware`).
- **Density-Based Outlier Isolation**: Automatically groups dense regions of similar process executions into behavioral clusters (`label >= 0`) and flags isolated, low-density executions in sparse regions as anomalies (`label = -1`).

## Features & How Data Is Fed (`preprocessing/dbscan_features.py`)
DBSCAN cannot consume variable-length raw categorical sequences. Instead, each process instance `(session_id, source_pid, process_start_time)` is summarized into a **fixed-length 54-D numerical feature vector** $x_i \in \mathbb{R}^{54}$:

| Feature Group | Dims | Exact Features Fed to DBSCAN |
|---|---|---|
| **A. Event Frequency Rates** | 11 | Counts normalized per `100` events: `count_process_create`, `count_image_load`, `count_file_create`, `count_file_read`, `count_file_write`, `count_file_delete`, `count_registry_read`, `count_registry_write`, `count_network_connect`, `count_process_access`, `count_remote_thread` |
| **B. Sequence N-Grams (TF-IDF)** | 35 | TF-IDF bigrams of consecutive event transitions (`event_t -> event_{t+1}`, e.g., `ProcessCreate ImageLoad`, `ProcessAccess RemoteThread`) to capture local order numerically |
| **C. Process Context** | 8 | Child process count, distinct files touched, distinct registry keys touched, distinct `(destination_ip, destination_port)` pairs, cross-process access count, $\ln(1 + T)$, elevated integrity flag (`High`/`System`), known parent-child binary flag |

## How Data Is Fed into `UnsupervisedProcessDBSCAN`
1. **Vectorization & Scaling**: All unlabeled process instances are transformed into matrix $X \in \mathbb{R}^{N \times 54}$ and standardized via `StandardScaler` ($\mu = 0, \sigma = 1$).
2. **Unsupervised Clustering (`fit_predict`)**:
   - `DBSCAN(eps=3.5, min_samples=3)` computes pairwise Euclidean distances across $X$.
   - Samples with at least `min_samples` neighbors within radius `eps` become **core samples** (`core_samples_`), forming dense normal clusters (`label >= 0`).
   - Isolated samples beyond `eps` of any core sample receive `label = -1` and are flagged as anomalous (`1`).
