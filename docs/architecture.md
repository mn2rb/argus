# Argus System Architecture

## 1. System Overview

**Argus** is a Windows process-level anomaly and malware detection framework that evaluates two fundamentally different anomaly detection paradigms on a shared host telemetry pipeline:

1. **Semi-Supervised Categorical Hidden Markov Model (`SemiSupervisedProcessHMM`)**: Learns sequential transition and emission dynamics exclusively from **labeled benign** process execution traces and calibrates its decision threshold on a held-out labeled benign validation set.
2. **Unsupervised Density-Based Spatial Clustering (`UnsupervisedProcessDBSCAN`)**: Operates on **unlabeled** fixed-length 46-dimensional numerical behavioral vectors, discovering dense benign execution clusters (`label >= 0`) and isolating sparse behavioral outliers as noise (`label = -1`) without using class labels.

---

## 2. End-to-End Architecture Diagram

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                         1. Telemetry Collection Layer                       │
├─────────────────────────┬─────────────────────────┬─────────────────────────┤
│   Sysmon Live Agent     │      ETW Providers      │  CAPEv2 Sandbox Traces  │
│  (sysmon_collector.py)  │   (etw_collector.py)    │      (dataset/*.json)   │
└────────────┬────────────┴────────────┬────────────┴────────────┬────────────┘
             │                         │                         │
             ▼ (local JSONL)           │                         │
┌─────────────────────────┐            │                         │
│  FastAPI Ingestion API  │            │                         │
│   (server/server.py)    │            │                         │
└────────────┬────────────┘            │                         │
             └─────────────────────────┼─────────────────────────┘
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                   2. Normalization & Process Grouping Layer                 │
├─────────────────────────────────────────────────────────────────────────────┤
│  • preprocessing/event_parser.py                                            │
│    Maps Sysmon Event IDs (1..23), ETW events, and CAPEv2 NT/Win32 API calls │
│    into a unified 25-field Common Event Schema.                             │
│                                                                             │
│  • preprocessing/process_grouper.py                                         │
│    Groups normalized events into ProcessInstance objects keyed by:          │
│    (session_id, source_pid, process_start_time), sorted chronologically.    │
└──────────────────┬───────────────────────────────────────┬──────────────────┘
                   │                                       │
                   ▼                                       ▼
┌─────────────────────────────────────┐ ┌─────────────────────────────────────┐
│   3A. Sequential Feature Branch     │ │    3B. Vectorized Feature Branch    │
│    (preprocessing/hmm_sequences.py) │ │  (preprocessing/dbscan_features.py) │
├─────────────────────────────────────┤ ├─────────────────────────────────────┤
│ • Variable-length ordered token IDs │ │ • Fixed-length 46-D numeric vector: │
│   O = [o_1, o_2, ..., o_T]          │ │   - 11 Normalized Event Rates       │
│ • 13 canonical event categories     │ │   - 35 TF-IDF Transition Bigrams    │
│ • Concatenated with trace `lengths` │ │ • Standardized via StandardScaler   │
└──────────────────┬──────────────────┘ └──────────────────┬──────────────────┘
                   │                                       │
                   ▼ (Labeled Benign Train + Val)          ▼ (Unlabeled Pool)
┌─────────────────────────────────────┐ ┌─────────────────────────────────────┐
│     4A. Semi-Supervised HMM         │ │       4B. Unsupervised DBSCAN       │
│  (models/hmm_model.py &             │ │  (models/dbscan_model.py &          │
│   detection/hmm_detector.py)        │ │   detection/dbscan_detector.py)     │
├─────────────────────────────────────┤ ├─────────────────────────────────────┤
│ • Baum-Welch EM (K from grid)       │ │ • Spatial density clustering        │
│ • Scaled Forward log-likelihood     │ │   (eps=3.5, min_samples=3)          │
│ • Score: -log P(O | λ_benign) / T   │ │ • Core clusters: label >= 0         │
│ • Threshold τ = P95(benign_val)     │ │ • Anomaly decision: label == -1     │
└──────────────────┬──────────────────┘ └──────────────────┬──────────────────┘
                   │                                       │
                   └───────────────────┬───────────────────┘
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                      5. Comparative Evaluation Engine                       │
│              (evaluation/metrics.py & evaluation/compare_models.py)         │
├─────────────────────────────────────────────────────────────────────────────┤
│  • Precision, Recall, F1-Score, False Positive Rate (FPR)                   │
│  • Per-instance inference latency (ms)                                      │
│  • Confusion matrix (TP, FP, TN, FN) & per-malware-family detection rates   │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Layer-by-Layer Specification

### 3.1 Collection & Ingestion Layer (`collection/`, `server/`)

- **Live Windows Sysmon Collector (`collection/sysmon_collector.py`)**:
  - Queries the `Microsoft-Windows-Sysmon/Operational` Windows Event Log channel via `win32evtlog` (`EvtQuery` / `EvtRender`).
  - Tracks `EventRecordID` to stream new host-wide events across all processes without duplication.
  - Persists raw telemetry locally to `data/raw/sysmon_events.jsonl` for the scanner pipeline.
- **ETW Collector (`collection/etw_collector.py`)**:
  - Maps kernel-level Event Tracing for Windows providers (`Microsoft-Windows-Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network`) to canonical Argus event types when finer granularity than Sysmon is required.
- **Telemetry Ingestion API (`server/server.py`)**:
  - FastAPI service exposing `POST /api/v1/scan` (preferred), a deprecated `GET /api/v1/scan`, and `GET /health`.
  - Scans are serialized with a process-wide lock; a concurrent request receives HTTP 409. The service binds to loopback by default.

---

### 3.2 Normalization & Process Grouping Layer (`preprocessing/`)

- **Unified Event Parser (`preprocessing/event_parser.py`)**:
  - Translates heterogeneous telemetry sources (Sysmon XML/JSON records and CAPEv2 behavioral sandbox reports) into a 25-field normalized schema:
    - **Identity & Context**: `session_id`, `timestamp`, `event_id`, `event_type`, `source_pid`, `process_start_time`, `process_name`, `process_path`, `parent_pid`, `parent_name`, `user`, `integrity_level`, `command_line`.
    - **Target & Resource Artifacts**: `target_pid`, `target_process_name`, `file_path`, `registry_key`, `destination_ip`, `destination_port`, `protocol`, `bytes_sent`, `bytes_received`, `loaded_module`.
    - **Evaluation Metadata**: `label` (`benign` | `malware`), `family` (e.g., `Benign`, `Amadey`, `Formbook`, `Qbot`, `Tnega`).
- **Process Instance Grouper (`preprocessing/process_grouper.py`)**:
  - Aggregates flat event streams into discrete `ProcessInstance` objects keyed by `(session_id, source_pid, process_start_time)` to prevent PID-reuse collisions.
  - Sorts events chronologically by `timestamp`, filters noisy short traces (`min_events = 3`), and caps long traces (`max_events = 2000`).

---

### 3.3 Dual Feature Engineering Branches (`preprocessing/`)

Because the two models operate on fundamentally different mathematical representations, the pipeline splits after process grouping:

| Aspect | Branch A: HMM (`hmm_sequences.py`) | Branch B: DBSCAN (`dbscan_features.py`) |
|---|---|---|
| **Representation** | Variable-length 1-D integer token sequence $O = (o_1, \dots, o_T)$ | Fixed-length 46-D continuous vector $x \in \mathbb{R}^{46}$ |
| **Temporal Handling** | Exact global sequence order preserved across all $T$ steps | Local transitions captured via 35 TF-IDF bigrams (`event_t -> event_{t+1}`) |
| **Dimensions** | Vocabulary of 13 canonical `event_type` tokens (`1..13`) | 11 event frequency rates + 35 TF-IDF bigrams |
| **Scaling** | Discrete categorical indices (`0..12` internally) | Standardized to zero mean and unit variance via `StandardScaler` |

---

### 3.4 Detection Models (`models/`, `detection/`)

#### A. Semi-Supervised Categorical HMM (`models/hmm_model.py`, `detection/hmm_detector.py`)
- **Supervision**: **Semi-Supervised** — trained exclusively on labeled benign training sequences (`benign_train`).
- **Parameters**: $\lambda = (\pi, A, B)$ with $K$ latent behavioral states (selected from a small candidate grid by mean benign calibration loss) and $V = 13$ observable event types, estimated via scaled Baum-Welch Expectation-Maximization (`n_iter = 50`, Laplace smoothing $10^{-3}$).
- **Scoring & Threshold Calibration**:
  - Computes sequence log-likelihood $\log P(O \mid \lambda_{\text{benign}})$ via the scaled Forward algorithm and normalizes by sequence length $T$:
    $$s_{\text{HMM}}(O) = -\frac{1}{T} \log P(O \mid \lambda_{\text{benign}})$$
  - Calibrates threshold $\tau$ at the 95th percentile ($P_{95}$) of scores on the held-out labeled benign validation set (`benign_val`).
  - Flags any test process execution with $s_{\text{HMM}}(O) > \tau$ as anomalous (`1`).

#### B. Unsupervised DBSCAN (`models/dbscan_model.py`, `detection/dbscan_detector.py`)
- **Supervision**: **Unsupervised** — operates on the combined unlabeled pool of 46-D process feature vectors without accessing ground-truth labels.
- **Clustering & Outlier Isolation**:
  - Runs `DBSCAN(eps=3.5, min_samples=3)` using Euclidean distance on the standardized 46-D feature matrix $X$.
  - High-density regions form normal behavioral clusters (`label >= 0`) anchored by core samples (`core_samples_`).
  - Process executions in low-density regions beyond $\epsilon$ of any core sample are assigned `label = -1` and flagged as anomalies (`1`).
  - Continuous anomaly score is defined as the minimum Euclidean distance from vector $x_i$ to the set of discovered core samples.

---

### 3.5 Evaluation & Benchmarking Layer (`evaluation/`, `scripts/train.py`)

- **Session-Based Splitting (`scripts/train.py`)**:
  - Benign baseline sessions are partitioned by `session_id` into roughly **40% Fit**, **20% Calibration**, **20% Selection**, and **20% Test** to prevent data leakage across processes from the same session. The selection split chooses the exported model; the test split is locked for reporting.
  - Test evaluation combines the held-out benign test instances with malware process executions parsed from CAPEv2 reports (`dataset/data/malware`).
- **Metrics (`evaluation/metrics.py`, `evaluation/compare_models.py`)**:
  - Computes side-by-side **Precision**, **Recall**, **F1-Score**, **False Positive Rate (FPR)**, **Confusion Matrix (`tp`, `fp`, `tn`, `fn`)**, **Average Latency (ms/process)**, and **Per-Malware-Family Detection Breakdown**.
