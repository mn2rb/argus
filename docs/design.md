# Argus Architecture & Pipeline

## Objective
Detect anomalous and malicious Windows process executions by comparing two distinct learning paradigms fed from a shared telemetry normalization pipeline:
1. **Semi-Supervised HMM**: Trained and calibrated on **labeled benign** sequential event streams.
2. **Unsupervised DBSCAN**: Clusters **unlabeled** fixed-length numerical feature vectors and isolates low-density noise (`label = -1`).

## Shared Telemetry, Distinct Data Feeds

```text
[Sysmon / ETW / CAPEv2]
          │
          ▼
[event_parser.py]      ──> Normalized Common Event Schema
          │
          ▼
[process_grouper.py]   ──> Grouped by (session_id, source_pid, process_start_time)
          │
          ├───────────────────────────────────────────┐
          ▼                                           ▼
[hmm_sequences.py]                          [dbscan_features.py]
Variable-length ordered integer tokens      Fixed-length 54-D scaled vector
O = [e_1, e_2, ..., e_T] + lengths          11 Event Rates + 35 TF-IDF Bigrams + 8 Context
(Fed ONLY labeled benign for training)      (Fed unlabeled pool without class labels)
          │                                           │
          ▼                                           ▼
[SemiSupervisedProcessHMM]                  [UnsupervisedProcessDBSCAN]
Baum-Welch EM + Forward log-likelihood      Spatial density clustering (noise = -1)
          │                                           │
          └─────────────────────┬─────────────────────┘
                                ▼
                      [compare_models.py]
               Precision, Recall, F1, FPR, Latency
```

## Model Comparison

| Property | Semi-Supervised HMM | Unsupervised DBSCAN |
|---|---|---|
| **Learning Paradigm** | **Semi-Supervised** (requires labeled benign train + val) | **Unsupervised** (clusters unlabeled vectors; no labels used) |
| **Data Shape Fed** | Variable-length ordered 1-D token sequence $O = (o_1, \dots, o_T)$ + `lengths` | Fixed-length 2-D numeric matrix $X \in \mathbb{R}^{N \times 54}$ |
| **Features Used** | Categorical `event_type` IDs (`1..13`) in exact temporal order | 11 normalized event rates + 35 TF-IDF bigrams + 8 context features |
| **Decision Rule** | $-\frac{1}{T}\log P(O \mid \lambda_{\text{benign}}) > \tau_{\text{val}}$ | Density outlier `label == -1` ($\min_{c} \|x - c\|_2 > \epsilon$) |
