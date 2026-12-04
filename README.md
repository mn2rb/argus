<p align="center">
  <img src="docs/logo.png" alt="Argus Logo" width="240" />
</p>

<h1 align="center">Argus</h1>

<p align="center">
  <strong>Process-Level Windows Malware & Anomaly Detection comparing a Semi-Supervised Categorical HMM against an Unsupervised DBSCAN Model</strong>
</p>

<p align="center">
  <a href="docs/architecture.md">System Architecture</a> •
  <a href="docs/HMM.md">Semi-Supervised HMM</a> •
  <a href="docs/DBSCAN.md">Unsupervised DBSCAN</a> •
  <a href="docs/design.md">Pipeline Design</a>
</p>

---

## Overview

**Argus** is a host-based Windows anomaly and malware detection pipeline that ingests process telemetry from **Sysmon**, **ETW**, and **CAPEv2** sandbox reports, normalizes events into a unified schema, groups them into isolated process execution instances `(session_id, source_pid, process_start_time)`, and benchmarks two distinct machine learning paradigms side by side:

1. **Semi-Supervised Categorical HMM (`models/hmm_model.py`)**: Trained exclusively on **labeled benign** sequential event streams using Baum-Welch EM and calibrated on a held-out labeled benign validation set.
2. **Unsupervised DBSCAN (`models/dbscan_model.py`)**: Clusters **unlabeled** 54-dimensional numerical behavioral vectors (`StandardScaler` + event frequency rates + TF-IDF transition bigrams + process context) and isolates low-density outliers (`label = -1`) without using ground-truth labels.

---

## Architecture Pipeline

```text
[Sysmon / ETW / CAPEv2 JSON]
             │
             ▼
    [event_parser.py]        ──> 25-Field Normalized Common Event Schema
             │
             ▼
   [process_grouper.py]      ──> ProcessInstance (session_id, source_pid, process_start_time)
             │
             ├─────────────────────────────────────────────┐
             ▼                                             ▼
    [hmm_sequences.py]                            [dbscan_features.py]
    Variable-length ordered integer tokens        Fixed-length 54-D scaled vector
    O = [o_1, o_2, ..., o_T] + lengths            11 Event Rates + 35 TF-IDF Bigrams + 8 Context
    (Fed ONLY labeled benign for training)        (Fed unlabeled pool without class labels)
             │                                             │
             ▼                                             ▼
 [SemiSupervisedProcessHMM]                    [UnsupervisedProcessDBSCAN]
 Baum-Welch EM + Forward log-likelihood        Spatial density clustering (noise = -1)
             │                                             │
             └──────────────────────┬──────────────────────┘
                                    ▼
                           [compare_models.py]
                    Precision, Recall, F1, FPR, Latency
```

See **[`docs/architecture.md`](docs/architecture.md)** for the full layer-by-layer specification.

---

## Model Comparison

| Property | Semi-Supervised HMM ([`docs/HMM.md`](docs/HMM.md)) | Unsupervised DBSCAN ([`docs/DBSCAN.md`](docs/DBSCAN.md)) |
|---|---|---|
| **Learning Paradigm** | **Semi-Supervised** (requires labeled benign train + val) | **Unsupervised** (clusters unlabeled vectors; no labels used) |
| **Data Shape Fed** | Variable-length ordered 1-D token sequence `O = [o_1, ..., o_T]` + `lengths` | Fixed-length 2-D numeric matrix `X` of shape `(N, 54)` |
| **Features Used** | Categorical `event_type` IDs (`1..13`) in exact temporal order | 11 normalized event rates + 35 TF-IDF transition bigrams + 8 process-context features |
| **Anomaly Score** | Length-normalized negative log-likelihood: `-log P(O \| λ_benign) / T` | Minimum Euclidean distance to discovered core samples |
| **Decision Rule** | `score > τ` (where `τ` is the 95th percentile on labeled benign validation) | Density outlier `cluster_label == -1` (distance `> eps`) |

---

## Project Structure

```text
argus/
├── README.md
├── requirements.txt
├── main.py                         # End-to-end pipeline & model comparison
├── data/
│   ├── raw/                        # Raw Sysmon/ETW JSONL dumps
│   ├── normalized/                 # Normalized common-schema events
│   ├── benign/                     # Benign process execution traces
│   └── malware/                    # Normalized malware traces
├── dataset/                        # Pre-collected CAPEv2 malware JSON reports (10 families)
├── collection/
│   ├── sysmon_collector.py         # Automatic all-process Windows Sysmon collector
│   └── etw_collector.py            # ETW provider JSONL loader & mapping
├── preprocessing/
│   ├── event_parser.py             # Normalizes Sysmon & CAPEv2 events into common schema
│   ├── process_grouper.py          # Groups events by (session_id, source_pid, process_start_time)
│   ├── hmm_sequences.py            # Ordered categorical sequences + lengths for HMM
│   └── dbscan_features.py          # 54-D numeric vector (rates + TF-IDF bigrams + context)
├── models/
│   ├── hmm_model.py                # Semi-Supervised Categorical HMM (Baum-Welch + Forward)
│   └── dbscan_model.py             # Unsupervised DBSCAN density clustering
├── detection/
│   ├── hmm_detector.py             # Labeled benign validation threshold calibration & scoring
│   └── dbscan_detector.py          # Unlabeled density outlier detection (noise = -1)
├── evaluation/
│   ├── metrics.py                  # Precision, Recall, F1, FPR, latency, per-family breakdown
│   └── compare_models.py           # Side-by-side Semi-Supervised HMM vs Unsupervised DBSCAN
├── server/
│   └── server.py                   # FastAPI telemetry ingestion server
└── docs/
    ├── logo.png                    # Argus project logo (transparent background)
    ├── architecture.md             # Full system architecture & layer specification
    ├── design.md                   # Pipeline overview & paradigm comparison
    ├── DBSCAN.md                   # Unsupervised DBSCAN 54-D features & data feed
    └── HMM.md                      # Semi-Supervised HMM sequential features & data feed
```

---

## Installation & Usage

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Run End-to-End Evaluation Pipeline

Trains the Semi-Supervised HMM on labeled benign sessions, runs Unsupervised DBSCAN on the unlabeled feature pool, and prints the comparative JSON evaluation report across benign and CAPEv2 malware executions:

```bash
python3 main.py
```

### 3. Run Local Host Scanner Server (Windows)

Copy `.env.example` to `.env` and pick the model you want to run (`best` automatically benchmarks and picks the highest-F1 model, or choose `hmm` / `dbscan` directly):

```env
ARGUS_MODEL=best
```

Start the FastAPI server and call the single endpoint `GET /api/v1/scan` to extract live Sysmon and ETW logs directly from your Windows machine, run them through the Argus pipeline, and score every process with the configured model:

```bash
uvicorn server.server:app --host 0.0.0.0 --port 8000
```

Then trigger a scan:

```bash
curl http://localhost:8000/api/v1/scan
```

---

## Benchmark Results (`python3 main.py`)

Evaluated on **57 test process executions** (18 held-out benign executions + 39 malware process executions across 10 malware families):

| Metric | Semi-Supervised HMM | Unsupervised DBSCAN |
|---|---|---|
| **Precision** | **96.67%** | 93.10% |
| **Recall** | **74.36%** | 69.23% |
| **F1-Score** | **84.06%** | 79.41% |
| **False Positive Rate (FPR)** | **5.56%** (1/18) | 11.11% (2/18) |
| **Avg Latency per Process** | 0.78 ms | **0.41 ms** |

---

## Documentation

- **[`docs/architecture.md`](docs/architecture.md)** — Complete system architecture, data schemas, dual feature engineering branches, and detection workflows.
- **[`docs/HMM.md`](docs/HMM.md)** — Mathematical formulation and sequential token representation for the Semi-Supervised Categorical HMM.
- **[`docs/DBSCAN.md`](docs/DBSCAN.md)** — 54-D feature extraction and density-based outlier detection for Unsupervised DBSCAN.
- **[`docs/design.md`](docs/design.md)** — Concise pipeline summary and model paradigm comparison.
