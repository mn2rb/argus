<p align="center">
  <img src="docs/logo.png" alt="Argus Logo" width="280" />
</p>

# Argus: Windows Malware Detection with Semi-Supervised HMM and Unsupervised DBSCAN

Process-level Windows anomaly detection comparing a **Semi-Supervised Categorical HMM** against an **Unsupervised DBSCAN** model on a shared process-instance telemetry pipeline.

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
│   └── server.py                   # Optional FastAPI telemetry ingestion server
└── docs/
    ├── logo.png                    # Argus project logo (transparent background)
    ├── design.md                   # Architecture & Semi-Supervised vs Unsupervised comparison
    ├── DBSCAN.md                   # Unsupervised DBSCAN 54-D features & data feed
    └── HMM.md                      # Semi-Supervised HMM sequential features & data feed
```

## How the Two Models Differ in Supervision, Features, and Data Feed

| Model | Paradigm | Features & Data Fed |
|---|---|---|
| **HMM (`docs/HMM.md`)** | **Semi-Supervised** | Fed **labeled benign** variable-length ordered categorical sequences $O = [e_1, \dots, e_T]$ (`event_type` IDs `1..13`) with trace `lengths`. Calibrates threshold $\tau$ on labeled benign validation sequences and flags test sequences with $-\frac{1}{T}\log P(O \mid \lambda_{\text{benign}}) > \tau$. |
| **DBSCAN (`docs/DBSCAN.md`)** | **Unsupervised** | Fed **unlabeled** fixed-length 54-D scaled numerical vectors per process execution (11 normalized event rates + 35 TF-IDF transition bigrams + 8 process-context features). Uses no labels; isolates sparse density outliers (`label = -1`). |

## Installation & Running

```bash
pip install -r requirements.txt
python3 main.py
```
