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
  <a href="docs/design.md">Pipeline Design</a> •
  <a href="https://www.mn2rb.me/research/argus-ieee-paper">Research Paper</a>
</p>

---

## Overview

The Argus workflow starts with data collection and preparation. [`prepare_dataset.py`](scripts/prepare_dataset.py) organizes
existing reports, and [`capture_benign.py`](scripts/capture_benign.py) adds known-benign
Windows runs to the same training folders. [`train.py`](scripts/train.py) compares and
exports the detectors. [`main.py`](main.py) starts the scanner and loads the
exported model when the server starts.

**Argus** is a host-based Windows anomaly and malware detection pipeline that ingests process telemetry from **Sysmon**, **ETW**, and **CAPEv2** sandbox reports, normalizes events into a unified schema, groups them into isolated process execution instances `(session_id, source_pid, process_start_time)`, and benchmarks two distinct machine learning paradigms side by side:

1. **Semi-Supervised Categorical HMM (`models/hmm_model.py`)**: Trained exclusively on **labeled benign** sequential event streams using Baum-Welch EM with an anomaly threshold calibrated on separate labeled benign and malware reports.
2. **Unsupervised DBSCAN (`models/dbscan_model.py`)**: Clusters **unlabeled** numerical behavioral vectors (`StandardScaler` + event frequency rates + TF-IDF transition bigrams) and isolates low-density outliers (`label = -1`) without using ground-truth labels.

---

## Run Argus

### 1. Install dependencies

Run the commands in this guide from the repository root.

```bash
python -m pip install -r requirements.txt
```

PyTorch is only needed for `--cuda` training and is not in the base
requirements. Install a CUDA-enabled wheel for your machine from the
[PyTorch installation selector](https://pytorch.org/get-started/locally/), then
use `requirements-cuda.txt` (which includes the base requirements):

```bash
python -m pip install -r requirements-cuda.txt
```

### 2. Prepare training data

The malware traces used for offline training and evaluation come from
[WinMET Volume 2](https://zenodo.org/records/16414116/files/WinMET_volume_2.7z?download=1),
a collection of Windows malware execution reports generated with the CAPE sandbox.
The dataset was published by Raducu, Villagrasa-Labrador, Rodríguez, and Álvarez
on [Zenodo](https://doi.org/10.5281/zenodo.12647555).

Place the downloaded WinMET reports in `dataset/` and prepare its training split.

```bash
python -m scripts.prepare_dataset --winmet
```

The script writes compact files under `dataset/data/malware/` and
`dataset/data/benign/`. It creates both folders, preserves the source reports,
and prints the number of reports in each class. WinMET supplies malware reports.
For another dataset, omit `--winmet`. The script uses explicit binary labels
and malware family metadata. You can also pass `--labels labels.json`, a JSON
object mapping report filenames without their extensions to `"benign"` or
`"malware"`. For a separate benign collection, use
`--source path/to/reports --output dataset/data --labels labels.json`.

#### Compact raw CAPEv2 reports

```bash
python -m scripts.train --compact dataset
python -m scripts.train --compact dataset --delete-originals
```

Run the first command to inspect the compact files. The second command can
reclaim disk space by deleting each raw JSON only after its replacement has
been written and verified. Keep the source archive if you may need to extract
new features later. Compaction retains ordered event types and basic process
metadata. It discards details such as API arguments and keeps the first 2,000
cleaned events per process. Training reads both formats and prefers the raw
report when both versions of a file exist.

Use `--compact path/to/benign/reports` separately for verified benign CAPEv2 reports.
The WinMET reports in `dataset/` remain malware data.

#### Capture benign runs on Windows

With Sysmon configured, run the capture command on a known-clean Windows
host and use your normal applications during the recording window. Live kernel
ETW requires an Administrator terminal.

```powershell
python -m scripts.capture_benign
```

The command records for 15 minutes by default. Use `--seconds` for a
shorter capture. It saves the observed process traces in one session file in `dataset/data/benign/`. Capture coverage depends on
your Windows logging configuration and event limits. To target one executable
and its observed descendants instead, pass its path and arguments after `--`.
Collect at least four usable sessions across different applications and normal
workloads. Copy the benign folder to the training machine if needed.

### 3. Train and export the model

Training requires at least four usable benign report sessions for fitting,
calibration, selection, and evaluation, plus at least three usable malware
reports (two when using `--hmm-percentile`). Pass `--benign-dir` or
`--malware-dir` to override the prepared folder locations.

Before publishing results, record the exact local snapshot:

```bash
python -m scripts.manifest_dataset --output dataset/manifest.json
```

The manifest stores report IDs, file hashes, and usable trace/event counts so
the report and notebooks can be tied to a reproducible corpus even though the
raw telemetry is not committed to Git.

```bash
python -m scripts.train
```

Both models are evaluated on the same held-out benign and malware traces. By
default, the HMM fits benign sequences and uses separate benign and malware
reports to choose a threshold that maximizes balanced accuracy. Use
`--hmm-percentile 95` for benign-only threshold calibration. DBSCAN fits on
the benign reference pool without passing labels to the clustering algorithm.
Training selects the detector with the highest validation F1, exports it to
`models/best_model.joblib`, and reports its locked test metrics.
Set `ARGUS_MODEL_PATH` in `.env` to configure the artifact location.

On a machine with an NVIDIA GPU, install the CUDA-enabled PyTorch build for
that machine in the Argus environment using the [PyTorch installation selector](https://pytorch.org/get-started/locally/).
PyTorch is optional and is not installed with the base requirements. Then run:

```bash
python -m scripts.train --cuda
```

The flag runs HMM fitting and DBSCAN radius-neighbor calculations on the
GPU. Feature preparation, DBSCAN cluster assignment, calibration, and
evaluation run on the CPU. Exported artifacts load on the CPU scanner
without PyTorch. To enable the same training path in either model notebook,
set `USE_CUDA = True` in its setup cell.

### 4. Start the Windows scanner

For a complete Windows workstation setup (Sysmon, `pywin32`, Python, model, and
the desktop app), see Section 7.1 of
[`docs/argus-project-report.pdf`](docs/argus-project-report.pdf). The supplied
Sysmon configuration is [`configs/sysmon-argus.xml`](configs/sysmon-argus.xml).

Copy the exported artifact to the Windows machine and run:

```bash
python main.py
curl http://127.0.0.1:8000/health
curl -X POST http://127.0.0.1:8000/api/v1/scan
```

The legacy `GET /api/v1/scan` form is still accepted for older clients but is
deprecated. Only one scan runs at a time; a concurrent request returns HTTP 409.
The service binds to loopback by default.

The same artifact can be copied to multiple Windows hosts. Both detectors score the
normalized event behavior of each process, independent of its executable name or
local identifiers. The server loads the artifact at startup. Each scan collects local Sysmon
and ETW events, applies the same process-trace cleanup used during training,
and returns ranked anomaly scores as JSON.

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
    Variable-length ordered integer tokens        Fixed-length scaled event vector
    O = [o_1, o_2, ..., o_T] + lengths            11 Event Rates + up to 35 TF-IDF Bigrams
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
| **Data Shape Fed** | Variable-length ordered 1-D token sequence `O = [o_1, ..., o_T]` + `lengths` | Fixed-length 2-D numeric matrix `X` with one row per process |
| **Features Used** | Categorical `event_type` IDs (`1..13`) in exact temporal order | 11 normalized event rates + up to 35 TF-IDF transition bigrams |
| **Anomaly Score** | Length-normalized negative log-likelihood: `-log P(O \| λ_benign) / T` | Minimum Euclidean distance to discovered core samples |
| **Decision Rule** | `score > τ` (where `τ` is the 95th percentile on labeled benign validation) | Density outlier `cluster_label == -1` (distance `> eps`) |

---

## Contributor Map

| File | What it does and where to help |
|---|---|
| [`train.py`](scripts/train.py) | Loads CAPEv2 reports and compact traces, splits benign traces by session, compares detectors, selects the detector on a validation split, exports it, and reports locked test metrics. Improve dataset coverage, split reproducibility, or experiment reporting here. |
| [`prepare_dataset.py`](scripts/prepare_dataset.py) | Builds the compact benign and malware training folders from CAPEv2 labels or an explicit label manifest. |
| [`capture_benign.py`](scripts/capture_benign.py) | Records Windows process activity from Sysmon and ETW for benign training. |
| [`main.py`](main.py) | Starts the local server on port 8000. Change how the service runs here. |
| [`server/server.py`](server/server.py) | Defines scan parameters, health, scan locking, and the POST/GET scan endpoints. Change API behavior here. |
| [`server/ml_service.py`](server/ml_service.py) | Loads the artifact, calls the collectors, scores processed traces, and formats the response. Improve error handling or scan reporting here. |
| [`collection/sysmon_collector.py`](collection/sysmon_collector.py) | Reads the Windows Sysmon event channel. Improve event coverage and collection diagnostics here. |
| [`collection/etw_collector.py`](collection/etw_collector.py) | Captures and reads Windows ETW events. Improve provider coverage and capture reliability here. |
| [`preprocessing/event_parser.py`](preprocessing/event_parser.py) | Maps CAPEv2, Sysmon, and ETW records to a common event vocabulary. Add or correct mappings using representative records from both training and live sources. |
| [`preprocessing/process_grouper.py`](preprocessing/process_grouper.py) | Filters malformed and duplicate events, orders them, and groups them into bounded process traces. Check both training and live behavior when changing this. |
| [`preprocessing/hmm_sequences.py`](preprocessing/hmm_sequences.py) | Converts ordered events to integer tokens for the HMM. Retrain after vocabulary changes. |
| [`preprocessing/dbscan_features.py`](preprocessing/dbscan_features.py) | Fits and applies normalized event rates, TF-IDF event pairs, and scaling. Keep feature changes independent of host identifiers and retrain after changes. |
| [`models/hmm_model.py`](models/hmm_model.py) and [`detection/hmm_detector.py`](detection/hmm_detector.py) | Learn benign event sequences, calibrate the anomaly threshold, and score new traces. |
| [`models/dbscan_model.py`](models/dbscan_model.py) and [`detection/dbscan_detector.py`](detection/dbscan_detector.py) | Learn dense reference clusters and score new traces by distance to a core sample. |
| [`evaluation/compare_models.py`](evaluation/compare_models.py) and [`evaluation/metrics.py`](evaluation/metrics.py) | Set the model parameters and compute precision, recall, F1, false-positive rate, latency, and per-family results. Compare changes on the same held-out reports. |
| [`models/model_io.py`](models/model_io.py) | Saves and loads the versioned `.joblib` artifact. Update the format version for incompatible changes. |
| [`scripts/manifest_dataset.py`](scripts/manifest_dataset.py) | Writes a hash/count manifest for the local training corpus so report and notebook results can be tied to a reproducible snapshot. |
| [`tests/`](tests) | Pytest coverage for parsing, grouping, features, detectors, metrics, artifact I/O, the API health endpoint, and notebook output freshness. |
| [`.env.example`](.env.example), [`requirements.txt`](requirements.txt), [`requirements-cuda.txt`](requirements-cuda.txt), [`requirements-dev.txt`](requirements-dev.txt), and [`.gitignore`](.gitignore) | Document the artifact path, declare base/CUDA/development dependencies, and exclude local data and artifacts from Git. |

## How to Help With Training

1. **Contribute known-benign traces.** Use `capture_benign.py` on Windows or prepare labeled CAPEv2 reports with `prepare_dataset.py`. Collect independent runs across applications, workloads, and Windows versions. Record the capture conditions and how the benign label was verified.
2. **Run a comparison.** Use the same report set and splits for the baseline and your change. Include the command, report or session counts, F1, false-positive rate, latency, and any per-family regressions in your pull request. Keep repeated runs of the same sample together when revising the split strategy.
3. **Validate on Windows.** Load the exported model and scan normal workloads on different hosts. Report collector status, missing event types, and false positives with a sanitized example. CAPEv2 and live telemetry can observe different events for the same workload.
4. **Share source changes and aggregate results.** Keep raw reports, host logs, and exported models out of Git. Share a small sanitized example when it helps reproduce a parsing or scoring issue.

## Documentation

- [Pipeline guide](docs/pipeline.md) follows the training and live-scan data flows.
- [Reference model card](docs/model-card.md) records the shipped artifact and its limitations.
- [Production readiness checklist](docs/tasks.md) tracks release gaps and completion criteria.
- **[`docs/architecture.md`](docs/architecture.md)** — Complete system architecture, data schemas, dual feature engineering branches, and detection workflows.
- **[`docs/HMM.md`](docs/HMM.md)** — Mathematical formulation and sequential token representation for the Semi-Supervised Categorical HMM.
- **[`docs/DBSCAN.md`](docs/DBSCAN.md)** — Behavioral feature extraction and density-based outlier detection for Unsupervised DBSCAN.
- **[`docs/design.md`](docs/design.md)** — Concise pipeline summary and model paradigm comparison.

## GitHub Actions

The CI workflow runs `ruff check .` and `python -m pytest -q` on pull requests
and pushes to `master`. Install the development dependencies locally with:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The paper is not built in CI. Compile it locally from the repository root:

```bash
tectonic docs/argus-ieee-paper.tex
```

or, with a TeX distribution installed:

```bash
latexmk -pdf docs/argus-ieee-paper.tex
```
