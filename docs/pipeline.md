# Argus pipeline

## Prepare training traces

[Dataset preparation](../scripts/prepare_dataset.py) reads CAPEv2 reports or
compact Argus traces and writes labeled files to `dataset/data/benign/` and
`dataset/data/malware/`. WinMET supplies malware traces. Known-benign CAPEv2
reports can be supplied with their own labels.

[Benign capture](../scripts/capture_benign.py) records the Sysmon and ETW activity
of all observed Windows processes during a capture window by default. Run it
on a known-clean host. Usable process traces share one session ID and are saved
together in the benign folder. An optional executable limits capture to that
process and its observed descendants. Capture and live scans correlate process
start and termination events across collectors to distinguish PID reuse.
Ancestry depends on visible process creation telemetry.

The [event parser](../preprocessing/event_parser.py) maps CAPEv2 and Windows
telemetry to a common event schema. The
[process grouper](../preprocessing/process_grouper.py) sorts and deduplicates
events and groups them by session, PID, and process start. Compact training
traces retain ordered event types and basic process metadata.

## Fit, compare, and export

[Training](../scripts/train.py) splits benign traces by session into fitting,
calibration, selection, and evaluation groups. Both detectors fit on benign
behavior; the validation split chooses the exported model.

| Detector | Inputs | Anomaly decision |
|---|---|---|
| Categorical HMM | An ordered sequence of event types | The length-normalized sequence score exceeds the threshold calibrated on separate benign and malware traces by default. |
| DBSCAN | Normalized event rates and TF-IDF event pairs | The vector is farther than the configured radius from a learned core sample. |

Both models score the same held-out benign traces and malware reports.
[Model comparison](../evaluation/compare_models.py) computes their metrics.
Training exports the validation-selected detector with its fitted
preprocessing to `models/best_model.joblib` and reports its locked test metrics.

## Scan a Windows host

[main.py](../main.py) starts the local API and loads the exported artifact.
`POST /api/v1/scan` (or the deprecated `GET /api/v1/scan`) collects Sysmon and
ETW events, applies the shared normalization and process grouping, and scores
each usable trace with the loaded detector. `GET /health` reports service and
model readiness. The response includes collector status and ranked anomaly
scores.

See the [README](../README.md#run-argus) for commands and the
[production checklist](tasks.md) for release requirements.
