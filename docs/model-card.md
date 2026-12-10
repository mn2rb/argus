# Reference model artifact

`models/best_model.joblib` is the reference artifact used by the local scanner
and the desktop application. It is a development artifact, not a validated
release model.

| Field | Value |
|---|---|
| Selected detector | `dbscan` |
| Selection rule | Highest validation F1 |
| Validation F1 | HMM `0.9732`, DBSCAN `0.9958` |
| Locked test F1 | HMM `0.9801`, DBSCAN `0.9962` |
| Locked test recall | HMM `96.55%`, DBSCAN `99.33%` |
| Locked test FPR | HMM `12.92%`, DBSCAN `2.33%` |
| Trained at | `2026-12-10T18:57:10Z` |
| Artifact format | 2 |
| Training scikit-learn | 1.6.1 |
| DBSCAN parameters | `eps=3.5`, `min_samples=3` |
| DBSCAN core samples | 7,854 |
| Feature width | 46 |

## Data partitions

The trainer uses four disjoint partitions. Benign sessions and malware reports
are kept intact, and the test partition is never used for model selection.

| Partition | Benign | Malware |
|---|---:|---:|
| Fit | 5,689 traces / 44 sessions | — |
| Calibration | 2,370 traces / 22 sessions | 21,569 traces / 691 reports |
| Selection | 2,358 traces / 22 sessions | 23,795 traces / 691 reports |
| Locked test | 2,407 traces / 22 sessions | 66,872 traces / 2,072 reports |

The artifact records the benign and malware session fingerprints and the split
counts. The HMM search considered `K=2,4,6`; it selected `K=6`. DBSCAN won the
validation comparison and was exported.

The report and paper notebook tables are fixed-configuration, three-way
notebook evaluations; they are intentionally not the same split as this trainer
run. Use the numbers above for the shipped artifact and the notebook tables for
the fixed-configuration comparison.

The artifact does not establish deployable accuracy. The report and
`docs/tasks.md` describe the remaining validation, data-diversity, and
false-positive work required before production use.
