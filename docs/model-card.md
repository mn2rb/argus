# Reference model artifact

`models/best_model.joblib` is a reference artifact used by the local scanner and
the desktop application. It is not a validated release model.

| Field | Value |
|---|---|
| Selected detector | `dbscan` |
| Selection rule | Highest held-out F1 |
| Recorded benchmark F1 | HMM `0.9803`, DBSCAN `0.9967` |
| Trained at | `2026-12-09T14:12:18Z` |
| Artifact format | 2 |
| DBSCAN parameters | `eps=3.5`, `min_samples=3` |
| DBSCAN core samples | 10,240 |
| Feature width | 46 |
| Training scikit-learn | 1.7.2 |

The artifact was exported before the current metadata fields
(`sklearn_version`, corpus fingerprints) were added. Loading it with a
different scikit-learn minor version prints an `InconsistentVersionWarning`;
re-export the model with `python -m scripts.train` for a reproducible artifact.

The reference artifact does not establish deployable accuracy. The report and
`docs/tasks.md` describe the remaining validation, data-diversity, and
false-positive work required before production use.
