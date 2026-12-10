# Production readiness

## Current state

Offline data preparation, model comparison, export, and the local scan API
are implemented. Automated unit tests and CI now cover parsing, feature
building, both detectors, metrics, artifact round trips, the health endpoint,
and notebook output freshness. Live Windows capture and detection quality
remain unverified. The local WinMET collection supplies malware traces and has
no verified benign reports. There is no validated release model yet.

The API exposes `POST /api/v1/scan` (plus a deprecated `GET` form) and
`GET /health`; scans are serialized with a process-wide lock. The desktop app
uses `/health` for reachability and records scan history locally.

## Recently completed

- [x] Execute notebook 01 end-to-end and fix its trace-length variable bug.
- [x] Re-execute notebooks 02 and 03 so saved outputs match the checked-out data.
- [x] Add pytest coverage and a CI workflow that runs Ruff and pytest.
- [x] Add `/health`, scan locking, a POST scan endpoint, and file/registry ETW
  collection on the live path.
- [x] Persist scan history, honor the configured report folder, implement
  auto-scan, and paginate PDF exports.
- [x] Remove unconditional PyTorch from the base requirements and record the
  scikit-learn version used to export the artifact.
- [x] Select the exported model on a separate validation split instead of the
  locked test set.
- [x] Rebuild Figure 3.1, correct the Windows setup commands, and replace the
  unexplained 67/167 alarm count.

## Release checklist

- [ ] **Collect and document benign training data**

  Capture known-benign workloads across representative Windows versions,
  applications, machines, and collection configurations. Record provenance,
  workload, versions, and how the label was verified.
  **Done when** a versioned manifest can reproduce the dataset and the
  training, calibration, and test partitions each have suitable coverage.

- [ ] **Verify Windows telemetry and process attribution**

  Exercise Sysmon and ETW on supported Windows versions with the intended
  privileges. Check busy hosts, short-lived processes, PID reuse, child
  processes, and collector failures. Compare normalized sequences from live
  workloads with the coverage available in CAPEv2.
  **Done when** representative runs produce usable traces and the API reports
  missing or partial telemetry clearly.

- [ ] **Measure real detection quality**

  Keep related samples, repeated workloads, and host sessions together when
  splitting data. Evaluate on independent Windows workloads and held-out
  malware traces. Record precision, recall, false-positive rate, F1, latency,
  and per-family results. Agree on release thresholds before final evaluation.
  **Done when** a reproducible evaluation meets the agreed thresholds.

- [ ] **Control training and scan resource usage**

  Measure peak memory and runtime over the full training dataset. Bound
  report processing and account for DBSCAN memory growth. Load-test scan
  concurrency, logging, and disk use on a representative Windows host.
  **Done when** training and scanning meet documented memory, time, and disk
  budgets or fail cleanly with actionable errors.

- [ ] **Publish a reproducible model artifact**

  Record dataset and source revisions, preprocessing version, configuration,
  dependencies, evaluation metrics, and artifact digest. Restrict model
  loading to artifacts from a trusted release process because joblib loading
  can execute code. Verify replacement and rollback.
  **Done when** a fresh install can verify, load, and roll back a release model.

- [ ] **Automate regression checks**

  Cover report parsing, label preservation, capture scoping, feature
  compatibility, artifact round trips, and endpoint responses. Run Windows
  integration checks for real Sysmon and ETW collection.
  Unit/API tests now run on pull requests; Windows collector integration is
  still missing.
  **Done when** relevant checks run on pull requests and release builds.

- [ ] **Package and operate the Windows service**

  Publish supported Windows versions, installation steps, and collector
  privileges. Define configuration, startup, health checks, scan behavior,
  log retention, and upgrades. Keep the API on loopback by default and
  define access controls before enabling remote use.
  **Done when** a clean supported Windows machine can install, start, scan,
  upgrade, and recover using the documented steps.

- [ ] **Run a pilot and define alert handling**

  Test on a small group of representative hosts. Track collector failures,
  scan latency, false positives, and changes in alert rates. Document how
  operators review an anomaly and roll back a problematic release.
  **Done when** the pilot meets release thresholds and has an operational owner.
