# Argus Architecture

## Pipeline

```text
[Sysmon Agent] ──HTTP POST──> [FastAPI Ingestion] ──> [Feature Extractor] ──> [DBSCAN] ──> [HMM]
```

## Components

1. **Agent (`agent.py`)**
   - Queries `Microsoft-Windows-Sysmon/Operational` via Windows Eventing (`EvtQuery` / `EvtRender`).
   - Tracks `EventRecordID` to tail live events without duplicates.
   - Buffers and sends batches (`BATCH_SIZE = 100`) to the ingestion API.

2. **Ingestion Server (`server.py`)**
   - Endpoint: `POST /api/v1/telemetry/events`.
   - Validates payloads (`TelemetryEvent`, `EventBatch`) and buffers events for downstream analysis.

3. **Detection Engine**
   - **DBSCAN**: Clusters normalized telemetry vectors; flags low-density noise points (`label = -1`) as anomalous events.
   - **HMM**: Models sequential observables across time to infer latent MITRE ATT&CK / kill-chain stages.

## Target Sysmon Event IDs

| Event ID | Type | Key Fields |
|---|---|---|
| 1 | Process Create | `Image`, `CommandLine`, `ParentImage`, `User` |
| 3 | Network Connect | `Image`, `DestinationIp`, `DestinationPort` |
| 7 | Image Loaded | `Image`, `ImageLoaded`, `Signed` |
| 8 | CreateRemoteThread | `SourceImage`, `TargetImage`, `StartAddress` |
| 10 | ProcessAccess | `SourceImage`, `TargetImage`, `GrantedAccess` |
| 11 | FileCreate | `Image`, `TargetFilename` |
| 12/13 | Registry Event | `Image`, `TargetObject`, `Details` |
| 22 | DNS Query | `Image`, `QueryName`, `QueryResults` |
