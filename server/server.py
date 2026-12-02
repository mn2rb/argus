from collections import deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field

from server.ml_service import (
    ArgusModels,
    instances_from_cape,
    instances_from_events,
    instances_from_events_jsonl,
    train_models,
)

app = FastAPI(title="Argus Telemetry Ingestion API", version="0.1.0")

EVENT_STORE: deque[dict[str, Any]] = deque(maxlen=10000)

# Frozen trained models, built ONCE at startup from TRAINING data only.
MODELS: ArgusModels | None = None


class TelemetryEvent(BaseModel):
    record_id: int | None = None
    computer: str = Field(..., min_length=1)
    event_id: int = Field(..., ge=0)
    timestamp: str
    source: str = "sysmon"
    data: dict[str, Any] | list[Any] = Field(default_factory=dict)


class EventBatch(BaseModel):
    events: list[TelemetryEvent] = Field(..., min_length=1, max_length=1000)


# ---------- request bodies ----------
class PredictCapeRequest(BaseModel):
    """CAPEv2 sandbox report for INFERENCE ONLY. Never used for training."""
    report: dict[str, Any]
    sample_id: str = "user_sample"
    include_hmm: bool = True
    include_dbscan: bool = True
    min_events: int = Field(3, ge=1)
    max_events: int = Field(2000, ge=1)


class PredictEventsRequest(BaseModel):
    """Already-normalized Argus 25-field events for INFERENCE ONLY."""
    events: list[dict[str, Any]] = Field(..., min_length=1)
    include_hmm: bool = True
    include_dbscan: bool = True
    min_events: int = Field(3, ge=1)
    max_events: int = Field(2000, ge=1)


@app.on_event("startup")
def startup() -> None:
    """Train ONCE on training data. User-submitted samples never touch this."""
    global MODELS
    MODELS = train_models()


def _models() -> ArgusModels:
    if MODELS is None:
        raise HTTPException(status_code=503, detail="Models not trained yet.")
    return MODELS


# ---------- existing telemetry endpoints ----------
@app.post("/api/v1/telemetry/events")
async def receive_events(batch: EventBatch):
    for event in batch.events:
        payload = event.model_dump()
        EVENT_STORE.append(payload)
        print(
            f"[{event.timestamp}] host={event.computer} "
            f"event_id={event.event_id} record_id={event.record_id}"
        )

    return {
        "received": len(batch.events),
        "buffered": len(EVENT_STORE),
        "status": "success",
    }


@app.get("/api/v1/telemetry/events")
async def list_events(limit: int = 100):
    items = list(EVENT_STORE)[-max(1, min(limit, 1000)):]
    return {"count": len(items), "events": items}


# ---------- INFERENCE-ONLY prediction endpoints (nothing here trains) ----------
@app.post("/api/v1/predict/cape")
async def predict_cape(req: PredictCapeRequest):
    """CAPEv2 report -> group -> score with FROZEN models. Sample is never used for training."""
    models = _models()
    instances = instances_from_cape(
        req.report,
        sample_id=req.sample_id,
        min_events=req.min_events,
        max_events=req.max_events,
    )
    result = models.predict_instances(
        instances,
        include_hmm=req.include_hmm,
        include_dbscan=req.include_dbscan,
    )
    result["source"] = "capev2"
    result["sample_id"] = req.sample_id
    return result


@app.post("/api/v1/predict/events")
async def predict_events(req: PredictEventsRequest):
    """Normalized 25-field events -> group -> score with FROZEN models. Never used for training."""
    models = _models()
    instances = instances_from_events(
        req.events,
        min_events=req.min_events,
        max_events=req.max_events,
    )
    result = models.predict_instances(
        instances,
        include_hmm=req.include_hmm,
        include_dbscan=req.include_dbscan,
    )
    result["source"] = "normalized_events"
    return result


@app.post("/api/v1/predict/events/jsonl")
async def predict_events_jsonl(
    file: UploadFile = File(...),
    include_hmm: bool = Query(True),
    include_dbscan: bool = Query(True),
    min_events: int = Query(3, ge=1),
    max_events: int = Query(2000, ge=1),
):
    """Upload a .jsonl of normalized events -> group -> score. Never used for training."""
    models = _models()
    raw = (await file.read()).decode("utf-8")
    instances = instances_from_events_jsonl(
        raw, min_events=min_events, max_events=max_events
    )
    result = models.predict_instances(
        instances, include_hmm=include_hmm, include_dbscan=include_dbscan
    )
    result["source"] = "jsonl_upload"
    result["filename"] = file.filename
    return result


@app.post("/api/v1/predict/cape/upload")
async def predict_cape_upload(
    file: UploadFile = File(...),
    sample_id: str = Query("user_sample"),
    include_hmm: bool = Query(True),
    include_dbscan: bool = Query(True),
    min_events: int = Query(3, ge=1),
    max_events: int = Query(2000, ge=1),
):
    """Upload a CAPEv2 .json report -> group -> score. Never used for training."""
    import json

    models = _models()
    raw = await file.read()
    try:
        report = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid CAPEv2 JSON: {exc}") from exc

    instances = instances_from_cape(
        report, sample_id=sample_id, min_events=min_events, max_events=max_events
    )
    result = models.predict_instances(
        instances, include_hmm=include_hmm, include_dbscan=include_dbscan
    )
    result["source"] = "capev2_upload"
    result["sample_id"] = sample_id
    result["filename"] = file.filename
    return result
