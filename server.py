from collections import deque
from typing import Any
from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="Argus Telemetry Ingestion API", version="0.1.0")

EVENT_STORE: deque[dict[str, Any]] = deque(maxlen=10000)


class TelemetryEvent(BaseModel):
    record_id: int | None = None
    computer: str = Field(..., min_length=1)
    event_id: int = Field(..., ge=0)
    timestamp: str
    source: str = "sysmon"
    data: dict[str, Any] | list[Any] = Field(default_factory=dict)


class EventBatch(BaseModel):
    events: list[TelemetryEvent] = Field(..., min_length=1, max_length=1000)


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
