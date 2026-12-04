"""Argus Host Scanner API.

Exposes a single on-demand endpoint (``GET /api/v1/scan``) that extracts live
Sysmon and ETW logs directly from the local Windows host, runs them through the
Argus normalization and process-grouping pipeline, and scores every process
execution with the frozen Semi-Supervised Categorical HMM model.
"""

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query

from server.ml_service import ArgusHMMService, train_hmm_service

SERVICE: ArgusHMMService | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Train and freeze the Semi-Supervised HMM once at startup."""
    global SERVICE
    SERVICE = train_hmm_service()
    yield


app = FastAPI(
    title="Argus Local Host Malware & Anomaly Scanner API",
    version="0.2.0",
    lifespan=lifespan,
)


def _service() -> ArgusHMMService:
    if SERVICE is None:
        raise HTTPException(status_code=503, detail="HMM model is not initialized yet.")
    return SERVICE


@app.get("/api/v1/scan")
def scan_local_host(
    max_events: int = Query(1000, ge=10, le=10000, description="Maximum recent raw events to extract per collector."),
    min_events: int = Query(3, ge=1, le=100, description="Minimum events required for a process trace to be scored."),
    max_events_per_process: int = Query(2000, ge=10, le=10000, description="Maximum events kept per process execution."),
    etw_capture_seconds: float = Query(2.0, ge=0.5, le=10.0, description="Duration (seconds) for live kernel ETW capture."),
):
    """Extract live Sysmon + ETW logs from this computer, run the pipeline, and score with the Semi-Supervised HMM."""
    return _service().scan_local_machine(
        max_events=max_events,
        min_events=min_events,
        max_events_per_process=max_events_per_process,
        etw_capture_seconds=etw_capture_seconds,
    )
