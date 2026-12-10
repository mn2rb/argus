"""Argus Host Scanner API.

Exposes a small local API:

* ``GET /health`` reports that the service is running and whether the model is loaded.
* ``POST /api/v1/scan`` (preferred) and ``GET /api/v1/scan`` extract live Sysmon
  and ETW logs directly from the local Windows host, run them through the Argus
  normalization and process-grouping pipeline, and score every process execution
  with the model exported by offline training.

Only one scan runs at a time; a concurrent request receives HTTP 409.
"""

from contextlib import asynccontextmanager
import logging
import threading

from fastapi import FastAPI, HTTPException, Query

from server.ml_service import ArgusScannerService, load_scanner_service

logger = logging.getLogger(__name__)

SERVICE: ArgusScannerService | None = None
SCAN_LOCK = threading.Lock()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Load the model exported by offline training."""
    global SERVICE
    SERVICE = load_scanner_service()
    yield


app = FastAPI(
    title="Argus Local Host Malware & Anomaly Scanner API",
    version="0.3.0",
    lifespan=lifespan,
)


def _service() -> ArgusScannerService:
    if SERVICE is None:
        raise HTTPException(status_code=503, detail="Scanner model is not initialized yet.")
    return SERVICE


@app.get("/health")
def health() -> dict[str, object]:
    """Liveness/readiness endpoint used by the desktop client and operators."""
    return {
        "status": "ok",
        "model_loaded": SERVICE is not None,
        "model": SERVICE.selected_model if SERVICE is not None else None,
        "artifact_path": SERVICE.model_path if SERVICE is not None else None,
    }


def _run_scan(
    max_events: int,
    min_events: int,
    max_events_per_process: int,
    etw_capture_seconds: float,
    include_file_registry: bool,
) -> dict:
    if not SCAN_LOCK.acquire(blocking=False):
        raise HTTPException(
            status_code=409,
            detail="A scan is already running. Wait for it to finish and retry.",
        )
    try:
        logger.info(
            "Scan started | max_events=%d min_events=%d max_events_per_process=%d "
            "etw_capture_seconds=%.1f include_file_registry=%s",
            max_events,
            min_events,
            max_events_per_process,
            etw_capture_seconds,
            include_file_registry,
        )
        result = _service().scan_local_machine(
            max_events=max_events,
            min_events=min_events,
            max_events_per_process=max_events_per_process,
            etw_capture_seconds=etw_capture_seconds,
            include_file_registry=include_file_registry,
        )
        logger.info(
            "Scan finished | raw=%s normalized=%s grouped=%s flagged=%s",
            result.get("pipeline", {}).get("raw_events_read"),
            result.get("pipeline", {}).get("normalized_events"),
            result.get("pipeline", {}).get("processes_grouped"),
            result.get("summary", {}).get("anomalous_processes"),
        )
        return result
    finally:
        SCAN_LOCK.release()


@app.post("/api/v1/scan")
def scan_local_host_post(
    max_events: int = Query(1000, ge=10, le=10000, description="Maximum recent raw events to extract per collector."),
    min_events: int = Query(3, ge=1, le=100, description="Minimum events required for a process trace to be scored."),
    max_events_per_process: int = Query(2000, ge=10, le=10000, description="Maximum events kept per process execution."),
    etw_capture_seconds: float = Query(2.0, ge=0.5, le=10.0, description="Duration (seconds) for live kernel ETW capture."),
    include_file_registry: bool = Query(True, description="Capture kernel file and registry ETW providers (requires Administrator)."),
):
    """Extract live telemetry from this computer, run the pipeline, and score with the configured model."""
    return _run_scan(
        max_events,
        min_events,
        max_events_per_process,
        etw_capture_seconds,
        include_file_registry,
    )


@app.get("/api/v1/scan", deprecated=True)
def scan_local_host_get(
    max_events: int = Query(1000, ge=10, le=10000, description="Maximum recent raw events to extract per collector."),
    min_events: int = Query(3, ge=1, le=100, description="Minimum events required for a process trace to be scored."),
    max_events_per_process: int = Query(2000, ge=10, le=10000, description="Maximum events kept per process execution."),
    etw_capture_seconds: float = Query(2.0, ge=0.5, le=10.0, description="Duration (seconds) for live kernel ETW capture."),
    include_file_registry: bool = Query(True, description="Capture kernel file and registry ETW providers (requires Administrator)."),
):
    """Deprecated GET form of the scan endpoint retained for older clients."""
    return _run_scan(
        max_events,
        min_events,
        max_events_per_process,
        etw_capture_seconds,
        include_file_registry,
    )
