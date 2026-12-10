import pytest

import server.server as server


def test_health_reports_service_state(monkeypatch):
    monkeypatch.setattr(server, "SERVICE", None)
    body = server.health()

    assert body["status"] == "ok"
    assert body["model_loaded"] is False
    assert body["model"] is None


def test_health_endpoint_is_available(monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.setattr(server, "SERVICE", None)
    client = TestClient(server.app)
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_scan_returns_503_when_model_is_not_loaded(monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.setattr(server, "SERVICE", None)
    client = TestClient(server.app)
    response = client.post("/api/v1/scan")

    assert response.status_code == 503


def test_concurrent_scan_returns_409():
    from fastapi.testclient import TestClient

    client = TestClient(server.app)
    server.SCAN_LOCK.acquire()
    try:
        response = client.post("/api/v1/scan")
        assert response.status_code == 409
    finally:
        server.SCAN_LOCK.release()


def test_service_raises_when_model_not_loaded(monkeypatch):
    monkeypatch.setattr(server, "SERVICE", None)

    with pytest.raises(server.HTTPException) as error:
        server._service()

    assert error.value.status_code == 503
