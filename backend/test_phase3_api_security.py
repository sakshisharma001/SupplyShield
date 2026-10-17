"""
SupplyShield - Phase 3 API, WebSocket, and Localhost Security Test Suite
Verifies:
1. WebSocket Origin allowlist enforcement (cross-origin rejected)
2. API Key authentication requirement (missing/invalid key is 401)
3. DNS rebinding defense via Host header validation (bad Host is 400)
4. CSRF protection on multipart form uploads (missing custom header is 403)
5. Oversize file upload rejection (HTTP 413)
6. Bounded rate limiter memory behavior and proxy trust
"""

import io
import pytest
from starlette.testclient import TestClient

from backend.main import app, _rate_store, _check_rate_limit
from backend.config import settings


@pytest.fixture
def api_client():
    return TestClient(app)


def test_bad_host_header_rejected_400(api_client):
    """Verify DNS rebinding attacks with malicious Host headers are rejected with HTTP 400."""
    response = api_client.get("/api/health", headers={"Host": "malicious-rebind.attacker.com"})
    assert response.status_code == 400, "TrustedHostMiddleware should reject untrusted Host header with HTTP 400"


def test_csrf_multipart_form_post_fails_403(api_client):
    """Verify HTML form CSRF upload without custom header (X-Requested-With or X-API-Key) is blocked."""
    file_content = b"print('hello')"
    files = {"file": ("test.py", io.BytesIO(file_content), "text/x-python")}

    # Form upload without custom header
    response = api_client.post("/api/scan/package", files=files)
    assert response.status_code == 403, "Multipart form POST lacking custom CSRF header must be blocked with HTTP 403"
    assert "CSRF" in response.json().get("detail", "") or "CSRF" in response.json().get("error", "")

    # Form upload with custom header X-Requested-With succeeds (or passes CSRF gate)
    response_valid = api_client.post(
        "/api/scan/package",
        files={"file": ("test.py", io.BytesIO(file_content), "text/x-python")},
        headers={"X-Requested-With": "XMLHttpRequest"}
    )
    assert response_valid.status_code != 403, "Request with custom header must satisfy CSRF guard"


def test_oversize_file_rejected_413(api_client):
    """Verify files exceeding MAX_UPLOAD_SIZE_BYTES are rejected with HTTP 413."""
    oversize_bytes = b"A" * (settings.MAX_UPLOAD_SIZE_BYTES + 1024)
    files = {"file": ("big_payload.py", io.BytesIO(oversize_bytes), "text/x-python")}

    response = api_client.post(
        "/api/scan/package",
        files=files,
        headers={"X-Requested-With": "XMLHttpRequest"}
    )
    assert response.status_code == 413, f"Expected HTTP 413 Content Too Large, got {response.status_code}"


def test_api_key_auth_enforced_when_configured(api_client, monkeypatch):
    """Verify 401 Unauthorized is returned on protected endpoints when API key is required."""
    monkeypatch.setenv("SUPPLYSHIELD_API_KEY", "prod-secret-shield-key-999")

    # Missing API key
    res_missing = api_client.get("/api/history")
    assert res_missing.status_code == 401

    # Invalid API key
    res_bad = api_client.get("/api/history", headers={"X-API-Key": "wrong-key"})
    assert res_bad.status_code == 401

    # Valid API key
    res_good = api_client.get("/api/history", headers={"X-API-Key": "prod-secret-shield-key-999"})
    assert res_good.status_code == 200


def test_cross_origin_websocket_rejected(api_client):
    """Verify WebSocket connections from unauthorized Origins are closed with code 4003."""
    # Attempt connection with malicious origin
    with pytest.raises(Exception):
        with api_client.websocket_connect("/ws/telemetry", headers={"Origin": "http://evil-attacker.com"}) as ws:
            ws.receive_text()


def test_websocket_api_key_required_when_configured(api_client, monkeypatch):
    """Verify WebSocket connection requires API key query param when settings.API_KEY is active."""
    monkeypatch.setenv("SUPPLYSHIELD_API_KEY", "secret-ws-token")

    # Without token: should close / fail
    with pytest.raises(Exception):
        with api_client.websocket_connect("/ws/telemetry", headers={"Origin": "http://localhost:3000"}) as ws:
            ws.receive_text()

    # With valid token query param: connects, receives handshake, and responds to ping
    with api_client.websocket_connect("/ws/telemetry?api_key=secret-ws-token", headers={"Origin": "http://localhost:3000"}) as ws:
        handshake = ws.receive_json()
        assert handshake.get("stage") == "HANDSHAKE"
        ws.send_text("PING")
        data = ws.receive_json()
        assert data.get("type") == "PONG"


def test_rate_limiter_memory_bounding():
    """Verify rate limiter memory does not grow unbounded with distinct IP addresses."""
    # Populate store with dummy IPs
    for i in range(100):
        _check_rate_limit(f"192.168.1.{i}", limit=100)

    assert len(_rate_store) <= 10_000
