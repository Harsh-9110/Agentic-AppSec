import hashlib
import hmac
import json
import time

import pytest
from fastapi.testclient import TestClient

from app.api.application import create_app
from app.config import Settings
from app.schemas.jobs import ScanJob
from app.schemas.scanning import ScanReport


async def fake_scan(job: ScanJob) -> ScanReport:
    return ScanReport(scan_id=job.scan_id, trace_id=job.trace_id, changed_files=[], results=[])


def webhook_body(action: str = "opened", repository: str = "example/demo") -> bytes:
    return json.dumps({
        "action": action, "number": 17, "repository": {"full_name": repository},
        "pull_request": {"head": {"sha": "a" * 40}},
    }).encode()


def headers(settings: Settings, body: bytes, event: str = "pull_request") -> dict[str, str]:
    signature = hmac.new(settings.webhook_secret.get_secret_value().encode(), body, hashlib.sha256)
    return {"X-Hub-Signature-256": "sha256=" + signature.hexdigest(), "X-GitHub-Event": event}


def bearer(settings: Settings) -> dict[str, str]:
    return {"Authorization": "Bearer " + settings.api_token.get_secret_value()}


def test_health(settings: Settings):
    with TestClient(create_app(settings, fake_scan)) as client:
        assert client.get("/healthz").json() == {"status": "ok", "phase": "6"}


@pytest.mark.parametrize("signature", [None, "sha256=bad", "sha1=bad"])
def test_invalid_webhook_signature(settings: Settings, signature: str | None):
    with TestClient(create_app(settings, fake_scan)) as client:
        result = client.post("/webhooks/github", content=webhook_body(),
                             headers={"X-Hub-Signature-256": signature} if signature else {})
        assert result.status_code == 401


def test_webhook_dedupes_signed_body_even_with_changed_delivery_id(settings: Settings):
    body = webhook_body()
    with TestClient(create_app(settings, fake_scan)) as client:
        one = client.post("/webhooks/github", content=body, headers={**headers(settings, body), "X-GitHub-Delivery": "one"})
        two = client.post("/webhooks/github", content=body, headers={**headers(settings, body), "X-GitHub-Delivery": "two"})
        assert one.status_code == two.status_code == 202
        assert one.json()["scan_id"] == two.json()["scan_id"]
        assert two.json()["duplicate"] is True


def test_disallowed_repository(settings: Settings):
    body = webhook_body(repository="attacker/repository")
    with TestClient(create_app(settings, fake_scan)) as client:
        assert client.post("/webhooks/github", content=body, headers=headers(settings, body)).status_code == 403
        assert client.post("/api/v1/scans", json={"repository": "attacker/repository", "pr_number": 1}, headers=bearer(settings)).status_code == 403


@pytest.mark.parametrize("event,action", [("issue_comment", "created"), ("pull_request", "closed")])
def test_unsupported_events_ignored(settings: Settings, event: str, action: str):
    body = webhook_body(action)
    with TestClient(create_app(settings, fake_scan)) as client:
        assert client.post("/webhooks/github", content=body, headers=headers(settings, body, event)).json() == {"status": "ignored"}


@pytest.mark.parametrize("body", [b"{", b"[]", b"null", b"\xff"])
def test_bad_json(settings: Settings, body: bytes):
    with TestClient(create_app(settings, fake_scan)) as client:
        assert client.post("/webhooks/github", content=body, headers=headers(settings, body)).status_code == 400


def test_missing_pr_data(settings: Settings):
    body = b'{"action":"opened"}'
    with TestClient(create_app(settings, fake_scan)) as client:
        assert client.post("/webhooks/github", content=body, headers=headers(settings, body)).status_code == 422


def test_oversized_body_rejected(settings: Settings):
    body = b"x" * (settings.max_webhook_bytes + 1)
    with TestClient(create_app(settings, fake_scan)) as client:
        assert client.post("/webhooks/github", content=body, headers=headers(settings, body)).status_code == 413


def test_auth_required(settings: Settings):
    with TestClient(create_app(settings, fake_scan)) as client:
        assert client.get("/api/v1/scans/missing").status_code == 401
        assert client.post("/api/v1/scans", json={"repository": "example/demo", "pr_number": 2}).status_code == 401
        assert client.get("/api/v1/scans/missing", headers=bearer(settings)).status_code == 404


def test_scan_creation_and_persistence(settings: Settings):
    app = create_app(settings, fake_scan)
    with TestClient(app) as client:
        response = client.post("/api/v1/scans", json={"repository": "example/demo", "pr_number": 3}, headers=bearer(settings))
        assert response.status_code == 202
        scan_id = response.json()["scan_id"]
        assert response.json()["trace_id"]
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            current = client.get(f"/api/v1/scans/{scan_id}", headers=bearer(settings)).json()
            if current["status"] == "completed":
                break
            time.sleep(0.01)
        assert current["status"] == "completed"
    with TestClient(create_app(settings, fake_scan)) as client:
        result = client.get(f"/api/v1/scans/{scan_id}", headers=bearer(settings))
        assert result.status_code == 200
        assert result.json()["status"] == "completed"
        assert result.json()["report"]["findings"] == []
