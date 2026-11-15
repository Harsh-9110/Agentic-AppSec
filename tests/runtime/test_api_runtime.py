"""Runnable with unittest when pytest cannot be installed; pytest discovers it too."""

import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path
import asyncio

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api.application import create_app
from app.config import Settings
from app.schemas.scanning import ScanReport, ScannerName, ScannerResult, ScannerStatus
from app.store import JobStore, QueueFullError
from app.schemas.jobs import ScanRequest
from app.service import run_worker
from app.tools.github import GitHubError


async def fake_runner(job):
    return ScanReport(scan_id=job.scan_id, trace_id=job.trace_id, changed_files=[], results=[])


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.settings = Settings(
            webhook_secret="w" * 32, api_token="t" * 32,
            allowed_repositories=["example/demo"], data_dir=Path(self.temp.name),
            worker_poll_seconds=0.01,
        )
        self.app = create_app(self.settings, fake_runner)
        self.client = self.enterContext(TestClient(self.app))
        self.bearer = {"Authorization": "Bearer " + "t" * 32}

    @staticmethod
    def body(repository="example/demo", action="opened"):
        return json.dumps({"action": action, "number": 1,
                           "repository": {"full_name": repository},
                           "pull_request": {"head": {"sha": "a" * 40}}}).encode()

    @staticmethod
    def headers(body, event="pull_request"):
        signature = hmac.new(b"w" * 32, body, hashlib.sha256).hexdigest()
        return {"X-Hub-Signature-256": "sha256=" + signature, "X-GitHub-Event": event}

    def test_health(self):
        self.assertEqual(self.client.get("/healthz").status_code, 200)

    def test_auth_required(self):
        self.assertEqual(self.client.get("/api/v1/scans/absent").status_code, 401)
        self.assertEqual(self.client.post("/api/v1/scans", json={"repository": "example/demo", "pr_number": 1}).status_code, 401)

    def test_wrong_token(self):
        response = self.client.get("/api/v1/scans/absent", headers={"Authorization": "Bearer wrong"})
        self.assertEqual(response.status_code, 401)

    def test_non_ascii_auth_returns_401(self):
        # ASGI transport accepts bytes to model a malicious HTTP client.
        response = self.client.get("/api/v1/scans/absent", headers=[(b"authorization", b"Bearer \xc3\xa9")])
        self.assertEqual(response.status_code, 401)

    def test_missing_scan(self):
        self.assertEqual(self.client.get("/api/v1/scans/absent", headers=self.bearer).status_code, 404)

    def test_create_and_persist_job(self):
        response = self.client.post("/api/v1/scans", json={"repository": "example/demo", "pr_number": 3}, headers=self.bearer)
        self.assertEqual(response.status_code, 202)
        result = response.json()
        saved = JobStore(self.settings.data_dir / "jobs.sqlite3").get(result["scan_id"])
        self.assertEqual(saved.trace_id, result["trace_id"])

    def test_repository_allowlist(self):
        response = self.client.post("/api/v1/scans", json={"repository": "other/demo", "pr_number": 1}, headers=self.bearer)
        self.assertEqual(response.status_code, 403)

    def test_webhook_allowlist(self):
        body = self.body(repository="other/demo")
        self.assertEqual(self.client.post("/webhooks/github", content=body, headers=self.headers(body)).status_code, 403)

    def test_signature_failures(self):
        body = self.body()
        for value in [None, "sha1=no", "sha256=wrong"]:
            with self.subTest(signature=value):
                headers = {"X-Hub-Signature-256": value} if value else {}
                self.assertEqual(self.client.post("/webhooks/github", content=body, headers=headers).status_code, 401)

    def test_non_ascii_signature_returns_401(self):
        response = self.client.post("/webhooks/github", content=self.body(), headers=[(b"x-hub-signature-256", b"\xc3\xa9")])
        self.assertEqual(response.status_code, 401)

    def test_tampered_signed_body(self):
        body = self.body()
        self.assertEqual(self.client.post("/webhooks/github", content=body+b" ", headers=self.headers(body)).status_code, 401)

    def test_signed_webhook_and_deduplication(self):
        body = self.body()
        one = self.client.post("/webhooks/github", content=body, headers={**self.headers(body), "X-GitHub-Delivery": "one"})
        two = self.client.post("/webhooks/github", content=body, headers={**self.headers(body), "X-GitHub-Delivery": "two"})
        self.assertEqual(one.status_code, 202)
        self.assertEqual(one.json()["scan_id"], two.json()["scan_id"])
        self.assertTrue(two.json()["duplicate"])

    def test_ignored_event(self):
        body = self.body(action="closed")
        result = self.client.post("/webhooks/github", content=body, headers=self.headers(body))
        self.assertEqual(result.json(), {"status": "ignored"})

    def test_ping(self):
        body = b"{}"
        result = self.client.post("/webhooks/github", content=body, headers=self.headers(body, "ping"))
        self.assertEqual(result.json(), {"status": "pong"})

    def test_invalid_payloads(self):
        for body, expected in [(b"{", 400), (b"[]", 400), (b"null", 400), (b"\xff", 400), (b'{"action":"opened"}', 422)]:
            with self.subTest(body=body):
                result = self.client.post("/webhooks/github", content=body, headers=self.headers(body))
                self.assertEqual(result.status_code, expected)

    def test_oversized_payload(self):
        body = b"x" * (self.settings.max_webhook_bytes + 1)
        self.assertEqual(self.client.post("/webhooks/github", content=body, headers=self.headers(body)).status_code, 413)

    def test_unhashable_action_returns_validation_error(self):
        body = b'{"action": []}'
        self.assertEqual(self.client.post("/webhooks/github", content=body, headers=self.headers(body)).status_code, 422)

    def test_invalid_scan_request(self):
        for data in [{"repository": "../evil", "pr_number": 1}, {"repository": "example/demo", "pr_number": 0}, {"repository": "example/demo", "pr_number": 1, "head_sha": "oops"}]:
            with self.subTest(data=data):
                self.assertEqual(self.client.post("/api/v1/scans", json=data, headers=self.bearer).status_code, 422)

    def test_config_validation_hides_secrets(self):
        with self.assertRaises(ValidationError) as caught:
            Settings(webhook_secret="secret-sentinel", api_token="t"*32, allowed_repositories=["a/b"])
        self.assertNotIn("secret-sentinel", str(caught.exception))


class StoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = JobStore(Path(temp.name) / "jobs.sqlite3")
        self.request = ScanRequest(repository="example/demo", pr_number=1)

    def test_capacity_and_dedupe(self):
        first, _ = self.store.enqueue(self.request, 1, "key")
        second, duplicate = self.store.enqueue(self.request, 1, "key")
        self.assertTrue(duplicate)
        self.assertEqual(first.scan_id, second.scan_id)
        with self.assertRaises(QueueFullError):
            self.store.enqueue(self.request, 1)

    def test_recovery(self):
        job, _ = self.store.enqueue(self.request, 1)
        self.assertEqual(self.store.claim().scan_id, job.scan_id)
        restarted = JobStore(self.store.database)
        restarted.recover_interrupted()
        self.assertEqual(restarted.claim().scan_id, job.scan_id)
        self.assertIsNone(restarted.claim())

    def test_report_roundtrip_keeps_errors(self):
        job, _ = self.store.enqueue(self.request, 1)
        report = ScanReport(scan_id=job.scan_id, trace_id=job.trace_id, changed_files=[], results=[
            ScannerResult(scanner=ScannerName.bandit, status=ScannerStatus.error, error="missing tool"),
        ])
        self.store.finish(job.scan_id, report)
        saved = self.store.get(job.scan_id)
        self.assertEqual(saved.status, "failed")
        self.assertEqual(saved.report, report)

    def test_partial_coverage_status(self):
        report = ScanReport(scan_id="a", trace_id="b", changed_files=[], excluded_files=["file.go"], results=[])
        self.assertEqual(report.status, "partial")


class WorkerTests(unittest.IsolatedAsyncioTestCase):
    async def test_failure_audit_has_trace_and_hides_secret(self):
        with tempfile.TemporaryDirectory() as folder:
            settings = Settings(webhook_secret="w"*32, api_token="t"*32,
                                allowed_repositories=["example/demo"], data_dir=Path(folder))
            store = JobStore(Path(folder) / "jobs.sqlite3")
            job, _ = store.enqueue(ScanRequest(repository="example/demo", pr_number=1), 1)
            stop = asyncio.Event()

            async def failed_scan(job):
                stop.set()
                raise GitHubError("secret-that-must-not-appear")

            with self.assertLogs("appsec.audit", "INFO") as captured:
                await run_worker(store, failed_scan, settings, stop)
            saved = store.get(job.scan_id)
            self.assertEqual(saved.status, "failed")
            self.assertNotIn("secret-that-must-not-appear", saved.error)
            self.assertNotIn("secret-that-must-not-appear", str(captured.output))
            self.assertIn(job.trace_id, str(captured.output))

    async def test_internal_failure_stays_sanitized(self):
        with tempfile.TemporaryDirectory() as folder:
            settings = Settings(webhook_secret="w"*32, api_token="t"*32,
                                allowed_repositories=["example/demo"], data_dir=Path(folder))
            store = JobStore(Path(folder) / "jobs.sqlite3")
            job, _ = store.enqueue(ScanRequest(repository="example/demo", pr_number=1), 1)
            stop = asyncio.Event()

            async def failed_scan(job):
                stop.set()
                raise RuntimeError("Authorization: secret-sentinel")

            await run_worker(store, failed_scan, settings, stop)
            self.assertEqual(store.get(job.scan_id).status, "failed")
            self.assertNotIn("secret-sentinel", store.get(job.scan_id).error)


if __name__ == "__main__":
    unittest.main()
