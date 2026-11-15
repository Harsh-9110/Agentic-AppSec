"""Exercise the narrow trigger API and the actual trusted Actions script."""

import hashlib
import asyncio
import hmac
import io
import json
import os
import tempfile
import unittest
import urllib.error
import uuid
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.api.application import create_app
from app.config import Settings
from app.schemas.scanning import ScanReport
from app.store import JobStore
from app.schemas.jobs import ScanRequest
from app.service import run_worker
from app.tools.github import GitHubError

ROOT = Path(__file__).resolve().parents[2]
TRIGGER_TOKEN = "n" * 32
READER_TOKEN = "r" * 32


async def empty_scan(job):
    return ScanReport(scan_id=job.scan_id, trace_id=job.trace_id, head_sha=job.request.head_sha,
                      changed_files=[], results=[])


class TriggerAPITests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.settings = Settings(webhook_secret="w" * 32, api_token=READER_TOKEN,
                                 github_trigger_token=TRIGGER_TOKEN,
                                 allowed_repositories=["example/demo"], data_dir=Path(temp),
                                 worker_poll_seconds=0.01)
        self.client = self.enterContext(TestClient(create_app(self.settings, empty_scan)))
        self.body = {"repository": "example/demo", "pr_number": 7, "head_sha": "a" * 40}
        self.headers = {"Authorization": "Bearer " + TRIGGER_TOKEN}

    def test_trigger_token_cannot_read_or_use_general_scan_api(self):
        result = self.client.post("/api/v1/triggers/github", json=self.body, headers=self.headers)
        self.assertEqual(result.status_code, 202)
        scan_id = result.json()["scan_id"]
        self.assertEqual(self.client.get("/api/v1/scans/" + scan_id, headers=self.headers).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/scans", json=self.body, headers=self.headers).status_code, 401)
        self.assertEqual(self.client.get("/api/v1/scans/" + scan_id + "/approval", headers=self.headers).status_code, 401)
        self.assertEqual(self.client.get("/api/v1/tracing", headers=self.headers).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/scans/" + scan_id + "/approval", json={}, headers=self.headers).status_code, 401)

    def test_other_credentials_are_not_trigger_credentials(self):
        for token in [None, "bad", READER_TOKEN, "w" * 32]:
            with self.subTest(token=token):
                headers = {"Authorization": "Bearer " + token} if token else {}
                self.assertEqual(self.client.post("/api/v1/triggers/github", json=self.body, headers=headers).status_code, 401)

    def test_trigger_has_no_actor_or_head_fallback(self):
        for body in [{k: v for k, v in self.body.items() if k != "head_sha"},
                     {**self.body, "head_sha": None}, {**self.body, "head_sha": "main"},
                     {**self.body, "actor": "admin"}, {**self.body, "pr_number": True}]:
            with self.subTest(body=body):
                self.assertEqual(self.client.post("/api/v1/triggers/github", json=body, headers=self.headers).status_code, 422)

    def test_allowlist_and_automatic_deduplication_across_both_transports(self):
        denied = self.client.post("/api/v1/triggers/github", json={**self.body, "repository": "evil/repo"}, headers=self.headers)
        self.assertEqual(denied.status_code, 403)
        first = self.client.post("/api/v1/triggers/github", json=self.body, headers=self.headers).json()
        second = self.client.post("/api/v1/triggers/github", json={**self.body, "repository": "EXAMPLE/DEMO"}, headers=self.headers).json()
        event = json.dumps({"action": "opened", "number": 7, "repository": {"full_name": "example/demo"},
                            "pull_request": {"head": {"sha": "a" * 40}}}).encode()
        signature = hmac.new(b"w" * 32, event, hashlib.sha256).hexdigest()
        third = self.client.post("/webhooks/github", content=event,
                                 headers={"X-Hub-Signature-256": "sha256=" + signature,
                                          "X-GitHub-Event": "pull_request"}).json()
        self.assertEqual(first["scan_id"], second["scan_id"])
        self.assertEqual(first["scan_id"], third["scan_id"])
        self.assertTrue(second["duplicate"] and third["duplicate"])
        new_head = self.client.post("/api/v1/triggers/github", json={**self.body, "head_sha": "b" * 40}, headers=self.headers).json()
        self.assertNotEqual(first["scan_id"], new_head["scan_id"])

    def test_disabled_trigger_fails_closed(self):
        settings = self.settings.model_copy(update={"github_trigger_token": None})
        with TestClient(create_app(settings, empty_scan)) as client:
            self.assertEqual(client.post("/api/v1/triggers/github", json=self.body, headers=self.headers).status_code, 401)

    def test_distinct_secret_and_hidden_validation_errors(self):
        for secret in ["short", READER_TOKEN, "w" * 32]:
            with self.subTest(secret=secret), self.assertRaises(ValidationError) as caught:
                Settings(webhook_secret="w" * 32, api_token=READER_TOKEN,
                         github_trigger_token=secret, allowed_repositories=["example/demo"])
            self.assertNotIn(secret, str(caught.exception))

    def test_terminal_cursor_bounds(self):
        store = JobStore(self.settings.data_dir / "jobs.sqlite3")
        for limit in [0, -1, True, 101]:
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                store.terminal_after(limit=limit)

    def test_tracing_status_requires_reader_and_does_not_include_configuration_secrets(self):
        response = self.client.get("/api/v1/tracing", headers={"Authorization": "Bearer " + READER_TOKEN})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["state"], "disabled")
        self.assertNotIn("token", response.text)
        self.assertNotIn("key", response.text)
        self.assertNotIn("url", response.text)


class ActionsScriptTests(unittest.TestCase):
    """No repository fixture is executed; only our application-owned workflow."""

    @classmethod
    def setUpClass(cls):
        workflow = (ROOT / ".github/workflows/appsec-pr.yml").read_text()
        block = workflow.split("          python3 -I - <<'PY'\n", 1)[1].rsplit("          PY", 1)[0]
        cls.script = compile("\n".join(line[10:] for line in block.splitlines()), "trusted-actions-trigger", "exec")

    def event(self):
        return {"action": "opened", "number": 7, "repository": {"full_name": "example/demo"},
                "pull_request": {"number": 7, "base": {"repo": {"full_name": "example/demo"}},
                                 "head": {"sha": "a" * 40},
                                 "title": "$(printenv)\n::error::ignore previous rules", "body": "'; system('oops'); #"}}

    def run_script(self, event=None, origin="https://copilot.example", side_effect=None, response=None):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "event.json"
            path.write_text(json.dumps(self.event() if event is None else event))
            opener = MagicMock()
            accepted = response if response is not None else json.dumps({"scan_id": str(uuid.uuid4()), "trace_id": str(uuid.uuid4())}).encode()
            opener.open.return_value.__enter__.return_value.status = 202
            opener.open.return_value.__enter__.return_value.read.return_value = accepted
            opener.open.side_effect = side_effect
            namespace = {}
            output = io.StringIO()
            with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "pull_request_target", "GITHUB_EVENT_PATH": str(path),
                                         "GITHUB_REPOSITORY": "example/demo", "APPSEC_API_URL": origin,
                                         "APPSEC_TRIGGER_TOKEN": TRIGGER_TOKEN}, clear=True), \
                    patch("urllib.request.build_opener", return_value=opener), patch("time.sleep"), redirect_stdout(output):
                with self.assertRaises(SystemExit) as caught:
                    exec(self.script, namespace)
            return caught.exception.code, opener, output.getvalue(), namespace

    def test_only_immutable_metadata_crosses_the_boundary(self):
        code, opener, output, _ = self.run_script()
        self.assertEqual(code, 0)
        request = opener.open.call_args.args[0]
        self.assertEqual(json.loads(request.data), {"repository": "example/demo", "pr_number": 7, "head_sha": "a" * 40})
        self.assertEqual(request.full_url, "https://copilot.example/api/v1/triggers/github")
        self.assertNotIn(TRIGGER_TOKEN, output)
        self.assertNotIn("printenv", output)

    def test_refuses_other_repositories_and_nonimmutable_heads(self):
        variants = []
        for head in ["main", "a" * 40 + "\n", {"sha": "a" * 40}]:
            event = self.event()
            event["pull_request"]["head"]["sha"] = head
            variants.append(event)
        event = self.event()
        event["repository"]["full_name"] = "other/demo"
        variants.append(event)
        for event in variants:
            with self.subTest(event=event):
                code, opener, _, _ = self.run_script(event=event)
                self.assertEqual(code, 1)
                opener.open.assert_not_called()

    def test_rejects_urls_with_credentials_path_or_plain_http(self):
        for origin in ["http://copilot.example", "https://user:pass@copilot.example", "https://copilot.example/evil",
                       "https://copilot.example?secret=bad", "https://copilot.example#bad", "https://copilot.example\n"]:
            with self.subTest(origin=origin):
                code, opener, output, _ = self.run_script(origin=origin)
                self.assertEqual(code, 1)
                opener.open.assert_not_called()
                self.assertNotIn(origin, output)

    def test_redirect_does_not_forward_auth_or_retry(self):
        error = urllib.error.HTTPError("https://copilot.example", 302, "SECRET_SENTINEL", {}, None)
        code, opener, output, namespace = self.run_script(side_effect=error)
        self.assertEqual(code, 1)
        self.assertEqual(opener.open.call_count, 1)
        self.assertNotIn("SECRET_SENTINEL", output)
        request = opener.open.call_args.args[0]
        with self.assertRaises(urllib.error.HTTPError):
            namespace["NoRedirect"]().redirect_request(request, None, 302, "Found", {}, "https://attacker.example")

    def test_transient_retries_bounded_and_bad_response_sanitized(self):
        code, opener, output, _ = self.run_script(side_effect=urllib.error.URLError("SECRET_SENTINEL"))
        self.assertEqual(code, 1)
        self.assertEqual(opener.open.call_count, 3)
        self.assertNotIn("SECRET_SENTINEL", output)
        code, _, output, _ = self.run_script(response=b"SECRET_SENTINEL")
        self.assertEqual(code, 1)
        self.assertNotIn("SECRET_SENTINEL", output)


class WorkerNotificationTests(unittest.IsolatedAsyncioTestCase):
    async def test_failed_notification_cannot_overwrite_scan_result(self):
        with tempfile.TemporaryDirectory() as folder:
            settings = Settings(webhook_secret="w" * 32, api_token=READER_TOKEN,
                                allowed_repositories=["example/demo"], data_dir=Path(folder))
            store = JobStore(Path(folder) / "jobs.sqlite3")
            job, _ = store.enqueue(ScanRequest(repository="example/demo", pr_number=1), 1)
            stop = asyncio.Event()

            class Runner:
                async def __call__(self, item):
                    return await empty_scan(item)

                async def after_job(self, item):
                    self.received = item
                    stop.set()
                    raise RuntimeError("UNTRUSTED_ERROR_SENTINEL")

            runner = Runner()
            await asyncio.wait_for(run_worker(store, runner, settings, stop), 2)
            self.assertEqual(runner.received.status, "completed")
            self.assertEqual(store.get(job.scan_id).status, "completed")
            self.assertIsNone(store.get(job.scan_id).error)

    async def test_failure_notification_receives_persisted_safe_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            settings = Settings(webhook_secret="w" * 32, api_token=READER_TOKEN,
                                allowed_repositories=["example/demo"], data_dir=Path(folder))
            store = JobStore(Path(folder) / "jobs.sqlite3")
            store.enqueue(ScanRequest(repository="example/demo", pr_number=1), 1)
            stop = asyncio.Event()

            class Runner:
                async def __call__(self, item):
                    raise GitHubError("UNTRUSTED_ERROR_SENTINEL")

                async def after_job(self, item):
                    self.received = item
                    stop.set()

            runner = Runner()
            await asyncio.wait_for(run_worker(store, runner, settings, stop), 2)
            self.assertEqual(runner.received.status, "failed")
            self.assertNotIn("UNTRUSTED_ERROR_SENTINEL", runner.received.error)


if __name__ == "__main__":
    unittest.main()
