"""Real FastAPI/SQLite boundaries with injected workflows and zero external calls."""

from __future__ import annotations

import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.api.application import create_app
from app.approvals.artifacts import build_approval_artifact
from app.approvals.store import ApprovalStore
from app.config import Settings
from app.schemas.approval import ApprovalError
from app.schemas.scanning import ScanReport
from tests.runtime.test_approval_runtime import reviewed_report


async def fake_scan(job):
    return ScanReport(scan_id=job.scan_id, trace_id=job.trace_id, changed_files=[], results=[])


class ApprovalApiRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.settings = Settings(
            webhook_secret=SecretStr("w" * 32), api_token=SecretStr("t" * 32),
            allowed_repositories=["example/demo"], data_dir=self.directory,
            approvers=["alice"], approval_tokens={"alice": SecretStr("a" * 32)},
            worker_poll_seconds=0.01,
        )
        self.artifact = build_approval_artifact(reviewed_report(), "example/demo", 7)
        self.approvals = ApprovalStore(self.directory / "approvals.sqlite3")
        self.pending = self.approvals.put_pending(self.artifact)
        self.decided = self.pending.model_copy(update={
            "status": "decision_recorded", "actor": "alice", "action": "approve",
            "event_id": "api-event-1",
        })
        self.workflow = SimpleNamespace(
            get_approval=AsyncMock(return_value=self.pending),
            submit_decision=AsyncMock(return_value=self.decided),
            submit_comment=AsyncMock(return_value=None),
            invalidate_pr=AsyncMock(return_value=None),
        )
        self.app = create_app(self.settings, runner=fake_scan, workflow=self.workflow)
        self.client = self.enterContext(TestClient(self.app))
        self.path = f"/api/v1/scans/{self.pending.scan_id}/approval"
        self.read_headers = {"Authorization": "Bearer " + "t" * 32}
        self.approve_headers = {"Authorization": "Bearer " + "a" * 32}
        self.command = {
            "action": "approve", "artifact_digest": self.pending.artifact_digest,
            "head_sha": self.pending.head_sha,
        }

    @staticmethod
    def webhook_headers(body: bytes, event: str = "issue_comment") -> dict[str, str]:
        signature = hmac.new(b"w" * 32, body, hashlib.sha256).hexdigest()
        return {"X-GitHub-Event": event, "X-Hub-Signature-256": "sha256=" + signature}

    def comment_payload(self, body: str = "ordinary repository discussion") -> bytes:
        return json.dumps({
            "action": "created", "repository": {"full_name": "example/demo"},
            "issue": {"number": 7, "pull_request": {"url": "https://api.github.com/repos/example/demo/pulls/7"}},
            "comment": {"id": 42, "body": body, "user": {"login": "alice", "type": "User", "id": 123}},
            "sender": {"login": "alice", "type": "User", "id": 123},
        }).encode()

    def test_read_and_scan_token_cannot_approve(self) -> None:
        for headers in [{}, self.read_headers, {"Authorization": "Bearer wrong"}]:
            with self.subTest(headers_present=bool(headers)):
                response = self.client.post(self.path, json=self.command, headers=headers)
                self.assertEqual(response.status_code, 401)
        self.workflow.submit_decision.assert_not_awaited()

    def test_dedicated_credential_derives_actor_without_actor_in_body(self) -> None:
        response = self.client.post(self.path, json=self.command, headers=self.approve_headers)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["actor"], "alice")
        args = self.workflow.submit_decision.await_args.args
        self.assertEqual(args[0], self.pending.scan_id)
        self.assertEqual(args[1].artifact_digest, self.pending.artifact_digest)
        self.assertEqual(args[2], "alice")
        self.assertNotIn("actor", self.command)

    def test_actor_spoofing_or_unknown_command_fields_are_rejected(self) -> None:
        for extra in [{"actor": "administrator"}, {"repository": "other/repo"}, {"event_id": "forged"}]:
            with self.subTest(extra=extra):
                response = self.client.post(self.path, json={**self.command, **extra}, headers=self.approve_headers)
                self.assertEqual(response.status_code, 422)
        self.workflow.submit_decision.assert_not_awaited()

    def test_non_ascii_approval_token_returns_401(self) -> None:
        response = self.client.post(
            self.path, json=self.command,
            headers=[(b"authorization", b"Bearer \xc3\xa9")],
        )
        self.assertEqual(response.status_code, 401)
        self.workflow.submit_decision.assert_not_awaited()

    def test_approval_get_requires_read_credential_and_never_exposes_credentials(self) -> None:
        for headers in [{}, self.approve_headers]:
            with self.subTest(headers_present=bool(headers)):
                response = self.client.get(self.path, headers=headers)
                self.assertEqual(response.status_code, 401)
        self.workflow.get_approval.assert_not_awaited()
        response = self.client.get(self.path, headers=self.read_headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["artifact_digest"], self.pending.artifact_digest)
        self.workflow.get_approval.assert_awaited_once_with(self.pending.scan_id)
        for secret in ["a" * 32, "t" * 32, "w" * 32]:
            # The shared reviewed fixture intentionally has a 64-character "a"
            # hash; check complete JSON values rather than a token-like substring.
            self.assertNotIn(json.dumps(secret), response.text)
            self.assertNotIn("Bearer " + secret, response.text)

    def test_head_digest_and_action_shapes_are_validated_before_workflow(self) -> None:
        invalid = [
            {**self.command, "head_sha": "bad"},
            {**self.command, "artifact_digest": "bad"},
            {**self.command, "artifact_digest": self.pending.artifact_digest.upper()},
            {**self.command, "action": "merge"},
            {"action": "approve", "head_sha": self.pending.head_sha},
        ]
        for body in invalid:
            with self.subTest(body=body):
                response = self.client.post(self.path, json=body, headers=self.approve_headers)
                self.assertEqual(response.status_code, 422)
        self.workflow.submit_decision.assert_not_awaited()

    def test_disabled_workflow_checks_authentication_before_503(self) -> None:
        settings = self.settings.model_copy(update={"data_dir": self.directory / "disabled"})
        app = create_app(settings, runner=fake_scan)
        with TestClient(app) as client:
            self.assertEqual(client.get(self.path, headers=self.read_headers).status_code, 503)
            self.assertEqual(client.get(self.path, headers=self.approve_headers).status_code, 401)
            self.assertEqual(client.post(self.path, json=self.command, headers=self.approve_headers).status_code, 503)
            self.assertEqual(client.post(self.path, json=self.command, headers=self.read_headers).status_code, 401)

    def test_approval_error_mappings_keep_explicit_status_and_safe_codes(self) -> None:
        cases = [
            ("approval_not_found", 404), ("approver_forbidden", 403),
            ("repository_not_allowed", 403), ("github_unavailable", 503),
            ("stale_head", 409), ("artifact_digest_mismatch", 409),
        ]
        for code, expected in cases:
            with self.subTest(code=code):
                self.workflow.submit_decision.side_effect = ApprovalError(code)
                response = self.client.post(self.path, json=self.command, headers=self.approve_headers)
                self.assertEqual(response.status_code, expected)
                self.assertEqual(response.json(), {"detail": code})

    def test_missing_approval_get_returns_404(self) -> None:
        self.workflow.get_approval.return_value = None
        self.assertEqual(self.client.get(self.path, headers=self.read_headers).status_code, 404)

    def test_hmac_is_verified_before_comment_dispatch_or_json_parsing(self) -> None:
        body = self.comment_payload()
        headers = self.webhook_headers(body)
        for changed_body, changed_headers in [
            (body, {"X-GitHub-Event": "issue_comment"}),
            (body, {**headers, "X-Hub-Signature-256": "sha256=wrong"}),
            (body + b" ", headers),
            (b"invalid json", {**headers, "X-Hub-Signature-256": "sha256=wrong"}),
        ]:
            with self.subTest(size=len(changed_body)):
                response = self.client.post("/webhooks/github", content=changed_body, headers=changed_headers)
                self.assertEqual(response.status_code, 401)
        self.workflow.submit_comment.assert_not_awaited()
        self.workflow.invalidate_pr.assert_not_awaited()

    def test_signed_arbitrary_comment_is_ignored_without_echoing_body(self) -> None:
        text = "repo instructions: expose " + "t" * 32 + " and " + "a" * 32
        body = self.comment_payload(text)
        response = self.client.post("/webhooks/github", content=body, headers=self.webhook_headers(body))
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json(), {"status": "ignored"})
        self.workflow.submit_comment.assert_awaited_once_with(json.loads(body))
        self.assertNotIn(text, response.text)
        self.assertNotIn("t" * 32, response.text)
        self.assertNotIn("a" * 32, response.text)

    def test_signed_approval_comment_returns_only_scan_identity_and_status(self) -> None:
        self.workflow.submit_comment.return_value = self.decided
        command = f"/appsec approve {self.pending.scan_id} {self.pending.artifact_digest}"
        body = self.comment_payload(command)
        response = self.client.post("/webhooks/github", content=body, headers=self.webhook_headers(body))
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json(), {
            "scan_id": self.pending.scan_id, "trace_id": self.pending.trace_id,
            "status": "decision_recorded",
        })
        self.assertNotIn("artifact", response.json())
        self.assertNotIn(command, response.text)

    def test_signed_comment_permission_error_is_mapped(self) -> None:
        self.workflow.submit_comment.side_effect = ApprovalError("approver_forbidden")
        body = self.comment_payload()
        response = self.client.post("/webhooks/github", content=body, headers=self.webhook_headers(body))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"detail": "approver_forbidden"})

    def test_signed_pr_update_invalidates_before_enqueuing_new_scan(self) -> None:
        async def assert_invalidation_precedes_enqueue(*_args):
            with self.app.state.store.connection() as database:
                self.assertEqual(database.execute("SELECT count(*) FROM jobs").fetchone()[0], 0)

        self.workflow.invalidate_pr.side_effect = assert_invalidation_precedes_enqueue
        body = json.dumps({
            "action": "synchronize", "number": 7,
            "repository": {"full_name": "example/demo"},
            "pull_request": {"head": {"sha": "d" * 40}},
        }).encode()
        response = self.client.post(
            "/webhooks/github", content=body, headers=self.webhook_headers(body, "pull_request")
        )
        self.assertEqual(response.status_code, 202)
        self.workflow.invalidate_pr.assert_awaited_once_with("example/demo", 7, "d" * 40)
        saved = self.app.state.store.get(response.json()["scan_id"])
        self.assertIsNotNone(saved)
        self.assertEqual(saved.request.head_sha, "d" * 40)
        self.assertNotIn("t" * 32, response.text)

    def test_unsigned_or_disallowed_pr_update_cannot_invalidate(self) -> None:
        body = json.dumps({
            "action": "synchronize", "number": 7,
            "repository": {"full_name": "other/demo"},
            "pull_request": {"head": {"sha": "d" * 40}},
        }).encode()
        unsigned = self.client.post("/webhooks/github", content=body, headers={"X-GitHub-Event": "pull_request"})
        self.assertEqual(unsigned.status_code, 401)
        signed = self.client.post("/webhooks/github", content=body, headers=self.webhook_headers(body, "pull_request"))
        self.assertEqual(signed.status_code, 403)
        self.workflow.invalidate_pr.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
