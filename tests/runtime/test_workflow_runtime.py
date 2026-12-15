"""Workflow bridge tests use real SQLite and explicit graph/GitHub test doubles."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from pydantic import SecretStr, ValidationError

from app.approvals.artifacts import build_approval_artifact
from app.config import Settings
from app.graph.engine import GraphRun
from app.schemas.approval import ApprovalCommand, ApprovalError
from app.schemas.scanning import ScanReport
from app.store import JobStore
from app.schemas.jobs import ScanRequest
from app.tools.github import GitHubError
from app.tools.github_approvals import PRIdentity
from app.workflow import WorkflowService
from tests.runtime.test_approval_runtime import reviewed_report


class FakeGraph:
    """This is a bridge test double, not a replacement LangGraph runtime."""
    def __init__(self, state):
        self.state = copy.deepcopy(state)
        self.paused = True
        self.resumes = 0
        self.stages = None

    async def run(self, scan_id, initial_state):
        return GraphRun(copy.deepcopy(self.state), self.paused)

    async def resume(self, scan_id, response):
        updates = await self.stages.accept_approval(copy.deepcopy(self.state), response)
        self.state.update(updates)
        self.resumes += 1
        self.paused = False
        return GraphRun(copy.deepcopy(self.state), False)


class FakeGitHub:
    def __init__(self):
        self.head = "c"*40
        self.state = "open"
        self.permission = True
        self.error = False
        self.comments = []
        self.permission_checks = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def get_pr_identity(self, repository, pr_number):
        if self.error:
            raise GitHubError("private provider error")
        return PRIdentity(self.head, "d"*40, self.state, False)

    async def has_write_permission(self, repository, actor):
        self.permission_checks.append(actor)
        return self.permission

    async def post_review_comment(self, repository, pr_number, body, marker):
        self.comments.append((repository, pr_number, body, marker))
        return 101


class WorkflowBridgeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.settings = Settings(
            webhook_secret="w"*32, api_token="r"*32, github_token="read-token",
            allowed_repositories=["example/demo"], data_dir=Path(temporary.name),
            graph_enabled=True, triage_enabled=True, fixes_enabled=True,
            anthropic_api_key="provider-key", llm_model="configured-test-model",
            approvers=["alice"], approval_tokens={"alice": SecretStr("a"*32)},
        )
        self.jobs = JobStore(self.settings.data_dir / "jobs.sqlite3")
        self.job, _ = self.jobs.enqueue(ScanRequest(repository="example/demo", pr_number=7), 10)
        payload = reviewed_report(self.job.scan_id).storage_dict()
        payload["trace_id"] = self.job.trace_id
        for name in ["triage", "fixes", "review"]:
            payload[name]["trace_id"] = self.job.trace_id
        self.report = ScanReport.model_validate_json(json.dumps(payload))
        self.engine = FakeGraph({"job": self.job.model_dump(mode="json", round_trip=True),
                                 "report": self.report.storage_dict()})
        self.github = FakeGitHub()
        self.workflow = self.new_service()

    def new_service(self):
        service = WorkflowService(self.settings, self.jobs, engine=self.engine,
                                  gateway_factory=lambda: self.github)
        self.engine.stages = service
        return service

    async def pause(self):
        report = await self.workflow(self.job)
        self.jobs.finish(self.job.scan_id, report)
        return report

    @staticmethod
    def command(record, action="approve"):
        return ApprovalCommand(action=action, artifact_digest=record.artifact_digest, head_sha=record.head_sha)

    async def test_pause_persists_full_artifact_and_does_not_post_inside_interrupt(self):
        report = await self.pause()
        self.assertEqual(report.status, "awaiting_approval")
        self.assertEqual(report.actionable_findings, self.report.actionable_findings)
        self.assertEqual(self.github.comments, [])
        self.assertEqual(self.engine.resumes, 0)
        reopened = self.new_service()
        record = await reopened.get_approval(self.job.scan_id)
        self.assertEqual(record.status, "pending")
        self.assertEqual(record.artifact_digest, build_approval_artifact(self.report, "example/demo", 7).artifact_digest)

    async def test_explicit_approval_is_queued_then_consumed_without_replaying_stages(self):
        paused = await self.pause()
        record = await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval), "alice")
        self.assertEqual(record.status, "decision_recorded")
        self.assertEqual(self.jobs.get(self.job.scan_id).status, "resume_queued")
        job = self.jobs.claim()
        self.assertEqual(job.status, "resuming")
        resumed = await self.workflow(job)
        self.jobs.finish(job.scan_id, resumed)
        self.assertEqual(resumed.status, "approved")
        self.assertEqual(resumed.approval.actor, "alice")
        self.assertEqual(self.engine.resumes, 1)
        self.assertGreaterEqual(self.github.permission_checks.count("alice"), 2)

    async def test_rejection_resumes_to_rejected_and_grants_no_write(self):
        paused = await self.pause()
        await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval, "reject"), "alice")
        resumed = await self.workflow(self.jobs.claim())
        self.assertEqual(resumed.status, "rejected")
        self.assertEqual(resumed.actionable_findings, self.report.actionable_findings)

    async def test_direct_graph_resume_without_persisted_decision_is_rejected(self):
        paused = await self.pause()
        response = {**self.command(paused.approval).model_dump(mode="json"), "actor": "alice", "event_id": "forged"}
        with self.assertRaises(ApprovalError):
            await self.workflow.accept_approval(self.engine.state, response)
        self.assertEqual((await self.workflow.get_approval(self.job.scan_id)).status, "pending")

    async def test_stale_head_rejects_api_decision_and_refreshes_job(self):
        paused = await self.pause()
        self.github.head = "e"*40
        with self.assertRaises(ApprovalError) as caught:
            await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval), "alice")
        self.assertEqual(caught.exception.code, "stale_head")
        self.assertEqual(self.jobs.get(self.job.scan_id).status, "stale")

    async def test_head_changes_after_recording_before_resume_invalidates_decision(self):
        paused = await self.pause()
        await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval), "alice")
        job = self.jobs.claim()
        self.github.head = "f"*40
        report = await self.workflow(job)
        self.assertEqual(report.status, "stale")

    async def test_removed_permission_or_nonallowlisted_actor_cannot_approve(self):
        paused = await self.pause()
        for actor, permission in [("mallory", True), ("alice", False)]:
            self.github.permission = permission
            with self.subTest(actor=actor), self.assertRaises(ApprovalError):
                await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval), actor)
        self.assertEqual((await self.workflow.get_approval(self.job.scan_id)).status, "pending")

    async def test_provider_unavailable_retains_pending_without_approving(self):
        paused = await self.pause()
        self.github.error = True
        with self.assertRaises(ApprovalError) as caught:
            await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval), "alice")
        self.assertEqual(caught.exception.code, "github_unavailable")
        self.assertEqual((await self.workflow.get_approval(self.job.scan_id)).status, "pending")

    async def test_duplicate_decision_is_idempotent_conflicting_decision_rejected(self):
        paused = await self.pause()
        one = await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval), "alice")
        two = await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval), "alice")
        self.assertEqual(one.event_id, two.event_id)
        with self.assertRaises(ApprovalError):
            await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval, "reject"), "alice")

    async def test_restart_recovers_recorded_decision_before_job_queue_write(self):
        paused = await self.pause()
        self.workflow.approvals.record_decision(self.job.scan_id, self.command(paused.approval), "alice", "api:crash")
        self.assertEqual(self.jobs.get(self.job.scan_id).status, "awaiting_approval")
        reopened = self.new_service()
        await reopened.maintenance()
        self.assertEqual(self.jobs.get(self.job.scan_id).status, "resume_queued")
        report = await reopened(self.jobs.claim())
        self.assertEqual(report.status, "approved")

    async def test_comment_outbox_posts_once_after_pause_and_no_raw_html(self):
        await self.pause()
        self.workflow.settings = self.settings.model_copy(update={"post_comments_enabled": True})
        await self.workflow.maintenance()
        await self.workflow.maintenance()
        self.assertEqual(len(self.github.comments), 1)
        record = await self.workflow.get_approval(self.job.scan_id)
        self.assertEqual(record.comment_status, "posted")
        self.assertIn(f"/appsec approve {record.scan_id} {record.artifact_digest}", self.github.comments[0][2])

    async def test_valid_comment_decision_is_bound_to_sender_and_repository(self):
        paused = await self.pause()
        payload = {
            "action": "created", "repository": {"full_name": "example/demo"},
            "issue": {"number": 7, "pull_request": {}},
            "sender": {"login": "alice", "id": 10, "type": "User"},
            "comment": {"id": 20, "body": f"/appsec approve {self.job.scan_id} {paused.approval.artifact_digest}",
                        "user": {"login": "alice", "id": 10, "type": "User"}},
        }
        result = await self.workflow.submit_comment(payload)
        self.assertEqual(result.status, "decision_recorded")
        self.assertEqual(result.event_id, "github-comment:20")

    async def test_comment_bot_mismatched_sender_and_other_issue_cannot_approve(self):
        paused = await self.pause()
        payload = {"action": "created", "repository": {"full_name": "example/demo"},
                   "issue": {"number": 7, "pull_request": {}},
                   "sender": {"login": "alice", "id": 10, "type": "User"},
                   "comment": {"id": 20, "body": f"/appsec approve {self.job.scan_id} {paused.approval.artifact_digest}",
                               "user": {"login": "alice", "id": 10, "type": "User"}}}
        variants = []
        bot = copy.deepcopy(payload)
        bot["sender"]["type"] = "Bot"
        variants.append(bot)
        spoofed = copy.deepcopy(payload)
        spoofed["comment"]["user"]["login"] = "bob"
        variants.append(spoofed)
        issue = copy.deepcopy(payload)
        issue["issue"]["number"] = 8
        variants.append(issue)
        for value in variants:
            with self.subTest(payload=value), self.assertRaises(ApprovalError):
                await self.workflow.submit_comment(value)

    async def test_comment_ordinary_text_is_not_an_approval(self):
        self.assertIsNone(await self.workflow.submit_comment({"action": "created", "comment": {"body": "looks good"}, "sender": {}, "issue": {}}))

    async def test_transient_resume_failure_is_retryable_and_preserves_human_decision(self):
        paused = await self.pause()
        await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval), "alice")
        job = self.jobs.claim()
        self.assertEqual(job.resume_attempts, 1)
        self.github.error = True
        deferred = await self.workflow(job)
        self.jobs.finish(job.scan_id, deferred)
        saved = self.jobs.get(job.scan_id)
        self.assertEqual(saved.status, "awaiting_approval")
        self.assertEqual(saved.last_resume_error, "github_unavailable")
        self.assertIsNotNone(saved.resume_not_before)
        self.assertEqual((await self.workflow.get_approval(job.scan_id)).status, "decision_recorded")
        await self.workflow.maintenance()
        self.assertEqual(self.jobs.get(job.scan_id).status, "awaiting_approval")
        with self.jobs.connection() as database:
            database.execute("UPDATE jobs SET resume_not_before='2000-01-01T00:00:00+00:00' WHERE scan_id=?", (job.scan_id,))
        self.github.error = False
        await self.workflow.maintenance()
        resumed = await self.workflow(self.jobs.claim())
        self.assertEqual(resumed.status, "approved")
        self.assertEqual(resumed.approval.actor, "alice")

    async def test_bounded_resume_retry_requires_explicit_reauthenticated_decision_to_reset(self):
        paused = await self.pause()
        command = self.command(paused.approval)
        await self.workflow.submit_decision(self.job.scan_id, command, "alice")
        with self.jobs.connection() as database:
            database.execute("UPDATE jobs SET status='awaiting_approval',resume_attempts=5,resume_not_before=NULL WHERE scan_id=?", (self.job.scan_id,))
        await self.workflow.maintenance()
        self.assertEqual(self.jobs.get(self.job.scan_id).status, "awaiting_approval")
        await self.workflow.submit_decision(self.job.scan_id, command, "alice")
        self.assertEqual(self.jobs.get(self.job.scan_id).status, "resume_queued")
        self.assertEqual(self.jobs.get(self.job.scan_id).resume_attempts, 0)

    async def test_late_signed_head_event_cannot_revoke_newer_current_approval(self):
        paused = await self.pause()
        await self.workflow.invalidate_pr("example/demo", 7, "a"*40)
        record = await self.workflow.get_approval(self.job.scan_id)
        self.assertEqual(record.status, "pending")
        self.assertEqual(record.head_sha, self.github.head)
        self.assertEqual(record.artifact_digest, paused.approval.artifact_digest)

    async def test_permission_removed_after_decision_marks_approval_stale(self):
        paused = await self.pause()
        await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval), "alice")
        job = self.jobs.claim()
        self.github.permission = False
        report = await self.workflow(job)
        self.assertEqual(report.status, "stale")

    async def test_recovery_error_before_graph_result_uses_persisted_job_report(self):
        paused = await self.pause()
        await self.workflow.submit_decision(self.job.scan_id, self.command(paused.approval), "alice")
        job = self.jobs.claim()

        async def failed_recovery(*args):
            raise ApprovalError("github_unavailable")

        self.engine.run = failed_recovery
        deferred = await self.workflow(job)
        self.assertEqual(deferred.status, "awaiting_approval")
        self.assertEqual(deferred.findings, self.report.findings)
        self.assertEqual(deferred.approval.status, "decision_recorded")
        self.assertEqual(self.jobs.get(job.scan_id).last_resume_error, "github_unavailable")

    async def test_old_comment_replay_does_not_reset_exhausted_retry_budget(self):
        paused = await self.pause()
        command = self.command(paused.approval)
        await self.workflow.submit_decision(self.job.scan_id, command, "alice", event_id="github-comment:20")
        with self.jobs.connection() as database:
            database.execute("UPDATE jobs SET status='awaiting_approval',resume_attempts=5,resume_not_before=NULL WHERE scan_id=?", (self.job.scan_id,))
        await self.workflow.submit_decision(self.job.scan_id, command, "alice", event_id="github-comment:20")
        self.assertEqual(self.jobs.get(self.job.scan_id).resume_attempts, 5)
        self.assertEqual(self.jobs.get(self.job.scan_id).status, "awaiting_approval")
        await self.workflow.submit_decision(self.job.scan_id, command, "alice", event_id="github-comment:21")
        self.assertEqual(self.jobs.get(self.job.scan_id).resume_attempts, 0)
        self.assertEqual(self.jobs.get(self.job.scan_id).status, "resume_queued")


class WorkflowSettingsTests(unittest.TestCase):
    def base(self):
        return {"webhook_secret": "w"*32, "api_token": "r"*32, "allowed_repositories": ["example/demo"]}

    def test_approval_token_cannot_be_scan_token(self):
        with self.assertRaises(ValidationError):
            Settings(**self.base(), approvers=["alice"], approval_tokens={"alice": "r"*32})

    def test_unknown_approvers_duplicate_tokens_and_short_tokens_rejected(self):
        cases = [({"bob": "a"*32}, ["alice"]), ({"alice": "a"*32, "bob": "a"*32}, ["alice", "bob"]),
                 ({"alice": "short-secret-sentinel"}, ["alice"])]
        for tokens, actors in cases:
            with self.subTest(actors=actors), self.assertRaises(ValidationError) as caught:
                Settings(**self.base(), approvers=actors, approval_tokens=tokens)
            self.assertNotIn("short-secret-sentinel", str(caught.exception))

    def test_comment_posting_requires_graph_and_separate_token(self):
        with self.assertRaises(ValidationError):
            Settings(**self.base(), post_comments_enabled=True)

    def test_comment_write_token_must_differ_from_repository_read_token(self):
        with self.assertRaises(ValidationError):
            Settings(**self.base(), graph_enabled=True, post_comments_enabled=True,
                     github_token="shared-github-token", github_comment_token="shared-github-token")

    def test_graph_fixer_requires_human_allowlist_and_github_read_identity(self):
        with self.assertRaises(ValidationError):
            Settings(**self.base(), graph_enabled=True, triage_enabled=True, fixes_enabled=True,
                     anthropic_api_key="provider-key", llm_model="test-model")


if __name__ == "__main__":
    unittest.main()

