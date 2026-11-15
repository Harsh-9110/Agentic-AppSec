"""Durable general status comments: actual SQLite, fake GitHub, no live writes."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx

from app.approvals.artifacts import build_approval_artifact
from app.approvals.store import ApprovalStore
from app.comments.service import StatusCommentService
from app.comments.status import _finish, _frame, render_failure_comment, render_status_comment
from app.comments.store import StatusCommentError, StatusCommentRecord, StatusCommentStore
from app.config import Settings
from app.schemas.jobs import ScanRequest
from app.schemas.scanning import Finding, ScannerResult, ScanReport
from app.schemas.triage import TriageDecision, TriageOutcome, TriageReport, Verdict
from app.store import JobStore
from app.tools.github_approvals import GitHubApprovalClient
from tests.runtime.test_approval_runtime import reviewed_report
from tests.runtime.test_github_approvals_runtime import FakeApprovalGitHub

HEAD = "c" * 40


def clean_report(job) -> ScanReport:
    return ScanReport(
        scan_id=job.scan_id, trace_id=job.trace_id, head_sha=HEAD,
        changed_files=["example.java"], results=[
            ScannerResult(scanner="semgrep", status="completed"),
            ScannerResult(scanner="bandit", status="skipped"),
            ScannerResult(scanner="trivy", status="skipped"),
        ],
    )


def reviewed_for(job) -> ScanReport:
    report = reviewed_report(job.scan_id)
    return ScanReport.model_validate_json(
        report.model_dump_json(round_trip=True).replace(report.trace_id, job.trace_id)
    )


def outbox_record(job, report=None) -> StatusCommentRecord:
    body, marker = render_status_comment(job, report or clean_report(job))
    return StatusCommentRecord(
        message_id=hashlib.sha256(marker.encode()).hexdigest(), scan_id=job.scan_id,
        trace_id=job.trace_id, repository=job.request.repository, pr_number=job.request.pr_number,
        head_sha=HEAD, body=body, marker=marker,
    )


class StatusFixtures(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.jobs = JobStore(self.directory / "jobs.sqlite3")
        self.job, _ = self.jobs.enqueue(
            ScanRequest(repository="example/demo", pr_number=7, head_sha=HEAD), 100,
        )


class StatusRenderingTests(StatusFixtures):
    def test_clean_scanner_result_is_scoped_and_cannot_approve(self) -> None:
        body, marker = render_status_comment(self.job, clean_report(self.job))
        self.assertIn("No vulnerabilities were reported by the completed scanners", body)
        self.assertIn(HEAD, body)
        self.assertIn(self.job.trace_id, body)
        self.assertIn("GET /api/v1/scans/", body)
        self.assertIn("cannot approve a patch", body)
        self.assertNotIn("/appsec approve", body)
        self.assertIn(marker, body.splitlines())
        self.assertLessEqual(len(body.encode()), 60000)

    def test_no_completed_scanner_does_not_claim_clean(self) -> None:
        report = clean_report(self.job).model_copy(update={"results": []})
        body, _ = render_status_comment(self.job, report)
        self.assertIn("No scanner completed with applicable files", body)
        self.assertNotIn("No vulnerabilities were reported", body)

    def test_partial_scanner_error_omits_raw_error_text(self) -> None:
        report = clean_report(self.job).model_copy(update={
            "results": [ScannerResult(scanner="semgrep", status="error", error="Authorization: SECRET")],
            "excluded_files": ["unsupported.bin"],
        })
        body, _ = render_status_comment(self.job, report)
        self.assertIn("scan failed", body)
        self.assertNotIn("Authorization: SECRET", body)
        self.assertIn("has_error", body)

    def test_findings_are_literal_bounded_and_mentions_are_neutralized(self) -> None:
        attack = "</pre></details><script>run()</script> @everyone ```\n\u202e"
        findings = [Finding(id=f"finding-{index}", scanner="semgrep", file=attack,
                            line=1, rule_id=attack, severity="high", message=attack * 1000)
                    for index in range(40)]
        report = clean_report(self.job).model_copy(update={
            "results": [ScannerResult(scanner="semgrep", status="completed", findings=findings)],
        })
        body, _ = render_status_comment(self.job, report)
        self.assertIn("20 of 40", body)
        self.assertNotIn("<script>", body)
        self.assertNotIn("@everyone", body)
        self.assertNotIn("\u202e", body)
        self.assertIn("&#64;everyone", body)
        self.assertIn("Truncated", body)
        self.assertLessEqual(len(body.encode()), 60000)

    def test_confident_false_positives_are_counted_without_claiming_scanner_clean(self) -> None:
        original = reviewed_for(self.job)
        triage = TriageReport(trace_id=self.job.trace_id, outcomes=[TriageOutcome(
            finding_id="finding", status="completed", suppressed=True,
            retrieval_ids=["cwe-test"], decision=TriageDecision(
                verdict=Verdict.false_positive, confidence=0.99,
                reasoning="The value comes from a fixed reviewed literal in this test.",
                evidence_ids=["cwe-test"],
            ),
        )])
        report = original.model_copy(update={"triage": triage, "fixes": None, "review": None})
        body, _ = render_status_comment(self.job, report)
        self.assertIn("confident false positives", body)
        self.assertIn("suppressed_false_positives", body)
        self.assertNotIn("No vulnerabilities were reported", body)

    def test_rejected_reviewer_candidate_source_is_omitted(self) -> None:
        report = reviewed_for(self.job)
        report.fixes.outcomes[0].attempts[0].patch.diff = "UNSAFE-SECRET-CANDIDATE"
        report.review.outcomes[0].status = "rejected"
        body, _ = render_status_comment(self.job, report)
        self.assertIn("Coverage or agent processing is incomplete", body)
        self.assertIn("Rejected or errored reviewer candidates", body)
        self.assertNotIn("UNSAFE-SECRET-CANDIDATE", body)

    def test_pending_approval_is_reserved_for_dedicated_gate_comment(self) -> None:
        report = reviewed_for(self.job)
        artifact = build_approval_artifact(report, "example/demo", 7)
        approval = ApprovalStore(self.directory / "approvals.sqlite3").put_pending(artifact)
        with self.assertRaisesRegex(ValueError, "pending_approval"):
            render_status_comment(self.job, report.model_copy(update={"approval": approval}))

    def test_final_human_decisions_have_distinct_status_markers(self) -> None:
        report = reviewed_for(self.job)
        artifact = build_approval_artifact(report, "example/demo", 7)
        pending = ApprovalStore(self.directory / "approvals.sqlite3").put_pending(artifact)
        markers = []
        for status, action in [("approved", "approve"), ("rejected", "reject")]:
            approval = pending.model_copy(update={
                "status": status, "action": action, "actor": "alice", "event_id": "decision-1",
            })
            body, marker = render_status_comment(self.job, report.model_copy(update={"approval": approval}))
            self.assertIn(f"A human {status}", body)
            self.assertNotIn("/appsec approve", body)
            self.assertIn(artifact.artifact_digest, body)
            self.assertIn("Diff preview:", body)
            markers.append(marker)
        self.assertNotEqual(*markers)

    def test_failure_body_never_copies_stored_error(self) -> None:
        failed = self.job.model_copy(update={"status": "failed", "error": "Bearer secret-token @everyone"})
        body, _ = render_failure_comment(failed)
        self.assertIn("could not produce a complete report", body)
        self.assertNotIn("secret-token", body)
        self.assertNotIn("@everyone", body)

    def test_three_large_unicode_and_entity_patch_previews_keep_total_byte_budget(self) -> None:
        original = reviewed_for(self.job)
        findings, triage, fixes, reviews = [], [], [], []
        for index in range(3):
            identifier = f"finding-{index}"
            findings.append(original.findings[0].model_copy(update={
                "id": identifier, "file": "💣" * 120 + ".py", "rule_id": "<&>💣" * 125,
                "message": "<script>@everyone💣</script>" * 1000,
            }))
            triage.append(original.triage.outcomes[0].model_copy(update={"finding_id": identifier}))
            candidate = copy.deepcopy(original.fixes.outcomes[0])
            candidate.finding_id = identifier
            patch = candidate.attempts[0].patch
            patch.diff = ("<&>@everyone💣" * 20000)[:150000]
            patch.proposal.test_code = ("<&>@everyone💣" * 2000)[:20000]
            patch.proposal.target_file = "💣" * 120 + ".py"
            candidate.attempts[0].proposal = patch.proposal
            fixes.append(candidate)
            reviews.append(original.review.outcomes[0].model_copy(update={"finding_id": identifier}))
        report = original.model_copy(update={
            "results": [ScannerResult(scanner="semgrep", status="completed", findings=findings)],
            "triage": original.triage.model_copy(update={"outcomes": triage}),
            "fixes": original.fixes.model_copy(update={"outcomes": fixes}),
            "review": original.review.model_copy(update={"outcomes": reviews}),
        })
        body, _ = render_status_comment(self.job, report)
        self.assertLessEqual(len(body.encode("utf-8")), 60000)
        self.assertEqual(body.count("<summary>Reviewed candidate"), 3)
        self.assertIn("Truncated", body)
        self.assertNotIn("@everyone", body)
        self.assertNotIn("<script>", body)

    def test_independent_total_budget_fallback_keeps_identity_and_summary(self) -> None:
        fallback = _frame(self.job, HEAD, "partial") + "Scanner summary: incomplete.\n"
        body, marker = _finish(self.job, "💣" * 30000, fallback=fallback)
        self.assertIn(self.job.trace_id, body)
        self.assertIn(HEAD, body)
        self.assertIn("Scanner summary: incomplete", body)
        self.assertIn("Detailed previews were omitted", body)
        self.assertIn(marker, body.splitlines())
        self.assertLessEqual(len(body.encode()), 60000)


class StatusOutboxTests(StatusFixtures):
    def setUp(self) -> None:
        super().setUp()
        self.database = self.directory / "status-comments.sqlite3"
        self.outbox = StatusCommentStore(self.database)
        self.record = outbox_record(self.job)

    def test_enqueue_is_immutable_idempotent_and_restart_durable(self) -> None:
        first = self.outbox.enqueue(self.record)
        self.assertEqual(self.outbox.enqueue(self.record), first)
        restarted = StatusCommentStore(self.database)
        self.assertEqual(restarted.get(first.message_id), first)
        conflict = self.record.model_copy(update={"body": self.record.body + "extra"})
        with self.assertRaisesRegex(StatusCommentError, "identity_conflict"):
            restarted.enqueue(conflict)

    def test_concurrent_claims_deliver_one_lease(self) -> None:
        self.outbox.enqueue(self.record)
        with ThreadPoolExecutor(max_workers=2) as executor:
            claimed = list(executor.map(lambda _: StatusCommentStore(self.database).claim(), range(2)))
        self.assertEqual(sum(item is not None for item in claimed), 1)

    def test_expired_lease_reclaims_and_rejects_old_completion(self) -> None:
        self.outbox.enqueue(self.record)
        now = datetime.now(UTC)
        first = self.outbox.claim(now=now, lease_seconds=1)
        second = StatusCommentStore(self.database).claim(now=now + timedelta(seconds=2))
        self.assertEqual(second.attempts, 2)
        self.assertNotEqual(first.lease_token, second.lease_token)
        self.assertFalse(self.outbox.posted(first, 1))
        self.assertTrue(self.outbox.posted(second, 2))
        self.assertEqual(self.outbox.get(second.message_id).comment_id, 2)

    def test_delivery_retries_are_bounded_with_backoff_and_safe_errors(self) -> None:
        self.outbox.enqueue(self.record)
        now = datetime.now(UTC)
        for attempt in range(1, 4):
            claimed = self.outbox.claim(now=now)
            self.assertEqual(claimed.attempts, attempt)
            self.assertTrue(self.outbox.failed(claimed, now=now))
            self.assertIsNone(self.outbox.claim(now=now))
            now += timedelta(seconds=61)
        dead = self.outbox.get(self.record.message_id)
        self.assertEqual(dead.status, "dead")
        self.assertEqual(dead.error_code, "comment_unavailable")
        self.assertIsNone(self.outbox.claim(now=now + timedelta(days=1)))

    def test_capacity_preserves_pending_and_prunes_terminal_only(self) -> None:
        outbox = StatusCommentStore(self.database, max_rows=1)
        outbox.enqueue(self.record)
        other = self.record.model_copy(update={"message_id": "f" * 64, "body": self.record.body + "other"})
        with self.assertRaisesRegex(StatusCommentError, "outbox_full"):
            outbox.enqueue(other)
        claimed = outbox.claim()
        outbox.posted(claimed, 10)
        outbox.enqueue(other)
        self.assertIsNone(outbox.get(self.record.message_id))
        self.assertEqual(outbox.get(other.message_id), other)

    def test_reconciliation_cursor_is_durable_and_does_not_regress(self) -> None:
        self.assertEqual(self.outbox.cursor(), ("", ""))
        now = datetime.now(UTC)
        self.outbox.advance_cursor(now, "b")
        self.outbox.advance_cursor(now, "a")
        self.assertEqual(StatusCommentStore(self.database).cursor(), (now.isoformat(), "b"))


class FakeStatusGateway:
    def __init__(self):
        self.head_sha, self.state = HEAD, "open"
        self.posts: list[tuple] = []
        self.comments: dict[str, int] = {}
        self.raise_error = False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def get_pr_identity(self, *_):
        if self.raise_error:
            raise RuntimeError("Authorization: secret-never-log-this")
        return SimpleNamespace(head_sha=self.head_sha, state=self.state)

    async def post_review_comment(self, repository, number, body, marker):
        self.posts.append((repository, number, body, marker))
        return self.comments.setdefault(marker, len(self.comments) + 1)


class StatusServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.settings = Settings(
            webhook_secret="w" * 32, api_token="t" * 32, github_token="read-token",
            allowed_repositories=["example/demo"], data_dir=self.directory,
            graph_enabled=True, post_comments_enabled=True, github_comment_token="comment-token",
        )
        self.jobs = JobStore(self.directory / "jobs.sqlite3")
        self.job, _ = self.jobs.enqueue(ScanRequest(repository="example/demo", pr_number=7, head_sha=HEAD), 100)
        self.gateway = FakeStatusGateway()
        self.service = StatusCommentService(self.settings, self.jobs, lambda: self.gateway)

    async def test_crash_after_scan_finish_is_reconciled_and_does_not_duplicate(self) -> None:
        self.jobs.finish(self.job.scan_id, clean_report(self.job))
        # No enqueue hook ran before restart; maintenance discovers the persisted result.
        restarted = StatusCommentService(self.settings, self.jobs, lambda: self.gateway)
        await restarted.maintenance()
        self.assertEqual(len(self.gateway.posts), 1)
        again = StatusCommentService(self.settings, self.jobs, lambda: self.gateway)
        await again.maintenance()
        self.assertEqual(len(self.gateway.posts), 1)
        self.assertNotEqual(again.outbox.cursor(), ("", ""))

    async def test_after_job_hook_and_reconciliation_are_idempotent(self) -> None:
        report = clean_report(self.job)
        self.jobs.finish(self.job.scan_id, report)
        queued = await self.service.enqueue_report(self.job, report)
        await asyncio.gather(self.service.maintenance(), self.service.maintenance())
        self.assertEqual(len(self.gateway.posts), 1)
        self.assertEqual(self.service.outbox.get(queued.message_id).status, "posted")

    async def test_failed_jobs_get_fixed_summary_without_exception_text(self) -> None:
        self.jobs.fail(self.job.scan_id, "Authorization: secret-never-log-this")
        await self.service.maintenance()
        self.assertEqual(len(self.gateway.posts), 1)
        self.assertIn("could not produce a complete report", self.gateway.posts[0][2])
        self.assertNotIn("secret-never-log-this", self.gateway.posts[0][2])

    async def test_stale_or_closed_pr_does_not_receive_old_conclusions(self) -> None:
        queued = await self.service.enqueue_report(self.job, clean_report(self.job))
        self.gateway.head_sha = "d" * 40
        await self.service.maintenance()
        self.assertEqual(self.gateway.posts, [])
        self.assertEqual(self.service.outbox.get(queued.message_id).status, "superseded")
        self.gateway.head_sha, self.gateway.state = HEAD, "closed"
        second, _ = self.jobs.enqueue(ScanRequest(repository="example/demo", pr_number=7, head_sha=HEAD), 100)
        closed = await self.service.enqueue_report(second, clean_report(second))
        await self.service.maintenance()
        self.assertEqual(self.gateway.posts, [])
        self.assertEqual(self.service.outbox.get(closed.message_id).status, "superseded")

    async def test_gateway_failures_are_retriable_and_do_not_leak_error(self) -> None:
        queued = await self.service.enqueue_report(self.job, clean_report(self.job))
        self.gateway.raise_error = True
        with self.assertLogs("appsec.audit", "INFO") as captured:
            await self.service.maintenance()
        record = self.service.outbox.get(queued.message_id)
        self.assertEqual(record.status, "error")
        self.assertEqual(record.error_code, "comment_unavailable")
        self.assertNotIn("secret-never-log-this", str(captured.output))

    async def test_pending_approval_uses_existing_approval_outbox(self) -> None:
        report = reviewed_for(self.job)
        pending = ApprovalStore(self.directory / "approvals.sqlite3").put_pending(
            build_approval_artifact(report, "example/demo", 7)
        )
        result = await self.service.enqueue_report(self.job, report.model_copy(update={"approval": pending}))
        self.assertIsNone(result)
        self.assertIsNone(self.service.outbox.claim())

    async def test_reconciliation_is_limited_and_cursor_advances_to_remaining_jobs(self) -> None:
        created = [self.job]
        for _ in range(10):
            job, _ = self.jobs.enqueue(ScanRequest(repository="example/demo", pr_number=7, head_sha=HEAD), 100)
            created.append(job)
        for job in created:
            self.jobs.finish(job.scan_id, clean_report(job))
        await self.service.maintenance()
        with self.service.outbox.connection() as database:
            self.assertEqual(database.execute("SELECT count(*) FROM status_comments").fetchone()[0], 10)
        await self.service.maintenance()
        with self.service.outbox.connection() as database:
            self.assertEqual(database.execute("SELECT count(*) FROM status_comments").fetchone()[0], 11)
        self.assertEqual(len(self.gateway.posts), 2)

    async def test_disabled_comments_or_disallowed_repo_cannot_queue(self) -> None:
        disabled = StatusCommentService(self.settings.model_copy(update={"post_comments_enabled": False}), self.jobs, lambda: self.gateway)
        self.assertIsNone(await disabled.enqueue_report(self.job, clean_report(self.job)))
        disallowed = self.job.model_copy(update={"request": ScanRequest(repository="other/demo", pr_number=7, head_sha=HEAD)})
        self.assertIsNone(await self.service.enqueue_report(disallowed, clean_report(self.job)))

    async def test_full_outbox_still_delivers_then_reconciles_waiting_job(self) -> None:
        self.service.outbox = StatusCommentStore(self.service.outbox.database, max_rows=1)
        second, _ = self.jobs.enqueue(ScanRequest(repository="example/demo", pr_number=7, head_sha=HEAD), 100)
        self.jobs.finish(self.job.scan_id, clean_report(self.job))
        self.jobs.finish(second.scan_id, clean_report(second))
        await self.service.maintenance()
        self.assertEqual(len(self.gateway.posts), 1)
        await self.service.maintenance()
        self.assertEqual(len(self.gateway.posts), 2)
        self.assertEqual(self.service.outbox.cursor()[1], second.scan_id)

    async def test_status_marker_reuses_gateway_own_actor_deduplication(self) -> None:
        api = FakeApprovalGitHub()
        marker = "<!-- appsec-status:scan-1:" + "f" * 64 + " -->"
        body = marker + "\nLiteral status evidence."
        async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
            github = GitHubApprovalClient("read-only-token", "comment-only-token", client)
            first = await github.post_review_comment("example/repo", 1, body, marker)
            second = await github.post_review_comment("example/repo", 1, body, marker)
        self.assertEqual(first, second)
        self.assertEqual(sum(request.method == "POST" for request in api.requests), 1)


if __name__ == "__main__":
    unittest.main()
