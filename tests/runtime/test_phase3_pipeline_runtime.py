"""Phase 3 service contracts. Generated fixtures are parsed as data, never executed."""

import asyncio
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from pydantic import ValidationError

from app.config import Settings
from app.schemas.fixes import (
    FixAttempt, FixOutcome, FixReport, PatchProposal, SandboxScan, TestRun, VerificationResult,
)
from app.schemas.jobs import ScanJob, ScanRequest
from app.schemas.scanning import Finding, ScanReport, ScannerResult
from app.schemas.triage import TriageDecision, TriageOutcome, TriageReport, TriageStatus, Verdict
from app.service import ScanService
from app.store import JobStore
from app.tools.github import GitHubSnapshot

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "fixer_demo"


class Phase3PipelineTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.settings = Settings(
            webhook_secret="w"*32, api_token="t"*32, github_token="read-only-token",
            allowed_repositories=["example/demo"], data_dir=Path(folder.name),
            triage_enabled=True, fixes_enabled=True,
            anthropic_api_key="private-key", llm_model="test-model",
        )
        now = datetime.now(UTC)
        self.job = ScanJob(
            scan_id="phase3-scan", trace_id="phase3-trace", status="running",
            request=ScanRequest(repository="example/demo", pr_number=7),
            created_at=now, updated_at=now,
        )
        self.finding = Finding.model_validate_json((FIXTURES / "finding.json").read_text())
        self.original = (FIXTURES / "security_target.py").read_bytes()
        self.raw = ScanReport(
            scan_id=self.job.scan_id, trace_id=self.job.trace_id, changed_files=[self.finding.file],
            results=[ScannerResult(scanner="semgrep", status="completed", findings=[self.finding])],
        )
        self.triage = MagicMock()
        self.triage.triage = AsyncMock(return_value=self.tp_report())
        client = MagicMock()

        async def snapshot(repository, pr_number, root, expected_head_sha=None):
            (root / self.finding.file).write_bytes(self.original)
            return GitHubSnapshot("a"*40, "b"*40, [self.finding.file], [])

        client.snapshot_pull_request = AsyncMock(side_effect=snapshot)
        factory = self.enterContext(patch("app.service.GitHubClient"))
        factory.return_value.__aenter__ = AsyncMock(return_value=client)
        factory.return_value.__aexit__ = AsyncMock(return_value=None)
        self.enterContext(patch("app.service.scan_changed_files", AsyncMock(return_value=self.raw)))

    def tp_report(self):
        return TriageReport(trace_id=self.job.trace_id, outcomes=[TriageOutcome(
            finding_id=self.finding.id, status="completed", retrieval_ids=["cwe-95"],
            decision=TriageDecision(verdict=Verdict.true_positive, confidence=0.95,
                                    reasoning="The caller controls the expression passed into eval.",
                                    evidence_ids=["cwe-95"]),
        )])

    def verified_report(self, root):
        from app.sandbox.patches import prepare_patch
        proposal = PatchProposal.model_validate_json((FIXTURES / "proposal.json").read_text())
        candidate = prepare_patch(root, self.finding.file, proposal)
        evidence = VerificationResult(
            status="verified", base_sha256=candidate.base_sha256,
            candidate_sha256=candidate.candidate_sha256,
            baseline=TestRun(status="failed", exit_code=1, tests_run=2, failures=1, errors=0, skipped=0),
            candidate=TestRun(status="passed", exit_code=0, tests_run=2, failures=0, errors=0, skipped=0),
            rescan=SandboxScan(status="completed", findings=[], scanner_statuses={
                "semgrep": "completed", "bandit": "completed", "trivy": "skipped",
            }),
        )
        return FixReport(trace_id=self.job.trace_id, outcomes=[FixOutcome(
            finding_id=self.finding.id, status="verified", attempts=[FixAttempt(
                number=1, proposal=proposal, patch=candidate, verification=evidence,
            )],
        )])

    async def test_verified_candidates_persist_without_hiding_raw_findings(self):
        roots = []

        async def fix(findings, root, changed_files, *, trace_id):
            roots.append(root)
            self.assertEqual(findings, [self.finding])
            self.assertEqual(changed_files, [self.finding.file])
            self.assertEqual(trace_id, self.job.trace_id)
            result = self.verified_report(root)
            self.assertEqual((root / self.finding.file).read_bytes(), self.original)
            return result

        agent = MagicMock()
        agent.fix = AsyncMock(side_effect=fix)
        report = await ScanService(self.settings, self.triage, agent)(self.job)
        self.assertEqual(report.fixes.verified_finding_ids, [self.finding.id])
        self.assertEqual(report.findings, [self.finding])
        self.assertEqual(report.actionable_findings, [self.finding])
        self.assertEqual(report.head_sha, "a"*40)
        self.assertEqual(report.status, "completed")
        self.assertFalse(roots[0].exists())
        store = JobStore(self.settings.data_dir / "jobs.sqlite3")
        job, _ = store.enqueue(self.job.request, 1)
        store.finish(job.scan_id, report)
        self.assertEqual(store.get(job.scan_id).report, report)
        self.assertNotIn("verified_finding_ids", report.storage_dict()["fixes"])

    async def test_false_positive_does_not_generate_patch(self):
        fp = TriageOutcome(
            finding_id=self.finding.id, status="completed", suppressed=True,
            retrieval_ids=["cwe-95"], decision=TriageDecision(
                verdict=Verdict.false_positive, confidence=0.9,
                reasoning="A hypothetical trusted constant would not create user-controlled execution.",
                evidence_ids=["cwe-95"],
            ),
        )
        self.triage.triage.return_value = TriageReport(trace_id=self.job.trace_id, outcomes=[fp])
        agent = MagicMock()
        agent.fix = AsyncMock()
        report = await ScanService(self.settings, self.triage, agent)(self.job)
        agent.fix.assert_not_awaited()
        self.assertEqual(report.fixes.outcomes, [])

    async def test_manual_review_is_not_treated_as_confirmed_true_positive(self):
        outcome = self.tp_report().outcomes[0].model_copy(update={"status": TriageStatus.manual_review})
        self.triage.triage.return_value = TriageReport(trace_id=self.job.trace_id, outcomes=[outcome])
        agent = MagicMock()
        agent.fix = AsyncMock()
        report = await ScanService(self.settings, self.triage, agent)(self.job)
        agent.fix.assert_not_awaited()
        self.assertEqual(report.actionable_findings, [self.finding])

    async def test_failed_fixer_retains_scanner_report_and_sanitizes_error(self):
        agent = MagicMock()
        agent.fix = AsyncMock(side_effect=RuntimeError("Authorization: secret-sentinel"))
        report = await ScanService(self.settings, self.triage, agent)(self.job)
        self.assertEqual(report.fixes.outcomes[0].status, "error")
        self.assertEqual(report.actionable_findings, [self.finding])
        self.assertEqual(report.status, "partial")
        self.assertNotIn("secret-sentinel", report.model_dump_json())

    async def test_wrong_trace_and_missing_coverage_are_rejected(self):
        for result in [FixReport(trace_id="foreign"), FixReport(trace_id=self.job.trace_id)]:
            with self.subTest(trace=result.trace_id):
                agent = MagicMock()
                agent.fix = AsyncMock(return_value=result)
                report = await ScanService(self.settings, self.triage, agent)(self.job)
                self.assertEqual(report.fixes.outcomes[0].error_code, "fixer_unavailable")
                self.assertEqual(report.actionable_findings, [self.finding])

    async def test_disabling_fixes_avoids_fixer(self):
        agent = MagicMock()
        agent.fix = AsyncMock()
        settings = self.settings.model_copy(update={"fixes_enabled": False})
        report = await ScanService(settings, self.triage, agent)(self.job)
        agent.fix.assert_not_awaited()
        self.assertIsNone(report.fixes)

    async def test_fixer_deadline_cancels_work_and_retains_raw_finding(self):
        cancelled = asyncio.Event()

        async def stuck(*args, **kwargs):
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

        agent = MagicMock()
        agent.fix = AsyncMock(side_effect=stuck)
        settings = self.settings.model_copy(update={"fixes_total_timeout_seconds": 1})
        report = await ScanService(settings, self.triage, agent)(self.job)
        self.assertTrue(cancelled.is_set())
        self.assertEqual(report.actionable_findings, [self.finding])
        self.assertEqual(report.status, "partial")

    async def test_fix_schema_cannot_attach_to_scan_without_confirmed_findings(self):
        wrong = self.raw.storage_dict()
        wrong["fixes"] = FixReport(trace_id="foreign").model_dump(mode="json", round_trip=True)
        import json
        with self.assertRaises(ValidationError):
            ScanReport.model_validate_json(json.dumps(wrong))


class Phase3SettingsTests(unittest.TestCase):
    def base(self):
        return {"webhook_secret": "w"*32, "api_token": "t"*32,
                "allowed_repositories": ["example/demo"]}

    def test_fixes_require_triage(self):
        with self.assertRaises(ValidationError):
            Settings(**self.base(), fixes_enabled=True)

    def test_more_than_two_retries_is_rejected(self):
        with self.assertRaises(ValidationError):
            Settings(**self.base(), fixes_max_retries=3)

    def test_default_compose_values_keep_fixes_off(self):
        settings = Settings(**self.base(), sandbox_docker_host="")
        self.assertFalse(settings.fixes_enabled)
        self.assertIsNone(settings.sandbox_docker_host)

    def test_remote_docker_engine_is_rejected(self):
        for endpoint in ["tcp://daemon:2375", "ssh://host", "unix:///socket,src=/etc"]:
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(ValidationError):
                    Settings(**self.base(), sandbox_docker_host=endpoint)


if __name__ == "__main__":
    unittest.main()
