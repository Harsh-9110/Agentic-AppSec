"""Exercise scan -> triage -> durable/API report boundaries without external services."""

import asyncio
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from pydantic import ValidationError

from app.config import Settings
from app.llm.base import TokenUsage
from app.schemas.jobs import ScanJob, ScanRequest
from app.schemas.scanning import Finding, ScanReport, ScannerResult
from app.schemas.triage import TriageDecision, TriageOutcome, TriageReport, Verdict
from app.service import ScanService
from app.store import JobStore
from app.tools.github import GitHubSnapshot


class PipelineTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.settings = Settings(
            webhook_secret="w" * 32, api_token="t" * 32, github_token="read-token",
            allowed_repositories=["example/demo"], data_dir=Path(self.temp.name),
            triage_enabled=True, anthropic_api_key="anthropic-secret-sentinel", llm_model="test-model",
        )
        now = datetime.now(UTC)
        self.job = ScanJob(
            scan_id="pipeline-scan", trace_id="pipeline-trace", status="running",
            created_at=now, updated_at=now,
            request=ScanRequest(repository="example/demo", pr_number=1, head_sha="a"*40),
        )
        self.finding = Finding(
            id="finding-1", scanner="semgrep", file="example.py", line=1,
            rule_id="appsec.python.eval", cwe=["CWE-95"], severity="high", message="Dynamic eval",
        )
        self.raw = ScanReport(
            scan_id=self.job.scan_id, trace_id=self.job.trace_id, changed_files=["example.py"],
            results=[ScannerResult(scanner="semgrep", status="completed", findings=[self.finding])],
        )
        client = MagicMock()

        async def snapshot(repository, pr_number, root, expected_head_sha=None):
            (root / "example.py").write_text("answer = 1\n")
            return GitHubSnapshot("a"*40, "b"*40, ["example.py"], [])

        client.snapshot_pull_request = AsyncMock(side_effect=snapshot)
        factory = self.enterContext(patch("app.service.GitHubClient"))
        factory.return_value.__aenter__ = AsyncMock(return_value=client)
        factory.return_value.__aexit__ = AsyncMock(return_value=None)
        self.enterContext(patch("app.service.scan_changed_files", AsyncMock(return_value=self.raw)))

    def valid_triage(self):
        return TriageReport(trace_id=self.job.trace_id, outcomes=[TriageOutcome(
            finding_id=self.finding.id, status="completed", suppressed=True,
            decision=TriageDecision(verdict=Verdict.false_positive, confidence=0.9,
                                    reasoning="The evaluated expression is a fixed trusted literal.",
                                    evidence_ids=["CWE-95"]),
            retrieval_ids=["CWE-95"], usage=TokenUsage(input_tokens=40, output_tokens=18),
        )])

    async def test_triage_runs_inside_snapshot_and_retains_raw_findings(self):
        roots = []

        async def triage(findings, root, *, trace_id):
            self.assertEqual(findings, [self.finding])
            self.assertEqual(trace_id, self.job.trace_id)
            self.assertTrue((root / "example.py").is_file())
            roots.append(root)
            return self.valid_triage()

        agent = MagicMock()
        agent.triage = AsyncMock(side_effect=triage)
        result = await ScanService(self.settings, agent)(self.job)
        self.assertEqual(result.findings, [self.finding])
        self.assertEqual(result.actionable_findings, [])
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.triage.outcomes[0].usage.input_tokens, 40)
        self.assertFalse(roots[0].exists())

    async def test_provider_failure_retains_every_raw_finding(self):
        agent = MagicMock()
        agent.triage = AsyncMock(side_effect=RuntimeError("secret-sentinel"))
        result = await ScanService(self.settings, agent)(self.job)
        self.assertEqual(result.actionable_findings, [self.finding])
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.triage.outcomes[0].error_code, "triage_unavailable")
        self.assertNotIn("secret-sentinel", result.model_dump_json())

    async def test_disabled_triage_does_not_call_provider(self):
        agent = MagicMock()
        agent.triage = AsyncMock()
        settings = self.settings.model_copy(update={"triage_enabled": False})
        result = await ScanService(settings, agent)(self.job)
        agent.triage.assert_not_awaited()
        self.assertIsNone(result.triage)
        self.assertEqual(result.actionable_findings, result.findings)

    async def test_total_deadline_keeps_findings(self):
        agent = MagicMock()
        cancelled = asyncio.Event()

        async def stuck(*args, **kwargs):
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

        agent.triage = AsyncMock(side_effect=stuck)
        settings = self.settings.model_copy(update={"triage_total_timeout_seconds": 1})
        result = await ScanService(settings, agent)(self.job)
        self.assertEqual(result.actionable_findings, [self.finding])
        self.assertEqual(result.status, "partial")
        self.assertTrue(cancelled.is_set())

    async def test_nested_triage_roundtrips_through_sqlite(self):
        store = JobStore(Path(self.temp.name) / "jobs.sqlite3")
        job, _ = store.enqueue(self.job.request, 1)
        report = self.raw.model_copy(update={"triage": self.valid_triage()})
        store.finish(job.scan_id, report)
        restored = store.get(job.scan_id).report
        self.assertEqual(restored, report)
        self.assertEqual(restored.actionable_findings, [])
        self.assertNotIn("actionable_findings", report.storage_dict())
        self.assertNotIn("suppressed_finding_ids", report.storage_dict()["triage"])

    async def test_missing_sdk_or_index_retains_scanner_output(self):
        # This deliberately lacks a provisioned index; no external request should occur.
        result = await ScanService(self.settings)(self.job)
        self.assertEqual(result.actionable_findings, [self.finding])
        self.assertEqual(result.status, "partial")

    async def test_mismatched_trace_or_omitted_finding_cannot_suppress(self):
        for invalid in [
            self.valid_triage().model_copy(update={"trace_id": "wrong-trace"}),
            TriageReport(trace_id=self.job.trace_id, outcomes=[]),
        ]:
            with self.subTest(trace=invalid.trace_id, outcomes=len(invalid.outcomes)):
                agent = MagicMock()
                agent.triage = AsyncMock(return_value=invalid)
                result = await ScanService(self.settings, agent)(self.job)
                self.assertEqual(result.actionable_findings, [self.finding])
                self.assertEqual(result.triage.outcomes[0].error_code, "triage_unavailable")

    async def test_scan_schema_rejects_foreign_triage(self):
        document = self.raw.storage_dict()
        document["triage"] = self.valid_triage().model_copy(update={"trace_id": "foreign"}).model_dump(mode="json", round_trip=True)
        import json
        with self.assertRaises(ValidationError):
            ScanReport.model_validate_json(json.dumps(document))


class Phase2SettingsTests(unittest.TestCase):
    def base(self):
        return {"webhook_secret": "w"*32, "api_token": "t"*32,
                "allowed_repositories": ["example/demo"]}

    def test_disabled_accepts_blank_compose_values(self):
        settings = Settings(**self.base(), llm_model="", anthropic_api_key="")
        self.assertIsNone(settings.llm_model)

    def test_enabled_requires_key_and_explicit_model(self):
        for extra in [{}, {"anthropic_api_key": "private-key"}, {"llm_model": "test-model"}]:
            with self.subTest(extra=tuple(extra)):
                with self.assertRaises(ValidationError):
                    Settings(**self.base(), triage_enabled=True, **extra)

    def test_anthropic_environment_alias(self):
        with patch.dict("os.environ", {"ANTHROPIC_API_KEY": "private-key"}, clear=False):
            settings = Settings(**self.base(), triage_enabled=True, llm_model="test-model")
            self.assertEqual(settings.anthropic_api_key.get_secret_value(), "private-key")

    def test_errors_do_not_print_key(self):
        with self.assertRaises(ValidationError) as caught:
            Settings(**self.base(), triage_enabled=True, anthropic_api_key="private-key-sentinel")
        self.assertNotIn("private-key-sentinel", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
