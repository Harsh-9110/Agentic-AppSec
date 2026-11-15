"""Runner contracts use test doubles here, never benchmark success observations."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from pydantic import BaseModel

from app.llm.base import LLMError, StructuredResponse, TokenUsage
from app.schemas.scanning import ScannerResult
from evals.runner import (CountingProvider, EvalError, EvalSettings, evaluate_case,
                          load_authored_cases, load_external_cases, load_pricing, validate_spec)


class RunnerInputTests(unittest.TestCase):
    def test_all_authored_labels_bind_to_exact_current_data_bytes(self):
        cases = load_authored_cases()
        self.assertTrue(cases)
        for case in cases:
            validate_spec(case)
            self.assertEqual(set(case.source_hashes), set(case.files))
            for issue in case.ground_truth:
                self.assertIn(issue.file, case.files)

    def test_mutated_source_and_symlink_roots_are_rejected(self):
        original = load_authored_cases()[0]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / original.files[0]
            target.parent.mkdir(parents=True)
            target.write_text("changed untrusted source\n")
            copied = original.model_copy(update={"root": root})
            with self.assertRaises(EvalError):
                validate_spec(copied)
            target.unlink()
            target.symlink_to(original.root / original.files[0])
            with self.assertRaises(ValueError):
                validate_spec(copied)

    def test_missing_upstream_cache_is_not_a_zero_finding_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            available, missing, provenance = load_external_cases(Path(folder))
        self.assertEqual(available, [])
        self.assertEqual({c.benchmark for c in missing}, {"juice-shop", "dvwa"})
        for case in missing:
            self.assertEqual(case.scanner_status, "unavailable")
            self.assertIsNone(case.latency_ms)
            self.assertEqual(case.ground_truth, [])
        self.assertTrue(all(len(b["revision"]) == 40 for b in provenance["revisions"]))

    def test_pricing_is_optional_and_never_guessed(self):
        self.assertIsNone(load_pricing(None))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "prices.json"
            path.write_text('{"not":"a rate list"}')
            with self.assertRaises(EvalError):
                load_pricing(path)


class RunnerBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_scanner_gets_only_selected_source_without_ground_truth_manifest(self):
        spec = load_authored_cases()[0]
        observed = []

        async def scanner(root, files, timeout_seconds):
            observed.append([p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()])
            return ScannerResult(scanner="semgrep", status="completed")

        with patch.dict("evals.runner.SCANNERS", {"semgrep": scanner}):
            result = await evaluate_case(spec, EvalSettings(), mode="scan", scanners=["semgrep"], timeout=1)
        self.assertEqual(observed, [spec.files])
        self.assertEqual(result.scanner_status, "completed")
        self.assertEqual(result.triage_status, "not_run")
        self.assertGreaterEqual(result.stage_latency_ms["scanner"], 0)

    async def test_missing_tools_never_produce_a_completed_empty_scan(self):
        spec = load_authored_cases()[0]
        scanner = AsyncMock(return_value=ScannerResult(scanner="semgrep", status="error", error="missing_tool"))
        with patch.dict("evals.runner.SCANNERS", {"semgrep": scanner}), patch("evals.runner.shutil.which", return_value=None):
            result = await evaluate_case(spec, EvalSettings(), mode="pipeline", scanners=["semgrep"], timeout=1)
        self.assertEqual(result.scanner_status, "unavailable")
        self.assertEqual(result.triage_status, "unavailable")
        self.assertEqual(result.llm_calls, [])
        self.assertGreaterEqual(result.latency_ms, 0)

    async def test_pipeline_does_not_substitute_a_provider_when_configuration_missing(self):
        spec = load_authored_cases()[0]
        scanner = AsyncMock(return_value=ScannerResult(scanner="semgrep", status="completed"))
        settings = EvalSettings(anthropic_api_key=None, llm_model=None)
        with patch.dict("evals.runner.SCANNERS", {"semgrep": scanner}):
            result = await evaluate_case(spec, settings, mode="pipeline", scanners=["semgrep"], timeout=1)
        self.assertEqual(result.scanner_status, "completed")
        self.assertEqual(result.triage_status, "unavailable")
        self.assertIn("model_not_configured", result.notes)
        self.assertEqual(result.llm_calls, [])

    async def test_record_provider_rejected_billable_response_without_losing_usage(self):
        usage = TokenUsage(input_tokens=12, output_tokens=3)
        provider = AsyncMock()
        provider.complete_structured.side_effect = LLMError("provider_truncated", usage=usage)
        records = []
        wrapper = CountingProvider(provider, records, "test-model")
        with self.assertRaises(LLMError):
            await wrapper.complete_structured(system="trusted", user="untrusted", response_model=BaseModel, trace_id="unit-only")
        self.assertEqual(records[0].usage, usage)
        self.assertEqual(records[0].status, "error")
        self.assertEqual(records[0].error_code, "provider_truncated")

    async def test_transport_failure_usage_is_unknown_and_retries_are_separate_calls(self):
        provider = AsyncMock()
        provider.complete_structured.side_effect = [LLMError("provider_timeout"), LLMError("provider_timeout")]
        records = []
        wrapper = CountingProvider(provider, records, "test-model")
        for _ in range(2):
            with self.assertRaises(LLMError):
                await wrapper.complete_structured()
        self.assertEqual(len(records), 2)
        self.assertTrue(all(record.usage is None for record in records))

    async def test_success_records_provider_model_and_actual_usage(self):
        class Answer(BaseModel):
            accepted: bool

        provider = AsyncMock()
        provider.complete_structured.return_value = StructuredResponse(
            output=Answer(accepted=True), usage=TokenUsage(input_tokens=8, output_tokens=2),
            provider="anthropic", model="observed-model")
        records = []
        wrapper = CountingProvider(provider, records, "configured-model")
        wrapper.stage = "reviewer"
        await wrapper.complete_structured()
        self.assertEqual(records[0].model, "observed-model")
        self.assertEqual(records[0].stage, "reviewer")
        self.assertEqual(records[0].usage.output_tokens, 2)


if __name__ == "__main__":
    unittest.main()
