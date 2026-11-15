"""Observed-data reporting checks; synthetic unit fixtures are not benchmark runs."""

import copy
import importlib.util
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from app.schemas.scanning import Finding
from app.schemas.fixes import FixReport
from app.schemas.review import ReviewReport
from app.schemas.triage import TriageDecision, TriageOutcome, TriageReport, Verdict
from evals.models import CaseResult, GroundTruthIssue, LLMCallRecord
from evals.reporting import ReportingError, prepare_report, render_markdown, write_reports


def case_record(*, status="unavailable", triaged=False, case_id="case-1", benchmark="Python"):
    finding = Finding(
        id="finding", scanner="semgrep", file="example.py", line=2,
        rule_id="eval", cwe=["CWE-95"], severity="high", message="Review dynamic evaluation.",
    )
    complete = status == "completed"
    return CaseResult(
        case_id=case_id, benchmark=benchmark,
        ground_truth=[GroundTruthIssue(
            issue_id="constant-eval", file="example.py", start_line=2, end_line=2,
            cwe=["CWE-95"], true_positive=False,
            rationale="Fixed constant expression is a labelled negative fixture.",
        )],
        findings=[finding] if status in {"completed", "partial"} else [],
        scanner_status=status,
        scanner_statuses={"semgrep": "completed" if complete else "error",
                          "bandit": "completed" if complete else "error", "trivy": "skipped"},
        triage_status="completed" if triaged else "unavailable",
        triage=TriageReport(trace_id="unit-trace", outcomes=[TriageOutcome(
            finding_id="finding", status="completed", suppressed=True,
            retrieval_ids=["cwe-95"], decision=TriageDecision(
                verdict=Verdict.false_positive, confidence=0.99,
                reasoning="Only a fixed constant expression is evaluated in this fixture.",
                evidence_ids=["cwe-95"],
            ),
        )]) if triaged else None,
        fix_status="not_run", latency_ms=12.5, stage_latency_ms={"scanner": 12.5},
        notes=[] if complete else ["scanner executable unavailable"],
    )


def results_for(*cases):
    return {
        "schema_version": 1, "generated_at": "2026-11-14T00:00:00+00:00",
        "run_id": "unit-fixture-only", "config": {"requested_mode": "scan", "pricing": None,
        "scanners": ["semgrep", "bandit", "trivy"], "model": None, "repetitions": 1},
        "environment": {"fixture": "synthetic unit fixture; not benchmark evidence"},
        "provenance": {"fixture_manifest_sha256": "a" * 64,
                       "external_manifest_sha256": "b" * 64,
                       "scope": "reporting unit fixture"},
        "cases": [case.model_dump(mode="json", round_trip=True) for case in cases],
        "summary": {"untrusted_cached_summary": "must not be used"},
        "limitations": ["Synthetic reporting test observations only."],
    }


class EvalReportingDataTests(unittest.TestCase):
    def test_unavailable_scanners_and_models_are_not_zero_accuracy_or_cost(self):
        data = prepare_report(results_for(case_record()))
        self.assertIsNone(data.summary.false_positive_reduction.value)
        self.assertIsNone(data.summary.cost.average_usd_per_scan)
        self.assertIsNone(data.benchmarks[0].raw_findings)
        self.assertIsNone(data.benchmarks[0].retained_findings)
        text = render_markdown(data)
        self.assertIn("False-positive reduction | N/A", text)
        self.assertIn("Average model cost per scan (USD) | N/A", text)
        self.assertNotIn("False-positive reduction | 0.00%", text)

    def test_cached_metrics_are_ignored_and_recomputed_from_cases(self):
        results = results_for(case_record(status="completed", triaged=True))
        results["summary"] = {"false_positive_reduction": {"value": 0.12345},
                              "cost": {"average_usd_per_scan": 999999}}
        data = prepare_report(results)
        self.assertEqual(data.summary.false_positive_reduction.value, 1.0)
        self.assertIsNone(data.summary.cost.average_usd_per_scan)
        self.assertNotIn("999999", render_markdown(data))
        self.assertIn("False-positive reduction | 100.00%", render_markdown(data))

    def test_completed_scan_without_triage_has_raw_count_and_unknown_retained(self):
        data = prepare_report(results_for(case_record(status="completed")))
        self.assertEqual(data.benchmarks[0].raw_findings, 1)
        self.assertIsNone(data.benchmarks[0].retained_findings)
        self.assertEqual(data.benchmarks[0].complete_scan_ms, 12.5)
        self.assertIsNone(data.benchmarks[0].failed_attempt_ms)

    def test_partial_findings_and_failed_probe_latency_do_not_become_complete_scan_data(self):
        data = prepare_report(results_for(case_record(status="partial")))
        self.assertIsNone(data.benchmarks[0].raw_findings)
        self.assertIsNone(data.benchmarks[0].complete_scan_ms)
        self.assertEqual(data.benchmarks[0].failed_attempt_ms, 12.5)
        self.assertIsNone(data.full_pipeline_ms)
        self.assertIn("Average failed scan/probe attempt (ms) | 12.5", render_markdown(data))

    def test_pipeline_total_does_not_replace_recorded_scanner_stage_latency(self):
        case = case_record(status="completed")
        case.requested_mode = "pipeline"
        case.latency_ms = 9000
        case.stage_latency_ms = {"scanner": 5.0}
        data = prepare_report(results_for(case))
        self.assertEqual(data.benchmarks[0].complete_scan_ms, 5.0)
        self.assertIsNone(data.full_pipeline_ms)

    def test_pipeline_latency_follows_case_evidence_instead_of_wrapper_mode(self):
        case = case_record(status="completed")
        case.requested_mode = "pipeline"
        case.findings = []
        case.triage_status = "completed"
        case.triage = TriageReport(trace_id="unit-trace", outcomes=[])
        case.fix_status = "completed"
        case.fixes = FixReport(trace_id="unit-trace", outcomes=[])
        case.review = ReviewReport(trace_id="unit-trace", outcomes=[])
        case.latency_ms = 9000
        case.stage_latency_ms = {"scanner": 5.0}
        results = results_for(case)
        self.assertEqual(results["config"]["requested_mode"], "scan")
        data = prepare_report(results)
        self.assertEqual(data.benchmarks[0].complete_scan_ms, 5.0)
        self.assertEqual(data.full_pipeline_ms, 9000)
        self.assertEqual(data.full_pipeline_measurements, 1)

    def test_raw_and_retained_totals_use_the_same_complete_triage_cohort(self):
        data = prepare_report(results_for(
            case_record(status="completed", triaged=True, case_id="one"),
            case_record(status="completed", case_id="two"),
        ))
        self.assertEqual(data.benchmarks[0].raw_findings, 2)
        self.assertEqual(data.benchmarks[0].completed_triage, 1)
        self.assertIsNone(data.benchmarks[0].retained_findings)

    def test_source_unavailable_inventory_is_not_counted_as_a_scan_attempt(self):
        missing = case_record(case_id="missing", benchmark="External source")
        missing.latency_ms = None
        missing.stage_latency_ms = {}
        data = prepare_report(results_for(case_record(), missing))
        self.assertEqual(data.summary.cases_total, 2)
        self.assertEqual(sum(view.attempts for view in data.benchmarks), 1)
        self.assertEqual(sum(view.source_unavailable_entries for view in data.benchmarks), 1)
        self.assertIn("2 case entries; 1 recorded scanner-stage attempts", render_markdown(data))

    def test_metadata_notes_and_benchmark_names_are_escaped(self):
        case = case_record(benchmark="`danger` | <img src=x onerror=alert(1)>")
        case.notes = ["</td><script>alert('data')</script> | forged\nrow"]
        results = results_for(case)
        results["config"]["model"] = "<script>model</script>"
        text = render_markdown(results)
        self.assertNotIn("<script>", text)
        self.assertNotIn("<img", text)
        self.assertIn("&lt;script&gt;", text)
        self.assertIn("&#124;", text)
        self.assertIn("&#96;danger&#96;", text)

    def test_explicit_rates_recompute_cost_and_missing_rates_remain_unknown(self):
        case = case_record(status="completed", triaged=True)
        case.requested_mode = "pipeline"
        case.fix_status = "completed"
        case.fixes = FixReport(trace_id="unit-trace", outcomes=[])
        case.review = ReviewReport(trace_id="unit-trace", outcomes=[])
        case.llm_calls = [LLMCallRecord(
            stage="triage", provider="test-provider", model="unit-model", status="completed",
            usage={"input_tokens": 10, "output_tokens": 2},
        )]
        results = results_for(case)
        self.assertIsNone(prepare_report(results).summary.cost.average_usd_per_scan)
        results["config"]["pricing"] = [{
            "provider": "test-provider", "model": "unit-model",
            "input_per_million_usd": "1", "output_per_million_usd": "2",
        }]
        data = prepare_report(results)
        self.assertAlmostEqual(data.summary.cost.average_usd_per_scan, 0.000014)
        self.assertIn("$1.4e-05", render_markdown(data))

    def test_observation_and_policy_fingerprint_ignores_cached_summary_but_binds_source(self):
        results = results_for(case_record())
        original = prepare_report(results).observation_sha256
        modified = copy.deepcopy(results)
        modified["summary"] = {"forged": True}
        self.assertEqual(original, prepare_report(modified).observation_sha256)
        modified["config"]["model"] = "different-model-policy"
        self.assertNotEqual(original, prepare_report(modified).observation_sha256)

    def test_invalid_schema_and_claimed_complete_scan_are_rejected(self):
        with self.assertRaises(ReportingError):
            prepare_report({"schema_version": 99, "cases": [], "config": {}})
        results = results_for(case_record(status="completed"))
        results["cases"][0]["scanner_statuses"] = {}
        with self.assertRaises(ReportingError):
            prepare_report(results)

    def test_empty_observations_do_not_generate_effectiveness_numbers(self):
        data = prepare_report(results_for())
        self.assertEqual(data.summary.cases_total, 0)
        self.assertIsNone(data.summary.fix_success.value)
        self.assertEqual(data.benchmarks, ())
        self.assertIn("No recorded observations", render_markdown(data))


@unittest.skipUnless(importlib.util.find_spec("matplotlib"), "matplotlib is not installed")
class EvalReportingChartTests(unittest.TestCase):
    def test_exports_real_png_and_svg_with_na_panels_from_unavailable_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            outputs = write_reports(results_for(case_record()), Path(directory))
            self.assertEqual(set(outputs), {"markdown", "chart_png", "chart_svg"})
            self.assertEqual(outputs["chart_png"].read_bytes()[:8], b"\x89PNG\r\n\x1a\n")
            svg = outputs["chart_svg"].read_text()
            self.assertEqual(ET.fromstring(svg).tag, "{http://www.w3.org/2000/svg}svg")
            self.assertIn("N/A", svg)
            self.assertIn("Observed execution coverage", svg)
            self.assertIn("1 case entries", svg)
            self.assertIn("1 recorded scan attempts", svg)
            self.assertIn("0 completed scanner results", svg)
            self.assertIn("failed", svg.lower())
            self.assertIn("False-positive reduction | N/A", outputs["markdown"].read_text())


if __name__ == "__main__":
    unittest.main()
