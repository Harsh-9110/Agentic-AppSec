"""Synthetic observation edge cases verify formulas, not benchmark performance."""

from decimal import Decimal
import unittest

from pydantic import ValidationError

from app.llm.base import TokenUsage
from app.schemas.fixes import (
    FixAttempt, FixOutcome, FixReport, PatchProposal, SandboxScan, TestRun,
    TextEdit, ValidatedPatch, VerificationResult,
)
from app.schemas.review import ReviewReport
from app.schemas.scanning import Finding
from app.schemas.triage import TriageDecision, TriageOutcome, TriageReport
from evals.metrics import compute_metrics, match_finding
from evals.models import CaseResult, GroundTruthIssue, IndependentFixEvidence, LLMCallRecord, ModelPricing


def issue(identity="vuln", line=3, positive=True, **changes):
    return GroundTruthIssue(**{"issue_id": identity, "file": "example.py", "start_line": line,
                               "end_line": line, "cwe": ["CWE-95"], "true_positive": positive,
                               **changes})


def finding(identity="hit", line=3, **changes):
    return Finding(**{"id": identity, "scanner": "semgrep", "file": "example.py", "line": line,
                      "rule_id": "python.eval", "severity": "high", "cwe": ["CWE-95"],
                      "message": "Synthetic metric fixture", **changes})


def case(identity="case", **changes):
    return CaseResult(**{
        "case_id": identity, "benchmark": "synthetic-metric-test", "ground_truth": [issue()],
        "findings": [finding()], "scanner_status": "completed",
        "scanner_statuses": {"semgrep": "completed", "bandit": "completed", "trivy": "skipped"},
        **changes,
    })


def outcome(identity="hit", verdict="true_positive", confidence=0.9, status="completed", suppressed=False):
    decision = TriageDecision.model_validate_json(
        '{"verdict":"' + verdict + '","confidence":' + str(confidence)
        + ',"reasoning":"Synthetic reasoning long enough for validation.","evidence_ids":["doc"]}',
    )
    return TriageOutcome(finding_id=identity, status=status, decision=decision,
                         suppressed=suppressed, retrieval_ids=["doc"])


def triage(*outcomes):
    return TriageReport(trace_id="trace", outcomes=list(outcomes))


def patch_and_verification():
    proposal = PatchProposal(target_file="example.py", original_sha256="a" * 64,
                             edits=[TextEdit(old_text="eval(value)", new_text="value")],
                             test_language="python_unittest", test_code="synthetic unit test",
                             explanation="Synthetic repair used only for metrics unit tests.")
    patch = ValidatedPatch(proposal=proposal, diff="synthetic diff", base_sha256="a" * 64,
                           candidate_sha256="b" * 64, changed_lines=1)
    baseline = TestRun(status="failed", exit_code=1, tests_run=1, failures=1, errors=0, skipped=0)
    candidate = TestRun(status="passed", exit_code=0, tests_run=1, failures=0, errors=0, skipped=0)
    rescan = SandboxScan(status="completed", scanner_statuses={
        "semgrep": "completed", "bandit": "completed", "trivy": "skipped",
    })
    verified = VerificationResult(status="verified", baseline=baseline, candidate=candidate,
                                  rescan=rescan, base_sha256="a" * 64, candidate_sha256="b" * 64)
    return patch, verified


class DetectionMetricTests(unittest.TestCase):
    def test_multi_scanner_duplicates_are_one_issue_and_missed_ground_truth_is_fn(self):
        record = case(ground_truth=[issue(), issue("missed", line=8)], findings=[
            finding(), finding("bandit-hit", scanner="bandit", rule_id="B307"),
        ])
        result = compute_metrics([record])
        self.assertEqual(result.raw.tp, 1)
        self.assertEqual(result.raw.fn, 1)
        self.assertEqual(result.raw.precision, 1)
        self.assertEqual(result.raw.recall, 0.5)
        self.assertEqual(result.raw.findings, 2)

    def test_negative_labels_are_explicit_and_unknown_findings_do_not_invent_fp(self):
        record = case(ground_truth=[issue(), issue("safe", line=5, positive=False)],
                      findings=[finding(), finding("safe-hit", line=5), finding("unlabelled", line=12)])
        result = compute_metrics([record])
        self.assertEqual((result.raw.tp, result.raw.fp), (1, 1))
        self.assertEqual(result.raw.precision, 0.5)
        self.assertEqual(result.label_coverage.unlabelled_findings, 1)

    def test_ambiguous_regions_and_their_truth_denominators_are_excluded(self):
        record = case(ground_truth=[issue("overlap1"), issue("overlap2")])
        result = compute_metrics([record])
        self.assertIsNone(result.raw.recall)
        self.assertEqual(result.label_coverage.ambiguous_findings, 1)
        self.assertEqual(result.label_coverage.ambiguous_issues, 2)
        self.assertEqual(result.cases_excluded_from_accuracy, 1)

    def test_matching_normalizes_paths_intervals_and_missing_cwe_rule_fallback(self):
        labelled = issue(file="src/example.py", start_line=2, end_line=5)
        self.assertEqual(match_finding(finding(file="./src\\example.py", line=4), [labelled]), [labelled])
        self.assertEqual(match_finding(finding(file="../src/example.py"), [labelled]), [])
        fallback = issue(rule_ids=["B307"])
        self.assertEqual(match_finding(finding(cwe=[], rule_id="B307"), [fallback]), [fallback])
        self.assertEqual(match_finding(finding(cwe=["CWE-89"], rule_id="B307"), [fallback]), [])

    def test_partial_scan_cannot_become_zero_false_negatives_or_successful_accuracy(self):
        record = case(scanner_status="partial", scanner_statuses={"semgrep": "completed", "bandit": "error", "trivy": "skipped"})
        result = compute_metrics([record])
        self.assertIsNone(result.raw.tp)
        self.assertIsNone(result.raw.fp)
        self.assertIsNone(result.raw.recall)
        self.assertEqual(result.label_coverage.incomplete_scan_findings, 1)

    def test_empty_and_unavailable_stages_are_na(self):
        summary = compute_metrics([])
        for value in [summary.raw.precision, summary.retained.recall, summary.triage.precision,
                      summary.false_positive_reduction.value, summary.fix_success.value,
                      summary.latency.average_scan_ms, summary.cost.total_usd]:
            self.assertIsNone(value)

    def test_complete_status_requires_all_declared_scanner_observations(self):
        with self.assertRaises(ValidationError):
            case(scanner_statuses={"semgrep": "completed"})
        valid_subset = case(requested_scanners=["semgrep"], scanner_statuses={"semgrep": "completed"})
        self.assertEqual(compute_metrics([valid_subset]).raw.tp, 1)


class TriageMetricTests(unittest.TestCase):
    def test_abstentions_and_low_confidence_fp_remain_operational_alerts(self):
        report = triage(outcome(status="manual_review", verdict="false_positive", confidence=0.6))
        result = compute_metrics([case(triage_status="partial", triage=report)])
        self.assertEqual(result.retained.tp, 1)
        self.assertEqual(result.retained.recall, 1)
        self.assertEqual(result.triage.abstained_positive, 1)
        self.assertEqual(result.triage.decision_coverage, 0)
        self.assertIsNone(result.triage.precision)
        self.assertEqual(result.triage.recall_with_abstention, 0)

    def test_provider_error_outcome_is_kept_and_counted_as_abstention(self):
        report = triage(TriageOutcome(finding_id="hit", status="error", error_code="provider_timeout"))
        result = compute_metrics([case(triage_status="partial", triage=report)])
        self.assertEqual(result.retained.tp, 1)
        self.assertEqual(result.triage.abstained_positive, 1)
        self.assertIsNone(result.false_positive_reduction.value)
        self.assertEqual(result.false_positive_reduction.unavailable_reason, "no_observed_triage_decisions")

    def test_wrong_suppression_reduces_operational_recall(self):
        report = triage(outcome(verdict="false_positive", suppressed=True))
        result = compute_metrics([case(triage_status="completed", triage=report)])
        self.assertEqual(result.raw.recall, 1)
        self.assertEqual(result.retained.recall, 0)
        self.assertEqual(result.triage.fn, 1)
        self.assertEqual(result.triage.incorrectly_suppressed_positive_findings, 1)

    def test_fp_reduction_uses_only_same_paired_cases_and_deduped_issues(self):
        paired = case("paired", ground_truth=[issue("safe", positive=False)], findings=[finding(), finding("second")],
                      triage_status="completed", triage=triage(outcome(verdict="false_positive", suppressed=True),
                                                               outcome("second", verdict="false_positive", suppressed=True)))
        unrelated = case("no-model", ground_truth=[issue("safe2", positive=False)])
        result = compute_metrics([paired, unrelated])
        self.assertEqual(result.raw.fp, 2)
        self.assertEqual(result.false_positive_reduction.denominator, 1)
        self.assertEqual(result.false_positive_reduction.value, 1)
        self.assertEqual(result.false_positive_reduction.evaluated_cases, 1)

    def test_classifier_decided_only_and_abstention_adjusted_recall_are_distinct(self):
        record = case(ground_truth=[issue(), issue("two", line=5)], findings=[finding(), finding("two-hit", line=5)],
                      triage_status="partial", triage=triage(outcome()))
        result = compute_metrics([record])
        self.assertEqual(result.triage.recall_decided_only, 1)
        self.assertEqual(result.triage.recall_with_abstention, 0.5)
        self.assertEqual(result.triage.decision_coverage, 0.5)

    def test_no_raw_fp_yields_undefined_reduction_not_invented_zero(self):
        result = compute_metrics([case(triage_status="completed", triage=triage(outcome()))])
        self.assertIsNone(result.false_positive_reduction.value)
        self.assertEqual(result.false_positive_reduction.denominator, 0)

    def test_unknown_model_finding_id_is_rejected(self):
        with self.assertRaises(ValidationError):
            case(triage=triage(outcome("invented")), triage_status="completed")


class FixMetricTests(unittest.TestCase):
    def record(self, independent=True, **changes):
        patch, verified = patch_and_verification()
        fixes = FixReport(trace_id="trace", outcomes=[FixOutcome(finding_id="hit", status="verified", attempts=[
            FixAttempt(number=1, proposal=patch.proposal, patch=patch, verification=verified),
        ])])
        evidence = [IndependentFixEvidence(finding_id="hit", candidate_sha256="b" * 64, status="completed", verification=verified)] if independent else []
        return case(fix_status="completed", fixes=fixes, independent_fixes=evidence, **changes)

    def test_producer_verified_flag_without_independent_execution_is_na(self):
        result = compute_metrics([self.record(independent=False)])
        self.assertIsNone(result.fix_success.value)
        self.assertEqual(result.fix_coverage.independently_unavailable_findings, 1)

    def test_fresh_baseline_failure_candidate_pass_clean_rescan_is_success(self):
        result = compute_metrics([self.record()])
        self.assertEqual(result.fix_success.value, 1)
        self.assertEqual(result.fix_success.denominator, 1)
        self.assertIsNone(result.reviewer_accepted_fix_success.value)

    def test_independent_candidate_failure_is_measured_failure(self):
        record = self.record()
        verification = record.independent_fixes[0].verification
        failed = verification.model_copy(update={"status": "rejected", "candidate": verification.baseline,
                                                  "rescan": None, "error_code": "candidate_test_failed"})
        record.independent_fixes[0].verification = failed
        result = compute_metrics([record])
        self.assertEqual(result.fix_success.value, 0)
        self.assertEqual(result.fix_success.denominator, 1)

    def test_hash_mismatch_or_incomplete_rescan_is_not_success_or_fake_failure(self):
        for changed in [{"candidate_sha256": "c" * 64},
                        {"rescan": SandboxScan(status="partial", scanner_statuses={"semgrep": "error"})}]:
            record = self.record()
            record.independent_fixes[0].verification = record.independent_fixes[0].verification.model_copy(update=changed)
            result = compute_metrics([record])
            self.assertIsNone(result.fix_success.value)
            self.assertEqual(result.fix_coverage.independently_unavailable_findings, 1)

    def test_passing_baseline_cannot_prove_a_fix(self):
        record = self.record()
        verification = record.independent_fixes[0].verification
        record.independent_fixes[0].verification = verification.model_copy(update={"baseline": verification.candidate})
        self.assertIsNone(compute_metrics([record]).fix_success.value)

    def test_one_known_success_and_one_unknown_attempt_never_claims_full_success_rate(self):
        known = self.record()
        known.case_id = "known"
        unknown = self.record(independent=False)
        unknown.case_id = "unknown"
        result = compute_metrics([known, unknown])
        self.assertIsNone(result.fix_success.value)
        self.assertEqual(result.fix_success.numerator, 1)
        self.assertEqual(result.fix_success.denominator, 2)
        self.assertEqual(result.fix_success.unavailable_reason, "incomplete_independent_coverage")
        self.assertEqual(result.conditional_independent_fix_success.value, 1)
        self.assertEqual(result.conditional_independent_fix_success.denominator, 1)
        self.assertEqual(result.fix_coverage.unknown_outcome_issues, 1)

    def test_budget_and_unprocessed_issues_reduce_verified_yield_without_inventing_attempts(self):
        record = self.record()
        record.requested_mode = "pipeline"
        record.ground_truth.append(issue("not-attempted", line=8))
        record.findings.append(finding("budget-hit", line=8))
        record.fixes.unprocessed_finding_ids.append("budget-hit")
        result = compute_metrics([record])
        self.assertEqual(result.fix_success.value, 1)
        self.assertEqual(result.verified_fix_yield.value, 0.5)
        self.assertEqual(result.fix_coverage.eligible_true_positive_issues, 2)
        self.assertEqual(result.fix_coverage.unattempted_issues, 1)
        self.assertEqual(result.fix_coverage.unprocessed_findings, 1)


class UsageLatencyMetricTests(unittest.TestCase):
    def pricing(self, **changes):
        return ModelPricing(**{"provider": "anthropic", "model": "explicit-model",
                               "input_per_million_usd": Decimal("2"), "output_per_million_usd": Decimal("4"),
                               "cache_creation_per_million_usd": Decimal("3"), "cache_read_per_million_usd": Decimal("0.5"),
                               **changes})

    def call(self, **changes):
        return LLMCallRecord(**{"stage": "triage", "provider": "anthropic", "model": "explicit-model",
                                "status": "completed", "usage": TokenUsage(input_tokens=100, output_tokens=20,
                                    cache_creation_input_tokens=30, cache_read_input_tokens=40), **changes})

    def test_explicit_cache_rates_are_separate_and_not_double_counted(self):
        result = compute_metrics([case(llm_calls=[self.call()])], [self.pricing()])
        expected = (100 * 2 + 20 * 4 + 30 * 3 + 40 * 0.5) / 1_000_000
        self.assertAlmostEqual(result.cost.total_usd, expected)
        self.assertEqual(result.tokens.input_tokens, 100)
        self.assertEqual(result.tokens.cache_read_input_tokens, 40)

    def test_one_unknown_call_makes_total_cost_and_full_tokens_unknown(self):
        record = case(llm_calls=[self.call(), self.call(status="error", usage=None, error_code="provider_timeout")])
        result = compute_metrics([record], [self.pricing()])
        self.assertIsNone(result.cost.total_usd)
        self.assertIsNone(result.cost.average_usd_per_scan)
        self.assertIsNone(result.tokens.input_tokens)
        self.assertEqual(result.tokens.observed_input_tokens, 100)
        self.assertEqual(result.tokens.unknown_usage_calls, 1)
        self.assertIsNotNone(result.cost.known_cost_subtotal_usd)

    def test_missing_prices_or_positive_cache_rate_are_na(self):
        record = case(llm_calls=[self.call()])
        self.assertIsNone(compute_metrics([record]).cost.total_usd)
        self.assertIsNone(compute_metrics([record], [self.pricing(cache_read_per_million_usd=None)]).cost.total_usd)

    def test_error_response_observed_tokens_are_included(self):
        result = compute_metrics([case(llm_calls=[self.call(status="error")])], [self.pricing()])
        self.assertEqual(result.tokens.input_tokens, 100)
        self.assertIsNotNone(result.cost.total_usd)

    def test_scanner_latency_is_separate_from_failure_probes_and_partial_pipeline(self):
        successful = case("done", requested_mode="pipeline", latency_ms=900,
                          stage_latency_ms={"scanner": 100, "triage": 300}, triage_status="unavailable")
        unavailable = case("unavailable", scanner_status="unavailable", latency_ms=2,
                           stage_latency_ms={"scanner": 1})
        result = compute_metrics([successful, unavailable])
        self.assertEqual(result.latency.average_scan_ms, 100)
        self.assertEqual(result.latency.average_failure_probe_ms, 1)
        self.assertIsNone(result.latency.average_pipeline_ms)
        self.assertEqual(result.latency.complete_pipeline_measurements, 0)

    def test_complete_pipeline_latency_needs_every_observed_stage(self):
        record = case(requested_mode="pipeline", latency_ms=900, stage_latency_ms={"scanner": 100},
                      triage_status="completed", triage=triage(outcome()), fix_status="completed",
                      fixes=FixReport(trace_id="trace", outcomes=[]), review=ReviewReport(trace_id="trace", outcomes=[]))
        result = compute_metrics([record])
        self.assertEqual(result.latency.average_pipeline_ms, 900)
        self.assertEqual(result.latency.complete_pipeline_measurements, 1)

    def test_duplicate_case_or_model_pricing_identity_is_rejected(self):
        with self.assertRaises(ValueError):
            compute_metrics([case(), case()])
        with self.assertRaises(ValueError):
            compute_metrics([case()], [self.pricing(), self.pricing()])

    def test_full_average_cost_cannot_silently_drop_an_unknown_or_incomplete_scan(self):
        complete = case("complete", requested_mode="pipeline", llm_calls=[self.call()],
                        triage_status="completed", triage=triage(outcome()), fix_status="completed",
                        fixes=FixReport(trace_id="trace", outcomes=[]), review=ReviewReport(trace_id="trace", outcomes=[]))
        incomplete = case("incomplete", requested_mode="pipeline", llm_calls=[self.call(status="error", usage=None)],
                          triage_status="partial")
        result = compute_metrics([complete, incomplete], [self.pricing()])
        self.assertIsNone(result.cost.total_usd)
        self.assertIsNone(result.cost.average_usd_per_scan)
        self.assertIsNotNone(result.cost.conditional_fully_priced_average_usd_per_scan)
        self.assertEqual(result.cost.fully_priced_scans, 1)
        self.assertEqual(result.cost.average_unavailable_reason, "unknown_token_usage")


if __name__ == "__main__":
    unittest.main()
