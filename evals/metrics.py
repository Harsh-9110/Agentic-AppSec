"""Compute metrics only from recorded scanner/model/sandbox observations.

Detection scores are issue-level after matching exact normalized file paths,
overlapping line intervals and CWE identity (exact rule-ID fallback when a CWE
is unavailable). Ambiguous labels and unlabelled findings never become invented
false positives. Triage operational scores retain every abstention/error alert.
Classifier scores are secondary and explicitly report abstention coverage.
"""

from __future__ import annotations

from collections import defaultdict
from decimal import Decimal
import math
import re
from statistics import mean
from typing import Any

from app.agents.reviewer import patch_digest
from app.schemas.scanning import Finding
from evals.models import (
    CaseResult, CostMetrics, DetectionMetrics, EvaluationSummary, FixCoverage,
    GroundTruthIssue, LabelCoverage, LatencyMetrics, ModelPricing, RateMetric,
    TokenMetrics, TriageMetrics,
)


def normalize_path(value: str) -> str | None:
    path = value.replace("\\", "/")
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path) or any(ord(c) < 32 for c in path):
        return None
    parts = path.split("/")
    if ".." in parts:
        return None
    canonical = "/".join(part for part in parts if part not in {"", "."})
    return canonical or None


def _cwes(values: list[str]) -> set[str]:
    return {"CWE-" + str(int(match[1])) for value in values
            if (match := re.fullmatch(r"CWE-(\d+)", value, re.I))}


def match_finding(finding: Finding, issues: list[GroundTruthIssue]) -> list[GroundTruthIssue]:
    """Return all matching labels; callers exclude ambiguity rather than guess."""
    file = normalize_path(finding.file)
    if file is None:
        return []
    finding_cwes = _cwes(finding.cwe)
    matches = []
    for issue in issues:
        if file != normalize_path(issue.file):
            continue
        if finding.line > issue.end_line or (finding.end_line or finding.line) < issue.start_line:
            continue
        issue_cwes = _cwes(issue.cwe)
        cwe_match = bool(finding_cwes & issue_cwes)
        rule_fallback = (not finding_cwes or not issue_cwes) and finding.rule_id in issue.rule_ids
        if cwe_match or rule_fallback:
            matches.append(issue)
    return matches


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _case_matches(case: CaseResult) -> tuple[dict[str, GroundTruthIssue], set[str], int, int]:
    unique = {}
    ambiguous_ids = set()
    ambiguous_findings = unlabelled = 0
    for finding in case.findings:
        matches = match_finding(finding, case.ground_truth)
        if len(matches) == 1:
            unique[finding.id] = matches[0]
        elif matches:
            ambiguous_findings += 1
            ambiguous_ids.update(issue.issue_id for issue in matches)
        else:
            unlabelled += 1
    # An ambiguous annotation region is excluded from the truth denominator as
    # well as the finding numerator; it is not an alleged scanner false negative.
    unique = {key: issue for key, issue in unique.items() if issue.issue_id not in ambiguous_ids}
    return unique, ambiguous_ids, ambiguous_findings, unlabelled


def _detection(
    cases: list[CaseResult], mappings: dict[str, dict[str, GroundTruthIssue]],
    ambiguous: dict[str, set[str]], total_cases: int, *, retained: bool = False,
) -> DetectionMetrics:
    if not cases:
        return DetectionMetrics(excluded_cases=total_cases, unavailable_reason="no_complete_labelled_scans")
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    findings_count = 0
    for case in cases:
        suppressed = set(case.triage.suppressed_finding_ids) if retained and case.triage else set()
        available = [finding for finding in case.findings if finding.id not in suppressed]
        findings_count += len(available)
        detected = {mappings[case.case_id][finding.id].issue_id for finding in available
                    if finding.id in mappings[case.case_id]}
        positives = {issue.issue_id for issue in case.ground_truth
                     if issue.true_positive and issue.issue_id not in ambiguous[case.case_id]}
        negatives = {issue.issue_id for issue in case.ground_truth
                     if not issue.true_positive and issue.issue_id not in ambiguous[case.case_id]}
        counts["tp"] += len(positives & detected)
        counts["fp"] += len(negatives & detected)
        counts["fn"] += len(positives - detected)
        counts["tn"] += len(negatives - detected)
    return DetectionMetrics(
        evaluated_cases=len(cases), excluded_cases=total_cases - len(cases), findings=findings_count,
        **counts, precision=_ratio(counts["tp"], counts["tp"] + counts["fp"]),
        recall=_ratio(counts["tp"], counts["tp"] + counts["fn"]),
    )


def _triage(cases: list[CaseResult], mappings: dict[str, dict[str, GroundTruthIssue]]) -> TriageMetrics:
    if not cases:
        return TriageMetrics(unavailable_reason="no_observed_triage_on_complete_labelled_scans")
    counts = dict.fromkeys(["tp", "fp", "fn", "tn", "abstained_positive", "abstained_negative"], 0)
    suppressed = wrong_suppression = 0
    for case in cases:
        outcomes = {item.finding_id: item for item in case.triage.outcomes}
        for finding in case.findings:
            label = mappings[case.case_id].get(finding.id)
            if label is None:
                continue
            outcome = outcomes.get(finding.id)
            if outcome is not None and outcome.suppressed:
                suppressed += 1
                wrong_suppression += int(label.true_positive)
            if outcome is None or outcome.status != "completed" or outcome.decision is None:
                counts["abstained_positive" if label.true_positive else "abstained_negative"] += 1
                continue
            predicted_positive = outcome.decision.verdict == "true_positive"
            key = "tp" if label.true_positive and predicted_positive else "fn" if label.true_positive else "fp" if predicted_positive else "tn"
            counts[key] += 1
    decided = sum(counts[key] for key in ["tp", "fp", "fn", "tn"])
    all_labelled = sum(counts.values())
    return TriageMetrics(
        evaluated_cases=len(cases), **counts, decision_coverage=_ratio(decided, all_labelled),
        precision=_ratio(counts["tp"], counts["tp"] + counts["fp"]),
        recall_decided_only=_ratio(counts["tp"], counts["tp"] + counts["fn"]),
        recall_with_abstention=_ratio(counts["tp"], counts["tp"] + counts["fn"] + counts["abstained_positive"]),
        suppressed_labelled_findings=suppressed,
        incorrectly_suppressed_positive_findings=wrong_suppression,
    )


def _independent_result(evidence: Any, patch: Any) -> bool | None:
    """True/False only for complete independent executions; unknown stays None."""
    verification = evidence.verification
    if evidence.status != "completed" or verification is None or evidence.error_code:
        return None
    if (evidence.candidate_sha256 != patch.candidate_sha256
            or verification.candidate_sha256 != patch.candidate_sha256
            or verification.base_sha256 != patch.base_sha256):
        return None
    baseline, candidate, rescan = verification.baseline, verification.candidate, verification.rescan
    if (baseline is None or baseline.status != "failed" or baseline.exit_code != 1
            or baseline.tests_run < 1 or baseline.failures < 1 or baseline.errors
            or baseline.skipped or baseline.error_code):
        return None
    if candidate is None or candidate.tests_run != baseline.tests_run or candidate.skipped or candidate.errors or candidate.error_code:
        return None
    if candidate.status == "failed" and candidate.exit_code == 1 and candidate.failures > 0:
        return False
    if (candidate.status != "passed" or candidate.exit_code != 0 or candidate.failures
            or candidate.tests_run < 1 or rescan is None or rescan.status != "completed"
            or rescan.error_code or rescan.excluded_files
            or set(rescan.scanner_statuses) != {"semgrep", "bandit", "trivy"}
            or rescan.scanner_statuses.get("semgrep") != "completed"
            or any(value not in {"completed", "skipped"} for value in rescan.scanner_statuses.values())):
        return None
    if rescan.findings:
        return False
    return verification.status == "verified" and verification.error_code is None


def _fixes(
    cases: list[CaseResult], mappings: dict[str, dict[str, GroundTruthIssue]], total_cases: int,
) -> tuple[RateMetric, RateMetric, RateMetric, RateMetric, FixCoverage]:
    coverage = FixCoverage()
    issue_results: dict[tuple[str, str], list[bool | None]] = defaultdict(list)
    review_results: dict[tuple[str, str], list[bool | None]] = defaultdict(list)
    eligible_issues: set[tuple[str, str]] = set()
    unavailable_stage_issues: set[tuple[str, str]] = set()
    for case in cases:
        eligible = {(case.case_id, label.issue_id) for label in mappings[case.case_id].values()
                    if label.true_positive}
        if case.requested_mode == "pipeline" or case.fixes is not None or case.fix_status != "not_run":
            eligible_issues.update(eligible)
        if case.fixes is None or case.fix_status not in {"completed", "partial"}:
            if case.requested_mode == "pipeline":
                unavailable_stage_issues.update(eligible)
            continue
        coverage.unprocessed_findings += len(case.fixes.unprocessed_finding_ids)
        evidence_by_finding: dict[str, list] = defaultdict(list)
        for evidence in case.independent_fixes:
            evidence_by_finding[evidence.finding_id].append(evidence)
        reviews = {item.finding_id: item for item in case.review.outcomes} if case.review else {}
        for outcome in case.fixes.outcomes:
            if not outcome.attempts:
                continue
            label = mappings[case.case_id].get(outcome.finding_id)
            if label is None or not label.true_positive:
                coverage.unknown_label_fix_findings += 1
                continue
            coverage.attempted_findings += 1
            key = (case.case_id, label.issue_id)
            patch = next((attempt.patch for attempt in reversed(outcome.attempts)
                          if attempt.patch is not None), None)
            observations = evidence_by_finding.get(outcome.finding_id, [])
            verdicts = []
            for evidence in observations:
                if patch is None or evidence.candidate_sha256 != patch.candidate_sha256:
                    coverage.invalid_evidence_findings += 1
                    continue
                result = _independent_result(evidence, patch)
                if result is None:
                    continue
                successful = result and outcome.status == "verified"
                verdicts.append(successful)
            if verdicts:
                coverage.independently_evaluated_findings += 1
                fixed = any(verdicts)
                issue_results[key].append(fixed)
                if not fixed:
                    # A failed independently checked repair cannot be an
                    # accepted verified fix, whether review was reached or not.
                    review_results[key].append(False)
                else:
                    review = reviews.get(outcome.finding_id)
                    if review is not None and review.status in {"accepted", "rejected"}:
                        review_results[key].append(
                            review.status == "accepted"
                            and review.candidate_sha256 == patch.candidate_sha256
                            and review.patch_sha256 == patch_digest(patch),
                        )
                    else:
                        review_results[key].append(None)
            else:
                coverage.independently_unavailable_findings += 1
                issue_results[key].append(None)
                review_results[key].append(None)

    def collapse(values: list[bool | None]) -> bool | None:
        return True if any(value is True for value in values) else None if any(value is None for value in values) else False

    evaluated = {key: collapse(values) for key, values in issue_results.items()}
    reviewed = {key: collapse(values) for key, values in review_results.items()}
    unknown = {key for key, value in evaluated.items() if value is None}
    known = {key: value for key, value in evaluated.items() if value is not None}
    successful = sum(value is True for value in evaluated.values())
    coverage.eligible_true_positive_issues = len(eligible_issues)
    coverage.attempted_issues = len(evaluated)
    coverage.unattempted_issues = len(eligible_issues - set(evaluated))
    coverage.known_failed_issues = sum(value is False for value in evaluated.values())
    coverage.unknown_outcome_issues = len(unknown)
    coverage.successful_issues = successful
    attempted_cases = len({key[0] for key in evaluated})
    fix = RateMetric(value=_ratio(successful, len(evaluated)) if not unknown else None,
                     numerator=successful if evaluated else None, denominator=len(evaluated) if evaluated else None,
                     evaluated_cases=attempted_cases, excluded_cases=total_cases - attempted_cases,
                     unavailable_reason="incomplete_independent_coverage" if unknown else None if evaluated else "no_attempted_labelled_fixes")
    known_cases = len({key[0] for key in known})
    conditional = RateMetric(value=_ratio(sum(value is True for value in known.values()), len(known)),
                             numerator=sum(value is True for value in known.values()) if known else None,
                             denominator=len(known) if known else None,
                             evaluated_cases=known_cases, excluded_cases=total_cases - known_cases,
                             unavailable_reason=None if known else "no_complete_independent_fix_verification")
    yield_unknown = unknown | unavailable_stage_issues
    yield_cases = len({key[0] for key in eligible_issues})
    yielded = RateMetric(value=_ratio(successful, len(eligible_issues)) if not yield_unknown else None,
                         numerator=successful if eligible_issues else None,
                         denominator=len(eligible_issues) if eligible_issues else None,
                         evaluated_cases=yield_cases, excluded_cases=total_cases - yield_cases,
                         unavailable_reason="incomplete_fix_stage_coverage" if yield_unknown else None if eligible_issues else "no_eligible_labelled_true_positive_issues")
    review_unknown = any(value is None for value in reviewed.values())
    accepted = RateMetric(value=_ratio(sum(value is True for value in reviewed.values()), len(reviewed)) if not review_unknown else None,
                          numerator=sum(value is True for value in reviewed.values()) if reviewed else None,
                          denominator=len(reviewed) if reviewed else None,
                          evaluated_cases=attempted_cases, excluded_cases=total_cases - attempted_cases,
                          unavailable_reason="incomplete_independent_or_review_coverage" if review_unknown else None if reviewed else "no_attempted_labelled_fixes")
    return fix, conditional, yielded, accepted, coverage


def _tokens_and_cost(cases: list[CaseResult], pricing: list[ModelPricing]) -> tuple[TokenMetrics, CostMetrics]:
    prices = {}
    for rate in pricing:
        key = (rate.provider, rate.model)
        if key in prices:
            raise ValueError("pricing must contain a single explicit rate per provider/model")
        prices[key] = rate
    calls = [call for case in cases for call in case.llm_calls]
    observed = [call for call in calls if call.usage is not None]
    unknown = len(calls) - len(observed)
    fields = ["input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"]
    sums = {field: sum(getattr(call.usage, field) for call in observed) for field in fields}
    token_fields = {field: sums[field] if calls and not unknown else None for field in fields}
    token_fields.update({"observed_" + field: sums[field] if observed else None for field in fields})
    tokens = TokenMetrics(calls=len(calls), observed_calls=len(observed), unknown_usage_calls=unknown, **token_fields)
    amounts: list[Decimal] = []
    fully_priced_scan_amounts: list[Decimal] = []
    pipeline_cases = [case for case in cases if case.requested_mode == "pipeline"]
    for case in cases:
        case_amounts = []
        complete = True
        for call in case.llm_calls:
            rate = prices.get((call.provider, call.model))
            if call.usage is None or rate is None:
                complete = False
                continue
            usage = call.usage
            if ((usage.cache_creation_input_tokens and rate.cache_creation_per_million_usd is None)
                    or (usage.cache_read_input_tokens and rate.cache_read_per_million_usd is None)):
                complete = False
                continue
            amount = (Decimal(usage.input_tokens) * rate.input_per_million_usd
                      + Decimal(usage.output_tokens) * rate.output_per_million_usd
                      + Decimal(usage.cache_creation_input_tokens) * (rate.cache_creation_per_million_usd or Decimal(0))
                      + Decimal(usage.cache_read_input_tokens) * (rate.cache_read_per_million_usd or Decimal(0))) / Decimal(1_000_000)
            amounts.append(amount)
            case_amounts.append(amount)
        pipeline_complete = (case.scanner_status == "completed" and case.triage_status == "completed"
                             and case.triage is not None and case.triage.status == "completed"
                             and case.fix_status == "completed" and case.fixes is not None
                             and case.fixes.status == "completed" and case.review is not None
                             and case.review.status == "completed")
        if case.requested_mode == "pipeline" and case.llm_calls and complete and pipeline_complete:
            fully_priced_scan_amounts.append(sum(case_amounts, Decimal(0)))
    missing = len(calls) - len(amounts)
    cost = CostMetrics(
        total_usd=float(sum(amounts)) if calls and not missing else None,
        known_cost_subtotal_usd=float(sum(amounts)) if amounts else None,
        average_usd_per_scan=float(sum(fully_priced_scan_amounts) / len(fully_priced_scan_amounts))
        if fully_priced_scan_amounts and not missing and len(fully_priced_scan_amounts) == len(pipeline_cases) else None,
        conditional_fully_priced_average_usd_per_scan=float(sum(fully_priced_scan_amounts) / len(fully_priced_scan_amounts))
        if fully_priced_scan_amounts else None,
        priced_calls=len(amounts), unpriced_or_unknown_calls=missing,
        fully_priced_scans=len(fully_priced_scan_amounts),
        unavailable_reason="no_llm_calls" if not calls else "unknown_token_usage" if unknown else
        "explicit_complete_pricing_required" if missing else None,
        average_unavailable_reason="no_llm_calls" if not calls else "unknown_token_usage" if unknown else
        "explicit_complete_pricing_required" if missing else "no_pipeline_scans" if not pipeline_cases else
        "incomplete_pipeline_coverage" if len(fully_priced_scan_amounts) != len(pipeline_cases) else None,
    )
    return tokens, cost


def compute_metrics(cases: list[CaseResult], pricing: list[ModelPricing] | None = None) -> EvaluationSummary:
    """Compute a summary; None means unavailable/undefined, never an assumed zero."""
    if len({case.case_id for case in cases}) != len(cases):
        raise ValueError("evaluation case IDs must be unique")
    complete = [case for case in cases if case.scanner_status == "completed"]
    mappings = {}
    ambiguous = {}
    coverage = LabelCoverage()
    for case in cases:
        if case.scanner_status != "completed":
            coverage.incomplete_scan_findings += len(case.findings)
            continue
        mapping, excluded, ambiguous_count, unlabelled = _case_matches(case)
        mappings[case.case_id], ambiguous[case.case_id] = mapping, excluded
        coverage.scored_findings += len(mapping)
        coverage.ambiguous_findings += ambiguous_count
        coverage.ambiguous_issues += len(excluded)
        coverage.unlabelled_findings += unlabelled
        coverage.eligible_positive_issues += sum(issue.true_positive and issue.issue_id not in excluded
                                                for issue in case.ground_truth)
        coverage.eligible_negative_issues += sum(not issue.true_positive and issue.issue_id not in excluded
                                                for issue in case.ground_truth)
    eligible = [case for case in complete if any(
        issue.issue_id not in ambiguous[case.case_id] for issue in case.ground_truth
    )]
    paired = [case for case in eligible if case.triage is not None
              and case.triage_status in {"completed", "partial"}]
    raw = _detection(eligible, mappings, ambiguous, len(cases))
    retained = _detection(paired, mappings, ambiguous, len(cases), retained=True)
    paired_raw = _detection(paired, mappings, ambiguous, len(cases))
    if paired:
        numerator = paired_raw.fp - retained.fp
        observed_decisions = any(outcome.status == "completed" and outcome.decision is not None
                                 for case in paired for outcome in case.triage.outcomes)
        reduction = RateMetric(value=_ratio(numerator, paired_raw.fp) if observed_decisions else None, numerator=numerator,
                               denominator=paired_raw.fp, evaluated_cases=len(paired),
                               excluded_cases=len(cases) - len(paired),
                               unavailable_reason="no_observed_triage_decisions" if not observed_decisions else "no_raw_false_positives" if not paired_raw.fp else None)
    else:
        reduction = RateMetric(excluded_cases=len(cases), unavailable_reason="no_paired_raw_and_triage_observations")
    fix, conditional_fix, fix_yield, reviewed_fix, fixes_coverage = _fixes(eligible, mappings, len(cases))
    def scan_latency(case: CaseResult) -> float | None:
        measured = case.stage_latency_ms.get("scanner")
        return measured if measured is not None else case.latency_ms if case.requested_mode == "scan" else None

    completed_times = [value for case in complete if (value := scan_latency(case)) is not None]
    failure_times = [value for case in cases if case.scanner_status != "completed"
                     and (value := scan_latency(case)) is not None]
    pipeline_times = [case.latency_ms for case in complete
                      if case.requested_mode == "pipeline" and case.latency_ms is not None
                      and case.triage_status == "completed" and case.triage is not None
                      and case.triage.status == "completed" and case.fix_status == "completed"
                      and case.fixes is not None and case.fixes.status == "completed"
                      and case.review is not None and case.review.status == "completed"]
    stage_values: dict[str, list[float]] = defaultdict(list)
    for case in cases:
        for stage, value in case.stage_latency_ms.items():
            if stage == "scanner" and case.scanner_status != "completed":
                stage_values.setdefault(stage, [])
                continue
            if value is not None and math.isfinite(value):
                stage_values[stage].append(value)
            else:
                stage_values.setdefault(stage, [])
    latency = LatencyMetrics(
        average_scan_ms=mean(completed_times) if completed_times else None,
        completed_scan_measurements=len(completed_times),
        average_failure_probe_ms=mean(failure_times) if failure_times else None,
        failure_probe_measurements=len(failure_times),
        average_pipeline_ms=mean(pipeline_times) if pipeline_times else None,
        complete_pipeline_measurements=len(pipeline_times),
        stage_average_ms={stage: mean(values) if values else None for stage, values in stage_values.items()},
        stage_measurements={stage: len(values) for stage, values in stage_values.items()},
    )
    tokens, cost = _tokens_and_cost(cases, pricing or [])
    return EvaluationSummary(
        cases_total=len(cases), cases_complete_scans=len(complete), cases_excluded_from_accuracy=len(cases) - len(eligible),
        raw=raw, retained=retained, triage=_triage(paired, mappings),
        false_positive_reduction=reduction, fix_success=fix,
        conditional_independent_fix_success=conditional_fix, verified_fix_yield=fix_yield,
        reviewer_accepted_fix_success=reviewed_fix, fix_coverage=fixes_coverage,
        latency=latency, tokens=tokens, cost=cost, label_coverage=coverage,
    )
