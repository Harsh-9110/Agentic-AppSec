"""Recorded evaluation observations and computed, coverage-aware result schemas."""

from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.llm.base import TokenUsage
from app.schemas.fixes import FixReport, VerificationResult
from app.schemas.review import ReviewReport
from app.schemas.scanning import Finding
from app.schemas.triage import TriageReport

StageStatus = Literal["completed", "partial", "not_run", "unavailable", "error"]


class EvalModel(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class GroundTruthIssue(EvalModel):
    issue_id: str = Field(min_length=1, max_length=200)
    file: str = Field(min_length=1, max_length=500)
    start_line: int = Field(ge=1, strict=True)
    end_line: int = Field(ge=1, strict=True)
    cwe: list[str] = Field(default_factory=list)
    true_positive: bool
    rationale: str = ""
    rule_ids: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def valid_region(self) -> "GroundTruthIssue":
        if self.end_line < self.start_line or not (self.cwe or self.rule_ids):
            raise ValueError("ground truth needs a valid region and CWE or exact rule ID")
        if any(not item.startswith("CWE-") or not item[4:].isdigit() for item in self.cwe):
            raise ValueError("ground-truth CWE identifiers must have CWE-number form")
        if len(self.cwe) != len(set(self.cwe)) or len(self.rule_ids) != len(set(self.rule_ids)):
            raise ValueError("ground-truth match identifiers must be unique")
        return self


class IndependentFixEvidence(EvalModel):
    finding_id: str
    candidate_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    status: Literal["completed", "unavailable", "error"]
    verification: VerificationResult | None = None
    source: Literal["fresh_sandbox_verification"] = "fresh_sandbox_verification"
    error_code: str | None = None


class LLMCallRecord(EvalModel):
    stage: Literal["triage", "fixer", "reviewer"]
    provider: str
    model: str | None = None
    status: Literal["completed", "error"]
    usage: TokenUsage | None = None
    latency_ms: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    error_code: str | None = None


class ModelPricing(EvalModel):
    provider: str
    model: str
    input_per_million_usd: Decimal = Field(ge=0)
    output_per_million_usd: Decimal = Field(ge=0)
    cache_creation_per_million_usd: Decimal | None = Field(default=None, ge=0)
    cache_read_per_million_usd: Decimal | None = Field(default=None, ge=0)

    @field_validator("input_per_million_usd", "output_per_million_usd",
                     "cache_creation_per_million_usd", "cache_read_per_million_usd")
    @classmethod
    def finite_rates(cls, value: Decimal | None) -> Decimal | None:
        if value is not None and not value.is_finite():
            raise ValueError("pricing must contain finite explicit rates")
        return value


class CaseResult(EvalModel):
    case_id: str
    benchmark: str
    requested_mode: Literal["scan", "pipeline"] = "scan"
    trace_id: str | None = None
    ground_truth: list[GroundTruthIssue] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    scanner_status: StageStatus = "not_run"
    scanner_statuses: dict[str, str] = Field(default_factory=dict)
    scanner_errors: dict[str, str] = Field(default_factory=dict)
    requested_scanners: list[Literal["semgrep", "bandit", "trivy"]] = Field(default_factory=lambda: ["semgrep", "bandit", "trivy"])
    triage_status: StageStatus = "not_run"
    triage: TriageReport | None = None
    fix_status: StageStatus = "not_run"
    fixes: FixReport | None = None
    review: ReviewReport | None = None
    independent_fixes: list[IndependentFixEvidence] = Field(default_factory=list)
    latency_ms: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    stage_latency_ms: dict[str, float | None] = Field(default_factory=dict)
    llm_calls: list[LLMCallRecord] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def consistent_records(self) -> "CaseResult":
        if len({issue.issue_id for issue in self.ground_truth}) != len(self.ground_truth):
            raise ValueError("ground-truth issue IDs must be unique within a case")
        if len({finding.id for finding in self.findings}) != len(self.findings):
            raise ValueError("finding IDs must be unique within a case")
        if not self.requested_scanners or len(set(self.requested_scanners)) != len(self.requested_scanners):
            raise ValueError("requested scanner scope must be explicit and unique")
        if self.scanner_status == "completed" and (
            set(self.scanner_statuses) != set(self.requested_scanners)
            or any(value not in {"completed", "skipped"} for value in self.scanner_statuses.values())
            or not any(value == "completed" for value in self.scanner_statuses.values())
        ):
            raise ValueError("completed scans need all requested applicable tools to complete")
        known = {finding.id for finding in self.findings}
        if self.triage and not ({o.finding_id for o in self.triage.outcomes}
                                | set(self.triage.unprocessed_finding_ids)).issubset(known):
            raise ValueError("triage cannot introduce findings absent from raw scanners")
        if self.fixes and not ({o.finding_id for o in self.fixes.outcomes}
                               | set(self.fixes.unprocessed_finding_ids)).issubset(known):
            raise ValueError("fixes cannot introduce findings absent from raw scanners")
        if self.review and not {o.finding_id for o in self.review.outcomes}.issubset(known):
            raise ValueError("reviews cannot introduce findings absent from raw scanners")
        if any(e.finding_id not in known for e in self.independent_fixes):
            raise ValueError("independent evidence must reference a raw finding")
        import math

        if any(value is not None and (type(value) not in {int, float} or not math.isfinite(value) or value < 0)
               for value in self.stage_latency_ms.values()):
            raise ValueError("stage latency must be measured finite non-negative milliseconds")
        return self


class RateMetric(EvalModel):
    value: float | None = None
    numerator: int | None = None
    denominator: int | None = None
    evaluated_cases: int = 0
    excluded_cases: int = 0
    unavailable_reason: str | None = None


class DetectionMetrics(EvalModel):
    evaluated_cases: int = 0
    excluded_cases: int = 0
    findings: int | None = None
    tp: int | None = None
    fp: int | None = None
    fn: int | None = None
    tn: int | None = None
    precision: float | None = None
    recall: float | None = None
    unavailable_reason: str | None = None


class TriageMetrics(EvalModel):
    evaluated_cases: int = 0
    tp: int | None = None
    fp: int | None = None
    fn: int | None = None
    tn: int | None = None
    abstained_positive: int | None = None
    abstained_negative: int | None = None
    decision_coverage: float | None = None
    precision: float | None = None
    recall_decided_only: float | None = None
    recall_with_abstention: float | None = None
    suppressed_labelled_findings: int | None = None
    incorrectly_suppressed_positive_findings: int | None = None
    unavailable_reason: str | None = None


class LabelCoverage(EvalModel):
    scored_findings: int = 0
    ambiguous_findings: int = 0
    ambiguous_issues: int = 0
    unlabelled_findings: int = 0
    incomplete_scan_findings: int = 0
    eligible_positive_issues: int = 0
    eligible_negative_issues: int = 0


class FixCoverage(EvalModel):
    eligible_true_positive_issues: int = 0
    attempted_issues: int = 0
    unattempted_issues: int = 0
    unprocessed_findings: int = 0
    known_failed_issues: int = 0
    unknown_outcome_issues: int = 0
    successful_issues: int = 0
    attempted_findings: int = 0
    independently_evaluated_findings: int = 0
    independently_unavailable_findings: int = 0
    invalid_evidence_findings: int = 0
    unknown_label_fix_findings: int = 0


class LatencyMetrics(EvalModel):
    average_scan_ms: float | None = None
    completed_scan_measurements: int = 0
    average_failure_probe_ms: float | None = None
    failure_probe_measurements: int = 0
    average_pipeline_ms: float | None = None
    complete_pipeline_measurements: int = 0
    stage_average_ms: dict[str, float | None] = Field(default_factory=dict)
    stage_measurements: dict[str, int] = Field(default_factory=dict)


class TokenMetrics(EvalModel):
    calls: int = 0
    observed_calls: int = 0
    unknown_usage_calls: int = 0
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_creation_input_tokens: int | None = None
    cache_read_input_tokens: int | None = None
    observed_input_tokens: int | None = None
    observed_output_tokens: int | None = None
    observed_cache_creation_input_tokens: int | None = None
    observed_cache_read_input_tokens: int | None = None


class CostMetrics(EvalModel):
    total_usd: float | None = None
    known_cost_subtotal_usd: float | None = None
    average_usd_per_scan: float | None = None
    conditional_fully_priced_average_usd_per_scan: float | None = None
    priced_calls: int = 0
    unpriced_or_unknown_calls: int = 0
    fully_priced_scans: int = 0
    unavailable_reason: str | None = None
    average_unavailable_reason: str | None = None


class EvaluationSummary(EvalModel):
    cases_total: int
    cases_complete_scans: int
    cases_excluded_from_accuracy: int
    raw: DetectionMetrics
    retained: DetectionMetrics
    triage: TriageMetrics
    false_positive_reduction: RateMetric
    fix_success: RateMetric
    conditional_independent_fix_success: RateMetric
    verified_fix_yield: RateMetric
    reviewer_accepted_fix_success: RateMetric
    fix_coverage: FixCoverage
    latency: LatencyMetrics
    tokens: TokenMetrics
    cost: CostMetrics
    label_coverage: LabelCoverage
