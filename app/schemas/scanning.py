"""One schema for all scanners. An error is never a clean scan."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from app.schemas.triage import TriageReport
from app.schemas.fixes import FixReport
from app.schemas.review import ReviewReport
from app.schemas.approval import ApprovalRecord


class ScannerName(StrEnum):
    semgrep = "semgrep"
    bandit = "bandit"
    trivy = "trivy"


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"
    unknown = "unknown"


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    scanner: ScannerName
    file: str
    line: int = Field(ge=1)
    end_line: int | None = Field(default=None, ge=1)
    rule_id: str
    cwe: list[str] = Field(default_factory=list)
    severity: Severity
    message: str
    snippet: str = ""

    @model_validator(mode="after")
    def valid_range(self) -> "Finding":
        if self.end_line is not None and self.end_line < self.line:
            raise ValueError("end_line precedes line")
        return self


class ScannerStatus(StrEnum):
    completed = "completed"
    skipped = "skipped"
    error = "error"


class ScannerResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scanner: ScannerName
    status: ScannerStatus
    findings: list[Finding] = Field(default_factory=list)
    duration_ms: float = Field(default=0, ge=0)
    error: str | None = None


class ScanReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    trace_id: str
    head_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    base_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")
    changed_files: list[str]
    excluded_files: list[str] = Field(default_factory=list)
    results: list[ScannerResult]
    triage: TriageReport | None = None
    fixes: FixReport | None = None
    review: ReviewReport | None = None
    approval: ApprovalRecord | None = None

    @model_validator(mode="after")
    def triage_matches_scan(self) -> "ScanReport":
        if self.triage is not None:
            known = {finding.id for finding in self.findings}
            covered = {outcome.finding_id for outcome in self.triage.outcomes}
            covered.update(self.triage.unprocessed_finding_ids)
            if self.triage.trace_id != self.trace_id or covered != known:
                raise ValueError("triage report does not match scan identity or findings")
        if self.fixes is not None:
            eligible = {finding.id for finding in self.confirmed_true_positives}
            covered = {outcome.finding_id for outcome in self.fixes.outcomes}
            covered.update(self.fixes.unprocessed_finding_ids)
            if self.fixes.trace_id != self.trace_id or covered != eligible:
                raise ValueError("fix report does not match scan identity or confirmed findings")
        if self.review is not None:
            verified = set(self.fixes.verified_finding_ids) if self.fixes else set()
            if self.review.trace_id != self.trace_id or {outcome.finding_id for outcome in self.review.outcomes} != verified:
                raise ValueError("review does not match verified candidates")
        if self.approval is not None and (
            self.approval.scan_id != self.scan_id or self.approval.trace_id != self.trace_id
            or self.approval.head_sha != self.head_sha
        ):
            raise ValueError("approval does not match scan identity or head")
        return self

    @property
    def confirmed_true_positives(self) -> list[Finding]:
        if self.triage is None:
            return []
        eligible = {
            outcome.finding_id for outcome in self.triage.outcomes
            if outcome.status == "completed" and outcome.decision is not None
            and outcome.decision.verdict == "true_positive" and not outcome.suppressed
            and not outcome.injection_signals and outcome.error_code is None
        }
        return [finding for finding in self.findings if finding.id in eligible]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def findings(self) -> list[Finding]:
        return [finding for result in self.results for finding in result.findings]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def actionable_findings(self) -> list[Finding]:
        suppressed = set(self.triage.suppressed_finding_ids) if self.triage else set()
        return [finding for finding in self.findings if finding.id not in suppressed]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def status(self) -> str:
        if self.approval is not None:
            if self.approval.status in {"pending", "decision_recorded"}:
                return "awaiting_approval"
            return self.approval.status
        errors = sum(result.status == ScannerStatus.error for result in self.results)
        if errors and errors == len(self.results):
            return "failed"
        if (errors or self.excluded_files or (self.triage and self.triage.status == "partial")
                or (self.fixes and self.fixes.status == "partial")
                or (self.review and self.review.status == "partial")):
            return "partial"
        return "completed"

    def storage_dict(self) -> dict[str, Any]:
        """Computed presentation fields must not be fed back into strict validation."""
        return self.model_dump(mode="json", round_trip=True)
