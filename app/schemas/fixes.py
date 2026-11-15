"""Bounded repair proposals and evidence; these models never authorize writes."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from app.llm.base import TokenUsage

SHA256 = r"^[0-9a-f]{64}$"


class FixModel(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class TextEdit(FixModel):
    old_text: str = Field(min_length=1, max_length=20000, strict=True)
    new_text: str = Field(max_length=20000, strict=True)

    @model_validator(mode="after")
    def meaningful_edit(self) -> "TextEdit":
        if not self.old_text.strip() or self.old_text == self.new_text:
            raise ValueError("edits must replace nonempty source with different text")
        if "\x00" in self.old_text or "\x00" in self.new_text:
            raise ValueError("binary text is not allowed")
        return self


class PatchProposal(FixModel):
    target_file: str = Field(min_length=1, max_length=500, strict=True)
    original_sha256: str = Field(pattern=SHA256, strict=True)
    edits: list[TextEdit] = Field(min_length=1, max_length=4)
    test_language: Literal["python_unittest", "java_main"]
    test_code: str = Field(min_length=1, max_length=20000, strict=True)
    explanation: str = Field(min_length=20, max_length=4000, strict=True)

    @model_validator(mode="after")
    def unique_meaningful_edits(self) -> "PatchProposal":
        if len({edit.old_text for edit in self.edits}) != len(self.edits):
            raise ValueError("edit anchors must be unique")
        if "\x00" in self.test_code or len(self.explanation.strip()) < 20:
            raise ValueError("invalid regression test or explanation")
        return self


class ValidatedPatch(FixModel):
    proposal: PatchProposal
    diff: str = Field(min_length=1, max_length=150000)
    base_sha256: str = Field(pattern=SHA256)
    candidate_sha256: str = Field(pattern=SHA256)
    changed_lines: int = Field(ge=1, le=80, strict=True)

    @model_validator(mode="after")
    def bound_to_original(self) -> "ValidatedPatch":
        if self.base_sha256 != self.proposal.original_sha256:
            raise ValueError("patch base must match the proposal")
        if self.base_sha256 == self.candidate_sha256:
            raise ValueError("patch must change the source")
        return self


class TestRun(FixModel):
    status: Literal["passed", "failed", "error"]
    exit_code: int = Field(strict=True)
    tests_run: int = Field(ge=0, le=10000, strict=True)
    failures: int = Field(ge=0, le=10000, strict=True)
    errors: int = Field(ge=0, le=10000, strict=True)
    skipped: int = Field(ge=0, le=10000, strict=True)
    duration_ms: float = Field(default=0, ge=0, allow_inf_nan=False)
    error_code: str | None = Field(default=None, max_length=100)

    @model_validator(mode="after")
    def consistent_counts(self) -> "TestRun":
        if self.failures + self.errors + self.skipped > self.tests_run:
            raise ValueError("test outcome counts exceed tests run")
        if self.status == "passed" and (
            self.exit_code != 0 or self.failures or self.errors or self.tests_run < 1
            or self.error_code is not None
        ):
            raise ValueError("passing tests require successful execution")
        return self


class VerificationFinding(FixModel):
    scanner: str = Field(min_length=1, max_length=40)
    file: str = Field(min_length=1, max_length=500)
    line: int = Field(ge=1, strict=True)
    rule_id: str = Field(min_length=1, max_length=500)
    severity: str = Field(min_length=1, max_length=40)


class SandboxScan(FixModel):
    status: Literal["completed", "partial", "error"]
    findings: list[VerificationFinding] = Field(default_factory=list, max_length=10000)
    scanner_statuses: dict[str, str] = Field(default_factory=dict, max_length=3)
    excluded_files: list[str] = Field(default_factory=list, max_length=300)
    error_code: str | None = Field(default=None, max_length=100)


class VerificationResult(FixModel):
    status: Literal["verified", "rejected", "error"]
    baseline: TestRun | None = None
    candidate: TestRun | None = None
    rescan: SandboxScan | None = None
    error_code: str | None = Field(default=None, max_length=100)
    duration_ms: float = Field(default=0, ge=0, allow_inf_nan=False)
    base_sha256: str | None = Field(default=None, pattern=SHA256)
    candidate_sha256: str | None = Field(default=None, pattern=SHA256)

    @model_validator(mode="after")
    def verification_requires_complete_evidence(self) -> "VerificationResult":
        if self.status != "verified":
            return self
        baseline, candidate, rescan = self.baseline, self.candidate, self.rescan
        if (
            self.error_code is not None
            or self.base_sha256 is None or self.candidate_sha256 is None
            or self.base_sha256 == self.candidate_sha256
            or baseline is None or candidate is None or rescan is None
            or baseline.status != "failed" or baseline.exit_code != 1
            or baseline.tests_run < 1 or baseline.failures < 1
            or baseline.errors != 0 or baseline.skipped != 0
            or baseline.error_code is not None
            or candidate.status != "passed" or candidate.exit_code != 0
            or candidate.tests_run < 1 or candidate.failures != 0
            or candidate.tests_run != baseline.tests_run
            or candidate.errors != 0 or candidate.skipped != 0
            or candidate.error_code is not None
            or rescan.status != "completed" or rescan.findings or rescan.excluded_files
            or rescan.error_code is not None
            or set(rescan.scanner_statuses) != {"semgrep", "bandit", "trivy"}
            or any(status not in {"completed", "skipped"}
                   for status in rescan.scanner_statuses.values())
            or rescan.scanner_statuses.get("semgrep") != "completed"
            or not any(status == "completed" for status in rescan.scanner_statuses.values())
        ):
            raise ValueError(
                "verified fixes require complete failing/passing test and scan evidence"
            )
        return self


class FixAttempt(FixModel):
    number: int = Field(ge=1, le=3, strict=True)
    proposal: PatchProposal | None = None
    patch: ValidatedPatch | None = None
    verification: VerificationResult | None = None
    error_code: str | None = Field(default=None, max_length=100)
    usage: TokenUsage | None = None
    duration_ms: float = Field(default=0, ge=0, allow_inf_nan=False)

    @model_validator(mode="after")
    def patch_matches_proposal(self) -> "FixAttempt":
        if self.patch is not None and self.proposal != self.patch.proposal:
            raise ValueError("validated patch must match the attempt proposal")
        if self.verification is not None and self.verification.status == "verified" and (
            self.patch is None
            or self.verification.base_sha256 != self.patch.base_sha256
            or self.verification.candidate_sha256 != self.patch.candidate_sha256
        ):
            raise ValueError("verification hashes must match the validated patch")
        return self


class FixOutcome(FixModel):
    finding_id: str = Field(min_length=1, max_length=128)
    status: Literal["verified", "failed", "manual_review", "error"]
    attempts: list[FixAttempt] = Field(default_factory=list, max_length=3)
    error_code: str | None = Field(default=None, max_length=100)

    @model_validator(mode="after")
    def meaningful_outcome(self) -> "FixOutcome":
        if [item.number for item in self.attempts] != list(range(1, len(self.attempts) + 1)):
            raise ValueError("attempts must be consecutive and unique")
        if self.status == "verified" and (
            not self.attempts or self.error_code is not None
            or self.attempts[-1].patch is None
            or self.attempts[-1].verification is None
            or self.attempts[-1].verification.status != "verified"
            or self.attempts[-1].error_code is not None
        ):
            raise ValueError(
                "verified outcome requires a validated patch and verification evidence"
            )
        return self


class FixReport(FixModel):
    trace_id: str = Field(min_length=1, max_length=128)
    outcomes: list[FixOutcome] = Field(default_factory=list, max_length=10000)
    unprocessed_finding_ids: list[str] = Field(default_factory=list, max_length=10000)

    @model_validator(mode="after")
    def unique_outcomes(self) -> "FixReport":
        ids = [item.finding_id for item in self.outcomes] + self.unprocessed_finding_ids
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate finding IDs in fix report")
        return self

    @computed_field
    @property
    def verified_finding_ids(self) -> list[str]:
        return [outcome.finding_id for outcome in self.outcomes if outcome.status == "verified"]

    @computed_field
    @property
    def status(self) -> str:
        return "partial" if self.unprocessed_finding_ids or any(
            outcome.status != "verified" for outcome in self.outcomes
        ) else "completed"

    def storage_dict(self) -> dict:
        return self.model_dump(mode="json", round_trip=True)
