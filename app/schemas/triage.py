"""Validated triage decisions; raw scanner findings remain authoritative evidence."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from app.llm.base import TokenUsage


class Verdict(StrEnum):
    true_positive = "true_positive"
    false_positive = "false_positive"


class TriageDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    verdict: Verdict
    confidence: float = Field(ge=0, le=1, allow_inf_nan=False)
    reasoning: str = Field(min_length=20, max_length=4000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=8)

    @model_validator(mode="after")
    def meaningful_reasoning(self) -> "TriageDecision":
        if len(self.reasoning.strip()) < 20:
            raise ValueError("reasoning must contain an explanation")
        if len(set(self.evidence_ids)) != len(self.evidence_ids):
            raise ValueError("evidence IDs must be unique")
        if any(not value or len(value) > 200 for value in self.evidence_ids):
            raise ValueError("invalid evidence ID")
        return self


class TriageStatus(StrEnum):
    completed = "completed"
    error = "error"
    manual_review = "manual_review"
    skipped = "skipped"


class TriageOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    finding_id: str = Field(min_length=1, max_length=128)
    status: TriageStatus
    decision: TriageDecision | None = None
    suppressed: bool = False
    retrieval_ids: list[str] = Field(default_factory=list)
    injection_signals: list[str] = Field(default_factory=list)
    error_code: str | None = None
    usage: TokenUsage | None = None
    duration_ms: float = Field(default=0, ge=0, allow_inf_nan=False)

    @model_validator(mode="after")
    def suppression_requires_evidence(self) -> "TriageOutcome":
        if self.suppressed and (
            self.status != TriageStatus.completed
            or self.decision is None
            or self.decision.verdict != Verdict.false_positive
            or self.decision.confidence < 0.8
            or not self.decision.evidence_ids
            or not set(self.decision.evidence_ids).issubset(self.retrieval_ids)
            or bool(self.injection_signals)
            or self.error_code is not None
        ):
            raise ValueError("unsafe suppression outcome")
        return self


class TriageReport(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    trace_id: str = Field(min_length=1, max_length=128)
    outcomes: list[TriageOutcome]
    unprocessed_finding_ids: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def unique_outcomes(self) -> "TriageReport":
        ids = [item.finding_id for item in self.outcomes] + self.unprocessed_finding_ids
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate finding IDs in triage report")
        return self

    @computed_field
    @property
    def suppressed_finding_ids(self) -> list[str]:
        return [outcome.finding_id for outcome in self.outcomes if outcome.suppressed]

    @computed_field
    @property
    def input_tokens(self) -> int:
        return sum(outcome.usage.input_tokens for outcome in self.outcomes if outcome.usage)

    @computed_field
    @property
    def output_tokens(self) -> int:
        return sum(outcome.usage.output_tokens for outcome in self.outcomes if outcome.usage)

    @computed_field
    @property
    def cache_creation_input_tokens(self) -> int:
        return sum(outcome.usage.cache_creation_input_tokens for outcome in self.outcomes if outcome.usage)

    @computed_field
    @property
    def cache_read_input_tokens(self) -> int:
        return sum(outcome.usage.cache_read_input_tokens for outcome in self.outcomes if outcome.usage)

    @computed_field
    @property
    def status(self) -> str:
        if self.unprocessed_finding_ids or any(
            outcome.status != TriageStatus.completed for outcome in self.outcomes
        ):
            return "partial"
        return "completed"

    def storage_dict(self) -> dict:
        return self.model_dump(mode="json", exclude={
            "suppressed_finding_ids", "input_tokens", "output_tokens",
            "cache_creation_input_tokens", "cache_read_input_tokens", "status",
        })
