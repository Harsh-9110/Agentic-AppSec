"""Independent reviewer decisions bind to immutable proposal and candidate identities."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from app.llm.base import TokenUsage

_SHA256 = r"^[0-9a-f]{64}$"


class ReviewDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    verdict: Literal["approve", "reject"]
    confidence: float = Field(ge=0, le=1, allow_inf_nan=False)
    reasoning: str = Field(min_length=20, max_length=4000)
    unrelated_behavior_changed: bool
    new_dependencies: bool
    secrets_added: bool
    tests_sufficient: bool
    evidence_ids: list[str] = Field(default_factory=list, max_length=8)

    @model_validator(mode="after")
    def meaningful_review(self) -> "ReviewDecision":
        if len(self.reasoning.strip()) < 20:
            raise ValueError("review reasoning must contain an explanation")
        if len(self.evidence_ids) != len(set(self.evidence_ids)) or any(
            not value or len(value) > 200 for value in self.evidence_ids
        ):
            raise ValueError("invalid review evidence IDs")
        return self


class ReviewOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    finding_id: str = Field(min_length=1, max_length=128)
    status: Literal["accepted", "rejected", "error"]
    patch_sha256: str = Field(pattern=_SHA256)
    candidate_sha256: str = Field(pattern=_SHA256)
    decision: ReviewDecision | None = None
    reason_codes: list[str] = Field(default_factory=list, max_length=20)
    usage: TokenUsage | None = None

    @model_validator(mode="after")
    def accepted_review_requires_clean_decision(self) -> "ReviewOutcome":
        if self.status == "accepted" and (
            self.decision is None or self.decision.verdict != "approve"
            or self.decision.confidence < 0.9
            or self.decision.unrelated_behavior_changed
            or self.decision.new_dependencies or self.decision.secrets_added
            or not self.decision.tests_sufficient or not self.decision.evidence_ids
            or self.reason_codes
        ):
            raise ValueError("accepted review requires a safe grounded decision")
        return self


class ReviewReport(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    trace_id: str = Field(min_length=1, max_length=128)
    outcomes: list[ReviewOutcome] = Field(default_factory=list, max_length=10000)

    @model_validator(mode="after")
    def unique_outcomes(self) -> "ReviewReport":
        ids = [outcome.finding_id for outcome in self.outcomes]
        if len(ids) != len(set(ids)):
            raise ValueError("review finding IDs must be unique")
        return self

    @computed_field
    @property
    def accepted_finding_ids(self) -> list[str]:
        return [outcome.finding_id for outcome in self.outcomes if outcome.status == "accepted"]

    @computed_field
    @property
    def status(self) -> str:
        return "completed" if all(outcome.status == "accepted" for outcome in self.outcomes) else "partial"

    def storage_dict(self) -> dict:
        return self.model_dump(mode="json", round_trip=True)
