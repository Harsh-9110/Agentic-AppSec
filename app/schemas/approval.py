"""Digest-bound human decisions. Approval never authorizes a commit or merge."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

SCAN_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
DIGEST_PATTERN = r"^[0-9a-f]{64}$"
HEAD_PATTERN = r"^[0-9a-f]{40}$"


class ApprovalError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class ApprovalModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", hide_input_in_errors=True, frozen=True, revalidate_instances="always",
    )


class ApprovalCommand(ApprovalModel):
    action: Literal["approve", "reject"]
    artifact_digest: str = Field(pattern=DIGEST_PATTERN, strict=True)
    head_sha: str = Field(pattern=HEAD_PATTERN, strict=True)


class ParsedApprovalComment(ApprovalModel):
    scan_id: str = Field(pattern=SCAN_ID_PATTERN, strict=True)
    action: Literal["approve", "reject"]
    artifact_digest: str = Field(pattern=DIGEST_PATTERN, strict=True)


class ApprovalArtifact(ApprovalModel):
    policy_version: Literal["phase4-v1"] = "phase4-v1"
    scan_id: str = Field(pattern=SCAN_ID_PATTERN, strict=True)
    trace_id: str = Field(min_length=1, max_length=128, strict=True)
    repository: str = Field(
        pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", max_length=200, strict=True,
    )
    pr_number: int = Field(gt=0, strict=True)
    head_sha: str = Field(pattern=HEAD_PATTERN, strict=True)
    artifact_digest: str = Field(pattern=DIGEST_PATTERN, strict=True)
    patches: list[dict[str, Any]] = Field(min_length=1, max_length=100)
    summary: dict[str, Any]


class ApprovalRecord(ApprovalModel):
    scan_id: str = Field(pattern=SCAN_ID_PATTERN, strict=True)
    trace_id: str = Field(min_length=1, max_length=128, strict=True)
    repository: str = Field(max_length=200)
    pr_number: int = Field(gt=0, strict=True)
    head_sha: str = Field(pattern=HEAD_PATTERN)
    artifact_digest: str = Field(pattern=DIGEST_PATTERN)
    artifact: dict[str, Any]
    status: Literal["pending", "decision_recorded", "approved", "rejected", "stale"]
    actor: str | None = Field(default=None, min_length=1, max_length=100)
    action: Literal["approve", "reject"] | None = None
    event_id: str | None = Field(default=None, min_length=1, max_length=200)
    created_at: datetime
    updated_at: datetime
    comment_status: Literal["pending", "posted", "error"] = "pending"
    comment_id: int | None = Field(default=None, gt=0, strict=True)
    comment_error: str | None = Field(default=None, pattern=r"^[a-z_]{1,80}$")
    comment_attempts: int = Field(default=0, ge=0, le=3, strict=True)

    @model_validator(mode="after")
    def consistent_decision(self) -> "ApprovalRecord":
        if self.status in {"decision_recorded", "approved", "rejected"} and (
            self.actor is None or self.action is None or self.event_id is None
        ):
            raise ValueError("a recorded decision requires authenticated actor and event")
        if self.status == "approved" and self.action != "approve":
            raise ValueError("approved status requires approve action")
        if self.status == "rejected" and self.action != "reject":
            raise ValueError("rejected status requires reject action")
        if self.comment_status == "posted" and self.comment_id is None:
            raise ValueError("posted comment requires its GitHub identity")
        return self

    @computed_field
    @property
    def resume_pending(self) -> bool:
        return self.status == "decision_recorded"

    def storage_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json", round_trip=True)
