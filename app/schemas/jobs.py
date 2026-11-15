"""API and persistent job models."""

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.scanning import ScanReport


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repository: str = Field(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", max_length=200)
    pr_number: int = Field(gt=0, strict=True)
    head_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")

    @field_validator("repository")
    @classmethod
    def no_dot_segments(cls, value: str) -> str:
        if any(part in {".", ".."} for part in value.split("/")):
            raise ValueError("invalid repository name")
        return value


class GitHubTriggerRequest(ScanRequest):
    """A trigger cannot ask the worker to silently select a different PR head."""

    head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")


def pr_head_dedupe_key(request: ScanRequest) -> str:
    """One automatic run per immutable PR head across webhooks and Actions."""
    if request.head_sha is None:
        raise ValueError("an immutable head is required for automatic scans")
    return f"pr-head:v1:{request.repository.lower()}:{request.pr_number}:{request.head_sha}"


class JobStatus(StrEnum):
    queued = "queued"
    running = "running"
    completed = "completed"
    partial = "partial"
    failed = "failed"
    awaiting_approval = "awaiting_approval"
    resume_queued = "resume_queued"
    resuming = "resuming"
    approved = "approved"
    rejected = "rejected"
    stale = "stale"


class ScanJob(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    trace_id: str
    request: ScanRequest
    status: JobStatus
    created_at: datetime
    updated_at: datetime
    report: ScanReport | None = None
    error: str | None = None
    resume_attempts: int = Field(default=0, ge=0)
    resume_not_before: datetime | None = None
    last_resume_error: str | None = None


class AcceptedScan(BaseModel):
    scan_id: str
    trace_id: str
    status: JobStatus
    duplicate: bool = False
