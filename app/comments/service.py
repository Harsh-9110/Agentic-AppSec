"""Reconcile completed jobs and deliver status evidence using the read/comment gateway."""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any

from app.audit import audit
from app.comments.status import render_failure_comment, render_status_comment
from app.comments.store import StatusCommentError, StatusCommentRecord, StatusCommentStore
from app.config import Settings
from app.schemas.jobs import ScanJob
from app.schemas.scanning import ScanReport
from app.store import JobStore


class StatusCommentService:
    def __init__(self, settings: Settings, jobs: JobStore, gateway_factory: Any):
        self.settings, self.jobs, self.gateway_factory = settings, jobs, gateway_factory
        self.outbox = StatusCommentStore(settings.data_dir / "status-comments.sqlite3")
        self._lock = asyncio.Lock()

    def _allowed(self, job: ScanJob) -> bool:
        return job.request.repository.lower() in self.settings.allowed_repositories

    @staticmethod
    def _record(job: ScanJob, head_sha: str | None, body: str, marker: str) -> StatusCommentRecord:
        return StatusCommentRecord(
            message_id=hashlib.sha256(marker.encode()).hexdigest(), scan_id=job.scan_id,
            trace_id=job.trace_id, repository=job.request.repository.lower(),
            pr_number=job.request.pr_number, head_sha=head_sha, body=body, marker=marker,
        )

    async def enqueue_report(self, job: ScanJob, report: ScanReport) -> StatusCommentRecord | None:
        if not self.settings.post_comments_enabled or not self._allowed(job):
            return None
        validated = ScanReport.model_validate_json(report.model_dump_json(round_trip=True))
        if validated.scan_id != job.scan_id or validated.trace_id != job.trace_id:
            raise StatusCommentError("status_comment_identity_mismatch")
        if validated.approval is not None and validated.approval.status in {"pending", "decision_recorded"}:
            return None
        if job.request.head_sha is not None and job.request.head_sha != validated.head_sha:
            raise StatusCommentError("status_comment_head_mismatch")
        body, marker = render_status_comment(job, validated)
        record = await asyncio.to_thread(
            self.outbox.enqueue, self._record(job, validated.head_sha, body, marker),
        )
        audit("status_comment_queued", job.trace_id, scan_id=job.scan_id, message_id=record.message_id)
        return record

    async def enqueue_failure(self, job: ScanJob) -> StatusCommentRecord | None:
        if not self.settings.post_comments_enabled or not self._allowed(job):
            return None
        body, marker = render_failure_comment(job)
        record = await asyncio.to_thread(
            self.outbox.enqueue, self._record(job, job.request.head_sha, body, marker),
        )
        audit("status_comment_queued", job.trace_id, scan_id=job.scan_id, message_id=record.message_id)
        return record

    async def _reconcile(self) -> None:
        cursor_time, cursor_id = await asyncio.to_thread(self.outbox.cursor)
        jobs = await asyncio.to_thread(self.jobs.terminal_after, cursor_time, cursor_id, limit=10)
        for job in jobs:
            try:
                if job.status == "failed" or job.report is None:
                    await self.enqueue_failure(job)
                else:
                    await self.enqueue_report(job, job.report)
            except StatusCommentError as error:
                if str(error) != "status_comment_outbox_full":
                    raise
                # Do not advance the cursor or starve delivery: an existing
                # pending message must be delivered before this slot is reused.
                audit("status_comment_failed", job.trace_id, scan_id=job.scan_id)
                return
            await asyncio.to_thread(self.outbox.advance_cursor, job.updated_at, job.scan_id)

    async def maintenance(self) -> None:
        if not self.settings.post_comments_enabled:
            return
        async with self._lock:
            await self._reconcile()
            record = await asyncio.to_thread(self.outbox.claim)
            if record is None:
                return
            try:
                if record.repository not in self.settings.allowed_repositories:
                    await asyncio.to_thread(self.outbox.superseded, record)
                    audit("status_comment_superseded", record.trace_id, scan_id=record.scan_id)
                    return
                async with self.gateway_factory() as github:
                    identity = await github.get_pr_identity(record.repository, record.pr_number)
                    if identity.state != "open" or (record.head_sha is not None and identity.head_sha != record.head_sha):
                        await asyncio.to_thread(self.outbox.superseded, record)
                        audit("status_comment_superseded", record.trace_id, scan_id=record.scan_id)
                        return
                    comment_id = await github.post_review_comment(
                        record.repository, record.pr_number, record.body, record.marker,
                    )
                finished = await asyncio.to_thread(self.outbox.posted, record, comment_id)
                if finished:
                    audit("status_comment_posted", record.trace_id, scan_id=record.scan_id, comment_id=comment_id)
            except Exception:
                await asyncio.to_thread(self.outbox.failed, record)
                audit("status_comment_failed", record.trace_id, scan_id=record.scan_id)
