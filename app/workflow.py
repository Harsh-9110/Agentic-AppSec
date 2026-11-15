"""Bridge durable jobs, LangGraph checkpoints, independent review and human decisions.

Only the trusted job worker drives the graph. API/webhook handlers authenticate
and record a decision; they never pass arbitrary state into LangGraph or write
repository branches, commits or merges.
"""

import asyncio
import hashlib
from typing import Any

from app.approvals.artifacts import build_approval_artifact
from app.approvals.auth import parse_approval_comment
from app.approvals.comments import render_approval_comment
from app.approvals.store import ApprovalStore
from app.audit import audit
from app.config import Settings
from app.comments.service import StatusCommentService
from app.errors import WorkflowError
from app.graph.engine import GraphError, LangGraphEngine
from app.graph.snapshots import SnapshotCache
from app.schemas.approval import ApprovalCommand, ApprovalError, ApprovalRecord
from app.schemas.jobs import ScanJob
from app.schemas.review import ReviewOutcome, ReviewReport
from app.schemas.scanning import ScanReport
from app.service import ScanService
from app.store import JobStore
from app.tools.github import GitHubClient, GitHubError
from app.tools.github_approvals import GitHubApprovalClient
from app.tools.scanners import scan_changed_files


class WorkflowService:
    def __init__(
        self, settings: Settings, jobs: JobStore, *, core: ScanService | None = None,
        engine: Any | None = None, cache: Any | None = None, gateway_factory: Any | None = None,
        reviewer: Any | None = None,
    ):
        self.settings, self.jobs = settings, jobs
        self.core = core or ScanService(settings)
        self.approvals = ApprovalStore(settings.data_dir / "approvals.sqlite3")
        self.cache = cache or SnapshotCache(settings.data_dir, self._snapshot_client)
        self.engine = engine or LangGraphEngine(settings.data_dir / "graph.sqlite3", self)
        self.gateway_factory = gateway_factory or self._approval_client
        self.status_comments = StatusCommentService(settings, jobs, self.gateway_factory)
        self.reviewer_agent = reviewer
        self._decision_lock = asyncio.Lock()
        self._comment_lock = asyncio.Lock()

    def _snapshot_client(self) -> GitHubClient:
        if self.settings.github_token is None:
            raise WorkflowError("scanner_stage_failed")
        return GitHubClient(self.settings.github_token.get_secret_value())

    def _approval_client(self) -> GitHubApprovalClient:
        if self.settings.github_token is None:
            raise ApprovalError("github_unavailable")
        comment = self.settings.github_comment_token
        return GitHubApprovalClient(
            self.settings.github_token.get_secret_value(),
            comment.get_secret_value() if comment and comment.get_secret_value() else None,
        )

    @staticmethod
    def _job(state: dict) -> ScanJob:
        return ScanJob.model_validate(state["job"])

    @staticmethod
    def _report(state: dict) -> ScanReport:
        import json
        return ScanReport.model_validate_json(json.dumps(state["report"]))

    async def scanner(self, state: dict) -> dict:
        job = self._job(state)
        audit("graph_scanner_started", job.trace_id, scan_id=job.scan_id)
        try:
            snapshot = await self.cache.obtain(job, expected_head_sha=job.request.head_sha)
            report = await scan_changed_files(
                snapshot.root, snapshot.changed_files, job.scan_id, job.trace_id,
                timeout_seconds=self.settings.scan_timeout_seconds,
            )
            report = report.model_copy(update={
                "head_sha": snapshot.head_sha, "base_sha": snapshot.base_sha,
                "excluded_files": sorted(set(report.excluded_files + snapshot.excluded_files)),
            })
            audit("graph_scanner_finished", job.trace_id, scan_id=job.scan_id, status=report.status)
            return {"report": report.storage_dict()}
        except Exception:
            raise WorkflowError("scanner_stage_failed") from None

    async def triage(self, state: dict) -> dict:
        job, report = self._job(state), self._report(state)
        try:
            if self.settings.triage_enabled:
                snapshot = await self.cache.obtain(job, expected_head_sha=report.head_sha)
                result = await self.core._triage(report, snapshot.root)
                report = report.model_copy(update={"triage": result})
            audit("triage_finished", job.trace_id, scan_id=job.scan_id,
                  status=report.triage.status if report.triage else "skipped",
                  suppressed=len(report.triage.suppressed_finding_ids) if report.triage else 0,
                  actionable=len(report.actionable_findings))
            return {"report": report.storage_dict()}
        except Exception:
            raise WorkflowError("triage_stage_failed") from None

    async def fixer(self, state: dict) -> dict:
        job, report = self._job(state), self._report(state)
        try:
            if self.settings.fixes_enabled:
                snapshot = await self.cache.obtain(job, expected_head_sha=report.head_sha)
                result = await self.core._fix(report, snapshot.root)
                report = report.model_copy(update={"fixes": result})
            audit("fixer_finished", job.trace_id, scan_id=job.scan_id,
                  status=report.fixes.status if report.fixes else "skipped",
                  verified_candidates=len(report.fixes.verified_finding_ids) if report.fixes else 0)
            return {"report": report.storage_dict()}
        except Exception:
            raise WorkflowError("fixer_stage_failed") from None

    async def reviewer(self, state: dict) -> dict:
        job, report = self._job(state), self._report(state)
        if report.fixes is None:
            audit("graph_reviewer_finished", job.trace_id, scan_id=job.scan_id, status="skipped")
            return {"report": report.storage_dict()}
        verified = [outcome for outcome in report.fixes.outcomes if outcome.status == "verified"]
        review = ReviewReport(trace_id=report.trace_id, outcomes=[])
        if verified:
            from app.agents.reviewer import ReviewerAgent, patch_digest
            try:
                snapshot = await self.cache.obtain(job, expected_head_sha=report.head_sha)
                if self.reviewer_agent is not None:
                    review = await asyncio.wait_for(
                        self.reviewer_agent.review(report.findings, report.fixes, snapshot.root,
                                                   trace_id=report.trace_id),
                        timeout=self.settings.review_total_timeout_seconds,
                    )
                else:
                    from app.llm.anthropic import AnthropicProvider
                    from app.rag.index import ChromaKnowledgeIndex
                    retriever = await asyncio.to_thread(ChromaKnowledgeIndex, self.settings.knowledge_path)
                    async with AnthropicProvider(
                        self.settings.anthropic_api_key.get_secret_value(), self.settings.llm_model,
                        timeout_seconds=self.settings.llm_timeout_seconds,
                        max_output_tokens=self.settings.reviewer_max_output_tokens,
                    ) as provider:
                        review = await asyncio.wait_for(
                            ReviewerAgent(provider, retriever).review(
                                report.findings, report.fixes, snapshot.root, trace_id=report.trace_id,
                            ), timeout=self.settings.review_total_timeout_seconds,
                        )
                review = self._validate_review(report, review)
            except Exception:
                review = ReviewReport(trace_id=report.trace_id, outcomes=[ReviewOutcome(
                    finding_id=outcome.finding_id, status="error",
                    patch_sha256=patch_digest(outcome.attempts[-1].patch),
                    candidate_sha256=outcome.attempts[-1].patch.candidate_sha256,
                    reason_codes=["reviewer_unavailable"],
                ) for outcome in verified])
        report = report.model_copy(update={"review": review})
        audit("graph_reviewer_finished", job.trace_id, scan_id=job.scan_id, status=review.status)
        return {"report": report.storage_dict()}

    @staticmethod
    def _validate_review(report: ScanReport, review: ReviewReport) -> ReviewReport:
        from app.agents.reviewer import patch_digest
        validated = ReviewReport.model_validate_json(review.model_dump_json(round_trip=True))
        eligible = {outcome.finding_id: outcome.attempts[-1].patch
                    for outcome in report.fixes.outcomes if outcome.status == "verified"}
        if validated.trace_id != report.trace_id or {item.finding_id for item in validated.outcomes} != set(eligible):
            raise ValueError("review identity does not match candidates")
        for item in validated.outcomes:
            patch = eligible[item.finding_id]
            if item.patch_sha256 != patch_digest(patch) or item.candidate_sha256 != patch.candidate_sha256:
                raise ValueError("review refers to different candidate bytes")
        return validated

    def should_pause(self, state: dict) -> bool:
        job, report = self._job(state), self._report(state)
        try:
            build_approval_artifact(report, job.request.repository, job.request.pr_number)
            return True
        except ApprovalError:
            return False

    def approval_payload(self, state: dict) -> dict:
        job, report = self._job(state), self._report(state)
        artifact = build_approval_artifact(report, job.request.repository, job.request.pr_number)
        return {"scan_id": artifact.scan_id, "trace_id": artifact.trace_id,
                "repository": artifact.repository, "pr_number": artifact.pr_number,
                "head_sha": artifact.head_sha, "artifact_digest": artifact.artifact_digest,
                "reviewed_candidates": len(artifact.patches)}

    async def _check_current(self, record: ApprovalRecord, actor: str | None = None) -> None:
        if record.repository.lower() not in self.settings.allowed_repositories:
            raise ApprovalError("repository_not_allowed")
        try:
            async with self.gateway_factory() as github:
                identity = await github.get_pr_identity(record.repository, record.pr_number)
                if identity.state != "open" or identity.head_sha != record.head_sha:
                    stale = await asyncio.to_thread(self.approvals.mark_stale, record.scan_id)
                    if stale is not None:
                        await asyncio.to_thread(self.jobs.update_approval, stale)
                    raise ApprovalError("stale_head")
                if actor is not None and not await github.has_write_permission(record.repository, actor):
                    raise ApprovalError("approver_forbidden")
        except GitHubError:
            raise ApprovalError("github_unavailable") from None

    async def accept_approval(self, state: dict, response: dict) -> dict:
        """Resume only a decision already durably recorded by an authenticated gateway."""
        job, report = self._job(state), self._report(state)
        if set(response) != {"action", "artifact_digest", "head_sha", "actor", "event_id"}:
            raise ApprovalError("decision_invalid")
        command = ApprovalCommand.model_validate({key: response[key] for key in (
            "action", "artifact_digest", "head_sha",
        )})
        artifact = build_approval_artifact(report, job.request.repository, job.request.pr_number)
        record = await asyncio.to_thread(self.approvals.get, job.scan_id)
        if record is None or record.status not in {"decision_recorded", "approved", "rejected"}:
            raise ApprovalError("decision_not_recorded")
        if (record.actor != response["actor"] or record.event_id != response["event_id"]
                or record.action != command.action or record.artifact_digest != artifact.artifact_digest
                or command.artifact_digest != artifact.artifact_digest or command.head_sha != artifact.head_sha
                or record.actor not in self.settings.approvers):
            raise ApprovalError("decision_mismatch")
        try:
            await self._check_current(record, record.actor)
        except ApprovalError as error:
            if error.code != "stale_head":
                raise
            record = await asyncio.to_thread(self.approvals.get, job.scan_id)
            return {"report": report.model_copy(update={"approval": record}).storage_dict()}
        finalized = await asyncio.to_thread(
            self.approvals.finalize, job.scan_id, command,
            actor=record.actor, event_id=record.event_id,
        )
        audit("human_decision_consumed", report.trace_id, scan_id=job.scan_id,
              action=command.action, actor=record.actor, artifact_digest=artifact.artifact_digest)
        return {"report": report.model_copy(update={"approval": finalized}).storage_dict()}

    async def __call__(self, job: ScanJob) -> ScanReport:
        current = None
        try:
            if job.status == "resuming":
                current = await self.engine.run(job.scan_id, None)
                if not current.interrupted:
                    return self._report(current.state)
                record = await asyncio.to_thread(self.approvals.get, job.scan_id)
                if record is not None and record.status == "stale":
                    return self._report(current.state).model_copy(update={"approval": record})
                if record is None or record.status not in {"decision_recorded", "approved", "rejected"}:
                    raise WorkflowError("workflow_state_invalid")
                result = await self.engine.resume(job.scan_id, {
                    "action": record.action, "artifact_digest": record.artifact_digest,
                    "head_sha": record.head_sha, "actor": record.actor, "event_id": record.event_id,
                })
            else:
                result = await self.engine.run(job.scan_id, {"job": job.model_dump(mode="json", round_trip=True)})
        except GraphError:
            raise WorkflowError("workflow_unavailable") from None
        except ApprovalError as error:
            # A persisted human decision remains authoritative while a temporary
            # GitHub outage prevents its final freshness/permission recheck.
            if job.status != "resuming":
                raise
            record = await asyncio.to_thread(self.approvals.get, job.scan_id)
            if record is None:
                raise WorkflowError("workflow_state_invalid") from None
            if error.code == "github_unavailable":
                await asyncio.to_thread(self.jobs.defer_resume, job.scan_id, error.code)
                audit("approval_resume_deferred", record.trace_id, scan_id=job.scan_id,
                      attempt=job.resume_attempts, reason=error.code)
            elif error.code in {"approver_forbidden", "decision_mismatch", "decision_not_recorded", "approval_stale"}:
                record = await asyncio.to_thread(self.approvals.mark_stale, job.scan_id)
            else:
                raise WorkflowError("workflow_state_invalid") from None
            fallback = self._report(current.state) if current is not None else job.report
            if fallback is None:
                raise WorkflowError("workflow_state_invalid") from None
            return fallback.model_copy(update={"approval": record})
        report = self._report(result.state)
        if result.interrupted:
            artifact = build_approval_artifact(report, job.request.repository, job.request.pr_number)
            record = await asyncio.to_thread(self.approvals.put_pending, artifact)
            try:
                await self._check_current(record)
            except ApprovalError as error:
                if error.code != "stale_head":
                    # Pending remains visible, but no decision can pass until GitHub recovers.
                    audit("approval_head_check_unavailable", report.trace_id, scan_id=job.scan_id)
            record = await asyncio.to_thread(self.approvals.get, job.scan_id)
            report = report.model_copy(update={"approval": record})
            audit("human_approval_waiting", report.trace_id, scan_id=job.scan_id,
                  artifact_digest=record.artifact_digest, head_sha=record.head_sha)
        report = ScanReport.model_validate_json(report.model_dump_json(round_trip=True))
        # A durable completed/pause checkpoint no longer needs the original files:
        # resuming human approval uses only bound evidence and live GitHub metadata.
        try:
            await asyncio.to_thread(self.cache.cleanup, job.scan_id)
        except Exception:
            audit("snapshot_cleanup_deferred", report.trace_id, scan_id=job.scan_id)
        return report

    async def get_approval(self, scan_id: str) -> ApprovalRecord | None:
        return await asyncio.to_thread(self.approvals.get, scan_id)

    async def submit_decision(
        self, scan_id: str, command: ApprovalCommand, actor: str, *, event_id: str | None = None,
    ) -> ApprovalRecord:
        if actor not in self.settings.approvers:
            raise ApprovalError("approver_forbidden")
        async with self._decision_lock:
            record = await self.get_approval(scan_id)
            if record is None:
                raise ApprovalError("approval_not_found")
            if command.head_sha != record.head_sha or command.artifact_digest != record.artifact_digest:
                raise ApprovalError("decision_mismatch")
            await self._check_current(record, actor)
            event = event_id or "api:" + hashlib.sha256(
                f"{scan_id}:{actor}:{command.action}:{command.artifact_digest}".encode(),
            ).hexdigest()
            record, fresh_event = await asyncio.to_thread(
                self.approvals.record_decision_with_receipt, scan_id, command, actor=actor, event_id=event,
            )
            await asyncio.to_thread(self.jobs.update_approval, record)
            if event_id is None or fresh_event:
                await asyncio.to_thread(self.jobs.reset_resume_retry, scan_id)
            await asyncio.to_thread(self.jobs.queue_resume, scan_id)
            audit("human_decision_recorded", record.trace_id, scan_id=scan_id,
                  actor=actor, action=command.action, artifact_digest=record.artifact_digest)
            return record

    async def submit_comment(self, payload: dict) -> ApprovalRecord | None:
        if payload.get("action") != "created":
            return None
        try:
            comment, sender, issue = payload["comment"], payload["sender"], payload["issue"]
            parsed = parse_approval_comment(comment["body"])
            if parsed is None:
                return None
            repository = payload["repository"]["full_name"].lower()
            number, comment_id = issue["number"], comment["id"]
            actor, author = sender["login"].lower(), comment["user"]
            if ("pull_request" not in issue or type(number) is not int or number <= 0
                    or type(comment_id) is not int or comment_id <= 0
                    or sender.get("type") != "User" or author.get("type") != "User"
                    or author["login"].lower() != actor or type(sender.get("id")) is not int
                    or sender["id"] <= 0 or sender["id"] != author.get("id")):
                raise ApprovalError("approver_forbidden")
        except (KeyError, TypeError, AttributeError):
            raise ApprovalError("decision_invalid") from None
        record = await self.get_approval(parsed.scan_id)
        if record is None or record.repository != repository or record.pr_number != number:
            raise ApprovalError("decision_mismatch")
        return await self.submit_decision(
            parsed.scan_id, ApprovalCommand(action=parsed.action, artifact_digest=parsed.artifact_digest,
                                            head_sha=record.head_sha), actor,
            event_id=f"github-comment:{comment_id}",
        )

    async def invalidate_pr(self, repository: str, pr_number: int, current_head: str) -> None:
        # Signed events can arrive out of order. Their head is a notification,
        # never authority for revoking a newer approval.
        if repository.lower() not in self.settings.allowed_repositories:
            return
        try:
            async with self.gateway_factory() as github:
                identity = await github.get_pr_identity(repository, pr_number)
            await asyncio.to_thread(self.approvals.invalidate_pr, repository.lower(), pr_number, identity.head_sha)
        except GitHubError:
            audit("approval_invalidation_deferred", "system", reason="github_unavailable")
        # Each invalidated record refreshes on GET; outstanding resume jobs recheck current head.

    async def maintenance(self) -> None:
        for record in await asyncio.to_thread(self.approvals.pending_resumes, limit=10):
            await asyncio.to_thread(self.jobs.queue_resume, record.scan_id)
        if not self.settings.post_comments_enabled:
            return
        try:
            await self.status_comments.maintenance()
        except Exception:
            audit("status_comment_maintenance_failed", "system")
        async with self._comment_lock:
            records = await asyncio.to_thread(self.approvals.pending_comments, limit=1)
            for record in records:
                try:
                    await self._check_current(record)
                    body, marker = render_approval_comment(record)
                    async with self.gateway_factory() as github:
                        comment_id = await github.post_review_comment(
                            record.repository, record.pr_number, body, marker,
                        )
                    await asyncio.to_thread(self.approvals.mark_comment_posted, record.scan_id, comment_id)
                    audit("approval_comment_posted", record.trace_id, scan_id=record.scan_id, comment_id=comment_id)
                except Exception:
                    await asyncio.to_thread(self.approvals.mark_comment_error, record.scan_id, "comment_unavailable")
                    audit("approval_comment_failed", record.trace_id, scan_id=record.scan_id)
                latest = await self.get_approval(record.scan_id)
                if latest is not None:
                    await asyncio.to_thread(self.jobs.update_approval, latest)

    async def after_job(self, job: ScanJob) -> None:
        if job.status == "failed":
            await self.status_comments.enqueue_failure(job)
        elif job.report is not None:
            await self.status_comments.enqueue_report(job, job.report)
