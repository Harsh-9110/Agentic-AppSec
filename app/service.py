"""Immutable snapshot ingestion and scanner worker; no repository code execution."""

import asyncio
import tempfile
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Protocol

from app.audit import audit
from app.config import Settings
from app.schemas.jobs import ScanJob
from app.schemas.scanning import Finding, ScanReport
from app.schemas.triage import TriageOutcome, TriageReport
from app.schemas.fixes import FixOutcome, FixReport
from app.store import JobStore
from app.tools.github import GitHubClient, GitHubError
from app.tools.scanners import scan_changed_files
from app.errors import WorkflowError

Runner = Callable[[ScanJob], Awaitable[ScanReport]]


class TriageRunner(Protocol):
    async def triage(
        self, findings: list[Finding], snapshot_root: Path, *, trace_id: str,
    ) -> TriageReport: ...


class FixRunner(Protocol):
    async def fix(
        self, findings: list[Finding], snapshot_root: Path, changed_files: list[str], *, trace_id: str,
    ) -> FixReport: ...


class ScanService:
    def __init__(
        self, settings: Settings, triage_agent: TriageRunner | None = None,
        fixer_agent: FixRunner | None = None,
    ):
        self.settings = settings
        self.triage_agent = triage_agent
        self.fixer_agent = fixer_agent

    async def _fix(self, report: ScanReport, root: Path) -> FixReport:
        findings = report.confirmed_true_positives
        if not findings:
            return FixReport(trace_id=report.trace_id, outcomes=[])
        try:
            if self.fixer_agent is not None:
                result = await asyncio.wait_for(
                    self.fixer_agent.fix(findings, root, report.changed_files, trace_id=report.trace_id),
                    timeout=self.settings.fixes_total_timeout_seconds,
                )
                return self._validate_fixes(report, result)
            from app.agents.fixer import FixerAgent
            from app.llm.anthropic import AnthropicProvider
            from app.rag.index import ChromaKnowledgeIndex
            from app.sandbox.docker_runner import DockerSandbox

            retriever = await asyncio.to_thread(ChromaKnowledgeIndex, self.settings.knowledge_path)
            sandbox = DockerSandbox(
                image=self.settings.sandbox_image, timeout_seconds=self.settings.sandbox_timeout_seconds,
                docker_host=self.settings.sandbox_docker_host,
            )
            async with AnthropicProvider(
                api_key=self.settings.anthropic_api_key.get_secret_value(),
                model=self.settings.llm_model, timeout_seconds=self.settings.llm_timeout_seconds,
                max_output_tokens=self.settings.fix_llm_max_output_tokens,
            ) as provider:
                agent = FixerAgent(
                    provider, retriever, sandbox,
                    max_findings=self.settings.fixes_max_findings,
                    max_retries=self.settings.fixes_max_retries,
                    context_lines=self.settings.fixes_context_lines,
                    max_context_chars=self.settings.fixes_max_context_chars,
                )
                result = await asyncio.wait_for(
                    agent.fix(findings, root, report.changed_files, trace_id=report.trace_id),
                    timeout=self.settings.fixes_total_timeout_seconds,
                )
                return self._validate_fixes(report, result)
        except Exception:
            audit("fixer_unavailable", report.trace_id, scan_id=report.scan_id)
            return FixReport(trace_id=report.trace_id, outcomes=[
                FixOutcome(finding_id=finding.id, status="error", attempts=[], error_code="fixer_unavailable")
                for finding in findings
            ])

    @staticmethod
    def _validate_fixes(report: ScanReport, fixes: FixReport) -> FixReport:
        validated = FixReport.model_validate_json(fixes.model_dump_json(round_trip=True))
        covered = {outcome.finding_id for outcome in validated.outcomes}
        covered.update(validated.unprocessed_finding_ids)
        if validated.trace_id != report.trace_id or covered != {f.id for f in report.confirmed_true_positives}:
            raise ValueError("fix result does not belong to this scan")
        by_id = {finding.id: finding for finding in report.confirmed_true_positives}
        for outcome in validated.outcomes:
            for attempt in outcome.attempts:
                if attempt.patch is not None and attempt.patch.proposal.target_file != by_id[outcome.finding_id].file:
                    raise ValueError("fix proposal does not belong to finding file")
        return validated

    async def _triage(self, report: ScanReport, root: Path) -> TriageReport:
        try:
            if not report.findings:
                return TriageReport(trace_id=report.trace_id, outcomes=[])
            if self.triage_agent is not None:
                result = await asyncio.wait_for(
                    self.triage_agent.triage(report.findings, root, trace_id=report.trace_id),
                    timeout=self.settings.triage_total_timeout_seconds,
                )
                return self._validate_triage(report, result)
            # Optional SDKs are loaded only when triage is enabled. Index creation
            # is an explicit provisioning step and never happens while scanning a PR.
            from app.agents.triage import TriageAgent
            from app.llm.anthropic import AnthropicProvider
            from app.rag.index import ChromaKnowledgeIndex

            retriever = await asyncio.to_thread(ChromaKnowledgeIndex, self.settings.knowledge_path)
            async with AnthropicProvider(
                api_key=self.settings.anthropic_api_key.get_secret_value(),
                model=self.settings.llm_model,
                timeout_seconds=self.settings.llm_timeout_seconds,
                max_output_tokens=self.settings.llm_max_output_tokens,
            ) as provider:
                agent = TriageAgent(
                    provider, retriever, max_findings=self.settings.triage_max_findings,
                    context_lines=self.settings.triage_context_lines,
                    max_context_chars=self.settings.triage_max_context_chars,
                )
                result = await asyncio.wait_for(
                    agent.triage(report.findings, root, trace_id=report.trace_id),
                    timeout=self.settings.triage_total_timeout_seconds,
                )
                return self._validate_triage(report, result)
        except Exception:
            # No dependency/provider error can turn a raw finding into a false positive.
            audit("triage_unavailable", report.trace_id, scan_id=report.scan_id)
            return TriageReport(
                trace_id=report.trace_id,
                outcomes=[TriageOutcome(
                    finding_id=finding.id, status="error", error_code="triage_unavailable",
                ) for finding in report.findings],
            )

    @staticmethod
    def _validate_triage(report: ScanReport, triage: TriageReport) -> TriageReport:
        # Revalidate nested data even if an injected provider used model_copy/construct.
        validated = TriageReport.model_validate_json(triage.model_dump_json(round_trip=True))
        covered = {outcome.finding_id for outcome in validated.outcomes}
        covered.update(validated.unprocessed_finding_ids)
        if validated.trace_id != report.trace_id or covered != {f.id for f in report.findings}:
            raise ValueError("triage result does not belong to this scan")
        return validated

    async def __call__(self, job: ScanJob) -> ScanReport:
        if self.settings.github_token is None:
            raise GitHubError("GitHub token is not configured")
        with tempfile.TemporaryDirectory(prefix="appsec-pr-") as folder:
            async with GitHubClient(self.settings.github_token.get_secret_value()) as github:
                snapshot = await github.snapshot_pull_request(
                    job.request.repository, job.request.pr_number, Path(folder),
                    expected_head_sha=job.request.head_sha,
                )
            audit("snapshot_ready", job.trace_id, scan_id=job.scan_id,
                  head_sha=snapshot.head_sha, changed_files=len(snapshot.changed_files),
                  excluded_files=len(snapshot.excluded_files))
            scanner_options: dict[str, int] = {}
            if self.settings.scanner_concurrency != 3:
                scanner_options["concurrency"] = self.settings.scanner_concurrency
            if self.settings.semgrep_max_memory_mb != 512:
                scanner_options["semgrep_max_memory_mb"] = self.settings.semgrep_max_memory_mb
            report = await scan_changed_files(
                Path(folder), snapshot.changed_files, job.scan_id, job.trace_id,
                timeout_seconds=self.settings.scan_timeout_seconds,
                **scanner_options,
            )
            report = report.model_copy(update={
                "excluded_files": sorted(set(report.excluded_files + snapshot.excluded_files)),
                "head_sha": snapshot.head_sha, "base_sha": snapshot.base_sha,
            })
            for result in report.results:
                audit("scanner_finished", job.trace_id, scan_id=job.scan_id,
                      scanner=result.scanner.value, status=result.status.value,
                      findings=len(result.findings), duration_ms=result.duration_ms)
            if self.settings.triage_enabled:
                triage = await self._triage(report, Path(folder))
                report = report.model_copy(update={"triage": triage})
                audit("triage_finished", job.trace_id, scan_id=job.scan_id,
                      status=triage.status, suppressed=len(triage.suppressed_finding_ids),
                      actionable=len(report.actionable_findings))
            if self.settings.fixes_enabled:
                fixes = await self._fix(report, Path(folder))
                report = report.model_copy(update={"fixes": fixes})
                audit("fixer_finished", job.trace_id, scan_id=job.scan_id,
                      status=fixes.status, verified_candidates=len(fixes.verified_finding_ids))
            return report


async def run_worker(
    store: JobStore, runner: Runner, settings: Settings, stop: asyncio.Event,
) -> None:
    while not stop.is_set():
        maintenance = getattr(runner, "maintenance", None)
        if maintenance is not None:
            try:
                await maintenance()
            except Exception:
                audit("workflow_maintenance_failed", "system")
        job = await asyncio.to_thread(store.claim)
        if job:
            audit("scan_started", job.trace_id, scan_id=job.scan_id)
            try:
                report = await runner(job)
                await asyncio.to_thread(store.finish, job.scan_id, report)
                audit("scan_finished", job.trace_id, scan_id=job.scan_id, status=report.status)
            except WorkflowError as error:
                await asyncio.to_thread(store.fail, job.scan_id, "Workflow failed: " + error.code)
                audit("scan_failed", job.trace_id, scan_id=job.scan_id, reason=error.code)
            except GitHubError:
                await asyncio.to_thread(store.fail, job.scan_id, "GitHub snapshot failed; verify credentials, PR head and file limits")
                audit("scan_failed", job.trace_id, scan_id=job.scan_id, reason="github_snapshot")
            except Exception:
                # Exception text may contain untrusted data or HTTP headers.
                await asyncio.to_thread(store.fail, job.scan_id, "Scan failed; see operator audit events")
                audit("scan_failed", job.trace_id, scan_id=job.scan_id, reason="internal_error")
            # Notification delivery cannot overwrite an already durable scan
            # result. A reconciliation cursor recovers a crash before this hook.
            notification = getattr(runner, "after_job", None)
            if notification is not None:
                try:
                    finished = await asyncio.to_thread(store.get, job.scan_id)
                    if finished is not None:
                        await notification(finished)
                except Exception:
                    audit("notification_deferred", job.trace_id, scan_id=job.scan_id)
        else:
            try:
                await asyncio.wait_for(stop.wait(), timeout=settings.worker_poll_seconds)
            except TimeoutError:
                pass
