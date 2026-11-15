"""Bounded status previews for every completed graph outcome, without approvals."""

from __future__ import annotations

import hashlib
from typing import Any

from app.approvals.comments import _json, _literal, _pre
from app.schemas.jobs import ScanJob
from app.schemas.scanning import ScanReport
from app.tools.github_approvals import MAX_COMMENT_BYTES


def _frame(job: ScanJob, head_sha: str | None, status: str) -> str:
    return (
        "## Agentic AppSec Copilot: scan status\n\n"
        f"Scan: <code>{_literal(job.scan_id)}</code>\n\n"
        f"Trace: <code>{_literal(job.trace_id)}</code>\n\n"
        f"Repository: <code>{_literal(job.request.repository)}</code>; PR: {job.request.pr_number}\n\n"
        f"Scanned head: <code>{head_sha or 'unavailable'}</code>\n\n"
        f"Status: <code>{_literal(status)}</code>\n\n"
        "No commit or merge is performed by this workflow. This status message cannot "
        "approve a patch or resume the graph.\n\n"
    )


def _finish(job: ScanJob, content: str, *, fallback: str | None = None) -> tuple[str, str]:
    footer = (
        "\nInspect the complete report through the authenticated API: "
        f"<code>GET /api/v1/scans/{_literal(job.scan_id)}</code>. "
        "Previews are bounded and contain untrusted text shown literally. "
        "Scanner results cover the reported changed files and configured rules only.\n"
    )
    content += footer
    # Independent final byte guard: future preview additions must not turn one
    # oversized report into an undeliverable reconciliation cursor forever.
    marker_reserve = len(f"<!-- appsec-status:{job.scan_id}:".encode()) + 70
    if len(content.encode("utf-8")) + marker_reserve > MAX_COMMENT_BYTES:
        if fallback is None:
            fallback = _frame(job, job.request.head_sha, "report_preview_omitted")
        content = (
            fallback + "\nDetailed previews were omitted to keep this comment within the size limit. "
            "Inspect the complete authenticated report before making a decision.\n" + footer
        )
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    marker = f"<!-- appsec-status:{job.scan_id}:{digest} -->"
    body = marker + "\n\n" + content
    if len(body.encode("utf-8")) > MAX_COMMENT_BYTES:
        raise ValueError("status_comment_budget_exceeded")
    return body, marker


def _summary(report: ScanReport) -> dict[str, Any]:
    triage = report.triage
    fixes = report.fixes
    review = report.review
    approval = report.approval
    return {
        "scan_status": report.status,
        "changed_files": len(report.changed_files),
        "excluded_files": len(report.excluded_files),
        "raw_findings": len(report.findings),
        "actionable_findings": len(report.actionable_findings),
        "scanners": [{
            "scanner": result.scanner.value, "status": result.status.value,
            "findings": len(result.findings), "has_error": result.error is not None,
        } for result in report.results],
        "triage": {"status": "not_run"} if triage is None else {
            "status": triage.status, "processed": len(triage.outcomes),
            "suppressed_false_positives": len(triage.suppressed_finding_ids),
            "unprocessed": len(triage.unprocessed_finding_ids),
            "confirmed_true_positives": len(report.confirmed_true_positives),
        },
        "fixes": {"status": "not_run"} if fixes is None else {
            "status": fixes.status, "verified": len(fixes.verified_finding_ids),
            "failed": sum(outcome.status == "failed" for outcome in fixes.outcomes),
            "manual_review": sum(outcome.status == "manual_review" for outcome in fixes.outcomes),
            "errors": sum(outcome.status == "error" for outcome in fixes.outcomes),
            "unprocessed": len(fixes.unprocessed_finding_ids),
        },
        "review": {"status": "not_run"} if review is None else {
            "status": review.status, "accepted": len(review.accepted_finding_ids),
            "rejected": sum(outcome.status == "rejected" for outcome in review.outcomes),
            "errors": sum(outcome.status == "error" for outcome in review.outcomes),
        },
        "human_approval": {"status": "not_requested"} if approval is None else {
            "status": approval.status, "artifact_digest": approval.artifact_digest,
            "action": approval.action, "actor": approval.actor,
        },
    }


def render_status_comment(job: ScanJob, report: ScanReport) -> tuple[str, str]:
    """Render evidence only; pending approval stays in the separate approval outbox."""
    if report.scan_id != job.scan_id or report.trace_id != job.trace_id:
        raise ValueError("status_comment_identity_mismatch")
    if report.approval is not None and report.approval.status in {"pending", "decision_recorded"}:
        raise ValueError("pending_approval_uses_approval_comment")
    body = _frame(job, report.head_sha, report.status)
    if report.approval is not None:
        descriptions = {
            "approved": "A human approved the reviewed artifacts for this head. No patch was committed or merged.",
            "rejected": "A human rejected the reviewed candidates. No patch was committed or merged.",
            "stale": "The reviewed artifacts are stale. A fresh scan and human decision are required.",
        }
        body += descriptions[report.approval.status] + "\n\n"
    elif report.status == "failed":
        body += "The scan failed; the available report is incomplete and requires operator review.\n\n"
    elif report.status == "partial":
        body += "Coverage or agent processing is incomplete. Review the full report and unresolved findings.\n\n"
    elif not report.findings and any(result.status == "completed" for result in report.results):
        body += "No vulnerabilities were reported by the completed scanners in the scanned changed files.\n\n"
    elif not report.findings:
        body += "No scanner completed with applicable files; this result does not establish security clearance.\n\n"
    elif not report.actionable_findings:
        body += "Triage suppressed the findings as confident false positives; raw scanner evidence is retained.\n\n"
    else:
        body += "Actionable findings remain. Review them before applying any proposed repair.\n\n"
    body += "### Scanner and agent summary\n\n" + _pre(_json(_summary(report)), 9_000) + "\n"
    if report.actionable_findings:
        findings = [{
            "id": item.id[:128], "scanner": item.scanner.value,
            "file": item.file[:500], "line": item.line, "rule_id": item.rule_id[:500],
            "CWE": [cwe[:100] for cwe in item.cwe[:10]], "severity": item.severity.value,
            "message": item.message[:2000],
        } for item in report.actionable_findings[:20]]
        body += (
            f"### Findings preview ({min(20, len(report.actionable_findings))} of "
            f"{len(report.actionable_findings)})\n\n" + _pre(_json(findings), 17_000) + "\n"
        )
    # Rejected or unverified candidate code can contain unsafe additions/secrets.
    # Only independently accepted and scanner/test-verified candidates get previews.
    accepted = set(report.review.accepted_finding_ids) if report.review is not None else set()
    previews = [outcome for outcome in report.fixes.outcomes
                if outcome.finding_id in accepted and outcome.status == "verified"] if report.fixes else []
    if previews:
        body += f"### Reviewed candidate previews ({min(3, len(previews))} of {len(previews)})\n\n"
        for index, outcome in enumerate(previews[:3], 1):
            patch = outcome.attempts[-1].patch
            body += (
                f"<details>\n<summary>Reviewed candidate {index}</summary>\n\n"
                + _pre(_json({"finding_id": outcome.finding_id, "target_file": patch.proposal.target_file,
                              "base_sha256": patch.base_sha256, "candidate_sha256": patch.candidate_sha256}), 1_800)
                + "\nDiff preview:\n" + _pre(patch.diff, 3_500)
                + "\nRegression test preview:\n" + _pre(patch.proposal.test_code, 2_000)
                + "\n</details>\n\n"
            )
    if report.review is not None and any(item.status != "accepted" for item in report.review.outcomes):
        body += "Rejected or errored reviewer candidates are not included in source previews.\n\n"
    fallback = (
        _frame(job, report.head_sha, report.status)
        + "### Scanner and agent summary\n\n" + _pre(_json(_summary(report)), 9_000)
    )
    return _finish(job, body, fallback=fallback)


def render_failure_comment(job: ScanJob) -> tuple[str, str]:
    # Stored exception/error text may contain HTTP headers or repository content;
    # publish only this fixed explanation and the trusted trace identity.
    content = _frame(job, job.request.head_sha, "failed")
    content += (
        "The scan could not produce a complete report. No clean scan conclusion or verified "
        "repair is available. An operator should inspect audit events using the trace ID above.\n"
    )
    return _finish(job, content)
