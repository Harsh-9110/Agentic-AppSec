"""Render digest-bound approval evidence without interpreting repository text."""

from __future__ import annotations

import html
import json
import unicodedata
from typing import Any

from app.schemas.approval import ApprovalArtifact, ApprovalError, ApprovalRecord
from app.tools.github_approvals import MAX_COMMENT_BYTES

_TRUNCATED = "\n[Truncated: inspect the complete authenticated approval/report API artifact before approving.]"
_MAX_PATCHES_DISPLAYED = 10


def _literal(value: str) -> str:
    # Rendering controls and bidi markers must not hide evidence or command boundaries.
    text = "".join(
        f"\\u{ord(char):04x}"
        if unicodedata.category(char) in {"Cf", "Cc", "Cs"} and char not in {"\n", "\t"}
        else char
        for char in value
    )
    return html.escape(text, quote=True).replace("@", "&#64;")


def _pre(value: str, maximum_bytes: int) -> str:
    """Bound the rendered HTML byte size, never cutting an HTML entity/tag."""
    opening, closing = "<pre>", "</pre>\n"
    allowance = maximum_bytes - len((opening + closing).encode())
    if allowance < len(_literal(_TRUNCATED).encode()):
        raise ApprovalError("approval_comment_budget_exceeded")
    escaped = _literal(value)
    if len(escaped.encode("utf-8")) <= allowance:
        return opening + escaped + closing
    marker = _literal(_TRUNCATED)
    available = allowance - len(marker.encode("utf-8"))
    lower, upper = 0, len(value)
    while lower < upper:
        middle = (lower + upper + 1) // 2
        if len(_literal(value[:middle]).encode("utf-8")) <= available:
            lower = middle
        else:
            upper = middle - 1
    return opening + _literal(value[:lower]) + marker + closing


def _json(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
    except (ValueError, TypeError):
        raise ApprovalError("invalid_approval_comment_artifact") from None


def _patch_evidence(entry: Any) -> tuple[dict[str, Any], str, str]:
    try:
        patch, verification, review = entry["patch"], entry["verification"], entry["review"]
        proposal = patch["proposal"]
        diff, test = patch["diff"], proposal["test_code"]
        finding_id, target_file = entry["finding_id"], proposal["target_file"]
        if (
            not isinstance(finding_id, str) or not finding_id or len(finding_id) > 128
            or not isinstance(target_file, str) or not target_file or len(target_file) > 500
            or not isinstance(diff, str) or not diff
            or not isinstance(test, str) or not test
            or not isinstance(review, dict) or review.get("status") != "accepted"
            or not isinstance(verification, dict) or verification.get("status") != "verified"
        ):
            raise ApprovalError("invalid_approval_comment_patch")
        metadata = {
            "finding_id": finding_id,
            "target_file": target_file,
            "patch_digest": entry["patch_digest"],
            "base_sha256": patch["base_sha256"],
            "candidate_sha256": patch["candidate_sha256"],
            "review": review,
            "verification": verification,
        }
        return metadata, diff, test
    except (KeyError, TypeError):
        raise ApprovalError("invalid_approval_comment_patch") from None


def render_approval_comment(record: ApprovalRecord) -> tuple[str, str]:
    """Return a bounded comment and its exact standalone idempotency marker.

    Source, diff, test, finding, and reviewer content enters escaped HTML `pre`
    blocks only. Approval commands use validated identities and remain complete
    even when evidence previews need truncation.
    """
    try:
        artifact = ApprovalArtifact.model_validate(record.artifact)
    except ValueError:
        raise ApprovalError("invalid_approval_comment_artifact") from None
    identity = ("scan_id", "trace_id", "repository", "pr_number", "head_sha", "artifact_digest")
    if any(getattr(artifact, name) != getattr(record, name) for name in identity):
        raise ApprovalError("approval_comment_identity_mismatch")
    evidence = [_patch_evidence(entry) for entry in artifact.patches]
    marker = f"<!-- appsec-approval:{record.scan_id}:{record.artifact_digest} -->"
    approve = f"/appsec approve {record.scan_id} {record.artifact_digest}"
    reject = f"/appsec reject {record.scan_id} {record.artifact_digest}"
    body = (
        f"{marker}\n\n"
        "## Agentic AppSec Copilot: human approval required\n\n"
        f"Scan: <code>{_literal(record.scan_id)}</code>\n\n"
        f"Trace: <code>{_literal(record.trace_id)}</code>\n\n"
        f"Repository: <code>{_literal(record.repository)}</code>; PR: {record.pr_number}\n\n"
        f"Head: <code>{record.head_sha}</code>\n\n"
        f"Artifact digest: <code>{record.artifact_digest}</code>\n\n"
        f"Status: <code>{record.status}</code>. Approval records a human decision. "
        "This workflow does not commit or merge.\n\n"
        "Post exactly one of these commands as a new PR comment, with no extra text:\n\n"
        f"```text\n{approve}\n```\n\n```text\n{reject}\n```\n\n"
        "Approval applies to this exact head and artifact digest. A changed head requires "
        "a new scan. Inspect complete evidence through the authenticated approval/report "
        "API before approving a truncated preview.\n\n"
        "### Findings and review summary\n\n"
    )
    body += _pre(_json(artifact.summary), 4_000) + "\n"
    displayed = evidence[:_MAX_PATCHES_DISPLAYED]
    if len(evidence) > len(displayed):
        body += (
            f"Showing {len(displayed)} of {len(evidence)} accepted patches. "
            "Additional patch previews are omitted; inspect all complete artifacts in the "
            "authenticated approval/report API before approving.\n\n"
        )
    footer = (
        "\nThe previews above are untrusted repository/model text presented as literal evidence. "
        "Only an authenticated, authorized human decision can resume this scan.\n"
    )
    # Each patch receives an equal byte budget after the immutable command/header
    # reservation. A maximum of ten previews bounds framing/metadata overhead.
    remaining = MAX_COMMENT_BYTES - len((body + footer).encode("utf-8"))
    per_patch = remaining // len(displayed)
    for index, (metadata, diff, test) in enumerate(displayed, 1):
        opening = f"<details>\n<summary>Accepted patch {index}: review evidence</summary>\n\n"
        metadata_block = _pre(_json(metadata), min(2_400, per_patch // 3))
        fixed = opening + "Evidence summary:\n" + metadata_block + "\nDiff preview:\n"
        closing = "\n</details>\n\n"
        snippet_budget = (per_patch - len((fixed + closing + "\nRegression test preview:\n").encode())) // 2
        body += (
            fixed + _pre(diff, snippet_budget)
            + "\nRegression test preview:\n" + _pre(test, snippet_budget) + closing
        )
    body += footer
    if len(body.encode("utf-8")) > MAX_COMMENT_BYTES:
        raise ApprovalError("approval_comment_budget_exceeded")
    return body, marker
