"""Canonical immutable evidence for a human approval; no repository execution."""

from __future__ import annotations

import hashlib
import json
import math
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from app.schemas.approval import ApprovalArtifact, ApprovalError

if TYPE_CHECKING:
    from app.schemas.scanning import ScanReport

MAX_ARTIFACT_BYTES = 500000
_FIELDS = {
    "policy_version", "scan_id", "trace_id", "repository", "pr_number", "head_sha",
    "patches", "summary",
}


def _valid_json(value: Any, depth: int = 0) -> None:
    if depth > 32:
        raise ApprovalError("artifact_invalid")
    if value is None or type(value) in {str, int, bool}:
        return
    if type(value) is float and math.isfinite(value):
        return
    if type(value) is list:
        for item in value:
            _valid_json(item, depth + 1)
        return
    if type(value) is dict and all(type(key) is str for key in value):
        for item in value.values():
            _valid_json(item, depth + 1)
        return
    raise ApprovalError("artifact_invalid")


def canonical_artifact_json(value: dict[str, Any]) -> str:
    _valid_json(value)
    try:
        result = json.dumps(value, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=False, allow_nan=False)
        if len(result.encode("utf-8", errors="strict")) > MAX_ARTIFACT_BYTES:
            raise ApprovalError("artifact_too_large")
        return result
    except ApprovalError:
        raise
    except (TypeError, ValueError, UnicodeError):
        raise ApprovalError("artifact_invalid") from None


def artifact_digest(artifact_without_digest: dict[str, Any]) -> str:
    if set(artifact_without_digest) != _FIELDS:
        raise ApprovalError("artifact_invalid")
    return hashlib.sha256(canonical_artifact_json(artifact_without_digest).encode()).hexdigest()


def _unique_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ApprovalError("artifact_invalid")
        result[key] = value
    return result


def _check_patches(patches: list[dict[str, Any]]) -> None:
    from app.schemas.fixes import ValidatedPatch, VerificationResult
    from app.schemas.review import ReviewOutcome

    seen: set[str] = set()
    for item in patches:
        if set(item) != {"finding_id", "patch_digest", "patch", "verification", "review"}:
            raise ApprovalError("artifact_invalid")
        finding_id = item["finding_id"]
        if not isinstance(finding_id, str) or not 1 <= len(finding_id) <= 128 or finding_id in seen:
            raise ApprovalError("artifact_invalid")
        seen.add(finding_id)
        patch = ValidatedPatch.model_validate(item["patch"])
        verified = VerificationResult.model_validate(item["verification"])
        reviewed = ReviewOutcome.model_validate(item["review"])
        patch_hash = hashlib.sha256(json.dumps(
            patch.model_dump(mode="json", round_trip=True), sort_keys=True,
            separators=(",", ":"), ensure_ascii=True,
        ).encode()).hexdigest()
        if (
            item["patch_digest"] != patch_hash or reviewed.patch_sha256 != patch_hash
            or reviewed.finding_id != finding_id or reviewed.status != "accepted"
            or reviewed.candidate_sha256 != patch.candidate_sha256
            or verified.status != "verified" or verified.base_sha256 != patch.base_sha256
            or verified.candidate_sha256 != patch.candidate_sha256
        ):
            raise ApprovalError("artifact_invalid")


def load_approval_artifact(value: ApprovalArtifact | dict[str, Any] | str) -> ApprovalArtifact:
    try:
        if isinstance(value, ApprovalArtifact):
            raw: Any = value.model_dump(mode="json", round_trip=True)
        elif isinstance(value, str):
            if len(value.encode("utf-8")) > MAX_ARTIFACT_BYTES:
                raise ApprovalError("artifact_too_large")
            raw = json.loads(value, object_pairs_hook=_unique_object)
        else:
            raw = value
        if not isinstance(raw, dict) or set(raw) != _FIELDS | {"artifact_digest"}:
            raise ApprovalError("artifact_invalid")
        canonical_artifact_json(raw)
        artifact = ApprovalArtifact.model_validate(raw)
        if any(part in {".", ".."} for part in artifact.repository.split("/")):
            raise ApprovalError("artifact_invalid")
        unsigned = {key: item for key, item in raw.items() if key != "artifact_digest"}
        if artifact_digest(unsigned) != artifact.artifact_digest:
            raise ApprovalError("artifact_digest_mismatch")
        _check_patches(artifact.patches)
        return artifact
    except ApprovalError:
        raise
    except (ValidationError, TypeError, ValueError, UnicodeError, RecursionError):
        raise ApprovalError("artifact_invalid") from None


def _stable(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _stable(item) for key, item in value.items() if key != "duration_ms"}
    if isinstance(value, list):
        return [_stable(item) for item in value]
    return value


def build_approval_artifact(
    report: ScanReport, repository: str, pr_number: int,
) -> ApprovalArtifact:
    """Require a complete scan, verified repairs, and independent accepted review."""
    # Import lazily: ScanReport embeds ApprovalRecord and must not form a cycle.
    from app.schemas.scanning import ScanReport

    try:
        report = ScanReport.model_validate_json(report.model_dump_json(round_trip=True))
    except (ValidationError, ValueError, TypeError):
        raise ApprovalError("artifact_not_ready") from None
    if (
        report.status != "completed" or report.head_sha is None or report.excluded_files
        or report.triage is None or report.triage.status != "completed"
        or report.fixes is None or report.fixes.status != "completed"
        or not report.fixes.outcomes or getattr(report, "review", None) is None
        or any(result.status == "error" or result.error for result in report.results)
        or not any(result.status == "completed" for result in report.results)
    ):
        raise ApprovalError("artifact_not_ready")
    confirmed = {finding.id for finding in report.confirmed_true_positives}
    if not confirmed or confirmed != {finding.id for finding in report.actionable_findings}:
        raise ApprovalError("artifact_not_ready")
    review = report.review
    if review.trace_id != report.trace_id or review.status != "completed":
        raise ApprovalError("artifact_not_ready")
    reviews = {outcome.finding_id: outcome for outcome in review.outcomes}
    if len(reviews) != len(review.outcomes) or set(reviews) != confirmed:
        raise ApprovalError("artifact_not_ready")
    patches: list[dict[str, Any]] = []
    for outcome in sorted(report.fixes.outcomes, key=lambda item: item.finding_id):
        if outcome.status != "verified" or not outcome.attempts:
            raise ApprovalError("artifact_not_ready")
        attempt = outcome.attempts[-1]
        reviewed = reviews.get(outcome.finding_id)
        if reviewed is None or attempt.patch is None or attempt.verification is None:
            raise ApprovalError("artifact_not_ready")
        # Review schema binding is checked explicitly below; its accepted verdict
        # must refer to the exact patch, rather than merely the same finding.
        from app.agents.reviewer import patch_digest

        if (
            reviewed.status != "accepted" or reviewed.patch_sha256 != patch_digest(attempt.patch)
            or reviewed.candidate_sha256 != attempt.patch.candidate_sha256
            or reviewed.reason_codes
        ):
            raise ApprovalError("artifact_not_ready")
        patches.append({
            "finding_id": outcome.finding_id,
            "patch_digest": reviewed.patch_sha256,
            "patch": _stable(attempt.patch.model_dump(mode="json", round_trip=True)),
            "verification": _stable(attempt.verification.model_dump(mode="json", round_trip=True)),
            "review": _stable(reviewed.model_dump(mode="json", round_trip=True)),
        })
    unsigned = {
        "policy_version": "phase4-v1", "scan_id": report.scan_id,
        "trace_id": report.trace_id, "repository": repository.lower(), "pr_number": pr_number,
        "head_sha": report.head_sha, "patches": patches,
        "summary": {"findings": len(report.findings), "verified_fixes": len(patches),
                    "accepted_fixes": len(patches), "finding_details": [
                        finding.model_dump(mode="json", round_trip=True)
                        for finding in report.findings
                    ]},
    }
    return load_approval_artifact({**unsigned, "artifact_digest": artifact_digest(unsigned)})
