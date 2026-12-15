"""Generate bounded repair artifacts and verify them without executing source on the host."""

import asyncio
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any, Protocol

from app.audit import audit
from app.llm.base import LLMError, LLMProvider, TokenUsage
from app.rag.models import KnowledgeChunk, KnowledgeRetriever
from app.sandbox.patches import PatchError, prepare_patch
from app.schemas.fixes import (
    FixAttempt, FixOutcome, FixReport, PatchProposal, ValidatedPatch, VerificationResult,
)
from app.schemas.scanning import Finding
from app.security.context import read_code_context
from app.security.fix_prompts import FIX_SYSTEM_PROMPT, build_fix_prompt
from app.security.injection import detect_instruction_signals
from app.tools.paths import validate_changed_files

_SAFE_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_SAFE_ERROR = re.compile(r"[a-z][a-z0-9_]{0,99}\Z")
_RETRY_VERIFICATION = {
    "baseline_not_demonstrated", "candidate_tests_failed", "findings_persist",
}
_RETRY_PROVIDER = {"invalid_response"}
_SUPPORTED_TARGETS = {".py": "python_unittest", ".java": "java_main"}
_MAX_PRIOR_PROPOSAL_CHARS = 32000
_MAX_FEEDBACK_CHARS = 48000


class SandboxProtocol(Protocol):
    async def verify(
        self, snapshot_root: Path, changed_files: list[str], finding: Finding,
        patch: ValidatedPatch, *, trace_id: str,
    ) -> VerificationResult:
        """Execute only in an isolated no-network sandbox; never change the baseline."""
        ...


def _safe_error(value: object, fallback: str) -> str:
    return value if isinstance(value, str) and _SAFE_ERROR.fullmatch(value) else fallback


def _feedback_entry(attempt: FixAttempt) -> dict[str, Any]:
    """Bound prior candidate evidence; never include process output or exception text."""
    entry: dict[str, Any] = {"attempt": attempt.number, "error_code": attempt.error_code}
    if attempt.proposal is not None:
        proposal = attempt.proposal.model_dump(mode="json")
        serialized = json.dumps(proposal, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        entry["proposal_sha256"] = hashlib.sha256(serialized.encode()).hexdigest()
        if len(serialized) <= _MAX_PRIOR_PROPOSAL_CHARS:
            entry["proposal"] = proposal
        else:
            entry["proposal_omitted"] = True
            entry["proposal_json_chars"] = len(serialized)
    verification = attempt.verification
    if verification is not None:
        summary: dict[str, Any] = {"status": verification.status}
        for label in ["baseline", "candidate"]:
            tests = getattr(verification, label)
            if tests is not None:
                summary[label] = {
                    "status": tests.status, "tests_run": tests.tests_run,
                    "failures": tests.failures, "errors": tests.errors, "skipped": tests.skipped,
                }
        if verification.rescan is not None:
            scan = verification.rescan
            rule_ids = sorted({item.rule_id for item in scan.findings if len(item.rule_id) <= 200})
            summary["rescan"] = {
                "status": scan.status, "finding_count": len(scan.findings),
                "rule_ids": rule_ids[:8],
                "rule_ids_omitted": len(rule_ids) > 8 or any(len(item.rule_id) > 200 for item in scan.findings),
            }
        entry["verification"] = summary
    return entry


class FixerAgent:
    def __init__(
        self, provider: LLMProvider, retriever: KnowledgeRetriever, sandbox: SandboxProtocol,
        max_findings: int = 5, max_retries: int = 2, context_lines: int = 100,
        max_context_chars: int = 32000,
    ):
        if not 1 <= max_findings <= 100 or not 0 <= max_retries <= 2:
            raise ValueError("invalid fixer work limits")
        if not 0 <= context_lines <= 200 or not 1 <= max_context_chars <= 64000:
            raise ValueError("invalid fixer context limits")
        self.provider = provider
        self.retriever = retriever
        self.sandbox = sandbox
        self.max_findings = max_findings
        self.max_retries = max_retries
        self.context_lines = context_lines
        self.max_context_chars = max_context_chars

    async def fix(
        self, findings: list[Finding], snapshot_root: Path, changed_files: list[str], *, trace_id: str,
    ) -> FixReport:
        """Accept only upstream-confirmed true positives; produce review artifacts, never writes."""
        if not _SAFE_ID.fullmatch(trace_id):
            raise ValueError("invalid trace ID")
        ids = [finding.id for finding in findings]
        if len(ids) != len(set(ids)) or any(not _SAFE_ID.fullmatch(value) for value in ids):
            raise ValueError("findings must have unique safe IDs")
        checked = validate_changed_files(snapshot_root, changed_files)
        outcomes = []
        for finding in findings[:self.max_findings]:
            outcomes.append(await self._one(finding, snapshot_root, checked, trace_id))
        unprocessed = ids[self.max_findings:]
        if unprocessed:
            audit("fix_limit_reached", trace_id, unprocessed_findings=len(unprocessed))
        return FixReport(trace_id=trace_id, outcomes=outcomes, unprocessed_finding_ids=unprocessed)

    async def _one(
        self, finding: Finding, root: Path, changed_files: list[str], trace_id: str,
    ) -> FixOutcome:
        attempts: list[FixAttempt] = []

        def outcome(status: str, error_code: str | None = None) -> FixOutcome:
            result = FixOutcome(finding_id=finding.id, status=status, attempts=attempts,
                                error_code=error_code)
            audit("fix_decision", trace_id, finding_id=finding.id, status=status,
                  attempts=len(attempts), error_code=error_code)
            return result

        if finding.file not in changed_files:
            return outcome("manual_review", "target_not_changed")
        language = _SUPPORTED_TARGETS.get(Path(finding.file).suffix.lower())
        if language is None:
            return outcome("manual_review", "unsupported_language")
        try:
            context = await asyncio.to_thread(
                read_code_context, root, finding.file, finding.line,
                context_lines=self.context_lines, max_chars=self.max_context_chars,
            )
        except (OSError, ValueError):
            return outcome("manual_review", "context_unavailable")
        if not context.complete:
            return outcome("manual_review", "incomplete_context")
        if len(finding.model_dump_json()) > 12000:
            return outcome("manual_review", "finding_input_limit")
        signals = detect_instruction_signals([
            finding.file, finding.rule_id, finding.message, finding.snippet,
            *finding.cwe, context.full_source,
        ])
        if signals:
            audit("fix_suspicious_instructions", trace_id, finding_id=finding.id, signals=signals)
            return outcome("manual_review", "suspicious_instructions")
        baseline_sha = hashlib.sha256(context.full_source.encode("utf-8")).hexdigest()
        try:
            knowledge = await asyncio.to_thread(
                self.retriever.retrieve,
                f"{finding.rule_id} {' '.join(finding.cwe)} {finding.message[:2000]}",
                cwes=finding.cwe, limit=4,
            )
            chunks = [KnowledgeChunk.model_validate(chunk) for chunk in knowledge]
            if not chunks:
                return outcome("manual_review", "knowledge_unavailable")
            if len(chunks) > 4 or len({chunk.id for chunk in chunks}) != len(chunks):
                return outcome("error", "invalid_retrieval")
            references = [chunk.model_dump(mode="json") for chunk in chunks]
            if len(str(references)) > 24000:
                return outcome("manual_review", "knowledge_input_limit")
            signals = detect_instruction_signals([
                value for chunk in chunks
                for value in [chunk.id, chunk.title, chunk.source_url, chunk.text,
                              *chunk.cwe, *chunk.owasp]
            ])
            if signals:
                audit("fix_suspicious_references", trace_id, finding_id=finding.id, signals=signals)
                return outcome("manual_review", "suspicious_reference_instructions")
        except Exception:
            return outcome("error", "retrieval_failed")
        feedback: list[dict[str, Any]] = []
        for number in range(1, self.max_retries + 2):
            started = time.perf_counter()
            fields: dict[str, Any] = {"number": number}

            def record(error_code: str | None = None, *, _fields=fields,
                       _started=started, _number=number) -> FixAttempt:
                attempt = FixAttempt(**_fields, error_code=error_code,
                                     duration_ms=(time.perf_counter() - _started) * 1000)
                attempts.append(attempt)
                audit("fix_attempt", trace_id, finding_id=finding.id, number=_number,
                      error_code=error_code,
                      verification_status=attempt.verification.status if attempt.verification else None)
                if error_code:
                    feedback.append(_feedback_entry(attempt))
                    feedback[:] = feedback[-2:]
                    while len(feedback) > 1 and len(json.dumps(
                        feedback, ensure_ascii=True, separators=(",", ":"),
                    )) > _MAX_FEEDBACK_CHARS:
                        feedback.pop(0)
                return attempt

            evidence = {
                "finding": finding.model_dump(mode="json"),
                "target_file": finding.file, "original_sha256": baseline_sha,
                "context": context.model_dump(mode="json"), "references": references,
                "test_language": language,
                "test_harness": {
                    "python_unittest": (
                        "Restricted unittest assertion data: import unittest plus appsec_candidate; "
                        "public target functions, literal JSON arguments/kwargs and simple local variables; "
                        "assertEqual/NotEqual/True/False/In/IsNone or with assertRaises(builtin exception). "
                        "No loops, helpers, decorators, hooks, other imports or runner calls."
                    ),
                    "java_main": (
                        "Public class AppSecRegressionTest, public static void main(String[] args), "
                        'only repeated if (!java.util.Objects.equals(Subject.method("input"), "expected")) '
                        '{ throw new AssertionError("case"); } statements; Subject is the actual target '
                        "public class (fully qualified for packages), method is public static, "
                        "arguments are literal primitives/Strings and return/expected values primitive/String."
                    ),
                },
                "previous_verification": feedback,
            }
            try:
                response = await self.provider.complete_structured(
                    system=FIX_SYSTEM_PROMPT, user=build_fix_prompt(evidence),
                    response_model=PatchProposal, trace_id=trace_id,
                )
                fields["usage"] = TokenUsage.model_validate_json(response.usage.model_dump_json())
                proposal = PatchProposal.model_validate_json(response.output.model_dump_json())
                fields["proposal"] = proposal
            except LLMError as error:
                if error.usage is not None:
                    fields["usage"] = error.usage
                code = _safe_error(error.code, "provider_failed")
                record(code)
                if code in _RETRY_PROVIDER and number <= self.max_retries:
                    continue
                return outcome("error", code)
            except Exception:
                record("invalid_response")
                if number <= self.max_retries:
                    continue
                return outcome("failed", "invalid_response")
            if proposal.test_language != language:
                record("test_language_mismatch")
                if number <= self.max_retries:
                    continue
                return outcome("failed", "test_language_mismatch")
            generated_signals = detect_instruction_signals([
                proposal.target_file, proposal.test_code, proposal.explanation,
                *(value for edit in proposal.edits for value in [edit.old_text, edit.new_text]),
            ])
            if generated_signals:
                record("suspicious_generated_instructions")
                audit("fix_suspicious_proposal", trace_id, finding_id=finding.id,
                      signals=generated_signals)
                return outcome("manual_review", "suspicious_generated_instructions")
            try:
                patch = await asyncio.to_thread(prepare_patch, root, finding.file, proposal)
                fields["patch"] = patch
            except PatchError as error:
                code = _safe_error(error.code, "invalid_patch")
                record(code)
                if number <= self.max_retries:
                    continue
                return outcome("failed", code)
            except Exception:
                record("patch_validation_failed")
                return outcome("error", "patch_validation_failed")
            try:
                verification = await self.sandbox.verify(
                    root, changed_files, finding, patch, trace_id=trace_id,
                )
                verification = VerificationResult.model_validate_json(
                    verification.model_dump_json(round_trip=True),
                )
                if (
                    (verification.base_sha256 is not None
                     and verification.base_sha256 != patch.base_sha256)
                    or (verification.candidate_sha256 is not None
                        and verification.candidate_sha256 != patch.candidate_sha256)
                ):
                    verification = VerificationResult(status="error", error_code="verification_identity_mismatch")
                fields["verification"] = verification
            except Exception:
                record("sandbox_failed")
                return outcome("error", "sandbox_failed")
            if verification.status == "verified":
                record()
                return outcome("verified")
            code = _safe_error(verification.error_code, "verification_failed")
            record(code)
            if (verification.status == "rejected" and code in _RETRY_VERIFICATION
                    and number <= self.max_retries):
                continue
            return outcome("error" if verification.status == "error" else "failed", code)
        return outcome("failed", "retry_limit_reached")

