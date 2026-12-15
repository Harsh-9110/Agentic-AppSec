"""Independent deterministic and semantic patch review; no source execution or writes."""

import ast
import asyncio
import builtins
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from app.audit import audit
from app.llm.base import LLMError, LLMProvider, TokenUsage
from app.rag.models import KnowledgeChunk, KnowledgeRetriever
from app.sandbox.patches import PatchError, apply_edits, prepare_patch
from app.schemas.fixes import FixOutcome, FixReport, ValidatedPatch, VerificationResult
from app.schemas.review import ReviewDecision, ReviewOutcome, ReviewReport
from app.schemas.scanning import Finding
from app.security.context import read_code_context
from app.security.injection import detect_instruction_signals
from app.security.review_prompts import REVIEW_SYSTEM_PROMPT, build_review_prompt

_SAFE_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_SAFE_CODE = re.compile(r"[a-z][a-z0-9_]{0,99}\Z")
_SUPPRESSION = re.compile(r"(?:#\s*(?:nosec|nosem(?:grep)?)(?:\b|:)|(?:trivy|tfsec):ignore)", re.I)
_SECRET = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|"
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|"
    r"\b(?:sk-ant-api\d{2}-|sk-proj-|gh[pousr]_|github_pat_)[A-Za-z0-9_-]{16,}|"
    r"\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)"
    r"\s*[:=]\s*[\"'][^\"'\n]{8,}[\"']",
    re.I,
)


def patch_digest(patch: ValidatedPatch) -> str:
    """Stable identity includes proposal, test, diff and hashes, never timing data."""
    canonical = json.dumps(patch.model_dump(mode="json", round_trip=True),
                           sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _dump(node: ast.AST) -> str:
    return ast.dump(node, include_attributes=False)


def _header(node: ast.AST) -> dict[str, Any]:
    return {
        name: [_dump(value) if isinstance(value, ast.AST) else value for value in field]
        if isinstance(field, list) else _dump(field) if isinstance(field, ast.AST) else field
        for name, field in ast.iter_fields(node) if name != "body"
    }


def _within(node: ast.AST, line: int) -> bool:
    return getattr(node, "lineno", 0) <= line <= getattr(node, "end_lineno", -1)


def _scope_preserved(before: ast.AST, after: ast.AST, line: int) -> bool:
    if type(before) is not type(after) or _header(before) != _header(after):
        return False
    if isinstance(before, (ast.FunctionDef, ast.AsyncFunctionDef)):
        # Adding writes to module/closure scope needs manual review.
        original_globals = [_dump(node) for node in ast.walk(before)
                            if isinstance(node, (ast.Global, ast.Nonlocal))]
        new_globals = [_dump(node) for node in ast.walk(after)
                       if isinstance(node, (ast.Global, ast.Nonlocal))]
        return original_globals == new_globals
    if isinstance(before, ast.ClassDef) and isinstance(after, ast.ClassDef):
        if len(before.body) != len(after.body):
            return False
        changed_scope = False
        for old, new in zip(before.body, after.body, strict=False):
            if _within(old, line) and isinstance(old, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not _scope_preserved(old, new, line):
                    return False
                changed_scope = True
            elif _dump(old) != _dump(new):
                return False
        return changed_scope
    return False


def _bound_names(module: ast.Module) -> set[str]:
    names = set(dir(builtins))
    for node in module.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update(alias.asname or alias.name.split(".")[0] for alias in node.names)
        else:
            names.update(value.id for value in ast.walk(node)
                         if isinstance(value, ast.Name) and isinstance(value.ctx, ast.Store))
    return names


def _python_behavior_reasons(original: str, candidate: str, line: int) -> list[str]:
    try:
        before, after = ast.parse(original), ast.parse(candidate)
    except (SyntaxError, ValueError, RecursionError):
        return ["source_not_reviewable"]
    imports_before = [node for node in before.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    imports_after = [node for node in after.body if isinstance(node, (ast.Import, ast.ImportFrom))]
    remaining = Counter(_dump(node) for node in imports_before)
    reserved = _bound_names(before)
    for node in imports_after:
        serialized = _dump(node)
        if remaining[serialized]:
            remaining[serialized] -= 1
            continue
        roots = [alias.name.split(".")[0] for alias in node.names] if isinstance(node, ast.Import) else [node.module.split(".")[0] if node.module else ""]
        if (isinstance(node, ast.ImportFrom) and node.level) or any(root not in sys.stdlib_module_names for root in roots):
            return ["new_dependency"]
        bound = {alias.asname or alias.name.split(".")[0] for alias in node.names}
        if "*" in bound or bound & reserved:
            return ["import_shadows_binding"]
        reserved.update(bound)
    if any(remaining.values()):
        return ["unrelated_import_change"]
    old_body = [node for node in before.body if not isinstance(node, (ast.Import, ast.ImportFrom))]
    new_body = [node for node in after.body if not isinstance(node, (ast.Import, ast.ImportFrom))]
    if len(old_body) != len(new_body):
        return ["unrelated_module_change"]
    target_found = False
    for old, new in zip(old_body, new_body, strict=False):
        if _within(old, line) and isinstance(old, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            target_found = True
            if not _scope_preserved(old, new, line):
                return ["public_interface_changed"]
        elif _dump(old) != _dump(new):
            return ["unrelated_behavior_changed"]
    return [] if target_found else ["module_level_change_unverifiable"]


def _java_behavior_reasons(original: str, candidate: str, line: int) -> list[str]:
    # Conservative textual method scope. This is a gate, not a Java semantic proof.
    def stripped(source: str) -> str:
        return re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", source)

    old, new = stripped(original), stripped(candidate)
    public = r"\bpublic\s+(?:(?:static|final|abstract|synchronized|native)\s+)*(?:[\w<>\[\].?,]+\s+)?[\w$]+\s*\([^)]*\)(?:\s+throws\s+[\w.,\s]+)?"
    if re.findall(public, old) != re.findall(public, new):
        return ["public_interface_changed"]
    classes = r"\b(?:public\s+)?(?:final\s+|abstract\s+)?(?:class|interface|enum|record)\s+[\w$]+[^\{]*"
    if re.findall(classes, old) != re.findall(classes, new):
        return ["public_interface_changed"]
    # Find one source method body containing the reported original line.
    method = re.compile(r"(?:\b(?:public|protected|private|static|final|synchronized|abstract)\s+)*[\w<>\[\].?,]+\s+[\w$]+\s*\([^;{}]*\)(?:\s+throws\s+[\w.,\s]+)?\s*\{")
    source_offset = sum(len(value) for value in original.splitlines(keepends=True)[:line-1])
    for match in method.finditer(original):
        depth, end = 1, match.end()
        while end < len(original) and depth:
            depth += (original[end] == "{") - (original[end] == "}")
            end += 1
        if match.start() <= source_offset < end:
            header = match.group()
            if candidate.count(header) != 1:
                return ["method_scope_unverifiable"]
            start = candidate.index(header) + len(header)
            depth, candidate_end = 1, start
            while candidate_end < len(candidate) and depth:
                depth += (candidate[candidate_end] == "{") - (candidate[candidate_end] == "}")
                candidate_end += 1
            old_outside = original[:match.start()] + original[end:]
            new_outside = candidate[:start-len(header)] + candidate[candidate_end:]
            # New java.* imports are the only permitted surrounding change.
            remove_stdlib = r"(?m)^\s*import\s+(?:static\s+)?java\.[\w.*]+\s*;\s*"
            if re.sub(remove_stdlib, "", old_outside) != re.sub(remove_stdlib, "", new_outside):
                return ["unrelated_behavior_changed"]
            return []
    return ["method_scope_unverifiable"]


class ReviewerAgent:
    def __init__(self, provider: LLMProvider, retriever: KnowledgeRetriever):
        self.provider, self.retriever = provider, retriever

    async def review(
        self, findings: list[Finding], fixes: FixReport, snapshot_root: Path, *, trace_id: str,
    ) -> ReviewReport:
        if not _SAFE_ID.fullmatch(trace_id) or fixes.trace_id != trace_id:
            raise ValueError("review trace identity does not match")
        mapping = {finding.id: finding for finding in findings}
        if len(mapping) != len(findings) or any(not _SAFE_ID.fullmatch(value) for value in mapping):
            raise ValueError("review findings require unique safe IDs")
        eligible = [item for item in fixes.outcomes if item.status == "verified"]
        candidates: dict[str, set[str]] = defaultdict(set)
        for item in eligible:
            if item.finding_id not in mapping or not item.attempts or item.attempts[-1].patch is None:
                raise ValueError("verified fix has no matching finding or patch")
            patch = item.attempts[-1].patch
            candidates[patch.proposal.target_file].add(patch.candidate_sha256)
        outcomes = []
        for item in eligible:
            patch = item.attempts[-1].patch
            outcomes.append(await self._one(mapping[item.finding_id], item, snapshot_root, trace_id,
                                            len(candidates[patch.proposal.target_file]) > 1))
        return ReviewReport(trace_id=trace_id, outcomes=outcomes)

    async def _one(
        self, finding: Finding, fix: FixOutcome, root: Path, trace_id: str, conflict: bool,
    ) -> ReviewOutcome:
        patch = fix.attempts[-1].patch
        assert patch is not None
        fields: dict[str, Any] = {
            "finding_id": finding.id, "patch_sha256": patch_digest(patch),
            "candidate_sha256": patch.candidate_sha256,
        }

        def finish(status: str, *reasons: str) -> ReviewOutcome:
            outcome = ReviewOutcome(**fields, status=status, reason_codes=list(reasons))
            audit("review_decision", trace_id, finding_id=finding.id, status=status,
                  patch_sha256=outcome.patch_sha256, candidate_sha256=outcome.candidate_sha256,
                  reason_codes=outcome.reason_codes,
                  verdict=outcome.decision.verdict if outcome.decision else None,
                  confidence=outcome.decision.confidence if outcome.decision else None)
            return outcome

        if conflict:
            return finish("rejected", "conflicting_candidates")
        try:
            validated = FixOutcome.model_validate_json(fix.model_dump_json(round_trip=True))
            attempt = validated.attempts[-1]
            verification = VerificationResult.model_validate_json(attempt.verification.model_dump_json(round_trip=True))
            if verification.status != "verified" or verification.base_sha256 != patch.base_sha256 or verification.candidate_sha256 != patch.candidate_sha256:
                return finish("rejected", "verification_identity_mismatch")
        except Exception:
            return finish("rejected", "invalid_verification_evidence")
        try:
            rebuilt = await asyncio.to_thread(prepare_patch, root, finding.file, patch.proposal)
            if patch_digest(rebuilt) != fields["patch_sha256"]:
                return finish("rejected", "patch_identity_mismatch")
        except PatchError as error:
            reason = error.code if _SAFE_CODE.fullmatch(error.code) else "patch_policy_failed"
            return finish("rejected", reason)
        except Exception:
            return finish("error", "patch_validation_unavailable")
        try:
            context = await asyncio.to_thread(read_code_context, root, finding.file, finding.line,
                                               context_lines=200, max_chars=32000)
            if not context.complete:
                return finish("rejected", "incomplete_context")
            original = context.full_source
            candidate = apply_edits(original, patch.proposal)
        except (OSError, ValueError):
            return finish("rejected", "context_unavailable")
        if len(finding.model_dump_json()) > 12000 or len(candidate) > 40000:
            return finish("rejected", "review_input_limit")
        signals = detect_instruction_signals([
            original, candidate, patch.diff, patch.proposal.test_code, patch.proposal.explanation,
            finding.file, finding.rule_id, finding.message, finding.snippet, *finding.cwe,
        ])
        if signals:
            return finish("rejected", "suspicious_instructions")
        additions = "\n".join(value[1:] for value in patch.diff.splitlines()
                              if value.startswith("+") and not value.startswith("+++"))
        if _SECRET.search(additions + "\n" + patch.proposal.test_code):
            return finish("rejected", "possible_secret")
        if _SUPPRESSION.search(additions + "\n" + patch.proposal.test_code):
            return finish("rejected", "scanner_suppression_added")
        suffix = Path(finding.file).suffix
        reasons = _python_behavior_reasons(original, candidate, finding.line) if suffix == ".py" else _java_behavior_reasons(original, candidate, finding.line) if suffix == ".java" else ["unsupported_language"]
        if reasons:
            return finish("rejected", *reasons)
        try:
            retrieved = await asyncio.to_thread(self.retriever.retrieve,
                f"{finding.rule_id} {' '.join(finding.cwe)} minimal patch behavior and regression testing",
                cwes=finding.cwe, limit=4)
            chunks = [KnowledgeChunk.model_validate(value) for value in retrieved]
            if not chunks or len(chunks) > 4 or len({value.id for value in chunks}) != len(chunks):
                return finish("error", "knowledge_unavailable")
            if len(json.dumps([value.model_dump(mode="json") for value in chunks])) > 24000:
                return finish("error", "knowledge_input_limit")
            if detect_instruction_signals([text for value in chunks for text in
                [value.id, value.title, value.text, value.source_url, *value.cwe, *value.owasp]]):
                return finish("rejected", "suspicious_reference_instructions")
        except Exception:
            return finish("error", "retrieval_failed")
        evidence = {
            "finding": finding.model_dump(mode="json"), "original_source": original,
            "candidate_source": candidate, "patch": patch.model_dump(mode="json"),
            "sandbox_verification": verification.model_dump(mode="json"),
            "references": [value.model_dump(mode="json") for value in chunks],
            "deterministic_checks": {"patch_rebuilt": True, "scope_preserved": True,
                                     "new_dependencies": False, "obvious_secrets": False},
        }
        try:
            response = await self.provider.complete_structured(system=REVIEW_SYSTEM_PROMPT,
                user=build_review_prompt(evidence), response_model=ReviewDecision, trace_id=trace_id)
            fields["usage"] = TokenUsage.model_validate_json(response.usage.model_dump_json())
            decision = ReviewDecision.model_validate_json(response.output.model_dump_json())
            fields["decision"] = decision
        except LLMError as error:
            if error.usage is not None:
                fields["usage"] = error.usage
            code = error.code if _SAFE_CODE.fullmatch(error.code) else "provider_failed"
            return finish("error", code)
        except Exception:
            return finish("error", "invalid_review_response")
        ids = {value.id for value in chunks}
        if not decision.evidence_ids or not set(decision.evidence_ids).issubset(ids):
            return finish("rejected", "missing_or_unknown_evidence")
        reasons = []
        if decision.verdict != "approve":
            reasons.append("semantic_review_rejected")
        if decision.confidence < 0.9:
            reasons.append("insufficient_review_confidence")
        if decision.unrelated_behavior_changed:
            reasons.append("unrelated_behavior_changed")
        if decision.new_dependencies:
            reasons.append("new_dependency")
        if decision.secrets_added:
            reasons.append("possible_secret")
        if not decision.tests_sufficient:
            reasons.append("insufficient_regression_tests")
        return finish("rejected", *reasons) if reasons else finish("accepted")

