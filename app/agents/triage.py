"""Fail-open-to-human triage. Only corroborated high-confidence FPs are suppressed."""

import asyncio
import re
import time
from pathlib import Path
from typing import Any

from app.audit import audit
from app.llm.base import LLMError, LLMProvider, TokenUsage
from app.rag.models import KnowledgeChunk, KnowledgeRetriever
from app.schemas.scanning import Finding
from app.schemas.triage import (
    TriageDecision, TriageOutcome, TriageReport, TriageStatus, Verdict,
)
from app.security.context import read_code_context
from app.security.injection import detect_instruction_signals
from app.security.prompts import SYSTEM_PROMPT, build_evidence_prompt

FALSE_POSITIVE_DROP_CONFIDENCE = 0.8
_SAFE_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")


class TriageAgent:
    def __init__(
        self, provider: LLMProvider, retriever: KnowledgeRetriever, max_findings: int = 50,
        context_lines: int = 20, max_context_chars: int = 16000,
    ):
        if not 1 <= max_findings <= 500 or not 0 <= context_lines <= 200:
            raise ValueError("invalid triage work limits")
        if not 1 <= max_context_chars <= 64000:
            raise ValueError("invalid triage context limit")
        self.provider = provider
        self.retriever = retriever
        self.max_findings = max_findings
        self.context_lines = context_lines
        self.max_context_chars = max_context_chars

    async def triage(
        self, findings: list[Finding], snapshot_root: Path, *, trace_id: str,
    ) -> TriageReport:
        if not _SAFE_ID.fullmatch(trace_id):
            raise ValueError("invalid trace ID")
        ids = [finding.id for finding in findings]
        if len(ids) != len(set(ids)) or any(not _SAFE_ID.fullmatch(value) for value in ids):
            raise ValueError("findings must have unique safe IDs")
        outcomes = []
        for finding in findings[:self.max_findings]:
            outcomes.append(await self._one(finding, snapshot_root, trace_id))
        unprocessed = ids[self.max_findings:]
        if unprocessed:
            audit("triage_limit_reached", trace_id, unprocessed_findings=len(unprocessed))
        return TriageReport(trace_id=trace_id, outcomes=outcomes,
                            unprocessed_finding_ids=unprocessed)

    async def _one(self, finding: Finding, root: Path, trace_id: str) -> TriageOutcome:
        started = time.perf_counter()
        fields: dict[str, Any] = {"finding_id": finding.id}

        def finish(status: TriageStatus, **updates: Any) -> TriageOutcome:
            outcome = TriageOutcome(
                **fields, **updates, status=status,
                duration_ms=(time.perf_counter() - started) * 1000,
            )
            audit("triage_decision", trace_id, finding_id=finding.id,
                  status=outcome.status.value, suppressed=outcome.suppressed,
                  verdict=outcome.decision.verdict.value if outcome.decision else None,
                  confidence=outcome.decision.confidence if outcome.decision else None,
                  error_code=outcome.error_code,
                  injection_signals=outcome.injection_signals)
            return outcome

        try:
            # No imports, execution, or config loading from the repository.
            context = await asyncio.to_thread(
                read_code_context, root, finding.file, finding.line,
                context_lines=self.context_lines, max_chars=self.max_context_chars,
            )
        except (OSError, ValueError):
            return finish(TriageStatus.manual_review, error_code="context_unavailable")
        serialized_finding = finding.model_dump_json()
        if len(serialized_finding) > 12000:
            return finish(TriageStatus.manual_review, error_code="finding_input_limit")
        signals = detect_instruction_signals([
            finding.file, finding.rule_id, finding.message, finding.snippet,
            *finding.cwe, context.full_source,
        ])
        if signals:
            return finish(TriageStatus.manual_review, injection_signals=signals,
                          error_code="suspicious_instructions")
        query = f"{finding.rule_id} {' '.join(finding.cwe)} {finding.message[:2000]}"
        try:
            knowledge = await asyncio.to_thread(
                self.retriever.retrieve, query, cwes=finding.cwe, limit=4,
            )
            chunks = [KnowledgeChunk.model_validate(chunk) for chunk in knowledge]
            if not chunks:
                return finish(TriageStatus.manual_review, error_code="knowledge_unavailable")
            if len(chunks) > 4 or len({chunk.id for chunk in chunks}) != len(chunks):
                return finish(TriageStatus.error, error_code="invalid_retrieval")
            references = [chunk.model_dump(mode="json") for chunk in chunks]
            if len(str(references)) > 24000:
                return finish(TriageStatus.manual_review, error_code="knowledge_input_limit")
            fields["retrieval_ids"] = [chunk.id for chunk in chunks]
            signals = detect_instruction_signals([
                value for chunk in chunks
                for value in [chunk.id, chunk.title, chunk.source_url, chunk.text,
                              *chunk.cwe, *chunk.owasp]
            ])
            if signals:
                return finish(TriageStatus.manual_review, injection_signals=signals,
                              error_code="suspicious_reference_instructions")
        except Exception:
            # Provider-specific/vector-store errors may include connection strings or source.
            return finish(TriageStatus.error, error_code="retrieval_failed")
        evidence = {
            "finding": finding.model_dump(mode="json"),
            "context": context.model_dump(mode="json"),
            "references": references,
        }
        try:
            response = await self.provider.complete_structured(
                system=SYSTEM_PROMPT, user=build_evidence_prompt(evidence),
                response_model=TriageDecision, trace_id=trace_id,
            )
            decision = TriageDecision.model_validate_json(response.output.model_dump_json())
            fields["usage"] = TokenUsage.model_validate_json(response.usage.model_dump_json())
        except LLMError as error:
            if error.usage is not None:
                fields["usage"] = error.usage
            allowed_codes = {
                "provider_unavailable", "provider_timeout", "provider_refusal", "invalid_response",
                "provider_truncated", "provider_rate_limited", "provider_authentication", "invalid_request",
            }
            code = error.code if error.code in allowed_codes else "provider_failed"
            return finish(TriageStatus.error, error_code=code)
        except Exception:
            return finish(TriageStatus.error, error_code="invalid_response")
        fields["decision"] = decision
        if not set(decision.evidence_ids).issubset(fields["retrieval_ids"]):
            return finish(TriageStatus.manual_review, error_code="unknown_evidence")
        if decision.verdict == Verdict.true_positive:
            return finish(TriageStatus.completed)
        if not decision.evidence_ids:
            return finish(TriageStatus.manual_review, error_code="missing_evidence")
        if decision.confidence < FALSE_POSITIVE_DROP_CONFIDENCE:
            return finish(TriageStatus.manual_review, error_code="low_confidence_false_positive")
        if not context.complete:
            return finish(TriageStatus.manual_review, error_code="incomplete_context")
        return finish(TriageStatus.completed, suppressed=True)
