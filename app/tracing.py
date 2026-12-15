"""Optional Langfuse v3 export of bounded, redacted audit observations.

The application never sends prompts, source, model reasoning, exception text,
repository names, paths or credentials. Only allowlisted event names, enums,
numeric measurements and validated/digested identifiers cross this boundary.
The bounded daemon queue keeps synchronous SDK work off request/agent threads.
The exporter is disabled until explicitly configured by the application.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import importlib
import importlib.metadata
import math
import queue
import re
import threading
from itertools import islice
from typing import Any, TYPE_CHECKING
from uuid import UUID

if TYPE_CHECKING:
    from app.config import Settings

_EVENTS = frozenset({
    "approval_comment_failed", "approval_comment_posted", "approval_head_check_unavailable",
    "approval_invalidation_deferred", "approval_resume_deferred", "fix_attempt", "fix_decision",
    "fix_limit_reached", "fix_suspicious_instructions", "fix_suspicious_references",
    "fix_suspicious_proposal",
    "fixer_finished", "fixer_unavailable", "graph_reviewer_finished", "graph_scanner_finished",
    "graph_scanner_started", "human_approval_waiting", "human_decision_consumed",
    "human_decision_recorded", "llm_request_failed", "llm_request_finished", "llm_request_started",
    "mcp_scanner_started", "mcp_scanner_finished", "review_decision", "sandbox_cancelled",
    "sandbox_decision", "sandbox_image_resolved", "sandbox_stage_cancelled", "sandbox_stage_error",
    "sandbox_stage_finished", "sandbox_stage_started", "scan_duplicate", "scan_failed",
    "scan_finished", "scan_queued", "scan_started", "scanner_finished", "snapshot_cleanup_deferred",
    "snapshot_ready", "triage_decision", "triage_finished", "triage_limit_reached",
    "triage_unavailable", "workflow_maintenance_failed", "tracing_unavailable",
    "notification_deferred", "status_comment_queued", "status_comment_posted",
    "status_comment_superseded", "status_comment_failed",
    "status_comment_maintenance_failed",
})
_ENUMS = {
    "scanner": {"semgrep", "bandit", "trivy"},
    "provider": {"anthropic", "gemini"},
    "verdict": {"true_positive", "false_positive", "approve", "reject", "accepted", "rejected"},
    "action": {"approve", "reject", "approved", "rejected"},
    "status": {"queued", "running", "completed", "partial", "failed", "error", "skipped",
               "manual_review", "verified", "unverified", "rejected", "accepted", "approved",
               "awaiting_approval", "awaiting", "resuming", "stale", "cancelled", "expired",
               "passed", "unavailable", "exhausted", "no_fix", "not_required"},
    "verification_status": {"verified", "failed", "error", "not_run", "unverified"},
    "mode": {"before", "after", "baseline", "candidate", "test", "tests", "scan", "rescan",
             "inspect", "python", "java"},
}
_CODES = frozenset({
    "provider_unavailable", "provider_timeout", "provider_refusal", "provider_truncated",
    "provider_rate_limited", "provider_authentication", "invalid_response", "invalid_request",
    "github_snapshot", "github_unavailable", "internal_error", "context_unavailable",
    "finding_input_limit", "suspicious_instructions", "knowledge_unavailable", "invalid_retrieval",
    "knowledge_input_limit", "suspicious_reference_instructions", "retrieval_failed",
    "unknown_evidence", "missing_evidence", "low_confidence_false_positive", "incomplete_context",
    "sandbox_required", "sandbox_unavailable", "sandbox_timeout", "sandbox_error", "test_failed",
    "suspicious_generated_instructions", "patch_policy_failed", "provider_failed", "delivery_interrupted",
    "scanner_failed", "verification_identity_mismatch", "invalid_verification_evidence",
    "patch_identity_mismatch", "patch_validation_unavailable", "invalid_review_response",
    "missing_or_unknown_evidence", "conflicting_candidates", "review_input_limit", "possible_secret",
    "scanner_suppression_added", "configuration", "other",
})
_NUMERIC = frozenset({
    "suppressed",
    "actionable", "attempt", "attempts", "changed_files", "comment_id", "duration_ms",
    "excluded_files", "findings", "number", "unprocessed_findings", "verified_candidates",
    "input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
    "exit_code", "tests_run", "failures", "errors", "skipped",
    "signals_count", "injection_signals_count", "reason_codes_count",
})
_TOKENS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
_SIGNALS = frozenset({
    "ignore_instructions", "role_delimiter", "suppress_finding_instruction", "secret_instruction",
    "policy_override", "forced_approval", "tool_instruction", "inspection_limit",
    "invalid_evidence_type", "bidi_control_characters", "suspicious_control_characters",
    "obfuscated_instructions", "encoded_instructions", "encoded_inspection_limit",
})
_INTERNAL_CODES = frozenset({
    "accepted", "approval_binding_mismatch", "approval_comment_budget_exceeded",
    "approval_comment_failed", "approval_comment_identity_mismatch", "approval_event_conflict",
    "approval_event_replay", "approval_head_check_unavailable", "approval_invalidation_deferred",
    "approval_not_found", "approval_stale", "approver_forbidden",
    "artifact_conflict", "artifact_digest_mismatch", "artifact_identity_mismatch",
    "artifact_invalid", "artifact_not_ready", "artifact_too_large",
    "atomic_snapshot_publish_unavailable", "baseline_hash_mismatch", "baseline_not_demonstrated",
    "candidate_hash_mismatch", "candidate_tests_failed", "comment_conflict",
    "comment_unavailable", "conflicting_candidates", "container_cleanup_failed",
    "container_failed", "context_unavailable", "corpus_manifest_mismatch",
    "decision_conflict", "decision_invalid", "decision_mismatch",
    "decision_missing", "decision_not_recorded", "delivery_not_claimed",
    "dependency_unavailable", "docker_unavailable", "duplicate_document_id",
    "duplicate_probe_field", "edit_anchor_ambiguous", "edit_anchor_missing",
    "embedding_content_mismatch", "embedding_fingerprint_mismatch", "encoded_inspection_limit",
    "error", "failed", "finding_input_limit",
    "finding_target_mismatch", "findings_persist", "fix_limit_reached",
    "fixer_stage_failed", "fixer_unavailable", "github_snapshot",
    "github_unavailable", "graph_not_paused", "graph_not_started",
    "graph_unavailable", "head_superseded", "image_invalid",
    "image_unavailable", "incomplete_context", "incomplete_snapshot_cache",
    "index_document_mismatch", "index_fingerprint_mismatch", "index_incomplete",
    "index_not_built", "index_storage_error", "index_vector_mismatch",
    "inspection_limit", "insufficient_regression_tests", "insufficient_review_confidence",
    "internal_error", "invalid", "invalid_actor",
    "invalid_approval_comment_artifact", "invalid_approval_comment_patch", "invalid_candidate",
    "invalid_comment_error", "invalid_comment_id", "invalid_corpus_file",
    "invalid_corpus_schema", "invalid_curated_document", "invalid_embedding_artifact",
    "invalid_embedding_record", "invalid_embedding_records", "invalid_event_id",
    "invalid_evidence_type", "invalid_graph_response", "invalid_graph_state",
    "invalid_index_directory", "invalid_index_records", "invalid_java_arguments",
    "invalid_java_probe_output", "invalid_java_target", "invalid_lease",
    "invalid_list_limit", "invalid_outbox_limit", "invalid_patch",
    "invalid_probe_evidence", "invalid_probe_output", "invalid_query",
    "invalid_query_result", "invalid_reconciliation_cursor", "invalid_request",
    "invalid_response", "invalid_retrieval", "invalid_review_response",
    "invalid_sandbox_input", "invalid_scan_id", "invalid_snapshot",
    "invalid_snapshot_cache", "invalid_snapshot_head", "invalid_snapshot_identity",
    "invalid_snapshot_manifest", "invalid_source", "invalid_target",
    "invalid_value", "invalid_verification_evidence", "invalid_verification_input",
    "invalid_worker_output", "java_target_mismatch", "knowledge_input_limit",
    "knowledge_unavailable", "llm_request_failed", "low_confidence_false_positive",
    "manual_review", "missing_evidence", "missing_or_unknown_evidence",
    "missing_snapshot_file", "new_dependency", "no_effect",
    "non_finite_probe_output", "not_in", "not_requested",
    "not_run", "outbox_identity_conflict", "outbox_record_must_be_new",
    "overlapping_edits", "parent_hardening_failed", "patch_identity_mismatch",
    "patch_policy_failed", "patch_target_mismatch", "patch_too_large",
    "patch_validation_failed", "patch_validation_unavailable", "pending_approval_uses_approval_comment",
    "possible_secret", "provider_failed", "provider_rate_limited",
    "provider_refusal", "provider_truncated", "provider_unavailable",
    "recursion_limit", "rejected", "repository_not_allowed",
    "rescan_incomplete", "resume_not_before", "retrieval_failed",
    "retry_limit_reached", "review_input_limit", "reviewer_stage_failed",
    "reviewer_unavailable", "role_delimiter", "safe_snapshot_cleanup_unavailable",
    "sandbox_failed", "sandbox_required", "sandbox_worker_error",
    "scan_failed", "scanner_stage_failed", "scanner_suppression_added",
    "semantic_review_rejected", "snapshot_busy", "snapshot_changed",
    "snapshot_fetch_failed", "snapshot_hash_mismatch", "snapshot_head_mismatch",
    "snapshot_identity_mismatch", "snapshot_io_error", "snapshot_publish_conflict",
    "snapshot_publish_failed", "snapshot_size_limit", "source_line_limit",
    "source_not_reviewable", "stale", "stale_head",
    "status_comment_budget_exceeded", "status_comment_failed", "status_comment_head_mismatch",
    "status_comment_identity_mismatch", "status_comment_outbox_full", "status_comment_superseded",
    "superseded", "suspicious_generated_instructions", "suspicious_instructions",
    "suspicious_reference_instructions", "target_not_changed", "test_language_mismatch",
    "timezone_required", "triage_limit_reached", "triage_stage_failed",
    "triage_unavailable", "unavailable", "unexpected_exception",
    "unknown_evidence", "unlisted_snapshot_path", "unrelated_behavior_changed",
    "unsafe_path", "unsafe_snapshot_directory", "unsafe_snapshot_file",
    "unsafe_snapshot_path", "unsafe_snapshot_permissions", "unsafe_test",
    "unsupported_java_assertions", "unsupported_language", "unsupported_probe_value",
    "unsupported_target", "unsupported_target_function", "unsupported_test_driver",
    "unsupported_value_operation", "verification_failed", "verification_identity_mismatch",
    "verified", "workflow_maintenance_failed", "workflow_state_invalid",
    "workflow_unavailable",
})
_CODES = _CODES | _INTERNAL_CODES
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_DIGESTS = {"head_sha": 40, "artifact_digest": 64, "candidate_sha256": 64, "patch_sha256": 64,
            "model_digest": 64, "actor_digest": 64, "message_id": 64}


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def telemetry_trace_id(trace_id: object) -> str:
    """Map UUID scan traces directly to W3C hex IDs; hash other identifiers."""
    if type(trace_id) is str:
        try:
            parsed = UUID(trace_id) if len(trace_id) <= 128 else UUID(int=0)
            if parsed.int:
                return parsed.hex
        except ValueError:
            pass
        return _digest(trace_id[:1024])[:32]
    return _digest("invalid-trace-id")[:32]


def safe_audit_record(event: object, trace_id: object, fields: Mapping[str, object]) -> dict:
    """Closed local audit schema; unknown fields and invalid strings are dropped."""
    record: dict[str, Any] = {
        "event": event if type(event) is str and event in _EVENTS else "appsec_event",
        "trace_id": trace_id if type(trace_id) is str and _IDENTIFIER.fullmatch(trace_id)
        else telemetry_trace_id(trace_id),
        "telemetry_trace_id": telemetry_trace_id(trace_id),
    }
    for name, value in islice(fields.items(), 64):
        if name in _ENUMS and type(value) is str and value in _ENUMS[name]:
            record[name] = value
        elif name in {"code", "error_code", "reason"} and type(value) is str:
            record[name] = value if value in _CODES else "other"
        elif name in _NUMERIC and type(value) in {int, float}:
            if (-128 <= value <= 1_000_000_000_000 and math.isfinite(value)
                    and (value >= 0 or name == "exit_code")):
                record[name] = value
        elif name == "confidence" and type(value) in {int, float} and 0 <= value <= 1 and math.isfinite(value):
            record[name] = value
        elif name == "suppressed" and type(value) is bool:
            record[name] = value
        elif name in {"scan_id", "finding_id"} and type(value) is str and _IDENTIFIER.fullmatch(value):
            record[name] = value
        elif name in _DIGESTS and type(value) is str and re.fullmatch(r"[0-9a-f]{" + str(_DIGESTS[name]) + "}", value):
            record[name] = value
        elif name == "image_id" and type(value) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", value):
            record[name] = value
        elif name in {"signals", "injection_signals", "reason_codes"} and type(value) in {list, tuple}:
            record[name + "_count"] = min(len(value), 1000)
            if name == "reason_codes":
                record[name] = [item if type(item) is str and item in _CODES else "other"
                                for item in value[:32]]
            else:
                record[name] = [item if type(item) is str and item in _SIGNALS else "other"
                                for item in value[:32]]
        elif name == "actor" and type(value) is str and 0 < len(value) <= 128:
            record["actor_digest"] = _digest(value)
        elif name == "model" and type(value) is str and 0 < len(value) <= 200:
            record["model_digest"] = _digest(value)
    return record


@dataclass(frozen=True)
class TraceEvent:
    name: str
    trace_id: str
    metadata: dict
    usage: dict | None = None


def _remote_event(record: Mapping[str, object]) -> TraceEvent:
    metadata = {key: value for key, value in record.items()
                if key not in {"event", "trace_id", "telemetry_trace_id"}}
    # Remote telemetry uses digests rather than arbitrary application identifiers.
    for name in ("scan_id", "finding_id"):
        if name in metadata:
            metadata[name + "_digest"] = _digest(str(metadata.pop(name)))
    metadata["appsec_trace_id_digest"] = _digest(str(record["trace_id"]))
    observed = {key: record[key] for key in _TOKENS if key in record}
    usage = None
    if (record["event"] in {"llm_request_finished", "llm_request_failed"}
            and type(observed.get("input_tokens")) is int
            and type(observed.get("output_tokens")) is int):
        usage = {"input": observed["input_tokens"], "output": observed["output_tokens"]}
        usage.update({key: value for key, value in observed.items() if key not in {"input_tokens", "output_tokens"}})
    return TraceEvent(str(record["event"]), str(record["telemetry_trace_id"]), metadata, usage)


class LangfuseV3Adapter:
    """Small explicit v3 SDK surface; observations contain metadata only."""

    def __init__(self, client: Any):
        self.client = client

    def export(self, event: TraceEvent) -> None:
        arguments = {"name": event.name, "trace_context": {"trace_id": event.trace_id},
                     "metadata": event.metadata}
        if event.usage is not None:
            observation = self.client.start_generation(**arguments, usage_details=event.usage)
        else:
            observation = self.client.start_span(**arguments)
        observation.end()

    def shutdown(self) -> None:
        self.client.shutdown()


class TraceExporter:
    """One bounded daemon worker. Export failures never escape into application work."""

    def __init__(self, factory: Callable[[], Any], queue_size: int = 256):
        if type(queue_size) is not int or not 1 <= queue_size <= 4096:
            raise ValueError("Tracing queue size must be between 1 and 4096")
        self._factory = factory
        self._queue: queue.Queue[TraceEvent] = queue.Queue(maxsize=queue_size)
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._stats_lock = threading.Lock()
        self._counts = {"accepted": 0, "exported": 0, "dropped": 0, "failures": 0}
        self._thread = threading.Thread(target=self._run, name="appsec-tracing", daemon=True)
        self._thread.start()

    def _count(self, key: str) -> None:
        with self._stats_lock:
            self._counts[key] += 1

    def emit(self, record: Mapping[str, object]) -> bool:
        if self._stop.is_set():
            self._count("dropped")
            return False
        try:
            redacted = safe_audit_record(record.get("event"), record.get("trace_id"), record)
            self._queue.put_nowait(_remote_event(redacted))
        except (queue.Full, ValueError, TypeError, KeyError):
            self._count("dropped")
            return False
        self._count("accepted")
        return True

    def _run(self) -> None:
        adapter = None
        try:
            try:
                adapter = LangfuseV3Adapter(self._factory())
                self._ready.set()
            except Exception:
                self._count("failures")
                self._stop.set()
                return
            while not self._stop.is_set() or not self._queue.empty():
                try:
                    event = self._queue.get(timeout=0.05)
                except queue.Empty:
                    continue
                try:
                    adapter.export(event)
                    self._count("exported")
                except Exception:
                    self._count("failures")
                finally:
                    self._queue.task_done()
        finally:
            while True:
                try:
                    self._queue.get_nowait()
                    self._queue.task_done()
                    self._count("dropped")
                except queue.Empty:
                    break
            if adapter is not None:
                try:
                    adapter.shutdown()
                except Exception:
                    self._count("failures")

    def stats(self) -> dict:
        with self._stats_lock:
            return {**self._counts, "running": self._thread.is_alive(), "ready": self._ready.is_set()}

    def shutdown(self, timeout_seconds: float = 1) -> bool:
        self._stop.set()
        self._thread.join(timeout=max(0, min(timeout_seconds, 5)))
        return not self._thread.is_alive()


_exporter: TraceExporter | None = None
_configure_lock = threading.Lock()
_configuration = {"enabled": False, "configured": False, "state": "disabled"}


def _sdk_factory(settings: Settings) -> Any:
    # v4/v5 have different APIs: an accidental incompatible extra fails open.
    if importlib.metadata.version("langfuse").split(".", 1)[0] != "3":
        raise RuntimeError("Unsupported telemetry SDK major")
    sdk = importlib.import_module("langfuse")
    trace = importlib.import_module("opentelemetry.sdk.trace")
    resource = importlib.import_module("opentelemetry.sdk.resources")
    provider = trace.TracerProvider(
        resource=resource.Resource({"service.name": "agentic-appsec-copilot"}),
        shutdown_on_exit=False,
    )
    return sdk.Langfuse(
        public_key=settings.langfuse_public_key.get_secret_value(),
        secret_key=settings.langfuse_secret_key.get_secret_value(),
        host=settings.langfuse_base_url, timeout=settings.tracing_timeout_seconds,
        debug=False, tracing_enabled=True, tracer_provider=provider,
        flush_at=64, flush_interval=1, sample_rate=1,
    )


def configure_tracing(
    settings: Settings, *, client_factory: Callable[[], Any] | None = None,
) -> TraceExporter | None:
    """Enable only by explicit settings. SDK initialization occurs on the worker."""
    global _exporter
    with _configure_lock:
        previous, _exporter = _exporter, None
        _configuration.update(enabled=bool(settings.tracing_enabled), configured=False, state="disabled")
        if previous is not None:
            previous.shutdown(0)
        if not settings.tracing_enabled:
            return None
        if client_factory is None and (not settings.langfuse_public_key or not settings.langfuse_secret_key):
            _configuration["state"] = "unavailable"
            return None
        try:
            _exporter = TraceExporter(client_factory or (lambda: _sdk_factory(settings)), settings.tracing_queue_size)
        except Exception:
            _configuration["state"] = "unavailable"
            return None
        _configuration.update(configured=True, state="configured")
        return _exporter


def emit_trace_event(record: Mapping[str, object]) -> None:
    current = _exporter
    if current is not None:
        try:
            current.emit(record)
        except Exception:
            # This boundary must remain fail-open even if an SDK adapter changes.
            return


def shutdown_tracing(timeout_seconds: float = 1) -> bool:
    global _exporter
    with _configure_lock:
        current, _exporter = _exporter, None
        _configuration.update(configured=False, state="stopped" if _configuration["enabled"] else "disabled")
    return current.shutdown(timeout_seconds) if current is not None else True


def tracing_status() -> dict:
    """Operator-safe status/counters; never reveal keys, URLs or exception text."""
    with _configure_lock:
        current, status = _exporter, dict(_configuration)
    counters = current.stats() if current is not None else {
        "accepted": 0, "exported": 0, "dropped": 0, "failures": 0,
        "running": False, "ready": False,
    }
    if current is not None:
        if not counters["running"]:
            status["state"] = "unavailable"
        elif not counters["ready"]:
            status["state"] = "initializing"
        else:
            status["state"] = "degraded" if counters["failures"] else "active"
    return {**status, **counters}
