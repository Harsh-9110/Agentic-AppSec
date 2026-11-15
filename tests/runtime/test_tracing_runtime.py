"""Redaction, queue and SDK-adapter tests with no remote telemetry or SDK need."""

import json
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
from uuid import UUID

from pydantic import ValidationError

from app.audit import audit
from app.config import Settings
from app.tracing import (
    LangfuseV3Adapter, TraceEvent, TraceExporter, configure_tracing, safe_audit_record,
    shutdown_tracing, telemetry_trace_id, tracing_status,
)


def settings(**updates):
    return Settings(webhook_secret="w" * 32, api_token="t" * 32,
                    allowed_repositories=["example/demo"], **updates)


def wait_for(predicate, timeout=1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    raise AssertionError("Bounded tracing condition did not complete")


class FakeClient:
    def __init__(self):
        self.spans = []
        self.generations = []
        self.end = MagicMock()
        self.shutdown = MagicMock()

    def start_span(self, **kwargs):
        self.spans.append(kwargs)
        return SimpleNamespace(end=self.end)

    def start_generation(self, **kwargs):
        self.generations.append(kwargs)
        return SimpleNamespace(end=self.end)


class RedactionTests(unittest.TestCase):
    def test_allowlisted_metadata_keeps_decisions_and_drops_untrusted_content(self):
        secret = "SOURCE-AND-PROMPT-SECRET"
        record = safe_audit_record("triage_decision", "trace-test", {
            "status": "completed", "verdict": "false_positive", "confidence": 0.9,
            "suppressed": True, "finding_id": "finding-1", "reasoning": secret,
            "source": secret, "prompt": secret, "api_key": secret, "repository": secret,
            "file": secret, "actor": secret, "model": secret,
            "injection_signals": [secret], "reason_codes": ["possible_secret", secret],
        })
        encoded = json.dumps(record)
        self.assertNotIn(secret, encoded)
        self.assertEqual(record["status"], "completed")
        self.assertEqual(record["finding_id"], "finding-1")
        self.assertTrue(record["suppressed"])
        self.assertEqual(record["reason_codes"], ["possible_secret", "other"])
        self.assertEqual(record["injection_signals_count"], 1)
        self.assertEqual(len(record["actor_digest"]), 64)
        self.assertEqual(len(record["model_digest"]), 64)

    def test_invalid_event_identifiers_enums_and_nonfinite_measurements_are_safe(self):
        record = safe_audit_record("unknown-event-secret", "trace\nSECRET", {
            "scan_id": "scan\nSECRET", "status": "secret-string", "provider": "secret",
            "error_code": "secret-string", "duration_ms": float("inf"),
            "confidence": float("nan"), "input_tokens": True, "findings": 1 << 100000,
        })
        encoded = json.dumps(record, allow_nan=False)
        self.assertNotIn("SECRET", encoded)
        self.assertNotIn("secret-string", encoded)
        self.assertEqual(record["event"], "appsec_event")
        self.assertEqual(record["error_code"], "other")
        self.assertNotIn("input_tokens", record)
        self.assertNotIn("findings", record)

    def test_uuid_trace_correlation_uses_exact_w3c_trace_id(self):
        external = "123e4567-e89b-42d3-a456-426614174000"
        self.assertEqual(telemetry_trace_id(external), UUID(external).hex)
        self.assertEqual(telemetry_trace_id("trace-test"), telemetry_trace_id("trace-test"))
        self.assertNotEqual(telemetry_trace_id("trace-test"), telemetry_trace_id("other"))
        self.assertNotEqual(telemetry_trace_id("0" * 32), "0" * 32)
        self.assertEqual(len(telemetry_trace_id(None)), 32)

    def test_numeric_suppression_counts_and_internal_error_codes_survive(self):
        record = safe_audit_record("triage_finished", "trace-test", {
            "suppressed": 3, "reason": "scanner_stage_failed", "error_code": "workflow_unavailable",
            "reason_codes": ["new_dependency", "source_line_limit"],
        })
        self.assertEqual(record["suppressed"], 3)
        self.assertEqual(record["reason"], "scanner_stage_failed")
        self.assertEqual(record["error_code"], "workflow_unavailable")
        self.assertEqual(record["reason_codes"], ["new_dependency", "source_line_limit"])

    def test_new_comment_events_are_not_collapsed(self):
        for name in ["notification_deferred", "status_comment_queued", "status_comment_posted",
                     "status_comment_superseded", "status_comment_failed"]:
            self.assertEqual(safe_audit_record(name, "trace", {})["event"], name)

    def test_detector_signal_tags_survive_without_raw_or_decoded_evidence(self):
        record = safe_audit_record("triage_decision", "trace", {
            "injection_signals": ["encoded_instructions", "secret_instruction", "raw-secret-evidence"],
        })
        self.assertEqual(record["injection_signals"], ["encoded_instructions", "secret_instruction", "other"])
        self.assertNotIn("raw-secret-evidence", json.dumps(record))

    def test_local_audit_is_redacted_and_failure_is_open(self):
        with self.assertLogs("appsec.audit", "INFO") as captured:
            audit("scan_failed", "trace-audit", error_code="provider_unavailable", source="SECRET")
        record = json.loads(captured.output[0].split(":", 2)[2])
        self.assertEqual(record["trace_id"], "trace-audit")
        self.assertEqual(record["error_code"], "provider_unavailable")
        self.assertNotIn("SECRET", captured.output[0])
        with patch("app.audit.emit_trace_event", side_effect=RuntimeError("SECRET")):
            audit("scan_failed", "trace-audit")
        with patch("app.audit.logger.info", side_effect=RuntimeError("SECRET")):
            audit("scan_failed", "trace-audit")


class AdapterTests(unittest.TestCase):
    def test_metadata_only_span_and_generation_contract(self):
        client = FakeClient()
        adapter = LangfuseV3Adapter(client)
        adapter.export(TraceEvent("scan_started", "1" * 32, {"findings": 2}))
        adapter.export(TraceEvent("llm_request_finished", "1" * 32, {"provider": "anthropic"},
                                  {"input": 17, "output": 6, "cache_read_input_tokens": 2}))
        self.assertEqual(client.spans[0], {"name": "scan_started", "trace_context": {"trace_id": "1" * 32},
                                           "metadata": {"findings": 2}})
        self.assertEqual(client.generations[0]["usage_details"], {"input": 17, "output": 6, "cache_read_input_tokens": 2})
        self.assertNotIn("input", client.generations[0])
        self.assertNotIn("output", client.generations[0])
        self.assertNotIn("model", client.generations[0])
        self.assertEqual(client.end.call_count, 2)


class ExporterTests(unittest.TestCase):
    def tearDown(self):
        shutdown_tracing(1)

    def test_disabled_and_missing_credentials_do_not_initialize_sdk(self):
        factory = MagicMock()
        self.assertIsNone(configure_tracing(settings(), client_factory=factory))
        factory.assert_not_called()
        self.assertEqual(tracing_status()["state"], "disabled")
        self.assertIsNone(configure_tracing(settings(tracing_enabled=True)))
        self.assertEqual(tracing_status()["state"], "unavailable")
        self.assertFalse(tracing_status()["configured"])

    def test_invalid_queue_cannot_create_an_unbounded_worker(self):
        for size in [0, -1, True, 5000]:
            with self.subTest(size=size), self.assertRaises(ValueError):
                TraceExporter(lambda: FakeClient(), queue_size=size)

    def test_audit_exports_observed_usage_and_only_redacted_identifiers(self):
        client = FakeClient()
        exporter = configure_tracing(settings(tracing_enabled=True), client_factory=lambda: client)
        external = "123e4567-e89b-42d3-a456-426614174000"
        audit("llm_request_finished", external, scan_id="scan-secret-identifier", finding_id="finding-1",
              input_tokens=30, output_tokens=7, cache_creation_input_tokens=5, cache_read_input_tokens=9,
              model="model-secret-name", source="source-secret", reasoning="reason-secret")
        wait_for(lambda: exporter.stats()["exported"] == 1)
        sent = client.generations[0]
        self.assertEqual(sent["trace_context"]["trace_id"], UUID(external).hex)
        self.assertEqual(sent["usage_details"], {"input": 30, "output": 7,
                                                "cache_creation_input_tokens": 5, "cache_read_input_tokens": 9})
        payload = json.dumps(sent)
        for secret in ["scan-secret-identifier", "finding-1", "model-secret-name", "source-secret", "reason-secret"]:
            self.assertNotIn(secret, payload)
        self.assertEqual(tracing_status()["state"], "active")

    def test_failure_with_unknown_usage_never_creates_zero_token_generation(self):
        client = FakeClient()
        exporter = configure_tracing(settings(tracing_enabled=True), client_factory=lambda: client)
        audit("llm_request_failed", "trace-test", error_code="provider_timeout")
        wait_for(lambda: exporter.stats()["exported"] == 1)
        self.assertEqual(len(client.spans), 1)
        self.assertEqual(client.generations, [])

    def test_queue_is_bounded_and_shutdown_does_not_wait_for_blocked_sdk(self):
        gate = threading.Event()
        entered = threading.Event()
        client = FakeClient()

        def blocked(**kwargs):
            entered.set()
            gate.wait(2)
            return SimpleNamespace(end=lambda: None)

        client.start_span = blocked
        exporter = TraceExporter(lambda: client, queue_size=1)
        record = safe_audit_record("scan_started", "trace-test", {})
        self.assertTrue(exporter.emit(record))
        self.assertTrue(entered.wait(1))
        self.assertTrue(exporter.emit(record))
        started = time.monotonic()
        self.assertFalse(exporter.emit(record))
        self.assertFalse(exporter.shutdown(0.01))
        self.assertLess(time.monotonic() - started, 0.2)
        gate.set()
        self.assertTrue(exporter.shutdown(1))
        self.assertGreaterEqual(exporter.stats()["dropped"], 1)

    def test_sdk_initialization_and_export_failure_are_visible_and_open(self):
        def missing_sdk():
            raise ImportError("secret-sdk-error")

        exporter = configure_tracing(settings(tracing_enabled=True), client_factory=missing_sdk)
        wait_for(lambda: not exporter.stats()["running"])
        self.assertEqual(tracing_status()["state"], "unavailable")
        self.assertEqual(tracing_status()["failures"], 1)
        self.assertNotIn("secret-sdk-error", json.dumps(tracing_status()))
        client = FakeClient()
        client.start_span = MagicMock(side_effect=RuntimeError("secret-network-error"))
        exporter = configure_tracing(settings(tracing_enabled=True), client_factory=lambda: client)
        audit("scan_started", "trace-test")
        wait_for(lambda: exporter.stats()["failures"] == 1)
        self.assertEqual(tracing_status()["state"], "degraded")
        self.assertNotIn("secret-network-error", json.dumps(tracing_status()))

    def test_direct_exporter_caller_cannot_bypass_redaction(self):
        client = FakeClient()
        exporter = TraceExporter(lambda: client)
        exporter.emit({"event": "scan_started", "trace_id": "trace-test", "source": "DIRECT-SECRET"})
        wait_for(lambda: exporter.stats()["exported"] == 1)
        self.assertNotIn("DIRECT-SECRET", json.dumps(client.spans))
        self.assertTrue(exporter.shutdown(1))

    def test_sdk_factory_uses_explicit_private_provider_and_v3_settings(self):
        fake_sdk = SimpleNamespace(Langfuse=MagicMock(return_value=FakeClient()))
        provider = object()
        trace = SimpleNamespace(TracerProvider=MagicMock(return_value=provider))
        resource = SimpleNamespace(Resource=MagicMock(return_value="safe-resource"))
        modules = {"langfuse": fake_sdk, "opentelemetry.sdk.trace": trace,
                   "opentelemetry.sdk.resources": resource}
        from app.tracing import _sdk_factory

        with patch("app.tracing.importlib.metadata.version", return_value="3.9.2"), patch(
            "app.tracing.importlib.import_module", side_effect=lambda name: modules[name],
        ):
            _sdk_factory(settings(tracing_enabled=True, langfuse_public_key="pk-test", langfuse_secret_key="sk-test"))
        trace.TracerProvider.assert_called_once_with(resource="safe-resource", shutdown_on_exit=False)
        arguments = fake_sdk.Langfuse.call_args.kwargs
        self.assertIs(arguments["tracer_provider"], provider)
        self.assertEqual(arguments["host"], "https://cloud.langfuse.com")
        self.assertEqual(arguments["timeout"], 2)
        self.assertFalse(arguments["debug"])
        self.assertEqual(arguments["public_key"], "pk-test")

    def test_langfuse_urls_reject_credentials_and_nonlocal_plain_http(self):
        for url in ["http://example.com", "https://user:secret@example.com", "https://example.com?secret=1",
                    "https://example.com/#secret", "https://example.com/path", "https://example.com:bad", "\nhttps://example.com"]:
            with self.subTest(url=url), self.assertRaises(ValidationError):
                settings(langfuse_base_url=url)
        self.assertEqual(settings(langfuse_base_url="http://127.0.0.1:3000/").langfuse_base_url,
                         "http://127.0.0.1:3000")


if __name__ == "__main__":
    unittest.main()
