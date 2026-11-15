"""Actual pinned SDK method contract with tracing disabled; never remote export."""

import importlib.metadata
import importlib.util
import unittest
from unittest.mock import patch

from app.tracing import LangfuseV3Adapter, TraceEvent


def has_sdk_v3():
    if importlib.util.find_spec("langfuse") is None:
        return False
    return importlib.metadata.version("langfuse").split(".", 1)[0] == "3"


@unittest.skipUnless(has_sdk_v3(), "Optional pinned Langfuse v3 SDK is not installed")
class LangfuseSDKContractTests(unittest.TestCase):
    def test_v3_metadata_and_usage_contract_with_network_disabled(self):
        from langfuse import Langfuse
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider

        provider = TracerProvider(resource=Resource({"service.name": "appsec-contract-test"}),
                                  shutdown_on_exit=False)
        # SDK receives explicit disabled tracing and an isolated provider. The
        # socket guard makes accidental synchronous networking fail this test.
        with patch("socket.create_connection", side_effect=AssertionError("Network is forbidden in this test")):
            client = Langfuse(public_key="pk-lf-contract", secret_key="sk-lf-contract",
                              host="http://127.0.0.1:9", timeout=1, tracing_enabled=False,
                              tracer_provider=provider)
            try:
                adapter = LangfuseV3Adapter(client)
                adapter.export(TraceEvent("scan_started", "1" * 32, {"findings": 2}))
                adapter.export(TraceEvent("llm_request_finished", "1" * 32, {"provider": "anthropic"},
                                          {"input": 5, "output": 2, "cache_read_input_tokens": 1}))
            finally:
                client.shutdown()
                provider.shutdown()


if __name__ == "__main__":
    unittest.main()
