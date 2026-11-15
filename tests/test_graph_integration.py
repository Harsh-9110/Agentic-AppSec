"""Real LangGraph/SQLite persistence tests; explicitly skipped without SDKs."""

import importlib.util
from pathlib import Path
import tempfile
import unittest

from app.graph.engine import GraphError, LangGraphEngine
from app.graph.serializer import SafeSerializer

HAS_RUNTIME = importlib.util.find_spec("langgraph") is not None and importlib.util.find_spec("aiosqlite") is not None


class TrustedStages:
    def __init__(self):
        self.calls = []
        self.authorized = set()
        self.fail_once = False

    async def scanner(self, state):
        self.calls.append("scanner")
        return {"report": {"scanner": "done"}}

    async def triage(self, state):
        self.calls.append("triage")
        return {"report": {"triage": "done"}}

    async def fixer(self, state):
        self.calls.append("fixer")
        if self.fail_once:
            self.fail_once = False
            raise ValueError("simulated sanitized stage failure")
        return {"report": {"fixer": "done"}}

    async def reviewer(self, state):
        self.calls.append("reviewer")
        return {"report": {"reviewer": "done"}}

    def should_pause(self, state):
        return True

    def approval_payload(self, state):
        return {"scan_id": state["scan_id"], "question": "Approve this verified patch?"}

    async def accept_approval(self, state, response):
        if response.get("authorization_id") not in self.authorized:
            raise ValueError("approval authorization is not persisted")
        self.calls.append("human_approval")
        return {"report": {"decision": response["decision"]}}


@unittest.skipUnless(HAS_RUNTIME, "LangGraph and aiosqlite are not installed")
class LangGraphPersistenceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.database = Path(temp.name) / "checkpoints.sqlite3"
        self.stages = TrustedStages()

    async def test_pause_then_new_engine_resume_preserves_completed_nodes(self):
        engine = LangGraphEngine(self.database, self.stages)
        paused = await engine.run("scan-1", {"scan_id": "scan-1", "report": {"original": "kept"}})
        self.assertTrue(paused.interrupted)
        self.assertEqual(self.stages.calls, ["scanner", "triage", "fixer", "reviewer"])
        self.assertTrue(self.database.is_file())
        restarted = LangGraphEngine(self.database, self.stages)
        again = await restarted.run("scan-1", {"must_not_restart": True})
        self.assertTrue(again.interrupted)
        self.assertEqual(len(self.stages.calls), 4)
        self.stages.authorized.add("auth-1")
        final = await restarted.resume("scan-1", {"decision": "approve", "authorization_id": "auth-1"})
        self.assertFalse(final.interrupted)
        self.assertEqual(final.state["report"]["decision"], "approve")
        self.assertEqual(final.state["report"]["original"], "kept")
        self.assertEqual(self.stages.calls, ["scanner", "triage", "fixer", "reviewer", "human_approval"])
        with self.assertRaises(GraphError):
            await restarted.resume("scan-1", {"decision": "approve", "authorization_id": "auth-1"})

    async def test_unpersisted_authorization_never_reaches_approved_state(self):
        engine = LangGraphEngine(self.database, self.stages)
        await engine.run("scan-1", {"scan_id": "scan-1"})
        with self.assertRaisesRegex(ValueError, "not persisted"):
            await engine.resume("scan-1", {"decision": "approve", "authorization_id": "forged"})
        self.assertNotIn("human_approval", self.stages.calls)
        with self.assertRaises(GraphError):
            await engine.resume("other-scan", {"decision": "approve", "authorization_id": "forged"})

    async def test_failed_stage_resumes_without_rescanning_or_retriage(self):
        self.stages.fail_once = True
        engine = LangGraphEngine(self.database, self.stages)
        with self.assertRaisesRegex(ValueError, "sanitized stage failure"):
            await engine.run("scan-1", {"scan_id": "scan-1"})
        self.assertEqual(self.stages.calls, ["scanner", "triage", "fixer"])
        restarted = LangGraphEngine(self.database, self.stages)
        paused = await restarted.run("scan-1", {"must_not_restart": True})
        self.assertTrue(paused.interrupted)
        self.assertEqual(self.stages.calls, ["scanner", "triage", "fixer", "fixer", "reviewer"])

    async def test_failure_after_approval_resume_recovers_only_the_human_node(self):
        """Retry a transient post-interrupt failure through the public engine API."""
        authorization = {"decision": "approve", "authorization_id": "auth-recovery"}
        self.stages.authorized.add("auth-recovery")
        accepted = self.stages.accept_approval
        attempts = []

        async def transient_acceptance(state, response):
            attempts.append(dict(response))
            if len(attempts) == 1:
                # This error is already sanitized before the SDK checkpoints it.
                raise RuntimeError("approval transport temporarily unavailable")
            return await accepted(state, response)

        self.stages.accept_approval = transient_acceptance
        engine = LangGraphEngine(self.database, self.stages)
        paused = await engine.run("scan-recovery", {"scan_id": "scan-recovery", "report": {}})
        self.assertTrue(paused.interrupted)
        before_resume = ["scanner", "triage", "fixer", "reviewer"]
        self.assertEqual(self.stages.calls, before_resume)
        with self.assertRaisesRegex(RuntimeError, "temporarily unavailable"):
            await engine.resume("scan-recovery", authorization)
        self.assertEqual(self.stages.calls, before_resume)
        self.assertEqual(attempts, [authorization])

        # A fresh instance models worker restart/backoff recovery. Depending on
        # the supported SDK's pending-write representation, run(None) either
        # consumes the durable resume value or exposes the pending interrupt.
        # Neither path may resubmit initial input or replay earlier agent nodes.
        restarted = LangGraphEngine(self.database, self.stages)
        recovered = await restarted.run("scan-recovery", None)
        if recovered.interrupted:
            self.assertEqual(self.stages.calls, before_resume)
            recovered = await restarted.resume("scan-recovery", authorization)
        self.assertFalse(recovered.interrupted)
        self.assertEqual(recovered.state["report"]["decision"], "approve")
        self.assertEqual(self.stages.calls, before_resume + ["human_approval"])
        self.assertEqual(attempts, [authorization, authorization])

        # Recovered completion is durable and cannot consume the authorization
        # again or replay a stage when the queue retries the same scan ID.
        completed = await LangGraphEngine(self.database, self.stages).run("scan-recovery", None)
        self.assertFalse(completed.interrupted)
        self.assertEqual(completed.state, recovered.state)
        self.assertEqual(attempts, [authorization, authorization])

    async def test_exact_sdk_interrupt_roundtrip_and_non_json_resume_rejected(self):
        from langgraph.types import Interrupt

        serializer = SafeSerializer()
        original = Interrupt(value={"scan_id": "scan-1"}, id="trusted-interrupt")
        copied = serializer.loads_typed(serializer.dumps_typed(original))
        self.assertIs(type(copied), Interrupt)
        self.assertEqual(copied.value, {"scan_id": "scan-1"})
        engine = LangGraphEngine(self.database, self.stages)
        await engine.run("scan-1", {"scan_id": "scan-1"})
        with self.assertRaises(GraphError):
            await engine.resume("scan-1", True)


if __name__ == "__main__":
    unittest.main()
