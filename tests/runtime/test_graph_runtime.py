"""Real serializer tests and simulated engine-boundary tests, without LangGraph.

The fake runtime below validates our driving rules, not SDK persistence. Real
SQLite/interrupt integration is tested separately when dependencies are present.
"""

from contextlib import asynccontextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from app.graph.engine import GraphError, LangGraphEngine, _merge
from app.graph.serializer import CheckpointFormatError, SafeSerializer, validate_json_data


@dataclass
class SimulatedInterrupt:
    value: object
    id: str
    response_schema: object = None


class SerializerTests(unittest.TestCase):
    def setUp(self):
        self.serde = SafeSerializer()

    def test_builtin_checkpoint_roundtrip_preserves_types(self):
        value = {"id": "checkpoint", "channels": {"__root__": {"scan_id": "scan-1"}},
                 "versions": (1, 2.5, True, None), "bytes": b"\x00\xff",
                 "writes": [["report", {"findings": []}]]}
        restored = self.serde.loads_typed(self.serde.dumps_typed(value))
        self.assertEqual(restored, value)
        self.assertIs(type(restored["versions"]), tuple)
        self.assertIs(type(restored["bytes"]), bytes)

    def test_dictionary_markers_are_inert_data(self):
        marker = {"__type__": "constructor", "id": ["os", "system"],
                  "args": ["never executed"], "__interrupt__": {"value": "fake"}}
        self.assertEqual(self.serde.loads_typed(self.serde.dumps_typed(marker)), marker)
        with self.assertRaises(CheckpointFormatError):
            self.serde.loads(json.dumps(marker).encode())

    def test_unknown_serializer_and_pickle_tags_are_rejected(self):
        for tag in ["pickle", "json", "msgpack", "jsonplus", "constructor"]:
            with self.subTest(tag=tag), self.assertRaises(CheckpointFormatError):
                self.serde.loads_typed((tag, b"arbitrary"))

    def test_arbitrary_objects_never_invoke_reduce_or_repr(self):
        class Malicious:
            def __reduce__(self):
                raise AssertionError("reduce must never run")

            def __repr__(self):
                raise AssertionError("repr must never run")

        with self.assertRaises(CheckpointFormatError):
            self.serde.dumps({"untrusted": Malicious()})

    def test_non_string_dictionary_keys_and_subclasses_are_rejected(self):
        class MyDict(dict):
            pass

        for value in [{1: "one"}, {None: "null"}, MyDict(a=1), {"set": {1, 2}}]:
            with self.subTest(type=type(value).__name__), self.assertRaises(CheckpointFormatError):
                self.serde.dumps(value)

    def test_duplicate_json_and_encoded_dictionary_keys_are_rejected(self):
        for raw in [b'{"a":1,"a":2}', b'["dict",[["x",["int",1]],["x",["int",2]]]]']:
            with self.subTest(raw=raw), self.assertRaises(CheckpointFormatError):
                self.serde.loads(raw)

    def test_invalid_encoding_shapes_are_rejected(self):
        cases = [b'["int",true]', b'["float",1]', b'["null",1]', b'["bytes","not base64!"]',
                 b'["dict",[[1,["null"]]]]', b'["tuple",{}]', b'["constructor","os"]',
                 b'["list",[["str","x"],["bogus"]]]', b'null', b'\xff', b'{']
        for raw in cases:
            with self.subTest(raw=raw), self.assertRaises(CheckpointFormatError):
                self.serde.loads(raw)

    def test_nonfinite_values_are_rejected_in_both_directions(self):
        for value in [float("nan"), float("inf"), float("-inf")]:
            with self.assertRaises(CheckpointFormatError):
                self.serde.dumps(value)
        for raw in [b'["float",NaN]', b'["float",Infinity]', b'["float",1e999]']:
            with self.assertRaises(CheckpointFormatError):
                self.serde.loads(raw)

    def test_size_depth_and_item_limits_are_enforced(self):
        with self.assertRaises(CheckpointFormatError):
            SafeSerializer(max_bytes=10).dumps("very long string")
        with self.assertRaises(CheckpointFormatError):
            SafeSerializer(max_bytes=10).loads(b" " * 11)
        with self.assertRaises(CheckpointFormatError):
            SafeSerializer(max_depth=2).dumps([[[[1]]]])
        with self.assertRaises(CheckpointFormatError):
            SafeSerializer(max_items=2).dumps([1, 2, 3])

    def test_json_state_rejects_non_json_checkpoint_types(self):
        for value in [{"tuple": (1,)}, {"bytes": b"x"}, {"float": float("nan")}, {1: "x"}]:
            with self.assertRaises(CheckpointFormatError):
                validate_json_data(value)
        source = {"a": [{"b": 1}]}
        copied = validate_json_data(source)
        copied["a"][0]["b"] = 2
        self.assertEqual(source["a"][0]["b"], 1)

    def test_only_exact_allowlisted_interrupt_type_roundtrips(self):
        # Fixed trusted type resolver is replaced only in this no-SDK unit test.
        with patch("app.graph.serializer._interrupt_class", return_value=SimulatedInterrupt):
            interrupt = SimulatedInterrupt({"scan_id": "scan-1", "decision": "pending"}, "interrupt-1")
            self.assertEqual(self.serde.loads_typed(self.serde.dumps_typed(interrupt)), interrupt)

            @dataclass
            class OtherInterrupt(SimulatedInterrupt):
                pass

            with self.assertRaises(CheckpointFormatError):
                self.serde.dumps(OtherInterrupt({}, "fake"))

    def test_interrupt_payload_cannot_contain_objects_or_response_schema(self):
        with patch("app.graph.serializer._interrupt_class", return_value=SimulatedInterrupt):
            for value in [SimulatedInterrupt({"x": b"bytes"}, "id"),
                          SimulatedInterrupt({}, "id", response_schema={"type": "object"}),
                          SimulatedInterrupt({}, "")]:
                with self.assertRaises(CheckpointFormatError):
                    self.serde.dumps(value)


class FakeBuilder:
    def __init__(self, schema):
        self.schema = schema
        self.nodes = {}
        self.edges = []
        self.condition = None

    def add_node(self, name, callback):
        self.nodes[name] = callback

    def add_edge(self, source, target):
        self.edges.append((source, target))

    def add_conditional_edges(self, name, router, mapping):
        self.condition = (name, router, mapping)


class EngineNodeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.stages = SimpleNamespace(
            scanner=AsyncMock(return_value={"report": {"scanner": "done"}}),
            triage=AsyncMock(return_value={}), fixer=AsyncMock(return_value={}),
            reviewer=AsyncMock(return_value={}), should_pause=lambda state: True,
            approval_payload=lambda state: {"scan_id": state["scan_id"], "question": "Approve?"},
            accept_approval=AsyncMock(return_value={"report": {"approved": True}}),
        )
        self.engine = LangGraphEngine(Path(self.temp.name) / "graph.sqlite3", self.stages)

    def builder(self, interrupt=lambda payload: {"decision": "approve"}):
        return self.engine._builder(FakeBuilder, "START", "END", interrupt)

    async def test_exact_topology_and_node_names(self):
        builder = self.builder()
        self.assertEqual(set(builder.nodes), {"scanner", "triage", "fixer", "reviewer", "human_approval"})
        self.assertEqual(builder.edges, [("START", "scanner"), ("scanner", "triage"),
                                        ("triage", "fixer"), ("fixer", "reviewer"),
                                        ("human_approval", "END")])
        self.assertEqual(builder.condition[0], "reviewer")
        self.assertEqual(builder.condition[1]({}), "human_approval")
        self.stages.should_pause = lambda state: False
        self.assertEqual(builder.condition[1]({}), "END")

    async def test_updates_preserve_nested_report_without_mutating_input(self):
        state = {"scan_id": "scan-1", "report": {"findings": [1], "triage": {"ok": True}}}
        result = await self.builder().nodes["scanner"](state)
        self.assertEqual(result["report"], {"findings": [1], "triage": {"ok": True}, "scanner": "done"})
        self.assertNotIn("scanner", state["report"])

    async def test_stage_cannot_mutate_checkpoint_input_or_return_objects(self):
        async def callback(state):
            state["report"]["findings"].append("mutated")
            return {"bad": object()}

        self.stages.scanner = callback
        original = {"report": {"findings": []}}
        with self.assertRaises(CheckpointFormatError):
            await self.builder().nodes["scanner"](original)
        self.assertEqual(original, {"report": {"findings": []}})

    async def test_interrupt_is_not_caught_and_acceptance_has_no_pre_interrupt_side_effect(self):
        class SimulatedGraphInterrupt(BaseException):
            pass

        def pause(payload):
            self.assertEqual(payload["scan_id"], "scan-1")
            raise SimulatedGraphInterrupt()

        with self.assertRaises(SimulatedGraphInterrupt):
            await self.builder(pause).nodes["human_approval"]({"scan_id": "scan-1"})
        self.stages.accept_approval.assert_not_awaited()

    async def test_resumed_node_delegates_to_persisted_authorization(self):
        result = await self.builder().nodes["human_approval"]({"scan_id": "scan-1", "report": {}})
        self.stages.accept_approval.assert_awaited_once_with(
            {"scan_id": "scan-1", "report": {}}, {"decision": "approve"},
        )
        self.assertTrue(result["report"]["approved"])

    async def test_invalid_interrupt_payload_and_response_fail_closed(self):
        with self.assertRaises(GraphError):
            await self.builder(lambda payload: True).nodes["human_approval"]({"scan_id": "scan-1"})
        self.stages.approval_payload = lambda state: {"object": object()}
        with self.assertRaises(CheckpointFormatError):
            await self.builder().nodes["human_approval"]({"scan_id": "scan-1"})
        self.stages.accept_approval.assert_not_awaited()

    async def test_non_boolean_pause_decision_and_reserved_state_are_rejected(self):
        self.stages.should_pause = lambda state: "yes"
        with self.assertRaises(GraphError):
            self.builder().condition[1]({})
        with self.assertRaises(GraphError):
            _merge({}, {"__interrupt__": {"value": "fake"}})

    async def test_invalid_scan_ids_and_memory_database_are_rejected_before_sdk_loading(self):
        for identity in ["", "../scan", "scan\nforged", ":memory:", "x" * 129]:
            with self.assertRaises(GraphError):
                await self.engine.run(identity, {})
        with self.assertRaises(GraphError):
            LangGraphEngine(Path(":memory:"), self.stages)


class EngineDrivingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.snapshot = SimpleNamespace(values={"scan_id": "scan-1"}, next=(), interrupts=())
        self.graph = SimpleNamespace(aget_state=AsyncMock(side_effect=lambda config: self.snapshot),
                                     ainvoke=AsyncMock())
        self.saver = SimpleNamespace(aget_tuple=AsyncMock(return_value=None))
        graph, saver = self.graph, self.saver

        class SimulatedEngine(LangGraphEngine):
            @asynccontextmanager
            async def _graph(self):
                yield graph, saver, lambda **kwargs: kwargs

        self.engine = SimulatedEngine(Path(self.temp.name) / "graph.sqlite3", object())

    async def test_new_run_starts_only_with_initial_state(self):
        initial = {"scan_id": "scan-1", "report": {}}
        await self.engine.run("scan-1", initial)
        self.graph.ainvoke.assert_awaited_once_with(initial, config=self.engine._config("scan-1"))
        self.graph.ainvoke.reset_mock()
        with self.assertRaises(GraphError) as caught:
            await self.engine.run("scan-1", None)
        self.assertEqual(caught.exception.code, "graph_not_started")
        self.graph.ainvoke.assert_not_awaited()

    async def test_completed_checkpoint_does_not_replay_any_node(self):
        self.saver.aget_tuple.return_value = object()
        result = await self.engine.run("scan-1", {"replacement": "must not run"})
        self.assertFalse(result.interrupted)
        self.graph.ainvoke.assert_not_awaited()

    async def test_failed_pending_stage_recovers_with_none_not_initial_input(self):
        self.saver.aget_tuple.return_value = object()
        self.snapshot.next = ("fixer",)
        await self.engine.run("scan-1", {"replacement": "must not run"})
        self.graph.ainvoke.assert_awaited_once_with(None, config=self.engine._config("scan-1"))

    async def test_paused_run_returns_without_implicitly_resuming(self):
        self.saver.aget_tuple.return_value = object()
        self.snapshot.next = ("human_approval",)
        self.snapshot.interrupts = (SimulatedInterrupt({"scan_id": "scan-1"}, "interrupt-1"),)
        with patch("app.graph.serializer._interrupt_class", return_value=SimulatedInterrupt):
            result = await self.engine.run("scan-1", {"replacement": "must not run"})
        self.assertTrue(result.interrupted)
        self.graph.ainvoke.assert_not_awaited()

    async def test_resume_requires_existing_single_human_interrupt(self):
        with self.assertRaises(GraphError) as caught:
            await self.engine.resume("scan-1", {"decision": "approve"})
        self.assertEqual(caught.exception.code, "graph_not_started")
        self.saver.aget_tuple.return_value = object()
        with self.assertRaises(GraphError) as caught:
            await self.engine.resume("scan-1", {"decision": "approve"})
        self.assertEqual(caught.exception.code, "graph_not_paused")
        self.graph.ainvoke.assert_not_awaited()

    async def test_fake_interrupt_dictionary_cannot_resume(self):
        self.saver.aget_tuple.return_value = object()
        self.snapshot.next = ("human_approval",)
        self.snapshot.interrupts = ({"value": {"decision": "approve"}, "id": "fake"},)
        with self.assertRaises(GraphError):
            await self.engine.resume("scan-1", {"decision": "approve"})
        self.graph.ainvoke.assert_not_awaited()

    async def test_valid_resume_uses_command_without_injecting_state_updates(self):
        self.saver.aget_tuple.return_value = object()
        self.snapshot.next = ("human_approval",)
        self.snapshot.interrupts = (SimulatedInterrupt({"scan_id": "scan-1"}, "interrupt-1"),)

        async def resumed(command, config):
            self.assertEqual(command, {"resume": {"decision": "approve", "authorization_id": "auth-1"}})
            self.snapshot.next = ()
            self.snapshot.interrupts = ()
            self.snapshot.values = {"scan_id": "scan-1", "approved": True}

        self.graph.ainvoke.side_effect = resumed
        with patch("app.graph.serializer._interrupt_class", return_value=SimulatedInterrupt):
            result = await self.engine.resume("scan-1", {"decision": "approve", "authorization_id": "auth-1"})
        self.assertFalse(result.interrupted)
        self.assertTrue(result.state["approved"])


if __name__ == "__main__":
    unittest.main()
