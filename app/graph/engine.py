"""Persistent LangGraph orchestration with a single human approval interrupt.

Each operation opens and closes its async SQLite connection. A checkpointed
thread resumes its pending work rather than replaying completed scanner or LLM
nodes. Approval acceptance delegates to a trusted stage that rechecks persisted
authorization. The graph itself never commits, merges, or posts external messages.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Protocol

from app.graph.serializer import SafeSerializer, validate_json_data

_SCAN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")


class GraphError(RuntimeError):
    """Safe graph boundary error, without a checkpoint or repository excerpt."""

    def __init__(self, code: str):
        allowed = {"graph_unavailable", "graph_not_started", "graph_not_paused",
                   "invalid_graph_state", "invalid_graph_response", "invalid_scan_id"}
        self.code = code if code in allowed else "invalid_graph_state"
        super().__init__(self.code.replace("_", " "))


class GraphStages(Protocol):
    async def scanner(self, state: dict) -> dict: ...
    async def triage(self, state: dict) -> dict: ...
    async def fixer(self, state: dict) -> dict: ...
    async def reviewer(self, state: dict) -> dict: ...
    def should_pause(self, state: dict) -> bool: ...
    def approval_payload(self, state: dict) -> dict: ...
    async def accept_approval(self, state: dict, response: dict) -> dict: ...


@dataclass(frozen=True)
class GraphRun:
    state: dict
    interrupted: bool


def _state(value: Any) -> dict:
    if type(value) is not dict:
        raise GraphError("invalid_graph_state")
    result = validate_json_data(value)
    if "__interrupt__" in result:
        raise GraphError("invalid_graph_state")
    return result


def _merge(current: dict, updates: dict) -> dict:
    """Merge dictionaries recursively so a report update preserves prior stages."""
    result = _state(current)
    for key, value in _state(updates).items():
        if type(result.get(key)) is dict and type(value) is dict:
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return _state(result)


def _pending_interrupts(snapshot: Any) -> tuple:
    # New releases expose StateSnapshot.interrupts; task interrupts also work
    # with the initial LangGraph 1.x persistence interface.
    interrupts = getattr(snapshot, "interrupts", None)
    if interrupts is not None:
        return tuple(interrupts)
    return tuple(interrupt for task in getattr(snapshot, "tasks", ())
                 for interrupt in getattr(task, "interrupts", ()))


def _validate_pending(snapshot: Any) -> tuple:
    pending = _pending_interrupts(snapshot)
    if pending:
        if tuple(snapshot.next) != ("human_approval",) or len(pending) != 1:
            raise GraphError("invalid_graph_state")
        item = pending[0]
        # Round-trip through the closed serializer: a dict posing as an
        # interrupt or an arbitrary SDK/custom object cannot pass this check.
        serializer = SafeSerializer()
        restored = serializer.loads_typed(serializer.dumps_typed(item))
        if not hasattr(restored, "value") or type(restored.value) is not dict:
            raise GraphError("invalid_graph_state")
        _state(restored.value)
    return pending


class LangGraphEngine:
    def __init__(self, database: Path, stages: GraphStages):
        if not isinstance(database, Path) or str(database) in {":memory:", ""}:
            raise GraphError("invalid_graph_state")
        if database.is_symlink() or (database.exists() and not database.is_file()):
            raise GraphError("invalid_graph_state")
        self.database = database
        self.stages = stages
        # Single API process. Multiple engine instances require the caller's
        # persistent job/authorization claim to prevent concurrent thread driving.
        self._lock = asyncio.Lock()

    @staticmethod
    def _config(scan_id: str) -> dict:
        if not isinstance(scan_id, str) or not _SCAN_ID.fullmatch(scan_id):
            raise GraphError("invalid_scan_id")
        return {"configurable": {"thread_id": scan_id}, "recursion_limit": 12}

    def _builder(self, state_graph: Any, start: str, end: str, interrupt: Callable) -> Any:
        builder = state_graph(dict)

        def stage_node(callback: Callable[[dict], Awaitable[dict]]) -> Callable:
            async def node(state: dict) -> dict:
                previous = _state(state)
                # Give the stage a copy, preventing mutation of the checkpoint's
                # state object before a successful node result is persisted.
                updates = await callback(_state(previous))
                return _merge(previous, updates)
            return node

        async def human_approval(state: dict) -> dict:
            # LangGraph 1.x may pass its pending interrupt in node input on
            # resume. Validate the SDK object and its payload, then exclude
            # this control metadata from our JSON-only application state.
            if type(state) is dict and "__interrupt__" in state:
                embedded = state["__interrupt__"]
                if type(embedded) not in {tuple, list} or len(embedded) != 1:
                    raise GraphError("invalid_graph_state")
                serializer = SafeSerializer()
                item = serializer.loads_typed(serializer.dumps_typed(embedded[0]))
                if not hasattr(item, "value") or type(item.value) is not dict:
                    raise GraphError("invalid_graph_state")
                previous = _state({key: value for key, value in state.items()
                                   if key != "__interrupt__"})
                if _state(item.value) != _state(self.stages.approval_payload(_state(previous))):
                    raise GraphError("invalid_graph_state")
            else:
                previous = _state(state)
            payload = _state(self.stages.approval_payload(_state(previous)))
            # No message or write side effects before this interrupt: the node
            # restarts here on resume. Never catch GraphInterrupt.
            response = interrupt(payload)
            if type(response) is not dict:
                raise GraphError("invalid_graph_response")
            updates = await self.stages.accept_approval(_state(previous), _state(response))
            return _merge(previous, updates)

        def route(state: dict) -> str:
            pause = self.stages.should_pause(_state(state))
            if type(pause) is not bool:
                raise GraphError("invalid_graph_state")
            return "human_approval" if pause else end

        builder.add_node("scanner", stage_node(self.stages.scanner))
        builder.add_node("triage", stage_node(self.stages.triage))
        builder.add_node("fixer", stage_node(self.stages.fixer))
        builder.add_node("reviewer", stage_node(self.stages.reviewer))
        builder.add_node("human_approval", human_approval)
        builder.add_edge(start, "scanner")
        builder.add_edge("scanner", "triage")
        builder.add_edge("triage", "fixer")
        builder.add_edge("fixer", "reviewer")
        builder.add_conditional_edges("reviewer", route, {"human_approval": "human_approval", end: end})
        builder.add_edge("human_approval", end)
        return builder

    @asynccontextmanager
    async def _graph(self) -> AsyncIterator[tuple[Any, Any, Any]]:
        try:
            import aiosqlite
            from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
            from langgraph.graph import END, START, StateGraph
            from langgraph.types import Command, interrupt
        except ImportError:
            raise GraphError("graph_unavailable") from None
        self.database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.database.is_symlink():
            raise GraphError("invalid_graph_state")
        async with aiosqlite.connect(str(self.database)) as connection:
            self.database.chmod(0o600)
            await connection.execute("PRAGMA journal_mode=WAL")
            await connection.execute("PRAGMA busy_timeout=10000")
            saver = AsyncSqliteSaver(connection, serde=SafeSerializer())
            # Older sqlite saver releases used this second serializer for
            # metadata. Replace it too; no JsonPlus loading is permitted.
            if hasattr(saver, "jsonplus_serde"):
                saver.jsonplus_serde = SafeSerializer()
            graph = self._builder(StateGraph, START, END, interrupt).compile(checkpointer=saver)
            yield graph, saver, Command

    @staticmethod
    def _run_result(snapshot: Any) -> GraphRun:
        pending = _validate_pending(snapshot)
        values = snapshot.values
        # Current LangGraph releases also place the SDK interrupt objects in
        # values. They are control metadata, not application checkpoint data.
        if type(values) is dict and "__interrupt__" in values:
            embedded = values["__interrupt__"]
            if type(embedded) not in {tuple, list} or tuple(embedded) != pending:
                raise GraphError("invalid_graph_state")
            values = {key: value for key, value in values.items() if key != "__interrupt__"}
        return GraphRun(state=_state(values), interrupted=bool(pending))

    async def run(self, scan_id: str, initial_state: dict | None = None) -> GraphRun:
        config = self._config(scan_id)
        initial = _state(initial_state) if initial_state is not None else None
        async with self._lock, self._graph() as (graph, saver, _):
            existing = await saver.aget_tuple(config)
            if existing is not None:
                snapshot = await graph.aget_state(config)
                if _validate_pending(snapshot) or not snapshot.next:
                    return self._run_result(snapshot)
                # Never resubmit the initial input to an existing thread; doing
                # so would restart completed scanner and LLM work.
                await graph.ainvoke(None, config=config)
            else:
                if initial is None:
                    raise GraphError("graph_not_started")
                await graph.ainvoke(initial, config=config)
            return self._run_result(await graph.aget_state(config))

    async def resume(self, scan_id: str, response: dict) -> GraphRun:
        config = self._config(scan_id)
        if type(response) is not dict:
            raise GraphError("invalid_graph_response")
        approved_response = _state(response)
        async with self._lock, self._graph() as (graph, saver, command):
            if await saver.aget_tuple(config) is None:
                raise GraphError("graph_not_started")
            snapshot = await graph.aget_state(config)
            pending = _validate_pending(snapshot)
            if tuple(snapshot.next) != ("human_approval",) or len(pending) != 1:
                raise GraphError("graph_not_paused")
            # Persisted authorization is rechecked inside accept_approval; no
            # caller-provided verdict can directly enable a write operation.
            await graph.ainvoke(command(resume=approved_response), config=config)
            return self._run_result(await graph.aget_state(config))
