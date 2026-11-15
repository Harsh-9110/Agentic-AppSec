"""Closed, bounded JSON checkpoint serialization without object constructors.

Every container has an explicit positional tag, including ordinary dictionaries.
An attacker-controlled dictionary therefore cannot become a type marker. Only
the exact installed LangGraph Interrupt class is an allowed non-builtin type;
its payload must remain JSON data. No module names are deserialized, and no
pickle, eval, dynamic constructor or arbitrary dataclass support exists.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
from typing import Any


class CheckpointFormatError(ValueError):
    """A checkpoint is malformed, unsupported or outside its resource limits."""


def _reject_constant(_: str) -> None:
    raise CheckpointFormatError("Checkpoint contains a non-finite number")


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise CheckpointFormatError("Checkpoint JSON contains duplicate keys")
        result[key] = value
    return result


def _interrupt_class() -> type | None:
    try:
        # Fixed trusted import only; a serialized value can never select a module.
        from langgraph.types import Interrupt
    except ImportError:
        return None
    return Interrupt


class SafeSerializer:
    """SerializerProtocol implementation for our restricted LangGraph topology."""

    type_tag = "appsec-json-v1"

    def __init__(
        self, max_bytes: int = 32_000_000, max_depth: int = 100, max_items: int = 300_000,
    ) -> None:
        if min(max_bytes, max_depth, max_items) < 1:
            raise ValueError("Checkpoint limits must be positive")
        self.max_bytes = max_bytes
        self.max_depth = max_depth
        self.max_items = max_items

    def _budget(self, counter: list[int], depth: int) -> None:
        counter[0] += 1
        if depth > self.max_depth or counter[0] > self.max_items:
            raise CheckpointFormatError("Checkpoint exceeds structural limits")

    def _encode(self, value: Any, depth: int, counter: list[int]) -> list[Any]:
        self._budget(counter, depth)
        kind = type(value)
        if value is None:
            return ["null"]
        if kind is bool:
            return ["bool", value]
        if kind is int:
            return ["int", value]
        if kind is float:
            if not math.isfinite(value):
                raise CheckpointFormatError("Checkpoint contains a non-finite number")
            return ["float", value]
        if kind is str:
            return ["str", value]
        if kind is bytes:
            return ["bytes", base64.b64encode(value).decode("ascii")]
        if kind in {list, tuple}:
            return ["list" if kind is list else "tuple", [
                self._encode(item, depth + 1, counter) for item in value
            ]]
        if kind is dict:
            if any(type(key) is not str for key in value):
                raise CheckpointFormatError("Checkpoint dictionaries require string keys")
            return ["dict", [[key, self._encode(item, depth + 1, counter)]
                             for key, item in value.items()]]
        interrupt = _interrupt_class()
        if interrupt is not None and kind is interrupt:
            if getattr(value, "response_schema", None) is not None:
                raise CheckpointFormatError("Checkpoint interrupt schemas are unsupported")
            if type(value.id) is not str or not value.id or len(value.id) > 256:
                raise CheckpointFormatError("Checkpoint interrupt ID is invalid")
            validate_json_data(value.value, max_bytes=self.max_bytes,
                               max_depth=self.max_depth, max_items=self.max_items)
            return ["interrupt", value.id, self._encode(value.value, depth + 1, counter)]
        raise CheckpointFormatError("Checkpoint contains an unsupported type")

    def _decode(self, value: Any, depth: int, counter: list[int]) -> Any:
        self._budget(counter, depth)
        if type(value) is not list or not value or type(value[0]) is not str:
            raise CheckpointFormatError("Checkpoint value tag is invalid")
        tag = value[0]
        if tag == "null" and len(value) == 1:
            return None
        if tag in {"bool", "int", "float", "str", "bytes"} and len(value) == 2:
            raw = value[1]
            expected = {"bool": bool, "int": int, "float": float, "str": str, "bytes": str}[tag]
            if type(raw) is not expected:
                raise CheckpointFormatError("Checkpoint primitive type is invalid")
            if tag == "float" and not math.isfinite(raw):
                raise CheckpointFormatError("Checkpoint contains a non-finite number")
            if tag == "bytes":
                try:
                    return base64.b64decode(raw, validate=True)
                except (binascii.Error, ValueError):
                    raise CheckpointFormatError("Checkpoint bytes are invalid") from None
            return raw
        if tag in {"list", "tuple"} and len(value) == 2 and type(value[1]) is list:
            items = [self._decode(item, depth + 1, counter) for item in value[1]]
            return items if tag == "list" else tuple(items)
        if tag == "dict" and len(value) == 2 and type(value[1]) is list:
            result = {}
            for pair in value[1]:
                if type(pair) is not list or len(pair) != 2 or type(pair[0]) is not str:
                    raise CheckpointFormatError("Checkpoint dictionary entry is invalid")
                if pair[0] in result:
                    raise CheckpointFormatError("Checkpoint contains duplicate dictionary keys")
                result[pair[0]] = self._decode(pair[1], depth + 1, counter)
            return result
        if tag == "interrupt" and len(value) == 3:
            interrupt = _interrupt_class()
            if interrupt is None:
                raise CheckpointFormatError("Checkpoint interrupt runtime is unavailable")
            identity = value[1]
            if type(identity) is not str or not identity or len(identity) > 256:
                raise CheckpointFormatError("Checkpoint interrupt ID is invalid")
            payload = self._decode(value[2], depth + 1, counter)
            validate_json_data(payload, max_bytes=self.max_bytes,
                               max_depth=self.max_depth, max_items=self.max_items)
            return interrupt(value=payload, id=identity)
        raise CheckpointFormatError("Checkpoint value tag is unsupported")

    def dumps(self, obj: Any) -> bytes:
        try:
            encoded = self._encode(obj, 0, [0])
            result = json.dumps(encoded, ensure_ascii=True, allow_nan=False,
                                separators=(",", ":")).encode("utf-8")
        except CheckpointFormatError:
            raise
        except (ValueError, OverflowError, RecursionError, UnicodeError):
            raise CheckpointFormatError("Checkpoint cannot be encoded safely") from None
        if len(result) > self.max_bytes:
            raise CheckpointFormatError("Checkpoint exceeds byte limit")
        return result

    def loads(self, data: bytes) -> Any:
        if type(data) is not bytes or len(data) > self.max_bytes:
            raise CheckpointFormatError("Checkpoint exceeds byte limit or has invalid bytes")
        try:
            encoded = json.loads(data, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)
            return self._decode(encoded, 0, [0])
        except CheckpointFormatError:
            raise
        except (ValueError, UnicodeError, RecursionError, OverflowError):
            raise CheckpointFormatError("Checkpoint JSON is invalid") from None

    def dumps_typed(self, obj: Any) -> tuple[str, bytes]:
        return self.type_tag, self.dumps(obj)

    def loads_typed(self, data: tuple[str, bytes]) -> Any:
        if type(data) is not tuple or len(data) != 2 or data[0] != self.type_tag:
            raise CheckpointFormatError("Checkpoint serializer tag is unsupported")
        return self.loads(data[1])


def validate_json_data(
    value: Any, *, max_bytes: int = 24_000_000, max_depth: int = 80, max_items: int = 200_000,
) -> Any:
    """Validate and copy application state as exact JSON builtins only."""
    count = 0

    def copy(item: Any, depth: int) -> Any:
        nonlocal count
        count += 1
        if depth > max_depth or count > max_items:
            raise CheckpointFormatError("Graph data exceeds structural limits")
        kind = type(item)
        if item is None or kind in {bool, int, str}:
            return item
        if kind is float and math.isfinite(item):
            return item
        if kind is list:
            return [copy(child, depth + 1) for child in item]
        if kind is dict and all(type(key) is str for key in item):
            return {key: copy(child, depth + 1) for key, child in item.items()}
        raise CheckpointFormatError("Graph data must contain JSON values only")

    try:
        result = copy(value, 0)
        if len(json.dumps(result, ensure_ascii=True, allow_nan=False).encode()) > max_bytes:
            raise CheckpointFormatError("Graph data exceeds byte limit")
        return result
    except CheckpointFormatError:
        raise
    except (ValueError, OverflowError, RecursionError, UnicodeError):
        raise CheckpointFormatError("Graph data cannot be encoded safely") from None
