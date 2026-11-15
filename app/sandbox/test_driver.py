"""Fresh, untrusted function probe process; never emits aggregate test counts.

The trusted container parent interprets generated assertions and compares these
bounded function observations. No generated test module is imported or executed.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import importlib.util
import json
import math
import os
import re
import resource
import sys
import types
from pathlib import Path
from typing import Any

_MARKER = Path("/opt/copilot/sandbox-image-marker")
_REQUEST = re.compile(r"/work/probes/probe-[0-9a-f]{1,64}\.json\Z")
_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,79}\Z")
_EXCEPTION_TYPES = (
    FileNotFoundError, PermissionError, ZeroDivisionError, OverflowError,
    KeyError, IndexError, NotImplementedError, AssertionError, ValueError,
    TypeError, ArithmeticError, LookupError, RuntimeError, OSError, Exception,
)


def _json_value(value: object) -> object:
    count = [0, 0]

    def visit(item: object, depth: int) -> object:
        count[0] += 1
        if depth > 16 or count[0] > 5000:
            raise ValueError("invalid_value")
        kind = type(item)
        if item is None or kind is bool:
            return item
        if kind is int and item.bit_length() <= 1024:  # type: ignore[union-attr]
            return item
        if kind is float and math.isfinite(item):  # type: ignore[arg-type]
            return item
        if kind is str:
            count[1] += len(item)  # type: ignore[arg-type]
            if len(item) > 20000 or count[1] > 64000:  # type: ignore[arg-type]
                raise ValueError("invalid_value")
            return item
        if kind is list and len(item) <= 1000:  # type: ignore[arg-type]
            return [visit(child, depth + 1) for child in item]  # type: ignore[union-attr]
        if kind is dict and len(item) <= 1000:  # type: ignore[arg-type]
            result = {}
            for key, child in item.items():  # type: ignore[union-attr]
                if type(key) is not str:
                    raise ValueError("invalid_value")
                visit(key, depth + 1)
                result[key] = visit(child, depth + 1)
            return result
        raise ValueError("invalid_value")

    return visit(value, 0)


def _target(path: str) -> Path:
    if not isinstance(path, str) or not path.endswith(".py") or "\\" in path:
        raise ValueError("invalid_target")
    parts = path.split("/")
    if any(not part or part in {".", ".."} or any(ord(char) < 32 for char in part) for part in parts):
        raise ValueError("invalid_target")
    current = Path("/work/source")
    for part in parts:
        current /= part
        if current.is_symlink():
            raise ValueError("invalid_target")
    if not current.is_file():
        raise ValueError("invalid_target")
    return current


def _request(path: Path) -> dict[str, Any]:
    if not _REQUEST.fullmatch(str(path)) or path.is_symlink() or path.stat().st_size > 100_000:
        raise ValueError("invalid_request")
    data = json.loads(path.read_text(encoding="utf-8"))
    if type(data) is not dict or set(data) != {"target_file", "function", "args", "kwargs"}:
        raise ValueError("invalid_request")
    name = data["function"]
    if not isinstance(name, str) or not _IDENTIFIER.fullmatch(name) or "__" in name:
        raise ValueError("invalid_request")
    if type(data["args"]) is not list or type(data["kwargs"]) is not dict:
        raise ValueError("invalid_request")
    _json_value(data["args"])
    _json_value(data["kwargs"])
    if any(not _IDENTIFIER.fullmatch(name) or "__" in name for name in data["kwargs"]):
        raise ValueError("invalid_request")
    return data


def _probe(data: dict[str, Any]) -> dict[str, object]:
    if (
        not _MARKER.is_file() or os.environ.get("APPSEC_SANDBOX") != "1"
        or os.geteuid() != 10002 or os.getegid() != 10002
    ):
        return {"kind": "error", "code": "sandbox_required"}
    target = _target(data["target_file"])
    with open(os.devnull, "w", encoding="utf-8") as sink:
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            try:
                specification = importlib.util.spec_from_file_location("appsec_candidate", target)
                if specification is None or specification.loader is None:
                    return {"kind": "error", "code": "target_import_error"}
                module = importlib.util.module_from_spec(specification)
                sys.modules["appsec_candidate"] = module
                sys.path.insert(0, "/work/source")
                specification.loader.exec_module(module)
            except BaseException:
                # Import/syntax/setup errors must never satisfy assertRaises.
                return {"kind": "error", "code": "target_import_error"}
            try:
                function = getattr(module, data["function"], None)
                if not isinstance(function, types.FunctionType):
                    return {"kind": "error", "code": "unsupported_target_function"}
            except BaseException:
                return {"kind": "error", "code": "unsupported_target_function"}
            try:
                value = function(*data["args"], **data["kwargs"])
            except Exception as exc:
                # Report only a safe built-in category, never messages/tracebacks.
                name = next(
                    (kind.__name__ for kind in _EXCEPTION_TYPES if isinstance(exc, kind)),
                    "Exception",
                )
                return {"kind": "exception", "class": "builtins." + name}
            except BaseException:
                return {"kind": "error", "code": "probe_interrupted"}
            try:
                return {"kind": "value", "value": _json_value(value)}
            except BaseException:
                return {"kind": "error", "code": "unsupported_probe_value"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", required=True)
    arguments = parser.parse_args()
    if (
        not _MARKER.is_file() or os.environ.get("APPSEC_SANDBOX") != "1"
        or os.geteuid() != 10002 or os.getegid() != 10002
    ):
        return 2
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:
        return 2
    serialize = json.dumps
    write = sys.stdout.write
    try:
        payload = _probe(_request(Path(arguments.request)))
        rendered = serialize(payload, separators=(",", ":"), allow_nan=False)
        if len(rendered.encode("utf-8")) > 100_000:
            rendered = '{"kind":"error","code":"probe_value_limit"}'
    except BaseException:
        rendered = '{"kind":"error","code":"invalid_probe_request"}'
    write(rendered + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
