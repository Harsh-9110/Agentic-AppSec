"""Interpret a small unittest-shaped assertion language without executing it.

Only the trusted container parent owns test counts and assertion outcomes. Each
production function observation comes from a fresh, untrusted probe process.
This module never imports a repository module or executes generated test source.
``parse_python_assertions`` is pure and may be used by host-side policy tests;
``run_python_assertions`` refuses execution outside the sandbox image.
"""

from __future__ import annotations

import ast
import math
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeAlias, cast

from app.schemas.fixes import TestRun

JSONValue: TypeAlias = None | bool | int | float | str | list["JSONValue"] | dict[str, "JSONValue"]
Probe: TypeAlias = Callable[[str, list[JSONValue], dict[str, JSONValue]], dict[str, object]]
_MARKER = Path("/opt/copilot/sandbox-image-marker")
_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,79}\Z")
_ERROR_CODE = re.compile(r"[a-z][a-z0-9_]{0,79}\Z")
_ASSERTIONS = {
    "assertEqual": 2, "assertNotEqual": 2, "assertTrue": 1, "assertFalse": 1,
    "assertIn": 2, "assertIsNone": 1, "assertIsNotNone": 1,
}
_EXCEPTIONS: dict[str, type[Exception]] = {
    cls.__name__: cls for cls in (
        Exception, AssertionError, ValueError, TypeError, KeyError, IndexError,
        ZeroDivisionError, OverflowError, ArithmeticError, LookupError,
        RuntimeError, NotImplementedError, OSError, FileNotFoundError, PermissionError,
    )
}
_EXCEPTION_CLASSES = {f"builtins.{name}": cls for name, cls in _EXCEPTIONS.items()}
_COMPARE = {
    ast.Eq: "eq", ast.NotEq: "ne", ast.Lt: "lt", ast.LtE: "le", ast.Gt: "gt",
    ast.GtE: "ge", ast.In: "in", ast.NotIn: "not_in", ast.Is: "is", ast.IsNot: "is_not",
}


class UnsupportedTestDriver(ValueError):
    def __init__(self) -> None:
        super().__init__("unsupported_test_driver")


class ProbeError(RuntimeError):
    """A sanitized probe transport/evidence error, never an assertion failure."""

    def __init__(self, code: str = "probe_error") -> None:
        self.code = code if _ERROR_CODE.fullmatch(code) else "probe_error"
        super().__init__(self.code)


class _AssertionFailed(Exception):
    """Raised only by trusted parent-side assertion comparisons."""


class _ObservedException(Exception):
    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__("observed_exception")


@dataclass(frozen=True)
class Expression:
    kind: str
    value: Any = None
    items: tuple["Expression", ...] = ()
    keywords: tuple[tuple[str, "Expression"], ...] = ()


@dataclass(frozen=True)
class Statement:
    kind: str
    name: str = ""
    expressions: tuple[Expression, ...] = ()
    expected: tuple[str, ...] = ()


@dataclass(frozen=True)
class TestCasePlan:
    name: str
    statements: tuple[Statement, ...]


@dataclass(frozen=True)
class TestPlan:
    tests: tuple[TestCasePlan, ...]
    probe_count: int


def _identifier(value: str) -> bool:
    return bool(_IDENTIFIER.fullmatch(value)) and "__" not in value


def validate_json_value(value: object) -> JSONValue:
    """Require exact JSON builtins, finite numbers, and bounded depth/size."""
    budget = [0, 0]

    def visit(item: object, depth: int) -> JSONValue:
        budget[0] += 1
        if depth > 16 or budget[0] > 5000:
            raise ProbeError("invalid_probe_evidence")
        kind = type(item)
        if item is None or kind is bool:
            return item  # type: ignore[return-value]
        if kind is int and item.bit_length() <= 1024:  # type: ignore[union-attr]
            return item  # type: ignore[return-value]
        if kind is float and math.isfinite(item):  # type: ignore[arg-type]
            return item  # type: ignore[return-value]
        if kind is str:
            budget[1] += len(item)  # type: ignore[arg-type]
            if len(item) > 20000 or budget[1] > 64000:  # type: ignore[arg-type]
                raise ProbeError("invalid_probe_evidence")
            return item  # type: ignore[return-value]
        if kind is list and len(item) <= 1000:  # type: ignore[arg-type]
            return [visit(child, depth + 1) for child in item]  # type: ignore[union-attr]
        if kind is dict and len(item) <= 1000:  # type: ignore[arg-type]
            result = {}
            for key, child in item.items():  # type: ignore[union-attr]
                if type(key) is not str:
                    raise ProbeError("invalid_probe_evidence")
                visit(key, depth + 1)
                result[key] = visit(child, depth + 1)
            return result
        raise ProbeError("invalid_probe_evidence")

    return visit(value, 0)


def validate_probe_envelope(envelope: object) -> dict[str, object]:
    if type(envelope) is not dict or not all(type(key) is str for key in envelope):
        raise ProbeError("invalid_probe_evidence")
    kind = envelope.get("kind")
    if type(kind) is not str:
        raise ProbeError("invalid_probe_evidence")
    if kind == "value" and set(envelope) == {"kind", "value"}:
        return {"kind": "value", "value": validate_json_value(envelope["value"])}
    if kind == "exception" and set(envelope) == {"kind", "class"}:
        name = envelope["class"]
        if type(name) is str and name in _EXCEPTION_CLASSES:
            return {"kind": "exception", "class": name}
    if kind == "error" and set(envelope) == {"kind", "code"}:
        code = envelope["code"]
        if type(code) is str and _ERROR_CODE.fullmatch(code):
            return {"kind": "error", "code": code}
    raise ProbeError("invalid_probe_evidence")


class _Parser:
    def __init__(self) -> None:
        self.unittest_aliases: set[str] = set()
        self.case_aliases: set[str] = set()
        self.module_aliases: set[str] = set()
        self.functions: dict[str, str] = {}
        self.bound_names = {"self"} | set(_EXCEPTIONS)
        self.probes = 0

    def bind(self, name: str) -> None:
        if not _identifier(name) or name in self.bound_names:
            raise UnsupportedTestDriver()
        self.bound_names.add(name)

    def imports(self, node: ast.Import | ast.ImportFrom) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in {"unittest", "appsec_candidate"}:
                    raise UnsupportedTestDriver()
                name = alias.asname or alias.name
                self.bind(name)
                (self.unittest_aliases if alias.name == "unittest" else self.module_aliases).add(name)
            return
        if node.level or node.module not in {"unittest", "appsec_candidate"}:
            raise UnsupportedTestDriver()
        for alias in node.names:
            if not _identifier(alias.name):
                raise UnsupportedTestDriver()
            name = alias.asname or alias.name
            self.bind(name)
            if node.module == "unittest":
                if alias.name != "TestCase":
                    raise UnsupportedTestDriver()
                self.case_aliases.add(name)
            else:
                self.functions[name] = alias.name

    def function(self, node: ast.expr) -> str:
        if isinstance(node, ast.Name) and node.id in self.functions:
            return self.functions[node.id]
        if (
            isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id in self.module_aliases and _identifier(node.attr)
        ):
            return node.attr
        raise UnsupportedTestDriver()

    def expression(self, node: ast.expr, locals_: set[str]) -> Expression:
        if isinstance(node, ast.Constant):
            try:
                value = validate_json_value(node.value)
            except ProbeError:
                raise UnsupportedTestDriver() from None
            return Expression("literal", value)
        if isinstance(node, ast.Name) and node.id in locals_:
            return Expression("local", node.id)
        if isinstance(node, ast.List):
            return Expression("list", items=tuple(self.expression(item, locals_) for item in node.elts))
        if isinstance(node, ast.Dict):
            keys = []
            for key, value in zip(node.keys, node.values, strict=False):
                if not isinstance(key, ast.Constant) or type(key.value) is not str:
                    raise UnsupportedTestDriver()
                keys.append((key.value, self.expression(value, locals_)))
            if len({key for key, _ in keys}) != len(keys):
                raise UnsupportedTestDriver()
            return Expression("dict", keywords=tuple(keys))
        if isinstance(node, ast.Call):
            name = self.function(node.func)
            if any(isinstance(argument, ast.Starred) for argument in node.args):
                raise UnsupportedTestDriver()
            if any(keyword.arg is None or not _identifier(keyword.arg) for keyword in node.keywords):
                raise UnsupportedTestDriver()
            if len({keyword.arg for keyword in node.keywords}) != len(node.keywords):
                raise UnsupportedTestDriver()
            self.probes += 1
            if self.probes > 100:
                raise UnsupportedTestDriver()
            return Expression(
                "probe", name, tuple(self.expression(argument, locals_) for argument in node.args),
                tuple((keyword.arg, self.expression(keyword.value, locals_)) for keyword in node.keywords),
            )
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return Expression("not", items=(self.expression(node.operand, locals_),))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            operand = self.expression(node.operand, locals_)
            if operand.kind != "literal" or type(operand.value) not in {int, float}:
                raise UnsupportedTestDriver()
            return Expression("literal", -operand.value if isinstance(node.op, ast.USub) else operand.value)
        if isinstance(node, ast.Compare):
            if any(type(operator) not in _COMPARE for operator in node.ops):
                raise UnsupportedTestDriver()
            operands = [node.left] + node.comparators
            for index, operator in enumerate(node.ops):
                if isinstance(operator, (ast.Is, ast.IsNot)) and not any(
                    isinstance(item, ast.Constant) and item.value is None
                    for item in operands[index:index + 2]
                ):
                    raise UnsupportedTestDriver()
            return Expression(
                "compare", tuple(_COMPARE[type(operator)] for operator in node.ops),
                tuple(self.expression(operand, locals_) for operand in operands),
            )
        raise UnsupportedTestDriver()

    @staticmethod
    def assertion_call(node: ast.expr, names: set[str]) -> ast.Call:
        if not (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name) and node.func.value.id == "self"
            and node.func.attr in names
        ):
            raise UnsupportedTestDriver()
        return node

    def statement(self, node: ast.stmt, locals_: set[str]) -> Statement:
        if isinstance(node, ast.Assign):
            if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
                raise UnsupportedTestDriver()
            name = node.targets[0].id
            if not _identifier(name) or name in self.bound_names:
                raise UnsupportedTestDriver()
            value = self.expression(node.value, locals_)
            locals_.add(name)
            return Statement("assign", name, (value,))
        if isinstance(node, ast.Assert):
            if node.msg is not None and not (
                isinstance(node.msg, ast.Constant) and type(node.msg.value) is str
            ):
                raise UnsupportedTestDriver()
            return Statement("assert", "assertTrue", (self.expression(node.test, locals_),))
        if isinstance(node, ast.Expr):
            call = self.assertion_call(node.value, set(_ASSERTIONS))
            arity = _ASSERTIONS[call.func.attr]
            args = list(call.args)
            if len(args) == arity + 1 and isinstance(args[-1], ast.Constant) and type(args[-1].value) is str:
                args.pop()  # A literal diagnostic message cannot influence the oracle.
            if len(args) != arity or any(isinstance(arg, ast.Starred) for arg in args):
                raise UnsupportedTestDriver()
            if call.keywords and not (
                len(call.keywords) == 1 and call.keywords[0].arg == "msg"
                and isinstance(call.keywords[0].value, ast.Constant)
                and type(call.keywords[0].value.value) is str
            ):
                raise UnsupportedTestDriver()
            return Statement(
                "assert", call.func.attr,
                tuple(self.expression(argument, locals_) for argument in args),
            )
        if isinstance(node, ast.With):
            if len(node.items) != 1 or node.items[0].optional_vars is not None or len(node.body) != 1:
                raise UnsupportedTestDriver()
            call = self.assertion_call(node.items[0].context_expr, {"assertRaises"})
            if len(call.args) != 1 or call.keywords:
                raise UnsupportedTestDriver()
            expected = call.args[0]
            names = expected.elts if isinstance(expected, ast.Tuple) else [expected]
            if not names or not all(isinstance(item, ast.Name) and item.id in _EXCEPTIONS for item in names):
                raise UnsupportedTestDriver()
            body = node.body[0]
            if not isinstance(body, ast.Expr) or not isinstance(body.value, ast.Call):
                raise UnsupportedTestDriver()
            expression = self.expression(body.value, locals_)
            if expression.kind != "probe":
                raise UnsupportedTestDriver()
            return Statement("raises", expressions=(expression,), expected=tuple(item.id for item in names))
        raise UnsupportedTestDriver()

    def case(self, node: ast.ClassDef) -> list[TestCasePlan]:
        if not _identifier(node.name) or node.name in self.bound_names or node.decorator_list or node.keywords:
            raise UnsupportedTestDriver()
        self.bind(node.name)
        if len(node.bases) != 1:
            raise UnsupportedTestDriver()
        base = node.bases[0]
        if not (
            (isinstance(base, ast.Name) and base.id in self.case_aliases)
            or (isinstance(base, ast.Attribute) and base.attr == "TestCase"
                and isinstance(base.value, ast.Name) and base.value.id in self.unittest_aliases)
        ):
            raise UnsupportedTestDriver()
        result = []
        seen = set()
        for method in node.body:
            if _docstring(method):
                continue
            if not isinstance(method, ast.FunctionDef) or not method.name.startswith("test_"):
                raise UnsupportedTestDriver()
            if method.name in seen or not _identifier(method.name):
                raise UnsupportedTestDriver()
            seen.add(method.name)
            arguments = method.args
            if (
                method.decorator_list or method.returns is not None or method.type_comment
                or arguments.posonlyargs or len(arguments.args) != 1
                or arguments.args[0].arg != "self" or arguments.args[0].annotation is not None
                or arguments.vararg or arguments.kwarg or arguments.kwonlyargs
                or arguments.defaults or arguments.kw_defaults
            ):
                raise UnsupportedTestDriver()
            locals_: set[str] = set()
            probes_before = self.probes
            statements = tuple(self.statement(statement, locals_) for statement in method.body if not _docstring(statement))
            if not any(statement.kind in {"assert", "raises"} for statement in statements) or self.probes == probes_before:
                raise UnsupportedTestDriver()
            result.append(TestCasePlan(f"{node.name}.{method.name}", statements))
        if not result:
            raise UnsupportedTestDriver()
        return result


def _docstring(node: ast.stmt) -> bool:
    return isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and type(node.value.value) is str


def parse_python_assertions(test_code: str) -> TestPlan:
    if type(test_code) is not str or not 1 <= len(test_code) <= 20000:
        raise UnsupportedTestDriver()
    try:
        tree = ast.parse(test_code)
        if sum(1 for _ in ast.walk(tree)) > 2000:
            raise UnsupportedTestDriver()
        parser = _Parser()
        classes = []
        for node in tree.body:
            if _docstring(node):
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                parser.imports(node)
            elif isinstance(node, ast.ClassDef):
                classes.append(node)
            else:
                raise UnsupportedTestDriver()
        cases = tuple(case for node in classes for case in parser.case(node))
        if not 1 <= len(cases) <= 50:
            raise UnsupportedTestDriver()
        return TestPlan(cases, parser.probes)
    except (SyntaxError, RecursionError, TypeError, ValueError) as exc:
        if isinstance(exc, UnsupportedTestDriver):
            raise
        raise UnsupportedTestDriver() from None


def _contains(container: JSONValue, item: JSONValue) -> bool:
    if type(container) is list:
        return item in container
    if type(container) is dict and type(item) is str:
        return item in container
    if type(container) is str and type(item) is str:
        return item in container
    raise ProbeError("unsupported_value_operation")


def _compare(left: JSONValue, right: JSONValue, operator: str) -> bool:
    if operator == "eq":
        return left == right
    if operator == "ne":
        return left != right
    if operator == "is":
        return left is right
    if operator == "is_not":
        return left is not right
    if operator == "in":
        return _contains(right, left)
    if operator == "not_in":
        return not _contains(right, left)
    if not (
        (type(left) in {int, float} and type(right) in {int, float})
        or (type(left) is str and type(right) is str)
    ):
        raise ProbeError("unsupported_value_operation")
    if operator == "lt":
        return left < right  # type: ignore[operator]
    if operator == "le":
        return left <= right  # type: ignore[operator]
    if operator == "gt":
        return left > right  # type: ignore[operator]
    if operator == "ge":
        return left >= right  # type: ignore[operator]
    raise ProbeError("unsupported_value_operation")


def _evaluate(expression: Expression, locals_: dict[str, JSONValue], probe: Probe) -> JSONValue:
    if expression.kind == "literal":
        return validate_json_value(expression.value)
    if expression.kind == "local":
        return locals_[expression.value]
    if expression.kind == "list":
        return [_evaluate(item, locals_, probe) for item in expression.items]
    if expression.kind == "dict":
        return {key: _evaluate(value, locals_, probe) for key, value in expression.keywords}
    if expression.kind == "not":
        return not _evaluate(expression.items[0], locals_, probe)
    if expression.kind == "compare":
        left = _evaluate(expression.items[0], locals_, probe)
        for operator, item in zip(expression.value, expression.items[1:], strict=False):
            right = _evaluate(item, locals_, probe)
            if not _compare(left, right, operator):
                return False
            left = right
        return True
    if expression.kind == "probe":
        arguments = cast(list[JSONValue], validate_json_value(
            [_evaluate(item, locals_, probe) for item in expression.items]
        ))
        keywords = cast(dict[str, JSONValue], validate_json_value(
            {key: _evaluate(value, locals_, probe) for key, value in expression.keywords}
        ))
        envelope = validate_probe_envelope(probe(expression.value, arguments, keywords))
        if envelope["kind"] == "exception":
            raise _ObservedException(str(envelope["class"]))
        if envelope["kind"] == "error":
            raise ProbeError(str(envelope["code"]))
        return envelope["value"]  # type: ignore[return-value]
    raise ProbeError("unsupported_test_driver")


def _statement(statement: Statement, locals_: dict[str, JSONValue], probe: Probe) -> None:
    if statement.kind == "assign":
        locals_[statement.name] = validate_json_value(
            _evaluate(statement.expressions[0], locals_, probe)
        )
        return
    if statement.kind == "raises":
        try:
            _evaluate(statement.expressions[0], locals_, probe)
        except _ObservedException as exc:
            if any(issubclass(_EXCEPTION_CLASSES[exc.name], _EXCEPTIONS[name]) for name in statement.expected):
                return
            raise ProbeError("unexpected_exception") from None
        raise _AssertionFailed()
    values = [_evaluate(expression, locals_, probe) for expression in statement.expressions]
    if statement.name == "assertEqual":
        passed = values[0] == values[1]
    elif statement.name == "assertNotEqual":
        passed = values[0] != values[1]
    elif statement.name == "assertTrue":
        passed = bool(values[0])
    elif statement.name == "assertFalse":
        passed = not values[0]
    elif statement.name == "assertIn":
        passed = _contains(values[1], values[0])
    elif statement.name == "assertIsNone":
        passed = values[0] is None
    elif statement.name == "assertIsNotNone":
        passed = values[0] is not None
    else:
        raise ProbeError("unsupported_test_driver")
    if not passed:
        raise _AssertionFailed()


def run_python_assertions(
    source: Path,
    target_file: str,
    test_code: str,
    *,
    probe: Probe,
) -> TestRun:
    start = time.monotonic()
    if (
        not _MARKER.is_file() or os.environ.get("APPSEC_SANDBOX") != "1"
        or source != Path("/work/source") or not target_file.endswith(".py")
    ):
        return TestRun(
            status="error", exit_code=2, tests_run=0, failures=0, errors=0, skipped=0,
            error_code="sandbox_required",
        )
    try:
        plan = parse_python_assertions(test_code)
    except UnsupportedTestDriver:
        return TestRun(
            status="error", exit_code=2, tests_run=0, failures=0, errors=0, skipped=0,
            duration_ms=(time.monotonic() - start) * 1000, error_code="unsupported_test_driver",
        )
    tests_run = failures = errors = 0
    for case in plan.tests:
        tests_run += 1
        locals_: dict[str, JSONValue] = {}
        try:
            for statement in case.statements:
                _statement(statement, locals_, probe)
        except _AssertionFailed:
            failures += 1
        except Exception:
            # Callback failures, malformed probes, and unexpected target exceptions
            # are errors. Only trusted comparisons can create assertion failures.
            errors += 1
    status = "error" if errors else "failed" if failures else "passed"
    return TestRun(
        status=status, exit_code={"passed": 0, "failed": 1, "error": 2}[status],
        tests_run=tests_run, failures=failures, errors=errors, skipped=0,
        duration_ms=max(0.0, (time.monotonic() - start) * 1000),
        error_code="probe_or_test_error" if errors else None,
    )

