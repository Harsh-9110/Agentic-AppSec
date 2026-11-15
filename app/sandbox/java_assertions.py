"""Parse a small Java regression language without compiling generated test code.

The trusted Docker worker owns assertion counts and calls one fresh JVM probe per
case. This module parses data and a strict scalar protocol; it never executes or
compiles repository or generated code. Unsupported Java requires manual review.
"""

from __future__ import annotations

import base64
import json
import math
import re
from dataclasses import dataclass
from typing import Any, Literal, Sequence

JSONScalar = str | int | float | bool | None
_IDENTIFIER = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_CLASS = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\Z")
_NUMBER = re.compile(r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_MAX_CASES = 32
_MAX_ARGUMENTS = 8
_MAX_STRING_BYTES = 4096


class JavaAssertionError(ValueError):
    """Sanitized error; no untrusted source text is included."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class JavaCase:
    method: str
    args: tuple[JSONScalar, ...]
    expected: JSONScalar


@dataclass(frozen=True)
class JavaProbeResult:
    kind: Literal["value", "exception", "error"]
    value: JSONScalar = None
    exception_class: str | None = None
    error_code: str | None = None


@dataclass(frozen=True)
class _Token:
    kind: str
    text: str


def _tokens(code: str) -> list[_Token]:
    if not isinstance(code, str) or not 1 <= len(code) <= 20000 or "\x00" in code:
        raise JavaAssertionError("unsupported_java_assertions")
    result: list[_Token] = []
    position = 0
    while position < len(code):
        char = code[position]
        if char in " \t\r\n":
            position += 1
            continue
        if char == '"':
            start = position
            position += 1
            while position < len(code):
                char = code[position]
                if ord(char) < 32 or 0xD800 <= ord(char) <= 0xDFFF:
                    raise JavaAssertionError("unsupported_java_assertions")
                if char == '"':
                    position += 1
                    result.append(_Token("string", code[start:position]))
                    break
                if char == "\\":
                    position += 1
                    if position >= len(code) or code[position] not in '"\\nrtbf':
                        # Java Unicode preprocessing and octal escapes are excluded.
                        raise JavaAssertionError("unsupported_java_assertions")
                position += 1
            else:
                raise JavaAssertionError("unsupported_java_assertions")
        elif match := _IDENTIFIER.match(code, position):
            result.append(_Token("identifier", match.group()))
            position = match.end()
        elif match := _NUMBER.match(code, position):
            result.append(_Token("number", match.group()))
            position = match.end()
        elif char in "{}()[].,;!-":
            result.append(_Token("symbol", char))
            position += 1
        else:
            # Includes comments, assignments, annotations, character literals,
            # operators, and Java text blocks: no ignored executable statements.
            raise JavaAssertionError("unsupported_java_assertions")
        if len(result) > 4000:
            raise JavaAssertionError("unsupported_java_assertions")
    return result


def _scalar(value: Any) -> bool:
    if value is None or type(value) is bool:
        return True
    if type(value) is int:
        return -(2 ** 31) <= value < 2 ** 31
    if type(value) is float:
        return math.isfinite(value)
    if type(value) is str:
        try:
            return len(value.encode("utf-8", errors="strict")) <= _MAX_STRING_BYTES
        except UnicodeEncodeError:
            return False
    return False


class _Parser:
    def __init__(self, code: str, target_class: str):
        if not isinstance(target_class, str) or not _CLASS.fullmatch(target_class):
            raise JavaAssertionError("invalid_java_target")
        self.tokens = _tokens(code)
        self.index = 0
        self.target_class = target_class
        self.imported_objects = False

    def peek(self, text: str) -> bool:
        return self.index < len(self.tokens) and self.tokens[self.index].text == text

    def take(self, text: str) -> None:
        if not self.peek(text):
            raise JavaAssertionError("unsupported_java_assertions")
        self.index += 1

    def identifier(self) -> str:
        if self.index >= len(self.tokens) or self.tokens[self.index].kind != "identifier":
            raise JavaAssertionError("unsupported_java_assertions")
        text = self.tokens[self.index].text
        self.index += 1
        return text

    def name(self) -> str:
        parts = [self.identifier()]
        while self.peek("."):
            self.take(".")
            parts.append(self.identifier())
        return ".".join(parts)

    def literal(self) -> JSONScalar:
        negative = self.peek("-")
        if negative:
            self.take("-")
        if self.index >= len(self.tokens):
            raise JavaAssertionError("unsupported_java_assertions")
        token = self.tokens[self.index]
        self.index += 1
        if token.kind == "string" and not negative:
            # The lexer allows only escapes shared by Java and JSON.
            try:
                value: JSONScalar = json.loads(token.text)
            except (ValueError, TypeError):
                raise JavaAssertionError("unsupported_java_assertions") from None
        elif token.kind == "number":
            signed = ("-" if negative else "") + token.text
            try:
                value = float(signed) if any(c in signed for c in ".eE") else int(signed)
            except ValueError:
                raise JavaAssertionError("unsupported_java_assertions") from None
        elif token.text in {"true", "false", "null"} and not negative:
            value = {"true": True, "false": False, "null": None}[token.text]
        else:
            raise JavaAssertionError("unsupported_java_assertions")
        if not _scalar(value):
            raise JavaAssertionError("unsupported_java_assertions")
        return value

    def assertion(self) -> JavaCase:
        for item in ("if", "(", "!"):
            self.take(item)
        comparison = self.name()
        if comparison != "java.util.Objects.equals" and not (
            self.imported_objects and comparison == "Objects.equals"
        ):
            raise JavaAssertionError("unsupported_java_assertions")
        self.take("(")
        invocation = self.name()
        parts = invocation.rsplit(".", 1)
        if len(parts) != 2 or parts[0] not in {
            self.target_class, self.target_class.rsplit(".", 1)[-1],
        }:
            raise JavaAssertionError("java_target_mismatch")
        method = parts[1]
        self.take("(")
        arguments: list[JSONScalar] = []
        if not self.peek(")"):
            arguments.append(self.literal())
            while self.peek(","):
                self.take(",")
                arguments.append(self.literal())
        if len(arguments) > _MAX_ARGUMENTS:
            raise JavaAssertionError("unsupported_java_assertions")
        self.take(")")
        self.take(",")
        expected = self.literal()
        for item in (")", ")", "{", "throw", "new", "AssertionError", "("):
            self.take(item)
        label = self.literal()
        if type(label) is not str or not 1 <= len(label) <= 200:
            raise JavaAssertionError("unsupported_java_assertions")
        for item in (")", ";", "}"):
            self.take(item)
        return JavaCase(method=method, args=tuple(arguments), expected=expected)

    def parse(self) -> tuple[JavaCase, ...]:
        if self.peek("import"):
            self.take("import")
            if self.name() != "java.util.Objects":
                raise JavaAssertionError("unsupported_java_assertions")
            self.take(";")
            self.imported_objects = True
        for item in (
            "public", "class", "AppSecRegressionTest", "{", "public", "static", "void",
            "main", "(", "String", "[", "]",
        ):
            self.take(item)
        self.identifier()  # Unused main argument; arbitrary expressions are rejected below.
        self.take(")")
        if self.peek("throws"):
            self.take("throws")
            self.take("Exception")
        self.take("{")
        cases: list[JavaCase] = []
        while not self.peek("}"):
            cases.append(self.assertion())
            if len(cases) > _MAX_CASES:
                raise JavaAssertionError("unsupported_java_assertions")
        self.take("}")
        self.take("}")
        if self.index != len(self.tokens) or not cases:
            raise JavaAssertionError("unsupported_java_assertions")
        return tuple(cases)


def parse_java_assertions(test_code: str, target_class: str) -> tuple[JavaCase, ...]:
    """Return immutable cases only when every statement belongs to the subset."""
    return _Parser(test_code, target_class).parse()


def encode_probe_arguments(arguments: Sequence[JSONScalar]) -> list[str]:
    """Encode scalar arguments as argv data; never shell text or serialization code."""
    if len(arguments) > _MAX_ARGUMENTS:
        raise JavaAssertionError("invalid_java_arguments")
    encoded: list[str] = []
    for value in arguments:
        if not _scalar(value):
            raise JavaAssertionError("invalid_java_arguments")
        if value is None:
            encoded.append("n:")
        elif type(value) is bool:
            encoded.append("b:true" if value else "b:false")
        elif type(value) is int:
            encoded.append("i:" + str(value))
        elif type(value) is float:
            encoded.append("d:" + repr(value))
        else:
            encoded.append("s:" + base64.b64encode(value.encode("utf-8")).decode("ascii"))
    return encoded


def _unique_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate protocol key")
        result[key] = value
    return result


def parse_probe_output(raw: str, returncode: int = 0) -> JavaProbeResult:
    """Reject forged counts, extra output, duplicate keys, and non-scalar results."""
    if returncode != 0 or not isinstance(raw, str) or not 1 <= len(raw) <= 32000:
        raise JavaAssertionError("invalid_java_probe_output")
    try:
        result = json.loads(raw, object_pairs_hook=_unique_object)
    except (ValueError, TypeError, RecursionError):
        raise JavaAssertionError("invalid_java_probe_output") from None
    if not isinstance(result, dict):
        raise JavaAssertionError("invalid_java_probe_output")
    if set(result) == {"kind", "value"} and result["kind"] == "value" and _scalar(result["value"]):
        return JavaProbeResult(kind="value", value=result["value"])
    if set(result) == {"kind", "class"} and result["kind"] == "exception" and (
        isinstance(result["class"], str) and len(result["class"]) <= 200
        and _CLASS.fullmatch(result["class"])
    ):
        return JavaProbeResult(kind="exception", exception_class=result["class"])
    if set(result) == {"kind", "code"} and result["kind"] == "error" and (
        isinstance(result["code"], str) and re.fullmatch(r"[a-z_]{1,80}", result["code"])
    ):
        return JavaProbeResult(kind="error", error_code=result["code"])
    raise JavaAssertionError("invalid_java_probe_output")


def java_values_equal(actual: JSONScalar, expected: JSONScalar) -> bool:
    """Match supported Objects.equals semantics, including boolean and signed zero."""
    if not _scalar(actual) or not _scalar(expected) or type(actual) is not type(expected):
        return False
    if type(actual) is float and actual == 0.0 and expected == 0.0:
        return math.copysign(1.0, actual) == math.copysign(1.0, expected)
    return actual == expected
