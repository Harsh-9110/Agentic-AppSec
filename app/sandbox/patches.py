"""Pure patch preparation. Generated source is never imported, run, or written.

These conservative checks bound a repair before sandbox verification. They are
not a substitute for the independent reviewer or a sandbox security boundary.
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import re
import sys
from pathlib import Path

from app.schemas.fixes import PatchProposal, ValidatedPatch
from app.tools.paths import UnsafePathError, validate_changed_files

MAX_CHANGED_LINES = 80
MAX_SOURCE_BYTES = 200000
MAX_SOURCE_LINES = 2000
_SAFE_TEST_MODULES = {
    "unittest", "json", "math", "re", "decimal", "fractions", "collections",
    "typing", "string", "statistics", "hashlib", "hmac", "base64", "datetime",
    "dataclasses", "functools", "itertools", "operator",
}
_UNSAFE_NAMES = {
    "eval", "exec", "compile", "open", "input", "breakpoint", "exit", "quit",
    "globals", "locals", "vars", "getattr", "setattr", "delattr", "__import__",
    "__builtins__", "SkipTest",
}
_UNSAFE_ATTRIBUTES = {
    "skip", "skipIf", "skipUnless", "skipTest", "SkipTest", "expectedFailure",
    "exit", "_exit", "system", "popen", "exec", "eval", "compile", "open",
    "loadTestsFromName", "loadTestsFromNames", "discover", "TextTestRunner",
    "TestResult", "TestSuite", "FunctionTestCase", "mock", "write", "write_text",
    "write_bytes", "unlink", "remove", "rmdir", "mkdir", "touch", "chmod",
}
_HARNESS_METHODS = {
    "run", "__call__", "defaultTestResult", "countTestCases", "shortDescription",
    "addError", "addFailure", "addSuccess", "startTest", "stopTest", "fail",
}
_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\b(?:sk-ant-api\d{2}-|sk-proj-|gh[pousr]_|github_pat_)[A-Za-z0-9_-]{16,}"),
    re.compile(
        r"\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)"
        r"\s*[:=]\s*[\"']([^\"'\n]{8,})[\"']", re.I,
    ),
]


class PatchError(ValueError):
    """Machine-readable, sanitized rejection; never echoes repository text."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def apply_edits(original_text: str, proposal: PatchProposal) -> str:
    """Apply independent anchors against the original text, never sequentially."""
    if not isinstance(original_text, str) or "\x00" in original_text:
        raise PatchError("invalid_source")
    if _hash(original_text) != proposal.original_sha256:
        raise PatchError("baseline_hash_mismatch")
    locations: list[tuple[int, int, str]] = []
    for edit in proposal.edits:
        start = original_text.find(edit.old_text)
        if start < 0:
            raise PatchError("edit_anchor_missing")
        if original_text.find(edit.old_text, start + 1) >= 0:
            raise PatchError("edit_anchor_ambiguous")
        locations.append((start, start + len(edit.old_text), edit.new_text))
    locations.sort()
    if any(right[0] < left[1] for left, right in zip(locations, locations[1:], strict=False)):
        raise PatchError("overlapping_edits")
    pieces: list[str] = []
    cursor = 0
    for start, end, replacement in locations:
        pieces.extend((original_text[cursor:start], replacement))
        cursor = end
    pieces.append(original_text[cursor:])
    return "".join(pieces)


def _python_tree(source: str, code: str) -> ast.Module:
    try:
        return ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        raise PatchError(code) from None


def _import_roots(tree: ast.AST) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            roots.add("." * node.level + (node.module or "").split(".")[0])
    return roots


def _source_dependencies(original: str, candidate: str, suffix: str) -> None:
    if suffix == ".py":
        before = _import_roots(_python_tree(original, "invalid_source"))
        after = _import_roots(_python_tree(candidate, "invalid_candidate"))
        if any(name not in sys.stdlib_module_names for name in after - before):
            raise PatchError("new_dependency")
    else:
        pattern = r"\bimport\s+(?:static\s+)?([\w.]+(?:\.\*)?)\s*;"
        new = set(re.findall(pattern, candidate)) - set(re.findall(pattern, original))
        if any(not name.startswith("java.") for name in new):
            raise PatchError("new_dependency")


def _python_test(code: str, target: str) -> None:
    tree = _python_tree(code, "unsafe_test")
    if len(list(ast.walk(tree))) > 2000:
        raise PatchError("unsafe_test")
    target_root = target.split("/")[0].removesuffix(".py")
    # The trusted sandbox driver binds the selected source to this fixed alias.
    allowed_modules = _SAFE_TEST_MODULES | {target_root, "appsec_candidate"}
    protected: set[str] = {"unittest"}
    unittest_aliases: set[str] = set()
    testcase_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in allowed_modules or (root == "unittest" and alias.name != "unittest"):
                    raise PatchError("unsafe_test")
                imported = alias.asname or root
                protected.add(imported)
                if alias.name == "unittest":
                    unittest_aliases.add(imported)
        elif isinstance(node, ast.ImportFrom):
            if node.level or (node.module or "").split(".")[0] not in allowed_modules:
                raise PatchError("unsafe_test")
            if node.module and node.module.startswith("unittest") and node.module != "unittest":
                raise PatchError("unsafe_test")
            for alias in node.names:
                if alias.name == "*" or alias.name in _UNSAFE_NAMES:
                    raise PatchError("unsafe_test")
                imported = alias.asname or alias.name
                protected.add(imported)
                if node.module == "unittest" and alias.name == "TestCase":
                    testcase_aliases.add(imported)
    cases: list[ast.ClassDef] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.AsyncFunctionDef, ast.AsyncFor, ast.AsyncWith, ast.While)):
            raise PatchError("unsafe_test")
        if isinstance(node, ast.Name) and node.id in _UNSAFE_NAMES:
            raise PatchError("unsafe_test")
        if isinstance(node, ast.Attribute) and (
            node.attr.startswith("_") or node.attr in _UNSAFE_ATTRIBUTES
        ):
            raise PatchError("unsafe_test")
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.decorator_list:
            raise PatchError("unsafe_test")
        if isinstance(node, ast.FunctionDef) and (
            node.name in _HARNESS_METHODS or node.name.startswith("assert")
            or node.name.startswith("_")
        ):
            raise PatchError("unsafe_test")
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if node.id in protected or node.id.startswith("__"):
                raise PatchError("unsafe_test")
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if not isinstance(node.value, ast.Name) or node.value.id != "self":
                raise PatchError("unsafe_test")
            if node.attr in _HARNESS_METHODS or node.attr.startswith("assert"):
                raise PatchError("unsafe_test")
        if isinstance(node, ast.ClassDef) and any(
            (isinstance(base, ast.Name) and base.id in testcase_aliases)
            or (isinstance(base, ast.Attribute) and base.attr == "TestCase"
                and isinstance(base.value, ast.Name) and base.value.id in unittest_aliases)
            for base in node.bases
        ):
            cases.append(node)
    methods = [node for case in cases for node in case.body
               if isinstance(node, ast.FunctionDef) and node.name.startswith("test")]
    if not methods:
        raise PatchError("unsafe_test")
    for method in methods:
        if not any(
            isinstance(node, ast.Assert)
            or (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.value.id == "self"
                and node.func.attr.startswith("assert"))
            for node in ast.walk(method)
        ):
            raise PatchError("unsafe_test")


def _java_test(code: str, original: str) -> None:
    if not re.search(r"\bpublic\s+class\s+AppSecRegressionTest\s*\{", code):
        raise PatchError("unsafe_test")
    if len(re.findall(r"\bclass\s+[A-Za-z_$][\w$]*", code)) != 1:
        raise PatchError("unsafe_test")
    if not re.search(
        r"\bpublic\s+static\s+void\s+main\s*\(\s*String\s*\[\s*\]"
        r"\s+[A-Za-z_$][\w$]*\s*\)", code,
    ) or not re.search(r"\bthrow\s+new\s+AssertionError\s*\(", code):
        raise PatchError("unsafe_test")
    banned = (
        r"\b(?:Runtime|ProcessBuilder|SecurityManager|Thread|ClassLoader|native)\b|"
        r"\bSystem\s*\.\s*(?:exit|set\w*|load\w*|out|err)\b|"
        r"\bClass\s*\.\s*forName\b|\bpackage\s+|"
        r"\b(?:java\.(?:net|io|nio\.file|lang\.reflect)|javax)\b|"
        r"\bstatic\s*\{"
    )
    if re.search(banned, code):
        raise PatchError("unsafe_test")
    package = re.search(r"\bpackage\s+([\w.]+)\s*;", original)
    types = set(re.findall(r"\b(?:class|interface|enum|record)\s+([A-Za-z_$][\w$]*)", original))
    allowed_types = {(package.group(1) + "." if package else "") + name for name in types}
    for name in re.findall(r"\bimport\s+(?:static\s+)?([\w.]+(?:\.\*)?)\s*;", code):
        if name not in allowed_types and not name.startswith((
            "java.lang.", "java.util.", "java.math.", "java.time.",
        )):
            raise PatchError("unsafe_test")


def _no_obvious_secrets(added: str) -> None:
    for pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(added):
            if match.lastindex and match.group(1).lower() in {
                "placeholder", "not-a-secret", "example-value", "changeme", "user-input",
            }:
                continue
            raise PatchError("possible_secret")


def prepare_patch(
    snapshot_root: Path, finding_file: str, proposal: PatchProposal,
) -> ValidatedPatch:
    """Read a validated baseline and return only an in-memory diff and evidence."""
    if proposal.target_file != finding_file:
        raise PatchError("patch_target_mismatch")
    try:
        validate_changed_files(snapshot_root, [finding_file], max_file_bytes=MAX_SOURCE_BYTES)
    except (UnsafePathError, OSError, TypeError, ValueError):
        raise PatchError("unsafe_path") from None
    suffix = Path(finding_file).suffix
    if suffix not in {".py", ".java"}:
        raise PatchError("unsupported_target")
    expected_language = "python_unittest" if suffix == ".py" else "java_main"
    if proposal.test_language != expected_language:
        raise PatchError("unsafe_test")
    try:
        raw = (snapshot_root / finding_file).read_bytes()
        if len(raw) > MAX_SOURCE_BYTES or b"\x00" in raw:
            raise PatchError("invalid_source")
        original = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise PatchError("invalid_source") from None
    candidate = apply_edits(original, proposal)
    if len(candidate.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise PatchError("patch_too_large")
    before_lines, after_lines = original.splitlines(), candidate.splitlines()
    # Bound the diff algorithm before comparing repetitive attacker-controlled text.
    if max(len(before_lines), len(after_lines)) > MAX_SOURCE_LINES:
        raise PatchError("source_line_limit")
    changes = [item for item in difflib.SequenceMatcher(
        a=before_lines, b=after_lines, autojunk=False,
    ).get_opcodes() if item[0] != "equal"]
    changed_lines = sum((i2 - i1) + (j2 - j1) for _, i1, i2, j1, j2 in changes)
    if not changed_lines:
        raise PatchError("no_effect")
    if changed_lines > MAX_CHANGED_LINES or (
        len(before_lines) >= 40 and changed_lines > len(before_lines) // 2
    ):
        raise PatchError("patch_too_large")
    _source_dependencies(original, candidate, suffix)
    if suffix == ".py":
        _python_test(proposal.test_code, finding_file)
    else:
        _java_test(proposal.test_code, original)
    additions = "\n".join(line for _, _, _, j1, j2 in changes for line in after_lines[j1:j2])
    _no_obvious_secrets(additions + "\n" + proposal.test_code)
    diff = "".join(difflib.unified_diff(
        [line + "\n" for line in before_lines], [line + "\n" for line in after_lines],
        fromfile="a/" + finding_file, tofile="b/" + finding_file, n=3,
    ))
    return ValidatedPatch(
        proposal=proposal, diff=diff, base_sha256=proposal.original_sha256,
        candidate_sha256=_hash(candidate), changed_lines=changed_lines,
    )

