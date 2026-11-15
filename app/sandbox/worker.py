"""Trusted container-side verification worker; never invoke on the API host.

Each mode runs in a fresh, network-disabled, read-only Docker container. Only
/work and /tmp are writable tmpfs mounts. Candidate tests and static rescanning
never share a writable container. Docker isolates processes using the host kernel;
this worker does not claim VM isolation or prove generated test semantic honesty.
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import hashlib
import json
import os
import re
import resource
import shutil
import sys
import time
import uuid
from pathlib import Path
from typing import Any

# -I excludes the script's project parent. Add only this immutable image path.
if "/opt/copilot" not in sys.path:
    sys.path.insert(0, "/opt/copilot")

from app.schemas.fixes import SandboxScan, TestRun, ValidatedPatch, VerificationFinding
from app.schemas.scanning import Finding
from app.sandbox.patches import apply_edits
from app.sandbox.python_assertions import run_python_assertions
from app.sandbox.java_assertions import (
    JavaAssertionError, encode_probe_arguments, java_values_equal,
    parse_java_assertions, parse_probe_output,
)
from app.tools.paths import validate_changed_files
from app.tools.process import ProcessExecutionError, run_process
from app.tools.scanners import scan_changed_files

_MARKER = Path("/opt/copilot/sandbox-image-marker")
_WORK = Path("/work")
_MAX_INPUT_BYTES = 512_000


def _assert_sandbox() -> None:
    if (not _MARKER.is_file() or os.environ.get("APPSEC_SANDBOX") != "1"
            or os.geteuid() != 0 or os.getegid() != 0):
        raise RuntimeError("sandbox_required")


def _environment() -> dict[str, str]:
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/work/home",
        "XDG_CACHE_HOME": "/work/cache",
        "TMPDIR": "/tmp",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "APPSEC_SANDBOX": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }


def _harden_parent() -> None:
    # Generated children use the same unprivileged UID. Prevent /proc memory/fd
    # access and ptrace to this trusted parent before spawning any child.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if ctypes.CDLL(None).prctl(4, 0, 0, 0, 0) != 0:
        raise RuntimeError("parent_hardening_failed")
    os.environ.clear()
    os.environ.update(_environment())
    for name in ("home", "cache", "tmp", "tests"):
        (_WORK / name).mkdir(mode=0o700, exist_ok=True)


def _request(path: Path) -> tuple[list[str], Finding, ValidatedPatch, str]:
    if path != Path("/inputs/request.json") or path.stat().st_size > _MAX_INPUT_BYTES:
        raise ValueError("invalid_request")
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"changed_files", "finding", "patch", "trace_id"}:
        raise ValueError("invalid_request")
    files = data["changed_files"]
    if not isinstance(files, list) or not all(isinstance(file, str) for file in files):
        raise ValueError("invalid_request")
    trace_id = data["trace_id"]
    if not isinstance(trace_id, str) or not 1 <= len(trace_id) <= 128:
        raise ValueError("invalid_request")
    return files, Finding.model_validate(data["finding"]), ValidatedPatch.model_validate(data["patch"]), trace_id


def _prepare(snapshot: Path, changed_files: list[str], patch: ValidatedPatch, mode: str) -> Path:
    _assert_sandbox()
    if snapshot != Path("/snapshot"):
        raise ValueError("invalid_snapshot")
    selected = validate_changed_files(snapshot, changed_files)
    target_file = patch.proposal.target_file
    if target_file not in selected:
        raise ValueError("target_not_changed")
    source = _WORK / "source"
    source.mkdir(mode=0o755)
    for file in selected:
        target = source / file
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        shutil.copyfile(snapshot / file, target, follow_symlinks=False)
        if target.is_symlink():
            raise ValueError("snapshot_changed")
        target.chmod(0o444)
    target = source / target_file
    original = target.read_bytes()
    if hashlib.sha256(original).hexdigest() != patch.base_sha256:
        raise ValueError("snapshot_hash_mismatch")
    if mode in {"candidate", "rescan"}:
        candidate = apply_edits(original.decode("utf-8", errors="strict"), patch.proposal)
        candidate_bytes = candidate.encode("utf-8")
        if hashlib.sha256(candidate_bytes).hexdigest() != patch.candidate_sha256:
            raise ValueError("candidate_hash_mismatch")
        target.chmod(0o600)
        target.write_bytes(candidate_bytes)
        target.chmod(0o444)
    source.chmod(0o755)
    for directory in source.rglob("*"):
        if directory.is_dir():
            directory.chmod(0o755)
    return source


def _test_error(code: str, start: float, exit_code: int = 2) -> TestRun:
    return TestRun(
        status="error", exit_code=exit_code, tests_run=0, failures=0, errors=0,
        skipped=0, duration_ms=max(0.0, (time.monotonic() - start) * 1000), error_code=code,
    )


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_probe_field")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError("non_finite_probe_output")


def _python_test(source: Path, patch: ValidatedPatch) -> TestRun:
    _assert_sandbox()
    probes = _WORK / "probes"
    probes.mkdir(mode=0o755, exist_ok=True)
    probes.chmod(0o755)

    def probe(function: str, args: list, kwargs: dict) -> dict:
        request = probes / f"probe-{uuid.uuid4().hex}.json"
        request.write_text(json.dumps({
            "target_file": patch.proposal.target_file,
            "function": function, "args": args, "kwargs": kwargs,
        }, allow_nan=False, separators=(",", ":")), encoding="utf-8")
        request.chmod(0o444)
        try:
            process = run_process([
                sys.executable, "-I", "-B", "/opt/copilot/app/sandbox/test_driver.py",
                "--request", str(request),
            ], cwd=_WORK, timeout_seconds=20, max_output_bytes=64_000,
                env={**_environment(), "HOME": "/tmp", "TMPDIR": "/tmp"},
                user=10002, group=10002, extra_groups=[])
            if process.returncode != 0:
                return {"kind": "error", "code": "probe_process_error"}
            envelope = json.loads(
                process.stdout, object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
            )
            if not isinstance(envelope, dict):
                return {"kind": "error", "code": "invalid_probe_output"}
            # The trusted assertion interpreter checks all exact envelope keys and
            # bounded JSON values. Child TestRun/counts are never a result format.
            return envelope
        except (ProcessExecutionError, OSError, ValueError, TypeError):
            return {"kind": "error", "code": "probe_execution_error"}
        finally:
            request.unlink(missing_ok=True)

    return run_python_assertions(
        source, patch.proposal.target_file, patch.proposal.test_code, probe=probe,
    )


def _java_test(source: Path, patch: ValidatedPatch) -> TestRun:
    _assert_sandbox()
    start = time.monotonic()
    original = (source / patch.proposal.target_file).read_text(encoding="utf-8")
    # Selecting a class is a pure parse step. No generated regression Java is
    # compiled: only the target and the immutable trusted reflection probe are.
    public_type = re.search(r"\bpublic\s+(?:(?:final|abstract)\s+)?class\s+([A-Za-z_$][\w$]*)", original)
    package = re.search(r"\bpackage\s+([\w.]+)\s*;", original)
    if public_type is None:
        return _test_error("unsupported_test_driver", start)
    target_class = (package.group(1) + "." if package else "") + public_type.group(1)
    try:
        cases = parse_java_assertions(patch.proposal.test_code, target_class)
    except JavaAssertionError:
        return _test_error("unsupported_test_driver", start)
    classes = _WORK / "classes"
    classes.mkdir(mode=0o700)
    try:
        compiled = run_process([
            "javac", "-J-Xmx256m", "-J-XX:ActiveProcessorCount=1", "--release", "17", "-encoding", "UTF-8", "-proc:none",
            "-implicit:none", "-Xmaxerrs", "10", "-Xmaxwarns", "10", "-d", str(classes),
            "-sourcepath", str(source), "-classpath", str(classes),
            str(source / patch.proposal.target_file),
            "/opt/copilot/app/sandbox/AppSecProbe.java",
        ], cwd=_WORK, timeout_seconds=30, max_output_bytes=64_000, env=_environment())
        if compiled.returncode != 0:
            return _test_error("java_compile_error", start, compiled.returncode)
        classes.chmod(0o755)
        for compiled_path in classes.rglob("*"):
            compiled_path.chmod(0o755 if compiled_path.is_dir() else 0o444)
        failures, errors = 0, 0
        for case in cases:
            process = run_process([
                "java", "-Xmx128m", "-XX:ActiveProcessorCount=1", "-XX:-UsePerfData",
                "-Djava.io.tmpdir=/tmp", "-cp", str(classes), "AppSecProbe",
                target_class, case.method, *encode_probe_arguments(case.args),
            ], cwd=_WORK, timeout_seconds=20, max_output_bytes=64_000,
                env={**_environment(), "HOME": "/tmp", "TMPDIR": "/tmp"},
                user=10002, group=10002, extra_groups=[])
            try:
                result = parse_probe_output(process.stdout, process.returncode)
            except JavaAssertionError:
                errors += 1
                continue
            if result.kind != "value":
                errors += 1
            elif not java_values_equal(result.value, case.expected):
                failures += 1
        status = "error" if errors else "failed" if failures else "passed"
        return TestRun(
            status=status, exit_code={"passed": 0, "failed": 1, "error": 2}[status],
            tests_run=len(cases), failures=failures, errors=errors, skipped=0,
            duration_ms=max(0.0, (time.monotonic() - start) * 1000),
            error_code="java_probe_error" if errors else None,
        )
    except (ProcessExecutionError, OSError, ValueError, TypeError):
        return _test_error("java_test_error", start)


def _rescan(source: Path, patch: ValidatedPatch, trace_id: str) -> SandboxScan:
    _assert_sandbox()
    # Generated tests are deliberately absent in this fresh rescan container.
    # Scope is the patched production target, not an entire repository guarantee.
    report = asyncio.run(scan_changed_files(
        source, [patch.proposal.target_file], scan_id="sandbox-rescan", trace_id=trace_id,
        timeout_seconds=90,
    ))
    statuses = {result.scanner.value: result.status.value for result in report.results}
    has_error = any(value == "error" for value in statuses.values())
    return SandboxScan(
        status="error" if has_error else "partial" if report.excluded_files else "completed",
        findings=[VerificationFinding(
            scanner=finding.scanner.value, file=finding.file, line=finding.line,
            rule_id=finding.rule_id, severity=finding.severity.value,
        ) for finding in report.findings],
        scanner_statuses=statuses,
        excluded_files=report.excluded_files,
        error_code="scanner_error" if has_error else "scan_scope_incomplete" if report.excluded_files else None,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("baseline", "candidate", "rescan"), required=True)
    parser.add_argument("--input", required=True)
    parser.add_argument("--snapshot", required=True)
    arguments = parser.parse_args()
    start = time.monotonic()
    try:
        _assert_sandbox()
        _harden_parent()
        files, finding, patch, trace_id = _request(Path(arguments.input))
        if finding.file != patch.proposal.target_file:
            raise ValueError("finding_target_mismatch")
        source = _prepare(Path(arguments.snapshot), files, patch, arguments.mode)
        if arguments.mode == "rescan":
            result: SandboxScan | TestRun = _rescan(source, patch, trace_id)
        elif patch.proposal.test_language == "python_unittest":
            result = _python_test(source, patch)
        else:
            result = _java_test(source, patch)
    except BaseException:
        # No repository strings, generated output, or exception text leave Docker.
        if arguments.mode == "rescan":
            result = SandboxScan(status="error", error_code="sandbox_worker_error")
        else:
            result = _test_error("sandbox_worker_error", start)
    sys.stdout.write(result.model_dump_json() + "\n")
    # Protocol-level success is distinct from successful tests or scanner verdicts.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
