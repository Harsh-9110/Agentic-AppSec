"""Parse-only scanner adapters over bounded, changed-file-only snapshots.

Repository content is never imported, executed, or used as scanner configuration.
The scanner executables and Semgrep rules are deployment-controlled. Scanner failures
are first-class results; absence of a tool must never be reported as a clean scan.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.schemas.scanning import (
    Finding,
    ScannerName,
    ScannerResult,
    ScannerStatus,
    ScanReport,
    Severity,
)
from app.tools.paths import UnsafePathError, validate_changed_files
from app.tools.process import ProcessExecutionError, ProcessResult, run_process

_SEMGREP_EXTENSIONS = {".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".php"}
# Terraform parsing can download referenced modules; defer it until network-isolated sandboxing.
_IAC_EXTENSIONS = {".yaml", ".yml", ".json"}
_TRIVY_SUPPRESSION = re.compile(r"((?:trivy|tfsec):)ignore", re.IGNORECASE | re.ASCII)
_RULES_PATH = Path(__file__).with_name("semgrep-rules.yml").resolve()
_MAX_TEXT = 2000


def _severity(value: Any) -> Severity:
    normalized = str(value or "unknown").lower()
    normalized = {"error": "high", "warning": "medium"}.get(normalized, normalized)
    try:
        return Severity(normalized)
    except ValueError:
        return Severity("unknown")


def _cwes(value: Any) -> list[str]:
    candidates = value if isinstance(value, list) else [value]
    result: set[str] = set()
    for candidate in candidates:
        if isinstance(candidate, dict):
            candidate = candidate.get("id")
        if isinstance(candidate, int):
            result.add(f"CWE-{candidate}")
        elif isinstance(candidate, str):
            result.update(match.upper() for match in re.findall(r"CWE-\d+", candidate, re.I))
    return sorted(result)


def _relative_target(raw_path: Any, root: Path, selected: set[str]) -> str | None:
    if not isinstance(raw_path, str):
        raise ValueError("scanner result is missing a filename")
    path = Path(raw_path)
    if path.is_absolute():
        try:
            path = path.relative_to(root)
        except ValueError:
            return None
    relative = path.as_posix()
    if relative.startswith("./"):
        relative = relative[2:]
    return relative if relative in selected else None


def _snippet(root: Path, file: str, line: int) -> str:
    try:
        lines = (root / file).read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[max(0, line - 1) : line + 2])[:_MAX_TEXT]
    except OSError:
        return ""


def _finding(
    scanner: str,
    file: str,
    line: Any,
    rule_id: Any,
    severity: Any,
    message: Any,
    cwe: Any,
    root: Path,
    end_line: Any = None,
) -> Finding:
    if not isinstance(line, int) or isinstance(line, bool) or line < 1:
        raise ValueError("scanner returned an invalid line number")
    if not isinstance(rule_id, str) or not rule_id:
        raise ValueError("scanner returned an invalid rule ID")
    if end_line is not None and (
        not isinstance(end_line, int) or isinstance(end_line, bool) or end_line < line
    ):
        raise ValueError("scanner returned an invalid end line")
    identity = f"{scanner}\0{file}\0{line}\0{rule_id}"
    return Finding(
        id=hashlib.sha256(identity.encode()).hexdigest()[:24],
        scanner=ScannerName(scanner),
        file=file,
        line=line,
        end_line=end_line,
        rule_id=rule_id,
        cwe=_cwes(cwe),
        severity=_severity(severity),
        message=str(message or "")[:_MAX_TEXT],
        snippet=_snippet(root, file, line),
    )


def _json_object(raw: str) -> dict[str, Any]:
    parsed: Any = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("scanner JSON must be an object")
    return parsed


def _object_list(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    rows = data.get(key)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"scanner JSON is missing a valid {key} array")
    return rows


def parse_semgrep(raw: str, root: Path, changed_files: list[str]) -> list[Finding]:
    data = _json_object(raw)
    if data.get("errors"):
        raise ValueError("Semgrep reported parsing or scanning errors")
    findings = []
    selected = set(changed_files)
    for row in _object_list(data, "results"):
        file = _relative_target(row.get("path"), root, selected)
        if file is None:
            continue
        extra = row.get("extra", {})
        start = row.get("start", {})
        end = row.get("end", {})
        if not isinstance(extra, dict) or not isinstance(start, dict) or not isinstance(end, dict):
            raise ValueError("invalid Semgrep result fields")
        metadata = extra.get("metadata", {})
        if not isinstance(metadata, dict):
            raise ValueError("invalid Semgrep metadata")
        findings.append(
            _finding(
                "semgrep", file, start.get("line"), row.get("check_id"),
                extra.get("severity"), extra.get("message"), metadata.get("cwe"),
                root, end.get("line"),
            )
        )
    return findings


def parse_bandit(raw: str, root: Path, changed_files: list[str]) -> list[Finding]:
    data = _json_object(raw)
    if data.get("errors"):
        raise ValueError("Bandit reported parsing or scanning errors")
    findings = []
    selected = set(changed_files)
    for row in _object_list(data, "results"):
        file = _relative_target(row.get("filename"), root, selected)
        if file is None:
            continue
        line_range = row.get("line_range") or []
        if not isinstance(line_range, list):
            raise ValueError("invalid Bandit line range")
        findings.append(
            _finding(
                "bandit", file, row.get("line_number"), row.get("test_id"),
                row.get("issue_severity"), row.get("issue_text"), row.get("issue_cwe"),
                root, max(line_range) if line_range else None,
            )
        )
    return findings


def parse_trivy(raw: str, root: Path, changed_files: list[str]) -> list[Finding]:
    data = _json_object(raw)
    # Trivy omits Results when no supported configuration was detected.
    if "Results" not in data:
        if "SchemaVersion" in data and "ArtifactName" in data:
            return []
        raise ValueError("invalid Trivy report envelope")
    findings = []
    selected = set(changed_files)
    for row in _object_list(data, "Results"):
        file = _relative_target(row.get("Target"), root, selected)
        if file is None:
            continue
        issues = row.get("Misconfigurations") or []
        if not isinstance(issues, list):
            raise ValueError("invalid Trivy misconfigurations")
        for issue in issues:
            if not isinstance(issue, dict):
                raise ValueError("invalid Trivy misconfiguration")
            cause = issue.get("CauseMetadata") or {}
            if not isinstance(cause, dict):
                raise ValueError("invalid Trivy cause metadata")
            line = cause.get("StartLine") or 1
            end_line = cause.get("EndLine") or None
            findings.append(
                _finding(
                    "trivy", file, line, issue.get("ID"), issue.get("Severity"),
                    issue.get("Message") or issue.get("Title"), issue.get("CweIDs", []),
                    root, end_line,
                )
            )
    return findings


def _safe_environment(workdir: Path) -> dict[str, str]:
    for directory in ("home", "cache", "tmp"):
        (workdir / directory).mkdir()
    return {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(workdir / "home"),
        "XDG_CACHE_HOME": str(workdir / "cache"),
        "TMPDIR": str(workdir / "tmp"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
    }


def _selected(scanner: str, changed_files: list[str]) -> list[str]:
    if scanner == "bandit":
        return [file for file in changed_files if Path(file).suffix.lower() == ".py"]
    if scanner == "semgrep":
        return [file for file in changed_files if Path(file).suffix.lower() in _SEMGREP_EXTENSIONS]
    return [
        file for file in changed_files
        if Path(file).suffix.lower() in _IAC_EXTENSIONS
        or Path(file).name == "Dockerfile"
        or Path(file).name.startswith("Dockerfile.")
    ]


def _command(
    scanner: str, snapshot: Path, selected: list[str], workdir: Path, *,
    max_memory_mb: int = 512,
) -> list[str]:
    targets = [str(snapshot / file) for file in selected]
    if scanner == "semgrep":
        return [
            "semgrep", "scan", "--config", str(_RULES_PATH), "--json", "--quiet",
            "--metrics=off", "--disable-version-check", "--disable-nosem",
            "--no-git-ignore", "--no-rewrite-rule-ids", "--jobs", "1",
            "--timeout", "20", "--max-memory", str(max_memory_mb), *targets,
        ]
    if scanner == "bandit":
        return ["bandit", "--quiet", "--format", "json", "--ignore-nosec", *targets]
    config = workdir / "trusted-trivy.yaml"
    ignore = workdir / "trusted-trivy.ignore"
    config.write_text("{}\n", encoding="utf-8")
    ignore.write_text("", encoding="utf-8")
    return [
        "trivy", "config", "--config", str(config), "--ignorefile", str(ignore),
        "--cache-dir", str(workdir / "cache"), "--skip-check-update",
        "--misconfig-scanners", "dockerfile,kubernetes,cloudformation,azure-arm",
        "--disable-telemetry", "--skip-version-check",
        "--format", "json", "--exit-code", "0", "--quiet", str(snapshot),
    ]


_PARSERS: dict[str, Callable[[str, Path, list[str]], list[Finding]]] = {
    "semgrep": parse_semgrep, "bandit": parse_bandit, "trivy": parse_trivy,
}


def _scan(
    scanner: str, root: Path, changed_files: list[str], timeout_seconds: int, *,
    max_memory_mb: int = 512,
) -> ScannerResult:
    start = time.monotonic()
    name = ScannerName(scanner)
    try:
        checked = validate_changed_files(root, changed_files)
        selected = _selected(scanner, checked)
        if not selected:
            return ScannerResult(
                scanner=name, status=ScannerStatus("skipped"),
                duration_ms=(time.monotonic() - start) * 1000,
            )
        with tempfile.TemporaryDirectory(prefix=f"appsec-{scanner}-") as temporary:
            workdir = Path(temporary)
            snapshot = workdir / "source"
            snapshot.mkdir()
            for file in selected:
                target = snapshot / file
                target.parent.mkdir(parents=True, exist_ok=True)
                # Revalidate before copying to reduce local symlink replacement exposure.
                validate_changed_files(root, [file])
                shutil.copyfile(root / file, target, follow_symlinks=False)
                if target.is_symlink():
                    raise UnsafePathError("source changed to a symlink during snapshot copy")
                if scanner == "trivy":
                    # Repository comments cannot suppress trusted policy. This changes only
                    # private parse-only copies, preserving line and character positions.
                    contents = target.read_bytes().decode("utf-8", errors="strict")
                    target.write_bytes(
                        _TRIVY_SUPPRESSION.sub(r"\1appsec", contents).encode("utf-8")
                    )
            process: ProcessResult = run_process(
                _command(scanner, snapshot, selected, workdir, max_memory_mb=max_memory_mb),
                cwd=workdir,
                timeout_seconds=timeout_seconds, env=_safe_environment(workdir),
            )
            if process.returncode not in ({0} if scanner == "trivy" else {0, 1}):
                raise ProcessExecutionError(f"{scanner} exited with code {process.returncode}")
            findings = _PARSERS[scanner](process.stdout, snapshot, selected)
            unique = {finding.id: finding for finding in findings}
            return ScannerResult(
                scanner=name, status=ScannerStatus("completed"),
                findings=sorted(unique.values(), key=lambda f: (f.file, f.line, f.rule_id)),
                duration_ms=(time.monotonic() - start) * 1000,
            )
    except (OSError, ValueError, TypeError, ProcessExecutionError) as exc:
        # Do not echo scanner stderr (which can include repository content or secrets).
        message = str(exc) if isinstance(exc, (ProcessExecutionError, UnsafePathError)) else (
            f"invalid {scanner} scan output or input ({type(exc).__name__})"
        )
        return ScannerResult(
            scanner=name, status=ScannerStatus("error"), error=message[:500],
            duration_ms=(time.monotonic() - start) * 1000,
        )


async def run_semgrep(
    root: Path, changed_files: list[str], timeout_seconds: int = 120, *,
    max_memory_mb: int = 512,
) -> ScannerResult:
    if type(max_memory_mb) is not int or not 64 <= max_memory_mb <= 4096:
        raise ValueError("Semgrep memory limit must be between 64 and 4096 MB")
    return await asyncio.to_thread(
        _scan, "semgrep", root, changed_files, timeout_seconds, max_memory_mb=max_memory_mb,
    )


async def run_bandit(
    root: Path, changed_files: list[str], timeout_seconds: int = 120
) -> ScannerResult:
    return await asyncio.to_thread(_scan, "bandit", root, changed_files, timeout_seconds)


async def run_trivy(
    root: Path, changed_files: list[str], timeout_seconds: int = 120
) -> ScannerResult:
    return await asyncio.to_thread(_scan, "trivy", root, changed_files, timeout_seconds)


async def scan_changed_files(
    root: Path, changed_files: list[str], scan_id: str, trace_id: str,
    timeout_seconds: int = 120, *, concurrency: int = 3, semgrep_max_memory_mb: int = 512,
) -> ScanReport:
    """Run isolated scanners with an optional cap on simultaneous processes.

    The Semgrep limit controls that scanner's analysis memory; it is not a hard
    cap on the entire service or other scanner processes.
    """
    if type(concurrency) is not int or not 1 <= concurrency <= 3:
        raise ValueError("Scanner concurrency must be between 1 and 3")
    if type(semgrep_max_memory_mb) is not int or not 64 <= semgrep_max_memory_mb <= 4096:
        raise ValueError("Semgrep memory limit must be between 64 and 4096 MB")
    checked = validate_changed_files(root, changed_files)
    semaphore = asyncio.Semaphore(concurrency)
    runners = {"semgrep": run_semgrep, "bandit": run_bandit, "trivy": run_trivy}

    async def run_limited(scanner: str) -> ScannerResult:
        async with semaphore:
            # Preserve the existing default adapter contract for external callers.
            options = ({"max_memory_mb": semgrep_max_memory_mb}
                       if scanner == "semgrep" and semgrep_max_memory_mb != 512 else {})
            return await runners[scanner](root, checked, timeout_seconds, **options)

    results = await asyncio.gather(*(run_limited(scanner) for scanner in runners))
    covered = set().union(*(_selected(scanner, checked) for scanner in _PARSERS))
    return ScanReport(
        scan_id=scan_id, trace_id=trace_id, changed_files=checked, results=list(results),
        excluded_files=[file for file in checked if file not in covered],
    )
