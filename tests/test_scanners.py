"""Scanner adapter contracts use captured JSON; real scanner smoke tests are separate."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from app.tools import scanners
from app.tools.process import ProcessExecutionError, ProcessResult


@pytest.fixture
def source(tmp_path: Path) -> Path:
    (tmp_path / "changed.py").write_text("import os\neval(user_input)\n", encoding="utf-8")
    (tmp_path / "unchanged.py").write_text("eval(secret)\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\nUSER root\n", encoding="utf-8")
    return tmp_path


def semgrep_report(path: str = "changed.py") -> str:
    return json.dumps({
        "results": [{
            "path": path, "check_id": "appsec.python.eval",
            "start": {"line": 2}, "end": {"line": 2},
            "extra": {"severity": "ERROR", "message": "dynamic execution", "metadata": {
                "cwe": ["CWE-95: Improper Neutralization", "CWE-95"]
            }},
        }],
        "errors": [],
    })


def test_semgrep_normalizes_and_reads_bounded_source(source: Path) -> None:
    result = scanners.parse_semgrep(semgrep_report(), source, ["changed.py"])
    assert len(result) == 1
    assert result[0].scanner.value == "semgrep"
    assert result[0].severity.value == "high"
    assert result[0].cwe == ["CWE-95"]
    assert result[0].line == 2
    assert result[0].snippet == "eval(user_input)"
    assert result[0].id == scanners.parse_semgrep(semgrep_report(), source, ["changed.py"])[0].id


def test_scanner_findings_are_exact_filtered(source: Path) -> None:
    for path in ("unchanged.py", "../changed.py", "/outside/changed.py", "changed.py.bak"):
        assert scanners.parse_semgrep(semgrep_report(path), source, ["changed.py"]) == []
    report = semgrep_report(str(source / "changed.py"))
    assert len(scanners.parse_semgrep(report, source, ["changed.py"])) == 1


def test_bandit_normalization(source: Path) -> None:
    report = json.dumps({"results": [{
        "filename": str(source / "changed.py"), "test_id": "B307", "line_number": 2,
        "line_range": [2], "issue_severity": "MEDIUM", "issue_text": "eval used",
        "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
    }], "errors": []})
    finding = scanners.parse_bandit(report, source, ["changed.py"])[0]
    assert finding.cwe == ["CWE-78"]
    assert finding.severity.value == "medium"
    assert finding.rule_id == "B307"


def test_trivy_config_normalization(source: Path) -> None:
    report = json.dumps({"SchemaVersion": 2, "Results": [{
        "Target": "Dockerfile", "Class": "config", "Misconfigurations": [{
            "ID": "DS002", "Severity": "HIGH", "Message": "Use a non-root user",
            "CauseMetadata": {"StartLine": 2, "EndLine": 2},
        }],
    }]})
    finding = scanners.parse_trivy(report, source, ["Dockerfile"])[0]
    assert finding.scanner.value == "trivy"
    assert finding.file == "Dockerfile"
    assert finding.line == 2
    assert finding.cwe == []


def test_trivy_empty_schema_report(source: Path) -> None:
    report = json.dumps({"SchemaVersion": 2, "ArtifactName": "source"})
    assert scanners.parse_trivy(report, source, ["Dockerfile"]) == []


@pytest.mark.parametrize(
    "raw", ["not json", "[]", "{}", '{"results":{}}',
            '{"results":[],"errors":[{"type":"ParseError"}]}'],
)
def test_semgrep_rejects_bad_or_incomplete_reports(source: Path, raw: str) -> None:
    with pytest.raises(ValueError):
        scanners.parse_semgrep(raw, source, ["changed.py"])


def test_invalid_line_fails_instead_of_inventing_location(source: Path) -> None:
    report = json.loads(semgrep_report())
    report["results"][0]["start"]["line"] = 0
    with pytest.raises(ValueError):
        scanners.parse_semgrep(json.dumps(report), source, ["changed.py"])


def test_bandit_errors_fail_closed(source: Path) -> None:
    with pytest.raises(ValueError):
        scanners.parse_bandit(
            '{"results":[],"errors":[{"reason":"syntax error"}]}', source, ["changed.py"]
        )


def test_trivy_malformed_report_fails_closed(source: Path) -> None:
    with pytest.raises(ValueError):
        scanners.parse_trivy("{}", source, ["Dockerfile"])


def test_semgrep_copies_only_selected_files_and_uses_trusted_policy(
    source: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (source / ".semgrepignore").write_text("*\n", encoding="utf-8")
    seen = []

    def fake_process(
        argv: list[str], *, cwd: Path, timeout_seconds: int, env: dict[str, str]
    ) -> ProcessResult:
        assert argv[0:2] == ["semgrep", "scan"]
        assert str(scanners._RULES_PATH) in argv
        assert "--disable-nosem" in argv
        snapshot = cwd / "source"
        assert sorted(file.name for file in snapshot.iterdir()) == ["changed.py"]
        assert not (snapshot / ".semgrepignore").exists()
        assert env.get("ANTHROPIC_API_KEY") is None
        assert env.get("GITHUB_TOKEN") is None
        assert "PYTHONPATH" not in env
        seen.append(argv)
        return ProcessResult(0, semgrep_report(str(snapshot / "changed.py")), "")

    monkeypatch.setenv("ANTHROPIC_API_KEY", "should-not-leak")
    monkeypatch.setenv("GITHUB_TOKEN", "should-not-leak")
    monkeypatch.setattr(scanners, "run_process", fake_process)
    result = asyncio.run(scanners.run_semgrep(source, ["changed.py"]))
    assert result.status.value == "completed"
    assert len(result.findings) == 1
    assert seen
    assert not Path(seen[0][-1]).exists()  # temporary source is cleaned


def test_bandit_python_only_and_ignore_suppressions(
    source: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake(argv: list[str], **kwargs: object) -> ProcessResult:
        assert "--ignore-nosec" in argv
        assert argv[-1].endswith("changed.py")
        assert not any(arg.endswith("Dockerfile") for arg in argv)
        return ProcessResult(0, '{"results":[],"errors":[]}', "")

    monkeypatch.setattr(scanners, "run_process", fake)
    result = asyncio.run(scanners.run_bandit(source, ["changed.py", "Dockerfile"]))
    assert result.status.value == "completed"


def test_trivy_uses_offline_config_and_changed_iac_only(
    source: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake(argv: list[str], *, cwd: Path, **kwargs: object) -> ProcessResult:
        assert argv[:2] == ["trivy", "config"]
        assert "--offline-scan" not in argv  # not a valid Trivy config flag
        assert "--skip-check-update" in argv
        assert "dockerfile,kubernetes,cloudformation,azure-arm" in argv
        assert "--disable-telemetry" in argv
        assert "--skip-version-check" in argv
        assert str(cwd / "trusted-trivy.yaml") in argv
        assert str(cwd / "trusted-trivy.ignore") in argv
        assert sorted(file.name for file in (cwd / "source").iterdir()) == ["Dockerfile"]
        return ProcessResult(0, '{"SchemaVersion":2,"Results":[]}', "")

    monkeypatch.setattr(scanners, "run_process", fake)
    result = asyncio.run(scanners.run_trivy(source, ["Dockerfile", "changed.py"]))
    assert result.status.value == "completed"


def test_unsupported_files_explicitly_skipped(
    source: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def must_not_run(*args: object, **kwargs: object) -> None:
        raise AssertionError("scanner should not run without supported targets")

    monkeypatch.setattr(scanners, "run_process", must_not_run)
    result = asyncio.run(scanners.run_bandit(source, ["Dockerfile"]))
    assert result.status.value == "skipped"


@pytest.mark.parametrize("failure", [
    ProcessExecutionError("executable not found: semgrep"),
    ProcessExecutionError("process timed out"),
    ProcessExecutionError("output exceeded limit"),
])
def test_tool_failures_are_errors(
    source: Path, monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    def fake(*args: object, **kwargs: object) -> ProcessResult:
        raise failure

    monkeypatch.setattr(scanners, "run_process", fake)
    result = asyncio.run(scanners.run_semgrep(source, ["changed.py"]))
    assert result.status.value == "error"
    assert result.error
    assert not result.findings


@pytest.mark.parametrize(
    "returncode,stdout",
    [(2, "{}"), (0, "bad json"), (1, '{"errors":[{}],"results":[]}')],
)
def test_nonzero_or_invalid_json_fails_closed(
    source: Path, monkeypatch: pytest.MonkeyPatch, returncode: int, stdout: str
) -> None:
    monkeypatch.setattr(
        scanners, "run_process",
        lambda *a, **kw: ProcessResult(returncode, stdout, "sensitive-source-content"),
    )
    result = asyncio.run(scanners.run_semgrep(source, ["changed.py"]))
    assert result.status.value == "error"
    assert "sensitive-source-content" not in (result.error or "")


def test_coordinator_validates_before_launch(source: Path) -> None:
    with pytest.raises(ValueError):
        asyncio.run(scanners.scan_changed_files(source, ["../outside.py"], "scan", "trace"))


def test_coordinator_runs_all_scanners_and_preserves_trace(
    source: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake(argv: list[str], **kwargs: object) -> ProcessResult:
        if argv[0] == "trivy":
            raise ProcessExecutionError("executable not found: trivy")
        return ProcessResult(0, '{"results":[],"errors":[]}', "")

    monkeypatch.setattr(scanners, "run_process", fake)
    report = asyncio.run(
        scanners.scan_changed_files(source, ["changed.py", "Dockerfile"], "scan-123", "trace-123")
    )
    assert report.scan_id == "scan-123"
    assert report.trace_id == "trace-123"
    assert len(report.results) == 3
    assert [result.status.value for result in report.results] == ["completed", "completed", "error"]


def test_unsupported_language_report_is_partial(source: Path) -> None:
    (source / "main.go").write_text("package main\n", encoding="utf-8")
    report = asyncio.run(scanners.scan_changed_files(source, ["main.go"], "scan", "trace"))
    assert report.excluded_files == ["main.go"]
    assert report.status == "partial"
    assert all(result.status.value == "skipped" for result in report.results)
