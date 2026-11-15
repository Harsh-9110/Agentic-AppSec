"""Dependency-free regression tests runnable with stdlib unittest.

These execute the real process/path safety code. Scanner CLI reports are
contract fixtures because scanner binaries are not required for unit tests.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from app.tools import scanners
from app.tools.paths import UnsafePathError, validate_changed_files
from app.tools.process import ProcessExecutionError, ProcessResult, run_process


class ProcessRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_process_returns_output_and_exit_code(self) -> None:
        result = run_process(
            [sys.executable, "-c", "import sys; print('safe'); print('err', file=sys.stderr)"],
            cwd=self.root,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "safe")
        self.assertEqual(result.stderr.strip(), "err")

    def test_shell_metacharacters_are_literal_arguments(self) -> None:
        marker = self.root / "shell-marker"
        malicious = f"$(touch {marker}); echo shell"
        result = run_process(
            [sys.executable, "-c", "import sys; print(sys.argv[1])", malicious],
            cwd=self.root,
        )
        self.assertEqual(result.stdout.strip(), malicious)
        self.assertFalse(marker.exists())

    def test_inherited_secrets_are_not_visible(self) -> None:
        with patch.dict(os.environ, {"APPSEC_SECRET_TEST": "never-inherit"}):
            result = run_process(
                [sys.executable, "-c", "import os; print(os.environ.get('APPSEC_SECRET_TEST'))"],
                cwd=self.root,
            )
        self.assertEqual(result.stdout.strip(), "None")

    def test_timeout_is_bounded(self) -> None:
        start = time.monotonic()
        with self.assertRaisesRegex(ProcessExecutionError, "timeout"):
            run_process(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                cwd=self.root,
                timeout_seconds=0.15,
            )
        self.assertLess(time.monotonic() - start, 3)

    def test_output_limit_is_enforced(self) -> None:
        with self.assertRaisesRegex(ProcessExecutionError, "output limit"):
            run_process(
                [sys.executable, "-c", "import os; os.write(1, b'x'*100000)"],
                cwd=self.root,
                max_output_bytes=1000,
            )

    def test_timeout_kills_descendant_processes(self) -> None:
        marker = self.root / "child-survived"
        program = (
            "import os,time,pathlib; "
            "child=os.fork(); "
            f"time.sleep(0.7 if child==0 else 10); pathlib.Path({str(marker)!r}).touch()"
        )
        with self.assertRaisesRegex(ProcessExecutionError, "timeout"):
            run_process([sys.executable, "-c", program], cwd=self.root, timeout_seconds=0.1)
        time.sleep(0.8)
        self.assertFalse(marker.exists(), "timed-out child must not survive its scanner group")

    def test_missing_executable_is_explicit_error(self) -> None:
        with self.assertRaisesRegex(ProcessExecutionError, "could not be started"):
            run_process([str(self.root / "does-not-exist")], cwd=self.root)


class ScannerPathRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "changed.py").write_text("eval(user_input)\n", encoding="utf-8")
        (self.root / "other.py").write_text("pass\n", encoding="utf-8")

    def test_selection_deduplicates_and_preserves_order(self) -> None:
        self.assertEqual(
            validate_changed_files(self.root, ["changed.py", "changed.py", "other.py"]),
            ["changed.py", "other.py"],
        )

    def test_noncanonical_paths_are_rejected(self) -> None:
        bad_paths = [
            "../changed.py", "/etc/passwd", "./changed.py", "a/../changed.py",
            "a//changed.py", "a\\changed.py", "-option.py", "changed.py\x00", "", "a\nb.py",
        ]
        for bad in bad_paths:
            with self.subTest(path=repr(bad)), self.assertRaises(UnsafePathError):
                validate_changed_files(self.root, [bad])

    def test_symlink_files_and_directories_are_rejected(self) -> None:
        (self.root / "link.py").symlink_to(self.root / "changed.py")
        (self.root / "linked-dir").symlink_to(self.root, target_is_directory=True)
        for target in ("link.py", "linked-dir/changed.py"):
            with self.subTest(target=target), self.assertRaises(UnsafePathError):
                validate_changed_files(self.root, [target])

    def test_missing_files_and_directories_are_rejected(self) -> None:
        (self.root / "directory.py").mkdir()
        for target in ("missing.py", "directory.py"):
            with self.subTest(target=target), self.assertRaises(UnsafePathError):
                validate_changed_files(self.root, [target])

    def test_count_and_size_limits_are_enforced(self) -> None:
        with self.assertRaises(UnsafePathError):
            validate_changed_files(self.root, ["changed.py", "other.py"], max_files=1)
        with self.assertRaises(UnsafePathError):
            validate_changed_files(self.root, ["changed.py"], max_file_bytes=1)
        with self.assertRaises(UnsafePathError):
            validate_changed_files(self.root, ["changed.py", "other.py"], max_total_bytes=18)


class ScannerRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "changed.py").write_text("import os\neval(user_input)\n", encoding="utf-8")
        (self.root / "unchanged.py").write_text("eval(secret)\n", encoding="utf-8")
        (self.root / "Dockerfile").write_text("FROM alpine:3.20\nUSER root\n", encoding="utf-8")
        (self.root / "main.go").write_text("package main\n", encoding="utf-8")
        (self.root / "main.tf").write_text(
            'module "remote" { source="https://example.com/repo" }\n', encoding="utf-8"
        )

    @staticmethod
    def semgrep_report(path: str = "changed.py") -> str:
        return json.dumps({
            "results": [{
                "path": path,
                "check_id": "appsec.python.eval",
                "start": {"line": 2},
                "end": {"line": 2},
                "extra": {
                    "severity": "ERROR",
                    "message": "dynamic execution",
                    "metadata": {"cwe": ["CWE-95: Dynamic evaluation", "CWE-95"]},
                },
            }],
            "errors": [],
        })

    def test_semgrep_normalization_and_stable_finding_id(self) -> None:
        finding = scanners.parse_semgrep(self.semgrep_report(), self.root, ["changed.py"])[0]
        self.assertEqual(finding.file, "changed.py")
        self.assertEqual(finding.line, 2)
        self.assertEqual(finding.cwe, ["CWE-95"])
        self.assertEqual(finding.severity.value, "high")
        self.assertEqual(finding.snippet, "eval(user_input)")
        second = scanners.parse_semgrep(self.semgrep_report(), self.root, ["changed.py"])[0]
        self.assertEqual(finding.id, second.id)

    def test_semgrep_output_is_exact_filtered_to_changed_paths(self) -> None:
        for target in ("unchanged.py", "../changed.py", "/outside/changed.py", "changed.py.bak"):
            with self.subTest(target=target):
                self.assertEqual(
                    scanners.parse_semgrep(self.semgrep_report(target), self.root, ["changed.py"]),
                    [],
                )
        absolute = str(self.root / "changed.py")
        self.assertEqual(
            len(scanners.parse_semgrep(self.semgrep_report(absolute), self.root, ["changed.py"])),
            1,
        )

    def test_bandit_schema_normalization(self) -> None:
        report = json.dumps({
            "results": [{
                "filename": str(self.root / "changed.py"), "test_id": "B307",
                "line_number": 2, "line_range": [2], "issue_severity": "MEDIUM",
                "issue_text": "eval used", "issue_cwe": {"id": 78},
            }],
            "errors": [],
        })
        finding = scanners.parse_bandit(report, self.root, ["changed.py"])[0]
        self.assertEqual(finding.scanner.value, "bandit")
        self.assertEqual(finding.rule_id, "B307")
        self.assertEqual(finding.cwe, ["CWE-78"])
        self.assertEqual(finding.severity.value, "medium")

    def test_trivy_schema_normalization(self) -> None:
        report = json.dumps({
            "SchemaVersion": 2,
            "Results": [{"Target": "Dockerfile", "Misconfigurations": [{
                "ID": "DS002", "Severity": "HIGH", "Message": "Use non-root user",
                "CauseMetadata": {"StartLine": 2, "EndLine": 2},
            }]}],
        })
        finding = scanners.parse_trivy(report, self.root, ["Dockerfile"])[0]
        self.assertEqual(finding.scanner.value, "trivy")
        self.assertEqual(finding.file, "Dockerfile")
        self.assertEqual(finding.line, 2)
        self.assertEqual(finding.cwe, [])

    def test_scanner_parse_errors_are_never_clean(self) -> None:
        cases = [
            (scanners.parse_semgrep, "bad json"),
            (scanners.parse_semgrep, "[]"),
            (scanners.parse_semgrep, "{}"),
            (scanners.parse_semgrep, '{"results":[],"errors":[{"type":"ParseError"}]}'),
            (scanners.parse_bandit, '{"results":[],"errors":[{"reason":"syntax error"}]}'),
            (scanners.parse_trivy, "{}"),
        ]
        for parser, raw in cases:
            with self.subTest(parser=parser.__name__, raw=raw), self.assertRaises(ValueError):
                parser(raw, self.root, ["changed.py"])

    def test_adapter_copies_only_changed_files_and_scrubs_environment(self) -> None:
        (self.root / ".semgrepignore").write_text("*\n", encoding="utf-8")
        calls = []

        def fake(
            argv: list[str], *, cwd: Path, env: dict[str, str], **kwargs: object
        ) -> ProcessResult:
            self.assertEqual(argv[:2], ["semgrep", "scan"])
            self.assertIn(str(scanners._RULES_PATH), argv)
            self.assertIn("--disable-nosem", argv)
            selected = sorted(item.name for item in (cwd / "source").iterdir())
            self.assertEqual(selected, ["changed.py"])
            self.assertNotIn("GITHUB_TOKEN", env)
            self.assertNotIn("ANTHROPIC_API_KEY", env)
            self.assertNotIn("PYTHONPATH", env)
            calls.append(argv[-1])
            return ProcessResult(0, self.semgrep_report(argv[-1]), "")

        with patch.dict(os.environ, {"GITHUB_TOKEN": "test-secret", "ANTHROPIC_API_KEY": "secret"}):
            with patch.object(scanners, "run_process", side_effect=fake):
                result = asyncio.run(scanners.run_semgrep(self.root, ["changed.py"]))
        self.assertEqual(result.status.value, "completed")
        self.assertEqual(len(result.findings), 1)
        self.assertTrue(calls)
        self.assertFalse(Path(calls[0]).exists())

    def test_bandit_targets_only_python_and_disables_nosec(self) -> None:
        def fake(argv: list[str], **kwargs: object) -> ProcessResult:
            self.assertIn("--ignore-nosec", argv)
            self.assertTrue(argv[-1].endswith("changed.py"))
            self.assertFalse(any(arg.endswith("Dockerfile") for arg in argv))
            return ProcessResult(0, '{"results":[],"errors":[]}', "")

        with patch.object(scanners, "run_process", side_effect=fake):
            result = asyncio.run(scanners.run_bandit(self.root, ["changed.py", "Dockerfile"]))
        self.assertEqual(result.status.value, "completed")

    def test_trivy_uses_trusted_config_and_disables_update_and_telemetry(self) -> None:
        def fake(argv: list[str], *, cwd: Path, **kwargs: object) -> ProcessResult:
            self.assertEqual(argv[:2], ["trivy", "config"])
            self.assertIn("--skip-check-update", argv)
            self.assertIn("--misconfig-scanners", argv)
            self.assertIn("dockerfile,kubernetes,cloudformation,azure-arm", argv)
            self.assertIn("--skip-version-check", argv)
            self.assertIn("--disable-telemetry", argv)
            self.assertNotIn("--offline-scan", argv)
            self.assertIn(str(cwd / "trusted-trivy.yaml"), argv)
            self.assertIn(str(cwd / "trusted-trivy.ignore"), argv)
            copied_files = sorted(item.name for item in (cwd / "source").iterdir())
            self.assertEqual(copied_files, ["Dockerfile"])
            return ProcessResult(0, '{"SchemaVersion":2,"Results":[]}', "")

        with patch.object(scanners, "run_process", side_effect=fake):
            result = asyncio.run(scanners.run_trivy(self.root, ["Dockerfile", "changed.py"]))
        self.assertEqual(result.status.value, "completed")

    def test_trivy_suppressions_are_neutralized_in_copy_only(self) -> None:
        original = "FROM alpine:3.20\n#trivy:ignore:DS002\n# tfsec:ignore:DS002\nUSER root\n"
        (self.root / "Dockerfile").write_text(original, encoding="utf-8")

        def fake(argv: list[str], *, cwd: Path, **kwargs: object) -> ProcessResult:
            copied = (cwd / "source" / "Dockerfile").read_text(encoding="utf-8")
            self.assertNotIn("trivy:ignore", copied)
            self.assertNotIn("tfsec:ignore", copied)
            self.assertEqual(len(original), len(copied))
            self.assertEqual(original.count("\n"), copied.count("\n"))
            return ProcessResult(0, '{"SchemaVersion":2,"Results":[]}', "")

        with patch.object(scanners, "run_process", side_effect=fake):
            result = asyncio.run(scanners.run_trivy(self.root, ["Dockerfile"]))
        self.assertEqual(result.status.value, "completed")
        self.assertEqual((self.root / "Dockerfile").read_text(encoding="utf-8"), original)

    def test_terraform_is_excluded_until_network_sandbox_exists(self) -> None:
        with patch.object(scanners, "run_process", side_effect=AssertionError("must not run")):
            report = asyncio.run(
                scanners.scan_changed_files(self.root, ["main.tf"], "scan", "trace")
            )
        self.assertEqual(report.excluded_files, ["main.tf"])
        self.assertEqual(report.status, "partial")
        self.assertTrue(all(result.status.value == "skipped" for result in report.results))

    def test_missing_binary_adapter_is_error(self) -> None:
        with patch.dict(os.environ, {"PATH": str(self.root / "no-bin")}):
            result = asyncio.run(scanners.run_semgrep(self.root, ["changed.py"]))
        self.assertEqual(result.status.value, "error")
        self.assertTrue(result.error)
        self.assertEqual(result.findings, [])

    def test_bad_output_and_exit_code_are_error_without_echoing_stderr(self) -> None:
        for code, output in ((2, "{}"), (0, "bad json"), (0, "[]")):
            with self.subTest(code=code, output=output):
                mocked = ProcessResult(code, output, "source-secret")
                with patch.object(scanners, "run_process", return_value=mocked):
                    result = asyncio.run(scanners.run_semgrep(self.root, ["changed.py"]))
                self.assertEqual(result.status.value, "error")
                self.assertNotIn("source-secret", result.error or "")

    def test_coordinator_marks_unsupported_coverage_partial(self) -> None:
        with patch.object(scanners, "run_process", side_effect=AssertionError("must not run")):
            report = asyncio.run(
                scanners.scan_changed_files(self.root, ["main.go"], "scan", "trace")
            )
        self.assertEqual(report.excluded_files, ["main.go"])
        self.assertEqual(report.status, "partial")
        self.assertTrue(all(result.status.value == "skipped" for result in report.results))

    def test_coordinator_preserves_trace_and_reports_scanner_failure(self) -> None:
        def fake(argv: list[str], **kwargs: object) -> ProcessResult:
            if argv[0] == "trivy":
                raise ProcessExecutionError("scanner failed")
            return ProcessResult(0, '{"results":[],"errors":[]}', "")

        with patch.object(scanners, "run_process", side_effect=fake):
            report = asyncio.run(scanners.scan_changed_files(
                self.root, ["changed.py", "Dockerfile"], "scan-123", "trace-123",
            ))
        self.assertEqual(report.trace_id, "trace-123")
        self.assertEqual(report.scan_id, "scan-123")
        self.assertEqual(report.status, "partial")
        self.assertEqual(
            [result.status.value for result in report.results], ["completed", "completed", "error"]
        )


if __name__ == "__main__":
    unittest.main()
