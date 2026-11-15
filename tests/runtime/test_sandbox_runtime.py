"""Sandbox orchestration contracts; untrusted code is never executed on the host.

Docker CLI output is simulated. Actual generated-test execution belongs only to
explicit integration tests against an already-built local Docker image.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from app.sandbox.docker_runner import DockerSandbox
from app.schemas.fixes import PatchProposal, ValidatedPatch
from app.schemas.scanning import Finding
from app.tools.process import ProcessExecutionError, ProcessResult

_IMAGE_ID = "sha256:" + "a" * 64
_ORIGINAL = "def parse_int(value):\n    return eval(value)\n"
_CANDIDATE = "def parse_int(value):\n    return int(value)\n"
_TEST_CODE = """import unittest
import appsec_candidate

class TestRegression(unittest.TestCase):
    def test_expression_is_rejected(self):
        with self.assertRaises(ValueError):
            appsec_candidate.parse_int("1+1")
"""
_BASELINE = {
    "status": "failed", "exit_code": 1, "tests_run": 1,
    "failures": 1, "errors": 0, "skipped": 0, "duration_ms": 1,
}
_CANDIDATE_TEST = {
    "status": "passed", "exit_code": 0, "tests_run": 1,
    "failures": 0, "errors": 0, "skipped": 0, "duration_ms": 1,
}
_RESCAN = {
    "status": "completed", "findings": [], "excluded_files": [],
    "scanner_statuses": {"semgrep": "completed", "bandit": "completed", "trivy": "skipped"},
}


def _fixture(root: Path) -> tuple[Finding, ValidatedPatch]:
    (root / "candidate.py").write_text(_ORIGINAL, encoding="utf-8")
    base_hash = hashlib.sha256(_ORIGINAL.encode()).hexdigest()
    proposal = PatchProposal(
        target_file="candidate.py", original_sha256=base_hash,
        edits=[{"old_text": "eval(value)", "new_text": "int(value)"}],
        test_language="python_unittest", test_code=_TEST_CODE,
        explanation="Reject Python expressions while preserving integer conversion.",
    )
    validated = ValidatedPatch(
        proposal=proposal, diff="--- a/candidate.py\n+++ b/candidate.py\n",
        base_sha256=base_hash, candidate_sha256=hashlib.sha256(_CANDIDATE.encode()).hexdigest(),
        changed_lines=2,
    )
    finding = Finding(
        id="finding-1", scanner="semgrep", file="candidate.py", line=2,
        rule_id="appsec.python.eval", cwe=["CWE-95"], severity="high", message="eval used",
    )
    return finding, validated


class DockerSandboxRuntimeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.finding, self.patch = _fixture(self.root)
        self.calls: list[list[str]] = []
        self.evidence = {
            "baseline": dict(_BASELINE), "candidate": dict(_CANDIDATE_TEST),
            "rescan": json.loads(json.dumps(_RESCAN)),
        }
        self.runner = DockerSandbox()

    def fake_docker(self, args: list[str], host_dir: Path, timeout_seconds: int) -> ProcessResult:
        self.calls.append(list(args))
        if args[:2] == ["image", "inspect"]:
            return ProcessResult(0, _IMAGE_ID + "\n", "")
        if args[0] == "rm":
            return ProcessResult(0, "", "")
        self.assertEqual(args[0], "run")
        self.assertEqual((host_dir / "snapshot" / "candidate.py").read_text(), _ORIGINAL)
        self.assertFalse(any("test_candidate" in item.name for item in host_dir.rglob("*")))
        manifest = json.loads((host_dir / "inputs" / "request.json").read_text())
        self.assertEqual(manifest["patch"]["proposal"]["test_code"], _TEST_CODE)
        self.assertEqual(os.stat(host_dir).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(host_dir / "snapshot").st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(host_dir / "inputs").st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(host_dir / "snapshot" / "candidate.py").st_mode & 0o777, 0o444)
        mode = args[args.index("--mode") + 1]
        return ProcessResult(0, json.dumps(self.evidence[mode]), "")

    async def verify(self):
        with patch.object(self.runner, "_invoke", side_effect=self.fake_docker):
            return await self.runner.verify(
                self.root, ["candidate.py"], self.finding, self.patch, trace_id="trace-123"
            )

    async def test_verified_requires_three_fresh_hardened_containers(self) -> None:
        result = await self.verify()
        self.assertEqual(result.status, "verified")
        self.assertEqual(result.base_sha256, self.patch.base_sha256)
        self.assertEqual(result.candidate_sha256, self.patch.candidate_sha256)
        runs = [args for args in self.calls if args[0] == "run"]
        self.assertEqual(len(runs), 3)
        self.assertEqual(len({args[args.index("--name") + 1] for args in runs}), 3)
        for args in runs:
            for key, value in {
                "--pull": "never", "--network": "none", "--cap-drop": "ALL",
                "--user": "0:0", "--pids-limit": "64", "--memory": "1g",
                "--cpus": "1", "--security-opt": "no-new-privileges:true",
            }.items():
                self.assertEqual(args[args.index(key) + 1], value)
            capabilities = [
                args[i + 1] for i, value in enumerate(args[:-1]) if value == "--cap-add"
            ]
            self.assertEqual(set(capabilities), {"SETUID", "SETGID", "KILL"})
            self.assertIn("--read-only", args)
            self.assertIn(_IMAGE_ID, args)
            self.assertNotIn(self.runner.image, args)
            mounts = [args[i + 1] for i, value in enumerate(args[:-1]) if value == "--mount"]
            self.assertEqual(len(mounts), 2)
            self.assertTrue(all(value.endswith("readonly") for value in mounts))
            self.assertFalse(any("docker.sock" in value for value in mounts))
        self.assertEqual(len([args for args in self.calls if args[0] == "rm"]), 3)
        self.assertEqual((self.root / "candidate.py").read_text(), _ORIGINAL)
        self.assertFalse((self.root / "test_candidate.py").exists())

    async def test_mount_subtrees_remain_readable_with_restrictive_host_umask(self) -> None:
        previous = os.umask(0o077)
        try:
            result = await self.verify()
        finally:
            os.umask(previous)
        self.assertEqual(result.status, "verified")

    async def test_safe_stage_decisions_are_logged_with_trace_id(self) -> None:
        with self.assertLogs("appsec.audit", level="INFO") as captured:
            result = await self.verify()
        self.assertEqual(result.status, "verified")
        events = [json.loads(line.split(":", 2)[2]) for line in captured.output]
        self.assertTrue(all(item["trace_id"] == "trace-123" for item in events))
        self.assertIn("sandbox_image_resolved", {item["event"] for item in events})
        self.assertEqual(sum(item["event"] == "sandbox_stage_finished" for item in events), 3)
        self.assertNotIn(_TEST_CODE, "\n".join(captured.output))

    async def test_baseline_must_demonstrate_assertion_failure(self) -> None:
        for baseline in (
            dict(_CANDIDATE_TEST),
            {**_BASELINE, "status": "error", "exit_code": 2, "failures": 0, "errors": 1},
            {**_BASELINE, "exit_code": 7},
        ):
            with self.subTest(baseline=baseline):
                self.calls.clear()
                self.evidence["baseline"] = baseline
                result = await self.verify()
                self.assertEqual(result.status, "rejected")
                self.assertEqual(result.error_code, "baseline_not_demonstrated")
                self.assertEqual(len([args for args in self.calls if args[0] == "run"]), 1)

    async def test_candidate_failure_or_different_test_count_is_rejected(self) -> None:
        for candidate in (dict(_BASELINE), {**_CANDIDATE_TEST, "tests_run": 2}):
            with self.subTest(candidate=candidate):
                self.evidence["candidate"] = candidate
                result = await self.verify()
                self.assertEqual(result.status, "rejected")
                self.assertEqual(result.error_code, "candidate_tests_failed")

    async def test_any_rescan_finding_rejects_even_if_original_rule_disappears(self) -> None:
        self.evidence["rescan"]["findings"] = [{
            "scanner": "bandit", "file": "candidate.py", "line": 1,
            "rule_id": "unrelated-new-rule", "severity": "high",
        }]
        result = await self.verify()
        self.assertEqual(result.status, "rejected")
        self.assertEqual(result.error_code, "findings_persist")

    async def test_scanner_errors_and_missing_python_coverage_reject(self) -> None:
        for scan in (
            {**_RESCAN, "status": "error", "error_code": "scanner_error"},
            {**_RESCAN, "excluded_files": ["candidate.py"]},
            {**_RESCAN, "scanner_statuses": {"semgrep": "completed", "bandit": "skipped", "trivy": "skipped"}},
            {**_RESCAN, "scanner_statuses": {"semgrep": "completed", "bandit": "completed"}},
        ):
            with self.subTest(scan=scan):
                self.evidence["rescan"] = scan
                result = await self.verify()
                self.assertEqual(result.status, "rejected")
                self.assertEqual(result.error_code, "rescan_incomplete")

    async def test_missing_docker_is_error_without_host_fallback(self) -> None:
        with patch.object(self.runner, "_invoke", side_effect=ProcessExecutionError("unavailable")):
            result = await self.runner.verify(
                self.root, ["candidate.py"], self.finding, self.patch, trace_id="trace"
            )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "docker_unavailable")
        self.assertEqual((self.root / "candidate.py").read_text(), _ORIGINAL)

    async def test_missing_or_invalid_image_is_refused_without_pull(self) -> None:
        for response, expected in (
            (ProcessResult(1, "", "not found"), "image_unavailable"),
            (ProcessResult(0, "mutable-tag", ""), "image_invalid"),
        ):
            with self.subTest(expected=expected):
                with patch.object(self.runner, "_invoke", return_value=response) as invoked:
                    result = await self.runner.verify(
                        self.root, ["candidate.py"], self.finding, self.patch, trace_id="trace"
                    )
                self.assertEqual(result.error_code, expected)
                self.assertEqual(invoked.call_count, 1)

    async def test_mutated_snapshot_hash_is_refused(self) -> None:
        (self.root / "candidate.py").write_text("different original\n")
        result = await self.verify()
        self.assertEqual(result.error_code, "snapshot_changed")
        self.assertFalse(any(args[0] == "run" for args in self.calls))

    async def test_paths_outside_snapshot_never_reach_container(self) -> None:
        with patch.object(self.runner, "_invoke", side_effect=self.fake_docker):
            result = await self.runner.verify(
                self.root, ["../outside.py"], self.finding, self.patch, trace_id="trace"
            )
        self.assertEqual(result.error_code, "invalid_sandbox_input")
        self.assertFalse(any(args[0] == "run" for args in self.calls))

    async def test_invalid_output_is_not_treated_as_success(self) -> None:
        original_fake = self.fake_docker

        def fake(args, host_dir, timeout):
            if args[0] == "run":
                self.calls.append(args)
                return ProcessResult(0, "malformed evidence", "secret repository bytes")
            return original_fake(args, host_dir, timeout)

        with patch.object(self.runner, "_invoke", side_effect=fake):
            result = await self.runner.verify(
                self.root, ["candidate.py"], self.finding, self.patch, trace_id="trace"
            )
        self.assertEqual(result.error_code, "invalid_worker_output")
        self.assertNotIn("secret", result.model_dump_json())
        self.assertTrue(any(args[0] == "rm" for args in self.calls))

    async def test_cli_timeout_forcibly_removes_container(self) -> None:
        original_fake = self.fake_docker

        def fake(args, host_dir, timeout):
            if args[0] == "run":
                self.calls.append(args)
                raise ProcessExecutionError("Scanner exceeded execution timeout")
            return original_fake(args, host_dir, timeout)

        with patch.object(self.runner, "_invoke", side_effect=fake):
            result = await self.runner.verify(
                self.root, ["candidate.py"], self.finding, self.patch, trace_id="trace"
            )
        self.assertEqual(result.error_code, "container_timeout")
        removals = [args for args in self.calls if args[0] == "rm"]
        self.assertEqual(len(removals), 1)
        self.assertIn("--force", removals[0])

    async def test_cancellation_waits_for_late_start_and_removes_again(self) -> None:
        started, release = threading.Event(), threading.Event()
        alive = {"container": False}
        removals = []

        def fake(args, host_dir, timeout):
            if args[:2] == ["image", "inspect"]:
                return ProcessResult(0, _IMAGE_ID, "")
            if args[0] == "run":
                started.set()
                if not release.wait(3):
                    raise ProcessExecutionError("test coordination timeout")
                alive["container"] = True  # simulates creation after first cleanup
                return ProcessResult(0, json.dumps(_BASELINE), "")
            if args[0] == "rm":
                removals.append(args)
                alive["container"] = False
                release.set()
                return ProcessResult(0, "", "")
            raise AssertionError("unexpected Docker call")

        with patch.object(self.runner, "_invoke", side_effect=fake):
            task = asyncio.create_task(self.runner.verify(
                self.root, ["candidate.py"], self.finding, self.patch, trace_id="trace"
            ))
            self.assertTrue(await asyncio.to_thread(started.wait, 3))
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertFalse(alive["container"])
        self.assertEqual(len(removals), 2)

    def test_remote_docker_engines_and_invalid_image_options_are_refused(self) -> None:
        for value in ("tcp://host:2375", "ssh://host", "unix:///socket?query"):
            with self.subTest(host=value), self.assertRaises(ValueError):
                DockerSandbox(docker_host=value)
        with self.assertRaises(ValueError):
            DockerSandbox(image="--privileged")

    def test_docker_cli_environment_is_minimal(self) -> None:
        with patch.dict(os.environ, {"GITHUB_TOKEN": "secret", "DOCKER_HOST": "tcp://evil:2375"}):
            with patch("app.sandbox.docker_runner.run_process", return_value=ProcessResult(0, "", "")) as invoked:
                self.runner._invoke(["image", "inspect", "image"], self.root, 15)
        environment = invoked.call_args.kwargs["env"]
        self.assertNotIn("GITHUB_TOKEN", environment)
        self.assertNotIn("DOCKER_HOST", environment)
        self.assertNotEqual(environment["HOME"], os.environ.get("HOME"))
        self.assertNotIn("--host", invoked.call_args.args[0])


class ProbePrivilegeRuntimeTests(unittest.TestCase):
    """Only mocked process/driver calls; no generated assertion runs on the host."""

    def test_process_helper_forwards_numeric_privilege_drop_without_spawning(self) -> None:
        from app.tools.process import run_process
        with tempfile.TemporaryDirectory() as temporary:
            with patch("app.tools.process.subprocess.Popen", side_effect=OSError("mocked")) as spawn:
                with self.assertRaises(ProcessExecutionError):
                    run_process(
                        ["trusted-placeholder"], cwd=Path(temporary), user=10002,
                        group=10002, extra_groups=[],
                    )
        self.assertEqual(spawn.call_args.kwargs["user"], 10002)
        self.assertEqual(spawn.call_args.kwargs["group"], 10002)
        self.assertEqual(spawn.call_args.kwargs["extra_groups"], [])
        self.assertFalse(spawn.call_args.kwargs["shell"])

    def test_python_probe_uses_mandatory_identity_and_readonly_request(self) -> None:
        from app.sandbox import worker
        from app.schemas.fixes import TestRun
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            _finding, validated = _fixture(work)
            source = work / "source"
            source.mkdir()

            def mock_assertions(source_arg, target_file, test_code, *, probe):
                # Driver is mocked: the untrusted assertion source is never evaluated.
                self.assertEqual(test_code, _TEST_CODE)
                value = probe("parse_int", ["7"], {})
                self.assertEqual(value, {"kind": "value", "value": 7})
                return TestRun(
                    status="passed", exit_code=0, tests_run=1,
                    failures=0, errors=0, skipped=0,
                )

            def mock_process(argv, **kwargs):
                request = Path(argv[-1])
                self.assertEqual(os.stat(request).st_mode & 0o777, 0o444)
                self.assertEqual(kwargs["user"], 10002)
                self.assertEqual(kwargs["group"], 10002)
                self.assertEqual(kwargs["extra_groups"], [])
                self.assertNotIn("GITHUB_TOKEN", kwargs["env"])
                return ProcessResult(0, '{"kind":"value","value":7}', "")

            with patch.object(worker, "_WORK", work), patch.object(worker, "_assert_sandbox"):
                with patch.object(worker, "run_python_assertions", side_effect=mock_assertions):
                    with patch.object(worker, "run_process", side_effect=mock_process):
                        result = worker._python_test(source, validated)
            self.assertEqual(result.status, "passed")
            self.assertEqual(list((work / "probes").iterdir()), [])

    def test_java_probes_drop_identity_and_never_compile_generated_tests(self) -> None:
        from app.sandbox import worker
        from app.sandbox.java_assertions import JavaCase
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            source = work / "source"
            source.mkdir()
            original = 'public class Candidate { public static String query(String id) { return id; } }'
            (source / "Candidate.java").write_text(original)
            proposal = PatchProposal(
                target_file="Candidate.java", original_sha256=hashlib.sha256(original.encode()).hexdigest(),
                edits=[{"old_text": "return id;", "new_text": 'return "?";'}],
                test_language="java_main", test_code="uninterpreted generated test artifact",
                explanation="Mock-only process privilege contract, not execution evidence.",
            )
            validated = ValidatedPatch(
                proposal=proposal, diff="placeholder diff", base_sha256=proposal.original_sha256,
                candidate_sha256="b" * 64, changed_lines=2,
            )
            calls = []

            def mock_process(argv, **kwargs):
                calls.append((argv, kwargs))
                return ProcessResult(0, '{"kind":"value","value":"?"}', "")

            # Both assertion parsing and comparison are mocked. Only trusted
            # command assembly/counter plumbing executes, never test source.
            with patch.object(worker, "_WORK", work), patch.object(worker, "_assert_sandbox"):
                with patch.object(worker, "parse_java_assertions", return_value=(JavaCase("query", ("1",), "?"),)):
                    with patch.object(worker, "java_values_equal", return_value=True):
                        with patch.object(worker, "run_process", side_effect=mock_process):
                            result = worker._java_test(source, validated)
            self.assertEqual(result.status, "passed")
            self.assertEqual(len(calls), 2)
            compile_args, _compile_options = calls[0]
            self.assertEqual(compile_args[0], "javac")
            self.assertIn("-proc:none", compile_args)
            self.assertTrue(compile_args[-1].endswith("/AppSecProbe.java"))
            self.assertFalse(any("AppSecRegressionTest.java" in arg for arg in compile_args))
            probe_args, probe_options = calls[1]
            self.assertEqual(probe_args[0], "java")
            self.assertEqual(probe_options["user"], 10002)
            self.assertEqual(probe_options["group"], 10002)
            self.assertEqual(probe_options["extra_groups"], [])
            self.assertEqual(os.stat(work / "classes").st_mode & 0o777, 0o755)


class PythonAssertionParseRuntimeTests(unittest.TestCase):
    def test_unittest_shaped_artifact_is_parsed_without_evaluating_it(self) -> None:
        from app.sandbox.python_assertions import parse_python_assertions
        plan = parse_python_assertions(_TEST_CODE)
        self.assertEqual(len(plan.tests), 1)
        self.assertEqual(plan.probe_count, 1)

    def test_side_effecting_test_ast_is_rejected_before_execution(self) -> None:
        from app.sandbox.python_assertions import UnsupportedTestDriver, parse_python_assertions
        for code in (
            "import os\nos._exit(0)",
            _TEST_CODE + "\nraise SystemExit(0)\n",
            _TEST_CODE.replace('appsec_candidate.parse_int("1+1")', 'getattr(appsec_candidate, "parse_int")("1+1")'),
        ):
            with self.subTest(code=code), self.assertRaises(UnsupportedTestDriver):
                parse_python_assertions(code)

    def test_forged_aggregate_counts_are_not_a_function_probe_envelope(self) -> None:
        from app.sandbox.python_assertions import ProbeError, validate_probe_envelope
        with self.assertRaises(ProbeError):
            validate_probe_envelope(dict(_BASELINE))


if __name__ == "__main__":
    unittest.main()
