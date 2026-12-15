"""Resource limits for a small hosted scanner process, without running binaries."""

import asyncio
import os
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch

from pydantic import ValidationError

from app.config import Settings
from app.schemas.jobs import ScanJob, ScanRequest
from app.schemas.scanning import ScannerResult, ScanReport
from app.service import ScanService
from app.tools import scanners
from app.tools.github import GitHubSnapshot
from app.tools.process import ProcessResult


def settings(**values: object) -> Settings:
    return Settings(
        webhook_secret="w" * 32, api_token="t" * 32,
        allowed_repositories=["example/demo"], **values,
    )


class HostedScannerSettingsTests(unittest.TestCase):
    def test_defaults_preserve_existing_resource_limits(self) -> None:
        configured = settings()
        self.assertEqual(configured.scanner_concurrency, 3)
        self.assertEqual(configured.semgrep_max_memory_mb, 512)

    def test_hosted_limits_are_loaded_from_environment(self) -> None:
        with patch.dict(os.environ, {
            "APPSEC_SCANNER_CONCURRENCY": "1", "APPSEC_SEMGREP_MAX_MEMORY_MB": "128",
        }):
            configured = settings()
        self.assertEqual(configured.scanner_concurrency, 1)
        self.assertEqual(configured.semgrep_max_memory_mb, 128)

    def test_invalid_limits_are_rejected_at_startup(self) -> None:
        for field, values in (
            ("scanner_concurrency", (0, 4)),
            ("semgrep_max_memory_mb", (63, 4097)),
        ):
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValidationError):
                    settings(**{field: value})


class HostedScannerRuntimeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temporary)
        (self.root / "changed.py").write_text("value = 1\n", encoding="utf-8")

    async def test_concurrency_limits_active_adapters_and_preserves_result_order(self) -> None:
        for limit in (1, 2, 3):
            with self.subTest(limit=limit):
                active = 0
                peak = 0
                reached_limit = asyncio.Event()
                release = asyncio.Event()

                def adapter(name: str, *, _limit=limit, _reached=reached_limit,
                            _release=release):
                    async def run(*args: object, **kwargs: object) -> ScannerResult:
                        nonlocal active, peak
                        active += 1
                        peak = max(peak, active)
                        if active == _limit:
                            _reached.set()
                        try:
                            await _release.wait()
                            await asyncio.sleep(0)
                            return ScannerResult(scanner=name, status="completed")
                        finally:
                            active -= 1
                    return run

                with (
                    patch.object(scanners, "run_semgrep", side_effect=adapter("semgrep")),
                    patch.object(scanners, "run_bandit", side_effect=adapter("bandit")),
                    patch.object(scanners, "run_trivy", side_effect=adapter("trivy")),
                ):
                    task = asyncio.create_task(scanners.scan_changed_files(
                        self.root, ["changed.py"], "scan", "trace", concurrency=limit,
                    ))
                    try:
                        await asyncio.wait_for(reached_limit.wait(), timeout=2)
                    finally:
                        release.set()
                    report = await asyncio.wait_for(task, timeout=2)
                self.assertEqual(peak, limit)
                self.assertEqual(active, 0)
                self.assertEqual(
                    [result.scanner.value for result in report.results],
                    ["semgrep", "bandit", "trivy"],
                )

    async def test_custom_memory_reaches_semgrep_command(self) -> None:
        commands: list[list[str]] = []

        def run(argv: list[str], **kwargs: object) -> ProcessResult:
            commands.append(argv)
            return ProcessResult(0, '{"results":[],"errors":[]}', "")

        with patch.object(scanners, "run_process", side_effect=run):
            report = await scanners.scan_changed_files(
                self.root, ["changed.py"], "scan", "trace", concurrency=1,
                semgrep_max_memory_mb=128,
            )
        semgrep_command = next(command for command in commands if command[0] == "semgrep")
        self.assertEqual(semgrep_command[semgrep_command.index("--max-memory") + 1], "128")
        self.assertEqual(report.status, "completed")

    async def test_invalid_direct_limits_fail_instead_of_waiting_forever(self) -> None:
        for values in ({"concurrency": 0}, {"concurrency": 4}, {"semgrep_max_memory_mb": 0}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                await scanners.scan_changed_files(
                    self.root, ["changed.py"], "scan", "trace", **values,
                )

    async def test_service_forwards_custom_hosted_limits(self) -> None:
        configured = settings(
            github_token="test-github-token", scanner_concurrency=1, semgrep_max_memory_mb=128,
        )
        now = datetime.now(UTC)
        job = ScanJob(
            scan_id="scan", trace_id="trace", status="running", created_at=now, updated_at=now,
            request=ScanRequest(repository="example/demo", pr_number=1),
        )
        snapshot = GitHubSnapshot(
            head_sha="a" * 40, base_sha="b" * 40,
            changed_files=["changed.py"], excluded_files=[],
        )
        report = ScanReport(scan_id="scan", trace_id="trace", changed_files=[], results=[])
        client = AsyncMock()
        client.snapshot_pull_request.return_value = snapshot
        with (
            patch("app.service.GitHubClient") as factory,
            patch("app.service.scan_changed_files", new=AsyncMock(return_value=report)) as scan,
        ):
            factory.return_value.__aenter__ = AsyncMock(return_value=client)
            factory.return_value.__aexit__ = AsyncMock(return_value=None)
            await ScanService(configured)(job)
        self.assertEqual(scan.await_args.kwargs, {
            "timeout_seconds": 120, "concurrency": 1, "semgrep_max_memory_mb": 128,
        })


if __name__ == "__main__":
    unittest.main()

