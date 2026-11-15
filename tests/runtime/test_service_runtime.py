"""Service integration contracts using real schemas and the installed MCP SDK.

Network and scanner processes are replaced at their boundaries. No repository
code or generated code is executed by these tests.
"""

from datetime import UTC, datetime
from pathlib import Path
from unittest import IsolatedAsyncioTestCase, main
from unittest.mock import AsyncMock, MagicMock, patch

from app.config import Settings
from app.schemas.jobs import JobStatus, ScanJob, ScanRequest
from app.schemas.scanning import ScannerName, ScannerResult, ScannerStatus, ScanReport
from app.service import ScanService
from app.tools.github import GitHubError, GitHubSnapshot


class ServiceRuntimeTests(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.settings = Settings(
            webhook_secret="w" * 32,
            api_token="t" * 32,
            github_token="github-secret-sentinel",
            allowed_repositories=["example/demo"],
            scan_timeout_seconds=47,
        )
        now = datetime.now(UTC)
        self.job = ScanJob(
            scan_id="scan-service-test",
            trace_id="trace-service-test",
            request=ScanRequest(
                repository="example/demo", pr_number=17, head_sha="a" * 40,
            ),
            status=JobStatus.running,
            created_at=now,
            updated_at=now,
        )
        self.snapshot = GitHubSnapshot(
            head_sha="a" * 40, base_sha="b" * 40,
            changed_files=["changed.py", "unsupported.go"],
            excluded_files=["README.md", "shared.json"],
        )
        self.raw_report = ScanReport(
            scan_id=self.job.scan_id,
            trace_id=self.job.trace_id,
            changed_files=self.snapshot.changed_files,
            excluded_files=["unsupported.go", "shared.json"],
            results=[
                ScannerResult(scanner=ScannerName.semgrep, status=ScannerStatus.completed),
                ScannerResult(scanner=ScannerName.bandit, status=ScannerStatus.completed),
                ScannerResult(scanner=ScannerName.trivy, status=ScannerStatus.skipped),
            ],
        )
        self.client = MagicMock()
        self.client.snapshot_pull_request = AsyncMock(return_value=self.snapshot)
        self.factory = self.enterContext(patch("app.service.GitHubClient"))
        self.factory.return_value.__aenter__ = AsyncMock(return_value=self.client)
        self.factory.return_value.__aexit__ = AsyncMock(return_value=None)
        self.scanner = self.enterContext(patch(
            "app.service.scan_changed_files", new=AsyncMock(return_value=self.raw_report),
        ))

    async def test_preserves_and_deduplicates_both_sources_of_excluded_files(self) -> None:
        report = await ScanService(self.settings)(self.job)
        self.assertEqual(report.excluded_files, ["README.md", "shared.json", "unsupported.go"])
        self.assertEqual(report.status, "partial")
        # Merging coverage metadata must not mutate the original scanner result.
        self.assertEqual(self.raw_report.excluded_files, ["unsupported.go", "shared.json"])

    async def test_forwards_commit_identity_timeout_and_trace(self) -> None:
        await ScanService(self.settings)(self.job)
        self.factory.assert_called_once_with("github-secret-sentinel")
        arguments = self.client.snapshot_pull_request.await_args
        self.assertEqual(arguments.args[:2], ("example/demo", 17))
        self.assertEqual(arguments.kwargs, {"expected_head_sha": "a" * 40})
        destination = arguments.args[2]
        self.assertIsInstance(destination, Path)
        self.scanner.assert_awaited_once_with(
            destination, self.snapshot.changed_files, self.job.scan_id, self.job.trace_id,
            timeout_seconds=47,
        )
        self.factory.return_value.__aexit__.assert_awaited_once()

    async def test_snapshot_is_private_and_removed_after_scanning(self) -> None:
        observed: list[Path] = []

        async def scan_snapshot(root: Path, *args: object, **kwargs: object) -> ScanReport:
            observed.append(root)
            self.assertTrue(root.is_dir())
            self.assertEqual(root.stat().st_mode & 0o077, 0)
            return self.raw_report

        self.scanner.side_effect = scan_snapshot
        await ScanService(self.settings)(self.job)
        self.assertEqual(len(observed), 1)
        self.assertFalse(observed[0].exists())

    async def test_snapshot_removed_when_scanner_raises(self) -> None:
        self.scanner.side_effect = RuntimeError("scanner failure")
        with self.assertRaisesRegex(RuntimeError, "scanner failure"):
            await ScanService(self.settings)(self.job)
        destination = self.client.snapshot_pull_request.await_args.args[2]
        self.assertFalse(destination.exists())

    async def test_missing_github_token_fails_before_ingestion_or_scanning(self) -> None:
        settings = self.settings.model_copy(update={"github_token": None})
        with self.assertRaisesRegex(GitHubError, "not configured"):
            await ScanService(settings)(self.job)
        self.factory.assert_not_called()
        self.scanner.assert_not_awaited()

    async def test_ingestion_error_does_not_launch_scanners(self) -> None:
        self.client.snapshot_pull_request.side_effect = GitHubError("snapshot failed")
        with self.assertRaisesRegex(GitHubError, "snapshot failed"):
            await ScanService(self.settings)(self.job)
        self.scanner.assert_not_awaited()
        destination = self.client.snapshot_pull_request.await_args.args[2]
        self.assertFalse(destination.exists())

    async def test_service_decisions_keep_trace_and_omit_credentials(self) -> None:
        with self.assertLogs("appsec.audit", "INFO") as captured:
            await ScanService(self.settings)(self.job)
        self.assertEqual(len(captured.output), 4)
        for event in captured.output:
            self.assertIn(self.job.trace_id, event)
            self.assertIn(self.job.scan_id, event)
            self.assertNotIn("github-secret-sentinel", event)


class MCPRegistryRuntimeTests(IsolatedAsyncioTestCase):
    async def test_real_mcp_registry_exposes_only_phase_one_scanner_tools(self) -> None:
        try:
            from mcp_server.server import mcp
        except ModuleNotFoundError as error:
            if error.name == "mcp" or error.name.startswith("mcp."):
                self.skipTest("Install the optional [mcp] dependency to verify the MCP registry")
            raise
        registered = await mcp.list_tools()
        self.assertEqual(
            {tool.name for tool in registered}, {"run_semgrep", "run_bandit", "run_trivy"},
        )
        for tool in registered:
            with self.subTest(tool=tool.name):
                self.assertEqual(tool.inputSchema["required"], ["changed_files"])
                self.assertEqual(set(tool.inputSchema["properties"]), {"changed_files"})
                files = tool.inputSchema["properties"]["changed_files"]
                self.assertEqual(files["type"], "array")
                self.assertEqual(files["items"]["type"], "string")


if __name__ == "__main__":
    main()
