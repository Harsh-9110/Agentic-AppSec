"""Durable snapshot cache safety checks using files and a fake GitHub reader.

Repository bytes remain inert data throughout this suite. No scanner, target,
repository configuration, or generated patch is imported or executed.
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from app.graph.snapshots import SnapshotCache, SnapshotError
from app.schemas.jobs import ScanJob, ScanRequest
from app.tools.github import GitHubError, GitHubSnapshot

_HEAD = "a" * 40
_BASE = "b" * 40
_OTHER_HEAD = "c" * 40
_SOURCE = b"def parse(value):\n    return int(value)\n"


class FakeGitHub:
    def __init__(self) -> None:
        self.factory_calls = 0
        self.snapshot_calls = 0
        self.closed = 0
        self.failure: Exception | None = None
        self.head = _HEAD
        self.files = {"src/candidate.py": _SOURCE}
        self.excluded = ["README.md"]
        self.expectations: list[str | None] = []

    def factory(self):
        self.factory_calls += 1
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args) -> None:
        self.closed += 1

    async def snapshot_pull_request(
        self, repository: str, pr_number: int, destination: Path,
        expected_head_sha: str | None = None,
    ) -> GitHubSnapshot:
        self.snapshot_calls += 1
        self.expectations.append(expected_head_sha)
        if self.failure is not None:
            raise self.failure
        if expected_head_sha is not None and expected_head_sha != self.head:
            raise GitHubError("head changed")
        if not destination.is_dir() or any(destination.iterdir()):
            raise AssertionError("GitHub must receive a fresh empty directory")
        await asyncio.sleep(0.005)
        for relative, contents in self.files.items():
            target = destination / relative
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.write_bytes(contents)
        return GitHubSnapshot(self.head, _BASE, list(self.files), self.excluded)


class SnapshotCacheRuntimeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.data = self.root / "data"
        self.github = FakeGitHub()
        self.cache = SnapshotCache(self.data, self.github.factory)
        now = datetime.now(UTC)
        self.job = ScanJob(
            scan_id="scan-1", trace_id="trace-1", status="queued",
            request=ScanRequest(repository="example/repo", pr_number=1, head_sha=_HEAD),
            created_at=now, updated_at=now,
        )

    def cache_dir(self) -> Path:
        return self.data / "snapshots" / self.job.scan_id

    def manifest_path(self) -> Path:
        return self.cache_dir() / "manifest.json"

    async def obtain(self, **kwargs):
        return await self.cache.obtain(self.job, **kwargs)

    async def assert_invalid_cache_without_network(self) -> None:
        calls = self.github.factory_calls
        with self.assertRaises(SnapshotError):
            await self.obtain()
        self.assertEqual(self.github.factory_calls, calls)

    async def test_initial_fetch_persists_bound_private_source(self) -> None:
        snapshot = await self.obtain()
        self.assertEqual(snapshot.root, self.cache_dir() / "source")
        self.assertEqual(snapshot.head_sha, _HEAD)
        self.assertEqual(snapshot.base_sha, _BASE)
        self.assertEqual(snapshot.changed_files, ["src/candidate.py"])
        self.assertEqual(snapshot.excluded_files, ["README.md"])
        self.assertEqual((snapshot.root / "src/candidate.py").read_bytes(), _SOURCE)
        self.assertTrue(self.manifest_path().is_file())
        self.assertEqual(os.stat(self.cache_dir()).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(snapshot.root).st_mode & 0o777, 0o700)
        self.assertEqual(self.github.snapshot_calls, 1)
        self.assertEqual(self.github.closed, 1)
        self.assertEqual(self.github.expectations, [_HEAD])

    async def test_valid_cache_reuse_does_not_call_github(self) -> None:
        first = await self.obtain()
        second = await self.obtain()
        self.assertEqual(first, second)
        self.assertEqual(self.github.factory_calls, 1)
        self.assertEqual(self.github.snapshot_calls, 1)

    async def test_restart_reuses_exact_identity_without_network(self) -> None:
        first = await self.obtain()

        def forbidden_factory():
            raise AssertionError("valid durable cache must not fetch from GitHub")

        restarted = SnapshotCache(self.data, forbidden_factory)
        second = await restarted.obtain(self.job, expected_head_sha=_HEAD)
        self.assertEqual(first, second)
        self.assertEqual((second.root / "src/candidate.py").read_bytes(), _SOURCE)

    async def test_concurrent_same_job_fetches_once(self) -> None:
        snapshots = await asyncio.gather(*(self.obtain() for _ in range(8)))
        self.assertTrue(all(item == snapshots[0] for item in snapshots))
        self.assertEqual(self.github.factory_calls, 1)
        self.assertEqual(self.github.snapshot_calls, 1)

    async def test_tampered_source_hash_fails_without_refetch(self) -> None:
        snapshot = await self.obtain()
        (snapshot.root / "src/candidate.py").write_bytes(b"tampered source\n")
        await self.assert_invalid_cache_without_network()
        self.assertEqual((snapshot.root / "src/candidate.py").read_bytes(), b"tampered source\n")

    async def test_extra_unlisted_file_fails_without_refetch(self) -> None:
        snapshot = await self.obtain()
        (snapshot.root / "unlisted.py").write_bytes(b"inert extra source\n")
        await self.assert_invalid_cache_without_network()
        self.assertTrue((snapshot.root / "unlisted.py").exists())

    async def test_missing_selected_file_fails_without_refetch(self) -> None:
        snapshot = await self.obtain()
        (snapshot.root / "src/candidate.py").unlink()
        await self.assert_invalid_cache_without_network()

    async def test_selected_file_symlink_fails_without_reading_target(self) -> None:
        snapshot = await self.obtain()
        outside = self.root / "outside.txt"
        outside.write_bytes(b"outside data")
        selected = snapshot.root / "src/candidate.py"
        selected.unlink()
        selected.symlink_to(outside)
        await self.assert_invalid_cache_without_network()
        self.assertEqual(outside.read_bytes(), b"outside data")

    async def test_extra_symlink_directory_is_rejected(self) -> None:
        snapshot = await self.obtain()
        outside = self.root / "outside-directory"
        outside.mkdir()
        (snapshot.root / "linked").symlink_to(outside, target_is_directory=True)
        await self.assert_invalid_cache_without_network()
        self.assertEqual(list(outside.iterdir()), [])

    async def test_manifest_symlink_is_rejected(self) -> None:
        await self.obtain()
        original = self.manifest_path().read_bytes()
        outside = self.root / "outside-manifest.json"
        outside.write_bytes(original)
        self.manifest_path().unlink()
        self.manifest_path().symlink_to(outside)
        await self.assert_invalid_cache_without_network()
        self.assertEqual(outside.read_bytes(), original)

    async def test_incomplete_existing_cache_is_not_replaced(self) -> None:
        directory = self.cache_dir()
        directory.mkdir(mode=0o700, parents=True)
        marker = directory / "keep.txt"
        marker.write_text("foreign/incomplete bytes")
        with self.assertRaises(SnapshotError):
            await self.obtain()
        self.assertEqual(self.github.factory_calls, 0)
        self.assertEqual(marker.read_text(), "foreign/incomplete bytes")

    async def test_cache_directory_symlink_cannot_redirect_fetch(self) -> None:
        parent = self.data / "snapshots"
        parent.mkdir(parents=True, exist_ok=True)
        outside = self.root / "outside-cache"
        outside.mkdir()
        self.cache_dir().symlink_to(outside, target_is_directory=True)
        with self.assertRaises(SnapshotError):
            await self.obtain()
        self.assertEqual(self.github.factory_calls, 0)
        self.assertEqual(list(outside.iterdir()), [])

    async def test_source_directory_symlink_is_rejected(self) -> None:
        snapshot = await self.obtain()
        selected = snapshot.root / "src/candidate.py"
        selected.unlink()
        (snapshot.root / "src").rmdir()
        snapshot.root.rmdir()
        outside = self.root / "outside-source"
        outside.mkdir()
        snapshot.root.symlink_to(outside, target_is_directory=True)
        await self.assert_invalid_cache_without_network()
        self.assertEqual(list(outside.iterdir()), [])

    async def test_expected_head_mismatch_never_fetches_a_new_head(self) -> None:
        await self.obtain()
        calls = self.github.factory_calls
        with self.assertRaises(SnapshotError):
            await self.obtain(expected_head_sha=_OTHER_HEAD)
        self.assertEqual(self.github.factory_calls, calls)
        self.assertEqual((self.cache_dir() / "source/src/candidate.py").read_bytes(), _SOURCE)

    async def test_job_head_mismatch_does_not_rebind_existing_cache(self) -> None:
        await self.obtain()
        request = self.job.request.model_copy(update={"head_sha": _OTHER_HEAD})
        different = self.job.model_copy(update={"request": request})
        with self.assertRaises(SnapshotError):
            await self.cache.obtain(different)
        self.assertEqual(self.github.factory_calls, 1)

    async def test_identity_mismatches_are_rejected(self) -> None:
        await self.obtain()
        variants = (
            self.job.model_copy(update={"trace_id": "different-trace"}),
            self.job.model_copy(update={"request": self.job.request.model_copy(update={"repository": "other/repo"})}),
            self.job.model_copy(update={"request": self.job.request.model_copy(update={"pr_number": 2})}),
        )
        for job in variants:
            with self.subTest(job=job.model_dump(mode="json")), self.assertRaises(SnapshotError):
                await self.cache.obtain(job)
        self.assertEqual(self.github.factory_calls, 1)

    async def test_manifest_invalid_json_or_oversize_is_rejected(self) -> None:
        await self.obtain()
        for contents in (b"not json", b"x" * 1_000_001):
            with self.subTest(size=len(contents)):
                self.manifest_path().write_bytes(contents)
                await self.assert_invalid_cache_without_network()

    async def test_deeply_nested_manifest_is_a_sanitized_snapshot_error(self) -> None:
        await self.obtain()
        self.manifest_path().write_bytes(b"[" * 10000 + b"0" + b"]" * 10000)
        await self.assert_invalid_cache_without_network()
        with self.assertRaises(SnapshotError):
            self.cache.cleanup(self.job.scan_id)

    async def test_manifest_unknown_fields_are_rejected(self) -> None:
        await self.obtain()
        metadata = json.loads(self.manifest_path().read_text())
        metadata["unexpected_field"] = "must not silently trust unknown format"
        self.manifest_path().write_text(json.dumps(metadata))
        await self.assert_invalid_cache_without_network()

    async def test_unsafe_scan_ids_do_not_touch_filesystem_or_fetch(self) -> None:
        for value in ("../outside", "/tmp/outside", "", "a/b", "a\\b", ".", "..", "scan\n1"):
            job = self.job.model_copy(update={"scan_id": value})
            with self.subTest(scan_id=repr(value)), self.assertRaises(SnapshotError):
                await self.cache.obtain(job)
        self.assertEqual(self.github.factory_calls, 0)

    async def test_failed_fetch_does_not_publish_finished_cache(self) -> None:
        self.github.failure = GitHubError("sensitive transport details")
        with self.assertRaises(SnapshotError) as caught:
            await self.obtain()
        self.assertFalse(self.cache_dir().exists())
        self.assertNotIn("sensitive", str(caught.exception))

    async def test_file_and_total_limits_reject_invalid_fake_snapshot(self) -> None:
        self.github.files = {"oversize.py": b"x" * 1_000_001}
        with self.assertRaises(SnapshotError):
            await self.obtain()
        self.assertFalse(self.cache_dir().exists())

    async def test_empty_selection_with_excluded_files_can_be_reused(self) -> None:
        self.github.files = {}
        first = await self.obtain()
        second = await self.obtain()
        self.assertEqual(first.changed_files, [])
        self.assertEqual(first.excluded_files, ["README.md"])
        self.assertEqual(first, second)
        self.assertEqual(self.github.factory_calls, 1)

    async def test_changed_file_count_limit_is_enforced(self) -> None:
        self.github.files = {f"file_{index}.py": b"" for index in range(301)}
        with self.assertRaises(SnapshotError):
            await self.obtain()
        self.assertFalse(self.cache_dir().exists())

    async def test_total_snapshot_byte_limit_is_enforced(self) -> None:
        self.github.files = {f"file_{index}.py": b"x" * 1_000_000 for index in range(11)}
        with self.assertRaises(SnapshotError):
            await self.obtain()
        self.assertFalse(self.cache_dir().exists())

    async def test_snapshot_parent_symlink_cannot_redirect_fetch(self) -> None:
        parent = self.data / "snapshots"
        self.data.mkdir(parents=True, exist_ok=True)
        if parent.exists():
            parent.rmdir()
        outside = self.root / "outside-snapshot-parent"
        outside.mkdir()
        parent.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(SnapshotError):
            await self.obtain()
        self.assertEqual(self.github.factory_calls, 0)
        self.assertEqual(list(outside.iterdir()), [])

    async def test_cleanup_removes_only_known_cache_and_preserves_other_data(self) -> None:
        await self.obtain()
        unrelated = self.data / "important.txt"
        unrelated.write_text("keep")
        sibling = self.data / "snapshots" / "unrelated-directory"
        sibling.mkdir()
        (sibling / "keep.txt").write_text("keep sibling")
        self.cache.cleanup(self.job.scan_id)
        self.assertFalse(self.cache_dir().exists())
        self.assertEqual(unrelated.read_text(), "keep")
        self.assertEqual((sibling / "keep.txt").read_text(), "keep sibling")

    async def test_cleanup_refuses_foreign_or_symlink_directory(self) -> None:
        parent = self.data / "snapshots"
        parent.mkdir(parents=True, exist_ok=True)
        foreign = parent / "foreign-cache"
        foreign.mkdir()
        marker = foreign / "keep.txt"
        marker.write_text("foreign data")
        with self.assertRaises(SnapshotError):
            self.cache.cleanup("foreign-cache")
        self.assertEqual(marker.read_text(), "foreign data")
        outside = self.root / "outside-cleanup"
        outside.mkdir()
        outside_marker = outside / "keep.txt"
        outside_marker.write_text("outside")
        (parent / "linked-cache").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(SnapshotError):
            self.cache.cleanup("linked-cache")
        self.assertEqual(outside_marker.read_text(), "outside")

    def test_cleanup_absent_is_idempotent_and_unsafe_scope_is_rejected(self) -> None:
        self.cache.cleanup("not-created")
        for scan_id in ("../data", "/", "", "a/b", ".."):
            with self.subTest(scan_id=scan_id), self.assertRaises(SnapshotError):
                self.cache.cleanup(scan_id)


if __name__ == "__main__":
    unittest.main()
