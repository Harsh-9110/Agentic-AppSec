"""Executable GitHub integration checks, using unittest and httpx MockTransport.

Run: python -m unittest tests.runtime.test_github_runtime -v
The same TestCase suite is collected by pytest when installed.
"""

from __future__ import annotations

import base64
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from app.tools.github import GitHubClient, GitHubError, validate_repository

HEAD = "a" * 40
BASE = "b" * 40
TREE = "c" * 40


class FakeGitHub:
    """A real HTTPX transport fixture with Git object hashes and API pagination."""

    def __init__(self, content: bytes = b"print('read only source')\n") -> None:
        self.content = content
        self.sha = hashlib.sha1(
            b"blob " + str(len(content)).encode() + b"\x00" + content,
            usedforsecurity=False,
        ).hexdigest()
        self.pr = {"head": {"sha": HEAD}, "base": {"sha": BASE}, "changed_files": 1}
        self.files = [{"filename": "src/example.py", "status": "modified", "sha": self.sha}]
        self.tree = {
            "truncated": False,
            "tree": [{"path": "src/example.py", "type": "blob", "mode": "100644",
                      "sha": self.sha, "size": len(content)}],
        }
        self.blob = {"sha": self.sha, "encoding": "base64",
                     "content": base64.b64encode(content).decode()}
        self.requests: list[httpx.Request] = []
        self.pr_reads = 0
        self.change_head = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host != "api.github.com":
            raise AssertionError("Unexpected HTTP origin")
        if request.headers["Authorization"] != "Bearer test-only-token":
            raise AssertionError("Missing authentication")
        endpoint = request.url.path
        if endpoint == "/repos/example/repo/pulls/1":
            self.pr_reads += 1
            payload = self.pr
            if self.change_head and self.pr_reads > 1:
                payload = {**self.pr, "head": {"sha": "d" * 40}}
            return httpx.Response(200, json=payload)
        if endpoint == "/repos/example/repo/pulls/1/files":
            page = int(request.url.params["page"])
            return httpx.Response(200, json=self.files[(page - 1) * 100:page * 100])
        if endpoint == f"/repos/example/repo/git/commits/{HEAD}":
            return httpx.Response(200, json={"sha": HEAD, "tree": {"sha": TREE}})
        if endpoint == f"/repos/example/repo/git/trees/{TREE}":
            return httpx.Response(200, json=self.tree)
        if endpoint == f"/repos/example/repo/git/blobs/{self.sha}":
            return httpx.Response(200, json=self.blob)
        raise AssertionError("Unexpected API endpoint")


class GitHubRuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.destination = Path(self.temporary.name) / "snapshot"
        self.destination.mkdir(mode=0o700)
        self.api = FakeGitHub()

    async def scan(self, expected_head: str | None = None):
        async with httpx.AsyncClient(transport=httpx.MockTransport(self.api)) as client:
            async with GitHubClient("test-only-token", client=client) as github:
                snapshot = await github.snapshot_pull_request(
                    "example/repo", 1, self.destination, expected_head
                )
            self.assertFalse(client.is_closed, "Injected client remains caller-owned")
            return snapshot

    def assert_no_files_written(self) -> None:
        self.assertEqual(list(self.destination.iterdir()), [])

    async def test_immutable_changed_file_snapshot_success(self) -> None:
        self.api.pr["changed_files"] = 3
        self.api.files.extend([
            {"filename": "README.md", "status": "modified"},
            {"filename": "old.py", "status": "removed"},
        ])
        # An attacker-controlled download URL is ignored.
        self.api.files[0]["raw_url"] = "https://attacker.invalid/credentials"
        snapshot = await self.scan(HEAD)
        self.assertEqual(snapshot.head_sha, HEAD)
        self.assertEqual(snapshot.base_sha, BASE)
        self.assertEqual(snapshot.changed_files, ["src/example.py"])
        self.assertEqual(snapshot.excluded_files, ["README.md", "old.py"])
        self.assertEqual((self.destination / "src/example.py").read_bytes(), self.api.content)
        self.assertTrue(all(request.method == "GET" for request in self.api.requests))
        self.assertEqual(self.api.pr_reads, 2)

    async def test_pagination_preserves_complete_file_list(self) -> None:
        self.api.pr["changed_files"] = 101
        self.api.files.extend(
            {"filename": f"notes/{index}.md", "status": "added"} for index in range(100)
        )
        snapshot = await self.scan()
        self.assertEqual(len(snapshot.excluded_files), 100)
        pages = [request.url.params["page"] for request in self.api.requests
                 if request.url.path.endswith("/files")]
        self.assertEqual(pages, ["1", "2"])

    async def test_unsafe_paths_are_rejected(self) -> None:
        for path in ["../escape.py", "/absolute.py", "a/../b.py", "a\\b.py", ".git/config"]:
            with self.subTest(path=path):
                self.api = FakeGitHub()
                self.api.files[0]["filename"] = path
                with self.assertRaisesRegex(GitHubError, "Unsafe"):
                    await self.scan()
                self.assert_no_files_written()

    async def test_symlink_and_submodule_are_rejected(self) -> None:
        for mode, kind in [("120000", "blob"), ("160000", "commit")]:
            with self.subTest(mode=mode):
                self.api = FakeGitHub()
                self.api.tree["tree"][0].update(mode=mode, type=kind)
                with self.assertRaisesRegex(GitHubError, "symlink"):
                    await self.scan()
                self.assert_no_files_written()

    async def test_blob_hash_is_verified(self) -> None:
        self.api.blob["content"] = base64.b64encode(b"X" * len(self.api.content)).decode()
        with self.assertRaisesRegex(GitHubError, "hash does not match"):
            await self.scan()
        self.assert_no_files_written()

    async def test_changed_blob_must_match_head_tree(self) -> None:
        self.api.files[0]["sha"] = "d" * 40
        with self.assertRaisesRegex(GitHubError, "not bound"):
            await self.scan()
        self.assert_no_files_written()

    async def test_stale_head_is_rejected(self) -> None:
        with self.assertRaisesRegex(GitHubError, "head changed"):
            await self.scan("d" * 40)
        self.assert_no_files_written()

    async def test_head_race_does_not_write_partial_snapshot(self) -> None:
        self.api.change_head = True
        with self.assertRaisesRegex(GitHubError, "head changed during"):
            await self.scan(HEAD)
        self.assert_no_files_written()

    async def test_truncated_commit_tree_is_rejected(self) -> None:
        self.api.tree["truncated"] = True
        with self.assertRaisesRegex(GitHubError, "incomplete"):
            await self.scan()
        self.assert_no_files_written()

    async def test_incomplete_changed_file_list_is_rejected(self) -> None:
        self.api.pr["changed_files"] = 2
        with self.assertRaisesRegex(GitHubError, "incomplete"):
            await self.scan()
        self.assert_no_files_written()

    async def test_oversized_file_is_rejected_before_blob_request(self) -> None:
        self.api.tree["tree"][0]["size"] = 1_000_001
        with self.assertRaisesRegex(GitHubError, "size limit"):
            await self.scan()
        self.assertFalse(any("/git/blobs/" in r.url.path for r in self.api.requests))
        self.assert_no_files_written()

    async def test_binary_source_is_rejected(self) -> None:
        self.api = FakeGitHub(b"print('text')\x00")
        with self.assertRaisesRegex(GitHubError, "Binary source"):
            await self.scan()
        self.assert_no_files_written()

    async def test_unauthorized_and_redirect_responses_are_sanitized(self) -> None:
        for status in [301, 401, 403, 429, 500]:
            with self.subTest(status=status):
                requests: list[httpx.Request] = []

                def respond(request: httpx.Request, *, _requests=requests,
                            _status=status) -> httpx.Response:
                    _requests.append(request)
                    return httpx.Response(
                        _status, headers={"Location": "https://attacker.invalid/steal"},
                        text="test-only-token sensitive body",
                    )

                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(respond), follow_redirects=True
                ) as client:
                    with self.assertRaisesRegex(GitHubError, f"HTTP {status}") as caught:
                        await GitHubClient("test-only-token", client).snapshot_pull_request(
                            "example/repo", 1, self.destination
                        )
                self.assertEqual(len(requests), 1, "Redirect must not forward the token")
                self.assertNotIn("test-only-token", str(caught.exception))
                self.assert_no_files_written()

    async def test_transport_failures_are_sanitized(self) -> None:
        def respond(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("test-only-token private details", request=request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            with self.assertRaisesRegex(GitHubError, "transport or JSON") as caught:
                await GitHubClient("test-only-token", client).snapshot_pull_request(
                    "example/repo", 1, self.destination
                )
        self.assertNotIn("test-only-token", str(caught.exception))
        self.assert_no_files_written()

    async def test_invalid_json_is_sanitized(self) -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(
            lambda _: httpx.Response(200, text="not valid json test-only-token")
        )) as client:
            with self.assertRaisesRegex(GitHubError, "transport or JSON") as caught:
                await GitHubClient("test-only-token", client).snapshot_pull_request(
                    "example/repo", 1, self.destination
                )
        self.assertNotIn("test-only-token", str(caught.exception))

    async def test_response_size_is_bounded(self) -> None:
        with patch("app.tools.github.MAX_RESPONSE_BYTES", 10):
            with self.assertRaisesRegex(GitHubError, "response exceeds"):
                await self.scan()
        self.assert_no_files_written()

    async def test_nonempty_destination_is_rejected_without_requests(self) -> None:
        (self.destination / "keep.txt").write_text("keep", encoding="utf-8")
        with self.assertRaisesRegex(GitHubError, "empty private"):
            await self.scan()
        self.assertEqual(self.api.requests, [])
        self.assertEqual((self.destination / "keep.txt").read_text(), "keep")

    def test_unsafe_repository_names_are_rejected(self) -> None:
        for repository in ["../repo", "https://example.com/repo", "owner/repo?secret=x"]:
            with self.subTest(repository=repository), self.assertRaises(GitHubError):
                validate_repository(repository)


if __name__ == "__main__":
    unittest.main()

