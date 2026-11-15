"""GitHub integration uses a fake API; no credentials or external requests."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

import httpx
import pytest

from app.tools.github import GitHubClient, GitHubError, validate_repository

HEAD = "a" * 40
BASE = "b" * 40
TREE = "c" * 40
SOURCE = b"import subprocess\nsubprocess.run('echo example', shell=True)\n"


def blob_sha(content: bytes) -> str:
    return hashlib.sha1(
        b"blob " + str(len(content)).encode() + b"\x00" + content, usedforsecurity=False
    ).hexdigest()


class FakeGitHub:
    def __init__(self) -> None:
        self.pr = {"head": {"sha": HEAD}, "base": {"sha": BASE}, "changed_files": 1}
        self.files = [{"filename": "src/example.py", "status": "modified", "sha": blob_sha(SOURCE)}]
        self.tree = {"truncated": False, "tree": [
            {"path": "src/example.py", "type": "blob", "mode": "100644",
             "sha": blob_sha(SOURCE), "size": len(SOURCE)}]}
        self.blob = {"sha": blob_sha(SOURCE), "encoding": "base64",
                     "content": base64.b64encode(SOURCE).decode()}
        self.requests: list[httpx.Request] = []
        self.reads = 0
        self.change_head = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.url.host == "api.github.com"
        assert request.headers["Authorization"] == "Bearer fake-token"
        path = request.url.path
        if path == "/repos/example/repo/pulls/1":
            self.reads += 1
            if self.change_head and self.reads > 1:
                return httpx.Response(200, json={**self.pr, "head": {"sha": "d" * 40}})
            return httpx.Response(200, json=self.pr)
        if path == "/repos/example/repo/pulls/1/files":
            page = int(request.url.params["page"])
            return httpx.Response(200, json=self.files[(page - 1) * 100:page * 100])
        if path == f"/repos/example/repo/git/commits/{HEAD}":
            return httpx.Response(200, json={"sha": HEAD, "tree": {"sha": TREE}})
        if path == f"/repos/example/repo/git/trees/{TREE}":
            assert request.url.params["recursive"] == "1"
            return httpx.Response(200, json=self.tree)
        if path == f"/repos/example/repo/git/blobs/{blob_sha(SOURCE)}":
            return httpx.Response(200, json=self.blob)
        raise AssertionError(f"Unexpected GitHub request: {request.url}")


@pytest.mark.asyncio
async def test_snapshot_is_pinned_changed_files_only(tmp_path: Path) -> None:
    api = FakeGitHub()
    api.pr["changed_files"] = 3
    api.files.extend([
        {"filename": "README.md", "status": "modified"},
        {"filename": "old.py", "status": "removed"},
    ])
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        async with GitHubClient("fake-token", client) as github:
            snapshot = await github.snapshot_pull_request("example/repo", 1, tmp_path, HEAD)
        assert not client.is_closed
    assert snapshot.head_sha == HEAD and snapshot.base_sha == BASE
    assert snapshot.changed_files == ["src/example.py"]
    assert snapshot.excluded_files == ["README.md", "old.py"]
    assert (tmp_path / "src/example.py").read_bytes() == SOURCE
    assert len(list(tmp_path.rglob("*.py"))) == 1
    assert all(request.method == "GET" for request in api.requests)


@pytest.mark.asyncio
@pytest.mark.parametrize("filename", ["../outside.py", "/absolute.py", "src/../x.py", "src\\x.py", "src/\n.py", ".git/config"])
async def test_reject_unsafe_paths(tmp_path: Path, filename: str) -> None:
    api = FakeGitHub()
    api.files[0]["filename"] = filename
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        with pytest.raises(GitHubError, match="Unsafe"):
            await GitHubClient("fake-token", client).snapshot_pull_request("example/repo", 1, tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("mode,kind", [("120000", "blob"), ("160000", "commit")])
async def test_reject_symlink_and_submodule(tmp_path: Path, mode: str, kind: str) -> None:
    api = FakeGitHub()
    api.tree["tree"][0].update(mode=mode, type=kind)
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        with pytest.raises(GitHubError, match="symlink"):
            await GitHubClient("fake-token", client).snapshot_pull_request("example/repo", 1, tmp_path)


@pytest.mark.asyncio
async def test_reject_truncated_tree(tmp_path: Path) -> None:
    api = FakeGitHub()
    api.tree["truncated"] = True
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        with pytest.raises(GitHubError, match="incomplete"):
            await GitHubClient("fake-token", client).snapshot_pull_request("example/repo", 1, tmp_path)


@pytest.mark.asyncio
@pytest.mark.parametrize("change_after", [False, True])
async def test_reject_stale_head_without_partial_files(tmp_path: Path, change_after: bool) -> None:
    api = FakeGitHub()
    api.change_head = change_after
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        with pytest.raises(GitHubError, match="head changed"):
            await GitHubClient("fake-token", client).snapshot_pull_request(
                "example/repo", 1, tmp_path, HEAD if change_after else "d" * 40)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_reject_file_not_in_head_commit(tmp_path: Path) -> None:
    api = FakeGitHub()
    api.files[0]["sha"] = "d" * 40
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        with pytest.raises(GitHubError, match="not bound"):
            await GitHubClient("fake-token", client).snapshot_pull_request("example/repo", 1, tmp_path)


@pytest.mark.asyncio
async def test_reject_oversize_file_before_downloading(tmp_path: Path) -> None:
    api = FakeGitHub()
    api.tree["tree"][0]["size"] = 1_000_001
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        with pytest.raises(GitHubError, match="size limit"):
            await GitHubClient("fake-token", client).snapshot_pull_request("example/repo", 1, tmp_path)
    assert not any("/git/blobs/" in request.url.path for request in api.requests)


@pytest.mark.asyncio
async def test_reject_tampered_blob(tmp_path: Path) -> None:
    api = FakeGitHub()
    api.blob["content"] = base64.b64encode(b"X" * len(SOURCE)).decode()
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        with pytest.raises(GitHubError, match="hash does not match"):
            await GitHubClient("fake-token", client).snapshot_pull_request("example/repo", 1, tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
async def test_file_pagination_is_complete(tmp_path: Path) -> None:
    api = FakeGitHub()
    api.files.extend({"filename": f"notes/{index}.md", "status": "added"} for index in range(100))
    api.pr["changed_files"] = 101
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        snapshot = await GitHubClient("fake-token", client).snapshot_pull_request("example/repo", 1, tmp_path)
    assert len(snapshot.excluded_files) == 100
    assert [request.url.params.get("page") for request in api.requests if request.url.path.endswith("/files")] == ["1", "2"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [301, 403, 404, 429, 500])
async def test_http_errors_are_sanitized_and_redirects_not_followed(tmp_path: Path, status: int) -> None:
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(status, headers={"Location": "https://evil.example/steal"},
                              text="fake-token sensitive response")

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond), follow_redirects=True) as client:
        with pytest.raises(GitHubError, match=f"HTTP {status}") as error:
            await GitHubClient("fake-token", client).snapshot_pull_request("example/repo", 1, tmp_path)
    assert "fake-token" not in str(error.value)
    assert len(requests) == 1


@pytest.mark.parametrize("repository", ["https://evil.example/x", "../repo", "owner/../repo", "owner/repo?token=x", "owner/repo\n"])
def test_invalid_repositories(repository: str) -> None:
    with pytest.raises(GitHubError):
        validate_repository(repository)


@pytest.mark.asyncio
async def test_nonempty_destination_rejected(tmp_path: Path) -> None:
    (tmp_path / "existing.txt").write_text("preserve")
    api = FakeGitHub()
    async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
        with pytest.raises(GitHubError, match="empty private"):
            await GitHubClient("fake-token", client).snapshot_pull_request("example/repo", 1, tmp_path)
    assert api.requests == []
