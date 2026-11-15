"""Read-only GitHub snapshots, pinned to the pull request's immutable head.

Repository metadata and bytes are untrusted. URLs from a webhook, `download_url`,
and repository configuration are never followed or executed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_SUFFIXES = frozenset(
    {".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".php",
     ".c", ".h", ".cc", ".cpp", ".cs", ".kt", ".kts", ".scala", ".swift",
     ".rs", ".tf", ".tfvars", ".yaml", ".yml", ".json"}
)
MAX_FILES = 300
MAX_FILE_BYTES = 1_000_000
MAX_SNAPSHOT_BYTES = 10_000_000
MAX_RESPONSE_BYTES = 8_000_000
MAX_TREE_ENTRIES = 50_000


class GitHubError(RuntimeError):
    """Sanitized ingestion failure; never contains tokens or response bodies."""


@dataclass(frozen=True)
class GitHubSnapshot:
    head_sha: str
    base_sha: str
    changed_files: list[str]
    excluded_files: list[str]


def validate_repository(repository: str) -> str:
    if not _REPOSITORY.fullmatch(repository):
        raise GitHubError("Repository must have the form owner/repository")
    if any(part in {".", ".."} for part in repository.split("/")):
        raise GitHubError("Invalid repository name")
    return repository


def _sha(value: Any) -> str:
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise GitHubError("GitHub returned an invalid object SHA")
    return value


def _path(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 500:
        raise GitHubError("Invalid changed file path")
    parts = value.split("/")
    if (value.startswith("/") or "\\" in value or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or any(part in {"", ".", "..", ".git"} for part in parts)):
        raise GitHubError("Unsafe changed file path")
    return value


def _supported(path: str) -> bool:
    candidate = PurePosixPath(path)
    return (candidate.suffix.lower() in _SUFFIXES
            or candidate.name == "Dockerfile" or candidate.name.startswith("Dockerfile."))


class GitHubClient:
    """Least-privilege reader: contents:read + pull_requests:read are sufficient.

    The injected HTTP client is caller-owned; otherwise this object closes its
    own client on context-manager exit. All requests use the fixed GitHub API
    origin, reject redirects, and limit response size and request duration.
    """

    def __init__(self, token: str, client: httpx.AsyncClient | None = None) -> None:
        if not token:
            raise GitHubError("A GitHub read token is required")
        self._token = token
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=30.0, follow_redirects=False)

    async def __aenter__(self) -> GitHubClient:
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def _get(self, path: str, params: dict[str, str | int] | None = None) -> Any:
        try:
            async with self._client.stream(
                "GET", f"https://api.github.com{path}", params=params,
                headers={"Authorization": f"Bearer {self._token}",
                         "Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": "2022-11-28"},
                follow_redirects=False, timeout=30.0,
            ) as response:
                if response.status_code != 200:
                    raise GitHubError(f"GitHub API request failed (HTTP {response.status_code})")
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > MAX_RESPONSE_BYTES:
                        raise GitHubError("GitHub API response exceeds the size limit")
                return json.loads(data)
        except (httpx.HTTPError, ValueError):
            raise GitHubError("GitHub API transport or JSON failure") from None

    async def snapshot_pull_request(
        self, repository: str, pr_number: int, destination: Path,
        expected_head_sha: str | None = None,
    ) -> GitHubSnapshot:
        """Materialize only supported, regular changed files; never clone or run hooks.

        The destination must be an existing empty private directory. Symlinks,
        binary files, oversized inputs, incomplete lists/trees, and head races
        fail the scan instead of silently reducing reported coverage.
        """
        validate_repository(repository)
        if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number < 1:
            raise GitHubError("Invalid pull request number")
        if destination.is_symlink() or not destination.is_dir() or any(destination.iterdir()):
            raise GitHubError("Snapshot destination must be an empty private directory")
        if expected_head_sha is not None:
            _sha(expected_head_sha)
        prefix = f"/repos/{repository}"
        pr = await self._get(f"{prefix}/pulls/{pr_number}")
        try:
            head_sha, base_sha = _sha(pr["head"]["sha"]), _sha(pr["base"]["sha"])
            changed_count = pr["changed_files"]
        except (KeyError, TypeError):
            raise GitHubError("GitHub returned incomplete pull request metadata") from None
        if expected_head_sha is not None and head_sha != expected_head_sha:
            raise GitHubError("Pull request head changed; request a new scan")
        if (isinstance(changed_count, bool) or not isinstance(changed_count, int)
                or changed_count < 0 or changed_count > MAX_FILES):
            raise GitHubError(f"Pull request exceeds the {MAX_FILES}-file limit")

        files: list[dict[str, Any]] = []
        for page in range(1, (changed_count + 99) // 100 + 1):
            batch = await self._get(f"{prefix}/pulls/{pr_number}/files", {"per_page": 100, "page": page})
            if not isinstance(batch, list) or not all(isinstance(item, dict) for item in batch):
                raise GitHubError("GitHub returned an invalid changed file list")
            files.extend(batch)
        if len(files) != changed_count:
            raise GitHubError("Changed file list is incomplete or changed during retrieval")

        commit = await self._get(f"{prefix}/git/commits/{head_sha}")
        try:
            tree_sha = _sha(commit["tree"]["sha"])
        except (KeyError, TypeError):
            raise GitHubError("GitHub returned incomplete commit metadata") from None
        tree = await self._get(f"{prefix}/git/trees/{tree_sha}", {"recursive": 1})
        if (not isinstance(tree, dict) or tree.get("truncated") is not False
                or not isinstance(tree.get("tree"), list) or len(tree["tree"]) > MAX_TREE_ENTRIES):
            raise GitHubError("Immutable commit tree is incomplete or exceeds the limit")
        entries = {item["path"]: item for item in tree["tree"]
                   if isinstance(item, dict) and isinstance(item.get("path"), str)}
        selected: list[tuple[str, str, int]] = []
        excluded: list[str] = []
        seen: set[str] = set()
        for item in files:
            filename = _path(item.get("filename"))
            if filename in seen:
                raise GitHubError("Duplicate changed file entry")
            seen.add(filename)
            status = item.get("status")
            if status == "removed" or not _supported(filename):
                excluded.append(filename)
                continue
            if status not in {"added", "modified", "renamed", "copied", "changed"}:
                raise GitHubError("Unsupported GitHub changed file status")
            entry = entries.get(filename)
            if not entry or entry.get("type") != "blob" or entry.get("mode") not in {"100644", "100755"}:
                raise GitHubError("Changed path is missing, a symlink, or a submodule")
            blob_sha = _sha(entry.get("sha"))
            if blob_sha != _sha(item.get("sha")):
                raise GitHubError("Changed file is not bound to the requested commit")
            size = entry.get("size")
            if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_FILE_BYTES:
                raise GitHubError("Changed file exceeds the file size limit")
            selected.append((filename, blob_sha, size))
        if sum(size for _, _, size in selected) > MAX_SNAPSHOT_BYTES:
            raise GitHubError("Snapshot exceeds the total size limit")

        # Fetch and validate every byte before creating files. No partial snapshot
        # is returned on a failed API request or an invalid blob.
        contents: list[tuple[str, bytes]] = []
        for filename, blob_sha, expected_size in selected:
            blob = await self._get(f"{prefix}/git/blobs/{blob_sha}")
            try:
                if not isinstance(blob, dict):
                    raise GitHubError("GitHub returned an invalid blob")
                if blob.get("encoding") != "base64" or _sha(blob.get("sha")) != blob_sha:
                    raise GitHubError("GitHub returned an invalid blob")
                encoded = blob["content"]
                if not isinstance(encoded, str):
                    raise GitHubError("GitHub returned invalid blob content")
                data = base64.b64decode("".join(encoded.split()), validate=True)
                if len(data) != expected_size or len(data) > MAX_FILE_BYTES:
                    raise GitHubError("Downloaded file size does not match the commit tree")
                # SHA-1 is Git's object identifier, not a password/signature primitive.
                object_hash = hashlib.sha1(
                    b"blob " + str(len(data)).encode() + b"\x00" + data, usedforsecurity=False
                ).hexdigest()
                if object_hash != blob_sha:
                    raise GitHubError("Downloaded file hash does not match the commit tree")
                if b"\x00" in data:
                    raise GitHubError("Binary source files cannot be scanned")
                data.decode("utf-8")
            except (KeyError, TypeError, UnicodeDecodeError, binascii.Error):
                raise GitHubError("GitHub returned invalid or non-text blob content") from None
            contents.append((filename, data))

        current = await self._get(f"{prefix}/pulls/{pr_number}")
        try:
            if _sha(current["head"]["sha"]) != head_sha:
                raise GitHubError("Pull request head changed during retrieval; request a new scan")
        except (KeyError, TypeError):
            raise GitHubError("GitHub returned incomplete pull request metadata") from None

        for filename, data in contents:
            path = destination.joinpath(*PurePosixPath(filename).parts)
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            # The caller owns the private empty directory, with no repository
            # symlinks materialized; exclusive writes guard accidental overwrites.
            with path.open("xb") as output:
                output.write(data)
            path.chmod(0o600)
        return GitHubSnapshot(head_sha, base_sha, [name for name, _ in contents], excluded)
