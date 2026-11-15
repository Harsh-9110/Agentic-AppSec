"""Durable, hash-checked original PR snapshots for graph checkpoint resumes.

A cache entry is published once. Existing incomplete or invalid entries are never
replaced or refreshed from another PR head. Repository files remain untrusted data;
this module only copies, hashes, and validates their bytes.
"""

from __future__ import annotations

import asyncio
import ctypes
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import weakref
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.schemas.jobs import ScanJob, ScanRequest
from app.tools.github import GitHubClient, GitHubSnapshot

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_FILES = 300
_MAX_FILE_BYTES = 1_000_000
_MAX_TOTAL_BYTES = 10_000_000
_MAX_MANIFEST_BYTES = 512_000
_LOCKS: weakref.WeakValueDictionary[tuple[str, str], asyncio.Lock] = weakref.WeakValueDictionary()


class SnapshotError(RuntimeError):
    """Sanitized, machine-readable cache failure; no source or credentials."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class CachedSnapshot:
    root: Path
    head_sha: str
    base_sha: str
    changed_files: list[str]
    excluded_files: list[str]


class _Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    version: Literal[1]
    kind: Literal["appsec_original_snapshot"]
    scan_id: str
    trace_id: str
    repository: str
    pr_number: int
    head_sha: str
    base_sha: str
    changed_files: list[str] = Field(max_length=_MAX_FILES)
    excluded_files: list[str] = Field(max_length=_MAX_FILES)
    file_sha256: dict[str, str] = Field(max_length=_MAX_FILES)


def _path(value: object) -> str:
    if (
        not isinstance(value, str) or not value or len(value) > 500
        or value.startswith(("/", "-")) or "\\" in value or ":" in value
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
        or any(part in {"", ".", "..", ".git"} for part in value.split("/"))
    ):
        raise SnapshotError("unsafe_snapshot_path")
    return value


def _file_lists(changed: object, excluded: object) -> tuple[list[str], list[str]]:
    if type(changed) is not list or type(excluded) is not list:
        raise SnapshotError("invalid_snapshot_manifest")
    if len(changed) + len(excluded) > _MAX_FILES:
        raise SnapshotError("snapshot_size_limit")
    selected = [_path(value) for value in changed]
    skipped = [_path(value) for value in excluded]
    combined = selected + skipped
    if len(combined) != len(set(combined)):
        raise SnapshotError("invalid_snapshot_manifest")
    return selected, skipped


def _directory(path: Path, *, private: bool = False) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError:
        raise SnapshotError("snapshot_io_error") from None
    if not stat.S_ISDIR(metadata.st_mode):
        raise SnapshotError("unsafe_snapshot_directory")
    if private and metadata.st_mode & 0o077:
        raise SnapshotError("unsafe_snapshot_permissions")
    return metadata


def _existing_ancestors(path: Path) -> None:
    """Never silently traverse a pre-existing symlink in the cache location."""
    if ".." in path.parts:
        raise SnapshotError("unsafe_snapshot_directory")
    for candidate in reversed((path, *path.parents)):
        try:
            metadata = candidate.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            raise SnapshotError("snapshot_io_error") from None
        if not stat.S_ISDIR(metadata.st_mode):
            raise SnapshotError("unsafe_snapshot_directory")


def _regular_bytes(path: Path, maximum: int, *, private: bool = True) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise SnapshotError("unsafe_snapshot_file")
        if private and metadata.st_mode & 0o077:
            raise SnapshotError("unsafe_snapshot_permissions")
        if metadata.st_size > maximum:
            raise SnapshotError("snapshot_size_limit")
        with os.fdopen(os.dup(descriptor), "rb") as source:
            data = source.read(maximum + 1)
        if len(data) > maximum:
            raise SnapshotError("snapshot_size_limit")
        return data
    finally:
        os.close(descriptor)


def _hash_file(path: Path, *, fresh: bool) -> tuple[str, int]:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise SnapshotError("unsafe_snapshot_file")
        if metadata.st_size > _MAX_FILE_BYTES:
            raise SnapshotError("snapshot_size_limit")
        if fresh:
            os.fchmod(descriptor, 0o600)
        elif metadata.st_mode & 0o077:
            raise SnapshotError("unsafe_snapshot_permissions")
        digest = hashlib.sha256()
        total = 0
        while chunk := os.read(descriptor, 65536):
            total += len(chunk)
            if total > _MAX_FILE_BYTES:
                raise SnapshotError("snapshot_size_limit")
            digest.update(chunk)
        return digest.hexdigest(), total
    finally:
        os.close(descriptor)


def _source_hashes(root: Path, changed_files: list[str], *, fresh: bool = False) -> dict[str, str]:
    _directory(root, private=not fresh)
    if fresh:
        root.chmod(0o700)
    expected_files = set(changed_files)
    expected_directories = {
        "/".join(parts[:index])
        for file in changed_files
        for parts in [file.split("/")]
        for index in range(1, len(parts))
    }
    hashes: dict[str, str] = {}
    stack = [(root, "")]
    total_bytes = 0
    while stack:
        directory, relative_parent = stack.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                relative = f"{relative_parent}/{entry.name}" if relative_parent else entry.name
                _path(relative)
                metadata = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(metadata.st_mode):
                    if relative not in expected_directories:
                        raise SnapshotError("unlisted_snapshot_path")
                    if fresh:
                        os.chmod(entry.path, 0o700, follow_symlinks=False)
                    elif metadata.st_mode & 0o077:
                        raise SnapshotError("unsafe_snapshot_permissions")
                    stack.append((Path(entry.path), relative))
                elif stat.S_ISREG(metadata.st_mode):
                    if relative not in expected_files:
                        raise SnapshotError("unlisted_snapshot_path")
                    digest, size = _hash_file(Path(entry.path), fresh=fresh)
                    hashes[relative] = digest
                    total_bytes += size
                    if total_bytes > _MAX_TOTAL_BYTES:
                        raise SnapshotError("snapshot_size_limit")
                else:
                    raise SnapshotError("unsafe_snapshot_file")
    if set(hashes) != expected_files:
        raise SnapshotError("missing_snapshot_file")
    return {file: hashes[file] for file in changed_files}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SnapshotError("invalid_snapshot_manifest")
        result[key] = value
    return result


def _invalid_constant(value: str) -> None:
    raise SnapshotError("invalid_snapshot_manifest")


def _read_manifest(directory: Path) -> _Manifest:
    _directory(directory, private=True)
    if {entry.name for entry in directory.iterdir()} != {"source", "manifest.json"}:
        raise SnapshotError("incomplete_snapshot_cache")
    data = json.loads(
        _regular_bytes(directory / "manifest.json", _MAX_MANIFEST_BYTES),
        object_pairs_hook=_unique_object, parse_constant=_invalid_constant,
    )
    if type(data) is not dict or type(data.get("version")) is not int:
        raise SnapshotError("invalid_snapshot_manifest")
    manifest = _Manifest.model_validate(data)
    if not _ID.fullmatch(manifest.scan_id) or not _ID.fullmatch(manifest.trace_id):
        raise SnapshotError("invalid_snapshot_manifest")
    request = ScanRequest(repository=manifest.repository, pr_number=manifest.pr_number)
    if request.repository != manifest.repository or request.pr_number != manifest.pr_number:
        raise SnapshotError("invalid_snapshot_manifest")
    if not _SHA.fullmatch(manifest.head_sha) or not _SHA.fullmatch(manifest.base_sha):
        raise SnapshotError("invalid_snapshot_manifest")
    selected, _ = _file_lists(manifest.changed_files, manifest.excluded_files)
    if set(manifest.file_sha256) != set(selected) or any(
        not _SHA256.fullmatch(value) for value in manifest.file_sha256.values()
    ):
        raise SnapshotError("invalid_snapshot_manifest")
    hashes = _source_hashes(directory / "source", selected)
    if hashes != manifest.file_sha256:
        raise SnapshotError("snapshot_hash_mismatch")
    return manifest


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _publish_once(staging: Path, destination: Path) -> None:
    """Linux atomic directory rename that refuses even an empty existing target."""
    library = ctypes.CDLL(None, use_errno=True)
    rename = getattr(library, "renameat2", None)
    if rename is None:
        raise SnapshotError("atomic_snapshot_publish_unavailable")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    # AT_FDCWD=-100; RENAME_NOREPLACE=1. No shell, repository code, or hooks.
    if rename(-100, os.fsencode(staging), -100, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        if error in {errno.EEXIST, errno.ENOTEMPTY}:
            raise SnapshotError("snapshot_publish_conflict")
        raise SnapshotError("snapshot_publish_failed")


class SnapshotCache:
    """One-worker cache; asyncio locks are shared across instances in this process."""

    def __init__(self, data_dir: Path, github_factory: Callable[[], GitHubClient]) -> None:
        self.data_dir = Path(data_dir).absolute()
        self.base = self.data_dir / "snapshots"
        self.github_factory = github_factory

    def _ensure_base(self) -> None:
        _existing_ancestors(self.data_dir)
        self.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _directory(self.data_dir)
        try:
            self.base.mkdir(mode=0o700)
        except FileExistsError:
            pass
        _directory(self.base, private=True)

    def _identity(self, job: ScanJob, expected_head_sha: str | None) -> str | None:
        if not _ID.fullmatch(job.scan_id) or not _ID.fullmatch(job.trace_id):
            raise SnapshotError("invalid_snapshot_identity")
        request = ScanRequest.model_validate(job.request.model_dump())
        expected = expected_head_sha if expected_head_sha is not None else request.head_sha
        if expected is not None and not _SHA.fullmatch(expected):
            raise SnapshotError("invalid_snapshot_head")
        if request.head_sha is not None and expected != request.head_sha:
            raise SnapshotError("snapshot_head_mismatch")
        return expected

    def _cached(self, directory: Path, job: ScanJob, expected: str | None) -> CachedSnapshot:
        manifest = _read_manifest(directory)
        if (
            manifest.scan_id != job.scan_id or manifest.trace_id != job.trace_id
            or manifest.repository != job.request.repository
            or manifest.pr_number != job.request.pr_number
        ):
            raise SnapshotError("snapshot_identity_mismatch")
        if expected is not None and manifest.head_sha != expected:
            raise SnapshotError("snapshot_head_mismatch")
        return CachedSnapshot(
            directory / "source", manifest.head_sha, manifest.base_sha,
            list(manifest.changed_files), list(manifest.excluded_files),
        )

    async def obtain(self, job: ScanJob, expected_head_sha: str | None = None) -> CachedSnapshot:
        try:
            expected = self._identity(job, expected_head_sha)
            self._ensure_base()
            key = (str(self.base), job.scan_id)
            lock = _LOCKS.setdefault(key, asyncio.Lock())
            async with lock:
                destination = self.base / job.scan_id
                if os.path.lexists(destination):
                    return self._cached(destination, job, expected)
                staging = Path(tempfile.mkdtemp(prefix=".pending-v1-", dir=self.base))
                staging.chmod(0o700)
                staging_identity = staging.lstat()
                try:
                    source = staging / "source"
                    source.mkdir(mode=0o700)
                    try:
                        async with self.github_factory() as github:
                            snapshot: GitHubSnapshot = await github.snapshot_pull_request(
                                job.request.repository, job.request.pr_number, source,
                                expected_head_sha=expected,
                            )
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        raise SnapshotError("snapshot_fetch_failed") from None
                    if not _SHA.fullmatch(snapshot.head_sha) or not _SHA.fullmatch(snapshot.base_sha):
                        raise SnapshotError("invalid_snapshot_head")
                    if expected is not None and snapshot.head_sha != expected:
                        raise SnapshotError("snapshot_head_mismatch")
                    selected, excluded = _file_lists(snapshot.changed_files, snapshot.excluded_files)
                    hashes = _source_hashes(source, selected, fresh=True)
                    manifest = _Manifest(
                        version=1, kind="appsec_original_snapshot", scan_id=job.scan_id,
                        trace_id=job.trace_id, repository=job.request.repository,
                        pr_number=job.request.pr_number, head_sha=snapshot.head_sha,
                        base_sha=snapshot.base_sha, changed_files=selected, excluded_files=excluded,
                        file_sha256=hashes,
                    )
                    encoded = manifest.model_dump_json().encode("utf-8")
                    if len(encoded) > _MAX_MANIFEST_BYTES:
                        raise SnapshotError("snapshot_size_limit")
                    pending_manifest = staging / "manifest.pending"
                    with pending_manifest.open("xb") as output:
                        os.chmod(pending_manifest, 0o600)
                        output.write(encoded)
                        output.flush()
                        os.fsync(output.fileno())
                    os.replace(pending_manifest, staging / "manifest.json")
                    # Flush original bytes and directory entries before publishing
                    # the manifest-bearing directory for checkpointed graph stages.
                    for file in selected:
                        descriptor = os.open(source / file, os.O_RDONLY | os.O_NOFOLLOW)
                        try:
                            os.fsync(descriptor)
                        finally:
                            os.close(descriptor)
                    for directory in sorted(
                        (path for path in source.rglob("*") if path.is_dir()),
                        key=lambda path: len(path.parts), reverse=True,
                    ):
                        _fsync_directory(directory)
                    _fsync_directory(source)
                    _fsync_directory(staging)
                    _read_manifest(staging)
                    _publish_once(staging, destination)
                    _fsync_directory(self.base)
                    return self._cached(destination, job, expected)
                finally:
                    # Remove only this invocation's unpublished private staging
                    # tree; never repair or delete a pre-existing cache entry.
                    if os.path.lexists(staging):
                        current = staging.lstat()
                        if (current.st_dev, current.st_ino) == (
                            staging_identity.st_dev, staging_identity.st_ino
                        ) and shutil.rmtree.avoids_symlink_attacks:
                            shutil.rmtree(staging)
        except asyncio.CancelledError:
            raise
        except SnapshotError:
            raise
        except (OSError, ValueError, TypeError, AttributeError, ValidationError, RecursionError):
            raise SnapshotError("invalid_snapshot_cache") from None

    def cleanup(self, scan_id: str) -> None:
        """Delete only one validated app-owned cache; callers decide terminality."""
        try:
            if not _ID.fullmatch(scan_id):
                raise SnapshotError("invalid_snapshot_identity")
            _existing_ancestors(self.data_dir)
            if not os.path.lexists(self.base):
                return
            _directory(self.base, private=True)
            lock = _LOCKS.get((str(self.base), scan_id))
            if lock is not None and lock.locked():
                raise SnapshotError("snapshot_busy")
            destination = self.base / scan_id
            if not os.path.lexists(destination):
                return
            manifest = _read_manifest(destination)
            if manifest.scan_id != scan_id:
                raise SnapshotError("snapshot_identity_mismatch")
            if not shutil.rmtree.avoids_symlink_attacks:
                raise SnapshotError("safe_snapshot_cleanup_unavailable")
            directory_fd = os.open(self.base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                shutil.rmtree(scan_id, dir_fd=directory_fd)
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except SnapshotError:
            raise
        except (OSError, ValueError, TypeError, ValidationError, RecursionError):
            raise SnapshotError("invalid_snapshot_cache") from None
