"""Validate repository-relative scanner inputs before invoking any tool."""

from __future__ import annotations

import stat
from pathlib import Path


class UnsafePathError(ValueError):
    """A scan target is unsafe, unavailable, or outside resource limits."""


def validate_changed_files(
    root: Path,
    changed_files: list[str],
    *,
    max_files: int = 300,
    max_file_bytes: int = 2_000_000,
    max_total_bytes: int = 20_000_000,
) -> list[str]:
    """Return unique, existing, regular paths within an immutable snapshot.

    Paths use GitHub's POSIX notation. Rejecting ambiguous spelling and all
    symlink components prevents a submitted path from selecting host files.
    The caller must keep the snapshot immutable throughout a scan.
    """
    if min(max_files, max_file_bytes, max_total_bytes) < 1:
        raise ValueError("Scan resource limits must be positive")
    try:
        if not stat.S_ISDIR(root.lstat().st_mode):
            raise UnsafePathError("Snapshot root must be a real directory")
    except OSError as exc:
        raise UnsafePathError("Snapshot root is unavailable") from exc
    if len(changed_files) > max_files:
        raise UnsafePathError("Too many changed files")

    selected: list[str] = []
    seen: set[str] = set()
    total_bytes = 0
    for relative in changed_files:
        if (
            not isinstance(relative, str)
            or not relative
            or relative.startswith(("/", "-"))
            or "\\" in relative
            or ":" in relative
            or any(ord(char) < 32 or ord(char) == 127 for char in relative)
        ):
            raise UnsafePathError("Invalid repository-relative path")
        parts = relative.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            raise UnsafePathError("Noncanonical repository-relative path")
        if relative in seen:
            continue
        target = root
        try:
            for part in parts[:-1]:
                target = target / part
                if not stat.S_ISDIR(target.lstat().st_mode):
                    raise UnsafePathError("Path component is not a real directory")
            target = target / parts[-1]
            file_stat = target.lstat()
            if not stat.S_ISREG(file_stat.st_mode):
                raise UnsafePathError("Scan target must be a regular file")
        except OSError as exc:
            raise UnsafePathError("Scan target is unavailable") from exc
        if file_stat.st_size > max_file_bytes:
            raise UnsafePathError("Changed file exceeds size limit")
        total_bytes += file_stat.st_size
        if total_bytes > max_total_bytes:
            raise UnsafePathError("Changed files exceed total size limit")
        seen.add(relative)
        selected.append(relative)
    return selected
