"""Read bounded immutable source context without importing repository code."""

import os
import stat
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from app.tools.paths import UnsafePathError, validate_changed_files

MAX_SOURCE_BYTES = 1_000_000


class CodeContext(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    file: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    total_lines: int = Field(ge=1)
    text: str
    full_source: str = Field(exclude=True, repr=False)
    complete: bool


def read_code_context(
    root: Path, file: str, line: int, *, context_lines: int = 20, max_chars: int = 16000,
) -> CodeContext:
    if context_lines < 0 or not 1 <= max_chars <= 64000:
        raise ValueError("invalid code context limits")
    validate_changed_files(root, [file], max_file_bytes=MAX_SOURCE_BYTES)
    path = root / file
    # The root snapshot must stay immutable. O_NOFOLLOW adds protection for
    # leaf replacement on POSIX; path validation has already rejected symlink parents.
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SOURCE_BYTES:
            raise UnsafePathError("Source context must be a bounded regular file")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            data = source.read(MAX_SOURCE_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(data) > MAX_SOURCE_BYTES or b"\x00" in data:
        raise UnsafePathError("Source context exceeds limits or contains binary data")
    source_text = data.decode("utf-8", errors="strict")
    lines = source_text.splitlines()
    if not lines or isinstance(line, bool) or not 1 <= line <= len(lines):
        raise UnsafePathError("Finding line is not present in source context")
    start = max(1, line - context_lines)
    end = min(len(lines), line + context_lines)
    text = "\n".join(lines[start - 1 : end])
    complete = start == 1 and end == len(lines) and len(text) <= max_chars
    return CodeContext(file=file, start_line=start, end_line=end, total_lines=len(lines),
                       text=text[:max_chars], full_source=source_text, complete=complete)
