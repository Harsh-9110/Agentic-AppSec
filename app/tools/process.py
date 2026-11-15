"""Bounded scanner process execution; no shell or repository environment."""

from __future__ import annotations

import os
import selectors
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    stdout: str
    stderr: str


class ProcessExecutionError(RuntimeError):
    """A scanner could not complete within its execution constraints."""


def _terminate(process: subprocess.Popen[bytes]) -> None:
    """Kill the entire scanner process group, including any children."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def run_process(
    argv: list[str],
    *,
    cwd: Path,
    timeout_seconds: float = 120,
    max_output_bytes: int = 8_000_000,
    env: dict[str, str] | None = None,
    user: int | None = None,
    group: int | None = None,
    extra_groups: list[int] | None = None,
) -> ProcessResult:
    """Run a trusted scanner binary with bounded output, time, and clean env.

    Intended for the Linux deployment image. This function does not create a
    network sandbox. On the API host it must never run repository/generated
    code; the designated Docker controller may use it for UID-dropped probes.
    Numeric identity options are reserved for that trusted controller.
    An explicit ``env`` replaces the environment instead of inheriting it.
    """
    if os.name != "posix":
        raise ProcessExecutionError("Scanner execution requires a POSIX host")
    if (
        not argv
        or any(not isinstance(arg, str) or "\x00" in arg for arg in argv)
        or not argv[0]
    ):
        raise ValueError("A valid scanner argument vector is required")
    if timeout_seconds <= 0 or max_output_bytes < 1:
        raise ValueError("Scanner execution limits must be positive")
    identity: dict[str, object] = {}
    for name, value in (("user", user), ("group", group)):
        if value is not None:
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError("Process identity must use nonnegative numeric IDs")
            identity[name] = value
    if extra_groups is not None:
        if any(not isinstance(value, int) or isinstance(value, bool) or value < 0
               for value in extra_groups):
            raise ValueError("Process groups must use nonnegative numeric IDs")
        identity["extra_groups"] = extra_groups

    with tempfile.TemporaryDirectory(prefix="appsec-process-") as home:
        process_env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": home,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        if env is not None:
            process_env = dict(env)
        try:
            process = subprocess.Popen(
                argv,
                cwd=cwd,
                env=process_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
                close_fds=True,
                **identity,
            )
        except OSError as exc:
            raise ProcessExecutionError("Scanner executable could not be started") from exc

        assert process.stdout is not None
        assert process.stderr is not None
        streams = {"stdout": bytearray(), "stderr": bytearray()}
        deadline = time.monotonic() + timeout_seconds
        bytes_read = 0
        try:
            with selectors.DefaultSelector() as selector:
                for name, pipe in (("stdout", process.stdout), ("stderr", process.stderr)):
                    os.set_blocking(pipe.fileno(), False)
                    selector.register(pipe, selectors.EVENT_READ, name)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ProcessExecutionError("Scanner exceeded execution timeout")
                    for event, _ in selector.select(timeout=min(remaining, 0.1)):
                        chunk = os.read(event.fileobj.fileno(), 65_536)
                        if not chunk:
                            selector.unregister(event.fileobj)
                            continue
                        bytes_read += len(chunk)
                        if bytes_read > max_output_bytes:
                            raise ProcessExecutionError("Scanner exceeded output limit")
                        streams[event.data].extend(chunk)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ProcessExecutionError("Scanner exceeded execution timeout")
                try:
                    process.wait(timeout=remaining)
                except subprocess.TimeoutExpired as exc:
                    raise ProcessExecutionError("Scanner exceeded execution timeout") from exc
        except BaseException:
            _terminate(process)
            raise
        finally:
            process.stdout.close()
            process.stderr.close()
        return ProcessResult(
            returncode=process.returncode,
            stdout=streams["stdout"].decode("utf-8", errors="replace"),
            stderr=streams["stderr"].decode("utf-8", errors="replace"),
        )
