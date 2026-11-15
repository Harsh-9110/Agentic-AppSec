"""Run untrusted regression tests only in fresh, network-disabled Docker containers.

The host validates policy and transports original bytes plus a bounded proposal.
It never writes a patched repository file, imports a repository module, compiles
repository code, or executes generated test code. Docker is a kernel isolation
boundary, not a virtual machine. The selected local image is administrator-owned.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import stat
import tempfile
import time
import uuid
from pathlib import Path
from typing import Protocol, TypeVar, runtime_checkable

from pydantic import ValidationError

from app.audit import audit
from app.schemas.fixes import SandboxScan, TestRun, ValidatedPatch, VerificationResult
from app.schemas.scanning import Finding
from app.tools.paths import UnsafePathError, validate_changed_files
from app.tools.process import ProcessExecutionError, ProcessResult, run_process

_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
_IMAGE_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,249}\Z")
_TRACE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_MAX_INPUT_BYTES = 512_000
_MAX_FILE_BYTES = 2_000_000
_T = TypeVar("_T")


@runtime_checkable
class SandboxProtocol(Protocol):
    async def verify(
        self,
        snapshot_root: Path,
        changed_files: list[str],
        finding: Finding,
        patch: ValidatedPatch,
        *,
        trace_id: str,
    ) -> VerificationResult: ...


class SandboxExecutionError(RuntimeError):
    """A bounded, non-sensitive failure code safe for a decision log."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


async def _settle(task: asyncio.Task[_T]) -> tuple[_T | None, BaseException | None, bool]:
    """Await cleanup/CLI work despite repeated cancellation, then report it."""
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            break
    try:
        return task.result(), None, cancelled
    except BaseException as exc:
        return None, exc, cancelled


def _read_regular_file(root_fd: int, relative: str) -> bytes:
    """Open every path component without following links, closing race windows."""
    parts = relative.split("/")
    descriptors: list[int] = []
    directory_fd = root_fd
    try:
        for component in parts[:-1]:
            directory_fd = os.open(
                component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory_fd
            )
            descriptors.append(directory_fd)
        descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
        descriptors.append(descriptor)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > _MAX_FILE_BYTES:
            raise UnsafePathError("invalid sandbox source file")
        with os.fdopen(os.dup(descriptor), "rb") as source:
            contents = source.read(_MAX_FILE_BYTES + 1)
        if len(contents) > _MAX_FILE_BYTES:
            raise UnsafePathError("sandbox source file exceeds size limit")
        return contents
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


class DockerSandbox:
    def __init__(
        self,
        image: str = "agentic-appsec-sandbox:0.3.0",
        timeout_seconds: int = 120,
        docker_binary: str = "docker",
        docker_host: str | None = None,
    ) -> None:
        if not _IMAGE_REFERENCE.fullmatch(image):
            raise ValueError("sandbox image must be a fixed administrator-owned local reference")
        if not docker_binary or any(ord(char) < 32 for char in docker_binary):
            raise ValueError("invalid Docker executable")
        if not 1 <= timeout_seconds <= 600:
            raise ValueError("sandbox timeout must be between 1 and 600 seconds")
        if docker_host is not None and (
            not docker_host.startswith("unix:///")
            or len(docker_host) > 1024
            or any(ord(char) < 32 or char in "?#%" for char in docker_host)
        ):
            raise ValueError("only an administrator-selected local Unix Docker socket is supported")
        self.image = image
        self.timeout_seconds = timeout_seconds
        self.docker_binary = docker_binary
        self.docker_host = docker_host

    def _invoke(self, args: list[str], host_dir: Path, timeout_seconds: int) -> ProcessResult:
        environment = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(host_dir / "host-home"),
            "DOCKER_CONFIG": str(host_dir / "docker-config"),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        prefix = [self.docker_binary]
        if self.docker_host is not None:
            prefix += ["--host", self.docker_host]
        return run_process(
            prefix + args,
            cwd=host_dir,
            env=environment,
            timeout_seconds=timeout_seconds,
            max_output_bytes=1_000_000,
        )

    async def _resolve_image(self, host_dir: Path) -> str:
        try:
            result = await asyncio.to_thread(
                self._invoke, ["image", "inspect", "--format", "{{.Id}}", self.image],
                host_dir, 15,
            )
        except ProcessExecutionError as exc:
            raise SandboxExecutionError("docker_unavailable") from exc
        if result.returncode != 0:
            raise SandboxExecutionError("image_unavailable")
        image_id = result.stdout.strip()
        if not _IMAGE_ID.fullmatch(image_id):
            raise SandboxExecutionError("image_invalid")
        return image_id

    def _prepare_inputs(
        self,
        host_dir: Path,
        snapshot_root: Path,
        changed_files: list[str],
        finding: Finding,
        patch: ValidatedPatch,
        trace_id: str,
    ) -> tuple[Path, Path]:
        if not _TRACE_ID.fullmatch(trace_id):
            raise SandboxExecutionError("invalid_sandbox_input")
        checked = validate_changed_files(snapshot_root, changed_files)
        # Revalidate serialized models so a caller cannot bypass policy by mutating one.
        try:
            validated = ValidatedPatch.model_validate_json(patch.model_dump_json())
        except (ValidationError, ValueError, TypeError) as exc:
            raise SandboxExecutionError("invalid_sandbox_input") from exc
        target = validated.proposal.target_file
        expected_suffix = ".py" if validated.proposal.test_language == "python_unittest" else ".java"
        if target not in checked or target != finding.file or Path(target).suffix != expected_suffix:
            raise SandboxExecutionError("invalid_sandbox_input")
        source_dir, input_dir = host_dir / "snapshot", host_dir / "inputs"
        source_dir.mkdir(mode=0o755)
        input_dir.mkdir(mode=0o755)
        source_dir.chmod(0o755)
        input_dir.chmod(0o755)
        root_fd = os.open(snapshot_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            total_bytes = 0
            for relative in checked:
                contents = _read_regular_file(root_fd, relative)
                total_bytes += len(contents)
                if total_bytes > 20_000_000:
                    raise UnsafePathError("sandbox source exceeds total size limit")
                destination = source_dir / relative
                destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                destination.write_bytes(contents)
                destination.chmod(0o444)
                if relative == target:
                    if hashlib.sha256(contents).hexdigest() != validated.base_sha256:
                        raise SandboxExecutionError("snapshot_changed")
        finally:
            os.close(root_fd)
        # Mount source and manifest read-only. The private host parent remains 0700;
        # Docker's bind mount exposes only these deliberately traversable subtrees.
        for directory in source_dir.rglob("*"):
            if directory.is_dir():
                directory.chmod(0o755)
        request = {
            "changed_files": checked,
            "finding": finding.model_dump(mode="json"),
            "patch": validated.model_dump(mode="json"),
            "trace_id": trace_id,
        }
        encoded = json.dumps(request, ensure_ascii=True, separators=(",", ":")).encode()
        if len(encoded) > _MAX_INPUT_BYTES:
            raise SandboxExecutionError("invalid_sandbox_input")
        manifest = input_dir / "request.json"
        manifest.write_bytes(encoded)
        manifest.chmod(0o444)
        return source_dir, input_dir

    def _run_arguments(
        self, image_id: str, mode: str, name: str, source_dir: Path, input_dir: Path
    ) -> list[str]:
        return [
            "run", "--name", name, "--rm", "--pull", "never",
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "KILL",
            "--security-opt", "no-new-privileges:true", "--user", "0:0",
            "--pids-limit", "64", "--memory", "1g", "--memory-swap", "1g",
            "--cpus", "1", "--ipc", "none", "--log-driver", "none",
            "--workdir", "/work", "--stop-timeout", "1",
            "--tmpfs", "/work:rw,nosuid,nodev,size=512m,mode=1777",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m,mode=1777",
            "--mount", f"type=bind,source={source_dir},target=/snapshot,readonly",
            "--mount", f"type=bind,source={input_dir},target=/inputs,readonly",
            "--env", "HOME=/work/home", "--env", "XDG_CACHE_HOME=/work/cache",
            "--env", "TMPDIR=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
            "--entrypoint", "/usr/local/bin/python3", image_id,
            "-I", "/opt/copilot/app/sandbox/worker.py", "--mode", mode,
            "--input", "/inputs/request.json", "--snapshot", "/snapshot",
        ]

    async def _remove_container(self, name: str, host_dir: Path) -> bool:
        try:
            result = await asyncio.to_thread(
                self._invoke, ["rm", "--force", name], host_dir, 15
            )
        except ProcessExecutionError:
            return False
        return result.returncode == 0 or "No such container" in result.stderr

    async def _run_stage(
        self, image_id: str, mode: str, host_dir: Path, source_dir: Path, input_dir: Path
    ) -> str:
        name = f"appsec-{uuid.uuid4().hex}"
        args = self._run_arguments(image_id, mode, name, source_dir, input_dir)
        run_task = asyncio.create_task(asyncio.to_thread(
            self._invoke, args, host_dir, self.timeout_seconds
        ))
        result: ProcessResult | None = None
        failure: BaseException | None = None
        cancelled = False
        try:
            result = await asyncio.shield(run_task)
        except asyncio.CancelledError:
            cancelled = True
        except Exception as exc:
            failure = exc
        finally:
            needs_second_cleanup = not run_task.done()
            cleanup_task = asyncio.create_task(self._remove_container(name, host_dir))
            cleaned, cleanup_error, interrupted = await _settle(cleanup_task)
            cancelled |= interrupted
            # A cancellation can race with Docker starting a container. First remove
            # anything already started, then wait for the bounded CLI task and remove
            # again so a late-starting container cannot outlive the cancelled request.
            if needs_second_cleanup:
                _, task_error, interrupted = await _settle(run_task)
                cancelled |= interrupted
                failure = failure or task_error
                cleanup_task = asyncio.create_task(self._remove_container(name, host_dir))
                cleaned, cleanup_error, interrupted = await _settle(cleanup_task)
                cancelled |= interrupted
            if cancelled:
                raise asyncio.CancelledError
            if cleanup_error is not None or not cleaned:
                raise SandboxExecutionError("container_cleanup_failed")
        if failure is not None:
            code = "container_timeout" if "timeout" in str(failure).lower() else "container_failed"
            raise SandboxExecutionError(code) from failure
        if result is None or result.returncode != 0:
            raise SandboxExecutionError("container_failed")
        return result.stdout

    async def verify(
        self,
        snapshot_root: Path,
        changed_files: list[str],
        finding: Finding,
        patch: ValidatedPatch,
        *,
        trace_id: str,
    ) -> VerificationResult:
        started = time.monotonic()
        baseline: TestRun | None = None
        candidate: TestRun | None = None
        rescan: SandboxScan | None = None
        log_trace = trace_id if _TRACE_ID.fullmatch(trace_id) else "invalid"

        def outcome(status: str, error_code: str | None = None) -> VerificationResult:
            audit("sandbox_decision", log_trace, status=status, error_code=error_code)
            return VerificationResult(
                status=status, baseline=baseline, candidate=candidate, rescan=rescan,
                error_code=error_code, duration_ms=(time.monotonic() - started) * 1000,
                base_sha256=patch.base_sha256, candidate_sha256=patch.candidate_sha256,
            )

        try:
            if os.name != "posix":
                return outcome("error", "docker_unavailable")
            # Explicit /tmp keeps bind syntax free of administrator TMPDIR commas or
            # colons. It contains only the fixed generated directory name.
            with tempfile.TemporaryDirectory(prefix="appsec-verify-", dir="/tmp") as temporary:
                host_dir = Path(temporary)
                host_dir.chmod(0o700)
                (host_dir / "host-home").mkdir(mode=0o700)
                (host_dir / "docker-config").mkdir(mode=0o700)
                image_id = await self._resolve_image(host_dir)
                audit("sandbox_image_resolved", log_trace, image_id=image_id)
                source_dir, input_dir = self._prepare_inputs(
                    host_dir, snapshot_root, changed_files, finding, patch, trace_id
                )
                async def stage(mode: str) -> str:
                    stage_started = time.monotonic()
                    audit("sandbox_stage_started", log_trace, mode=mode)
                    try:
                        raw_output = await self._run_stage(
                            image_id, mode, host_dir, source_dir, input_dir
                        )
                    except asyncio.CancelledError:
                        audit("sandbox_stage_cancelled", log_trace, mode=mode)
                        raise
                    except SandboxExecutionError as exc:
                        audit("sandbox_stage_error", log_trace, mode=mode, error_code=exc.code)
                        raise
                    audit(
                        "sandbox_stage_finished", log_trace, mode=mode,
                        duration_ms=(time.monotonic() - stage_started) * 1000,
                    )
                    return raw_output

                raw = await stage("baseline")
                baseline = TestRun.model_validate_json(raw)
                if (
                    baseline.status != "failed" or baseline.exit_code != 1
                    or baseline.tests_run < 1 or baseline.failures < 1
                    or baseline.errors or baseline.skipped or baseline.error_code is not None
                ):
                    return outcome("rejected", "baseline_not_demonstrated")
                raw = await stage("candidate")
                candidate = TestRun.model_validate_json(raw)
                if (
                    candidate.status != "passed" or candidate.exit_code != 0
                    or candidate.tests_run < 1 or candidate.failures or candidate.errors
                    or candidate.skipped or candidate.error_code is not None
                    or candidate.tests_run != baseline.tests_run
                ):
                    return outcome("rejected", "candidate_tests_failed")
                raw = await stage("rescan")
                rescan = SandboxScan.model_validate_json(raw)
                statuses = rescan.scanner_statuses
                if (
                    rescan.status != "completed" or rescan.error_code is not None
                    or rescan.excluded_files
                    or set(statuses) != {"semgrep", "bandit", "trivy"}
                    or any(value not in {"completed", "skipped"} for value in statuses.values())
                    or statuses.get("semgrep") != "completed"
                    or (patch.proposal.test_language == "python_unittest"
                        and statuses.get("bandit") != "completed")
                ):
                    return outcome("rejected", "rescan_incomplete")
                if rescan.findings:
                    return outcome("rejected", "findings_persist")
                return outcome("verified")
        except asyncio.CancelledError:
            audit("sandbox_cancelled", log_trace)
            raise
        except SandboxExecutionError as exc:
            return outcome("error", exc.code)
        except (UnsafePathError, OSError):
            return outcome("error", "invalid_sandbox_input")
        except (ValidationError, ValueError, TypeError):
            return outcome("error", "invalid_worker_output")
