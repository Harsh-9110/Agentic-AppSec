import os
import sys
import time
from pathlib import Path

import pytest

from app.tools.process import ProcessExecutionError, run_process


def test_captures_both_streams_and_exit_code(tmp_path: Path) -> None:
    result = run_process(
        [
            sys.executable,
            "-c",
            "import sys; print('ok'); print('error', file=sys.stderr); sys.exit(3)",
        ],
        cwd=tmp_path,
    )
    assert result.returncode == 3
    assert result.stdout == "ok\n"
    assert result.stderr == "error\n"


def test_argv_is_passed_literally_without_a_shell(tmp_path: Path) -> None:
    argument = "$(touch injected); echo unsafe"
    result = run_process(
        [sys.executable, "-c", "import sys; print(sys.argv[1])", argument],
        cwd=tmp_path,
    )
    assert result.stdout.strip() == argument
    assert not (tmp_path / "injected").exists()


def test_default_environment_does_not_inherit_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "secret-value")
    monkeypatch.setenv("PYTHONPATH", "/attacker/path")
    result = run_process(
        [
            sys.executable,
            "-c",
            "import os; print(os.getenv('GITHUB_TOKEN')); print(os.getenv('PYTHONPATH'))",
        ],
        cwd=tmp_path,
    )
    assert result.stdout == "None\nNone\n"


def test_explicit_environment_replaces_environment(tmp_path: Path) -> None:
    result = run_process(
        [
            sys.executable,
            "-c",
            "import os; print(os.environ['SCANNER_TEST']); print(os.getenv('HOME'))",
        ],
        cwd=tmp_path,
        env={"SCANNER_TEST": "yes"},
    )
    assert result.stdout == "yes\nNone\n"


def test_missing_binary_is_an_execution_error(tmp_path: Path) -> None:
    with pytest.raises(ProcessExecutionError, match="could not be started"):
        run_process([str(tmp_path / "missing-binary")], cwd=tmp_path)


def test_timeout_terminates_process(tmp_path: Path) -> None:
    started = time.monotonic()
    with pytest.raises(ProcessExecutionError, match="timeout"):
        run_process(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            cwd=tmp_path,
            timeout_seconds=0.1,
        )
    assert time.monotonic() - started < 3


def test_combined_output_is_bounded(tmp_path: Path) -> None:
    with pytest.raises(ProcessExecutionError, match="output limit"):
        run_process(
            [sys.executable, "-c", "import sys; print('a'*800); print('b'*800, file=sys.stderr)"],
            cwd=tmp_path,
            max_output_bytes=1000,
        )


@pytest.mark.parametrize("argv", [[], [""], ["bad\x00name"]])
def test_invalid_argv_is_rejected(tmp_path: Path, argv: list[str]) -> None:
    with pytest.raises(ValueError):
        run_process(argv, cwd=tmp_path)


def test_invalid_execution_limits_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        run_process([sys.executable], cwd=tmp_path, timeout_seconds=0)
    with pytest.raises(ValueError):
        run_process([sys.executable], cwd=tmp_path, max_output_bytes=0)


@pytest.mark.skipif(os.name != "posix", reason="Deployment uses POSIX process groups")
def test_timeout_also_kills_forked_children(tmp_path: Path) -> None:
    marker = tmp_path / "child-finished"
    program = (
        "import os,time,pathlib; pid=os.fork(); "
        "time.sleep(0.5 if pid == 0 else 10); "
        "pathlib.Path('child-finished').write_text('survived')"
    )
    with pytest.raises(ProcessExecutionError, match="timeout"):
        run_process([sys.executable, "-c", program], cwd=tmp_path, timeout_seconds=0.1)
    time.sleep(0.6)
    assert not marker.exists()
