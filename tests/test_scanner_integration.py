"""Real scanner smoke tests; skip explicitly when a binary is not installed."""

import shutil
from pathlib import Path

import pytest

from app.tools.scanners import run_bandit, run_semgrep, run_trivy

FIXTURES = Path(__file__).parent / "fixtures"
pytestmark = pytest.mark.integration


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="Semgrep is not installed")
async def test_real_semgrep_detects_vulnerable_fixture():
    result = await run_semgrep(FIXTURES, ["vulnerable.py"])
    assert result.status.value == "completed", result.error
    assert any(finding.file == "vulnerable.py" for finding in result.findings)


@pytest.mark.skipif(shutil.which("bandit") is None, reason="Bandit is not installed")
async def test_real_bandit_detects_eval():
    result = await run_bandit(FIXTURES, ["vulnerable.py"])
    assert result.status.value == "completed", result.error
    assert any(finding.rule_id == "B307" for finding in result.findings)


@pytest.mark.skipif(shutil.which("trivy") is None, reason="Trivy is not installed")
async def test_real_trivy_detects_unsafe_dockerfile():
    result = await run_trivy(FIXTURES, ["Dockerfile"])
    assert result.status.value == "completed", result.error
    assert any(finding.file == "Dockerfile" for finding in result.findings)
