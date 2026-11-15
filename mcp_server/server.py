"""Local stdio MCP server, with its root bound by the administrator at startup."""

import os
from pathlib import Path
from uuid import uuid4
from collections.abc import Awaitable, Callable

from mcp.server.fastmcp import FastMCP

from app.tools.scanners import run_bandit, run_semgrep, run_trivy
from app.schemas.scanning import ScannerResult
from app.audit import audit

mcp = FastMCP("Agentic AppSec Copilot — Phase 1")


def repository_root() -> Path:
    configured = os.environ.get("APPSEC_MCP_REPO_ROOT")
    if not configured:
        raise ValueError("APPSEC_MCP_REPO_ROOT must be configured by the administrator")
    root = Path(configured)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("MCP repository root must be an existing regular directory")
    return root.resolve()


async def execute_tool(
    name: str, scanner: Callable[..., Awaitable[ScannerResult]], changed_files: list[str],
) -> dict:
    trace_id = str(uuid4())
    audit("mcp_scanner_started", trace_id, scanner=name)
    result = await scanner(repository_root(), changed_files)
    audit("mcp_scanner_finished", trace_id, scanner=name, status=result.status.value,
          findings=len(result.findings))
    return {"trace_id": trace_id, **result.model_dump(mode="json")}


@mcp.tool(name="run_semgrep")
async def semgrep(changed_files: list[str]) -> dict:
    """Parse only explicit changed source files using the trusted bundled policy."""
    return await execute_tool("semgrep", run_semgrep, changed_files)


@mcp.tool(name="run_bandit")
async def bandit(changed_files: list[str]) -> dict:
    """Parse only explicit changed Python files; never execute repository code."""
    return await execute_tool("bandit", run_bandit, changed_files)


@mcp.tool(name="run_trivy")
async def trivy(changed_files: list[str]) -> dict:
    """Scan changed IaC files for misconfigurations without downloading a database."""
    return await execute_tool("trivy", run_trivy, changed_files)


if __name__ == "__main__":
    mcp.run(transport="stdio")
