"""Measure Phase 5 checks without live providers or generated host execution.

Run after integration edits are complete. The optional download probe checks one
package transfer without installation. Workflow snippets are parsed/compiled as
source data; this script never executes GitHub Actions workflow steps.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import importlib.metadata
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_INTEGRATIONS = [
    "tests.test_graph_integration", "tests.test_llm_integration",
    "tests.test_rag_integration", "tests.test_sandbox_integration",
    "tests.test_tracing_integration",
]
_PACKAGES = [
    "fastapi", "pydantic", "httpx", "mcp", "langgraph", "langgraph-checkpoint-sqlite",
    "aiosqlite", "anthropic", "chromadb", "langfuse", "opentelemetry-api",
    "opentelemetry-sdk", "PyYAML", "pytest", "ruff", "semgrep", "bandit",
]
_HEREDOC = re.compile(
    r"^\s*python(?:3(?:\.11)?)?\s+(?:(?:-I|-B|-u)\s+)*-\s*"
    r"<<(?P<tabs>-)?\s*(?P<quote>['\"]?)(?P<marker>[A-Za-z_][A-Za-z0-9_]*)"
    r"(?P=quote)\s*$"
)


def run(command: list[str], *, timeout: int = 900) -> dict[str, Any]:
    start = time.perf_counter()
    environment = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("APPSEC_", "LANGFUSE_", "ANTHROPIC_", "OPENAI_"))
        and key not in {"GITHUB_TOKEN", "GH_TOKEN"}
    }
    environment["LANGFUSE_TRACING_ENABLED"] = "false"
    try:
        result = subprocess.run(
            command, cwd=ROOT, capture_output=True, text=True, check=False, timeout=timeout,
            env=environment,
        )
        output = result.stdout + result.stderr
        exit_code = result.returncode
        timed_out = False
    except subprocess.TimeoutExpired as error:
        def decoded(value: str | bytes | None) -> str:
            return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value or ""
        output = decoded(error.stdout) + decoded(error.stderr)
        exit_code, timed_out = 124, True
    count = re.search(r"Ran (\d+) tests?", output)
    skips = re.search(r"skipped=(\d+)", output)
    return {
        "command": command, "exit_code": exit_code, "timed_out": timed_out,
        "duration_seconds": round(time.perf_counter() - start, 3),
        "test_count": int(count[1]) if count else None,
        "skipped": int(skips[1]) if skips else 0, "output": output,
    }


class ControlFlowSmoke:
    """Synthetic SDK topology fixture; never supplies or grants human approval."""

    async def scanner(self, state):
        return {"demo": {"scanner": True}}

    async def triage(self, state):
        return {"demo": {"triage": True}}

    async def fixer(self, state):
        return {"demo": {"fixer": True}}

    async def reviewer(self, state):
        return {"demo": {"reviewer": True}}

    def should_pause(self, state):
        return True

    def approval_payload(self, state):
        return {"demo_only": True, "action": "await explicit test input"}

    async def accept_approval(self, state, response):
        raise ValueError("The smoke check never records or supplies an approval")


async def probe_graph() -> dict[str, Any]:
    from app.graph.engine import GraphError, LangGraphEngine

    with tempfile.TemporaryDirectory(prefix="appsec-phase5-graph-") as folder:
        checkpoint = Path(folder) / "checkpoints.sqlite3"
        try:
            result = await LangGraphEngine(checkpoint, ControlFlowSmoke()).run(
                "phase5-control-flow-smoke", {"demo_only": True},
            )
            return {
                "status": "paused" if result.interrupted else "unexpected_completion",
                "checkpoint_file_exists": checkpoint.is_file(), "security_analysis": False,
                "human_approval_supplied": False,
            }
        except GraphError as error:
            return {"status": "unavailable", "error_code": error.code}
        except Exception:
            return {"status": "error", "error_code": "graph_probe_failed"}


def python311_grammar() -> dict[str, Any]:
    errors: list[str] = []
    count = 0
    for directory in ["app", "mcp_server", "tests", "scripts"]:
        for source in sorted((ROOT / directory).rglob("*.py")):
            if "fixtures" in source.parts:
                continue
            count += 1
            try:
                ast.parse(source.read_text(encoding="utf-8"),
                          filename=str(source.relative_to(ROOT)), feature_version=(3, 11))
            except (SyntaxError, UnicodeError) as error:
                errors.append(f"{source.relative_to(ROOT)}: {type(error).__name__}")
    return {"files": count, "errors": errors, "execution_on_python311": False}


def workflow_checks() -> dict[str, Any]:
    """Parse exact workflow YAML and compile Python heredocs without running them."""
    if importlib.util.find_spec("yaml") is None:
        return {"status": "unavailable", "error_code": "pyyaml_unavailable", "files": []}
    import yaml

    class WorkflowLoader(yaml.SafeLoader):
        pass

    # YAML 1.1 treats the GitHub key `on` as boolean; preserve it as a string.
    WorkflowLoader.yaml_implicit_resolvers = {
        key: [(tag, pattern) for tag, pattern in value if tag != "tag:yaml.org,2002:bool"]
        for key, value in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }
    WorkflowLoader.add_implicit_resolver(
        "tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
        list("tTfF"),
    )

    def unique_mapping(loader, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in result:
                raise ValueError("duplicate YAML key")
            result[key] = loader.construct_object(value_node, deep=deep)
        return result

    WorkflowLoader.add_constructor("tag:yaml.org,2002:map", unique_mapping)
    files: list[dict[str, Any]] = []
    paths = sorted(set((ROOT / ".github/workflows").glob("*.yml"))
                   | set((ROOT / ".github/workflows").glob("*.yaml")))
    for path in paths:
        record: dict[str, Any] = {
            "file": str(path.relative_to(ROOT)), "errors": [], "inline_python": [],
        }
        try:
            workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=WorkflowLoader)
            if not isinstance(workflow, dict) or "on" not in workflow or not isinstance(
                workflow.get("jobs"), dict,
            ):
                raise ValueError("workflow requires on and jobs mappings")
            triggers = workflow["on"]
            privileged = "pull_request_target" in triggers if isinstance(
                triggers, (str, list, dict),
            ) else False
            record["triggers"] = sorted(triggers) if isinstance(triggers, dict) else triggers
            for job_name, job in workflow["jobs"].items():
                if not isinstance(job, dict):
                    raise ValueError("job must be a mapping")
                for index, step in enumerate(job.get("steps", [])):
                    if not isinstance(step, dict):
                        raise ValueError("step must be a mapping")
                    if privileged and str(step.get("uses", "")).startswith("actions/checkout"):
                        record["errors"].append("privileged_pr_workflow_checkout_present")
                    script = step.get("run", "")
                    if not isinstance(script, str):
                        raise ValueError("run must be a string")
                    if privileged and "${{ github.event." in script:
                        record["errors"].append("untrusted_event_interpolation_in_privileged_shell")
                    lines = script.splitlines()
                    line = 0
                    while line < len(lines):
                        match = _HEREDOC.fullmatch(lines[line])
                        if match is None:
                            line += 1
                            continue
                        end = line + 1
                        marker = match["marker"]
                        while end < len(lines) and (
                            lines[end].lstrip("\t") if match["tabs"] else lines[end]
                        ) != marker:
                            end += 1
                        if end == len(lines):
                            record["errors"].append("python_heredoc_terminator_missing")
                            break
                        body = "\n".join(
                            item.lstrip("\t") if match["tabs"] else item
                            for item in lines[line + 1:end]
                        ) + "\n"
                        identity = f"{path.name}:{job_name}:step{index}:line{line + 1}"
                        try:
                            ast.parse(body, filename=identity, feature_version=(3, 11))
                            compile(body, identity, "exec", dont_inherit=True)
                            record["inline_python"].append({"id": identity, "status": "compiled"})
                        except SyntaxError:
                            record["errors"].append("inline_python_syntax_error:" + identity)
                        line = end + 1
        except (ValueError, TypeError, UnicodeError, yaml.YAMLError) as error:
            record["errors"].append("workflow_parse_error:" + type(error).__name__)
        files.append(record)
    return {
        "status": "passed" if files and all(not item["errors"] for item in files) else "failed",
        "files": files, "inline_python_count": sum(len(item["inline_python"]) for item in files),
        "actions_executed": False, "actionlint_available": bool(shutil.which("actionlint")),
        "scope": "YAML syntax, duplicate keys, Python heredocs, privileged checkout/event interpolation",
    }


def availability() -> dict[str, Any]:
    packages = {}
    for package in _PACKAGES:
        try:
            packages[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            packages[package] = None
    return {
        "packages": packages, "python311_binary": shutil.which("python3.11"),
        "docker_binary": shutil.which("docker"),
        "scanner_binaries": {name: shutil.which(name) for name in ["semgrep", "bandit", "trivy"]},
        "actionlint_binary": shutil.which("actionlint"),
    }


def download_probe(enabled: bool) -> dict[str, Any]:
    if not enabled:
        return {"status": "not_requested", "packages_installed": False}
    with tempfile.TemporaryDirectory(prefix="appsec-phase5-download-") as folder:
        result = run([
            sys.executable, "-m", "pip", "download", "--no-deps", "--disable-pip-version-check",
            "--retries", "0", "--timeout", "10", "--dest", folder, "langgraph>=1,<2",
        ], timeout=45)
        # Package-index URLs can contain administrator credentials. Record status
        # and HTTP diagnostics without retaining any URL or local temporary path.
        result["output"] = re.sub(r"https?://\S+", "[package-index-url]", result["output"])
        result["command"] = [item if item != folder else "[temporary-download-directory]"
                             for item in result["command"]]
        result["output"] = result["output"].replace(folder, "[temporary-download-directory]")
        return {**result, "status": "downloaded" if result["exit_code"] == 0 else "failed",
                "packages_installed": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe-package-download", action="store_true")
    arguments = parser.parse_args()
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    runtime = run([sys.executable, "-m", "unittest", "discover", "-s", "tests/runtime", "-v"])
    (docs / "phase5-validation.unittest.log").write_text(runtime["output"], encoding="utf-8")
    modules = [name for name in _INTEGRATIONS if (ROOT / (name.replace(".", "/") + ".py")).is_file()]
    integration = run([sys.executable, "-m", "unittest", *modules, "-v"])
    (docs / "phase5-validation.integration.log").write_text(integration["output"], encoding="utf-8")
    graph = asyncio.run(probe_graph())
    syntax = python311_grammar()
    workflows = workflow_checks()
    tools = availability()
    package_probe = download_probe(arguments.probe_package_download)
    pytest = run([sys.executable, "-m", "pytest", "-q"]) if tools["packages"]["pytest"] else None
    if pytest:
        (docs / "phase5-validation.pytest.log").write_text(pytest["output"], encoding="utf-8")
    lint = run(["ruff", "check", "app", "mcp_server", "tests"]) if shutil.which("ruff") else None
    if lint:
        (docs / "phase5-validation.ruff.log").write_text(lint["output"], encoding="utf-8")
    record = {
        "generated_at": datetime.now(ZoneInfo("Asia/Kolkata")).isoformat(),
        "python": platform.python_version(), "availability": tools,
        "runtime": runtime, "integration": integration, "integration_modules": modules,
        "missing_integration_modules": [name for name in _INTEGRATIONS if name not in modules],
        "graph_smoke": graph, "python311_grammar": syntax, "workflows": workflows,
        "package_download_probe": package_probe, "pytest": pytest, "ruff": lint,
        "live_model_calls": False, "external_github_writes": False,
        "live_tracing_exports": False, "eval_accuracy_measured": False,
    }
    (docs / "phase5-validation.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    (docs / "phase5-validation.graph-smoke.json").write_text(
        json.dumps(graph, indent=2) + "\n", encoding="utf-8",
    )
    unavailable = [name for name in ["langgraph", "anthropic", "chromadb", "langfuse", "pytest", "ruff"]
                   if tools["packages"][name] is None]
    binary_missing = [name for name, value in tools["scanner_binaries"].items() if value is None]
    rows = [
        ("Runtime unittest checks", f'{runtime["test_count"]} tests; exit {runtime["exit_code"]}; skipped {runtime["skipped"]}'),
        ("Optional integrations", f'{integration["test_count"]} tests; exit {integration["exit_code"]}; skipped {integration["skipped"]}'),
        ("LangGraph topology smoke", graph["status"] + "; " + graph.get("error_code", "no error code")),
        ("Python runtime", record["python"]),
        ("Python 3.11 grammar", f'{syntax["files"]} files; {len(syntax["errors"])} errors; grammar check only'),
        ("Workflow static checks", f'{workflows["status"]}; {len(workflows["files"])} files; {workflows.get("inline_python_count", 0)} Python snippets compiled'),
        ("pytest", "exit " + str(pytest["exit_code"]) if pytest else "Unavailable"),
        ("Ruff", "exit " + str(lint["exit_code"]) if lint else "Unavailable"),
        ("Docker binary", "Present; see real integration results" if tools["docker_binary"] else "Unavailable"),
        ("Python 3.11 binary", "Present; this script used the runtime above" if tools["python311_binary"] else "Unavailable"),
        ("Package download probe", package_probe["status"] + "; no packages installed"),
    ]
    lines = ["# Phase 5 validation", "",
             f'Generated by `python scripts/verify_phase5.py` at {record["generated_at"]}.', "",
             "| Check | Measured result |", "| --- | --- |"]
    lines.extend(f"| {name} | {result} |" for name, result in rows)
    lines.extend([
        "", "Runtime tests exercise actual SQLite state, serializers, authorization, bounded prompt/context parsing, replay defenses, HTTP boundaries, tracing redaction/queue behavior, and comment-outbox logic. Tests explicitly replace GitHub, model, graph, tracing and Docker boundaries where their packages or services are unavailable. A mocked boundary is not a live integration.",
        "", "The optional integrations distinguish real LangGraph/SQLite interrupt/resume; the Anthropic SDK over mock HTTP; real local Chroma storage; a prebuilt local Docker sandbox; and the installed Langfuse SDK interface with tracing disabled and an isolated OpenTelemetry provider. The Langfuse check does not verify trace delivery or remote export. Skipped integrations remain unverified. The synthetic graph topology smoke never supplies human approval or performs security analysis.",
        "", "Workflow checks parse YAML, reject duplicate keys, preserve GitHub's `on` key, and compile inline Python heredocs. They also check privileged PR workflows for checkout and direct event interpolation. These are bounded static checks; GitHub Actions was not executed here, and this script does not replace actionlint or a live workflow run.",
        "", "Unavailable optional packages: " + (", ".join(unavailable) or "None") + ". Missing scanner executables: " + (", ".join(binary_missing) or "None") + ". Availability is measured during this run; any package-transfer failure is recorded separately in the JSON report without installing dependencies.",
        "", "No live Claude calls, remote Langfuse exports, GitHub comments, branches, commits, or merges were performed by this validation. No repository or generated regression code executes on the host; target execution belongs only to the optional Docker suite.",
        "", "This report measures implementation checks and their latency, not triage accuracy or fix effectiveness. Precision/recall, false-positive reduction, verified fix success, scan latency, and provider cost require the Phase 6 benchmark harness. No evaluation metric is invented or hardcoded here.", "",
    ])
    (docs / "phase5-validation.md").write_text("\n".join(lines), encoding="utf-8")
    print(f'Runtime: {runtime["test_count"]}; exit {runtime["exit_code"]}; skipped {runtime["skipped"]}')
    print(f'Optional integrations: {integration["test_count"]}; exit {integration["exit_code"]}; skipped {integration["skipped"]}')
    print(f'Workflow checks: {workflows["status"]}; snippets {workflows.get("inline_python_count", 0)}')
    print(f'Python 3.11 grammar: {syntax["files"]} files; errors {len(syntax["errors"])}')
    print("Report: docs/phase5-validation.md")
    return int(bool(
        runtime["exit_code"] or integration["exit_code"] or syntax["errors"]
        or graph["status"] in {"error", "unexpected_completion"}
        or workflows["status"] == "failed"
        or (pytest and pytest["exit_code"]) or (lint and lint["exit_code"])
    ))


if __name__ == "__main__":
    raise SystemExit(main())
