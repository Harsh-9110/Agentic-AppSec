"""Validate implementation separately from the recorded benchmark's availability."""

from __future__ import annotations

import ast
import importlib.util
import json
import platform
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.verify_phase5 import availability, run, workflow_checks  # noqa: E402


def main() -> int:
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    runtime = run([sys.executable, "-m", "unittest", "discover", "-s", "tests/runtime", "-v"])
    (docs / "phase6-unittest.log").write_text(runtime["output"], encoding="utf-8")
    integration = run([sys.executable, "-m", "unittest", "tests.test_graph_integration",
                       "tests.test_llm_integration", "tests.test_rag_integration",
                       "tests.test_sandbox_integration", "tests.test_tracing_integration", "-v"])
    (docs / "phase6-integration.log").write_text(integration["output"], encoding="utf-8")
    syntax_errors, source_count = [], 0
    for directory in ["app", "mcp_server", "tests", "scripts", "evals"]:
        for path in (ROOT / directory).rglob("*.py"):
            if "fixtures" in path.parts or "data" in path.relative_to(ROOT).parts[:2]:
                continue
            source_count += 1
            try:
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 11))
            except SyntaxError as error:
                syntax_errors.append(str(path.relative_to(ROOT)) + ": " + error.msg)
    workflows = workflow_checks()
    pytest = run([sys.executable, "-m", "pytest", "-q"]) if importlib.util.find_spec("pytest") else None
    lint = run(["ruff", "check", "app", "mcp_server", "tests", "evals"]) if shutil.which("ruff") else None
    for label, result in [("pytest", pytest), ("ruff", lint)]:
        if result:
            (docs / f"phase6-{label}.log").write_text(result["output"], encoding="utf-8")
    evaluation = {"status": "unavailable", "reason": "run_python_m_evals_first"}
    results_path = ROOT / "evals/results.json"
    if results_path.is_file():
        from evals.models import CaseResult, ModelPricing
        from evals.metrics import compute_metrics
        from evals.runner import file_sha256

        payload = json.loads(results_path.read_text(encoding="utf-8"))
        cases = [CaseResult.model_validate(row) for row in payload["cases"]]
        prices = [ModelPricing.model_validate(row) for row in payload["config"].get("pricing") or []]
        summary = compute_metrics(cases, prices)
        complete = bool(cases) and all(case.scanner_status == "completed" and (
            payload["config"]["requested_mode"] != "pipeline" or (
                case.triage_status == "completed" and case.fix_status == "completed"
                and case.review is not None and case.review.status == "completed"
            )) for case in cases)
        evaluation = {"status": "complete" if complete else "blocked_or_incomplete",
                      "run_id": payload["run_id"], "cases": len(cases),
                      "actual_scanner_attempts": sum("scanner" in case.stage_latency_ms for case in cases),
                      "complete_scans": summary.cases_complete_scans,
                      "model_calls": summary.tokens.calls,
                      "summary_reproduced": summary.model_dump(mode="json") == payload["summary"],
                      "files": {name: file_sha256(ROOT / "evals" / name) for name in [
                          "results.json", "results.md", "results-chart.png", "results-chart.svg", "observations.jsonl"]}}
    record = {"generated_at": datetime.now(UTC).isoformat(), "python": platform.python_version(),
              "runtime": runtime, "integration": integration, "availability": availability(),
              "python311_grammar": {"files": source_count, "errors": syntax_errors},
              "workflows": workflows, "pytest": pytest, "ruff": lint, "evaluation": evaluation}
    (docs / "phase6-validation.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    rows = [
        ("Runtime unit checks", f'{runtime["test_count"]} tests; exit {runtime["exit_code"]}; skipped {runtime["skipped"]}'),
        ("Optional integrations", f'{integration["test_count"]} tests; exit {integration["exit_code"]}; skipped {integration["skipped"]}'),
        ("Python runtime", record["python"]),
        ("Python 3.11 grammar", f'{source_count} files; {len(syntax_errors)} syntax errors; grammar only'),
        ("Workflow static checks", workflows["status"]),
        ("pytest", "Unavailable" if pytest is None else "exit " + str(pytest["exit_code"])),
        ("Ruff", "Unavailable" if lint is None else "exit " + str(lint["exit_code"])),
        ("Benchmark state", evaluation["status"]),
        ("Benchmark records / actual scanner attempts / completed scans",
         f'{evaluation.get("cases", 0)} / {evaluation.get("actual_scanner_attempts", 0)} / {evaluation.get("complete_scans", 0)}'),
        ("Observed model calls", str(evaluation.get("model_calls", 0))),
        ("Cached summary independently recomputed", str(evaluation.get("summary_reproduced", False))),
    ]
    lines = ["# Phase 6 validation", "", f'Generated by `python scripts/verify_phase6.py` at {record["generated_at"]}.', "",
             "| Check | Measured result |", "| --- | --- |"]
    lines += [f"| {name} | {value} |" for name, value in rows]
    lines += ["", "Unit checks validate formulas, ambiguity/abstention handling, immutable source loading, environment failures, usage accounting, safe runner boundaries, report regeneration and actual Matplotlib export. Synthetic unit observations never enter benchmark results. Existing security/storage/approval checks also run. External SDK, GitHub, Docker and model boundaries are mocked or explicitly skipped where unavailable.",
              "", "The benchmark results are separate observations from the real runner. A failed scanner probe is not a completed scan. Missing external source is inventory without an attempted scan. No unavailable stage is counted as a clean result, free model call, false-positive reduction or successful fix. See `evals/results.md` and its raw observations/provisioning provenance.",
              "", "This verifier does not rerun paid model calls or fetch benchmark source. Run `python -m evals` first with explicit configuration. It returns 2 when benchmark observations are incomplete even if implementation unit checks pass. Missing Python 3.11, pytest, Ruff, scanner binaries, Docker or optional SDKs remain unverified; a grammar check is not execution on Python 3.11.",
              "", "No repository regression code executes on the host. Candidate/test execution belongs only to the configured no-network Docker sandbox. This validation does not create human approvals, comments, branches, commits or merges.", ""]
    (docs / "phase6-validation.md").write_text("\n".join(lines), encoding="utf-8")
    print(f'Runtime: {runtime["test_count"]}; exit {runtime["exit_code"]}; skipped {runtime["skipped"]}')
    print(f'Optional integrations: {integration["test_count"]}; exit {integration["exit_code"]}; skipped {integration["skipped"]}')
    print("Benchmark: " + evaluation["status"])
    print("Report: docs/phase6-validation.md")
    if (runtime["exit_code"] or integration["exit_code"] or syntax_errors or workflows["status"] != "passed"
            or (pytest and pytest["exit_code"]) or (lint and lint["exit_code"])
            or evaluation.get("summary_reproduced") is not True):
        return 1
    return 0 if evaluation["status"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
