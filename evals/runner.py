"""Run actual scanner/agent boundaries; unavailable dependencies are never simulated.

Benchmark source is parsed and copied as data. Generated tests and candidate code
execute only through the production no-network DockerSandbox. Ground-truth labels
are consumed by scoring, never added to model prompts.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import platform
import re
import shutil
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.audit import audit, configure_audit_logging
from app.llm.base import LLMError, LLMProvider
from app.schemas.fixes import FixReport
from app.schemas.review import ReviewReport
from app.schemas.scanning import ScanReport
from app.tools.paths import validate_changed_files
from app.tools.scanners import run_bandit, run_semgrep, run_trivy
from evals.models import CaseResult, GroundTruthIssue, IndependentFixEvidence, LLMCallRecord, ModelPricing

ROOT = Path(__file__).resolve().parents[1]
SCANNERS = {"semgrep": run_semgrep, "bandit": run_bandit, "trivy": run_trivy}


class EvalError(ValueError):
    """Fixed public codes only; no provider output or repository bytes."""


class EvalSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APPSEC_", extra="ignore", hide_input_in_errors=True,
                                     populate_by_name=True)
    anthropic_api_key: SecretStr | None = Field(
        default=None, validation_alias=AliasChoices("ANTHROPIC_API_KEY", "APPSEC_ANTHROPIC_API_KEY"))
    llm_model: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    rag_path: Path = Path("data/chroma")
    llm_timeout_seconds: float = Field(default=45, ge=1, le=120)
    llm_max_output_tokens: int = Field(default=1200, ge=256, le=4096)
    fix_llm_max_output_tokens: int = Field(default=3000, ge=512, le=8192)
    reviewer_max_output_tokens: int = Field(default=1600, ge=512, le=4096)
    triage_max_findings: int = Field(default=50, ge=1, le=300)
    triage_total_timeout_seconds: float = Field(default=180, ge=1, le=1800)
    fixes_max_findings: int = Field(default=3, ge=1, le=20)
    fixes_max_retries: int = Field(default=2, ge=0, le=2)
    fixes_total_timeout_seconds: float = Field(default=600, ge=1, le=3600)
    review_total_timeout_seconds: float = Field(default=180, ge=1, le=1800)
    sandbox_image: str = Field(default="agentic-appsec-sandbox:0.3.0",
                               pattern=r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,200}$")
    sandbox_timeout_seconds: int = Field(default=120, ge=10, le=300)
    sandbox_docker_host: str | None = Field(default=None, pattern=r"^unix:///[^\s,]+$")

    @field_validator("llm_model", "sandbox_docker_host", mode="before")
    @classmethod
    def empty_is_unconfigured(cls, value: object) -> object:
        return None if value == "" else value


class CaseSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    case_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,160}$")
    benchmark: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,100}$")
    root: Path
    files: list[str] = Field(min_length=1, max_length=300)
    ground_truth: list[GroundTruthIssue]
    source_hashes: dict[str, str] = Field(default_factory=dict)


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_authored_cases() -> list[CaseSpec]:
    root = ROOT / "evals/fixtures"
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1:
        raise EvalError("fixture_manifest_version")
    result = []
    for case in manifest["cases"]:
        spec = CaseSpec(case_id=case["case_id"], benchmark=manifest["benchmark"], root=root,
                        files=case["files"], ground_truth=case["ground_truth"],
                        source_hashes={name: manifest["fixture_sources"][name]["sha256"]
                                       for name in case["files"]})
        validate_spec(spec)
        result.append(spec)
    if not result or len(result) > 100 or len({c.case_id for c in result}) != len(result):
        raise EvalError("invalid_fixture_cases")
    return result


def validate_spec(spec: CaseSpec) -> None:
    selected = validate_changed_files(spec.root, spec.files)
    if selected != spec.files or any(issue.file not in selected for issue in spec.ground_truth):
        raise EvalError("invalid_ground_truth_path")
    for name in selected:
        if name not in spec.source_hashes or not re.fullmatch(r"[0-9a-f]{64}", spec.source_hashes[name]):
            raise EvalError("missing_source_hash")
        if file_sha256(spec.root / name) != spec.source_hashes[name]:
            raise EvalError("source_hash_mismatch")
        lines = len((spec.root / name).read_text(encoding="utf-8").splitlines())
        if any(issue.end_line > lines for issue in spec.ground_truth if issue.file == name):
            raise EvalError("ground_truth_line_outside_source")


def load_external_cases(data_dir: Path) -> tuple[list[CaseSpec], list[CaseResult], dict]:
    from evals.benchmarks import ProvisionResult, load_benchmark_cases

    manifest_path = ROOT / "evals/benchmarks.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    loaded = load_benchmark_cases(data_dir)
    groups: dict[tuple[str, str], list] = {}
    for case in loaded:
        groups.setdefault((case.benchmark, case.file), []).append(case)
    specs = []
    for (benchmark, name), cases in groups.items():
        first = cases[0]
        specs.append(CaseSpec(
            case_id=benchmark + ":" + hashlib.sha256(name.encode()).hexdigest()[:16],
            benchmark=benchmark, root=first.root, files=[name],
            ground_truth=[GroundTruthIssue(
                issue_id=case.id, file=case.file, start_line=case.line, end_line=case.end_line,
                cwe=[case.cwe] if isinstance(case.cwe, str) else case.cwe,
                true_positive=case.verdict == "true_positive", rationale=case.reasoning,
            ) for case in cases], source_hashes={name: first.source_sha256},
        ))
    available = {spec.benchmark for spec in specs}
    unavailable = []
    for benchmark in manifest["benchmarks"]:
        if benchmark["id"] not in available:
            unavailable.append(CaseResult(
                case_id=benchmark["id"] + ":source-unavailable", benchmark=benchmark["id"],
                scanner_status="unavailable", triage_status="unavailable", fix_status="unavailable",
                notes=["pinned_external_source_unavailable", "no_scan_attempt_or_accuracy_denominator",
                       "provision_with_python_m_evals_benchmarks"],
            ))
    provenance = {"manifest_sha256": file_sha256(manifest_path), "revisions": [
        {"benchmark": b["id"], "repository": b["repository"], "revision": b["revision"],
         "expected_labelled_issues": len(b["ground_truth"])} for b in manifest["benchmarks"]]}
    receipt = data_dir / "provisioning.json"
    if receipt.is_file() and not receipt.is_symlink() and receipt.stat().st_size <= 100_000:
        try:
            provenance["provisioning"] = [ProvisionResult.model_validate(row).model_dump(mode="json")
                                           for row in json.loads(receipt.read_text())["benchmarks"]]
        except (ValueError, KeyError, TypeError):
            provenance["provisioning_status"] = "receipt_invalid"
    return specs, unavailable, provenance


class CountingProvider:
    """Observe every actual provider call, including retries and rejected output."""
    def __init__(self, provider: LLMProvider, records: list[LLMCallRecord], model: str):
        self.provider, self.records, self.model = provider, records, model
        self.stage = "triage"

    async def complete_structured(self, **kwargs: Any):
        start = time.perf_counter()
        try:
            response = await self.provider.complete_structured(**kwargs)
        except BaseException as error:
            self.records.append(LLMCallRecord(
                stage=self.stage, provider="anthropic", model=self.model, status="error",
                usage=error.usage if isinstance(error, LLMError) else None,
                latency_ms=(time.perf_counter() - start) * 1000,
                error_code=error.code if isinstance(error, LLMError) else "provider_unavailable",
            ))
            raise
        self.records.append(LLMCallRecord(
            stage=self.stage, provider=response.provider, model=response.model, status="completed",
            usage=response.usage, latency_ms=(time.perf_counter() - start) * 1000))
        return response


async def run_pipeline(report: ScanReport, snapshot: Path, settings: EvalSettings,
                       result: CaseResult) -> None:
    # No fake retriever or provider is substituted when provisioning is missing.
    if not settings.anthropic_api_key or not settings.anthropic_api_key.get_secret_value().strip() or not settings.llm_model:
        result.triage_status = "unavailable"
        result.fix_status = "unavailable"
        result.notes.append("model_not_configured")
        return
    if not importlib.util.find_spec("anthropic") or not importlib.util.find_spec("chromadb"):
        result.triage_status = "unavailable"
        result.fix_status = "unavailable"
        result.notes.append("model_or_rag_sdk_unavailable")
        return
    from app.agents.fixer import FixerAgent
    from app.agents.reviewer import ReviewerAgent
    from app.agents.triage import TriageAgent
    from app.llm.anthropic import AnthropicProvider
    from app.rag.index import ChromaKnowledgeIndex
    from app.sandbox.docker_runner import DockerSandbox

    try:
        retriever = ChromaKnowledgeIndex(settings.rag_path)
        await asyncio.to_thread(retriever.status)
    except Exception:
        result.triage_status = "unavailable"
        result.fix_status = "unavailable"
        result.notes.append("rag_index_unavailable")
        return
    async with AnthropicProvider(
        settings.anthropic_api_key.get_secret_value(), settings.llm_model,
        timeout_seconds=settings.llm_timeout_seconds, max_output_tokens=settings.llm_max_output_tokens,
    ) as provider:
        observed = CountingProvider(provider, result.llm_calls, settings.llm_model)
        started = time.perf_counter()
        try:
            result.triage = await asyncio.wait_for(TriageAgent(
                observed, retriever, max_findings=settings.triage_max_findings,
            ).triage(report.findings, snapshot, trace_id=report.trace_id), settings.triage_total_timeout_seconds)
            result.triage_status = result.triage.status
        except Exception:
            result.triage_status, result.fix_status = "error", "unavailable"
            result.notes.append("triage_failed_or_timed_out")
            return
        finally:
            result.stage_latency_ms["triage"] = (time.perf_counter() - started) * 1000
        report = ScanReport.model_validate_json(report.model_copy(update={"triage": result.triage}).model_dump_json(round_trip=True))
        positives = report.confirmed_true_positives
        if not positives:
            result.fixes = FixReport(trace_id=report.trace_id, outcomes=[])
            result.review = ReviewReport(trace_id=report.trace_id, outcomes=[])
            result.fix_status = "completed" if result.triage_status == "completed" else "partial"
            return
        if shutil.which("docker") is None:
            result.fix_status = "unavailable"
            result.notes.append("docker_unavailable")
            return
        sandbox = DockerSandbox(image=settings.sandbox_image,
                                timeout_seconds=settings.sandbox_timeout_seconds,
                                docker_host=settings.sandbox_docker_host)
        observed.stage, provider.max_output_tokens = "fixer", settings.fix_llm_max_output_tokens
        started = time.perf_counter()
        try:
            result.fixes = await asyncio.wait_for(FixerAgent(
                observed, retriever, sandbox, max_findings=settings.fixes_max_findings,
                max_retries=settings.fixes_max_retries,
            ).fix(positives, snapshot, report.changed_files, trace_id=report.trace_id), settings.fixes_total_timeout_seconds)
            result.fix_status = result.fixes.status
        except Exception:
            result.fix_status = "error"
            result.notes.append("fixer_failed_or_timed_out")
            return
        finally:
            result.stage_latency_ms["fixer"] = (time.perf_counter() - started) * 1000
        # A second fresh sandbox run supplies evaluation evidence, rather than
        # counting the fixer's own status flag as measured success.
        by_id = {finding.id: finding for finding in positives}
        for outcome in result.fixes.outcomes:
            # Failed candidates also need independent observations. Restricting
            # the denominator to the fixer's apparent successes biases the rate.
            patches = [attempt.patch for attempt in outcome.attempts if attempt.patch is not None]
            if not patches:
                continue
            patch = patches[-1]
            started = time.perf_counter()
            try:
                fresh = await sandbox.verify(snapshot, report.changed_files, by_id[outcome.finding_id], patch,
                                             trace_id=report.trace_id)
                result.independent_fixes.append(IndependentFixEvidence(
                    finding_id=outcome.finding_id, candidate_sha256=patch.candidate_sha256,
                    status="completed", verification=fresh))
            except Exception:
                result.independent_fixes.append(IndependentFixEvidence(
                    finding_id=outcome.finding_id, candidate_sha256=patch.candidate_sha256,
                    status="error", error_code="independent_verification_failed"))
            finally:
                result.stage_latency_ms["independent_verification"] = result.stage_latency_ms.get("independent_verification", 0) + (time.perf_counter() - started) * 1000
        observed.stage, provider.max_output_tokens = "reviewer", settings.reviewer_max_output_tokens
        started = time.perf_counter()
        try:
            result.review = await asyncio.wait_for(ReviewerAgent(observed, retriever).review(
                report.findings, result.fixes, snapshot, trace_id=report.trace_id,
            ), settings.review_total_timeout_seconds)
        except Exception:
            result.notes.append("reviewer_failed_or_timed_out")
            result.fix_status = "partial"
        finally:
            result.stage_latency_ms["reviewer"] = (time.perf_counter() - started) * 1000


async def evaluate_case(spec: CaseSpec, settings: EvalSettings, *, mode: str,
                        scanners: list[str], timeout: int, repetition: int = 1) -> CaseResult:
    started = time.perf_counter()
    result = CaseResult(case_id=f"{spec.case_id}:run-{repetition}", benchmark=spec.benchmark, requested_mode=mode,
                        trace_id=str(uuid4()),
                        ground_truth=spec.ground_truth, requested_scanners=scanners)
    try:
        validate_spec(spec)
        with tempfile.TemporaryDirectory(prefix="appsec-eval-") as folder:
            snapshot = Path(folder)
            # Only selected validated bytes enter the private immutable baseline.
            for name in spec.files:
                target = snapshot / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((spec.root / name).read_bytes())
                target.chmod(0o400)
                if file_sha256(target) != spec.source_hashes[name]:
                    raise EvalError("source_changed_during_copy")
            scan_start = time.perf_counter()
            scan_results = await asyncio.gather(*[
                SCANNERS[name](snapshot, spec.files, timeout_seconds=timeout) for name in scanners])
            result.stage_latency_ms["scanner"] = (time.perf_counter() - scan_start) * 1000
            report = ScanReport(scan_id=str(uuid4()), trace_id=result.trace_id, changed_files=spec.files,
                                results=scan_results)
            result.findings = report.findings
            result.scanner_statuses = {item.scanner.value: item.status.value for item in scan_results}
            result.scanner_errors = {item.scanner.value: item.error for item in scan_results if item.error}
            for item in scan_results:
                audit("scanner_finished", report.trace_id, scan_id=report.scan_id,
                      scanner=item.scanner.value, status=item.status.value,
                      findings=len(item.findings), duration_ms=item.duration_ms)
            completed = any(item.status == "completed" for item in scan_results)
            failed = any(item.status == "error" for item in scan_results)
            result.scanner_status = ("completed" if completed and not failed and not report.excluded_files else
                                     "partial" if completed else "unavailable" if all(
                                         shutil.which(item.scanner.value) is None for item in scan_results if item.status == "error"
                                     ) else "error")
            if failed:
                result.notes.append("one_or_more_scanners_failed_or_unavailable")
            if mode == "pipeline" and result.scanner_status == "completed":
                await run_pipeline(report, snapshot, settings, result)
            elif mode == "pipeline":
                result.triage_status = result.fix_status = "unavailable"
                result.notes.append("upstream_scanner_coverage_incomplete")
    except Exception:
        result.scanner_status = "error" if result.scanner_status == "not_run" else result.scanner_status
        result.notes.append("case_failed_or_source_validation_failed")
    finally:
        result.latency_ms = (time.perf_counter() - started) * 1000
    return CaseResult.model_validate_json(result.model_dump_json(round_trip=True))


def environment() -> dict:
    packages = {}
    for name in ["semgrep", "bandit", "anthropic", "chromadb", "langgraph", "matplotlib"]:
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    return {"python": platform.python_version(), "executables": {
        name: shutil.which(name) is not None for name in [*SCANNERS, "docker"]}, "packages": packages}


def load_pricing(path: Path | None) -> list[ModelPricing] | None:
    if path is None:
        return None
    if path.is_symlink() or path.stat().st_size > 100_000:
        raise EvalError("invalid_pricing_file")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list) or len(data) > 50:
        raise EvalError("invalid_pricing_file")
    return [ModelPricing.model_validate(row) for row in data]


async def run_evaluation(args: argparse.Namespace) -> dict:
    from evals.metrics import compute_metrics

    settings = EvalSettings(_env_file=args.env_file)
    if args.rag_path is not None:
        settings.rag_path = args.rag_path
    specs = load_authored_cases() if args.benchmark in {"all", "authored"} else []
    external_specs, unavailable, external_provenance = load_external_cases(args.external_root)
    if args.benchmark != "authored":
        specs += [s for s in external_specs if args.benchmark == "all" or s.benchmark == args.benchmark]
        cases = [c.model_copy(update={"requested_scanners": args.scanners, "requested_mode": args.mode}) for c in unavailable
                 if args.benchmark == "all" or c.benchmark == args.benchmark]
    else:
        cases = []
    pricing = load_pricing(args.pricing)
    # Preserve observations before aggregation/plotting. A reporting failure
    # must not erase usage already incurred by real provider calls.
    args.output_dir.mkdir(parents=True, exist_ok=True)
    with (args.output_dir / "observations.jsonl").open("w", encoding="utf-8") as journal:
        def record(case: CaseResult) -> None:
            journal.write(case.model_dump_json(round_trip=True) + "\n")
            journal.flush()
            os.fsync(journal.fileno())

        for case in cases:
            record(case)
        for repetition in range(1, args.repeat + 1):
            for spec in specs:
                case = await evaluate_case(spec, settings, mode=args.mode, scanners=args.scanners,
                                           timeout=args.scanner_timeout, repetition=repetition)
                cases.append(case)
                record(case)
    summary = compute_metrics(cases, pricing=pricing)
    return {"schema_version": 1, "generated_at": datetime.now(UTC).isoformat(), "run_id": str(uuid4()),
            "config": {"requested_mode": args.mode, "scanners": args.scanners, "repetitions": args.repeat,
                       "seed": 0, "model": settings.llm_model, "pricing_supplied": pricing is not None,
                       "pricing": [row.model_dump(mode="json") for row in pricing] if pricing is not None else None,
                       "pricing_file_sha256": file_sha256(args.pricing) if args.pricing else None,
                       "scanner_timeout_seconds": args.scanner_timeout},
            "environment": environment(), "cases": [c.model_dump(mode="json", round_trip=True) for c in cases],
            "summary": summary.model_dump(mode="json"),
            "provenance": {"fixture_manifest_sha256": file_sha256(ROOT / "evals/fixtures/manifest.json"),
                           "scanner_policy_sha256": file_sha256(ROOT / "app/tools/semgrep-rules.yml"),
                           "external": external_provenance, "scope": "curated file subsets; not full applications"},
            "limitations": ["Unmatched or ambiguous alerts are not labelled automatically.",
                            "Ground truth is hand-authored and has no independent second annotator.",
                            "Generated tests and scanner cleanliness do not prove semantic correctness.",
                            "Repeated inputs measure repeatability, not independent statistical samples.",
                            "Missing stages, prices, source files and usage remain unavailable.",
                            "No human approval, GitHub comment, branch, commit or merge is performed by evaluation."]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["scan", "pipeline"], default="scan")
    parser.add_argument("--benchmark", choices=["all", "authored", "juice-shop", "dvwa"], default="all")
    parser.add_argument("--scanners", nargs="+", choices=list(SCANNERS), default=list(SCANNERS))
    parser.add_argument("--repeat", type=int, choices=range(1, 11), default=1)
    parser.add_argument("--scanner-timeout", type=int, choices=range(1, 601), default=120)
    parser.add_argument("--external-root", type=Path, default=ROOT / "evals/data/upstream")
    parser.add_argument("--env-file", type=Path)
    parser.add_argument("--rag-path", type=Path)
    parser.add_argument("--pricing", type=Path, help="explicit per-model USD rates per million tokens")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "evals")
    args = parser.parse_args()
    if len(args.scanners) != len(set(args.scanners)):
        parser.error("scanner names must be unique")
    configure_audit_logging()
    try:
        result = asyncio.run(run_evaluation(args))
        args.output_dir.mkdir(parents=True, exist_ok=True)
        output = args.output_dir / "results.json"
        output.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        from evals.reporting import write_reports
        write_reports(result, args.output_dir)
    except Exception:
        print("Evaluation could not finish; check dependency, manifest and output configuration.")
        return 2
    print(f"Observed {len(result['cases'])} cases; complete scans: {result['summary']['cases_complete_scans']}.")
    print("Results: " + str(output))
    complete = all(case["scanner_status"] == "completed" and (args.mode != "pipeline" or (
        case["triage_status"] == "completed" and case["fix_status"] == "completed"
    )) for case in result["cases"])
    return 0 if complete and result["cases"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
