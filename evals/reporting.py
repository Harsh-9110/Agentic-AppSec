"""Regenerate evaluation tables and precise charts from recorded observations.

No scanner, model, repository code, or generated test is executed here. The
stored summary is ignored: metrics are recomputed from validated cases and the
explicit, nonsecret pricing policy retained in the input JSON.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import textwrap
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from evals.models import CaseResult, EvaluationSummary, ModelPricing

MAX_RESULTS_BYTES = 50000000


class ReportingError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class BenchmarkView:
    name: str
    case_entries: int
    attempts: int
    source_unavailable_entries: int
    completed_scans: int
    completed_triage: int
    raw_findings: int | None
    retained_findings: int | None
    complete_scan_ms: float | None
    failed_attempt_ms: float | None
    summary: EvaluationSummary


@dataclass(frozen=True)
class ReportData:
    source: dict[str, Any]
    cases: tuple[CaseResult, ...]
    summary: EvaluationSummary
    benchmarks: tuple[BenchmarkView, ...]
    observation_sha256: str
    full_pipeline_ms: float | None
    full_pipeline_measurements: int


def _json(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ReportingError("invalid_results_json") from None


def _complete_triage(case: CaseResult) -> bool:
    return bool(
        case.scanner_status == "completed" and case.triage_status == "completed"
        and case.triage is not None and case.triage.status == "completed"
        and not case.triage.unprocessed_finding_ids
        and {outcome.finding_id for outcome in case.triage.outcomes}
        == {finding.id for finding in case.findings}
        and all(outcome.status == "completed" and outcome.decision is not None
                and outcome.error_code is None and not outcome.injection_signals
                for outcome in case.triage.outcomes)
    )


def prepare_report(results: dict[str, Any]) -> ReportData:
    from evals.metrics import compute_metrics

    if not isinstance(results, dict) or results.get("schema_version") != 1:
        raise ReportingError("unsupported_results_schema")
    if not isinstance(results.get("cases"), list) or not isinstance(results.get("config"), dict):
        raise ReportingError("invalid_results_schema")
    try:
        # JSON validation preserves strict nested enum semantics in LLM outputs.
        cases = tuple(CaseResult.model_validate_json(_json(case)) for case in results["cases"])
        raw_pricing = results["config"].get("pricing")
        if raw_pricing is not None and not isinstance(raw_pricing, list):
            raise ReportingError("invalid_pricing_policy")
        pricing = [ModelPricing.model_validate_json(_json(row)) for row in raw_pricing] if raw_pricing else None
        summary = compute_metrics(list(cases), pricing=pricing)
        groups: dict[str, list[CaseResult]] = {}
        for case in cases:
            groups.setdefault(case.benchmark, []).append(case)
        views: list[BenchmarkView] = []
        for name, group in sorted(groups.items()):
            group_summary = compute_metrics(group, pricing=pricing)
            complete = [case for case in group if case.scanner_status == "completed"]
            triaged = [case for case in complete if _complete_triage(case)]
            raw = sum(len(case.findings) for case in complete) if complete else None
            retained = sum(
                len(case.findings) - len(case.triage.suppressed_finding_ids) for case in triaged
            ) if complete and len(triaged) == len(complete) else None
            views.append(BenchmarkView(
                name=name, case_entries=len(group),
                attempts=sum("scanner" in case.stage_latency_ms for case in group),
                source_unavailable_entries=sum(
                    "scanner" not in case.stage_latency_ms and case.scanner_status == "unavailable"
                    for case in group
                ), completed_scans=len(complete),
                completed_triage=len(triaged), raw_findings=raw, retained_findings=retained,
                complete_scan_ms=group_summary.latency.average_scan_ms,
                failed_attempt_ms=group_summary.latency.average_failure_probe_ms,
                summary=group_summary,
            ))
        observations = {
            "cases": [case.model_dump(mode="json", round_trip=True) for case in cases],
            "config": results["config"], "provenance": results.get("provenance", {}),
        }
        fingerprint = hashlib.sha256(_json(observations).encode("utf-8")).hexdigest()
    except ReportingError:
        raise
    except (ValidationError, TypeError, ValueError, AttributeError, UnicodeError):
        raise ReportingError("invalid_recorded_observations") from None
    return ReportData(
        source=results, cases=cases, summary=summary, benchmarks=tuple(views),
        observation_sha256=fingerprint, full_pipeline_ms=summary.latency.average_pipeline_ms,
        full_pipeline_measurements=summary.latency.complete_pipeline_measurements,
    )


def _md(value: Any) -> str:
    text = str(value)
    text = " ".join(text.split())
    return html.escape(text, quote=True).replace("|", "&#124;").replace("`", "&#96;")


def _plot_text(value: Any, limit: int = 48) -> str:
    text = "".join(char for char in str(value) if not unicodedata.category(char).startswith("C"))
    text = " ".join(text.split()).replace("$", "＄")
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _number(value: float | int | None, *, percent: bool = False, usd: bool = False) -> str:
    if value is None:
        return "N/A"
    if not math.isfinite(value):
        raise ReportingError("nonfinite_computed_metric")
    if percent:
        return f"{value * 100:.2f}%"
    if usd:
        return "$" + format(value, ".8g")
    return str(value) if type(value) is int else format(value, ".6g")


def _reason(reason: str | None, fallback: str = "No eligible observations") -> str:
    return reason.replace("_", " ") if reason else fallback


def _coverage(metric: Any, total: int) -> str:
    numerator, denominator = getattr(metric, "numerator", None), getattr(metric, "denominator", None)
    counts = f"{numerator}/{denominator}" if numerator is not None and denominator is not None else "no denominator"
    return f"{counts}; {metric.evaluated_cases}/{total} cases; " + _reason(
        metric.unavailable_reason, "available" if metric.value is not None else "No valid denominator",
    )


def _metric_rows(data: ReportData) -> list[tuple[str, str, str]]:
    summary, total = data.summary, data.summary.cases_total
    pipeline_cases = sum(case.requested_mode == "pipeline" for case in data.cases)
    triage_coverage = (
        f"{summary.triage.evaluated_cases}/{total} cases; decision coverage "
        + _number(summary.triage.decision_coverage, percent=True)
    )
    return [
        ("Raw scanner precision / recall (issue-level)", _number(summary.raw.precision, percent=True)
         + " / " + _number(summary.raw.recall, percent=True),
         f"{summary.raw.evaluated_cases}/{total} cases; " + _reason(summary.raw.unavailable_reason, "available")),
        ("Retained system precision / recall (issue-level)",
         _number(summary.retained.precision, percent=True) + " / "
         + _number(summary.retained.recall, percent=True),
         f"{summary.retained.evaluated_cases}/{total} cases; "
         + _reason(summary.retained.unavailable_reason, "available")),
        ("False-positive reduction", _number(summary.false_positive_reduction.value, percent=True),
         _coverage(summary.false_positive_reduction, total)),
        ("Triage classifier precision (per alert, decided only)",
         _number(summary.triage.precision, percent=True),
         triage_coverage + "; " + _reason(summary.triage.unavailable_reason, "available")),
        ("Triage classifier recall (per alert, decided only)",
         _number(summary.triage.recall_decided_only, percent=True),
         triage_coverage + "; " + _reason(summary.triage.unavailable_reason, "available")),
        ("Triage recall with abstentions (per alert)",
         _number(summary.triage.recall_with_abstention, percent=True),
         triage_coverage + "; " + _reason(summary.triage.unavailable_reason, "available")),
        ("Fix success: fresh re-scan + tests", _number(summary.fix_success.value, percent=True),
         _coverage(summary.fix_success, total)),
        ("Conditional fix success (independently evaluated subset)",
         _number(summary.conditional_independent_fix_success.value, percent=True),
         _coverage(summary.conditional_independent_fix_success, total)),
        ("Verified fix yield over detected eligible true-positive issues",
         _number(summary.verified_fix_yield.value, percent=True),
         _coverage(summary.verified_fix_yield, total)),
        ("Reviewer-accepted fix success", _number(summary.reviewer_accepted_fix_success.value, percent=True),
         _coverage(summary.reviewer_accepted_fix_success, total)),
        ("Average completed scan attempt (ms)", _number(summary.latency.average_scan_ms),
         f"{summary.latency.completed_scan_measurements} measured completed scans"),
        ("Average failed scan/probe attempt (ms)", _number(summary.latency.average_failure_probe_ms),
         f"{summary.latency.failure_probe_measurements} measured failed/incomplete attempts"),
        ("Average full pipeline latency (ms)", _number(data.full_pipeline_ms),
         f"{data.full_pipeline_measurements} fully completed pipeline observations"),
        ("Average model cost per scan (USD)", _number(summary.cost.average_usd_per_scan, usd=True),
         f"{summary.cost.fully_priced_scans}/{pipeline_cases} fully priced pipeline entries; "
         + _reason(summary.cost.average_unavailable_reason, "available")),
        ("Conditional fully priced scan average (USD; subset)",
         _number(summary.cost.conditional_fully_priced_average_usd_per_scan, usd=True),
         f"{summary.cost.fully_priced_scans}/{pipeline_cases} fully priced pipeline entries; not a full-cohort mean"),
    ]


def render_markdown(results: dict[str, Any] | ReportData) -> str:
    data = results if isinstance(results, ReportData) else prepare_report(results)
    summary, source = data.summary, data.source
    attempts = sum(view.attempts for view in data.benchmarks)
    unavailable_sources = sum(view.source_unavailable_entries for view in data.benchmarks)
    rows = ["# Agentic AppSec Copilot evaluation results", "",
            f"Run: {_md(source.get('run_id', 'not recorded'))}. "
            f"Recorded: {_md(source.get('generated_at', 'not recorded'))}.", "",
            "Metrics below are recomputed from the recorded cases and explicit pricing policy. "
            "The input JSON's cached summary is not used. N/A means unavailable or no valid denominator; "
            "it is not a zero-percent result.", "",
            f"**Coverage:** {summary.cases_total} case entries; {attempts} recorded scanner-stage attempts; "
            f"{summary.cases_complete_scans} completed scanner results; "
            f"{unavailable_sources} source-unavailable entries without a scan attempt. "
            f"{summary.cases_excluded_from_accuracy} cases excluded from accuracy scoring. "
            f"{summary.tokens.calls} model calls recorded, {summary.tokens.observed_calls} with observed usage.", "",
            "| Metric | Measured value | Coverage / availability |",
            "| --- | --- | --- |"]
    rows.extend("| " + " | ".join(_md(value) for value in row) + " |" for row in _metric_rows(data))
    rows.extend(["", "## Benchmark coverage", "",
                 "| Benchmark | Complete / attempted / case entries | Source unavailable, not attempted | Observed raw / retained findings | Triage complete / completed scans | Fresh fix success | Completed / failed attempt ms |",
                 "| --- | --- | --- | --- | --- | --- | --- |"])
    for view in data.benchmarks:
        row = (view.name, f"{view.completed_scans}/{view.attempts}/{view.case_entries}",
               str(view.source_unavailable_entries),
               _number(view.raw_findings) + " / " + _number(view.retained_findings),
               f"{view.completed_triage}/{view.completed_scans}",
               _number(view.summary.fix_success.value, percent=True),
               _number(view.complete_scan_ms) + " / " + _number(view.failed_attempt_ms))
        rows.append("| " + " | ".join(_md(value) for value in row) + " |")
    if not data.benchmarks:
        rows.append("| No recorded observations | 0/0/0 | 0 | N/A / N/A | 0/0 | N/A | N/A / N/A |")
    rows.extend(["", "Raw and retained chart counts use completed scan runs. Retained totals appear only "
                 "when triage completed for that same cohort. Repeated runs remain separate observations. "
                 "Precision/recall score only findings with unambiguous ground-truth labels. "
                 "Raw/retained system precision and recall deduplicate ground-truth issues; "
                 "the separate classifier measures are per alert and report abstention coverage. "
                 "Failed-attempt latency measures error/provisioning overhead and is separate from "
                 "completed scan and full pipeline latency.", "",
                 "![Measured evaluation coverage and results](results-chart.png)", "",
                 "[SVG chart](results-chart.svg) · [Raw observations and provenance](results.json)", "",
                 "## Raw case records and stage errors", "",
                 "| Case | Benchmark | Mode | Scanner / triage / fixer | Observed findings | Attempt ms | Recorded notes |",
                 "| --- | --- | --- | --- | --- | --- | --- |"])
    for case in data.cases:
        count = len(case.findings) if case.scanner_status in {"completed", "partial"} else None
        notes = list(case.notes)
        notes.extend(f"{name}: {status}" for name, status in sorted(case.scanner_statuses.items())
                     if status not in {"completed", "skipped"})
        notes.extend(f"{call.stage}: {call.error_code}" for call in case.llm_calls if call.error_code)
        row = (case.case_id, case.benchmark, case.requested_mode,
               f"{case.scanner_status} / {case.triage_status} / {case.fix_status}",
               _number(count), _number(case.latency_ms), "; ".join(notes) or "None recorded")
        rows.append("| " + " | ".join(_md(value) for value in row) + " |")
    rows.extend(["", "## Usage and independent verification coverage", "",
                 f"Observed input/output tokens: {_number(summary.tokens.input_tokens)} / "
                 f"{_number(summary.tokens.output_tokens)}; unknown-usage calls: {summary.tokens.unknown_usage_calls}. "
                 f"Priced calls: {summary.cost.priced_calls}; unpriced/unknown calls: {summary.cost.unpriced_or_unknown_calls}. "
                 f"Known cost subtotal (not a complete total when coverage is missing): "
                 f"{_number(summary.cost.known_cost_subtotal_usd, usd=True)}.", "",
                 f"Attempted fixes: {summary.fix_coverage.attempted_findings}; independently evaluated: "
                 f"{summary.fix_coverage.independently_evaluated_findings}; independent verification unavailable: "
                 f"{summary.fix_coverage.independently_unavailable_findings}; invalid evidence: "
                 f"{summary.fix_coverage.invalid_evidence_findings}. "
                 f"Eligible detected true-positive issues: {summary.fix_coverage.eligible_true_positive_issues}; "
                 f"attempted issues: {summary.fix_coverage.attempted_issues}; "
                 f"unattempted issues: {summary.fix_coverage.unattempted_issues}; "
                 f"unprocessed findings: {summary.fix_coverage.unprocessed_findings}; "
                 f"known failed issues: {summary.fix_coverage.known_failed_issues}; "
                 f"unknown outcome issues: {summary.fix_coverage.unknown_outcome_issues}; "
                 f"successful issues: {summary.fix_coverage.successful_issues}.", "",
                 f"Ground-truth coverage: {summary.label_coverage.scored_findings} unambiguously labelled "
                 f"findings; {summary.label_coverage.unlabelled_findings} unlabelled findings; "
                 f"{summary.label_coverage.ambiguous_findings} ambiguous findings covering "
                 f"{summary.label_coverage.ambiguous_issues} excluded issue annotations; "
                 f"{summary.label_coverage.incomplete_scan_findings} findings from incomplete scans. "
                 f"Eligible issue labels: {summary.label_coverage.eligible_positive_issues} positive and "
                 f"{summary.label_coverage.eligible_negative_issues} negative.", "",
                 "## Provenance and limits", "",
                 f"Observation/policy SHA-256: `{data.observation_sha256}`.", ""])
    for name in ["config", "environment", "provenance"]:
        value = source.get(name, {})
        # Escaped prose preserves every recorded JSON value without interpreting
        # repository names, notes or configuration strings as HTML/Markdown.
        rows.append(f"**{name}:** {_md(_json(value))}")
        rows.append("")
    for limitation in source.get("limitations", []):
        rows.append("- " + _md(limitation))
    rows.extend(["", "No live model calls, scanner runs or code execution occur while regenerating this report. "
                 "Unit-test mocks are not benchmark accuracy or fix-success observations. "
                 "Costs are estimates at the supplied rates, not billing invoices; missing usage or pricing "
                 "is not treated as zero. Verified fix yield covers eligible detected true positives, "
                 "rather than every positive issue in the ground truth. "
                 "Curated subsets do not establish coverage of the complete Juice Shop or DVWA applications.", ""])
    return "\n".join(rows)


def _charts(data: ReportData, output: Path) -> tuple[Path, Path]:
    try:
        import matplotlib
        from matplotlib.backends.backend_agg import FigureCanvasAgg
        from matplotlib.figure import Figure
        from matplotlib.patches import Patch
        from matplotlib.ticker import MaxNLocator
    except ImportError:
        raise ReportingError("matplotlib_unavailable") from None

    with matplotlib.rc_context({"text.usetex": False, "svg.fonttype": "none",
                                "font.family": "DejaVu Sans", "font.size": 10}):
        figure = Figure(figsize=(15, 10.5), facecolor="#f6f8fc", layout="constrained")
        FigureCanvasAgg(figure)
        grid = figure.add_gridspec(2, 2, height_ratios=(1, 1.25))
        findings_axis = figure.add_subplot(grid[0, 0])
        latency_axis = figure.add_subplot(grid[0, 1])
        metrics_axis = figure.add_subplot(grid[1, :])
        figure.suptitle("Agentic AppSec Copilot · observed benchmark results", fontsize=20,
                        fontweight="bold", color="#13233f")
        colors = ("#3456b8", "#13999a")
        names = [_plot_text(view.name, 34) for view in data.benchmarks]
        observed_counts = [value for view in data.benchmarks
                           for value in (view.raw_findings, view.retained_findings)
                           if value is not None]
        for axis in [findings_axis, latency_axis]:
            axis.set_facecolor("white")
            axis.spines[["top", "right"]].set_visible(False)
            axis.set_axisbelow(True)
            axis.grid(axis="x", color="#e5e9f1", linewidth=0.7)
            axis.set_yticks(range(len(names)), labels=names)
            axis.invert_yaxis()
            if names:
                axis.set_ylim(len(names) - 0.5, -0.5)
        findings_axis.set_title("Findings across completed scan runs", loc="left", pad=16,
                                fontsize=13, fontweight="bold")
        findings_axis.set_xlabel("Finding count · N/A indicates missing coverage")
        latency_axis.set_title("Measured attempt latency · errors shown separately", loc="left",
                              pad=16, fontsize=13, fontweight="bold")
        latency_axis.set_xlabel("Seconds per recorded attempt; not inferred model latency")
        for position, view in enumerate(data.benchmarks):
            for offset, value, color in [(-0.17, view.raw_findings, colors[0]),
                                         (0.17, view.retained_findings, colors[1])]:
                if not observed_counts:
                    continue
                if value is None:
                    findings_axis.text(0.02, position + offset, "N/A",
                                       transform=findings_axis.get_yaxis_transform(),
                                       va="center", color="#697386", fontsize=9)
                else:
                    findings_axis.barh(position + offset, value, height=0.28, color=color)
                    findings_axis.annotate(str(value), (value, position + offset), xytext=(4, 0),
                                           textcoords="offset points", va="center", fontsize=9)
            for offset, value, color in [(-0.17, view.complete_scan_ms, colors[0]),
                                         (0.17, view.failed_attempt_ms, "#9b6e58")]:
                if value is None:
                    latency_axis.text(0.02, position + offset, "N/A",
                                      transform=latency_axis.get_yaxis_transform(), va="center",
                                      color="#697386", fontsize=9)
                else:
                    seconds = value / 1000
                    latency_axis.barh(position + offset, seconds, height=0.28, color=color)
                    latency_axis.annotate(format(seconds, ".4g"), (seconds, position + offset),
                                          xytext=(4, 0), textcoords="offset points", va="center",
                                          fontsize=9)
        if observed_counts:
            findings_axis.legend(handles=[Patch(color=colors[0], label="Raw"),
                                           Patch(color=colors[1], label="Retained after complete triage")],
                                 frameon=False, loc="lower right", fontsize=8)
            findings_axis.set_xlim(0, max(1, max(observed_counts) * 1.28))
            findings_axis.xaxis.set_major_locator(MaxNLocator(integer=True))
        elif data.benchmarks:
            findings_axis.set_axis_off()
            findings_axis.set_title("Observed execution coverage", loc="left", pad=16,
                                    fontsize=13, fontweight="bold")
            coverage_cells = [[_plot_text(view.name, 34), str(view.case_entries), str(view.attempts),
                               str(view.completed_scans), str(view.source_unavailable_entries)]
                              for view in data.benchmarks]
            coverage_cells.append([
                "Total", str(sum(view.case_entries for view in data.benchmarks)),
                str(sum(view.attempts for view in data.benchmarks)),
                str(sum(view.completed_scans for view in data.benchmarks)),
                str(sum(view.source_unavailable_entries for view in data.benchmarks)),
            ])
            coverage_table = findings_axis.table(
                cellText=coverage_cells,
                colLabels=["Benchmark", "Case\nentries", "Scan\nattempts", "Completed\nresults",
                           "Source\nunavailable"],
                colWidths=[0.43, 0.12, 0.13, 0.15, 0.17], cellLoc="left", colLoc="left",
                bbox=[0, 0.23, 1, 0.68],
            )
            coverage_table.auto_set_font_size(False)
            coverage_table.set_fontsize(9)
            for (row, _column), cell in coverage_table.get_celld().items():
                cell.set_edgecolor("#dde3ed")
                if row == 0:
                    cell.set_facecolor("#13233f")
                    cell.set_text_props(color="white", weight="bold")
                else:
                    cell.set_facecolor("white" if row % 2 else "#edf2fa")
            findings_axis.text(
                0, 0.09, "Raw and retained finding counts: N/A.\n"
                "No completed scanner result is available for these entries.",
                transform=findings_axis.transAxes, color="#697386", fontsize=10,
            )
        latency_axis.legend(handles=[Patch(color=colors[0], label="Completed scan attempt"),
                                      Patch(color="#9b6e58", label="Failed/incomplete attempt")],
                            frameon=False, loc="lower right", fontsize=8)
        for axis in [findings_axis, latency_axis]:
            axis.margins(x=0.24)
        if not data.benchmarks:
            for axis in [findings_axis, latency_axis]:
                axis.set_axis_off()
                axis.text(0.5, 0.5, "No recorded observations", transform=axis.transAxes,
                          ha="center", va="center", color="#697386", fontsize=13)
        metrics_axis.set_axis_off()
        selected = [row for row in _metric_rows(data) if row[0] in {
            "Raw scanner precision / recall (issue-level)",
            "Retained system precision / recall (issue-level)", "False-positive reduction",
            "Fix success: fresh re-scan + tests", "Average full pipeline latency (ms)",
            "Average model cost per scan (USD)",
        }]
        cells = [[textwrap.fill(_plot_text(name, 80), 33), value,
                  textwrap.fill(_plot_text(coverage, 180), 63)] for name, value, coverage in selected]
        table = metrics_axis.table(
            cellText=cells, colLabels=["Metric", "Measured value", "Coverage / availability"],
            colWidths=[0.30, 0.15, 0.55], cellLoc="left", colLoc="left", bbox=[0, 0.17, 1, 0.78],
        )
        table.auto_set_font_size(False)
        table.set_fontsize(10)
        for (row, _column), cell in table.get_celld().items():
            cell.set_edgecolor("#dde3ed")
            if row == 0:
                cell.set_facecolor("#13233f")
                cell.set_text_props(color="white", weight="bold")
            else:
                cell.set_facecolor("white" if row % 2 else "#edf2fa")
        metrics_axis.text(
            0, 0.09, f"{data.summary.cases_total} case entries · "
            f"{sum(view.attempts for view in data.benchmarks)} recorded scan attempts · "
            f"{data.summary.cases_complete_scans} completed scanner results · "
            f"{data.summary.tokens.calls} model calls recorded · N/A is unavailable, never an assumed zero.",
            transform=metrics_axis.transAxes, fontsize=10, color="#34425c",
        )
        metrics_axis.text(
            0, 0.02, "Observation/policy SHA-256: " + data.observation_sha256
            + "\nAll recorded cases and manifest/model policy are retained in results.json.",
            transform=metrics_axis.transAxes, fontsize=8, color="#697386",
        )
        png, svg = output / "results-chart.png", output / "results-chart.svg"
        figure.savefig(png, dpi=180, facecolor=figure.get_facecolor(),
                       metadata={"Software": "Agentic AppSec Copilot evals.reporting"})
        figure.savefig(svg, facecolor=figure.get_facecolor(), metadata={"Date": None})
        figure.clear()
    return png, svg


def write_reports(results: dict[str, Any], output_dir: Path) -> dict[str, Path]:
    data = prepare_report(results)
    output_dir.mkdir(parents=True, exist_ok=True)
    png, svg = _charts(data, output_dir)
    markdown = output_dir / "results.md"
    markdown.write_text(render_markdown(data), encoding="utf-8")
    return {"markdown": markdown, "chart_png": png, "chart_svg": svg}


def _unique_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ReportingError("duplicate_results_key")
        result[key] = value
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    arguments = parser.parse_args()
    try:
        if arguments.results.stat().st_size > MAX_RESULTS_BYTES:
            raise ReportingError("results_too_large")
        results = json.loads(arguments.results.read_text(encoding="utf-8"),
                             object_pairs_hook=_unique_object)
        outputs = write_reports(results, arguments.output_dir or arguments.results.parent)
    except ReportingError as error:
        print("Report unavailable: " + error.code)
        return 2
    except (OSError, ValueError, UnicodeError, RecursionError):
        print("Report unavailable: invalid_results_file")
        return 2
    print(json.dumps({name: str(path) for name, path in outputs.items()}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

