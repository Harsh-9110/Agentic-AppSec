# Reproducible AppSec evaluation

The harness runs the production scanner adapters and, in pipeline mode, the real
Chroma/Anthropic triage, fixer, independent Docker verification and reviewer.
There is no heuristic model substitute, recorded-response benchmark mode or
ground-truth-driven provider. Unit tests use explicit doubles to verify formulas;
their numbers never populate benchmark results.

## Run on a configured machine

Use Python 3.11 on Linux/WSL2. From the repository root:

```bash
python -m pip install -e '.[dev,scanners,mcp,ai,workflow,tracing,eval]'
python -m evals.benchmarks provision --data-dir evals/data/upstream
python -m app.rag.cli index --path data/chroma
docker build -f docker/sandbox.Dockerfile -t agentic-appsec-sandbox:0.3.0 .
python -m evals --mode pipeline --env-file .env --rag-path data/chroma
```

Install the documented Trivy version separately for IaC coverage. Source-only
Java/Python/PHP/TypeScript cases legitimately skip Trivy; the harness does not
claim dependency/container-image or full-application coverage. Docker must have
the trusted image available locally; verification never pulls it at runtime.
Set `ANTHROPIC_API_KEY` and `APPSEC_LLM_MODEL` in the environment or the explicit
local `.env` file. The key is never a command-line argument or result field.
Pipeline mode can incur provider charges and is explicit; default mode is scan.
Budgets/retries come from the documented `APPSEC_*` limits.

The provisioning command retrieves only allowlisted source/license files at the
pinned commits in `benchmarks.json`. It verifies Git blob identity, records actual
SHA256 values, requires full upstream licenses and resolves labels against unique
source anchors. A changed/missing anchor or corrupt cache remains unavailable.
External source is never installed, built or executed. The ignored local cache
can be reused with `python -m evals.benchmarks provision --offline`.

For a scanner-only baseline without a model or Docker:

```bash
python -m evals --mode scan --benchmark authored --scanners semgrep bandit
```

The scanner subset is explicit in the observations. Its metrics cannot be
presented as results for all three scanners. To include pinned external subsets,
provision them first and select `--benchmark all` (the default). `--repeat 3`
repeats the same inputs; these are not three independent benchmark populations.

Successful complete requested runs exit 0. Missing/incomplete cases or stages
exit 2 while still writing the observed results and chart. This distinction is
intentional: a blocked run is not a clean security result. A general configuration
or report-generation failure also exits 2 with a fixed safe error message.

## Results and provenance

Each run writes:

- `observations.jsonl`: each completed case record flushed before aggregation.
- `results.json`: actual findings/statuses, source/policy manifest hashes,
  immutable upstream pins, model selection, explicit pricing and computed metrics.
- `results.md`: tables with denominators, label/stage coverage and limitations.
- `results-chart.png` and `results-chart.svg`: figures derived from those records.

Regenerate the report and figures without any scanner/model calls:

```bash
python -m evals.reporting --results evals/results.json --output-dir evals
```

The reporter validates observations and recomputes metrics; it does not trust a
cached summary. Source-unavailable inventory records have no scanner timing and
do not count as scan attempts. Failed scanner probes have a separate measured
latency; they never become completed-scan or full-pipeline performance numbers.
Pipeline timing excludes index provisioning and human waiting time. The fresh
independent verification adds evaluation work beyond the production fixer loop.

## Scoring rules

The primary detection unit is a labelled vulnerability identity: exact canonical
file, overlapping source lines and CWE (or an exact rule-ID fallback when CWE is
absent). Multiple scanners can report the same issue; issue-level precision and
recall count it once. Raw alert counts remain available separately. Unmatched or
ambiguous findings are reported and excluded from scoring rather than assigned
convenient labels. Scanner-missed positive labels remain false negatives.

Raw precision is `TP / (TP + FP)` and recall is `TP / (TP + FN)`. Retained-system
precision/recall use the same issue-level cohort after actual validated
suppression. Manual review, provider errors, missing evidence and uncertain
decisions retain their alerts. False-positive reduction is
`(raw_FP - retained_FP) / raw_FP` on paired observed triage cases; it is undefined
when there are no raw false positives or no observed decisions.

Classifier scores are secondary per-alert measurements. They show decided-only
precision/recall, abstentions, decision coverage and recall with positive
abstentions counted as misses. They must not be compared directly with the
deduplicated issue-level baseline as if they had the same unit.

Fix success requires a fresh sandbox rerun bound to the exact candidate/base
hashes: baseline assertion failure, passing candidate tests and a complete clean
re-scan. The main denominator includes all attempted labelled positive issues;
an unknown attempted outcome makes the full rate unavailable. Conditional
independent-verification success is labelled separately. Coverage reports show
eligible/detected issues, attempted/unattempted work and budget-limited findings.
Reviewer acceptance is a separate constraint. Tests written by the same model
and scanner cleanliness are evidence, not a proof of semantic correctness.

## Tokens and cost

Every actual provider call, retry and billable rejected response is observed by
the wrapper. Transport failures can have unknown usage. No usage is estimated
from text length, and unknown usage does not become zero.

Use `--pricing /path/to/rates.json` only with a manually verified rate snapshot.
The file is a list of exact provider/model records with these decimal USD rates
per million tokens:

```text
provider, model, input_per_million_usd, output_per_million_usd,
cache_creation_per_million_usd, cache_read_per_million_usd
```

The last two may be null only when their categories are not observed. The file's
hash and actual rates are saved with the run. Ordinary input, cache creation,
cache reads and output are priced separately. Full cost remains unavailable if
any required call/price/usage is unknown; a known subtotal and conditional subset
average are explicitly named. Average cost for a complete pipeline also requires
complete pipeline observations. These estimates exclude infrastructure and do
not replace a provider invoice. No live price or default dollar rate is bundled.

## Scope and current limitations

The authored collection is a small, hand-labelled set of Java/Python files with
vulnerable functions and bounded safe controls; it is deliberately unlike a real
PR distribution. Juice Shop and DVWA are selected pinned source sinks, not full
application scans. One author supplied the labels and there is no independent
second annotation or statistical generalization claim.

The starter Semgrep policy does not cover all JavaScript/PHP SQL patterns in the
external subsets. When real source/scanners are available, those omissions count
as detection misses. Do not change the labels to make the policy look better.
The current sandbox supports a restricted Python/Java probe grammar; other
languages and complex/stateful interfaces can remain unverified/manual review.

See `results.md` for this run's actual coverage and dependency failures. Missing
scanner binaries, SDKs, source downloads, model credentials, prices or Docker are
reported as unavailable. Neither unit-test success nor a fast failure probe
establishes triage accuracy or verified repair effectiveness. Evaluation never
approves artifacts or posts/commits/merges anything on GitHub.
