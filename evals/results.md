# Agentic AppSec Copilot evaluation results

Run: 4ede9e0e-16b8-405c-901a-d919fe317c98. Recorded: 2026-11-14T07:25:27.540229+00:00.

Metrics below are recomputed from the recorded cases and explicit pricing policy. The input JSON's cached summary is not used. N/A means unavailable or no valid denominator; it is not a zero-percent result.

**Coverage:** 14 case entries; 12 recorded scanner-stage attempts; 0 completed scanner results; 2 source-unavailable entries without a scan attempt. 14 cases excluded from accuracy scoring. 0 model calls recorded, 0 with observed usage.

| Metric | Measured value | Coverage / availability |
| --- | --- | --- |
| Raw scanner precision / recall (issue-level) | N/A / N/A | 0/14 cases; no complete labelled scans |
| Retained system precision / recall (issue-level) | N/A / N/A | 0/14 cases; no complete labelled scans |
| False-positive reduction | N/A | no denominator; 0/14 cases; no paired raw and triage observations |
| Triage classifier precision (per alert, decided only) | N/A | 0/14 cases; decision coverage N/A; no observed triage on complete labelled scans |
| Triage classifier recall (per alert, decided only) | N/A | 0/14 cases; decision coverage N/A; no observed triage on complete labelled scans |
| Triage recall with abstentions (per alert) | N/A | 0/14 cases; decision coverage N/A; no observed triage on complete labelled scans |
| Fix success: fresh re-scan + tests | N/A | no denominator; 0/14 cases; no attempted labelled fixes |
| Conditional fix success (independently evaluated subset) | N/A | no denominator; 0/14 cases; no complete independent fix verification |
| Verified fix yield over detected eligible true-positive issues | N/A | no denominator; 0/14 cases; no eligible labelled true positive issues |
| Reviewer-accepted fix success | N/A | no denominator; 0/14 cases; no attempted labelled fixes |
| Average completed scan attempt (ms) | N/A | 0 measured completed scans |
| Average failed scan/probe attempt (ms) | 4.26405 | 12 measured failed/incomplete attempts |
| Average full pipeline latency (ms) | N/A | 0 fully completed pipeline observations |
| Average model cost per scan (USD) | N/A | 0/14 fully priced pipeline entries; no llm calls |
| Conditional fully priced scan average (USD; subset) | N/A | 0/14 fully priced pipeline entries; not a full-cohort mean |

## Benchmark coverage

| Benchmark | Complete / attempted / case entries | Source unavailable, not attempted | Observed raw / retained findings | Triage complete / completed scans | Fresh fix success | Completed / failed attempt ms |
| --- | --- | --- | --- | --- | --- | --- |
| authored-java-python | 0/12/12 | 0 | N/A / N/A | 0/0 | N/A | N/A / 4.26405 |
| dvwa | 0/0/1 | 1 | N/A / N/A | 0/0 | N/A | N/A / N/A |
| juice-shop | 0/0/1 | 1 | N/A / N/A | 0/0 | N/A | N/A / N/A |

Raw and retained chart counts use completed scan runs. Retained totals appear only when triage completed for that same cohort. Repeated runs remain separate observations. Precision/recall score only findings with unambiguous ground-truth labels. Raw/retained system precision and recall deduplicate ground-truth issues; the separate classifier measures are per alert and report abstention coverage. Failed-attempt latency measures error/provisioning overhead and is separate from completed scan and full pipeline latency.

![Measured evaluation coverage and results](results-chart.png)

[SVG chart](results-chart.svg) · [Raw observations and provenance](results.json)

## Raw case records and stage errors

| Case | Benchmark | Mode | Scanner / triage / fixer | Observed findings | Attempt ms | Recorded notes |
| --- | --- | --- | --- | --- | --- | --- |
| juice-shop:source-unavailable | juice-shop | pipeline | unavailable / unavailable / unavailable | N/A | N/A | pinned_external_source_unavailable; no_scan_attempt_or_accuracy_denominator; provision_with_python_m_evals_benchmarks |
| dvwa:source-unavailable | dvwa | pipeline | unavailable / unavailable / unavailable | N/A | N/A | pinned_external_source_unavailable; no_scan_attempt_or_accuracy_denominator; provision_with_python_m_evals_benchmarks |
| py-expression-entry:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 8.16734 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; bandit: error; semgrep: error |
| py-expression-constant:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 16.9207 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; bandit: error; semgrep: error |
| py-command-entry:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 4.72812 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; bandit: error; semgrep: error |
| py-command-constant:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 5.30683 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; bandit: error; semgrep: error |
| py-record-entry:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 3.35763 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; bandit: error; semgrep: error |
| py-record-constant:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 3.72496 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; bandit: error; semgrep: error |
| py-recovery-randomness:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 3.20145 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; bandit: error; semgrep: error |
| py-preview-randomness:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 4.47619 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; bandit: error; semgrep: error |
| java-command-entry:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 2.23588 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; semgrep: error |
| java-command-constant:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 2.80322 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; semgrep: error |
| java-query-entry:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 2.45834 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; semgrep: error |
| java-query-constant:run-1 | authored-java-python | pipeline | unavailable / unavailable / unavailable | N/A | 4.2816 | one_or_more_scanners_failed_or_unavailable; upstream_scanner_coverage_incomplete; semgrep: error |

## Usage and independent verification coverage

Observed input/output tokens: N/A / N/A; unknown-usage calls: 0. Priced calls: 0; unpriced/unknown calls: 0. Known cost subtotal (not a complete total when coverage is missing): N/A.

Attempted fixes: 0; independently evaluated: 0; independent verification unavailable: 0; invalid evidence: 0. Eligible detected true-positive issues: 0; attempted issues: 0; unattempted issues: 0; unprocessed findings: 0; known failed issues: 0; unknown outcome issues: 0; successful issues: 0.

Ground-truth coverage: 0 unambiguously labelled findings; 0 unlabelled findings; 0 ambiguous findings covering 0 excluded issue annotations; 0 findings from incomplete scans. Eligible issue labels: 0 positive and 0 negative.

## Provenance and limits

Observation/policy SHA-256: `86c48f6d86c9e32ef92b81314a934e0f30d122f8985ec28c7aeb23b6a1cccfb0`.

**config:** {&quot;model&quot;:null,&quot;pricing&quot;:null,&quot;pricing_file_sha256&quot;:null,&quot;pricing_supplied&quot;:false,&quot;repetitions&quot;:1,&quot;requested_mode&quot;:&quot;pipeline&quot;,&quot;scanner_timeout_seconds&quot;:120,&quot;scanners&quot;:[&quot;semgrep&quot;,&quot;bandit&quot;,&quot;trivy&quot;],&quot;seed&quot;:0}

**environment:** {&quot;executables&quot;:{&quot;bandit&quot;:false,&quot;docker&quot;:false,&quot;semgrep&quot;:false,&quot;trivy&quot;:false},&quot;packages&quot;:{&quot;anthropic&quot;:null,&quot;bandit&quot;:null,&quot;chromadb&quot;:null,&quot;langgraph&quot;:null,&quot;matplotlib&quot;:&quot;3.10.8&quot;,&quot;semgrep&quot;:null},&quot;python&quot;:&quot;3.12.14&quot;}

**provenance:** {&quot;external&quot;:{&quot;manifest_sha256&quot;:&quot;e4d28c9b0d318120c085afa450c38a84dd8de801c56bd31f577db366de7921dc&quot;,&quot;provisioning&quot;:[{&quot;cases_available&quot;:0,&quot;error_code&quot;:&quot;github_transport_unavailable&quot;,&quot;expected_cases&quot;:2,&quot;files&quot;:[],&quot;id&quot;:&quot;juice-shop&quot;,&quot;name&quot;:&quot;OWASP Juice Shop&quot;,&quot;repository&quot;:&quot;juice-shop/juice-shop&quot;,&quot;revision&quot;:&quot;266448aba68cd8ba5915f526a128da4fa7bc3f9f&quot;,&quot;status&quot;:&quot;unavailable&quot;},{&quot;cases_available&quot;:0,&quot;error_code&quot;:&quot;github_transport_unavailable&quot;,&quot;expected_cases&quot;:4,&quot;files&quot;:[],&quot;id&quot;:&quot;dvwa&quot;,&quot;name&quot;:&quot;DVWA&quot;,&quot;repository&quot;:&quot;digininja/DVWA&quot;,&quot;revision&quot;:&quot;a96943dc1f52f390ee5df72144660636c4b7dd06&quot;,&quot;status&quot;:&quot;unavailable&quot;}],&quot;revisions&quot;:[{&quot;benchmark&quot;:&quot;juice-shop&quot;,&quot;expected_labelled_issues&quot;:2,&quot;repository&quot;:&quot;juice-shop/juice-shop&quot;,&quot;revision&quot;:&quot;266448aba68cd8ba5915f526a128da4fa7bc3f9f&quot;},{&quot;benchmark&quot;:&quot;dvwa&quot;,&quot;expected_labelled_issues&quot;:4,&quot;repository&quot;:&quot;digininja/DVWA&quot;,&quot;revision&quot;:&quot;a96943dc1f52f390ee5df72144660636c4b7dd06&quot;}]},&quot;fixture_manifest_sha256&quot;:&quot;0c2bda30fcf42f1d7e6280ab45c35254632c0e83a189c1a481ab0bf8d66ffa09&quot;,&quot;scanner_policy_sha256&quot;:&quot;038cbb051ddd2ec4f84eb37fd83851f3984474b1df10d07961ade598bf9d66ed&quot;,&quot;scope&quot;:&quot;curated file subsets; not full applications&quot;}

- Unmatched or ambiguous alerts are not labelled automatically.
- Ground truth is hand-authored and has no independent second annotator.
- Generated tests and scanner cleanliness do not prove semantic correctness.
- Repeated inputs measure repeatability, not independent statistical samples.
- Missing stages, prices, source files and usage remain unavailable.
- No human approval, GitHub comment, branch, commit or merge is performed by evaluation.

No live model calls, scanner runs or code execution occur while regenerating this report. Unit-test mocks are not benchmark accuracy or fix-success observations. Costs are estimates at the supplied rates, not billing invoices; missing usage or pricing is not treated as zero. Verified fix yield covers eligible detected true positives, rather than every positive issue in the ground truth. Curated subsets do not establish coverage of the complete Juice Shop or DVWA applications.
