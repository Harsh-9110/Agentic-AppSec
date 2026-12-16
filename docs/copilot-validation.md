# Copilot validation record

## What ran

The repository's [Phase 6 report](phase6-validation.md) records 593 runtime unit tests and 11 skipped optional integrations. The later Windows and Ubuntu validation on 16 December 2026 used Python 3.11 and ran all 600 tests under `tests/runtime` plus the five LangGraph integration tests. The original 593 count and later 600 count refer to different versions of the same suite. Neither is a count of vulnerabilities or a code detection accuracy score.

The original files use SHA-256 hashes to bind evaluation cases to exact source bytes. On Windows, converting LF to CRLF invalidated the expected hashes. Repository attributes now preserve LF for the affected fixtures. The chart export test also requires the evaluation extra.

## Synthetic workflow exercise

A local FastAPI test client submitted a signed synthetic pull request event. GitHub identity and the PR snapshot were test doubles. The scanner input was the existing [recorded finding](../tests/fixtures/fixer_demo/finding.json) for the toy Python parser. The service accepted the webhook with HTTP 202.

Gemini triage used the ChromaDB corpus and returned a true positive. An initial generated candidate failed to demonstrate the regression on the original code. A subsequent exercise supplied the repository's [authored proposal](../tests/fixtures/fixer_demo/proposal.json) to the fixer, retaining the normal patch validation and Docker sandbox. Semgrep and Bandit completed the rescan. Trivy skipped the Python-only input.

One independent review lacked recognized evidence and was rejected. A provider error also prevented one run from completing. With explicit instructions to cite the exact IDs of supplied references, a subsequent review cited CWE-95 and accepted the verified fixture. The real LangGraph workflow stopped at the human approval checkpoint. No real repository was used for this approval exercise and no approval was granted.

The [publisher tests](../tests/test_approved_publication.py) exercise the separate publication step using synthetic approval records and a temporary local Git remote. No live remediation branch was created.

## Scope

The Python implementation supports FastAPI, signed GitHub webhooks, LangGraph with SQLite persistence, Claude, optional Gemini and optional redacted Langfuse tracing. The free hosted deployment uses a Worker and D1 with a GitHub Actions job, Gemini and temporary runner storage. No live Claude request or Langfuse export was verified here. Hosted approvals are D1 decisions. The public walkthrough is illustrative and never initiates a scan or grants an approval.
