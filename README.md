# Agentic AppSec Copilot

[Open Copilot](https://agentic-appsec.harsh-dev.workers.dev/owner/) · [Explore the sample](https://agentic-appsec.harsh-dev.workers.dev/#sample) · [Publish an approved fix](docs/approved-publication.md)

Copilot reviews changed files from a pull request at a pinned commit. Its five LangGraph stages are scanning, retrieval-backed triage, repair with Docker verification, independent review and human approval. A separate local publisher can create a new branch from an approved hosted report. It never merges changes.

| Runtime | Actual configuration |
| --- | --- |
| Python service | FastAPI, signed webhooks, persistent SQLite checkpoints, optional Claude or Gemini and opt-in redacted Langfuse tracing |
| Free hosted deployment | Cloudflare Worker, D1 reports and decisions, trusted GitHub Actions job, Gemini, ChromaDB and Docker. SQLite exists only during the runner job. The hosted approval is recorded in D1. |
| Public walkthrough | A synthetic test case. The separate link checker reads existing GitHub results. Neither starts a private scan. |

## Deploy a free public API demo

This is a **Python FastAPI backend**, with a SQLite queue and Semgrep, Bandit and
Trivy scanners. The web interface at `/` lets you start a PR scan, follow its
status, inspect findings, and review optional AI and approval stages. It keeps
tokens in the current browser tab only. The interactive API reference is `/docs`.

Use **Render Free with Docker** for a small public demonstration. The root
[`Dockerfile`](Dockerfile), [`render.yaml`](render.yaml) and
[`scripts/start-render.sh`](scripts/start-render.sh) provide a nonroot,
single-worker service on Render's `PORT`. The free profile runs scanners one at
a time, lowers Semgrep's per-file memory limit and omits optional AI packages.
The existing `docker/Dockerfile` remains the full local-development image.

Follow the **[beginner deployment guide](docs/DEPLOY_RENDER.md)** to update
GitHub, connect Render, enter environment variables, configure a webhook and
test your live link. See [local validation](docs/deployment-validation.md) for
what was actually checked.

**Free-plan limits:** 512 MB memory can still be insufficient for scans, the
service sleeps after 15 idle minutes, and SQLite reports/jobs disappear on
sleep, restart or redeploy. This profile keeps Claude triage, fix verification,
graph approvals, comments and tracing disabled. The full Phase 6 workflow needs
more resources, persistent storage and a Docker host. A Gemini free quota key
can provide model access, subject to its usage limits. For the full workflow on
an Oracle Always Free A1 VM, see the [Oracle deployment guide](deploy/oracle/README.md).
A successful `/healthz` check alone does not prove scanners work.

Secrets are already read from environment variables. Set them in the hosting
dashboard or a local untracked `.env`; `.env.example` contains no credentials.

## Project details

A human-approved pull-request security copilot with signed PR scanning, Chroma-backed triage, sandbox repair candidates, independent review, persistent LangGraph execution, human approval, redacted Langfuse tracing, GitHub Actions triggering and a reproducible evaluation harness. The Phase 6 harness was run here; scanner/source/runtime availability blocked security-effectiveness measurements. Recorded failures and unavailable values are included rather than invented benchmark scores.

The Python service accepts explicit human decisions and resumes the workflow. Approval records a decision on exact reviewed bytes. The local publisher is separate from the service and accepts only approved hosted reports. GitHub review comments use a separate optional comment credential.

## Architecture

```mermaid
flowchart TD
    Hook["Signed GitHub webhook"] --> Queue["SQLite scan queue"]
    Actions["Metadata-only PR Action"] --> Queue
    API["Authenticated REST request"] --> Queue
    Queue --> Snapshot["PR head snapshot and blob verification"]
    Snapshot --> Scan["Semgrep, Bandit and Trivy adapters"]
    MCP["Local scanner MCP tools"] --> Scan
    Scan --> Report["Normalized report and trace events"]
    Report -. "Redacted metadata" .-> Trace["Optional Langfuse tracing"]
    Report --> Status["Durable PR status outbox"]
    Report -- "Triage enabled" --> Triage["Chroma retrieval and structured Claude triage"]
    Triage -- "Confirmed true positives" --> Fix["Minimal patch and regression test proposal"]
    Fix --> Sandbox["Offline Docker assertions and re-scan"]
    Sandbox --> Review["Independent reviewer guardrails"]
    Review -- "All evidence accepted" --> Human["LangGraph human approval interrupt"]
    Human -- "Durable pause" --> Comment["PR approval comment outbox"]
    Human -- "Explicit authorized decision" --> Decision["Approved or rejected artifact"]
    Decision --> Manual["Human applies reviewed patch"]
    Eval["Pinned sources and labelled fixtures"] --> Measure["Real adapters and sandbox observations"]
    Measure --> Results["Coverage, metrics and chart"]
```

The HTTP handler validates and queues work; one worker ingests immutable PR files and runs three scanner adapters. SQLite persists results and deduplicates automatic scans by repository, PR and immutable head across webhooks and Actions. Jobs interrupted by a restart return to the queue. Run **one API process with one worker** against each data volume; this development queue is not a distributed scheduler.

## Setup with Docker

Requires Docker Engine / Compose v2, or Docker Desktop with Linux containers on Windows. The image uses Python 3.11 and Trivy 0.66.0; Semgrep/Bandit use bounded Python dependencies. Dependency/image digests are not locked yet.

1. Extract the source archive and open a terminal inside `agentic-appsec-copilot`.
2. Copy `.env.example` to `.env` (`cp .env.example .env`, or `Copy-Item .env.example .env` in PowerShell).
3. Generate **two different secrets**, running this command twice, then paste them into `APPSEC_WEBHOOK_SECRET` and `APPSEC_API_TOKEN` in `.env`:

   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

4. Set `APPSEC_ALLOWED_REPOSITORIES='["YOUR_OWNER/YOUR_REPO"]'`. Set `APPSEC_GITHUB_TOKEN` to a fine-grained GitHub token scoped to those repositories, with **Contents: read** and **Pull requests: read**. Metadata read is implicit. Scanner-only mode does not require an LLM key; triage setup follows below. Never commit `.env`.
5. Start the service:

   ```bash
   docker compose config --quiet
   docker compose up --build -d
   docker compose logs -f api
   ```

Open `http://localhost:8000/healthz` and `http://localhost:8000/docs`. The API binds to loopback. GitHub webhook delivery requires your own HTTPS ingress to `/webhooks/github`; exposing that ingress is not configured by this scaffold.

Create a repository webhook with content type `application/json`, the same webhook secret, and **Pull requests** events. Actions `opened`, `synchronize`, `reopened` and `ready_for_review` enqueue scans. A job whose expected head SHA has changed fails safely; the newer synchronize event should schedule the current head. GitHub calls are read-only and use a fixed API origin, not URLs supplied by the event or repository.

The Compose service is nonroot with a read-only root filesystem, dropped capabilities, restricted process/memory/CPU limits, ephemeral `/tmp` and a writable `/data` volume. It has no Docker socket. The API needs outbound GitHub/Claude access. This main API container is separate from the offline patch-verification image described below; Compose deliberately runs scanner/triage mode with fixes disabled.

## Local development and tests

Use Python 3.11 on Linux/macOS or WSL2 for the scanner process runner. Native Windows scanning is rejected; the Docker route works on Windows.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev,scanners,mcp,ai,workflow,tracing,eval]'
pytest -q
ruff check app mcp_server tests
uvicorn app.main:app --env-file .env --workers 1
```

Install Trivy 0.66.0 separately for local IaC scans, or use the provided image. Copy `.env.example` and fill it before starting the API. The application reads secrets from the process environment; `uvicorn --env-file .env` loads that file for local development. Python scanner packages do not install Trivy.

Dependency-light runtime checks (using the installed FastAPI/Pydantic/httpx stack) and their report are reproducible:

```bash
python -m unittest discover -s tests/runtime -v
python scripts/verify_phase1.py
python scripts/verify_phase2.py
python scripts/verify_phase3.py
python scripts/verify_phase4.py
python scripts/verify_phase5.py
python scripts/verify_phase6.py
```

The report records installed tools and failures, never benchmark guesses. See the [Phase 1 baseline](docs/phase1-validation.md), [Phase 2 validation](docs/phase2-validation.md), [Phase 3 validation](docs/phase3-validation.md), [Phase 4 validation](docs/phase4-validation.md), [Phase 5 validation](docs/phase5-validation.md), [Phase 6 validation](docs/phase6-validation.md), [latest runtime log](docs/phase6-unittest.log) and [integration log](docs/phase6-integration.log). Runtime checks mock unavailable SDK/Docker boundaries. Actual process-limit tests execute trusted test commands. Vulnerable source executes only through the explicitly enabled Docker sandbox. The Phase 6 verifier exits 2 when benchmark coverage is incomplete even if its implementation tests pass.

## Evaluation: observed results and rerun commands

The harness, ground truth, scoring code, source provisioning and chart generator
live in [/evals](evals/README.md). The authored Java/Python fixtures have exact
source hashes and CWE-specific positive/negative labels. External subsets pin
OWASP Juice Shop v20.4.0 and DVWA 2.5 to full commit IDs in
[benchmarks.json](evals/benchmarks.json). Full upstream source hashes and licenses
are recorded only after real downloads succeed; missing source never becomes a
zero-finding scan.

**This build's run is blocked/incomplete.** The real runner attempted the authored
cases, recorded missing scanner failures, and could not provision the external
source. Claude/Chroma/Docker stages did not run. Precision/recall, FP reduction,
verified fix success, completed-pipeline latency and model cost are therefore
**N/A**. The chart's failure-probe latency is measured error overhead, not scanning
performance. See the generated [results table](evals/results.md),
[observations and provenance](evals/results.json),
[case journal](evals/observations.jsonl), and
[upstream provisioning receipt](evals/provisioning.json).

![Observed benchmark coverage and measurement availability](evals/results-chart.png)

For an actual scanner baseline on a machine with Semgrep/Bandit installed:

```bash
python -m evals --mode scan --benchmark authored --scanners semgrep bandit
```

For the full pipeline, first complete the RAG/sandbox setup below, install the
`eval` extra, and configure the model in your environment or `.env`:

```bash
python -m evals.benchmarks provision --data-dir evals/data/upstream
python -m evals --mode pipeline --env-file .env --rag-path data/chroma
python -m evals.reporting --results evals/results.json --output-dir evals
python scripts/verify_phase6.py
```

Default evaluation mode is scanner-only; pipeline mode explicitly permits real
provider calls. Add `--pricing /path/to/rates.json` with a verified rate snapshot
to compute USD cost from observed input/output/cache tokens. No prices, usage,
quality scores or completed-scan latency are guessed. Both run and provisioning
commands return 2 for incomplete availability while preserving results. Report
regeneration makes no model/scanner calls.

Primary detection and retained-system precision/recall count unique labelled
issues, including scanner misses in recall. Unknown/ambiguous alerts are excluded
and counted; uncertain triage alerts remain retained. Per-alert classifier scores
are secondary and show abstention coverage. Main fix success needs fresh
independent Docker evidence for the full attempted cohort; conditional subset
rates are separately labelled. The small curated corpus, single annotation pass,
limited rule coverage and restricted regression grammar prevent claims about
whole applications or production performance. [Evaluation methodology](evals/README.md)
documents denominators and known coverage gaps.

## Enable Phase 5 PR triggers, comments and tracing

Use the Phase 4 host workflow below for the full scanner/triage/fixer/reviewer pipeline. Phase 5 adds a GitHub Actions trigger that also works for fork PRs without executing their contents. The default Compose service still provides scanner/triage mode with fixes disabled.

1. Generate another independent secret with `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Set it as `APPSEC_GITHUB_TRIGGER_TOKEN` in the API's environment and restart the API. It must differ from the read/API, webhook, approval and GitHub credentials.
2. In the monitored repository's **Settings → Secrets and variables → Actions**, add secret `APPSEC_TRIGGER_TOKEN` with that same value. Add repository variable `APPSEC_API_URL` containing your externally reachable HTTPS origin, for example `https://copilot.example.com`, with no path, query or embedded credentials.
3. Put [.github/workflows/appsec-pr.yml](.github/workflows/appsec-pr.yml) in the monitored repository's trusted default branch. The workflow listens for PR opened/synchronize/reopened/ready-for-review events and sends only the canonical base repository, PR number and exact PR head SHA to `POST /api/v1/triggers/github`.
4. For comments, enable `APPSEC_GRAPH_ENABLED=true` and `APPSEC_POST_COMMENTS_ENABLED=true`, and configure the separate `APPSEC_GITHUB_COMMENT_TOKEN` as described below. Register signed **Issue comments** webhooks to accept human decisions. Pull-request webhooks can remain enabled alongside Actions; the same head reuses the existing automatic scan.

This privileged `pull_request_target` workflow has `permissions: {}` and no checkout, build, package installation, cache or artifact download. Trusted inline Python reads `GITHUB_EVENT_PATH` as data; PR titles, bodies, branch names and fork URLs never become executable text or destinations. Only the trigger credential is exposed to this job. HTTPS validation, disabled redirects, bounded responses/timeouts and bounded transport retries protect that credential. Do not add PR code execution to this workflow. Ordinary CI remains on `pull_request` with no application secrets.

The trigger credential can queue scans for the server's repository allowlist; it cannot read reports, submit general API requests or approve candidates. A missing/old head cannot silently fall back to the latest code: the ingestion client checks the exact requested SHA before and after immutable blob retrieval. Automatic deduplication persists across restart. To deliberately re-scan the same head after a transient failure or policy change, use `POST /api/v1/scans` with the separate scan/read token.

Completed, partial and failed graph scans now receive a status comment even when no candidate reaches human approval. Pending approvals retain their richer approval comment with the full digest and commands. Final human decisions receive a distinct status notification. Findings are escaped literal previews; diffs/tests are previewed only for verified candidates accepted by the independent reviewer. The comment never claims repository-wide clearance. Source previews have byte limits and explicit truncation markers; full evidence remains in the authenticated API.

Status comments use a separate SQLite outbox, a bounded durable reconciliation cursor and a leased delivery claim. A crash after storing a result but before queuing a comment is recovered on maintenance. Delivery checks the current open PR head, skips superseded messages, and retries at most three times with backoff. Marker reconciliation recognizes only comments authored by the authenticated comment identity. Network failures cannot change a scan result or grant approval. Historical jobs with no requested head can receive a fixed failure explanation without a head-specific security conclusion. This remains a single-worker development service, and GitHub comment delivery is not a distributed exactly-once guarantee.

Optional Langfuse v3 tracing requires the `tracing` extra (`langfuse>=3.9,<4`) and explicit configuration:

```dotenv
APPSEC_TRACING_ENABLED=true
APPSEC_LANGFUSE_PUBLIC_KEY=YOUR_PROJECT_PUBLIC_KEY
APPSEC_LANGFUSE_SECRET_KEY=YOUR_PROJECT_SECRET_KEY
APPSEC_LANGFUSE_BASE_URL=https://cloud.langfuse.com
APPSEC_TRACING_QUEUE_SIZE=256
APPSEC_TRACING_TIMEOUT_SECONDS=2
APPSEC_TRACING_SHUTDOWN_SECONDS=1
```

Use your Langfuse cloud project's region URL or a self-hosted HTTPS origin; loopback HTTP is supported for local development. Tracing is disabled by default. JSON audit records always carry the application trace ID and its W3C-compatible `telemetry_trace_id`; UUID traces map directly to the same 32 hex digits shown in Langfuse. All observations for a scan, including resumed human decisions, use this trace. Observed LLM input/output/cache tokens are exported when supplied by the provider; unavailable usage is not estimated.

Telemetry uses a closed field allowlist and an isolated OpenTelemetry provider. It omits prompts, source, filenames, repository names, model reasoning, exception text and credentials. Arbitrary identifiers/model names are digested for remote export. A bounded background queue drops excess events, and SDK/configuration/export failures leave scanning and approval behavior intact. Inspect `GET /api/v1/tracing` with the scan/read token for safe state and queue counters. `active` means SDK initialization succeeded; `exported` counts observations handed to the SDK, not delivery acknowledged by Langfuse. Shutdown waits only for the configured bound, so undelivered telemetry may be lost. These are metadata observations with recorded duration measurements; they are not automatically instrumented full prompt trees, calibrated accuracy measurements or a billing report.

Phase 5 also normalizes and bounds injection checks across code, finding metadata and retrieved knowledge. Suspicious instructions remain evidence for manual review, never authority to suppress findings, call tools or approve a patch. Encoding and Unicode detection are heuristic; the structured schemas, sandbox, deterministic guardrails and explicit human gate enforce the downstream permissions.

## Enable Phase 4 review and human approval

Complete the Phase 3 host setup on Linux/WSL2, then install the new workflow dependencies in that Python 3.11 environment:

```bash
python -m pip install -e '.[dev,scanners,mcp,ai,workflow]'
```

Keep triage/fixes enabled and configure `.env`:

```dotenv
APPSEC_GRAPH_ENABLED=true
APPSEC_APPROVERS='["YOUR_GITHUB_LOGIN"]'
APPSEC_APPROVAL_TOKENS='{"YOUR_GITHUB_LOGIN":"YOUR_UNIQUE_GENERATED_APPROVAL_SECRET"}'
```

Generate a separate approval secret for each human with `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Each must contain at least 32 characters and differ from the scan/read API token. Configured actor names must match the explicit allowlist. API actor identity comes from the configured token; the request body cannot choose an actor. Keep the host's original read token restricted to Contents/Pull requests read and the metadata permission needed for collaborator-role checks.

For automatic approval-request PR comments, add:

```dotenv
APPSEC_POST_COMMENTS_ENABLED=true
APPSEC_GITHUB_COMMENT_TOKEN=YOUR_SEPARATE_COMMENT_PAT
```

Use a distinct fine-grained PAT or GitHub user access token scoped to the allowed repositories with Pull requests write for issue/PR comments; it does not need Contents write. This implementation checks the comment token's authenticated `/user` identity to recognize its own previous comments. Installation tokens are not supported by that identity strategy. Never place approval/comment secrets in repository files or sandbox input.

Run the host API with `uvicorn app.main:app --env-file .env --workers 1`. The default Compose service still has no daemon socket and forces fixes off; human fix approval uses the host workflow. Register **Issue comments** as well as **Pull requests** events on the signed GitHub webhook.

The graph has exactly these nodes: `scanner → triage → fixer → reviewer → human_approval`. SQLite checkpoints persist each stage; original snapshots survive failures before a completed/pause checkpoint. Snapshots bind scan/trace/repository/PR/head and every selected file hash, and are removed after a durable pause/completion. Resuming approval uses the stored evidence plus current GitHub metadata rather than rerunning scanners or LLMs. A closed tagged JSON serializer permits only builtin data and the exact LangGraph interrupt type; it has no pickle or arbitrary-object fallback.

Independent review re-prepares the patch, checks original/candidate hashes and test/re-scan evidence, rejects conflicting candidates for the same file, and checks signatures/unrelated scopes, dependencies, obvious secrets and suppression edits. A separate structured model call must approve at confidence ≥0.9, report safe behavior/dependency/secret flags, find tests sufficient, and cite known reference evidence. These checks are conservative; Java scope checks use a restricted heuristic rather than a complete Java semantic proof. Reviewer acceptance is separate from human approval.

Only a complete scan with completed triage, verified fixes and accepted independent review creates an approval artifact. Unsafe, partial or uncertain cases stay actionable and do not reach the approval interrupt. The artifact digest binds the repository, PR, head commit, scan/trace IDs, proposal, diff, test, verification and review. Timings are excluded from the digest. An approval never hides the raw findings or means the entire application is secure.

The graph calls LangGraph `interrupt()` and pauses at `awaiting_approval`. A separate durable comment outbox renders findings, reviewed diffs and tests as escaped literal evidence. It preserves the full head/digest/commands, explicitly marks truncated previews, and checks a marker authored by the authenticated comment identity before retrying a post. Delivery attempts are serialized and capped at three. GitHub has no comment POST idempotency key; after an ambiguous response the next attempt reconciles comment history, so this is not a claim of distributed exactly-once delivery. Phase 5's status outbox covers other outcomes and terminal human decisions.

Use `GET /api/v1/scans/{scan_id}/approval` with the scan/read token to inspect the complete artifact. An allowed human with **current write/maintain/admin permission** can then submit exactly one new PR comment, with no extra text or newline:

```text
/appsec approve <scan_id> <artifact_digest>
```

Use `reject` instead of `approve` to decline it. Only `issue_comment` creation events from matching human sender/comment identities qualify; bots, edits, quoted commands, ordinary text and mismatched PRs are rejected or ignored. The signed webhook identifies the actor, but current collaborator permission is checked independently.

The API alternative is `POST /api/v1/scans/{scan_id}/approval` using that actor's dedicated approval bearer token. Copy the exact current digest and head from the GET response:

```json
{"action":"approve","artifact_digest":"<exact artifact digest>","head_sha":"<exact PR head SHA>"}
```

The scan/read token cannot approve. In Swagger, switch the bearer credential for the approval POST, then switch back for reads. The response initially records `decision_recorded`; the trusted worker queues a resume. The human node rechecks the persisted actor/event/digest, current head and current write permission before finalizing `approved` or `rejected`. It never consumes a direct model verdict as human authorization.

A changed head, a closed PR or lost authority invalidates the decision. Delayed PR events are only notifications: live GitHub head metadata controls invalidation. Duplicate decisions are idempotent; conflicting decisions and cross-scan replay are rejected. A temporary GitHub outage preserves the recorded decision and retries with persisted backoff for at most five automatic resumes. Inspect `resume_attempts`, `resume_not_before` and `last_resume_error` on the job. After exhaustion a fresh authenticated API decision or genuinely new human comment can request another retry budget; replaying the same old comment cannot reset it.

No repository write follows approval in Phase 4. The final status refers to the reviewed artifact. A future writer must still recheck the head atomically before changing a Git ref. Generalize or change graph/policy code only after existing paused threads are completed or migrated; the checkpoint and digest format is versioned but this prototype has no automatic cross-version graph migration.

Run the real persistence checks after installing the SDKs:

```bash
python -m unittest tests.test_graph_integration -v
python scripts/verify_phase4.py
```

These checks include interrupt/restart/resume, no replay of completed nodes, failed-stage recovery and recovery after a failed human-node resume. API/gateway tests separately use real SQLite and explicit external-service test doubles. No live GitHub account or model is contacted by the validation suite.

## Enable Phase 3 repair proposals

Run the API on a trusted Linux host or WSL2 instance with access to a local Docker daemon. The default Compose API has no daemon socket or Docker CLI and keeps fixes disabled. Nothing mounts that socket into untrusted containers. Build the separate administrator-owned image once:

```bash
docker build -f docker/sandbox.Dockerfile -t agentic-appsec-sandbox:0.3.0 .
```

Install `.[dev,scanners,mcp,ai,workflow]` in the host Python 3.11 environment and install Trivy for the initial scanner stage. Provision the host's Chroma directory, then set these fields in `.env` alongside the Phase 1/2 secrets, allowlist and model ID:

```dotenv
APPSEC_TRIAGE_ENABLED=true
APPSEC_FIXES_ENABLED=true
APPSEC_SANDBOX_IMAGE=agentic-appsec-sandbox:0.3.0
APPSEC_FIXES_MAX_FINDINGS=3
APPSEC_FIXES_MAX_RETRIES=2
APPSEC_FIXES_TOTAL_TIMEOUT_SECONDS=600
```

```bash
python -m app.rag.cli index --path ./data/chroma
uvicorn app.main:app --env-file .env --workers 1
```

This host setup uses the `.env` data directory, rather than the Compose named volume. The host process holds API credentials; verification children receive no GitHub/Claude credentials, repository hooks, scanner configs, Docker socket or host home directory. For a rootless daemon with a non-default socket, explicitly set `APPSEC_SANDBOX_DOCKER_HOST=unix:///absolute/path/to/docker.sock`. Remote TCP/SSH engines are unsupported because the runner relies on local read-only bind mounts.

The automatic pipeline fixes only findings with a completed true-positive triage decision. False positives, uncertain/injected findings and unsupported cases remain for review. Python module-level functions and Java public static methods with JSON-compatible arguments/results are the first executable verification scope. Each call runs in a fresh process, so module state resets between calls. Other languages, class-instance/stateful/integration tests, missing dependencies and incomplete context do not become verified fixes.

A proposal replaces up to four uniquely matched text anchors in the single finding file and includes a regression test. The baseline SHA-256 must match; overlap, ambiguous anchors, oversized changes, unsupported tests, new non-standard dependencies and obvious new secrets are rejected. The policy caps changes at 80 added/deleted lines, limits larger-file changes to half the original lines, and rejects more than 2,000 source lines before diffing. These are preliminary bounds; they do not establish that every edit preserves unrelated behavior.

Host preparation returns an in-memory diff and hashes. Patched source files are written **only inside the sandbox**. Each verification uses three fresh containers from the same immutable local image ID:

1. Run the new regression assertions against the original source. At least one ordinary assertion must fail; import errors, malformed probe output, skipped/empty tests and compilation failures cannot establish this baseline.
2. Apply the proposal inside a fresh container and run the same number of assertions. Every assertion must pass.
3. Apply the proposal in another fresh container and re-run Semgrep/Bandit/Trivy over the patched production file. Applicable scanners must complete, and the file must have no remaining findings. Generated tests are outside this scanner scope.

The trusted container parent parses a deliberately restricted test language and counts/evaluates assertions itself. It does not accept a test summary printed by repository code. Python test text uses a small `unittest` subset: literal values/local assignments, public candidate calls, supported `assert*` checks and `assertRaises`. Java test text uses canonical `Objects.equals` checks against public static target calls. Unsupported syntax fails closed. New probe processes execute only the target calls and return bounded value/exception data, which cannot directly set aggregate test counts. Generated test files remain review artifacts.

Probe values and test meaning still require review: malicious code can tailor behavior to known inputs, and a green assertion set is not proof of complete security or behavior preservation. Phase 4 adds independent review and explicit human approval. This version does not run the full repository test suite or install repository dependencies.

Containers use `--network none`, `--pull never`, an immutable inspected image ID, read-only root/input mounts, `no-new-privileges`, private tmpfs and memory/CPU/PID/output/time limits. A trusted controller prepares root-owned source and class files, then launches every repository-code probe as UID/GID 10002 with no supplementary groups. The controller retains only UID/GID transition and process-termination capabilities after dropping the rest; probes lose those privileges and cannot rewrite root-owned source/classes or parent-owned requests. The controller parses assertions and runs trusted tooling; it never imports repository modules or executes generated test code. Baseline/candidate tests never share a writable container with the re-scan. Cancellation explicitly removes running containers and waits for cleanup; cleanup can extend beyond the deadline. Docker shares the host kernel and is not a VM; use a maintained, dedicated local daemon for hostile workloads.

The fixer may retry a rejected patch/test up to twice, for three total attempts against the unchanged original baseline. Missing Docker/images and other infrastructure errors stop the attempt. A finding that cannot be verified stays actionable. Each verified artifact binds the diff, proposal, original/candidate hashes and test/re-scan evidence. The scan report also records the PR head/base commit SHAs. `report.fixes` persists these artifacts; **verified candidates do not disappear from `actionable_findings` and authorize no commit, branch write or merge**.

### Docker verification demo without an LLM key

The archive includes a static data-only proposal replacing unsafe expression evaluation with literal parsing. The demo is about a literal-data parser; it is not a universal drop-in replacement for legitimate expression evaluation.

```bash
python -m app.cli verify-patch --root tests/fixtures/fixer_demo \
  --changed security_target.py \
  --finding tests/fixtures/fixer_demo/finding.json \
  --proposal tests/fixtures/fixer_demo/proposal.json \
  --output /tmp/appsec-verification.json
python -m unittest tests.test_sandbox_integration -v
```

`verify-patch` returns `0` for a sandbox-verified candidate, `1` for rejection, and `2` for an execution/input/infrastructure error. Docker integration tests run only with the prebuilt local image and daemon. They never pull/build automatically or execute source on the host. The source fixture remains unchanged. `scripts/prepare_fix_demo.py` reproduces the JSON proposal/finding as data without executing the fixture.

## Enable Phase 2 triage

The image includes the `ai` dependencies. With `.env` configured for scanner-only mode, build the image and provision the existing data volume before enabling triage:

```bash
docker compose build api
docker compose run --rm --no-deps api python -m app.rag.cli index --path /data/chroma
docker compose run --rm --no-deps api python -m app.rag.cli status --path /data/chroma
```

Set these fields in `.env`, then run `docker compose up -d api`:

```dotenv
APPSEC_TRIAGE_ENABLED=true
APPSEC_LLM_PROVIDER=gemini
GEMINI_API_KEY=YOUR_GEMINI_API_KEY
APPSEC_LLM_MODEL=gemini-3.5-flash-lite
```

The model ID is explicitly configured; unsupported models produce a provider error and retain findings. Gemini's free quota depends on the Google AI Studio project and model. The application sends bounded findings, code windows, and retrieved notes to Gemini; Google states that free tier content may be used to improve its products. Do not scan private code with this setting unless that data handling is acceptable. The Gemini REST adapter requests JSON Schema output and validates it with Pydantic. It rejects refusals, truncation, invalid JSON, and unexpected fields. No model call executes code or writes a patch directly.

Claude remains available with `APPSEC_LLM_PROVIDER=anthropic`, `ANTHROPIC_API_KEY`, and a compatible `APPSEC_LLM_MODEL`. Both adapters implement `LLMProvider.complete_structured`; secrets come from environment variables, and prompts/source/API keys are omitted from audit events. AI triage, patch generation, and review still require a persistent host with a Docker daemon for verified fixes; the Render Free profile runs scanners only.

For a local index after installing `.[ai]`:

```bash
python -m app.rag.cli index --path ./data/chroma
python -m app.rag.cli query --path ./data/chroma --text "SQL query contains user input" --cwe CWE-89
```

The source archive includes 20 curated reference notes: all ten OWASP Top 10:2025 categories and ten scanner-relevant CWEs. These are authored, attributed summaries with source URLs, not complete copies of the OWASP/CWE websites. The numeric vectors and document manifest are already prepared under `app/rag/data`. `index` loads those vectors into a versioned Chroma collection; PR processing never downloads documents or embedding models and never silently creates an index.

The encoder uses reproducible 512-dimension signed feature hashing over tokens and token pairs. It is an offline **lexical retrieval baseline**, not a trained semantic embedding model. Retrieval boosts exact CWE references before similarity ranking. Each retrieval verifies the corpus/encoder fingerprints, readiness marker, document count, source text/metadata and stored vectors. A stale, absent or altered index causes findings to remain actionable.

Regenerate the committed embedding artifact only when maintaining the trusted corpus in a writable source checkout:

```bash
python -m app.rag.cli prepare
```

Re-provision after a corpus change. `index --rebuild` replaces the current version's collection and should run while PR processing is stopped. Runtime PR input cannot request that operation. See [corpus provenance and encoder details](app/rag/data/README.md).

Triage preserves `report.findings` as the complete raw scanner list. `report.actionable_findings` filters only findings with validated false-positive decisions at confidence **≥0.8**, nonempty citations to retrieved references, complete bounded local-file context and no suspicious instruction signals. `report.triage` contains every decision, citation, status, error code, trace ID and observed token usage. Suppressed findings and their reasoning remain in the stored report for evaluation and audit.

Incomplete context, unknown/missing citations, lower-confidence false positives, source problems and injection signals become `manual_review` and remain actionable. Provider/retrieval/schema errors also retain findings and make the report partial. The agent does not infer safe cross-file callers or deployment guarantees; even a complete local file can lack wider context. Model confidence is self-reported and is not calibrated yet.

`APPSEC_TRIAGE_MAX_FINDINGS` caps calls per scan, and `APPSEC_TRIAGE_TOTAL_TIMEOUT_SECONDS` bounds the overall triage stage. Unprocessed findings remain actionable. If the whole stage times out, its partial decisions are discarded and all raw findings remain; already observed request usage remains in audit events. Provider failures with known response usage preserve that usage; transport failures and cancelled requests can have unknown usage. Monetary prices are not assumed or hardcoded.

Run a real scanner smoke test once the binaries are installed:

```bash
python -m app.cli scan --root tests/fixtures --changed vulnerable.py Dockerfile --output /tmp/appsec-scan.json
```

Exit codes: `0` = completed with no findings, `1` = findings found, `2` = partial/failed coverage. A completed result describes tool completion, not proof that a file is secure. Missing binaries, malformed reports, parse failures, limits and timeouts never become clean reports.

## REST API

| Endpoint | Authorization | Behavior |
| --- | --- | --- |
| `GET /healthz` | None | Reports API/worker liveness; does not assert scanner availability |
| `POST /webhooks/github` | HMAC SHA-256 of raw body | Validate, allowlist and durably enqueue a supported PR event |
| `POST /api/v1/scans` | `Authorization: Bearer <APPSEC_API_TOKEN>` | Queue a PR scan; optional expected `head_sha` |
| `POST /api/v1/triggers/github` | Dedicated `APPSEC_GITHUB_TRIGGER_TOKEN` bearer token | Queue-only; required exact `head_sha`; automatic dedupe |
| `GET /api/v1/tracing` | Scan/read bearer token | Read safe telemetry state and queue counters |
| `GET /api/v1/scans/{scan_id}` | Same bearer token | Read status, report, trace ID and sanitized errors |
| `GET /api/v1/scans/{scan_id}/approval` | Scan/read bearer token | Read complete digest-bound reviewed artifact |
| `POST /api/v1/scans/{scan_id}/approval` | Actor-specific approval token | Record explicit approve/reject; enqueue authenticated resume |

Example request body for `POST /api/v1/scans`:

```json
{"repository": "YOUR_OWNER/YOUR_REPO", "pr_number": 42}
```

Use Swagger **Authorize**, enter the scan/read token and submit a request. The `202` response contains `scan_id` and `trace_id`. Poll the GET endpoint. `completed`, `partial` and `failed` are terminal scan states; graph mode can pause at `awaiting_approval`, queue `resume_queued`/`resuming`, then finalize `approved`, `rejected` or `stale`. Approval status concerns the artifact, not a GitHub merge. Inspect scanner statuses, exclusions and triage/fix/review outcomes for coverage. `triage: null` means scanner-only mode.

Normalized finding example shape (illustrative schema, not a measured result):

```json
{
  "id": "deterministic-finding-id", "scanner": "bandit", "file": "src/example.py",
  "line": 12, "end_line": 12, "rule_id": "B307", "cwe": ["CWE-78"],
  "severity": "medium", "message": "scanner-provided description", "snippet": "untrusted source excerpt"
}
```

## MCP scanner tools

Install the `mcp` extra and start a local stdio server with its scan root bound by the administrator. Tool callers can select relative files, not an arbitrary filesystem root:

```bash
APPSEC_MCP_REPO_ROOT=/absolute/path/to/read-only-snapshot python -m mcp_server.server
```

Available tools: `run_semgrep`, `run_bandit`, `run_trivy`; each accepts `changed_files: list[str]`. Bind a private immutable snapshot as the root. MCP performs parse-only scans; it is not a container isolation boundary. The requested GitHub MCP tools (`get_pr_diff`, `post_comment`, `create_branch`, `open_pr`) remain unimplemented; the application uses its constrained internal GitHub clients for ingestion and comments. Approved artifacts must be applied manually. No branch/commit/merge publisher or placeholder write tools are exposed.

## Scanner coverage and trust boundaries

| Scanner | Phase 1 scope | Policy |
| --- | --- | --- |
| Semgrep | Changed Python, Java, JS/TS and PHP files | Eight bundled starter rules; no remote or repository-provided rules; suppressions disabled |
| Bandit | Changed `.py` files | Installed built-in checks, JSON output, inline `nosec` ignored |
| Trivy | Changed Dockerfile, Kubernetes, CloudFormation and Azure ARM YAML/JSON | Fixed scanner allowlist, private empty config/ignore file, inline suppression directives neutralized in copies, updates/telemetry disabled |

Trivy dependency/CVE and image scans are intentionally outside this changed-file implementation. Terraform and Helm are deferred until the no-network sandbox prevents module/chart downloads. Generic YAML/JSON may not be recognized as IaC: a tool completing without findings is not proof that it checked that file against applicable rules. This version does not provide per-file Trivy check counts.

Only changed files are copied into scanner workspaces, and results are filtered to those paths. Analysis covers entire changed files, not only edited lines. This loses cross-file/dataflow context and may report existing vulnerabilities in edited files. Semgrep's small starter policy is a baseline, not comprehensive OWASP coverage. Multiple scanners may independently report the same issue; within-tool duplicates are removed, cross-tool duplicates are retained.

GitHub snapshots reject incomplete pagination/trees, stale heads, hash mismatches, symlinks/submodules, binary/non-UTF-8 inputs and excessive sizes. The ingestion limits are 300 changed files, 1 MB per file and 10 MB total. Large repositories whose complete recursive tree cannot be retrieved fail rather than silently reduce coverage. Removed/unsupported changed files are listed as excluded and make coverage partial.

Initial scanning and triage execute no repository imports, hooks, builds, tests or scanner configuration. Scanner children get a fresh environment without GitHub/LLM/API credentials, bounded output/time and process-group termination. They still parse attacker-controlled inputs in the API process's environment. Phase 3 executes target calls and patched-source re-scans only in separate offline containers. MCP/local scan roots must remain immutable during a scan.

Findings contain untrusted code snippets. PR comments render them as escaped literal evidence. Reports persisted in SQLite can contain source or secrets from the repository; protect the host and data volume. Audit logs contain trace IDs, statuses, decisions and observed usage, not raw bodies, source excerpts, reasoning, scanner stderr or credentials. All model calls use randomized evidence boundaries, JSON escaping and a trusted system policy. Phase 5 expands bounded instruction detection across source, finding metadata and retrieved knowledge, with Unicode/encoding checks. These defenses reduce exposure and do not prove prompt-injection immunity. Langfuse receives only allowlisted metadata through the optional tracing boundary.

## Phases and evaluation

| Phase | Deliverable | Current state |
| --- | --- | --- |
| 1 | Scaffold, Docker, webhook, normalized scanner tools | Implemented; runtime validation report included; live tools/Docker validation pending |
| 2 | Chroma OWASP/CWE index and provider-independent Claude triage | Implemented; vectors prepared and runtime tests run; real SDK integrations pending |
| 3 | Minimal patch/test generation, no-network Docker sandbox, verification retries | Implemented; runtime contracts tested; real Docker verification pending |
| 4 | LangGraph state, reviewer and explicit human interrupt/resume | Implemented; gateway/storage checks run; real graph and live GitHub checks pending |
| 5 | Langfuse tracing, injection defenses and GitHub PR workflow | Implemented; local checks recorded; live integrations pending |
| 6 | Juice Shop/DVWA/Java/Python evals, measured metrics and chart | Harness, fixtures and report/chart implemented and run; effectiveness measurements blocked by unavailable source/scanners/SDKs/Docker |

CI installs the tracing/evaluation extras, checks workflow YAML/trusted inline Python, runs the installed-SDK suites, measures the authored scanner baseline, builds both images, runs the three scanners with networking disabled, and exercises Python/Java sandbox verification plus forged-summary rejection. CI has no application secrets or write credentials on PRs. The separate external PR trigger has only its queue credential and never checks out PR code. Optional tests skip missing runtimes explicitly. Both workflows are included but have not run on GitHub in this build environment.

See [measured evaluation availability](evals/results.md). Triage precision/recall, false-positive reduction, verified fix rate, model tokens/cost and full-scan latency remain unmeasured here because their runtime dependencies were unavailable. The harness computes them from observed, labelled runs when provisioned. Unit-test results and fast failure probes are not security-accuracy metrics. The GitHub MCP tools remain unimplemented. The standalone local publisher can create a new fix branch after a hosted approval and an explicit preview confirmation.

**Demo GIF placeholder:** add `docs/demo.gif` after the complete approval flow exists.

## Primary references

- [GitHub webhook signature validation](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)
- [GitHub pull request files](https://docs.github.com/en/rest/pulls/pulls#list-pull-requests-files)
- [Bandit CLI](https://bandit.readthedocs.io/en/latest/man/bandit.html)
- [Trivy 0.66 configuration scanner CLI](https://trivy.dev/docs/v0.66/references/configuration/cli/trivy_config/)
- [Semgrep CLI](https://semgrep.dev/docs/cli-reference)
- [Anthropic Python SDK](https://platform.claude.com/docs/en/api/sdks/python)
- [Anthropic tool-use guide](https://platform.claude.com/docs/en/agents-and-tools/tool-use/implement-tool-use)
- [Chroma Python client](https://docs.trychroma.com/reference/python/client)
- [OWASP Top 10:2025](https://top10.owasp.org/2025/)
- [Docker run constraints](https://docs.docker.com/reference/cli/docker/container/run/)
- [Docker security](https://docs.docker.com/engine/security/)
- [Python unittest](https://docs.python.org/3.11/library/unittest.html)
- [LangGraph interrupts](https://docs.langchain.com/oss/python/langgraph/interrupts)
- [LangGraph persistence](https://docs.langchain.com/oss/python/langgraph/persistence)
- [GitHub issue/PR comments](https://docs.github.com/en/rest/issues/comments)
- [GitHub collaborator permissions](https://docs.github.com/en/rest/collaborators)
- [GitHub: securely using pull_request_target](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)
- [GitHub: preventing script injections](https://docs.github.com/en/actions/concepts/security/script-injections)
- [Langfuse v3 API migration map](https://langfuse.com/docs/observability/sdk/upgrade-path/python-v3-to-v4)
- [Langfuse trace IDs and distributed tracing](https://langfuse.com/docs/observability/features/trace-ids-and-distributed-tracing)
- [Langfuse with an isolated OpenTelemetry provider](https://langfuse.com/faq/all/existing-otel-setup)
- [Official OWASP Juice Shop benchmark source](https://github.com/juice-shop/juice-shop)
- [Official DVWA benchmark source](https://github.com/digininja/DVWA)
- [Semgrep finding terminology](https://docs.semgrep.dev/writing-rules/glossary)
