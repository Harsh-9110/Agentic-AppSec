# Deployment preparation validation

Checked on **28 November 2026** for the source supplied in
`Agentic-AppSec-Copilot-Phase6.zip` and the public
[`Harsh-9110/Agentic-AppSec`](https://github.com/Harsh-9110/Agentic-AppSec)
repository. All 186 files in the repository matched the original archive by Git
blob hash before these changes. The archive also contained 13 ignored historical
log files; those were retained.

## Result

The source is prepared for a **limited Render Free Docker API/scanner demo**.
This is not a claim that a public service has been provisioned, that a container
build has passed, or that a real GitHub PR has been scanned on Render.
The connected GitHub account reported read access only, so no commits were
pushed. Follow [DEPLOY_RENDER.md](DEPLOY_RENDER.md) to push and deploy.

## Checks completed

| Check | Result |
| --- | --- |
| Runtime regression suite | `python -m unittest discover -s tests/runtime -v`: **600 tests passed** in 7.657 seconds |
| New scanner resource behavior | Seven new tests cover default compatibility, environment parsing, invalid limits, concurrent adapter limits, Semgrep memory arguments and service forwarding |
| Actual service startup | Started the real application using `scripts/start-render.sh`, fresh random environment-only secrets, temporary SQLite storage and a custom `PORT` |
| Public routes | Real local HTTP requests to `/healthz` returned `{"status":"ok","phase":"6"}`; `/` redirected to `/docs`, which returned the Swagger interface |
| API authorization | Anonymous protected requests returned `401`; the generated API token allowed an authenticated request |
| Deployment helper | Ran both public-only and authenticated modes against the actual local service successfully |
| Helper scan verdicts | Mocked HTTP reports checked successful applicable scanners, errors, missing scanner results, all-skipped results, unexpectedly skipped applicable scanners and blocked redirects; these were client behavior tests, not real scans |
| Render configuration | Parsed `render.yaml`, confirmed `runtime: docker`, `plan: free`, `/healthz`, unique environment keys and referenced deployment files |
| Shell and Python syntax | `sh -n scripts/start-render.sh` and Python compilation passed |
| Credentials | No recognized real GitHub/Anthropic token or private-key patterns found in application and deployment files; credentials remain environment-only |

Semgrep's memory setting limits its analysis work; it is **not a hard cap on
total process or service memory**. Serial scanning reduces overlapping scanner
processes but cannot make a 512 MB host reliable for every scan. Unavailable
scanners and resource failures must remain incomplete/error results.

## Checks that still require the deployment account

- Docker image build and dependency installation: Docker was unavailable in the
  preparation environment. Package downloads for extra local tooling were also
  unavailable, so a full pytest/Ruff/scanner run was not performed.
- Real Semgrep/Bandit/Trivy execution in this image and on Render's free compute.
- A real PR scan with the user's read-only GitHub token and repository allowlist.
- Public HTTPS reachability, assigned Render URL and optional webhook delivery.
- Cold-start behavior, memory use and response times on the hosted instance.

The image follows the existing scanner installation approach, while omitting
optional SDKs and providing the host's assigned port and a writable data path.
Render's first build and the real-PR checklist in the deployment guide remain
required before reporting a successful live deployment.

## Free profile behavior

The root Docker image disables Claude/RAG triage, Docker sandbox fixes, graph
approvals, comments and tracing. It installs only the application and scanner
dependencies. The existing full local Docker image remains in
`docker/Dockerfile`.

Render Free's temporary filesystem loses SQLite jobs, reports and deduplication
state on sleep/restart/redeploy. It cannot provide this application's persistent
approval workflow. The full repair path requires a separately configured Docker
host, persistent storage, more reliable compute and billed model-provider access.
