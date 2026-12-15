# Deploy the free API demo on Render

This project is a **Python FastAPI backend**, with a SQLite job queue, a single
background worker, and Semgrep/Bandit/Trivy pull-request scanners. The web
interface is at `/`, and the interactive API documentation is at `/docs`.
There is no separate frontend build step.

**Choose Render Free with the Docker runtime.** Render connects to your GitHub
repository, builds the Linux image containing the scanners, and provides an HTTPS
address. This setup is suitable for a public API demo and small test scans.

**The full Phase 6 workflow does not fit this free deployment.** Render Free has
only 512 MB RAM and 0.1 CPU. The deployment reduces scanner concurrency and
Semgrep's analysis memory allowance, but a scanner can still exceed the instance
limit or time out. Claude analysis, sandbox repairs, the approval graph, automated
review comments, and tracing are disabled in this profile. Health and API checks
passing do not prove that a real scan has completed.

## 1. Put the updated files into your existing GitHub clone

Repository: <https://github.com/Harsh-9110/Agentic-AppSec>

The connected GitHub account had read access when this package was prepared.
These changes have **not** been pushed to your repository, and a Render service
has **not** been provisioned.

On Windows, open **PowerShell** in your local `Agentic-AppSec` project folder. You
should see `pyproject.toml`, `app`, and `README.md` directly inside this folder.
Keep your existing `.env` private.

If you do not have a local clone yet, install [Git](https://git-scm.com/downloads),
then run:

```powershell
git clone https://github.com/Harsh-9110/Agentic-AppSec.git
cd Agentic-AppSec
```

Before copying the updated package, check your existing work:

```powershell
git status
git branch --show-current
```

If Git reports your own uncommitted changes, save or commit them first. Do not
overwrite edits you want to keep. With a clean working tree, update `main`:

```powershell
git switch main
git pull --ff-only origin main
```

Extract the supplied updated ZIP to a temporary folder. Open the extracted
`agentic-appsec-copilot` folder and copy **its contents** into your local
`Agentic-AppSec` clone, allowing replacement of the corresponding project files.
Copy the included dotfiles as well, particularly `.env.example`, `.gitignore`,
and `.dockerignore`. Do not copy the outer folder into the clone: `Dockerfile`
and `render.yaml` must be beside `pyproject.toml`, not one directory below it.
Do not delete your clone's `.git` folder or replace your private `.env`.

Review and push the changes:

```powershell
git status --short
git diff --stat
git add Dockerfile render.yaml .dockerignore .gitignore .env.example README.md docs/DEPLOY_RENDER.md docs/deployment-validation.md scripts/start-render.sh scripts/check_deployment.py app/api/application.py app/config.py app/tools/scanners.py app/service.py tests/runtime/test_hosted_scanners_runtime.py
git diff --cached --stat
git diff --cached
git commit -m "Prepare free Render API deployment"
git push origin main
```

Review the staged diff before committing. It should contain no real tokens,
passwords, or `.env` file. `git add` explicitly lists the deployment changes
instead of staging all unrelated local work. If GitHub asks you to sign in, use
Git Credential Manager or your usual GitHub login method. Do not use your GitHub
account password as a Git push password. If a push is rejected because `main`
changed, incorporate the remote changes before trying again; do not force-push.

Refresh the GitHub repository page. Confirm that `Dockerfile`, `render.yaml`, and
this deployment guide appear at the expected locations.

## 2. Create a read-only GitHub token for real scans

The **application's GitHub token** is separate from the account connection used
by Render to download your source code.

1. In GitHub, open your avatar menu → **Settings** → **Developer settings** →
   **Personal access tokens** → **Fine-grained tokens** → **Generate new token**.
2. Give the token a clear name such as `AppSec Render read-only`, and choose an
   expiry date.
3. Under **Repository access**, choose **Only select repositories**, then select
   `Harsh-9110/Agentic-AppSec` or the repository you want to scan.
4. Under **Repository permissions**, give **Contents: Read-only** and
   **Pull requests: Read-only**. Metadata read access is included automatically.
   Do not add write permissions for this scanner-only deployment.
5. Generate the token and copy it once into a password manager. You will paste it
   into Render as `APPSEC_GITHUB_TOKEN`.

If you scan another repository, both this token's repository selection and
`APPSEC_ALLOWED_REPOSITORIES` must include that repository. An organization may
also require token approval. Renew the token in Render before it expires.

## 3. Connect GitHub to Render

1. Open <https://dashboard.render.com/> and sign up or sign in with GitHub.
2. Use the **Hobby** workspace plan. Keep the service's compute plan on **Free**.
3. Select **New + → Blueprint**.
4. Connect your GitHub account if prompted. Give Render access to
   `Harsh-9110/Agentic-AppSec` and choose that repository.
5. Select branch **main** and use the root `render.yaml` Blueprint file.
6. Give the Blueprint a name, for example `appsec-demo`.
7. Review the proposed service. It must be a **Web Service**, runtime **Docker**,
   compute plan **Free**. This Blueprint does not create a database or paid disk.
8. Enter `APPSEC_GITHUB_TOKEN` when prompted. This is the fine-grained read-only
   token created in the previous step.
9. Apply/create the Blueprint and wait for the deployment logs to finish.

The Blueprint generates independent values for `APPSEC_API_TOKEN` and
`APPSEC_WEBHOOK_SECRET`. After creating the service, open its **Environment**
page to view/copy them when needed. Store them privately. Never put them into a
GitHub file, issue, screenshot, or frontend JavaScript.

If you prefer **New + → Web Service**, connect the same repository and enter
these settings manually. Do not create both versions of the service.

| Render field | Value |
| --- | --- |
| Repository | `Harsh-9110/Agentic-AppSec` |
| Branch | `main` |
| Service name | `agentic-appsec-copilot`, or an available name |
| Language/runtime | **Docker** |
| Region | **Singapore**, if available for Free compute |
| Root directory | Leave blank; the project is at the repository root |
| Dockerfile path | `./Dockerfile` |
| Docker build context | `.` |
| Build command | Leave blank; Render builds the Dockerfile |
| Start/Docker command | Leave blank; use the Dockerfile's `CMD` |
| Output/publish directory | None; this is a backend web service |
| Health check path | `/healthz` |
| Compute plan/instance type | **Free** |
| Auto deploy | On commit to `main` |

Do not choose Static Site or a native Python runtime: this deployment needs the
scanner binaries installed by the Docker image. Render supplies `PORT`; the
start script binds to `0.0.0.0` on that port and uses exactly one Uvicorn worker.
The Dockerfile installs the application and its `scanners` extra. It does not
install the optional AI and workflow SDKs.

For a manual Web Service, generate **two different secrets**, running the
following command twice in PowerShell:

```powershell
py -c "import secrets; print(secrets.token_urlsafe(32))"
```

If the Python launcher is unavailable but Python is installed, replace `py` with
`python`. Paste one result as `APPSEC_API_TOKEN` and the other as
`APPSEC_WEBHOOK_SECRET` in Render. Each must contain at least 32 characters.

## 4. Confirm the environment variables

The Blueprint sets the nonsecret values below. For a manual Web Service, add
them in Render's **Environment** page before deploying.

In Render's value fields, paste JSON exactly as shown; **do not add surrounding
single quotes**. Quotes used in `.env.example` are shell/dotenv syntax and are
not part of a Render dashboard value.

| Variable | Value for the free demo | Purpose |
| --- | --- | --- |
| `APPSEC_API_TOKEN` | An independent generated secret, at least 32 characters | Bearer token for scan/read API calls |
| `APPSEC_WEBHOOK_SECRET` | A different generated secret, at least 32 characters | Validates GitHub webhook signatures |
| `APPSEC_GITHUB_TOKEN` | Your fine-grained GitHub token | Reads PR metadata and changed files |
| `APPSEC_ALLOWED_REPOSITORIES` | `["Harsh-9110/Agentic-AppSec"]` | Repositories the API may scan |
| `APPSEC_DATA_DIR` | `/data` | Writable, temporary SQLite storage |
| `APPSEC_SCANNER_CONCURRENCY` | `1` | Runs one scanner at a time to reduce peak memory |
| `APPSEC_SEMGREP_MAX_MEMORY_MB` | `128` | Reduces Semgrep's analysis memory allowance |
| `APPSEC_SCAN_TIMEOUT_SECONDS` | `300` | Gives each scanner more time on shared CPU |
| `APPSEC_MAX_PENDING_JOBS` | `5` | Bounds the demonstration queue |
| `APPSEC_TRIAGE_ENABLED` | `false` | Disables Claude/RAG analysis |
| `APPSEC_FIXES_ENABLED` | `false` | Disables Docker sandbox repair attempts |
| `APPSEC_GRAPH_ENABLED` | `false` | Disables the optional approval workflow |
| `APPSEC_POST_COMMENTS_ENABLED` | `false` | Disables optional GitHub comments |
| `APPSEC_TRACING_ENABLED` | `false` | Disables optional external tracing |

No `ANTHROPIC_API_KEY` is required for this deployment. Leave optional model,
Langfuse, approval, comment, and sandbox credentials unset. Do not enable their
feature flags on this lightweight image.

`APPSEC_GITHUB_TRIGGER_TOKEN` is also optional and unset by default. You only need
it for the separate metadata-only GitHub Actions trigger. If you enable that
later, generate another distinct 32+ character secret; the repository Actions
secret is named `APPSEC_TRIGGER_TOKEN`, and the Actions variable
`APPSEC_API_URL` is your HTTPS origin. The normal webhook route below does not
require this extra token.

Click **Save, rebuild, and deploy** if you changed the environment. Wait for the
service to show **Live**. Copy the actual public URL displayed by Render.

## 5. Verify the live link

Your URL will have this format:

```text
https://agentic-appsec-copilot.onrender.com
```

Render may add a suffix or use your chosen service name. Always use the URL
shown on your own service page. The example above is a format, not a URL that
has already been created for you.

1. Open `https://YOUR-SERVICE.onrender.com/`. It should show the AppSec web interface.
2. Open `https://YOUR-SERVICE.onrender.com/healthz`. Expect HTTP `200` and:

   ```json
   {"status":"ok","phase":"6"}
   ```

3. Open `/docs`. You should see **Agentic AppSec Copilot** and the API endpoints.
4. Before authorizing, expand `GET /api/v1/tracing`, click **Try it out**, then
   **Execute**. Expect `401`. This confirms that protected API routes reject an
   anonymous request.
5. Click **Authorize** and paste the value of `APPSEC_API_TOKEN`. Enter the token
   alone; Swagger adds the `Bearer` prefix. Do not enter your GitHub token here.
6. Run `GET /api/v1/tracing` again. Expect `200` with tracing disabled.
7. Choose a real pull request in the allowed repository. For a first check, use
   a tiny PR that changes one Python source file; use a separate small
   Dockerfile/YAML PR to check Trivy. Do not open a PR containing real secrets.
8. Expand `POST /api/v1/scans`, click **Try it out**, and enter this body, replacing
   `1` with the actual PR number:

   ```json
   {
     "repository": "Harsh-9110/Agentic-AppSec",
     "pr_number": 1
   }
   ```

9. Execute it. Expect `202` and copy the returned `scan_id`. This means the job
   was queued; it does not mean the scanners have finished.
10. Use `GET /api/v1/scans/{scan_id}` with that ID. Repeat until the job leaves
    `queued`/`running`. Serial scanners may take several minutes on Free compute.
11. Read `report.results` for **each** scanner. Applicable scanners should say
    `completed`; a scanner with no supported changed files can say `skipped`.
    `error`, a failed/partial job, an unexpected skipped scanner, or a service
    restart is not a successful scan. Findings are a successful detection result,
    not a deployment failure.

A cross-platform helper can check the public routes and anonymous rejection:

```powershell
py scripts/check_deployment.py https://YOUR-SERVICE.onrender.com
```

To include an authenticated real-PR test, set the application token only in your
local terminal environment, then supply a real PR number:

```powershell
$env:APPSEC_API_TOKEN = Read-Host "Paste your APPSEC_API_TOKEN"
py scripts/check_deployment.py https://YOUR-SERVICE.onrender.com --repository Harsh-9110/Agentic-AppSec --pr-number 1
Remove-Item Env:APPSEC_API_TOKEN
```

On macOS/Linux, use `python3` and `export APPSEC_API_TOKEN=...` or your preferred
secure environment-injection method. Do not save the token in the script. The
helper's public checks do not prove scan completion; use its real-PR mode or the
manual steps above to exercise GitHub access and scanners.

## 6. Optional: connect automatic PR webhooks

Only add the webhook after the manual scan works.

1. In the repository to scan, open **Settings → Webhooks → Add webhook**.
2. Set **Payload URL** to
   `https://YOUR-SERVICE.onrender.com/webhooks/github`.
3. Set **Content type** to `application/json`.
4. Paste the **same** `APPSEC_WEBHOOK_SECRET` stored in Render into **Secret**.
   This is not the API bearer token or the GitHub read token.
5. Keep SSL verification enabled.
6. Choose **Let me select individual events** and select **Pull requests**.
   Keep the webhook active and add it.
7. In **Recent Deliveries**, inspect the initial ping. Expect a `202` response
   containing `{"status":"pong"}`.
8. Open or update a small test PR. Inspect the `pull_request` delivery; accepted
   scan events return `202` and a `scan_id`. Poll that ID through the API to
   confirm real scanner completion.

Render may be asleep when a delivery arrives, so wake `/healthz` before testing.
If GitHub records a cold-start timeout, wait until health responds and use
**Redeliver** on that delivery. Free hosting cannot provide dependable
always-on webhook processing. The application deduplicates automatic scans only
while its temporary SQLite state survives.

## Free-plan limits and costs

These limits were checked against the official documentation on **28 November
2026**. Check the dashboard before selecting a different plan.

| Item | Limit or consequence |
| --- | --- |
| RAM and CPU | 512 MB RAM and 0.1 CPU; real scans may run out of memory or time out, even with serial scanning and lower Semgrep memory |
| Inactivity | Sleeps after 15 minutes without inbound traffic; waking usually takes about one minute |
| Background work | Stops when the service sleeps or restarts; this is not an always-on worker host |
| Local data | SQLite queue, scan reports, deduplication state, and other local changes are lost on sleep, restart, or redeploy |
| Persistent disk | Unavailable on Free compute; this deployment does not create one |
| Runtime allowance | 750 free instance hours per workspace per calendar month, shared by free services |
| Bandwidth | Hobby includes 5 GB outbound traffic per workspace per month |
| Build allowance | Hobby includes 500 Starter pipeline minutes per workspace per month |
| Quota exhaustion | Without a payment method, bandwidth exhaustion suspends services; build-minute exhaustion blocks new builds until the next month |
| Payment method | If you add one, usage above included allowances can be billed; review billing and pipeline spend limits |
| Claude | Separate paid provider usage if enabled elsewhere; no provider calls are needed by this free scanner profile |
| Fix verification | Requires a Docker daemon and the sandbox image; the managed Render web container does not provide the host setup this feature needs |
| Scaling | Keep one service instance and one Uvicorn process; the SQLite queue assumes exclusive ownership |

This is a free public **demo**, not a reliable deployment of the full security
automation system. A production deployment needs dependable worker capacity and
persistent storage; the AI stages additionally need provider access. A health
check alone must not be presented as proof of security-scanning effectiveness.

Official references:

- [Render Free services](https://render.com/docs/free)
- [Render Blueprint specification and compute resources](https://render.com/docs/blueprint-spec)
- [Render Docker deployment](https://render.com/docs/docker)
- [Render outbound bandwidth](https://render.com/docs/outbound-bandwidth)
- [Render build pipeline](https://render.com/docs/build-pipeline)

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Render cannot find the Dockerfile | Keep the root directory blank and use `./Dockerfile`; ensure the updated files are at the repo root and pushed to `main` |
| Startup reports missing settings | Add both generated secrets and the repository allowlist; each application secret must be at least 32 characters |
| Allowlist JSON fails validation | Paste `["Harsh-9110/Agentic-AppSec"]` into the dashboard value field without surrounding single quotes |
| Port detection fails | Use the provided Docker `CMD`; it binds `0.0.0.0` on Render's `PORT`. Do not replace it with a loopback-only command |
| `/` or `/docs` shows a loading screen | The free service may be waking; wait about a minute, then retry `/healthz` |
| Protected API returns `401` | Use `APPSEC_API_TOKEN` in Swagger Authorize, not the GitHub token; enter it without the `Bearer` prefix |
| API rejects a repository with `403` | Put the exact `owner/repo` in `APPSEC_ALLOWED_REPOSITORIES` and redeploy |
| Job fails to read the PR | Check that the PR exists and the GitHub token is valid, approved where necessary, and scoped to that repository with Contents/Pull requests read permissions |
| Service exits with `137` or restarts during scanning | Likely instance memory exhaustion; retry with a much smaller PR. Serial scanning reduces peak memory but cannot guarantee that 512 MB will suffice |
| Scanner reports an error or timeout | Treat it as an incomplete scan. Check service logs and resource metrics; do not interpret an empty findings list as a clean result |
| A previous scan ID returns `404` after sleep | Free storage was reset. Run a new scan; persistence requires a different deployment configuration |
| Approval/fix routes are unavailable | Those optional stages are intentionally disabled in the free profile |
| A field asks for an output folder | Recheck that you selected **Web Service → Docker**, not Static Site |

## Final deployment checklist

- [ ] Deployment changes are visible on GitHub `main`.
- [ ] Render uses Docker, Free compute, and `/healthz` as its health check.
- [ ] `/` opens the API docs and `/healthz` returns HTTP `200`.
- [ ] An anonymous protected API request returns `401`.
- [ ] The API token authorizes a protected request successfully.
- [ ] A real tiny PR scan finishes and every applicable scanner reports `completed`.
- [ ] Optional webhook ping and a PR event are accepted, with scan completion checked separately.
- [ ] Tokens remain in environment variables and no `.env` or credentials were committed.
- [ ] Sleep, data loss, quotas, scanner resource limits, and disabled features are understood.
- [ ] The actual Render URL, including any assigned suffix, is copied from the service dashboard.

