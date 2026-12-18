# Hosted AppSec dashboard

The main page introduces the five-stage Copilot workflow and a synthetic exercise. [Open Copilot](https://agentic-appsec.harsh-dev.workers.dev/owner/) for the connected repository. See [approved publication](../../docs/approved-publication.md) for the separate owner-operated Git step.

Open [the public checks section](https://agentic-appsec.harsh-dev.workers.dev/#public) and paste a public GitHub repository link or a pull request link. Repository links select the current default branch commit automatically. The browser reads GitHub's existing check runs and commit statuses directly, with no credentials. A missing result does not mean the code is safe.

The browser keeps up to ten reports for 24 hours, removes expired entries on use and allows manual clearing or JSON download. Optional Gemini explanations send only check totals and a completeness flag to the Worker. The shared allowance is one request per minute and twelve per UTC day. D1 keeps one counter for this feature. The public page cannot start source scans or access owner reports.

For the existing source scan workflow, open [owner tools](https://agentic-appsec.harsh-dev.workers.dev/owner/), enter the owner scan token and choose a pull request by title in Harsh-9110/Agentic-AppSec. The newest of up to 30 recent pull requests is selected automatically. Recent scans loads the ten most recent private jobs. Only a separate approval token can record a decision on a pending patch. An approval never commits or merges code.

## Deployment

Use [repository reports](https://agentic-appsec.harsh-dev.workers.dev/reports/) for existing security findings from other projects. Select an exported SARIF 2.1.0 file or a JSON array of GitHub code scanning alerts. The browser checks repository metadata when present, labels unbound reports, and keeps up to five reports in memory until refresh or clearing. Only open GitHub alerts are listed. Reports are limited to 5 MB and 5,000 displayed input results. These files never enter the approval workflow. The connected scan job and publisher still require the configured repository.

Use Node 24, Wrangler 4, Workers Free, D1 and the standard GitHub-hosted Linux runner for this public repository. Keep the Gemini project on its free tier. Free quotas can interrupt scans. The runner limits AI triage to five findings and patch attempts to two findings per scan. Source excerpts can be sent to Gemini for analysis. Keep the repository public and never submit secrets.

Run these commands from the repository root after authenticating Wrangler to the account that owns this Worker.

```sh
node deploy/cloudflare/worker.test.mjs
node deploy/cloudflare/build.mjs
node deploy/cloudflare/dashboard.test.mjs
node deploy/cloudflare/public.test.mjs
node deploy/cloudflare/reports.test.mjs
npx wrangler d1 execute agentic-appsec-db --remote --file deploy/cloudflare/schema.sql --config deploy/cloudflare/wrangler.toml
npx wrangler deploy --keep-vars --config deploy/cloudflare/wrangler.toml
```

Set or rotate these production secrets under Workers & Pages, agentic-appsec, Settings, Runtime variables and secrets. Always select Secret. Keep all credentials out of source control and static assets.

| Secret | Purpose |
| --- | --- |
| API_TOKEN | Private scan and report access |
| APPROVAL_TOKEN | Separate owner approval credential |
| DISPATCH_TOKEN | Fine-grained GitHub token for this repository only, Actions read/write, pull requests and metadata read |
| GEMINI_API_KEY | Gemini free project key |

Refresh the dispatch token before its GitHub expiration. A successful health check confirms D1 and the presence of all four secrets. Verify dispatch separately with a PR after rotation.

## Execution

The Worker stores the PR head and job in D1 and dispatches the main branch workflow. The workflow checks out trusted main, builds the Docker sandbox and uses GitHub OIDC to claim one queued scan. The Worker checks the signature, audience, workflow, repository, owner, event and ref. The runner receives a single-use report ticket and the model key. The PR snapshot stays separate from the trusted checkout. The workflow uploads the report through the authenticated callback. D1 keeps reports until removed by the operator.

If a runner fails before claiming a job, inspect GitHub Actions. Unfinished jobs expire after 45 minutes on the next status request or scan. Review decisions use the stored artifact digest and a fresh GitHub permission and head check. This hosted mode uses dashboard decisions and does not post PR comments.
