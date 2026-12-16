# Hosted AppSec dashboard

Open [the dashboard](https://agentic-appsec.harsh-dev.workers.dev), enter the scan token and choose a pull request in Harsh-9110/Agentic-AppSec. Recent scans loads the ten most recent jobs. A scan with skipped files can be partial even when every service worked. Only a separate approval token can record a decision on a pending patch. An approval never commits or merges code.

## Deployment

Use Node 24, Wrangler 4, Workers Free, D1 and the standard GitHub-hosted Linux runner for this public repository. Keep the Gemini project on its free tier. Free quotas can interrupt scans. The runner limits AI triage to five findings and patch attempts to two findings per scan. Source excerpts can be sent to Gemini for analysis. Keep the repository public and never submit secrets.

Run these commands from the repository root after authenticating Wrangler to the account that owns this Worker.

```sh
node deploy/cloudflare/worker.test.mjs
node deploy/cloudflare/build.mjs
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
