# Publish a reviewed fix

The optional publisher creates a separate Git branch for an approved hosted report on Harsh-9110/Agentic-AppSec. It runs on the repository owner's computer. Cloudflare keeps its existing read and Actions permissions. No Git write credential is added to the website.

## Review and approval

1. Open [Copilot](https://agentic-appsec.harsh-dev.workers.dev/owner/) with the scan token. Choose an open pull request from the connected repository. The hosted job reads the changed files at the selected commit.
2. Review the finding, patch, Docker results and reviewer evidence. The human decision is available only when the workflow has a verified, independently accepted proposal.
3. Use the separate approval credential to record a decision. Check the approved digest on the report. Approval alone does not publish a branch.

## Preview and publish

On the configured Windows laptop, double-click **Publish approved AppSec fix.cmd** and choose a recent approved report. The script presents the commit, branch, digest and patch. Compare these with the report. Press Enter to cancel or type **PUSH** to create the branch.

For a separate installation, use Python 3.11 or 3.12 with the project's base dependencies and Git configured with the owner's existing account and author identity. Supply APPSEC_API_TOKEN privately through the environment. Run from a trusted checkout of main. Preview without pushing using the following command.

```sh
python -m scripts.publish_approved
```

Add `--scan-id <uuid>` for an older approved report. Add `--publish` to allow the interactive confirmation. No credentials belong in the command line.

## What is written

The publisher reads the authenticated report directly from Cloudflare. It validates the owner decision and artifact digest, checks GitHub's current open PR head and fetches that exact commit into a temporary bare Git repository. No PR code runs on the laptop. It reconstructs each candidate from approved edits and compares the file hashes, generated diff, verification evidence and review.

Only existing regular Python and Java files with supported paths qualify. Multiple edits from separate proposals against the same file require manual review. Forks, closed or changed PRs and existing destination branches are blocked. After confirmation, the tool checks the decision and PR again, then creates `appsec/fix-<scan-id>` on the connected repository. The commit contains the reviewed source changes. Regression test specifications stay in the report.

GitHub may run the repository's configured automation on a new branch. Use the printed comparison link to review the change against the original PR branch. Creating a follow-up PR and merging are separate decisions. If the source PR changes after publication, re-review before merging.

## Validation

Run `python -m unittest tests.test_approved_publication -v`. The tests use a disposable local Git remote and mocked HTTP responses. They cover exact candidate reconstruction, branch creation, cancellation, preview, stale heads, pending and altered approvals, and duplicate branch protection.
