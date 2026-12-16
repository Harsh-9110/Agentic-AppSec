"""Local owner tool. Reproduce reviewed bytes and create a new fix branch on confirmation."""

import argparse
import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path
from uuid import UUID

import httpx
from dotenv import dotenv_values

from app.approvals.artifacts import load_approval_artifact
from app.sandbox.patches import apply_edits, prepare_patch
from app.schemas.approval import ApprovalArtifact
from app.schemas.fixes import ValidatedPatch

REPO = "Harsh-9110/Agentic-AppSec"
REMOTE = f"https://github.com/{REPO}.git"
API = "https://agentic-appsec.harsh-dev.workers.dev/api/v1/scans"
ROOT = Path(__file__).resolve().parents[1]


class Blocked(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def approved(job: dict, scan_id: str) -> ApprovalArtifact:
    require(job.get("status") == "approved", "No completed approval for this scan.")
    report = job["report"]
    decision = report["approval"]
    require(decision["status"] == "approved" and decision["action"] == "approve"
            and decision["actor"].lower() == REPO.split("/")[0].lower()
            and decision["event_id"], "Owner approval required.")
    raw = decision["artifact"]
    # The Worker serializes integral JSON numbers without a decimal point.
    for item in raw["patches"]:
        verdict = item["review"]["decision"]
        if type(verdict["confidence"]) is int:
            verdict["confidence"] = float(verdict["confidence"])
    artifact = load_approval_artifact(raw)
    require(
        artifact.repository == decision["repository"].lower() == job["request"]["repository"].lower() == REPO.lower()
        and artifact.scan_id == scan_id == job["scan_id"] == report["scan_id"] == decision["scan_id"]
        and artifact.pr_number == job["request"]["pr_number"] == decision["pr_number"]
        and artifact.trace_id == job["trace_id"] == report["trace_id"] == decision["trace_id"]
        and artifact.head_sha == job["request"]["head_sha"] == report["head_sha"] == decision["head_sha"]
        and artifact.artifact_digest == decision["artifact_digest"]
        and report["status"] == "approved",
        "The saved approval does not match this report.",
    )
    return artifact


def git(directory: Path, *args: str, data: bytes = b"") -> bytes:
    result = subprocess.run(
        ["git", "-C", str(directory), *args], input=data, capture_output=True, timeout=120,
        env={k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "APPSEC_", "GEMINI_"))},
    )
    require(result.returncode == 0, f"Git {args[0]} failed. Check account access and branch state.")
    return result.stdout


def stage(directory: Path, artifact: ApprovalArtifact) -> str:
    """Use a disposable bare index. No checkout, imports, build or tests of repository code."""
    head = artifact.head_sha
    git(directory, "read-tree", head)
    paths = set()
    for item in artifact.patches:
        patch = ValidatedPatch.model_validate(item["patch"])
        name = patch.proposal.target_file
        require(re.fullmatch(r"(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.(py|java)", name)
                and name.lower() not in paths, "Unsafe path or overlapping fixes. Review manually.")
        paths.add(name.lower())
        record = git(directory, "ls-tree", "-z", head, "--", name)
        match = re.fullmatch(rb"(100644|100755) blob ([0-9a-f]{40})\t" + re.escape(name.encode()) + rb"\x00", record)
        require(match, "Expected an existing regular source file.")
        blob = match.group(2).decode()
        require(int(git(directory, "cat-file", "-s", blob)) <= 200000, "File too large.")
        original = git(directory, "cat-file", "blob", blob)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(original)
            require(prepare_patch(root, name, patch.proposal) == patch, "Patch does not reproduce.")
        candidate = apply_edits(original.decode(), patch.proposal).encode()
        require(hashlib.sha256(candidate).hexdigest() == patch.candidate_sha256, "Candidate mismatch.")
        obj = git(directory, "hash-object", "-w", "--stdin", data=candidate).strip().decode()
        git(directory, "update-index", "--cacheinfo", match.group(1).decode(), obj, name)
    require(paths, "No approved files.")
    return git(directory, "write-tree").strip().decode()


def fresh(client: httpx.Client, artifact: ApprovalArtifact) -> str:
    response = client.get(f"https://api.github.com/repos/{REPO}/pulls/{artifact.pr_number}")
    response.raise_for_status()
    pr = response.json()
    require(pr["state"] == "open" and pr["head"]["sha"] == artifact.head_sha
            and pr["head"]["repo"]["id"] == pr["base"]["repo"]["id"] == 1458275184,
            "PR changed, closed or belongs to a fork. No push.")
    return pr["head"]["ref"]


def publish(client: httpx.Client, headers: dict, scan_id: str, allow_push: bool):
    url = API + "/" + str(UUID(scan_id))

    def read():
        return approved(client.get(url, headers=headers).raise_for_status().json(), scan_id)

    artifact = read()
    branch = "appsec/fix-" + artifact.scan_id
    target = "refs/heads/" + branch
    fresh(client, artifact)
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        git(directory, "init", "--bare", "--template=")
        git(directory, "fetch", "--no-tags", "--depth=1", REMOTE, f"refs/pull/{artifact.pr_number}/head")
        require(git(directory, "rev-parse", "FETCH_HEAD").decode().strip() == artifact.head_sha,
                "The PR changed while fetching.")
        tree = stage(directory, artifact)
        print(f"Repository {REPO}  PR #{artifact.pr_number}  Source {artifact.head_sha}")
        print("Approval digest", artifact.artifact_digest)
        print("New branch", branch)
        for item in artifact.patches:
            diff = item["patch"]["diff"]
            print("".join(c if c.isprintable() or c in '\n\t' else repr(c) for c in diff))
        if not allow_push:
            print("Preview only. No changes were published.")
            return
        if input("Type PUSH to publish this exact fix to the new branch, or Enter to cancel. ") != "PUSH":
            print("Cancelled.")
            return
        name, email = [git(ROOT, "config", "--get", f"user.{field}").decode().strip()
                       for field in ("name", "email")]
        commit = git(directory, "-c", "user.name=" + name, "-c", "user.email=" + email,
                     "commit-tree", tree, "-p", artifact.head_sha, "-m",
                     f"Apply reviewed AppSec fix for PR #{artifact.pr_number}\n\nApproval {artifact.artifact_digest}")
        require(read().artifact_digest == artifact.artifact_digest, "Approval changed.")
        base = fresh(client, artifact)
        require(not git(directory, "ls-remote", "--refs", REMOTE, target).strip(),
                "This fix branch already exists. No changes made.")
        # Empty expected old ref makes branch creation atomic. Never update an existing branch.
        git(directory, "push", "--force-with-lease=" + target + ":", REMOTE,
            commit.strip().decode() + ":" + target)
        from urllib.parse import quote
        print("Review the proposed branch on GitHub")
        print(f"https://github.com/{REPO}/compare/{quote(base, safe='')}...{branch}?expand=1")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan-id")
    parser.add_argument("--publish", action="store_true", help="Offer an interactive push after preview")
    args = parser.parse_args()
    token = os.getenv("APPSEC_API_TOKEN") or dotenv_values(ROOT.parent / "keys" / "app.env").get("APPSEC_API_TOKEN")
    require(token, "Configure the owner scan token locally.")
    headers = {"Authorization": f"Bearer {token}"}
    with httpx.Client(timeout=25, follow_redirects=False) as client:
        scan_id = args.scan_id
        if not scan_id:
            rows = client.get(API, headers=headers).raise_for_status().json()
            choices = [row for row in rows if row["status"] == "approved"]
            require(choices, "No approved fixes among recent scans. Nothing to publish.")
            for index, row in enumerate(choices, 1):
                print(f"{index}. PR #{row['pr']}   {row['id']}")
            selected = int(input("Choose the approved fix to preview by list number. "))
            require(1 <= selected <= len(choices), "Invalid selection.")
            scan_id = choices[selected - 1]["id"]
        publish(client, headers, scan_id, args.publish)


if __name__ == "__main__":
    try:
        main()
    except Blocked as exc:
        raise SystemExit(str(exc)) from None
    except (Exception, KeyboardInterrupt) as exc:
        raise SystemExit(f"Publisher stopped ({type(exc).__name__}). Check the PR and approval.") from None
