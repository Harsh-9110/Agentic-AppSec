"""End-to-end publication checks with a disposable local remote and toy source."""

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from app.agents.reviewer import patch_digest
from app.approvals.artifacts import build_approval_artifact
from app.sandbox.patches import prepare_patch
from app.schemas.approval import ApprovalError
from app.schemas.fixes import PatchProposal
from scripts import publish_approved as pub
from tests.runtime.test_approval_runtime import reviewed_report


class PublicationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = self.root = Path(temp.name)
        fixture = Path(__file__).parent / "fixtures" / "fixer_demo"
        proposal = PatchProposal.model_validate_json((fixture / "proposal.json").read_bytes())
        self.path = proposal.target_file
        reviewed = prepare_patch(fixture, self.path, proposal)
        pub.git(root, "init", "--bare", "--template=")
        pub.git(root, "config", "user.name", "Local test")
        pub.git(root, "config", "user.email", "test@example.invalid")
        obj = pub.git(root, "hash-object", "-w", "--stdin", data=(fixture / self.path).read_bytes())
        tree = pub.git(root, "mktree", data=b"100644 blob " + obj.strip() + b"\t" + self.path.encode() + b"\n")
        self.head = pub.git(root, "commit-tree", tree.decode().strip(), "-m", "Sample").decode().strip()
        pub.git(root, "update-ref", "refs/pull/7/head", self.head)
        pub.git(root, "update-ref", "refs/heads/main", self.head)
        sample = reviewed_report()
        sample.head_sha = self.head
        sample.changed_files = [self.path]
        sample.results[0].findings[0] = sample.results[0].findings[0].model_copy(update={"file": self.path})
        attempt = sample.fixes.outcomes[0].attempts[0]
        attempt.patch, attempt.proposal = reviewed, proposal
        attempt.verification.base_sha256 = reviewed.base_sha256
        attempt.verification.candidate_sha256 = reviewed.candidate_sha256
        review = sample.review.outcomes[0]
        review.patch_sha256 = patch_digest(reviewed)
        review.candidate_sha256 = reviewed.candidate_sha256
        art = build_approval_artifact(sample, pub.REPO, 7)
        self.scan = art.scan_id
        info = dict(scan_id=art.scan_id, trace_id=art.trace_id, status="approved")
        approval = dict(**info, artifact=art.model_dump(mode="json"), artifact_digest=art.artifact_digest,
                        action="approve", actor="Harsh-9110", event_id="event", pr_number=7,
                        head_sha=self.head, repository=pub.REPO)
        self.job = dict(**info, report=dict(**info, approval=approval, head_sha=self.head),
                        request=dict(repository=pub.REPO, pr_number=7, head_sha=self.head))
        self.ref = "refs/heads/appsec/fix-" + self.scan

    def run_publisher(self, confirm="PUSH", stale=False, preview=False):
        source = {"id": 1458275184}

        def send(request):
            if request.url.host == "api.github.com":
                self.assertNotIn("Authorization", request.headers)
                return httpx.Response(200, json={
                    "state": "open", "base": {"repo": source},
                    "head": {"ref": "feature", "sha": "0"*40 if stale else self.head, "repo": source},
                })
            return httpx.Response(200, json=self.job)

        with (
            patch.object(pub, "REMOTE", str(self.root)), patch.object(pub, "ROOT", self.root),
            patch("builtins.input", return_value=confirm), patch("builtins.print"),
            httpx.Client(transport=httpx.MockTransport(send)) as client,
        ):
            pub.publish(client, {"Authorization": "Bearer sample"}, self.scan, not preview)

    def test_approved_bytes_are_pushed_once_to_a_new_branch(self):
        self.run_publisher()
        self.assertEqual(pub.git(self.root, "rev-parse", "main").decode().strip(), self.head)
        fixed = pub.git(self.root, "show", self.ref + ":" + self.path)
        self.assertIn(b"ast.literal_eval(value)", fixed)
        with self.assertRaises(pub.Blocked):
            self.run_publisher()

    def test_cancel_preview_and_stale_head_do_not_publish(self):
        self.run_publisher(confirm="")
        self.run_publisher(preview=True)
        with self.assertRaises(pub.Blocked):
            self.run_publisher(stale=True)
        self.assertFalse(pub.git(self.root, "for-each-ref", self.ref))

    def test_tampering_and_pending_approvals_block_publication(self):
        job = copy.deepcopy(self.job)
        job["status"] = "awaiting_approval"
        with self.assertRaises(pub.Blocked):
            pub.approved(job, self.scan)
        self.job["report"]["approval"]["artifact"]["patches"][0]["patch"]["diff"] = "changed"
        with self.assertRaises(ApprovalError):
            pub.approved(self.job, self.scan)
