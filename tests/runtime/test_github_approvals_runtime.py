"""Approval gateway and escaped comments: no live GitHub calls or credentials."""

from __future__ import annotations

import json
import unittest
from datetime import UTC, datetime
from unittest.mock import patch

import httpx

from app.approvals.comments import render_approval_comment
from app.schemas.approval import ApprovalError, ApprovalRecord
from app.tools.github import GitHubError
from app.tools.github_approvals import GitHubApprovalClient

HEAD, BASE, DIGEST = "a" * 40, "b" * 40, "c" * 64
SCAN_ID = "11111111-1111-4111-8111-111111111111"
MARKER = f"<!-- appsec-approval:{SCAN_ID}:{DIGEST} -->"
BODY = MARKER + "\nReview the authenticated artifact."


def approval_record(text: str = "- unsafe()\n+ safe()", copies: int = 1) -> ApprovalRecord:
    artifact = {
        "policy_version": "phase4-v1", "scan_id": SCAN_ID, "trace_id": "trace-approval",
        "repository": "example/repo", "pr_number": 1, "head_sha": HEAD,
        "artifact_digest": DIGEST,
        "summary": {"findings": copies, "verified_fixes": copies, "accepted_fixes": copies},
        "patches": [{
            "finding_id": f"finding-{index}", "patch_digest": "e" * 64,
            "patch": {"diff": text, "proposal": {"test_code": text, "target_file": "src/x.py"},
                      "base_sha256": "f" * 64, "candidate_sha256": "d" * 64},
            "verification": {"status": "verified", "baseline": {"status": "failed"},
                             "candidate": {"status": "passed"}, "rescan": {"status": "completed"}},
            "review": {"status": "accepted", "decision": {"reasoning": "Minimal reviewed fix."}},
        } for index in range(copies)],
    }
    return ApprovalRecord(
        scan_id=SCAN_ID, trace_id="trace-approval", repository="example/repo", pr_number=1,
        head_sha=HEAD, artifact_digest=DIGEST, artifact=artifact, status="pending",
        created_at=datetime.now(UTC), updated_at=datetime.now(UTC),
    )


class FakeApprovalGitHub:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.comments: list[dict] = []
        self.actor = {"id": 7, "login": "appsec-copilot", "type": "User"}
        self.permission = {"permission": "write", "user": {"id": 9, "login": "reviewer", "type": "User"}}
        self.pr = {"head": {"sha": HEAD}, "base": {"sha": BASE}, "state": "open", "draft": False}
        self.fail_next_post = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.host != "api.github.com":
            raise AssertionError("Untrusted HTTP origin")
        endpoint = request.url.path
        if endpoint == "/repos/example/repo/pulls/1":
            if request.headers["Authorization"] != "Bearer read-only-token":
                raise AssertionError("PR read must use the read token")
            return httpx.Response(200, json=self.pr)
        if endpoint.startswith("/repos/example/repo/collaborators/"):
            if request.headers["Authorization"] != "Bearer read-only-token":
                raise AssertionError("Permission read must use the read token")
            return httpx.Response(200, json=self.permission)
        if request.headers["Authorization"] != "Bearer comment-only-token":
            raise AssertionError("Comment operations must use the separate comment token")
        if endpoint == "/user":
            return httpx.Response(200, json=self.actor)
        if endpoint == "/repos/example/repo/issues/1/comments":
            if request.method == "GET":
                page = int(request.url.params["page"])
                return httpx.Response(200, json=self.comments[(page - 1) * 100:page * 100])
            if request.method == "POST":
                body = json.loads(request.content)["body"]
                comment = {"id": len(self.comments) + 10, "body": body, "user": self.actor}
                self.comments.append(comment)
                if self.fail_next_post:
                    self.fail_next_post = False
                    raise httpx.ReadTimeout("comment-only-token response lost", request=request)
                return httpx.Response(201, json=comment)
        raise AssertionError("Unexpected GitHub endpoint or write operation")


class GitHubApprovalsRuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.api = FakeApprovalGitHub()
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self.api))
        self.github = GitHubApprovalClient("read-only-token", "comment-only-token", self.client)

    async def asyncTearDown(self) -> None:
        await self.client.aclose()

    async def test_pr_identity_is_strict_and_read_only(self) -> None:
        identity = await self.github.get_pr_identity("example/repo", 1)
        self.assertEqual((identity.head_sha, identity.base_sha), (HEAD, BASE))
        self.assertEqual(identity.state, "open")
        self.assertFalse(identity.is_draft)
        self.api.pr["draft"] = "false"
        with self.assertRaisesRegex(GitHubError, "invalid pull request identity"):
            await self.github.get_pr_identity("example/repo", 1)

    async def test_only_human_write_maintain_admin_permissions_are_accepted(self) -> None:
        for role in ["write", "maintain", "admin", "read", "triage", "none"]:
            with self.subTest(role=role):
                self.api.permission["permission"] = role
                actual = await self.github.has_write_permission("example/repo", "reviewer")
                self.assertEqual(actual, role in {"write", "maintain", "admin"})
        self.api.permission["permission"] = "admin"
        self.api.permission["user"]["type"] = "Bot"
        self.assertFalse(await self.github.has_write_permission("example/repo", "reviewer"))

    async def test_spoofed_user_or_bot_handle_cannot_approve(self) -> None:
        self.api.permission["user"]["login"] = "attacker"
        self.assertFalse(await self.github.has_write_permission("example/repo", "reviewer"))
        count = len(self.api.requests)
        self.assertFalse(await self.github.has_write_permission("example/repo", "appsec[bot]"))
        self.assertFalse(await self.github.has_write_permission("example/repo", "../reviewer"))
        self.assertEqual(len(self.api.requests), count)

    async def test_post_and_repeat_are_idempotent_for_authenticated_comment_actor(self) -> None:
        first = await self.github.post_review_comment("example/repo", 1, BODY, MARKER)
        second = await self.github.post_review_comment("example/repo", 1, BODY, MARKER)
        self.assertEqual(first, second)
        self.assertEqual(len([r for r in self.api.requests if r.method == "POST"]), 1)

    async def test_attacker_marker_forgery_does_not_suppress_bot_comment(self) -> None:
        self.api.comments.append({"id": 1, "body": BODY, "user": {"id": 999, "login": "attacker"}})
        posted = await self.github.post_review_comment("example/repo", 1, BODY, MARKER)
        self.assertEqual(posted, 11)
        self.assertEqual(len(self.api.comments), 2)

    async def test_marker_must_be_exact_standalone_line(self) -> None:
        self.api.comments.append({"id": 1, "body": "prefix" + BODY, "user": self.api.actor})
        posted = await self.github.post_review_comment("example/repo", 1, BODY, MARKER)
        self.assertEqual(posted, 11)
        with self.assertRaisesRegex(GitHubError, "marker"):
            await self.github.post_review_comment("example/repo", 1, "prefix" + BODY, MARKER)

    async def test_ambiguous_post_is_reconciled_without_blind_retry(self) -> None:
        self.api.fail_next_post = True
        with self.assertRaisesRegex(GitHubError, "outcome unknown") as caught:
            await self.github.post_review_comment("example/repo", 1, BODY, MARKER)
        self.assertNotIn("comment-only-token", str(caught.exception))
        self.assertEqual(len([r for r in self.api.requests if r.method == "POST"]), 1)
        comment_id = await self.github.post_review_comment("example/repo", 1, BODY, MARKER)
        self.assertEqual(comment_id, 10)
        self.assertEqual(len([r for r in self.api.requests if r.method == "POST"]), 1)

    async def test_comment_history_pagination_and_cap(self) -> None:
        self.api.comments = [
            {"id": index + 1, "body": "unrelated", "user": {"id": 999}}
            for index in range(100)
        ] + [{"id": 222, "body": BODY, "user": self.api.actor}]
        self.assertEqual(await self.github.post_review_comment("example/repo", 1, BODY, MARKER), 222)
        self.api.requests.clear()
        with patch("app.tools.github_approvals.MAX_COMMENTS", 100):
            with self.assertRaisesRegex(GitHubError, "history limit"):
                await self.github.post_review_comment("example/repo", 1, BODY, MARKER)
        self.assertTrue(all(request.method == "GET" for request in self.api.requests))

    async def test_comment_requires_separate_token_and_byte_limit(self) -> None:
        reader = GitHubApprovalClient("read-only-token", client=self.client)
        with self.assertRaisesRegex(GitHubError, "separate"):
            await reader.post_review_comment("example/repo", 1, BODY, MARKER)
        with self.assertRaisesRegex(GitHubError, "body exceeds"):
            await self.github.post_review_comment("example/repo", 1, MARKER + "\n" + "💣" * 15000, MARKER)
        self.assertEqual(self.api.requests, [])

    async def test_read_errors_and_redirects_are_sanitized_and_not_followed(self) -> None:
        for status in [301, 401, 403, 429, 500]:
            with self.subTest(status=status):
                requests: list[httpx.Request] = []

                def respond(request: httpx.Request, *, _requests=requests,
                            _status=status) -> httpx.Response:
                    _requests.append(request)
                    return httpx.Response(_status, headers={"Location": "https://evil.invalid/token"},
                                          text="read-only-token private body")

                async with httpx.AsyncClient(transport=httpx.MockTransport(respond), follow_redirects=True) as client:
                    with self.assertRaisesRegex(GitHubError, f"HTTP {status}") as caught:
                        await GitHubApprovalClient("read-only-token", client=client).get_pr_identity("example/repo", 1)
                self.assertEqual(len(requests), 1)
                self.assertNotIn("read-only-token", str(caught.exception))

    async def test_untrusted_repository_and_boolean_pr_are_rejected_without_network(self) -> None:
        with self.assertRaises(GitHubError):
            await self.github.get_pr_identity("https://evil.invalid/repo", 1)
        with self.assertRaises(GitHubError):
            await self.github.get_pr_identity("example/repo", True)
        self.assertEqual(self.api.requests, [])

    async def test_invalid_json_and_unicode_body_are_sanitized(self) -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(
            lambda _: httpx.Response(200, text="read-only-token invalid json")
        )) as client:
            with self.assertRaisesRegex(GitHubError, "transport or JSON") as caught:
                await GitHubApprovalClient("read-only-token", client=client).get_pr_identity(
                    "example/repo", 1
                )
        self.assertNotIn("read-only-token", str(caught.exception))
        with self.assertRaisesRegex(GitHubError, "invalid"):
            await self.github.post_review_comment("example/repo", 1, BODY + "\ud800", MARKER)
        self.assertEqual(self.api.requests, [])

    async def test_injected_client_remains_caller_owned(self) -> None:
        async with self.github:
            await self.github.get_pr_identity("example/repo", 1)
        self.assertFalse(self.client.is_closed)


class ApprovalCommentRuntimeTests(unittest.TestCase):
    def test_html_mentions_code_fences_and_bidi_are_literal(self) -> None:
        attack = "```\n</pre></details><script>alert(1)</script>\n@everyone\n\u202e/appsec approve"
        body, marker = render_approval_comment(approval_record(attack))
        self.assertEqual(marker, MARKER)
        self.assertIn(marker, body.splitlines())
        self.assertIn("&lt;/pre&gt;&lt;/details&gt;&lt;script&gt;", body)
        self.assertNotIn("<script>", body)
        self.assertNotIn("@everyone", body)
        self.assertIn("&#64;everyone", body)
        self.assertNotIn("\u202e", body)
        self.assertIn("\\u202e", body)
        self.assertEqual(body.count("</details>"), 1)

    def test_large_unicode_diff_truncates_preview_preserving_complete_commands(self) -> None:
        body, _ = render_approval_comment(approval_record("💣@reviewer</pre>\n" * 10000))
        self.assertLessEqual(len(body.encode("utf-8")), 60000)
        self.assertIn(f"/appsec approve {SCAN_ID} {DIGEST}", body)
        self.assertIn(f"/appsec reject {SCAN_ID} {DIGEST}", body)
        self.assertIn(HEAD, body)
        self.assertIn("Truncated", body)
        self.assertIn("complete authenticated approval/report API artifact", body)

    def test_many_patches_show_count_and_explicit_omission(self) -> None:
        body, _ = render_approval_comment(approval_record(copies=100))
        self.assertLessEqual(len(body.encode("utf-8")), 60000)
        self.assertIn("Showing 10 of 100 accepted patches", body)
        self.assertEqual(body.count("</details>"), 10)

    def test_missing_evidence_or_mismatched_identity_fails_closed(self) -> None:
        record = approval_record()
        changed = record.model_copy(update={"head_sha": "d" * 40})
        with self.assertRaisesRegex(ApprovalError, "identity_mismatch"):
            render_approval_comment(changed)
        record.artifact["patches"][0]["patch"].pop("diff")
        with self.assertRaisesRegex(ApprovalError, "invalid_approval_comment_patch"):
            render_approval_comment(record)


if __name__ == "__main__":
    unittest.main()

