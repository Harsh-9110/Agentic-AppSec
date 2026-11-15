"""Durable approval, immutable evidence, and identity tests with real SQLite."""

import copy
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

from pydantic import SecretStr, ValidationError

from app.agents.reviewer import patch_digest
from app.approvals.artifacts import (
    artifact_digest,
    build_approval_artifact,
    canonical_artifact_json,
    load_approval_artifact,
)
from app.approvals.auth import parse_approval_comment, resolve_api_actor
from app.approvals.store import ApprovalError, ApprovalStore
from app.schemas.approval import ApprovalCommand
from app.schemas.fixes import (
    FixAttempt,
    FixOutcome,
    FixReport,
    PatchProposal,
    ValidatedPatch,
    VerificationResult,
)
from app.schemas.review import ReviewDecision, ReviewOutcome, ReviewReport
from app.schemas.scanning import Finding, ScannerResult, ScanReport
from app.schemas.triage import TriageDecision, TriageOutcome, TriageReport, Verdict


def reviewed_report(scan_id: str | None = None) -> ScanReport:
    scan_id = scan_id or str(uuid4())
    trace_id = "trace-approval-test"
    proposal = PatchProposal(
        target_file="example.py", original_sha256="a" * 64,
        edits=[{"old_text": "return eval(value)", "new_text": "return int(value)"}],
        test_language="python_unittest", test_code="reviewed test artifact",
        explanation="Parse numeric values without executing arbitrary expressions.",
    )
    patch = ValidatedPatch(
        proposal=proposal, diff=(
            "--- a/example.py\n+++ b/example.py\n-return eval(value)\n+return int(value)\n"
        ),
        base_sha256="a" * 64, candidate_sha256="b" * 64, changed_lines=2,
    )
    verification = VerificationResult.model_validate({
        "status": "verified", "base_sha256": "a" * 64, "candidate_sha256": "b" * 64,
        "baseline": {"status": "failed", "exit_code": 1, "tests_run": 2,
                     "failures": 1, "errors": 0, "skipped": 0, "duration_ms": 12.0},
        "candidate": {"status": "passed", "exit_code": 0, "tests_run": 2,
                      "failures": 0, "errors": 0, "skipped": 0, "duration_ms": 15.0},
        "rescan": {"status": "completed", "findings": [], "scanner_statuses": {
            "semgrep": "completed", "bandit": "completed", "trivy": "skipped",
        }}, "duration_ms": 30.0,
    })
    finding = Finding(
        id="finding", scanner="semgrep", file="example.py", line=2, rule_id="eval",
        severity="high", message="Dynamic execution requires validation.", snippet="eval(value)",
    )
    return ScanReport(
        scan_id=scan_id, trace_id=trace_id, head_sha="c" * 40, changed_files=["example.py"],
        results=[ScannerResult(scanner="semgrep", status="completed", findings=[finding])],
        triage=TriageReport(trace_id=trace_id, outcomes=[TriageOutcome(
            finding_id="finding", status="completed", decision=TriageDecision(
                verdict=Verdict.true_positive, confidence=0.99,
                reasoning="The exposed expression reaches dynamic code execution.",
            ),
        )]),
        fixes=FixReport(trace_id=trace_id, outcomes=[FixOutcome(
            finding_id="finding", status="verified", attempts=[FixAttempt(
                number=1, proposal=proposal, patch=patch, verification=verification,
            )],
        )]),
        review=ReviewReport(trace_id=trace_id, outcomes=[ReviewOutcome(
            finding_id="finding", status="accepted", patch_sha256=patch_digest(patch),
            candidate_sha256="b" * 64, decision=ReviewDecision(
                verdict="approve", confidence=0.99,
                reasoning="The repair removes dynamic execution and preserves numeric behavior.",
                unrelated_behavior_changed=False, new_dependencies=False, secrets_added=False,
                tests_sufficient=True, evidence_ids=["reviewed-patch"],
            ),
        )]),
    )


class ApprovalArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        self.report = reviewed_report()

    def test_artifact_binds_complete_reviewed_patch_and_test(self) -> None:
        artifact = build_approval_artifact(self.report, "Example/Demo", 7)
        self.assertEqual(artifact.repository, "example/demo")
        self.assertEqual(artifact.head_sha, "c" * 40)
        self.assertEqual(artifact.patches[0]["patch_digest"], patch_digest(
            self.report.fixes.outcomes[0].attempts[0].patch,
        ))
        self.assertEqual(load_approval_artifact(artifact), artifact)

    def test_duration_changes_do_not_change_approval_identity(self) -> None:
        original = build_approval_artifact(self.report, "example/demo", 7)
        self.report.fixes.outcomes[0].attempts[0].verification.duration_ms = 999.0
        self.report.fixes.outcomes[0].attempts[0].verification.baseline.duration_ms = 333.0
        revised = build_approval_artifact(self.report, "example/demo", 7)
        self.assertEqual(original.artifact_digest, revised.artifact_digest)

    def test_tampering_with_patch_test_or_review_breaks_digest(self) -> None:
        original = build_approval_artifact(self.report, "example/demo", 7).model_dump(mode="json")
        for mutate in [
            lambda data: data["patches"][0]["patch"]["proposal"].update(test_code="forged"),
            lambda data: data["patches"][0]["patch"].update(diff="forged"),
            lambda data: data["patches"][0]["review"]["decision"].update(
                reasoning="forged reasoning",
            ),
            lambda data: data.update(head_sha="d" * 40),
        ]:
            data = copy.deepcopy(original)
            mutate(data)
            with self.assertRaises(ApprovalError) as caught:
                load_approval_artifact(data)
            self.assertEqual(caught.exception.code, "artifact_digest_mismatch")

    def test_rehashing_an_unbound_patch_does_not_bypass_inner_evidence(self) -> None:
        data = build_approval_artifact(self.report, "example/demo", 7).model_dump(mode="json")
        data["patches"][0]["patch"]["diff"] = "altered patch"
        data["artifact_digest"] = artifact_digest({
            key: value for key, value in data.items() if key != "artifact_digest"
        })
        with self.assertRaisesRegex(ApprovalError, "artifact_invalid"):
            load_approval_artifact(data)

    def test_missing_review_partial_or_incomplete_reports_are_not_approvable(self) -> None:
        reports = [
            self.report.model_copy(update={"review": None}),
            self.report.model_copy(update={"head_sha": None}),
            self.report.model_copy(update={"excluded_files": ["other.go"]}),
            self.report.model_copy(update={"fixes": None}),
            self.report.model_copy(update={"triage": None}),
        ]
        for report in reports:
            with self.subTest(report=report.status), self.assertRaises(ApprovalError):
                build_approval_artifact(report, "example/demo", 7)

    def test_unknown_fields_duplicate_json_keys_nonfinite_and_oversize_are_rejected(self) -> None:
        data = build_approval_artifact(self.report, "example/demo", 7).model_dump(mode="json")
        for bad in [{**data, "extra": True}, {**data, "summary": {"bad": float("nan")}},
                    {**data, "summary": {"large": "x" * 500001}}]:
            with self.subTest(keys=list(bad)), self.assertRaises(ApprovalError):
                load_approval_artifact(bad)
        raw = json.dumps(data).replace(
            '"policy_version":', '"policy_version":"phase4-v1","policy_version":',
        )
        with self.assertRaises(ApprovalError):
            load_approval_artifact(raw)

    def test_canonical_key_order_is_deterministic_without_dropping_data(self) -> None:
        self.assertEqual(canonical_artifact_json({"b": [1, True], "a": "♥"}),
                         canonical_artifact_json({"a": "♥", "b": [1, True]}))


class ApprovalStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.database = Path(self.temporary.name) / "approvals.sqlite3"
        self.store = ApprovalStore(self.database)
        self.artifact = build_approval_artifact(reviewed_report(), "example/demo", 7)
        self.pending = self.store.put_pending(self.artifact)
        self.command = ApprovalCommand(
            action="approve", artifact_digest=self.artifact.artifact_digest,
            head_sha=self.artifact.head_sha,
        )

    def test_pending_creation_is_idempotent_and_durable_after_restart(self) -> None:
        self.assertEqual(self.store.put_pending(self.artifact), self.pending)
        restarted = ApprovalStore(self.database)
        self.assertEqual(restarted.get(self.pending.scan_id), self.pending)
        self.assertEqual(restarted.pending_comments(), [self.pending])

    def test_record_resume_and_finalize_are_separate_durable_transitions(self) -> None:
        decision = self.store.record_decision(
            self.pending.scan_id, self.command, "alice", "event-1",
        )
        self.assertEqual(decision.status, "decision_recorded")
        self.assertTrue(decision.resume_pending)
        restarted = ApprovalStore(self.database)
        self.assertEqual(restarted.pending_resumes(), [decision])
        approved = restarted.finalize(self.pending.scan_id, self.command, "alice", "event-1")
        self.assertEqual(approved.status, "approved")
        self.assertFalse(approved.resume_pending)
        self.assertEqual(restarted.pending_resumes(), [])
        self.assertEqual(restarted.pending_comments(), [])
        self.assertEqual(restarted.finalize(
            self.pending.scan_id, self.command, "alice", "event-1",
        ), approved)

    def test_reject_command_is_recorded_then_finalized(self) -> None:
        command = self.command.model_copy(update={"action": "reject"})
        self.store.record_decision(self.pending.scan_id, command, "alice", "reject-event")
        self.assertEqual(self.store.finalize(
            self.pending.scan_id, command, "alice", "reject-event",
        ).status, "rejected")

    def test_same_event_and_terminal_same_command_are_idempotent(self) -> None:
        first = self.store.record_decision(self.pending.scan_id, self.command, "alice", "event-1")
        self.assertEqual(self.store.record_decision(
            self.pending.scan_id, self.command, "alice", "event-1",
        ), first)
        terminal = self.store.finalize(self.pending.scan_id, self.command, "alice", "event-1")
        self.assertEqual(self.store.record_decision(
            self.pending.scan_id, self.command, "alice", "event-2",
        ), terminal)

    def test_different_action_actor_and_cross_scan_event_replays_are_rejected(self) -> None:
        self.store.record_decision(self.pending.scan_id, self.command, "alice", "event-1")
        reject = self.command.model_copy(update={"action": "reject"})
        for command, actor in [(reject, "alice"), (self.command, "bob")]:
            with self.subTest(actor=actor, action=command.action), self.assertRaises(ApprovalError):
                self.store.record_decision(self.pending.scan_id, command, actor, "event-1")
        other = build_approval_artifact(reviewed_report(), "example/demo", 7)
        self.store.put_pending(other)
        command = ApprovalCommand(action="approve", artifact_digest=other.artifact_digest,
                                  head_sha=other.head_sha)
        with self.assertRaisesRegex(ApprovalError, "approval_event_replay"):
            self.store.record_decision(other.scan_id, command, "alice", "event-1")

    def test_terminal_idempotent_request_event_is_also_replay_protected(self) -> None:
        self.store.record_decision(self.pending.scan_id, self.command, "alice", "event-1")
        self.store.finalize(self.pending.scan_id, self.command, "alice", "event-1")
        self.store.record_decision(self.pending.scan_id, self.command, "alice", "event-2")
        other = build_approval_artifact(reviewed_report(), "example/demo", 7)
        self.store.put_pending(other)
        command = ApprovalCommand(action="approve", artifact_digest=other.artifact_digest,
                                  head_sha=other.head_sha)
        with self.assertRaisesRegex(ApprovalError, "approval_event_replay"):
            self.store.record_decision(other.scan_id, command, "alice", "event-2")

    def test_head_digest_and_finalize_event_must_match_persisted_decision(self) -> None:
        for command in [self.command.model_copy(update={"head_sha": "d" * 40}),
                        self.command.model_copy(update={"artifact_digest": "d" * 64})]:
            with self.subTest(command=command), self.assertRaises(ApprovalError):
                self.store.record_decision(self.pending.scan_id, command, "alice", "event")
        self.store.record_decision(self.pending.scan_id, self.command, "alice", "event-1")
        with self.assertRaises(ApprovalError):
            self.store.finalize(self.pending.scan_id, self.command, "alice", "other-event")

    def test_artifact_conflict_cannot_overwrite_pending_or_decided_state(self) -> None:
        changed = build_approval_artifact(
            reviewed_report(self.pending.scan_id), "example/demo", 8,
        )
        with self.assertRaisesRegex(ApprovalError, "artifact_conflict"):
            self.store.put_pending(changed)
        self.store.record_decision(self.pending.scan_id, self.command, "alice", "event-1")
        self.assertEqual(self.store.put_pending(self.artifact).status, "decision_recorded")

    def test_head_change_invalidates_approved_state_and_preserves_attribution(self) -> None:
        self.store.record_decision(self.pending.scan_id, self.command, "alice", "event-1")
        self.store.finalize(self.pending.scan_id, self.command, "alice", "event-1")
        self.assertEqual(self.store.invalidate_pr("EXAMPLE/DEMO", 7, "c" * 40), 0)
        self.assertEqual(self.store.invalidate_pr("example/demo", 7, "d" * 40), 1)
        stale = self.store.get(self.pending.scan_id)
        self.assertEqual(stale.status, "stale")
        self.assertEqual(
            (stale.actor, stale.action, stale.event_id), ("alice", "approve", "event-1"),
        )
        self.assertEqual(self.store.mark_stale(self.pending.scan_id).status, "stale")
        with self.assertRaisesRegex(ApprovalError, "approval_stale"):
            self.store.finalize(self.pending.scan_id, self.command, "alice", "event-1")

    def test_concurrent_opposite_decisions_have_exactly_one_winner(self) -> None:
        reject = self.command.model_copy(update={"action": "reject"})

        def decide(command, event):
            try:
                return self.store.record_decision(
                    self.pending.scan_id, command, "alice", event,
                ).action
            except ApprovalError:
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda item: decide(*item), [
                (self.command, "event-approve"), (reject, "event-reject"),
            ]))
        self.assertEqual(results.count("conflict"), 1)
        self.assertIn(self.store.get(self.pending.scan_id).action, {"approve", "reject"})

    def test_stored_artifact_tampering_is_rejected_on_read_and_decision(self) -> None:
        with sqlite3.connect(self.database) as db:
            payload = json.loads(db.execute("SELECT artifact FROM approvals").fetchone()[0])
            payload["head_sha"] = "d" * 40
            db.execute("UPDATE approvals SET artifact=?", (json.dumps(payload),))
        with self.assertRaisesRegex(ApprovalError, "artifact_digest_mismatch"):
            self.store.get(self.pending.scan_id)
        with self.assertRaises(ApprovalError):
            self.store.record_decision(self.pending.scan_id, self.command, "alice", "event")

    def test_comment_errors_are_sanitized_and_retries_stop_after_three(self) -> None:
        for number in range(1, 4):
            state = self.store.mark_comment_error(self.pending.scan_id, "github_comment_error")
            self.assertEqual(state.comment_attempts, number)
        self.assertEqual(self.store.pending_comments(), [])
        self.assertEqual(self.store.mark_comment_error(
            self.pending.scan_id, "github_comment_error",
        ).comment_attempts, 3)
        with self.assertRaises(ApprovalError):
            self.store.mark_comment_error(self.pending.scan_id, "Authorization: secret")

    def test_posted_comment_identity_is_idempotent_and_cannot_be_replaced(self) -> None:
        posted = self.store.mark_comment_posted(self.pending.scan_id, 123)
        self.assertEqual(posted.comment_status, "posted")
        self.assertEqual(self.store.mark_comment_posted(self.pending.scan_id, 123), posted)
        self.assertEqual(self.store.pending_comments(), [])
        with self.assertRaises(ApprovalError):
            self.store.mark_comment_posted(self.pending.scan_id, 456)


class ApprovalIdentityTests(unittest.TestCase):
    def test_tokens_map_to_configured_allowed_actor_not_request_body(self) -> None:
        tokens = {"alice": SecretStr("a" * 32), "bob": SecretStr("b" * 32)}
        self.assertEqual(resolve_api_actor("a" * 32, tokens, ["ALICE"]), "alice")
        self.assertIsNone(resolve_api_actor("b" * 32, tokens, ["alice"]))
        self.assertIsNone(resolve_api_actor("unknown", tokens, ["alice"]))

    def test_non_ascii_token_and_actor_are_safe_and_duplicates_fail_closed(self) -> None:
        tokens = {"árpit": SecretStr("密" * 32)}
        self.assertEqual(resolve_api_actor("密" * 32, tokens, ["ÁRPIT"]), "árpit")
        self.assertIsNone(resolve_api_actor("é", tokens, ["árpit"]))
        self.assertIsNone(resolve_api_actor("\ud800", tokens, ["árpit"]))
        duplicate = {"alice": SecretStr("a" * 32), "bob": SecretStr("a" * 32)}
        self.assertIsNone(resolve_api_actor("a" * 32, duplicate, ["alice"]))

    def test_comment_command_requires_the_entire_exact_body(self) -> None:
        scan_id, digest = str(uuid4()), "a" * 64
        body = f"/appsec approve {scan_id} {digest}"
        parsed = parse_approval_comment(body)
        self.assertEqual((parsed.scan_id, parsed.action, parsed.artifact_digest),
                         (scan_id, "approve", digest))
        for value in [" " + body, body + "\n", "```\n" + body + "\n```", body + " please",
                      body + "\n/appsec reject x y", body.replace(" ", "  ", 1),
                      body.replace("approve", "APPROVE"), body.replace(digest, digest.upper())]:
            with self.subTest(value=value):
                self.assertIsNone(parse_approval_comment(value))

    def test_command_cannot_accept_an_actor_or_unknown_instruction(self) -> None:
        with self.assertRaises(ValidationError):
            ApprovalCommand(action="approve", artifact_digest="a" * 64,
                            head_sha="c" * 40, actor="forged")


if __name__ == "__main__":
    unittest.main()
