"""Patch preparation and verification-evidence checks; generated tests never run."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from pydantic import ValidationError

from app.sandbox.patches import PatchError, apply_edits, prepare_patch
from app.schemas.fixes import (
    FixAttempt,
    FixOutcome,
    FixReport,
    PatchProposal,
    SandboxScan,
    TestRun,
    TextEdit,
    VerificationResult,
)

ORIGINAL = "def parse(value):\n    return eval(value)\n"
REPLACEMENT = "import ast\n\ndef parse(value):\n    return ast.literal_eval(value)\n"
PYTHON_TEST = (
    "import unittest\nfrom vulnerable import parse\n\n"
    "class RegressionTest(unittest.TestCase):\n"
    "    def test_expression_is_rejected(self):\n"
    "        with self.assertRaises((ValueError, SyntaxError)):\n"
    "            parse('1+2')\n"
)


def proposal_for(source: str = ORIGINAL, **changes: object) -> PatchProposal:
    data = {
        "target_file": "vulnerable.py",
        "original_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "edits": [{"old_text": source, "new_text": REPLACEMENT}],
        "test_language": "python_unittest",
        "test_code": PYTHON_TEST,
        "explanation": "Parse literal input without executing general Python expressions.",
    }
    data.update(changes)
    return PatchProposal.model_validate(data)


class PatchPreparationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "vulnerable.py").write_text(ORIGINAL)

    def reject(self, code: str, proposal: PatchProposal, target: str = "vulnerable.py") -> None:
        with self.assertRaises(PatchError) as caught:
            prepare_patch(self.root, target, proposal)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_legitimate_patch_returns_diff_hashes_without_writing_or_running(self) -> None:
        initial = sorted(path.name for path in self.root.iterdir())
        patch = prepare_patch(self.root, "vulnerable.py", proposal_for())
        self.assertIn("--- a/vulnerable.py", patch.diff)
        self.assertIn("+++ b/vulnerable.py", patch.diff)
        self.assertIn("-    return eval(value)", patch.diff)
        self.assertIn("+    return ast.literal_eval(value)", patch.diff)
        self.assertEqual(patch.base_sha256, hashlib.sha256(ORIGINAL.encode()).hexdigest())
        self.assertEqual(patch.candidate_sha256, hashlib.sha256(REPLACEMENT.encode()).hexdigest())
        self.assertEqual((self.root / "vulnerable.py").read_text(), ORIGINAL)
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), initial)

    def test_stale_baseline_hash_is_rejected(self) -> None:
        self.reject("baseline_hash_mismatch", proposal_for(original_sha256="0" * 64))

    def test_trusted_driver_candidate_import_alias_is_accepted(self) -> None:
        code = PYTHON_TEST.replace(
            "from vulnerable import parse", "from appsec_candidate import parse",
        )
        result = prepare_patch(self.root, "vulnerable.py", proposal_for(test_code=code))
        self.assertEqual(result.proposal.test_code, code)

    def test_target_cannot_switch_to_an_unrelated_file(self) -> None:
        self.reject("patch_target_mismatch", proposal_for(target_file="other.py"))

    def test_traversal_and_noncanonical_paths_are_rejected(self) -> None:
        for path in ["../vulnerable.py", "/etc/passwd", "./vulnerable.py", "a//b.py"]:
            with self.subTest(path=path):
                self.reject("unsafe_path", proposal_for(target_file=path), target=path)

    def test_symlink_file_and_parent_are_rejected(self) -> None:
        (self.root / "link.py").symlink_to(self.root / "vulnerable.py")
        (self.root / "linked").symlink_to(self.root, target_is_directory=True)
        for path in ["link.py", "linked/vulnerable.py"]:
            with self.subTest(path=path):
                self.reject("unsafe_path", proposal_for(target_file=path), target=path)

    def test_unsupported_fix_language_is_rejected(self) -> None:
        (self.root / "source.js").write_text("eval(value);\n")
        self.reject("unsupported_target", proposal_for(target_file="source.js"), target="source.js")

    def test_binary_source_is_rejected(self) -> None:
        (self.root / "vulnerable.py").write_bytes(b"pass\x00\n")
        self.reject("invalid_source", proposal_for())

    def test_test_language_must_match_source(self) -> None:
        self.reject("unsafe_test", proposal_for(test_language="java_main"))

    def test_missing_anchor_is_rejected(self) -> None:
        self.reject("edit_anchor_missing", proposal_for(edits=[{
            "old_text": "missing", "new_text": "x",
        }]))

    def test_ambiguous_anchor_is_rejected(self) -> None:
        source = "x = 1\ny = 1\n"
        (self.root / "vulnerable.py").write_text(source)
        self.reject("edit_anchor_ambiguous", proposal_for(
            source, edits=[{"old_text": "1", "new_text": "2"}],
        ))

    def test_overlapping_occurrences_of_same_anchor_are_ambiguous(self) -> None:
        proposal = proposal_for("aaa\n", edits=[{"old_text": "aa", "new_text": "b"}])
        with self.assertRaisesRegex(PatchError, "edit_anchor_ambiguous"):
            apply_edits("aaa\n", proposal)

    def test_overlapping_edit_regions_are_rejected(self) -> None:
        self.reject("overlapping_edits", proposal_for(edits=[
            {"old_text": "return eval(value)", "new_text": "return value"},
            {"old_text": "eval(value)", "new_text": "value"},
        ]))

    def test_edits_do_not_match_text_created_by_an_earlier_edit(self) -> None:
        self.reject("edit_anchor_missing", proposal_for(edits=[
            {"old_text": "eval(value)", "new_text": "intermediate(value)"},
            {"old_text": "intermediate(value)", "new_text": "safe(value)"},
        ]))

    def test_simultaneous_edits_preserve_original_coordinate_ranges(self) -> None:
        source = "left = 1\nright = 2\n"
        proposal = proposal_for(source, edits=[
            {"old_text": "left = 1", "new_text": "left = 1000"},
            {"old_text": "right = 2", "new_text": "right = 2000"},
        ])
        self.assertEqual(apply_edits(source, proposal), "left = 1000\nright = 2000\n")

    def test_new_third_party_dependency_is_rejected(self) -> None:
        self.reject("new_dependency", proposal_for(edits=[{
            "old_text": ORIGINAL, "new_text": "import requests\n" + REPLACEMENT,
        }]))

    def test_new_relative_import_is_rejected(self) -> None:
        self.reject("new_dependency", proposal_for(edits=[{
            "old_text": ORIGINAL, "new_text": "from .hidden import run\n" + REPLACEMENT,
        }]))

    def test_candidate_syntax_error_is_rejected_without_execution(self) -> None:
        self.reject("invalid_candidate", proposal_for(edits=[{
            "old_text": ORIGINAL, "new_text": "def broken(\n",
        }]))

    def test_large_patch_is_rejected(self) -> None:
        self.reject("patch_too_large", proposal_for(edits=[{
            "old_text": ORIGINAL, "new_text": "\n".join(f"x{i} = {i}" for i in range(90)),
        }]))

    def test_large_file_cannot_have_more_than_half_its_lines_changed(self) -> None:
        source = "".join(f"x{i} = {i}\n" for i in range(50))
        original_chunk = "".join(f"x{i} = {i}\n" for i in range(15))
        replacement = "".join(f"x{i} = {i + 100}\n" for i in range(15))
        (self.root / "vulnerable.py").write_text(source)
        self.reject("patch_too_large", proposal_for(source, edits=[{
            "old_text": original_chunk, "new_text": replacement,
        }]))

    def test_obvious_new_secret_is_rejected(self) -> None:
        self.reject("possible_secret", proposal_for(edits=[{
            "old_text": ORIGINAL,
            "new_text": 'API_KEY = "AKIAABCDEFGHIJKLMNOP"\n' + REPLACEMENT,
        }]))

    def test_python_test_with_no_actual_testcase_is_rejected(self) -> None:
        self.reject("unsafe_test", proposal_for(test_code="assert True\n"))

    def test_python_test_with_no_assertion_is_rejected(self) -> None:
        code = PYTHON_TEST.replace(
            "        with self.assertRaises((ValueError, SyntaxError)):\n            parse('1+2')",
            "        parse('1+2')",
        )
        self.reject("unsafe_test", proposal_for(test_code=code))

    def test_python_test_unsafe_constructs_are_rejected(self) -> None:
        variants = [
            "import os\n" + PYTHON_TEST,
            "import sys\n" + PYTHON_TEST,
            "import subprocess\n" + PYTHON_TEST,
            "import pathlib\n" + PYTHON_TEST,
            PYTHON_TEST.replace("parse('1+2')", "eval('1+2')"),
            PYTHON_TEST.replace("parse('1+2')", "open('source.py', 'w')"),
            PYTHON_TEST.replace("parse('1+2')", "self.skipTest('ignore')"),
            PYTHON_TEST.replace("    def test_", "    @unittest.skip('ignore')\n    def test_"),
            PYTHON_TEST + "\nunittest.TestCase = object\n",
            PYTHON_TEST + "\ndef run(self, result):\n    pass\n",
            PYTHON_TEST + "\nvalue = parse.__globals__\n",
        ]
        for code in variants:
            with self.subTest(code=code):
                self.reject("unsafe_test", proposal_for(test_code=code))

    def test_java_standard_library_fix_and_behavioral_test_are_accepted(self) -> None:
        source = "public class Vulnerable { public static int value() { return 1; } }\n"
        (self.root / "Vulnerable.java").write_text(source)
        java_test = (
            "public class AppSecRegressionTest {\n"
            "  public static void main(String[] args) {\n"
            "    if (Vulnerable.value() != 2) throw new AssertionError(\"wrong result\");\n"
            "  }\n}\n"
        )
        proposal = proposal_for(
            source, target_file="Vulnerable.java", test_language="java_main", test_code=java_test,
            edits=[{"old_text": "return 1;", "new_text": "return 2;"}],
        )
        self.assertEqual(prepare_patch(self.root, "Vulnerable.java", proposal).changed_lines, 2)
        self.reject_java_test(source, java_test.replace("throw new AssertionError", "System.exit"))
        self.reject_java_test(source, java_test.replace("AppSecRegressionTest", "OtherClass"))

    def reject_java_test(self, source: str, code: str) -> None:
        proposal = proposal_for(
            source, target_file="Vulnerable.java", test_language="java_main", test_code=code,
            edits=[{"old_text": "return 1;", "new_text": "return 2;"}],
        )
        self.reject("unsafe_test", proposal, target="Vulnerable.java")


class FixEvidenceSchemaTests(unittest.TestCase):
    def verification_data(self) -> dict:
        return {
            "status": "verified", "base_sha256": "a" * 64, "candidate_sha256": "b" * 64,
            "baseline": {"status": "failed", "exit_code": 1, "tests_run": 2,
                         "failures": 1, "errors": 0, "skipped": 0},
            "candidate": {"status": "passed", "exit_code": 0, "tests_run": 2,
                          "failures": 0, "errors": 0, "skipped": 0},
            "rescan": {"status": "completed", "findings": [], "scanner_statuses": {
                "semgrep": "completed", "bandit": "completed", "trivy": "skipped",
            }},
        }

    def test_verified_requires_failing_passing_and_clean_scan_evidence(self) -> None:
        result = VerificationResult.model_validate(self.verification_data())
        self.assertEqual(result.status, "verified")
        for field in ["baseline", "candidate", "rescan", "base_sha256", "candidate_sha256"]:
            with self.subTest(field=field):
                data = self.verification_data()
                del data[field]
                with self.assertRaises(ValidationError):
                    VerificationResult.model_validate(data)

    def test_empty_allskipped_or_partial_scan_never_verifies(self) -> None:
        for statuses in [{}, {"semgrep": "skipped", "bandit": "skipped", "trivy": "skipped"},
                         {"semgrep": "completed", "bandit": "error", "trivy": "skipped"}]:
            with self.subTest(statuses=statuses):
                data = self.verification_data()
                data["rescan"]["scanner_statuses"] = statuses
                with self.assertRaises(ValidationError):
                    VerificationResult.model_validate(data)

    def test_baseline_error_exit_or_skipped_tests_cannot_prove_fix(self) -> None:
        for changes in [{"exit_code": 2}, {"failures": 0}, {"errors": 1}, {"skipped": 1}]:
            with self.subTest(changes=changes):
                data = self.verification_data()
                data["baseline"].update(changes)
                with self.assertRaises(ValidationError):
                    VerificationResult.model_validate(data)

    def test_same_candidate_and_baseline_test_count_is_required(self) -> None:
        data = self.verification_data()
        data["candidate"]["tests_run"] = 1
        with self.assertRaises(ValidationError):
            VerificationResult.model_validate(data)

    def test_counts_are_strict_and_durations_finite(self) -> None:
        for changes in [{"tests_run": True}, {"tests_run": -1}, {"duration_ms": float("nan")},
                        {"duration_ms": float("inf")}, {"failures": 3}]:
            with self.subTest(changes=changes):
                data = self.verification_data()["baseline"]
                data.update(changes)
                with self.assertRaises(ValidationError):
                    TestRun.model_validate(data)

    def test_unsafe_proposal_shapes_are_rejected(self) -> None:
        for changes in [{"extra": "instructions"}, {"original_sha256": "INVALID"},
                        {"test_code": "x" * 20001}, {"explanation": " " * 20},
                        {"edits": []}, {"test_language": "bash"}]:
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                proposal_for(**changes)
        for edit in [{"old_text": " ", "new_text": "a"},
                     {"old_text": "a", "new_text": "a"},
                     {"old_text": "a", "new_text": "\x00"}]:
            with self.subTest(edit=edit), self.assertRaises(ValidationError):
                TextEdit.model_validate(edit)

    def test_verified_outcome_cannot_be_forged_without_patch_evidence(self) -> None:
        with self.assertRaises(ValidationError):
            FixOutcome(finding_id="finding", status="verified", attempts=[])
        with self.assertRaises(ValidationError):
            FixAttempt(number=1, verification=VerificationResult.model_validate(
                self.verification_data(),
            ))

    def test_reports_preserve_unresolved_status_and_unique_ids(self) -> None:
        unresolved = FixOutcome(finding_id="finding", status="manual_review")
        report = FixReport(trace_id="trace", outcomes=[unresolved])
        self.assertEqual(report.status, "partial")
        self.assertEqual(report.verified_finding_ids, [])
        self.assertEqual(FixReport.model_validate(report.storage_dict()), report)
        with self.assertRaises(ValidationError):
            FixReport(trace_id="trace", outcomes=[unresolved], unprocessed_finding_ids=["finding"])

    def test_duplicate_or_out_of_order_attempts_are_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            FixOutcome(finding_id="finding", status="failed", attempts=[FixAttempt(number=2)])

    def test_scan_schema_rejects_extra_fields(self) -> None:
        with self.assertRaises(ValidationError):
            SandboxScan(status="completed", findings=[], scanner_statuses={}, approved=True)


if __name__ == "__main__":
    unittest.main()
