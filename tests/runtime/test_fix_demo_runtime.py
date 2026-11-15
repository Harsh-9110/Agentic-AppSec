"""Validate the shipped demo as data; source/probe calls are never executed here."""

import unittest
from pathlib import Path

from app.sandbox.patches import prepare_patch
from app.sandbox.python_assertions import parse_python_assertions
from app.schemas.fixes import PatchProposal
from app.schemas.scanning import Finding

ROOT = Path(__file__).resolve().parents[1] / "fixtures" / "fixer_demo"


class DemoArtifactTests(unittest.TestCase):
    def test_proposal_and_test_parser_accept_the_shipped_demo(self):
        before = (ROOT / "security_target.py").read_bytes()
        finding = Finding.model_validate_json((ROOT / "finding.json").read_text())
        proposal = PatchProposal.model_validate_json((ROOT / "proposal.json").read_text())
        patch = prepare_patch(ROOT, finding.file, proposal)
        plan = parse_python_assertions(proposal.test_code)
        self.assertEqual(len(plan.tests), 2)
        self.assertEqual(plan.probe_count, 2)
        self.assertNotEqual(patch.base_sha256, patch.candidate_sha256)
        self.assertEqual((ROOT / "security_target.py").read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
