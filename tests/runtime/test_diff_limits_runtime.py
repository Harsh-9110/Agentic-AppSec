"""Diff resource policy checks parse data without executing the proposed source."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.sandbox.patches import PatchError, prepare_patch
from app.schemas.fixes import PatchProposal


class DiffLimitTests(unittest.TestCase):
    def test_repetitive_many_line_input_rejected_before_diff_algorithm(self):
        source = "# repeated\n" * 2001 + "value = 1\n"
        proposal = PatchProposal(
            target_file="example.py", original_sha256=hashlib.sha256(source.encode()).hexdigest(),
            edits=[{"old_text": "value = 1", "new_text": "value = 2"}],
            test_language="python_unittest",
            test_code="import unittest\nclass T(unittest.TestCase):\n def test_value(self):\n  self.assertTrue(True)\n",
            explanation="A bounded synthetic proposal used only to check source line limits.",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "example.py").write_text(source)
            with patch("app.sandbox.patches.difflib.SequenceMatcher") as matcher:
                with self.assertRaises(PatchError) as caught:
                    prepare_patch(root, "example.py", proposal)
                self.assertEqual(caught.exception.code, "source_line_limit")
                matcher.assert_not_called()


if __name__ == "__main__":
    unittest.main()
