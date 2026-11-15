"""Write a static demonstration proposal as data; never execute its source or test."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/fixer_demo"


def main() -> None:
    original = (FIXTURE / "security_target.py").read_bytes()
    finding = {
        "id": "demo-python-eval", "scanner": "semgrep", "file": "security_target.py",
        "line": 3, "rule_id": "appsec.python.eval", "cwe": ["CWE-95"],
        "severity": "high", "message": "Dynamic evaluation can execute untrusted expressions.",
        "snippet": "return eval(value)",
    }
    proposal = {
        "target_file": "security_target.py", "original_sha256": hashlib.sha256(original).hexdigest(),
        "edits": [{
            "old_text": "def parse_user_value(value):\n    return eval(value)\n",
            "new_text": "import ast\n\n\ndef parse_user_value(value):\n    return ast.literal_eval(value)\n",
        }],
        "test_language": "python_unittest",
        "test_code": (
            "import unittest\n"
            "from appsec_candidate import parse_user_value\n\n"
            "class RegressionTest(unittest.TestCase):\n"
            "    def test_rejects_expressions(self):\n"
            "        with self.assertRaises(ValueError):\n"
            "            parse_user_value('1 + 2')\n\n"
            "    def test_preserves_literal(self):\n"
            "        self.assertEqual(parse_user_value('[1, 2]'), [1, 2])\n"
        ),
        "explanation": "Parse literal data without evaluating general Python expressions; preserve lists of literal values.",
    }
    (FIXTURE / "finding.json").write_text(json.dumps(finding, indent=2) + "\n")
    (FIXTURE / "proposal.json").write_text(json.dumps(proposal, indent=2) + "\n")
    print("Wrote static finding/proposal data in tests/fixtures/fixer_demo; no code executed")


if __name__ == "__main__":
    main()
