"""Real Chroma persistence/retrieval smoke test; no model or document download."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

from app.rag.index import ChromaKnowledgeIndex


@unittest.skipUnless(importlib.util.find_spec("chromadb"), "Install the [ai] extra for real Chroma integration")
class ChromaIntegrationTests(unittest.TestCase):
    def test_real_chroma_persists_and_retrieves_precomputed_notes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "chroma"
            built = ChromaKnowledgeIndex(path).build()
            self.assertTrue(built.ready)
            reopened = ChromaKnowledgeIndex(path)
            result = reopened.retrieve("SQL statement user input parameterization", cwes=["CWE-89"])
            self.assertEqual(result[0].id, "cwe-89")
            self.assertEqual(reopened.status().corpus_sha256, built.corpus_sha256)
            self.assertTrue((path / "chroma.sqlite3").exists())


if __name__ == "__main__":
    unittest.main()
