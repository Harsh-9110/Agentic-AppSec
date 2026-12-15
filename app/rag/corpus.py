"""Load bounded, deployment-owned reference notes and reproducible vectors."""

import hashlib
import json
import math
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.rag.embeddings import DIMENSIONS, ENCODER_ID, embed_text
from app.rag.models import KnowledgeChunk, KnowledgeError

DATA_DIR = Path(__file__).with_name("data")
CORPUS_PATH = DATA_DIR / "corpus.json"
MANIFEST_PATH = DATA_DIR / "manifest.json"
EMBEDDINGS_PATH = DATA_DIR / "embeddings.json"


class Corpus(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str = Field(min_length=3, max_length=100)
    description: str = Field(min_length=10, max_length=1000)
    documents: list[KnowledgeChunk] = Field(min_length=1, max_length=200)


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def document_dict(document: KnowledgeChunk) -> dict[str, Any]:
    return document.model_dump(mode="json", exclude={"score"})


def document_digest(document: KnowledgeChunk) -> str:
    return hashlib.sha256(canonical(document_dict(document))).hexdigest()


def corpus_digest(corpus: Corpus) -> str:
    return hashlib.sha256(canonical({
        "version": corpus.version, "description": corpus.description,
        "documents": [document_dict(document) for document in corpus.documents],
    })).hexdigest()


def embedding_text(document: KnowledgeChunk) -> str:
    return "\n".join([document.title, " ".join(document.cwe),
                      " ".join(document.owasp), document.text])


def _read_json(path: Path, maximum: int = 5_000_000) -> Any:
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > maximum:
            raise KnowledgeError("invalid_corpus_file")
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise KnowledgeError("invalid_corpus_file") from None


def load_corpus(
    path: Path = CORPUS_PATH, manifest_path: Path | None = MANIFEST_PATH,
) -> Corpus:
    try:
        corpus = Corpus.model_validate(_read_json(path))
        ids = [document.id for document in corpus.documents]
        if len(ids) != len(set(ids)):
            raise KnowledgeError("duplicate_document_id")
        for document in corpus.documents:
            if len(document.text.split()) > 100 or document.score is not None:
                raise KnowledgeError("invalid_curated_document")
        if manifest_path is not None:
            expected = create_manifest(corpus)
            if _read_json(manifest_path) != expected:
                raise KnowledgeError("corpus_manifest_mismatch")
        return corpus
    except (ValueError, TypeError):
        raise KnowledgeError("invalid_corpus_schema") from None


def create_manifest(corpus: Corpus) -> dict[str, Any]:
    return {
        "schema_version": 1, "corpus_version": corpus.version,
        "corpus_sha256": corpus_digest(corpus), "document_count": len(corpus.documents),
        "documents": {document.id: document_digest(document) for document in corpus.documents},
    }


def prepare_embeddings(corpus: Corpus) -> dict[str, Any]:
    return {
        "schema_version": 1, "corpus_sha256": corpus_digest(corpus),
        "encoder": ENCODER_ID, "dimensions": DIMENSIONS,
        "records": [{"id": document.id, "document_sha256": document_digest(document),
                     "embedding": embed_text(embedding_text(document))}
                    for document in corpus.documents],
    }


def load_embeddings(corpus: Corpus, path: Path = EMBEDDINGS_PATH) -> dict[str, list[float]]:
    artifact = _read_json(path)
    if not isinstance(artifact, dict) or set(artifact) != {
        "schema_version", "corpus_sha256", "encoder", "dimensions", "records",
    }:
        raise KnowledgeError("invalid_embedding_artifact")
    if (artifact["schema_version"] != 1 or artifact["corpus_sha256"] != corpus_digest(corpus)
            or artifact["encoder"] != ENCODER_ID or artifact["dimensions"] != DIMENSIONS):
        raise KnowledgeError("embedding_fingerprint_mismatch")
    records = artifact["records"]
    if not isinstance(records, list) or len(records) != len(corpus.documents):
        raise KnowledgeError("invalid_embedding_records")
    expected = {document.id: document for document in corpus.documents}
    vectors: dict[str, list[float]] = {}
    for record in records:
        if not isinstance(record, dict) or set(record) != {"id", "document_sha256", "embedding"}:
            raise KnowledgeError("invalid_embedding_record")
        identity = record["id"]
        if not isinstance(identity, str) or identity not in expected or identity in vectors:
            raise KnowledgeError("invalid_embedding_record")
        document = expected[identity]
        vector = record["embedding"]
        if (record["document_sha256"] != document_digest(document)
                or not isinstance(vector, list) or len(vector) != DIMENSIONS
                or any(isinstance(value, bool) or not isinstance(value, (int, float))
                       or not math.isfinite(value) for value in vector)):
            raise KnowledgeError("invalid_embedding_record")
        # Recompute during index initialization, not on each model call. A valid
        # checksum alone must not allow arbitrary prepared vectors into storage.
        actual = embed_text(embedding_text(document))
        if any(abs(float(value) - wanted) > 1e-12 for value, wanted in zip(vector, actual, strict=False)):
            raise KnowledgeError("embedding_content_mismatch")
        vectors[identity] = [float(value) for value in vector]
    return vectors


def write_prepared_artifacts(
    corpus_path: Path = CORPUS_PATH, output: Path = EMBEDDINGS_PATH,
    manifest_path: Path = MANIFEST_PATH,
) -> dict[str, Any]:
    corpus = load_corpus(corpus_path, manifest_path=None)
    manifest = create_manifest(corpus)
    output.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    output.write_text(json.dumps(prepare_embeddings(corpus), indent=2) + "\n")
    return manifest

