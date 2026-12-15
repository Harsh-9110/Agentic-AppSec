"""Versioned Chroma storage for pre-embedded, trusted security reference notes.

No remote model or document is fetched. Retrieval is read-only and validates the
entire small starter index before using its rankings. A corrupt or absent index
is an explicit error; this module never substitutes a fake in-memory database.
"""

import hashlib
import math
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.rag.corpus import (
    Corpus, corpus_digest, document_digest, load_corpus, load_embeddings,
)
from app.rag.embeddings import DIMENSIONS, ENCODER_ID, cosine, embed_text
from app.rag.models import KnowledgeChunk, KnowledgeError


class IndexStatus(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    collection_name: str
    corpus_sha256: str
    encoder: str
    document_count: int
    ready: bool


def _storage_client(path: Path, *, create: bool) -> Any:
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        raise KnowledgeError("invalid_index_directory")
    if not create and not path.is_dir():
        raise KnowledgeError("index_not_built")
    try:
        import chromadb
        from chromadb.config import Settings
    except ImportError:
        raise KnowledgeError("dependency_unavailable") from None
    try:
        if create:
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
        return chromadb.PersistentClient(
            path=str(path), settings=Settings(anonymized_telemetry=False),
        )
    except Exception:
        raise KnowledgeError("index_storage_error") from None


def _missing_collection(error: Exception) -> bool:
    return isinstance(error, KeyError) or type(error).__name__ in {
        "NotFoundError", "InvalidCollectionException",
    }


class ChromaKnowledgeIndex:
    def __init__(self, path: Path, client: Any | None = None):
        self.path = path
        self._client = client
        self.corpus: Corpus = load_corpus()
        self.vectors = load_embeddings(self.corpus)
        self.documents = {document.id: document for document in self.corpus.documents}
        self.fingerprint = corpus_digest(self.corpus)
        version = hashlib.sha256((self.fingerprint + ENCODER_ID).encode()).hexdigest()[:24]
        self.collection_name = "appsec-kb-v1-" + version

    def _get_client(self, *, create: bool = False) -> Any:
        if self._client is None:
            self._client = _storage_client(self.path, create=create)
        return self._client

    def _metadata(self, ready: bool) -> dict[str, str | int | bool]:
        return {
            "schema_version": 1, "corpus_sha256": self.fingerprint,
            "encoder": ENCODER_ID, "dimensions": DIMENSIONS,
            "document_count": len(self.documents), "index_ready": ready,
            "distance_metric": "cosine",
        }

    def _document_metadata(self, document: KnowledgeChunk) -> dict[str, str]:
        return {
            "title": document.title, "source_url": document.source_url,
            "document_sha256": document_digest(document),
            "corpus_sha256": self.fingerprint,
        }

    def _collection(self) -> Any:
        try:
            return self._get_client().get_collection(
                name=self.collection_name, embedding_function=None,
            )
        except KnowledgeError:
            raise
        except Exception as error:
            code = "index_not_built" if _missing_collection(error) else "index_storage_error"
            raise KnowledgeError(code) from None

    def _verify_collection(self, collection: Any, *, require_ready: bool = True) -> None:
        try:
            metadata = collection.metadata
            expected = self._metadata(require_ready)
            if not isinstance(metadata, dict) or metadata != expected:
                raise KnowledgeError("index_fingerprint_mismatch")
            if collection.count() != len(self.documents):
                raise KnowledgeError("index_incomplete")
            stored = collection.get(include=["documents", "metadatas", "embeddings"])
            if not isinstance(stored, dict):
                raise KnowledgeError("invalid_index_records")
            ids = stored.get("ids")
            texts = stored.get("documents")
            metadatas = stored.get("metadatas")
            embeddings = stored.get("embeddings")
            if (not isinstance(ids, list) or len(ids) != len(self.documents)
                    or any(not isinstance(identity, str) for identity in ids)
                    or len(set(ids)) != len(ids) or set(ids) != set(self.documents)
                    or texts is None or metadatas is None or embeddings is None
                    or len(texts) != len(ids) or len(metadatas) != len(ids)
                    or len(embeddings) != len(ids)):
                raise KnowledgeError("invalid_index_records")
            for position, identity in enumerate(ids):
                document = self.documents[identity]
                if texts[position] != document.text or metadatas[position] != self._document_metadata(document):
                    raise KnowledgeError("index_document_mismatch")
                vector = embeddings[position]
                if len(vector) != DIMENSIONS:
                    raise KnowledgeError("index_vector_mismatch")
                if any(not math.isfinite(float(value))
                       or abs(float(value) - expected) > 1e-6
                       for value, expected in zip(vector, self.vectors[identity], strict=False)):
                    raise KnowledgeError("index_vector_mismatch")
        except KnowledgeError:
            raise
        except Exception:
            raise KnowledgeError("index_storage_error") from None

    def status(self) -> IndexStatus:
        self._verify_collection(self._collection())
        return IndexStatus(
            collection_name=self.collection_name, corpus_sha256=self.fingerprint,
            encoder=ENCODER_ID, document_count=len(self.documents), ready=True,
        )

    def build(self, *, rebuild: bool = False) -> IndexStatus:
        """Administrator-only operation. Failed builds stay explicitly unready."""
        client = self._get_client(create=True)
        try:
            collection = None
            try:
                collection = client.get_collection(name=self.collection_name, embedding_function=None)
            except Exception as error:
                if not _missing_collection(error):
                    raise KnowledgeError("index_storage_error") from None
            if collection is not None and not rebuild:
                self._verify_collection(collection)
                return self.status()
            if collection is not None:
                client.delete_collection(name=self.collection_name)
            collection = client.create_collection(
                name=self.collection_name, embedding_function=None,
                metadata=self._metadata(False), configuration={"hnsw": {"space": "cosine"}},
            )
            collection.add(
                ids=list(self.documents),
                embeddings=[self.vectors[identity] for identity in self.documents],
                documents=[document.text for document in self.documents.values()],
                metadatas=[self._document_metadata(document) for document in self.documents.values()],
            )
            self._verify_collection(collection, require_ready=False)
            collection.modify(metadata=self._metadata(True))
            return self.status()
        except KnowledgeError:
            raise
        except Exception:
            raise KnowledgeError("index_storage_error") from None

    def retrieve(self, query: str, *, cwes: list[str], limit: int = 4) -> list[KnowledgeChunk]:
        if (not isinstance(query, str) or not query.strip() or len(query) > 16000
                or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 8
                or not isinstance(cwes, list) or len(cwes) > 30
                or any(not isinstance(cwe, str) or not re.fullmatch(r"CWE-\d{1,5}", cwe)
                       for cwe in cwes)):
            raise KnowledgeError("invalid_query")
        collection = self._collection()
        self._verify_collection(collection)
        query_vector = embed_text(query)
        if not any(query_vector):
            raise KnowledgeError("invalid_query")
        try:
            result = collection.query(
                query_embeddings=[query_vector],
                n_results=min(max(limit * 2, 8), len(self.documents)), include=["distances"],
            )
            rows = result.get("ids") if isinstance(result, dict) else None
            if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], list)
                    or any(not isinstance(identity, str) or identity not in self.documents
                           for identity in rows[0]) or len(set(rows[0])) != len(rows[0])):
                raise KnowledgeError("invalid_query_result")
            candidates = set(rows[0])
            requested = set(cwes)
            candidates.update(identity for identity, document in self.documents.items()
                              if requested.intersection(document.cwe))
            scores = {identity: cosine(query_vector, self.vectors[identity]) for identity in candidates}

            def order(identity: str) -> tuple[int, float, str]:
                document = self.documents[identity]
                direct = any(identity == "cwe-" + cwe[4:] for cwe in requested)
                boost = 2 if direct else int(bool(requested.intersection(document.cwe)))
                return -boost, -scores[identity], identity

            selected = sorted(candidates, key=order)[:limit]
            return [self.documents[identity].model_copy(update={"score": scores[identity]})
                    for identity in selected]
        except KnowledgeError:
            raise
        except Exception:
            raise KnowledgeError("index_storage_error") from None


def build_index(path: Path, *, client: Any | None = None, rebuild: bool = False) -> IndexStatus:
    return ChromaKnowledgeIndex(path, client=client).build(rebuild=rebuild)

