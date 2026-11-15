"""Trusted knowledge records and the retrieval boundary."""

from typing import Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator


class KnowledgeError(RuntimeError):
    """A sanitized failure; raw storage errors and document contents stay private."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(f"Knowledge service unavailable ({code})")


class KnowledgeChunk(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,80}$")
    title: str = Field(min_length=3, max_length=300)
    source_url: str = Field(max_length=1000)
    text: str = Field(min_length=20, max_length=10000)
    cwe: list[str] = Field(default_factory=list, max_length=30)
    owasp: list[str] = Field(default_factory=list, max_length=10)
    score: float | None = Field(default=None, ge=-1, le=1)

    @field_validator("source_url")
    @classmethod
    def approved_source(cls, value: str) -> str:
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or parsed.hostname not in {"top10.owasp.org", "cwe.mitre.org"}
                or parsed.username or parsed.password or parsed.port is not None
                or parsed.query or parsed.fragment):
            raise ValueError("knowledge source must be an approved official HTTPS URL")
        return value


class KnowledgeRetriever(Protocol):
    def retrieve(
        self, query: str, *, cwes: list[str], limit: int = 4,
    ) -> list[KnowledgeChunk]:
        """Retrieve bounded trusted reference notes; never fetch repository URLs."""
        ...
