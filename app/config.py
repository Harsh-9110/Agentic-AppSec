"""Environment-only secrets and administrator-controlled limits."""

import re
from pathlib import Path

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPOSITORY_PATTERN = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="APPSEC_", extra="ignore", hide_input_in_errors=True, populate_by_name=True,
    )

    webhook_secret: SecretStr
    api_token: SecretStr
    github_token: SecretStr | None = None
    allowed_repositories: list[str] = Field(min_length=1)
    data_dir: Path = Path(".data")
    scan_timeout_seconds: int = Field(default=120, ge=1, le=600)
    scanner_concurrency: int = Field(default=3, ge=1, le=3)
    semgrep_max_memory_mb: int = Field(default=512, ge=64, le=4096)
    max_pending_jobs: int = Field(default=100, ge=1, le=10000)
    worker_poll_seconds: float = Field(default=0.25, ge=0.01, le=10)
    max_webhook_bytes: int = Field(default=1048576, ge=1024, le=25 * 1048576)
    triage_enabled: bool = False
    llm_provider: str = Field(default="anthropic", pattern=r"^(gemini|anthropic)$")
    gemini_api_key: SecretStr | None = Field(
        default=None, validation_alias=AliasChoices("GEMINI_API_KEY", "APPSEC_GEMINI_API_KEY"),
    )
    anthropic_api_key: SecretStr | None = Field(
        default=None, validation_alias=AliasChoices("ANTHROPIC_API_KEY", "APPSEC_ANTHROPIC_API_KEY"),
    )
    llm_model: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.:-]{1,128}$")
    llm_timeout_seconds: float = Field(default=45, ge=1, le=120)
    llm_max_output_tokens: int = Field(default=1200, ge=256, le=4096)
    rag_path: Path | None = None
    triage_max_findings: int = Field(default=50, ge=1, le=300)
    triage_context_lines: int = Field(default=20, ge=1, le=100)
    triage_max_context_chars: int = Field(default=16000, ge=1000, le=64000)
    triage_total_timeout_seconds: float = Field(default=180, ge=1, le=1800)
    fixes_enabled: bool = False
    fixes_max_findings: int = Field(default=3, ge=1, le=20)
    fixes_max_retries: int = Field(default=2, ge=0, le=2)
    fixes_context_lines: int = Field(default=100, ge=1, le=200)
    fixes_max_context_chars: int = Field(default=32000, ge=1000, le=64000)
    fixes_total_timeout_seconds: float = Field(default=600, ge=1, le=3600)
    fix_llm_max_output_tokens: int = Field(default=3000, ge=512, le=8192)
    sandbox_image: str = Field(
        default="agentic-appsec-sandbox:0.3.0", pattern=r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,200}$",
    )
    sandbox_timeout_seconds: int = Field(default=120, ge=10, le=300)
    sandbox_docker_host: str | None = Field(default=None, pattern=r"^unix:///[^\s,]+$")
    graph_enabled: bool = False
    reviewer_max_output_tokens: int = Field(default=1600, ge=512, le=4096)
    review_total_timeout_seconds: float = Field(default=180, ge=1, le=1800)
    approvers: list[str] = Field(default_factory=list, max_length=100)
    approval_tokens: dict[str, SecretStr] = Field(default_factory=dict, max_length=100)
    post_comments_enabled: bool = False
    github_comment_token: SecretStr | None = None
    github_trigger_token: SecretStr | None = None
    tracing_enabled: bool = False
    langfuse_public_key: SecretStr | None = None
    langfuse_secret_key: SecretStr | None = None
    langfuse_base_url: str = "https://cloud.langfuse.com"
    tracing_queue_size: int = Field(default=256, ge=1, le=4096)
    tracing_timeout_seconds: int = Field(default=2, ge=1, le=10)
    tracing_shutdown_seconds: float = Field(default=1, ge=0, le=5)

    @field_validator("langfuse_base_url")
    @classmethod
    def valid_langfuse_base_url(cls, value: str) -> str:
        from urllib.parse import urlsplit

        parsed = urlsplit(value)
        if (len(value) > 500 or any(ord(char) < 33 or ord(char) == 127 for char in value)
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or not parsed.hostname or parsed.path not in {"", "/"}
                or (parsed.scheme != "https" and not (
                    parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
                ))):
            raise ValueError("Langfuse URL must use HTTPS or loopback HTTP without credentials")
        _ = parsed.port
        return value.rstrip("/")

    @field_validator("approvers")
    @classmethod
    def valid_approvers(cls, values: list[str]) -> list[str]:
        if any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", value) for value in values):
            raise ValueError("approvers must be GitHub login names")
        return sorted({value.lower() for value in values})

    @field_validator("approval_tokens")
    @classmethod
    def valid_approval_tokens(cls, values: dict[str, SecretStr]) -> dict[str, SecretStr]:
        result = {}
        secrets = set()
        for actor, secret in values.items():
            if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", actor):
                raise ValueError("approval token identities must be GitHub logins")
            token = secret.get_secret_value()
            if len(token) < 32 or token in secrets or actor.lower() in result:
                raise ValueError("approval tokens must be distinct secrets of at least 32 characters")
            secrets.add(token)
            result[actor.lower()] = secret
        return result

    @field_validator("llm_model", mode="before")
    @classmethod
    def empty_model_is_unconfigured(cls, value: object) -> object:
        return None if value == "" else value

    @model_validator(mode="after")
    def triage_configuration(self) -> "Settings":
        if self.github_trigger_token:
            trigger = self.github_trigger_token.get_secret_value()
            other_credentials = [self.api_token, self.webhook_secret, self.github_token,
                                 self.github_comment_token, *self.approval_tokens.values()]
            if len(trigger) < 32 or any(
                secret is not None and trigger == secret.get_secret_value()
                for secret in other_credentials
            ):
                raise ValueError("GitHub trigger credential must be a distinct secret of at least 32 characters")
        if self.fixes_enabled and not self.triage_enabled:
            raise ValueError("APPSEC_TRIAGE_ENABLED must be true when fixes are enabled")
        if self.triage_enabled:
            key = self.gemini_api_key if self.llm_provider == "gemini" else self.anthropic_api_key
            if not key or not key.get_secret_value().strip():
                raise ValueError(f"{self.llm_provider.upper()}_API_KEY is required when triage is enabled")
            if not self.llm_model:
                raise ValueError("APPSEC_LLM_MODEL is required when triage is enabled")
        if self.graph_enabled and self.fixes_enabled:
            if not self.approvers:
                raise ValueError("APPSEC_APPROVERS is required for the approval workflow")
            if not self.github_token or not self.github_token.get_secret_value():
                raise ValueError("APPSEC_GITHUB_TOKEN is required for current-head and permission checks")
        if any(actor not in self.approvers for actor in self.approval_tokens):
            raise ValueError("approval token identities must be explicitly listed in APPSEC_APPROVERS")
        if any(secret.get_secret_value() == self.api_token.get_secret_value() for secret in self.approval_tokens.values()):
            raise ValueError("approval credentials must differ from the scan/read API token")
        if self.post_comments_enabled and (
            not self.graph_enabled or not self.github_comment_token
            or not self.github_comment_token.get_secret_value().strip()
        ):
            raise ValueError("posting review comments requires graph mode and APPSEC_GITHUB_COMMENT_TOKEN")
        if self.post_comments_enabled and self.github_token and (
            self.github_comment_token.get_secret_value() == self.github_token.get_secret_value()
        ):
            raise ValueError("comment and repository-read credentials must be distinct")
        return self

    @property
    def knowledge_path(self) -> Path:
        return self.rag_path if self.rag_path is not None else self.data_dir / "chroma"

    @field_validator("sandbox_docker_host", mode="before")
    @classmethod
    def empty_docker_host_is_default(cls, value: object) -> object:
        return None if value == "" else value

    @field_validator("api_token", "webhook_secret")
    @classmethod
    def strong_secret(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError("configure a secret with at least 32 characters")
        return value

    @field_validator("github_token", "github_trigger_token")
    @classmethod
    def nonempty_token(cls, value: SecretStr | None) -> SecretStr | None:
        return value if value and value.get_secret_value() else None

    @field_validator("allowed_repositories")
    @classmethod
    def valid_repositories(cls, values: list[str]) -> list[str]:
        if any(
            not REPOSITORY_PATTERN.fullmatch(value)
            or any(part in {".", ".."} for part in value.split("/"))
            for value in values
        ):
            raise ValueError("repositories must use owner/repo syntax")
        return sorted({value.lower() for value in values})
