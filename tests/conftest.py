from pathlib import Path

import pytest

from app.config import Settings


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        webhook_secret="webhook-secret-for-tests-000000000000",
        api_token="api-token-for-tests-00000000000000000",
        allowed_repositories=["example/demo"], data_dir=tmp_path,
        worker_poll_seconds=0.01,
    )
