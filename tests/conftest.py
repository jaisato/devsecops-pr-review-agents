from __future__ import annotations

import os

import pytest

os.environ.setdefault("LANGGRAPH_STRICT_MSGPACK", "true")

from prreview.config import Settings


@pytest.fixture
def settings() -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        environment="test",
        github_webhook_secret="test-secret",  # type: ignore[arg-type]
        sandbox_shared_secret="sandbox-secret",  # type: ignore[arg-type]
        public_base_url="https://review.example.com",
        llm_provider="fake",
    )
