from __future__ import annotations

import os

import pytest

os.environ.setdefault("LANGGRAPH_STRICT_MSGPACK", "true")
# Settings default to prod (strict secret checks); module-level get_settings() calls in tests run as "test".
os.environ.setdefault("PRREVIEW_ENVIRONMENT", "test")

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
