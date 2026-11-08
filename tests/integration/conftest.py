from __future__ import annotations

import asyncio
import os

import pytest

pytestmark = pytest.mark.integration


@pytest.fixture(scope="session")
def pg_url():
    try:
        from testcontainers.community.postgres import PostgresContainer  # type: ignore[import-not-found]
    except ImportError:
        try:
            from testcontainers.postgres import PostgresContainer
        except ImportError:  # pragma: no cover
            pytest.skip("testcontainers not installed")
    if os.environ.get("PRREVIEW_TEST_DATABASE_URL"):
        yield os.environ["PRREVIEW_TEST_DATABASE_URL"]
        return
    try:
        container = PostgresContainer("postgres:16-alpine", driver=None)
        container.start()
    except Exception as exc:
        pytest.skip(f"Docker not available for Postgres: {exc}")
    try:
        yield container.get_connection_url()
    finally:
        container.stop()


@pytest.fixture(scope="session")
def migrated_settings(pg_url):
    from prreview.config import Settings
    from prreview.persistence.migrate import migrate_all

    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        environment="test",
        database_url=pg_url,
        github_webhook_secret="test-secret",  # type: ignore[arg-type]
        public_base_url="https://review.example.com",
        bootstrap_allowlist=["acme"],
        default_daily_quota=5,
        llm_provider="fake",
        github_app_id=4242,
    )
    asyncio.run(migrate_all(settings))
    return settings
