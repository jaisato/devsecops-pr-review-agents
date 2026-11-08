.PHONY: install lint format typecheck test test-unit test-integration test-docker sandbox-images dev dev-down migrate eval eval-offline redteam audit-verify

install:
	uv sync --all-extras

lint:
	uv run ruff check src tests
	uv run ruff format --check src tests

format:
	uv run ruff check --fix src tests
	uv run ruff format src tests

typecheck:
	uv run pyright

test-unit:
	uv run pytest tests/unit tests/e2e -q

test-integration:
	uv run pytest tests/integration -q -m "integration and not docker"

test-docker: sandbox-images
	PRREVIEW_RUNNER_RUNTIME=$${PRREVIEW_RUNNER_RUNTIME:-runsc} uv run pytest tests/integration -q -m docker

test:
	uv run pytest -q --cov --cov-report=term-missing

sandbox-images:
	docker build -t prreview/sandbox-tools:dev sandbox_images/tools
	docker build -t prreview/sandbox-python:dev sandbox_images/python
	docker build -t prreview/sandbox-node:dev sandbox_images/node

dev: sandbox-images
	DOCKER_GID=$$(getent group docker | cut -d: -f3) docker compose -f docker-compose.dev.yml up --build

dev-down:
	docker compose -f docker-compose.dev.yml down

migrate:
	uv run prreview migrate

eval:
	uv run prreview eval --llm real --sandbox docker

eval-offline:
	uv run prreview eval --llm oracle --sandbox fake --systems sast_only,multi_agent

redteam:
	uv run prreview redteam --llm real

audit-verify:
	uv run prreview audit-verify
