.PHONY: coverage install lint format typecheck test test-unit test-integration test-docker sandbox-images dev dev-env \
	dev-images dev-up dev-down dev-reset dev-logs dev-ps demo demo-approve demo-cases migrate eval eval-offline \
	redteam audit-verify

COMPOSE ?= docker compose -f docker-compose.dev.yml
SIM ?= $(COMPOSE) exec -T github-sim prreview demo
CASE ?=
PR ?=
ACTION ?= publish
DEMO_ARGS ?=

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

coverage:  ## the CI coverage gate: everything except the Docker suite, >= 90% (Postgres via testcontainers)
	LANGGRAPH_STRICT_MSGPACK=true uv run pytest tests/unit tests/e2e tests/integration -m "not docker" -q --cov --cov-report=term:skip-covered --cov-fail-under=90

sandbox-images:
	docker build -t prreview/sandbox-tools:dev sandbox_images/tools
	docker build -t prreview/sandbox-python:dev sandbox_images/python
	docker build -t prreview/sandbox-node:dev sandbox_images/node

# --- Local Docker environment (docs/local-development.md) -------------------------------------------
dev-env:  ## .env with random dev secrets + throwaway simulator App key (never overwrites)
	@sh scripts/dev-env.sh

dev-images: dev-env  ## the three sandbox images (compose profile "images")
	$(COMPOSE) --profile images build sandbox-tools sandbox-python sandbox-node

dev-up: dev-images  ## build and start the whole stack, wait until it is healthy
	$(COMPOSE) up -d --build --wait
	@echo "review dashboard : http://$$($(COMPOSE) port api 8000)"
	@echo "GitHub simulator : http://$$($(COMPOSE) port github-sim 9000)"
	@echo "next             : make demo CASE=py-sqli-001"

dev: dev-images  ## same stack in the foreground, with logs
	$(COMPOSE) up --build

dev-down:  ## stop the stack, keep the database volume
	$(COMPOSE) down

dev-reset:  ## stop the stack and delete its containers, networks and volumes (images are kept)
	$(COMPOSE) --profile '*' down --volumes --remove-orphans

dev-logs:
	$(COMPOSE) logs --follow --tail=200

dev-ps:
	$(COMPOSE) ps --all

demo:  ## open a dataset case as a pull request in the simulator and wait for the review
	@test -n "$(CASE)" || { echo "usage: make demo CASE=<case id>   (list: make demo-cases)"; exit 2; }
	$(SIM) open $(CASE) $(DEMO_ARGS)

demo-approve:  ## press "Publish review" (ACTION=publish|publish_comment|discard) on the pending check run
	$(SIM) approve --action $(ACTION) $(if $(PR),--pr '$(PR)') $(DEMO_ARGS)

demo-cases:
	$(SIM) cases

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
