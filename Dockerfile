# syntax=docker/dockerfile:1.7
# Multi-stage build: dependencies are resolved from uv.lock (reproducible), the runtime image
# contains only the virtualenv, runs as a non-root user and has no build tooling.

FROM python:3.15-slim-bookworm AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

FROM base AS builder
COPY --from=ghcr.io/astral-sh/uv:0.13.6 /uv /bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
ARG EXTRAS=""
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-install-project ${EXTRAS}
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable ${EXTRAS}

FROM base AS app
LABEL org.opencontainers.image.source="https://github.com/jaisato/devsecops-pr-review-agents" \
      org.opencontainers.image.description="DevSecOps multi-agent PR reviewer (api, worker, migrate)" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin app
COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --chown=10001:10001 evals/reports/ /app/evals/reports/
ENV PATH=/app/.venv/bin:$PATH LANGGRAPH_STRICT_MSGPACK=true
WORKDIR /app
USER 10001
EXPOSE 8000
# Probes the api only: run `worker` and `migrate` (no HTTP) with the healthcheck disabled.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)" || exit 1
ENTRYPOINT ["prreview"]
CMD ["api"]

FROM builder AS builder-runner
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable --extra runner

FROM base AS runner
LABEL org.opencontainers.image.source="https://github.com/jaisato/devsecops-pr-review-agents" \
      org.opencontainers.image.description="Sandbox runner (isolated VM, Docker + gVisor)" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin runner
COPY --from=builder-runner --chown=10001:10001 /app/.venv /app/.venv
ENV PATH=/app/.venv/bin:$PATH
WORKDIR /app
USER 10001
EXPOSE 8081
ENTRYPOINT ["prreview"]
CMD ["runner"]
