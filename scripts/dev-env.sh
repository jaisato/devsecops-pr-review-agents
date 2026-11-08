#!/bin/sh
# Create the local development configuration (idempotent, never overwrites anything):
#   .env                                  from .env.example, with random dev secrets, your uid/gid and
#                                         the group of the Docker socket
#   secrets/github-sim.private-key.pem    throwaway RSA key the worker signs simulator App JWTs with
set -eu
cd "$(dirname "$0")/.."

command -v openssl >/dev/null 2>&1 || { echo "dev-env: openssl is required" >&2; exit 1; }

socket_gid() {
  # The group that owns the socket as containers see it (Docker Desktop runs a VM, Linux does not).
  if [ "$(uname -s)" = Linux ] && stat -L -c %g "$1" 2>/dev/null; then
    return
  fi
  docker run --rm --entrypoint stat -v "$1:/var/run/docker.sock" postgres:16-alpine -c %g /var/run/docker.sock \
    2>/dev/null || echo 0
}

if [ -f .env ]; then
  echo "dev-env: .env exists, kept as is"
else
  socket=/var/run/docker.sock
  case "${DOCKER_HOST:-}" in unix://*) socket=${DOCKER_HOST#unix://} ;; esac
  postgres_password=$(openssl rand -hex 16)
  umask 077
  sed \
    -e "s|^PRREVIEW_UID=.*|PRREVIEW_UID=$(id -u)|" \
    -e "s|^PRREVIEW_GID=.*|PRREVIEW_GID=$(id -g)|" \
    -e "s|^DOCKER_SOCKET=.*|DOCKER_SOCKET=${socket}|" \
    -e "s|^DOCKER_GID=.*|DOCKER_GID=$(socket_gid "${socket}")|" \
    -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${postgres_password}|" \
    -e "s|^PRREVIEW_DATABASE_URL=postgresql://prreview:[^@]*@|PRREVIEW_DATABASE_URL=postgresql://prreview:${postgres_password}@|" \
    -e "s|^PRREVIEW_GITHUB_WEBHOOK_SECRET=.*|PRREVIEW_GITHUB_WEBHOOK_SECRET=$(openssl rand -hex 32)|" \
    -e "s|^PRREVIEW_SANDBOX_SHARED_SECRET=.*|PRREVIEW_SANDBOX_SHARED_SECRET=$(openssl rand -hex 32)|" \
    .env.example > .env
  echo "dev-env: created .env (random dev secrets, uid $(id -u), docker socket ${socket})"
fi

mkdir -p secrets
chmod 700 secrets
key=secrets/github-sim.private-key.pem
if [ -f "${key}" ]; then
  echo "dev-env: ${key} exists, kept as is"
else
  (umask 077 && openssl genrsa -out "${key}" 2048 2>/dev/null)
  echo "dev-env: created ${key} (throwaway key for the GitHub simulator, mode 0600)"
fi
