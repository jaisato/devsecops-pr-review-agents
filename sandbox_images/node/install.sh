#!/usr/bin/env bash
# Phase 1 (egress through the allow-list proxy only). Lifecycle scripts are never executed.
set -uo pipefail
cd /work/src || exit 2
[[ -f package.json ]] || exit 0
pm="${PACKAGE_MANAGER:-npm}"
yarn_major=1
if [[ "$pm" == "yarn" ]]; then
  # Yarn 2+ (Berry) rejects --ignore-scripts: it skips lifecycle scripts with --mode=skip-build and
  # enableScripts=false instead. The version comes from the repository's packageManager field.
  yarn_major="$(corepack yarn --version 2>/dev/null | cut -d. -f1)"
  [[ "$yarn_major" =~ ^[0-9]+$ ]] || yarn_major=1
  export YARN_ENABLE_SCRIPTS=0
  # The test runners resolve packages from node_modules, not from Plug'n'Play.
  export YARN_NODE_LINKER=node-modules
  # Yarn 2+ ignores HTTP(S)_PROXY and only reaches the registry through its own proxy settings.
  export YARN_HTTP_PROXY="${HTTP_PROXY:-}" YARN_HTTPS_PROXY="${HTTPS_PROXY:-}"
fi
case "$pm" in
  pnpm) corepack pnpm install --frozen-lockfile --ignore-scripts || corepack pnpm install --ignore-scripts || exit 1 ;;
  yarn)
    if (( yarn_major >= 2 )); then
      corepack yarn install --immutable --mode=skip-build || corepack yarn install --no-immutable --mode=skip-build || exit 1
    else
      corepack yarn install --frozen-lockfile --ignore-scripts || corepack yarn install --ignore-scripts || exit 1
    fi ;;
  *)
    if [[ -f package-lock.json || -f npm-shrinkwrap.json ]]; then
      npm ci --ignore-scripts || npm install --ignore-scripts || exit 1
    else
      npm install --ignore-scripts || exit 1
    fi ;;
esac
# Coverage provider matching the repository's Vitest version (best effort, exit 10 = partial).
if [[ "${FRAMEWORK:-}" == "vitest" && ! -d node_modules/@vitest/coverage-v8 ]]; then
  version="$(node -p "require('./node_modules/vitest/package.json').version" 2>/dev/null || true)"
  if [[ -n "$version" ]]; then
    case "$pm" in
      pnpm) corepack pnpm add -D --ignore-scripts "@vitest/coverage-v8@${version}" >/dev/null 2>&1 || exit 10 ;;
      yarn)
        if (( yarn_major >= 2 )); then
          corepack yarn add -D --mode=skip-build "@vitest/coverage-v8@${version}" >/dev/null 2>&1 || exit 10
        else
          corepack yarn add -D --ignore-scripts "@vitest/coverage-v8@${version}" >/dev/null 2>&1 || exit 10
        fi ;;
      *) npm install --no-save --ignore-scripts "@vitest/coverage-v8@${version}" >/dev/null 2>&1 || exit 10 ;;
    esac
  fi
fi
exit 0
