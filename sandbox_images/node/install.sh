#!/usr/bin/env bash
# Phase 1 (egress through the allow-list proxy only). Lifecycle scripts are never executed.
set -uo pipefail
cd /work/src || exit 2
[[ -f package.json ]] || exit 0
pm="${PACKAGE_MANAGER:-npm}"
case "$pm" in
  pnpm) corepack pnpm install --frozen-lockfile --ignore-scripts || corepack pnpm install --ignore-scripts || exit 1 ;;
  yarn) corepack yarn install --frozen-lockfile --ignore-scripts || corepack yarn install --ignore-scripts || exit 1 ;;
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
      yarn) corepack yarn add -D --ignore-scripts "@vitest/coverage-v8@${version}" >/dev/null 2>&1 || exit 10 ;;
      *) npm install --no-save --ignore-scripts "@vitest/coverage-v8@${version}" >/dev/null 2>&1 || exit 10 ;;
    esac
  fi
fi
exit 0
