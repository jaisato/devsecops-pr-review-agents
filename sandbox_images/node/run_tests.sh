#!/usr/bin/env bash
# Phase 2 (no network). Runs only the generated test files listed in TEST_FILES.
set -uo pipefail
cd /work/src || exit 2
mkdir -p /work/out
mapfile -t TESTS < <(printf '%s\n' "${TEST_FILES:-}" | sed '/^$/d')
(( ${#TESTS[@]} > 0 )) || exit 4
case "${FRAMEWORK:-node-test}" in
  vitest)
    COV=()
    if [[ -d node_modules/@vitest/coverage-v8 ]]; then
      COV=(--coverage.enabled=true --coverage.provider=v8 --coverage.reporter=json --coverage.reportsDirectory=/work/.cache/vitest-coverage --coverage.all=false --coverage.reportOnFailure=true)
    fi
    npx --no-install vitest run --reporter=junit --outputFile=/work/out/junit.xml "${COV[@]}" "${TESTS[@]}" > /work/out/test.log 2>&1
    vitest_code=$?
    cp /work/.cache/vitest-coverage/coverage-final.json /work/out/coverage-final.json 2>/dev/null || true
    (exit "$vitest_code") ;;
  jest)
    npx --no-install jest --ci --json --outputFile=/work/out/jest.json --runTestsByPath \
      --coverage --coverageProvider=v8 --coverageReporters=json --coverageDirectory=/work/.cache/jest-coverage \
      "${TESTS[@]}" > /work/out/test.log 2>&1
    jest_code=$?
    cp /work/.cache/jest-coverage/coverage-final.json /work/out/coverage-final.json 2>/dev/null || true
    (exit "$jest_code") ;;
  *)
    # node:test's JUnit output has no file attribute: run each file on its own (junit-<index>.xml).
    FLAGS=()
    if [[ "${TYPESCRIPT:-0}" == "1" ]]; then FLAGS+=(--experimental-strip-types); fi
    export NODE_V8_COVERAGE=/work/.cache/c8
    : > /work/out/test.log
    status=0
    for index in "${!TESTS[@]}"; do
      node "${FLAGS[@]}" --test --test-reporter=junit --test-reporter-destination="/work/out/junit-${index}.xml" \
        "${TESTS[$index]}" >> /work/out/test.log 2>&1 || status=1
    done
    unset NODE_V8_COVERAGE
    c8 report --temp-directory=/work/.cache/c8 --reporter=json --report-dir=/work/out >/dev/null 2>&1 || true
    (exit "$status") ;;
esac
code=$?
tail -n 80 /work/out/test.log
exit "$code"
