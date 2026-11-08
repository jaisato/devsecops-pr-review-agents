#!/usr/bin/env bash
# Phase 2 (no network). Runs only the generated test files listed in TEST_FILES.
set -uo pipefail
cd /work/src || exit 2
mkdir -p /work/out
if [[ -x /work/venv/bin/python ]]; then export PATH="/work/venv/bin:$PATH"; fi
pp=""
while IFS= read -r p; do
  [[ -z "$p" ]] && continue
  pp="${pp:+$pp:}/work/src/$p"
done <<< "${PYTHON_PATHS:-.}"
export PYTHONPATH="${pp}${PYTHONPATH:+:$PYTHONPATH}"
mapfile -t TESTS < <(printf '%s\n' "${TEST_FILES:-}" | sed '/^$/d')
(( ${#TESTS[@]} > 0 )) || exit 4
# Isolation from repository test configuration: no conftest.py, no repo ini/addopts, no auto-loaded plugins.
export PYTEST_DISABLE_PLUGIN_AUTOLOAD=1
python -m coverage run --data-file=/work/out/.coverage --source=/work/src -m pytest -q -p no:cacheprovider \
  -p pytest_timeout --noconftest -c /opt/prreview/pytest.ini --rootdir=/work/src \
  --timeout=60 --junitxml=/work/out/junit.xml -o junit_family=xunit2 "${TESTS[@]}" \
  > /work/out/test.log 2>&1
code=$?
python -m coverage json --data-file=/work/out/.coverage -o /work/out/coverage.json --ignore-errors >/dev/null 2>&1 || true
sed -e 's#/work/src/##g' -i /work/out/coverage.json 2>/dev/null || true
tail -n 80 /work/out/test.log
exit "$code"
