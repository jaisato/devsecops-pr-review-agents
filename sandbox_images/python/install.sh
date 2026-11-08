#!/usr/bin/env bash
# Phase 1 (egress through the allow-list proxy only). Exit 0 = ok, 10 = partial (tests can still run).
set -uo pipefail
cd /work/src || exit 2
python -m venv --system-site-packages /work/venv || exit 3
PY=/work/venv/bin/python
status=0
if [[ -f pyproject.toml || -f setup.py || -f setup.cfg ]]; then
  uv pip install --python "$PY" -e . || uv pip install --python "$PY" . || status=10
fi
for req in requirements.txt requirements-dev.txt requirements_dev.txt requirements-test.txt test-requirements.txt \
           requirements/dev.txt requirements/test.txt requirements/base.txt; do
  if [[ -f "$req" ]]; then
    uv pip install --python "$PY" -r "$req" || status=10
  fi
done
exit "$status"
