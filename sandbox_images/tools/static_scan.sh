#!/usr/bin/env bash
# Runs SAST and secret scanning on the changed files only. Inputs (env): SCAN_PATHS, SCAN_TOOLS.
set -uo pipefail
OUT=/work/out
mkdir -p "$OUT"
cd /work/src || exit 2

PY=()
JS=()
ALL=()
while IFS= read -r p; do
  [[ -z "$p" || ! -f "$p" || -L "$p" ]] && continue
  ALL+=("$p")
  case "$p" in
    *.py) PY+=("$p") ;;
    *.js|*.jsx|*.mjs|*.cjs|*.ts|*.tsx|*.mts|*.cts) JS+=("$p") ;;
  esac
done <<< "${SCAN_PATHS:-}"

wants() { [[ " ${SCAN_TOOLS:-} " == *" $1 "* ]]; }

if wants bandit && (( ${#PY[@]} > 0 )); then
  bandit -f json -q "${PY[@]}" > "$OUT/bandit.json" 2> "$OUT/bandit.stderr"
  echo $? > "$OUT/bandit.status"
fi

if wants opengrep && (( ${#PY[@]} + ${#JS[@]} > 0 )); then
  CONFIGS=(--config /opt/prreview/rules/custom)
  (( ${#PY[@]} > 0 )) && CONFIGS+=(--config /opt/prreview/rules/opengrep/python)
  (( ${#JS[@]} > 0 )) && CONFIGS+=(--config /opt/prreview/rules/opengrep/javascript --config /opt/prreview/rules/opengrep/typescript)
  opengrep scan --json --quiet --disable-version-check --timeout 20 "${CONFIGS[@]}" \
    "${PY[@]}" "${JS[@]}" > "$OUT/opengrep.json" 2> "$OUT/opengrep.stderr"
  echo $? > "$OUT/opengrep.status"
fi

if wants gitleaks && (( ${#ALL[@]} > 0 )); then
  tmp="$(mktemp -d)"
  for p in "${ALL[@]}"; do
    mkdir -p "$tmp/$(dirname "$p")" && cp -- "$p" "$tmp/$p"
  done
  gitleaks dir "$tmp" --report-format json --report-path "$tmp.raw.json" --no-banner --exit-code 0 \
    > "$OUT/gitleaks.stderr" 2>&1
  # Secrets are redacted inside the sandbox: values never leave it.
  python3 /opt/prreview/postprocess_gitleaks.py "$tmp.raw.json" "$tmp" > "$OUT/gitleaks.json"
  echo $? > "$OUT/gitleaks.status"
  rm -rf "$tmp" "$tmp.raw.json"
fi
exit 0
