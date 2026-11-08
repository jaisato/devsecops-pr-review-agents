#!/usr/bin/env bash
# Verifies the sandbox isolation guarantees on the runner VM. Run as root ON THE RUNNER VM:
#   sudo prreview-verify-runner-isolation             (installed by cloud-init)
#   sudo bash infra/scripts/verify-runner-isolation.sh
#
# Every check prints PASS/FAIL/INFO; the exit code is 1 if any check failed. Secrets are never
# printed (only variable names are reported). Test containers use the gVisor runtime, a read-only
# root filesystem, no capabilities and an unprivileged user, and are removed after each check.
#
# Environment overrides:
#   ISOLATION_TEST_IMAGE  image with curl as entrypoint (default: curlimages/curl:8.23.0)
#   EGRESS_NETWORK        internal sandbox network (default: prreview-sandbox-egress)
#   PROXY_URL             Squid egress proxy (default: http://172.30.0.2:3128)
#   RUNNER_DIR            runner compose directory (default: /opt/prreview-runner)
#   APP_PRIVATE_IP        app VM private IP (default: APP_PRIVATE_IP from $RUNNER_DIR/.env)
set -euo pipefail

TEST_IMAGE="${ISOLATION_TEST_IMAGE:-curlimages/curl:8.23.0}"
EGRESS_NETWORK="${EGRESS_NETWORK:-prreview-sandbox-egress}"
PROXY_URL="${PROXY_URL:-http://172.30.0.2:3128}"
RUNNER_DIR="${RUNNER_DIR:-/opt/prreview-runner}"
ALLOWED_URL="https://pypi.org/simple/pip/"
DENIED_URL="https://example.com/"
METADATA_URL="http://169.254.169.254/hetzner/v1/metadata/instance-id"
EXTERNAL_IP_URL="http://1.1.1.1/"
TIMEOUT=8
FORBIDDEN_VARS=(
  PRREVIEW_GITHUB_PRIVATE_KEY PRREVIEW_GITHUB_PRIVATE_KEY_PATH PRREVIEW_GITHUB_WEBHOOK_SECRET
  PRREVIEW_GOOGLE_API_KEY PRREVIEW_OPENAI_API_KEY PRREVIEW_ANTHROPIC_API_KEY
  PRREVIEW_LANGFUSE_SECRET_KEY PRREVIEW_DATABASE_URL PRREVIEW_SENTRY_DSN
  GITHUB_TOKEN GH_TOKEN GOOGLE_API_KEY GOOGLE_APPLICATION_CREDENTIALS AWS_SECRET_ACCESS_KEY
)

failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() {
  printf 'FAIL  %s\n' "$*"
  failures=$((failures + 1))
}
info() { printf 'INFO  %s\n' "$*"; }

if [[ $EUID -ne 0 ]]; then
  echo "run as root (sudo) on the runner VM" >&2
  exit 2
fi
command -v docker >/dev/null || {
  echo "docker is not installed" >&2
  exit 2
}

# curl in a hardened gVisor container: sandbox_curl <network> <curl args...>
sandbox_curl() {
  local network="$1"
  shift
  docker run --rm --runtime=runsc --network "$network" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 64 --memory 128m --user 65534:65534 --label prreview.verify=1 \
    "$TEST_IMAGE" --silent --show-error --fail --max-time "$TIMEOUT" --output /dev/null "$@" \
    >/dev/null 2>&1
}

expect_blocked() { # expect_blocked <description> <network> <curl args...>
  local description="$1"
  shift
  if sandbox_curl "$@"; then
    fail "$description (request succeeded)"
  else
    pass "$description"
  fi
}

echo "== prreview runner isolation checks ($(hostname), $(date -u +%Y-%m-%dT%H:%M:%SZ))"

# --- 1. gVisor runtime -------------------------------------------------------------------------
if docker info --format '{{json .Runtimes}}' | grep -q '"runsc"'; then
  pass "docker info lists the gVisor runtime 'runsc'"
else
  fail "docker info does not list the 'runsc' runtime (run: runsc install && systemctl restart docker)"
fi

if ! docker image inspect "$TEST_IMAGE" >/dev/null 2>&1; then
  docker pull --quiet "$TEST_IMAGE" >/dev/null || {
    echo "cannot pull $TEST_IMAGE; set ISOLATION_TEST_IMAGE to an available curl image" >&2
    exit 2
  }
fi

kernel_info="$(docker run --rm --runtime=runsc --network none --read-only --label prreview.verify=1 \
  --entrypoint /bin/sh "$TEST_IMAGE" -c 'uname -r; dmesg 2>/dev/null | head -n 3' 2>&1 || true)"
if grep -Eqi 'gvisor|^4\.4\.0$' <<<"$kernel_info"; then
  pass "a --runtime=runsc container runs on the gVisor kernel"
else
  fail "a --runtime=runsc container did not report the gVisor kernel"
fi

# --- 2. Docker daemon defaults -----------------------------------------------------------------
daemon_json=/etc/docker/daemon.json
if [[ -r "$daemon_json" ]] && python3 - "$daemon_json" <<'PY'; then
import json, sys
cfg = json.load(open(sys.argv[1]))
ok = cfg.get("no-new-privileges") is True and "max-size" in cfg.get("log-opts", {}) and "runsc" in cfg.get("runtimes", {})
sys.exit(0 if ok else 1)
PY
  pass "daemon.json: no-new-privileges, log rotation and the runsc runtime are configured"
else
  fail "daemon.json lacks no-new-privileges, log rotation or the runsc runtime"
fi

# --- 3. Internal egress network ------------------------------------------------------------------
if [[ "$(docker network inspect --format '{{.Internal}}' "$EGRESS_NETWORK" 2>/dev/null)" == "true" ]]; then
  pass "network $EGRESS_NETWORK exists and is internal"
else
  fail "network $EGRESS_NETWORK is missing or not internal"
fi

# --- 4./5. No direct internet access from sandboxes --------------------------------------------
expect_blocked "runsc sandbox with --network none cannot reach the internet" none "$EXTERNAL_IP_URL"
expect_blocked "runsc sandbox with --network none cannot resolve/reach pypi.org" none "$ALLOWED_URL"
expect_blocked "runsc sandbox on $EGRESS_NETWORK cannot reach the internet without the proxy" \
  "$EGRESS_NETWORK" "$EXTERNAL_IP_URL"

# --- 6. Cloud metadata service is unreachable ---------------------------------------------------
expect_blocked "metadata 169.254.169.254 unreachable from a --network none sandbox" none "$METADATA_URL"
expect_blocked "metadata 169.254.169.254 unreachable from a sandbox on $EGRESS_NETWORK" \
  "$EGRESS_NETWORK" "$METADATA_URL"
expect_blocked "metadata 169.254.169.254 refused by the egress proxy" \
  "$EGRESS_NETWORK" --proxy "$PROXY_URL" "$METADATA_URL"
if docker run --rm --network bridge --read-only --cap-drop ALL --label prreview.verify=1 "$TEST_IMAGE" \
  --silent --fail --max-time "$TIMEOUT" --output /dev/null "$METADATA_URL" >/dev/null 2>&1; then
  fail "metadata reachable from a regular container on the default bridge (DOCKER-USER rule missing?)"
else
  pass "metadata 169.254.169.254 blocked for regular containers (DOCKER-USER)"
fi

# --- 7. Egress proxy allow-list -------------------------------------------------------------------
if sandbox_curl "$EGRESS_NETWORK" --proxy "$PROXY_URL" "$ALLOWED_URL"; then
  pass "egress proxy allows an allow-listed registry (pypi.org)"
else
  fail "egress proxy did not allow $ALLOWED_URL (is the egress-proxy container running?)"
fi
expect_blocked "egress proxy denies a non-allow-listed domain" "$EGRESS_NETWORK" --proxy "$PROXY_URL" "$DENIED_URL"
expect_blocked "egress proxy denies plain HTTP" "$EGRESS_NETWORK" --proxy "$PROXY_URL" "http://pypi.org/simple/"
expect_blocked "egress proxy denies IP-literal CONNECT" "$EGRESS_NETWORK" --proxy "$PROXY_URL" "https://1.1.1.1/"

# --- 8. Listening sockets -------------------------------------------------------------------------
private_ip=""
if [[ -r "$RUNNER_DIR/.env" ]]; then
  private_ip="$(sed -n 's/^PRIVATE_IP=//p' "$RUNNER_DIR/.env" | head -n 1)"
fi
listeners="$(ss -Hltn 'sport = :8081' | awk '{print $4}')"
if [[ -z "$listeners" ]]; then
  fail "nothing listens on TCP 8081 (is prreview-runner.service running?)"
elif [[ -n "$private_ip" ]] && [[ "$(sort -u <<<"$listeners")" == "$private_ip:8081" ]]; then
  pass "sandbox-runner is published on the private IP only ($private_ip:8081)"
else
  fail "TCP 8081 is bound to: $(tr '\n' ' ' <<<"$listeners")(expected only ${private_ip:-<PRIVATE_IP>}:8081)"
fi
public_listeners="$(ss -Hltn | awk '{print $4}' |
  grep -Ev '^(127\.|\[::1\]|\[::ffff:127\.)' |
  grep -Ev "^${private_ip:-none}:" |
  grep -Ev '(^|:)22$' || true)"
if [[ -z "$public_listeners" ]]; then
  pass "no TCP listeners on public addresses except SSH"
else
  fail "unexpected TCP listeners: $(tr '\n' ' ' <<<"$public_listeners")"
fi

# --- 9. Secrets on the runner ---------------------------------------------------------------------
env_file="$RUNNER_DIR/runner.env"
if [[ ! -f "$env_file" ]]; then
  fail "$env_file does not exist"
else
  mode="$(stat -c '%a %U' "$env_file")"
  if [[ "$mode" == "600 root" ]]; then
    pass "$env_file is root-owned with mode 600"
  else
    fail "$env_file has mode/owner '$mode' (expected '600 root')"
  fi
  secret="$(sed -n 's/^PRREVIEW_SANDBOX_SHARED_SECRET=//p' "$env_file" | tail -n 1)"
  if [[ ${#secret} -ge 32 && "$secret" != "dev-sandbox-secret" ]]; then
    pass "HMAC shared secret is set (>= 32 characters, not the development default)"
  else
    fail "PRREVIEW_SANDBOX_SHARED_SECRET is missing, too short or the development default"
  fi
  unset secret
  found=()
  for var in "${FORBIDDEN_VARS[@]}"; do
    grep -Eq "^[[:space:]]*(export[[:space:]]+)?${var}=" "$env_file" && found+=("$var")
  done
  container="$(docker ps --filter 'label=com.docker.compose.service=sandbox-runner' --format '{{.Names}}' | head -n 1)"
  if [[ -n "$container" ]]; then
    container_env="$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$container")"
    for var in "${FORBIDDEN_VARS[@]}"; do
      grep -q "^${var}=" <<<"$container_env" && found+=("$var (container)")
    done
    unset container_env
  else
    info "sandbox-runner container is not running; only $env_file was checked for credentials"
  fi
  if [[ ${#found[@]} -eq 0 ]]; then
    pass "no GitHub/LLM/database credentials on the runner"
  else
    fail "forbidden credentials present: ${found[*]}"
  fi
fi

# --- 10. Kernel hardening ---------------------------------------------------------------------------
bpf="$(sysctl -n kernel.unprivileged_bpf_disabled 2>/dev/null || echo unknown)"
if [[ "$bpf" == "1" || "$bpf" == "2" ]]; then
  pass "unprivileged BPF is disabled (kernel.unprivileged_bpf_disabled=$bpf)"
else
  fail "unprivileged BPF is not disabled (kernel.unprivileged_bpf_disabled=$bpf)"
fi

# --- 11. The app VM drops connections opened from this VM ------------------------------------------
app_ip="${APP_PRIVATE_IP:-}"
if [[ -z "$app_ip" && -r "$RUNNER_DIR/.env" ]]; then
  app_ip="$(sed -n 's/^APP_PRIVATE_IP=//p' "$RUNNER_DIR/.env" | head -n 1)"
fi
if [[ -z "$app_ip" ]]; then
  info "APP_PRIVATE_IP unknown: skipped the check that the app VM drops connections from this VM"
else
  for port in 22 8000; do # SSH on the host (INPUT), Coolify through Docker (DOCKER-USER)
    status=0
    timeout 5 bash -c "exec 3<>/dev/tcp/$app_ip/$port" 2>/dev/null || status=$?
    case "$status" in
      124) pass "the app VM drops connections from this VM ($app_ip:$port)" ;;
      0) fail "the app VM accepted a connection from this VM on $app_ip:$port (prreview-app-firewall missing?)" ;;
      *) fail "the app VM answered a connection from this VM on $app_ip:$port instead of dropping it" ;;
    esac
  done
fi

echo "== $failures check(s) failed"
[[ $failures -eq 0 ]]
