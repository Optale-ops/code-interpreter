#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
FAKE_BIN="$TMP_DIR/bin"
CALL_LOG="$TMP_DIR/calls"
mkdir -p "$FAKE_BIN"
export FAKE_CALL_LOG="$CALL_LOG"

cat > "$FAKE_BIN/docker" <<'SH'
#!/usr/bin/env bash
printf 'docker %s\n' "$*" >> "$FAKE_CALL_LOG"
SH

cat > "$FAKE_BIN/helm" <<'SH'
#!/usr/bin/env bash
printf 'helm %s\n' "$*" >> "$FAKE_CALL_LOG"
if [[ "${1:-}" == status ]]; then
    if [[ "${FAKE_HELM_EXISTING:-false}" == true ]]; then
        exit 0
    fi
    exit 1
fi
SH

cat > "$FAKE_BIN/kubectl" <<'SH'
#!/usr/bin/env bash
printf 'kubectl %s\n' "$*" >> "$FAKE_CALL_LOG"
if [[ "${1:-}" == get && "${2:-}" == secret ]]; then
    case "${5:-}" in
        *internal-service-token*) printf '%s' "$FAKE_INTERNAL_TOKEN_B64" ;;
        *egress-grant-secret*) printf '%s' "$FAKE_EGRESS_SECRET_B64" ;;
        *) exit 1 ;;
    esac
    exit 0
fi
if [[ "${1:-}" == get && "${2:-}" == deployments ]]; then
    printf '%s\n' \
        deployment.apps/codeapi-api \
        deployment.apps/codeapi-service-worker
    exit 0
fi
if [[ "${1:-}" == get && "${2:-}" == job ]]; then
    exit 0
fi
if [[ "${1:-}" == get && "${2:-}" == pods ]]; then
    printf 'NAME STATUS\n'
    exit 0
fi
if [[ "${1:-}" == rollout && "${2:-}" == status ]]; then
    [[ "${FAKE_FAIL_ROLLOUT:-}" != "${3:-}" ]] || exit 1
fi
SH

cat > "$FAKE_BIN/minikube" <<'SH'
#!/usr/bin/env bash
printf 'minikube %s\n' "$*" >> "$FAKE_CALL_LOG"
SH

cat > "$FAKE_BIN/openssl" <<'SH'
#!/usr/bin/env bash
if [[ "${1:-}" == rand && "${2:-}" == -hex && "${3:-}" == 32 ]]; then
    printf '%064d\n' 0
    exit 0
fi
exit 1
SH

chmod +x "$FAKE_BIN"/*
export PATH="$FAKE_BIN:$PATH"

FAKE_INTERNAL_TOKEN='synthetic-internal-service-token-for-test'
FAKE_EGRESS_SECRET='synthetic-egress-grant-secret-for-test-only'
export FAKE_INTERNAL_TOKEN_B64="$(printf '%s' "$FAKE_INTERNAL_TOKEN" | base64 | tr -d '\n')"
export FAKE_EGRESS_SECRET_B64="$(printf '%s' "$FAKE_EGRESS_SECRET" | base64 | tr -d '\n')"

assert_log_contains() {
    if ! grep -Fq -- "$1" "$CALL_LOG"; then
        echo "missing expected command: $1" >&2
        exit 1
    fi
}

assert_rollouts() {
    local expected_count="$1"
    local count
    count="$(grep -c '^kubectl rollout status ' "$CALL_LOG" || true)"
    if [[ "$count" != "$expected_count" ]]; then
        echo "expected $expected_count per-Deployment rollout checks, found $count" >&2
        exit 1
    fi
    assert_log_contains 'kubectl rollout status deployment.apps/codeapi-api --timeout=300s'
    if [[ "$expected_count" == 2 ]]; then
        assert_log_contains 'kubectl rollout status deployment.apps/codeapi-service-worker --timeout=300s'
    fi
    if grep -Fq 'kubectl wait --for=condition=available deployment' "$CALL_LOG"; then
        echo 'setup-local must use per-Deployment rollout status, not selector availability wait' >&2
        exit 1
    fi
}

: > "$CALL_LOG"
FAKE_HELM_EXISTING=true bash "$ROOT/helm/setup-local.sh" minikube >/dev/null 2>&1
upgrade_call="$(grep -F 'helm upgrade codeapi ' "$CALL_LOG")"
if [[ "$upgrade_call" != *'--reuse-values'* || "$upgrade_call" == *'values-local.yaml'* ]]; then
    echo 'upgrade must reuse stored values without overlaying values-local.yaml' >&2
    exit 1
fi
assert_log_contains 'docker build --target production -f service/Dockerfile.egress-gateway'
assert_log_contains 'kubectl rollout restart deployment -l app.kubernetes.io/instance=codeapi'
assert_rollouts 2

: > "$CALL_LOG"
FAKE_HELM_EXISTING=false \
CODEAPI_INTERNAL_SERVICE_TOKEN='synthetic-install-internal-token-at-least-32-bytes' \
CODEAPI_EGRESS_GRANT_SECRET='synthetic-install-egress-secret-at-least-32-bytes' \
    bash "$ROOT/helm/setup-local.sh" minikube >/dev/null 2>&1
install_call="$(grep -F 'helm install codeapi ' "$CALL_LOG")"
if [[ "$install_call" != *'values-local.yaml'* ]]; then
    echo 'first install must apply values-local.yaml' >&2
    exit 1
fi
assert_log_contains 'docker build --target production -f service/Dockerfile.egress-gateway'
assert_rollouts 2

: > "$CALL_LOG"
if FAKE_HELM_EXISTING=true \
    FAKE_FAIL_ROLLOUT='deployment.apps/codeapi-api' \
    bash "$ROOT/helm/setup-local.sh" minikube >/dev/null 2>&1; then
    echo 'setup-local must fail when a Deployment rollout fails' >&2
    exit 1
fi
assert_rollouts 1

printf '%s\n' 'Helm setup-local command contract checks passed'
