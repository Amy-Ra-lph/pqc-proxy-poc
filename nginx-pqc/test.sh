#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="${SCRIPT_DIR}/.."
PROXY_NAME="pqc-nginx"
PROXY_PORT=9443
NETWORK="pqc-proxy-test"
PASS=0
FAIL=0

result() {
    local name="$1" ok="$2"
    if [[ "$ok" == "true" ]]; then
        echo "  ✓ $name"
        PASS=$((PASS + 1))
    else
        echo "  ✗ $name"
        FAIL=$((FAIL + 1))
    fi
}

trap 'podman rm -f "$PROXY_NAME" 2>/dev/null || true' EXIT

echo "=== nginx PQC Reverse Proxy Test ==="

# Setup
bash "$PROJECT_DIR/common/generate-certs.sh"
bash "$PROJECT_DIR/common/setup-network.sh"

# Build
echo "Building nginx PQC image..."
podman build --security-opt=label=disable -t "$PROXY_NAME" "$SCRIPT_DIR" 2>&1 | tail -1

# Run
podman rm -f "$PROXY_NAME" 2>/dev/null || true
podman run -d --name "$PROXY_NAME" \
    --network "$NETWORK" \
    -p "${PROXY_PORT}:8443" \
    --security-opt=label=disable \
    -v "${PROJECT_DIR}/certs:/etc/pki/tls:ro" \
    "$PROXY_NAME"
sleep 2

if ! podman ps --filter "name=${PROXY_NAME}" --format '{{.Names}}' | grep -q "^${PROXY_NAME}$"; then
    echo "ERROR: $PROXY_NAME failed to start"
    podman logs "$PROXY_NAME" 2>&1
    exit 1
fi

# Test 1: PQC key exchange
echo "Testing PQC key exchange (X25519MLKEM768)..."
PQC_RESULT=$(echo | openssl s_client -4 -connect "localhost:${PROXY_PORT}" -groups X25519MLKEM768 2>&1 || true)
if echo "$PQC_RESULT" | grep -qiE "(Server Temp Key|Negotiated.*group).*X25519MLKEM768"; then
    result "PQC negotiation (X25519MLKEM768)" "true"
else
    echo "    Got: $(echo "$PQC_RESULT" | grep -iE 'Temp Key|group|Cipher')"
    result "PQC negotiation (X25519MLKEM768)" "false"
fi

# Test 2: Classical fallback
echo "Testing classical fallback (X25519)..."
CLASS_RESULT=$(echo | openssl s_client -4 -connect "localhost:${PROXY_PORT}" -groups X25519 2>&1 || true)
CLASS_GROUP=$(echo "$CLASS_RESULT" | grep -ioE "(Peer Temp Key|Server Temp Key|Negotiated.*group):? .*" | head -1 || true)
if echo "$CLASS_GROUP" | grep -q "X25519" && ! echo "$CLASS_GROUP" | grep -q "MLKEM"; then
    result "Classical fallback (X25519)" "true"
else
    echo "    Got: $CLASS_GROUP"
    result "Classical fallback (X25519)" "false"
fi

# Test 3: End-to-end proxy
echo "Testing end-to-end proxy..."
E2E_RESULT=$(curl -4 -sk "https://localhost:${PROXY_PORT}/" 2>&1 || true)
if echo "$E2E_RESULT" | grep -q "legacy-rhel-backend"; then
    result "End-to-end proxy" "true"
else
    echo "    Got: $E2E_RESULT"
    result "End-to-end proxy" "false"
fi

# Summary
echo ""
echo "nginx PQC: ${PASS} passed, ${FAIL} failed"

# Cleanup proxy only (leave backend for other tests)
podman rm -f "$PROXY_NAME" 2>/dev/null || true

exit "$FAIL"
