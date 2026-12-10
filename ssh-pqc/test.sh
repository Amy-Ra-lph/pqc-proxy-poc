#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="${SCRIPT_DIR}/.."
BASTION_NAME="pqc-ssh-bastion"
BASTION_PORT=9222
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

trap 'podman rm -f "$BASTION_NAME" 2>/dev/null || true' EXIT

echo "=== SSH PQC Bastion Test ==="

# Build
echo "Building SSH PQC bastion image..."
podman build --security-opt=label=disable -t "$BASTION_NAME" "$SCRIPT_DIR" -f "$SCRIPT_DIR/Containerfile.test" 2>&1 | tail -1

# Run
podman rm -f "$BASTION_NAME" 2>/dev/null || true
podman run -d --name "$BASTION_NAME" \
    -p "${BASTION_PORT}:22" \
    --security-opt=label=disable \
    "$BASTION_NAME"
sleep 2

if ! podman ps --filter "name=${BASTION_NAME}" --format '{{.Names}}' | grep -q "^${BASTION_NAME}$"; then
    echo "ERROR: $BASTION_NAME failed to start"
    podman logs "$BASTION_NAME" 2>&1
    exit 1
fi

# Test 1: ML-KEM key exchange
echo "Testing ML-KEM SSH key exchange (mlkem768x25519-sha256)..."
MLKEM_RESULT=$(ssh -v -o KexAlgorithms=mlkem768x25519-sha256 \
    -o StrictHostKeyChecking=no \
    -o BatchMode=yes \
    -o ConnectTimeout=5 \
    -p "${BASTION_PORT}" \
    testuser@localhost exit 2>&1 || true)
if echo "$MLKEM_RESULT" | grep -q "kex: algorithm: mlkem768x25519-sha256"; then
    result "ML-KEM key exchange (mlkem768x25519-sha256)" "true"
else
    echo "    Got: $(echo "$MLKEM_RESULT" | grep -i 'kex:' | head -3)"
    result "ML-KEM key exchange (mlkem768x25519-sha256)" "false"
fi

# Test 2: sntrup761 key exchange (fallback)
echo "Testing sntrup761 SSH key exchange (fallback)..."
SNTRUP_RESULT=$(ssh -v -o KexAlgorithms=sntrup761x25519-sha512@openssh.com \
    -o StrictHostKeyChecking=no \
    -o BatchMode=yes \
    -o ConnectTimeout=5 \
    -p "${BASTION_PORT}" \
    testuser@localhost exit 2>&1 || true)
if echo "$SNTRUP_RESULT" | grep -q "kex: algorithm: sntrup761x25519-sha512"; then
    result "sntrup761 key exchange (fallback)" "true"
else
    echo "    Got: $(echo "$SNTRUP_RESULT" | grep -i 'kex:' | head -3)"
    result "sntrup761 key exchange (fallback)" "false"
fi

# Test 3: Classical key exchange still works
echo "Testing classical SSH key exchange (curve25519)..."
CLASS_RESULT=$(ssh -v -o KexAlgorithms=curve25519-sha256 \
    -o StrictHostKeyChecking=no \
    -o BatchMode=yes \
    -o ConnectTimeout=5 \
    -p "${BASTION_PORT}" \
    testuser@localhost exit 2>&1 || true)
if echo "$CLASS_RESULT" | grep -q "kex: algorithm: curve25519-sha256"; then
    result "Classical key exchange (curve25519)" "true"
else
    echo "    Got: $(echo "$CLASS_RESULT" | grep -i 'kex:' | head -3)"
    result "Classical key exchange (curve25519)" "false"
fi

# Test 4: Verify ML-KEM is preferred (first in negotiation)
echo "Testing ML-KEM is preferred algorithm..."
DEFAULT_RESULT=$(ssh -v \
    -o StrictHostKeyChecking=no \
    -o BatchMode=yes \
    -o ConnectTimeout=5 \
    -p "${BASTION_PORT}" \
    testuser@localhost exit 2>&1 || true)
NEGOTIATED=$(echo "$DEFAULT_RESULT" | grep "kex: algorithm:" | head -1 || true)
if echo "$NEGOTIATED" | grep -q "mlkem768x25519-sha256"; then
    result "ML-KEM preferred in default negotiation" "true"
else
    echo "    Got: $NEGOTIATED"
    result "ML-KEM preferred in default negotiation" "false"
fi

# Summary
echo ""
echo "SSH PQC Bastion: ${PASS} passed, ${FAIL} failed"

# Cleanup
podman rm -f "$BASTION_NAME" 2>/dev/null || true

exit "$FAIL"
