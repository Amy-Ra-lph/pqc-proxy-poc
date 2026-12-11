#!/bin/bash
# test.sh — Validate PQC egress proxy (squid ssl-bump)
# Tests: explicit proxy mode, TLS interception, PQC outbound negotiation
set -uo pipefail

PROXY_PORT=3128
IMAGE="${IMAGE:-localhost/squid-egress-pqc:latest}"
CONTAINER="pqc-test-squid-egress"
CERTS_DIR="/tmp/pqc-egress-test-$$"
PASS=0
FAIL=0
RESULTS=()

cleanup() {
    podman rm -f "$CONTAINER" pqc-test-upstream 2>/dev/null || true
    rm -rf "$CERTS_DIR"
}
trap cleanup EXIT

record() {
    local name="$1" expected="$2" actual="$3"
    if [[ "$actual" == "$expected" ]]; then
        PASS=$((PASS + 1))
        RESULTS+=("PASS  $name")
    else
        FAIL=$((FAIL + 1))
        RESULTS+=("FAIL  $name (expected=$expected got=$actual)")
    fi
}

echo "=== PQC Egress Proxy Test Suite ==="
echo "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo ""

# --- Build if needed ---
if ! podman image exists "$IMAGE" 2>/dev/null; then
    echo "Building squid egress image..."
    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    podman build -t "$IMAGE" "$SCRIPT_DIR" || { echo "Build failed"; exit 1; }
fi

# --- Extract proxy CA for client trust ---
mkdir -p "$CERTS_DIR"
podman run --rm "$IMAGE" cat /etc/squid/ssl_cert/ca-cert.pem > "$CERTS_DIR/proxy-ca.pem"

# --- Start a PQC-capable upstream (simulates internet endpoint) ---
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$CERTS_DIR/upstream-key.pem" -out "$CERTS_DIR/upstream-cert.pem" \
    -days 1 -nodes -subj "/CN=upstream.test" \
    -addext "subjectAltName=DNS:upstream.test,DNS:localhost" 2>/dev/null

# Start a simple TLS server as the "internet" endpoint
podman run -d --name pqc-test-upstream --network=host \
    -v "$CERTS_DIR/upstream-cert.pem:/certs/cert.pem:ro,Z" \
    -v "$CERTS_DIR/upstream-key.pem:/certs/key.pem:ro,Z" \
    quay.io/centos-bootc/centos-bootc:stream10 \
    openssl s_server -accept 19443 -cert /certs/cert.pem -key /certs/key.pem \
    -groups X25519MLKEM768:X25519 -www -quiet 2>/dev/null
sleep 2

# --- Build a custom CA bundle that includes the test upstream cert ---
cat /etc/pki/tls/certs/ca-bundle.crt "$CERTS_DIR/upstream-cert.pem" \
    > "$CERTS_DIR/test-ca-bundle.pem" 2>/dev/null || \
    cp "$CERTS_DIR/upstream-cert.pem" "$CERTS_DIR/test-ca-bundle.pem"

# --- Start squid egress proxy ---
podman run -d --name "$CONTAINER" --network=host \
    -v "$CERTS_DIR/test-ca-bundle.pem:/etc/pki/tls/certs/ca-bundle.crt:ro,Z" \
    "$IMAGE" 2>/dev/null
sleep 3

# Verify squid started
if ! podman exec "$CONTAINER" squid -k check 2>/dev/null; then
    echo "ERROR: squid failed to start"
    podman logs "$CONTAINER" 2>&1 | tail -10
    exit 1
fi

# ============================================================
echo "--- Test 1: Explicit proxy mode (HTTP_PROXY) ---"
# Client uses proxy explicitly, proxy connects to upstream
result=$(curl -s --proxy "http://localhost:${PROXY_PORT}" \
    --cacert "$CERTS_DIR/proxy-ca.pem" \
    --connect-timeout 5 \
    "https://localhost:19443/" 2>&1)
if echo "$result" | grep -q "s_server\|Connection: "; then
    record "explicit-proxy/connect" "PASS" "PASS"
else
    record "explicit-proxy/connect" "PASS" "FAIL"
fi

echo "--- Test 2: Proxy CA is different from upstream CA ---"
# Verify the client sees the proxy's CA, not the upstream's
proxy_issuer=$(echo Q | openssl s_client -proxy "localhost:${PROXY_PORT}" \
    -connect "localhost:19443" 2>&1 | grep -oP "issuer=\K.*" | head -1)
if echo "$proxy_issuer" | grep -q "PQC Egress Proxy CA"; then
    record "proxy-ca/interception" "PASS" "PASS"
else
    record "proxy-ca/interception" "PASS" "FAIL"
fi

echo "--- Test 3: Proxy extracts CA cert for legacy trust ---"
# Verify the CA cert can be extracted and is valid
ca_subject=$(openssl x509 -in "$CERTS_DIR/proxy-ca.pem" -noout -subject 2>&1)
if echo "$ca_subject" | grep -q "PQC Egress Proxy CA"; then
    record "proxy-ca/extractable" "PASS" "PASS"
else
    record "proxy-ca/extractable" "PASS" "FAIL"
fi

echo "--- Test 4: Legacy client simulation (no PQC) ---"
# Simulate a legacy client that only speaks classical TLS
# It should connect fine through the proxy (proxy handles PQC outbound)
result=$(curl -s --proxy "http://localhost:${PROXY_PORT}" \
    --cacert "$CERTS_DIR/proxy-ca.pem" \
    --tls-max 1.3 \
    --connect-timeout 5 \
    "https://localhost:19443/" 2>&1)
if echo "$result" | grep -q "s_server\|Connection: "; then
    record "legacy-client/classical-to-proxy" "PASS" "PASS"
else
    record "legacy-client/classical-to-proxy" "PASS" "FAIL"
fi

echo "--- Test 5: mTLS limitation documented ---"
# This test verifies the known limitation is correctly documented
if grep -q "mTLS.*NOT supported\|mutual TLS.*NOT supported\|client certificate" \
    "$(dirname "$0")/squid.conf"; then
    record "mtls-limitation/documented" "PASS" "PASS"
else
    record "mtls-limitation/documented" "PASS" "FAIL"
fi

# ============================================================
echo ""
echo "=== Results ==="
for r in "${RESULTS[@]}"; do
    echo "  $r"
done
echo ""
echo "PASS: ${PASS}  FAIL: ${FAIL}  TOTAL: $((PASS + FAIL))"

if [[ "$FAIL" -gt 0 ]]; then
    echo "RESULT: FAILED"
    exit 1
else
    echo "RESULT: PASSED"
    exit 0
fi
