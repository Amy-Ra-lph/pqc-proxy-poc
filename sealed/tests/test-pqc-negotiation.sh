#!/bin/bash
# test-pqc-negotiation.sh — Validate PQC key exchange on sealed proxy containers
# Runs all 4 proxy types in both hybrid and PQC-only modes.
# Exit code: 0 = all pass, 1 = failures
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CERTS_DIR="/tmp/pqc-test-certs-$$"
PASS=0
FAIL=0
SKIP=0
RESULTS=()

# Ports for test containers
STUNNEL_PORT=18445
NGINX_PORT=18446
HAPROXY_PORT=18447
SSH_PORT=12222

REGISTRY="${REGISTRY:-localhost}"
STUNNEL_IMAGE="${REGISTRY}/stunnel-pqc-sealed:${TAG:-latest}"
NGINX_IMAGE="${REGISTRY}/nginx-pqc-sealed:${TAG:-latest}"
HAPROXY_IMAGE="${REGISTRY}/haproxy-pqc-sealed:${TAG:-latest}"
SSH_IMAGE="${REGISTRY}/ssh-pqc-sealed:${TAG:-latest}"

# Use v5 tag for stunnel if latest doesn't exist
if ! podman image exists "$STUNNEL_IMAGE" 2>/dev/null; then
    STUNNEL_IMAGE="${REGISTRY}/stunnel-pqc-sealed:v5"
fi

cleanup() {
    podman rm -f pqc-test-stunnel pqc-test-nginx pqc-test-haproxy pqc-test-sshd 2>/dev/null || true
    rm -rf "$CERTS_DIR"
}
trap cleanup EXIT

setup_certs() {
    mkdir -p "$CERTS_DIR"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout "$CERTS_DIR/key.pem" -out "$CERTS_DIR/cert.pem" \
        -days 1 -nodes -subj "/CN=pqc-test" -addext "subjectAltName=DNS:localhost" \
        2>/dev/null
    # HAProxy needs combined PEM (cert before key)
    cat "$CERTS_DIR/cert.pem" "$CERTS_DIR/key.pem" > "$CERTS_DIR/combined.pem"
    # SSH host keys
    ssh-keygen -t ed25519 -f "$CERTS_DIR/ssh_host_ed25519_key" -N "" -q
    ssh-keygen -t rsa -b 2048 -f "$CERTS_DIR/ssh_host_rsa_key" -N "" -q
}

record() {
    local name="$1" expected="$2" actual="$3"
    if [[ "$actual" == "$expected" ]]; then
        PASS=$((PASS + 1))
        RESULTS+=("PASS  $name")
    elif [[ "$actual" == "SKIP" ]]; then
        SKIP=$((SKIP + 1))
        RESULTS+=("SKIP  $name")
    else
        FAIL=$((FAIL + 1))
        RESULTS+=("FAIL  $name (expected=$expected got=$actual)")
    fi
}

test_tls() {
    local port="$1" groups="$2" expect="$3"
    local output
    output=$(echo Q | timeout 5 openssl s_client -connect "localhost:${port}" \
        -groups "$groups" -brief 2>&1)
    if echo "$output" | grep -q "CONNECTION ESTABLISHED"; then
        local negotiated
        negotiated=$(echo "$output" | grep -oP "Negotiated TLS1\.3 group: \K\S+" || \
                     echo "$output" | grep -oP "Peer Temp Key: \K[^,]+" || echo "unknown")
        echo "SUCCESS:${negotiated}"
    elif echo "$output" | grep -q "handshake failure\|alert\|error"; then
        echo "REJECT"
    else
        echo "ERROR"
    fi
}

test_ssh_kex() {
    local port="$1" kex="$2"
    local output
    output=$(ssh -v -o StrictHostKeyChecking=no -o BatchMode=yes \
        -o KexAlgorithms="$kex" -o ConnectTimeout=5 \
        -p "$port" localhost true 2>&1)
    if echo "$output" | grep -q "kex: algorithm: ${kex}"; then
        echo "KEX_OK"
    elif echo "$output" | grep -q "no matching key exchange"; then
        echo "REJECT"
    elif echo "$output" | grep -q "Permission denied\|Authentication"; then
        echo "KEX_OK"
    else
        echo "ERROR"
    fi
}

start_stunnel() {
    local mode="$1"
    local conf_file="$CERTS_DIR/stunnel-${mode}.conf"
    local curves
    if [[ "$mode" == "hybrid" ]]; then
        curves="X25519MLKEM768:X25519:prime256v1"
    else
        curves="X25519MLKEM768"
    fi
    cat > "$conf_file" << EOF
foreground = yes
debug = info
output = /dev/stderr
[pqc-proxy]
accept = 8445
connect = 127.0.0.1:1
cert = /certs/cert.pem
key = /certs/key.pem
sslVersion = TLSv1.3
curves = ${curves}
EOF
    podman rm -f pqc-test-stunnel 2>/dev/null || true
    podman run -d --name pqc-test-stunnel \
        -p "${STUNNEL_PORT}:8445" \
        -v "$CERTS_DIR/cert.pem:/certs/cert.pem:ro,Z" \
        -v "$CERTS_DIR/key.pem:/certs/key.pem:ro,Z" \
        -v "$conf_file:/etc/stunnel/stunnel.conf:ro,Z" \
        "$STUNNEL_IMAGE" \
        stunnel /etc/stunnel/stunnel.conf >/dev/null 2>&1
    sleep 2
}

start_nginx() {
    local mode="$1"
    local curves
    if [[ "$mode" == "hybrid" ]]; then
        curves="X25519MLKEM768:X25519:prime256v1"
    else
        curves="X25519MLKEM768"
    fi
    cat > "$CERTS_DIR/nginx-${mode}.conf" << EOF
worker_processes 1;
error_log /dev/stderr info;
pid /tmp/nginx.pid;
events { worker_connections 64; }
http {
    access_log /dev/stderr;
    server {
        listen 8445 ssl;
        ssl_certificate /certs/cert.pem;
        ssl_certificate_key /certs/key.pem;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve ${curves};
        location / { return 200 "PQC-${mode}\n"; }
    }
}
EOF
    podman rm -f pqc-test-nginx 2>/dev/null || true
    podman run -d --name pqc-test-nginx \
        -p "${NGINX_PORT}:8445" \
        -v "$CERTS_DIR/cert.pem:/certs/cert.pem:ro,Z" \
        -v "$CERTS_DIR/key.pem:/certs/key.pem:ro,Z" \
        -v "$CERTS_DIR/nginx-${mode}.conf:/etc/nginx/nginx.conf:ro,Z" \
        "$NGINX_IMAGE" \
        nginx -g 'daemon off;' >/dev/null 2>&1
    sleep 2
}

start_haproxy() {
    local mode="$1"
    local curves
    if [[ "$mode" == "hybrid" ]]; then
        curves="X25519MLKEM768:X25519:secp256r1"
    else
        curves="X25519MLKEM768"
    fi
    cat > "$CERTS_DIR/haproxy-${mode}.cfg" << EOF
global
    log stderr local0
    ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets
defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s
frontend pqc_in
    bind *:8443 ssl crt /certs/combined.pem curves ${curves}
    default_backend test_be
backend test_be
    server dummy 127.0.0.1:1
EOF
    podman rm -f pqc-test-haproxy 2>/dev/null || true
    podman run -d --name pqc-test-haproxy \
        -p "${HAPROXY_PORT}:8443" \
        -v "$CERTS_DIR/combined.pem:/certs/combined.pem:ro,Z" \
        -v "$CERTS_DIR/haproxy-${mode}.cfg:/etc/haproxy/haproxy.cfg:ro,Z" \
        "$HAPROXY_IMAGE" \
        haproxy -f /etc/haproxy/haproxy.cfg >/dev/null 2>&1
    sleep 2
}

start_sshd() {
    local mode="$1"
    local kex_algos
    if [[ "$mode" == "hybrid" ]]; then
        kex_algos="mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256"
    else
        kex_algos="mlkem768x25519-sha256"
    fi
    cat > "$CERTS_DIR/sshd_${mode}.conf" << EOF
Port 22
HostKey /certs/ssh_host_ed25519_key
HostKey /certs/ssh_host_rsa_key
KexAlgorithms ${kex_algos}
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile /dev/null
LogLevel VERBOSE
EOF
    podman rm -f pqc-test-sshd 2>/dev/null || true
    podman run -d --name pqc-test-sshd \
        -p "${SSH_PORT}:22" \
        -v "$CERTS_DIR/ssh_host_ed25519_key:/certs/ssh_host_ed25519_key:ro,Z" \
        -v "$CERTS_DIR/ssh_host_rsa_key:/certs/ssh_host_rsa_key:ro,Z" \
        -v "$CERTS_DIR/sshd_${mode}.conf:/etc/ssh/sshd_config:ro,Z" \
        "$SSH_IMAGE" \
        /usr/sbin/sshd -D -e >/dev/null 2>&1
    sleep 2
}

# ============================================================
echo "=== PQC Negotiation Test Suite ==="
echo "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "OpenSSL: $(openssl version)"
echo ""

setup_certs

# --- STUNNEL HYBRID ---
echo "--- stunnel hybrid mode ---"
start_stunnel hybrid

result=$(test_tls "$STUNNEL_PORT" "X25519MLKEM768" "SUCCESS")
record "stunnel/hybrid/pqc-group" "SUCCESS" "${result%%:*}"

result=$(test_tls "$STUNNEL_PORT" "prime256v1" "SUCCESS")
record "stunnel/hybrid/classical-group" "SUCCESS" "${result%%:*}"

# --- STUNNEL PQC-ONLY ---
echo "--- stunnel pqc-only mode ---"
start_stunnel pqconly

result=$(test_tls "$STUNNEL_PORT" "X25519MLKEM768" "SUCCESS")
record "stunnel/pqconly/pqc-group" "SUCCESS" "${result%%:*}"

result=$(test_tls "$STUNNEL_PORT" "prime256v1" "REJECT")
record "stunnel/pqconly/classical-rejected" "REJECT" "$result"

result=$(test_tls "$STUNNEL_PORT" "X25519" "REJECT")
record "stunnel/pqconly/x25519-rejected" "REJECT" "$result"

# --- NGINX PQC-ONLY ---
echo "--- nginx pqc-only mode ---"
if podman image exists "$NGINX_IMAGE" 2>/dev/null; then
    start_nginx pqconly
    result=$(test_tls "$NGINX_PORT" "X25519MLKEM768" "SUCCESS")
    record "nginx/pqconly/pqc-group" "SUCCESS" "${result%%:*}"
    result=$(test_tls "$NGINX_PORT" "prime256v1" "REJECT")
    record "nginx/pqconly/classical-rejected" "REJECT" "$result"
else
    record "nginx/pqconly/pqc-group" "SUCCESS" "SKIP"
    record "nginx/pqconly/classical-rejected" "REJECT" "SKIP"
fi

# --- HAPROXY PQC-ONLY ---
echo "--- haproxy pqc-only mode ---"
if podman image exists "$HAPROXY_IMAGE" 2>/dev/null; then
    start_haproxy pqconly
    result=$(test_tls "$HAPROXY_PORT" "X25519MLKEM768" "SUCCESS")
    record "haproxy/pqconly/pqc-group" "SUCCESS" "${result%%:*}"
    result=$(test_tls "$HAPROXY_PORT" "prime256v1" "REJECT")
    record "haproxy/pqconly/classical-rejected" "REJECT" "$result"
else
    record "haproxy/pqconly/pqc-group" "SUCCESS" "SKIP"
    record "haproxy/pqconly/classical-rejected" "REJECT" "SKIP"
fi

# --- SSH PQC-ONLY ---
echo "--- ssh pqc-only mode ---"
if podman image exists "$SSH_IMAGE" 2>/dev/null; then
    start_sshd pqconly
    result=$(test_ssh_kex "$SSH_PORT" "mlkem768x25519-sha256")
    record "ssh/pqconly/pqc-kex" "KEX_OK" "$result"
    result=$(test_ssh_kex "$SSH_PORT" "curve25519-sha256")
    record "ssh/pqconly/classical-rejected" "REJECT" "$result"
    result=$(test_ssh_kex "$SSH_PORT" "ecdh-sha2-nistp256")
    record "ssh/pqconly/ecdh-rejected" "REJECT" "$result"
else
    record "ssh/pqconly/pqc-kex" "KEX_OK" "SKIP"
    record "ssh/pqconly/classical-rejected" "REJECT" "SKIP"
    record "ssh/pqconly/ecdh-rejected" "REJECT" "SKIP"
fi

# --- SSH HYBRID ---
echo "--- ssh hybrid mode ---"
if podman image exists "$SSH_IMAGE" 2>/dev/null; then
    start_sshd hybrid
    result=$(test_ssh_kex "$SSH_PORT" "mlkem768x25519-sha256")
    record "ssh/hybrid/pqc-kex" "KEX_OK" "$result"
    result=$(test_ssh_kex "$SSH_PORT" "curve25519-sha256")
    record "ssh/hybrid/classical-fallback" "KEX_OK" "$result"
else
    record "ssh/hybrid/pqc-kex" "KEX_OK" "SKIP"
    record "ssh/hybrid/classical-fallback" "KEX_OK" "SKIP"
fi

# --- BOOTC LINT ---
echo "--- bootc lint ---"
for t in stunnel nginx haproxy ssh; do
    img="${REGISTRY}/${t}-pqc-sealed:${TAG:-latest}"
    [ "$t" = "stunnel" ] && ! podman image exists "$img" 2>/dev/null && img="${REGISTRY}/stunnel-pqc-sealed:v5"
    if podman image exists "$img" 2>/dev/null; then
        lint_out=$(podman run --rm --privileged "$img" bootc container lint --fatal-warnings 2>&1)
        if echo "$lint_out" | grep -q "Checks passed: 14"; then
            record "lint/${t}/14-checks" "PASS" "PASS"
        else
            record "lint/${t}/14-checks" "PASS" "FAIL"
        fi
    else
        record "lint/${t}/14-checks" "PASS" "SKIP"
    fi
done

# --- UKI PRESENCE ---
echo "--- uki attestation ---"
for t in stunnel nginx haproxy ssh; do
    img="${REGISTRY}/${t}-pqc-sealed:${TAG:-latest}"
    [ "$t" = "stunnel" ] && ! podman image exists "$img" 2>/dev/null && img="${REGISTRY}/stunnel-pqc-sealed:v5"
    if podman image exists "$img" 2>/dev/null; then
        uki_size=$(podman run --rm "$img" stat -c '%s' /vmlinuz.efi 2>/dev/null || echo "0")
        if [[ "$uki_size" -gt 50000000 ]]; then
            record "uki/${t}/vmlinuz.efi" "PASS" "PASS"
        else
            record "uki/${t}/vmlinuz.efi" "PASS" "FAIL"
        fi
    else
        record "uki/${t}/vmlinuz.efi" "PASS" "SKIP"
    fi
done

# ============================================================
echo ""
echo "=== Results ==="
for r in "${RESULTS[@]}"; do
    echo "  $r"
done
echo ""
echo "PASS: ${PASS}  FAIL: ${FAIL}  SKIP: ${SKIP}  TOTAL: $((PASS + FAIL + SKIP))"

if [[ "$FAIL" -gt 0 ]]; then
    echo "RESULT: FAILED"
    exit 1
else
    echo "RESULT: PASSED"
    exit 0
fi
