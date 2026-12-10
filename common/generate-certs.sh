#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CERT_DIR="${SCRIPT_DIR}/../certs"

mkdir -p "$CERT_DIR"

if [[ -f "$CERT_DIR/proxy.crt" && -f "$CERT_DIR/proxy.key" && -f "$CERT_DIR/ca.crt" ]]; then
    echo "Certs already exist in $CERT_DIR — skipping generation (delete to regenerate)"
    exit 0
fi

echo "=== Generating self-signed CA (ECDSA P-256) ==="
openssl ecparam -genkey -name prime256v1 -noout -out "$CERT_DIR/ca.key"
openssl req -new -x509 -key "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" \
    -days 365 -subj "/CN=PQC Proxy PoC CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

echo "=== Generating proxy cert signed by CA ==="
openssl ecparam -genkey -name prime256v1 -noout -out "$CERT_DIR/proxy.key"
openssl req -new -key "$CERT_DIR/proxy.key" -out "$CERT_DIR/proxy.csr" \
    -subj "/CN=pqc-proxy"

openssl x509 -req -in "$CERT_DIR/proxy.csr" \
    -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
    -out "$CERT_DIR/proxy.crt" -days 365 \
    -extfile <(cat <<EOF
subjectAltName = DNS:localhost, DNS:*.dns.podman, IP:127.0.0.1
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
EOF
)

# HAProxy needs combined cert+key PEM
cat "$CERT_DIR/proxy.crt" "$CERT_DIR/proxy.key" > "$CERT_DIR/proxy.pem"

rm -f "$CERT_DIR/proxy.csr" "$CERT_DIR/ca.srl"

# Remove CA private key — no longer needed after signing
rm -f "$CERT_DIR/ca.key"

# Make certs readable by non-root container users (PoC only —
# production uses certmonger/HSM with proper ownership)
chmod 644 "$CERT_DIR"/*.crt "$CERT_DIR"/*.key "$CERT_DIR"/*.pem

echo "=== Certs generated in $CERT_DIR ==="
echo "  ca.crt     — CA certificate (CA key removed after signing)"
echo "  proxy.crt  — proxy certificate (signed by CA)"
echo "  proxy.key  — proxy private key"
echo "  proxy.pem  — combined cert+key for HAProxy"
