#!/bin/bash
set -euo pipefail
KEY_DIR="$(cd "$(dirname "$0")" && pwd)/keys"
mkdir -p "$KEY_DIR"

if [[ -f "$KEY_DIR/db.key" && -f "$KEY_DIR/db.crt" ]]; then
    echo "SB keys already exist in $KEY_DIR — delete to regenerate"
    exit 0
fi

openssl req -new -x509 -newkey rsa:2048 -nodes \
    -keyout "$KEY_DIR/db.key" -out "$KEY_DIR/db.crt" \
    -days 3650 -subj "/CN=PQC Proxy PoC Secure Boot (TEST ONLY)" \
    -addext "extendedKeyUsage=codeSigning"
chmod 600 "$KEY_DIR/db.key"
echo "Test Secure Boot keys generated in $KEY_DIR"
echo "WARNING: These are PoC-only keys. Production deployments must use their own."
