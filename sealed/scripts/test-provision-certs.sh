#!/bin/bash
set -euo pipefail
PASS=0; FAIL=0
result() { if [[ "$2" == "true" ]]; then echo "  ✓ $1"; PASS=$((PASS+1)); else echo "  ✗ $1"; FAIL=$((FAIL+1)); fi; }

SCRIPT="$(cd "$(dirname "$0")" && pwd)/provision-certs.sh"
TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

# Test 1: selfsigned stunnel — creates cert + key
bash "$SCRIPT" --mode selfsigned --type stunnel --cert-base "$TMPDIR/t1" --fqdn test.example.com
result "selfsigned stunnel: cert exists" "$([[ -s "$TMPDIR/t1/stunnel/cert.pem" ]] && echo true || echo false)"
result "selfsigned stunnel: key exists" "$([[ -s "$TMPDIR/t1/stunnel/key.pem" ]] && echo true || echo false)"
result "selfsigned stunnel: key perms 600" "$([[ "$(stat -c %a "$TMPDIR/t1/stunnel/key.pem")" == "600" ]] && echo true || echo false)"

# Test 2: selfsigned haproxy — creates combined.pem
bash "$SCRIPT" --mode selfsigned --type haproxy --cert-base "$TMPDIR/t2" --fqdn test.example.com
result "selfsigned haproxy: combined.pem exists" "$([[ -s "$TMPDIR/t2/haproxy/combined.pem" ]] && echo true || echo false)"
# combined.pem must have cert before key (BEGIN CERTIFICATE before BEGIN PRIVATE KEY)
FIRST_MARKER=$(grep -m1 'BEGIN' "$TMPDIR/t2/haproxy/combined.pem")
result "selfsigned haproxy: cert-before-key" "$([[ "$FIRST_MARKER" == *"CERTIFICATE"* ]] && echo true || echo false)"

# Test 3: selfsigned ssh — creates host keys (--cert-base override for testability)
bash "$SCRIPT" --mode selfsigned --type ssh --cert-base "$TMPDIR/t3" --fqdn test.example.com
result "selfsigned ssh: ed25519 key exists" "$([[ -s "$TMPDIR/t3/ssh-host-keys/ssh_host_ed25519_key" ]] && echo true || echo false)"
result "selfsigned ssh: rsa key exists" "$([[ -s "$TMPDIR/t3/ssh-host-keys/ssh_host_rsa_key" ]] && echo true || echo false)"

# Test 4: idempotency — running selfsigned twice doesn't fail
bash "$SCRIPT" --mode selfsigned --type stunnel --cert-base "$TMPDIR/t1" --fqdn test.example.com
result "idempotent re-run: no error" "true"

# Test 5: auto mode without IPA → falls back to selfsigned
AUTO_OUT=$(bash "$SCRIPT" --mode auto --type stunnel --cert-base "$TMPDIR/t5" --fqdn test.example.com 2>&1 || true)
result "auto without IPA: falls back to selfsigned" "$([[ "$AUTO_OUT" == *"selfsigned"* ]] && echo true || echo false)"

echo ""; echo "provision-certs: ${PASS} passed, ${FAIL} failed"
exit "$FAIL"
