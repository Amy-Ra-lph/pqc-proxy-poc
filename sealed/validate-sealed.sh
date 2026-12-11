#!/bin/bash
set -euo pipefail
PASS=0; FAIL=0
result() { if [[ "$2" == "true" ]]; then echo "  ✓ $1"; PASS=$((PASS+1)); else echo "  ✗ $1"; FAIL=$((FAIL+1)); fi; }

echo "=== Sealed PQC Images — Validation ==="

# 1. SB key generation
echo "--- Test: SB key generation ---"
bash sealed/generate-keys.sh
result "SB keys generated" "$([[ -f sealed/keys/db.key && -f sealed/keys/db.crt ]] && echo true || echo false)"

# 2. Cert provisioning (self-signed, all types)
echo "--- Test: cert provisioning ---"
bash sealed/scripts/test-provision-certs.sh && result "provision-certs tests" "true" || result "provision-certs tests" "false"

# 3. Sealed configs reference correct paths
echo "--- Test: config cert paths ---"
for type in stunnel nginx haproxy; do
    grep -rq '/var/lib/certs/' "sealed/config/${type}/" \
        && result "${type} config: /var/lib/certs path" "true" \
        || result "${type} config: /var/lib/certs path" "false"
done
grep -q '/var/lib/ssh-host-keys/' sealed/config/ssh/sshd_config \
    && result "ssh config: /var/lib/ssh-host-keys path" "true" \
    || result "ssh config: /var/lib/ssh-host-keys path" "false"

# 4. No secrets baked into Containerfiles (COPY of .key/.pem, excluding IPA CA in production template)
echo "--- Test: no secrets in Containerfiles ---"
for cf in sealed/Containerfile.base sealed/Containerfile.sealed sealed/Containerfile.production; do
    MATCHES=$(grep -E 'COPY.*\.(key|pem)' "$cf" 2>/dev/null | grep -v 'ca.pem' || true)
    if [[ -n "$MATCHES" ]]; then
        result "${cf##*/}: no secret COPY" "false"
    else
        result "${cf##*/}: no secret COPY" "true"
    fi
done

# 5. Build secrets use --mount=type=secret, never COPY or ARG
echo "--- Test: secrets via mount ---"
for cf in sealed/Containerfile.sealed sealed/Containerfile.production; do
    grep -q 'mount=type=secret' "$cf" \
        && result "${cf##*/}: uses --mount=type=secret" "true" \
        || result "${cf##*/}: uses --mount=type=secret" "false"
done

# 6. .gitignore covers keys
echo "--- Test: .gitignore ---"
git check-ignore sealed/keys/db.key >/dev/null 2>&1 \
    && result ".gitignore: keys ignored" "true" \
    || result ".gitignore: keys ignored" "false"

# 7. Ansible syntax check
echo "--- Test: Ansible syntax ---"
ANSIBLE_OK=true
for pb in deploy-idm deploy-selfsigned deploy-selfsigned-ca build-all verify-deployment full-lifecycle quick-test; do
    if [[ -f "sealed/ansible/playbooks/${pb}.yml" ]]; then
        (cd sealed/ansible && ansible-playbook --syntax-check "playbooks/${pb}.yml") >/dev/null 2>&1 \
            && result "${pb}: syntax OK" "true" \
            || { result "${pb}: syntax FAIL" "false"; ANSIBLE_OK=false; }
    fi
done

# 8. Sensitivity scan — check for internal hostnames/private paths only
# Customer names and classification markers are checked by CI workflow
echo "--- Test: sensitivity scan ---"
SCAN_EXIT=0
grep -rnE '/home/[a-z]+/(EnMaaS|DevSpace)' --include='*.md' --include='*.sh' --include='*.conf' \
    --include='*.cfg' --include='*.yaml' --include='*.yml' --include='*.json' \
    sealed/ 2>/dev/null | grep -v 'validate-sealed.sh' && SCAN_EXIT=1
grep -rnE '\.(psi|eng|corp)\.redhat\.com|gitlab\.cee\.redhat|jenkins-csb|brew\.' \
    --include='*.md' --include='*.sh' --include='*.conf' \
    --include='*.cfg' --include='*.yaml' --include='*.yml' --include='*.json' \
    sealed/ 2>/dev/null | grep -v 'validate-sealed.sh' && SCAN_EXIT=1
result "sensitivity scan: no violations" "$([[ $SCAN_EXIT -eq 0 ]] && echo true || echo false)"

# 9. Containerfiles reference correct base image
echo "--- Test: base image references ---"
grep -q 'rhel-bootc:10.3' sealed/Containerfile.base \
    && result "Containerfile.base: RHEL 10.3 base" "true" \
    || result "Containerfile.base: RHEL 10.3 base" "false"

# 10. ext4 root filesystem config present
grep -q 'type = "ext4"' sealed/config/00-ext4-default.toml \
    && result "ext4 root: config present" "true" \
    || result "ext4 root: config present" "false"

# 11. First-boot service exists and references provision-certs.sh
echo "--- Test: first-boot service ---"
grep -q 'provision-certs.sh' sealed/config/first-boot-certs.service \
    && result "first-boot service: calls provision-certs" "true" \
    || result "first-boot service: calls provision-certs" "false"
grep -q 'ConditionPathExists=!/var/lib/certs/.provisioned' sealed/config/first-boot-certs.service \
    && result "first-boot service: idempotent guard" "true" \
    || result "first-boot service: idempotent guard" "false"

echo ""
echo "Sealed validation: ${PASS} passed, ${FAIL} failed"
exit "$FAIL"
