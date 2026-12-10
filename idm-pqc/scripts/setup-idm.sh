#!/bin/bash
# RH Only — IdM server install for the IdM PQC EnMaaS testbed.
# Runs on: idm-server (RHEL 10.2). Idempotent — safe to re-run.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

require_root
require_host "$IDM_HOST"
ensure_etchosts

ADMIN_PW="Secret123"
SETUP_MARKER="/var/lib/.idm-setup-done"

# Hostname must be the lab FQDN before ipa-server-install
if [[ "$(hostname -f)" != "$IDM_HOST" ]]; then
    hostnamectl set-hostname "$IDM_HOST"
    log "hostname set to ${IDM_HOST}"
fi

# Idempotence: live IdM + marker => only reconcile fixtures
already_installed() {
    [[ -f "$ADMIN_PW_FILE" && -f "$SETUP_MARKER" ]] && systemctl is-active --quiet ipa
}

if ! already_installed; then
    log "installing FreeIPA server (unattended)"
    rpm -q ipa-server >/dev/null 2>&1 || dnf install -y ipa-server

    # Persist admin credentials before install (ipa CLI and later scripts use it)
    echo -n "$ADMIN_PW" > "$ADMIN_PW_FILE"
    chmod 600 "$ADMIN_PW_FILE"

    ipa-server-install \
        --hostname "$IDM_HOST" \
        --domain "$DOMAIN" \
        --realm "$REALM" \
        --admin-password "$ADMIN_PW" \
        --ds-password "$ADMIN_PW" \
        --mkhomedir \
        --no-ntp \
        --unattended

    touch "$SETUP_MARKER"
else
    log "IdM already installed — reconciling fixtures only"
fi

# Authenticate for fixture reconciliation
KRB5_CONFIG="${KRB5_CONFIG:-/etc/krb5.conf}"
echo "$ADMIN_PW" | kinit admin@"$REALM" >/dev/null

# --- Test users and group (idempotent) -------------------------------------
if ipa user-show "$TEST_USER" >/dev/null 2>&1; then
    log "user ${TEST_USER} exists"
else
    ipa user-add "$TEST_USER" --first=Alice --last=PQC
    log "user ${TEST_USER} created"
fi
# Always reset: admin reset is idempotent, and an expired/changed password
# would fail every kinit downstream. ONE positional arg; password via stdin.
echo "$TEST_USER_PW" | ipa passwd "$TEST_USER"

if ipa user-show bob >/dev/null 2>&1; then
    log "user bob exists"
else
    ipa user-add bob --first=Bob --last=PQC
    log "user bob created"
fi
echo "Secret123" | ipa passwd bob

if ipa group-show pqc-test-users >/dev/null 2>&1; then
    log "group pqc-test-users exists"
else
    ipa group-add pqc-test-users --desc="IdM PQC test users"
fi
ipa group-add-member pqc-test-users --users="$TEST_USER" >/dev/null 2>&1 || true

# --- stunnel server certificate (consumed by setup-stunnel-server.sh) ------
mkdir -p /etc/stunnel/certs /etc/stunnel/private
if [[ -f /etc/stunnel/certs/idm.pem ]] && ipa-getcert list -f /etc/stunnel/certs/idm.pem 2>/dev/null | grep -q "status: MONITORING"; then
    log "stunnel cert already monitored by certmonger"
else
    ipa-getcert request \
        -f /etc/stunnel/certs/idm.pem \
        -k /etc/stunnel/private/idm.key \
        -K "ldap/${IDM_HOST}" \
        -N "CN=${IDM_HOST}" \
        -D localhost
    # -w waits for issuance; timeout guards against a wedged certmonger
    timeout 120 ipa-getcert list -w -f /etc/stunnel/certs/idm.pem \
        || die "certmonger did not issue stunnel cert within 120s (ipa-getcert list for detail)"
fi
chmod 640 /etc/stunnel/private/idm.key

kdestroy || true

log "idm host setup complete"
setup_ready idm
