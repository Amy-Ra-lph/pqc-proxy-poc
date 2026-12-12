#!/bin/bash
# IdM server install for the IdM PQC EnMaaS testbed.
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

# Persist admin credentials BEFORE the install check. Two install paths:
#   a) fresh VM: this script installs IPA below
#   b) idm-ci prep phase already ran ipa-server-install (its own playbook,
#      possibly with DNS) — this script then only reconciles fixtures and
#      cert. The pw file must exist either way or setup-delegation-rules.sh
#      and others die later.
if [[ ! -f "$ADMIN_PW_FILE" ]]; then
    echo -n "$ADMIN_PW" > "$ADMIN_PW_FILE"
fi
chmod 600 "$ADMIN_PW_FILE"

# Hostname must be the lab FQDN before ipa-server-install. Skip the rename
# on the prep-installed path (hostname already matches the metadata domain).
if [[ "$(hostname -f)" != "$IDM_HOST" ]] && ! systemctl is-active --quiet ipa 2>/dev/null; then
    hostnamectl set-hostname "$IDM_HOST"
    log "hostname set to ${IDM_HOST}"
fi

# Idempotence: live IdM => only reconcile fixtures
already_installed() {
    systemctl is-active --quiet ipa 2>/dev/null
}

if ! already_installed; then
    log "installing FreeIPA server (unattended)"
    rpm -q ipa-server >/dev/null 2>&1 || dnf install -y ipa-server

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
    log "IdM already installed (prep phase?) — reconciling fixtures only"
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

# Admin `ipa passwd` resets mark the password EXPIRED (change-at-next-logon)
# — E2E-02a kinit died with "Attempting password change" (build #17748).
# Complete the one-time change NOW: current pw, then new pw twice (same value),
# then drop the credential. Must run AFTER all admin-cache-dependent ipa calls
# above (kerberos cache belongs to the test user until kdestroy).
complete_pw_change() {
    local principal="$1" pw="$2"
    printf '%s\n%s\n%s\n' "${pw}" "${pw}" "${pw}" \
        | kinit "${principal}@${REALM}" >/dev/null 2>&1 \
        && log "password change completed for ${principal}" \
        || log "WARN: one-time change did not complete for ${principal}"
    kdestroy 2>/dev/null || true
}
complete_pw_change "$TEST_USER" "$TEST_USER_PW"
complete_pw_change bob "Secret123"

# --- stunnel server certificate (consumed by setup-stunnel-server.sh) ------
ensure_cert_dir /etc/stunnel/certs
ensure_cert_dir /etc/stunnel/private
if [[ -f /etc/stunnel/certs/idm.pem ]] && ipa-getcert list -f /etc/stunnel/certs/idm.pem 2>/dev/null | grep -q "status: MONITORING"; then
    log "stunnel cert already monitored by certmonger"
else
    ipa-getcert request \
        -f /etc/stunnel/certs/idm.pem \
        -k /etc/stunnel/private/idm.key \
        -K "ldap/${IDM_HOST}" \
        -N "CN=${IDM_HOST}" \
        -D "$IDM_HOST"
    # Poll for MONITORING: RHEL 10.2 certmonger dropped `-w` from `list`,
    # so wait via a bounded loop instead (90x2s = 180s ceiling; build #17683
    # showed 120s can be short — dump request state so failures in the
    # ephemeral CI VM are diagnosable from the console log alone)
    for i in $(seq 1 90); do
        _state=$(ipa-getcert list -f /etc/stunnel/certs/idm.pem 2>/dev/null)
        grep -q 'status: MONITORING' <<<"$_state" && break
        if (( i % 15 == 0 )); then
            log "cert wait ${i}x2s, request state:"
            sed -n '1,12p' <<<"$_state" | sed 's/^/    /'
        fi
        sleep 2
    done
    if ! ipa-getcert list -f /etc/stunnel/certs/idm.pem 2>/dev/null \
            | grep -q 'status: MONITORING'; then
        log "FINAL certmonger request state (verbose):"
        ipa-getcert list -v -f /etc/stunnel/certs/idm.pem 2>&1 | sed 's/^/    /'
        die "certmonger did not issue stunnel cert within 180s"
    fi
fi
chmod 640 /etc/stunnel/private/idm.key

kdestroy || true

log "idm host setup complete"
setup_ready idm
