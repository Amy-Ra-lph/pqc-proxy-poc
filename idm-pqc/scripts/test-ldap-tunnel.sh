#!/bin/bash
# RH Only — Test 1 (handoff): LDAP operations through the PQC tunnel.
# Runs on: any configured legacy client (both modes) or a RHEL 10 baseline host.
# Mode-agnostic: reads the effective LDAP URI from /etc/openldap/ldap.conf.
# Exit code = number of failed checks.
set -uo pipefail   # tests count failures instead of aborting

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

log "=== LDAP PQC tunnel test ($(hostname -f)) ==="

# Fail fast if the client was never configured
[[ -f /etc/openldap/ldap.conf ]] || die "no /etc/openldap/ldap.conf — run setup-client.sh first"

LDAP_URI=$(grep -i '^URI' /etc/openldap/ldap.conf | awk '{print $2}' | head -1)
[[ -n "$LDAP_URI" ]] || die "could not read URI from /etc/openldap/ldap.conf"
log "effective URI: ${LDAP_URI} (configured by setup-client.sh)"

# Extract host:port for readiness check
URI_HOSTPORT=$(echo "$LDAP_URI" | sed -E 's#^ldap(s)?://##; s#/.*$##')
URI_HOST="${URI_HOSTPORT%%:*}"
if [[ "$URI_HOSTPORT" == *:* ]]; then
    URI_PORT="${URI_HOSTPORT##*:}"
elif [[ "$LDAP_URI" == ldaps://* ]]; then
    URI_PORT=636
else
    URI_PORT=389
fi

# --- Check 0: readiness (waiting ≠ passing) ----------------------------------
if wait_port "$URI_HOST" "$URI_PORT" 30; then
    result "tunnel endpoint reachable (${URI_HOST}:${URI_PORT})" true
else
    result "tunnel endpoint reachable (${URI_HOST}:${URI_PORT})" false
    echo "  endpoint DOWN — remaining checks will fail; aborting rather than hanging"
    echo "ldap-tunnel: ${PASS} passed, ${FAIL} failed"
    exit "$FAIL"
fi

# --- Check 1: authenticated ldapsearch through the chain ---------------------
OUT=$(timeout 30 ldapsearch -H "$LDAP_URI" -x \
    -D "$TEST_USER_DN" -w "$TEST_USER_PW" \
    -b "dc=${DOMAIN//./,dc=}" "(uid=${TEST_USER})" 2>&1 || true)
echo "$OUT" | grep -q "dn: uid=${TEST_USER}," \
    && result "authenticated ldapsearch via tunnel" true \
    || { echo "    got: $(echo "$OUT" | head -3)"; result "authenticated ldapsearch via tunnel" false; }

# --- Check 2: PQC negotiation on the idm-ward segment ------------------------
# Runs s_client from the PROXY host (the segment start). Explicit SKIP if we
# cannot ssh there — never silent.
if ssh "${SSH_OPTS[@]}" "root@${PROXY_HOST}" true >/dev/null 2>&1; then
    PQC_OUT=$(ssh "${SSH_OPTS[@]}" "root@${PROXY_HOST}" \
        "echo | timeout 10 openssl s_client -connect ${IDM_HOST}:${LDAPS_PQC_PORT} -groups X25519MLKEM768 2>&1" || true)
    echo "$PQC_OUT" | grep -q "X25519MLKEM768" \
        && result "PQC group negotiated on proxy->idm segment" true \
        || { echo "    got: $(echo "$PQC_OUT" | grep -iE 'group|cipher' | head -2)"; result "PQC group negotiated on proxy->idm segment" false; }
else
    skip "PQC group negotiated on proxy->idm segment" "no ssh access to ${PROXY_HOST} from $(hostname -f)"
fi

# --- Check 3: SSSD resolves a user through the tunnel (if configured) ---------
if [[ -f /etc/sssd/sssd.conf ]]; then
    systemctl is-active --quiet sssd 2>/dev/null || systemctl restart sssd 2>/dev/null || service sssd restart 2>/dev/null || true
    sleep 2
    if timeout 20 getent passwd "$TEST_USER" 2>/dev/null | grep -q "$TEST_USER" \
        || timeout 20 getent passwd "${TEST_USER}@${DOMAIN}" 2>/dev/null | grep -q "$TEST_USER"; then
        result "sssd resolves ${TEST_USER} through tunnel" true
    else
        result "sssd resolves ${TEST_USER} through tunnel" false
    fi
else
    skip "sssd resolves ${TEST_USER} through tunnel" "sssd not configured (--with-sssd not used)"
fi

echo ""
echo "ldap-tunnel: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
exit "$FAIL"
