#!/bin/bash
# RH Only — Test 3 (handoff): S4U2Proxy delegation through the PQC proxy.
# Runs on: configured RHEL 8 client (full-stack host; handoff Test 4 covers
# running this together with test-ldap-tunnel.sh).
# Exit code = number of failed checks.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

log "=== S4U2Proxy delegation test ($(hostname -f)) ==="

TARGET_URL="https://${PROXY_HOST}/api/whoami"

# --- Prerequisite: valid TGT (S4U2Proxy starts from the user's ticket) ------
CCACHE=$(mktemp -u /tmp/pqc-deleg-cc.XXXXXX)
rm -f "$CCACHE"
if echo "$TEST_USER_PW" | KRB5CCNAME="FILE:${CCACHE}" timeout 30 kinit "${TEST_USER}@${REALM}" >/dev/null 2>&1; then
    log "have TGT for ${TEST_USER}@${REALM}"
else
    result "kinit prerequisite for delegation test" false
    echo ""
    echo "delegation: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
    exit "$FAIL"
fi

# --- Readiness: proxy HTTPS up (waiting ≠ passing) ---------------------------
wait_port "$PROXY_HOST" 443 30 \
    && result "PQC proxy https reachable (${PROXY_HOST}:443)" true \
    || { result "PQC proxy https reachable (${PROXY_HOST}:443)" false
         echo "  proxy DOWN — aborting remaining checks"
         echo ""
         echo "delegation: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
         exit "$FAIL"; }

# --- TLS verification material ------------------------------------------------
if [[ -f /etc/openldap/idm-ca.crt ]]; then
    CURL_TLS=(--cacert /etc/openldap/idm-ca.crt)
    log "verifying server cert against IdM CA"
else
    CURL_TLS=(-k)
    log "WARN: IdM CA cert absent — curl -k (lab only)"
fi

# --- Check 1: SPNEGO through the proxy, delegated identity preserved ---------
# 401 challenge first, then --negotiate retry.
BODY_FILE=$(mktemp)
HTTP_CODE=$(KRB5CCNAME="FILE:${CCACHE}" timeout 30 curl -s \
    "${CURL_TLS[@]}" --negotiate -u : \
    -o "$BODY_FILE" -w '%{http_code}' "$TARGET_URL" || true)
BODY=$(cat "$BODY_FILE" 2>/dev/null)
rm -f "$BODY_FILE"

# NB: leak pattern is the REAL proxy SPN (HTTP/pqc-proxy.example.test). The
# old "HTTP/proxy" literal never matched it — dead check.
if [[ "$HTTP_CODE" == "200" ]] \
   && echo "$BODY" | grep -q "PRINCIPAL=${TEST_USER}@${REALM}" \
   && ! echo "$BODY" | grep -qi "HTTP/${PROXY_HOST}"; then
    result "delegation returns user principal (200, PRINCIPAL=${TEST_USER}@${REALM})" true
elif [[ "$HTTP_CODE" != "200" ]]; then
    echo "    HTTP ${HTTP_CODE}; expected 200"
    result "delegation returns user principal" false
else
    echo "    got body: $(echo "$BODY" | head -2)"
    result "delegation returns user principal" false
fi

# --- Check 2: proxy identity did NOT leak (proxy principal = broken flow) ----
if [[ -n "${BODY:-}" ]] && echo "$BODY" | grep -qi "HTTP/${PROXY_HOST}"; then
    echo "    backend saw ${BODY}"
    result "backend did NOT authenticate as the proxy" false
elif [[ "$HTTP_CODE" == "200" ]]; then
    result "backend did NOT authenticate as the proxy" true
else
    skip "backend did NOT authenticate as the proxy" "no 200 body to inspect"
fi

# --- Check 3: PQC key exchange on the proxy frontend --------------------------
SCLIENT_OUT=$(echo | timeout 10 openssl s_client -connect "${PROXY_HOST}:443" -groups X25519MLKEM768 2>&1 || true)
echo "$SCLIENT_OUT" | grep -q "X25519MLKEM768" \
    && result "PQC negotiation on proxy frontend (X25519MLKEM768)" true \
    || { echo "    got: $(echo "$SCLIENT_OUT" | grep -iE 'group|cipher' | head -2)"; result "PQC negotiation on proxy frontend (X25519MLKEM768)" false; }

# --- Check 4: KDC-side S4U2Proxy evidence --------------------------------------
if ssh "${SSH_OPTS[@]}" "root@${IDM_HOST}" true >/dev/null 2>&1; then
    KDC_EVID=$(ssh "${SSH_OPTS[@]}" "root@${IDM_HOST}" \
        "journalctl -u krb5kdc --since '-10 min' --no-pager 2>/dev/null | grep -ciE 's4u2proxy|constrained|DelegateTo|ok-to-auth-as-delegate'" || true)
    if [[ "${KDC_EVID:-0}" -gt 0 ]]; then
        result "KDC log shows S4U2Proxy protocol evidence" true
    else
        result "KDC log shows S4U2Proxy protocol evidence" false
        echo "    (grep count was: '${KDC_EVID}' — check journalctl verbosity on the KDC host)"
    fi
else
    skip "KDC log shows S4U2Proxy protocol evidence" "no ssh access to ${IDM_HOST}"
fi

kdestroy -c "FILE:${CCACHE}" 2>/dev/null || true
rm -f "$CCACHE"

echo ""
echo "delegation: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
exit "$FAIL"
