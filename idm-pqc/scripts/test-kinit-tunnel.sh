#!/bin/bash
# Test 2 (handoff): Kerberos authentication through the PQC tunnel.
# Runs on: configured legacy client (centralized or strict mode).
# Exit code = number of failed checks.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

log "=== KDC PQC tunnel test ($(hostname -f)) ==="

[[ -f /etc/krb5.conf ]] || die "no /etc/krb5.conf — run setup-client.sh first"

# Expected KDC endpoint per configured mode
if grep -q "^ *kdc = 127.0.0.1:${CLIENT_KDC_LOCAL}" /etc/krb5.conf; then
    MODE="strict"
    EXPECTED_KDC="127.0.0.1:${CLIENT_KDC_LOCAL}"
else
    MODE="centralized"
    EXPECTED_KDC="${PROXY_HOST}:88"
fi
log "client mode: ${MODE} (expected KDC endpoint ${EXPECTED_KDC})"

CCACHE=$(mktemp -u /tmp/pqc-kinit-cc.XXXXXX)
rm -f "$CCACHE"

# --- Check 1: kinit through the tunnel, with KRB5_TRACE as evidence ----------
TRACE=$(mktemp)
if echo "$TEST_USER_PW" | KRB5CCNAME="FILE:${CCACHE}" KRB5_TRACE="$TRACE" \
        timeout 30 kinit "${TEST_USER}@${REALM}" >/dev/null 2>&1; then
    result "kinit ${TEST_USER}@${REALM} through tunnel" true
else
    result "kinit ${TEST_USER}@${REALM} through tunnel" false
    echo "    kinit failed — KRB5_TRACE tail:"
    tail -5 "$TRACE" 2>/dev/null | sed 's/^/    /'
    echo ""
    echo "kinit-tunnel: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
    exit "$FAIL"
fi

# --- Check 2: TGT present ------------------------------------------------------
KLIST_OUT=$(KRB5CCNAME="FILE:${CCACHE}" timeout 10 klist 2>&1 || true)
echo "$KLIST_OUT" | grep -q "krbtgt/${REALM}@${REALM}" \
    && result "klist shows valid TGT (krbtgt/${REALM})" true \
    || { echo "    got: $(echo "$KLIST_OUT" | head -5)"; result "klist shows valid TGT (krbtgt/${REALM})" false; }

# --- Check 3: KRB5_TRACE proves TCP to the tunnel, no UDP leak (RF #4) -------
# Trace wording varies by MIT krb5 version AND address form: RHEL 7 prints
# "Sending TCP request to stream 10.0.x.x:88" (resolved IP, no "initial"),
# newer krb5 prints "Sending initial TCP request to <host>:<port>". Accept
# hostname OR resolved IPv4, with or without "initial"/"to stream".
if [[ -s "$TRACE" ]]; then
    KDC_HOST="${EXPECTED_KDC%%:*}"
    KDC_PORT="${EXPECTED_KDC##*:}"
    KDC_IP="$(getent ahostsv4 "$KDC_HOST" | awk '{print $1}' | head -1)"
    if grep -qiE "sending (initial )?tcp request (to stream )?(${KDC_HOST}|${KDC_IP})" "$TRACE" \
       && ! grep -qiE "sending initial udp request|dgram (${KDC_HOST}|${KDC_IP})" "$TRACE"; then
        result "protocol went via TCP to ${EXPECTED_KDC} (no UDP attempt)" true
    else
        echo "    expected host/ip: ${KDC_HOST} / ${KDC_IP}:${KDC_PORT}"
        echo "    full KRB5_TRACE (head -20, discovery lines included):"
        head -20 "$TRACE" 2>/dev/null | sed 's/^/      /'
        result "protocol went via TCP to ${EXPECTED_KDC} (no UDP attempt)" false
    fi
else
    skip "protocol went via TCP (no UDP attempt)" "KRB5_TRACE file empty/unsupported"
fi

# --- Check 3b: independent wire evidence with tcpdump when available ----------
if command -v tcpdump >/dev/null 2>&1; then
    PCAP=$(mktemp)
    tcpdump -i any -c 50 -w "$PCAP" "udp port 88" >/dev/null 2>&1 &
    TCPDUMP_PID=$!
    sleep 2
    kdestroy -c "FILE:${CCACHE}" 2>/dev/null || true
    echo "$TEST_USER_PW" | KRB5CCNAME="FILE:${CCACHE}" timeout 30 kinit "${TEST_USER}@${REALM}" >/dev/null 2>&1 || true
    sleep 2
    kill "$TCPDUMP_PID" 2>/dev/null || true
    wait "$TCPDUMP_PID" 2>/dev/null || true
    if tcpdump -r "$PCAP" 2>/dev/null | grep -q .; then
        echo "    captured: $(tcpdump -r "$PCAP" 2>/dev/null | head -3)"
        result "no Kerberos UDP:88 packets on the wire" false
    else
        result "no Kerberos UDP:88 packets on the wire" true
    fi
    rm -f "$PCAP"
else
    skip "no Kerberos UDP:88 packets on the wire" "tcpdump not installed"
fi

# --- Check 4: PQC group on the idm-ward KDC segment (via proxy host) ----------
if ssh "${SSH_OPTS[@]}" "root@${PROXY_HOST}" true >/dev/null 2>&1; then
    PQC_OUT=$(ssh "${SSH_OPTS[@]}" "root@${PROXY_HOST}" \
        "echo | timeout 10 openssl s_client -connect ${IDM_HOST}:${KDC_PQC_PORT} -groups X25519MLKEM768 2>&1" || true)
    echo "$PQC_OUT" | grep -q "X25519MLKEM768" \
        && result "PQC group negotiated on proxy->idm KDC segment" true \
        || { echo "    got: $(echo "$PQC_OUT" | grep -iE 'group|cipher' | head -2)"; result "PQC group negotiated on proxy->idm KDC segment" false; }
else
    skip "PQC group on proxy->idm KDC segment" "no ssh access to ${PROXY_HOST}"
fi

# --- Check 5: udp_preference_limit really set (RF #4 pin) ---------------------
grep -q "udp_preference_limit = 1" /etc/krb5.conf \
    && result "krb5.conf forces TCP (udp_preference_limit = 1)" true \
    || result "krb5.conf forces TCP (udp_preference_limit = 1)" false

kdestroy -c "FILE:${CCACHE}" 2>/dev/null || true
rm -f "$TRACE" "$CCACHE"

echo ""
echo "kinit-tunnel: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
exit "$FAIL"
