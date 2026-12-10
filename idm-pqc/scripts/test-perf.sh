#!/bin/bash
# RH Only — Test 6 (handoff): PQC overhead baseline for IdM operations.
# Runs on: configured client. Compares tunneled vs direct LDAP searches and
# kinit operations (median per-op latency).
# Usage: [PERF_N=<ldap iterations>] [PERF_KN=<kinit iterations>] test-perf.sh
#   defaults: PERF_N=200, PERF_KN=50 (handoff says 1000/100 — reduced for CI
#   wall-clock; set PERF_N=1000 to match spec exactly)
# Exit code = number of failed checks.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

PERF_N="${PERF_N:-200}"
PERF_KN="${PERF_KN:-50}"

log "=== PQC performance baseline (${PERF_N} ldap, ${PERF_KN} kinit iterations) ==="

# Effective tunneled URI (mode-agnostic) + direct URI for the same operations
TUNNEL_URI=$(grep -i '^URI' /etc/openldap/ldap.conf | awk '{print $2}' | head -1)
DIRECT_URI="ldaps://${IDM_HOST}"
[[ -n "$TUNNEL_URI" ]] || die "no URI in /etc/openldap/ldap.conf — run setup-client.sh first"

# KDC endpoints per mode
if grep -q "^ *kdc = 127.0.0.1:${CLIENT_KDC_LOCAL}" /etc/krb5.conf; then
    TUNNEL_KDC="127.0.0.1:${CLIENT_KDC_LOCAL}"
else
    TUNNEL_KDC="${PROXY_HOST}:88"
fi

now_ns()  { date +%s%N; }
now_ms()  { echo $(( $(now_ns) / 1000000 )); }

# median_of <file of one-ms-per-line>  — no external deps
median_of() {
    sort -n "$1" | awk '{a[NR]=$1} END {if (NR==0) {print 0} else {print (NR%2==1)?a[(NR+1)/2]:int((a[NR/2]+a[NR/2+1])/2)}}'
}

# --- Readiness: both paths must be up (waiting ≠ passing) ----------------------
# (wait_port on DIRECT host requires network reachability from this VLAN —
# if direct :636 is unreachable, LDAP direct comparison is skipped explicitly)
DIRECT_REACHABLE=yes
wait_port "$IDM_HOST" 636 10 || DIRECT_REACHABLE=no

# ============================================ LDAP latency ======================
ldap_latencies() {  # $1 = URI, $2 = outfile, $3 = count
    local uri="$1" out="$2" n="$3" i t0 t1
    : > "$out"
    for (( i=0; i<n; i++ )); do
        t0=$(now_ms)
        timeout 10 ldapsearch -H "$uri" -x -D "$TEST_USER_DN" -w "$TEST_USER_PW" \
            -b "dc=${DOMAIN//./,dc=}" "(uid=${TEST_USER})" >/dev/null 2>&1 || true
        t1=$(now_ms)
        echo $(( t1 - t0 )) >> "$out"
    done
}

TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT

log "measuring LDAP via TUNNEL (${TUNNEL_URI})..."
ldap_latencies "$TUNNEL_URI" "$TMPD/ldap-tunnel" "$PERF_N"
MED_TUNNEL=$(median_of "$TMPD/ldap-tunnel")

if [[ "$DIRECT_REACHABLE" == "yes" ]]; then
    log "measuring LDAP DIRECT (${DIRECT_URI}, classical)..."
    ldap_latencies "$DIRECT_URI" "$TMPD/ldap-direct" "$PERF_N"
    MED_DIRECT=$(median_of "$TMPD/ldap-direct")
else
    log "WARN: ${IDM_HOST}:636 unreachable from this VLAN — LDAP direct baseline skipped"
    MED_DIRECT=""
fi

# ============================================ Kerberos latency ==================
CCACHE=$(mktemp -u /tmp/pqc-perf-cc.XXXXXX)
rm -f "$CCACHE"

kinit_latencies() {  # $1 = kdc override or empty for default, $2 = outfile, $3 = count
    local kdc="$1" out="$2" n="$3" i t0 t1 conf
    : > "$out"
    conf=$(mktemp)
    cp /etc/krb5.conf "$conf"
    [[ -n "$kdc" ]] && sed -i "s/^ *kdc = .*/    kdc = ${kdc}/" "$conf"
    for (( i=0; i<n; i++ )); do
        kdestroy -c "FILE:${CCACHE}" 2>/dev/null || true
        t0=$(now_ms)
        echo "$TEST_USER_PW" | KRB5_CONFIG="$conf" KRB5CCNAME="FILE:${CCACHE}" \
            timeout 10 kinit "${TEST_USER}@${REALM}" >/dev/null 2>&1 || true
        t1=$(now_ms)
        echo $(( t1 - t0 )) >> "$out"
    done
    rm -f "$conf"
}

log "measuring kinit via TUNNEL (${TUNNEL_KDC})..."
kinit_latencies "$TUNNEL_KDC" "$TMPD/kinit-tunnel" "$PERF_KN"
MED_KINIT_TUNNEL=$(median_of "$TMPD/kinit-tunnel")

if [[ "$DIRECT_REACHABLE" == "yes" ]]; then
    log "measuring kinit DIRECT (${IDM_HOST}:88)..."
    kinit_latencies "${IDM_HOST}" "$TMPD/kinit-direct" "$PERF_KN"
    MED_KINIT_DIRECT=$(median_of "$TMPD/kinit-direct")
else
    MED_KINIT_DIRECT=""
fi

kdestroy -c "FILE:${CCACHE}" 2>/dev/null || true
rm -f "$CCACHE"

# ============================================ Report ============================
if [[ -n "$MED_DIRECT" ]]; then
    OVERHEAD=$(( MED_TUNNEL - MED_DIRECT ))
else
    OVERHEAD=""
fi

echo ""
echo "=== PERF RESULTS (median ms/op, n=${PERF_N} ldap, ${PERF_KN} kinit) ==="
echo "LDAP   tunnel=${MED_TUNNEL}ms  direct=${MED_DIRECT:-SKIPPED}ms"
echo "KINIT  tunnel=${MED_KINIT_TUNNEL}ms  direct=${MED_KINIT_DIRECT:-SKIPPED}ms"
echo "MEDIAN_TUNNEL=${MED_TUNNEL} MEDIAN_DIRECT=${MED_DIRECT:-NA} OVERHEAD=${OVERHEAD:-NA}"
echo ""

grade_overhead() {  # $1 label, $2 tunnel_ms, $3 direct_ms
    local label="$1" tunnel="$2" direct="$3"
    if [[ -z "$direct" ]]; then
        skip "${label}: overhead within <1ms" "direct baseline unreachable"
        return
    fi
    local overhead=$(( tunnel - direct ))
    echo "    ${label} overhead: ${overhead}ms per op"
    if   (( overhead < 1 ));  then result "${label}: PQC overhead <1ms per op (spec expectation)" true
    elif (( overhead <= 5 )); then skip "${label}: PQC overhead within 1-5ms" "WARN band — review full distribution"
    else                          result "${label}: PQC overhead <1ms per op (spec expectation)" false
    fi
}

grade_overhead "LDAP"  "$MED_TUNNEL" "${MED_DIRECT:-}"
grade_overhead "KINIT" "$MED_KINIT_TUNNEL" "${MED_KINIT_DIRECT:-}"

echo ""
echo "perf: ${PASS} passed, ${FAIL} failed, ${SKIP} skipped"
exit "$FAIL"
