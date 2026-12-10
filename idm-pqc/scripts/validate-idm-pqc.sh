#!/bin/bash
# RH Only — master test runner for the IdM PQC EnMaaS testbed.
# Runs on: the WORKSTATION (needs ssh + the lab VM IPs). NOT on a test VM.
# Style follows validate-all.sh; gates on explicit READY markers per poc rules
# (never infer success from silence).
#
# Host roles come from env (required unless noted):
#   IDM_IP      idm-server        (RHEL 10.2)
#   PROXY_IP    pqc-proxy         (RHEL 10.2)
#   APP_IP      backend-app       (RHEL 8)
#   CLIENT7_IP  legacy-client-7   (RHEL 7)   — centralized mode (Mode A)
#   CLIENT8_IP  legacy-client-8   (RHEL 8)   — strict mode (Mode B) + full stack
#   CLIENT6_IP  optional          (RHEL 6)   — minimum viable LDAP (Mode A)
#   CLIENT10_IP optional          (RHEL 10.2)— direct PQC baseline (E2E-05)
#
# Per-handoff matrix decision: BOTH KDC modes run (7=centralized, 8=strict).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"
IDM_PQC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
RESULTS_FILE="${RESULTS_FILE:-/home/afarley/EnMaaS/poc/RESULTS.md}"
RESULTS_HEADER="# Results — IdM PQC EnMaaS E2E run
Date: $(date '+%Y-%m-%d %H:%M')

Topology: idm=${IDM_IP:-UNSET} proxy=${PROXY_IP:-UNSET} app=${APP_IP:-UNSET} \\
          c7=${CLIENT7_IP:-UNSET} c8=${CLIENT8_IP:-UNSET} c6=${CLIENT6_IP:-NONE} c10=${CLIENT10_IP:-NONE}
"
TOTAL_PASS=0
TOTAL_FAIL=0

# --- required env -------------------------------------------------------------
for v in IDM_IP PROXY_IP APP_IP CLIENT7_IP CLIENT8_IP; do
    [[ -n "${!v:-}" ]] || { echo "FATAL: env ${v} not set — see header"; exit 2; }
done

log "=== IdM PQC validate-all ==="

push_scripts() {  # $1 = ip
    scp -q -r -i "$SSH_KEY" \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "$IDM_PQC_DIR" "root@${1}:/root/" \
        || die "could not push scripts to ${1}"
}

remote() {  # $1 = ip, rest = command
    local ip="$1"; shift
    ssh_run "$ip" "IDM_IP=${IDM_IP} PROXY_IP=${PROXY_IP} APP_IP=${APP_IP} $*"
}

# run_setup <ip> <role-label> <command...>  — gates on READY marker
run_setup() {
    local ip="$1" role="$2"; shift 2
    log "SETUP [${role}] on ${ip}"
    local out rc
    out=$(remote "$ip" "bash /root/idm-pqc/scripts/${*} 2>&1")
    rc=$?
    echo "$out" | tail -3 | sed 's/^/    /'
    if [[ $rc -eq 0 ]] && echo "$out" | grep -q "${role}-setup: READY"; then
        log "SETUP [${role}] OK — READY marker seen"
        return 0
    fi
    echo "SETUP [${role}] FAILED (rc=${rc}, no READY marker)" >&2
    echo "$out" | tail -30 | sed 's/^/    | /' >&2
    return 1
}

# run_test <ip> <test-label> — parses result() pass/fail counts
run_test() {
    local ip="$1" test="$2"
    log "TEST  [${test}] on ${ip}"
    local out rc summary
    out=$(remote "$ip" "bash /root/idm-pqc/scripts/${test} 2>&1")
    rc=$?
    summary=$(echo "$out" | grep -E 'passed, [0-9]+ failed' | tail -1)
    echo "    ${summary:-<no summary line>}"
    echo "$out" | tail -15 | sed 's/^/    /'
    local p f
    p=$(echo "$summary" | grep -oE '[0-9]+ passed' | grep -oE '[0-9]+' || echo 0)
    f=$(echo "$summary" | grep -oE '[0-9]+ failed' | grep -oE '[0-9]+' || echo 0)
    if [[ $rc -eq 0 && "$f" == "0" ]]; then
        TOTAL_PASS=$(( TOTAL_PASS + p ))
        return 0
    fi
    # partial failures still count their passes in the aggregate
    TOTAL_PASS=$(( TOTAL_PASS + p ))
    TOTAL_FAIL=$(( TOTAL_FAIL + f ))
    return 1
}

record() {   # results file line
    echo "- $*" >> "$RESULTS_FILE"
}

# --- results file (APPEND — RESULTS.md holds prior task results) ---------------
mkdir -p "$(dirname "$RESULTS_FILE")"
{
    echo ""
    echo "---"
    echo ""
    echo "$RESULTS_HEADER"
    echo "## Findings"
} >> "$RESULTS_FILE"

declare -a SETUP_FAILED=()

# --- Phase 0: distribute ---------------------------------------------------------
for ip in "$IDM_IP" "$PROXY_IP" "$APP_IP" "$CLIENT7_IP" "$CLIENT8_IP" \
          "${CLIENT6_IP:-}" "${CLIENT10_IP:-}"; do
    [[ -n "$ip" ]] && { push_scripts "$ip" || SETUP_FAILED+=("push:${ip}"); }
done

# --- Phase 1: server-side services (order matters) -------------------------------
if run_setup "$IDM_IP" idm setup-idm.sh; then
    record "setup idm OK"
else SETUP_FAILED+=(idm); record "setup idm FAILED"; fi

if run_setup "$IDM_IP" stunnel-server setup-stunnel-server.sh; then
    record "setup stunnel-server OK"
else SETUP_FAILED+=(stunnel-server); record "setup stunnel-server FAILED"; fi

if run_setup "$IDM_IP" delegation setup-delegation-rules.sh; then
    record "setup delegation OK"
else SETUP_FAILED+=(delegation); record "setup delegation FAILED"; fi

# --- Phase 2: proxy + backend ------------------------------------------------------
if run_setup "$PROXY_IP" stunnel-proxy setup-stunnel-proxy.sh; then
    record "setup stunnel-proxy OK"
else SETUP_FAILED+=(stunnel-proxy); record "setup stunnel-proxy FAILED"; fi

if run_setup "$PROXY_IP" httpd-proxy setup-httpd-proxy.sh; then
    record "setup httpd-proxy OK"
else SETUP_FAILED+=(httpd-proxy); record "setup httpd-proxy FAILED"; fi

if run_setup "$APP_IP" backend-app setup-backend-app.sh; then
    record "setup backend-app OK"
else SETUP_FAILED+=(backend-app); record "setup backend-app FAILED"; fi

# --- Phase 3: clients ------------------------------------------------------------------
if run_setup "$CLIENT7_IP" client-centralized "setup-client.sh centralized --with-sssd"; then
    record "setup client7 (centralized) OK"
else SETUP_FAILED+=(client7); record "setup client7 FAILED"; fi

if run_setup "$CLIENT8_IP" client-strict "setup-client.sh strict --with-sssd"; then
    record "setup client8 (strict) OK"
else SETUP_FAILED+=(client8); record "setup client8 FAILED"; fi

if [[ -n "${CLIENT6_IP:-}" ]]; then
    if run_setup "$CLIENT6_IP" client-centralized "setup-client.sh centralized"; then
        record "setup client6 (centralized, min viable) OK"
    else SETUP_FAILED+=(client6); record "setup client6 FAILED"; fi
fi

if [[ -n "${CLIENT10_IP:-}" ]]; then
    if run_setup "$CLIENT10_IP" client-centralized "setup-client.sh centralized --with-sssd"; then
        record "setup client10 (PQC-native baseline) OK"
    else SETUP_FAILED+=(client10); record "setup client10 FAILED"; fi
fi

echo "" >> "$RESULTS_FILE"
echo "## Test matrix (E2E-01..06, PERF-01)" >> "$RESULTS_FILE"

# --- Phase 4: test matrix (per IDM-PQC-PATTERNS.md §9) ----------------------------------
# E2E-01: RHEL 7  — SSSD + ldapsearch through tunnel (Mode A)
if ! [[ " ${SETUP_FAILED[*]:-} " == *client7* ]]; then
    run_test "$CLIENT7_IP" test-ldap-tunnel.sh  && record "E2E-01 client7 ldap-tunnel: PASS"  || record "E2E-01 client7 ldap-tunnel: FAIL"
    # E2E-02a: RHEL 7 kinit through tunnel, centralized (Mode A)
    run_test "$CLIENT7_IP" test-kinit-tunnel.sh && record "E2E-02a client7 kinit-tunnel (Mode A): PASS" || record "E2E-02a client7 kinit-tunnel (Mode A): FAIL"
fi

if ! [[ " ${SETUP_FAILED[*]:-} " == *client8* ]]; then
    run_test "$CLIENT8_IP" test-ldap-tunnel.sh  && record "E2E-02b client8 kinit-ldap (Mode B): ldap PASS" || record "E2E-02b client8 (Mode B): ldap FAIL"
    run_test "$CLIENT8_IP" test-kinit-tunnel.sh && record "E2E-02b client8 kinit-tunnel (Mode B): PASS" || record "E2E-02b client8 kinit-tunnel (Mode B): FAIL"
    # E2E-04/E2E-06: delegation + combined full stack
    run_test "$CLIENT8_IP" test-delegation.sh   && record "E2E-04+06 client8 delegation full-stack: PASS" || record "E2E-04+06 client8 delegation full-stack: FAIL"
    run_test "$CLIENT8_IP" test-perf.sh         && record "PERF-01 client8 perf baseline: PASS" || record "PERF-01 client8 perf baseline: FAIL/WARN (see report)"
fi

if [[ -n "${CLIENT6_IP:-}" ]] && ! [[ " ${SETUP_FAILED[*]:-} " == *client6* ]]; then
    run_test "$CLIENT6_IP" test-ldap-tunnel.sh  && record "E2E-03 client6 min-viable ldap-tunnel: PASS" || record "E2E-03 client6 min-viable ldap-tunnel: FAIL"
fi

if [[ -n "${CLIENT10_IP:-}" ]] && ! [[ " ${SETUP_FAILED[*]:-} " == *client10* ]]; then
    run_test "$CLIENT10_IP" test-ldap-tunnel.sh && record "E2E-05 client10 direct/native baseline: PASS" || record "E2E-05 client10 baseline: FAIL"
fi

# --- Phase 5: aggregate -------------------------------------------------------------------
echo "" >> "$RESULTS_FILE"
echo "## Decisions needed" >> "$RESULTS_FILE"
if (( ${#SETUP_FAILED[@]} > 0 )); then
    echo "- Setup failures block parts of the matrix: ${SETUP_FAILED[*]} — teardown/VM calls are yours" >> "$RESULTS_FILE"
fi
echo "- VM teardown/lifetime after this run — DECISION NEEDED (per poc division of labor)" >> "$RESULTS_FILE"
echo "" >> "$RESULTS_FILE"
echo "## Artifacts modified" >> "$RESULTS_FILE"
echo "- Full run log: this console output" >> "$RESULTS_FILE"

log "=== TOTAL: ${TOTAL_PASS} passed, ${TOTAL_FAIL} failed ==="
log "results written to ${RESULTS_FILE}"
exit "$TOTAL_FAIL"
