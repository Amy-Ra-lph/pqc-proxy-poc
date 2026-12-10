#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

TOTAL_PASS=0
TOTAL_FAIL=0
RESULTS=()

run_test() {
    local name="$1" script="$2"
    echo ""
    echo "════════════════════════════════════════════"
    echo "  $name"
    echo "════════════════════════════════════════════"

    local output exit_code
    output=$(bash "$script" 2>&1) && exit_code=0 || exit_code=$?
    echo "$output"

    local passed failed
    passed=$(echo "$output" | grep -oP '\d+ passed' | grep -oP '\d+' || echo "0")
    failed=$(echo "$output" | grep -oP '\d+ failed' | grep -oP '\d+' || echo "0")

    TOTAL_PASS=$((TOTAL_PASS + passed))
    TOTAL_FAIL=$((TOTAL_FAIL + failed))

    if [[ "$exit_code" -eq 0 ]]; then
        RESULTS+=("$name|$passed|$failed|PASS")
    else
        RESULTS+=("$name|$passed|$failed|FAIL")
    fi
}

echo "╔══════════════════════════════════════════════════╗"
echo "║   PQC Proxy + Bastion PoC — Full Validation   ║"
echo "╚══════════════════════════════════════════════════╝"

# Setup shared infra
echo ""
echo "Setting up shared infrastructure..."
bash common/generate-certs.sh
bash common/setup-network.sh

# Run each proxy test
run_test "nginx PQC Reverse Proxy (port 9443)" "nginx-pqc/test.sh"
run_test "HAProxy PQC Gateway (port 9444)" "haproxy-pqc/test.sh"
run_test "stunnel PQC Tunnel (port 9445)" "stunnel-pqc/test.sh"
run_test "SSH PQC Bastion (port 9222)" "ssh-pqc/test.sh"

# Teardown
echo ""
echo "Cleaning up..."
bash common/teardown.sh

# Summary
echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║   PQC Reverse Proxy PoC — Validation Results           ║"
echo "╠══════════════════════════════════════════════════════════╣"
printf "║  %-30s %s  %s  %s  ║\n" "Proxy" "PQC" "Classical" "E2E"
echo "╠══════════════════════════════════════════════════════════╣"
for r in "${RESULTS[@]}"; do
    IFS='|' read -r name passed failed status <<< "$r"
    if [[ "$status" == "PASS" ]]; then
        printf "║  %-30s  ✓     ✓          ✓   ║\n" "$name"
    else
        printf "║  %-30s  passed: %s  failed: %s  ║\n" "$name" "$passed" "$failed"
    fi
done
echo "╠══════════════════════════════════════════════════════════╣"
printf "║  Total: %d passed, %d failed %30s║\n" "$TOTAL_PASS" "$TOTAL_FAIL" ""
echo "╚══════════════════════════════════════════════════════════╝"

if [[ "$TOTAL_FAIL" -gt 0 ]]; then
    echo ""
    echo "VALIDATION FAILED"
    exit 1
else
    echo ""
    echo "ALL TESTS PASSED — PQC key exchange verified on all proxies + SSH bastion"
    exit 0
fi
