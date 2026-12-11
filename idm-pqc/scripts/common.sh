#!/bin/bash
# Shared helpers for IdM PQC EnMaaS scripts
# shellcheck disable=SC2034  # vars below are the sourced contract used by
#                            # every sibling script; standalone analysis can't
#                            # see consumers, hence file-level suppression.
# Source this file from sibling scripts:
#   SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
#   source "$SCRIPT_DIR/common.sh"

# ---- Lab identity and topology ----------------------------------------------
# Every identity value is env-overridable so an idm-ci deployment can run a
# different domain, e.g.:
#   REALM=PQC.TEST DOMAIN=pqc.test IDM_HOST=idm.pqc.test \
#   PROXY_HOST=proxy.pqc.test APP_HOST=app.pqc.test setup-*.sh
# Defaults keep the original example.test lab from ENMAAS-HANDOFF.md.
REALM="${REALM:-EXAMPLE.TEST}"
DOMAIN="${DOMAIN:-example.test}"
IDM_HOST="${IDM_HOST:-idm.example.test}"
PROXY_HOST="${PROXY_HOST:-pqc-proxy.example.test}"
APP_HOST="${APP_HOST:-app.example.test}"
BASE_DN="dc=${DOMAIN//./,dc=}"

# Ports (see ENMAAS-HANDOFF.md and the implementation plan)
LDAPS_PQC_PORT="${LDAPS_PQC_PORT:-7636}"       # idm-side stunnel, LDAPS
KDC_PQC_PORT="${KDC_PQC_PORT:-7088}"           # idm-side stunnel + proxy-mode-B classical acceptor, KDC
LDAP_LOCAL_PORT="${LDAP_LOCAL_PORT:-16366}"    # plain internode hop on the proxy (ldaps chain)
KDC_LOCAL_PORT="${KDC_LOCAL_PORT:-17088}"      # plain internode hop on the proxy (kdc chain)
CLIENT_LDAP_LOCAL="${CLIENT_LDAP_LOCAL:-1636}" # strict-mode local stunnel accept (client)
CLIENT_KDC_LOCAL="${CLIENT_KDC_LOCAL:-1088}"   # strict-mode local stunnel accept (client)

PQC_CURVES="${PQC_CURVES:-X25519MLKEM768:X25519:prime256v1}"

# Cert staging — certmonger (certmonger_t) can't write to /root/ (admin_home_t)
# or fresh /etc/stunnel/* (etc_t). These paths have cert_t by default.
HTTP_PROXY_CERT="${HTTP_PROXY_CERT:-/etc/pki/tls/certs/http-proxy.pem}"
HTTP_PROXY_KEY="${HTTP_PROXY_KEY:-/etc/pki/tls/private/http-proxy.key}"

# Test fixtures
TEST_USER="${TEST_USER:-alice}"
TEST_USER_PW="${TEST_USER_PW:-Secret123}"
TEST_USER_DN="uid=${TEST_USER},cn=users,cn=accounts,${BASE_DN}"
ADMIN_PW_FILE="${ADMIN_PW_FILE:-/root/.ipa_admin_pw}"
# Admin password for local-generation fallback (IPA-enrolled hosts without
# cross-host ssh). idm-ci metadata exports this; never logged.
PQC_ADMIN_PW="${PQC_ADMIN_PW:-}"

# SSH (runner-side use only; see lab VM access CLAUDE.md)
SSH_KEY="${SSH_KEY:-$HOME/.ssh/idm_ci_key}"
SSH_OPTS=(-i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)

# ---- Result accounting (mirrors stunnel-pqc/test.sh conventions) -----------
PASS=0
FAIL=0
SKIP=0

log() { echo "[$(date '+%H:%M:%S')] $*"; }
die() { echo "FATAL: $*" >&2; exit 1; }

require_root() {
    [[ ${EUID} -eq 0 ]] || die "this script must run as root"
}

# require_host <fqdn> — advisory guard. idm-ci VMs boot with build-assigned
# hostnames, so mismatch only warns unless STRICT_HOSTNAME=1. Setup scripts
# call `hostnamectl set-hostname` themselves to adopt the lab FQDN.
require_host() {
    local expected="$1" actual
    actual="$(hostname -f 2>/dev/null || hostname)"
    [[ "$actual" == "$expected" ]] && return 0
    # mismatch
    if [[ "${STRICT_HOSTNAME:-0}" == "1" ]]; then
        die "this script must run on ${expected} (you are on ${actual})"
    fi
    log "WARN: hostname '${actual}' != expected '${expected}' — trusting runner role placement"
}

# wait_port <host> <port> [timeout=30] — poll TCP connect, explicit timeout.
# Safe under caller `set -e` (no bare ((i++)) — it returns 1 when i==0).
# /dev/tcp is unavailable if bash was built without --enable-net-redirections
# (unverified on RHEL 6); falls back to nc when present.
wait_port() {
    local host="$1" port="$2" timeout="${3:-30}" i=0
    while (( i < timeout )); do
        if command -v nc >/dev/null 2>&1; then
            timeout 1 nc -z "$host" "$port" >/dev/null 2>&1 && return 0
        else
            timeout 1 bash -c "</dev/tcp/${host}/${port}" 2>/dev/null && return 0
        fi
        sleep 1
        i=$(( i + 1 ))
    done
    echo "TIMEOUT waiting for ${host}:${port} (${timeout}s)" >&2
    return 1
}

# result <name> <true|false> — TEST scripts only
result() {
    local name="$1" ok="$2"
    if [[ "$ok" == "true" ]]; then
        echo "  ✓ ${name}"
        PASS=$(( PASS + 1 ))
    else
        echo "  ✗ ${name}"
        FAIL=$(( FAIL + 1 ))
    fi
}

# skip <name> <reason> — explicitly not-tested; never counted as pass
skip() {
    local name="$1" reason="$2"
    echo "  ○ SKIP ${name} (${reason})"
    SKIP=$(( SKIP + 1 ))
}

# setup_ready <role> — REQUIRED last line of every setup script.
# validate-idm-pqc.sh gates on this marker; absence means failure.
setup_ready() {
    echo "${1}-setup: READY"
}

# ensure_etchosts — seed /etc/hosts for the lab FQDNs.
# IPs come from IDM_IP / PROXY_IP / APP_IP (exported by the runner) or,
# failing that, from DNS. Dies loudly if neither works.
ensure_etchosts() {
    local entry var ip name resolved
    for entry in "IDM_IP:${IDM_HOST}" "PROXY_IP:${PROXY_HOST}" "APP_IP:${APP_HOST}"; do
        var="${entry%%:*}"
        name="${entry#*:}"
        ip="${!var:-}"
        if [[ -z "$ip" ]]; then
            resolved="$(getent hosts "$name" 2>/dev/null | awk '{print $1; exit}')"
            [[ -n "$resolved" ]] || die "no IP for ${name}: set ${entry%%:*} env var or fix DNS"
            ip="$resolved"
        fi
        if ! grep -qE "#.*idm-pqc" /etc/hosts 2>/dev/null \
           || ! grep -qE "^${ip}[[:space:]]+${name}([^a-z.]|$)" /etc/hosts 2>/dev/null; then
            echo "${ip} ${name} # idm-pqc" >> /etc/hosts
        fi
    done
}

# ensure_cert_dir <dir> — label dir cert_t so certmonger can write there
ensure_cert_dir() {
    local dir="$1"
    mkdir -p "$dir"
    if command -v semanage >/dev/null 2>&1; then
        semanage fcontext -a -t cert_t "${dir}(/.*)?" 2>/dev/null \
            || semanage fcontext -m -t cert_t "${dir}(/.*)?" 2>/dev/null \
            || true
        restorecon -Rv "$dir" 2>/dev/null || true
    elif command -v chcon >/dev/null 2>&1; then
        chcon -R -t cert_t "$dir" 2>/dev/null || true
    fi
}

# ssh_run <host> <command...> — runner-side helper over lab SSH
ssh_run() {
    local host="$1"; shift
    ssh "${SSH_OPTS[@]}" "root@${host}" "$@"
}
