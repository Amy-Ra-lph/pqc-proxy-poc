#!/bin/bash
set -euo pipefail

MODE=""
IMAGE_TYPE=""
CERT_BASE="/var/lib/certs"
CERT_BASE_EXPLICIT=false
FQDN=""
VALIDITY=825

log() { echo "[$(date '+%H:%M:%S')] $*"; }
die() { echo "FATAL: $*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Usage: provision-certs.sh --mode idm|selfsigned|auto --type stunnel|nginx|haproxy|ssh
       [--cert-base DIR] [--fqdn HOSTNAME] [--validity DAYS]

Modes:
  idm         Request cert from IPA CA via certmonger (host must be enrolled)
  selfsigned  Generate self-signed cert via OpenSSL
  auto        Detect IPA enrollment; fall back to selfsigned
EOF
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)      MODE="$2"; shift 2 ;;
        --type)      IMAGE_TYPE="$2"; shift 2 ;;
        --cert-base) CERT_BASE="$2"; CERT_BASE_EXPLICIT=true; shift 2 ;;
        --fqdn)      FQDN="$2"; shift 2 ;;
        --validity)  VALIDITY="$2"; shift 2 ;;
        *)           die "unknown arg: $1" ;;
    esac
done

[[ -n "$MODE" ]] || usage
[[ -n "$IMAGE_TYPE" ]] || usage
[[ -n "$FQDN" ]] || FQDN="$(hostname -f 2>/dev/null || hostname)"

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

provision_ssh() {
    local key_dir="/var/lib/ssh-host-keys"
    if [[ "$CERT_BASE_EXPLICIT" == "true" ]]; then
        key_dir="${CERT_BASE}/ssh-host-keys"
    fi
    ensure_cert_dir "$key_dir"

    if [[ -f "$key_dir/ssh_host_ed25519_key" ]]; then
        log "SSH host keys already exist in $key_dir"
        return 0
    fi

    log "generating SSH host keys in $key_dir"
    ssh-keygen -t ed25519 -f "$key_dir/ssh_host_ed25519_key" -N "" -q
    ssh-keygen -t rsa -b 4096 -f "$key_dir/ssh_host_rsa_key" -N "" -q
    ssh-keygen -t ecdsa -b 256 -f "$key_dir/ssh_host_ecdsa_key" -N "" -q
    chmod 600 "$key_dir"/ssh_host_*_key
    chmod 644 "$key_dir"/ssh_host_*_key.pub
    log "SSH host keys generated"
}

provision_tls_selfsigned() {
    local cert_dir="${CERT_BASE}/${IMAGE_TYPE}"
    local cert="${cert_dir}/cert.pem"
    local key="${cert_dir}/key.pem"
    ensure_cert_dir "$cert_dir"

    if [[ -f "$cert" && -f "$key" ]]; then
        log "certs already exist in $cert_dir"
        return 0
    fi

    log "generating selfsigned cert for ${FQDN} (${IMAGE_TYPE})"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -days "$VALIDITY" \
        -subj "/CN=${FQDN}" \
        -addext "subjectAltName=DNS:${FQDN},DNS:localhost,IP:127.0.0.1" \
        -keyout "$key" -out "$cert" 2>/dev/null
    chmod 600 "$key"
    chmod 644 "$cert"

    if [[ "$IMAGE_TYPE" == "haproxy" ]]; then
        cat "$cert" "$key" > "${cert_dir}/combined.pem"
        chmod 600 "${cert_dir}/combined.pem"
    fi

    log "selfsigned cert generated in $cert_dir"
}

provision_tls_idm() {
    local cert_dir="${CERT_BASE}/${IMAGE_TYPE}"
    local cert="${cert_dir}/cert.pem"
    local key="${cert_dir}/key.pem"
    local spn="HTTP/${FQDN}"
    ensure_cert_dir "$cert_dir"

    if [[ -f "$cert" ]] && command -v ipa-getcert >/dev/null 2>&1 \
       && ipa-getcert list -f "$cert" 2>/dev/null | grep -q "status: MONITORING"; then
        log "cert already monitored by certmonger in $cert_dir"
        return 0
    fi

    command -v ipa-getcert >/dev/null 2>&1 \
        || die "ipa-getcert not found — host not IPA-enrolled?"

    if ! (rpm -q certmonger >/dev/null 2>&1 || dnf install -y certmonger) || \
       ! systemctl is-active --quiet certmonger; then
        systemctl enable --now certmonger 2>/dev/null || true
    fi

    log "requesting IdM cert for ${spn}"
    ipa-getcert request \
        -f "$cert" -k "$key" \
        -K "$spn" -N "CN=${FQDN}" -D "$FQDN"
    # RHEL 10.3 certmonger dropped `-w` from `list` — poll for MONITORING
    # instead (90x2s ceiling, request state dumped for log diagnosis)
    for i in $(seq 1 90); do
        _state=$(ipa-getcert list -f "$cert" 2>/dev/null)
        grep -q 'status: MONITORING' <<<"$_state" && break
        if (( i % 15 == 0 )); then
            log "cert wait ${i}x2s, request state:"
            sed -n '1,12p' <<<"$_state" | sed 's/^/    /'
        fi
        sleep 2
    done
    if ! ipa-getcert list -f "$cert" 2>/dev/null | grep -q 'status: MONITORING'; then
        log "FINAL certmonger request state (verbose):"
        ipa-getcert list -v -f "$cert" 2>&1 | sed 's/^/    /'
        die "certmonger did not issue cert within 180s"
    fi
    chmod 600 "$key"
    chmod 644 "$cert"

    if [[ "$IMAGE_TYPE" == "haproxy" ]]; then
        cat "$cert" "$key" > "${cert_dir}/combined.pem"
        chmod 600 "${cert_dir}/combined.pem"
    fi

    log "IdM cert issued in $cert_dir"
}

if [[ "$IMAGE_TYPE" == "ssh" ]]; then
    provision_ssh
    exit 0
fi

case "$MODE" in
    selfsigned)
        provision_tls_selfsigned
        ;;
    idm)
        provision_tls_idm
        ;;
    auto)
        if command -v ipa >/dev/null 2>&1 && ipa env &>/dev/null; then
            log "IPA enrollment detected — using idm mode"
            provision_tls_idm
        else
            log "no IPA enrollment — falling back to selfsigned"
            provision_tls_selfsigned
        fi
        ;;
    *)
        die "unknown mode: $MODE"
        ;;
esac
