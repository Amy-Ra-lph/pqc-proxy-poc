#!/bin/bash
# Centralized tunnel proxy for legacy IdM clients.
# Runs on: pqc-proxy (RHEL 10.2). Idempotent — safe to re-run.
# Produces:
#   - stunnel-proxy service: classical ingress 636/7088 chained through
#     plain localhost hops to PQC egress toward idm 7636/7088
#   - kdc-forward socat service: plain TCP :88 -> 127.0.0.1:17088
#     (Mode A — centralized KDC; kinit speaks raw Kerberos, not TLS)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

require_root
require_host "$PROXY_HOST"
ensure_etchosts

CONF_OUT="/etc/stunnel/proxy.conf"
TEMPLATE="$SCRIPT_DIR/../config/stunnel-proxy.conf"
CERT="/etc/stunnel/certs/proxy-classical.pem"
KEY="/etc/stunnel/private/proxy-classical.key"

[[ -f "$TEMPLATE" ]] || die "missing template: ${TEMPLATE}"

rpm -q stunnel >/dev/null 2>&1 || dnf install -y stunnel
rpm -q socat >/dev/null 2>&1 || dnf install -y socat

# The chain depends on the idm-side stunnel being reachable first.
wait_port "$IDM_HOST" "$LDAPS_PQC_PORT" 30 \
    || die "idm-side stunnel not reachable at ${IDM_HOST}:${LDAPS_PQC_PORT} — run setup-stunnel-server.sh on the IdM host first"
wait_port "$IDM_HOST" "$KDC_PQC_PORT" 30 \
    || die "idm-side stunnel not reachable at ${IDM_HOST}:${KDC_PQC_PORT}"

# --- Classical ingress cert: IPA-signed preferred, self-signed fallback -----
# Clients fetch the IdM CA (TLS_CACERT). If this cert is IPA-signed they can
# VERIFY the classical hop properly (PQC_TLS_REQCERT=demand). The self-signed
# fallback only supports reqcert=allow lab posture (VLAN-local trust) and
# logs a loud warning about the spoofing exposure.
# Prereq for the IPA path: HTTP/${PROXY_HOST} principal exists (created by
# setup-delegation-rules.sh) and this host is IPA-enrolled with admin creds.
ensure_cert_dir /etc/stunnel/certs
ensure_cert_dir /etc/stunnel/private
if [[ -f "$CERT" ]]; then
    log "ingress cert already present at ${CERT}"
elif [[ -n "$PQC_ADMIN_PW" ]] && command -v ipa-getcert >/dev/null 2>&1; then
    log "requesting IPA-signed ingress cert for ${PROXY_HOST}"
    echo "$PQC_ADMIN_PW" | kinit admin@"$REALM" >/dev/null 2>&1 \
        || die "kinit admin@${REALM} failed — check PQC_ADMIN_PW"
    if ! (rpm -q certmonger >/dev/null 2>&1 || dnf install -y certmonger) || \
       ! systemctl is-active --quiet certmonger; then
        systemctl enable --now certmonger 2>/dev/null || true
    fi
    ipa-getcert request \
        -f "$CERT" \
        -k "$KEY" \
        -K "HTTP/${PROXY_HOST}" \
        -N "CN=${PROXY_HOST}" \
        -D "$PROXY_HOST"
    # RHEL 10.2 certmonger dropped `-w` from `list` — poll for MONITORING
    # (90x2s ceiling; dump request state for console-log diagnosis)
    for i in $(seq 1 90); do
        _state=$(ipa-getcert list -f "$CERT" 2>/dev/null)
        grep -q 'status: MONITORING' <<<"$_state" && break
        if (( i % 15 == 0 )); then
            log "cert wait ${i}x2s, request state:"
            sed -n '1,12p' <<<"$_state" | sed 's/^/    /'
        fi
        sleep 2
    done
    if ! ipa-getcert list -f "$CERT" 2>/dev/null | grep -q 'status: MONITORING'; then
        log "FINAL certmonger request state (verbose):"
        ipa-getcert list -v -f "$CERT" 2>&1 | sed 's/^/    /'
        die "certmonger did not issue ingress cert within 180s"
    fi
    kdestroy || true
else
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
        -subj "/CN=${PROXY_HOST}" \
        -addext "subjectAltName=DNS:${PROXY_HOST},DNS:localhost,IP:127.0.0.1" \
        -keyout "$KEY" -out "$CERT" 2>/dev/null
    log "WARN: generated SELF-SIGNED ingress cert — clients must run with TLS_REQCERT=allow (VLAN-local trust only)"
fi
chmod 600 "$KEY"

# --- Render config from template ------------------------------------------
sed -e "s/{LDAP_LOCAL_PORT}/${LDAP_LOCAL_PORT}/g" \
    -e "s/{KDC_LOCAL_PORT}/${KDC_LOCAL_PORT}/g" \
    -e "s/{LDAPS_PQC_PORT}/${LDAPS_PQC_PORT}/g" \
    -e "s/{KDC_PQC_PORT}/${KDC_PQC_PORT}/g" \
    -e "s/{IDM_HOST}/${IDM_HOST}/g" \
    -e "s/{PQC_CURVES}/${PQC_CURVES}/g" \
    "$TEMPLATE" > "$CONF_OUT"
chmod 600 "$CONF_OUT"

grep -q "curves = ${PQC_CURVES}" "$CONF_OUT" \
    || die "rendered config does not contain expected PQC curves"

# --- systemd units ---------------------------------------------------------
cat > /etc/systemd/system/stunnel-proxy.service <<EOF
[Unit]
Description=PQC tunnel proxy stunnel (classical ingress, PQC egress)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/stunnel ${CONF_OUT}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/kdc-forward.service <<EOF
[Unit]
Description=Mode A KDC plain forward (88 -> local stunnel kdc chain)
After=stunnel-proxy.service
Requires=stunnel-proxy.service

[Service]
Type=simple
ExecStart=/usr/bin/socat TCP-LISTEN:88,fork,reuseaddr TCP:127.0.0.1:${KDC_LOCAL_PORT}
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now stunnel-proxy.service
systemctl enable --now kdc-forward.service

# --- Self-checks (no silent success) ---------------------------------------
sleep 1
for unit in stunnel-proxy kdc-forward; do
    systemctl is-active --quiet "$unit" || {
        journalctl -u "$unit" -n 30 --no-pager >&2
        die "$unit failed to start"
    }
done

for p in 636 "$KDC_PQC_PORT" "$LDAP_LOCAL_PORT" "$KDC_LOCAL_PORT" 88; do
    wait_port 127.0.0.1 "$p" 10 || die "proxy not listening on ${p}"
done

# PQC egress path check: from THIS host, the idm-side listener must
# negotiate the PQC group (this is exactly the connection stunnel will make).
PQC_OUT=$(echo | timeout 10 openssl s_client -connect "${IDM_HOST}:${LDAPS_PQC_PORT}" -groups X25519MLKEM768 2>&1 || true)
echo "$PQC_OUT" | grep -q "X25519MLKEM768" \
    || die "PQC group NOT negotiable toward idm (${IDM_HOST}:${LDAPS_PQC_PORT})"

# Full-chain round trip: classical TLS into :636 must traverse both chain
# legs and return a real LDAP response (anonymous search — explicit marker).
if rpm -q openldap-clients >/dev/null 2>&1 || dnf install -y openldap-clients >/dev/null 2>&1; then
    : openldap-clients available
fi
# tls_reqcert=allow: the ingress cert is self-signed for the proxy FQDN —
# this smoke test proves the CHAIN, not PKI validation (lab only).
CHAIN_LDAP=$(timeout 15 ldapsearch -H ldaps://127.0.0.1 -x \
    -o tls_reqcert=allow \
    -b "dc=${DOMAIN//./,dc=}" -s base -o ldif-wrap=no 2>&1 || true)
echo "$CHAIN_LDAP" | grep -qiE "objectClass|dn:|result:" \
    || die "no LDAP response through full chain (127.0.0.1:636 -> idm)"
grep -qi "TLS handshake succeeded" \
    <(journalctl -u stunnel-proxy.service --since "-2 min" --no-pager 2>/dev/null) \
    || log "NOTE: stunnel-proxy journal shows no explicit handshake line (log level) — LDAP round trip is the chain evidence"

if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --add-port=636/tcp --permanent >/dev/null
    firewall-cmd --add-port="${KDC_PQC_PORT}/tcp" --permanent >/dev/null
    firewall-cmd --add-port=88/tcp --permanent >/dev/null
    firewall-cmd --add-port=443/tcp --permanent >/dev/null
    firewall-cmd --reload >/dev/null
    log "firewall: opened 636, ${KDC_PQC_PORT}, 88, 443"
fi

log "tunnel proxy up: ldaps chain 636->localhost:${LDAP_LOCAL_PORT}->${IDM_HOST}:${LDAPS_PQC_PORT}"
log "                kdc chain 88->localhost:${KDC_LOCAL_PORT}->${IDM_HOST}:${KDC_PQC_PORT} (+ TLS acceptor :${KDC_PQC_PORT} for Mode B)"
setup_ready stunnel-proxy
