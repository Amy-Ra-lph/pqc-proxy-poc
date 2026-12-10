#!/bin/bash
# RH Only — server-side PQC stunnel on the IdM host.
# Runs on: idm-server (RHEL 10.2). Idempotent — safe to re-run.
# Consumes: /etc/stunnel/certs/idm.pem + /etc/stunnel/private/idm.key
#           (created by setup-idm.sh).
# Produces: systemd service stunnel-idm, listeners 7636/7088 (PQC TLS).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

require_root
require_host "$IDM_HOST"
ensure_etchosts

CONF_OUT="/etc/stunnel/idm.conf"
UNIT_NAME="stunnel-idm"
TEMPLATE="$SCRIPT_DIR/../config/stunnel-server.conf"

[[ -f "$TEMPLATE" ]] || die "missing template: ${TEMPLATE}"
[[ -f /etc/stunnel/certs/idm.pem ]] || die "missing server cert — run setup-idm.sh first"
[[ -f /etc/stunnel/private/idm.key ]] || die "missing server key — run setup-idm.sh first"

rpm -q stunnel >/dev/null 2>&1 || dnf install -y stunnel

# --- Render config from template ------------------------------------------
install -d -m 755 /etc/stunnel
sed -e "s/{LDAPS_PQC_PORT}/${LDAPS_PQC_PORT}/g" \
    -e "s/{KDC_PQC_PORT}/${KDC_PQC_PORT}/g" \
    -e "s/{PQC_CURVES}/${PQC_CURVES}/g" \
    "$TEMPLATE" > "$CONF_OUT"
chmod 600 "$CONF_OUT"

# Pin the rendered PQC group string — the whole point of this service
grep -q "curves = ${PQC_CURVES}" "$CONF_OUT" \
    || die "rendered config does not contain expected PQC curves"

# --- systemd unit ----------------------------------------------------------
cat > "/etc/systemd/system/${UNIT_NAME}.service" <<EOF
[Unit]
Description=PQC stunnel ingress for IdM (LDAPS + KDC)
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

systemctl daemon-reload
systemctl enable --now "${UNIT_NAME}.service"

# --- Self-checks (no silent success) ---------------------------------------
sleep 1
systemctl is-active --quiet "${UNIT_NAME}.service" || {
    journalctl -u "${UNIT_NAME}.service" -n 30 --no-pager >&2
    die "${UNIT_NAME} failed to start"
}
wait_port 127.0.0.1 "$LDAPS_PQC_PORT" 10 || die "stunnel not listening on ${LDAPS_PQC_PORT}"
wait_port 127.0.0.1 "$KDC_PQC_PORT" 10 || die "stunnel not listening on ${KDC_PQC_PORT}"

# Local PQC negotiation smoke test from the IdM host itself
SCLIENT_OUT=$(echo | timeout 10 openssl s_client -connect "127.0.0.1:${LDAPS_PQC_PORT}" -groups X25519MLKEM768 2>&1 || true)
echo "$SCLIENT_OUT" | grep -q "X25519MLKEM768" \
    || die "PQC group NOT negotiated on local ${LDAPS_PQC_PORT} listener"

if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --add-port="${LDAPS_PQC_PORT}/tcp" --permanent >/dev/null
    firewall-cmd --add-port="${KDC_PQC_PORT}/tcp" --permanent >/dev/null
    firewall-cmd --reload >/dev/null
    log "firewall: opened ${LDAPS_PQC_PORT} and ${KDC_PQC_PORT}"
fi

log "idm-side stunnel up (ldaps ${LDAPS_PQC_PORT} -> 636, kdc ${KDC_PQC_PORT} -> 88)"
setup_ready stunnel-server
