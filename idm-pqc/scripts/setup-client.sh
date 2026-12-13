#!/bin/bash
# Legacy client setup for the IdM PQC testbed.
# Runs on: legacy-client-6/7/8 (RHEL 6/7/8), optionally RHEL 10 baseline host.
# Usage: setup-client.sh <centralized|strict> [--with-sssd]
#
#  centralized (Mode A, default for RHEL 6/7):
#    - LDAPS: client speaks classical TLS natively to proxy :636
#    - KDC:   raw TCP Kerberos to proxy :88 (socat plain-forward);
#             Kerberos payloads are symmetric-encrypted (quantum-safe,
#             IDM-PQC-PATTERNS.md §1), PQC covers proxy->idm segment
#  strict (Mode B, used for the RHEL 8 matrix client):
#    - client-side stunnel wraps KDC AND LDAP in classical TLS to the proxy;
#      PQC client stunnel accept side is PLAIN TCP:
#        ldap://127.0.0.1:1636 (note: ldap scheme), kdc = 127.0.0.1:1088
# Idempotent — safe to re-run.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

require_root
MODE="${1:-centralized}"
if [[ ! "$MODE" =~ ^(centralized|strict)$ ]]; then
    die "usage: $0 <centralized|strict> [--with-sssd]"
fi
WITH_SSSD="no"
[[ "${2:-}" == "--with-sssd" ]] && WITH_SSSD="yes"

ensure_etchosts

# ---- packages --------------------------------------------------------------
if command -v dnf >/dev/null 2>&1; then PKG=dnf; else PKG=yum; fi
for p in openldap-clients krb5-workstation; do
    rpm -q "$p" >/dev/null 2>&1 || $PKG install -y "$p"
done
if [[ "$WITH_SSSD" == "yes" ]]; then
    rpm -q sssd >/dev/null 2>&1 || $PKG install -y sssd sssd-ldap
fi
if [[ "$MODE" == "strict" ]]; then
    rpm -q stunnel >/dev/null 2>&1 || $PKG install -y stunnel
fi

# ---- krb5.conf (both modes force TCP: udp_preference_limit = 1) ------------
KDC_LINE="kdc = ${PROXY_HOST}"
[[ "$MODE" == "strict" ]] && KDC_LINE="kdc = 127.0.0.1:${CLIENT_KDC_LOCAL}"

cp /etc/krb5.conf "/etc/krb5.conf.idm-pqc.bak" 2>/dev/null || true
cat > /etc/krb5.conf <<EOF
[libdefaults]
    default_realm = ${REALM}
    dns_lookup_realm = false
    dns_lookup_kdc = false
    forwardable = true
    ; KDC traffic is tunneled over TCP — never fall back to UDP
    udp_preference_limit = 1

[realms]
    ${REALM} = {
        ${KDC_LINE}
        admin_server = ${PROXY_HOST}
    }

[domain_realm]
    .${DOMAIN} = ${REALM}
    ${DOMAIN} = ${REALM}
EOF

# FreeIPA's sssd_krb5_locator_plugin (installed with ipa-client) injects SSSD's
# discovered KDC (/var/lib/sss/pubconf/kdcinfo.<REALM> = the idm host) BEFORE
# profile KDCs — kinit then bypasses the proxy tunnel entirely (#17750–#17759).
# CRITICAL: krb5's plugin scanner loads EVERY regular file in the plugin dir —
# renaming the .so does NOT disable it (#17759 strace proof: the .disabled
# suffix file was loaded anyway). Move it out of the directory completely and
# scrub the kdcinfo files. Idempotent.
install -d -m 700 /root/krb5-plugin-quarantine
for F in /usr/lib64/krb5/plugins/libkrb5/sssd_krb5_locator_plugin.so*; do
    [[ -f "$F" ]] || continue
    mv "$F" /root/krb5-plugin-quarantine/ && log "locator plugin quarantined: $F"
done
rm -f /var/lib/sss/pubconf/kdcinfo.* 2>/dev/null || true

# ---- openldap client config ------------------------------------------------
cp /etc/openldap/ldap.conf "/etc/openldap/ldap.conf.idm-pqc.bak" 2>/dev/null || true
mkdir -p /etc/openldap

# Make sure curl exists on minimal installs BEFORE first use
command -v curl >/dev/null 2>&1 || $PKG install -y curl 2>/dev/null || true

# Fetch the IdM CA cert over the classical path (lab bootstrap) and set
# verification posture. PQC_TLS_REQCERT=demand works when the proxy's
# classical ingress cert is IPA-signed (idm-ci flow with enrolled proxy);
# the default "allow" covers the workstation flow (self-signed ingress
# cert, VLAN-local trust — spoofing exposure stays on the client VLAN,
# per IDM-PQC-PATTERNS.md §2 STRIDE-lite).
REQCERT="${PQC_TLS_REQCERT:-allow}"
if curl -sSf --max-time 15 "http://${IDM_HOST}/ipa/config/ca.crt" -o /etc/openldap/idm-ca.crt 2>/dev/null; then
    CA_LINE="TLS_CACERT /etc/openldap/idm-ca.crt"
else
    log "WARN: could not fetch IdM CA cert — TLS verification impossible"
    REQCERT="allow"
fi
[[ "$REQCERT" == "allow" ]] && log "NOTE: TLS_REQCERT=allow (self-signed ingress or no CA) — lab posture"

if [[ "$MODE" == "centralized" ]]; then
    URI_LINE="URI ldaps://${PROXY_HOST}"
else
    # strict mode: plain LDAP into local stunnel (PQC client-mode accept is plain)
    URI_LINE="URI ldap://127.0.0.1:${CLIENT_LDAP_LOCAL}"
fi

cat > /etc/openldap/ldap.conf <<EOF
TLS_REQCERT ${REQCERT}
${CA_LINE}
${URI_LINE}
BASE dc=${DOMAIN//./,dc=}
EOF

# ---- SSSD (optional): LDAP provider resolving users through the tunnel ----
if [[ "$WITH_SSSD" == "yes" ]]; then
    if [[ "$MODE" == "centralized" ]]; then
        SSSD_URI="ldaps://${PROXY_HOST}"
    else
        SSSD_URI="ldap://127.0.0.1:${CLIENT_LDAP_LOCAL}"
    fi
    if [[ -f /etc/openldap/idm-ca.crt ]]; then
        SSSD_TLS_CONF="    ldap_tls_cacert = /etc/openldap/idm-ca.crt"
    else
        SSSD_TLS_CONF="    ; CA cert unavailable — reqcert allow (lab only)"
    fi
    cat > /etc/sssd/sssd.conf <<EOF
[sssd]
    services = nss
    domains = ${DOMAIN}
    override_space = _

[domain/${DOMAIN}]
    id_provider = ldap
    auth_provider = ldap
    ldap_uri = ${SSSD_URI}
    ldap_search_base = dc=${DOMAIN//./,dc=}
${SSSD_TLS_CONF}
    ldap_tls_reqcert = ${REQCERT}
    ldap_schema = rfc2307bis
    ; NOTE: minimal LDAP-provider lookup through the tunnel — this is NOT
    ; full ipa-client-install enrollment (handoff Test 1 wording: "sssd
    ; starts and resolves users through the tunnel")
    enumerate = false
EOF
    chmod 600 /etc/sssd/sssd.conf

    # guard ensures we only add when absent; append 'sss' without re-copying
    # the existing source list (avoids 'files sss files' duplication)
    grep -qE "^passwd:.*\bsss\b" /etc/nsswitch.conf 2>/dev/null || \
        sed -i '/^passwd:/ s/$/ sss/' /etc/nsswitch.conf
    grep -qE "^group:.*\bsss\b" /etc/nsswitch.conf 2>/dev/null || \
        sed -i '/^group:/ s/$/ sss/' /etc/nsswitch.conf
    systemctl enable --now sssd 2>/dev/null || service sssd start || true
fi

# ---- strict mode: client-side stunnel --------------------------------------
if [[ "$MODE" == "strict" ]]; then
    install -d -m 755 /etc/stunnel
    cat > /etc/stunnel/idm-pqc-client.conf <<EOF
; client-mode accept sides are PLAIN TCP; the proxy terminates classical TLS
; foreground=yes: without it stunnel daemonizes, ExecStart exits, and systemd
; reaps the cgroup — no listener ever binds (build #17735).
foreground = yes

[kdc-strict]
client = yes
accept  = 127.0.0.1:${CLIENT_KDC_LOCAL}
connect = ${PROXY_HOST}:${KDC_PQC_PORT}
sslVersion = all
ciphers = DEFAULT

[ldaps-strict]
client = yes
accept  = 127.0.0.1:${CLIENT_LDAP_LOCAL}
connect = ${PROXY_HOST}:636
sslVersion = all
ciphers = DEFAULT
EOF

    cat > /etc/systemd/system/stunnel-client-strict.service <<'EOF'
[Unit]
Description=Client-side stunnel toward the PQC tunnel proxy (strict mode)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/stunnel /etc/stunnel/idm-pqc-client.conf
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload
        systemctl enable --now stunnel-client-strict.service
    else
        # RHEL 6: plain init script fallback
        cat > /etc/init.d/stunnel-client-strict <<'EOF'
#!/bin/bash
# Minimal init wrapper for stunnel client mode (RHEL 6)
case "$1" in
  start) /usr/bin/stunnel /etc/stunnel/idm-pqc-client.conf & ;;
  stop)  pkill -f "idm-pqc-client.conf" 2>/dev/null ;;
  *) echo "usage: $0 start|stop"; exit 1 ;;
esac
EOF
        chmod 755 /etc/init.d/stunnel-client-strict
        /etc/init.d/stunnel-client-strict start
    fi

    sleep 1
    wait_port 127.0.0.1 "$CLIENT_KDC_LOCAL" 10 || die "client stunnel kdc accept not up"
    wait_port 127.0.0.1 "$CLIENT_LDAP_LOCAL" 10 || die "client stunnel ldap accept not up"
fi

# Readiness of the far end depends on the proxy — explicit, not assumed
if [[ "$MODE" == "centralized" ]]; then
    wait_port "$PROXY_HOST" 636 30 || log "WARN: proxy :636 not reachable yet (run setup-stunnel-proxy.sh)"
    wait_port "$PROXY_HOST" 88 30 || log "WARN: proxy :88 not reachable yet"
else
    wait_port "$PROXY_HOST" "$KDC_PQC_PORT" 30 || log "WARN: proxy :${KDC_PQC_PORT} not reachable yet"
fi

grep -q "udp_preference_limit = 1" /etc/krb5.conf \
    || die "krb5.conf missing udp_preference_limit (TCP would not be forced)"

log "client configured (mode=${MODE}, sssd=${WITH_SSSD})"
setup_ready "client-${MODE}"
