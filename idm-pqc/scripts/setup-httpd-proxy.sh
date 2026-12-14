#!/bin/bash
# Apache PQC reverse proxy with S4U2Proxy (Pattern 2).
# Runs on: pqc-proxy (RHEL 10.2). Idempotent — safe to re-run.
# Consumes (pre-staged on this host by the runner, or scp'd from the idm
# host): /root/http-proxy.keytab, $HTTP_PROXY_CERT, $HTTP_PROXY_KEY
#   (staged by setup-delegation-rules.sh on the IdM host)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

require_root
require_host "$PROXY_HOST"
ensure_etchosts

TEMPLATE="$SCRIPT_DIR/../config/httpd-proxy.conf"
[[ -f "$TEMPLATE" ]] || die "missing template: ${TEMPLATE}"

for p in httpd mod_ssl mod_auth_gssapi; do
    rpm -q "$p" >/dev/null 2>&1 || dnf install -y "$p"
done
rpm -q policycoreutils-python-utils >/dev/null 2>&1 || dnf install -y policycoreutils-python-utils

# --- Acquire keytab + TLS cert — three tiers ---------------------------------
# 1. pre-staged /root/http-proxy.{keytab,pem,key.pem} (runner scp'd them)
# 2. scp from the idm host (workstation flow: SSH key shared with all hosts)
# 3. LOCAL generation via IPA enrollment: kinit admin, ipa-getkeytab +
#    ipa-getcert directly against the IdM host (no host-to-host ssh needed —
#    this is the idm-ci path, where the prep phase enrolled this host)
# Prereq for tier 3: setup-delegation-rules.sh already created the
# HTTP/${PROXY_HOST} service principal on the IdM host.
have_staged() {
    [[ -s /root/http-proxy.keytab && -s "$HTTP_PROXY_CERT" && -s "$HTTP_PROXY_KEY" ]]
}

if ! have_staged; then
    log "staged files absent — trying scp from ${IDM_HOST}"
    # keytab: /root/ on both hosts; cert/key: pki/tls paths (certmonger-safe)
    declare -A _scp_map=(
        [/root/http-proxy.keytab]=/root/http-proxy.keytab
        ["$HTTP_PROXY_CERT"]="$HTTP_PROXY_CERT"
        ["$HTTP_PROXY_KEY"]="$HTTP_PROXY_KEY"
    )
    for local_path in "${!_scp_map[@]}"; do
        [[ -s "$local_path" ]] && continue
        remote_path="${_scp_map[$local_path]}"
        if command -v scp >/dev/null 2>&1; then
            scp -q -i "$SSH_KEY" \
                -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
                "root@${IDM_HOST}:${remote_path}" "$local_path" \
                || log "scp of ${remote_path} failed (will try local generation)"
        else
            log "no scp available for ${local_path} (will try local generation)"
        fi
    done
    unset _scp_map
fi

if ! have_staged; then
    log "generating keytab + cert locally via IPA (enrolled-host path)"
    [[ -n "$PQC_ADMIN_PW" ]] \
        || die "no staged files, no ssh, and PQC_ADMIN_PW unset — cannot obtain credentials"
    command -v ipa-getkeytab >/dev/null 2>&1 \
        || die "ipa-getkeytab not installed — host not IPA-enrolled?"
    echo "$PQC_ADMIN_PW" | kinit admin@"$REALM" >/dev/null 2>&1 \
        || die "kinit admin@${REALM} failed — check PQC_ADMIN_PW / KDC reachability"
    ipa-getkeytab -s "$IDM_HOST" -p "HTTP/${PROXY_HOST}" -k /root/http-proxy.keytab
    chmod 600 /root/http-proxy.keytab
    if ! (rpm -q certmonger >/dev/null 2>&1 || dnf install -y certmonger) || \
       ! systemctl is-active --quiet certmonger; then
        systemctl enable --now certmonger 2>/dev/null || true
    fi
    ensure_cert_dir "$(dirname "$HTTP_PROXY_CERT")"
    ensure_cert_dir "$(dirname "$HTTP_PROXY_KEY")"
    if [[ -f "$HTTP_PROXY_CERT" ]] && ipa-getcert list -f "$HTTP_PROXY_CERT" 2>/dev/null | grep -q "status: MONITORING"; then
        log "proxy TLS cert already monitored"
    else
        ipa-getcert request \
            -f "$HTTP_PROXY_CERT" \
            -k "$HTTP_PROXY_KEY" \
            -K "HTTP/${PROXY_HOST}" \
            -N "CN=${PROXY_HOST}" \
            -D "$PROXY_HOST"
        # RHEL 10.2 certmonger dropped `-w` from `list` — poll for MONITORING
        # (90x2s ceiling; dump request state for console-log diagnosis)
        for i in $(seq 1 90); do
            _state=$(ipa-getcert list -f "$HTTP_PROXY_CERT" 2>/dev/null)
            grep -q 'status: MONITORING' <<<"$_state" && break
            if (( i % 15 == 0 )); then
                log "cert wait ${i}x2s, request state:"
                sed -n '1,12p' <<<"$_state" | sed 's/^/    /'
            fi
            sleep 2
        done
        if ! ipa-getcert list -f "$HTTP_PROXY_CERT" 2>/dev/null \
                | grep -q 'status: MONITORING'; then
            log "FINAL certmonger request state (verbose):"
            ipa-getcert list -v -f "$HTTP_PROXY_CERT" 2>&1 | sed 's/^/    /'
            die "certmonger did not issue proxy cert within 180s"
        fi
    fi
    chmod 600 "$HTTP_PROXY_KEY"
    kdestroy || true
fi
have_staged || die "keytab/cert acquisition failed through all tiers"

# --- Install keytab + certs -------------------------------------------------

# --- Install keytab + certs -------------------------------------------------
install -d -m 750 -o root -g apache /etc/httpd/keytab
install -m 640 -o root -g apache /root/http-proxy.keytab /etc/httpd/keytab/proxy.keytab
# Label the keytab krb5_keytab_t: hand-installed files inherit etc_t and
# httpd_t (ENFORCING by test time — setup ran inside the permissive window)
# cannot read them, so mod_auth_gssapi dies with "SPNEGO cannot find
# mechanisms to negotiate" on every request (#17761 error_log evidence).
semanage fcontext -a -t krb5_keytab_t "/etc/httpd/keytab(/.*)?" 2>/dev/null \
    || semanage fcontext -m -t krb5_keytab_t "/etc/httpd/keytab(/.*)?" 2>/dev/null \
    || true
restorecon -Rv /etc/httpd/keytab 2>/dev/null || true

install -d -m 755 /etc/pki/tls/certs /etc/pki/tls/private
install -m 644 "$HTTP_PROXY_CERT" /etc/pki/tls/certs/proxy.pem
install -m 600 "$HTTP_PROXY_KEY" /etc/pki/tls/private/proxy.key

# --- S4U2Proxy runtime prerequisites (Review Focus 3) ----------------------
# /run/httpd/ccaches is on tmpfs: recreate at boot via tmpfiles, and label it
cat > /etc/tmpfiles.d/httpd-ccaches.conf <<'EOF'
d /run/httpd/ccaches 0700 apache apache -
EOF
systemd-tmpfiles --create /etc/tmpfiles.d/httpd-ccaches.conf || {
    install -d -m 700 -o apache -g apache /run/httpd/ccaches
}
semanage fcontext -a -t httpd_var_run_t "/run/httpd/ccaches(/.*)?" 2>/dev/null \
    || semanage fcontext -m -t httpd_var_run_t "/run/httpd/ccaches(/.*)?"
restorecon -Rv /run/httpd/ccaches

setsebool -P httpd_can_network_connect 1

# --- Render + install vhost config -----------------------------------------
sed -e "s/{PROXY_HOST}/${PROXY_HOST}/g" \
    -e "s/{APP_HOST}/${APP_HOST}/g" \
    -e "s/{PQC_CURVES}/${PQC_CURVES}/g" \
    "$TEMPLATE" > /etc/httpd/conf.d/pqc-proxy.conf
chmod 644 /etc/httpd/conf.d/pqc-proxy.conf

grep -q "GssapiUseS4U2Proxy on" /etc/httpd/conf.d/pqc-proxy.conf \
    || die "rendered vhost missing S4U2Proxy directive"
grep -q "Curves ${PQC_CURVES}" /etc/httpd/conf.d/pqc-proxy.conf \
    || die "rendered vhost missing PQC curves directive"

# --- Neutralize default ssl.conf (its `Listen 443` + _default_:443 vhost
# --- conflict with our proxy vhost). Idempotent.
if [[ -f /etc/httpd/conf.d/ssl.conf && ! -f /etc/httpd/conf.d/ssl.conf.disabled ]]; then
    mv /etc/httpd/conf.d/ssl.conf /etc/httpd/conf.d/ssl.conf.disabled
    log "default ssl.conf disabled (conflicts with pqc-proxy vhost)"
fi

# --- Validate and start ------------------------------------------------------
# KRB5_TRACE in the httpd environment: the gss_acquire_cred failure
# (#17761–#17764: "SPNEGO cannot find mechanisms" with a valid, labeled,
# apache-readable keytab under DEFAULT policy, zero AVCs) gives no GSS-level
# detail in error_log. libkrb5 honors KRB5_TRACE in ANY process — the trace
# shows exactly where the acquire dies (keytab open, etype filter, principal
# match). Configured BEFORE first start, so no mid-diagnosis restart needed.
install -d -m 755 /etc/systemd/system/httpd.service.d
cat > /etc/systemd/system/httpd.service.d/krb5-trace.conf <<'EOF'
[Service]
Environment=KRB5_TRACE=/var/log/httpd/krb5.trace
Environment=KRB5_KTNAME=/etc/httpd/keytab/proxy.keytab
Environment=KRB5CCNAME=FILE:/run/httpd/http-proxy.cc
EOF
install -d -m 755 -o apache -g apache /var/log/httpd 2>/dev/null || true

# Quarantine the gssproxy interposer registration. On RHEL 10.2
# (gssproxy-0.9.2/krb5-1.21.3) the interposer intercepts every GSS
# acquire in httpd, finds no gssproxy service configured for this
# deployment, and fails the whole mechanism chain — SPNEGO then reports
# "cannot find mechanisms to negotiate" and libkrb5 is never invoked
# (empty KRB5_TRACE, #17766–#17768). No gssproxy service config exists
# for this httpd, so route GSS straight to the compiled-in krb5 mech.
# (The RHEL 8 app host's older interposer falls back correctly; only
# the RHEL 10.2 proxy needs this.)
install -d -m 700 /root/gss-interposer-quarantine 2>/dev/null || true
if [[ -f /etc/gss/mech.d/proxymech.conf ]]; then
    mv /etc/gss/mech.d/proxymech.conf /root/gss-interposer-quarantine/ \
        && log "gssproxy interposer quarantined (krb5 mech direct)"
fi

# Prime a service ccache: mod_auth_gssapi 1.6.5 (el10) acquires with
# initiator-capable usage, which requires a ccache — keytab-only acceptor
# stores fail with "No Kerberos credentials available (default cache: KCM:)"
# (#17818/#17822). kinit the service principal into an apache-owned FILE
# cache; S4U2Proxy needs a service TGT anyway.
install -d -m 700 -o apache -g apache /run/httpd
runuser -u apache -- env KRB5CCNAME=FILE:/run/httpd/http-proxy.cc     kinit -kt /etc/httpd/keytab/proxy.keytab "HTTP/${PROXY_HOST}"     && log "service ccache primed (HTTP/${PROXY_HOST})"     || log "WARN: service ccache priming failed"

httpd -t || die "httpd config test failed"
systemctl daemon-reload
systemctl enable --now httpd
sleep 2
systemctl is-active --quiet httpd || {
    journalctl -u httpd -n 30 --no-pager >&2
    die "httpd failed to start"
}

# --- Explicit checks (no silent success) -------------------------------------
wait_port 127.0.0.1 443 15 || die "httpd not listening on 443"

# Retry the ML-KEM probe a few times: freshly-started httpd occasionally
# drops/miss the first handshake (#17797 flake — same script passed in #17769).
PQC_OK=""
for i in 1 2 3 4 5; do
    SCLIENT_OUT=$(echo | timeout 10 openssl s_client -connect 127.0.0.1:443 -groups X25519MLKEM768 2>&1 || true)
    if echo "$SCLIENT_OUT" | grep -q "X25519MLKEM768"; then PQC_OK=1; break; fi
    sleep 2
done
[[ -n "$PQC_OK" ]] \
    || { echo "$SCLIENT_OUT" | tail -8 | sed 's/^/  s_client: /'; \
         die "PQC group NOT negotiated on httpd frontend (127.0.0.1:443)"; }

# SPNEGO protection actually armed? / must demand auth (401 without ticket)
HTTP_CODE=$(timeout 10 curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1/" || true)
[[ "$HTTP_CODE" == "401" ]] \
    || die "GET / returned ${HTTP_CODE}, expected 401 (GSSAPI auth required)"

if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --add-port=443/tcp --permanent >/dev/null 2>/dev/null || true
    firewall-cmd --reload >/dev/null 2>/dev/null || true
fi

log "PQC delegation proxy up on https://${PROXY_HOST}/ -> http://${APP_HOST}/"
setup_ready httpd-proxy
