#!/bin/bash
# SPNEGO-authenticated backend web app.
# Runs on: backend-app (RHEL 8.x). Idempotent — safe to re-run.
# Consumes: /root/http-app.keytab (staged here by the runner or scp'd from
# the idm host, where setup-delegation-rules.sh created it).
# Contract (asserted by test-delegation.sh):
#   GET /api/whoami with a valid SPNEGO token returns HTTP 200 and a body
#   line "PRINCIPAL=<authenticated-user>@EXAMPLE.TEST".
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

require_root
require_host "$APP_HOST"
ensure_etchosts
hostnamectl set-hostname "$APP_HOST" 2>/dev/null || log "WARN: could not set hostname (non-systemd?)"

if [[ "$(hostname -f 2>/dev/null || hostname)" != "$APP_HOST" ]]; then
    # RHEL 6/7 fallback / containerized cases — SPN comes from the keytab,
    # not the machine hostname, so a mismatch is tolerable here.
    log "NOTE: hostname mismatch with ${APP_HOST} — tolerable (SPN from keytab)"
fi

for p in httpd mod_auth_gssapi; do
    rpm -q "$p" >/dev/null 2>&1 || dnf install -y "$p" || yum install -y "$p"
done

# --- Acquire keytab — three tiers (staged > scp > local IPA generation) ------
# Tier 3 uses Kerberos auth to the IdM host (HTTP/${APP_HOST} principal is
# created by setup-delegation-rules.sh); no host-to-host ssh required —
# this is the idm-ci path, where prep enrolled this host.
if [[ ! -s /root/http-app.keytab ]]; then
    log "http-app.keytab not staged — trying scp from ${IDM_HOST}"
    command -v scp >/dev/null 2>&1 && \
        scp -q -i "$SSH_KEY" \
            -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            "root@${IDM_HOST}:/root/http-app.keytab" /root/http-app.keytab \
        || log "scp failed/unavailable (will try local generation)"
fi

if [[ ! -s /root/http-app.keytab ]]; then
    log "generating keytab locally via IPA (enrolled-host path)"
    [[ -n "$PQC_ADMIN_PW" ]] \
        || die "no staged keytab, no ssh, PQC_ADMIN_PW unset — cannot obtain keytab"
    command -v ipa-getkeytab >/dev/null 2>&1 \
        || die "ipa-getkeytab not installed — host not IPA-enrolled?"
    echo "$PQC_ADMIN_PW" | kinit admin@"$REALM" >/dev/null 2>&1 \
        || die "kinit admin@${REALM} failed — check PQC_ADMIN_PW / KDC reachability"
    ipa-getkeytab -s "$IDM_HOST" -p "HTTP/${APP_HOST}" -k /root/http-app.keytab
    kdestroy || true
fi
[[ -s /root/http-app.keytab ]] || die "keytab acquisition failed through all tiers"
chmod 600 /root/http-app.keytab

install -d -m 750 -o root -g apache /etc/httpd/keytab
install -m 640 -o root -g apache /root/http-app.keytab /etc/httpd/keytab/app.keytab
# krb5_keytab_t label — httpd_t cannot read etc_t keytabs under ENFORCING
# (see setup-httpd-proxy.sh #17761 for the error_log evidence)
semanage fcontext -a -t krb5_keytab_t "/etc/httpd/keytab(/.*)?" 2>/dev/null \
    || semanage fcontext -m -t krb5_keytab_t "/etc/httpd/keytab(/.*)?" 2>/dev/null \
    || true
restorecon -Rv /etc/httpd/keytab 2>/dev/null || true

# --- whoami CGI --------------------------------------------------------------
install -d -m 755 /var/www/cgi-bin
cat > /var/www/cgi-bin/whoami.cgi <<'EOF'
#!/bin/bash
# Authenticated-identity endpoint for the delegation test.
# REMOTE_USER is the canonical CGI variable; GSS_NAME (mod_auth_gssapi
# subprocess env) is the fallback — not guaranteed to reach CGI on all builds.
echo "Content-Type: text/plain"
echo ""
echo "PRINCIPAL=${REMOTE_USER:-${GSS_NAME:-UNSET}}"
EOF
chmod 755 /var/www/cgi-bin/whoami.cgi

# SELinux: script must be executable by httpd as CGI
if command -v semanage >/dev/null 2>&1; then
    rpm -q policycoreutils-python-utils >/dev/null 2>&1 || \
        dnf install -y policycoreutils-python-utils 2>/dev/null || true
    semanage fcontext -a -t httpd_sys_script_exec_t "/var/www/cgi-bin/whoami\.cgi" 2>/dev/null \
        || semanage fcontext -m -t httpd_sys_script_exec_t "/var/www/cgi-bin/whoami\.cgi" 2>/dev/null \
        || true
    restorecon -v /var/www/cgi-bin/whoami.cgi 2>/dev/null || true
else
    log "WARN: semanage absent — relying on default cgi-bin labeling"
fi

# --- vhost -------------------------------------------------------------------
cat > /etc/httpd/conf.d/pqc-backend.conf <<EOF
# SPNEGO backend for the PQC delegation test (classical TLS-free
# hop; the PQC terminates at the proxy). Remote backend segment only.
<VirtualHost *:80>
    ServerName ${APP_HOST}

    <Directory /var/www/cgi-bin>
        AuthType GSSAPI
        AuthName "PQC Backend"
        GssapiCredStore keytab:/etc/httpd/keytab/app.keytab
        GssapiAllowedMech krb5
        Require valid-user
        Options +ExecCGI
    </Directory>

    ScriptAlias /api/whoami /var/www/cgi-bin/whoami.cgi

    ErrorLog logs/pqc-backend-error_log
</VirtualHost>
EOF

# Proxy may delegate on our behalf — mod_auth_gssapi accepts the delegated
# context. Nothing extra needed server-side; log line config above.

httpd -t || die "httpd config test failed"
systemctl enable --now httpd
sleep 2
systemctl is-active --quiet httpd || {
    journalctl -u httpd -n 30 --no-pager >&2
    die "httpd failed to start"
}

# --- Explicit checks -----------------------------------------------------------
wait_port 127.0.0.1 80 15 || die "httpd not listening on 80"

# Unauthenticated request must be challenged — proves the SPNEGO gate is armed
HTTP_CODE=$(timeout 10 curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/api/whoami || true)
[[ "$HTTP_CODE" == "401" ]] \
    || die "GET /api/whoami without ticket returned ${HTTP_CODE}, expected 401"

WWW_AUTH_HEADER=$(curl -si http://127.0.0.1/api/whoami 2>/dev/null | grep -i "www-authenticate:" || true)
[[ "$WWW_AUTH_HEADER" == *Negotiate* ]] \
    || log "WARN: no WWW-Authenticate: Negotiate header on challenge — check mod_auth_gssapi load"

if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --add-port=80/tcp --permanent >/dev/null 2>/dev/null || true
    firewall-cmd --reload >/dev/null 2>/dev/null || true
fi

log "backend app up: http://${APP_HOST}/api/whoami (SPNEGO -> PRINCIPAL=<name>)"
setup_ready backend-app
