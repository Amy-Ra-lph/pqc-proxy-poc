#!/bin/bash
# S4U2Proxy (constrained delegation) configuration in IdM.
# Runs on: idm-server. Idempotent — safe to re-run.
# Spec: IDM-PQC-PATTERNS.md §3 "IdM Configuration", ENMAAS-HANDOFF.md Test 3.
# Stages for downstream scripts (scp'd by their setup scripts):
#   /root/http-proxy.keytab        — keytab for HTTP/proxy (setup-httpd-proxy.sh)
#   $HTTP_PROXY_CERT (pki/tls)     — IdM-CA cert for HTTPS on the proxy (same)
#   $HTTP_PROXY_KEY  (pki/tls)     — matching private key
#   /root/http-app.keytab          — keytab for HTTP/app (setup-backend-app.sh)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$SCRIPT_DIR/common.sh"

require_root
require_host "$IDM_HOST"
ensure_etchosts

if [[ ! -f "$ADMIN_PW_FILE" ]]; then
    die "missing ${ADMIN_PW_FILE} — run setup-idm.sh first"
fi
kinit admin@"$REALM" < "$ADMIN_PW_FILE" >/dev/null

PROXY_SPN="HTTP/${PROXY_HOST}"
APP_SPN="HTTP/${APP_HOST}"
RULE="pqc-proxy-delegation"
TARGET="pqc-proxy-backends"

# --- Service principals (idempotent) ---------------------------------------
for spn in "$PROXY_SPN" "$APP_SPN"; do
    if ipa service-show "$spn" >/dev/null 2>&1; then
        log "service ${spn} exists"
    else
        ipa service-add "$spn"
        log "service ${spn} added"
    fi
done

# --- Delegation rule, target, membership (idempotent) ----------------------
if ipa servicedelegationrule-show "$RULE" >/dev/null 2>&1; then
    log "delegation rule ${RULE} exists"
else
    ipa servicedelegationrule-add "$RULE"
fi

if ipa servicedelegationtarget-show "$TARGET" >/dev/null 2>&1; then
    log "delegation target ${TARGET} exists"
else
    ipa servicedelegationtarget-add "$TARGET"
fi

ipa servicedelegationrule-add-member "$RULE" \
    --principals="${PROXY_SPN}@${REALM}" >/dev/null 2>&1 \
    && log "rule member added" || log "rule member already present"

ipa servicedelegationtarget-add-member "$TARGET" \
    --principals="${APP_SPN}@${REALM}" >/dev/null 2>&1 \
    && log "target member added" || log "target member already present"

ipa servicedelegationrule-add-target "$RULE" \
    --servicedelegationtargets="$TARGET" >/dev/null 2>&1 \
    && log "rule->target link added" || log "rule->target link already present"

# --- Proxy may authenticate as users (S4U2Proxy prerequisite) ---------------
ipa service-mod "$PROXY_SPN" --ok-to-auth-as-delegate=true >/dev/null
log "ok-to-auth-as-delegate set (idempotent)"

# Verify the flag landed — loose match (label text varies by ipa version).
# --all: RHEL 10 IPA hides ok_to_auth_as_delegate in the default service-show
# output (it printed only principal/keytab/managed-by), so the bare check
# failed even though the mod succeeded with exit 0 (build #17695).
if ipa service-show "$PROXY_SPN" --all | grep -qiE "delegate[^:]*: *true|ok_to_auth.*true|trusted to authenticate as user: *true"; then
    log "confirmed: proxy service flagged ok-to-auth-as-delegate"
else
    ipa service-show "$PROXY_SPN" --all
    die "ok-to-auth-as-delegate not visible in service-show --all — E2E-04 will fail; inspect output above"
fi

# --- Keytabs ----------------------------------------------------------------
if [[ ! -s /root/http-proxy.keytab ]] || ! klist -k /root/http-proxy.keytab 2>/dev/null | grep -q "$PROXY_SPN"; then
    ipa-getkeytab -s "$IDM_HOST" -p "$PROXY_SPN" -k /root/http-proxy.keytab
    log "proxy keytab written"
else
    log "proxy keytab already valid"
fi
chmod 600 /root/http-proxy.keytab

if [[ ! -s /root/http-app.keytab ]] || ! klist -k /root/http-app.keytab 2>/dev/null | grep -q "$APP_SPN"; then
    ipa-getkeytab -s "$IDM_HOST" -p "$APP_SPN" -k /root/http-app.keytab
    log "backend keytab written"
else
    log "backend keytab already valid"
fi
chmod 600 /root/http-app.keytab

# --- HTTPS certificate for the proxy (IdM CA, service cert) ----------------
ensure_cert_dir "$(dirname "$HTTP_PROXY_CERT")"
ensure_cert_dir "$(dirname "$HTTP_PROXY_KEY")"
# The IdM host's certmonger requests this cert, so the IdM host needs write
# ('managedby') rights on the proxy service entry — otherwise IPA rejects the
# request with 2100 "Insufficient 'write' privilege to the 'userCertificate'
# attribute" (build #17708). Only the service's own host (proxy) is managedby
# by default. The command is service-add-host (there is no
# service-add-manager/managedby command — verified against ipaserver source).
ipa service-add-host "$PROXY_SPN" --hosts="$IDM_HOST" >/dev/null 2>&1 \
    && log "${IDM_HOST} granted managedby on ${PROXY_SPN}" \
    || { ipa service-add-host "$PROXY_SPN" --hosts="$IDM_HOST" 2>&1 | sed 's/^/  /';
         log "WARN: could not grant managedby — cert request may be rejected"; }
if [[ -f "$HTTP_PROXY_CERT" ]] && ipa-getcert list -f "$HTTP_PROXY_CERT" 2>/dev/null | grep -q "status: MONITORING"; then
    log "proxy TLS cert already monitored"
else
    ipa-getcert request \
        -f "$HTTP_PROXY_CERT" \
        -k "$HTTP_PROXY_KEY" \
        -K "$PROXY_SPN" \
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
        die "certmonger did not issue proxy TLS cert within 180s"
    fi
    chmod 600 "$HTTP_PROXY_KEY"
fi

# --- Explicit verification (no silent success) -----------------------------
ipa servicedelegationrule-show "$RULE" \
    | grep -q "Member principals:" \
    || die "delegation rule ${RULE} has no member principal"
ipa servicedelegationtarget-show "$TARGET" \
    | grep -q "Member principals:" \
    || die "delegation target ${TARGET} has no member principal"
for f in /root/http-proxy.keytab /root/http-app.keytab "$HTTP_PROXY_CERT"; do
    [[ -s "$f" ]] || die "expected staged file ${f} is missing/empty"
done

kdestroy || true
log "delegation configuration complete"
setup_ready delegation
