# IdM PQC Patterns — EnMaaS / idm-ci Handoff

**Classification:** RH Only
**Date:** 2026-12-10
**Owner:** afarley
**Design doc:** [IDM-PQC-PATTERNS.md](../docs/IDM-PQC-PATTERNS.md)

---

## What This Is

Five patterns for protecting legacy RHEL 6/7/8 IdM-enrolled clients against harvest-now-decrypt-later attacks. The design doc is complete. This handoff covers what needs real multi-node infrastructure to test.

## What's Been Proven Locally (podman)

The existing PQC reverse proxy PoC validates:

- X25519MLKEM768 TLS 1.3 key exchange through nginx, HAProxy, stunnel (14/14 tests)
- SSH ML-KEM key exchange through OpenSSH 10.2 bastion
- Session termination (PQC external, classical internal)
- Strict mode (PQC-only, no classical fallback)

**Not yet tested locally:**
- stunnel wrapping actual LDAPS (636) or KDC (88) traffic
- FreeIPA constrained delegation (S4U2Proxy) through PQC proxy
- Real SSSD enrollment through PQC tunnel

## What Needs EnMaaS / idm-ci

### Test 1: stunnel LDAPS tunnel (Pattern 1)

**Goal:** LDAP operations work through PQC stunnel tunnel to real IdM

**Topology:**
```
RHEL 7/8 client → stunnel (client mode, PQC) → stunnel (server mode, PQC) → IdM LDAPS (636)
```

**Setup:**
1. IdM server (RHEL 10.2) — standard `ipa-server-install`
2. Server-side stunnel (on IdM host or sidecar) — accept :7636, connect 127.0.0.1:389 (plain LDAP — stunnel terminates TLS; erratum, was :636), PQC curves
3. Client-side stunnel (on legacy RHEL or on a tunnel proxy) — accept 127.0.0.1:1636, connect idm:7636
4. SSSD on client configured: `ldap_uri = ldaps://127.0.0.1:1636`

**Validation:**
- `ldapsearch -H ldaps://127.0.0.1:1636 -x -b "dc=example,dc=test"` returns directory entries
- `openssl s_client -connect idm:7636 -groups X25519MLKEM768` shows PQC negotiation
- `sssd` starts and resolves users through the tunnel

**stunnel configs:** See `IDM-PQC-PATTERNS.md` Section 2 for client-side and server-side configs.

### Test 2: stunnel KDC tunnel (Pattern 1)

**Goal:** Kerberos authentication works through PQC tunnel

**Topology:**
```
RHEL 7/8 client → stunnel (PQC) → stunnel (PQC) → IdM KDC (88)
```

**Setup:**
1. Same IdM server as Test 1
2. Server-side stunnel: accept :7088, connect 127.0.0.1:88
3. Client `krb5.conf`: `kdc = 127.0.0.1:1088`
4. Client-side stunnel: accept 127.0.0.1:1088, connect idm:7088

**Validation:**
- `kinit admin@EXAMPLE.TEST` succeeds
- `klist` shows valid TGT
- Wireshark/tcpdump on the wire between stunnels shows TLS 1.3 only (no plaintext Kerberos)

**Note:** KDC uses TCP here (stunnel requires TCP). Default Kerberos prefers UDP — the krb5.conf must set `udp_preference_limit = 1` to force TCP.

### Test 3: Constrained delegation through PQC proxy (Pattern 2)

**Goal:** HTTP SPNEGO auth works through PQC TLS proxy using S4U2Proxy

**Topology:**
```
Client (kinit + curl --negotiate) → Apache httpd PQC proxy → Backend web app (SPNEGO)
                                     mod_auth_gssapi + S4U2Proxy
```

**Setup:**
1. IdM server with delegation rules configured:
   ```bash
   ipa service-add HTTP/proxy.example.test
   ipa service-add HTTP/app.example.test
   ipa servicedelegationrule-add pqc-proxy-delegation
   ipa servicedelegationrule-add-member pqc-proxy-delegation \
       --principals=HTTP/proxy.example.test@EXAMPLE.TEST
   ipa servicedelegationtarget-add pqc-proxy-backends
   ipa servicedelegationtarget-add-member pqc-proxy-backends \
       --principals=HTTP/app.example.test@EXAMPLE.TEST
   ipa servicedelegationrule-add-target pqc-proxy-delegation \
       --servicedelegationtargets=pqc-proxy-backends
   ipa-getkeytab -s idm.example.test -p HTTP/proxy.example.test -k /etc/proxy.keytab
   ipa service-mod HTTP/proxy.example.test --ok-to-auth-as-delegate=true
   ```
2. Apache httpd proxy (RHEL 10.2) with:
   - PQC TLS: `SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1`
   - mod_auth_gssapi: `GssapiUseS4U2Proxy on`
   - See `IDM-PQC-PATTERNS.md` Section 3 for full httpd config
3. Backend web app (RHEL 7/8) with mod_auth_gssapi (classical)

**Validation:**
- `curl --negotiate -u : https://proxy.example.test:443/api/whoami` returns the user principal (not proxy principal)
- IdM KDC logs show S4U2Proxy ticket issuance
- PQC key exchange confirmed on proxy frontend

### Test 4: Combined stunnel + delegation (Patterns 1+2)

**Goal:** Full stack — LDAP through tunnel AND web app through delegation

**Topology:**
```
RHEL 8 client → stunnel (LDAPS) → IdM
              → curl --negotiate → PQC proxy (S4U2Proxy) → Backend
```

**Validation:** Both LDAP and SPNEGO work for same client. SSSD resolves users through tunnel; web app delegates through proxy.

### Test 5: Legacy client matrix

| Client OS | Test | Expected Result |
|-----------|------|-----------------|
| RHEL 6 | ldapsearch through stunnel tunnel | Pass (stunnel 4.x on RHEL 6 as client) |
| RHEL 7 | kinit + klist through stunnel tunnel | Pass |
| RHEL 8 | Full stack (stunnel + delegation) | Pass |
| RHEL 10.2 | Direct PQC LDAPS (no tunnel) | Pass (baseline — native PQC) |

### Test 6: Performance baseline

**Goal:** Measure PQC overhead on IdM operations

| Metric | Test | Method |
|--------|------|--------|
| LDAP latency | 1000 ldapsearch through tunnel vs direct | `time` loop, compare median |
| Kerberos latency | 100 kinit through tunnel vs direct | `time` loop, compare median |
| Throughput | Bulk user lookup (1000 users) | SSSD cache miss scenario |

Expected: <1ms additional latency per operation (tunnel handshake amortized over connection).

---

## idm-ci Topology File (Sketch)

```yaml
topology:
  - name: idm-server
    os: rhel-10.2
    role: master
    packages:
      - ipa-server
      - stunnel
      - openssl
    scripts:
      - setup-idm.sh
      - setup-stunnel-server.sh
      - setup-delegation-rules.sh

  - name: pqc-proxy
    os: rhel-10.2
    role: proxy
    packages:
      - httpd
      - mod_auth_gssapi
      - mod_ssl
      - stunnel
      - openssl
    scripts:
      - setup-httpd-proxy.sh
      - enroll-proxy-keytab.sh

  - name: backend-app
    os: rhel-8
    role: backend
    packages:
      - httpd
      - mod_auth_gssapi
    scripts:
      - setup-backend-app.sh

  - name: legacy-client-7
    os: rhel-7.9
    role: client
    packages:
      - sssd
      - stunnel
      - krb5-workstation
      - openldap-clients
    scripts:
      - setup-client-stunnel.sh
      - test-ldap-tunnel.sh
      - test-kinit-tunnel.sh

  - name: legacy-client-8
    os: rhel-8.10
    role: client
    packages:
      - sssd
      - stunnel
      - krb5-workstation
      - openldap-clients
      - curl
    scripts:
      - setup-client-stunnel.sh
      - test-ldap-tunnel.sh
      - test-kinit-tunnel.sh
      - test-delegation.sh
```

---

## Package Dependencies

### On IdM server / PQC proxy (RHEL 10.2)
- `stunnel >= 5.80` (PQC curves support)
- `openssl >= 3.5` (X25519MLKEM768)
- `httpd` + `mod_auth_gssapi` (for S4U2Proxy proxy)
- `mod_ssl` (PQC TLS in httpd)

### On legacy clients (RHEL 6/7/8)
- `stunnel` (any version — client mode, connects to PQC server-side stunnel)
- `krb5-workstation` (kinit, klist)
- `openldap-clients` (ldapsearch)
- `sssd` (enrollment through tunnel)

**Key constraint:** Client-side stunnel on RHEL 6/7/8 does NOT need PQC support — it connects to the server-side PQC stunnel. The PQC handshake happens on the server-side stunnel (RHEL 10.2). Client-side stunnel just tunnels TCP.

**Wait — correction:** Both endpoints of the stunnel TLS session must negotiate PQC. RHEL 6/7/8 stunnel ships OpenSSL 1.x, which does NOT support X25519MLKEM768. Two options:

1. **Centralized tunnel proxy** (recommended): legacy clients connect classically to a tunnel proxy on the same VLAN, tunnel proxy does PQC to IdM. No client-side stunnel needed.
2. **Updated stunnel on client:** Build stunnel 5.80+ with OpenSSL 3.5 for RHEL 7/8 (not feasible for RHEL 6).

The centralized proxy is the same architecture as the existing PQC reverse proxy PoC — place the proxy between legacy VLAN and IdM. This is the recommended deployment for the EnMaaS test.

---

## What's NOT in This Handoff

| Item | Why | When |
|------|-----|------|
| ahdapa (Pattern 3) | Needs ahdapa server deployment, separate setup | After ahdapa stabilizes |
| IPsec/WireGuard PQC (Pattern 4) | Libreswan ML-KEM not mainline yet | Track upstream |
| PQ PKINIT / kuipa (Pattern 5) | Research stage, no KDC plugin | RHEL 10.3+ earliest |
| bootc appliance image | Needs registry auth (blocked on VPN) | Next session |

---

## Files to Build Before Handoff

These scripts need to be written before the EnMaaS topology can run:

| Script | Purpose | Status |
|--------|---------|--------|
| `setup-stunnel-server.sh` | Server-side stunnel on IdM host (LDAPS + KDC) | DONE — `scripts/setup-stunnel-server.sh` (2026-12-10, static checks pending) |
| `setup-stunnel-proxy.sh` | Centralized tunnel proxy (dual-homed) | DONE — `scripts/setup-stunnel-proxy.sh` incl. Mode A socat KDC forward |
| `setup-delegation-rules.sh` | IdM S4U2Proxy delegation config | DONE — `scripts/setup-delegation-rules.sh` (+ stages proxy cert/keytabs) |
| `setup-httpd-proxy.sh` | Apache + mod_auth_gssapi PQC proxy | DONE — `scripts/setup-httpd-proxy.sh` |
| `setup-backend-app.sh` | Simple SPNEGO-authenticated web app | DONE — `scripts/setup-backend-app.sh` (`PRINCIPAL=<user>` whoami contract) |
| `test-ldap-tunnel.sh` | ldapsearch through PQC tunnel | DONE — `scripts/test-ldap-tunnel.sh` (mode-agnostic) |
| `test-kinit-tunnel.sh` | kinit through PQC tunnel | DONE — `scripts/test-kinit-tunnel.sh` (KRB5_TRACE + tcpdump evidence) |
| `test-delegation.sh` | curl --negotiate through PQC proxy | DONE — `scripts/test-delegation.sh` |
| `validate-idm-pqc.sh` | Master test runner (like validate-all.sh) | DONE — `scripts/validate-idm-pqc.sh` (kills=/VMs from env; appends RESULTS.md) |

Additional files built beyond this table (plan tasks 1/2/5/12/14):
`scripts/common.sh`, `scripts/setup-idm.sh`, `scripts/setup-client.sh`,
`scripts/test-perf.sh`, `config/stunnel-server.conf`, `config/stunnel-proxy.conf`,
`config/httpd-proxy.conf`, `idm-ci-topology.yaml`.

**KDC matrix ruling (2026-12-10):** Test 2 as written (client-side stunnel)
and the centralized-proxy correction conflict — `kinit` speaks raw Kerberos,
not TLS, so a centralized proxy can only plain-forward :88 on the client VLAN
(Kerberos payloads are symmetrically encrypted, design doc §1). Both modes
built; matrix runs BOTH: client-6/7 centralized (Mode A), client-8 strict
(Mode B, per-client stunnel). See `idm-ci-topology.yaml`.

Plan: `docs/superpowers/plans/2026-12-10-idm-pqc-enmaas-scripts.md`
(all scripts authored 2026-12-10 in the EnMaaS session; `bash -n`/shellcheck/
commit/execution deferred — Bash blocked in that session).
