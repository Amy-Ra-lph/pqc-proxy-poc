# IdM PQC Patterns — Protecting Legacy Kerberos and LDAP

**Classification:** RH Only
**Date:** 2026-12-10
**Scope:** PQC-aware patterns for legacy RHEL 6/7/8 clients enrolled in FreeIPA/IdM — protecting Kerberos, LDAP, and certificate operations against harvest-now-decrypt-later attacks
**Related:** [THREAT-ASSESSMENT.md](THREAT-ASSESSMENT.md) | [WHY-NOT-BACKPORT.md](WHY-NOT-BACKPORT.md) | [architecture.html](architecture.html)

---

## 1. The Problem

Legacy RHEL 6/7/8 systems enrolled in FreeIPA/IdM use Kerberos and LDAP with classical cryptography. While the Kerberos *protocol itself* uses symmetric AES (quantum-safe), the *transport and certificate operations* around it are quantum-vulnerable:

- TLS connections to IdM services use classical DH/ECDH key exchange
- PKINIT certificate-based authentication uses RSA/DH
- Dogtag/RHCS certificate operations use classical key exchange
- HTTP services behind PQC proxies face the FQDN/SPN mismatch problem

A harvest-now-decrypt-later (HNDL) adversary capturing IdM traffic today can recover Kerberos tickets, LDAP directory contents, and certificate material when a cryptographically-relevant quantum computer becomes available.

### What's Already Quantum-Safe

| Component | Why It's Safe | Notes |
|-----------|---------------|-------|
| Password-based Kerberos pre-auth | AES symmetric key derived from password | Key never traverses the network |
| Service tickets (TGS-REP) | AES-256 session keys, symmetric encryption | Encrypted to service keytab |
| FAST armor | Symmetric tunnel inside Kerberos | Protects pre-auth exchange |
| Kerberos AP-REQ/AP-REP | Symmetric session key encryption | Already quantum-resistant |

### What's Quantum-Vulnerable

| Component | Protocol | Port(s) | Vulnerability |
|-----------|----------|---------|---------------|
| LDAPS to 389-ds | TLS 1.2/1.3 | 636 | Classical ECDH/DHE key exchange — HNDL recovers directory contents |
| HTTPS to IdM web UI | TLS 1.2/1.3 | 443 | Same — HNDL recovers admin operations, user/host management |
| StartTLS on LDAP | TLS over 389 | 389 | Same as LDAPS |
| PKINIT (certificate pre-auth) | Kerberos + RSA/DH | 88 | RSA key transport or DH key agreement — HNDL recovers PKINIT session |
| Dogtag CMP/SCEP/REST | TLS 1.2/1.3 | 8443 | Classical key exchange — HNDL recovers cert enrollment operations |
| KDC replication (GSSAPI+TLS) | TLS between replicas | 636 | Replica-to-replica sync over classical TLS |

### The SPN Problem

HTTP services using SPNEGO (Kerberos in HTTP) through a TLS-terminating proxy face a fundamental identity mismatch:

```
Client obtains: TGS for HTTP/app.example.com@REALM
Proxy terminates TLS as: proxy.example.com
Backend expects: HTTP/app.example.com@REALM

Problem: proxy cannot decrypt SPNEGO token — it's encrypted to
the backend's service principal, not the proxy's.
```

This is not a PQC-specific problem, but PQC proxying makes it unavoidable — the proxy *must* terminate TLS to upgrade the key exchange, which means it *must* also handle the Kerberos identity layer.

---

## 2. Pattern 1 — Transport Tunnel (stunnel for LDAPS + KDC)

**Protects:** Wire-level HNDL on LDAP, LDAPS, KDC, and Dogtag traffic
**Complexity:** Low
**SPN issue:** None — Kerberos protocol runs unchanged inside tunnel

### Architecture

```
  Legacy RHEL 6/7/8 Client                                        IdM Server
  ┌─────────────────────────┐     PQC Tunnel      ┌──────────────────────────┐
  │ sssd / kinit / ldapsearch│                      │ KDC (88)                │
  │          │                │                      │ 389-ds (636)            │
  │   stunnel (local)         │──[X25519MLKEM768]──▸│ stunnel (server-side)   │
  │   localhost:1636 → :636   │   PQC TLS 1.3       │ or: PQC-aware 389-ds   │
  │   localhost:1088 → :88    │                      │                        │
  └─────────────────────────┘                      └──────────────────────────┘
```

**How it works:**

1. Client-side stunnel listens on `localhost:1636` (LDAPS) and `localhost:1088` (KDC)
2. stunnel opens PQC TLS 1.3 tunnel (X25519MLKEM768) to server-side stunnel
3. Server-side stunnel forwards to IdM's actual ports (636, 88)
4. All IdM protocols (LDAP, Kerberos) run unchanged inside the tunnel
5. SSSD configured to point at `localhost:1636` instead of IdM server directly

**Variant — centralized tunnel proxy:**

```
  Legacy Client ──[classical]──▸ Tunnel Proxy (RHEL 10.2+) ──[PQC TLS]──▸ IdM Server
                                 stunnel on dual-homed host
```

Client doesn't need stunnel locally — the tunnel proxy sits on the same VLAN as the legacy clients and handles PQC termination. Same pattern as the existing PQC reverse proxy PoC.

### Configuration

**Client-side stunnel (on RHEL 6/7/8 or on tunnel proxy):**

```ini
[ldaps-pqc]
client = yes
accept = 127.0.0.1:1636
connect = idm.example.com:7636
curves = X25519MLKEM768:X25519:prime256v1
sslVersion = TLSv1.3

[kdc-pqc]
client = yes
accept = 127.0.0.1:1088
connect = idm.example.com:7088
curves = X25519MLKEM768:X25519:prime256v1
sslVersion = TLSv1.3
```

**Server-side stunnel (on IdM server or sidecar):**

```ini
[ldaps-pqc]
accept = 7636
connect = 127.0.0.1:389   ; PLAIN LDAP — stunnel already terminated TLS
curves = X25519MLKEM768:X25519:prime256v1
cert = /etc/pki/tls/certs/idm.pem
key = /etc/pki/tls/private/idm.key
```

> **Erratum (2026-12-10):** earlier revisions had `connect = 127.0.0.1:636` —
> wrong: stunnel server mode forwards decrypted PLAIN TCP, and 389-ds port
> 636 expects a TLS handshake. Connect to the plain-LDAP port 389 (IdM
> permits plain binds from localhost by default). The KDC section is
> unaffected (port 88 is plain TCP Kerberos).

**SSSD override (`/etc/sssd/sssd.conf` on client):**

```ini
[domain/example.com]
ldap_uri = ldaps://127.0.0.1:1636
krb5_server = 127.0.0.1:1088
```

### STRIDE-lite

| Category | Key Risk | Mitigation |
|----------|----------|------------|
| Spoofing | Rogue tunnel endpoint | mTLS between stunnel endpoints, certificate pinning |
| Tampering | Tunnel config modification | Immutable bootc image for tunnel proxy |
| Info disclosure | Plaintext between client and local stunnel | Localhost-only binding; for proxy variant, VLAN isolation on client segment |
| Denial of service | Tunnel saturation | Connection limits, health checks, failover to second tunnel |

---

## 3. Pattern 2 — Constrained Delegation (S4U2Proxy)

**Protects:** HTTP/SPNEGO services behind PQC reverse proxy
**Complexity:** Medium-High
**SPN issue:** Solved — proxy authenticates as itself, delegates to backend

### The S4U2Proxy Flow

```
                     1. TGT for user@REALM
  Client ─────────────────────────────────────▸ KDC
    │
    │  2. TGS for HTTP/proxy.example.com@REALM
    │─────────────────────────────────────────▸ KDC
    │
    │  3. SPNEGO (Negotiate) with TGS for proxy SPN
    │──[PQC TLS 1.3]──▸ PQC Proxy (RHEL 10.2+)
    │                     │
    │                     │  4. Proxy validates SPNEGO → gets client identity
    │                     │  5. S4U2Proxy: proxy requests TGS for
    │                     │     HTTP/app.example.com on behalf of user
    │                     │──────────────────▸ KDC
    │                     │
    │                     │  6. Proxy presents delegated TGS to backend
    │                     │──[classical]──▸ Backend (RHEL 6/7/8)
    │                     │                  mod_auth_gssapi validates
```

### IdM Configuration

```bash
# 1. Create service principal for the PQC proxy
ipa service-add HTTP/proxy.example.com

# 2. Create service principal for the backend (if not existing)
ipa service-add HTTP/app.example.com

# 3. Create a delegation rule — proxy can obtain tickets for backend
ipa servicedelegationrule-add pqc-proxy-delegation
ipa servicedelegationrule-add-member pqc-proxy-delegation \
    --principals=HTTP/proxy.example.com@EXAMPLE.COM
ipa servicedelegationtarget-add pqc-proxy-backends
ipa servicedelegationtarget-add-member pqc-proxy-backends \
    --principals=HTTP/app.example.com@EXAMPLE.COM
ipa servicedelegationrule-add-target pqc-proxy-delegation \
    --servicedelegationtargets=pqc-proxy-backends

# 4. Generate keytab for proxy
ipa-getkeytab -s idm.example.com -p HTTP/proxy.example.com -k /etc/proxy.keytab

# 5. Allow the proxy service to perform delegation
ipa service-mod HTTP/proxy.example.com --ok-to-auth-as-delegate=true
```

### Proxy Configuration (Apache httpd + mod_auth_gssapi)

```apache
# /etc/httpd/conf.d/pqc-proxy.conf
<VirtualHost *:443>
    ServerName proxy.example.com

    SSLEngine on
    SSLCertificateFile /etc/pki/tls/certs/proxy.pem
    SSLCertificateKeyFile /etc/pki/tls/private/proxy.key
    SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1
    SSLProtocol -all +TLSv1.3

    <Location />
        AuthType GSSAPI
        AuthName "PQC Kerberos Proxy"
        GssapiCredStore keytab:/etc/proxy.keytab
        GssapiDelegCcacheDir /run/httpd/ccaches
        GssapiUseS4U2Proxy on
        GssapiAllowedMech krb5
        Require valid-user
    </Location>

    # Reverse proxy to backend — uses delegated credential
    ProxyPass / http://app.internal.example.com:80/
    ProxyPassReverse / http://app.internal.example.com:80/
    GssapiDelegCcacheEnvvar KRB5CCNAME
</VirtualHost>
```

### When to Use This

- IdM web UI (HTTPS) through PQC proxy
- Any SPNEGO-authenticated web application
- API services that use Kerberos/Negotiate auth headers

### Limitations

- Requires explicit delegation rules per backend service — cannot do "delegate to anything"
- Proxy must be enrolled in IdM (or at minimum have a keytab)
- Adds latency: extra KDC round-trip for S4U2Proxy ticket
- Client must target proxy FQDN, not backend FQDN (DNS or CNAME redirect)

### STRIDE-lite

| Category | Key Risk | Mitigation |
|----------|----------|------------|
| Spoofing | Proxy impersonates user to any backend | Delegation rules restrict target SPNs — proxy can only delegate to listed services |
| Tampering | Modified delegation rules grant over-broad access | IdM audit log on delegation rule changes, RBAC on `ipa servicedelegationrule-*` |
| Repudiation | Proxy-initiated requests not attributable to user | Proxy logs client principal + delegated principal; IdM KDC logs S4U2Proxy operations |
| Elevation of privilege | Compromised proxy delegates to all backends | Principle of least privilege in delegation targets; time-limited keytabs; HBAC rules |

---

## 4. Pattern 3 — OAuth2 Device Flow (ahdapa)

**Protects:** Authentication flow itself — replaces direct Kerberos over the wire with OAuth2/OIDC over PQC TLS, then issues Kerberos ticket server-side
**Complexity:** Medium
**SPN issue:** None — no SPNEGO over the wire

### Architecture

```
  Legacy Client (RHEL 6/7/8)              ahdapa AS (RHEL 10.2+)         IdM KDC
  ┌───────────────────────┐              ┌──────────────────────┐       ┌─────────┐
  │                        │              │ OAuth2 Authorization │       │         │
  │ 1. Device code request │──[PQC TLS]──▸│    Server            │       │         │
  │                        │              │                      │       │         │
  │ 2. User authenticates  │   (browser)  │ 3. Validate authn    │       │         │
  │    at verification URL │─────────────▸│    (IdM/LDAP bind)   │       │         │
  │                        │              │                      │       │         │
  │ 4. Poll for token      │──[PQC TLS]──▸│ 5. Issue OAuth2 token│       │         │
  │                        │              │                      │       │         │
  │ 6. Exchange token      │──[PQC TLS]──▸│ 7. kinit on behalf   │──────▸│ TGT    │
  │    for Kerberos ticket │              │    of user           │       │         │
  │                        │              │ 8. Return ccache     │       │         │
  │ 9. Use TGT locally     │              │                      │       │         │
  └───────────────────────┘              └──────────────────────┘       └─────────┘
```

**Key insight:** The client never performs classical-crypto Kerberos over the wire. The OAuth2 flow runs over PQC TLS. The Kerberos operation (kinit) happens server-side on a system that supports PQC natively.

### Reference

- **Project:** `forge.fedoraproject.org/freeipa/ahdapa`
- **PR#52:** Device flow hardening — rate limiting, token binding
- **Constraint:** ahdapa cannot introspect tokens at IdM KDC (see `ahdapa-introspect-limitation.md`)
- **PQC cookie constraint:** Session cookies bound to TLS channel — PQC upgrade changes channel binding

### When to Use This

- Environments moving toward OAuth2/OIDC for identity
- Clients that have a browser but limited Kerberos client capabilities
- IoT/edge devices that need Kerberos tickets but can't run full kinit
- Gradual migration path from Kerberos-only to hybrid OAuth2+Kerberos

### Limitations

- Requires ahdapa deployment (not yet production-ready)
- Device flow needs browser access for user verification step
- Server-side kinit means KDC communication is not PQC-protected unless KDC also runs PQC TLS (Pattern 1 solves this)
- Cookie/session management adds attack surface

### STRIDE-lite

| Category | Key Risk | Mitigation |
|----------|----------|------------|
| Spoofing | Rogue authorization server | TLS certificate pinning, DNS validation |
| Tampering | Token modification in transit | PQC TLS protects token exchange; JWT signature validation |
| Info disclosure | OAuth2 token leakage exposes identity | Short-lived tokens, token binding to PQC TLS channel (PR#52) |
| Denial of service | Device code polling flood | Rate limiting in ahdapa (PR#52), `Retry-After` headers |

---

## 5. Pattern 4 — Network Tunnel (IPsec/WireGuard PQC)

**Protects:** All traffic between client and IdM — every protocol, every port
**Complexity:** Medium
**SPN issue:** None — tunnel is transparent, FQDNs resolve through tunnel

### Architecture

```
  Legacy Client (RHEL 6/7/8)                                     IdM Server
  ┌─────────────────────────┐                                   ┌──────────────┐
  │ sssd / kinit / ldapsearch│                                   │ KDC (88)     │
  │          │                │                                   │ 389-ds (636) │
  │   WireGuard / IPsec       │══[PQC-encrypted tunnel]═════════▸│ WireGuard /  │
  │   tunnel interface        │  Roaring (ML-KEM WG fork)        │ IPsec        │
  │   10.200.0.2/32           │  or Libreswan + ML-KEM           │ 10.200.0.1/32│
  └─────────────────────────┘                                   └──────────────┘
```

**How it works:**

1. VPN tunnel established with PQC key exchange (ML-KEM)
2. All traffic to IdM routes through the tunnel interface
3. No application-level changes — SSSD, kinit, ldapsearch all work unchanged
4. FQDNs resolve normally; SPNs match because the tunnel is transparent

### PQC VPN Options

| Technology | PQC Status | RHEL Availability |
|------------|-----------|-------------------|
| **Libreswan (IPsec)** | ML-KEM support in development; IKEv2 PQ hybrid drafts | RHEL 9.x/10.x (classical); PQ experimental |
| **WireGuard + Roaring** | Roaring fork adds ML-KEM-768 to Noise handshake | Unofficial fork, not in RHEL |
| **OpenVPN + PQC plugin** | OpenSSL 3.5 provider-based PQ key exchange | Requires custom build |
| **stunnel point-to-point** | X25519MLKEM768 (this PoC) | RHEL 10.2+ (stunnel 5.80+) |

### When to Use This

- Small fleet where per-client tunnel config is acceptable
- High-security environments requiring blanket PQC protection
- Environments with many IdM-integrated protocols (LDAP + Kerberos + HTTP + cert ops)
- Air-gapped or classified networks where compliance mandates full-stack PQC

### Limitations

- Requires tunnel client on every legacy host (or a gateway appliance)
- WireGuard PQC is not mainline — Roaring is an experimental fork
- IPsec PQC (IKEv2 + ML-KEM) is in IETF draft stage
- Adds network complexity: MTU reduction, tunnel interface management, failover
- stunnel point-to-point (Pattern 1) is the pragmatic near-term alternative

### STRIDE-lite

| Category | Key Risk | Mitigation |
|----------|----------|------------|
| Spoofing | Rogue tunnel endpoint | Pre-shared keys or certificate-based tunnel auth |
| Info disclosure | Tunnel key compromise exposes all protocols | Key rotation, PFS in IKEv2/WireGuard handshake |
| Denial of service | Tunnel saturation or teardown | Redundant tunnels, keepalive monitoring |
| Elevation of privilege | Tunnel grants full network access | Network policy inside tunnel (nftables), HBAC rules at IdM layer |

---

## 6. Pattern 5 — PQC PKINIT (Future — kuipa)

**Protects:** Kerberos pre-authentication itself — native PQC in the Kerberos handshake
**Complexity:** High (requires KDC and client library changes)
**SPN issue:** None — native Kerberos, no proxy involved
**Status:** Research / experimental

### Architecture

```
  Client (RHEL 10.2+)                                   IdM KDC (RHEL 10.2+)
  ┌─────────────────────────┐                           ┌──────────────────────┐
  │ kinit -X X509_user_identity│                        │ KDC with PQ PKINIT   │
  │                            │                        │ support              │
  │ ML-DSA-65 client cert      │──[PQ PKINIT]──────────▸│ ML-DSA-65 KDC cert   │
  │ ML-KEM-768 key exchange    │  AS-REQ with PQ DH     │ ML-KEM-768 KDC key   │
  │                            │                        │                      │
  │ Receives: TGT with         │◂─[AS-REP]─────────────│ Issues TGT           │
  │ PQ-protected session key   │                        │                      │
  └─────────────────────────┘                           └──────────────────────┘
```

### What kuipa Does

kuipa (Rust PQ credential lifecycle manager) provides:

1. **ML-DSA certificate generation** — PQ X.509 certificates for PKINIT
2. **ML-KEM key agreement** — PQ Diffie-Hellman equivalent in Kerberos pre-auth
3. **Credential lifecycle** — renewal, rotation, revocation of PQ credentials
4. **RHCS integration** — requests PQ certificates from Dogtag CA

### NIST PQ PKINIT Work

NIST's PQ PKINIT draft specifies:

- Replacing RSA/DH in PKINIT with ML-KEM-768 for key agreement
- Replacing RSA signatures in PKINIT with ML-DSA-65 for authentication
- Hybrid mode: classical PKINIT + PQ PKINIT in parallel (transition period)

### When This Becomes Viable

- **KDC support:** MIT Kerberos / FreeIPA KDC needs PQ PKINIT plugin — not yet available
- **Client support:** krb5 client libraries need ML-KEM/ML-DSA support — in development
- **Certificate infrastructure:** RHCS ships ML-DSA (already done) — but PKINIT certificate profiles need PQ templates
- **Timeline:** Earliest RHEL 10.3–10.4 (2027–2028) for experimental, production in RHEL 11

### Limitations

- Does NOT help legacy RHEL 6/7/8 — requires new client libraries
- KDC-side implementation is research-stage
- FIPS validation for PQ PKINIT is years away (CMVP timeline)
- Only protects the Kerberos pre-auth step — LDAP TLS still needs separate PQC protection

### STRIDE-lite

| Category | Key Risk | Mitigation |
|----------|----------|------------|
| Spoofing | Forged ML-DSA certificate | Certificate chain validation, RHCS-issued certs only |
| Tampering | Modified PQ PKINIT parameters in AS-REQ | Cryptographic binding in ML-KEM encapsulation |
| Info disclosure | Side-channel on ML-KEM in KDC | Constant-time implementation, dedicated KDC hardware |

---

## 7. Recommendation Matrix

| Pattern | Protects | SPN Issue? | Client Changes | IdM Changes | Complexity | Best For |
|---------|----------|------------|----------------|-------------|------------|----------|
| **1. Transport tunnel** | LDAP, KDC wire traffic | No | stunnel config or point to tunnel proxy | Server-side stunnel (sidecar) | **Low** | HNDL protection now, any fleet size |
| **2. Constrained delegation** | HTTP/SPNEGO through PQC proxy | **Solved** | Target proxy FQDN | Delegation rules, proxy SPN | **Medium-High** | Web apps with Kerberos auth |
| **3. OAuth2 device flow** | Auth flow itself | No | ahdapa client | ahdapa server deployment | **Medium** | OAuth2 migration path |
| **4. Network tunnel** | Everything | No | VPN client per host | VPN endpoint | **Medium** | Small fleet, high-security |
| **5. PQ PKINIT** | Kerberos pre-auth | No | New krb5 libs (RHEL 10.2+) | KDC PQ plugin | **High** | Future — not legacy-compatible |

### Decision Guide

```
Need to protect legacy (RHEL 6/7/8) clients?
├── Yes → Need HTTP/SPNEGO through proxy?
│         ├── Yes → Pattern 2 (Constrained Delegation)
│         │         + Pattern 1 (stunnel for LDAP/KDC)
│         └── No  → How many clients?
│                   ├── Many (100+) → Pattern 1 (centralized tunnel proxy)
│                   └── Few (<100)  → Pattern 1 or Pattern 4 (tunnel per client)
│
└── No (RHEL 10.2+ only) → Pattern 5 (PQ PKINIT) when available
                            + Pattern 1 (stunnel for LDAP until 389-ds gets native PQC)
```

### Layering Patterns

Patterns are not mutually exclusive. Recommended combinations:

| Scenario | Patterns | Why |
|----------|----------|-----|
| Legacy fleet, LDAP + web apps | 1 + 2 | stunnel protects LDAP/KDC wire; constrained delegation handles SPNEGO through PQC proxy |
| Legacy fleet, LDAP only | 1 | Simplest — stunnel wraps LDAP and KDC traffic |
| High-security / air-gapped | 4 (+ 1 fallback) | Network tunnel covers everything; stunnel as backup if tunnel goes down |
| Transition to OAuth2 | 3 + 1 | ahdapa for new auth flows; stunnel for existing LDAP operations |
| Greenfield (RHEL 10.2+) | 5 (future) | Native PQ PKINIT — no proxy needed |

---

## 8. Compliance Mapping

Same frameworks as the main threat assessment, applied to IdM-specific risks.

| Framework | Requirement | IdM PQC Pattern Coverage |
|-----------|-------------|--------------------------|
| **[PCI DSS 4.0.1][pci]** | [§12.3.3][pci-guidance] — Annual cryptographic review with vulnerability response strategy (mandatory since March 2025). Does NOT explicitly require PQC, but quantum risk is now part of the review a QSA expects. §4.2.1.1 — Cryptographic inventory for cardholder data in transit. | Patterns 1/4 protect IdM traffic carrying access credentials for cardholder data systems. Satisfies the "documented strategy" requirement. |
| **NYDFS 500** | §500.15 — Encryption of nonpublic information in transit | LDAP directory contents (employee PII, group memberships) are nonpublic — Patterns 1/2/4 protect |
| **[CNSA 2.0][cnsa]** | ML-KEM-768 for key establishment by 2030 | Patterns 1–4 use ML-KEM today (hybrid); Pattern 5 adds native PQ to Kerberos |
| **[NIST IR 8547][ir8547]** | PQC key establishment by Dec 2030, signatures by Dec 2031 (federal/NSS). ECDSA/EdDSA/RSA deprecated after 2030, disallowed after 2035. | All patterns advance PQC transition for key establishment; Pattern 5 is the end-state for Kerberos |
| **[EO 14412][eo14412]** | US high-value/high-impact systems must migrate to PQC (June 2026) | Federal IdM deployments fall under this mandate |
| **FedRAMP** | FIPS 140 validated crypto modules | Hybrid mode (X25519MLKEM768) works with FIPS-validated OpenSSL; pure ML-KEM FIPS pending CMVP |

[pci]: https://www.pcisecuritystandards.org/document_library/
[pci-guidance]: https://docs-prv.pcisecuritystandards.org/Guidance%20Document/Cryptography/PCI-Cryptography-Guidance-v1_0.pdf
[cnsa]: https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF
[ir8547]: https://csrc.nist.gov/pubs/ir/8547/final
[eo14412]: https://www.whitehouse.gov/briefing-room/presidential-actions/2025/01/15/executive-order-on-strengthening-and-promoting-innovation-in-the-nations-cybersecurity/

---

## 9. Test Plan

### Phase 1 — Local (podman) — Can Start Now

#### Test 1A: stunnel LDAPS tunnel

```bash
# FreeIPA server container (classical)
podman run -d --name ipa-server \
  -h ipa.example.test \
  --network pqc-idm \
  freeipa/freeipa-server:fedora-rawhide

# Server-side stunnel (PQC, RHEL 10.2+)
podman run -d --name stunnel-server \
  --network pqc-idm \
  localhost/pqc-stunnel:latest  # from existing PoC

# Test: ldapsearch through PQC tunnel
ldapsearch -H ldaps://localhost:1636 -x -b "dc=example,dc=test"
```

**Validates:** LDAP operations work through PQC stunnel tunnel; PQC key exchange negotiated (check with `openssl s_client -groups X25519MLKEM768`)

#### Test 1B: stunnel KDC tunnel

```bash
# Configure KDC tunnel (port 88 → stunnel → PQC → stunnel → KDC)
# Client krb5.conf points to localhost:1088
kinit admin@EXAMPLE.TEST
# Success = Kerberos AS-REQ/AS-REP transited PQC tunnel
```

**Validates:** Kerberos authentication works through PQC tunnel; `klist` shows valid TGT

#### Test 1C: Constrained delegation (S4U2Proxy)

```bash
# FreeIPA server + enrolled proxy host
# 1. ipa service-add HTTP/proxy.example.test
# 2. Create delegation rule (see Pattern 2 config above)
# 3. Apache httpd with mod_auth_gssapi on proxy container
# 4. PQC TLS on proxy (OpenSSL 3.5+)

# Test: curl with SPNEGO to proxy → proxy delegates to backend
curl --negotiate -u : https://proxy.example.test:9443/api/whoami
# Should return: authenticated user principal, not proxy principal
```

**Validates:** S4U2Proxy delegation works through PQC TLS proxy; client identity preserved end-to-end

### Phase 2 — EnMaaS / idm-ci Handoff

Multi-node testing requires real RHEL 6/7/8 enrolled clients — beyond what podman can simulate.

#### Handoff Package

| Item | Content | Destination |
|------|---------|-------------|
| `stunnel-idm.conf` | Server-side + client-side stunnel configs for LDAPS/KDC | EnMaaS deployment |
| `delegation-setup.sh` | IdM delegation rule creation script | idm-ci provisioning |
| `httpd-proxy.conf` | Apache + mod_auth_gssapi + S4U2Proxy config | EnMaaS deployment |
| `Containerfile.bootc` | bootc image with stunnel + httpd + delegation keytab | Registry push |
| `test-matrix.sh` | Automated test suite (extends `validate-all.sh`) | idm-ci test runner |

#### EnMaaS Topology

```
  RHEL 7 client ──┐
  RHEL 8 client ──┤──[classical VLAN]──▸ PQC Proxy/Tunnel (RHEL 10.2 bootc)
  RHEL 6 client ──┘                      │
                                          │──[PQC VLAN]──▸ IdM Server (RHEL 10.2)
                                          │
  RHEL 10 client ──[PQC direct]──────────▸ IdM Server
```

#### Test Matrix (EnMaaS)

| Test | Client OS | Pattern | Validates |
|------|-----------|---------|-----------|
| E2E-01 | RHEL 7 | stunnel tunnel | SSSD enrollment + ldapsearch through PQC tunnel |
| E2E-02 | RHEL 8 | stunnel tunnel | kinit + klist through PQC tunnel |
| E2E-03 | RHEL 6 | stunnel tunnel | Minimum viable LDAP through PQC tunnel |
| E2E-04 | RHEL 8 | S4U2Proxy | curl --negotiate through PQC proxy to backend web app |
| E2E-05 | RHEL 10.2 | Direct PQC | SSSD with PQC-enabled LDAPS (no tunnel needed — baseline) |
| E2E-06 | RHEL 8 | stunnel + S4U2Proxy | Combined: LDAP through tunnel + web app through delegation |
| E2E-07 | RHEL 7 | FAST armor over tunnel | Kerberos FAST (pre-auth protection) through PQC tunnel |
| PERF-01 | RHEL 8 | stunnel tunnel | 1000 LDAP searches — latency comparison (PQC vs classical) |

#### idm-ci Integration

```yaml
# idm-ci topology file (sketch)
topology:
  - name: idm-server
    os: rhel-10.2
    role: master
    packages: [ipa-server, stunnel]
  - name: pqc-proxy
    os: rhel-10.2
    role: proxy
    image: bootc/pqc-idm-proxy:latest
  - name: legacy-client-7
    os: rhel-7
    role: client
    packages: [sssd, stunnel, krb5-workstation]
  - name: legacy-client-8
    os: rhel-8
    role: client
    packages: [sssd, stunnel, krb5-workstation]
```

---

## 10. What's NOT Covered

These are out of scope for the IdM PQC patterns but worth tracking:

| Gap | Why It Matters | Where It's Tracked |
|-----|----------------|--------------------|
| **389-ds native PQC TLS** | Server-side PQC support in LDAP — eliminates need for stunnel server-side | Upstream 389-ds / OpenSSL 3.5 integration |
| **MIT Kerberos PQ PKINIT plugin** | Native PQ in KDC — eliminates need for transport tunnels | NIST PQ PKINIT draft, kuipa project |
| **Dogtag PQ enrollment over PQC TLS** | Certificate operations already protected | RHCS ML-DSA shipped; TLS upgrade is OpenSSL config |
| **Replica-to-replica PQC** | IdM replica sync over PQC TLS | Same stunnel pattern; production should use direct 389-ds PQC when available |
| **HBAC over PQC** | Host-based access control rules — policy, not transport | HBAC is enforced at service level, not transport — works unchanged |
