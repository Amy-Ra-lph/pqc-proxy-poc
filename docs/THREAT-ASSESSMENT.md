# PQC Reverse Proxy — Threat Assessment

**Classification:** RH Only  
**Date:** 2026-12-10  
**Scope:** Three PQC reverse proxy patterns (nginx, HAProxy, stunnel) providing post-quantum TLS termination for legacy RHEL 6/7/8 backends  
**Method:** STRIDE threat model + residual risk analysis + compliance mapping

---

## 1. Architecture Overview

```
                    Trust Boundary A                    Trust Boundary B
                    (PQC-protected)                     (classical/plaintext)
                          │                                   │
  External Client ──[TLS 1.3 X25519MLKEM768]──▸ PQC Proxy ──[HTTP/classical TLS]──▸ Legacy Backend
  (browser, API)          │                    (RHEL 10.2+)   │                     (RHEL 6/7/8)
                          │                                   │
                    Public/untrusted                    Internal/trusted network
                    network segment                    segment (VLAN/firewall)
```

The PQC proxy creates two distinct trust boundaries:

- **Boundary A (client → proxy):** PQC-protected TLS 1.3 with hybrid X25519MLKEM768 key exchange. Protects against harvest-now-decrypt-later (HNDL) attacks by quantum-capable adversaries.
- **Boundary B (proxy → backend):** Classical TLS or plaintext HTTP. Relies on network-level controls (segmentation, firewalls) for protection.

The proxy itself is a high-value target — it holds the TLS private key and sees all decrypted traffic in transit.

---

## 2. Trust Boundaries

| Boundary | From | To | Protection | Key Risk |
|----------|------|----|------------|----------|
| A — External | Client | PQC Proxy | TLS 1.3 + X25519MLKEM768 | Proxy compromise exposes private key |
| B — Internal | PQC Proxy | Legacy Backend | Plaintext HTTP or classical TLS | Traffic visible to network-level attacker |
| C — Management | Admin | PQC Proxy | SSH / container management | Privileged access to proxy config and keys |
| D — Supply Chain | Registry | PQC Proxy Image | Image signature / provenance | Tampered image replaces proxy with attacker-controlled version |

**Key observation:** Boundary B is the weakest link. The proxy eliminates quantum risk on the external boundary but does not upgrade the internal connection. An attacker with network access between proxy and backend sees plaintext traffic.

---

## 3. Attack Surface

### 3.1 Proxy Software

| Component | Attack Surface | Severity Context |
|-----------|---------------|------------------|
| OpenSSL 3.5 | TLS implementation, ML-KEM code paths, certificate parsing | Critical — any RCE in OpenSSL compromises all traffic |
| nginx 1.30 | HTTP parsing, proxy_pass, header handling, worker process model | High — HTTP-layer bugs may allow request smuggling |
| HAProxy 3.5 | HTTP/TCP parsing, ACL evaluation, stats socket | High — stats socket exposure grants config read/write |
| stunnel 5.80 | TLS wrapper, process privilege model | Medium — simpler codebase, smaller attack surface |
| Container runtime | podman/crun, kernel namespaces, SELinux policy | High — container escape reaches host and all keys |

### 3.2 Cryptographic Material

| Asset | Location | Risk |
|-------|----------|------|
| Proxy TLS private key | Mounted volume or embedded in image | Key extraction → impersonation of proxy |
| CA certificate + key | Build-time artifact | CA key compromise → arbitrary cert issuance |
| Session keys (ephemeral) | In-memory during TLS handshake | Memory dump during active session → decryption |
| Hybrid KEM shared secret | In-memory, ephemeral | Side-channel extraction during key agreement |

### 3.3 Network Exposure

| Path | Exposure | Control |
|------|----------|---------|
| Client → Proxy (port 443) | Internet-facing | Firewall, rate limiting, DDoS protection |
| Proxy → Backend (port 8080) | Internal network | VLAN segmentation, ACLs, optional mTLS |
| Management (SSH, container API) | Admin network | Bastion host, MFA, audit logging |

### 3.4 Container Image Supply Chain

| Risk | Description |
|------|-------------|
| Base image tampering | Compromised `registry.fedoraproject.org/fedora:44` or `nginx:stable` image |
| Build-time dependency injection | DNF/APT package substitution during `podman build` |
| Registry poisoning | Attacker pushes malicious tag to image registry |
| Stale image | Unpatched OpenSSL or proxy version with known CVE |

---

## 4. STRIDE Analysis

### 4.1 Spoofing

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| S1: Client connects to rogue proxy | Boundary A | Medium | High — HNDL protection bypassed | Certificate pinning, HSTS, DNSSEC |
| S2: Proxy connects to rogue backend | Boundary B | Low (internal net) | High — data exfiltration | mTLS to backend, DNS integrity checks |
| S3: Attacker presents stolen proxy cert | Boundary A | Low | High — full MITM | HSM-backed key storage, cert transparency monitoring |

### 4.2 Tampering

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| T1: HTTP request/response modification on proxy-backend link | Boundary B | Medium (if flat network) | High — data integrity loss | mTLS or IPsec on internal segment |
| T2: Container image modification post-build | Supply chain | Low | Critical — attacker-controlled proxy | Image signing (cosign/sigstore), admission policies |
| T3: Configuration tampering via management access | Boundary C | Low | High — weakened crypto settings | GitOps config management, file integrity monitoring |

### 4.3 Repudiation

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| R1: Denied access to proxy by legitimate admin | Management | Low | Medium — audit gap | Centralized logging (rsyslog → SIEM), immutable audit trail |
| R2: Backend claims it did not receive request | Boundary B | Low | Low — operational dispute | Request ID propagation, correlated proxy + backend logs |

### 4.4 Information Disclosure

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| I1: HNDL attack on classical-only backend link | Boundary B | High (state actors) | High — future decryption of internal traffic | mTLS with PQC on internal segment (requires backend upgrade) |
| I2: Private key extraction from proxy container | Proxy host | Medium | Critical — impersonation + decryption | Key stored in TPM/HSM, not filesystem; memory encryption (SEV-SNP) |
| I3: Proxy access logs leak sensitive request data | Proxy host | Medium | Medium — PII/credential exposure | Log sanitization, access log rotation, encrypted log storage |
| I4: Side-channel attack on ML-KEM implementation | Proxy process | Low (requires co-tenancy) | High — session key recovery | Dedicated hardware, no co-tenancy, constant-time implementation |
| I5: Error messages disclose internal topology | Boundary A | Medium | Low — reconnaissance aid | Custom error pages, suppress backend error forwarding |

### 4.5 Denial of Service

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| D1: TLS handshake flood (ML-KEM is ~150μs more expensive) | Boundary A | High | Medium — proxy overload | Rate limiting, connection limits, SYN cookies |
| D2: Slowloris / slow POST on HTTP proxy | nginx/HAProxy | Medium | Medium — worker exhaustion | Timeout tuning, connection limits per source IP |
| D3: Backend unavailability cascades to proxy | Boundary B | Medium | High — service outage | Health checks, circuit breakers, failover backends |

### 4.6 Elevation of Privilege

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| E1: Container escape from proxy to host | Proxy host | Low | Critical — host compromise, all keys exposed | SELinux enforcing, seccomp profiles, rootless containers, no --privileged |
| E2: Proxy process escalation to root | Proxy container | Low | High — container-level full access | Drop capabilities, run as non-root, read-only filesystem |
| E3: Management interface exposure to untrusted network | Boundary C | Low | High — config/key access | Bind management to localhost, bastion-only access |

---

## 5. Residual Risks

These risks exist regardless of PQC proxy deployment and cannot be mitigated by transport-layer encryption alone.

| Risk | Description | Why Proxy Cannot Address It |
|------|-------------|-----------------------------|
| Application-layer attacks | SQLi, XSS, SSRF, business logic flaws on legacy backend | Proxy terminates TLS, does not inspect or filter application payloads (unless WAF is added) |
| Compromised backend | Attacker already on RHEL 6/7/8 via unpatched CVE | Proxy protects the wire, not the endpoint — backend patching remains critical |
| Insider threat | Authorized admin with access to proxy config and keys | Separation of duties, MFA, audit logging reduce but do not eliminate |
| Legacy backend vulnerabilities | RHEL 6/7/8 EoL, no security updates for kernel/userspace | Proxy does not remediate backend OS vulnerabilities — migration is the fix |
| ML-KEM algorithm risk | NIST-standardized but relatively new; theoretical side-channel or implementation bugs | Hybrid mode (X25519 + ML-KEM) provides defense-in-depth: classical fallback if ML-KEM is broken |
| Proxy-to-backend HNDL | Internal traffic on Boundary B still vulnerable to harvest-now-decrypt-later if attacker has network access | Requires mTLS with PQC on internal segment — but backend can't do PQC |
| DNS-based attacks | Proxy resolves backend by hostname; DNS poisoning redirects to rogue backend | DNSSEC, static host entries, or IP-based backend addressing |

---

## 6. Mitigations

### 6.1 Per-Risk Mitigations

| Risk ID | Mitigation | Priority | Effort |
|---------|-----------|----------|--------|
| S1 | HSTS headers, certificate transparency, DNSSEC | High | Low |
| S2, T1 | mTLS between proxy and backend (classical TLS is sufficient for internal segment) | High | Medium |
| T2 | Image signing with cosign/sigstore, Kubernetes admission controller for signature verification | High | Medium |
| I1 | IPsec or WireGuard tunnel on internal segment as stopgap until backend supports PQC | Medium | Medium |
| I2 | Store private keys in TPM 2.0 or HSM; use SEV-SNP for memory encryption | High | High |
| I3 | Structured logging with PII redaction, ship to SIEM | Medium | Low |
| D1 | HAProxy/nginx rate limiting, `maxconn`, fail2ban or cloud DDoS protection | High | Low |
| D3 | Backend health checks with circuit breaker pattern (HAProxy built-in) | High | Low |
| E1 | SELinux enforcing, seccomp profile, rootless podman, no `--privileged` | Critical | Low |
| E2 | `USER` directive in Containerfile, drop all capabilities, read-only rootfs | High | Low |

### 6.2 Certificate Lifecycle

| Practice | Recommendation |
|----------|---------------|
| Cert issuance | RHCS with ML-DSA for full PQ certificate chain (available today) |
| Cert rotation | Automated via certmonger or ACME; 90-day maximum lifetime |
| CA key protection | Offline CA, HSM-backed; intermediate CA for proxy cert issuance |
| Revocation | OCSP stapling enabled in proxy config; CRL distribution point in cert |
| Monitoring | Certificate transparency log monitoring for unauthorized issuance |

---

## 7. Deployment Hardening Checklist

Production deployment requires hardening beyond the PoC defaults.

### 7.1 Host and Container

- [ ] SELinux set to enforcing mode on proxy host
- [ ] Container runs as non-root user (nginx: use `user nginx;`, HAProxy: default non-root, stunnel: `setuid`/`setgid`)
- [ ] All Linux capabilities dropped except `NET_BIND_SERVICE` (if binding port 443)
- [ ] Read-only container filesystem (`--read-only` with tmpfs for `/tmp`, `/var/run`)
- [ ] Seccomp profile applied (default or custom)
- [ ] No `--privileged` flag
- [ ] Container image signed and verified before deployment
- [ ] Base image pinned to digest, not tag
- [ ] Regular image rebuilds for OpenSSL/proxy security updates (CVE watch)

### 7.2 Network

- [ ] Proxy on dedicated VLAN, firewalled from backend VLAN
- [ ] Only port 443 (or 8443) exposed to external network
- [ ] Backend accessible only from proxy's VLAN (no direct external access)
- [ ] Management access via bastion/jump host only
- [ ] DNS resolution for backend hardened (DNSSEC or static `/etc/hosts`)
- [ ] Consider IPsec/WireGuard tunnel for proxy-to-backend segment

### 7.3 TLS Configuration

- [ ] `ssl_protocols TLSv1.3` only (no TLS 1.2 fallback unless required)
- [ ] PQC group preferred: `X25519MLKEM768:X25519:secp256r1`
- [ ] Strong cipher suite: `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`
- [ ] HSTS header set with long max-age
- [ ] OCSP stapling enabled
- [ ] Session tickets disabled or rotated (prevent session key reuse)

### 7.4 Monitoring and Logging

- [ ] Access logs shipped to centralized SIEM
- [ ] TLS handshake failures logged and alerted (indicates client incompatibility or attack)
- [ ] Backend health check failures alerted
- [ ] Proxy resource utilization monitored (CPU, memory, connections)
- [ ] Certificate expiry monitoring with alerting at 30/14/7 days
- [ ] File integrity monitoring on proxy config and cert files

### 7.5 Operational

- [ ] Automated certificate rotation (certmonger, ACME, or manual runbook)
- [ ] Documented rollback procedure (bootc rollback or container image revert)
- [ ] Incident response runbook for proxy compromise scenario
- [ ] Regular penetration testing of proxy configuration
- [ ] Crypto policy audited quarterly (`update-crypto-policies --show`)

---

## 8. Compliance Mapping

### 8.1 PCI DSS 4.0.1

| Requirement | Description | How PQC Proxy Addresses It |
|-------------|-------------|----------------------------|
| 4.2.1 | Strong cryptography for transmission of cardholder data over open, public networks | X25519MLKEM768 hybrid TLS 1.3 exceeds current strong cryptography requirements; provides quantum-resistant protection |
| 4.2.1.1 | Certificates used for PAN transmission are confirmed as valid and not expired or revoked | Proxy cert lifecycle managed via RHCS / certmonger; OCSP stapling validates in real time |
| 4.2.2 | PAN secured with strong cryptography whenever sent via end-user messaging technologies | Proxy terminates all external TLS; backend connection is internal (not end-user messaging) but should use mTLS for defense-in-depth |
| 2.2.7 | All non-console administrative access encrypted with strong cryptography | Management access to proxy via SSH with strong key exchange |
| 6.3.3 | Security patches installed within defined timeframe | bootc atomic updates enable rapid OpenSSL/proxy patching; image rebuild pipeline automates CVE response |

**Gap:** PCI DSS 4.0.1 does not yet mandate PQC, but the March 2025 "future-dated" requirements encourage organizations to inventory cryptographic assets and plan migration. The proxy provides a compliant interim measure while backend migration proceeds.

### 8.2 NYDFS 500 (23 NYCRR 500)

| Section | Description | How PQC Proxy Addresses It |
|---------|-------------|----------------------------|
| §500.7 | Access privileges and management | Proxy management access restricted to authorized personnel via bastion + MFA |
| §500.12 | Multi-factor authentication | MFA for proxy management access (not proxy TLS itself) |
| §500.15 | Encryption of nonpublic information in transit | PQC TLS on external boundary; classical TLS or network controls on internal boundary |
| §500.16 | Incident response plan | Proxy compromise scenario included in IR runbook |

**Gap:** §500.15 requires encryption "in transit over external networks" — the proxy satisfies this with PQC TLS. Internal proxy-to-backend traffic is on a trusted internal network, but mTLS is recommended for defense-in-depth per NYDFS guidance.

### 8.3 CNSA 2.0 Timeline

| Milestone | Date | PQC Proxy Status |
|-----------|------|-------------------|
| CNSA 2.0 announced | 2022 | — |
| ML-KEM / ML-DSA standardized (FIPS 203/204) | 2024 | X25519MLKEM768 uses FIPS 203 ML-KEM-768 |
| Software and firmware signing: ML-DSA required | 2025 | Proxy image signing can use ML-DSA via cosign |
| Web browsers/servers: ML-KEM preferred | 2025 | Proxy enables ML-KEM for legacy backends that cannot upgrade |
| Traditional algorithms disallowed for key establishment | 2030 | Hybrid mode (X25519 + ML-KEM) bridges the transition |
| All quantum-vulnerable cryptography replaced | 2033 | Proxy is a transitional measure; backend migration required by this date |

**Position:** The PQC proxy places organizations ahead of the CNSA 2.0 timeline by enabling ML-KEM key exchange today, without requiring backend modification. The hybrid approach (X25519 + ML-KEM-768) provides backward compatibility while meeting the "preferred" threshold for 2025.

---

## 9. Risk Summary

| Risk Level | Count | Key Items |
|------------|-------|-----------|
| Critical | 2 | Container escape to host (E1); OpenSSL RCE (3.1) |
| High | 7 | Private key extraction (I2); proxy-to-backend plaintext (I1); image tampering (T2); rogue proxy (S1); backend unavailability cascade (D3); TLS handshake flood (D1); privilege escalation (E2) |
| Medium | 5 | Backend spoofing (S2); config tampering (T3); log data exposure (I3); Slowloris (D2); ML-KEM side-channel (I4) |
| Low | 2 | Repudiation gaps (R1, R2) |

**Overall assessment:** The PQC reverse proxy significantly reduces quantum-era risk on the external boundary with low performance overhead. The primary residual risk is the proxy-to-backend link, which remains classically protected. This is acceptable as a transitional measure when the internal network is properly segmented, but organizations should plan for end-to-end PQC migration as backend systems are upgraded.

---

*This assessment should be reviewed and updated when: (a) OpenSSL or proxy software receives a security advisory, (b) NIST publishes updates to FIPS 203/204, (c) backend systems are upgraded or migrated, or (d) annually as part of the organization's risk review cycle.*
