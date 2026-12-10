# PQC Reverse Proxy — Threat Assessment

**Classification:** RH Only  
**Date:** 2026-12-10  
**Scope:** Four PQC boundary patterns — three TLS reverse proxies (nginx, HAProxy, stunnel) and one SSH bastion (OpenSSH 10.2+) — providing post-quantum protection for legacy RHEL 6/7/8 backends  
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

## 4B. SSH Bastion — Architecture and Trust Boundaries

```
                    Trust Boundary E                    Trust Boundary F
                    (PQ SSH)                            (classical SSH)
                          │                                   │
  Admin / SRE ──[SSH mlkem768x25519-sha256]──▸ PQC Bastion ──[SSH curve25519-sha256]──▸ Legacy Server
  (ssh client)            │                   (RHEL 10.2+)    │                        (RHEL 6/7/8)
                          │                                   │
                    Public/untrusted                    Internal/trusted network
                    network segment                    segment (VLAN/firewall)
```

The SSH bastion extends the proxy-at-boundary pattern to shell access. The bastion terminates ML-KEM key exchange from modern SSH clients and forwards connections to legacy RHEL via classical SSH (ProxyJump). Like the TLS proxies, it creates two trust boundaries — the external leg is quantum-safe, the internal leg relies on network controls.

**Key differences from TLS proxies:**
- Interactive sessions — the bastion processes live shell I/O, not stateless HTTP requests
- Authentication state — the bastion validates user identity (keys/certs), not just TLS certificates
- Lateral movement risk — a compromised bastion has SSH access to every backend it can reach

### 4B.1 SSH Bastion Attack Surface

| Component | Attack Surface | Severity Context |
|-----------|---------------|------------------|
| OpenSSH 10.2 sshd | SSH protocol parsing, ML-KEM kex code, auth subsystem | Critical — RCE in sshd = bastion compromise |
| Authorized keys / certificates | `~/.ssh/authorized_keys`, SSH CA trust anchors | High — key injection = unauthorized access to all backends |
| ProxyJump / TCP forwarding | `-J` / `AllowTcpForwarding` paths to internal hosts | High — forwarding abuse enables lateral movement |
| Host keys | `/etc/ssh/ssh_host_*_key` | High — stolen host key = bastion impersonation |
| Container runtime | podman/crun, kernel namespaces, SELinux policy | High — container escape reaches host and all SSH keys |

### 4B.2 SSH Bastion STRIDE Analysis

#### Spoofing

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| SB-S1: Rogue bastion host | Boundary E | Medium | High — HNDL protection bypassed, credentials captured | SSH host key pinning (`known_hosts`), SSH certificate authority, DNS integrity |
| SB-S2: Stolen host keys used to impersonate bastion | Boundary E | Low | High — full MITM on SSH sessions | Host keys generated per-deployment (not shared), store in TPM/HSM, rotate on suspected compromise |
| SB-S3: MITM on ProxyJump second hop (bastion → backend) | Boundary F | Low (internal net) | High — session hijack, command injection | Backend `known_hosts` pinned on bastion, mTLS or IPsec on internal segment, `StrictHostKeyChecking yes` |

**PoC mitigations in `sshd_config.bastion`:** Host keys generated at build time (`ssh-keygen -A`). Production must replace with per-host keys stored in HSM.

#### Tampering

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| SB-T1: `sshd_config` modification to weaken crypto | Bastion host | Low | High — downgrades PQ kex to classical, disables hardening | Immutable bootc image, file integrity monitoring (AIDE/IMA), GitOps config management |
| SB-T2: `authorized_keys` injection for unauthorized access | Bastion user home | Medium | Critical — attacker gains persistent SSH access to all reachable backends | `AuthorizedKeysFile` restricted to system-managed path, IdM/LDAP-backed auth (no local keys), read-only home dirs |
| SB-T3: Bastion-to-backend session hijack via agent forwarding | Boundary F | Medium | High — attacker uses forwarded agent to authenticate to other hosts | Agent forwarding disabled in `sshd_config.bastion` (`AllowAgentForwarding no`) |

**PoC mitigations in `sshd_config.bastion`:** `AllowAgentForwarding no`, `PermitRootLogin no`, `PasswordAuthentication no`, `X11Forwarding no`. Immutable bootc image prevents runtime config changes.

#### Repudiation

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| SB-R1: SSH session activity not logged | Bastion | Medium | High — no audit trail for who accessed which backend, when | `LogLevel VERBOSE` in `sshd_config.bastion`, ship auth logs to SIEM, enable `pam_tty_audit` for command capture |
| SB-R2: Missing command audit trail on bastion shell | Bastion | Medium | Medium — user actions on bastion itself unrecorded | Force command (`ForceCommand`) to restrict bastion to ProxyJump only (no interactive shell), or deploy session recording (tlog) |

**PoC mitigations in `sshd_config.bastion`:** `LogLevel VERBOSE` captures connection details, kex algorithms, and auth methods. Production should add `pam_tty_audit` and `ForceCommand internal-sftp` or a jump-only wrapper.

#### Information Disclosure

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| SB-I1: Agent forwarding leaks credentials to compromised bastion | Boundary E | Low (disabled in PoC) | Critical — attacker uses forwarded keys to access any host the user can reach | `AllowAgentForwarding no` (set in PoC), use `ProxyJump` instead of agent forwarding for multi-hop |
| SB-I2: ProxyJump exposes internal network topology | Bastion | Medium | Medium — attacker learns internal hostnames and IPs from SSH config or DNS | Restrict `AllowTcpForwarding` to specific hosts/ports, use IP-based backend addressing, segment DNS |
| SB-I3: SSH banner leaks OS version and software details | Boundary E | High | Low — reconnaissance aid | Custom banner (`Banner /etc/ssh/banner`), suppress version string where possible |
| SB-I4: Side-channel attack on ML-KEM SSH implementation | Bastion process | Low (requires co-tenancy) | High — kex secret recovery | Dedicated hardware, no co-tenancy, constant-time implementation in OpenSSH/OpenSSL |

**PoC mitigations in `sshd_config.bastion`:** `AllowAgentForwarding no` eliminates SB-I1. `AllowTcpForwarding yes` is required for ProxyJump but should be restricted to specific destinations in production.

#### Denial of Service

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| SB-D1: ML-KEM handshake amplification on SSH | Boundary E | Medium | Medium — bastion CPU exhaustion from rapid kex negotiations | `MaxStartups 10:30:60` (rate-limit unauthenticated connections), fail2ban, firewall rate limiting |
| SB-D2: Brute-force authentication attempts | Boundary E | High | Medium — account lockout, log flooding | `MaxAuthTries 3` (set in PoC), fail2ban, public key auth only (password disabled), SSH CA certificates |
| SB-D3: Connection exhaustion (many idle sessions) | Bastion | Medium | Medium — no new connections accepted | `ClientAliveInterval 300`, `ClientAliveCountMax 3`, `MaxSessions 10`, connection limits per source IP via nftables |

**PoC mitigations in `sshd_config.bastion`:** `MaxAuthTries 3`, `PasswordAuthentication no` (key-only). Production should add `MaxStartups`, `ClientAliveInterval`, and fail2ban.

#### Elevation of Privilege

| Threat | Target | Likelihood | Impact | Mitigation |
|--------|--------|------------|--------|------------|
| SB-E1: Bastion shell escape to host | Bastion container/host | Low | Critical — host compromise, access to all SSH keys and backend connections | SELinux enforcing, seccomp profile, rootless podman, `ForceCommand` to prevent interactive shell |
| SB-E2: Privilege escalation via forwarded connections | Boundary F | Medium | High — user accesses backends beyond their authorization | Per-user `Match` blocks with `AllowTcpForwarding` restricted to authorized destinations, IdM-managed HBAC rules |
| SB-E3: Lateral movement from compromised bastion | Internal network | Low (requires bastion compromise) | Critical — bastion has network access to all backends | Network microsegmentation (nftables per-backend rules), time-limited SSH certificates, bastion on isolated VLAN with explicit backend ACLs |

**PoC mitigations in `sshd_config.bastion`:** `PermitRootLogin no`, non-root container user, SELinux label enforcement. Production should add `ForceCommand`, per-user `Match` blocks, and time-limited SSH certificates via IdM.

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
| SB-S1 | SSH host key pinning (`known_hosts`), SSH CA for host certificates | High | Low |
| SB-T2 | IdM/LDAP-backed SSH auth (no local `authorized_keys`), read-only home directories | Critical | Medium |
| SB-T3 | `AllowAgentForwarding no` (already set in PoC `sshd_config.bastion`) | High | Low |
| SB-R1 | `LogLevel VERBOSE`, ship auth logs to SIEM, `pam_tty_audit` for command capture | High | Medium |
| SB-R2 | `ForceCommand` to restrict bastion to ProxyJump only (no interactive shell) | Medium | Low |
| SB-D1 | `MaxStartups 10:30:60`, fail2ban, nftables rate limiting per source IP | Medium | Low |
| SB-E1 | SELinux enforcing, seccomp profile, rootless podman, `ForceCommand` | Critical | Low |
| SB-E2 | Per-user `Match` blocks with `AllowTcpForwarding` to authorized destinations only | High | Medium |
| SB-E3 | Bastion on isolated VLAN, explicit nftables ACLs per backend, time-limited SSH certs | Critical | Medium |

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

### 7.4 SSH Bastion

- [ ] `PermitRootLogin no` and `PasswordAuthentication no` (set in PoC)
- [ ] `AllowAgentForwarding no` and `X11Forwarding no` (set in PoC)
- [ ] `MaxAuthTries 3` (set in PoC)
- [ ] `MaxStartups 10:30:60` to rate-limit unauthenticated connections
- [ ] `ClientAliveInterval 300` and `ClientAliveCountMax 3` to expire idle sessions
- [ ] `ForceCommand` to restrict bastion to ProxyJump — no interactive shell
- [ ] Per-user `Match` blocks limiting `AllowTcpForwarding` to authorized backends
- [ ] IdM/LDAP-backed authentication — no local `authorized_keys`
- [ ] SSH CA for host and user certificates (time-limited)
- [ ] `LogLevel VERBOSE` (set in PoC) plus `pam_tty_audit` for command capture
- [ ] Host keys stored in TPM/HSM, generated per-deployment (not shared)
- [ ] fail2ban or nftables rate limiting on SSH port
- [ ] Bastion on isolated VLAN with explicit ACLs to each backend

### 7.5 Monitoring and Logging

- [ ] Access logs shipped to centralized SIEM
- [ ] TLS handshake failures logged and alerted (indicates client incompatibility or attack)
- [ ] SSH auth failures logged and alerted (brute-force detection)
- [ ] Backend health check failures alerted
- [ ] Proxy and bastion resource utilization monitored (CPU, memory, connections)
- [ ] Certificate expiry monitoring with alerting at 30/14/7 days
- [ ] File integrity monitoring on proxy/bastion config and cert/key files

### 7.6 Operational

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

### TLS Proxy Threats

| Risk Level | Count | Key Items |
|------------|-------|-----------|
| Critical | 2 | Container escape to host (E1); OpenSSL RCE (3.1) |
| High | 7 | Private key extraction (I2); proxy-to-backend plaintext (I1); image tampering (T2); rogue proxy (S1); backend unavailability cascade (D3); TLS handshake flood (D1); privilege escalation (E2) |
| Medium | 5 | Backend spoofing (S2); config tampering (T3); log data exposure (I3); Slowloris (D2); ML-KEM side-channel (I4) |
| Low | 2 | Repudiation gaps (R1, R2) |

### SSH Bastion Threats

| Risk Level | Count | Key Items |
|------------|-------|-----------|
| Critical | 3 | Bastion shell escape (SB-E1); lateral movement from bastion (SB-E3); authorized_keys injection (SB-T2) |
| High | 8 | Rogue bastion (SB-S1); stolen host keys (SB-S2); second-hop MITM (SB-S3); config weakening (SB-T1); session hijack via agent fwd (SB-T3); missing audit trail (SB-R1); privilege escalation via forwarding (SB-E2); ML-KEM side-channel (SB-I4) |
| Medium | 5 | Topology exposure (SB-I2); ML-KEM handshake amplification (SB-D1); brute-force auth (SB-D2); connection exhaustion (SB-D3); missing command audit (SB-R2) |
| Low | 1 | SSH banner info leakage (SB-I3) |

### Combined Totals

| Risk Level | TLS Proxy | SSH Bastion | Total |
|------------|-----------|-------------|-------|
| Critical | 2 | 3 | 5 |
| High | 7 | 8 | 15 |
| Medium | 5 | 5 | 10 |
| Low | 2 | 1 | 3 |
| **Total** | **16** | **17** | **33** |

**Overall assessment:** The PQC proxy and bastion patterns significantly reduce quantum-era risk on the external boundary with low performance overhead. The SSH bastion introduces additional risk surface compared to the TLS proxies due to interactive sessions, authentication state, and lateral movement potential — but these are well-understood SSH hardening concerns with mature mitigations. The primary residual risk for both patterns is the boundary-to-backend link, which remains classically protected. This is acceptable as a transitional measure when the internal network is properly segmented, but organizations should plan for end-to-end PQC migration as backend systems are upgraded.

---

*This assessment should be reviewed and updated when: (a) OpenSSL, proxy software, or OpenSSH receives a security advisory, (b) NIST publishes updates to FIPS 203/204, (c) backend systems are upgraded or migrated, or (d) annually as part of the organization's risk review cycle.*
