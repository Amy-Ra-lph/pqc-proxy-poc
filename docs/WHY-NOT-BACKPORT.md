# Why Not Backport PQC to RHEL 8?

**Classification:** RH Only  
**Date:** 2026-12-10  
**Context:** A customer requested backporting PQC-capable OpenSSL/OpenSSH to RHEL 8 to mitigate harvest-now-decrypt-later (HNDL) risk. A proof-of-concept demonstrated that rebuilding RHEL 10 OpenSSL and OpenSSH SRPMs in a RHEL 8.10 buildroot produces a working SSH server capable of ML-KEM key exchange. This document evaluates why that approach carries unacceptable production risk and how the reverse proxy/bastion architecture achieves equivalent HNDL protection without modifying RHEL 8.

---

## 1. Why Backporting PQC to RHEL 8 Is Not Viable

The PoC proved that ML-KEM SSH *can work* on RHEL 8 hardware. That is not in question. What follows are the eight reasons it cannot be offered as a supported, production-grade solution.

### 1.1 ABI/API Break — OpenSSL 1.1.1 → 3.x

RHEL 8 ships **OpenSSL 1.1.1k** (`libssl.so.1.1`, `libcrypto.so.1.1`). OpenSSL 3.x is a **major ABI and API break**:

- The ENGINE API is removed; replaced by the provider model
- EVP API calling conventions changed (e.g., `EVP_MD_CTX_new()` lifecycle, explicit fetch)
- `SSL_CTX` structure internals changed
- PKCS#12 defaults changed (iteration count, MAC algorithm)
- Deprecated function removal: `RSA_generate_key()`, `DH_generate_parameters()`, dozens more

Every userspace package linked against `libssl.so.1.1` or `libcrypto.so.1.1` must be rebuilt — or will crash, fail TLS negotiation, or produce silent data corruption. The affected dependency tree on a typical RHEL 8 system includes:

| Category | Affected Packages |
|----------|-------------------|
| Web/HTTP | httpd (mod_ssl), nginx, curl, wget, libcurl |
| Languages | python3-libs (_ssl module), ruby, php, perl-Net-SSLeay, java (via NSS/OpenSSL bridge) |
| Databases | mariadb-server, postgresql-server (libpq), sqlite (SEE) |
| Mail | postfix, dovecot, cyrus-imapd |
| Directory | 389-ds-base (LDAPS), sssd, openldap-clients |
| System | systemd, NetworkManager, chrony, rsyslog (omfwd TLS), cockpit-ws |
| Crypto | gnutls, nss-softokn (indirect), certmonger, ipa-client |
| Container | podman, skopeo, buildah (via containers/image Go TLS) |

Tony's PoC rebuilt **OpenSSH only** — one package out of hundreds. Rebuilding the full tree is a distribution-level effort equivalent to creating a new RHEL minor release, with zero QE infrastructure behind it.

**Parallel installation** (OpenSSL 3.x alongside 1.1.1) avoids the ABI break but creates a different problem: OpenSSH links against 3.x while every other package uses 1.1.1. The system now has two TLS stacks with two different behaviors, two CVE response tracks, and two crypto policy models. This is the configuration the PoC demonstrated — and it means only SSH gets PQC while everything else remains classical (see §1.6).

### 1.2 FIPS 140-2 Module Invalidation

RHEL 8's OpenSSL ships a **FIPS 140-2 validated cryptographic module** (CMVP certificate #4271, validated 2023-01-20). This module covers `openssl-libs-1.1.1k` and is the foundation of RHEL 8 FIPS compliance.

Replacing OpenSSL 1.1.1k with OpenSSL 3.5:

- **Destroys the FIPS 140-2 validation** — the validated binary is gone
- OpenSSL 3.5's FIPS provider has its own validation (CMVP #4785 for RHEL 10), but that certificate covers the RHEL 10 build, not a RHEL 8 rebuild
- PQC algorithms (ML-KEM, ML-DSA) are **not yet FIPS-validated** under any certificate — NIST CMVP has not completed PQC FIPS validation as of December 2026

The irony: customers asking about PQC compliance (PCI DSS 4.0.1, NYDFS 500, CNSA 2.0) are overwhelmingly the same customers who require FIPS 140-2 validated cryptography. The backport forces them to **break their existing FIPS compliance** to gain quantum protection that is itself **not yet FIPS-validated**. They lose the compliance they have without gaining the compliance they want.

### 1.3 Crypto Policy Incompatibility

RHEL 8's `crypto-policies` framework (the `update-crypto-policies` system) is built around OpenSSL 1.1.1's algorithm and group negotiation model:

- No `DEFAULT:PQ` subpolicy exists for RHEL 8
- The policy module interaction differs fundamentally between OpenSSL 1.1.1 (`ssl.cnf` directives) and OpenSSL 3.x (provider-based algorithm registration + `alg_section` in `openssl.cnf`)
- Policy reload semantics changed — RHEL 8 policies don't know how to configure ML-KEM group preferences
- System-wide policy enforcement (`PROFILE=FIPS`, `PROFILE=FUTURE`) does not cover PQC algorithms

A parallel-installed OpenSSL 3.x would bypass the crypto policy system entirely for SSH, creating a split where the system-wide crypto policy governs every service *except* the one you modified. Auditors and compliance scanners (e.g., OpenSCAP) would flag the inconsistency.

### 1.4 Support Boundary

Red Hat supports the specific package combinations shipped and tested for each RHEL release. A RHEL 8 system running OpenSSL 3.5 and OpenSSH 10.x:

- Falls **outside the RHEL 8 support boundary**
- Has **no QE test coverage** — RHEL 8 CI/CD runs against OpenSSL 1.1.1 + OpenSSH 8.0
- Has **no CVE response commitment** — security errata track shipped package versions
- Has **no errata stream** — the customer must rebuild from source for every upstream CVE
- Cannot be triaged by Red Hat support — "unsupported configuration" closes the case

Offering this as a "time-bound" commercial add-on would require building an entirely new QE pipeline, errata process, and support commitment for a package combination that exists on no other RHEL release. The investment would exceed the cost of the proxy solution by orders of magnitude.

### 1.5 Regression Risk in a Security-Critical Service

OpenSSH 8.0p1 (RHEL 8) → OpenSSH 10.x is a **five-major-version jump** in the most security-critical remote access service on the system:

| Change | OpenSSH 8.0 → 10.x Impact |
|--------|---------------------------|
| Privilege separation | `UsePrivilegeSeparation` removed (always on); config files referencing it produce warnings or errors |
| Default algorithms | Default `KexAlgorithms`, `Ciphers`, `MACs` lists changed — clients with pinned algorithms may fail to connect |
| Config semantics | `Match` block behavior refined; `Include` directive added; `PermitRootLogin` default changed |
| Key types | RSA-SHA1 disabled by default; legacy clients using `ssh-rsa` signature type rejected |
| Authentication | PAM interaction changes; `AuthenticationMethods` parsing stricter |
| Subsystems | sftp-server internal changes; `ForceCommand` interaction with subsystems changed |
| Logging | Log format changes may break SIEM parsers and audit tooling |

A major sshd upgrade on production systems (financial, government, healthcare) requires:

- Full regression testing against all SSH client versions in the environment
- PAM/LDAP/Kerberos authentication testing
- SIEM and audit log parser validation
- Bastion and jump host chain verification
- Automated deployment tooling updates (Ansible `authorized_key`, Satellite remote execution)

This is not a package swap — it is a migration project.

### 1.6 Partial Protocol Coverage

The backport PoC addresses **SSH only**. On a typical RHEL 8 server, SSH is one of many TLS-dependent protocols exposed to HNDL risk:

| Protocol | Service | HNDL-Vulnerable Traffic | Covered by SSH Backport? |
|----------|---------|-------------------------|--------------------------|
| HTTPS | httpd, nginx | Web application data, API calls, credentials | No |
| LDAPS | 389-ds-base, openldap | Directory queries, authentication tokens, group memberships | No |
| Database TLS | MariaDB, PostgreSQL | Query results, credentials, PII | No |
| SMTP/IMAPS | Postfix, dovecot | Email content, credentials | No |
| Kerberos | krb5-server | Authentication tickets | No (separate protocol) |
| SSH | sshd | Remote shell sessions, file transfers | **Yes** |
| VPN | OpenVPN, WireGuard, IPsec | Tunneled traffic | No |

Upgrading SSH while leaving every other protocol on classical cryptography provides **single-protocol coverage** and may create a false sense of PQC compliance. An auditor asking "is your data-in-transit protected against quantum threats?" will find that only SSH sessions are covered.

The proxy/bastion approach covers **all TCP-based protocols** through a single architecture pattern.

### 1.7 ELS / Lifecycle Conflict

| RHEL 8 Milestone | Date |
|------------------|------|
| Full Support ends | May 2024 (ended) |
| Maintenance Support ends | May 2029 |
| Extended Life Support (ELS) ends | May 2032 |

RHEL 8 is already in **Maintenance Support** — Red Hat commits to critical/important security fixes and urgent bug fixes only. No new features, no hardware enablement.

A backported OpenSSL 3.5 + OpenSSH 10.x package set would need to be maintained through at least May 2029 (Maintenance Support) or May 2032 (ELS). This means:

- Tracking upstream OpenSSL 3.x and OpenSSH CVEs
- Rebuilding against the RHEL 8 buildroot for every security advisory
- Testing against the RHEL 8 package ecosystem (which is itself only receiving critical fixes)
- Managing the growing divergence between the backported packages and their RHEL 10 counterparts

This is a maintenance tail that extends years for a configuration that benefits a shrinking customer base as RHEL 8 approaches end of life.

### 1.8 Testing Surface Gap

RHEL 8's QE regression suite — including Beaker, CI gating, OpenSCAP, and package-level unit/integration tests — is built and maintained for:

- OpenSSL **1.1.1k** + OpenSSH **8.0p1** + all dependent packages at their RHEL 8 versions

Zero tests exist for:

- OpenSSL **3.5.x** on RHEL 8
- OpenSSH **10.x** on RHEL 8
- The interaction between OpenSSL 3.5 and RHEL 8's PAM, SSSD, NSS, Kerberos, SELinux policy, audit subsystem, or systemd

Building this test coverage from scratch — writing the tests, running them across hardware/VM/container matrices, achieving the pass rates required for GA — is a **multi-quarter engineering investment**. The proxy solution, by contrast, requires testing only the proxy itself (a single RHEL 10 image) while RHEL 8 continues running its fully-tested, fully-supported configuration.

---

## 2. How the Proxy/Bastion Approach Achieves Equivalent Protection

The reverse proxy and bastion architecture delivers the same HNDL protection as a backport — quantum-safe key exchange on the external boundary — without modifying RHEL 8.

### Architecture

```
                    PQC Boundary
                    (quantum-safe)
                         │
  External ──[PQC TLS/SSH]──▸ Proxy/Bastion (RHEL 10.2+) ──[classical]──▸ RHEL 8
  client                 │    (supported configuration)                    (untouched,
                         │                                                 fully supported)
                    Segmented
                    internal network
```

The HNDL threat is on the external/public network. An attacker performing passive collection ("harvest") captures ciphertext from the external link. The proxy ensures that link uses ML-KEM hybrid key exchange — the captured ciphertext is quantum-safe. The internal link between proxy and backend uses classical cryptography on a segmented, trusted network.

### Per-Protocol Coverage

| Protocol | Proxy/Bastion Solution | Config | Tested |
|----------|------------------------|--------|--------|
| **HTTPS** | nginx reverse proxy | `ssl_ecdh_curve X25519MLKEM768` | 3/3 tests pass |
| **Mixed HTTP/TCP** | HAProxy gateway | `curves X25519MLKEM768:X25519:secp256r1` | 3/3 tests pass |
| **SSH** | RHEL 10.2+ bastion host | `KexAlgorithms mlkem768x25519-sha256` + client `ProxyJump` | ML-KEM kex verified |
| **LDAPS** | stunnel TLS wrapper | `curves = X25519MLKEM768:X25519:prime256v1` | 4/4 tests pass (incl. raw TCP) |
| **Database TLS** | stunnel TLS wrapper | Same stunnel config, different port | Same mechanism |
| **SMTP/IMAPS** | stunnel TLS wrapper | Same stunnel config, different port | Same mechanism |
| **Any TCP** | stunnel TLS wrapper | Protocol-agnostic by design | Raw TCP passthrough verified |

**SSH bastion configuration:**

```
# Client ~/.ssh/config
Host *.legacy.internal
    ProxyJump bastion.example.com

Host bastion.example.com
    KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
```

```
# Bastion /etc/ssh/sshd_config
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
```

The bastion runs RHEL 10.2+ with OpenSSH 10.x natively — a fully supported configuration. The RHEL 8 target runs its stock OpenSSH 8.0 — also fully supported. Both sides are within their support boundary.

### Key Advantages Over Backporting

| Advantage | Detail |
|-----------|--------|
| **Zero RHEL 8 modification** | No package replacement, no ABI risk, no regression testing needed on RHEL 8 |
| **Both sides fully supported** | RHEL 10.2+ proxy is a supported config; RHEL 8 backend is untouched |
| **FIPS stays valid** | RHEL 8's FIPS 140-2 validated OpenSSL module is preserved |
| **All protocols covered** | HTTPS, SSH, LDAPS, databases, email, any TCP — not just SSH |
| **Deployable today** | bootc image, atomic updates, registry-driven lifecycle — production-ready |
| **Crypto policy coherent** | RHEL 10 proxy uses `DEFAULT:PQ`; RHEL 8 uses its native `DEFAULT` — both consistent with their OS |
| **Clean CVE response** | Proxy image rebuild for OpenSSL CVE; RHEL 8 follows its own errata stream |
| **Migration-friendly** | When RHEL 8 migrates to RHEL 10, the proxy is decommissioned — no package cleanup |

---

## 3. Decision Matrix

| Dimension | Backport (OpenSSL 3.5 + OpenSSH 10.x on RHEL 8) | Proxy / Bastion (RHEL 10.2+ at boundary) |
|-----------|---------------------------------------------------|-------------------------------------------|
| **HNDL protection** | SSH only (unless full rebuild) | All TCP protocols |
| **RHEL 8 modification** | Major — replace core crypto libraries | None |
| **ABI compatibility** | Broken — hundreds of packages affected | N/A — RHEL 8 unchanged |
| **FIPS 140-2 impact** | Invalidated — validated module replaced | Preserved — RHEL 8 module untouched |
| **Red Hat support status** | Unsupported configuration | Fully supported (both sides) |
| **QE test coverage** | Zero — no RHEL 8 tests for this combination | Full — RHEL 10 tested with OpenSSL 3.5 |
| **CVE response** | Customer must self-maintain | Standard RHEL 10 errata stream |
| **Deployment complexity** | High — package replacement on live systems | Low — deploy new bootc image alongside |
| **Rollback** | Difficult — package downgrade risks | Trivial — `bootc rollback` or remove proxy |
| **Time to production** | Quarters (QE, support, errata pipeline) | Days (image build + network config) |
| **Maintenance burden** | High — multi-year backport maintenance through ELS | Low — standard RHEL 10 lifecycle |
| **Compliance posture** | Weakened (FIPS lost, unsupported config) | Strengthened (FIPS preserved, PQC added) |
| **Migration path** | Packages must be removed/replaced at RHEL 10 migration | Proxy decommissioned — clean migration |

---

## 4. Recommendation

The backport approach is a compelling lab demonstration that proves ML-KEM works on RHEL 8 hardware — but *hardware capability* is not the constraint. The constraint is the **software ecosystem, support model, and compliance framework** that production RHEL 8 systems depend on.

**We recommend the proxy/bastion architecture** because:

1. **It delivers equivalent HNDL protection** — the quantum-safe key exchange happens on the same network segment, protecting the same traffic from the same passive collection threat.

2. **It covers more protocols** — not just SSH, but HTTPS, LDAPS, database connections, email, and any other TCP protocol through stunnel.

3. **It preserves the RHEL 8 support and compliance posture** — FIPS validation intact, within support boundary, standard errata stream, auditor-friendly.

4. **It's deployable in days, not quarters** — a bootc image build, a network configuration change, and a ProxyJump line in SSH config.

5. **It's a bridge, not a commitment** — when the customer migrates to RHEL 10, the proxy is decommissioned. No package cleanup, no config migration, no test regression from removing backported packages.

The engineering effort that would go into building a supported, QE-tested, errata-tracked OpenSSL 3.5 backport for RHEL 8 would be better invested in accelerating RHEL 10 adoption — which delivers PQC natively, across all protocols, in a fully supported and FIPS-trackable configuration.

---

## 5. References

- [PQC Reverse Proxy PoC](../README.md) — nginx, HAProxy, stunnel patterns, 10/10 tests passing
- [Threat Assessment](THREAT-ASSESSMENT.md) — STRIDE analysis, compliance mapping
- [Production Deployment Guide](PRODUCTION-DEPLOYMENT.md) — certificate management, hardening, scaling
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) — ML-KEM standard
- OpenSSL 3.x Migration Guide — `doc/man7/migration_guide.pod` in OpenSSL source
- RHEL 8 FIPS 140-2 Certificate — CMVP validated module for `openssl-libs-1.1.1k`
- CNSA 2.0 Timeline — NSA Commercial National Security Algorithm Suite 2.0

---

*This analysis should be shared with stakeholders evaluating PQC options for legacy RHEL fleets. It is not a commentary on the quality of the backport PoC work — that demonstration was valuable in proving hardware capability. The recommendation addresses production viability, support, and compliance.*
