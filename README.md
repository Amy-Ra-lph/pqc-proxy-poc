# PQC Proxy + Bastion PoC

Post-quantum cryptography (PQC) protection for legacy RHEL 6/7/8 systems — without modifying the legacy OS. TLS reverse proxies for HTTPS/TCP and an SSH bastion for shell access, all deployable as RHEL 10.2 bootc appliances.

```
TLS:  Client ──[X25519MLKEM768 TLS 1.3]──▸ PQC Proxy (RHEL 10.2+) ──[classical]──▸ RHEL 6/7/8
SSH:  Client ──[ML-KEM SSH]──────────────▸ PQC Bastion (RHEL 10.2+) ──[classical SSH]──▸ RHEL 6/7/8
```

## Why

Customers with legacy RHEL fleets face growing pressure to protect traffic against harvest-now-decrypt-later (HNDL) attacks. PCI DSS 4.0.1 [Requirement 12.3.3][pci-12.3.3] mandates annual cryptographic review with a vulnerability response strategy — quantum risk is now part of that review. NIST IR 8547 sets hard PQC deadlines for federal systems ([key establishment by 2030, signatures by 2031][ir8547]). A PQC-capable reverse proxy at the boundary provides HNDL protection without touching the legacy OS.

This is a **transitional** measure — not a replacement for migration.

[pci-12.3.3]: https://docs-prv.pcisecuritystandards.org/Guidance%20Document/Cryptography/PCI-Cryptography-Guidance-v1_0.pdf
[ir8547]: https://csrc.nist.gov/pubs/ir/8547/final

## Four Patterns

| Pattern | Service | Best For | PQC Config |
|---------|---------|----------|------------|
| **nginx** | nginx 1.30+ | HTTP/HTTPS, web apps, REST APIs | `ssl_ecdh_curve X25519MLKEM768` |
| **HAProxy** | HAProxy 3.5+ | Mixed HTTP + TCP, load balancing, LDAPS | `curves X25519MLKEM768:X25519:secp256r1` |
| **stunnel** | stunnel 5.80+ | Any TCP protocol (LDAP, DB, custom) | `curves = X25519MLKEM768:X25519:prime256v1` |
| **SSH bastion** | OpenSSH 10.2+ | Shell access, SCP, SFTP | `KexAlgorithms mlkem768x25519-sha256` |

TLS patterns require **OpenSSL 3.5+**. SSH bastion requires **OpenSSH 10.2+** (RHEL 10.2+).

## Prerequisites

- podman 5.x+
- OpenSSL 3.5+ on host (for test client)
- ~1 GB disk for container images

## Quick Start

```bash
# Run all three proxies and validate PQC negotiation
bash validate-all.sh
```

Individual tests:

```bash
bash nginx-pqc/test.sh     # nginx on port 9443
bash haproxy-pqc/test.sh   # HAProxy on port 9444
bash stunnel-pqc/test.sh   # stunnel on port 9445
bash ssh-pqc/test.sh       # SSH bastion on port 9222
```

## What Gets Tested

Each proxy validates three things:

1. **PQC negotiation** — `openssl s_client -groups X25519MLKEM768` confirms hybrid key exchange
2. **Classical fallback** — `openssl s_client -groups X25519` confirms backward compatibility
3. **End-to-end proxy** — `curl` through proxy reaches the backend and returns expected JSON

stunnel adds a 4th: **raw TCP passthrough** — proves protocol-agnostic PQC wrapping.

The SSH bastion validates:
1. **ML-KEM key exchange** — `mlkem768x25519-sha256` negotiation
2. **sntrup761 fallback** — backward compatibility with OpenSSH 9.x clients
3. **Classical fallback** — `curve25519-sha256` for legacy clients
4. **ML-KEM preferred** — ML-KEM wins default negotiation

## Production Deployment (bootc/Image Mode)

Each pattern includes a `Containerfile.bootc` targeting RHEL 10.2 bootc (swap to `10.3` when available):

```bash
# Build bootable disk image
sudo bootc-image-builder \
  --type qcow2 \
  --local localhost/pqc-nginx-bootc:latest
```

Atomic updates via `bootc upgrade` from registry. Rollback with `bootc rollback`.

**RHEL 10.2+**: PQC enabled in DEFAULT crypto policy — no additional config needed.
**RHEL 9.8**: Run `update-crypto-policies --set DEFAULT:PQ` to enable PQC key exchange.

## Strict Mode (PQC-Only)

Each pattern ships a strict config variant that removes classical fallbacks — clients **must** support ML-KEM to connect:

| Pattern | Default Config | Strict Config |
|---------|---------------|---------------|
| nginx | `nginx.conf` (ML-KEM + X25519 + P-256) | `nginx-strict.conf` (ML-KEM only) |
| HAProxy | `haproxy.cfg` (ML-KEM + X25519 + secp256r1) | `haproxy-strict.cfg` (ML-KEM only) |
| stunnel | `stunnel.conf` (ML-KEM + X25519 + P-256) | `stunnel-strict.conf` (ML-KEM only) |
| SSH | `sshd_config.bastion` (ML-KEM + sntrup761 + curve25519) | `sshd_config.strict` (ML-KEM only) |

Use default for transitional deployments (some clients don't support PQC yet). Use strict when compliance mandates PQC-only (CNSA 2.0 target).

## PQC Details

- **Key exchange**: X25519MLKEM768 (hybrid — X25519 + ML-KEM-768)
- **Performance**: ~1,600 extra bytes per handshake, 80–150μs compute (negligible)
- **FIPS**: Hybrid mode (SecP256r1MLKEM768) works in FIPS mode; PQC not yet FIPS-validated standalone
- **Certificates**: This PoC uses classical ECDSA P-256 certs. Full PQ certificate chains (ML-DSA) available via RHCS

## Architecture

```
  TLS path:
                          ┌─────────────────────┐
  Modern Client           │   PQC Reverse Proxy  │          Legacy Backend
  (browser, API)          │   (RHEL 10.2+ bootc) │          (RHEL 6/7/8)
                          │                       │
  ───[TLS 1.3]──────────▸ │   nginx / HAProxy /   │ ──[HTTP/TCP]──▸  App
   X25519MLKEM768         │   stunnel             │    (classical)
                          │   OpenSSL 3.5+        │
                          └─────────────────────┘

  SSH path:
                          ┌─────────────────────┐
  Admin / SRE             │   PQC SSH Bastion    │          Legacy Server
  (ssh client)            │   (RHEL 10.2+ bootc) │          (RHEL 6/7/8)
                          │                       │
  ───[SSH]───────────────▸ │   OpenSSH 10.2+      │ ──[SSH]──────────▸ sshd
   mlkem768x25519          │   ProxyJump          │    (classical)
                          │   ML-KEM native       │
                          └─────────────────────┘
```

## Related

- [Three-layer PQC framing](https://red.ht/pqc) — libraries, protocols, FIPS
- RHCS ML-DSA — full post-quantum certificate chains
- CY27 strategy: "PQC baseline not gate" by CY29

## Compliance & Standards References

| Standard | What It Says About PQC | Link |
|----------|------------------------|------|
| **PCI DSS 4.0.1 §12.3.3** | Annual cryptographic review with vulnerability response strategy — quantum risk is part of that review. Does NOT mandate PQC algorithms or set a quantum deadline. | [PCI Cryptography Guidance v1.0][pci-12.3.3] |
| **PCI SSC Dec 2026 Statement** | Cryptographic minimums unchanged but "urgency for plans to migrate to post-quantum cryptography has increased." | [PCI SSC Blog][pci-statement] |
| **NIST IR 8547** | PQC key establishment by Dec 2030, signatures by Dec 2031 (federal/NSS scope). ECDSA/EdDSA/RSA deprecated after 2030, disallowed after 2035. | [NIST IR 8547][ir8547] |
| **EO 14412** | US high-value/high-impact systems must migrate to PQC. | [Executive Order][eo14412] |
| **CNSA 2.0** | ML-KEM-768 for key establishment by 2030; ML-DSA-87 for signatures by 2033. | [NSA CNSA 2.0][cnsa] |
| **FS-ISAC PQC Guidance** | Payment card industry quantum risk framework — card provisioning, transaction routing, ATM/POS. | [FS-ISAC PQC][fsisac] |

[pci-statement]: https://blog.pcisecuritystandards.org/pci-ssc-issues-statement-on-acceptable-cryptography
[eo14412]: https://www.whitehouse.gov/briefing-room/presidential-actions/2025/01/15/executive-order-on-strengthening-and-promoting-innovation-in-the-nations-cybersecurity/
[cnsa]: https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF
[fsisac]: https://www.fsisac.com/knowledge/pqc/the-impact-of-quantum-computing-on-the-payment-card-industry
