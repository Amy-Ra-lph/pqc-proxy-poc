# PQC Reverse Proxy PoC

Post-quantum cryptography (PQC) reverse proxy patterns for protecting legacy RHEL 6/7/8 systems. Each proxy terminates PQC-capable TLS (ML-KEM hybrid key exchange) on the client side and connects to the legacy backend with classical TLS or plaintext.

```
Client ──[X25519MLKEM768 TLS 1.3]──▸ PQC Proxy (RHEL 10.1) ──[classical]──▸ RHEL 6/7/8
```

## Why

Customers with legacy RHEL fleets face PQC compliance deadlines (PCI DSS 4.0.1, NYDFS 500) but can't migrate immediately. A PQC-capable reverse proxy at the boundary provides harvest-now-decrypt-later protection without touching the legacy OS.

This is a **transitional** measure — not a replacement for migration.

## Three Patterns

| Pattern | Proxy | Best For | PQC Config |
|---------|-------|----------|------------|
| **nginx** | nginx 1.30+ | HTTP/HTTPS, web apps, REST APIs | `ssl_ecdh_curve X25519MLKEM768` |
| **HAProxy** | HAProxy 3.5+ | Mixed HTTP + TCP, load balancing, LDAPS | `curves X25519MLKEM768:X25519:secp256r1` |
| **stunnel** | stunnel 5.80+ | Any TCP protocol (LDAP, DB, custom) | `curves = X25519MLKEM768:X25519:prime256v1` |

All require **OpenSSL 3.5+** (native ML-KEM support).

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
```

## What Gets Tested

Each proxy validates three things:

1. **PQC negotiation** — `openssl s_client -groups X25519MLKEM768` confirms hybrid key exchange
2. **Classical fallback** — `openssl s_client -groups X25519` confirms backward compatibility
3. **End-to-end proxy** — `curl` through proxy reaches the backend and returns expected JSON

stunnel adds a 4th: **raw TCP passthrough** — proves protocol-agnostic PQC wrapping.

## Production Deployment (bootc/Image Mode)

Each pattern includes a `Containerfile.bootc` targeting Fedora bootc 44 (swap to `registry.redhat.io/rhel10/rhel-bootc:10.1` for production):

```bash
# Build bootable disk image
sudo bootc-image-builder \
  --type qcow2 \
  --local localhost/pqc-nginx-bootc:latest
```

Atomic updates via `bootc upgrade` from registry. Rollback with `bootc rollback`.

**RHEL 10.1+**: PQC enabled in DEFAULT crypto policy — no additional config needed.
**RHEL 9.8**: Run `update-crypto-policies --set DEFAULT:PQ` to enable PQC key exchange.

## PQC Details

- **Key exchange**: X25519MLKEM768 (hybrid — X25519 + ML-KEM-768)
- **Performance**: ~1,600 extra bytes per handshake, 80–150μs compute (negligible)
- **FIPS**: Hybrid mode (SecP256r1MLKEM768) works in FIPS mode; PQC not yet FIPS-validated standalone
- **Certificates**: This PoC uses classical ECDSA P-256 certs. Full PQ certificate chains (ML-DSA) available via RHCS

## Architecture

```
                          ┌─────────────────────┐
  Modern Client           │   PQC Reverse Proxy  │          Legacy Backend
  (browser, API           │   (RHEL 10.1 bootc)  │          (RHEL 6/7/8)
   consumer)              │                       │
                          │   nginx / HAProxy /   │
  ───[TLS 1.3]──────────▸ │   stunnel             │ ──[HTTP/TCP]──▸  App
   X25519MLKEM768         │                       │    (classical)
   (quantum-safe)         │   OpenSSL 3.5+        │
                          │   ML-KEM native       │
                          └─────────────────────┘
```

## Related

- [Three-layer PQC framing](https://red.ht/pqc) — libraries, protocols, FIPS
- RHCS ML-DSA — full post-quantum certificate chains
- CY27 strategy: "PQC baseline not gate" by CY29
