# Unified Trust Platform: IdM + PQC + Arbiter Integration Brief

**Author:** Amy Ralph, Principal PM, RHEL Security & IdM
**Date:** 2026-12-11
**Classification:** RH Only
**Status:** Draft

---

## Problem Statement

Customers deploying RHEL in regulated, sovereign, or high-security environments
face three distinct trust gaps that are currently addressed by separate,
uncoordinated solutions:

1. **Identity trust** — How do I know this host is who it claims to be?
2. **Integrity trust** — How do I know this host is running the software I expect?
3. **Transit trust** — How do I know the data between hosts can't be intercepted, now or in the future?

Each gap has a RHEL answer today (IdM, Keylime/Arbiter, crypto policies), but
no integrated story connects them. Customers must architect the glue themselves,
leading to coverage gaps and inconsistent policy enforcement.

The approaching post-quantum transition raises the stakes: a system that solves
identity and integrity but not quantum-safe transit is incomplete, and vice
versa.

## Proposed Integration

Combine three existing RHEL capabilities into a unified trust platform
demonstrated through a single end-to-end PoC:

### Three Pillars

| Pillar | Capability | RHEL Component | Role |
|--------|-----------|----------------|------|
| **Identity** | Host enrollment, cert issuance, key management | IdM (FreeIPA) + RHCS | Root of trust for identity |
| **Integrity** | Boot measurement, runtime attestation, sealed images | Arbiter Hub + Keylime + bootc | Root of trust for platform state |
| **Transit** | Post-quantum encrypted channels | PQC reverse proxy (stunnel/nginx/haproxy) | Root of trust for data in motion |

### How They Connect

```
                    +-----------+
                    |  IdM / CA |
                    | (RHCS +   |
                    |  ML-DSA)  |
                    +-----+-----+
                          |
              Issues host identity +
              PQC certificates
                          |
            +-------------+-------------+
            |                           |
      +-----v-----+             +-------v---+
      | Sealed     |  PQC       | Sealed    |
      | bootc Node |  Tunnel    | bootc Node|
      | (Arbiter   |<==========>| (Arbiter  |
      |  attested) |  ML-KEM    |  attested)|
      +------------+  stunnel   +-----------+
```

### Lifecycle Flow

1. **Build** — PQC proxy image built as bootc container (done; 5 patterns in
   `quay.io/rhel-security/`)
2. **Seal** — Image sealed with Secure Boot keys (composefs + fs-verity + UKI).
   Signing keys escrowed in IdM Vault or managed by RHCS
3. **Boot** — Sealed node boots on bare metal or VM. UEFI Secure Boot validates
   the signed UKI
4. **Attest** — Keylime agent starts, Arbiter Hub verifies TPM measurements
   match expected sealed image. Node marked "trusted"
5. **Enroll** — Attested node enrolls into IdM via `ipa-client-install`.
   Receives Kerberos keytab + host certificate. Certmonger configured for
   automatic renewal
6. **Certificate** — IdM CA (backed by RHCS with ML-DSA support) issues PQC
   certificate to the node for use by the proxy
7. **Connect** — PQC reverse proxy starts with IdM-issued cert. ML-KEM key
   exchange establishes quantum-safe tunnel to other attested, enrolled nodes
8. **Enforce** — Only attested + enrolled nodes can participate in PQC mesh.
   Unenrolled or failed-attestation nodes are rejected at both the IdM and
   Arbiter layers

## Deployment Paths

Two distinct paths depending on customer environment and security requirements:

### Path A: Standalone PQC Proxy

For customers who need quantum-safe transit quickly, without IdM infrastructure.

| Step | Action | Tools |
|------|--------|-------|
| 1. Pull | `podman pull quay.io/rhel-security/stunnel-pqc-base:latest` | Podman/Docker |
| 2. Configure | Set `PROXY_BACKEND`, `CRYPTO_POLICY`, cert mode = `selfsigned` or `auto` | Environment variables |
| 3. Certs | Self-signed (auto-generated on first boot) or bring-your-own PKI | OpenSSL / existing CA |
| 4. Deploy | `bootc install` to bare metal or `bootc-image-builder` for VM image | bootc |
| 5. Operate | `bootc upgrade` for updates, manual cert rotation | bootc, cron |

**What you get:** PQC tunnel (ML-KEM) between endpoints. Quantum-safe transit.
**What you don't get:** Automated cert lifecycle, host identity verification,
boot integrity attestation, fleet-wide key management.

**Best for:** Quick PoC, dev/test environments, single-service protection,
customers evaluating PQC before full deployment.

### Path B: IdM-Integrated Signed & Sealed Proxy

For production deployments requiring full trust chain: identity + integrity + transit.

| Step | Action | Tools |
|------|--------|-------|
| 1. Prerequisites | IdM server deployed, RHCS CA configured (ML-DSA when available) | IPA server, RHCS |
| 2. Pull | `podman pull quay.io/rhel-security/stunnel-pqc-base:latest` | Podman/Docker |
| 3. Configure | Set `PROXY_BACKEND`, `CRYPTO_POLICY`, cert mode = `idm`, `IPA_DOMAIN`, `IPA_SERVER` | Environment variables |
| 4. Seal | Run `generate-keys.sh` or use org SB keys. Sign UKI with Secure Boot key. Optionally escrow keys in IdM Vault | sbsigntools, IdM Vault |
| 5. Deploy | `bootc install` with sealed image to bare metal (TPM required for attestation) | bootc |
| 6. Attest | Keylime agent registers with Arbiter Hub. TPM measurements verified against sealed image allowlist | Keylime, Arbiter Hub |
| 7. Enroll | `ipa-client-install` runs post-attestation. Host gets Kerberos keytab + host cert | IPA client |
| 8. Certify | Certmonger requests PQC cert from IPA CA for proxy use. Auto-renewal configured | Certmonger, IPA CA |
| 9. Connect | Proxy starts with IdM-issued cert. ML-KEM tunnel established to other attested nodes | stunnel/nginx/haproxy |
| 10. Enforce | Arbiter policy: only attested + enrolled nodes route traffic. Failed nodes quarantined | Arbiter Hub policy |

**What you get:** Quantum-safe transit + verified host identity + boot integrity
attestation + automated cert lifecycle + fleet-wide key management + policy
enforcement. Full trust chain from silicon to session.

**What you don't get from Path A:** Steps 4, 6-8, 10 are impossible without IdM
and Arbiter infrastructure. This is the gap between "encrypted tunnel" and
"trusted platform."

### Path Selection Guide

| Requirement | Path A (Standalone) | Path B (IdM-Integrated) |
|-------------|:-------------------:|:-----------------------:|
| Quantum-safe tunnel | Yes | Yes |
| Time to first connection | ~30 min | ~2 hours (with existing IdM) |
| Automated cert renewal | No | Yes (certmonger) |
| Host identity verification | No | Yes (Kerberos + IPA) |
| Boot integrity attestation | No | Yes (Keylime/Arbiter) |
| Tamper-evident sealed image | Optional (manual) | Yes (enforced) |
| Fleet-wide key rotation | Manual | IdM policy-driven |
| Compliance posture (CNSA 2.0, NIST) | Partial | Full |
| IdM server required | No | Yes |
| TPM required | No | Yes (for attestation) |

**Upgrade path:** Start with Path A, migrate to Path B by adding IdM enrollment
and re-deploying as sealed image. The base image is identical — Path B adds
layers on top, it does not replace.

## What Exists Today

| Component | Status | Location |
|-----------|--------|----------|
| PQC reverse proxy (5 patterns) | Built, CI running, images in Quay | `github.com/Amy-Ra-lph/pqc-proxy-poc` |
| Sealed bootc images | Build + seal pipeline working, idm-ci tested | Same repo, `sealed/` dir |
| Arbiter Hub | P1-3 complete, branding done, 2 clusters live | `github.com/Amy-Ra-lph/arbiter-hub` |
| Keylime integration | Working in Arbiter demo (UUID gap remains) | Arbiter Hub |
| IdM image-mode enrollment | 7/11 OAuth2 tests passing, cluster lifecycle | `idm-image-mode/` |
| RHCS ML-DSA | Shipped | RHCS upstream |
| bootc + SPNEGO | Working | Arbiter Hub |
| Customer deployment guide | Written (390 lines) | `pqc-proxy-poc/docs/deployment-guide.md` |

## What Needs Building

| Gap | Effort | Dependency |
|-----|--------|------------|
| Stunnel between Arbiter hub and spoke with PQC certs | ~2 days | Arbiter cluster access |
| IPA CA issuing ML-DSA certs via certmonger | ~3 days | RHCS ML-DSA package in test repo |
| Sealed image attestation policy in Keylime | ~1 day | Keylime allowlist for sealed measurements |
| IdM Vault for SB key escrow (stretch) | ~2 days | IPA vault plugin |
| Squid egress proxy for IPA enrollment channel (stretch) | ~1 day | PQC proxy squid pattern (done) |
| End-to-end demo script + recording | ~2 days | All above |

**Estimated total: 8-11 days of PoC work** (core: 6 days, stretch: 3 days)

## Strategic Value

### CY27 Alignment

This integration demonstrates three of the five CY27 Big Rocks in a single
demo:

- **Post-Quantum Cryptography** — ML-KEM tunnels + ML-DSA certificates
- **Confidential / Attested Computing** — Sealed images + Keylime attestation
- **Identity at Scale** — IdM as the trust anchor for fleet-wide identity

### Competitive Differentiation

No other Linux vendor offers an integrated identity + attestation + PQC story.
Ubuntu has piecemeal PQC support. SUSE has neither attestation nor integrated
identity management. This positions RHEL as the platform for
compliance-sensitive customers preparing for the quantum transition.

### Customer Narratives

- **Financial services** — Regulatory requirement for quantum-safe transit +
  hardware attestation. SWIFT compliance mapping (SPIFFE-to-ahdapa work
  ongoing)
- **Government / defense** — CNSA 2.0 timeline mandates PQC by 2030. Sealed
  images satisfy supply chain integrity requirements (NIST SP 800-218)
- **Sovereign cloud** — On-prem IdM + attested nodes + PQC = no dependency on
  external cloud trust anchors

## Recommended Next Steps

1. **Immediate** — Merge Konflux namespace MR (submitted), confirm idm-ci build
   results for sealed images
2. **This sprint** — Wire stunnel PQC tunnel between existing Arbiter hub and
   spoke nodes. Validate ML-KEM handshake with IPA-issued certs
3. **Next sprint** — Full end-to-end demo: seal, boot, attest, enroll, connect.
   Record for internal stakeholder review
4. **Q1 2027** — Summit CFP submission as "Zero Trust From Silicon to Session"
   or similar. Builds on existing Arbiter + PQC + Crypto Primer CFP submissions
