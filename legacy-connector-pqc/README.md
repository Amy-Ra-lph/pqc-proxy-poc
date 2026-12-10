# Legacy Connector Tier (RHEL 3 / 5) — PQC Proxy Extension

**Status:** Design reference (not yet an implemented/tested PoC — see §8).
**Extends:** the `nginx-pqc`, `haproxy-pqc`, and `stunnel-pqc` patterns in this repo.
**Companion docs:** [../docs/THREAT-ASSESSMENT.md](../docs/THREAT-ASSESSMENT.md),
[../docs/PRODUCTION-DEPLOYMENT.md](../docs/PRODUCTION-DEPLOYMENT.md).

---

## 1. What this adds and when you need it

The existing proxy patterns terminate PQC TLS on the front and reach the backend over
**plaintext HTTP or a modern-ish classical TLS** (TLS 1.2). That works cleanly for
**RHEL 6.5+ / 7 / 8** backends.

It does **not** cover the oldest systems the field is seeing — **RHEL 3 (Red Hat Advanced
Server 3) and RHEL 5** — which can only speak **SSLv3 / TLS 1.0, SHA-1 certs, 1024-bit
keys**. Those are a categorically harder case, and the single-OpenSSL proxies in the other
directories **cannot negotiate TLS with them at all**. This tier is the extension that
reaches them.

| Backend | TLS stack | Covered by |
|---|---|---|
| RHEL 6.5+ / 7 / 8 | OpenSSL 1.0.1+ (TLS 1.2, AES-GCM) | `nginx-pqc` / `haproxy-pqc` / `stunnel-pqc` (existing) |
| RHEL 6.0–6.4 | OpenSSL 1.0.0 (TLS 1.0 max) | **this tier** |
| RHEL 5 | OpenSSL 0.9.8 (TLS 1.0 max, SHA-1, RSA/3DES/AES-CBC) | **this tier** |
| RHEL 3 (AS 3) | OpenSSL 0.9.7 (SSLv2/SSLv3/TLS 1.0, RC4/DES, MD5/SHA-1, 1024-bit) | **this tier** (or plaintext over an isolated link) |

**Decision rule:** if the backend can do TLS 1.2, use one of the existing single-container
patterns. If it tops out at TLS 1.0 / SSLv3, use this tier.

---

## 2. The core constraint: one OpenSSL can't do both ends

A modern terminator needs **OpenSSL 3.5+** for ML-KEM (`X25519MLKEM768`). RHEL 3/5 need
**SSLv3 / TLS 1.0**, which modern OpenSSL has **removed or policy-blocked** — SSLv3 is
typically compiled out of OpenSSL 3.5 entirely.

**You cannot be new enough for ML-KEM and old enough for SSLv3 in the same OpenSSL.** So
the single-process, single-container proxy model used by the other patterns physically
cannot bridge to the oldest targets.

The escape hatch the other patterns rely on — *plaintext HTTP to the backend* — only works
if the legacy **application** does not mandate its own TLS. For a legacy HTTPS-only app, or
legacy LDAPS on RHEL 5, plaintext is not available, and you hit this constraint for real.

---

## 3. The two-stage terminator → connector pattern

Split the proxy into two containers with **different OpenSSL versions**, wired over a
pod-local hop:

```
  PQ client ──PQ TLS 1.3──► [ terminator container ]  ──plaintext over──►  [ connector container ]  ──SSLv3/TLS1.0──► RHEL 3/5 app
              X25519MLKEM768   UBI 10, OpenSSL 3.5       unix socket / lo      older base (UBI 7/8),               (trusted segment)
              hardened front   ML-KEM, PQ                (never leaves host)    OpenSSL w/ SSLv3/TLS1.0
```

- **Terminator** — UBI 10, OpenSSL 3.5, ML-KEM hybrid, hardened. Identical in spirit to
  the existing patterns' front end.
- **Connector** — an **older base image** (UBI 8, or UBI 7 / OpenSSL 1.0.2) that still
  *contains* SSLv3 / TLS 1.0, configured to the weakest profile the target requires.
- **Handoff** — plaintext over a **unix socket in a shared pod** (or pod-localhost). The
  hop never leaves the host, so it is not exposed.

For RHEL 6.0–6.4 (TLS 1.0 but no SSLv3 needed) the connector can often ride a less-ancient
base. The split is driven by *how old the backend is*, not by preference.

---

## 4. Per-leg crypto isolation and the policy floor

Containers each carry **their own userspace crypto** — their own OpenSSL,
`/etc/crypto-policies`, and `openssl.cnf`. TLS crypto is userspace, not kernel, so **each
container is its own crypto context.** Consequences:

- The terminator runs a hardened PQ policy; the connector runs `LEGACY`/custom. They do not
  interfere, and the **host crypto posture is never lowered.**
- The governing rule within any one container: **app config can be *stricter* than the
  system crypto policy, never looser** — the policy is a floor, not a ceiling. To let a
  connector reach SSLv3, that container's floor must be lowered; splitting it into its own
  container keeps that low floor off the terminator and off the host.

Ship the connector's weakening as **named, default-hardened profiles**, opting into the
weakest actually needed per target:

```
BACKEND_PROFILE = modern | rhel6 | rhel5 | rhel3-plaintext
```

---

## 5. Caveat: FIPS bleeds through into containers

`/proc/sys/crypto/fips_enabled` is the **host kernel's** flag and **every container sees
it.** On a FIPS-enabled host, RHEL-based containers' OpenSSL will try to enforce FIPS —
which **breaks the legacy connector's non-FIPS algorithms** (SSLv3/DES/RC4 are not FIPS).

Therefore you generally **cannot** run a FIPS-validated terminator *and* speak SSLv3 to
RHEL 3 within one FIPS boundary. Containerization *reduces* the tension (separate images,
separate configs) but does **not** eliminate it. Resolution options: put the legacy
connector on a **non-FIPS host**, use a base image that does not auto-enforce, or split
across hosts. **Validate before promising a FIPS story to a mandate-driven customer.**

(The existing patterns touch FIPS — hybrid curve, `FIPS:PQ` — but this conflict only
surfaces once the backend leg needs pre-TLS-1.2 crypto, i.e. in this tier.)

---

## 6. Ingress option: transparent IP takeover for drop-in retrofits

The other patterns deploy the proxy at a **new address** behind an LB/VIP, which means
touching client-facing DNS/LB. For a retrofit, a simpler option is **transparent takeover**
via a routable per-pod address (podman `macvlan`/`ipvlan`):

- The proxy pod **assumes the IP/DNS name clients already use**; the legacy host moves to a
  private address behind it → **zero client reconfiguration.**
- Handles **non-HTTP** services natively (no SNI needed — distinguish by address), which
  pairs well with the `stunnel-pqc` pattern for LDAP/DB/custom TCP.
- Per-app network isolation for free; the "extra IPs" are just a 1:1 map onto the legacy
  host inventory you already have (IPAM via the pod network def or DHCP).

Use transparent takeover for drop-in/mixed-protocol retrofits; use the central LB/SNI model
(see [../docs/PRODUCTION-DEPLOYMENT.md](../docs/PRODUCTION-DEPLOYMENT.md) §10) for dense
HTTPS-only estates.

---

## 7. Honest positioning of the backend leg

TLS to RHEL 3 (SSLv3/RC4/DES) is **compatibility, not confidentiality** against an active
attacker. This leg **must** be a physically isolated / private-VLAN trusted link, and
should be documented as "transport compatibility over a trusted segment." For the very
oldest hosts, **plaintext over an isolated link is sometimes the more honest choice** than
theatrical SSLv3. Where the backend leg must carry real protection, apply the internal-leg
mTLS / IPsec mitigations from [../docs/PRODUCTION-DEPLOYMENT.md](../docs/PRODUCTION-DEPLOYMENT.md)
§4 — but note those require the backend to support them, which RHEL 3/5 largely will not.

---

## 8. Status and next steps

This directory is **design-stage** — unlike `nginx-pqc` / `haproxy-pqc` / `stunnel-pqc`,
it has **no tested PoC yet.** Open implementation work:

- [ ] Illustrative two-container pod (UBI 10 terminator + older-base connector) as Quadlet
      units, mirroring the existing patterns' build/test style.
- [ ] `BACKEND_PROFILE` connector configs (`modern` / `rhel6` / `rhel5` / `rhel3`).
- [ ] **Connectivity test matrix** — stand up throwaway RHEL 3 / 5 / 6.4 / 6.5+ servers and
      confirm the terminator negotiates ML-KEM on the front *and* each connector profile
      reaches its target. This is the claim that must actually be proven, because "can
      OpenSSL 3.5 / an old base even negotiate with RHEL 3?" is the real unknown — the
      honest fallback for RHEL 3 may be plaintext.
- [ ] **FIPS test track** — repeat the matrix on a FIPS-enabled host to characterize the
      §5 bleed-through behavior.

### Illustrative split (design sketch — NOT yet validated)

```dockerfile
# terminator — UBI 10, ML-KEM front (mirror of nginx-pqc/Containerfile.bootc)
FROM registry.redhat.io/rhel10/rhel-bootc:10.2
# ... nginx/haproxy with X25519MLKEM768, forward to connector over unix socket ...

# connector — older base that still has SSLv3/TLS1.0 (separate image!)
FROM registry.access.redhat.com/ubi8/ubi:latest      # or ubi7 for SSLv3
# ... stunnel/haproxy with LEGACY policy, BACKEND_PROFILE → SSLv3/TLS1.0 to the ancient host ...
```

---

## 9. Relationship to the rest of the repo

| Scope | Where |
|---|---|
| Proxy patterns for RHEL 6.5+ backends | `nginx-pqc` / `haproxy-pqc` / `stunnel-pqc` |
| Threat model, compliance (PCI/NYDFS/CNSA), hardening | [../docs/THREAT-ASSESSMENT.md](../docs/THREAT-ASSESSMENT.md) |
| Production deployment, certs, HA, scaling | [../docs/PRODUCTION-DEPLOYMENT.md](../docs/PRODUCTION-DEPLOYMENT.md) |
| **Reaching RHEL 3 / 5 backends (this tier)** | **here** |

This tier is purely additive: the existing patterns and docs are the backbone; this extends
them down to the oldest backends and flags the two constraints (FIPS bleed-through,
transparent ingress) that become real at that end of the range.
