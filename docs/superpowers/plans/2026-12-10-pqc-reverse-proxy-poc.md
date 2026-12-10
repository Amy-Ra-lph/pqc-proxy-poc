# PQC Reverse Proxy PoC Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and validate three PQC-capable reverse proxy patterns (nginx, HAProxy, stunnel) that protect legacy RHEL 6/7/8 backends with post-quantum TLS termination.

**Architecture:** Each proxy runs on a modern OS (Fedora 44 for testing, RHEL 10.2+ for production bootc images) with OpenSSL 3.5+ providing native ML-KEM support. The proxy terminates PQC TLS (hybrid X25519MLKEM768) on the client side and re-encrypts with classical TLS to the legacy backend. A Python backend simulator stands in for RHEL 6/7/8. All testing via podman containers on a shared network.

**Tech Stack:** OpenSSL 3.5.9, podman 5.8.9, Fedora 44 containers, nginx, HAProxy, stunnel, Python 3 (backend sim), bash (test scripts)

**Spec:** Design doc approved in conversation 2026-12-10. Customer driver: AIG-type legacy RHEL fleets needing PQC compliance.

## Global Constraints

- Base image for testable containers: `registry.fedoraproject.org/fedora:44` (ships OpenSSL 3.5)
- Base image for bootc Containerfiles: `quay.io/fedora/fedora-bootc:44` (testable), `registry.redhat.io/rhel10/rhel-bootc:10.2` (production target, requires subscription)
- PQC key exchange algorithm: `X25519MLKEM768` (hybrid, FIPS-compatible curve component)
- Certs: classical ECDSA P-256 for proxy TLS certs (broadest client compatibility). ML-DSA certs noted as future option via RHCS but not in scope for this PoC
- Podman network name: `pqc-proxy-test`
- Backend listens on port 8080 (HTTP) — simulates legacy app behind proxy
- Each proxy exposes 443 mapped to a unique host port: nginx→9443, haproxy→9444, stunnel→9445
- All containers named with `pqc-` prefix for cleanup

## Review Focus

1. **PQC negotiation fallback** — if client doesn't offer ML-KEM groups, proxy should still work with classical ECDH (not reject). Verify: `openssl s_client -groups X25519` connects successfully
2. **Backend connectivity** — proxy must reach backend on podman network by container name. Verify: `curl -k https://localhost:PORT` returns backend response through proxy
3. **Certificate validity** — self-signed cert with correct SAN for localhost + container name. Verify: `openssl s_client` shows valid cert chain
4. **stunnel bidirectional** — stunnel wraps a TCP port, not HTTP-aware. Verify: raw TCP through stunnel, not just HTTP
5. **Container cleanup** — test scripts must clean up containers/network on exit or failure. Verify: `podman ps -a | grep pqc-` empty after test

---

### Task 1: Common Infrastructure

**Files:**
- Create: `common/generate-certs.sh`
- Create: `common/backend/Containerfile`
- Create: `common/backend/server.py`
- Create: `common/setup-network.sh`
- Create: `common/teardown.sh`

**Interfaces:**
- Produces: `certs/` directory with `proxy.crt`, `proxy.key`, `ca.crt` (self-signed CA → proxy cert, ECDSA P-256)
- Produces: Backend container image `pqc-backend:latest` exposing HTTP on port 8080
- Produces: podman network `pqc-proxy-test`

- [ ] **Step 1: Write `generate-certs.sh`**

Generates a self-signed CA (ECDSA P-256), then a proxy cert signed by that CA with SANs: `localhost`, `*.dns.podman`. Outputs to `certs/` directory. Uses `openssl req` and `openssl x509`.

- [ ] **Step 2: Run cert generation and verify**

Run: `bash common/generate-certs.sh`
Verify: `openssl x509 -in certs/proxy.crt -text -noout | grep -E "Subject|Issuer|Public Key"` shows ECDSA P-256, correct SANs.

- [ ] **Step 3: Write backend simulator**

`server.py`: Python 3 `http.server` on port 8080, serves `{"status": "ok", "server": "legacy-rhel-backend"}` for all requests. No TLS — simulates plaintext backend behind proxy.

`Containerfile`: FROM `registry.fedoraproject.org/fedora:44`, copy `server.py`, expose 8080, CMD `python3 -I server.py`.

- [ ] **Step 4: Build and test backend**

Run: `podman build -t pqc-backend common/backend/`
Run: `podman run -d --name pqc-backend-test -p 18080:8080 pqc-backend`
Verify: `curl -s http://localhost:18080/ | grep legacy-rhel-backend`
Cleanup: `podman rm -f pqc-backend-test`

- [ ] **Step 5: Write network setup and teardown scripts**

`setup-network.sh`: Creates `pqc-proxy-test` network, starts backend container on it.
`teardown.sh`: Stops and removes all `pqc-*` containers, removes network.

- [ ] **Step 6: Commit**

```bash
git add common/
git commit -m "feat: add common infrastructure — certs, backend sim, network scripts"
```

---

### Task 2: nginx PQC Reverse Proxy

**Files:**
- Create: `nginx-pqc/Containerfile`
- Create: `nginx-pqc/nginx.conf`
- Create: `nginx-pqc/test.sh`
- Create: `nginx-pqc/Containerfile.bootc`

**Interfaces:**
- Consumes: `certs/proxy.crt`, `certs/proxy.key` from Task 1
- Consumes: `pqc-proxy-test` network and `pqc-backend` container from Task 1
- Produces: Container image `pqc-nginx:latest`, test script that validates PQC negotiation

- [ ] **Step 1: Write `nginx.conf`**

Configuration:
- Listen 443 ssl
- `ssl_certificate` / `ssl_certificate_key` pointing to mounted certs
- `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1` — PQC preferred, classical fallback
- `ssl_protocols TLSv1.3` — PQC key exchange only works with TLS 1.3
- `proxy_pass http://pqc-backend:8080` — plaintext to backend
- Access log to stdout

- [ ] **Step 2: Write `Containerfile`**

FROM `registry.fedoraproject.org/fedora:44`. Install nginx. Copy `nginx.conf` to `/etc/nginx/nginx.conf`. Expose 443. CMD `nginx -g 'daemon off;'`. Certs mounted at runtime via `-v`.

- [ ] **Step 3: Write `test.sh`**

Script flow:
1. Source `common/setup-network.sh` (starts backend if not running)
2. `podman build -t pqc-nginx nginx-pqc/`
3. `podman run -d --name pqc-nginx --network pqc-proxy-test -p 9443:443 -v ./certs:/etc/pki/tls/certs:ro pqc-nginx`
4. Wait 2s for startup
5. **PQC test**: `echo | openssl s_client -connect localhost:9443 -groups X25519MLKEM768 2>&1 | grep "Server Temp Key"` — expect `X25519MLKEM768`
6. **Classical fallback test**: `echo | openssl s_client -connect localhost:9443 -groups X25519 2>&1 | grep "Server Temp Key"` — expect `X25519` (proves fallback works)
7. **End-to-end test**: `curl -sk https://localhost:9443/ | grep legacy-rhel-backend`
8. Print PASS/FAIL for each
9. Cleanup via `common/teardown.sh`

- [ ] **Step 4: Build and run tests**

Run: `bash nginx-pqc/test.sh`
Expected: All three checks PASS — PQC negotiation confirmed, classical fallback works, backend response proxied.

- [ ] **Step 5: Write `Containerfile.bootc`**

Target: `quay.io/fedora/fedora-bootc:44` base. Same nginx config. Embeds certs in image (not mounted). Includes `update-crypto-policies --set DEFAULT:PQ` for systems where DEFAULT doesn't include PQC. Comments explaining RHEL 10.2+ base swap.

- [ ] **Step 6: Commit**

```bash
git add nginx-pqc/
git commit -m "feat: add nginx PQC reverse proxy — Containerfile, config, tests"
```

---

### Task 3: HAProxy PQC Gateway

**Files:**
- Create: `haproxy-pqc/Containerfile`
- Create: `haproxy-pqc/haproxy.cfg`
- Create: `haproxy-pqc/test.sh`
- Create: `haproxy-pqc/Containerfile.bootc`

**Interfaces:**
- Consumes: `certs/proxy.crt`, `certs/proxy.key` (combined as PEM for HAProxy) from Task 1
- Consumes: `pqc-proxy-test` network and `pqc-backend` container from Task 1
- Produces: Container image `pqc-haproxy:latest`, test script that validates PQC negotiation

- [ ] **Step 1: Write `haproxy.cfg`**

Configuration:
- `frontend pqc_https`: bind `*:443 ssl crt /etc/haproxy/certs/proxy.pem curves X25519MLKEM768:X25519:secp256r1`
- `ssl-min-ver TLSv1.3`
- `backend legacy_servers`: `server backend1 pqc-backend:8080`
- Stats socket enabled for health monitoring
- Note: HAProxy needs combined cert+key PEM file

- [ ] **Step 2: Write `Containerfile`**

FROM `registry.fedoraproject.org/fedora:44`. Install haproxy. Copy `haproxy.cfg`. Expose 443. CMD `haproxy -f /etc/haproxy/haproxy.cfg`. Combined PEM created at build or mount time.

- [ ] **Step 3: Write cert combiner in `test.sh`**

Before starting container: `cat certs/proxy.crt certs/proxy.key > certs/proxy.pem` — HAProxy requires combined format.

- [ ] **Step 4: Write `test.sh`**

Same test pattern as nginx (Step 3 of Task 2), but:
- Port: 9444
- Container name: `pqc-haproxy`
- Same three validations: PQC negotiation, classical fallback, end-to-end proxy

- [ ] **Step 5: Build and run tests**

Run: `bash haproxy-pqc/test.sh`
Expected: All three checks PASS.

- [ ] **Step 6: Write `Containerfile.bootc`**

Same pattern as nginx bootc Containerfile — `fedora-bootc:44` base, haproxy + config embedded.

- [ ] **Step 7: Commit**

```bash
git add haproxy-pqc/
git commit -m "feat: add HAProxy PQC gateway — Containerfile, config, tests"
```

---

### Task 4: stunnel PQC Tunnel

**Files:**
- Create: `stunnel-pqc/Containerfile`
- Create: `stunnel-pqc/stunnel.conf`
- Create: `stunnel-pqc/test.sh`
- Create: `stunnel-pqc/Containerfile.bootc`

**Interfaces:**
- Consumes: `certs/proxy.crt`, `certs/proxy.key` from Task 1
- Consumes: `pqc-proxy-test` network and `pqc-backend` container from Task 1
- Produces: Container image `pqc-stunnel:latest`, test script that validates PQC TLS wrapping

- [ ] **Step 1: Write `stunnel.conf`**

Configuration:
- `[pqc-proxy]` service section
- `accept = 443`
- `connect = pqc-backend:8080`
- `cert = /etc/stunnel/certs/proxy.crt`
- `key = /etc/stunnel/certs/proxy.key`
- `curves = X25519MLKEM768:X25519:prime256v1`
- `sslVersion = TLSv1.3`
- `foreground = yes`

Note: stunnel `curves` directive controls key exchange groups — same OpenSSL parameter as nginx/HAProxy. If stunnel version doesn't expose `curves`, fall back to OpenSSL env var `OPENSSL_CONF` with custom config.

- [ ] **Step 2: Write `Containerfile`**

FROM `registry.fedoraproject.org/fedora:44`. Install stunnel. Copy config. Expose 443. CMD `stunnel /etc/stunnel/stunnel.conf`.

- [ ] **Step 3: Write `test.sh`**

Same test pattern but:
- Port: 9445
- Container name: `pqc-stunnel`
- PQC test: `openssl s_client -connect localhost:9445 -groups X25519MLKEM768`
- End-to-end: `curl -sk https://localhost:9445/` (stunnel wraps TCP, HTTP passes through)
- **Additional**: raw TCP test with `echo "GET / HTTP/1.0\r\n\r\n" | openssl s_client -connect localhost:9445 -groups X25519MLKEM768 -quiet` — proves non-HTTP-aware wrapping works

- [ ] **Step 4: Build and run tests**

Run: `bash stunnel-pqc/test.sh`
Expected: PQC negotiation confirmed. If stunnel doesn't support `curves` directive, document the gap and use OpenSSL config override.

- [ ] **Step 5: Write `Containerfile.bootc`**

Same pattern — `fedora-bootc:44` base, stunnel + config embedded.

- [ ] **Step 6: Commit**

```bash
git add stunnel-pqc/
git commit -m "feat: add stunnel PQC tunnel — Containerfile, config, tests"
```

---

### Task 5: Validation Suite

**Files:**
- Create: `validate-all.sh`
- Create: `README.md`

**Interfaces:**
- Consumes: All three test scripts from Tasks 2-4
- Produces: Single-command validation that runs all three proxies and reports results

- [ ] **Step 1: Write `validate-all.sh`**

Orchestrator script:
1. Run cert generation (idempotent)
2. Create network + start backend
3. Build all three proxy images in parallel (`podman build` × 3)
4. Run each proxy's test in sequence (port conflicts if parallel)
5. Collect results into summary table
6. Teardown
7. Exit 0 if all pass, 1 if any fail

Output format:
```
PQC Reverse Proxy PoC — Validation Results
───────────────────────────────────────────
nginx   (9443)  PQC: ✓  Classical: ✓  E2E: ✓
haproxy (9444)  PQC: ✓  Classical: ✓  E2E: ✓
stunnel (9445)  PQC: ✓  Classical: ✓  E2E: ✓
```

- [ ] **Step 2: Run full validation**

Run: `bash validate-all.sh`
Expected: All 9 checks pass (3 proxies × 3 tests each).

- [ ] **Step 3: Write `README.md`**

Cover: what this PoC demonstrates, prerequisites, quick start (`bash validate-all.sh`), architecture diagram (text), per-proxy config highlights, bootc deployment instructions, customer-facing talking points (AIG-type scenario), link to three-layer PQC framing.

- [ ] **Step 4: Init git repo and final commit**

```bash
git init
git add -A
git commit -m "feat: PQC reverse proxy PoC — nginx, HAProxy, stunnel with ML-KEM hybrid TLS"
```

---

## Execution Notes

- Tasks 2, 3, 4 are independent — can run in parallel after Task 1
- Task 5 depends on all prior tasks
- stunnel PQC support (Task 4) is least proven — may need fallback to OpenSSL config override if `curves` directive isn't supported. Document the gap if hit
- bootc Containerfiles are write-only (no `bootc-image-builder` on this host) — they're tested by eye review, not runtime
