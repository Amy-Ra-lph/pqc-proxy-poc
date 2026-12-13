# Summit 2027 PQC — TMM Demo Recording Guide

**Author:** Amy Ralph, Principal PM, RHEL Security & IdM
**Classification:** RH Only
**Status:** Draft — requires approval gates before recording
**Target:** 12-15 minute presentation, ~3 minutes per demo + transitions

---

## Prerequisites

### Lab Environment

| Component | Minimum Version | Purpose |
|-----------|----------------|---------|
| RHEL | 10.1+ | Base OS for all nodes |
| OpenSSL | 3.4+ (RHEL 10.1) | ML-KEM and ML-DSA support |
| Sequoia-PGP | 1.x (RHEL 10.1) | RPM hybrid PQC signatures |
| RPM | 4.20+ (RPMv6) | PQC signature verification |
| IdM (FreeIPA) | 4.12+ | Host enrollment, Kerberos |
| RHCS | 11.0+ | ML-DSA CA certificate issuance |
| Keylime | 7.x | TPM-based attestation |
| Arbiter Hub | P3 | Attestation orchestration |
| stunnel | 5.72+ | PQC TLS tunnels |
| TPM | 2.0 | Required on attested nodes |

### Hosts

| Hostname | Role | Notes |
|----------|------|-------|
| `gateway.lab.example.com` | Service Mesh / PQC gateway | Demo 1 |
| `build-host.lab.example.com` | RPM build + image build | Demos 2, 3 |
| `idm.lab.example.com` | IdM server + RHCS CA | Demo 3 |
| `arbiter-hub.lab.example.com` | Arbiter Hub + Keylime verifier | Demo 3 |
| `node-a.lab.example.com` | Sealed PQC proxy node (attested) | Demo 3 |
| `node-b.lab.example.com` | Sealed PQC proxy node (attested) | Demo 3 |
| `rogue.lab.example.com` | Unenrolled/unattested node | Demo 3 (negative test) |

### PQC Proxy Images (Pre-pulled)

```bash
podman pull quay.io/rhel-security/stunnel-pqc-base:latest
podman pull quay.io/rhel-security/nginx-pqc-base:latest
podman pull quay.io/rhel-security/haproxy-pqc-base:latest
podman pull quay.io/rhel-security/ssh-pqc-base:latest
podman pull quay.io/rhel-security/squid-egress-pqc:latest
```

### Before Each Recording Session

1. Run the reset script (see [Reset Script](#reset-script) section)
2. Verify all services are running: `systemctl status stunnel-pqc keylime_agent ipa`
3. Clear terminal scrollback: `clear && printf '\e[3J'`
4. Set terminal to 100x24 with dark background, 14pt monospace font
5. Disable notifications, screen savers, and auto-lock

---

## Demo 1: Harvest Now, Decrypt Later (~3 min recording)

**Threat narrative:** An adversary records encrypted traffic today. When quantum computers arrive, they decrypt it. ML-KEM key exchange makes the recorded session cryptographically useless to a future quantum attacker.

**Released basis:** OpenShift Service Mesh 3.3 supports X25519MLKEM768. Alternatively, use RHEL PQC proxy (stunnel) for a standalone TLS endpoint.

### Setup (before recording)

```bash
# Verify gateway is running with standard TLS
curl -sk https://gateway.lab.example.com:443/api/health
# Should return: {"status":"ok"}

# Verify OpenSSL supports ML-KEM
openssl list -kem-algorithms | grep -i mlkem
# Should list: X25519MLKEM768

# Have the PQC gateway config ready but NOT applied
cat gateway-pqc-policy.yaml
```

### Scene 1: Baseline TLS (20 seconds)

**What the audience sees:** A normal TLS connection using classical cryptography.

```bash
# Show baseline — vulnerable to harvest-now-decrypt-later
openssl s_client -connect gateway.lab.example.com:443 2>&1 | \
    grep -E "Protocol|Cipher|Server Temp Key"
```

**[CAPTURE THIS] Expected output:**
```
Protocol  : TLSv1.3
Cipher    : TLS_AES_256_GCM_SHA384
Server Temp Key: X25519, 253 bits
```

**Talking point:** "X25519 is secure today, but a sufficiently powerful quantum computer running Shor's algorithm could break it. Any traffic recorded now is at risk."

### Scene 2: Enable PQC (70 seconds)

**What the audience sees:** One config change enables quantum-safe key exchange.

```bash
# Apply PQC gateway configuration
oc apply -f gateway-pqc-policy.yaml
# [CAPTURE THIS] Output: gateway.networking.istio.io/pqc-gateway configured

# Wait for rollout
oc rollout status deployment/pqc-gateway -n istio-system --timeout=30s

# Verify PQC handshake
openssl s_client -connect gateway.lab.example.com:443 \
    -groups X25519MLKEM768 2>&1 | \
    grep -E "Protocol|Cipher|Server Temp Key|Verify"
```

**[CAPTURE THIS] Expected output:**
```
Protocol  : TLSv1.3
Cipher    : TLS_AES_256_GCM_SHA384
Server Temp Key: X25519MLKEM768, 1217 bits
Verify return code: 0 (ok)
```

```bash
# Show application still works through PQC tunnel
curl -sk https://gateway.lab.example.com:443/api/health
```

**[CAPTURE THIS] Expected output:**
```json
{"status":"ok","pqc":"X25519MLKEM768"}
```

**Talking point:** "Same application, same TLS 1.3, but now the key exchange uses a hybrid of X25519 and ML-KEM-768. Even if this session is recorded, a quantum computer cannot recover the session keys."

### Scene 3: Policy Boundary (20 seconds)

**What the audience sees:** A client that doesn't support PQC is rejected by policy.

```bash
# Legacy client — no ML-KEM support
openssl s_client -connect gateway.lab.example.com:443 \
    -groups P-256 2>&1 | grep -i "handshake\|error\|alert"
```

**[CAPTURE THIS] Expected output:**
```
ssl_handshake: no suitable key share
SSL handshake has read 0 bytes
```

**Talking point:** "Policy enforcement. The gateway requires PQC key exchange — clients that can't do it are turned away. This is how you roll PQC out zone by zone."

### Capture Checklist

- [ ] Screenshot: Baseline handshake showing X25519 (253 bits)
- [ ] GIF: Config apply → PQC handshake showing X25519MLKEM768 (1217 bits)
- [ ] Screenshot: Successful application response through PQC tunnel
- [ ] GIF: Legacy client rejection (clear error message)
- [ ] Screenshot: One-line config diff (before vs after)
- [ ] Text: Exact versions of OpenSSL, Service Mesh operator, gateway image

---

## Demo 2: Quantum Forgery (~3 min recording)

**Threat narrative:** A quantum computer could forge classical digital signatures. ML-DSA-87 signatures are mathematically resistant to quantum forgery. RPMv6 on RHEL 10.1+ supports hybrid PQC signatures.

**Released basis:** RHEL 10.1+ RPMv6 with Sequoia-PGP hybrid ML-DSA-87+Ed448 signing.

### Setup (before recording)

```bash
# Verify RPM and Sequoia versions
rpm --version
sq version

# Have sample source RPM ready to build
ls ~/rpmbuild/SPECS/demo-app.spec

# Have the signing key generated but NOT yet shown
# (Generate during demo for educational value, or pre-generate and show result)
ls ~/demo-signing-keys/

# Prepare a "tampered" package signed with a DIFFERENT untrusted key
ls ~/tampered-packages/tampered-app-1.0-1.el10.x86_64.rpm
```

### Scene 1: Generate PQC Signing Key (20 seconds)

```bash
# Generate hybrid PQC signing key
sq key generate \
    --cipher-suite="ML-DSA-87+Ed448" \
    --userid "PQC Demo Signer <pqc-demo@lab.example.com>" \
    --output ~/demo-signing-keys/demo-key.pgp
```

**[CAPTURE THIS] Expected output:**
```
Generating key with cipher suite ML-DSA-87+Ed448...
Key fingerprint: 8A3F 1B72 ... C291
```

```bash
# Import public key into RPM trusted keyring
rpm --import ~/demo-signing-keys/demo-key-pub.pgp
```

**Talking point:** "A hybrid key — ML-DSA-87 for quantum resistance, Ed448 for classical compatibility. Both must validate for the signature to pass."

### Scene 2: Sign and Verify Trusted Package (55 seconds)

```bash
# Build the demo RPM
rpmbuild -bb ~/rpmbuild/SPECS/demo-app.spec
# [CAPTURE THIS] Output: Wrote: .../demo-app-1.0-1.el10.x86_64.rpm

# Sign with PQC key
rpmsign --addsign --signfiles \
    ~/rpmbuild/RPMS/x86_64/demo-app-1.0-1.el10.x86_64.rpm
```

**[CAPTURE THIS] Expected output:**
```
demo-app-1.0-1.el10.x86_64.rpm:
    Header V4 ML-DSA-87+Ed448 Signature, key ID c291
```

```bash
# Verify — should pass with trusted key
rpm -Kv ~/rpmbuild/RPMS/x86_64/demo-app-1.0-1.el10.x86_64.rpm
```

**[CAPTURE THIS] Expected output:**
```
demo-app-1.0-1.el10.x86_64.rpm:
    Header ML-DSA-87+Ed448 Signature, key ID c291: OK
    Payload SHA-256 digest: OK
    MD5 digest: OK
```

```bash
# Install — succeeds
sudo dnf install ~/rpmbuild/RPMS/x86_64/demo-app-1.0-1.el10.x86_64.rpm -y
```

**[CAPTURE THIS] Expected output:**
```
Installed: demo-app-1.0-1.el10.x86_64
Complete!
```

**Talking point:** "The RPM infrastructure verifies both the classical and post-quantum signatures. This package is authentic — a quantum computer cannot forge this signature to inject malicious code."

### Scene 3: Reject Tampered Package (45 seconds)

```bash
# Try the tampered package — different/untrusted key
rpm -Kv ~/tampered-packages/tampered-app-1.0-1.el10.x86_64.rpm
```

**[CAPTURE THIS] Expected output:**
```
tampered-app-1.0-1.el10.x86_64.rpm:
    Header ML-DSA-87+Ed448 Signature, key ID f00d: NOTRUSTED
```

```bash
# Attempt install — denied
sudo dnf install ~/tampered-packages/tampered-app-1.0-1.el10.x86_64.rpm -y
```

**[CAPTURE THIS] Expected output:**
```
Error: GPG check FAILED for tampered-app-1.0-1.el10.x86_64.rpm
 Package signature could not be verified. Aborting.
```

**Talking point:** "Same enforcement mechanism, quantum-resistant algorithm. The system doesn't care if the forger used a classical or quantum computer — the untrusted signature is rejected either way."

### Capture Checklist

- [ ] Screenshot: Key generation showing ML-DSA-87+Ed448 algorithm
- [ ] GIF: Sign → verify → install (trusted package, green path)
- [ ] GIF: Verify → reject (tampered package, red path)
- [ ] Screenshot: Side-by-side RPM signature headers (trusted vs untrusted)
- [ ] Text: Exact versions of RPM, Sequoia-PGP, RHEL

---

## Demo 3: Agent Identity & Trust (~3 min recording)

**Threat narrative:** An unauthorized agent forges credentials and accesses sensitive services. PQC certificates from IdM/RHCS + sealed bootc images + Keylime attestation create an unforgeable, unbreakable trust chain.

**This is Amy Ralph's demo.** Components: PQC reverse proxy, Arbiter Hub, IdM, RHCS, Keylime, sealed bootc images.

**Important:** Label all Arbiter Hub and PQC proxy screenshots as "Reference/Prototype" on screen. These are not released Red Hat products.

### Setup (before recording)

```bash
# Verify IdM is running
kinit admin@LAB.EXAMPLE.COM
ipa server-find

# Verify RHCS CA is operational with ML-DSA support
pki ca-cert-find --type ML-DSA

# Verify Arbiter Hub is running
arbiter-ctl cluster status

# Verify Keylime verifier is running
keylime_verifier --status

# Pre-pull PQC proxy base image on build host
podman images | grep stunnel-pqc-base

# Have Secure Boot keys ready (or generate during demo)
ls /etc/pqc-keys/{PK,KEK,db}.{key,crt}

# Ensure rogue node is NOT enrolled and NOT attested
ssh rogue.lab.example.com "klist 2>&1; ls /etc/krb5.keytab 2>&1"
# Should show: no credentials / no keytab
```

### Scene 1: Seal the Image (25 seconds)

**What the audience sees:** A base PQC proxy image becomes a tamper-evident sealed image.

```bash
# Pull base image from Quay
podman pull quay.io/rhel-security/stunnel-pqc-base:latest
# [CAPTURE THIS] Output: Writing manifest to image destination

# Build sealed image with UKI and Secure Boot signature
podman build -f sealed/Containerfile.stunnel \
    --build-arg SECUREBOOT_KEY=/etc/pqc-keys/db.key \
    --build-arg SECUREBOOT_CERT=/etc/pqc-keys/db.crt \
    -t sealed-stunnel-pqc:latest .
```

**[CAPTURE THIS] Expected output:**
```
[1/4] FROM quay.io/rhel-security/stunnel-pqc-base:latest
[2/4] RUN bootc container lint
[3/4] RUN ukify build --secureboot-private-key=...
[4/4] RUN sbsign --key /etc/pqc-keys/db.key --cert /etc/pqc-keys/db.crt
Successfully tagged sealed-stunnel-pqc:latest
```

```bash
# Deploy to bare metal
bootc install to-disk --image sealed-stunnel-pqc:latest /dev/sda
```

**Talking point:** "The image is now sealed — composefs with fs-verity ensures every file is hash-verified at read time. The UKI is signed with our Secure Boot key. Any tampering breaks the boot chain."

### Scene 2: Attest the Node (45 seconds)

**What the audience sees:** The sealed node boots, Keylime verifies TPM measurements, Arbiter Hub marks it TRUSTED.

```bash
# (On arbiter-hub) Watch for new node registration
arbiter-ctl node list --watch
# [CAPTURE THIS] Node appears: node-a.lab.example.com — VERIFYING...

# Check attestation status
arbiter-ctl node status node-a.lab.example.com
```

**[CAPTURE THIS] Expected output:**
```
Node:         node-a.lab.example.com
Image:        sealed-stunnel-pqc:latest
Attestation:  PASSED
PCR[0]:       sha256:a8f2...3c01 (firmware)        ✓
PCR[4]:       sha256:1be7...9d44 (bootloader)       ✓
PCR[7]:       sha256:c3e0...f187 (secure boot db)   ✓
PCR[11]:      sha256:5af9...e02b (UKI)              ✓
Verdict:      TRUSTED
Last checked: 2027-06-16T10:30:00Z
```

```bash
# Contrast: check rogue node
arbiter-ctl node status rogue.lab.example.com
```

**[CAPTURE THIS] Expected output:**
```
Node:         rogue.lab.example.com
Attestation:  FAILED — no agent registered
Verdict:      QUARANTINED
```

**Talking point:** "The Arbiter Hub verified four PCR banks against the expected measurements for this exact sealed image. Every byte of firmware, bootloader, Secure Boot database, and UKI matches. The rogue node has no Keylime agent — it's quarantined immediately."

### Scene 3: Enroll & Certify via IdM (45 seconds)

**What the audience sees:** The attested node enrolls into IdM and receives an ML-DSA certificate from RHCS.

```bash
# (On node-a) Enroll into IdM
sudo ipa-client-install \
    --domain=lab.example.com \
    --server=idm.lab.example.com \
    --principal=admin \
    --password=<redacted> \
    --mkhomedir \
    --unattended
```

**[CAPTURE THIS] Expected output:**
```
Discovering domain...
Configuring NTP...
Configuring Kerberos...
Configuring SSSD...
Client configuration complete.
Kerberos keytab: /etc/krb5.keytab
```

```bash
# Request PQC certificate from RHCS CA via certmonger
sudo ipa-getcert request \
    -K host/node-a.lab.example.com \
    -f /etc/pki/tls/certs/pqc-proxy.pem \
    -k /etc/pki/tls/private/pqc-proxy.key \
    -D node-a.lab.example.com \
    -N "CN=node-a.lab.example.com,O=LAB.EXAMPLE.COM"
# [CAPTURE THIS] Output: New signing request "20270616103000" added.

# Verify certificate was issued with ML-DSA
openssl x509 -in /etc/pki/tls/certs/pqc-proxy.pem -text -noout | \
    grep -E "Issuer|Subject|Public Key Algorithm|Not After"
```

**[CAPTURE THIS] Expected output:**
```
Issuer:  O=LAB.EXAMPLE.COM, CN=Certificate Authority
Subject: O=LAB.EXAMPLE.COM, CN=node-a.lab.example.com
Public Key Algorithm: ML-DSA-87
Not After: Jun 16 10:30:00 2029 GMT
```

```bash
# Show certmonger is tracking for auto-renewal
sudo getcert list | grep -A4 "Request ID"
```

**[CAPTURE THIS] Expected output:**
```
Request ID '20270616103000':
    status: MONITORING
    stuck: no
    key pair storage: type=FILE,location='/etc/pki/tls/private/pqc-proxy.key'
```

**Talking point:** "IdM issued a Kerberos identity and RHCS issued an ML-DSA-87 X.509 certificate — both quantum-resistant. Certmonger will renew it automatically. The node now has provable identity that a quantum computer cannot forge."

### Scene 4: Connect via PQC Tunnel (35 seconds)

**What the audience sees:** Two attested, enrolled nodes establish a quantum-safe tunnel using IdM-issued certificates.

```bash
# (On node-a) Start PQC stunnel with IdM-issued cert
sudo systemctl start stunnel-pqc
journalctl -u stunnel-pqc --no-pager -n 5
```

**[CAPTURE THIS] Expected output:**
```
[stunnel] Reading config: /etc/stunnel/pqc-proxy.conf
[stunnel] Certificate: /etc/pki/tls/certs/pqc-proxy.pem
[stunnel] Private key: /etc/pki/tls/private/pqc-proxy.key
[stunnel] Crypto policy: PQC-ENFORCE
[stunnel] Listening on 0.0.0.0:8443
```

```bash
# (From node-b) Connect through PQC tunnel
openssl s_client -connect node-a.lab.example.com:8443 \
    -cert /etc/pki/tls/certs/pqc-proxy.pem \
    -key /etc/pki/tls/private/pqc-proxy.key \
    2>&1 | grep -E "Temp Key|signing digest|Verify|subject"
```

**[CAPTURE THIS] Expected output:**
```
Server Temp Key: X25519MLKEM768, 1217 bits
Peer signing digest: ML-DSA-87
Verify return code: 0 (ok)
subject=O=LAB.EXAMPLE.COM, CN=node-a.lab.example.com
```

**Talking point:** "Both ends of this tunnel use ML-KEM for key exchange AND ML-DSA for authentication. The certificates came from our IdM CA, the nodes are Keylime-attested. This is quantum-safe transit between verified, trusted hosts."

### Scene 5: Deny Rogue Node (20 seconds)

**What the audience sees:** An unenrolled, unattested node is rejected at multiple layers.

```bash
# (From rogue node) Attempt connection — no valid cert
openssl s_client -connect node-a.lab.example.com:8443 2>&1 | \
    grep -E "error|verify|alert"
```

**[CAPTURE THIS] Expected output:**
```
verify error:num=20:unable to get local issuer certificate
SSL_connect: certificate verify failed
```

```bash
# (On arbiter-hub) Rogue node is already quarantined
arbiter-ctl node status rogue.lab.example.com
```

**[CAPTURE THIS] Expected output:**
```
Node:         rogue.lab.example.com
Attestation:  FAILED — no agent registered
Verdict:      QUARANTINED
```

**Talking point:** "Two layers of denial. First: no IdM-issued certificate, so TLS mutual auth fails. Second: no Keylime attestation, so Arbiter Hub has it quarantined. Authentication tells you WHO — attestation tells you WHAT. Neither substitutes for the other."

### Capture Checklist

- [ ] GIF: Sealed image build (pull → seal → UKI sign)
- [ ] Screenshot: `bootc container lint` clean output
- [ ] GIF: Keylime attestation → Arbiter Hub TRUSTED status
- [ ] Screenshot: Arbiter Hub UI with TRUSTED vs QUARANTINED nodes
- [ ] Screenshot: PCR measurement detail with green checkmarks
- [ ] GIF: `ipa-client-install` → certmonger → ML-DSA cert issued
- [ ] Screenshot: Certificate detail showing ML-DSA-87 algorithm
- [ ] Screenshot: Certmonger tracking with MONITORING status
- [ ] GIF: ML-KEM + ML-DSA handshake between two attested nodes
- [ ] GIF: Rogue node TLS failure + Arbiter QUARANTINED
- [ ] Screenshot: IdM UI showing enrolled host
- [ ] Text: Version manifest for all components

---

## Reset Script

Run between recording takes to return to clean state.

```bash
#!/bin/bash
# reset-demo.sh — Reset Summit 2027 PQC demo environment
# Run from build-host.lab.example.com

set -euo pipefail

echo "=== Resetting Demo 1: HNDL ==="
# Remove PQC gateway config (restore baseline TLS)
oc delete -f gateway-pqc-policy.yaml --ignore-not-found
oc rollout status deployment/gateway -n istio-system --timeout=60s

echo "=== Resetting Demo 2: Quantum Forgery ==="
# Remove installed demo package
sudo dnf remove -y demo-app 2>/dev/null || true
# Remove signing key from RPM keyring
rpm -e gpg-pubkey-c291 2>/dev/null || true

echo "=== Resetting Demo 3: Agent Identity ==="
# Unenroll node-a from IdM
ssh node-a.lab.example.com "sudo ipa-client-install --uninstall --unattended" 2>/dev/null || true
# Stop PQC proxy
ssh node-a.lab.example.com "sudo systemctl stop stunnel-pqc" 2>/dev/null || true
# Remove certificates
ssh node-a.lab.example.com "sudo rm -f /etc/pki/tls/certs/pqc-proxy.pem /etc/pki/tls/private/pqc-proxy.key" 2>/dev/null || true
# Remove sealed image (keep base)
podman rmi sealed-stunnel-pqc:latest 2>/dev/null || true
# Reset Arbiter node status
arbiter-ctl node remove node-a.lab.example.com 2>/dev/null || true

echo "=== Verifying Clean State ==="
# Demo 1: should show X25519 (not ML-KEM)
openssl s_client -connect gateway.lab.example.com:443 2>&1 | grep "Server Temp Key"
# Demo 2: demo-app should not be installed
rpm -q demo-app 2>&1 || true
# Demo 3: node-a should not be enrolled
ssh node-a.lab.example.com "klist 2>&1" || true

echo "=== Reset Complete ==="
```

Save as `~/demo-scripts/reset-demo.sh` and `chmod +x`.

---

## Approval Gates

Before recording any demo content for external use:

| Gate | Owner | Status |
|------|-------|--------|
| Service Mesh PQC claim (Demo 1) | Service Mesh product owner | Required |
| ML-KEM-768 vs ML-KEM-1024 scope (Demo 1) | Service Mesh + RHEL crypto owner | Required |
| RPM PQC signing wording (Demo 2) | RHEL signing owner | Required |
| RHCS ML-DSA cert demo (Demo 3) | RHCS product owner | Required |
| mTLS interoperability verification (Demo 3) | Architecture review | Required |
| Arbiter Hub / PQC proxy as "reference/prototype" (Demo 3) | Amy Ralph | Owned |
| GTM claim approval for all three demos | GTM lead | Required |
| NSA/CNSA 2.0 wording review | Legal / compliance | Required |

**Critical:** Do not describe any demo as "CNSA 2.0 compliant." Use "post-quantum cryptography demonstration" or "hybrid PQC transport demonstration."

**On-screen labels required:**
- Demo 3 Arbiter Hub screenshots: "Reference Architecture — Prototype"
- Demo 3 PQC proxy screenshots: "Reference Architecture — Prototype"
- All demos: Show exact component versions in a footer or caption

---

## Timing Summary

| Demo | Scene | Duration | Running Total |
|------|-------|----------|---------------|
| **1. HNDL** | Baseline TLS | 20s | 0:20 |
| | Enable PQC + verify | 70s | 1:30 |
| | Policy boundary | 20s | 1:50 |
| | *Transition* | 10s | 2:00 |
| **2. Forgery** | Sign with ML-DSA | 20s | 2:20 |
| | Verify trusted | 55s | 3:15 |
| | Reject tampered | 45s | 4:00 |
| | *Transition* | 10s | 4:10 |
| **3. Identity** | Seal the image | 25s | 4:35 |
| | Attest the node | 45s | 5:20 |
| | Enroll & certify | 45s | 6:05 |
| | PQC tunnel | 35s | 6:40 |
| | Deny rogue | 20s | 7:00 |
| | Auth vs authz explanation | 20s | 7:20 |

**Total demo content: ~7:20.** Remaining time (~5-8 min) for intro, three-column inventory slide, transitions, and closing.
