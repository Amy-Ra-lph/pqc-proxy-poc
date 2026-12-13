# TMM Demo Recording Scripts — PQC Reverse Proxy

**Confidentiality: RH Only**
**Last updated: 2026-12-11**

These scripts are designed for TMMs to produce polished demo recordings of the PQC reverse proxy patterns. Each script includes exact commands, expected output, and narration cues.

---

## Recording Setup

### Prerequisites

- RHEL 10 (or CentOS Stream 10) host with OpenSSL 3.5+
- Podman or bootc installed
- Terminal with dark theme, minimum 120x30 characters
- Screen recorder (OBS, asciinema, or demo-recorder)

### Terminal Tips

```bash
# Set clean prompt for recording
export PS1='\[\033[01;32m\]demo@pqc-lab\[\033[00m\]:\[\033[01;34m\]\W\[\033[00m\]\$ '

# Increase font size to 16-18pt for readability
# Hide scrollback — start with clean terminal

# Optional: use asciinema for terminal-only recording
asciinema rec pqc-demo-$(date +%Y%m%d).cast
```

---

## Script 1: Standalone stunnel PQC Tunnel (5 minutes)

### Narration Outline

> "In this demo, we'll deploy a PQC reverse proxy using stunnel in under 5 minutes. This protects any TCP service with ML-KEM quantum-safe key exchange — zero application changes required."

### Commands

```bash
# --- SCENE 1: Pull the base image (30s) ---
# [Narrate] "We start by pulling the stunnel PQC base image from Quay."
podman pull quay.io/rhel-security/stunnel-pqc-base:latest

# --- SCENE 2: Show what's inside (45s) ---
# [Narrate] "Let's verify the PQC stack is present."
podman run --rm quay.io/rhel-security/stunnel-pqc-base:latest \
    rpm -q stunnel openssl

# [Narrate] "OpenSSL 3.5 ships ML-KEM algorithms out of the box."
podman run --rm quay.io/rhel-security/stunnel-pqc-base:latest \
    openssl list -kem-algorithms | grep -i ml

# Expected output:
#   MLKEM512
#   MLKEM768
#   MLKEM1024
#   X25519MLKEM768
#   SecP384r1MLKEM1024

# --- SCENE 3: Start a mock backend (30s) ---
# [Narrate] "We need a backend service to protect. Here's a simple HTTP server."
podman run -d --name backend --network host \
    python:3.12-slim python3 -m http.server 8080

# Quick test
curl -s http://localhost:8080/ | head -5

# --- SCENE 4: Deploy PQC proxy (60s) ---
# [Narrate] "Now we deploy the PQC stunnel proxy in front of it."
podman run -d --name stunnel-pqc --network host \
    -e PROXY_BACKEND="127.0.0.1:8080" \
    -e LISTEN_PORT="8443" \
    -e CERT_MODE="selfsigned" \
    -e CRYPTO_POLICY="PQC-ENFORCE" \
    quay.io/rhel-security/stunnel-pqc-base:latest

# Check it started
podman logs stunnel-pqc | tail -5

# --- SCENE 5: Verify PQC handshake (90s) ---
# [Narrate] "The critical moment — let's verify ML-KEM key exchange."
echo | openssl s_client -connect localhost:8443 \
    -groups X25519MLKEM768 2>/dev/null | \
    grep -E "(Temp Key|Cipher|Verify)"

# Expected output (highlight these lines):
#   Server Temp Key: X25519MLKEM768, 1217 bits
#   New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
#   Verify return code: 0 (ok)

# [Narrate] "X25519MLKEM768 — that's ML-KEM hybrid key exchange.
# Even a quantum computer can't break this session."

# --- SCENE 6: Policy enforcement (30s) ---
# [Narrate] "What about classical-only clients?"
echo | openssl s_client -connect localhost:8443 \
    -groups P-256 2>&1 | tail -3

# Expected: handshake failure
# [Narrate] "Rejected. PQC-ENFORCE means no quantum-safe, no access."

# --- CLEANUP ---
podman rm -f stunnel-pqc backend
```

### Key Talking Points

1. Zero application changes — stunnel wraps any TCP service
2. ML-KEM hybrid: X25519 + ML-KEM-768 — secure against classical AND quantum
3. CRYPTO_POLICY=PQC-ENFORCE rejects non-PQC clients
4. Base image is bootc-compatible — same image deploys to container, VM, or bare metal

---

## Script 2: nginx PQC TLS Termination (5 minutes)

### Narration Outline

> "nginx gives us HTTP-layer visibility — routing, load balancing, and access logs — all behind a PQC TLS frontend."

### Commands

```bash
# --- SCENE 1: Pull and inspect ---
podman pull quay.io/rhel-security/nginx-pqc-base:latest
podman run --rm quay.io/rhel-security/nginx-pqc-base:latest \
    nginx -V 2>&1 | grep -o "openssl[^ ]*"
# Expected: openssl-3.5.0

# --- SCENE 2: Start backend ---
podman run -d --name webapp --network host \
    python:3.12-slim python3 -m http.server 8080

# --- SCENE 3: Deploy nginx PQC proxy ---
podman run -d --name nginx-pqc --network host \
    -e PROXY_BACKEND="127.0.0.1:8080" \
    -e LISTEN_PORT="8443" \
    -e CERT_MODE="selfsigned" \
    -e CRYPTO_POLICY="PQC" \
    quay.io/rhel-security/nginx-pqc-base:latest

# --- SCENE 4: Test through proxy ---
curl -k https://localhost:8443/ | head -5

# [Narrate] "Application works through the proxy. Let's check the TLS."
echo | openssl s_client -connect localhost:8443 \
    -groups X25519MLKEM768 2>/dev/null | \
    grep "Server Temp Key"
# Expected: Server Temp Key: X25519MLKEM768, 1217 bits

# --- SCENE 5: Show L7 visibility ---
# [Narrate] "Unlike stunnel, nginx gives us access logs and routing."
podman logs nginx-pqc | tail -3

# --- CLEANUP ---
podman rm -f nginx-pqc webapp
```

---

## Script 3: HAProxy PQC Load Balancer (5 minutes)

### Narration Outline

> "HAProxy adds high-performance load balancing with PQC TLS on the frontend. Same quantum-safe protection, enterprise-grade traffic management."

### Commands

```bash
# --- Pull ---
podman pull quay.io/rhel-security/haproxy-pqc-base:latest

# --- Start two backends ---
podman run -d --name backend1 -p 8081:80 nginx:alpine
podman run -d --name backend2 -p 8082:80 nginx:alpine

# --- Deploy HAProxy PQC ---
podman run -d --name haproxy-pqc --network host \
    -e PROXY_BACKEND="127.0.0.1:8081,127.0.0.1:8082" \
    -e LISTEN_PORT="8443" \
    -e CERT_MODE="selfsigned" \
    -e CRYPTO_POLICY="PQC" \
    quay.io/rhel-security/haproxy-pqc-base:latest

# --- Verify PQC + load balancing ---
for i in 1 2 3 4; do
    curl -sk https://localhost:8443/ > /dev/null
    echo "Request $i: $(podman logs haproxy-pqc 2>&1 | tail -1)"
done

echo | openssl s_client -connect localhost:8443 \
    -groups X25519MLKEM768 2>/dev/null | \
    grep "Server Temp Key"

# --- CLEANUP ---
podman rm -f haproxy-pqc backend1 backend2
```

---

## Script 4: SSH Bastion with PQC Key Exchange (3 minutes)

### Narration Outline

> "SSH remote access — but with ML-KEM key exchange instead of classical ECDH. The jump host that quantum computers can't eavesdrop on."

### Commands

```bash
# --- Pull ---
podman pull quay.io/rhel-security/ssh-pqc-base:latest

# --- Deploy SSH bastion ---
podman run -d --name ssh-pqc \
    -p 2222:22 \
    -e SSH_ALLOW_PASSWORD="yes" \
    quay.io/rhel-security/ssh-pqc-base:latest

# --- Show PQC key exchange ---
# [Narrate] "The key exchange negotiation shows ML-KEM."
ssh -v -p 2222 -o StrictHostKeyChecking=no \
    localhost exit 2>&1 | grep -i "kex"

# Expected: kex: mlkem768x25519-sha256
# [Narrate] "mlkem768x25519 — ML-KEM hybrid key exchange over SSH."

# --- CLEANUP ---
podman rm -f ssh-pqc
```

---

## Script 5: Squid Egress PQC Proxy (5 minutes)

### Narration Outline

> "What about outbound traffic? Squid egress proxy wraps your HTTPS connections to external services in a PQC tunnel. Protects data leaving your network."

### Commands

```bash
# --- Pull ---
podman pull quay.io/rhel-security/squid-egress-pqc:latest

# --- Deploy egress proxy ---
podman run -d --name squid-pqc \
    -p 3128:3128 \
    -e CRYPTO_POLICY="PQC" \
    quay.io/rhel-security/squid-egress-pqc:latest

# --- Route traffic through proxy ---
# [Narrate] "Outbound HTTPS now goes through PQC tunnel."
curl -x http://localhost:3128 -k https://example.com | head -5

# --- Show proxy logs ---
podman logs squid-pqc | grep CONNECT

# --- CLEANUP ---
podman rm -f squid-pqc
```

---

## Script 6: Full Trust Chain — IdM-Integrated PQC (10 minutes)

**Prerequisites:** IdM server, RHCS CA with ML-DSA, Arbiter Hub

### Narration Outline

> "This is the full picture: identity from IdM, PQC certificates from RHCS, sealed bootc images, and TPM attestation via Arbiter Hub. Every layer of the connection is quantum-safe and verified."

### Commands

```bash
# --- SCENE 1: Show the trust infrastructure (60s) ---
# [Narrate] "First, let's verify our trust infrastructure."
ipa server-show idm.lab.example.com
# Show: CA server, DNS, KRA roles

pki ca-cert-request-profile-show caServerCert | grep -i algo
# Expected: ML-DSA-87

arbiter-ctl status
# Expected: Verifier RUNNING, nodes trusted

# --- SCENE 2: Build sealed image (120s) ---
# [Narrate] "We build a sealed bootc image — tamper-evident, with UKI and fs-verity."
./generate-keys.sh --output /etc/pqc-keys/

podman build -f sealed/Containerfile.stunnel \
    --build-arg SECUREBOOT_KEY=/etc/pqc-keys/db.key \
    -t sealed-stunnel-pqc:latest .

# [Narrate] "composefs + fs-verity means any file modification is detected at read time."

# --- SCENE 3: Deploy and attest (90s) ---
# [Narrate] "Deploy to bare metal, then attest via Arbiter Hub."
bootc install to-disk /dev/sda \
    --source localhost/sealed-stunnel-pqc:latest

# After reboot:
arbiter-ctl attest node-a.lab.example.com
# Expected: TRUSTED

# --- SCENE 4: Enroll in IdM and get PQC cert (90s) ---
ipa-client-install --domain=lab.example.com \
    --server=idm.lab.example.com --mkhomedir

ipa-getcert request \
    -K host/node-a.lab.example.com \
    -f /etc/pki/tls/certs/pqc-proxy.pem \
    -k /etc/pki/tls/private/pqc-proxy.key

# [Narrate] "Certmonger auto-renews this certificate. Zero manual rotation."
openssl x509 -in /etc/pki/tls/certs/pqc-proxy.pem \
    -text -noout | grep -E "(Algorithm|Subject|Issuer)"
# Expected: ML-DSA-87

# --- SCENE 5: Connect with full trust chain (60s) ---
systemctl start stunnel-pqc

echo | openssl s_client -connect node-a:8443 \
    -cert /etc/pki/tls/certs/pqc-proxy.pem \
    -key /etc/pki/tls/private/pqc-proxy.key \
    -groups X25519MLKEM768 2>/dev/null | \
    grep -E "(Temp Key|signing|Verify)"

# Expected:
#   Server Temp Key: X25519MLKEM768, 1217 bits
#   Peer signing digest: ML-DSA-87
#   Verify return code: 0 (ok)

# [Narrate] "ML-KEM for key exchange. ML-DSA for authentication.
# Both quantum-safe. Both automated. Both attested."
```

### Key Talking Points

1. Three pillars: Identity (IdM), Integrity (Arbiter/Keylime), Transit (PQC proxy)
2. ML-KEM protects the tunnel, ML-DSA authenticates the endpoints
3. Sealed bootc image = tamper-evident at the filesystem level
4. Certmonger auto-renews PQC certs — no manual rotation needed
5. Same base image as standalone — Path B adds trust layers on top

---

## Demo Flow Checklists

### Before Recording

- [ ] Clean terminal, dark theme, 16pt+ font
- [ ] Verify network connectivity to Quay.io
- [ ] Pre-pull images to avoid download wait time (or keep pulls for authenticity)
- [ ] Test all commands once before recording
- [ ] Clear podman containers: `podman rm -af`
- [ ] Set clean PS1 prompt

### After Recording

- [ ] Trim dead air at start/end
- [ ] Add title card: "PQC Reverse Proxy — [Pattern Name]"
- [ ] Add lower-third labels for key moments
- [ ] Verify no internal IPs or hostnames visible
- [ ] Export in 1080p minimum
