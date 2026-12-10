# PQC Reverse Proxy — Production Deployment Guide

**Classification:** RH Only  
**Date:** 2026-12-10  
**Scope:** Production-grade deployment of PQC reverse proxy patterns (nginx, HAProxy, stunnel) on RHEL 10.2+ bootc for protecting legacy RHEL 6/7/8 backends  
**Audience:** Infrastructure architects, security engineers, platform teams deploying PQC proxy at scale

> This guide assumes familiarity with the PoC patterns documented in HOW-TO.md. It covers the gap between "working PoC" and "production-ready deployment that meets compliance requirements."

---

## 1. Prerequisites

### 1.1 Host Platform

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| Base OS | RHEL 10.2 bootc | RHEL 10.3 bootc (when available) |
| OpenSSL | 3.5.0 | 3.5.9+ (latest security patches) |
| Crypto policy | DEFAULT (PQC enabled by default on 10.2+) | DEFAULT — verify with `update-crypto-policies --show` |
| Subscription | RHEL + bootc entitlement | RHEL for Edge or RHEL AI if applicable |
| Hardware | 2 vCPU, 2 GB RAM per proxy | 4 vCPU, 4 GB RAM for high-traffic deployments |
| TPM | Optional | TPM 2.0 for key protection (see §2.4) |

### 1.2 Verify PQC Readiness

```bash
# Confirm OpenSSL version
openssl version
# 3.5.0 or later

# Confirm ML-KEM availability
openssl list -kem-algorithms | grep MLKEM
# X25519MLKEM768, SecP256r1MLKEM768 must appear

# Confirm crypto policy
update-crypto-policies --show
# DEFAULT (on RHEL 10.2+, PQC is included)

# For RHEL 9.8 hosts only:
update-crypto-policies --set DEFAULT:PQ
systemctl restart nginx haproxy  # or whichever proxy
```

### 1.3 Registry Access

```bash
# RHEL bootc base images
podman login registry.redhat.io

# Your organization's image registry (examples)
podman login quay.io
podman login registry.example.com
```

---

## 2. Certificate Management

### 2.1 CA-Signed Certificates (Standard)

Replace PoC self-signed certs with certificates issued by your enterprise PKI or RHCS.

```bash
# Generate ECDSA P-256 key pair
openssl ecparam -genkey -name prime256v1 -noout -out /etc/pki/tls/private/proxy.key
chmod 0400 /etc/pki/tls/private/proxy.key

# Generate CSR with production SANs
openssl req -new -key /etc/pki/tls/private/proxy.key \
    -out /tmp/proxy.csr \
    -subj "/O=Example Corp/CN=pqc-proxy.example.com" \
    -addext "subjectAltName=DNS:pqc-proxy.example.com,DNS:pqc-proxy-2.example.com,IP:10.10.1.50"

# Submit CSR to CA, receive proxy.crt and ca-chain.crt
# Place signed cert:
cp proxy.crt /etc/pki/tls/certs/proxy.crt
cp ca-chain.crt /etc/pki/tls/certs/ca-chain.crt

# For HAProxy: combine cert + key + chain into single PEM
cat /etc/pki/tls/certs/proxy.crt \
    /etc/pki/tls/certs/ca-chain.crt \
    /etc/pki/tls/private/proxy.key \
    > /etc/haproxy/certs/proxy.pem
chmod 0400 /etc/haproxy/certs/proxy.pem
```

### 2.2 ML-DSA Post-Quantum Certificate Chains (RHCS)

RHCS ships ML-DSA signing support today. Full PQ certificate chains eliminate classical signature algorithms from the trust path.

```bash
# Generate ML-DSA-65 key pair (FIPS 204)
openssl genpkey -algorithm ML-DSA-65 -out /etc/pki/tls/private/proxy-pq.key
chmod 0400 /etc/pki/tls/private/proxy-pq.key

# Generate CSR signed with ML-DSA
openssl req -new -key /etc/pki/tls/private/proxy-pq.key \
    -out /tmp/proxy-pq.csr \
    -subj "/O=Example Corp/CN=pqc-proxy.example.com" \
    -addext "subjectAltName=DNS:pqc-proxy.example.com"

# Submit to RHCS CA configured with ML-DSA-65 signing profile
# The CA signs with its own ML-DSA key → full PQ chain
```

**Compatibility note:** ML-DSA certs require clients that verify PQ signatures. Use classical ECDSA certs for general-purpose deployments; ML-DSA for environments where both endpoints support PQ signature verification. Dual-stack (classical cert + PQ cert) is an option for phased rollout.

### 2.3 Certmonger Automated Rotation

```bash
# Install certmonger
dnf install -y certmonger

# Request a certificate from your IPA or RHCS CA
# with 90-day lifetime and auto-renewal
ipa-getcert request \
    -f /etc/pki/tls/certs/proxy.crt \
    -k /etc/pki/tls/private/proxy.key \
    -N "CN=pqc-proxy.example.com" \
    -D pqc-proxy.example.com \
    -C "/usr/local/bin/proxy-cert-reload.sh"

# Check certificate tracking status
ipa-getcert list
```

Create the reload hook at `/usr/local/bin/proxy-cert-reload.sh`:

```bash
#!/bin/bash
# Post-renewal hook: reload the proxy without downtime

# For HAProxy: rebuild combined PEM
cat /etc/pki/tls/certs/proxy.crt /etc/pki/tls/private/proxy.key \
    > /etc/haproxy/certs/proxy.pem
chmod 0400 /etc/haproxy/certs/proxy.pem

# Reload the active proxy
systemctl reload nginx 2>/dev/null || true
systemctl reload haproxy 2>/dev/null || true
systemctl restart stunnel 2>/dev/null || true

logger -t proxy-cert-reload "PQC proxy certificate rotated successfully"
```

```bash
chmod 0755 /usr/local/bin/proxy-cert-reload.sh
```

### 2.4 TPM-Backed Key Storage

For high-security deployments, store the proxy private key in a TPM 2.0 module.

```bash
# Install TPM PKCS#11 provider
dnf install -y tpm2-pkcs11 tpm2-tools

# Create a TPM-backed key
tpm2_createprimary -C e -g sha256 -G ecc256 -c primary.ctx
tpm2_create -C primary.ctx -g sha256 -G ecc256 \
    -u proxy.pub -r proxy.priv
tpm2_load -C primary.ctx -u proxy.pub -r proxy.priv -c proxy.ctx

# nginx config references the PKCS#11 URI
# ssl_certificate_key "engine:pkcs11:pkcs11:...";
```

### 2.5 OCSP Stapling

**nginx:**
```nginx
ssl_stapling on;
ssl_stapling_verify on;
ssl_trusted_certificate /etc/pki/tls/certs/ca-chain.crt;
resolver 10.10.1.2 valid=300s;
resolver_timeout 5s;
```

**HAProxy:**
```
bind *:443 ssl crt /etc/haproxy/certs/proxy.pem ... crt-ignore-err all
# HAProxy performs OCSP queries via the 'ocsp-update' runtime API
# or embed stapled response:
# haproxy -x /var/run/haproxy.sock "set ssl ocsp-response $(base64 -w0 ocsp.der)"
```

---

## 3. Image Build Pipeline

### 3.1 Production Containerfile (nginx example)

```dockerfile
FROM registry.redhat.io/rhel10/rhel-bootc:10.2

# Install proxy
RUN dnf install -y nginx && dnf clean all

# Production config (see §6 for hardened config)
COPY nginx-production.conf /etc/nginx/nginx.conf

# Custom error pages (no internal topology disclosure)
COPY error-pages/ /usr/share/nginx/html/errors/

# Certificate placeholders — real certs injected by certmonger at runtime
# or baked in at build time for immutable deployments
COPY certs/proxy.crt /etc/pki/tls/certs/proxy.crt
COPY certs/proxy.key /etc/pki/tls/private/proxy.key
RUN chmod 0644 /etc/pki/tls/certs/proxy.crt && \
    chmod 0400 /etc/pki/tls/private/proxy.key

# Harden: non-root nginx worker, PQC policy
RUN update-crypto-policies --set DEFAULT:PQ 2>/dev/null || true
RUN systemctl enable nginx

# Drop to non-root for the worker processes (master runs as root for port 443)
RUN sed -i 's/^user nginx;/user nginx;/' /etc/nginx/nginx.conf

EXPOSE 443
```

### 3.2 Build and Push

```bash
# Build the OCI image
podman build -t registry.example.com/security/pqc-nginx:v1.0.0 \
    -f nginx-pqc/Containerfile.bootc .

# Tag with digest for immutable references
podman push registry.example.com/security/pqc-nginx:v1.0.0
DIGEST=$(podman inspect --format='{{.Digest}}' \
    registry.example.com/security/pqc-nginx:v1.0.0)
echo "Pinned: registry.example.com/security/pqc-nginx@${DIGEST}"
```

### 3.3 Image Signing with Cosign/Sigstore

```bash
# Install cosign
dnf install -y cosign

# Generate a signing key (or use a KMS-backed key)
cosign generate-key-pair

# Sign the image
cosign sign --key cosign.key registry.example.com/security/pqc-nginx@${DIGEST}

# Verify before deployment
cosign verify --key cosign.pub registry.example.com/security/pqc-nginx@${DIGEST}
```

For Kubernetes/OpenShift deployments, configure an admission controller to enforce image signature verification:

```yaml
# CosignVerifyImages ClusterPolicy (Kyverno example)
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-pqc-proxy-images
spec:
  rules:
  - name: verify-cosign-signature
    match:
      resources:
        namespaces: ["pqc-proxy"]
    verifyImages:
    - imageReferences: ["registry.example.com/security/pqc-*"]
      attestors:
      - entries:
        - keys:
            publicKeys: |-
              -----BEGIN PUBLIC KEY-----
              ...
              -----END PUBLIC KEY-----
```

### 3.4 Create Deployable Disk Image

```bash
# QCOW2 for KVM/libvirt
sudo bootc-image-builder \
    --type qcow2 \
    --local registry.example.com/security/pqc-nginx:v1.0.0 \
    --output ./output/

# ISO for bare metal
sudo bootc-image-builder \
    --type iso \
    --local registry.example.com/security/pqc-nginx:v1.0.0 \
    --output ./output/

# AMI for AWS
sudo bootc-image-builder \
    --type ami \
    --local registry.example.com/security/pqc-nginx:v1.0.0 \
    --output ./output/
```

### 3.5 Automated CVE Rebuild Pipeline

```bash
#!/bin/bash
# cve-rebuild.sh — run nightly or on CVE advisory trigger
set -euo pipefail

IMAGE="registry.example.com/security/pqc-nginx"
TAG="v1.0.0"

# Check for OpenSSL CVEs
CVE_CHECK=$(dnf updateinfo list --security 2>/dev/null | grep -c openssl || true)
PROXY_CHECK=$(dnf updateinfo list --security 2>/dev/null | grep -c nginx || true)

if [[ "$CVE_CHECK" -gt 0 || "$PROXY_CHECK" -gt 0 ]]; then
    echo "Security updates available — rebuilding image"
    podman build --no-cache \
        -t "${IMAGE}:${TAG}" \
        -f nginx-pqc/Containerfile.bootc .
    podman push "${IMAGE}:${TAG}"
    cosign sign --key cosign.key "${IMAGE}:${TAG}"
    echo "Rebuilt and signed. Hosts will pick up on next 'bootc upgrade'."
else
    echo "No security updates — skipping rebuild"
fi
```

---

## 4. Network Architecture

### 4.1 Reference Architecture

```
                    DMZ / Edge VLAN                    App VLAN
                    (VLAN 100)                         (VLAN 200)
                    ┌─────────────────────┐
  Internet ────────▸│ Firewall (nftables)  │
                    │ Allow: 443/tcp IN    │
                    │ Deny: all else       │
                    └────────┬────────────┘
                             │
                    ┌────────▼────────────┐            ┌──────────────────┐
                    │  PQC Reverse Proxy   │            │  Legacy Backend   │
                    │  (RHEL 10.2 bootc)   │────────────│  (RHEL 6/7/8)    │
                    │  10.10.100.50        │  VLAN 200  │  10.10.200.10    │
                    │  Port 443            │  Port 8080 │                  │
                    └─────────────────────┘            └──────────────────┘
                             │
                    ┌────────▼────────────┐
                    │  Management VLAN     │
                    │  (VLAN 300)          │
                    │  Bastion: 10.10.300.5│
                    └─────────────────────┘
```

### 4.2 Firewall Rules (nftables)

On the PQC proxy host:

```nft
#!/usr/sbin/nft -f

flush ruleset

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;

        # Loopback
        iif "lo" accept

        # Established/related
        ct state established,related accept

        # TLS from external clients (VLAN 100 / any)
        tcp dport 443 accept

        # SSH from management VLAN only
        ip saddr 10.10.300.0/24 tcp dport 22 accept

        # ICMP for diagnostics
        icmp type { echo-request, echo-reply } accept

        # Drop everything else
        counter drop
    }

    chain output {
        type filter hook output priority 0; policy accept;

        # Allow proxy→backend on app VLAN
        ip daddr 10.10.200.0/24 tcp dport 8080 accept

        # Allow DNS, NTP, OCSP, registry
        tcp dport { 53, 443 } accept
        udp dport { 53, 123 } accept

        # Allow certmonger / IPA
        ip daddr 10.10.300.0/24 tcp dport { 80, 443, 8080 } accept
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }
}
```

### 4.3 Proxy-to-Backend mTLS

Classical TLS on the internal segment protects against lateral movement attackers.

**nginx — backend with mTLS:**
```nginx
location / {
    proxy_pass https://legacy-app.internal:8443;
    proxy_ssl_certificate     /etc/pki/tls/certs/proxy-client.crt;
    proxy_ssl_certificate_key /etc/pki/tls/private/proxy-client.key;
    proxy_ssl_trusted_certificate /etc/pki/tls/certs/internal-ca.crt;
    proxy_ssl_verify on;
    proxy_ssl_verify_depth 2;
    proxy_ssl_protocols TLSv1.2 TLSv1.3;
}
```

**HAProxy — backend mTLS:**
```
backend legacy_servers
    server app1 legacy-app.internal:8443 ssl verify required \
        ca-file /etc/haproxy/certs/internal-ca.crt \
        crt /etc/haproxy/certs/proxy-client.pem \
        check inter 5s fall 3 rise 2
```

**stunnel — backend TLS:**
```ini
[pqc-proxy]
accept = 443
connect = legacy-app.internal:8443
; Client-side TLS to backend
client = no
; Backend verification
verifyChain = yes
CAfile = /etc/stunnel/certs/internal-ca.crt
```

### 4.4 IPsec Tunnel (Alternative to mTLS)

For backends that cannot terminate TLS (e.g., legacy LDAP on RHEL 6):

```bash
# On proxy host — install and configure Libreswan
dnf install -y libreswan
ipsec initnss

# /etc/ipsec.d/proxy-to-backend.conf
conn proxy-to-backend
    left=10.10.100.50
    leftid=@pqc-proxy
    right=10.10.200.10
    rightid=@legacy-backend
    authby=rsasig
    auto=start
    type=transport
    phase2=esp
    ike=aes256-sha2_256-modp2048
    esp=aes256-sha2_256

systemctl enable --now ipsec
```

---

## 5. Container Hardening

### 5.1 Non-Root User

**nginx Containerfile:**
```dockerfile
# nginx worker runs as 'nginx' user; master stays root for port 443 binding
RUN sed -i 's/^user.*;/user nginx;/' /etc/nginx/nginx.conf
```

**HAProxy Containerfile:**
```dockerfile
# HAProxy drops privileges after bind by default
# Explicit in config:
# global
#     user haproxy
#     group haproxy
```

**stunnel Containerfile:**
```dockerfile
# stunnel drops privileges to 'stunnel' user
# In stunnel.conf:
# setuid = stunnel
# setgid = stunnel
```

### 5.2 Dropped Capabilities and Read-Only Filesystem

For container-based (non-bootc) deployments:

```bash
podman run -d --name pqc-nginx \
    --network pqc-net \
    -p 443:443 \
    --cap-drop=ALL \
    --cap-add=NET_BIND_SERVICE \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=64m \
    --tmpfs /var/cache/nginx:rw,noexec,nosuid,size=128m \
    --tmpfs /var/run:rw,noexec,nosuid,size=16m \
    --security-opt=no-new-privileges:true \
    -v /etc/pki/tls:/etc/pki/tls:ro \
    pqc-nginx:latest
```

For HAProxy:
```bash
podman run -d --name pqc-haproxy \
    --network pqc-net \
    -p 443:8443 \
    --cap-drop=ALL \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=64m \
    --tmpfs /var/run:rw,noexec,nosuid,size=16m \
    --security-opt=no-new-privileges:true \
    -v /etc/haproxy/certs:/etc/haproxy/certs:ro \
    pqc-haproxy:latest
```

### 5.3 SELinux Policy

On bootc/RHEL hosts with SELinux enforcing:

```bash
# Verify SELinux is enforcing
getenforce
# Enforcing

# Containers run with container_t context by default
# Verify:
ps -eZ | grep -E 'nginx|haproxy|stunnel' | grep container_t

# If a custom policy module is needed (e.g., for stunnel socket binding):
# audit2allow -a -M pqc-stunnel
# semodule -i pqc-stunnel.pp
```

For bootc images where the proxy runs as a systemd service (not in a container):

```bash
# nginx already has an SELinux policy (httpd_t)
# Verify ports are labeled
semanage port -l | grep http_port_t
# 443 should be listed

# For custom ports:
semanage port -a -t http_port_t -p tcp 8443
```

### 5.4 Seccomp Profile

```json
{
    "defaultAction": "SCMP_ACT_ERRNO",
    "architectures": ["SCMP_ARCH_X86_64"],
    "syscalls": [
        {
            "names": [
                "accept4", "bind", "close", "connect", "epoll_create1",
                "epoll_ctl", "epoll_wait", "fcntl", "fstat", "futex",
                "getpid", "getuid", "listen", "mmap", "mprotect",
                "munmap", "openat", "read", "recvfrom", "sendto",
                "setsockopt", "socket", "write", "writev", "brk",
                "clock_gettime", "exit_group", "getrandom", "ioctl",
                "nanosleep", "newfstatat", "pread64", "pwrite64",
                "rt_sigaction", "rt_sigprocmask", "rt_sigreturn",
                "sched_yield", "set_robust_list", "setuid", "setgid",
                "statx", "uname"
            ],
            "action": "SCMP_ACT_ALLOW"
        }
    ]
}
```

```bash
podman run --security-opt seccomp=/etc/pqc-proxy/seccomp.json ...
```

---

## 6. Proxy Configuration Hardening

### 6.1 nginx — Production Config

```nginx
user nginx;
worker_processes auto;
error_log /var/log/nginx/error.log warn;
pid /run/nginx.pid;

events {
    worker_connections 1024;
    multi_accept on;
    use epoll;
}

http {
    # --- Logging (sanitized — no query strings, no internal IPs in errors) ---
    log_format production '$remote_addr - $remote_user [$time_local] '
                         '"$request_method $uri" $status $body_bytes_sent '
                         '"$http_referer" "$ssl_protocol" "$ssl_cipher" '
                         'group="$ssl_curves" rt=$request_time';
    access_log /var/log/nginx/access.log production;

    # --- Timeouts ---
    client_body_timeout 10s;
    client_header_timeout 10s;
    keepalive_timeout 65s;
    send_timeout 10s;
    proxy_connect_timeout 5s;
    proxy_read_timeout 30s;
    proxy_send_timeout 30s;

    # --- Rate limiting ---
    limit_req_zone $binary_remote_addr zone=tls_handshake:10m rate=30r/s;
    limit_conn_zone $binary_remote_addr zone=per_ip:10m;

    # --- Security headers ---
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header X-XSS-Protection "1; mode=block" always;

    # --- Suppress server identification ---
    server_tokens off;

    server {
        listen 443 ssl;
        server_name pqc-proxy.example.com;

        # --- TLS ---
        ssl_certificate     /etc/pki/tls/certs/proxy.crt;
        ssl_certificate_key /etc/pki/tls/private/proxy.key;
        ssl_trusted_certificate /etc/pki/tls/certs/ca-chain.crt;

        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
        ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
        ssl_prefer_server_ciphers off;

        # --- Session management (disable tickets for forward secrecy) ---
        ssl_session_tickets off;
        ssl_session_timeout 1d;
        ssl_session_cache shared:PQC:10m;

        # --- OCSP stapling ---
        ssl_stapling on;
        ssl_stapling_verify on;
        resolver 10.10.1.2 valid=300s;
        resolver_timeout 5s;

        # --- Rate limiting ---
        limit_req zone=tls_handshake burst=50 nodelay;
        limit_conn per_ip 100;

        # --- Custom error pages (no topology disclosure) ---
        error_page 502 503 504 /50x.html;
        location = /50x.html {
            root /usr/share/nginx/html/errors;
            internal;
        }

        # --- Proxy to backend ---
        location / {
            proxy_pass http://legacy-app.internal:8080;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_set_header X-PQC-Proxy "nginx";

            # Hide backend error details
            proxy_intercept_errors on;
        }

        # --- Block sensitive paths ---
        location ~ /\. { deny all; }
        location = /server-status { deny all; }
    }
}
```

### 6.2 HAProxy — Production Config

```
global
    log stdout format raw local0 info
    maxconn 4096
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
    ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets
    # Drop privileges after binding
    user haproxy
    group haproxy
    # Security
    hard-stop-after 30s
    # Stats socket for management (localhost only)
    stats socket /var/run/haproxy.sock mode 0600 level admin

defaults
    log     global
    mode    http
    option  httplog
    option  dontlognull
    option  http-server-close
    option  forwardfor except 127.0.0.0/8

    timeout connect 5s
    timeout client  30s
    timeout server  30s
    timeout http-request 10s
    timeout http-keep-alive 60s
    timeout queue 30s

    # Custom error responses (no topology disclosure)
    errorfile 502 /etc/haproxy/errors/502.http
    errorfile 503 /etc/haproxy/errors/503.http
    errorfile 504 /etc/haproxy/errors/504.http

frontend pqc_https
    bind *:443 ssl crt /etc/haproxy/certs/proxy.pem \
        curves X25519MLKEM768:X25519:secp256r1 \
        alpn h2,http/1.1

    # HSTS
    http-response set-header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
    http-response set-header X-Content-Type-Options "nosniff"
    http-response set-header X-Frame-Options "DENY"

    # Rate limiting via stick tables
    stick-table type ip size 100k expire 30s store http_req_rate(10s),conn_cur
    http-request track-sc0 src
    # Deny if >100 requests in 10s from same IP
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
    # Deny if >50 concurrent connections from same IP
    http-request deny deny_status 429 if { sc_conn_cur(0) gt 50 }

    # Suppress server identification
    http-response del-header Server

    default_backend legacy_servers

backend legacy_servers
    option httpchk GET /healthz HTTP/1.1
    http-check send hdr Host backend.internal

    server app1 legacy-app-1.internal:8080 check inter 5s fall 3 rise 2
    server app2 legacy-app-2.internal:8080 check inter 5s fall 3 rise 2 backup
```

### 6.3 stunnel — Production Config

```ini
; Global settings
foreground = yes
debug = warning
output = /var/log/stunnel/stunnel.log
syslog = no

; Drop privileges
setuid = stunnel
setgid = stunnel

; PID file
pid = /var/run/stunnel/stunnel.pid

; TLS settings
fips = no
options = NO_SSLv2
options = NO_SSLv3
sslVersion = TLSv1.3
ciphers = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256

; Disable session caching for forward secrecy
sessionCacheSize = 0

[pqc-https]
accept = 443
connect = legacy-app.internal:8080
cert = /etc/stunnel/certs/proxy.crt
key = /etc/stunnel/certs/proxy.key
CAfile = /etc/stunnel/certs/ca-chain.crt
curves = X25519MLKEM768:X25519:prime256v1

; Connection limits
maxconn = 1024

; Timeouts
TIMEOUTconnect = 5
TIMEOUTclose = 5
TIMEOUTidle = 300

[pqc-ldaps]
; Example: PQC-wrap legacy LDAP
accept = 636
connect = legacy-ldap.internal:389
cert = /etc/stunnel/certs/proxy.crt
key = /etc/stunnel/certs/proxy.key
curves = X25519MLKEM768:X25519:prime256v1
```

---

## 7. Monitoring & Observability

### 7.1 rsyslog → SIEM Integration

```bash
# /etc/rsyslog.d/50-pqc-proxy.conf
module(load="imfile")

# nginx access log
input(type="imfile"
      File="/var/log/nginx/access.log"
      Tag="pqc-nginx-access"
      Severity="info"
      Facility="local6"
      PersistStateInterval="200")

# nginx error log
input(type="imfile"
      File="/var/log/nginx/error.log"
      Tag="pqc-nginx-error"
      Severity="warning"
      Facility="local6")

# Forward to SIEM
*.* action(type="omfwd"
           target="siem.example.com"
           port="514"
           protocol="tcp"
           template="RSYSLOG_SyslogProtocol23Format")
```

### 7.2 Prometheus Metrics

**nginx** — install the stub status module and expose metrics:
```nginx
server {
    listen 127.0.0.1:9113;
    location /metrics {
        stub_status on;
        allow 127.0.0.1;
        deny all;
    }
}
```

Use `nginx-prometheus-exporter` to scrape and expose in Prometheus format.

**HAProxy** — built-in Prometheus endpoint:
```
frontend stats
    bind 127.0.0.1:8405
    http-request use-service prometheus-exporter if { path /metrics }
    stats enable
    stats uri /stats
    stats auth admin:CHANGEME
    stats refresh 10s
```

### 7.3 Certificate Expiry Alerting

```bash
#!/bin/bash
# /usr/local/bin/check-cert-expiry.sh — run via cron daily
CERT="/etc/pki/tls/certs/proxy.crt"
WARN_DAYS=30

EXPIRY=$(openssl x509 -enddate -noout -in "$CERT" | cut -d= -f2)
EXPIRY_EPOCH=$(date -d "$EXPIRY" +%s)
NOW_EPOCH=$(date +%s)
DAYS_LEFT=$(( (EXPIRY_EPOCH - NOW_EPOCH) / 86400 ))

if [[ $DAYS_LEFT -le 7 ]]; then
    logger -p local0.crit -t cert-expiry \
        "CRITICAL: PQC proxy cert expires in ${DAYS_LEFT} days"
elif [[ $DAYS_LEFT -le 14 ]]; then
    logger -p local0.err -t cert-expiry \
        "WARNING: PQC proxy cert expires in ${DAYS_LEFT} days"
elif [[ $DAYS_LEFT -le $WARN_DAYS ]]; then
    logger -p local0.warning -t cert-expiry \
        "NOTICE: PQC proxy cert expires in ${DAYS_LEFT} days"
fi
```

```bash
# Cron entry
echo "0 6 * * * root /usr/local/bin/check-cert-expiry.sh" > /etc/cron.d/cert-expiry
```

### 7.4 TLS Handshake Failure Alerting

Monitor for spikes in TLS handshake failures (indicates attack or client incompatibility):

```bash
# nginx: count SSL handshake errors in the last hour
ERRORS=$(grep "SSL_do_handshake() failed" /var/log/nginx/error.log \
    | awk -v cutoff="$(date -d '1 hour ago' '+%Y/%m/%d %H:%M')" \
    '$1" "$2 >= cutoff' | wc -l)

if [[ $ERRORS -gt 100 ]]; then
    logger -p local0.err -t pqc-tls \
        "ALERT: ${ERRORS} TLS handshake failures in last hour"
fi
```

### 7.5 PQC Negotiation Verification (Scheduled)

```bash
#!/bin/bash
# /usr/local/bin/verify-pqc.sh — run hourly via cron
PROXY="pqc-proxy.example.com:443"

RESULT=$(echo | openssl s_client -connect "$PROXY" \
    -groups X25519MLKEM768 2>&1)

if echo "$RESULT" | grep -qiE "X25519MLKEM768"; then
    logger -t pqc-verify "PQC negotiation OK: X25519MLKEM768"
else
    logger -p local0.crit -t pqc-verify \
        "CRITICAL: PQC negotiation FAILED — proxy may have fallen back to classical"
fi
```

---

## 8. Operations

### 8.1 bootc Upgrade / Rollback

```bash
# Check current image and pending updates
bootc status

# Apply update (atomic — takes effect on next reboot)
bootc upgrade

# Reboot into updated image
systemctl reboot

# If the update breaks something — roll back
bootc rollback
systemctl reboot

# Pin the current deployment (prevent accidental upgrades)
bootc pin current
```

### 8.2 Incident Response — Proxy Compromise

If the PQC proxy is suspected compromised:

| Step | Action | Command |
|------|--------|---------|
| 1 | **Isolate** — remove from network or block ingress | `nft add rule inet filter input drop` |
| 2 | **Preserve evidence** — snapshot the host | `virsh snapshot-create-as pqc-proxy compromise-$(date +%s)` |
| 3 | **Revoke certificates** — mark proxy cert as revoked in CA | Submit to CA CRL / OCSP responder |
| 4 | **Rotate all secrets** — reissue proxy cert, backend credentials | `ipa-getcert resubmit -f /etc/pki/tls/certs/proxy.crt` |
| 5 | **Rebuild from known-good** — fresh bootc image, new certs | `bootc switch registry.example.com/security/pqc-nginx@sha256:known-good` |
| 6 | **Audit logs** — review SIEM for lateral movement indicators | Check all Boundary B traffic during compromise window |
| 7 | **Post-incident** — update threat model, test detection gaps | Update THREAT-ASSESSMENT.md |

### 8.3 Crypto Policy Audit Schedule

```bash
# Quarterly audit script — /usr/local/bin/crypto-audit.sh
echo "=== Crypto Policy Audit $(date) ==="

echo "Active policy:"
update-crypto-policies --show

echo ""
echo "Available KEM algorithms:"
openssl list -kem-algorithms | grep -i mlkem

echo ""
echo "Active proxy TLS config:"
openssl s_client -connect localhost:443 </dev/null 2>&1 \
    | grep -iE "Protocol|Cipher|group|Temp Key"

echo ""
echo "Certificate details:"
openssl x509 -in /etc/pki/tls/certs/proxy.crt -noout \
    -subject -issuer -dates -sigalg

echo ""
echo "FIPS mode:"
cat /proc/sys/crypto/fips_enabled
```

### 8.4 Penetration Testing Guidance

| Test Area | Tool | What to Verify |
|-----------|------|---------------|
| PQC negotiation | `openssl s_client -groups X25519MLKEM768` | Hybrid key exchange succeeds |
| Classical fallback | `openssl s_client -groups X25519` | Fallback works, PQC not enforced-only |
| TLS downgrade | `openssl s_client -tls1_2` | Connection refused (TLS 1.3 only) |
| Rate limiting | `ab -n 10000 -c 200 https://proxy/` | 429 responses after threshold |
| Error disclosure | `curl -k https://proxy/nonexistent` | No internal topology in error page |
| Header hardening | `curl -I https://proxy/` | HSTS, X-Frame-Options, no Server header |
| Certificate validation | `openssl s_client -verify_return_error` | Valid chain, correct SANs |
| Session resumption | `openssl s_client -reconnect` | No tickets if disabled; session cache works |

---

## 9. Compliance Evidence

This section maps specific deployment artifacts to compliance requirements. Reference the full threat analysis in [THREAT-ASSESSMENT.md](THREAT-ASSESSMENT.md) §8.

### 9.1 PCI DSS 4.0.1 — Implementation Evidence

| Requirement | Evidence | Artifact |
|-------------|----------|----------|
| 4.2.1 — Strong crypto in transit | X25519MLKEM768 hybrid TLS 1.3 | nginx/HAProxy config: `ssl_ecdh_curve`/`curves` directive |
| 4.2.1 — Valid, non-expired certificates | Certmonger auto-renewal, 90-day max | `ipa-getcert list` output, cert expiry alerting script |
| 2.2.7 — Encrypted admin access | SSH with strong key exchange | nftables rules: SSH from management VLAN only |
| 6.3.3 — Timely security patching | bootc atomic updates, CVE rebuild pipeline | `cve-rebuild.sh`, `bootc upgrade` logs |
| 10.2 — Audit trail | rsyslog → SIEM, structured access logs | `/etc/rsyslog.d/50-pqc-proxy.conf`, log format |
| 11.3 — Penetration testing | Quarterly pen-test against proxy | Test matrix in §8.4, test results archive |

### 9.2 NYDFS 500 (23 NYCRR 500) — Implementation Evidence

| Section | Evidence | Artifact |
|---------|----------|----------|
| §500.7 — Access privileges | Non-root containers, dropped capabilities, bastion-only SSH | Containerfile `USER` directive, podman `--cap-drop=ALL` |
| §500.12 — MFA | MFA on bastion host for proxy management | Bastion SSH config, PAM MFA module |
| §500.15 — Encryption in transit | PQC TLS on external boundary, mTLS on internal | Proxy config, internal CA cert chain |
| §500.16 — Incident response | Proxy compromise IR runbook | §8.2 of this document |

### 9.3 CNSA 2.0 — Timeline Alignment

| CNSA 2.0 Milestone | Date | This Deployment |
|---------------------|------|-----------------|
| ML-KEM preferred for web | 2025 | X25519MLKEM768 enabled today |
| ML-DSA for signing | 2025 | RHCS ML-DSA cert chains available |
| Traditional disallowed for key estab. | 2030 | Hybrid mode bridges; plan backend PQC upgrade |
| All quantum-vulnerable crypto replaced | 2033 | Proxy is transitional; backend migration required |

---

## 10. Scaling

### 10.1 Multiple Proxy Instances

Deploy multiple PQC proxy instances behind a load balancer for high availability and throughput.

```
                           ┌─── PQC Proxy 1 (10.10.100.51) ───┐
  Internet → LB (VIP:443) ─┤                                   ├── Backend Pool
                           └─── PQC Proxy 2 (10.10.100.52) ───┘
```

The load balancer itself must support TLS 1.3 passthrough or PQC termination:

**Option A — TLS passthrough (recommended):**
The LB passes encrypted traffic to the PQC proxy. The proxy terminates TLS.
```
# HAProxy LB config — TCP mode passthrough
frontend tls_passthrough
    bind *:443
    mode tcp
    default_backend pqc_proxies

backend pqc_proxies
    mode tcp
    balance roundrobin
    server proxy1 10.10.100.51:443 check
    server proxy2 10.10.100.52:443 check
```

**Option B — PQC on the LB:**
If the LB runs RHEL 10.2+ with OpenSSL 3.5+, it can terminate PQC TLS directly. Each backend proxy then receives plaintext or classical TLS.

### 10.2 Active-Passive HA

For simpler deployments, use keepalived with a floating VIP:

```bash
# /etc/keepalived/keepalived.conf on proxy-1 (MASTER)
vrrp_instance PQC_PROXY {
    state MASTER
    interface eth0
    virtual_router_id 51
    priority 100
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass changeme
    }
    virtual_ipaddress {
        10.10.100.50/24
    }
    track_script {
        chk_nginx
    }
}

vrrp_script chk_nginx {
    script "/usr/bin/curl -sfk https://localhost:443/healthz"
    interval 2
    weight -20
    fall 3
    rise 2
}
```

### 10.3 Geographic Distribution

For multi-site deployments:

| Approach | Use Case | PQC Consideration |
|----------|----------|-------------------|
| **DNS-based GSLB** | Active-active across regions | Each site runs its own PQC proxy with local certs |
| **Anycast** | Global edge presence | PQC proxy at each PoP; same image, region-specific certs |
| **CDN + origin proxy** | Web content acceleration | CDN handles PQC termination (if supported); proxy protects origin |

All proxy instances share the same bootc image from the registry. Regional differences (backend addresses, certificates) are injected via:
- butane/Ignition configs at first boot
- certmonger with per-host CSR generation
- Environment-specific config overlays mounted at runtime

---

## Appendix A: Quick Reference — PoC vs. Production

| Item | PoC Default | Production Requirement |
|------|-------------|----------------------|
| Certificates | Self-signed ECDSA | CA-signed via RHCS, 90-day rotation |
| Container user | root | Non-root (nginx/haproxy/stunnel user) |
| SELinux | Disabled (`--security-opt=label=disable`) | Enforcing |
| Capabilities | All | `--cap-drop=ALL --cap-add=NET_BIND_SERVICE` |
| Filesystem | Read-write | `--read-only` with tmpfs mounts |
| Session tickets | Default (enabled) | Disabled or rotated |
| HSTS | Not set | `max-age=63072000; includeSubDomains; preload` |
| Rate limiting | None | 30 req/s per IP, 100 concurrent max |
| Health checks | None | HTTP health check with circuit breaker |
| Logging | stdout | rsyslog → SIEM, structured format |
| Error pages | Default (topology leak) | Custom, no internal details |
| Backend connection | Plaintext HTTP | mTLS or IPsec |
| Image pinning | Tag (`:stable`, `:44`) | Digest (`@sha256:...`) |
| Image signing | None | Cosign/Sigstore with admission policy |
| Monitoring | Manual `openssl s_client` | Prometheus + cert expiry + PQC verification cron |
| Updates | Manual rebuild | CVE pipeline + `bootc upgrade` |

---

*This document should be reviewed when: (a) proxy software or OpenSSL receives a security advisory, (b) NIST publishes PQC FIPS validation updates, (c) backend systems are upgraded or migrated, (d) compliance framework requirements change, or (e) annually as part of the security review cycle.*

*See also: [THREAT-ASSESSMENT.md](THREAT-ASSESSMENT.md) for the full STRIDE analysis, [HOW-TO.md](HOW-TO.md) for PoC deployment steps, [ENMAAS-HANDOFF.md](ENMAAS-HANDOFF.md) for EnMaaS session context.*
