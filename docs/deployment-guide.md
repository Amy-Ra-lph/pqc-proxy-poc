# PQC Proxy Deployment Guide

Step-by-step guide for deploying PQC reverse proxy images in a customer environment. Covers pulling pre-built images, configuring for your site, sealing with your Secure Boot keys, and deploying to bare metal or VM.

## Deployment Model

```
┌──────────────────────────────────────────────────────────────────────┐
│  Tier 0: Base Image (unsigned)                                       │
│  ─ Pulled from registry (Quay/GHCR/Konflux)                        │
│  ─ Contains proxy software + PQC crypto policy + cert provisioning  │
│  ─ NOT bootable on Secure Boot systems                               │
├──────────────────────────────────────────────────────────────────────┤
│  Tier 1: Sealed Image (PoC keys)                                     │
│  ─ UKI signed with PoC test keys                                     │
│  ─ For lab evaluation only                                           │
├──────────────────────────────────────────────────────────────────────┤
│  Tier 2: Customer-Sealed Image (production keys)                     │
│  ─ Customer layers their CA cert + config                            │
│  ─ Sealed with customer's own Secure Boot keys                       │
│  ─ composefs + fs-verity + UKI → tamper-evident root filesystem      │
└──────────────────────────────────────────────────────────────────────┘
```

Production deployments use Tier 2. Tier 0 and 1 are for evaluation and lab testing.

---

## Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| RHEL host (build machine) | 10.2+ | For `bootc` and UKI tooling |
| podman | 5.x+ | With `--cap-add SYS_ADMIN` support |
| `systemd-ukify` | 257+ | Installed during seal step |
| `bootc` | 1.1+ | For `container lint`, `ukify`, `install` |
| Secure Boot signing keys | PKCS#8 / PEM | Your organization's `db.key` + `db.crt` |
| Target hardware/VM | UEFI + Secure Boot | Keys enrolled in firmware or via `MokManager` |

---

## Step 1: Choose Your Proxy Pattern

| Pattern | Image | Use Case |
|---------|-------|----------|
| **stunnel** | `stunnel-pqc-base` | Any TCP protocol (LDAP, database, custom) |
| **nginx** | `nginx-pqc-base` | HTTP/HTTPS, REST APIs, web applications |
| **haproxy** | `haproxy-pqc-base` | Mixed HTTP + TCP, load balancing, LDAPS |
| **SSH bastion** | `ssh-pqc-base` | Shell access, SCP, SFTP to legacy hosts |
| **squid egress** | `squid-egress-pqc` | Outbound HTTPS from legacy systems (MITM re-encryption) |

Ingress patterns (stunnel/nginx/haproxy/SSH) protect traffic **into** legacy backends.
The egress pattern (squid) protects traffic **out from** legacy systems to the internet.

---

## Step 2: Pull the Base Image

```bash
# From Quay (public)
IMAGE_TYPE=stunnel   # or: nginx, haproxy, ssh, squid-egress
podman pull quay.io/rhel-security/${IMAGE_TYPE}-pqc-base:latest

# Or from GHCR
podman pull ghcr.io/amy-ra-lph/pqc-proxy-poc/${IMAGE_TYPE}-pqc-base:latest
```

For squid egress:
```bash
podman pull quay.io/rhel-security/squid-egress-pqc:latest
```

---

## Step 3: Configure for Your Environment

### 3a. Ingress Proxies (stunnel / nginx / haproxy / SSH)

Create a `Containerfile.customer` that layers your site-specific config onto the base:

```dockerfile
ARG IMAGE_TYPE=stunnel
FROM quay.io/rhel-security/${IMAGE_TYPE}-pqc-base:latest

# --- Certificate Configuration ---

# Option A: IPA/IdM-managed certificates (recommended)
# The base image includes certmonger + ipa-client. On first boot,
# the first-boot-certs.service auto-detects IPA enrollment and
# requests a certificate from the IPA CA via certmonger.
# No additional config needed — just IPA-enroll the host before
# or after bootc install.

# Option B: Bring your own certificate
# COPY your-cert.pem /var/lib/certs/${IMAGE_TYPE}/cert.pem
# COPY your-key.pem  /var/lib/certs/${IMAGE_TYPE}/key.pem
# For haproxy, also create combined.pem:
# RUN cat /var/lib/certs/haproxy/cert.pem /var/lib/certs/haproxy/key.pem \
#     > /var/lib/certs/haproxy/combined.pem && chmod 600 /var/lib/certs/haproxy/combined.pem

# Option C: Self-signed (dev/test only)
# No config needed — first-boot-certs.service generates a self-signed
# cert if IPA is not detected.

# --- IPA CA Trust (if using IPA) ---
# COPY your-ipa-ca.pem /etc/pki/ca-trust/source/anchors/ipa-ca.pem
# RUN update-ca-trust

# --- Proxy Configuration ---
# Override the default proxy config if needed.
# Default configs are in /etc/{stunnel,nginx,haproxy}/ or /etc/ssh/
# COPY my-nginx.conf /etc/nginx/nginx.conf

# --- Backend Target ---
# Default configs connect to `pqc-backend:8080`.
# Change the backend address in your proxy config to point to
# your actual legacy system (e.g., rhel7-app.example.com:443).

# --- Crypto Policy ---
# Default: DEFAULT:PQ (hybrid — X25519MLKEM768 preferred, classical fallback)
# For PQC-only (CNSA 2.0 strict):
# RUN update-crypto-policies --set DEFAULT:PQ-ONLY 2>/dev/null || true

RUN bootc container lint --fatal-warnings
```

**Configuration variables in `/etc/pqc-sealed/image-type.env`:**

| Variable | Default | Description |
|----------|---------|-------------|
| `IMAGE_TYPE` | Set at build time | Proxy type: `stunnel`, `nginx`, `haproxy`, `ssh` |

**Certificate provisioning modes (first-boot-certs.service):**

| Mode | Trigger | What Happens |
|------|---------|--------------|
| **auto** (default) | Service starts on first boot | Detects IPA enrollment → requests cert from CA; otherwise generates self-signed |
| **idm** | `--mode idm` | Requires IPA enrollment; requests cert via certmonger with auto-renewal |
| **selfsigned** | `--mode selfsigned` | Generates EC P-256 self-signed cert, 825-day validity |

The mode is set in `/etc/systemd/system/first-boot-certs.service`. Override by dropping a file in `/etc/systemd/system/first-boot-certs.service.d/`:

```ini
# /etc/systemd/system/first-boot-certs.service.d/override.conf
[Service]
ExecStart=
ExecStart=/usr/local/bin/provision-certs.sh --mode idm --type ${IMAGE_TYPE} --fqdn proxy.example.com
```

### 3b. Egress Proxy (squid ssl-bump)

The squid egress proxy intercepts outbound HTTPS from legacy systems and re-encrypts with PQC TLS 1.3.

```dockerfile
FROM quay.io/rhel-security/squid-egress-pqc:latest

# Replace the PoC interception CA with your organization's CA
COPY your-intercept-ca-cert.pem /etc/squid/ssl_cert/ca-cert.pem
COPY your-intercept-ca-key.pem  /etc/squid/ssl_cert/ca-key.pem
RUN cat /etc/squid/ssl_cert/ca-cert.pem /etc/squid/ssl_cert/ca-key.pem \
    > /etc/squid/ssl_cert/ca-combined.pem && \
    chmod 600 /etc/squid/ssl_cert/ca-key.pem /etc/squid/ssl_cert/ca-combined.pem

# Re-initialize the SSL certificate database
RUN rm -rf /var/spool/squid/ssl_db && \
    /usr/lib64/squid/security_file_certgen -c -s /var/spool/squid/ssl_db -M 64MB && \
    chown -R squid:squid /var/spool/squid/ssl_db

# Optional: customize squid.conf
# COPY my-squid.conf /etc/squid/squid.conf
```

**Legacy client setup required:**
1. Install the interception CA certificate on each legacy RHEL system:
   ```bash
   cp your-intercept-ca-cert.pem /etc/pki/ca-trust/source/anchors/
   update-ca-trust
   ```
2. Configure proxy settings:
   ```bash
   # System-wide
   echo 'export https_proxy=http://squid-proxy.example.com:3128' >> /etc/profile.d/proxy.sh

   # Or per-application: dnf, curl, etc.
   echo 'proxy=http://squid-proxy.example.com:3128' >> /etc/dnf/dnf.conf
   ```

**Egress proxy limitations:**
- mTLS (mutual TLS / client certificates) cannot be relayed through ssl-bump
- Certificate pinning on the client side will fail (expected — the proxy generates dynamic certs)
- Some applications ignore proxy settings and need firewall/iptables rules to force traffic through the proxy

---

## Step 4: Seal the Image (Secure Boot Signing)

This step creates a UKI (Unified Kernel Image) signed with your Secure Boot keys, with composefs + fs-verity for tamper-evident root filesystem.

### 4a. Generate or Obtain Secure Boot Keys

**Option A: Use existing enterprise keys**
If your organization already has Secure Boot keys enrolled in firmware (e.g., via UEFI Secure Boot DB), use those.

**Option B: Generate new keys**
```bash
# Generate a Secure Boot signing keypair
openssl req -new -x509 -newkey rsa:2048 -nodes \
    -keyout db.key -out db.crt \
    -days 3650 -subj "/CN=My Org PQC Proxy Secure Boot"  \
    -addext "extendedKeyUsage=codeSigning"
chmod 600 db.key
```

You will need to enroll `db.crt` in your hardware's UEFI Secure Boot database (via firmware setup or `MokManager`).

### 4b. Build the Sealed Image

```bash
# Build your customized base first
podman build \
    -t my-stunnel-pqc-custom:latest \
    -f Containerfile.customer .

# Seal it with your Secure Boot keys
podman build \
    --cap-add SYS_ADMIN \
    --secret id=secureboot_key,src=/path/to/db.key \
    --secret id=secureboot_cert,src=/path/to/db.crt \
    --build-arg IMAGE_TYPE=stunnel \
    --build-arg BASE_REGISTRY=localhost \
    -t my-stunnel-pqc-sealed:latest \
    -f Containerfile.sealed .
```

**What the seal step does:**
1. Installs `systemd-ukify`
2. Splits the kernel from the rootfs
3. Generates a UKI with composefs digest baked into the kernel cmdline
4. Signs the UKI with your Secure Boot private key
5. The resulting image boots only on hardware with your key enrolled

### 4c. Push to Your Registry

```bash
podman push my-stunnel-pqc-sealed:latest \
    your-registry.example.com/pqc/stunnel-pqc-sealed:latest
```

---

## Step 5: Deploy to Target Hardware

### 5a. Install to Bare Metal or VM

```bash
# From the sealed image, install to disk
sudo podman run --rm --privileged \
    -v /dev:/dev \
    -v /var/lib/containers:/var/lib/containers \
    --pid=host --security-opt label=disable \
    my-stunnel-pqc-sealed:latest \
    bootc install to-disk /dev/sdX
```

Or use `bootc-image-builder` to create a VM disk image:

```bash
sudo bootc-image-builder \
    --type qcow2 \
    --local my-stunnel-pqc-sealed:latest \
    --output /var/lib/images/stunnel-pqc.qcow2
```

### 5b. First Boot

On first boot, the system:
1. Verifies composefs integrity (tamper-evident root)
2. Starts the proxy service (stunnel/nginx/haproxy/sshd)
3. Runs `first-boot-certs.service`:
   - If IPA-enrolled → requests certificate from IPA CA via certmonger (auto-renewed)
   - If not IPA-enrolled → generates self-signed certificate
4. The proxy begins serving PQC TLS 1.3 connections

### 5c. Verify PQC Negotiation

From a PQC-capable client (RHEL 10.2+, or any system with OpenSSL 3.5+):

```bash
# TLS proxy (stunnel/nginx/haproxy)
openssl s_client -connect proxy.example.com:8443 -groups X25519MLKEM768 2>&1 \
    | grep -E 'Server Temp Key|Cipher'
# Expected: Server Temp Key: X25519MLKEM768, Cipher: TLSv1.3

# SSH bastion
ssh -v -o KexAlgorithms=mlkem768x25519-sha256 proxy.example.com 2>&1 \
    | grep 'kex: algorithm:'
# Expected: kex: algorithm: mlkem768x25519-sha256

# Squid egress (from a legacy host behind the proxy)
curl -x http://squid-proxy.example.com:3128 https://httpbin.org/get 2>&1
# Traffic exits the proxy re-encrypted with PQC TLS 1.3
```

---

## Step 6: Ongoing Operations

### Atomic Updates

Pull updated images and reboot — no in-place patching:

```bash
bootc upgrade    # pulls new image, stages for next boot
systemctl reboot # activates the new image
```

### Rollback

```bash
bootc rollback   # reverts to previous image
systemctl reboot
```

### Certificate Renewal

- **IPA mode**: Certmonger auto-renews before expiry. No action needed.
- **Self-signed mode**: Re-run provisioning or rebuild the image.
- **BYOC mode**: Replace certs in image and redeploy.

### Monitoring

- Proxy logs: `journalctl -u stunnel` (or nginx, haproxy, sshd)
- Certificate status: `ipa-getcert list` (IPA mode)
- PQC policy: `update-crypto-policies --show` (expect `DEFAULT:PQ`)

---

## Automation Reference

### Ansible Playbook (IPA enrollment + proxy deploy)

```yaml
- hosts: pqc_proxies
  vars:
    image_type: stunnel
    registry: quay.io/rhel-security
    ipa_domain: example.com
    ipa_server: ipa.example.com
  tasks:
    - name: Install bootc image
      ansible.builtin.command:
        cmd: >
          bootc switch --transport registry
          {{ registry }}/{{ image_type }}-pqc-sealed:latest

    - name: Enroll in IPA domain
      ansible.builtin.command:
        cmd: >
          ipa-client-install --domain={{ ipa_domain }}
          --server={{ ipa_server }} --mkhomedir --unattended
      when: ansible_facts['ipa_domain'] is not defined

    - name: Reboot to activate
      ansible.builtin.reboot:
```

### Environment Variables for CI/CD

```bash
# Build pipeline variables
IMAGE_TYPE=stunnel                    # stunnel|nginx|haproxy|ssh
BASE_REGISTRY=quay.io/rhel-security  # source registry for base images
PUSH_REGISTRY=your-registry.example.com/pqc  # target registry
SB_KEY_PATH=/secure/db.key           # Secure Boot private key
SB_CERT_PATH=/secure/db.crt          # Secure Boot certificate
CRYPTO_POLICY=DEFAULT:PQ             # or DEFAULT:PQ-ONLY for strict
```

---

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| Boot fails: "Security Violation" | SB key not enrolled in firmware | Enroll `db.crt` via UEFI setup or `mokutil --import db.crt` |
| `X25519MLKEM768` not in handshake | Client OpenSSL < 3.5 | Upgrade client or use classical fallback |
| certmonger fails: "not enrolled" | Host not IPA-joined | Run `ipa-client-install` or use selfsigned mode |
| squid `ERR_SECURE_CONNECT_FAIL` | Upstream cert not trusted | Add upstream CA to `/etc/pki/tls/certs/ca-bundle.crt` in squid container |
| Kernel lockdown blocks driver | Secure Boot enables lockdown | Expected — KMOD/OOT drivers blocked when Secure Boot is enabled. Use in-tree drivers only |
| HAProxy: "unable to load SSL cert" | Missing combined.pem | `cat cert.pem key.pem > combined.pem` |
