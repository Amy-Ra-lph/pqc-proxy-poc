# PQC Reverse Proxy — How-To Guide

Step-by-step deployment, certificate management, production builds, monitoring, and troubleshooting for each proxy pattern.

## 1. Choosing a Pattern

| Scenario | Use |
|----------|-----|
| HTTP/HTTPS web apps, REST APIs | **nginx** |
| Mixed HTTP + TCP traffic, load balancing, LDAPS | **HAProxy** |
| Any TCP protocol (LDAP, DB, SMTP, custom) | **stunnel** |

All three can coexist. A common deployment: nginx for web traffic + stunnel for LDAP on the same host.

## 2. Deploying for a Real Backend

### Replace the backend target

The PoC uses `pqc-backend:8080` as a placeholder. For real RHEL 6/7/8 hosts, change the backend address in the config file.

**nginx** — edit `nginx.conf`:
```nginx
location / {
    proxy_pass http://legacy-app.example.com:8080;
    # or for HTTPS backend:
    # proxy_pass https://legacy-app.example.com:443;
}
```

**HAProxy** — edit `haproxy.cfg`:
```
backend legacy_servers
    server app1 legacy-app-1.example.com:8080 check
    server app2 legacy-app-2.example.com:8080 check backup
```

HAProxy supports health checks (`check`) and multiple backends with failover.

**stunnel** — edit `stunnel.conf`:
```ini
[pqc-proxy]
accept = 443
connect = legacy-ldap.example.com:389
```

stunnel can proxy any TCP port. For LDAPS wrapping, accept on 636 and connect to the legacy LDAP server on 389.

### Multiple services on one proxy

**nginx**: Add multiple `server` blocks or `location` rules.

**HAProxy**: Add multiple `frontend`/`backend` pairs. Each frontend can listen on a different port.

**stunnel**: Add multiple `[service]` sections — one per TCP service to wrap.

## 3. Certificate Management

### Option A: CA-signed certificates (recommended for production)

Replace the self-signed certs with certificates from your organization's CA or a public CA.

```bash
# Generate a CSR
openssl ecparam -genkey -name prime256v1 -noout -out proxy.key
openssl req -new -key proxy.key -out proxy.csr \
    -subj "/CN=pqc-proxy.example.com" \
    -addext "subjectAltName=DNS:pqc-proxy.example.com,DNS:*.example.com"

# Submit proxy.csr to your CA, receive proxy.crt back
# For HAProxy, combine:
cat proxy.crt proxy.key > proxy.pem
```

### Option B: RHCS ML-DSA certificates (full post-quantum chain)

Red Hat Certificate System ships ML-DSA support. For a full PQ certificate chain:

```bash
# Generate ML-DSA-65 key pair
openssl genpkey -algorithm ML-DSA-65 -out proxy-pq.key

# Create CSR with ML-DSA signature
openssl req -new -key proxy-pq.key -out proxy-pq.csr \
    -subj "/CN=pqc-proxy.example.com"

# Submit to RHCS CA configured with ML-DSA signing
# The resulting cert chain is fully post-quantum
```

Note: ML-DSA certs require clients that support PQ signature verification. Use classical ECDSA certs for broader compatibility today.

### Certificate rotation

1. Generate new cert/key pair
2. Place files in the cert directory
3. Reload the proxy:
   - **nginx**: `nginx -s reload` (zero-downtime)
   - **HAProxy**: `kill -USR2 $(cat /var/run/haproxy.pid)` or use HAProxy's seamless reload
   - **stunnel**: restart the service (brief interruption)
4. For bootc deployments: rebuild the image with new certs, then `bootc upgrade`

## 4. Crypto Policy Configuration

### RHEL 10.1+

PQC is enabled in the DEFAULT crypto policy. No action needed. The proxy's OpenSSL will offer ML-KEM groups automatically.

Verify:
```bash
update-crypto-policies --show
# Should output: DEFAULT (which includes PQC on RHEL 10.1+)
openssl list -kem-algorithms | grep MLKEM
# Should show ML-KEM-768 and hybrids
```

### RHEL 9.8

PQC requires opting in:
```bash
update-crypto-policies --set DEFAULT:PQ
# Reboot or restart affected services
```

Verify:
```bash
update-crypto-policies --show
# Should output: DEFAULT:PQ
```

### FIPS Mode

Hybrid key exchange works in FIPS mode using FIPS-approved curves:
- `SecP256r1MLKEM768` (P-256 + ML-KEM-768)
- `SecP384r1MLKEM1024` (P-384 + ML-KEM-1024)

Update the proxy config to use FIPS-compatible hybrids:
```
# nginx
ssl_ecdh_curve SecP256r1MLKEM768:prime256v1;

# HAProxy
curves SecP256r1MLKEM768:secp256r1

# stunnel
curves = SecP256r1MLKEM768:prime256v1
```

Note: standalone ML-KEM is not yet FIPS-validated.

## 5. Building bootc Images for Production

### Prerequisites

- `bootc-image-builder` installed (available on RHEL 10 or Fedora 44+)
- Access to `registry.redhat.io` (subscription required for RHEL base images)
- Container registry for hosting built images (Quay, GHCR, etc.)

### Build the image

Edit the `Containerfile.bootc` for your chosen proxy pattern. Swap the base image:
```dockerfile
# For production:
FROM registry.redhat.io/rhel10/rhel-bootc:10.1
```

Replace the `COPY --from=certs` lines with your real certificate paths.

Build the OCI image:
```bash
podman build -t quay.io/your-org/pqc-nginx-proxy:latest -f nginx-pqc/Containerfile.bootc .
```

### Create a deployable disk image

```bash
sudo bootc-image-builder \
    --type qcow2 \
    --local quay.io/your-org/pqc-nginx-proxy:latest \
    --output ./output/
# Also supports: iso, ami, vmdk, raw
```

### Push to registry for OTA updates

```bash
podman push quay.io/your-org/pqc-nginx-proxy:latest
```

### Deploy and update

On the target host (after initial install from ISO/qcow2):
```bash
# Check current image
bootc status

# Pull and apply update (atomic, rollback-safe)
bootc upgrade

# If something breaks
bootc rollback
```

## 6. Monitoring PQC in Production

### Verify PQC negotiation

From a client with OpenSSL 3.5+:
```bash
echo | openssl s_client -connect proxy.example.com:443 -groups X25519MLKEM768 2>&1 \
    | grep -iE "Negotiated.*group|Peer Temp Key"
# Expected: X25519MLKEM768
```

### Log PQC key exchange (nginx)

Add to `nginx.conf`:
```nginx
log_format pqc '$remote_addr - $ssl_protocol $ssl_cipher $ssl_curves '
               '"$request" $status $body_bytes_sent';
access_log /var/log/nginx/pqc-access.log pqc;
```

### Log PQC key exchange (HAProxy)

HAProxy logs the cipher suite by default with `option httplog`. To capture the negotiated group, use:
```
http-request set-header X-SSL-Cipher %[ssl_fc_cipher]
```

### Alerting

Monitor for connections that fall back to classical-only key exchange. Any client connecting without ML-KEM hybrid is not quantum-protected:
```bash
# Check nginx access log for non-PQC connections
grep -v "MLKEM" /var/log/nginx/pqc-access.log
```

## 7. Troubleshooting

### "ssl_ecdh_curve directive unknown" (nginx)

nginx is too old or compiled without TLS 1.3 support. Need nginx 1.25+ with OpenSSL 3.5+.
```bash
nginx -V 2>&1 | grep "built with"
# Must show OpenSSL 3.5+
```

### "unknown curve name X25519MLKEM768"

OpenSSL does not have ML-KEM support. Check version:
```bash
openssl version
# Must be 3.5+
openssl list -kem-algorithms | grep MLKEM
# Must list X25519MLKEM768
```

If on RHEL 9.8, verify crypto policy:
```bash
update-crypto-policies --show
# Must include :PQ
```

### "Permission denied" on port 443 in container

Container runs as non-root. Options:
1. Use a high port (8443) and map with `-p 443:8443` in podman
2. Add `--cap-add=NET_BIND_SERVICE` to the podman run command
3. Use `--user 0` (less secure)

### "Cannot bind socket" in HAProxy

Same port permission issue. The PoC uses port 8443 internally. For production bootc images running as root (systemd), port 443 works directly.

### DNS resolution fails during container build

podman on systems using `systemd-resolved` may not resolve DNS inside build containers. Workarounds:
1. Use `--security-opt=label=disable` during build
2. Use base images that already have required packages installed
3. For production: build on a system with working container DNS, or pre-pull packages

### Client does not negotiate PQC

The client must offer ML-KEM groups. Check:
```bash
# Client-side: request PQC groups
openssl s_client -connect proxy:443 -groups X25519MLKEM768

# If using curl:
curl --curves X25519MLKEM768 https://proxy:443/
```

Browsers: Chrome 131+ and Firefox 135+ support ML-KEM by default. Older browsers will fall back to classical X25519 — connections still work but are not quantum-protected.

### Backend connection refused through proxy

Verify the proxy can reach the backend:
```bash
# From inside the proxy container
podman exec pqc-nginx curl -s http://backend-host:8080/
```

Check firewall rules, DNS resolution, and that the backend is listening.
