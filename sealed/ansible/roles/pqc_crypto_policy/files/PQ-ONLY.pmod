# PQ-ONLY — Restrict all key exchange to PQC-only (no classical fallback)
# Apply: update-crypto-policies --set DEFAULT:PQ-ONLY
# Effect: ML-KEM hybrid groups only for TLS; mlkem KEX only for SSH.
#         Classical-only clients are rejected at handshake.

# TLS: only ML-KEM hybrid groups
group = X25519MLKEM768

# SSH: only ML-KEM hybrid KEX
ssh_group = X25519MLKEM768
ssh_etm = AEAD

# Minimum TLS version
protocol@TLS = TLS1.3+
min_tls_version = TLS1.3
