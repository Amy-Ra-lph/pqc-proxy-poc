# PQ-HYBRID — PQC preferred, strong classical fallback permitted
# Apply: update-crypto-policies --set DEFAULT:PQ-HYBRID
# Effect: ML-KEM hybrid preferred, X25519/P-256 fallback for clients
#         without PQC support. Transitional mode for mixed environments.

# TLS: PQC preferred, strong classical fallback
group = X25519MLKEM768 X25519 SECP256R1

# SSH: PQC preferred, strong classical fallback
ssh_group = X25519MLKEM768 X25519 SECP256R1

# Minimum TLS version
protocol@TLS = TLS1.3+
min_tls_version = TLS1.3
