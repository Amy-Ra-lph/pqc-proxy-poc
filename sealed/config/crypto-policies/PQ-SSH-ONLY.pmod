# PQ-SSH-ONLY — Per-backend scoping: PQC-only for SSH, default for TLS
# Apply: update-crypto-policies --set DEFAULT:PQ-SSH-ONLY
# Effect: SSH connections require ML-KEM KEX. TLS connections use the
#         base policy's default groups (unchanged). Demonstrates the
#         @backend scoping syntax for targeted enforcement.

# SSH backend only: PQC-only KEX
ssh_group@openssh = X25519MLKEM768

# TLS backend: no override — inherits base policy groups
# group@openssl =   (intentionally blank — uses DEFAULT)
