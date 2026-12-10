#!/bin/bash
set -euo pipefail

echo "=== Tearing down PQC proxy PoC containers ==="

for container in $(podman ps -a --filter "name=pqc-" --format '{{.Names}}'); do
    echo "Stopping and removing: $container"
    podman rm -f "$container" 2>/dev/null || true
done

if podman network exists pqc-proxy-test 2>/dev/null; then
    echo "Removing network: pqc-proxy-test"
    podman network rm pqc-proxy-test 2>/dev/null || true
fi

echo "=== Teardown complete ==="
