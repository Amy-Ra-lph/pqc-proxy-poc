#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="${SCRIPT_DIR}/.."

NETWORK="pqc-proxy-test"
BACKEND_NAME="pqc-backend"
BACKEND_IMAGE="pqc-backend"

if ! podman network exists "$NETWORK" 2>/dev/null; then
    echo "Creating network: $NETWORK"
    podman network create "$NETWORK"
else
    echo "Network $NETWORK already exists"
fi

if podman ps --filter "name=${BACKEND_NAME}" --format '{{.Names}}' | grep -q "^${BACKEND_NAME}$"; then
    echo "Backend $BACKEND_NAME already running"
else
    podman rm -f "$BACKEND_NAME" 2>/dev/null || true
    echo "Building backend image..."
    podman build -t "$BACKEND_IMAGE" "$SCRIPT_DIR/backend/" 2>&1 | tail -1
    echo "Starting backend on network $NETWORK..."
    podman run -d --name "$BACKEND_NAME" \
        --network "$NETWORK" \
        --security-opt=label=disable \
        "$BACKEND_IMAGE"
    sleep 2
    if podman ps --filter "name=${BACKEND_NAME}" --format '{{.Names}}' | grep -q "^${BACKEND_NAME}$"; then
        echo "Backend running: $(podman logs "$BACKEND_NAME" 2>&1 | tail -1)"
    else
        echo "ERROR: Backend failed to start"
        podman logs "$BACKEND_NAME" 2>&1
        exit 1
    fi
fi
