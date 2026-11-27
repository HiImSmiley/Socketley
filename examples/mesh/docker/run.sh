#!/usr/bin/env bash
# The same as compose.yml with docker run: the host a member of the network through socketley in a container.
#
#   bash run.sh https://mesh.example.com <key>
set -euo pipefail

to=${1:?the coordination, https://...}
key=${2:?a key the coordination printed}

[ -r /etc/socketley/seccomp-io_uring.json ] || { echo "first: sudo bash $(dirname "$0")/seccomp-io_uring.sh"; exit 1; }
docker run -d --name socketley --network host --restart unless-stopped \
    --cap-add NET_ADMIN --cap-add NET_RAW --security-opt seccomp=/etc/socketley/seccomp-io_uring.json \
    -e SOCKETLEY_MESH_TO="$to" -e SOCKETLEY_MESH_JOIN="$key" \
    -v socketley-state:/var/lib/socketley socketley:latest daemon
until docker exec socketley socketley ls >/dev/null 2>&1; do sleep 0.5; done
docker exec socketley socketley create mesh home --mode node --hostname "$(hostname)" -s
docker exec socketley socketley home status
