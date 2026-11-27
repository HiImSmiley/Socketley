#!/usr/bin/env bash
# Unchanged Tailscale clients in a socketley network: a phone, a Mac or a Windows machine with the Tailscale app, or
# tailscaled on Linux, told the coordination as their login server. They see socketley's nodes and each other.
#
#   bash tailscale.sh        on the coordination's machine: a key, and what each client is told
set -euo pipefail

URL=${URL:-https://mesh.example.com}
KEY=$(socketley home key create --reusable --expires 1h)

cat <<TELL
Linux (tailscaled 1.80 or later):
  sudo tailscale up --login-server $URL --authkey $KEY
macOS, Windows, iOS and Android: in the app's settings, a custom coordination server (login server)
  $URL
and the auth key above when it asks.

The clients appear among the nodes:
  socketley home nodes
TELL
