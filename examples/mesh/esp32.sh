#!/usr/bin/env bash
# An ESP32 that sends its readings to the MQTT broker at home over the network, from any WLAN.
#
#   bash esp32.sh sensor1       on the coordination's machine; prints what the firmware's WireGuard settings take
set -euo pipefail

NAME=${1:-sensor1}

# A keepalive of 25 s keeps the NAT in front of the sensor open, so commands reach it while it sends nothing.
CONF=$(socketley home member add "$NAME" --keepalive 25)
echo "$CONF"

cat <<'TELL'

The values the firmware's WireGuard library takes, from the configuration above:
  private key       PrivateKey of [Interface]
  local address     the IPv4 Address of [Interface]
  peer public key   PublicKey of [Peer]
  endpoint          Endpoint of [Peer], host and port
  allowed IPs       AllowedIPs of [Peer]

WireGuard refuses a handshake whose time does not move forward, so the sensor needs the time
from SNTP before its first handshake, every boot.
TELL
