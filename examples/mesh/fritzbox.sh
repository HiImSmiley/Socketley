#!/usr/bin/env bash
# A FRITZ!Box as a static member, so the home network behind it is reached through the box itself, with no machine
# at home running socketley. FRITZ!OS 7.50 and later import a WireGuard configuration as a "WireGuard connection".
#
#   bash fritzbox.sh 192.168.178.0/24   on the coordination's machine, with a hub (a node with --hub)
set -euo pipefail

LAN=${1:-192.168.178.0/24}

# The box keeps the connection open itself; the routes behind it are its LAN.
socketley home member add fritzbox --keepalive 25 > fritzbox.conf
echo "wrote fritzbox.conf"
cat <<TELL

In the FRITZ!Box: Internet > Permit Access > VPN (WireGuard) > Add connection > "Connect networks or set up special
connections" > "Import a WireGuard configuration", and choose fritzbox.conf.
Then the network reaches $LAN through the hub once the box's member carries it:
  socketley home member list
TELL
