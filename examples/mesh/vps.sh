#!/usr/bin/env bash
# A private network of your machines and devices, coordinated from a VPS that has an entrance, an idp and a name.
#
#   bash vps.sh                 on the VPS: the coordination behind https://mesh.example.com, and the VPS a node and
#                               the hub phones and laptops with WireGuard's own app reach the network through
set -euo pipefail

DOMAIN=mesh.example.com

# The coordination: plain HTTP on loopback, the entrance in front of it ending TLS for $DOMAIN.
socketley create mesh home --mode control -p 9460 --domain "$DOMAIN" --idp auth -s

# The VPS itself as a node, with a key printed here rather than a sign-in, and as the hub of static members: UDP
# 41641 must be open to the internet for them.
KEY=$(socketley home key create --tags tag:server)
socketley mesh join "http://127.0.0.1:9460" --name vps --key "$KEY" --hub "$DOMAIN:41641"

cat <<TELL
On each Linux machine, signed in as a person of the idp:
  socketley mesh join $DOMAIN

A phone: scan this in the WireGuard app.
  socketley home member add phone --format qr
A Windows or macOS machine: import the file in the app.
  socketley home member add laptop > laptop.conf

The network:
  socketley home nodes
  socketley vps peers
TELL
