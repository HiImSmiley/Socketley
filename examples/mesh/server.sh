#!/usr/bin/env bash
# A server joins without a person: a pre-auth key made on the coordination's machine, used once.
#
#   on the coordination's machine:   socketley home key create --tags tag:server --expires 1h
#   on the server:                   bash server.sh <the key> https://mesh.example.com
set -euo pipefail

KEY=${1:?the pre-auth key `socketley home key create` printed}
TO=${2:-https://mesh.example.com}

# A tagged key's node does not expire; the machine's name is its name in the network unless --hostname says otherwise.
socketley mesh join "$TO" --key "$KEY"
socketley mesh peers
