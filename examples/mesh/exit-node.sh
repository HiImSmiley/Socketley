#!/usr/bin/env bash
# A machine at home that the laptop's traffic leaves through when it is out, so the café's network sees nothing but
# WireGuard and the sites see the home address.
#
#   bash exit-node.sh home      on the machine at home: offers to carry others to the internet
#   bash exit-node.sh laptop    on the laptop: everything leaves through home, the room's printer still reached
set -euo pipefail

ROLE=${1:?home or laptop}
TO=${TO:-https://mesh.example.com}
KEY=${KEY:?a key the coordination printed}

case "$ROLE" in
    home)
        socketley create mesh home --mode node --to "$TO" --join "$KEY" --hostname home --advertise-exit-node -s
        echo "at the coordination: socketley home routes home --approve all"
        ;;
    laptop)
        socketley create mesh laptop --mode node --to "$TO" --join "$KEY" --hostname laptop --exit-node home \
            --exit-node-lan -s
        # A distribution whose reverse-path filter is strict drops what comes back; the node says so in its log.
        [ "$(sysctl -n net.ipv4.conf.all.rp_filter)" = 1 ] && echo "sudo sysctl -w net.ipv4.conf.all.rp_filter=2"
        echo "out again: socketley edit laptop --exit-node none"
        ;;
esac
