#!/usr/bin/env bash
# Two sites whose LANs reach each other through the network, each router a node that carries its LAN and takes the
# other's, with the sources left as they are so each LAN sees the other's real addresses.
#
#   bash site-to-site.sh office 10.10.0.0/24     on the office's router
#   bash site-to-site.sh home 192.168.178.0/24   on the home router
#   socketley home routes                        at the coordination: approve both, or let autoApprovers do it
set -euo pipefail

NAME=${1:?the name of the site}
LAN=${2:?its LAN, such as 192.168.178.0/24}
TO=${TO:-https://mesh.example.com}
KEY=${KEY:?a key socketley home key create --tags tag:router printed}

socketley create mesh "$NAME" --mode node --to "$TO" --join "$KEY" --hostname "$NAME" \
    --advertise-routes "$LAN" --accept-routes --no-snat -s

cat <<TELL
Each LAN needs a way back to the other through its router, which most routers are told as a static route:
  the LAN of the other site  via  this router's LAN address
and the coordination approves the offers:
  socketley home routes $NAME --approve $LAN
TELL
