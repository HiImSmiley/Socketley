#!/bin/bash
# =============================================================================
# phone-dot.sh - Encrypted DNS for a phone, its ads blocked wherever it is
# =============================================================================
#
# A resolver on a VPS answers DNS over TLS (Android's "Private DNS") and DNS
# over HTTPS (iOS, browsers) for the devices given an id, and only for them:
# the id is the first label of the name a DoT client asks for and the last
# part of a DoH URL, so the phone is known whatever network it is on.
#
# The entrance (a proxy runtime) holds the certificate for dns.example.com and
# *.dns.example.com and serves DoH over HTTP/2 and HTTP/3 in front of the
# resolver's unix socket.
#
# USAGE:
#   ./phone-dot.sh dns.example.com
#
# =============================================================================

set -e

NAME="${1:?usage: phone-dot.sh <the resolver's name, such as dns.example.com>}"
LIST=https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt

socketley create proxy gate -p 443 --tls -s
socketley create dns phone --bind 127.0.0.1 --recursion local --blocklist "$LIST" \
    --dot 853 --tls --proxy gate --doh unix --domain "$NAME" -s

# A group whose blocked names are NXDOMAIN, and the phone in it.
socketley phone group add travel block-answer=nxdomain
socketley phone device add pixel --group travel

# On the phone: Settings > Network > Private DNS > the DoT name printed above,
# or the DoH URL in a browser's secure DNS setting (scan the QR code).
