#!/bin/bash
# =============================================================================
# resolve-and-serve.sh - A public name server and a private resolver side by side
# =============================================================================
#
# The zones the world asks for come from one dns runtime on the public :53; a
# second runtime, bound to a private address, resolves for the LAN and answers
# the first one's zones by asking it directly, never through the root. One
# runtime doing both is refused on a public address: one rule wrong would open
# the resolver to everyone.
#
# USAGE:
#   ./resolve-and-serve.sh <public-address> <private-address>
#
# =============================================================================

set -e

PUBLIC="${1:?the machine's public address}"
PRIVATE="${2:?an address on the LAN}"

socketley create dns ns --zone example.com --publish "$PUBLIC" -s
socketley create dns inside --bind "$PRIVATE" --recursion lan \
    --forward fritz.box=192.168.178.1,168.192.in-addr.arpa=192.168.178.1 -s

dig @"$PRIVATE" +short example.com SOA     # from ns, directly
dig @"$PRIVATE" +short fritz.box           # from the router
dig @"$PRIVATE" +dnssec ietf.org | grep -E 'flags|RRSIG'
