#!/bin/bash
# =============================================================================
# home-adblock.sh - A validating resolver with a block list for the home network
# =============================================================================
#
# One dns runtime answers every device of the LAN: names on the list get
# 0.0.0.0, everything else is resolved from the root and checked with DNSSEC.
# Give the router this machine's address as the LAN's DNS server (DHCP for
# IPv4; RDNSS or DHCPv6 for IPv6, or devices ask the router around it).
#
# Lists people publish, any of them in hosts, domain or ||name^ form:
#   https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt
#   https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
#   https://big.oisd.nl/domainswild
# They are files to the runtime: fetch one with curl and point --blocklist at it.
#
# USAGE:
#   ./home-adblock.sh [list-file]
#
# =============================================================================

set -e

LIST="${1:-/etc/socketley/lists/ads.txt}"
if [ ! -f "$LIST" ]; then
    mkdir -p "$(dirname "$LIST")"
    curl -fsSL https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt -o "$LIST"
fi
# Names that a list blocks and that this household needs anyway.
ALLOW=/etc/socketley/lists/allow.txt
[ -f "$ALLOW" ] || printf '# one name a line, never blocked\n' > "$ALLOW"

socketley create dns home --recursion lan --blocklist "$LIST" --allowlist "$ALLOW" -s

echo "Asking it:"
dig @127.0.0.1 +short example.org
dig @127.0.0.1 doubleclick.net | grep -E 'status|EDE' || true
socketley stats home | grep -E '^(resolver_queries|cache_hits|blocked|validated_secure|list_rules):'
