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
# A URL is fetched by the runtime and asked for again every day with its ETag;
# a file is read again whenever it changes.
#
# USAGE:
#   ./home-adblock.sh [list-file-or-url]
#
# =============================================================================

set -e

LIST="${1:-https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt}"
mkdir -p /etc/socketley/lists
# Names that a list blocks and that this household needs anyway.
ALLOW=/etc/socketley/lists/allow.txt
[ -f "$ALLOW" ] || printf '# one name a line, never blocked\n' > "$ALLOW"

socketley create dns home --recursion lan --blocklist "$LIST" --allowlist "$ALLOW" -s

echo "Asking it:"
dig @127.0.0.1 +short example.org
dig @127.0.0.1 doubleclick.net | grep -E 'status|EDE' || true
socketley stats home | grep -E '^(resolver_queries|cache_hits|blocked|validated_secure|list_rules):'

# What a device of the LAN is answered and why, the lists, the names asked most.
socketley home lookup doubleclick.net --client 192.168.1.20
socketley home lists
socketley home top --blocked

# A name a list blocks that this household needs, and a break from blocking.
socketley home allow login.microsoftonline.com
socketley home pause --for 10m
