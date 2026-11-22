#!/bin/bash
# =============================================================================
# anycast-health.sh - Announce a resolver's anycast address only while it answers
# =============================================================================
#
# Two or more nodes run the same resolver on the same anycast address; BIRD or
# FRR announces that address by BGP. A node whose resolver cannot answer must
# withdraw it, so its clients go to a node that can. socketley does not speak
# BGP: each resolver made with --health writes its health to a file
# (state-dir/dns/<name>.resolver/health, "up" or "down" on the first line) and as the series
# socketley_dns_healthy, and this loop turns the file into BIRD's or FRR's
# announcement.
#
# BIRD 2: a protocol named "anycast" (a static route to the address, exported
# to the BGP session) that this loop enables and disables.
# FRR: the address as a network statement of the BGP router, added and taken
# away with vtysh.
#
# USAGE:
#   ./anycast-health.sh bird  home 192.0.2.53/32
#   ./anycast-health.sh frr   home 192.0.2.53/32 65000
#
# =============================================================================

set -u

daemon=${1:?bird or frr}
name=${2:?the name of the resolver}
prefix=${3:?the anycast prefix}
asn=${4:-}

state_dir=${SOCKETLEY_STATE_DIR:-/var/lib/socketley}
health="$state_dir/dns/$name.resolver/health"

announce() {
    case "$daemon" in
        bird) birdc enable anycast > /dev/null ;;
        frr)  vtysh -c 'conf t' -c "router bgp $asn" -c "network $prefix" ;;
    esac
}

withdraw() {
    case "$daemon" in
        bird) birdc disable anycast > /dev/null ;;
        frr)  vtysh -c 'conf t' -c "router bgp $asn" -c "no network $prefix" ;;
    esac
}

# The resolver writes the file every ten seconds; one older than a minute is a
# resolver that stopped without a word (killed), and down as well.
was=""
while true; do
    now=$(date +%s)
    state=down
    if [ -r "$health" ] && [ "$(head -n1 "$health")" = up ]; then
        checked=$(awk '$1 == "checked" { print $2 }' "$health")
        [ $((now - ${checked:-0})) -le 60 ] && state=up
    fi
    if [ "$state" != "$was" ]; then
        if [ "$state" = up ]; then announce; else withdraw; fi
        reason=$(sed -n 's/^reason //p' "$health" 2> /dev/null)
        echo "$(date -Is) $name $state: ${reason:-no health file}"
        was=$state
    fi
    sleep 5
done
