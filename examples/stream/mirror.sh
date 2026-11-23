#!/usr/bin/env bash
# Two sites, each mirroring the other's orders under a name of its own (active-active), same offsets on both sides.
#
#   bash mirror.sh hq        on the head office: mirrors the branch's orders as branch.orders
#   bash mirror.sh branch    at the branch: mirrors the head office's orders as hq.orders
set -euo pipefail
site=${1:?hq or branch}
other=$([ "$site" = hq ] && echo branch || echo hq)

# The other site by name and address (a mesh address needs no TLS; elsewhere tls=true), with its SCRAM login.
printf '%s mechanism=SCRAM-SHA-512 user=mirror password=%s tls=true ca=/etc/socketley/%s-ca.pem\n' \
    "$other" "$(cat /etc/socketley/$other.mirror-password)" "$other" > /etc/socketley/mirror.key
chmod 600 /etc/socketley/mirror.key
socketley create stream events -p 9092 --users /etc/socketley/events.users \
    --replicate "$other=$other.example.net:9092" --replicate-key /etc/socketley/mirror.key -s
socketley events topic create orders --partitions 6

# The other site's orders, read-only here, its groups' offsets carried over while they have no members here.
socketley events mirror add "$other.orders" --from "$other:orders"
socketley events mirror list

# Mirroring back what came from here is refused (each mirror keeps the cluster id its records began at):
#   socketley events mirror add loop --from "$other:$site.orders"      -> refused
# When the other site is gone for good, its mirror becomes a topic of this site's own:
#   socketley events mirror promote "$other.orders"
