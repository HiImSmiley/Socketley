#!/usr/bin/env bash
# A copy of a search runtime on a second machine: it answers searches near its readers and takes over if the
# source is lost.  Run the first half on the source, the second on the copy.
#
#   bash replica.sh source|copy
set -euo pipefail

case "${1:-}" in
source)
  # One admin key; the copy asks with it.
  printf 'admin %s admin\n' "$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" > /etc/socketley/find.keys
  chmod 600 /etc/socketley/find.keys
  socketley create search find -p 7700 --keys /etc/socketley/find.keys -s
  awk '{print $2}' /etc/socketley/find.keys   # copy this secret to the copy's /etc/socketley/find.replica-key
  ;;
copy)
  # Its own keys for its readers, the source's admin key to follow it.
  socketley create search find -p 7700 --keys /etc/socketley/find.keys \
    --replicate https://search.example.com --replicate-key /etc/socketley/find.replica-key -s
  socketley stats find | grep '^replica'
  # The source is gone for good: take --replicate out of its configuration and import it with --restart, and the
  # copy is a search runtime of its own.
  ;;
*)
  echo "usage: $0 source|copy" >&2
  exit 2
  ;;
esac
