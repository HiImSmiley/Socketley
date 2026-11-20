#!/usr/bin/env bash
# lib_userns_two.sh <command...>: the command in a user namespace where uid and gid 0 are this user's own and 1 the
# first subordinate id /etc/subuid and /etc/subgid give this user, mapped with newuidmap and newgidmap; exit 3 without them.
set -u
me=$(id -un)
su=$(awk -F: -v u="$me" '$1 == u {print $2; exit}' /etc/subuid); sg=$(awk -F: -v u="$me" '$1 == u {print $2; exit}' /etc/subgid)
[ -n "$su" ] && [ -n "$sg" ] || { echo "no subordinate ids"; exit 3; }
d=$(mktemp -d); mkfifo "$d/go"
unshare --user bash -c 'read -r _ < "$0"; shift 0; exec "${@}"' "$d/go" "$@" &
pid=$!
for _ in $(seq 1 50); do [ -e "/proc/$pid/ns/user" ] && break; sleep 0.02; done
sleep 0.1
newuidmap "$pid" 0 "$(id -u)" 1 1 "$su" 1 && newgidmap "$pid" 0 "$(id -g)" 1 1 "$sg" 1 || { kill "$pid"; rm -rf "$d"; exit 4; }
echo go > "$d/go"
wait "$pid"; rc=$?
rm -rf "$d"
exit $rc
