#!/usr/bin/env bash
# Integration test: a guest (smbclient -N) on a runtime with --anonymous, from a private address and from a public one
# (two network namespaces on veth pairs): shares with `guest = on` only, read-only unless `write = *`, through the
# share's rights even where a bucket policy exists, never from the Internet without `from`; and without a share file
# no share at all for a public guest.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a guest that sees a share without `guest = on`, or writes one without `write = *`
#   * a guest refused a guest share because the bucket has a policy (the share's grant not used for guests)
#   * a guest from a public address that reaches a guest share without `from`, or any share with no share file
# suite: host
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, guests from near and far ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: network namespaces need root, and sudo -n asks for a password"; exit 0; }
NS_PUB="sklg-pub-$$"; NS_PRIV="sklg-priv-$$"
cleanup() {
    sudo -n ip netns del "$NS_PUB" 2>/dev/null
    sudo -n ip netns del "$NS_PRIV" 2>/dev/null
    sudo -n ip link del "vgp$$" 2>/dev/null
    sudo -n ip link del "vgq$$" 2>/dev/null
    daemon_stop
}
trap cleanup EXIT
# A public address (TEST-NET-3) and a private one, each a namespace's end of a veth whose other end is the server's.
net() {
    local ns=$1 host=$2 peer=$3 hif=$4
    sudo -n ip netns add "$ns" &&
    sudo -n ip link add "$hif" type veth peer name eth0 netns "$ns" &&
    sudo -n ip addr add "$host/24" dev "$hif" && sudo -n ip link set "$hif" up &&
    sudo -n ip netns exec "$ns" ip addr add "$peer/24" dev eth0 &&
    sudo -n ip netns exec "$ns" ip link set eth0 up && sudo -n ip netns exec "$ns" ip link set lo up
}
net "$NS_PUB" 203.0.113.1 203.0.113.2 "vgp$$" || { echo "  SKIP: no veth pair could be made"; exit 0; }
net "$NS_PRIV" 10.233.7.1 10.233.7.2 "vgq$$" || { echo "  SKIP: no veth pair could be made"; exit 0; }
daemon_isolate smbguest
daemon_start "$BIN"
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[pub]
bucket = fotos
guest  = on

[drop]
bucket = drop
guest  = on
write  = *

[members]
bucket = fotos
SHARES
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1951)); PS=$((SL_PORT_BASE + 1952)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
"$BIN" create storage smbguest -p "$P1" --dir "$T/d" --credentials "$T/creds" --anonymous --smb "0.0.0.0:$PS" \
    --shares "$T/shares" -s >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
for b in fotos drop; do s3 "$ANN" -o /dev/null -X PUT "$U/$b"; done
s3 "$ANN" -o /dev/null -X PUT --data-binary 'for everyone' "$U/fotos/a.txt"
# A policy on the bucket, which a guest reading through its share is not judged by.
s3 "$ANN" -o /dev/null -X PUT --data '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["ann"]},"Action":"s3:GetObject","Resource":"arn:aws:s3:::fotos/*"}]}' "$U/fotos?policy"
guest() { local ns=$1 ip=$2 share=$3 cmds=$4; sudo -n ip netns exec "$ns" smbclient "//$ip/$share" -p "$PS" -N -m SMB3 -c "$cmds" 2>&1; }
glist() { sudo -n ip netns exec "$1" smbclient -L "//$2" -p "$PS" -N -m SMB3 -g 2>&1 | awk -F'|' '$1 == "Disk" {print $2}' | sort | tr '\n' ' '; }
echo x > "$T/x"

check "from a private address a guest is offered the guest shares only" "$(glist "$NS_PRIV" 10.233.7.1)" "drop pub "
check "and reads one, a bucket policy notwithstanding" "$(guest "$NS_PRIV" 10.233.7.1 pub "get a.txt /dev/stdout" | grep -c 'for everyone')" 1
check "but does not write it without write = *" "$(guest "$NS_PRIV" 10.233.7.1 pub "put $T/x x.txt" | grep -c NT_STATUS_ACCESS_DENIED)" 1
guest "$NS_PRIV" 10.233.7.1 drop "put $T/x x.txt" >/dev/null
check "and writes a share with write = *" "$(s3 "$ANN" "$U/drop/x.txt")" x
check "a share without guest = on is not reached" "$(guest "$NS_PRIV" 10.233.7.1 members ls | grep -cE 'NT_STATUS_(BAD_NETWORK_NAME|ACCESS_DENIED|LOGON_FAILURE)')" 1
check "from a public address a guest is offered nothing" "$(glist "$NS_PUB" 203.0.113.1)" ""
check "nor reaches a guest share by its name" "$(guest "$NS_PUB" 203.0.113.1 pub ls | grep -c 'a.txt')" 0

# Without a share file: every bucket for guests, from private addresses only.
"$BIN" stop smbguest >/dev/null
"$BIN" show smbguest | python3 -c 'import json,sys; d=json.load(sys.stdin); d["shares"]=""; print(json.dumps(d))' > "$T/noshare.json"
"$BIN" import smbguest < "$T/noshare.json" >/dev/null 2>&1
"$BIN" start smbguest >/dev/null 2>&1
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
check "without a share file a public guest is offered nothing" "$(glist "$NS_PUB" 203.0.113.1)" ""
check "and a private one the buckets" "$(glist "$NS_PRIV" 10.233.7.1 | grep -c fotos)" 1
drive_done
