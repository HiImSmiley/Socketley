#!/usr/bin/env bash
# Integration test: SMB multichannel with the Linux kernel's client (mount -t cifs -o multichannel,max_channels=2).
# The server's FSCTL_QUERY_NETWORK_INTERFACE_INFO names the address --smb is bound to, on an interface of four
# receive queues (a dummy one this test makes) as RSS-capable, so the client binds a second connection to its session
# (SESSION_SETUP with BINDING, signed with the session's key, its own channel key after). A copy through the mount is
# byte-equal; when one channel's connection is cut, the mount goes on over the other and the next copy is too.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no GLOBAL_CAP_MULTI_CHANNEL, or an interface list without the bound
#     address or without RSS: the client opens no second channel
#   * a binding refused (signature with the wrong key, a wrong channel key):
#     no channel bound, the client's "Extra Channels" 0
#   * answers on the wrong channel or signed with the wrong key: the copy
#     hangs or differs
#   * the loss of a channel ending the session: the mount gone, the copy after
#     it failed
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, multichannel with the kernel's client ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate smbmc
# An interface of this test's own, its address in a private block no machine here uses, so the mount and the
# listener meet on it alone.
IF="slmc$$"; IF=${IF:0:15}; ADDR=10.213.$(( $$ % 200 + 20 )).1
MNT=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    sudo -n ip link del "$IF" 2>/dev/null
    daemon_stop
}
trap cleanup EXIT
if ! sudo -n ip link add "$IF" numrxqueues 4 numtxqueues 4 type dummy 2>/dev/null; then
    echo "  SKIP: no dummy interfaces here (ip link add ... type dummy)"; exit 0
fi
sudo -n ip addr add "$ADDR/32" dev "$IF" && sudo -n ip link set "$IF" up
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1991)); PS=$((SL_PORT_BASE + 1992)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
"$BIN" create storage smbmc -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "$ADDR:$PS" -s >"$T/create.out" 2>&1 \
    || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/$ADDR/$PS") 2>/dev/null && break; sleep 0.1; done
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

MNT=$(mktemp -d /tmp/socketley-cifs-XXXXXX)
if ! sudo -n mount -t cifs "//$ADDR/fotos" "$MNT" \
        -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,uid=$(id -u),gid=$(id -g),cache=none,multichannel,max_channels=2" \
        >"$T/mount.out" 2>&1; then
    grep -qi 'no such device\|unknown filesystem' "$T/mount.out" && { echo "  SKIP: the kernel has no cifs"; exit 0; }
    FAIL=1; echo "  FAIL [mount]: $(cat "$T/mount.out")"; rmdir "$MNT"; MNT=""; drive_done; exit 1
fi
stat_of() { "$BIN" stats smbmc | sed -n "s/^$1://p" | awk '{s+=$1} END {print s+0}'; }
debug() { sudo -n cat /proc/fs/cifs/DebugData 2>/dev/null; }
# What S3 reads of KEY once the drive committed it: the kernel's client closes a file a second after the last use
# (closetimeo), and the close commits it.
committed() {
    local key=$1 want=$2 _
    for _ in $(seq 1 100); do
        s3 "$ANN" -o "$T/s3.out" "$U/fotos/$key"
        [ "$(sha "$T/s3.out")" = "$want" ] && break
        sleep 0.1
    done
    sha "$T/s3.out"
}
for _ in $(seq 1 100); do [ "$(stat_of share_smb_channels_bound)" -ge 1 ] && break; sleep 0.1; done
check "the client bound a second connection to its session" "$(stat_of share_smb_channels_bound)" 1
check "it saw the bound address as an RSS interface" "$(debug | grep -B1 "IPv4: $ADDR\$" | grep -c 'Capabilities: rss')" 1
check "and holds two channels" "$(debug | sed -n 's/.*Allocated channels: \([0-9]*\).*/\1/p' | head -1)" 2

head -c $((24 << 20)) /dev/urandom > "$T/big"
cp "$T/big" "$MNT/big.bin" && sync
check "a copy through both channels is the object S3 reads" "$(committed big.bin "$(sha "$T/big")")" "$(sha "$T/big")"
cat "$MNT/big.bin" > "$T/big.back" 2>/dev/null
check "and reads back the same" "$(sha "$T/big.back")" "$(sha "$T/big")"

# One channel's connection cut (the client's end, as a lost link is): the session lives on over the other.
ports=$(ss -Htn state established dst "$ADDR" "( dport = :$PS )" | awk '{print $3}' | sed 's/.*://' | sort -n)
check "two connections stand to the server" "$(echo "$ports" | grep -c .)" 2
cut_port=$(echo "$ports" | tail -1)
sudo -n ss -K dst "$ADDR" "( dport = :$PS and sport = :$cut_port )" >/dev/null 2>&1
check "the cut connection is gone" \
    "$(ss -Htn state established dst "$ADDR" "( dport = :$PS )" | awk '{print $3}' | grep -c ":$cut_port\$")" 0
head -c $((8 << 20)) /dev/urandom > "$T/after"
cp "$T/after" "$MNT/after.bin" 2>"$T/cp.err" && sync
check "with a channel cut, the mount goes on and the next copy is whole" "$(committed after.bin "$(sha "$T/after")")" \
    "$(sha "$T/after")"
check "the first file is still read through it" "$(cat "$MNT/big.bin" 2>/dev/null | sha256sum | cut -d' ' -f1)" "$(sha "$T/big")"

drive_done
