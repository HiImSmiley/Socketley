#!/usr/bin/env bash
# Integration test: a storage cluster's network drives. A file renamed over SMB on one node is renamed on the other
# without its bytes going again (the change kind 'v'), a file's attributes set on one are the other's, and a named
# stream written on one is read on the other.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a rename sent as PUT + DELETE: the 20 MiB file's bytes counted again in cluster_sent_bytes
#   * the 'v' record refused or not made: the new name missing on the other node, or the old one still there
#   * the file layer's fields not sent ('l' fs): the hidden attribute missing on the other node
#   * a named stream not sent ('a'): the stream unread on the other node
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage cluster, the drives' renames, attributes and streams ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate drcluster
trap 'for r in dca dcb; do "$BIN" stop "$r" >/dev/null 2>&1; "$BIN" remove "$r" >/dev/null 2>&1; done; daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PA=$((SL_PORT_BASE + 1951)); PB=$((SL_PORT_BASE + 1953))
SA_=$((SL_PORT_BASE + 1952)); SB_=$((SL_PORT_BASE + 1954))
NODE_SK="drive/cluster/node/secret"
printf '[ann]\n%s:%s\nadmin = true\n' "$KA" "$SA" > "$T/creds"
for n in dca dcb; do
    printf 'self %s\nnode dca http://127.0.0.1:%s\nnode dcb http://127.0.0.1:%s\nkey AKIADRIVECLUSTER0001 %s\n' \
        "$n" "$PA" "$PB" "$NODE_SK" > "$T/$n.cluster"
done
"$BIN" create storage dca -p "$PA" --dir "$T/a" --credentials "$T/creds" --nodes "$T/dca.cluster" \
    --smb "127.0.0.1:$SA_" -s >/dev/null 2>&1 &&
"$BIN" create storage dcb -p "$PB" --dir "$T/b" --credentials "$T/creds" --nodes "$T/dcb.cluster" \
    --smb "127.0.0.1:$SB_" -s >/dev/null 2>&1 || { echo "  FAIL [create]: the nodes were not created"; exit 1; }
for p in "$PA" "$PB"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p/")" != 000 ] && break; sleep 0.1; done
done
A="http://127.0.0.1:$PA"; B="http://127.0.0.1:$PB"
smb_on() { local port=$1 cmds=$2; smbclient "//127.0.0.1/fotos" -p "$port" -U "$KA%$SA" -m SMB3_11 -c "$cmds" 2>&1; }
stat_of() { "$BIN" stats "$1" | sed -n "s/^$2://p" | awk '{s+=$1} END {print s+0}'; }
there() { [ "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -I "$1")" = 200 ]; }
wait_for() { local _; for _ in $(seq 1 100); do "$@" && return 0; sleep 0.1; done; return 1; }

s3 "$ANN" -o /dev/null -X PUT "$A/fotos"
wait_for there "$B/fotos"
head -c $((20 << 20)) /dev/urandom > "$T/big.bin"
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/big.bin" "$A/fotos/big.bin"
wait_for there "$B/fotos/big.bin"
check "the file reached the other node" "$(s3 "$ANN" "$B/fotos/big.bin" | sha256sum | cut -c1-16)" "$(sha "$T/big.bin" | cut -c1-16)"

# The first copy counted before the rename: a runtime's figures reach the daemon a second or so later.
for _ in $(seq 1 50); do [ "$(stat_of dca cluster_sent_bytes)" -ge $((20 << 20)) ] && break; sleep 0.2; done
before=$(stat_of dca cluster_sent_bytes)
smb_on "$SA_" 'rename big.bin moved.bin' >/dev/null
wait_for there "$B/fotos/moved.bin"
check "a rename over SMB is the other node's too" "$(s3 "$ANN" "$B/fotos/moved.bin" | sha256sum | cut -c1-16)" \
    "$(sha "$T/big.bin" | cut -c1-16)"
wait_for bash -c "! curl -s -o /dev/null -w '%{http_code}' --aws-sigv4 aws:amz:us-east-1:s3 -u '$ANN' -I '$B/fotos/big.bin' | grep -q 200"
check "and the old name is gone there" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -I "$B/fotos/big.bin")" 404
# A runtime's figures are told the daemon every second or so.
for _ in $(seq 1 50); do [ "$(stat_of dcb cluster_moves_in)" -ge 1 ] && break; sleep 0.2; done
sleep 1
sent=$(( $(stat_of dca cluster_sent_bytes) - before ))
check "without its bytes going again (under 1 MiB sent for the rename)" "$([ "$sent" -lt $((1 << 20)) ] && echo yes || echo "no: $sent")" yes
check "the other node renamed it itself" "$(stat_of dcb cluster_moves_in)" 1

# A file's attributes and a named stream, set on one node, are the other's.
echo 'small' > "$T/s.txt"
smb_on "$SA_" "put $T/s.txt s.txt" >/dev/null
wait_for there "$B/fotos/s.txt"
smb_on "$SA_" 'setmode s.txt +h' >/dev/null
wait_for bash -c "smbclient //127.0.0.1/fotos -p $SB_ -U '$KA%$SA' -m SMB3_11 -c 'allinfo s.txt' 2>&1 | grep -q 'attributes: .*H'"
check "a hidden attribute set on one node shows on the other" \
    "$(smb_on "$SB_" 'allinfo s.txt' | grep -c 'attributes: .*H')" 1
# A file's dead properties (WebDAV PROPPATCH) are a named stream of it, in the stream area, as an alternate data
# stream is; smbclient takes no stream name on a cluster's share, which is a DFS root, so WebDAV sets one.
cat > "$T/prop.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:socketley-test"><D:set><D:prop><Z:note>from node a</Z:note></D:prop></D:set></D:propertyupdate>
XML
curl -s -o /dev/null -u "$KA:$SA" -X PROPPATCH -H 'Content-Type: application/xml' --data-binary @"$T/prop.xml" "$A/~dav/fotos/s.txt"
propfind() { curl -s -u "$KA:$SA" -X PROPFIND -H 'Depth: 0' -H 'Content-Type: application/xml' \
                 --data '<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>' "$1/~dav/fotos/s.txt"; }
check "the property is set on the node that was asked" "$(propfind "$A" | grep -c 'from node a')" 1
wait_for bash -c "curl -s -u '$KA:$SA' -X PROPFIND -H 'Depth: 0' --data '<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>' '$B/~dav/fotos/s.txt' | grep -q 'from node a'"
check "a named stream written on one node is read on the other" "$(propfind "$B" | grep -c 'from node a')" 1
drive_done
