#!/usr/bin/env bash
# Integration test: the shares of a storage cluster are DFS roots (MS-DFSC) whose targets are the share on every node.
# Two nodes on 127.0.0.1 and 127.0.0.2, SMB on one port: each answers FSCTL_DFS_GET_REFERRALS with itself first, by
# the name it was asked by, then the other; the share's tree says DFS, and a DFS client's paths (\\host\share\file
# with SMB2_FLAGS_DFS_OPERATIONS) reach the file. When the first node is gone, the client goes on at the next target
# of the referral it holds and reads the same file there. A runtime of no cluster has no DFS.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no referral, or one without the other node, or this node named as no
#     client can reach it (its NetBIOS name)
#   * the tree not saying DFS, or a DFS path not having its server\share taken
#     off (the file not found)
#   * the other node not serving the share's file (no failover to go to)
#   * DFS offered by a runtime of no cluster
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage cluster, its shares as DFS roots ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
(exec 3<>/dev/tcp/127.0.0.2/1) 2>&1 | grep -q 'Cannot assign' && { echo "  SKIP: 127.0.0.2 is no address here"; exit 0; }
daemon_isolate smbdfs
trap 'for r in dfa dfb dfc; do "$BIN" stop "$r" >/dev/null 2>&1; "$BIN" remove "$r" >/dev/null 2>&1; done; daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PA=$((SL_PORT_BASE + 1981)); PB=$((SL_PORT_BASE + 1982)); PC=$((SL_PORT_BASE + 1983))
PS=$((SL_PORT_BASE + 1984)); PSC=$((SL_PORT_BASE + 1985))
printf '[ann]\n%s:%s\nadmin = true\n' "$KA" "$SA" > "$T/creds"
for n in dfa dfb; do
    printf 'self %s\nnode dfa http://127.0.0.1:%s\nnode dfb http://127.0.0.2:%s\nkey AKIADRIVECLUSTER0001 %s\n' \
        "$n" "$PA" "$PB" "drive/dfs/node/secret" > "$T/$n.cluster"
done
# Each node on an address of its own, as two machines are.
"$BIN" create storage dfa -p "$PA" --bind 127.0.0.1 --dir "$T/a" --credentials "$T/creds" --nodes "$T/dfa.cluster" \
    --smb "127.0.0.1:$PS" -s >"$T/create.out" 2>&1 &&
"$BIN" create storage dfb -p "$PB" --bind 127.0.0.2 --dir "$T/b" --credentials "$T/creds" --nodes "$T/dfb.cluster" \
    --smb "127.0.0.2:$PS" -s >>"$T/create.out" 2>&1 &&
"$BIN" create storage dfc -p "$PC" --dir "$T/c" --credentials "$T/creds" --smb "127.0.0.1:$PSC" -s >>"$T/create.out" 2>&1 \
    || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for h in "127.0.0.1:$PA" "127.0.0.2:$PB" "127.0.0.1:$PC"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://$h/")" != 000 ] && break; sleep 0.1; done
done
there() { [ "$(s3 "$ANN" -o /dev/null -w '%{http_code}' -I "$1")" = 200 ]; }
wait_for() { local _; for _ in $(seq 1 100); do "$@" && return 0; sleep 0.1; done; return 1; }
A="http://127.0.0.1:$PA"; B="http://127.0.0.2:$PB"
s3 "$ANN" -o /dev/null -X PUT "$A/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'one file, two nodes' "$A/fotos/f.txt"
wait_for there "$B/fotos/f.txt" || echo "  (f.txt did not reach dfb)"
s3 "$ANN" -o /dev/null -X PUT "http://127.0.0.1:$PC/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'alone' "http://127.0.0.1:$PC/fotos/f.txt"
lib() { "$PY" "$HERE/lib_smb_dfs.py" "$1" "$KA" "$SA" "$2" "$3" 2>&1; }
val() { sed -n "s/^$2 //p" <<<"$1"; }

a=$(lib "$PS" 127.0.0.1 refer)
check "a cluster's share is a DFS root" "$(val "$a" root)" True
check "its targets: this node by the name it was asked by, then the other" "$(val "$a" targets)" \
    '\127.0.0.1\fotos,\127.0.0.2\fotos'
check "held for five minutes" "$(val "$a" ttl)" 300
check "the share's tree says DFS" "$(val "$a" dfs)" True
check "a DFS path reaches the file" "$(val "$a" read)" "one file, two nodes"
b=$(lib "$PS" 127.0.0.2 refer)
check "the other node names itself first" "$(val "$b" targets)" '\127.0.0.2\fotos,\127.0.0.1\fotos'
check "and serves the same file" "$(val "$b" read)" "one file, two nodes"

"$BIN" stop dfa >/dev/null 2>&1
f=$(val "$a" targets | lib "$PS" 127.0.0.1 follow)
check "with the first node gone, the client goes on at the next target" "$(val "$f" served)" 127.0.0.2
check "and reads the file there" "$(val "$f" read)" "one file, two nodes"

c=$(lib "$PSC" 127.0.0.1 refer)
check "a runtime of no cluster has no DFS: the referral is refused" "$(val "$c" refer)" 0xc000019c
check "and its tree does not say DFS" "$(val "$c" dfs)" False
grep -q Traceback <<<"$a$b$f$c" && { echo "  FAIL [python]: $a $b $f $c"; FAIL=$((FAIL+1)); }

drive_done
