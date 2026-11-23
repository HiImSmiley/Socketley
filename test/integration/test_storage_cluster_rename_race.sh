#!/usr/bin/env bash
# Integration test: a rename that reaches a node after a newer write of its old name does not take that write away.
# Three nodes; B is down while A renames f.txt to g.txt (its 'v' waits in A's queue for B); A goes down, and C writes
# f.txt anew; B comes up and has C's f.txt first, then A comes up and its 'v' arrives. The old name's removal is
# stamped with when the renamed bytes were written, so B keeps C's newer f.txt, as A and C do.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the 'v' record's removal stamped with the receiver's now: B drops C's newer f.txt, and the nodes differ for good
#     (the removal is another node's change, which no node sends on)
#   * the rename not carried at all: g.txt missing on B
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage cluster, a late rename and a newer write of its old name ==="
daemon_isolate clrace
trap 'for r in rca rcb rcc; do "$BIN" stop "$r" >/dev/null 2>&1; "$BIN" remove "$r" >/dev/null 2>&1; done; daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PA=$((SL_PORT_BASE + 1961)); PB=$((SL_PORT_BASE + 1962)); PC=$((SL_PORT_BASE + 1963))
NODE_SK="cluster/race/node/secret"
printf '[ann]\n%s:%s\nadmin = true\n' "$KA" "$SA" > "$T/creds"
for n in rca rcb rcc; do
    printf 'self %s\nnode rca http://127.0.0.1:%s\nnode rcb http://127.0.0.1:%s\nnode rcc http://127.0.0.1:%s\nkey AKIACLUSTERRACE00001 %s\n' \
        "$n" "$PA" "$PB" "$PC" "$NODE_SK" > "$T/$n.cluster"
done
for n in rca:$PA:a rcb:$PB:b rcc:$PC:c; do
    IFS=: read -r name port dir <<<"$n"
    "$BIN" create storage "$name" -p "$port" --dir "$T/$dir" --credentials "$T/creds" --nodes "$T/$name.cluster" -s \
        >/dev/null 2>&1 || { echo "  FAIL [create]: $name was not created"; exit 1; }
done
up() { local _; for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/")" != 000 ] && return 0; sleep 0.1; done; return 1; }
for p in "$PA" "$PB" "$PC"; do up "$p"; done
A="http://127.0.0.1:$PA"; B="http://127.0.0.1:$PB"; C="http://127.0.0.1:$PC"
code() { s3 "$ANN" -o /dev/null -w '%{http_code}' -I "$1"; }
wait_for() { local _; for _ in $(seq 1 150); do "$@" && return 0; sleep 0.1; done; return 1; }
is() { [ "$(s3 "$ANN" "$1" 2>/dev/null)" = "$2" ]; }
gone() { [ "$(code "$1")" = 404 ]; }

s3 "$ANN" -o /dev/null -X PUT "$A/fotos"
wait_for bash -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' --aws-sigv4 aws:amz:us-east-1:s3 -u '$ANN' -I '$B/fotos')\" = 200 ]"
printf 'old' | s3 "$ANN" -o /dev/null -X PUT --data-binary @- "$A/fotos/f.txt"
wait_for is "$B/fotos/f.txt" old && wait_for is "$C/fotos/f.txt" old
check "the file is on every node" "$(s3 "$ANN" "$B/fotos/f.txt")$(s3 "$ANN" "$C/fotos/f.txt")" oldold

# B down; A renames, which C takes at once and B's queue keeps.
"$BIN" stop rcb >/dev/null 2>&1
moved=$(s3 "$ANN" -D - -o /dev/null -X PUT -H 'x-amz-copy-source: /fotos/f.txt' -H 'x-socketley-move: true' \
        "$A/fotos/g.txt" | grep -ci '^x-socketley-moved: true')
check "A renames f.txt to g.txt" "$moved" 1
wait_for is "$C/fotos/g.txt" old && wait_for gone "$C/fotos/f.txt"
check "C has the rename" "$(s3 "$ANN" "$C/fotos/g.txt") $(code "$C/fotos/f.txt")" "old 404"

# A down with its 'v' for B unsent; C writes the old name anew, and B has that first.
sleep 0.2
"$BIN" stop rca >/dev/null 2>&1
printf 'newer' | s3 "$ANN" -o /dev/null -X PUT --data-binary @- "$C/fotos/f.txt"
"$BIN" start rcb >/dev/null 2>&1; up "$PB"
wait_for is "$B/fotos/f.txt" newer
check "B has C's newer f.txt before the rename reaches it" "$(s3 "$ANN" "$B/fotos/f.txt")" newer

# A comes back, and its rename reaches B.
"$BIN" start rca >/dev/null 2>&1; up "$PA"
wait_for is "$B/fotos/g.txt" old
check "the rename reaches B" "$(s3 "$ANN" "$B/fotos/g.txt")" old
sleep 2
check "and B keeps the newer f.txt, as C does" "$(s3 "$ANN" "$B/fotos/f.txt") $(s3 "$ANN" "$C/fotos/f.txt")" "newer newer"
wait_for is "$A/fotos/f.txt" newer
check "A has it too" "$(s3 "$ANN" "$A/fotos/f.txt")" newer
drive_done
