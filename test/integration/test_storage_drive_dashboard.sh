#!/usr/bin/env bash
# Integration test: the dashboard's network-drive view as its page asks it -- POST /api/run with the words the
# Drives dialog sends ("verb <runtime> sessions --tsv", opens, shares): tab-separated rows without a head naming
# the smbclient session, the file it holds open and the shares; "disconnect <session>" ends the session, the next
# sessions list is empty. Without a session or without the page's header nothing is run.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * --tsv rows with a head, or other fields than the dialog splits (it shows them by position)
#   * a disconnect from the dashboard that ends nothing, or says otherwise than it did
#   * the drive verbs reachable without a session or from another site's request
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives in the dashboard (POST /api/run) ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
daemon_isolate drvdash
trap daemon_stop EXIT
T="$SOCKETLEY_TMPD"
M=$((SL_PORT_BASE + 1968))
ADMIN="AKIADASHDRIVEADMIN00:dashdriveadminsecretdashdriveadminsecr0"
printf '[admin]\nadmin = true\n%s\n' "$ADMIN" > "$T/dcreds"
printf 'daemon = { metrics_port = %s, dashboard_credentials = "%s" }\n' "$M" "$T/dcreds" > "$T/daemon.lua"
export SOCKETLEY_CONFIG="$T/daemon.lua"
daemon_start "$BIN"
D="http://127.0.0.1:$M"
for _ in $(seq 1 50); do curl -s -o /dev/null "$D/" && break; sleep 0.1; done
printf '[fotos]\nbucket = fotos\ncomment = the photos\n' > "$T/shares"
drive_start drvdash --shares "$T/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'held open' "$U/fotos/held.txt"
curl -s -o /dev/null -X POST -c "$T/jar" -u "$ADMIN" "$D/api/session"
api() {
    python3 -c 'import json, sys; print(json.dumps({"args": sys.argv[1:]}))' "$@" |
        curl -s -b "$T/jar" -H 'X-Socketley-Dashboard: 1' -H 'Content-Type: application/json' --data-binary @- "$D/api/run" |
        python3 -c 'import json, sys; d = json.load(sys.stdin); print(d["code"]); sys.stdout.write(d["out"])'
}

# An SMB session that holds a file open while the dashboard looks.
mkfifo "$T/go"
"$PY" - "$PS" "$KA" "$SA" "$T/go" <<'PY' >"$T/holder.out" 2>&1 &
import sys, uuid
from smbprotocol.connection import Connection
from smbprotocol.session import Session
from smbprotocol.tree import TreeConnect
from smbprotocol.open import Open, CreateDisposition, ImpersonationLevel, FileAttributes, CreateOptions
c = Connection(uuid.uuid4(), "127.0.0.1", int(sys.argv[1])); c.connect()
s = Session(c, sys.argv[2], sys.argv[3]); s.connect()
t = TreeConnect(s, r"\\127.0.0.1\fotos"); t.connect()
o = Open(t, "held.txt")
o.create(ImpersonationLevel.Impersonation, 0x120089, FileAttributes.FILE_ATTRIBUTE_NORMAL, 7,
         CreateDisposition.FILE_OPEN, CreateOptions.FILE_NON_DIRECTORY_FILE)
print("open", flush=True)
open(sys.argv[4]).read()
try:
    o.read(0, 4)
    print("still")
except Exception as e:
    print("cut")
PY
HOLDER=$!
for _ in $(seq 1 50); do grep -q open "$T/holder.out" && break; sleep 0.2; done

out=$(api verb drvdash sessions --tsv)
check "sessions --tsv over the API: answered" "$(head -1 <<<"$out")" 0
rows=$(sed 1d <<<"$out")
check "one row, no head" "$(grep -c . <<<"$rows") $(grep -c '^SHARD' <<<"$rows")" "1 0"
sid=$(cut -f2 <<<"$rows" | head -1)
check "the row names ann by her access key and the dialect, by position" "$(cut -f3 <<<"$rows") $(cut -f5 <<<"$rows" | grep -c '^3\.')" "$KA 1"
out=$(api verb drvdash opens --tsv)
check "opens --tsv: the file held open" "$(sed 1d <<<"$out" | awk -F'\t' '$4 == "fotos" && $5 == "held.txt" {n++} END {print n + 0}')" 1
out=$(api verb drvdash shares --tsv)
check "shares --tsv: the share and its bucket" "$(sed 1d <<<"$out" | awk -F'\t' '$1 == "fotos" && $2 == "fotos" {n++} END {print n + 0}')" 1
out=$(api verb drvdash disconnect "$sid")
check "disconnect from the dashboard says what it did" "$(sed 1d <<<"$out")" "disconnected 1 connection"
echo go > "$T/go"
wait "$HOLDER"
check "and the client's connection is cut" "$(tail -1 "$T/holder.out")" cut
check "the sessions list is empty after" "$(api verb drvdash sessions --tsv | sed 1d | grep -c .)" 0
check "without a session nothing is run" "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Socketley-Dashboard: 1' --data-binary '{"args":["verb","drvdash","sessions"]}' "$D/api/run")" 401
check "nor without the page's header" "$(curl -s -o /dev/null -w '%{http_code}' -b "$T/jar" --data-binary '{"args":["verb","drvdash","sessions"]}' "$D/api/run")" 403
drive_done
