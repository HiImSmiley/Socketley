#!/usr/bin/env bash
# Integration test: socketley.storage.versions, .restore, .sessions and .disconnect from a script (share_P76 §13,
# "Aufrufe socketley.storage.sessions/disconnect/versions/restore"): storage_rpc v5 had them for other runtimes, and
# the Lua API gave a script none: they were no functions of socketley.storage, and a call of one raised.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * versions not listing a key's versions newest first, or without latest, its id, size and etag
#   * restore not making an older version the latest again, as S3 then reads it
#   * a call shaped wrongly hanging or raising instead of answering nil and its usage
#   * sessions or disconnect served to another runtime's script, which is no admin of the drives
#   * a bucket of another runtime reached without a principal, or a principal not passed on to be judged
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
exec 2>&1

echo "=== Integration: socketley.storage versions, restore, sessions and disconnect from a script ==="
for tool in curl python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "  SKIP: $tool is not available"; echo "  0 passed, 0 failed"; exit 0; }
done
daemon_isolate stglver
PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1975))

cat > "$T/server.lua" <<'LUA'
local function say(id, ...) self.send(id, table.concat({...}, " ")) end
local function show(v) return tostring(v) end
function on_client_message(client_id, msg)
    local w = {}
    for x in msg:gmatch("%S+") do w[#w + 1] = x end
    local cmd = w[1]
    if cmd == "versions" then
        local v, code, message = socketley.storage.versions("lvstg", w[2], w[3])
        if not v then return say(client_id, "err", show(code)) end
        local out = { "n=" .. #v }
        for _, x in ipairs(v) do
            out[#out + 1] = (x.latest and "L" or "-") .. ":" .. x.size .. ":" .. show(#x.version_id > 0) .. ":" .. show(#x.etag > 0)
        end
        say(client_id, table.concat(out, " "))
    elseif cmd == "oldest" then
        local v = socketley.storage.versions("lvstg", w[2], w[3])
        say(client_id, v and v[#v].version_id or "none")
    elseif cmd == "restore" then
        local r, code = socketley.storage.restore("lvstg", w[2], w[3], w[4])
        say(client_id, show(r), show(code))
    elseif cmd == "sessions" then
        local r, code = socketley.storage.sessions("lvstg")
        say(client_id, show(r), show(code))
    elseif cmd == "disconnect" then
        local r, code = socketley.storage.disconnect("lvstg", "someone")
        say(client_id, show(r), show(code))
    elseif cmd == "principal" then
        local v, code, message = socketley.storage.versions("lvstg", "other", "a.txt", { principal = "not-a-token" })
        say(client_id, show(v), show(code), show(message))
    elseif cmd == "badshape" then
        local r, why = socketley.storage.versions("lvstg", "lvsrv-docs")
        say(client_id, show(r), show(why))
    end
end
LUA

"$BIN" create storage lvstg -p "$P" --dir "$T/stg" --anonymous -s >/dev/null 2>&1
S="http://127.0.0.1:$P"
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$S/")" = 200 ] && break; sleep 0.1; done
for b in lvsrv-docs other; do
    curl -s -o /dev/null -X PUT "$S/$b"
    curl -s -o /dev/null -X PUT --data '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>' "$S/$b?versioning"
done
curl -s -o /dev/null -X PUT --data-binary 'one' "$S/lvsrv-docs/a.txt"
curl -s -o /dev/null -X PUT --data-binary 'two!' "$S/lvsrv-docs/a.txt"
curl -s -o /dev/null -X PUT --data-binary 'x' "$S/other/a.txt"
"$BIN" create server lvsrv -p $((P + 1)) --lua "$T/server.lua" -s >/dev/null 2>&1
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$((P + 1))") 2>/dev/null && break; sleep 0.1; done

ask() {
    python3 - "$((P + 1))" "$1" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.settimeout(8)
s.sendall(sys.argv[2].encode() + b"\n")
buf = b""
try:
    while b"\n" not in buf:
        d = s.recv(65536)
        if not d:
            break
        buf += d
    print(buf.split(b"\n")[0].decode(errors="replace"))
except socket.timeout:
    print("TIMEOUT")
PY
}

# Before, every one of these raised in the handler (no such function), which answered nothing.
check "versions lists the key's two, the latest first, each with its id, size and etag" \
      "$(ask "versions lvsrv-docs a.txt")" "n=2 L:4:true:true -:3:true:true"
vid=$(ask "oldest lvsrv-docs a.txt")
check "restore makes the older version the latest again" "$(ask "restore lvsrv-docs a.txt $vid")" "true nil"
check "and S3 reads it" "$(curl -s "$S/lvsrv-docs/a.txt")" "one"
check "a bucket of another runtime is not reached without a principal" "$(ask "versions other a.txt")" "err AccessDenied"
check "a principal is judged, one the storage's idp does not know refused as such" \
      "$(ask principal | grep -c '^nil AccessDenied the principal is no access token')" 1
check "a call shaped wrongly answers nil and its usage" \
      "$(ask badshape | grep -c 'usage: socketley.storage.versions(runtime, bucket, key')" 1
check "sessions are no other runtime's to see" "$(ask sessions)" "nil AccessDenied"
check "nor to end" "$(ask disconnect)" "nil AccessDenied"

"$BIN" stop lvsrv >/dev/null 2>&1; "$BIN" stop lvstg >/dev/null 2>&1
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
