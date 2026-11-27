#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and state directory
# Integration test: a command's words reach the daemon as they were typed, and none with a control character is kept
# (audit full-4d 2, 4, 5 and 7).
#
#   restart    `restart <name> <flags>` hands each word to edit whole: a value with a space in it was split at the space,
#              and its second word read as a flag when it began with a dash
#   control    create, edit and import take no word with a control character: a line break in --tls-rpt was a record of
#              its own in the zone, one in --health-path a header of its own in every check
#   text       --instructions alone keeps its line breaks
#   plan       a name of the longest length a runtime may have is planned, where its scratch name was one too long
#   cluster    `daemon --cluster "<dir with a space>"` joins that directory, not the one its first word names
#   export     `socketley export` writes a runtime's file for its owner alone, as its state file is: it holds its secrets
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: ${2:0:300}" ;; esac; }
field() { "$BIN" show "$1" 2>/dev/null | python3 -c "import sys,json; print(json.load(sys.stdin).get('$2',''))" 2>/dev/null; }

echo "=== Integration: a command's words, whole and without control characters ==="
daemon_isolate cmdwords
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1700))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
mkdir -p "$T/site one" "$T/a --max-connections 1"

# ─── restart ────────────────────────────────────────────────────────────────
"$BIN" create server s -p "$P" --max-connections 50 >/dev/null 2>&1 || bad "a server is made" "$(tail -2 "$SOCKETLEY_DLOG")"
out=$("$BIN" restart s --http "$T/site one" 2>&1); rc=$?
expect "restart takes a value with a space in it" "$rc ${out:0:80}" "0 "
expect "and keeps it whole" "$(field s http_dir)" "$T/site one"
out=$("$BIN" restart s --http "$T/a --max-connections 1" 2>&1); rc=$?
expect "a value whose second word looks like a flag is a value" "$rc $(field s http_dir)" "0 $T/a --max-connections 1"
expect "and sets no flag" "$(field s max_connections)" "50"
expect "restart without flags still starts it" "$("$BIN" restart s >/dev/null 2>&1; echo $?) $(field s was_running)" "0 True"

# ─── control characters ─────────────────────────────────────────────────────
out=$("$BIN" create server c1 -p $((P+1)) --http $'/tmp/a\nb' 2>&1); rc=$?
expect "create refuses a value with a line break" "$rc" "1"
has "and names the flag" "$out" "--http: a flag and its value hold no control character"
expect "and makes nothing" "$("$BIN" show c1 >/dev/null 2>&1; echo $?)" "1"
out=$("$BIN" create proxy p1 -p $((P+2)) --backend 127.0.0.1:1 --health-check http --health-path $'/h HTTP/1.0\r\nX-Injected: 1\r\n\r\n' 2>&1); rc=$?
expect "a --health-path that would write header lines is refused" "$rc $("$BIN" show p1 >/dev/null 2>&1; echo $?)" "1 1"
out=$("$BIN" create proxy p2 -p $((P+2)) --backend 127.0.0.1:1 --health-path '/h HTTP/1.0' 2>&1); rc=$?
expect "and one with a space, which ends the request line" "$rc" "1"
out=$("$BIN" edit s --log $'/tmp/cmdwords\x1b[31m.log' 2>&1); rc=$?
expect "edit refuses an escape in a value" "$rc $(field s log_file)" "1 "
out=$("$BIN" import s '{"http_dir":"/tmp/a\nb"}' 2>&1); rc=$?
expect "import refuses an escaped line break in a field" "$rc" "1"
has "and names the field" "$out" '"http_dir": a value holds no control character'
expect "and changes nothing" "$(field s http_dir)" "$T/a --max-connections 1"
out=$("$BIN" import s '{"http_dir":"/tmp/a\u001bb"}' 2>&1); rc=$?
expect "and one written as \\u001b" "$rc $(field s http_dir)" "1 $T/a --max-connections 1"
expect "a document without one is taken" "$("$BIN" import s "{\"http_dir\":\"$T/site one\"}" >/dev/null 2>&1; echo $?) $(field s http_dir)" "0 $T/site one"

# ─── the one text that has lines ────────────────────────────────────────────
printf 'k1 secretsecretsecretsecretsecret00 admin\n' > "$T/keys"
"$BIN" create mcp m -p $((P+3)) --keys "$T/keys" --instructions $'line one\nline two' >/dev/null 2>&1
expect "--instructions keeps its line break" "$(field m instructions)" $'line one\nline two'
expect "and an import of what show printed takes it back" "$("$BIN" show m | "$BIN" import m >/dev/null 2>&1; echo $?) $(field m instructions | wc -l)" "0 2"
out=$("$BIN" create mcp m2 -p $((P+5)) --keys "$T/keys" --instructions $'a\rb' 2>&1); rc=$?
expect "but no carriage return" "$rc $("$BIN" show m2 >/dev/null 2>&1; echo $?)" "1 1"

# ─── plan, which `socketley --lua` asks before it makes a runtime ───────────
long=$(printf 'n%.0s' $(seq 1 128))
out=$(python3 - "$SOCKETLEY_SOCKET" "plan server $long -p $((P+6))" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n")
got = b""
while not got[1:].endswith(b"\0"):
    part = s.recv(65536)
    if not part:
        break
    got += part
print(got[0], got[1:].rstrip(b"\0").decode()[:4000])
PY
)
expect "a name of 128 characters is planned under its own name" \
    "${out%% *} $(printf '%s' "${out#* }" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["name"]))' 2>/dev/null)" "0 128"

# ─── daemon --cluster with a space ──────────────────────────────────────────
mkdir -p "$T/cl dir" "$T/cl"
"$BIN" daemon --name words >/dev/null 2>&1
out=$("$BIN" daemon --cluster "$T/cl dir" 2>&1); rc=$?
for _ in $(seq 1 40); do [ -e "$T/cl dir/words.json" ] && break; sleep 0.1; done
expect "a cluster directory with a space in its name is joined" "$rc $([ -e "$T/cl dir/words.json" ] && echo there || echo missing)" "0 there"
expect "and not the directory its first word names" "$([ -e "$T/cl/words.json" ] && echo there || echo none)" "none"

# ─── export ─────────────────────────────────────────────────────────────────
"$BIN" stop s >/dev/null 2>&1; "$BIN" remove s m m2 c1 p1 p2 >/dev/null 2>&1
"$BIN" create storage f -p $((P+4)) --dir "$T/f" --access-key AKIACMDWORDS00000000 --secret-key cmdwordssecretkeycmdwordssecretkey000000 >/dev/null 2>&1 \
    || bad "a storage is made" "$(tail -2 "$SOCKETLEY_DLOG")"
(umask 022; "$BIN" export "$T/setup" >"$T/export.out" 2>&1)
has "the export holds the storage's secret key" "$(cat "$T/setup/runtimes/f.lua" 2>/dev/null)" "cmdwordssecretkeycmdwordssecretkey000000"
expect "in a file its owner alone reads" "$(stat -c %a "$T/setup/runtimes/f.lua" 2>/dev/null)" "600"
expect "and the setup's own file likewise" "$(stat -c %a "$T/setup/config.lua" 2>/dev/null)" "600"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
