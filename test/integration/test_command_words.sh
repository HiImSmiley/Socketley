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

# A Raft member's name is written into every member's log and placement listing (audit full-4d 11c).
mkdir -p "$T/rafthome"
out=$(HOME="$T/rafthome" SOCKETLEY_SOCKET="$T/raftname.sock" timeout 5 "$BIN" daemon --raft-listen 127.0.0.1:$((P+7)) --raft-insecure --raft-init \
      --raft-name $'n\x1b[2Jode' 2>&1); rc=$?
HOME="$T/rafthome" SOCKETLEY_SOCKET="$T/raftname.sock" "$BIN" daemon stop >/dev/null 2>&1
expect "a daemon whose --raft-name holds an escape does not start" "$rc" "1"
has "and says why" "$out" "--raft-name: a name holds no control character"

# ─── import: a field is held to what its flag is held to (audit full-4d 11b) ─
"$BIN" create proxy ip -p $((P+8)) --backend 127.0.0.1:1 --health-path /up >/dev/null 2>&1 || bad "a proxy is made" "$(tail -2 "$SOCKETLEY_DLOG")"
out=$("$BIN" import ip '{"health_path":"up"}' 2>&1); rc=$?
expect "import refuses a health_path without its slash, as --health-path does" "$rc $(field ip health_path)" "1 /up"
has "and names the field" "$out" '"health_path": must begin with'
out=$("$BIN" import ip '{"health_path":"/a b"}' 2>&1); rc=$?
expect "and one with a space" "$rc $(field ip health_path)" "1 /up"
out=$("$BIN" import ip '{"index":"../../etc/passwd"}' 2>&1); rc=$?
expect "a proxy's index with a path in it is refused" "$rc $(field ip index)" "1 "
expect "a health_path a flag would take is taken" "$("$BIN" import ip '{"health_path":"/ready"}' >/dev/null 2>&1; echo $?) $(field ip health_path)" "0 /ready"
mkdir -p "$T/webroot"
"$BIN" create web iw -p $((P+9)) --root "$T/webroot" >/dev/null 2>&1 || bad "a web runtime is made" "$(tail -2 "$SOCKETLEY_DLOG")"
out=$("$BIN" import iw '{"fallback":"../outside.html"}' 2>&1); rc=$?
expect "a web fallback that leaves the root is refused" "$rc $(field iw fallback)" "1 "
out=$("$BIN" import iw '{"index":"sub/index.html"}' 2>&1); rc=$?
expect "and an index that is a path" "$rc $(field iw index)" "1 "
expect "a fallback under the root is taken" "$("$BIN" import iw '{"fallback":"app.html"}' >/dev/null 2>&1; echo $?) $(field iw fallback)" "0 app.html"
"$BIN" create mail im --mail-domain import.example -p $((P+10)) >"$T/im.out" 2>&1 || bad "a mail runtime is made" "$(cat "$T/im.out")"
out=$("$BIN" import im '{"dkim_selector":"S1._domainkey.other"}' 2>&1); rc=$?
expect "a dkim_selector that is no label is refused" "$rc" "1"
has "in the words of its flag" "$out" '"dkim_selector": requires a name of lower-case letters, digits and hyphens'
expect "one that is a label is taken" "$("$BIN" import im '{"dkim_selector":"s2026"}' >/dev/null 2>&1; echo $?) $(field im dkim_selector)" "0 s2026"

mkdir -p "$T/stdir"
"$BIN" create storage is -p $((P+11)) --dir "$T/stdir" --access-key AKIDIMPORTTEST01 --secret-key importtestsecretimporttestsecret01 --nfs 127.0.0.1:$((P+12)) >"$T/is.out" 2>&1 || bad "a storage runtime is made" "$(cat "$T/is.out")"
for kv in 'nfs:70000' 'sftp:host:22' 'ftp:abc' 'ftps:0' 'smb:445,nope'; do
    k=${kv%%:*}; v=${kv#*:}
    out=$("$BIN" import is "{\"$k\":\"$v\"}" 2>&1); rc=$?
    expect "a storage's $k of $v is refused, as --$k refuses it" "$rc" "1"
    has "and names the field" "$out" "\"$k\": requires a port from 1 to 65535"
done
expect "the nfs it had is kept" "$(field is nfs)" "127.0.0.1:$((P+12))"
out=$("$BIN" import is '{"clamav":"clamd"}' 2>&1); rc=$?
expect "a clamav that is neither host:port nor a path is refused" "$rc" "1"
has "in the words of its flag" "$out" "\"clamav\": requires clamd's host:port"
out=$("$BIN" import is '{"shares":"shares.conf"}' 2>&1); rc=$?
expect "a relative share file is refused" "$rc $(field is shares)" "1 "
expect "a port a flag would take is taken" \
    "$("$BIN" import is "{\"sftp\":\"127.0.0.1:$((P+13))\",\"smb\":\"$((P+14)),seal\"}" >/dev/null 2>&1; echo $?) $(field is sftp) $(field is smb)" \
    "0 127.0.0.1:$((P+13)) $((P+14)),seal"

"$BIN" remove ip iw im is >/dev/null 2>&1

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

# ─── export writes a smarthost's password, as it writes every other secret (audit full-4d 11e) ─
"$BIN" create mail im --mail-domain export.example -p $((P+10)) --relay smtps://relayuser:relaysecret77@smtp.example.net:465 >"$T/im.out" 2>&1 \
    || bad "a mail runtime with a smarthost is made" "$(cat "$T/im.out")"
has "show hides the smarthost's password" "$("$BIN" show im)" "relayuser:***@smtp.example.net"
has "show --secrets prints it" "$("$BIN" show im --secrets)" "relayuser:relaysecret77@smtp.example.net"
(umask 022; "$BIN" export "$T/setup-mail" >"$T/export-mail.out" 2>&1); rc=$?
has "the export holds the smarthost's password" "$(cat "$T/setup-mail/runtimes/im.lua" 2>/dev/null)" "relaysecret77"
case "$(cat "$T/setup-mail/runtimes/im.lua" 2>/dev/null)" in *':***@'*) bad "and no ***" "$(grep relay "$T/setup-mail/runtimes/im.lua")" ;; *) ok "and no ***" ;; esac
expect "and the setup written makes the same runtime" "$rc $(cat "$T/export-mail.out")" "0 "

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
