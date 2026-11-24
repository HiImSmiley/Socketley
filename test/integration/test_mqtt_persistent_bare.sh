#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a broker's --persistent is a switch with a path it may be given. Alone, the snapshot is the one
# under the state directory; with a value that begins with a slash, that file; `on`, which asked for the first before
# flags took no on|off, is refused with what to write instead. The same in a setup's Lua and in what export writes.
# The "on" an older state kept for the first is read as its path, which show and the next save then have.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a bare --persistent refused for wanting a value (before the fix), or the flag after it taken for its path
#   * --persistent on taken -- as the default file, or by the CLI as a file called on where it was typed
#   * a path given not the file the snapshot is written to
#   * persistent = true refused by --lua, persistent = "on" taken, or export writing the path of another machine
#   * an older state's "on" not loaded as the file under the state directory, shown as on, or saved as on again
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_ready.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { [ "$2" = "$3" ] && ok "$1" || bad "$1" "got '$2', want '$3'"; }

echo "=== Integration: a broker's --persistent, alone or with a path ==="
daemon_isolate mqtt_persistent_bare
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1940))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
STATE=$("$BIN" ls >/dev/null 2>&1; grep -o 'state directory: .*' "$SOCKETLEY_DLOG" | tail -1 | sed 's/^state directory: //')
path_of() { "$BIN" show "$1" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("persistent_path", ""))'; }
# The snapshot a broker writes at its stop, once it holds a retained message.
# `stop` answers once the worker is told to go; the worker writes its last snapshot before it exits, which a slower
# disk makes a moment later (red 19/21 on the laptop VM, the file looked for at once).
written_to() { for _ in $(seq 1 100); do [ -s "$1" ] && return; sleep 0.1; done; }
stopped_with() {
    ready_tcp 127.0.0.1 "$2" || bad "$1 listens" "$(tail -3 "$SOCKETLEY_DLOG")"
    "$BIN" mqtt-pub "$1" --retain kept/one held >/dev/null 2>&1
    "$BIN" stop "$1" >/dev/null 2>&1
}

# Alone, and followed by another flag, which is still read as one.
out=$("$BIN" create mqtt a -p "$P" --persistent --anonymous -s 2>&1); rc=$?
check "a bare --persistent, the next flag after it, is taken" "$rc:$out" "0:"
DEF=$STATE/mqtt/a.snapshot
check "and asks for the file under the state directory, which show names" "$(path_of a)" "$DEF"
stopped_with a "$P"
written_to "$DEF"
check "where the broker writes its snapshot" "$([ -s "$DEF" ] && echo written)" "written"

# With a path.
out=$("$BIN" create mqtt b -p $((P+1)) --anonymous --persistent "$T/b.snap" -s 2>&1); rc=$?
check "--persistent with an absolute path is taken" "$rc:$out" "0:"
check "and is that file" "$(path_of b)" "$T/b.snap"
stopped_with b $((P+1))
written_to "$T/b.snap"
check "which the snapshot is written to" "$([ -s "$T/b.snap" ] && echo written)" "written"
mkdir -p "$T/here"
out=$(cd "$T/here" && "$BIN" create mqtt c -p $((P+2)) --anonymous --persistent rel.snap 2>&1); rc=$?
check "a relative path is made absolute where it was typed, as every path flag's" "$rc:$(path_of c)" "0:$T/here/rel.snap"

# on is refused.
out=$(cd "$T/here" && "$BIN" create mqtt d -p $((P+3)) --anonymous --persistent on 2>&1); rc=$?
check "--persistent on is refused with exit 1" "$rc" "1"
check "saying what to write instead" "$(echo "$out" | grep -c 'write --persistent without a value')" "1"
check "and makes no runtime" "$("$BIN" ls 2>/dev/null | awk '$2 == "d"' | wc -l)" "0"

# Lua: true for the flag alone, on refused, and export writes true for the file under the state directory.
S="$T/setup"; mkdir -p "$S"
cat > "$S/config.lua" <<EOF
runtimes = {
    { type = "mqtt", name = "e", port = $((P+4)), anonymous = true, persistent = true },
}
EOF
out=$("$BIN" --lua "$S/config.lua" 2>&1); rc=$?
check "persistent = true is taken by --lua" "$rc" "0"
check "as a bare --persistent" "$(path_of e)" "$STATE/mqtt/e.snapshot"
cat > "$S/on.lua" <<EOF
runtimes = {
    { type = "mqtt", name = "g", port = $((P+5)), anonymous = true, persistent = "on" },
}
EOF
out=$("$BIN" --lua "$S/on.lua" 2>&1); rc=$?
check "persistent = \"on\" is refused" "$rc $(echo "$out" | grep -c 'write persistent = true')" "1 1"
check "and makes no runtime" "$("$BIN" ls 2>/dev/null | awk '$2 == "g"' | wc -l)" "0"
"$BIN" export "$T/exp" >/dev/null 2>&1
check "export writes the file under the state directory as persistent = true" \
    "$(grep -ho 'persistent = [^,}]*' "$T/exp/runtimes/a.lua" "$T/exp/runtimes/e.lua" 2>/dev/null | sed 's/ *$//' | sort -u)" \
    "persistent = true"
check "and a path as the path" "$(grep -ho 'persistent = [^,}]*' "$T/exp/runtimes/b.lua" 2>/dev/null | sed 's/ *$//')" \
    "persistent = \"$T/b.snap\""

# An older state: a broker whose file it kept as "on", read by a daemon of now.
check "the state of broker a is a file of its own" "$([ -f "$STATE/a.json" ] && echo yes)" "yes"
kill "$SOCKETLEY_DPID" 2>/dev/null
for _ in $(seq 1 50); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done
sed -i "s|\"persistent_path\": *\"[^\"]*\"|\"persistent_path\": \"on\"|" "$STATE/a.json"
check "which is made to say on, as before" "$(grep -c '"persistent_path": *"on"' "$STATE/a.json")" "1"
: > "$SOCKETLEY_DLOG"
daemon_start "$BIN"
check "a daemon of now reads it as the file under the state directory" "$(path_of a)" "$DEF"
for _ in $(seq 1 50); do grep -q "\"persistent_path\": *\"$DEF\"" "$STATE/a.json" && break; sleep 0.1; done
check "and writes the path to its state, no on" \
    "$(grep -c '"persistent_path": *"on"' "$STATE/a.json") $(grep -c "\"persistent_path\": *\"$DEF\"" "$STATE/a.json")" "0 1"
"$BIN" start a >/dev/null 2>&1
ready_tcp 127.0.0.1 "$P" || bad "a listens again" "$(tail -3 "$SOCKETLEY_DLOG")"
check "the snapshot it kept is read back" "$("$BIN" mqtt-retained a "kept/#" 2>/dev/null | grep -c kept/one)" "1"
"$BIN" stop a >/dev/null 2>&1

for n in a b c e; do "$BIN" remove "$n" >/dev/null 2>&1; done
echo ""
echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
