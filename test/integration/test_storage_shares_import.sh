#!/usr/bin/env bash
# Integration test: `import` gives a running storage runtime another share file, which it reads from then on, and a
# share file that does not read whole is refused by the import with its line and leaves the one in force (share_P76
# §13 "import ... Freigabe-Datei live", 8.3: "ein kaputter Stand lässt den alten in Kraft"; the code is 9166b00d7,
# which had no test).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an imported --shares that reaches the daemon's copy and not the worker serving the runtime
#   * a share file that does not parse taken, or the runtime left with none
#   * the refusal said nowhere, or the broken file taken into the runtime's document
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage, a share file given by import to a running runtime ==="
daemon_isolate stgshimport
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1971))
printf '[ann]\n%s\n' "$KA:$SA" > "$T/creds"
printf '[one]\nbucket = one\n' > "$T/shares-a"
printf '[two]\nbucket = two\n' > "$T/shares-b"
printf '[three]\nbucket = three\nnonsense = 1\n' > "$T/shares-c"

# The share file the runtime serves, as its share-file verb reads it.
in_force() { "$BIN" stgimp share-file 2>&1 | head -1; }
await_force() { for _ in $(seq 1 30); do [ "$(in_force)" = "$1" ] && break; sleep 0.1; done; in_force; }

"$BIN" create storage stgimp -p "$P" --dir "$T/d" --credentials "$T/creds" --shares "$T/shares-a" -s >/dev/null 2>&1
check "the runtime serves the share file it was made with" "$(in_force)" "[one]"

"$BIN" show stgimp > "$T/stg.json"
sed -i "s#\"shares\": \"$T/shares-a\"#\"shares\": \"$T/shares-b\"#" "$T/stg.json"
check "the imported document names another share file" "$(grep -c "\"shares\": \"$T/shares-b\"" "$T/stg.json")" 1
out=$("$BIN" import stgimp < "$T/stg.json" 2>&1); rc=$?
check "an import of it while the runtime runs is taken" "$rc:$out" "0:"
check "and the runtime reads it from then on" "$(await_force "[two]")" "[two]"
check "show names it" "$("$BIN" show stgimp | grep -c "\"shares\": \"$T/shares-b\"")" 1

sed -i "s#\"shares\": \"$T/shares-b\"#\"shares\": \"$T/shares-c\"#" "$T/stg.json"
out=$("$BIN" import stgimp < "$T/stg.json" 2>&1); rc=$?
check "an import of a share file that does not read whole is refused, with its line" \
      "$rc $(grep -c "shares-c: line 3: nonsense is no share setting" <<<"$out")" "1 1"
sleep 1
check "and the one in force stays" "$(in_force)" "[two]"
check "show still names it" "$("$BIN" show stgimp | grep -c "\"shares\": \"$T/shares-b\"")" 1

"$BIN" stop stgimp >/dev/null 2>&1
"$BIN" remove stgimp >/dev/null 2>&1
drive_done
