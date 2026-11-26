#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A runtime's own verbs refuse a name that is no runtime of their type and a runtime that is stopped in the same two
# sentences, and --notify-targets is refused in one sentence on every runtime that takes it.
#
# What each part would catch:
#   * a verb whose lookup was left out of running_of answering with a text of its own ("<name> is not running")
#   * a verb that takes a runtime of another type by name and asks its worker a question it cannot answer
#   * a stopped runtime's verb sent to a worker that is not there, waiting out the deadline instead of refusing
#   * a --notify-targets parser of its own: storage took any word, search said "one target a line"
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0
check() { # name expected got
    if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: wanted [$2], got [$3]"; fi
}

echo "=== Integration: runtime verbs and --notify-targets refuse alike ==="
daemon_isolate verbrefusals
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1641))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

"$BIN" create cache vr_cache -p "$P" >/dev/null 2>&1
"$BIN" create mesh vr_mesh --mode control -p $((P + 1)) >/dev/null 2>&1
"$BIN" create stream vr_stream -p $((P + 2)) --dir "$T/stream" --anonymous >/dev/null 2>&1

out=$("$BIN" mesh vr_cache nodes 2>&1); rc=$?
check "a mesh verb on a cache names the type it wanted" "1 no mesh runtime named vr_cache" "$rc $out"
out=$("$BIN" mesh vr_mesh nodes 2>&1); rc=$?
check "a mesh verb on a stopped mesh" "1 runtime is not running: vr_mesh" "$rc $out"
out=$("$BIN" stream vr_stream topics 2>&1); rc=$?
check "a stream verb on a stopped stream, the same sentence" "1 runtime is not running: vr_stream" "$rc $out"
out=$("$BIN" mail nosuch queue 2>&1); rc=$?
check "a mail verb on no runtime" "1 no mail runtime named nosuch" "$rc $out"

want="--notify-targets requires the absolute path of a file of \`name url\` lines"
for t in "storage vr_st -p $((P + 3)) --dir $T/st --anonymous" "search vr_se -p $((P + 4)) --dir $T/se" \
         "mail vr_ml -p $((P + 5)) --mail-domain example.com"; do
    # shellcheck disable=SC2086
    out=$("$BIN" create $t --notify-targets 2>&1); rc=$?
    check "${t%% *} refuses --notify-targets without its file" "1 $want" "$rc $out"
done
: > "$T/targets"
"$BIN" create storage vr_st2 -p $((P + 6)) --dir "$T/st2" --anonymous --notify-targets "$T/targets" >/dev/null 2>&1
check "an absolute file is taken" "$T/targets" \
      "$("$BIN" show vr_st2 2>/dev/null | sed -n 's/.*"notify_targets": "\([^"]*\)".*/\1/p' | head -1)"

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
