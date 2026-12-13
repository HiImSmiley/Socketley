#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A metrics runtime's journal: source brings what logger and systemd-cat write to this machine's journal, labelled and
# filtered, and goes on after a restart from where it stood.
#
# What each part would catch:
#   * an entry journald wrote that the reader of its files does not find, or finds without its fields
#   * priority= or unit= letting through what they name out, or keeping out what they name
#   * a restart that starts over (each line twice) or at the end (the lines written while stopped lost)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: the journal through a journal: source ==="
for t in logger systemd-cat journalctl python3; do
    command -v "$t" >/dev/null 2>&1 || { echo "  SKIP: $t is required"; exit 0; }
done
# Only a journal this user may read is one to test against: journalctl sees what the source would.
# systemd-cat with no command runs cat on a stream to journald, which reads the fields of a process that still lives:
# a short-lived logger's _COMM and unit are often gone from /proc by the time journald looks, so the pipe is held open.
probe="slprobe$$"
{ echo probe; sleep 0.5; } | systemd-cat -t "$probe"
for _ in $(seq 1 30); do journalctl -q -t "$probe" -o cat 2>/dev/null | grep -q probe && break; sleep 0.1; done
journalctl -q -t "$probe" -o cat 2>/dev/null | grep -q probe || { echo "  SKIP: no journal this user may read"; exit 0; }
unit=$(journalctl -q -t "$probe" -o json 2>/dev/null | python3 -c 'import json,sys; print(json.loads(sys.stdin.readline()).get("_SYSTEMD_UNIT",""))')

daemon_isolate metricsjournal
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1255))
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT
daemon_start "$BIN"

tag="sljt$$"
{
    echo "all journal:"
    echo "warn journal: priority=warning box=here"
    [ -n "$unit" ] && echo "mine journal: unit=$unit"
    echo "other journal: unit=no-such-unit-$$"
} > "$T/scrape"
"$BIN" create metrics m -p "$P" --every 1s --logs --scrape "$T/scrape" -s >/dev/null 2>&1 && ok ||
    bad "the runtime with journal sources is made" "$(tail -3 "$SOCKETLEY_DLOG")"

logger -t "$tag" -p user.info "info line $tag"
{ echo "error line $tag"; sleep 0.5; } | systemd-cat -t "$tag" -p err
got() { "$BIN" metrics m logs "$1" --since 1h --limit 5000 2>/dev/null; }
for _ in $(seq 1 100); do [ "$(got "{job=\"all\", syslog_identifier=\"$tag\"}" | wc -l)" -ge 2 ] && break; sleep 0.1; done
[ "$(got "{job=\"all\"} |= \"info line $tag\"" | wc -l)" = 1 ] && ok || bad "logger's line comes back once" "$(got "{job=\"all\"} |= \"$tag\"")"
[ "$(got "{job=\"all\"} |= \"error line $tag\"" | wc -l)" = 1 ] && ok || bad "systemd-cat's line comes back once" ""
got "{job=\"all\", syslog_identifier=\"$tag\", priority=\"err\", level=\"error\", comm=\"cat\", hostname=\"$(hostname)\"}" | grep -q "error line" && ok ||
    bad "a line carries its identifier, priority, level, command and host" ""
got "{job=\"all\", syslog_identifier=\"$tag\", priority=\"info\", level=\"info\", hostname=\"$(hostname)\"}" | grep -q "info line" && ok ||
    bad "logger's line carries its identifier, priority, level and host" ""
got "{job=\"warn\", box=\"here\"} |= \"$tag\"" > "$T/warn"
grep -q "error line" "$T/warn" && ok || bad "priority=warning takes an error" "$(cat "$T/warn")"
grep -q "info line" "$T/warn" && bad "priority=warning leaves out an info line" "$(cat "$T/warn")" || ok
if [ -n "$unit" ]; then
    got "{job=\"mine\"} |= \"$tag\"" | grep -q "error line" && ok || bad "unit=$unit takes the unit's lines" ""
fi
got "{job=\"other\"} |= \"$tag\"" | grep -q . && bad "unit= leaves out another unit's lines" "" || ok

# Stopped, lines written, started: those lines come once, and the lines before stay once.
"$BIN" stop m >/dev/null 2>&1
for i in 1 2 3; do logger -t "$tag" "while stopped $i $tag"; done
"$BIN" start m >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(got "{job=\"all\"} |= \"while stopped\" |= \"$tag\"" | wc -l)" -ge 3 ] && break; sleep 0.1; done
sleep 1
[ "$(got "{job=\"all\"} |= \"while stopped\" |= \"$tag\"" | wc -l)" = 3 ] && ok ||
    bad "the lines written while stopped are collected once after the start" "$(got "{job=\"all\"} |= \"$tag\"")"
[ "$(got "{job=\"all\"} |= \"info line $tag\"" | wc -l)" = 1 ] && ok || bad "a line collected before the stop is not collected again" ""

# A kill of the daemon: what it had written stays once, and it goes on from there.
kill -9 "$SOCKETLEY_DPID" 2>/dev/null
wait "$SOCKETLEY_DPID" 2>/dev/null
logger -t "$tag" "after the kill $tag"
daemon_start "$BIN"
"$BIN" start m >/dev/null 2>&1
for _ in $(seq 1 100); do got "{job=\"all\"} |= \"after the kill $tag\"" | grep -q . && break; sleep 0.1; done
sleep 1
[ "$(got "{job=\"all\"} |= \"after the kill $tag\"" | wc -l)" = 1 ] && ok || bad "a line written during a kill is collected once" ""
[ "$(got "{job=\"all\"} |= \"$tag\"" | wc -l)" = 6 ] && ok || bad "every line is there once after the kill" "$(got "{job=\"all\"} |= \"$tag\"")"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
