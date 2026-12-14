#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A metrics runtime's syslog:// source takes what logger sends over UDP and TCP, in RFC 5424 and RFC 3164, labelled,
# and holds a sender to its rate and its length.
#
# What each part would catch:
#   * a format or a transport logger uses that the parser or the port does not take
#   * a TCP stream framed by length (RFC 6587) read as one line, or one framed by line ends cut wrong
#   * labels taken from the wrong field, so {syslog_identifier="x"} finds nothing
#   * a sender's own clock-quality element written into every line
#   * a flood from one address taken whole, and a frame of megabytes held in memory
#   * --statsd's datagrams and syslog's taken by the wrong port set, or a port left open so the runtime never stops
#     or a source taken off the scrape file keeps its port
#   * a port without an address bound otherwise than plan_bind decides (one dual-stack socket rather than an IPv4 and
#     an IPv6 one apart), or --statsd's sockets moved off where the API listens
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: syslog over UDP and TCP, both formats, bounded ==="
command -v logger >/dev/null 2>&1 || { echo "  SKIP: logger is required"; exit 0; }
logger --help 2>&1 | grep -q -- '--octet-count' || { echo "  SKIP: this logger has no --server/--octet-count"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate metricssyslog
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1260)); SP=$((SL_PORT_BASE + 1261)); UP=$((SL_PORT_BASE + 1262)); DP=$((SL_PORT_BASE + 1263))
XP=$((SL_PORT_BASE + 1264))
unset SOCKETLEY_CONFIG
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'lan syslog://127.0.0.1:%s room=rack\nflood syslog+udp://127.0.0.1:%s rate-limit=50\ndual syslog+udp://:%s\n' \
    "$SP" "$UP" "$XP" > "$T/scrape"
"$BIN" create metrics m -p "$P" --every 1s --logs --statsd "$DP" --scrape "$T/scrape" -s >/dev/null 2>&1 && ok ||
    bad "the runtime with syslog sources is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do ss -ltnH "sport = :$SP" 2>/dev/null | grep -q . && break; sleep 0.1; done

L() { logger --server 127.0.0.1 --port "$SP" "$@"; }
L --udp -t udptag -p local3.warning "u5424 over udp"
L --udp --rfc3164 -t udp3164 -p daemon.err "u3164 over udp"
L --tcp -t tcptag -p user.info "t5424 over tcp"
L --tcp --rfc3164 -t tcp3164 -p user.notice "t3164 over tcp"
L --tcp --octet-count -t octtag -p user.info "counted one"
# Two messages in one TCP write, each ended by a line end, and one in a length frame next to them.
python3 - "$SP" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
m = b"<13>1 2026-01-01T00:00:00Z box pyapp 1 - - framed by length"
s.sendall(b"<14>Jan  1 00:00:00 box pyapp: lf one\n<14>Jan  1 00:00:00 box pyapp: lf two\n" )
s.close()
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(str(len(m)).encode() + b" " + m)
s.close()
PY

got() { "$BIN" metrics m logs "$1" --since 1h --limit 1000 2>/dev/null; }
for _ in $(seq 1 50); do [ "$(got '{job="lan"}' | wc -l)" -ge 8 ] && break; sleep 0.1; done
got '{job="lan"}' > "$T/lan"
for want in "u5424 over udp" "u3164 over udp" "t5424 over tcp" "t3164 over tcp" "counted one" "lf one" "lf two" "framed by length"; do
    [ "$(grep -c "$want\$" "$T/lan")" = 1 ] && ok || bad "'$want' is collected once" "$(cat "$T/lan")"
done
got '{job="lan", syslog_identifier="udptag", priority="warning", facility="local3", level="warn", room="rack"}' | grep -q 'u5424 over udp' && ok ||
    bad "an RFC 5424 line carries its identifier, priority, facility, level and the source's label" ""
got '{job="lan", syslog_identifier="udp3164", priority="err", level="error"}' | grep -q 'u3164 over udp' && ok ||
    bad "an RFC 3164 line carries its tag and priority" ""
got '{job="lan", hostname="box", syslog_identifier="pyapp"}' | grep -c 'lf \|framed' | grep -qx 3 && ok ||
    bad "a sender's hostname is a label" "$(got '{hostname="box"}')"
grep -q 'timeQuality' "$T/lan" && bad "logger's timeQuality element is left out of the line" "$(grep timeQuality "$T/lan" | head -1)" || ok

# No address is every address of both families, bound apart as the API's port and --statsd bind theirs: an IPv4
# socket and an IPv6-only one ([::] in ss; a dual-stack socket shows as *).
socks=$(ss -lunH "sport = :$XP" 2>/dev/null | awk '{print $4}' | sort | tr '\n' ' ')
[ "$socks" = "0.0.0.0:$XP [::]:$XP " ] && ok || bad "syslog:// without an address binds 0.0.0.0 and [::] apart" "'$socks'"
socks=$(ss -lunH "sport = :$DP" 2>/dev/null | awk '{print $4}' | sort | tr '\n' ' ')
[ "$socks" = "127.0.0.1:$DP [::1]:$DP " ] && ok || bad "--statsd binds where the API listens, loopback of both families" "'$socks'"
logger --server 127.0.0.1 --port "$XP" --udp -t four "dual over ipv4"
logger --server ::1 --port "$XP" --udp -t six "dual over ipv6"
for _ in $(seq 1 30); do [ "$(got '{job="dual"}' | wc -l)" -ge 2 ] && break; sleep 0.1; done
[ "$(got '{job="dual"}' | grep -c 'dual over ipv[46]$')" = 2 ] && ok || bad "both families' datagrams are taken" "$(got '{job="dual"}')"

# A sender far over its rate: most of its datagrams are refused and counted.
python3 - "$UP" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(2000):
    s.sendto(b"<14>Jan  1 00:00:00 box flood: line %d" % i, ("127.0.0.1", int(sys.argv[1])))
PY
sleep 1.2
n=$(got '{job="flood"}' | wc -l)
[ "$n" -ge 50 ] && [ "$n" -le 400 ] && ok || bad "a flooding sender is held near its rate-limit" "took $n of 2000 at rate-limit=50"
r=$("$BIN" stats m 2>/dev/null | sed -n 's/^log_collect_refused:\([0-9]*\)$/\1/p')
[ "${r:-0}" -ge 1500 ] && ok || bad "the refused lines are counted" "refused '$r'"

# A length frame of 8 MiB: the connection is closed, not the frame held.
python3 - "$SP" > "$T/big" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"8388608 <14>1 - h a - - - ")
try:
    for _ in range(128):
        s.sendall(b"y" * 65536)
    s.settimeout(3)
    print("open" if s.recv(1) else "closed")
except (BrokenPipeError, ConnectionResetError):
    print("closed")
except socket.timeout:
    print("open")
PY
[ "$(cat "$T/big")" = closed ] && ok || bad "a frame past the bound closes its connection" "$(cat "$T/big")"
c=$("$BIN" stats m 2>/dev/null | sed -n 's/^log_collect_cut:\([0-9]*\)$/\1/p')
[ "${c:-0}" -ge 1 ] && ok || bad "the cut frame is counted" "cut '$c'"
L --tcp -t after "still taking"
for _ in $(seq 1 30); do got '{job="lan"}' | grep -q 'still taking' && break; sleep 0.1; done
got '{job="lan"}' | grep -q 'still taking' && ok || bad "the port takes the next sender" ""
# StatsD beside syslog on one runtime: each datagram reaches its own port's reader.
python3 - "$DP" <<'PY'
import socket, sys
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"beside.syslog:1|c", ("127.0.0.1", int(sys.argv[1])))
PY
L --udp -t besidetag "beside statsd"
for _ in $(seq 1 30); do got '{job="lan"}' | grep -q 'beside statsd' && break; sleep 0.1; done
got '{job="lan"}' | grep -q 'beside statsd' && ok || bad "syslog over UDP goes on beside --statsd" ""
d=$("$BIN" stats m 2>/dev/null | sed -n 's/^statsd_lines:\([0-9]*\)$/\1/p')
[ "${d:-0}" -ge 1 ] && ok || bad "--statsd takes its datagram beside syslog" "statsd_lines '$d'"
# A source taken off the scrape file closes its port while the runtime and --statsd run on: its receive's end is
# claimed by the one port set, which closes what it retired.
grep -v '^dual ' "$T/scrape" > "$T/scrape.new" && mv "$T/scrape.new" "$T/scrape"
for _ in $(seq 1 100); do [ -z "$(ss -lunH "sport = :$XP" 2>/dev/null)" ] && break; sleep 0.1; done
[ -z "$(ss -lunH "sport = :$XP" 2>/dev/null)" ] && ok ||
    bad "a syslog source taken off beside --statsd lets its port go" "$(ss -lunH "sport = :$XP")"
kill -0 "$SOCKETLEY_DPID" 2>/dev/null && ok || bad "the daemon is still running" ""
# A stop lets every port go, so it ends, and a start binds them again.
timeout 20 "$BIN" stop m >/dev/null 2>&1 && ok || bad "the runtime stops with its syslog and StatsD ports" ""
timeout 20 "$BIN" start m >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltnH "sport = :$SP" 2>/dev/null | grep -q . && break; sleep 0.1; done
L --tcp -t again "after a restart"
L --udp -t again "after a restart udp"
for _ in $(seq 1 30); do [ "$(got '{job="lan", syslog_identifier="again"}' | wc -l)" -ge 2 ] && break; sleep 0.1; done
[ "$(got '{job="lan", syslog_identifier="again"}' | wc -l)" = 2 ] && ok || bad "the ports take lines again after a restart" "$(got '{syslog_identifier="again"}')"

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
