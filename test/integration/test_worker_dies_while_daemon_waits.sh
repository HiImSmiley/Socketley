#!/usr/bin/env bash
# Integration test: a worker that dies while the daemon waits for it.
#
# test_cross_process_route.sh kills a worker while the daemon is idle, where the health tick reaps it and tells every
# other runtime. Here the worker dies while a command waits for it (`reload-lua` or `verb` on a stopped worker), so the
# wait reaps it and forks the replacement, and the tick after it finds a child alive: its routes must be forgotten all
# the same, and the wait must end with the child it waited for.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_create.sh"

ORIGIN_PORT=$((SL_PORT_BASE+783))
TARGET_PORT=$((SL_PORT_BASE+784))

PASS=0; FAIL=0; TOTAL=0
pass() { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
fail() {
    TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1))
    echo "  FAIL [$1]: $2"
    local line
    for line in "${@:3}"; do echo "        $line"; done
}
seen() { local _; for _ in $(seq 1 "${3:-50}"); do grep -aq "$1" "$2" 2>/dev/null && return 0; sleep 0.1; done; return 1; }
pid_of() { "$BIN" stats "$1" 2>/dev/null | awk -F: '/^pid:/ {print $2}'; }

cleanup() {
    exec 9>&- 2>/dev/null || true
    [ -n "${CLIENT:-}" ] && kill -9 "$CLIENT" 2>/dev/null
    "$BIN" stop   fw_origin fw_target 2>/dev/null || true
    "$BIN" remove fw_origin fw_target 2>/dev/null || true
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: a worker dies while the daemon waits for it ==="

daemon_isolate fwroute
daemon_start "$BIN"

TARGET_LUA="$SOCKETLEY_TMPD/target.lua"
cat > "$TARGET_LUA" <<'LUAEOF'
function on_connect(client_id) socketley.log("FW_GOT " .. tostring(client_id)) end
function on_disconnect(client_id) socketley.log("FW_LOST " .. tostring(client_id)) end
function on_client_message(client_id, msg)
    socketley.log("FW_TARGET_MSG " .. tostring(msg))
    self.send(client_id, "target:" .. tostring(msg))
end
LUAEOF

ORIGIN_LUA="$SOCKETLEY_TMPD/origin.lua"
cat > "$ORIGIN_LUA" <<'LUAEOF'
function on_client_message(client_id, msg)
    if msg == "route" then
        socketley.log("FW_ROUTE " .. tostring(self.route(client_id, "fw_target")))
    else
        socketley.log("FW_ORIGIN_MSG " .. tostring(msg))
        self.send(client_id, "origin:" .. tostring(msg))
    end
end
LUAEOF

create_ok "target created" "$BIN" create server fw_target -p "$TARGET_PORT" --lua "$TARGET_LUA" -s
create_ok "origin created" "$BIN" create server fw_origin -p "$ORIGIN_PORT" --lua "$ORIGIN_LUA" -s

OPID=$(pid_of fw_origin); TPID=$(pid_of fw_target)
if [ -n "${OPID:-}" ] && [ -n "${TPID:-}" ] && [ "$OPID" != "$TPID" ]; then pass; else
    fail "control: origin and target are two processes" "origin pid='${OPID:-}' target pid='${TPID:-}'"
fi

# One client of the origin, its lines written through a FIFO this shell holds open.
client_start() {
    FIFO_IN="$SOCKETLEY_TMPD/in.$1"; CLIENT_OUT="$SOCKETLEY_TMPD/client.$1.out"
    mkfifo "$FIFO_IN"
    exec 9<>"$FIFO_IN"
    python3 - "$ORIGIN_PORT" "$FIFO_IN" "$CLIENT_OUT" <<'PY' &
import socket, sys, threading, time
port, fifo, out = int(sys.argv[1]), sys.argv[2], sys.argv[3]
s = None
for _ in range(50):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        break
    except Exception:
        time.sleep(0.1)
if s is None:
    open(out, "w").write("CONNECT-FAILED\n")
    sys.exit(1)
s.settimeout(60)
def reader():
    with open(out, "wb", buffering=0) as f:
        while True:
            try:
                b = s.recv(4096)
            except Exception:
                return
            if not b:
                return
            f.write(b)
threading.Thread(target=reader, daemon=True).start()
with open(fifo, "r") as f:
    for line in f:
        line = line.strip()
        if line == "QUIT":
            break
        s.sendall(line.encode() + b"\n")
s.close()
PY
    CLIENT=$!
}

# The worker of $1 stopped, a command made to wait for it, and the worker killed while the daemon is in that wait.
die_in_a_wait() {
    local name=$1 pid=$2 new=""
    if [ -z "$pid" ] || ! grep -qa 'socketley' "/proc/$pid/cmdline" 2>/dev/null; then
        fail "the worker of $name could be identified" "pid '${pid:-}' is no socketley process"
        return 1
    fi
    kill -STOP "$pid"
    "$BIN" reload-lua "$name" > "$SOCKETLEY_TMPD/reload.$name.out" 2>&1 &
    local cli=$!
    sleep 0.4
    kill -9 "$pid"
    wait "$cli" 2>/dev/null
    for _ in $(seq 1 100); do
        new=$(pid_of "$name")
        [ -n "$new" ] && [ "$new" != "$pid" ] && break
        sleep 0.1
    done
    if [ -n "$new" ] && [ "$new" != "$pid" ]; then pass; else
        fail "control: $name got a new worker" "pid before '$pid', after '${new:-}'"
        return 1
    fi
    # Past two health ticks, so what the tick would mend on its own has been mended.
    sleep 4.5
}

# ── The origin dies in a wait: the target must be told its client left ───────
client_start 1
echo "route" >&9
seen 'FW_GOT ' "$SOCKETLEY_DLOG"
echo "before-the-origin-died" >&9
if seen 'target:before-the-origin-died' "$CLIENT_OUT"; then pass; else
    fail "control: a routed client is answered by the target" \
         "the client read: $(tr '\n' '|' < "$CLIENT_OUT" 2>/dev/null | cut -c1-120)"
fi
LOST_BEFORE=$(grep -ac 'FW_LOST ' "$SOCKETLEY_DLOG")

die_in_a_wait fw_origin "$OPID"

if [ "$(grep -ac 'FW_LOST ' "$SOCKETLEY_DLOG")" -gt "$LOST_BEFORE" ]; then pass; else
    fail "the target's on_disconnect runs when the origin's worker died in a wait" \
         "FW_LOST lines: $(grep -ac 'FW_LOST ' "$SOCKETLEY_DLOG") (were $LOST_BEFORE)" \
         "the target keeps a handle for a connection whose process is gone"
fi
CONNS=$("$BIN" stats fw_target 2>/dev/null | awk -F: '/^connections:/ {print $2; exit}')
if [ "${CONNS:-1}" = "0" ]; then pass; else
    fail "the target counts no connection once the origin's worker died in a wait" "connections='${CONNS:-}'"
fi
exec 9>&-
kill -9 "$CLIENT" 2>/dev/null; wait "$CLIENT" 2>/dev/null

# ── The target dies in a wait: the origin must take its client back ──────────
GOT_BEFORE=$(grep -ac 'FW_GOT ' "$SOCKETLEY_DLOG")
client_start 2
echo "route" >&9
for _ in $(seq 1 50); do [ "$(grep -ac 'FW_GOT ' "$SOCKETLEY_DLOG")" -gt "$GOT_BEFORE" ] && break; sleep 0.1; done
echo "before-the-target-died" >&9
if seen 'target:before-the-target-died' "$CLIENT_OUT"; then pass; else
    fail "control: a client of the new origin is routed and answered by the target" \
         "the client read: $(tr '\n' '|' < "$CLIENT_OUT" 2>/dev/null | cut -c1-200)"
fi

die_in_a_wait fw_target "$(pid_of fw_target)"

echo "after-the-target-died" >&9
if seen 'origin:after-the-target-died' "$CLIENT_OUT"; then pass; else
    fail "a client routed to a worker that died in a wait is the origin's again" \
         "the client read: $(tr '\n' '|' < "$CLIENT_OUT" 2>/dev/null | cut -c1-160)" \
         "origin saw it: $(grep -ac 'FW_ORIGIN_MSG after-the-target-died' "$SOCKETLEY_DLOG")," \
         "target saw it: $(grep -ac 'FW_TARGET_MSG after-the-target-died' "$SOCKETLEY_DLOG")" \
         "the line went to a target process that never accepted this connection, and nobody answered"
fi

# ── A command waits for a worker that dies: the wait ends with it ────────────
VPID=$(pid_of fw_target)
if [ -n "$VPID" ] && grep -qa 'socketley' "/proc/$VPID/cmdline" 2>/dev/null; then
    kill -STOP "$VPID"
    "$BIN" verb fw_target anything > "$SOCKETLEY_TMPD/verb.out" 2>&1 &
    VCLI=$!
    sleep 0.4
    kill -9 "$VPID"
    START=$(date +%s%N)
    timeout 12 "$BIN" ls > "$SOCKETLEY_TMPD/ls.out" 2>&1; LS_RC=$?
    MS=$(( ($(date +%s%N) - START) / 1000000 ))
    if [ "$LS_RC" -eq 0 ] && [ "$MS" -lt 3000 ]; then pass; else
        fail "the daemon answers the next command once the worker it waited for is dead" \
             "ls after the kill: rc=$LS_RC after ${MS} ms, wanted an answer within 3000 ms" \
             "the wait went on for the dead worker's replacement, which was never asked anything"
    fi
    wait "$VCLI" 2>/dev/null
else
    fail "the worker of fw_target could be identified" "pid '${VPID:-}' is no socketley process"
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
