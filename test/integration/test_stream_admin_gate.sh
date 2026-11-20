#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Who a stream takes as this machine and who administers it: 127.0.0.1 and ::1 are this machine, a tunnel's visitor
# from 127.0.0.2 is not (R12-S2).
#
# What each part would catch:
#   * PLAIN in the clear offered to a tunnel's visitor, which comes from 127.0.0.2
#   * that visitor, without --acl, taken as an administrator
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
PYUSER="${PYTHONUSERBASE:-$HOME/.local}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: who a stream takes as this machine, and who administers it ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamadmin
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1870))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'eraser\n' | "$BIN" mqtt-passwd "$T/users" bob >/dev/null 2>&1 || bad "bob's line is written" ""
"$BIN" create stream ev -p "$P" --users "$T/users" --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" ev topic create orders --partitions 1 >/dev/null 2>&1

tally < <(timeout 120 python3 - "$P" "$HERE" 2>&1 <<'PY'
import hashlib, os, sys
P = int(sys.argv[1]); sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
def alter_scram(c, user, pw):
    salt = os.urandom(16); salted = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 4096)
    w = k.W(True); w.count(0); w.count(1)
    w.string(user).i8(1).i32(4096); w.b += k.uvarint(len(salt) + 1) + salt + k.uvarint(len(salted) + 1) + salted; w.tags(); w.tags()
    r = c.call(51, 0, w.b, True); r.i32()
    return r.array(lambda: (r.string(), r.i16(), r.string(), r.tags())[:3])[0][1]

c = k.Conn(P, source="127.0.0.2")
e, mechs = k.sasl_handshake(c, "PLAIN")
check("a tunnel's visitor (127.0.0.2) is not offered PLAIN in the clear", e != 0 and "PLAIN" not in mechs, (e, mechs))
c = k.Conn(P)
e, msg = k.sign_in_plain(c, "bob", "eraser")
check("127.0.0.1 is offered PLAIN, and bob signs in with it", e == 0, (e, msg))
c = k.Conn(P, source="127.0.0.2")
e, msg = k.sign_in_scram(c, "bob", "eraser")
check("the visitor signs in by SCRAM", e == 0, (e, msg))
check("and, without --acl, may not add a SCRAM user as this machine would", alter_scram(c, "mallory", "pw") == 31)
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
