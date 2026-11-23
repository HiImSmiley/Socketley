#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Who a stream takes as this machine and who administers it: 127.0.0.1 and ::1 are this machine, a tunnel's visitor
# from 127.0.0.2 is not (R12-S2); without --acl an admin account alone administers, a --users or --keys line ending
# in admin, never a client because of where it connects from (R12-S3, S9, S10).
#
# What each part would catch:
#   * PLAIN in the clear offered to a tunnel's visitor, which comes from 127.0.0.2
#   * that visitor, without --acl, taken as an administrator
#   * a signed-in client without admin setting everybody's quota, adding a SCRAM user or deleting a topic, from
#     127.0.0.1 as from anywhere
#   * an admin account's line (--users or --keys) not let administer, a --keys key not signing in, a wrong one taken
#   * a user given a new password, or a key taken out of --keys, keeping the connection it opened before (R12-S4)
#   * a client making or writing a socketley.* topic, where the daemon's events and audit go (R12-S6)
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
printf 'rootpassword\n' | "$BIN" mqtt-passwd "$T/users" root --admin >/dev/null 2>&1 || bad "root's line is written, admin" ""
printf 'svc  servicekey0123456789\nops  operatorskey0123456789 admin\n' > "$T/keys"
chmod 600 "$T/keys"
"$BIN" create stream ev -p "$P" --users "$T/users" --keys "$T/keys" --dir "$T/d" -s >/dev/null 2>&1 \
    || bad "the stream is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
"$BIN" ev topic create orders --partitions 1 >/dev/null 2>&1
"$BIN" ev topic create socketley.events --partitions 1 >/dev/null 2>&1 || bad "the operator makes socketley.events" ""

tally_to_end < <(timeout 120 python3 -u - "$P" "$HERE" "$BIN" "$T/users" "$T/keys" 2>&1 <<'PY'
import hashlib, os, subprocess, sys, time
P, BIN, USERS, KEYS = int(sys.argv[1]), sys.argv[3], sys.argv[4], sys.argv[5]; sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:400]))
def alter_quota(c, user, val):
    import struct
    w = k.W(True); w.count(1); w.count(1); w.string("user").string(user).tags()
    w.count(1); w.string("producer_byte_rate"); w.b += struct.pack(">d", val); w.i8(0).tags(); w.tags(); w.i8(0).tags()
    r = c.call(49, 1, w.b, True); r.i32()
    return r.array(lambda: (r.i16(), r.string(), r.array(lambda: (r.string(), r.string(), r.tags())), r.tags())[:2])[0][0]
def delete_topic(c, name):
    w = k.W(False); w.i32(1); w.string(name); w.i32(10000)
    r = c.call(20, 1, w.b); r.i32()
    return r.array(lambda: (r.string(), r.i16()))[0][1]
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
# The administration is an admin account's, wherever a client connects from.
c = k.Conn(P)
e, msg = k.sign_in_scram(c, "bob", "eraser")
check("bob from 127.0.0.1 may not set a quota", e == 0 and alter_quota(c, "x", 1.0) == 31)
check("nor add a SCRAM user", alter_scram(c, "mallory", "pw") == 31)
check("nor delete a topic", delete_topic(c, "orders") == 29)
c = k.Conn(P)
e, msg = k.sign_in_scram(c, "root", "rootpassword")
check("root, whose line ends in admin, sets a quota", e == 0 and alter_quota(c, "x", 1048576.0) == 0, (e, msg))
c = k.Conn(P)
e, msg = k.sign_in_plain(c, "svc", "servicekey0123456789")
check("a --keys key signs in by PLAIN", e == 0, (e, msg))
check("a key without admin may not set a quota", alter_quota(c, "y", 1.0) == 31)
c = k.Conn(P)
e, msg = k.sign_in_plain(c, "svc", "wrongwrongwrongwrong")
check("a wrong key is refused", e != 0, (e, msg))
c = k.Conn(P)
e, msg = k.sign_in_plain(c, "ops", "operatorskey0123456789")
check("a key ending in admin sets a quota", e == 0 and alter_quota(c, "y", 1048576.0) == 0, (e, msg))
check("and deletes a topic", delete_topic(c, "orders") == 0)
# R12-S6: socketley.* is the broker's own: a client neither makes nor writes one.
c = k.Conn(P)
k.sign_in_scram(c, "root", "rootpassword")
r = k.create_topics(c, "socketley.forged", 1)
check("a client, an admin even, may not make socketley.forged", r[0][1] != 0, r)
_, part_err, _ = k.produce(c, "socketley.events", 0, k.batch([(None, b"forged", [])]))
check("nor write socketley.events", part_err == 29, part_err)
# R12-S4: an account changed under an open connection ends it, within the second the files are read again in.
def ends(conn):
    until = time.time() + 5
    while time.time() < until:
        try:
            k.metadata(conn, None, 1); time.sleep(0.3)
        except Exception:
            return True
    return False
c = k.Conn(P)
e, _ = k.sign_in_scram(c, "bob", "eraser")
subprocess.run([BIN, "mqtt-passwd", USERS, "bob"], input=b"newpassword\n", capture_output=True)
check("bob's connection ends once his password changes", e == 0 and ends(c))
c = k.Conn(P)
e, msg = k.sign_in_scram(c, "bob", "newpassword")
check("and he signs in with the new one", e == 0, (e, msg))
c = k.Conn(P)
e, _ = k.sign_in_plain(c, "svc", "servicekey0123456789")
open(KEYS, "w").write("ops  operatorskey0123456789 admin\n")
check("a key taken out of --keys ends the connection it signed in", e == 0 and ends(c))
print("end")
PY
)

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
