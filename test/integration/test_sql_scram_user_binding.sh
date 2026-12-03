#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# Integration test: the user a SCRAM exchange proves is the session's user, for every pair of --users (plan 9.2, the
# class PgBouncer 1.26.1 fixed: "a SCRAM password signs in as another SCRAM user").  A SCRAM client written out here
# names user A in the startup packet and user B in the client-first message, with A's password and with B's: the
# exchange must be checked against A's verifier alone and the session must be A's, as Postgres does (it ignores n=).
# Runs with python3 alone.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the verifier looked up by the client-first message's n= instead of the startup user: B's password signs in as A
#     or as B through A's startup packet
#   * the session's user taken from n= after a proof made with A's verifier: session_authorization B
#   * a proof against one user's verifier accepted for another (a cached verifier or ServerKey of the wrong user)
#   * the honest case broken: each user with its own password and n= empty or its own name signs in as itself
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"



daemon_isolate sql_scram_user_binding
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1979))
USERS="alice bob carol"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a SCRAM exchange signs in the user it proves ==="
for u in $USERS; do
    sql_users "$T/users" "$u" "$u-secret" || { echo "  FAIL: no users line for $u"; exit 1; }
done
chmod 600 "$T/users"

daemon_start "$BIN"
"$BIN" create sql pt -p "$P" --users "$T/users" -s >/dev/null 2>&1
ok "$?" 0 "a runtime with three users starts"
for _ in $(seq 1 100); do python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', $P), 0.2)" 2>/dev/null && break; sleep 0.1; done

python3 - "$P" $USERS <<'PY' > "$T/bind.out" 2>&1
import base64, hashlib, hmac, os, socket, struct, sys
port, users = int(sys.argv[1]), sys.argv[2:]
def msg(t, body): return t + struct.pack("!I", len(body) + 4) + body
def read(s):
    h = b""
    while len(h) < 5:
        b = s.recv(5 - len(h))
        if not b: raise EOFError
        h += b
    n = struct.unpack("!I", h[1:5])[0] - 4; body = b""
    while len(body) < n:
        b = s.recv(n - len(body))
        if not b: raise EOFError
        body += b
    return h[:1], body
def signin(startup_user, n_user, password):
    """Answers the session_authorization the session reports, or 'refused <SQLSTATE>'."""
    s = socket.create_connection(("127.0.0.1", port)); s.settimeout(10)
    body = struct.pack("!I", 196608) + b"user\0" + startup_user.encode() + b"\0database\0postgres\0\0"
    s.sendall(struct.pack("!I", len(body) + 4) + body)
    t, b = read(s)
    if t == b"E": return "refused " + err(b)
    if t != b"R" or struct.unpack("!I", b[:4])[0] != 10: return f"no SASL ({t!r})"
    if b"SCRAM-SHA-256\0" not in b[4:]: return "no SCRAM-SHA-256 offered"
    nonce = base64.b64encode(os.urandom(18)).decode()
    bare = f"n={n_user},r={nonce}"
    first = ("n,," + bare).encode()
    s.sendall(msg(b"p", b"SCRAM-SHA-256\0" + struct.pack("!I", len(first)) + first))
    t, b = read(s)
    if t == b"E": return "refused " + err(b)
    server_first = b[4:].decode()
    f = dict(kv.split("=", 1) for kv in server_first.split(","))
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(f["s"]), int(f["i"]))
    ck = hmac.new(salted, b"Client Key", "sha256").digest()
    stored = hashlib.sha256(ck).digest()
    final_bare = f"c=biws,r={f['r']}"
    auth = f"{bare},{server_first},{final_bare}".encode()
    sig = hmac.new(stored, auth, "sha256").digest()
    proof = base64.b64encode(bytes(a ^ b for a, b in zip(ck, sig))).decode()
    s.sendall(msg(b"p", f"{final_bare},p={proof}".encode()))
    who = None
    while True:
        t, b = read(s)
        if t == b"E": return "refused " + err(b)
        if t == b"S":
            name, value = b.split(b"\0")[:2]
            if name == b"session_authorization": who = value.decode()
        if t == b"Z": break
    s.sendall(msg(b"X", b"")); s.close()
    return who
def err(b):
    for part in b.split(b"\0"):
        if part[:1] == b"C": return part[1:].decode()
    return "?"
bad = []
for a in users:
    for nm in ("", a):
        got = signin(a, nm, f"{a}-secret")
        if got != a: bad.append(f"honest {a} n={nm!r}: {got}")
    for b in users:
        if a == b: continue
        got = signin(a, b, f"{b}-secret")
        if not got.startswith("refused 28P01"): bad.append(f"startup {a} n={b} with {b}'s password: {got}")
        got = signin(a, b, f"{a}-secret")
        if got != a: bad.append(f"startup {a} n={b} with {a}'s password: {got}")
print("cases", len(users) * 2 + len(users) * (len(users) - 1) * 2)
print("wrong", len(bad))
for x in bad[:8]: print("  ", x)
PY
ok "$(sed -n 's/^cases //p' "$T/bind.out")" "18" "eighteen sign-ins over every pair of three users ran"
ok "$(sed -n 's/^wrong //p' "$T/bind.out")" "0" "each signed in exactly the user of its startup packet, with that user's password only"
grep -E '^   |Traceback' "$T/bind.out" | head -10

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
