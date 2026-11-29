#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres cluster and port window, so it runs beside the others
# Integration test: no session state crosses from one client to another through transaction pooling (plan 9.2).
# Six psycopg clients, each with a model of its own state, run 1,500 random steps over --pool-size 2 -- SET and RESET
# of GUCs (search_path, statement_timeout, application_name, a dotted custom GUC), SET LOCAL inside transactions,
# named statements prepared and closed, transactions committed, rolled back and failed -- and after every step each
# client checks current_user, its GUCs and its statements against its model, and that no other client's statement
# answers to its name; the statements are SQL PREPARE, which plan 6.4 follows from P2.  The seed is printed, so a
# red run replays (SQL_ISOLATION_SEED).  Skipped without a Postgres server.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a SET of one client visible to another (state not replayed as a diff, or replayed onto the wrong client)
#   * a RESET or RESET ALL not followed, so a value the client took back comes back on another server
#   * SET LOCAL followed as if it were SET (it must end with its transaction)
#   * a prepared statement of one client reachable by another, or lost for its own client
#   * current_user other than the client's own after any step
#   * a failed transaction's aborted state reaching the next client on that server
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }

daemon_isolate sql_session_isolation
T="$SOCKETLEY_TMPD"
PGP=$((SL_PORT_BASE + 1992))
P=$((SL_PORT_BASE + 1993))
SEED=${SQL_ISOLATION_SEED:-$RANDOM}

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql keeps every client's session state its own (seed $SEED) ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; tail -5 "$T/pg.log" 2>/dev/null; exit 1; }
pg_role app app-pw >/dev/null || { echo "  FAIL: role app"; exit 1; }
pg_sql "CREATE SCHEMA s1 AUTHORIZATION app; CREATE SCHEMA s2 AUTHORIZATION app" app >/dev/null
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw

if ! sql_direct; then
    daemon_start "$BIN"
    "$BIN" create sql pt -p "$P" --backend "127.0.0.1:$PGP" --pool transaction --pool-size 2 \
          --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
    ok "$?" 0 "a transaction-pooling runtime starts"
    sql_ready "$P" || { echo "  FAIL: the pooler never answered"; exit 1; }
else
    P=$PGP
fi

python3 - "$P" "$SEED" <<'PY' > "$T/iso.out" 2>&1
import random, sys, psycopg
from psycopg import errors
port, seed = int(sys.argv[1]), int(sys.argv[2])
r = random.Random(seed)
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=app sslmode=disable"
GUCS = {"search_path": ["s1", "s2", "public", "s2, s1"], "statement_timeout": ["0", "7s", "123ms"],
        "application_name": ["alpha", "beta", "gamma"], "app.tenant": ["t1", "t2", "t3"]}
class Client:
    def __init__(self, i):
        self.i = i
        self.c = psycopg.connect(dsn, autocommit=True, prepare_threshold=None)
        self.base = {g: self.show(g) for g in GUCS}
        self.state = dict(self.base)
        self.stmts = {}
    def show(self, g):
        return self.c.execute("SELECT current_setting(%s, true)", (g,)).fetchone()[0] or ""
    def check(self, step, others):
        bad = []
        u = self.c.execute("SELECT current_user").fetchone()[0]
        if u != "app": bad.append(f"current_user {u}")
        for g, want in self.state.items():
            got = self.show(g)
            if got != want: bad.append(f"{g}={got!r} want {want!r}")
        for name, val in self.stmts.items():
            try:
                got = self.c.execute(f"EXECUTE {name}").fetchone()[0]
                if got != val: bad.append(f"{name} answered {got} want {val}")
            except Exception as e:
                bad.append(f"{name} lost: {type(e).__name__}")
        for o in others:
            for name in o.stmts:
                if name in self.stmts: continue
                try:
                    self.c.execute(f"EXECUTE {name}")
                    bad.append(f"client {o.i}'s {name} answered here")
                except errors.InvalidSqlStatementName:
                    pass
        return bad
cs = [Client(i) for i in range(6)]
fails, steps = [], 0
for step in range(1500):
    c = r.choice(cs)
    k = r.random()
    try:
        if k < 0.35:
            g = r.choice(list(GUCS)); v = r.choice(GUCS[g])
            c.c.execute(f"SET {g} = '{v}'" if g != "search_path" else f"SET search_path = {v}")
            c.state[g] = c.show(g)
        elif k < 0.45:
            g = r.choice(list(GUCS)); c.c.execute(f"RESET {g}"); c.state[g] = c.base[g]
        elif k < 0.50:
            c.c.execute("RESET ALL"); c.state = dict(c.base)
        elif k < 0.62:
            g = r.choice(list(GUCS)); v = r.choice(GUCS[g])
            with c.c.transaction():
                c.c.execute(f"SET LOCAL {g} = '{v}'" if g != "search_path" else f"SET LOCAL search_path = {v}")
                c.c.execute("SELECT 1")
        elif k < 0.74:
            name = f"q{c.i}_{r.randint(0, 3)}"; val = r.randint(0, 10**6)
            if name in c.stmts: c.c.execute(f"DEALLOCATE {name}")
            c.c.execute(f"PREPARE {name} AS SELECT {val}"); c.stmts[name] = val
        elif k < 0.80 and c.stmts:
            name = r.choice(list(c.stmts)); c.c.execute(f"DEALLOCATE {name}"); del c.stmts[name]
        elif k < 0.90:
            try:
                with c.c.transaction():
                    c.c.execute("SELECT 1/0")
            except errors.DivisionByZero:
                pass
        else:
            with c.c.transaction(force_rollback=True):
                c.c.execute("SELECT pg_sleep(0.001)")
        steps += 1
        bad = c.check(step, [o for o in cs if o is not c])
        if bad:
            fails.append(f"step {step} client {c.i}: " + "; ".join(bad))
    except Exception as e:
        fails.append(f"step {step} client {c.i}: {type(e).__name__}: {str(e).splitlines()[0] if str(e) else ''}")
print("steps", steps)
print("violations", len(fails))
for f in fails[:8]: print("  ", f)
PY
ok "$(sed -n 's/^steps //p' "$T/iso.out")" "1500" "1,500 random steps over six clients and two servers all ran"
ok "$(sed -n 's/^violations //p' "$T/iso.out")" "0" "no step saw another client's state or lost its own"
grep -E '^   |Traceback' "$T/iso.out" | head -10

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
