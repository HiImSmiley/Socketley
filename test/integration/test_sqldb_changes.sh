#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a sql runtime's change feed (plan sqldb_P61 db_changes) -- /_changes on --web read as a browser's
# EventSource and curl read it, the writes made by psycopg: each committed row change once, in commit order, as
# Postgres' logical decoding gives them; resume by Last-Event-ID; reset and a copy when a place is not kept.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a stream open without a key of --keys, or with a wrong one, or on a database that does not exist
#   * an insert, update, key change, delete or truncate missing, doubled, out of commit order or with the wrong op
#   * an update's before sent where REPLICA IDENTITY DEFAULT sends none, a delete's before that is not its key
#   * ?before=1 that does not give the whole old row
#   * a value not typed as Postgres types it in JSON (row_to_json of the same row on Postgres 18)
#   * the changes of a rolled back transaction, of a savepoint rolled back to, or of a temporary table in the feed
#   * the rows a DDL statement writes itself (ADD COLUMN with a volatile default fills each row) in the feed
#   * a position (id:) on a change inside a transaction, so a reader cut there would skip the transaction's rest
#   * a resume that loses or repeats a change, a place no longer kept that is not answered with reset and a copy
#   * a copy whose rows differ from the tables, a table filter that lets other tables through
#   * a database on another shard whose stream gives nothing
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_changes
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1971)); W=$((SL_PORT_BASE+1972)); P2=$((SL_PORT_BASE+1973)); W2=$((SL_PORT_BASE+1974))
PGP=$((SL_PORT_BASE+1975))
PY=${SQL_PYTHON:-python3}
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: sql /_changes, each committed row change as a server-sent event ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }
daemon_start "$BIN"
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
KEY=changesKey0123456789abcdef
printf 'reader %s\n' "$KEY" > "$T/keys"; chmod 600 "$T/keys"
"$BIN" create sql db -p "$P" --web "$W" --keys "$T/keys" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 \
    || { echo "  FATAL: create sql: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
"$BIN" create sql sh -p "$P2" --web "$W2" --shards 2 --keys "$T/keys" --users "$T/users" --dir "$T/sh" -s >/dev/null 2>&1 \
    || { echo "  FATAL: create sql --shards 2: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sql_ready "$P" && sql_ready "$P2" || { echo "  FATAL: sql does not answer"; exit 2; }
for _ in $(seq 1 50); do [ "$(sql_psql "$P" app app-pw postgres 'CREATE DATABASE shop')" = "" ] && break; sleep 0.2; done
for d in a b c d; do sql_psql "$P2" app app-pw postgres "CREATE DATABASE s$d" >/dev/null; done
PGOK=0
pg_start "$PGP" && PGOK=1

"$PY" - "$P" "$W" "$KEY" "$P2" "$W2" "$PGOK" "${PG_SOCK:-}" "$PGP" <<'PY'
import sys, json, socket, time, psycopg
port, web, key, port2, web2, pgok, pgsock, pgport = sys.argv[1:9]
port, web, port2, web2, pgport = int(port), int(web), int(port2), int(web2), int(pgport)
PASS = FAIL = 0
def check(name, got, want):
    global PASS, FAIL
    if got == want:
        PASS += 1; print("  PASS: " + name)
    else:
        FAIL += 1; print("  FAIL [%s]: got %r, want %r" % (name, got, want))

def conn(db, p=port):
    for _ in range(50):
        try:
            return psycopg.connect("host=127.0.0.1 port=%d user=app password=app-pw dbname=%s sslmode=disable" % (p, db),
                                   autocommit=True)
        except psycopg.OperationalError:
            time.sleep(0.2)
    raise SystemExit("no connection to " + db)

class Sse:
    """A server-sent event stream read off a socket as an EventSource reads it."""
    def __init__(self, path, headers=None, p=web):
        self.s = socket.create_connection(("127.0.0.1", p))
        self.s.settimeout(0.2)
        h = "".join("%s: %s\r\n" % kv for kv in (headers or {}).items())
        self.s.sendall(("GET %s HTTP/1.1\r\nHost: x\r\n%s\r\n" % (path, h)).encode())
        self.buf, self.status, self.body = b"", None, b""
    def events(self, n, wait=5.0):
        out, end = [], time.time() + wait
        first = True
        while len(out) < n or n == 0:
            # What came already is read before the socket is waited on.
            if not first or not self.buf:
                if time.time() > end:
                    break
                try:
                    d = self.s.recv(65536)
                    if not d:
                        break
                    self.buf += d
                except socket.timeout:
                    pass
            first = False
            if self.status is None and b"\r\n\r\n" in self.buf:
                head, self.buf = self.buf.split(b"\r\n\r\n", 1)
                self.status = int(head.split(b" ")[1])
                if self.status != 200:
                    self.body = self.buf
                    return out
            while self.status == 200 and b"\n\n" in self.buf and (len(out) < n or n == 0):
                block, self.buf = self.buf.split(b"\n\n", 1)
                ev = {}
                for line in block.decode().split("\n"):
                    if line.startswith(":"):
                        continue
                    k, _, v = line.partition(": ")
                    ev[k] = v
                if "event" in ev:
                    out.append((ev.get("id"), ev["event"], json.loads(ev.get("data") or "null")))
        return out
    def close(self):
        self.s.close()

KEYH = {"Authorization": "Bearer " + key}
def status_of(path, headers):
    s = Sse(path, headers)
    s.events(1, 2.0)
    s.close()
    return s.status

check("a stream without a key is refused", status_of("/_changes?db=shop", {}), 401)
check("a stream with a key not in --keys is refused", status_of("/_changes?db=shop", {"Authorization": "Bearer wrongwrongwrongwrong"}), 401)
check("a stream of a database that does not exist is refused", status_of("/_changes?db=nope", KEYH), 404)
check("a table list that is no table list is refused", status_of("/_changes?db=shop&tables=a.b.c", KEYH), 400)

c = conn("shop")
c.execute("CREATE TABLE t (id int PRIMARY KEY, v int, note text, amount numeric(10,2), ok boolean, at timestamptz, "
          "tags text[], doc jsonb, f float8)")
c.execute("CREATE TABLE t2 (k text PRIMARY KEY, n bigint)")
c.execute("CREATE TABLE nokey (a int, b text)")
c.execute("SET TimeZone = 'Europe/Berlin'")

live = Sse("/_changes?db=shop", KEYH)
live.events(0, 0.3)
check("an open stream is answered 200", live.status, 200)
ROW = "(1, 10, 'a', 12.5, true, '2026-01-02 03:04:05+00', ARRAY['x','y'], '{\"k\": [1, 2.5, null]}', 0.25)"
c.execute("INSERT INTO t VALUES " + ROW)
c.execute("UPDATE t SET v = 11 WHERE id = 1")
c.execute("UPDATE t SET id = 2 WHERE id = 1")
c.execute("DELETE FROM t WHERE id = 2")
with c.transaction():
    for i in (10, 11, 12):
        c.execute("INSERT INTO t (id, v) VALUES (%s, %s)", (i, i))
c.autocommit = False
c.execute("INSERT INTO t (id) VALUES (20)")
c.execute("SAVEPOINT s")
c.execute("INSERT INTO t (id) VALUES (21)")
c.execute("ROLLBACK TO SAVEPOINT s")
c.execute("INSERT INTO t (id) VALUES (22)")
c.commit()
c.execute("INSERT INTO t (id) VALUES (30)")
c.rollback()
c.execute("INSERT INTO t (id) VALUES (31)")
try:
    c.execute("INSERT INTO t (id) VALUES (31)")
except psycopg.errors.UniqueViolation:
    pass
c.rollback()
c.autocommit = True
c.execute("CREATE TEMP TABLE tmp (x int)")
c.execute("INSERT INTO tmp VALUES (1)")
c.execute("ALTER TABLE t ADD COLUMN stamp timestamptz DEFAULT clock_timestamp()")
c.execute("INSERT INTO t (id, v) VALUES (40, 40)")
c.execute("INSERT INTO nokey VALUES (1, 'x')")
c.execute("DELETE FROM nokey")
c.execute("INSERT INTO t2 VALUES ('k1', 1)")
c.execute("TRUNCATE t")
ev = live.events(14)
got = [(e[1], e[2]["table"], (e[2].get("after") or e[2].get("before") or {}).get("id")) for e in ev]
check("every committed change once, in commit order, with its op",
      got, [("c", "t", 1), ("u", "t", 1), ("u", "t", 2), ("d", "t", 2), ("c", "t", 10), ("c", "t", 11), ("c", "t", 12),
            ("c", "t", 20), ("c", "t", 22), ("c", "t", 40), ("c", "nokey", None), ("d", "nokey", None), ("c", "t2", None),
            ("t", "t", None)])
check("and nothing after them: no rolled back, savepoint, temporary or DDL-written row", live.events(1, 1.0), [])
if len(ev) == 14:
    ins, upd, key_upd, dele = ev[0][2], ev[1][2], ev[2][2], ev[3][2]
    check("an insert names its database, schema, table and key", (ins["db"], ins["schema"], ins["table"], ins["key"]),
          ("shop", "public", "t", {"id": 1}))
    check("an insert's values typed in JSON",
          ins["after"], {"id": 1, "v": 10, "note": "a", "amount": 12.5, "ok": True, "at": "2026-01-02T03:04:05+00:00",
                         "tags": ["x", "y"], "doc": {"k": [1, 2.5, None]}, "f": 0.25})
    check("its table's columns with their types, with the first change of it",
          [(k["name"], k["type"], k.get("key", False)) for k in ins.get("columns", [])],
          [("id", "int4", True), ("v", "int4", False), ("note", "text", False), ("amount", "numeric", False),
           ("ok", "bool", False), ("at", "timestamptz", False), ("tags", "_text", False), ("doc", "jsonb", False),
           ("f", "float8", False)])
    check("and not with the next", "columns" in upd, False)
    check("an update of other columns has no before (REPLICA IDENTITY DEFAULT)", ("before" in upd, upd["after"]["v"]), (False, 11))
    check("an update of the key has the old key as its before", (key_upd.get("before"), key_upd["key"]), ({"id": 1}, {"id": 2}))
    check("a delete's before is its key, and it has no after", (dele.get("before"), "after" in dele, dele["key"]),
          ({"id": 2}, False, {"id": 2}))
    txn = ev[4:7]
    check("a transaction's changes share its position and xid", len({(e[2]["pos"], e[2]["xid"]) for e in txn}), 1)
    check("only its last change carries the position as the event's id", [e[0] is not None for e in txn], [False, False, True])
    check("a single change's id is its commit's position", ev[0][0], ev[0][2]["pos"])
    check("ids grow with commit order", [int(e[0]) for e in ev if e[0]] == sorted(int(e[0]) for e in ev if e[0]), True)
    check("the row after ADD COLUMN tells the new columns", [k["name"] for k in ev[9][2].get("columns", [])][-1:], ["stamp"])
    check("a table without a key: its delete's before is the whole row", ev[11][2].get("before"), {"a": 1, "b": "x"})
    check("a truncate names its table and holds no row", ("after" in ev[13][2], "before" in ev[13][2]), (False, False))
    if pgok == "1":
        pg = psycopg.connect("host=%s port=%d user=postgres password=postgres dbname=postgres" % (pgsock, pgport),
                             autocommit=True)
        pg.execute("SET TimeZone = 'UTC'")
        pg.execute("CREATE TABLE t (id int PRIMARY KEY, v int, note text, amount numeric(10,2), ok boolean, "
                   "at timestamptz, tags text[], doc jsonb, f float8)")
        pg.execute("INSERT INTO t VALUES " + ROW)
        want = pg.execute("SELECT row_to_json(t)::text FROM t").fetchone()[0]
        check("the values are those row_to_json gives on Postgres 18", ins["after"], json.loads(want))
        pg.close()
    else:
        print("  SKIP: no Postgres 18 to compare the values with")
live.close()

# The whole old row on request, as REPLICA IDENTITY FULL gives it.
full = Sse("/_changes?db=shop&before=1", KEYH)
full.events(0, 0.3)
c.execute("INSERT INTO t2 VALUES ('k2', 2)")
c.execute("UPDATE t2 SET n = 3 WHERE k = 'k2'")
fe = full.events(2)
check("?before=1 gives an update the whole old row", fe[1][2].get("before") if len(fe) == 2 else fe, {"k": "k2", "n": 2})
full.close()

# Resume: from the place before a transaction, it comes again whole, then everything after it, nothing twice.
ids = [e[0] for e in ev]
if len(ev) == 14:
    again = Sse("/_changes?db=shop", dict(KEYH, **{"Last-Event-ID": ids[3]}))
    r = again.events(12)
    check("a stream resumed by Last-Event-ID has every change after the place, in order",
          [(e[1], e[2]["table"], e[2]["pos"]) for e in r[:10]], [(e[1], e[2]["table"], e[2]["pos"]) for e in ev[4:14]])
    check("and the later ones", [(e[1], e[2]["table"]) for e in r[10:]], [("c", "t2"), ("u", "t2")])
    again.close()
    viaq = Sse("/_changes?db=shop&since=" + ids[12], KEYH)
    check("?since= resumes as Last-Event-ID does", [e[1] for e in viaq.events(3)], ["t", "c", "u"])
    viaq.close()

# A place the database never reached, or one no longer kept: reset, a copy of the tables, synced, then on from there.
c.execute("INSERT INTO t (id, v, note) SELECT g, g * 2, 'n' || g FROM generate_series(1, 1200) g")
for since in ("99999999999", "0"):
    cp = Sse("/_changes?db=shop&since=" + since, KEYH)
    first = cp.events(1)
    check("since=%s: the stream says reset first, with no id" % since, [(e[0], e[1]) for e in first], [(None, "reset")])
    rows, end = [], time.time() + 20
    while time.time() < end and not any(e[1] == "synced" for e in rows):
        rows += cp.events(1, 1.0)
    rs = [e for e in rows if e[1] == "r"]
    keys2 = [r[0] for r in c.execute("SELECT k FROM t2").fetchall()]
    check("since=%s: the copy holds every row of every table" % since,
          sorted((e[2]["table"], json.dumps(e[2]["key"], sort_keys=True)) for e in rs),
          sorted([("t", json.dumps({"id": i}, sort_keys=True)) for i in range(1, 1201)] +
                 [("t2", json.dumps({"k": k}, sort_keys=True)) for k in keys2]))
    check("since=%s: a copy's row is the row as it is" % since,
          [e[2]["after"] for e in rs if e[2]["table"] == "t" and e[2]["key"] == {"id": 7}][0:1],
          [dict(id=7, v=14, note="n7", amount=None, ok=None, at=None, tags=None, doc=None, f=None,
                stamp=[e[2]["after"] for e in rs if e[2]["key"] == {"id": 7}][0]["stamp"])])
    check("since=%s: no copied row carries an id" % since, {e[0] for e in rs}, {None})
    syn = [e for e in rows if e[1] == "synced"]
    check("since=%s: synced ends the copy with its position" % since, len(syn) == 1 and syn[0][0] is not None, True)
    c.execute("INSERT INTO t2 VALUES ('after-%s', 9)" % since)
    nxt = cp.events(1)
    check("since=%s: the changes after the copy follow" % since,
          [(e[1], e[2]["key"]) for e in nxt], [("c", {"k": "after-" + since})])
    cp.close()

# A stream of chosen tables has those alone.
only = Sse("/_changes?db=shop&tables=public.t2", KEYH)
only.events(0, 0.3)
c.execute("INSERT INTO t (id) VALUES (5000)")
c.execute("INSERT INTO t2 VALUES ('only', 1)")
check("a stream of public.t2 has its changes alone", [(e[1], e[2]["table"]) for e in only.events(2, 2.0)], [("c", "t2")])
only.close()

# Two shards: each database's stream has its changes, whichever shard took the connection.
got = {}
for d in ("sa", "sb", "sc", "sd"):
    streams = [Sse("/_changes?db=" + d, KEYH, web2) for _ in range(3)]
    for s in streams:
        s.events(0, 0.3)
    k = conn(d, port2)
    k.execute("CREATE TABLE x (id int PRIMARY KEY)")
    k.execute("INSERT INTO x VALUES (1)")
    got[d] = [[(e[1], e[2]["db"]) for e in s.events(1, 5.0)] for s in streams]
    for s in streams:
        s.close()
    k.close()
check("each database of a runtime of two shards streams to every reader",
      got, {d: [[("c", d)]] * 3 for d in ("sa", "sb", "sc", "sd")})
print("  %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
PY
rc=$?
stats=$("$BIN" db stats 2>&1 | grep -E '^(feed_streams|feed_resets):' | tr '\n' ' ')
echo "  stats: $stats"
exit $rc
