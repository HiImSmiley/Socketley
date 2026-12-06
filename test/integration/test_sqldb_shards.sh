#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# A sql runtime of four shards (sqldb_P61 6.7, 8.1) as psycopg drives it: each database is one shard's, made on the
# shard with the fewest, and every connection to it -- whichever shard the kernel gave it, plaintext or TLS --
# is served by that shard; socketley_global is shard 0's and every shard reads the same
# pg_database and roles; a CancelRequest reaches its session's shard; DROP DATABASE of another shard's database ends
# its sessions there; a copy of a template is made by the template's shard; and a restart keeps each database's data and shard.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * every shard opening the same directory: a connection on another shard misses the table or its rows
#   * a connection not handed to its database's shard (its backend pid's top byte names the shard serving it)
#   * the databases all made on one shard, or a restart moving one
#   * another shard's copy of socketley_global stale: pg_database or a new role differs between shards
#   * TLS lost on the way to the database's shard: ssl_in_use, channel binding, a statement of many records each way
#   * a TLS connection relayed through the shard that took it, rather than handed with both keys in the kernel
#   * a cancel that only works when it lands on the session's own shard
#   * DROP DATABASE ... WITH (FORCE) by a session moved from the database's shard: refused there with 55006 at once,
#     as if the asker were gone, since its number names that shard
#   * a session ended on a mirror closed without its FATAL 57P01, which waited with its pipeline's answers
#   * a session whose state is past 64 KiB (400 prepared statements) ended by its first write on a mirror
#   * a savepoint made in a block on a mirror missing on the owner, so ROLLBACK TO it fails there
#   * many sessions moving to the owner at the same moment ended with 57P03 once the owner's mailbox was full (it holds
#     ten), instead of waiting for room
#   * a connection in the first moment after a start refused with 57P03 by its database's shard, which another shard
#     handed it to before that shard had opened its databases
#   * connections left where the kernel's reuseport hash put them, so one shard holds far more than another; or a
#     shard's count of its sessions not given back when one closes or is handed on
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }
command -v openssl >/dev/null || { echo "  SKIP: openssl is required"; exit 0; }

daemon_isolate sql_shards
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1989))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a sql runtime of four shards ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/^\(app:.*\)$/\1 admin/' "$T/users"
chmod 600 "$T/users"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$T/key.pem" -out "$T/cert.pem" -days 2 -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
daemon_start "$BIN"
"$BIN" create sql sh -p "$P" --shards 4 --bind 127.0.0.1 --tls --cert "$T/cert.pem" \
    --key "$T/key.pem" --users "$T/users" --dir "$T/db" --fsync never -s >/dev/null 2>&1
ok "$?" 0 "a runtime of four shards starts"
sql_ready "$P" >/dev/null 2>&1

cat > "$T/drive.py" <<'PY'
import os, subprocess, sys, time, threading, psycopg
port, sock, phase = int(sys.argv[1]), sys.argv[2], sys.argv[3]
N = 8
def say(name, value):
    print(f"{name}|{value}", flush=True)
def connect(db, user="app", pw=None, host="127.0.0.1", ssl="disable", extra=""):
    pw = pw or user + "-pw"
    return psycopg.connect(f"host={host} port={port} user={user} password={pw} dbname={db} sslmode={ssl} "
                           f"connect_timeout=30 {extra}", autocommit=True)
def one(c, sql):
    return c.execute(sql).fetchone()[0]
def shard(c):
    return one(c, "SELECT pg_backend_pid()") >> 24
def state(c, sql):
    try:
        c.execute(sql)
        return "ok"
    except psycopg.Error as e:
        return e.diag.sqlstate
dbs = [f"d{i}" for i in range(N)]

if phase == "first":
    pg = connect("postgres")
    for d in dbs:
        pg.execute(f"CREATE DATABASE {d}")
    for d in dbs:
        c = connect(d)
        c.execute("CREATE TABLE t (v text)")
        c.execute(f"INSERT INTO t VALUES ('{d}')")
        c.close()

# Every connection to a database, plaintext and TLS, finds its rows on whichever shard serves it; stats name the owners.
owners, found, tls_ok = {}, 0, 0
for d in dbs + ["postgres"]:
    for i in range(12):
        how = i % 3
        c = connect(d, ssl="require" if how == 2 else "disable", extra="application_name=a%d" % how)
        if how == 2 and c.info.pgconn.ssl_in_use:
            # A write first, so a reader on another shard's mirror moves to the owner with its keys in the kernel.
            if d != "postgres":
                c.execute("UPDATE t SET v = v")
            # A statement of many records each way, which the kernel decrypts and encrypts on the serving shard.
            big = "x" * 200000
            if c.execute("SELECT length(%s::text), repeat('y', 300000)", (big,)).fetchone() == (200000, "y" * 300000):
                tls_ok += 1
        if d != "postgres" and one(c, "SELECT string_agg(v, ',') FROM t") == d:
            found += 1
        c.close()
def owned():
    o = {}
    for l in subprocess.run([os.environ["BIN"], "stats", "sh"], capture_output=True, text=True).stdout.splitlines():
        if l.startswith("owns:"):
            n, _, names = l[5:].partition(" ")
            for d in filter(None, names.split(",")):
                o[d] = int(n)
    return o
owners = owned()
say("rows found", found)
say("tls kept", tls_ok)
say("postgres on", owners["postgres"])
say("shards used", len({owners[d] for d in dbs}))
with open(sys.argv[4], "a") as f:
    f.write(phase + " " + " ".join(f"{d}:{owners[d]}" for d in dbs) + "\n")

# socketley_global as every shard reads it.
lists = set()
for d in dbs:
    c = connect(d, ssl="require")
    lists.add(one(c, "SELECT string_agg(datname, ' ' ORDER BY datname) FROM pg_database"))
    c.close()
say("pg_database alike", len(lists))

# A role that owns a table and holds a right in another shard's database is kept by a DROP ROLE on shard 0, which
# reads the count that shard wrote to socketley_global; after the restart too.
held_in = next(d for d in dbs if owners[d] != 0)
keeper = connect("postgres")
if phase == "first":
    keeper.execute("CREATE ROLE kept LOGIN PASSWORD 'kept-pw'")
    c = connect(held_in)
    c.execute("GRANT CREATE ON SCHEMA public TO kept")
    c.close()
    k = connect(held_in, user="kept")
    k.execute("CREATE TABLE kept_t (v int)")
    k.close()
try:
    keeper.execute("DROP ROLE kept")
    say("role held elsewhere", "dropped")
except psycopg.Error as e:
    # Its line alone: a copy of that database made later (dc) holds the same and is listed after it.
    mine = [l for l in (e.diag.message_detail or "").splitlines() if l.endswith(" " + held_in)]
    say("role held elsewhere", mine[0].replace(held_in, "<its database>") if mine else e.diag.message_detail)
keeper.close()

if phase == "first":
    # Many TLS connections at once, so some arrive while their handshake's tickets are still being sent: each is
    # handed once they are gone, its startup packet with it.
    other = next(d for d in dbs if owners[d] != 0)
    answered = []
    def burst():
        try:
            c = connect(other, ssl="require")
            answered.append(one(c, "SELECT count(*) FROM t"))
            c.close()
        except Exception:
            pass
    for _ in range(4):
        ts = [threading.Thread(target=burst) for _ in range(48)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(15)
    say("burst answered", len(answered))

    # CREATE DATABASE ... TEMPLATE from shard 0 of a database another shard owns: that shard copies it and owns the copy.
    src = next(d for d in dbs if owners[d] != 0)
    say("copied", state(pg, f"CREATE DATABASE dc TEMPLATE {src}"))
    c = connect("dc")
    say("copy rows", "same" if one(c, "SELECT string_agg(v, ',') FROM t") == src else "differ")
    say("copy shard", "template's" if owned().get("dc") == owners[src] else "another")
    c.close()

    # A role made on one shard signs in on every other, over TLS with its channel bound too.
    a = next(d for d in dbs if owners[d] != 0)
    connect(a).execute("CREATE ROLE carol LOGIN PASSWORD 'carol-pw'")
    ins = 0
    for d in dbs:
        c = connect(d, user="carol", ssl="require", extra="channel_binding=require")
        ins += one(c, "SELECT current_user") == "carol"
        c.close()
    say("role everywhere", ins)

    # A cancel reaches its session's shard, whichever shard its own connection lands on.
    cancelled = 0
    for d in dbs:
        c = connect(d)
        threading.Timer(0.3, c.cancel).start()
        t0 = time.monotonic()
        try:
            c.execute("SELECT pg_sleep(20)")
        except psycopg.errors.QueryCanceled:
            cancelled += time.monotonic() - t0 < 10
        c.close()
    say("cancelled", cancelled)

    # DROP DATABASE from shard 0's postgres of a database another shard owns, a session there ended by FORCE.
    pg.execute("CREATE DATABASE dv")
    held = connect("dv")
    say("dv elsewhere", "yes" if owned().get("dv", 0) != 0 else "no")
    say("drop forced", state(pg, "DROP DATABASE dv WITH (FORCE)"))
    try:
        held.execute("SELECT 1")
        say("its session", "still there")
    except psycopg.Error as e:
        say("its session", e.diag.sqlstate or "closed")

    # The same by a session read on shard X's mirror of postgres, which its write moved to shard 0, of a database X
    # owns: its number still names X, where it is not, and X waits for the ended session rather than refusing.
    made, target = [], None
    for k in range(8):
        pg.execute(f"CREATE DATABASE dm{k}")
        made.append(f"dm{k}")
        if owned().get(f"dm{k}", 0) != 0:
            target = f"dm{k}"
            break
    x = owned().get(target, -1)
    mover = next((c for c in (connect("postgres") for _ in range(60)) if shard(c) == x), None)
    held = next((c for c in (connect(target) for _ in range(60)) if shard(c) != x), None) if mover else None
    say("moved asker", state(mover, f"DROP DATABASE {target} WITH (FORCE)") if held else f"no setup: shard {x} {target}")
    # The session it ended read on a mirror, whose answers wait for its pipeline's end: its FATAL still goes out.
    say("mirror session ended", state(held, "SELECT 1") if held else "no setup")
    for d in made:
        if d != target:
            pg.execute(f"DROP DATABASE {d}")
PY

declare -A want=(
  ["rows found"]="96"
  ["tls kept"]="36"
  ["postgres on"]="0"
  ["shards used"]="4"
  ["pg_database alike"]="1"
  ["role held elsewhere"]="2 objects in database <its database>"
  ["role everywhere"]="8"
  ["cancelled"]="8"
  ["burst answered"]="192"
  ["copied"]="ok"
  ["copy rows"]="same"
  ["copy shard"]="template's"
  ["dv elsewhere"]="yes"
  ["drop forced"]="ok"
  ["its session"]="57P01"
  ["moved asker"]="ok"
  ["mirror session ended"]="57P01"
)
seen=0
run() {
    while IFS='|' read -r name value; do
        seen=$((seen+1))
        ok "$value" "${want[$name]:-?}" "$1: $name"
    done < <(BIN="$BIN" "$PY" "$T/drive.py" "$P" "$T/s" "$1" "$T/owners" 2>&1)
}
run first
# A TLS connection read on a mirror, or handed before one is ready, has both keys in the kernel: none goes through a relay.
STATS=$("$BIN" stats sh 2>&1)
ok "$(echo "$STATS" | awk -F: '$1=="relayed"{s+=$2} END{print s+0}')" 0 "no TLS connection relayed"
ok "$(echo "$STATS" | awk -F: '$1=="handed_tls"{s+=$2} END{print (s>=1)}')" 1 "TLS connections handed with kernel TLS"
ok "$(ls "$T/db/db" | wc -l)" 10 "ten databases on the disk, the dropped one's directory gone"
"$BIN" stop sh >/dev/null 2>&1 && "$BIN" start sh >/dev/null 2>&1
sql_ready "$P" >/dev/null 2>&1
run again
ok "$(cut -d' ' -f2- "$T/owners" | sort -u | wc -l)" 1 "a restart keeps each database on its shard"

# Connections to every database at once the moment a start returns, while the shards still open their databases:
# each waits for its shard, none is refused.
cat > "$T/early.py" <<'PY'
import os, sys, threading, time, psycopg
port, go, res = int(sys.argv[1]), sys.argv[2], []
def one(db):
    try:
        with psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname={db} sslmode=disable "
                             "connect_timeout=30", autocommit=True) as c:
            res.append("ok" if c.execute("SELECT 1").fetchone()[0] == 1 else "wrong")
    except psycopg.OperationalError as e:
        res.append("starting up" if "starting up" in str(e) else str(e).strip().splitlines()[-1])
ts = [threading.Thread(target=one, args=(d,)) for d in ["postgres"] + [f"d{i}" for i in range(8)] for _ in range(4)]
while not os.path.exists(go):
    time.sleep(0.001)
for t in ts: t.start()
for t in ts: t.join()
print(" ".join(f"{k}:{res.count(k)}" for k in sorted(set(res))))
PY
early=""
for i in 1 2 3 4 5; do
    "$BIN" stop sh >/dev/null 2>&1
    # The clients are loaded and waiting before the start, so they knock the moment it returns.
    rm -f "$T/go"
    "$PY" "$T/early.py" "$P" "$T/go" > "$T/early.out" 2>&1 &
    sleep 1
    "$BIN" start sh >/dev/null 2>&1
    touch "$T/go"
    wait $!
    early+="$(cat "$T/early.out") "
done
ok "$early" "$(printf 'ok:36 %.0s' 1 2 3 4 5)" "connections the moment five starts return each wait for their shard, none refused"
ok "$seen" "$(( 17 + 6 ))" "every check ran"

# A session of 400 prepared statements read on a mirror, past what a handover carries: its write moves it all the same,
# its state sent to the owner ahead of its descriptor, and its statements answer there.
cat > "$T/big.py" <<'PY'
import sys, psycopg
port = int(sys.argv[1])
for i in range(40):
    c = psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname=d1 sslmode=disable", autocommit=True)
    c.prepare_threshold = 0
    c.prepared_max = 1000
    if c.execute("SELECT pg_backend_pid()").fetchone()[0] >> 24 != int(sys.argv[2]):
        break
    c.close()
pad = "p" * 200
for i in range(400):
    c.execute(f"SELECT count(*) FROM t WHERE v <> '{pad}{i}' AND length(%s) > 0", ("x",)).fetchone()
try:
    c.execute("UPDATE t SET v = v")
    moved = "moved"
except psycopg.Error as e:
    moved = e.diag.sqlstate
print(moved, c.execute(f"SELECT count(*) FROM t WHERE v <> '{pad}399' AND length(%s) > 0", ("x",)).fetchone()[0])
# A savepoint made in a block on the mirror is on the owner for ROLLBACK TO after the block's write moved it.
for i in range(40):
    s = psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname=d1 sslmode=disable", autocommit=True)
    if s.execute("SELECT pg_backend_pid()").fetchone()[0] >> 24 != int(sys.argv[2]):
        break
    s.close()
s.execute("BEGIN")
s.execute("SELECT count(*) FROM t")
s.execute("SAVEPOINT s1")
s.execute("INSERT INTO t VALUES ('q')")
try:
    s.execute("ROLLBACK TO SAVEPOINT s1")
    back = "ok"
except psycopg.Error as e:
    back = e.diag.sqlstate
s.execute("COMMIT")
print(back, s.execute("SELECT count(*) FROM t WHERE v = 'q'").fetchone()[0])
PY
OWN1=$(grep -o 'd1:[0-9]*' "$T/owners" | tail -1 | cut -d: -f2)
"$PY" "$T/big.py" "$P" "${OWN1:-0}" > "$T/big.out" 2>&1
ok "$(sed -n 1p "$T/big.out")" "moved 1" "a session of 400 prepared statements moves to the owner"
ok "$(sed -n 2p "$T/big.out")" "ok 0" "ROLLBACK TO a savepoint made on the mirror, after the block's write moved it"

# 120 sessions read on mirrors, each with 140 prepared statements (about 35 KiB of state its move carries), then all
# write at the same moment: a mirror's moves fill its link to the owner's mailbox, and every one waits for room.
cat > "$T/herd.py" <<'PY'
import os, signal, sys, threading, time, psycopg
port, own, own_pid = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
if own_pid <= 1:
    sys.exit("no owner pid")
# Those on the owner stay open: the shards' balance would give every new one to a shard that closes them.
conns, spare = [], []
for i in range(600):
    c = psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw dbname=d1 sslmode=disable", autocommit=True)
    (conns if c.execute("SELECT pg_backend_pid()").fetchone()[0] >> 24 != own else spare).append(c)
    if len(conns) == 120:
        break
pad = "p" * 200
for c in conns:
    c.prepare_threshold = 0
    c.prepared_max = 1000
    for i in range(140):
        c.execute(f"SELECT count(*) FROM t WHERE v <> '{pad}{i}' AND length(%s) > 0", ("x",)).fetchone()
go = threading.Barrier(len(conns))
res = []
def write(c):
    go.wait()
    try:
        c.execute("INSERT INTO t VALUES ('herd')")
        res.append("moved")
    except psycopg.Error as e:
        res.append(e.diag.sqlstate or "error")
# The owner stopped for a moment, as a loop busy under load: its mailbox is not read meanwhile.
os.kill(own_pid, signal.SIGSTOP)
ts = [threading.Thread(target=write, args=(c,)) for c in conns]
for t in ts: t.start()
time.sleep(1.5)
os.kill(own_pid, signal.SIGCONT)
for t in ts: t.join()
print(" ".join(f"{k}:{res.count(k)}" for k in sorted(set(res))))
PY
refused0=$("$BIN" stats sh 2>/dev/null | awk -F: '$1=="move_refused"{s+=$2} END{print s+0}')
moved0=$("$BIN" stats sh 2>/dev/null | awk -F: '$1=="moved_in"{s+=$2} END{print s+0}')
own_pid=$("$BIN" stats sh 2>/dev/null | awk -F: -v i="${OWN1:-0}" '$1=="shard_pids" {split($2, p, ","); print p[i + 1]; exit}')
ok "$("$PY" "$T/herd.py" "$P" "${OWN1:-0}" "${own_pid:-0}" 2>&1 | tail -1)" "moved:120" "120 sessions on mirrors writing at once all move to the owner"
ok "$(( $("$BIN" stats sh 2>/dev/null | awk -F: '$1=="move_refused"{s+=$2} END{print s+0}') - refused0 ))/$(( \
    $("$BIN" stats sh 2>/dev/null | awk -F: '$1=="moved_in"{s+=$2} END{print s+0}') - moved0 ))" "0/120" \
    "no move refused while the owner's mailbox was full, and all 120 moved in"

# Sessions on mirrors each send 1000 UPDATEs of 1 KB in one pipeline, whose first write moves them: the bytes a read
# still in the ring brings after the move began go with the descriptor, and every statement is answered.
cat > "$T/pipe.py" <<'PY'
import sys, threading, psycopg
port, own = int(sys.argv[1]), int(sys.argv[2])
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=d1 sslmode=disable"
c = psycopg.connect(dsn, autocommit=True)
c.execute("CREATE TABLE pm (id int PRIMARY KEY, v text)")
c.execute("INSERT INTO pm SELECT g, 'x' FROM generate_series(1, 8000) g")
answered = 0
for rnd in range(3):
    conns, spare = [], []
    for _ in range(400):
        s = psycopg.connect(dsn, autocommit=True)
        (conns if s.execute("SELECT pg_backend_pid()").fetchone()[0] >> 24 != own else spare).append(s)
        if len(conns) == 8:
            break
    ok = []
    def w(k, s):
        with s.cursor() as cur:
            cur.executemany("UPDATE pm SET v = %s WHERE id = %s", [(("r%d-%d-" % (rnd, i)) * 100, k * 1000 + i + 1) for i in range(1000)])
        ok.append(k)
    ts = [threading.Thread(target=w, args=(k, s), daemon=True) for k, s in enumerate(conns)]
    for t in ts: t.start()
    for t in ts: t.join(30)
    answered += len(ok)
    for s in spare: s.close()
print(answered, c.execute("SELECT count(*) FROM pm WHERE v LIKE 'r2-%'").fetchone()[0])
PY
ok "$("$PY" "$T/pipe.py" "$P" "${OWN1:-0}" 2>&1 | tail -1)" "24 8000" \
    "24 sessions each moved by the first write of a 1000-statement pipeline get every answer"

# 64 connections opened one after another, then 64 more at once, while all are held: each accept the reuseport hash
# gave a shard holding two more than another goes on to the one holding the fewest; once they close, none is counted.
cat > "$T/spread.py" <<'PY'
import sys, threading, collections, psycopg
port = int(sys.argv[1])
dsn = f"host=127.0.0.1 port={port} user=app password=app-pw dbname=d1 sslmode=disable"
def spread(conns):
    n = collections.Counter(c.execute("SELECT pg_backend_pid()").fetchone()[0] >> 24 for c in conns)
    return max(n[s] for s in range(4)) - min(n[s] for s in range(4))
one = [psycopg.connect(dsn, autocommit=True) for _ in range(64)]
a = spread(one)
many, lock = [], threading.Lock()
def opener():
    c = psycopg.connect(dsn, autocommit=True)
    with lock:
        many.append(c)
ts = [threading.Thread(target=opener) for _ in range(64)]
for t in ts: t.start()
for t in ts: t.join()
b = spread(one + many)
for c in one + many: c.close()
print("one", "even" if a <= 1 else a, "many", "even" if b <= 2 else b)
PY
balanced0=$("$BIN" stats sh 2>/dev/null | awk -F: '$1=="balanced_in"{s+=$2} END{print s+0}')
ok "$("$PY" "$T/spread.py" "$P" 2>&1 | tail -1)" "one even many even" \
    "128 held connections spread over the four shards evenly, whichever shard the kernel gave each"
moved_on=$(( $("$BIN" stats sh 2>/dev/null | awk -F: '$1=="balanced_in"{s+=$2} END{print s+0}') - balanced0 ))
ok "$([ "$moved_on" -gt 0 ] && echo some || echo none)" "some" "some accepts were handed on for the balance"
placed=x
for _ in $(seq 50); do
    placed=$("$BIN" stats sh 2>/dev/null | awk -F: '$1=="placed"{s+=$2} END{print s+0}')
    [ "$placed" = 0 ] && break
    sleep 0.1
done
ok "$placed" "0" "every shard counts no session once all are closed"

echo ""
echo "  $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
