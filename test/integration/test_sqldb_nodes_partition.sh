#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: bank accounts over three sql nodes (--nodes) while the cluster is cut apart, in the manner of
# Jepsen's bank test. Ten accounts of 1000; eight clients move money between two of them in a transaction that also
# writes the transfer to a ledger, and remember each transfer whose COMMIT was answered. Meanwhile the leader is cut
# off (its worker frozen for 3 s, so the others elect a new leader and the old one comes back still believing it
# leads), then a follower, then the leader frozen again and, once the others elected, they frozen and every link closed
# so the old one takes writes alone before it hears of the new term, then every node link of a node is closed again
# and again (ss -K). Readers on the
# followers sum the accounts the whole time.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a deposed leader that answers a commit the new leader's log overwrote (an answered transfer missing)
#   * a transfer applied in part, or twice (an account's balance differs from its ledger)
#   * a reader that sees half a transfer, on a follower applying the leader's bundles (a sum other than 10000)
#   * nodes that end apart (the checksums of the accounts and the ledger differ)
#   * a cluster that stops taking transfers after the cuts
#
# RED: a proposal the group refused while its leadership moved, answered as committed: "every answered transfer is
# in the ledger" fails (4 and 7 missing). An entry at a proposal's index taken as that proposal whatever its term is too narrow a race to reach from here;
# test_sqldb_storage's "another leader's entry" case is red for it.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }

echo "=== Integration: bank transfers over three sql nodes cut apart ==="
PY=${SQL_PYTHON:-python3}
"$PY" -c 'import psycopg' 2>/dev/null || { echo "  SKIP: psycopg is required (SQL_PYTHON names a python that has it)"; exit 0; }
[ -n "$(psql_bin)" ] || { echo "  SKIP: no psql"; exit 0; }
daemon_isolate sqldb_nodes_partition
T="$SOCKETLEY_TMPD"
B=$((SL_PORT_BASE + 2161))
declare -A PORT=([a]=$B [b]=$((B + 10)) [c]=$((B + 20)))
LOAD=""
pids_of() { ss -ltnpH "sport = :${PORT[$1]}" 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | grep -vx "${SOCKETLEY_DPID:-0}" | sort -u; }
sig() { local p; for p in $(pids_of "$2"); do kill "-$1" "$p" 2>/dev/null; done; }
cleanup() {
    [ -n "$LOAD" ] && kill "$LOAD" 2>/dev/null
    local n; for n in a b c; do sig CONT $n; done
    daemon_stop
}
trap cleanup EXIT
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
daemon_start "$BIN"
for n in a b c; do
    { echo "self $n"; for m in a b c; do echo "node $m 127.0.0.1:${PORT[$m]} 127.0.0.1:$((PORT[$m] + 5))"; done
      echo "voters a b c"; echo "key cluster the-cluster-secret-0123456789"; } > "$T/$n.nodes"
    "$BIN" create sql $n -p "${PORT[$n]}" --users "$T/users" --dir "$T/$n" --nodes "$T/$n.nodes" -s >/dev/null 2>&1 \
        || bad "node $n is made" "$(tail -3 "$SOCKETLEY_DLOG")"
done
for n in a b c; do sql_ready "${PORT[$n]}" >/dev/null 2>&1 || bad "node $n answers" "no answer"; done
ALL="host=127.0.0.1,127.0.0.1,127.0.0.1 port=${PORT[a]},${PORT[b]},${PORT[c]} user=app password=app-pw sslmode=disable connect_timeout=3"
q() { PGPASSWORD=app-pw PGCONNECT_TIMEOUT=5 timeout 30 "$(psql_bin)" -XAtq "host=127.0.0.1 port=${PORT[$1]} user=app dbname=bank" -c "$2" 2>&1; }
leader_of() {
    local n; for n in a b c; do "$BIN" "$n" nodes 2>/dev/null | awk -F'\t' '$1=="bank" && $3=="leader" {f=1} END {exit !f}' && { echo "$n"; return; }; done
    echo none
}
wait_leader() { local _ L; for _ in $(seq 1 150); do L=$(leader_of); [ "$L" != none ] && { echo $L; return; }; sleep 0.2; done; echo none; }

cat > "$T/bank.py" <<'PY'
import sys, threading, time, random, psycopg
dsn, mode = sys.argv[1], sys.argv[2]
def ready(db, attrs="read-write"):
    last = None
    for _ in range(300):
        try:
            return psycopg.connect(dsn + f" dbname={db} target_session_attrs={attrs}", autocommit=True)
        except psycopg.OperationalError as e:
            last = e
            time.sleep(0.1)
    raise last
def retried(fn):
    # A statement refused while the leadership moves or the database opens (57P03, 25006, 40001) is tried again.
    last = None
    for _ in range(150):
        try:
            return fn()
        except psycopg.errors.DuplicateDatabase:
            return None
        except psycopg.Error as e:
            last = e
            time.sleep(0.2)
    raise last
if mode == "setup":
    # Until every database's leadership has gone over to the catalog's leader, the node that writes postgres may
    # not be the one that writes the catalog: asked again until one takes it.
    for _ in range(100):
        try:
            ready("postgres").execute("CREATE DATABASE bank")
            break
        except psycopg.errors.DuplicateDatabase:
            break
        except psycopg.Error:
            time.sleep(0.2)
    def tables():
        with ready("bank").transaction() as t:
            c = t.connection
            c.execute("CREATE TABLE acct (id int PRIMARY KEY, bal bigint NOT NULL)")
            c.execute("CREATE TABLE ledger (tid bigint PRIMARY KEY, src int NOT NULL, dst int NOT NULL, amount int NOT NULL)")
            c.execute("INSERT INTO acct SELECT g, 1000 FROM generate_series(1, 10) g")
    retried(tables)
    sys.exit(0)
if mode == "one":
    def one():
        c = ready("bank")
        with c.transaction():
            c.execute("UPDATE acct SET bal = bal - 1 WHERE id = 1")
            c.execute("UPDATE acct SET bal = bal + 1 WHERE id = 2")
            c.execute("INSERT INTO ledger VALUES (%s, 1, 2, 1)", (int(sys.argv[3]),))
    retried(one)
    print("ok")
    sys.exit(0)
# load <acked> <sums> <follower ports...>: transfers until killed; readers sum the accounts on each follower.
acked, sums = open(sys.argv[3], "a", buffering=1), open(sys.argv[4], "a", buffering=1)
ports = sys.argv[5:]
lock = threading.Lock()
# Each transfer thread's phase, the node it talks to and since when, and its last error: what a failure prints.
state = {}
def mark(k, phase, c=None, err=None):
    port = c.info.port if c is not None and not c.closed else "-"
    old = state.get(k, ("", "", 0, ""))
    state[k] = (phase, port, time.time(), err if err is not None else old[3])
def transfers(k):
    rng = random.Random(k)
    tid = k * 1000000
    c = None
    while True:
        tid += 1
        try:
            if c is None or c.closed:
                mark(k, "connect")
                c = ready("bank")
            a, b = rng.sample(range(1, 11), 2)
            x = rng.randint(1, 50)
            mark(k, "transfer", c)
            with c.transaction():
                c.execute("UPDATE acct SET bal = bal - %s WHERE id = %s", (x, a))
                c.execute("UPDATE acct SET bal = bal + %s WHERE id = %s", (x, b))
                c.execute("INSERT INTO ledger VALUES (%s, %s, %s, %s)", (tid, a, b, x))
                mark(k, "commit", c)
            with lock:
                acked.write(f"{tid}\n")
        except psycopg.OperationalError as e:
            mark(k, "reconnect", c, type(e).__name__ + ": " + str(e).strip().splitlines()[0][:120])
            c = None
            time.sleep(0.05)
        except psycopg.errors.ReadOnlySqlTransaction as e:
            # A node that lost the lead keeps the session and refuses its writes: the client goes to the new leader,
            # as target_session_attrs chooses only when it connects.
            mark(k, "reconnect", c, type(e).__name__ + ": " + str(e).strip().splitlines()[0][:120])
            if c is not None:
                c.close()
            c = None
            time.sleep(0.05)
        except psycopg.Error as e:
            mark(k, "retry", c, type(e).__name__ + ": " + str(e).strip().splitlines()[0][:120])
            time.sleep(0.01)
def dump():
    while True:
        now = time.time()
        text = "".join(f"t{k} {p} port {port} for {now - t:.1f} s; last error {e}\n" for k, (p, port, t, e) in sorted(state.items()))
        with open(sys.argv[3] + ".state", "w") as f:
            f.write(text)
        time.sleep(0.5)
def reader(port):
    c = None
    while True:
        try:
            if c is None or c.closed:
                c = psycopg.connect(f"host=127.0.0.1 port={port} user=app password=app-pw sslmode=disable dbname=bank "
                                    "connect_timeout=3", autocommit=True)
            s = c.execute("SELECT sum(bal) FROM acct").fetchone()[0]
            with lock:
                sums.write(f"{s}\n")
        except psycopg.Error:
            c = None
            time.sleep(0.05)
ts = [threading.Thread(target=transfers, args=(k,), daemon=True) for k in range(1, 9)]
ts += [threading.Thread(target=reader, args=(p,), daemon=True) for p in ports]
ts.append(threading.Thread(target=dump, daemon=True))
for t in ts: t.start()
while True: time.sleep(1)
PY

timeout 120 "$PY" "$T/bank.py" "$ALL" setup >/dev/null 2>&1 || { bad "setup" "the bank database"; exit 1; }
L=$(wait_leader)
same "a node leads bank" "$([ "$L" != none ] && echo yes)" "yes"
FS=$(for n in a b c; do [ $n != "$L" ] && echo ${PORT[$n]}; done | tr '\n' ' ')
"$PY" "$T/bank.py" "$ALL" load "$T/acked" "$T/sums" $FS 2>"$T/load.err" &
LOAD=$!
sleep 2
# The leader cut off: frozen while the others elect, then back believing it leads.
sig STOP "$L"; sleep 3; sig CONT "$L"
sleep 2
L2=$(wait_leader)
# A follower cut off.
F=$(for n in a b c; do [ $n != "$L2" ] && { echo $n; break; }; done)
sig STOP "$F"; sleep 2; sig CONT "$F"
sleep 1
# A deposed leader running alone: frozen while the others elect, the others then frozen and every node link closed, so
# it wakes still leading, takes the transfers queued on its clients in its old term, and only then hears of the new one,
# whose log has other entries at those indexes.
if sudo -n true 2>/dev/null; then
    L3=$(wait_leader)
    O3=$(for n in a b c; do [ $n != "$L3" ] && echo $n; done)
    sig STOP "$L3"; sleep 3
    for n in $O3; do sig STOP $n; done
    sudo -n ss -K "( sport = :$((PORT[a] + 5)) or dport = :$((PORT[a] + 5)) or sport = :$((PORT[b] + 5)) or dport = :$((PORT[b] + 5)) or sport = :$((PORT[c] + 5)) or dport = :$((PORT[c] + 5)) )" >/dev/null 2>&1
    sig CONT "$L3"; sleep 1.5
    for n in $O3; do sig CONT $n; done
    sleep 2
fi
# Every node link of a node closed, again and again.
if sudo -n true 2>/dev/null; then
    X=$(for n in a b c; do [ $n != "$F" ] && { echo $n; break; }; done)
    for _ in $(seq 1 10); do sudo -n ss -K "( sport = :$((PORT[$X] + 5)) or dport = :$((PORT[$X] + 5)) )" >/dev/null 2>&1; sleep 0.3; done
fi
sleep 2
# Progress, not speed: the load goes on past the cuts until fifty are answered, which a loaded machine takes longer for.
for _ in $(seq 1 600); do [ "$(sort -u "$T/acked" 2>/dev/null | wc -l)" -ge 50 ] && break; sleep 0.1; done
kill "$LOAD" 2>/dev/null; wait "$LOAD" 2>/dev/null; LOAD=""

n=$(sort -u "$T/acked" | wc -l)
if [ "$n" -ge 50 ]; then ok "$n transfers answered while the cluster was cut apart"; else
    bad "transfers answered while the cluster was cut apart" "$n ($(tail -2 "$T/load.err"))"
    sed 's/^/    load: /' "$T/acked.state" 2>/dev/null
    for m in a b c; do echo "    $m (${PORT[$m]}): $("$BIN" "$m" nodes 2>&1 | awk -F'\t' '$1=="bank"' | tr '\t' ' ')"; done
fi
same "the cluster takes a transfer after the cuts" "$(timeout 120 "$PY" "$T/bank.py" "$ALL" one 999000001 2>&1 | tail -1)" "ok"
echo 999000001 >> "$T/acked"
L=$(wait_leader)
want=$(q "$L" "SELECT count(*) FROM ledger")
for n in a b c; do
    got=""; for _ in $(seq 1 100); do got=$(q $n "SELECT count(*) FROM ledger"); [ "$got" = "$want" ] && break; sleep 0.1; done
done
for n in a b c; do
    missing=$(comm -23 <(sort -u "$T/acked") <(q $n "SELECT tid FROM ledger" | sort -u) | wc -l)
    same "node $n: every answered transfer is in the ledger" "$missing" "0"
    same "node $n: the accounts sum to 10000" "$(q $n "SELECT sum(bal) FROM acct")" "10000"
    same "node $n: each account is 1000 and its ledger" "$(q $n "SELECT count(*) FROM acct a WHERE bal <> 1000
        - coalesce((SELECT sum(amount) FROM ledger WHERE src = a.id), 0) + coalesce((SELECT sum(amount) FROM ledger WHERE dst = a.id), 0)")" "0"
done
digest() { q "$1" "SELECT md5(string_agg(id || ':' || bal, ',' ORDER BY id)) || md5(coalesce(string_agg(tid || ':' || src || ':' || dst || ':' || amount, ',' ORDER BY tid), '')) FROM acct FULL JOIN ledger ON false"; }
same "the nodes hold the same accounts and ledger" "$(digest a)|$(digest b)" "$(digest c)|$(digest c)"
reads=$(wc -l < "$T/sums")
torn=$(grep -cvx 10000 "$T/sums")
[ "$reads" -ge 20 ] && same "every one of the $reads sums read on the followers during the cuts is 10000" "$torn" "0" \
    || bad "sums read on the followers during the cuts" "$reads"

[ "$FAIL" -eq 0 ] || tail -8 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
