#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a sql runtime's --archive (plan sqldb_P61 db_backup) with a storage runtime as the bucket -- a base
# backup taken under write load, the log archived beside it, a restore into an empty runtime with the same rows, a
# restore to a point in time, and a base cut short that a restore never takes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a base backup that never ends while commits go on (its checkpoint held for ever, its `done` never written)
#   * a restore that misses the commits after the base: the log not archived, or not replayed after the base's LSN
#   * a restore whose rows differ from the source's (a page file cut short, a segment sent from the wrong offset)
#   * a restore to a point in time that keeps a commit made after it, or loses one made before it
#   * a base without its `done` (an upload cut short) taken as whole: the restore reads a page file half written
#   * a bucket that refuses the upload reported as a complete backup
#   * a restore that cannot end leaving the runtime up, its clients waiting on a port nobody answers
#   * a restore into a runtime that already holds databases
#   * a large transaction whose moved rows the log names as pages of the source's file, missing from every restore
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_backup
T="$SOCKETLEY_TMPD"
SP=$((SL_PORT_BASE+1961)); P=$((SL_PORT_BASE+1962)); P2=$((SL_PORT_BASE+1963)); P3=$((SL_PORT_BASE+1964))
PASS=0; FAIL=0
same() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  PASS: $1"; else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
bad() { echo "  FATAL: $1: $2"; exit 2; }
LP=""
trap 'touch "$T/stop"; [ -n "$LP" ] && wait "$LP"; daemon_stop' EXIT

echo "=== Integration: sql --archive, base backups and the log in a bucket, restored whole and to a point in time ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
daemon_start "$BIN"
AK=sqlArchKey0001; SK=sqlArchSecret0123456789abcdef
"$BIN" create storage st -p "$SP" --dir "$T/st" --access-key "$AK" --secret-key "$SK" -s >/dev/null 2>&1 || bad "create storage" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$SP/" && break; sleep 0.1; done
s3() { curl -s --aws-sigv4 "aws:amz:us-east-1:s3" --user "$AK:$SK" "$@"; }
s3 -o /dev/null -X PUT "http://127.0.0.1:$SP/arch"
printf 'access_key = %s\nsecret_key = %s\n' "$AK" "$SK" > "$T/s3"; chmod 600 "$T/s3"
printf 'access_key = %s\nsecret_key = wrongSecret0123456789\n' "$AK" > "$T/s3bad"; chmod 600 "$T/s3bad"
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
URL="http://127.0.0.1:$SP/arch/sql"
"$BIN" create sql db -p "$P" --shards 2 --users "$T/users" --dir "$T/db" --fsync always --max-tx-bytes 16M \
    --archive "$URL" --archive-credentials "$T/s3" -s >/dev/null 2>&1 || bad "create sql" "$(tail -3 "$SOCKETLEY_DLOG")"
sql_ready "$P" || bad "sql" "no answer"
q() { sql_psql "${2:-$P}" app app-pw "${3:-shop}" "$1"; }
for _ in $(seq 1 50); do [ "$(q 'CREATE DATABASE shop' "$P" postgres)" = "" ] && break; sleep 0.2; done
q "CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL, note text)" >/dev/null
SUM="SELECT count(*) || ' ' || coalesce(sum(v), 0) || ' ' || md5(coalesce(string_agg(id || ':' || v || ':' || note, ',' ORDER BY id), '')) FROM t"
backups() { "$BIN" "$1" backups 2>&1; }
# Every database's newest base whole and its log archived up to its durable end.
caught_up() {
    backups "$1" | awk -F'\t' 'NR > 1 && $2 != "restore" {n++; if ($4 == "done" && $5 + 0 >= $6 + 0 && $6 + 0 > 0) ok++} END {print (n > 0 && n == ok) ? "yes" : "no " n " " ok}'
}

# Writes going on the whole time a base is taken: a thousand rows a statement, one statement after another.
load() {
    local i=$1
    while [ ! -e "$T/stop" ]; do
        q "INSERT INTO t SELECT g, g % 977, 'r' || g FROM generate_series($((i * 1000)), $((i * 1000 + 999))) g" >/dev/null
        q "UPDATE t SET v = v + 1 WHERE id % 13 = $((i % 13))" >/dev/null
        i=$((i + 1))
    done
    echo "$i" > "$T/load.end"
}
load 0 &
LP=$!
for _ in $(seq 1 100); do [ "$(q 'SELECT count(*) FROM t')" -ge 5000 ] 2>/dev/null && break; sleep 0.1; done
out=$("$BIN" db backup 2>&1)
same "a backup is asked for" "$out" ""
st=""
for _ in $(seq 1 300); do
    st=$(backups db | awk -F'\t' 'NR > 1 && $2 != "restore" {print $1 "=" $4}' | sort | tr '\n' ' ')
    case "$st" in *running*|*asked*|"") sleep 0.1;; *) break;; esac
done
same "the bases end while the writes go on" "$st" "-=done postgres=done shop=done "
# The load commits past the bases' end before it stops, however fast they ended.
seen=$(q 'SELECT count(*) FROM t')
for _ in $(seq 1 300); do [ "$(q 'SELECT count(*) FROM t')" -gt "$seen" ] 2>/dev/null && break; sleep 0.1; done
touch "$T/stop"; wait "$LP"; LP=""
rm -f "$T/stop"
# One transaction of about 20 MB, past the 2 MB at which its rows move to pages: the log holds its rows, not pages.
out=$(q "BEGIN; INSERT INTO t SELECT g, g % 7, repeat(md5(g::text), 4) FROM generate_series(10000000, 10150000) g;
         UPDATE t SET v = v + 100 WHERE id >= 10000000 AND id % 100 = 3; DELETE FROM t WHERE id >= 10000000 AND id % 100 = 5; COMMIT")
same "a transaction of about 20 MB commits under --archive" "$out" ""
same "its rows as its statements left them" "$(q "SELECT count(*), count(*) FILTER (WHERE v >= 100) FROM t WHERE id >= 10000000")" "148501|1500"
rows=$(q 'SELECT count(*) FROM t')
[ "$rows" -gt 5000 ] 2>/dev/null || bad "load" "only $rows rows"
same "the load committed past the base (the log carries the rest)" "$([ "$(cat "$T/load.end")" -gt 5 ] && echo yes)" "yes"
for _ in $(seq 1 300); do [ "$(caught_up db)" = yes ] && break; sleep 0.1; done
same "the log is archived up to its durable end" "$(caught_up db)" "yes"
A=$(q "$SUM")
keys=$(s3 "http://127.0.0.1:$SP/arch?list-type=2&prefix=sql/" | grep -o '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g' |
       sed -E 's|/base/[0-9]+/|/base/L/|; s|/wal/[0-9a-f]+\.seg$|/wal/S|; s|^sql/db/[0-9]+/|sql/db/N/|' | sort -u | tr '\n' ' ')
same "each database has a base (data, done) and log segments" "$keys" \
    "sql/db/N/base/L/data sql/db/N/base/L/done sql/db/N/wal/S sql/global/base/L/data sql/global/base/L/done sql/global/wal/S "

# A restore into an empty runtime: the same rows, the newest state archived.
"$BIN" create sql db2 -p "$P2" --shards 2 --users "$T/users" --dir "$T/db2" --archive-credentials "$T/s3" >/dev/null 2>&1 || bad "create db2" "$(tail -3 "$SOCKETLEY_DLOG")"
out=$("$BIN" db2 restore "$URL" 2>&1)
same "the restore is taken" "$out" ""
got=""
for _ in $(seq 1 600); do got=$(q "$SUM" "$P2" 2>/dev/null); case "$got" in [0-9]*) break;; esac; sleep 0.1; done
same "the restored runtime holds the same rows ($A)" "$got" "$A"
same "and answers writes" "$(q "INSERT INTO t VALUES (-1, 1, 'after') RETURNING id" "$P2")" "-1"
same "a second restore into it is refused" "$("$BIN" db2 restore "$URL" 2>&1 | grep -c 'holds databases already')" "1"

# A point in time: what was committed before it, nothing after.
q "INSERT INTO t VALUES (-10, 10, 'before')" >/dev/null
sleep 1.5
AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
B=$(q "$SUM")
sleep 1.5
q "INSERT INTO t VALUES (-20, 20, 'after'); UPDATE t SET v = 0 WHERE id < 100" >/dev/null
for _ in $(seq 1 300); do [ "$(caught_up db)" = yes ] && break; sleep 0.1; done
"$BIN" create sql db3 -p "$P3" --users "$T/users" --dir "$T/db3" --archive-credentials "$T/s3" >/dev/null 2>&1
same "a point in time on the runtime's own archive is refused" "$("$BIN" db restore "$URL" --at "$AT" 2>&1 | grep -c 'another prefix')" "1"
"$BIN" db3 restore "$URL" --at "$AT" >/dev/null 2>&1
got=""
for _ in $(seq 1 600); do got=$(q "$SUM" "$P3" 2>/dev/null); case "$got" in [0-9]*) break;; esac; sleep 0.1; done
same "restored to $AT: the rows as they were then" "$got" "$B"
same "the commit after it is not there" "$(q 'SELECT count(*) FROM t WHERE id = -20' "$P3")" "0"
"$BIN" stop db3 >/dev/null 2>&1; "$BIN" remove db3 >/dev/null 2>&1

# A base cut short: its page file in the bucket and no `done`.  A newer label than every whole one, so a restore that
# took it would read a page file of garbage.
C=$(q "$SUM")
for k in $(s3 "http://127.0.0.1:$SP/arch?list-type=2&prefix=sql/" | grep -o '<Key>[^<]*/base/[0-9]*/data</Key>' | sed 's/<[^>]*>//g'); do
    s3 -o /dev/null -X PUT --data-binary "half a page file" "http://127.0.0.1:$SP/arch/$(sed -E 's|/base/[0-9]+/data$|/base/09999999999999999999/data|' <<<"$k")"
done
"$BIN" create sql db4 -p "$P3" --users "$T/users" --dir "$T/db4" --archive-credentials "$T/s3" >/dev/null 2>&1
"$BIN" db4 restore "$URL" >/dev/null 2>&1
got=""
for _ in $(seq 1 600); do got=$(q "$SUM" "$P3" 2>/dev/null); case "$got" in [0-9]*) break;; esac; sleep 0.1; done
same "a base without its done is never restored: the whole one before it and the log are" "$got" "$C"
"$BIN" stop db4 >/dev/null 2>&1; "$BIN" remove db4 >/dev/null 2>&1

# A restore that cannot end: the runtime failed with the reason, its port closed, so no client waits on any shard.
"$BIN" create sql dx -p "$P3" --shards 2 --users "$T/users" --dir "$T/dx" --archive-credentials "$T/s3" >/dev/null 2>&1
"$BIN" dx restore "http://127.0.0.1:$SP/arch/nothing" >/dev/null 2>&1
status() { "$BIN" ls 2>/dev/null | awk -v n="$1" '$2 == n {print $7}'; }
for _ in $(seq 1 100); do [ "$(status dx)" = Failed ] && break; sleep 0.1; done
same "a restore from an archive without a base fails the runtime" "$(status dx)" "Failed"
slow=0
for _ in 1 2 3 4 5 6 7 8; do
    t0=$(date +%s%N); q 'SELECT 1' "$P3" >/dev/null 2>&1
    [ $((($(date +%s%N) - t0) / 1000000)) -lt 2000 ] || slow=$((slow + 1))
done
same "and every client is refused at once" "$slow" "0"
same "the reason is in the log" "$(grep -c "dx.*the restore failed: the archive holds no whole base" "$SOCKETLEY_DLOG")" "1"
"$BIN" stop dx >/dev/null 2>&1; "$BIN" remove dx >/dev/null 2>&1

# A bucket that refuses the upload: the base is not reported done, and the newest whole base stays the one before.
"$BIN" create sql dr -p "$P3" --users "$T/users" --dir "$T/dr" --fsync always --archive "http://127.0.0.1:$SP/arch/refused" \
    --archive-credentials "$T/s3bad" -s >/dev/null 2>&1
sql_ready "$P3"
for _ in $(seq 1 50); do [ "$(q 'CREATE DATABASE shop' "$P3" postgres)" = "" ] && break; sleep 0.2; done
"$BIN" dr backup >/dev/null 2>&1
row=""
for _ in $(seq 1 100); do row=$(backups dr | awk -F'\t' '$1 == "-" {print $3 "|" $4 "|" ($7 != "" && $7 != "-")}'); case "$row" in *"|failed|1") break;; esac; sleep 0.1; done
same "a refused upload: no base, not done, the error said" "$row" "-|failed|1"
same "and nothing in the bucket counts as a whole base" "$(s3 "http://127.0.0.1:$SP/arch?list-type=2&prefix=refused/" | grep -c '/done<')" "0"

echo "sqldb_backup: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
