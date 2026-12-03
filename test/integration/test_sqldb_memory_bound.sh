#!/bin/bash
# suite: isolated -- its own daemon, socket and port window, so it runs beside the others
# A load's memory as go-tpc prepare meets it (sqldb_P61 §4.5, W4 at --cache 3G grew a worker to 18.8 GB): distinct
# multi-row INSERTs over the simple protocol, each run once, and statements a little shorter, each a plan of its own.
# The worker's RSS stays near its --cache, and the plan cache's texts within their bound.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the plan cache keeping a load's literal rows: each 69 KB INSERT's plan weighs 10 MB, 150 of them 1.5 GB
#   * the plan cache bounded by entries alone: 1024 plans of statements just under the length limit, 1.2 MB each
#   * a load that loses or doubles rows on the way (the count)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(psql_bin)" ] || { echo "  SKIP: psql is required"; exit 0; }

daemon_isolate sqldb_memory_bound
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1995))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: a load's statements leave no plans behind past the cache's bound ==="
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/^\(app:.*\)$/\1 admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" --fsync never --cache 64M -s >/dev/null 2>&1 ||
    { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }
WPID=$("$BIN" stats db 2>/dev/null | sed -n 's/^pid://p')
rss_mb() { echo $(( $(awk '/VmRSS/{print $2}' "/proc/$WPID/status") / 1024 )); }
stat_of() { "$BIN" stats db 2>/dev/null | sed -n "s/^$1://p"; }

# rows <statements> <rows each> <first id>: one INSERT per line, every one a text of its own.
rows() {
    awk -v n="$1" -v r="$2" -v k="$3" 'BEGIN {
        for (s = 0; s < n; s++) {
            line = "INSERT INTO t VALUES "
            for (i = 0; i < r; i++) {
                line = line (i ? "," : "") sprintf("(%d,%d,'"'"'name%016d'"'"',%d.25,'"'"'some text of a row %d'"'"')", k, k % 97, k, k % 1000, k)
                k++
            }
            print line ";"
        }
    }'
}
psql_f() { PGPASSWORD=app-pw timeout 600 "$(psql_bin)" -XAtq -v ON_ERROR_STOP=1 \
    "host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable" -f "$1" 2>&1; }

sql_psql "$P" app app-pw postgres "CREATE TABLE t (a int, b int, c varchar(24), d numeric(12,2), e text)" >/dev/null
r0=$(rss_mb)

# go-tpc's batches: 150 INSERTs of 1,000 rows, 69 KB of text each.
rows 150 1000 1 > "$T/long.sql"
out=$(psql_f "$T/long.sql"); [ -n "$out" ] && echo "    $out" | head -3
r1=$(rss_mb)
echo "    RSS ${r0} MB at the start, ${r1} MB after 150 INSERTs of 69 KB"
ok "$([ $((r1 - r0)) -lt 400 ] && echo within || echo "grew $((r1 - r0)) MB")" within "150 load INSERTs of 69 KB grow the worker by less than 400 MB"

# 600 INSERTs of 110 rows, 7.6 KB each: short enough to be cached, so the texts' bound is what holds them.
rows 600 110 200001 > "$T/mid.sql"
out=$(psql_f "$T/mid.sql"); [ -n "$out" ] && echo "    $out" | head -3
r2=$(rss_mb)
text=$(stat_of db_plan_cache_text_bytes); entries=$(stat_of db_plan_cache_entries)
echo "    RSS ${r2} MB after 600 INSERTs of 7.6 KB; plan cache ${entries} entries, ${text} bytes of text"
ok "$([ "${text:-0}" -gt 0 ] && [ "${text:-0}" -le 1048576 ] && echo within || echo "${text:-none}")" within \
   "the plan cache's texts stay within 1 MiB"
ok "$([ $((r2 - r0)) -lt 400 ] && echo within || echo "grew $((r2 - r0)) MB")" within "600 cached INSERTs of 7.6 KB grow the worker by less than 400 MB"

ok "$(sql_psql "$P" app app-pw postgres "SELECT count(*), count(DISTINCT a) FROM t")" "216000|216000" "every row loaded once"

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
