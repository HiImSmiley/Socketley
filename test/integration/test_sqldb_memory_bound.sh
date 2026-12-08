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
#   * a checkpoint copying every dirty page when it starts: at 100 warehouses a worker of 6 GB over a 3 GB pool, here
#     2 GB over 256 MB; copied as each write goes out, at most 256 pages are copies at once
#   * the same page asked for again each turn while its write waits: 400k waiting writes for 53k dirty pages, and the
#     checkpoint's writes behind them, so dirty pages piled up past the cache
#   * the pool's frames taken from the heap: evicted at random among the sessions' short-lived allocations, they left
#     holes the heap could not give back -- W4 100 WH 5.6 GB at --cache 3G, here 490-590 MB at 256M against 350-395
#   * a commit applied only once all its pages were in memory: an UPDATE of 200k rows over a table four times the
#     cache took 6 min, each try walking the whole bundle while the pool evicted what the last one read, and the
#     pool held every page of it at once
#   * that apply running ahead of a slower disk: 25k dirty pages over a bound of 8k when the UPDATE answered (the
#     laptop's 411 MB), and the heap frames evicted after it never given back (434 MB, 149 MB after a malloc_trim)
#   * a write set past --max-tx-bytes refused instead of moved to pages, or kept by the heap after its commit
#   * a session refused counted only as missing rows: on a full /tmp its psql could not even write the error
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
# RSS under a sanitizer is its shadow, redzones and quarantine, which no bound written for Release holds.
ok_rss() { if build_sanitized; then echo "  not asserted under $(build_kind): $3 ($1)"; else ok "$@"; fi; }
. "$HERE/lib_sql.sh"
# Every statement here moves pages past the cache, and its bound is memory, not time: on a disk other tests keep busy
# a load of 200k rows passed psql's 30 s.
export SQL_PSQL_TIMEOUT=${SQL_PSQL_TIMEOUT:-180}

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
ok_rss "$([ $((r1 - r0)) -lt 400 ] && echo within || echo "grew $((r1 - r0)) MB")" within "150 load INSERTs of 69 KB grow the worker by less than 400 MB"

# 600 INSERTs of 110 rows, 7.6 KB each: short enough to be cached, so the texts' bound is what holds them.
rows 600 110 200001 > "$T/mid.sql"
out=$(psql_f "$T/mid.sql"); [ -n "$out" ] && echo "    $out" | head -3
r2=$(rss_mb)
text=$(stat_of db_plan_cache_text_bytes); entries=$(stat_of db_plan_cache_entries)
echo "    RSS ${r2} MB after 600 INSERTs of 7.6 KB; plan cache ${entries} entries, ${text} bytes of text"
ok "$([ "${text:-0}" -gt 0 ] && [ "${text:-0}" -le 1048576 ] && echo within || echo "${text:-none}")" within \
   "the plan cache's texts stay within 1 MiB"
ok_rss "$([ $((r2 - r0)) -lt 400 ] && echo within || echo "grew $((r2 - r0)) MB")" within "600 cached INSERTs of 7.6 KB grow the worker by less than 400 MB"

ok "$(sql_psql "$P" app app-pw postgres "SELECT count(*), count(DISTINCT a) FROM t")" "216000|216000" "every row loaded once"

# A load four times the cache in statements of 200k rows, each a checkpoint's worth of dirty pages: the peak stays
# within the cache and 1 GB, the bound sqldb_P61 §4.5 sets (copies taken at the checkpoint's start reached 2 GB).
"$BIN" create sql big -p "$((P + 1))" --users "$T/users" --dir "$T/big" --fsync never --cache 256M -s >/dev/null 2>&1 ||
    { echo "  FAIL: the second runtime did not start: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$((P + 1))" || { echo "  FAIL: the second runtime does not answer"; exit 1; }
BPID=$("$BIN" stats big 2>/dev/null | sed -n 's/^pid://p')
kb() { awk -v k="$1:" '$1 == k {print $2}' "/proc/$BPID/status"; }
sql_psql "$((P + 1))" app app-pw postgres "CREATE TABLE big (a int, b int, c text)" >/dev/null
b0=$(( $(kb VmRSS) / 1024 ))
for i in $(seq 0 15); do
    out=$(sql_psql "$((P + 1))" app app-pw postgres \
        "INSERT INTO big SELECT g, g % 97, repeat('x', 300) FROM generate_series($((i * 200000 + 1)), $(((i + 1) * 200000))) g")
    [ "$out" = "" ] || { echo "    $out" | head -3; break; }
done
# Both from one snapshot of the stats: read apart, writes still draining meanwhile make them disagree.
st=$("$BIN" stats big 2>/dev/null)
waiting=$(sed -n 's/^db_page_writes_waiting://p' <<<"$st")
cached=$(sed -n 's/^db_pages_cached://p' <<<"$st")
ok "$([ "${waiting:-0}" -le "${cached:-0}" ] && echo within || echo "${waiting:-none} waiting for ${cached:-none} pages")" within \
   "no more writes wait than the pool holds pages: a page asked for again joins its waiting write"
"$BIN" big checkpoint >/dev/null 2>&1
peak=$(( $(kb VmHWM) / 1024 ))
echo "    RSS ${b0} MB at the start, a peak of ${peak} MB over a load of 3.2M rows of 300 bytes at --cache 256M"
ok_rss "$([ $((peak - b0)) -lt 1280 ] && echo within || echo "peak $((peak - b0)) MB over the start")" within \
   "a load four times the cache peaks within the cache and 1 GB"
ok "$(sql_psql "$((P + 1))" app app-pw postgres "SELECT count(*), sum(length(c)) FROM big")" "3200000|960000000" \
   "every row of the large load is there"

# Sixteen sessions loading two tables five times the cache in batches of 1,000 rows, their key ranges interleaved as
# go-tpc's loaders' are: the pool evicts and reads among the sessions' write sets all along. A sanitized build loads
# a third of it into a third of the cache, which still evicts, in the time it has.
CB=$(build_sanitized && echo 100 || echo 300); CC=$(build_sanitized && echo 96 || echo 256)
"$BIN" create sql churn -p "$((P + 2))" --users "$T/users" --dir "$T/churn" --fsync never --cache "${CC}M" -s >/dev/null 2>&1 ||
    { echo "  FAIL: the third runtime did not start: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$((P + 2))" || { echo "  FAIL: the third runtime does not answer"; exit 1; }
CPID=$("$BIN" stats churn 2>/dev/null | sed -n 's/^pid://p')
sql_psql "$((P + 2))" app app-pw postgres "CREATE TABLE s (w int, i int, q int, d text, PRIMARY KEY (w, i))" >/dev/null
sql_psql "$((P + 2))" app app-pw postgres "CREATE TABLE o (w int, i int, n int, x text, PRIMARY KEY (w, i, n))" >/dev/null
for c in $(seq 16); do
    awk -v c="$c" -v n="$CB" 'BEGIN { for (b = 0; b < n; b++) {
        printf "INSERT INTO s SELECT %d, g, g %% 91, repeat(chr(97 + g %% 26), 90) FROM generate_series(%d, %d) g;\n", c, b * 1000, b * 1000 + 999
        printf "INSERT INTO o SELECT %d, %d, g, repeat(chr(97 + g %% 26), 60) FROM generate_series(1, 1000) g;\n", c, b } }' > "$T/churn$c.sql"
done
pids=()
for c in $(seq 16); do
    PGPASSWORD=app-pw timeout 900 "$(psql_bin)" -XAtq -v ON_ERROR_STOP=1 \
        "host=127.0.0.1 port=$((P + 2)) user=app dbname=postgres sslmode=disable" -f "$T/churn$c.sql" > "$T/churn$c.out" 2>&1 &
    pids+=($!)
done
# A session refused (psql's exit 3, its error unwritable where the disk is full) is told apart from rows lost after
# every session was answered.
ended=""
for c in $(seq 16); do
    wait "${pids[$((c - 1))]}"; rc=$?
    [ "$rc" = 0 ] || ended="$ended churn$c:$rc$(head -c 160 "$T/churn$c.out" 2>/dev/null | tr '\n' ' ' | sed 's/^./ &/')"
done
rss=$(( $(awk '/^VmRSS/{print $2}' "/proc/$CPID/status") / 1024 ))
ok "${ended:-none}" none "each of the sixteen sessions ends without an error"
echo "    RSS ${rss} MB after 16 sessions loaded $((16 * CB))k rows of each table at --cache ${CC}M"
ok_rss "$([ "$rss" -lt $((CC + 192)) ] && echo within || echo "${rss} MB")" within \
   "sessions loading five times the cache leave the worker within the cache and 192 MB"
t0=$SECONDS
ok "$(sql_psql "$((P + 2))" app app-pw postgres "SELECT (SELECT count(*) FROM s) || ' ' || (SELECT count(*) FROM o)")" \
   "$((16 * CB * 1000)) $((16 * CB * 1000))" "every row of the sixteen sessions is there"
echo "    the two counts over $((32 * CB))k rows: $((SECONDS - t0)) s"

# One UPDATE of 200k rows over a table four times the cache: applied a span of keys at a time, each span's pages read
# then changed, it ends in seconds and the pool stays near its bound.
"$BIN" create sql wide -p "$((P + 3))" --users "$T/users" --dir "$T/wide" --fsync never --cache 64M -s >/dev/null 2>&1 ||
    { echo "  FAIL: the fourth runtime did not start: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$((P + 3))" || { echo "  FAIL: the fourth runtime does not answer"; exit 1; }
WIPID=$("$BIN" stats wide 2>/dev/null | sed -n 's/^pid://p')
sql_psql "$((P + 3))" app app-pw postgres "CREATE TABLE w (a int PRIMARY KEY, b int, c text)" >/dev/null
for i in 0 1 2 3; do
    sql_psql "$((P + 3))" app app-pw postgres \
        "INSERT INTO w SELECT g, g % 97, repeat('x', 300) FROM generate_series($((i * 200000 + 1)), $(((i + 1) * 200000))) g" >/dev/null
done
s=$(date +%s)
out=$(PGPASSWORD=app-pw timeout 300 "$(psql_bin)" -XAtq "host=127.0.0.1 port=$((P + 3)) user=app dbname=postgres sslmode=disable" \
      -c "UPDATE w SET b = b + 1, c = repeat('y', 281) WHERE a % 4 = 1" 2>&1)
secs=$(( $(date +%s) - s ))
rss=$(( $(awk '/^VmRSS/{print $2}' "/proc/$WIPID/status") / 1024 ))
cached=$("$BIN" stats wide 2>/dev/null | sed -n 's/^db_pages_cached://p')
echo "    UPDATE of 200k rows over 800k at --cache 64M: ${secs} s, RSS ${rss} MB, ${cached} pages cached${out:+, $out}"
ok "$([ "$secs" -lt 60 ] && echo soon || echo "${secs} s")" soon "an UPDATE of 200k rows over a table four times the cache ends within a minute"
ok_rss "$([ "$rss" -lt $((64 + 256)) ] && echo within || echo "${rss} MB")" within \
   "the worker stays within the cache and 256 MB, the update's own rows among them"
# The apply waits for its dirty pages to be written where the disk is slower than it: 25k of 8k pages on the laptop.
ok "$([ "${cached:-99999}" -le $((8192 * 3 / 2)) ] && echo near || echo "${cached} pages")" near \
   "when the UPDATE answers, the pool holds at most half again its 8,192 pages, however slow the disk"
ok "$(sql_psql "$((P + 3))" app app-pw postgres "SELECT count(*) FILTER (WHERE c = repeat('y', 281)), sum(b) FROM w")" \
   "200000|$(( (800000 / 97) * (96 * 97 / 2) + (800000 % 97) * (800000 % 97 + 1) / 2 + 200000 ))" \
   "the update changed each of its rows once and no other"

# A write set past --max-tx-bytes moves to pages instead of being refused, and what it held in memory goes back to the
# system after the commit: W9's COPY of 10M rows refused at 8 GB left the worker at 7 GB.
"$BIN" create sql refused -p "$((P + 4))" --users "$T/users" --dir "$T/refused" --fsync never --cache 64M \
    --max-tx-bytes 256M -s >/dev/null 2>&1 || { echo "  FAIL: the fifth runtime did not start: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$((P + 4))" || { echo "  FAIL: the fifth runtime does not answer"; exit 1; }
RPID=$("$BIN" stats refused 2>/dev/null | sed -n 's/^pid://p')
sql_psql "$((P + 4))" app app-pw postgres "CREATE TABLE r (a int PRIMARY KEY, c text)" "INSERT INTO r VALUES (0, '')" >/dev/null
out=$(PGPASSWORD=app-pw timeout 300 "$(psql_bin)" -XAtq "host=127.0.0.1 port=$((P + 4)) user=app dbname=postgres sslmode=disable" \
      -c "INSERT INTO r SELECT g, repeat('x', 300) FROM generate_series(1, 2000000) g" 2>&1)
ok "$(echo "$out" | grep -c 'exceed --max-tx-bytes')" 0 "an INSERT of 2M rows past --max-tx-bytes 256M is not refused"
[ "$out" = "INSERT 0 2000000" ] || echo "    the INSERT answered: $(echo "$out" | head -3)"
# Given back by the worker's own trim after the commit, which a loaded machine runs later: up to 30 s.
for i in $(seq 1 60); do
    rss=$(( $(awk '/^VmRSS/{print $2}' "/proc/$RPID/status") / 1024 ))
    [ "$rss" -lt $((64 + 128)) ] && break; sleep 0.5
done
hwm=$(( $(awk '/^VmHWM/{print $2}' "/proc/$RPID/status") / 1024 ))
echo "    RSS ${rss} MB $((i / 2)) s after the INSERT, its peak ${hwm} MB"
ok_rss "$([ "$rss" -lt $((64 + 128)) ] && echo given || echo "${rss} MB")" given \
   "the write set goes back to the system: the worker within the cache and 128 MB"
ok_rss "$([ "$hwm" -lt 512 ] && echo bounded || echo "${hwm} MB")" bounded \
   "its rows went to pages: the peak under 512 MB, where the write set alone held 1.4 GB"
ok "$(sql_psql "$((P + 4))" app app-pw postgres "SELECT count(*), sum(length(c)) FROM r")" "2000001|600000000" \
   "and every row is there once"

# Without --max-tx-bytes, half the machine's memory, a write set still moves to pages past 64 MB: an eighth of it alone
# held the rows of a commit of 1.25 GB on a 20 GB machine before they moved.
"$BIN" create sql unbound -p "$((P + 5))" --users "$T/users" --dir "$T/unbound" --fsync never --cache 64M -s >/dev/null 2>&1 ||
    { echo "  FAIL: the sixth runtime did not start: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$((P + 5))" || { echo "  FAIL: the sixth runtime does not answer"; exit 1; }
UPID=$("$BIN" stats unbound 2>/dev/null | sed -n 's/^pid://p')
sql_psql "$((P + 5))" app app-pw postgres "CREATE TABLE u (a int PRIMARY KEY, c text)" >/dev/null
PGPASSWORD=app-pw timeout 300 "$(psql_bin)" -XAtq "host=127.0.0.1 port=$((P + 5)) user=app dbname=postgres sslmode=disable" \
    -c "INSERT INTO u SELECT g, repeat('x', 300) FROM generate_series(1, 2000000) g" >/dev/null 2>&1
hwm=$(( $(awk '/^VmHWM/{print $2}' "/proc/$UPID/status") / 1024 ))
echo "    peak ${hwm} MB for a write set of 1.4 GB under the default --max-tx-bytes"
ok_rss "$([ "$hwm" -lt 384 ] && echo bounded || echo "${hwm} MB")" bounded \
   "the default bound moves a write set to pages past 64 MB: the peak under 384 MB"
ok "$(sql_psql "$((P + 5))" app app-pw postgres "SELECT count(*), sum(length(c)) FROM u")" "2000000|600000000" \
   "and every row of it is there once"

echo ""
echo "Results: $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
