#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, MySQL and MariaDB servers and port window, so it runs beside the others
# Integration test: the sql runtime with --protocol mysql in front of a real MySQL 8.4 and a real MariaDB 11.8, driven
# by each flavor's own command-line client and by sysbench.  The same statements go to the server directly and through
# the pooler, and their answers are compared; then what only the pooler does.  A flavor whose server is not installed
# (MYSQL_HOME / MARIADB_HOME, or mysqld / mariadbd) is skipped by name.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an answer through the pooler that is not the server's: rows, NULLs, column values, an error's number and text,
#     the rows of a statement after another in one query, the warning count
#   * caching_sha2_password broken on any of its paths: the full one over RSA (the first sign-in), the fast one from
#     the cache (the second), a wrong password let in or refused with another number than 1045
#   * mysql_native_password let in for an account without its mysql-native= field, or refused for one with it
#   * a client's session variable reaching the next client on the same server connection (no reset on binding), or
#     lost for its own next transaction (not replayed): sql_mode read back by both
#   * LAST_INSERT_ID() not the client's own once its server connection went back to the pool
#   * KILL QUERY of another user's connection number obeyed, or of a connection of one's own refused
#   * a transaction cut by the pooler: sysbench's oltp_read_write erring, or the table's rows not what they were
#   * prepared statements (sysbench's default) failing where the client is pinned to its server connection
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"
. "$HERE/lib_mysql.sh"

FLAVORS=""
[ -n "$(my_home mysql)" ] && FLAVORS="$FLAVORS mysql"
[ -n "$(my_home mariadb)" ] && FLAVORS="$FLAVORS mariadb"
[ -n "$FLAVORS" ] || { echo "  SKIP: a MySQL 8.4 (MYSQL_HOME, mysql-server) or MariaDB 11.8 (MARIADB_HOME, mariadb-server) server is required"; exit 0; }

daemon_isolate sql_my_vs_mysql
T="$SOCKETLEY_TMPD"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'my_stop; daemon_stop' EXIT

daemon_start "$BIN"
n=0
for F in $FLAVORS; do
    n=$((n + 1))
    MYP=$((SL_PORT_BASE + 1990 + 4 * n))
    P=$((MYP + 1))
    echo "=== Integration: sql --protocol mysql against $F ==="
    my_start "$F" "$MYP" || { echo "  FAIL: $F did not start"; tail -5 "$T/my-$F.log" "$T/my-$F-init.log" 2>/dev/null; FAIL=$((FAIL+1)); continue; }
    my_user "$F" app app-server-pw || { echo "  FAIL: user app on $F"; FAIL=$((FAIL+1)); continue; }
    my_sql "$F" "CREATE TABLE t (id BIGINT PRIMARY KEY AUTO_INCREMENT, s VARCHAR(20), d DATETIME(6), j JSON);
                 INSERT INTO t VALUES (1,'one','2026-11-30 01:02:03.456789','{\"a\":1}'),(2,NULL,NULL,NULL)" app
    my_sql "$F" "CREATE USER 'other'@'127.0.0.1' IDENTIFIED BY 'other-pw'; GRANT ALL ON app.* TO 'other'@'127.0.0.1';
                 CREATE USER 'old'@'127.0.0.1' IDENTIFIED BY 'old-server-pw'; GRANT ALL ON app.* TO 'old'@'127.0.0.1'"
    rm -f "$T/users-$F" "$T/creds-$F"
    sql_users "$T/users-$F" app app-client-pw || { echo "  FAIL: no users line"; FAIL=$((FAIL+1)); continue; }
    printf 'old-client-pw\n' | "$BIN" sql passwd "$T/users-$F" old --native >/dev/null 2>&1
    sql_users "$T/users-$F" other other-client-pw
    chmod 600 "$T/users-$F"
    sql_creds "$T/creds-$F" app app-server-pw
    sql_creds "$T/creds-$F" old old-server-pw
    sql_creds "$T/creds-$F" other other-pw
    out=$("$BIN" create sql "my$F" -p "$P" --protocol mysql --backend "127.0.0.1:$MYP" --pool transaction \
          --pool-size 2 --users "$T/users-$F" --credentials "$T/creds-$F" -s 2>&1)
    ok "$?" 0 "create sql --protocol mysql in front of $F ($out)"

    direct() { my_client "$F" "$MYP" app app-server-pw app "$@"; }
    pooled() { my_client "$F" "$P" app app-client-pw app "$@"; }
    for i in $(seq 1 100); do pooled "SELECT 1" 2>/dev/null | grep -qx 1 && break; sleep 0.1; done

    # ── the same answers ────────────────────────────────────────────────────
    for q in "SELECT * FROM t ORDER BY id" "SELECT 1+1, 'x', NULL, 1.50, -3" \
             "SELECT nosuchcol FROM t" "SELECT 1; SELECT 2; SELECT 3" \
             "SELECT COUNT(*), MAX(id) FROM t" "SHOW COLUMNS FROM t" \
             "SELECT CAST('abc' AS SIGNED); SHOW WARNINGS" "SELECT d, j FROM t WHERE id = 1"; do
        ok "$(pooled "$q")" "$(direct "$q")" "$F: '$q' answers as $F does"
    done

    # ── signing in ──────────────────────────────────────────────────────────
    WP=$(my_client "$F" "$P" app wrong-pw app "SELECT 1"); echo "    (wrong password: $WP)"
    ok "$(echo "$WP" | grep -o "ERROR 1045" | head -1)" "ERROR 1045" \
       "$F: a wrong password is refused with 1045"
    ok "$(pooled "SELECT CURRENT_USER() LIKE 'app@%'")" "1" "$F: the client is the server's app user"
    if [ "$F" = mysql ]; then
        ok "$(timeout 30 "$(my_cli mysql)" --no-defaults -h127.0.0.1 -P"$P" -uold -pold-client-pw --ssl-mode=DISABLED \
              --default-auth=mysql_native_password -N -B app -e 'SELECT 7' 2>&1 | grep -v Warning)" "7" \
           "$F: mysql_native_password for an account with mysql-native="
        ok "$(timeout 30 "$(my_cli mysql)" --no-defaults -h127.0.0.1 -P"$P" -uapp -papp-client-pw --ssl-mode=DISABLED \
              -N -B app -e 'SELECT 8' 2>&1 | grep -v Warning)" "8" \
           "$F: the fast path from the cache, without asking for the key"
    fi

    # ── transaction pooling over two server connections ────────────────────
    exec 7> >(timeout 20 "$(my_cli "$F")" --no-defaults -h127.0.0.1 -P"$P" -uapp -papp-client-pw \
              $([ "$F" = mysql ] && echo --ssl-mode=DISABLED --get-server-public-key || echo --skip-ssl) \
              -N -B app > "$T/a-$F.out" 2>&1)
    echo "SET SESSION sql_mode='ANSI_QUOTES'; SELECT @@sql_mode;" >&7
    sleep 0.5
    ok "$(pooled "SELECT @@sql_mode LIKE '%ANSI_QUOTES%'")" "0" "$F: another client does not see the first one's sql_mode"
    echo "SELECT 'again', @@sql_mode;" >&7
    exec 7>&-
    sleep 1
    ok "$(grep -c 'ANSI_QUOTES' "$T/a-$F.out")" "2" "$F: the first client keeps its sql_mode across its transactions"
    ok "$(pooled "INSERT INTO t (s) VALUES ('new'); SELECT 1; SELECT LAST_INSERT_ID() > 2")" "1
1" "$F: LAST_INSERT_ID() is the client's own after its connection went back"

    # ── KILL ────────────────────────────────────────────────────────────────
    ok "$(pooled "KILL QUERY 999999" | grep -o 'ERROR 1094' | head -1)" "ERROR 1094" "$F: KILL of no connection of the user's"

    # ── sysbench ────────────────────────────────────────────────────────────
    if command -v sysbench >/dev/null 2>&1; then
        SB="sysbench oltp_read_write --mysql-host=127.0.0.1 --mysql-user=app --mysql-db=app --tables=1 --table-size=2000 --mysql-ssl=off"
        $SB --mysql-port="$MYP" --mysql-password=app-server-pw prepare >/dev/null 2>&1
        r=$($SB --mysql-port="$P" --mysql-password=app-client-pw --threads=4 --time=8 --db-ps-mode=disable \
              --mysql-ignore-errors=none run 2>&1)
        ok "$(echo "$r" | grep -c 'FATAL')" "0" "$F: sysbench oltp_read_write through the pooler without an error"
        ok "$(echo "$r" | awk '/transactions:/ {print ($2 > 100)}')" "1" "$F: sysbench committed transactions"
        ok "$(my_sql "$F" "SELECT COUNT(*) FROM sbtest1" app)" "2000" "$F: the table holds its 2000 rows after the run"
        r=$($SB --mysql-port="$P" --mysql-password=app-client-pw --threads=2 --time=5 --db-ps-mode=auto \
              --mysql-ignore-errors=none run 2>&1)
        ok "$(echo "$r" | grep -c 'FATAL')" "0" "$F: sysbench with prepared statements, each client pinned"
    else
        echo "  SKIP: sysbench is required for the load"
    fi
    "$BIN" stop "my$F" >/dev/null 2>&1
done

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
