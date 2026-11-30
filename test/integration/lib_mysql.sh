# A real MySQL or MariaDB server for the sql runtime's tests, one per test and flavor -- only ever sourced.
#
#   my_home <mysql|mariadb>       the server's install: MYSQL_HOME / MARIADB_HOME (a bintar unpacked), else the
#                                  system's (mysqld or mariadbd on PATH or in /usr/sbin); empty when there is none
#   my_start <flavor> <port>      a data directory under $SOCKETLEY_TMPD/my-<flavor>, root without a password over the
#                                  server's own socket, listening on 127.0.0.1:<port>; 1 when it does not come up
#   my_stop                       every server my_start started, by its pid
#   my_sql <flavor> <sql> [db]    a statement as root over the socket, tab-separated, no headers
#   my_user <flavor> <user> <pw>  a user that signs in from 127.0.0.1 with the flavor's default plugin
#                                  (caching_sha2_password, mysql_native_password), its database, all on it
#   my_client <flavor> <port> <user> <pw> <db> <sql>   the flavor's own command-line client over TCP, -N -B
#
# The system's own server, if there is one, is never touched: the port, data and socket are this test's.
MY_PIDS=""

my_home() {
    local f=$1 h
    case $f in
        mysql) h=${MYSQL_HOME:-} ;;
        mariadb) h=${MARIADB_HOME:-} ;;
    esac
    if [ -n "$h" ]; then [ -d "$h" ] && echo "$h"; return 0; fi
    local bin
    if [ "$f" = mysql ]; then bin=$(command -v mysqld 2>/dev/null || ls /usr/sbin/mysqld 2>/dev/null)
    else bin=$(command -v mariadbd 2>/dev/null || ls /usr/sbin/mariadbd 2>/dev/null); fi
    # A mysqld that is MariaDB's is no MySQL.
    if [ -n "$bin" ] && [ "$f" = mysql ] && "$bin" --version 2>/dev/null | grep -qi mariadb; then return 0; fi
    [ -n "$bin" ] && dirname "$(dirname "$bin")"
}

my_bin() {
    local h; h=$(my_home "$1"); [ -n "$h" ] || return 1
    local n=$2
    for d in "$h/bin" "$h/sbin" "$h/scripts"; do [ -x "$d/$n" ] && { echo "$d/$n"; return 0; }; done
    command -v "$n"
}

my_start() {
    local f=$1 port=$2 h dir="$SOCKETLEY_TMPD/my-$1" sock="$SOCKETLEY_TMPD/my-$1.sock" pid
    h=$(my_home "$f"); [ -n "$h" ] || return 1
    mkdir -p "$dir"
    if [ "$f" = mysql ]; then
        "$(my_bin mysql mysqld)" --no-defaults --basedir="$h" --datadir="$dir" --initialize-insecure \
            >"$SOCKETLEY_TMPD/my-$f-init.log" 2>&1 || return 1
        "$(my_bin mysql mysqld)" --no-defaults --basedir="$h" --datadir="$dir" --port="$port" \
            --bind-address=127.0.0.1 --socket="$sock" --mysqlx=OFF --innodb-buffer-pool-size=32M \
            --innodb-redo-log-capacity=16M --performance-schema=OFF --skip-name-resolve --gtid-mode=ON \
            --enforce-gtid-consistency=ON --log-error="$SOCKETLEY_TMPD/my-$f.log" --pid-file="$dir/pid" \
            >/dev/null 2>&1 &
    else
        "$(my_bin mariadb mariadb-install-db)" --no-defaults --basedir="$h" --datadir="$dir" \
            --auth-root-authentication-method=normal --skip-test-db >"$SOCKETLEY_TMPD/my-$f-init.log" 2>&1 || return 1
        "$(my_bin mariadb mariadbd)" --no-defaults --basedir="$h" --datadir="$dir" --port="$port" \
            --bind-address=127.0.0.1 --socket="$sock" --innodb-buffer-pool-size=32M --skip-name-resolve \
            --innodb-snapshot-isolation=OFF --log-error="$SOCKETLEY_TMPD/my-$f.log" --pid-file="$dir/pid" \
            >/dev/null 2>&1 &
    fi
    pid=$!
    MY_PIDS="$MY_PIDS $pid"
    local i
    for i in $(seq 1 300); do
        my_sql "$f" "SELECT 1" >/dev/null 2>&1 && return 0
        kill -0 "$pid" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

my_stop() {
    local p
    for p in $MY_PIDS; do kill "$p" 2>/dev/null; done
    for p in $MY_PIDS; do
        for i in $(seq 1 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
        kill -9 "$p" 2>/dev/null
    done
    MY_PIDS=""
}

my_cli() {
    if [ "$1" = mysql ]; then my_bin mysql mysql; else my_bin mariadb mariadb; fi
}

my_sql() {
    "$(my_cli "$1")" --no-defaults -uroot -S "$SOCKETLEY_TMPD/my-$1.sock" -N -B ${3:+-D "$3"} -e "$2"
}

my_user() {
    local f=$1 u=$2 pw=$3
    # Each flavor's own default plugin: caching_sha2_password on MySQL, mysql_native_password on MariaDB.
    my_sql "$f" "CREATE USER '$u'@'127.0.0.1' IDENTIFIED BY '$pw'; CREATE DATABASE \`$u\`;
                 GRANT ALL ON \`$u\`.* TO '$u'@'127.0.0.1'"
}

my_client() {
    local f=$1 port=$2 u=$3 pw=$4 db=$5; shift 5
    local tls=--ssl-mode=DISABLED extra=--get-server-public-key
    # An unpacked MariaDB's client finds caching_sha2_password among its own plugins only when told where they are.
    [ "$f" = mariadb ] && { tls=--skip-ssl; extra=; [ -d "$(my_home mariadb)/lib/plugin" ] && extra=--plugin-dir="$(my_home mariadb)/lib/plugin"; }
    timeout 30 "$(my_cli "$f")" --no-defaults -h127.0.0.1 -P"$port" -u"$u" -p"$pw" $tls $extra -N -B "$db" \
        -e "$*" 2>&1 | grep -v 'Using a password on the command line'
}
