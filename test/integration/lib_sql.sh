# Helpers for the sql runtime's tests, and a real Postgres to compare its answers with -- only ever sourced.
#
#   pg_bin                 Postgres 18's bin directory, else the newest installed (SQL_PG_VERSION picks one, PG_BIN names one)
#   pg_start <port>        initdb under $SOCKETLEY_TMPD/pg, SCRAM for every user, listening on 127.0.0.1:<port> and a
#                          socket directory of its own; returns 1 when no server is installed or it does not come up
#   pg_stop                stops it by the pid it was started with
#   pg_sql <sql> [db]      a statement as the superuser over the server's own socket, -XAt output
#   pg_role <name> <pw>    a login role and a database of the same name it owns
#   sql_users <file> <user> <pw> [--admin]  a --users line (scrypt and SCRAM fields) written by socketley's own writer
#   psql_bin               the psql to use: the server's, else the one on PATH
#   sql_psql <port> <user> <pw> <db> <sql...>   psql to the runtime, -XAt, stops at the first error
#   sql_ready <port>       the runtime answers a startup packet (pg_isready), 10 s at most
#   sql_in <output>        "in" for psql output that shows a signed-in session's statement reached the engine
#
# The system's own Postgres, if there is one, is never touched: the port, data and socket are this test's.
PG_PID=""
PG_SOCK=""
PG_PORT=""

pg_bin() {
    if [ -n "${PG_BIN:-}" ]; then echo "$PG_BIN"; return 0; fi
    # Postgres 19, the version sql answers as, is the oracle and opponent: it when installed, else 18, else the newest.
    local d v=${SQL_PG_VERSION:-}
    [ -z "$v" ] && [ -x /usr/lib/postgresql/19/bin/postgres ] && v=19
    [ -z "$v" ] && [ -x /usr/lib/postgresql/18/bin/postgres ] && v=18
    if [ -n "$v" ]; then d=/usr/lib/postgresql/$v/bin; [ -x "$d/postgres" ] && echo "$d"; return 0; fi
    for d in $(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -t/ -k5 -n -r); do
        [ -x "$d/postgres" ] && { echo "$d"; return 0; }
    done
}

pg_start() {
    local port=$1 bin dir="$SOCKETLEY_TMPD/pg"
    bin=$(pg_bin); [ -n "$bin" ] || return 1
    PG_SOCK="$SOCKETLEY_TMPD/pgsock"; PG_PORT=$port
    mkdir -p "$PG_SOCK"
    printf 'postgres\n' > "$SOCKETLEY_TMPD/pg.pw"
    "$bin/initdb" -D "$dir" -U postgres --pwfile "$SOCKETLEY_TMPD/pg.pw" -A scram-sha-256 -E UTF8 --locale C \
        --no-instructions >"$SOCKETLEY_TMPD/initdb.log" 2>&1 || return 1
    cat >> "$dir/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
port = $port
unix_socket_directories = '$PG_SOCK'
max_connections = 100
shared_buffers = 32MB
fsync = off
synchronous_commit = off
password_encryption = 'scram-sha-256'
log_min_messages = warning
# A Postgres packaged without its LLVM library refuses a costly query with JIT on; the answers are what is compared.
jit = off
# The runtime's own: a publication made on it warns of nothing, as on a Postgres that can publish.
wal_level = logical
CONF
    printf 'local all all scram-sha-256\nhost all all 127.0.0.1/32 scram-sha-256\n' > "$dir/pg_hba.conf"
    "$bin/postgres" -D "$dir" >"$SOCKETLEY_TMPD/pg.log" 2>&1 &
    PG_PID=$!
    local i
    for i in $(seq 1 200); do
        "$bin/pg_isready" -q -h "$PG_SOCK" -p "$port" && return 0
        kill -0 "$PG_PID" 2>/dev/null || return 1
        sleep 0.1
    done
    return 1
}

pg_stop() {
    [ -n "$PG_PID" ] || return 0
    kill -INT "$PG_PID" 2>/dev/null
    local i
    for i in $(seq 1 100); do kill -0 "$PG_PID" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$PG_PID" 2>/dev/null
    PG_PID=""
}

pg_sql() {
    PGPASSWORD=postgres "$(pg_bin)/psql" -XAtq -v ON_ERROR_STOP=1 -h "$PG_SOCK" -p "$PG_PORT" -U postgres \
        -d "${2:-postgres}" -c "$1"
}

pg_role() {
    pg_sql "CREATE ROLE \"$1\" LOGIN PASSWORD '$2'" && pg_sql "CREATE DATABASE \"$1\" OWNER \"$1\""
}

# socketley's users-file writer: stream's, which writes the line `sql passwd` will; an unknown `sql passwd` would be
# read as a runtime's verb and start a daemon on the test's socket.
sql_users() {
    local f=$1 u=$2 pw=$3
    printf '%s\n' "$pw" | "$BIN" stream passwd "$f" "$u" >/dev/null 2>&1 && grep -q "^$u:" "$f" || return 1
    # --admin: the trailing word that makes the user a superuser.
    [ "${4:-}" = --admin ] && sed -i "s/^\($u:.*\)$/\1 admin/" "$f"
    return 0
}

# A client tool (psql, pg_isready, pg_config), for a machine with the client and no server: the server's own when
# there is one.
pg_tool() {
    local d; d=$(pg_bin)
    if [ -n "$d" ] && [ -x "$d/$1" ]; then echo "$d/$1"; else command -v "$1"; fi
}

psql_bin() { pg_tool psql; }

# pg_dump and pg_restore abort on a server of a newer major than their own, and socketley answers as 19: why the tool
# named cannot be used here, or nothing when it can.
pg_dump_unfit() {
    local tool=${1:-pg_dump} t v
    t=$(pg_tool "$tool")
    [ -n "$t" ] || { echo "$tool is not installed"; return; }
    v=$("$t" --version | awk '{print $3}')
    v=${v%%[!0-9]*}
    [ "${v:-0}" -ge 19 ] || echo "$tool ${v:-?} aborts on a server of major 19"
}

# A sanitized build runs a statement tens of times slower: each psql's bound is ten times its Release one there.
SQL_PSQL_SLOW=$(build_sanitized 2>/dev/null && echo 10 || echo 1)

sql_psql() {
    local port=$1 user=$2 pw=$3 db=$4; shift 4
    local secs=$(( ${SQL_PSQL_TIMEOUT:-30} * SQL_PSQL_SLOW ))
    local a=()
    for s in "$@"; do a+=(-c "$s"); done
    # A client stopped by the timeout says so: its statement rolls back, and an empty answer would read as success.
    local rc=0
    PGPASSWORD=$pw PGCONNECT_TIMEOUT=5 timeout "$secs" "$(psql_bin)" -XAtq -v ON_ERROR_STOP=1 \
        "host=127.0.0.1 port=$port user=$user dbname=$db sslmode=disable" "${a[@]}" 2>&1 || rc=$?
    [ "$rc" = 124 ] && echo "psql: timed out after $secs s"
    return "$rc"
}

sql_ready() {
    local i
    for i in $(seq 1 100); do
        "$(pg_tool pg_isready)" -q -h 127.0.0.1 -p "$1"; [ $? -le 1 ] && return 0
        sleep 0.1
    done
    return 1
}

# Until the storage lands every statement with content is answered 0A000 by the engine, which only a signed-in
# session's statement reaches.
SQL_NO_TABLES="holds no tables yet"
# "in" for a statement a signed-in session answered, the answer itself when psql printed an error instead.
sql_in() { case "$1" in *"$SQL_NO_TABLES"*) echo in;; ""|*ERROR*|*FATAL*|*"error:"*) echo "$1";; *) echo in;; esac; }
