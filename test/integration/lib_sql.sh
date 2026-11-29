# A real Postgres server for the sql runtime's tests, one cluster per test -- only ever sourced.
#
#   pg_bin                 the newest installed server's bin directory (SQL_PG_VERSION picks one, PG_BIN names one)
#   pg_start <port>        initdb under $SOCKETLEY_TMPD/pg, SCRAM for every user, listening on 127.0.0.1:<port> and a
#                          socket directory of its own; returns 1 when no server is installed or it does not come up
#   pg_stop                stops it by the pid it was started with
#   pg_sql <sql> [db]      a statement as the superuser over the server's own socket, -XAt output
#   pg_role <name> <pw>    a login role and a database of the same name it owns
#   sql_users <file> <user> <pw>    a --users line (scrypt and SCRAM fields) written by socketley's own writer
#   sql_creds <file> <user> <pw>    a --credentials line, the file 0600
#   sql_psql <port> <user> <pw> <db> <sql...>   psql through the pooler, -XAt, stops at the first error
#   sql_ready <port>       the pooler answers a startup packet (pg_isready), 10 s at most
#
# The system's own Postgres, if there is one, is never touched: the port, data and socket are this test's.
PG_PID=""
PG_SOCK=""
PG_PORT=""

pg_bin() {
    if [ -n "${PG_BIN:-}" ]; then echo "$PG_BIN"; return 0; fi
    local d v=${SQL_PG_VERSION:-}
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

# socketley's users-file writer: `sql passwd` once it exists, else stream's, which writes the same line.
sql_users() {
    local f=$1 u=$2 pw=$3
    printf '%s\n' "$pw" | "$BIN" sql passwd "$f" "$u" >/dev/null 2>&1 && grep -q "^$u:" "$f" 2>/dev/null && return 0
    printf '%s\n' "$pw" | "$BIN" stream passwd "$f" "$u" >/dev/null 2>&1 && grep -q "^$u:" "$f"
}

sql_creds() {
    local f=$1
    touch "$f"; chmod 600 "$f"
    printf '%s:%s\n' "$2" "$3" >> "$f"
}

sql_psql() {
    local port=$1 user=$2 pw=$3 db=$4; shift 4
    local a=()
    for s in "$@"; do a+=(-c "$s"); done
    PGPASSWORD=$pw PGCONNECT_TIMEOUT=5 timeout 30 "$(pg_bin)/psql" -XAtq -v ON_ERROR_STOP=1 \
        "host=127.0.0.1 port=$port user=$user dbname=$db sslmode=disable" "${a[@]}" 2>&1
}

sql_ready() {
    local i
    for i in $(seq 1 100); do
        "$(pg_bin)/pg_isready" -q -h 127.0.0.1 -p "$1"; [ $? -le 1 ] && return 0
        sleep 0.1
    done
    return 1
}

# SQL_DIRECT=1 points a test's clients at Postgres itself, which checks the fixture: what a test asserts of
# Postgres's answers must be green there, and only the pooler's own assertions (bounds, reuse) may be red.
sql_direct() { [ "${SQL_DIRECT:-}" = 1 ]; }
