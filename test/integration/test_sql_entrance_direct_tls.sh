#!/usr/bin/env bash
# suite: isolated -- its own user, mount and network namespaces, a daemon and a port window
# Integration test: Postgres' protocol over 443 through the entrance (sqldb_P61 6.1) -- psql with
# sslnegotiation=direct offers ALPN postgresql in its ClientHello, and the entrance passes that connection to the sql
# runtime of the name, which ends its own TLS.  Skipped without namespaces, psql, or a libpq older than 17.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no `postgresql` line in the entrance's table for a sql runtime with --tls and --domain, or one for a runtime
#     without its own TLS
#   * a hello offering ALPN postgresql answered by the entrance's own TLS: psql sees the entrance's certificate and the
#     handshake fails on the missing ALPN
#   * a query through 443 answered otherwise than through the runtime's own port
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rmn true 2>/dev/null; then
        echo "=== Integration: Postgres over 443 through the entrance ==="
        echo "  SKIP: no unprivileged mount and network namespace here"
        exit 0
    fi
    exec unshare -rmn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_sql.sh"
exec 2>&1

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; return 1; fi; }
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: Postgres over 443 through the entrance ==="
ip link set lo up
[ -n "$(pg_tool psql)" ] || { echo "  SKIP: psql (postgresql-NN) is required"; exit 0; }
[ "$("$(pg_tool psql)" --version | grep -oE '[0-9]+' | head -1)" -ge 17 ] || { echo "  SKIP: psql 17 or later (sslnegotiation=direct) is required"; exit 0; }

daemon_isolate sql_entrance
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1939))
unset SOCKETLEY_CONFIG
printf '127.0.0.1 localhost ent.example pg.example pg2.example\n' > "$T/hosts"
mount --bind "$T/hosts" /etc/hosts
for n in ent pg pg2; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$n.example" \
        -addext "subjectAltName=DNS:$n.example" -keyout "$T/$n.key" -out "$T/$n.pem" >/dev/null 2>&1
    chmod 600 "$T/$n.key"
done
trap 'daemon_stop' EXIT

sql_users "$T/users" app app-pw || { echo "  FAIL: no users line"; exit 1; }
chmod 600 "$T/users"

daemon_start "$BIN"
"$BIN" create proxy ent -p 443 --tls --cert "$T/ent.pem" --key "$T/ent.key" -s >/dev/null 2>&1
ok "$?" 0 "an entrance on 443"
"$BIN" create sql pg -p "$P" --tls --cert "$T/pg.pem" --key "$T/pg.key" --domain pg.example \
    --users "$T/users" -s >/dev/null 2>&1
ok "$?" 0 "a sql runtime with its own TLS and --domain pg.example"
until_ok 50 'ss -ltn "sport = :443" | grep -q LISTEN && ss -ltn "sport = :$P" | grep -q LISTEN'

table() { find "$T" -name 'routes-ent' -exec cat {} + 2>/dev/null; }
until_ok 100 'table | grep -q "^postgresql pg.example "'
ok "$(table | grep -x "postgresql pg.example 127.0.0.1:$P" | wc -l | tr -d ' ')" "1" "the table passes pg.example's ALPN postgresql to the runtime's own port"

q() { sql_in "$(PGPASSWORD=app-pw timeout 20 "$(pg_tool psql)" -XAtq "$1" -c "$2" 2>&1)"; }
# What 443 presents for a name, and what the runtime does, when a check of it failed.
seen() { timeout 5 openssl s_client -connect 127.0.0.1:443 -servername "$1" -alpn postgresql </dev/null 2>/dev/null |
         sed -n 's/^subject=/    443 presents: /p'; table | sed 's/^/    table: /'; tail -8 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'; }
ok "$(q "host=pg.example port=443 user=app dbname=postgres sslmode=verify-full sslrootcert=$T/pg.pem sslnegotiation=direct" "SELECT 'over 443'")" \
   "in" "psql with sslnegotiation=direct signs in through 443, verifying the runtime's own certificate" || seen pg.example
ok "$(q "host=pg.example port=$P user=app dbname=postgres sslmode=verify-full sslrootcert=$T/pg.pem" "SELECT 'own port'")" \
   "in" "and the runtime's own port answers alike"

# A runtime made after the entrance last read its table is reached at its first connection, not a second later: other
# clients keep the entrance busy, so it has always looked at its table less than a second ago, the line is watched for
# every 10 ms, and psql goes at once.
P2=$((SL_PORT_BASE + 1940))
( while :; do timeout 1 bash -c 'exec 3<>/dev/tcp/127.0.0.1/443' 2>/dev/null; sleep 0.02; done ) & BUSY=$!
"$BIN" create sql pg2 -p "$P2" --tls --cert "$T/pg2.pem" --key "$T/pg2.key" --domain pg2.example \
    --users "$T/users" -s >/dev/null 2>&1
for _ in $(seq 1 1000); do table | grep -q "^postgresql pg2.example " && break; sleep 0.01; done
ok "$(q "host=pg2.example port=443 user=app dbname=postgres sslmode=verify-full sslrootcert=$T/pg2.pem sslnegotiation=direct" "SELECT 'new'")" \
   "in" "a runtime newer than the table the entrance read last is reached through 443 at once" || seen pg2.example
kill $BUSY 2>/dev/null; wait $BUSY 2>/dev/null
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
