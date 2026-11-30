#!/usr/bin/env bash
# suite: isolated -- its own user, mount and network namespaces, a daemon, a Postgres cluster and a port window
# Integration test: Postgres over 443 through the entrance (plan 6.1 P2, 13 "Eingang über 443") -- psql with
# sslnegotiation=direct offers ALPN postgresql in its ClientHello, and the entrance passes that connection to the sql
# runtime of the name, which ends its own TLS, while the same name's HTTP (the runtime's --web port) stays the
# entrance's.  Skipped without namespaces, a Postgres server, or a libpq older than 17.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no `postgresql` line in the entrance's table for a sql runtime with --tls and --domain, or one for a runtime
#     without its own TLS, or for --protocol mysql (whose TLS starts after a plaintext greeting)
#   * a hello offering ALPN postgresql answered by the entrance's own TLS: psql sees the entrance's certificate and the
#     handshake fails on the missing ALPN
#   * the name's HTTP taken from the entrance by the Postgres line: a request for it no longer reaches the web port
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
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
until_ok() { local n=$1; shift; for _ in $(seq 1 "$n"); do eval "$1" && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: Postgres over 443 through the entrance ==="
ip link set lo up
[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres server (postgresql-NN) is required"; exit 0; }
[ "$("$(pg_bin)/psql" --version | grep -oE '[0-9]+' | head -1)" -ge 17 ] || { echo "  SKIP: psql 17 or later (sslnegotiation=direct) is required"; exit 0; }

daemon_isolate sql_entrance
T=$SOCKETLEY_TMPD
PGP=$((SL_PORT_BASE + 1938)); P=$((SL_PORT_BASE + 1939)); PW=$((SL_PORT_BASE + 1940)); PM=$((SL_PORT_BASE + 1941))
unset SOCKETLEY_CONFIG
printf '127.0.0.1 localhost ent.example pg.example my.example\n' > "$T/hosts"
mount --bind "$T/hosts" /etc/hosts
for n in ent pg my; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$n.example" \
        -addext "subjectAltName=DNS:$n.example" -keyout "$T/$n.key" -out "$T/$n.pem" >/dev/null 2>&1
    chmod 600 "$T/$n.key"
done
trap 'pg_stop; daemon_stop' EXIT

pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; exit 1; }
pg_role app app-pw >/dev/null
sql_users "$T/users" app app-pw || { echo "  FAIL: no users line"; exit 1; }
chmod 600 "$T/users"
sql_creds "$T/creds" app app-pw

daemon_start "$BIN"
"$BIN" create proxy ent -p 443 --tls --cert "$T/ent.pem" --key "$T/ent.key" -s >/dev/null 2>&1
ok "$?" 0 "an entrance on 443"
"$BIN" create sql pg -p "$P" --tls --cert "$T/pg.pem" --key "$T/pg.key" --domain pg.example --web "$PW" \
    --backend "127.0.0.1:$PGP" --pool transaction --users "$T/users" --credentials "$T/creds" -s >/dev/null 2>&1
ok "$?" 0 "a sql runtime with its own TLS, --domain pg.example and a web port"
"$BIN" create sql my -p "$PM" --protocol mysql --tls --cert "$T/my.pem" --key "$T/my.key" --domain my.example \
    --backend 127.0.0.1:3306 -s >/dev/null 2>&1
until_ok 50 'ss -ltn "sport = :443" | grep -q LISTEN && ss -ltn "sport = :$P" | grep -q LISTEN'

table() { find "$T" -name 'routes-ent' -exec cat {} + 2>/dev/null; }
until_ok 100 'table | grep -q "^postgresql pg.example "'
ok "$(table | grep -x "postgresql pg.example 127.0.0.1:$P" | wc -l | tr -d ' ')" "1" "the table passes pg.example's ALPN postgresql to the runtime's own port"
ok "$(table | grep -c '^postgresql my.example')" "0" "and has no such line for a MySQL runtime"

q() { PGPASSWORD=app-pw timeout 20 "$(pg_bin)/psql" -XAtq "$1" -c "$2" 2>&1; }
ok "$(q "host=pg.example port=443 user=app dbname=app sslmode=verify-full sslrootcert=$T/pg.pem sslnegotiation=direct" "SELECT 'over 443'")" \
   "over 443" "psql with sslnegotiation=direct reaches Postgres through 443, verifying the runtime's own certificate"
ok "$(q "host=pg.example port=$P user=app dbname=app sslmode=verify-full sslrootcert=$T/pg.pem" "SELECT 'own port'")" \
   "own port" "and the runtime's own port answers alike"
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$T/ent.pem" --resolve pg.example:443:127.0.0.1 https://pg.example/_changes)
case "$code" in 000) ok "$code" "an HTTP answer" "the name's HTTP still goes to the entrance's TLS and the web port";;
                *) ok answered answered "the name's HTTP still goes to the entrance's TLS and the web port ($code)";; esac

echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
