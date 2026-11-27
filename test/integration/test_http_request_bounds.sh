#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The runtimes that answer HTTP on conn_server (idp, db, mcp, metrics, web, search) bound what a request may cost before it
# is whole: the time its head takes, the connections one address holds, and the body of a request nobody signed.
#
# What each part would catch:
#   * every connection of a port held by half a request head and a byte a second, so nobody else is answered
#   * a body of megabytes read into memory before the key that would have refused it was looked at
#   * a wrong key told so only after its whole body arrived
#   * the head check refusing a request whose key is right, or losing a body that comes in two pieces
#   * unsigned bodies, where a runtime takes them, filling the worker without a bound on their sum
#   * one address taking every connection of a port with connections that never ask, and this machine's own counted
#   * the clients behind one proxy or one NAT, whose connections have each asked and are kept alive, held to that share
#   * a search runtime reading a body before it looks at the key, in any of the three APIs it speaks
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

# A second address of this machine that is not 127.0.0.1 exists only where the test may make one.
if [ -z "${BOUNDS_INSIDE:-}" ] && [ "$(id -u)" != 0 ] && timeout 20 unshare -r -n true 2>/dev/null; then
    BOUNDS_INSIDE=1 exec unshare -r -n bash "$0" "$@"
fi
if [ -n "${BOUNDS_INSIDE:-}" ]; then ip link set lo up 2>/dev/null; fi

. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { [ "$2" = "$3" ] && ok || bad "$1" "got '$2', want '$3'"; }

echo "=== Integration: an HTTP request is bounded before it is whole (idp, db, mcp, metrics, web, search) ==="
command -v curl >/dev/null 2>&1 || { echo "  SKIP: curl is required"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
SLOW="$HERE/lib_http_slow.py"
daemon_isolate httpbounds
T=$SOCKETLEY_TMPD
PM=$((SL_PORT_BASE + 1960)); PR=$((SL_PORT_BASE + 1961)); PD=$((SL_PORT_BASE + 1962))
PW=$((SL_PORT_BASE + 1963)); PI=$((SL_PORT_BASE + 1964)); PO=$((SL_PORT_BASE + 1965))
PA=$((SL_PORT_BASE + 1966)); PS=$((SL_PORT_BASE + 1967))
unset SOCKETLEY_CONFIG
trap 'daemon_stop; ip addr del 10.99.0.1/32 dev lo 2>/dev/null; ip addr del 10.99.0.2/32 dev lo 2>/dev/null' EXIT
daemon_start "$BIN"

KEY=httpboundsrightsecret012
printf 'ops %s\n' "$KEY" > "$T/keys"; chmod 600 "$T/keys"
printf 'notes private\n' > "$T/schema"
mkdir -p "$T/site"; echo hello > "$T/site/index.html"
N=32
"$BIN" create mcp m -p "$PM" --keys "$T/keys" --max-connections $N -s >/dev/null 2>&1 || bad "the mcp runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create metrics r -p "$PR" --keys "$T/keys" --receive --max-connections $N -s >/dev/null 2>&1 || bad "the metrics runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create db d -p "$PD" --keys "$T/keys" --schema "$T/schema" --max-connections $N -s >/dev/null 2>&1 || bad "the db runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create web w -p "$PW" --root "$T/site" --max-connections $N -s >/dev/null 2>&1 || bad "the web runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create idp auth -p "$PI" --issuer "http://127.0.0.1:$PI" --max-connections $N -s >/dev/null 2>&1 || bad "the idp runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create mcp o -p "$PO" --anonymous -s >/dev/null 2>&1 || bad "the open mcp runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"
# A metrics runtime with the connections it has by default, 256, of which a sixteenth is under the 64 one address has.
"$BIN" create metrics a -p "$PA" -s >/dev/null 2>&1 || bad "the second metrics runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"
printf 'admin %s admin\n' "$KEY" > "$T/search-keys"; chmod 600 "$T/search-keys"
"$BIN" create search s -p "$PS" --keys "$T/search-keys" --dir "$T/search" --apis meilisearch,elasticsearch,typesense -s >/dev/null 2>&1 \
    || bad "the search runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"
for p in "$PM" "$PR" "$PD" "$PW" "$PI" "$PO" "$PA" "$PS"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p/")" != 000 ] && break; sleep 0.1; done
done
pid_of() { ss -ltnpH "( sport = :$1 )" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2; }
rss_kb() { awk '/^VmRSS/ {print $2}' "/proc/$1/status"; }
# get <port> <path>: the status an honest client is answered with.
get() { curl -s -o /dev/null -m 5 -w '%{http_code}' -H "Authorization: Bearer $KEY" "http://127.0.0.1:$1$2"; }

# ── A body nobody signed is refused by its head ──────────────────────────────
MB4=4194304
MPID=$(pid_of "$PM"); before=$(rss_kb "$MPID")
exec 7< <(exec python3 "$SLOW" body "$PM" 24 $MB4 60 "POST /mcp HTTP/1.1" "Content-Type: application/json")
hold=$!
seen=$(timeout 60 head -1 <&7)
grew=$(( $(rss_kb "$MPID") - before ))
expect "mcp: 24 bodies of 4 MiB without a key are each answered 401 at their head" "$seen" "24 401 closed"
[ "$grew" -lt 32768 ] && ok || bad "mcp: the worker did not hold those bodies" "its memory grew by $grew KiB"
kill "$hold" 2>/dev/null; exec 7<&-

body_status() {  # <port> <n> <bytes> <head lines...>: the outcomes of n unfinished bodies, in one line
    local port=$1 n=$2 bytes=$3; shift 3
    timeout 60 python3 "$SLOW" body "$port" "$n" "$bytes" 0 "$@" </dev/null | tr '\n' ';'
}
expect "db: a wrong key is told so before its body is taken" \
    "$(body_status "$PD" 4 $MB4 "PUT /c/notes/b HTTP/1.1" "Content-Type: application/json" "Authorization: Bearer wrongwrongwrongwrong0001")" "4 401 closed;"
expect "metrics: a remote_write without a key is refused before its body is taken" \
    "$(body_status "$PR" 4 $MB4 "POST /api/v1/write HTTP/1.1" "Content-Type: application/x-protobuf")" "4 401 closed;"
expect "metrics: and one with the right key is waited for" \
    "$(body_status "$PR" 2 $MB4 "POST /api/v1/write HTTP/1.1" "Content-Type: application/x-protobuf" "Authorization: Bearer $KEY")" "2 none open;"

# The right key's request is whole when its body is, however it arrives.
ping='{"jsonrpc":"2.0","id":1,"method":"ping"}'
expect "mcp: a signed request whose body comes in two pieces is answered" \
    "$(printf '%s' "$ping" | python3 "$SLOW" split "$PM" ${#ping} "POST /mcp HTTP/1.1" "Content-Type: application/json" "Authorization: Bearer $KEY")" 200
note='{"text":"two pieces"}'
expect "db: a signed write whose body comes in two pieces is stored" \
    "$(printf '%s' "$note" | python3 "$SLOW" split "$PD" ${#note} "PUT /c/notes/a HTTP/1.1" "Content-Type: application/json" "Authorization: Bearer $KEY")" 201
expect "db: and reads back whole" \
    "$(curl -s -m 5 -H "Authorization: Bearer $KEY" "http://127.0.0.1:$PD/c/notes/a" | grep -c 'two pieces')" 1

# A search runtime speaks three APIs, and each is refused by its head as that API refuses.
SPID=$(pid_of "$PS"); before=$(rss_kb "$SPID")
expect "search: documents without a key are refused before their body is taken" \
    "$(body_status "$PS" 24 $MB4 "POST /indexes/notes/documents HTTP/1.1" "Content-Type: application/json")" "24 401 closed;"
grew=$(( $(rss_kb "$SPID") - before ))
[ "$grew" -lt 32768 ] && ok || bad "search: the worker did not hold those bodies" "its memory grew by $grew KiB"
expect "search: a wrong key is told so before its body is taken" \
    "$(body_status "$PS" 4 $MB4 "POST /indexes/notes/documents HTTP/1.1" "Content-Type: application/json" "Authorization: Bearer wrongwrongwrongwrong0001")" "4 403 closed;"
expect "search: an Elasticsearch bulk with a wrong ApiKey is refused before its body is taken" \
    "$(body_status "$PS" 4 $MB4 "POST /notes/_bulk HTTP/1.1" "Content-Type: application/x-ndjson" "Authorization: ApiKey $(printf 'id:wrongwrongwrongwrong0001' | base64 -w0)")" "4 401 closed;"
expect "search: a Typesense import with a wrong key is refused before its body is taken" \
    "$(body_status "$PS" 4 $MB4 "POST /collections/notes/documents/import HTTP/1.1" "Content-Type: text/plain" "X-TYPESENSE-API-KEY: wrongwrongwrongwrong0001")" "4 401 closed;"
expect "search: and the right key's body is waited for, in each API" \
    "$(body_status "$PS" 1 $MB4 "POST /indexes/notes/documents HTTP/1.1" "Content-Type: application/json" "Authorization: Bearer $KEY")$(body_status "$PS" 1 $MB4 "POST /notes/_bulk HTTP/1.1" "Content-Type: application/x-ndjson" "Authorization: ApiKey $(printf 'id:%s' "$KEY" | base64 -w0)")$(body_status "$PS" 1 $MB4 "POST /collections/notes/documents/import HTTP/1.1" "Content-Type: text/plain" "X-TYPESENSE-API-KEY: $KEY")" "1 none open;1 none open;1 none open;"
docs='[{"id":1,"text":"two pieces"}]'
expect "search: signed documents whose body comes in two pieces are taken" \
    "$(printf '%s' "$docs" | python3 "$SLOW" split "$PS" ${#docs} "POST /indexes/notes/documents HTTP/1.1" "Content-Type: application/json" "Authorization: Bearer $KEY")" 202

# ── Bodies a runtime takes unsigned are bounded in their sum ─────────────────
# 80 unfinished calls of 4 MiB to a server that asks no key are 320 MiB; the worker holds 256 MiB of them at most.
OPID=$(pid_of "$PO"); before=$(rss_kb "$OPID")
exec 7< <(exec python3 "$SLOW" body "$PO" 80 $MB4 60 "POST /mcp HTTP/1.1" "Content-Type: application/json")
hold=$!
seen=""
while read -r -t 120 line <&7; do seen="$seen$line;"; case "$line" in *open*) break ;; esac; done
grew=$(( $(rss_kb "$OPID") - before ))
kept=$(grep -o '[0-9]* none open' <<<"$seen" | cut -d' ' -f1)
[ -n "$kept" ] && [ "$kept" -le 64 ] && [ "$kept" -ge 48 ] && ok || bad "mcp: unsigned bodies past 256 MiB in all are let go" "outcomes: $seen"
[ "$grew" -lt 300000 ] && ok || bad "mcp: the worker held 256 MiB of them at most" "its memory grew by $grew KiB"
kill "$hold" 2>/dev/null; exec 7<&-

# ── A head that never ends does not keep its connection ──────────────────────
# Every connection of each port is taken by half a head and a byte a second for 24 seconds.
declare -A out
slow=()
for p in "$PM" "$PR" "$PD" "$PW" "$PI"; do
    out[$p]="$T/heads.$p"
    python3 "$SLOW" heads "$p" $N 24 > "${out[$p]}" 2>&1 &
    slow+=($!)
done
sleep 3
# While they are held the port is full, which is what the deadline ends.
expect "metrics: the port is full while $N half heads hold it" "$(get "$PR" /api/v1/labels)" 000
sleep 16
expect "mcp: answers again once the half heads are 10 seconds old" \
    "$(curl -s -o /dev/null -m 5 -w '%{http_code}' -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -d "$ping" "http://127.0.0.1:$PM/mcp")" 200
expect "metrics: answers again" "$(get "$PR" /api/v1/labels)" 200
expect "db: answers again" "$(get "$PD" /me)" 200
expect "web: answers again" "$(get "$PW" /index.html)" 200
expect "idp: answers again" "$(get "$PI" /.well-known/openid-configuration)" 200
wait "${slow[@]}"
for p in "$PM" "$PR" "$PD" "$PW" "$PI"; do
    expect "port $p: every half head was closed by the server" "$(cat "${out[$p]}")" "$N"
done

# ── One address has a sixteenth of the connections, 64 at least, before their first head is whole ──
# A connection that has asked and been answered counts for nothing: the clients behind one proxy or one NAT.
expect "metrics: 64 connections of this machine, each kept alive after its request, are all answered again" \
    "$(python3 "$SLOW" kept "$PA" 64)" 64
# Made on lo where the test may, which is in a network namespace of its own, and taken away again at the end.
if ip addr add 10.99.0.1/32 dev lo 2>/dev/null && ip addr add 10.99.0.2/32 dev lo 2>/dev/null; then
    expect "metrics: 100 kept-alive connections from one other address are all answered again" \
        "$(python3 "$SLOW" kept "$PA" 100 10.99.0.1)" 100
    python3 "$SLOW" idle "$PA" 80 5 10.99.0.1 > "$T/idle.far" 2>&1 &
    far=$!
    sleep 2
    expect "metrics: an address that holds its share of silent connections is refused a further one" \
        "$(curl -s -o /dev/null -m 3 -w '%{http_code}' --interface 10.99.0.1 "http://127.0.0.1:$PA/-/healthy")" 000
    expect "metrics: another address is answered beside it" \
        "$(curl -s -o /dev/null -m 5 -w '%{http_code}' --interface 10.99.0.2 "http://127.0.0.1:$PA/-/healthy")" 200
    wait "$far"
    expect "metrics: of 80 silent connections from one address 64 are kept" "$(cat "$T/idle.far")" 16
    expect "metrics: this machine's own address is not counted" "$(python3 "$SLOW" idle "$PA" 80 2 127.0.0.1)" 0
else
    echo "  SKIP: the per-address part needs a second address, which only a network namespace of its own gives"
fi

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || echo "  FAILED"
exit "$FAIL"
