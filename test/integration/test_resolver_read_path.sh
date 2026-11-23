#!/usr/bin/env bash
# Integration test: every runtime's lookups read daemon.resolver's cache in place, read-only, before they ask its
# mailbox.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   read      a name the resolver has cached, asked five times by another runtime's script: answered each time with
#             no question in the resolver's query log, counted as resolver_cache_reads in that runtime's stats; 500
#             lookups of it in one call answered at once, on the script's own thread
#   miss      a name not cached goes to the mailbox: one line in the query log
#   mapping   the other runtime's worker maps the cache read-only and shared (r--s), never writable
#
# Everything is asked of the lab of lib_lab_dns.sh: nothing goes to the internet.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }

echo "=== Integration: the read path into daemon.resolver's cache ==="
for c in dig python3; do
    command -v "$c" >/dev/null 2>&1 || { echo "  SKIP: $c is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
done

daemon_isolate resolver_read_path
T="$SOCKETLEY_TMPD"
cleanup() {
    for r in asker rs $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in asker rs $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT

printf 'daemon = { resolver = "rs" }\n' > "$T/daemon.lua"
export SOCKETLEY_CONFIG="$T/daemon.lua"
lab_env
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion local --shards 1 -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
dig +tries=1 +time=5 @127.0.0.1 www.example.lab A +short >/dev/null 2>&1

# Another runtime, started after the resolver so its worker is handed the cache: a server whose script resolves the
# name it is sent.
cat > "$T/asker.lua" <<'LUA'
function on_message(msg)
    local name = msg:gsub("%s+$", "")
    -- "many <n> <name>": the name resolved n times over, and how many came back NOERROR.
    local n, many = name:match("^many (%d+) (%S+)$")
    if n then
        local ok = 0
        for _ = 1, tonumber(n) do
            local _, c = socketley.dns.resolve(many, "A")
            if c == "NOERROR" then ok = ok + 1 end
        end
        self.broadcast("many " .. ok .. "\n")
        return
    end
    local recs, code = socketley.dns.resolve(name, "A")
    self.broadcast(code .. " " .. (recs[1] and recs[1].data or "-") .. "\n")
end
LUA
"$BIN" create server asker -p 7072 --mode inout --lua "$T/asker.lua" -s >/dev/null 2>&1
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/7072) 2>/dev/null && break; sleep 0.1; done
ask() { python3 - "$1" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", 7072), 5); s.settimeout(6)
s.sendall((sys.argv[1] + "\n").encode())
print(s.recv(4096).decode().strip())
PY
}
logged() { "$BIN" rs log 2>/dev/null | grep -c "q=$1\."; }

# ── read ────────────────────────────────────────────────────────────────────
sleep 1.5
before=$(logged www.example.lab)
for i in 1 2 3 4 5; do got=$(ask www.example.lab); done
expect "a cached name answered to another runtime" "$got" "NOERROR 198.18.0.1"
sleep 1.5
expect "with no question in the resolver's log" "$(logged www.example.lab)" "$before"
n=$("$BIN" stats asker 2>/dev/null | awk -F: '$1=="resolver_cache_reads"{s+=$2} END{print s+0}')
if [ "$n" -ge 5 ]; then ok "counted as resolver_cache_reads ($n)"; else bad "counted as resolver_cache_reads" "$n"; fi

# A cached name is read in place on the script's own thread: answered at once, not after a sleep of the lane's (500
# lookups took over a second, 2 ms each, when every one went through it).
t0=$(date +%s%N)
got=$(ask "many 500 www.example.lab")
ms=$(( ($(date +%s%N) - t0) / 1000000 ))
expect "five hundred lookups of a cached name in one call: all answered" "$got" "many 500"
if [ "$ms" -lt 500 ]; then ok "and at once, read in place ($ms ms for 500)"; else bad "and at once, read in place" "$ms ms for 500"; fi

# ── miss ────────────────────────────────────────────────────────────────────
expect "a name not cached is asked of the mailbox" "$(ask mail.example.lab)" "NOERROR 198.18.0.25"
sleep 1.5
expect "one line in the query log" "$(logged mail.example.lab)" "1"

# ── mapping ─────────────────────────────────────────────────────────────────
ro=0; rw=0
for p in $(pgrep -P "$SOCKETLEY_DPID" 2>/dev/null); do
    m=$(grep 'socketley-dns-cache' "/proc/$p/maps" 2>/dev/null)
    [ -z "$m" ] && continue
    case "$(awk '{print $2; exit}' <<<"$m")" in r--s) ro=$((ro + 1)) ;; rw-s) rw=$((rw + 1)) ;; esac
done
if [ "$ro" -ge 1 ]; then ok "another runtime's worker maps the cache read-only ($ro)"; else bad "a read-only mapping" "none"; fi
expect "only the resolver's own worker maps it writable" "$rw" "1"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
