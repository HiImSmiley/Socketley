#!/usr/bin/env bash
# Integration test: socketley.cache.command sends to a cache runtime and to nothing else.
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
#
# It posted whatever bytes a script gave it to whatever runtime the script named. A storage runtime takes its
# storage_rpc on that channel, so a page could ask one for op::users -- its users and their password hashes, which
# socketley.storage keeps from scripts on purpose -- by writing the request's bytes itself.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a storage runtime answering a script's storage_rpc users request through socketley.cache.command (before the fix)
#   * a server runtime given a script's bytes through it
#   * a cache no longer answered, or no runtime of the name answered as anything but nil and the reason
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_create.sh"
. "$(dirname "$0")/lib_ports.sh"
daemon_isolate luacachetarget

P=$((SL_PORT_BASE+1971)); CP=$((SL_PORT_BASE+1972)); SP=$((SL_PORT_BASE+1973)); VP=$((SL_PORT_BASE+1974))
W="$SOCKETLEY_TMPD/www"
mkdir -p "$W" "$SOCKETLEY_TMPD/store"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$2', got '$3'"; fi; }
trap daemon_stop EXIT

echo "=== Integration: socketley.cache.command reaches a cache alone ==="
cat > "$SOCKETLEY_TMPD/creds" <<'EOF'
[alice]
name = Alice Example
AKIAEXAMPLEALICE0001:secretsecretsecretsecretsecretsecret0001
EOF
# A page that sends storage_rpc's users request (version 4, op 6, every other field empty, a page of 1000) through
# socketley.cache.command, and says whether the answer names the storage's user.
cat > "$W/users.lua" <<'EOF'
local function u32(n)
    return string.char(n % 256, math.floor(n / 256) % 256, math.floor(n / 65536) % 256, math.floor(n / 16777216) % 256)
end
local empty = u32(0)
local rq = string.char(4, 6) .. empty:rep(4) .. u32(0) .. empty:rep(3) .. u32(1000) .. string.rep("\0", 8)
           .. empty .. "\0" .. u32(0) .. empty:rep(2)
local v, why = socketley.cache.command(req.get.to, rq)
echo(v and (v:find("alice", 1, true) and "leaked" or "answered") or "nil", "|", tostring(why))
EOF
cat > "$W/cache.lua" <<'EOF'
local v, why = socketley.cache.command(req.get.to, req.get.cmd)
echo(tostring(v), "|", tostring(why))
EOF
echo 'echo("quick")' > "$W/quick.lua"

daemon_start "$BIN"
create_ok "a cache" "$BIN" create cache ctc_cache -p "$CP" -s
create_ok "a storage runtime with a user" "$BIN" create storage ctc_store -p "$SP" --dir "$SOCKETLEY_TMPD/store" \
    --credentials "$SOCKETLEY_TMPD/creds" -s
create_ok "a server" "$BIN" create server ctc_srv -p "$VP" -s
create_ok "a site with pages" "$BIN" create web ctc_web -p "$P" --root "$W" --lua-pages -s
for _ in $(seq 1 50); do [ "$(curl -s "http://127.0.0.1:$P/quick.lua")" = quick ] && break; sleep 0.1; done
get() { curl -s --max-time 10 "http://127.0.0.1:$P$1"; }

check "a storage runtime is refused, by name and type, and answers nothing" \
    "nil|ctc_store is a storage runtime; socketley.cache.command sends only to a cache runtime" \
    "$(get '/users.lua?to=ctc_store')"
check "so is a server" "nil|ctc_srv is a server runtime; socketley.cache.command sends only to a cache runtime" \
    "$(get '/cache.lua?to=ctc_srv&cmd=hello')"
check "a cache is sent its command and answers" "ok|nil" "$(get '/cache.lua?to=ctc_cache&cmd=set%20k%20v')"
check "and reads it back" "v|nil" "$(get '/cache.lua?to=ctc_cache&cmd=get%20k')"
check "a name no runtime has is nil and the reason" "nil|no runtime of that name answers socketley.cache" \
    "$(get '/cache.lua?to=ctc_none&cmd=get%20k')"

for n in ctc_web ctc_srv ctc_store ctc_cache; do "$BIN" remove "$n" >/dev/null 2>&1; done
echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
