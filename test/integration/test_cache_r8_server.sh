#!/usr/bin/env bash
# Integration test: the server family's Redis 8 behaviour -- arity, INFO across shards and BACKUP
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   A command given a count of arguments Redis refuses is refused in Redis's words, naming the command (a subcommand
#   as container|sub, a module's under its registered name), before it runs, inside MULTI too (EXEC then aborts), and
#   on the shared port of --shards before a shard is asked.  INFO on that port adds every shard's counters up.  BACKUP
#   pins a BASE, an INCR journal and a manifest beside the dump, walks Redis's states, and its BASE and INCR copied
#   beside a dump path bring the cache back as it stood at SEAL; on --shards every shard pins its own.
#
#   The golden answers were taken from redis-server 8.12.2 with redis-cli, so a reply that drifts from Redis's (an
#   error's words included) fails here by name.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8server

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: arity, INFO across shards and BACKUP ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2283))
PS=$((SL_PORT_BASE + 2284))
PR=$((SL_PORT_BASE + 2289))
# One reply as redis-cli prints it, its lines joined by '|' (an error's trailing blank line dropped).
J()  { local o; o=$("$@" 2>&1); printf '%s\n' "$o" | paste -sd'|'; }
up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" ping 2>/dev/null | grep -q PONG && return 0; sleep 0.1; done; return 1; }
sharded_up() {
    local i
    for i in $(seq 1 80); do
        [ "$(ss -ltn 2>/dev/null | awk -v a=$(($1+1)) -v d=$(($1+4)) -F: '{n=$NF+0; if(n>=a&&n<=d) c++} END{print c+0}')" -ge 4 ] && break
        sleep 0.2
    done
    up "$1"
}

mkdir -p "$WORK/one" "$WORK/four" "$WORK/back"
"$BIN" create cache r8srv -p "$P" --persistent "$WORK/one/c.dump" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create cache r8srvs -p "$PS" --shards 4 --persistent "$WORK/four/c.dump" -s >/dev/null 2>&1 \
    || bad "create --shards 4" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P" || { echo "  FAIL: the cache never answered"; exit 1; }
sharded_up "$PS" || { echo "  FAIL: the sharded cache never answered"; exit 1; }

# ─── arity, on one shard and on the shared port of four ─────────────────────
for port in "$P" "$PS"; do
    t="port $([ "$port" = "$P" ] && echo one || echo shared)"
    R() { J redis-cli -p "$port" "$@"; }
    R set a v >/dev/null
    eq "$t: get" "$(R get)" "ERR wrong number of arguments for 'get' command"
    eq "$t: get a b" "$(R get a b)" "ERR wrong number of arguments for 'get' command"
    eq "$t: incr a x" "$(R incr a x)" "ERR wrong number of arguments for 'incr' command"
    eq "$t: incrby a 1 2" "$(R incrby a 1 2)" "ERR wrong number of arguments for 'incrby' command"
    eq "$t: type a b" "$(R type a b)" "ERR wrong number of arguments for 'type' command"
    eq "$t: hget a b c" "$(R hget a b c)" "ERR wrong number of arguments for 'hget' command"
    eq "$t: mset a" "$(R mset a)" "ERR wrong number of arguments for 'mset' command"
    eq "$t: mset a 1 b" "$(R mset a 1 b)" "ERR wrong number of arguments for 'mset' command"
    eq "$t: keys" "$(R keys)" "ERR wrong number of arguments for 'keys' command"
    eq "$t: config get" "$(R config get)" "ERR wrong number of arguments for 'config|get' command"
    eq "$t: object encoding" "$(R object encoding)" "ERR wrong number of arguments for 'object|encoding' command"
    eq "$t: xinfo stream" "$(R xinfo stream)" "ERR wrong number of arguments for 'xinfo|stream' command"
    eq "$t: script load" "$(R script load)" "ERR wrong number of arguments for 'script|load' command"
    eq "$t: json.get" "$(R json.get)" "ERR wrong number of arguments for 'json.get' command"
    eq "$t: vcard x x" "$(R vcard x x)" "ERR wrong number of arguments for 'VCARD' command"
    eq "$t: zpopmax a 1 2" "$(R zpopmax a 1 2)" "ERR syntax error"
    eq "$t: backup x" "$(R backup x)" "ERR unknown subcommand 'x'. Try BACKUP HELP."
    eq "$t: get a still answers" "$(R get a)" "v"
    eq "$t: MULTI with a wrong count aborts" \
       "$(printf 'MULTI\r\nPING\r\nGET\r\nEXEC\r\n' | redis-cli -p "$port" 2>&1 | sed '/^$/d' | paste -sd'|')" \
       "OK|QUEUED|ERR wrong number of arguments for 'get' command|EXECABORT Transaction discarded because of previous errors."
    R config resetstat >/dev/null
    R incr a x >/dev/null; R get >/dev/null; R get a b >/dev/null
    eq "$t: refusals are counted, not processed" \
       "$(redis-cli -p "$port" info stats | tr -d '\r' | grep -E '^(total_commands_processed|total_error_replies):' | paste -sd' ')" \
       "total_commands_processed:1 total_error_replies:3"
done

# ─── INFO on the shared port adds every shard's counters up ─────────────────
redis-cli -p "$PS" flushall >/dev/null
redis-cli -p "$PS" config resetstat >/dev/null
python3 - "$PS" <<'EOF'
import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
b = b""
for i in range(400): b += b"*3\r\n$3\r\nSET\r\n$%d\r\nk%d\r\n$1\r\nv\r\n" % (len(b"k%d" % i), i)
for i in range(300): b += b"*2\r\n$3\r\nGET\r\n$%d\r\nk%d\r\n" % (len(b"k%d" % i), i)
for i in range(200): b += b"*2\r\n$3\r\nGET\r\n$%d\r\nm%d\r\n" % (len(b"m%d" % i), i)
for i in range(30): b += b"*5\r\n$3\r\nSET\r\n$%d\r\nt%d\r\n$1\r\nv\r\n$2\r\nEX\r\n$3\r\n100\r\n" % (len(b"t%d" % i), i)
for i in range(7): b += b"*2\r\n$4\r\nINCR\r\n$%d\r\nk%d\r\n" % (len(b"k%d" % i), i)
s.sendall(b)
want = 400 + 300 + 200 + 30 + 7
got = b""
while got.count(b"\r\n") < want:
    got += s.recv(1 << 16)
s.close()
EOF
sleep 0.3
stats=$(redis-cli -p "$PS" info stats | tr -d '\r')
eq "shards: total_commands_processed summed" "$(grep '^total_commands_processed:' <<<"$stats")" "total_commands_processed:938"
eq "shards: keyspace_hits summed" "$(grep '^keyspace_hits:' <<<"$stats")" "keyspace_hits:300"
eq "shards: keyspace_misses summed" "$(grep '^keyspace_misses:' <<<"$stats")" "keyspace_misses:200"
eq "shards: error replies summed" "$(grep '^total_error_replies:' <<<"$stats")" "total_error_replies:7"
eq "shards: keyspace line summed" "$(redis-cli -p "$PS" info keyspace | tr -d '\r' | grep '^db0:' | cut -d, -f1-2)" "db0:keys=430,expires=30"
redis-cli -p "$PS" config resetstat >/dev/null
sleep 0.2
eq "shards: RESETSTAT reaches every shard" \
   "$(redis-cli -p "$PS" info stats | tr -d '\r' | grep -E '^(keyspace_hits|keyspace_misses|total_error_replies):' | paste -sd' ')" \
   "keyspace_hits:0 keyspace_misses:0 total_error_replies:0"

# ─── BACKUP on one shard ────────────────────────────────────────────────────
R() { J redis-cli -p "$P" "$@"; }
B="$WORK/one/backupdir"
R flushall >/dev/null
eq "status idle" "$(R backup status)" "state|idle|error||start_time|0|end_time|0"
eq "seal with none" "$(R backup seal)" "ERR No backup ready to seal (must be in the incrementing state)"
eq "abort with none" "$(R backup abort)" "ERR No backup in progress"
eq "cleanup with none" "$(R backup cleanup)" "OK"
eq "info: none in progress" "$(redis-cli -p "$P" info persistence | tr -d '\r' | grep '^backup_in_progress:')" "backup_in_progress:0"
R set a 1 >/dev/null
eq "start" "$(R backup start)" "OK"
eq "state incrementing" "$(R backup status | cut -d'|' -f1-2)" "state|incrementing"
eq "info: in progress" "$(redis-cli -p "$P" info persistence | tr -d '\r' | grep '^backup_in_progress:')" "backup_in_progress:1"
eq "start again" "$(R backup start)" "ERR A backup is already in progress, ABORT it first"
eq "cleanup while in progress" "$(R backup cleanup)" "ERR Backup is in progress"
eq "list holds the BASE" "$(R backup list)" "$B/appendonly.aof.1.base.rdb"
R set b 2 >/dev/null; R incr a >/dev/null; R expire b 1000 >/dev/null; R del a >/dev/null; R set a 3 >/dev/null
eq "seal" "$(R backup seal)" "OK"
eq "state sealed" "$(R backup status | cut -d'|' -f1-4)" "state|sealed|error|"
eq "list after seal" "$(R backup list)" "$B/appendonly.aof.1.base.rdb|$B/appendonly.aof.1.incr.aof|$B/appendonly.aof.manifest"
eq "manifest" "$(paste -sd'|' "$B/appendonly.aof.manifest")" "file appendonly.aof.1.base.rdb seq 1 type b|file appendonly.aof.1.incr.aof seq 1 type i"
eq "start over a sealed one" "$(R backup start)" "ERR A sealed backup exists, CLEANUP it first"
R set later 1 >/dev/null
mkdir -p "$WORK/back"
cp "$B/appendonly.aof.1.base.rdb" "$WORK/back/r.dump"; cp "$B/appendonly.aof.1.incr.aof" "$WORK/back/r.dump.journal"
"$BIN" create cache r8srvr -p "$PR" --persistent "$WORK/back/r.dump" --persistent-interval 1 -s >/dev/null 2>&1 \
    || bad "create restored" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$PR" || bad "restored cache answers" "no PONG"
eq "restored: BASE and INCR replayed" "$(J redis-cli -p "$PR" mget a b later)" "3|2"
ttl=$(redis-cli -p "$PR" ttl b)
[ "$ttl" -gt 900 ] && [ "$ttl" -le 1000 ] && ok "restored ttl" || bad "restored ttl" "expected 900..1000" "got $ttl"
"$BIN" stop r8srvr >/dev/null 2>&1; "$BIN" remove r8srvr >/dev/null 2>&1
eq "cleanup" "$(R backup cleanup)" "OK"
eq "cleanup emptied the directory" "$(ls -A "$B" | wc -l)" "0"
eq "status idle again" "$(R backup status)" "state|idle|error||start_time|0|end_time|0"
touch "$B/stale"
eq "start refuses a non-empty directory" "$(R backup start)" "ERR Backup directory $B is not empty, CLEANUP it first"
rm -f "$B/stale"
eq "abort" "$(R backup start)|$(R backup abort)" "OK|OK"
eq "aborted state" "$(R backup status | cut -d'|' -f1-4)" "state|failed|error|aborted by user"
eq "aborted backup leaves no files" "$(ls -A "$B" | wc -l)" "0"
R backup cleanup >/dev/null
# START inside a transaction takes its BASE once the whole transaction has run.
eq "start inside MULTI" \
   "$(printf 'MULTI\r\nSET tb before\r\nBACKUP START\r\nSET ta after\r\nEXEC\r\n' | redis-cli -p "$P" 2>&1 | paste -sd'|')" \
   "OK|QUEUED|QUEUED|QUEUED|OK|OK|OK"
eq "transaction's backup incrementing" "$(R backup status | cut -d'|' -f1-2)" "state|incrementing"
R backup seal >/dev/null
rm -rf "$WORK/back"; mkdir -p "$WORK/back"; cp "$B/appendonly.aof.1.base.rdb" "$WORK/back/r.dump"
"$BIN" create cache r8srvr2 -p "$PR" --persistent "$WORK/back/r.dump" -s >/dev/null 2>&1 || bad "create BASE only" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$PR" || bad "BASE-only cache answers" "no PONG"
eq "BASE holds the whole transaction" "$(J redis-cli -p "$PR" mget tb ta)" "before|after"
"$BIN" stop r8srvr2 >/dev/null 2>&1; "$BIN" remove r8srvr2 >/dev/null 2>&1
R backup cleanup >/dev/null
eq "sealed-ttl cleans a sealed backup" \
   "$(R config set backup-sealed-ttl 1)|$(R backup start)|$(R backup seal)|$(sleep 2.2; R ping >/dev/null; R backup status | cut -d'|' -f1-2)" \
   "OK|OK|OK|state|idle"
R config set backup-sealed-ttl 0 >/dev/null

# ─── BACKUP on the shared port of four shards ───────────────────────────────
RS() { J redis-cli -p "$PS" "$@"; }
RS flushall >/dev/null
for k in a b c d e f g h; do RS set "$k" 1 >/dev/null; done
eq "shards: start" "$(RS backup start)" "OK"
RS set late 1 >/dev/null
eq "shards: seal" "$(RS backup seal)" "OK"
eq "shards: every shard pinned three files" "$(RS backup list | tr '|' '\n' | wc -l)" "12"
eq "shards: each shard its own directory" "$(ls "$WORK/four/backupdir" | paste -sd' ')" "shard0 shard1 shard2 shard3"
eq "shards: status" "$(RS backup status | cut -d'|' -f1-2)" "state|sealed"
eq "shards: cleanup" "$(RS backup cleanup)" "OK"
eq "shards: cleanup emptied it" "$(ls -A "$WORK/four/backupdir" | wc -l)" "0"

# ─── what clients read the dialect from: version, SLOWLOG, MONITOR, MEMORY STATS ─
R() { J redis-cli -p "$P" "$@"; }
eq "INFO answers as 8.12.2" "$(redis-cli -p "$P" info server | tr -d '\r' | grep '^redis_version:')" "redis_version:8.12.2"
eq "a script reads 8.12.2" "$(R eval 'return {redis.REDIS_VERSION, redis.REDIS_VERSION_NUM}' 0)" "8.12.2|527362"
R config set slowlog-log-slower-than 0 >/dev/null
R slowlog reset >/dev/null
R get slowkey >/dev/null
eq "SLOWLOG RESET is logged after it ran" "$(redis-cli -p "$P" slowlog get | grep -E '^(get|slowlog)$' | paste -sd' ')" "get slowlog"
R config set slowlog-log-slower-than 10000 >/dev/null
timeout 3 redis-cli -p "$P" monitor > "$WORK/mon.txt" 2>&1 &
mon=$!
sleep 0.5
R eval 'return redis.call("GET", "monkey")' 0 >/dev/null
sleep 0.5
kill "$mon" 2>/dev/null; wait "$mon" 2>/dev/null
eq "MONITOR shows a script's call under lua" "$(grep -c '\[0 lua\] "GET" "monkey"' "$WORK/mon.txt")" "1"
ms=$(redis-cli -3 -p "$P" memory stats | grep -cE '^(peak\.percentage|fragmentation\.bytes|allocator\.resident|clients\.normal) ')
eq "MEMORY STATS has Redis's fields" "$ms" "4"

# ─── CONFIG SET requirepass is the default user's password ──────────────────
eq "requirepass set" "$(R config set requirepass sesame)" "OK"
eq "a new connection must give it" "$(J redis-cli -p "$P" get x)" "NOAUTH Authentication required."
eq "the password is taken" "$(printf 'AUTH sesame\r\nPING\r\n' | redis-cli -p "$P" | paste -sd'|')" "OK|PONG"
eq "a wrong one is not" "$(printf 'AUTH nope\r\n' | redis-cli -p "$P" | grep -v '^$')" \
   "WRONGPASS invalid username-password pair or user is disabled."
eq "ACL shows it" "$(printf 'AUTH sesame\r\nACL LIST\r\n' | redis-cli -p "$P" | tail -1 | cut -d' ' -f1-3)" "user default on"
eq "requirepass cleared" "$(printf 'AUTH sesame\r\nCONFIG SET requirepass \"\"\r\n' | redis-cli -p "$P" | tail -1)" "OK"
eq "and nobody is asked again" "$(R ping)" "PONG"

echo "--- INFO stats: the tracking table and the ACL refusals, as Redis 8.12.2 counts them ---"
R flushall >/dev/null; R set tk 1 >/dev/null
# INFO stats a line each, as R would join them into one.
I() { redis-cli -p "$P" info stats | tr -d '\r'; }
TS() { printf "$1" | redis-cli -p "$P" | tr -d '\r' | grep -a "^tracking_total" | paste -sd'|'; }
eq "a tracked read enters the table" "$(TS 'HELLO 3\r\nCLIENT TRACKING ON\r\nGET tk\r\nINFO stats\r\n')" \
   "tracking_total_keys:1|tracking_total_items:1|tracking_total_prefixes:0"
eq "broadcast prefixes are counted" "$(TS 'HELLO 3\r\nCLIENT TRACKING ON BCAST PREFIX a PREFIX b\r\nINFO stats\r\n' | cut -d'|' -f3)" \
   "tracking_total_prefixes:2"
eq "a flush empties it" "$(TS 'HELLO 3\r\nCLIENT TRACKING ON\r\nGET tk\r\nFLUSHALL\r\nINFO stats\r\n' | cut -d'|' -f1)" \
   "tracking_total_keys:0"
R set tk 1 >/dev/null
eq "and so does the last tracker leaving, where Redis keeps them until written" "$(I | grep -a '^tracking_total_keys')" \
   "tracking_total_keys:0"
den0=$(I | grep -a '^acl_access_denied_auth' | cut -d: -f2)
R auth nobody wrong >/dev/null
den1=$(I | grep -a '^acl_access_denied_auth' | cut -d: -f2)
eq "a failed AUTH is counted" "$((den1 - den0))" "1"
eq "Redis's order around the subkey figures" \
   "$(I | cut -d: -f1 | grep -aE '^(sync_partial_err|expired_subkeys|expired_subkeys_active|expired_keys|evicted_keys)$' | paste -sd'|')" \
   "sync_partial_err|expired_subkeys|expired_subkeys_active|expired_keys|evicted_keys"

echo "--- CONFIG SET refuses Redis's immutable and protected parameters, names before values ---"
CS() { J redis-cli -p "$P" config set "$@"; }
eq "immutable" "$(CS appendfilename x)" "ERR CONFIG SET failed (possibly related to argument 'appendfilename') - can't set immutable config"
eq "its alias too" "$(CS bgsave_cpulist 1)" "ERR CONFIG SET failed (possibly related to argument 'bgsave_cpulist') - can't set immutable config"
eq "protected" "$(CS dir /tmp)" "ERR CONFIG SET failed (possibly related to argument 'dir') - can't set protected config"
eq "the name before a bad value" "$(CS hz abc appendfilename x)" "ERR CONFIG SET failed (possibly related to argument 'appendfilename') - can't set immutable config"
eq "an unknown name first" "$(CS foo 1 appendfilename x)" "ERR Unknown option or number of arguments for CONFIG SET - 'foo'"
eq "nothing of it applied" "$(CS hz 11 dbfilename a)|$(J redis-cli -p "$P" config get hz)" "ERR CONFIG SET failed (possibly related to argument 'dbfilename') - can't set protected config|hz|10"

echo ""
echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ] || exit 1
