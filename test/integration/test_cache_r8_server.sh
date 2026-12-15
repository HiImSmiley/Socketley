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
# The logged arguments of each entry, newest first, an entry's words joined by ' ' and the entries by '|'.
SLARGS() { redis-cli -p "$P" --json slowlog get "${1:-20}" \
           | python3 -c 'import json,sys; print("|".join(" ".join(e[3]) + " #" + str(e[6]) for e in json.load(sys.stdin)))'; }
eq "slowlog-entry-max-argc refuses 1" "$(R config set slowlog-entry-max-argc 1)" \
   "ERR CONFIG SET failed (possibly related to argument 'slowlog-entry-max-argc') - argument must be between 2 and 2147483647 inclusive"
eq "slowlog-entry-max-string-len refuses 0" "$(R config set slowlog-entry-max-string-len 0)" \
   "ERR CONFIG SET failed (possibly related to argument 'slowlog-entry-max-string-len') - argument must be between 1 and 9223372036854775807 inclusive"
# Each run below logs everything until the threshold is raised again, which reads it after it ran and so logs nothing.
R config set slowlog-entry-max-argc 3 >/dev/null
R config set slowlog-entry-max-string-len 5 >/dev/null
R config resetstat >/dev/null
R slowlog reset >/dev/null
R del slx >/dev/null
R sadd slx a b c d e >/dev/null
R set slk abcdefghij >/dev/null
R config set masterauth hunter2 >/dev/null
R auth nouser wrongpass >/dev/null
R config set slowlog-log-slower-than 10000 >/dev/null
eq "an entry is cut to its argument count and length, a secret redacted before the cut" "$(SLARGS 5)" \
   "auth (reda... (5 more bytes) (reda... (5 more bytes) #3|confi... (1 more bytes) set ... (2 more arguments) #4|set slk abcde... (5 more bytes) #3|sadd slx ... (5 more arguments) #7|del slx #2"
R config set masterauth "" >/dev/null
R config set slowlog-entry-max-argc 32 >/dev/null
R config set slowlog-entry-max-string-len 128 >/dev/null
eq "COMMANDSTATS counts a slow command's entries" \
   "$(redis-cli -p "$P" info commandstats | tr -d '\r' | grep '^cmdstat_sadd:' | grep -o 'slowlog_count=[0-9]*')" "slowlog_count=1"
eq "INFO stats has the slow log's time" \
   "$(redis-cli -p "$P" info stats | tr -d '\r' | grep -cE '^(slowlog_commands_time_ms_max|slowlog_commands_time_ms_sum|eventloop_off_cpu_events):')" "3"
R config set slowlog-log-slower-than 0 >/dev/null
R slowlog reset >/dev/null
R blpop slq 0.3 >/dev/null
(sleep 0.2; redis-cli -p "$P" rpush slq2 v >/dev/null) &
R blpop slq2 2 >/dev/null
wait $!
R config set slowlog-log-slower-than 10000 >/dev/null
R del slq2 >/dev/null
eq "a blocked command is logged when it is served, after what served it" "$(SLARGS 3)" \
   "blpop slq2 2 #3|rpush slq2 v #3|blpop slq 0.3 #3"
R config set slowlog-log-slower-than 100000 >/dev/null
R slowlog reset >/dev/null
R blpop slq 0.3 >/dev/null
eq "the time a command waited blocked is not its duration" "$(SLARGS 4)" ""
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

echo "--- rdb_changes_since_last_save counts what changed, and SAVE and a FLUSHALL under save points reset it ---"
R() { J redis-cli -p "$P" "$@"; }
D() { J redis-cli -p "$P" info persistence | tr '|' '\n' | grep -a '^rdb_changes_since_last_save' | cut -d: -f2 | tr -d '\r'; }
R config set save "" >/dev/null
R del db1 db2 db3 >/dev/null
d0=$(D); R setbit db1 0 0 >/dev/null; R bitfield db2 set i5 0 0 >/dev/null; d1=$(D)
eq "a new key is a change" "$((d1 - d0))" "2"
R setbit db1 0 0 >/dev/null; R bitfield db2 set i5 0 0 >/dev/null; d2=$(D)
eq "a bit set to what it was is not" "$((d2 - d1))" "0"
R setbit db1 90 0 >/dev/null; R bitfield db2 set i5 90 0 >/dev/null; d3=$(D)
eq "a string grown is" "$((d3 - d2))" "2"
R set db3 "" >/dev/null; d4=$(D); R bitfield db3 overflow fail set u1 63 2 >/dev/null
eq "and so is a failed BITFIELD that grew it" "$(( $(D) - d4 ))|$(R strlen db3)" "1|8"
R set db3 x >/dev/null; R flushall >/dev/null
eq "FLUSHALL without save points keeps the count" "$([ "$(D)" -gt 0 ] && echo more)" "more"
R config set save "3600 1 300 100 60 10000" >/dev/null; R set db3 x >/dev/null; R flushall >/dev/null
eq "and with them clears it" "$(D)" "0"
R config set save "" >/dev/null; R set db3 x >/dev/null; R save >/dev/null
eq "SAVE clears it" "$(D)" "0"

echo "--- DEBUG POPULATE, and the parameters Redis keeps for its tests ---"
R flushall >/dev/null
eq "POPULATE makes key:N holding value:N" "$(R debug populate 3)|$(R dbsize)|$(R get key:2)" "OK|3|value:2"
eq "with a prefix and a size, padded with zeros" "$(R debug populate 2 pfx 8)|$(R strlen pfx:1)" "OK|8"
R set key:5 keep >/dev/null
eq "and leaves a key that is there" "$(R debug populate 6)|$(R get key:5)|$(R dbsize)" "OK|keep|8"
eq "a negative count" "$(R debug populate -1)" "ERR value is out of range, must be positive"
eq "a count that is no number" "$(R debug populate abc)" "ERR value is out of range, must be positive"
eq "rdb-key-save-delay" "$(R config set rdb-key-save-delay 100)|$(R config get rdb-key-save-delay)" "OK|rdb-key-save-delay|100"
R config set rdb-key-save-delay 0 >/dev/null
eq "key-load-delay" "$(R config set key-load-delay 10)" "OK"
R config set key-load-delay 0 >/dev/null
eq "lua-enable-deprecated-api is immutable" "$(R config set lua-enable-deprecated-api yes)" \
   "ERR CONFIG SET failed (possibly related to argument 'lua-enable-deprecated-api') - can't set immutable config"
eq "a hidden one answers only by its name" "$(R config get prefetch-batch-max-size)|$(R config get 'prefetch-*' | grep -c prefetch-batch)" \
   "prefetch-batch-max-size|16|0"

echo "--- cjson, cmsgpack and struct, as Redis's scripts carry them ---"
eq "cjson.encode" "$(R eval "local r = cjson.encode({1,2,{a='x/y'}}) return r" 0)" '[1,2,{"a":"x\/y"}]'
eq "an excessively sparse array" "$(R eval "local r = cjson.encode({[1]=1,[30]=3}) return r" 0 | sed 's/ script: .*//')" \
   'ERR user_script:1: Cannot serialise table: excessively sparse array'
eq "an empty array decodes to a table that encodes as an object" "$(R eval "local r = cjson.encode(cjson.decode('[]')) return r" 0)" '{}'
eq "unless decode is asked for the array metatable" \
   "$(R eval "cjson.decode_array_with_array_mt(true) local r = cjson.encode(cjson.decode('{\"item\": []}')) cjson.decode_array_with_array_mt(false) return r" 0)" \
   '{"item":[]}'
eq "which a script cannot write" \
   "$(R eval "cjson.decode_array_with_array_mt(true) local t = cjson.decode('[]') cjson.decode_array_with_array_mt(false) getmetatable(t).__is_cjson_array = 1" 0 | sed 's/ script: .*//')" \
   'ERR user_script:1: Attempt to modify a readonly table'
eq "numbers" "$(R eval "local r = table.concat(cjson.decode('[0.0, -5e3, -1, 0.3e-3, 1023.2, 0e10]'), ' ') return r" 0)" \
   '0 -5000 -1 0.0003 1023.2 0'
eq "a decode error names the token and the character" "$(R eval "local r = cjson.decode('{\"a\":2 x') return r" 0 | sed 's/ script: .*//')" \
   'ERR user_script:1: Expected comma or object end but found invalid token at character 8'
eq "unicode escapes and a surrogate pair" "$(R eval "local r = cjson.decode('\"\\\\u00e9\\\\ud83d\\\\ude00\"') return r" 0)" 'é😀'
eq "the library is read-only" "$(R eval "cjson.encode = function() return 1 end" 0 | sed 's/ script: .*//')" \
   'ERR user_script:1: Attempt to modify a readonly table'
eq "cmsgpack.pack's encodings" \
   "$(R eval "local h = '' local e = cmsgpack.pack(0.1, -1099511627776, 1, 200, -200, 'abc', {1,2}, true) for i = 1, #e do h = h .. string.format('%02x', string.byte(e, i)) end return h" 0)" \
   'cb3fb999999999999ad3ffffff000000000001ccc8d1ff38a3616263920102c3'
eq "unpack_one and unpack_limit give the next offset, -1 at the end" \
   "$(R eval "local e = cmsgpack.pack('a', 'bb', 'ccc') local o, v = cmsgpack.unpack_one(e) local o2, v2 = cmsgpack.unpack_limit(e, 2, o) return {o, v, o2, v2}" 0)" \
   '2|a|-1|bb'
eq "a table holding itself packs to a depth of 16" \
   "$(R eval "local a = {y=5} local b = {x=a} a.x = b local re = cmsgpack.unpack(cmsgpack.pack(a)) return {re.x.x.x.x.x.x.x.x.x.x.x.x.x.x.y, tostring(re.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x.x)}" 0)" \
   '5|nil'
eq "truncated input" "$(R eval "local r = cmsgpack.unpack(string.char(0xcd, 1)) return r" 0 | sed 's/ script: .*//')" \
   'ERR user_script:1: Missing bytes in input.'
eq "struct.pack with byte order and alignment" \
   "$(R eval "local h = '' local e = struct.pack('>i2<i2!4bi4', 1, 2, 3, 4) for i = 1, #e do h = h .. string.format('%02x', string.byte(e, i)) end return h" 0)" \
   '000102000300000004000000'
eq "struct.size" "$(R eval "local r = struct.size('i4!8db') return r" 0)" '17'

echo "--- INFO memory names Redis 8.12.2's fields in its order (the Lua and function figures left out: an exception) ---"
eq "INFO memory fields" "$(redis-cli -p "$P" info memory | tr -d '\r' | grep -a ':' | cut -d: -f1 | paste -sd' ')" \
   "used_memory used_memory_human used_memory_rss used_memory_rss_human used_memory_peak used_memory_peak_human used_memory_peak_time used_memory_peak_perc used_memory_overhead used_memory_startup used_memory_dataset used_memory_dataset_perc allocator_allocated allocator_active allocator_resident allocator_muzzy total_system_memory total_system_memory_human maxmemory maxmemory_human maxmemory_policy allocator_frag_ratio allocator_frag_bytes allocator_rss_ratio allocator_rss_bytes rss_overhead_ratio rss_overhead_bytes mem_fragmentation_ratio mem_fragmentation_bytes mem_not_counted_for_evict mem_replication_backlog mem_total_replication_buffers mem_replica_full_sync_buffer mem_clients_slaves mem_clients_normal mem_clients_normal_shared mem_clients_normal_unshared mem_cluster_slot_migration_output_buffer mem_cluster_slot_migration_input_buffer mem_cluster_slot_migration_input_buffer_peak mem_cluster_links mem_aof_buffer mem_allocator mem_overhead_db_hashtable_rehashing active_defrag_running lazyfree_pending_objects lazyfreed_objects"

echo "--- INFO clients, stats, persistence, replication and threads name Redis 8.12.2's fields in its order ---"
eq "INFO clients fields" "$(redis-cli -p "$P" info clients | tr -d '\r' | grep -a ':' | cut -d: -f1 | paste -sd' ')" \
   "connected_clients cluster_connections maxclients client_recent_max_input_buffer client_recent_max_output_buffer blocked_clients tracking_clients pubsub_clients watching_clients clients_in_timeout_table active_clients total_watched_keys total_blocking_keys total_blocking_keys_on_nokey"
eq "INFO stats fields" "$(redis-cli -p "$P" info stats | tr -d '\r' | grep -a ':' | cut -d: -f1 | paste -sd' ')" \
   "total_connections_received total_commands_processed instantaneous_ops_per_sec total_net_input_bytes total_net_output_bytes total_net_repl_input_bytes total_net_repl_output_bytes instantaneous_input_kbps instantaneous_output_kbps instantaneous_input_repl_kbps instantaneous_output_repl_kbps rejected_connections sync_full sync_partial_ok sync_partial_err expired_subkeys expired_subkeys_active expired_keys expired_keys_active expired_stale_perc expired_time_cap_reached_count expire_cycle_cpu_milliseconds evicted_keys blessed_keys evicted_clients evicted_scripts total_eviction_exceeded_time current_eviction_exceeded_time keyspace_hits keyspace_misses pubsub_channels pubsub_patterns pubsubshard_channels latest_fork_usec total_forks migrate_cached_sockets slave_expires_tracked_keys active_defrag_hits active_defrag_misses active_defrag_key_hits active_defrag_key_misses total_active_defrag_time current_active_defrag_time tracking_total_keys tracking_total_items tracking_total_prefixes unexpected_error_replies total_error_replies dump_payload_sanitizations total_reads_processed total_writes_processed io_threaded_reads_processed io_threaded_writes_processed io_threaded_total_prefetch_batches io_threaded_total_prefetch_entries client_query_buffer_limit_disconnections client_output_buffer_limit_disconnections reply_buffer_shrinks reply_buffer_expands eventloop_cycles eventloop_duration_sum eventloop_duration_cmd_sum instantaneous_eventloop_cycles_per_sec instantaneous_eventloop_duration_usec eventloop_cycles_with_clients_processing total_client_processing_events avg_pipeline_length_sum avg_pipeline_length_cnt avg_pipeline_length slowlog_commands_count slowlog_commands_time_ms_max slowlog_commands_time_ms_sum slow_command_off_cpu_events eventloop_off_cpu_events hash_templates hash_template_keys acl_access_denied_auth acl_access_denied_cmd acl_access_denied_key acl_access_denied_channel acl_access_denied_tls_cert"
eq "INFO persistence fields" "$(redis-cli -p "$P" info persistence | tr -d '\r' | grep -a ':' | cut -d: -f1 | paste -sd' ')" \
   "loading async_loading current_cow_peak current_cow_size current_cow_size_age current_fork_perc current_save_keys_processed current_save_keys_total rdb_changes_since_last_save rdb_bgsave_in_progress rdb_last_save_time rdb_last_bgsave_status rdb_last_bgsave_time_sec rdb_current_bgsave_time_sec rdb_saves rdb_saves_consecutive_failures rdb_last_cow_size rdb_last_load_keys_expired rdb_last_load_keys_loaded aof_enabled aof_rewrite_in_progress aof_rewrite_scheduled aof_last_rewrite_time_sec aof_current_rewrite_time_sec aof_last_bgrewrite_status aof_rewrites aof_rewrites_consecutive_failures aof_last_write_status aof_last_cow_size backup_in_progress module_fork_in_progress module_fork_last_cow_size"
eq "INFO replication fields" "$(redis-cli -p "$P" info replication | tr -d '\r' | grep -a ':' | cut -d: -f1 | paste -sd' ')" \
   "role connected_slaves master_failover_state master_replid master_replid2 master_repl_offset second_repl_offset repl_backlog_active repl_backlog_size repl_backlog_first_byte_offset repl_backlog_histlen"
eq "INFO threads fields" "$(redis-cli -p "$P" info threads | tr -d '\r' | grep -a ':' | cut -d: -f1 | paste -sd' ')" \
   "io_thread_0"
eq "INFO all's sections" "$(redis-cli -p "$P" info all | tr -d '\r' | grep -a '^#' | paste -sd' ')" \
   "# Server # Clients # Memory # Persistence # Threads # Stats # Replication # CPU # Hotkeys # Modules # Commandstats # Errorstats # Latencystats # Cluster # Keyspace # Keysizes # Streams"
eq "INFO modules is the module list and then the Query Engine's sections" "$(redis-cli -p "$P" info modules | tr -d '\r' | grep -a '^#' | paste -sd' ')" \
   "# Modules # search_version # search_indexes # search_runtime_configurations"
eq "INFO everything ends on the Query Engine's sections" "$(redis-cli -p "$P" info everything | tr -d '\r' | grep -a '^#' | tail -4 | paste -sd' ')" \
   "# Streams # search_version # search_indexes # search_runtime_configurations"
eq "a HOTKEYS session shows in INFO hotkeys until it is reset" \
   "$(redis-cli -p "$P" info hotkeys | tr -d '\r' | paste -sd'|'),$(redis-cli -p "$P" hotkeys start metrics 1 cpu >/dev/null; redis-cli -p "$P" info hotkeys | tr -d '\r' | paste -sd'|'),$(redis-cli -p "$P" hotkeys stop >/dev/null; redis-cli -p "$P" info hotkeys | tr -d '\r' | paste -sd'|'),$(redis-cli -p "$P" hotkeys reset >/dev/null; redis-cli -p "$P" info hotkeys | tr -d '\r' | paste -sd'|')" \
   "# Hotkeys,# Hotkeys|hotkeys-tracking-active:1|hotkeys-cmd-cpu-time:0,# Hotkeys|hotkeys-tracking-active:0|hotkeys-cmd-cpu-time:0,# Hotkeys"
stat() { redis-cli -p "$P" info "$1" | tr -d '\r' | grep -a "^$2:" | cut -d: -f2; }
redis-cli -p "$P" config resetstat >/dev/null
printf 'PING\r\nPING\r\nPING\r\nPING\r\n' | redis-cli -p "$P" >/dev/null
eq "the reads and writes clients made are counted, with the four commands one of them pipelined" \
   "$([ "$(stat stats total_reads_processed)" -ge 2 ] && [ "$(stat stats total_writes_processed)" -ge 2 ] && [ "$(stat stats avg_pipeline_length_sum)" -ge 5 ] && echo counted)" "counted"
eq "CLIENT LIST's idle is the time since the client last read, not since it came" \
   "$(python3 - "$P" <<'PY'
import socket, subprocess, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"*3\r\n$6\r\nCLIENT\r\n$7\r\nSETNAME\r\n$5\r\nidler\r\n"); s.recv(64)
time.sleep(2.2)
s.sendall(b"*1\r\n$4\r\nPING\r\n"); s.recv(64)
out = subprocess.run(["redis-cli", "-p", sys.argv[1], "CLIENT", "LIST"], capture_output=True, text=True).stdout
print(" ".join(w for l in out.splitlines() if "name=idler" in l for w in l.split() if w.startswith(("age=", "idle="))))
PY
)" "age=2 idle=0"
eq "CLIENT LIST's tot-mem charges the names a client listens on once, and lets them go with it" \
   "$(python3 - "$P" <<'PY'
import socket, sys
port = int(sys.argv[1]); name = b"x" * 50000
def cmd(*a): return b"*%d\r\n" % len(a) + b"".join(b"$%d\r\n%s\r\n" % (len(x), x) for x in a)
def reply(s, want):
    b = b""
    while len(b) < want: b += s.recv(65536)
    return b
def mem(c):
    c.sendall(cmd(b"CLIENT", b"LIST")); b = c.recv(65536)
    head, _, rest = b.partition(b"\r\n")
    n = int(head[1:])
    while len(rest) < n + 2: rest += c.recv(65536)
    f = dict(w.split("=", 1) for l in rest[:n].decode().splitlines() if "name=listener" in l for w in l.split() if "=" in w)
    return int(f["tot-mem"]) - int(f["qbuf"]) - int(f["qbuf-free"])
c = socket.create_connection(("127.0.0.1", port))
out = []
for sub, unsub in ((b"SUBSCRIBE", b"UNSUBSCRIBE"), (b"PSUBSCRIBE", b"PUNSUBSCRIBE"), (b"SSUBSCRIBE", b"SUNSUBSCRIBE")):
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(cmd(b"CLIENT", b"SETNAME", b"listener")); reply(s, 5)
    m0 = mem(c)
    s.sendall(cmd(sub, name)); reply(s, 50000)
    m1 = mem(c)
    s.sendall(cmd(sub, name)); reply(s, 50000)
    m2 = mem(c)
    s.sendall(cmd(unsub, name)); reply(s, 50000)
    m3 = mem(c)
    out.append("%s %d %d %d" % (sub.decode().lower(), m1 - m0 >= 50000, abs(m2 - m1) <= 5000, abs(m3 - m0) <= 5000))
    s.close()
print("|".join(out))
PY
)" "subscribe 1 1 1|psubscribe 1 1 1|ssubscribe 1 1 1"
eq "INFO search's dialect statistics: each dialect a query was parsed in since the flush, kept past a dropped index" \
   "$(redis-cli -p "$P" flushall >/dev/null; redis-cli -p "$P" ft.create dx schema t text >/dev/null; redis-cli -p "$P" ft.search dx x dialect 3 >/dev/null; redis-cli -p "$P" ft.search dx '@t:(' dialect 2 >/dev/null; redis-cli -p "$P" ft.create dy schema t text >/dev/null; redis-cli -p "$P" ft.dropindex dx >/dev/null; redis-cli -p "$P" info search | tr -d '\r' | grep -a '^search_dialect_' | paste -sd'|'),$(redis-cli -p "$P" flushall >/dev/null; redis-cli -p "$P" ft.create dz schema t text >/dev/null; redis-cli -p "$P" info search | tr -d '\r' | grep -a '^search_dialect_' | paste -sd'|')" \
   "search_dialect_1:0|search_dialect_2:0|search_dialect_3:1|search_dialect_4:0,search_dialect_1:0|search_dialect_2:0|search_dialect_3:0|search_dialect_4:0"

echo "--- a volatile-* policy evicts only keys with a deadline, and refuses the write once none is left (as Redis 8.12.2) ---"
used_now() { redis-cli -p "$P" info memory | tr -d '\r' | grep -a '^used_memory:' | cut -d: -f2; }
evict_case() {
    redis-cli -p "$P" flushall >/dev/null
    redis-cli -p "$P" config set maxmemory 0 maxmemory-policy "$1" >/dev/null
    redis-cli -p "$P" set p1 "$(head -c 1000 /dev/zero | tr '\0' p)" >/dev/null
    redis-cli -p "$P" set v1 x ex 100 >/dev/null
    redis-cli -p "$P" set v2 x ex 50 >/dev/null
    redis-cli -p "$P" config set maxmemory $(( $(used_now) + 200 )) >/dev/null
    local w; w=$(redis-cli -p "$P" set big "$(head -c 3000 /dev/zero | tr '\0' b)" 2>&1)
    echo "$w|$(redis-cli -p "$P" exists p1)|$(redis-cli -p "$P" exists v1 v2)|$(redis-cli -p "$P" exists big)"
    redis-cli -p "$P" config set maxmemory 0 maxmemory-policy noeviction >/dev/null
}
eq "volatile-ttl keeps the key without a deadline" "$(evict_case volatile-ttl)" \
   "OOM command not allowed when used memory > 'maxmemory'.|1|0|0"
eq "volatile-random the same" "$(evict_case volatile-random)" "OOM command not allowed when used memory > 'maxmemory'.|1|0|0"
eq "volatile-lru the same" "$(evict_case volatile-lru)" "OOM command not allowed when used memory > 'maxmemory'.|1|0|0"
eq "allkeys-lru takes every key, and still has no room" "$(evict_case allkeys-lru)" \
   "OOM command not allowed when used memory > 'maxmemory'.|0|0|0"

echo ""
echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ] || exit 1
