#!/usr/bin/env bash
# Integration test: CLIENT, AUTH, HELLO, ACL, FUNCTION, FCALL, EVAL_RO, SCRIPT and HOTKEYS as Redis 8.12 answers them.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   THE ANSWERS THEMSELVES.  Every expected answer below was taken from a
#   Redis 8.12.2, command by command: the error texts word for word, the
#   rules ACL LIST writes back, the fields of CLIENT INFO.
#
#   WHAT A COMMAND MAY NOT DO.  A user without a command, a key or a channel
#   is refused with NOPERM and the refusal is logged; a connection that has not
#   authenticated while the default user wants a password is refused with
#   NOAUTH; a read-only script that writes is refused; a paused write waits.
#
#   WHAT OUTLIVES THE PROCESS.  A library is written beside the dump and read
#   back after a restart, and replayed by a follower.
#
#   AND THE SHARDS.  Users, libraries and a pause reach every shard of a
#   cache of four, so a connection on any of them sees the same.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

echo "=== Integration: CLIENT, ACL, FUNCTION, HOTKEYS as Redis 8 answers them ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  SKIP: redis-cli required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); [ -n "${1:-}" ] && echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "expected to contain '$3'" "got      '$2'" ;; esac; }

P=$((SL_PORT_BASE+62))
PS=$((SL_PORT_BASE+63))
PL=$((SL_PORT_BASE+68))
PF=$((SL_PORT_BASE+69))
WORK=$(mktemp -d)
wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }
if [ -z "${R8_REFERENCE:-}" ]; then
    daemon_isolate cacher8corec
    trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
    daemon_start "$BIN"
    "$BIN" create cache rc_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
    "$BIN" create cache rc_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
    wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
    wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"
else
    trap 'rm -rf "$WORK"' EXIT
fi

CUR=$P
rc()  { redis-cli -p "$CUR" "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }

# Commands on one connection, as RESP, the replies with CRLF shown as " | ": what redis-cli cannot do (a reply that
# never comes, a client that stays connected while another acts on it).
RAW=$WORK/raw.py
cat > "$RAW" <<'PY'
import json, socket, sys, time
port, script = int(sys.argv[1]), json.loads(sys.argv[2])
socks = {}
out = []
def conn(n):
    if n not in socks: socks[n] = socket.create_connection(("127.0.0.1", port), timeout=5)
    return socks[n]
def send(n, args):
    s = conn(n)
    s.sendall(("*%d\r\n" % len(args) + "".join("$%d\r\n%s\r\n" % (len(a.encode()), a) for a in args)).encode())
def read(n, wait):
    s = conn(n); s.settimeout(wait); b = b""
    try:
        while True:
            c = s.recv(65536)
            if not c: break
            b += c
            s.settimeout(0.5)
    except socket.timeout: pass
    return b.decode("latin1").replace("\r\n", " | ").replace("\n", " ").strip()
for step in script:
    op = step[0]
    if op == "send": send(step[1], step[2:])
    elif op == "read": out.append(read(step[1], float(step[2])))
    elif op == "sleep": time.sleep(float(step[1]))
print("\n".join(out))
PY
raw() { python3 "$RAW" "$CUR" "$1" 2>&1; }

golden() {
    echo "--- CLIENT ---"
    eq 'PING hello redis' "$(rc PING hello redis)" "ERR wrong number of arguments for 'ping' command"
    eq 'CLIENT' "$(rc CLIENT)" "ERR wrong number of arguments for 'client' command"
    eq 'CLIENT FOO' "$(rc CLIENT FOO)" "ERR unknown subcommand 'FOO'. Try CLIENT HELP."
    eq 'CLIENT LIST TYPE bogus' "$(rc CLIENT LIST TYPE bogus)" "ERR Unknown client type 'bogus'"
    eq 'CLIENT LIST ID abc' "$(rc CLIENT LIST ID abc)" "ERR Invalid client ID"
    eq 'CLIENT KILL id 0' "$(rc CLIENT KILL id 0)" "ERR client-id should be greater than 0"
    eq 'CLIENT KILL MAXAGE 0' "$(rc CLIENT KILL MAXAGE 0)" "ERR maxage should be greater than 0"
    eq 'CLIENT KILL USER nosuchuser' "$(rc CLIENT KILL USER nosuchuser)" "ERR No such user 'nosuchuser'"
    eq 'CLIENT KILL 1.2.3.4:5678' "$(rc CLIENT KILL 1.2.3.4:5678)" "ERR No such client"
    eq 'CLIENT PAUSE 10 bogus' "$(rc CLIENT PAUSE 10 bogus)" "ERR CLIENT PAUSE mode must be WRITE or ALL"
    eq 'CLIENT PAUSE -1' "$(rc CLIENT PAUSE -1)" "ERR timeout is negative"
    eq 'CLIENT UNBLOCK 99999 bogus' "$(rc CLIENT UNBLOCK 99999 bogus)" "ERR CLIENT UNBLOCK reason should be TIMEOUT or ERROR"
    eq 'CLIENT SETINFO badopt x' "$(rc CLIENT SETINFO badopt x)" "ERR Unrecognized option 'badopt'"
    eq 'CLIENT SETINFO lib-ver "1 2"' "$(rc CLIENT SETINFO lib-ver '1 2')" "ERR lib-ver cannot contain spaces, newlines or special characters."
    eq 'CLIENT NO-EVICT maybe' "$(rc CLIENT NO-EVICT maybe)" "ERR syntax error"
    eq 'CLIENT REPLY maybe' "$(rc CLIENT REPLY maybe)" "ERR syntax error"
    eq 'CLIENT LIST TYPE master' "$(rc CLIENT LIST TYPE master)" ""
    # The fields Redis 8.12 lists, in its order, for a connection that named its library and switched NO-EVICT on.
    INFO=$(raw '[["send",1,"CLIENT","SETINFO","LIB-NAME","redis-py"],["send",1,"CLIENT","SETINFO","LIB-VER","5.0.1"],["send",1,"CLIENT","NO-EVICT","on"],["send",1,"CLIENT","SETNAME","me"],["read",1,1],["send",1,"CLIENT","INFO"],["read",1,1]]' | tail -1)
    has "CLIENT INFO names the library" "$INFO" "lib-name=redis-py lib-ver=5.0.1 io-thread=0 tot-net-in="
    has "and the flags and name" "$INFO" "name=me age="
    has "and NO-EVICT as e" "$INFO" "flags=e db=0 sub=0 psub=0 ssub=0 multi=-1 watch=0 qbuf="
    has "and the command it runs" "$INFO" "events=r cmd=client|info user=default redir=-1 resp=2"
    has "and every counter" "$INFO" "tot-cmds=4 read-events="
    # One connection ends another's BLPOP as a timeout and then as an error, and kills it by its id: on a cache of
    # shards, where BLPOP is refused, the kill alone, which goes to the shard the id names.
    PAIR=$(python3 - "$CUR" "$SHARDED" <<'PY'
import socket, sys, time
p, sharded = int(sys.argv[1]), sys.argv[2] == "1"
def cmd(s, *x): s.sendall(("*%d\r\n" % len(x) + "".join("$%d\r\n%s\r\n" % (len(i), i) for i in x)).encode())
def rd(s): s.settimeout(2); time.sleep(0.2); return s.recv(65536).decode().replace("\r\n", " | ").strip()
a = socket.create_connection(("127.0.0.1", p)); b = socket.create_connection(("127.0.0.1", p))
cmd(a, "CLIENT", "ID"); aid = rd(a)[1:].split()[0]
out = []
if not sharded:
    cmd(a, "BLPOP", "nolist", "0"); time.sleep(0.2)
    cmd(b, "CLIENT", "LIST", "ID", aid); out.append("listed b" if "flags=b" in rd(b) else "not listed b")
    cmd(b, "CLIENT", "UNBLOCK", aid); out += [rd(b), rd(a)]
    cmd(a, "BLPOP", "nolist", "0"); time.sleep(0.2)
    cmd(b, "CLIENT", "UNBLOCK", aid, "ERROR"); out += [rd(b), rd(a)]
    cmd(b, "CLIENT", "UNBLOCK", aid); out.append(rd(b))
cmd(b, "CLIENT", "KILL", "ID", aid); out.append(rd(b))
cmd(b, "CLIENT", "KILL", "ID", aid); out.append(rd(b))
print(" / ".join(out))
PY
)
    if [ "$SHARDED" = 1 ]; then
        eq "CLIENT KILL ID reaches the shard holding the client" "$PAIR" ":1 | / :0 |"
    else
        eq "CLIENT UNBLOCK ends a BLPOP as a timeout, then as an error; CLIENT KILL ID ends the connection" "$PAIR" \
           "listed b / :1 | / *-1 | / :1 | / -UNBLOCKED client unblocked via CLIENT UNBLOCK | / :0 | / :1 | / :0 |"
    fi
    # CLIENT REPLY OFF answers nothing until ON; SKIP drops the next command's reply alone.
    RP=$(raw '[["send",7,"CLIENT","REPLY","OFF"],["send",7,"SET","rk","1"],["send",7,"GET","rk"],["send",7,"CLIENT","REPLY","ON"],["send",7,"CLIENT","REPLY","SKIP"],["send",7,"GET","rk"],["send",7,"ECHO","shown"],["send",7,"GET","rk"],["read",7,1]]')
    eq "CLIENT REPLY OFF and SKIP leave out what they should" "$RP" "+OK | \$5 | shown | \$1 | 1 |"
    # CLIENT PAUSE WRITE holds a write until UNPAUSE and lets a read through.
    PA=$(raw '[["send",8,"CLIENT","PAUSE","3000","WRITE"],["read",8,1],["send",9,"SET","pk","held"],["send",10,"GET","pk"],["read",10,1],["read",9,0.3],["send",8,"CLIENT","UNPAUSE"],["read",8,1],["read",9,1],["send",10,"GET","pk"],["read",10,1]]')
    eq "CLIENT PAUSE WRITE holds the write, not the read, until UNPAUSE" "$(echo "$PA" | tr '\n' '/')" "+OK |/\$-1 |//+OK |/+OK |/\$4 | held |/"

    echo "--- ACL and AUTH ---"
    rc ACL DELUSER u1 u2 >/dev/null
    eq 'ACL SETUSER u1 on >pw1 ~k* %R~r* &ch* +get +@hash -hdel +config|get +select|0 (~s* +set)' \
       "$(rc ACL SETUSER u1 on '>pw1' '~k*' '%R~r*' '&ch*' +get +@hash -hdel '+config|get' '+select|0' +eval +publish '+acl|whoami' '(~s* +set)')" OK
    eq 'ACL LIST' "$(rc ACL LIST)" "user default on nopass sanitize-payload ~* &* +@all user u1 on sanitize-payload #c592df4a86933b92addc9842402ddf198c638ea9be58916ee6e3734e1e3152f8 ~k* %R~r* resetchannels &ch* -@all +get +@hash -hdel +config|get +select|0 +eval +publish +acl|whoami (~s* resetchannels -@all +set)"
    eq 'ACL DRYRUN u1 get x1' "$(rc ACL DRYRUN u1 get x1)" "User u1 has no permissions to access the 'x1' key"
    eq 'ACL DRYRUN u1 hdel k1 f' "$(rc ACL DRYRUN u1 hdel k1 f)" "User u1 has no permissions to run the 'hdel' command"
    eq 'ACL DRYRUN u1 set s1 v' "$(rc ACL DRYRUN u1 set s1 v)" OK
    eq 'ACL SETUSER u1 +get|x' "$(rc ACL SETUSER u1 '+get|x')" OK
    eq 'ACL SETUSER u1 +client|list|x' "$(rc ACL SETUSER u1 '+client|list|x')" "ERR Error in ACL SETUSER modifier '+client|list|x': Allowing first-arg of a subcommand is not supported"
    eq 'ACL SETUSER u1 allkeys ~foo' "$(rc ACL SETUSER u1 allkeys '~foo')" "ERR Error in ACL SETUSER modifier '~foo': Adding a pattern after the * pattern (or the 'allkeys' flag) is not valid and does not have any effect. Try 'resetkeys' to start with an empty list of patterns"
    eq 'ACL SETUSER u1 (~a +get' "$(rc ACL SETUSER u1 '(~a' +get)" "ERR Unmatched parenthesis in acl selector starting at '(~a'."
    eq 'ACL DELUSER default' "$(rc ACL DELUSER default)" "ERR The 'default' user cannot be removed"
    eq 'ACL GENPASS 4097' "$(rc ACL GENPASS 4097)" "ERR ACL GENPASS argument must be the number of bits for the output password, a positive number up to 4096"
    eq 'ACL GENPASS 5 is two hex digits' "$(rc ACL GENPASS 5 | tr -d '0-9a-f')" ""
    # As u1: what it may and may not run, and what the log keeps of the refusals; the failed AUTH is sent on its own,
    # since Redis 8.12 sends no reply to one that arrives behind other commands in the same read.
    AS=$(raw '[["send",11,"AUTH","u1","pw1"],["send",11,"ACL","WHOAMI"],["send",11,"GET","k1"],["send",11,"GET","x1"],["send",11,"SET","s1","v"],["send",11,"HDEL","k1","f"],["send",11,"PUBLISH","other","m"],["send",11,"PUBLISH","ch1","m"],["read",11,1],["send",11,"AUTH","u1","nope"],["read",11,1]]' | tr '\n' '/')
    eq "u1 runs what it may and is refused the rest" "$AS" "+OK | \$2 | u1 | \$-1 | -NOPERM No permissions to access a key | +OK | -NOPERM User u1 has no permissions to run the 'hdel' command | -NOPERM No permissions to access a channel | :0 |/-WRONGPASS invalid username-password pair or user is disabled. |/"
    LOG=$(rc ACL LOG)
    has "ACL LOG keeps the refused key" "$LOG" "count 1 reason key context toplevel object x1 username u1 age-seconds"
    has "and the failed AUTH" "$LOG" "reason auth context toplevel object AUTH username u1"
    eq 'ACL LOG RESET' "$(rc ACL LOG RESET)" OK
    # A script runs as its caller: u1's EVAL cannot reach a key u1 may not.
    SC=$(raw '[["send",12,"AUTH","u1","pw1"],["send",12,"EVAL","return redis.call(\"get\",\"x1\")","0"],["read",12,1]]')
    has "a script's call is checked as its caller's" "$SC" "No permissions to access a key"
    # A password on the default user: a new connection is NOAUTH until it authenticates; HELLO AUTH does it too.
    rc ACL SETUSER default '>secret' >/dev/null
    NA=$(raw '[["send",13,"GET","k"],["send",13,"PING","a","b"],["send",13,"AUTH","secret"],["send",13,"GET","k"],["send",14,"HELLO","2","AUTH","default","wrong"],["send",14,"HELLO","2","AUTH","default","secret","SETNAME","n1"],["send",14,"CLIENT","GETNAME"],["read",13,1],["read",14,1]]')
    eq "the default user's password: NOAUTH, then AUTH" "$(echo "$NA" | head -1)" "-NOAUTH Authentication required. | -NOAUTH Authentication required. | +OK | \$-1 |"
    has "and HELLO AUTH refuses a wrong password" "$(echo "$NA" | tail -1)" "-WRONGPASS invalid username-password pair or user is disabled. | *14 |"
    has "and takes the right one" "$(echo "$NA" | tail -1)" "\$2 | n1 |"
    raw '[["send",15,"AUTH","secret"],["send",15,"ACL","SETUSER","default","nopass"],["read",15,1]]' >/dev/null
    eq "the default user is open again" "$(rc PING)" PONG
    rc ACL DELUSER u1 >/dev/null

    echo "--- FUNCTION, FCALL, EVAL_RO ---"
    rc FUNCTION FLUSH >/dev/null
    eq 'FUNCTION LOAD lib1' "$(redis-cli -p "$CUR" FUNCTION LOAD "$(printf '#!lua name=lib1\nredis.register_function("f1", function(keys, args) return redis.call("set", keys[1], args[1]) end)\nredis.register_function{function_name="f2", callback=function(keys) return redis.call("get", keys[1]) end, flags={"no-writes"}, description="reads"}')")" lib1
    eq 'FUNCTION LOAD lib1 again' "$(redis-cli -p "$CUR" FUNCTION LOAD "$(printf '#!lua name=lib1\nredis.register_function("f9", function() return 1 end)')")" "ERR Library 'lib1' already exists"
    eq 'FUNCTION LOAD with F1 taken' "$(redis-cli -p "$CUR" FUNCTION LOAD "$(printf '#!lua name=lib2\nredis.register_function("F1", function() return 1 end)')")" "ERR Function F1 already exists"
    eq 'FUNCTION LOAD math at load' "$(redis-cli -p "$CUR" FUNCTION LOAD "$(printf '#!lua name=x\nreturn math.random()')")" "ERR Error registering functions: ERR user_function:2: Script attempted to access nonexistent global variable 'math'"
    eq 'FUNCTION LOAD no name' "$(redis-cli -p "$CUR" FUNCTION LOAD "$(printf '#!lua\nredis.register_function("f9", function() return 1 end)')")" "ERR Library name was not given"
    eq 'FUNCTION LOAD no functions' "$(redis-cli -p "$CUR" FUNCTION LOAD "$(printf '#!lua name=x\nreturn 1')")" "ERR No functions registered"
    eq 'FCALL f1 1 {f}k v' "$(rc FCALL f1 1 '{f}k' v)" OK
    eq 'FCALL F2 1 {f}k' "$(rc FCALL F2 1 '{f}k')" v
    eq 'FCALL_RO f2 1 {f}k' "$(rc FCALL_RO f2 1 '{f}k')" v
    eq 'FCALL_RO f1 1 {f}k v' "$(rc FCALL_RO f1 1 '{f}k' v)" "ERR Can not execute a script with write flag using *_ro command."
    eq 'FCALL f1 bad' "$(rc FCALL f1 bad)" "ERR Bad number of keys provided"
    eq 'FCALL nosuch 0' "$(rc FCALL nosuch 0)" "ERR Function not found"
    eq 'FUNCTION LIST LIBRARYNAME lib1' "$(rc FUNCTION LIST LIBRARYNAME lib1 | tr ' ' '\n' | grep -v '^$' | sort | tr '\n' ' ' | sed 's/ *$//')" "LUA description description engine f1 f2 flags flags functions lib1 library_name name name no-writes reads"
    eq 'FUNCTION STATS' "$(rc FUNCTION STATS)" "running_script  engines LUA libraries_count 1 functions_count 2"
    eq 'FUNCTION RESTORE bad_payload' "$(rc FUNCTION RESTORE bad_payload)" "ERR DUMP payload version or checksum are wrong"
    eq 'FUNCTION KILL' "$(rc FUNCTION KILL)" "NOTBUSY No scripts in execution right now."
    eq 'EVAL_RO a write' "$(rc EVAL_RO "return redis.call('set','{f}k','v')" 0)" "ERR Write commands are not allowed from read-only scripts. script: 766234c97d1c8142ab1234f437abef801cd5e5dc, on @user_script:1."
    eq 'EVAL no-writes shebang' "$(redis-cli -p "$CUR" EVAL "$(printf '#!lua flags=no-writes\nreturn redis.call("get",KEYS[1])')" 1 '{f}k')" v
    eq 'EVAL bad shebang flag' "$(redis-cli -p "$CUR" EVAL "$(printf '#!lua flags=bogus\nreturn 1')" 0)" "ERR Unexpected flag in script shebang: bogus"
    eq 'a script call of 1100 arguments' "$(rc EVAL "local t = {'del'} for i = 1, 1100 do t[#t+1] = '{f}k' .. i end return redis.call(unpack(t))" 0)" 0
    # DUMP and RESTORE: FLUSH, APPEND refused while the library is there, REPLACE.
    python3 - "$CUR" > "$WORK/fdump.txt" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
buf = b""
def cmd(*parts):
    global buf
    s.sendall(b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n%s\r\n" % (len(p), p) for p in parts))
    while b"\r\n" not in buf: buf += s.recv(65536)
    line, _, buf = buf.partition(b"\r\n")
    if line[:1] != b"$": return line
    n = int(line[1:])
    while len(buf) < n + 2: buf += s.recv(65536)
    v, buf = buf[:n], buf[n + 2:]
    return v
d = cmd(b"FUNCTION", b"DUMP")
print(cmd(b"FUNCTION", b"RESTORE", d).decode())
print(cmd(b"FUNCTION", b"FLUSH").decode())
print(cmd(b"FUNCTION", b"RESTORE", d).decode())
print(cmd(b"FUNCTION", b"RESTORE", d, b"REPLACE").decode())
PY
    eq "FUNCTION DUMP and RESTORE" "$(tr '\n' ' ' < "$WORK/fdump.txt" | sed 's/ *$//')" "-ERR Library lib1 already exists +OK +OK +OK"
    eq 'and the functions run after' "$(rc FCALL f2 1 '{f}k')" v

    echo "--- HOTKEYS ---"
    eq 'HOTKEYS START' "$(rc HOTKEYS START)" "ERR METRICS parameter is required"
    eq 'HOTKEYS START METRICS 2 CPU' "$(rc HOTKEYS START METRICS 2 CPU)" "ERR METRICS count does not match number of metric types provided"
    eq 'HOTKEYS START METRICS 1 NET' "$(rc HOTKEYS START METRICS 1 NET)" OK
    rc SET hk1 v >/dev/null; rc GET hk1 >/dev/null
    eq 'HOTKEYS STOP' "$(rc HOTKEYS STOP)" OK
    # A cache of shards answers HOTKEYS GET with the keys of the shard the connection is on.
    if [ "$SHARDED" = 1 ]; then has "HOTKEYS GET answers" "$(rc HOTKEYS GET)" "tracking-active 0"
    else has "HOTKEYS GET names the key" "$(rc HOTKEYS GET)" "by-net-bytes hk1"; fi
    eq 'HOTKEYS RESET' "$(rc HOTKEYS RESET)" OK
    eq 'HOTKEYS GET after RESET' "$(rc HOTKEYS GET)" ""
}

# R8_REFERENCE=<port>: the golden answers alone, asked of a Redis 8.12 there, to check them.
if [ -n "${R8_REFERENCE:-}" ]; then
    CUR=$R8_REFERENCE
    SHARDED=0
    redis-cli -p "$CUR" FLUSHALL >/dev/null 2>&1
    redis-cli -p "$CUR" FUNCTION FLUSH >/dev/null 2>&1
    golden
    echo ""
    echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
    [ "$FAIL" -eq 0 ] && exit 0 || exit 1
fi

echo "=== one shard ==="
SHARDED=0
redis-cli -p "$P" FLUSHALL >/dev/null 2>&1
golden

echo "=== four shards ==="
CUR=$PS
SHARDED=1
redis-cli -p "$PS" FLUSHALL >/dev/null 2>&1
golden
# A library and a user loaded through one connection are every shard's: keys of every shard run the function, and a
# connection that lands on any shard authenticates.
redis-cli -p "$PS" FUNCTION LOAD "$(printf '#!lua name=libs\nredis.register_function("put", function(keys, args) return redis.call("set", keys[1], args[1]) end)')" >/dev/null
ALL=""
for k in a b c d e f g h i j; do ALL="$ALL$(rc FCALL put 1 "k$k" "$k")"; done
eq "a library loaded once runs on every shard" "$ALL" "OKOKOKOKOKOKOKOKOKOK"
rc ACL SETUSER s1 on '>spw' '~*' '+@all' >/dev/null
AU=""
for i in 1 2 3 4 5 6 7 8; do AU="$AU$(redis-cli -p "$PS" --user s1 --pass spw --no-auth-warning ACL WHOAMI 2>&1)"; done
eq "a user made once authenticates on every shard" "$AU" "s1s1s1s1s1s1s1s1"
rc ACL DELUSER s1 >/dev/null

echo "=== a follower replays the leader's libraries ==="
"$BIN" create cache rc_l -p "$PL" -s >/dev/null 2>&1
wait_up "$PL" || bad "the leader comes up" "nothing on $PL"
"$BIN" create cache rc_f -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the follower comes up" "nothing on $PF"
CUR=$PL
redis-cli -p "$PL" FUNCTION LOAD "$(printf '#!lua name=rep\nredis.register_function{function_name="rget", callback=function(keys) return redis.call("get", keys[1]) end, flags={"no-writes"}}')" >/dev/null
rc SET rk val >/dev/null
CUR=$PF
GOT=""
for _ in $(seq 1 50); do GOT=$(rc FCALL_RO rget 1 rk); [ "$GOT" = "val" ] && break; sleep 0.2; done
eq "the follower runs the leader's function" "$GOT" "val"
case "$(rc FUNCTION FLUSH)" in READONLY*) ok "a follower refuses FUNCTION FLUSH" ;;
    *) bad "readonly" "expected READONLY" "got: $(rc FUNCTION FLUSH)" ;; esac

echo "=== a restart reads the libraries back ==="
CUR=$P
redis-cli -p "$P" FUNCTION LOAD REPLACE "$(printf '#!lua name=keep\nredis.register_function("kept", function() return "still here" end)')" >/dev/null
CUR=$PS
redis-cli -p "$PS" FUNCTION LOAD REPLACE "$(printf '#!lua name=keep\nredis.register_function("kept", function() return "still here" end)')" >/dev/null
"$BIN" stop rc_c >/dev/null 2>&1; "$BIN" stop rc_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rc_c >/dev/null 2>&1; "$BIN" start rc_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing on $PS"
CUR=$P
eq "a library survives a restart" "$(rc FCALL kept 0)" "still here"
eq "with the others loaded before it" "$(rc FCALL_RO f2 1 '{f}k')" "v"
CUR=$PS
KS=""
for k in a b c d e f g h; do KS="$KS$(rc FCALL kept 1 "z$k")|"; done
eq "a sharded cache's library survives on every shard" "$KS" "still here|still here|still here|still here|still here|still here|still here|still here|"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
