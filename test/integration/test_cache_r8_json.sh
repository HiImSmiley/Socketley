#!/usr/bin/env bash
# Integration test: the JSON type (JSON.*) as Redis 8.12's RedisJSON answers it.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   THE TWO PATH LANGUAGES.  A legacy path (".a.b") answers one value or an
#   error, a JSONPath ("$..a") a list that may be empty; the same command
#   answers both ways, so each is asked here, with filters, slices, recursive
#   descent, functions and arithmetic.
#
#   THE ANSWERS THEMSELVES.  Every expected answer below was taken from a
#   Redis 8.12.2 with its JSON module, command by command: the numbers as
#   serde_json writes them, the error texts word for word, the RESP3 forms.
#
#   WHAT OUTLIVES THE PROCESS.  A document is written to the dump and read
#   back after a restart, moved by DUMP/RESTORE, and replayed by a follower.
#
#   AND THE SHARDS.  The same answers on a cache of four shards, the keys of
#   a multi-key command on one shard by a hash tag, and a RESP3 client that
#   keeps RESP3 after the shards hand its connection to the one its keys keep to.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

echo "=== Integration: JSON.* as Redis 8 answers it ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  SKIP: redis-cli required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); [ -n "${1:-}" ] && echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }

P=$((SL_PORT_BASE+50))
PS=$((SL_PORT_BASE+51))
PL=$((SL_PORT_BASE+56))
PF=$((SL_PORT_BASE+57))
WORK=$(mktemp -d)
daemon_isolate cacher8json
trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
daemon_start "$BIN"

wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }

"$BIN" create cache rj_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
"$BIN" create cache rj_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"

CUR=$P
rc()  { redis-cli -p "$CUR" "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }
rc3() { redis-cli -p "$CUR" -3 "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }

# The reference's answers, asked again of whichever cache CUR names.
golden() {
    echo "--- documents and the two path languages ---"
    eq 'JSON.SET doc $ {store:{book:[{title:A,price:8.95,tags:[x]},{title:B...' "$(rc JSON.SET doc '$' '{"store":{"book":[{"title":"A","price":8.95,"tags":["x"]},{"title":"B","price":12.99},{"title":"C","price":22.5,"isbn":"0-1"}],"bike":{"color":"red","price":19.95}},"n":10,"ok":true,"nil":null}')" OK
    eq 'TYPE doc' "$(rc TYPE doc)" ReJSON-RL
    eq 'OBJECT ENCODING doc' "$(rc OBJECT ENCODING doc)" raw
    eq 'JSON.GET doc .n' "$(rc JSON.GET doc .n)" 10
    eq 'JSON.GET doc $.n' "$(rc JSON.GET doc '$.n')" '[10]'
    eq 'JSON.GET doc store.bike.color' "$(rc JSON.GET doc store.bike.color)" '"red"'
    eq 'JSON.GET doc $..price' "$(rc JSON.GET doc '$..price')" '[8.95,12.99,22.5,19.95]'
    eq 'JSON.GET doc $.store.book[?(@.price<20)].title' "$(rc JSON.GET doc '$.store.book[?(@.price<20)].title')" '["A","B"]'
    eq 'JSON.GET doc $.store.book[?(@.isbn)].title' "$(rc JSON.GET doc '$.store.book[?(@.isbn)].title')" '["C"]'
    eq 'JSON.GET doc $.store.book[?(@.title=~^[AB]$)].price' "$(rc JSON.GET doc '$.store.book[?(@.title=~"^[AB]$")].price')" '[8.95,12.99]'
    eq 'JSON.GET doc $.store.book[-1:]' "$(rc JSON.GET doc '$.store.book[-1:]')" '[{"title":"C","price":22.5,"isbn":"0-1"}]'
    eq 'JSON.GET doc $.store.book[0,2].title' "$(rc JSON.GET doc '$.store.book[0,2].title')" '["A","C"]'
    eq 'JSON.GET doc $.store.book[::2].title' "$(rc JSON.GET doc '$.store.book[::2].title')" '["A","C"]'
    eq 'JSON.GET doc $[store][bike]' "$(rc JSON.GET doc '$['"'"'store'"'"']['"'"'bike'"'"']')" '[{"color":"red","price":19.95}]'
    eq 'JSON.GET doc $.store.book.length()' "$(rc JSON.GET doc '$.store.book.length()')" '[3]'
    eq 'JSON.GET doc $.store.book[*].price.sum()' "$(rc JSON.GET doc '$.store.book[*].price.sum()')" '[44.44]'
    eq 'JSON.GET doc $.n * 2 + 1' "$(rc JSON.GET doc '$.n * 2 + 1')" '[21]'
    eq 'JSON.GET doc $.store.bike~' "$(rc JSON.GET doc '$.store.bike~')" '["color","price"]'
    eq 'JSON.GET doc .zz' "$(rc JSON.GET doc .zz)" 'ERR Path does not exist'
    eq 'JSON.GET doc $.zz' "$(rc JSON.GET doc '$.zz')" '[]'
    eq 'JSON.GET doc $.store.book[?(@.price<)]' "$(rc JSON.GET doc '$.store.book[?(@.price<)]')" 'Error occurred at position 23, Error at position 23: expected one of the following: arith_factor'
    eq 'JSON.GET doc INDENT    NEWLINE | SPACE   $.store.bike' "$(rc JSON.GET doc INDENT '  ' NEWLINE '|' SPACE ' ' '$.store.bike')" '[|  {|    "color": "red",|    "price": 19.95|  }|]'
    eq 'JSON.TYPE doc $..*' "$(rc JSON.TYPE doc '$..*')" 'object integer boolean null array object object object object string number array string string number string number string string number'
    eq 'JSON.TYPE doc .n' "$(rc JSON.TYPE doc .n)" integer
    eq 'JSON.RESP doc .store.bike' "$(rc JSON.RESP doc .store.bike)" '{ color red price 19.95'
    eq 'JSON.OBJKEYS doc $.store.bike' "$(rc JSON.OBJKEYS doc '$.store.bike')" 'color price'
    eq 'JSON.OBJLEN doc .store' "$(rc JSON.OBJLEN doc .store)" 2
    eq 'JSON.STRLEN doc $..title' "$(rc JSON.STRLEN doc '$..title')" '1 1 1'
    eq 'JSON.ARRLEN doc .store.book' "$(rc JSON.ARRLEN doc .store.book)" 3
    eq 'JSON.DEBUG MEMORY doc' "$(rc JSON.DEBUG MEMORY doc)" 424
    eq 'JSON.DEBUG MEMORY doc $.store.book[*]' "$(rc JSON.DEBUG MEMORY doc '$.store.book[*]')" '112 56 72'
    eq 'JSON.GET doc $.store.book[?(@.price > $.n)].title' "$(rc JSON.GET doc '$.store.book[?(@.price > $.n)].title')" '["B","C"]'
    echo "--- edits ---"
    eq 'JSON.SET e $ {a:[1,2,3],s:ab,n:1,f:1.5,t:false,o:{x:1,y:2}}' "$(rc JSON.SET e '$' '{"a":[1,2,3],"s":"ab","n":1,"f":1.5,"t":false,"o":{"x":1,"y":2}}')" OK
    eq 'JSON.ARRAPPEND e $.a 4 five' "$(rc JSON.ARRAPPEND e '$.a' 4 '"five"')" 5
    eq 'JSON.ARRINSERT e .a 0 0' "$(rc JSON.ARRINSERT e .a 0 0)" 6
    eq 'JSON.ARRINDEX e $.a five' "$(rc JSON.ARRINDEX e '$.a' '"five"')" 5
    eq 'JSON.ARRPOP e $.a' "$(rc JSON.ARRPOP e '$.a')" '"five"'
    eq 'JSON.ARRPOP e .a 0' "$(rc JSON.ARRPOP e .a 0)" 0
    eq 'JSON.ARRTRIM e $.a 1 -1' "$(rc JSON.ARRTRIM e '$.a' 1 -1)" 3
    eq 'JSON.GET e $.a' "$(rc JSON.GET e '$.a')" '[[2,3,4]]'
    eq 'JSON.STRAPPEND e $.s cd' "$(rc JSON.STRAPPEND e '$.s' '"cd"')" 4
    eq 'JSON.STRLEN e .s' "$(rc JSON.STRLEN e .s)" 4
    eq 'JSON.NUMINCRBY e $.n 41' "$(rc JSON.NUMINCRBY e '$.n' 41)" '[42]'
    eq 'JSON.NUMINCRBY e .f 0.25' "$(rc JSON.NUMINCRBY e .f 0.25)" 1.75
    eq 'JSON.NUMMULTBY e $.f 2' "$(rc JSON.NUMMULTBY e '$.f' 2)" '[3.5]'
    eq 'JSON.NUMPOWBY e $.n 2' "$(rc JSON.NUMPOWBY e '$.n' 2)" '[1764]'
    eq 'JSON.NUMINCRBY e $.n 9223372036854775807' "$(rc JSON.NUMINCRBY e '$.n' 9223372036854775807)" 'ERR numeric overflow'
    eq 'JSON.TOGGLE e $.t' "$(rc JSON.TOGGLE e '$.t')" 1
    eq 'JSON.TOGGLE e .t' "$(rc JSON.TOGGLE e .t)" false
    eq 'JSON.CLEAR e $.o' "$(rc JSON.CLEAR e '$.o')" 1
    eq 'JSON.MERGE e $ {o:{z:3},s:null,new:[1]}' "$(rc JSON.MERGE e '$' '{"o":{"z":3},"s":null,"new":[1]}')" OK
    eq 'JSON.GET e' "$(rc JSON.GET e)" '{"a":[2,3,4],"o":{"z":3},"n":1764,"f":3.5,"t":false,"new":[1]}'
    eq 'JSON.DEL e $..[0]' "$(rc JSON.DEL e '$..[0]')" 2
    eq 'JSON.GET e' "$(rc JSON.GET e)" '{"a":[3,4],"o":{"z":3},"n":1764,"f":3.5,"t":false,"new":[]}'
    eq 'JSON.FORGET e .new' "$(rc JSON.FORGET e .new)" 1
    eq 'JSON.SET e $.a[9] 1' "$(rc JSON.SET e '$.a[9]' 1)" 'ERR array index out of range'
    eq 'JSON.SET e $.q.r 1' "$(rc JSON.SET e '$.q.r' 1)" ''
    eq 'JSON.SET e $..zz 1' "$(rc JSON.SET e '$..zz' 1)" 'ERR wrong static path'
    eq 'JSON.SET e $.n 7 NX' "$(rc JSON.SET e '$.n' 7 NX)" ''
    eq 'JSON.SET e $.m 7 XX' "$(rc JSON.SET e '$.m' 7 XX)" ''
    eq 'JSON.GET e' "$(rc JSON.GET e)" '{"a":[3,4],"o":{"z":3},"n":1764,"f":3.5,"t":false}'
    eq 'JSON.MSET e $.n 1 e $.m 2' "$(rc JSON.MSET e '$.n' 1 e '$.m' 2)" OK
    eq 'JSON.MGET e {e}nokey $.n' "$(rc JSON.MGET e '{e}nokey' '$.n')" '[1]'
    eq 'JSON.MGET e {e}nokey .m' "$(rc JSON.MGET e '{e}nokey' .m)" 2
    eq 'JSON.SET e $ [0.1,0.2,0.3] FPHA FP16' "$(rc JSON.SET e '$' '[0.1,0.2,0.3]' FPHA FP16)" OK
    eq 'JSON.GET e' "$(rc JSON.GET e)" '[0.1,0.2,0.3]'
    eq 'JSON.NUMINCRBY e $[0] 1' "$(rc JSON.NUMINCRBY e '$[0]' 1)" '[1.099609375]'
    eq 'JSON.GET e' "$(rc JSON.GET e)" '[1.1,0.2,0.3]'
    echo "--- refusals ---"
    eq 'SET plain v' "$(rc SET plain v)" OK
    eq 'JSON.GET plain' "$(rc JSON.GET plain)" 'Existing key has wrong Redis type'
    eq 'JSON.SET plain $ 1' "$(rc JSON.SET plain '$' 1)" 'Existing key has wrong Redis type'
    eq 'JSON.SET bad $ {a:1,}' "$(rc JSON.SET bad '$' '{"a":1,}')" 'trailing comma at line 1 column 8'
    eq 'JSON.SET bad $ [1,2' "$(rc JSON.SET bad '$' '[1,2')" 'EOF while parsing a list at line 1 column 4'
    eq 'JSON.SET bad .x 1' "$(rc JSON.SET bad .x 1)" 'ERR new objects must be created at the root'
    eq 'JSON.ARRAPPEND nokey $ 1' "$(rc JSON.ARRAPPEND nokey '$' 1)" 'ERR could not perform this operation on a key that doesn'"'"'t exist'
    eq 'JSON.DEL nokey' "$(rc JSON.DEL nokey)" 0
    eq 'JSON.TYPE doc $.n.length()' "$(rc JSON.TYPE doc '$.n.length()')" 'ERR computed/projection expressions are only supported by JSON.GET/JSON.MGET/JSON.RESP'
    eq 'JSON.DEBUG HELP' "$(rc JSON.DEBUG HELP)" 'MEMORY <key> [path] - reports memory usage HELP                - this message'
    eq 'JSON.DEBUG NOPE' "$(rc JSON.DEBUG NOPE)" 'ERR unknown subcommand - try `JSON.DEBUG HELP`'
    echo "--- RESP3 ---"
    eq 'RESP3 JSON.GET doc $.store.bike.color FORMAT EXPAND' "$(rc3 JSON.GET doc '$.store.bike.color' FORMAT EXPAND)" red
    eq 'RESP3 JSON.GET doc $.store.bike FORMAT EXPAND1' "$(rc3 JSON.GET doc '$.store.bike' FORMAT EXPAND1)" '{"color":"red","price":19.95}'
    eq 'RESP3 JSON.TYPE doc .n' "$(rc3 JSON.TYPE doc .n)" integer
    eq 'RESP3 JSON.TYPE doc $..bike' "$(rc3 JSON.TYPE doc '$..bike')" object
    eq 'RESP3 JSON.OBJKEYS doc .store.bike' "$(rc3 JSON.OBJKEYS doc .store.bike)" 'color price'
    eq 'RESP3 JSON.RESP doc $.store.bike' "$(rc3 JSON.RESP doc '$.store.bike')" '{ color red price 19.95'
    eq 'RESP3 JSON.NUMINCRBY doc .n 1' "$(rc3 JSON.NUMINCRBY doc .n 1)" 11
    eq 'RESP3 JSON.ARRPOP doc FORMAT EXPAND $.store.book[0].tags' "$(rc3 JSON.ARRPOP doc FORMAT EXPAND '$.store.book[0].tags')" x
    eq 'RESP3 JSON.GET doc $.store.book[*].price' "$(rc3 JSON.GET doc '$.store.book[*].price')" '[8.95,12.99,22.5]'
    eq 'RESP3 JSON.TOGGLE doc $.ok' "$(rc3 JSON.TOGGLE doc '$.ok')" 0
    eq 'RESP3 JSON.MGET doc {doc}x $.n' "$(rc3 JSON.MGET doc '{doc}x' '$.n')" '[11]'
}

echo "=== one shard ==="
redis-cli -p "$P" FLUSHALL >/dev/null 2>&1
golden

echo "=== four shards ==="
CUR=$PS
redis-cli -p "$PS" FLUSHALL >/dev/null 2>&1
golden
case "$(rc JSON.MGET doc e '$.n')" in CROSSSLOT*) ok "keys on two shards are refused, as Redis Cluster refuses them" ;;
    *) bad "crossslot" "expected CROSSSLOT" "got: $(rc JSON.MGET doc e '$.n')" ;; esac
# A connection whose keys all live on another shard is handed to it, and a RESP3 one must stay RESP3 there.
for k in a b c d e f g h; do rc JSON.SET "h$k" '$' '{"v":1}' >/dev/null; done
R3=$(python3 - "$PS" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
def cmd(*a):
    s.sendall(("*%d\r\n" % len(a) + "".join("$%d\r\n%s\r\n" % (len(x.encode()), x) for x in a)).encode())
buf = b""
def reply():
    global buf
    while b"\r\n" not in buf: buf += s.recv(65536)
    line, _, rest = buf.partition(b"\r\n"); buf = rest
    t = line[:1]
    if t in (b"*", b"%"):
        n = int(line[1:]); n = n * 2 if t == b"%" else n
        return [reply() for _ in range(n)]
    if t == b"$":
        n = int(line[1:])
        while len(buf) < n + 2: buf += s.recv(65536)
        v = buf[:n]; buf = buf[n + 2:]; return v
    return line
cmd("HELLO", "3"); reply()
out = ""
for i in range(80):
    for k in "abcdefgh":
        cmd("JSON.TYPE", "h" + k)
        r = reply()
        out += "3" if isinstance(r, list) else "2"
print("RESP3" if set(out) == {"3"} else "lost at %d" % out.find("2"))
PY
)
eq "a RESP3 client keeps RESP3 across shard handoffs" "$R3" "RESP3"

echo "=== DUMP and RESTORE ==="
CUR=$P
rc JSON.SET dr '$' '{"a":[1,2.5,"x",null,true],"o":{"k":{"deep":[{}]}}}' >/dev/null
python3 - "$P" <<'PY'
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
cmd(b"RESTORE", b"dr2", b"0", cmd(b"DUMP", b"dr"))
PY
eq "RESTORE brings the document back whole" "$(rc JSON.GET dr2)" "$(rc JSON.GET dr)"
eq "and as a JSON document" "$(rc TYPE dr2)" "ReJSON-RL"

echo "=== keyspace events ==="
rc CONFIG SET notify-keyspace-events KEA >/dev/null
( timeout 3 redis-cli -p "$P" PSUBSCRIBE '__keyevent@0__:json.*' > "$WORK/events.txt" 2>&1 & )
sleep 0.5
rc JSON.SET ev '$' '{"a":[1]}' >/dev/null
rc JSON.ARRAPPEND ev '$.a' 2 >/dev/null
rc JSON.NUMINCRBY ev '$.zz' 1 >/dev/null
rc JSON.DEL ev >/dev/null
sleep 1
EVS=$(grep -o 'json\.[a-z]\+' "$WORK/events.txt" | tr '\n' ' ' | sed 's/ *$//')
eq "an event per change, none for a change that changed nothing" "$EVS" "json.set json.arrappend json.del"

echo "=== a follower replays the leader ==="
"$BIN" create cache rj_l -p "$PL" -s >/dev/null 2>&1
wait_up "$PL" || bad "the leader comes up" "nothing on $PL"
"$BIN" create cache rj_f -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the follower comes up" "nothing on $PF"
CUR=$PL
rc JSON.SET rep '$' '{"n":1,"a":[],"s":"x"}' >/dev/null
rc JSON.NUMINCRBY rep '$.n' 41 >/dev/null
rc JSON.ARRAPPEND rep '$.a' 1 2 3 >/dev/null
rc JSON.ARRPOP rep '$.a' 0 >/dev/null
rc JSON.STRAPPEND rep '$.s' '"yz"' >/dev/null
rc JSON.MERGE rep '$' '{"m":{"k":true}}' >/dev/null
rc JSON.SET rep2 '$' '[1]' >/dev/null
rc JSON.DEL rep2 >/dev/null
WANT=$(rc JSON.GET rep)
CUR=$PF
GOT=""
for _ in $(seq 1 50); do GOT=$(rc JSON.GET rep); [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "the follower holds the leader's document" "$GOT" '{"n":42,"a":[2,3],"s":"xyz","m":{"k":true}}'
eq "and its deletion" "$(rc EXISTS rep2)" "0"
case "$(rc JSON.SET rep '$.n' 0)" in READONLY*) ok "a follower refuses a JSON write" ;;
    *) bad "readonly" "expected READONLY" "got: $(rc JSON.SET rep '$.n' 0)" ;; esac

echo "=== a restart reads the documents back ==="
CUR=$P
rc JSON.SET keep '$' '{"pi":3.141592653589793,"big":18446744073709551615,"neg":-9223372036854775808,"u":"é","nested":[[[{"x":[]}]]]}' >/dev/null
rc JSON.SET keepfp '$' '[0.1,0.2]' FPHA FP32 >/dev/null
CUR=$PS
for k in a b c d e f g h; do rc JSON.SET "{t}$k" '$' "{\"k\":\"$k\",\"n\":[1,2]}" >/dev/null; done
"$BIN" stop rj_c >/dev/null 2>&1; "$BIN" stop rj_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rj_c >/dev/null 2>&1; "$BIN" start rj_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing on $PS"
CUR=$P
eq "a document survives a restart" "$(rc JSON.GET keep)" '{"pi":3.141592653589793,"big":18446744073709551615,"neg":-9223372036854775808,"u":"é","nested":[[[{"x":[]}]]]}'
eq "with its integer kinds" "$(rc JSON.TYPE keep '$.*')" "number integer integer string array"
eq "and an array kept in a precision keeps it" "$(rc JSON.GET keepfp)" "[0.1,0.2]"
eq "and as a JSON document" "$(rc TYPE keep)" "ReJSON-RL"
CUR=$PS
eq "a sharded cache's documents survive a restart" "$(rc JSON.MGET '{t}a' '{t}d' '{t}h' '$.k')" '["a"] ["d"] ["h"]'

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
