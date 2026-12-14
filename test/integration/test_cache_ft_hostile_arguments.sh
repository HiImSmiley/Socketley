#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: FT.* arguments a client sends to break the cache -- a negative or enormous count, a query nested
# a hundred thousand deep, an FT.ALTER that fails, an index name with the definition file's own separators in it.
#
# ─── WHAT WENT WRONG ────────────────────────────────────────────────────────
#
# cache_ft.cpp read every count with atoi/atol.  `FT.CREATE x PREFIX -1 ...` read past its arguments and ended the
# worker; `STOPWORDS -2` and `FT.SEARCH i * RETURN -2` stepped back onto the same word for ever, at 100 % CPU with
# every other connection of the cache standing; `RETURN -100` read before the arguments.  The query parser descended
# once a `(` or `@field:` with no bound, so a query of 100 000 `(` ran off the stack.  FT.ALTER dropped the index
# before it had read the new definition, and the definitions file split on 0x1f and newlines that a name may hold.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a count that is negative, past the arguments or no number taken: the worker gone (the connection closed), or
#     spinning (no answer within the timeout), instead of an error
#   * the parser descending without a bound: the worker gone on a deep query; and the bound set so low that an
#     ordinary nested query is refused (the 20-deep control)
#   * any of it restarting the worker: its pid is compared at the end, and a second connection is asked PING
#   * FT.ALTER leaving no index behind after a refusal
#   * a name with 0x1f and a newline read back as another definition after a restart
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate cache_ft_hostile
P=$((SL_PORT_BASE+1955))
trap daemon_stop EXIT

echo "=== Integration: FT.* arguments meant to break the cache ==="
daemon_start "$BIN"
"$BIN" create cache c -p "$P" --persistent "$SOCKETLEY_TMPD/c.rdb" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$P) 2>/dev/null && break; sleep 0.1; done
PID0=$("$BIN" stats c 2>/dev/null | sed -n 's/^pid://p')

cat > "$SOCKETLEY_TMPD/lib.py" <<'PY'
import socket, sys
PORT = int(sys.argv[1])
def enc(*a):
    out = b"*%d\r\n" % len(a)
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out += b"$%d\r\n%s\r\n" % (len(x), x)
    return out
class Conn:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
        self.s.settimeout(5)
        self.f = self.s.makefile("rb")
    def read(self):
        line = self.f.readline()
        if not line: raise EOFError
        t, rest = line[:1], line[1:-2]
        if t == b"+": return rest.decode()
        if t == b"-": return "ERR " + rest.decode()
        if t == b":": return int(rest)
        if t == b"$":
            n = int(rest)
            if n < 0: return None
            return self.f.read(n + 2)[:-2].decode("latin-1")
        if t == b"*":
            return [self.read() for _ in range(int(rest))]
    def cmd(self, *a):
        self.s.sendall(enc(*a)); return self.read()
# One command on a connection of its own: its answer, or how it failed to come.
def one(*a):
    try:
        return Conn().cmd(*a)
    except EOFError:
        return "CLOSED"
    except (socket.timeout, TimeoutError):
        return "TIMEOUT"
    except OSError as e:
        return "CLOSED " + type(e).__name__
PY

cat > "$SOCKETLEY_TMPD/hostile.py" <<'PY'
import sys
sys.path.insert(0, sys.argv[2]); from lib import *
def show(label, v):
    v = v if isinstance(v, str) else repr(v)
    print(label + " | " + v[:110])
show("prefix -1", one("FT.CREATE", "x1", "PREFIX", "-1", "SCHEMA", "t", "TEXT"))
show("stopwords -2", one("FT.CREATE", "x2", "STOPWORDS", "-2", "SCHEMA", "t", "TEXT"))
show("prefix past the end", one("FT.CREATE", "x3", "PREFIX", "99", "a", "SCHEMA", "t", "TEXT"))
show("prefix 1x", one("FT.CREATE", "x4", "PREFIX", "1x", "a", "SCHEMA", "t", "TEXT"))
show("vector attributes -4", one("FT.CREATE", "x5", "SCHEMA", "v", "VECTOR", "HNSW", "-4", "TYPE", "FLOAT32", "DIM", "3"))
show("vector dim 0", one("FT.CREATE", "x6", "SCHEMA", "v", "VECTOR", "HNSW", "4", "TYPE", "FLOAT32", "DIM", "0"))
show("vector dim huge", one("FT.CREATE", "x7", "SCHEMA", "v", "VECTOR", "HNSW", "4", "TYPE", "FLOAT32", "DIM", "99999999999"))
show("none of them made", one("FT._LIST"))
show("create", one("FT.CREATE", "i", "ON", "HASH", "PREFIX", "1", "d:", "SCHEMA", "t", "TEXT", "n", "NUMERIC", "g", "TAG"))
one("HSET", "d:1", "t", "red apple", "n", "5", "g", "a")
one("HSET", "d:2", "t", "green apple", "n", "7", "g", "b")
show("return -2", one("FT.SEARCH", "i", "*", "RETURN", "-2"))
show("return -100", one("FT.SEARCH", "i", "*", "RETURN", "-100"))
show("return int max", one("FT.SEARCH", "i", "*", "RETURN", "2147483647"))
show("params -2", one("FT.SEARCH", "i", "*", "PARAMS", "-2"))
show("params odd", one("FT.SEARCH", "i", "*", "PARAMS", "1", "a"))
show("limit -1", one("FT.SEARCH", "i", "*", "LIMIT", "-1", "5"))
show("limit huge", one("FT.SEARCH", "i", "*", "LIMIT", "0", "18446744073709551615"))
show("knn -1", one("FT.SEARCH", "i", "*=>[KNN -1 @v $q]", "PARAMS", "2", "q", "x"))
show("groupby -3", one("FT.AGGREGATE", "i", "*", "GROUPBY", "-3", "@g"))
show("reduce -2", one("FT.AGGREGATE", "i", "*", "GROUPBY", "1", "@g", "REDUCE", "COUNT", "-2"))
show("reduce -100", one("FT.AGGREGATE", "i", "*", "GROUPBY", "1", "@g", "REDUCE", "COUNT", "-100", "AS", "c"))
show("sortby -2", one("FT.AGGREGATE", "i", "*", "GROUPBY", "1", "@g", "SORTBY", "-2", "@g"))
show("deep parens", one("FT.SEARCH", "i", "(" * 100000 + "apple"))
show("deep fields", one("FT.SEARCH", "i", "@t:" * 60000 + "apple"))
show("deep negations", one("FT.AGGREGATE", "i", "-(" * 60000 + "apple", "GROUPBY", "1", "@g"))
show("deep explain", one("FT.EXPLAIN", "i", "(" * 100000 + "apple"))
show("20 deep is a query", one("FT.SEARCH", "i", "(" * 20 + "apple" + ")" * 20, "NOCONTENT"))
show("counts that fit", one("FT.SEARCH", "i", "apple", "RETURN", "1", "n", "SORTBY", "n", "LIMIT", "0", "1"))
show("aggregate that fits", one("FT.AGGREGATE", "i", "*", "GROUPBY", "1", "@g", "REDUCE", "SUM", "1", "@n", "AS", "s", "SORTBY", "2", "@s", "DESC"))
show("alter refused", one("FT.ALTER", "i", "SCHEMA", "ADD", "f", "BOGUS"))
show("index kept", one("FT.SEARCH", "i", "apple", "NOCONTENT"))
show("alter", one("FT.ALTER", "i", "SCHEMA", "ADD", "u", "TEXT"))
show("ping", one("PING"))
PY
out=$(python3 "$SOCKETLEY_TMPD/hostile.py" "$P" "$SOCKETLEY_TMPD")
line() { echo "$out" | grep "^$1 | " | head -1 | sed "s/^$1 | //"; }
refused() {   # <label> <line>: an error answered, the worker neither gone nor spinning
    case "$(line "$2")" in
        "ERR "*) ok "$1" ;;
        *) bad "$1" "$(line "$2")" ;;
    esac
}
refused "FT.CREATE PREFIX -1 is refused" "prefix -1"
refused "FT.CREATE STOPWORDS -2 is refused" "stopwords -2"
refused "a count past the arguments is refused" "prefix past the end"
refused "a count that is no number is refused" "prefix 1x"
refused "a VECTOR field's negative attribute count is refused" "vector attributes -4"
refused "DIM 0 is refused" "vector dim 0"
refused "a DIM past any vector is refused" "vector dim huge"
same "none of the refused definitions made an index" "$(line 'none of them made')" "[]"
same "an index is made" "$(line 'create')" "OK"
refused "FT.SEARCH RETURN -2 is refused" "return -2"
refused "FT.SEARCH RETURN -100 is refused" "return -100"
refused "FT.SEARCH RETURN 2147483647 is refused" "return int max"
refused "FT.SEARCH PARAMS -2 is refused" "params -2"
refused "FT.SEARCH PARAMS of an odd count is refused" "params odd"
refused "LIMIT -1 is refused" "limit -1"
refused "a LIMIT past any result is refused" "limit huge"
refused "KNN -1 is refused" "knn -1"
refused "FT.AGGREGATE GROUPBY -3 is refused" "groupby -3"
refused "FT.AGGREGATE REDUCE COUNT -2 is refused" "reduce -2"
refused "FT.AGGREGATE REDUCE COUNT -100 is refused" "reduce -100"
refused "FT.AGGREGATE SORTBY -2 is refused" "sortby -2"
refused "a query of 100 000 open parentheses is refused" "deep parens"
refused "a query of 60 000 field prefixes is refused" "deep fields"
refused "an aggregate over 60 000 negated groups is refused" "deep negations"
refused "FT.EXPLAIN of 100 000 open parentheses is refused" "deep explain"
same "a query nested 20 deep is answered" "$(line '20 deep is a query')" "[2, 'd:1', 'd:2']"
same "counts that fit are taken" "$(line 'counts that fit')" "[2, 'd:1', ['n', '5']]"
same "an aggregate whose counts fit is answered" "$(line 'aggregate that fits')" "[2, ['g', 'b', 's', '7'], ['g', 'a', 's', '5']]"
refused "FT.ALTER with a type there is none of is refused" "alter refused"
same "and the index is still there" "$(line 'index kept')" "[2, 'd:1', 'd:2']"
same "FT.ALTER with a served type is taken" "$(line 'alter')" "OK"
same "a second connection is answered after all of it" "$(line 'ping')" "PONG"
PID1=$("$BIN" stats c 2>/dev/null | sed -n 's/^pid://p')
[ -n "$PID0" ] && same "the worker was never restarted" "$PID1" "$PID0" || bad "the worker's pid is read" "none"

# A name holding the old file's separators, with a definition inside it that would hang an unfixed FT.CREATE.
cat > "$SOCKETLEY_TMPD/names.py" <<'PY'
import sys
sys.path.insert(0, sys.argv[2]); from lib import *
evil = "n\nI\x1fplanted\x1fSCHEMA\x1ft\x1fTEXT"
if sys.argv[3] == "make":
    print("make |", one("FT.CREATE", evil, "PREFIX", "1", "p\x1fq:", "SCHEMA", "t", "TEXT"), one("FT.DICTADD", "d\x1fx", "a\nb", "c"))
else:
    names = one("FT._LIST")
    print("names |", sorted(names) == sorted(["i", evil]) if isinstance(names, list) else names)
    info = one("FT.INFO", evil)
    d = info[info.index("index_definition") + 1] if isinstance(info, list) else None
    print("prefix |", d[d.index("prefixes") + 1] if d else info)
    print("dict |", one("FT.DICTDUMP", "d\x1fx"))
PY
same "an index and a dictionary whose names hold 0x1f and a newline are made" \
    "$(python3 "$SOCKETLEY_TMPD/names.py" "$P" "$SOCKETLEY_TMPD" make)" "make | OK 2"
"$BIN" stop c >/dev/null 2>&1; "$BIN" start c >/dev/null 2>&1
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$P) 2>/dev/null && break; sleep 0.1; done
back=$(python3 "$SOCKETLEY_TMPD/names.py" "$P" "$SOCKETLEY_TMPD" read)
same "after a restart the same indexes are there, none of them planted" "$(echo "$back" | sed -n 's/^names | //p')" "True"
same "its prefix as it was written" "$(echo "$back" | sed -n 's/^prefix | //p')" "['p\\x1fq:']"
same "the dictionary as it was written" "$(echo "$back" | sed -n 's/^dict | //p' | tr -d '\n')" "$(printf "['a\\\\nb', 'c']")"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 37 ] || exit 1
