#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# suite: host -- its containers are on the host's network, which a network namespace of its own cannot reach
# Integration test: the cache runtime's FT.* against Redis 8's Query Engine itself -- the same hashes and the same
# FT.CREATE, FT.SEARCH, FT.AGGREGATE and FT.INFO sent to both over RESP, their answers compared (ids in order, totals,
# returned fields, groups).  Takes a redis-server whose FT.* answers, else the redis:8.2 image under docker, else is
# skipped.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a query (words, a prefix, a fuzzy word, a negation, a numeric range, a tag, KNN) answered otherwise than Redis
#   * SORTBY, RETURN, NOCONTENT, LIMIT shaping the reply otherwise
#   * a hash written, changed or deleted after FT.CREATE indexed otherwise
#   * FT.AGGREGATE's groups or FT.INFO's num_docs differing
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate cache_search_vs_redis
P=$((SL_PORT_BASE+1958))
RP=$((SL_PORT_BASE+1959))
NAME="skl-vs-redis-$$"
RPID=""
trap '[ -n "$RPID" ] && kill "$RPID" 2>/dev/null; docker rm -f "$NAME" >/dev/null 2>&1; daemon_stop' EXIT

ft_answers() { python3 -c "
import socket,sys
s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=3); s.sendall(b'*1\r\n\$8\r\nFT._LIST\r\n')
print('yes' if not s.recv(100).startswith(b'-') else 'no')" "$1" 2>/dev/null; }
up() { for _ in $(seq 1 100); do (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
if command -v redis-server >/dev/null 2>&1; then
    redis-server --port "$RP" --save '' --appendonly no >/dev/null 2>&1 &
    RPID=$!
    up "$RP"
    [ "$(ft_answers "$RP")" = yes ] || { kill "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null; RPID=""; }
fi
if [ -z "$RPID" ]; then
    if command -v docker >/dev/null 2>&1 && docker image inspect redis:8.2 >/dev/null 2>&1; then
        docker run -d --rm --name "$NAME" --network host redis:8.2 redis-server --port "$RP" --save '' >/dev/null 2>&1
        up "$RP"
        sleep 0.5
    fi
    [ "$(ft_answers "$RP")" = yes ] || { echo "  SKIP: no Redis with the Query Engine (redis-server's FT.* or docker redis:8.2)"; exit 0; }
fi

echo "=== Integration: FT.* against Redis 8 ==="
daemon_start "$BIN"
"$BIN" create cache c -p "$P" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$P"
cat > "$SOCKETLEY_TMPD/vs.py" <<'PY'
import socket, struct, sys
def client(port):
    s = socket.create_connection(("127.0.0.1", port)); f = s.makefile("rb")
    def enc(*a):
        out = b"*%d\r\n" % len(a)
        for x in a:
            x = x if isinstance(x, bytes) else str(x).encode()
            out += b"$%d\r\n%s\r\n" % (len(x), x)
        return out
    def read():
        line = f.readline(); t, rest = line[:1], line[1:-2]
        if t == b"+": return rest.decode()
        if t == b"-": return "ERR"
        if t == b":": return int(rest)
        if t == b"$":
            n = int(rest)
            if n < 0: return None
            d = f.read(n + 2)[:-2]
            try: return d.decode()
            except UnicodeDecodeError: return "<bytes>"
        if t == b"*": return [read() for _ in range(int(rest))]
        return "?" + line.decode(errors="replace")
    return lambda *a: (s.sendall(enc(*a)), read())[1]
vec = lambda *xs: struct.pack("<%df" % len(xs), *xs)
def run(cmd):
    out = {}
    cmd("HSET", "doc:1", "title", "Red apple pie", "price", "5", "tags", "fruit,dessert", "v", vec(1, 0, 0))
    cmd("HSET", "doc:2", "title", "Green apple", "price", "2", "tags", "fruit", "v", vec(0.9, 0.1, 0))
    cmd("HSET", "doc:4", "title", "Apple tart with cream", "price", "7", "tags", "dessert", "v", vec(0.5, 0.5, 0))
    cmd("HSET", "other:9", "title", "apple elsewhere")
    out["create"] = cmd("FT.CREATE", "idx", "ON", "HASH", "PREFIX", "1", "doc:", "SCHEMA", "title", "TEXT", "price",
                        "NUMERIC", "SORTABLE", "tags", "TAG", "v", "VECTOR", "FLAT", "6", "TYPE", "FLOAT32", "DIM", "3",
                        "DISTANCE_METRIC", "COSINE")
    cmd("HSET", "doc:3", "title", "Blue sky", "price", "9", "tags", "weather", "v", vec(0, 0, 1))
    import time; time.sleep(0.3)
    srt = lambda r: [r[0]] + sorted(r[1:]) if isinstance(r, list) else r
    out["words"] = srt(cmd("FT.SEARCH", "idx", "apple", "NOCONTENT"))
    out["two words"] = srt(cmd("FT.SEARCH", "idx", "apple pie", "NOCONTENT"))
    out["range sorted"] = cmd("FT.SEARCH", "idx", "@price:[3 +inf]", "SORTBY", "price", "DESC", "RETURN", "1", "price")
    out["range exclusive"] = cmd("FT.SEARCH", "idx", "@price:[(2 7]", "SORTBY", "price", "ASC", "NOCONTENT")
    out["tag"] = srt(cmd("FT.SEARCH", "idx", "@tags:{dessert}", "NOCONTENT"))
    out["tags or"] = srt(cmd("FT.SEARCH", "idx", "@tags:{weather|fruit}", "NOCONTENT"))
    out["not"] = srt(cmd("FT.SEARCH", "idx", "apple -pie", "NOCONTENT"))
    out["prefix"] = srt(cmd("FT.SEARCH", "idx", "app*", "NOCONTENT"))
    out["fuzzy"] = srt(cmd("FT.SEARCH", "idx", "%appel%", "NOCONTENT"))
    out["field"] = srt(cmd("FT.SEARCH", "idx", "@title:(tart|sky)", "NOCONTENT"))
    out["limit"] = cmd("FT.SEARCH", "idx", "*", "SORTBY", "price", "ASC", "LIMIT", "1", "2", "NOCONTENT")
    out["knn"] = cmd("FT.SEARCH", "idx", "*=>[KNN 2 @v $q AS d]", "PARAMS", "2", "q", vec(1, 0, 0), "SORTBY", "d",
                     "NOCONTENT", "DIALECT", "2")
    agg = cmd("FT.AGGREGATE", "idx", "*", "GROUPBY", "1", "@tags", "REDUCE", "COUNT", "0", "AS", "n")
    out["aggregate"] = sorted(str(x) for x in agg[1:]) if isinstance(agg, list) else agg
    cmd("DEL", "doc:2")
    cmd("HSET", "doc:1", "title", "Red cherry pie")
    time.sleep(0.3)
    out["after writes"] = [srt(cmd("FT.SEARCH", "idx", "apple", "NOCONTENT")), srt(cmd("FT.SEARCH", "idx", "cherry", "NOCONTENT"))]
    info = cmd("FT.INFO", "idx")
    out["info"] = info[info.index("num_docs") + 1] if isinstance(info, list) else info
    return out
a, b = run(client(int(sys.argv[1]))), run(client(int(sys.argv[2])))
for k in a:
    x, y = a[k], b[k]
    if k == "info":
        x, y = int(x), int(y)
    print(("ok as Redis: %s" % k) if x == y else ("bad as Redis %s: ours %s, Redis %s" % (k, x, y)))
PY
while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done < <(python3 "$SOCKETLEY_TMPD/vs.py" "$P" "$RP")

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 16 ] || exit 1
