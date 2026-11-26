#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the cache's FT.* over its hashes -- FT.CREATE over a prefix, FT.SEARCH with words, ranges, tags,
# negation, prefixes, fuzzy words and KNN, FT.AGGREGATE, writes taken up, FT._LIST, FT.INFO, FT.EXPLAIN, FT.DROPINDEX;
# `$.field.path` fields into a hash field that holds a JSON document.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a hash outside the prefix indexed, or one written after FT.CREATE missed
#   * a query of the syntax answered with the wrong documents or order
#   * KNN distances wrong, or AGGREGATE grouping a TAG field's whole value rather than each tag
#   * a DEL or an HSET not taken up before the next search
#   * FT._LIST, FT.INFO, FT.EXPLAIN or FT.DROPINDEX answering wrongly
#   * a JSON field's path not indexed as text, number or tag, an array's items not each a tag, a value that is no JSON
#     breaking the index, a changed document not taken up, or RETURN not giving the path's value
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate cache_ft
P=$((SL_PORT_BASE+1954))
trap daemon_stop EXIT

echo "=== Integration: FT.* over the cache's hashes ==="
daemon_start "$BIN"
"$BIN" create cache c -p "$P" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$P) 2>/dev/null && break; sleep 0.1; done
cat > "$SOCKETLEY_TMPD/ft.py" <<'PY'
import socket, struct, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
f = s.makefile("rb")
def enc(*a):
    out = b"*%d\r\n" % len(a)
    for x in a:
        x = x if isinstance(x, bytes) else str(x).encode()
        out += b"$%d\r\n%s\r\n" % (len(x), x)
    return out
def read():
    line = f.readline()
    t, rest = line[:1], line[1:-2]
    if t == b"+": return rest.decode()
    if t == b"-": return "ERR " + rest.decode()
    if t == b":": return int(rest)
    if t == b"$":
        n = int(rest)
        if n < 0: return None
        d = f.read(n + 2)[:-2]
        try: return d.decode()
        except UnicodeDecodeError: return d
    if t == b"*":
        return [read() for _ in range(int(rest))]
def cmd(*a):
    s.sendall(enc(*a)); return read()
vec = lambda *xs: struct.pack("<%df" % len(xs), *xs)
cmd("HSET", "doc:1", "title", "Red apple pie", "price", "5", "tags", "fruit,dessert", "v", vec(1, 0, 0))
cmd("HSET", "doc:2", "title", "Green apple", "price", "2", "tags", "fruit", "v", vec(0.9, 0.1, 0))
cmd("HSET", "other:9", "title", "apple elsewhere")
print("create", cmd("FT.CREATE", "idx", "ON", "HASH", "PREFIX", "1", "doc:", "SCHEMA", "title", "TEXT", "WEIGHT", "2", "price", "NUMERIC", "SORTABLE", "tags", "TAG", "v", "VECTOR", "HNSW", "6", "TYPE", "FLOAT32", "DIM", "3", "DISTANCE_METRIC", "COSINE"))
cmd("HSET", "doc:3", "title", "Blue sky", "price", "9", "tags", "weather", "v", vec(0, 0, 1))
print("apple", cmd("FT.SEARCH", "idx", "apple", "NOCONTENT"))
print("price range", cmd("FT.SEARCH", "idx", "@price:[3 +inf]", "SORTBY", "price", "DESC", "RETURN", "1", "price"))
print("tag", cmd("FT.SEARCH", "idx", "@tags:{dessert}", "NOCONTENT"))
print("not", cmd("FT.SEARCH", "idx", "apple -pie", "NOCONTENT"))
print("prefix", cmd("FT.SEARCH", "idx", "app*", "NOCONTENT"))
print("fuzzy", cmd("FT.SEARCH", "idx", "%appel%", "NOCONTENT"))
print("knn", cmd("FT.SEARCH", "idx", "*=>[KNN 2 @v $q AS d]", "PARAMS", "2", "q", vec(1, 0, 0), "RETURN", "1", "d", "SORTBY", "d", "DIALECT", "2"))
print("agg", cmd("FT.AGGREGATE", "idx", "*", "GROUPBY", "1", "@tags", "REDUCE", "COUNT", "0", "AS", "n"))
cmd("DEL", "doc:2")
cmd("HSET", "doc:1", "title", "Red cherry pie")
print("after writes", cmd("FT.SEARCH", "idx", "apple", "NOCONTENT"), cmd("FT.SEARCH", "idx", "cherry", "NOCONTENT"))
print("list", cmd("FT._LIST"))
info = cmd("FT.INFO", "idx"); print("info docs", info[info.index("num_docs") + 1])
print("explain", cmd("FT.EXPLAIN", "idx", "apple | @price:[1 3]").strip().splitlines()[0])
print("drop", cmd("FT.DROPINDEX", "idx"), cmd("FT._LIST"))
cmd("HSET", "u:1", "doc", '{"name":"Anna Schmidt","addr":{"city":"Berlin","zip":10115},"tags":["Admin","dev"],"age":31}')
cmd("HSET", "u:2", "doc", '{"name":"Bob Meyer","addr":{"city":"Hamburg","zip":20095},"tags":["dev"],"age":45}')
cmd("HSET", "u:3", "doc", "not json at all")
print("json create", cmd("FT.CREATE", "ju", "ON", "HASH", "PREFIX", "1", "u:", "SCHEMA", "$.doc.name", "AS", "name", "TEXT",
      "$.doc.addr.city", "TEXT", "$.doc.addr.zip", "AS", "zip", "NUMERIC", "$.doc.tags", "AS", "tags", "TAG", "$.doc.age", "AS", "age", "NUMERIC", "SORTABLE"))
print("json words", cmd("FT.SEARCH", "ju", "anna", "NOCONTENT"), cmd("FT.SEARCH", "ju", "@$.doc.addr.city:hamburg", "NOCONTENT"))
print("json number", cmd("FT.SEARCH", "ju", "@zip:[20000 30000]", "NOCONTENT"), cmd("FT.SEARCH", "ju", "*", "SORTBY", "age", "DESC", "RETURN", "1", "age"))
print("json tags", cmd("FT.SEARCH", "ju", "@tags:{dev}", "SORTBY", "age", "NOCONTENT"), cmd("FT.SEARCH", "ju", "@tags:{admin}", "NOCONTENT"))
cmd("HSET", "u:3", "doc", '{"name":"Anna Berg","age":20}')
print("json rewritten", cmd("FT.SEARCH", "ju", "anna", "SORTBY", "age", "NOCONTENT"))
print("json bad path", cmd("FT.CREATE", "jb", "ON", "HASH", "SCHEMA", "$.doc[0]", "TEXT"))
PY
out=$(python3 "$SOCKETLEY_TMPD/ft.py" "$P")
line() { echo "$out" | grep "^$1" | head -1; }
same "FT.CREATE over a prefix" "$(line 'create')" 'create OK'
same "words, a hash written after FT.CREATE and one outside the prefix left out" "$(line 'apple')" 'apple [2, '\''doc:2'\'', '\''doc:1'\'']'
same "a numeric range, SORTBY and RETURN" "$(line 'price range')" 'price range [2, '\''doc:3'\'', ['\''price'\'', '\''9'\''], '\''doc:1'\'', ['\''price'\'', '\''5'\'']]'
same "a tag" "$(line 'tag')" 'tag [1, '\''doc:1'\'']'
same "a negation" "$(line 'not')" 'not [1, '\''doc:2'\'']'
same "a prefix" "$(line 'prefix')" 'prefix [2, '\''doc:2'\'', '\''doc:1'\'']'
same "a fuzzy word" "$(line 'fuzzy')" 'fuzzy [2, '\''doc:2'\'', '\''doc:1'\'']'
same "KNN with its distances" "$(line 'knn')" 'knn [2, '\''doc:1'\'', ['\''d'\'', '\''0'\''], '\''doc:2'\'', ['\''d'\'', '\''0.006116271018981934'\'']]'
same "FT.AGGREGATE groups a TAG field by its value as Redis 8 does" "$(line 'agg')" 'agg [3, ['\''tags'\'', '\''fruit'\'', '\''n'\'', '\''1'\''], ['\''tags'\'', '\''fruit,dessert'\'', '\''n'\'', '\''1'\''], ['\''tags'\'', '\''weather'\'', '\''n'\'', '\''1'\'']]'
same "a DEL and an HSET taken up" "$(line 'after writes')" 'after writes [0] [1, '\''doc:1'\'']'
same "FT._LIST" "$(line 'list')" 'list ['\''idx'\'']'
same "FT.INFO num_docs" "$(line 'info docs')" 'info docs 2'
same "FT.EXPLAIN" "$(line 'explain')" 'explain UNION {'
same "FT.DROPINDEX" "$(line 'drop')" 'drop OK []'
same "an index over JSON paths" "$(line 'json create')" 'json create OK'
same "a JSON path's words, under its alias and under the path" "$(line 'json words')" "json words [1, 'u:1'] [1, 'u:2']"
same "a JSON path's number filtered and sorted, RETURN giving the value; a hash of no JSON still a document" "$(line 'json number')" "json number [1, 'u:2'] [3, 'u:2', ['age', '45'], 'u:1', ['age', '31'], 'u:3', []]"
same "a JSON array's items a tag each" "$(line 'json tags')" "json tags [2, 'u:1', 'u:2'] [1, 'u:1']"
same "a hash field that becomes JSON taken up" "$(line 'json rewritten')" "json rewritten [2, 'u:3', 'u:1']"
same "a path of what is not served refused" "$(line 'json bad path')" "json bad path ERR ERR Field \`\$.doc[0]\`: a path is \$.field.member..., of plain names"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 20 ] || exit 1
