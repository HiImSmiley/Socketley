#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: live fields (live=online in a --schema line, x-socketley-live): a document's value flipped by
# PATCH /indexes/<uid>/x-socketley-live at once and without a task, filters and facets following it, a document
# written again keeping its value whatever its text says (the field is its source's), 10,000 changes taken in batches while searches go on, a field not live refused,
# on two shards every shard's searches seeing a change, and a server's script saying a client's presence through
# socketley.search.live as it connects and goes.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * live= not making the field live and filterable
#   * a live change made a task, or not seen by the next filter or facet count
#   * a document written again losing its live value, or taking its text's over it
#   * live changes stalling searches, or lost under 10,000 in a row
#   * a field that is not live, or a value that is no string, boolean or null, taken
#   * with --shards 2, a change seen by one shard's searches and not the other's
#   * a script's socketley.search.live (a server saying online as a client connects, offline as it goes) not taken
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

daemon_isolate search_live
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1995)); P2=$((SL_PORT_BASE+1996)); P3=$((SL_PORT_BASE+1997))
trap daemon_stop EXIT

echo "=== Integration: live fields ==="
daemon_start "$BIN"
search_keys "$T/keys"
printf 'people private pk=id search=name live=online\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --schema "$T/schema" -s >/dev/null 2>&1 \
    || bad "create search" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
python3 -c 'import json; print(json.dumps([{"id": "u%d" % i, "name": "user %d" % i, "online": i < 10} for i in range(1000)]))' > "$T/docs.json"
wait_task "$P" "$(api "$P" POST /indexes/people/documents --data-binary @"$T/docs.json" | task_of)" >/dev/null
count() { api "$P" POST /indexes/people/search --data "{\"q\":\"\",\"filter\":\"$1\",\"limit\":0}" | jq_py 'print(d.get("estimatedTotalHits"))'; }
same "live= makes a live, filterable field, seeded from the documents" \
    "$(api "$P" GET /indexes/people/settings | jq_py 'print(d.get("x-socketley-live"), "online" in d["filterableAttributes"])') $(count 'online = true')" \
    "['online'] True 10"
n0=$(api "$P" GET '/tasks?limit=1000' | jq_py 'print(d["total"])')
same "a change is taken at once" \
    "$(api "$P" PATCH /indexes/people/x-socketley-live --data '[{"id":"u500","online":true},{"id":"u0","online":false},{"id":"nobody","online":true}]' | jq_py 'print(d["applied"])') $(count 'online = true') $(count 'online = false')" \
    "2 10 990"
same "and makes no task" "$(api "$P" GET '/tasks?limit=1000' | jq_py 'print(d["total"])')" "$n0"
same "facets count the live values" \
    "$(api "$P" POST /indexes/people/search --data '{"q":"","facets":["online"],"limit":0}' | jq_py 'print({k: v for k, v in d["facetDistribution"]["online"].items() if v})')" \
    "{'false': 990, 'true': 10}"
wait_task "$P" "$(api "$P" POST /indexes/people/documents --data '[{"id":"u500","name":"user five hundred"},{"id":"u1","name":"user one","online":false}]' | task_of)" >/dev/null
same "a document written again keeps its live value, its text saying another or none" \
    "$(api "$P" POST /indexes/people/search --data '{"q":"","filter":"online = true","limit":100}' | jq_py 'print(sorted(h["id"] for h in d["hits"]) == sorted(["u500"] + ["u%d" % i for i in range(1, 10)]))')" "True"

# 10,000 changes, 100 a request, while a search is asked between each: every one taken, the searches answered.
cat > "$T/flip.py" <<'PY'
import json, sys, time, urllib.request
port, key = int(sys.argv[1]), sys.argv[2]
def call(path, body, method="POST"):
    r = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=json.dumps(body).encode(), method=method,
                               headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=30) as f:
        return json.loads(f.read())
applied, searched, t0 = 0, 0, time.time()
for b in range(100):
    batch = [{"id": "u%d" % ((b * 100 + i) % 1000), "online": (b + i) % 2 == 0} for i in range(100)]
    applied += call("/indexes/people/x-socketley-live", batch, "PATCH")["applied"]
    searched += "hits" in call("/indexes/people/search", {"q": "user", "filter": "online = true", "limit": 5})
took = time.time() - t0
sys.stderr.write("10,000 live changes and 100 searches in %.2f s\n" % took)
print(applied, searched)
PY
same "10,000 changes in a row are all taken, and every search between them answered" "$(python3 "$T/flip.py" "$P" "$SKEY")" "10000 100"
# The last batch set u(9900+i)%1000 = u900..u999 online where (99 + i) is even: i odd, 50 of them, over what the
# batches before left for the others.
same "and the filter holds what the last change of each said" \
    "$(python3 - "$P" "$SKEY" <<'PY'
import json, sys, urllib.request
port, key = int(sys.argv[1]), sys.argv[2]
want = {}
for b in range(100):
    for i in range(100):
        want["u%d" % ((b * 100 + i) % 1000)] = (b + i) % 2 == 0
r = urllib.request.Request("http://127.0.0.1:%d/indexes/people/search" % port,
                           data=json.dumps({"q": "", "filter": "online = true", "limit": 1000}).encode(),
                           headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
got = {h["id"] for h in json.loads(urllib.request.urlopen(r).read())["hits"]}
print(got == {k for k, v in want.items() if v})
PY
)" "True"

same "a field that is not live is refused" \
    "$(api "$P" PATCH /indexes/people/x-socketley-live --data '[{"id":"u1","name":"x"}]' | jq_py 'print(d.get("code"))')" "bad_request"
same "and a value that is no string, boolean or null" \
    "$(api "$P" PATCH /indexes/people/x-socketley-live --data '[{"id":"u1","online":[1]}]' | jq_py 'print(d.get("code"))')" "bad_request"

# Two shards, each answering searches from its own copies of the partitions: a change reaches both, through shard 0
# as every write does, whichever shard took it.
printf 'people private pk=id search=name live=online partitions=2\n' > "$T/schema2"
"$BIN" create search s2 -p "$P2" --keys "$T/keys" --dir "$T/s2" --schema "$T/schema2" --shards 2 -s >/dev/null 2>&1 \
    || bad "create search s2" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P2"
wait_task "$P2" "$(api "$P2" POST /indexes/people/documents --data-binary @"$T/docs.json" | task_of)" >/dev/null
count2() { api "$P2" POST /indexes/people/search --data "{\"q\":\"\",\"filter\":\"online = true\",\"limit\":0}" | jq_py 'print(d.get("estimatedTotalHits"))'; }
same "on two shards the documents' values seed the field" "$(count2)" "10"
api "$P2" PATCH /indexes/people/x-socketley-live --data '[{"id":"u700","online":true},{"id":"u701","online":true},{"id":"u2","online":false}]' >/dev/null
# Each search may land on either shard: twenty in a row agree once the change has reached both.
got=""; for _ in $(seq 1 50); do got=$(for _ in $(seq 1 20); do count2; done | sort -u | tr '\n' ' '); [ "$got" = "11 " ] && break; sleep 0.1; done
same "a change made on two shards is seen by every shard's searches" "$got" "11 "
# Written again with the value its text had before (false), u700 keeps the live one on both shards: the field is its
# source's, the writing shard's copy and the reading one's alike.
wait_task "$P2" "$(api "$P2" POST /indexes/people/documents --data '[{"id":"u700","name":"user seven hundred","online":false}]' | task_of)" >/dev/null
sleep 0.5
got=$(for _ in $(seq 1 20); do count2; done | sort -u | tr '\n' ' ')
same "and kept by both shards when the document is written again with its old text value" "$got" "11 "

# Presence from any runtime: a server's script sets online as a client says who it is, offline as it goes, through
# socketley.search.live as PATCH x-socketley-live takes it.
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done; }
wait_task "$P" "$(api "$P" POST /indexes/people/documents --data '[{"id":"lua1","name":"lua one","online":false}]' | task_of)" >/dev/null
cat > "$T/presence.lua" <<'LUA'
local who = {}
function on_client_message(id, msg)
    local name = msg:match("^hello (%S+)")
    if not name then return end
    who[id] = name
    local r, code = socketley.search.live("s", "people", name, "online", true)
    self.send(id, r and ("online " .. tostring(r.applied)) or ("err " .. tostring(code)))
end
function on_disconnect(id)
    local name = who[id]
    who[id] = nil
    -- The batch form, with a callback, as a disconnect's hook does not wait.
    if name then socketley.search.live("s", "people", { { _id = name, online = false } }, function() end) end
end
LUA
"$BIN" create server pres -p "$P3" --lua "$T/presence.lua" -s >/dev/null 2>&1 || bad "create server" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$P3) 2>/dev/null && break; sleep 0.1; done
cat > "$T/presence.py" <<'PY'
import json, socket, sys, time, urllib.request
port, sport, key = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
def online():
    r = urllib.request.Request("http://127.0.0.1:%d/indexes/people/search" % port,
                               data=json.dumps({"q": "lua", "filter": "online = true", "limit": 10}).encode(),
                               headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    return [h["id"] for h in json.loads(urllib.request.urlopen(r).read())["hits"]]
s = socket.create_connection(("127.0.0.1", sport), 10)
s.settimeout(10)
s.sendall(b"hello lua1\n")
buf = b""
while b"\n" not in buf:
    d = s.recv(4096)
    if not d:
        break
    buf += d
line = buf.partition(b"\n")[0].decode()
print("ok the script's socketley.search.live is taken" if line == "online 1" else "bad live call: %r" % line)
print("ok a client connected is online" if online() == ["lua1"] else "bad online after connect: %r" % online())
s.close()
got = None
for _ in range(100):
    got = online()
    if not got:
        break
    time.sleep(0.1)
print("ok and offline once it went" if not got else "bad online after disconnect: %r" % got)
PY
tally < <(python3 "$T/presence.py" "$P" "$P3" "$SKEY" 2>&1)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 15 ] || exit 1
