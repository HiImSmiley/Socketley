#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: socketley.search, a script of another runtime searching and filling a search runtime's indexes
# through the Meilisearch API it serves, waiting in a callback that can and calling back where it cannot.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a write answered before its task is done although the script asked to wait, or never answered
#   * a search, a facet search or a multi-search not reaching the index, or its result not read back as a table
#   * a document fetched, a setting changed or documents deleted (by id or by filter) not as the API does
#   * an error not given as nil, Meilisearch's code and its message; a runtime that is no search runtime not named
#   * a script asked for a key: a script is the operator's own code, as socketley.db's is
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate search_lua
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE+1970))
PS=$((SL_PORT_BASE+1971))
trap daemon_stop EXIT

echo "=== Integration: socketley.search from a script ==="
daemon_start "$BIN"
printf 'admin masterKey0123456789 admin\n' > "$T/keys"
"$BIN" create search find -p "$PF" --keys "$T/keys" --dir "$T/idx" -s >/dev/null 2>&1 \
    && ok "the search runtime is made and started" || bad "search runtime" "$(tail -3 "$SOCKETLEY_DLOG")"

cat > "$T/server.lua" <<'LUA'
local function say(id, ...) local t = {} for i, v in ipairs({...}) do t[i] = tostring(v) end self.send(id, table.concat(t, " ")) end
local function ids(r)
    local out = {}
    for _, h in ipairs(r.hits) do out[#out + 1] = tostring(h.id) end
    return table.concat(out, ",")
end
function on_client_message(client_id, msg)
    local w = {}
    for x in msg:gmatch("%S+") do w[#w + 1] = x end
    local S = socketley.search
    if w[1] == "add" then
        local t, code, message = S.add("find", "movies", {
            { id = 1, title = "Wonder Woman", genre = "Action" },
            { id = 2, title = "Carol", genre = "Drama" },
            { id = 3, title = "Wonderland", genre = "Drama" },
            { id = 4, title = "The Lazy Gardener", genre = "Comedy" } }, { wait = true })
        if not t then return say(client_id, "err", code, message) end
        say(client_id, "task", t.status, t.type, t.details.indexedDocuments)
    elseif w[1] == "search" then
        local r, code = S.search("find", "movies", { q = w[2] })
        if not r then return say(client_id, "err", code) end
        say(client_id, "hits", ids(r), r.estimatedTotalHits)
    elseif w[1] == "get" then
        local d, code = S.get("find", "movies", tonumber(w[2]))
        if not d then return say(client_id, "err", code) end
        say(client_id, "doc", d.title)
    elseif w[1] == "settings" then
        local t, code = S.settings("find", "movies", { filterableAttributes = { "genre" } }, { wait = true })
        if not t then return say(client_id, "err", code) end
        local s = S.settings("find", "movies")
        say(client_id, "settings", t.status, s.filterableAttributes[1])
    elseif w[1] == "facet" then
        local r, code = S.facet_search("find", "movies", "genre", "dra")
        if not r then return say(client_id, "err", code) end
        say(client_id, "facet", r.facetHits[1].value, r.facetHits[1].count)
    elseif w[1] == "filter" then
        local r, code = S.search("find", "movies", { q = "", filter = "genre = Drama", sort = nil })
        if not r then return say(client_id, "err", code) end
        say(client_id, "hits", ids(r), r.estimatedTotalHits)
    elseif w[1] == "multi" then
        local r, code = S.multi("find", { { indexUid = "movies", q = "wonder" } }, { federation = true })
        if not r then return say(client_id, "err", code) end
        say(client_id, "multi", #r.hits, r.hits[1]._federation.indexUid)
    elseif w[1] == "del" then
        local t, code = S.delete("find", "movies", { 2 }, { wait = true })
        if not t then return say(client_id, "err", code) end
        local d, gone = S.get("find", "movies", 2)
        say(client_id, "del", t.status, tostring(d), gone)
    elseif w[1] == "delfilter" then
        local t, code = S.delete("find", "movies", { filter = "genre = Comedy" }, { wait = true })
        if not t then return say(client_id, "err", code) end
        say(client_id, "delfilter", t.status, t.details.deletedDocuments)
    elseif w[1] == "nowait" then
        local t, code = S.update("find", "movies", { { id = 1, year = 2017 } })
        if not t then return say(client_id, "err", code) end
        local uid = t.taskUid
        -- Asked until it ends, for at most 8 s of the callback's 10 s: under load it takes longer than a count of asks.
        local done
        local deadline = os.time() + 8
        repeat
            done = S.task("find", uid)
        until done.status == "succeeded" or done.status == "failed" or os.time() > deadline
        say(client_id, "nowait", t.status, done.status, done.type)
    elseif w[1] == "cb" then
        S.search("find", "movies", { q = "wonder" }, function(r, code)
            say(client_id, "cb", r and ids(r) or tostring(code))
        end)
    elseif w[1] == "noindex" then
        local r, code, message = S.search("find", "nosuch", { q = "x" })
        say(client_id, "noindex", tostring(r), code, message ~= nil and #message > 0)
    elseif w[1] == "noruntime" then
        local r, why = S.search("nosuchruntime", "movies", { q = "x" })
        say(client_id, "noruntime", tostring(r), why)
    elseif w[1] == "usage" then
        local r, e = S.search("find")
        say(client_id, "usage", tostring(r), tostring(e):match("^usage") ~= nil)
    end
end
LUA
"$BIN" create server sv -p "$PS" --lua "$T/server.lua" -s >/dev/null 2>&1 \
    && ok "a server whose script uses socketley.search is made" || bad "server" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$PS) 2>/dev/null && break; sleep 0.1; done

cat > "$T/t.py" <<'PY'
import socket, sys
port = int(sys.argv[1])
def lines(msgs):
    s = socket.create_connection(("127.0.0.1", port), 10)
    s.settimeout(10)
    out, buf = [], b""
    for m in msgs:
        s.sendall((m + "\n").encode())
        while b"\n" not in buf:
            d = s.recv(4096)
            if not d:
                break
            buf += d
        line, _, buf = buf.partition(b"\n")
        out.append(line.decode())
    s.close()
    return out
def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r want %r" % (got, want)))
r = lines(["add", "search wonder", "search wondr", "get 2", "settings", "facet", "filter", "multi", "del",
           "delfilter", "nowait", "cb", "noindex", "noruntime", "usage"])
check("an add that waits answers its task done", r[0], "task succeeded documentAdditionOrUpdate 4")
check("a search reads the hits back as a table", r[1], "hits 1,3 2")
check("a typo finds the word", r[2], "hits 1,3 2")
check("a document is fetched by its id", r[3], "doc Carol")
check("a setting changed waits for its task, and is read back", r[4], "settings succeeded genre")
check("a facet search", r[5], "facet Drama 2")
check("a filter", r[6], "hits 2,3 2")
check("a multi-search with federation", r[7], "multi 2 movies")
check("documents deleted by id: the task done, the document gone", r[8], "del succeeded nil document_not_found")
check("documents deleted by filter", r[9], "delfilter succeeded 1")
check("a write that does not wait answers enqueued, and its task is asked after", r[10],
      "nowait enqueued succeeded documentAdditionOrUpdate")
check("a call outside a callback that can wait answers through the callback passed last", r[11], "cb 1,3")
check("an index that is not: nil, Meilisearch's code and its message", r[12], "noindex nil index_not_found true")
check("a runtime that is not: nil and why", r[13], "noruntime nil no runtime of that name answers socketley.search")
check("a call short of its arguments answers nil and its usage", r[14], "usage nil true")
PY
tally < <(python3 "$T/t.py" "$PS" 2>&1)

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 17 ] || exit 1
