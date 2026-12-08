#!/usr/bin/env bash
# The pieces the search runtime's integration tests share: counting assertions, calling an API with the master key,
# waiting for tasks and for a count, and reading JSON with python3.  Sourced after lib_ports.sh and lib_daemon.sh.

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
same() { [ "$2" = "$3" ] && ok "$1" || bad "$1" "got $(printf %q "$2") want $(printf %q "$3")"; }

# The master key every test's --keys file holds.
SKEY=searchTestKey0123456789
search_keys() { printf 'admin %s admin\n' "$SKEY" > "$1"; }

# A call of the Meilisearch API on port $1: method, path, then curl's arguments.
api() { local port=$1 m=$2 p=$3; shift 3; curl -s -X "$m" -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$port$p" "$@"; }

# A Python expression over the JSON on stdin, `d`; prints what it prints, nothing when the input is not JSON.
jq_py() { python3 -c "import sys,json
try:
    d=json.load(sys.stdin)
except Exception:
    sys.exit(0)
$1" 2>/dev/null; }

# Waits for the runtime on port $1 to answer /health.
wait_health() { for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$1/health" && return 0; sleep 0.1; done; return 1; }

# Waits for task $2 on port $1 to end, at most 60 s; prints its status.  Ten seconds were too few for a large batch
# under a parallel suite's load, and what came after searched an index still being written.
wait_task() {
    local s="" end=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$end" ]; do
        s=$(api "$1" GET "/tasks/$2" | jq_py 'print(d.get("status",""))')
        [ "$s" = succeeded ] || [ "$s" = failed ] || [ "$s" = canceled ] && break
        sleep 0.05
    done
    echo "$s"
}

# The task uid a write's answer names.
task_of() { jq_py 'print(d.get("taskUid",""))'; }

# A cluster write as a client makes it: to the node the caller's leader() names, following a follower's 307 to the
# leader and asked again after a refusal (503 while there is none), so leadership moving under load loses no write.
# Prints the task uid, nothing after 100 refusals; each refusal goes to stderr. Needs the caller's leader and PORT.
leader_write() {
    local path=$1 data=$2 l a t
    for _ in $(seq 1 100); do
        l=$(leader); [ "$l" = none ] && { sleep 0.1; continue; }
        a=$(api "${PORT[$l]}" POST "$path" -L --data "$data"); t=$(task_of <<<"$a")
        [ -n "$t" ] && { echo "$t"; return 0; }
        echo "    (a write refused at $l: ${a:0:160})" >&2; sleep 0.1
    done
    return 1
}

# A write leader_write's way, then its task read on the node that took it and the write sent again when it ended failed
# (that node lost the leadership before a majority held it), as a client reading its task does. Prints the task uid.
leader_write_sure() {
    local path=$1 data=$2 l a t s rc
    for _ in $(seq 1 100); do
        l=$(leader); [ "$l" = none ] && { sleep 0.1; continue; }
        a=$(api "${PORT[$l]}" POST "$path" --data "$data"); rc=$?; t=$(task_of <<<"$a")
        [ -z "$t" ] && { echo "    (a write refused at $l, curl exit $rc: ${a:0:160})" >&2; sleep 0.1; continue; }
        s=$(wait_task "${PORT[$l]}" "$t")
        [ "$s" = succeeded ] && { echo "$t"; return 0; }
        echo "    (task $t taken at $l ended ${s:-unread}: written again)" >&2
    done
    echo "    (a write taken nowhere in 100 tries: the last leader found was $l)" >&2
    { "$BIN" ps -a; tail -20 "$SOCKETLEY_DLOG"; } 2>&1 | sed 's/^/    | /' >&2
    return 1
}

# The port of the node that leads now, waited for; the first node's while none does.
leader_port() {
    local l
    for _ in $(seq 1 150); do l=$(leader); [ "$l" != none ] && { echo "${PORT[$l]}"; return 0; }; sleep 0.1; done
    echo "${PORT[a]}"
}

# Waits until no task on port $1 is enqueued or processing.
wait_idle() {
    # 30 s, ten times that where the same work costs tens of times more (build_cost): 100 MB indexed under ASan.
    local until=$((SECONDS + 30 * ($(build_cost) > 10 ? 10 : $(build_cost))))
    while [ "$SECONDS" -lt "$until" ]; do
        [ "$(api "$1" GET '/tasks?statuses=enqueued,processing' | jq_py 'print(d.get("total",1))')" = 0 ] && return 0
        sleep 0.05
    done
    return 1
}

# Waits up to $4 tenths of a second (100) for index $2 on port $1 to hold $3 documents; prints what it holds.
wait_docs() {
    local n="" tries=${4:-100}
    for _ in $(seq 1 "$tries"); do
        n=$(api "$1" GET "/indexes/$2/stats" | jq_py 'print(d.get("numberOfDocuments",""))')
        [ "$n" = "$3" ] && break
        sleep 0.1
    done
    echo "$n"
}

# The ids of a search's hits, comma-separated, in order.
hit_ids() { jq_py 'print(",".join(str(h.get("id")) for h in d.get("hits",[])))'; }

# A line of `socketley stats` of runtime $1: the value of key $2.
stat_of() { "$BIN" stats "$1" 2>/dev/null | awk -F: -v k="$2" '$1==k {print substr($0, length(k)+2); exit}'; }

# The daemon killed and started again on the same state directory, which daemon_stop deletes; the log emptied
# first, as daemon_start waits for a line in it.
daemon_restart() {
    kill "$SOCKETLEY_DPID" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$SOCKETLEY_DPID" 2>/dev/null || true
    : > "$SOCKETLEY_DLOG"
    daemon_start "$BIN"
}
