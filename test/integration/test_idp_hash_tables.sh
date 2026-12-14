#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# An idp runtime of four shards under many sign-ins at once holds no more scrypt tables, all shards together, than its
# hashing slots use, during the load and after it: a hasher for each slot, homed in one shard, answers the password
# checks of every shard, and the loop of the asking shard waits for the answer on the ring itself.
#
# What each part would catch:
#   * each shard hashing its own checks and keeping tables of its own, four shards holding twice what the slots use
#   * a check of one shard never answered, or answered wrong, while another shard's hasher makes the batches
#   * a thread of the asking shard woken for each answer to wake its loop in turn (kernel 6.7 and later)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { [ "$2" = "$3" ] && ok || bad "$1" "got '$2', want '$3'"; }
up() { for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/jwks")" = 200 ] && return 0; sleep 0.1; done; return 1; }
sum_of() { awk -F: -v k="$1" '$1 == k { n += $2 } END { print n + 0 }'; }

echo "=== Integration: an idp of four shards holds the scrypt tables of its slots, no more ==="
daemon_isolate idphashtables
PI=$((SL_PORT_BASE + 2268))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create idp auth -p "$PI" --issuer "http://127.0.0.1:$PI" --shards 4 -s >/dev/null 2>&1 \
    && ok || bad "an idp runtime of four shards is made" "$(tail -3 "$SOCKETLEY_DLOG")"
up "$PI" || bad "and answers" "$(tail -3 "$SOCKETLEY_DLOG")"
# Eight accounts and an address for each client, as five sign-ins at once from one address bar it.
made=0
for i in 0 1 2 3 4 5 6 7; do
    "$BIN" idp-user auth add "user$i" --password "password-of-$i" >/dev/null 2>&1 && made=$((made + 1))
done
expect "eight accounts are made" "$made" 8

# The tables, summed over the shards, every 0.3 s while 32 clients sign in for four seconds and once after.
python3 - "$PI" "$BIN" "$SOCKETLEY_DPID" > "$SOCKETLEY_TMPD/load" 2>&1 <<'PY'
import sys, threading, time, subprocess, http.client, urllib.parse, collections, os
pi, skl, dpid = int(sys.argv[1]), sys.argv[2], sys.argv[3]
def stat(key):
    out = subprocess.run([skl, "stats", "auth"], capture_output=True, text=True).stdout
    return sum(int(l.split(":")[1]) for l in out.splitlines() if l.startswith(key + ":"))
def tables():
    return stat("hash_tables_bytes")
def kids(p):
    try:
        return [int(x) for x in open(f"/proc/{p}/task/{p}/children").read().split()]
    except OSError:
        return []
def hash_waits():
    # The times the shards' hashing threads (idp-hash) went to sleep, the hashers (idp-hasher) apart.
    n = 0
    for p in [q for k in kids(dpid) for q in [k] + kids(k)]:
        for t in os.listdir(f"/proc/{p}/task") if os.path.isdir(f"/proc/{p}/task") else []:
            try:
                if open(f"/proc/{p}/task/{t}/comm").read().strip() != "idp-hash":
                    continue
                n += int(next(l for l in open(f"/proc/{p}/task/{t}/status") if l.startswith("voluntary_ctxt_switches")).split()[1])
            except (OSError, StopIteration):
                pass
    return n
waits0 = hash_waits()
codes, why, stop = [], [], time.time() + 4
def client(i):
    while time.time() < stop:
        c = http.client.HTTPConnection("127.0.0.1", pi, timeout=30, source_address=(f"127.0.0.{2 + i}", 0))
        c.request("POST", "/login", urllib.parse.urlencode(dict(rd="/", username=f"user{i % 8}", password=f"password-of-{i % 8}")),
                  {"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        codes.append(r.status)
        body = r.read()
        if r.status == 429 and not why:
            why.append(body[-300:])
        c.close()
ts = [threading.Thread(target=client, args=(i,)) for i in range(32)]
for t in ts: t.start()
most = 0
while any(t.is_alive() for t in ts):
    most = max(most, tables()); time.sleep(0.3)
time.sleep(0.6)
print("signins", len(codes), "good", sum(1 for c in codes if c in (302, 303)), dict(collections.Counter(codes)), why[:1])
print("most", most)
print("after", tables())
print("hashwaits", hash_waits() - waits0)
print("onloop", stat("checks_on_loop"), "handed", stat("checks_handed"))
PY
n=$(awk '$1 == "signins" { print $2 }' "$SOCKETLEY_TMPD/load")
good=$(awk '$1 == "signins" { print $4 }' "$SOCKETLEY_TMPD/load")
most=$(awk '$1 == "most" { print $2 }' "$SOCKETLEY_TMPD/load")
after=$(awk '$1 == "after" { print $2 }' "$SOCKETLEY_TMPD/load")
[ -n "$n" ] && [ "$n" -gt 32 ] && ok || bad "32 clients sign in, again and again" "$(tail -3 "$SOCKETLEY_TMPD/load")"
[ -n "$good" ] && [ "$good" = "$n" ] && ok || bad "every sign-in is let in" "$(grep signins "$SOCKETLEY_TMPD/load")"
echo "  $n sign-ins; scrypt tables over the shards: at most $most bytes during the load, $after after it"
# Four slots (a core each, at most four), each a table of four hashes: 4 x (64 MiB and 8 KiB, in 2 MiB pages).
limit=$((4 * 66 * 1024 * 1024))
[ -n "$most" ] && [ "$most" -gt 0 ] && [ "$most" -le "$limit" ] && ok \
    || bad "the shards together hold no more tables than four slots use, during the load" "$most > $limit"
[ -n "$after" ] && [ "$after" -gt 0 ] && [ "$after" -le "$limit" ] && ok \
    || bad "nor after it" "$after > $limit"
# On a kernel that waits on a word for the ring, the loop takes each answer: no thread of the shard wakes between.
waits=$(awk '$1 == "hashwaits" { print $2 }' "$SOCKETLEY_TMPD/load")
onloop=$(awk '$1 == "onloop" { print $2 }' "$SOCKETLEY_TMPD/load")
handed=$(awk '$1 == "onloop" { print $4 }' "$SOCKETLEY_TMPD/load")
echo "  checks answered on the loop $onloop, handed to a thread $handed; the shards' hashing threads slept $waits times"
kmaj=$(uname -r | cut -d. -f1); kmin=$(uname -r | cut -d. -f2)
if [ "$kmaj" -gt 6 ] || { [ "$kmaj" -eq 6 ] && [ "$kmin" -ge 7 ]; }; then
    [ -n "$onloop" ] && [ $((onloop + handed)) -ge "$n" ] && [ "$handed" -le $((n / 10)) ] && ok \
        || bad "each check is answered to the asking shard's loop" "$onloop on the loop, $handed handed over, of $n"
    [ -n "$waits" ] && [ "$waits" -lt $((n / 4)) ] && ok \
        || bad "no thread of the asking shard wakes for an answer" "$waits sleeps of the idp-hash threads over $n sign-ins"
fi
threads=0
for p in $(pgrep -P "$SOCKETLEY_DPID" 2>/dev/null) $(pgrep -P "$(pgrep -P "$SOCKETLEY_DPID" | tr '\n' ',' | sed 's/,$//')" 2>/dev/null); do
    threads=$((threads + $(grep -lx 'idp-hasher' /proc/"$p"/task/*/comm 2>/dev/null | wc -l)))
done
expect "a hasher for each slot, over the four shards" "$threads" 4

echo ""
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
