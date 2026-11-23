#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# NATS's key-value buckets and object stores on a stream (P4), as nats-py makes them, and NATS over --web's WebSocket
# at /~nats, on one shard and on two (where a shard other than 0 bridges the client to shard 0's NATS front).
#
# What each part would catch:
#   * a KV get not the newest, an update with an old revision or a create of a present key taken
#   * history past max_msgs_per_subject kept, keys listing deleted keys, a delete or purge not seen by get
#   * a watcher of a bucket missing a put (a push consumer delivering before its subject is subscribed)
#   * an object of several chunks not read back whole, list or delete wrong
#   * /~nats not upgrading, or its frames not reaching the NATS front and back
#   * a published subject with a wildcard in it refused to a client that is not pedantic: nats.go (natscli's
#     `kv ls`, `object ls`) creates its consumers on $JS.API.CONSUMER.CREATE.<stream>.<name>.<filter> and closes
#     the connection on that -ERR; a pedantic client still told
#   * a TCP client not served after a WebSocket client came: the front numbered its clients over conn_server's
#     own key, and a bridged client's number put every later TCP connection out of its conn_server's reach
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"

echo "=== Integration: JetStream KV, object store and NATS over WebSocket ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
python3 -c "import nats, aiohttp" 2>/dev/null || { echo "  SKIP: nats-py and aiohttp are required"; exit 0; }
daemon_isolate streamnatskv
T=$SOCKETLEY_TMPD
trap 'daemon_stop' EXIT
daemon_start "$BIN"
printf 'ops opsadminkey0123456789 admin\n' > "$T/keys"; chmod 600 "$T/keys"
for shards in 1 2; do
    PK=$((SL_PORT_BASE + 1750 + 10 * shards)); PN=$((PK + 5)); PW=$((PK + 6))
    "$BIN" create stream "kv$shards" -p "$PK" --nats "$PN" --web "$PW" --shards "$shards" --keys "$T/keys" \
        --dir "$T/data$shards" -s >/dev/null 2>&1 && ok || bad "the stream of $shards shard(s) is made" "$(tail -3 "$SOCKETLEY_DLOG")"
    for q in "$PN" "$PW"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
    echo "  -- $shards shard(s)"
    tally_to_end < <(timeout 120 python3 -u - "$PN" "$PK" "$PW" 2>&1 <<'PY'
import asyncio, sys, os
import nats
from nats.js.errors import KeyWrongLastSequenceError, KeyNotFoundError
port, web = int(sys.argv[1]), int(sys.argv[3])
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)[:600]), flush=True)

async def main():
    nc = await nats.connect("nats://127.0.0.1:%d" % port, user="ops", password="opsadminkey0123456789")
    js = nc.jetstream()
    kv = await js.create_key_value(bucket="cfg", history=3)
    r1 = await kv.put("a", b"1")
    r2 = await kv.put("a", b"2")
    e = await kv.get("a")
    check("kv get newest", e.value == b"2" and e.revision == r2, (e.value, e.revision, r2))
    r3 = await kv.update("a", b"3", last=r2)
    try:
        await kv.update("a", b"x", last=r1)
        check("kv update with an old revision refused", False)
    except KeyWrongLastSequenceError:
        check("kv update with an old revision refused", True)
    await kv.create("b", b"bee")
    try:
        await kv.create("b", b"again")
        check("kv create of an existing key refused", False)
    except Exception as ex:
        check("kv create of an existing key refused", True)
    await kv.put("a", b"4")
    hist = await kv.history("a")
    check("kv history kept to 3", [h.value for h in hist] == [b"2", b"3", b"4"], [h.value for h in hist])
    keys = sorted(await kv.keys())
    check("kv keys", keys == ["a", "b"], keys)
    await kv.delete("b")
    try:
        await kv.get("b")
        check("kv deleted key gone", False)
    except KeyNotFoundError:
        check("kv deleted key gone", True)
    w = await kv.watchall()
    first = await w.updates(timeout=2)
    await kv.put("c", b"see")
    seen = []
    for _ in range(4):
        try:
            u = await w.updates(timeout=2)
        except Exception:
            break
        if u is None:
            continue
        seen.append((u.key, u.value))
        if u.key == "c":
            break
    check("kv watch sees a new put", ("c", b"see") in seen, (first, seen))
    await w.stop()
    await kv.purge("a")
    try:
        await kv.get("a")
        check("kv purge", False)
    except KeyNotFoundError:
        check("kv purge", True)
    # object store
    obs = await js.create_object_store(bucket="files")
    data = os.urandom(300000)
    await obs.put("blob", data)
    got = await obs.get("blob")
    check("object put/get 300 KB", got.data == data, len(got.data or b""))
    lst = await obs.list()
    check("object list", [o.name for o in lst] == ["blob"], [o.name for o in lst])
    await obs.delete("blob")
    try:
        g = await obs.get("blob")
        check("object deleted", False, g.info)
    except Exception:
        check("object deleted", True)
    await nc.close()
    if web:
        wc = await nats.connect("ws://127.0.0.1:%d/~nats" % web, user="ops", password="opsadminkey0123456789")
        sub = await wc.subscribe("hello.*")
        await wc.publish("hello.ws", b"over a websocket")
        msg = await sub.next_msg(timeout=3)
        check("NATS over --web's WebSocket", msg.data == b"over a websocket", msg.data)
        kvw = await wc.jetstream().key_value("cfg")
        e = await kvw.get("c")
        check("KV through the WebSocket", e.value == b"see", e.value)
        await wc.close()
    # A consumer made as nats.go makes an ordered one, its filter in the subject; then a pedantic client's wildcard.
    async def raw(pedantic, lines, until):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        await r.readline()
        w.write(('CONNECT {"verbose":false,"pedantic":%s,"headers":true,"user":"ops","pass":"opsadminkey0123456789"}'
                 '\r\n' % ("true" if pedantic else "false")).encode() + lines + b"PING\r\n")
        await w.drain()
        got = b""
        try:
            while until not in got:
                got += await asyncio.wait_for(r.read(65536), 5)
        except Exception as e:
            got += b" [" + repr(e).encode() + b"]"
        w.close()
        return got
    cfg = (b'{"stream_name":"KV_cfg","config":{"deliver_policy":"last_per_subject","ack_policy":"none",'
           b'"max_deliver":1,"filter_subject":"$KV.cfg.>","replay_policy":"instant","flow_control":true,'
           b'"idle_heartbeat":5000000000,"headers_only":true,"deliver_subject":"_INBOX.rawd","mem_storage":true}}')
    got = await raw(False, b"SUB _INBOX.rawr 1\r\nSUB _INBOX.rawd 2\r\nPUB $JS.API.CONSUMER.CREATE.KV_cfg.rawc.$KV.cfg.> "
                    b"_INBOX.rawr %d\r\n%s\r\n" % (len(cfg), cfg), b"PONG")
    # Each key's newest, headers only, on the deliver subject's sid 2 under the message's own subject.
    check("a consumer made on CONSUMER.CREATE.<stream>.<name>.<filter> (nats.go's ordered consumer)",
          b"-ERR" not in got and b"consumer_create_response" in got and b"HMSG $KV.cfg.c 2 $JS.ACK.KV_cfg.rawc." in got,
          got[-600:])
    got = await raw(True, b"PUB wild.> 0\r\n\r\n", b"PONG")
    check("a pedantic client's wildcard publish refused", b"Invalid Publish Subject" in got, got[:300])

asyncio.run(main())
print("end")
PY
)
done

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
