#!/usr/bin/env bash
# Integration test: the RESP3 clients -- node-redis 5 and Rueidis -- see the cache as they see redis-server 8
#
# ─── WHY THIS FILE EXISTS ───────────────────────────────────────────────────
#
# A client that speaks RESP3 decodes by type and builds its own caching on
# CLIENT TRACKING: Rueidis refuses a server without both, node-redis 5 keeps a
# client-side cache that its invalidation pushes empty.  What the wire looks
# like is compared elsewhere (test_cache_resp3_vs_redis.sh); this file runs
# the libraries themselves, the same session against a redis-server of its own
# and against the cache, and their outputs must be the same line for line.
# The libraries live outside the suite: SOCKETLEY_COMPAT_NODE names a folder
# whose node_modules holds redis@5 and SOCKETLEY_COMPAT_GO a Go module that
# requires github.com/redis/rueidis; each part is skipped without its client.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the connection not made: HELLO 3 or CLIENT TRACKING refused, an answer to
#     either the library cannot read
#   * a reply decoded into another type: a hash, a set, a score
#   * a cached GET served stale after another connection wrote its key: the
#     invalidation push missing or not read by the library
#   * a cached GET not a cache hit the second time: the tracking reply or the
#     CACHING YES transaction the library sends answered wrong
#   * a published message not delivered as RESP3 delivers it
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

NODE_DIR="${SOCKETLEY_COMPAT_NODE:-$HOME/.local/share/socketley-test/compat/node}"
GO_DIR="${SOCKETLEY_COMPAT_GO:-$HOME/.local/share/socketley-test/compat/go}"

echo "=== Integration: RESP3 clients against the cache and a real redis-server ==="
if ! command -v redis-server >/dev/null 2>&1; then
    echo "  SKIP: redis-server is required"
    echo "  Results: 0/0 passed (0 failed)"
    exit 0
fi
HAVE_NODE=0; HAVE_GO=0
command -v node >/dev/null 2>&1 && [ -d "$NODE_DIR/node_modules/redis" ] && HAVE_NODE=1
command -v go >/dev/null 2>&1 && [ -f "$GO_DIR/go.mod" ] && grep -q rueidis "$GO_DIR/go.mod" && HAVE_GO=1
if [ $HAVE_NODE -eq 0 ] && [ $HAVE_GO -eq 0 ]; then
    echo "  SKIP: neither node-redis 5 ($NODE_DIR) nor Rueidis ($GO_DIR) is installed"
    echo "  Results: 0/0 passed (0 failed)"
    exit 0
fi

# Read before the home moves: Go would fill a module cache under the test's own home again on every run, from the
# network, and leave it read-only where no cleanup can delete it.
GO_MODCACHE=""; GO_BUILDCACHE=""
if [ $HAVE_GO -eq 1 ]; then
    GO_MODCACHE=$(go env GOMODCACHE 2>/dev/null); GO_BUILDCACHE=$(go env GOCACHE 2>/dev/null)
fi
daemon_isolate resp3cli
RP=$((SL_PORT_BASE + 1660))
P=$((SL_PORT_BASE + 1662))
RDIR=$SOCKETLEY_TMPD/redis
mkdir -p "$RDIR"
cleanup() {
    [ -f "$RDIR/redis.pid" ] && kill "$(cat "$RDIR/redis.pid")" 2>/dev/null
    daemon_stop
}
trap cleanup EXIT
redis-server --port "$RP" --bind 127.0.0.1 --save "" --appendonly no --daemonize yes \
             --dir "$RDIR" --pidfile "$RDIR/redis.pid" --logfile "$RDIR/redis.log" >/dev/null
daemon_start "$BIN"
"$BIN" create cache r3cli -p "$P" -s >/dev/null 2>&1
for _ in $(seq 1 100); do
    redis-cli -p "$P" ping 2>/dev/null | grep -q PONG && redis-cli -p "$RP" ping 2>/dev/null | grep -q PONG && break
    sleep 0.1
done

PASS=0; FAIL=0
compare() {   # <label> <redis output> <socketley output>
    local n=0 a b
    while IFS= read -r a && IFS= read -r b <&3; do
        n=$((n + 1))
        if [ "$a" = "$b" ]; then PASS=$((PASS + 1))
        else FAIL=$((FAIL + 1)); echo "  FAIL [$1 $n] | redis: $a | socketley: $b"; fi
    done < <(printf '%s\n' "$2") 3< <(printf '%s\n' "$3")
    local la lb
    la=$(printf '%s\n' "$2" | wc -l); lb=$(printf '%s\n' "$3" | wc -l)
    if [ "$la" -ne "$lb" ] || [ "$la" -lt 3 ]; then
        FAIL=$((FAIL + 1)); echo "  FAIL [$1 lines] | redis: $la lines | socketley: $lb lines"
    fi
}

if [ $HAVE_NODE -eq 1 ]; then
    cat > "$SOCKETLEY_TMPD/session.js" <<'JSEOF'
const { createClient } = require('redis');
const port = process.argv[2];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
(async () => {
  const out = (k, v) => console.log(k + ' ' + JSON.stringify(v));
  const c = createClient({ url: `redis://127.0.0.1:${port}`, RESP: 3,
                           clientSideCache: { ttl: 0, maxEntries: 0, recordStats: true } });
  c.on('error', (e) => out('error', String(e)));
  await c.connect();
  const w = createClient({ url: `redis://127.0.0.1:${port}`, RESP: 3 });
  await w.connect();
  await w.flushAll();
  await w.hSet('h', { f: 'v', g: 'w' }); await w.sAdd('s', ['a', 'b']); await w.zAdd('z', [{ score: 2.5, value: 'b' }]);
  out('hgetall', await c.hGetAll('h'));
  out('smembers', [...(await c.sMembers('s'))].sort());
  out('zscore', await c.zScore('z', 'b'));
  out('get miss', await c.get('nokey'));
  await w.set('cached', '1');
  out('cached first', await c.get('cached'));
  out('cached second', await c.get('cached'));
  await w.set('cached', '2'); await sleep(300);
  out('cached after a write elsewhere', await c.get('cached'));
  // Kept only where an invalidation can empty it: a server without tracking makes every read a miss.
  const st = c.clientSideCache.stats();
  out('cache hits', st.hitCount);
  out('cache misses', st.missCount);
  const sub = c.duplicate(); await sub.connect();
  const got = [];
  await sub.subscribe('ch', (m, ch) => got.push([ch, m]));
  await w.publish('ch', 'hello'); await sleep(300);
  out('message', got);
  await sub.quit(); await c.quit(); await w.quit();
})().catch((e) => { console.log('fatal ' + e); process.exit(1); });
JSEOF
    # A script resolves its require()s from where it lies, so the library is named by NODE_PATH.
    a=$(NODE_PATH="$NODE_DIR/node_modules" timeout 60 node "$SOCKETLEY_TMPD/session.js" "$RP" 2>&1)
    b=$(NODE_PATH="$NODE_DIR/node_modules" timeout 60 node "$SOCKETLEY_TMPD/session.js" "$P" 2>&1)
    # Two runs that failed alike agree about nothing: each must have got as far as its last line.
    for side in "$a" "$b"; do
        grep -q '^message ' <<<"$side" && continue
        FAIL=$((FAIL + 1)); echo "  FAIL [node-redis did not run] | $(head -3 <<<"$side" | tr '\n' ' ')"
    done
    compare "node-redis $(cd "$NODE_DIR" && node -e 'console.log(require("redis/package.json").version)')" "$a" "$b"
else
    echo "  SKIP: node-redis 5 is not installed ($NODE_DIR)"
fi

if [ $HAVE_GO -eq 1 ]; then
    mkdir -p "$SOCKETLEY_TMPD/rue"
    cp "$GO_DIR/go.mod" "$GO_DIR/go.sum" "$SOCKETLEY_TMPD/rue/" 2>/dev/null
    cat > "$SOCKETLEY_TMPD/rue/main.go" <<'GOEOF'
package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/redis/rueidis"
)

func main() {
	addr := "127.0.0.1:" + os.Args[1]
	ctx := context.Background()
	c, err := rueidis.NewClient(rueidis.ClientOption{InitAddress: []string{addr}})
	if err != nil {
		fmt.Println("connect", err)
		return
	}
	defer c.Close()
	w, _ := rueidis.NewClient(rueidis.ClientOption{InitAddress: []string{addr}, DisableCache: true})
	defer w.Close()
	w.Do(ctx, w.B().Flushall().Build())
	w.Do(ctx, w.B().Hset().Key("h").FieldValue().FieldValue("f", "v").FieldValue("g", "w").Build())
	w.Do(ctx, w.B().Sadd().Key("s").Member("a", "b").Build())
	w.Do(ctx, w.B().Zadd().Key("z").ScoreMember().ScoreMember(2.5, "b").Build())
	h, err := c.Do(ctx, c.B().Hgetall().Key("h").Build()).AsStrMap()
	fmt.Println("hgetall", h, err)
	s, err := c.Do(ctx, c.B().Smembers().Key("s").Build()).AsStrSlice()
	sort.Strings(s)
	fmt.Println("smembers", s, err)
	z, err := c.Do(ctx, c.B().Zscore().Key("z").Member("b").Build()).AsFloat64()
	fmt.Println("zscore", z, err)
	w.Do(ctx, w.B().Set().Key("cached").Value("1").Build())
	for _, label := range []string{"first", "second"} {
		r := c.DoCache(ctx, c.B().Get().Key("cached").Cache(), time.Minute)
		v, err := r.ToString()
		fmt.Println("cached", label, v, err, "hit", r.IsCacheHit())
	}
	w.Do(ctx, w.B().Set().Key("cached").Value("2").Build())
	time.Sleep(300 * time.Millisecond)
	r := c.DoCache(ctx, c.B().Get().Key("cached").Cache(), time.Minute)
	v, err := r.ToString()
	fmt.Println("cached after a write elsewhere", v, err, "hit", r.IsCacheHit())
	hc := c.DoCache(ctx, c.B().Hgetall().Key("h").Cache(), time.Minute)
	hm, err := hc.AsStrMap()
	fmt.Println("cached hgetall", hm, err)
	got := make(chan string, 1)
	sub := c.B().Subscribe().Channel("ch").Build()
	go c.Receive(ctx, sub, func(m rueidis.PubSubMessage) { got <- m.Channel + " " + m.Message })
	time.Sleep(200 * time.Millisecond)
	w.Do(ctx, w.B().Publish().Channel("ch").Message("hello").Build())
	select {
	case m := <-got:
		fmt.Println("message", m)
	case <-time.After(2 * time.Second):
		fmt.Println("message none")
	}
}
GOEOF
    ( cd "$SOCKETLEY_TMPD/rue" && GOMODCACHE="$GO_MODCACHE" GOCACHE="$GO_BUILDCACHE" GOFLAGS=-mod=mod go build -o rue . ) > "$SOCKETLEY_TMPD/rue/build.log" 2>&1 ||
        cat "$SOCKETLEY_TMPD/rue/build.log"
    if [ -x "$SOCKETLEY_TMPD/rue/rue" ]; then
        a=$(timeout 60 "$SOCKETLEY_TMPD/rue/rue" "$RP" 2>&1)
        b=$(timeout 60 "$SOCKETLEY_TMPD/rue/rue" "$P" 2>&1)
        compare "rueidis" "$a" "$b"
    else
        FAIL=$((FAIL + 1)); echo "  FAIL [rueidis build]"
    fi
else
    echo "  SKIP: Rueidis is not installed ($GO_DIR)"
fi

echo ""
echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
