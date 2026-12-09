#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The db's page in a browser, /_ui, and what it reads to draw itself, /_meta.
#
# What each check would catch:
#   * the page not shown to someone signed out, who has to reach it to sign in
#   * the page's script not running under its own Content-Security-Policy (the hash not the script's), or the storage
#     interface's style and helpers not put in where the page marks them
#   * a gzip answer that is not the page, or none when the browser takes one
#   * a browser that opens the database's address not sent to the page, or a program asking for JSON sent there too
#   * /_meta telling someone signed out, or an account, a collection the schema keeps from them, or any count of
#     documents, which would say how many of others' documents an owner collection holds
#   * /_meta telling a key less than the whole database: a collection only a document made, or a count that is wrong
#   * a wrong key taken at /_meta
#   * with --shards, a shard that answers the page or /_meta otherwise than the rest, or counts that never catch up
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: the db's page and what it reads ==="
daemon_isolate dbui
T=$SOCKETLEY_TMPD
PI=$((SL_PORT_BASE + 2014))
PD=$((SL_PORT_BASE + 2015))
P3=$((SL_PORT_BASE + 2016))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
cat > "$T/schema" <<EOF
chars     owner    level unique:name
posts     shared
scores    public   score
products  catalog  unique:sku price
sessions  owner    ttl:expires_at
secret    private
EOF
printf 'backend dbuibackendsecret0123456789\n' > "$T/keys"
chmod 600 "$T/keys"

"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1 \
    && ok || bad "the idp runtime is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create db data -p "$PD" --schema "$T/schema" --keys "$T/keys" --idp auth --idp-audience spa -s >/dev/null 2>&1 \
    && ok || bad "the db runtime is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create db many -p "$P3" --schema "$T/schema" --keys "$T/keys" --shards 3 -s >/dev/null 2>&1 \
    && ok || bad "a db of 3 shards is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for p in "$PI/jwks" "$PD/_ui" "$P3/_ui"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" = 200 ] && break; sleep 0.1; done
done
ALICE=$("$BIN" idp-user auth add alice --password alicepassword1 2>&1)
[ ${#ALICE} -eq 22 ] && ok || bad "an account is made" "$ALICE"

cat > "$T/ui.py" <<'XEOF'
import sys, json, re, gzip, base64, hashlib, http.client, urllib.parse, time
pi, pd, p3, alice = sys.argv[1:5]
KEY = {"Authorization": "Bearer dbuibackendsecret0123456789"}
def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r, want %r" % (got, want)))
def req(port, method, path, body=None, headers=None, form=None):
    # A connection of its own each time, so the kernel hands the requests to every shard.
    c = http.client.HTTPConnection("127.0.0.1", int(port), timeout=10)
    h = dict(headers or {})
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    raw = r.read()
    hs = {k.lower(): v for k, v in r.getheaders()}
    hs["cookies"] = [v.split(";")[0] for k, v in r.getheaders() if k.lower() == "set-cookie"]
    c.close()
    return r.status, raw, hs
def meta(port, headers=None):
    st, raw, _ = req(port, "GET", "/_meta", headers=headers)
    try:
        return st, json.loads(raw)
    except ValueError:
        return st, None

# ── The page ─────────────────────────────────────────────────────────────────────
st, raw, h = req(pd, "GET", "/_ui")
page = raw.decode()
check("the page is shown to someone signed out", (st, h.get("content-type", "").split(";")[0]), (200, "text/html"))
m = re.search(r"<script>(.*?)</script>", page, re.S)
want = "'sha256-" + base64.b64encode(hashlib.sha256(m.group(1).encode()).digest()).decode() + "'" if m else None
csp = h.get("content-security-policy", "")
check("its one script runs by its own hash", want is not None and ("script-src " + want + ";") in csp, True)
check("and nothing else runs or is reached", ("default-src 'none'" in csp, "connect-src 'self'" in csp, "frame-ancestors 'none'" in csp,
      h.get("x-frame-options")), (True, True, True, "DENY"))
check("the storage interface's style and helpers are put in", ("/*STYLE*/" in page, "/*KIT*/" in page,
      "function modal(" in page, "function el(" in page), (False, False, True, True))
check("it is the db's page", ("// ─── the db page ───" in page, "/_meta" in page), (True, True))
st, rawz, hz = req(pd, "GET", "/_ui", headers={"Accept-Encoding": "gzip, deflate"})
check("a browser that takes gzip is sent it, and it is the page", (st, hz.get("content-encoding"), hz.get("vary"),
      gzip.decompress(rawz) == raw if hz.get("content-encoding") == "gzip" else None), (200, "gzip", "Accept-Encoding", True))
check("one that does not is sent it plain", h.get("content-encoding"), None)
st, rawh, hh = req(pd, "HEAD", "/_ui")
check("HEAD says the same without the page", (st, rawh, hh.get("content-security-policy") == csp), (200, b"", True))
st, _, _ = req(pd, "POST", "/_ui", body={})
check("a POST to the page's path is no way to it", st != 200, True)

# ── The database's own address ────────────────────────────────────────────────
st, _, h = req(pd, "GET", "/", headers={"Accept": "text/html,application/xhtml+xml"})
check("a browser opening the database is sent to the page", (st, h.get("location")), (302, "/_ui"))
st, raw, h = req(pd, "GET", "/", headers=dict(KEY, Accept="text/html"))
check("but one that says who it is is answered as before", (st, h.get("location"), raw.startswith(b"{") and "collections" in json.loads(raw)), (200, None, True))
st, raw, h = req(pd, "GET", "/", headers={"Accept": "application/json"})
check("and a program asking for JSON is not sent to the page", (st, h.get("location"), h.get("content-type", "").split(";")[0]),
      (200, None, "application/json"))

# ── Documents to count ───────────────────────────────────────────────────────
for i in range(3):
    check("a product is put", req(pd, "PUT", "/c/products/p%d" % i, {"sku": "S%d" % i, "price": i}, KEY)[0], 201)
for i in range(2):
    check("a secret is put", req(pd, "PUT", "/c/secret/s%d" % i, {"n": i}, KEY)[0], 201)
check("a document makes a collection no schema names", req(pd, "PUT", "/c/notes/n1", {"t": "x"}, KEY)[0], 201)
st, raw, h = req(pi, "POST", "/login", form={"username": "alice", "password": "alicepassword1", "rd": "http://127.0.0.1:%s/account" % pi})
cookie = {"Cookie": next((c for c in h["cookies"] if c.startswith("skl_idp=")), "")}
check("alice signs in at the provider", cookie["Cookie"].startswith("skl_idp="), True)
check("alice puts a character of her own", req(pd, "PUT", "/c/chars/ana", {"name": "Ana", "level": 3}, cookie)[0], 201)

# ── /_meta as a key: the whole database ──────────────────────────────────────
st, d = meta(pd, KEY)
cs = {c["name"]: c for c in (d or {}).get("collections", [])}
d = d or {}
check("a key reads /_meta", (st, d.get("database"), d.get("who")), (200, "data", {"kind": "key", "name": "backend"}))
check("it names the provider to sign in at", (d.get("issuer"), d.get("copy_of")), ("http://127.0.0.1:" + pi, ""))
check("a key sees every collection, the one a document made among them", sorted(cs),
      ["chars", "notes", "posts", "products", "scores", "secret", "sessions"])
check("each with its count", {n: c.get("count") for n, c in cs.items()},
      {"chars": 1, "notes": 1, "posts": 0, "products": 3, "scores": 0, "secret": 2, "sessions": 0})
check("and the database's documents and bytes", (d.get("documents"), d.get("bytes", 0) > 0, "disk_bytes" in d), (7, True, True))
check("a collection a document made is private and said to be undeclared", (cs.get("notes", {}).get("access"), cs.get("notes", {}).get("declared")), ("private", False))
check("access, indexes and expiry as the schema has them",
      (cs.get("products", {}).get("access"), cs.get("products", {}).get("indexes"), cs.get("sessions", {}).get("ttl"), cs.get("chars", {}).get("declared")),
      ("catalog", [{"field": "sku", "unique": True}, {"field": "price", "unique": False}], "expires_at", True))

# ── /_meta signed out: the collections anybody reads, and no count ───────────
st, d = meta(pd)
check("someone signed out reads /_meta", (st, (d or {}).get("who")), (200, {"kind": "anyone"}))
check("and sees only what anybody reads", sorted(c["name"] for c in (d or {}).get("collections", [])), ["products", "scores"])
check("with no count of anything", (any("count" in c for c in (d or {}).get("collections", [])), "documents" in (d or {}), "bytes" in (d or {})), (False, False, False))

# ── /_meta as an account: what the schema opens to accounts, and no count ────
st, d = meta(pd, cookie)
check("alice reads /_meta by her cookie", (st, (d or {}).get("who")), (200, {"kind": "user", "sub": alice, "username": "alice"}))
check("and sees every collection but the private ones", sorted(c["name"] for c in (d or {}).get("collections", [])),
      ["chars", "posts", "products", "scores", "sessions"])
check("with no count, not even of her own", (any("count" in c for c in (d or {}).get("collections", [])), "documents" in (d or {})), (False, False))

check("a wrong key is refused", meta(pd, {"Authorization": "Bearer dbuibackendsecret012345678X"})[0], 401)
check("HEAD /_meta is answered", req(pd, "HEAD", "/_meta", headers=KEY)[0], 200)

# ── Three shards: each answers alike, and counts catch up ────────────────────
for i in range(5):
    req(p3, "PUT", "/c/products/q%d" % i, {"sku": "Q%d" % i}, KEY)
csps, counts = set(), []
deadline = time.time() + 5
while True:
    counts = []
    for _ in range(12):
        st, raw, h = req(p3, "GET", "/_ui")
        csps.add((st, h.get("content-security-policy")))
        st, d = meta(p3, KEY)
        counts.append(next((c.get("count") for c in (d or {}).get("collections", []) if c["name"] == "products"), None))
    if set(counts) == {5} or time.time() > deadline:
        break
    time.sleep(0.2)
check("every shard shows the page alike", (len(csps), next(iter(csps))[0]), (1, 200))
check("every shard counts the five products a key put", set(counts), {5})
check("signed out, a shard tells no count", any("count" in c for c in (meta(p3)[1] or {}).get("collections", [])), False)
XEOF
while IFS= read -r line; do
    case "$line" in
        "ok "*) ok ;;
        "bad "*) bad "${line#bad }" "" ;;
        *) bad "python" "$line" ;;
    esac
done < <(python3 "$T/ui.py" "$PI" "$PD" "$P3" "$ALICE" 2>&1)

echo "  Results: $PASS/$((PASS+FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || { echo "  FAILED"; exit 1; }
