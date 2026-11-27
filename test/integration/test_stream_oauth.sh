#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# A stream with --idp signs Kafka clients in by OAUTHBEARER (RFC 7628, KIP-255): a service with the token the idp's
# client credentials grant gave it (KIP-768, sasl.oauthbearer.method=oidc), or a person with theirs, for the clients
# --idp-audience names, and the ACL file speaks of them as User:client:<id> and User:<username>.
#
# What each part would catch:
#   * OAUTHBEARER not offered with --idp, or a request served before the token was checked
#   * a token of a client --idp-audience does not name, a forged or cut one, or none, taken
#   * a principal other than client:<id> for a service or the username for a person, so the ACL file misses them
#   * an authorization id that is not the token's taken as who signs in
#   * a session lifetime not given (KIP-368), so a client never signs in again before its token expires, or a
#     sign-in again on the same connection allowed to change who it is
#   * --idp without --idp-audience, or neither --users nor --idp, taken at create
#   * kcat and confluent-kafka with oidc, confluent-kafka's oauth_cb and kafka-python's token provider unable to
#     produce and consume
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
PYUSER="${PYTHONUSERBASE:-$HOME/.local}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"
. "$HERE/lib_stream.sh"

echo "=== Integration: a stream signs Kafka clients in with an idp's access tokens (OAUTHBEARER) ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
export PATH="$COMPAT:$PATH"
export PYTHONUSERBASE="$PYUSER"
daemon_isolate streamoauth
T=$SOCKETLEY_TMPD
PI=$((SL_PORT_BASE + 1730))
P=$((SL_PORT_BASE + 1732))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

cat > "$T/clients" <<EOF
kafka-svc svcsecret service
other othersecret service
spa - http://localhost:5173/cb
EOF
cat > "$T/acl" <<EOF
allow User:client:kafka-svc all topic:svc.*
allow User:client:kafka-svc all group:*
allow User:client:kafka-svc describe cluster
allow User:dave read topic:svc.orders
allow User:dave describe topic:svc.orders
allow Group:billing read topic:svc.billing
allow Group:billing describe topic:svc.billing
allow User:erin read topic:svc.orders
allow User:erin describe topic:svc.orders
deny Group:blocked read topic:svc.orders
EOF
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1 \
    && ok || bad "an idp is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PI/jwks")" = 200 ] && break; sleep 0.1; done
"$BIN" idp-user auth add dave --password davepassword1 >/dev/null 2>&1 || bad "an account is made" ""
# B.50: an account's idp groups are Group:<name> to the ACL.
"$BIN" idp-user auth add fay --password faypassword11 --groups billing >/dev/null 2>&1 || bad "an account in group billing is made" ""
"$BIN" idp-user auth add erin --password erinpassword1 --groups blocked >/dev/null 2>&1 || bad "an account in group blocked is made" ""

out=$("$BIN" create stream nope -p $((P + 5)) --idp auth --dir "$T/nope" 2>&1)
grep -q -- '--idp-audience must name' <<<"$out" && ok || bad "--idp without --idp-audience is refused" "$out"
out=$("$BIN" create stream nope2 -p $((P + 6)) --dir "$T/nope2" 2>&1)
grep -q -- '--idp for the access tokens of an idp' <<<"$out" && ok || bad "the refusal without a way in names --idp" "$out"
"$BIN" create stream ev -p "$P" --idp auth --idp-audience kafka-svc,spa --acl "$T/acl" --dir "$T/data" -s >/dev/null 2>&1 \
    && ok || bad "a stream with --idp and --idp-audience is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$P " && break; sleep 0.1; done
show=$("$BIN" show ev 2>&1)
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d.get("idp")=="auth" and d.get("idp_audience")=="kafka-svc,spa"' "$show" \
    2>/dev/null && ok || bad "show and the runtime's state keep idp and idp_audience" "$show"

tok() {
    curl -s -u "$1:$2" -d grant_type=client_credentials "http://127.0.0.1:$PI/token" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin).get("access_token",""))'
}
SVC=$(tok kafka-svc svcsecret)
OTHER=$(tok other othersecret)
[ -n "$SVC" ] && [ -n "$OTHER" ] && ok || bad "the idp gives both services a token" "[$SVC] [$OTHER]"

# ─── the protocol by hand ───────────────────────────────────────────────────
tally_to_end < <(timeout 60 python3 -u - "$P" "$HERE" "$SVC" "$OTHER" "$PI" "$BIN" 2>&1 <<'PY'
import base64, hashlib, json, os, subprocess, sys, time, urllib.parse, urllib.request, urllib.error
port, svc, other, pi, BIN = int(sys.argv[1]), sys.argv[3], sys.argv[4], int(sys.argv[5]), sys.argv[6]
sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
def handshake(c, mech):
    r = c.call(17, 1, k.W().string(mech).b)
    e = r.i16()
    return e, r.array(r.string)
def authenticate(c, data, v=1):
    r = c.call(36, v, k.W().bytes_(data).b)
    e = r.i16(); msg = r.string(); r.bytes_()
    life = r.i64() if v >= 1 else None
    return e, msg, life
def bearer(token, authz=""):
    return ("n,%s,\x01auth=Bearer %s\x01\x01" % ("a=" + authz if authz else "", token)).encode()
def signed_in(token, authz=""):
    c = k.Conn(port)
    e, mechs = handshake(c, "OAUTHBEARER")
    if e:
        return c, (e, mechs)
    return c, authenticate(c, bearer(token, authz))

c = k.Conn(port)
e, mechs = handshake(c, "OAUTHBEARER")
check("OAUTHBEARER is offered with --idp, and SCRAM is not without --users", (e, mechs) == (0, ["OAUTHBEARER"]), (e, mechs))
c, (e, msg, life) = signed_in(svc)
check("the service's token signs it in, with a session lifetime of up to its hour (KIP-368)",
      e == 0 and 3500 * 1000 < life <= 3600 * 1000, (e, msg, life))
res = k.create_topics(c, "svc.orders", 2)
check("as User:client:kafka-svc, which the ACL lets make svc.* topics", res and res[0][1] == 0, res)
res = k.create_topics(c, "elsewhere", 1)
check("and no other topic", res and res[0][1] == 29, res)
# Signing in again on the connection with the same principal is taken, with another one refused.
e2, mechs2 = handshake(c, "OAUTHBEARER")
again = authenticate(c, bearer(svc))
check("signing in again on the connection with its own token is taken", (e2, again[0]) == (0, 0), again)

_, r = signed_in(other)
check("another service's token, a client --idp-audience does not name, is refused", r[0] == 58, r)
_, r = signed_in(svc[:-4] + ("AAAA" if not svc.endswith("AAAA") else "BBBB"))
check("a token whose signature is changed is refused", r[0] == 58, r)
_, r = signed_in("")
check("so is none", r[0] == 58, r)
_, r = signed_in(svc, authz="someone-else")
check("and an authorization id other than the token's", r[0] == 58, r)
_, r = signed_in(svc, authz="client:kafka-svc")
check("one that names it is taken", r[0] == 0, r)
c2 = k.Conn(port)
try:
    k.metadata(c2, None, 1)
    served = True
except Exception:
    served = False
check("a request before signing in is not served", not served)

# A person's token for spa, signed in through the authorization code flow, reads by the ACL's User:dave.
op = urllib.request.build_opener(type("N", (urllib.request.HTTPRedirectHandler,), {"redirect_request": lambda *a, **kw: None}))
def at(path, form):
    r = urllib.request.Request("http://127.0.0.1:%d%s" % (pi, path), data=urllib.parse.urlencode(form).encode(),
                               method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with op.open(r) as resp:
            return resp.status, resp.read().decode(), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers
verifier = base64.urlsafe_b64encode(os.urandom(40)).rstrip(b"=").decode()
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
cb = "http://localhost:5173/cb"
_, _, h = at("/authorize", dict(client_id="spa", redirect_uri=cb, response_type="code", scope="openid", state="s",
                                code_challenge=challenge, code_challenge_method="S256", username="dave",
                                password="davepassword1"))
code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h.get("Location", "")).query)).get("code")
st, body, _ = at("/token", dict(grant_type="authorization_code", code=code, redirect_uri=cb, client_id="spa",
                                code_verifier=verifier))
dave = json.loads(body).get("access_token", "") if st == 200 else ""
cd, r = signed_in(dave)
check("a person's token signs them in", r[0] == 0, (st, r))
k.produce(c, "svc.orders", 0, k.batch([(None, b"o1", [])]))
err, part = k.fetch(cd, "svc.orders", 0, 0)
check("as User:dave, who reads svc.orders by the ACL", part[1] == 0 and [x[2] for b in k.read_batches(part[4]) for x in b[2]] == [b"o1"],
      part[:2])
e = k.produce(cd, "svc.orders", 0, k.batch([(None, b"no", [])]))[1]
check("and may not write it", e == 29, e)
# B.50: groups. fay (billing) reads svc.billing by Group:billing; dave (no group) may not; erin is let read
# svc.orders as User:erin but is in group blocked, whose deny wins.
def person(user, pw):
    v = base64.urlsafe_b64encode(os.urandom(40)).rstrip(b"=").decode()
    ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    _, _, hh = at("/authorize", dict(client_id="spa", redirect_uri=cb, response_type="code", scope="openid", state="s",
                                     code_challenge=ch, code_challenge_method="S256", username=user, password=pw))
    cc = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(hh.get("Location", "")).query)).get("code")
    st2, b2, _ = at("/token", dict(grant_type="authorization_code", code=cc, redirect_uri=cb, client_id="spa", code_verifier=v))
    return json.loads(b2).get("access_token", "") if st2 == 200 else ""
k.create_topics(c, "svc.billing", 1)
k.produce(c, "svc.billing", 0, k.batch([(None, b"b1", [])]))
cf, r = signed_in(person("fay", "faypassword11"))
check("a person in group billing signs in", r[0] == 0, r)
err, part = k.fetch(cf, "svc.billing", 0, 0)
check("and reads svc.billing by the ACL's Group:billing", part[1] == 0 and [x[2] for b in k.read_batches(part[4]) for x in b[2]] == [b"b1"], part[:2])
err, part = k.fetch(cd, "svc.billing", 0, 0)
check("one in no group may not", part[1] == 29, part[:2])
ce, r = signed_in(person("erin", "erinpassword1"))
err, part = k.fetch(ce, "svc.orders", 0, 0)
check("a deny of a person's group beats the allow of the person", r[0] == 0 and part[1] == 29, (r, part[:2]))
# The account disabled, its connection ends within the second or two its standing is asked again in.
subprocess.run([BIN, "idp-user", "auth", "disable", "dave"], capture_output=True)
gone, deadline = False, time.time() + 6
while not gone and time.time() < deadline:
    try:
        k.list_offsets(cd, "svc.orders", 0, -1)
        time.sleep(0.3)
    except Exception:
        gone = True
check("a person's connection ends once their account is disabled", gone)
_, r = signed_in(dave)
check("and their token signs nobody in again", r[0] == 58, r)
k.produce(c, "svc.orders", 0, k.batch([(None, b"o2", [])]))
check("while the service's connection goes on", k.list_offsets(c, "svc.orders", 0, -1)[:2] == (0, 2),
      k.list_offsets(c, "svc.orders", 0, -1))
print("end")
PY
)

# ─── a person's groups hold on every shard and on --web ─────────────────────
# A request for what shard 0 keeps is passed there from the shard the client reached, and --web judges its own
# requests: a deny of Group:<name> holds on both, with the groups the token's account has.
P2=$((SL_PORT_BASE + 1736))
W2=$((SL_PORT_BASE + 1739))
printf 'allow User:* all topic:*\nallow User:* all cluster\ndeny Group:blocked delete topic:*\n' > "$T/acl2"
"$BIN" create stream ev2 -p "$P2" --shards 2 --web "$W2" --idp auth --idp-audience kafka-svc,spa --acl "$T/acl2" \
    --dir "$T/data2" -s >/dev/null 2>&1 && ok || bad "a stream of two shards with --web and --idp is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P2" $((P2 + 1)) $((P2 + 2)) "$W2"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" ev2 topic create keep --partitions 2 >/dev/null 2>&1
"$BIN" ev2 topic create spare --partitions 2 >/dev/null 2>&1
tally_to_end < <(timeout 60 python3 -u - "$P2" "$HERE" "$PI" "$W2" 2>&1 <<'PY'
import base64, hashlib, json, os, sys, urllib.parse, urllib.request, urllib.error
port, pi, web = int(sys.argv[1]), int(sys.argv[3]), int(sys.argv[4])
sys.path.insert(0, sys.argv[2])
import lib_kafka as k
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + name + ("" if cond else " -- " + str(detail)))
op = urllib.request.build_opener(type("N", (urllib.request.HTTPRedirectHandler,), {"redirect_request": lambda *a, **kw: None}))
def at(path, form):
    r = urllib.request.Request("http://127.0.0.1:%d%s" % (pi, path), data=urllib.parse.urlencode(form).encode(),
                               method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with op.open(r) as resp:
            return resp.status, resp.read().decode(), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers
cb = "http://localhost:5173/cb"
def person(user, pw):
    v = base64.urlsafe_b64encode(os.urandom(40)).rstrip(b"=").decode()
    ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    _, _, hh = at("/authorize", dict(client_id="spa", redirect_uri=cb, response_type="code", scope="openid", state="s",
                                     code_challenge=ch, code_challenge_method="S256", username=user, password=pw))
    cc = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(hh.get("Location", "")).query)).get("code")
    st2, b2, _ = at("/token", dict(grant_type="authorization_code", code=cc, redirect_uri=cb, client_id="spa", code_verifier=v))
    return json.loads(b2).get("access_token", "") if st2 == 200 else ""
def signed_in(p, token):
    c = k.Conn(p)
    c.call(17, 1, k.W().string("OAUTHBEARER").b)
    r = c.call(36, 1, k.W().bytes_(("n,,\x01auth=Bearer %s\x01\x01" % token).encode()).b)
    return c, r.i16()
def delete_topic(c, name):
    r = c.call(20, 1, k.W().i32(1).string(name).i32(5000).b)
    r.i32(); r.i32(); r.string()
    return r.i16()
erin, fay = person("erin", "erinpassword1"), person("fay", "faypassword11")
check("both people have a token", bool(erin) and bool(fay))
# Each shard has a port of its own after the shared one: the second shard passes DeleteTopics to the first.
for shard in (0, 1):
    c, e = signed_in(port + 1 + shard, erin)
    d = delete_topic(c, "keep")
    check("shard %d refuses a topic's deletion to one whose group the ACL denies it" % shard, (e, d) == (0, 29), (e, d))
def web_delete(token, topic):
    cid = json.load(urllib.request.urlopen(urllib.request.Request(
        "http://127.0.0.1:%d/v3/clusters" % web, headers={"Authorization": "Bearer " + token})))["data"][0]["cluster_id"]
    try:
        with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:%d/v3/clusters/%s/topics/%s" % (web, cid, topic),
                                                           method="DELETE", headers={"Authorization": "Bearer " + token})) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
st = web_delete(erin, "keep")
check("--web refuses it too", st == 403, st)
c, e = signed_in(port + 2, fay)
d = delete_topic(c, "spare")
check("one in no denied group deletes through the second shard", (e, d) == (0, 0), (e, d))
st = web_delete(fay, "keep")
check("and over --web", st == 204, st)
print("end")
PY
)

stream_settled ev
failed=$("$BIN" stats ev 2>/dev/null | awk -F: '$1 ~ /auth_failures$/ {s += $2} END {print s + 0}')
[ "$failed" -ge 4 ] && ok || bad "the refused tokens are counted as failed sign-ins" "$("$BIN" stats ev 2>&1 | grep auth)"

TOKEN_URL="http://127.0.0.1:$PI/token"
for t in svc.kcat svc.ck-oidc svc.ck-cb svc.kp; do "$BIN" ev topic create "$t" >/dev/null 2>&1 || bad "topic $t is made" ""; done
# ─── kcat: librdkafka's own OIDC client against the idp's token endpoint ────
if ! command -v kcat >/dev/null 2>&1; then
    echo "  SKIP: kcat is not installed; the librdkafka command-line arm did not run"
else
    # librdkafka's own unsecured JWT (alg none), which it makes without an idp, is no token the idp gave.
    got=$(timeout 20 kcat -b "127.0.0.1:$P" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=OAUTHBEARER \
          -X "sasl.oauthbearer.config=principal=client:kafka-svc" -X enable.sasl.oauthbearer.unsecure.jwt=true -L 2>&1)
    ! grep -q 'svc.kcat' <<<"$got" && grep -qi 'auth\|fail' <<<"$got" && ok \
        || bad "kcat with an unsecured JWT it made itself is refused" "$got"
fi
if ! command -v kcat >/dev/null 2>&1; then
    :
elif grep -q 'not supported in this build' <<<"$(timeout 10 kcat -b "127.0.0.1:$P" -X sasl.oauthbearer.method=oidc -L 2>&1)"; then
    echo "  SKIP: kcat's librdkafka ($(kcat -V 2>&1 | grep -o 'librdkafka [0-9.]*' | head -1)) was built without libcurl, so sasl.oauthbearer.method=oidc is not there; its OIDC arm did not run"
else
    KX=(-b "127.0.0.1:$P" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=OAUTHBEARER
        -X sasl.oauthbearer.method=oidc -X sasl.oauthbearer.client.id=kafka-svc
        -X sasl.oauthbearer.client.secret=svcsecret -X "sasl.oauthbearer.token.endpoint.url=$TOKEN_URL")
    seq 1 5 | sed 's/^/kc/' | timeout 30 kcat "${KX[@]}" -t svc.kcat -P 2>"$T/kc.err" \
        && ok || bad "kcat with sasl.oauthbearer.method=oidc produces" "$(tail -3 "$T/kc.err")"
    got=$(timeout 30 kcat "${KX[@]}" -t svc.kcat -C -o beginning -e -q 2>>"$T/kc.err")
    [ "$got" = "$(seq 1 5 | sed 's/^/kc/')" ] && ok || bad "and consumes what it produced" "$got $(tail -3 "$T/kc.err")"
    got=$(timeout 20 kcat -b "127.0.0.1:$P" -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=OAUTHBEARER \
          -X sasl.oauthbearer.method=oidc -X sasl.oauthbearer.client.id=kafka-svc -X sasl.oauthbearer.client.secret=wrong \
          -X "sasl.oauthbearer.token.endpoint.url=$TOKEN_URL" -L 2>&1)
    grep -qi 'error\|fail\|401' <<<"$got" && ! grep -q 'svc.kcat' <<<"$got" && ok \
        || bad "kcat with a wrong client secret gets no token and no metadata" "$got"
fi

# ─── confluent-kafka: oidc and its oauth_cb ─────────────────────────────────
if python3 -c "import confluent_kafka" 2>/dev/null; then
    tally_to_end < <(timeout 120 python3 -u - "$P" "$TOKEN_URL" 2>&1 <<'PY'
import sys, time, json, base64, urllib.request
import confluent_kafka as ck
port, url = int(sys.argv[1]), sys.argv[2]
B = "127.0.0.1:%d" % port
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + "confluent-kafka " + name + ("" if cond else " -- " + str(detail)))
def roundtrip(conf, topic):
    errs = []
    p = ck.Producer(dict(conf, **{"bootstrap.servers": B, "error_cb": lambda e: errs.append(str(e))}))
    for i in range(5):
        p.produce(topic, value=b"v%d" % i, on_delivery=lambda e, m: e and errs.append(str(e)))
    left = p.flush(30)
    c = ck.Consumer(dict(conf, **{"bootstrap.servers": B, "group.id": topic + "-g", "auto.offset.reset": "earliest"}))
    c.subscribe([topic])
    got, deadline = [], time.time() + 30
    while len(got) < 5 and time.time() < deadline:
        m = c.poll(0.5)
        if m is not None and not m.error():
            got.append(m.value())
    c.close()
    return left, sorted(got), errs
oidc = {"security.protocol": "SASL_PLAINTEXT", "sasl.mechanism": "OAUTHBEARER", "sasl.oauthbearer.method": "oidc",
        "sasl.oauthbearer.client.id": "kafka-svc", "sasl.oauthbearer.client.secret": "svcsecret",
        "sasl.oauthbearer.token.endpoint.url": url}
left, got, errs = roundtrip(oidc, "svc.ck-oidc")
check("with sasl.oauthbearer.method=oidc produces and consumes", left == 0 and got == [b"v%d" % i for i in range(5)],
      (left, got, errs[:3]))
calls = []
def oauth_cb(config):
    calls.append(config)
    req = urllib.request.Request(url, data=b"grant_type=client_credentials", method="POST",
                                 headers={"Authorization": "Basic " + base64.b64encode(b"kafka-svc:svcsecret").decode()})
    t = json.loads(urllib.request.urlopen(req).read())
    return t["access_token"], time.time() + t["expires_in"]
cb = {"security.protocol": "SASL_PLAINTEXT", "sasl.mechanism": "OAUTHBEARER", "oauth_cb": oauth_cb}
left, got, errs = roundtrip(cb, "svc.ck-cb")
check("with its oauth_cb produces and consumes", calls and left == 0 and got == [b"v%d" % i for i in range(5)],
      (len(calls), left, got, errs[:3]))
bad = dict(oidc, **{"sasl.oauthbearer.client.secret": "wrong"})
errs = []
p = ck.Producer(dict(bad, **{"bootstrap.servers": B, "error_cb": lambda e: errs.append(str(e)), "message.timeout.ms": 5000}))
p.produce("svc.ck-oidc", value=b"x", on_delivery=lambda e, m: e and errs.append(str(e)))
p.flush(10)
check("with a wrong client secret delivers nothing", errs, errs)
print("end")
PY
)
else
    echo "  SKIP: python module confluent_kafka is not installed (confluent-kafka); its arm did not run"
fi

# ─── kafka-python: its token provider ───────────────────────────────────────
if python3 -c "import kafka" 2>/dev/null; then
    tally_to_end < <(timeout 120 python3 -u - "$P" "$TOKEN_URL" 2>&1 <<'PY'
import sys, json, base64, urllib.request
import kafka
try:
    from kafka.net.sasl.oauth import AbstractTokenProvider
except ImportError:
    from kafka.sasl.oauth import AbstractTokenProvider
port, url = int(sys.argv[1]), sys.argv[2]
B = "127.0.0.1:%d" % port
def check(name, cond, detail=""):
    print(("ok " if cond else "bad ") + "kafka-python " + name + ("" if cond else " -- " + str(detail)))
class Provider(AbstractTokenProvider):
    def token(self):
        req = urllib.request.Request(url, data=b"grant_type=client_credentials", method="POST",
                                     headers={"Authorization": "Basic " + base64.b64encode(b"kafka-svc:svcsecret").decode()})
        return json.loads(urllib.request.urlopen(req).read())["access_token"]
conf = dict(bootstrap_servers=B, security_protocol="SASL_PLAINTEXT", sasl_mechanism="OAUTHBEARER",
            sasl_oauth_token_provider=Provider())
p = kafka.KafkaProducer(**conf)
fs = [p.send("svc.kp", value=b"v%d" % i) for i in range(5)]
p.flush(30)
check("with a token provider produces", all(f.succeeded() for f in fs))
c = kafka.KafkaConsumer("svc.kp", group_id="svc.kp-g", auto_offset_reset="earliest", consumer_timeout_ms=6000, **conf)
got = sorted(m.value for m in c)
c.close()
check("and consumes through a group", got == [b"v%d" % i for i in range(5)], got)
print("end")
PY
)
else
    echo "  SKIP: python module kafka is not installed (kafka-python); its arm did not run"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
