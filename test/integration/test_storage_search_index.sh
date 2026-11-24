#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: the storage runtime's name indexes answer the web interface's search.  The same libraries, over two
# shards, are searched twice: first with the indexes kept off (a test aid), every library listed as before; then, the
# daemon started again with them on, once every shard has filled in the indexes from the keys it holds, each library
# searched in every shard's index and merged.  Every answer must be the same, byte for byte, its order and "more" too.
# Then the changes after the fill, and a start with the indexes off and one with them on again.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a store made before the indexes not filled in (search_unready never 0), or searches still listed (search_answered 0)
#   * a shard's hits left out of the merge, or merged out of key order across shards and libraries
#   * folders not deduplicated across the shards that hold keys under them, or not given before the files
#   * a case or a substring the trigrams miss: a name in capitals, a needle across a space, one of two bytes, one in no name
#   * the limit of 200 counted otherwise than the listing counts it, or "more" said otherwise
#   * a file the object's ACL keeps from the searching user named, or one its ACL grants left out
#   * a key removed, renamed or put after the index was filled answered as it was: a folder whose only key went
#     still found, the old name of a renamed key still found or its new one not, a new key not found
#   * a library made after the start, with keys or without, left unready or listed for ever
#   * a burst of puts written a batch each, a segment and its merges per put (search_batches)
#   * an index kept on disk trusted as it was: a key removed and one put while the indexes were off, then a start with
#     them on, must leave the removed name out of the index (search_indexed) and find the new one
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"
exec 2>&1

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate stg_search_index
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1987))
trap daemon_stop EXIT

echo "=== Integration: storage name indexes answer the web interface's search ==="

cat > "$T/creds" <<EOF
[ann]
AKIASRCHIXANN0000000:srchixannsecretsrchixannsecretsrchix0000
[bob]
AKIASRCHIXBOB0000000:srchixbobsecretsrchixbobsecretsrchixb0000
EOF

export SOCKETLEY_STORAGE_SEARCH_INDEX=0
daemon_start "$BIN"
"$BIN" create storage st --search-builtin -p "$P" --dir "$T/d" --credentials "$T/creds" --shards 2 -s >/dev/null 2>&1 \
    || { bad "create" "the runtime was not created: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
ready_tcp 127.0.0.1 "$P" || bad "port $P listens" "$(tail -3 "$SOCKETLEY_DLOG")"

cat > "$T/t.py" <<'PY'
import json, subprocess, sys, time, urllib.parse, urllib.request, base64
phase, port, binary, out = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
U = "http://127.0.0.1:%d" % port
ANN = "AKIASRCHIXANN0000000:srchixannsecretsrchixannsecretsrchix0000"
BOB = "AKIASRCHIXBOB0000000:srchixbobsecretsrchixbobsecretsrchixb0000"
def stat(name):
    o = subprocess.run([binary, "stats", "st"], capture_output=True, timeout=30).stdout.decode()
    return sum(int(l.split(":")[1]) for l in o.splitlines() if l.startswith(name + ":"))
# A worker's figures reach `stats` a while after they change, so a figure is waited for.
def stat_over(name, floor):
    for _ in range(50):
        if stat(name) > floor:
            break
        time.sleep(0.1)
    return stat(name)
def s3(who, method, path, data=b"", headers=()):
    args = ["curl", "-s", "-m", "30", "-o", "/dev/null", "-w", "%{http_code}", "--aws-sigv4", "aws:amz:us-east-1:s3",
            "-u", who, "-X", method]
    for h in headers:
        args += ["-H", h]
    if method == "PUT":
        args += ["--data-binary", "@-"]
    return subprocess.run(args + [U + path], input=data if method == "PUT" else None, capture_output=True,
                          timeout=40).stdout.decode()
def q(key):
    return urllib.parse.quote(key, safe="/")
def search(who, text, bucket=None):
    url = U + "/~ui/search?q=" + urllib.parse.quote(text, safe="")
    if bucket:
        url += "&bucket=" + bucket
    r = urllib.request.Request(url, headers={"Authorization": "Basic " + base64.b64encode(who.encode()).decode()})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return "%d %s" % (resp.status, resp.read().decode())
    except urllib.error.HTTPError as e:
        return "%d %s" % (e.code, e.read().decode())
def dav(who, method, path, headers):
    r = urllib.request.Request(U + "/~dav/" + q(path), method=method,
                               headers=dict(headers, Authorization="Basic " + base64.b64encode(who.encode()).decode()))
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code

KEYS = {
    "alpha": ["Photos/Summer 2021/IMG_%04d.JPG" % i for i in range(1, 41)] +
             ["Photos/Winter/img_%04d.jpeg" % i for i in range(1, 21)] +
             ["bulk/item-%03d.dat" % i for i in range(260)] +
             ["docs/Reports/Quarterly-Report.PDF", "docs/Reports/annual report.pdf", "docs/readme.txt", "README",
              "x/Old-Name.txt", "solo/Einzig-Ordner/only.bin", "Mixed/CaSe/FiLe.TxT", "empty-folder/"],
    "beta": ["music/Artist Name/Album %d/track%02d.mp3" % (a, t) for a in range(1, 4) for t in range(1, 13)] +
            ["photos/beta-shot.png", "Reports/beta-report.pdf"],
    "gamma": ["deep/a/b/c/d/e/f/report-deep.txt", "deep/a/b/IMG_9999.jpg", "zz"],
}
QUERIES = ["photo", "IMG", "img", "jpg", "rep", "report", "er 2", "Summer", "00", "01", "ab", "zqzq", "item", "item-25",
           "track", "Artist", "deep", "c/d", "Name", ".txt", "x", "case", "CASE", "empty", "a", "ReadMe", "b/c"]
BURST = 150
ACL = ["akte/geheim.txt", "akte/offen.txt", "akte/Geheim-Ordner/x.txt"]
BOBQ = [".txt", "geheim", "offen", "akte", "rep"]

def battery():
    a = {}
    for t in QUERIES:
        a["ann " + t] = search(ANN, t)
    a["ann beta photo"] = search(ANN, "photo", "beta")
    for t in BOBQ:
        a["bob " + t] = search(BOB, t)
    return a

if phase == "a":
    bad = 0
    for b in KEYS:
        bad += s3(ANN, "PUT", "/" + b) != "200"
    for b, ks in KEYS.items():
        for k in ks:
            bad += s3(ANN, "PUT", "/%s/%s" % (b, q(k)), ("body of " + k).encode()) != "200"
    # A library of ann's that bob may list, the object's own ACL left to say what he may read.
    bad += s3(ANN, "PUT", "/annlib", headers=["x-amz-object-ownership: ObjectWriter"]) != "200"
    bad += s3(ANN, "PUT", "/annlib?policy", data=b'{"Version":"2012-10-17","Statement":[{"Sid":"list","Effect":"Allow",'
              b'"Principal":{"AWS":"arn:aws:iam:::user/bob"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::annlib"}]}') != "204"
    for k in ACL:
        grant = ['x-amz-grant-read: id="bob"'] if "offen" in k else []
        bad += s3(ANN, "PUT", "/annlib/" + q(k), b"x", grant) != "200"
    bad += s3(BOB, "PUT", "/boblib") != "200"
    bad += s3(BOB, "PUT", "/boblib/bob-report.txt", b"b") != "200"
    n = sum(len(v) for v in KEYS.values()) + len(ACL) + 1
    print("ok %d objects in five libraries" % n if bad == 0 else "bad puts: %d answers were not 200 or 204" % bad)
    a = battery()
    json.dump({"answers": a, "objects": n}, open(out, "w"))
    hits = sum(1 for v in a.values() if v.startswith("200 ") and json.loads(v[4:])["results"])
    more = sum(1 for v in a.values() if v.startswith("200 ") and json.loads(v[4:])["more"])
    print("ok %d of %d answers hold results, %d say more" % (hits, len(a), more) if hits >= len(a) // 2 and more >= 1
          else "bad answers with the index off: %d of %d hold results, %d say more: %s" % (hits, len(a), more, a))
    bobs = json.loads(a["bob .txt"][4:])["results"]
    print("ok bob's search names only what he may read" if
          sorted(x["key"] for x in bobs if not x.get("dir")) == ["akte/offen.txt", "bob-report.txt"] else
          "bad bob's .txt: %s" % bobs)
    print("ok nothing was answered from an index while it was off" if stat("search_answered") == 0 else
          "bad index off: %d answered from an index" % stat("search_answered"))
    sys.exit(0)

def filled(want):
    for _ in range(300):
        if stat("search_unready") == 0 and stat("search_indexed") == want:
            break
        time.sleep(0.1)
    return stat("search_indexed"), stat("search_unready")

if phase == "c":
    # The indexes off again, and a key removed and one put that the indexes on disk never hear of.
    s1 = s3(ANN, "DELETE", "/alpha/README")
    s2 = s3(ANN, "PUT", "/alpha/" + q("offline/Added-While-Off.txt"), b"off")
    a = battery()
    for t in ("readme", "while-off"):
        a["ann " + t] = search(ANN, t)
    json.dump({"answers": a, "objects": json.load(open(out))["objects"] + 1 + BURST}, open(out + ".c", "w"))
    print("ok with the indexes off, a key removed and one put (%s %s)" % (s1, s2) if (s1, s2) == ("204", "200")
          else "bad changes while off: delete %s, put %s" % (s1, s2))
    sys.exit(0)

if phase == "d":
    # The indexes on disk, opened again and brought up to the keys as they are now.
    saved = json.load(open(out + ".c"))
    n, unready = filled(saved["objects"])
    print("ok the indexes kept on disk were brought up to the keys (%d names)" % n if (n, unready) == (saved["objects"], 0)
          else "bad brought up: %d names of %d, %d unready" % (n, saved["objects"], unready))
    diff = []
    for _ in range(3):
        b = battery()
        for t in ("readme", "while-off"):
            b["ann " + t] = search(ANN, t)
        diff += [(k, saved["answers"][k][:300], b[k][:300]) for k in saved["answers"]
                 if b[k] != saved["answers"][k] and k not in [d[0] for d in diff]]
    answered = stat_over("search_answered", 0)
    print("ok every answer is again the listing's, the key removed while off gone and the one put found (%d answered)"
          % answered if not diff and answered > 0 else
          "bad answers after the start: %s, %d answered" % (" | ".join("%s: listed %s, indexed %s" % d for d in diff), answered))
    sys.exit(0)

saved = json.load(open(out))
for _ in range(300):
    if stat("search_unready") == 0 and stat("search_indexed") >= saved["objects"]:
        break
    time.sleep(0.1)
print("ok every library's names were filled in (%d names, %d unready)" % (stat("search_indexed"), stat("search_unready"))
      if stat("search_unready") == 0 and stat("search_indexed") == saved["objects"] else
      "bad filled in: %d names of %d, %d libraries unready" % (stat("search_indexed"), saved["objects"], stat("search_unready")))
# Each request lands on either shard, so the battery runs a few times.
diff = []
for _ in range(3):
    b = battery()
    for k in saved["answers"]:
        if b[k] != saved["answers"][k] and k not in [d[0] for d in diff]:
            diff.append((k, saved["answers"][k][:300], b[k][:300]))
print("ok every answer from the indexes is the one the listing gave (%d queries)" % len(saved["answers"]) if not diff
      else "bad answers differ: " + " | ".join("%s: listed %s, indexed %s" % d for d in diff))
answered = stat_over("search_answered", 0)
print("ok the libraries were answered from the indexes (%d)" % answered if answered > 0
      else "bad no search was answered from an index")

# A key removed, one renamed and one put after the index was filled are answered as they are now.
def keys(who, text):
    v = search(who, text)
    return sorted(x["key"] for x in json.loads(v[4:])["results"]) if v.startswith("200 ") else v
before = keys(ANN, "einzig")
s1 = s3(ANN, "DELETE", "/alpha/" + q("solo/Einzig-Ordner/only.bin"))
s2 = dav(ANN, "MOVE", "alpha/x/Old-Name.txt", {"Destination": U + "/~dav/alpha/x/New-Name.txt"})
s3_ = s3(ANN, "PUT", "/gamma/" + q("late/Brand-New.txt"), b"new")
# A library made after the start, with a key and without.
s4 = s3(ANN, "PUT", "/newlib") + s3(ANN, "PUT", "/newlib/" + q("fresh/Neu-Datei.txt"), b"neu") + s3(ANN, "PUT", "/leer")
print("ok a delete, a rename and a put after the index was filled, and two libraries made (%s %s %s %s)"
      % (s1, s2, s3_, s4) if (s1, s2, s3_, s4) == ("204", 201, "200", "200200200") and before == ["solo/Einzig-Ordner/"]
      else "bad changes: delete %s, move %s, put %s, libraries %s, einzig before %s" % (s1, s2, s3_, s4, before))
want = {"einzig": [], "old-name": [], "new-name": ["x/New-Name.txt"], "brand": ["late/Brand-New.txt"],
        "neu-datei": ["fresh/Neu-Datei.txt"]}
got = {}
for _ in range(100):
    got = {t: keys(ANN, t) for t in want}
    if got == want:
        break
    time.sleep(0.1)
print("ok the answers follow the changes: %s" % got if got == want else "bad after changes: %s, want %s" % (got, want))
# One name gone, one renamed and two new.
for _ in range(50):
    if stat("search_indexed") == saved["objects"] + 1:
        break
    time.sleep(0.1)
got = {t: keys(ANN, t) for t in want}
print("ok and come from the indexes, which hold the names as they are now (%d names, %d libraries unready)"
      % (stat("search_indexed"), stat("search_unready"))
      if got == want and stat("search_indexed") == saved["objects"] + 1 and stat("search_unready") == 0 and
      stat_over("search_answered", answered) > answered
      else "bad after changes from the index: %s, %d names, %d unready, answered %d then %d"
      % (got, stat("search_indexed"), stat("search_unready"), answered, stat("search_answered")))

# A burst of puts, each a request of its own, is written in a few batches, not one a put: a batch a put is a segment
# and its merges a put, which under a busy disk held stops and starts of the runtime back.
before = stat("search_batches")
bad = sum(s3(ANN, "PUT", "/gamma/" + q("burst/file-%03d.txt" % i), b"x") != "200" for i in range(BURST))
for _ in range(100):
    if stat("search_indexed") == saved["objects"] + 1 + BURST:
        break
    time.sleep(0.1)
time.sleep(2)
made = stat("search_batches") - before
print("ok %d puts were written to the indexes in %d batches" % (BURST, made)
      if bad == 0 and stat("search_indexed") == saved["objects"] + 1 + BURST and 0 < made <= BURST // 5 else
      "bad burst: %d puts refused, %d names, %d batches for %d puts" % (bad, stat("search_indexed"), made, BURST))
PY

tally < <(python3 "$T/t.py" a "$P" "$BIN" "$T/a.json" 2>&1)

# The daemon again, the indexes on; the runtime comes back as it was.
kill "$SOCKETLEY_DPID" 2>/dev/null
for _ in $(seq 1 50); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done
daemon_sweep "$SOCKETLEY_SOCKET"
unset SOCKETLEY_STORAGE_SEARCH_INDEX
daemon_start "$BIN"
ready_tcp 127.0.0.1 "$P" || bad "port $P listens again" "$(tail -3 "$SOCKETLEY_DLOG")"

tally < <(python3 "$T/t.py" b "$P" "$BIN" "$T/a.json" 2>&1)

# Off again for a delete and a put the indexes do not hear of, then on: what was kept on disk is brought up to the keys.
restart() {
    kill "$SOCKETLEY_DPID" 2>/dev/null
    for _ in $(seq 1 50); do kill -0 "$SOCKETLEY_DPID" 2>/dev/null || break; sleep 0.1; done
    daemon_sweep "$SOCKETLEY_SOCKET"
    daemon_start "$BIN"
    ready_tcp 127.0.0.1 "$P" || bad "port $P listens again" "$(tail -3 "$SOCKETLEY_DLOG")"
}
export SOCKETLEY_STORAGE_SEARCH_INDEX=0
restart
tally < <(python3 "$T/t.py" c "$P" "$BIN" "$T/a.json" 2>&1)
unset SOCKETLEY_STORAGE_SEARCH_INDEX
restart
tally < <(python3 "$T/t.py" d "$P" "$BIN" "$T/a.json" 2>&1)

echo
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
