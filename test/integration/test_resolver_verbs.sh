#!/usr/bin/env bash
# Integration test: a resolver's verbs, `socketley <dns> <verb>`, which the daemon carries to the runtime's worker as
# words (worker_proto::verb_call) and, with shards, to every shard and back to shard 0 to join.
#
# ─── WHAT THIS HOLDS DOWN ───────────────────────────────────────────────────
#
#   lookup   what a client is answered and how: resolved, then from the cache; blocked with the list's line; a client
#            outside --recursion refused; the client's group; --trace names the servers asked
#   flush    one name, then all, asked of the servers again after
#   top      the names, the blocked and the clients, summed over two shards; --since from the logs
#   log      filtered by client, by name and to the blocked; --follow prints what comes after it started
#   block    a name blocked by the policy, for a while, for one group; allow over a list; --remove; their lists
#            --for counted from the next whole second, so a block of 2s at 12.9 s is not over at 14.0 s
#   pause    nothing blocked while paused, and again after resume
#   group, client, record, device   the policy edited a line at a time, each in force at once
#   lists    each list with its rules; a list from a URL fetched, asked again with its ETag (304) and compiled again
#            when it changed
#   refusals a verb a resolver lacks, and an authoritative runtime asked for a resolver's verb
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_lab_dns.sh"
lab_enter "$@"
. "$HERE/lib_daemon.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: $2" ;; esac; }
lacks() { case "$2" in *"$3"*) bad "$1" "'$3' in: $2" ;; *) ok "$1" ;; esac; }

echo "=== Integration: a resolver's verbs ==="
command -v dig >/dev/null 2>&1 || { echo "  SKIP: dig is not installed (dnsutils)"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
for a in 10.9.0.1 10.9.0.3 127.0.0.2 127.0.0.3; do ip addr add "$a/32" dev lo 2>/dev/null; done

daemon_isolate resolver_verbs
T="$SOCKETLEY_TMPD"
WEB=""
cleanup() {
    [ -n "$WEB" ] && kill "$WEB" 2>/dev/null
    for r in rs rs2 auth $(lab_runtimes); do "$BIN" stop "$r" >/dev/null 2>&1; done
    for r in rs rs2 auth $(lab_runtimes); do "$BIN" remove "$r" >/dev/null 2>&1; done
    daemon_stop
}
trap cleanup EXIT
lab_env
# The list server speaks https:// (a list is never fetched over http://), with a certificate the resolver is given.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout "$T/web.key" -out "$T/web.pem" \
    -subj /CN=127.0.0.1 -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
export SOCKETLEY_DNS_UPSTREAM_CA="$T/web.pem"
daemon_start "$BIN"
lab_up "$T" || { echo "  FATAL: the lab did not come up"; exit 2; }

# A list served over HTTP with an ETag, which answers 304 to a client that brings it back.
mkdir -p "$T/web"
printf '||tracker.example.lab^\n' > "$T/web/remote.txt"
cat > "$T/web.py" <<'EOF'
import hashlib, http.server, os, sys
root = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = os.path.join(root, self.path.lstrip("/"))
        body = open(p, "rb").read()
        tag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
        with open(os.path.join(root, "asked"), "a") as f:
            f.write((self.headers.get("If-None-Match") or "-") + "\n")
        if self.headers.get("If-None-Match") == tag:
            self.send_response(304); self.send_header("ETag", tag); self.end_headers(); return
        self.send_response(200); self.send_header("ETag", tag)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
import ssl
srv = http.server.HTTPServer(("127.0.0.1", 18780), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(root, "..", "web.pem"), os.path.join(root, "..", "web.key"))
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
EOF
python3 "$T/web.py" "$T/web" & WEB=$!

printf '||ads.example.lab^\n' > "$T/ads.txt"
printf 'group kids block-answer=nxdomain\nclient 10.9.0.3 kids\n' > "$T/p.policy"
"$BIN" create dns rs -p 53 --bind 127.0.0.1 --recursion lan --rrl 0 --blocklist "$T/ads.txt,https://127.0.0.1:18780/remote.txt" \
    --policy "$T/p.policy" --doh 18053 --domain dns.lab -s >/dev/null 2>&1
lab_wait 127.0.0.1 53 || { echo "  FATAL: the resolver never bound: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sleep 2
q() { local src=$1; shift; dig +tries=1 +time=6 -b "$src" @127.0.0.1 "$@" 2>&1; }
a() { q "$1" +short "$2" "${3:-A}" | tail -1; }

# ── lookup ──────────────────────────────────────────────────────────────────
out=$("$BIN" rs lookup www.example.lab)
has "lookup: the answer's records" "$out" "198.18.0.1"
has "the first time resolved" "$out" "NOERROR, resolved"
has "said as whom it was asked" "$out" "as 127.0.0.1 asks it (group default)"
has "lookup again: from the cache" "$("$BIN" rs lookup www.example.lab)" "from the cache"
has "a type by its name" "$("$BIN" rs lookup www.example.lab AAAA)" "2001:db8::1"
out=$("$BIN" rs lookup ads.example.lab)
has "a listed name: blocked" "$out" "blocked"
has "with the list and its line" "$out" "EDE 15: blocked by $T/ads.txt line 1"
has "--client: that client's group" "$("$BIN" rs lookup ads.example.lab --client 10.9.0.3)" "(group kids)"
has "and its block answer" "$("$BIN" rs lookup ads.example.lab --client 10.9.0.3)" "NXDOMAIN"
has "a client --recursion does not admit is refused" "$("$BIN" rs lookup www.example.lab --client 8.8.8.8)" "REFUSED"
"$BIN" rs lookup 'not a name!' >/dev/null 2>&1; expect "a word that is no name: exit 1" "$?" 1

# ── flush ───────────────────────────────────────────────────────────────────
"$BIN" rs lookup sip.example.lab >/dev/null
"$BIN" rs flush www.example.lab; expect "flush <name>: exit 0" "$?" 0
has "that name asked of the servers again" "$("$BIN" rs lookup www.example.lab)" "resolved"
has "another kept" "$("$BIN" rs lookup sip.example.lab)" "from the cache"
"$BIN" rs flush
out=$("$BIN" rs lookup sip.example.lab --trace)
has "flush: every name gone" "$out" "resolved"
# example.lab is a zone of a runtime of this machine (labex), which a resolver asks directly, not from the root down.
has "--trace: the zone's own server asked" "$out" "asked 127.0.0.42 for sip.example.lab. A"
has "and the zone's server" "$out" "asked 127.0.0.42 for sip.example.lab. A"

# ── top, log ────────────────────────────────────────────────────────────────
for _ in 1 2 3; do q 10.9.0.1 mail.example.lab A >/dev/null; done
q 127.0.0.1 ads.example.lab A >/dev/null
top=$("$BIN" rs top)
has "top: the names asked most" "$top" "mail.example.lab."
expect "with their count" "$(awk '$2 == "mail.example.lab." {print $1}' <<<"$top")" 3
has "top --clients" "$("$BIN" rs top --clients)" "10.9.0.1"
has "top --blocked" "$("$BIN" rs top --blocked)" "ads.example.lab."
lacks "top --blocked: no name that was not" "$("$BIN" rs top --blocked)" "mail.example.lab."
sleep 1
has "top --since: from the logs" "$("$BIN" rs top --since 1h)" "mail.example.lab."
log=$("$BIN" rs log --client 10.9.0.1)
expect "log --client: that client's lines alone" "$(grep -c 'client=10.9.0.1 ' <<<"$log")/$(grep -c . <<<"$log")" "3/3"
has "each with its time" "$log" "Z client=10.9.0.1 proto=udp q=mail.example.lab."
expect "log --blocked" "$("$BIN" rs log --blocked | grep -c 'st=blocked')" "$("$BIN" rs log --blocked | grep -c .)"
has "log --name, a glob" "$("$BIN" rs log --name 'mail.*' --limit 1)" "q=mail.example.lab."
expect "--limit" "$("$BIN" rs log --limit 2 | grep -c .)" 2
"$BIN" rs log --follow > "$T/follow.out" 2>&1 & FOL=$!
sleep 1.5
q 127.0.0.1 alias.example.lab A >/dev/null
sleep 2.5
kill "$FOL" 2>/dev/null; wait "$FOL" 2>/dev/null
has "log --follow: a line that came after it started" "$(cat "$T/follow.out")" "q=alias.example.lab."
lacks "and no cursor line" "$(cat "$T/follow.out")" "# "

# ── block, allow ────────────────────────────────────────────────────────────
"$BIN" rs block www.other.lab; expect "block <name>: exit 0" "$?" 0
expect "the name blocked at once" "$(a 127.0.0.1 www.other.lab)" "0.0.0.0"
has "the policy says why" "$(q 127.0.0.1 www.other.lab A)" "blocked by the policy"
has "block: its rules listed" "$("$BIN" rs block)" "deny www.other.lab"
"$BIN" rs allow ads.example.lab
expect "allow: over a list" "$(a 127.0.0.1 ads.example.lab)" "198.18.0.66"
expect "and every name below it" "$(a 127.0.0.1 sub.ads.example.lab)" "198.18.0.67"
"$BIN" rs block sub.ads.example.lab
expect "the longer name decides" "$(a 127.0.0.1 sub.ads.example.lab)" "0.0.0.0"
"$BIN" rs allow --remove ads.example.lab
expect "--remove: the list's again" "$(a 127.0.0.1 ads.example.lab)" "0.0.0.0"
"$BIN" rs block --remove ads.example.lab >/dev/null; expect "--remove of a rule there is not: exit 1" "$?" 1
"$BIN" rs block www.other.lab --group kids
expect "--group: a group's own rule" "$(a 10.9.0.3 www.other.lab)" ""
has "with the group's block answer" "$(q 10.9.0.3 www.other.lab A)" "NXDOMAIN"
"$BIN" rs block --remove www.other.lab
expect "the everyone rule gone, everyone else answered" "$(a 127.0.0.1 www.other.lab)" "198.18.1.7"
has "and the group's rule still in force" "$(q 10.9.0.3 www.other.lab A)" "NXDOMAIN"
BEFORE_MS=$(date +%s%3N)
# The time of a --for counts from the verb, before the policy's sync, which a loaded disk can hold for seconds.
"$BIN" rs block host1.example.lab --for 30s
UNTIL=$(sed -n 's/^deny host1\.example\.lab .*until=\([0-9]*\).*/\1/p' "$T/p.policy")
expect "--for: in force for its whole time, not to the second before" \
    "$([ -n "$UNTIL" ] && [ $((UNTIL * 1000)) -ge $((BEFORE_MS + 30000)) ] && echo yes || echo "until=$UNTIL from $BEFORE_MS")" yes
expect "--for: blocked" "$(a 127.0.0.1 host1.example.lab)" "0.0.0.0"
has "the time left listed" "$("$BIN" rs block)" "for "
"$BIN" rs block host1.example.lab --for 1s
got=""; for _ in $(seq 1 150); do got=$(a 127.0.0.1 host1.example.lab); [ "$got" = 198.18.0.77 ] && break; sleep 0.1; done
expect "and not once it passed" "$got" "198.18.0.77"
"$BIN" rs block 'x y' >/dev/null; expect "block of no name: exit 1" "$?" 1
"$BIN" rs block foo.lab --group nobody >/dev/null; expect "block for a group there is not: exit 1" "$?" 1

# ── pause ───────────────────────────────────────────────────────────────────
"$BIN" rs pause
expect "pause: a listed name answered" "$(a 127.0.0.1 ads.example.lab)" "198.18.0.66"
has "the pause a line of the policy" "$(cat "$T/p.policy")" "pause"
"$BIN" rs resume
expect "resume: blocked again" "$(a 127.0.0.1 ads.example.lab)" "0.0.0.0"
# The time of a --for counts from the verb, before the policy's sync, which a loaded disk can hold for seconds.
"$BIN" rs pause --for 30s --group kids
has "pause --group: that group's alone" "$(q 10.9.0.3 ads.example.lab A)" "198.18.0.66"
expect "the others still blocked" "$(a 127.0.0.1 ads.example.lab)" "0.0.0.0"
"$BIN" rs pause --for 1s --group kids
got=""; for _ in $(seq 1 150); do got=$(q 10.9.0.3 ads.example.lab A); [[ "$got" == *NXDOMAIN* ]] && break; sleep 0.1; done
has "until it passed" "$got" "NXDOMAIN"

# ── group, client, record ───────────────────────────────────────────────────
"$BIN" rs group add guests block-answer=refused; expect "group add: exit 0" "$?" 0
"$BIN" rs group add guests >/dev/null; expect "a group twice: exit 1" "$?" 1
"$BIN" rs client set 10.9.0.1 guests
has "client set: the group's block answer" "$(q 10.9.0.1 ads.example.lab A)" "REFUSED"
"$BIN" rs group set guests block-answer=nodata
has "group set: the new setting" "$(q 10.9.0.1 ads.example.lab A)" "ANSWER: 0"
has "group list" "$("$BIN" rs group list)" "group guests block-answer=nodata"
# A switch is a bare word: set puts it in, unset takes it away; a value form is refused.
"$BIN" rs group set guests no-aaaa
has "group set no-aaaa: no AAAA for the group" "$(q 10.9.0.1 www.example.lab AAAA)" "ANSWER: 0"
has "and the line holds the word" "$("$BIN" rs group list)" "group guests block-answer=nodata no-aaaa"
"$BIN" rs group unset guests no-aaaa
has "group unset no-aaaa: AAAA again" "$(q 10.9.0.1 www.example.lab AAAA +short)" "2001:db8::1"
"$BIN" rs group set guests aaaa=off >/dev/null 2>&1; expect "a switch as key=value: exit 1" "$?" 1
"$BIN" rs group del guests >/dev/null; expect "a group a client names stays: exit 1" "$?" 1
"$BIN" rs client del 10.9.0.1
"$BIN" rs group del guests; expect "group del once nothing names it" "$?" 0
expect "client del: back to default" "$(a 10.9.0.1 ads.example.lab)" "0.0.0.0"
"$BIN" rs record add nas.home.arpa A 192.168.1.10
expect "record add: answered at once" "$(a 127.0.0.1 nas.home.arpa)" "192.168.1.10"
has "record list" "$("$BIN" rs record list)" "record nas.home.arpa A 192.168.1.10"
"$BIN" rs record add bad.home.arpa A not-an-address >/dev/null; expect "a record that does not read: exit 1" "$?" 1
"$BIN" rs record del nas.home.arpa
has "record del: gone" "$(q 127.0.0.1 nas.home.arpa A)" "NXDOMAIN"

# ── device ──────────────────────────────────────────────────────────────────
dev=$("$BIN" rs device add phone --group kids)
id=$(awk '$1 == "id" {print $2}' <<<"$dev")
expect "device add: an id of 26 letters and digits" "$(grep -cE '^[a-z2-7]{26}$' <<<"$id")" 1
has "its DoT name under --domain" "$dev" "DoT	$id.dns.lab"
has "its DoH URL" "$dev" "DoH	https://dns.lab/dns-query/$id"
has "and a QR code of it" "$dev" "▀"
has "device list" "$("$BIN" rs device list)" "phone	kids"
has "device show: the same id" "$("$BIN" rs device show phone)" "$id"
# The id in the DoH path makes this machine's question the kids'.
doh() { python3 -c '
import base64, struct, sys, urllib.request, urllib.error
q = struct.pack("!HHHHHH", 0, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(l)]) + l.encode() for l in sys.argv[2].split(".")) + b"\0" + struct.pack("!HH", 1, 1)
u = "http://127.0.0.1:18053/dns-query" + sys.argv[1] + "?dns=" + base64.urlsafe_b64encode(q).decode().rstrip("=")
# The resolver answers its --domain alone, as the entrance asks it.
h = {"Host": "dns.lab"}
if len(sys.argv) > 3: h["X-Forwarded-For"] = sys.argv[3]
r = urllib.request.Request(u, headers=h)
try: print(["NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"][urllib.request.urlopen(r).read()[3] & 15])
except urllib.error.HTTPError as e: print(e.code)' "$@"; }
expect "a DoH client naming the id is the device's group" "$(doh "/$id" ads.example.lab)" NXDOMAIN
expect "one naming none is its address's" "$(doh "" ads.example.lab)" NOERROR
expect "one naming an id there is not too" "$(doh "/aaaaaaaaaaaaaaaaaaaaaaaaaa" ads.example.lab)" NOERROR
expect "a client --recursion does not name, through the entrance: 403" "$(doh "" www.example.lab 8.8.8.8)" 403
expect "the same client naming the device's id: answered, as the device" "$(doh "/$id" ads.example.lab 8.8.8.8)" NXDOMAIN
sleep 1
has "the device named in the log" "$("$BIN" rs log --name ads.example.lab --limit 3)" "device=phone"
"$BIN" rs device del phone
expect "device del: the id no longer the device's" "$(doh "/$id" ads.example.lab)" NOERROR

# ── lists ───────────────────────────────────────────────────────────────────
lists=$("$BIN" rs lists)
has "lists: a file with its rules" "$lists" "$T/ads.txt	block	1 rules"
has "a URL fetched" "$lists" "https://127.0.0.1:18780/remote.txt	block	1 rules"
expect "its name blocked" "$(a 127.0.0.1 tracker.example.lab)" "0.0.0.0"
lists=$("$BIN" rs lists --update)
has "lists --update: asked again with its ETag, not modified" "$lists" "not modified"
expect "the server was given the ETag" "$(tail -1 "$T/web/asked" | grep -c '^"')" 1
printf '||tracker.example.lab^\n||host2.example.lab^\n' > "$T/web/remote.txt"
lists=$("$BIN" rs lists --update)
has "a list that changed: fetched again" "$lists" "remote.txt	block	2 rules"
expect "and its new rule in force" "$(a 127.0.0.1 host2.example.lab)" "0.0.0.0"

# ── with two shards ─────────────────────────────────────────────────────────
"$BIN" create dns rs2 -p 53 --bind 127.0.0.2 --recursion lan --rrl 0 --shards 2 -s >/dev/null 2>&1
lab_wait 127.0.0.2 53 || { echo "  FATAL: rs2 never bound"; exit 2; }
sleep 1
for i in $(seq 1 30); do dig +tries=1 +time=4 -b 127.0.0.1 -p 53 @127.0.0.2 www.example.lab A >/dev/null 2>&1; done
expect "top over two shards: every shard's counted, summed" "$("$BIN" rs2 top | awk '$2 == "www.example.lab." {print $1}')" 30
"$BIN" rs2 flush; expect "flush over two shards: exit 0" "$?" 0
has "lookup on two shards: shard 0 alone answers" "$("$BIN" rs2 lookup www.example.lab | grep -c '^www')" 1

# ── refusals ────────────────────────────────────────────────────────────────
out=$("$BIN" rs nosuchverb 2>&1); rc=$?
has "a verb a dns runtime lacks" "$out" "is no verb of a dns runtime"
expect "exit 1" "$rc" 1
out=$("$BIN" verb rs nosuchverb 2>&1); rc=$?
has "the worker refuses one it lacks too" "$out" "nosuchverb is no verb of rs"
"$BIN" create dns auth -p 53 --bind 127.0.0.3 --zone "$T/other.zone" --proxy none -s >/dev/null 2>&1
sleep 1
has "an authoritative runtime asked for lookup" "$("$BIN" auth lookup www.other.lab 2>&1)" "resolves for nobody"
has "help lists the verbs" "$("$BIN" rs help)" "lookup <name> [type]"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
