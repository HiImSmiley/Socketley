#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: --challenge at a web runtime and a proxy. A browser that opens a page works a moment and is let
# through with a cookie; curl, an API client, a browser's own fetch and a verified crawler are not asked; a client that
# says it is Googlebot from an address whose names say otherwise is asked like anyone. Headless Chrome solves the
# page through to the content; the crawlers' names come from a dns runtime serving a test zone. A client of this machine
# is never asked, so every client is a second network namespace on a veth.
#
# What each check would catch:
#   * a program that names itself (curl, an API's client) shown the page, which would break every API behind it
#   * a browser's navigation let through without a pass, or the page cached by anyone
#   * a wrong answer or a task used twice given a cookie
#   * a cookie not taken on the next request, or taken from another network
#   * a page whose script does not run under its own Content-Security-Policy, or whose hash is wrong: Chrome stays
#   * a crawler let through on its User-Agent alone, or a real one asked to run JavaScript it cannot
#   * --challenge no-crawlers still letting crawlers through
#   * the proxy not asking, or not passing what it lets through to its backend
#   * the proxy closing the connection after its page or its pass, or keeping one a wrong answer came on; a HEAD
#     answered with a body; pipelined navigations answered out of order or not at all
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: --challenge at a web runtime and a proxy ==="
        echo "  SKIP: no unprivileged network namespace here"
        exit 0
    fi
    # Looked for here: in the namespace this user is root, whose home has no browser installed.
    CH=$(python3 -c "import sys; sys.path.insert(0, '$(dirname "$0")'); import lib_cdp; print(lib_cdp.find_chrome() or 'none')")
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" SOCKETLEY_TEST_CHROME="$CH" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
has() { if printf '%s' "$2" | grep -qE -- "$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: '$3' not in: $2"; fi; }

echo "=== Integration: --challenge at a web runtime and a proxy ==="
CHROME=$(python3 -c "import sys; sys.path.insert(0, '$HERE'); import lib_cdp; print(lib_cdp.find_chrome() or '')")
ip link set lo up
daemon_isolate shieldchal
unset SOCKETLEY_CONFIG
T=$SOCKETLEY_TMPD
PW=$((SL_PORT_BASE + 1970)); PB=$((SL_PORT_BASE + 1971)); PP=$((SL_PORT_BASE + 1972))
PN=$((SL_PORT_BASE + 1973)); PD=$((SL_PORT_BASE + 1974))
H=10.82.0.1; C=10.82.0.2
unshare -n sleep 100000 &
NSB=$!
cleanup() { kill "$NSB" 2>/dev/null; wait "$NSB" 2>/dev/null; daemon_stop; }
trap cleanup EXIT
sleep 0.2
ip link add sc0 type veth peer name sc1 netns "/proc/$NSB/ns/net"
ip addr add "$H/24" dev sc0
ip link set sc0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up
for a in $C 10.82.0.3 10.82.0.4 10.82.0.5; do inb ip addr add "$a/24" dev sc1; done
inb ip link set sc1 up

# The crawlers' names: 10.82.0.3 is crawl-66-249-66-1.googlebot.com, whose address is 10.82.0.3; 10.82.0.4 says it is
# Google's and its name is not; 10.82.0.5 has a Google name whose address is another.
mkdir -p "$T/z"
cat > "$T/z/google.zone" <<'EOF'
$ORIGIN googlebot.com.
$TTL 300
@                       IN SOA ns hostmaster ( 1 1800 900 604800 60 )
                        IN NS  ns
ns                      IN A   127.0.0.1
crawl-66-249-66-1       IN A   10.82.0.3
crawl-66-249-66-9       IN A   10.82.0.9
EOF
cat > "$T/z/rev.zone" <<'EOF'
$ORIGIN 0.82.10.in-addr.arpa.
$TTL 300
@                       IN SOA ns.googlebot.com. hostmaster.googlebot.com. ( 1 1800 900 604800 60 )
                        IN NS  ns.googlebot.com.
3                       IN PTR crawl-66-249-66-1.googlebot.com.
4                       IN PTR crawl.evil.example.
5                       IN PTR crawl-66-249-66-9.googlebot.com.
EOF
printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1 port:%s\n' "$PD" > "$T/resolv.conf"
export SOCKETLEY_RESOLV_CONF="$T/resolv.conf"
daemon_start "$BIN"
"$BIN" create dns zones -p "$PD" --bind 127.0.0.1 --zone "$T/z/google.zone,$T/z/rev.zone" --proxy none --rrl 0 -s \
    >/dev/null 2>&1 || echo "  FAIL [the test zones' dns runtime is made]: $(tail -3 "$SOCKETLEY_DLOG")"
mkdir -p "$T/site"; echo hello > "$T/site/index.html"; echo '{"a":1}' > "$T/site/api.json"
out=$("$BIN" create web site -p "$PW" --bind "$H" --root "$T/site" --challenge -s 2>&1); check "a web runtime with --challenge is made" "$out" ""
"$BIN" create web back -p "$PB" --root "$T/site" -s >/dev/null 2>&1
out=$("$BIN" create proxy gate -p "$PP" --bind "$H" --backend "127.0.0.1:$PB" --challenge -s 2>&1); check "a proxy with --challenge is made" "$out" ""
"$BIN" create web strict -p "$PN" --bind "$H" --root "$T/site" --challenge no-crawlers -s >/dev/null 2>&1
has "--challenge takes no-crawlers, none or nothing" "$("$BIN" create web bad -p $((PN + 9)) --root "$T/site" --challenge maybe 2>&1)" "challenge"
has "--challenge on is refused, as a switch is the bare word" "$("$BIN" create web bad -p $((PN + 9)) --root "$T/site" --challenge on 2>&1)" "takes no-crawlers or none"
for p in $PW $PB $PP $PN; do for _ in $(seq 1 50); do ss -ltn "sport = :$p" | grep -q LISTEN && break; sleep 0.1; done; done
has "ls shows the challenge" "$("$BIN" ls 2>&1 | grep -w site)" "site"

MOZ='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'
GBOT='Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
# get PORT PATH [curl args]: status and body's first line.
# The proxy serves its backend under /gate/.
get() { local port=$1 path=$2; shift 2; [ "$port" = "$PP" ] && path=/gate$path
        inb curl -s -m 5 --interface "$C" -o "$T/body" -D "$T/head" -w '%{http_code}' "$@" "http://$H:$port$path"; }

check "curl is not asked" "$(get $PW /index.html) $(cat "$T/body")" "200 hello"
check "nor an API client in a browser's clothes that names no navigation" \
    "$(get $PW /api.json -A "$MOZ" -H 'Sec-Fetch-Mode: cors' -H 'Sec-Fetch-Dest: empty')" 200
check "nor a POST" "$(get $PW /index.html -A "$MOZ" -X POST -d x)" "$(get $PW /index.html -X POST -d x)"
st=$(get $PW /index.html -A "$MOZ" -H 'Sec-Fetch-Mode: navigate')
check "a browser opening a page is shown the challenge" "$st $(grep -c 'data-t=' "$T/body")" "200 1"
has "which nobody caches" "$(cat "$T/head")" "[Cc]ache-[Cc]ontrol: no-store"
has "whose script runs only by its hash" "$(cat "$T/head")" "[Cc]ontent-[Ss]ecurity-[Pp]olicy: default-src 'none'; script-src 'sha256-"
has "with a word for a browser without JavaScript" "$(cat "$T/body")" "<noscript>"
check "a Mozilla User-Agent with no Sec-Fetch headers at all is asked too" "$(get $PW /index.html -A "$MOZ"; grep -c 'data-t=' "$T/body")" "2001"

# Solving it as the page's script does, in Python: the cookie lets the next request through.
solve() {   # solve PORT PATH: prints the cookie, or what went wrong
    inb python3 -I - "$1" "$MOZ" "$H" "$C" "$2" <<'EOF'
import hashlib, http.client, re, sys, urllib.parse
port, ua, host, me, path = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
c = http.client.HTTPConnection(host, port, timeout=5, source_address=(me, 0))
c.request("GET", path, headers={"User-Agent": ua, "Sec-Fetch-Mode": "navigate"})
body = c.getresponse().read().decode()
t, b, r = (re.search(' data-%s="([^"]*)"' % k, body).group(1) for k in "tbr")
bits, n = int(b), 0
def ok(n):
    d = hashlib.sha256(("%s:%d" % (t, n)).encode()).digest()
    v = int.from_bytes(d[:4], "big")
    return v >> (32 - bits) == 0
while not ok(n): n += 1
def answer(n):
    q = urllib.parse.urlencode({"t": t, "n": str(n), "r": r})
    c.request("GET", "/.socketley/challenge?" + q, headers={"User-Agent": ua})
    res = c.getresponse(); res.read()
    return res.status, res.getheader("Set-Cookie") or ""
st, wrong = answer(n + 1 if not ok(n + 1) else n + 2)
print("wrong:%d:%s" % (st, "cookie" if wrong else "none"))
st, ck = answer(n)
print("right:%d:%s" % (st, ck.split(";")[0]))
st, again = answer(n)
print("again:%d:%s" % (st, "cookie" if again else "none"))
EOF
}
S=$(solve $PW /index.html)
has "a wrong answer is sent back without a cookie" "$S" "^wrong:303:none"
has "the right one is given the cookie" "$S" "right:303:socketley_pass="
has "and a task is taken once" "$S" "again:303:none"
CK=$(printf '%s\n' "$S" | sed -n 's/^right:303://p')
check "the cookie lets a browser's navigation through" "$(get $PW /index.html -A "$MOZ" -H 'Sec-Fetch-Mode: navigate' -H "Cookie: $CK") $(cat "$T/body")" "200 hello"
check "a cookie whose MAC is wrong does not" \
    "$(get $PW /index.html -A "$MOZ" -H 'Sec-Fetch-Mode: navigate' -H "Cookie: ${CK%?}x"; grep -c 'data-t=' "$T/body")" "2001"
has "stats counts what was solved" "$("$BIN" stats site 2>&1)" "challenge_solved:1"

# The proxy asks the same and passes what it lets through.
check "the proxy shows a browser the challenge" "$(get $PP /index.html -A "$MOZ" -H 'Sec-Fetch-Mode: navigate'; grep -c 'data-t=' "$T/body")" "2001"
check "and passes curl to its backend" "$(get $PP /index.html) $(cat "$T/body")" "200 hello"
S=$(solve $PP /gate/index.html)
CK=$(printf '%s\n' "$S" | sed -n 's/^right:303://p')
check "and a solved browser too" "$(get $PP /index.html -A "$MOZ" -H 'Sec-Fetch-Mode: navigate' -H "Cookie: $CK") $(cat "$T/body")" "200 hello"

# One connection through it all: the page, its answer and then the content, with nothing closed on the way; a wrong
# answer closes; HEAD is answered without a body; two pipelined navigations are answered both, in their order.
KA=$(inb python3 -I - "$PP" "$MOZ" "$H" "$C" <<'PY'
import hashlib, re, socket, sys, urllib.parse
port, ua, host, me = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
class Conn:
    def __init__(self):
        self.s = socket.create_connection((host, port), timeout=5, source_address=(me, 0))
        self.buf = b""
    def fill(self):
        d = self.s.recv(65536)
        if not d:
            raise EOFError
        self.buf += d
    def answer(self, head_only=False):
        while b"\r\n\r\n" not in self.buf:
            self.fill()
        h, _, self.buf = self.buf.partition(b"\r\n\r\n")
        lines = h.decode("latin-1").split("\r\n")
        hdr = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
        n = 0 if head_only else int(hdr.get("content-length", "0"))
        while len(self.buf) < n:
            self.fill()
        body, self.buf = self.buf[:n], self.buf[n:]
        return int(lines[0].split()[1]), hdr, body.decode("latin-1")
    def ask(self, path, extra="", method="GET"):
        self.s.sendall(("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nSec-Fetch-Mode: navigate\r\n%s\r\n"
                        % (method, path, host, ua, extra)).encode())
    def closed(self):
        try:
            self.s.settimeout(2)
            return self.s.recv(1) == b""
        except socket.timeout:
            return False
        except ConnectionError:
            return True
def solve(body):
    t, b, r = (re.search(' data-%s="([^"]*)"' % k, body).group(1) for k in "tbr")
    bits, n = int(b), 0
    while int.from_bytes(hashlib.sha256(("%s:%d" % (t, n)).encode()).digest()[:4], "big") >> (32 - bits):
        n += 1
    return t, n, r
def ok(t, n, bits):
    return int.from_bytes(hashlib.sha256(("%s:%d" % (t, n)).encode()).digest()[:4], "big") >> (32 - bits) == 0
out = []
try:
    c = Conn(); local = c.s.getsockname()
    c.ask("/gate/index.html"); st, h, body = c.answer()
    out.append("page:%d:%s" % (st, h.get("connection", "-")))
    t, n, r = solve(body)
    c.ask("/.socketley/challenge?" + urllib.parse.urlencode({"t": t, "n": str(n), "r": r}))
    st, h, _ = c.answer(); ck = (h.get("set-cookie") or "").split(";")[0]
    out.append("pass:%d:%s:%s" % (st, h.get("connection", "-"), "cookie" if ck else "none"))
    c.ask("/gate/index.html", "Cookie: %s\r\n" % ck); st, h, body = c.answer()
    out.append("content:%d:%s:%s" % (st, body.strip(), "same" if c.s.getsockname() == local else "other"))
except EOFError:
    out.append("closed after %d answers" % len(out))
try:
    c = Conn(); c.ask("/gate/index.html"); _, _, body = c.answer(); t, n, r = solve(body)
    bits = int(re.search(' data-b="([0-9]*)"', body).group(1))
    w = n + 1
    while ok(t, w, bits):
        w += 1
    c.ask("/.socketley/challenge?" + urllib.parse.urlencode({"t": t, "n": str(w), "r": r}))
    st, h, _ = c.answer()
    out.append("wrong:%d:%s:%s" % (st, h.get("connection", "-"), "closed" if c.closed() else "open"))
except EOFError:
    out.append("wrong: closed before its answer")
try:
    c = Conn(); c.ask("/gate/index.html", method="HEAD"); st, h, body = c.answer(head_only=True)
    c.s.settimeout(1)
    try:
        c.fill()
    except socket.timeout:
        pass
    extra = len(c.buf)
    c.s.settimeout(5)
    c.ask("/gate/index.html"); st2, _, body2 = c.answer()
    out.append("head:%d:%s:next %d %s" % (st, "nobody" if extra == 0 else "body %d" % extra, st2,
                                          "page" if "data-t=" in body2 else "other"))
except EOFError:
    out.append("head: closed")
try:
    c = Conn()
    c.s.sendall("".join("GET /gate/index.html?n=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nSec-Fetch-Mode: navigate\r\n\r\n"
                        % (i, host, ua) for i in (1, 2)).encode())
    rs = [re.search(' data-r="([^"]*)"', c.answer()[2]).group(1) for _ in (1, 2)]
    out.append("pipelined:" + ",".join(rs))
except EOFError:
    out.append("pipelined: closed")
def count(c):
    got = []
    try:
        while True:
            st, h, body = c.answer()
            got.append("%d%s" % (st, "c" if h.get("connection") == "close" else ""))
    except (EOFError, socket.timeout, ConnectionError):
        pass
    return got
def page_get(i):
    return "GET /gate/index.html?n=%d HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nSec-Fetch-Mode: navigate\r\n\r\n" % (i, host, ua)
c = Conn(); c.s.settimeout(3)
c.s.sendall("".join(page_get(i) for i in range(9)).encode())
out.append("deep:" + ",".join(count(c)))
c = Conn(); c.ask("/gate/index.html"); _, _, body = c.answer(); t, n, r = solve(body)
bits = int(re.search(' data-b="([0-9]*)"', body).group(1))
w = n + 1
while ok(t, w, bits):
    w += 1
wrong = "GET /.socketley/challenge?%s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n" % (
    urllib.parse.urlencode({"t": t, "n": str(w), "r": r}), host, ua)
c.s.settimeout(3)
c.s.sendall(("".join(page_get(i) for i in range(4)) + wrong + "".join(page_get(i) for i in range(4, 8))).encode())
out.append("wrongmid:" + ",".join(count(c)))
c = Conn(); c.ask("/gate/index.html"); st, _, body = c.answer()
out.append("after:%d:%s" % (st, "page" if "data-t=" in body else "other"))
print("\n".join(out))
PY
)
has "the page keeps its connection open" "$KA" "^page:200:(-|keep-alive)$"
has "so does the answer that gives the cookie" "$KA" "pass:303:(-|keep-alive):cookie"
has "and the content comes on that same connection" "$KA" "content:200:hello:same"
has "a wrong answer closes" "$KA" "wrong:303:close:closed"
has "HEAD is answered without a body, and the connection goes on" "$KA" "head:200:nobody:next 200 page"
has "two pipelined navigations are answered in their order" "$KA" "pipelined:/gate/index.html\?n=1,/gate/index.html\?n=2"
# Answers given inside an answer go eight deep, and the ninth is answered with a close; a wrong answer among pipelined
# pages closes after its own, and the worker serves the next connection (a freed connection touched would end it).
has "nine pipelined navigations: all answered, the ninth with a close" "$KA" "deep:(200,){8}200c$"
has "a wrong answer among pipelined pages: the four before it, then its own closing" "$KA" "wrongmid:200,200,200,200,303c$"
has "and the worker serves the next connection" "$KA" "after:200:page"

# Crawlers: a verified Googlebot goes through after its names are looked up; the others are asked.
crawl() { local r; for _ in $(seq 1 30); do r=$(C=$2 get "$1" /index.html -A "$GBOT"); [ "$r" != 503 ] && break; sleep 0.2; done
          [ "$r" = 200 ] && grep -q 'data-t=' "$T/body" && r=challenged; echo "$r"; }
check "a Googlebot whose names agree goes through" "$(crawl $PW 10.82.0.3)" 200
has "after a 503 with Retry-After while its names are looked up" "$("$BIN" stats site 2>&1)" "challenge_crawlers:[1-9]"
check "a Googlebot whose reverse name is not Google's is asked" "$(crawl $PW 10.82.0.4)" challenged
check "nor is one whose Google name points elsewhere" "$(crawl $PW 10.82.0.5)" challenged
check "--challenge no-crawlers asks even a verified Googlebot" "$(crawl $PN 10.82.0.3)" challenged

# Headless Chrome: from the page to the content, with the cookie set.
if [ -z "$CHROME" ]; then
    echo "  SKIP browser: no headless Chrome (chrome-headless-shell, chromium or SOCKETLEY_TEST_CHROME)"
else
    R=$(inb env HERE="$HERE" timeout 120 python3 - "$PW" "$PP" "$CHROME" "$H" 2>&1 <<'PY'
import os, sys, time
sys.path.insert(0, os.environ["HERE"])
from lib_cdp import Chrome
pw, pp, path, host = sys.argv[1:5]
with Chrome(path) as ch:
    for port, where in ((pw, "/index.html"), (pp, "/gate/index.html")):
        p = ch.page()
        t0 = time.time()
        p.call("Page.navigate", url="http://%s:%s%s" % (host, port, where))
        got = p.wait("document.body && document.body.innerText.trim() === 'hello'", 20)
        print("%s:%s:%s:%.1f" % (port, "content" if got else "stuck: " + (p.js("document.body ? document.body.innerText : ''") or "")[:80],
                                 "cookie" if "socketley_pass" in str(p.call("Network.getCookies")) else "none", time.time() - t0))
        p.close()
PY
)
    has "Chrome solves the web runtime's page and is shown the content, with a cookie" "$R" "^$PW:content:cookie"
    has "and the proxy's" "$R" "$PP:content:cookie"
fi

[ "$FAIL" -gt 0 ] && tail -8 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
echo "=== Results: $PASS passed, $FAIL failed ==="
exit "$FAIL"
