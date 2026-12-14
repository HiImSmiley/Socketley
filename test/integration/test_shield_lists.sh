#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: a shield's --blocklist and --allowlist, from a file and from https:// (a local server with an
# ETag), in the formats lists come in: Spamhaus DROP, the Tor bulk exit list, an ipdeny zone, CIDR with comments.
#
# What each check would catch:
#   * a list format read wrong: a DROP line's "; SBL..." or a bare Tor address taken as nothing
#   * an allowlisted address refused because a blocklist names its network
#   * a list read once and never again: a file that changed, a URL's copy that the server changed
#   * a server's ETag not sent back, so every refresh downloads the whole list
#   * a broken list that empties what the old one banned, rather than keeping it with an error
#   * `unban` taking away what a list holds, which the list would bring back at its next read
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
if [ -z "${SL_IN_NETNS:-}" ]; then
    if ! unshare -rn true 2>/dev/null; then
        echo "=== Integration: a shield's lists ==="
        echo "  SKIP: no unprivileged network namespace here"
        exit 0
    fi
    exec unshare -rn env SL_IN_NETNS=1 BIN="$BIN" bash "$0" "$@"
fi
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
has() { if printf '%s' "$2" | grep -qE -- "$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: '$3' not in: $2"; fi; }

echo "=== Integration: a shield's lists ==="
ip link set lo up
daemon_isolate shieldlist
unset SOCKETLEY_CONFIG
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1945)); PW=$((SL_PORT_BASE + 1946))
H=10.79.0.1

unshare -n sleep 100000 &
NSB=$!
WEB=""
cleanup() { [ -n "$WEB" ] && kill "$WEB" 2>/dev/null; kill "$NSB" 2>/dev/null; wait "$NSB" 2>/dev/null; daemon_stop; }
trap cleanup EXIT
sleep 0.2
ip link add sl0 type veth peer name sl1 netns "/proc/$NSB/ns/net"
ip addr add "$H/16" dev sl0
ip link set sl0 up
inb() { nsenter -t "$NSB" -n -- "$@"; }
inb ip link set lo up
for a in 10.79.0.2 10.79.0.7 10.79.1.5 10.79.1.6 10.79.2.9 10.79.3.3; do inb ip addr add "$a/16" dev sl1; done
inb ip link set sl1 up

# The list server: https:// with a certificate the shield is given, an ETag, and a log of what each GET brought.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -keyout "$T/web.key" -out "$T/web.pem" \
    -subj /CN=127.0.0.1 -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
mkdir -p "$T/web"
cat > "$T/web.py" <<'EOF'
import hashlib, http.server, os, ssl, sys
root, port = sys.argv[1], int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = open(os.path.join(root, self.path.lstrip("/")), "rb").read()
        tag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
        with open(os.path.join(root, "asked"), "a") as f:
            f.write((self.headers.get("If-None-Match") or "-") + "\n")
        if self.headers.get("If-None-Match") == tag:
            self.send_response(304); self.send_header("ETag", tag); self.end_headers(); return
        self.send_response(200); self.send_header("ETag", tag)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
srv = http.server.HTTPServer(("127.0.0.1", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(root, "..", "web.pem"), os.path.join(root, "..", "web.key"))
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
EOF
# The Tor bulk exit list: one bare address a line.
printf '10.79.1.5\n192.0.2.44\n' > "$T/web/tor.txt"
python3 -I "$T/web.py" "$T/web" "$PW" & WEB=$!
for _ in $(seq 1 50); do ss -ltn "sport = :$PW" | grep -q LISTEN && break; sleep 0.1; done

# Spamhaus DROP: "prefix ; SBL id", with comment lines.
printf '; Spamhaus DROP List 2026/12/14\n; Last-Modified: Mon, 14 Dec 2026\n10.79.0.0/24 ; SBL123456\n198.51.100.0/24 ; SBL7\n' \
    > "$T/drop.txt"
# An ipdeny zone: CIDR a line, nothing else.
printf '10.79.2.0/24\n203.0.113.0/24\n' > "$T/zone.zone"
printf '# the office\n10.79.0.7/32\n' > "$T/allow.txt"

export SOCKETLEY_SHIELD_LIST_CA="$T/web.pem" SOCKETLEY_SHIELD_LIST_REFRESH=2
daemon_start "$BIN"
mkdir -p "$T/site"; echo hello > "$T/site/index.html"
out=$("$BIN" create shield sh --blocklist "$T/drop.txt,$T/zone.zone,https://127.0.0.1:$PW/tor.txt" \
    --allowlist "$T/allow.txt" -s 2>&1)
check "a shield with lists is made" "$out" ""
"$BIN" create web site -p "$P" --bind "$H" --root "$T/site" --shield sh -s >/dev/null 2>&1
for _ in $(seq 1 50); do ss -ltn "sport = :$P" | grep -q LISTEN && break; sleep 0.1; done
has "a list that is no https:// URL nor an absolute path is refused" \
    "$("$BIN" create shield sh2 --blocklist http://127.0.0.1/x.txt 2>&1)" "https"

get() { local o rc; o=$(inb curl -s -m 3 --interface "$1" "http://$H:$P/index.html"); rc=$?; case $rc in 0) echo "$o" ;; 52|56) echo closed ;; *) echo "rc=$rc" ;; esac; }
# until WANT FROM: waits up to 6 s for FROM's answer to be WANT, and prints the last.
# until_is WANT ADDRESS [TRIES]: a fetch runs on its own thread against a Python server, which a loaded box can hold
# for seconds, so what waits on one is given 200 tries (20 s and more) where a file read is given 60.
until_is() { local r; for _ in $(seq 1 "${3:-60}"); do r=$(get "$2"); [ "$r" = "$1" ] && break; sleep 0.1; done; echo "$r"; }

check "an address in a DROP line's network is refused" "$(until_is closed 10.79.0.2)" closed
check "an address on the allowlist is served though a blocklist names its network" "$(get 10.79.0.7)" hello
check "an address of an ipdeny zone is refused" "$(get 10.79.2.9)" closed
check "a Tor exit fetched over https:// is refused" "$(until_is closed 10.79.1.5 200)" closed
check "an address in none is served" "$(get 10.79.1.6)" hello
has "why names the list" "$("$BIN" sh why 10.79.0.2 2>&1)" "banned as 10.79.0.0/24 by --blocklist $T/drop.txt"
has "why names the allowlist" "$("$BIN" sh why 10.79.0.7 2>&1)" "never banned \(--allowlist $T/allow.txt\)"
has "unban will not take what a list holds" "$("$BIN" sh unban 10.79.0.0/24 2>&1)" "banned by a --blocklist"
st=$("$BIN" stats sh 2>&1)
has "stats counts each list's prefixes" "$st" "blocklist $T/drop.txt:2 prefixes, read"
has "and the fetched one's" "$st" "blocklist https://127.0.0.1:$PW/tor.txt:2 prefixes"

# A file that changes is read again.
printf '10.79.3.0/24 ; SBL9\n' > "$T/drop.txt"
check "a list file that changed: the network it took out is served again" "$(until_is hello 10.79.0.2)" hello
check "and the one it put in is refused" "$(until_is closed 10.79.3.3)" closed

# A broken list keeps what the last good one banned.
printf 'this is not a list\n<html>oops</html>\n' > "$T/drop.txt"
sleep 2
check "a list that broke keeps what it banned" "$(get 10.79.3.3)" closed
has "and says so" "$("$BIN" stats sh 2>&1)" "blocklist $T/drop.txt:1 prefixes, error: no address in 2 lines"

# The URL's list changed at the server: fetched again within the refresh, with the ETag of the copy it holds.
printf '10.79.1.6\n' > "$T/web/tor.txt"
check "a fetched list that changed at the server is fetched again" "$(until_is closed 10.79.1.6 200)" closed
check "and the address it no longer names is served" "$(until_is hello 10.79.1.5)" hello
sleep 3
has "a refresh brings the server's ETag back" "$(tail -1 "$T/web/asked")" '^"[0-9a-f]{16}"$'

# A server that goes away keeps the copy.
kill "$WEB"; wait "$WEB" 2>/dev/null; WEB=""
sleep 3
check "a list whose server is gone keeps its last copy" "$(get 10.79.1.6)" closed

[ "$FAIL" -gt 0 ] && tail -8 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
echo "=== Results: $PASS passed, $FAIL failed ==="
exit "$FAIL"
