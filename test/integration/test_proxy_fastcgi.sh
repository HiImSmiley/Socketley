#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a proxy whose backend is an application server spoken to by FastCGI (--backend fastcgi://...).
#
# What each part would catch:
#   * a request written as records the server cannot read: the CGI variables, the body by Content-Length or chunked
#   * an answer read back wrong: the status, the fields, a body over several records, HEAD, a redirect
#   * a script that is not one handed to the interpreter: a path outside --root, a hidden file, /upload.jpg/x.php
#   * httpoxy (a Proxy header as HTTP_PROXY), and a connection to the server not kept between requests
#   * a server that answers garbage taken as an answer rather than a 502
# A stub server in python checks the protocol exactly; php-fpm, where it is installed, runs real scripts.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"
exec 2>&1

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok; else bad "$1" "got '$2', want '$3'"; fi; }
has() { if grep -qE -- "$3" <<<"$2"; then ok; else bad "$1" "no /$3/ in: $(printf '%s' "$2" | head -c 400)"; fi; }
hasnt() { if grep -qE -- "$3" <<<"$2"; then bad "$1" "/$3/ in: $(printf '%s' "$2" | head -c 400)"; else ok; fi; }

echo "=== Integration: a proxy in front of a FastCGI application server ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate proxyfcgi
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 700))
unset SOCKETLEY_CONFIG
STUB_PID=""; FPM_PID=""
trap '[ -n "$STUB_PID" ] && kill $STUB_PID 2>/dev/null; [ -n "$FPM_PID" ] && kill $FPM_PID 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"

# ── the site ────────────────────────────────────────────────────────────────
W="$T/www"
mkdir -p "$W/shop" "$W/uploads" "$W/.git"
for f in index.php hello.php shop/index.php shop/cart.php; do printf '<?php echo "%s";\n' "$f" > "$W/$f"; done
printf 'GIF89a <?php system("id"); ?>' > "$W/uploads/avatar.jpg"
printf 'SECRET=1\n' > "$W/.env"
printf 'body{}\n' > "$W/style.css"
for f in config.inc wp-config.php.bak 'index.php~' old.phtml dump.sql; do printf 'DB_PASSWORD=x\n' > "$W/$f"; done
head -c 3000000 /dev/urandom > "$W/uploads/video.mp4"
printf '[core]\n' > "$W/.git/config"
printf '<?php echo 1;\n' > "$W/.git/hook.php"
mkdir -p "$W/.well-known" "$T/outside"
printf '<?php echo 1;\n' > "$W/.well-known/acme.php"
printf '<?php echo 1;\n' > "$T/outside/evil.php"
ln -s "$T/outside/evil.php" "$W/escape.php"
ln -s "$W/hello.php" "$W/alias.php"

# ── a FastCGI server that says what it was sent ─────────────────────────────
cat > "$T/stub.py" <<'PY'
import hashlib, json, os, socket, struct, sys, threading
path, log = sys.argv[1], sys.argv[2]
conns = [0]
def rec(t, content=b""):
    return struct.pack(">BBHHBB", 1, t, 1, len(content), 0, 0) + content
def pairs(b):
    out, i = {}, 0
    def ln():
        nonlocal i
        x = b[i]
        if x < 128:
            i += 1; return x
        v = struct.unpack(">I", b[i:i+4])[0] & 0x7fffffff; i += 4; return v
    while i < len(b):
        a = ln(); c = ln()
        out[b[i:i+a].decode()] = b[i+a:i+a+c].decode(errors="replace"); i += a + c
    return out
def serve(c, n):
    buf = b""
    while True:
        params, stdin, keep, ended = b"", b"", False, False
        while not ended:
            while len(buf) < 8:
                d = c.recv(65536)
                if not d: return
                buf += d
            v, t, rid, ln_, pad, _ = struct.unpack(">BBHHBB", buf[:8])
            while len(buf) < 8 + ln_ + pad:
                d = c.recv(65536)
                if not d: return
                buf += d
            content, buf = buf[8:8+ln_], buf[8+ln_+pad:]
            if t == 1: keep = bool(content[2] & 1)
            elif t == 4: params += content
            elif t == 5:
                if content: stdin += content
                else: ended = True
        p = pairs(params)
        mode = p.get("HTTP_X_MODE", "")
        info = {k: p.get(k) for k in ("SCRIPT_FILENAME", "SCRIPT_NAME", "PATH_INFO", "REQUEST_METHOD", "QUERY_STRING",
                "CONTENT_LENGTH", "CONTENT_TYPE", "HTTP_PROXY", "HTTP_COOKIE", "REQUEST_URI", "DOCUMENT_ROOT",
                "HTTP_X_UNDER_SCORE", "GATEWAY_INTERFACE", "REDIRECT_STATUS")}
        info["stdin"] = stdin[:4096].decode(errors="replace"); info["stdin_sha"] = hashlib.sha256(stdin).hexdigest()
        info["conn"] = n
        with open(log, "a") as f: f.write(json.dumps(info) + "\n")
        if mode == "garbage":
            c.sendall(b"this is not FastCGI at all\r\n"); c.close(); return
        out = b""
        if mode == "stderr": out += rec(7, b"PHP Warning: told the log\n")
        if mode == "404": head = b"Status: 404 Not Found\r\nContent-Type: text/plain\r\n\r\n"; body = b"nope"
        elif mode == "redirect": head = b"Location: https://example.test/there\r\n\r\n"; body = b""
        elif mode == "big": head = b"Content-Type: application/octet-stream\r\n\r\n"; body = bytes(range(256)) * 800
        elif mode == "nohead": head = b""; body = b""
        elif mode == "accel": head = b"X-Accel-Redirect: /private/a.zip\r\nContent-Length: 0\r\n\r\n"; body = b""
        else: head = b"Content-Type: application/json\r\nX-Script: yes\r\n\r\n"; body = json.dumps(info).encode()
        whole = head + body
        for i in range(0, len(whole), 30000): out += rec(6, whole[i:i+30000])
        out += rec(6) + rec(3, b"\0\0\0\0\0\0\0\0")
        c.sendall(out)
        if not keep: c.close(); return
s = socket.socket(socket.AF_UNIX); s.bind(path); s.listen(16)
while True:
    c, _ = s.accept(); conns[0] += 1
    threading.Thread(target=serve, args=(c, conns[0]), daemon=True).start()
PY
python3 "$T/stub.py" "$T/stub.sock" "$T/stub.log" & STUB_PID=$!
for _ in $(seq 1 50); do [ -S "$T/stub.sock" ] && break; sleep 0.1; done

out=$("$BIN" create proxy site -p "$P" --backend "fastcgi://unix:$T/stub.sock" 2>&1); rc=$?
expect "a fastcgi backend without --root is refused" "$rc $(printf '%s' "$out" | grep -c 'root')" "1 1"
"$BIN" remove site >/dev/null 2>&1
"$BIN" create proxy site -p "$P" --domain site --backend "fastcgi://unix:$T/stub.sock" --root "$W" -s >/dev/null 2>&1 \
    || bad "a FastCGI proxy is made" "$(tail -3 "$SOCKETLEY_DLOG")"
# Each proxy answers its --domain alone, so every request names it.
curl() { command curl --resolve "site:$P:127.0.0.1" --resolve "php:$((P+1)):127.0.0.1" \
    --resolve "sitetls:$((P+2)):127.0.0.1" "$@"; }
for _ in $(seq 1 50); do curl -s -o /dev/null "http://site:$P/" && break; sleep 0.1; done
U="http://site:$P"
last() { tail -1 "$T/stub.log" 2>/dev/null; }
j() { python3 -c "import json,sys; d=json.loads(sys.argv[1]); print($2)" "$1" 2>/dev/null; }

# ── a request, written as the server reads it ───────────────────────────────
r=$(curl -s -D "$T/h" "$U/hello.php?a=1&b=2" -H 'Cookie: x=1' -H 'Proxy: http://evil.test:8080' -H 'X_Under_Score: 1')
expect "a script's answer comes back with its fields" "$(grep -c '^X-Script: yes' "$T/h") $(head -1 "$T/h" | tr -d '\r')" "1 HTTP/1.1 200 OK"
L=$(last)
expect "SCRIPT_FILENAME is the script under --root" "$(j "$L" 'd["SCRIPT_FILENAME"]')" "$W/hello.php"
expect "and SCRIPT_NAME, QUERY_STRING and the method as CGI/1.1 says" \
    "$(j "$L" 'd["SCRIPT_NAME"]+" "+d["QUERY_STRING"]+" "+d["REQUEST_METHOD"]+" "+d["GATEWAY_INTERFACE"]')" "/hello.php a=1&b=2 GET CGI/1.1"
expect "a cookie is passed on" "$(j "$L" 'd["HTTP_COOKIE"]')" "x=1"
expect "a Proxy header is not (httpoxy), nor one whose name holds an underscore" \
    "$(j "$L" 'str(d["HTTP_PROXY"])+" "+str(d["HTTP_X_UNDER_SCORE"])')" "None None"

r=$(curl -s "$U/shop/cart.php/extra/part")
expect "what follows the script is PATH_INFO" "$(j "$(last)" 'd["SCRIPT_NAME"]+" "+d["PATH_INFO"]')" "/shop/cart.php /extra/part"
r=$(curl -s "$U/shop/")
expect "a directory is its index script" "$(j "$(last)" 'd["SCRIPT_NAME"]')" "/shop/index.php"
r=$(curl -s "$U/blog/2026/hello-world")
expect "a path nothing answers goes to the index script, as a front controller" \
    "$(j "$(last)" 'd["SCRIPT_NAME"]+" "+d["REQUEST_URI"]')" "/index.php /blog/2026/hello-world"

# ── bodies ──────────────────────────────────────────────────────────────────
r=$(curl -s -X POST -H 'Content-Type: application/x-www-form-urlencoded' --data 'name=alice&x=1' "$U/hello.php")
L=$(last)
expect "a body by Content-Length is STDIN, with CONTENT_LENGTH and CONTENT_TYPE" \
    "$(j "$L" 'd["stdin"]+" "+d["CONTENT_LENGTH"]+" "+d["CONTENT_TYPE"]')" "name=alice&x=1 14 application/x-www-form-urlencoded"
r=$(printf 'chunked body here' | curl -s -X POST -H 'Transfer-Encoding: chunked' --data-binary @- "$U/hello.php")
expect "a chunked body is sent whole, with the CONTENT_LENGTH PHP needs" \
    "$(j "$(last)" 'd["stdin"]+" "+d["CONTENT_LENGTH"]')" "chunked body here 17"
head -c 300000 /dev/urandom > "$T/big.bin"
r=$(curl -s -X POST --data-binary @"$T/big.bin" "$U/hello.php")
expect "a body over several records arrives whole" "$(j "$(last)" 'd["CONTENT_LENGTH"]+" "+d["stdin_sha"]')" \
    "300000 $(sha256sum < "$T/big.bin" | cut -c1-64)"

head -c 2000000 /dev/urandom > "$T/upload.bin"
t=$(curl -s -o /dev/null -w '%{time_total}' -X POST --data-binary @"$T/upload.bin" "$U/hello.php")
expect "an upload that asks to continue is told to at once, not after the client's own second of waiting" \
    "$(python3 -c "import sys; print(float(sys.argv[1]) < 0.5)" "$t") $(j "$(last)" 'd["CONTENT_LENGTH"]')" "True 2000000"

# ── answers ─────────────────────────────────────────────────────────────────
expect "a script's Status is the answer's" "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Mode: 404' "$U/hello.php")" 404
expect "a Location with no Status is a redirect" \
    "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H 'X-Mode: redirect' "$U/hello.php")" "302 https://example.test/there"
curl -s -o "$T/big.out" -H 'X-Mode: big' "$U/hello.php"
expect "an answer over several records comes back whole" "$(stat -c %s "$T/big.out")" 204800
expect "a HEAD is answered without a body" "$(curl -s -I -o /dev/null -w '%{http_code} %{size_download}' "$U/hello.php")" "200 0"
curl -s -o /dev/null -H 'X-Mode: stderr' "$U/hello.php"
for _ in $(seq 1 20); do grep -q 'told the log' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
has "what the script writes to STDERR is in the log" "$(cat "$SOCKETLEY_DLOG")" 'PHP Warning: told the log'
expect "a server that answers no CGI head is a 502" "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Mode: nohead' "$U/hello.php")" 502
expect "an X-Accel-Redirect is refused rather than answered empty" \
    "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Mode: accel' "$U/hello.php")" 502
has "and says why in the log" "$(cat "$SOCKETLEY_DLOG")" 'X-Accel-Redirect'
expect "and one that answers garbage" "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Mode: garbage' "$U/hello.php")" 502

# ── a connection to the server per request ─────────────────────────────────
# One of php-fpm's workers serves a connection for as long as it lasts, so a kept one holds a worker from everyone.
: > "$T/stub.log"
curl -s -o /dev/null -o /dev/null "$U/hello.php?n=1" "$U/hello.php?n=2"
expect "each request is a connection of its own, which the server closes" "$(python3 -c '
import json,sys; print(len(set(json.loads(l)["conn"] for l in open(sys.argv[1]))))' "$T/stub.log")" 2
expect "and no connection is kept for it" "$("$BIN" stats site 2>&1 | grep -c '^pooled_connections')" 0

# ── what never reaches the interpreter ──────────────────────────────────────
: > "$T/stub.log"
code() { curl -s -o /dev/null -w '%{http_code}' --path-as-is "$U$1"; }
expect "a path out of --root is refused" "$(code '/../../etc/passwd')" 404
expect "and one spelled with %2e%2e" "$(code '/%2e%2e/%2e%2e/etc/passwd')" 404
expect "a hidden file is not served" "$(code '/.env')" 404
expect "nor a hidden directory's" "$(code '/.git/config')" 404
for f in /config.inc /wp-config.php.bak /index.php~ /old.phtml /dump.sql; do
    expect "a file a site keeps but never hands out ($f) is not served" "$(code "$f")" 404
done
expect "nor a script in a hidden directory" "$(code '/.git/hook.php')" 404
expect "none of them did" "$(wc -l < "$T/stub.log")" 0
r=$(curl -s "$U/.well-known/acme.php")
expect "but .well-known is the one hidden directory a site serves" "$(j "$(last)" 'd["SCRIPT_NAME"]')" "/.well-known/acme.php"
r=$(curl -s "$U/escape.php")
expect "a link out of --root is never the script" "$(j "$(last)" 'd["SCRIPT_FILENAME"]')" "$W/index.php"
r=$(curl -s "$U/alias.php")
expect "a link that stays inside is" "$(j "$(last)" 'd["SCRIPT_FILENAME"]')" "$W/alias.php"
# A script found once is asked of the disk again by inode; what is asked is that it is never one it no longer is.
printf '<?php\n' > "$W/known.php"; curl -s -o /dev/null "$U/known.php"; curl -s -o /dev/null "$U/known.php"
rm "$W/known.php"; ln -s "$T/outside/evil.php" "$W/known.php"
r=$(curl -s "$U/known.php")
expect "a known script swapped for a link out of --root is no longer the script" "$(j "$(last)" 'd["SCRIPT_FILENAME"]')" "$W/index.php"
rm "$W/known.php"
r=$(curl -s "$U/known.php")
expect "nor one that is gone" "$(j "$(last)" 'd["SCRIPT_NAME"]')" "/index.php"
r=$(curl -s "$U/uploads/avatar.jpg/x.php")
expect "an upload asked for as /upload.jpg/x.php is never the script: the index script is" \
    "$(j "$(last)" 'd["SCRIPT_FILENAME"]')" "$W/index.php"

# ── a file of the site's own is served from here ───────────────────────────
: > "$T/stub.log"
r=$(curl -s -D "$T/sh" "$U/style.css")
expect "an existing file that is no script is the site's own" "$(head -1 "$T/sh" | tr -d '\r') $r" "HTTP/1.1 200 OK body{}"
has "with its type, its validators and that it takes ranges" "$(cat "$T/sh")" 'Content-Type: text/css; charset=utf-8'
has "an ETag" "$(cat "$T/sh")" '^ETag: "'
has "a Last-Modified" "$(cat "$T/sh")" '^Last-Modified: [A-Z][a-z]{2}, '
has "and Accept-Ranges" "$(cat "$T/sh")" '^Accept-Ranges: bytes'
TAG=$(grep -i '^ETag:' "$T/sh" | cut -d' ' -f2 | tr -d '\r')
LM=$(grep -i '^Last-Modified:' "$T/sh" | cut -d' ' -f2- | tr -d '\r')
expect "the copy a client holds is not sent again (If-None-Match)" \
    "$(curl -s -o "$T/nm" -w '%{http_code} %{size_download}' -H "If-None-Match: $TAG" "$U/style.css")" "304 0"
expect "nor by its date (If-Modified-Since)" \
    "$(curl -s -o /dev/null -w '%{http_code}' -H "If-Modified-Since: $LM" "$U/style.css")" 304
expect "and a copy that is not the file's is" \
    "$(curl -s -o /dev/null -w '%{http_code}' -H 'If-None-Match: "other"' "$U/style.css")" 200
expect "a range is the bytes it names" "$(curl -s -D "$T/rh" -r 2-4 "$U/style.css") $(grep -ci '^Content-Range: bytes 2-4/7' "$T/rh")" "dy{ 1"
expect "a range past the end is 416" "$(curl -s -o /dev/null -w '%{http_code}' -r 100- "$U/style.css")" 416
expect "and a range of a copy that is not the file's is the whole file (If-Range)" \
    "$(curl -s -o /dev/null -w '%{http_code} %{size_download}' -r 2-4 -H 'If-Range: "other"' "$U/style.css")" "200 7"
expect "a HEAD has the length and no body" \
    "$(curl -s -I -o "$T/hh" -w '%{http_code} %{size_download}' "$U/style.css") $(grep -ci '^Content-Length: 7' "$T/hh")" "200 0 1"
expect "a file takes GET and HEAD alone" "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d x "$U/style.css")" 405
expect "files share a connection, as a page's assets do" \
    "$(curl -s -m 5 -o /dev/null -o /dev/null -w '%{num_connects}' "$U/style.css" "$U/style.css" | tr -d '\n')" "10"
curl -s -o "$T/v.out" --limit-rate 4M "$U/uploads/video.mp4"
expect "a large file arrives whole, a window at a time as a slow client takes it" \
    "$(sha256sum < "$T/v.out" | cut -c1-16)" "$(sha256sum < "$W/uploads/video.mp4" | cut -c1-16)"
expect "and a range far into it is its bytes" "$(curl -s -r 2500000-2500009 "$U/uploads/video.mp4" | od -An -tx1 | tr -d ' \n')" \
    "$(dd if="$W/uploads/video.mp4" bs=1 skip=2500000 count=10 2>/dev/null | od -An -tx1 | tr -d ' \n')"
python3 -c 'import os,sys; fd=os.open(sys.argv[1], os.O_RDONLY); os.fsync(fd); os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)' \
    "$W/uploads/video.mp4"
expect "a large file out of the page cache arrives whole, read through the ring rather than waited on" \
    "$(curl -s "$U/uploads/video.mp4" | sha256sum | cut -c1-16)" "$(sha256sum < "$W/uploads/video.mp4" | cut -c1-16)"
expect "a large range is its bytes, sent straight from the file" \
    "$(curl -s -r 1000000-1999999 "$U/uploads/video.mp4" | sha256sum | cut -c1-16)" \
    "$(dd if="$W/uploads/video.mp4" bs=1000000 skip=1 count=1 2>/dev/null | sha256sum | cut -c1-16)"
expect "and the connection serves the next request after a file sent that way" \
    "$(curl -s -m 10 -o /dev/null -o /dev/null -w '%{http_code}%{num_connects} ' "$U/uploads/video.mp4" "$U/style.css")" "2001 2000 "
piped=$(python3 - "$P" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"GET /style.css HTTP/1.1\r\nHost: site\r\n\r\nHEAD /style.css HTTP/1.1\r\nHost: site\r\n\r\n"
          b"GET /style.css HTTP/1.1\r\nHost: site\r\nConnection: close\r\n\r\n")
d = b""
s.settimeout(5)
try:
    while True:
        b = s.recv(65536)
        if not b: break
        d += b
except socket.timeout:
    d += b"<timeout>"
print(d.count(b"HTTP/1.1 200 OK"), d.count(b"body{}"), d.count(b"<timeout>"))
PY
)
expect "pipelined requests are answered in order, each once" "$piped" "3 2 0"
expect "an HTTP/1.0 request is answered and closed, as 1.0 has it" \
    "$(curl -s -0 -o /dev/null -o /dev/null -w '%{http_code} %{num_connects}' "$U/style.css" "$U/style.css" | tr -d '\n')" "200 1200 1"
body_after=$(python3 - "$P" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"GET /style.css HTTP/1.1\r\nHost: site\r\nContent-Length: 40\r\n\r\nGET /hello.php HTTP/1.1\r\nHost: site\r\n\r\n")
d = b""
s.settimeout(5)
try:
    while True:
        b = s.recv(65536)
        if not b: break
        d += b
except socket.timeout:
    d += b"<timeout>"
print(d.count(b"HTTP/1.1"), d.count(b"Connection: close"))
PY
)
expect "a body after a GET of a file ends the connection, and is never read as a request" "$body_after" "1 1"
# A small file is kept in memory after its first GET; what is asked of it is that it is never stale and never another's.
printf 'v1\n' > "$W/kept.txt"; curl -s -o /dev/null "$U/kept.txt"; curl -s -o /dev/null "$U/kept.txt"
printf 'version two\n' > "$W/kept.txt"
expect "a kept file that changed is sent as it is now" "$(curl -s "$U/kept.txt")" "version two"
KTAG=$(curl -s -D - -o /dev/null "$U/kept.txt" | tr -d '\r' | awk -F': ' 'tolower($1)=="etag"{print $2}')
printf 'version 3!!\n' > "$T/next.txt"; touch -r "$W/kept.txt" "$T/next.txt"; mv "$T/next.txt" "$W/kept.txt"
expect "and a client holding the old one is not told it is the same (the inode is in the tag)" \
    "$(curl -s -o /dev/null -w '%{http_code}' -H "If-None-Match: $KTAG" "$U/kept.txt")" 200
expect "and one moved into place with the same size and time, a new file under the old name" \
    "$(curl -s "$U/kept.txt")" "version 3!!"
printf 'SECRET\n' > "$T/outside/secret.txt"; rm "$W/kept.txt"; ln -s "$T/outside/secret.txt" "$W/kept.txt"
hasnt "and a link out of --root put in its place is not followed" "$(curl -s "$U/kept.txt")" 'SECRET'
rm -f "$W/kept.txt"; : > "$T/stub.log"; curl -s -o /dev/null "$U/style.css"
# A large file's descriptor is kept open between requests; the same questions of it.
head -c 400000 /dev/urandom > "$W/large.bin"; curl -s -o /dev/null "$U/large.bin"
L1=$(curl -s "$U/large.bin" | sha256sum | cut -c1-16)
expect "a large file is the same bytes from a kept descriptor" "$L1" "$(sha256sum < "$W/large.bin" | cut -c1-16)"
head -c 400000 /dev/urandom > "$T/large.new"; touch -r "$W/large.bin" "$T/large.new"; mv "$T/large.new" "$W/large.bin"
expect "and a new file moved in under its name, with its size and time, is sent as the new one" \
    "$(curl -s "$U/large.bin" | sha256sum | cut -c1-16)" "$(sha256sum < "$W/large.bin" | cut -c1-16)"
rm "$W/large.bin"
hasnt "and one deleted is not sent from the descriptor still open" "$(curl -s -o /dev/null -w '%{size_download}' "$U/large.bin")" '^400000$'
: > "$T/stub.log"; curl -s -o /dev/null "$U/style.css"
expect "no file reached the server" "$(wc -l < "$T/stub.log")" 0
# The worker reports these at most every 250 ms, so a second is given; a report that stopped is printed whole.
for _ in $(seq 1 10); do
    st=$("$BIN" stats site 2>&1)
    grep -qE 'files_not_modified: ?[1-9]' <<<"$st" && break
    sleep 0.1
done
has "stats count the files served" "$st" 'files_served: ?[1-9]'
has "and the 304s among them" "$st" 'files_not_modified: ?[1-9]'
grep -qE 'files_not_modified: ?[1-9]' <<<"$st" || printf '  the whole stats text, %s:\n%s\n' "$(date +%T.%N)" "$st" | sed 's/^/    /'

# ── a new --root, on a proxy that is running ────────────────────────────────
W2="$T/www2"; mkdir -p "$W2"; printf '<?php\n' > "$W2/only2.php"; printf 'two\n' > "$W2/two.txt"
"$BIN" edit site --root "$W2" >/dev/null 2>&1 || bad "a new --root is taken" "refused"
for _ in $(seq 1 30); do [ "$(code /two.txt)" = 200 ] && break; sleep 0.2; done
expect "a new --root is the one files come from" "$(curl -s "$U/two.txt")" "two"
r=$(curl -s "$U/only2.php")
expect "and the one scripts are found in and named by" "$(j "$(last)" 'd["SCRIPT_FILENAME"]')" "$W2/only2.php"
expect "and the old one is not looked in" "$(code /style.css)" 404
"$BIN" edit site --root "$T/nowhere" >/dev/null 2>&1
sleep 0.5
expect "a root that cannot be opened leaves the one that could" "$(curl -s "$U/two.txt")" "two"
"$BIN" edit site --root "$W" >/dev/null 2>&1
for _ in $(seq 1 30); do [ "$(code /style.css)" = 200 ] && break; sleep 0.2; done

# ── over TLS, a window at a time through the record layer ───────────────────
if command -v openssl >/dev/null 2>&1; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=site -keyout "$T/s.key" -out "$T/s.pem" >/dev/null 2>&1
    "$BIN" create proxy sitetls -p $((P+2)) --domain sitetls --backend "fastcgi://unix:$T/stub.sock" --root "$W" \
        --tls --cert "$T/s.pem" --key "$T/s.key" -s >/dev/null 2>&1 || bad "a FastCGI proxy over TLS is made" "$(tail -3 "$SOCKETLEY_DLOG")"
    TU="https://sitetls:$((P+2))"
    for _ in $(seq 1 50); do curl -sk -o /dev/null "$TU/style.css" && break; sleep 0.1; done
    curl -sk -o "$T/vt.out" -H 'Host: sitetls' "$TU/uploads/video.mp4"
    expect "a large file over TLS arrives whole" "$(sha256sum < "$T/vt.out" | cut -c1-16)" \
        "$(sha256sum < "$W/uploads/video.mp4" | cut -c1-16)"
    expect "and a script's answer over TLS" "$(j "$(curl -sk -H 'Host: sitetls' "$TU/hello.php")" 'd["SCRIPT_NAME"]')" "/hello.php"
fi

# ── php-fpm, where it is installed ──────────────────────────────────────────
FPM=$(ls /usr/sbin/php-fpm* 2>/dev/null | head -1)
if [ -n "$FPM" ]; then
    mkdir -p "$T/php"
    cat > "$T/php/page.php" <<'PHP'
<?php
header('X-From: php');
setcookie('seen', 'yes');
echo json_encode(['method' => $_SERVER['REQUEST_METHOD'], 'post' => $_POST, 'get' => $_GET,
                  'cookie' => $_COOKIE, 'self' => $_SERVER['PHP_SELF'], 'proxy' => getenv('HTTP_PROXY') ?: null]);
PHP
    printf '<?php http_response_code(418); echo "teapot";\n' > "$T/php/teapot.php"
    printf '<?php usleep(100000); echo "slow";\n' > "$T/php/slow.php"
    printf '<?php echo "front ", $_SERVER["REQUEST_URI"];\n' > "$T/php/index.php"
    cat > "$T/fpm.conf" <<EOF
[global]
error_log = $T/fpm.log
daemonize = no
pid = $T/fpm.pid
[www]
listen = $T/fpm.sock
pm = static
pm.max_children = 2
pm.max_requests = 0
clear_env = yes
security.limit_extensions = .php
EOF
    "$FPM" -n -y "$T/fpm.conf" -p "$T" -d error_reporting=E_ALL > "$T/fpm.out" 2>&1 & FPM_PID=$!
    for _ in $(seq 1 50); do [ -S "$T/fpm.sock" ] && break; sleep 0.1; done
    "$BIN" create proxy php -p $((P+1)) --domain php --backend "fastcgi://unix:$T/fpm.sock" --root "$T/php" -s >/dev/null 2>&1
    for _ in $(seq 1 50); do curl -s -o /dev/null "http://php:$((P+1))/" && break; sleep 0.1; done
    V="http://php:$((P+1))"
    r=$(curl -s -D "$T/ph" -X POST --data 'a=1&b=two' -H 'Cookie: c=3' -H 'Proxy: http://evil.test' "$V/page.php?q=x")
    expect "php runs a script: method, POST, GET, cookie, PHP_SELF" \
        "$(j "$r" 'd["method"]+" "+d["post"]["b"]+" "+d["get"]["q"]+" "+d["cookie"]["c"]+" "+d["self"]+" "+str(d["proxy"])')" \
        "POST two x 3 /page.php None"
    has "and its headers and cookies come back" "$(cat "$T/ph")" 'X-From: php'
    has "set by setcookie" "$(cat "$T/ph")" 'Set-Cookie: seen=yes'
    expect "a status the script sets is the answer's" "$(curl -s -o /dev/null -w '%{http_code}' "$V/teapot.php")" 418
    expect "a route nothing answers is the front controller's" "$(curl -s "$V/some/route?x=1")" "front /some/route?x=1"
    # Two workers and twelve requests at once, three times over: a kept connection would hold a worker each, and the
    # rest would wait in php-fpm's backlog for one that never came free, until the deadline and the breaker.
    codes=""
    for _ in 1 2 3; do
        codes+=$(curl -s -w '%{http_code}\n' --parallel --parallel-immediate --parallel-max 12 \
            $(for i in $(seq 1 12); do printf -- '-o /dev/null %s ' "$V/slow.php?i=$i"; done))$'\n'
    done
    expect "more requests at once than php-fpm has workers are all answered" \
        "$(printf '%s' "$codes" | grep -c '^200$')" 36
    expect "and none of them opened the breaker" "$("$BIN" stats php 2>&1 | grep -c 'circuit:open')" 0
else
    echo "  SKIP: php-fpm is not installed, so only the stub server's half ran"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
