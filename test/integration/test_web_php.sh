#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a web runtime runs a .php file under --root by FastCGI (--backend fastcgi://...), and serves the
# rest of the site itself.
#
# What each part would catch:
#   * a request written as records the server cannot read: the CGI variables, PATH_INFO, a body over several records
#   * an answer read back wrong: the status, the fields, a body over several records, HEAD, a redirect
#   * a script that is not one handed to the interpreter, or a file kept from the public served as text
#   * a file the site has handed to the interpreter, or the interpreter asked about a hidden file
#   * a server that answers garbage, or is not there, taken as an answer rather than a 502
#   * a runtime that waits on a script holding every other request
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

echo "=== Integration: a web runtime's .php files, run by FastCGI ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
daemon_isolate webphp
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1995))
unset SOCKETLEY_CONFIG
STUB_PID=""; FPM_PID=""
trap '[ -n "$STUB_PID" ] && kill $STUB_PID 2>/dev/null; [ -n "$FPM_PID" ] && kill $FPM_PID 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"

# ── the site ────────────────────────────────────────────────────────────────
W="$T/www"
mkdir -p "$W/shop" "$W/uploads" "$W/.git" "$W/docs"
for f in index.php hello.php shop/index.php shop/cart.php; do printf '<?php echo "%s";\n' "$f" > "$W/$f"; done
printf 'GIF89a <?php system("id"); ?>' > "$W/uploads/avatar.jpg"
printf 'SECRET=1\n' > "$W/.env"
printf 'body{}\n' > "$W/style.css"
printf 'the docs\n' > "$W/docs/index.html"
for f in config.inc wp-config.php.bak 'index.php~' old.phtml dump.sql; do printf 'DB_PASSWORD=x\n' > "$W/$f"; done
printf '<?php echo 1;\n' > "$W/.git/hook.php"
mkdir -p "$W/.well-known" "$T/outside"
printf '<?php echo 1;\n' > "$W/.well-known/acme.php"
printf '<?php echo 1;\n' > "$T/outside/evil.php"
ln -s "$T/outside/evil.php" "$W/escape.php"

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
        if mode == "errflood": out += rec(7, b"PHP Warning: the first of many\n") + rec(7, b"E" * 60000) * 1600
        if mode == "404": head = b"Status: 404 Not Found\r\nContent-Type: text/plain\r\n\r\n"; body = b"nope"
        elif mode == "redirect": head = b"Location: https://example.test/there\r\n\r\n"; body = b""
        elif mode == "big": head = b"Content-Type: application/octet-stream\r\n\r\n"; body = bytes(range(256)) * 800
        elif mode.startswith("mib"): head = b"Content-Type: application/octet-stream\r\n\r\n"; body = bytes(range(256)) * (4096 * int(mode[3:]))
        elif mode == "cut":
            c.sendall(rec(6, b"Content-Type: text/plain\r\n\r\n" + b"x" * 30000) + rec(6, b"y" * 60000) + rec(6, b"z" * 30000))
            c.close(); return
        elif mode == "nohead": head = b""; body = b""
        elif mode == "accel": head = b"X-Accel-Redirect: /private/a.zip\r\nContent-Length: 0\r\n\r\n"; body = b""
        else: head = b"Content-Type: application/json\r\nX-Script: yes\r\n\r\n"; body = json.dumps(info).encode()
        whole = head + body
        parts = [out] + [rec(6, whole[i:i+30000]) for i in range(0, len(whole), 30000)]
        parts.append(rec(6) + rec(3, b"\0\0\0\0\0\0\0\0"))
        c.sendall(b"".join(parts))
        if not keep: c.close(); return
s = socket.socket(socket.AF_UNIX); s.bind(path); s.listen(16)
while True:
    c, _ = s.accept(); conns[0] += 1
    threading.Thread(target=serve, args=(c, conns[0]), daemon=True).start()
PY
python3 "$T/stub.py" "$T/stub.sock" "$T/stub.log" & STUB_PID=$!
for _ in $(seq 1 50); do [ -S "$T/stub.sock" ] && break; sleep 0.1; done

out=$("$BIN" create web bad -p "$P" --root "$W" --backend "http://127.0.0.1:9000" 2>&1); rc=$?
expect "a --backend that is no FastCGI server is refused" "$rc $(printf '%s' "$out" | grep -c 'fastcgi://')" "1 1"
"$BIN" remove bad >/dev/null 2>&1
"$BIN" create web site -p "$P" --root "$W" --backend "fastcgi://unix:$T/stub.sock" -s >/dev/null 2>&1 \
    || bad "a web runtime with PHP is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$P/style.css" && break; sleep 0.1; done
U="http://127.0.0.1:$P"
last() { tail -1 "$T/stub.log" 2>/dev/null; }
j() { python3 -c "import json,sys; d=json.loads(sys.argv[1]); print($2)" "$1" 2>/dev/null; }

# ── a request, written as the server reads it ───────────────────────────────
r=$(curl -s -D "$T/h" "$U/hello.php?a=1&b=2" -H 'Cookie: x=1' -H 'Proxy: http://evil.test:8080' -H 'X_Under_Score: 1')
expect "a script's answer comes back with its fields" "$(grep -c '^X-Script: yes' "$T/h") $(head -1 "$T/h" | tr -d '\r')" "1 HTTP/1.1 200 OK"
L=$(last)
expect "SCRIPT_FILENAME is the script under --root" "$(j "$L" 'd["SCRIPT_FILENAME"]')" "$W/hello.php"
expect "and SCRIPT_NAME, QUERY_STRING, REQUEST_URI and the method as CGI/1.1 says" \
    "$(j "$L" 'd["SCRIPT_NAME"]+" "+d["QUERY_STRING"]+" "+d["REQUEST_URI"]+" "+d["REQUEST_METHOD"]+" "+d["GATEWAY_INTERFACE"]')" \
    "/hello.php a=1&b=2 /hello.php?a=1&b=2 GET CGI/1.1"
expect "DOCUMENT_ROOT is --root" "$(j "$L" 'd["DOCUMENT_ROOT"]')" "$W"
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
expect "a body is STDIN, with CONTENT_LENGTH and CONTENT_TYPE" \
    "$(j "$(last)" 'd["stdin"]+" "+d["CONTENT_LENGTH"]+" "+d["CONTENT_TYPE"]')" "name=alice&x=1 14 application/x-www-form-urlencoded"
head -c 300000 /dev/urandom > "$T/big.bin"
r=$(curl -s -X POST --data-binary @"$T/big.bin" "$U/hello.php")
expect "a body over several records arrives whole" "$(j "$(last)" 'd["CONTENT_LENGTH"]+" "+d["stdin_sha"]')" \
    "300000 $(sha256sum < "$T/big.bin" | cut -c1-64)"
head -c 2000000 /dev/urandom > "$T/upload.bin"
t=$(curl -s -o /dev/null -w '%{time_total}' -X POST -H 'Expect: 100-continue' --data-binary @"$T/upload.bin" "$U/hello.php")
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
expect "and one that answers garbage" "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Mode: garbage' "$U/hello.php")" 502

# ── an answer too long to hold, sent as it comes ───────────────────────────
pattern_sha() { python3 -c "import hashlib,sys; print(hashlib.sha256(bytes(range(256)) * (4096 * int(sys.argv[1]))).hexdigest())" "$1"; }
WPID=$("$BIN" stats site 2>/dev/null | grep -oP '^pid:\K[0-9]+' | head -1)
curl -s -D "$T/hh" -o "$T/huge.out" -H 'X-Mode: mib100' "$U/hello.php"
expect "an answer of 100 MiB arrives whole, in chunks" \
    "$(sha256sum < "$T/huge.out" | cut -c1-64) $(grep -ci '^Transfer-Encoding: chunked' "$T/hh")" "$(pattern_sha 100) 1"
HWM=$(awk '/^VmHWM/ {print int($2 / 1024)}' /proc/"$WPID"/status 2>/dev/null)
# A sanitizer's quarantine and shadow keep what was freed, so resident memory says nothing here of what was held at once.
if ! build_sanitized; then
    if [ -n "$HWM" ] && [ "$HWM" -lt 64 ]; then ok; else bad "and the runtime never held it whole" "peak ${HWM:-?} MiB resident"; fi
fi
# A script that writes to STDERR without end, a warning in a loop, has its answer and the start of what it wrote there.
expect "a script that writes 96 MiB to STDERR is answered" \
    "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Mode: errflood' "$U/hello.php")" 200
for _ in $(seq 1 20); do grep -q 'the first of many' "$SOCKETLEY_DLOG" && break; sleep 0.1; done
has "and the log has where it began" "$(tail -c 20000 "$SOCKETLEY_DLOG")" 'PHP Warning: the first of many'
HWM=$(awk '/^VmHWM/ {print int($2 / 1024)}' /proc/"$WPID"/status 2>/dev/null)
if ! build_sanitized; then
    if [ -n "$HWM" ] && [ "$HWM" -lt 64 ]; then ok; else bad "and the runtime never held what it wrote there" "peak ${HWM:-?} MiB resident"; fi
fi
curl -s -o "$T/slow.out" --limit-rate 3M -H 'X-Mode: mib8' "$U/hello.php"
expect "a client that reads slowly gets all of it, the server read as it takes it" \
    "$(sha256sum < "$T/slow.out" | cut -c1-64)" "$(pattern_sha 8)"
expect "a HEAD of it has no body" "$(curl -s -I -o /dev/null -w '%{http_code} %{size_download}' -H 'X-Mode: mib100' "$U/hello.php")" "200 0"
curl -s -0 -D "$T/h10" -o "$T/h10.out" -H 'X-Mode: mib1' "$U/hello.php"
expect "an HTTP/1.0 client reads it to the close" \
    "$(sha256sum < "$T/h10.out" | cut -c1-64) $(grep -ci '^Transfer-Encoding' "$T/h10")" "$(pattern_sha 1) 0"
expect "the connection after a long answer still serves" "$(curl -s -o /dev/null -o /dev/null -w '%{http_code}' -H 'X-Mode: mib1' "$U/hello.php" "$U/style.css")" "200200"
curl -s -o "$T/cut.out" -H 'X-Mode: cut' "$U/hello.php"; rc=$?
expect "a server that stops in the middle cuts the answer short, which the client sees" "$rc" 18
: > "$T/stub.log"
curl -s -o /dev/null -o /dev/null "$U/hello.php?n=1" "$U/hello.php?n=2"
expect "each request is a connection of its own, which the server closes" "$(python3 -c '
import json,sys; print(len(set(json.loads(l)["conn"] for l in open(sys.argv[1]))))' "$T/stub.log")" 2

# ── what never reaches the interpreter, and what the site serves itself ────
: > "$T/stub.log"
code() { curl -s -o /dev/null -w '%{http_code}' --path-as-is "$U$1"; }
expect "a path out of --root is refused" "$(code '/../../etc/passwd')" 404
expect "a hidden file is not served" "$(code '/.env')" 404
expect "nor a script in a hidden directory" "$(code '/.git/hook.php')" 404
for f in /config.inc /wp-config.php.bak /index.php~ /old.phtml /dump.sql; do
    expect "a file a site keeps but never hands out ($f) is not served" "$(code "$f")" 404
done
expect "a file is served by the runtime itself" "$(curl -s "$U/style.css")" "body{}"
expect "and a directory's index.html before any index script" "$(curl -s "$U/docs/")" "the docs"
expect "a file takes GET and HEAD alone" "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d x "$U/style.css")" 405
expect "none of them reached the interpreter" "$(wc -l < "$T/stub.log")" 0
r=$(curl -s "$U/.well-known/acme.php")
expect "but .well-known is the one hidden directory a site serves" "$(j "$(last)" 'd["SCRIPT_NAME"]')" "/.well-known/acme.php"
r=$(curl -s "$U/escape.php")
expect "a link out of --root is never the script" "$(j "$(last)" 'd["SCRIPT_FILENAME"]')" "$W/index.php"
r=$(curl -s "$U/uploads/avatar.jpg/x.php")
expect "an upload asked for as /upload.jpg/x.php is never the script: the index script is" \
    "$(j "$(last)" 'd["SCRIPT_FILENAME"]')" "$W/index.php"
expect "a .php file's source is never sent" "$(curl -s "$U/hello.php" | grep -c '<?php')" 0

# ── a server that is not there ─────────────────────────────────────────────
kill "$STUB_PID" 2>/dev/null; wait "$STUB_PID" 2>/dev/null; STUB_PID=""; rm -f "$T/stub.sock"
expect "a FastCGI server that is not there is a 502" "$(curl -s -o /dev/null -w '%{http_code}' "$U/hello.php")" 502
expect "and the site's files are still served" "$(curl -s "$U/style.css")" "body{}"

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
    printf '<?php usleep(300000); echo "slow";\n' > "$T/php/slow.php"
    printf '<?php echo "front ", $_SERVER["REQUEST_URI"];\n' > "$T/php/index.php"
    printf 'static\n' > "$T/php/static.txt"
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
    "$BIN" create web php -p $((P+1)) --root "$T/php" --backend "fastcgi://unix:$T/fpm.sock" -s >/dev/null 2>&1
    for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$((P+1))/static.txt" && break; sleep 0.1; done
    V="http://127.0.0.1:$((P+1))"
    r=$(curl -s -D "$T/ph" -X POST --data 'a=1&b=two' -H 'Cookie: c=3' -H 'Proxy: http://evil.test' "$V/page.php?q=x")
    expect "php runs a script: method, POST, GET, cookie, PHP_SELF" \
        "$(j "$r" 'd["method"]+" "+d["post"]["b"]+" "+d["get"]["q"]+" "+d["cookie"]["c"]+" "+d["self"]+" "+str(d["proxy"])')" \
        "POST two x 3 /page.php None"
    has "and its headers and cookies come back" "$(cat "$T/ph")" 'X-From: php'
    has "set by setcookie" "$(cat "$T/ph")" 'Set-Cookie: seen=yes'
    expect "a status the script sets is the answer's" "$(curl -s -o /dev/null -w '%{http_code}' "$V/teapot.php")" 418
    expect "a route nothing answers is the front controller's" "$(curl -s "$V/some/route?x=1")" "front /some/route?x=1"
    # A slow script waits on php-fpm while the runtime serves its files.
    curl -s -o /dev/null "$V/slow.php" & SLOW=$!
    sleep 0.05
    t=$(curl -s -o /dev/null -w '%{time_total}' "$V/static.txt")
    wait "$SLOW"
    expect "a file is answered while a script runs" "$(python3 -c "import sys; print(float(sys.argv[1]) < 0.1)" "$t")" True
    codes=""
    for _ in 1 2 3; do
        codes+=$(curl -s -w '%{http_code}\n' --parallel --parallel-immediate --parallel-max 12 \
            $(for i in $(seq 1 12); do printf -- '-o /dev/null %s ' "$V/teapot.php?i=$i"; done))$'\n'
    done
    expect "more requests at once than php-fpm has workers are all answered" \
        "$(printf '%s' "$codes" | grep -c '^418$')" 36
    "$BIN" stop php >/dev/null 2>&1; "$BIN" remove php >/dev/null 2>&1
else
    echo "  SKIP: php-fpm is not installed, so only the stub server's half ran"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
