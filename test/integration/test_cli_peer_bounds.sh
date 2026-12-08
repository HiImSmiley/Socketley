#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket and state directory
# Integration test: two commands of the CLI that take a size or a name from elsewhere (audit full-4d 8 and 9).
#
#   check     `socketley <stream> check` reads a broker's SaslHandshake answer; a length of 4 GiB in it was room made
#             before it was judged, so a peer at the broker's address had the CLI take 4 GiB
#   update    `socketley update --deb <file>` hands apt the file's full path: a name without a slash is a package's to apt
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "got '$2', want '$3'"; fi; }
has() { case "$2" in *"$3"*) ok "$1" ;; *) bad "$1" "'$3' not in: ${2:0:300}" ;; esac; }

echo "=== Integration: what the CLI takes from a broker and hands to apt ==="
daemon_isolate clipeer
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1710))
trap 'daemon_stop; [ -n "${FAKE:-}" ] && kill "$FAKE" 2>/dev/null' EXIT
daemon_start "$BIN"

# ─── a broker that says its answer is 4 GiB long ────────────────────────────
cat > "$T/broker.py" <<'PY'
import socket, struct, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(4)
while True:
    c, _ = s.accept()
    try:
        c.recv(64)                                             # ApiVersions v0, correlation 7
        c.sendall(struct.pack(">ii", 6, 7) + b"\x00\x00")      # length, correlation, error 0
        c.recv(64)                                             # SaslHandshake v1, correlation 8
        c.sendall(struct.pack(">Ii", 0xFFFFFFF0, 8))           # a length of 4 GiB, and nothing after
        c.recv(16)
    except OSError:
        pass
    c.close()
PY
python3 "$T/broker.py" "$P" & FAKE=$!
for _ in $(seq 1 50); do (exec 3<>"/dev/tcp/127.0.0.1/$P") 2>/dev/null && break; sleep 0.1; done
"$BIN" create stream q -p "$P" --anonymous --dir "$T/q" >/dev/null 2>&1 || bad "a stream is declared" "$(tail -2 "$SOCKETLEY_DLOG")"
# Three gigabytes of address space hold everything this command has a use for, and not the 4 GiB the answer names.
# ASan reserves terabytes of shadow at start, so a sanitized build is held to 3 GiB per allocation by ASan itself.
if nm "$BIN" 2>/dev/null | grep -q __asan_init; then
    out=$(ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}max_allocation_size_mb=3072" timeout 20 "$BIN" q check 2>&1); rc=$?
else
    out=$( (ulimit -v 3145728; timeout 20 "$BIN" q check) 2>&1); rc=$?
fi
has "the broker is reported as answering Kafka" "$out" "answers Kafka"
expect "and the CLI ends by itself, with no room made for 4 GiB" "$rc" "0"

# ─── update --deb with a bare file name ─────────────────────────────────────
# As uid 0 of a user namespace where this is no root's run: the command asks geteuid(), and the tools are stand-ins.
asroot=""
[ "$(id -u)" = 0 ] || { unshare -r true 2>/dev/null && asroot="unshare -r"; }
if { [ "$(id -u)" != 0 ] && [ -z "$asroot" ]; } || [ ! -x /usr/bin/apt-get ]; then
    echo "  SKIP: update --deb needs uid 0 (a user namespace's will do) and an apt-get, to stand in for them"
else
    mkdir -p "$T/fake" "$T/dl"
    printf '#!/bin/sh\necho 99.0.0\n' > "$T/fake/dpkg-deb"
    printf '#!/bin/sh\nprintf "install ok installed 1.0.0"\n' > "$T/fake/dpkg-query"
    printf '#!/bin/sh\nprintf "%%s\\n" "$@" > "%s/apt.args"\n' "$T" > "$T/fake/apt-get"
    printf '#!/bin/sh\nexit 3\n' > "$T/fake/systemctl"
    chmod +x "$T/fake/"*
    : > "$T/dl/socketley_99.0.0_amd64.deb"
    out=$(cd "$T/dl" && PATH="$T/fake:$PATH" $asroot "$BIN" update --deb socketley_99.0.0_amd64.deb 2>&1); rc=$?
    expect "update --deb with a bare file name installs" "$rc" "0"
    expect "and apt is handed the file's full path" "$(tail -1 "$T/apt.args" 2>/dev/null)" "$T/dl/socketley_99.0.0_amd64.deb"
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
