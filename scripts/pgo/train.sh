#!/bin/bash
# Trains an instrumented socketley (premake5 --pgo=generate) for profile feedback: train.sh <binary> [seconds per runtime]
# Every runtime type is driven the way its users drive it -- mixed sizes, with and without pipelining, TLS, now and then
# a refusal -- by train.py, with python3, openssl and nothing else; the profile lands in the --pgo-dir the build named.
# It is no benchmark: no row of a performance table is copied here, so a table measured after says what users get.
set -uo pipefail
BIN=$(cd "$(dirname "${1:?binary}")" && pwd)/$(basename "$1")
SECS=${2:-6}
HERE=$(cd "$(dirname "$0")" && pwd)
command -v python3 >/dev/null || { echo "error: python3 is required"; exit 2; }
command -v openssl >/dev/null || { echo "error: openssl is required"; exit 2; }

T=$(mktemp -d "${TMPDIR:-/tmp}/socketley-pgo-XXXXXX")
export HOME="$T/home" SOCKETLEY_SOCKET="$T/daemon.sock" PYTHONDONTWRITEBYTECODE=1
mkdir -p "$HOME"
cleanup() {
    [ -n "${DPID:-}" ] && kill -0 "$DPID" 2>/dev/null && { kill "$DPID"; for _ in $(seq 100); do kill -0 "$DPID" 2>/dev/null || break; sleep 0.1; done; }
    [ -n "${PGO_KEEP:-}" ] && echo "kept: $T" || rm -rf "$T"
}
trap cleanup EXIT
# The relay takes any key as a DERP client: the training has no mesh node behind its clients.
SOCKETLEY_MESH_DERP_OPEN=1 env -u SOCKETLEY_CONFIG "$BIN" daemon > "$T/daemon.log" 2>&1 &
DPID=$!
for _ in $(seq 100); do [ -S "$SOCKETLEY_SOCKET" ] && break; sleep 0.1; done
[ -S "$SOCKETLEY_SOCKET" ] || { echo "error: the daemon did not start"; tail -5 "$T/daemon.log"; exit 2; }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout "$T/key.pem" -out "$T/cert.pem" >/dev/null 2>&1 \
    || { echo "error: openssl made no certificate"; exit 2; }

# The ports lie below the ephemeral range, where the training's own client sockets would take them first.
python3 "$HERE/train.py" "$BIN" "$T" "$SECS" "${PGO_PORT_BASE:-24100}"
rc=$?
# Every runtime stopped through its own path, so each worker leaves by exit and writes its counts.
"$BIN" ls 2>/dev/null | awk 'NR > 1 { print $2 }' | while read -r n; do "$BIN" stop "$n" >/dev/null 2>&1; done
kill "$DPID" 2>/dev/null
for _ in $(seq 200); do kill -0 "$DPID" 2>/dev/null || break; sleep 0.1; done
DPID=
exit $rc
