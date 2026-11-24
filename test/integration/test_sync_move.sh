#!/usr/bin/env bash
# Integration test: a file renamed in a sync job's directory is renamed in the storage with a CopyObject asking
# x-socketley-move, so its bytes are not carried again; the storage answers x-socketley-moved and keeps no copy.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the rename's halves not paired: the file carried again (the storage's bytes_in grows by its size)
#   * the storage copying rather than renaming: the old key still there, or bytes_in growing
#   * the index not moved: the next walk carrying the file again, or removing the new key
#   * the header ignored by a CopyObject: a plain copy answered, without x-socketley-moved
# suite: isolated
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

daemon_isolate syncmove
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1977))
trap 'daemon_stop' EXIT
echo "=== Integration: a rename in a sync job's directory is a rename in the storage ==="
daemon_start "$BIN"
mkdir -p "$T/stg" "$T/here"
KEY=AKIASYNCMOVE00000000
SEC=syncsecretmovesyncsecretmove0000
"$BIN" create storage box -p "$P" --dir "$T/stg" --access-key "$KEY" --secret-key "$SEC" -s >/dev/null 2>&1
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$P/" && break; sleep 0.1; done
S() { curl -s --user "$KEY:$SEC" --aws-sigv4 'aws:amz:us-east-1:s3' "$@"; }
S -o /dev/null -X PUT "http://127.0.0.1:$P/docs"
keys() { S "http://127.0.0.1:$P/docs?list-type=2" | grep -o '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g' | sort | tr '\n' ' ' | sed 's/ $//'; }
st() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p" | awk '{s+=$1} END {print s+0}'; }
until_ok() { local n=$1 i; shift; for i in $(seq 1 "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }

# The storage's side alone: a CopyObject with the header renames, one without copies.
printf 'one' | S -o /dev/null -X PUT --data-binary @- "http://127.0.0.1:$P/docs/a.txt"
moved=$(S -D - -o /dev/null -X PUT -H 'x-amz-copy-source: /docs/a.txt' -H 'x-socketley-move: true' \
        "http://127.0.0.1:$P/docs/b.txt" | grep -ci '^x-socketley-moved: true')
expect "a CopyObject with x-socketley-move renames, and says so" "$moved $(keys)" "1 b.txt"
copied=$(S -D - -o /dev/null -X PUT -H 'x-amz-copy-source: /docs/b.txt' "http://127.0.0.1:$P/docs/c.txt" |
         grep -ci '^x-socketley-moved')
expect "one without it copies" "$copied $(keys)" "0 b.txt c.txt"
S -o /dev/null -X DELETE "http://127.0.0.1:$P/docs/b.txt"
S -o /dev/null -X DELETE "http://127.0.0.1:$P/docs/c.txt"

cat > "$T/creds" <<EOF
access_key = $KEY
secret_key = $SEC
EOF
chmod 600 "$T/creds"
head -c $((30 << 20)) /dev/urandom > "$T/here/big.bin"
"$BIN" create sync out --dir "$T/here" --storage "box/docs" --credentials "$T/creds" --mode out --every never -s \
    >/dev/null 2>&1
until_ok 60 test "$(keys)" = "big.bin"
expect "the file is carried out" "$(keys)" "big.bin"
before=$(st box bytes_in)
mv "$T/here/big.bin" "$T/here/renamed.bin"
until_ok 60 test "$(keys)" = "renamed.bin"
expect "a rename here is the storage's, the old key gone" "$(keys)" "renamed.bin"
grown=$(( $(st box bytes_in) - before ))
expect "without the file's bytes carried again (under 1 MiB in)" "$([ "$grown" -lt $((1 << 20)) ] && echo yes || echo "no: $grown")" yes
# Told the daemon every second or so, after the rename it counts.
until_ok 20 test "$(st out moved)" = 1
expect "the job counts it as moved" "$(st out moved)" 1
expect "and the bytes are the file's" "$(S "http://127.0.0.1:$P/docs/renamed.bin" | sha256sum | cut -c1-16)" \
    "$(sha256sum "$T/here/renamed.bin" | cut -c1-16)"
echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
