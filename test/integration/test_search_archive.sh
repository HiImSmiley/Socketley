#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: --archive with a storage runtime as the bucket -- an old day index frozen into it by --keep once
# its copy is whole, read back when a request names it (503 with Retry-After first), a refused copy keeping the index
# here, and --scrub finding a damaged segment file and putting it back from the archive.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * an index dropped here before its files are in the bucket (lost for good)
#   * the segment files or the MANIFEST missing from the bucket
#   * a frozen index still listed, or a request naming it answered 404 rather than read back
#   * a read-back index that does not answer what it held
#   * a bucket that refuses every copy leading to the index's deletion anyway
#   * a scrub that does not find a flipped byte, or does not put the file back
#   * over TLS, a segment of several pieces sent short or out of order: the index read back answers less or nothing
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_archive
T="$SOCKETLEY_TMPD"
SP=$((SL_PORT_BASE+1993)); P=$((SL_PORT_BASE+1994)); Q=$((SL_PORT_BASE+1995))
trap daemon_stop EXIT

echo "=== Integration: the indexes' files in a bucket, frozen and read back, scrubbed ==="
# The certificate of the TLS bucket below, which the runtimes trust as their only root.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
export SSL_CERT_FILE="$T/cert.pem"
daemon_start "$BIN"
AK=archAccessKey001; SK=archSecretKey0123456789abcdef
"$BIN" create storage st -p "$SP" --dir "$T/st" --access-key "$AK" --secret-key "$SK" -s >/dev/null 2>&1 || bad "create storage" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$SP/" && break; sleep 0.1; done
curl -s -o /dev/null --aws-sigv4 "aws:amz:us-east-1:s3" --user "$AK:$SK" -X PUT "http://127.0.0.1:$SP/arch"
printf 'access_key = %s\nsecret_key = %s\n' "$AK" "$SK" > "$T/s3"; chmod 600 "$T/s3"
printf 'access_key = %s\nsecret_key = wrongSecret0123456789\n' "$AK" > "$T/s3bad"; chmod 600 "$T/s3bad"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --archive "http://127.0.0.1:$SP/arch/search" --archive-credentials "$T/s3" --keep 1h --scrub 1s -s >/dev/null 2>&1 || bad "create search" "$(tail -3 "$SOCKETLEY_DLOG")"
# A second runtime whose bucket refuses every copy.
"$BIN" create search r -p "$Q" --keys "$T/keys" --dir "$T/r" --archive "http://127.0.0.1:$SP/arch/refused" --archive-credentials "$T/s3bad" --keep 1h -s >/dev/null 2>&1
wait_health "$P"; wait_health "$Q"
api "$P" POST /indexes/logs-2020-01-01/documents --data '[{"id":1,"msg":"disk full on node7"},{"id":2,"msg":"backup done"}]' >/dev/null
api "$P" POST /indexes/notes/documents --data '[{"id":1,"t":"kept here"}]' >/dev/null
api "$Q" POST /indexes/logs-2020-01-01/documents --data '[{"id":1,"msg":"x"}]' >/dev/null

for _ in $(seq 1 120); do [ "$(stat_of s archive_frozen_indexes)" = 1 ] && break; sleep 1; done
same "the old day index is frozen" "$(stat_of s archive_frozen_indexes)" "1"
same "and no longer listed here" "$(api "$P" GET /indexes | jq_py 'print(",".join(sorted(r["uid"] for r in d["results"])))')" "notes"
keys=$(curl -s --aws-sigv4 "aws:amz:us-east-1:s3" --user "$AK:$SK" "http://127.0.0.1:$SP/arch?list-type=2&prefix=search/logs" | grep -o '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g; s|seg-[0-9]*|seg-N|' | sort -u | tr '\n' ' ')
same "its segment files and MANIFEST are in the bucket" "$keys" "search/logs-2020-01-01/0/MANIFEST search/logs-2020-01-01/0/seg-N search/logs-2020-01-01/0/seg-N.d "
h=$(curl -s -D - -o /dev/null -X POST -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$P/indexes/logs-2020-01-01/search" --data '{"q":"disk"}' | tr -d '\r')
same "a request naming it is 503 while it is read back" "$(echo "$h" | head -1 | cut -d' ' -f2) $(echo "$h" | awk -F': ' 'tolower($1)=="retry-after" {print $2}')" "503 5"
out=""; for _ in $(seq 1 100); do out=$(api "$P" POST /indexes/logs-2020-01-01/search --data '{"q":"disk"}' | hit_ids); [ -n "$out" ] && break; sleep 0.2; done
same "then it answers as it did" "$out" "1"
for _ in $(seq 1 50); do [ "$(stat_of s archive_restored)" = 1 ] && break; sleep 0.2; done
same "counted as read back" "$(stat_of s archive_restored)" "1"
same "a bucket that refuses keeps the index here" "$(wait_docs "$Q" logs-2020-01-01 1) $(stat_of r archive_frozen_indexes)" "1 0"

# A restart makes notes quiet; once copied, a byte of its segment flipped is found and put back.
"$BIN" stop s >/dev/null 2>&1; "$BIN" start s >/dev/null 2>&1; wait_health "$P"
for _ in $(seq 1 180); do
    g=$(python3 -c "import json;d=json.load(open('$T/s/archived'));print(len(d['parts'].get('notes/0',{}).get('files',[])))" 2>/dev/null)
    [ "${g:-0}" -gt 1 ] && break; sleep 1
done
seg=$(ls "$T/s/indexes/notes" | grep -E '^seg-[0-9]+$' | head -1)
cp "$T/s/indexes/notes/$seg" "$T/good"
python3 -c "p='$T/s/indexes/notes/$seg';b=bytearray(open(p,'rb').read());b[20]^=0xff;open(p,'wb').write(b)"
for _ in $(seq 1 60); do [ "$(stat_of s scrub_repaired)" = 1 ] && break; sleep 1; done
same "the scrub finds the damaged file" "$(stat_of s scrub_errors)" "1"
same "and puts it back from the archive" "$(stat_of s scrub_repaired) $(cmp -s "$T/good" "$T/s/indexes/notes/$seg" && echo same)" "1 same"

# The same over TLS, with a segment of several of the pieces a TLS body is sent in.
TP=$((SL_PORT_BASE+1996)); TQ=$((SL_PORT_BASE+1997))
"$BIN" create storage stt -p "$TP" --dir "$T/stt" --access-key "$AK" --secret-key "$SK" --tls --cert "$T/cert.pem" --key "$T/key.pem" -s >/dev/null 2>&1 || bad "create TLS storage" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do curl -s -o /dev/null --cacert "$T/cert.pem" "https://127.0.0.1:$TP/" && break; sleep 0.1; done
curl -s -o /dev/null --cacert "$T/cert.pem" --aws-sigv4 "aws:amz:us-east-1:s3" --user "$AK:$SK" -X PUT "https://127.0.0.1:$TP/arch"
"$BIN" create search t -p "$TQ" --keys "$T/keys" --dir "$T/t" --archive "https://127.0.0.1:$TP/arch/search" --archive-credentials "$T/s3" --keep 1h -s >/dev/null 2>&1 || bad "create search over TLS" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$TQ"
python3 -c "
import json, random
r = random.Random(7)
print(json.dumps([{'id': i, 'msg': 'disk full on node%d ' % i + ' '.join('w%06d' % r.randrange(10**6) for _ in range(120))} for i in range(1, 1201)]))" > "$T/big.json"
api "$TQ" POST /indexes/logs-2020-01-01/documents --data-binary @"$T/big.json" >/dev/null
for _ in $(seq 1 120); do [ "$(stat_of t archive_frozen_indexes)" = 1 ] && break; sleep 1; done
big=$(curl -s --cacert "$T/cert.pem" --aws-sigv4 "aws:amz:us-east-1:s3" --user "$AK:$SK" "https://127.0.0.1:$TP/arch?list-type=2&prefix=search/logs" | grep -o '<Size>[0-9]*</Size>' | sed 's/<[^>]*>//g' | sort -n | tail -1)
same "over TLS the index is frozen, a file of it larger than a piece" "$(stat_of t archive_frozen_indexes) $([ "${big:-0}" -gt 262144 ] && echo large)" "1 large"
out=""; for _ in $(seq 1 100); do out=$(api "$TQ" POST /indexes/logs-2020-01-01/search --data '{"q":"disk full","limit":1}' | jq_py 'print(d.get("estimatedTotalHits"))'); [ "$out" = 1200 ] && break; sleep 0.2; done
same "and read back over TLS it answers what it held" "$out $(api "$TQ" GET /indexes/logs-2020-01-01/documents/1200 | jq_py 'print(d.get("msg","")[:21])')" "1200 disk full on node1200"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 11 ] || exit 1
