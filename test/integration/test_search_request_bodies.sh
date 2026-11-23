#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: request bodies as the SDKs' HTTP clients send them -- compressed (Content-Encoding, as
# meilisearch-go's WithContentEncoding sends them) and chunked (Transfer-Encoding, as reqwest and .NET's HttpClient
# send them): documents added and searches made with gzip, deflate, br and chunked bodies answer as the same plain ones
# do, on the Meilisearch and the Elasticsearch API alike; a coding nobody opens, a body that is not its coding and one
# that opens past --max-packet are refused, each with its own status.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a compressed body read as it came, so its documents or its search are refused as malformed (the 400 that ended
#     meilisearch-go's suite)
#   * "deflate" taken as raw DEFLATE alone, so the zlib stream every client sends for it does not open
#   * br (meilisearch-go's BrotliEncoding) refused, or opened otherwise than the reference encoder wrote it
#   * a small body that opens to more than a body may be held whole instead of refused with 413
#   * an unknown coding read as plain JSON instead of refused with 415
#   * a chunked body refused with 411 (what meilisearch-rust and -dotnet found), or its framing left in the body
#   * an answer sent plain to a client that reads every answer in the coding it asked for (meilisearch-go), or sent
#     coded to one that asked for none
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }

daemon_isolate search_request_bodies
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1886))
trap daemon_stop EXIT

echo "=== Integration: compressed and chunked request bodies ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --max-packet 1M -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
# pack <coding> <file>: the file's bytes as Python's zlib writes that coding.
pack() { python3 -c '
import gzip, sys, zlib
data = open(sys.argv[2], "rb").read()
if sys.argv[1] == "gzip": sys.stdout.buffer.write(gzip.compress(data))
elif sys.argv[1] == "deflate": sys.stdout.buffer.write(zlib.compress(data))
elif sys.argv[1] == "bomb": sys.stdout.buffer.write(gzip.compress(b"[" + b" " * (3 << 20) + b"]"))
elif sys.argv[1] == "br":
    import ctypes
    enc = ctypes.CDLL("libbrotlienc.so.1")
    enc.BrotliEncoderCompress.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_size_t, ctypes.c_char_p,
                                          ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p]
    size = ctypes.c_size_t(len(data) + 1024); buf = ctypes.create_string_buffer(size.value)
    enc.BrotliEncoderCompress(11, 22, 0, len(data), data, ctypes.byref(size), buf)
    sys.stdout.buffer.write(buf.raw[:size.value])' "$1" "$2"; }
# br is made by the reference encoder, libbrotlienc, through ctypes where the machine has it.
has_br=$(python3 -c 'import ctypes; ctypes.CDLL("libbrotlienc.so.1"); print("yes")' 2>/dev/null)
sent() { local coding=$1 m=$2 p=$3 file=$4; shift 4; pack "$coding" "$file" > "$T/body"
         api "$P" "$m" "$p" -H "Content-Encoding: ${coding/bomb/gzip}" --data-binary @"$T/body" "$@"; }
printf '[{"id":1,"title":"Le Petit Prince"},{"id":2,"title":"Harry Potter and the Half-Blood Prince"},{"id":3,"title":"Dune"}]' > "$T/docs1"
printf '[{"id":4,"title":"The Prince"},{"id":5,"title":"Pride and Prejudice"}]' > "$T/docs2"
printf '{"q":"prince","attributesToRetrieve":["id"]}' > "$T/q"

same "documents sent gzip are added" "$(wait_task "$P" "$(sent gzip POST /indexes/b/documents "$T/docs1" | task_of)")" "succeeded"
same "documents sent deflate are added" "$(wait_task "$P" "$(sent deflate POST /indexes/b/documents "$T/docs2" | task_of)")" "succeeded"
plain=$(api "$P" POST /indexes/b/search --data-binary @"$T/q" | hit_ids)
same "every document is there" "$(api "$P" GET /indexes/b/stats | jq_py 'print(d["numberOfDocuments"])') $(echo "$plain" | tr , '\n' | sort | paste -sd,)" "5 1,2,4"
same "a search sent gzip answers as the plain one" "$(sent gzip POST /indexes/b/search "$T/q" | hit_ids)" "$plain"
same "a search sent deflate answers as the plain one" "$(sent deflate POST /indexes/b/search "$T/q" | hit_ids)" "$plain"
if [ "$has_br" = yes ]; then
    same "a search sent br answers as the plain one" "$(sent br POST /indexes/b/search "$T/q" | hit_ids)" "$plain"
else
    ok "a search sent br (skipped: no libbrotlienc to write one)"
fi
printf '{"query":{"match":{"title":"prince"}},"_source":false}' > "$T/es"
same "an Elasticsearch search sent gzip answers" \
    "$(sent gzip POST /b/_search "$T/es" | jq_py 'print(",".join(sorted(h["_id"] for h in d["hits"]["hits"])))')" "1,2,4"
same "a coding nobody opens is refused with 415" \
    "$(api "$P" POST /indexes/b/search -H 'Content-Encoding: compress' --data-binary @"$T/q" -w '%{http_code}' -o /dev/null)" "415"
same "a body that is not its coding is refused with 400" \
    "$(api "$P" POST /indexes/b/search -H 'Content-Encoding: gzip' --data-binary @"$T/q" -w '%{http_code}' -o /dev/null)" "400"
same "a small body that opens past --max-packet is refused with 413" \
    "$(sent bomb POST /indexes/b/documents "$T/q" -w '%{http_code}' -o /dev/null) $(stat -c %s "$T/body" | awk '{print ($1 < 65536)}')" "413 1"
printf '[{"id":6,"title":"The Prince and the Pauper"}]' > "$T/docs3"
same "documents sent chunked are added" \
    "$(wait_task "$P" "$(api "$P" POST /indexes/b/documents -H 'Transfer-Encoding: chunked' --data-binary @"$T/docs3" | task_of)")" "succeeded"
same "a search sent chunked and gzip answers as the plain one does" \
    "$(sent gzip POST /indexes/b/search "$T/q" -H 'Transfer-Encoding: chunked' | hit_ids)" "$(api "$P" POST /indexes/b/search --data-binary @"$T/q" | hit_ids)"
same "a chunked body past --max-packet is refused with 413" \
    "$(head -c 1100000 /dev/zero | tr '\0' ' ' | api "$P" POST /indexes/b/search -H 'Transfer-Encoding: chunked' --data-binary @- -w '%{http_code}' -o /dev/null)" "413"
plain=$(api "$P" POST /indexes/b/search --data-binary @"$T/q" | hit_ids)
# An answer goes out in the coding the client takes: meilisearch-go with WithContentEncoding reads every one in it.
unpack() { python3 -c '
import ctypes, gzip, sys, zlib
data, c = sys.stdin.buffer.read(), sys.argv[1]
if c == "gzip": data = gzip.decompress(data)
elif c == "deflate": data = zlib.decompress(data)
elif c == "br":
    dec = ctypes.CDLL("libbrotlidec.so.1")
    n = ctypes.c_size_t(1 << 20); out = ctypes.create_string_buffer(n.value)
    dec.BrotliDecoderDecompress(ctypes.c_size_t(len(data)), data, ctypes.byref(n), out)
    data = out.raw[:n.value]
sys.stdout.buffer.write(data)' "$1"; }
answered() { api "$P" POST /indexes/b/search --data-binary @"$T/q" -H "Accept-Encoding: $1" -D "$T/h" | unpack "$1" | hit_ids; }
same "an answer to a client that takes gzip or deflate comes in it, and says so" \
    "$(answered gzip) $(grep -ci '^content-encoding: gzip' "$T/h") $(answered deflate) $(grep -ci '^content-encoding: deflate' "$T/h")" \
    "$plain 1 $plain 1"
if [ "$has_br" = yes ]; then
    same "an answer to a client that takes br is read by the reference decoder" "$(answered br) $(grep -ci '^content-encoding: br' "$T/h")" "$plain 1"
else
    ok "an answer in br (skipped: no libbrotli to read one)"
fi
same "an answer to a client that names no coding comes as it is" \
    "$(api "$P" POST /indexes/b/search --data-binary @"$T/q" -D "$T/h" | hit_ids) $(grep -ci '^content-encoding' "$T/h")" "$plain 0"
same "and the runtime still answers after them" "$(api "$P" POST /indexes/b/search --data-binary @"$T/q" | hit_ids)" "$plain"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 17 ] || exit 1
