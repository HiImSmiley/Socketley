#!/usr/bin/env bash
# Integration test: vector sets (VADD, VSIM and the rest of the V* commands) as Redis 8.12's vector-sets module
# answers them.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   THE NUMBERS.  A vector is normalized, quantized (int8, binary or none) and projected (REDUCE) as the reference
#   does it, so VEMB gives back the same floats to the last bit and VSIM the same scores, spelled as Redis spells a
#   double.
#
#   THE SEARCH.  A small set is searched whole, so its answer is exact; a larger one is searched approximately, and
#   its recall against the exact scan (TRUTH) stays where the reference's is.
#
#   THE FILTERS.  FILTER expressions over the JSON attributes, their answers and their refusals word for word.
#
#   THE ANSWERS THEMSELVES.  Every expected answer below was taken from a Redis 8.12.2, command by command: the
#   errors word for word, VINFO's fields (its random max-level and process-wide vset-uid left out), the RESP3 forms.
#
#   WHAT OUTLIVES THE PROCESS.  A set is written to the dump and read back after a restart, moved by DUMP/RESTORE,
#   and replayed by a follower, each time with the same graph: every node's links and their scores.
#
#   AND THE SHARDS.  The same answers on a cache of four shards.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

echo "=== Integration: vector sets as Redis 8 answers them ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  SKIP: redis-cli required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); [ -n "${1:-}" ] && echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }

P=$((SL_PORT_BASE+1802))
PS=$((SL_PORT_BASE+1803))
PL=$((SL_PORT_BASE+1808))
PF=$((SL_PORT_BASE+1809))
WORK=$(mktemp -d)
daemon_isolate cacher8vset
trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
daemon_start "$BIN"

wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }

"$BIN" create cache rvs_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
"$BIN" create cache rvs_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"

CUR=$P
rc()  { redis-cli -p "$CUR" "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }
rc3() { redis-cli -p "$CUR" -3 "$@" 2>&1 | tr '\n' ' ' | sed 's/ *$//'; }
# VINFO with the two fields chance and the process decide left out: a node's random level and the set's serial.
rinfo() { rc "$@" | sed -E 's/(max-level|vset-uid) -?[0-9]+/\1 _/g'; }

# The reference's answers, asked again of whichever cache CUR names.
golden() {
    echo "--- the vectors, their quantisation and what VEMB gives back ---"
    eq 'vadd v VALUES 3 0.1 0.2 0.3 a' "$(rc vadd v VALUES 3 0.1 0.2 0.3 a)" '1'
    eq 'vadd v VALUES 3 0.4 -0.5 0.6 b' "$(rc vadd v VALUES 3 0.4 -0.5 0.6 b)" '1'
    eq 'vadd v VALUES 3 -0.7 0.8 0.95 c' "$(rc vadd v VALUES 3 -0.7 0.8 0.95 c)" '1'
    eq 'vadd v VALUES 3 0.11 0.2 0.3 a' "$(rc vadd v VALUES 3 0.11 0.2 0.3 a)" '0'
    eq 'vcard v' "$(rc vcard v)" '3'
    eq 'vdim v' "$(rc vdim v)" '3'
    eq 'type v' "$(rc type v)" 'vectorset'
    eq 'object encoding v' "$(rc object encoding v)" 'raw'
    eq 'vismember v a' "$(rc vismember v a)" '1'
    eq 'vismember v zz' "$(rc vismember v zz)" '0'
    eq 'vemb v a' "$(rc vemb v a)" '0.11102362722158432 0.20078741014003754 0.30000001192092896'
    eq 'vemb v c' "$(rc vemb v c)" '-0.7031495571136475 0.8003937602043152 0.949999988079071'
    eq 'vemb v zz' "$(rc vemb v zz)" ''
    eq 'vadd q VALUES 4 1 -2 3.5 -4.25 a Q8' "$(rc vadd q VALUES 4 1 -2 3.5 -4.25 a Q8)" '1'
    eq 'vadd q VALUES 4 0.001 0.002 -0.003 0.0001 b Q8' "$(rc vadd q VALUES 4 0.001 0.002 -0.003 0.0001 b Q8)" '1'
    eq 'vadd q VALUES 4 0 0 0 0 z Q8' "$(rc vadd q VALUES 4 0 0 0 0 z Q8)" '1'
    eq 'vemb q a' "$(rc vemb q a)" '1.003937005996704 -2.007874011993408 3.513779640197754 -4.25'
    eq 'vemb q b' "$(rc vemb q b)" '9.92125947959721e-4 0.002007874194532633 -0.003000000026077032 9.448819037061185e-5'
    eq 'vemb q z' "$(rc vemb q z)" '0 0 0 0'
    eq 'vadd n VALUES 4 1 -2 3.5 -4.25 a NOQUANT' "$(rc vadd n VALUES 4 1 -2 3.5 -4.25 a NOQUANT)" '1'
    eq 'vemb n a' "$(rc vemb n a)" '1 -2 3.499999761581421 -4.25'
    eq 'vadd bn VALUES 9 1 -2 3.5 -4.25 1 1 -1 -1 1 a BIN' "$(rc vadd bn VALUES 9 1 -2 3.5 -4.25 1 1 -1 -1 1 a BIN)" '1'
    eq 'vemb bn a' "$(rc vemb bn a)" '1 -1 1 -1 1 1 -1 -1 1'
    eq 'vadd q VALUES 4 1 2 3 4 c NOQUANT' "$(rc vadd q VALUES 4 1 2 3 4 c NOQUANT)" 'ERR asked quantization mismatch with existing vector set'
    eq 'vadd n VALUES 4 1 2 3 4 c' "$(rc vadd n VALUES 4 1 2 3 4 c)" 'ERR asked quantization mismatch with existing vector set'
    eq 'vadd bn VALUES 3 1 2 3 c BIN' "$(rc vadd bn VALUES 3 1 2 3 c BIN)" 'ERR Vector dimension mismatch - got 3 but set has 9'
    eq 'vinfo q' "$(rinfo vinfo q)" 'quant-type int8 hnsw-m 16 vector-dim 4 projection-input-dim 0 size 3 max-level _ attributes-count 0 vset-uid _ hnsw-max-node-uid 3'
    eq 'vinfo n' "$(rinfo vinfo n)" 'quant-type f32 hnsw-m 16 vector-dim 4 projection-input-dim 0 size 1 max-level _ attributes-count 0 vset-uid _ hnsw-max-node-uid 1'
    eq 'vinfo bn' "$(rinfo vinfo bn)" 'quant-type bin hnsw-m 16 vector-dim 9 projection-input-dim 0 size 1 max-level _ attributes-count 0 vset-uid _ hnsw-max-node-uid 1'
    echo "--- REDUCE: the projection is fixed by its two sizes ---"
    eq 'vadd r REDUCE 2 VALUES 4 1 2 3 4 a' "$(rc vadd r REDUCE 2 VALUES 4 1 2 3 4 a)" '1'
    eq 'vadd r REDUCE 2 VALUES 4 4 3 2 1 b' "$(rc vadd r REDUCE 2 VALUES 4 4 3 2 1 b)" '1'
    eq 'vadd r VALUES 4 1 0 0 1 c' "$(rc vadd r VALUES 4 1 0 0 1 c)" 'ERR Vector dimension mismatch - got 4 but set has 2'
    eq 'vadd r REDUCE 3 VALUES 4 1 0 0.5 1 d' "$(rc vadd r REDUCE 3 VALUES 4 1 0 0.5 1 d)" 'ERR Vector dimension mismatch - got 4 but set has 2'
    eq 'vemb r a' "$(rc vemb r a)" '5 -0.9842519760131836'
    eq 'vemb r b' "$(rc vemb r b)" '5 0.9842519760131836'
    eq 'vemb r c' "$(rc vemb r c)" ''
    eq 'vdim r' "$(rc vdim r)" '2'
    eq 'vinfo r' "$(rinfo vinfo r)" 'quant-type int8 hnsw-m 16 vector-dim 2 projection-input-dim 4 size 2 max-level _ attributes-count 0 vset-uid _ hnsw-max-node-uid 2'
    eq 'vsim r VALUES 4 1 2 3 4.5 WITHSCORES' "$(rc vsim r VALUES 4 1 2 3 4.5 WITHSCORES)" 'a 0.9991361200809479 b 0.9547789692878723'
    eq 'vsim r VALUES 2 0.3 -0.7 WITHSCORES' "$(rc vsim r VALUES 2 0.3 -0.7 WITHSCORES)" 'a 0.7803242802619934 b 0.6029038429260254'
    echo "--- VSIM: a small set is searched whole, so the answer is exact ---"
    eq 'vadd s VALUES 4 0.278 -0.949 -0.553 0.472 alpha SETATTR '"'"'{"year": 1980, "genre": "rock", "tags": ["t0", "t1"], "live": false}'"'"'' "$(rc vadd s VALUES 4 0.278 -0.949 -0.553 0.472 alpha SETATTR '{"year": 1980, "genre": "rock", "tags": ["t0", "t1"], "live": false}')" '1'
    eq 'vadd s VALUES 4 0.784 -0.826 -0.156 -0.940 bravo SETATTR '"'"'{"year": 1983, "genre": "jazz", "tags": ["t1"], "live": true}'"'"'' "$(rc vadd s VALUES 4 0.784 -0.826 -0.156 -0.940 bravo SETATTR '{"year": 1983, "genre": "jazz", "tags": ["t1"], "live": true}')" '1'
    eq 'vadd s VALUES 4 -0.563 0.010 -0.995 -0.300 charlie SETATTR '"'"'{"year": 1986, "genre": "pop", "tags": [], "live": false}'"'"'' "$(rc vadd s VALUES 4 -0.563 0.010 -0.995 -0.300 charlie SETATTR '{"year": 1986, "genre": "pop", "tags": [], "live": false}')" '1'
    eq 'vadd s VALUES 4 0.917 0.401 -0.235 0.556 delta SETATTR '"'"'{"year": 1989, "genre": "rock", "tags": ["t2"], "live": true}'"'"'' "$(rc vadd s VALUES 4 0.917 0.401 -0.235 0.556 delta SETATTR '{"year": 1989, "genre": "rock", "tags": ["t2"], "live": true}')" '1'
    eq 'vadd s VALUES 4 -0.226 0.692 0.311 -0.802 echo SETATTR '"'"'{"year": 1992, "genre": "classical", "tags": ["t0"], "live": false}'"'"'' "$(rc vadd s VALUES 4 -0.226 0.692 0.311 -0.802 echo SETATTR '{"year": 1992, "genre": "classical", "tags": ["t0"], "live": false}')" '1'
    eq 'vadd s VALUES 4 0.133 0.271 0.912 0.041 foxtrot SETATTR '"'"'{"year": 1995, "genre": "jazz", "tags": ["t1", "t2"], "live": true}'"'"'' "$(rc vadd s VALUES 4 0.133 0.271 0.912 0.041 foxtrot SETATTR '{"year": 1995, "genre": "jazz", "tags": ["t1", "t2"], "live": true}')" '1'
    eq 'vadd s VALUES 4 -0.711 -0.402 0.218 0.664 golf SETATTR '"'"'{"year": 1998, "genre": "pop", "tags": ["t0"], "live": false}'"'"'' "$(rc vadd s VALUES 4 -0.711 -0.402 0.218 0.664 golf SETATTR '{"year": 1998, "genre": "pop", "tags": ["t0"], "live": false}')" '1'
    eq 'vadd s VALUES 4 0.512 0.588 0.077 -0.113 hotel SETATTR '"'"'{"year": 2001, "genre": "rock", "tags": [], "live": true}'"'"'' "$(rc vadd s VALUES 4 0.512 0.588 0.077 -0.113 hotel SETATTR '{"year": 2001, "genre": "rock", "tags": [], "live": true}')" '1'
    eq 'vadd s VALUES 4 -0.031 -0.214 0.433 -0.927 india' "$(rc vadd s VALUES 4 -0.031 -0.214 0.433 -0.927 india)" '1'
    eq 'vadd s VALUES 4 0.355 0.903 -0.612 0.208 juliet SETATTR '"'"'not json'"'"'' "$(rc vadd s VALUES 4 0.355 0.903 -0.612 0.208 juliet SETATTR 'not json')" '1'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4)" 'foxtrot delta hotel golf juliet echo alpha india bravo charlie'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES)" 'foxtrot 0.8407102227210999 delta 0.7538579702377319 hotel 0.6723239421844482 golf 0.6519263088703156 juliet 0.5918999910354614 echo 0.4099966883659363 alpha 0.39544636011123657 india 0.248981773853302 bravo 0.18613523244857788 charlie 0.13540565967559814'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES WITHATTRIBS COUNT 3' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES WITHATTRIBS COUNT 3)" 'foxtrot 0.8407102227210999 {"year": 1995, "genre": "jazz", "tags": ["t1", "t2"], "live": true} delta 0.7538579702377319 {"year": 1989, "genre": "rock", "tags": ["t2"], "live": true} hotel 0.6723239421844482 {"year": 2001, "genre": "rock", "tags": [], "live": true}'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES EPSILON 0.4' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES EPSILON 0.4)" 'foxtrot 0.8407102227210999 delta 0.7538579702377319 hotel 0.6723239421844482 golf 0.6519263088703156'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 TRUTH WITHSCORES COUNT 4' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 TRUTH WITHSCORES COUNT 4)" 'foxtrot 0.8407102227210999 delta 0.7538579702377319 hotel 0.6723239421844482 golf 0.6519263088703156'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 EF 5 COUNT 2 NOTHREAD TRUTH' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 EF 5 COUNT 2 NOTHREAD TRUTH)" 'foxtrot delta'
    eq 'vsim s ELE delta WITHSCORES COUNT 4' "$(rc vsim s ELE delta WITHSCORES COUNT 4)" 'delta 1 juliet 0.8485891819000244 hotel 0.8391358256340027 alpha 0.5916291177272797'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES FILTER '"'"'.year > 1990'"'"'' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES FILTER '.year > 1990')" 'foxtrot 0.8407102227210999 hotel 0.6723239421844482 golf 0.6519263088703156 echo 0.4099966883659363'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '"'"'.genre == "rock" and .live'"'"'' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '.genre == "rock" and .live')" 'delta hotel'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '"'"'"t1" in .tags or .genre in ["pop", "classical"]'"'"'' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '"t1" in .tags or .genre in ["pop", "classical"]')" 'foxtrot golf echo alpha bravo charlie'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '"'"'(.year - 1980) / 3 % 2 == 1'"'"'' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '(.year - 1980) / 3 % 2 == 1')" 'foxtrot delta hotel bravo'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '"'"'!.live'"'"' TRUTH' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '!.live' TRUTH)" 'golf echo alpha charlie'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '"'"'.year > 1990'"'"' FILTER-EF 500 COUNT 2' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '.year > 1990' FILTER-EF 500 COUNT 2)" 'foxtrot hotel'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '"'"'.year >'"'"'' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '.year >')" 'ERR syntax error in FILTER expression near: .year >'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '"'"'.year @ 1'"'"'' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '.year @ 1')" 'ERR syntax error in FILTER expression near: @ 1'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '"'"'(null)'"'"'' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 FILTER '(null)')" 'ERR syntax error in FILTER expression near: (null)'
    eq 'vsim s ELE nosuch' "$(rc vsim s ELE nosuch)" 'ERR element not found in set'
    eq 'vsim nokey VALUES 4 1 2 3 4' "$(rc vsim nokey VALUES 4 1 2 3 4)" ''
    eq 'vsim s VALUES 3 1 2 3' "$(rc vsim s VALUES 3 1 2 3)" 'ERR Vector dimension mismatch - got 3 but set has 4'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 COUNT 0' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 COUNT 0)" 'ERR invalid COUNT'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 EPSILON 0' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 EPSILON 0)" 'ERR invalid EPSILON'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 EF 0' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 EF 0)" 'ERR invalid EF'
    eq 'vsim s VALUES 4 0.1 0.2 0.3 0.4 BOGUS' "$(rc vsim s VALUES 4 0.1 0.2 0.3 0.4 BOGUS)" 'ERR syntax error in VSIM command'
    echo "--- attributes, removal, ranges and the random members ---"
    eq 'vgetattr s alpha' "$(rc vgetattr s alpha)" '{"year": 1980, "genre": "rock", "tags": ["t0", "t1"], "live": false}'
    eq 'vgetattr s india' "$(rc vgetattr s india)" ''
    eq 'vgetattr s juliet' "$(rc vgetattr s juliet)" 'not json'
    eq 'vsetattr s india '"'"'{"year": 2004}'"'"'' "$(rc vsetattr s india '{"year": 2004}')" '1'
    eq 'vgetattr s india' "$(rc vgetattr s india)" '{"year": 2004}'
    eq 'vsetattr s india '"'"''"'"'' "$(rc vsetattr s india '')" '1'
    eq 'vgetattr s india' "$(rc vgetattr s india)" ''
    eq 'vsetattr s nosuch '"'"'{}'"'"'' "$(rc vsetattr s nosuch '{}')" '0'
    eq 'vinfo s' "$(rinfo vinfo s)" 'quant-type int8 hnsw-m 16 vector-dim 4 projection-input-dim 0 size 10 max-level _ attributes-count 9 vset-uid _ hnsw-max-node-uid 10'
    eq 'vrem s juliet' "$(rc vrem s juliet)" '1'
    eq 'vrem s juliet' "$(rc vrem s juliet)" '0'
    eq 'vcard s' "$(rc vcard s)" '9'
    eq 'vrange s - +' "$(rc vrange s - +)" 'alpha bravo charlie delta echo foxtrot golf hotel india'
    eq 'vrange s [charlie (golf' "$(rc vrange s '[charlie' '(golf')" 'charlie delta echo foxtrot'
    eq 'vrange s (charlie + 2' "$(rc vrange s '(charlie' + 2)" 'delta echo'
    eq 'vrange s - + -1' "$(rc vrange s - + -1)" 'alpha bravo charlie delta echo foxtrot golf hotel india'
    eq 'vrange s x +' "$(rc vrange s x +)" 'ERR invalid start range format'
    eq 'vrange s + -' "$(rc vrange s + -)" 'ERR '"'"'-'"'"' can only be used as first argument, '"'"'+'"'"' only as second'
    eq 'vrandmember nokey' "$(rc vrandmember nokey)" ''
    eq 'vrandmember s 0' "$(rc vrandmember s 0)" ''
    eq 'vrandmember s x' "$(rc vrandmember s x)" 'ERR COUNT value is not an integer'
    eq 'vrandmember s -9223372036854775808' "$(rc vrandmember s -9223372036854775808)" 'ERR COUNT value is out of range'
    eq 'vadd one VALUES 1 1 only' "$(rc vadd one VALUES 1 1 only)" '1'
    eq 'vrandmember one' "$(rc vrandmember one)" 'only'
    eq 'vrandmember one -3' "$(rc vrandmember one -3)" 'only only only'
    eq 'vrem one only' "$(rc vrem one only)" '1'
    eq 'exists one' "$(rc exists one)" '0'
    echo "--- refusals ---"
    eq 'vadd e VALUES 3 1 2 a' "$(rc vadd e VALUES 3 1 2 a)" 'ERR invalid vector specification'
    eq 'vadd e VALUES 0 a' "$(rc vadd e VALUES 0 a)" 'ERR invalid vector specification'
    eq 'vadd e VALUES 2 1 nan a' "$(rc vadd e VALUES 2 1 nan a)" 'ERR invalid vector specification'
    eq 'vadd e VALUES 2 1 2 a M 3' "$(rc vadd e VALUES 2 1 2 a M 3)" 'ERR invalid M'
    eq 'vadd e VALUES 2 1 2 a EF 0' "$(rc vadd e VALUES 2 1 2 a EF 0)" 'ERR invalid EF'
    eq 'vadd e VALUES 2 1 2 a BOGUS' "$(rc vadd e VALUES 2 1 2 a BOGUS)" 'ERR invalid option after element'
    eq 'vadd v VALUES 2 1 2 a' "$(rc vadd v VALUES 2 1 2 a)" 'ERR Vector dimension mismatch - got 2 but set has 3'
    eq 'vadd v VALUES 3 1 2 3 a Q8 NOQUANT' "$(rc vadd v VALUES 3 1 2 3 a Q8 NOQUANT)" 'ERR asked quantization mismatch with existing vector set'
    eq 'vadd v VALUES 3 1 2 3 a BIN' "$(rc vadd v VALUES 3 1 2 3 a BIN)" 'ERR asked quantization mismatch with existing vector set'
    eq 'vadd v VALUES 3 1 2 3 a M 8' "$(rc vadd v VALUES 3 1 2 3 a M 8)" 'ERR asked M value mismatch with existing vector set'
    eq 'vadd v REDUCE 2 VALUES 3 1 2 3 a' "$(rc vadd v REDUCE 2 VALUES 3 1 2 3 a)" 'ERR cannot add projection to existing set without projection'
    eq 'vemb v a foo' "$(rc vemb v a foo)" 'ERR invalid option'
    eq 'vlinks v a foo' "$(rc vlinks v a foo)" 'ERR wrong number of arguments for '"'"'VLINKS'"'"' command'
    eq 'vlinks v' "$(rc vlinks v)" 'ERR wrong number of arguments for '"'"'VLINKS'"'"' command'
    eq 'vrange s -' "$(rc vrange s -)" 'ERR wrong number of arguments for '"'"'VRANGE'"'"' command'
    eq 'vdim nokey' "$(rc vdim nokey)" 'ERR key does not exist'
    eq 'set str x' "$(rc set str x)" 'OK'
    eq 'vadd str VALUES 1 1 a' "$(rc vadd str VALUES 1 1 a)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    eq 'vcard str' "$(rc vcard str)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    eq 'vsim str VALUES 1 1' "$(rc vsim str VALUES 1 1)" 'WRONGTYPE Operation against a key holding the wrong kind of value'
    eq 'copy v {v}2' "$(rc copy v '{v}2')" 'ERR not supported for this module key'
    echo "--- RESP3 ---"
    eq 'RESP3 vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES COUNT 2' "$(rc3 vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES COUNT 2)" 'foxtrot 0.8407102227210999 delta 0.7538579702377319'
    eq 'RESP3 vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES WITHATTRIBS COUNT 2' "$(rc3 vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHSCORES WITHATTRIBS COUNT 2)" 'foxtrot 0.8407102227210999 {"year": 1995, "genre": "jazz", "tags": ["t1", "t2"], "live": true} delta 0.7538579702377319 {"year": 1989, "genre": "rock", "tags": ["t2"], "live": true}'
    eq 'RESP3 vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHATTRIBS COUNT 2' "$(rc3 vsim s VALUES 4 0.1 0.2 0.3 0.4 WITHATTRIBS COUNT 2)" 'foxtrot {"year": 1995, "genre": "jazz", "tags": ["t1", "t2"], "live": true} delta {"year": 1989, "genre": "rock", "tags": ["t2"], "live": true}'
    eq 'RESP3 vismember s alpha' "$(rc3 vismember s alpha)" '(true)'
    eq 'RESP3 vemb q a' "$(rc3 vemb q a)" '1.003937005996704 -2.007874011993408 3.513779640197754 -4.25'
    eq 'RESP3 vinfo nokey' "$(rc3 vinfo nokey)" ''
    eq 'RESP3 vgetattr s india' "$(rc3 vgetattr s india)" ''
}

echo "=== one shard ==="
redis-cli -p "$P" FLUSHALL >/dev/null 2>&1
golden

echo "=== four shards ==="
CUR=$PS
redis-cli -p "$PS" FLUSHALL >/dev/null 2>&1
golden

# A client of its own: fills a set, and prints what a set is made of, its graph included, as one line to compare.
cat > "$WORK/vs.py" <<'PY'
import socket, sys, random, hashlib, struct
port, step, key = int(sys.argv[1]), sys.argv[2], sys.argv[3].encode()
s = socket.create_connection(("127.0.0.1", port), timeout=30); buf = b""
def send(*parts):
    parts = [p if isinstance(p, bytes) else str(p).encode() for p in parts]
    s.sendall(b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n%s\r\n" % (len(p), p) for p in parts))
def reply():
    global buf
    while b"\r\n" not in buf: buf += s.recv(1 << 20)
    line, _, buf = buf.partition(b"\r\n")
    t = line[:1]
    if t == b"*":
        n = int(line[1:])
        return None if n < 0 else [reply() for _ in range(n)]
    if t == b"$":
        n = int(line[1:])
        if n < 0: return None
        while len(buf) < n + 2: buf += s.recv(1 << 20)
        v, buf = buf[:n], buf[n + 2:]
        return v
    return line[1:] if t in (b"+", b":") else line
def cmd(*parts):
    send(*parts); return reply()
def names(n): return [b"e%d" % i for i in range(n)]
if step == "fill":
    # Writes enough for several levels, then removals that relink and updates that move elements.
    rng = random.Random(int(sys.argv[4]))
    dim, quant = 16, sys.argv[5]
    for i in range(400):
        v = struct.pack("<%df" % dim, *[rng.gauss(0, 1) for _ in range(dim)])
        send(b"VADD", key, b"FP32", v, b"e%d" % i, quant, b"SETATTR", b'{"i": %d}' % i)
    for _ in range(400): reply()
    for i in range(0, 400, 5): cmd(b"VREM", key, b"e%d" % i)
    for i in range(1, 400, 9):
        v = struct.pack("<%df" % dim, *[rng.gauss(0, 1) for _ in range(dim)])
        cmd(b"VADD", key, b"FP32", v, b"e%d" % i, quant)
    print("filled", cmd(b"VCARD", key).decode())
elif step == "snap":
    info = cmd(b"VINFO", key)
    if info is None: print("none"); sys.exit(0)
    info = [x for i, x in enumerate(info) if info[i - 1] != b"vset-uid" and x != b"vset-uid"]
    h = hashlib.sha256(repr(info).encode())
    for e in names(400):
        h.update(repr(cmd(b"VLINKS", key, e, b"WITHSCORES")).encode())
        h.update(repr(cmd(b"VEMB", key, e)).encode())
        h.update(repr(cmd(b"VGETATTR", key, e)).encode())
    h.update(repr(cmd(b"VSIM", key, b"ELE", b"e3", b"COUNT", b"25", b"EF", b"30", b"WITHSCORES")).encode())
    print(b" ".join(info[:12]).decode(), h.hexdigest()[:16])
elif step == "recall":
    # Gaussian points, the hard case for a graph: HNSW's answer against the exact scan.
    rng = random.Random(7)
    dim = 32
    for i in range(3000):
        send(b"VADD", key, b"FP32", struct.pack("<%df" % dim, *[rng.gauss(0, 1) for _ in range(dim)]), b"p%d" % i, b"NOQUANT")
    for _ in range(3000): reply()
    hit = 0
    for _ in range(100):
        q = struct.pack("<%df" % dim, *[rng.gauss(0, 1) for _ in range(dim)])
        got = cmd(b"VSIM", key, b"FP32", q, b"COUNT", b"10")
        want = cmd(b"VSIM", key, b"FP32", q, b"COUNT", b"10", b"TRUTH")
        hit += len(set(got) & set(want))
    print("recall", "ok" if hit >= 900 else "low %d/1000" % hit)
elif step == "dump":
    blob = cmd(b"DUMP", key)
    print(cmd(b"RESTORE", sys.argv[4].encode(), b"0", blob).decode() if blob else "nothing dumped")
PY
vs() { python3 "$WORK/vs.py" "$@" 2>&1; }

echo "=== a larger set: its recall against the exact scan ==="
eq "HNSW finds nine in ten of the exact ten, as the reference's does" "$(vs "$P" recall rec)" "recall ok"
CUR=$P; rc DEL rec >/dev/null

echo "=== DUMP and RESTORE ==="
vs "$P" fill big 11 Q8 >/dev/null
vs "$P" fill bigb 12 BIN >/dev/null
vs "$P" fill bign 13 NOQUANT >/dev/null
BIG=$(vs "$P" snap big)
eq "RESTORE answers" "$(vs "$P" dump big big3)" "OK"
eq "and brings the set back whole, its graph included" "$(vs "$P" snap big3)" "$BIG"
CUR=$P
eq "as a vector set" "$(rc TYPE big3)" "vectorset"

echo "=== a follower replays the leader ==="
"$BIN" create cache rvs_l -p "$PL" -s >/dev/null 2>&1
wait_up "$PL" || bad "the leader comes up" "nothing on $PL"
"$BIN" create cache rvs_f -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the follower comes up" "nothing on $PF"
vs "$PL" fill rep 21 Q8 >/dev/null
CUR=$PL
rc VADD repr REDUCE 3 VALUES 6 1 2 3 4 5 6 a >/dev/null
rc VADD repr REDUCE 3 VALUES 6 6 5 4 3 2 1 b >/dev/null
WANT="$(vs "$PL" snap rep) $(rc VEMB repr b)"
GOT=""
for _ in $(seq 1 50); do CUR=$PF; GOT="$(vs "$PF" snap rep) $(rc VEMB repr b)"; [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "the follower holds the leader's sets, its levels and links the same" "$GOT" "$WANT"
# A follower joining later is given the sets whole, and the writes after it are drawn the same.
"$BIN" stop rvs_f >/dev/null 2>&1; "$BIN" remove rvs_f >/dev/null 2>&1
"$BIN" create cache rvs_f2 -p "$PF" --replicate "127.0.0.1:$PL" -s >/dev/null 2>&1
wait_up "$PF" || bad "the second follower comes up" "nothing on $PF"
vs "$PL" fill rep 22 Q8 >/dev/null
WANT=$(vs "$PL" snap rep)
for _ in $(seq 1 50); do GOT=$(vs "$PF" snap rep); [ "$GOT" = "$WANT" ] && break; sleep 0.2; done
eq "a follower that joins later holds the same graph, and grows it the same" "$GOT" "$WANT"
CUR=$PF
case "$(rc VADD rep VALUES 16 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 zz)" in READONLY*) ok "a follower refuses VADD" ;;
    *) bad "readonly" "expected READONLY" "got: $(rc VADD rep VALUES 16 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 zz)" ;; esac

echo "=== a restart reads the sets back ==="
BEFORE="$(vs "$P" snap big) $(vs "$P" snap bigb) $(vs "$P" snap bign)"
vs "$PS" fill '{s}big' 31 Q8 >/dev/null
BEFORE_S=$(vs "$PS" snap '{s}big')
"$BIN" stop rvs_c >/dev/null 2>&1; "$BIN" stop rvs_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rvs_c >/dev/null 2>&1; "$BIN" start rvs_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing on $PS"
eq "the sets survive a restart, graph and all" "$(vs "$P" snap big) $(vs "$P" snap bigb) $(vs "$P" snap bign)" "$BEFORE"
eq "a sharded cache's set survives a restart" "$(vs "$PS" snap '{s}big')" "$BEFORE_S"

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
