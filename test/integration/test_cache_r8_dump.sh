#!/usr/bin/env bash
# Integration test: DUMP and RESTORE in Redis's RDB object format, so a payload travels between this cache and Redis
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   A payload Redis 8.12 writes, in every form it writes (listpack, intset, quicklist, hashtable, the member-deadline
#   forms, template hashes, LZF strings), refused or read wrong; the forms older versions wrote (ziplist, zipmap, the
#   first list/set/zset/hash layouts, quicklist of ziplists, the pre-GA deadline forms) no longer read; this cache's
#   DUMP of a small value differing by a byte from Redis's; a malformed payload taken where Redis refuses it, or
#   refused in other words; rdbchecksum, rdbcompression and DEBUG SET-SKIP-CHECKSUM-VALIDATION not reaching a payload
#   or a shard; and the payloads this cache keeps its own format for (streams, the module types) no longer round-trip.
#
#   Every payload and every reply below was taken from redis-server 8.12.2 (tools: gen_dump_gold.py); the older forms
#   were built by hand from their documented layouts and each was loaded by Redis before it went in.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
daemon_isolate r8dump

PASS=0; FAIL=0; TOTAL=0
WORK=$(mktemp -d)
cleanup() { rm -rf "$WORK"; daemon_stop; }
trap cleanup EXIT

echo "=== Integration: DUMP and RESTORE in Redis's RDB object format ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  FAIL: redis-cli required"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "  FAIL: python3 required"; exit 1; }
daemon_start "$BIN"
P=$((SL_PORT_BASE + 2580))
PS=$((SL_PORT_BASE + 2586))
up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" ping 2>/dev/null | grep -q PONG && return 0; sleep 0.1; done; return 1; }
sharded_up() {
    local i
    for i in $(seq 1 80); do
        [ "$(ss -ltn 2>/dev/null | awk -v a=$(($1+1)) -v d=$(($1+4)) -F: '{n=$NF+0; if(n>=a&&n<=d) c++} END{print c+0}')" -ge 4 ] && break
        sleep 0.2
    done
    up "$1"
}

# One JSON object a line: kind "restore" (a Redis payload and Redis's replies to reads of the key it made), "dump" (the
# commands that build k and Redis's DUMP of it, byte for byte) or "err" (a payload and Redis's refusal).
cat > "$WORK/gold.jsonl" <<'GOLD'
{"kind": "restore", "name": "string int8", "payload": "00c0071100e3775f366fa08c2e", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "int"], [["GET", "k"], "7"]], "config": []}
{"kind": "dump", "name": "string int8", "setup": [["SET", "k", "7"]], "raw": false, "dump": "00c0071100e3775f366fa08c2e", "config": []}
{"kind": "restore", "name": "string int16", "payload": "00c1d4fe1100517e91b712b59c92", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "int"], [["GET", "k"], "-300"]], "config": []}
{"kind": "dump", "name": "string int16", "setup": [["SET", "k", "-300"]], "raw": false, "dump": "00c1d4fe1100517e91b712b59c92", "config": []}
{"kind": "restore", "name": "string int32", "payload": "00c2701101001100961e1f6a793bd719", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "int"], [["GET", "k"], "70000"]], "config": []}
{"kind": "dump", "name": "string int32", "setup": [["SET", "k", "70000"]], "raw": false, "dump": "00c2701101001100961e1f6a793bd719", "config": []}
{"kind": "restore", "name": "string int64", "payload": "000a34323934393637323936110032199e5cf68704ea", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "int"], [["GET", "k"], "4294967296"]], "config": []}
{"kind": "dump", "name": "string int64", "setup": [["SET", "k", "4294967296"]], "raw": false, "dump": "000a34323934393637323936110032199e5cf68704ea", "config": []}
{"kind": "restore", "name": "string zero-led", "payload": "0003303132110018ee747db875a9b0", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "embstr"], [["GET", "k"], "012"]], "config": []}
{"kind": "dump", "name": "string zero-led", "setup": [["SET", "k", "012"]], "raw": false, "dump": "0003303132110018ee747db875a9b0", "config": []}
{"kind": "restore", "name": "string -0", "payload": "00022d30110042fb084d3adb1270", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "embstr"], [["GET", "k"], "-0"]], "config": []}
{"kind": "dump", "name": "string -0", "setup": [["SET", "k", "-0"]], "raw": false, "dump": "00022d30110042fb084d3adb1270", "config": []}
{"kind": "restore", "name": "string empty", "payload": "00001100ca214bd4e374e066", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "embstr"], [["GET", "k"], ""]], "config": []}
{"kind": "dump", "name": "string empty", "setup": [["SET", "k", ""]], "raw": false, "dump": "00001100ca214bd4e374e066", "config": []}
{"kind": "restore", "name": "string 20", "payload": "001461616161616161616161616161616161616161611100140e7ccaf71aee4d", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "embstr"], [["GET", "k"], "aaaaaaaaaaaaaaaaaaaa"]], "config": []}
{"kind": "dump", "name": "string 20", "setup": [["SET", "k", "aaaaaaaaaaaaaaaaaaaa"]], "raw": false, "dump": "001461616161616161616161616161616161616161611100140e7ccaf71aee4d", "config": []}
{"kind": "restore", "name": "string 21 lzf", "payload": "00c30615016161e00a0011006ab6a4fceb4a7dd4", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "embstr"], [["GET", "k"], "aaaaaaaaaaaaaaaaaaaaa"]], "config": []}
{"kind": "restore", "name": "string long lzf", "payload": "00c30e4096017878e059000079e026000179791100bdc4845f5c3cd6f2", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "raw"], [["GET", "k"], "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"]], "config": []}
{"kind": "restore", "name": "string long raw", "payload": "0040967878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787879797979797979797979797979797979797979797979797979797979797979797979797979797979797979797979797979791100aa5ffd6db88ca78a", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "raw"], [["GET", "k"], "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"]], "config": []}
{"kind": "dump", "name": "string long raw", "setup": [["SET", "k", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"]], "raw": true, "dump": "0040967878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787879797979797979797979797979797979797979797979797979797979797979797979797979797979797979797979797979791100aa5ffd6db88ca78a", "config": []}
{"kind": "restore", "name": "string bytes", "payload": "004100000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff110035442730e31f2803", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "raw"], [["GET", "k"], "\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000b\f\r\u000e\u000f\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~\u007f\u0080\u0081\u0082\u0083\u0084\u0085\u0086\u0087\u0088\u0089\u008a\u008b\u008c\u008d\u008e\u008f\u0090\u0091\u0092\u0093\u0094\u0095\u0096\u0097\u0098\u0099\u009a\u009b\u009c\u009d\u009e\u009f\u00a0\u00a1\u00a2\u00a3\u00a4\u00a5\u00a6\u00a7\u00a8\u00a9\u00aa\u00ab\u00ac\u00ad\u00ae\u00af\u00b0\u00b1\u00b2\u00b3\u00b4\u00b5\u00b6\u00b7\u00b8\u00b9\u00ba\u00bb\u00bc\u00bd\u00be\u00bf\u00c0\u00c1\u00c2\u00c3\u00c4\u00c5\u00c6\u00c7\u00c8\u00c9\u00ca\u00cb\u00cc\u00cd\u00ce\u00cf\u00d0\u00d1\u00d2\u00d3\u00d4\u00d5\u00d6\u00d7\u00d8\u00d9\u00da\u00db\u00dc\u00dd\u00de\u00df\u00e0\u00e1\u00e2\u00e3\u00e4\u00e5\u00e6\u00e7\u00e8\u00e9\u00ea\u00eb\u00ec\u00ed\u00ee\u00ef\u00f0\u00f1\u00f2\u00f3\u00f4\u00f5\u00f6\u00f7\u00f8\u00f9\u00fa\u00fb\u00fc\u00fd\u00fe\u00ff"]], "config": []}
{"kind": "dump", "name": "string bytes", "setup": [["SET", "k", "\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000b\f\r\u000e\u000f\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~\u007f\u0080\u0081\u0082\u0083\u0084\u0085\u0086\u0087\u0088\u0089\u008a\u008b\u008c\u008d\u008e\u008f\u0090\u0091\u0092\u0093\u0094\u0095\u0096\u0097\u0098\u0099\u009a\u009b\u009c\u009d\u009e\u009f\u00a0\u00a1\u00a2\u00a3\u00a4\u00a5\u00a6\u00a7\u00a8\u00a9\u00aa\u00ab\u00ac\u00ad\u00ae\u00af\u00b0\u00b1\u00b2\u00b3\u00b4\u00b5\u00b6\u00b7\u00b8\u00b9\u00ba\u00bb\u00bc\u00bd\u00be\u00bf\u00c0\u00c1\u00c2\u00c3\u00c4\u00c5\u00c6\u00c7\u00c8\u00c9\u00ca\u00cb\u00cc\u00cd\u00ce\u00cf\u00d0\u00d1\u00d2\u00d3\u00d4\u00d5\u00d6\u00d7\u00d8\u00d9\u00da\u00db\u00dc\u00dd\u00de\u00df\u00e0\u00e1\u00e2\u00e3\u00e4\u00e5\u00e6\u00e7\u00e8\u00e9\u00ea\u00eb\u00ec\u00ed\u00ee\u00ef\u00f0\u00f1\u00f2\u00f3\u00f4\u00f5\u00f6\u00f7\u00f8\u00f9\u00fa\u00fb\u00fc\u00fd\u00fe\u00ff"]], "raw": false, "dump": "004100000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff110035442730e31f2803", "config": []}
{"kind": "restore", "name": "list listpack", "payload": "120102323200000009008161020101dffb02c12c02f2701101048568656c6c6f06f1ffef03f30000800005f4000000800000000009ff1100f73bbd5b5ea15854", "checks": [[["TYPE", "k"], "list"], [["OBJECT", "ENCODING", "k"], "listpack"], [["LRANGE", "k", 0, -1], ["a", "1", "-5", "300", "70000", "hello", "-4097", "8388608", "2147483648"]]], "config": []}
{"kind": "dump", "name": "list listpack", "setup": [["RPUSH", "k", "a", "1", "-5", "300", "70000", "hello", "-4097", "8388608", "2147483648"]], "raw": false, "dump": "120102323200000009008161020101dffb02c12c02f2701101048568656c6c6f06f1ffef03f30000800005f4000000800000000009ff1100f73bbd5b5ea15854", "config": []}
{"kind": "restore", "name": "list quicklist", "payload": "120402c31f40700a700000000300a165302d7ae014000322a16531e019220032e016220122ff02c31f40700a700000000300a165332d7ae014000322a16534e019220035e016220122ff02c31f40700a700000000300a165362d7ae014000322a16537e019220038e016220122ff02c3122a0a2a0000000100a165392d7ae014000122ff1100567f128e396f2448", "checks": [[["TYPE", "k"], "list"], [["OBJECT", "ENCODING", "k"], "quicklist"], [["LRANGE", "k", 0, -1], ["e0-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "e1-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "e2-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "e3-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "e4-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "e5-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "e6-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "e7-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "e8-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "e9-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"]]], "config": [["list-max-listpack-size", "3"]]}
{"kind": "restore", "name": "list quicklist raw", "payload": "12040213130000000300826530038265310382653203ff0213130000000300826533038265340382653503ff0213130000000300826536038265370382653803ff020b0b000000010082653903ff110090bb290ab23be247", "checks": [[["TYPE", "k"], "list"], [["OBJECT", "ENCODING", "k"], "quicklist"], [["LRANGE", "k", 0, -1], ["e0", "e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8", "e9"]]], "config": [["list-max-listpack-size", "3"]]}
{"kind": "dump", "name": "list quicklist raw", "setup": [["RPUSH", "k", "e0", "e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8", "e9"]], "raw": true, "dump": "12040213130000000300826530038265310382653203ff0213130000000300826533038265340382653503ff0213130000000300826536038265370382653803ff020b0b000000010082653903ff110090bb290ab23be247", "config": [["list-max-listpack-size", "3"]]}
{"kind": "restore", "name": "set intset", "payload": "0b100200000004000000f9ff0100020003001100ac405dadcfbab838", "checks": [[["TYPE", "k"], "set"], [["OBJECT", "ENCODING", "k"], "intset"], [["SMEMBERS", "k"], ["-7", "1", "2", "3"]]], "config": []}
{"kind": "dump", "name": "set intset", "setup": [["SADD", "k", "3", "1", "2", "-7"]], "raw": false, "dump": "0b100200000004000000f9ff0100020003001100ac405dadcfbab838", "config": []}
{"kind": "restore", "name": "set intset int32", "payload": "0b100400000002000000010000009f8601001100fbdabad49b07c066", "checks": [[["TYPE", "k"], "set"], [["OBJECT", "ENCODING", "k"], "intset"], [["SMEMBERS", "k"], ["1", "99999"]]], "config": []}
{"kind": "dump", "name": "set intset int32", "setup": [["SADD", "k", "1", "99999"]], "raw": false, "dump": "0b100400000002000000010000009f8601001100fbdabad49b07c066", "config": []}
{"kind": "restore", "name": "set intset int64", "payload": "0b1808000000020000000100000000000000ffe30b54020000001100338149a047ac6b12", "checks": [[["TYPE", "k"], "set"], [["OBJECT", "ENCODING", "k"], "intset"], [["SMEMBERS", "k"], ["1", "9999999999"]]], "config": []}
{"kind": "dump", "name": "set intset int64", "setup": [["SADD", "k", "1", "9999999999"]], "raw": false, "dump": "0b1808000000020000000100000000000000ffe30b54020000001100338149a047ac6b12", "config": []}
{"kind": "restore", "name": "set listpack", "payload": "140f0f00000003008161028162020101ff1100d0de75a6c613a651", "checks": [[["TYPE", "k"], "set"], [["OBJECT", "ENCODING", "k"], "listpack"], [["SMEMBERS", "k"], ["1", "a", "b"]]], "config": []}
{"kind": "restore", "name": "set hashtable", "payload": "0206026d30026d31026d35026d34026d33026d3211004f1574fcd51b839b", "checks": [[["TYPE", "k"], "set"], [["OBJECT", "ENCODING", "k"], "hashtable"], [["SMEMBERS", "k"], ["m0", "m1", "m2", "m3", "m4", "m5"]]], "config": [["set-max-listpack-entries", "4"]]}
{"kind": "restore", "name": "set member ttl listpackex", "payload": "2200d8c32cbb03000019190000000400816202f400d8c32cbb030000098161020001ff1100b802f974d285ee81", "checks": [[["TYPE", "k"], "set"], [["OBJECT", "ENCODING", "k"], "listpackex"], [["SMEMBERS", "k"], ["a", "b"]], [["STTL", "k", "MEMBERS", 1, "a"], [-1]]], "config": []}
{"kind": "restore", "name": "set member ttl metadata", "payload": "2300d8c32cbb0300000700026d3600026d3000026d3101026d3500026d3400026d3300026d321100dc6a0ed5bb603f78", "checks": [[["TYPE", "k"], "set"], [["OBJECT", "ENCODING", "k"], "hashtable"], [["SMEMBERS", "k"], ["m0", "m1", "m2", "m3", "m4", "m5", "m6"]], [["STTL", "k", "MEMBERS", 1, "m6"], [-1]]], "config": [["set-max-listpack-entries", "4"]]}
{"kind": "restore", "name": "hash listpack", "payload": "1018180000000600816602817602816e020c01817802dffd02ff11003988a1f8392742a7", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "listpack"], [["HGETALL", "k"], [["f", "v"], ["n", "12"], ["x", "-3"]]]], "config": []}
{"kind": "dump", "name": "hash listpack", "setup": [["HSET", "k", "f", "v", "n", "12", "x", "-3"]], "raw": false, "dump": "1018180000000600816602817602816e020c01817802dffd02ff11003988a1f8392742a7", "config": []}
{"kind": "restore", "name": "hash hashtable", "payload": "0402016701770166c3094046017676e0390001767611001eeeed5e5199b6d3", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "hashtable"], [["HGETALL", "k"], [["f", "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"], ["g", "w"]]]], "config": []}
{"kind": "restore", "name": "hash listpackex", "payload": "1900d8c32cbb0300001d1d00000006008162020201f400d8c32cbb0300000981610201010001ff11007947bf6df8abc792", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "listpackex"], [["HGETALL", "k"], [["a", "1"], ["b", "2"]]], [["HTTL", "k", "FIELDS", 1, "b"], ["+"]]], "config": []}
{"kind": "restore", "name": "hash metadata", "payload": "1800d8c32cbb03000007000266330276330002663502763500026634027634010162c0020002663102763100026632027632000266300276301100e9af39070a7d1ab9", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "hashtable"], [["HGETALL", "k"], [["b", "2"], ["f0", "v0"], ["f1", "v1"], ["f2", "v2"], ["f3", "v3"], ["f4", "v4"], ["f5", "v5"]]], [["HTTL", "k", "FIELDS", 1, "b"], ["+"]]], "config": [["hash-max-listpack-entries", "4"]]}
{"kind": "restore", "name": "hash template listpack", "payload": "1d0016160000000400816102816202826464038363636304ff1515000000050000010201010184666f7572050301ff1100b2f3cda3980cdf85", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "template-listpack"], [["HGETALL", "k"], [["a", "2"], ["b", "1"], ["ccc", "3"], ["dd", "four"]]]], "config": []}
{"kind": "dump", "name": "hash template listpack", "setup": [["HIMPORT", "PREPARE", "fs", "b", "a", "ccc", "dd"], ["HIMPORT", "SET", "k", "fs", "1", "2", "3", "four"]], "raw": false, "dump": "1d0016160000000400816102816202826464038363636304ff1515000000050000010201010184666f7572050301ff1100b2f3cda3980cdf85", "config": []}
{"kind": "restore", "name": "hash template array", "payload": "1f000d0d0000000200816102816202ffc0024046767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676761100fa6e6bd8cbdafc64", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "template-array"], [["HGETALL", "k"], [["a", "2"], ["b", "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"]]]], "config": []}
{"kind": "dump", "name": "hash template array", "setup": [["HIMPORT", "PREPARE", "fs", "b", "a"], ["HIMPORT", "SET", "k", "fs", "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv", "2"]], "raw": true, "dump": "1f000d0d0000000200816102816202ffc0024046767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676767676761100fa6e6bd8cbdafc64", "config": []}
{"kind": "restore", "name": "zset listpack", "payload": "112d2d0000000a00816302842d696e66058165020001816102010181620283322e35048164028631652b33303007ff110086f82276a50ed10b", "checks": [[["TYPE", "k"], "zset"], [["OBJECT", "ENCODING", "k"], "listpack"], [["ZRANGE", "k", 0, -1, "WITHSCORES"], ["c", "-inf", "e", "0", "a", "1", "b", "2.5", "d", "1e+300"]]], "config": []}
{"kind": "dump", "name": "zset listpack", "setup": [["ZADD", "k", "1", "a", "2.5", "b", "-inf", "c", "1e300", "d", "-0", "e"]], "raw": false, "dump": "112d2d0000000a00816302842d696e66058165020001816102010181620283322e35048164028631652b33303007ff110086f82276a50ed10b", "config": []}
{"kind": "restore", "name": "zset btree", "payload": "0507026d360000000000000840026d350000000000000440026d340000000000000040026d33000000000000f83f026d32000000000000f03f026d31000000000000e03f026d300000000000000000110032282f1ad2f00610", "checks": [[["TYPE", "k"], "zset"], [["OBJECT", "ENCODING", "k"], "btree"], [["ZRANGE", "k", 0, -1, "WITHSCORES"], ["m0", "0", "m1", "0.5", "m2", "1", "m3", "1.5", "m4", "2", "m5", "2.5", "m6", "3"]]], "config": [["zset-max-listpack-entries", "4"]]}
{"kind": "dump", "name": "zset btree", "setup": [["ZADD", "k", "0.0", "m0", "0.5", "m1", "1.0", "m2", "1.5", "m3", "2.0", "m4", "2.5", "m5", "3.0", "m6"]], "raw": false, "dump": "0507026d360000000000000840026d350000000000000440026d340000000000000040026d33000000000000f83f026d32000000000000f03f026d31000000000000e03f026d300000000000000000110032282f1ad2f00610", "config": [["zset-max-listpack-entries", "4"]]}
{"kind": "restore", "name": "old list", "payload": "010301610262620363636306000000000000000000", "checks": [[["TYPE", "k"], "list"], [["OBJECT", "ENCODING", "k"], "listpack"], [["LRANGE", "k", 0, -1], ["a", "bb", "ccc"]]], "config": []}
{"kind": "restore", "name": "old set", "payload": "02020178017906000000000000000000", "checks": [[["TYPE", "k"], "set"], [["OBJECT", "ENCODING", "k"], "listpack"], [["SMEMBERS", "k"], ["x", "y"]]], "config": []}
{"kind": "restore", "name": "old zset text scores", "payload": "0303016103312e350162fe0163022d3206000000000000000000", "checks": [[["TYPE", "k"], "zset"], [["OBJECT", "ENCODING", "k"], "listpack"], [["ZRANGE", "k", 0, -1, "WITHSCORES"], ["c", "-2", "a", "1.5", "b", "inf"]]], "config": []}
{"kind": "restore", "name": "old hash", "payload": "0402016601760167017706000000000000000000", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "listpack"], [["HGETALL", "k"], [["f", "v"], ["g", "w"]]]], "config": []}
{"kind": "restore", "name": "zipmap hash", "payload": "091302046e616d65030076616c026e3202007632ff04000000000000000000", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "listpack"], [["HGETALL", "k"], [["n2", "v2"], ["name", "val"]]]], "config": []}
{"kind": "restore", "name": "ziplist list", "payload": "0a406c6c00000022000000060000016103f602c02c0104f090eefe05e000000000000100000a404678787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878ff06000000000000000000", "checks": [[["TYPE", "k"], "list"], [["OBJECT", "ENCODING", "k"], "quicklist"], [["LRANGE", "k", 0, -1], ["a", "5", "300", "-70000", "1099511627776", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"]]], "config": []}
{"kind": "restore", "name": "ziplist zset", "payload": "0c1e1e00000018000000060000016303fefd03016103f20201620303322e35ff06000000000000000000", "checks": [[["TYPE", "k"], "zset"], [["OBJECT", "ENCODING", "k"], "listpack"], [["ZRANGE", "k", 0, -1, "WITHSCORES"], ["c", "-3", "a", "1", "b", "2.5"]]], "config": []}
{"kind": "restore", "name": "ziplist hash", "payload": "0d161600000013000000040000016603017603016e03fdff06000000000000000000", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "listpack"], [["HGETALL", "k"], [["f", "v"], ["n", "12"]]]], "config": []}
{"kind": "restore", "name": "quicklist of ziplists", "payload": "0e0211110000000d0000000200000161030162ff10100000000c000000020000f4020163ff08000000000000000000", "checks": [[["TYPE", "k"], "list"], [["OBJECT", "ENCODING", "k"], "quicklist"], [["LRANGE", "k", 0, -1], ["a", "b", "3", "c"]]], "config": []}
{"kind": "restore", "name": "quicklist2 with a plain node", "payload": "1202020c0c00000002008161020701ff0105706c61696e0b000000000000000000", "checks": [[["TYPE", "k"], "list"], [["OBJECT", "ENCODING", "k"], "quicklist"], [["LRANGE", "k", 0, -1], ["a", "7", "plain"]]], "config": []}
{"kind": "restore", "name": "hash metadata pre-GA", "payload": "1602000161013181000003bb2cc3d800016201320c000000000000000000", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "listpackex"], [["HGETALL", "k"], [["a", "1"], ["b", "2"]]], [["HTTL", "k", "FIELDS", 2, "a", "c"], [-1, -2]]], "config": []}
{"kind": "restore", "name": "hash listpackex pre-GA", "payload": "171f1f0000000600816202813202f400d8c32cbb030000098161028131020001ff0c000000000000000000", "checks": [[["TYPE", "k"], "hash"], [["OBJECT", "ENCODING", "k"], "listpackex"], [["HGETALL", "k"], [["a", "1"], ["b", "2"]]], [["HTTL", "k", "FIELDS", 1, "a"], [-1]]], "config": []}
{"kind": "restore", "name": "intset in an RDB 9 payload", "payload": "0b0e0200000003000000ffff02001e0009000000000000000000", "checks": [[["TYPE", "k"], "set"], [["OBJECT", "ENCODING", "k"], "intset"], [["SMEMBERS", "k"], ["-1", "2", "30"]]], "config": []}
{"kind": "restore", "name": "lzf string", "payload": "00c3071e0061e01300006209000000000000000000", "checks": [[["TYPE", "k"], "string"], [["OBJECT", "ENCODING", "k"], "embstr"], [["GET", "k"], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaab"]], "config": []}
{"kind": "err", "name": "a version above 17", "payload": "000176120006b2d926f533c872", "error": "ERR DUMP payload version or checksum are wrong"}
{"kind": "err", "name": "a wrong checksum", "payload": "000176110006b2d926f533c873", "error": "ERR DUMP payload version or checksum are wrong"}
{"kind": "err", "name": "fewer than ten bytes", "payload": "00017611", "error": "ERR DUMP payload version or checksum are wrong"}
{"kind": "err", "name": "an unknown type", "payload": "08017609000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "a string longer than the payload", "payload": "0081fffffffffffffff709000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "an empty list", "payload": "010009000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "a duplicate set member", "payload": "02020178017809000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "a duplicate hash field", "payload": "0402016601310166013209000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "a NaN score", "payload": "0501016d000000000000f87f09000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "a listpack with a wrong size", "payload": "120102090a00000001008161ff09000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "a quicklist node of unknown kind", "payload": "1201030a0a0000000100816102ff09000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "an unsorted intset", "payload": "0b0c02000000020000000500010009000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "an LZF string that decodes short", "payload": "00c3071f0061e01300006209000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "a template ref form", "payload": "1e0c0c00000002000001817602ff09000000000000000000", "error": "ERR Bad data format"}
{"kind": "err", "name": "a module value", "payload": "070509000000000000000000", "error": "ERR Bad data format"}
GOLD

# The driver: a raw RESP client, so payload bytes and replies pass untouched; one line per failed check, then a count.
cat > "$WORK/drive.py" <<'PY'
import json, socket, sys
class R:
    def __init__(s, port): s.s = socket.create_connection(("127.0.0.1", port)); s.b = b""
    def _line(s):
        while b"\r\n" not in s.b: s.b += s.s.recv(1 << 20)
        l, _, s.b = s.b.partition(b"\r\n"); return l
    def _n(s, n):
        while len(s.b) < n + 2: s.b += s.s.recv(1 << 20)
        v = s.b[:n]; s.b = s.b[n + 2:]; return v
    def read(s):
        l = s._line(); t, r = l[:1], l[1:]
        if t == b"+": return r.decode("latin-1")
        if t == b"-": return {"err": r.decode("latin-1")}
        if t == b":": return int(r)
        if t == b"$": n = int(r); return None if n < 0 else s._n(n)
        if t == b"*": n = int(r); return None if n < 0 else [s.read() for _ in range(n)]
        raise ValueError(l)
    def cmd(s, *a):
        out = [b"*%d\r\n" % len(a)]
        for x in a:
            x = x if isinstance(x, bytes) else str(x).encode("latin-1")
            out.append(b"$%d\r\n%s\r\n" % (len(x), x))
        s.s.sendall(b"".join(out)); return s.read()
def plain(v):
    if isinstance(v, bytes): return v.decode("latin-1")
    if isinstance(v, list): return [plain(x) for x in v]
    return v
DEFAULTS = {"list-max-listpack-size": "-2", "set-max-listpack-entries": "128", "hash-max-listpack-entries": "512",
            "zset-max-listpack-entries": "128", "set-max-intset-entries": "512"}
c = R(int(sys.argv[1])); label = sys.argv[2]
total = bad = 0
def check(name, got, want):
    global total, bad
    total += 1
    if got != want:
        bad += 1
        print(("  FAIL [%s %s]: expected %r" % (label, name, want))[:400]); print(("        got      %r" % (got,))[:400])
for row in map(json.loads, open(sys.argv[3])):
    c.cmd("FLUSHALL")
    for n, v in row.get("config", []): c.cmd("CONFIG", "SET", n, v)
    if row["kind"] == "restore":
        check(row["name"] + ": RESTORE", plain(c.cmd("RESTORE", "k", 0, bytes.fromhex(row["payload"]))), "OK")
        for cmd, want in row["checks"]:
            r = plain(c.cmd(*cmd))
            if cmd[0] in ("HTTL", "STTL"): r = [x if x <= 0 else "+" for x in r]
            if cmd[0] == "SMEMBERS": r = sorted(r)
            if cmd[0] == "HGETALL": r = [list(x) for x in sorted(zip(r[0::2], r[1::2]))]
            check(row["name"] + ": " + " ".join(map(str, cmd)), r, want)
    elif row["kind"] == "dump":
        if row["raw"]: c.cmd("CONFIG", "SET", "rdbcompression", "no")
        for s in row["setup"]: c.cmd(*s)
        d = c.cmd("DUMP", "k")
        check(row["name"] + ": DUMP bytes", d.hex() if isinstance(d, bytes) else d, row["dump"])
        if row["raw"]: c.cmd("CONFIG", "SET", "rdbcompression", "yes")
    else:
        c.cmd("CONFIG", "SET", "sanitize-dump-payload", "yes")
        check(row["name"], plain(c.cmd("RESTORE", "k", 0, bytes.fromhex(row["payload"]))), {"err": row["error"]})
        check(row["name"] + ": nothing made", c.cmd("EXISTS", "k"), 0)
        c.cmd("CONFIG", "SET", "sanitize-dump-payload", "no")
    for n, v in row.get("config", []): c.cmd("CONFIG", "SET", n, DEFAULTS[n])

# This cache's own switches, each on keys spread over the shards.
keys = ["k%d" % i for i in range(8)]
c.cmd("FLUSHALL")
c.cmd("SET", "src", "v")
good = c.cmd("DUMP", "src")
broken = good[:-1] + bytes([good[-1] ^ 1])
check("a wrong checksum is refused", plain(c.cmd("RESTORE", "x", 0, broken)),
      {"err": "ERR DUMP payload version or checksum are wrong"})
check("SET-SKIP-CHECKSUM-VALIDATION 1", c.cmd("DEBUG", "SET-SKIP-CHECKSUM-VALIDATION", "1"), "OK")
check("then taken on every shard", [plain(c.cmd("RESTORE", k, 0, broken)) for k in keys], ["OK"] * len(keys))
c.cmd("DEBUG", "SET-SKIP-CHECKSUM-VALIDATION", "0")
check("and refused again after 0", [plain(c.cmd("RESTORE", k, 0, broken, "REPLACE")) for k in keys],
      [{"err": "ERR DUMP payload version or checksum are wrong"}] * len(keys))
# A checksum of zero means none was written, and RESTORE takes the payload unchecked.
check("a payload with no checksum is taken", plain(c.cmd("RESTORE", "y", 0, good[:-8] + b"\0" * 8)), "OK")
check("rdbchecksum cannot be changed at run time", "err" in plain(c.cmd("CONFIG", "SET", "rdbchecksum", "no")), True)
c.cmd("SET", "long", "ab" * 100)
zipped = c.cmd("DUMP", "long")
c.cmd("CONFIG", "SET", "rdbcompression", "no")
plainp = c.cmd("DUMP", "long")
c.cmd("CONFIG", "SET", "rdbcompression", "yes")
check("rdbcompression: compressed, then not", (len(zipped) < 100, len(plainp) > 200), (True, True))
check("both read back", [plain(c.cmd("RESTORE", "l%d" % i, 0, p)) for i, p in enumerate((zipped, plainp))],
      ["OK", "OK"])
check("to the same value", [plain(c.cmd("GET", "l0")), plain(c.cmd("GET", "l1"))], ["ab" * 100] * 2)
# A deadline given with RESTORE, relative and absolute, on a Redis payload.
c.cmd("RESTORE", "t1", 5000, good)
c.cmd("RESTORE", "t2", 4102444800000, good, "ABSTTL")
check("RESTORE's TTL", (0 < c.cmd("PTTL", "t1") <= 5000, c.cmd("PEXPIRETIME", "t2")), (True, 4102444800000))
# The types this cache keeps its own payload for still make the trip.
c.cmd("XADD", "st", "1-1", "a", "1"); c.cmd("XADD", "st", "2-1", "b", "2")
c.cmd("XGROUP", "CREATE", "st", "g", "0")
check("a stream round-trips", plain(c.cmd("RESTORE", "st2", 0, c.cmd("DUMP", "st"))), "OK")
check("with its entries and group", [plain(c.cmd("XRANGE", "st2", "-", "+")), plain(c.cmd("XINFO", "GROUPS", "st2"))[0][1]],
      [plain(c.cmd("XRANGE", "st", "-", "+")), "g"])
if plain(c.cmd("JSON.SET", "j", "$", '{"a":[1,2,{"b":null}]}')) == "OK":
    check("a JSON value round-trips", plain(c.cmd("RESTORE", "j2", 0, c.cmd("DUMP", "j"))), "OK")
    check("as the same document", plain(c.cmd("JSON.GET", "j2")), '{"a":[1,2,{"b":null}]}')
# A value that once went across from Redis and back is the same value.
c.cmd("RPUSH", "lst", "a", "1", "bb")
check("our DUMP of a list is Redis's form", c.cmd("DUMP", "lst")[0], 18)
# A quicklist cut under a small fill stays one after the fill grows, and so does its copy, as Redis's does.
c.cmd("CONFIG", "SET", "list-max-listpack-size", "5")
c.cmd("RPUSH", "ql", *[str(i) for i in range(12)])
c.cmd("CONFIG", "SET", "list-max-listpack-size", "-2")
c.cmd("RESTORE", "ql2", 0, c.cmd("DUMP", "ql"))
check("a quicklist cut small restores as a quicklist", [plain(c.cmd("OBJECT", "ENCODING", k)) for k in ("ql", "ql2")],
      ["quicklist", "quicklist"])
print("RESULT %d %d" % (total, bad))
PY

run_driver() {
    local out t b
    out=$(python3 "$WORK/drive.py" "$1" "$2" "$WORK/gold.jsonl" 2>&1)
    echo "$out" | grep -v '^RESULT'
    t=$(echo "$out" | awk '/^RESULT/{print $2}'); b=$(echo "$out" | awk '/^RESULT/{print $3}')
    if [ -z "$t" ]; then TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$2]: the driver did not finish"; return; fi
    TOTAL=$((TOTAL+t)); FAIL=$((FAIL+b)); PASS=$((PASS+t-b))
}

echo "--- 1. one shard ---"
"$BIN" create cache r8dump -p "$P" --resp -s >/dev/null 2>&1
up "$P" || { echo "  FAIL: cache did not come up"; exit 1; }
run_driver "$P" single

echo "--- 2. --shards 4 ---"
"$BIN" create cache r8dumps -p "$PS" --resp --shards 4 -s >/dev/null 2>&1
sharded_up "$PS" || { echo "  FAIL: sharded cache did not come up"; exit 1; }
run_driver "$PS" shards

echo ""
echo "Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
