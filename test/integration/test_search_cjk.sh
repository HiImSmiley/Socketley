#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: Chinese, Japanese and Thai cut by the dictionaries an index names (x-socketley-segmentation), the
# readings of a MeCab dictionary, the Elasticsearch kuromoji tokenizer, and a name that is a path refused.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * Han still cut in pairs once a jieba dictionary is named (京大 found inside 北京大学)
#   * a dictionary's word not found whole, or not highlighted whole
#   * a MeCab word's reading not indexed beside it (a kana query finding nothing)
#   * a Thai list not cutting a run that has no spaces
#   * the setting taking a path, so an API key could have the runtime read any file
#   * an ES index whose analysis names kuromoji_tokenizer not given that dictionary
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_cjk
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1990))
trap daemon_stop EXIT

echo "=== Integration: dictionary segmentation of CJK and Thai ==="
daemon_start "$BIN"
D="$T/data"
mkdir -p "$D/dictionaries"
printf '北京 3000 ns\n大学 2000 n\n北京大学 2500 nt\n生 500 n\n活 300 n\n生活 1200 vn\n' > "$D/dictionaries/jieba.txt"
printf '東京,1293,1293,3003,名詞,固有名詞,地域,一般,*,*,東京,トウキョウ,トーキョー\n大学,1285,1285,4000,名詞,一般,*,*,*,*,大学,ダイガク,ダイガク\n東京都,1293,1293,2500,名詞,固有名詞,地域,一般,*,*,東京都,トウキョウト,トーキョート\n' > "$D/dictionaries/kuromoji"
printf 'สวัสดี\nครับ\nภาษา\nไทย\n' > "$D/dictionaries/thai.txt"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$D" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"

q() { api "$P" POST "/indexes/$1/search" --data "{\"q\":\"$2\"}" | jq_py 'print(sorted(str(h["id"]) for h in d.get("hits",[])))'; }
t=$(api "$P" POST /indexes/zh/documents --data '[{"id":1,"t":"北京大学生活"},{"id":2,"t":"京大"}]' | task_of); wait_task "$P" "$t" >/dev/null
same "without a dictionary Han is cut in pairs" "$(q zh 京大)" "['1', '2']"
t=$(api "$P" PATCH /indexes/zh/settings --data '{"x-socketley-segmentation":"jieba.txt"}' | task_of)
same "naming a dictionary is a task that succeeds" "$(wait_task "$P" "$t")" "succeeded"
same "with jieba 京大 is no word of 北京大学生活" "$(q zh 京大)" "['2']"
same "a dictionary word is found" "$(q zh 生活)" "['1']"
same "and highlighted whole" "$(api "$P" POST /indexes/zh/search --data '{"q":"北京大学","attributesToHighlight":["t"]}' | jq_py 'print(d["hits"][0]["_formatted"]["t"])')" "<em>北京大学</em>生活"
same "the setting is shown as given" "$(api "$P" GET /indexes/zh/settings | jq_py 'print(d.get("x-socketley-segmentation"))')" "jieba.txt"
same "a path is refused" "$(api "$P" PATCH /indexes/zh/settings --data '{"x-socketley-segmentation":"../keys"}' | jq_py 'print(d.get("code"))')" "bad_request"

t=$(api "$P" POST /indexes/ja/documents --data '[{"id":1,"t":"東京都の大学"}]' | task_of); wait_task "$P" "$t" >/dev/null
t=$(api "$P" PATCH /indexes/ja/settings --data '{"x-socketley-segmentation":"kuromoji"}' | task_of); wait_task "$P" "$t" >/dev/null
same "a MeCab word" "$(q ja 東京都)" "['1']"
same "found by its reading in hiragana" "$(q ja だいがく)" "['1']"
same "a compound word's reading" "$(q ja とうきょうと)" "['1']"

t=$(api "$P" POST /indexes/th/documents --data '[{"id":1,"t":"สวัสดีครับภาษาไทย"}]' | task_of); wait_task "$P" "$t" >/dev/null
same "a Thai run without a list is one word" "$(q th ไทย)" "[]"
t=$(api "$P" PATCH /indexes/th/settings --data '{"x-socketley-segmentation":"thai.txt"}' | task_of); wait_task "$P" "$t" >/dev/null
same "with the list its words are found" "$(q th ไทย)" "['1']"

es() { curl -s -X "$1" -H "Authorization: Bearer $SKEY" -H 'Content-Type: application/json' "http://127.0.0.1:$P$2" "${@:3}"; }
es PUT /esja --data '{"settings":{"analysis":{"analyzer":{"ja":{"type":"custom","tokenizer":"kuromoji_tokenizer"}}}},"mappings":{"properties":{"t":{"type":"text","analyzer":"ja"}}}}' >/dev/null
es PUT '/esja/_doc/1?refresh=true' --data '{"t":"東京都の大学"}' >/dev/null
same "an ES kuromoji_tokenizer index reads the kuromoji dictionary" "$(es POST /esja/_search --data '{"query":{"match":{"t":"だいがく"}}}' | jq_py 'print(d["hits"]["total"]["value"])')" "1"
same "nori and smartcn are taken as analyzers" "$(es PUT /esko --data '{"settings":{"analysis":{"analyzer":{"k":{"type":"nori"}}}}}' | jq_py 'print(d.get("acknowledged"))')" "True"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 14 ] || exit 1
