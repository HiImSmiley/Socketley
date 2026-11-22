#!/usr/bin/env bash
# Chinese, Japanese and Thai cut by dictionaries rather than in pairs of characters.  socketley ships none: take
# jieba's dict.txt (MIT), MeCab's IPADIC CSVs (a BSD-style licence) and a Thai word list, and put them in the
# runtime's dictionaries directory.
#
#   bash cjk-dictionaries.sh /path/to/jieba/dict.txt /path/to/mecab-ipadic /path/to/thai-words.txt
set -euo pipefail

D=/var/lib/socketley/search/find
mkdir -p $D/dictionaries
cp "$1" $D/dictionaries/jieba
# IPADIC's CSVs are EUC-JP; the dictionary is read as UTF-8, its files one after another.
for f in "$2"/*.csv; do iconv -f EUC-JP -t UTF-8 "$f"; done > $D/dictionaries/ipadic
cp "$3" $D/dictionaries/thai

MASTER=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
printf 'admin %s admin\n' "$MASTER" > /etc/socketley/find.keys
socketley create search find -p 7700 --dir $D --keys /etc/socketley/find.keys -s

api() { curl -s -H "Authorization: Bearer $MASTER" -H 'Content-Type: application/json' "$@"; }
api -X PATCH localhost:7700/indexes/zh/settings -d '{"x-socketley-segmentation":"jieba"}'
api -X PATCH localhost:7700/indexes/ja/settings -d '{"x-socketley-segmentation":"ipadic"}'
api -X PATCH localhost:7700/indexes/th/settings -d '{"x-socketley-segmentation":"thai"}'
api -X POST localhost:7700/indexes/ja/documents -d '[{"id":1,"title":"東京都の大学"}]'
sleep 1
# Found by the word, and by its reading in kana.
api 'localhost:7700/indexes/ja/search?q=とうきょう'
echo
