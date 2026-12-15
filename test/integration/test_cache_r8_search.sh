#!/usr/bin/env bash
# Integration test: FT.* as Redis 8.12's search module answers it, on one shard and on four, and after a restart.
#
# ─── WHAT THIS EXISTS TO CATCH ─────────────────────────────────────────────
#
#   * a query, an aggregate or an error text that differs from Redis 8's answer to the same command
#   * a JSON value given in the wrong form for its dialect (the first match below 3, every match as an array from 3)
#   * an expression that reads a field neither loaded nor sortable, or a row without the field, answered instead of refused
#   * aliases, synonyms, dictionaries, suggestions or the indexes themselves lost over a restart
#   * an alias left behind, or read after its index is gone, when FT.DROPINDEX drops that index
#   * any of it answered differently once the documents are spread over four shards
#
#   Every expected answer below is what a Redis 8.12.2 server gave for the same command on the same data.
set -uo pipefail
set -f

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
. "$(dirname "$0")/lib_ports.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"

echo "=== Integration: FT.* as Redis 8 answers it ==="
command -v redis-cli >/dev/null 2>&1 || { echo "  SKIP: redis-cli required"; exit 0; }

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); [ -n "${1:-}" ] && echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"
        local l; for l in "${@:3}"; do echo "        $l"; done; }
eq()  { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected '$3'" "got      '$2'"; fi; }

P=$((SL_PORT_BASE+80))
PS=$((SL_PORT_BASE+85))
WORK=$(mktemp -d)
daemon_isolate cacher8search
trap 'daemon_stop 2>/dev/null || true; rm -rf "$WORK"' EXIT
daemon_start "$BIN"

wait_up() { local i; for i in $(seq 1 100); do redis-cli -p "$1" PING 2>/dev/null | grep -q PONG && return 0; sleep 0.2; done; return 1; }

"$BIN" create cache rs_c -p "$P" --persistent "$WORK/one.rdb" -s >/dev/null 2>&1
"$BIN" create cache rs_s -p "$PS" --shards 4 --persistent "$WORK/four.rdb" -s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes up" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes up" "nothing answered PING on $PS"

CUR=$P
R() { redis-cli -p "$CUR" "$@" 2>&1 | paste -sd"|"; }
S() { redis-cli -p "$CUR" "$@" 2>&1 | sort | paste -sd"|"; }

# The reference's answers, asked again of whichever cache CUR names.
golden() {
    eq 'FT.CREATE idx ON HASH PREFIX 1 h: SCHEMA title TEXT WEIGHT 2 SORTABLE body TEXT price NUMERIC SORTABLE tags TAG loc GEO' "$(R FT.CREATE idx ON HASH PREFIX 1 h: SCHEMA title TEXT WEIGHT 2 SORTABLE body TEXT price NUMERIC SORTABLE tags TAG loc GEO)" 'OK'
    eq 'HSET h:1 title "Red apple pie" body "baked with cinnamon" price 5 tags fruit,dessert loc "13.40,52.52"' "$(R HSET h:1 title "Red apple pie" body "baked with cinnamon" price 5 tags fruit,dessert loc "13.40,52.52")" '5'
    eq 'HSET h:2 title "Green apple" body "sour and crisp" price 2 tags fruit loc "13.41,52.51"' "$(R HSET h:2 title "Green apple" body "sour and crisp" price 2 tags fruit loc "13.41,52.51")" '5'
    eq 'HSET h:3 title "Blue sky" body "no apple here" price 9 tags weather loc "2.35,48.85"' "$(R HSET h:3 title "Blue sky" body "no apple here" price 9 tags weather loc "2.35,48.85")" '5'
    eq 'HSET h:4 title "Cherry pie" price 7 tags dessert' "$(R HSET h:4 title "Cherry pie" price 7 tags dessert)" '3'
    eq 'HSET other:1 title "apple elsewhere"' "$(R HSET other:1 title "apple elsewhere")" '1'
    eq 'FT.SEARCH idx apple SORTBY price ASC NOCONTENT' "$(R FT.SEARCH idx apple SORTBY price ASC NOCONTENT)" '3|h:2|h:1|h:3'
    eq 'FT.SEARCH idx "@price:[3 8]" SORTBY price DESC RETURN 1 price' "$(R FT.SEARCH idx "@price:[3 8]" SORTBY price DESC RETURN 1 price)" '2|h:4|price|7|h:1|price|5'
    eq 'FT.SEARCH idx "@tags:{dessert}" SORTBY price ASC RETURN 2 title tags' "$(R FT.SEARCH idx "@tags:{dessert}" SORTBY price ASC RETURN 2 title tags)" '2|h:1|title|Red apple pie|tags|fruit,dessert|h:4|title|Cherry pie|tags|dessert'
    eq 'FT.SEARCH idx "%appel%" SORTBY price ASC NOCONTENT' "$(R FT.SEARCH idx "%appel%" SORTBY price ASC NOCONTENT)" '3|h:2|h:1|h:3'
    eq 'FT.SEARCH idx "appl*" SORTBY price ASC LIMIT 0 2 NOCONTENT' "$(R FT.SEARCH idx "appl*" SORTBY price ASC LIMIT 0 2 NOCONTENT)" '3|h:2|h:1'
    eq 'FT.SEARCH idx "@loc:[13.4 52.5 10 km]" SORTBY price ASC NOCONTENT' "$(R FT.SEARCH idx "@loc:[13.4 52.5 10 km]" SORTBY price ASC NOCONTENT)" '2|h:2|h:1'
    eq 'FT.SEARCH idx "apple -pie" SORTBY price ASC NOCONTENT' "$(R FT.SEARCH idx "apple -pie" SORTBY price ASC NOCONTENT)" '2|h:2|h:3'
    eq 'FT.SEARCH idx "@title:(apple|cherry) @price:[-inf (7]" SORTBY price ASC NOCONTENT' "$(R FT.SEARCH idx "@title:(apple|cherry) @price:[-inf (7]" SORTBY price ASC NOCONTENT)" '2|h:2|h:1'
    eq 'FT.SEARCH idx pie HIGHLIGHT FIELDS 1 title TAGS "<b>" "</b>" RETURN 1 title SORTBY price ASC' "$(R FT.SEARCH idx pie HIGHLIGHT FIELDS 1 title TAGS "<b>" "</b>" RETURN 1 title SORTBY price ASC)" '2|h:1|title|Red apple <b>pie</b>|h:4|title|Cherry <b>pie</b>'
    eq 'FT.SEARCH idx pie SUMMARIZE FIELDS 1 title FRAGS 1 LEN 2 RETURN 1 title SORTBY price ASC' "$(R FT.SEARCH idx pie SUMMARIZE FIELDS 1 title FRAGS 1 LEN 2 RETURN 1 title SORTBY price ASC)" '2|h:1|title|pie... |h:4|title|pie... '
    eq 'FT.SEARCH idx "sky" WITHSCORES SCORER TFIDF NOCONTENT' "$(R FT.SEARCH idx "sky" WITHSCORES SCORER TFIDF NOCONTENT)" '1|h:3|2'
    eq 'FT.SEARCH idx "@title:apple" DIALECT 4 NOCONTENT SORTBY price ASC' "$(R FT.SEARCH idx "@title:apple" DIALECT 4 NOCONTENT SORTBY price ASC)" '2|h:2|h:1'
    eq 'FT.SEARCH idx '"'"'$w'"'"' PARAMS 2 w cherry DIALECT 2 NOCONTENT' "$(R FT.SEARCH idx '$w' PARAMS 2 w cherry DIALECT 2 NOCONTENT)" '1|h:4'
    eq 'FT.SEARCH idx * SORTBY price DESC LIMIT 1 2 RETURN 1 title WITHSORTKEYS' "$(R FT.SEARCH idx * SORTBY price DESC LIMIT 1 2 RETURN 1 title WITHSORTKEYS)" '4|h:4|#7|title|Cherry pie|h:1|#5|title|Red apple pie'
    eq 'FT.EXPLAIN idx "apple pie|@price:[1 2]"' "$(R FT.EXPLAIN idx "apple pie|@price:[1 2]")" 'UNION {|  INTERSECT {|    UNION {|      apple|      +appl(expanded)|      appl(expanded)|    }|    UNION {|      pie|      +pie(expanded)|    }|  }|  NUMERIC {1.000000 <= @price <= 2.000000}|}|'
    eq 'FT.EXPLAIN idx "@tags:{fruit|dessert} -sky" DIALECT 2' "$(R FT.EXPLAIN idx "@tags:{fruit|dessert} -sky" DIALECT 2)" 'INTERSECT {|  TAG:@tags {|    fruit|    dessert|  }|  NOT{|    UNION {|      sky|      +sky(expanded)|    }|  }|}|'
    eq 'FT.SEARCH idx "@nosuch:x" DIALECT 2' "$(R FT.SEARCH idx "@nosuch:x" DIALECT 2)" 'SEARCH_SYNTAX Unknown field at offset 0 near nosuch|'
    eq 'FT.SEARCH idx * DIALECT 5' "$(R FT.SEARCH idx * DIALECT 5)" 'SEARCH_PARSE_ARGS DIALECT requires a non negative integer >=1 and <= 4|'
    eq 'FT.SEARCH idx "@title:{x" DIALECT 2' "$(R FT.SEARCH idx "@title:{x" DIALECT 2)" 'SEARCH_SYNTAX Syntax error at offset 8 near x|'
    eq 'FT.SEARCH nosuch *' "$(R FT.SEARCH nosuch *)" 'SEARCH_INDEX_NOT_FOUND Index not found: nosuch|'
    eq 'FT.SEARCH idx * RETURN 2 title AS' "$(R FT.SEARCH idx * RETURN 2 title AS)" 'SEARCH_PARSE_ARGS RETURN path AS name - must be accompanied with NAME|'
    eq 'FT.AGGREGATE idx * GROUPBY 1 @tags REDUCE COUNT 0 AS n SORTBY 2 @tags ASC' "$(R FT.AGGREGATE idx * GROUPBY 1 @tags REDUCE COUNT 0 AS n SORTBY 2 @tags ASC)" '4|tags|dessert|n|1|tags|fruit|n|1|tags|fruit,dessert|n|1|tags|weather|n|1'
    eq 'FT.AGGREGATE idx * GROUPBY 0 REDUCE SUM 1 @price AS s REDUCE AVG 1 @price AS a REDUCE MIN 1 @price AS lo REDUCE MAX 1 @price AS hi REDUCE COUNT_DISTINCT 1 @tags AS d' "$(R FT.AGGREGATE idx * GROUPBY 0 REDUCE SUM 1 @price AS s REDUCE AVG 1 @price AS a REDUCE MIN 1 @price AS lo REDUCE MAX 1 @price AS hi REDUCE COUNT_DISTINCT 1 @tags AS d)" '1|s|23|a|5.75|lo|2|hi|9|d|4'
    eq 'FT.AGGREGATE idx * GROUPBY 0 REDUCE FIRST_VALUE 4 @title BY @price DESC AS top' "$(R FT.AGGREGATE idx * GROUPBY 0 REDUCE FIRST_VALUE 4 @title BY @price DESC AS top)" '1|top|blue sky'
    eq 'FT.AGGREGATE idx * LOAD 1 @title APPLY "upper(@title)" AS u SORTBY 2 @price DESC' "$(R FT.AGGREGATE idx * LOAD 1 @title APPLY "upper(@title)" AS u SORTBY 2 @price DESC)" '4|title|Blue sky|u|BLUE SKY|price|9|title|Cherry pie|u|CHERRY PIE|price|7|title|Red apple pie|u|RED APPLE PIE|price|5|title|Green apple|u|GREEN APPLE|price|2'
    eq 'FT.AGGREGATE idx * APPLY "@price*2" AS d SORTBY 2 @d DESC LIMIT 0 2' "$(R FT.AGGREGATE idx * APPLY "@price*2" AS d SORTBY 2 @d DESC LIMIT 0 2)" '4|price|9|d|18|price|7|d|14'
    eq 'FT.AGGREGATE idx * APPLY "upper(@body)" AS u' "$(R FT.AGGREGATE idx * APPLY "upper(@body)" AS u)" 'SEARCH_PROP_NOT_FOUND Property not loaded nor in pipeline: `body`|'
    eq 'FT.AGGREGATE idx * LOAD 1 @body APPLY "upper(@body)" AS u' "$(R FT.AGGREGATE idx * LOAD 1 @body APPLY "upper(@body)" AS u)" 'SEARCH_VALUE_NOT_FOUND Could not find the value for a parameter name, consider using EXISTS if applicable for body|'
    eq 'FT.AGGREGATE idx * LOAD 1 @body FILTER "exists(@body)" APPLY "strlen(@body)" AS n SORTBY 2 @n ASC' "$(R FT.AGGREGATE idx * LOAD 1 @body FILTER "exists(@body)" APPLY "strlen(@body)" AS n SORTBY 2 @n ASC)" '3|body|no apple here|n|13|body|sour and crisp|n|14|body|baked with cinnamon|n|19'
    eq 'FT.AGGREGATE idx * LOAD 1 @body FILTER "contains(@body, \"apple\")" SORTBY 2 @price ASC' "$(R FT.AGGREGATE idx * LOAD 1 @body FILTER "contains(@body, \"apple\")" SORTBY 2 @price ASC)" 'SEARCH_VALUE_NOT_FOUND Could not find the value for a parameter name, consider using EXISTS if applicable for body|'
    eq 'FT.AGGREGATE idx * GROUPBY 1 @nosuchfield REDUCE COUNT 0 AS n' "$(R FT.AGGREGATE idx * GROUPBY 1 @nosuchfield REDUCE COUNT 0 AS n)" 'SEARCH_PROP_NOT_FOUND No such property `nosuchfield`|'
    eq 'FT.AGGREGATE idx * SORTBY 2 @price ASC MAX 2 LOAD 1 @title' "$(R FT.AGGREGATE idx * SORTBY 2 @price ASC MAX 2 LOAD 1 @title)" '4|price|2|title|Green apple|price|5|title|Red apple pie'
    eq 'FT.AGGREGATE idx * LOAD 2 @__key @price SORTBY 2 @__key ASC' "$(R FT.AGGREGATE idx * LOAD 2 @__key @price SORTBY 2 @__key ASC)" '4|__key|h:1|price|5|__key|h:2|price|2|__key|h:3|price|9|__key|h:4|price|7'
    eq 'FT.CREATE jx ON JSON PREFIX 1 j: SCHEMA $.name AS name TEXT SORTABLE $.age AS age NUMERIC SORTABLE $.tags[*] AS tags TAG $.n2 AS n2 NUMERIC' "$(R FT.CREATE jx ON JSON PREFIX 1 j: SCHEMA $.name AS name TEXT SORTABLE $.age AS age NUMERIC SORTABLE $.tags[*] AS tags TAG $.n2 AS n2 NUMERIC)" 'OK'
    eq 'JSON.SET j:1 $ '"'"'{"name":"Anna","age":31.5,"tags":["admin","dev"],"n2":7,"e":[],"z":null}'"'"'' "$(R JSON.SET j:1 $ '{"name":"Anna","age":31.5,"tags":["admin","dev"],"n2":7,"e":[],"z":null}')" 'OK'
    eq 'JSON.SET j:2 $ '"'"'{"name":"bob","age":45,"tags":[],"n2":8}'"'"'' "$(R JSON.SET j:2 $ '{"name":"bob","age":45,"tags":[],"n2":8}')" 'OK'
    eq 'FT.SEARCH jx * SORTBY age ASC' "$(R FT.SEARCH jx * SORTBY age ASC)" '2|j:1|age|31.5|$|{"name":"Anna","age":31.5,"tags":["admin","dev"],"n2":7,"e":[],"z":null}|j:2|age|45|$|{"name":"bob","age":45,"tags":[],"n2":8}'
    eq 'FT.SEARCH jx * SORTBY age ASC DIALECT 3' "$(R FT.SEARCH jx * SORTBY age ASC DIALECT 3)" '2|j:1|age|31.5|$|[{"name":"Anna","age":31.5,"tags":["admin","dev"],"n2":7,"e":[],"z":null}]|j:2|age|45|$|[{"name":"bob","age":45,"tags":[],"n2":8}]'
    eq 'FT.SEARCH jx * SORTBY n2 DESC DIALECT 3 RETURN 4 name n2 tags $.e' "$(R FT.SEARCH jx * SORTBY n2 DESC DIALECT 3 RETURN 4 name n2 tags $.e)" '2|j:2|n2|[8]|name|bob|j:1|n2|[7]|name|Anna|tags|["admin","dev"]'
    eq 'FT.SEARCH jx * SORTBY age ASC DIALECT 2 RETURN 3 tags $.z $.e' "$(R FT.SEARCH jx * SORTBY age ASC DIALECT 2 RETURN 3 tags $.z $.e)" '2|j:1|tags|admin|$.z||$.e|[]|j:2|'
    eq 'FT.SEARCH jx "@tags:{dev}" NOCONTENT' "$(R FT.SEARCH jx "@tags:{dev}" NOCONTENT)" '1|j:1'
    eq 'FT.AGGREGATE jx * LOAD 2 @tags @n2 SORTBY 2 @age ASC' "$(R FT.AGGREGATE jx * LOAD 2 @tags @n2 SORTBY 2 @age ASC)" '2|tags|admin|n2|7|age|31.5|n2|8|age|45'
    eq 'FT.AGGREGATE jx * LOAD 2 @tags @n2 SORTBY 2 @age ASC DIALECT 3' "$(R FT.AGGREGATE jx * LOAD 2 @tags @n2 SORTBY 2 @age ASC DIALECT 3)" '2|tags|["admin","dev"]|n2|[7]|age|31.5|n2|[8]|age|45'
    eq 'FT.AGGREGATE jx * GROUPBY 1 @name REDUCE COUNT 0 AS c SORTBY 2 @name ASC' "$(R FT.AGGREGATE jx * GROUPBY 1 @name REDUCE COUNT 0 AS c SORTBY 2 @name ASC)" '2|name|Anna|c|1|name|bob|c|1'
    eq 'FT.AGGREGATE jx * LOAD 1 @tags APPLY "upper(@tags)" AS u' "$(R FT.AGGREGATE jx * LOAD 1 @tags APPLY "upper(@tags)" AS u)" 'SEARCH_VALUE_NOT_FOUND Could not find the value for a parameter name, consider using EXISTS if applicable for tags|'
    eq 'FT.CREATE bad ON JSON SCHEMA '"'"'$.['"'"' AS x TEXT' "$(R FT.CREATE bad ON JSON SCHEMA '$.[' AS x TEXT)" 'SEARCH_PATH_BAD Invalid JSONPath '"'"'$.['"'"' in attribute '"'"'x'"'"' in index '"'"'bad'"'"'|'
    eq 'FT.ALIASADD al idx' "$(R FT.ALIASADD al idx)" 'OK'
    eq 'FT.ALIASADD al jx' "$(R FT.ALIASADD al jx)" 'SEARCH_INDEX_EXISTS Alias already exists|'
    eq 'FT.SEARCH al cherry NOCONTENT' "$(R FT.SEARCH al cherry NOCONTENT)" '1|h:4'
    eq 'FT.ALIASUPDATE al jx' "$(R FT.ALIASUPDATE al jx)" 'OK'
    eq 'FT.SEARCH al anna NOCONTENT' "$(R FT.SEARCH al anna NOCONTENT)" '1|j:1'
    eq 'FT.ALIASDEL nosuchalias' "$(R FT.ALIASDEL nosuchalias)" 'Alias does not exist|'
    eq 'FT.CREATE tmp ON HASH PREFIX 1 tmp: SCHEMA a TEXT' "$(R FT.CREATE tmp ON HASH PREFIX 1 tmp: SCHEMA a TEXT)" 'OK'
    eq 'FT.ALIASADD tal tmp' "$(R FT.ALIASADD tal tmp)" 'OK'
    eq 'FT.DROPINDEX tmp' "$(R FT.DROPINDEX tmp)" 'OK'
    eq 'FT.SEARCH tal *' "$(R FT.SEARCH tal *)" 'SEARCH_INDEX_NOT_FOUND Index not found: tal|'
    eq 'FT.ALIASDEL tal' "$(R FT.ALIASDEL tal)" 'Alias does not exist|'
    eq 'FT.SYNUPDATE idx g1 apple pomme' "$(R FT.SYNUPDATE idx g1 apple pomme)" 'OK'
    eq 'FT.SEARCH idx pomme SORTBY price ASC NOCONTENT' "$(R FT.SEARCH idx pomme SORTBY price ASC NOCONTENT)" '3|h:2|h:1|h:3'
    eq 'FT.SYNDUMP idx' "$(S FT.SYNDUMP idx)" 'apple|g1|g1|pomme'
    eq 'FT.DICTADD dd foo bar baz' "$(R FT.DICTADD dd foo bar baz)" '3'
    eq 'FT.DICTADD dd foo' "$(R FT.DICTADD dd foo)" '0'
    eq 'FT.DICTDEL dd baz nope' "$(R FT.DICTDEL dd baz nope)" '1'
    eq 'FT.DICTDUMP dd' "$(R FT.DICTDUMP dd)" 'bar|foo'
    eq 'FT.SPELLCHECK idx "appel chery"' "$(R FT.SPELLCHECK idx "appel chery")" 'TERM|appel|1.5|apple|TERM|chery|0.5|cherry'
    eq 'FT.SPELLCHECK idx "appel" TERMS INCLUDE dd DISTANCE 2' "$(R FT.SPELLCHECK idx "appel" TERMS INCLUDE dd DISTANCE 2)" 'TERM|appel|1.5|+appl|1.5|apple'
    eq 'FT.SPELLCHECK idx "appel" DISTANCE 5' "$(R FT.SPELLCHECK idx "appel" DISTANCE 5)" 'bad distance given, distance must be a natural number between 1 to 4|'
    eq 'FT.SUGADD ac "hello world" 1' "$(R FT.SUGADD ac "hello world" 1)" '1'
    eq 'FT.SUGADD ac "help me" 2 PAYLOAD p1' "$(R FT.SUGADD ac "help me" 2 PAYLOAD p1)" '2'
    eq 'FT.SUGADD ac "hello world" 3 INCR' "$(R FT.SUGADD ac "hello world" 3 INCR)" '2'
    eq 'FT.SUGGET ac hel' "$(R FT.SUGGET ac hel)" 'hello world|help me'
    eq 'FT.SUGGET ac hel WITHSCORES WITHPAYLOADS MAX 1' "$(R FT.SUGGET ac hel WITHSCORES WITHPAYLOADS MAX 1)" 'hello world|1.3333333730697632|'
    eq 'FT.SUGGET ac hlp FUZZY' "$(R FT.SUGGET ac hlp FUZZY)" 'help me'
    eq 'FT.SUGLEN ac' "$(R FT.SUGLEN ac)" '2'
    eq 'FT.SUGDEL ac "help me"' "$(R FT.SUGDEL ac "help me")" '1'
    eq 'FT.SUGLEN ac' "$(R FT.SUGLEN ac)" '1'
    eq 'FT.TAGVALS idx tags' "$(R FT.TAGVALS idx tags)" 'dessert|fruit|weather'
    eq 'FT.TAGVALS idx title' "$(R FT.TAGVALS idx title)" 'SEARCH_ATTR_BAD Not a tag field|'
    eq 'FT.CONFIG GET TIMEOUT' "$(R FT.CONFIG GET TIMEOUT)" 'TIMEOUT|500'
    eq 'FT.CONFIG SET MINPREFIX 3' "$(R FT.CONFIG SET MINPREFIX 3)" 'OK'
    eq 'FT.CONFIG GET MINPREFIX' "$(R FT.CONFIG GET MINPREFIX)" 'MINPREFIX|3'
    eq 'CONFIG GET search-min-prefix' "$(R CONFIG GET search-min-prefix)" 'search-min-prefix|3'
    eq 'FT.SEARCH idx "ap*" NOCONTENT' "$(R FT.SEARCH idx "ap*" NOCONTENT)" '0'
    eq 'FT.SEARCH idx "app*" NOCONTENT SORTBY price ASC' "$(R FT.SEARCH idx "app*" NOCONTENT SORTBY price ASC)" '3|h:2|h:1|h:3'
    eq 'FT.CONFIG SET MINPREFIX 2' "$(R FT.CONFIG SET MINPREFIX 2)" 'OK'
    eq 'FT.CONFIG SET NOSUCHOPTION 1' "$(R FT.CONFIG SET NOSUCHOPTION 1)" 'SEARCH_OPTION_INVALID Invalid option|'
    eq 'FT.ADD idx h:9 1.0 FIELDS title x' "$(R FT.ADD idx h:9 1.0 FIELDS title x)" 'OK'
    eq 'FT.DROPINDEX nosuch' "$(R FT.DROPINDEX nosuch)" 'SEARCH_INDEX_NOT_FOUND Index not found: nosuch|'
    eq 'FT._LIST' "$(S FT._LIST)" 'idx|jx'
}

# What a restart must give back: the indexes, their documents, aliases, synonyms, dictionaries and suggestions.
kept() {
    eq 'FT._LIST' "$(S FT._LIST)" 'idx|jx'
    eq 'FT.SEARCH idx apple SORTBY price ASC NOCONTENT' "$(R FT.SEARCH idx apple SORTBY price ASC NOCONTENT)" '3|h:2|h:1|h:3'
    eq 'FT.SEARCH idx "@tags:{dessert}" SORTBY price ASC RETURN 2 title tags' "$(R FT.SEARCH idx "@tags:{dessert}" SORTBY price ASC RETURN 2 title tags)" '2|h:1|title|Red apple pie|tags|fruit,dessert|h:4|title|Cherry pie|tags|dessert'
    eq 'FT.SEARCH idx pomme SORTBY price ASC NOCONTENT' "$(R FT.SEARCH idx pomme SORTBY price ASC NOCONTENT)" '3|h:2|h:1|h:3'
    eq 'FT.SEARCH al anna NOCONTENT' "$(R FT.SEARCH al anna NOCONTENT)" '1|j:1'
    eq 'FT.SEARCH jx * SORTBY age ASC DIALECT 3' "$(R FT.SEARCH jx * SORTBY age ASC DIALECT 3)" '2|j:1|age|31.5|$|[{"name":"Anna","age":31.5,"tags":["admin","dev"],"n2":7,"e":[],"z":null}]|j:2|age|45|$|[{"name":"bob","age":45,"tags":[],"n2":8}]'
    eq 'FT.SYNDUMP idx' "$(S FT.SYNDUMP idx)" 'apple|g1|g1|pomme'
    eq 'FT.DICTDUMP dd' "$(R FT.DICTDUMP dd)" 'bar|foo'
    eq 'FT.SUGGET ac hel WITHSCORES' "$(R FT.SUGGET ac hel WITHSCORES)" 'hello world|1.3333333730697632'
    eq 'FT.AGGREGATE idx * GROUPBY 1 @tags REDUCE COUNT 0 AS n SORTBY 2 @tags ASC' "$(R FT.AGGREGATE idx * GROUPBY 1 @tags REDUCE COUNT 0 AS n SORTBY 2 @tags ASC)" '5|tags||n|1|tags|dessert|n|1|tags|fruit|n|1|tags|fruit,dessert|n|1|tags|weather|n|1'
}

# PHONETIC dm:* as Redis 8.12.2 codes and scores it (Double Metaphone's primary code, words of three letters and
# more), and LANGUAGE chinese finding a word inside a run of Han characters; the indexes go again at the end.
sounds() {
    eq 'FT.CREATE ph ON HASH PREFIX 1 ph: SCHEMA name TEXT PHONETIC dm:en other TEXT' "$(R FT.CREATE ph ON HASH PREFIX 1 ph: SCHEMA name TEXT PHONETIC dm:en other TEXT)" 'OK'
    eq 'HSET ph:1 name Jon other Jon' "$(R HSET ph:1 name Jon other Jon)" '2'
    eq 'HSET ph:2 name John other John' "$(R HSET ph:2 name John other John)" '2'
    eq 'HSET ph:3 name Al' "$(R HSET ph:3 name Al)" '1'
    eq 'HSET ph:4 name Ali' "$(R HSET ph:4 name Ali)" '1'
    eq 'FT.SEARCH ph Jon WITHSCORES NOCONTENT' "$(R FT.SEARCH ph Jon WITHSCORES NOCONTENT)" '2|ph:1|2.123535335753067|ph:2|0.6099695175706785'
    eq 'FT.SEARCH ph Ali NOCONTENT' "$(R FT.SEARCH ph Ali NOCONTENT)" '1|ph:4'
    eq 'FT.EXPLAIN ph @name:jon' "$(R FT.EXPLAIN ph @name:jon)" '@name:UNION {|  @name:jon|  @name:<JN(expanded)|  @name:+jon(expanded)|}|'
    eq 'FT.EXPLAIN ph @name:(jon=>{$phonetic:false})' "$(R FT.EXPLAIN ph '@name:(jon=>{$phonetic:false})')" '@name:UNION {|  @name:jon|  @name:+jon(expanded)|}|'
    eq 'FT.SEARCH ph @other:(jon=>{$phonetic:true})' "$(R FT.SEARCH ph '@other:(jon=>{$phonetic:true})')" 'SEARCH_QUERY_BAD field does not support phonetics|'
    eq 'FT.SEARCH ph Schmidt NOCONTENT' "$(R FT.SEARCH ph Schmidt NOCONTENT)" '0'
    eq 'HSET ph:5 name Schmidt' "$(R HSET ph:5 name Schmidt)" '1'
    eq 'FT.SEARCH ph Shmit NOCONTENT' "$(R FT.SEARCH ph Shmit NOCONTENT)" '1|ph:5'
    eq 'FT.CREATE cn ON HASH PREFIX 1 cn: LANGUAGE chinese SCHEMA txt TEXT' "$(R FT.CREATE cn ON HASH PREFIX 1 cn: LANGUAGE chinese SCHEMA txt TEXT)" 'OK'
    eq 'FT.CREATE en ON HASH PREFIX 1 en: SCHEMA txt TEXT' "$(R FT.CREATE en ON HASH PREFIX 1 en: SCHEMA txt TEXT)" 'OK'
    eq 'HSET cn:1 txt 我喜欢编程' "$(R HSET cn:1 txt 我喜欢编程)" '1'
    eq 'HSET en:1 txt 我喜欢编程' "$(R HSET en:1 txt 我喜欢编程)" '1'
    eq 'FT.SEARCH cn 编程 NOCONTENT' "$(R FT.SEARCH cn 编程 NOCONTENT)" '1|cn:1'
    eq 'FT.SEARCH en 编程 NOCONTENT' "$(R FT.SEARCH en 编程 NOCONTENT)" '0'
    eq 'FT.DROPINDEX ph DD' "$(R FT.DROPINDEX ph DD)" 'OK'
    eq 'FT.DROPINDEX cn DD' "$(R FT.DROPINDEX cn DD)" 'OK'
    eq 'FT.DROPINDEX en DD' "$(R FT.DROPINDEX en DD)" 'OK'
}

echo "=== one shard ==="
redis-cli -p "$P" FLUSHALL >/dev/null 2>&1
golden
sounds

echo "=== four shards ==="
CUR=$PS
redis-cli -p "$PS" FLUSHALL >/dev/null 2>&1
golden
sounds

echo "=== a restart reads it all back ==="
redis-cli -p "$P" SAVE >/dev/null 2>&1
redis-cli -p "$PS" SAVE >/dev/null 2>&1
"$BIN" stop rs_c >/dev/null 2>&1; "$BIN" stop rs_s >/dev/null 2>&1; sleep 1.5
"$BIN" start rs_c >/dev/null 2>&1; "$BIN" start rs_s >/dev/null 2>&1
wait_up "$P" || bad "the cache comes back" "nothing answered PING on $P"
wait_up "$PS" || bad "the sharded cache comes back" "nothing answered PING on $PS"
# An index read back builds again in the background, so the check waits for it to finish.
for c in "$P" "$PS"; do
    for _ in $(seq 1 100); do
        [ "$(redis-cli -p "$c" FT.INFO idx 2>/dev/null | paste -sd' ' | grep -o 'indexing 0')" = "indexing 0" ] && break
        sleep 0.2
    done
done
CUR=$P
kept
CUR=$PS
kept

echo ""
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && { echo "  OK"; exit 0; } || exit 1
