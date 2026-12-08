#!/bin/bash
# The sql runtime's regular expressions as Postgres 18 answers them (its ARE engine: back references, lookaround,
# the greediness rules that decide what a group captures, its errors), every expected text Postgres 18.7's in a C
# database; and a pattern that backtracks without end stopped by statement_timeout with 57014, after which the
# runtime answers again.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PSQL="$(pg_bin)/psql"
[ -x "$PSQL" ] || PSQL=$(command -v psql)
[ -n "$PSQL" ] || { echo "  SKIP: psql is required"; exit 0; }

daemon_isolate sql_regex
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1957))

PASS=0; FAIL=0; TOTAL=0
trap 'daemon_stop' EXIT

echo "=== Integration: Postgres' regular expressions ==="
sql_users "$T/users" app app-pw --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
CONN="host=127.0.0.1 port=$P user=app dbname=postgres sslmode=disable"
for _ in $(seq 100); do
    PGPASSWORD=app-pw "$PSQL" -X -q -c 'SELECT 1' "$CONN" >/dev/null 2>&1 && break
    sleep 0.1
done

run_sql() { PGPASSWORD=app-pw timeout "${2:-30}" "$PSQL" -X -q -A -t -v VERBOSITY=verbose -c "$1" "$CONN" 2>&1 | grep -v '^LOCATION:'; }

check() {
    local sql=$1 want=$2 got
    got=$(run_sql "$sql")
    TOTAL=$((TOTAL+1))
    if [ "$got" = "$want" ]; then
        PASS=$((PASS+1)); echo "  PASS: $sql"
    else
        FAIL=$((FAIL+1)); echo "  FAIL [$sql]"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'
    fi
}

# "> statement" lines, each followed by what Postgres 18.7 answers to it.
sql=""; want=""
while IFS= read -r line; do
    if [[ $line == "> "* ]]; then
        [ -n "$sql" ] && check "$sql" "$want"
        sql=${line#> }; want=""
    else
        want+="${want:+$'\n'}$line"
    fi
done <<'CASES'
> SELECT regexp_match('abcabc', '(.)(.)\2?c\1');
{a,b}
> SELECT regexp_match('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab', '^(a*)*\1b$');
{aaaaaaaaaaaaaaa}
> SELECT 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab' ~ '^(a*)*\1\1\1b$';
f
> SELECT regexp_matches('foobarbequebaz', '(b[^b]+)(b[^b]+)', 'g');
{bar,beque}
> SELECT array_agg(m) FROM regexp_matches(E'a\nb\nc', '^', 'mg') m;
{{""},{""},{""}}
> SELECT count(*) FROM regexp_matches(E'ab\ncd', '.?$', 'mg');
4
> SELECT regexp_split_to_array('the quick  brown fox', '\s*');
{t,h,e,q,u,i,c,k,b,r,o,w,n,f,o,x}
> SELECT regexp_split_to_table('abc', 'b', 'g');
ERROR:  22023: regexp_split_to_table() does not support the "global" option
> SELECT regexp_match('foo', 'o', 'g');
ERROR:  22023: regexp_match() does not support the "global" option
HINT:  Use the regexp_matches function instead.
> SELECT regexp_match('abc', 'a(');
ERROR:  2201B: invalid regular expression: parentheses () not balanced
> SELECT regexp_match('abc', 'a{3,2}');
ERROR:  2201B: invalid regular expression: invalid repetition count(s)
> SELECT regexp_match('abc', '(a)\2');
ERROR:  2201B: invalid regular expression: invalid backreference number
> SELECT regexp_match('abc', '[c-a]');
ERROR:  2201B: invalid regular expression: invalid character range
> SELECT regexp_match('abc', '\q');
ERROR:  2201B: invalid regular expression: invalid escape \ sequence
> SELECT regexp_matches('xay xby', '(?<=x)(.)(?=y)', 'g');
{a}
{b}
> SELECT regexp_match('aaa', '(a*?)(a*)');
{"",""}
> SELECT regexp_match('abcd', '(a|ab)(c|bcd)(d*)');
{ab,c,d}
> SELECT regexp_replace('hello world', '(\w+) (\w+)', '\2 \1 [\&]');
world hello [hello world]
> SELECT regexp_replace('aaa bbb', '(.)\1+', '<\1>', 'g');
<a> <b>
> SELECT regexp_count('abcabcabc', 'b.'), regexp_instr('abcabc', '(b)(c)', 1, 2, 0, '', 2), regexp_substr('abcabc', 'c.', 1, 2);
3|6|
> SELECT substring('foobar' from 'o(.)b'), substring('foobar' similar '%#"o_b#"%' escape '#');
o|oob
> SELECT 'Abc' ~* 'aBC', 'abc' !~ 'b', 'xyz' SIMILAR TO 'x%';
t|f|t
> SELECT jsonb_path_query_array('["a\bc", "abc"]', '$[*] ? (@ like_regex "a\\bc")');
["a\bc"]
> SELECT regexp_match('aéé€', '(é)\1(.)');
{é,€}
> SELECT regexp_match('word1 word2', '\m\w+\M\s(\y\w)');
{w}
> SELECT 'x' ~ repeat('x*y*z*', 1000);
ERROR:  2201B: invalid regular expression: regular expression is too complex
> SELECT regexp_match('a', 'a', 'z');
ERROR:  22023: invalid regular expression option: "z"
> SELECT regexp_matches('AbCaBc', '(?i)(abc)', 'g');
{AbC}
{aBc}
> SELECT regexp_match(E'line1\nline2', '(?n)^line(\d)$');
{1}
> SELECT regexp_replace('a.b.c', '.', '-', 'gq');
a-b-c
CASES
[ -n "$sql" ] && check "$sql" "$want"

# A pattern whose back references backtrack far past any deadline: 57014 at statement_timeout, not a hang, and the
# runtime answers the next statement on that connection and on a new one.
started=$(date +%s)
check "SET statement_timeout = '1s'; SELECT (repeat('ab', 1500) || 'c') ~ '^(.*)(.*)\2\1\$';" \
    'ERROR:  57014: canceling statement due to statement timeout'
took=$(( $(date +%s) - started ))
TOTAL=$((TOTAL+1))
if [ "$took" -le 10 ]; then PASS=$((PASS+1)); echo "  PASS: stopped after ${took}s"
else FAIL=$((FAIL+1)); echo "  FAIL: the timeout took ${took}s"; fi
# Five seconds hold the answer in Release, 25 a sanitized build's (run_sql gives psql 30).
secs=$([ "$(build_cost)" -gt 1 ] && echo 25 || echo 5)
check "SET statement_timeout = '${secs}s'; SELECT repeat('a', 10000) ~ '(a*)*\1b', (repeat('a', 10000) || 'b') ~ '(a*)*\1b';" 'f|t'
check "SELECT regexp_replace('abcabc', '(b)', '[\1]', 'g');" 'a[b]ca[b]c'

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
