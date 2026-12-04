#!/bin/bash
# A view's definition as the sql runtime prints it (pg_get_viewdef, and pg_dump which writes it) means what the
# view meant: views of every shape -- joins, aggregates with FILTER and ORDER BY, windows, recursive CTEs, CASE,
# sublinks, set operations, casts, jsonb, LIKE/SIMILAR/regex, LATERAL, VALUES, DISTINCT ON, ROLLUP, quoted names --
# each read against Postgres 18, made again from its printed text in the runtime and in Postgres, and restored from
# a dump of the runtime into both, every copy answering the rows the original answers.
# Defects it catches:
#   * a deparse that does not parse again (a keyword unquoted, a cast or operator lost, parentheses dropped)
#   * one that parses into something else (precedence, a join's kind, a frame, a FILTER or an ORDER BY lost)
#   * a printed text that is not a fixpoint (printing the remade view prints other text)
#   * a dump of views that does not restore, on the runtime or on Postgres
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres install is required"; exit 0; }
PGB="$(pg_bin)"

daemon_isolate sql_view_roundtrip
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1501))
PGP=$((SL_PORT_BASE + 1502))

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: view definitions printed, remade, dumped and restored ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; exit 1; }
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable PGTZ=UTC
conn() { echo "host=127.0.0.1 port=$1 user=postgres dbname=${2:-vd}"; }
run() {   # run <port> <db> <psql args...>
    local port=$1 db=$2; shift 2
    timeout 60 "$PGB/psql" -X -q -v ON_ERROR_STOP=1 -v VERBOSITY=terse "$(conn "$port" "$db")" "$@" 2>&1
}
# A view's rows as one line: their count and a digest of their texts in order of those texts.
rows() { run "$1" "$2" -At -c "SELECT count(*) || ' ' || md5(coalesce(string_agg(t::text, '|' ORDER BY t::text), '')) FROM $3 t"; }

SCHEMA=$(cat <<'SQL'
CREATE TABLE emp (id int PRIMARY KEY, name text NOT NULL, dept int, salary numeric(10,2), hired date, tags text[], doc jsonb);
CREATE TABLE dept (id int PRIMARY KEY, title varchar(40), parent int);
INSERT INTO dept VALUES (1, 'eng', NULL), (2, 'ops', 1), (3, 'sales', NULL);
INSERT INTO emp VALUES (1, 'ann', 1, 5000, '2020-01-02', '{a,b}', '{"k": 1}'), (2, 'bob', 2, 4000.5, '2021-03-04', '{b}', '{"k": [1,2]}'),
    (3, 'cy', NULL, NULL, NULL, NULL, NULL), (4, 'dee''s', 3, 7000, '2019-12-31', '{}', '{"x": "y"}'),
    (5, 'eve', 1, 4500, '2020-06-30', '{c}', '{"k": [3]}');
CREATE VIEW v_join AS SELECT e.name, d.title AS dept_title FROM emp e LEFT JOIN dept d ON d.id = e.dept WHERE e.salary > 1000 OR e.salary IS NULL;
CREATE VIEW v_agg AS SELECT dept, count(*) AS n, sum(salary) FILTER (WHERE salary > 4500) AS big, string_agg(name, ',' ORDER BY name DESC) AS names FROM emp GROUP BY dept HAVING count(*) > 0;
CREATE VIEW v_win AS SELECT name, salary, rank() OVER (PARTITION BY dept ORDER BY salary DESC NULLS LAST) AS r, sum(salary) OVER w AS run, string_agg(name, ',') OVER (ORDER BY id) AS names, avg(salary) OVER () AS av FROM emp WINDOW w AS (ORDER BY id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW);
CREATE VIEW v_cte AS WITH RECURSIVE t(id, depth) AS (SELECT id, 0 FROM dept WHERE parent IS NULL UNION ALL SELECT d.id, t.depth + 1 FROM dept d JOIN t ON d.parent = t.id) SELECT * FROM t;
CREATE VIEW v_case AS SELECT id, CASE WHEN salary IS NULL THEN 'none' WHEN salary < 4500 THEN 'low' ELSE 'high' END AS band, coalesce(dept, -1) AS d, nullif(name, 'bob') AS nm, greatest(id, 2) AS g, (id + 1) * 2 - id / 2 AS arith, -(id - 3) AS neg FROM emp;
CREATE VIEW v_sub AS SELECT name, (SELECT max(id) FROM dept) AS mx FROM emp e WHERE EXISTS (SELECT 1 FROM dept d WHERE d.id = e.dept AND d.title IN ('eng', 'ops')) AND e.id NOT IN (SELECT 99) AND e.salary >= ALL (SELECT 0);
CREATE VIEW v_set AS SELECT name FROM emp UNION SELECT title FROM dept EXCEPT SELECT 'zzz' ORDER BY 1 LIMIT 10 OFFSET 1;
CREATE VIEW v_cast AS SELECT id::text AS t, salary::int AS i, hired + interval '1 day' AS next_day, CAST(id AS bigint) * 2 AS dbl, '1.5'::numeric(4,2) AS c, tags[1] AS first_tag, array_length(tags, 1) AS nt, 'x'::varchar(3) AS vc FROM emp;
CREATE VIEW v_json AS SELECT id, doc -> 'k' AS k, doc ->> 'x' AS x, doc @> '{"k": 1}' AS has, jsonb_typeof(doc) AS ty, doc #> '{k,0}' AS k0, jsonb_path_exists(doc, '$.k[*] ? (@ > 1)') AS jp FROM emp;
CREATE VIEW v_text AS SELECT name ~ '^(a|b)' AS re, name ILIKE 'A%' AS il, name LIKE '%e_' AS lk, name SIMILAR TO 'a%' AS sim, upper(name) || '!' AS shout, substring(name from 2 for 2) AS mid, position('e' in name) AS pos, trim(both 'a' from name) AS tr, regexp_replace(name, '(.)\1', '<\1>') AS rr FROM emp;
CREATE VIEW v_lat AS SELECT e.name, x.v FROM emp e CROSS JOIN LATERAL (SELECT e.id * 10 AS v) x, (VALUES (1), (2)) AS vals(k) WHERE vals.k = 1;
CREATE VIEW v_distinct AS SELECT DISTINCT ON (dept) dept, name FROM emp ORDER BY dept, name DESC;
CREATE VIEW v_bool AS SELECT id FROM emp WHERE NOT (dept IS DISTINCT FROM 1) AND hired BETWEEN '2019-01-01' AND '2022-01-01' AND id = ANY (ARRAY[1, 2, 3, 5]) OR (name = 'cy' AND dept IS NULL);
CREATE VIEW v_view AS SELECT j.name, a.n FROM v_join j JOIN v_agg a ON true;
CREATE VIEW v_grp AS SELECT dept, extract(year FROM hired) AS y, count(*) AS n FROM emp GROUP BY dept, extract(year FROM hired) HAVING count(*) >= 1;
CREATE VIEW v_quote AS SELECT 1 AS "Weird Col", 'it''s' AS "select", E'tab\there' AS esc, NULL::int AS nul, true AS t, -1.5e3 AS f;
CREATE VIEW v_full AS SELECT e.id, d.id AS did FROM emp e FULL JOIN dept d USING (id) WHERE e.id IS DISTINCT FROM 4;
CREATE VIEW v_in AS SELECT id FROM emp WHERE (salary IN (SELECT 5000 UNION SELECT 7000) OR salary < ALL (SELECT id * 1000 + 4001 FROM emp)) AND 4500.0 = ANY (SELECT 4500);
CREATE VIEW v_rowcmp AS SELECT id FROM emp WHERE (dept, id) > (1, 1) AND row(id, name) IS NOT NULL;
SQL
)

for port in "$PGP" "$P"; do
    run "$port" postgres -c "CREATE DATABASE vd" >/dev/null
    out=$(printf '%s\n' "$SCHEMA" | run "$port" vd -f - | grep -E 'ERROR|FATAL' | head -3)
    ok "${out:-none}" none "the schema is made on $([ "$port" = "$P" ] && echo the runtime || echo Postgres)"
done

mapfile -t VIEWS < <(run "$P" vd -At -c "SELECT viewname FROM pg_views WHERE schemaname = 'public' ORDER BY 1")
ok "${#VIEWS[@]}" 19 "the runtime lists every view"

# Each view answers Postgres' rows, and its printed text, made again in both, answers them too.
for v in "${VIEWS[@]}"; do
    want=$(rows "$PGP" vd "$v")
    ok "$(rows "$P" vd "$v")" "$want" "$v answers Postgres' rows"
    def=$(run "$P" vd -At -c "SELECT pg_get_viewdef('$v'::regclass)")
    for port in "$P" "$PGP"; do
        where=$([ "$port" = "$P" ] && echo the runtime || echo Postgres)
        err=$(run "$port" vd -c "CREATE VIEW rt_$v AS $def" | head -2)
        ok "${err:-none}" none "$v's printed text makes a view on $where"
        ok "$(rows "$port" vd "rt_$v")" "$want" "$v remade from its text on $where answers the same rows"
    done
    ok "$(run "$P" vd -At -c "SELECT pg_get_viewdef('rt_$v'::regclass)")" "$def" "$v's text printed again is the same text"
done

# pg_dump of the runtime's views, restored into a fresh database of it and into Postgres.
timeout 120 "$PGB/pg_dump" "$(conn "$P")" -f "$T/vd.sql" 2>"$T/dump.err"
ok "$?" 0 "pg_dump of the runtime"
head -3 "$T/dump.err" | sed 's/^/    /'
for port in "$P" "$PGP"; do
    where=$([ "$port" = "$P" ] && echo the runtime || echo Postgres)
    run "$port" postgres -c "CREATE DATABASE restored" >/dev/null
    err=$(run "$port" restored -f "$T/vd.sql" | grep -E 'ERROR|FATAL' | head -3)
    ok "${err:-none}" none "the dump restores on $where"
    bad=""
    for v in "${VIEWS[@]}" "${VIEWS[@]/#/rt_}"; do
        [ "$(rows "$port" restored "$v")" = "$(rows "$PGP" vd "${v#rt_}")" ] || bad+=" $v"
    done
    ok "${bad:-none}" none "every view restored on $where answers the source's rows"
done
bad=""
for v in "${VIEWS[@]}"; do
    [ "$(run "$P" restored -At -c "SELECT pg_get_viewdef('$v'::regclass)")" = "$(run "$P" vd -At -c "SELECT pg_get_viewdef('$v'::regclass)")" ] || bad+=" $v"
done
ok "${bad:-none}" none "every restored view prints the source's text"

echo ""
echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
