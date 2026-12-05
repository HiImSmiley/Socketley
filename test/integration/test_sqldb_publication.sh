#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, Postgres and port window, so it runs beside the others
# Publications as Postgres 18 keeps them: CREATE, ALTER and DROP PUBLICATION with tables, column lists, row filters,
# schemas and options, read back through pg_publication, pg_publication_rel and pg_publication_namespace; the same
# script on a real Postgres 18 and on the runtime, each answer and refusal compared.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a publication's options, tables or schemas not kept, or kept apart from what the catalogs show
#   * ADD, SET or DROP of a table or schema changing more or less than Postgres does (SET keeps a table's row OID)
#   * a refusal Postgres gives (a view, a missing column, a twice-named table, FOR ALL TABLES changed) let through
#   * a dropped table or schema still named by a publication
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: publications as Postgres 18 keeps them ==="
[ -n "$(pg_bin)" ] || { echo "  SKIP: no Postgres server to compare with"; exit 0; }
daemon_isolate sqldb_publication
unset SOCKETLEY_CONFIG
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 2361)); PGP=$((SL_PORT_BASE + 2362))
trap 'pg_stop; daemon_stop' EXIT
pg_start "$PGP" || { echo "  SKIP: Postgres did not start"; exit 0; }
sql_users "$T/users" postgres postgres --admin; chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql pub -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { bad "the runtime starts" "$(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
sql_ready "$P" >/dev/null || { bad "the runtime answers" "no answer"; exit 1; }

# Each statement on both; its answer, or its error's text, compared.
on_pg()  { PGPASSWORD=postgres "$(pg_bin)/psql" -XAtq -h "$PG_SOCK" -p "$PGP" -U postgres -d postgres -c "$1" 2>&1 | sed 's/^psql:[^E]*ERROR/ERROR/'; }
on_skl() { PGPASSWORD=postgres "$(psql_bin)" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres sslmode=disable" -c "$1" 2>&1 | sed 's/^psql:[^E]*ERROR/ERROR/'; }
both() {
    local a b; a=$(on_pg "$1"); b=$(on_skl "$1")
    if [ "$a" = "$b" ]; then ok "$1"; else bad "$1" "Postgres '$(head -c 300 <<<"$a")', the runtime '$(head -c 300 <<<"$b")'"; fi
}
quiet() { on_pg "$1" >/dev/null; on_skl "$1" >/dev/null; }

quiet "CREATE TABLE a (id int PRIMARY KEY, v text, w int); CREATE TABLE b (k int PRIMARY KEY, n text); CREATE VIEW va AS SELECT * FROM a; CREATE SCHEMA s; CREATE TABLE s.c (x int PRIMARY KEY)"
# Publications as the catalogs show them, names in place of OIDs, which differ between the two.
PUBS="SELECT pubname, puballtables, pubinsert, pubupdate, pubdelete, pubtruncate, pubviaroot, pubgencols FROM pg_publication ORDER BY 1"
RELS="SELECT p.pubname, c.relname, r.prattrs::text, pg_get_expr(r.prqual, r.prrelid) FROM pg_publication_rel r JOIN pg_publication p ON p.oid = r.prpubid JOIN pg_class c ON c.oid = r.prrelid ORDER BY 1, 2"
NSPS="SELECT p.pubname, n.nspname FROM pg_publication_namespace x JOIN pg_publication p ON p.oid = x.pnpubid JOIN pg_namespace n ON n.oid = x.pnnspid ORDER BY 1, 2"

both "CREATE PUBLICATION p1 FOR TABLE a"
both "CREATE PUBLICATION p2 FOR TABLE a (id, v) WHERE (w > 10), b WITH (publish = 'insert, update', publish_via_partition_root = true)"
both "CREATE PUBLICATION pall FOR ALL TABLES"
both "CREATE PUBLICATION ps FOR TABLES IN SCHEMA s"
both "CREATE PUBLICATION pe"
both "$PUBS"
both "SELECT p.pubname, c.relname, r.prattrs::text FROM pg_publication_rel r JOIN pg_publication p ON p.oid = r.prpubid JOIN pg_class c ON c.oid = r.prrelid ORDER BY 1, 2"
both "$NSPS"
both "CREATE PUBLICATION p1"
both "CREATE PUBLICATION pv FOR TABLE va"
both "CREATE PUBLICATION px FOR TABLE a (nope)"
both "CREATE PUBLICATION py FOR TABLE a (id, id)"
both "CREATE PUBLICATION pz WITH (publish = 'insert, upsert')"
both "CREATE PUBLICATION pw WITH (nope = 1)"
both "ALTER PUBLICATION pe ADD TABLE b"
both "ALTER PUBLICATION pe ADD TABLE b"
both "ALTER PUBLICATION pe ADD TABLES IN SCHEMA s"
both "ALTER PUBLICATION pall ADD TABLE b"
both "ALTER PUBLICATION p1 SET TABLE b, a (v)"
both "ALTER PUBLICATION p1 DROP TABLE a"
both "ALTER PUBLICATION p1 DROP TABLE a"
both "ALTER PUBLICATION p1 SET (publish = 'delete')"
both "ALTER PUBLICATION pe RENAME TO pe2"
both "ALTER PUBLICATION nope RENAME TO x"
both "$PUBS"
both "SELECT p.pubname, c.relname, r.prattrs::text FROM pg_publication_rel r JOIN pg_publication p ON p.oid = r.prpubid JOIN pg_class c ON c.oid = r.prrelid ORDER BY 1, 2"
both "$NSPS"
# A dropped table or schema leaves its publications.
both "DROP TABLE b"
both "DROP SCHEMA s CASCADE"
both "SELECT p.pubname, c.relname FROM pg_publication_rel r JOIN pg_publication p ON p.oid = r.prpubid JOIN pg_class c ON c.oid = r.prrelid ORDER BY 1, 2"
both "$NSPS"
both "DROP PUBLICATION p1, p2"
both "DROP PUBLICATION p1"
both "DROP PUBLICATION IF EXISTS p1"
both "$PUBS"
# The row filter as pg_get_expr prints it.
both "$RELS"

echo
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
