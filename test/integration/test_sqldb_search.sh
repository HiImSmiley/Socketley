#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a search index following a sql table (source=sql://<runtime>/<database>/<schema.table> in
# --schema, plan sqldb_P61 db_changes): the table copied, its rows' changes followed as psql makes them -- an insert,
# an update, a key's change, a delete, a truncate -- a composite key as one id, a restart going on from where the
# index stood, and a copy after the sql runtime lost its history deleting the rows that went meanwhile.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the table's rows not copied, or under other ids than their primary key's
#   * an insert, an update or a delete in the table not reaching the index
#   * a key's change that leaves the old id behind
#   * a truncate that leaves the documents
#   * a composite key not one id of its columns
#   * where the index stands not kept, so a restart copies everything again or misses a change
#   * a copy that keeps a document whose row went while the index was not following
#   * another table's rows in the index
#   * a source line naming no table, or two, taken
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"
. "$HERE/lib_sql.sh"

daemon_isolate sqldb_search
T="$SOCKETLEY_TMPD"
PS=$((SL_PORT_BASE+2066)); P=$((SL_PORT_BASE+2067))
trap daemon_stop EXIT

echo "=== Integration: a search index following a sql table ==="
if [ -z "$(psql_bin)" ]; then echo "  SKIP: no psql"; exit 0; fi
daemon_start "$BIN"
sql_users "$T/users" app app-pw --admin; chmod 600 "$T/users"
"$BIN" create sql db -p "$PS" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 \
    || { echo "  FATAL: create sql: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
sql_ready "$PS" || { echo "  FATAL: sql does not answer"; exit 2; }
for _ in $(seq 1 50); do [ "$(sql_psql "$PS" app app-pw postgres 'CREATE DATABASE shop')" = "" ] && break; sleep 0.2; done
Q() { sql_psql "$PS" app app-pw shop "$1" >/dev/null || bad "psql: $1" "$(sql_psql "$PS" app app-pw shop "$1" 2>&1 | tail -1)"; }
Q "CREATE TABLE products (id int PRIMARY KEY, name text, color text, price numeric(6,2));
   CREATE TABLE lines (order_id int, sku text, qty int, PRIMARY KEY (order_id, sku));
   CREATE TABLE other (id int PRIMARY KEY, name text);
   INSERT INTO products VALUES (1, 'red apple', 'red', 1.50), (2, 'green pear', 'green', 2.00);
   INSERT INTO lines VALUES (7, 'a', 3);
   INSERT INTO other VALUES (1, 'not a product')"

search_keys "$T/keys"
for bad_src in 'sql://db/shop' 'sql://db/shop/public.products,public.lines' 'sql://db'; do
    printf 'x private source=%s\n' "$bad_src" > "$T/bad"
    out=$("$BIN" create search bad -p "$((P+1))" --keys "$T/keys" --dir "$T/bad.d" --schema "$T/bad" -s 2>&1)
    if [ $? -ne 0 ]; then ok "source=$bad_src is refused"; else bad "source=$bad_src is refused" "$out"; "$BIN" remove bad >/dev/null 2>&1; fi
done
printf 'products private search=name filter=color source=sql://db/shop/public.products\nlines private search=sku source=sql://db/shop/lines\n' > "$T/schema"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" --schema "$T/schema" -s >/dev/null 2>&1 || bad "create search" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
same "the table is copied" "$(wait_docs "$P" products 2 150)" "2"
same "under its primary key" "$(api "$P" POST /indexes/products/search --data '{"q":"apple"}' | hit_ids)" "1"
same "a row's values are the document's" "$(api "$P" GET /indexes/products/documents/1 | jq_py 'print(d["name"], d["color"], d["price"])')" "red apple red 1.5"
same "a composite key is one id of its columns" "$(wait_docs "$P" lines 1 150)/$(api "$P" GET /indexes/lines/documents/7-a | jq_py 'print(d.get("qty"))')" "1/3"

Q "INSERT INTO products VALUES (3, 'yellow apple', 'yellow', 0.99)"
Q "DELETE FROM products WHERE id = 2"
Q "UPDATE products SET name = 'red apple crisp' WHERE id = 1"
Q "INSERT INTO other VALUES (2, 'still not a product')"
got=""; for _ in $(seq 1 100); do got=$(api "$P" POST /indexes/products/search --data '{"q":"apple","filter":"color = yellow"}' | hit_ids); [ "$got" = 3 ] && break; sleep 0.1; done
same "an insert is followed" "$got" "3"
for _ in $(seq 1 100); do [ "$(api "$P" GET /indexes/products/documents/2 -o /dev/null -w '%{http_code}')" = 404 ] && break; sleep 0.1; done
same "a delete is followed" "$(api "$P" GET /indexes/products/documents/2 -o /dev/null -w '%{http_code}')" "404"
for _ in $(seq 1 100); do [ "$(api "$P" GET /indexes/products/documents/1 | jq_py 'print(d.get("name"))')" = "red apple crisp" ] && break; sleep 0.1; done
same "an update is followed" "$(api "$P" GET /indexes/products/documents/1 | jq_py 'print(d["name"])')" "red apple crisp"
Q "UPDATE products SET id = 30 WHERE id = 3"
for _ in $(seq 1 100); do [ "$(api "$P" GET /indexes/products/documents/30 -o /dev/null -w '%{http_code}')" = 200 ] && break; sleep 0.1; done
same "a key's change moves the document" "$(api "$P" GET /indexes/products/documents/3 -o /dev/null -w '%{http_code}') $(api "$P" GET /indexes/products/documents/30 | jq_py 'print(d["name"])')" "404 yellow apple"
wait_idle "$P"
same "no other table's rows" "$(api "$P" POST /indexes/products/search --data '{"q":"product"}' | hit_ids)" ""

# ─── a restart of the index goes on from where it stood ─────────────────────
wait_idle "$P"; sleep 1
n0=$(api "$P" GET '/tasks?limit=1000' | jq_py 'print(d["total"])')
"$BIN" stop s >/dev/null 2>&1
Q "INSERT INTO products VALUES (4, 'blue plum', 'blue', 3.10)"
"$BIN" start s >/dev/null 2>&1; wait_health "$P"
same "a change made while it was stopped is taken after" "$(wait_docs "$P" products 3 150)" "3"
wait_idle "$P"
same "without the table copied again: one task more" "$(( $(api "$P" GET '/tasks?limit=1000' | jq_py 'print(d["total"])') - n0 ))" "1"

# ─── the sql runtime restarted keeps no history: a copy, without the rows that went ─
"$BIN" stop s >/dev/null 2>&1
Q "DELETE FROM products WHERE id = 4"
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1; sql_ready "$PS"
"$BIN" start s >/dev/null 2>&1; wait_health "$P"
for _ in $(seq 1 150); do [ "$(api "$P" GET /indexes/products/documents/4 -o /dev/null -w '%{http_code}')" = 404 ] && break; sleep 0.1; done
same "a copy deletes the document whose row went meanwhile" "$(api "$P" GET /indexes/products/documents/4 -o /dev/null -w '%{http_code}') $(wait_docs "$P" products 2 50)" "404 2"

# ─── a truncate empties the index ────────────────────────────────────────────
Q "TRUNCATE products"
Q "INSERT INTO products VALUES (5, 'black grape', 'black', 4.00)"
for _ in $(seq 1 150); do [ "$(wait_docs "$P" products 1 1)" = 1 ] && break; sleep 0.1; done
wait_idle "$P"
same "a truncate empties the index, the row after it stays" "$(wait_docs "$P" products 1 10) $(api "$P" GET /indexes/products/documents/5 | jq_py 'print(d["name"])')" "1 black grape"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 16 ] || exit 1
