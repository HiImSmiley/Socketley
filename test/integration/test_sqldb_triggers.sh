#!/bin/bash
# suite: isolated -- its own daemon, socket and port window
# Triggers and their PL/pgSQL functions through psql and pg_dump, each value as Postgres 18.7 answers it: BEFORE ROW
# changing NEW, skipping a row with RETURN NULL, refusing one with RAISE and a SQLSTATE of its own; AFTER ROW and
# statement-level triggers with TG_*, WHEN, UPDATE OF and arguments; recursion ended by 54001; DISABLE, DROP, a
# restart and a dump restored.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * NEW's fields set in a BEFORE trigger not reaching the row written (updated stays 0)
#   * RAISE's format, its HINT or its ERRCODE lost, or the refused row written anyway
#   * RETURN NULL in BEFORE INSERT writing the row, or BEFORE DELETE deleting it; the tag counting skipped rows
#   * AFTER ROW triggers not run, run before the change, with OLD/NEW swapped, or with TG_OP/TG_LEVEL/TG_WHEN wrong
#   * WHEN ignored, UPDATE OF firing for a SET of other columns, statement triggers skipped for zero rows or run once
#     per row, TG_ARGV numbered from 1
#   * SELECT INTO with FOUND in a BEFORE trigger reading a stale row or setting FOUND wrong
#   * an error in an AFTER trigger leaving the statement's change in place
#   * a trigger firing itself without end crashing the runtime or running out of memory instead of 54001
#   * pg_trigger, pg_get_triggerdef, pg_proc and pg_get_functiondef unlike Postgres' (psql's \d, pg_dump read them)
#   * TRUNCATE triggers taken by CREATE TRIGGER but never fired, or fired on the wrong side of the TRUNCATE
#   * COPY FROM's data lost or the statement hanging while its BEFORE STATEMENT trigger runs
#   * DISABLE TRIGGER ignored; DROP FUNCTION of a function a trigger runs allowed
#   * triggers or functions lost by a restart (the catalog's function rows, relation format 10)
#   * pg_dump without them, or a dump that does not restore them working
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_tool psql)" ] && [ -n "$(pg_tool pg_dump)" ] || { echo "  SKIP: psql and pg_dump (postgresql-NN) are required"; exit 0; }
PSQL=$(pg_tool psql)

daemon_isolate sqldb_triggers
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1973))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'daemon_stop' EXIT

echo "=== Integration: triggers ==="
sql_users "$T/users" postgres postgres --admin || { echo "  FAIL: no users line written"; exit 1; }
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

export PGPASSWORD=postgres PGCONNECT_TIMEOUT=5 PGSSLMODE=disable
q() { sql_psql "$P" postgres postgres "${DB:-postgres}" "$@" | tr '\n' ' ' | sed 's/ $//'; }
# A script through psql's stdin (dollar quotes intact), its output on one line.
s() { timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=${DB:-postgres}" 2>&1 | tr '\n' ' ' | sed 's/ $//'; }
# The error's first line with its SQLSTATE, its DETAIL and HINT; a NOTICE's too; then the command's tag.
err() { printf '\\set VERBOSITY verbose\n%s\n' "$1" | timeout 60 "$PSQL" -X "host=127.0.0.1 port=$P user=postgres dbname=${DB:-postgres}" 2>&1 |
        grep -E '^(ERROR|DETAIL|HINT|NOTICE):|^(INSERT|UPDATE|DELETE|DO)' | tr '\n' ' ' | sed 's/ $//'; }

s >/dev/null <<'EOF'
CREATE TABLE item (id int PRIMARY KEY, name text, price numeric, updated int DEFAULT 0, note text);
CREATE FUNCTION touch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.updated := OLD.updated + 1; RETURN NEW; END $$;
CREATE TRIGGER item_touch BEFORE UPDATE ON item FOR EACH ROW EXECUTE FUNCTION touch();
INSERT INTO item VALUES (1, 'a', 10), (2, 'b', 20);
UPDATE item SET price = price + 1;
UPDATE item SET name = 'c' WHERE id = 2;
CREATE FUNCTION check_price() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.price < 0 THEN
    RAISE EXCEPTION 'price % below zero for %', NEW.price, NEW.name USING ERRCODE = '22P99', HINT = 'Use a positive price.';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER item_check BEFORE INSERT OR UPDATE ON item FOR EACH ROW EXECUTE FUNCTION check_price();
EOF

# ── BEFORE ROW ───────────────────────────────────────────────────────────────
ok "$(q "SELECT id, name, price, updated FROM item ORDER BY id")" "1|a|11|1 2|c|21|2" \
   "BEFORE UPDATE sets NEW.updated from OLD's, row by row"
ok "$(err "INSERT INTO item VALUES (3, 'x', -1)")" \
   "ERROR:  22P99: price -1 below zero for x HINT:  Use a positive price." "RAISE with its format, ERRCODE and HINT"
ok "$(err "UPDATE item SET price = -5 WHERE id = 1")$(q "SELECT price FROM item WHERE id = 1")" \
   "ERROR:  22P99: price -5 below zero for a HINT:  Use a positive price.11" "a refused UPDATE leaves the row"

s >/dev/null <<'EOF'
CREATE TABLE audit (n serial, op text, tbl text, old_name text, new_name text, lvl text, w text, nargs int);
CREATE FUNCTION audit_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO audit (op, tbl, old_name, new_name, lvl, w, nargs) VALUES (TG_OP, TG_TABLE_NAME, OLD.name, NEW.name, TG_LEVEL, TG_WHEN, TG_NARGS);
  RETURN NULL;
END $$;
CREATE TRIGGER item_audit AFTER INSERT OR UPDATE OR DELETE ON item FOR EACH ROW EXECUTE FUNCTION audit_fn();
CREATE FUNCTION skip_x() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.name = 'skip' THEN RETURN NULL; END IF; RETURN NEW; END $$;
CREATE TRIGGER item_skip BEFORE INSERT ON item FOR EACH ROW EXECUTE FUNCTION skip_x();
EOF
ok "$(err "INSERT INTO item VALUES (5, 'skip', 1), (6, 'keep', 1)")" "INSERT 0 1" \
   "RETURN NULL skips its row, and the tag counts only the one written"
q "UPDATE item SET name = 'd' WHERE id = 6" "DELETE FROM item WHERE id = 6" >/dev/null

# ── AFTER ROW, statement level, WHEN, UPDATE OF, arguments ──────────────────
ok "$(q "SELECT n, op, tbl, old_name, new_name, lvl, w, nargs FROM audit ORDER BY n")" \
   "1|INSERT|item||keep|ROW|AFTER|0 2|UPDATE|item|keep|d|ROW|AFTER|0 3|DELETE|item|d||ROW|AFTER|0" \
   "AFTER INSERT, UPDATE and DELETE each log their row with TG_OP, OLD, NEW, TG_LEVEL and TG_WHEN"

s >/dev/null <<'EOF'
CREATE TABLE counts (k text PRIMARY KEY, n int);
CREATE FUNCTION bump() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
  INSERT INTO counts VALUES (TG_ARGV[0] || ':' || TG_LEVEL, 1) ON CONFLICT (k) DO UPDATE SET n = counts.n + 1;
  RETURN NULL; END $$;
CREATE TRIGGER item_when AFTER UPDATE ON item FOR EACH ROW WHEN (OLD.price IS DISTINCT FROM NEW.price) EXECUTE FUNCTION bump('price');
CREATE TRIGGER item_of AFTER UPDATE OF name ON item FOR EACH ROW EXECUTE FUNCTION bump('name');
CREATE TRIGGER item_stmt AFTER UPDATE ON item FOR EACH STATEMENT EXECUTE FUNCTION bump('stmt');
CREATE TRIGGER item_bdel BEFORE DELETE ON item FOR EACH STATEMENT EXECUTE FUNCTION bump('bdel');
UPDATE item SET price = price;
UPDATE item SET price = price * 2 WHERE id = 1;
UPDATE item SET name = name || '!';
UPDATE item SET note = 'n' WHERE false;
DELETE FROM item WHERE false;
EOF
ok "$(q "SELECT k, n FROM counts ORDER BY k")" "bdel:STATEMENT|1 name:ROW|2 price:ROW|1 stmt:STATEMENT|4" \
   "WHEN, UPDATE OF, TG_ARGV[0], and statement triggers once per statement, zero rows too"
ok "$(q "SELECT tgname, tgtype, tgenabled, tgnargs, pg_get_triggerdef(oid) FROM pg_trigger WHERE tgrelid = 'item'::regclass ORDER BY 1")" \
   "item_audit|29|O|0|CREATE TRIGGER item_audit AFTER INSERT OR DELETE OR UPDATE ON public.item FOR EACH ROW EXECUTE FUNCTION audit_fn() item_bdel|10|O|1|CREATE TRIGGER item_bdel BEFORE DELETE ON public.item FOR EACH STATEMENT EXECUTE FUNCTION bump('bdel') item_check|23|O|0|CREATE TRIGGER item_check BEFORE INSERT OR UPDATE ON public.item FOR EACH ROW EXECUTE FUNCTION check_price() item_of|17|O|1|CREATE TRIGGER item_of AFTER UPDATE OF name ON public.item FOR EACH ROW EXECUTE FUNCTION bump('name') item_skip|7|O|0|CREATE TRIGGER item_skip BEFORE INSERT ON public.item FOR EACH ROW EXECUTE FUNCTION skip_x() item_stmt|16|O|1|CREATE TRIGGER item_stmt AFTER UPDATE ON public.item FOR EACH STATEMENT EXECUTE FUNCTION bump('stmt') item_touch|19|O|0|CREATE TRIGGER item_touch BEFORE UPDATE ON public.item FOR EACH ROW EXECUTE FUNCTION touch() item_when|17|O|1|CREATE TRIGGER item_when AFTER UPDATE ON public.item FOR EACH ROW WHEN ((old.price IS DISTINCT FROM new.price)) EXECUTE FUNCTION bump('price')" \
   "pg_trigger and pg_get_triggerdef as Postgres lists them"
ok "$(q "SELECT proname, prorettype::regtype, prokind, pronargs FROM pg_proc WHERE proname IN ('touch', 'bump') ORDER BY 1" "SELECT pg_get_functiondef('touch'::regproc)")" \
   "bump|trigger|f|0 touch|trigger|f|0 CREATE OR REPLACE FUNCTION public.touch()  RETURNS trigger  LANGUAGE plpgsql AS \$function\$ BEGIN NEW.updated := OLD.updated + 1; RETURN NEW; END \$function\$ " \
   "pg_proc and pg_get_functiondef"

# ── SELECT INTO and FOUND, BEFORE DELETE, an AFTER error ────────────────────
s >/dev/null <<'EOF'
CREATE TABLE price_list (name text PRIMARY KEY, p numeric);
INSERT INTO price_list VALUES ('e', 42);
CREATE FUNCTION fill_price() RETURNS trigger LANGUAGE plpgsql AS $$ DECLARE v numeric; BEGIN SELECT p INTO v FROM price_list WHERE name = NEW.name; IF FOUND THEN NEW.price := v; END IF; RETURN NEW; END $$;
CREATE TRIGGER item_fill BEFORE INSERT ON item FOR EACH ROW EXECUTE FUNCTION fill_price();
INSERT INTO item (id, name) VALUES (7, 'e'), (8, 'f');
EOF
ok "$(q "SELECT id, price FROM item WHERE id IN (7, 8) ORDER BY id")" "7|42 8|" \
   "SELECT INTO per row, FOUND false where it finds nothing"
s >/dev/null <<'EOF'
CREATE FUNCTION protect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.name = 'e' THEN RETURN NULL; END IF; RETURN OLD; END $$;
CREATE TRIGGER item_protect BEFORE DELETE ON item FOR EACH ROW EXECUTE FUNCTION protect();
CREATE FUNCTION no99() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.id = 1 THEN RAISE EXCEPTION 'keep %', OLD.id; END IF; RETURN NULL; END $$;
CREATE TRIGGER item_no99 AFTER DELETE ON item FOR EACH ROW EXECUTE FUNCTION no99();
EOF
ok "$(err "DELETE FROM item WHERE id IN (7, 8)")$(q "SELECT string_agg(id::text, ',' ORDER BY id) FROM item")" "DELETE 11,2,7" \
   "BEFORE DELETE's RETURN NULL keeps its row"
ok "$(err "DELETE FROM item WHERE id = 1")$(q "SELECT count(*) FROM item WHERE id = 1")" "ERROR:  P0001: keep 11" \
   "an AFTER trigger's error undoes the statement"

# ── recursion ────────────────────────────────────────────────────────────────
s >/dev/null <<'EOF'
CREATE TABLE rec (n int);
CREATE FUNCTION rec_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO rec VALUES (NEW.n + 1); RETURN NULL; END $$;
CREATE TRIGGER rec_t AFTER INSERT ON rec FOR EACH ROW WHEN (NEW.n < 50) EXECUTE FUNCTION rec_fn();
INSERT INTO rec VALUES (1);
CREATE TABLE rec2 (n int);
CREATE FUNCTION rec2_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO rec2 VALUES (NEW.n + 1); RETURN NULL; END $$;
CREATE TRIGGER rec2_t AFTER INSERT ON rec2 FOR EACH ROW EXECUTE FUNCTION rec2_fn();
EOF
ok "$(q "SELECT count(*), max(n) FROM rec")" "50|50" "a trigger firing itself 49 deep, ended by its WHEN"
ok "$(err "INSERT INTO rec2 VALUES (1)" | cut -c1-41)$(q "SELECT count(*) FROM rec2")" "ERROR:  54001: stack depth limit exceeded0" \
   "one without end is 54001 and leaves nothing"
ok "$(q "SELECT 1")" "1" "the runtime answers after it"

# ── COPY ─────────────────────────────────────────────────────────────────────
q "CREATE TABLE cp (a int, b text)" \
  "CREATE TRIGGER cp_b BEFORE INSERT ON cp FOR EACH STATEMENT EXECUTE FUNCTION bump('cp')" \
  "CREATE TRIGGER cp_r AFTER INSERT ON cp FOR EACH ROW EXECUTE FUNCTION bump('cprow')" >/dev/null
printf '1\tx\n2\ty\n3\tz\n' | timeout 60 "$PSQL" -XAtq "host=127.0.0.1 port=$P user=postgres dbname=postgres" \
    -c "COPY cp FROM STDIN" >"$T/copy.out" 2>&1
ok "$? $(q "SELECT count(*) FROM cp" "SELECT k || '=' || n FROM counts WHERE k LIKE 'cp%' ORDER BY 1")" "0 3 cp:STATEMENT=1 cprow:ROW=3" \
   "COPY FROM runs its BEFORE STATEMENT trigger before its data and an AFTER ROW one per row"

s >/dev/null <<'EOT'
CREATE FUNCTION trunc_seen() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
  INSERT INTO counts VALUES (TG_WHEN || ' ' || TG_OP || ' ' || TG_LEVEL, (SELECT count(*) FROM cp)); RETURN NULL; END $$;
CREATE TRIGGER cp_tb BEFORE TRUNCATE ON cp FOR EACH STATEMENT EXECUTE FUNCTION trunc_seen();
CREATE TRIGGER cp_ta AFTER TRUNCATE ON cp FOR EACH STATEMENT EXECUTE FUNCTION trunc_seen();
TRUNCATE cp;
EOT
ok "$(q "SELECT k || '=' || n FROM counts WHERE k LIKE '% TRUNCATE %' ORDER BY 1" "SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname = 'cp_tb'")" \
   "AFTER TRUNCATE STATEMENT=0 BEFORE TRUNCATE STATEMENT=3 CREATE TRIGGER cp_tb BEFORE TRUNCATE ON public.cp FOR EACH STATEMENT EXECUTE FUNCTION trunc_seen()" \
   "TRUNCATE's BEFORE trigger sees the rows, its AFTER trigger the empty table"

# ── DISABLE, DROP, DO ────────────────────────────────────────────────────────
ok "$(q "ALTER TABLE item DISABLE TRIGGER item_touch" "UPDATE item SET note = 'm' WHERE id = 2" "SELECT updated FROM item WHERE id = 2" \
        "ALTER TABLE item ENABLE TRIGGER item_touch" "UPDATE item SET note = 'k' WHERE id = 2" "SELECT updated FROM item WHERE id = 2")" \
   "4 5" "DISABLE TRIGGER stops it, ENABLE brings it back"
ok "$(err "DROP FUNCTION touch()")" \
   "ERROR:  2BP01: cannot drop function touch() because other objects depend on it DETAIL:  trigger item_touch on table item depends on function touch() HINT:  Use DROP ... CASCADE to drop the dependent objects too." \
   "DROP FUNCTION refused while a trigger runs it"
ok "$(err "SELECT bump()" | cut -c1-63)" "ERROR:  0A000: trigger functions can only be called as triggers" \
   "a trigger function called from a query"
ok "$(err "DROP TRIGGER nope ON item")" 'ERROR:  42704: trigger "nope" for table "item" does not exist' "DROP TRIGGER of none"
ok "$(err "DO \$\$ DECLARE n int := 2; BEGIN n := n * 3; RAISE NOTICE 'x % %', n, NULL; END \$\$")" \
   "NOTICE:  00000: x 6 <NULL> DO" "DO with a variable and RAISE NOTICE"

# ── a restart, pg_dump ───────────────────────────────────────────────────────
"$BIN" stop db >/dev/null 2>&1; "$BIN" start db >/dev/null 2>&1
sql_ready "$P" || { echo "  FAIL: the runtime does not answer after its restart"; exit 1; }
ok "$(q "UPDATE item SET note = 'r' WHERE id = 2" "SELECT updated FROM item WHERE id = 2" "SELECT n FROM counts WHERE k = 'stmt:STATEMENT'" \
        "SELECT count(*) FROM pg_trigger")" "6 7 17" "a restart keeps the triggers and their functions"
if why=$(pg_dump_unfit); [ -n "$why" ]; then
    echo "  SKIP: pg_dump of the triggers and its restore: $why"
else
    DUMP=$(timeout 60 "$(pg_tool pg_dump)" "host=127.0.0.1 port=$P user=postgres dbname=postgres" 2>"$T/dump.err")
    ok "$(grep -c '^CREATE FUNCTION public\.' <<<"$DUMP") $(grep -c '^CREATE TRIGGER ' <<<"$DUMP")" "11 17" \
       "pg_dump writes each function and each trigger"
    q "CREATE DATABASE restored" >/dev/null
    timeout 60 "$PSQL" -X -q -v ON_ERROR_STOP=1 "host=127.0.0.1 port=$P user=postgres dbname=restored" <<<"$DUMP" >"$T/restore.out" 2>&1
    ok "$? $(DB=restored q "UPDATE item SET note = 'z' WHERE id = 2" "SELECT updated FROM item WHERE id = 2" "SELECT count(*) FROM pg_trigger")" \
       "0 7 17" "the dump restores them, and they fire"
    grep -m3 -B2 'ERROR' "$T/restore.out" | sed 's/^/    restore: /'
fi

echo ""
echo "=== Results: $PASS/$TOTAL passed ==="
[ $FAIL -eq 0 ]
