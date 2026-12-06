#!/bin/bash
# Roles and privileges as Postgres keeps them: the same statements run by the same roles against the sql runtime and
# against a Postgres of this machine, every answer psql prints compared -- the errors (permission denied, dependent
# privileges, SET ROLE), \dp's ACLs, \du's attributes, has_*_privilege -- and catalog roles signing in by SCRAM.
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"

[ -n "$(pg_bin)" ] || { echo "  SKIP: a Postgres install is required"; exit 0; }
PSQL="$(pg_bin)/psql"

daemon_isolate sqldb_privileges
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE + 1961))
PGP=$((SL_PORT_BASE + 1962))

PASS=0; FAIL=0; TOTAL=0
trap 'pg_stop; daemon_stop' EXIT

echo "=== Integration: roles and privileges against Postgres ==="
pg_start "$PGP" || { echo "  FAIL: Postgres did not start"; exit 1; }

# The runtime's admin carries Postgres' superuser name, so owners and grantors read the same on both sides.
sql_users "$T/users" postgres postgres || { echo "  FAIL: no users line written"; exit 1; }
sed -i 's/$/ admin/' "$T/users"
chmod 600 "$T/users"
daemon_start "$BIN"
"$BIN" create sql db -p "$P" --users "$T/users" --dir "$T/db" -s >/dev/null 2>&1 || { echo "  FAIL: the runtime did not start"; exit 1; }
sql_ready "$P" || { echo "  FAIL: the runtime does not answer"; exit 1; }

declare -A PW=([postgres]=postgres [alice]=pw-alice [bob]=pw-bob [carol]=pw-carol [erin]=pw-erin)

# One psql run as `user` against port `port`: aligned output, errors with their DETAIL and HINT.
run_as() {
    local port=$1 user=$2; shift 2
    local a=()
    for s in "$@"; do a+=(-c "$s"); done
    PGPASSWORD="${PW[$user]}" PGCONNECT_TIMEOUT=5 timeout 30 "$PSQL" -X -q \
        "host=127.0.0.1 port=$port user=$user dbname=${DB:-postgres} sslmode=disable" "${a[@]}" 2>&1
}

# The statements as `user` on both; the answers must be the same text.
step() {
    local user=$1 want got
    shift
    want=$(run_as "$PGP" "$user" "$@")
    got=$(run_as "$P" "$user" "$@")
    TOTAL=$((TOTAL+1))
    if [ "$got" = "$want" ]; then
        PASS=$((PASS+1)); echo "  PASS: [$user] $*"
    else
        FAIL=$((FAIL+1)); echo "  FAIL: [$user] $*"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'
    fi
}

step postgres "CREATE ROLE alice LOGIN PASSWORD 'pw-alice'" "CREATE ROLE bob LOGIN PASSWORD 'pw-bob'" \
    "CREATE ROLE readers" "CREATE ROLE carol LOGIN PASSWORD 'pw-carol'"
step postgres "CREATE ROLE alice" "CREATE ROLE pg_mine" "CREATE ROLE none"
step postgres '\du alice' '\du readers'
step postgres "SELECT rolname, rolsuper, rolinherit, rolcanlogin, rolconnlimit FROM pg_roles WHERE rolname IN ('alice', 'bob', 'readers') ORDER BY 1"
step postgres "SELECT rolpassword LIKE 'SCRAM-SHA-256\$4096:%' FROM pg_authid WHERE rolname = 'alice'"

# A wrong password is refused for a catalog role as for Postgres' own.
want=$(PGPASSWORD=nope "$PSQL" -X -q -c 'SELECT 1' "host=127.0.0.1 port=$PGP user=alice dbname=postgres sslmode=disable" 2>&1 | sed 's/.*FATAL/FATAL/')
got=$(PGPASSWORD=nope "$PSQL" -X -q -c 'SELECT 1' "host=127.0.0.1 port=$P user=alice dbname=postgres sslmode=disable" 2>&1 | sed 's/.*FATAL/FATAL/')
TOTAL=$((TOTAL+1))
if [ "$got" = "$want" ]; then PASS=$((PASS+1)); echo "  PASS: a wrong password of a catalog role"; else FAIL=$((FAIL+1)); echo "  FAIL: wrong password"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'; fi

# public gives PUBLIC USAGE alone, as since Postgres 15: a table there is a GRANT's.
step alice "CREATE TABLE early (id int)"
step postgres '\dn+ public'
# A database's owner owns its public through pg_database_owner, as examples/sql/tenants.sh needs.
step postgres "CREATE DATABASE carols OWNER carol"
DB=carols step carol "CREATE TABLE mine (id int)" "SELECT has_schema_privilege('public', 'CREATE')"
DB=carols step bob "CREATE TABLE theirs (id int)" "SELECT has_schema_privilege('public', 'CREATE'), has_schema_privilege('public', 'USAGE')"
# A table handed to the database's owner: it may make tables in public, so it may be given one there.
DB=carols step postgres "GRANT CREATE ON SCHEMA public TO bob" "GRANT carol TO bob"
DB=carols step bob "CREATE TABLE theirs (id int)" "ALTER TABLE theirs OWNER TO carol" "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname = 'theirs'"
# What a role holds in another database keeps it, counted as Postgres counts what it cannot describe from here.
DB=carols step bob "CREATE TABLE again (id int)"
step postgres "DROP ROLE bob"
DB=carols step postgres "DROP TABLE again" "REVOKE carol FROM bob"
step postgres "DROP ROLE bob"
DB=carols step postgres "REVOKE CREATE ON SCHEMA public FROM bob"
step postgres "GRANT CREATE ON SCHEMA public TO PUBLIC"
step alice "CREATE TABLE t (id serial PRIMARY KEY, v text)" "INSERT INTO t (v) VALUES ('x')"
step bob "SELECT * FROM t"
step bob "SELECT EXISTS (SELECT 1 FROM t)"
step bob "COPY t TO STDOUT"
step bob "COPY t FROM STDIN" </dev/null
step bob "TRUNCATE t"
step bob "DROP TABLE t"
step bob "SELECT * FROM pg_authid"
step alice "GRANT SELECT ON t TO readers"
step postgres "GRANT readers TO bob"
step bob "SELECT v FROM t"
step bob "INSERT INTO t (v) VALUES ('y')"
step alice "GRANT INSERT ON t TO bob"
step bob "INSERT INTO t (v) VALUES ('y')"
step alice "GRANT USAGE ON SEQUENCE t_id_seq TO bob"
step bob "INSERT INTO t (v) VALUES ('y')"
step alice '\dp t' '\dp t_id_seq'
step bob "SELECT has_table_privilege('t', 'SELECT'), has_table_privilege('t', 'UPDATE'), has_sequence_privilege('t_id_seq', 'USAGE'), pg_has_role('readers', 'MEMBER'), pg_has_role('readers', 'USAGE')"
step bob "SELECT has_table_privilege('t', 'FLY')"
step bob "GRANT SELECT ON t TO carol"
step alice "GRANT UPDATE ON t TO bob WITH GRANT OPTION"
step bob "GRANT UPDATE ON t TO carol"
step alice '\dp t'
step alice "REVOKE GRANT OPTION FOR UPDATE ON t FROM bob"
step alice "REVOKE GRANT OPTION FOR UPDATE ON t FROM bob CASCADE" '\dp t'
step alice "REVOKE ALL ON t FROM readers" '\dp t'
step alice "GRANT USAGE ON t TO bob"
step alice "GRANT ALL ON t TO carol" '\dp t'
step alice "REVOKE ALL ON t FROM alice" '\dp t'
step alice "SELECT * FROM t"
step alice "GRANT ALL ON t TO alice"

# A view reads with its owner's rights.
step alice "CREATE VIEW vt AS SELECT v FROM t" "REVOKE ALL ON t FROM carol"
step carol "SELECT count(*) FROM vt"
step alice "GRANT SELECT ON vt TO carol"
step carol "SELECT count(*) FROM vt"
step carol "SELECT count(*) FROM t"

# Schemas: USAGE to look inside, CREATE to make there.
step postgres "CREATE SCHEMA s" "CREATE TABLE s.u (x int)" "GRANT SELECT ON s.u TO PUBLIC"
step bob "SELECT * FROM s.u"
step bob "CREATE TABLE s.mine (x int)"
step postgres "GRANT USAGE ON SCHEMA s TO bob"
step bob "SELECT * FROM s.u"
step bob "CREATE TABLE s.mine (x int)"
step postgres "GRANT CREATE ON SCHEMA s TO bob" "SELECT nspacl FROM pg_namespace WHERE nspname = 's'"
step bob "CREATE TABLE s.mine (x int)"
step postgres "GRANT SELECT ON ALL TABLES IN SCHEMA s TO carol" '\dp s.*'

# SET ROLE: only to a role one is a member of.
step bob "SET ROLE alice"
step bob "SET ROLE readers" "SELECT current_user, session_user" "INSERT INTO t (v) VALUES ('z')"
step bob "SET ROLE readers" "RESET ROLE" "SELECT current_user"

# Owners: OWNER TO a role one can SET ROLE to; the ACL follows.
step alice "ALTER TABLE t OWNER TO bob"
step postgres "ALTER TABLE t OWNER TO bob" '\dp t'
step postgres "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname IN ('t', 't_id_seq') ORDER BY relname"
# A type's owner is its maker's, then OWNER TO's, in pg_type as in what pg_dump writes from it.
step postgres "CREATE TYPE feel AS ENUM ('a')" "CREATE DOMAIN pos AS int CHECK (VALUE > 0)" "CREATE TYPE pair AS (a int)" \
    "SELECT typname, pg_get_userbyid(typowner) FROM pg_type WHERE typname IN ('feel', '_feel', 'pos', 'pair') ORDER BY 1"
step postgres "ALTER TYPE feel OWNER TO bob" "ALTER DOMAIN pos OWNER TO bob" \
    "SELECT typname, pg_get_userbyid(typowner) FROM pg_type WHERE typname IN ('feel', '_feel', 'pos', '_pos') ORDER BY 1"
step alice "ALTER TYPE feel OWNER TO alice"

# Membership.
step postgres "GRANT readers TO carol WITH ADMIN OPTION"
step carol "GRANT readers TO alice"
step alice "GRANT readers TO carol"
step postgres "GRANT bob TO readers"
step postgres "GRANT readers TO bob"
step postgres "SELECT r.rolname, m.rolname, a.admin_option FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid JOIN pg_roles m ON m.oid = a.member WHERE r.rolname !~ '^pg_' ORDER BY 1, 2"
step postgres "REVOKE readers FROM alice" "REVOKE readers FROM nobody"

# Dropping a role that owns or holds anything: the DETAIL's lines in any order, as Postgres lists them in the order
# its dependency rows were written.
want=$(run_as "$PGP" postgres "DROP ROLE bob" | sed 's/^DETAIL:  //' | sort)
got=$(run_as "$P" postgres "DROP ROLE bob" | sed 's/^DETAIL:  //' | sort)
TOTAL=$((TOTAL+1))
if [ "$got" = "$want" ]; then PASS=$((PASS+1)); echo "  PASS: DROP ROLE of a role that owns"; else FAIL=$((FAIL+1)); echo "  FAIL: DROP ROLE of a role that owns"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'; fi
step postgres "REASSIGN OWNED BY bob TO alice" "DROP OWNED BY bob" "DROP ROLE bob"
step postgres "SELECT typname, pg_get_userbyid(typowner) FROM pg_type WHERE typname IN ('feel', 'pos') ORDER BY 1"
step postgres "DROP ROLE IF EXISTS bob" "DROP ROLE bob"
step postgres "SELECT count(*) FROM t"

# CREATEROLE: a role that makes others administers them.
step alice "CREATE ROLE dave"
step postgres "ALTER ROLE alice CREATEROLE"
step alice "CREATE ROLE dave" "CREATE ROLE eve SUPERUSER" "ALTER ROLE dave LOGIN" "ALTER ROLE dave SUPERUSER"
step alice "ALTER ROLE dave RENAME TO dan" "ALTER ROLE alice RENAME TO al"
step postgres "SELECT rolname FROM pg_roles WHERE rolname IN ('dan', 'dave') ORDER BY 1"

# A role's own settings apply when it signs in.
step postgres "ALTER ROLE carol SET search_path TO s, public" "ALTER ROLE carol SET work_mem = '8MB'"
step carol "SHOW search_path" "SHOW work_mem"
step postgres "ALTER ROLE carol RESET work_mem" "SELECT rolconfig FROM pg_roles WHERE rolname = 'carol'"

# CONNECT taken from PUBLIC keeps a role without it out.
step postgres "REVOKE CONNECT ON DATABASE postgres FROM PUBLIC"
want=$(run_as "$PGP" carol "SELECT 1" | sed 's/.*FATAL/FATAL/')
got=$(run_as "$P" carol "SELECT 1" | sed 's/.*FATAL/FATAL/')
TOTAL=$((TOTAL+1))
if [ "$got" = "$want" ]; then PASS=$((PASS+1)); echo "  PASS: CONNECT revoked"; else FAIL=$((FAIL+1)); echo "  FAIL: CONNECT revoked"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'; fi
step postgres "GRANT CONNECT ON DATABASE postgres TO carol"
step carol "SELECT current_user"

# NOLOGIN.
want=$(PGPASSWORD=x "$PSQL" -X -q -c 'SELECT 1' "host=127.0.0.1 port=$PGP user=readers dbname=postgres sslmode=disable" 2>&1 | sed 's/.*FATAL/FATAL/')
got=$(PGPASSWORD=x "$PSQL" -X -q -c 'SELECT 1' "host=127.0.0.1 port=$P user=readers dbname=postgres sslmode=disable" 2>&1 | sed 's/.*FATAL/FATAL/')
TOTAL=$((TOTAL+1))
if [ "$got" = "$want" ]; then PASS=$((PASS+1)); echo "  PASS: a NOLOGIN role"; else FAIL=$((FAIL+1)); echo "  FAIL: a NOLOGIN role"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'; fi

# Roles and a database's rights are the runtime's: a role made in one database signs in to another, and CONNECT is
# each database's own.
step postgres "CREATE DATABASE other"
DB=other step postgres "CREATE ROLE erin LOGIN PASSWORD 'pw-erin'"
DB=other step erin "SELECT current_user, current_database()"
step postgres "REVOKE CONNECT ON DATABASE other FROM PUBLIC" \
    "SELECT datname, datacl FROM pg_database WHERE datname IN ('postgres', 'other') ORDER BY 1"
want=$(DB=other run_as "$PGP" erin "SELECT 1" | sed 's/.*FATAL/FATAL/')
got=$(DB=other run_as "$P" erin "SELECT 1" | sed 's/.*FATAL/FATAL/')
TOTAL=$((TOTAL+1))
if [ "$got" = "$want" ]; then PASS=$((PASS+1)); echo "  PASS: CONNECT is the database's own"; else FAIL=$((FAIL+1)); echo "  FAIL: CONNECT is the database's own"; diff <(echo "$want") <(echo "$got") | sed 's/^/    /'; fi
step postgres "GRANT CONNECT ON DATABASE other TO erin" "SELECT has_database_privilege('erin', 'other', 'CONNECT')"
DB=other step erin "SELECT current_database()"
step postgres "DROP ROLE erin"
step postgres "REVOKE CONNECT ON DATABASE other FROM erin" "DROP ROLE erin" "DROP DATABASE other"

echo ""
echo "=== $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
