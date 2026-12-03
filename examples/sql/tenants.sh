#!/usr/bin/env bash
# A database per customer: four shards each own some of them, a connection lands on the shard of the database it
# names, and each tenant's role reaches its own database alone.
#
#   bash tenants.sh      needs psql; run start.sh first for alice's users file
set -euo pipefail

D=/etc/socketley
socketley create sql tenants -p 5433 --users $D/app.users --dir /var/lib/socketley/tenants --shards 4 -s

export PGPASSWORD=change-me
# The shards answer 57P03 (starting up) until each has opened its databases.
until psql -X -Atq "host=127.0.0.1 port=5433 user=alice dbname=postgres" -c "SELECT 1" >/dev/null 2>&1; do sleep 0.2; done
admin() { psql -X -q "host=127.0.0.1 port=5433 user=alice dbname=${2:-postgres}" -c "$1"; }
for t in acme globex initech umbrella; do
    admin "CREATE ROLE $t LOGIN PASSWORD '$t-secret'"
    admin "CREATE DATABASE $t OWNER $t"
    admin "REVOKE CONNECT ON DATABASE $t FROM PUBLIC"
    PGPASSWORD=$t-secret psql -X -q "host=127.0.0.1 port=5433 user=$t dbname=$t" \
        -c "CREATE TABLE invoice (id bigserial PRIMARY KEY, total numeric(12,2), issued date DEFAULT current_date)" \
        -c "INSERT INTO invoice (total) SELECT (random() * 1000)::numeric(12,2) FROM generate_series(1, 100)"
done

# Another tenant's database refuses the connection (42501).
PGPASSWORD=acme-secret psql -X "host=127.0.0.1 port=5433 user=acme dbname=globex" -c "SELECT 1" || true

# Which shard owns which database, and its size; a checkpoint of one tenant.
socketley tenants databases
socketley tenants checkpoint acme
