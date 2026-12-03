#!/usr/bin/env bash
# A sql runtime on 5432: its users from a file (SCRAM for psql and the drivers), its data in /var/lib/socketley/app.
#
#   bash start.sh        needs psql (postgresql-client 18 or older)
set -euo pipefail

D=/etc/socketley
# The password is read from stdin; --admin makes the account a superuser.
printf 'change-me\n' | socketley sql passwd $D/app.users alice --admin
chmod 600 $D/app.users

socketley create sql app -p 5432 --users $D/app.users --dir /var/lib/socketley/app --cache 512M -s

export PGPASSWORD=change-me
# The runtime answers 57P03 (starting up) until its databases are open.
until psql -X -Atq "host=127.0.0.1 port=5432 user=alice dbname=postgres" -c "SELECT 1" >/dev/null 2>&1; do sleep 0.2; done
psql "host=127.0.0.1 port=5432 user=alice dbname=postgres" -c "CREATE DATABASE shop"
psql "host=127.0.0.1 port=5432 user=alice dbname=shop" <<'SQL'
CREATE TABLE product (id serial PRIMARY KEY, name text NOT NULL, price numeric(10,2) CHECK (price >= 0), tags text[]);
INSERT INTO product (name, price, tags) VALUES ('Lamp', 39.90, '{light,home}'), ('Desk', 249.00, '{office}');
SELECT name, price FROM product WHERE 'home' = ANY (tags);
SQL

# What the runtime holds and does, without a client of your own.
socketley app databases
socketley app sessions
socketley app top --by time 10
# psql at the runtime's own address.
socketley app psql shop alice
