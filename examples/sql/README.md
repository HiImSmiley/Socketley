# sql

A database that speaks Postgres: psql, pg_dump, the drivers and the ORMs connect to it as they connect to Postgres 18.
The runtime keeps its databases itself (`--dir`), one thread per shard, its pages in `--cache`.

| file | what it shows |
|---|---|
| `start.sh` | a runtime with SCRAM users, a database, a table, psql at its address, the verbs that look inside |
| `tenants.sh` | a database per customer on four shards, each tenant a role that reaches only its own |
| `django.sh` | a Django project migrated and served against the runtime, with Django's own settings |
| `rules.lua` | the runtime's own script: a table kept append-only, slow reports given a deadline, an address refused |
| `orders.lua` | a server's script writing orders through `socketley.sql`: a query, a batch kept whole or not at all, NOTIFY |

Run each from this directory with a daemon running. Every script says at its top what it needs.
