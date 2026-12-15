# Socketley

**One binary. Twenty network services. Each one command away.**

A Linux daemon whose runtimes are a Redis-compatible cache, a Postgres-compatible SQL database, a Kafka-compatible
event log, S3 storage, search, mail, sign-in, DNS, MQTT, a WireGuard mesh, proxies, websites, metrics and MCP servers.
Each one runs in a supervised process of its own on an io_uring event loop, spreads over
every core with `--shards`, takes its logic in Lua, and comes back after a reboot.

No new client to learn: `redis-cli`, `psql`, `kcat`, `aws s3`, `mosquitto_pub`, `dig`, Thunderbird and Tailscale talk
to it as to the real thing.

<a href="https://hiimsmiley.github.io/Socketley/#/bench"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/bench-dark.svg">
  <img alt="socketley against the server each runtime replaces, geometric mean over every benchmark row" src="docs/img/bench-light.svg">
</picture></a>

Each tile: the geometric mean over every benchmark row of that runtime, at one core and at four, each row against the
strongest competitor in it. Same machine, same cores, same clients, same durability.

**[Docs](https://hiimsmiley.github.io/Socketley/)** · [Benchmarks](https://hiimsmiley.github.io/Socketley/#/bench) ·
[Flags](https://hiimsmiley.github.io/Socketley/#/flags) · [Lua](https://hiimsmiley.github.io/Socketley/#/lua) ·
[Changelog](CHANGELOG.md)

```bash
socketley create cache kv -p 6379 --resp -s                     # redis-cli -p 6379
socketley create sql pg --users pg.users -s                     # psql -h localhost -U alice
socketley create stream events -p 9092 --users stream.users -s  # kcat -b localhost:9092
socketley create web site -p 8080 --root /srv/site --lua-pages -s
socketley create proxy edge -p 443 --acme example.com --backend 127.0.0.1:8080 -s   # certificates included
socketley ls
```

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/HiImSmiley/Socketley/main/install.sh | sudo sh   # Debian, Ubuntu
sudo socketley update                                                                          # later releases
```

From source (Linux 5.19+, GCC 12+): `bash scripts/install-from-source.sh`. Packages for amd64 and arm64.

## What it replaces

| Runtime | What it is | Instead of |
|---|---|---|
| [`cache`](https://hiimsmiley.github.io/Socketley/#/rt/cache) | Redis protocol: all data types, streams, pub/sub, JSON, search, time series, vector sets, replication | Redis, Valkey |
| [`sql`](https://hiimsmiley.github.io/Socketley/#/rt/sql) | SQL database for Postgres and MySQL clients, drivers and ORMs | PostgreSQL |
| [`stream`](https://hiimsmiley.github.io/Socketley/#/rt/stream) | Durable event log on the Kafka protocol: groups, transactions, a cluster, tiered storage | Kafka, Redpanda |
| [`storage`](https://hiimsmiley.github.io/Socketley/#/rt/storage) | S3 with versioning, replication, a web drive, a media library and git | MinIO |
| [`search`](https://hiimsmiley.github.io/Socketley/#/rt/search) | Full-text, faceted, geo and vector search: Meilisearch, Elasticsearch and Typesense APIs | Meilisearch, Elasticsearch |
| [`db`](https://hiimsmiley.github.io/Socketley/#/rt/db) | JSON documents over HTTP with indexes, queries, replicas and backups | MongoDB, PocketBase |
| [`web`](https://hiimsmiley.github.io/Socketley/#/rt/web) | Static sites, `.lua` pages, PHP through php-fpm | nginx |
| [`proxy`](https://hiimsmiley.github.io/Socketley/#/rt/proxy) | HTTP and TCP reverse proxy, TLS and HTTP/2 entrance with ACME | HAProxy, nginx |
| [`server`](https://hiimsmiley.github.io/Socketley/#/rt/server) | TCP, UDP, WebSocket and HTTP on one port, answered by Lua | Node.js, Go |
| [`client`](https://hiimsmiley.github.io/Socketley/#/rt/client) | Outbound connections that reconnect, for consumers, load and bridges | socat, tcpkali |
| [`mail`](https://hiimsmiley.github.io/Socketley/#/rt/mail) | SMTP, IMAP, POP3, JMAP and webmail | Postfix + Dovecot |
| [`idp`](https://hiimsmiley.github.io/Socketley/#/rt/idp) | OpenID Connect with passkeys, 2FA, app passwords and SSH certificates | Keycloak |
| [`dns`](https://hiimsmiley.github.io/Socketley/#/rt/dns) | Authoritative and resolver: DNSSEC, blocklists, DoT, DoH | NSD, Knot |
| [`mqtt`](https://hiimsmiley.github.io/Socketley/#/rt/mqtt) | MQTT 3.1 to 5.0 on TCP, TLS and WebSocket | Mosquitto |
| [`mesh`](https://hiimsmiley.github.io/Socketley/#/rt/mesh) | WireGuard network through NAT; Tailscale clients join it | Tailscale, Headscale |
| [`tunnel`](https://hiimsmiley.github.io/Socketley/#/rt/tunnel) | Reach a machine without a public address through an edge | frp |
| [`sync`](https://hiimsmiley.github.io/Socketley/#/rt/sync) | A directory to and from a storage, one way or both | rclone, mc |
| [`metrics`](https://hiimsmiley.github.io/Socketley/#/rt/metrics) | Prometheus API and PromQL, alert rules, logs | Prometheus, VictoriaMetrics |
| [`shield`](https://hiimsmiley.github.io/Socketley/#/rt/shield) | One ban list for the host: XDP, block lists, traps, proof-of-work challenges | fail2ban, CrowdSec |
| [`mcp`](https://hiimsmiley.github.io/Socketley/#/rt/mcp) | MCP server whose tools are Lua functions | the MCP SDKs |

They are built to work together: the mail runtime keeps its mailboxes in a storage and signs users in through an idp,
the proxy gets certificates for every `--domain` and the dns runtime answers for them, the dashboard draws from a
metrics runtime.

## Pages that come with it

- **Dashboard** (`socketley dashboard`): every runtime live, its connections, throughput, logs and alerts
- **Drive and media library** over storage: thumbnails, films by season that remember where you stopped, share links,
  git, WebDAV
- **Webmail**: conversations, search, scheduled and undoable sending, Sieve filters
- **Sign-in and account**: passwords, passkeys, the second step, app passwords

Offline docs: `socketley --help`, `man socketley`.

## In your own program

Every runtime also runs inside your process, without the daemon: `libsocketley.so` with a C API, and
[Rust](sdk/rust) and [Node](sdk/node) bindings ([reference](https://hiimsmiley.github.io/Socketley/#/man/sdk)).
A web app with its own cache, in one thread:

```js
const { Engine } = require('socketley');
const engine = new Engine();                       // one thread, one io_uring ring
const kv = engine.runtime('cache', 'kv', '-p 8081').start();
const site = engine.runtime('web', 'site', '-p 8080 --root /srv/site');
site.handle('/api/count', () => kv.command('incr count'));
site.start();
```

## Under the hood

- one io_uring event loop per process, owned by one thread: requests batched into one submission, no thread hand-offs
- one worker process per runtime: a crash takes down that runtime, never the daemon, and it is restarted
- `--shards N`: N loops on N cores sharing one socket, with a mesh between them for what another shard owns
- hot paths read as machine code: instructions, cache lines, syscalls and copies per request, against what the work
  needs at least
- release packages built with profile-guided optimization, trained on every runtime the way its clients drive it

## Tested

- 1,500+ integration tests against a real daemon, driven by the real clients
- 40,000+ assertions
- 140 fuzz targets, 10,000+ corpus inputs
- every run twice: release, and ASan + UBSan with recovery off
- zero compiler warnings
- every test seen failing on its bug before it counts
- every release installed and exercised on Ubuntu 22.04 to 26.10 and Debian 12 and 13, amd64 and arm64
- benchmarks on the same cores with the same clients and durability as the tool they replace, 1 core against 1 and
  4 against 4

## License

Apache 2.0, see [LICENSE](LICENSE). Third-party components: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
