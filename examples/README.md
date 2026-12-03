# Socketley Examples

This directory contains practical examples demonstrating all features of socketley.

## Directory Structure

```
examples/
├── basic/          # Getting started, minimal setups
├── server-client/  # Server-client communication patterns
├── server/         # Server flags, and the Lua handlers you attach to one
├── proxy/          # HTTP/TCP proxy configurations
├── cache/          # Caching, persistence, sharding
├── storage/        # A storage runtime reached from a script, and its hooks
├── mqtt/           # An MQTT broker, and servers that publish through one
├── dns/            # A resolver that blocks ads for the LAN, beside a name server
├── mail/           # A mail server for a domain, its filters and its script
├── mcp/            # An MCP server an AI client asks, its tools in a script
├── web/            # A static site, and a deploy that swaps releases with no restart
├── stream/         # A Kafka-compatible event log: shop events, MQTT history, CDC, a cluster, exactly once, tiering, mirrors, NATS
├── search/         # Product search over the Meilisearch API: typos, facets, sorting, a browser's key;
│                   # an InstantSearch front, Laravel Scout's settings, indexes declared with --schema,
│                   # callbacks, an idp's accounts searching their own notes, four shards
├── sql/            # A database that speaks Postgres: psql and the verbs, a database per tenant, Django, its rules, socketley.sql
├── mesh/           # A private WireGuard network: a coordination, a server that joins it, an ESP32 as a member
├── lua-config/     # Lua configuration and scripting
├── cluster/        # Several daemons discovering each other
├── managed/        # Binaries the daemon supervises, via `socketley add`
├── udp/            # UDP server/client examples
├── advanced/       # Complex multi-runtime setups
└── projects/       # Complete systems you can run, not single features
```

## Quick Start

1. **Ensure the daemon is running.** When installed via package, it runs as a systemd service automatically. In dev mode, start it manually: `./bin/Release/socketley daemon &`

2. **Choose an example** and follow its README.

3. **Clean up** when done:
   ```bash
   socketley ls             # See all runtimes
   socketley stop <name>    # Stop each runtime
   socketley remove <name>  # Remove each runtime
   ```

## Examples Overview

### Basic
- `01-hello-server.sh` - Your first server
- `02-hello-client.sh` - Your first client
- `03-combined.sh` - Server + client together

### Server-Client
- `echo-server.sh` - Echo server pattern
- `broadcast.sh` - One-to-many messaging
- `bidirectional.sh` - Full duplex communication
- `modes.sh` - in/out/inout message modes
- `tls-client.sh` - a client that dials its target over TLS, with the chain and
  the host name verified; also mutual TLS and what is refused

### Server
- `sharded-server.sh` - `--shards N` on a server: N worker processes on one
  port through `SO_REUSEPORT`, still one runtime, with or without `--lua`;
  shows what crosses a shard boundary and what stays per shard
- `tls-server.sh` - TLS on a server listener, plus mutual TLS; also shows what
  is refused (any incomplete key pair)
- `auth-token.lua`, `auth-ip-allowlist.lua` - connection authorisation
- `rate-limit.lua`, `session-ids.lua`, `websocket-session.lua` - per-connection state
- `upstream-hub.lua`, `service-discovery.lua` - upstream and discovery patterns
- `http-dashboard.lua` - HTTP + WebSocket dashboard, serving `http-dashboard/`
- `redis-session.lua` - distributed sessions against an **external** Redis via
  `redis-lua`; needs a luarocks install, and an unresolvable `require` fails the
  script load so the runtime never serves
- `message-counter.lua` - counting in `on_message`, and what its own rate figure
  is worth given `os.time()` resolves to one second
- `README.md` - what each of the above is, and the handler-vs-configuration trap

### Proxy
- `http-proxy.sh` - Basic HTTP reverse proxy
- `load-balancer.sh` - Round-robin load balancing
- `group-discovery.sh` - Dynamic backends with `@group` discovery
- `tcp-proxy.sh` - Raw TCP byte forwarding
- `tls-proxy.sh` - TLS on both legs: the proxy's own listener, and an
  `https://` backend whose chain and name are verified
- `multi-backend.lua` + `multi-backend-handler.lua` - Method- and path-based
  backend selection. Needs `--strategy lua`; the config sets it
- `php-site.sh` - A PHP site: php-fpm by FastCGI for the scripts, the proxy
  itself for the files, `index.php` as the front controller

### Cache
- `basic-cache.sh` - In-memory key-value store
- `persistent-cache.sh` - Cache with file persistence
- `tls-cache.sh` - TLS on a cache listener, RESP and the line protocol over it, and mutual TLS with `--ca`
- `cache-integration.lua` + `cache-integration-handler.lua` - A cache as shared
  state, reached by a server's clients over `--cache`
- `sharded-cache.sh` - `--shards N` on a cache: N worker processes on one port,
  and still ONE keyspace — a key belongs to the shard its hash falls to, and a
  command naming another shard's key is answered by that shard. Shows the
  keyspace-wide commands answering for the runtime, the per-shard dumps, and a
  restart at a different shard count with every key still there

### Storage
- `storage-from-a-script.lua` - a server whose `save`, `load` and `list`
  commands keep their notes as objects in a storage runtime, through
  `socketley.storage`
- `storage-hooks.lua` - policy and an audit trail on a storage runtime: its
  hooks refuse what another storage's rules name, and write each change to an
  audit bucket there

### MQTT
- `broker.sh` - a broker with a password file, read and write rules, a
  WebSocket port and sessions kept across restarts, whose sensors' readings
  also go to a cache's stream
- `game-moves.lua` - a server that checks a game's moves and hands them to a
  broker, where each player's session keeps them while the player is away
- `presence.lua` - who is online, published retained on connect and
  disconnect, and devices that sign in with a token of their own

### Mail
- `server.sh` - a mail server for a domain: a dns runtime given its MX, SPF,
  DKIM, DMARC and SRV records, the users of an idp runtime with mailboxes in a
  storage runtime, submission, IMAP on every shard, ManageSieve and a blocklist
- `filter.sieve` - a user's Sieve filter: mailing lists into their own folders,
  a vacation reply and flags, put with `socketley mail m sieve`
- `orders.lua` - a mail runtime's script: mail to an address no mailbox has is
  published to a broker and its sender answered
- `campaign.sh` + `autumn.html` - an advertisement to a db runtime's customers,
  each filled with their name and code, the logo inside the message, a link to
  unsubscribe of their own, checked on the first and paced

### Lua Config
Each of these is a **pair**: a configuration read by the CLI, and a handler
loaded by the daemon. A callback written in the configuration is never loaded
and never called — see `lua-config/README.md`.

- `simple-config.lua` + `simple-config-handler.lua` - Basic Lua configuration
- `callbacks.lua` + `callbacks-handler.lua` - Event callbacks (on_start,
  on_stop, on_message, on_send)
- `custom-routing.lua` + `custom-routing-handler.lua` - Lua-based proxy routing
- `full-setup.lua` + `full-setup-handler.lua` - Complete orchestration
- `callbacks-connect.lua` - A handler on its own, attached with
  `create ... --lua`

### Managed External Runtimes
`socketley add` registers a binary you built yourself, and the daemon then
supervises it like any other runtime. Most of the programs here are plain
sockets — only the two marked below reach for the SDK wrapper.

- `echo-service.cpp` - Minimal C++ echo server, plain sockets
- `01-add-and-run.sh` - Register and start a managed binary
- `02-auto-restart.sh` - Daemon auto-restarts crashed binaries
- `03-stop-start-cycle.sh` - Full lifecycle: add, stop, start, remove
- `chat-server.cpp` - Chat server using wrapper API (`socketley::server`)
- `04-managed-chat.sh` - Managed chat with auto-restart demo
- `counter-server.cpp` - Per-connection counter using wrapper API
- `05-managed-counter.sh` - Managed counter with stop/start lifecycle

### UDP
- `udp-echo.sh` - Fire-and-forget UDP messaging

### Projects
Complete little systems rather than one flag each. Every one of these runs on its
own daemon, on its own socket, and removes what it made on the way out.

- `link-shortener/` - a TLS gateway in front of an HTTP API. Exercises
  `on_http_request`, TLS termination, health checks, a circuit breaker and
  retries, and states plainly what it cannot do: the links live in a Lua table,
  so they do not survive a restart and would not survive `--shards` either
- `chat-room/` - a browser chat where one runtime on one port serves the page,
  the WebSocket and a plain TCP client, and the handler does not know which is
  which. Ships its own RFC 6455 client so `run.sh` can verify the socket without
  a browser

### Cluster
- `docker-compose.yml` - three daemons in three containers sharing a volume;
  this is the real shape of cluster mode
- `01-local-cluster.sh` - the same topology **simulated** on one machine, which
  is why every command in it carries its own `SOCKETLEY_SOCKET`
- `README.md` - what discovery resolves, and what it is not (no leader, no
  quorum, and a partition nobody reports)

### Advanced
- `io-tuning.sh` - `--cpus`: where a runtime's I/O runs, and why the set is
  chosen on the daemon rather than per runtime
- `microservices.lua` + `microservices-handler.lua` - Microservice architecture
- `high-availability.lua` + `high-availability-handler.lua` - HA with failover
- `logging-pipeline.lua` + `logging-pipeline-handler.lua` - Centralized logging
- `development-env.lua` + `development-env-handler.lua` - Development stack
- `game-routing.lua` + `game-routing-handler.lua` - A lobby that creates and
  routes to sub-servers. The lobby needed `daemon_process = true` and no longer
  does; see the file
  for why

### Your own daemon and your own runtimes (SDK)
- `sdk/examples/custom-daemon/` - one binary that is both: it serves the socket
  the ordinary CLI dials, and the supervisor execs it again as the worker for a
  runtime type it registers itself. Whoever binds the socket is the daemon
- `sdk/examples/nosql-runtime/` - a document store as a runtime type, with the
  measurement that matters: rewriting the file per write cost 11.5x, so the
  journal is buffered and drained on a tick

### Registered Types (SDK)
- `sdk/examples/custom-type/` - a runtime type of your own: a TOML manifest the
  daemon reads (name, worker binary, config-key schema) plus a worker built
  with `<socketley/worker.h>`. The daemon never loads your code — it forks and
  execs the binary like its own workers. See REGISTERED TYPES in `man socketley`
