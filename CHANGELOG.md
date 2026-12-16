# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.2.6] - 2026-12-16

No refusal is new, and no setup needs a change.

### Fixed

- a runtime gives back the memory a large block took once it is freed. glibc had raised its bounds to twice the
  largest block freed, and a background or query thread kept what it freed for good. On a metrics runtime the shown
  figure came down from 20 MB to under 10 MB; storage holds 3.9 MB after a burst of 8 MB uploads, where it kept 6.5 MB.
  Every worker now pins the bounds at its read buffer, as `--read-buffer` already did;
- metrics gives back the buffers a long query grew (a 30-day raw read kept 8 MB) once the query is answered.

## [0.2.5] - 2026-12-16

No refusal is new, and no setup needs a change.

### Fixed

- the dashboard and the storage interface write a size in three digits in the unit its rounded figure falls in:
  99,999 bytes read "100.0 KB" and 999,999 bytes "1000 KB", now "100 KB" and "1.00 MB".

## [0.2.4] - 2026-12-16

No refusal is new, and no setup needs a change.

### Changed

- the dashboard's runtime table is one line a runtime: the type has a column of its own, the buttons are icons with
  their name on hover, and a click on a column's header sorts by it (a second turns it round; by name until then, the
  choice kept for the next visit);
- a dashboard page left open across an update loads the new page when the daemon's version changes, where it ran the
  old page's script against the new daemon.

### Fixed

- the dashboard's runtime table keeps its columns at every window width and every figure: the name column no longer
  takes half of a wide table, and a window narrower than the table scrolls it, where Firefox moved the columns;
- a shield's or a mesh node's memory reads what it holds, where it read 0: a worker with `CAP_BPF` or `CAP_NET_ADMIN`
  closes its `smaps_rollup` to the daemon, which now reads `statm` for it;
- `ls` no longer says "shield X is not running" beside a runtime whose shield runs, when the runtime had been idle
  since before the shield started.

## [0.2.3] - 2026-12-16

No refusal is new, and no setup needs a change. One figure reads lower: a runtime's memory.

### Changed

- the dashboard's memory figures and `socketley_runtime_memory_bytes` count what a runtime holds itself (the kernel's
  `Pss_Anon` and `Pss_Shmem`), no longer the files it maps: a metrics runtime that showed 105 MB holds 9.5 MB, the
  rest its block files read through `mmap` and the binary, pages the kernel drops when it needs the room. The share of
  mapped files is `mapped_bytes` in `/api/overview` and `/api/runtimes`, in the memory column's hover and on a
  runtime's memory tile.

### Fixed

- the dashboard's runtime table keeps its columns in place: a rate in "In / out" that grew shifted every column at the
  next poll;
- the packages ship their binaries stripped: 0.2.2's PGO build kept its symbols and the relocations kept for BOLT,
  136 MB of binary where 79 MB do (the 0.2.2 packages on GitHub were stripped after the build, this one builds so);
- the manual renders without a groff warning.

## [0.2.2] - 2026-12-15

Thirty-seven refusals are new, and a setup that relied on what they refuse needs a change:

- a proxy answers `502` where a backend's answer has a head no two readers frame alike (a `Content-Length` beside a
  `Transfer-Encoding`, two lengths that differ, `Content-Length: +5`, a folded field, a field name that is not a token,
  a status line without a three-digit code) and closes that backend connection; it relayed such an answer byte for
  byte before. A backend that sends both a length and `chunked` needs to send one;
- a proxy answers `CONNECT` over HTTP/1.1 with `405`, as it refused it over HTTP/2; it passed it to the backend before;
- `create`, `edit` and `import` refuse a flag, a value or a field with a control character in it (a line break, a
  carriage return, an escape) and name it; an mcp runtime's `--instructions` keeps its line breaks. A proxy's
  `--health-path` with a space in it is refused as well;
- `import` holds a field to what its flag is held to: a proxy's `health_path` begins with `/` and holds no space, a
  proxy's or a web runtime's `index` is a file name, a web runtime's `fallback` holds no `..`, a mail runtime's
  `dkim_selector` is lower-case letters, digits and hyphens; a document that says otherwise is refused and names
  the field, where it was taken;
- a daemon given a `--raft-name` with a control character in it does not start, and a Raft member takes no peer whose
  name or address holds one: the name is written into every member's log and `cluster placement`;
- a search runtime takes at most 100 searches in one `/multi-search` or `_msearch` request and 50 in a Typesense
  `multi_search` (Typesense's own `limit_multi_searches`); a request with more is answered `400`;
- the Elasticsearch API's `GET /` asks for a key where the runtime has keys, as `/version` of the Meilisearch API
  does: a health check that read it without one is answered `401` and reads `/health` instead;
- a search index that follows a storage or a mail runtime (`source=storage://`, `mail://`) gives an account its rights
  there only where both runtimes name the same `--idp`: an account of another idp finds nothing;
- a search key held to index patterns is held to them on `/render-template`, `POST /indexes/<uid>/fields` and
  `GET /tasks/events` too, and `documents/edit` by a key that is not the master key edits only the documents its
  `_acl` tokens open and leaves every `_acl` as it was;
- the storage drive's WebDAV locks are enforced: a client that writes what another
  client locked is answered `423 Locked`, where the lock was granted and ignored;
- the web interface, `?zip`, a drive's folder COPY and the media pages refuse an
  object that only its own ACL would let a user read, unless they can read that ACL;
- a credential whose secret is shorter than 20 characters does not sign in over SMB, and the log says so once:
  NTLM's proof gives such a password away to whoever records one sign-in;
- a storage runtime's SMB port closes a connection from an address on the Internet
  before it negotiates; only this machine, private networks and carrier or mesh
  addresses (100.64.0.0/10) are served;
- an mqtt broker's WebSocket port (`--ws`) answers `403` to a web page of another site: a browser names the page
  that opens the socket, and only a page of the broker's own host or of an origin `--origins` lists may open it,
  as a server's WebSocket is held. A web application served from another host than the broker needs
  `--origins https://<that host>`; a client that is no browser sends no origin and connects as before;
- a broker's `--persistent on` is refused: `--persistent` alone keeps its snapshot
  under the state directory, and `--persistent /path` names a file of its own
  (in a setup's Lua, `persistent = true` and `persistent = "/path"`);
- `socketley.cache.command` sends to a cache runtime alone: a script that names a
  runtime of another type is answered nil and the reason, and that runtime is not
  sent the bytes;
- a registered type's manifest naming a key the state file writes for any type (a stream's `notify_targets`, a
  dns runtime's `zones`, `storage`, `credentials` and the rest) is refused at `create`: its field was written back
  under that name and read as the other type's;
- the runtimes that answer HTTP on a port of their own (idp, db, mcp, metrics, web,
  search, a stream's `--web`, a resolver's `--doh`) close a request that is not
  whole 10 seconds after its first byte (one second more per 4 KiB it brought,
  answered `408`), and let one address have at most a sixteenth of their
  connections, never fewer than 64, waiting to finish their first request's head.
  A connection that has sent a whole head counts for nothing, so clients behind
  one proxy or NAT are not held to it, and this machine's own address never is;
- an idp's `GET /users` and `GET /groups` take the access token of a client of
  `--clients` alone (`403` for a token made for a resource server or for an
  application known only by its metadata address), and one account holds at most
  64 authorization codes that were not exchanged yet (`temporarily_unavailable`);
- a storage's FTP port (`--ftp`, `--ftps`) takes a password in the clear only from
  this machine and private networks, shows such a session only the shares whose
  `from` names it and the guest shares, takes PORT and EPRT only to the client's own
  address and a port of 1024 or more, and takes a TLS data connection only when it
  resumes the control connection's TLS session;
- an SMB 3.1.1 frame compressed with an algorithm the connection did not negotiate,
  or one whose sizes do not add up, ends the connection; a share file's `protocols`
  now takes `ftp`, and refuses only names it does not know;
- a guest of the network drives (`--anonymous`) reaches only shares with
  `guest`, from private networks unless the share's `from` says otherwise
  (without a share file: every bucket, from private networks only), and writes only
  where `write = *`; an SMB Security Descriptor set or given at a create is refused
  (STATUS_ACCESS_DENIED) unless it says what the rights already do, and
  `versions = off` in a share file is refused as not taken yet;
- a storage runtime gives its users and their passwords' hashes (storage_rpc's
  `users`) to the daemon and to idp runtimes alone; another runtime's script that
  asked for them is answered `AccessDenied`;
- over NFS (`--nfs`) a share is offered only to a client whose certificate `--ca`
  verified (as the user `tls_user` maps its name to) or, from the addresses its
  `from` names, as its `squash` user: the uid AUTH_SYS claims is shown, never
  trusted; a share file with `squash` but no `from` is refused, and so is a call
  of any other flavor than AUTH_SYS or AUTH_NONE (AUTH_TOOWEAK);
- over SFTP (`--sftp`) there is no shell, terminal, X11, agent or port forwarding:
  a shell asked for is told so on stderr and ended; neither `ssh-rsa` over SHA-1
  nor CBC nor a SHA-1 key exchange is offered, the key exchange is strict, and six
  failed sign-ins end the connection. `protocols` names smb, nfs, sftp, ftp and
  webdav;
- over SFTP a connection has 120 seconds to sign in, as sshd's LoginGraceTime, and
  is closed after them; before the sign-in a client that sends more than sixteen
  messages without waiting for an answer is disconnected;
- a share file's switches are bare words on their own line: `guest`, `read_only`,
  `persistent`, `hide_dot`, `home`, `mesh_login`, and `no-av`, `no-browseable`,
  `no-recycle_name`, `no-audit` for what is on without them; `= on`, `= off`, `= yes`,
  `= no`, `= true` and `= false` are refused with the line and the word to write,
  and so is `= off` for `worm`, `recycle` and `bind_user` (leave the line out);
- an idp signs a host certificate another runtime asks for (a storage's SFTP host key) only for names of that
  runtime's own `--domain`, each the idp's `--domain` or below it, or below its `--cookie-domain`: an idp at
  auth.example.com signs files.example.com only with `--cookie-domain example.com`, and the refusal says so;
- over SFTP the NIST curves are no longer offered: no `ecdh-sha2-nistp256/384`
  key exchange and no ECDSA P-256 host key (ML-KEM-768 with X25519, X25519, and
  Ed25519 and RSA host keys remain). A client that speaks only the NIST curves is
  refused at the key exchange; a client that pinned the ECDSA host key in its
  known_hosts asks again. A user's ECDSA key still signs in;
- a sql runtime's `CREATE INDEX` checks the btree operator class it names: one no class has is `42704`, another
  type's is `42804`, where any name was taken before;
- a sql runtime's `CREATE DOMAIN` and `CREATE TYPE ... AS ENUM` refuse a name a shell or base type or a domain
  already holds (`42710`), as Postgres' one list of type names does; two such types of one name could be made before;
- a runtime with names (`--domain`, `--acme`, a storage's buckets and `--website-domain`, an idp's issuer, a
  resolver's device label) answers only a client that asks for one of them: a TLS hello with no server name, with an
  address as its name or with another name is answered `unrecognized_name` before any certificate is sent (HTTP/3 and
  DNS over QUIC alike), and a request over plain HTTP that names another host, an address or no host is closed
  without an answer, as nginx's 444. A health check or client that reaches such a runtime by its address needs to
  send the name, or the runtime `--no-name-check`; a runtime without names, a storage without `--domain` and an idp
  whose issuer is an address are unchanged;
- a mail runtime's IMAPS, POP3S, submissions, JMAP and MTA-STS ports answer only a TLS hello that names the mail host
  (`--hostname`, a mail domain or a name below one, `mta-sts.<domain>`): a mail program set up with the server's
  address is told `unrecognized_name`, and an MTA-STS policy asked for another domain is refused in the handshake,
  where it was a `404`. Port 25 and the ports that upgrade by STARTTLS take any hello, and `--no-name-check` answers
  everyone again;
- an idp's `--issuer` takes `http://` only for `localhost`, `127.0.0.1` and `[::1]` as the whole host: any issuer
  that began with `http://127.0.0.1` was taken, `http://127.0.0.1.example.com` among them;
- a cache refuses what Redis 8.12.2 refuses, in its words: a command with the wrong number of arguments by Redis's
  command table, before it runs and inside `MULTI` too (`INCR a x` incremented and `GET a b` answered); an unknown
  command inside `MULTI`, which dooms the `EXEC` (`EXECABORT`) where it was queued; `SAVE`, `SHUTDOWN`, `SYNC` and
  `PSYNC` inside `MULTI`, and a command that may grow memory queued past `maxmemory`; `EXPIRE`, `PEXPIRE`,
  `EXPIREAT` and `PEXPIREAT` of a non-integer or of a time milliseconds cannot hold, which answered 1; `CONFIG SET`
  of an immutable or protected parameter; `SMISMEMBER`, `HMGET`, `HEXISTS`, `HSTRLEN`, `HKEYS`, `HVALS` and
  `HSCAN`/`SSCAN`/`ZSCAN` on a key of another type (`WRONGTYPE`); and a request whose header or inline line runs
  past 64 KiB;
- a cache's `AUTH <password>` is refused while its default user has no password (`ERR AUTH <password> called without
  any password configured for the default user`), as Redis 8 refuses it, where the default user took any password: a
  client that sends a password to a cache without one leaves it out. `CONFIG SET requirepass` sets the default user's
  password, where it was kept and never asked for, so clients sign in with it after;
- a cache script's `_G` is the sealed table of globals, as in Redis: a write through it, `setmetatable` and
  `table.insert`, `table.remove` or `table.sort` on it fail with `Attempt to modify a readonly table`.

One default changed, and a setup can trip on it: a mail or storage runtime keeps its search index only
with `--search-builtin` now, where it kept one unless `--search off` was given. A mail runtime started as before
answers IMAP `SEARCH` and JMAP by reading the messages, a storage runtime's web search walks the libraries'
names, and `search-reindex` is refused for both; `--search on` and `--search off` are refused. `--search <runtime>` names a search runtime the changes go to instead,
and rests while `--search-builtin` is given. An idp's people search (`GET /users?q=`, `find-users`) is kept the same
way, also off unless `--search-builtin` is given. A saved runtime is read as it was saved: `"search":"off"` as no
index, and one saved before with its index on loses it, so give it `--search-builtin` again with `edit`.

A search runtime's `--schema` line takes its switches as bare words: `no-typo`, `stemming` and `decompound`
where it took `typo=off`, `stemming=on` and `decompound=on`. The old forms are refused with the word to use, and a
file holding one keeps the lines read before it, as any refused file does.
### Added

- sql: PL/pgSQL runs its loops as Postgres 19 does, with its errors and SQLSTATEs: `LOOP`, `WHILE`, `FOR i IN
  [REVERSE] a..b [BY n]`, `FOR` over a query's rows and over `EXECUTE ... USING`, `FOREACH x [SLICE n] IN ARRAY`,
  `EXIT` and `CONTINUE` with `WHEN` and labels, `RECORD` and `table%ROWTYPE` variables, and `EXECUTE ... [INTO
  [STRICT]] [USING]` in DO blocks, procedures and AFTER triggers. A migration's `FOR r IN SELECT tablename FROM
  pg_tables ... LOOP EXECUTE 'DROP TABLE ' || quote_ident(r.tablename); END LOOP` and a procedure that commits in
  batches run as written; a DO block plans each statement once per run, not once per turn.
- sql: `EXCLUDE USING btree` and `hash`, `ON CONFLICT [ON CONSTRAINT name] DO NOTHING` over an exclusion
  constraint, and `pg_get_constraintdef` with a part's `COLLATE`, `DESC`, `NULLS` and an `INCLUDE`.
- sql: a GiST operator class in Lua serves `EXCLUDE`, an index over an expression and a partial index, and the
  writers of one such index no longer wait for each other's transactions.
- sql: a partial GIN or GiST index serves a query whose `WHERE` holds each condition of the index's `WHERE`, as a
  Bitmap Index Scan whose Recheck Cond adds them; such an index was never read before.
- git-sync runs git with its memory bounded (one pack thread, 64 MiB delta windows, pack windows mapped 32 MiB at a
  time) and packs a clone into one once its fetches have left more than sixteen packs, and gives the pages of the
  packs and the bundle back after a run: a 4.8 GiB clone of 64 packs took a sync runtime's cgroup to 6 GB each night.
- stats shows `cgroup_memory_anon` and `cgroup_memory_file`, what a runtime's processes hold and its page cache, and
  /metrics has them as `socketley_runtime_cgroup_anon_bytes` and `socketley_runtime_cgroup_file_bytes`.
- cluster: `cluster edit <name> <flags>` changes a cluster runtime's flags and makes its replicas again with them one
  at a time, each only once the others run, a cache's primary last; without `--replicas` the count stays, and a
  secret flag's value sent back as `***` keeps the old one. `cluster plan <command> [; <command>...]` says what a
  batch of create, edit, scale, remove, drain, undrain and rebalance would do before anything is applied: each command
  taken or refused and why, and per runtime where it runs now and would run after. `cluster rebalance --dry-run`
  names the moves without making them. An edit is refused while the nodes run different versions.
- dashboard: the fleet page is a builder: the topology of nodes, zones and runtimes with the links between them, a
  runtime's inspector (flags, replicas, the stream's tiered storage), and a build mode that collects create, edit,
  scale, remove and drain into a plan, checks it with `cluster plan` and applies it command by command. `/api/fleet`
  names each node's zone and address and each runtime's flags, spread, near and replica range, with the values of
  `--master-pw`, `--secret-key`, `--join` and a relay's password shown as `***`.
- dashboard: the overview's Memory tile draws the daemon's own memory beside the total of the daemon and its
  workers, and names both under its figure; `/api/history` answers it as the series `dmem` and `/api/overview` as
  `daemon_memory_bytes`.
- db: `/_ui`, a page that browses the database in a browser: its collections with their access, indexes and expiry,
  each collection's documents in a grid with a filter (`level >= 3 and name ^= A`, or JSON), a sort and pages, a
  document read, changed, made or deleted in a JSON editor that writes at the version it read, and a collection's
  changes as they happen. It is a client of the API as whoever opens it, the account signed in at `--idp` or a key
  typed in and kept in that tab, so it can do nothing the API would not let them do. A browser opening `/` is sent
  there. `/_meta` tells it what the caller reaches; only a key is told how many documents a collection holds.
- idp: `/admin`, a page where a member of `admins` manages the accounts in a browser: people with their groups,
  state and fields, set a password (and ask for a new one), turn a second step off, remove an app or drive password,
  sign out everywhere, disable, enable, delete; the groups; the clients of `--clients`, read-only. Each change is the
  `idp-user` command of that name, made by shard 0, and waits on the admin confirming their password or code within
  ten minutes. An admin cannot lock themselves out there.
- idp: passkeys (WebAuthn Level 3, ES256, EdDSA and RS256). A signed-in person adds them on `/account` after giving
  the password or code again, and names, renames or removes them; the sign-in page offers them in the user field's
  suggestions, by a button, for a name given with an empty password, or after the password as the second step. Every
  runtime that signs in through the idp takes such a sign-in. `--user-verification` requires the authenticator to
  verify its user; `idp-user <idp> passkey <user> list|remove <name>|remove-all` serves the admin. A counter that goes
  back is refused and logged, failures count in the idp's attempt limits, the last way into an account is never
  removed and a disabled account loses its passkeys.
- idp: signing in through other providers, `--providers` naming what the sign-in page offers: `google`, `outlook`
  (Microsoft, by tenant), `apple`, `github`, `discord`, `steam` (OpenID 2.0), `oidc:<name>` (any OpenID provider by
  discovery) and `email` (a six-digit code sent through a mail runtime). `socketley <idp> provider
  ls|add|update|remove|enable|disable|export|import|export-to` sets them up: `add` shows the redirect address
  `https://<first domain>/callback/<provider>` and asks field by field, every question has a flag, and the secrets
  live in the idp's state folder (0600), never in the state JSON, `ls`, `show` or a log. A sign-in is bound to the
  browser, checked by state, nonce and PKCE, and the ID token by the provider's keys. A new person gets an account
  unless the provider is `no-signup`; one is linked to an account that exists by address only where the provider
  vouches for the address and the account confirmed it (never Microsoft's, never Steam's). Accounts without a
  password prove themselves again by a fresh sign-in at a linked provider, and `/account` links and unlinks them.
- metrics: `--statsd <port>` takes StatsD and DogStatsD lines over UDP (`name:value|type[|@rate][|#tags]`, several to
  a datagram) and stores them at every `--every` as Prometheus series, added up as statsd_exporter does: counters,
  gauges (a leading `+` or `-` changes one), timers and histograms over Prometheus' default buckets, sets as the
  count of distinct values, DogStatsD tags as labels. A broken line is dropped and counted
  (`socketley_metrics_statsd_refused_total`) and never takes its datagram with it; `--max-series` and `--rate-limit`
  (datagrams a second per sender) hold a sender.
- metrics: a `--scrape` line may name a log source, as promtail's scrape configs do: `journal:` (read from the
  journal's files, labelled by unit, priority, hostname and the rest), `file:<glob>` (rotation by rename and
  copytruncate followed) and `syslog://` (RFC 5424 and 3164 over UDP and TCP, `rate-limit=` a sender), and with
  `--receive` the runtime takes Loki's push (`POST /loki/api/v1/push`, Snappy protobuf or JSON) from promtail,
  Alloy, Vector and Fluent Bit. Positions are kept, so a restart or a kill neither loses a line nor collects one
  twice; a source the daemon's user may not read is said with the group it needs.
- metrics: syslog over TLS (`syslog+tls://`, RFC 5425) under the new `--tls --cert --key [--ca]` of a metrics runtime,
  which also serve its API over HTTPS; and `POST /upload` under `--receive --logs` takes what systemd-journal-upload
  sends, entries kept as a `journal:` source keeps them under `job="journal-upload"`.
- A `shield` runtime: one ban list for the host. The runtimes that name it with `--shield` (every type) report the
  addresses that fail to sign in, that send three TLS hellos naming none of their names, that knock on a trap port or
  leave challenges unsolved, and refuse the banned ones at accept; with `--interface` its own XDP program drops their
  packets in the driver on every port, answers SYN floods with the kernel's cookies (Linux 6.0) and joins a libxdp
  dispatcher already on the interface. Bans grow from 10 minutes to 7 days with repeats, are kept over a restart,
  come from `--blocklist` sources (Spamhaus DROP and other CIDR lists, files or `https://`) and go to the shields of
  `--nodes`; `--allowlist`, this machine and the nodes are never banned. A trapped connection is held open with its
  window shut for ten minutes. Its `on_report` hears each report with the JA4 fingerprint of the TLS hello behind it.
  Verbs `bans`, `why`, `ban` and `unban`; `--no-shield` takes a runtime off it.
- `--challenge` on a proxy and a web runtime: a browser that opens a page without a pass works a moment first (12
  leading zero bits of SHA-256 at rest, about a fifth of a second on a phone, rising by at most 4 bits under load, by
  up to 8 more for one network and 4 more for one TLS fingerprint that leave tasks unsolved) and gets a cookie good
  for 7 days from its network. APIs, WebDAV, S3, feeds and programs that name themselves are never asked;
  Googlebot, Bingbot, DuckDuckBot, Applebot and YandexBot pass by their reverse names, and `no-crawlers` asks them
  too. Its figures are `socketley_challenge_pages_total`, `socketley_challenge_answers_total{result}` and the gauges
  of the networks and fingerprints asked more.
- Every runtime that listens takes an IPv6 address in `--bind`, `-p [addr]:port` and an import's `bind`, and binds
  that address alone, over TCP and over its UDP and QUIC ports (a server's UDP peers of either family, dns, the
  StatsD and syslog ports, the idp's Kerberos port, HTTP/3); an IPv6 address with a port is written in brackets.
  `::1` counts as this machine beside `127.0.0.1`, and a metrics or sql runtime given `0.0.0.0` or `::` binds both
  families, where a metrics runtime's `0.0.0.0` bound IPv4 alone. A cache bound to IPv6 names its address in `MOVED`.
- `--no-name-check` and `--name-check` on every runtime with names (see the refusals above); a client turned away is
  counted, not logged, as `unknown_name` in `stats` and `socketley_runtime_unknown_name_total`, and a runtime's
  `--shield` hears it as `tls_name`.
- `socketley <name> help` says what each of a runtime's commands does, in a sentence under its usage, and lists the
  commands of its type that need no runtime (`sql passwd`, `stream dump`, `mesh join`, `tunnel share`, ...). The
  docs' runtime pages show the same as a CLI tab, read from the same tables.
- A `sql` runtime: a SQL database of its own that speaks Postgres 18's protocol, so psql, libpq, pgjdbc, psycopg,
  asyncpg, pgx, node-postgres and the ORMs on them (Django, Rails, Prisma, SQLAlchemy) connect to it as to Postgres.
  It runs no Postgres: tables and indexes are its own copy-on-write B+-trees under a write-ahead log (`--dir`,
  `--fsync`, `--cache`), with READ COMMITTED and REPEATABLE READ; SERIALIZABLE is refused with `0A000` rather than
  run as something weaker. Constraints, deferrable foreign keys, sequences and identity columns, `ON CONFLICT`,
  `RETURNING`, views, domains, enums, `COPY`, LISTEN/NOTIFY, window functions, `CREATE DATABASE`, roles and `GRANT`,
  and the pg_catalog and information_schema that psql's `\d` and the ORMs read. `--shards` answers reads on every
  core. Accounts come from `socketley sql passwd` (SCRAM-SHA-256, -PLUS over TLS; the file is read again when it
  changes) or an idp's tokens (`--idp`); `--rules` and a script's `on_query`, `on_connect` and `on_auth` decide what
  runs. The schema `public` is the database owner's and gives everyone else `USAGE` alone, as since Postgres 15: an
  account that is neither admin nor the database's owner makes its tables there after `GRANT CREATE ON SCHEMA public`.
  `--query-timeout` and `--slow` bound a statement, `--max-bytes` the data, and `--max-tx-bytes` the memory the
  open transactions' changes may hold together, half the machine's unless given (`54000`). Its verbs are `query`,
  `psql`, `sessions`, `kill-session`, `top`, `slow`, `databases`, `locks` and `checkpoint`, its console the database
  `socketley` on the same port, and any runtime's script reaches it through `socketley.sql.query`, `exec`, `batch`
  and `notify`. The man page lists under LIMITATIONS what Postgres does that it does not; `examples/sql/` has a
  runtime with its users, a database per customer on four shards, a Django project, the runtime's own script and a
  server's script writing through it.
- A storage's `--smb mesh:<node>:<port>` serves the network drives on the two addresses a mesh node of this machine
  has in its network, and nowhere else, as `--bind mesh:<node>` does for a runtime's own port; bound before the node's
  interface is up, and refused at the start when the node never joined.
- A share file takes `veto` (names or globs no part of a path may have: not listed, not found, neither made nor
  renamed to; a WebDAV COPY or MOVE onto one is `403`), `extensions_denied` (file endings a file is not written with:
  an open to write one or a rename to one is refused, ACCESS_DENIED, what is there is read as before), `max_file` (the
  largest file: a write or a size past it is STATUS_FILE_TOO_LARGE), `time_machine` (a
  Mac's Time Machine destination of that size, 1G at least) and `commit_after` (how long a file open for writing stays
  quiet before its writes are committed, 100ms to 1h, refused outside them). A second `lock_home` for one bucket is
  refused at its line.
- The network drives' limits, each refused past it: an SMB connection's open named streams hold at most 256 MiB
  together; an NFS WRITE or SETATTR of a size past the largest object the store keeps is FBIG, and a session's limits
  are held (TOOSMALL channels, TOO_MANY_OPS, REQ_TOO_BIG, REP_TOO_BIG, REP_TOO_BIG_TO_CACHE); SFTP `check-file` takes
  blocks of 256 bytes at least and no more hashes than one reply holds; Nextcloud's Login Flow v2 has at most 512
  sign-ins under way at once (`503` past them, the expired ones swept first); a Kerberos time before 1970 or of a day
  that never was, and an `@GMT` token of a day its month does not have, are refused.
- Windows' mark of a downloaded file (the stream `Zone.Identifier`) is kept in the file's header while
  it is small, so reading it costs no file of its own; one a browser gave its URLs is a stream as before.
- `?restore` of `/~dav/` brings back a file deleted more than once with one call: every delete marker
  in front of its newest version goes, as the drives' `#recycle` restores it.
- A share that ignores case (the default, `case = insensitive`) has one file of a name in any case
  over SMB, NFS and SFTP: a rename onto another file's name in another case is refused as a
  collision (SMB's OBJECT_NAME_COLLISION), or where the rename replaces (NFS, SMB and SFTP when asked)
  takes that file's place; a file's own rename into another case is taken; and NFS finds a name in
  another case, as SMB does.
- A file renamed over a storage drive in a bucket that keeps versions takes its past along: its
  Previous Versions and @GMT paths reach the versions from before the rename, read and restored from
  under the old name, and the old name is not shown in `#recycle` or the WebDAV trash. The old name's
  delete marker names the new key, the new name's version the old one.
- A user of a storage's `--idp` runtime signs in to `/~dav/` and the Nextcloud clients with a drive
  password of it (Basic, and Login Flow v2's form), as SMB, NFS, SFTP and FTP took one already; the
  idp checks it and its answer stands five minutes.
- The Nextcloud clients' trash, versions and previews over a storage drive: `remote.php/dav/trashbin`
  lists the deleted files of the user's versioned buckets, restores one (MOVE) and deletes one or
  all for good (DELETE); `remote.php/dav/versions` lists a file's earlier versions, reads one and
  makes it the file's again (COPY or MOVE to `restore/target`); `index.php/core/preview` is the
  still the media pages make of a picture or a video. A chunked upload cancelled without a
  Destination leaves no chunk behind.
- Network drives and the mesh: a share file's `from = mesh:<node>[/tag:<t>]`
  offers a share to the addresses a mesh runtime of the daemon names, by the
  `whois` file each mesh node now writes beside its state at every netmap
  (`shared/net/mesh_whois`); over NFS such a member is its mesh user, never the uid
  AUTH_SYS claims; `bind_user = mesh` lets an SMB, SFTP or FTP session in only as
  the mesh user of its address; `mesh_login = on` makes an SMB guest from a
  member's address that member's session. A share file naming a mesh node whose
  whois file is missing is refused at start.
- Network drives: FTP and FTPS (`--ftp`, `--ftps`, `ftp_ports`), SMB 3.1.1
  compression (LZ77, LZ77+Huffman, LZNT1, Pattern_V1), SMB multichannel (the
  interfaces, session binding, a lost channel leaving the session), persistent handles on
  `persistent = on` shares, DFS referrals across a storage cluster's nodes, NFS over
  Kerberos (RPCSEC_GSS krb5, krb5i, krb5p), an Active Directory's keytab
  (`keytab =`), share snapshots (`snapshot`, `snapshots`), DNS-SD in the storage's
  zone, macOS AppleDouble files over WebDAV kept as the file's streams, SFTP's
  `zlib@openssh.com` and `check-file`, and the Nextcloud clients (status.php, OCS,
  Login Flow v2, `remote.php/dav`, chunked uploads). `stats` counts SMB's
  compressed frames (`share_smb_compressed_in`, `_out`) and bound channels
  (`share_smb_channels_bound`) and QUIC connections relayed to their client's shard
  (`share_smb_relayed_to_shard`). SMB application instances (APP_INSTANCE_ID and
  _VERSION) close the open a failed-over client's old node held, on whichever shard
  it is, its writes made first; persistent opens
  keep their byte-range locks through a worker restart; a CREATE replayed on another
  channel (REPLAY_OPERATION) is answered with the open it made, and a WRITE, SET_INFO
  or IOCTL of an older ChannelSequence than the open's is refused
  (FILE_NOT_AVAILABLE).
- idp: a KDC proxy (MS-KKDCP) at `POST /KdcProxy`.

Three more come with the fleet:

- `--memory` and `--cpu` are refused, with the reason, on a daemon that was given no
  cgroup of its own (no `Delegate=` in its unit, or a cgroup it shares with other
  processes); the package's unit now has `Delegate=memory cpu cpuset pids`;
- a cache's or a resolver's `--maxmemory` at or above its `--memory` is refused;
- a cluster runtime of a type tied to its machine (a LAN resolver, mail without `--spool-shared`, mesh, idp,
  sync, a storage without `--nodes`) is refused without `--replicas all` or `--on`.
  Every node of a Raft cluster must run this version: a lease request now carries
  what the node's replicas use, which an older leader refuses.

### Fixed

- dashboard: the create form offers a script (`--lua`) for an idp, db, sync, tunnel and metrics runtime, and "start
  now" (`-s`) for a sync; each took and ran them from the command line, but the form left the fields out.
- sdk: a stream or a mesh embedded with `--lua` runs its script, as under the daemon; `any_runtime` refused it with
  "runs no script of its own", a sentence true before each gained its callbacks.
- cli: `socketley sql passwd --help` (and mqtt's, stream's) prints its usage and exits 0, where it answered 1 as if
  the arguments were wrong; `mqtt passwd`'s usage names `socketley mqtt passwd`, not the older `mqtt-passwd`.
- search: `search repair` ends once the task log written again without the deleted documents is in place; under load
  it said `succeeded` while a deleted document's text was still in `tasks.log` for a moment.
- search: with `--shards`, a change of the keys (`/keys`) is answered once `keys.json` holds it, which the other shards
  read for a key they lack; a key just made could be refused there with `403` for a moment.
- search: the Elasticsearch API's `fuzziness` (and a cache runtime's fuzzy `%word%`) counts an edit of a word's first
  letter as any other edit, as Lucene does: a word whose first letter differs was held to one edit fewer, Meilisearch's
  rule, so a typo that swaps the first two letters (`suer` for `user`, `ohtels` for `hotels`) found nothing under
  `AUTO`. The Meilisearch API keeps its rule.
- metrics: a LogQL line filter (`|=`, `|~`) over more than four days no longer reads every day's trigrams again on
  each query and makes today's again from all its lines: up to 16 days that are over stay in memory beside today's,
  and a day's `.grams` file is read for the trigrams a query asks for alone. A `|= "<id>"` over 14 days of 100,000
  lines took 567 ms, where scanning the lines took 138 ms; it takes 40 ms. A `.grams` file written before is made
  again once.
- search: a merge of an index's segments on disk (the tiered merges as it grows, a compaction into one segment)
  writes the merged postings out as it makes them and reads its sources a page at a time, instead of holding the
  merged segment, its sources and its file whole: the merge into one of a 5.5 GB index peaked at 13.8 GB of memory and
  was killed on a machine with less. A facet value is kept to its first 256 bytes, as Elasticsearch's dynamic
  `keyword` ignores a longer one and Meilisearch's filter finds no such value whole: a filter, a facet distribution or
  a sort on a longer string reads its first 256 bytes, where it held the whole text of every document twice.
- search: an Elasticsearch search's `fields` and `docvalue_fields` show each hit's values of those fields under
  `fields`, as VectorDBBench reads its ids; they were ignored.
- search: the Elasticsearch API's `_forcemerge?wait_for_completion=false` answers its task, and `GET /_tasks/<id>`
  and `GET /_tasks?actions=` report it, as VectorDBBench and Rally poll them; the call was answered as if it had waited,
  without a task, and `_tasks` refused.
- search: a `function_score` decay (`gauss`, `exp`, `linear`) over a `geo_point` field scores by the distance from its
  origin (`"lat, lon"`, `{lat, lon}`, `[lon, lat]`; scale and offset as `500km`, `10mi`), as Rally's geonames track
  asks; it was answered `400` (the origin read as a date) before.
- search: the Elasticsearch API's `_refresh`, `_flush` and `_forcemerge` take an index expression as Elasticsearch
  does (`_all`, a pattern, a comma list, an alias), as Rally's force-merge and OpenSearch Benchmark's refresh send
  them; they were answered `404` or `400` before. A bare `DELETE /_all` is still refused.
- **A daemon run as root keeps its metrics and stream runtimes over a package upgrade**: the package hands the
  system state directory to the service account on every upgrade, and a runtime that keeps its data in a directory of
  its user's alone then refused it ("not a directory of this user's alone") and did not start. Root takes a directory
  of the service account's as its own; another user's is still refused.
- **A runtime stays answerable after its worker came back**: a command the daemon sent while the worker was down took
  the one slot for an answer and kept it, so every later command to that runtime (a mesh node's `wireguard`, any
  runtime's verbs) was told it is busy until the daemon restarted.
- a stream's transactional producer under `transaction.version` 2 begins at sequence 0 at the epoch an EndTxn
  raised, as Kafka holds it: a later batch was taken first when the one before was refused while the coordinator
  still wrote its markers, and that one was then out of order for ever, the transaction's commit waiting until
  EndTxn timed out. After a restart the raised epoch's next transaction was refused as out of order, or, for one
  record, answered as a duplicate of the epoch before's batch and dropped;
- a stream under a cgroup's `memory.max` (`--memory`, or the unit or scope it runs in) at `--fsync never` or
  `interval` was killed by the kernel when its page cache filled the cgroup with dirty pages: each shard now has
  what it writes written back as it goes and holds its writes past half the `memory.max`, split over the shards
  (`stats`: `log_dirty_limit`, `log_writebacks`, `log_dirty_waits`);
- a stream's REST Proxy v2 (`--web`) answers as Confluent's: a topic with every setting in effect, its partitions
  listed and one of them by number, a partition's beginning and end offsets, a consumer instance's committed offsets;
  a JSON record's key or value that is a JSON string or number read back as it is (it came quoted again), with the
  record's timestamp; and a commit answered once the group's coordinator has it, 200 with `{"offsets":[]}`, or an
  error where it was refused (it was answered at once, 200 whatever came of it);
- a stream's security round SC1: an AMQP content header reserves only what has come; dead letters (AMQP's
  `x-dead-letter-exchange`, a share group's dead-letter topic) go only where the account that named them may write;
  a dead letter's headers are not forged; a delegation token signs in only while its owner has an account; the
  quota meter holds 100000 client ids at most; a Streams group's purge asks its coordinators 1024 questions a request
  at most.

- `stop` answers once the runtime's workers have exited (three seconds at most, inside the CLI's five), where it
  answered while they were still closing their files: a stream's last seal could cut what was written into its log
  after the stop, and a copy of a runtime's data taken right after `stop` raced its last writes;
- a stream answers OffsetFetch with `UNSTABLE_OFFSET_COMMIT` for a partition whose offsets a transaction still holds,
  where the client asks for stable offsets (librdkafka's `read_committed`); it gave the offsets of before the
  transaction, and a consumer-transform-producer started there read its input again;
- the daemon says why `--memory` and `--cpu` are refused when a runtime sets them, at the create and in its log under
  that runtime's name, not at every start of a daemon without a delegated cgroup.

- `import` holds a storage's `smb`, `nfs`, `sftp`, `ftp`, `ftps`, `clamav` and `shares` to what their flags
  take: a document's `"nfs": "70000"` was saved and failed only at the start; it is refused with the flag's words.
- SFTP under `--fsync always` (and the default): a CLOSE and a SETSTAT of the times are synced by one sync made for
  all of them under way (a syncfs) and answered once it is done, where each synced its own file and folder (3 fsyncs a
  file through rclone, 7 for 1,000 files now). A wait for the group sync covers a change another shard made too, so
  an SMB FLUSH after a rename on another shard is synced as promised. On FUSE, which may take a syncfs as nothing,
  the store syncs every change's own files instead.
- SMB: a directory lease is broken when a child's EndOfFile is set, at the SET_INFO, not when the file's commit comes
  a second or a close later, which broke it again after the client had taken a new one (smbtorture
  smb2.dirlease.seteof, red or green by timing). A change's ParentLeaseKey spares the folder's lease of that key
  whichever client holds it, as Windows matches it, so a second client naming the first's lease breaks it no more
  (dirlease.seteof, setdos, setbtime, setmtime, setctime, setatime).
- SMB: a related request of a compound takes the file the request before it opened, whatever FileId it names, as
  MS-SMB2 3.3.5.2.7.2 has it; one naming anything but all ones was answered FILE_CLOSED (smbtorture
  smb2.compound_async.getinfo_middle). A rename that waits for a lease break sends no interim STATUS_PENDING, as
  Windows' does: its answer, and the rest of its compound, go once it is made (compound_async.rename_*).
- SMB: a client's lease break goes out on its oldest connection when its sessions seal too, sealed with a session of
  that connection; it stayed on the open's (smbtorture smb2.lease.v2_complex1 with encryption).
- A storage that is stopped lets an SFTP upload and an FTP transfer under way finish (within 1.5 s) before it
  closes their connections. The drain counted neither: an SFTP client between two WRITEs of one file, or with a
  packet half sent, owed nothing, and an FTP control connection is not busy while its data flows. Both were cut, and
  the client failed (sftp: "Connection closed", curl: broken pipe). The daemon's log says how long a stop waited.
- SMB: a folder renamed right after a file in it was written no longer hangs a Linux cifs mount with `seal`
  (xfstests generic/023). The rename waits for the file's lease break, and the CREATE's answer went sealed in one frame
  with the interim PENDING, which cifs.ko drops whole; an interim answer now goes in a sealed frame of its own.
- SMB: a Linux cifs mount with `-o posix` makes files in folders: its paths with `/` between the names were refused
  as invalid names.
- SMB: statfs on a Linux cifs mount with `-o posix` (`df`) answers, from FileFsPosixInformation; it failed with
  EIO, and xfstests could not take such a mount.
- Network drives: an SMB client's CREATE of a file it closes without writing, its delete-on-close, its rename and an
  EA it sets (one the header holds) are durable at its FLUSH, as SMB promises, and answered before their syncs: one syncfs at the client's FLUSH or
  5 ms after the first covers them all. They were each synced before the answer (2, 1 and 3 fsyncs), so 200 files made
  and unlinked over cifs took 3.6 s, past xfstests generic/417's 3 s. `--fsync always` given keeps them synced
  before the answer.
- A storage that is stopped answers what its clients are waiting for before it closes their connections, up to
  1.5 s: an SMB FLUSH, an NFS or SFTP request, an FTP command, an HTTP request under way; it closed them at once,
  and Linux's cifs then failed the program's fsync (EAGAIN, or EBADF after the restart).
- Network drives: a file one client writes and another renames, their connections on two shards of the storage,
  is renamed with its bytes, and the writer's later writes and close land under the new name; the old name came
  back with the bytes at the writer's close.
- SFTP: a SETSTAT of a size on a path with no file is answered SSH_FX_NO_SUCH_FILE, as truncate(2) and OpenSSH
  answer it; it made an empty file there and cut it to the size (found by `fuzz_sftp`).
- Network drives: a folder's modify and change time move when a name in it is made, removed or replaced (a file
  renamed over another), over SMB, NFS and the other drives, as a local file system's do; a write of a file's bytes
  leaves them. They stayed at the folder's making (xfstests generic/309). The moment goes into the folder's marker
  within a second, at most one header write a folder and second, so it outlives a restart.
- Network drives: a file's extended attributes keep the case of their names (one entry a name whatever its case, as
  SMB's EAs are; they were listed in lower case), and `user.mtime` is the file's modify time and no attribute of its
  own (it was listed beside the others, and setting it changed the time) (xfstests generic/337, 377).
- Network drives: an extended attribute's value may be any bytes: one an HTTP header cannot carry (a NUL, a line
  break) is kept base64 behind the marker `=?b64?` in its `x-amz-meta-*`, where it was refused. Past 1 KiB of them a
  file's attributes go to a stream of the file's own, which a rename keeps, a copy (S3 CopyObject without
  `REPLACE`, a WebDAV COPY) takes along and a delete removes; S3's 2 KB of user metadata held them to about a
  hundred short ones, and a file that full could not be renamed (xfstests generic/020, 417).
- Network drives: where a file's data lies (SMB's QUERY_ALLOCATED_RANGES) leaves out a hole punched in
  it after a FLUSH committed it, and another open of the file than the one that punched it is told the hole too;
  both answered the whole file as data (xfstests generic/255, 316 over cifs).
- Network drives: a sparse file keeps its holes when a commit takes the bytes it did not write from the stored
  file, and when a server-side copy (SMB's COPYCHUNK, S3's CopyObject) takes them from another file; on a file
  system that shares no extents (ext4, tmpfs) each hole was written as zeros and the file allocated over all of it
  (xfstests generic/255 over the cifs of Linux 7.0).
- Network drives: a persistent open under a lease (as Linux's cifs makes every one) is taken back by its client after
  the storage stopped and started; its ClientGuid was not kept, so the reconnect was refused as not found and cifs
  opened the file anew, without the lease, the locks or a FLUSH it had in flight (EBADF).
- `edit` to `--rate-limit 0`, `--global-rate-limit 0`, `--max-connections 0` or
  `--idle-timeout 0` lifts the bound on a running worker, where the worker kept the
  old one until it started again.
- `socketley cluster scale` outside the range of a `--replicas <n>..<max>` runtime is
  refused: it was taken, and the cluster's own snapshot then refused the count, so a
  node started again from it read nothing (found by `fuzz_cluster_ops`).
- **A client that signs in with a certificate is answered when it comes back**: a listener that asks for client
  certificates (a server's, a cache's, an mqtt broker's or a stream's `--ca`, a proxy's `--client-ca`) answered every
  client that returned with the session of its last connection with a fatal `internal_error` alert, over TLS 1.2 and
  1.3 alike: curl, browsers, Java and Go all offer one. Such a session is resumed now and still names its
  certificate; one from a listener that asks for no certificate, or for another CA's, is not taken.
- **A server's upstream that nothing listens on is dialled at 1, 2, 4, 8 and then every 16 seconds**, as the manual
  says: the dial itself ended the backoff, so a refused port was dialled every second. `on_upstream_disconnect` runs
  only for an upstream `on_upstream_connect` ran for; it ran once for every dial that reached nothing.
- **A server's relay reaches every shard**: with `--shards` and no script, inout (`--send-to others`) and master mode
  relayed a client's message to the clients of its own shard alone, about a quarter of them on four shards. Each
  shard took a master of its own, and `--send-to master` reached only one on the sender's shard; a runtime now has
  one master, and a line forwarded to it is prefixed `[shard:fd]` on a sharded runtime, since descriptors repeat
  across shards. A script's `self.group_send()` reaches a group's members on every shard and counts them all, where
  it reached and counted those of the sending shard.
- **An entrance's HTTP/2 and HTTP/3 clients get an answer whole or are told it was cut**: a stream ended with
  END_STREAM once everything queued for it was framed, whether or not the backend's answer had reached its end. A
  chunked answer its backend cut after 65,636 of 131,072 bytes arrived as a complete `200` (curl exit 0), where
  HTTP/1.1's missing last chunk says so; such a stream, and one short of its `Content-Length`, is now reset
  (`INTERNAL_ERROR`). The other way round, an answer framed by its backend's close (HTTP/1.0, `Connection: close`
  without a length) was reset with whatever the stream's window still held back: 26.7 of 30 MB reached a client
  reading at 3 MB/s. It now ends once every byte is sent. A backend that said `Connection: close` and stayed
  connected held the stream open behind its whole answer; a `204` that carried a `Content-Length`, a field value
  with a control character or a status that is not three digits ended the client's whole HTTP/2 connection, and is
  now left out or answered `502`.
- **An entrance holds what its slow HTTP/2 readers have not taken, not what they were sent**: a stream's unsent body
  was one string emptied only when the stream ended, so a video played from a storage through the entrance held
  every byte sent until the player stopped (480-540 MB). A piece is let go once framed, and a stream's backend is
  read only as far as the smaller of its client's windows and the session's queue (on HTTP/3, QUIC's congestion
  window and the peer's credit), so the backend goes at the reader's pace: 147 MB at its peak before, 18-20 MB now,
  at the same rate.
- **A cache's `FT.*` index is built behind the answers**: the first `FT.*` command on an index read, indexed and
  merged every hash before it answered, on the loop, and so did the next one after `FLUSHALL`, `FT.ALTER` or
  `FT.SYNUPDATE`: 150,000 small hashes held every client of the cache for 1.7 s. A command now works at its index
  for two milliseconds, which builds a small index whole; the rest is read in the loop's ticks and built and merged
  on a thread of the index's own, `FT.INFO` saying `indexing 1` with `percent_indexed` meanwhile and a search
  answering from what is indexed so far (a second client's PING: 99th percentile from 1.7 s to a few milliseconds).
  Searches and writes of indexed hashes at the same time no longer have each search index and merge on the loop:
  about 25 times the searches and the writes a second on an index of 100,000.
- `FT.DICTADD` and `FT.DICTDEL` put one record at the end of the definitions file, where each wrote every index and
  dictionary again; a record cut short by a crash costs that record, where it hid the whole file.
- A cache's `FT.*` indexes reach its followers: `FT.CREATE`, `FT.ALTER`, `FT.DROPINDEX`, `FT.SYNUPDATE`, `FT.DICTADD`
  and `FT.DICTDEL` go down the stream every other write goes down, and a follower that joins later is given the
  definitions and dictionaries with the keys. A follower knew none of them, and `FT.SEARCH` there answered
  `no such index` over hashes it held.
- An `FT.*` index (and a search runtime's) whose segments are past their bound is merged whatever their sizes: with
  no two neighbours of like size (one of 100,000 documents and ten of a few) nothing was merged, the index stayed
  past its bound, and a cache's searches after a burst of writes ran at two thirds of their speed until the next
  rebuild. A cache's index rewritten by half its size is made one segment again.
- `FT.SEARCH ... SORTBY` the name a KNN gives its distance sorts by nearness (DESC the other way); it fell back to
  the order the hashes were indexed in.

- A worker that dies while a command waits for it (`reload-lua`, a start, a runtime's verb) has its routes
  forgotten like one the health check finds dead: a server's clients routed to the dead process were left talking
  to nobody, each line dropped without a word until they reconnected, and the server they had been routed to kept
  them as connected for good, its `on_disconnect` never called. The command waiting for the dead worker ends with
  it, where the daemon went on waiting for its replacement and answered nothing else for up to 15 seconds.
- No command holds the daemon for the length of a task or a topic: `search-drop`, `search-repair` and
  `search-repartition` start their task and the command line asks after it (`search-task`), where the daemon waited
  for it, up to an hour for a repartition, and answered nothing else meanwhile; a stream's `replay`, `dlq` and
  `consume` answer 2000 records a command and the command line asks again from there.
- `socketley export <dir>` writes `config.lua` and each runtime's file for their owner alone (0600): they hold what
  `show` prints, a storage's secret key and a server's master password among it, and were written as the umask left
  them.
- The dashboard's log line of a command hides what follows `--join` (an agent's invitation, a mesh node's key) and a
  stream account's password (`stream <name> user set <account> <password>`), as it hid a master password.
- `restart <name> <flags>` takes a value with a space in it whole: it was split at the space, and a second word that
  began with a dash was read as a flag.
- A FIFO in the cluster directory no longer holds a daemon in cluster mode, or `socketley cluster ls`: both read
  regular files only, the command line to 4 MiB as the daemon does.
- `socketley daemon --cluster "<dir>"` and `--name` take a value with a space in it whole, where the daemon joined the
  directory its first word named.
- `socketley <stream> check` makes no room for a SaslHandshake answer before it has judged its length, and
  `socketley update --deb <file>` installs a file named without a slash.
- A runtime's commands (`mqtt-sessions`, a stream's, a mail's or an idp's verbs, `db-query`) are taken again after
  one of them ran into its bound: the worker's slot stayed taken, and every later one was answered "busy with
  another command; ask again" until the worker was started anew.
- The cluster directory no longer grows for good: the file of a node that wrote none for an hour and what its crashes
  left are removed, and a file there is read to 4 MiB at most.
- An idp's account snapshot takes its name only after the journal that holds its latest changes is on the disk.
- A runtime sheds new connections on memory pressure only when the cgroup it reads is its own (the daemon's
  `rt-<name>` or its shard's): without a delegated cgroup tree it read the daemon's or the login session's, so a
  compiler stalling on memory beside it made a runtime refuse every new connection.
- A runtime whose port is still held when it starts waits up to 3 seconds for it: one the daemon started again
  right after `kill -9` found its listener still held by the killed process's ring, failed with "Address already in
  use" and stayed down. A running runtime's later binds (FTP's passive ports, a tunnel's listeners) are answered at
  once as before.
- A TLS client whose last records come with its close_notify has them served by the runtimes built on the shared
  connection server (db, idp, mcp, metrics, search, sql, stream, tunnel, web and the rest): they were dropped, so
  what `printf ... | openssl s_client` sent was never taken.
- A request on a kept connection the host closed unread goes again once on a fresh one when it is held whole and its
  method is idempotent, as curl and Go do: it ended with status 0, "the host closed before a whole answer"
  (`socketley.http()`, a sync runtime, metrics' scrapes, a storage's replication and tiering).
- A shard set made after other runtimes' sets were removed takes the CPUs they left, where it wrapped onto the CPUs of
  a runtime still running while others stood empty.
- A mesh node that runs WireGuard in its own process no longer spins a core: its TUN device was read with a socket
  receive, which failed at once and was asked again.
- A sharded mqtt broker sends a SUBACK before the messages its subscription brings, as MQTT 3.8.4 asks: up to 64,210
  PUBLISHes went out ahead of it on four shards under load, which a client that reads the SUBACK as the next packet
  failed on.
- A mail runtime of four shards no longer loses shard 0 to a crash while another shard folds the journal of a user
  it delivers to; and a search the index decides alone no longer leaves out a message the folder's map of the index
  does not list (`SEARCH RECENT SUBJECT` came back empty where each key alone found the message).
- A storage answers `DeleteBucket` right after the `DELETE` of the bucket's last object, where a loaded machine
  answered `409 OperationAborted`; and a shard of a sharded runtime asks for a bucket as its runtime, so the bucket's
  owner tag is the runtime's (`m#0` was written, which the other shards could not parse, and a mail runtime's other
  shards were not the bucket's runtime).
- A search runtime's `--schema` line is in force before the index it makes is made, so its `partitions=` holds: a
  line that asked for 3 on 4 shards got 4.
- A stream's fetch read from the disk whose piece ended 16 to 29 bytes past a 1 MiB read no longer sends bytes after
  its frame, which the client read as its next answer, in a build by g++ 12, the release packages' compiler.
- storage: a held `,` or `.` in the web interface's player steps frame after frame, back or forward, at the film's
  rate up to 30 frames a second, where the picture stood still until the key was let go (each repeat broke off the
  seek before it); a single press still moves one frame.
- sql: PL/pgSQL `RAISE` writes its arguments through their types' output functions (a boolean as `t`, a `regclass[]`
  by name), a `reg*` variable reads back as its OID, a negative `int4` reaches a `LANGUAGE lua` function as itself and
  not as 2^32 plus it, a sub-select inside an aggregate binds as a query level of its own, and a cast of `macaddr8` to
  `macaddr` reads no byte past a short value. A quota or a filesystem out of inodes refuses commits as a full disk
  (`53100`) and takes them again once there is room, where the database called its files damaged (`58030`) for good.
  A session that a write moves from a mirror to its database's shard without kernel TLS is read again there, where
  `COPY FROM STDIN`, `pgbench -i` and any second statement hung.
- **`WATCH` sees every writer**: `EXEC` committed over a key written through the line protocol (`socketley send`, a
  server with `--cache`, another runtime, a follower's stream), by the cache's own script, or taken by its TTL or
  the memory limit, because only a RESP command marked a watched key; two line-protocol clients never aborted each
  other. All of them abort the transaction now, a key's expiry as in Redis since 6.0.9.
- A cache's `FT.*` index follows every change of a hash: one written or deleted over the line protocol or by the
  cache's script was not taken up, and one that expired, was evicted or was taken by a command of another type
  (`SUNIONSTORE` onto its key) stayed a hit with no fields. An `EVAL` no longer has the next `FT.*` command read
  every hash again; a script's and a transaction's writes are taken up key by key.
- `FT.ALTER` with a definition that is refused leaves the index as it was, where it was gone until the next start,
  and the `FT.*` definitions kept beside a cache's dump read back as written whatever bytes a name holds (a name
  with a newline or 0x1f came back as other definitions).
- A `GET` of 64 KiB or more on a `HELLO 3` or tracked connection arrives as stored when the socket takes it in
  parts: the unsent rest was read as a RESP2 reply to convert, so a value of RESP2-looking bytes came out shorter
  than its length and shifted every later reply, and a rest beginning with `-` left the read untracked.
- `SRANDMEMBER key <count>` with a count past 2^64 / 3 answers the whole set, where it answered "value is out of
  range".
- A sharded cache's `MGET` answers nil for a key of another type, as one shard does, where the owner's `WRONGTYPE`
  came back as an element; a connection handed to the shard that owns its keys keeps RESP3; and `maxmemory-policy`
  `volatile-lru`, `volatile-random` and `volatile-ttl` evict only keys with a deadline, where they evicted as their
  `allkeys-` kin.
- A cache answers as Redis 8.12.2 where it answered otherwise: `INCRBYFLOAT` sums in long double and writes
  seventeen decimals (`0.1 + 0.2` is `0.3`) and says `WRONGTYPE` before it reads the increment; `GETRANGE` clamps an
  end before the string's start; `LPOP` and `RPOP` with a count answer a null array for a missing key; `EXPIRETIME`
  rounds to the nearest second; a deadline past 2262 is kept to the millisecond through `TTL`, `RENAME`, `COPY` and
  the dumps, where it saturated and a dump that held one lost its key; an unknown command's error names its
  arguments; `FLUSHALL` and `FLUSHDB` abort only the `WATCH`es of keys that were there; `XGROUP ... ENTRIESREAD` is
  capped at what the stream took and an untouched stream's lag is counted as Redis counts it; `XCLAIM` and
  `XAUTOCLAIM` make their consumer even when they claim nothing; `CONFIG SET stream-node-max-entries` and
  `stream-node-max-bytes` take effect; `PING` in RESP2 subscribe mode answers `pong` as an array; `CLIENT LIST`'s
  `idle` is the time since the client's last read; `EXEC` and a script judge every deadline at their start; and
  client tracking invalidates a key that expired on a read, invalidates inside `EXEC` per command after the reply,
  and empties its table once its last tracker leaves.
- A change an idp or a search runtime refused because its journal could not be written (a full disk) stays refused:
  its records stayed behind in the journal's buffer, were written with the next change that could be, and were there
  after a restart -- an account refused was made, a deletion refused had happened.
- The events and replications a storage owes survive a disk that was full for a while: a write of the outbox that
  failed or came short left a gap in its file, and nothing written after it was read by the next start.
- A Raft node's recovery looks for a whole record behind a torn one in the time the tail's size takes: it summed a
  record's worth of bytes at every byte, hours for a torn entry of 64 MiB.
- storage drives over SFTP: `rclone copy` (1.76) no longer ends with "Failed to
  update directory timestamp": setting a folder's times or mode is taken, and not
  kept, where it was answered "no such file". An SSH certificate with a
  `source-address` is taken from an address it names; every such certificate was
  refused. With `--shards`, every shard offers the host certificate the idp
  signed, so a client that trusts the authority alone (`@cert-authority`) is not
  refused on some of its connections.
- storage drives: a password's scrypt (a login profile's, over SFTP and FTP) runs
  on a digest thread; it ran on the shard's loop, which served nothing else
  meanwhile.

- `sdk/socketley-config --cflags` tells sol2 not to look for a `<lua.hpp>`, as the engine's own build does: on a
  system with another Lua's headers (Arch's 5.5 in /usr/include) a program built against the SDK failed in sol2's
  headers ("unsupported Lua version").

- A resolver's one-shot mDNS answer leaves out a record whose data is not its type's, where it was passed on raw with
  compression pointers that meant the sender's packet; a zone transfer with such a record fails and the copy held stays.
- A long command line on the control socket is searched for its end once: a 15 MiB line (an `import` of one-line
  JSON) cost the daemon six times what its bytes cost in short lines, every 4 KiB read searching the whole of it again.
- A managed (`add`) runtime's child that a killed daemon left behind is ended when the next daemon starts the runtime
  again, where two ran side by side.
- **PHP is handed a head of thousands of fields in linear time**: each field's `HTTP_` name was looked for among
  all before it, some five million comparisons for one request of 16 KiB.
- **A request's head is read once while its body arrives** (idp, db, mcp, metrics, web, search): it was parsed again
  for each piece of the body, 256 times for a 4 MiB upload.
- A search runtime's copy (`--replicate`) holds what its source holds: Elasticsearch aliases and index templates,
  Typesense aliases and sets, dynamic search rules, the experimental features and live values reach it (and a
  cluster's followers), a copy sent while tasks end is the source at one moment, the last page of an index read from
  its files is no longer left out of a copy, a copy behind a rewritten task log is sent the indexes again after the
  source's restart instead of tasks without their documents, and a copy refuses a write whatever its document is
  called (`POST /logs/_doc/search` was taken).
- A search worker killed at the wrong moment does a task once: `swap-indexes` whose directories were exchanged is not
  exchanged back at the next start, a `documents/edit` whose changes the journal holds is not run over them again, a
  task line appended behind a torn one is not lost, and under `--fsync always` the `202` that names a task is sent
  once the task's line is on the disk. A cluster node under `--fsync interval` or `never` writes how far it ran the
  log only behind the tasks it stands for.
- A search answers within its bounds: a vector search no further than `pagination.maxTotalHits`, a negated phrase
  within the search's cutoff, a page of `GET /indexes/<uid>/documents` within 64 MiB (it says the `limit` it kept),
  a dump without the index in memory, `documents/edit` off the worker's loop; an index following a storage counts
  in its total and its facets only the objects the asker may read; Elasticsearch Basic sign-in from this machine
  is taken on every shard's connections; wrong `X-TYPESENSE-API-KEY` guesses are barred as wrong keys are.
- A search sorted by a field puts in order only as many documents as its page takes, a hit that shows every field
  goes out as its document is kept, and a key made through `/keys` is derived once, not at every request.
- A daemon started again right after `kill -9` served: the killed daemon's ring held
  its control socket for a moment after its death, and the new daemon took it for a
  daemon of its own and exited 0 without serving (test_raft_cluster's "node p2 never
  came up"); a Raft port still held that way is tried again for three seconds.
- A search runtime's `tasks.log` is rewritten as it grows and the bodies finished tasks keep are bounded (64 MiB):
  it was never rewritten in normal running, so the log and the worker's memory kept every document ever sent, and
  a deleted document's text stayed on disk. The oldest finished tasks are forgotten past 100,000, as Meilisearch
  forgets them past a million, and the task lines of a stopping runtime are written before it goes.
- One task's fault in a batch of search document additions fails that task alone: the batch's other tasks stayed
  `processing` for ever and replicas got nothing after them, and a task of another `primaryKey` was reported
  succeeded with its documents dropped.
- No search write is kept that the next start cannot read: a `primaryKey` past 511 bytes is refused, a document past
  64 MiB fails its task (`payload_too_large`), a failed batch leaves no record a restart applies, and an index that
  does not open at start keeps its place in `indexes.json` and its files.
- A new leader of a search cluster answers writes `503` with `Retry-After` until it has applied what the last leader
  appended: it gave out task uids those entries held, and a confirmed write was lost.
- A search runtime's ES writes are seen by the next request before their task is published: a second `_create` of
  an id is a conflict, `if_seq_no` holds, a GET by id finds what was just put, and `_update` the document just
  created. `_delete_by_query` deletes documents the Meilisearch API wrote, where it reported them deleted.
- Documents sent to a search index are written to the disk once: with `--fsync always` and no `on_index` script the
  index's journal names the tasks whose documents a batch is, where it held every document a second time beside
  `tasks.log`, written out of its tree on the loop and synced again. A start makes such a batch again from the tasks'
  lines, which keep what they were sent (through a rewrite of `tasks.log`, and a `DELETE /tasks`, which first has the
  journals written to segment files) until a segment file holds the documents.
- An Elasticsearch `_bulk` reads the documents its lines name from their files on the query pool before it runs: each
  line read a block on the loop, one after the other, and no search and no `/health` was answered meanwhile. `stats`
  shows as `cache_loop_reads` the file reads the answering thread made itself.
- Making API keys in a row no longer holds back the documents sent after them: every `POST /keys` queued a rewrite of
  `keys.json`, with its syncs, on the lane that builds every batch, so the first indexing after sixty keys took four
  seconds where it takes one. The file is written once for the keys as they stand.
- `documents/edit` on an index in partitions (`--shards`) is done once whenever its workers are killed: the changes
  the function made are kept beside the index before any partition takes them, and a start goes on with those, where
  it ran the function again over documents some partitions had already edited.
- A search copy (`--replicate`) that connects after live values were set holds them: it is sent every index's live
  values once it has caught up, where it learned each value only with its next change; and a copy sets a live value
  after the documents that came before it, not before them.
- A stream's `--acl` rule that names a host is judged by the client's address when the request is answered at the
  controller's node: a request another node handed there went without it, so an `allow` for one address refused its
  own client and a `deny` for one address denied nothing.
- A cluster cache replica's order from its daemon stands from when the daemon sent it: counted from when the worker
  read it, an order that lay unread while the worker was busy gave it the whole lease again, after the daemon's own
  had run out and another replica could be promoted.
- `socketley export` writes a mail runtime's smarthost password as it writes every other secret, where it wrote the
  `***` that `show` prints and the setup made a runtime whose password was `***`; `show --secrets` prints it, and the
  dashboard does not.
- `socketley tunnel share` and `tunnel connect` print what an edge says (a share's name, its reason for ending one)
  without the control characters in it, and a share name that is no host name ends the command.

- `sdk/socketley-config --libs` links Snowball's stemmers where the engine was built with them: a program built
  against the SDK from a tree with `thirdparty/libstemmer` failed to link on `sb_stemmer_new`.
- After a power cut, a journal whose size had reached the disk before its last blocks did (`--fsync interval` or
  `never`) is read up to its last whole record: the zeros at its end were read as empty records, and a search
  runtime refused the whole index, writes synced long before the cut included. The cache, db, idp, sync and the
  outbox read their journals the same way.
- Network drives: an NFS file handle and an SMB open name one file and never another. A file deleted
  and made again under its name is another file: an NFS client holding it gets ESTALE and finds the
  new one at its next open, and an SMB open keeps reading the bytes it opened, or is FILE_CLOSED where
  it held none. An S3 or WebDAV PUT over a file overwrites that file, as another client's overwrite
  does: its handles and opens read the new bytes (one writing it commits beside as a conflict copy). Before, the old handle read the new file. A file a drive makes has an id of its own, so one
  made under the name another was renamed from is another file too; a drive's writes keep the
  file's id and generation, a sealed bucket's commits included (they lost the id before).
- Network drives: a folder renamed is renamed at once to the drives' listings. A READDIR or
  QUERY_DIRECTORY that comes while its files move waits until they have and shows each file once,
  where it showed both folders half full; S3 lists both halves meanwhile. A rename into another
  share is refused as one (NFS4ERR_XDEV, SFTP's and FTP's own answer) in one place.
- Network drives keep a file's creation, access and change times as Windows FILETIMEs, each with a
  bit of its own for whether it is set: 1970 and 1601 are times, not "none", and a time before 1677
  or past 2262 (which ns since 1970 do not hold) is kept as it came; the write time past 2262 too
  (x-amz-meta-mtime in the same form), and to the ns for NFS and rsync. SMB's FileBasicInformation
  takes each time as given (smbtorture's timestamps.time_t_*). An object written before keeps its
  times, read from the old field, which is still written where the times fit it.
- S3: a SigV4 signature whose SignedHeaders list is not sorted by name, as curl
  8.5's `--aws-sigv4` writes it for SSE-C (`...-customer-key-md5` before
  `...-customer-key`), is verified in the order the client signed it, instead of
  answered 403 SignatureDoesNotMatch. A name listed twice, or more than 64 names,
  is still refused.
- SMB lock replay (MS-SMB2 3.3.5.14): a LOCK a client sends again after losing
  its answer, with the same LockSequence bucket and number, is answered success
  and not done twice. This holds for a resilient handle on SMB 2.1, and on SMB 3
  for a durable, resilient or persistent handle, or any handle of a connection
  that does multichannel. Before, the second LOCK was refused as a conflict with
  the first.
- SMB server-side copy (FSCTL_SRV_COPYCHUNK) answers a failure with what it
  wrote before it: a chunk past the source's end copies the chunks before it and
  ends with INVALID_VIEW_SIZE, a lock in the way FILE_LOCK_CONFLICT with nothing
  written. A chunk of no bytes is INVALID_PARAMETER. Its target needs its data
  writable (FILE_WRITE_DATA or FILE_APPEND_DATA, and for SRV_COPYCHUNK also
  FILE_READ_DATA), and a source opened with FILE_EXECUTE alone may be copied.
- SMB file controls ask the access Windows asks: FSCTL_SET_SPARSE a write right,
  FSCTL_SET_ZERO_DATA FILE_WRITE_DATA, FSCTL_QUERY_ALLOCATED_RANGES
  FILE_READ_DATA. FSCTL_SET_COMPRESSION with a format is NOT_SUPPORTED, and
  FSCTL_QUERY_NETWORK_INTERFACE_INFO naming a file is INVALID_PARAMETER.

- A share file's `recycle = <n>d` gives its bucket the lifecycle rule also when the bucket is made, or its
  versioning turned on, after the file was read: the first shard looks every few seconds, where the rule
  was made only when the file changed. The log says once, not at every look, that a bucket without
  versions keeps nothing.

- A share's `quota =` counts what a drive changes in its folder at once: a file removed gives its room back,
  and an open that overwrites a file (SMB's OVERWRITE_IF, a truncating open) counts the file it replaces,
  where it was counted as a new one and a smaller save took room instead of freeing it.

- A resolver keeps a name server's parent-side address (the glue that reached it) beside the child's
  own answer for the name, which may name an address that no longer answers; takes an answer that
  carries the name in another type only as the name's NODATA; and counts an AA answer that is an
  upward referral as a lame server, not as NODATA.

- A validating resolver asks a bogus answer again of another of the zone's servers, at most twice
  (`validated_bogus_retried`), takes a child's DS from the referral that carries it instead of asking for
  it again (`referral_ds`), and treats the root as insecure from any depth when no anchor of it can be
  checked.

- A dns runtime with many zones is fast to start and to ask: a name's zone is found by an index
  and not by comparing it with every zone, a zone file with many delegations is read in a moment
  (each name checked against the cuts above it, not against every cut), and a runtime whose
  configuration is larger than 4 MiB (100,000 zone files) is handed it. 100,000 zones are served
  4 s after the start; one TLD of 100,000 delegations was 37 s and kept the daemon busy for minutes.

- A referral that names many servers without glue (NXNS) costs at most three lookups of them for each
  delegation; a resolver asked about one went on to look up twelve of a hundred.

- A zone of this machine that no parent delegates (`home.lan`, a special-use name) is answered from
  its runtime even when it was made after the resolver. Before, its negative trust anchor and its
  forwarding waited for a restart: the zone was SERVFAIL with Extended DNS Error 10, or NXDOMAIN
  from the root's denial, kept for an hour.

- A validating resolver answers a signed CNAME chain that a zone's server gives whole in one
  answer. Such an answer was taken for a negative one with no proof, and came back SERVFAIL
  with Extended DNS Error 12.

- A client that sets CD gets a bogus answer's own records, unvalidated and without AD
  (RFC 4035 3.2.2), instead of SERVFAIL. delv and other validating stubs check them themselves.

- A DNSKEY that the parent's DS names but that lacks the Zone Key flag is reported as
  Extended DNS Error 11 (No Zone Key Bit Set), not 9.

- A zone below one already known to be insecure is insecure without a DS question, and so is
  the root when no anchor of it has an algorithm and digest the validator knows (RFC 4035 4.3).

- The query log of `daemon.resolver` names the runtime that asked (`client=runtime:<name>`).
  Every runtime runs in a worker process, and no worker named itself, so the log said
  `client=unix` for all of them.

- A validating resolver answers a signed wildcard's NODATA: a question for a type a
  zone's wildcard does not have, of a name the wildcard stands for, was SERVFAIL
  (bogus) with NSEC and NSEC3 alike, as RFC 4035's and RFC 5155's own examples were.

- The mDNS responder's answer to a one-shot querier repeats its question whole: a
  question whose name pointed into the query's header was copied as the pointer,
  and the answer's question did not read.
- SMB named streams: a stream is opened in any case of its name and keeps the
  case it was made in; a file overwritten or superseded keeps none of them; a
  stream, or a folder's ::$DATA, asked for as a folder is NOT_A_DIRECTORY, and a
  folder's ::$DATA otherwise FILE_IS_A_DIRECTORY, as Windows answers.
- SMB QUERY_INFO answers an information class only to an open with the access
  it needs, as Windows does: basic, all, network-open and attribute-tag
  information need FILE_READ_ATTRIBUTES, extended attributes FILE_READ_EA, the
  security descriptor READ_CONTROL.
- SMB QUERY_INFO answers INFO_LENGTH_MISMATCH below the size Windows declares
  for a class with a name or list (FILE_NAME_INFORMATION 8 bytes,
  FILE_ALL_INFORMATION 104, FILE_STREAM_INFORMATION 32, FILE_FS_VOLUME_INFORMATION
  24, FILE_FS_ATTRIBUTE_INFORMATION 16), and BUFFER_OVERFLOW above it.
- SMB READ and WRITE refuse an offset past INT64_MAX, a range that ends past
  it, and a write that ends past 16 TiB less 64 KiB, with INVALID_PARAMETER as
  Windows does. An offset of all ones means the end of the file only for an
  open that may append and not write; before, any open's write there appended.
  A write of nothing succeeds and changes nothing.
- SMB FileNormalizedNameInformation is answered on SMB 3.1.1 only, without the
  leading backslash, and empty for the share's root.
- SMB: a folder's times set by SET_INFO are kept (on its marker), where before
  they were answered as set and dropped.
- SMB rename beside an open of the folder: refused while that open may delete
  or does not share writing, as Windows refuses it. A folder watched by a
  change notification that shares reading and writing no longer blocks renames
  in it.
- SMB multichannel: a refused channel binding (another dialect, another
  client, SMB 2) is answered signed with the session's key and algorithm, so
  the client reads its status instead of taking it for a forged answer. A
  sign-in that names a session the connection does not have is refused with
  USER_SESSION_DELETED, as on Windows and Samba, instead of starting a new
  session under another id.
- SMB multichannel binding follows Windows and Samba on signing: a session
  signed with AES-GMAC binds only a channel that signs with AES-GMAC
  (REQUEST_OUT_OF_SEQUENCE, or NOT_SUPPORTED when only the channel signs with
  it), while HMAC-SHA256 and AES-CMAC bind each other. A channel's cipher has to
  match the session's. A channel may come from another ClientGuid on the same
  shard, and one whose session is on another shard is REQUEST_NOT_ACCEPTED.
- SMB: a request naming a session that has ended (logged off, re-authenticated
  wrongly, or replaced by a reconnect's PreviousSessionId) is answered
  USER_SESSION_DELETED signed with that session's key, every time. A client of
  a signed session, as on a drive that requires signing, reads it and signs in
  again instead of taking it for a forged answer.
- SMB sign-in bounds: of more sign-ins begun on one connection than it holds,
  the first begun is given up. Before, the one with the smallest id was, which
  is a random one.
- SMB delete-on-close of a file the user's policies do not let them delete is
  answered ACCESS_DENIED at the close, not UNEXPECTED_IO_ERROR; the file stays.
- SMB change notifications: a change of a file's times or attributes (and a
  modify time set) is reported to a watch of attributes, write time or
  creation; a watched folder that is removed ends its waiting notifications
  with DELETE_PENDING, as on Windows, where before they waited for ever.
- SMB share modes follow the access an open was granted: a file made by an
  open that only reads no longer counts as being written by it.

- SMB: FileAccessInformation gives the access an open was granted, not the
  share's most. A too-small buffer for a fixed-size information class answers
  INFO_LENGTH_MISMATCH. FileNormalizedNameInformation and
  FileFsControlInformation are answered. A READ of length 0 succeeds at any
  offset. Setting DIRECTORY on a file is refused, and so is overwriting a
  hidden or system file without asking to keep those attributes, as Windows
  refuses both.

- storage drives: a large file put over SFTP, SMB or NFS onto ext4 no longer waits
  for the disk at its close. Its commit renamed it over the empty file its create
  made, and ext4 writes a file out before such a rename returns: a 1 GiB SFTP put
  ran at 126 MB/s and now at 1,800 MB/s, SMB and NFS 8-13x faster.
- storage: a change of an object's user metadata alone (the mtime rclone sets after
  every upload, an extended attribute) writes its header's slot and never the
  object's bytes again; a 1 GiB file's new mtime wrote the whole file. The entries
  show over S3 as before (`x-amz-meta-mtime`). Objects written before read as
  they did; a header slot that carries user metadata is of a new kind (5), which an
  older socketley reads past, showing the entries the header was written with.
  An object of 1 MiB or more is written with a 20 KiB header whose two slots of
  8 KiB lie past its first 4 KiB (a drive's file keeps that room from its start, a
  hole that takes no block until a slot is written), so 2 KB of user metadata and
  ten tags change without writing it again; an older socketley reads such an
  object with the metadata it was written with.
- storage drives: a file an SFTP client makes is no longer committed empty at its
  open; the drives (SMB, NFS, SFTP, WebDAV) see it from its open on with the size
  it has, S3 once its close commits it, as an S3 object is there once its PUT is
  done. A crash before the close leaves no file, as OpenSSH's unsynced empty one.
  Small files over SFTP: one staging, rename, journal record and audit line less
  each; and an SFTP connection's answers of one turn go out in one write.
- storage: S3's bound of 2 KB of user metadata holds over every protocol: an
  extended attribute over SMB or NFS that takes an object past it is refused, as a
  PUT is (`MetadataTooLarge`); before, the drives took up to 8 KB.
- SMB: re-authentication on a session works. A client signing in again on its
  session (as Windows does when its Kerberos ticket is renewed) keeps the
  session, its keys and its open files; a re-authentication that fails ends
  the session. Before, it was refused with ACCESS_DENIED.

- SMB, SFTP: a file's last write time can now be set and is kept: Explorer and
  robocopy copies, `scp -p`, `rsync -t` and `sftp put -p` keep the source's
  time. It is the file's write time until its bytes are written again. S3's
  Last-Modified stays the time of the write.
- SMB: times before 1970 are kept. A file or folder made by CREATE now keeps
  the attributes the CREATE asked for (read-only, hidden, system, ...).
- SMB: delete-on-close is refused without DELETE access (ACCESS_DENIED), and
  for a read-only file, new or existing (CANNOT_DELETE). A CREATE with
  reserved options, a volume or device attribute, a temporary folder,
  undefined access bits, an impersonation level past delegate or a name
  starting with `\` is now refused. Opening a previous version for writing at
  a time with nothing of that name answers OBJECT_NAME_NOT_FOUND.
- SMB: a client that reconnects naming its previous session
  (PreviousSessionId) ends that session, and its durable handles wait to be
  reclaimed.

- Network drives (SMB, NFS, SFTP):
  - A file saved more than once in one open is no longer kept beside itself as
    "name (conflict <user> <time>).ext": the save after a small one (written into
    the object in place), or after any save into a bucket that encrypts its
    objects, took the drive's own last save for another client's change, and the
    file was left a save from midway -- zeros where its later bytes were. In a
    bucket that encrypts, such a save counted the whole file against the share's
    quota again and could be refused.
  - Over NFS, an fsync whose save the storage refused (the share's quota, no
    space left) now fails with that error (EDQUOT, ENOSPC). It answered success,
    and the bytes were not kept.
  - In a storage cluster with a share's `lock_home`, a write open on a node that
    is not the home works again; every one was answered UNEXPECTED_IO_ERROR.
  - A mesh node whose name holds a line end no longer makes the whois file the
    drives read for `from = mesh:` unreadable for every share; such a node is
    left out of it.
  - A clamd answer that names no virus ("stream:  FOUND") is a find, held as one;
    it was taken for a clean file.
- An idp's Kerberos records (`_kerberos` SRV and TXT) leave a dns runtime's zone
  when the idp is removed, and follow it when it is renamed; any runtime's
  records do.
  - An SMB compound now answers as MS-SMB2 3.3.5.2.7 and Samba do. An
    unrelated request that names the related FileId closes nothing (it is
    FILE_CLOSED). The related requests after a failed CREATE get the CREATE's
    error, a first request marked related is INVALID_PARAMETER, and so is a
    related one after a request whose session was not found. Before, an
    unrelated CLOSE of the related FileId closed the file the CREATE before it
    opened.
  - Over SMB, a file can no longer be renamed while another open of its folder
    may delete it or does not share deleting; the rename is refused with
    SHARING_VIOLATION, as Windows refuses it. An open asking READ_CONTROL alone
    now breaks another client's oplock, as Windows does (a lease keeps it).
    Oplocks follow Windows in five more of smbtorture's cases: setting a file's
    allocation breaks other clients' caching as a change of size does; an
    overwrite by an open of attributes alone leaves a level II oplock; a batch
    oplock's own writes no longer break it; an acknowledgment of a level II
    oplock already broken to none is INVALID_OPLOCK_PROTOCOL.
    Leases follow Windows in more cases too: a file set to delete on close by
    SET_INFO breaks the handles other clients cache; a rename that would
    several opens waiting on one lease are broken for in steps (writes, then
    handles, then reads by the overwrite itself) and wait together, the steps
    after the first in the same epoch; a write refused for want of access still
    breaks the file's level II oplocks; a rename that would
    replace a file open elsewhere waits for its leases' handles to be broken
    and goes ahead if that file was closed on the break, else is refused with
    ACCESS_DENIED; a lease granted nothing keeps the client's epoch; a folder's rename breaks the handles of the leases under it
    and goes ahead once their files are closed; no caching is granted of a file
    another open holds byte-range locks of; a v2 lease's parent key sent without
    its flag is answered as none.
  - SMB leases follow Windows in more cases (smbtorture `smb2.lease`, 33 of
    38 now). An open with more than a stat open's access (FILE_READ_EA,
    WRITE_DAC, ...) breaks other clients' write caching. An open to delete at
    close breaks their handle caching, and waits for the acknowledgment. An
    oplock is not granted beside another client's lease that caches handles, and
    a lease beside an oplock caches no handles. Only one lease caches writes. A
    lease answers in the version it was made with, epoch included. A break
    acknowledged on another connection of the same client and user is taken. An
    overwrite of an RH lease no longer waits for its break to none. A client's
    rename of its own leased file no longer breaks its own lease, and the other
    clients' leases are broken as the rename is taken, not once its file is
    committed.
  - NFS over Kerberos with integrity or privacy (`sec=krb5i`, `sec=krb5p`): a
    READ of 64 KiB or more is now signed or sealed as every other reply.
    Before, it went from the file unprotected, and the client refused it (the
    kernel's read failed with EIO). A client's NULL in its context (pynfs pings
    so) is now answered signed or sealed as well.
  - A storage with `--tls` and more than one shard now hands each SMB and NFS
    connection to the shard its client belongs to. Before, the shards' mailbox
    could not be made without the node directory, which such a storage has
    not, and every shard served the connections it took.
  - A file renamed onto the name of a folder, or a folder onto the name of a
    file, is now refused, as Windows and Samba refuse it. Before, it left a
    file and a folder of one name side by side.
  - Folders in a listing now show their own time, or the bucket's for one with
    no marker and for the share's root, instead of 1970.
  - Over SMB, a read-only file can no longer be deleted: deleting it answers
    STATUS_CANNOT_DELETE, as Windows and Samba do.

- NFS: a second OPEN of a file by the same open-owner now upgrades the first
  one. It gets the same stateid with the seqid advanced and the access of both
  (RFC 8881 18.16.3). Before, every OPEN got a state of its own. The Linux
  client then lost the file it kept open across a restart of the drive (EBADF
  after the reclaim), and the earlier states stayed open until the lease ran
  out. A file's first WRITE under a lock's stateid no longer answers
  BAD_STATEID: the client had retried it forever, and fsync hung. The COMPOUNDs
  of a session on one connection (SEQUENCE first, under any security, Kerberos
  included) now run side by side, up to 16, each answered when it is done,
  instead of one after another; one without a session (EXCHANGE_ID,
  CREATE_SESSION, ...) still runs alone.

- A search runtime answers more as Meilisearch 1.56 does, as the SDKs' own suites found: an embedder's `apiKey`
  hidden as Meilisearch hides one, `GET /search` taking `vector`, `hybridEmbedder` and `hybridSemanticRatio`, a hybrid
  search of a `userProvided` embedder without a vector falling back to its words, crops grown as Meilisearch grows
  them, `/similar` ordered by score and cut at `rankingScoreThreshold`, a swap keeping the indexes' `createdAt`, a
  batch's `writeChannelCongestion` and `internalDatabaseSizes`, vectors shown as 32-bit floats, hits of equal
  similarity in the order they were written, and `DELETE /dynamic-search-rules`, `/render-template` and `/network`
  no longer taken for Elasticsearch's index routes.

- A search runtime's Elasticsearch `_bulk` reads the whole body before it applies a line, as Elasticsearch does: a
  malformed action line, or an action Elasticsearch does not have, refuses the request with 400 and nothing of it is
  done, where the indexes the lines before it auto-created were left behind. A `query_string` that ends in `NOT` no
  longer reads a byte past its end (found by fuzzing). A search's typo and prefix terms take less time: their
  documents are joined and taken apart in place (W5 keystrokes 3-8 % and W3 searches 4-10 % less CPU at one client).

- A resolver that is removed takes its cache snapshot with it: one made again
  under the same name loaded what the removed one kept and answered from it.

- A proxy sends a request once more, on a fresh backend connection, when its
  backend closes before a byte of the answer and asking twice changes nothing
  (GET, HEAD, PUT, DELETE, OPTIONS, and a DoH query POSTed), fresh connection
  or pooled; then, or for any other request, it answers 502 and says so in the
  log, a line a minute.

- A resolver's DoH listener takes as many connections as its entrance opens,
  up to half the process's open-file limit: it took 256 and closed every one
  past them at once, which 128 HTTP/2 clients reached, and DoH then answered
  nobody.

- **An SMB file read while its writer's commit landed could come back wrong**: on a
  runtime of several shards, a client that opened a file another connection had just
  written could read zeros where the writer's bytes were, or be refused part-way
  with ACCESS_DENIED. The reader now reads the writer's bytes until the commit is
  indexed, a file it read through is closed only after its reads, and an I/O error
  is reported as one (STATUS_UNEXPECTED_IO_ERROR), not as a missing right.
- **A folder's rename over a drive is all of it or none of it**: its files were
  renamed one after the other, each judged just before its own rename, so a
  policy that refuses one file in the middle, or a rename the store refused,
  left the folder under both names behind `STATUS_ACCESS_DENIED`. Every file is
  judged before the first is renamed, what a later failure leaves renamed is
  renamed back, and the folder is read a page at a time, where every key of it
  was held in memory first. The rename is written down while it runs, and a
  start after a crash ends it: forward, or back where it was being taken back.
- **A WebDAV `LOCK` of a free name no longer empties a file put at the same
  moment**: the empty file it makes there was put without asking that none be
  there, after a stat, a listing and the lock's round of the shards, so a `PUT`
  answered 201 meanwhile was left with 0 bytes (327 of 359 in a test of both at
  once). It is put only where no file is, and the `LOCK` is then answered 200.
- **`POST ?unzip` asks whether the archive fits**: each file was held to the
  size the archive's directory gives it and their sum to nothing, so a deflated
  gigabyte of nothing unpacked to a terabyte, by a job that goes on when its
  client is gone. An archive that unpacks to more than the storage's disk has
  free, beside the archives being unpacked, is answered 507 before a file of it
  is written.
- **A file whose write failed is not committed with a hole in it**: a drive's
  write that the disk refused (`STATUS_DISK_FULL`) was counted as written, and
  the close after it committed the file with whatever lay there, zeros or half
  a write, in place of the bytes it had. The close is answered with the error
  and the file stays as it was.
- **The drives' audit names a person one way**: a session was named by the
  user's id over FTP, SFTP and WebDAV and by the access key it signed in with
  over SMB and NFS, so `audit --user` found half of what a person did. Every
  line names the user's id; the key is the line's `principal`, and
  `audit --user` takes either.

### Security
- **A Sieve script's answers and notices go from the user's own address**: `vacation :from` and `notify :from` took
  any address that could be read, and the runtime sent the answer or the notice from it and signed it as its domain's,
  so any account could write as any other of the runtime's addresses, to whomever a notice's `mailto:` named. A
  `:from` now stands only where it is an address of the user's (their own, one at each `--mail-domain`, an alias that
  comes to them); otherwise the mail goes from their own address and the log says so.
- **DANE holds while a domain's exchangers are asked again**: a mail runtime asks a domain's MX records again after
  an hour, and until the answer came it took the domain as unsigned and connected to the exchangers it still knew
  without asking for their TLSA records, so whoever stands between and breaks every checked connection was sent the
  waiting mail at the next question, unchecked or in the clear. What is known of a domain now counts until the new
  answer is in. A question no nameserver answers, about a domain DNSSEC had signed, is no longer passed to the
  system's resolver, whose answer nothing vouches for: the exchangers known serve and are asked again in a minute.
- **A line of IMAP commands is answered in its order**: a `FETCH` or `SEARCH` that names `THREADID`, the first of a
  session, gave the line back while it read the conversations, so the commands behind it ran first and it ran in
  whatever they left; with a second `FETCH` waiting and an `UNSELECT` behind it the worker, which every account
  shares, fell. It holds the session now as any command that waits does.
- **One IMAP `FETCH` holds no more than the connection takes**: a message's answer was made whole before any of it
  was sent, a `BINARY[...]` part decoded again for every item that named it and copied into the line, so one command
  of 256 items for a part of 18 MB made a line of 4.7 GB in the worker. A part is decoded once a message, large
  literals go out as they are held, and the line waits for the connection piece by piece.
- **Bounds on what one mail account may make the runtime keep and spend**: a user's folders take at most 1000 ACL
  entries (`SETACL` past that is answered `NO [LIMIT]`); `NOTIFY` takes at most 64 filters and 1000 mailbox names;
  a keyword is an IMAP atom whoever sets it, so one JMAP or an imapsieve script gave with a line end or a parenthesis
  is not kept, where it was written as it was into the index and into every `FLAGS` answer; a Sieve `:is`, `:value`
  or `:count` comparison is charged by the bytes it reads, where 64 KiB against 64 KiB cost one of a script's million
  steps; `fileinto` into a name with `*` or `%` files into INBOX, as into any name no folder can have; and a route to
  a domain nothing was sent to for two hours is forgotten, where one stayed for every domain ever written to.
- **A mail folder's name has a length**: a level of 255 bytes and 512 in all. IMAP's `CREATE` and `RENAME` and JMAP's
  `Mailbox/set` took a name of any length, megabytes as a literal, which is written with every index line of the
  folder's messages and kept in the worker every account shares; a longer one is refused.
- **A mail runtime keeps at most 1024 MTA-STS policies** (`SOCKETLEY_MAIL_STS_MAX`): one was kept for every domain
  mail went to, for as long as the policy asked, and whoever is answered or bounced to chooses the domain. Past the
  bound the policies that ran out go, then the one soonest to.
- **A metrics runtime holds a Kafka client's telemetry to a scraped line's bounds**: a series a stream passed on from
  a client's OTLP push was stored with as many labels of any length as the push carried; it now has at most 64
  labels, names of 256 bytes and 64 KiB in all, as a `remote_write` series has, and one past that is counted refused.
- **A TLS peer cannot make a server or a proxy keep what it never reads**: a TLS 1.3 client may ask for a new key as
  often as it likes, and each ask is owed a record in answer. One that asked without end and read nothing had every
  answer kept for it, on any TLS port and before any sign-in: 40 MB for the 1.5 million asks one connection sends in
  ten seconds. A connection with more than 64 KiB of such records waiting is ended.
- **An mqtt broker behind a proxy on its own machine counts wrong passwords again**: the ten tries an address has do
  not count 127.0.0.1, so every client of a WebSocket port reached through such a proxy guessed without end. A
  WebSocket client that comes from 127.0.0.1 is counted as the last address of the `X-Forwarded-For` the proxy wrote;
  one that reaches the broker itself stays the address it comes from, whatever it writes there.
- **A sharded mqtt broker forgets a shared subscription's group once nobody is in it**: whose turn a
  `$share/<group>/...` filter's next message is was kept for every group ever published to on two shards, under the
  filter its clients chose (up to 64 KiB each), after the last of them had gone.
- **An mqtt rule to a stream writes only its own record headers**: a `stream://` rule put the topic and the client id
  into the record's headers as lines, and MQTT allows a line feed in both: a publisher with a topic such as
  `sensor/a<LF>mqtt.client=admin` added a header of its own making, `mqtt.client` and `ce_source` among them. A line
  end in either is written as `_`.
- **A proxy refuses a backend's answer it cannot frame one way** (see the refusals above): relayed byte for byte, a
  head with two lengths reached a cache in front of the proxy that framed it by the other one, and over an entrance's
  HTTP/2 a field no stream may carry ended every stream of the client's connection, other names' among them.
- **A stream's web and NATS clients stay inside its ACL and out of the operator's settings**: the REST API's
  CreateTopics refuses a setting whose name or value holds a control character (a line end in a value was a second
  setting, `source` or `inbox` among them); NATS over `/~nats` counts wrong passwords against the client's address as
  `--nats` does; a JetStream stream needs read on each of its subjects and a push consumer write on its
  `deliver_subject`; a wildcard subscription is refused when a `deny` names a subject it reaches; an idp account's
  groups (`Group:<name>`) hold on every shard and over `--web`; a REST consumer commits and seeks only what it
  subscribed; a NATS connection ends with its `--users` or `--keys` line, and one that says no CONNECT in ten
  seconds is let go; a consumer keeps 512 pulls waiting; the broker's settings are described to who may
  describe-configs on the cluster; a client certificate's sign-in asks the script's `on_auth` (mechanism `SSL`).
- **A resolver's connections to upstream servers are bounded**: one TCP or TLS connection an address, kept ten
  seconds or more, had no count, so zones that name hundreds of addresses and answer every UDP question truncated
  had one opened to each (over 500 at once in a test); at most 256 are open at once now. The validator's table of
  zones whose trust it found, the one table of the resolver without a bound, holds at most 16,384 (`trust_zones`
  in `stats`).
- **A validating resolver no longer takes a parent zone's record of a delegation as proof that a name of the
  child does not exist** (RFC 6840 4.1): the signed NSEC or NSEC3 a parent keeps at a cut (NS, no SOA) covers every
  name below the cut in the order names sort in, and whoever could put an answer in front of the resolver had it
  answer NXDOMAIN or "no such record", marked as validated, for any name of a signed child zone, by replaying the
  parent's own record. Such a record now proves the absence of the cut's DS and nothing else, and neither it nor a
  DNAME's record says anything of the names below.
- A resolver passes over a datagram on a question's port that is no answer under the question's ID and goes on
  waiting for the server (`upstream_strays` in `stats`); the first datagram ended the attempt, so two forgeries
  that guessed the port made a name SERVFAIL. An answer whose question comes back in other letter case over UDP is
  asked again over TCP before the server is taken for one that folds case: over UDP it was believed, the case
  check switched off for that server by the forger it is there to stop.
- The QUIC connections a resolver keeps to authorities with `--dot-probe` are bounded at 256, as its TCP and TLS
  ones are (`upstream_doq_links` in `stats`).
- **A resolver with `--mdns` asks the link for at most 16 `.local` names at once, and one name once for all who ask
  it**: each client question started a thread of its own that waits up to a second, with no count, so a client that
  asked a few thousand `.local` names a second had the worker hold a thread for each until none could be started.
  The questions past the bound are answered SERVFAIL at once (`mdns_busy` in `stats`).
- **A blocklist the policy does not trust redirects nothing, however its `$dnsrewrite` is written**: the address of
  one `$dnsrewrite` was dropped and the rule kept, but a second one behind it stayed
  (`$dnsrewrite=192.0.2.1,dnsrewrite=192.0.2.1`), so a list fetched from someone else's URL could answer any name
  with an address of its choosing. A line of more than 4,096 bytes is no rule: one of more than 65,535 was cut where
  its text is stored, read back as no rule, and the image of every list was refused with it, so nothing was blocked.
  An RPZ feed's owner with a line end, a dot or a rule's signs inside a label is not taken, where it was written
  into the list as lines of its own.
- A validating resolver charges each DS digest of a zone's key set to the question's budget of 1,500 hashes and
  looks at the first eight signatures of a set: a zone could name hundreds of DS records and keys that share one
  key tag (a digest for every pair), or hundreds of signatures (the set's canonical form for each), and hold the
  resolver's loop for seconds with one answer.
- `--dnstap` keeps at most 32 MiB of frames for a receiver that stops reading, where 16,384 frames of up to 128 KiB
  each were kept, and a write to it gives up after two seconds, where it held the runtime's stop for good.
- **What a cache's `FT.*` indexes hold counts against `--maxmemory`**: an index is the search engine's memory beside
  the store and no limit saw it, so `FT.CREATE` let a client have the worker hold several times its limit (20,000
  small hashes: 8 MB of the limit, 20 MB more in their index). It is in `used_memory` now, a cache at its limit
  refuses `FT.CREATE`, `FT.ALTER`, `FT.SYNUPDATE` and `FT.DICTADD` as it refuses a write, and evicts by its policy.

- **A cache's `FT.*` reads every count whole and nests a query no deeper than 128**: a negative or oversized count
  (`FT.CREATE x PREFIX -1 ...`, `STOPWORDS -2`, `FT.SEARCH i * RETURN -2`, `PARAMS`, `GROUPBY`, `REDUCE`, `SORTBY`)
  read outside the command's arguments or stepped back onto the same word for ever, and a query of thousands of `(`
  or `@field:` ran the worker off its stack; any client could end or hold the cache with one command. Such a count
  is an error now, `LIMIT` takes 0 to 1,000,000, `DIM` 1 to 32,768 and `KNN` 1 to 10,000 neighbours.
- **`CLIENT TRACKING ... REDIRECT` takes a connection id and nothing else**: an id past 2^63 wrapped, passed the
  bound and indexed the connection table far outside it, which ended the worker. An invalidation reaches a RESP2
  redirect target only once it has subscribed, as in Redis, where any client could put `message` arrays into
  another client's replies; a redirect ends with its target's connection, so the next connection to get that id is
  told nothing (`broken_redirect`); a tracker or target that stops reading is closed at `--write-buffer` like a
  subscriber, where its queue grew without bound; and a key keeps one reader a connection id, not one a connection
  that ever read it.
- **`FT.DROPINDEX ... DD` deletes as `DEL` does, and a read-only cache refuses the `FT.*` verbs that write**: the
  hashes were removed in memory only -- back after a restart from the journal, still on every follower -- and
  `--mode readonly` obeyed `FT.CREATE`, `FT.ALTER`, `FT.DROPINDEX`, `FT.SYNUPDATE` and `FT.DICTADD`/`DICTDEL`.
- **A cache script cannot write into the `coroutine` table**: it was left out of the read-only stand-ins the other
  library tables have, so one client's `EVAL` could leave a value or a replaced function there for every later
  script of every client.
- **A tunnel's UDP service keeps taking new visitors when its flow table is full**: 1024 datagrams from made-up
  source addresses a minute shut every new visitor out, and at the agent one service's flows filled the table of
  all. A full table gives up its longest-silent flow, one the service never answered first, and the agent counts
  each service's flows apart.
- **An entrance relaying SMB over QUIC survives the storage closing first**: the relay freed its leg inside the
  completion that saw the storage's end and went on reading it, which ended the proxy's shard and every connection
  on it. A leg is freed once the completion that ends it has returned, and legs the ring still holds at a stop
  keep their memory.
- **An HTTP runtime bounds a request before it is whole** (idp, db, mcp, metrics, web, search, stream `--web`,
  DoH): half a request head and a byte now and then held a connection for good, so 256 such connections took a
  metrics runtime's port and 4096 an idp's, and nobody signed in. A request is now whole within 10 seconds of its
  first byte and a second per 4 KiB after, or is answered `408`; one address has a sixteenth of the connections
  before their first head is whole.
- **A db, mcp, metrics or search runtime refuses a request by its head**: the body was read whole, up to 4 MiB (16 MiB
  with `--receive`, a search runtime's `--max-packet` of 100 MB), before the key was looked at, so 4096 connections
  without a key held 16 GiB in a worker. A wrong or missing credential is answered before the body (`401`, a search
  runtime's `403` for a key it does not know, in each of its three APIs), and what unfinished requests hold together
  is 256 MiB at most.
- **A mail runtime's HTTP request signs in for itself alone**: the address an idp account sends as stayed on the
  connection, and behind the entrance the next client's request came on the same one, so a `--users` account read
  another's address from `/~mail/session` and sent as it by JMAP, signed with the domain's DKIM key.
- **A JMAP event stream ends with its sign-in**: one opened with a bearer token or the webmail's cookie went on
  after its account was disabled or signed out, and past its token.
- **An idp bounds its authorization codes**: one signed-in account could ask for codes without end, each kept a
  minute with up to 16 KiB of its request; now 64 unexchanged and 1024 in the hour per account, 100000 per shard,
  and a scope, nonce or code challenge longer than 1024, 255 or 128 bytes is `invalid_request`.
- **An idp's people search takes only a registered client's token**: `GET /users` and `GET /groups` answered any
  access token of the provider, so a resource server or a self-named application read the accounts with a token
  given for something else, and e-mail addresses and hidden accounts with an admin's.
- **The webmail's and the storage share dialog's people search see what a user sees**: they asked the idp as an
  operator, so an account was found by its private e-mail; now by name alone and 60 times a minute per user.
- **An idp and a db take a shard's call from their own shards alone**, and an idp of another runtime only the
  questions it asks for its users (`lookup`, `verify`, `ntlm`, `find-users`, `find-groups`): a worker of another
  runtime could name an account's groups or set a password.
- storage drives over SFTP: a client that sends READ requests and never reads the
  answers is answered up to 4 MiB ahead and no further; the answers were held
  without a bound. A connection that does not sign in no longer keeps its place
  for the idle time, and what it sends while a password is checked is bounded.

- **A search runtime's Elasticsearch API holds tenant tokens and idp tokens to their filters**: a tenant token's
  `searchRules` filter and an idp token's `x-socketley-tenantFilter` held on the Meilisearch API only, so the same
  token read every tenant's documents through `POST /<index>/_search`, `_count`, `_msearch`, aggregations and
  suggest. One decision now serves every API's search.
- **A search index name is never a path**: a name decoded from `..%2F` made, opened, renamed and deleted directories
  outside `--dir` (ES `PUT /<index>/_doc`, `/compact`, `swap-indexes` with rename, ES `DELETE`), with `%2e%2e` the
  runtime's own data directory. A name that cannot be one directory under `<dir>/indexes` is refused where it would
  make or open an index, and `/compact` asks the key's indexes.
- **The search runtime's ES API checks a key against every index an expression resolves to**:
  `_delete_by_query`, `_update_by_query` and `PUT /<x>/_mapping` checked the raw expression (`pub1,secret` passed a
  `pub*` key), `POST /_aliases` removed or aliased any index on `indexes.update`, and `HEAD /<index>`, `_mapping`,
  `_settings`, `_refresh`, `_flush`, `_forcemerge`, `/_search/scroll` and `DELETE /_pit` answered without a key.
- **ES scrolls and points in time belong to the credential that opened them, within ES's bounds**: another key could
  read or free them (`DELETE /_search/scroll/_all` without a key ended every export); now at most 500 of each are
  open (429), `keep_alive` is at most 24 hours (400), and the open scrolls hold at most five million hits.
- **A search key's indexes hold on the task routes, and a Typesense scoped key only searches**: `POST /tasks/cancel`
  and `DELETE /tasks` by a key reached every tenant's tasks and `GET /tasks/<uid>/documents` any index's documents;
  now only the key's own indexes. A scoped key held for every action of its
  parent and past its `expires_at`; now it is refused unless it searches with a parent that may only search, and
  after its `expires_at`.

- **A mesh coordination takes from a node's hello only what it can hold**: a node's `hub` went unchecked into the
  registry, whose lines it could add to (a pre-auth key of its own after the next start, or a line that kept the
  coordination from starting), and into static members' configurations, where a `PostUp` line ran on the member's
  device. A hub is a host:port now, and no registry field is written with a blank or a control byte. A node key that
  another node, a static member or the coordination holds is refused (`member add --public-key` too): the later one
  took the earlier one off every peer list.
- **A mesh node's reports cost the netmaps once a second**: a node, also one waiting for approval, had every netmap
  rebuilt with each changed `report`, and a link that never read collected them all. A node not in the network changes
  nothing, and a link holds one netmap. A node answers a peer's call-me-maybe once a second with eight pings at most.
- **A mesh coordination believes `X-Forwarded-For` from its own user's processes alone**, as DoH does: any local user
  could have refusals counted against an address of his choosing. Another local user's refusals count against that
  user, not against 127.0.0.1. A refused stranger's hostname is logged as a label.

- **A dns runtime's UPDATE key without `admin` reaches challenges alone, and the admin's records are never lost**: a
  record of type ANY under an `_acme-challenge` name passed as a challenge and was written into the admin's records
  (`records-update-<runtime>`), and once that file passed 4 MiB the next UPDATE wrote it anew from nothing. A record
  no update adds or deletes is answered FORMERR (RFC 2136 3.4.1.2), an UPDATE that would take the file past 4 MiB is
  REFUSED, and a file that cannot be read whole is left as it is (SERVFAIL). An UPDATE adds no challenge while 1024
  stand in the feed.
- **An unsigned UPDATE costs a dns runtime no file and no line of its own**: every UPDATE packet, from any address
  over UDP, had the `--keys` file read and a line written to the log. The keys are kept and read again when the file
  changed; the unsigned UPDATEs of an address are one line a minute.
- **`attach --pid` signals the process that attached, never a later one of its number**: the daemon kept the number
  alone, also across its restarts, and `stop`, `remove` and its own exit sent SIGTERM to whoever had been given the
  number since. It holds the process now (a pidfd, and its start time in the state file). An attached runtime whose
  process is gone is shown stopped; one attached by an earlier version comes back stopped after the upgrade's
  restart and attaches again.
- **`/metrics` is read without a session from 127.0.0.1 and ::1 only** when dashboard credentials are set: all of
  127/8 was taken, and a tunnel hands its visitors to a service of this machine from 127.0.0.2.

- **`socketley restore` as root fills no directory of root's**: the places a restore writes are named by the
  archive's own manifest, held only to a list of system paths, so an archive from elsewhere wrote as root into
  `/var/lib/cloud/scripts/per-boot`, a service's programs under `/opt` and the like. For a daemon that runs as
  another user, a restore run as root now writes outside the state and configuration directories only where the
  directory is the daemon's user's or the restore made it; a root not there yet is made in a top-level data directory
  or on a file system of its own. What it leaves is named, as before. A data directory that is root's while the
  daemon is not must be given to the daemon's user before a restore fills it.

- **`socketley login` sends no sign-in over plain http to another machine**: an idp address given as `http://`
  was taken for any host, and so were the token and device endpoints the idp names, so the device code and the
  tokens crossed the network in the clear. `http://` is taken for this machine only now, as `mesh join` does.

- **A script reaches no runtime but a cache through `socketley.cache.command`**:
  it sent any bytes to any runtime, so a script could ask a storage runtime for
  its users and their password hashes, which `socketley.storage` keeps from
  scripts. Now a runtime known to be of another type is refused by name, and the
  request goes as a client's bytes passed on, which only a cache serves.
- **A resolver's NSEC3 hashing is bounded a question** (CVE-2023-50868): a signed
  zone could make it hash a name once for every NSEC3 record of a referral, at up
  to 65,535 iterations each, or every ancestor of a long name at 50, also for
  answers its aggressive cache made. A question now gets 1,500 rounds of SHA-1
  beside its 16 signatures; past them the answer is SERVFAIL with EDE 0, and a
  record of more than 50 iterations makes its zone insecure without being hashed.
- **A quiet DoH connection is closed after `--idle-timeout`** (default 30s), as a
  DoT connection is: a connection to the resolver's DoH port that asked nothing,
  or never finished its TLS handshake, was held for ever.
- SMB multichannel: an answer about a session another connection holds (a
  refused binding, a sign-in or request naming it) is signed with that
  session's key only when the request was signed with it. Before, a refused
  binding or sign-in was signed with the session's key whatever the request's
  signature, so anyone who knew a session's id could have answers signed with
  its key for message ids of their choosing.
- SMB re-authentication: a sign-in leg naming an existing session must be
  signed with the key of the channel it came by, as smbd requires; an unsigned
  or forged one is refused with ACCESS_DENIED and the session stays. Before,
  such a leg was never checked, and anyone who knew a session's id could end
  that session with one.
- sync: a target whose delta signature (`?x-socketley-delta`) names a size of
  2^64 / 4 bytes or more no longer hangs the sync for ever. The block layout of
  such a size never finished being worked out. Found by fuzz_storage_parsers.
- SMB: a handle can no longer read or write bytes it was not opened for. READ
  needs FILE_READ_DATA or FILE_EXECUTE, and WRITE FILE_WRITE_DATA or
  FILE_APPEND_DATA (MS-SMB2 3.3.5.12 and 3.3.5.13). Before, any open could
  read, and an open granted only FILE_WRITE_ATTRIBUTES, an EA or DELETE could
  write the file's data. Found by smbtorture smb2.read.access.

- **A signed-in SMB client's state is bounded**: opens, trees, sessions, waiting
  requests and byte-range locks had no limit. Now a session holds 16,384 opens and
  1,024 trees, a connection 64 sessions and 1,024 waiting requests, a LOCK 64 ranges
  and a file 4,096 locks (STATUS_INSUFFICIENT_RESOURCES past each); an unsigned
  CANCEL is ignored, and a VALIDATE_NEGOTIATE_INFO that differs ends the connection.
- **Signed SMB requests cannot be replayed**: the same signed request was taken any
  number of times. Each message id is now taken once, within the credits granted
  (at most 8,192), and a request past it ends the connection.
- **One key no longer hides an SMB folder**: a key with an empty name (`a//b`) or a
  backslash, which S3 and WebDAV took, made the whole folder's SMB listing fail for
  every client. Such keys are now listed as Services for Macintosh writes them
  (U+F001..U+F029) and open by that name, or left out when no name can stand for
  them; WebDAV builds its keys as SMB does and refuses `..`, empty names and NUL with
  400; and a named stream (`file:Zone.Identifier`) is refused instead of being stored
  as a key, `file::$DATA` being the file.
- **`--max-bytes` holds for SMB**: a file written over SMB was committed without
  the check S3 and WebDAV PUTs pass, so a runtime of one shard with `--max-bytes 1M`
  stored 15 MB, and a file being written was held whole in `tmp/` before any check.
  Now every commit is judged against it, and the bytes a file being written holds
  count against it as they are written: past it, STATUS_DISK_FULL.
- **An SMB rename needs DELETE on the open it is made through**: a rename through
  an open for reading was taken, so a guest of a bucket anonymous users may write
  could rename through a read-only open.
- **SMB passwords can no longer be guessed without limit**: a client could try
  thousands of passwords a second, and SMB was answered to any address. Failed
  sign-ins are now counted by address together on every shard, past ten in a
  quarter hour answered STATUS_ACCOUNT_LOCKED_OUT, and a peer on the Internet is
  closed before it negotiates.

- **An SMB write or file size past 5 TiB is refused**: a write at an offset near
  2^64 wrapped the commit's count of 8 MiB parts to zero, and the commit wrote
  past the end of an empty list, killing the storage worker; a size of 2^64-2
  was stored as one. A write or a size past the largest object, 5 TiB, is now
  STATUS_FILE_TOO_LARGE, on the drive and again in its staging.
- **SMB sign-ins are bounded before they are made**: every NTLM NEGOTIATE in a
  SESSION_SETUP made a session that was never freed, with up to 64 KiB of the
  client's blob, so one connection that had not signed in could grow the storage
  worker by hundreds of MB. Now at most four sign-ins are under way on one
  connection, each finished within 10 s, a NEGOTIATE or mechanism list over 1 KiB
  is refused, and a connection that has not negotiated in 10 s is closed.
- **Resolver.** An RRSIG's signer is believed only when it holds the name it
  signs (an ancestor, a proper one for a DS): an on-path forger naming an
  unsigned zone as signer had a forged record, a forged NXDOMAIN or a forged
  DS in a signed zone taken as insecure, and served, where it is bogus.
  An answer too large for a UDP reply is truncated (TC) however large it is,
  where one past 4096 bytes was an empty NOERROR, and it is kept: each such
  question was resolved upstream again. `--recursion local` and a policy
  view's `local` mean 127.0.0.1 and ::1, not the rest of 127/8, from which a
  tunnel hands on its visitors from the internet: they were answered as this
  machine. A resolver has at most 4096 client questions under way a shard (or a
  quarter of its open-file limit, `SOCKETLEY_DNS_MAX_JOBS`); past them a question
  is answered at once, stale or SERVFAIL with EDE 14, where a flood of random
  names at a slow zone held a socket for each. DoH believes X-Forwarded-For
  only from a process of this user, root or the daemon's account, which the
  kernel says of the peer's socket: any local user could name an address, and
  with it another group's views and rules. A resolver's `--rate-limit` table,
  full, forgets the clients asked least lately, never all of them: a client
  with a /48 of IPv6 /64s reset every client's limit. A resolver answers ANY
  itself with RFC 8482's one HINFO record, as a zone's server does, and never
  asks upstream for it: it was resolved as a type and answered, and kept, empty.
  `--blocklist` and `--allowlist` refuse an `http://` list: one fetched in the
  clear is anyone's on the path to rewrite, and one allow rule unblocks all.
- **An idp's client_credentials token carries no scope it was not granted**: the
  token and the answer carried whatever `scope` the client asked for, which a
  service trusting the token's scope took as granted. A client line grants no
  scopes, so the token carries none, and the answer's `scope` is empty.
- **A request between runtimes says who asks, and a server's clients reach only a
  cache**: the request channel stamps each request with the name of the runtime
  that asks (the daemon names a worker's, whatever it says of itself) and whether
  it carries a client's bytes. A server's `--cache` naming a stream handed a
  WebSocket client's message to it as the stream's own shard would send it, and
  a crafted one, a Kafka request with the admin flag set, deleted a topic. Now
  a stream believes a forwarded Kafka request only from its own shards, and what
  a server's `--cache` carries reaches a cache and no other runtime, nor any
  runtime's verbs.
- **A drive sign-in that names no user of the storage is refused, on SMB, FTP and
  SFTP**: an idp account with a drive password that is no user of the storage
  signed in and was judged as a request without credentials, which a storage
  without policies lets list, read and delete every bucket. So was a user whose
  key was taken out of the credentials file while its SMB session was open, and
  an FTP session of a user of the credentials file, which saw every bucket. The
  sign-in is answered `STATUS_LOGON_FAILURE`, `530` or a closed channel now, an
  open SMB session ends within a second of its user's removal, and an FTP
  session is its user. An SFTP sign-in by a password the idp checks opens its
  channel, which it never did.
- **An SMB client's compound no longer runs inside the command that ended what it
  waited on**: a `CHANGE_NOTIFY` or waiting `LOCK` with a related
  `TREE_DISCONNECT` or `LOGOFF` behind it, then a `TREE_DISCONNECT` or `LOGOFF`
  of the client's own, ran the related one inside the other, which went on to
  erase the tree or session the related one had freed. Any signed-in client, a
  guest too, ended the storage's worker that way, and every client's S3 and
  drives with it. The rest of such a compound runs once the command that ended
  its wait is over, and a `LOGOFF` looks its session up again after its answer.
- **A read-only share changes nothing, by any protocol**: SMB took
  `FILE_DELETE_ON_CLOSE` with `MAXIMUM_ALLOWED` on a share with `read_only`, and
  from a guest where no `write = *`, and removed the file at its close; FTP
  asked a share's `read_only` nowhere, so whoever may write the bucket removed,
  renamed and made folders through it, and a guest removed files of a guest
  share. The `CREATE` is answered `STATUS_ACCESS_DENIED`, and every drive's
  write, removal and rename is refused where the storage judges it.
- **What an SMB client may make a storage hold or work at is bounded**: a
  connection that had negotiated and never signed in was let send a frame of
  8 MiB and stay for two hours, at 1,024 connections a shard; it takes a
  sign-in's frames alone now (128 KiB) and ends a minute after it was made, or
  after its last session ended. The answers of `\srvsvc` and `\lsarpc` that a
  client never read were kept without end; past 256 KiB a `WRITE` to the pipe
  is `STATUS_PIPE_BUSY` until they are read. A listing's pattern of 1,023 `<`
  cost every name of the folder some 30 million steps on the loop that serves
  the shard's other clients, S3 among them; a pattern is matched in pattern
  times name steps, and one longer than a name may be (255 characters, runs of
  `*` counted once) lists nothing.
- **One user's WebDAV locks leave the others theirs**: the drive's lock table
  had one bound for everyone together, so whoever may write one file took all
  65,536 with shared locks of it, each with an owner of up to 8 KiB kept by
  every shard, and every other client's `LOCK` was answered 503 for the hour
  they last. A user holds 1,024 at most and the owners 16 MiB together, each
  answered 503 past it. A shard that starts takes in its siblings' locks, and
  shard 0's byte-range locks and leases, a page at a time: a table of more than
  4 MiB was cut there and taken for whole, so the shard let a write past a lock
  it had not been told of.
- **An FTP connection that does not sign in ends after a minute**, as an SMB
  one does: greeted and never signed in, it held one of the listener's places
  for as long as it sent a `NOOP` or a new `USER` every quarter of an hour.
- **A WebDAV or Nextcloud sign-in by a user's name and password is checked off
  the loop**: the scrypt of a login profile's password, some 40 ms, ran on the
  loop that serves every other connection of the shard, for each first sign-in
  and each wrong password. It runs on a digest thread, as a drive's sign-in over
  FTP and SFTP does.
- **A scanner that knows only the address learns no name** (see the refusals above): a TLS hello without the
  runtime's name was handed its certificate, and with it the domain, of every runtime with TLS and `--domain`; a
  plain HTTP request with any Host was answered or redirected. IMAP and POP3 greetings no longer name the host either
  (SMTP's must). The manual says what a scanner still learns.
- **An idp's issuer over plain http is this machine's alone** (see the refusals above): `--issuer` took any address
  that began with `http://127.0.0.1`, a host of another domain included.
- **A cache's glob runs in bounded time**: a pattern with more than 1000 runs of `*` matches nothing, Redis's nesting
  limit, where one client's pattern ran in time exponential in them.

### Added

- the dashboard's group table of a stream shows each group's lag, the records behind summed over its topics and how
  long behind, from the stream's stats;
- search: the Elasticsearch API reads an index's analysis onto the index's own switches instead of refusing it: the
  `english` and `german` analyzers and custom chains of `stop` (`_english_`, `_german_`, a list), `stemmer`,
  `snowball`, `porter_stem`, `kstem`, `german_normalization`, the decompounders (by their `word_list`), inline
  `synonym`/`synonym_graph` and `edge_ngram`/`ngram`. An index cuts every field alike, so two text fields with
  different analyzers, files of words, grams on the query side and an analysis change on an open index are refused
  by name. The index settings `x-socketley-german-normalization` and `x-socketley-grams` are new, and
  `x-socketley-stemming` names a stemmer kind (`light:de`, `minimal:en`), `x-socketley-decompound` a word list.
- search: the Elasticsearch API sorts by `_geo_distance` (a `geo_point` field's distance from one point, in the unit
  asked for, ascending or descending), as Rally's geonames track asks; it was refused with `400` before.
- stream: `--amqp <port>` speaks AMQP 0-9-1 and AMQP 1.0 to queues kept on the log (the topic `amqp.<vhost>.<queue>`
  and its share group, so Kafka clients and share consumers read the same queue): exchanges of the four types and
  their bindings, publisher confirms after the disk, prefetch, ack/nack/reject, transactions, dead-letter
  exchanges with x-death, message and queue TTLs, `x-max-length` with each overflow, stream queues read from an
  `x-stream-offset`, direct reply-to; AMQP 1.0's `/queues/`, `/exchanges/` and older addresses, dynamic reply
  queues and link credit. pika, Celery, Spring AMQP and Qpid Proton connect unchanged.
- stream: Kafka Streams on `group.protocol=streams` (KIP-1071): the coordinator counts the tasks, makes the
  changelog and repartition topics and assigns tasks sticky over the processes; `kafka-streams-groups.sh` describes
  them. Delegation tokens (`kafka-delegation-tokens.sh`), signed in by SCRAM with `tokenauth=true`.
- stream: NATS's key-value buckets and object stores (per-subject limits, rollups, direct get, last-per-subject
  consumers, filtered purges), and NATS over a WebSocket at `/~nats` on `--web`.
- stream: `tier replica <cluster id> [<topic>]` serves another cluster's tiered topics from the same bucket,
  read-only; a mirror carries over the group offsets MirrorMaker 2's checkpoints left on this stream.
- stream: `--topics <file>` declares topics (partitions, any Kafka setting, `keep=`, `compact`, `delete`), applied
  at start and within a second of each change; `--replicas`, `--dns` (the entrance's certificate under `--tls`),
  `--notify-targets` (topics made, grown, deleted; the logs full and freed), and `--lua` with `on_auth`,
  `on_topic` and `on_group`.
- stream: the CLI's `consume --follow`, `tail`, `--from`/`--to` as times (`2026-11-01`, `03:00`, `-2h`),
  `--group`, `--print`; `produce` from stdin; `topic alter`, `group delete`, `group reset`, `acl list`, `verify`;
  `socketley stream passwd`, the same `--users` line `mqtt passwd` writes.
- stream: fetch sessions (KIP-227), ApiVersions features, KIP-937's timestamp bounds, producer ids expiring after
  a silent day and the offsets of an empty group after seven, a deleted topic renamed `-delete` and removed off
  the loop, the topics kept in a journal answered after its sync on the ring.
- stream: the bounds of a stream: 10000 partitions a shard and 100000 a runtime, 1000 members a group, 100 new
  producer ids a principal a minute, 50 new connections an address a second, no produce below 256 MiB free disk,
  32768 producers remembered a partition (the longest silent forgotten first), 262144 partitions a fetch session.
- stream: `/metrics` by API, API and error code, topic and group (at most 256 series each, the rest `_other`),
  and connections, fetch sessions, free disk, producers, ACL refusals and failed sign-ins by mechanism.
- The daemon's events on a stream: `socketley.runtimes` and `socketley.alerts`, compacted tables keyed by the
  runtime and the alert.
- stream: a cluster (`--nodes`): nodes with racks, a controller on Raft among one, three or five voters, replicas
  fetched as Kafka's followers fetch, the in-sync set, `min.insync.replicas`, eligible leaders (KIP-966), leader
  leases and controlled shutdown (a node that stops leaves every in-sync set at once, leading or only following),
  partition reassignment under the replication throttle, preferred leaders rebalanced, producer-id blocks,
  `nodes [promote]`, `partitions`, `move`, `elect`; KIP-848 groups migrate online both ways; `group.max.size` (1000
  members a group unless an admin sets it with `kafka-configs.sh`). The node port listens where the Kafka port does:
  on every address, or under `--bind` on that one alone. Checked with Jepsen's Kafka queue workload (pause and
  kill of nodes, with and without transactions).
- stream: nodes added and removed while it runs: `nodes reload` (a line appended to every node's file, the voters
  changed one server at a time), `nodes drain|undrain|remove`, `nodes balance [--dry-run]` (replicas spread by bytes
  and write rate), each move under the replication throttle.
- stream: `--web` (Confluent's REST Proxy v2 and v3, server-sent events, a webhook inbox, `--origins`), `--routes`
  to cache, db, mqtt, stream, search and webhooks with dead letters, `source=db://` (Debezium's envelope with
  `before`) and `source=storage://` (NDJSON objects in a bucket), Lua `transform` and `validate=lua`, OAUTHBEARER
  with an idp and its groups, `--principal-rules`, `socketley.audit`, lag in time and `lag.alert.ms`.
- stream: transactions and exactly once (KIP-98, KIP-447, KIP-890 both parts: `transaction.version` 2, epochs
  raised at every end; one past `transaction.timeout.ms` aborted within ten seconds after, as Kafka does), share groups (KIP-932, `share-groups`), Kafka clients' own metrics into a metrics runtime
  (KIP-714, `--client-metrics`).
- stream: tiered storage (KIP-405) in a storage runtime's bucket or any S3 (`--storage`, `--credentials`,
  `--cache`, `tier status|restore`), mirrors between sites with the same offsets (`--replicate`, `mirror
  add|list|promote`, active-active without loops), NATS and JetStream on the same log (`--nats`), JBOD (`--dir`
  a list), `--scrub`, DescribeQuorum and UpdateFeatures.
- stream: every Kafka API at Kafka 4.4's newest version, each version with what it means: Produce v13 and Fetch
  v18 by topic id, the new leader and its address in a `NOT_LEADER_OR_FOLLOWER` answer (KIP-951), OffsetCommit and
  OffsetFetch v10, TxnOffsetCommit v6, ListOffsets v11 with `-6` (the earliest local offset of a tiered topic),
  ApiVersions v5 (`REBOOTSTRAP_REQUIRED` to a client that reached another cluster), FindCoordinator v6 for share
  state, AddPartitionsToTxn v5 with a broker's `verify_only` batches, DescribeCluster v2 with the fenced brokers.
- `socketley export` and `restore` take a stream: its indexes and checkpoints written and held while its
  directory is copied (`stream <name> checkpoint --hold`), and every acknowledged record read back after a restore.
- **The fleet** (fleet_P84): a cgroup per runtime under the daemon's delegated one,
  `--memory` (memory.max) and `--cpu` (cpu.max), applied
  at once by `edit`; a worker killed at its limit three times in five minutes is left
  failed. `stats` and `/metrics` say what each cgroup holds, uses, was throttled and
  killed for (`socketley_runtime_cgroup_memory_bytes`, `_memory_limit_bytes`,
  `_cpu_limit_cores`, `_cpu_usage_seconds_total`, `_cpu_throttled_seconds_total`,
  `_memory_high_events_total`, `_oom_kills_total`, `_pressure_some_ratio`).
- Cluster runtimes are placed by what they need: each node says its version and what
  it gives (`--raft-capacity`, by default its RAM less a tenth and its cores less a
  half), and a replica goes where it fits and that is then least full in its scarcer
  resource; what fits nowhere is named. Every type may be a cluster runtime, with
  `--replicas all`, `--on <nodes>` and `{node.addr}`. `socketley cluster nodes`;
  `socketley cluster drain <node> [--wait] [--force]` moves a node's replicas away
  before they stop, and `cluster undrain` takes it back. A proxy's `@<runtime>`
  reaches every ready replica of a cluster runtime; a stream is ready with its
  replicas in the in-sync sets, a search with the committed tasks applied
  (`cluster_ready` in `stats`). The dashboard has a Fleet view
  (`GET /api/fleet`), with drain, undrain and scale.
- `socketley cluster update --binary FILE` (or `--deb FILE`, `--to VERSION` through
  `socketley update`) rolls a new version over the fleet node by node: drained, the
  file checked against the SHA-256 in the log, the daemon started again as it, gated
  on its replicas being ready for `--raft-gate`, undrained; `--status`, `--resume`,
  `--rollback`. `socketley cluster rebalance` moves replicas off the fullest node.
  `--replicas 2..4` scales by whether every replica runs at its limit; `--spread zone`
  spreads over the nodes' `--raft-zone`, `--near <runtime>` places beside one. A dns
  replica that recurses is its node's `daemon.resolver` while none is configured.
- mail: `--spool-shared` keeps every queued message in its `--storage` runtime too,
  written before the 250, and a mail runtime that starts delivers what the store
  holds that it does not; with it a mail runtime is a cluster runtime the fleet
  moves (`mail_spool_adopted`, `mail_spool_dropped` in `stats`).
- `--rate-limit` and `--global-rate-limit` on the HTTP runtimes (web, idp, db,
  metrics, mcp, search): requests a second per client address and over all of
  them, through the overload gate, a request past either answered 429
  (`shed_rate`, `shed_global_rate`).
- One overload gate in every runtime: `--max-connections <all>,<per network>`
  bounds a client's /24 or /56, a runtime under memory pressure (PSI) takes no new
  connection, and every refusal is counted by its reason (`shed_<reason>` in `stats`,
  `socketley_runtime_shed_total{reason}`). Every port listens with a backlog of 4096.

- A cache speaks RESP3: `HELLO 3` (with `AUTH` and `SETNAME`) switches a connection to it, and
  each reply then takes the type Redis 8 gives it -- `HGETALL` and `CONFIG GET` a map, `SMEMBERS`
  a set, `ZSCORE` a double, a miss `_`, `INFO` a verbatim string, `XREAD` a map of key to entries
  -- with published messages and (un)subscribe confirmations sent as pushes. node-redis 5,
  Lettuce, redis-py with `protocol=3` and Rueidis connect as to Redis 8.

- A cache keeps clients' caches current: `CLIENT TRACKING` (default mode, `BCAST` with `PREFIX`,
  `OPTIN`/`OPTOUT` with `CLIENT CACHING`, `NOLOOP`, `REDIRECT`) pushes an invalidation when a key
  a client read, or one under its prefix, changes, expires or is evicted, and the whole keyspace
  on a flush; `CLIENT TRACKINGINFO` and `CLIENT GETREDIR` report it. A sharded cache refuses it.

- A cache answers `ZADD ... INCR`, `CLIENT INFO` and `CLIENT LIST`, and `CLIENT SETNAME` keeps
  the name `CLIENT GETNAME` then answers.

- A cache speaks the strings, lists and generic commands of Redis 8.12.2, checked reply for reply against
  redis-server 8.12.2: `SET` with `EXAT`, `PXAT`, `IFEQ`, `IFNE`, `IFDEQ` and `IFDNE` and over a key of another type;
  `GETEX`, `LCS`, `DELEX`, `DIGEST`, `INCREX`, `MSETEX` and `MSETNX`; `LPOS`, `LPUSHX`, `RPUSHX`, `LMPOP`, `LMOVEM`
  and the blocking `BLMPOP`, `BLMOVE`, `BRPOPLPUSH` and `BLMOVEM`; `SORT` and `SORT_RO`; `COPY ... DB`, `MIGRATE`,
  `BLESS` and `FLUSHALL`/`FLUSHDB ASYNC|SYNC`; bitmaps, HyperLogLog and GEO (`GEOADD` to `GEOSEARCHSTORE`); and
  keyspace notifications (`notify-keyspace-events`) for every command in Redis's order, with Redis 8.12's subkey
  channels for hash and set fields. Under `--shards` a `SORT ... STORE` across slots is refused, as Redis Cluster
  refuses it.

- A cache's sorted sets, streams and shard pub/sub answer as Redis 8.12 does: `BZMOVE`, `BZMPOP`, `ZDIFF`, `ZINTER`
  and `ZUNION` with their `STORE` forms, `ZINTERCARD`, `ZMPOP`, `ZMSCORE`, `ZRANDMEMBER`, the `BYLEX` commands,
  `ZRANGESTORE`, `ZRANK ... WITHSCORE` and the rest; `XDELEX`, `XACKDEL`, trimming with `KEEPREF`, `DELREF` and
  `ACKED`, `XNACK`, `XREADGROUP ... CLAIM`, and `XADD IDMP|IDMPAUTO` with `XCFGSET` (a producer's ids kept for
  `idmp-duration`, replicated and kept over a restart); `SSUBSCRIBE`, `SUNSUBSCRIBE` and `SPUBLISH`, and `PUBSUB`
  gathered across shards.

- A cache's server commands as Redis 8.12.2 has them: `COMMAND` (`INFO`, `LIST`, `GETKEYS` and
  `GETKEYSANDFLAGS`) from its command table, `CONFIG` with Redis's parameters (`proto-max-bulk-len` and
  `client-query-buffer-limit` read and set `--read-buffer`), `OBJECT ENCODING` with Redis's forms, limits and one-way
  conversions, `DEBUG` with Redis's test hooks, `MEMORY`, `SLOWLOG` (with each entry's argument count and Redis's
  entry limits), `LATENCY`, `MONITOR`, `MODULE`, and `INFO` with Redis 8.12's sections and fields, `errorstats`,
  `keysizes` and `rdb_changes_since_last_save`, summed over the shards on the shared port. A command takes up to
  1024 * 1024 arguments, as Redis does.

- A cache's `CLIENT` (every subcommand: `KILL` with all filters, `PAUSE`/`UNPAUSE`, `NO-EVICT`, `NO-TOUCH`,
  `UNBLOCK`, `SETINFO`, `REPLY`), `ACL` (users, passwords, commands, categories, key and channel patterns and
  selectors, enforced on every command and a script's calls, with `ACL LOG` and `DRYRUN`), `FUNCTION` and
  `FCALL`/`FCALL_RO` (libraries on the cache's Lua, kept with the dump and sent to followers), `EVAL_RO`,
  `EVALSHA_RO`, `SCRIPT`, `HOTKEYS`, `BACKUP` and the read-only `CLUSTER` subcommands, as Redis 8.12 answers them,
  on `--shards` too. A cache with only the default user pays nothing for them. Scripts find `cjson`, `cmsgpack` and
  `struct` beside `bit`, as Redis's Lua carries them.

- A cache's hash fields and set members carry deadlines of their own: `HEXPIRE`, `HPEXPIRE`, `HEXPIREAT`,
  `HPEXPIREAT`, `HTTL`, `HPTTL`, `HEXPIRETIME`, `HPEXPIRETIME`, `HPERSIST`, `HGETDEL`, `HGETEX`, `HSETEX` and
  `HIMPORT`; `SADDEX`, `SEXPIRE` and their kin for set members; and `SINTERCARD`, `SDIFFCARD` and `SUNIONCARD`. The
  deadlines travel through `RENAME`, `COPY`, `SMOVE`, `DUMP`/`RESTORE`, snapshots, the journal and followers; a key
  without them pays one flag test.

- A cache answers `JSON.*` as Redis 8.12.2 (ReJSON) does: all 25 commands with both path syntaxes, filters,
  functions and typed arrays, kept in the dump, replicated, admitted against `--maxmemory` and on `--shards`.

- A cache's `FT.*` answers as Redis 8.12.2 does, over hashes and JSON documents: aliases, suggestions, spellcheck,
  cursors, `FT.HYBRID`, `FT.PROFILE`, `FT.CONFIG` and the `search-*` parameters, the legacy verbs, all four query
  dialects, `PHONETIC` (Double Metaphone) and Redis's error texts and reply shapes. Under `--shards` every shard
  holds its part of each index and a search is scored by the whole index, as one shard scores it; each shard keeps
  its own definitions file, so a first `FT.CREATE` on a persistent sharded cache no longer answers "Index already
  exists".

- A cache's Bloom and cuckoo filters, count-min sketches, top-k and t-digests (`BF.*`, `CF.*`, `CMS.*`, `TOPK.*` and
  `TDIGEST.*`) as Redis 8.12's module answers them, with the same numbers from `BF.DEBUG`, `CF.SCANDUMP`,
  `TOPK.LIST` and the quantiles, kept in the dump, carried by `DUMP`/`RESTORE` and the same on followers.

- A cache's time series (`TS.*`) as Redis 8.12 answers them: compressed or plain chunks, retention, duplicate
  policies, labels, compaction rules with every aggregator, `TS.MRANGE` and the other filters gathered from every
  shard, kept in the snapshot and followed by replicas.

- A cache's vector sets (`VADD`, `VSIM` and the rest of the `V*` commands, with `FILTER` expressions) as Redis 8.12
  answers them, on an HNSW graph of its own whose scores agree with Redis's and which a follower, a restart and
  `DUMP`/`RESTORE` hold the same; and the array type (`AR*` commands, sliced sparse and dense, with
  `array-slice-size`, `array-sparse-kmax` and `array-sparse-kmin` per runtime).

- A cache's `DUMP` and `RESTORE` speak Redis's RDB object format, so a payload moves both ways between it and Redis 8:
  `RESTORE` reads every form RDB 1 to 17 has had and checks a payload as Redis does with `sanitize-dump-payload`.
  `SYNC` and `PSYNC` make a link a Redis replica: an RDB snapshot and then every write's effect as Redis 8.12
  propagates it, so a redis-server 8.12 made a replica of a cache loads it and follows. A sharded cache, a follower,
  and a dataset with streams or module types refuse it with the reason.

- **A search runtime keeps Meilisearch's dynamic search rules** (`/dynamic-search-rules`, with the experimental
  `dynamicSearchRules` on): rules made, changed, listed, deleted and cleared as Meilisearch's tasks `dsrUpdate`
  and `dsrClear`, kept over a restart, and applied in every search whose query, filter and time their conditions
  meet. A pinned document stands at its position, a scaled one is ranked by its score times the weight, a weight
  of 0 hides it, and a query's `inlineRule` is applied beside them with its conditions' outcomes in the metadata,
  as Meilisearch Enterprise does.
- **`POST /render-template`** (experimental `renderRoute`) renders an inline template, an embedder's template or
  fragment, or an index's chat template on a document given inline or read from an index.
- **Composite embedders and multimodal fragments**: source `composite` (experimental `compositeEmbedders`) embeds
  the documents with one embedder and the queries with another; a `rest` embedder takes `indexingFragments` and
  `searchFragments` (experimental `multimodal`), JSON templates sent where its request says `"{{fragment}}"`.
- The experimental features a search runtime turns on are kept over a restart. `Meili-Include-Metadata` gives each
  result of a multi-search its metadata. `/network` answers `feature_not_enabled`, as Meilisearch with the feature
  off: Meilisearch's network of remotes is not built, socketley's clusters are `--nodes` and `--shards`.
- **A search runtime follows an idp's accounts** (`source=idp://<idp>/users` in its `--schema`, `--search <search>`
  on the idp): each account a document of its id, username, name, picture and its hidden and disabled flags, kept
  in step as accounts are made, changed, hidden and removed. The provider's rights come along: a hidden or disabled
  account is found only by the master key and an admin's access token, and the e-mail, which the provider shows its
  admins alone, is not sent. Only the search runtime the idp names is given the accounts.
- **A search runtime follows a storage bucket's names** (`source=storage://<storage>/<bucket>`, `--search <search>`
  on the storage), each shard followed on its own. An account of the idp finds a bucket's files only while the
  storage lets it list the bucket, and each hit is checked as a GET of its key would be judged before it is
  answered; a page can then come short, and the totals count what the bucket's rights let in.
- **A search runtime follows a mail runtime's messages** (`source=mail://<mail>`, `--search <search>` on the mail
  runtime), each shard followed on its own: a document a message with its user, folders, subject, sender,
  recipients, date and text. An account of the idp finds its own mailbox and the folders shared with it to read,
  and a renamed folder's messages are sent again under its new name. IMAP SEARCH reads the messages, as without an
  index.
- **Live fields** (`live=online` in a `--schema` line, `x-socketley-live`): a field a source changes often, each
  value a bitmap that a change flips a bit of, set by `PATCH /indexes/<uid>/x-socketley-live` or a source's live
  events, with no task and no text indexed again; filters and facets read it as any filterable field. On more
  than one shard a change reaches every shard's copy. A source is asked for every live value whenever it is
  followed anew, and searches wait for that, so a restart shows no stale value. An idp's accounts carry `online`,
  true while one holds a session that is neither signed out nor expired.
- **`socketley.search.live`**: a script of any runtime sets live fields as `PATCH x-socketley-live` does, one
  document's field or a batch, so a server or game script says `online` as a client connects and goes.
- `lock_home = <node>` in a storage share file: one node of the cluster decides the bucket's opens for writing
  and their byte-range locks for every node, so an office at two sites sees a file the other site has open as in
  use; while the home does not answer each node decides alone (`cluster_lock_home_unreached` in `stats`). The
  bucket's WebDAV locks are kept at the home as well and sent to every node, so a WebDAV lock on one node refuses
  an SMB or SFTP write and an untokened PUT on another, and the other way round. A WebDAV LOCK, refresh or UNLOCK
  the home does not answer is refused (503 with Retry-After), not held by one node alone.
- rsync's own protocol over a storage runtime's `--sftp` port: `rsync -a` to and from the drive with no rsync on
  its machine, a file's time kept as its `x-amz-meta-mtime`, both directions matched against the other side's
  blocks a piece at a time at any size, `-z` (zlibx), `--delete` that keeps what the client's filter rules shield,
  and incremental recursion. `-H`, `-A` and `-X` are refused.
- sync `--exclude`: a pattern that begins with `/` is matched from the top of `--dir` (rsync's way, `**` across
  folders), and one that ends with `/` names directories only; the matcher is shared with rsync's filter rules
  (`shared/util/path_filter`). Every pattern that worked before matches as it did.
- A storage's `?x-socketley-delta` (HEAD, GET of an object's block signature, PUT of literals and block numbers
  rebuilt into the object and committed whole) and the sync runtime on it: a changed file of 4 MiB or more goes to
  a socketley storage as its difference from the copy there (`delta_carried`, `delta_literal_bytes` in `stats`);
  any other S3 gets the whole file as before. The rolling-checksum delta is shared with rsync
  (`shared/storage/block_delta`). The sync runtime asks for the blocks' strong sums by XXH64
  (`?x-socketley-delta=2`) and checks the rebuilt object by its XXH64, so neither side takes an MD5 of every block
  or of the file for the delta; a client that asks without `=2` gets MD5's sums as before.
- **NFSv4.1 and 4.2 on `--nfs`**: the shares that name `nfs`, beside SMB and S3 on
  the same files with the same share modes and locks -- sessions with exactly-once
  slots, filehandles that survive renames and restarts, a grace period in which
  clients reclaim their opens after a restart, read and write delegations recalled
  over the back channel, server-side COPY and CLONE, SEEK and READ_PLUS over holes,
  ALLOCATE/DEALLOCATE, extended attributes (`user.*` as `x-amz-meta-*`), every
  shard serving each client's connections on one of them (`nconnect`), and RPC over
  TLS (`xprtsec=tls` and `mtls`).
- **SFTP and SCP on `--sftp`** for the network drives' shares, as OpenSSH's sftp, scp (old
  and new), rclone and sshfs drive them: keys from the credentials file, the idp's SSH
  certificates under its revocation list, passwords, device passwords and a code; host keys
  made in `<dir>/.ssh` and a host certificate from the idp; strict key exchange, ML-KEM.
- **What protects a storage's files**: `--clamav` streams every object written (S3,
  WebDAV, a drive) to clamd once its write is answered; what clamd finds is tagged
  `socketley-av=<name>` and read by admins alone (403, STATUS_VIRUS_INFECTED,
  NFS4ERR_ACCESS), what it could not scan is tagged `unscanned` and let in. A share's
  `audit = off|writes|all` writes who made, wrote, renamed, removed or read which file,
  sign-ins and refusals, to `<dir>/.fs/audit.*`, to the share file's `audit_targets`
  through the notifier's outbox and into a bucket's server access log, shown by
  `socketley <storage> audit`; `worm = 10y` keeps a share's files from being
  overwritten or removed for that long, by an object lock retention. Metrics
  `socketley_storage_av_total`, alerts in `examples/storage/protection.rules`.
- **Renames without copies**: a CopyObject with `x-socketley-move: true` renames its
  source in a socketley storage; the sync runtime asks it for a file renamed here,
  a cluster sends a drive's rename as one, and mail renames an IMAP folder's
  messages with one request. A cluster also carries a file's attributes, extended
  attributes and named streams.
- **storage_rpc version 5** for other runtimes: move, a folder's move, what changed
  since, a file's versions and their restore, the drives' sessions, judged as the
  user an idp access token names or as the asking runtime on a bucket of its own.
- **`shared/storage/s3_client`**: sync, the metrics archive and replication sign and
  put through one client.
- **The dashboard's Drives dialog** shows what clamd found and what `worm` refused,
  the audit, and edits the share file (`socketley <storage> share-file --set`), checked
  whole before it is written.
- **More of SMB**: directory leases (a folder's listing cached until a name in it
  changes, not by the changer's own change), SMB3 POSIX extensions (`mount -t cifs
  -o posix`), quotas on the Quota tab, names checked against the drive's users in
  the Security dialog, durable handles found again after a reconnect on any shard.

- **The network drives as Windows and macOS expect them**: Previous Versions and
  `@GMT-…` paths open a file or a folder as it was (versioned buckets), a recycle
  view (`#recycle`, `recycle_name`) where a removed file is read, dragged out to
  restore it or deleted for good; a user's saves of a file within `versions = 10m`
  keep one version; times, attributes, extended attributes and named streams
  (`file:Zone.Identifier`) are kept; sparse files with real holes (SET_ZERO_DATA,
  QUERY_ALLOCATED_RANGES); object IDs; a Security Descriptor computed from the
  rights; Apple's AAPL extension (Finder info in listings, aliases that follow a
  rename); open by file ID; delete-pending and POSIX deletes; a conflict copy
  instead of a lost write when S3 changed an open file.
- **`socketley <storage> shares|sessions|opens|disconnect`**, a Drives dialog in the
  dashboard, Lua `on_session` and `on_file`, the `socketley_storage_share_*`
  series, and a share file given by `import` taken while running.

- **Server-side copy on the network drives** (FSCTL_SRV_COPYCHUNK, _WRITE): a copy
  within a drive -- Explorer, robocopy, cp on a Linux mount -- is made in the
  server, and only the requests cross the network (32 MiB: 4 KB on the wire instead
  of 67 MB). The file system makes the copy (copy_file_range): on XFS or btrfs a
  clone that shares the source's blocks, and a part copied whole keeps the source's
  digests, so the copy reads no byte back.

- **Facets in the web interface's search**: the files found are counted by type (images, videos, audio, PDF, text,
  archives, documents) and by age (today, this week, month, year, older), each over what the user may read; a
  chip filters by it (`/~ui/search?q=..&type=..&modified=..`).
- **A name index per storage library and shard** (`<dir>/.search/<bucket>/<shard>/`): the web
  interface's search asks every shard at once and each answers from its own keys' names, by
  trigrams, where it listed every library whole. The shard that owns a key writes it as it
  changes, on a thread of its own, and a start fills in a store made before the indexes; a
  library not yet filled in is listed as before. The answers are the same. Changes are
  gathered for up to a second, staged and written off the loop without a sync, and a stop
  waits only for the batch under way. `stats` gives
  `search_indexed`, `search_unready`, `search_answered` and `search_batches`.
  `--search off` keeps them off.

- **SMB over QUIC** (`--smb 445,quic`, or `--smb quic` with no TCP port): the
  network drives on the storage runtime's own QUIC endpoint, its `-p` over UDP with
  the certificate of `--tls`, beside HTTP/3 under the ALPN `smb` (MS-SMB2 2.1).
  TLS 1.3 proves the server and hides the sign-in, so a client on the Internet is
  served over QUIC, where TCP refuses it; Windows 11 connects with
  `net use ... /TRANSPORT:QUIC`, Samba 4.23's smbclient with
  `client smb transports = quic`.

- **SMB over QUIC through the entrance**: a storage runtime with `--domain` and
  `--smb quic` but no `--tls` is reached on the entrance's QUIC port, which
  terminates QUIC with its own certificate and relays the connection's one
  stream to the runtime, the client's address with it.

- **JMAP SearchSnippet/get** marks what a filter looks for: each Email's subject and a preview of up to 255 bytes of
  its text around the first match, with `<mark>` around each and the rest escaped as HTML, where it answered null.
- **A search index per mail user**: IMAP SEARCH and JMAP Email/query judge the
  messages a user's own index holds without reading them from the storage. A
  string of letters and digits in BODY, TEXT, SUBJECT, FROM, TO, CC or BCC is
  answered by the index alone, FUZZY BODY with its RELEVANCY score too; other
  strings are looked up by trigrams and checked on the text the index kept. One
  shard writes each user's index and fills in mailboxes made before it; the
  answers are the ones reading the messages gives. `--search off` keeps a runtime from
  making and reading them. The documents' text stays on disk in compressed blocks, at most
  `SOCKETLEY_SEARCH_DOC_CACHE` MiB of them (64) held in memory per process.
- **IMAP SEARCH=FUZZY** (RFC 6203): `FUZZY` before a text key finds its words with typos forgiven and accents and
  case folded, as a search runtime does, and `RETURN (RELEVANCY)` scores what it finds; a search without `FUZZY`
  looks for the string as written, as before.
- **A search runtime's `--apis`, `--cache`, `--max-bytes` and `--notify-targets`**: each request is judged
  Meilisearch, Elasticsearch or Typesense by its path and headers, an API `--apis` leaves out answering 404;
  `--cache` bounds the documents kept in memory and is applied live; a write past `--max-bytes` fails with
  `no_space_left_on_device`; `--notify-targets` is told `task.succeeded`, `task.failed` and `quota.reached`.
  `--idp` lets an idp's accounts search with their access tokens, each held to the index's
  `x-socketley-tenantFilter` with the account put in.
  `--schema` declares indexes a line each (`movies public pk=id search=title filter=genre`), made and
  their settings applied when the file changes; `public` and `catalog` indexes answer searches with no key.
  `--lua` runs `on_index`, `on_search`, `on_results` and `on_task`: a document changed or dropped before it is
  analysed, a query changed before it runs, an answer changed, each task's end.
  Metrics: each index's documents, segments, bytes on disk and in memory and searches that found nothing;
  requests by operation, API and status; merges, the block cache, search and task times.
  `--shards n` keeps each new index in n partitions, each written by its own shard and read by all, so every
  shard answers searches over the whole index; shard 0 runs the tasks.
  A document's `_acl` tokens (`anyone`, `signed-in`, `u:<id>`, `k:<key>`) limit who finds it, its count and its
  facets with it; `searchCutoffMs` (1500 ms unset) and `--query-timeout` end the ranking early, marked by
  `X-Socketley-Cutoff`.
  `x-socketley-stemming` stems an index's words (Snowball's stemmers with `build-thirdparty.sh stemmer`, light ones
  otherwise): `runs` finds `running`, the written form first.
  `x-socketley-decompound` keeps compounds by their parts too (`Hausboot` found by `Boot`), split by the
  index's own words.
  `x-socketley-segmentation` cuts Chinese, Japanese, Korean and Thai by a dictionary the operator puts in the
  runtime's `dictionaries` directory (jieba, MeCab's IPADIC, UniDic or mecab-ko-dic CSV, or a word list), a
  Japanese word's reading beside it (`とうきょう` finds `東京`); `segmentation=` in a `--schema` line, and
  `kuromoji`, `nori` or `smartcn` in an Elasticsearch analysis, name one too.
  `--replicate url` with `--replicate-key file` makes a search runtime a copy of another, as a db's: it follows
  the source's `/~replicate` stream of the writes that succeeded, in task order, takes every index whole first where
  it must, answers searches, and refuses writes with 403 and the source's `Location`.
  `--archive url` with `--archive-credentials file` copies each quiet index's segment files to an S3 bucket; with
  `--keep`, an old day index is kept there alone and read back when a request names it (503 until it is open).
  `--scrub duration` reads every segment file back once a period and checks its CRC32C, putting a damaged one back
  from the archive.
  `source=stream://<stream>/<topic>` in a `--schema` line makes an index follow a topic, each record a document, where
  each partition stands kept once it is indexed; a stream's `--routes` takes `search://<runtime>/<index>`, a record
  delivered once its document is indexed.
  An index's segments on disk are read in pages through one cache bounded by `--cache` (format v3: a TOC with a
  CRC32C per part): the postings, positions, field lengths, facets, geo points and substring postings stay on disk
  until a search needs them, so a mail index of 200,000 messages no longer holds its postings in memory.
  `--nodes file` (a storage cluster's form) makes search runtimes one cluster: every write task goes through a Raft
  log and runs on each node once a majority holds it, so a task that succeeded outlives the leader; followers answer
  searches and send writes to the leader with 307.  The log is compacted to snapshots (a node behind one takes the
  writes after its last task from the leader, and only a node with nothing, or behind a task the leader has deleted,
  copies the indexes), nodes are added and removed by editing the nodes file (`join` on a new node), and API
  keys are the leader's on every node.
  Semantic and hybrid search over documents' own vectors (`userProvided` embedders): an HNSW graph per segment,
  `vector` and `hybrid` searches, `semanticHitCount`, `retrieveVectors`, and `/similar`.  The graph walks int8 codes
  calibrated per segment (or sign bits with `binaryQuantized`) and orders what it found by the f32 vectors, read from
  the segment's `.v` file through the block cache; `x-socketley-diskFormat: f16` halves that file.
  One search adds at most `SOCKETLEY_SEARCH_QUERY_CACHE` MiB (64) to that cache and a merge none, so a search over
  much of an index leaves the pages other searches read where they are (`socketley_search_cache_passed_total`).
  `x-socketley-storedAttributes` (and an Elasticsearch mapping's `_source`) stores only the fields named, the others
  indexed alone, as Tantivy's indexed-only fields.
  An Elasticsearch search sorted by score, of words in one field, finds its best hits by block-max WAND over per-block
  bounds each segment now keeps, instead of scoring every match.
  Request bodies sent with `Content-Encoding: gzip` or `deflate` are opened, as Meilisearch takes them.
  A search runtime's `--cache` follows the machine unless given (an eighth of its memory, 256M to 8G).
  The Elasticsearch subset on the same port (`--apis meilisearch,elasticsearch` by default): indexes with
  mappings, aliases and templates; `_doc`, `_bulk`, `_mget`, `_update`, `_delete_by_query`; `_search`, `_count`,
  `_msearch`, scroll and point in time with the Query DSL (match, phrase, multi_match, query_string, bool, term(s),
  range with date math, prefix, wildcard, regexp, fuzzy, dis_max, boosting, function_score, knn) scored by BM25,
  and aggregations (terms, ranges, histograms, date_histogram, stats, cardinality, top_hits); Basic, ApiKey and
  Bearer over `--keys`; `_reindex`, `_analyze`, `retriever` with `rrf`, `collapse`, the term `suggest`, knn over `dense_vector`, `geo_point` queries, `if_seq_no` and
  external versions. `--keep 14d` deletes indexes named by a day once that day is older.
  A `--schema` line's `source=db://<db>/<collection>` makes the index follow that collection (live changes, a
  saved cursor, a reset's leftovers deleted); `embedder=ollama:<model>` gives it an embedder.
- **idp people search**: `GET /users?q=` finds accounts as a name is typed (prefix from the first character, typos),
  an admin seeing e-mail and hidden accounts; "Show me in people search" on the account page; Lua
  `socketley.idp.find_users(idp, text)`.  The storage share dialog and the webmail's recipients ask it as a name is
  typed, and a mesh's `member find <text>` lists the accounts to add a member for (`member add --user` must name one).
  `GET /groups?q=` (and Lua `socketley.idp.find_groups`) finds the groups the accounts are in, an admin seeing how
  many are in each; a group only hidden accounts are in is found by admins alone.
- **metrics**: LogQL `|=` and `|~` read only the lines whose trigrams can match, from postings per day file. `| json` and `| logfmt`
  make a line's fields labels, with label filters (`| status >= 500`) and groupings over them.
- **storage**: search hits say where they matched (marked in the page), and `?versions` searches older versions.
- **mail**: JMAP `Email/queryChanges` (the user's last 16 queries); IMAP `THREADID` in FETCH and SEARCH (RFC 8474),
  the conversation JMAP's threadId names.
- **cache `FT.*`**: the Redis Query Engine over hashes -- FT.CREATE, FT.SEARCH with words, ranges, tags and KNN,
  FT.AGGREGATE, FT.INFO, synonyms and dictionaries -- on the search runtime's engine. A `$.field.a.b` SCHEMA field
  indexes a path into the JSON document a hash field holds.
- **Typesense API** on a search runtime (`--apis ...,typesense`): collections, import/export, search and
  multi_search with filter_by, facet_by, group_by, synonyms, overrides (curation), aliases and scoped keys.
- **`GET /tasks/events`** on a search runtime: the tasks as they end, as Server-Sent Events with `Last-Event-ID`.
- **`search://<runtime>/<index>` in `--notify-targets`**: every runtime's events can go into a search index, one
  document each.
  Embedders that compute vectors over HTTP: `openAi` (and every service speaking its API), `ollama` and `rest`
  (Text Embeddings Inference among them), with `documentTemplate` (a part of Liquid). Documents are found by their
  words at once and get their vectors after, in batches with retries and a cache by text; a changed document or
  template is embedded again, nothing else. A query's vector comes within `searchCutoffMs`, else the search is by
  words, marked `X-Socketley-Semantic: unavailable`. `apiKey` is redacted wherever settings are shown; `huggingFace`
  is refused with a hint, and no embedder URL reaches a cloud's metadata address.
  `--origins` now refuses a request from an origin it does not name, and ten wrong keys from one address in
  15 minutes bar it for 15.
- **`socketley search-repartition <search> <index> <n>`** (or `<search> repartition`): an index made again in n
  partitions beside the one searches read, then put in its place and opened anew by every shard.
- **`socketley search-reindex <mail|storage> [user]`** (or `<runtime> reindex`): a mail runtime's search indexes
  or a storage's name indexes made again from what each shard holds, in the background; searches meanwhile are
  answered as with `--search off`.
- **`socketley search <runtime> <index> [query]`** (or `<runtime> search ...`): an index searched from the command
  line, `--filter`, `--limit` and `--json` as the API takes them; `search-drop` and `search-repair` drop an index or
  rewrite its segments into one, and wait until it is done.
- **`socketley.search`**: a script of any runtime searches and fills a search runtime's indexes —
  `search`, `multi`, `facet_search`, `add`, `update`, `delete` (by ids or a filter), `get`, `settings`, `task` —
  each the Meilisearch API's request, answered as a table or nil, the error's code and its message; a write waits
  for its task with `{wait = true}`.
- **A search runtime** (`socketley create search find --keys file -s`, port 7700):
  full-text search for applications over the Meilisearch API (1.56), so the
  Meilisearch SDKs, InstantSearch through instant-meilisearch and Laravel Scout work
  against it unchanged. Text is split into words as Meilisearch splits it and ranked
  by its rules, with its scores: typos, the last word as a prefix, phrases,
  negations, filters, facets and facet search, sorting, distinct, highlighting and
  cropping, multi-search with federation, tasks and batches, API keys derived from
  the master key as Meilisearch derives them, tenant tokens, dumps. Each batch of
  writes becomes a segment file on the disk before its task succeeds, and the
  smallest are merged as they pile up. Not served: embedders and hybrid search,
  `/network`, dynamic search rules, render-template and `documents/edit`;
  `--shards` and `--lua` are refused for now.
- **Device passwords for the network drives** (`socketley idp-user auth
  drive-password alice add laptop`): an idp runtime makes a password per device,
  prints it once and keeps only its NT hash, which never leaves it. A storage whose
  `--idp` names it signs an SMB client in by the account's username and a device
  password, asking the idp to check the NTLMv2 proof, as the storage user of that
  name. Revoking a device ends its open sessions within seconds; signing out
  everywhere, a new password or disabling the account ends them too.
- **A share file for the network drives** (`--shares /etc/socketley/shares`):
  which buckets, or folders of them, SMB offers as shares, under which names,
  read-only or not, listed or hidden, for guests or not, and from which private
  addresses, in the grammar of the credentials file. A file that is wrong refuses
  `create` and the start, naming the line; the running runtime reads it again
  within a second of a change, and keeps the shares before a version it refuses.
  `read`, `write` and `admin` give users, IAM groups (`group:<name>`) or everyone
  signed in (`*`) rights through the share beside what IAM and the bucket's policy
  give them, never past a Deny, and not over S3. The same shares are served over
  WebDAV: `/~dav/<share>/` is the share's folder by its settings, its rights
  confined to it, and `protocols = smb, webdav` says which serve it. Recycle bins,
  versions and the rest are refused by name until the drives act on them.
- **`--smb` over IPv6, by `--bind`, and on `edit`**: a bare `--smb` port listens on
  every IPv4 and IPv6 address, or on `--bind`'s; `--smb [fd00::10]:445` names an
  IPv6 address; and `socketley edit NAME --smb ...` changes a stopped runtime's
  (or a running one's with `--restart`), where only `import` could.
- **The mesh runtime**: a private WireGuard network of a person's machines and
  devices. `socketley create mesh home --mode control -p 9460 --domain
  mesh.example.com --idp auth` coordinates it behind the entrance; `socketley
  mesh join mesh.example.com` makes a Linux machine a node, the person signing
  in at the idp by a device code, or a server with a pre-auth key (`socketley
  home key create`). A node programs the kernel's WireGuard over netlink -- no
  app, no `wg` or `ip` -- with an address of the network's random /16 of
  100.64.0.0/10 and /64 of fd7a:115c:a1e0::/48, a route to the range in a table
  of its own and a peer for every other node, and keeps a link to the
  coordination (Noise IK with the coordination's pinned key, inside HTTP's
  upgrade, so through the entrance on 443). A peer with no direct way is
  reached through the coordination's relay on that link. Phones, PCs, routers
  and ESP32s join as static members through a hub: `socketley home member add
  phone --format qr` prints a configuration wg-quick and WireGuard's apps take,
  once, as text, a QR code in the terminal, or a link that answers once. Pre-auth
  keys, device approval (`--device-approval`, `approve`), key expiry
  (`--key-expiry`, 180 days) and `nodes`, `expire`, `forget`, `rename`, `member`,
  `peers` verbs; `socketley_mesh_*` in /metrics. A node needs `CAP_NET_ADMIN`.
- **The mesh runtime gets routes, relays, rules and the rest of a network**: subnet routers
  (`--advertise-routes`, `--accept-routes`, `--no-snat`, a standby router taking over after 15 s) and exit nodes
  (`--advertise-exit-node`, `--exit-node`, `--exit-node-lan`), approved by an admin (`routes`) or the policy's
  autoApprovers; access rules in Tailscale's HuJSON format (`--acl`, `policy set|check|test|explain`) that each node
  enforces in nftables before Docker's DNAT, per port also through a router; relays of their own (`--mode relay`)
  with a DERP front and UDP sessions (`--udp-relay`); NAT traversal by STUN (`--stun`), disco pings, port mapping
  over PCP, NAT-PMP and UPnP, and the birthday method through a NAT that maps each destination its own way; a stub
  DNS on each node with split DNS (`--forward`), `dns-record` and `service` (an address and a name of their own);
  app connectors (nodeAttrs); flow logs from conntrack (`--flow-logs`); an audit log (`audit`, and in the daemon's
  log); node keys renewed before they end; HTTPS certificates for members over DNS-01 (`<node> cert`); several
  coordinations of one network in a Raft log of their own (`key create --control`, `coordinations`); unchanged
  Tailscale clients from 1.80 on (`tailscale up --login-server`); `--anycast` for a resolver whose `--health` says it
  is up; a node's WireGuard socketley's own by default (a TUN with the segmentation offloads, sealed and opened on up to
  four threads, GSO and GRO on one UDP socket that disco and STUN share; `--kernel-wireguard` for the kernel's, and
  `<node> wireguard` for what `wg show dump` gives); a relay's UDP sessions in the kernel's NAT where it may (`SOCKETLEY_MESH_UDP_KERNEL`), the relays of one `--region` linked and forwarding to each other (as derper's servers mesh), one region of a
  Tailscale client's map; a Tailscale client sent its map once and then only what changed (a moved endpoint as a
  patch within 100 ms), a relay's DERP client dropped past what it has not read, and a rule's `*` the network's own
  ranges, so 1000 clients get a join or a policy change in about a second; a relay in `--shards` that
  pass packets over the shards' mesh, and its own `--tls` with the send key in the kernel, reached on 443 through the entrance, which passes a runtime
  that ends its own TLS through by the ClientHello's name (`passthrough` lines, `passed_through`); `--dns <runtime>` telling the members a resolver of the coordination's daemon, which answers the
  network's names; a node joining from `SOCKETLEY_MESH_TO` and `SOCKETLEY_MESH_JOIN`. Elsewhere: `--bind mesh:<node>`,
  `--auth mesh:<node>[/<selector>]` at a proxy and an mqtt broker, a cache's `--tls` with `--replicate` to a mesh
  address, metrics scrape targets `mesh:<node>/<selector>:<port>`, and the daemon's `--raft-listen mesh:<node>:<port>`
  with `--raft-join mesh:<peer>:<port>`.
- **SMB change notifications**: a client that watches a folder (Explorer, the
  Finder, `inotifywait` on a cifs mount) is told of every file and folder added,
  removed, written again or renamed below it, whether the change came over SMB,
  S3 or WebDAV and on whichever shard; with WATCH_TREE everything below it.
  Changes between requests are kept, too many are STATUS_NOTIFY_ENUM_DIR.

- The idp serves the client credentials grant (RFC 6749 4.4) to a confidential client marked `service` in
  `--clients`: an access token whose subject is `client:<id>`, for a service that signs in as itself (a stream's
  OAUTHBEARER, `sasl.oauthbearer.method=oidc` in librdkafka). A public client and one not marked are
  `unauthorized_client`; discovery names the grant.
- A dns runtime with `--recursion local|lan|<blocks>` or `--forward [zone=]host[:port]` is a resolver for those
  clients: from the root down (or a forwarder), with a cache, DNSSEC validation from the root's KSK-2017 and
  KSK-2024, and the names RFC 6761 keeps answered locally. `--blocklist` and `--allowlist` take hosts, domain and
  `||name^` lists; `--block-answer` says what a blocked name gets; `--maxmemory` sizes the cache; `--rate-limit`
  limits each client. See DNS FLAGS, Resolving.
- A list file a resolver reads is compiled again within a second of being edited, replaced or removed, the old lists
  answering until the new ones are in place; `socketley edit` changes a resolver's flags on a stopped runtime, or a
  running one with `--restart`.
- A resolver keeps a query log by default (`--logs`, `--no-logs`, `--logs-keep 7d`): a line a question, a file a day
  under the state directory, readable by this user alone.
- `--dot <port>` serves DNS over TLS (RFC 7858, ALPN `dot`) under `--tls` with `--cert`/`--key`, or the certificate of
  the runtime's entrance, waited for until it is written. Padded queries are answered padded to 468-byte blocks over
  DoT (RFC 8467), keepalive is offered over TCP and DoT (RFC 7828), and client cookies get a server cookie (RFC 9018).
- `--doh <port>` answers DNS over HTTPS (RFC 8484, GET and POST of `/dns-query`) on 127.0.0.1; with `--domain` the
  entrance serves it over TLS, HTTP/2 and HTTP/3, taking the client's address from the entrance's X-Forwarded-For.
- `--forward` takes `tls://addr[:port]#name` (DNS over TLS) and `https://addr[:port][/path]#name` (DNS over HTTPS,
  HTTP/2 or HTTP/1.1), one connection kept to each and its certificate checked against `name`. A private block's
  reverse zone given a forwarder (`168.192.in-addr.arpa=192.168.1.1`) is asked of it instead of answered locally.
- `--forward` takes `quic://addr[:port]#name` (DNS over QUIC, RFC 9250) and `h3://addr[:port][/path]#name` (DNS over
  HTTPS on HTTP/3): the QUIC endpoint dials as a client too, one connection kept to each forwarder and its questions
  each a stream of it, closed after 30 seconds without one, and counted as `transport="doq"` and `"h3"`.
  `fuzz_quic_endpoint` feeds the endpoint datagrams from many sources.
- A resolver keeps its cache across a restart: written to `cache-<shard>.snap` when it stops, read back when it
  starts with the time it was down taken off every TTL.
- With `--shards`, a resolver's lists are compiled once, by shard 0, and read by the others.
- A resolver's figures are on `/metrics`: `socketley_dns_cache_lookups_total{result}`, `_validations_total{result}`,
  `_blocked_total`, `_upstream_queries_total`, `_upstream_queries_by_transport_total{transport}`, `_cache_bytes`,
  `_jobs_busy`, `_list_rules` and the rest, and `socketley_dns_queries_total` takes `transport="dot"` and `"doh"`; a
  DoT question is counted as DoT and no longer as TCP as well.
- `--policy <file>` gives a resolver groups of clients (`client <block> <group>`), names of its own (`record`, with
  wildcards, PTRs and views for split horizon), `hosts` files, and per group a block answer and a log level: the
  address, a hash under a key of the day, or no line.
- A dns runtime's script answers, blocks, refuses or drops questions in `on_query(q)` and `on_answer(q, a)`, and
  any runtime's script asks names with `socketley.dns.resolve(name, type [, fn])`.
- A resolver's verbs: `socketley <dns> lookup <name> [type] [--client a] [--trace]` says what a client is answered and
  why; `flush [name]`, `top [--clients|--blocked] [--since d]`, `lists [--update]`, `log [--follow] [--client a]
  [--blocked] [--name glob]`; and the policy edited a line at a time and in force at once: `block` and `allow`
  (`--for`, `--group`, `--remove`), `pause [--for d]`, `resume`, `group`, `client`, `record` and `device`, which
  gives a phone an id for its DoT name and DoH URL and prints the URL as a QR code. Any runtime's own verbs now reach
  its worker the same way (`socketley verb <name> <verb> ...`), every shard asked and the answers joined on shard 0.
- The policy takes `allow` and `deny` lines (for a group, until a time), `rewrite <name> <address|name>`, `pause`, and
  `device <name> <id> [group=g]`: a DoT client naming the id as the first label of its SNI, or a DoH client asking
  `/dns-query/<id>`, is that device and in its group whatever its address.
- `--blocklist` and `--allowlist` take `http://` and `https://` URLs, fetched by shard 0 and asked for again a day
  later with their ETag.
- `--doq <port>` serves DNS over QUIC (RFC 9250, ALPN `doq`) on every shard, over IPv4 and IPv6, under `--tls`, the
  second application on the QUIC endpoint HTTP/3 runs on.
- `--doh unix` serves DoH on a socket beside the daemon's instead of a port of loopback, which the entrance routes
  `--domain` to.
- A resolver's `on_query` may return `{ rewrite = "name" }` (answered as an alias of it) or `{ forward = "addr" }`
  (asked of that server alone, its answer kept out of the cache), and any runtime's script reaches a resolver's verbs:
  `socketley.dns.block`, `allow`, `record`, `flush`, `device` and `top`.
- `/metrics` has a resolver's `socketley_dns_upstream_rtt_seconds` and `socketley_dns_resolve_duration_seconds`
  histograms and `socketley_dns_ede_total{code}`.
- `daemon.resolver = "<dns runtime>"` in the daemon's config.lua has the daemon and its runtimes ask every name of
  that resolver's mailbox, so a mail runtime's DANE takes the AD bit of a validating resolver of this machine. The
  daemon says at start when it names no dns runtime that resolves.
- A client's reconnect, a server's upstream, a proxy's and a cache's names keep an address as long as its records
  live (a second to an hour) instead of thirty seconds, and at most eight threads of a worker wait on the system's
  resolver at once, where each name it could not answer had a thread of its own.
- `socketley.http()` asks the loop's resolver, and `daemon.resolver`'s when the daemon names one, instead of
  getaddrinfo on a thread; an address is kept as long as its records live, `SOCKETLEY_DNS_CACHE_MS` the most.
- A mail runtime's SPF, DKIM and DMARC lookups ask the loop's resolver, and `daemon.resolver`'s when the daemon names
  one, waited for within the message's budget on their helper thread; the system's resolver only for an answer too
  long for UDP. An answer is kept as long as its records live, a minute at most.
- A proxy's backend given by name is asked of the loop's resolver (and `daemon.resolver`'s) instead of getaddrinfo,
  its first answer waited for up to two seconds before the proxy serves, and an entrance route to a host name no
  longer holds the proxy's loop while it resolves.
- A client's first dial to a name asks the loop's resolver (and `daemon.resolver`'s) instead of getaddrinfo, waiting
  two seconds at most.
- The lookups made on a thread that waits for them -- the CLI's stream check, git fetch, tunnel and ACME checks, an
  HTTPS client's, a storage runtime's LDAP link, a mail runtime's content scanner and its last way to an exchanger --
  ask the same resolver first and getaddrinfo behind it, each within a deadline (five seconds; twenty for mail).
- A resolver answers from a secure zone's validated NSEC and NSEC3 records and its wildcards (RFC 8198): a name in a
  span no name is in, a type a name has not, a name a wildcard stands for, each answered with AD and not asked again,
  its negative records living no longer than the SOA's minimum. `synthesized` and `denial_records` in `stats`, and
  `socketley_dns_synthesized_total`.
- `SOCKETLEY_QUIC_CC` and `SOCKETLEY_QUIC_RETRY_AFTER` set every QUIC endpoint (HTTP/3, `--doq`, `quic://` and `h3://`
  forwarders); `SOCKETLEY_STORAGE_HTTP3_CC` and `_RETRY_AFTER` are still read when they are not set. A QUIC endpoint's
  messages name the runtime (`storage <name>:`, `proxy <name>:`).
- `/metrics` has the `socketley_quic_*` series of every runtime with a QUIC endpoint (HTTP/3, `--doq`, `quic://` and
  `h3://` forwarders): connections, handshakes, Retries, lost packets, bytes each way, and `socketley_quic_rtt_seconds`.
- QUIC v2 (RFC 9369) beside v1 on every QUIC endpoint: a client that offers v2 is moved to it by compatible version
  negotiation (RFC 9368), a Version Negotiation names v2 and v1, and a `quic://` or `h3://` forwarder offers v2 first.
- ECN on QUIC (RFC 9000 13.4): every endpoint reads the ECN bits of what it is sent (IP_RECVTOS, IPV6_RECVTCLASS),
  counts them back in its ACKs, and marks its own datagrams ECT(0) while the path is found to keep the marks.
- **Storage objects up to 5 TiB.** An object of parts may be 5 TiB; a single put,
  a part and a CopyObject stay at 5 GiB, as in S3, and a larger CopyObject is
  `400 InvalidRequest`.
- **A rename that copies nothing.** A WebDAV MOVE within a bucket that has never
  kept versions renames each object in the store, a folder of any size and a file
  of any size alike, where it copied every byte and refused folders over 256 MiB.
- **WebDAV locks** at depth 0 and infinity, exclusive and shared, with the `If`
  header, refresh, timeouts and `lockdiscovery`.
- **SMB network drives** (`--smb`): the buckets as shares for Windows, macOS and
  Linux over SMB 2.0.2 to 3.1.1, signed in with NTLMv2 (the access key and a
  secret of at least 20 characters), every request signed and, where the client
  can, sealed; share modes held across shards, folders renamed without a copy,
  a file held open readable after another client renames or deletes it, and
  `smbclient -L` listing the shares. Change notifications and leases come next;
  the man page's "Network drives" says what is not yet done.
- **SMB byte-range locks**, shared and exclusive, held against every other
  client's reads, writes and locks on every shard, waited for (PENDING, then
  granted, cancelled or ended by a close), and let go with a client that goes.
- **Two opens of one SMB file read each other's writes** at once, where each
  read the last committed bytes until the other closed.
- **An SMB connection answers its requests side by side**: many clients on one
  mount no longer wait for each other's syncs (16 writers under --fsync always:
  15 creates/s and 58 removes/s before, about 500 and 1600 now on a laptop).
- **An SMB file is committed without a copy**: the file it is written into is
  laid out as its object and renamed into place, where its whole size was copied
  into a new object at each close or flush (1 GiB: 2 GiB written, now 1 GiB).
- **SMB READs and WRITEs copy nothing in user space but the socket's read**: a
  READ is read into the buffer it is sent from and signed or sealed there, a
  WRITE is decrypted and its signature checked where it arrived and written
  from there (8 MiB requests: 7 to 8.9 bytes copied per byte before, 0 for a
  READ and 1.07 for a WRITE now; 1 GiB over cifs on a laptop: reads 371 MB/s
  before, about 650 now).
- **An SMB file is committed in place**: a commit writes the ranges changed
  into the object's own file, behind an apply journal a start applies again, so
  a 4 KiB change to a 1 GiB file commits in about 80 to 180 ms on a laptop's
  ext4 and the worker writes about 40 KiB for it (seconds and the whole file
  before). A read waits for the commit; a commit that finds the file open
  elsewhere, or comes after a cut, or is in a versioned bucket writes a whole
  file with copy_file_range instead, a reflink on xfs and btrfs.
- **An object a drive writes has a multipart ETag** over 8 MiB parts,
  `md5(md5(part 1)..md5(part N))-N`, its parts' digests kept beside it so a
  commit hashes only the parts it touched; its CRC64NVME is of the whole bytes.
  An object put whole over S3 keeps its MD5 ETag.
- **A write to a committed SMB file no longer copies it**: the write goes into a
  sparse file beside the object and the commit fills the rest with
  copy_file_range, a reflink on xfs and btrfs; one staging per key however many
  frames are in flight (4 KiB random reads and writes 16 deep into a 256 MiB
  file over cifs on a laptop: 8 IOPS and 4.3 GB written for 180 KB before, about
  30000 IOPS and less than what was written now).
- **SMB leases and oplocks**: a client caches reads, writes and open handles as
  it asks, and another client's open, write, rename or lock -- over SMB, S3 or
  WebDAV, on any shard -- breaks what it caches first, the open waiting
  (PENDING) for the acknowledgment up to 35 s. A folder with a file open under it
  is not renamed (ACCESS_DENIED), as on Windows. An open now also reads what another shard's open
  of the file wrote, committed for it before it is answered.
- A running resolver takes `socketley edit` of `--blocklist`, `--allowlist`, `--block-answer`, `--policy` and
  `--logs-keep` without a restart; `/metrics` counts what was blocked by list and by group
  (`socketley_dns_blocked_by_list_total{list}`, `_by_group_total{group}`).
- `--doh <port>` with `--tls` and no entrance serves DoH on its own TLS; `/resolve?name=&type=` and
  `/dns-query?name=` answer DoH's JSON form. A resolver answers DDR (`_dns.resolver.arpa` SVCB, RFC 9462) with its
  DoT and DoH, and `socketley <dns> profile <device> [--dot]` gives an iPhone or Mac a one-time link to its
  `.mobileconfig`.
- Lists take AdGuard's DNS modifiers (`$important`, `$dnstype=`, `$client=`, `$ctag=`, `$denyallow=`, `$badfilter`,
  `$dnsrewrite=`), `*` patterns and `/regular expressions/`, and `@ip`, `@client`, `@nsdname` and `@nsip` rules; a
  Response Policy Zone is a list source too (`rpz://<primary>/<zone>?key=`, by AXFR with TSIG from `--keys`), its
  QNAME, rpz-ip, rpz-client-ip, rpz-nsdname and rpz-nsip triggers taken. A list rewrites only when the policy says
  `trust <list>`.
- The policy takes `private` (answers of public names pointing into private networks refused), per group
  `forward=` and the switches `block-rebinding` and `no-aaaa`, `dns64-exclude`, `ecs` and `client <mac>` (a client known by its MAC
  address through the kernel's neighbour table); `--recursion mesh` and the mesh's names answered from a mesh
  runtime's state.
- DNSSEC trust kept as RFC 5011 says for each root key, `--trust-anchor <file>` for anchors of its own, negative trust
  anchors (`nta` verb, and automatically for undelegated names of this machine), the `anchors` verb, the root's key
  sentinel (RFC 8509), key-tag reports (RFC 8145) and NXDOMAIN cut (RFC 8020).
- `--local-root` keeps a copy of the root zone (RFC 8806), transferred daily and checked by its ZONEMD (RFC 8976).
- `--dns64 [prefix]` synthesizes AAAA from A (RFC 6147, `ipv4only.arpa`), and the client's network goes to the
  zones' servers for a group with `ecs` (RFC 7871).
- `socketley <dns> cache <name>`, `check [zone]` (a zone's delegation, NS, glue, DS, chain, serials and signatures
  checked from outside every 15 minutes, `socketley_dns_zone_check_*`, on the dashboard's Domains), and `stats`.
- An authoritative zone takes RFC 2136 UPDATE signed with TSIG from `--keys`, and its answers carry cookies and
  Extended DNS Errors.
- Metrics' LogQL reads a resolver's query log (`{job="socketley-dns"}`); a cache hit is timed from 1 µs; daemon.events
  gets a resolver's list, anchor and zone check changes; a cluster's resolvers keep their policy and local lists
  alike through the cluster directory; a script's `on_query` may wait (`socketley.dns.resolve` inside it), and
  `socketley.dns.stats()`; `sdk/examples/basic/home_resolver.cpp` and Lua examples under `examples/dns`.
- `--mdns`: `.local` names asked on the link for unicast clients (RFC 6762 5.1), and this machine's name and its
  runtimes' services (`_webdav._tcp`, `_smb._tcp`, `_mqtt._tcp`, `_http._tcp`) announced by DNS-SD.
- Every runtime's stub reads `daemon.resolver`'s cache in shared memory, read-only, before it asks the resolver.
- The query log is a segment log (the record batches of `stream`), kept by time; `--dnstap <file|unix:socket>`
  writes every client question and answer as dnstap.
- An authoritative zone answers an HTTPS record (`alpn="h3,h2"` with address hints) for each runtime name it publishes.
- `--dot-probe`: authoritative servers probed on port 853 and asked over TLS where that answers (RFC 9539), the
  state kept per server and a failure damped for a day.
- `--health`: a resolver writes its health for anycast to `<state>/dns/<name>.resolver/health` and
  `socketley_dns_healthy` (its own question to the root every ten seconds, with hysteresis; down when it stops);
  `examples/dns/anycast-health.sh` has BIRD or FRR announce the address by it.
- `shared/net/quic_streams`: raw QUIC streams for an application (bytes, acknowledgments, flow control and
  backpressure per stream); SMB over QUIC runs on it.

### Changed

- a stream reads a producer's next requests while the ones before wait for their sync (8 MiB a connection, 16 MiB a
  shard), while a partition of the shard syncs every write: they go into the next sync together, where every sync
  carried one request; and under `--fsync always` each partition writes its recovery point every 10 s, so a start
  after a crash reads what lies below it by its batch headers alone (a partition of 400 MB never rolled read all of
  it with its CRC);
- without `--acl`, a Kafka Streams group may delete what it has committed past of its own repartition topics
  (DeleteRecords, as Kafka Streams does every `repartition.purge.interval.ms`), where only an admin account could and
  those topics grew without end: asked by a login a member of the group has, from its address, of a topic named
  `<application.id>-<name>-repartition` that the group's topology lists. Anything else, its changelog topics
  included, stays an admin account's.

- A share whose `protocols` leave SMB out (NFS, SFTP, FTP or WebDAV only) takes names as written by default
  (`case = sensitive`): a Linux client could not make `ipt_ECN.h` beside `ipt_ecn.h` (a kernel tree), "File exists".
  A share SMB offers keeps `insensitive` (with NFS beside it too, where a Linux client then cannot make both names),
  and a `case` the file gives is taken either way.
- **`stats` and `ps --json` say what a client changed a moment ago**: they asked the daemon's copy of a worker's
  figures, published at most every 250 ms, so a count read right after a client's request was the one of before.
  The daemon asks the workers when the command is given and waits a tenth of a second at most; a worker that does not
  answer in time is read from the copy, with `figures_age_ms` saying how old it is.
- **A journal damaged in its middle refuses the start, one a power cut holed is cut**: the journal of a cache, an
  idp, a search index or a stream may hold a record that does not read *with whole records after it*. With a whole
  block of zeros between them it is what a power cut leaves that kept a later write and lost an earlier one: the
  journal is cut there as a torn end is, and the log names the file, the byte and the number of records behind the
  hole that went with it. With anything else between them the file is damaged: the runtime no longer starts on what
  came before and cuts the rest away, and the log names the file, the byte and the `truncate -s` that goes on
  without what follows. A tail with nothing whole after it is cut as before.
- A raft WAL and a stream's segment once it is in the tier's bucket let go of the page cache: written with
  RWF_DONTCACHE where the filesystem takes it (Linux 6.14), else dropped once synced or uploaded. Data read only at
  a recovery, or from the bucket, no longer pushes out what is read. The tier writes the pieces it reads into its
  cache file through the ring, not from the loop.

- A search runtime orders a facet's values in time linear in them (150,000 distinct values: 14 s to 61 ms), reads
  `distinctAttribute` from the field's column instead of building a table of the whole index per search, looks for
  open tasks from the first unfinished one, and copies and parses a document write's body once.

- A cache's `HELLO`, `INFO` and a script's `redis.REDIS_VERSION` name the Redis dialect they speak, 8.12.2, as their
  version, and `HELLO` names the server `redis`, so clients that choose by them (redis-py's client-side cache,
  `XGROUP`'s lag) take Redis 8's paths; `HELLO` named socketley's own version before (INFO's `socketley_version`
  still does). `AUTH` signs in a user of `ACL` and refuses a password the default user does not have (see the
  refusals above); another user's wrong password is `WRONGPASS`.
- A cache reads RESP requests as Redis reads them: an empty or negative array is nothing, an inline line ends at a
  bare newline and decodes its quotes and escapes (`SET k "a b"` sets `a b`), and each protocol error is named in
  Redis's words. Expired keys are swept every 100 ms, as Redis's `hz` does, and `DEBUG SET-ACTIVE-EXPIRE 0` leaves
  them to expire when they are looked up.

- A cache's stream commands answer as Redis 8.0 does, where they answered as 7.0:
  `XINFO CONSUMERS` names each consumer's `inactive` time and `XINFO STREAM FULL`
  its `active-time` (a `NOACK` read leaves a consumer inactive); `XREAD` takes `+`
  for the last entry; a group read that serves nothing still makes its consumer;
  `XSETID` below the stream's deleted id and an `XADD ms-*` past the last sequence
  are refused with Redis 8's texts, as is an unbalanced `XREAD`; a `BLOCK` inside
  a script answers at once instead of being refused; and a blocked `XREADGROUP`
  whose stream or group goes away is told `NOGROUP No such key ... in XREADGROUP
  with GROUP option`, where it was told `UNBLOCKED` or another `NOGROUP` text.

- A storage writes an object's body of 1 MiB or more, and a multipart part, past the page cache
  (RWF_DONTCACHE, Linux 6.14, where the filesystem takes it), so uploads no longer push out of it
  what is read. A smaller body stays cached.
- storage_rpc's `changes_since` answers from each shard's ring of its last 65,536 changes with a token, removals
  included (metadata `removed=1`), and `ExpiredToken` where they are no longer all kept; it takes the token in
  `start_after` and no longer a time.
- a mail runtime's CalDAV and CardDAV sync tokens are the storage's change tokens, so a sync sees what another
  client changed in the bucket; tokens from before this release are refused once (`valid-sync-token`) and the
  client lists again.
- a mail runtime's clamd scans stream on the ring, at most four at once a shard, and no longer hold a check lane.
- Signing out everywhere, setting a new password and disabling an idp account
  now end its device passwords for the network drives, as they end its mail app
  passwords; disabling ends the app passwords too, which it did not. A device of
  whoever the account was secured against signs in no more, and `enable` brings
  none back.

- DoH through the entrance no longer crosses a second connection: the entrance
  takes the DNS message out of the request and hands it to the resolver as one
  message on a connection to a DoH mailbox beside the resolver's own, and writes
  the HTTP answer itself. A request it cannot take apart still goes to the `--doh`
  listener, which answers it as before. `doh_direct` counts those handed over.

- A dns runtime keeps up to 4096 TCP and DoT connections a shard by default
  (half its descriptor limit, at least 256), where it kept 256: a thousand DoT
  clients made it close one connection for every new one, and almost nothing was
  answered. `--max-connections` sets it as before.

- A resolver given a certificate of its own (`--tls --cert --key` beside
  `--doh`) takes its DoH clients' connections whole: the entrance hands a TLS
  connection that asks for the resolver's name to it before answering anything,
  and the resolver speaks TLS, HTTP/2 or HTTP/1.1 and answers every request of
  it itself. `doh_handed` counts those connections on both runtimes, and
  `doh_h2_streams` their streams. `--tls` on a dns runtime is no longer refused
  without `--dot` or `--doq` when it has `--doh` on a port.

- A resolver with `--shards` keeps one cache for all its shards, `--maxmemory`
  in size: each shard kept a cache of its own share, so a name was resolved
  once per shard and the hit ratio fell with every shard added. A shard that is
  restarted comes back to the cache the others kept, and the snapshot is one
  file, `cache.snap` (a `cache-0.snap` is read once in its place).

- **SMB sessions are signed, and sealed only when asked**: a 3.1.1 session of a
  client that could seal was always sealed, which costs a pass of AES over every
  byte read and written. Now, as Windows Server and Samba do, a session is
  sealed when its client asks (cifs `seal`, smbclient `client smb encrypt =
  required`), and every session is with `--smb 445,seal`, which also refuses a
  client that cannot seal.

- HTTP/3 (a storage runtime's, an entrance's) listens over IPv6 as well as IPv4, each on a socket of its own, and on the
  address `--bind` gives instead of every IPv4 address; a client is counted against the per-address bound by its /64.
- mcp, idp, db and stream runtimes and a tunnel edge's TCP services listen over IPv6 as well as IPv4 when no `--bind`
  is given, each family on a socket of its own; web, metrics and a tunnel edge's front, on 127.0.0.1 by default, on
  ::1 beside it. A stream client over IPv6 is named the broker at the address it reached.

- `--zone` is no longer required on a dns runtime that resolves. A dns runtime with zones and `--recursion` or
  `--forward` is refused on a public address: make two runtimes, the resolver on a private one.
- A dns runtime's TCP connections now inherit keepalive (60/10/3) from their listener, so a client that vanished is
  reaped instead of holding a connection until the idle sweep.

- A search runtime keeps a new index in one partition, which every shard reads, unless a `--schema` line's
  `partitions=` or `search-repartition` splits it: with `--shards 4` each search walked the words of four partitions,
  and now answers about three times the searches a second. An index made before keeps its partitions, and
  `search-repartition <runtime> <index> 1` moves it over at the cost of one rewrite. A document read is answered by
  the shard that took it, where every one went to shard 0, and `stats` gains `partitions_written`.
- A storage keeps a small object (a known size up to 64 KiB, neither encrypted nor versioned) as a record in its
  bucket's segment log, where each was a file of its own written, renamed into place and synced with its folder: a
  PUT shares one sync with the others waiting and makes no file. A GET reads the record where it lies, a body a drive
  changes in place moves to a file first, a log is compacted once more than half of it is dead, and a start checks
  every record. A deleted bucket leaves the disk while the runtime runs, where it waited in `.trash` for the next
  start.
- A mail runtime's IMAP and POP3 greetings no longer name the host, and a connection refused under memory pressure is
  told `421 4.3.0 ... out of memory, try again later`, where it was told `421 4.7.0 ... too many connections from
  <ip>` and sent its admin looking for a limit that was not there.
- The daemon and its workers raise their open-file soft limit to the hard one (at most 1,048,576), where they raised
  it by 8,192: under a soft limit of 2,048 an SMB session holding its 16,384 opens left no descriptor for the next
  connection, whose NEGOTIATE went unanswered for 120 s. Every program the daemon starts (an `add` runtime, a
  program a runtime starts, the daemon's own re-exec for an update) gets the old limit back.
- A runtime's shards are placed one per physical core and L3 group first and on a core's second thread last, as the
  machine's topology in sysfs says, where they took `SOCKETLEY_CPUS` in its order and two shards could share a core
  while others stood idle; and no two runtimes' shard 0 share a CPU while one is free (a mail of four shards beside a
  storage of four takes 1.3 times the messages).

### Fixed

- **A metrics query that goes on in slices reads on every core again, and writes its answer beside the loop**: such
  a query read its series on one core, so a dashboard's range over 10,000 series and more took half as long again as
  before it went in slices; its helpers now read with it inside each slice and rest while the loop has its turn. Its
  answer, 800 MB of JSON for 100,000 series of an hour, was written on the loop and is written on the query's thread.
- **`EXPUNGE`, `MOVE` and a folder's deletion look each message up by halving**: each was looked for in the list of
  UIDs from its start, 5 * 10^9 comparisons on the loop for 100,000 messages.
- **A metrics runtime answers its other clients while a costly query is evaluated**: a query was evaluated on the
  loop from its first series to its last, so a second client's query and its `remote_write` waited for as long (757 ms
  beside a query of one second). A query has two milliseconds of the loop and goes on in slices on a thread of its
  own; beside the same query the others' 99th percentile is 5 ms.
- **A sync runtime gives up on a storage whose listing never ends**: it took page after page for as long as the
  storage gave a new token and kept every object named until the pull was decided, so a storage that always had one
  more filled the worker. Past four million objects (`SOCKETLEY_SYNC_MAX_LISTED`) the runtime notes it, brings and
  removes nothing and asks again later.
- **A web runtime keeps the first 4 KiB of what a FastCGI script writes to STDERR**, which is what the log line shows:
  a script warning in a loop had all of it held until it ended, 131 MiB for 96 MiB written.
- **A db query's count keeps no document, and a page read in its order none before it**: every match was kept until
  the answer was cut, so a count or a deep `skip` over 200,000 documents took 42 ms and takes 30.
- Mail's DMARC alignment uses a Public Suffix List built into the binary when
  the system has none, or an older one, at /usr/share/publicsuffix: on Arch and
  on Fedora without publicsuffix-list every domain was its own organisation, so
  mail from ops@mail.example.com failed relaxed alignment for example.com and
  was rejected or junked. The log says once which list is in force;
  `SOCKETLEY_PUBLIC_SUFFIX_LIST` names another file, and the .deb recommends
  publicsuffix.

- IMAP SEARCH and JMAP's text and body filters found a word that only an attachment of text held, a
  `text/csv` or `text/calendar` file sent as `Content-Disposition: attachment`, though the manual says they read no
  attachment; the preview already passed them over. Search, the trigram filters and the spam filter now take one
  decision for what is an attachment.
- The command line's HTTPS client kept the headers of an earlier answer in a reply it was given again, and read the
  first one of a name: a second answer's `Content-Length` could be the first's ("the answer ended 16 bytes short"), and
  `socketley acme`, which reuses one reply through an order, could read a stale `Location`. Each answer now starts
  its reply empty.
- An HTTP/3 client that let the server open fewer streams than the server let it open aborted the worker of the
  storage runtime or entrance it spoke to (an assertion in nghttp3), taking down what else that worker served until it
  was started again; any client could do it. The server now hears only of the client's own limit.
- `/metrics` writes a family's HELP and TYPE once, with every series of it under them, where a family two runtime types
  share would have had a head for each and Prometheus refused the scrape.
- A resolver validates a wildcard's expansion in an NSEC3 zone by the span over the next closer name, as RFC 5155
  7.2.6 gives it; it looked for a record matching the closest encloser, which such an answer does not carry, and
  answered most names under an NSEC3 zone's wildcard SERVFAIL.
- A mail runtime's checks asked no nameserver that `SOCKETLEY_RESOLV_CONF` gave as an IPv6 address, so with only
  such ones they found no record and a sender's DMARC `p=reject` was not enforced; every one is asked now.
- `is_public_address` judged an IPv6 address that carries an IPv4 one (NAT64 64:ff9b::/96, 6to4, Teredo) as public,
  so a webhook or notify target could reach 127.0.0.1, 10/8 or 169.254.169.254 through a NAT64 gateway. It now
  judges the IPv4 address inside, and documentation, benchmarking and site-local blocks are not public.
- The DNS client on the loop no longer sends a question under a clock-derived ID when the kernel's randomness fails.
- A resolver answers a DO client of an unsigned zone from its cache. It kept no DO copy of an answer that had nothing
  to add for one, and looked for none other, so every such question was resolved again: systemd-resolved and every
  validating forwarder set DO.
- A stale answer (RFC 8767) is given TTL 30 as the RFC and the man page say; one whose records had a TTL below 30
  was given that.
- A user allowed to list a library saw in `/~ui/` search, `?zip` and a drive
  folder copy the objects whose ACL keeps them from that user.
- WebDAV answers say `207 Multi-Status`, `423 Locked` and `424 Failed
  Dependency` instead of `Unknown`.
- WebDAV under litmus: MKCOL with a body is 415 and over a file 405, a PROPFIND
  body that is no propfind is 400, a COPY or MOVE with `Overwrite: T` takes away
  the file or folder at its Destination first, and a client sending its PROPFIND
  again with credentials after a 401 is no longer answered 400 (cadaver, davfs2).
- **stream**, a durable event log that speaks the Kafka protocol, so kcat, librdkafka, the Java client, franz-go
  and kafka-python work unchanged: topics and partitions in Kafka's own segment files, consumer groups, idempotent
  producers, the admin APIs, SASL SCRAM-SHA-256/512 (and PLAIN from this machine) with the users file mqtt and mail
  read, an ACL file in Kafka's words, a broker per shard, and records from mqtt's `--routes`, `--notify-targets`
  and `daemon.events` (`stream://`). `socketley <stream> topics|topic|produce|consume|groups|group`, and
  `socketley.stream` in scripts.
- `socketley mqtt-passwd` writes the SCRAM credentials of the password beside its hash; mqtt and mail read such a
  line as before.
- Duration flags take `y` (365 days).
- A stream's large fetch over TLS hands the connection's send key to the kernel, which encrypts the segment
  files as they go by sendfile, as other runtimes' large answers over TLS already did.
- `socketley.stream.subscribe`, `unsubscribe`, `commit` and `lag` in scripts: a subscription reads every partition of
  a topic, waits at each end for what comes next, gives its function the records a batch at a time, and with
  `group=` commits what the function took, so a restarted runtime or a reloaded script goes on from there.
- A stream under `--fsync always` writes a room of zeros ahead of a busy partition's records, so a sync of the next
  batches commits no ext4 journal transaction; `stats` gives `log_room_bytes`. The zeros are cut at a roll, a clean
  stop, and at the start after a crash.
- `--no-cluster` on a stream of several shards: one broker on one port, for a network that opens one. Every shard
  answers as broker 0 and passes on what another shard leads or coordinates; a fetch sends the leading shard's file
  by sendfile all the same. `stats` counts `relayed_requests` and `relayed_bytes`.
- A stream takes batches compressed with gzip, snappy, lz4 and zstd, opens them to check their records, and opens
  them for `consume`, `socketley.stream.read`, `stream dump --records` and the cleaner of a compacted topic.
- A stream writes a turn's small appends (up to 64 KiB a partition) into the page cache from its loop rather than
  through the ring, which on ext4 handed each to an io-wq thread; a write that takes more than a millisecond sends
  the next ten seconds' back to the ring. `stats` counts `log_inline_writes`, `log_ring_writes`, `log_slow_inline`.
- A compacted topic's `min.compaction.lag.ms` is acted on: the cleaner takes only segments whose every record is at
  least that old. It was taken and described, and ignored.
- A stream coordinates KIP-848 consumer groups (`group.protocol=consumer` in librdkafka 2.4 and later, the Java
  client's `consumer`): ConsumerGroupHeartbeat and ConsumerGroupDescribe, the assignors `uniform` (the default) and
  `range` on the broker, subscriptions by regex resolved there, static members, and a partition handed to its new
  member only once the one before gave it up. OffsetCommit v9 and OffsetFetch v8/v9 (several groups at once, the
  member asking) and ListGroups v5 (`types`) come with it. A group is classic or KIP-848 while it has members, and
  goes from one to the other, its offsets kept, once it has none.

- `--idp` and `--idp-audience` on a stream: Kafka clients sign in with OAUTHBEARER, a service with the token the
  idp's client credentials grant gave it (librdkafka's `sasl.oauthbearer.method=oidc`, confluent-kafka's `oauth_cb`,
  kafka-python's token provider) as `User:client:<id>`, a person with theirs as `User:<username>`; the session lasts
  as long as the token, as SaslAuthenticate says (KIP-368).

- Client quotas on a stream: `producer_byte_rate`, `consumer_byte_rate` and `request_percentage` for users, client ids
  and their defaults by DescribeClientQuotas and AlterClientQuotas, kept by shard 0, metered by each shard over eleven
  seconds; an answer over the bound carries `throttle_time_ms` and the connection is read again only after it
  (KIP-219). `stats` counts `throttled` and `throttle_ms`.

- The ACL and SCRAM admin APIs on a stream: CreateAcls and DeleteAcls keep rules beside the `--acl` file's, in its
  form (`meta/acl`), DescribeAcls lists both with Kafka's filters, and a file's rule stays; AlterUserScramCredentials
  and DescribeUserScramCredentials give SCRAM users beside the `--users` file's (`meta/scram`). Without `--acl` the
  quota and SCRAM APIs are for a client on this machine or an idp admin.

- `--web <port>` and `--origins` on a stream: HTTP behind the entrance with Confluent's REST Proxy (v3 clusters,
  topics, partitions and records, the streaming mode included; v2 topics, brokers and produce in json and binary),
  `/~sse/<topic>` for browsers (resumable by `Last-Event-ID`, a key filter), and `/~in/<topic>`, a webhook inbox
  checked as Standard Webhooks, GitHub, Stripe or Shopify sign, by topic settings `inbox`, `inbox.secret` (never
  shown), `inbox.header`, `inbox.prefix`, `inbox.encoding`, `inbox.fields`, `inbox.tolerance`, `inbox.key-header`.
- `shared/http/sse.h` and `shared/http/cors.h`: the db's feed, JMAP's push, the db's and mcp's CORS, and the stream's
  `--web` write server-sent events and answer browsers' origins one way.

- `--routes` on a stream: a topic's records handed to a cache, a db, an mqtt broker, another stream, a server or a
  webhook signed as Standard Webhooks, in each partition's order, from where each rule stood over a restart; what a
  target refuses or never takes goes to `<topic>.dlq` with why, and a loop ends after eight rules.
- A topic written from a db's changes (CDC): settings `source`, `source.collection` and `source.key` have shard 0
  follow the db's `/_replicate` and write each change as Debezium's envelope (op `r` for the snapshot a new topic
  begins with, `c`, `u`, `d` and a tombstone after it), going on from the db's change number over a restart.
  `source=db://<runtime>/<collection>` follows a db of this daemon by name over the request channel, with no key,
  wherever it runs; `topic show` gives where a fed topic stands.
- A topic's `source*` and `inbox*` settings are the operator's, given with `topic create --config`: a Kafka client's
  CreateTopics or AlterConfigs naming one, and `--web`'s topic create, are refused with POLICY_VIOLATION, and a
  client's AlterConfigs that replaces a topic's settings keeps them. An http(s) source is dialled only at a public
  address. `inbox.tolerance` is at most a day, and a webhook delivered again within it is answered and not written
  twice.

- `--keys` on a stream: `name secret [admin]` a line, signing in by SASL PLAIN. Without `--acl` a stream's
  administration (deleting topics and records, partitions, settings, quotas, ACLs, SCRAM) is an admin account's: a
  `--users` or `--keys` line ending in `admin`, or an idp admin, never a client because of the address it connects
  from. A connection whose account's line changes or goes (a new password, a key taken out) is ended within a second.
  `--web` takes the same keys (Bearer or Basic), bars a client after ten failed sign-ins, and judges an ACL rule's
  address by the client the entrance names.
- Topics named `socketley.` are the broker's own, as `__` ones are: a client neither makes one (CreateTopics,
  auto-creation, `--web`) nor writes one; the operator makes them with `topic create`.
- A Produce request's compressed batches open to at most 256 times the bytes of records it sent (at least 1 MiB, at
  most 64 MiB) together; past that the partition's data is refused with CORRUPT_MESSAGE.
- A KIP-848 member's `SubscribedTopicRegex` is matched against the topics when it or they change, not at every
  heartbeat, and refused with INVALID_REGULAR_EXPRESSION when matching it would cost more than 100,000,000 (its
  program's size times the bytes of the topics' names).

- `--group-delay` on a stream: how long a consumer group that has no members yet waits for more before its first
  assignment, Kafka's `group.initial.rebalance.delay.ms`; 3s unless given, `0s` to assign at once.

A stream is refused without `--users`, `--keys`, `--idp`, `--ca` or `--anonymous`, `--idp` without `--idp-audience`, and
refuses `--listen` and `--lua`.

### Performance

- The release packages for amd64 are built with profile-guided optimization from the tree's own training
  (`scripts/pgo/`), which drives every runtime type the way its clients do: instructions per request fall by about
  15-25 % on storage, search, db and a pipelined cache, 12-19 % on mcp and mqtt, 5-10 % on web, about 29 % on metrics
  and 1-4 % on mail.
- The event loop has one rule for spinning in every runtime: a quiet turn watches the kernel's task-work flag in
  shared memory for at most half a microsecond, only while two spins in three find work, never on a core another
  thread waits for and never longer than the loop worked. Under an even load on a few connections the loop spent 2.1
  times the CPU of one that only sleeps (157 ms against 74 ms for 200,000 messages); now the same (77 against 76).
  Each entry into the ring carries every queued submission and a turn's task work comes in with them: an mqtt QoS 1
  fan-out 1,090 -> 767 cycles a delivery, a stream's produce on four shards of one core 4.61 -> 0.53 ring entries a
  request.
- Disk and file work: a read, poll or timer of the loop takes no allocation (three before); one gate per ring decides
  by the time the calls take what runs on the loop (creates, renames, short writes, a stream's appends), so a slow
  disk sends them to the kernel's workers for 100 ms at a time, doubling while it stays slow, where a stream punted
  every append for ten seconds after one slow write; a socket that sends files stays non-blocking, so sendfile sets
  no flags around itself (a web asset of 64 KiB 5.02 -> 2.09 syscalls a request); a kept outbound connection is
  watched for its close instead of asked by a `recv` before each reuse.
- TLS 1.3 servers prefer AES-128-GCM, where OpenSSL puts AES-256 first, and send one session ticket where it sends
  two; a client that offers only AES-256 or ChaCha20 is served as before. A full handshake 2.82 M -> 2.34 M
  instructions, a resumed one 16 % fewer. A record no longer touches OpenSSL's error queue before it is read or
  written.
- cache: a plain `GET` or `SET` is served in a lane of its own, eight commands looked ahead with their keys
  prefetched: 1,049 -> 504 instructions a `GET` and 1,195 -> 625 a `SET` on one shard, 3,054 -> 1,361 and 3,327 ->
  1,485 summed over four shards. Every other command hashes its name once and reads a bulk length in one pass (`SADD`,
  `HSET`, `ZADD`, `LPOP` 4-15 % fewer instructions), and a bulk reply is written in one step (`LRANGE` of 100 14,569
  -> 12,778).
- cache: a sorted set past its packed form is a B+tree of 64-key nodes counted by subtree, not a skiplist: a `ZADD`
  into a million members 5,561 -> 4,582 instructions and 6,828 -> 4,345 cycles, a `ZRANK` 45 % and a `ZRANGE` of ten
  81 % less time, for about 7 bytes a member more. `FT.SEARCH` of 1,000 hits for a page of ten 56.4 -> 31.8 us of
  CPU.
- cache with `--shards`: a command for another shard's key reaches its owner as a parsed record, which the owner runs
  without reading RESP, and a key's slot is found without `memchr`; a shard far busier than its siblings for three
  ticks hands the connections of its keys to idle ones, which then send it only the commands: 250 connections on one
  key at `--shards 4` get 1.8 to 2 times the `LPUSH`, `LPOP`, `SADD`, `HSET` and `ZADD` a second.
- server: a Lua `on_http_request` builds its request and reads its reply through Lua's own API, 18,768 -> 12,683 user
  instructions a request; a WebSocket echo goes into the write queue without a string made per message. client: a
  line consumed over TCP 119 -> 112 instructions.
- storage drives: under `--fsync interval` or `never` an SMB commit, delete-on-close or rename no longer syncs the
  whole filesystem within 5 ms: an SMB put of 4 KiB files 12.7 M -> 1.95 M instructions a file (65 -> 1,193 files a
  second); callbacks moved rather than copied, shared metadata and audit lines gathered for 20 ms take a further
  1.54 M -> 1.20 M instructions and 976 -> 521 allocations a file. A WebDAV `PROPFIND` of 100 files 1.39 M -> 0.61 M
  instructions and 868 -> 59 allocations, a WebDAV `PUT` 137 k -> 120 k; SFTP's packets are sealed where their bytes
  lie with cipher contexts keyed once, and its backlog is sent without moving it down per window: a get 10 % fewer
  instructions and 334 -> 68 allocations a MB. A WebDAV folder `MOVE` renames 512 keys at a time: 10,001 files in
  3.7 s where they took 30.9 s.
- storage: a small `PUT` as a record of its bucket's log takes about 204 k instructions, 0.03 syncs and 0.6 syscalls
  where a file took 1,033 k, 2.06 and 9-10. A `GET` of another shard's object reads it where the owner said it lies,
  without a 64 KiB buffer cleared each time (4 KiB among 50,000 objects 98.4 k -> 84.2 k instructions); a change is
  dropped only on the shards that hold its key, so a `PUT` of keys read on other shards at `--shards 4` takes 452 k ->
  270 k instructions and 21.9 k -> 66.3 k a second.
- stream: a produce request decodes into the last one's room, parks its wait for durability in a slot and answers in
  place: 8.79 -> 1.65 allocations a request, 1,142 -> 989 instructions a record in batches of 100; with the disk gate,
  produce of one record a request 341 k -> 388 k a second on one shard and 996 k -> 1.19 M on four.
- mqtt: a QoS 0 fan-out to 100 subscribers 1,516 -> 565 instructions a delivery (the bytes built once a message), a
  QoS 1 fan-out to 50 3,663 -> 2,260 (sessions reach their connections without a lookup, an acknowledgement read into
  a small head), a fan-in from 16 publishers 3,447 -> 2,367 (a PUBLISH read straight into its message, a connection
  written once a dispatch); between shards a publisher's run on one topic goes as one frame.
- mail: SMTP about 9.9 M -> 3.8 M instructions a 64 KiB message and 1.75 M -> 1.26 M a 4 KiB one (the search filter
  built in one pass, headers read in one pass, the spool's buffers reused), an IMAP `FETCH` of every header of 1,000
  messages 84.7 k -> 73.0 k. A user's journal is written without lock or stat where one shard is its only writer
  (13.9-16.6 -> 9.0-9.2 syscalls a message on one shard), and a turn's deliveries to a user share one write: SMTP into
  four shards 1.46 times the messages a second.
- idp: the shards of a runtime share four hashing slots, and one hasher a slot answers the password checks of every
  shard in batches, its answer waited for on the asking loop's own ring: sign-in on four shards 138 -> 184-196 a
  second, as on one. The attempts in flight are counted in memory the shards share, so a sign-in sends no word to the
  other shards; scrypt's tables are kept, cleared, for the next hash rather than mapped fresh each time.
- db: a loop spins between requests only where that pays, 4.39 -> 0.59 syscalls and 34,487 -> 27,713 instructions a
  read by id; a shard following another's log reads only the indexed fields of a record; with `--shards` the reading
  shard shapes a single-document write before shard 0 takes it, 1.10 times the writes to one hot document.
- mcp: a `tools/call` 79,699 -> 60,178 instructions and 32 -> 11 allocations (a tool's schema read once, the request
  read in place, its arguments pushed into Lua from the parsed JSON); one returning 16 KiB 252,414 -> 83,419 (JSON
  escaped sixteen bytes at a time), a `resources/read` of 1 KiB 57,546 -> 44,606.
- web: a gzip copy is made only for a client that takes gzip, 31,809 -> 21,407 instructions a request over 10,000
  pages of 4 KiB; a path found missing is remembered while the tree is watched, a `404` 25,829 -> 22,213 instructions
  and 1.03 -> 0.03 syscalls.
- metrics: a scrape's lines are matched by position to last time's series, decimals read in one multiply and samples'
  bits written a word at a time: about half the instructions a sample (2,213 -> 1,079).
- dns: each zone has a flat index of its names, 10-12 % fewer cycles an answer; a TCP answer goes through the ring,
  0.43 -> 0.004 syscalls.
- sync: a path is opened beneath the folder in one call and a file of up to 8 KiB sent with its head: a first copy of
  10,000 files of 4 KiB 182 k -> 129 k instructions and 21.8 -> 13.2 syscalls a file (10,619 -> 16,541 files a
  second); an outbound answer's head is read once and S3 signing builds no temporaries, 82.4 -> 42.4 allocations a
  changed file.
- tunnel: a relayed byte is copied once a hop where it was copied three times, 44 % fewer user cycles and 10 % more
  throughput; a credit grant reads the link's round trip once a millisecond, not on each grant.
- mesh: a node's TUN device is polled and read until empty, so TCP through the mesh takes 21.6 M -> 11.1 M
  instructions and 3,580 -> 133 syscalls a MB; the DERP relay finds a packet's destination by its key's bytes, 2-4 %
  fewer instructions a packet.
- search: text of ASCII is cut into words by table, 470 k -> 201 k instructions a document indexed (34 k -> 55 k
  documents a second); facets are counted from rows of bits and an empty query's page taken off its candidates as a
  set, 864 k -> 346 k instructions a faceted, filtered search (11.4 k -> 50 k a second). A batch's documents are cut on
  several threads, a large one built as up to four segments, and merges run on a lane of their own.
- sql: a range relation against a value no row changes is checked on a row's stored bytes, 6,100 -> 182 instructions
  a row of a sequential scan; a GiST range entry carries its span, `&&` 6.11 M -> 0.90 M instructions a query; KNN
  over points starts at the point's cells, 1.25 M -> 0.30 M instructions and 12.4 k -> 37.3 k queries a second;
  `range_agg` 2,317 -> 966 instructions a row, a `LANGUAGE lua` operator 1,847 -> 819 a call, `pgbench -S` 62,871 ->
  58,798 a query. A PL/pgSQL loop of integer steps runs over registers, `FOR ... s := s + i` 53,289 -> 108
  instructions a turn.

## [0.2.1] - 2026-11-17

A release of hardening, fixes and speed. It replaces 0.2.0 in place
(`sudo socketley update`); four refusals are new, and a setup that relied on
what they refuse needs a change:

- metrics' `remote_write` needs a key or an admin's token;
- only an admin may name a storage replication target;
- an MCP tool's arguments are held to its input schema before its handler runs;
- `--origins` takes origins as a browser writes them, and never `null`.

### Security

- **What a client sends costs what it touches.** Sieve (`:contains`, `:regex`,
  `:matches`, duplicate IDs), IMAP SEARCH and FETCH, JMAP requests, DAV
  REPORTs, MQTT subscriptions and retained messages, cache commands (LREM,
  SDIFF, SCAN, leaving channels, DEL and shrinking of large values), metrics
  queries, S3 Select, ZIP uploads, forms, tags and lifecycle rules, HTTP/2
  header blocks and HTTP/3 heads are bounded, or run in time linear in their
  input, where one request could hold a worker for seconds before.
- **Sessions end with their sign-in.** MQTT and tunnel connections let in by a
  token, mail and db sessions, JMAP connections, and idp sessions of a
  disabled account end once their credentials no longer hold. A refresh token
  or authorization code used twice revokes what the first use gave, and a code
  verifier for a code asked without a challenge is refused.
- **Strings a client chooses are hashed with a keyed hash** (NH under a
  per-process key) in every table, not with a fixed seed.
- **Sign-in is defended everywhere.** mcp, metrics, db and mqtt bar an address
  that keeps giving wrong keys or passwords, as the other runtimes did.
- **Proxy.** A 101 opens a byte relay only after an upgrade the request
  offered; a request with a body offers no upgrade; a request line and its
  fields are checked before they are forwarded; an idp's cookie goes only to
  this daemon's runtimes; a script that closes its client ends the request.
- **Mail.** Aliases, filters and vacations do not send on a stranger's message
  that only names this domain (DMARC, SPF or DKIM must vouch for it); an
  `smtp://` relay gets nothing in the clear when its STARTTLS is struck out;
  POP3 forgets what was given before STLS; webmail cleans HTML by allowlist.
- **Files.** A FIFO or a planted link under a served or backed-up folder no
  longer stalls a runtime or redirects a write; storage indexes and bucket
  configuration are the runtime's own (0600/0700).
- **Dependencies.** ngtcp2 1.26.0 and nghttp3 1.19.0; OpenSSL 3.5.9 built
  without CMS and the SIV modes.
- `socketley update` takes a package name that is only a file name, and
  follows no redirect off https.

### Fixed

- HTTP/2 and HTTP/3: flow-control windows, GOAWAY, critical streams, stream
  lifetimes inside ngtcp2's callbacks, and backpressure on uploads through the
  proxy.
- Proxy: an answer is no longer cut short by the bytes behind its request or by
  a closing client's drain; TCP mode's `--backend-timeout` bounds the connect.
- Cache: LSET and COPY are admitted for what they really hold under
  `--maxmemory`; a restarted shard gets new links to its siblings.
- Mail: IMAP dates and OLDER/YOUNGER intervals, DKIM/ARC `h=` on a message
  without the signed headers, Message-IDs from JMAP clients.
- CLI: a password prompt turns echo off before it asks; a reply and a log line
  each reach their stream in one write.
- Event loop: a runtime waiting for room to write to a peer that has sent its
  FIN no longer turns its loop until the peer reads (io_uring wakes such a
  wait at once); a proxy relaying to a backend that half-closed and stopped
  reading spent a whole core on it.
- Daemon: a runtime's shared figures are attached under the lock a metrics
  scrape reads them with, so a scrape never sees them half attached.
- Proxy: a splice into a client that fails closes the client at once, as a
  failed write does.

### Performance

- The proxy splices an HTTP 101 tunnel as it does TCP, sends an answer's first
  read and its body in one send, and ends a closing client by its own FIN.
- Cache GETs of 64 KiB or more are sent from the store; ZCOUNT, ZRANGEBYSCORE
  pages and ZREMRANGEBYRANK cost log n.
- A shell's `socketley send` goes straight to the worker after its first line.
- TLS: a server connection's first records are a segment long, and client
  ciphertext is not copied into a memory BIO.
- `--congestion` on every runtime that sends on TCP.

## [0.2.0] - 2026-11-11

The version numbers start over here: this is a far larger step than the 1.x
numbers said, and 1.0 is kept for when the interfaces are settled.

### Changed

- **Any language can embed a runtime.** `socketley/capi.h` is a plain C interface,
  `libsocketley.so` (package `socketley-dev`) carries it, and `sdk/rust` and
  `sdk/node` are bindings on top. An engine is a guest in its process: its own
  thread, none of the program's signals, nothing on stdout. An MCP tool can be a
  function of the program, answering at once or later from any thread, and a
  server or client runtime tells the program of its connections and messages, a
  web runtime hands it the paths it asks for, and a cache takes commands in the
  process. `--sdk-runtimes=mcp,web` builds a library of only those types: an MCP
  server alone is 13 MB rather than 32.

- **A runtime removed from a running loop waits for its runs.** Eleven types kept
  their work in a run the ring could still complete after the instance was freed.
  The daemon never hit it, as each runtime is its own process.

- **The SDK runs every runtime type.** `socketley::any_runtime` takes a type name
  and the flags `socketley create` takes, read by the daemon's own parsers, and
  `flags()` on the four typed classes reaches every flag they had no setter
  for. `socketley-config` gained `--no-lua` and `--version`. The SDK's CMake
  build compiles again; its `install` target, which never produced headers that
  compile, is gone, so the SDK is used from a checkout.

- **The repository's layout.** The SDK's headers are in `sdk/include/`, and
  `premake5` and `build-thirdparty.sh` in `scripts/`.

- **A client script's sends and reads cost less.** `self.send` of a short line
  copies it into a stage through LuaJIT's FFI with no call into C, a
  one-connection client reads into 240 KiB buffers rather than 64 KiB, a line
  left over at the end of a read is put in front of the next one rather than
  the read copied behind it, and TLS records are decrypted straight onto the
  line they continue. A client runtime of one connection holds 1.5 MB more for
  its buffers.

- **A sharded cache is in cluster mode by default.** At two or more shards on
  a port each shard binds `port+1+i` and the cache publishes its slot map, so
  a cluster-aware client routes each key to its owner (0.24 us of CPU per
  operation at eight shards, against 0.67 us through the shared port), while
  the shared port answers ordinary clients exactly as before. `--no-cluster`
  turns it off, for a cache behind a proxy used for access control or one
  whose extra ports cannot be reached; `--cluster` is still accepted. A cache
  on a unix path stays out of cluster mode, and a busy shard port fails the
  start naming the port and `--no-cluster`.

- **A runtime others name is not renamed from under them.** A rename by
  `import` or the dashboard left a proxy's backend, a server's cache, and the
  mail runtimes, storages, edges, dbs and brokers signing people in at an idp
  naming one that was no longer there; it is now refused with each of them
  said, until they name another.
- **A tunnel edge tells a link why it closes before closing it.** A person
  signed out, or a share whose time was up, read only that the edge closed the
  connection, as the edge closed it before its last word was written.
- **A runtime in the dashboard's sidebar has its actions on a right click.**
  Start or stop, restart, reload Lua, edit and remove, and a link to where it
  is served, as its page offers them, beside each name with its type's icon.
- **A tunnel can be made and edited in the dashboard.** The schema the page
  builds its forms from named a tunnel's settings as a DNS runtime's and
  offered it no port, start, bind, names or state log, so an edit showed no
  field; an edge's form now shows an edge's settings and an agent's an
  agent's.
- **An edit's ACME names and address are taken.** `import`, which the
  dashboard saves an edit through, passed over `acme_domains` and
  `acme_email` and answered as if it had saved them; they are now checked and
  applied as `--acme` and `--acme-email` are, the certificate's files with
  them.
- **A tunnel agent refuses an edge's settings.** `-p`, `--domain`,
  `--forward`, `--idp` and `--idp-audience` on an agent were kept and never
  read, while an edge already refused an agent's; they are now refused by
  name.
- **The MQTT WebSocket ping flood test sends a stream the broker can read.** On
  a short send it began its 1000-frame chunk again instead of going on, cutting
  a frame in two, so the broker rightly refused it and the test failed on the
  reset; the broker itself loses no byte under the flood.
- **A script's `socketley.start` answers once the runtime serves.** It forked
  the workers before answering but did not wait for them, so a script that
  started a server and reached it at once could still find the port closed on a
  busy machine; it now waits as the CLI's `start` does, and a worker's refusal
  is the answer the script gets.
- **Guesses sent at once over an idp's shards share one budget.** With
  `--shards N`, each shard counted only the sign-ins it was checking itself,
  so a burst spread over them was let through N times over before the first
  failure was counted; an attempt being checked is now counted at every shard
  while it is.
- **Another site cannot sign a browser out of the idp unasked.** `/logout`
  ended the browser's session for any page that sent it there, a link or an
  image's worth; a request another site sent, by `Sec-Fetch-Site` or its
  Origin or Referer, is now asked "Sign out?" first, unless the application
  names the account by an `id_token_hint` it was given.
- **Signing out at the idp ends the session, not only its cookie.** `/logout`
  cleared the browser's cookie and nothing else, so a copy of it, kept by
  whoever had taken it, went on signing in at the provider and every proxy,
  storage and dashboard for up to a month; the session is now ended at the
  provider and, by the standing it publishes, everywhere it is taken, the
  account's other sessions kept.
- **A person's tunnel link ends when the idp takes the sign-in back.** The
  edge checked the access token once, when the link was opened, and kept
  its admin bit as it was then, so an account signed out everywhere,
  disabled or taken out of admins kept the link and an admin's reach to
  every agent's ssh for as long as it answered pings; the link is now asked
  about again at every stream and once a second, closed when the sign-in no
  longer holds, and an admin taken out reaches no agent at the next stream.
- **A tunnel agent is never handed a visitor's idp session.** The edge
  checked a protected service's visitors and then carried the request on as
  it came, the `skl_idp` cookie that signs in at every runtime trusting the
  idp and the token or key the edge took among it, so the machine at home,
  perhaps someone else's, could sign in as any admin who visited it; an open
  service under the cookie domain was sent the cookie unasked. Every HTTP
  request now reaches the agent without the idp's cookies, and without its
  `Authorization` where the service asks for one.
- **One address holds at most twenty waiting device sign-ins at the idp.**
  `/device_authorization` asks a public client for no secret, so anyone
  could fill the ten thousand grants a shard keeps and refuse every
  `socketley login` for as long as they went on; an address, or an IPv6
  /48, past twenty grants waiting is now told to try again later.
- **The idp counts a mail runtime's wrong passwords at the account.** Its
  check for mail kept no count, so IMAP, POP3 and SMTP from the mail runtime's
  own machine, which mail does not guard, guessed an account's password as
  fast as the hashing threads ran; ten failures from such a client now hold
  the next up as ten sign-ins do, under a count of mail's own so a phone with
  an old password never holds up the web sign-in, and mail says the account
  cannot be checked now.
- **A renamed idp account signs in again.** `idp-user set user
  username=new` left its sessions and tokens working with the old name in
  them, which a storage and the mail take as the account they open, so the
  next account given that name was reached with them; a new username now ends
  them as `idp-user logout` does.
- **One address's failures no longer lock everyone behind it out of the idp.**
  Five failed sign-ins, or five requests to `/token` naming a client that
  does not exist, which any web page can send from a visitor's browser,
  refused every sign-in and token exchange from that address for a quarter
  of an hour, right passwords and valid clients included. A browser an
  account signed in on before is now held to the account's own limit alone,
  a client that is unknown or public is refused without counting, and only a
  confidential client's wrong secrets count, against that address's secrets.
- **The idp bars an IPv6 /48 past eighty failed sign-ins.** Each /64 had
  its own five, so a site's /48 gave one attacker 65536 budgets of five
  guesses each a quarter of an hour; the /48 now shares one budget of
  sixteen /64s' worth, beside each /64's own.
- **A request body the client stops sending is its own timeout.** A client
  that sent half its body and stopped reached `--backend-timeout` with the
  backend holding all it was given, and the proxy charged the backend and
  answered 504, so five stalled uploads opened the circuit breaker on a
  healthy backend for everyone; such a request is now answered 408 and is
  neither charged nor retried.
- **A connection the proxy's `--auth` let in ends when its sign-in does.**
  `--auth` was asked once per request head, so a websocket or other upgrade,
  and an answer still streaming, went on after its token left the file or its
  idp sign-in was ended or its account disabled; such a connection is now
  asked again every second and closed once it would be refused.
- **An HTTP/2 or HTTP/3 stream's answer pauses its backend like a socket's.**
  A stream's answer was framed into the stream's own buffer at once, and the
  backend's read paused only on the stream's write queue, which that leaves
  empty, so a client that granted no window held whole answers in the
  entrance; the pause now counts what the stream still holds, and the wire
  taking it resumes the backend.
- **An HTTP/2 client that does not read cannot grow the entrance's queue.**
  A frame that draws an RST_STREAM, such as a PRIORITY of the wrong length,
  drew one per frame with no count, and a session's queue had no bound beside
  the one on DATA; past 400 such resets in ten seconds the connection now ends
  with GOAWAY ENHANCE_YOUR_CALM, and a session that leaves 4 MiB unread is
  closed.
- **ffmpeg opens no URL an object names.** A thumbnail of an object that was
  an HLS playlist, read over the listener as an encrypted, compressed or
  tiered one is, made ffmpeg GET every segment URL it listed, on any host:
  a blind request from the storage host to its own network. ffmpeg and
  ffprobe now take only the protocol of their input and the demuxers of one
  file.
- **A storage interface cookie signed out stays signed out.** Its times
  were read with `strtoll`, so `+`, a leading zero or a blank spelled the
  same cookie another way: the seal still held, and the sign-out's mark,
  kept under the hash of the text signed out, was not found. Only the
  spelling a sign-in writes is taken now.
- **A Sieve reject bounces only to a sender something vouches for.** A
  stranger could name anyone as MAIL FROM, trip a user's `reject` rule, and
  have this host mail the refusal, with the whole message under RET=FULL, to
  that address. The refusal now goes to a signed-in user, this machine, or a
  sender whose domain's SPF passed for the peer; any other such message is
  discarded.
- **A Sieve vacation answers no spam.** A message Rspamd, Bayes or DMARC
  quarantine filed in Junk was answered by a user's `vacation`, which told
  its sender the address is read; the JMAP VacationResponse already skipped
  it, and both now ask one test.
- **A tunnel's TCP visitor is no program of the agent's machine.** An agent
  dialled a service at 127.0.0.1 from 127.0.0.1, so a mail runtime offered as
  `--tcp smtp:25=127.0.0.1:25` took every sender on the internet for this
  machine's own programs: relayed to anywhere, signed in without TLS or
  lockout, and skipped SPF, DMARC, DNSBL and greylisting. A TCP visitor now
  comes from 127.0.0.2; an HTTP service, behind the entrance, still from
  127.0.0.1.
- **A peer that trickles its request holds up no other on the metrics
  port.** The endpoint read one connection at a time for up to fifteen
  seconds each, so a few connections sending a byte a second stalled every
  scrape, the dashboard and the history; requests are now read side by
  side, each given five seconds to arrive whole, and an answer three to
  leave.
- **Signing out of the dashboard ends the session at the daemon.** A
  copy of the cookie stayed good for its twelve hours after sign-out, and
  after its key was removed from the credentials file or given another
  secret; the daemon now keeps its sessions and ends them at any of the
  three.
- **The dashboard takes X-Forwarded-For only from 127.0.0.1 or ::1, and
  only an address.** Any loopback peer could name a new client with each
  failed sign-in and never be barred, and a bare LF in the field wrote a
  log line of its choosing; a field with a control byte is now refused and
  a hop that is no address counts against the peer.
- **A dashboard without credentials shows the figures and not the log or a
  zone.** Its loopback port answered `/api/logs` and `/api/zone` to every
  local user, handing out the daemon's log and zone files the state
  directory keeps from them; both now need a session, 403 while none can
  be made.
- **The dashboard logs a mail relay without its password.** A `create` or
  `edit` with `--relay smtps://user:password@host` was written to the
  daemon's log and its ring as typed, which every later session reads; the
  password is now `***` there, as `show` gives it.
- **A tunnel agent reaches an edge over plain http only on this machine.**
  The man page said `http://` was for an edge on the same machine, but any
  host was taken, so the one-time invitation, the agent's key and the CLI's
  sign-in went over the network in clear; `--to`, `tunnel join` and
  `tunnel connect`/`ssh` now refuse an `http://` address that is not
  localhost, 127/8 or `[::1]`.
- **Without a home directory the state lies in a /tmp folder of the user's
  own.** The fallback was one shared `/tmp/socketley-runtimes`, which another
  user could make first and so read the runtimes' secrets and the ACME keys
  in it, or plant a link where a key was about to be written; it is now
  `/tmp/socketley-runtimes-<uid>`, made 0700 and refused by the daemon,
  export and restore when it is anybody else's or open to them. A key's
  scratch file is made new and never through a link.
- **git-sync trusts only the storage runtime's own certificate.** With
  `--ca` naming a fullchain file, as an `--acme` storage hands it, every
  certificate in it was an anchor and no name was checked, so any leaf the
  same public intermediate signed took the credentials; now the peer must
  show the file's first certificate.
- **One MQTT client filling the session table locks nobody else out.**
  Sessions kept by clean session 0 outlive their connection for a day, so one
  account, or anyone under `--anonymous`, could connect 100000 times with fresh
  client ids and leave every new client refused with 0x97 until they expired. A
  new client past `--max-sessions` now ends the session away longest of
  whoever holds the most (a user, or an address for clients without one) when
  that is two or more, counted as `sessions_evicted`; only otherwise is it
  refused.
- **MQTT topic rules that lead to each other end.** Two `mqtt://` rules
  pointing at each other's broker with `%t`, or one pointing back at its own,
  passed one publish round for ever, delivered again on every pass. A message
  now carries how many such rules it has passed, and after eight no further
  `mqtt://` rule takes it; each refusal is counted in the rule's `dropped`.
- **An MQTT message waiting in a session is checked against the rules as it
  leaves.** A QoS 1 or 2 message was judged by `--acl` when it was routed and
  sent from the session's queue or resent from its window whenever the client
  came back, so a rule taken away while a client was offline still let it have
  what had been queued for it. The read is now asked again as each queued
  message leaves and as unanswered ones are resent; one refused is counted as
  `dropped_denied`.
- **An MQTT session is its user's.** A CONNECT with another client's id took
  that client's session over whatever account it came with: the device was
  disconnected, its queue and subscriptions were handed to the newcomer, and a
  `%c` rule gave the newcomer the device's topics; with a clean start the
  session was ended. A session made under one user is now refused to every
  other (`0x87`, `5` for 3.1.1), on any shard, and its own connection stays;
  counted as `takeovers_refused` and `session_claims_refused`.
- **A sync's credentials file must be its owner's alone.** A `--credentials`
  file other users could read, as one written under umask 022 is, was taken
  without a word, and its secret signs as the storage's user for anyone on the
  machine. Such a file is now refused at create, at start and at every read,
  with `chmod 600 it`, as the storage's SSE key file already is.
- **A sync acts on no listing that says it is incomplete.** A storage that
  answered `IsTruncated` true with no continuation token, as one speaking
  ListObjects V1 does after 1000 keys, was taken as the whole bucket, and every
  carried file past that page was removed here. Such a listing, or one handing
  back the token just sent, is now a failed listing: it is said in
  `last_error`, nothing is brought or removed, and the listing is retried.
- **A script holds at most 128 MiB and returns at most 64 MiB.** EVAL's
  `string.rep` and `..` build strings in C, where the deadline never fires, and
  the reply was a second copy, so `EVAL "return string.rep('a',2e9)" 0` took
  4 GB of the worker's memory. The script's state now refuses growth past
  128 MiB while it runs (`-OOM`), `string.rep` refuses a result past it
  before building it, and a reply past 64 MiB is an error.
- **A script's pattern match is stopped by the deadline.** `string.find`,
  `match`, `gmatch` and `gsub` backtracked inside one C call where the count
  hook never fires, so `EVAL "return string.find(string.rep('a',1e5),'a*a*b')" 0`
  held the shard for hours. EVAL's string library now matches with Lua 5.1's
  rules in a matcher that looks at the deadline as it works, and refuses a
  pattern nested more than 200 deep, as Lua 5.2 does.
- **What a provider or an edge sends reaches the terminal as text.** `login`
  and `tunnel` printed a provider's sign-in page, code and refusals, and an
  edge's refusals and named idp, as they came, so escape sequences in them
  could show the person a link to another page than the one named, or
  overwrite what was printed before; each control character is now a `?`.
- **`mail export` writes only into a directory of its own.** It made the
  directory and reopened each mbox file by its path, following links, so
  another local user who could create `/var/tmp/socketley-mail` (the default
  parent) could swap the directory or a file for a link of theirs and read
  the mailbox; the directory is now refused when it is a link or its parent
  is a folder another user may change, and every file is opened below it.
- **An MQTT client identity the broker assigns is drawn from the kernel.** It
  came from a Mersenne Twister seeded with 32 bits, whose few outputs in one
  `auto-` identity let a client work out the identities given to others next
  and take over a session one of them kept.
- **A Raft port holds a connection to its hello.** An inbound link that had
  not said who it is was kept for as long as it stayed open under
  `--raft-insecure` (or after any handshake with an enrolled certificate),
  could announce a 16 MiB first frame, and 256 of them, or of TLS handshakes
  begun over and over, made the node close every member's connection; such a
  link now goes after 3 s or at a first frame longer than a hello, and a full
  table closes its oldest one to take the next connection.
- **A db stream that does not read holds 256 KiB of changes, not the history.**
  A stream of a public collection opened from an early change copied every
  change the database keeps, about 32 MiB, into memory at once, for anybody
  and for every such stream, and one that stopped reading held each change
  made since up to 16 MiB; a stream now takes changes from the history only as
  it drains, and one the history has gone past is told `reset`.
- **A db query reads at most 8 MiB of documents for what no index answers,
  unless a key asks.** A condition or a sort on a field the schema does not
  index read every document of the collection on the loop, and anybody may
  query a public or catalog one; past the bound it is now refused with 400
  `needs_index`. A query without a sort now also stops once it has its page.
- **A db collection's ids are hashed under a key of the process.** The map of
  a collection's documents probed from std::hash's low bits, whose seed is
  fixed, so ids chosen offline crowded one run of the table and made every
  write, read and delete in that collection walk it; it now uses SipHash-2-4
  under a key drawn at start.
- **An MQTT publisher does not name who owns the document a db rule writes.**
  A `db://` rule puts a JSON object as the document with the daemon's own
  rights, which take `_owner` from the body, so a publisher could hand a
  document to any account or take one from its owner; the payload's `_owner`
  is now dropped, and JSON that is no object is carried as other payloads are.
- **A condition on another account's document says nothing of it.** In an
  owner collection a write with `If-Match` or `If-None-Match: *` to a document
  another account holds was answered 412 with its version, or that it exists,
  before the account was judged; it is now answered 404 as a plain write is.
- **A presigned request is its signer's however it spells the signing
  parameters.** A URL whose `X-Amz-Algorithm` (or V2 `AWSAccessKeyId`) name was
  percent-encoded was verified with the signer's key but then judged as
  anonymous, so Deny statements naming the signer did not apply to it and a
  bucket policy could be put by a user who owns nothing.
- **An app password removed while another is made stays removed.** Making
  one on the account page wrote back the list as it was read before its
  password was checked and hashed, so one removed meanwhile, there or with
  `idp-user`, signed mail apps in again; the list is now read again after the
  hash, and both making and removing write only while it is still what they
  read.
- **A session alone makes no app password and turns no second step on or off.**
  The account page made an app password, a way into the mail that outlives
  the session, and began a second step on the session cookie alone; both now
  ask for the password again, or a code where a second step is on, counted as
  a sign-in's are, and turning one off counts its wrong codes. Signing out
  everywhere, a new password, `idp-user passwd` and `idp-user logout` now end
  the account's app passwords too, where they went on signing mail apps in.
- **A second step that is on is replaced only by turning it off.** The
  account page's `do=start` and `do=confirm` replaced the authenticator key of
  an account that had one with no code of it, so a stolen session could swap
  in a key of its own and lock the owner out; both are now refused while one
  is on, and a key begun while it was off no longer replaces one turned on
  meanwhile.
- **A proxy with `--auth idp:` keeps the provider's cookies from its backend.**
  The backend was handed the `skl_idp` session cookie with the rest of the
  Cookie field, and could replay it at every runtime that trusts the provider,
  the provider itself included; it now gets every other cookie, and learns who
  is signed in from `X-Forwarded-User` alone.
- **Mail counts an IPv6 client by its /64.** The ten failed sign-ins that
  lock an address out, and the connections and messages an address may have,
  were counted per address, so one /64 tried a password at every account from
  a fresh address each time and was never locked out; they are counted per
  /64 now, as the idp counts them.
- **`idp-user import` makes no storage admin an idp admin.** A storage user
  with the admin bit became a member of `admins`, which is root on every host
  that trusts the idp's SSH CA, so a storage admin could hand out root by
  making an admin user before an import; it now comes over as no admin, and
  the import names it with the `set` that makes it one.
- **A request field name that is not a token is a 400.** A name with a
  control byte, DEL or NUL in it, such as `Transfer-Encoding<VT>`, was no
  framing field to the proxy, server, storage or tunnel and went on to the
  backend verbatim, where a parser that trims it framed the body by it and
  read a second request the proxy never routed or authenticated.
- **A proxy `--auth` that is none of `bearer:`, `basic:` or `idp:` refuses
  every request.** Only the flag judged it: from saved state, a restored
  archive or `import` (and so `edit`), a misspelt spec such as
  `Bearer:/etc/tokens` meant no authentication at all and said nothing. The
  proxy now logs why and refuses everybody, and `import` refuses the
  document with the flag's sentence.
- **An h2c upgrade is not relayed by the proxy.** A request offering
  `Upgrade: h2c` reached the backend with its offer and `HTTP2-Settings`, and
  after a 101 the client spoke HTTP/2 to the backend past `--auth`, filters,
  routes and the `X-Forwarded-User` strip; the offer is now stripped and the
  request answered as the plain one it carries, while WebSocket and other
  upgrades are relayed as before.
- **A backend answer whose field name is not a token is never pooled.** A
  `Content-Length<VT>` or a NUL in a response field name framed the answer one
  way for the proxy and another for a lenient client; such a backend socket
  is now relayed to its close and not reused.
- **A client cannot forge fields of a bucket's access log.** The request line
  was written into its quoted field as sent, so a `"` in the path closed it,
  and the version and host fields took a header's spaces as they came, each
  adding fields a parser reads by position, from a request with no credentials
  at all. Every field a client writes is now percent-encoded where a byte would
  end or split it, and the Version Id is the request's `versionId`, as in S3.
- **An object key is UTF-8.** A PUT, POST, copy or multipart upload took any
  bytes as its key, `%FF` included, and ListObjects wrote them out raw in a
  document it declares UTF-8, so one writer made the bucket's listing
  unparseable for every client not asking for `encoding-type=url`; such a key
  is now 400 InvalidArgument. Keys already stored can still be deleted.
- **A grant by e-mail names nobody when two users give the address.** An
  invitee chose its own e-mail, unchecked, and a grant by that address went to
  the first user holding it by id, so one invited as `aaron` with the address
  of `ceo` took every grant meant for `ceo`; such a grant is now
  UnresolvableGrantByEmailAddress, and addresses are compared without case.
- **A user's own Deny of the bucket policy operations holds on its own bucket.**
  A bucket's owner and an admin were let set, read and delete its policy past
  every policy, so an explicit Deny of PutBucketPolicy or DeleteBucketPolicy in
  their credentials-file or IAM policy did nothing; only the bucket's policy is
  now set aside, so a lockout can still be undone.
- **A user's name is no new user's while a bucket names it its owner.** A
  bucket records its owner by user name, so once that user was deleted, renamed
  or removed from the credentials file, an invitation or a CreateUser of the same
  name made a user with full control of the bucket; CreateUser, invitations and
  UpdateUser now refuse such a name with EntityAlreadyExists until the bucket is
  gone.
- **No rename makes a user named `socketley`.** UpdateUser's NewUserName was
  checked against the IAM and credentials-file users only, so a delegate allowed
  UpdateUser on `user/*` could rename itself to the default owner's name and own
  every bucket made with the default key; it is now EntityAlreadyExists, as
  CreateUser and invitations already were.
- **A Signature Version 2 presigned URL signs every subresource it carries.**
  A subresource added under an escaped name, `%76ersionId` or `%61cl`, was
  left out of the string to sign but read by the handler, so a presigned GET
  could be turned into a read of an old version or a `response-*` override,
  and a PUT into an ACL, tagging or part upload; it now breaks the signature.
- **A storage interface cookie does not renew itself under `--anonymous`.**
  `POST /~ui/session` with only a cookie and the interface's header, which
  `--anonymous` let past the check for credentials, set a fresh cookie of 12
  hours or 30 days that signing out of the old one did not end; a cookie is
  now set only for a sign-in made with credentials.
- **A refused interface cookie no longer blocks the identity provider's
  sign-in.** A storage with `--idp` answered a request carrying a `skl_ui`
  cookie it refused, one left from before signing out everywhere, of a key
  since changed, past its expiry or tossed from a sibling host, by that
  refusal alone, and the browser went round the idp's sign-in for good; the
  idp's session is now asked next, and the refusal stands only without one.
- **A folder is not copied or moved onto its own bucket's root.** WebDAV's
  COPY or MOVE of `b/a/` to `/~dav/b/` was let through where any other folder
  above it was refused, and wrote `b/a/x` over `b/x` before the walk had read
  it, losing what was there; it is now 403 like the rest.
- **A library deleted with its contents is judged file by file.** `DELETE
  /~dav/<bucket>/?contents` asked a policy only about the bucket and one key
  standing for all, so a Deny on deleting a prefix's objects was passed over
  and they went with the bucket; each version is now judged as its own
  DeleteObjectVersion, and one refused keeps the library, answered 409.
- **Another site cannot act through the Basic credentials a browser keeps.**
  Only a change signed by the webmail's cookie had to carry its header, so a
  form on any site, posting `text/plain` JSON to `/jmap/api`, was signed by
  the password the browser had cached for the JMAP or DAV prompt and set a
  vacation reply, a signature or a mailbox; a form's body, a cross-site
  navigation and a cross-site call whose body is not `application/json` are
  now 403 whatever signs them.
- **The webmail's hidden images stay hidden.** An image URL was judged
  remote only by a leading `https://` or `//`, so `&#1;https://...`,
  `\\host/...` and a `//` split by a newline, which the browser reads as
  remote, and an SVG `<animate>` of an `href` loaded a tracking pixel with
  images off; URLs are now read as the browser reads them, SVG animation is
  removed, and the message's frame refuses images not of the webmail while
  they are blocked.
- **A References header of millions of ids makes a hundred strings.** An
  APPEND or a delivered message of 25 MiB of `<a>` built a string for every
  id on the loop, about 0.8 GB, to keep the first, and SORT and THREAD kept
  each message's room for all of them until they answered; the thread's root
  is now the first id read, and SORT and THREAD keep the last hundred.
- **Asking for another user's folder makes no index for them.** Any
  `Other Users/<name>/...` a signed-in IMAP user named wrote a lock and a
  journal for `<name>` and kept it in memory and in every tick for good, so
  a client naming millions filled the state volume and the shard; an owner
  without an index now has given no rights and gets none made.
- **IMAP LIST takes at most 64 patterns of 1024 bytes.** Every folder was
  matched against every pattern with the reference copied in front of it
  each time, so one LIST of a 25 MiB reference or of millions of patterns
  held the shard's loop for minutes; such a LIST is now BAD, a pattern stops
  at the first character it cannot match, and a command of more than a
  million words is refused.
- **A cache's glob is linear in what it is given.** KEYS, SCAN MATCH,
  VALUEMATCH and pattern subscriptions backtracked once per subject byte, so
  `KEYS *<128 KiB of a>b` against a 256 KiB key held the shard for tens of
  seconds. A plain run after a star is now placed at its first occurrence and
  the last one is compared with the tail; a pattern that would still cost more
  than about 64 steps per byte of pattern and subject matches nothing there.
- **A script cannot give KEYS or ARGV a metatable.** The two tables are
  shared by every EVAL on a cache, so a metatable one client's script set on
  them ran in every later script until a restart, answering its reads and
  catching its writes; `setmetatable` on either now raises.
- **A readonly cache refuses PUBLISH over RESP too.** It answered
  `denied: readonly mode` over the text protocol and delivered the message over
  RESP, from a client or a script's `redis.call`; it is now `-ERR readonly mode`
  on both.
- **A tunnel edge's idp is beside it only within one registrable domain.**
  `tunnel connect`, `ssh` and `join` handed a kept sign-in to the idp an edge
  named whenever the two shared a parent label, so `evil.duckdns.org` could
  name `https://home.duckdns.org` and be sent its token to replay there; the
  two names must now be one registrable domain by the Public Suffix List, and
  without the list only the edge's own name is trusted without `--idp`.
- **A tunnel service's hashed socket is no longer in `/tmp`.** Where the state
  directory is too deep for a socket's path, an edge served the service on
  `/tmp/skl-<hash>.sock`, which another local user could bind while the edge
  was stopped and then receive every visitor's request, cookies and bearer
  tokens with it; it is now `<daemon socket>.rt/tunnel-<hash>.sock`, in the
  0700 directory of this user's that companion nodes use, and a service with
  no such path is not served.
- **`export` writes no file after a runtime name that is a path.** It named a
  runtime's file, its comment and its `include` line after the name the socket
  answered with, so a listener there that named a runtime `../../x` had the
  export write outside its directory; a name no runtime may have is refused.
- **No command goes to a daemon socket held by another user.** Every command
  the CLI sends now asks the socket's peer who it is first and refuses one
  that is neither this user, root nor the packaged daemon's account; `--lua`
  and `export` also skipped the probe the other verbs make, so a listener at
  the shared `/tmp/socketley.sock` read every flag `--lua` makes runtimes
  with, `--master-pw` and `--secret-key` among them. `socketley daemon`
  reports such a socket instead of exiting 0.
- **A running runtime's trust is not edited behind its back.** `edit
  --client-ca`, `--client-cert` and `--client-key` on a running proxy, and
  `--ca` or `--tls` on any running runtime, were stored, shown by `show` and
  answered with success while the listener and the backend leg went on with
  the context they started with, so a client CA rotated after a compromise
  kept letting the old certificates in until a restart nobody was told to
  make; they are now refused while it runs, in `edit` and in `import`, and
  `--restart` takes them. Naming the value it already has is no change.
- **`export --full` keeps the setup's secrets to itself while it works.**
  The Lua setup it writes beside the data, every runtime's master password
  and keys in plain text, went into a `.export-<pid>` directory of the state
  directory at 0755, readable for the whole archive write where the state
  directory can be traversed and left there for good by an export cut short;
  the directory is now 0700 and the next export removes any whose process is
  gone.
- **`export --full` writes no archive through a link beside it.** The
  archive was written to `<file>.partial`, opened through a symlink or into a
  file someone else left at that name, so a root export into `/tmp` could
  hand the whole state, passwords and keys to another user or overwrite any
  file; it now goes to a name of its own export's process, made new and never
  followed.
- **Restore writes no file through a link at its scratch name.** Each file
  went to `<file>.restore-tmp` opened through whatever stood there, so an
  archive whose earlier entry was a symlink of that name had root write the
  next file's bytes wherever the link pointed; the name is now removed and
  made new, never followed, and an archive that holds such a name, which
  export never writes, is refused.
- **Restore writes no system file an archive names.** `socketley restore`
  took every root its archive's manifest listed as a place to write, so a
  crafted archive restored as root could put a file in `/etc/cron.d`,
  `/etc/sudoers.d` or `/root/.ssh`; it now writes this machine's state and
  config directories, and other roots only outside `/etc`, `/usr`, `/root`,
  `/boot`, `/run`, `/var/spool` and the like and outside a home's hidden
  files, saying what it leaves. No restored file keeps a setuid or setgid
  bit, and outside the state and config a file the archive says root owns is
  written as the daemon's user's.
- **An MQTT client that does not read stops being read.** WebSocket pongs,
  PINGRESPs and acks were queued for a client whatever it had left unread, so
  one sending pings and reading nothing grew the broker's memory at line rate,
  before CONNECT for 10 seconds and after one with keep alive 0 for good. Past
  twice `--write-buffer` unread, a connection is not read until it has taken
  half of it.
- **An MQTT WebSocket frame is held only up to four times `--max-packet`.**
  An unfinished frame was kept whole up to WebSocket's 16 MiB however small
  `--max-packet` was, before any CONNECT and, after one with keep alive 0,
  for good. One longer now closes the connection, counted as a WebSocket
  refusal.
- **`--rrl` holds for a sharded dns runtime as a whole.** Each shard kept the
  full limit for itself, and the kernel spreads a forged flood over the shards
  by source port, so `--shards 8` let eight times `--rrl` through to one
  network. Each shard now allows its share.
- **A DNS TCP connection is kept by whole queries, not by bytes.** Any byte
  read counted as activity, so a peer sending one byte of a query it never
  finished every few seconds kept its connection for good, and 256 of them
  closed every new TCP client of a shard at once. Only a whole query or a
  write counts now, and a full table closes its quietest connection with
  nothing left to write to make room for the new one (`tcp_evicted`).
- **A DNS TCP peer that does not read its answers stops being read.** A
  connection's queries were read and answered however many answers waited
  unsent, up to 256 MiB a connection, and one with answers waiting was never
  closed. Past 64 KiB unsent its queries now wait unread, and a connection
  whose answers have not moved for 30 seconds is closed.
- **A sync brings, renames and removes files only below `--dir`, whatever
  its folders are links to.** One way in, a conflict on a file reached through
  a folder linked out of `--dir` renamed the file at the far end of the link
  aside, outside it, before the copy was refused; the folders a file is
  placed in, renamed in or removed from are now opened by the kernel below
  `--dir`, and a file reached through a link out of it is left alone.
- **An `--exclude`d folder keeps its whole tree out of a sync both ways.** The
  walk never entered it, but a key the storage listed below it was judged by
  its own name only, so under `--exclude .git` an `a/.git/config` put in the
  bucket was brought into `--dir`, a command the next `git status` there would
  run; every folder on a path is now held against the patterns, as is the
  job's own `.socketley-sync`.
- **A server's WebSocket takes a browser only from its own pages and the
  `--origins` it lists.** Any web page could open `ws://` to a server its
  visitor could reach, one bound to 127.0.0.1 or behind a firewall included,
  and read and write its linked cache through that visitor's browser. An
  upgrade whose `Origin` is neither the `Host` it was sent to, the
  `X-Forwarded-Host` of a proxy in front, nor in the new `--origins` list
  (`*` for any) is now 403; a client that sends no `Origin` is not affected.
- **Every line forwarded to a master carries its sender.** With `--send-to
  master`, a WebSocket client's one message could hold line breaks, so a raw
  TCP master read `[7] hi` and then a `[4] ...` line that client had written as
  if another had sent it; each line of a forwarded message now starts with the
  real sender's descriptor.
- **A client id that begins with `$` takes nothing from an ACL pattern.** Under
  `pattern read %c/#`, a client that connected as `$SYS` was granted `$SYS/#`
  and read the broker's figures; a `%c` or `%u` that would open the filter with
  `$` now grants nothing, and a deny with it holds for everything.
- **An account's sign-ins end everywhere when it does.** Disabling an account,
  signing it out everywhere, a new password, a reset or removal from `admins`
  now ends its cookies and tokens at every runtime that takes the idp's
  sign-ins (proxies, storage, the dashboard, tunnel edges) within a second,
  where they held until they ran out, up to 30 days; the admin bit is the
  account's now, not the one the cookie was signed with.
- **AssumeRole of a role nobody made is NoSuchEntity.** Any RoleArn that
  named no role the IAM API made gave the caller a session of its own, as if
  the role had been assumed; it is now refused.
- **A Signature Version 2 presigned URL lasts at most a week.** Its `Expires`
  could lie any distance ahead, so such a URL never ended; one more than seven
  days ahead is now refused, as a Version 4 one is.
- **Every `x-amz-*` header must be signed.** Signature Version 4 required
  only host, the date and the payload hash among the signed headers, so anyone
  holding a signed request or a presigned URL could add `x-amz-copy-source`,
  object-lock or SSE headers to it. A header the signature does not cover is
  now 403 AccessDenied, as in S3.
- **A replica's status is taken only from a replication.** Any client could
  send `x-amz-replication-status: REPLICA`, be judged for ReplicateObject
  instead of the write and so escape a Deny of it, and name a replica version
  id that made the key's next version id wrap. The header now counts only for a
  user allowed the replication action and not denied the write, and a source's
  version id is kept only while it is no more than fifteen minutes ahead.
- **A share link gives only what its maker may still do.** A folder link was
  judged once, as a ListBucket, and then read every file under it, and any link
  went on working after its maker lost access, was disabled or removed, or its
  bucket was removed and made again by someone else. Each read is now its
  maker's GetObject of that key, an upload its PutObject, a folder's page and
  ZIP its ListBucket, judged at the request; a link is bound to its bucket's
  owner and creation time.
- **An object runs nothing on the web interface's origin.** An HTML, SVG or
  XML object, read by S3, anonymously or through a share link, was shown inline
  on the origin the web interface is served from, so its script acted with the
  reader's session. Every object answer outside a website endpoint now carries
  `nosniff` and a sandboxing Content-Security-Policy, a type a browser would
  run is sent as an attachment, and an anonymous GET takes no `response-*`
  override.
- **A head arriving in small pieces is scanned once.** Each read of an
  unfinished request head searched it again from its first byte, so a head sent
  a byte at a time cost the square of its length; the scan now resumes where
  the last one stopped.
- **HTTP/1.0 with Transfer-Encoding is refused.** The proxy forwarded such a
  request as it came, though a 1.0 backend may read no chunks and take the body
  for the next request (RFC 9112 6.1); it is now answered 400.
- **An absolute-form request names one host.** `GET https://A/x` with
  `Host: B` was routed and checked against the TLS name by A and reached A's
  runtime telling it B; HTTP/2 the same with a `:path` of `https://A/x`. Such a
  request is now refused 400, and an HTTP/2 `:path` must be origin-form, or `*`
  for OPTIONS.
- **A proxy's X-Forwarded-For always names the client.** A client that reset
  its connection right behind its request left no address to look up when the
  request was read, and the empty address stood for a local unix peer: the
  client's own X-Forwarded-For reached the backend with no hop added, and
  `--auth` took it as the client's address. The address is now read at accept,
  and a TCP client without one is refused.
- **A DMARC policy is read before the names a sender chose.** The From
  domain's record was looked up last, after SPF, up to ten DKIM keys and the
  ARC keys of the sender's naming, so a sender whose nameserver left those
  unanswered spent the check's 20-second budget, the policy lookup failed as
  `temperror`, and mail forged under a `p=reject` domain was delivered; the
  record is now read first.
- **DMARC's `pct=` sample is not the sender's to pick.** It was an unkeyed
  hash of the Message-ID, so a sender forging a domain that published
  `p=quarantine; pct=10` chose an ID outside the sample and reached the inbox
  every time; the hash is now keyed by a secret of the runtime's process.
- **An ARC seal this runtime adds says `cv=pass` only for a chain that
  passed.** The newest seal's `d=` was copied into the Authentication-Results
  unchecked, and the seal put on forwarded mail took `cv=pass` from any
  `arc=pass` in that text, so a broken chain sealed `d=xarc=pass` was sealed
  on as passing under this runtime's key; a sealer that is no domain name is
  now left out, and only this host's own `; arc=pass (i=` token counts.
- **A share taken back ends in the sessions that have it selected.** Rights
  were read once, at SELECT, so after DELETEACL a grantee who kept the folder
  open went on reading, searching, flagging and expunging the owner's mail
  for as long as the connection lasted, and IDLE kept telling its changes; each
  command now reads the rights again, a folder without `r` is closed with
  `[NOPERM]`, and one left without a right to change anything is read-only.
- **Only a mailbox's owner names its imapsieve script.** A user given `w`
  on another's folder could set `/shared/imapsieve/script` to one of the
  owner's Sieve scripts, which then ran as the owner on every message the user
  flagged, filing, discarding or redirecting the owner's mail; the entry is now
  `[NOPERM]` for anyone but the owner.
- **RCPT after a BDAT chunk is refused.** A recipient named between chunks
  was answered 250, under LMTP with a 250 of its own at the end, but the
  message had taken its recipients with the first chunk and never reached it;
  it is now 503, as DATA after a chunk already was.
- **An SRS address's hash binds where its host ends.** It covered the stamp,
  host and local part run together, so the address made for
  `ictim.orgbob@v` also passed as one for `bob@victim.org`, and a bounce
  address could be had for a recipient of the sender's choosing; the parts are
  now hashed with the `=` between them, and a host holding `=` is not
  rewritten.
- **A no-reply bounce suppresses only the address the mail went to.** The tag
  in `no-reply+<tag>@` was a hash of the recipient's domain alone, the same for
  every recipient there and for ever, so anyone sent one no-reply message could
  read it from their Return-Path and bounce every other address at their
  provider into suppression for ninety days. no-reply mail now goes one
  recipient a transaction under a tag of that address and the day, taken back
  for seven days; a bounce under a tag sent before this release suppresses
  nobody.
- **SRS addresses carry a 40-bit hash, and SRS1 ones expire.** The hash was
  four base64 characters compared without case, about 21 bits; it is now eight
  base32 characters, an SRS1 address is refused once the first forwarder's day
  stamp inside it is 21 days old.
- **The four-character SRS hash is not read back at all.** It was still
  taken until 2026-12-31 for addresses no release wrote, so a million
  unauthenticated RCPT probes found a bounce route through this host to any
  address; only the eight-character hash is now an SRS address.
- **The webmail port takes X-Forwarded-For only from 127.0.0.1 or ::1.**
  Another peer could name a new client with each failed sign-in and never be
  locked out; its failures now count against its own address.
- **The webmail's message CSS can no longer end its `<style>` or load a
  blocked image.** `</style` was removed in one pass, so `</</stylestyle>`
  left one, and only `url(` was blocked, so `image-set("https://...")` loaded
  a remote image; CSS is now unescaped, keeps no `<`, and every function that
  loads an image is dropped while images are blocked.
- **Only CRLF.CRLF ends a message's DATA.** A bare LF began a line the
  ending dot could open, so `\n.\r\n` ended the message and what followed ran
  as commands (SMTP smuggling); a bare LF is still written as CRLF, but a dot
  after it is data.
- **A stranger's mail sent on by an alias or a redirect is not DKIM-signed.**
  Any outgoing message whose From named a local domain was signed with its
  key, so mail forged as `ceo@<domain>` and forwarded left signed; only mail of
  a signed-in user, of 127.0.0.1 or ::1, or that the runtime wrote is signed,
  and forwarded mail from elsewhere is ARC-sealed instead.
- **JMAP sends only a message whose From is the user's own.**
  EmailSubmission/set compared only the envelope's sender with the user's
  addresses, so a draft `From: ceo@<domain>` was sent and signed; its From
  header is now held to the check SMTP submission makes.
- **A submission whose header runs past 64 KiB is refused.** Only the first
  64 KiB of a signed-in user's header was kept for the From check, so a From
  of another placed after it was sent signed with the domain's key; such a
  message is now refused with 552.
- **A `From :` header is an author to DMARC and to submission.** DMARC
  counted only lines beginning `From:`, so `From : ceo@<domain>`, the author
  every reader shows, got dmarc=none and no policy, and a second From written
  so slipped past the two-From refusal and a user's submission check; every
  From header is now found by the name rule readers use.
- **socketley builds against liburing 2.7 to 2.9 again.** The loop's I/O
  wait opt-out is a liburing 2.10 call and is now left out of an older build.
- **An ignored `SOCKETLEY_NAPI_BUSY_POLL_US` is reported.** A kernel that
  refused NAPI busy poll left the setting doing nothing without a word; the
  loop now logs a warning.
- **A 5.19 or 6.0 kernel keeps its ring flags.** Without the flags that
  need 6.1 the loop fell back to a ring with none, losing SUBMIT_ALL, so one
  failing submission held back the rest of its batch; a middle tier keeps
  SUBMIT_ALL, COOP_TASKRUN and the larger completion queue.
- **Connections are read on a 5.19 kernel.** Multishot receive needs 6.0
  but was turned on wherever the receive opcode existed, so on 5.19 every
  runtime closed each connection at its first read; it is now probed for real,
  and a refusal the probe missed turns it off and re-arms a plain read.
- **No user takes the buckets' default owner.** An invitation or CreateUser
  could make a user named `socketley`, the owner every bucket with none
  recorded belongs to, and so own all of them; the name is refused.
- **An e-mail a user gives themselves is no longer taken as theirs.** The
  account page saved any `email`, and a mail runtime let the user send from it
  and sign in by it, so a user setting `ceo@<domain>` sent as the CEO. An
  e-mail is now a plain address; one its holder sets may not be another
  account's, nor `<another username>@` a domain of the provider's or one an
  admin gave an address in; and only one an admin set with `idp-user`, or the
  account's own `<username>@<issuer host or cookie domain>`, is vouched for:
  only that one is in the session cookie, the mail runtime's answers and an
  address's lookup, and tokens carry `email_verified`. An e-mail set before
  this release is vouched for only once an admin sets it again with
  `idp-user <idp> set <user> email=...`.
- **A sign-in or an account's change posted from another site is refused.**
  POST /login, /authorize, /device and the /account forms answer 403 when
  Origin, or else Referer, names a page that is neither the provider's nor
  under its cookie domain, so another site cannot sign its visitor into an
  account of its choosing; a client sending neither header is taken as
  before. The provider's pages now say `Referrer-Policy: same-origin`, under
  which a browser posts their forms with their Origin.
- **A return address with a backslash in its host is refused.** With
  `--cookie-domain` set, `rd=https://evil.example%5C.example.com/` passed as a
  name under the domain, and a browser, reading the backslash as a slash, went
  to evil.example after signing in or out; a return address's host may now hold
  only letters, digits, `.-_` and a port.
- **Allowing a device says what it allows.** The idp's `/device` page asked
  to allow a code with no word of which application asked or that it could
  get SSH certificates, as root for an admin, and the address `socketley
  login` prints filled the code in, one click from allowing it. The code now
  leads to a page naming the application and what it may do, and a client
  marked `ssh` is allowed only with the password, or the code, given again.
- **Refresh tokens are good once, and SSH certificates want a recent sign-in.**
  A refresh left the old refresh token valid, so a stolen one went on working
  beside the owner's; each refresh now gives the next and a token used again
  ends its sign-in. `/ssh/user-cert` gave a certificate on any refreshed token;
  it now wants a sign-in of the last twelve hours. Refresh tokens given before
  this change are refused once, and `socketley login` signs in again.
- **An authenticator code signs in once, anywhere.** The idp remembered the
  last code taken in each shard's memory, so the same code signed in again at
  another shard or after a restart; the step is now kept with the account and
  taken at shard 0 only while it is still the last one there.
- **Sign-in guesses are bounded at every turn.** The idp counted a failure
  only once its hash was done, so guesses sent together from one address
  were all checked; it now counts those in flight, an IPv6 address by its
  /64, holds an account up after ten failures from anywhere (half a minute,
  doubling to five, never for a browser it signed in on), ends a second step
  after three wrong codes, and lets at most 64 checks wait.
- **SSH user certificates permit less.** A certificate the idp signed
  permitted X11 forwarding and the user's `~/.ssh/rc` beside a terminal, port
  and agent forwarding, root ones too; it now permits only the last three.
- **A forced password reset asks for the second step first.** Setting a new
  password without a session took a username and the old password alone and
  signed the account in, skipping its authenticator code, and for any account,
  not only one told to reset. The reset page now comes only after the password
  and the code, and carries a token of that sign-in, used once; the return
  address a sign-in ends at is checked wherever it ends, and a Location with a
  control character is refused.
- **Clients are closed beside an idle connection on older kernels.** On a
  kernel that frees io_uring's file nodes in order (6.8 here), one idle
  connection to a cache or a server, a replica's included, left every client
  closed after it in CLOSE-WAIT with no FIN sent; such a kernel is now found
  at start and those runtimes use plain descriptors there.
- **A script's `socketley.stop` frees the port before it answers.** A script
  running in the daemon left the stopped runtime's workers serving for up to
  two seconds, and an `edit --shards` and `start` in that time kept the old
  shards beside a new one, whose `self.clients()` and theirs each missed the
  other's clients.
- **Tunnel names and joins, made safe.** A kept sign-in goes only to an idp
  beside the edge that names it, so an edge cannot ask for another's token; an
  agent that has joined is replaced only with `tunnel join --replace`; an
  admin reaches an agent's TCP service only where the edge opened it; a name
  is routed once an agent has joined, and two edges' services of one name do
  not share it; a service's auth with an empty method or a `#` is refused, and
  an edge serves no service whose auth it cannot read.
- **The dashboard while a runtime is edited.** A dashboard page or an alert
  check that read a runtime's certificate, address or socket path while
  `edit` or `import` changed it could read freed memory and crash the daemon;
  the two now take turns.
- **A tunnel's TCP service on one address.** `--tcp ssh:127.0.0.1:2201` opens
  the port on that address alone, for a service only `tunnel ssh --agent`
  reaches, where every TCP service was opened on all of them.
- **ssh to a machine at home.** `socketley tunnel ssh <edge> --agent pi` as ssh's
  `ProxyCommand` reaches the agent pi's `ssh` service through port 443, for an
  admin of the edge's idp; `tunnel connect <edge> pi/<service>` any TCP service
  of an agent. Nobody else may name one.
- **A tunnel service with more than one way in.** An HTTP service's auth may
  join several with `+`, `ollama=idp:auth+bearer:/etc/socketley/hub.token`:
  a person signed in and a program with the token both get through, and a
  browser with neither is sent to sign in. The edge's log names who the
  entrance heard an agent or a person from, where it said the entrance.
- **A tunnel's settings by `edit`.** `socketley edit <agent> --offer ... --restart`
  changes what an agent offers, and so for every tunnel flag; without
  `--restart` a running tunnel says it needs one, where it said unknown flag.
  An edit refused on any of its flags leaves every tunnel setting as it was,
  and with `--restart` the tunnel starts again unchanged.
- **Installed, and usable without sudo.** `scripts/install-from-source.sh`
  adds who runs it to the `socketley` group, so after logging in again
  `socketley` commands reach the daemon without `sudo`.
- **Guessed client secrets bar the address.** Five wrong client secrets at an
  idp's token endpoint from one address in a quarter of an hour bar it there,
  as five wrong passwords already did at the sign-in page.
- **Access tokens are for the application they were given to.** A db, mail
  or mqtt runtime with `--idp` takes an access token only from a client
  `--idp-audience` names; a token the provider gave any other application
  is refused and said once in the log. Without the flag no access token is
  taken, and cookies and passwords sign in as before.

### Added

- **`socketley update`** asks GitHub for the newest release and, when it is newer, installs it: the `.deb` for this
  machine, checked against the SHA-256 GitHub keeps of it, installed with apt, and the systemd service restarted,
  which brings every running runtime back, listed once the daemon answers. `--check` and `--list` change nothing,
  `--to` takes a release older or newer, and `--deb` installs a package already here. `GITHUB_TOKEN` reads a
  private repository's releases; `install.sh` takes it too, and now checks the SHA-256 of what it downloads.

- **A web runtime runs a site's Lua pages and its PHP.** With `--lua-pages` a
  `.lua` file under `--root` answers its own address, as a `.php` file does
  under PHP: `/about` runs about.lua when no file answers it, a directory its
  index.lua, and a `.lua` `--fallback` routes every address with no file. A
  page reads the request through `req` (query, form, uploads, cookies,
  headers), answers through `echo`, `header`, `status`, `redirect`,
  `set_cookie` and `json`, includes files and fills `.tpl` templates (the mail
  runtime's, now shared), keeps sessions in a cache runtime, and waits on
  `socketley.db`, `socketley.http` and the rest while the runtime serves on.
  With `--backend fastcgi://...` a `.php` file is run by php-fpm, the rest of
  the site served by the runtime itself. On one core a page in Lua answered
  2.9x to 7.7x the requests of the same page in PHP behind nginx, and the same
  php-fpm behind socketley 1.35x to 3.45x those behind nginx.
- **`--lua-ffi`** lets a runtime's script `require("ffi")`, LuaJIT's calls into
  C and raw memory, which it is given by name only.
- **`socketley.cache.command`, `socketley.password_hash` and
  `socketley.password_verify`** in every script: a command to a cache runtime
  by its name, and scrypt as the idp keeps a password, made on a thread of the
  runtime's own while a callback that can wait waits. `socketley.sha256`,
  `socketley.hmac_sha256` and `socketley.random_hex` give tokens and signed
  cookies their parts.

- **`socketley send` as a bash builtin.** `enable -f
  /usr/lib/socketley/socketley-bash.so socketley` in a script makes `socketley
  send <name> <message>` a request to the daemon from the shell itself, over
  one connection the shell keeps, with the program's answers and exit codes;
  every other command runs the socketley program as before. A loop sending a
  line a command goes from about 1,400 lines a second to 27,000, beside bash's
  own `/dev/tcp` at 28,000.
- **A client holds many connections.** `--connections N` dials N connections
  to its target in one runtime; each callback is handed the connection's id
  after its other arguments, and `self.send(msg, id)` writes to one of them.
- **`on_messages(chunk, id)` and `on_read(view, id)` for a client.** A script
  takes every complete line of a read in one call: as one string, or as a view
  of the read buffer that makes no string at all, whose `len`, `byte`, `sub`,
  `eq`, `find` and `lines` read the bytes where they arrived. A firehose of
  64 B lines counted with `view:lines()` runs at about 200 million lines a
  second, against 12.7 million with `on_message`.

- **A tunnel edge's agents and shares in the dashboard.** An edge's page has
  Agents beside Edit: its agents with their HTTP, TCP and UDP services, which
  can be changed or revoked, an invitation for a new one with the command to
  run at home, and the ports people share at it now; `tunnel <edge> shares`
  lists those from the command line.
- **UDP through a tunnel.** `tunnel <edge> invite|set <agent> --udp
  <name>:<port>` and `tunnel join ... --udp <service>:<port>=<host>:<port>`
  open a UDP port on the edge whose visitors' datagrams the agent carries to a
  service at home and back, each visitor a flow of its own, for a game server
  or anything else that speaks UDP; a datagram is dropped rather than queued
  while the agent is away or its link is full, and the metrics count both.
- **An SSH certificate is revoked now, not at its expiry.** `socketley
  idp-ssh <idp> revoke <user>|<serial>` ends a person's certificates at once,
  through the revocation list `idp-ssh <idp> krl` names for sshd's
  `RevokedKeys` (and `/ssh/krl` serves); signing out everywhere, disabling,
  resetting or removing an account, or changing its groups, revokes them too.
- **`socketley tunnel share <edge> <port>` shows a port of this machine at a
  name the edge gives.** Six letters and digits beside the edge's own name, for
  those signed in at its idp or with `--public` for everyone, until Ctrl+C,
  two hours unless `--for` says otherwise, or the sign-in ends; for admins of
  the edge's idp, three at a time.
- **64-bit ARM.** socketley builds on aarch64 as on x86-64: the makefiles are
  for the machine premake runs on (`release_arm64` there), Release compiles
  for every 64-bit ARM CPU, `scripts/install-from-source.sh` builds premake
  itself where the x86-64 `bin/premake5` cannot run, and a package built
  there is an `arm64` .deb that `install.sh` picks on such a machine.
- **A code to scan for two-step sign-in.** An idp's page that turns two-step
  sign-in on shows the authenticator key as a QR code beside the key itself.
- **A tunnel runtime.** A machine with no address of its own — at home behind a
  router or carrier-grade NAT — runs a tunnel `--mode agent` that dials out to a
  tunnel `--mode edge` on a machine the internet reaches, over TLS on port 443
  through the entrance, and holds that one connection. The edge serves the
  agent's HTTP services under names beside its own — `ollama.example.com` for
  an edge `edge.example.com` — routed by the entrance with its certificate and
  answered by the dns runtime, a name a runtime has staying that runtime's, and
  its TCP services on ports of their own; nothing is opened on the router.
  `socketley tunnel join <edge> --http ollama=127.0.0.1:11434` on the machine
  at home is all it takes: an admin of the edge's idp, signed in for that join
  alone by a code allowed in a browser and kept nowhere, adds the agent, and the agent runtime is made and
  joins, its services asking visitors to sign in. Without an idp,
  `socketley tunnel <edge> invite` prints an invitation the agent joins with
  once, in exchange for a key of its own; `set` changes what it offers,
  `revoke` cuts it off. An HTTP
  service invited as `<name>=<auth>` asks every request of its visitors for what
  a proxy's `--auth` takes — a sign-in at an idp, a token or a key — before any
  of it reaches home; the figures are in the metrics as `socketley_tunnel_*`. An
  edge with `--forward` carries a person signed in at its `--idp` to the targets
  it names: `socketley tunnel ssh <edge>` as ssh's `ProxyCommand` reaches a
  server through port 443, signed in at the idp the edge names. It takes the access tokens of the client
  `socketley login` signs in as, `socketley`, unless `--idp-audience` names
  others.
- **SSH by the sign-in.** An idp runtime with `--ssh-ca <hours>` is an SSH
  certificate authority: `socketley login <idp>` signs a person in from the
  command line by a code they allow in a browser (the device grant, RFC 8628,
  as the client `socketley`, marked `device` in `--clients`), `socketley ssh-cert <idp>`
  then gets a certificate for their key that holds that many hours and names
  their username, `root` for the admins group and each `ssh:<name>` group,
  and sshd takes it with `TrustedUserCAKeys`. `socketley idp-ssh <idp> ca`
  prints the authority's key, `host-sign` certifies a server's host key for
  `@cert-authority`. Only a client marked `ssh` may ask, a disabled account
  gets nothing, and every certificate is said in the log.
- **Every sign-in in the log.** An idp runtime says who signed in, how and
  from where, and who allowed or refused a device.
- **A machine whole, data and all.** `socketley export --full <file>`
  writes the setup and every runtime's data into one tar archive (gzip,
  `--compress best` for gzip -9's effort, or `none`, compressed on every
  CPU or `--threads N`): the state directory,
  the configuration, the storage buckets, mailboxes, accounts and keys, a
  db by its own backup; `socketley restore <file>` puts it back on a machine
  whose daemon is stopped, and the runtimes come back as they were.
- **DNSSEC.** A dns runtime with `--dnssec` signs its zones as it loads
  them (ECDSA P-256, an NSEC chain, an RRSIG over every set), answers a
  query with the DO bit with the signatures and the proofs of what is not
  there, and signs again before the signatures end; `socketley dnssec <dns>`
  prints the DS record for the registrar.
- **Calendars and contacts.** A mail runtime with `--idp` and `--storage`
  serves CalDAV and CardDAV on its JMAP and webmail ports: every user has a
  calendar and an address book at `/dav/<user>/`, makes more, and syncs them
  with Thunderbird, DAVx5, iOS and macOS, found through `/.well-known/caldav`,
  the Apple profile, Thunderbird's autoconfig and the `_caldavs` and
  `_carddavs` records. The entries live in the storage bucket beside the
  mail.
- **A mailbox moves.** `socketley mail export <user> [dir]` writes a user's
  folders out as mbox files, a folder each, the flags as Status and
  X-Status and the keywords as X-Keywords; `socketley mail import <user>
  <file.mbox|dir>` reads them back, or Thunderbird's, or a Google Takeout's
  into the folders its labels say, read and starred as its flags. Both wait
  for the end and say how many messages went.
- **The webmail does what a mail client does.** Drafts save as they are
  written; a send can be undone for a few seconds or put off until a time;
  a message can be archived, printed or shown with its headers; a whole
  folder is selected or emptied; the editor writes formatted text; a user
  with more than one address sends from any of them, and a reply goes out
  from the one the message was sent to; the out-of-office answer takes two
  dates; filters for arriving mail are written as a Sieve script; and new
  mail is told while the tab is in the background. It speaks German where
  the browser asks for it.
- **IMAP and JMAP extensions.** IMAP has WITHIN (OLDER, YOUNGER), SAVEDATE,
  PREVIEW and AUTHENTICATE LOGIN; JMAP has Quota (RFC 9425) and
  Identity/set.
- **Signing in, defended.** An idp account can have a second step
  (`idp-user <idp> totp <user> on`, or on the account page): a web sign-in
  then asks the code an authenticator app shows, once, and mail apps sign in
  with app passwords (`idp-user <idp> app-password <user> add <label>`), each
  taken back on its own. SMTP, IMAP and POP3 take the idp's tokens by
  XOAUTH2 and OAUTHBEARER. Guesses spread over many addresses refuse the
  account to all but the addresses it signs in from, the refusals outlast a
  restart, and each sign-in is logged. Mail from elsewhere with an
  attachment that runs (`--refuse-attachments`, Gmail's list unless said)
  is refused, and `--clamav <host:port>` refuses what clamd names.
- **Mail clients set themselves up, and mail arrives better.** A mail
  runtime with `--web` and `--domain` answers `autoconfig.<zone>` and
  `autodiscover.<zone>` through the entrance: Thunderbird's
  config-v1.1.xml, Outlook's autodiscover (and its JSON lookup, with the
  SRV record), and for a signed-in user an Apple profile and the settings in
  the webmail. `--dmarc-policy none|quarantine|reject` and `--bimi
  <logo.svg>[,<cert>]` are published; advertisements carry `List-Id`; a
  provider's feedback report (ARF) from a sender SPF or DKIM vouches for
  unsubscribes the user who complained; a bounce whose status is 4.x.x or
  5.2.2 suppresses nobody; and the runtime says when its address's PTR does
  not name its host.
- **Running a mail server.** `socketley mail` takes no runtime name where
  there is one mail runtime; `mail trace <address>` says what became of the
  latest mail from or to it (delivered, deferred, bounced, refused, with the
  answer), each also a line of the log; `mail usage [user]` what mailboxes
  hold against their quota; `mail dns --check` which of the records the
  domains need this machine's resolvers have. `--autoexpunge 30d` empties
  Junk and Trash of mail put there longer ago, the time a message was filed
  now kept beside it. The metrics carry a mail runtime's figures
  (`socketley_mail_*`), and the alerts a queue that keeps a hundred
  messages and a blocklist of `--dnsbl` naming the runtime's own address,
  which `socketley mail` says as well.
- **A spam filter that learns from the users.** Without `--rspamd`, a mail
  runtime scores mail with a filter of its own (SpamBayes' chi-square of
  the words of the subject, the text and the HTML, the From's domain and the
  links' hosts), taught by what users move into Junk and out of it, or file
  into a folder of their own, over IMAP, JMAP and the webmail's Report junk
  and Not junk alike. Trained on 20 of each it scores every message as
  `x-spam-bayes` and puts one of 0.9 or more in Junk; `socketley mail
  learn <user>/<folder> --as spam|ham` teaches it a folder at once, and `stats`
  says what it learned. Every shard learns into a journal the first, which
  takes mail, folds into its file.
- **A mail runtime takes its entrance's certificate.** `--tls` with `--dns`
  and no `--cert` is the certificate the dns runtime's entrance keeps for its
  names, renewed there; one still to be written is waited for, mail taken on
  SMTP meanwhile and submission, IMAP and the TLS ports opened once it is
  there, so a new machine's mail runtime starts without being told where
  ACME keeps its files, and an export does not name them.
- **A machine's setup as Lua files.** `/etc/socketley/config.lua` may say
  its `runtimes` as well as its `daemon`, and `include "runtimes/mail.lua"`
  or `include "runtimes/"` (each `.lua` in name order) splits them into a file
  each; a relative path in them is beside `config.lua`. The daemon makes the
  runtimes it has not when it starts, so a new machine needs the files and
  nothing else run. `socketley --lua <file>` brings a running daemon to the
  files: it makes what is missing, tells a runtime what differs from what
  `create` would make (a setting no longer said is cleared) across a restart
  where it runs, and leaves one that is as said untouched. `socketley export
  <dir>` writes a running machine's setup that way, with its zones and
  handler scripts beside it and the files it reads but does not hold named,
  and reads it back to check that each runtime would be made as it is. Every
  flag of a type is a Lua key of its own name (`submission`, `mail_domain`,
  `queue_lifetime`), where a mail runtime and the ACME flags had none.
- **A `mail` runtime: a mail server for the domains of a dns runtime and the
  users of an idp runtime, its mailboxes in a storage runtime.** It takes
  ESMTP on 25 (PIPELINING, SIZE, 8BITMIME, SMTPUTF8, STARTTLS, AUTH, CHUNKING
  and DSN), and on `--submission`/`--submissions` only from a user signed in
  and only as their own address; mail from elsewhere is checked against
  `--dnsbl` lists, SPF, DKIM and DMARC, the organizational domain read off the
  Public Suffix List. A message is synced to a spool of 32 MiB segments before
  250 is answered, one fdatasync committing every message that ended while the
  last ran, and it goes on to the domain's MX, with DANE where DNSSEC signed it
  and MTA-STS where the domain publishes a policy, or to a `--relay`; what is
  refused for now is tried again until `--queue-lifetime`, and the sender gets
  the delivery status reports DSN asked for. With `--dns` it publishes MX,
  SPF, DKIM, DMARC and the SRV records of its ports. Mail for a user is filed
  by their Sieve script (fileinto, reject, vacation, imap4flags and more, kept
  with `socketley mail <name> sieve` or over ManageSieve on `--sieve`) into a
  bucket, bounded by their `mail_quota`, and read over IMAP4rev1 with IDLE,
  CONDSTORE and QRESYNC, SORT, THREAD, QUOTA and COMPRESS=DEFLATE from every
  shard, which share each user's UIDs through a journal. A search reads the
  text decoded, not the attachments, and only the messages a filter of their
  trigrams, made as each is stored, does not rule out: a word in none of 2,000
  messages is answered in 0.2 ms where reading them took 19, the first search
  too. `socketley send`, a
  script's `socketley.mail.send`, a storage's `mail://` notification target
  and `daemon.alert_mail` send through it. Measured against Postfix on this
  machine it took 7,140 messages of 1 KB a second from 50 clients to Postfix's
  2,654, and against Dovecot it answered eight clients' SEARCH in a tenth of
  the time.
- **Mail from a template, for each recipient of a source, and advertisements
  people can unsubscribe from.** `socketley send <mail> --template f.html`
  sends each recipient a message of their own, `{{name}}` filled from their
  values (`{{name|otherwise}}` where they have none, `{{{name}}}` unescaped in
  the HTML), the plain part written from the HTML. A template is Lua:
  `{{ expr }}` is any expression, `{% if %}` and `{% for %}` blocks run where
  they stand (a list from a db document walked into rows), `include("f.html")`
  puts in another, and `--lua f.lua` defines functions for them plus
  `on_recipient(r)`, to change or leave out a recipient, and `on_link(url, r)`,
  to rewrite each link; a template reaches no file and no process, its
  script does. The recipients are
  addresses, `idp:<idp>[/<group>]` (its accounts and their fields),
  `db:<db>/<collection>` (its documents) or `json:<file>`, `--set` gives
  values for all, and `--rate-limit` paces them (2 a second unless said, `300/m` a minute). Sending stops
  before the first when its message has a placeholder without a value or is
  refused, and skips a later one, unless `--no-check` lets them be empty; `--test` shows the first and
  `--test-to` sends it to one address. `--ad` marks an advertisement: one
  recipient each, never one who unsubscribed, with their own link where
  `{{unsubscribe}}` is or below, List-Unsubscribe with a mailto: and the
  one-click POST of RFC 8058, served by the webmail's port (its GET asks, so a
  link scanner unsubscribes no one); the token is the address with an HMAC
  under the runtime's key. `--inline` sends an image inside the message for its
  HTML's `cid:`. `socketley mail <mail>` alone sums the runtime up, `mail
  <mail> unsubscribed|resubscribe` keeps the list, and `socketley db-query`
  prints what a query of a db finds.
- **A webmail on the mail runtime.** `--web <port>` serves a mail client in the
  browser, and JMAP beside it, in plain HTTP on 127.0.0.1, and `--domain mail`
  has a dns runtime's entrance reach it under `mail.<zone>` with its TLS, as
  the storage interface and the dashboard are reached. It signs in through the
  idp runtime's session cookie, so one sign-in is every runtime's, and looks as
  the storage interface does: the mailboxes with their unread counts and a
  starred view, the messages a page at a time, a search over all of them,
  reading, writing, replying and forwarding with attachments, drafts, moving,
  flags and deletion, a name, a signature and an out-of-office answer, and new
  mail as it comes, with keys for each. A mailbox lists conversations, a row
  each with its people and its count, and a conversation reads as its messages
  in order, from every mailbox, the read ones folded and what each quotes
  hidden; a message's attachments come above its text. A message's HTML is cleaned and shown
  in a frame sandboxed without scripts, its remote images held back until the
  reader asks for them. A change the cookie alone signs needs the page's own
  header, the page's script runs by its hash alone, and behind the entrance a
  password is taken only over the HTTPS it forwarded and failed sign-ins lock
  out the client it forwards.
- **An `mqtt` runtime: a broker for MQTT 3.1, 3.1.1 and 5.0, on TCP, TLS and
  WebSocket.** QoS 0, 1 and 2, retained messages, wills, and sessions that keep
  a client's subscriptions and the messages sent to them while it was away,
  until it comes back or the session expires; of 5.0 also message expiry,
  topic aliases, shared subscriptions, request and response, user properties
  and reason codes. Clients sign in with a `--users` file (made with
  `socketley mqtt-passwd`), with an `idp` runtime's access tokens or not at
  all with `--anonymous`, and an `--acl` file in Mosquitto's form says who
  reads and writes what. `--routes` hands messages to a cache, a db, a
  storage, a server or another broker beside the subscribers, queued while a
  target is down; a storage's events and a script's `socketley.mqtt.publish`
  reach its subscribers. `--persistent` keeps sessions and retained messages
  across a stop and a killed worker, `--shards N` is one broker over N
  workers, and `on_auth`, `on_publish`, `on_subscribe` and `on_connect` let a
  script decide. `mqtt-pub`, `mqtt-sub`, `mqtt-sessions`, `mqtt-kick` and
  `mqtt-retained` reach it from the shell.
- **A `db` runtime: JSON documents for applications, owned by the accounts
  of an `idp` runtime.** Collections of documents at `/c/<collection>/<id>`,
  read with GET, replaced with PUT, changed in place with PATCH (`set`,
  `unset`, `inc`, `push`, `pull` on dotted paths) and removed with DELETE;
  each carries its version (`_v`, its ETag), which `If-Match` and
  `If-None-Match: *` hold a write to. Queries (`POST .../_query`) take
  conditions, a sort, a limit and a skip, and use the indexes the `--schema`
  file declares, `unique:` ones refusing a second document of a value; `POST
  /tx` makes many changes or none. The schema says per collection who
  reaches it: `private` (a key), `owner` (an account its own documents),
  `shared`, `public` and `catalog`. Who asks is a key from `--keys`, or an
  account of `--idp` by its sign-in cookie or an access token the provider
  gave one of its clients; a cookie write from another site's page is
  refused, and `--origins` names the pages a browser may call it from with
  CORS. A write is answered once it is on the disk, and a script reaches the
  documents as `socketley.db`. The idp's session verifier takes access tokens as
  `Authorization: Bearer` for it.
- **The `db` runtime holds more than memory, streams its changes, keeps
  copies and backups.** Documents live in segments on the disk, appended to
  and sealed at 64 MiB; memory holds where each lies, its figures and its
  index values, and a cache of those last read (`--cache`), and sealed
  segments mostly dead are merged off the event loop. No answer is given
  before what it rests on is on the disk, a read's included, and the newest
  segment is given its room ahead of its records, so a sync seldom carries a
  change of its size. A query whose order an index or an account's own
  documents already keep reads only as far as its page. `GET
  /c/<collection>/_feed` streams every change as a Server-Sent Event,
  numbered, to a reader who may see it, resumed with `Last-Event-ID`; `GET
  /_feed` streams them all to a key. A schema line's `ttl:<field>` gives
  documents a time to go. `--replicate <url> --replicate-key <file>` makes a
  runtime a copy of another database over http or https: a whole copy once,
  then every change with its own number, resumed across restarts of either,
  read-only until `--replicate` is taken away. `socketley db-backup` and
  `db-restore` write and take back one file of every document;
  `--backup-dir`, `--backup-every` and `--backup-keep` schedule them.
- **The `db` runtime on several cores.** `--shards N` serves a database from
  N worker processes on its one port: shard 0 writes the one log and every
  shard reads it from the same files as it reaches the disk, answering reads,
  queries and streams itself and sending shard 0 the writes. A shard takes in
  what shard 0 has made durable before it answers, so a read on any shard sees
  every write answered before it began; transactions, unique indexes, streams,
  replicas and backups hold as on one shard, and the number of shards changes
  across a restart with the documents as they are. On four cores GET answers
  2.5-3.5x and queries 2.3x what one shard does; writes, bound by one disk,
  stay as many.
- **An `idp` runtime: one sign-in, for applications, proxies, storages and
  the dashboard.** An OpenID Connect provider with its own accounts: each a
  fixed random id that every token names it by, and fields with no schema --
  a few the provider reads (username, password, groups, name, email,
  picture, disabled), every other one kept for the applications as it is, so
  a field they add needs no change and an older build keeps what it does not
  know. Changes are synced to a journal before they are answered and folded
  into a versioned snapshot. `socketley idp-user` adds, changes, disables,
  signs out and lists accounts and imports a storage's users with the
  passwords they have there; `/account` lets a user change their profile and
  password and sign out everywhere. It serves the code flow with PKCE,
  refresh tokens, discovery, its key as a JWKS, `/userinfo` and `/logout`,
  signed ES256 with a key kept in the state directory (refresh tokens, which
  only it reads back, HS256 under a secret made from that key), remembers a
  session or an access token it verified until it expires, and hashes
  passwords off the event loop, on as many threads as it has cores, up to
  four, each making up to four scrypt hashes at once with AVX2: the same
  bytes as OpenSSL's, and under load 2.4x the sign-ins on the same cores. Its sign-in is a cookie that a proxy's `--auth
  idp:<runtime>`, a storage's `--idp <runtime>` and `daemon.dashboard_idp`
  verify themselves against the published key: a browser without one is sent
  to sign in and back, a proxy's backend is told the account in
  `X-Forwarded-User` and `X-Forwarded-Preferred-Username`, which a client
  cannot send itself, a storage takes the account as its user of that name,
  and the dashboard its admins. It serves plain HTTP behind the entrance;
  `--tls` is refused. `--shards N` serves it from N worker processes on its
  one port: shard 0 writes the accounts and every shard reads its journal
  before it answers, so a change holds at every shard once it is answered; a
  code is redeemed at the shard that gave it, wherever the exchange arrives,
  and a failed sign-in counts against its address at every shard. Two shards
  on two cores give 1.6-1.7x the refreshes and single sign-ons of one.

- **A `sync` runtime, which carries a directory to a storage.** One runtime is
  one job, with its own line in `socketley ls`, its own figures, log lines and
  alert; `--shards` is refused, since the shards would share no socket and
  would write one index from several processes. `--storage` takes a storage
  runtime of this daemon and a bucket (`ui/photos`, whose port comes out of the
  map the daemon sends every worker), a host and a port, or an http or https
  URL -- more than one only with `--mode out`. A target that can never work is
  refused when the job is made: no bucket, a path before it, a bucket name S3
  would refuse, one named twice, a runtime that is no storage, and a `--dir`
  that holds the storage's own data or lies in it, which would carry every
  object back into itself. `--mode` is the server's and the client's three
  words, of which only `out` is carried so far. Between the walks `--every`
  asks for, inotify says which files changed: a file is carried once it is
  written and closed, and removed once it is deleted. A file above 512 MiB goes
  in parts of 64 MiB, so one above the 5 GiB a single request carries arrives
  at all; without TLS a file's bytes go to the socket by splice. Eight
  requests go to a target at once, which carried 20,000 small files to a local
  storage in 24 s rather than the 149 s of one at a time. Nothing is
  removed from the storage unless it is provably gone here: a walk that broke
  off, a directory it may not enter, a file excluded since and a directory that
  is suddenly empty -- a disk that is not mounted -- take nothing away. A
  refused or unanswered request is logged once while its reason stays the
  same, raised as an alert after three readings, and tried again thirty seconds
  later whatever `--every` says; the credentials file is read again at every
  walk. The index of what was carried checksums every record, so a crash costs
  carrying something again and never a file believed carried that was not; it
  belongs to one directory and prefix and begins again when either changes, is
  deleted by `socketley remove` and moves with a rename.
- **An argument with a space in it arrives as one.** The daemon's command line
  is split on whitespace and had no quoting, so `--dir "/home/me/My Photos"`
  arrived as `/home/me/My` and a stray `Photos`, refused as an unknown flag, and
  a configuration file refused any value with a space. The CLI now sends a space
  inside an argument as NUL, a byte no argv can hold, and the daemon puts it
  back after splitting; every command without one is sent byte for byte as
  before. A tab is still refused in a configuration file. It keeps an index of what it last carried in the state directory,
  written before the change it records is called done, so a file deleted here
  is taken off the far side and one that never arrived is sent; a record cut
  short by a crash costs that record alone.

- **`socketley git-sync` and `socketley ping` in the interactive help.** Both
  were dispatched by the CLI and documented in the manual, and neither appeared
  in `socketley-help.sh`, so a reader who ran it to see what the binary does was
  told it does not do them. A test now reads the verb table out of `cli.cpp` and
  asks the manual's COMMANDS and the help for each one.

- **The host's name alone opens the storage interface.** A browser asked for a
  storage runtime's root, which S3 answers with an XML refusal no one can read,
  is sent to `/~ui/`; a client, which asks for no HTML and carries a signature
  or a query, is answered as before. The dashboard shows each runtime the names
  an entrance sends it, as a link out to them, in its list and on its own page,
  and the Domains view no longer offers a wildcard as a page to open.

- **Dashboard: logs and domains.** Its Logs follow the daemon's recent log live,
  by runtime, level and text, and a runtime that failed says the last warning
  or error it wrote, with how often it was started again. Each worker's stderr
  goes through a pipe of its own that the daemon reads, passes on unchanged to
  its own stderr and keeps the last 10,000 lines of, named by runtime. Its
  Domains show every certificate a runtime serves (names, issuer, days left,
  self-issued or not, a wildcard waiting for the delegation, the last failed
  issuance), each entrance's routes to their runtimes, and the dns runtimes'
  zones, whose records it edits: checked as the runtime reads them before they
  are written, the serial raised when it was left alone.

- **Storage: users of their own.** A user signs in to the web interface with a
  name and password -- an IAM login profile (CreateLoginProfile,
  UpdateLoginProfile, DeleteLoginProfile, ChangePassword), kept as scrypt -- as
  well as with a key. The page's Account changes the password and manages the
  user's own keys, which every user may do to itself without a policy; an
  admin's Users makes, invites (a one-time link), disables, deletes and sets the
  quota, name, email and admin-ness of users, as IAM tags (TagUser) the runtime
  reads and the group `admins`. Sharing a library offers the users by name.
  Only an admin changes an admin.

- **The daemon says what is wrong.** A runtime that failed or keeps being started
  again, a certificate that ends within two weeks, a disk, the host's memory or
  a runtime's own limit nearly full, and a git repository whose last pull
  failed are raised as alerts, every ten seconds whether a page is open or not,
  shown on the dashboard with their history and posted to `daemon.alert_webhook`
  (Discord, Slack, Telegram or any JSON hook) once each, also across a restart.

- **The daemon's dashboard runs the daemon.** The page on `metrics_port` is new,
  in the storage interface's look, whose stylesheet and helpers it takes from the
  same binary: an overview of runtimes, connections, messages, bytes, CPU and
  memory over the last fifteen minutes, hour, six hours or day, kept by the
  daemon a point every ten seconds and across its restarts in `.history` of the
  state directory, `GET /api/history`; every runtime with its state and
  figures, filtered by type and name; and each runtime's configuration and
  stats. Signed in with an admin key of `daemon.dashboard_credentials`, it
  starts, stops, restarts, removes and reloads runtimes, edits one in a form of
  its type filled from `show` (or as JSON for `import`), and makes one from a
  form of every flag `create` takes for its type, the command shown as it is
  filled in. Commands go over the daemon's control socket as the CLI's do, and
  only the dashboard's verbs. The session is a sealed HttpOnly, SameSite=Strict
  cookie; five failed sign-ins bar an address for fifteen minutes; without
  credentials the page only shows, as before. `test_dashboard` holds the form's
  schema level with the create parsers: its first run found `--mode` missing for
  clients and caches.

- **Storage: git repositories kept in a library.** The page's new Git tab adds a
  repository by URL (a branch, `main` by default, or `*` for every one); it is
  pulled when added, whenever asked, and by itself every day, week or month as
  its Pull every says (never by default), and when anything
  moved its branch's files are written under `<name>/` of the library -- what
  changed, or the whole tree the first time -- and a git bundle of its history
  under `_backups/<name>/`, which `git clone` makes the repository from. Every
  bundle of the last day stays, then the newest of each of 14 days, 8 weeks and
  12 months. Runs are `socketley git-sync`, started with temporary credentials of
  the user who added the repository and writing through the runtime's own S3
  API, so that user's rights, quotas and versioning apply. A private repository
  is read with the user's GitHub token, sealed with a key only the user's secret
  derives and passed to git through its environment.

- **The entrance replaces a web server in front of everything.** A proxy with
  `--domain` is reached by its name through the entrance and serves under no
  `/<name>/` prefix: the path and the Host go to its backend as they came, and
  `X-Forwarded-Proto`/`-Host` from the entrance, a hop on this machine, are
  kept. `--auth bearer:<file>` and `--auth basic:<credentials file>` (the keys of
  a storage runtime's admins) answer 401 without the right answer, never pass
  the credentials on, and answer an address that failed five times in fifteen
  minutes 429 with `Retry-After` -- behind the entrance, the address it heard
  from. `--redirect-https [port]` answers 308 to the same URL over HTTPS, and a
  dns runtime whose entrance is on 443 makes one on port 80 beside it. The
  entrance over TLS adds `Strict-Transport-Security: max-age=31536000` where the
  runtime answering set none. Its certificate no longer waits for the
  delegation: `acme issue` asks the resolver for a TXT record only this
  daemon's dns runtime serves (`SOCKETLEY_ACME_DNS_PROBE` names another, or
  `off`) and then every name server of the zone directly, after
  `SOCKETLEY_ACME_DNS_WAIT`, as a CA asks any of them; a zone not delegated
  here yet, or with a secondary that has not caught up, has its names proven one by one
  over TLS-ALPN-01, the wildcard asked for again every six hours; asked again
  for what the certificate already holds, it does not trouble the CA. A zone
  file `--zone <name>` writes gives the zone's own name the entrance's address.
  The dashboard serves a request carrying `Via`, which no page can set, whatever
  its Host, and its pages are never framed, sniffed, cached or named in a
  Referer.

- **DNS: the names runtimes are reached by, published; wildcard certificates over
  DNS-01.** Every runtime takes `--domain name[,name]` (a storage runtime its own,
  which also names its buckets' virtual hosts). The daemon writes those names and
  the names of `--acme` into `state-dir/.dns/`, and a dns runtime given
  `--publish <addresses>` answers each one under its zones with this machine's
  IPv4 and IPv6 addresses: a name without a dot is taken under the zone, a
  storage runtime's comes with the wildcard its buckets are addressed under, and
  a runtime removed takes its names with it. What the zone file says of a name
  wins. `acme issue --challenge dns-01`, which a wildcard takes by itself, puts
  its answer in the same directory, served as the TXT record of
  `_acme-challenge.<name>`; `--acme '*.example.com'` is now taken. The serial a
  zone is served with grows with every change of these, so secondaries take them
  up. `SOCKETLEY_ACME_CHALLENGE` proves every name over another challenge and
  `SOCKETLEY_ACME_DNS_WAIT` (10 s) gives secondaries time before the CA looks.
  A wildcard certificate from Pebble was issued in 2.6 s through a dns runtime
  as the CA's only DNS.

- **DNS: an authoritative name server runtime.** `socketley create dns <name>
  --zone <file>` serves the zones in RFC 1035 master files over UDP and TCP on one
  port (53 by default), IPv4 and IPv6, in one or `--shards` processes. Records,
  CNAMEs followed within the zone, wildcards, delegations referred with their
  glue, NXDOMAIN and NODATA with the SOA at its negative TTL (RFC 2308), the
  addresses of NS, MX and SRV targets, EDNS with UDP answers kept to 1232 bytes
  and truncated to TCP past it, RFC 7766 pipelining over TCP, ANY answered as RFC
  8482 allows, CHAOS refused. It never recurses and caches nothing, so a name of
  no zone it holds is REFUSED. A zone file is checked whole at `create` (the line
  that is wrong is named) and read again within a second of being edited; a
  broken edit leaves the zone before it. AXFR goes to the addresses `--transfer`
  names, NOTIFY (retried until answered) to the secondaries `--notify` names, and
  `--rrl` (100 a second per /24 or /56 by default) answers past it truncated or
  not at all. On four cores against dnsperf it answered 360-379k queries a second
  on one shard and 473k on two, where NSD 4.8 answered 319-334k and 465-479k on
  the same machine. The packaged service is given `CAP_NET_BIND_SERVICE` so a
  runtime may bind 53. The ids of registered runtime types now begin at 7, the
  sync runtime having taken 6.

- **Storage: bucket CORS, lifecycle, object tagging and reads by part number.**
  PutBucketCors/GetBucketCors/DeleteBucketCors with S3's CORSConfiguration, an
  unauthenticated `OPTIONS` preflight, and the CORS headers on every answer to an
  allowed origin, errors included. PutBucketLifecycleConfiguration and its Get and
  Delete: expiration by days (counted to the next midnight UTC, as S3 does) or by
  date, the abort of incomplete multipart uploads, filters by prefix, tag, size
  and `And`; a paced sweep on each shard deletes through the ordinary delete path
  and counts in `stats` (`lifecycle_expired`, `lifecycle_aborted`);
  `SOCKETLEY_STORAGE_LIFECYCLE_DAY_SECS` shortens a day for tests. Both are
  per-bucket documents written by shard 0, told to every shard before the answer
  and read back at a start. PutObjectTagging/GetObjectTagging/DeleteObjectTagging,
  `x-amz-tagging` on a put, a multipart upload and a copy (`COPY` or `REPLACE`),
  and `x-amz-tagging-count`; a tag change is written in place into one of two
  checksummed slots in the header's padding with one sync, about 2.5 ms whatever
  the object's size, where rewriting a 1 GiB object took 1.07 s. GetObject and
  HeadObject by `partNumber`, from the part sizes a completion now records in the
  object's header.

- **Storage: a slow upload costs a fraction of the CPU, and four shards cost less
  per HEAD and listing.** A body that trickles in (an upload over the internet)
  is read once per 10 ms tick and hashed 64 KiB at a time instead of once per TCP
  segment: 1 MiB through an emulated 50 Mbit, 30 ms link took 28 ms of worker CPU
  before and 9.4 after, paced on loopback 39 and 7; fast uploads are unchanged
  (`stats` counts `body_recvs` and `hash_handoffs`). With four shards a HEAD of
  another shard's key is answered from metadata kept for it instead of opening its
  file (21.9 to 16.2 us of worker CPU per HEAD at 32 connections), and a sibling's
  listing page is written straight from its walk and read without a copy per entry
  (385 to 278 us per listing).

- **A storage runtime against MinIO, and what was made faster.**
  Measured with `warp` and boto3 over plain HTTP with SigV4, on one 16-core VM
  with an ext4 virtio disk, against MinIO single node single drive on the same
  filesystem; median of three alternating passes, the box quiet before each run,
  server CPU (worker plus helper threads, or MinIO) per operation. The table
  gives the median of each cell, with the ratio to MinIO in brackets and the CPU
  in ms per operation for MinIO / one shard / four shards (`--shards 4`).
  MinIO's 64 MiB put at 32 connections wrote more than the disk had room for in
  30 s, so that row is 20 s.

  | cell | MinIO | socketley, 1 shard | socketley, 4 shards | CPU ms/op |
  |---|---|---|---|---|
  | 4KiB GET c1 (ops/s) | 1909 | 8173 (4.28x) | 6090 (3.19x) | 0.55 / 0.03 / 0.04 |
  | 4KiB GET c32 (ops/s) | 18161 | 30576 (1.68x) | 65927 (3.63x) | 0.57 / 0.03 / 0.05 |
  | 4KiB PUT c1 (ops/s) | 54 | 26 (0.49x) | 40 (0.73x) | 1.28 / 0.58 / 0.67 |
  | 4KiB PUT c32 (ops/s) | 533 | 525 (0.98x) | 465 (0.87x) | 1.33 / 0.36 / 0.48 |
  | 4KiB MIXED c1 (ops/s) | 210 | 120 (0.57x) | 114 (0.54x) | 0.81 / 0.17 / 0.20 |
  | 4KiB MIXED c32 (ops/s) | 2916 | 2415 (0.83x) | 2238 (0.77x) | 0.73 / 0.09 / 0.15 |
  | 1MiB GET c1 (MiB/s) | 808 | 1673 (2.07x) | 1638 (2.03x) | 1.53 / 0.16 / 0.17 |
  | 1MiB GET c32 (MiB/s) | 3255 | 13446 (4.13x) | 14106 (4.33x) | 3.25 / 0.14 / 0.21 |
  | 1MiB PUT c1 (MiB/s) | 44 | 26 (0.60x) | 59 (1.35x) | 5.08 / 3.57 / 3.68 |
  | 1MiB PUT c32 (MiB/s) | 169 | 255 (1.51x) | 161 (0.95x) | 7.25 / 4.02 / 5.14 |
  | 1MiB MIXED c1 (MiB/s) | 79 | 53 (0.68x) | 56 (0.71x) | 1.69 / 0.71 / 0.72 |
  | 1MiB MIXED c32 (MiB/s) | 597 | 494 (0.83x) | 490 (0.82x) | 2.33 / 0.66 / 0.79 |
  | 64MiB GET c1 (MiB/s) | 2136 | 2962 (1.39x) | 2972 (1.39x) | 35.67 / 4.35 / 4.36 |
  | 64MiB GET c32 (MiB/s) | 4825 | 18176 (3.77x) | 16969 (3.52x) | 141.10 / 7.69 / 6.42 |
  | 64MiB PUT c1 (MiB/s) | 333 | 419 (1.26x) | 387 (1.16x) | 167.44 / 168.70 / 173.52 |
  | 64MiB PUT c32 (MiB/s) | 556 | 613 (1.10x) | 595 (1.07x) | 535.63 / 267.65 / 441.70 |
  | 64MiB MIXED c1 (MiB/s) | 871 | 1087 (1.25x) | 902 (1.04x) | 43.65 / 28.95 / 27.45 |
  | 64MiB MIXED c32 (MiB/s) | 1373 | 1359 (0.99x) | 1539 (1.12x) | 182.80 / 53.36 / 58.21 |

  Reads are faster than MinIO everywhere (1.4 to 4.3x, at a twentieth of the CPU
  for small objects) and large puts match it. The small-put rows of the table
  are from before a put stopped waiting behind the journal's sync and before a
  put of up to 1 MiB was answered after one sync instead of two (below); with
  both, measured later with warp 1.3.1 and interleaved with MinIO on the same
  disk, a 4 KiB put at one connection is level with MinIO in the disk's fast
  phases (about 120 per second each) and 0.6x in its slow ones (33 against 54),
  and at 32 connections 1.2x or more (540 to 610 against 460); boto3, one
  connection, 4 KiB PUT p50 7.6 to 8.6 ms against MinIO's 8.5 to 17 on the same
  disk minutes apart. MinIO syncs its file once and never its directory, so a
  power cut can take a put it answered; an answered put here survives one. The
  disk's sync latency drifts by two to three times within an hour, so the
  small-put rows move with it. boto3, one connection, 4 KiB, p50 / p99 (table
  era): GET 0.9 / 1.1 ms against MinIO's 1.2 / 1.8, HEAD 0.9 / 1.0 against 1.2 /
  1.8, PUT 41 / 62 ms with one shard and 12 / 23 with four against 27 / 66.

  What changed: the 65536 second-level directories are 256 made with the bucket,
  so a put never makes and syncs one; a put is answered when its file, its rename
  and its directory are durable and the journal record follows behind it (a stop
  syncs it, and any other start reads every object header, which it already did,
  now on one thread per CPU with 32 opens and reads in flight each on an io_uring
  of its own (`SOCKETLEY_STORAGE_RECOVERY_THREADS`, `SOCKETLEY_STORAGE_RECOVERY_DEPTH`),
  all joined before the listener opens: on four CPUs 100,000 objects of 1 KiB
  take 0.24 s with a warm cache (0.8 s one at a time) and about 1 s cold (11 to
  33 s), 1,000,000 take 2.3 s warm (9.8 s) and 19 s cold (344 s), and four
  shards, each reading every header, 0.52 s for 100,000 warm (0.75 s) and 0.94 s
  cold (10 s), 5.4 s for 1,000,000 warm (8.8 s) and 19 s cold (192 s); a start
  after a clean stop reads the journals only, 0.07 s for 100,000 and 0.66 s for
  1,000,000), and that record is synced once a megabyte has gathered, before a
  compaction or at a stop, no longer each time the queue drains, where the next
  put's own sync queued behind it (4 KiB puts at one connection 77 to 104 per
  second); a put of up to 1 MiB with a known length and no condition is written
  into one of 16 empty files each bucket keeps in `pool/`, made and synced ahead
  of time, so that once its file is synced and renamed into place it is on disk
  under one name or the other and is answered then, the syncs of `pool/` and of
  its directory following the answer with the key's next operation waiting for
  them; a start moves any whole file left in `pool/` (length and MD5 as its
  header says) into place (4 KiB puts at 32 connections about 430 to 600 per
  second, boto3 p50 11.3 to 7.6 ms); the MD5 and the SHA-256 that verifies a signed body are taken on helper
  threads (`SOCKETLEY_STORAGE_HASH_THREADS`, by default the machine's cores over
  the shards, at least 1 and at most 3; 0 for the loop), which
  took the loop from 0.86 to 0.37 of a core during 64 MiB puts at 32 connections
  and put a 64 MiB put at 32 connections from 100 to about 400 MiB/s on this
  disk; the signing key of a day is derived once per thread; and an object of up
  to 60000 bytes is kept in memory by every shard that reads it (32 MiB per
  shard, `SOCKETLEY_STORAGE_HOT_BYTES`, 0 for none; `stats` counts `hot_gets` and
  `hot_bytes`), answered by the shard that owns the key only while its version is
  the one the index names, and by any other shard until the owner says the key
  changed: the owner tells every sibling to drop it after a commit or a delete and
  before it answers (`shard_hot_drops_sent` and `shard_hot_drops_served`; a sibling
  that is down is not waited for), and a read a drop arrived during is not kept.
  That took a 4 KiB GET at 32 connections on one shard from 28500 to 45400 per
  second and from 33 to 20 us of worker CPU, and at one connection from 6900 to
  7900; on four shards, where three GETs in four land on a shard that does not own
  the key, from 45 to 30 us of worker CPU summed over the shards at 32 connections
  (about 50 thousand to 56 thousand per second) and from 30 to 20 us at one connection (7100 to
  8100 per second), at about 14 us more for a PUT into memory-backed storage (the
  table above is from before it). A copy of another shard's key keeps its rendered
  response headers too and is found by the same single lookup, so a GET costs a
  shard the same whether or not it owns the key (it was 1.8 us more); four shards
  went from 27.5 to 25.9 us per GET at 32 connections and 32.6 to 30.9 at one,
  against 16.9 at one shard. A connection receives into a buffer a shared
  ring lends it for one completion, with one multishot recv armed across
  requests on a cleartext connection (`SOCKETLEY_STORAGE_RECV_BUFS`, default 64
  of 16 KiB, 0 for a buffer per connection; `SOCKETLEY_RECV_MULTISHOT=0` as for
  the other runtimes), so an idle keep-alive connection holds about 2 KiB instead
  of 10 (10000 of them 20 MiB instead of 100) and a TLS one about 19 KiB instead
  of 92, and a GET costs one submission instead of two; CPU per request and PUT
  throughput are level. The splice
  threshold of 64 KiB was measured and left (below it a read and a write are as
  fast, at 256 KiB splicing is 3.8x).

  A multipart upload whose parts are of one size, as warp, the AWS CLI and boto3
  send anything above 8 to 16 MiB, is written into the object's own file part by
  part and completed by writing the header in front, where the parts used to be
  copied into a new file: the worker writes 64.1 MiB for a 64 MiB object instead
  of 128.0, and on a 4-vCPU VM (EPYC, kernel 7.2) 64 MiB puts at four connections
  went from 3.2 to 6.5 per second (MinIO 6.6) and 256 MiB puts at two from 0.90
  to 1.81 (MinIO 1.79). The storage worker no longer spins on the ring before it
  sleeps, which bought nothing for requests that wait on the disk: on the same VM,
  throughput is unchanged and CPU per request 1 to 22% lower. The same VM against
  MinIO, one shard, three alternating passes, warp on the same four CPUs: 4 KiB
  GET 3.0x at one connection and 3.9x at 32, HEAD 3.9x, 1 MiB GET 2.5x, 64 MiB
  GET 1.8x, listing 3.1x, multi-object delete 2.7x, 4 KiB put 1.7x and 2.5x (about
  900 and 3000 per second), 1 MiB put 1.2x, 64 MiB put level and mixed 1 MiB
  1.6x, with less CPU per request in every row. From a client 31 ms away over the
  internet (k6, 32 connections), 4 KiB GETs and puts run at what the round trip
  allows for both (about 800 to 880 per second), socketley's p99 45 to 47 ms
  against MinIO's 48 to 147.

- **A storage runtime shares what the other runtimes have, and can be scripted.**
  `--tls --cert --key [--ca]` terminate TLS on the listener (sessions are made
  before the first byte is read, so a plaintext client is refused, certificates
  are read at every start so `reload` installs a new one, downloads are encrypted
  rather than spliced, and a peer that never finishes its handshake is dropped
  after thirty seconds). A runtime with a port has the node beside it that a
  server or cache has, and a proxy naming it or its group dials that node.
  `stats` counts answers by S3 code (`error_NoSuchKey`), TLS handshakes and
  failures, and the metrics endpoint carries `socketley_storage_*` series.
  Idle timeouts, `--max-connections`, `--cpus`, state persistence, a proxy in
  front (tcp mode by name and by `@group`, http mode under its prefix) and
  `daemon --fast-lo` are held down by tests. In Lua a storage runtime's script may
  define `on_request(req)`, which runs after authentication and before the
  operation and may refuse (`false`, an S3 error code, or a table with code,
  message and status; a raise refuses too), and `on_put` / `on_delete` after a
  commit; and every runtime's script has `socketley.storage.put/get/head/delete/list`
  to use a storage runtime by name -- waiting in callbacks that can wait (the
  server's connection is kept open for the answer), and with a last-argument
  callback elsewhere, such as a cache's `on_write` or a proxy filter. A script
  moves at most 1 MiB per call.

- **A `storage` runtime: an S3 endpoint over one directory.**
  `socketley create storage media -p 9000 --dir /srv/objects --anonymous -s`
  is a fifth built-in type that unmodified S3 clients (boto3, the AWS CLI,
  rclone) can use with path-style URLs: ListBuckets, CreateBucket, DeleteBucket,
  HeadBucket, PutObject, GetObject (Range and the four `If-*` conditions),
  HeadObject, DeleteObject, DeleteObjects, CopyObject (`x-amz-metadata-directive`,
  within or across buckets) and ListObjectsV2 and V1 (prefix, delimiter,
  continuation token, max-keys, start-after, `encoding-type=url`), with S3's XML
  bodies and error codes, `x-amz-request-id` on every reply, Content-MD5
  checked, and the content headers and `x-amz-meta-*` stored and returned. An
  object is a file with a checksummed header at `<bucket>/data/ab/<sha256 of
  the key>`, and each bucket keeps an append-only journal of puts and deletes
  that is compacted when garbage passes the live objects. A put is written to a
  temporary file, synced, renamed, the directory synced, and only then answered,
  the journal record following behind the answer and synced in a group; a fork-and-`SIGKILL` test over 300 rounds finds
  only whole objects at final paths and nothing acknowledged undone, and a start
  after any crash removes temporary files and rebuilds a lost or damaged journal
  from the object headers. A body is never held whole (a 1 GiB put and get moved
  the worker's peak RSS from 9 to 13 MiB), a GET of 64 KiB or more is spliced
  from the file to the socket and counted as `zero_copy_bytes`, and nothing but
  the startup reconciliation blocks the loop. A runtime needs `--anonymous` or
  credentials (below), `--max-bytes` sets a quota answered with 507, and ACLs
  and versioning answer 501. `type_registry::first_registered` is now 5.

- **A storage runtime authenticates with SigV4, takes multipart uploads and
  checks checksums.** `--access-key K --secret-key S` gives one pair and
  `--credentials FILE` several (`access:secret` per line, re-read within a
  second of the file changing; a file that has gone or no longer parses leaves
  the keys in force); a request with no credentials is 403 unless `--anonymous`
  is also given, and one that carries a signature is always verified. Both the
  Authorization header and presigned GET, HEAD, PUT and DELETE URLs are honoured,
  and every `x-amz-content-sha256` mode boto3 sends is verified as the body
  streams: a hex hash, `UNSIGNED-PAYLOAD`, and aws-chunked with signed chunks,
  with a trailing checksum, or both, also inside `Transfer-Encoding: chunked`.
  The answers are S3's (`SignatureDoesNotMatch`, `InvalidAccessKeyId`,
  `RequestTimeTooSkewed`, `AccessDenied` for an expired URL,
  `XAmzContentSHA256Mismatch`, `BadDigest`); 256 MiB with a hex hash and 256 MiB
  in signed chunks left the worker's peak RSS at 13 MiB. CreateMultipartUpload,
  UploadPart, UploadPartCopy, CompleteMultipartUpload, AbortMultipartUpload,
  ListParts and ListMultipartUploads work with boto3's transfer manager and
  `copy()`: parts are files under `<bucket>/mpu/<id>/` that survive a stop and a
  killed worker, an object is assembled on the ring and committed as a put is
  (six 64 MiB parts, 384 MiB, in 0.33 s with the worker at 13 MiB), its ETag is
  md5 of the part md5s with `-N`, and the parts count against `--max-bytes`.
  Uploads are kept until completed or aborted; `--mpu-expire 24h` aborts old
  ones, at run time and at every start. `x-amz-checksum-crc32`, `-crc32c`,
  `-crc64nvme`, `-sha1` and `-sha256` are checked on PutObject and UploadPart
  (as a header or a trailer), stored, and returned by GET and HEAD with
  `x-amz-checksum-mode: ENABLED`; a multipart object carries the composite
  checksum of its parts.

- **A storage runtime shards: `--shards N` splits it over N workers on one
  directory.** Every shard serves a GET or HEAD by opening the object's own
  file, so no object bytes cross between shards. A key's owner is the CRC16 of
  `bucket/key` mapped to a shard the way a cache maps a slot, so a client can
  compute it; a put streams into a temporary file from the shard that took the
  connection and the owner is sent only its name and metadata to rename it into
  place and append to its own journal (`index.<shard>`), and delete, copy and
  `If-None-Match: *` take the same road, so racing puts of one key never tear
  and every shard serves the winner. Listings fan out and merge into the page
  one shard would give (a shard that cannot answer fails the listing), buckets
  are made and dropped by shard 0 and told to the rest, `--listen unix:` binds a
  node per shard, and `stats` has a section per shard with what crossed. A shard
  killed between a rename and its journal record is repaired from the object
  header when the supervisor restarts it, and a restarted shard removes only its
  own temporary files. A directory started with another `--shards` is rebuilt
  from the object headers rather than refused. `--max-bytes` becomes an equal
  share per shard. A multipart upload lives on the shard that owns its key:
  parts are written where the connection landed and only their names cross,
  CompleteMultipartUpload is validated and sealed by the owner, assembled by the
  shard the request landed on and committed through the owner of the key, and
  ListMultipartUploads merges every shard's; TLS, credentials (and the credentials
  file), scripts and `socketley.storage` calls work on every shard, and the
  metrics series add the shards up. A completed upload now fires `on_put` once
  (its parts do not), and `on_request` names the multipart operations.

- **Cluster runtimes: on a daemon in Raft mode the cluster heals itself.**
  `socketley cluster create server api -p 8080 --replicas 2` declares a
  runtime once for the whole cluster; the leader places each replica on a
  different node (fewest replicas first, lowest id on a tie) and writes the
  assignment to the Raft log, and every node starts, stops and removes its
  replicas through the same `create`, `start`, `stop` and `remove` an operator
  uses. When a node dies its replicas run on survivors with no operator action:
  measured at the defaults on one host with real daemons and `kill -9`, a
  follower's replica was serving again on a survivor after 3.9-4.3 s, a
  leader's after 5.1-6.0 s (an election first). Also `cluster scale <name> <n>`,
  `cluster remove <name>` and `cluster placement`, which shows the runtimes,
  where each is placed and what is unplaced, the leader's view of every node,
  and this node's replicas. A server, a proxy, a client or a cache (below).
  `{node}` in the flags is the name of
  the node running the replica, which is how several nodes share one host
  (`--listen unix:/run/api-{node}.sock`). Replicas are marked `[cluster]` in
  `ls` and `ps` (`"cluster":true` in `--json`, `cluster:replica` in `stats`),
  have no state file, and refuse `stop`, `start`, `remove` and `edit` by name.
  A replica count above the node count runs what fits and `placement` says how
  many are unplaced; nothing is rebalanced when a node returns.
- **A node serves its replicas only while it holds a lease from the leader.**
  A follower asks for one every quarter election timeout; the leader answers
  when it holds a quorum, and calls a node down when it has heard no request for
  `--raft-down-after` (default four election timeouts, at least three). A lease
  runs from when the request was sent and lasts three quarters of that time, so
  a node the leader cannot reach stops serving a quarter of the timeout before
  its replicas move: a minority, an isolated node and a leader that lost its
  quorum stop, and a healed node runs only what the log still gives it. A lease
  that had lapsed is taken up again only after the node has applied the leader's
  log as it stood at the grant. Losing the quorum stops every cluster replica
  on every node until there is one again. A hung daemon (not a dead one) cannot
  stop the workers of a server, a proxy or a client (a cache's fences itself),
  and a leader change longer than the lease restarts the
  survivors' replicas; both are in the manual, with what is not built yet.
  Tested in a simulation of the real Raft core and the real placement logic
  (300 seeds of loss, delay, one-way cuts, splits, kills and reboots in the
  suite, 6000 run once) that checks after every tick that no runtime runs on
  more nodes than it has replicas, and with three real daemons and `kill -9`.
- **A cluster cache survives the loss of its primary's node.**
  `socketley cluster create cache db -p 6379 --replicas 3` gives one primary
  and followers on distinct nodes, replicating with the cache's own
  `--replicate` (a full dump, then every write). When the primary's node dies
  the leader promotes the follower whose copy is the most up to date and writes
  it to the log with the next epoch: measured with `kill -9` and real daemons, a
  survivor took its first write 3.9-4.1 s after a node that was not the Raft
  leader died (11 kills) and 5.2-5.7 s after the leader's (4 kills). A proxy
  with `--backend @db` follows the primary (the cache's name is published as a
  group of one), and `cluster placement` names it, with the epoch and offset of
  every copy. What a replica may do is decided twice: the log must name the very
  process it runs (an incarnation, so a restarted primary comes back empty and
  does not lead) AND its node must hold a lease, and the worker enforces the
  lease itself: it takes the daemon's order every 100 ms, standing for the lease
  the daemon had left, so a daemon that hangs or dies leaves a primary that
  refuses every command within its lease (measured 2.7-3.1 s with a daemon
  stopped by SIGSTOP, 2.8-3.2 s for a primary that lost its quorum, both in nine
  runs). A fence keeps the data, so a primary that lost its quorum for a minute
  is the primary again with everything it held. The old primary that comes back
  follows the new one and takes a full dump. Replication stays asynchronous, and
  the manual says what that loses, measured: with a client writing and `kill -9`
  of the node, none of 4,500-4,900 writes a few seconds apart, none of
  630,000-720,000 pipelined at 230,000 a second, and 876,000-922,000 of about 1.6
  million when both followers had stopped receiving four seconds before; what
  survives is always a prefix of the primary's history. Promotion compares copies
  by epoch and then a count of the records the primary produced, which rides on
  every lease request. A cache with `--tls`, `--listen`, `--shards` or
  `--replicate` is refused as a cluster runtime. Tested in the cluster
  simulation (real Raft core, real brain, the real replica state machine, a
  hung daemon, cuts and reboots; no cache is ever led by two replicas at any
  tick) and with three real daemons.
- **Two nodes cannot share a `--raft-name`.** `{node}` would name both alike, so
  the leader refuses a join whose name (or whose name once made safe for a
  command line) is a member's, and the joiner stops with the reason in its log
  and in `cluster raft-status`.
- **Streams in the cache**, wire-compatible with Redis 7.0: XADD (NOMKSTREAM,
  MAXLEN/MINID with `=` and `~`, LIMIT, `*`, `ms-*` and explicit ids), XLEN,
  XRANGE, XREVRANGE, XREAD with BLOCK, XDEL, XTRIM, XSETID, XGROUP (CREATE with
  MKSTREAM and ENTRIESREAD, SETID, DESTROY, CREATECONSUMER, DELCONSUMER),
  XREADGROUP with BLOCK and NOACK, XACK, XPENDING, XCLAIM, XAUTOCLAIM and XINFO
  (STREAM with FULL, GROUPS, CONSUMERS); `TYPE` answers `stream` and
  `SCAN`/`DBSIZE` take `TYPE stream`. Replies and error texts are compared
  against a redis-server command by command. A stream is kept in blocks of up
  to a hundred packed entries, cut where Redis cuts its nodes so `MAXLEN ~`
  trims what it trims there; a million short entries hold 24 bytes each
  against Redis's 25. Readers blocked on a stream are woken by the XADD they
  wait for. The dump, the journal and a follower carry entries, counters,
  groups, consumers and every pending entry with its delivery time and count;
  an XADD with `*` replicates the id it got. XADD, XGROUP CREATE and
  CREATECONSUMER are refused at `--maxmemory`, as Redis refuses its denyoom
  commands. On a sharded cache XREAD's streams must belong to one shard, and a
  blocking read is served by the shard that owns them (its `--cluster` port).
  Against Redis 7.0.15 over four `redis-benchmark` clients: XADD 1.23× at
  depth 1 and 2.59× at depth 16, XRANGE and XREAD about 1.85× and 3.2–3.5×,
  XREADGROUP 1.87× and 3.87×, XACK level.
- **SDK:** `cache_store` holds streams (`stream_get`, `stream_find`,
  `stream_make`, `stream_admit`, `stream_change`) as `stream_log`, which is
  usable on its own from `socketley/runtime/cache/stream_log.h`.
- **`socketley daemon --fast-lo [own|all|trust]`** puts TCP pairs whose both
  ends are on loopback (127.0.0.1, 127.0.0.1 IPv4-mapped on a dual-stack
  socket, or ::1) on a kernel shortcut: a BPF sockops program enters both
  sockets in a sockhash when the connection is established, and an `sk_msg`
  program places every send straight into the peer's receive queue, skipping
  TCP/IP, the loopback device and its softirq. Off unless given; the mode
  defaults to `all`. Needs `CAP_BPF` and `CAP_NET_ADMIN` and cgroup v2; without
  them the daemon logs `fast-lo: unavailable, serving without it` and serves
  on the ordinary path. The programs are hand-assembled, loaded with a raw
  `bpf(2)` (a verifier `EAGAIN` from the daemon's own pending io_uring task
  work is retried, as libbpf does) and detached when the daemon exits.
  - **Modes.** `own`: only pairs whose both ends are the daemon's runtimes,
    such as a client runtime and a server runtime. `all`: also a local client
    of any process connecting to a runtime's port, and every connection a
    runtime makes to any local listener (a tcp proxy with `--backend
    127.0.0.1:8080` in front of a local application, a client runtime, a Lua
    HTTP call). `trust`: `all` without the receiver rule below.
  - **The receiver rule (`own`, `all`).** A send is redirected only when the
    socket that will receive it is one of the daemon's workers' (a runtime that
    connected, or one that accepted on a runtime's listener); a send into a
    foreign socket goes by ordinary TCP, each direction of a pair decided by
    its own receiver. A redirected byte sits in the receiver's ingress queue,
    which only `recvmsg` drains: a foreign process reading with `splice(2)`,
    `sendfile(2)`, `TCP_ZEROCOPY_RECEIVE`, Go's `io.Copy` between two TCP
    connections or HAProxy with splicing never sees it (measured: a Python
    backend splicing behind a proxy echoed 0 of 500 bytes) and cannot be told
    apart from outside. The rule keeps such readers whole; the price is that a
    foreign client of a cache, or a proxy's foreign backend, gains nothing on
    the reply. `trust` is for an operator who knows every local client reads
    with `recv`/`read`/`recvmsg`: it redirects into foreign receivers too and
    a reader that splices loses its bytes. `daemon stats` and
    `socketley_fast_lo_info{mode}` say which is running. Our own proxy already
    keeps splice off any pair with a loopback leg. Measured with
    `redis-benchmark` (50 connections, 4 threads) against a cache, six
    alternating passes, requests per second off / `all` / `trust`: GET -P1
    240-279K / 222-250K / 387-667K, SET -P1 222-286K / 197-273K / 462-632K,
    GET -P16 2.3-4.0M / 2.7-3.4M / 5.3-6.9M; a bulk reader of 64 KiB values
    1377-1488 / 1276-1322 / 2464-3040 MB/s (one GET -P1 pass of the first run,
    169K off, was taken beside another job and is left out). A client runtime
    against a cache, both ends ours, round trips per second off / `all`: one
    in flight 83-85K / 110-116K, eight 577-700K / 686-771K; a tcp proxy to a
    local C echo backend, 64 B one connection, 44-48K off / 41-45K `all` /
    86-88K `trust` (the last measured on the build before the receiver rule,
    which redirected exactly as `trust` does).
  - **Bounded.** The redirected backlog is capped by `--fast-lo-limit
    <per-pair-MiB>,<global-MiB>` (default 4,64): the `sk_msg` program counts
    each pair's sends in a BPF map and, each time the count passes a mark, asks
    a reconciler thread through a BPF ring buffer for the peer's true queue,
    which it reads with one exact `sock_diag` lookup (`INET_DIAG_SKMEMINFO`,
    which counts the ingress backlog on this kernel) and hands back in tens of
    microseconds. A reader that keeps up is snapped back, so a pair moving 3
    GB/s stays on the shortcut; a pair whose peer really holds the per-pair
    bound, or whose count reaches twice it unanswered, is tainted to TCP, which
    then gives the ordinary `EAGAIN` backpressure, and a flag taints new sends
    once the sum across pairs reaches the global budget. A sweep once a second
    recomputes the sum and re-asks any check whose answer was lost. Without a
    bound a receiver that read nothing took 731 MiB before the kernel's global
    TCP memory ran out; with the default it stays near 4 MiB per pair. The
    taint is permanent, which keeps bytes in order: `tcp_bpf_recvmsg` drains
    the redirect queue before the TCP receive queue. Two edges stay coarse: a
    pair moving gigabytes a second whose answer is held up for more than about a
    millisecond reaches the hard ceiling and is tainted (costs speed, not
    bytes), and many pairs stalling in the same instant can each hold their
    per-pair bound before the global flag is raised.
  - **Fenced.** Under `all` and `trust` the sockops program is attached at the
    root cgroup, where it fires for containers too, so it bakes in the
    daemon's netns cookie (`SO_NETNS_COOKIE`; without it the shortcut refuses
    to attach) and takes only sockets of that namespace, and every insert at
    entry is `BPF_NOEXIST`, so a container's identical 127.0.0.1 tuple can
    neither overwrite a daemon socket's entry nor be redirected into. A
    connect of ours that never establishes deletes its mark on close.
  - **Seen.** Shortcut bytes skip netfilter, conntrack and the loopback
    device, so nftables on `lo` and `tcpdump -i lo` do not see them.
    `socketley daemon stats` prints `key:value` lines and the metrics endpoint
    carries `socketley_fast_lo_*`: the mode (`off`, `own`, `all`, `trust` or
    `unavailable` with the reason), sockets on the shortcut and pinned to TCP,
    sockets entered, taints by reason (`bound`, `unanswered`, `budget`,
    `peer_off`), and bytes held against the budget, counted in a per-CPU BPF
    array with one atomic add per entered socket and per taint, never per send.

- **`socketley daemon --raft-listen <ip:port>` runs a Raft node on the daemon.**
  Off unless asked for; nothing else about the daemon changes, and the cluster
  directory keeps working as before. It forms the cluster and keeps it: leader
  election with pre-vote and check-quorum, a replicated log on disk,
  membership, and graceful handover. Cluster runtimes and cluster caches
  (below) are what goes through its log.
- `--raft-init` founds a cluster; `--raft-join <ip:port>` joins one, first as a
  learner and then promoted to voter once caught up. Both apply to the first
  start only; afterwards the node comes back from its own state.
- Mutual TLS between members is required (`--raft-cert`, `--raft-key`,
  `--raft-ca`, `--raft-name`); a certificate that does not name the member it
  speaks for is refused. `--raft-insecure` runs it in cleartext on purpose.
- The log is a CRC32C-checked WAL under the state directory, 0600, every write
  fsynced through io_uring before anything that depends on it is sent; a torn
  tail is cut back on restart. A SIGTERM'd leader hands leadership over first.
- `socketley cluster raft-status` shows role, term, leader, commit/applied,
  voters, learners and whether a quorum is reachable, and exits 2 without one.
- **The whole cross-runtime Lua API works in a worker.** Thirteen calls were
  refused there; the count is zero. `socketley.send/.list/.get` and
  `socketley.cluster.*` are answered from a replica map the daemon pushes;
  `.create/.start/.stop/.remove` are asked of the daemon over a socket of the
  worker's own and wait for the answer, so `if socketley.create(...) then`
  branches on what happened; and `socketley.pipe` across two runtimes and
  `self.route()` reach a runtime in another process. Despite the name neither
  hands a descriptor over — the origin keeps the socket and relays.
### Fixed

- **The bash builtin keeps to its own connection.** A script that opened a file
  on a low descriptor with `exec` had it closed and its output sent to the
  daemon as a command, subshells read each other's answers, a signal while a
  send waited (bash's SIGCHLD) read as an unreachable daemon, and a daemon
  that was not running was not started as the program starts one.
- **A handler that waits keeps its connection after `reload-lua`.** The new
  script's awaits let go of nothing they held, so a connection a handler had
  waited for stayed open until the runtime stopped; a handler's second await
  held nothing at all; a tool call of an mcp runtime that was waiting when the
  script was reloaded was never answered; and a reload of a script that did
  not compile emptied the runtime's tools.
- **`view:lines()`'s state cannot be written past the view.** An index set in
  the table the walk keeps read before the buffer.

- **JMAP's preview ended in a space** where the message's text ended in
  white space.
- **JMAP had no conversations.** Every Email was a Thread of its own and
  collapseThreads was ignored. A message's conversation is now the hash of the
  Message-ID its References begin with (else In-Reply-To, else its own), taken
  at delivery and APPEND, kept in the IMAP index on every shard, and read for
  older messages the first time a client asks; Thread/get gives every Email of
  one across mailboxes, oldest first, and Email/query collapses by it.
- **JMAP's Email/set lost what a webmail writes into a draft.** A Bcc was not
  kept, so sending the draft without an envelope never reached it; a draft
  with no recipient yet, or with a Message-ID of its own, was refused; the
  recipients' names were dropped; and a move written as RFC 8621's example
  writes it, the old mailbox's null before the new one's true, was refused,
  its keywords changed all the same. A quoted display name read from a message
  kept its backslashes, which a reply then doubled.

- **`import name '{"key": value}'` was "invalid JSON", or applied nothing.** A
  document without `name` was refused, and one without `type` had every field of
  the runtime's own type left unread, so `{"name":"px","circuit_timeout":18}`
  reported success and changed nothing. A document that leaves them out is now
  about the runtime the command names, with its type.

- **Storage behind a proxy counted every client as the proxy.** Failed sign-ins,
  `aws:SourceIp` and the access log read the socket's peer, so behind Apache or
  the entrance one guesser locked everybody out of the web interface and an IP
  condition could not tell clients apart. A connection from a proxy
  `--tls-offloaded` names now takes the client from the last address that proxy
  put in `X-Forwarded-For`, per request.

- **TLS listeners offered CBC and SHA-1 suites over TLS 1.2 and resumed from
  tickets.** A listener now offers Mozilla's intermediate list (ECDHE with AEAD
  only) and resumes from its session cache, so a ticket key that lives as long
  as the process cannot open the sessions it sealed.

- **`stop` then `start` of a server, cache or storage runtime could leave it with
  no node beside its port.** The stopped worker's destructor unlinked the node
  path when the process exited, tens of milliseconds after the stop, which could
  be after the next worker had bound it.

- **An idle `mqtt` runtime with `--persistent` wrote its snapshot every ten
  seconds.** Each `$SYS/broker/` figure it publishes counted as a change, so the
  snapshot was rewritten and synced for an uptime, and a start read the last
  process's figures back. They are now neither a change nor in the snapshot,
  and `stats` says with `snapshot_unsaved` whether a change is not in one yet.

### Changed

- **Cache: `allkeys-random` at its limit takes a victim by sampling the table**,
  as Redis does, instead of walking the LRU list to a random index. A write
  over the limit cost half the keyspace in pointer chasing: 200-byte SETs into
  a 16 MiB cache went from 4,375 to 566,000 a second and from 228 to 1.75 us of
  CPU each (three alternating passes). The policy is unchanged; the walk is
  kept for a table emptied far below its bucket count.

- **Cache: a client blocked with no timeout no longer wakes its worker.** The
  blocked-pop tick ran ten times a second while anyone was parked; it now runs
  only while a waiter has a deadline or reads a group whose stream can go. One
  `BLPOP key 0` parked: 139 wakeups in ten seconds before, 0 after.

- **Shard crossings are framed once and read without copies.** A request or an
  answer between two shards was built three times on the way out, its frames
  were erased one at a time from the front of the read buffer, and each was
  decoded into owned strings; the send queue was copied into the wire buffer
  every batch and is swapped now. GETs on a four-shard cache: 2.3% less CPU
  each (median of eight paired passes).

- **Storage: a file body over HTTPS/1.1 reaches the record layer without two
  copies of every 256 KiB piece.** 4 MiB GETs over TLS: 14% less CPU each and
  16% more a second (median of five paired passes). A sealed or compressed
  window is no longer zeroed before it is read into, and a sharded listing
  merges the shards' sorted pages instead of sorting all of them.

- **HTTP/2: HPACK Huffman strings decode eight bits a step instead of one,**
  1.8-5x faster per byte, checked against the bit-at-a-time definition on
  random input.

- Smaller ones: EVAL writes its reply where it is sent and finds a script at
  the front of its cache without hashing it (3% less CPU); the journal's
  CRC-32 folds eight bytes a step; LREM walks a packed list once; a pattern
  message is built once per pattern rather than once per subscriber; a
  websocket broadcast frame is built inside the segment it is sent from; a
  `socketley.pipe` line, `-b` output and `-w` lines allocate nothing per
  message; the proxy asks a unix peer's address once per connection; TLS
  flushes in the server, cache and client reserve their records as the proxy
  does; an outbound storage peer resumes its TLS session; the dashboard reads
  proportional memory once per sample, not once per poll; a DNS runtime's
  512 KiB of datagram buffers are no longer zeroed, so an idle one keeps them
  off its resident set.

- **Storage: a copy of a multipart object is a single-part object**, as S3
  makes it: its ETag is the MD5 of its bytes without `-N`, taken during the copy,
  and `partNumber=1` reads all of it. Copies used to keep the source's multipart
  ETag.

- **Unix stream sockets get a 1 MiB send buffer** (512 KiB asked, doubled by
  the kernel, capped at `net.core.wmem_max`): every socket accepted off
  `--listen unix:` or a companion node by a server, cache or proxy, a proxy's
  connection to a `--backend unix:` or a local runtime's node, and a client's
  `-t unix:`. The sender's buffer is all the flow control a unix stream has,
  and an accepted one inherits nothing from its listener, so these ran at the
  208 KB default. One connection of pipelined 64 KB GETs, both builds up at
  once and alternating: a Python reader taking 4 MiB a read 2.21–2.33 →
  2.88–3.09 GB/s (1.32×, per-pass 1.27–1.38, n=11) with the cache worker at
  0.57 → 0.44 cores, 41% less CPU per byte; a TCP proxy in front of a cache
  reached over its node 3.21–3.82 → 3.53–4.26 GB/s (1.10×, 1.00–1.27, n=11);
  a proxy on `--listen unix:` 1.10× (0.86–1.38). A C reader and a Python
  reader taking 64 KB a read were at ~10 GB/s with the worker's core as the
  ceiling, and stay there (1.02×, 1.05×). `redis-benchmark -c 50 --threads 4`
  GET and SET at `-P 1` and `-P 16`: 0.96–1.00× per-pass medians, inside one
  tick of its ~0.125 s completion check. 512 KiB is the knee: 256 KiB gave less than
  half the gain and 1–4 MiB none more. Memory: 1000 idle connections
  hold 0 bytes of send buffer either way and the worker's RSS is unchanged; a
  connection whose reader stopped holds 1.07 MB in the kernel instead of
  223 KB. The server's per-accept 128 KB `SO_RCVBUF` on unix clients is gone:
  a unix stream receiver's buffer does not limit anything (4 KB and 4 MB read
  the same).
- XACK finds a pending entry through a hash index instead of walking an
  ordered tree of every pending entry: 50% more XACKs on a group with
  200,000 pending (level with Redis before, 1.48× after), at about 20 bytes
  more per pending entry.
- **A cache serves only this machine unless told otherwise.** A TCP peer whose
  address is not loopback is answered `-DENIED` and closed. A cache has no
  password and answers every client with everything it holds, so reaching one
  from the network is now something to say: create it with `--public`, or give
  its listener mutual TLS (`--tls --ca`). A follower on another host needs its
  leader to be public. Unix-socket peers are unaffected.
- A relative path in a flag the daemon opens (`--lua`, `--log`, `-w`,
  `--persistent`, `--http`, the TLS files, `--listen unix:`) is resolved against
  the directory the command was typed in, not the daemon's.
- A proxied HTTP request carries `X-Forwarded-For`, `-Proto` and `-Host`.
- The daemon ignores SIGHUP; rotate `--log` and `-w` files with `copytruncate`.
- The packaged unit reads home directories (`ProtectHome=read-only`), so a
  script or certificate kept there can be used.
- **SDK:** `cache_store::hget()` and `lindex()` return
  `std::optional<std::string_view>` instead of `const std::string*`, and the
  list `list_ptr()` returns is read through `at()` and iterators of views. A
  small hash and a small list are packed and hold no `std::string` to point at.
- A cache is faster once its keyspace outgrows the CPU caches: the keyspace is
  an open-addressed table, the RESP loop fetches the keys of the next eight
  pipelined commands ahead of running them, and MGET/MSET fetch theirs in
  batches. Pipelined GET over 100,000 random keys went from 4.7 M to 8.8 M/s,
  over a million from 2.9 M to 7.4 M; MGET and MSET of ten keys gained 72–78%.
- Small hashes, sorted sets and lists take less memory: a five-field hash 631 →
  248 bytes, a five-member sorted set 1,575 → 248, a five-element list 808 →
  231. RPUSH is a third faster and LRANGE 9–12%; LINDEX and LSET on lists of
  tens of elements are up to 14% slower, since a packed list is walked.
- A cache key costs 17 bytes less in every type, and a small set 81 bytes
  less: the keyspace and field tables hold one word per slot instead of two.
  Writes into one large hash are 6% faster.
- A cache key's entry holds its key as a 4-byte length instead of a 16-byte
  view, 16 bytes less a string, hash or list key: a string key is 85 bytes
  against Redis's 104, a five-field hash 165 against 168.
- A small sorted set stores a whole-number score in 1, 2 or 4 bytes instead of
  8, as Redis's listpack does, and no longer carries the index pointer only a
  large one uses: 133 bytes a five-member set against Redis's 136.
- ZREVRANGE on a small sorted set is 67% faster and ZINCRBY 58% faster.
- A large sorted set keeps each member's name once, inside its skiplist node,
  and finds a member through an index of the nodes themselves: 90 bytes a
  member of a million-member set instead of 186 (Redis 125), ZADD into it 21%
  faster and ZRANK 12% faster.
- ZINCRBY or ZADD that leaves a member between the same neighbours changes
  its score in place instead of taking it out and putting it back: 5% more
  ZINCRBYs by 0.001 on a million-member set, at 6% less CPU each.
- ZADD is about twice as fast (0.53× Redis → 0.99×), SADD into a large set 54%
  faster, and HGET/ZSCORE over many small keys 30–50% faster.
- The proxy sends a relayed message directly when nothing is queued ahead of
  it, instead of through a submission and a completion: one connection's small
  round trips went from level with nginx's stream proxy (0.96-0.99x) to
  1.03-1.08x, at 11% less CPU per round trip.
- A server's and a cache's answer to a single client goes out by a direct
  send instead of a submission and a completion: 2.5-3% more round trips and
  6-7% less CPU each. With several clients the answers still share one ring
  entry per turn, which a send per answer measured slower.
- A server's message to its upstream goes out by a direct send when nothing
  is queued ahead of it, as its answers to a single client already did, and
  `self.upstream_send` no longer builds a string and a shared pointer per
  message: 2.2% more upstream round trips, the distance to a C relay 2.39 →
  1.82 µs.
- A line a server script sends to one client with `self.send` goes out
  straight from the script's string when nothing is queued ahead of it,
  instead of being copied into a new string first: 2.7% more 16 KB round
  trips through a Lua echo, the distance to a C echo 2.04 → 1.65 µs.
- A message a server script sends to one WebSocket client with `self.send` is
  framed without being copied twice: when nothing is queued ahead of it the
  frame goes out from a header on the stack and the script's string, and
  otherwise it is built once from the message. 1.5–3.3% more WebSocket round
  trips through a Lua echo; the distance to a C echo 1.44 → 1.16 µs at 64
  bytes and 1.80 → 1.48 µs at 1 KB.
- A client hands its script each line straight from the buffer it was read
  into, and copies only a line still unfinished at the end of a read: the
  distance to a C client at 16 KB lines 1.49 → 1.28 µs; unchanged at 64 bytes
  and 1 KB.
- Server, proxy, cache and client count their messages, connections and bytes
  with plain adds instead of locked ones, since only their own loop writes
  them. No difference this machine resolves.
- A read re-armed on a socket the last read left empty waits for data instead
  of first trying a receive that can only come back empty: the proxy's HTTP
  and early TCP reads, its read on a backend taken from the pool, a server's
  upstream read, and a client's single-shot read. No difference this machine
  resolves yet.
- A server's HTTP path allocates less per request: the header list is kept
  between requests on a keep-alive connection, a GET's `Cookie`, `Origin`,
  `Sec-WebSocket-Protocol` and `Authorization` are copied only for a WebSocket
  upgrade, a static path without a percent escape is looked up without being
  copied, a response with nothing queued ahead of it goes straight to the
  socket, and `on_http_request` gets its tables built at their final size and
  its `body` copied once. Together: the distance to a C server on one
  keep-alive connection 1.48 → 1.36 µs.
- `EVAL` is 46% faster, and a script calling `redis.call` about twice as fast:
  `redis.call` works on the Lua stack and hands its arguments to the cache
  without encoding them as RESP. An error a script catches from `redis.call`
  is the cache's own text, without a `lua: error:` prefix.
- A proxied HTTP request is rewritten into a buffer its connection keeps, so
  a keep-alive connection no longer allocates and frees one per request.
- An HTTP proxy with one backend keeps a keep-alive client's backend
  connection for that client's next request, from its second answer on,
  instead of returning it to the pool and probing it on the way back out, as
  HAProxy's `http-reuse safe` does. A backend closing such an idle connection
  costs the client nothing and is not counted against the backend's circuit
  breaker, and an idempotent request that meets that close on its way out is
  sent again on a fresh connection instead of answered 502. A held connection
  idle past the pool's 60 s is not reused; `stats` shows the held connections
  as `parked_connections`, and they go to the pool when the client leaves.
  Against HAProxy on one keep-alive connection 1.30× → 1.32× the rate and
  1.51× → 1.62× per core; at 32 connections 1.32× → 1.47×.
- **A script runs when its runtime starts, not when it is created.** `create`
  compiles the file — one that does not parse is still refused by the command
  that asked — and the worker runs it. Without `-s` there is no worker yet, so
  the top level has not run, `socketley.subscribe` has not registered, and a
  global like `tick_ms` has not been checked; all of that happens at `start`,
  and a refusal there is reported by that command. Previously a runtime kept in
  the daemon loaded and ran its script during `create`.

### Fixed

- Two CalDAV or CardDAV clients editing one entry under the same `If-Match`
  could both be taken, the second overwriting the first; the condition is now
  asked of the storage under the entry's own lane, so one is taken and the
  other answered 412. A DELETE under `If-Match` is the same.
- A Lua handler that waited twice on `self.cache` could take the late answer
  to its first, given-up wait as the answer to its second.
- A follower that missed an election took the new leader's answer to its
  read index as coming from nobody, and the read never completed.
- A stop in the moment a delivery outbox was being started again empty could
  lose the records queued in that moment.
- SINTERSTORE, SUNIONSTORE and SDIFFSTORE are refused with `-OOM` when their
  result has no room under `--maxmemory`, and leave the destination as it
  was; they stored it past the limit.
- LPUSH, RPUSH, SADD, ZADD, ZINCRBY and LSET past `--maxmemory` answer `-OOM`
  instead of `WRONGTYPE` (LSET: `index out of range`), and LMOVE instead of
  nil, so a client no longer treats a full store as a key of another type.
  LSET on a key of another type answers `WRONGTYPE`, as Redis does, not
  `no such key`.
- COPY past `--maxmemory` answers `-OOM`, as Redis does, instead of `0`, which
  a client reads as "the destination exists"; the text protocol answers
  `error: out of memory`.
- Under a memory limit with an eviction policy, `LMOVE` and `RPOPLPUSH` could
  evict their own source list to make room in the destination, answering nil
  with the element in neither list; `SMOVE` could likewise evict the rest of
  its source set. The source is now never an eviction candidate for its own
  move: another key is evicted, or the move is refused with nothing lost.
- A server now fails a WebSocket connection whose text message is not valid
  UTF-8, with close code 1007, as RFC 6455 8.1 requires. Such a message used
  to be handed to `on_message` and `on_client_message` as it was, and with no
  script relayed as a binary frame. A message split into fragments is judged
  whole, so a character split across two fragments is accepted. Binary
  messages are not checked.
- A binary WebSocket message whose bytes happened to be valid UTF-8 was
  relayed by a server without a script as a text frame, so a browser got a
  string where it expected a Blob or ArrayBuffer. A relayed message now keeps
  the opcode it arrived with, including after reassembly from fragments and
  when it was held for a client still finishing its upgrade. What a script
  sends is framed as before: text if it is valid UTF-8, binary otherwise.
- A backend that answers `HTTP/1.0` without `Connection: keep-alive` closes its
  connection behind the answer, and the proxy no longer keeps that connection
  for the client's next request: the request goes out on a new one instead of
  into the one closing, where it was sent twice or answered 502. The client's
  own connection stays open.
- An HTTP client that closes its side while its answer is still coming -- one
  that ends only when the backend closes, or one short of its Content-Length --
  is no longer held open for as long as the backend stays silent: from then on
  the backend may go `--backend-timeout` without sending before both
  connections are closed. A half-closed client still receives an answer that
  keeps coming.
- A backend that answers a HEAD with a body, or otherwise sends bytes after
  an answer, no longer has them glued to the next answer on the same backend
  connection: the proxy sends that request again on a fresh connection, or
  answers 502, instead of relaying bytes that do not start a response. The
  client connection is also no longer left open behind that answer after
  the client closes it.
- A WebSocket upgrade on a keep-alive connection that had already served a
  plain GET could hand `on_websocket` and `self.ws_headers` that GET's
  `Cookie`, `Origin`, `Sec-WebSocket-Protocol` or `Authorization` when the
  upgrade itself did not carry the field.
- A script that stopped its own runtime from inside a callback
  (`socketley.stop(self.name)` in `on_message`) read and popped an empty frame
  stack once the callback returned.
- A TCP proxy whose backend shut its sending side first no longer drops the
  rest of what the client is still sending: the backend's FIN reaches the
  client after the last byte of its answer, and the pair closes once both sides
  have finished, as HAProxy does.
- The proxy finds the end of a chunked response, so the next keep-alive request
  is served at once instead of after the 10 s header deadline, and the end of a
  chunked request body, so a request pipelined behind one is checked like any
  other instead of reaching the backend raw.
- A follower can join a leader holding more than 8 MiB.
- A dump restores a TTL as the deadline it was, not as the time that was left.
- A write accepted after a torn journal tail survives the next crash.
- `EVAL` refuses precompiled bytecode.
- A script can no longer end the cache's worker: a returned table whose
  `__index` raised did, and so did `EVAL` from inside `EVAL`. A script is
  refused, as Redis refuses it, the commands that would outlive it on the
  caller's connection (`MULTI`, `WATCH`, `SUBSCRIBE`, `EVAL`, `SCRIPT`, `RESET`,
  …), and a blocking pop in a script answers at once.
- Twelve cache answers Redis clients depend on, among them a bare
  `UNSUBSCRIBE`, the subscription count, `HSET`'s count, `READONLY`, and
  `FLUSHALL` and `MULTI` on a sharded cache.
- A stopping persistent cache is given time to finish its dump.
- A request the server or the proxy refuses while it is still arriving (413,
  431, 400, 502–504) reaches the client instead of being reset away by the
  unread rest: the connection reads it away behind its FIN, for up to ten
  seconds or 64 MiB.
- A server answers a request head past 16 KiB with `431`, as documented,
  instead of closing without a word.
- A worker whose control socket backs up says so once per stall, not once per
  refused frame.
- A cache's memory limit holds against a hash field or list element set long
  and then short: the long value's buffer stayed behind, charged as the short
  one, so 64 fields set to 100 KB and back to one byte held 6.4 MB the cache
  counted as 5 KB, as many times over as a client liked.
- A cache's memory limit counts what a collection holds besides its elements:
  a list's segment blocks and map, a hash's table and slots, a sorted set's
  skiplist head and index, a set's slots, and the room a small one's buffer
  keeps after it shrinks. Lists of one 100-byte element filled a 1 MB limit
  with 2.6 MB, and a hash, set or sorted set grown to 100,000 members and
  emptied to one held 2 MB counted as nothing. A large hash, set or sorted set
  now reads about 9 bytes a member more, a list key 24 and a set key 48.
- The name of a sorted set created by `ZADD` and of a list created by `LMOVE`
  is counted; it was given back when the collection emptied, so each such
  round trip wore the count down by the length of the name.
- `COPY`, `RENAME`, the `STORE` forms of set algebra, `SMOVE` and an `LTRIM`
  to nothing keep a cache's memory count: a copy or a stored set was never
  counted and was taken off when deleted, a rename kept the old name's size,
  `SMOVE` never gave back what it moved, and `LTRIM` gave back every element
  twice. Each wore the count toward zero, and the limit with it, and deleting
  a copied list or set left the count at 16 EiB. `COPY` past the limit copies
  nothing and answers 0, counting what `REPLACE` frees, a renamed key can be
  evicted again, and `SMOVE` onto its own set leaves the member where it is.
- A worker that will not accept its configuration now sends the reason up, so
  `create` says `'path' must start with '/'` rather than "the reason is in the
  daemon log".
- `on_cluster_join`, `on_cluster_leave` and `on_group_change` reach a worker.
  They previously fired only for a runtime inside the daemon, which since the
  split meant nowhere.
- A map change made from a script is visible to that script immediately:
  `socketley.stop("x")` followed by `socketley.get("x")` reports `stopped`,
  where the worker's replica used to answer `running` until the next push.
- When a runtime holding routed connections goes away — stopped, removed,
  crashed or killed — every runtime on the other end is told to let go, and its
  `on_disconnect` runs. The daemon does the telling, because a killed worker
  runs no teardown of its own.

### Removed

- **Every runtime now runs in its own supervised worker process.** One runtime
  can no longer take the daemon down with it. There is no opt-out and no flag:
  `--daemon-process`, and the older `--out-of-process` / `--in-daemon` pair it
  replaced, are all gone. A command line carrying one is refused as an unknown
  flag; a configuration file with `daemon_process` in it is refused naming the
  line.

## [1.1.0] - 2026-08-27

Six months of work, across 581 commits. The headline is that a
runtime is no longer confined to the daemon's process or to one core.

### Added

#### Multi-process runtimes and sharding

- **Every runtime now runs in its own supervised worker process by default.**
  One runtime can no longer take the daemon down with it. `--daemon-process`
  opts back in to sharing the daemon's process; it replaces the older
  `--out-of-process` and `--in-daemon` pair, which were one bit under two
  spellings.
- **`--shards N`** runs a single runtime across N worker processes behind one
  port via `SO_REUSEPORT`, on servers, proxies and caches.
- A **sharded cache keeps one keyspace.** `mget`, `dbsize`, `publish` and
  `SET`/`GET` answer for the whole runtime rather than for whichever process
  the client happened to reach. Dumps record their shard count and refuse to
  load under a different one, because that loses keys in silence.
- A **sharded server's Lua** sees the runtime, not its own process:
  `self.clients()`, `self.send` and the connection counts span all shards.
- A **cross-process request channel**, so a runtime in one process can ask a
  runtime in another — and a runtime that cannot see its target now says so
  instead of answering as though the target did not exist.
- **`socketley.cluster.*` and the runtime map work inside a worker.** Twelve
  Lua calls that used to be refused for being in a worker now answer.

#### TLS on every role

- **Server**, **cache** and **proxy** listeners terminate TLS, including mutual
  TLS via `--ca`.
- **Client** runtimes dial over TLS, pinning the host from `-t` and verifying
  the chain against the system store.
- A **proxy dials its backends over TLS on the other leg**, and reuses the
  backend handshake instead of performing one per request.
- The **health probe handshakes**, so a TLS backend can be checked by asking it
  something rather than by opening a socket at it.
- A cache **refuses to replicate out of a TLS listener in cleartext**.
- The **SDK can present a client certificate**.
- `--tls` with `--udp` is refused: that would be DTLS, which is not implemented.

#### Clustering, transport and routing

- **`--cluster`**, off by default — client routing is a decision rather than a
  consequence of `--shards`.
- **`--listen unix:/path`** on a listener and **`--backend unix:/path`** for a
  proxy's backends.
- **`--cpus max | 0-3 | 0,1,2,3`** says where the I/O may run, and **SQPOLL is
  now a choice** rather than always on.
- A **WebSocket client can talk through a socketley proxy** instead of hanging
  after the handshake.
- A filter can **remove** a header, not only add or overwrite one.
- An endpoint can declare **which methods it takes**, so the gateway can refuse
  the rest.
- A connection can be **moved to another process, or relayed to one**.
- `socketley daemon` reads the command line it is given.

#### Lua

- **A callback that never returns no longer takes the daemon with it** — there
  is a deadline.
- `socketley.unsubscribe`, so a subscription can be ended.
- A runtime in a worker declares its routes and the daemon publishes them.

#### Operations

- `socketley stats` reports a worker's figures with an age, rather than as
  though it had just read them.
- A runtime that **failed to start is visible to `ps`** — which is the command
  an operator types when a runtime did not start.
- `create` no longer stalls every other runtime for the duration of its
  `fsync`.

### Security

- **The IPC socket is `0660 socketley:socketley`.** It was `0666`, so any local
  user could drive the daemon and run code as its owner. Membership of the
  `socketley` group is now the administrative boundary; upgrading tightens it,
  and the package says so on install.
- **A cache's `--persistent` dump is no longer readable by every user on the
  machine.** The state directory is `0750` and the records inside it `0600`;
  they contain `--master-pw` in plaintext and the paths of TLS private keys.
- **A `.deb` now ships `/usr/share/doc/socketley/copyright`.** It previously
  shipped none, which was both a Debian policy break and a distribution of
  statically linked MIT code with no notice attached.

### Fixed

264 fixes. The ones a user would notice:

- A **runtime whose worker refused its configuration was recorded as running**
  and restored on the next daemon start, where it stole unix socket paths and
  answered 404 forever.
- **HTTP request framing** was stated nine times across two runtimes, and seven
  of its eight rules existed in only one of them — the server executed smuggled
  requests the proxy refused. It is now one decision in
  `shared/http/http_framing.h`.
- A **connection left waiting on a read only its dead peer could finish** — the
  same defect in the cache and, months later, in the server. Now decided once
  in `shared/net/conn_reachability.h`.
- **HTTP took one request per read** and left the rest for a read that was
  never coming.
- `reload-lua` on a script that would not compile left the runtime **with no
  script at all**; on a script with a timer it freed the context and left the
  timer pointing at it.
- A **stopped runtime went on running its script's timers**.
- Cancelling a Lua timer **muted it without withdrawing it**.
- `start` reported success for a worker that had not started, and `reload`
  never reached one.
- A full submission queue was read as a permanent failure and **the message was
  thrown away**.
- A RESP client in the relay set **read relay bytes as its reply**.
- One client that stopped reading **held a stopped runtime forever**.
- A **configuration file could not ask for a runtime in the daemon**.

### Changed

- The `--out-of-process` / `--in-daemon` flag pair is replaced by
  `--daemon-process`. Neither old spelling is kept as a synonym.

---

Earlier releases are recorded in the
[GitHub releases](https://github.com/HiImSmiley/Socketley/releases).
