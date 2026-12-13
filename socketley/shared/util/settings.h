#pragma once
// Every SOCKETLEY_* variable this program reads, in one table: what it is, what it may hold, what it is for, and
// whether the daemon's configuration file may set it. Nothing reads one but through this table, and a name that is
// not in it does not compile.
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "logging.h"
#include "number_parse.h"

namespace socketley::settings
{

enum class kind : uint8_t
{
    number,
    // Unset or empty is its default; "0" turns it off, anything else on.
    flag,
    text,
};

enum class audience : uint8_t
{
    // A knob an operator may turn, in the environment or in the daemon's `settings` table.
    tuning,
    // A test's hook or shortcut, for the suite and nobody else.
    test,
    // Read by one command from the environment it is run in, never the daemon's file.
    command,
    // Which daemon and which file, so it can only come from the environment.
    bootstrap,
    // Set by the daemon for the processes it starts, and read there.
    internal,
};

struct setting
{
    std::string_view name;
    kind k;
    audience who;
    int64_t lo;
    int64_t hi;
    // What applies when it is unset, as said to whoever asks.
    std::string_view fallback;
    std::string_view meaning;
};

inline constexpr int64_t no_max = std::numeric_limits<int64_t>::max();

inline constexpr setting table[] = {
    // ─── which daemon ───
    {"SOCKETLEY_SOCKET", kind::text, audience::bootstrap, 0, 0, "/run/socketley/socketley.sock or /tmp/socketley.sock",
     "the daemon's socket, and with it its state directory"},
    {"SOCKETLEY_CONFIG", kind::text, audience::bootstrap, 0, 0, "the installed config path",
     "the daemon's configuration file"},

    // ─── the loop ───
    {"SOCKETLEY_CPUS", kind::text, audience::tuning, 0, 0, "max", "the CPUs the daemon's I/O thread may run on"},
    {"SOCKETLEY_NAPI_BUSY_POLL_US", kind::number, audience::tuning, 1, std::numeric_limits<uint32_t>::max(), "off",
     "io_uring NAPI busy polling, in microseconds"},
    {"SOCKETLEY_RECV_MULTISHOT", kind::text, audience::tuning, 0, 0, "adaptive",
     "0 turns multishot receives off, 1 arms them on every connection"},
    {"SOCKETLEY_RECV_BUNDLE", kind::flag, audience::tuning, 0, 0, "on where the kernel has it",
     "bundled receives into the provided-buffer ring"},
    {"SOCKETLEY_HUGEPAGE", kind::flag, audience::tuning, 0, 0, "on for a cache",
     "transparent huge pages for a cache worker's heap"},
    {"SOCKETLEY_TLS_FAILURE_REPORT_SECS", kind::number, audience::tuning, 1, 3600, "60",
     "how often a TLS runtime reports the handshakes that failed"},

    // ─── cache ───
    {"SOCKETLEY_CACHE_BUF_SIZE", kind::number, audience::tuning, 1024, std::numeric_limits<uint32_t>::max(), "65536",
     "bytes of each buffer in a cache's receive ring"},
    {"SOCKETLEY_CACHE_BUF_COUNT", kind::number, audience::tuning, 1, std::numeric_limits<uint32_t>::max(), "64",
     "buffers in a cache's receive ring"},
    {"SOCKETLEY_CACHE_TTL_SWEEP_MS", kind::number, audience::tuning, 1, 86400000, "500",
     "milliseconds between sweeps for expired cache keys"},
    {"SOCKETLEY_CACHE_DUMP_STALL_MS", kind::number, audience::tuning, 1, 86400000, "60000",
     "milliseconds a full dump to a follower may move nothing before another REPLICATE gives it up"},
    {"SOCKETLEY_CACHE_SNAPSHOT_MB", kind::number, audience::tuning, 1, 1048576, "64",
     "MiB a cache shard's journal reaches, or its last dump's size if larger, before the shard snapshots"},

    // ─── lua ───
    {"SOCKETLEY_LUA_TIMEOUT_MS", kind::number, audience::tuning, 0, 3600000, "10000",
     "how long one Lua callback may hold the loop; 0 is unbounded"},
    {"SOCKETLEY_DNS_CACHE_MS", kind::number, audience::tuning, 0, no_max, "60000",
     "how long socketley.http() reuses a name it resolved"},

    // ─── server and proxy ───
    {"SOCKETLEY_HTTP_REVALIDATE", kind::flag, audience::tuning, 0, 0, "on",
     "a server's revalidation of the files it caches"},
    {"SOCKETLEY_KERNEL_TLS", kind::flag, audience::tuning, 0, 0, "on",
     "a TLS connection's send key handed to the kernel for a large file or answer, which it then encrypts"},
    {"SOCKETLEY_PROXY_SPLICE", kind::flag, audience::tuning, 0, 0, "off",
     "splice for a tcp proxy's forwarding"},
    {"SOCKETLEY_PROXY_HTTP2", kind::flag, audience::tuning, 0, 0, "on", "HTTP/2 on a proxy's TLS listener"},
    {"SOCKETLEY_PROXY_HTTP3", kind::flag, audience::tuning, 0, 0, "on", "HTTP/3 on a proxy's TLS listener"},

    // ─── QUIC, every runtime's: HTTP/3, DNS over QUIC, a forwarder dialled ───
    {"SOCKETLEY_QUIC_CC", kind::text, audience::tuning, 0, 0, "bbr",
     "every QUIC endpoint's congestion controller: bbr, cubic or reno"},
    {"SOCKETLEY_QUIC_RETRY_AFTER", kind::number, audience::tuning, 0, no_max, "64",
     "QUIC handshakes under way past which a client must prove its address"},

    // ─── storage ───
    {"SOCKETLEY_STORAGE_HTTP2", kind::flag, audience::tuning, 0, 0, "on", "HTTP/2 on a storage runtime"},
    {"SOCKETLEY_STORAGE_HTTP3", kind::flag, audience::tuning, 0, 0, "on", "HTTP/3 on a storage runtime with TLS"},
    {"SOCKETLEY_STORAGE_HTTP3_ADVERTISE", kind::number, audience::tuning, 0, 65535, "the runtime's port",
     "the port Alt-Svc names for HTTP/3; 0 names none"},
    {"SOCKETLEY_STORAGE_HTTP3_CC", kind::text, audience::tuning, 0, 0, "bbr",
     "the older name of SOCKETLEY_QUIC_CC, read when that is not set"},
    {"SOCKETLEY_STORAGE_HTTP3_RETRY_AFTER", kind::number, audience::tuning, 0, no_max, "64",
     "the older name of SOCKETLEY_QUIC_RETRY_AFTER, read when that is not set"},
    {"SOCKETLEY_STORAGE_SPLICE_MIN", kind::number, audience::tuning, 0, no_max, "65536",
     "the size from which a GET is spliced from its file"},
    {"SOCKETLEY_STORAGE_HOT_BYTES", kind::number, audience::tuning, 0, no_max, "33554432",
     "bytes of small objects a storage shard keeps in memory"},
    {"SOCKETLEY_REQUEST_PARKED_MAX", kind::number, audience::test, 4, 4096, "4096",
     "requests a worker may have awaiting an answer from another before the next waits for room"},
    {"SOCKETLEY_STORAGE_HASH_THREADS", kind::number, audience::tuning, 0, 16, "3, fewer for many shards",
     "threads a storage worker hashes large uploads on"},
    {"SOCKETLEY_STORAGE_RECOVERY_THREADS", kind::number, audience::tuning, 1, 64, "the worker's CPUs, at most 16",
     "threads that read object headers after a stop that was not clean"},
    {"SOCKETLEY_STORAGE_RECOVERY_DEPTH", kind::number, audience::tuning, 0, 256, "32",
     "reads each of those threads keeps in flight"},
    {"SOCKETLEY_STORAGE_RECV_BUFS", kind::number, audience::tuning, 0, 4096, "64",
     "16 KiB buffers in a storage worker's receive ring, a power of two"},
    {"SOCKETLEY_STORAGE_NOTIFY_QUEUE", kind::number, audience::tuning, 1, no_max, "10000",
     "events a storage shard holds undelivered"},
    {"SOCKETLEY_STORAGE_CLUSTER_QUEUE", kind::number, audience::tuning, 1, no_max, "100000",
     "changes a storage shard queues for another node of its cluster"},
    {"SOCKETLEY_SHARE_NOTIFY_ALLOW", kind::text, audience::tuning, 0, 0, "Discord, Slack and ntfy.sh",
     "the URL prefixes a share link's webhook may begin with, comma-separated"},
    {"SOCKETLEY_REPO_PRIVATE_HOSTS", kind::flag, audience::tuning, 0, 0, "off",
     "a storage's users keep repositories fetched from this machine and private networks"},
    {"SOCKETLEY_MESH_EPHEMERAL_S", kind::number, audience::test, 1, 86400, "1800",
     "seconds an ephemeral mesh node may be unlinked before its coordination forgets it"},
    {"SOCKETLEY_RESOLVECTL", kind::text, audience::test, 0, 0, "resolvectl, where systemd-resolved runs",
     "the resolvectl a mesh node gives its interface's DNS server and domain to"},
    {"SOCKETLEY_MESH_TO", kind::text, audience::tuning, 0, 0, "none",
     "the coordination a mesh node or relay created with no --to dials"},
    {"SOCKETLEY_MESH_JOIN", kind::text, audience::tuning, 0, 0, "none",
     "the key a mesh node or relay created with no --join joins with"},
    {"SOCKETLEY_MESH_PROBE_TTL", kind::number, audience::tuning, 1, 64, "3",
     "how many hops a mesh node's birthday pings go: past its own NAT, short of the peer's"},
    {"SOCKETLEY_MESH_FLOW_S", kind::number, audience::test, 1, 3600, "60",
     "seconds of a mesh node's flows that one flow log line sums"},
    {"SOCKETLEY_MESH_DERP_PLAIN", kind::flag, audience::test, 0, 0, "off",
     "a Tailscale client's map names relays reached without TLS too, for a client told TS_DEBUG_USE_DERP_HTTP"},
    {"SOCKETLEY_MESH_UDP_KERNEL", kind::flag, audience::tuning, 0, 0, "on",
     "a mesh relay hands a UDP session whose nodes are bound over IPv4 to the kernel (nftables NAT) where it may"},
    {"SOCKETLEY_MESH_DERP_OPEN", kind::flag, audience::test, 0, 0, "off",
     "a mesh relay's DERP front takes a client of any key, for a probe or a measurement"},
    {"SOCKETLEY_FFMPEG", kind::text, audience::tuning, 0, 0, "the first ffmpeg on PATH",
     "the ffmpeg storage makes thumbnails and streams with"},
    {"SOCKETLEY_MEDIA_HWACCEL", kind::text, audience::tuning, 0, 0, "/dev/dri/renderD128",
     "where renditions are encoded: off, or a render node"},
    {"SOCKETLEY_MEDIA_CACHE_MB", kind::number, audience::tuning, 0, no_max, "10240",
     "MiB of made media past which the least asked for go"},
    {"SOCKETLEY_MEDIA_MEMORY_MB", kind::number, audience::tuning, 0, no_max, "half the machine's memory, 1024 at least",
     "MiB of memory one ffmpeg a storage starts may take, 0 for no bound; it is also the first the kernel ends when memory runs out"},

    // ─── cluster ───
    {"SOCKETLEY_RAFT_TICK_MS", kind::number, audience::tuning, 1, std::numeric_limits<uint32_t>::max(), "100",
     "the Raft tick of a daemon in a cluster"},
    {"SOCKETLEY_RAFT_COMPACT_EVERY", kind::number, audience::tuning, 1, no_max, "1000",
     "applied Raft entries between snapshots"},
    {"SOCKETLEY_RAFT_SCALE_UP_MS", kind::number, audience::tuning, 1, no_max, "30000",
     "how long every replica of a ranged cluster runtime runs at its limit before the leader adds one"},
    {"SOCKETLEY_RAFT_SCALE_DOWN_MS", kind::number, audience::tuning, 1, no_max, "300000",
     "how long none of them does before the leader takes one back"},
    {"SOCKETLEY_NO_SHARD_MESH", kind::flag, audience::tuning, 0, 0, "off",
     "shards relay through the daemon instead of to each other"},
    {"SOCKETLEY_CACHE_HANDOFF", kind::flag, audience::tuning, 0, 0, "on",
     "a sharded cache hands a connection to the shard that owns its keys"},
    {"SOCKETLEY_MESH_RING", kind::flag, audience::tuning, 0, 0, "on",
     "shards linked to each other send through rings in shared memory"},
    {"SOCKETLEY_NO_PEER_LINKS", kind::flag, audience::tuning, 0, 0, "off",
     "no direct links between the daemons of a cluster"},
    {"SOCKETLEY_NO_COMPANION", kind::flag, audience::tuning, 0, 0, "off",
     "no companion process beside a unix listener"},

    // ─── acme, run as a worker's child ───
    {"SOCKETLEY_ACME_DIRECTORY", kind::text, audience::tuning, 0, 0, "Let's Encrypt", "the ACME CA's directory URL"},
    {"SOCKETLEY_ACME_CA", kind::text, audience::tuning, 0, 0, "the system's roots",
     "the roots the ACME CA's own HTTPS is checked against"},
    {"SOCKETLEY_ACME_CHALLENGE", kind::text, audience::tuning, 0, 0, "http-01",
     "the challenge acme issue answers: http-01, tls-alpn-01 or dns-01"},
    {"SOCKETLEY_ACME_DNS_WAIT", kind::number, audience::tuning, 1, 3600, "10",
     "seconds a DNS-01 answer is given to reach the zone's secondaries"},
    {"SOCKETLEY_ACME_DNS_PROBE", kind::text, audience::tuning, 0, 0, "the first nameserver of /etc/resolv.conf",
     "the resolver a DNS-01 answer is checked through, or off"},

    // ─── git-sync, given to it by the storage that runs it ───
    {"SOCKETLEY_GIT_TOKEN", kind::text, audience::command, 0, 0, "none", "a GitHub token git-sync clones with"},
    {"SOCKETLEY_GIT_ACCESS_KEY", kind::text, audience::command, 0, 0, "none", "the access key git-sync signs with"},
    {"SOCKETLEY_GIT_SECRET", kind::text, audience::command, 0, 0, "none", "that key's secret"},
    {"SOCKETLEY_GIT_SESSION_TOKEN", kind::text, audience::command, 0, 0, "none",
     "the session token of temporary credentials"},

    // ─── tests ───
    {"SOCKETLEY_STORAGE_KILL_AFTER_RENAME", kind::text, audience::test, 0, 0, "none",
     "a commit of a key with this prefix kills the worker"},
    {"SOCKETLEY_STORAGE_KILL_IN_MOVE", kind::text, audience::test, 0, 0, "none",
     "step:prefix, a rename of a key with the prefix kills the worker at that step"},
    {"SOCKETLEY_STORAGE_KILL_MID_APPLY", kind::text, audience::test, 0, 0, "none",
     "a commit in place of a key with this prefix kills the worker after its first range"},
    {"SOCKETLEY_STORAGE_APPLY_NO_LEASE", kind::flag, audience::test, 0, 0, "off",
     "a commit in place goes on without a lease where the file system takes none (the crash test on LazyFS)"},
    {"SOCKETLEY_STORAGE_KILL_AFTER_EVENT", kind::text, audience::test, 0, 0, "none",
     "an event of a key with this prefix kills the worker"},
    {"SOCKETLEY_STORAGE_ORPHAN_SWEEP", kind::text, audience::test, 0, 0, "600:86400",
     "first:age in seconds, when the sweep of streams whose file is gone first runs and how old a stream it takes"},
    {"SOCKETLEY_STORAGE_NC_UPLOAD_TTL", kind::number, audience::test, 1, no_max, "86400",
     "seconds after its last chunk that a Nextcloud chunked upload left unfinished is removed"},
    {"SOCKETLEY_STORAGE_HOLD_CONFIRM", kind::text, audience::test, 0, 0, "none",
     "a change of a key with this prefix is never confirmed"},
    {"SOCKETLEY_STREAM_LOSE_ANSWERS", kind::text, audience::test, 0, 0, "none",
     "every second answer to a produce to a topic with this prefix is not sent and the connection closed"},
    {"SOCKETLEY_SYNC_MAX_LISTED", kind::number, audience::tuning, 1, std::numeric_limits<uint32_t>::max(), "4000000",
     "the objects one listing of the storage may name for a sync runtime's folder"},
    {"SOCKETLEY_MAIL_STS_MAX", kind::number, audience::tuning, 1, 1000000, "1024",
     "the MTA-STS policies a mail runtime keeps, one a recipient domain"},
    {"SOCKETLEY_STREAM_LEAVE_SLOW_MS", kind::number, audience::test, 0, 60000, "0",
     "the stream controller's node proposes its fence and stop this long after it stopped"},
    {"SOCKETLEY_STREAM_PRODUCER_EXPIRY_MS", kind::number, audience::test, 1000, 86400000, "86400000",
     "producer.id.expiration.ms for a test: a producer silent this long is forgotten"},
    {"SOCKETLEY_STREAM_OFFSETS_RETENTION_MS", kind::number, audience::test, 1000, 604800000, "604800000",
     "offsets.retention.minutes for a test: the offsets of a group empty this long are dropped"},
    {"SOCKETLEY_SQL_STATEMENT_HASH", kind::number, audience::test, 0, no_max, "0",
     "a fixed hash for every prepared statement's server name, so a test makes two statements' names collide"},
    {"SOCKETLEY_STORAGE_DOC_FAULT", kind::text, audience::test, 0, 0, "none",
     "a directory of files that stop a shard at a phase of a document change"},
    {"SOCKETLEY_STORAGE_SEARCH_INDEX", kind::number, audience::test, 0, 1, "1",
     "0 keeps a storage runtime from making and reading its name indexes, so the web interface's search lists buckets"},
    {"SOCKETLEY_STORAGE_PART_LIST_MAX", kind::number, audience::test, 0, no_max, "4096",
     "bytes a multipart object's part list takes in its header"},
    {"SOCKETLEY_STORAGE_COMPACT_FLOOR", kind::number, audience::test, 0, no_max, "4096",
     "records a bucket's journal holds before it is compacted"},
    {"SOCKETLEY_STORAGE_SEG_MAX", kind::number, audience::test, 0, 1 << 20, "65536",
     "bytes a body may have to be a record of its bucket's segment log, 0 for every body a file of its own"},
    {"SOCKETLEY_STORAGE_LIFECYCLE_DAY_SECS", kind::number, audience::test, 1, 86400, "86400",
     "seconds a lifecycle rule counts as a day"},
    {"SOCKETLEY_SHARE_BURN_GRACE_SECS", kind::number, audience::test, 0, no_max / 1000, "600",
     "seconds a burnt share link's files outlive its last download"},
    {"SOCKETLEY_STORAGE_NOTIFY_HOSTS", kind::text, audience::test, 0, 0, "none",
     "a hosts file the notifier resolves names from"},
    {"SOCKETLEY_STORAGE_REPLICATION_HOSTS", kind::text, audience::test, 0, 0, "none",
     "a hosts file replication and tiering resolve names from"},
    {"SOCKETLEY_PUBLIC_SUFFIX_LIST", kind::text, audience::tuning, 0, 0, "/usr/share/publicsuffix/public_suffix_list.dat",
     "the Public Suffix List file taken in place of the built-in one when it is newer"},
    {"SOCKETLEY_RESOLV_CONF", kind::text, audience::test, 0, 0, "/etc/resolv.conf",
     "the resolv.conf the resolver on the loop reads its nameservers from"},
    {"SOCKETLEY_DNS_ROOT_HINTS", kind::text, audience::test, 0, 0, "the root servers' own addresses",
     "the servers a dns runtime's resolver starts from, as addresses with :port, comma-separated"},
    {"SOCKETLEY_DNS_UPSTREAM_PORT", kind::number, audience::test, 1, 65535, "53",
     "the port a dns runtime's resolver asks the servers a referral names on"},
    {"SOCKETLEY_DNS_MAX_JOBS", kind::number, audience::tuning, 0, 1048576,
     "4096, or a quarter of the open-file limit when that is less",
     "client questions a dns runtime's resolver has under way, a shard's, past which the next is SERVFAIL at once; 0 "
     "for no bound"},
    {"SOCKETLEY_DNS_RESOLVER", kind::text, audience::test, 0, 0, "none",
     "the mailbox directory of the dns runtime daemon.resolver names, which the daemon sets for its workers"},
    {"SOCKETLEY_DNS_LIST_REFRESH", kind::number, audience::test, 1, 31536000, "86400",
     "how many seconds a dns runtime keeps a list it fetched from a URL before it asks for it again"},
    {"SOCKETLEY_SHIELD_LIST_REFRESH", kind::number, audience::test, 1, 31536000, "86400",
     "how many seconds a shield keeps a list it fetched from a URL before it asks for it again"},
    {"SOCKETLEY_SHIELD_LIST_CA", kind::text, audience::test, 0, 0, "the system's roots",
     "the CA file a shield checks the certificates of its lists' servers against"},
    {"SOCKETLEY_SHIELD_TRAPS", kind::text, audience::test, 0, 0, "23, 2323, 1433, 3389, 5900, 5555, 6379, 7547, 8291, 37215",
     "the ports a shield traps, comma-separated, in place of its own list"},
    {"SOCKETLEY_DNS_CLUSTER", kind::text, audience::test, 0, 0, "none",
     "where a cluster's resolvers keep their policy and their lists' files alike, which the daemon sets from --cluster"},
    {"SOCKETLEY_DNS_HOLDDOWN_S", kind::number, audience::test, 1, 31536000, "2592000",
     "the RFC 5011 hold-down in seconds: how long a new root key is seen before a resolver trusts it"},
    {"SOCKETLEY_DNS_DOT_PORT", kind::number, audience::test, 1, 65535, "853",
     "the port a resolver with --dot-probe asks authoritative servers on over TLS and QUIC (RFC 9539)"},
    {"SOCKETLEY_DNS_ROOT_XFR", kind::text, audience::test, 0, 0, "the root's transfer servers",
     "where a resolver with --local-root transfers the root zone from: addresses, with :port, comma-separated"},
    {"SOCKETLEY_DNS_UPSTREAM_CA", kind::text, audience::test, 0, 0, "the system's roots",
     "the CA file a resolver checks the certificates of its tls:// and https:// forwarders and its lists' servers against"},
    {"SOCKETLEY_DNS_TRUST_ANCHOR", kind::text, audience::test, 0, 0, "the root's KSK-2017 and KSK-2024",
     "a file of the root's DS records a dns runtime's resolver validates from, or none"},
    {"SOCKETLEY_DNS_VALIDATE_AT", kind::number, audience::test, 1, 4294967295, "the clock's",
     "the time, in seconds since 1970, a dns runtime's resolver judges signatures' validity periods at"},
    {"SOCKETLEY_DNS_NO_MINIMISE", kind::flag, audience::test, 0, 0, "minimised",
     "a dns runtime's resolver asks each server the whole name, not one label more than it must (RFC 9156)"},
    {"SOCKETLEY_MAIL_MX_PORT", kind::number, audience::test, 1, 65535, "25",
     "the port a mail runtime delivers to a domain's mail exchangers on"},
    {"SOCKETLEY_MAIL_LOCAL_EXCHANGERS", kind::flag, audience::test, 0, 0, "off",
     "a mail runtime delivers to an exchanger whose address is this machine's"},
    {"SOCKETLEY_MAIL_TLS_CA", kind::text, audience::test, 0, 0, "the system's roots",
     "the CA file a mail runtime checks exchangers' certificates against"},
    {"SOCKETLEY_MAIL_STS_CA", kind::text, audience::test, 0, 0, "the system's roots",
     "the CA file a mail runtime checks an MTA-STS policy's server against"},
    {"SOCKETLEY_MAIL_STS_CONNECT", kind::text, audience::test, 0, 0, "none",
     "the host:port a mail runtime fetches every MTA-STS policy from, its name still checked"},
    {"SOCKETLEY_MAIL_DELAY_NOTICE_MS", kind::number, audience::test, 0, no_max, "14400000",
     "milliseconds a mail runtime tries a message before a sender who asked is told it is late"},
    {"SOCKETLEY_MAIL_SPOOL_MOVE_MS", kind::number, audience::test, 0, no_max, "60000",
     "milliseconds a mail spool segment is full before the few messages left in it are moved"},
    {"SOCKETLEY_TLS_TICKET_SECS", kind::number, audience::test, 1, 86400, "3600",
     "seconds one TLS session ticket key seals new tickets; it opens them for as long again"},
    {"SOCKETLEY_WRITE_STALL_SECS", kind::number, audience::test, 1, 86400, "120",
     "seconds a server or proxy client with no --idle-timeout, a storage's, or a db's stream, may take nothing of its answer before it is let go"},
    {"SOCKETLEY_MAIL_DEAD_DOMAIN_MS", kind::number, audience::test, 0, no_max, "600000",
     "milliseconds a mail runtime holds a domain found not to exist before it looks it up again"},
    {"SOCKETLEY_MAIL_LOOKUP_MS", kind::number, audience::test, 0, no_max, "3600000",
     "milliseconds a mail runtime holds a domain's exchangers before it looks them up again"},
    {"SOCKETLEY_MAIL_PUSH_CA", kind::text, audience::test, 0, 0, "the system's",
     "a CA file the certificates of JMAP push URLs are checked against"},
    {"SOCKETLEY_MAIL_PUSH_CONNECT", kind::text, audience::test, 0, 0, "the URL's host",
     "the host:port every JMAP push is sent to, the URL's name still the one checked"},
    {"SOCKETLEY_STREAM_CDC_CONNECT", kind::text, audience::test, 0, 0, "the source's host",
     "the host (or host:port) a CDC topic's http(s) source is dialled at, past the rule that it be a public address"},
    {"SOCKETLEY_MAIL_IDLE_MS", kind::number, audience::test, 100, no_max, "0",
     "milliseconds a mail runtime's connection may be quiet, or its TLS handshake take, before it is closed"},
    {"SOCKETLEY_MAIL_BAYES_FOLD_MS", kind::number, audience::test, 100, no_max, "600000",
     "milliseconds a mail runtime's spam filter leaves what the shards learned in its journal before it is folded in"},
    {"SOCKETLEY_MAIL_BAYES_HOLD_MS", kind::number, audience::test, 0, 60000, "0",
     "milliseconds a mail runtime's shard other than the first, having opened a spam filter journal that holds lines, "
     "waits for the first shard to fold it before it writes what it learned"},
    {"SOCKETLEY_MAIL_LET_GO_MS", kind::number, audience::test, 100, no_max, "600000",
     "milliseconds a mail runtime's shard other than the first keeps a user's index that nothing there asked for"},
    {"SOCKETLEY_SEARCH_DOC_CACHE", kind::number, audience::tuning, 1, 1 << 20, "64",
     "MiB of search documents opened from disk a process keeps, every search index of the process sharing them"},
    {"SOCKETLEY_SEARCH_THREADS", kind::number, audience::tuning, 0, 64, "the CPUs the shard may run on",
     "threads a search runtime's shard runs the searches of indexes on disk or large on, off its loop; 0 runs every one on it"},
    {"SOCKETLEY_SEARCH_QUERY_CACHE", kind::number, audience::tuning, 0, 1 << 20, "64",
     "MiB one search may add to the cache of search pages; what it reads past that is used and not kept"},
    {"SOCKETLEY_SEARCH_RAFT_COMPACT", kind::number, audience::tuning, 2, no_max, "10000",
     "entries a search cluster's Raft log keeps before a node compacts it to a snapshot"},
    {"SOCKETLEY_MAIL_SEARCH_INDEX", kind::number, audience::test, 0, 1, "1",
     "0 keeps a mail runtime from making and reading its users' search indexes, so every search reads the messages"},
    {"SOCKETLEY_MAIL_JMAP_AUTH_MS", kind::number, audience::test, 0, no_max, "60000",
     "milliseconds a JMAP connection takes the credentials it checked again without asking"},
    {"SOCKETLEY_IDP_CLIENT_CA", kind::text, audience::test, 0, 0, "the system's",
     "a CA file the certificates of client metadata documents an idp fetches are checked against"},
    {"SOCKETLEY_IDP_CLIENT_CONNECT", kind::text, audience::test, 0, 0, "the address's host",
     "the host:port every client metadata document is fetched from, the address's name still the one checked"},
    {"SOCKETLEY_IDP_COMPACT_AFTER", kind::number, audience::test, 1, 1000000, "1000",
     "account changes an idp journals before it folds them into its snapshot"},
    {"SOCKETLEY_MAIL_SPOOL_FROZEN_US", kind::number, audience::test, 1, no_max, "the clock",
     "the microsecond every mail message id of the process is named after, so two writers meet in one"},
    {"SOCKETLEY_MAIL_QUEUE_SCALE", kind::number, audience::test, 1, 100000, "1",
     "how many times faster a mail runtime's retries, queue lifetime and --autoexpunge run"},
    {"SOCKETLEY_MAIL_BUSY_HOLD_MS", kind::number, audience::test, 0, no_max, "30000",
     "milliseconds a mail runtime opens no connection to a domain after a 421 from it"},
    {"SOCKETLEY_MAIL_SPOOL_KEEP_BYTES", kind::number, audience::test, 0, no_max, "67108864",
     "bytes of message bodies a mail spool keeps in memory beside its segments"},
    {"SOCKETLEY_STORAGE_STOP_HOLD_MS", kind::number, audience::test, 0, 3000, "0",
     "milliseconds a shard's stop holds its directory, times its shard number"},
    {"SOCKETLEY_WORKER_END_HOLD_MS", kind::number, audience::test, 0, 10000, "0",
     "milliseconds a worker that is ending waits, its runtime stopped, before it lets its links go"},
    {"SOCKETLEY_STORAGE_START_SPIN_MS", kind::number, audience::test, 0, 30000, "0",
     "milliseconds a shard's start works before it opens its store"},
    {"SOCKETLEY_STORAGE_START_SLEEP_MS", kind::number, audience::test, 0, 60000, "0",
     "milliseconds a shard's start sleeps before it opens its store"},
    {"SOCKETLEY_STORAGE_LOG_FLUSH_MS", kind::number, audience::test, 100, 3600000, "60000",
     "milliseconds a server access log's lines are held"},
    {"SOCKETLEY_SSH_LOGIN_GRACE", kind::number, audience::test, 1, 3600, "120",
     "seconds an SSH connection may take to sign in"},
    {"SOCKETLEY_INV_PROGRESS_REPORT", kind::flag, audience::test, 0, 0, "off",
     "progress lines from the invariant checker"},

    // ─── set by the daemon for what it starts ───
    {"SOCKETLEY_LOG_LEVEL", kind::text, audience::internal, 0, 0, "the daemon's", "the log level a worker inherits"},
    {"SOCKETLEY_MANAGED", kind::flag, audience::internal, 0, 0, "off", "this process was started by a daemon"},
    {"SOCKETLEY_NAME", kind::text, audience::internal, 0, 0, "none", "the runtime this process runs"},
    {"SOCKETLEY_FAST_LO", kind::text, audience::internal, 0, 0, "none", "the loopback shortcut the daemon attached"},
    {"SOCKETLEY_RING_FACTS", kind::text, audience::internal, 0, 0, "none", "the daemon's answers to the ring probes"},
};

consteval size_t index_of(std::string_view name)
{
    for (size_t i = 0; i < std::size(table); ++i)
        if (table[i].name == name)
            return i;
    // Reached only for a name the table lacks, where it stops the build.
    throw "not a setting: add it to shared/util/settings.h";
}

// A name checked against the table when the program is compiled.
struct key
{
    size_t i;
    consteval key(const char* name) : i(index_of(name)) {}
    const setting& operator*() const { return table[i]; }
    const setting* operator->() const { return &table[i]; }
};

// What the environment holds for `k`, null when it holds nothing.
inline const char* raw(key k)
{
    const char* v = std::getenv(k->name.data());
    return v && *v ? v : nullptr;
}

// Says once per process that a value was not taken, since a knob that is set and silently ignored is a lie.
inline void refused(key k, const char* value, int64_t lo, int64_t hi)
{
    static std::atomic<bool> said[std::size(table)]{};
    if (said[k.i].exchange(true))
        return;
    LOG_WARN((std::string(k->name) + "=" + value + " is not a whole number from " + std::to_string(lo) + " to " +
              std::to_string(hi) + "; " + std::string(k->fallback) + " is used")
                 .c_str());
}

// The whole number set for `k` within its range, nullopt when unset or refused.
template <class T>
std::optional<T> number(key k)
{
    const char* v = raw(k);
    if (!v)
        return std::nullopt;
    // The table's bounds, narrowed to what the reader's type holds.
    const int64_t lo = std::in_range<T>(k->lo) ? k->lo : static_cast<int64_t>(std::numeric_limits<T>::lowest());
    const int64_t hi = std::in_range<T>(k->hi) ? k->hi : static_cast<int64_t>(std::numeric_limits<T>::max());
    int64_t n = 0;
    if (!parse_whole(std::string_view(v), n) || n < lo || n > hi)
    {
        refused(k, v, lo, hi);
        return std::nullopt;
    }
    return static_cast<T>(n);
}

// Whether `k` is on, `fallback` when nothing says.
inline bool flag(key k, bool fallback)
{
    const char* v = raw(k);
    return v ? std::string_view(v) != "0" : fallback;
}

// The text set for `k`, null when unset or empty.
inline const char* text(key k)
{
    return raw(k);
}

// ─── the daemon's file and the listing ───

// The name the daemon's file writes a setting by: storage_hash_threads for SOCKETLEY_STORAGE_HASH_THREADS.
inline std::string config_name(const setting& s)
{
    std::string out(s.name.substr(std::string_view("SOCKETLEY_").size()));
    for (char& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}

// The setting a name in the daemon's file means, null for none.
inline const setting* by_config_name(std::string_view n)
{
    for (const setting& s : table)
        if (config_name(s) == n)
            return &s;
    return nullptr;
}

// Why `value` cannot be what `s` holds, empty when it can.
inline std::string refusal(const setting& s, std::string_view value)
{
    if (value.empty())
        return config_name(s) + " is empty";
    if (s.k == kind::number)
    {
        int64_t n = 0;
        if (!parse_whole(value, n) || n < s.lo || n > s.hi)
            return config_name(s) + " is " + std::string(value) + ", not a whole number from " + std::to_string(s.lo) +
                   " to " + std::to_string(s.hi);
    }
    if (s.k == kind::flag && value != "0" && value != "1")
        return config_name(s) + " is " + std::string(value) + ", not true or false";
    return {};
}

// Whether the daemon's file set `s`, which the listing tells apart from the environment.
inline std::atomic<bool>& from_file(const setting& s)
{
    static std::atomic<bool> set[std::size(table)]{};
    return set[static_cast<size_t>(&s - table)];
}

// Puts `value` in the environment, where the processes the daemon starts inherit it; the file outranks a variable
// the daemon was started with, which only counts for what the file leaves unset.
inline void apply(const setting& s, const std::string& value)
{
    if (::setenv(std::string(s.name).c_str(), value.c_str(), 1) == 0)
        from_file(s).store(true);
}

} // namespace socketley::settings
