#include "runtime_schema.h"
#include "../shared/runtime/runtime_config_apply.h"
#include "../shared/json/json_escape.h"
#include "../runtime/mail/mail_instance.h"

#include <iterator>
#include <string_view>
#include <utility>

namespace runtime_schema
{

namespace
{

// The types a flag is offered for, one letter each: Server, Client, Proxy, cache (K), sTorage, Dns, sYnc, Idp, dB, Mqtt,
// mail (E), tunnel (U), metRics, mcp (X), Web, stream (L, for log), searcH, mesh (N, for network), sQl,
// shield (G, for guard).
struct row
{
    std::string_view flag, types, kind, label, help, section, choices = {}, placeholder = {}, aliases = {};
    bool hidden = false;
};

constexpr row rows[] = {
    // ── basics ──────────────────────────────────────────────────────────────
    {"-p", "SCPKTDIBMEURXWLHNQ", "int", "Port", "The port it listens on (a client: the port of its target).", "Basics", {}, "8080"},
    {"-s", "SCPKTDYIBMEURXWLHNQG", "switch", "Start now", "Start it as soon as it is made.", "Basics"},
    {"-g", "SCPKTDME", "text", "Group", "Puts it in a group; a proxy with --backend @group reaches every member.", "Basics", {}, "web", "--group"},
    {"--lua", "SCPKTDYIBMEURXLHNQG", "path", "Lua script", "A script with the runtime's callbacks, run at start.", "Basics", {}, "/etc/socketley/app.lua"},
    {"--lua-ffi", "SCPKTMEXWHL", "switch", "Lua FFI", "Let the script require(\"ffi\"): LuaJIT's calls into C and raw memory, where a wrong pointer ends the runtime's process.", "Basics"},
    {"--test", "SCPKTDIBMEURXWLHNQG", "switch", "Dry run", "Check the type, the name and every flag, and keep nothing.", "Basics", {}, {}, {}, true},

    // ── network ─────────────────────────────────────────────────────────────
    {"--bind", "SPKTDIBMEURXWLHNQG", "text", "Bind address", "Bind the port to this IPv4 or IPv6 address only, such as 127.0.0.1 or ::1 when only a proxy on this machine should reach it.", "Network", {}, "127.0.0.1"},
    {"--listen", "SPKTQ", "text", "Unix socket", "Listen on a unix socket instead of a port.", "Network", {}, "unix:/run/socketley/app.sock"},
    {"--shards", "SPKTDIBMEXWLNQ", "int", "Shards", "Worker processes sharing the port: the way one runtime uses more than one core.", "Network", {}, "4"},
    {"--domain", "SPKTIBEURXWLDHNQ", "list", "Names", "The names it is reached by through the entrance; empty for its own name.", "Network", {}, "chat, api.example.com"},
    {"--no-name-check", "SPKTIBEURXWLDHNQ", "switch", "Any name", "Answer a client that names none of --domain's names, or only the address: its certificate and pages are then shown to a scanner.", "Network"},
    {"--name-check", "SPKTIBEURXWLDHNQ", "switch", "Its names only", "Answer only a client that names one of --domain's names; the default.", "Network", {}, {}, {}, true},
    {"--cpus", "SCPKTDIBMERXWLHNQ", "text", "CPUs", "The CPUs its I/O may run on, as 0-3,6.", "Network", {}, "0-3"},
    {"--shield", "SPKTDIBMEURXWLHNQ", "text", "Shield", "The shield runtime it reports failed sign-ins to and whose bans it refuses at accept.", "Network", {}, "guard"},
    {"--no-shield", "SPKTDIBMEURXWLHNQ", "switch", "No shield", "Report to no shield and refuse no address one banned.", "Network"},
    {"--challenge", "PW", "text", "Bot challenge", "A browser opening a page works a moment (a proof of work) for a pass kept 7 days; APIs, feeds and programs pass. no-crawlers asks verified search engines too; none turns it off.", "Network", {}, "no-crawlers"},

    // ── TLS ─────────────────────────────────────────────────────────────────
    {"--tls", "SCPKTMEDLNQR", "switch", "TLS", "Encrypt its transport: terminate TLS on its port, or dial over it.", "TLS"},
    {"--cert", "SCPKTMEDLNQRG", "path", "Certificate", "The PEM certificate (chain allowed) a listener presents.", "TLS", {}, "/etc/ssl/site.pem"},
    {"--key", "SCPKTMEDLNQRG", "path", "Key", "The PEM key of the certificate.", "TLS", {}, "/etc/ssl/site.key"},
    {"--ca", "SCPKTMLQR", "path", "CA", "On a listener: require client certificates from this CA (mutual TLS). On a client or proxy: the CA its servers are checked against.", "TLS", {}, "/etc/ssl/ca.pem"},
    {"--acme", "SPKT", "list", "ACME names", "Names to get a Let's Encrypt certificate for, renewed by itself.", "TLS", {}, "example.com, www.example.com"},
    {"--acme-email", "SPKT", "text", "ACME e-mail", "The address the CA writes to about the certificate.", "TLS", {}, "ops@example.com"},

    // ── limits ──────────────────────────────────────────────────────────────
    {"--max-connections", "SPKTIBMEXWLHNQ", "int", "Max connections", "The most clients at once.", "Limits", {}, "10000", "--max-conn"},
    {"--rate-limit", "SPKDWIBRXHQ", "int", "Rate limit", "Messages a second per connection; a resolver's questions and an HTTP runtime's requests a second per client address, answered 429; a metrics runtime's StatsD datagrams a second per sender.", "Limits", {}, "100"},
    {"--global-rate-limit", "SPKWIBRXH", "int", "Global rate limit", "Messages a second over all connections; an HTTP runtime's requests.", "Limits", {}, "10000"},
    {"--memory", "SCPKTDIBMEURXWLHN", "size", "Memory limit", "The most memory its processes may hold, held by its cgroup; max for none.", "Limits", {}, "256M"},
    {"--cpu", "SCPKTDIBMEURXWLHN", "text", "CPU limit", "The cores its processes may use, held by its cgroup, as 0.5; max for none.", "Limits", {}, "0.5"},
    {"--congestion", "SPKTIBMEURXWLHN", "text", "Congestion control", "The kernel's congestion control for its connections, such as bbr, which keeps its rate up under packet loss.", "Limits", {}, "bbr"},
    {"--idle-timeout", "SPKTLDQ", "duration", "Idle timeout", "Close a connection that has received nothing for this long; off unless given.", "Limits", {}, "5m"},
    {"--read-buffer", "SCPKTQ", "size", "Read buffer", "How much data may pile up from one connection before it is refused; 1M unless given.", "Limits", {}, "1M"},
    {"--write-buffer", "SCPKTMQ", "size", "Write buffer", "How much unsent data may queue up for one connection before it is dropped; 8M unless given.", "Limits", {}, "8M"},
    {"--drain", "SPKTQ", "switch", "Drain on stop", "Finish what is in flight before stopping.", "Limits"},
    {"--reconnect", "C", "int", "Reconnect", "Reconnect with backoff when the connection drops: the most attempts, 0 for no limit.", "Limits", {}, "0"},

    // ── output ──────────────────────────────────────────────────────────────
    {"--log", "SCPKTDMEURXWLHNQG", "path", "State log", "A file it appends each state change to.", "Output", {}, "/var/log/socketley/app.log"},
    {"-w", "SC", "path", "Message file", "A file every received message is written to.", "Output", {}, "/var/log/socketley/msgs"},
    {"-b", "SC", "switch", "Print messages", "Print every received message.", "Output"},
    {"-bp", "SC", "switch", "…with name", "Print them with the runtime's name before each.", "Output"},
    {"-bt", "SC", "switch", "…with time", "Print them with the time before each.", "Output"},
    {"-bpt", "SC", "switch", "…with time and name", "Print them with the time and the name before each.", "Output", {}, {}, "-btp"},

    // ── server ──────────────────────────────────────────────────────────────
    {"--mode", "S", "choice", "Mode", "Who talks: both ways, in only, out only, or one master broadcasting.", "Server", "inout,in,out,master"},
    {"--send-to", "S", "list", "Answer to", "Who the built-in path answers: sender, others, master.", "Server", {}, "sender, others"},
    {"--udp", "SC", "switch", "UDP", "Datagrams instead of a stream.", "Server"},
    {"--http", "S", "path", "Static files", "Serve this directory over HTTP.", "Server", {}, "/srv/site"},
    {"--http-cache", "S", "switch", "Files in memory", "Read the static files into memory at start.", "Server"},
    {"--compress", "SP", "switch", "Compressed copies", "Serve a file's .br or .gz copy next to it to clients that accept it, unless the copy is older than the file.", "Server"},
    {"--inject", "S", "switch", "WebSocket script", "Add a script to each served page that opens a WebSocket here as the global `socketley`; the default.", "Server", {}, {}, {}, true},
    {"--no-inject", "S", "switch", "Pages as they are", "Serve each page exactly as the file holds it, without the WebSocket script.", "Server"},
    {"--master-pw", "S", "text", "Master password", "The password that claims master mode.", "Server"},
    {"--no-master-pw", "S", "switch", "No master password", "Take the master password away, which ends master mode.", "Server"},
    {"--cache", "S", "text", "Cache", "A cache runtime its scripts and clients use.", "Server", {}, "store"},
    {"--origins", "S", "list", "Web origins", "Other web origins whose pages may open a WebSocket to it, each whole as a browser sends it (never null); * for any.", "Server", {}, "https://app.example.com"},
    {"-u", "S", "list", "Upstreams", "Servers it relays to, host:port each.", "Server", {}, "10.0.0.5:9000", "--upstream"},

    // ── client ──────────────────────────────────────────────────────────────
    {"-t", "C", "text", "Target", "The server it connects to, host:port.", "Client", {}, "127.0.0.1:9000"},
    {"--mode", "C", "choice", "Mode", "Both ways, receive only or send only.", "Client", "inout,in,out"},
    {"--connections", "C", "int", "Connections", "How many connections it holds to the target, each with its own id; changing it opens or closes them.", "Client", {}, "64"},

    // ── proxy ───────────────────────────────────────────────────────────────
    {"--backend", "P", "list", "Backends", "Where requests go: host:port, https://host, unix:/path, a runtime or @group. None makes it the entrance.", "Proxy", {}, "127.0.0.1:8080, @web"},
    {"--protocol", "P", "choice", "Protocol", "HTTP routes by path and name; TCP forwards bytes.", "Proxy", "http,tcp"},
    {"--strategy", "P", "choice", "Strategy", "How a backend is picked.", "Proxy", "round-robin,random,lua"},
    {"--auth", "PM", "text", "Auth", "Who may pass: bearer:<file of tokens>, basic:<credentials file>, idp:<idp runtime>, or mesh:<mesh node>[/<selector>] for who the address is in that node's network; an mqtt broker takes mesh: alone.", "Proxy", {}, "basic:/etc/socketley/storage.creds"},
    {"--redirect-https", "P", "text", "Redirect to HTTPS", "Answer every request with a redirect to HTTPS on this port (443 when empty).", "Proxy", {}, "443"},
    {"--backend-timeout", "P", "duration", "Backend timeout", "How long a backend may take to begin its answer, 2s unless given; 0 waits for ever.", "Proxy", {}, "2s"},
    {"--retry", "P", "int", "Retries", "Try a failed request this many times on the next backend.", "Proxy", {}, "2"},
    {"--retry-all", "P", "switch", "Retry POST too", "Also retry requests that are not idempotent.", "Proxy"},
    {"--health-check", "P", "choice", "Health check", "Check the backends by connecting, or by asking a path.", "Health", "tcp,http"},
    {"--health-interval", "P", "duration", "Every", "Time between two checks.", "Health", {}, "5s"},
    {"--health-path", "P", "text", "Path", "The path an HTTP check asks.", "Health", {}, "/health"},
    {"--health-threshold", "P", "int", "Failures", "Failed checks before a backend is out.", "Health", {}, "3"},
    {"--circuit-threshold", "P", "int", "Circuit after", "Errors in a row that take a backend out.", "Health", {}, "5"},
    {"--circuit-timeout", "P", "duration", "Circuit open for", "How long a backend stays out before it is tried again.", "Health", {}, "30s"},
    {"--sidecar", "P", "switch", "Sidecar", "Health checks, circuit breaker, retries and drain in one.", "Health"},
    {"--root", "P", "path", "Document root", "The directory of a fastcgi:// backend's scripts: a .php file under it is run, a path with no file goes to the index script.", "FastCGI", {}, "/var/www/site"},
    {"--fastcgi-root", "P", "path", "Server's root", "The same directory as the application server sees it, when that is another path (a container).", "FastCGI", {}, "/var/www/html"},
    {"--index", "P", "text", "Index script", "The script that directories and paths with no file go to; index.php unless given.", "FastCGI", {}, "index.php"},
    {"--client-ca", "P", "path", "Client CA", "Clients must present a certificate signed by this CA.", "Proxy TLS", {}, "/etc/ssl/clients.pem"},
    {"--client-cert", "P", "path", "Backend certificate", "The certificate it presents to TLS backends.", "Proxy TLS"},
    {"--client-key", "P", "path", "Backend key", "That certificate's key.", "Proxy TLS"},

    // ── cache ───────────────────────────────────────────────────────────────
    {"--mode", "K", "choice", "Access", "What its clients may do: read, read and write, or everything.", "Cache", "readonly,readwrite,admin"},
    {"--persistent", "K", "path", "Persist to", "The file it is kept in across restarts.", "Cache", {}, "/var/lib/socketley/store.bin"},
    {"--persistent-interval", "K", "duration", "Journal every", "How often accepted writes reach the journal.", "Cache", {}, "1s"},
    {"--maxmemory", "KD", "size", "Max memory", "The most memory its data may take: a cache's keys, a resolver's answers (64M unless given).", "Cache", {}, "512M"},
    {"--eviction", "K", "choice", "When full", "Refuse writes, or evict keys.", "Cache", "noeviction,allkeys-lru,allkeys-random"},
    {"--resp", "K", "switch", "Redis protocol only", "Speak RESP to every client, without detecting it.", "Cache"},
    {"--replicate", "K", "text", "Follow", "The leader cache it follows, host:port.", "Cache", {}, "10.0.0.5:9000"},
    {"--public", "K", "switch", "Public", "Serve clients on other machines too.", "Cache"},
    {"--cluster", "K", "switch", "Cluster map", "Publish a slot map so cluster clients go straight to each shard (the default above one shard).", "Cache"},
    {"--no-cluster", "K", "switch", "No cluster map", "Keep the shards on the one port: no per-shard ports, no slot map.", "Cache"},
    {"--cluster-replica", "K", "int", "Cluster replica", "Set by `cluster create`, never by hand.", "Cache", {}, {}, {}, true},

    // ── storage ─────────────────────────────────────────────────────────────
    {"--dir", "T", "path", "Directory", "Where the buckets live. Required.", "Storage", {}, "/var/lib/socketley/storage/files"},
    {"--credentials", "T", "path", "Credentials", "A file of access:secret pairs and [users], read again when it changes.", "Storage", {}, "/etc/socketley/storage.creds"},
    {"--access-key", "T", "text", "Access key", "One access key, when there is no credentials file.", "Storage"},
    {"--secret-key", "T", "text", "Secret key", "Its secret.", "Storage"},
    {"--anonymous", "T", "switch", "Anonymous", "Let in requests without credentials, as policies allow.", "Storage"},
    {"--website-domain", "T", "list", "Website names", "Names buckets' websites are reached under.", "Storage", {}, "web.example.com"},
    {"--tls-offloaded", "T", "list", "TLS proxies", "Proxies that end TLS in front of it, whose X-Forwarded-For names the client.", "Storage", {}, "127.0.0.1"},
    {"--max-bytes", "T", "size", "Quota", "The most bytes it holds.", "Storage", {}, "500G"},
    {"--fsync", "T", "choice", "Sync to disk", "When an answered write is on the disk.", "Durability", "always,interval,never"},
    {"--fsync-interval", "T", "duration", "Sync every", "How often --fsync interval syncs to disk.", "Durability", {}, "1s"},
    {"--scrub", "T", "duration", "Scrub every", "Read every object back once in this long and check it; never unless given.", "Durability", {}, "30d"},
    {"--compress", "T", "duration", "Compress after", "Compress a version once it has not been written for this long; off unless given.", "Durability", {}, "7d"},
    {"--mpu-expire", "T", "duration", "Abort uploads after", "Abort a multipart upload open this long; never unless given.", "Durability", {}, "7d"},
    {"--sse-key-file", "T", "path", "Encryption key", "The 32-byte master key of server-side encryption.", "Storage extras", {}, "/etc/socketley/sse.key"},
    {"--sync", "T", "choice", "Sync runtimes", "Runtimes that pull users' git repositories: none, one for all, or one each.", "Storage extras", "never,active,per-user"},
    {"--acls", "T", "switch", "ACLs", "Accept ACLs on buckets that have no ownership controls; otherwise the bucket owner owns everything.", "Storage extras"},
    {"--notify-targets", "T", "path", "Webhooks", "The webhooks event notifications may go to.", "Storage extras"},
    {"--replication-targets", "T", "path", "Replication targets", "The S3 endpoints buckets may replicate to; only an admin may name one.", "Storage extras"},
    {"--tiers", "T", "path", "Tiers", "The S3 endpoints lifecycle may move versions to.", "Storage extras"},
    {"--smb", "T", "text", "SMB port", "Serve the buckets as network drives over SMB 2 and 3 on this port, or address:port, such as 445 or [fd00::10]:445, or mesh:<node>:port, the two addresses a mesh node of this machine has in its network; with ,quic also over QUIC, on -p with --tls or through the entrance with --domain.", "Network drives"},
    {"--nfs", "T", "text", "NFS port", "Serve the shares that name nfs, from and squash over NFSv4.1 on this port, or address:port, such as 2049 or 192.168.1.10:2049.", "Network drives"},
    {"--sftp", "T", "text", "SFTP port", "Serve the shares over SFTP and SCP on this port, or address:port, such as 2222 or 192.168.1.10:22; users sign in with their ssh_key lines, idp certificates or passwords.", "Network drives"},
    {"--ftp", "T", "text", "FTP port", "Serve the shares over FTP on this port, or address:port, such as 21; with --tls a client signs in after AUTH TLS, and in the clear only from a private network to the shares whose from names it.", "Network drives"},
    {"--ftps", "T", "text", "FTPS port", "Serve the shares over FTP in TLS from the first byte (implicit FTPS, needs --tls) on this port, or address:port, such as 990.", "Network drives"},
    {"--shares", "T", "path", "Share file", "Which buckets and folders the network drives offer as shares, read again whenever it changes; without it every bucket is a share of its name.", "Network drives", {}, "/etc/socketley/shares"},
    {"--clamav", "T", "text", "ClamAV", "The clamd every object written over S3, WebDAV or a network drive is streamed to once its write is answered, host:port or its socket; what it finds something in is read by an admin alone.", "Network drives", {}, "127.0.0.1:3310"},
    {"--federation", "T", "path", "Federation", "The OIDC provider and LDAP directory STS trusts.", "Storage extras"},
    {"--nodes", "T", "path", "Cluster nodes", "Make it a node of a storage cluster.", "Storage extras"},

    // ── dns ─────────────────────────────────────────────────────────────────
    {"--zone", "D", "list", "Zones", "Zone names (a file is written) or zone files. Required.", "DNS", {}, "example.com"},
    {"--publish", "D", "list", "Public addresses", "The addresses runtimes' names are answered with.", "DNS", {}, "203.0.113.7"},
    {"--proxy", "D", "text", "Entrance", "The entrance proxy it creates; none for no entrance.", "DNS", {}, "ns-proxy"},
    {"--proxy-port", "D", "int", "Entrance port", "The entrance's port; 443 also makes the redirect on 80.", "DNS", {}, "443"},
    {"--transfer", "D", "list", "Transfer to", "Addresses that may copy the zones (AXFR): secondaries.", "DNS", {}, "203.0.113.53"},
    {"--notify", "D", "list", "Notify", "Secondaries told of each change.", "DNS", {}, "203.0.113.53"},
    {"--rrl", "D", "int", "Rate limit", "Response rate limit: answers a second to one network; 0 turns it off.", "DNS", {}, "100"},
    {"--dnssec", "D", "switch", "DNSSEC", "Signs its zones; the parent takes the DS that socketley <name> dnssec prints.", "DNS", {}, ""},
    {"--recursion", "D", "list", "Resolve for", "Who may have names outside its zones resolved: local, lan, addresses and blocks. Without it, it resolves nothing.", "Resolver", {}, "lan"},
    {"--blocklist", "D", "list", "Block lists", "Files of names it answers 0.0.0.0 for: hosts, one domain a line, ||name^.", "Resolver", {}, "/etc/socketley/lists/ads.txt"},
    {"--allowlist", "D", "list", "Allow lists", "Files of names never blocked, whatever a block list says.", "Resolver", {}, "/etc/socketley/lists/ok.txt"},
    {"--dns64", "D", "text", "DNS64", "AAAA answers made of A records under this prefix for IPv6-only networks (64:ff9b::/96 unless given).", "Resolver", {}, "64:ff9b::/96"},
    {"--dnstap", "D", "text", "dnstap", "Every client question and answer as dnstap, to a file or unix:<socket> a collector listens on.", "Resolver", {}, "unix:/run/dnstap.sock"},
    {"--mdns", "D", "switch", "mDNS", "Answers .local from the link and announces this machine's services over DNS-SD.", "Resolver"},
    {"--local-root", "D", "switch", "Local root", "A copy of the root zone of its own, transferred daily and checked by ZONEMD (RFC 8806).", "Resolver"},
    {"--dot-probe", "D", "switch", "Encrypt to authorities", "Authoritative servers probed on port 853 and asked over TLS where that answers (RFC 9539).", "Resolver"},
    {"--health", "D", "switch", "Health for anycast", "Checks itself every ten seconds and writes up or down to its health file, for BIRD or FRR.", "Resolver"},
    {"--trust-anchor", "D", "path", "Trust anchors", "DS or DNSKEY lines of its own: the root's beside the built-in keys, another zone's as an island of trust.", "Resolver", {}, "/etc/socketley/anchors"},
    {"--keys", "D", "path", "TSIG keys", "Keys its rpz:// feeds are transferred with (TSIG), name and secret a line.", "Resolver", {}, "/etc/socketley/dns.keys"},
    {"--policy", "D", "path", "Policy", "Its groups, clients and the names it answers itself (default: in its state).", "Resolver", {}, "/etc/socketley/home.policy"},
    {"--dot", "D", "int", "DNS over TLS", "A port where it answers over TLS (RFC 7858), under --tls's certificate.", "Resolver", {}, "853"},
    {"--doq", "D", "int", "DNS over QUIC", "A UDP port where it answers over QUIC (RFC 9250), under --tls's certificate.", "Resolver", {}, "853"},
    {"--doh", "D", "int", "DNS over HTTPS", "A port on 127.0.0.1 for /dns-query (RFC 8484), reached through the entrance by --domain.", "Resolver", {}, "8053"},
    {"--block-answer", "D", "choice", "Block answer", "What a blocked name is answered with: null (0.0.0.0 and ::), nxdomain, nodata, refused, or an address.", "Resolver", "null,nxdomain,nodata,refused"},

    // ── sync ────────────────────────────────────────────────────────────────
    {"--dir", "Y", "path", "Directory", "The directory whose files are carried. Required.", "Sync", {}, "/srv/photos"},
    {"--storage", "Y", "list", "Storage", "Where they go: a runtime and a bucket, or a URL and one. Required.", "Sync", {}, "ui/photos"},
    {"--mode", "Y", "choice", "Direction", "Direction: out to the storage, in from it, or inout for both.", "Sync", "out,in,inout"},
    {"--credentials", "Y", "path", "Credentials", "A file holding access_key and secret_key. Required.", "Sync", {}, "/etc/socketley/sync.creds"},
    {"--prefix", "Y", "text", "Prefix", "The key everything is written under, below the bucket.", "Sync", {}, "laptop/"},
    {"--every", "Y", "text", "Walk every", "How often the whole directory is rescanned; never to sync on changes only.", "Sync", {}, "1h"},
    {"--exclude", "Y", "list", "Exclude", "Patterns of paths, relative to the directory, that are not synced.", "Sync", {}, "*.tmp, .git/*"},
    {"--clients", "I", "path", "Clients", "The applications that sign users in through it, one per line: id, secret (or -) and redirect addresses.", "Identity", {}, "/etc/socketley/idp.clients"},
    {"--issuer", "I", "text", "Issuer", "The https address it is reached at; https://<first name> when not given.", "Identity", {}, "https://auth.example.com"},
    {"--idp", "T", "text", "Identity provider", "The idp runtime the web interface signs in with; its users are the users of the same name here.", "Storage", {}, "auth"},
    {"--cookie-domain", "I", "text", "Cookie domain", "The domain whose names share one sign-in, for a proxy's --auth idp:.", "Identity", {}, "example.com"},
    {"--mode", "U", "choice", "Mode", "An edge agents dial out to, or an agent dialling one.", "Tunnel", "edge,agent"},
    {"--to", "U", "text", "Edge", "The edge an agent dials, its https address.", "Tunnel", {}, "https://t.example.com"},
    {"--join", "U", "text", "Invitation", "What `socketley tunnel <edge> invite` printed, used once to join.", "Tunnel", {}, "pi.Xw3..."},
    {"--offer", "U", "list", "Offers", "What an agent carries the edge's streams to: service=host:port each.", "Tunnel", {}, "pi=127.0.0.1:8123"},
    {"--forward", "UDN", "list", "Forward", "Where it carries what it is given: a tunnel edge's signed-in streams, a resolver's questions ([zone=]host[:port], ns:// for an authoritative server), and for a mesh coordination where its nodes send names that are not the network's.", "Tunnel", {}, "127.0.0.1:22"},
    {"--idp", "U", "text", "Identity provider", "The idp runtime whose signed-in people may use --forward; a link ends with its sign-in.", "Tunnel", {}, "auth"},
    {"--idp-audience", "U", "list", "Audiences", "The clients whose access tokens --forward takes.", "Tunnel", {}, "socketley"},
    {"--resources", "I", "list", "Resource servers", "Resource servers an access token may be issued for, by their https address. With any set, an application may also sign in by the URL of its metadata document.", "Identity", {}, "https://mcp.example.com/mcp"},
    {"--ssh-ca", "I", "int", "SSH certificates", "Sign SSH certificates for signed-in users, valid for this many hours; off unless given.", "Identity", {}, "8"},
    {"--user-verification", "I", "switch", "User verification", "Every passkey sign-in and new passkey must verify the person (a PIN, fingerprint or face), not only see them present. Off unless given: verification is preferred, and required only where the account has a second step.", "Identity"},
    {"--providers", "I", "list", "Sign in with", "The providers a person may sign in through or register with: google, outlook, apple, github, discord, steam, email (a code by mail) or oidc:<name>. Each is set up with socketley <idp> provider add, which keeps its secret.", "Identity", {}, "google,github,email"},
    {"--kerberos", "I", "int", "Kerberos KDC", "Be the Kerberos KDC of the realm of the first --domain in capitals, over UDP and TCP on this port; users sign in with their drive passwords.", "Identity", {}, "88"},
    {"--schema", "B", "path", "Schema", "The collections, a line each: name, access (private, owner, shared, public, catalog) and indexed fields.", "Database", {}, "/etc/socketley/db.schema"},
    {"--keys", "B", "path", "Keys", "Service keys a backend sends as Authorization: Bearer, one name and secret per line.", "Database", {}, "/etc/socketley/db.keys"},
    {"--idp", "B", "text", "Identity provider", "The idp runtime whose accounts own documents and sign in by its cookie or access tokens; a stream ends with its sign-in.", "Database", {}, "auth"},
    {"--idp-audience", "B", "list", "Token clients", "The idp's clients whose access tokens it takes; a token of any other is refused.", "Database", {}, "spa"},
    {"--origins", "B", "list", "Web origins", "Web origins whose pages may call it with the user's sign-in, each whole as a browser sends it (never null); * lets any page call it, without the sign-in.", "Database", {}, "https://app.example.com"},
    {"--max-bytes", "B", "size", "Quota", "The most bytes the documents hold.", "Database", {}, "2G"},
    {"--cache", "B", "size", "Cache", "Memory for the documents read most recently; the rest are read from disk.", "Database", {}, "256M"},
    {"--replicate", "B", "text", "Copy of", "The http or https address of the database this one follows; a copy answers reads.", "Replication", {}, "https://data.example.com"},
    {"--replicate-key", "B", "path", "Its key", "A file holding a key of that database.", "Replication", {}, "/etc/socketley/db.replica-key"},
    {"--backup-dir", "B", "path", "Backups", "The directory backups are written into.", "Backups", {}, "/var/backups/socketley"},
    {"--backup-every", "B", "duration", "Back up every", "How often a backup is taken.", "Backups", {}, "1d"},
    {"--backup-keep", "B", "int", "Keep", "How many backups are kept.", "Backups", {}, "7"},
    {"--repositories", "Y", "path", "Repositories", "The file a storage writes for a user's own sync runtime, which pulls their git repositories.", "Sync", {}, "/var/lib/socketley/storage/ui/.ui/sync/user.json"},

    // ── metrics ─────────────────────────────────────────────────────────────
    {"--keys", "X", "path", "Keys", "The keys that may call it, one per line: name and secret, plus admin for a key that may change the daemon.", "MCP", {}, "/etc/socketley/mcp.keys"},
    {"--anonymous", "X", "switch", "Anonymous", "Anyone may call it without a key; only for a port no other machine can reach.", "MCP"},
    {"--origins", "X", "list", "Origins", "The web origins a browser may call it from, each whole as a browser sends it (never null), or * for any.", "MCP", {}, "https://app.example.com"},
    {"--tools", "X", "choice", "Daemon tools", "This daemon's runtimes as tools: listed and read by every key, started and stopped by an admin's.", "MCP", "none,daemon"},
    {"--instructions", "X", "text", "Instructions", "What a client is told the server is for.", "MCP", {}, "Ask about orders."},
    {"--idp", "X", "text", "Identity provider", "The idp runtime whose people sign in, by an access token for https://<first name>/mcp.", "MCP", {}, "auth"},
    {"--idp-audience", "X", "list", "Token clients", "The idp's clients whose own access tokens it takes as well.", "MCP", {}, "socketley"},

    // ── stream ──────────────────────────────────────────────────────────────
    {"--users", "L", "path", "Users", "The accounts SASL signs in: socketley mqtt-passwd lines, whose SCRAM fields SCRAM-SHA-256 and -512 check.", "Stream", {}, "/etc/socketley/stream.users"},
    // ── search ──────────────────────────────────────────────────────────────
    {"--keys", "H", "path", "Keys", "The keys that may call it, one per line: name and secret, plus admin for Meilisearch's master key.", "Search", {}, "/etc/socketley/search.keys"},
    {"--anonymous", "H", "switch", "Anonymous", "Anyone may call it without a key, as Meilisearch without a master key; only for a port no other machine reaches.", "Search"},
    {"--origins", "H", "list", "Origins", "The web origins a browser may call it from; * (any) unless given.", "Search", {}, "https://shop.example.com"},
    {"--dir", "H", "path", "Directory", "Where the indexes, tasks and keys are kept; <state>/search/<name> unless given.", "Search", {}, "/var/lib/socketley/search/find"},
    {"--max-packet", "H", "size", "Max request", "The largest request body a client may send; 100M unless given.", "Search", {}, "100M"},
    {"--query-timeout", "H", "duration", "Query timeout", "The longest one search may take; 5s unless given.", "Search", {}, "5s"},
    {"--apis", "H", "list", "APIs", "The search APIs the port answers in, each request told apart by its path: meilisearch, elasticsearch, typesense; meilisearch and elasticsearch unless given.", "Search", {}, "meilisearch"},
    {"--replicate", "H", "text", "Copy of", "The http or https address of the search runtime this one follows; a copy answers searches and refuses writes.", "Replication", {}, "https://search.example.com"},
    {"--replicate-key", "H", "path", "Its key", "A file holding an admin key of that search runtime.", "Replication", {}, "/etc/socketley/search.replica-key"},
    {"--archive", "H", "text", "Archive", "An S3 bucket each index's files are copied to; with --keep an old day index is kept there and read back when asked for.", "Archive", {}, "https://s3.example.com/search/home"},
    {"--archive-credentials", "H", "path", "Archive keys", "A file with the bucket's access_key and secret_key, in the form sync reads.", "Archive", {}, "/etc/socketley/search.s3"},
    {"--nodes", "H", "path", "Cluster nodes", "Make it a node of a search cluster whose writes go through one Raft log.", "Cluster", {}, "/etc/socketley/search.nodes"},
    {"--scrub", "H", "duration", "Scrub every", "Read every segment file back once in this long and check it; never unless given.", "Durability", {}, "30d"},
    {"--keep", "H", "duration", "Keep day indexes", "How long an index named by a day (logs-2026.11.22) is kept after that day, or forever; forever unless given.", "Search", {}, "14d"},
    {"--cache", "H", "size", "Cache", "Memory for the documents opened from disk most recently; 256M unless given.", "Search", {}, "256M"},
    {"--max-bytes", "H", "size", "Quota", "The most bytes every index takes on the disk together; a write past it fails.", "Search", {}, "10G"},
    {"--notify-targets", "H", "path", "Event targets", "Who is told of each task that ends and of the quota reached, one `name url` a line.", "Search", {}, "/etc/socketley/search-targets"},
    {"--schema", "H", "path", "Schema", "Indexes declared a line each: name, access, then pk=, search=, filter=, sort=, facets= and the like; read again when it changes.", "Search", {}, "/etc/socketley/search.schema"},
    {"--idp", "H", "text", "Identity provider", "The idp runtime whose access tokens act as tenant tokens.", "Search", {}, "auth"},
    {"--idp-audience", "H", "list", "Token clients", "The idp's clients whose access tokens it takes as tenant tokens.", "Search", {}, "spa"},
    {"--fsync", "H", "choice", "Sync to disk", "When a write is on the disk before its task succeeds: always, every second, or never.", "Durability", "always,interval,never"},

    {"--anonymous", "L", "switch", "Anonymous", "Any client that reaches the port produces and consumes, without signing in.", "Stream"},
    {"--idp", "L", "text", "Identity provider", "The idp runtime whose access tokens sign clients in by OAUTHBEARER, a person's or a service's (client credentials).", "Stream", {}, "auth"},
    {"--idp-audience", "L", "list", "Token clients", "The idp's clients whose access tokens it takes.", "Stream", {}, "kafka"},
    {"--web", "L", "int", "Web port", "HTTP on 127.0.0.1 behind the entrance: Confluent's REST Proxy, /~sse/<topic> for browsers, /~in/<topic> for webhooks.", "Stream", {}, "8082"},
    {"--origins", "L", "list", "Origins", "Pages of other sites that may call --web from a browser, or *.", "Stream", {}, "https://shop.example.com"},
    {"--keys", "L", "path", "Keys", "Keys a client signs in with by SASL PLAIN, name and secret a line, plus admin for a key that may administer the stream.", "Stream", {}, "/etc/socketley/stream.keys"},
    {"--routes", "L", "path", "Routes", "Where a topic's records go besides their consumers: <topic> <target> a line, cache, db, server, mqtt, stream or a webhook, with <topic>.dlq for what cannot be delivered.", "Stream", {}, "/etc/socketley/stream.routes"},
    {"--acl", "L", "path", "Access rules", "Who may do what: allow|deny <principal> <operation> <resource> [host] a line, in Kafka's words; without it whoever signs in may do everything.", "Stream", {}, "/etc/socketley/stream.acl"},
    {"--dir", "L", "path", "Directory", "Where the logs are kept; <state>/stream/<name>/data unless given.", "Stream", {}, "/var/lib/socketley/stream/events"},
    {"--keep", "L", "duration", "Keep", "How long a topic that says nothing keeps its records, or forever; 7d unless given.", "Stream", {}, "30d"},
    {"--partitions", "L", "int", "Partitions", "Partitions of a topic made without saying how many.", "Stream", {}, "6"},
    {"--cluster", "L", "switch", "A broker per shard", "Each shard a broker on a port of its own after -p (the default above one shard).", "Stream"},
    {"--no-cluster", "L", "switch", "One broker", "Every shard answers as one broker on -p, passing on what another shard leads.", "Stream"},
    {"--notify-targets", "L", "path", "Event targets", "Who is told of the stream's own events (a topic made, grown or deleted, the logs full): webhooks and other runtimes, one `name url` per line.", "Stream", {}, "/etc/socketley/stream.targets"},
    {"--nodes", "L", "path", "Cluster nodes", "The cluster this stream is a node of: self, node <name> <client host:port> <node host:port> [rack=] [ca=], voters and key lines.", "Stream", {}, "/etc/socketley/stream.nodes"},
    {"--principal-rules", "L", "text", "Certificate principals", "How a client certificate's subject becomes its principal, as Kafka's ssl.principal.mapping.rules: RULE:pattern/replacement/[L|U] and DEFAULT; its common name unless given.", "Stream", {}, "RULE:^CN=([^,]+),.*$/$1/L,DEFAULT"},
    {"--dns", "L", "text", "DNS runtime", "The dns runtime whose entrance's certificate the Kafka ports present under --tls when no --cert is given.", "Stream", {}, "ns"},
    {"--replicas", "L", "int", "Replicas", "Copies of a topic made without saying how many; 1 on a stream of one node.", "Stream", {}, "1"},
    {"--topics", "L", "path", "Declared topics", "A file of topics, `topic <name> [setting=value …]` a line, made and changed to match at start and whenever it changes; a topic goes only with the word delete.", "Stream", {}, "/etc/socketley/stream.topics"},
    {"--auto-create", "L", "switch", "Auto-create topics", "Make a topic the first time a client names it.", "Stream"},
    {"--max-bytes", "L", "size", "Quota", "The most bytes the logs hold before a produce is refused.", "Stream", {}, "500G"},
    {"--storage", "L", "text", "Tier bucket", "Where sealed segments of topics with remote.storage.enable=true go: a storage runtime and a bucket, or a URL and one.", "Stream", {}, "files/stream"},
    {"--credentials", "L", "path", "Tier credentials", "The file the tier bucket's requests are signed with: access_key and secret_key, or a storage's ACCESS:SECRET line.", "Stream", {}, "/etc/socketley/stream.creds"},
    {"--scrub", "L", "duration", "Scrub", "How long a pass over every sealed segment takes, each batch's CRC checked, so a disk that rots is found before a reader is; a failure is said in the log and as stream.storage.corrupt.", "Stream", {}, "7d"},
    {"--client-metrics", "L", "text", "Client metrics", "The metrics runtime (with --receive) Kafka clients' own metrics go to, as kafka-client-metrics.sh subscriptions ask for them (KIP-714).", "Stream", {}, "metrics"},
    {"--amqp", "L", "int", "AMQP port", "AMQP 0-9-1 on this port: a queue is the topic amqp.<vhost>.<queue> and its share group, read by Kafka clients too.", "Stream", {}, "5672"},
    {"--nats", "L", "int", "NATS port", "NATS and JetStream on this port: a JetStream stream is the topic nats.<stream>, read by Kafka clients too.", "Stream", {}, "4222"},
    {"--replicate", "L", "text", "Mirror sources", "Kafka-compatible clusters topics with mirror=<source>:<topic> copy from, with the same offsets: name=host:port, comma-separated.", "Stream", {}, "branch=branch.example.com:9092"},
    {"--replicate-key", "L", "path", "Mirror credentials", "A line a source: <name> mechanism=PLAIN|SCRAM-SHA-256|SCRAM-SHA-512 user= password= [tls=true] [ca=].", "Stream", {}, "/etc/socketley/stream.mirrors"},
    {"--cache", "L", "size", "Tier cache", "Disk for pieces read back from the tier bucket; the least recently read go first.", "Stream", {}, "1G"},
    {"--max-packet", "L", "size", "Max request", "The largest request a client may send; 100M unless given.", "Stream", {}, "100M"},
    {"--fsync", "L", "choice", "Sync to disk", "When an answered produce is on the disk: always before the answer, every --fsync-interval, or never.", "Durability", "always,interval,never"},
    {"--fsync-interval", "L", "duration", "Sync every", "How often --fsync interval syncs to disk.", "Durability", {}, "1s"},
    {"--group-delay", "L", "duration", "Group delay", "How long a new consumer group waits for more members before its first assignment; 3s unless given.", "Stream", {}, "0s"},

    // ── mesh ────────────────────────────────────────────────────────────────
    {"--mode", "N", "choice", "Role", "The coordination nodes join and keep a link to, a node: a Linux machine in the network, or a relay of its own that carries packets between nodes.", "Mesh", "control,node,relay"},
    {"--udp-relay", "N", "text", "UDP relay ports", "The UDP ports a relay carries on for two nodes that can both send UDP to it but find no way to each other, two ports a pair.", "Mesh", {}, "41700-41899"},
    {"--region", "N", "text", "Region", "Where a relay stands, a name nodes and people tell relays apart by.", "Mesh", {}, "fra"},
    {"--idp", "N", "text", "Identity provider", "The idp runtime whose signed-in people join their machines with `socketley mesh join`.", "Mesh", {}, "auth"},
    {"--idp-audience", "N", "list", "Token clients", "The idp's clients whose access tokens a join takes; socketley unless given.", "Mesh", {}, "socketley"},
    {"--prefixes", "N", "list", "Ranges", "The network's ranges: one of 100.64.0.0/10 and one unique local IPv6; a random /16 and /64 unless given.", "Mesh", {}, "100.71.0.0/16, fd7a:115c:a1e0:ab12::/64"},
    {"--key-expiry", "N", "duration", "Key expiry", "How long a node's key holds before it signs in again, 0 for ever; 180d unless given.", "Mesh", {}, "180d"},
    {"--device-approval", "N", "switch", "Device approval", "A new node waits until an admin approves it.", "Mesh"},
    {"--to", "N", "text", "Coordination", "The coordination a node or a relay dials, and the one another coordination joins, https:// or http://; its key comes with --join.", "Mesh", {}, "https://mesh.example.com"},
    {"--join", "N", "text", "Join credential", "The token `socketley mesh join` asked for, or a key `socketley <mesh> key create` printed (with --control for another coordination); used once.", "Mesh", {}, "k1a2b3c.Xw3....Ab9..."},
    {"--hostname", "N", "text", "Name", "The node's name in the network; the machine's unless given.", "Mesh", {}, "nas"},
    {"--interface", "N", "text", "Interface", "The node's WireGuard interface; sl-<name> unless given.", "Mesh", {}, "sl-home"},
    {"--advertise-routes", "N", "list", "Routes offered", "The prefixes behind this node it carries for the network, once an admin approves them.", "Mesh", {}, "192.168.10.0/24"},
    {"--accept-routes", "N", "switch", "Take routes", "The node takes the routes other nodes offer.", "Mesh"},
    {"--advertise-exit-node", "N", "switch", "Exit node", "The node carries to the internet what those who choose it send, once an admin approves it.", "Mesh"},
    {"--exit-node", "N", "text", "Through exit node", "The node everything this one sends leaves through, or the nearest of up to four, or none; the network it stands in is not reached meanwhile.", "Mesh", {}, "home"},
    {"--kernel-wireguard", "N", "switch", "Kernel WireGuard", "The node's WireGuard is the kernel's interface rather than socketley's own over a TUN with the segmentation offloads.", "Mesh"},
    {"--flow-logs", "N", "switch", "Flow logs", "The node logs who it spoke with over the network, a line a minute for each peer, port and direction, with the bytes each way.", "Mesh"},
    {"--anycast", "N", "list", "Anycast", "Runtimes of this daemon (a resolver with --health) whose address the node offers the network as a route while each is up; several nodes offering one address make it an anycast address.", "Mesh", {}, "fleetdns"},
    {"--dns", "N", "text", "DNS runtime", "The coordination's dns runtime of this daemon: its resolver, where its --recursion takes the mesh, is the members' server for every name that is not the network's.", "Mesh", {}, "names"},
    {"--exit-node-lan", "N", "switch", "LAN beside exit node", "With an exit node in use, the network the machine stands in is still reached directly: the printer in the room.", "Mesh"},
    {"--no-snat", "N", "switch", "No SNAT", "A router leaves its packets' sources as they are, for two sites that route to each other.", "Mesh"},
    {"--notify-targets", "N", "path", "Event targets", "Who is told of what happens in the network: a device that waits for approval, a key about to end, a router gone, rules refused.", "Mesh", {}, "/etc/socketley/mesh-targets"},
    {"--no-dns", "N", "switch", "No DNS", "The node leaves the system's DNS as it is; its stub answers on its mesh addresses all the same.", "Mesh"},
    {"--stun", "N", "int", "STUN port", "The UDP port, on every address, where nodes learn the address and port their NAT gives them; 3478 unless given, 0 for none.", "Mesh", {}, "3478"},
    {"--mtu", "N", "int", "MTU", "The interface's MTU; 1280, which every path carries, unless given.", "Mesh", {}, "1280"},
    {"--tags", "N", "list", "Tags", "The tags a node asks for, tag:<name> each.", "Mesh", {}, "tag:server"},
    {"--acl", "N", "path", "Access rules", "Who may reach which device on which port: a policy file in Tailscale's format (HuJSON), read again when it changes; without one every device reaches every other.", "Mesh", {}, "/etc/socketley/mesh.hujson"},
    {"--hub", "N", "text", "Hub", "The host:port static members reach this node at, which makes it their hub.", "Mesh", {}, "vps.example.com:41641"},

    // ── web ─────────────────────────────────────────────────────────────────
    {"--root", "W", "path", "Document root", "The directory whose files are the site. Required.", "Web", {}, "/var/www/html"},
    {"--index", "W", "text", "Index page", "The file a directory's address is answered with, index.html unless given.", "Web", {}, "index.html"},
    {"--fallback", "W", "text", "Fallback page", "The page an address with no file is given, with 200, as a single-page app routes; 404.html, if there, otherwise.", "Web", {}, "index.html"},
    {"--backend", "W", "text", "PHP server", "The FastCGI server a .php file under --root is run by: fastcgi://unix:/path or fastcgi://a.b.c.d:port.", "Web", {}, "fastcgi://unix:/run/php/php-fpm.sock"},
    {"--fastcgi-root", "W", "path", "Server's root", "--root as the FastCGI server sees it, when that is another path (a container).", "Web", {}, "/var/www/html"},
    {"--lua-pages", "W", "switch", "Lua pages", "Run a .lua file under --root as a page, which answers its own address, rather than serving it.", "Web"},
    {"--scrape", "R", "path", "Scrape", "The targets it scrapes, a line each: name url, then every=, timeout= or labels.", "Metrics", {}, "/etc/socketley/metrics.targets"},
    {"--every", "R", "duration", "Every", "How often a sample is taken; a target's every= takes the place of it.", "Metrics", {}, "10s"},
    {"--keep", "R", "duration", "Keep", "How long the raw samples are kept.", "Metrics", {}, "30d"},
    {"--downsample", "R", "text", "Tiers", "Coarser tiers kept for longer, as step:keep pairs separated by commas, or none.", "Metrics", {}, "5m:1y,1h:5y"},
    {"--max-series", "R", "int", "Max series", "The most series it keeps; a new one past it is refused and counted.", "Metrics", {}, "200000"},
    {"--query-timeout", "R", "duration", "Query timeout", "How long one query may hold the runtime's loop before it is ended.", "Metrics", {}, "5s"},
    {"--durable", "R", "switch", "Durable", "Log every sample as it comes, so a crash loses none.", "Metrics"},
    {"--no-local", "R", "switch", "No local feed", "Leave this daemon's own series out.", "Metrics"},
    {"--local", "R", "switch", "Local feed", "This daemon's own series, taken without text; the default.", "Metrics", {}, {}, {}, true},
    {"--keys", "R", "path", "Keys", "Service keys Grafana or a script sends as Bearer or Basic, one name and secret per line.", "Metrics", {}, "/etc/socketley/metrics.keys"},
    {"--idp", "R", "text", "Identity provider", "The idp runtime whose sign-ins and access tokens may read it.", "Metrics", {}, "auth"},
    {"--idp-audience", "R", "list", "Token clients", "The idp's clients whose access tokens it takes.", "Metrics", {}, "grafana"},
    {"--rules", "R", "path", "Rules", "Recording and alerting rules laid over the built-in ones, a rule a line.", "Rules", {}, "/etc/socketley/metrics.rules"},
    {"--notify", "R", "list", "Notify", "Where the daemon's own alerts go: webhook, mail and events, or none.", "Rules", {}, "webhook,events"},
    {"--logs", "RD", "switch", "Logs", "Keep every line the daemon and its runtimes log, queried with LogQL as Grafana queries Loki; a resolver's, a line each question (its default).", "Logs"},
    {"--no-logs", "RD", "switch", "No logs", "Keep no log lines; a metrics runtime's default.", "Logs", {}, {}, {}, true},
    {"--logs-keep", "RD", "duration", "Keep logs", "How long the log lines are kept (a resolver's: 7d).", "Logs", {}, "14d"},
    {"--receive", "R", "switch", "Take remote_write", "Store what a Prometheus or agent sends to /api/v1/write, with a key or an admin's token when guarded.", "Metrics"},
    {"--statsd", "R", "int", "StatsD port", "StatsD and DogStatsD lines on this UDP port, added up as statsd_exporter does and stored at every --every.", "Metrics", {}, "8125"},
    {"--archive", "R", "text", "Archive", "An S3 bucket every finished block is copied to, so it outlives --keep.", "Archive", {}, "https://s3.example.com/metrics/home"},
    {"--archive-credentials", "R", "path", "Archive keys", "A file with the bucket's access_key and secret_key, in the form sync reads.", "Archive", {}, "/etc/socketley/metrics.s3"},

    // ── sql ─────────────────────────────────────────────────────────────────
    {"--protocol", "Q", "choice", "Protocol", "What the port speaks; postgres alone for now.", "SQL", "postgres"},
    {"--users", "Q", "path", "Users", "The client accounts, as `socketley sql passwd` writes them: a scrypt hash and the SCRAM fields.", "SQL", {}, "/etc/socketley/pg.users"},
    {"--idp", "Q", "text", "Identity provider", "The idp runtime whose access tokens sign clients in, given as the password over TLS or the unix socket.", "SQL", {}, "auth"},
    {"--idp-audience", "Q", "list", "Token clients", "The idp's clients whose access tokens it takes.", "SQL", {}, "psql"},
    {"--rules", "Q", "path", "Rules", "Rules by statement: refuse, route, timeout, log; the first that matches wins, read again when it changes.", "SQL", {}, "/etc/socketley/pg.rules"},
    {"--query-timeout", "Q", "duration", "Query timeout", "The longest a statement may run, its waits for locks and pages included; 0 for no bound.", "SQL", {}, "30s"},
    {"--slow", "Q", "duration", "Slow log", "Statements that take longer are logged with their fingerprint; 1s unless given, 0 for none.", "SQL", {}, "1s"},
    {"--audit", "Q", "choice", "Audit", "Statements as records to --notify-targets (a stream topic such as stream://events/sql.audit): all of them, or those the rules refused.", "SQL", "all,refused"},
    {"--notify-targets", "Q", "path", "Event targets", "Where the audit records go: webhooks and other runtimes, one `name url` per line.", "SQL", {}, "/etc/socketley/sql.targets"},
    {"--anonymous", "Q", "switch", "Anonymous", "Let clients on the unix socket or the loopback in without a password; only where no one else reaches them.", "SQL"},
    {"--dir", "Q", "path", "Directory", "Where the databases live; <state>/sql/<name> unless given.", "Database", {}, "/var/lib/socketley/sql/app"},
    {"--cache", "Q", "size", "Cache", "The pages kept in memory; 256M unless given.", "Database", {}, "256M"},
    {"--max-tx-bytes", "Q", "size", "Transaction memory", "The memory the open transactions' changes may hold together; past an eighth a transaction moves its changes to pages and keeps their keys; half the machine's unless given.", "Database", {}, "4G"},
    {"--max-prepared-transactions", "Q", "int", "Prepared transactions", "How many transactions PREPARE TRANSACTION may hold at once for a later COMMIT PREPARED; 0, Postgres' default, refuses it.", "Database", {}, "64"},
    {"--max-bytes", "Q", "size", "Quota", "The disk the databases may take before a write is refused; no bound unless given.", "Database", {}, "100G"},
    {"--archive", "Q", "text", "Archive", "An S3 bucket each database's log and base backups are copied to, for `backup` and `restore`.", "Archive", {}, "https://s3.example.com/sql/app"},
    {"--nodes", "Q", "path", "Cluster nodes", "A file of the cluster's nodes, voters and key: each database is a Raft group over them, a commit answered once most of them hold it.", "Cluster", {}, "/etc/socketley/sql.nodes"},
    {"--archive-credentials", "Q", "path", "Archive keys", "A file with the bucket's access_key and secret_key, in the form sync reads.", "Archive", {}, "/etc/socketley/sql.s3"},
    {"--web", "Q", "int", "Studio and changes port", "HTTP on 127.0.0.1 behind the entrance: the studio at / (browse, edit and design the databases, signed in with an account of --users) and /_changes, each committed row change as a server-sent event.", "Changes", {}, "5480"},
    {"--keys", "Q", "path", "Keys", "Keys a reader of /_changes sends as Authorization: Bearer, one name and secret per line.", "Changes", {}, "/etc/socketley/sql.keys"},
    {"--fsync", "Q", "choice", "Sync to disk", "always answers a commit once it is on the disk; interval and never once it is written, so a power loss can take the last ones.", "Durability", "always,interval,never"},

    // ── shield ──────────────────────────────────────────────────────────────
    {"--interface", "G", "list", "Interfaces", "The interfaces its XDP program drops banned addresses on, before the kernel's stack; none unless given, which leaves the bans to each runtime's accept.", "Shield", {}, "eth0"},
    {"--blocklist", "G", "list", "Block lists", "Files and https:// addresses of networks it bans: Spamhaus DROP, the Tor exit list, ipdeny zones or one CIDR a line; fetched again daily.", "Shield", {}, "https://www.spamhaus.org/drop/drop.txt"},
    {"--allowlist", "G", "list", "Allow lists", "Files and https:// addresses of networks it never bans, whatever a report or a list says.", "Shield", {}, "/etc/socketley/office.txt"},
    {"--nodes", "G", "path", "Shield nodes", "A file of the other shields it shares bans with: self, node <name> <host:port> <node host:port> [ca=] and key lines.", "Shield", {}, "/etc/socketley/shield.nodes"},

    // ── mqtt ────────────────────────────────────────────────────────────────
    {"--users", "M", "path", "Users", "Password accounts, one user:hash per line, as `socketley mqtt passwd` writes them.", "MQTT", {}, "/etc/socketley/mqtt.users"},
    {"--idp", "M", "text", "Identity provider", "The idp runtime whose access tokens sign clients in, given as the password; a connection ends with its sign-in.", "MQTT", {}, "auth"},
    {"--idp-audience", "M", "list", "Token clients", "The idp's clients whose access tokens it takes; a token of any other is refused.", "MQTT", {}, "spa"},
    {"--acl", "M", "path", "Access rules", "Who may publish and subscribe to what: user, topic and pattern lines, read again when it changes.", "MQTT", {}, "/etc/socketley/mqtt.acl"},
    {"--anonymous", "M", "switch", "Anonymous", "Let clients in without credentials, as the access rules allow.", "MQTT"},
    {"--routes", "M", "path", "Topic rules", "Where messages go besides their subscribers: a cache, a db, a storage, a server or another broker.", "MQTT", {}, "/etc/socketley/mqtt.routes"},
    {"--ws", "M", "int", "WebSocket port", "A port browsers reach the broker on over WebSocket.", "MQTT", {}, "8083"},
    {"--origins", "M", "list", "Web origins", "Other web origins whose pages may open a WebSocket to it, each whole as a browser sends it (never null); * for any.", "MQTT", {}, "https://app.example.com"},
    {"--persistent", "M", "path", "Persist to", "The file sessions and retained messages are kept in across restarts, an absolute path; --persistent alone keeps it under the state directory.", "MQTT", {}, "/var/lib/socketley/mqtt/broker.snapshot"},
    {"--persistent-interval", "M", "duration", "Write every", "How often what changed reaches that file.", "MQTT", {}, "1s"},
    {"--max-packet", "M", "size", "Max packet", "The largest packet a client may send; 256K unless given.", "MQTT limits", {}, "256K"},
    {"--session-expiry", "M", "duration", "Session expiry", "The longest a session outlives its connection; 1d unless given.", "MQTT limits", {}, "1d"},
    {"--session-queue", "M", "int", "Session queue", "Messages kept for one session while its client is away; 1000 unless given.", "MQTT limits", {}, "1000"},
    {"--retained-max", "M", "size", "Retained bytes", "The most bytes retained messages take; 64M unless given.", "MQTT limits", {}, "64M"},
    {"--queue-max", "M", "size", "Queued bytes", "The most bytes the messages kept for one owner's sessions take; 64M unless given.", "MQTT limits", {}, "64M"},
    {"--max-sessions", "M", "int", "Max sessions", "The most sessions it keeps, connected or not; 100000 unless given.", "MQTT limits", {}, "100000"},
    {"--keepalive-max", "M", "int", "Max keep alive", "The longest keep alive a client is granted, in seconds; 1200 unless given.", "MQTT limits", {}, "1200"},

    // ── mail ────────────────────────────────────────────────────────────────
    {"--mail-domain", "E", "list", "Mail domains", "The domains whose mail it takes; the zones of --dns where none is given.", "Mail", {}, "example.com"},
    {"--dns", "E", "text", "DNS runtime", "The dns runtime whose zones are its domains, given their MX, SPF, DKIM and DMARC records.", "Mail", {}, "ns"},
    {"--hostname", "E", "text", "Host name", "The name it greets with and its MX records name; mail.<first domain> unless given.", "Mail", {}, "mail.example.com"},
    {"--search-builtin", "ETI", "switch", "Built-in search index", "Keep a search index of its own data in its process, which searches read instead of the data: mail each user's messages, for IMAP SEARCH and JMAP; storage each library's names, for the web interface's search; idp the accounts, for its people search. Off unless given; it wins over --search.", "Mail"},
    {"--search", "ETI", "text", "Search runtime", "The search runtime this runtime's changes go to, whose --schema line (source=mail://, storage://, idp://) decides how they are indexed. Rests while --search-builtin is given.", "Mail", {}, "find"},
    {"--spool-shared", "E", "switch", "Shared spool", "Keep every queued message in the --storage runtime too, so the node that runs this mail next delivers it.", "Mail"},
    {"--no-reply", "E", "switch", "No-reply sender", "Send as no-reply@<domain> where no sender is said, and take no mail to that address.", "Mail"},
    {"--idp", "E", "text", "Identity provider", "The idp runtime whose users have mailboxes here and sign in; a session ends once its account no longer stands.", "Mail", {}, "auth"},
    {"--idp-audience", "E", "list", "Token clients", "The idp's clients whose access tokens it takes; a token of any other is refused.", "Mail", {}, "spa"},
    {"--storage", "E", "text", "Mailboxes", "The storage runtime, and bucket, the mailboxes are kept in.", "Mail", {}, "files/mail"},
    {"--users", "E", "path", "Users", "Accounts that sign in to send, one user:hash per line, as `socketley mqtt passwd` writes them; a changed line ends its sessions.", "Mail", {}, "/etc/socketley/mail.users"},
    {"--aliases", "E", "path", "Aliases", "Addresses it accepts besides the users', one `address target` per line.", "Mail", {}, "/etc/socketley/mail.aliases"},
    {"--relay", "E", "text", "Smarthost", "Send all mail for elsewhere through this server, smtp[s]://[user:password@]host[:port].", "Mail", {}, "smtps://user:pw@smtp.example.net"},
    {"--submission", "E", "int", "Submission port", "A port users send from with STARTTLS and a password.", "Mail ports", {}, "587"},
    {"--submissions", "E", "int", "Submission over TLS", "A port users send from over TLS from the first byte.", "Mail ports", {}, "465"},
    {"--imap", "E", "int", "IMAP port", "A port mail clients read the mailboxes on.", "Mail ports", {}, "143"},
    {"--imaps", "E", "int", "IMAP over TLS", "A port mail clients read the mailboxes on over TLS.", "Mail ports", {}, "993"},
    {"--sieve", "E", "int", "ManageSieve port", "A port users put their Sieve filters on, over STARTTLS.", "Mail ports", {}, "4190"},
    {"--dnsbl", "E", "text", "DNS blocklists", "Zones listing addresses whose mail is refused when they connect.", "Mail limits", {}, "zen.spamhaus.org"},
    {"--pop3", "E", "int", "POP3 port", "A port mail clients fetch the INBOX on with POP3.", "Mail ports", {}, "110"},
    {"--pop3s", "E", "int", "POP3 over TLS", "A port mail clients fetch the INBOX on over TLS.", "Mail ports", {}, "995"},
    {"--jmap", "E", "int", "JMAP port", "A port mail clients and web apps read and send mail on with JMAP.", "Mail ports", {}, "8443"},
    {"--web", "E", "int", "Webmail port", "A port for webmail and JMAP over plain HTTP on 127.0.0.1, which the entrance reaches by --domain.", "Mail ports", {}, "9480"},
    {"--lmtp", "E", "int", "LMTP port", "A port a mail server on this machine hands mail for the mailboxes to.", "Mail ports", {}, "24"},
    {"--mta-sts-port", "E", "int", "MTA-STS port", "An HTTPS port the MTA-STS policy of its domains is served on.", "Mail ports", {}, "443"},
    {"--greylist", "E", "duration", "Greylist delay", "Ask a sender, recipient and network seen for the first time to retry after this long.", "Mail limits", {}, "5m"},
    {"--rspamd", "E", "text", "Rspamd", "The Rspamd a stranger's mail is scored by, http://host:port.", "Mail limits", {}, "http://127.0.0.1:11333"},
    {"--recipient-delimiter", "E", "text", "Subaddress delimiter", "What divides a user from a tag, user+tag; none for no tags.", "Mail", {}, "+"},
    {"--reports", "E", "switch", "Send reports", "Send the DMARC and TLS reports other domains ask for.", "Mail", {}, ""},
    {"--refuse-attachments", "E", "list", "Refused attachments", "Attachment extensions refused in mail from elsewhere: default for programs, scripts and macro documents, or none.", "Mail", {}, "default"},
    {"--clamav", "E", "text", "ClamAV", "The clamd every message from elsewhere is scanned by, host:port or its socket.", "Mail", {}, "127.0.0.1:3310"},
    {"--dmarc-policy", "E", "choice", "DMARC policy", "What its DMARC record asks of mail that fails its checks; quarantine unless given.", "Mail", "none,quarantine,reject"},
    {"--bimi", "E", "text", "BIMI logo", "The https URL of its SVG logo, and after a comma its mark certificate's, for the BIMI record.", "Mail", {}, "https://example.com/logo.svg"},
    {"--dmarc-rua", "E", "text", "DMARC reports to", "Where other servers send DMARC reports of its domains: the rua= it publishes.", "Mail", {}, "dmarc@example.com"},
    {"--tls-rpt", "E", "text", "TLS reports to", "Where other servers send TLS reports of its domains (RFC 8460).", "Mail", {}, "tlsrpt@example.com"},
    {"--mta-sts", "E", "text", "MTA-STS mode", "Publish an MTA-STS policy of this mode for its domains: enforce or testing.", "Mail", {}, "enforce"},
    {"--default-quota", "E", "size", "Default quota", "How much a mailbox may hold when its user has no mail_quota of their own.", "Mail limits", {}, "1G"},
    {"--quota-warn", "E", "int", "Quota warning", "At what percent of the quota a user is warned, once; 0 for never.", "Mail limits", {}, "90"},
    {"--arc-trust", "E", "text", "ARC forwarders", "Forwarders whose ARC seal lets mail that fails DMARC through.", "Mail", {}, "lists.example.org"},
    {"--dkim-next", "E", "text", "Next DKIM selector", "A DKIM key made and published before it signs, for rotation.", "Mail", {}, "skl2"},
    {"--notify-targets", "E", "path", "Event targets", "Who is told of each message stored in a mailbox: webhooks and other runtimes, one `name url` per line.", "Mail", {}, "/etc/socketley/mail.targets"},
    {"--max-size", "E", "size", "Max message", "The largest message taken; 25M unless given.", "Mail limits", {}, "25M"},
    {"--max-recipients", "E", "int", "Max recipients", "The most recipients of one message; 100 unless given.", "Mail limits", {}, "100"},
    {"--autoexpunge", "E", "duration", "Empty Junk and Trash", "How long a message stays in Junk or Trash before it is gone; never unless given.", "Mail limits", {}, "30d"},
    {"--queue-lifetime", "E", "duration", "Queue lifetime", "How long a message is tried before it is bounced; 5d unless given.", "Mail limits", {}, "5d"},
    {"--dkim-selector", "E", "text", "DKIM selector", "The selector its DKIM key is published under; skl unless given.", "Mail", {}, "skl"},
};

}   // namespace

// The key `show` and `import` name a flag's value by in a runtime's state, the dashboard's to read and write.
struct state_key_row
{
    std::string_view flag, key;
};
constexpr state_key_row state_keys[] = {
    {"-p", "port"},
    {"--scrape", "scrape"},
    {"--keep", "keep"},
    {"--downsample", "downsample"},
    {"--max-series", "max_series"},
    {"--query-timeout", "query_timeout"},
    {"--apis", "apis"},
    {"--durable", "durable"},
    {"--no-local", "no_local"},
    {"--rules", "rules"},
    {"--archive", "archive"},
    {"--logs", "logs"},
    {"--logs-keep", "logs_keep"},
    {"--archive-credentials", "archive_credentials"},
    {"--receive", "receive"},
    {"--statsd", "statsd"},
    {"-g", "group"},
    {"--lua", "lua_script"},
    {"--lua-ffi", "lua_ffi"},
    {"--bind", "bind"},
    {"--listen", "listen"},
    {"--shards", "shards"},
    {"--domain", "domain"},
    {"--no-name-check", "no_name_check"},
    {"--cpus", "cpus"},
    {"--tls", "tls"},
    {"--cert", "cert_path"},
    {"--key", "key_path"},
    {"--ca", "ca_path"},
    {"--acme", "acme_domains"},
    {"--acme-email", "acme_email"},
    {"--max-connections", "max_connections"},
    {"--rate-limit", "rate_limit"},
    {"--global-rate-limit", "global_rate_limit"},
    {"--memory", "memory"},
    {"--cpu", "cpu"},
    {"--idle-timeout", "idle_timeout"},
    {"--congestion", "congestion"},
    {"--read-buffer", "read_buffer"},
    {"--write-buffer", "write_buffer"},
    {"--drain", "drain"},
    {"--reconnect", "reconnect"},
    {"--connections", "connections"},
    {"--log", "log_file"},
    {"-w", "write_file"},
    {"-b", "bash_output"},
    {"-bp", "bash_prefix"},
    {"-bt", "bash_timestamp"},
    {"--send-to", "send_to"},
    {"--udp", "udp"},
    {"--http", "http_dir"},
    {"--http-cache", "http_cache"},
    {"--no-inject", "no_inject"},
    {"--master-pw", "master_pw"},
    {"--cache", "cache_name"},
    {"-u", "upstreams"},
    {"-t", "target"},
    {"--backend", "backends"},
    {"--protocol", "protocol"},
    {"--strategy", "strategy"},
    {"--auth", "auth"},
    {"--redirect-https", "redirect_https"},
    {"--backend-timeout", "backend_timeout"},
    {"--retry", "retry_count"},
    {"--retry-all", "retry_all"},
    {"--health-check", "health_check"},
    {"--health-interval", "health_interval"},
    {"--health-path", "health_path"},
    {"--root", "root"},
    {"--fastcgi-root", "fastcgi_root"},
    {"--index", "index"},
    {"--fallback", "fallback"},
    {"--partitions", "partitions"},
    {"--auto-create", "auto_create"},
    {"--replicas", "replicas"},
    {"--principal-rules", "principal_rules"},
    {"--nats", "nats"},
    {"--client-metrics", "client_metrics"},
    {"--scrub", "scrub"},
    {"--amqp", "amqp"},
    {"--topics", "topics"},
    {"--lua-pages", "lua_pages"},
    {"--compress", "compress"},
    {"--health-threshold", "health_threshold"},
    {"--circuit-threshold", "circuit_threshold"},
    {"--circuit-timeout", "circuit_timeout"},
    {"--client-ca", "mesh_client_ca"},
    {"--client-cert", "mesh_client_cert"},
    {"--client-key", "mesh_client_key"},
    {"--persistent", "persistent_path"},
    {"--persistent-interval", "persistent_interval"},
    {"--maxmemory", "max_memory"},
    {"--eviction", "eviction"},
    {"--resp", "resp_forced"},
    {"--replicate", "replicate_target"},
    {"--public", "public"},
    {"--cluster", "cluster"},
    {"--no-cluster", "no_cluster"},
    {"--dir", "dir"},
    {"--credentials", "credentials"},
    {"--access-key", "access_key"},
    {"--secret-key", "secret_key"},
    {"--anonymous", "anonymous"},
    {"--website-domain", "website_domain"},
    {"--tls-offloaded", "tls_offloaded"},
    {"--max-bytes", "max_bytes"},
    {"--max-tx-bytes", "max_tx_bytes"},
    {"--max-prepared-transactions", "max_prepared_transactions"},
    {"--fsync", "fsync"},
    {"--sync", "sync"},
    {"--fsync-interval", "fsync_interval"},
    {"--group-delay", "group_delay"},
    {"--scrub", "scrub"},
    {"--compress", "compress"},
    {"--mpu-expire", "mpu_expire"},
    {"--sse-key-file", "sse_key_file"},
    {"--acls", "acls"},
    {"--notify-targets", "notify_targets"},
    {"--replication-targets", "replication_targets"},
    {"--tiers", "tiers"},
    {"--smb", "smb"},
    {"--nfs", "nfs"},
    {"--sftp", "sftp"},
    {"--ftp", "ftp"},
    {"--ftps", "ftps"},
    {"--shares", "shares"},
    {"--clamav", "clamav"},
    {"--federation", "federation"},
    {"--nodes", "nodes"},
    {"--zone", "zones"},
    {"--publish", "publish"},
    {"--proxy", "proxy"},
    {"--transfer", "transfer"},
    {"--notify", "notify"},
    {"--rrl", "rrl"},
    {"--dnssec", "dnssec"},
    {"--recursion", "recursion"},
    {"--blocklist", "blocklist"},
    {"--allowlist", "allowlist"},
    {"--block-answer", "block_answer"},
    {"--dot", "dot"},
    {"--doq", "doq"},
    {"--policy", "policy"},
    {"--trust-anchor", "trust_anchor"},
    {"--local-root", "local_root"},
    {"--dot-probe", "dot_probe"},
    {"--health", "health"},
    {"--mdns", "mdns"},
    {"--dnstap", "dnstap"},
    {"--dns64", "dns64"},
    {"--doh", "doh"},
    {"--clients", "clients"},
    {"--issuer", "issuer"},
    {"--cookie-domain", "cookie_domain"},
    {"--resources", "resources"},
    {"--ssh-ca", "ssh_ca"},
    {"--kerberos", "kerberos"},
    {"--user-verification", "user_verification"},
    {"--providers", "providers"},
    {"--to", "to"},
    {"--join", "join"},
    {"--offer", "offer"},
    {"--forward", "forward"},
    {"--idp", "idp"},
    {"--idp-audience", "idp_audience"},
    {"--schema", "schema"},
    {"--keys", "keys"},
    {"--origins", "origins"},
    {"--replicate-key", "replicate_key"},
    {"--backup-dir", "backup_dir"},
    {"--backup-every", "backup_every"},
    {"--backup-keep", "backup_keep"},
    {"--storage", "storage"},
    {"--prefix", "prefix"},
    {"--exclude", "exclude"},
    {"--every", "every"},
    {"--repositories", "repositories"},
    {"--users", "users"},
    {"--slow", "slow"},
    {"--audit", "audit"},
    {"--acl", "acl"},
    {"--routes", "routes"},
    {"--ws", "ws_port"},
    {"--max-packet", "max_packet"},
    {"--session-expiry", "session_expiry"},
    {"--session-queue", "session_queue"},
    {"--retained-max", "retained_max"},
    {"--queue-max", "queue_max"},
    {"--max-sessions", "max_sessions"},
    {"--keepalive-max", "keepalive_max"},
    {"--mail-domain", "mail_domain"},
    {"--dns", "dns"},
    {"--hostname", "hostname"},
    {"--prefixes", "prefixes"},
    {"--key-expiry", "key_expiry"},
    {"--device-approval", "device_approval"},
    {"--interface", "interface"},
    {"--shield", "shield"},
    {"--challenge", "challenge"},
    {"--mtu", "mtu"},
    {"--stun", "stun"},
    {"--no-dns", "no_dns"},
    {"--advertise-routes", "advertise_routes"},
    {"--accept-routes", "accept_routes"},
    {"--no-snat", "no_snat"},
    {"--advertise-exit-node", "advertise_exit_node"},
    {"--exit-node", "exit_node"},
    {"--exit-node-lan", "exit_node_lan"},
    {"--anycast", "anycast"},
    {"--flow-logs", "flow_logs"},
    {"--kernel-wireguard", "kernel_wireguard"},
    {"--region", "region"},
    {"--udp-relay", "udp_relay"},
    {"--tags", "tags"},
    {"--hub", "hub"},
    {"--no-reply", "no_reply"},
    {"--spool-shared", "spool_shared"},
    {"--search-builtin", "search_builtin"},
    {"--search", "search_runtime"},
    {"--aliases", "aliases"},
    {"--relay", "relay"},
    {"--submission", "submission"},
    {"--submissions", "submissions"},
    {"--imap", "imap"},
    {"--imaps", "imaps"},
    {"--sieve", "sieve"},
    {"--dnsbl", "dnsbl"},
    {"--pop3", "pop3"},
    {"--pop3s", "pop3s"},
    {"--jmap", "jmap"},
    {"--web", "web"},
    {"--lmtp", "lmtp"},
    {"--mta-sts-port", "mta_sts_port"},
    {"--greylist", "greylist"},
    {"--rspamd", "rspamd"},
    {"--recipient-delimiter", "recipient_delimiter"},
    {"--reports", "reports"},
    {"--dmarc-rua", "dmarc_rua"},
    {"--dmarc-policy", "dmarc_policy"},
    {"--refuse-attachments", "refuse_attachments"},
    {"--clamav", "clamav"},
    {"--bimi", "bimi"},
    {"--tls-rpt", "tls_rpt"},
    {"--mta-sts", "mta_sts"},
    {"--default-quota", "default_quota"},
    {"--quota-warn", "quota_warn"},
    {"--arc-trust", "arc_trust"},
    {"--dkim-next", "dkim_next"},
    {"--max-size", "max_size"},
    {"--max-recipients", "max_recipients"},
    {"--queue-lifetime", "queue_lifetime"},
    {"--autoexpunge", "autoexpunge"},
    {"--dkim-selector", "dkim_selector"},
};

// A flag one type keeps under another key than the rest: a cache's access mode, a db's cache size and leader.
std::string_view state_key(const row& r)
{
    if (r.flag == "--mode" && r.types == "K")
        return "cache_mode";
    if (((r.types == "B" || r.types == "Q") && r.flag == "--cache") || (r.types == "B" && r.flag == "--replicate") ||
        (r.types == "H" && r.flag == "--replicate"))
        return r.flag.substr(2);
    if (r.types == "L" && r.flag == "--cache")
        return "tier_cache";
    if (r.types == "L" && (r.flag == "--replicate" || r.flag == "--replicate-key"))
        return r.flag == "--replicate" ? "replicate" : "replicate_key";
    if (r.flag == "--mode")
        return "mode";
    for (const state_key_row& k : state_keys)
        if (k.flag == r.flag)
            return k.key;
    return {};
}

namespace
{

// The flags whose value is the secret itself; test_dashboard_fleet holds a runtime's --secret-key out of /api/fleet.
constexpr std::string_view secret_flags[] = {"--master-pw", "--secret-key", "--join"};

}   // namespace

bool is_secret_flag(std::string_view flag)
{
    for (std::string_view f : secret_flags)
        if (f == flag)
            return true;
    return false;
}

std::vector<std::string> redacted(const std::vector<std::string>& args)
{
    std::vector<std::string> out;
    out.reserve(args.size());
    bool hide_next = false, relay_next = false;
    for (const std::string& w : args)
    {
        const size_t eq = w.find('=');
        const std::string_view flag = std::string_view(w).substr(0, eq);
        if (hide_next)
            out.emplace_back("***");
        else if (relay_next)
            out.push_back(mail_redacted_relay(w));
        else if (eq != std::string::npos && w.starts_with("--") && is_secret_flag(flag))
            out.push_back(w.substr(0, eq + 1) + "***");
        else if (eq != std::string::npos && flag == "--relay")
            out.push_back(w.substr(0, eq + 1) + mail_redacted_relay(std::string_view(w).substr(eq + 1)));
        else
            out.push_back(w);
        // A value is never read as the flag before the next value.
        const bool value = hide_next || relay_next;
        hide_next  = !value && is_secret_flag(w);
        relay_next = !value && w == "--relay";
    }
    return out;
}

bool is_path_flag(std::string_view flag)
{
    // An empty argument is no flag, though it equals every row's empty alias.
    if (flag.empty())
        return false;
    for (const row& r : rows)
        if (r.kind == "path" && (r.flag == flag || r.aliases == flag))
            return true;
    return false;
}

namespace
{

// Each type's letter in a row's types, in the order the page lists the types, once for every reader of them.
constexpr std::pair<char, runtime_type> letters[] = {
    {'S', runtime_server}, {'C', runtime_client}, {'P', runtime_proxy}, {'K', runtime_cache},  {'T', runtime_storage},
    {'D', runtime_dns},    {'Y', runtime_sync},   {'I', runtime_idp},   {'B', runtime_db},     {'M', runtime_mqtt},
    {'E', runtime_mail},   {'U', runtime_tunnel}, {'R', runtime_metrics}, {'X', runtime_mcp},
    {'W', runtime_web},    {'L', runtime_stream},
    {'H', runtime_search}, {'N', runtime_mesh}, {'Q', runtime_sql}, {'G', runtime_shield},
};

char letter_of(runtime_type type)
{
    for (const auto& [letter, t] : letters)
        if (t == type)
            return letter;
    return 0;
}

}   // namespace

std::vector<flag_entry> flags_for(runtime_type type)
{
    std::vector<flag_entry> out;
    const char letter = letter_of(type);
    if (!letter)
        return out;
    for (const row& r : rows)
        if (r.types.find(letter) != std::string_view::npos)
            out.push_back({r.flag, r.kind, state_key(r)});
    return out;
}

bool offered(std::string_view flag, runtime_type type)
{
    const char letter = letter_of(type);
    if (!letter || flag.empty())
        return false;
    for (const row& r : rows)
        if ((r.flag == flag || r.aliases == flag) && r.types.find(letter) != std::string_view::npos)
            return true;
    return false;
}

const std::string& json()
{
    static const std::string out = [] {
        std::string o = "{\"types\":[";
        for (size_t i = 0; i < std::size(letters); ++i)
        {
            o += i ? "," : "";
            socketley::json::quote_into(o, type_to_string(letters[i].second));
        }
        o += "],\"flags\":[";
        bool first = true;
        for (const row& r : rows)
        {
            o += first ? "\n" : ",\n";
            first = false;
            o += "{\"flag\":";
            socketley::json::quote_into(o, r.flag);
            o += ",\"types\":[";
            bool f2 = true;
            for (char t : r.types)
            {
                const char* name = "";
                for (const auto& [letter, type] : letters)
                    if (letter == t)
                        name = type_to_string(type);
                o += f2 ? "" : ",";
                f2 = false;
                socketley::json::quote_into(o, name);
            }
            o += "],\"kind\":";
            socketley::json::quote_into(o, r.kind);
            o += ",\"label\":";
            socketley::json::quote_into(o, r.label);
            o += ",\"help\":";
            socketley::json::quote_into(o, r.help);
            o += ",\"section\":";
            socketley::json::quote_into(o, r.section);
            if (!r.choices.empty())
            {
                o += ",\"choices\":";
                socketley::json::quote_into(o, r.choices);
            }
            if (!r.placeholder.empty())
            {
                o += ",\"placeholder\":";
                socketley::json::quote_into(o, r.placeholder);
            }
            if (!r.aliases.empty())
            {
                o += ",\"aliases\":";
                socketley::json::quote_into(o, r.aliases);
            }
            if (const std::string_view k = state_key(r); !k.empty())
            {
                o += ",\"key\":";
                socketley::json::quote_into(o, k);
            }
            if (r.hidden)
                o += ",\"hidden\":true";
            if (is_secret_flag(r.flag))
                o += ",\"secret\":true";
            o += "}";
        }
        o += "\n],\"live\":[";
        bool f3 = true;
        for (std::string_view k : live_config_keys)
        {
            o += f3 ? "" : ",";
            f3 = false;
            socketley::json::quote_into(o, k);
        }
        o += "],\"start_only\":[";
        bool f4 = true;
        for (std::string_view t : start_only_types)
        {
            o += f4 ? "" : ",";
            f4 = false;
            socketley::json::quote_into(o, t);
        }
        o += "]}";
        return o;
    }();
    return out;
}

}   // namespace runtime_schema
