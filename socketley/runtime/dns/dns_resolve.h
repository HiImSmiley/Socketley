#pragma once
// The resolver role of a dns runtime (--recursion, --forward): who may ask, what is answered here, what the lists
// block, the cache, and the resolver of shared/dns driven from the runtime's own ring.
//
// The runtime's own zones are answered before any of this, to anyone, and never from or into the cache; a client
// outside --recursion is answered by the authoritative path alone, so a name outside the zones is REFUSED to it.
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <thread>
#include <unordered_map>
#include <vector>

#include <sys/socket.h>
#include <sys/un.h>

#include "../../shared/ipc/shard_call.h"
#include "../../shared/dns/cache.h"
#include "../../shared/dns/filter.h"
#include "../../shared/dns/message.h"
#include "../../shared/dns/policy.h"
#include "dns_access.h"
#include "../../shared/dns/dnstap.h"
#include "../../shared/dns/query_log.h"
#include "../../shared/dns/resolver.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/net/ip_block.h"
#include "../../shared/net/mdns.h"
#include "../../shared/net/nl_channel.h"
#include "../../shared/net/rate_bucket.h"
#include "../../shared/runtime/latency_histogram.h"
#include "../../shared/util/top_k.h"
#include "../../shared/dns/upstream_pool.h"
#include "dns_zone.h"
#include "../../shared/dns/doq.h"
#include "../../shared/http/h3_client.h"

class dns_instance;
namespace worker_proto { struct verb_call; }

namespace socketley::dns
{

// How a client's question came, which an answer is sized, padded, kept alive and logged by.
enum class transport : uint8_t
{
    udp,
    tcp,
    dot,       // TCP under TLS (RFC 7858)
    doh,       // HTTP (RFC 8484)
    doq,       // QUIC (RFC 9250)
    mailbox,   // the unix datagram socket of daemon.resolver
};
inline bool is_stream(transport t) { return t != transport::udp; }
inline bool is_encrypted(transport t) { return t == transport::dot || t == transport::doh || t == transport::doq; }
const char* transport_name(transport t);

// --forward's value read: `[zone=]target`, comma-separated, a target without a zone going with the zone before it;
// a target is host[:port] (a forwarder, asked with RD) or ns://host[:port] (an authoritative server).
bool parse_forward(std::string_view text, uint16_t default_port, std::vector<forward_rule>& out, std::string& why);
// host:port, [v6]:port or a bare address, `port` when none is given; literal addresses only.
bool parse_server_address(std::string_view s, uint16_t port, server& out);

// What a blocked name is answered with (--block-answer).
struct block_answer
{
    enum class kind : uint8_t { null, nxdomain, nodata, refused, address };
    kind what{kind::null};
    uint8_t addr[16]{};
    int family{0};
};
bool parse_block_answer(std::string_view text, block_answer& out);

// Whether a zone of the machine is one no parent delegates (a special-use name, or a TLD homes and offices use
// without owning: lan, home, corp, ...), answered by its runtime and never validated from the root (dns_trust.cpp).
bool undelegated_zone(std::string_view wire);

class resolve_role final : public resolver_transport
{
public:
    resolve_role(dns_instance& owner, event_loop& loop, io_handler* handler);
    ~resolve_role() override;

    // The role made from the runtime's settings; false with why.
    bool start(std::string& why);
    void stop();
    // A client --recursion names, or one over DoT or DoH that names a device's id, from wherever it is.
    bool admits(const sockaddr_storage& peer, std::string_view device = {}) const
    {
        return m_access.admits(peer) || (!device.empty() && m_policy.device(device));
    }

    enum class outcome : uint8_t
    {
        answered,  // `out` holds the answer, `n` its length
        miss,      // nothing here knows: resolve() it
        dropped,   // nothing goes back
    };
    using later_fn = std::function<void(const uint8_t* msg, size_t len)>;

    // The query `q` from `peer` answered into `out` when it can be now -- from the cache, the special names, the
    // lists, or a refusal -- with no allocation on the way.
    // `device` is the id the client named (DoT's SNI, DoH's path), which may make it a device of the policy.
    outcome serve(const uint8_t* q, size_t len, const sockaddr_storage& peer, transport via, uint8_t* out, size_t cap,
                  size_t& n, std::string_view device = {});
    // A query serve() called a miss resolved, and `later` called with its answer, perhaps before this returns.
    void resolve(const uint8_t* q, size_t len, const sockaddr_storage& peer, transport via, later_fn later,
                 std::string_view device = {});
    // How long a stream connection may stay quiet, which keepalive tells the client (RFC 7828), in seconds.
    void set_idle(uint32_t tcp_secs, uint32_t dot_secs) { m_idle_tcp = tcp_secs; m_idle_dot = dot_secs; }
    // The query log's gathered lines handed to the ring.
    void flush_log();

    // A completion of one of this role's requests; false when it was none of them.
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    // Once a second, from the runtime's tick.
    void tick();
    // What `edit` may change under a running resolver taken from the runtime's fields: the block answer, the policy
    // file, the query log's keep and the rate limit (the lists follow their flags in lists_changed()).
    void follow_edit();
    std::string stats_lines() const;
    // The socketley_quic_* figures of the client endpoints quic:// and h3:// forwarders are dialled from.
    socketley::quic::counters quic_counted() const;

    // resolver_transport
    bool send(uint64_t ticket, const server& to, const uint8_t* query, size_t len, bool tcp) override;
    bool probe_dot(const server& to, const sockaddr_storage& asked, const uint8_t* query, size_t len) override;
    void cancel(uint64_t ticket) override;
    void root_keys(const std::vector<std::string>& keys, const std::vector<std::string>& sigs, uint32_t ttl) override;

    // A verb of `socketley <name> <verb> ...` (dns_verbs.cpp), answered through `done` once, now or on a later turn;
    // false for no verb of a resolver's.
    using verb_done = std::function<void(std::string)>;
    bool run_verb(const worker_proto::verb_call& call, verb_done done);
    // The verbs' work done off the loop handed back, each turn and each tick; and the QUIC upstreams' answers and
    // packets.
    void finish_jobs();

    struct counters
    {
        uint64_t queries{0}, hits{0}, misses{0}, stale{0}, local{0}, blocked{0}, refused{0}, rate_limited{0},
            servfail{0}, upstream_sent{0}, upstream_failed{0}, upstream_strays{0}, prefetch{0}, snapshot_loaded{0}, list_compiles{0}, machine_zones_read{0},
            lua_calls{0};
        // SVCB answers of Discovery of Designated Resolvers (_dns.resolver.arpa, _dns.<domain>).
        uint64_t ddr{0};
        // Answers withheld because they would rebind a public name to a private address.
        uint64_t rebinding{0};
        // Names answered NXDOMAIN because an ancestor's NXDOMAIN is cached (RFC 8020).
        uint64_t nxdomain_cut{0};
        uint64_t health_checks{0}, health_failed{0};
        // Questions to the root's servers answered from the local root zone, and its transfers.
        uint64_t local_root{0}, root_transfers{0};
        // AAAA answers made of A records under --dns64.
        uint64_t dns64{0};
        // .local questions answered from the link (--mdns).
        uint64_t mdns{0};
        // .local questions answered SERVFAIL because as many lookups as a resolver makes at once were out.
        uint64_t mdns_busy{0};
    };
    const counters& counted() const { return m_c; }
    std::string resolver_dir() const;
    // A device's Apple profile link (`profile`) waits here, a file named by its token, until it is fetched once.
    std::string profiles_dir() const { return resolver_dir() + "/profiles"; }

private:
    struct exchange;

    outcome serve_now(const uint8_t* q, size_t len, const sockaddr_storage& peer, bool tcp, uint8_t* out, size_t cap,
                      size_t& n, query_view& qv);
    void log_line(const query_view& q, const sockaddr_storage& peer, transport via, uint8_t rcode, const char* how,
                  int64_t ms);
    size_t compose(const query_view& q, const uint8_t* query, const resolution& r, uint8_t* out, size_t cap, bool tcp,
                   uint16_t ede_code = ede::none, std::string_view ede_text = {}) const;
    size_t local_answer(const query_view& q, const uint8_t* query, uint8_t rcode, uint16_t type, const uint8_t* rd,
                        uint16_t rdlen, uint32_t ttl, uint16_t ede_code, std::string_view ede_text, uint8_t* out,
                        size_t cap, bool tcp) const;
    friend struct lua_hooks;
    // A blocked answer of --block-answer's kind, EDE 15 saying `why`.
    size_t block_with(const query_view& q, const uint8_t* query, std::string_view why, uint8_t* out, size_t cap,
                      bool tcp) const;
    // The script's on_query and on_answer (dns_lua.cpp): true, with `n` and `o` set, when on_query decided.
    bool lua_on_query(const query_view& q, const sockaddr_storage& peer, const uint8_t* query, uint8_t* out,
                      size_t cap, bool tcp, size_t& n, outcome& o);
    void lua_on_answer(const query_view& q, const sockaddr_storage& peer, const uint8_t* query, uint8_t* out,
                       size_t cap, bool tcp, size_t& n, outcome& o, const char* how, int64_t ms);
    size_t from_cache(const query_view& q, const uint8_t* query, uint8_t* out, size_t cap, bool tcp, bool stale);
    void finish_header(const query_view& q, uint8_t* out, uint8_t rcode, bool ad) const;
    // The answer of `n` bytes at `out` given its OPT, or truncated (TC, the question alone) when it does not fit its
    // transport or, `too_large`, did not fit `cap` to be written at all.
    size_t finish_answer(const query_view& q, uint8_t* out, size_t n, size_t cap, bool tcp, uint16_t ede_code,
                         std::string_view ede_text, bool too_large = false) const;
    void prefetch(const query_view& q);
    void arm_timer();
    // The mailbox the machine's own processes ask through (daemon.resolver): a unix datagram socket per shard, whose
    // every sender is checked by its credentials.
    bool open_mailbox(std::string& why);
    void arm_mailbox();
    void mailbox_done(int res);
    void finish_exchange(exchange& x, int res);
    void load_lists();
    std::string lists_flags() const;
    int64_t now_ms() const;

    dns_instance& m_owner;
    event_loop& m_loop;
    io_handler* m_handler;
    recursion_access m_access;
    block_answer m_block;
    counters m_c;
    bool m_stopped{false};

    // A region of this shard's own, made only when the daemon handed it no shared one.
    int m_cache_fd{-1};
    void* m_cache_base{nullptr};
    size_t m_cache_len{0};
    cache m_cache;
    std::unique_ptr<resolver> m_resolver;
    // cache.snap, shard 0's alone: read at start, written at stop on a thread joined before the role goes.
    std::string m_snap_path;
    std::thread m_snap_writer;
    // tls:// and https:// forwarders, a connection to each kept; quic:// and h3:// ones on QUIC's client role.
    std::unique_ptr<upstream_pool> m_up;
    std::unique_ptr<doq_client> m_doq_up;
    std::unique_ptr<socketley::h3::client> m_h3_up;
    void quic_answer(uint64_t ticket, std::string_view msg);
    // Whether a --forward rule other than the root's holds `name`, which is then asked rather than answered here.
    bool forwarded(std::string_view name) const;
    // The machine's mesh networks (<state>/mesh/<name>/: a node's welcome and netmap, a coordination's registry): their
    // ranges, for --recursion mesh, and their members' names, answered here (records-<mesh>). Read again when a file
    // changes, from tick().
    struct mesh_name
    {
        std::vector<std::array<uint8_t, 4>> v4;
        std::vector<std::array<uint8_t, 16>> v6;
    };
    std::unordered_map<std::string, mesh_name> m_mesh_names;   // lower case wire
    std::vector<std::string> m_mesh_domains;                    // lower case wire
    void follow_mesh();
    // A member's name answered: true with the answer in `n`.
    bool mesh_answer(const query_view& q, const uint8_t* query, uint8_t* out, size_t cap, bool tcp, size_t& n);
    // The client's group's own forwarder (group forward=), null for none.
    const server* group_forward() const;
    std::vector<std::optional<server>> m_group_forward;
    // Whether an answer gives a public name a private or loopback address for a group with block-rebinding.
    bool rebinds(const query_view& q, const uint8_t* ans, size_t n);
    // DNS64 (RFC 6147, --dns64): the prefix and its length in bits, 0 when off.
    uint8_t m_dns64_prefix[16]{};
    uint8_t m_dns64_len{0};
    bool dns64_wanted(const query_view& q) const;
    static bool has_aaaa(const uint8_t* msg, size_t n);
    void dns64_embed(const uint8_t v4[4], uint8_t out[16]) const;
    void dns64_synthesize(const query_view& q, const std::string& kept, const sockaddr_storage& peer, transport via,
                          later_fn later, int64_t asked);
    // The EDNS Client Subnet a question is asked with (the policy's ecs zones, a public client's /24 or /56), empty
    // for none.
    std::string client_subnet(std::string_view qname, const sockaddr_storage& peer) const;
    // The lists' triggers beyond the name (filter.h, RPZ): an address in the answer `ans` (answer-IP rules, rpz-ip),
    // and the name servers of the closest delegation the cache holds (rpz-nsdname, rpz-nsip); true when one blocks,
    // with why, its rewrite in m_block_rewrite.
    bool answer_blocked(const query_view& q, const uint8_t* ans, size_t n, char (&why)[160]);
    // The client's address (rpz-client-ip).
    bool client_blocked(const sockaddr_storage& peer, uint16_t qtype, char (&why)[160]);
    // RFC 8020: an ancestor of the name is in the cache as NXDOMAIN.
    bool nxdomain_above(const query_view& q);
    // RFC 8509: a validated sentinel name whose key tag says otherwise than the anchors in force -> SERVFAIL.
    bool sentinel_fails(const query_view& q, bool secure) const;

    // What each list held when last compiled, by the source's index.
    struct list_state
    {
        uint64_t rules{0}, unsupported{0}, invalid{0};
        // Of its rules, those with modifiers, a pattern or an expression; its $dnsrewrite addresses dropped untrusted.
        uint64_t extended{0}, untrusted_rewrites{0};
        std::string why;
        int64_t compiled_ms{0};
    };
    // The lists, compiled off the loop and swapped in between two turns.
    std::string m_image;
    filter_view m_filter;
    struct list_build
    {
        std::thread th;
        std::atomic<bool> done{false};
        std::string image;
        std::string why;
        uint64_t rules{0};
        std::vector<std::string> names;
        // The image file written for the other shards, empty for none.
        std::string file;
        std::string flags;
        std::vector<list_state> states;
    };
    std::unique_ptr<list_build> m_build;
    // The files of the image in force, by the index a verdict names.
    std::vector<std::string> m_list_names;
    // What the lists were compiled from: the flags' text and each file as stat saw it just before, so a file edited,
    // replaced or removed, or an edit of the flags, compiles them again from the next tick.
    struct list_stamp
    {
        dev_t dev{0};
        ino_t ino{0};
        off_t size{-1};
        int64_t mtime_ns{0};
        bool operator==(const list_stamp&) const = default;
    };
    // ─── The local root zone (dns_local_root.cpp, RFC 8806) ───
    // The root zone transferred by shard 0 once a day (--local-root), checked by its ZONEMD and its signatures, kept
    // in <resolver>/root.zone and loaded by every shard into the authoritative side's zone table: the resolver's
    // questions to the root's servers are answered from it by answer(), and go out again once it is past its SOA
    // expire or was never had.
    std::shared_ptr<const zone> m_root_zone;
    zone_set m_root_set;
    int64_t m_root_until_s{0};
    list_stamp m_root_stamp;
    int64_t m_root_next_ms{0};
    bool m_root_busy{false};
    std::string m_root_status;
    std::vector<std::pair<uint64_t, std::string>> m_root_answers;
    std::string root_zone_path() const { return resolver_dir() + "/root.zone"; }
    void follow_root();
    void load_root();
    // A question to a root server answered from the local zone: true when it was, the answer handed over next turn.
    bool root_answer(uint64_t ticket, const server& to, const uint8_t* query, size_t len, bool tcp);
    void hand_root_answers();
    // ─── dnstap (--dnstap) ───
    std::unique_ptr<dnstap_writer> m_tap;
    void tap(bool response, const sockaddr_storage& peer, transport via, std::string_view query, std::string_view answer,
             int64_t asked_ns);
    // ─── mDNS (--mdns) ───
    // Shard 0's responder, announcing the services the daemon's feed lists; and .local questions asked on the link.
    std::unique_ptr<socketley::mdns::responder> m_mdns;
    list_stamp m_services_stamp;
    void follow_services();
    static bool is_local_name(std::string_view wire);
    void mdns_resolve(const query_view& q, const std::string& kept, const sockaddr_storage& peer, transport via,
                      later_fn later);
    // A client waiting for a .local name, and the lookups out on the link by name and type: one a name however many
    // ask for it, and no more than mdns_lookups at once, since each waits a second on a thread of its own.
    struct mdns_waiter
    {
        query_view q;
        std::string kept;
        sockaddr_storage peer;
        transport via;
        later_fn later;
        int64_t asked;
    };
    static constexpr size_t mdns_lookups = 16, mdns_waiters = 64;
    std::unordered_map<std::string, std::vector<mdns_waiter>> m_mdns_out;
    void mdns_answer(mdns_waiter& w, const std::vector<socketley::mdns::record>* recs);
    // ─── Clients by MAC ───
    // The kernel's neighbour tables (ARP, NDP), read every 10 s while the policy names a MAC, so a client line
    // `client aa:bb:cc:dd:ee:ff kids` finds the device whatever address its lease gave it: address bytes -> MAC.
    std::unique_ptr<socketley::netlink::nl_channel> m_neigh;
    std::unordered_map<std::string, std::string> m_macs, m_macs_next;
    int64_t m_neigh_next_ms{0};
    bool m_neigh_busy{false};
    void follow_neighbours();
    // ─── The cluster (dns_cluster.cpp) ───
    // The policy file and each list that is a file of this machine, kept alike across the cluster's nodes through
    // SOCKETLEY_DNS_CLUSTER/<name>/: the node that changes one writes it there with the time, the others take the
    // newest. Shard 0's, every tick.
    struct synced
    {
        std::string local;          // the file here
        std::string shared;         // its copy in the cluster directory
        list_stamp local_stamp, shared_stamp;
        uint64_t hash{0};           // of the content in force
        int64_t ms{0};              // when that content was made, on whichever node
        bool begun{false};
    };
    std::vector<synced> m_synced;
    std::string m_synced_from;      // the policy path and list flags m_synced was made for
    void follow_cluster();
    // ─── Health for anycast (dns_health.cpp) ───
    // With --health, shard 0 asks the root's SOA through the resolver every health_every_ms (the cache is not asked); two answers in
    // a row make the node up, three failures down. The state goes to <resolver>/health (a script that has BIRD or FRR
    // announce the anycast address reads it) and to the `healthy` series; a stop makes it down first.
    static constexpr int64_t health_every_ms = 10000;
    bool m_healthy{false};
    bool m_health_asked{false};
    int m_health_good{0}, m_health_bad{0};
    int64_t m_health_next_ms{0}, m_health_since_s{0};
    std::string m_health_reason{"not checked yet"};
    void follow_health();
    void health_answer(bool ok, std::string reason);
    void write_health() const;
    std::string health_path() const { return resolver_dir() + "/health"; }
    // An event for daemon.events, retained under dns/<name>/<sub> (shard 0's to tell).
    void event(std::string_view sub, std::string json) const;
    // ─── Trust (dns_trust.cpp) ───
    // RFC 5011: each root KSK seen, its state and since when (wall seconds); kept by shard 0 in <resolver>/anchors,
    // read by the others whenever it changes.
    struct anchor_key
    {
        std::string dnskey;   // its data, the REVOKE bit as the key carries it now
        enum class state : uint8_t { addpend, valid, missing, revoked } st{state::addpend};
        int64_t since{0};
    };
    std::vector<anchor_key> m_5011;
    list_stamp m_anchors_stamp;
    // --trust-anchor's root DS (added to the built-in ones) and its zones' DS.
    std::vector<std::string> m_given_root;
    std::map<std::string, std::vector<std::string>> m_given_zones;
    // The root's anchors the runtime started with: the built-in KSKs, or SOCKETLEY_DNS_TRUST_ANCHOR's.
    std::vector<std::string> m_base_anchors;
    // Negative trust anchors from <resolver>/nta (the nta verb), and the machine's own undelegated zones.
    std::vector<std::pair<std::string, int64_t>> m_ntas;
    list_stamp m_nta_stamp;
    int64_t m_root_refresh_ms{0};
    std::string anchors_path() const { return resolver_dir() + "/anchors"; }
    // The root's DNSKEY set an active refresh brought (RFC 5011 2.3), taken when the anchors in force verify it.
    void take_refreshed_root_keys(const resolution& r);
    std::string nta_path() const { return resolver_dir() + "/nta"; }
    // --trust-anchor read at start; false with why.
    bool load_trust_anchor(std::string& why);
    void load_5011();
    void save_5011() const;
    void load_ntas();
    void follow_trust();
    // The anchors in force given to the resolver: the root's from RFC 5011's valid and missing keys (the built-in and
    // --trust-anchor's DS until a key set was seen), the zones', and the NTAs with the machine's undelegated zones.
    void apply_trust();
    std::string anchors_text() const;
    static int64_t holddown_s();
    // The mesh runtimes' files as follow_mesh() last read them.
    std::map<std::string, list_stamp> m_mesh_stamps;
    std::string m_lists_from;
    // With --shards, shard 0 compiles the lists and writes their image here (lists.image, headed by the flags it came
    // from and the lists' names); the others read it when it changes, and never compile.
    std::string m_lists_image;
    // The policy file, read again when its stat changes; one that does not read leaves the last that did.
    policy m_policy;
    std::string m_policy_path;
    list_stamp m_policy_stamp;
    // --forward's rules, and the .dns-zones file they were joined with the machine's zones from (with_machine_zones).
    std::vector<forward_rule> m_forwards_given;
    list_stamp m_zones_stamp;
    void load_policy();
    // Where on_query sent the question serve() just called a miss, for the resolve() that follows it: an alias to
    // answer it as, or a forwarder to ask; matched by the question's ID and name, so it holds for that one alone.
    struct script_route
    {
        uint16_t id{0};
        std::string qname;
        std::string rewrite;
        std::optional<server> forward;
    };
    std::optional<script_route> m_route;
    // An on_query that stopped on an await (socketley.dns.resolve, socketley.http, ...): the question waits beside it,
    // and is answered by what it returns, or resolved as without it, once it does. What it returned is kept
    // type-erased (a sol::table) so this header needs no Lua.
    struct script_wait
    {
        bool done{false};
        bool has{false};
        std::shared_ptr<void> result;
        std::function<void(const std::shared_ptr<script_wait>&)> then;
    };
    // Set by lua_on_query for the resolve() that follows the miss it answered, matched as m_route is.
    struct script_pending
    {
        uint16_t id{0};
        std::string qname;
        std::shared_ptr<script_wait> w;
    };
    std::optional<script_pending> m_script_wait;
    void script_resumed(script_wait& w, const std::string& whole, const sockaddr_storage& peer, transport via,
                        later_fn later, const std::string& device);
    // The group of the client whose answer is being made, for its block answer and its log line, and its device.
    size_t m_group{0};
    const policy_device* m_device{nullptr};
    void set_client(const sockaddr_storage& peer, std::string_view device);
    // Whether `name` is blocked for that client, with why: the policy's allow and deny, then the lists, none while
    // its group is paused.
    bool blocked(std::string_view name, char (&why)[160], uint16_t qtype) const;
    // The $dnsrewrite of the rule blocked() last blocked by, which block_with() answers with; empty for none.
    mutable std::string m_block_rewrite;
    // The client set_client() named, for the lists' $client.
    sockaddr_storage m_client{};
    // Discovery of Designated Resolvers (RFC 9462): the SVCB records of this resolver's encrypted transports, made at
    // start from --dot, --doq, --doh and the first --domain (none without a domain, where no certificate names it),
    // answered for _dns.resolver.arpa (opportunistic) and _dns.<domain> (verified discovery).
    void build_ddr();
    size_t ddr_answer(const query_view& q, const uint8_t* query, uint8_t* out, size_t cap, bool tcp) const;
    std::vector<std::string> m_ddr;
    std::string m_ddr_name;
    // A blocked answer counted: in all, by the list or the policy that blocked it (the last blocked() said which),
    // and by the asking client's group.
    void count_blocked();
    // An alias the policy rewrites the question to, answered as a CNAME and the target's records.
    size_t compose_rewrite(const query_view& q, const uint8_t* query, std::string_view target, const resolution& r,
                           uint8_t* out, size_t cap, bool tcp) const;
    // log=hash's key, one a day, shared by the shards through a file of the day's own.
    int64_t m_log_key_day{-1};
    uint64_t m_log_k0{0}, m_log_k1{0};
    bool log_key(int64_t day);
    size_t policy_answer(const query_view& q, const uint8_t* query, const std::vector<const policy_record*>& recs,
                         uint8_t* out, size_t cap, bool tcp) const;
    bool m_lists_leader{true};
    list_stamp m_image_stamp;
    void follow_lists();
    std::vector<std::string> m_list_sources;
    std::vector<list_stamp> m_list_stamps;
    static list_stamp stamp_of(const std::string& path);
    // `rules` and a rule for each zone another dns runtime of this daemon serves, asked of it at its address.
    std::vector<forward_rule> with_machine_zones(std::vector<forward_rule> rules) const;
    bool lists_changed() const;

    rate_table m_rates{1u << 16};
    double m_rate{0};
    // What an `edit` of a running resolver changes, as it was when this shard last took it: the block answer's text,
    // the policy flag, the query log's keep and the rate limit. follow_edit() compares them once a second.
    std::string m_block_from;
    std::string m_policy_from;
    uint64_t m_keep_from{0};
    double m_rate_from{0};

    std::unordered_map<uint64_t, std::unique_ptr<exchange>> m_exchanges;
    // Each request in the ring, by the exchange it belongs to (0 for the timer).
    std::unordered_map<const io_request*, uint64_t> m_requests;
    io_request m_timer{};
    __kernel_timespec m_timer_ts{0, 50 * 1000 * 1000};
    bool m_timer_armed{false};

    std::unique_ptr<query_log> m_log;

    int m_box_fd{-1};
    std::string m_box_path;
    io_request m_box_req{};
    bool m_box_armed{false};
    msghdr m_box_msg{};
    iovec m_box_iov{};
    sockaddr_un m_box_from{};
    alignas(cmsghdr) char m_box_cbuf[64]{};
    uint8_t m_box_buf[1024]{};
    // How the query being served was answered, for its log line.
    const char* m_how{"-"};
    // Whom the answer being made goes to and how, for its cookie, padding and keepalive; set by serve() and by a
    // resolution's callback around the answer they make, since the functions between take only `tcp`.
    transport m_via{transport::udp};
    const sockaddr_storage* m_to{nullptr};
    uint32_t m_idle_tcp{10}, m_idle_dot{30};
    // RFC 9018's server cookies, under a key of this process's.
    uint64_t m_cookie_k0{0}, m_cookie_k1{0};
    size_t server_cookie(const query_view& q, const sockaddr_storage& peer, uint8_t* out) const;

    top_k m_top_names{256};
    top_k m_top_blocked{256};
    // What blocked() last blocked by: a list's index into m_list_names, or -1 for the policy.
    mutable int64_t m_block_source{-1};
    // Blocked answers by list (its file or address cut to a label: blocked_list_<label>) and by group
    // (blocked_group_<name>). Counted by index while the lists and the policy stand (the last slot of each is the
    // policy rule / the client in no group), and folded into the by-label maps when either is replaced, so a count
    // outlives a recompile; at most max_blocked_keys labels each.
    static constexpr size_t max_blocked_keys = 256;
    std::vector<uint64_t> m_blocked_list_n;
    std::vector<uint64_t> m_blocked_group_n;
    std::unordered_map<std::string, uint64_t> m_blocked_by_list;
    std::unordered_map<std::string, uint64_t> m_blocked_by_group;
    // The counts by index added into `into` by label, with the names of the lists and the policy now in force.
    void fold_blocked_lists(std::unordered_map<std::string, uint64_t>& into) const;
    void fold_blocked_groups(std::unordered_map<std::string, uint64_t>& into) const;
    top_k m_top_clients{256};

    // Each upstream exchange from the question sent to its answer, and each question the cache did not have from the
    // client's asking to its answer, in loop turns; a hit is a few microseconds and is not timed. Every answer an
    // extended error went out with, by its code (RFC 8914 has 0 to 30), and the codes past them together.
    latency_histogram m_upstream_rtt;
    latency_histogram m_resolve_time;
    std::unordered_map<uint64_t, uint64_t> m_tls_sent_ns;
    // RFC 9539 probes out: their ticket (the top bit set, apart from the resolver's) and the port 53 address probed.
    struct dot_probe
    {
        sockaddr_storage asked;
        int64_t sent_ms;
        bool quic;
    };
    doq_client& doq();
    std::unordered_map<uint64_t, dot_probe> m_dot_probes;
    // The sibling shards, asked for their stats when a script's stats verb reaches this one alone.
    std::unique_ptr<ipc::channel_transport> m_siblings;
    void expire_probes();
    uint64_t m_next_probe{0};
    upstream_pool& pool();
    mutable std::array<uint64_t, 32> m_ede{};

    // A verb's work on a thread of its own (reading the logs, editing the policy), its answer given on the loop.
    struct verb_job
    {
        std::thread th;
        std::atomic<bool> done{false};
        std::string out;
        verb_done then;
        bool policy_changed{false};
    };
    std::vector<std::unique_ptr<verb_job>> m_jobs;
    void off_loop(std::function<std::string(bool& policy_changed)> work, verb_done then);
    // A lookup's question answered as a client's would be, then said as text (dns_verbs.cpp).
    void lookup(const std::vector<std::string>& words, verb_done done);
    // The servers asked while a traced lookup runs, each a line; null while none does.
    std::shared_ptr<std::vector<std::string>> m_trace;
    std::string top_lines() const;
    std::string lists_text() const;
    std::vector<list_state> m_list_state;
    // The answers `lists --update` owes, given once the lists it asked for are compiled.
    std::vector<verb_done> m_lists_waiters;
    // --blocklist and --allowlist given as http:// or https://: fetched by shard 0 into the resolver's directory, again
    // after a day with the ETag it was given, the copy compiled as a file would be.
    struct list_fetch
    {
        std::string url, path;
        int64_t next_ms{0};
        std::string status;
        int64_t asked_ms{0};
    };
    std::vector<list_fetch> m_fetches;
    bool m_fetch_busy{false};
    void fetch_lists(bool now);
    std::string list_path(const std::string& source) const;
    // How long a fetched list is kept before it is asked for again (SOCKETLEY_DNS_LIST_REFRESH, a day by default).
    static int64_t list_refresh_ms();
};

}   // namespace socketley::dns
