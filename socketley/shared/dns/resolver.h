#pragma once
// Recursive resolution as a state machine with no I/O of its own: it says what to send where, and is told what came
// back and when time passed. The dns runtime drives it from its ring; a unit test drives it from a network of its
// own in the same process.
//
// From the root (or a forwarder, or the closest delegation the cache knows) down: each referral followed with its
// glue taken only from within the bailiwick of the server that gave it, NS names without glue resolved as questions
// of their own, CNAME chains followed (at most 8 links), the question's name revealed one label at a time (RFC 9156,
// relaxed: a server that wrongly says NXDOMAIN for an empty name between is asked the whole name instead). Every
// question goes out under a fresh random ID with its letters in random case (0x20), and an answer counts only when
// it gives both back; a truncated answer is asked again over TCP. One client question may cost at most 32 upstream
// questions, 30 delegations and 10 seconds; past any of them it is SERVFAIL with EDE 22.
//
// Questions for the same name and type are joined: one goes out, every asker gets its answer.
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <sys/socket.h>

#include "cache.h"
#include "denial_cache.h"
#include "validator.h"
#include "../util/transparent_string.h"

#include "infra.h"

namespace socketley::dns
{

// How a forwarder is asked: plain DNS over UDP and TCP, DNS over TLS (tls://), or DNS over HTTPS (https://).
enum class upstream_kind : uint8_t
{
    plain,
    tls,
    https,
    quic,   // DNS over QUIC (RFC 9250)
    h3,     // DNS over HTTPS over HTTP/3
};

struct server
{
    sockaddr_storage addr{};
    socklen_t len{0};
    upstream_kind kind{upstream_kind::plain};
    // An encrypted target's: the name its certificate is checked against, and the path a DoH query is posted to.
    std::string name;
    std::string path;
    // A tls one asked opportunistically (RFC 9539): no certificate is checked, as an authoritative server's name is
    // not known to the address asked; it keeps the answer from a passive observer and no more.
    bool unauthenticated{false};
};

// Where the questions for a zone go instead of down from the root.
struct forward_rule
{
    std::string zone;          // lower case wire form; the root for every name
    std::vector<server> to;
    bool recursive{true};      // a forwarder, asked with RD; false asks an authoritative server as one (ns://)
};

struct resolver_options
{
    std::vector<forward_rule> forwards;   // the longest zone that holds a name wins
    std::vector<server> root;             // where iteration starts
    uint16_t port{53};                    // the port of every server a referral names
    bool minimise{true};
    // RFC 9539: an authoritative server is probed on port 853 over TLS and QUIC and, once a session there answered,
    // asked over DoQ (or DoT when only that answered), unauthenticated, until it fails, which damps that transport
    // for a day.
    bool opportunistic_dot{false};
    uint16_t dot_port{853};
    bool randomise_case{true};
    uint32_t max_ttl{86400};
    uint32_t max_negative_ttl{3600};
    uint32_t stale{86400};
    int max_queries{32};
    int max_depth{30};
    int max_cname{8};
    int max_ns_lookups{3};
    int64_t max_ms{10000};
    int64_t attempt_ms{800};
    // Questions out to one zone's servers at once (not to a forwarder); a question past them waits for one to end.
    // A zone starts with max_per_zone and is given one more for each answer, up to max_per_zone_answering, and half as
    // many again for each question that timed out, never fewer than max_per_zone: a zone whose servers answer is not
    // held to 32 a round trip (3,200 names a second at 10 ms), and one that does not -- a dead zone, a victim of random
    // names -- is.
    int max_per_zone{32};
    int max_per_zone_answering{1024};
    // Questions under way past which a client's next one is not started but answered SERVFAIL, EDE 14 (not ready),
    // at once: each holds sockets for a second or two, so a flood of names at a slow zone would hold a socket each.
    // 0 for no bound.
    size_t max_jobs{4096};
    // DNSSEC: answers validated from these DS records of the root down (KSK-2017 and KSK-2024 unless replaced);
    // empty turns validation off, and every answer is then insecure.
    bool validate{true};
    std::vector<std::string> anchors;
    // Anchors of zones below the root (--trust-anchor): DS data by zone (lower case wire). Such a zone's keys are judged
    // by these and never by its parent's DS, which may say it is unsigned, or not be there at all.
    std::map<std::string, std::vector<std::string>> zone_anchors;
    // Negative trust anchors (RFC 7646): a zone (and every name below it) whose answers are given unvalidated, as
    // insecure, until the wall clock's second `until` (0 for no end).
    std::vector<std::pair<std::string, int64_t>> nta;
    // The time signatures are judged at, in seconds since 1970; 0 for the clock's.
    uint32_t fixed_time{0};
};

// The root's trust anchors as DS data, KSK-2017 (20326) and KSK-2024 (38696), as IANA publishes them.
std::vector<std::string> root_anchors();

// A finished resolution, its sections as an answer holds them after a question at offset 12 for the name asked.
struct resolution
{
    uint8_t  rcode{0};
    bool     ad{false};
    uint16_t ede{0xFFFF};
    std::string ede_text;
    std::string sections;
    std::vector<uint16_t> ttl_at;
    uint16_t an{0}, ns{0}, ar{0};
    uint32_t ttl{0};
    // The names a CNAME chain led through after the first, which a filter asks about too (CNAME cloaking).
    std::vector<std::string> chain;
    // What validation found, and the same answer with its RRSIG, NSEC and NSEC3 records for a client with DO.
    security sec{security::indeterminate};
    std::string sections_do;
    std::vector<uint16_t> ttl_at_do;
    uint16_t an_do{0}, ns_do{0};
    // For a bogus answer, what the servers said, unvalidated, for a client that set CD (RFC 4035 3.2.2): its rcode
    // and its sections without and with the DNSSEC records. Empty for every other answer; never cached.
    uint8_t rcode_cd{0};
    std::string sections_cd, sections_cd_do;
    uint16_t an_cd{0}, ns_cd{0}, an_cd_do{0}, ns_cd_do{0};
};

class resolver_transport
{
public:
    virtual ~resolver_transport() = default;
    // `query` to `to`, over TCP when `tcp`; what comes back is given to resolver::answer() with `ticket`, a failure
    // to resolver::failed(). False when it could not be sent at all.
    virtual bool send(uint64_t ticket, const server& to, const uint8_t* query, size_t len, bool tcp) = 0;
    // `ticket` no longer wanted: whatever it holds is let go and nothing more is reported for it.
    virtual void cancel(uint64_t ticket) = 0;
    // RFC 9539's probe: `query` also sent to `to` (port 853, tls or quic, unauthenticated) beside its question over port 53,
    // its answer not used; how the session went comes back by resolver::dot_probed() with `asked`, the port 53 address
    // the question went to. False when no probe went.
    virtual bool probe_dot(const server& to, const sockaddr_storage& asked, const uint8_t* query, size_t len)
    {
        (void)to;
        (void)asked;
        (void)query;
        (void)len;
        return false;
    }
    // The root's DNSKEY set, validated by the anchors in force, with its signatures and the set's TTL: where RFC 5011's
    // state of each key is kept by whoever keeps it.
    virtual void root_keys(const std::vector<std::string>& keys, const std::vector<std::string>& sigs, uint32_t ttl)
    {
        (void)keys;
        (void)sigs;
        (void)ttl;
    }
};

class resolver
{
public:
    using done_fn = std::function<void(const resolution&)>;

    resolver(resolver_transport& io, cache* c, resolver_options o);
    ~resolver();
    resolver(const resolver&) = delete;
    resolver& operator=(const resolver&) = delete;

    // `qname` (lower case wire form) of `qtype` resolved, `done` called with the outcome, perhaps before this
    // returns. The cache is not asked first: the caller has, with the client's own question. With `via`, asked of
    // that forwarder alone, as a question of its own, and its answer kept out of the cache everyone is answered from.
    // With `ecs` (an EDNS Client Subnet option's data, RFC 7871: family, source prefix, scope 0, the address cut to
    // it), the zone's servers are told the client's network, and the answer, being that network's, is kept by no
    // cache.
    // RFC 8198 at a client's question the cache did not hold: what a secure zone's validated denials or wildcard
    // already prove written into the cache from them now, as resolving it would have written it, for the caller to
    // answer from there with the rest of its batch; false when they do not prove it, or nothing validates or caches.
    // No question is put under way.
    bool cache_synthesized(std::string_view qname, uint16_t qtype, int64_t now_ms);
    // The longest zone other than the root that a --forward rule or the machine's zones send `qname` to, empty for
    // none: what a zone above it denies does not hold below it, so neither RFC 8198 nor RFC 8020 answers from such a
    // denial (a root that says "lan." does not exist, and home.lan. a runtime of this machine serves).
    std::string_view forward_zone(std::string_view qname) const;
    // Whether a synthesized denial `a` of `qname` comes from the zone `qname` is resolved in or one below it.
    bool denial_reaches(std::string_view qname, const denial_cache::answer& a) const;

    // How many questions `zone` (lower case wire form) may have out now: max_per_zone and what its answers earned.
    int room_of(std::string_view zone) const;

    void resolve(std::string_view qname, uint16_t qtype, done_fn done, int64_t now_ms, const server* via = nullptr,
                 std::string_view ecs = {});

    // What came back for `ticket`, and that nothing will.
    void answer(uint64_t ticket, const uint8_t* msg, size_t len, int64_t now_ms);
    void failed(uint64_t ticket, int64_t now_ms);
    // An RFC 9539 probe's outcome for the server whose port 53 address is `addr`, over DoQ with `quic`, else DoT.
    void dot_probed(const sockaddr_storage& addr, bool quic, bool ok, int64_t now_ms);
    // Deadlines that have passed acted on.
    void tick(int64_t now_ms);
    // When tick() next has something to do; 0 when nothing waits.
    int64_t next_deadline() const;

    size_t busy() const { return m_jobs.size(); }
    void set_options(resolver_options o) { m_o = std::move(o); }
    // The anchors, the zones' anchors and the negative anchors replaced, and every zone's trust found again, as an
    // anchor added, rolled or taken away changes what each zone's keys are judged by.
    void set_trust(std::vector<std::string> anchors, std::map<std::string, std::vector<std::string>> zone_anchors,
                   std::vector<std::pair<std::string, int64_t>> nta);
    const resolver_options& options() const { return m_o; }

    struct counters
    {
        uint64_t jobs{0}, joined{0}, queries{0}, answers{0}, timeouts{0}, tcp{0}, referrals{0}, lame{0},
            mismatched{0}, budget{0}, servfail{0}, cname{0}, minimised{0}, bogus_retried{0}, referral_ds{0};
        uint64_t secure{0}, insecure{0}, bogus{0}, trust_fetches{0};
        // Client questions answered from a secure zone's validated NSEC, NSEC3 and wildcard records (RFC 8198).
        uint64_t synthesized{0};
        // Client questions not started because max_jobs were under way.
        uint64_t refused_busy{0};
        // Servers learnt to want no EDNS or no 0x20, answers whose client cookie was not ours, servers passed over
        // as lame in a zone, and questions sent again with a fresh server cookie after BADCOOKIE.
        uint64_t edns_fallback{0}, no_case{0}, cookie_bad{0}, lame_skipped{0}, badcookie{0};
        // Questions that waited for a slot of their zone (max_per_zone).
        uint64_t zone_waits{0};
        // RFC 9539: probes of port 853, those that answered, questions asked over DoT, and those that failed.
        uint64_t dot_probes{0}, dot_probe_ok{0}, dot_queries{0}, dot_failed{0};
        // Of dot_queries, those asked over DoQ.
        uint64_t doq_queries{0};
    };
    const counters& counted() const { return m_c; }
    // The NSEC, NSEC3 and wildcard records kept to answer from (RFC 8198).
    size_t denial_records() const { return m_denial.size(); }
    // The zones whose trust is remembered.
    size_t trust_zones() const { return m_trust.size(); }
    // The servers whose behaviour is remembered (infra.h).
    size_t infra_servers() const { return m_infra.size(); }

    // The built-in root servers' addresses (IANA root hints), on `port`.
    static std::vector<server> root_hints(uint16_t port = 53);

private:
    struct job;
    struct budget;
    struct rr;
    struct waiter;
    struct trust;

    job* find(uint64_t id);
    void start(job& j, int64_t now_ms);
    void next(job& j, int64_t now_ms);
    bool send(job& j, size_t server_index, size_t addr_index, bool tcp, int64_t now_ms);
    void take(job& j, const uint8_t* msg, size_t len, int64_t now_ms);
    // `unchecked_rc` with `unchecked_answer`/`unchecked_auth`: a bogus answer's own records, kept for a CD client.
    void finish(job& j, uint8_t rcode, const std::vector<rr>& answer, const std::vector<rr>& authority,
                uint16_t ede, std::string_view ede_text, bool cache_it, int64_t now_ms,
                security sec = security::indeterminate, const std::vector<rr>* unchecked_answer = nullptr,
                const std::vector<rr>* unchecked_auth = nullptr, uint8_t unchecked_rc = 0);
    // A job's answer judged before it is given: validated where the chain of trust reaches, else given as it is.
    void settle(job& j, uint8_t rcode, std::vector<rr> answer, std::vector<rr> authority, int64_t now_ms);
    void evaluate(job& j, int64_t now_ms);
    // A bogus answer asked again of another of the job's servers, the one that gave it passed over; false when none is
    // left or it was asked again twice already.
    bool retry_elsewhere(job& j, int64_t now_ms);
    // The trust of `zone`, null while it is being found, the job then woken when it is.
    const trust* want_trust(const std::string& zone, uint64_t job, int64_t now_ms);
    void trust_step(const std::string& zone, uint8_t stage, uint8_t rcode, const std::vector<rr>& answer,
                    const std::vector<rr>& authority, security sec, uint16_t ede, int64_t now_ms);
    void trust_done(const std::string& zone, int64_t now_ms);
    // Whether `zone`'s trust is known secure and holds exactly the DNSKEY set `keys`.
    bool keys_trusted(const std::string& zone, const std::vector<std::string>& keys, int64_t now_ms) const;
    // The clients' DNSKEY sets that waited for `zone`'s trust, given now that it is known.
    void release_keys(const std::string& zone, int64_t now_ms);
    void keep_answer(const std::string& qname, uint16_t qtype, const resolution& r, int64_t now_ms);
    // The jobs a found trust woke, judged once the call that found it has unwound.
    void wake(int64_t now_ms);
    uint32_t wall_now() const;
    void fail(job& j, uint16_t ede, std::string_view why, int64_t now_ms);
    // A ticket's end: forgotten, its zone's slot given back, and the question waiting longest for one woken.
    void release(uint64_t ticket);
    // The zone of `ticket`'s question answered (one more of room) or timed out (half of it), and a waiter woken.
    void zone_answered(uint64_t ticket);
    void zone_timed_out(uint64_t ticket);
    void wake_one(const std::string& zone);
    void attempt_failed(job& j, int64_t now_ms);
    // The TCP question that was to settle a server's letter case failed: true when it was asked again as the name is.
    bool case_fallback(job& j, int64_t now_ms);
    bool closest_delegation(job& j, uint32_t now_s);
    void remember_delegation(std::string_view zone, const std::vector<rr>& ns, const std::vector<rr>& glue,
                             uint32_t now_s);
    void lookup_ns(job& j, size_t server_index, int64_t now_ms);
    // `reached`: the address that answered the lookup when it was the name's own server (its parent's glue).
    void ns_found(uint64_t parent, const std::string& ns_name, const resolution& r, int64_t now_ms,
                  const server* reached = nullptr);
    uint64_t spawn(std::string_view qname, uint16_t qtype, std::shared_ptr<budget> b, waiter w, int64_t now_ms,
                   const server* via = nullptr, std::string_view ecs = {});
    // A denial cache's records as the records an answer is written from.
    static std::vector<rr> rrs_of(std::vector<denial_cache::record>& in);
    bool from_cache(job& j, int64_t now_ms);
    bool is_ancestor(uint64_t maybe, uint64_t of) const;
    // Whether `name` was answered without a referral when asked minimised, so no zone is cut there.
    bool known_no_cut(std::string_view name, int64_t now_ms) const;
    void remember_no_cut(std::string_view name, uint32_t ttl, int64_t now_ms);

    resolver_transport& m_io;
    cache* m_cache;
    resolver_options m_o;
    counters m_c;
    uint64_t m_next_id{1};
    uint64_t m_next_ticket{1};
    std::unordered_map<uint64_t, std::unique_ptr<job>> m_jobs;
    std::unordered_map<std::string, uint64_t, string_hash, string_equal> m_by_question;
    std::unordered_map<uint64_t, uint64_t> m_by_ticket;
    std::unordered_map<std::string, std::unique_ptr<trust>, string_hash, string_equal> m_trust;
    // The DS set (with its RRSIG) a referral gave for each child, or its proof of none (`denial`), until its DS
    // question takes it or a minute passes.
    struct referral_ds
    {
        std::vector<rr> rrs;
        std::vector<rr> denial;
        int64_t until{0};
    };
    std::unordered_map<std::string, referral_ds, string_hash, string_equal> m_referral_ds;
    // A server name's parent-side address (the glue its zone's parent gave, which answered for it), kept beside the
    // child's own answer for the name, which may name an address that does not answer.
    struct parent_side
    {
        server addr;
        int64_t until{0};
    };
    std::unordered_map<std::string, parent_side, string_hash, string_equal> m_parent_side;
    // A client's DNSKEY answer waiting for its zone's trust, by zone.
    struct key_wait
    {
        std::string qname;
        std::vector<std::string> keys;
        resolution r;
        std::vector<done_fn> done;
        // Whether the answer was kept, so its secure verdict is kept too.
        bool cache_it{false};
    };
    std::unordered_map<std::string, std::vector<key_wait>, string_hash, string_equal> m_key_waits;
    std::vector<uint64_t> m_woken;
    // Lower-case names that are no cut, each until when (ms); a minimised question starts below them (RFC 9156 3).
    std::unordered_map<std::string, int64_t, string_hash, string_equal> m_no_cut;
    denial_cache m_denial;
    // Where finish() writes an answer's sections before keeping them: one buffer of a message's size, made at the first
    // answer, not 64 KB of stack each time that stack-clash probes page by page.
    std::unique_ptr<uint8_t[]> m_write_buf;
    // What each server was learnt to be, past the question that learnt it.
    infra m_infra;
    // The zone each ticket to an authority holds a slot of, the slots taken a zone, and the jobs waiting for one.
    std::unordered_map<uint64_t, std::string> m_slot_of;
    // A zone's room past max_per_zone, while it has questions out (max_per_zone above); forgotten once it has none.
    std::unordered_map<std::string, int, string_hash, string_equal> m_zone_room;
    std::unordered_map<std::string, int, string_hash, string_equal> m_slots;
    std::unordered_map<std::string, std::deque<uint64_t>, string_hash, string_equal> m_slot_wait;
    std::vector<uint64_t> m_slot_woken;
};

}   // namespace socketley::dns
