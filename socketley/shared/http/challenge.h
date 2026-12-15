#pragma once
// --challenge: a browser that opens a page of a proxy or a web runtime without a pass works a moment for one (a
// proof of work, SHA-256 over a task and a counter until enough leading bits are zero) and gets a cookie that lets it
// through for 7 days from its network.  Only what looks like a browser opening a page is asked: a GET or HEAD with
// Sec-Fetch-Mode: navigate, or with no Sec-Fetch-Mode and a User-Agent with Mozilla/ in it.  APIs, WebDAV, S3, feeds,
// a browser's own fetches and every program that names itself honestly go through untouched.
//
// The task is the gate's own signed word (its epoch, end, difficulty, a random part and a MAC over them and the
// client's network), so any shard checks it, and each is taken once on the shard that takes it.  The cookie is a MAC
// over its end, its difficulty and the client's network (an IPv4 /24, an IPv6 /64) under a key of the week, derived
// from a secret kept in the state directory; this week's and last week's keys are taken.
//
// The difficulty is 12 bits at rest, about 4,000 hashes, a fifth of a second on a phone's JavaScript; it rises while
// tasks go unsolved, by up to 4 bits everywhere and 8 more for one network, and falls again; a network that leaves many unsolved is told to
// the runtime's shield.  A client that says it is Googlebot, Bingbot, DuckDuckBot, Applebot or YandexBot goes through
// when its address's reverse name is one of its search engine's and that name's addresses hold it (the check each of
// them documents), unless --challenge no-crawlers.
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "../crypto/mac.h"
#include "../net/ip_block.h"

namespace socketley::shield
{
class link;
}

namespace socketley::http
{

class challenge
{
public:
    // Where an answer comes back to, under every runtime's own paths.
    static constexpr std::string_view answer_path = "/.socketley/challenge";
    static constexpr std::string_view cookie_name = "socketley_pass";
    static constexpr uint32_t base_bits = 12;
    static constexpr uint32_t most_bits = 24;
    static constexpr int64_t pass_s = 7 * 86400;
    static constexpr int64_t task_s = 300;

    // `spec` is --challenge's value: empty, or no-crawlers.
    static bool valid_spec(std::string_view spec);

    // The secret read from the state directory, or made there; false with `why` when neither can be done.
    bool configure(std::string_view runtime, std::string_view spec, std::string& why);
    bool enabled() const { return m_on; }
    // A network that leaves many tasks unsolved is told to the runtime's shield through `to`.
    void reports_to(socketley::shield::link* to) { m_report = to; }

    struct answer
    {
        bool pass{true};
        // A refused answer ends the connection; a page, a pass or a crawler's wait leaves it open for the next request.
        bool close{false};
        std::string status, headers, body;
    };
    // The request whose head runs from its request line to the blank line, from `peer` (behind a hop on this machine
    // the client it names last in X-Forwarded-For), with what the caller read off it; `ja4` is the fingerprint of the
    // client's TLS hello where the caller holds the handshake, empty elsewhere.
    answer decide(std::string_view head, std::string_view peer, bool tls, std::string_view method,
                  std::string_view path, std::string_view ja4 = {});

    // The difficulty a client of `net` whose hello had fingerprint `ja4` is asked now.
    uint32_t bits_for(const ip_block& net, std::string_view ja4 = {});

    struct counters
    {
        uint64_t pages{0}, solved{0}, wrong{0}, passed{0}, crawlers{0}, crawler_lookups{0}, crawlers_refused{0};
        // Answers to a task this gate made whose time ran out: a slow solver, not a wrong one, and counted apart.
        uint64_t prints_raised{0}, expired{0};
    };
    const counters& counted() const { return m_c; }
    std::string stats() const;

    // For the fuzzer and the tests: the parts a cookie and a task are read from, without a gate.
    static bool split_cookie(std::string_view value, int64_t& epoch, int64_t& end, uint32_t& bits, std::string_view& mac);
    static bool split_task(std::string_view task, int64_t& epoch, int64_t& end, uint32_t& bits, std::string_view& nonce,
                           std::string_view& mac);
    // Whether SHA-256 of "<task>:<counter>" opens with `bits` zero bits.
    static bool solves(std::string_view task, std::string_view counter, uint32_t bits);
    // A crawler's name for its user agent, empty for none, and whether `host` is one of its reverse names.
    static std::string_view crawler_of(std::string_view user_agent);
    static bool crawler_host(std::string_view crawler, std::string_view host);

    // The keys, for a test that mints a pass: the week's key derived from `secret`.
    void set_secret(std::string_view secret) { m_secret = std::string(secret); m_on = true; forget_weeks(); }
    std::string make_cookie(const ip_block& net, int64_t now_s, uint32_t bits) const;
    bool cookie_ok(std::string_view value, const ip_block& net, int64_t now_s) const;
    std::string make_task(const ip_block& net, int64_t now_s, uint32_t bits) const;
    // A false for a task this gate made for `net` whose end has passed sets `*expired`, where given.
    bool task_ok(std::string_view task, const ip_block& net, int64_t now_s, uint32_t& bits,
                 bool* expired = nullptr) const;
    // The answer to /.socketley/challenge's query from `net` at `now_s`, which decide() hands it at the wall clock.
    answer verify(std::string_view query, const ip_block& net, bool tls, int64_t now_s, std::string_view ja4);
    // The ten seconds' judgement of the level, each network and each fingerprint, once `now_ms` is a window on from
    // the last; decide() calls it at the wall clock.
    void judge_window(int64_t now_ms);

private:
    // The week's key, derived from the secret once a week rather than once a request: this week's and last week's
    // are kept, in the slot of their epoch's parity.
    const crypto::hmac_sha256_key& key_of(int64_t epoch) const;
    void forget_weeks() { m_weeks[0].epoch = m_weeks[1].epoch = -1; }
    std::string page(std::string_view task, uint32_t bits, std::string_view back) const;
    // What is known of a crawler's address: 0 nothing yet, 1 asked, 2 verified, 3 not one.
    int crawler_state(std::string_view crawler, const ip_block& addr, int64_t now_ms);

    bool m_on{false};
    bool m_crawlers{true};
    std::string m_runtime, m_secret;
    struct week
    {
        int64_t epoch{-1};
        crypto::hmac_sha256_key key;
    };
    mutable week m_weeks[2];
    socketley::shield::link* m_report{nullptr};

    // Tasks taken, until they would have ended anyway.
    std::unordered_map<std::string, int64_t> m_taken;
    int64_t m_taken_swept_s{0};

    // The difficulty: tasks given and solved in the current ten seconds, everywhere and per network.
    struct net_count
    {
        uint32_t given{0}, solved{0};
        uint32_t extra{0};
        bool told{false};
    };
    std::unordered_map<std::string, net_count> m_nets;
    // The same per TLS fingerprint: a crowd spread over many networks that speaks with one client library.
    std::unordered_map<std::string, net_count> m_prints;
    uint32_t m_given{0}, m_solved{0}, m_level{0};
    int64_t m_window_ms{0};

    // Crawlers' addresses, verified or not, and the lookups under way.
    struct crawler_look
    {
        int state{0};
        int64_t until_ms{0};
        std::string name;   // the reverse name, once known
        int stage{0};       // 0 the reverse name, 1 its addresses
    };
    std::unordered_map<std::string, crawler_look> m_looks;
    // Lookups begun per network in the current minute, past which a network's crawlers are asked the task.
    std::unordered_map<std::string, uint32_t> m_look_budget;
    int64_t m_look_minute{0};

    counters m_c;
};

}   // namespace socketley::http
