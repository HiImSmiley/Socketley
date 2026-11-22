#pragma once
// What a resolver knows of each server it asks, kept past the one question that learnt it: how fast it answers (a
// smoothed round-trip time and its variation, RFC 6298), whether it speaks EDNS (RFC 6891 6.2.2: one that answers an
// OPT with FORMERR or NOTIMP is asked without), whether it gives the question back in the case it was asked (0x20),
// its server cookie (RFC 7873), and in which zones it answered REFUSED (lame there). A shard's resolver keeps one of
// these; an entry is forgotten 15 minutes after it was last used, as a server's address or behaviour may change.
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

#include "../util/keyed_hash.h"

namespace socketley::dns
{

class infra
{
public:
    // How long an entry lives after it was last used, and how many are kept at most.
    static constexpr int64_t keep_ms = 15 * 60 * 1000;
    static constexpr size_t max_entries = 1u << 16;
    // A server never heard from is taken to answer in this long (Unbound's figure), so one that has answered faster
    // is asked first and one that has not answered at all after it.
    static constexpr uint32_t unknown_rtt_ms = 376;
    static constexpr size_t cookie_len = 8;
    // RFC 9539: how long a server whose port 853 failed is asked over port 53 alone before it is probed again (its
    // "damping"), and how long a probe may be out before another may go.
    static constexpr int64_t dot_damping_ms = 24 * 3600 * 1000;
    static constexpr int64_t dot_probe_ms = 30 * 1000;

    // What is known of a server's DNS over TLS on port 853 (RFC 9539 4.1's state): never tried, a probe out, a
    // session that answered, or one that failed (then damped).
    enum class dot_state : uint8_t
    {
        unknown,
        probing,
        works,
        failed,
    };

    struct entry
    {
        uint32_t srtt{unknown_rtt_ms};
        uint32_t rttvar{unknown_rtt_ms / 2};
        bool measured{false};
        // Timeouts in a row; an answer sets it back to 0.
        uint16_t timeouts{0};
        bool no_edns{false};
        bool no_case{false};
        // The server cookie it last gave (8 to 32 bytes), sent back with every question after.
        std::string server_cookie;
        int64_t used{0};
        // A server that answered over DoT and over DoQ, and when each probe went (one that never answered lets
        // another go).
        bool dot_works{false}, doq_works{false};
        int64_t dot_probed_ms{0}, doq_probed_ms{0};
    };

    infra();

    // The entry of `addr`, null when there is none or it has expired.
    const entry* find(const sockaddr_storage& addr, int64_t now_ms) const;
    // The entry of `addr`, made when there is none, and marked used now.
    entry& get(const sockaddr_storage& addr, int64_t now_ms);

    // What a server is chosen by, lower first: its smoothed round-trip time, doubled for each timeout in a row.
    uint32_t score(const sockaddr_storage& addr, int64_t now_ms) const;

    // An answer `ms` after its question went; a question that went unanswered.
    void rtt(const sockaddr_storage& addr, uint32_t ms, int64_t now_ms);
    void timeout(const sockaddr_storage& addr, int64_t now_ms);

    // A server that answered REFUSED for `zone` (lower case wire form) is not asked in it again for keep_ms, while
    // another server of the zone is there to ask.
    bool lame(const sockaddr_storage& addr, std::string_view zone, int64_t now_ms) const;
    void set_lame(const sockaddr_storage& addr, std::string_view zone, int64_t now_ms);

    // RFC 9539: the state of `addr` (the server's port 53 address) over DoT, or over DoQ with `quic`; a failure is
    // damped for dot_damping_ms, kept apart from the entries so the damping outlives an entry forgotten after keep_ms.
    dot_state dot(const sockaddr_storage& addr, bool quic, int64_t now_ms) const;
    // A probe sent now; its outcome, or how a question over that transport went.
    void dot_probing(const sockaddr_storage& addr, bool quic, int64_t now_ms);
    void dot_result(const sockaddr_storage& addr, bool quic, bool ok, int64_t now_ms);

    // This resolver's client cookie for `addr`: a keyed hash of the address under a secret of its own, so a server
    // can tell this client from another and an off-path forger cannot guess it.
    void client_cookie(const sockaddr_storage& addr, uint8_t out[cookie_len]) const;

    size_t size() const { return m_hosts.size(); }

private:
    static std::string key_of(const sockaddr_storage& addr);
    // Expired entries dropped once the table is full; past that, the whole of it.
    void trim(int64_t now_ms);

    std::unordered_map<std::string, entry> m_hosts;
    std::unordered_map<std::string, int64_t> m_lame;
    std::unordered_map<std::string, int64_t> m_dot_failed;   // until when
    sip_key m_secret;
};

}   // namespace socketley::dns
