#pragma once
// A shield's ban list: what its runtimes, its operator and its nodes banned, each with a reason, where it came from and
// when it ends, and what its lists name until they are read again; and what is never banned. The first ban of an
// address lasts 10 minutes, each one more within a day of the last twice as long, at most 7 days; a day without one
// starts it short again. Past a million bans the one with the least time left goes first.
#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "../../shared/net/ip_block.h"
#include "../../shared/net/shield_link.h"

namespace socketley::shield
{

// A normal prefix (normal_prefix()) as a map key: family, bits and the address's bytes.
struct prefix_key
{
    std::array<uint8_t, 18> b{};

    static prefix_key of(const ip_block& p);
    ip_block block() const;
    bool operator==(const prefix_key&) const = default;
};

struct prefix_key_hash
{
    size_t operator()(const prefix_key& k) const noexcept;
};

class ban_table
{
public:
    static constexpr size_t max_bans = 1000000;
    static constexpr int64_t first_ms = 10 * 60 * 1000;
    static constexpr int64_t longest_ms = 7 * 86400 * 1000LL;
    static constexpr int64_t quiet_ms = 86400 * 1000LL;
    // A ban that ends only when it is lifted (a hand ban given no duration).
    static constexpr int64_t forever = INT64_MAX;
    static constexpr size_t max_lists = 64;

    struct ban
    {
        reason why{reason::none};
        uint16_t source{0};
        int64_t at_ms{0};
        int64_t until_ms{0};
    };

    // What one prefix holds: a ban (why != none) and the lists that name it.
    struct entry
    {
        ban b;
        uint64_t lists{0};
    };

    // What a ban did to the table, for the kernel's maps and the nodes.
    struct change
    {
        prefix_key key;
        bool present{false};
        reason why{reason::none};
    };

    // The prefixes never banned (--allowlist, the nodes, loopback, the hops), replaced whole; `rule` names each, for why.
    void set_never(std::vector<std::pair<ip_block, std::string>> never);
    // Whether `a` is never banned, and by which rule.
    bool never(const ip_block& a, std::string* rule = nullptr) const;

    // A ban from an event: as long as the address's history says, or `duration_ms` where given (a script's word).
    // False for a prefix that is never banned. `changes` gets what moved.
    bool add_event(const ip_block& who, reason why, std::string_view source, int64_t now_ms, int64_t duration_ms,
                   std::vector<change>& changes, int64_t* until_out = nullptr);
    // A ban until `until_ms` exactly (by hand, or another node's), false for a prefix never banned.
    bool add_until(const ip_block& who, reason why, std::string_view source, int64_t now_ms, int64_t until_ms,
                   std::vector<change>& changes);
    // The ban of exactly `who` lifted, false when it had none; its lists stay.
    bool lift(const ip_block& who, std::vector<change>& changes);
    // The bans whose time is up, gone.
    void expire(int64_t now_ms, std::vector<change>& changes);
    // List `index` now names exactly `prefixes`.
    void set_list(size_t index, const std::vector<ip_block>& prefixes, std::vector<change>& changes);
    size_t list_size(size_t index) const;

    // What covers `addr`: the never rule, else the most specific ban, else a list.
    struct verdict
    {
        enum class kind : uint8_t { free, never, banned, listed } k{kind::free};
        std::string rule;
        ip_block prefix{};
        entry e{};
    };
    verdict why(const ip_block& addr) const;
    // What exactly `k` holds, nullptr for nothing: a network's own ban, not one a narrower or wider prefix has.
    const entry* exact(const prefix_key& k) const;

    // The ranges the ban file holds: every ban and list entry, without what is never banned.
    void ranges(std::vector<range4>& v4, std::vector<range6>& v6) const;
    // Each prefix with what it holds, for `bans` and the nodes.
    void each(const std::function<void(const ip_block&, const entry&)>& f) const;
    const std::string& source_name(uint16_t id) const { return m_sources[id]; }
    size_t bans() const { return m_ban_count; }
    size_t prefixes() const { return m_entries.size(); }
    uint64_t evicted() const { return m_evicted; }
    uint64_t refused_never() const { return m_refused_never; }

    // The bans and the history, as lines of text, and back; a line that does not read is skipped.
    std::string save() const;
    void load(std::string_view text, int64_t now_ms);

private:
    uint16_t source_id(std::string_view s);
    bool put(const prefix_key& k, reason why, uint16_t src, int64_t now_ms, int64_t until_ms, std::vector<change>& changes);
    void drop_ban(std::unordered_map<prefix_key, entry, prefix_key_hash>::iterator it, std::vector<change>& changes);
    void make_room(std::vector<change>& changes);

    std::unordered_map<prefix_key, entry, prefix_key_hash> m_entries;
    size_t m_ban_count{0};
    // The ends of the bans, soonest first, with entries left behind by a ban since changed; checked on the way out.
    std::vector<std::pair<int64_t, prefix_key>> m_ends;
    // Each address's last ban: when it ended and how long it was, for the next one's length.
    struct past
    {
        int64_t until_ms{0};
        int64_t length_ms{0};
    };
    std::unordered_map<prefix_key, past, prefix_key_hash> m_history;
    std::vector<std::string> m_sources{""};
    std::unordered_map<std::string, uint16_t> m_source_ids;
    std::vector<std::pair<ip_block, std::string>> m_never;
    std::vector<range4> m_never4;
    std::vector<range6> m_never6;
    std::vector<std::string> m_never4_rule, m_never6_rule;
    std::array<size_t, max_lists> m_list_sizes{};
    uint64_t m_evicted{0}, m_refused_never{0};
};

// The ranges of a prefix, as the ban file and never() compare.
range4 range_of4(const ip_block& p);
range6 range_of6(const ip_block& p);
// Sorted, merged ranges of `in` without those of `cut`.
std::vector<range4> merge_minus(std::vector<range4> in, const std::vector<range4>& cut);
std::vector<range6> merge_minus(std::vector<range6> in, const std::vector<range6>& cut);

}   // namespace socketley::shield
