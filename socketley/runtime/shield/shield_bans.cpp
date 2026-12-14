#include "shield_bans.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <charconv>
#include <cstring>
#include <limits>
#include <unordered_set>

#include "../../shared/util/keyed_hash.h"

namespace socketley::shield
{

namespace
{

uint32_t v4_of(const ip_block& b)
{
    uint32_t v = 0;
    std::memcpy(&v, b.addr, 4);
    return ntohl(v);
}

uint64_t v6_high(const ip_block& b)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v = (v << 8) | b.addr[i];
    return v;
}

// The ends heap ordered soonest first.
bool later(const std::pair<int64_t, prefix_key>& a, const std::pair<int64_t, prefix_key>& b)
{
    return a.first > b.first;
}

template <class R, class T>
std::vector<R> merge_minus_impl(std::vector<R> in, const std::vector<R>& cut)
{
    std::sort(in.begin(), in.end(), [](const R& a, const R& b) { return a.first < b.first; });
    std::vector<R> merged;
    merged.reserve(in.size());
    for (const R& r : in)
    {
        // Adjacent ranges join too, so the reader's search sees one.
        if (!merged.empty() && (r.first <= merged.back().last ||
                                (merged.back().last != std::numeric_limits<T>::max() && r.first == merged.back().last + 1)))
            merged.back().last = std::max(merged.back().last, r.last);
        else
            merged.push_back(r);
    }
    if (cut.empty())
        return merged;
    std::vector<R> out;
    out.reserve(merged.size());
    size_t c = 0;
    for (R r : merged)
    {
        while (c < cut.size() && cut[c].last < r.first)
            ++c;
        bool whole_gone = false;
        for (size_t k = c; k < cut.size() && cut[k].first <= r.last; ++k)
        {
            if (cut[k].first > r.first)
                out.push_back({r.first, static_cast<T>(cut[k].first - 1)});
            if (cut[k].last >= r.last)
            {
                whole_gone = true;
                break;
            }
            r.first = static_cast<T>(cut[k].last + 1);
        }
        if (!whole_gone)
            out.push_back(r);
    }
    return out;
}

template <class R, class T>
bool covered(const std::vector<R>& ranges, T first, T last)
{
    auto it = std::upper_bound(ranges.begin(), ranges.end(), first, [](T x, const R& r) { return x < r.first; });
    if (it == ranges.begin())
        return false;
    --it;
    return it->first <= first && it->last >= last;
}

}   // namespace

prefix_key prefix_key::of(const ip_block& p)
{
    prefix_key k;
    k.b[0] = p.family == AF_INET ? 4 : 6;
    k.b[1] = p.bits;
    std::memcpy(k.b.data() + 2, p.addr, 16);
    return k;
}

ip_block prefix_key::block() const
{
    ip_block p;
    p.family = b[0] == 4 ? AF_INET : AF_INET6;
    p.bits = b[1];
    std::memcpy(p.addr, b.data() + 2, 16);
    return p;
}

size_t prefix_key_hash::operator()(const prefix_key& k) const noexcept
{
    return static_cast<size_t>(keyed_hash(std::string_view(reinterpret_cast<const char*>(k.b.data()), k.b.size())));
}

range4 range_of4(const ip_block& p)
{
    const uint32_t mask = p.bits == 0 ? 0 : p.bits >= 32 ? 0xffffffffu : ~((uint32_t{1} << (32 - p.bits)) - 1);
    const uint32_t base = v4_of(p) & mask;
    return {base, base | ~mask};
}

range6 range_of6(const ip_block& p)
{
    const int bits = std::min<int>(p.bits, 64);
    const uint64_t mask = bits == 0 ? 0 : bits >= 64 ? ~uint64_t{0} : ~((uint64_t{1} << (64 - bits)) - 1);
    const uint64_t base = v6_high(p) & mask;
    return {base, base | ~mask};
}

std::vector<range4> merge_minus(std::vector<range4> in, const std::vector<range4>& cut)
{
    return merge_minus_impl<range4, uint32_t>(std::move(in), cut);
}

std::vector<range6> merge_minus(std::vector<range6> in, const std::vector<range6>& cut)
{
    return merge_minus_impl<range6, uint64_t>(std::move(in), cut);
}

void ban_table::set_never(std::vector<std::pair<ip_block, std::string>> never)
{
    m_never = std::move(never);
    std::vector<range4> v4;
    std::vector<range6> v6;
    for (auto& [p, rule] : m_never)
    {
        p = normal_prefix(p, false);
        if (p.family == AF_INET)
            v4.push_back(range_of4(p));
        else if (p.family == AF_INET6)
            v6.push_back(range_of6(p));
    }
    m_never4 = merge_minus(std::move(v4), {});
    m_never6 = merge_minus(std::move(v6), {});
}

bool ban_table::never(const ip_block& a, std::string* rule) const
{
    bool hit = false;
    if (a.family == AF_INET)
    {
        const range4 r = range_of4(a);
        hit = covered<range4, uint32_t>(m_never4, r.first, r.last);
    }
    else if (a.family == AF_INET6)
    {
        const range6 r = range_of6(a);
        hit = covered<range6, uint64_t>(m_never6, r.first, r.last);
    }
    if (hit && rule)
        for (const auto& [p, name] : m_never)
        {
            if (p.family != a.family)
                continue;
            const bool in = a.family == AF_INET
                                ? range_of4(p).first <= range_of4(a).first && range_of4(p).last >= range_of4(a).last
                                : range_of6(p).first <= range_of6(a).first && range_of6(p).last >= range_of6(a).last;
            if (in)
            {
                *rule = name;
                break;
            }
        }
    return hit;
}

uint16_t ban_table::source_id(std::string_view s)
{
    const std::string key(s);
    if (const auto it = m_source_ids.find(key); it != m_source_ids.end())
        return it->second;
    if (m_sources.size() >= 65535)
        return 0;
    const auto id = static_cast<uint16_t>(m_sources.size());
    m_sources.push_back(key);
    m_source_ids.emplace(key, id);
    return id;
}

bool ban_table::put(const prefix_key& k, reason why, uint16_t src, int64_t now_ms, int64_t until_ms,
                    std::vector<change>& changes)
{
    entry& e = m_entries[k];
    const bool fresh = e.b.why == reason::none;
    e.b = {why, src, now_ms, until_ms};
    m_ends.emplace_back(until_ms, k);
    std::push_heap(m_ends.begin(), m_ends.end(), later);
    changes.push_back({k, true, why});
    if (fresh && ++m_ban_count > max_bans)
        make_room(changes);
    return true;
}

void ban_table::drop_ban(std::unordered_map<prefix_key, entry, prefix_key_hash>::iterator it,
                         std::vector<change>& changes)
{
    if (it->second.b.why == reason::none)
        return;
    it->second.b = {};
    --m_ban_count;
    if (it->second.lists == 0)
    {
        changes.push_back({it->first, false, reason::none});
        m_entries.erase(it);
    }
    else
        changes.push_back({it->first, true, reason::list});
}

void ban_table::make_room(std::vector<change>& changes)
{
    while (m_ban_count > max_bans && !m_ends.empty())
    {
        std::pop_heap(m_ends.begin(), m_ends.end(), later);
        const auto [until, k] = m_ends.back();
        m_ends.pop_back();
        const auto it = m_entries.find(k);
        if (it == m_entries.end() || it->second.b.why == reason::none || it->second.b.until_ms != until)
            continue;
        drop_ban(it, changes);
        ++m_evicted;
    }
}

bool ban_table::add_event(const ip_block& who, reason why, std::string_view source, int64_t now_ms, int64_t duration_ms,
                          std::vector<change>& changes, int64_t* until_out)
{
    const ip_block p = normal_prefix(who);
    if (never(p))
    {
        ++m_refused_never;
        return false;
    }
    const prefix_key k = prefix_key::of(p);
    if (const auto it = m_entries.find(k); it != m_entries.end() && it->second.b.why != reason::none &&
                                           it->second.b.until_ms > now_ms && duration_ms < 0)
    {
        // Already banned: the ban in force stands, and the history is not doubled twice for one offence.
        if (until_out)
            *until_out = it->second.b.until_ms;
        return true;
    }
    int64_t length = first_ms;
    past& h = m_history[k];
    if (h.until_ms && now_ms - h.until_ms < quiet_ms)
        length = std::min(longest_ms, std::max(first_ms, h.length_ms * 2));
    if (duration_ms >= 0)
        length = duration_ms;
    const int64_t until = length >= forever - now_ms ? forever : now_ms + length;
    h = {until == forever ? now_ms + longest_ms : until, length};
    if (until_out)
        *until_out = until;
    // The history is kept for a day after a ban ends, and at most as many as the bans.
    if (m_history.size() > 2 * max_bans)
        std::erase_if(m_history, [&](const auto& x) { return now_ms - x.second.until_ms >= quiet_ms; });
    return put(k, why, source_id(source), now_ms, until, changes);
}

bool ban_table::add_until(const ip_block& who, reason why, std::string_view source, int64_t now_ms, int64_t until_ms,
                          std::vector<change>& changes)
{
    const ip_block p = normal_prefix(who);
    if (never(p))
    {
        ++m_refused_never;
        return false;
    }
    if (until_ms <= now_ms)
        return false;
    return put(prefix_key::of(p), why, source_id(source), now_ms, until_ms, changes);
}

bool ban_table::lift(const ip_block& who, std::vector<change>& changes)
{
    const auto it = m_entries.find(prefix_key::of(normal_prefix(who)));
    if (it == m_entries.end() || it->second.b.why == reason::none)
        return false;
    drop_ban(it, changes);
    return true;
}

void ban_table::expire(int64_t now_ms, std::vector<change>& changes)
{
    while (!m_ends.empty() && m_ends.front().first <= now_ms)
    {
        std::pop_heap(m_ends.begin(), m_ends.end(), later);
        const auto [until, k] = m_ends.back();
        m_ends.pop_back();
        const auto it = m_entries.find(k);
        if (it != m_entries.end() && it->second.b.why != reason::none && it->second.b.until_ms == until)
            drop_ban(it, changes);
    }
}

void ban_table::set_list(size_t index, const std::vector<ip_block>& prefixes, std::vector<change>& changes)
{
    if (index >= max_lists)
        return;
    const uint64_t bit = uint64_t{1} << index;
    std::unordered_set<prefix_key, prefix_key_hash> next;
    next.reserve(prefixes.size());
    for (const ip_block& p : prefixes)
        next.insert(prefix_key::of(normal_prefix(p)));
    for (auto it = m_entries.begin(); it != m_entries.end();)
    {
        if ((it->second.lists & bit) && !next.contains(it->first))
        {
            it->second.lists &= ~bit;
            if (it->second.lists == 0 && it->second.b.why == reason::none)
            {
                changes.push_back({it->first, false, reason::none});
                it = m_entries.erase(it);
                continue;
            }
        }
        ++it;
    }
    for (const prefix_key& k : next)
    {
        entry& e = m_entries[k];
        if (e.lists == 0 && e.b.why == reason::none)
            changes.push_back({k, true, reason::list});
        e.lists |= bit;
    }
    m_list_sizes[index] = next.size();
}

size_t ban_table::list_size(size_t index) const
{
    return index < max_lists ? m_list_sizes[index] : 0;
}

ban_table::verdict ban_table::why(const ip_block& addr) const
{
    verdict v;
    const ip_block a = normal_prefix(addr, false);
    if (never(a, &v.rule))
    {
        v.k = verdict::kind::never;
        v.prefix = a;
        return v;
    }
    // A ban says more than a list does, so a list entry is the answer only where no ban covers the address.
    const int top = a.family == AF_INET ? 32 : 64;
    for (int bits = top; bits >= 0; --bits)
    {
        ip_block p = a;
        p.bits = static_cast<uint8_t>(bits);
        p = normal_prefix(p);
        const auto it = m_entries.find(prefix_key::of(p));
        if (it == m_entries.end())
            continue;
        if (it->second.b.why != reason::none)
        {
            v.prefix = p;
            v.e = it->second;
            v.k = verdict::kind::banned;
            return v;
        }
        if (v.k == verdict::kind::free)
        {
            v.prefix = p;
            v.e = it->second;
            v.k = verdict::kind::listed;
        }
    }
    return v;
}

const ban_table::entry* ban_table::exact(const prefix_key& k) const
{
    const auto it = m_entries.find(k);
    return it == m_entries.end() ? nullptr : &it->second;
}

void ban_table::ranges(std::vector<range4>& v4, std::vector<range6>& v6) const
{
    std::vector<range4> a4;
    std::vector<range6> a6;
    for (const auto& [k, e] : m_entries)
    {
        const ip_block p = k.block();
        if (p.family == AF_INET)
            a4.push_back(range_of4(p));
        else
            a6.push_back(range_of6(p));
    }
    v4 = merge_minus(std::move(a4), m_never4);
    v6 = merge_minus(std::move(a6), m_never6);
}

void ban_table::each(const std::function<void(const ip_block&, const entry&)>& f) const
{
    for (const auto& [k, e] : m_entries)
        f(k.block(), e);
}

std::string ban_table::save() const
{
    std::string out = "socketley-shield-bans 1\n";
    for (const auto& [k, e] : m_entries)
        if (e.b.why != reason::none)
            out += "b " + prefix_text(k.block()) + " " + reason_name(e.b.why) + " " + std::to_string(e.b.at_ms) + " " +
                   std::to_string(e.b.until_ms) + " " + m_sources[e.b.source] + "\n";
    for (const auto& [k, h] : m_history)
        out += "h " + prefix_text(k.block()) + " " + std::to_string(h.until_ms) + " " + std::to_string(h.length_ms) +
               "\n";
    return out;
}

void ban_table::load(std::string_view text, int64_t now_ms)
{
    std::vector<change> ignored;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        std::vector<std::string_view> w;
        for (size_t i = 0; i < 6 && !line.empty(); ++i)
        {
            const size_t sp = i == 5 ? std::string_view::npos : line.find(' ');
            w.push_back(line.substr(0, sp));
            line = sp == std::string_view::npos ? std::string_view{} : line.substr(sp + 1);
        }
        const auto num = [](std::string_view s, int64_t& v) {
            const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
            return ec == std::errc{} && p == s.data() + s.size();
        };
        ip_block p;
        if (w.size() >= 5 && w[0] == "b" && ip_block::parse(w[1], p))
        {
            reason why;
            int64_t at = 0, until = 0;
            if (!reason_of(w[2], why) || why == reason::none || !num(w[3], at) || !num(w[4], until) || until <= now_ms)
                continue;
            add_until(p, why, w.size() > 5 ? w[5] : std::string_view{}, at, until, ignored);
        }
        else if (w.size() == 4 && w[0] == "h" && ip_block::parse(w[1], p))
        {
            int64_t until = 0, length = 0;
            if (num(w[2], until) && num(w[3], length) && now_ms - until < quiet_ms)
                m_history[prefix_key::of(normal_prefix(p))] = {until, length};
        }
    }
}

}   // namespace socketley::shield
