#include "stream_share.h"

#include <algorithm>
#include <tuple>

namespace socketley::stream::share
{

namespace
{
constexpr int16_t invalid_record_state = 121;

bool done(rec_state s) { return s == rec_state::acknowledged || s == rec_state::archived; }

// Let go of a record: available again, or archived once delivered as often as the limit allows.
void let_go(partition_state& s, entry& e, int64_t offset, const limits& l, std::vector<int64_t>& archived)
{
    e.member.clear();
    e.lock_until = 0;
    if (e.deliveries >= l.delivery_limit)
    {
        e.state = rec_state::archived;
        archived.push_back(offset);
    }
    else
    {
        e.state = rec_state::available;
        s.available.insert(offset);
    }
}

void put64(std::string& o, int64_t v)
{
    for (int k = 7; k >= 0; --k)
        o += static_cast<char>((static_cast<uint64_t>(v) >> (8 * k)) & 0xff);
}
void put32(std::string& o, int32_t v)
{
    for (int k = 3; k >= 0; --k)
        o += static_cast<char>((static_cast<uint32_t>(v) >> (8 * k)) & 0xff);
}
void put16(std::string& o, int16_t v)
{
    o += static_cast<char>((static_cast<uint16_t>(v) >> 8) & 0xff);
    o += static_cast<char>(static_cast<uint16_t>(v) & 0xff);
}
uint64_t get(std::string_view b, size_t& at, int n, bool& ok)
{
    if (at + static_cast<size_t>(n) > b.size())
    {
        ok = false;
        return 0;
    }
    uint64_t v = 0;
    for (int k = 0; k < n; ++k)
        v = (v << 8) | static_cast<uint8_t>(b[at + static_cast<size_t>(k)]);
    at += static_cast<size_t>(n);
    return v;
}
}   // namespace

bool expire(partition_state& s, int64_t now, const limits& l, std::vector<int64_t>& archived)
{
    bool changed = false;
    for (auto& [off, e] : s.inflight)
        if (e.state == rec_state::acquired && e.lock_until <= now)
        {
            let_go(s, e, off, l, archived);
            changed = true;
        }
    return changed;
}

std::vector<acquired> acquire(partition_state& s, const std::vector<batch_span>& batches, const std::string& member,
                              int64_t now, const limits& l, int32_t max_records, bool whole)
{
    std::vector<acquired> out;
    int32_t taken = 0;
    const auto take = [&](int64_t off, entry& e) {
        e.state = rec_state::acquired;
        e.member = member;
        e.lock_until = now + l.lock_ms;
        ++e.deliveries;
        if (!out.empty() && out.back().last + 1 == off && out.back().deliveries == e.deliveries)
            out.back().last = off;
        else
            out.push_back({off, off, e.deliveries});
        ++taken;
    };
    // Those available again, in order.
    while (!s.available.empty())
    {
        if (taken >= max_records)
            return out;
        const int64_t off = *s.available.begin();
        s.available.erase(s.available.begin());
        auto it = s.inflight.find(off);
        if (it != s.inflight.end() && it->second.state == rec_state::available)
            take(off, it->second);
    }
    // New ones, as many as the in-flight bound leaves room for.
    for (const auto& b : batches)
    {
        if (b.last < s.seen_end)
            continue;
        if (taken >= max_records || s.inflight.size() >= l.max_inflight)
            break;
        const int64_t from = std::max(b.base, s.seen_end);
        if (b.control)
        {
            for (int64_t o = from; o <= b.last; ++o)
                s.inflight[o].state = rec_state::archived;
            s.seen_end = b.last + 1;
            continue;
        }
        // A batch is taken whole, as Kafka acquires it, even past `max_records`.
        int64_t o = from;
        for (; o <= b.last && (whole || taken < max_records); ++o)
            take(o, s.inflight[o]);
        s.seen_end = o;
        if (o <= b.last)
            break;
    }
    return out;
}

int16_t acknowledge(partition_state& s, const std::string& member, int64_t first, int64_t last,
                    const std::vector<int8_t>& types, int64_t now, const limits& l, std::vector<int64_t>& archived)
{
    if (first > last || last - first > 100000 || types.empty() ||
        (types.size() != 1 && types.size() != static_cast<size_t>(last - first + 1)))
        return invalid_record_state;
    // Every record of the range must be the member's (a gap may be none).
    for (int64_t o = first; o <= last; ++o)
    {
        const int8_t t = types.size() == 1 ? types[0] : types[static_cast<size_t>(o - first)];
        auto it = s.inflight.find(o);
        if (t == 0 && (it == s.inflight.end() || it->second.state != rec_state::acquired))
            continue;
        if (it == s.inflight.end() || it->second.state != rec_state::acquired || it->second.member != member)
            return invalid_record_state;
    }
    for (int64_t o = first; o <= last; ++o)
    {
        const int8_t t = types.size() == 1 ? types[0] : types[static_cast<size_t>(o - first)];
        auto it = s.inflight.find(o);
        if (it == s.inflight.end())
            continue;
        entry& e = it->second;
        switch (t)
        {
            case 0:   // a gap: no record there
                e.state = rec_state::archived;
                e.member.clear();
                break;
            case 1:
                e.state = rec_state::acknowledged;
                e.member.clear();
                break;
            case 2:
                let_go(s, e, o, l, archived);
                break;
            case 3:
                e.state = rec_state::archived;
                e.member.clear();
                archived.push_back(o);
                break;
            case 4:   // renew (KIP-1222): the lock begins again
                e.lock_until = now + l.lock_ms;
                break;
            default:
                return invalid_record_state;
        }
    }
    return 0;
}

bool release_member(partition_state& s, const std::string& member, const limits& l, std::vector<int64_t>& archived)
{
    bool changed = false;
    for (auto& [off, e] : s.inflight)
        if (e.state == rec_state::acquired && e.member == member)
        {
            let_go(s, e, off, l, archived);
            changed = true;
        }
    return changed;
}

void advance(partition_state& s, int64_t log_start)
{
    if (s.start < log_start)
    {
        s.start = log_start;
        s.inflight.erase(s.inflight.begin(), s.inflight.lower_bound(log_start));
        s.available.erase(s.available.begin(), s.available.lower_bound(log_start));
    }
    if (s.seen_end < s.start)
        s.seen_end = s.start;
    while (true)
    {
        if (s.inflight.empty())
        {
            s.start = std::max(s.start, s.seen_end);
            return;
        }
        auto it = s.inflight.begin();
        // Below the first record handed out and below what was looked at, there was none.
        if (it->first > s.start)
            s.start = it->first;
        if (!done(it->second.state))
            return;
        s.start = it->first + 1;
        s.inflight.erase(it);
    }
}

std::string snapshot(const partition_state& s)
{
    std::string o;
    put16(o, 0);   // the form's version
    put64(o, s.start);
    put32(o, s.state_epoch);
    put64(o, s.seen_end);
    // Runs of records alike: first, last, state, deliveries.
    std::vector<std::tuple<int64_t, int64_t, uint8_t, int16_t>> runs;
    for (const auto& [off, e] : s.inflight)
    {
        const uint8_t st = static_cast<uint8_t>(e.state == rec_state::acquired ? rec_state::available : e.state);
        if (!runs.empty() && std::get<1>(runs.back()) + 1 == off && std::get<2>(runs.back()) == st &&
            std::get<3>(runs.back()) == e.deliveries)
            std::get<1>(runs.back()) = off;
        else
            runs.emplace_back(off, off, st, e.deliveries);
    }
    put32(o, static_cast<int32_t>(runs.size()));
    for (const auto& [f, l, st, d] : runs)
    {
        put64(o, f);
        put64(o, l);
        o += static_cast<char>(st);
        put16(o, d);
    }
    return o;
}

bool load(std::string_view b, partition_state& s)
{
    size_t at = 0;
    bool ok = true;
    if (static_cast<int16_t>(get(b, at, 2, ok)) != 0 || !ok)
        return false;
    s = partition_state{};
    s.start = static_cast<int64_t>(get(b, at, 8, ok));
    s.state_epoch = static_cast<int32_t>(get(b, at, 4, ok));
    s.seen_end = static_cast<int64_t>(get(b, at, 8, ok));
    const auto n = static_cast<int32_t>(get(b, at, 4, ok));
    if (!ok || n < 0 || static_cast<size_t>(n) > (b.size() - at) / 19)
        return false;
    for (int32_t i = 0; i < n && ok; ++i)
    {
        const auto f = static_cast<int64_t>(get(b, at, 8, ok));
        const auto l = static_cast<int64_t>(get(b, at, 8, ok));
        const auto st = static_cast<uint8_t>(get(b, at, 1, ok));
        const auto d = static_cast<int16_t>(get(b, at, 2, ok));
        // Offsets are never negative, so the run's length cannot overflow.
        if (!ok || f < 0 || l < f || l - f > 100000 || (st != 0 && st != 2 && st != 4))
            return false;
        for (int64_t o = f; o <= l; ++o)
        {
            s.inflight[o] = {static_cast<rec_state>(st), d, 0, {}};
            if (st == 0)
                s.available.insert(o);
        }
    }
    return ok;
}

std::string state_key(std::string_view group, std::string_view topic, int32_t p)
{
    std::string k(group);
    k += '\0';
    k += topic;
    k += '\0';
    k += std::to_string(p);
    return k;
}

size_t archive_ready(partition_state& s, size_t n, int64_t end, std::vector<int64_t>& archived)
{
    size_t done_n = 0;
    while (done_n < n && !s.available.empty())
    {
        const int64_t off = *s.available.begin();
        s.available.erase(s.available.begin());
        auto it = s.inflight.find(off);
        if (it == s.inflight.end() || it->second.state != rec_state::available)
            continue;
        it->second.state = rec_state::archived;
        archived.push_back(off);
        ++done_n;
    }
    if (s.seen_end < s.start)
        s.seen_end = s.start;
    while (done_n < n && s.seen_end < end)
    {
        s.inflight[s.seen_end].state = rec_state::archived;
        archived.push_back(s.seen_end);
        ++s.seen_end;
        ++done_n;
    }
    return done_n;
}

std::map<std::string, std::map<std::string, std::vector<int32_t>>> assign(
    const std::vector<member_sub>& members, const std::map<std::string, int32_t>& partitions)
{
    std::map<std::string, std::map<std::string, std::vector<int32_t>>> out;
    for (const auto& m : members)
        out[m.id];
    for (const auto& [topic, count] : partitions)
    {
        std::vector<std::string> eligible;
        for (const auto& m : members)
            if (std::find(m.topics.begin(), m.topics.end(), topic) != m.topics.end())
                eligible.push_back(m.id);
        if (eligible.empty() || count <= 0)
            continue;
        std::sort(eligible.begin(), eligible.end());
        const size_t n = eligible.size(), p = static_cast<size_t>(count);
        if (n <= p)
            for (size_t i = 0; i < p; ++i)
                out[eligible[i % n]][topic].push_back(static_cast<int32_t>(i));
        else
            for (size_t i = 0; i < n; ++i)
                out[eligible[i]][topic].push_back(static_cast<int32_t>(i % p));
    }
    return out;
}

}   // namespace socketley::stream::share
