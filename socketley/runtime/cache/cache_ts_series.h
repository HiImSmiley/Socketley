#pragma once
// The time series of the cache's TS.* family (cache_ts.cpp): a series' samples in chunks, compressed (Gorilla blocks,
// shared/util/gorilla.h) or plain, its settings and labels, the compaction rules it feeds and the source it is fed by,
// and the aggregations its range queries and its rules compute.  Answers are shaped as RedisTimeSeries 8.12 shapes
// them; the module's sources were not read, its behaviour was taken from a running server.
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "cache_ext.h"
#include "../../shared/util/gorilla.h"

namespace ts
{

struct sample
{
    int64_t ts;
    double v;
};

enum dup_t : int8_t { dp_none = -1, dp_block = 0, dp_first, dp_last, dp_min, dp_max, dp_sum };
inline constexpr std::string_view dup_names[] = {"block", "first", "last", "min", "max", "sum"};

enum agg_t : uint8_t
{
    ag_avg, ag_sum, ag_min, ag_max, ag_range, ag_count, ag_first, ag_last, ag_std_p, ag_std_s, ag_var_p, ag_var_s,
    ag_twa, ag_countnan, ag_countall, ag_n
};
inline constexpr std::string_view agg_names[] = {"avg", "sum", "min", "max", "range", "count", "first", "last",
                                                 "std.p", "std.s", "var.p", "var.s", "twa", "countnan", "countall"};
inline constexpr std::string_view agg_upper[] = {"AVG", "SUM", "MIN", "MAX", "RANGE", "COUNT", "FIRST", "LAST",
                                                 "STD.P", "STD.S", "VAR.P", "VAR.S", "TWA", "COUNTNAN", "COUNTALL"};

inline constexpr int64_t no_floor = std::numeric_limits<int64_t>::min();

// The start of the bucket of `dur` that holds `t`, buckets laid out from `align`.
inline int64_t bucket_of(int64_t t, int64_t dur, int64_t align)
{
    const __int128 off = (static_cast<__int128>(t) - align) % dur;
    const __int128 m = off < 0 ? off + dur : off;
    return static_cast<int64_t>(static_cast<__int128>(t) - m);
}

// One chunk: plain samples, or a packed block; `size` is the bytes the module would hold it in.
struct chunk
{
    bool packed{false};
    uint32_t size{0};
    std::vector<sample> raw;
    socketley::gorilla::block blk;

    size_t count() const { return packed ? blk.count() : raw.size(); }
    bool empty() const { return count() == 0; }
    int64_t first_ts() const { return packed ? blk.first_ts() : raw.front().ts; }
    int64_t last_ts() const { return packed ? blk.last_ts() : raw.back().ts; }
    sample last() const { return packed ? sample{blk.last_ts(), blk.last_value()} : raw.back(); }
    size_t heap() const { return packed ? blk.heap_bytes() : raw.capacity() * sizeof(sample); }

    static chunk fresh(bool packed, uint32_t size)
    {
        chunk c;
        c.packed = packed;
        c.size = size;
        if (packed) c.blk = socketley::gorilla::block(size);
        return c;
    }
    // Its samples, in time order.
    void unpack(std::vector<sample>& out) const
    {
        if (!packed)
        {
            out.insert(out.end(), raw.begin(), raw.end());
            return;
        }
        socketley::gorilla::block::reader r(blk);
        sample s;
        while (r.next(s.ts, s.v)) out.push_back(s);
    }
    // f(sample) for each in time order until f answers false.
    template <class F>
    void each(F&& f) const
    {
        if (!packed)
        {
            for (const auto& s : raw)
                if (!f(s)) return;
            return;
        }
        socketley::gorilla::block::reader r(blk);
        sample s;
        while (r.next(s.ts, s.v))
            if (!f(s)) return;
    }
    // Packs `v` again, the budget grown when it needs more (an upsert may grow a chunk past its size).
    void repack(const std::vector<sample>& v)
    {
        if (!packed)
        {
            raw = v;
            return;
        }
        socketley::gorilla::block b(std::max<size_t>(size, 1) * 64 + 64 * v.size());
        for (const auto& s : v) b.append(s.ts, s.v);
        const size_t used = (b.bytes_used() + 7) / 8 * 8;
        if (used > size) size = static_cast<uint32_t>(used);
        b.set_cap_bytes(size);
        blk = std::move(b);
    }
};

struct rule
{
    std::string dest;
    uint64_t dest_id{0};
    int64_t bucket{1};
    agg_t agg{ag_avg};
    int64_t align{0};
    // The bucket samples are still arriving in, written to the destination once a later one begins.
    bool open_set{false};
    int64_t open{0};
    // The first sample the rule saw: a rule made on a series with samples aggregates only what came after it.
    int64_t since{0};
    // TWA's sample before the open bucket, as it was when the bucket opened (the module keeps it so).
    bool has_prev{false};
    sample prev{};
};

class series final : public ext_object
{
public:
    uint64_t id{0};
    // The key it was last seen at: a RENAME moves it without telling it, and its partners are told on its next use.
    std::string self;
    int64_t retention{0};
    uint32_t chunk_size{4096};
    bool compressed{true};
    int8_t dup{dp_block};
    int64_t ign_t{0};
    double ign_v{0};
    std::vector<std::pair<std::string, std::string>> labels;
    std::string src;
    uint64_t src_id{0};
    std::vector<rule> rules;
    std::vector<chunk> chunks;
    // Samples older than this are past the retention, though their chunk may not have been let go yet.
    int64_t floor{no_floor};
    // The heap of every chunk but the newest, kept so that an append is not charged a walk of them all.
    mutable size_t rest_heap{0};
    mutable bool rest_dirty{true};

    ext_kind kind() const override { return ext_kind::timeseries; }
    std::unique_ptr<ext_object> clone() const override;
    size_t heap_bytes() const override;
    void serialize(std::string& out) const override;
    size_t size() const override { return 1; }

    bool any() const { return chunks.size() > 1 || !chunks.front().empty(); }
    int64_t last_ts() const
    {
        for (size_t i = chunks.size(); i-- > 0;)
            if (!chunks[i].empty()) return chunks[i].last_ts();
        return 0;
    }
    sample last() const
    {
        for (size_t i = chunks.size(); i-- > 0;)
            if (!chunks[i].empty()) return chunks[i].last();
        return {0, 0};
    }
    const std::string* label(std::string_view name) const
    {
        for (const auto& [k, v] : labels)
            if (k == name) return &v;
        return nullptr;
    }

    void reset_chunks()
    {
        chunks.assign(1, chunk::fresh(compressed, chunk_size));
        rest_dirty = true;
    }

    // The samples in [from, to] that the retention keeps, in time order.
    void collect(int64_t from, int64_t to, std::vector<sample>& out) const
    {
        if (from < floor) from = floor;
        if (from > to) return;
        size_t i = first_chunk_from(from);
        for (; i < chunks.size(); ++i)
        {
            const chunk& c = chunks[i];
            if (c.empty()) continue;
            if (c.first_ts() > to) break;
            c.each([&](const sample& s) {
                if (s.ts > to) return false;
                if (s.ts >= from) out.push_back(s);
                return true;
            });
        }
    }
    // The last sample before `t` that is no NaN (TWA's left neighbour, LAST's filling of an empty bucket).
    bool before(int64_t t, sample& out, bool skip_nan) const
    {
        bool found = false;
        size_t i = first_chunk_from(t);
        if (i >= chunks.size()) i = chunks.size() - 1;
        for (size_t k = i + 1; k-- > 0;)
        {
            const chunk& c = chunks[k];
            if (c.empty() || c.first_ts() >= t) continue;
            c.each([&](const sample& s) {
                if (s.ts >= t) return false;
                if (s.ts >= floor && !(skip_nan && std::isnan(s.v)))
                {
                    out = s;
                    found = true;
                }
                return true;
            });
            if (found) return true;
        }
        return false;
    }
    // The first sample at or after `t` that is no NaN (TWA's right neighbour).
    bool after(int64_t t, sample& out) const
    {
        if (t < floor) t = floor;
        bool found = false;
        for (size_t i = first_chunk_from(t); i < chunks.size() && !found; ++i)
        {
            const chunk& c = chunks[i];
            if (c.empty() || c.last_ts() < t) continue;
            c.each([&](const sample& s) {
                if (s.ts >= t && !std::isnan(s.v))
                {
                    out = s;
                    found = true;
                    return false;
                }
                return true;
            });
        }
        return found;
    }
    // The samples the retention keeps.
    int64_t live_count() const
    {
        int64_t n = 0;
        for (const auto& c : chunks)
        {
            if (c.empty()) continue;
            if (floor == no_floor || c.first_ts() >= floor) n += static_cast<int64_t>(c.count());
            else if (c.last_ts() >= floor)
                c.each([&](const sample& s) {
                    if (s.ts >= floor) ++n;
                    return true;
                });
        }
        return n;
    }
    int64_t first_live_ts() const
    {
        int64_t out = 0;
        bool found = false;
        for (const auto& c : chunks)
        {
            if (c.empty() || (floor != no_floor && c.last_ts() < floor)) continue;
            c.each([&](const sample& s) {
                if (s.ts >= floor)
                {
                    out = s.ts;
                    found = true;
                    return false;
                }
                return true;
            });
            if (found) break;
        }
        return out;
    }

    // The index of the first chunk that may hold a sample at or after `t`.
    size_t first_chunk_from(int64_t t) const
    {
        size_t lo = 0, hi = chunks.size();
        while (lo < hi)
        {
            const size_t mid = (lo + hi) / 2;
            if (!chunks[mid].empty() && chunks[mid].last_ts() < t) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }
    // The index of the chunk a sample at `t` that is not newest belongs in.
    size_t chunk_for(int64_t t) const
    {
        size_t lo = 0, hi = chunks.size();
        while (lo + 1 < hi)
        {
            const size_t mid = (lo + hi) / 2;
            if (chunks[mid].first_ts() <= t) lo = mid;
            else hi = mid;
        }
        return lo;
    }

    // Appends a sample newer than every other; the retention's floor moves, and when a new chunk is begun the chunks
    // wholly past the floor as it stood before this sample are let go.
    void append(int64_t t, double v)
    {
        const int64_t before = floor;
        chunk& c = chunks.back();
        bool fits;
        if (c.packed) fits = c.blk.append(t, v);
        else
        {
            fits = (c.raw.size() + 1) * sizeof(sample) <= c.size;
            if (fits)
            {
                if (c.raw.capacity() == 0) c.raw.reserve(c.size / sizeof(sample));
                c.raw.push_back({t, v});
            }
        }
        if (!fits)
        {
            rest_dirty = true;
            chunks.push_back(chunk::fresh(compressed, chunk_size));
            chunk& n = chunks.back();
            if (n.packed) n.blk.append(t, v);
            else
            {
                n.raw.reserve(n.size / sizeof(sample));
                n.raw.push_back({t, v});
            }
        }
        if (retention > 0) floor = t - retention;
        if (!fits && before != no_floor)
            while (chunks.size() > 1 && chunks.front().last_ts() < before) chunks.erase(chunks.begin());
    }

    // The value at `t` when a sample is there.
    bool value_at(int64_t t, double& v) const
    {
        const chunk& c = chunks[chunk_for(t)];
        bool found = false;
        c.each([&](const sample& s) {
            if (s.ts == t) { v = s.v; found = true; return false; }
            return s.ts < t;
        });
        return found;
    }

    // Puts a sample at `t`, older than the newest: `merge(old, out)` decides what an existing one becomes and answers
    // false to refuse; true when the series changed.
    template <class Merge>
    int upsert(int64_t t, double v, Merge&& merge)
    {
        rest_dirty = true;
        const size_t ci = chunk_for(t);
        chunk& c = chunks[ci];
        if (!c.packed)
        {
            auto it = std::lower_bound(c.raw.begin(), c.raw.end(), t,
                                       [](const sample& s, int64_t x) { return s.ts < x; });
            if (it != c.raw.end() && it->ts == t)
            {
                double out = v;
                if (!merge(it->v, out)) return -1;
                it->v = out;
                return 1;
            }
            c.raw.insert(it, {t, v});
            c.size = std::max<uint32_t>(c.size, static_cast<uint32_t>(c.raw.size() * sizeof(sample)));
            if (c.size > chunk_size && c.raw.size() >= 2)
            {
                // A chunk grown past the series' chunk size is halved, the larger half first, each sized to fit.
                const size_t left = (c.raw.size() + 1) / 2;
                chunk right = chunk::fresh(false, 0);
                right.raw.assign(c.raw.begin() + static_cast<std::ptrdiff_t>(left), c.raw.end());
                right.size = static_cast<uint32_t>(right.raw.size() * sizeof(sample));
                c.raw.resize(left);
                c.raw.shrink_to_fit();
                c.size = static_cast<uint32_t>(left * sizeof(sample));
                chunks.insert(chunks.begin() + static_cast<std::ptrdiff_t>(ci) + 1, std::move(right));
            }
            return 1;
        }
        std::vector<sample> all;
        all.reserve(c.count() + 1);
        c.unpack(all);
        auto it = std::lower_bound(all.begin(), all.end(), t, [](const sample& s, int64_t x) { return s.ts < x; });
        if (it != all.end() && it->ts == t)
        {
            double out = v;
            if (!merge(it->v, out)) return -1;
            if (std::memcmp(&out, &it->v, sizeof out) == 0) return 1;
            it->v = out;
        }
        else
            all.insert(it, {t, v});
        c.repack(all);
        return 1;
    }

    // Removes the samples in [from, to]; their count.
    int64_t remove(int64_t from, int64_t to)
    {
        rest_dirty = true;
        int64_t gone = 0;
        std::vector<chunk> keep;
        keep.reserve(chunks.size());
        std::vector<sample> tmp;
        for (auto& c : chunks)
        {
            if (c.empty() || c.last_ts() < from || c.first_ts() > to)
            {
                if (!c.empty()) keep.push_back(std::move(c));
                continue;
            }
            tmp.clear();
            c.unpack(tmp);
            const size_t before = tmp.size();
            tmp.erase(std::remove_if(tmp.begin(), tmp.end(),
                                     [&](const sample& s) { return s.ts >= from && s.ts <= to; }),
                      tmp.end());
            gone += static_cast<int64_t>(before - tmp.size());
            if (tmp.empty()) continue;
            if (before != tmp.size())
            {
                if (c.packed)
                {
                    const uint32_t sz = c.size;
                    c.blk = socketley::gorilla::block(sz);
                    c.repack(tmp);
                    c.size = sz;
                }
                else
                    c.raw = tmp;
            }
            keep.push_back(std::move(c));
        }
        chunks = std::move(keep);
        if (chunks.empty()) reset_chunks();
        return gone;
    }
};

// ─── aggregation ───────────────────────────────────────────────────────────

// One aggregator's running state over a bucket's samples.
struct acc
{
    agg_t a{ag_avg};
    int64_t n{0}, nan_n{0}, all_n{0};
    double sum{0}, sq{0}, mn{0}, mx{0}, first{0}, last{0}, mean{0};
    bool overflow{false};
    std::vector<sample> pts;   // TWA's

    void reset()
    {
        n = nan_n = all_n = 0;
        sum = sq = mn = mx = first = last = mean = 0;
        overflow = false;
        pts.clear();
    }
    void add(const sample& s)
    {
        ++all_n;
        if (std::isnan(s.v))
        {
            ++nan_n;
            return;
        }
        const double v = s.v;
        if (n == 0) { mn = mx = first = v; }
        else
        {
            if (v < mn) mn = v;
            if (v > mx) mx = v;
        }
        last = v;
        ++n;
        sum += v;
        sq += v * v;
        mean += (v - mean) / static_cast<double>(n);
        if (a == ag_twa) pts.push_back(s);
    }
    // The sum of squared deviations from the mean, from the sums as the module figures it (so it rounds alike).
    double spread() const
    {
        const double cnt = static_cast<double>(n);
        const double m = sum / cnt;
        return sq - 2 * m * sum + m * m * cnt;
    }
    // Whether it has seen anything it aggregates.
    bool seen() const { return a == ag_countall ? all_n > 0 : a == ag_countnan ? nan_n > 0 : n > 0; }
    double value() const
    {
        const double nan = std::numeric_limits<double>::quiet_NaN();
        switch (a)
        {
            case ag_avg:
            {
                if (n == 0) return nan;
                const double v = sum / static_cast<double>(n);
                return std::isinf(v) && std::isfinite(mn) && std::isfinite(mx) ? mean : v;
            }
            case ag_sum: return sum;
            case ag_min: return n ? mn : nan;
            case ag_max: return n ? mx : nan;
            case ag_range: return n ? mx - mn : nan;
            case ag_count: return static_cast<double>(n);
            case ag_first: return n ? first : nan;
            case ag_last: return n ? last : nan;
            case ag_var_p: return n ? spread() / static_cast<double>(n) : nan;
            case ag_var_s: return n > 1 ? spread() / static_cast<double>(n - 1) : n == 1 ? 0 : nan;
            case ag_std_p: return n ? std::sqrt(spread() / static_cast<double>(n)) : nan;
            case ag_std_s: return n > 1 ? std::sqrt(spread() / static_cast<double>(n - 1)) : n == 1 ? 0 : nan;
            case ag_countnan: return static_cast<double>(nan_n);
            case ag_countall: return static_cast<double>(all_n);
            default: return nan;
        }
    }
};

inline double lerp(const sample& a, const sample& b, int64_t t)
{
    return a.v + (b.v - a.v) * static_cast<double>(t - a.ts) / static_cast<double>(b.ts - a.ts);
}

// The time-weighted average over [lo, hi] of the samples `pts` (time order, no NaN), with the neighbours outside
// it where there are some; NaN when there is nothing to weigh.
inline double twa(const std::vector<sample>& pts, int64_t lo, int64_t hi, const sample* prev, const sample* next)
{
    std::vector<sample> seq;
    seq.reserve(pts.size() + 2);
    if (pts.empty())
    {
        if (!prev || !next) return std::numeric_limits<double>::quiet_NaN();
        seq.push_back({lo, lerp(*prev, *next, lo)});
        seq.push_back({hi, lerp(*prev, *next, hi)});
    }
    else
    {
        if (prev && lo < pts.front().ts) seq.push_back({lo, lerp(*prev, pts.front(), lo)});
        seq.insert(seq.end(), pts.begin(), pts.end());
        if (next && hi > pts.back().ts) seq.push_back({hi, lerp(pts.back(), *next, hi)});
    }
    if (seq.back().ts == seq.front().ts) return seq.front().v;
    double area = 0;
    for (size_t i = 1; i < seq.size(); ++i)
        area += (seq[i - 1].v + seq[i].v) * static_cast<double>(seq[i].ts - seq[i - 1].ts) / 2;
    return area / static_cast<double>(seq.back().ts - seq.front().ts);
}

}   // namespace ts
