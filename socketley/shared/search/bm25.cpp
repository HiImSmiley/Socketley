#include "bm25.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <queue>

namespace socketley::search
{

void bm25_stats::add(const bm25_stats& o)
{
    const uint64_t n = docs + o.docs;
    avg_len = n ? (avg_len * static_cast<double>(docs) + o.avg_len * static_cast<double>(o.docs)) / static_cast<double>(n)
                : 1;
    docs = n;
}

double bm25_idf(uint64_t docs, uint64_t df)
{
    return std::log(1.0 + (static_cast<double>(docs) - static_cast<double>(df) + 0.5) / (static_cast<double>(df) + 0.5));
}

namespace
{

// SmallFloat's four-bit float of a non-negative integer: three bits below an implicit one, and the shift plus one.
uint32_t long_to_int4(uint64_t i)
{
    const int bits = 64 - std::countl_zero(i);
    if (bits < 4)
        return static_cast<uint32_t>(i);
    const int shift = bits - 4;
    return (static_cast<uint32_t>(i >> shift) & 0x07) | static_cast<uint32_t>(shift + 1) << 3;
}

uint64_t int4_to_long(uint32_t i)
{
    const uint64_t bits = i & 0x07;
    const int shift = static_cast<int>(i >> 3) - 1;
    return shift < 0 ? bits : (bits | 0x08) << shift;
}

// The lengths kept as they are: 255 less the code of the largest int (231).
constexpr uint32_t free_values = 24;

}   // namespace

uint8_t norm_byte(uint32_t len)
{
    return static_cast<uint8_t>(len < free_values ? len : free_values + long_to_int4(len - free_values));
}

uint32_t norm_length(uint8_t b)
{
    return b < free_values ? b : static_cast<uint32_t>(free_values + int4_to_long(b - free_values));
}

double bm25_score(double idf, uint32_t tf, uint32_t len, const bm25_stats& s, const bm25_params& p)
{
    const double f = tf;
    // The length as Lucene scores it, its norm byte's: Elasticsearch's scores come out the same.
    const double dl = scored_length(len);
    const double norm = p.k1 * (1.0 - p.b + p.b * dl / std::max(s.avg_len, 1e-9));
    return idf * f * (p.k1 + 1.0) / (f + norm);
}

namespace
{

// The most a term can add with frequency `tf` at any length: the shortest document scores highest.
double bound(double idf, uint32_t tf, const bm25_params& p)
{
    const double f = tf;
    return idf * f * (p.k1 + 1.0) / (f + p.k1 * (1.0 - p.b));
}

}   // namespace

std::vector<std::pair<uint32_t, double>> bm25_top(std::vector<bm25_term>& terms,
                                                   const std::function<uint32_t(uint32_t)>& doc_len,
                                                   const bm25_stats& s, size_t k, const bm25_params& p)
{
    struct live
    {
        postings_cursor* c;
        double idf;
        double weight;
        double ub;   // over the whole list
    };
    std::vector<live> t;
    for (const bm25_term& x : terms)
        if (x.cursor && x.cursor->doc() != postings_cursor::end)
        {
            const double idf = bm25_idf(s.docs, x.df);
            t.push_back({x.cursor, idf, x.weight, x.weight * bound(idf, x.cursor->max_freq(), p)});
        }
    using entry = std::pair<double, uint32_t>;   // score, doc: the least on top
    auto worse = [](const entry& a, const entry& b) { return a.first > b.first || (a.first == b.first && a.second < b.second); };
    std::priority_queue<entry, std::vector<entry>, decltype(worse)> top(worse);
    double threshold = 0;
    if (k == 0)
        return {};
    while (true)
    {
        std::erase_if(t, [](const live& x) { return x.c->doc() == postings_cursor::end; });
        if (t.empty())
            break;
        std::sort(t.begin(), t.end(), [](const live& a, const live& b) { return a.c->doc() < b.c->doc(); });
        // The pivot: the first term whose bounds, with those before it, could pass the threshold.
        double acc = 0;
        size_t pivot = t.size();
        for (size_t i = 0; i < t.size(); ++i)
        {
            acc += t[i].ub;
            if (top.size() < k || acc > threshold)
            {
                pivot = i;
                break;
            }
        }
        if (pivot == t.size())
            break;
        const uint32_t pdoc = t[pivot].c->doc();
        if (t[0].c->doc() == pdoc)
        {
            // Block-max: what the terms on this document can add by their blocks' largest frequencies.
            double block = 0;
            for (const live& x : t)
                if (x.c->doc() == pdoc)
                    block += x.weight * bound(x.idf, x.c->block_max(), p);
            if (top.size() < k || block > threshold)
            {
                const uint32_t len = doc_len(pdoc);
                double score = 0;
                for (const live& x : t)
                    if (x.c->doc() == pdoc)
                        score += x.weight * bm25_score(x.idf, x.c->freq(), len, s, p);
                if (top.size() < k)
                    top.push({score, pdoc});
                else if (score > top.top().first)
                {
                    top.pop();
                    top.push({score, pdoc});
                }
                if (top.size() == k)
                    threshold = top.top().first;
            }
            for (live& x : t)
                if (x.c->doc() == pdoc)
                    x.c->next();
        }
        else
            for (size_t i = 0; i < pivot; ++i)
                t[i].c->advance(pdoc);
    }
    std::vector<std::pair<uint32_t, double>> out;
    while (!top.empty())
    {
        out.push_back({top.top().second, top.top().first});
        top.pop();
    }
    std::reverse(out.begin(), out.end());
    return out;
}

}   // namespace socketley::search
