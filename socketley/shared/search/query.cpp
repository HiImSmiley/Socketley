#include "query.h"
#include "block_cache.h"

#include <algorithm>
#include <cmath>
#include <map>
#include <memory>
#include <mutex>
#include <queue>

#include "bm25.h"
#include "geo.h"
#include "hnsw.h"
#include "search.h"
#include "segment.h"
#include "../util/xxhash.h"

namespace socketley::search
{

void field_stats::add(const field_stats& o)
{
    docs += o.docs;
    for (const auto& [name, v] : o.fields)
    {
        auto& mine = fields[name];
        mine.first += v.first;
        mine.second += v.second;
    }
}

namespace
{

// Per segment and field the documents holding it and their words, deleted ones counted (as Lucene counts them until
// a merge takes them out), kept while the segment lives.
struct totals_cache
{
    std::mutex mu;
    std::map<const segment*, std::pair<std::weak_ptr<const segment>, std::unordered_map<uint16_t, std::pair<uint64_t, uint64_t>>>> made;
};

totals_cache& totals()
{
    static totals_cache c;
    return c;
}

std::pair<uint64_t, uint64_t> field_totals(const std::shared_ptr<const segment>& s, uint16_t fid)
{
    totals_cache& c = totals();
    std::lock_guard lock(c.mu);
    auto& slot = c.made[s.get()];
    if (slot.first.lock() != s)
    {
        slot.first = s;
        slot.second.clear();
        // Each (fid, count) pair is one document's field: every pair once, whatever document it is of.
        const u32_view fw = s->field_words.range(0, s->field_words.size());
        for (const uint32_t x : fw)
        {
            auto& t = slot.second[static_cast<uint16_t>(x >> 16)];
            ++t.first;
            t.second += x & 0xffff;
        }
        // Segments gone are forgotten as new ones come.
        for (auto it = c.made.begin(); it != c.made.end();)
            it = it->second.first.expired() ? c.made.erase(it) : std::next(it);
    }
    const auto it = slot.second.find(fid);
    return it == slot.second.end() ? std::pair<uint64_t, uint64_t>{0, 0} : it->second;
}

uint32_t field_len(const segment& s, size_t local, uint16_t fid)
{
    for (const uint32_t x : s.fields_of(local))
        if ((x >> 16) == fid)
            return x & 0xffff;
    return 0;
}

std::vector<uint32_t> code_points(std::string_view s)
{
    std::vector<uint32_t> out;
    for (size_t i = 0; i < s.size();)
    {
        const auto c = static_cast<unsigned char>(s[i]);
        uint32_t cp = c;
        size_t n = 1;
        if (c >= 0xF0 && i + 3 < s.size())
        {
            cp = (c & 0x07u) << 18 | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 12 |
                 (static_cast<unsigned char>(s[i + 2]) & 0x3Fu) << 6 | (static_cast<unsigned char>(s[i + 3]) & 0x3Fu);
            n = 4;
        }
        else if (c >= 0xE0 && i + 2 < s.size())
        {
            cp = (c & 0x0Fu) << 12 | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6 |
                 (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
            n = 3;
        }
        else if (c >= 0xC0 && i + 1 < s.size())
        {
            cp = (c & 0x1Fu) << 6 | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
            n = 2;
        }
        out.push_back(cp);
        i += n;
    }
    return out;
}

double score_of(const scored_docs& s, ordinal o, double constant)
{
    const auto it = s.score.find(o);
    return it == s.score.end() ? constant : it->second;
}

// Per segment and field, each local document's word count in that field (0 where it has none), made once and kept
// while the segment lives: BM25 reads it for every posting, which fields_of() would read through the cache each time.
struct lengths_cache
{
    std::mutex mu;
    std::map<std::pair<const segment*, uint16_t>,
             std::pair<std::weak_ptr<const segment>, std::shared_ptr<const std::vector<uint16_t>>>> made;
};

// Null where the segment's parts could not all be read now (a pass that defers its reads): nothing is kept then.
std::shared_ptr<const std::vector<uint16_t>> field_lengths(const std::shared_ptr<const segment>& s, uint16_t fid)
{
    static lengths_cache c;
    {
        std::lock_guard lock(c.mu);
        const auto it = c.made.find({s.get(), fid});
        if (it != c.made.end() && it->second.first.lock() == s)
            return it->second.second;
    }
    const size_t n = s->size();
    const u32_view df = s->doc_fields.range(0, s->doc_fields.size());
    const u32_view fw = s->field_words.range(0, s->field_words.size());
    if (df.size() != n + 1 || fw.size() != s->field_words.size())
        return nullptr;
    auto out = std::make_shared<std::vector<uint16_t>>(n, 0);
    for (size_t l = 0; l < n; ++l)
        for (uint32_t k = df[l]; k < df[l + 1] && k < fw.size(); ++k)
            if ((fw[k] >> 16) == fid)
            {
                (*out)[l] = static_cast<uint16_t>(fw[k] & 0xffff);
                break;
            }
    std::lock_guard lock(c.mu);
    for (auto it = c.made.begin(); it != c.made.end();)
        it = it->second.first.expired() ? c.made.erase(it) : std::next(it);
    c.made[{s.get(), fid}] = {s, out};
    return out;
}

// One posting of a word in a field: the document, how often the word stands in the field, the field's words.
struct hit
{
    ordinal o;
    uint32_t tf;
    uint32_t len;
};

// The live postings of `word` in field `fid`, in ordinal order.
void postings_in(const view& v, std::string_view word, uint16_t fid, std::vector<hit>& out)
{
    const size_t from = out.size();
    bool ordered = true;
    for (size_t si = 0; si < v.segs.size(); ++si)
    {
        const segment& s = *v.segs[si];
        const size_t w = s.first_word_at_or_after(word);
        if (w >= s.words.size() || s.words[w] != word)
            continue;
        const segment::posting pv = s.posting_of(w);
        const auto lens = field_lengths(v.segs[si], fid);
        const bitmap& gone = *v.deleted[si];
        // The segment's documents walked along with the posting's, both ascending.
        auto local_at = s.ordinals.begin();
        for (size_t e = 0; e < pv.docs.size(); ++e)
        {
            const ordinal o = pv.docs[e];
            if ((!gone.empty() && gone.contains(o)) || !v.live.contains(o))
                continue;
            uint32_t tf = 0;
            for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e); ++p)
                tf += pos_fid(*p) == fid;
            if (!tf)
                continue;
            uint32_t len = 1;
            if (lens)
            {
                local_at = std::lower_bound(local_at, s.ordinals.end(), o);
                if (local_at != s.ordinals.end() && *local_at == o)
                    len = std::max<uint32_t>(1, (*lens)[static_cast<size_t>(local_at - s.ordinals.begin())]);
            }
            else if (const int64_t l = s.local(o); l >= 0)
                len = std::max(1u, field_len(s, static_cast<size_t>(l), fid));
            if (out.size() > from && out.back().o > o)
                ordered = false;
            out.push_back({o, tf, len});
        }
    }
    if (!ordered)
        std::sort(out.begin() + static_cast<std::ptrdiff_t>(from), out.end(),
                  [](const hit& a, const hit& b) { return a.o < b.o; });
}

// The live documents holding `word` in field `fid`, in ordinal order: postings_in without counting, lengths or scores.
void documents_in(const view& v, std::string_view word, uint16_t fid, std::vector<ordinal>& out)
{
    const size_t from = out.size();
    bool ordered = true;
    for (size_t si = 0; si < v.segs.size(); ++si)
    {
        const segment& s = *v.segs[si];
        const size_t w = s.first_word_at_or_after(word);
        if (w >= s.words.size() || s.words[w] != word)
            continue;
        const segment::posting pv = s.posting_of(w);
        const bitmap& gone = *v.deleted[si];
        for (size_t e = 0; e < pv.docs.size(); ++e)
        {
            const ordinal o = pv.docs[e];
            if ((!gone.empty() && gone.contains(o)) || !v.live.contains(o))
                continue;
            bool in = false;
            for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e) && !in; ++p)
                in = pos_fid(*p) == fid;
            if (!in)
                continue;
            if (out.size() > from && out.back() > o)
                ordered = false;
            out.push_back(o);
        }
    }
    if (!ordered)
        std::sort(out.begin() + static_cast<std::ptrdiff_t>(from), out.end());
}

std::unordered_map<ordinal, double> numbers_of(const view& v, const std::string& field)
{
    std::unordered_map<ordinal, double> out;
    const view::field_values fv = v.values_of(field, false);
    for (size_t i = 0; i < fv.numbers.size(); ++i)
        fv.number_docs[i].each([&](uint32_t o) {
            out.emplace(o, fv.numbers[i]);
            return true;
        });
    return out;
}

double modify(const std::string& m, double x)
{
    if (m == "log")
        return std::log10(x);
    if (m == "log1p")
        return std::log10(1 + x);
    if (m == "log2p")
        return std::log10(2 + x);
    if (m == "ln")
        return std::log(x);
    if (m == "ln1p")
        return std::log1p(x);
    if (m == "ln2p")
        return std::log(2 + x);
    if (m == "square")
        return x * x;
    if (m == "sqrt")
        return std::sqrt(x);
    if (m == "reciprocal")
        return x ? 1 / x : 0;
    return x;
}

struct runner
{
    const view& v;
    const field_stats& stats;
    bool scores{true};

    double avg_len(const std::string& field) const
    {
        const auto it = stats.fields.find(field);
        if (it == stats.fields.end() || !it->second.first)
            return 1.0;
        return std::max(1.0, static_cast<double>(it->second.second) / static_cast<double>(it->second.first));
    }

    using scored = std::pair<ordinal, double>;

    // Two lists in ordinal order made one: a document in both gets the sum or the larger of its scores.
    static void fold(std::vector<scored>& into, std::vector<scored>& add, bool sum, std::vector<scored>& tmp)
    {
        if (into.empty())
        {
            into.swap(add);
            return;
        }
        tmp.clear();
        tmp.reserve(into.size() + add.size());
        size_t i = 0, j = 0;
        while (i < into.size() || j < add.size())
        {
            if (j == add.size() || (i < into.size() && into[i].first < add[j].first))
                tmp.push_back(into[i++]);
            else if (i == into.size() || add[j].first < into[i].first)
                tmp.push_back(add[j++]);
            else
            {
                tmp.push_back({into[i].first, sum ? into[i].second + add[j].second : std::max(into[i].second, add[j].second)});
                ++i;
                ++j;
            }
        }
        into.swap(tmp);
    }

    // A words node asked for its documents alone: each term's in ordinal order, then those holding enough terms.
    scored_docs words_docs(const query_node& q)
    {
        std::vector<std::vector<ordinal>> per_term(q.terms.size());
        std::vector<ordinal> tmp;
        for (const auto& [name, fboost] : q.fields)
        {
            const int fid = v.fields->find(name);
            if (fid < 0)
                continue;
            for (size_t j = 0; j < q.terms.size(); ++j)
                for (const auto& [word, weight] : q.terms[j].words)
                {
                    const size_t from = per_term[j].size();
                    documents_in(v, word, static_cast<uint16_t>(fid), per_term[j]);
                    if (from && from < per_term[j].size())
                    {
                        std::inplace_merge(per_term[j].begin(), per_term[j].begin() + static_cast<std::ptrdiff_t>(from),
                                           per_term[j].end());
                        per_term[j].erase(std::unique(per_term[j].begin(), per_term[j].end()), per_term[j].end());
                    }
                }
        }
        const size_t need = std::max<size_t>(1, std::min(q.need, q.terms.size()));
        std::vector<ordinal> docs;
        if (per_term.size() == 1)
            docs.swap(per_term[0]);
        else
        {
            std::vector<size_t> at(per_term.size(), 0);
            for (;;)
            {
                ordinal m = UINT32_MAX;
                bool any = false;
                for (size_t j = 0; j < per_term.size(); ++j)
                    if (at[j] < per_term[j].size())
                    {
                        m = std::min(m, per_term[j][at[j]]);
                        any = true;
                    }
                if (!any)
                    break;
                size_t n = 0;
                for (size_t j = 0; j < per_term.size(); ++j)
                    if (at[j] < per_term[j].size() && per_term[j][at[j]] == m)
                    {
                        ++n;
                        ++at[j];
                    }
                if (n >= need)
                    docs.push_back(m);
            }
        }
        scored_docs out;
        out.docs = bitmap::from_sorted(docs);
        return out;
    }

    scored_docs words(const query_node& q)
    {
        if (!scores)
            return words_docs(q);
        // Per term, its documents in ordinal order and its score: the best of its words in a field, then the fields
        // summed or the best of them.
        std::vector<std::vector<scored>> per_term(q.terms.size());
        std::vector<hit> hits;
        std::vector<scored> field, tmp;
        bm25_stats bs;
        bs.docs = std::max<uint64_t>(stats.docs, 1);
        for (const auto& [name, fboost] : q.fields)
        {
            const int fid = v.fields->find(name);
            if (fid < 0)
                continue;
            bs.avg_len = avg_len(name);
            for (size_t j = 0; j < q.terms.size(); ++j)
            {
                field.clear();
                for (const auto& [word, weight] : q.terms[j].words)
                {
                    hits.clear();
                    postings_in(v, word, static_cast<uint16_t>(fid), hits);
                    if (hits.empty())
                        continue;
                    const double idf = bm25_idf(bs.docs, hits.size());
                    std::vector<scored> one;
                    one.reserve(hits.size());
                    for (const hit& h : hits)
                        one.push_back({h.o, bm25_score(idf, h.tf, h.len, bs, {}) * fboost * weight});
                    fold(field, one, false, tmp);
                }
                fold(per_term[j], field, q.sum_fields, tmp);
            }
        }
        // The documents holding enough of the terms, each scored the sum of its terms'.
        const size_t need = std::max<size_t>(1, std::min(q.need, q.terms.size()));
        std::vector<ordinal> docs;
        std::vector<double> sums;
        std::vector<size_t> at(per_term.size(), 0);
        for (;;)
        {
            ordinal m = UINT32_MAX;
            bool any = false;
            for (size_t j = 0; j < per_term.size(); ++j)
                if (at[j] < per_term[j].size())
                {
                    m = std::min(m, per_term[j][at[j]].first);
                    any = true;
                }
            if (!any)
                break;
            size_t n = 0;
            double sum = 0;
            for (size_t j = 0; j < per_term.size(); ++j)
                if (at[j] < per_term[j].size() && per_term[j][at[j]].first == m)
                {
                    ++n;
                    sum += per_term[j][at[j]++].second;
                }
            if (n >= need)
            {
                docs.push_back(m);
                sums.push_back(sum);
            }
        }
        scored_docs out;
        out.score.reserve(docs.size());
        for (size_t i = 0; i < docs.size(); ++i)
            out.score.emplace(docs[i], sums[i] * q.boost);
        out.docs = bitmap::from_sorted(docs);
        return out;
    }

    // A word's posting entry in one segment, for the documents of a phrase.
    struct entry_ref
    {
        ordinal o;
        uint32_t posting;   // index into the phrase's postings
        uint32_t entry;
    };

    scored_docs phrase(const query_node& q)
    {
        scored_docs out;
        if (q.terms.empty())
            return out;
        bm25_stats bs;
        bs.docs = std::max<uint64_t>(stats.docs, 1);
        std::unordered_map<ordinal, double> scores;
        for (const auto& [name, fboost] : q.fields)
        {
            const int fid = v.fields->find(name);
            if (fid < 0)
                continue;
            const uint16_t f16 = static_cast<uint16_t>(fid);
            bs.avg_len = avg_len(name);
            // Per term, the entries of its words that are live and stand in the field, in ordinal order; its idf by
            // the documents it is in.
            std::vector<segment::posting> pvs;
            std::vector<size_t> seg_of;
            std::vector<std::vector<entry_ref>> refs(q.terms.size());
            double idf = 0;
            for (size_t j = 0; j < q.terms.size(); ++j)
            {
                bool ordered = true;
                for (const auto& [word, weight] : q.terms[j].words)
                    for (size_t si = 0; si < v.segs.size(); ++si)
                    {
                        const segment& s = *v.segs[si];
                        const size_t w = s.first_word_at_or_after(word);
                        if (w >= s.words.size() || s.words[w] != word)
                            continue;
                        pvs.push_back(s.posting_of(w));
                        seg_of.push_back(si);
                        const segment::posting& pv = pvs.back();
                        const auto pi = static_cast<uint32_t>(pvs.size() - 1);
                        const bitmap& gone = *v.deleted[si];
                        for (size_t e = 0; e < pv.docs.size(); ++e)
                        {
                            const ordinal o = pv.docs[e];
                            if ((!gone.empty() && gone.contains(o)) || !v.live.contains(o))
                                continue;
                            bool in = false;
                            for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e) && !in; ++p)
                                in = pos_fid(*p) == f16;
                            if (!in)
                                continue;
                            if (!refs[j].empty() && refs[j].back().o > o)
                                ordered = false;
                            refs[j].push_back({o, pi, static_cast<uint32_t>(e)});
                        }
                    }
                if (!ordered)
                    std::stable_sort(refs[j].begin(), refs[j].end(),
                                     [](const entry_ref& a, const entry_ref& b) { return a.o < b.o; });
                // The documents of each of the term's words, counted per word as the phrase has always counted them.
                idf += bm25_idf(bs.docs, std::max<uint64_t>(refs[j].size(), 1));
            }
            // The rarest term's documents tried against the others; positions read for those in every term only.
            size_t rare = 0;
            for (size_t j = 1; j < refs.size(); ++j)
                if (refs[j].size() < refs[rare].size())
                    rare = j;
            std::vector<size_t> at(refs.size(), 0);
            std::vector<std::vector<uint32_t>> where(refs.size());
            for (size_t k = 0; k < refs[rare].size(); ++k)
            {
                const ordinal o = refs[rare][k].o;
                if (k && refs[rare][k - 1].o == o)
                    continue;
                bool all = true;
                for (size_t j = 0; j < refs.size() && all; ++j)
                {
                    auto& r = refs[j];
                    const auto it = std::lower_bound(r.begin() + static_cast<std::ptrdiff_t>(at[j]), r.end(), o,
                                                     [](const entry_ref& a, ordinal x) { return a.o < x; });
                    at[j] = static_cast<size_t>(it - r.begin());
                    all = it != r.end() && it->o == o;
                }
                if (!all)
                    continue;
                for (size_t j = 0; j < refs.size(); ++j)
                {
                    where[j].clear();
                    for (size_t x = at[j]; x < refs[j].size() && refs[j][x].o == o; ++x)
                    {
                        const segment::posting& pv = pvs[refs[j][x].posting];
                        for (const uint32_t* p = pv.pos_begin(refs[j][x].entry); p != pv.pos_end(refs[j][x].entry); ++p)
                            if (pos_fid(*p) == f16)
                                where[j].push_back(pos_at(*p));
                    }
                    std::sort(where[j].begin(), where[j].end());
                }
                // Each place the first word stands, the others after it nearest first, within the slop.
                uint32_t freq = 0;
                for (const uint32_t p0 : where[0])
                {
                    uint32_t prev = p0;
                    bool ok = true;
                    for (size_t j = 1; j < where.size() && ok; ++j)
                    {
                        const auto& ps = where[j];
                        const auto it = std::upper_bound(ps.begin(), ps.end(), prev);
                        if (it == ps.end())
                            ok = false;
                        else
                            prev = *it;
                    }
                    if (ok && prev - p0 - (where.size() - 1) <= q.slop)
                        ++freq;
                }
                if (!freq)
                    continue;
                const size_t si = seg_of[refs[0][at[0]].posting];
                uint32_t len = 1;
                if (const int64_t l = v.segs[si]->local(o); l >= 0)
                    len = std::max(1u, field_len(*v.segs[si], static_cast<size_t>(l), f16));
                const double sc = bm25_score(idf, freq, len, bs, {}) * fboost;
                double& b = scores[o];
                b = std::max(b, sc);
            }
        }
        std::vector<ordinal> docs;
        docs.reserve(scores.size());
        out.score.reserve(scores.size());
        for (const auto& [o, sc] : scores)
        {
            docs.push_back(o);
            out.score[o] = sc * q.boost;
        }
        std::sort(docs.begin(), docs.end());
        out.docs = bitmap::from_sorted(docs);
        return out;
    }

    // A node's documents and scores; `constant` the score of a document `score` does not name.
    scored_docs run(const query_node& q, double& constant)
    {
        constant = 0;
        switch (q.k)
        {
        case query_node::kind::all:
        {
            scored_docs s;
            s.docs = v.live;
            constant = q.boost;
            return s;
        }
        case query_node::kind::none: return {};
        case query_node::kind::filter:
        {
            scored_docs s;
            s.docs = v.filtered(q.filter) & v.live;
            constant = q.boost;
            return s;
        }
        case query_node::kind::words: return words(q);
        case query_node::kind::phrase: return phrase(q);
        case query_node::kind::constant:
        {
            scored_docs s;
            if (!q.filters.empty())
            {
                double c = 0;
                s.docs = run(q.filters[0], c).docs;
            }
            constant = q.boost;
            return s;
        }
        case query_node::kind::dis_max:
        {
            std::vector<std::pair<scored_docs, double>> kids;
            bitmap docs;
            for (const query_node& k : q.should)
            {
                double c = 0;
                kids.push_back({run(k, c), 0});
                kids.back().second = c;
                docs |= kids.back().first.docs;
            }
            scored_docs s;
            s.docs = docs;
            docs.each([&](uint32_t o) {
                double best = 0, sum = 0;
                for (const auto& [k, c] : kids)
                    if (k.docs.contains(o))
                    {
                        const double x = score_of(k, o, c);
                        best = std::max(best, x);
                        sum += x;
                    }
                s.score[o] = (best + q.tie * (sum - best)) * q.boost;
                return true;
            });
            return s;
        }
        case query_node::kind::boosting:
        {
            if (q.must.empty())
                return {};
            double c = 0, nc = 0;
            scored_docs s = run(q.must[0], c);
            const scored_docs neg = q.must_not.empty() ? scored_docs{} : run(q.must_not[0], nc);
            scored_docs out;
            out.docs = s.docs;
            s.docs.each([&](uint32_t o) {
                double x = score_of(s, o, c);
                if (neg.docs.contains(o))
                    x *= q.negative_boost;
                out.score[o] = x * q.boost;
                return true;
            });
            return out;
        }
        case query_node::kind::boolean: return boolean(q, constant);
        case query_node::kind::function_score: return function_score(q);
        case query_node::kind::knn: return knn(q);
        }
        return {};
    }

    scored_docs boolean(const query_node& q, double& constant)
    {
        std::vector<std::pair<scored_docs, double>> musts, shoulds;
        std::optional<bitmap> docs;
        for (const query_node& k : q.must)
        {
            double c = 0;
            musts.push_back({run(k, c), c});
            docs = docs ? *docs & musts.back().first.docs : musts.back().first.docs;
        }
        for (const query_node& k : q.filters)
        {
            double c = 0;
            const bitmap b = run(k, c).docs;
            docs = docs ? *docs & b : b;
        }
        for (const query_node& k : q.should)
        {
            double c = 0;
            shoulds.push_back({run(k, c), c});
        }
        const size_t need = q.should_need ? q.should_need : (docs || shoulds.empty() ? 0 : 1);
        if (!docs)
        {
            if (shoulds.empty())
                docs = v.live;
            else
            {
                bitmap u;
                for (const auto& [s, c] : shoulds)
                    u |= s.docs;
                docs = u;
            }
        }
        for (const query_node& k : q.must_not)
        {
            double c = 0;
            *docs -= run(k, c).docs;
        }
        scored_docs out;
        // Every must scoring a constant and no should: one constant for all.
        bool flat = shoulds.empty();
        for (const auto& [s, c] : musts)
            flat = flat && s.score.empty();
        if (flat && need == 0)
        {
            out.docs = *docs;
            for (const auto& [s, c] : musts)
                constant += c;
            constant *= q.boost;
            return out;
        }
        std::vector<ordinal> kept;
        docs->each([&](uint32_t o) {
            size_t matched = 0;
            double sum = 0;
            for (const auto& [s, c] : shoulds)
                if (s.docs.contains(o))
                {
                    ++matched;
                    sum += score_of(s, o, c);
                }
            if (matched < need)
                return true;
            for (const auto& [s, c] : musts)
                sum += score_of(s, o, c);
            kept.push_back(o);
            out.score[o] = sum * q.boost;
            return true;
        });
        out.docs = bitmap::from_sorted(kept);
        return out;
    }

    scored_docs function_score(const query_node& q)
    {
        double c = q.boost;
        scored_docs base;
        if (q.must.empty())
            base.docs = v.live;
        else
            base = run(q.must[0], c);
        struct prepared
        {
            const query_node::function* f;
            std::optional<bitmap> only;
            std::unordered_map<ordinal, double> values;
        };
        std::vector<prepared> fs;
        for (const auto& f : q.functions)
        {
            prepared p{&f, std::nullopt, {}};
            if (f.filter)
                p.only = v.filtered(*f.filter);
            if (f.geo)
            {
                // Each matching document's distance from the origin, from the geo point its newest segment keeps.
                base.docs.each([&](uint32_t o) {
                    size_t s = 0, l = 0;
                    if (!v.locate(o, s, l))
                        return true;
                    const auto gp = v.segs[s]->geo_points();
                    const segment::geo_set& gs = *gp;
                    const auto at = std::lower_bound(gs.geo_doc.begin(), gs.geo_doc.end(), o);
                    if (at != gs.geo_doc.end() && *at == o)
                    {
                        const size_t g = static_cast<size_t>(at - gs.geo_doc.begin());
                        p.values.emplace(o, geo::haversine_m(f.lat, f.lng, gs.geo_lat[g], gs.geo_lng[g]));
                    }
                    return true;
                });
            }
            else if (!f.field.empty())
                p.values = numbers_of(v, f.field);
            fs.push_back(std::move(p));
        }
        scored_docs out;
        out.docs = base.docs;
        base.docs.each([&](uint32_t o) {
            const double qs = q.must.empty() ? 1.0 : score_of(base, o, c);
            double fv = 0;
            size_t applied = 0;
            for (const prepared& p : fs)
            {
                if (p.only && !p.only->contains(o))
                    continue;
                const auto& f = *p.f;
                double x = 1.0;
                switch (f.k)
                {
                case query_node::function::kind::weight: x = 1.0; break;
                case query_node::function::kind::random:
                {
                    const uint64_t key[2] = {f.seed, o};
                    x = static_cast<double>(xxhash::xxh64(key, sizeof key) >> 11) / 9007199254740992.0;
                    break;
                }
                case query_node::function::kind::field_value_factor:
                {
                    const auto it = p.values.find(o);
                    const double val = it != p.values.end() ? it->second : f.missing;
                    x = modify(f.modifier, val * f.factor);
                    break;
                }
                default:
                {
                    const auto it = p.values.find(o);
                    if (it == p.values.end())
                    {
                        x = 1.0;
                        break;
                    }
                    const double d = std::max(0.0, std::fabs(it->second - f.origin) - f.offset);
                    if (f.k == query_node::function::kind::gauss)
                    {
                        const double sigma2 = -f.scale * f.scale / (2.0 * std::log(f.decay));
                        x = std::exp(-d * d / (2.0 * sigma2));
                    }
                    else if (f.k == query_node::function::kind::exp)
                        x = std::exp(std::log(f.decay) / f.scale * d);
                    else
                    {
                        const double s = f.scale / (1.0 - f.decay);
                        x = std::max(0.0, (s - d) / s);
                    }
                }
                }
                x *= f.weight;
                if (!std::isfinite(x))
                    x = 0;
                if (applied == 0)
                    fv = x;
                else if (q.score_mode == "sum" || q.score_mode == "avg")
                    fv += x;
                else if (q.score_mode == "max")
                    fv = std::max(fv, x);
                else if (q.score_mode == "min")
                    fv = std::min(fv, x);
                else if (q.score_mode == "first")
                    ;
                else
                    fv *= x;
                ++applied;
            }
            if (applied == 0)
                fv = 1.0;
            else if (q.score_mode == "avg")
                fv /= static_cast<double>(applied);
            fv = std::min(fv, q.max_boost);
            double s = qs;
            if (q.boost_mode == "replace")
                s = fv;
            else if (q.boost_mode == "sum")
                s = qs + fv;
            else if (q.boost_mode == "avg")
                s = (qs + fv) / 2;
            else if (q.boost_mode == "max")
                s = std::max(qs, fv);
            else if (q.boost_mode == "min")
                s = std::min(qs, fv);
            else
                s = qs * fv;
            out.score[o] = s;
            return true;
        });
        return out;
    }

    scored_docs knn(const query_node& q)
    {
        std::optional<bitmap> only;
        for (const query_node& f : q.filters)
        {
            double c = 0;
            const bitmap b = run(f, c).docs;
            only = only ? *only & b : b;
        }
        std::vector<std::pair<double, ordinal>> near;
        for (size_t si = 0; si < v.segs.size(); ++si)
            if (const hnsw* g = v.segs[si]->vectors_of(q.embedder))
            {
                const auto allow = [&](uint32_t o) {
                    return v.live.contains(o) && !v.deleted[si]->contains(o) && (!only || only->contains(o));
                };
                const auto found = only && only->size() < 2000
                                       ? g->search_exact(q.vector, q.knn_k, allow)
                                       : g->search(q.vector, q.knn_k, std::max(q.num_candidates, q.knn_k), allow);
                for (const auto& [o, s] : found)
                    near.push_back({(static_cast<double>(s) + 1.0) / 2.0, o});
            }
        std::sort(near.begin(), near.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
        if (near.size() > q.knn_k)
            near.resize(q.knn_k);
        scored_docs out;
        std::vector<ordinal> docs;
        for (const auto& [s, o] : near)
        {
            docs.push_back(o);
            out.score[o] = s * q.boost;
        }
        std::sort(docs.begin(), docs.end());
        out.docs = bitmap::from_sorted(docs);
        return out;
    }
};

}   // namespace

field_stats collect_field_stats(const view& v, const std::vector<std::string>& fields)
{
    field_stats out;
    out.docs = v.live.size();
    for (const std::string& name : fields)
    {
        const int fid = v.fields->find(name);
        if (fid < 0)
            continue;
        auto& t = out.fields[name];
        for (const auto& s : v.segs)
        {
            const auto [docs, words] = field_totals(s, static_cast<uint16_t>(fid));
            t.first += docs;
            t.second += words;
        }
    }
    return out;
}

void query_fields(const query_node& q, std::vector<std::string>& out)
{
    if (q.k == query_node::kind::words || q.k == query_node::kind::phrase)
        for (const auto& [name, b] : q.fields)
            if (std::find(out.begin(), out.end(), name) == out.end())
                out.push_back(name);
    for (const auto* list : {&q.must, &q.should, &q.filters, &q.must_not})
        for (const query_node& k : *list)
            query_fields(k, out);
}

namespace
{

// A word's entries in one segment as bm25_top walks them, where the segment holds the word in one field alone: each
// entry's frequency its count of positions, the block bounds from the segment's post_bmax.
class segment_cursor final : public bm25_cursor
{
public:
    // `gone` and `live` (null where every entry is live): an entry of a document not live is passed over.
    segment_cursor(const segment& s, size_t w, const bitmap* gone, const bitmap* live)
        : m_s(s), m_w(w), m_from(s.word_post[w]), m_n(s.word_post[w + 1] - s.word_post[w]),
          m_docs(s.post_doc.range(m_from, m_from + m_n)), m_bounds(s.post_pos.range(m_from, m_from + m_n + 1)),
          m_bmax(s.post_bmax.range(s.bmax_at[w], s.bmax_at[w + 1])), m_gone(gone), m_live(live)
    {
        for (const uint32_t b : m_bmax)
            m_max = std::max(m_max, b);
        m_ok = m_docs.size() == m_n && m_bounds.size() == m_n + 1 && m_bmax.size() == s.bmax_at[w + 1] - s.bmax_at[w];
        if (m_ok)
            skip_dead();
    }
    // Its live entries, counted over the list.
    uint64_t live_entries() const
    {
        if (!m_live)
            return m_n;
        uint64_t n = 0;
        for (size_t e = 0; e < m_n; ++e)
            n += alive(m_docs[e]);
        return n;
    }
    bool ok() const { return m_ok; }
    uint32_t doc() const override { return m_e < m_n ? m_docs[m_e] : end; }
    uint32_t next() override
    {
        ++m_e;
        skip_dead();
        return doc();
    }
    uint32_t advance(uint32_t target) override
    {
        if (m_e >= m_n || m_docs[m_e] >= target)
            return doc();
        m_e = static_cast<size_t>(std::lower_bound(m_docs.begin() + m_e, m_docs.end(), target) - m_docs.begin());
        skip_dead();
        return doc();
    }
    bool alive(uint32_t o) const { return !m_live || ((m_gone->empty() || !m_gone->contains(o)) && m_live->contains(o)); }
    uint32_t freq() const override { return m_bounds[m_e + 1] - m_bounds[m_e]; }
    uint32_t block_max() const override { return m_bmax[m_e / segment::stat_block]; }
    uint32_t max_freq() const override { return m_max; }
    size_t size() const { return m_n; }
    const u32_view& docs() const { return m_docs; }

private:
    void skip_dead()
    {
        while (m_live && m_e < m_n && !alive(m_docs[m_e]))
            ++m_e;
    }
    const segment& m_s;
    size_t m_w, m_from, m_n, m_e{0};
    u32_view m_docs, m_bounds, m_bmax;
    const bitmap* m_gone;
    const bitmap* m_live;
    uint32_t m_max{0};
    bool m_ok{false};
};

// The documents `fid` of segment `s` holds `w` in, where it holds the word in that field alone; SIZE_MAX where it
// holds it in another field too, or keeps no statistics.
size_t only_in(const segment& s, size_t w, uint16_t fid)
{
    if (!s.has_term_stats())
        return SIZE_MAX;
    const uint32_t a = s.word_fdf_at.at(w), b = s.word_fdf_at.at(w + 1);
    if (b != a + 2 || s.word_fdf.at(a) != fid)
        return SIZE_MAX;
    return s.word_fdf.at(a + 1) == s.word_post[w + 1] - s.word_post[w] ? s.word_fdf.at(a + 1) : SIZE_MAX;
}

}   // namespace

scored_docs run_query_top(const view& v, const query_node& q, const field_stats& stats, size_t top)
{
    // Words in one field, any of them enough or every one needed, each its one word, in segments that keep their
    // statistics -- else the whole answer, which scores the same.
    const bool every = q.terms.size() > 1 && q.need >= q.terms.size();
    bool simple = top > 0 && q.k == query_node::kind::words && q.fields.size() == 1 && (q.need <= 1 || every) &&
                  !q.terms.empty();
    for (const auto& t : q.terms)
        simple = simple && t.words.size() == 1 && t.words[0].second > 0;
    const int fid = simple ? v.fields->find(q.fields[0].first) : -1;
    simple = simple && fid >= 0;
    for (size_t si = 0; simple && si < v.segs.size(); ++si)
        simple = v.segs[si]->has_term_stats();
    // A segment some of whose documents are no longer live has its entries checked, and its words' documents counted.
    std::vector<bool> checked(v.segs.size(), false);
    for (size_t si = 0; simple && si < v.segs.size(); ++si)
    {
        const segment& s = *v.segs[si];
        checked[si] = !v.deleted[si]->empty() ||
                      std::any_of(s.ordinals.begin(), s.ordinals.end(), [&](ordinal o) { return !v.live.contains(o); });
    }
    struct where
    {
        size_t seg, word;
    };
    std::vector<std::vector<where>> found(q.terms.size());
    std::vector<uint64_t> df(q.terms.size(), 0);
    for (size_t j = 0; simple && j < q.terms.size(); ++j)
        for (size_t si = 0; simple && si < v.segs.size(); ++si)
        {
            const segment& s = *v.segs[si];
            const std::string& word = q.terms[j].words[0].first;
            const size_t w = s.first_word_at_or_after(word);
            if (w >= s.words.size() || s.words[w] != word)
                continue;
            const size_t n = only_in(s, w, static_cast<uint16_t>(fid));
            simple = n != SIZE_MAX;
            if (simple && checked[si])
                df[j] += segment_cursor(s, w, v.deleted[si].get(), &v.live).live_entries();
            else
                df[j] += n;
            found[j].push_back({si, w});
        }
    if (!simple)
        return run_query(v, q, stats);
    const cache_budget budget(cache_budget::query());
    bm25_stats bs;
    bs.docs = std::max<uint64_t>(stats.docs, 1);
    const std::string& field = q.fields[0].first;
    if (const auto it = stats.fields.find(field); it != stats.fields.end() && it->second.first)
        bs.avg_len = std::max(1.0, static_cast<double>(it->second.second) / static_cast<double>(it->second.first));
    // Each segment's best `top`, then the best of them; and every document a word is in, counted once per segment.
    std::vector<std::pair<uint32_t, double>> best;
    uint64_t matched = 0;
    for (size_t si = 0; si < v.segs.size(); ++si)
    {
        const segment& s = *v.segs[si];
        std::vector<std::unique_ptr<segment_cursor>> cursors;
        std::vector<bm25_term> terms;
        for (size_t j = 0; j < q.terms.size(); ++j)
            for (const where& at : found[j])
                if (at.seg == si)
                {
                    cursors.push_back(std::make_unique<segment_cursor>(s, at.word, checked[si] ? v.deleted[si].get() : nullptr,
                                                                       checked[si] ? &v.live : nullptr));
                    if (!cursors.back()->ok())
                        return run_query(v, q, stats);
                    terms.push_back({cursors.back().get(), df[j], q.fields[0].second * q.terms[j].words[0].second});
                }
        if (terms.empty())
            continue;
        const auto lens = field_lengths(v.segs[si], static_cast<uint16_t>(fid));
        const auto len_of = [&](uint32_t o) -> uint32_t {
            const int64_t l = s.local(o);
            if (l < 0)
                return 1;
            if (lens)
                return std::max<uint32_t>(1, (*lens)[static_cast<size_t>(l)]);
            return std::max(1u, field_len(s, static_cast<size_t>(l), static_cast<uint16_t>(fid)));
        };
        if (every)
        {
            // Every word needed: the documents all the lists hold, by leapfrogging, each scored, the best kept.
            if (terms.size() < q.terms.size())
                continue;
            std::vector<double> idf;
            for (const bm25_term& t : terms)
                idf.push_back(bm25_idf(bs.docs, t.df));
            using entry = std::pair<double, uint32_t>;
            auto worse = [](const entry& a, const entry& b) { return a.first > b.first || (a.first == b.first && a.second < b.second); };
            std::priority_queue<entry, std::vector<entry>, decltype(worse)> heap(worse);
            uint32_t target = cursors[0]->doc();
            while (target != bm25_cursor::end)
            {
                bool all = true;
                for (auto& c : cursors)
                {
                    const uint32_t d = c->advance(target);
                    if (d != target)
                    {
                        target = d;
                        all = false;
                        break;
                    }
                }
                if (!all)
                    continue;
                ++matched;
                const uint32_t len = len_of(target);
                double score = 0;
                for (size_t i = 0; i < terms.size(); ++i)
                    score += terms[i].weight * bm25_score(idf[i], cursors[i]->freq(), len, bs, {});
                if (heap.size() < top)
                    heap.push({score, target});
                else if (score > heap.top().first)
                {
                    heap.pop();
                    heap.push({score, target});
                }
                target = cursors[0]->next();
            }
            while (!heap.empty())
            {
                best.push_back({heap.top().second, heap.top().first});
                heap.pop();
            }
            continue;
        }
        {
            // The union of the words' documents, each list ascending.
            std::vector<size_t> at(cursors.size(), 0);
            for (;;)
            {
                uint32_t m = UINT32_MAX;
                for (size_t i = 0; i < cursors.size(); ++i)
                {
                    while (at[i] < cursors[i]->size() && !cursors[i]->alive(cursors[i]->docs()[at[i]]))
                        ++at[i];
                    if (at[i] < cursors[i]->size())
                        m = std::min(m, cursors[i]->docs()[at[i]]);
                }
                if (m == UINT32_MAX)
                    break;
                ++matched;
                for (size_t i = 0; i < cursors.size(); ++i)
                    if (at[i] < cursors[i]->size() && cursors[i]->docs()[at[i]] == m)
                        ++at[i];
            }
        }
        for (const auto& hit : bm25_top(terms, len_of, bs, top))
            best.push_back(hit);
    }
    std::sort(best.begin(), best.end(),
              [](const auto& a, const auto& b) { return a.second != b.second ? a.second > b.second : a.first < b.first; });
    if (best.size() > top)
        best.resize(top);
    scored_docs out;
    std::vector<ordinal> docs;
    for (const auto& [o, sc] : best)
    {
        out.score.emplace(o, sc * q.boost);
        docs.push_back(o);
    }
    std::sort(docs.begin(), docs.end());
    out.docs = bitmap::from_sorted(docs);
    out.matched = matched;
    return out;
}

scored_docs run_query(const view& v, const query_node& q, const field_stats& stats, bool scores)
{
    const cache_budget budget(cache_budget::query());
    runner r{v, stats, scores};
    double constant = 0;
    scored_docs out = r.run(q, constant);
    if (!scores)
        return out;
    // A constant score is written out per document only where a caller asks for it; the map holds the others.
    if (constant != 0 && out.score.empty())
        out.docs.each([&](uint32_t o) {
            out.score[o] = constant;
            return true;
        });
    else if (constant != 0)
        out.docs.each([&](uint32_t o) {
            out.score.emplace(o, constant);
            return true;
        });
    return out;
}

std::vector<std::pair<std::string, double>> fuzzy_words(const view& v, std::string_view word, uint32_t fuzziness,
                                                        uint32_t prefix_length, size_t max)
{
    const std::vector<uint32_t> a = code_points(word);
    std::map<std::string, uint32_t> found;
    for (const auto& seg : v.segs)
    {
        std::vector<std::pair<const std::string*, uint32_t>> near;
        // Lucene's fuzziness counts a first letter's edit as any other, so a swap of the first two is one edit.
        typo_walk_segment(*seg, a, fuzziness, false, near, false);
        for (const auto& [w, d] : near)
        {
            const std::vector<uint32_t> c = code_points(*w);
            bool same_start = c.size() >= prefix_length && a.size() >= prefix_length;
            for (uint32_t i = 0; same_start && i < prefix_length; ++i)
                same_start = c[i] == a[i];
            if (!same_start)
                continue;
            auto [it, fresh] = found.emplace(*w, d);
            if (!fresh)
                it->second = std::min(it->second, d);
        }
    }
    std::vector<std::pair<std::string, uint32_t>> all(found.begin(), found.end());
    std::stable_sort(all.begin(), all.end(), [](const auto& x, const auto& y) { return x.second < y.second; });
    if (all.size() > max)
        all.resize(max);
    std::vector<std::pair<std::string, double>> out;
    for (auto& [w, d] : all)
        out.push_back({std::move(w), d == 0 ? 1.0 : 1.0 - static_cast<double>(d) / (static_cast<double>(a.size()) + 1.0)});
    return out;
}

std::vector<std::pair<std::string, double>> prefix_words(const view& v, std::string_view start, size_t max)
{
    std::map<std::string, bool> found;
    for (const auto& seg : v.segs)
        for (size_t i = seg->first_word_at_or_after(start); i < seg->words.size() && seg->words[i].starts_with(start); ++i)
        {
            found.emplace(seg->words[i], true);
            if (found.size() > max * 4)
                break;
        }
    std::vector<std::pair<std::string, double>> out;
    for (const auto& [w, b] : found)
    {
        if (out.size() >= max)
            break;
        out.push_back({w, 1.0});
    }
    return out;
}

}   // namespace socketley::search
