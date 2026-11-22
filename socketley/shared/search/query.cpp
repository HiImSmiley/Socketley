#include "query.h"

#include <algorithm>
#include <cmath>
#include <map>
#include <memory>
#include <mutex>

#include "bm25.h"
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

// Per segment, per field: the documents holding it and their words, kept while the segment lives.  Deleted documents
// are counted, as Lucene counts them until a merge takes them out.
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
        for (size_t l = 0; l + 1 < s->doc_fields.size(); ++l)
            for (uint32_t i = s->doc_fields[l]; i < s->doc_fields[l + 1]; ++i)
            {
                auto& t = slot.second[static_cast<uint16_t>(s->field_words[i] >> 16)];
                ++t.first;
                t.second += s->field_words[i] & 0xffff;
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
    if (local + 1 >= s.doc_fields.size())
        return 0;
    for (uint32_t i = s.doc_fields[local]; i < s.doc_fields[local + 1]; ++i)
        if ((s.field_words[i] >> 16) == fid)
            return s.field_words[i] & 0xffff;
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

// One posting of a word in a field: the document, how often the word stands in the field, the field's words, and
// where (for phrases).
struct hit
{
    ordinal o;
    uint32_t tf;
    uint32_t len;
};

void postings_in(const view& v, std::string_view word, uint16_t fid, std::vector<hit>& out,
                 std::unordered_map<ordinal, std::vector<uint32_t>>* where)
{
    for (size_t si = 0; si < v.segs.size(); ++si)
    {
        const segment& s = *v.segs[si];
        const size_t w = s.first_word_at_or_after(word);
        if (w >= s.words.size() || s.words[w] != word)
            continue;
        for (uint32_t e = s.word_post[w]; e < s.word_post[w + 1]; ++e)
        {
            const ordinal o = s.post_doc[e];
            if (v.deleted[si]->contains(o) || !v.live.contains(o))
                continue;
            uint32_t tf = 0;
            for (uint32_t p = s.post_pos[e]; p < s.post_pos[e + 1]; ++p)
                if (pos_fid(s.positions[p]) == fid)
                {
                    ++tf;
                    if (where)
                        (*where)[o].push_back(pos_at(s.positions[p]));
                }
            if (!tf)
                continue;
            const int64_t l = s.local(o);
            out.push_back({o, tf, l < 0 ? 1u : std::max(1u, field_len(s, static_cast<size_t>(l), fid))});
        }
    }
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

    double avg_len(const std::string& field) const
    {
        const auto it = stats.fields.find(field);
        if (it == stats.fields.end() || !it->second.first)
            return 1.0;
        return std::max(1.0, static_cast<double>(it->second.second) / static_cast<double>(it->second.first));
    }

    scored_docs words(const query_node& q)
    {
        std::vector<std::unordered_map<ordinal, double>> per_term(q.terms.size());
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
                std::unordered_map<ordinal, double> best;
                for (const auto& [word, weight] : q.terms[j].words)
                {
                    std::vector<hit> hits;
                    postings_in(v, word, static_cast<uint16_t>(fid), hits, nullptr);
                    if (hits.empty())
                        continue;
                    const double idf = bm25_idf(bs.docs, hits.size());
                    for (const hit& h : hits)
                    {
                        const double s = bm25_score(idf, h.tf, h.len, bs, {}) * fboost * weight;
                        double& b = best[h.o];
                        b = std::max(b, s);
                    }
                }
                for (const auto& [o, s] : best)
                {
                    double& t = per_term[j][o];
                    t = q.sum_fields ? t + s : std::max(t, s);
                }
            }
        }
        scored_docs out;
        std::unordered_map<ordinal, std::pair<size_t, double>> all;
        for (const auto& m : per_term)
            for (const auto& [o, s] : m)
            {
                auto& a = all[o];
                ++a.first;
                a.second += s;
            }
        std::vector<ordinal> docs;
        const size_t need = std::max<size_t>(1, std::min(q.need, q.terms.size()));
        for (const auto& [o, a] : all)
            if (a.first >= need)
            {
                docs.push_back(o);
                out.score[o] = a.second * q.boost;
            }
        std::sort(docs.begin(), docs.end());
        out.docs = bitmap::from_sorted(docs);
        return out;
    }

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
            bs.avg_len = avg_len(name);
            // Per term, per document, its positions in the field (any of its words), and its idf by the first.
            std::vector<std::unordered_map<ordinal, std::vector<uint32_t>>> where(q.terms.size());
            std::unordered_map<ordinal, uint32_t> lens;
            double idf = 0;
            for (size_t j = 0; j < q.terms.size(); ++j)
            {
                uint64_t df = 0;
                for (const auto& [word, weight] : q.terms[j].words)
                {
                    std::vector<hit> hits;
                    postings_in(v, word, static_cast<uint16_t>(fid), hits, &where[j]);
                    df += hits.size();
                    for (const hit& h : hits)
                        lens[h.o] = h.len;
                }
                idf += bm25_idf(bs.docs, std::max<uint64_t>(df, 1));
            }
            for (auto& [o, first] : where[0])
            {
                bool all = true;
                for (size_t j = 1; j < where.size() && all; ++j)
                    all = where[j].count(o) != 0;
                if (!all)
                    continue;
                for (auto& m : where)
                    std::sort(m[o].begin(), m[o].end());
                // Each place the first word stands, the others after it nearest first, within the slop.
                uint32_t freq = 0;
                for (const uint32_t p0 : where[0][o])
                {
                    uint32_t prev = p0;
                    bool ok = true;
                    for (size_t j = 1; j < where.size() && ok; ++j)
                    {
                        const auto& ps = where[j][o];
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
                const double s = bm25_score(idf, freq, lens[o], bs, {}) * fboost;
                double& b = scores[o];
                b = std::max(b, s);
            }
        }
        std::vector<ordinal> docs;
        for (const auto& [o, s] : scores)
        {
            docs.push_back(o);
            out.score[o] = s * q.boost;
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
            if (!f.field.empty())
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

scored_docs run_query(const view& v, const query_node& q, const field_stats& stats)
{
    runner r{v, stats};
    double constant = 0;
    scored_docs out = r.run(q, constant);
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
        typo_walk_segment(*seg, a, fuzziness, false, near);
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
