#include "rq_score.h"

#include <algorithm>
#include <cmath>
#include <functional>
#include <cstdio>
#include <cstring>
#include <unordered_map>

namespace socketley::search::rq
{

bool scorer_named(std::string_view name, scorer& out)
{
    std::string u(name);
    for (char& c : u)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (u == "BM25STD")
        out = scorer::bm25std;
    else if (u == "BM25STD.NORM")
        out = scorer::bm25std_norm;
    else if (u == "BM25STD.TANH")
        out = scorer::bm25std_tanh;
    else if (u == "BM25")
        out = scorer::bm25;
    else if (u == "TFIDF")
        out = scorer::tfidf;
    else if (u == "TFIDF.DOCNORM")
        out = scorer::tfidf_docnorm;
    else if (u == "DISMAX")
        out = scorer::dismax;
    else if (u == "DOCSCORE")
        out = scorer::docscore;
    else if (u == "HAMMING")
        out = scorer::hamming;
    else
        return false;
    return true;
}

std::string term_shown(const std::string& t)
{
    if (!t.empty() && t[0] == '\x01')
    {
        const size_t e = t.find('\x01', 1);
        return e == std::string::npos ? t : t.substr(e + 1);
    }
    return t;
}

namespace
{

std::string f2(double d)
{
    char b[64];
    std::snprintf(b, sizeof b, "%.2f", d);
    return b;
}

value str(std::string s) { return value::string(std::move(s)); }

value tree(std::string head, std::vector<value> kids)
{
    value v;
    v.k = value::kind::arr;
    v.a.push_back(str(std::move(head)));
    value k;
    k.k = value::kind::arr;
    k.a = std::move(kids);
    v.a.push_back(std::move(k));
    return v;
}

struct ctx
{
    const partial& p;
    const hit& h;
    double n;
    double avg;
    bool explain;
    const std::vector<double>* idf_std{nullptr};   // each term's, worked out once for every hit
    double idf_bm25std(uint32_t term) const
    {
        if (idf_std)
            return (*idf_std)[term];
        const double df = static_cast<double>(p.df[term]);
        const double total = std::max(n, df);
        return std::log(1.0 + (total - df + 0.5) / (df + 0.5));
    }
    double idf_log2(uint32_t term) const
    {
        const double df = static_cast<double>(p.df[term]);
        const double total = std::max(n + 1, df);   // one more than the documents, as Redis counts them
        return df > 0 ? std::logb(1.0 + total / df) : 0;   // the exponent only, as Redis's classic scorers take it
    }
};

double bm25std(const ctx& c, uint32_t nd, value* ex)
{
    const rnode& r = c.p.nodes[nd];
    constexpr double k1 = static_cast<double>(1.2f), b = 0.75;   // k1 a float, as Redis keeps it
    switch (r.k)
    {
        case rnode::kind::term:
        case rnode::kind::wildcard:
        {
            const double idf = r.k == rnode::kind::wildcard ? 1.0 : c.idf_bm25std(r.term);
            const double f = r.freq;
            const double len = c.h.len;
            const double ret = r.weight * idf * f * (k1 + 1) / (f + k1 * (1 - b + b * len / c.avg));   // Redis's order of operations, to the last bit
            if (ex)
                *ex = str((r.k == rnode::kind::wildcard ? std::string("*") : term_shown(c.p.terms[r.term])) + ": (" +
                          f2(ret) + " = Weight " + f2(r.weight) + " * IDF " + f2(idf) + " * (F " + f2(f) +
                          " * (k1 1.2 + 1)) / (F " + f2(f) + " + k1 1.2 * (1 - b 0.75 + b 0.75 * Doc Len " +
                          std::to_string(c.h.len) + " / Average Doc Len " + f2(c.avg) + ")))");
            return ret;
        }
        case rnode::kind::uni:
        case rnode::kind::inter:
        {
            double sum = 0;
            std::vector<value> kids;
            for (uint32_t i = 0; i < r.nkids; ++i)
            {
                value k;
                sum += bm25std(c, c.p.kids[r.kid0 + i], ex ? &k : nullptr);
                if (ex)
                    kids.push_back(std::move(k));
            }
            const double ret = r.weight * sum;
            if (ex)
                *ex = tree("(Weight " + f2(r.weight) + " * children BM25 " + f2(sum) + ")", std::move(kids));
            return ret;
        }
        default:
            if (ex)
                *ex = str("Irrelevant token -> score is 0");
            return 0;
    }
}

double bm25(const ctx& c, uint32_t nd, value* ex)
{
    const rnode& r = c.p.nodes[nd];
    constexpr double k1 = static_cast<double>(1.2f), b = 0.5;
    switch (r.k)
    {
        case rnode::kind::term:
        case rnode::kind::wildcard:
        {
            const double idf = r.k == rnode::kind::wildcard ? 1.0 : c.idf_log2(r.term);
            const double f = r.freq;
            const double ret = r.weight * idf * f / (f + k1 * (1 - b + b * c.avg));
            if (ex)
            {
                const std::string fi = std::to_string(static_cast<int64_t>(f));
                *ex = str("(" + f2(ret) + " = Weight " + f2(r.weight) + " * IDF " + f2(idf) + " * F " + fi + " / (F " + fi +
                          " + k1 1.2 * (1 - b 0.5 + b 0.5 * Average Len " + f2(c.avg) + ")))");
            }
            return ret;
        }
        case rnode::kind::uni:
        case rnode::kind::inter:
        {
            double sum = 0;
            std::vector<value> kids;
            for (uint32_t i = 0; i < r.nkids; ++i)
            {
                value k;
                sum += bm25(c, c.p.kids[r.kid0 + i], ex ? &k : nullptr);
                if (ex)
                    kids.push_back(std::move(k));
            }
            if (ex)
                *ex = tree("(Weight " + f2(r.weight) + " * children BM25 " + f2(sum) + ")", std::move(kids));
            return r.weight * sum;
        }
        default:
            if (ex)
                *ex = str("Irrelevant token -> score is 0");
            return 0;
    }
}

double tfidf(const ctx& c, uint32_t nd, value* ex)
{
    const rnode& r = c.p.nodes[nd];
    switch (r.k)
    {
        case rnode::kind::term:
        case rnode::kind::wildcard:
        {
            const double idf = r.k == rnode::kind::wildcard ? 1.0 : c.idf_log2(r.term);
            const double ret = r.weight * r.freq * idf;
            if (ex)
                *ex = str("(TFIDF " + f2(ret) + " = Weight " + f2(r.weight) + " * TF " +
                          std::to_string(static_cast<int64_t>(r.freq)) + " * IDF " + f2(idf) + ")");
            return ret;
        }
        case rnode::kind::uni:
        case rnode::kind::inter:
        {
            double sum = 0;
            std::vector<value> kids;
            for (uint32_t i = 0; i < r.nkids; ++i)
            {
                value k;
                sum += tfidf(c, c.p.kids[r.kid0 + i], ex ? &k : nullptr);
                if (ex)
                    kids.push_back(std::move(k));
            }
            if (ex)
                *ex = tree("(Weight " + f2(r.weight) + " * total children TFIDF " + f2(sum) + ")", std::move(kids));
            return r.weight * sum;
        }
        default:
            if (ex)
                *ex = str("Irrelevant token -> score is 0");
            return 0;
    }
}

double dismax(const ctx& c, uint32_t nd, value* ex)
{
    const rnode& r = c.p.nodes[nd];
    switch (r.k)
    {
        case rnode::kind::term:
        case rnode::kind::wildcard:
        {
            const double ret = r.weight * r.freq;
            if (ex)
                *ex = str("DISMAX " + f2(ret) + " = Weight " + f2(r.weight) + " * Frequency " +
                          std::to_string(static_cast<int64_t>(r.freq)));
            return ret;
        }
        case rnode::kind::uni:
        case rnode::kind::inter:
        {
            double acc = 0;
            std::vector<value> kids;
            for (uint32_t i = 0; i < r.nkids; ++i)
            {
                value k;
                const double x = dismax(c, c.p.kids[r.kid0 + i], ex ? &k : nullptr);
                acc = r.k == rnode::kind::uni ? std::max(acc, x) : acc + x;
                if (ex)
                    kids.push_back(std::move(k));
            }
            const double ret = r.weight * acc;
            if (ex)
                *ex = tree(f2(ret) + " = Weight " + f2(r.weight) + " * children DISMAX " + f2(acc), std::move(kids));
            return ret;
        }
        default:
            if (ex)
                *ex = str("Irrelevant token -> score is 0");
            return 0;
    }
}

}   // namespace

void score_all(const partial& p, scorer k, double tanh_factor, std::string_view payload, bool explain,
               std::vector<double>& scores, std::vector<value>& why)
{
    scores.assign(p.hits.size(), 0);
    why.assign(explain ? p.hits.size() : 0, value{});
    const double n = static_cast<double>(p.num_docs);
    const double avg = p.num_docs ? p.total_len / n : 0;
    double top = 0;
    std::vector<value> inner(explain ? p.hits.size() : 0);
    std::vector<double> idf;
    if (!p.hits.empty() && (k == scorer::bm25std || k == scorer::bm25std_norm || k == scorer::bm25std_tanh))
    {
        const ctx c{p, p.hits[0], n, avg, explain};
        idf.resize(p.df.size());
        for (size_t t = 0; t < idf.size(); ++t)
            idf[t] = c.idf_bm25std(static_cast<uint32_t>(t));
    }
    for (size_t i = 0; i < p.hits.size(); ++i)
    {
        const hit& h = p.hits[i];
        const ctx c{p, h, n, avg, explain, idf.empty() ? nullptr : &idf};
        value root;
        value* ex = explain ? &root : nullptr;
        double s = 0;
        switch (k)
        {
            case scorer::bm25std:
            case scorer::bm25std_norm:
            case scorer::bm25std_tanh:
            {
                const double w = bm25std(c, h.root, ex);
                s = w * h.docscore;
                if (explain)
                    inner[i] = tree("Final BM25 : words BM25 " + f2(w) + " * document score " + f2(h.docscore),
                                    {std::move(root)});
                if (k == scorer::bm25std_tanh)
                {
                    const double raw = s;
                    s = std::tanh(raw * (1.0 / tanh_factor));
                    if (explain)
                    {
                        char b[160];
                        std::snprintf(b, sizeof b, "Final Normalized BM25 : tanh(stretch factor 1/%g * Final BM25 %.2f)",
                                      tanh_factor, raw);
                        why[i] = tree(b, {std::move(inner[i])});
                    }
                }
                else if (explain)
                    why[i] = std::move(inner[i]);
                if (k == scorer::bm25std_norm && explain)
                    inner[i] = std::move(root);
                break;
            }
            case scorer::bm25:
            {
                const double w = bm25(c, h.root, ex);
                s = w * h.docscore / h.slop;
                if (explain)
                    why[i] = tree("Final BM25 : words BM25 " + f2(w) + " * document score " + f2(h.docscore) + " / slop " +
                                      std::to_string(h.slop),
                                  {std::move(root)});
                break;
            }
            case scorer::tfidf:
            case scorer::tfidf_docnorm:
            {
                const double w = tfidf(c, h.root, ex);
                const double norm = k == scorer::tfidf ? h.maxfreq : static_cast<double>(h.len);
                s = norm > 0 ? w * h.docscore / norm / h.slop : 0;
                if (explain)
                    why[i] = tree("Final TFIDF : words TFIDF " + f2(w) + " * document score " + f2(h.docscore) +
                                      " / norm " + std::to_string(static_cast<int64_t>(norm)) + " / slop " +
                                      std::to_string(h.slop),
                                  {std::move(root)});
                break;
            }
            case scorer::dismax:
                s = dismax(c, h.root, ex);
                if (explain)
                    why[i] = std::move(root);
                break;
            case scorer::docscore:
                s = h.docscore;
                if (explain)
                    why[i] = str("Document's score is " + f2(h.docscore));
                break;
            case scorer::hamming:
            {
                s = 0;
                if (h.payload && h.payload->size() == payload.size() && !payload.empty())
                {
                    int d = 0;
                    for (size_t b = 0; b < payload.size(); ++b)
                        d += __builtin_popcount(static_cast<unsigned char>((*h.payload)[b] ^ payload[b]));
                    s = 1.0 / (d + 1);
                }
                if (explain)
                    why[i] = str("Document's score is " + f2(s));
                break;
            }
        }
        scores[i] = s;
        top = std::max(top, s);
    }
    if (k == scorer::bm25std_norm)
        for (size_t i = 0; i < scores.size(); ++i)
        {
            const double raw = scores[i];
            scores[i] = top > 0 ? raw / top : 0;
            if (explain)
                why[i] = tree("Final BM25STD.NORM: " + f2(scores[i]) + " = Original Score: " + f2(raw) + " / Max Score: " +
                                  f2(top),
                              {std::move(inner[i])});
        }
}

void keep_hits(partial& p, const std::vector<size_t>& keep)
{
    partial q;
    q.num_docs = p.num_docs;
    q.total_len = p.total_len;
    q.terms = std::move(p.terms);
    q.df = std::move(p.df);
    // A record and the ones under it, copied depth first, its kids laid out together as the tree reads them.
    const std::function<uint32_t(uint32_t)> copy = [&](uint32_t nd) -> uint32_t {
        const uint32_t at = static_cast<uint32_t>(q.nodes.size());
        q.nodes.push_back(p.nodes[nd]);
        const rnode& n = p.nodes[nd];
        std::vector<uint32_t> kids(n.nkids);
        for (uint32_t i = 0; i < n.nkids; ++i)
            kids[i] = copy(p.kids[n.kid0 + i]);
        q.nodes[at].kid0 = static_cast<uint32_t>(q.kids.size());
        q.kids.insert(q.kids.end(), kids.begin(), kids.end());
        return at;
    };
    q.hits.reserve(keep.size());
    for (const size_t i : keep)
    {
        hit h = std::move(p.hits[i]);
        if (h.root < p.nodes.size())
            h.root = copy(h.root);
        q.hits.push_back(std::move(h));
    }
    p = std::move(q);
}

void merge_partials(std::vector<partial>& parts, partial& out)
{
    out = partial{};
    std::unordered_map<std::string, uint32_t> at;
    for (const partial& p : parts)
    {
        out.num_docs += p.num_docs;
        out.total_len += p.total_len;
        for (size_t i = 0; i < p.terms.size(); ++i)
        {
            const auto [it, fresh] = at.emplace(p.terms[i], static_cast<uint32_t>(out.terms.size()));
            if (fresh)
            {
                out.terms.push_back(p.terms[i]);
                out.df.push_back(p.df[i]);
            }
            else
                out.df[it->second] += p.df[i];
        }
    }
    for (partial& p : parts)
    {
        const uint32_t node0 = static_cast<uint32_t>(out.nodes.size());
        const uint32_t kid0 = static_cast<uint32_t>(out.kids.size());
        for (rnode n : p.nodes)
        {
            if (n.k == rnode::kind::term || n.k == rnode::kind::wildcard)
                n.term = at[p.terms[n.term]];
            n.kid0 += kid0;
            out.nodes.push_back(n);
        }
        for (const uint32_t k : p.kids)
            out.kids.push_back(k + node0);
        for (hit& h : p.hits)
        {
            h.root += node0;
            out.hits.push_back(std::move(h));
        }
    }
    if (parts.size() < 2)
        return;
    // An intersection reads its smallest list first; each shard ordered by its own counts, the whole by the sums.
    const std::function<double(uint32_t)> est = [&](uint32_t nd) -> double {
        const rnode& n = out.nodes[nd];
        if (n.k == rnode::kind::term)
            return static_cast<double>(out.df[n.term]);
        if (n.k == rnode::kind::wildcard)
            return static_cast<double>(out.num_docs);
        if (n.k != rnode::kind::uni && n.k != rnode::kind::inter)
            return -1;
        double sum = 0, least = -1;
        for (uint32_t i = 0; i < n.nkids; ++i)
        {
            const double e = est(out.kids[n.kid0 + i]);
            if (e < 0)
                return -1;
            sum += e;
            least = least < 0 ? e : std::min(least, e);
        }
        return n.k == rnode::kind::uni ? sum : least;
    };
    for (const rnode& n : out.nodes)
    {
        if (n.k != rnode::kind::inter || n.nkids < 2)
            continue;
        const auto b = out.kids.begin() + static_cast<std::ptrdiff_t>(n.kid0), e = b + static_cast<std::ptrdiff_t>(n.nkids);
        std::vector<double> sizes;
        for (auto it = b; it != e; ++it)
            sizes.push_back(est(*it));
        if (std::find(sizes.begin(), sizes.end(), -1.0) != sizes.end())
            continue;
        std::vector<size_t> order(n.nkids);
        for (size_t i = 0; i < order.size(); ++i)
            order[i] = i;
        std::stable_sort(order.begin(), order.end(), [&](size_t x, size_t y) { return sizes[x] < sizes[y]; });
        std::vector<uint32_t> was(b, e);
        for (size_t i = 0; i < order.size(); ++i)
            *(b + static_cast<std::ptrdiff_t>(i)) = was[order[i]];
    }
}

// ─── bytes ─────────────────────────────────────────────────────────────────

namespace
{

void put_u64(std::string& o, uint64_t v)
{
    char b[8];
    std::memcpy(b, &v, 8);
    o.append(b, 8);
}
void put_f64(std::string& o, double v)
{
    uint64_t u;
    std::memcpy(&u, &v, 8);
    put_u64(o, u);
}
void put_s(std::string& o, std::string_view s)
{
    put_u64(o, s.size());
    o.append(s);
}
bool get_u64(std::string_view& in, uint64_t& v)
{
    if (in.size() < 8)
        return false;
    std::memcpy(&v, in.data(), 8);
    in.remove_prefix(8);
    return true;
}
bool get_f64(std::string_view& in, double& v)
{
    uint64_t u;
    if (!get_u64(in, u))
        return false;
    std::memcpy(&v, &u, 8);
    return true;
}
bool get_s(std::string_view& in, std::string& s)
{
    uint64_t n;
    if (!get_u64(in, n) || in.size() < n)
        return false;
    s.assign(in.data(), n);
    in.remove_prefix(n);
    return true;
}

}   // namespace

void put_value(std::string& o, const value& v)
{
    o.push_back(static_cast<char>(v.k));
    switch (v.k)
    {
        case value::kind::null: break;
        case value::kind::num: put_f64(o, v.n); break;
        case value::kind::str: put_s(o, v.s); break;
        case value::kind::arr:
        case value::kind::map:
            put_u64(o, v.a.size());
            for (const value& x : v.a)
                put_value(o, x);
            break;
    }
}

bool get_value(std::string_view& in, value& v)
{
    if (in.empty())
        return false;
    const uint8_t k = static_cast<uint8_t>(in[0]);
    in.remove_prefix(1);
    if (k > 4)
        return false;
    v.k = static_cast<value::kind>(k);
    switch (v.k)
    {
        case value::kind::null: return true;
        case value::kind::num: return get_f64(in, v.n);
        case value::kind::str: return get_s(in, v.s);
        default:
        {
            uint64_t n;
            if (!get_u64(in, n) || n > in.size())
                return false;
            v.a.resize(n);
            for (value& x : v.a)
                if (!get_value(in, x))
                    return false;
            return true;
        }
    }
}

void put_partial(std::string& o, const partial& p)
{
    put_u64(o, p.num_docs);
    put_f64(o, p.total_len);
    put_u64(o, p.terms.size());
    for (size_t i = 0; i < p.terms.size(); ++i)
    {
        put_s(o, p.terms[i]);
        put_u64(o, p.df[i]);
    }
    put_u64(o, p.nodes.size());
    for (const rnode& n : p.nodes)
    {
        o.push_back(static_cast<char>(n.k));
        put_f64(o, n.freq);
        put_f64(o, n.weight);
        put_u64(o, n.term);
        put_u64(o, n.kid0);
        put_u64(o, n.nkids);
        put_f64(o, n.metric);
    }
    put_u64(o, p.kids.size());
    for (const uint32_t k : p.kids)
        put_u64(o, k);
    put_u64(o, p.hits.size());
    for (const hit& h : p.hits)
    {
        put_u64(o, h.id);
        put_s(o, h.key);
        put_f64(o, h.docscore);
        put_u64(o, h.len);
        put_f64(o, h.maxfreq);
        put_u64(o, h.slop);
        put_u64(o, h.root);
        o.push_back(h.payload ? 1 : 0);
        if (h.payload)
            put_s(o, *h.payload);
        put_u64(o, h.sortv.size());
        for (const value& v : h.sortv)
            put_value(o, v);
        put_f64(o, h.dist);
        o.push_back(h.has_dist ? 1 : 0);
    }
}

bool get_partial(std::string_view& in, partial& p)
{
    uint64_t n = 0;
    if (!get_u64(in, p.num_docs) || !get_f64(in, p.total_len) || !get_u64(in, n) || n > in.size())
        return false;
    p.terms.resize(n);
    p.df.resize(n);
    for (size_t i = 0; i < n; ++i)
        if (!get_s(in, p.terms[i]) || !get_u64(in, p.df[i]))
            return false;
    if (!get_u64(in, n) || n > in.size())
        return false;
    p.nodes.resize(n);
    for (rnode& x : p.nodes)
    {
        if (in.empty())
            return false;
        x.k = static_cast<rnode::kind>(in[0]);
        in.remove_prefix(1);
        double f;
        uint64_t a, b, c;
        if (!get_f64(in, f) || !get_f64(in, x.weight) || !get_u64(in, a) || !get_u64(in, b) || !get_u64(in, c) ||
            !get_f64(in, x.metric))
            return false;
        x.freq = static_cast<float>(f);
        x.term = static_cast<uint32_t>(a);
        x.kid0 = static_cast<uint32_t>(b);
        x.nkids = static_cast<uint32_t>(c);
    }
    if (!get_u64(in, n) || n > in.size())
        return false;
    p.kids.resize(n);
    for (uint32_t& k : p.kids)
    {
        uint64_t v;
        if (!get_u64(in, v))
            return false;
        k = static_cast<uint32_t>(v);
    }
    if (!get_u64(in, n) || n > in.size())
        return false;
    p.hits.resize(n);
    for (hit& h : p.hits)
    {
        uint64_t len, slop, root, ns;
        double mf;
        if (!get_u64(in, h.id) || !get_s(in, h.key) || !get_f64(in, h.docscore) || !get_u64(in, len) ||
            !get_f64(in, mf) || !get_u64(in, slop) || !get_u64(in, root) || in.empty())
            return false;
        h.len = static_cast<uint32_t>(len);
        h.maxfreq = static_cast<float>(mf);
        h.slop = static_cast<uint32_t>(slop);
        h.root = static_cast<uint32_t>(root);
        const bool hp = in[0] != 0;
        in.remove_prefix(1);
        if (hp)
        {
            std::string pl;
            if (!get_s(in, pl))
                return false;
            h.payload = std::move(pl);
        }
        if (!get_u64(in, ns) || ns > in.size())
            return false;
        h.sortv.resize(ns);
        for (value& v : h.sortv)
            if (!get_value(in, v))
                return false;
        if (!get_f64(in, h.dist) || in.empty())
            return false;
        h.has_dist = in[0] != 0;
        in.remove_prefix(1);
    }
    // Every reference inside what was read.
    for (const rnode& x : p.nodes)
        if (static_cast<uint64_t>(x.kid0) + x.nkids > p.kids.size() ||
            ((x.k == rnode::kind::term || x.k == rnode::kind::wildcard) && x.term >= p.terms.size()))
            return false;
    // A record's children come before it, so no tree loops.
    for (size_t i = 0; i < p.nodes.size(); ++i)
        for (uint32_t j = 0; j < p.nodes[i].nkids; ++j)
            if (p.kids[p.nodes[i].kid0 + j] >= i)
                return false;
    for (const hit& h : p.hits)
        if (h.root >= p.nodes.size())
            return false;
    return true;
}

}   // namespace socketley::search::rq
