#include "rq_index.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <functional>
#include <mutex>
#include <set>
#include <unordered_set>

#include "phonetic.h"
#include "rq_text.h"
#include "stem.h"
#include "../util/glob_match.h"

namespace socketley::search::rq
{

uint32_t partial::term_of(const std::string& t, uint64_t d)
{
    for (size_t i = 0; i < terms.size(); ++i)
        if (terms[i] == t)
            return static_cast<uint32_t>(i);
    terms.push_back(t);
    df.push_back(d);
    return static_cast<uint32_t>(terms.size() - 1);
}

void collect_terms(const partial& p, uint32_t node, std::vector<uint32_t>& out)
{
    const rnode& n = p.nodes[node];
    if (n.k == rnode::kind::term)
    {
        out.push_back(node);
        return;
    }
    for (uint32_t i = 0; i < n.nkids; ++i)
        collect_terms(p, p.kids[n.kid0 + i], out);
}

namespace
{

struct posting
{
    uint64_t doc;
    float freq;
    fmask mask;
    uint32_t off0, noff;
};

struct tlist
{
    std::vector<posting> p;
    std::vector<uint32_t> offs;
};

struct doc
{
    uint64_t id{0};
    std::string key;
    double score{1.0};
    uint32_t len{0};
    float maxfreq{0};
    bool dead{false};
    std::optional<std::string> payload;
    std::vector<value> sortv;
    std::vector<uint8_t> present;   // per field: 0 missing, 1 present, 2 an empty value
    std::vector<std::pair<int, double>> nums;
    std::vector<std::string> terms;  // its terms, for counting
};

constexpr uint32_t multi_text_gap = 100;

}   // namespace

struct index::impl
{
    std::vector<doc> docs;   // by id, ascending
    std::map<std::string, tlist> terms;
    std::vector<std::map<std::string, std::vector<uint64_t>>> tags;
    std::vector<std::multimap<double, uint64_t>> nums;
    std::vector<std::map<uint64_t, std::vector<std::pair<double, double>>>> geos;
    std::vector<std::map<uint64_t, std::vector<float>>> vecs;
    std::vector<std::map<uint64_t, std::string>> shapes;
    uint64_t live{0}, max_id{0}, records{0}, failures{0};
    uint64_t added{0};   // documents indexed, which FT.INFO's max_doc_id counts
    uint64_t dead_records{0};   // numeric and geo records of removed documents, counted until the collector runs
    double total_len{0};
    // The documents dead since the collector's cycle began, and those it clears: the next term it reads, and its phase
    // (0 none, 1 the terms, 2 the tags and then the documents).
    std::unordered_set<uint64_t> died, gc_dead;
    std::string gc_term;
    int gc_phase{0};
    mutable std::mutex stem_mu;
    mutable std::map<std::string, std::unique_ptr<socketley::search::stemmer>> stemmers;

    doc* find(uint64_t id)
    {
        auto it = std::lower_bound(docs.begin(), docs.end(), id, [](const doc& d, uint64_t v) { return d.id < v; });
        return it != docs.end() && it->id == id ? &*it : nullptr;
    }
    const doc* find(uint64_t id) const { return const_cast<impl*>(this)->find(id); }
    bool alive(uint64_t id) const
    {
        const doc* d = find(id);
        return d && !d->dead;
    }
    // The document of an id, searched forward from `at`, where the last one was: the ids a query walks mostly ascend,
    // so a gallop finds each in a step or two where a search of all the documents takes ten.
    const doc* find_from(uint64_t id, size_t& at) const
    {
        const size_t n = docs.size();
        if (at >= n || docs[at].id > id)
            at = 0;
        size_t lo = at, step = 1;
        while (lo + step < n && docs[lo + step].id < id)
        {
            lo += step;
            step *= 2;
        }
        const auto hi = docs.begin() + static_cast<std::ptrdiff_t>(std::min(n, lo + step + 1));
        const auto it = std::lower_bound(docs.begin() + static_cast<std::ptrdiff_t>(lo), hi, id,
                                         [](const doc& d, uint64_t v) { return d.id < v; });
        at = static_cast<size_t>(it - docs.begin());
        return it != docs.end() && it->id == id ? &*it : nullptr;
    }
};

index::index(schema s) : m_s(std::move(s)), m(std::make_unique<impl>())
{
    const size_t n = m_s.fields.size();
    m->tags.resize(n);
    m->nums.resize(n);
    m->geos.resize(n);
    m->vecs.resize(n);
    m->shapes.resize(n);
}

index::~index() = default;

const socketley::search::stemmer* index::stemmer_for(std::string_view lang) const
{
    std::string l = lang.empty() ? m_s.language : fold(lang);
    if (l.empty())
        l = "english";
    std::lock_guard<std::mutex> g(m->stem_mu);
    auto it = m->stemmers.find(l);
    if (it == m->stemmers.end())
    {
        std::unique_ptr<socketley::search::stemmer> st;
        if (socketley::search::stemmer::snowball_name(l) || l == "english")
            st = std::make_unique<socketley::search::stemmer>(l);
        it = m->stemmers.emplace(l, std::move(st)).first;
    }
    return it->second && it->second->active() ? it->second.get() : nullptr;
}

uint64_t index::id_of(std::string_view key) const
{
    const auto it = m_by_key.find(std::string(key));
    return it == m_by_key.end() ? 0 : it->second;
}

void index::remove(std::string_view key)
{
    const auto it = m_by_key.find(std::string(key));
    if (it == m_by_key.end())
        return;
    doc* d = m->find(it->second);
    m_by_key.erase(it);
    if (!d || d->dead)
        return;
    d->dead = true;
    ++m_dead;
    m->died.insert(d->id);
    --m->live;
    m->total_len -= d->len;
    // The numeric, geo, vector and shape entries go at once; the records are counted until the collector runs.
    m->dead_records += d->nums.size();
    for (const auto& [f, v] : d->nums)
    {
        auto [a, b] = m->nums[f].equal_range(v);
        for (auto i = a; i != b; ++i)
            if (i->second == d->id)
            {
                m->nums[f].erase(i);
                break;
            }
    }
    for (size_t f = 0; f < m_s.fields.size(); ++f)
    {
        if (const auto g = m->geos[f].find(d->id); g != m->geos[f].end() && !m_s.fields[f].noindex)
            m->dead_records += g->second.size();
        m->geos[f].erase(d->id);
        m->vecs[f].erase(d->id);
        m->shapes[f].erase(d->id);
    }
    d->nums.clear();
    d->sortv.clear();
}

size_t index::collect()
{
    const size_t before = m_dead;
    while (!collect_step([] { return false; }))
    {
    }
    // A cycle under way when this one began cleared its own documents first: the rest are cleared now.
    if (m_dead > 0 && !m->died.empty())
        while (!collect_step([] { return false; }))
        {
        }
    return before - m_dead;
}

bool index::collecting() const
{
    return m->gc_phase != 0;
}

bool index::collect_step(const std::function<bool()>& stop)
{
    if (m->gc_phase == 0)
    {
        if (m->died.empty())
            return true;
        m->gc_dead.swap(m->died);
        m->died.clear();
        m->gc_term.clear();
        m->gc_phase = 1;
    }
    const auto gone = [&](uint64_t id) { return m->gc_dead.count(id) != 0; };
    if (m->gc_phase == 1)
    {
        for (auto it = m->terms.lower_bound(m->gc_term); it != m->terms.end();)
        {
            tlist& t = it->second;
            std::vector<posting> keep;
            std::vector<uint32_t> offs;
            keep.reserve(t.p.size());
            for (const posting& p : t.p)
                if (!gone(p.doc))
                {
                    posting q = p;
                    q.off0 = static_cast<uint32_t>(offs.size());
                    offs.insert(offs.end(), t.offs.begin() + p.off0, t.offs.begin() + p.off0 + p.noff);
                    keep.push_back(q);
                }
            m->records -= t.p.size() - keep.size();
            if (keep.empty())
                it = m->terms.erase(it);
            else
            {
                t.p = std::move(keep);
                t.offs = std::move(offs);
                ++it;
            }
            if (it != m->terms.end() && stop())
            {
                m->gc_term = it->first;
                return false;
            }
        }
        m->gc_phase = 2;
        if (stop())
            return false;
    }
    for (auto& tf : m->tags)
        for (auto it = tf.begin(); it != tf.end();)
        {
            auto& v = it->second;
            const size_t before = v.size();
            std::erase_if(v, gone);
            m->records -= before - v.size();
            if (v.empty())
                it = tf.erase(it);
            else
                ++it;
        }
    m->records -= m->dead_records;
    m->dead_records = 0;
    std::erase_if(m->docs, [&](const doc& d) { return d.dead && gone(d.id); });
    m_dead -= m->gc_dead.size();
    m->gc_dead.clear();
    m->gc_phase = 0;
    return true;
}

bool index::put(const doc_input& in, uint64_t id, std::string& why)
{
    remove(in.key);
    const size_t nf = m_s.fields.size();
    // Every value checked before anything is indexed, so a failing document leaves nothing behind.
    for (size_t f = 0; f < nf && f < in.f.size(); ++f)
    {
        const field_def& fd = m_s.fields[f];
        const field_input& fi = in.f[f];
        if (!fi.present)
            continue;
        if (!fi.bad.empty())
        {
            why = fi.bad;
            ++m->failures;
            return false;
        }
        if (fd.type == ftype::vector)
            for (const std::string& b : fi.strs)
                if (b.size() != static_cast<size_t>(fd.vec.dim) * fd.vec.elem_bytes())
                {
                    why = "Could not add vector with blob size " + std::to_string(b.size()) +
                          " (expected size " + std::to_string(static_cast<size_t>(fd.vec.dim) * fd.vec.elem_bytes()) + ")";
                    ++m->failures;
                    return false;
                }
        if (fd.type == ftype::vector && fi.strs.empty() && !fi.nums.empty() && fi.nums.size() % fd.vec.dim != 0)
        {
            why = "Invalid vector length. Expected " + std::to_string(fd.vec.dim) + ", got " + std::to_string(fi.nums.size());
            ++m->failures;
            return false;
        }
        if (fd.type == ftype::geo)
            for (const std::string& g : fi.strs)
            {
                double lon = 0, lat = 0;
                if (!parse_lonlat(g, lon, lat))
                {
                    why = "Invalid geo string";
                    ++m->failures;
                    return false;
                }
            }
    }
    doc d;
    d.id = id;
    d.key = in.key;
    // Redis keeps a document's score as a float.
    d.score = static_cast<float>(in.score);
    d.payload = in.payload;
    d.present.assign(nf, 0);
    d.sortv.resize(static_cast<size_t>(m_s.sort_slots));
    struct occ
    {
        float freq{0};
        fmask mask = fmask::none();
        std::vector<uint32_t> offs;
    };
    std::map<std::string, occ> words;
    uint32_t pos = 0;
    double len = 0;
    const socketley::search::stemmer* st = stemmer_for(in.language);
    const bool chinese = (in.language.empty() ? m_s.language : in.language) == "chinese";
    std::vector<token> toks;
    for (size_t f = 0; f < nf && f < in.f.size(); ++f)
    {
        const field_def& fd = m_s.fields[f];
        const field_input& fi = in.f[f];
        if (!fi.present)
            continue;
        d.present[f] = 1;
        switch (fd.type)
        {
            case ftype::text:
            {
                bool any = false;
                for (size_t vi = 0; vi < fi.strs.size(); ++vi)
                {
                    const std::string& txt = fi.strs[vi];
                    if (vi > 0)
                        pos += multi_text_gap;
                    if (!txt.empty())
                        any = true;
                    if (fd.noindex)
                        continue;
                    toks.clear();
                    tokenize(txt, toks);
                    if (chinese)
                        split_han(toks);
                    for (const token& t : toks)
                    {
                        if (m_s.is_stopword(t.term))
                            continue;
                        ++pos;
                        len += fd.weight;
                        occ& w = words[t.term];
                        w.freq += static_cast<float>(fd.weight);
                        w.mask.set(fd.text_bit);
                        w.offs.push_back(pos);
                        if (!fd.nostem && st && t.term.size() >= 4 && !t.number)
                        {
                            const std::string s = st->stem(t.term);
                            if (!s.empty() && s != t.term)
                            {
                                occ& x = words["+" + s];
                                x.freq += 1;   // a stem counts once, whatever the field's weight
                                x.mask.set(fd.text_bit);
                                x.offs.push_back(pos);
                            }
                        }
                        // A PHONETIC field's word also stands under its sound, weighed as the word is.
                        if (!fd.phonetic.empty() && !t.number && t.term.size() >= m_s.min_phonetic)
                            if (const std::string code = metaphone_primary(t.term); !code.empty())
                            {
                                occ& x = words["<" + code];
                                x.freq += static_cast<float>(fd.weight);
                                x.mask.set(fd.text_bit);
                                x.offs.push_back(pos);
                            }
                        if (const auto sy = m_syn.find(t.term); sy != m_syn.end())
                            for (const std::string& g : sy->second)
                            {
                                occ& x = words["~" + g];
                                x.freq += static_cast<float>(fd.weight);
                                x.mask.set(fd.text_bit);
                                x.offs.push_back(pos);
                            }
                    }
                }
                // An empty value INDEXEMPTY keeps counts in the document's length as one word of the field.
                if (!any && fd.indexempty)
                {
                    d.present[f] = 2;
                    len += fd.weight;
                }
                if (fd.sort_slot >= 0 && !fi.strs.empty())
                    d.sortv[fd.sort_slot] = value::string(fd.unf ? fi.strs[0] : fold(fi.strs[0]));
                break;
            }
            case ftype::tag:
            {
                std::set<std::string> seen;
                bool empty_seen = false;
                for (const std::string& raw : fi.strs)
                {
                    std::vector<std::string> parts;
                    split_tags(raw, fd.separator, parts);
                    if (parts.empty() && fd.indexempty)
                        empty_seen = true;
                    for (std::string& t : parts)
                    {
                        if (t.empty())
                        {
                            if (fd.indexempty)
                                empty_seen = true;
                            continue;
                        }
                        seen.insert(fd.casesensitive ? t : fold(t));
                    }
                }
                if (empty_seen)
                {
                    d.present[f] = seen.empty() ? 2 : 1;
                    seen.insert("");
                }
                if (!fd.noindex)
                    for (const std::string& t : seen)
                    {
                        m->tags[f][t].push_back(id);
                        ++m->records;
                    }
                if (fd.sort_slot >= 0 && !fi.strs.empty())
                    d.sortv[fd.sort_slot] = value::string(fd.unf ? fi.strs[0] : fold(fi.strs[0]));
                break;
            }
            case ftype::numeric:
                for (const double v : fi.nums)
                {
                    if (!fd.noindex)
                    {
                        m->nums[f].emplace(v, id);
                        d.nums.emplace_back(static_cast<int>(f), v);
                        ++m->records;
                    }
                }
                if (fd.sort_slot >= 0 && !fi.nums.empty())
                    d.sortv[fd.sort_slot] = value::number(fi.nums[0]);
                break;
            case ftype::geo:
            {
                auto& g = m->geos[f][id];
                for (const std::string& s : fi.strs)
                {
                    double lon = 0, lat = 0;
                    parse_lonlat(s, lon, lat);
                    g.emplace_back(lon, lat);
                    m->records += fd.noindex ? 0 : 1;
                }
                if (fd.sort_slot >= 0 && !fi.strs.empty())
                    d.sortv[fd.sort_slot] = value::string(fi.strs[0]);
                break;
            }
            case ftype::vector:
            {
                std::vector<float> v;
                if (!fi.strs.empty())
                    decode_vector(fi.strs[0], fd.vec, v);
                else
                    for (const double x : fi.nums)
                        v.push_back(static_cast<float>(x));
                if (v.size() >= fd.vec.dim && fd.vec.dim)
                {
                    v.resize(fd.vec.dim);
                    m->vecs[f][id] = std::move(v);
                }
                break;
            }
            case ftype::geoshape:
                if (!fi.strs.empty())
                    m->shapes[f][id] = fi.strs[0];
                break;
        }
    }
    float maxf = 0;
    for (auto& [t, o] : words)
    {
        tlist& l = m->terms[t];
        posting p{id, o.freq, o.mask, static_cast<uint32_t>(l.offs.size()), static_cast<uint32_t>(o.offs.size())};
        if (!m_s.nooffsets)
            l.offs.insert(l.offs.end(), o.offs.begin(), o.offs.end());
        else
            p.noff = 0;
        l.p.push_back(p);
        ++m->records;
        if (t[0] != '+' && t[0] != '~' && t[0] != '<')
            maxf = std::max(maxf, o.freq);
    }
    d.len = static_cast<uint32_t>(len);
    d.maxfreq = maxf;
    m->total_len += d.len;
    ++m->live;
    m->max_id = std::max(m->max_id, id);
    ++m->added;
    m_by_key[in.key] = id;
    m->docs.push_back(std::move(d));
    // An id below the last (a load's documents) is put in its place.
    if (m->docs.size() > 1 && m->docs[m->docs.size() - 2].id > id)
        std::sort(m->docs.begin(), m->docs.end(), [](const doc& a, const doc& b) { return a.id < b.id; });
    return true;
}

// ─── running a query ───────────────────────────────────────────────────────

namespace
{

struct hl
{
    std::vector<uint64_t> ids;
    std::vector<uint32_t> roots;
    bool empty() const { return ids.empty(); }
};

struct offref
{
    const uint32_t* p{nullptr};
    uint32_t n{0};
};

}   // namespace

struct runner
{
    const index& ix;
    const index::impl& m;
    const schema& s;
    const run_options& o;
    partial& out;
    std::string& why;
    std::vector<offref> offs;   // by node
    std::vector<uint64_t> universe;
    bool have_universe{false};

    uint32_t node(rnode n)
    {
        out.nodes.push_back(n);
        offs.emplace_back();
        return static_cast<uint32_t>(out.nodes.size() - 1);
    }
    uint32_t parent(rnode::kind k, double weight, const std::vector<uint32_t>& kids)
    {
        rnode n;
        n.k = k;
        n.weight = weight;
        n.kid0 = static_cast<uint32_t>(out.kids.size());
        n.nkids = static_cast<uint32_t>(kids.size());
        out.kids.insert(out.kids.end(), kids.begin(), kids.end());
        return node(n);
    }
    const std::vector<uint64_t>& all()
    {
        if (!have_universe)
        {
            have_universe = true;
            for (const auto& d : m.docs)
                if (!d.dead)
                    universe.push_back(d.id);
        }
        return universe;
    }
    fmask restrict(fmask mk) const
    {
        if (!o.has_infields)
            return mk;
        return mk.all() ? o.infields : (mk & o.infields);
    }

    hl term(const std::string& t, fmask mk, double weight)
    {
        hl r;
        const auto it = m.terms.find(t);
        if (it == m.terms.end())
            return r;
        mk = restrict(mk);
        const tlist& l = it->second;
        const uint32_t ti = out.term_of(t, l.p.size());
        r.ids.reserve(l.p.size());
        r.roots.reserve(l.p.size());
        out.nodes.reserve(out.nodes.size() + l.p.size());
        offs.reserve(offs.size() + l.p.size());
        size_t at = 0;
        for (const posting& p : l.p)
        {
            if (!mk.all() && (p.mask & mk).empty())
                continue;
            const doc* d = m.find_from(p.doc, at);
            if (!d || d->dead)
                continue;
            rnode n;
            n.k = rnode::kind::term;
            n.freq = p.freq;
            n.weight = weight;
            n.term = ti;
            const uint32_t id = node(n);
            offs[id] = {l.offs.data() + p.off0, p.noff};
            r.ids.push_back(p.doc);
            r.roots.push_back(id);
        }
        return r;
    }

    hl unite(std::vector<hl>& kids, double weight, bool collapse_one)
    {
        std::erase_if(kids, [](const hl& h) { return h.empty(); });
        if (kids.empty())
            return {};
        if (kids.size() == 1 && collapse_one)
            return std::move(kids[0]);
        hl r;
        std::vector<size_t> at(kids.size(), 0);
        std::vector<uint32_t> ks;
        for (;;)
        {
            uint64_t lo = UINT64_MAX;
            for (size_t i = 0; i < kids.size(); ++i)
                if (at[i] < kids[i].ids.size())
                    lo = std::min(lo, kids[i].ids[at[i]]);
            if (lo == UINT64_MAX)
                break;
            ks.clear();
            for (size_t i = 0; i < kids.size(); ++i)
                if (at[i] < kids[i].ids.size() && kids[i].ids[at[i]] == lo)
                    ks.push_back(kids[i].roots[at[i]++]);
            r.ids.push_back(lo);
            r.roots.push_back(parent(rnode::kind::uni, weight, ks));
        }
        return r;
    }

    // The term records under a node, their positions merged.
    void positions(uint32_t nd, std::vector<uint32_t>& ps)
    {
        const rnode& n = out.nodes[nd];
        if (n.k == rnode::kind::term)
        {
            ps.insert(ps.end(), offs[nd].p, offs[nd].p + offs[nd].n);
            return;
        }
        for (uint32_t i = 0; i < n.nkids; ++i)
            positions(out.kids[n.kid0 + i], ps);
    }

    static bool within(std::vector<std::vector<uint32_t>>& lists, int slop, bool inorder)
    {
        for (auto& l : lists)
        {
            std::sort(l.begin(), l.end());
            if (l.empty())
                return false;
        }
        const size_t n = lists.size();
        if (inorder)
        {
            for (const uint32_t start : lists[0])
            {
                uint32_t cur = start;
                bool ok = true;
                for (size_t i = 1; i < n && ok; ++i)
                {
                    const auto it = std::upper_bound(lists[i].begin(), lists[i].end(), cur);
                    if (it == lists[i].end())
                        ok = false;
                    else
                        cur = *it;
                }
                if (!ok)
                    break;
                if (slop < 0 || static_cast<int64_t>(cur) - start - static_cast<int64_t>(n - 1) <= slop)
                    return true;
            }
            return false;
        }
        // The smallest window holding one position of each list.
        std::vector<size_t> at(n, 0);
        for (;;)
        {
            uint32_t lo = UINT32_MAX, hi = 0;
            size_t lo_i = 0;
            for (size_t i = 0; i < n; ++i)
            {
                const uint32_t v = lists[i][at[i]];
                if (v < lo)
                {
                    lo = v;
                    lo_i = i;
                }
                hi = std::max(hi, v);
            }
            if (static_cast<int64_t>(hi) - lo - static_cast<int64_t>(n - 1) <= slop)
                return true;
            if (++at[lo_i] >= lists[lo_i].size())
                return false;
        }
    }

    hl intersect(std::vector<hl>& kids, double weight, int slop, bool inorder)
    {
        for (const hl& k : kids)
            if (k.empty())
                return {};
        if (kids.size() == 1)
            return std::move(kids[0]);
        if (!inorder)
            std::stable_sort(kids.begin(), kids.end(),
                             [](const hl& a, const hl& b) { return a.ids.size() < b.ids.size(); });
        hl r;
        std::vector<size_t> at(kids.size(), 0);
        std::vector<uint32_t> ks(kids.size());
        const hl& first = kids[0];
        for (size_t i0 = 0; i0 < first.ids.size(); ++i0)
        {
            const uint64_t id = first.ids[i0];
            bool all = true;
            ks[0] = first.roots[i0];
            for (size_t k = 1; k < kids.size() && all; ++k)
            {
                const auto& v = kids[k].ids;
                const auto it = std::lower_bound(v.begin() + static_cast<long>(at[k]), v.end(), id);
                at[k] = static_cast<size_t>(it - v.begin());
                if (it == v.end() || *it != id)
                    all = false;
                else
                    ks[k] = kids[k].roots[at[k]];
            }
            if (!all)
                continue;
            if (slop >= 0 || inorder)
            {
                std::vector<std::vector<uint32_t>> lists(kids.size());
                for (size_t k = 0; k < kids.size(); ++k)
                    positions(ks[k], lists[k]);
                if (!within(lists, slop < 0 ? INT32_MAX / 2 : slop, inorder))
                    continue;
            }
            r.ids.push_back(id);
            r.roots.push_back(parent(rnode::kind::inter, weight, ks));
        }
        return r;
    }

    hl virt_all(const hl& minus, rnode::kind k)
    {
        hl r;
        size_t j = 0;
        for (const uint64_t id : all())
        {
            while (j < minus.ids.size() && minus.ids[j] < id)
                ++j;
            if (j < minus.ids.size() && minus.ids[j] == id)
                continue;
            rnode n;
            n.k = k;
            r.ids.push_back(id);
            r.roots.push_back(node(n));
        }
        return r;
    }

    // Terms of the index a pattern picks, in order.
    template <class F>
    hl expand_terms(F&& pick, fmask mk, double weight, size_t limit = 200, fmask from = fmask{})
    {
        std::vector<hl> kids;
        for (const auto& [t, l] : m.terms)
        {
            if (t.empty() || t[0] == '+' || t[0] == '~' || t[0] == '<')
                continue;
            if (!pick(t))
                continue;
            if (!from.all() && std::none_of(l.p.begin(), l.p.end(), [&](const posting& p) { return !(p.mask & from).empty(); }))
                continue;
            hl h = term(t, mk, 1.0);
            if (!h.empty())
                kids.push_back(std::move(h));
            if (kids.size() >= limit)
                break;
        }
        return unite(kids, weight, true);
    }

    // Where a TEXT field has WITHSUFFIXTRIE, Redis reads suffixes, infixes and patterns from that trie alone, which holds
    // those fields' words: the fields it may read, or false with `why` where the query names a field without one.
    bool affix_fields(const qnode& q, fmask& from)
    {
        from = fmask::none();
        for (const field_def& f : s.fields)
            if (f.type == ftype::text && f.suffixtrie)
                from.set(f.text_bit);
        if (from.empty())
        {
            from = fmask{};
            return true;
        }
        if (!q.mask.all())
            for (const field_def& f : s.fields)
                if (f.type == ftype::text && q.mask.has(f.text_bit) && !f.suffixtrie)
                {
                    why = "SEARCH_GENERIC Contains query on fields without WITHSUFFIXTRIE support";
                    return false;
                }
        return true;
    }

    hl tag_term(int f, const std::string& tag, double weight)
    {
        hl r;
        const auto it = m.tags[f].find(tag);
        if (it == m.tags[f].end())
            return r;
        const uint32_t ti = out.term_of("\x01" + s.fields[f].name + "\x01" + tag, it->second.size());
        for (const uint64_t id : it->second)
        {
            if (!m.alive(id))
                continue;
            rnode n;
            n.k = rnode::kind::term;
            n.freq = 1;
            n.weight = weight;
            n.term = ti;
            r.ids.push_back(id);
            r.roots.push_back(node(n));
        }
        return r;
    }

    hl eval(const qnode& q);
    hl knn(const qnode& q);
};

hl runner::eval(const qnode& q)
{
    switch (q.k)
    {
        case qnode::kind::empty: return {};
        case qnode::kind::wildcard:
        {
            hl r;
            const uint32_t ti = out.term_of("*", 1);
            for (const uint64_t id : all())
            {
                rnode n;
                n.k = rnode::kind::wildcard;
                n.freq = 1;
                n.term = ti;
                r.ids.push_back(id);
                r.roots.push_back(node(n));
            }
            return r;
        }
        case qnode::kind::term: return term(q.text, q.mask, q.weight);
        case qnode::kind::uni:
        {
            std::vector<hl> kids;
            for (const qnode& k : q.kids)
                kids.push_back(eval(k));
            return unite(kids, q.weight, true);
        }
        case qnode::kind::inter:
        case qnode::kind::phrase:
        {
            std::vector<hl> kids;
            for (const qnode& k : q.kids)
                kids.push_back(eval(k));
            int slop = q.slop >= 0 ? q.slop : o.slop;
            bool inorder = q.inorder || o.inorder;
            if (q.k == qnode::kind::phrase && q.slop < 0)
            {
                slop = 0;
                inorder = true;
            }
            else if (q.k == qnode::kind::phrase)
                inorder = true;
            // Without offsets there are no positions to hold the words to: a phrase is its words anywhere.
            if (ix.spec().nooffsets)
            {
                slop = -1;
                inorder = false;
            }
            return intersect(kids, q.weight, slop, inorder);
        }
        case qnode::kind::neg: return virt_all(eval(q.kids[0]), rnode::kind::virt);
        case qnode::kind::opt:
        {
            hl in = eval(q.kids[0]);
            hl r;
            size_t j = 0;
            for (const uint64_t id : all())
            {
                while (j < in.ids.size() && in.ids[j] < id)
                    ++j;
                r.ids.push_back(id);
                if (j < in.ids.size() && in.ids[j] == id)
                    r.roots.push_back(in.roots[j]);
                else
                {
                    rnode n;
                    n.k = rnode::kind::virt;
                    r.roots.push_back(node(n));
                }
            }
            return r;
        }
        case qnode::kind::prefix:
        {
            const std::string& p = q.text;
            return expand_terms([&](const std::string& t) { return t.compare(0, p.size(), p) == 0; }, q.mask, q.weight);
        }
        case qnode::kind::suffix:
        {
            const std::string& p = q.text;
            fmask from;
            if (!affix_fields(q, from))
                return hl{};
            return expand_terms([&](const std::string& t) { return t.size() >= p.size() && t.ends_with(p); }, q.mask,
                                q.weight, 200, from);
        }
        case qnode::kind::infix:
        {
            const std::string& p = q.text;
            fmask from;
            if (!affix_fields(q, from))
                return hl{};
            return expand_terms([&](const std::string& t) { return t.find(p) != std::string::npos; }, q.mask, q.weight, 200, from);
        }
        case qnode::kind::pattern:
        {
            const std::string& p = q.text;
            fmask from;
            if (!affix_fields(q, from))
                return hl{};
            return expand_terms([&](const std::string& t) { return socketley::glob_match(p, t); }, q.mask, q.weight, 200, from);
        }
        case qnode::kind::fuzzy:
        {
            const std::string& p = q.text;
            const int d = q.fuzz;
            return expand_terms([&](const std::string& t) { return fuzzy_match(p, t, d); }, q.mask, q.weight);
        }
        case qnode::kind::numeric:
        {
            hl r;
            std::vector<uint64_t> ids;
            const auto& mm = m.nums[q.field];
            for (auto it = mm.lower_bound(q.lo); it != mm.end() && it->first <= q.hi; ++it)
            {
                if (!q.lo_incl && it->first == q.lo)
                    continue;
                if (!q.hi_incl && it->first == q.hi)
                    continue;
                ids.push_back(it->second);
            }
            std::sort(ids.begin(), ids.end());
            ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
            for (const uint64_t id : ids)
            {
                if (!m.alive(id))
                    continue;
                rnode n;
                n.k = rnode::kind::numeric;
                n.weight = q.weight;
                r.ids.push_back(id);
                r.roots.push_back(node(n));
            }
            return r;
        }
        case qnode::kind::tag:
        {
            const field_def& fd = s.fields[q.field];
            std::vector<hl> kids;
            for (const tag_item& t : q.tags)
            {
                const std::string want = fd.casesensitive ? t.text : fold(t.text);
                if (t.k == tag_item::kind::exact)
                {
                    kids.push_back(tag_term(q.field, want, 1.0));
                    continue;
                }
                for (const auto& [tag, ids] : m.tags[q.field])
                {
                    bool ok = false;
                    switch (t.k)
                    {
                        case tag_item::kind::prefix: ok = tag.compare(0, want.size(), want) == 0; break;
                        case tag_item::kind::suffix: ok = tag.size() >= want.size() && tag.ends_with(want); break;
                        case tag_item::kind::infix: ok = tag.find(want) != std::string::npos; break;
                        case tag_item::kind::wildcard: ok = socketley::glob_match(want, tag); break;
                        default: break;
                    }
                    if (ok)
                        kids.push_back(tag_term(q.field, tag, 1.0));
                }
            }
            hl r = unite(kids, 1.0, true);
            if (q.weight != 1.0)
                for (uint32_t& root : r.roots)
                    out.nodes[root].weight = q.weight;
            return r;
        }
        case qnode::kind::geo:
        {
            hl r;
            const double meters = q.radius * (q.unit == "km" ? 1000.0 : q.unit == "mi" ? 1609.34 : q.unit == "ft" ? 0.3048 : 1.0);
            for (const auto& [id, pts] : m.geos[q.field])
            {
                if (!m.alive(id))
                    continue;
                bool in = false;
                for (const auto& [lon, lat] : pts)
                    if (geo_distance(q.lon, q.lat, lon, lat) <= meters)
                        in = true;
                if (!in)
                    continue;
                rnode n;
                n.k = rnode::kind::numeric;
                n.weight = q.weight;
                r.ids.push_back(id);
                r.roots.push_back(node(n));
            }
            return r;
        }
        case qnode::kind::geoshape:
        {
            hl r;
            for (const auto& [id, wkt] : m.shapes[q.field])
            {
                if (!m.alive(id))
                    continue;
                if (!shape_relates(wkt, q.shape, q.shape_op, s.fields[q.field].geo_flat))
                    continue;
                rnode n;
                n.k = rnode::kind::numeric;
                r.ids.push_back(id);
                r.roots.push_back(node(n));
            }
            return r;
        }
        case qnode::kind::vrange:
        {
            hl r;
            const field_def& fd = s.fields[q.field];
            std::vector<float> qv;
            if (q.blob.size() != static_cast<size_t>(fd.vec.dim) * fd.vec.elem_bytes())
            {
                why = "SEARCH_QUERY_BAD Error parsing vector similarity query: query vector blob size (" +
                      std::to_string(q.blob.size()) + ") does not match index's expected size (" +
                      std::to_string(static_cast<size_t>(fd.vec.dim) * fd.vec.elem_bytes()) + ").";
                return r;
            }
            decode_vector(q.blob, fd.vec, qv);
            for (const auto& [id, v] : m.vecs[q.field])
            {
                if (!m.alive(id))
                    continue;
                const double dist = vector_distance(fd.vec, qv, v);
                if (dist > q.vradius)
                    continue;
                rnode n;
                n.k = rnode::kind::metric;
                n.metric = dist;
                n.weight = q.weight;
                r.ids.push_back(id);
                r.roots.push_back(node(n));
            }
            return r;
        }
        case qnode::kind::knn: return knn(q);
        case qnode::kind::missing:
        case qnode::kind::isempty:
        {
            hl r;
            const uint8_t want = q.k == qnode::kind::missing ? 0 : 2;
            for (const auto& d : m.docs)
            {
                if (d.dead || d.present.size() <= static_cast<size_t>(q.field) || d.present[q.field] != want)
                    continue;
                rnode n;
                n.k = rnode::kind::virt;
                r.ids.push_back(d.id);
                r.roots.push_back(node(n));
            }
            return r;
        }
    }
    return {};
}

hl runner::knn(const qnode& q)
{
    hl r;
    const field_def& fd = s.fields[q.field];
    if (q.blob.size() != static_cast<size_t>(fd.vec.dim) * fd.vec.elem_bytes())
    {
        why = "SEARCH_QUERY_BAD Error parsing vector similarity query: query vector blob size (" +
              std::to_string(q.blob.size()) + ") does not match index's expected size (" +
              std::to_string(static_cast<size_t>(fd.vec.dim) * fd.vec.elem_bytes()) + ").";
        return r;
    }
    std::vector<float> qv;
    decode_vector(q.blob, fd.vec, qv);
    hl filt;
    const bool filtered = !q.kids.empty() && q.kids[0].k != qnode::kind::wildcard;
    if (filtered)
        filt = eval(q.kids[0]);
    std::vector<std::pair<double, uint64_t>> best;
    std::unordered_map<uint64_t, uint32_t> root_of;
    if (filtered)
        for (size_t i = 0; i < filt.ids.size(); ++i)
            root_of[filt.ids[i]] = filt.roots[i];
    for (const auto& [id, v] : m.vecs[q.field])
    {
        if (!m.alive(id))
            continue;
        if (filtered && !root_of.count(id))
            continue;
        best.emplace_back(vector_distance(fd.vec, qv, v), id);
    }
    const size_t k = std::min(q.knn_k, best.size());
    std::partial_sort(best.begin(), best.begin() + static_cast<long>(k), best.end());
    best.resize(k);
    std::sort(best.begin(), best.end(), [](const auto& a, const auto& b) { return a.second < b.second; });
    for (const auto& [dist, id] : best)
    {
        rnode n;
        n.k = rnode::kind::metric;
        n.metric = dist;
        uint32_t nd = node(n);
        if (filtered)
        {
            std::vector<uint32_t> ks{root_of[id], nd};
            nd = parent(rnode::kind::inter, 1.0, ks);
        }
        r.ids.push_back(id);
        r.roots.push_back(nd);
    }
    return r;
}

namespace
{

// The record of the metric (the distance) in a tree, if any.
bool find_metric(const partial& p, uint32_t nd, double& d)
{
    const rnode& n = p.nodes[nd];
    if (n.k == rnode::kind::metric)
    {
        d = n.metric;
        return true;
    }
    for (uint32_t i = 0; i < n.nkids; ++i)
        if (find_metric(p, p.kids[n.kid0 + i], d))
            return true;
    return false;
}

}   // namespace

bool index::run(const qnode& q, const run_options& o, partial& out, std::string& why) const
{
    runner r{*this, *m, m_s, o, out, why, {}, {}, false};
    out.num_docs = m->live;
    out.total_len = m->total_len;
    hl h = r.eval(q);
    if (!why.empty())
        return false;
    std::set<std::string> keys(o.inkeys.begin(), o.inkeys.end());
    out.hits.reserve(h.ids.size());
    size_t at = 0;
    std::vector<uint32_t> ts;
    for (size_t i = 0; i < h.ids.size(); ++i)
    {
        const doc* d = m->find_from(h.ids[i], at);
        if (!d || d->dead)
            continue;
        if (!o.inkeys.empty() && !keys.count(d->key))
            continue;
        hit x;
        x.id = d->id;
        x.key = d->key;
        x.docscore = d->score;
        x.len = d->len;
        x.maxfreq = d->maxfreq;
        x.root = h.roots[i];
        x.payload = d->payload;
        x.sortv = d->sortv;
        x.has_dist = find_metric(out, x.root, x.dist);
        // The slop: the distances between the term records that follow each other, summed.
        ts.clear();
        collect_terms(out, x.root, ts);
        uint32_t sl = 0;
        for (size_t k = 1; k < ts.size(); ++k)
        {
            const offref& a = r.offs[ts[k - 1]];
            const offref& b = r.offs[ts[k]];
            uint32_t best = UINT32_MAX;
            for (uint32_t ia = 0; ia < a.n; ++ia)
                for (uint32_t ib = 0; ib < b.n; ++ib)
                {
                    const uint32_t dd = a.p[ia] > b.p[ib] ? a.p[ia] - b.p[ib] : b.p[ib] - a.p[ia];
                    best = std::min(best, dd);
                }
            if (best != UINT32_MAX)
                sl += best;
        }
        x.slop = std::max<uint32_t>(1, sl);
        out.hits.push_back(std::move(x));
    }
    return true;
}

uint64_t index::last_id() const { return m->max_id; }

index_stats index::stats() const
{
    index_stats s;
    s.num_docs = m->live;
    s.max_doc_id = m->added;
    s.total_len = m->total_len;
    s.failures = m->failures;
    for (const auto& [t, l] : m->terms)
    {
        ++s.num_terms;
        s.inverted_bytes += l.p.size() * 12 + 24;
        s.offset_bytes += l.offs.size();
        s.offsets += l.offs.size();
        s.text_bytes += t.size() + 32;
        ++s.blocks;
    }
    for (const auto& tf : m->tags)
        for (const auto& [t, v] : tf)
        {
            s.tag_bytes += t.size() + 32;
            s.inverted_bytes += v.size() * 8;
            ++s.blocks;
        }
    s.num_records = m->records;
    s.doc_bytes = m->docs.size() * 64;
    for (const auto& d : m->docs)
        s.sortable_bytes += d.sortv.size() * 16;
    for (const auto& vf : m->vecs)
        for (const auto& [id, v] : vf)
            s.vector_bytes += v.size() * 4;
    for (const auto& sf : m->shapes)
        for (const auto& [id, w] : sf)
            s.geoshape_bytes += w.size();
    return s;
}

std::vector<std::string> index::tag_values(int field) const
{
    std::vector<std::string> out;
    for (const auto& [t, v] : m->tags[field])
        out.push_back(t);
    return out;
}

void index::each_term(const std::function<void(const std::string&, uint64_t)>& f) const
{
    for (const auto& [t, l] : m->terms)
        if (!t.empty())
            f(t, l.p.size());
}

uint64_t index::term_df(const std::string& t) const
{
    const auto it = m->terms.find(t);
    return it == m->terms.end() ? 0 : it->second.p.size();
}

const std::vector<value>* index::sortables(std::string_view key) const
{
    const auto it = m_by_key.find(std::string(key));
    if (it == m_by_key.end())
        return nullptr;
    const doc* d = m->find(it->second);
    return d ? &d->sortv : nullptr;
}

std::vector<std::string> index::keys() const
{
    std::vector<std::string> out;
    for (const auto& d : m->docs)
        if (!d.dead)
            out.push_back(d.key);
    return out;
}

size_t index::memory() const
{
    const index_stats s = stats();
    return s.inverted_bytes + s.offset_bytes * 4 + s.text_bytes + s.tag_bytes + s.doc_bytes + s.sortable_bytes +
           s.vector_bytes + s.geoshape_bytes;
}

size_t index::heap_bytes() const
{
    // From counts kept as the index changes, so it costs nothing to ask: each document's record and key, each term
    // record with the copy of its word the document keeps, each word's list, each position, and the other fields'
    // entries, with an allocation's and a tree node's bookkeeping.
    constexpr size_t node = 48;
    size_t n = m->docs.capacity() * (sizeof(doc) + 64) + m_by_key.size() * (node + 48) +
               m->records * (sizeof(posting) + sizeof(std::string)) + m->terms.size() * (node + sizeof(tlist) + 48);
    if (!m_s.nooffsets)
        n += static_cast<size_t>(m->total_len) * sizeof(uint32_t);
    for (size_t f = 0; f < m_s.fields.size(); ++f)
    {
        n += m->tags[f].size() * (node + 64) + m->nums[f].size() * (node + 16) + m->geos[f].size() * (node + 48) +
             m->shapes[f].size() * (node + 96);
        n += m->vecs[f].size() * (node + 32 + static_cast<size_t>(m_s.fields[f].vec.dim) * sizeof(float));
    }
    return n;
}

}   // namespace socketley::search::rq
