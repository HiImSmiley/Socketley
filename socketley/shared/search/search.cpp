#include "search.h"
#include "block_cache.h"
#include "stem.h"

#include <algorithm>
#include <array>
#include <numeric>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <span>
#include <deque>
#include <memory>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <unordered_map>

#include "geo.h"
#include "../json/json_escape.h"

namespace socketley::search
{

namespace
{

// ---- the query ----

struct qterm
{
    std::vector<std::string> words;   // a phrase's words; "" for a stop word's place in it
    bool phrase{false};
    bool prefix{false};
    uint32_t pos{0};                  // the query position of its first word
};

struct parsed_query
{
    std::vector<qterm> terms;
    std::vector<qterm> negatives;
};

// The bytes of a query that are read.
constexpr size_t query_bytes = 64 * 1024;

parsed_query parse_query(const text_cutter& cut, std::string_view q, bool prefix_search)
{
    parsed_query out;
    std::vector<piece> pieces;
    // A query is read to query_bytes, at a character's start: the ten words searched and a thousand pieces lie in them.
    if (q.size() > query_bytes)
    {
        size_t end = query_bytes;
        while (end > 0 && (static_cast<unsigned char>(q[end]) & 0xc0) == 0x80)
            --end;
        q = q.substr(0, end);
    }
    cut.cut_into(q, pieces);
    if (pieces.size() > 1000)
        pieces.resize(1000);
    int64_t position = -1;
    std::optional<qterm> phrase;
    bool phrase_negative = false;
    bool negative_next = false;
    bool after_space = true;
    const auto close_phrase = [&]() {
        if (!phrase)
            return;
        while (!phrase->words.empty() && phrase->words.back().empty())
            phrase->words.pop_back();
        bool any = false;
        for (const auto& w : phrase->words)
            any = any || !w.empty();
        if (any)
            (phrase_negative ? out.negatives : out.terms).push_back(std::move(*phrase));
        phrase.reset();
    };
    for (size_t i = 0; i < pieces.size(); ++i)
    {
        const piece& p = pieces[i];
        if (out.terms.size() >= 10)
        {
            phrase.reset();
            break;
        }
        if (p.kind == piece_kind::word || p.kind == piece_kind::stop_word)
        {
            if (p.lemma.empty())
                continue;
            ++position;
            after_space = false;
            if (phrase)
            {
                if (phrase->words.empty())
                    phrase->pos = static_cast<uint32_t>(position);
                phrase->words.push_back(p.kind == piece_kind::stop_word ? std::string() : p.lemma);
                continue;
            }
            if (negative_next)
            {
                negative_next = false;
                if (p.kind == piece_kind::word)
                    out.negatives.push_back(qterm{{p.lemma}, false, false, static_cast<uint32_t>(position)});
                continue;
            }
            const bool last = i + 1 == pieces.size();
            if (!last && p.kind == piece_kind::stop_word)
                continue;
            out.terms.push_back(qterm{{p.lemma}, false, last && prefix_search, static_cast<uint32_t>(position)});
            continue;
        }
        if (p.kind == piece_kind::hard_separator)
        {
            position += 7;
            if (phrase)
            {
                const bool neg = phrase_negative;
                close_phrase();
                phrase.emplace();
                phrase->phrase = true;
                phrase_negative = neg;
            }
        }
        size_t quotes = static_cast<size_t>(std::count(p.lemma.begin(), p.lemma.end(), '"'));
        if (phrase && quotes > 0)
        {
            close_phrase();
            --quotes;
        }
        if (quotes % 2 == 1)
        {
            phrase.emplace();
            phrase->phrase = true;
            phrase_negative = negative_next;
            negative_next = false;
        }
        negative_next = !phrase && p.lemma == "-" && after_space;
        after_space = !p.lemma.empty() && (p.lemma.back() == ' ' || p.lemma.back() == '\t' || p.lemma.back() == '\n' ||
                                           p.lemma.back() == '\r');
    }
    close_phrase();
    return out;
}

// ---- fields ----

struct field_rules
{
    std::vector<bool> searchable;     // by fid
    std::vector<uint32_t> weight;     // by fid: the index of the first searchable pattern naming it
    std::vector<bool> typo_off;       // by fid
    uint32_t max_weight{0};
    bool all_weights_zero{true};
};

field_rules rules_for(const view& v, const search_request& r)
{
    field_rules f;
    const auto& s = *v.settings;
    const size_t n = v.fields->size();
    f.searchable.assign(n, false);
    f.weight.assign(n, 0);
    f.typo_off.assign(n, false);
    bool star = false;
    for (const auto& p : s.searchable)
        star = star || p == "*";
    f.all_weights_zero = star;
    f.max_weight = star ? 0 : static_cast<uint32_t>(s.searchable.size() ? s.searchable.size() - 1 : 0);
    for (uint16_t id = 0; id < n; ++id)
    {
        const std::string& name = v.fields->name(id);
        for (size_t k = 0; k < s.searchable.size(); ++k)
            if (pattern_matches(s.searchable[k], name))
            {
                f.searchable[id] = true;
                f.weight[id] = star ? 0 : static_cast<uint32_t>(k);
                break;
            }
        if (r.search_on_given || !r.search_on.empty())
        {
            bool on = false;
            for (const auto& p : r.search_on)
                on = on || pattern_matches(p, name);
            f.searchable[id] = f.searchable[id] && on;
        }
        for (const auto& p : s.typo_off_attributes)
            if (pattern_matches(p, name))
                f.typo_off[id] = true;
    }
    return f;
}

bool numeric_word(std::string_view w)
{
    return !w.empty() && text::numeric_or_punct(w);
}

// ---- words and their documents ----

// Every segment's documents of a word, through the fields a search reads; the normal set leaves out what typos may
// not reach.
// The documents a ranking table is made for: the set, how many, and the same as one bit a document, so that testing
// each entry of a word against it is a load, not a search of the set's container (a fifth of W5 at 1 M).
struct scope_set
{
    const bitmap* set{nullptr};
    uint64_t n{0};
    std::vector<uint64_t> bits;
    explicit scope_set(const bitmap& b) : set(&b), n(b.size())
    {
        if (b.empty())
            return;
        bits.assign(static_cast<size_t>(b.max() >> 6) + 1, 0);
        b.each([this](uint32_t o) {
            bits[o >> 6] |= uint64_t{1} << (o & 63);
            return true;
        });
    }
    bool contains(uint32_t o) const
    {
        const size_t w = o >> 6;
        return w < bits.size() && ((bits[w] >> (o & 63)) & 1);
    }
};

// A short start's documents grouped by their rank for a term at the query's start, each value ascending: by the
// least weight of a field any word under it (or the start itself) stands in, and by its least place there plus one.
uint32_t bucketed(uint32_t p);
uint32_t prox_cost(uint32_t pl, uint32_t pr);

struct prefix_rank_sets
{
    std::vector<std::pair<uint32_t, bitmap>> weight, place;
};

// A term's documents by each place (bucketed) it stands at in a searchable field, values ascending: a document is in
// every one it has.  What a term away from the query's start ranks its place by.
struct term_place_sets
{
    std::vector<std::pair<uint32_t, bitmap>> at;
};

// A word's documents by where it stands near a field's start: per field and place (fid << 8 | place, place below
// 16), the documents with the word there.  What the exactness rule asks of a query's words, the k-th at place k.
struct start_sets
{
    std::vector<std::pair<uint32_t, bitmap>> at;
    const bitmap* of(uint16_t fid, uint32_t place) const
    {
        const uint32_t key = uint32_t{fid} << 8 | place;
        const auto it = std::lower_bound(at.begin(), at.end(), key, [](const auto& x, uint32_t k) { return x.first < k; });
        return it != at.end() && it->first == key ? &it->second : nullptr;
    }
};

// The documents holding a word and, after it, a word (or a start and the words under it), by the least proximity cost
// of the two (0, 1, 2; a document of cost 3 is in none).
struct pair_sets
{
    bitmap cost[3];
};

class word_docs
{
public:
    word_docs(const view& v, const field_rules& f, bool typo_off_numbers)
        : m_v(v), m_f(f), m_typo_off_numbers(typo_off_numbers)
    {
        m_all_plain = v.fields && v.fields->size() <= f.searchable.size();
        for (size_t fid = 0; fid < f.searchable.size(); ++fid)
        {
            m_all_plain = m_all_plain && f.searchable[fid];
            m_any_typo_off = m_any_typo_off || (fid < f.typo_off.size() && f.typo_off[fid]);
            m_mask += static_cast<char>('0' + (f.searchable[fid] ? 1 : 0) + (fid < f.typo_off.size() && f.typo_off[fid] ? 2 : 0));
        }
    }

    const bitmap& docs(const std::string& w, bool normal_only)
    {
        auto& slot = (normal_only ? m_normal : m_all)[w];
        if (slot.second)
            return *slot.first;
        slot.second = true;
        static const auto none = std::make_shared<const bitmap>();
        slot.first = none;
        if (normal_only && m_typo_off_numbers && numeric_word(w))
            return *slot.first;
        // The view keeps what it made for the same word, typo reach and fields.
        std::string key = w;
        key += '\0';
        key += normal_only ? 'n' : 'a';
        key += m_mask;
        {
            std::lock_guard lock(m_v.docs_kept.mu);
            if (const auto it = m_v.docs_kept.made.find(key); it != m_v.docs_kept.made.end())
            {
                slot.first = it->second;
                return *slot.first;
            }
        }
        std::vector<ordinal> hit;
        // Every field searchable and none out of typos' reach: a word's entries are its documents, in order.
        const bool plain = m_all_plain && !(normal_only && m_any_typo_off);
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const int64_t found = word_at(w)[i];
            if (found < 0)
                continue;
            const size_t at = static_cast<size_t>(found);
            if (plain)
            {
                const bitmap& gone = *m_v.deleted[i];
                // The documents alone: no position is read, and none of the entries copied.
                s.post_doc.each(s.word_post[at], s.word_post[at + 1], [&](uint32_t o) {
                    if (gone.empty() || !gone.contains(o))
                        hit.push_back(o);
                });
                continue;
            }
            const segment::posting pv = s.posting_of(at);
            for (size_t e = 0; e < pv.docs.size(); ++e)
            {
                bool ok = false;
                for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e) && !ok; ++p)
                {
                    const uint16_t fid = pos_fid(*p);
                    ok = fid < m_f.searchable.size() && m_f.searchable[fid] && !(normal_only && m_f.typo_off[fid]);
                }
                if (ok && !m_v.deleted[i]->contains(pv.docs[e]))
                    hit.push_back(pv.docs[e]);
            }
        }
        // The segments of an index that only grows hold ascending ordinals: sorted only where they do not.
        if (m_v.segs.size() > 1 && !std::is_sorted(hit.begin(), hit.end()))
        {
            std::sort(hit.begin(), hit.end());
            hit.erase(std::unique(hit.begin(), hit.end()), hit.end());
        }
        auto made = std::make_shared<const bitmap>(bitmap::from_sorted(hit));
        slot.first = made;
        if (!cache_deferring_now())
        {
            std::lock_guard lock(m_v.docs_kept.mu);
            const size_t bytes = made->memory() + key.size() + 64;
            if (m_v.docs_kept.bytes + bytes > (size_t{64} << 20))
            {
                m_v.docs_kept.made.clear();
                m_v.docs_kept.bytes = 0;
            }
            if (m_v.docs_kept.made.emplace(std::move(key), made).second)
                m_v.docs_kept.bytes += bytes;
        }
        return *slot.first;
    }

    // The documents of every word of a prefix range (not the prefix itself) through the fields a search reads, made
    // once and kept by the view as a word's are: each keystroke of a person typing asks for the start it ends with.
    const bitmap& range_docs(const std::string& prefix)
    {
        auto& slot = m_range[prefix];
        if (slot)
            return *slot;
        std::string key = prefix;
        key += '\0';
        key += 'r';
        key += m_mask;
        {
            std::lock_guard lock(m_v.docs_kept.mu);
            if (const auto it = m_v.docs_kept.made.find(key); it != m_v.docs_kept.made.end())
            {
                slot = it->second;
                return *slot;
            }
        }
        std::vector<ordinal> hit;
        each_range_doc(prefix, [&hit](ordinal o) { hit.push_back(o); });
        std::sort(hit.begin(), hit.end());
        hit.erase(std::unique(hit.begin(), hit.end()), hit.end());
        auto made = std::make_shared<const bitmap>(bitmap::from_sorted(hit));
        slot = made;
        if (!cache_deferring_now())
        {
            std::lock_guard lock(m_v.docs_kept.mu);
            const size_t bytes = made->memory() + key.size() + 64;
            if (m_v.docs_kept.bytes + bytes > (size_t{64} << 20))
            {
                m_v.docs_kept.made.clear();
                m_v.docs_kept.bytes = 0;
            }
            if (m_v.docs_kept.made.emplace(std::move(key), made).second)
                m_v.docs_kept.bytes += bytes;
        }
        return *slot;
    }

    // Per segment, the words that start with `prefix` and are not it: [first, end) in its dictionary.
    std::vector<std::pair<size_t, size_t>> prefix_range(const std::string& prefix) const
    {
        std::vector<std::pair<size_t, size_t>> out(m_v.segs.size());
        const std::string past = prefix + '\xff';   // no UTF-8 byte is 0xff, so every word of the prefix is below it
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            size_t lo = s.first_word_at_or_after(prefix);
            if (lo < s.words.size() && s.words[lo] == prefix)
                ++lo;
            out[i] = {lo, std::max(lo, s.first_word_at_or_after(past))};
        }
        return out;
    }
    // A join of every segment's kept groups: this search's if it made it, else the view's (kept for the searches after,
    // by the search's fields too), else made now and left with both.
    static size_t memory_of(const bitmap& b) { return b.memory(); }
    static size_t memory_of(const prefix_rank_sets& x)
    {
        size_t n = 0;
        for (const auto& [v, b] : x.weight)
            n += b.memory();
        for (const auto& [v, b] : x.place)
            n += b.memory();
        return n;
    }
    static size_t memory_of(const term_place_sets& x)
    {
        size_t n = 0;
        for (const auto& [v, b] : x.at)
            n += b.memory();
        return n;
    }
    static size_t memory_of(const start_sets& x)
    {
        size_t n = 0;
        for (const auto& [v, b] : x.at)
            n += b.memory();
        return n;
    }
    static size_t memory_of(const pair_sets& x) { return x.cost[0].memory() + x.cost[1].memory() + x.cost[2].memory(); }
    template <typename T, typename Make>
    const T& joined(std::unordered_map<std::string, std::shared_ptr<const T>>& mine, const std::string& key, Make make)
    {
        if (const auto it = mine.find(key); it != mine.end())
            return *it->second;
        const std::string kept = key + '\x01' + fields_key();
        auto& memo = m_v.joined_kept;
        std::shared_ptr<const T> got;
        {
            std::lock_guard lock(memo.mu);
            if (const auto it = memo.made.find(kept); it != memo.made.end())
                got = std::static_pointer_cast<const T>(it->second);
        }
        if (!got)
        {
            got = make();
            const size_t bytes = memory_of(*got) + kept.size() + 64;
            std::lock_guard lock(memo.mu);
            // Past 256 MiB the oldest let go, not every one: a clear made every common start's groups again after
            // a run of searches that each kept something new (W5's keystrokes at a typo level, 50-160 ms each).
            if (memo.made.try_emplace(kept, got).second)
            {
                memo.bytes += bytes;
                memo.order.emplace_back(kept, bytes);
                while (memo.bytes > (size_t{256} << 20) && memo.order.size() > 1)
                {
                    memo.made.erase(memo.order.front().first);
                    memo.bytes -= std::min(memo.bytes, memo.order.front().second);
                    memo.order.pop_front();
                }
            }
        }
        return *mine.emplace(key, std::move(got)).first->second;
    }
    // A word's documents by rank (prefix_rank_sets) over every segment, with every word it starts where `range`,
    // made once a search from each segment's, which the segment keeps for the next search of the same fields.
    // Whether a word's rank groups (prefix_ranks) are kept already, by this search or the view: then its groups cost
    // nothing to ask for.
    bool groups_kept(const std::string& w)
    {
        const std::string key = "pr:w" + w;
        if (m_prefix_ranks.contains(key))
            return true;
        const std::string kept = key + '\x01' + fields_key();
        std::lock_guard lock(m_v.joined_kept.mu);
        return m_v.joined_kept.made.contains(kept);
    }
    const prefix_rank_sets& prefix_ranks(const std::string& prefix, bool range)
    {
        return joined<prefix_rank_sets>(m_prefix_ranks, "pr:" + (range ? std::string("r") : std::string("w")) + prefix,
                           [&]() -> std::shared_ptr<const prefix_rank_sets> {
        std::map<uint32_t, bitmap> weight, place;
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            // A segment's groups hold its deleted documents too, whose ordinal a newer segment may hold again (a
            // replaced document keeps its own): this view's deletions taken out before they are joined.
            const auto one = segment_prefix_ranks(i, prefix, range);
            const bitmap& gone = *m_v.deleted[i];
            for (const auto& [w, b] : one->weight)
                weight[w] |= gone.empty() ? b : b - gone;
            for (const auto& [d, b] : one->place)
                place[d] |= gone.empty() ? b : b - gone;
        }
        auto out = std::make_unique<prefix_rank_sets>();
        for (auto& [w, b] : weight)
            out->weight.emplace_back(w, std::move(b));
        for (auto& [d, b] : place)
            out->place.emplace_back(d, std::move(b));
        return std::shared_ptr<const prefix_rank_sets>(std::move(out));
        });
    }
    std::shared_ptr<const prefix_rank_sets> segment_prefix_ranks(size_t i, const std::string& prefix, bool range)
    {
        const segment& s = *m_v.segs[i];
        const std::string key = std::string(range ? "ranks:r:" : "ranks:w:") + prefix + '\0' + fields_key();
        {
            std::lock_guard lock(s.prefixes->mu);
            if (const auto it = s.prefixes->derived.find(key); it != s.prefixes->derived.end())
                return std::static_pointer_cast<const prefix_rank_sets>(it->second);
        }
        // Per document its least weight and least place over the searchable fields, of every word under the start
        // (from its summary where it has one) and of the start itself.
        struct row
        {
            ordinal o;
            uint32_t w, d;
        };
        std::vector<row> rows;
        const auto take = [&](ordinal o, const uint32_t* b, const uint32_t* e) {
            uint32_t w = UINT32_MAX, d = UINT32_MAX;
            for (; b < e; ++b)
                if (searchable(*b))
                {
                    w = std::min(w, m_f.weight[pos_fid(*b)]);
                    d = std::min(d, bucketed(pos_at(*b)) + 1);
                }
            if (w != UINT32_MAX)
                rows.push_back({o, w, d});
        };
        // Rows in document order where they came so (a summary's, the word's own), merged rather than sorted: a
        // letter's summary holds most of the segment's documents.
        bool ordered = true;
        if (range)
        {
            if (const segment::prefix_summary* sum = s.prefix_of(prefix))
                for (size_t k = 0; k < sum->docs.size(); ++k)
                    take(sum->docs[k], sum->least.data() + sum->off[k], sum->least.data() + sum->off[k + 1]);
            else
            {
                ordered = false;
                const auto under = prefix_range(prefix)[i];
                for (size_t at = under.first; at < under.second; ++at)
                {
                    const segment::posting pv = s.posting_of(at);
                    for (size_t e = 0; e < pv.docs.size(); ++e)
                        take(pv.docs[e], pv.pos_begin(e), pv.pos_end(e));
                }
            }
        }
        const size_t first_run = rows.size();
        if (const size_t at = s.first_word_at_or_after(prefix); at < s.words.size() && s.words[at] == prefix)
        {
            const segment::posting pv = s.posting_of(at);
            for (size_t e = 0; e < pv.docs.size(); ++e)
                take(pv.docs[e], pv.pos_begin(e), pv.pos_end(e));
        }
        const auto by_doc = [](const row& a, const row& b) { return a.o < b.o; };
        if (!ordered)
            std::sort(rows.begin(), rows.end(), by_doc);
        else if (first_run > 0 && first_run < rows.size())
            std::inplace_merge(rows.begin(), rows.begin() + static_cast<ptrdiff_t>(first_run), rows.end(), by_doc);
        std::map<uint32_t, std::vector<ordinal>> by_w, by_d;
        for (size_t k = 0; k < rows.size();)
        {
            row r = rows[k++];
            while (k < rows.size() && rows[k].o == r.o)
            {
                r.w = std::min(r.w, rows[k].w);
                r.d = std::min(r.d, rows[k].d);
                ++k;
            }
            by_w[r.w].push_back(r.o);
            by_d[r.d].push_back(r.o);
        }
        auto made = std::make_shared<prefix_rank_sets>();
        size_t bytes = key.size() + 64;
        for (const auto& [w, docs] : by_w)
        {
            made->weight.emplace_back(w, bitmap::from_sorted(docs));
            bytes += made->weight.back().second.memory();
        }
        for (const auto& [d, docs] : by_d)
        {
            made->place.emplace_back(d, bitmap::from_sorted(docs));
            bytes += made->place.back().second.memory();
        }
        return keep_derived(s, key, std::move(made), bytes);
    }
    // The words of a term in segment i: the word itself where it is there, and the words under it where `range`.
    template <typename F>
    void each_term_word(size_t i, const std::string& w, bool range, F&& fn) const
    {
        const segment& s = *m_v.segs[i];
        if (const size_t at = s.first_word_at_or_after(w); at < s.words.size() && s.words[at] == w)
            fn(at);
        if (range)
        {
            const auto under = prefix_range(w)[i];
            for (size_t at = under.first; at < under.second; ++at)
                fn(at);
        }
    }
    // Kept with the segment; past 1 GiB over every segment, this one's oldest kept are let go.  (Kept no more past a
    // bound, a segment merged whole from ten filled it at once and every search after made its groups again: 4x the
    // CPU.  A bound for each segment alone let ten segments hold ten times it.)
    template <typename T>
    std::shared_ptr<const T> keep_derived(const segment& s, const std::string& key, std::shared_ptr<T> made, size_t bytes)
    {
        auto& c = *s.prefixes;
        auto& all = segment::prefix_cache::all_derived;
        std::lock_guard lock(c.mu);
        auto [it, fresh] = c.derived.try_emplace(key, made);
        if (!fresh)
            return std::static_pointer_cast<const T>(it->second);
        c.derived_order.emplace_back(key, bytes);
        c.derived_bytes += bytes;
        c.bytes += bytes;
        all.fetch_add(bytes, std::memory_order_relaxed);
        while (all.load(std::memory_order_relaxed) > (size_t{1} << 30) && c.derived_order.size() > 1)
        {
            const auto& [old, n] = c.derived_order.front();
            c.derived.erase(old);
            c.derived_bytes -= n;
            c.bytes -= std::min(c.bytes, n);
            all.fetch_sub(n, std::memory_order_relaxed);
            c.derived_order.pop_front();
        }
        return made;
    }
    template <typename T>
    std::shared_ptr<const T> kept_derived(const segment& s, const std::string& key)
    {
        std::lock_guard lock(s.prefixes->mu);
        const auto it = s.prefixes->derived.find(key);
        return it == s.prefixes->derived.end() ? nullptr : std::static_pointer_cast<const T>(it->second);
    }
    const std::string& fields_key()
    {
        if (m_fields_key.empty())
            for (size_t f = 0; f < m_f.searchable.size(); ++f)
                m_fields_key += m_f.searchable[f] ? std::to_string(m_f.weight[f]) + "," : "-,";
        return m_fields_key;
    }
    // A term's place sets over every segment, this view's deletions out.
    const term_place_sets& term_places(const std::string& w, bool range)
    {
        return joined<term_place_sets>(m_term_places, "tp:" + (range ? std::string("r") : std::string("w")) + w,
                           [&]() -> std::shared_ptr<const term_place_sets> {
        std::map<uint32_t, bitmap> at;
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const std::string key = std::string(range ? "places:r:" : "places:w:") + w + '\0' + fields_key();
            auto one = kept_derived<term_place_sets>(s, key);
            if (!one)
            {
                auto made_one = std::make_shared<term_place_sets>();
                size_t bytes = key.size() + 64;
                if (range && !s.ordinals.empty())
                {
                    // Every word under a start: a bit per document and place, not each place's documents pushed word
                    // by word and sorted -- for a letter, millions of them, a third of its first ask.
                    const ordinal lo = s.ordinals.front();
                    const size_t words64 = (static_cast<size_t>(s.ordinals.back() - lo) + 64) / 64;
                    std::map<uint32_t, std::vector<uint64_t>> bits;
                    each_term_word(i, w, range, [&](size_t word) {
                        const segment::posting pv = s.posting_of(word);
                        for (size_t e = 0; e < pv.docs.size(); ++e)
                        {
                            const size_t d = pv.docs[e] - lo;
                            for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e); ++p)
                                if (searchable(*p))
                                {
                                    auto& v = bits[bucketed(pos_at(*p))];
                                    if (v.empty())
                                        v.assign(words64, 0);
                                    v[d >> 6] |= uint64_t{1} << (d & 63);
                                }
                        }
                    });
                    std::vector<ordinal> docs;
                    for (const auto& [b, v] : bits)
                    {
                        docs.clear();
                        for (size_t k = 0; k < v.size(); ++k)
                            for (uint64_t x = v[k]; x; x &= x - 1)
                                docs.push_back(static_cast<ordinal>(lo + k * 64 + static_cast<size_t>(__builtin_ctzll(x))));
                        made_one->at.emplace_back(b, bitmap::from_sorted(docs));
                        bytes += made_one->at.back().second.memory();
                    }
                }
                else
                {
                    std::map<uint32_t, std::vector<ordinal>> by;
                    each_term_word(i, w, range, [&](size_t word) {
                        const segment::posting pv = s.posting_of(word);
                        for (size_t e = 0; e < pv.docs.size(); ++e)
                            for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e); ++p)
                                if (searchable(*p))
                                {
                                    auto& v = by[bucketed(pos_at(*p))];
                                    if (v.empty() || v.back() != pv.docs[e])
                                        v.push_back(pv.docs[e]);
                                }
                    });
                    for (auto& [b, docs] : by)
                    {
                        std::sort(docs.begin(), docs.end());
                        made_one->at.emplace_back(b, bitmap::from_sorted(docs));
                        bytes += made_one->at.back().second.memory();
                    }
                }
                one = keep_derived(s, key, std::move(made_one), bytes);
            }
            const bitmap& gone = *m_v.deleted[i];
            for (const auto& [b, docs] : one->at)
                at[b] |= gone.empty() ? docs : docs - gone;
        }
        auto out = std::make_unique<term_place_sets>();
        for (auto& [b, docs] : at)
            out->at.emplace_back(b, std::move(docs));
        return std::shared_ptr<const term_place_sets>(std::move(out));
        });
    }
    // A word's start sets over every segment, this view's deletions out.
    const start_sets& word_starts(const std::string& w)
    {
        return joined<start_sets>(m_starts, "st:" + w,
                           [&]() -> std::shared_ptr<const start_sets> {
        std::map<uint32_t, bitmap> at;
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const std::string key = "starts:" + w + '\0' + fields_key();
            auto one = kept_derived<start_sets>(s, key);
            if (!one)
            {
                std::map<uint32_t, std::vector<ordinal>> by;
                if (const size_t at0 = s.first_word_at_or_after(w); at0 < s.words.size() && s.words[at0] == w)
                {
                    const segment::posting pv = s.posting_of(at0);
                    for (size_t e = 0; e < pv.docs.size(); ++e)
                        for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e); ++p)
                            if (pos_at(*p) < 16 && searchable(*p))
                            {
                                auto& v = by[uint32_t{pos_fid(*p)} << 8 | pos_at(*p)];
                                if (v.empty() || v.back() != pv.docs[e])
                                    v.push_back(pv.docs[e]);
                            }
                }
                auto made_one = std::make_shared<start_sets>();
                size_t bytes = key.size() + 64;
                for (auto& [k, docs] : by)
                {
                    made_one->at.emplace_back(k, bitmap::from_sorted(docs));
                    bytes += made_one->at.back().second.memory();
                }
                one = keep_derived(s, key, std::move(made_one), bytes);
            }
            const bitmap& gone = *m_v.deleted[i];
            for (const auto& [k, docs] : one->at)
                at[k] |= gone.empty() ? docs : docs - gone;
        }
        auto out = std::make_unique<start_sets>();
        for (auto& [k, docs] : at)
            out->at.emplace_back(k, std::move(docs));
        return std::shared_ptr<const start_sets>(std::move(out));
        });
    }
    // The documents by the length of each field, for lengths up to 16 words: (fid << 8 | words) -> documents.  What the
    // exactness rule asks of a field that starts with a query's words, whether it is them alone.
    const start_sets& field_lengths()
    {
        return joined<start_sets>(m_lengths, "fl:",
                           [&]() -> std::shared_ptr<const start_sets> {
        std::map<uint32_t, bitmap> at;
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const std::string key = "lengths:";
            auto one = kept_derived<start_sets>(s, key);
            if (!one)
            {
                std::map<uint32_t, std::vector<ordinal>> by;
                for (size_t l = 0; l < s.ordinals.size(); ++l)
                    for (const uint32_t x : s.fields_of(l))
                        if ((x & 0xffff) <= 16)
                            by[(x >> 16) << 8 | (x & 0xffff)].push_back(s.ordinals[l]);
                auto made_one = std::make_shared<start_sets>();
                size_t bytes = key.size() + 64;
                for (auto& [k, docs] : by)
                {
                    std::sort(docs.begin(), docs.end());
                    made_one->at.emplace_back(k, bitmap::from_sorted(docs));
                    bytes += made_one->at.back().second.memory();
                }
                one = keep_derived(s, key, std::move(made_one), bytes);
            }
            const bitmap& gone = *m_v.deleted[i];
            for (const auto& [k, docs] : one->at)
                at[k] |= gone.empty() ? docs : docs - gone;
        }
        auto out = std::make_unique<start_sets>();
        for (auto& [k, docs] : at)
            out->at.emplace_back(k, std::move(docs));
        return std::shared_ptr<const start_sets>(std::move(out));
        });
    }
    // The documents with a searchable field that is `w` alone (the word at its place 0, the field one word long):
    // what the exactness rule calls an exact match of a one-word query.  Over every segment, this view's deletions out.
    const bitmap& alone_in_field(const std::string& w)
    {
        return joined<bitmap>(m_alone, "al:" + w,
                           [&]() -> std::shared_ptr<const bitmap> {
        auto out = std::make_unique<bitmap>();
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const std::string key = "alone:" + w + '\0' + fields_key();
            auto one = kept_derived<bitmap>(s, key);
            if (!one)
            {
                std::vector<ordinal> docs;
                if (const size_t at = s.first_word_at_or_after(w); at < s.words.size() && s.words[at] == w)
                {
                    const segment::posting pv = s.posting_of(at);
                    for (size_t e = 0; e < pv.docs.size(); ++e)
                        for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e); ++p)
                        {
                            if (pos_at(*p) != 0 || !searchable(*p))
                                continue;
                            const int64_t l = s.local(pv.docs[e]);
                            bool alone = false;
                            if (l >= 0)
                                for (const uint32_t x : s.fields_of(static_cast<size_t>(l)))
                                    alone = alone || ((x >> 16) == pos_fid(*p) && (x & 0xffff) == 1);
                            if (alone)
                            {
                                docs.push_back(pv.docs[e]);
                                break;
                            }
                        }
                }
                auto made_one = std::make_shared<bitmap>(bitmap::from_sorted(docs));
                one = keep_derived(s, key, made_one, key.size() + 64 + made_one->memory());
            }
            const bitmap& gone = *m_v.deleted[i];
            *out |= gone.empty() ? *one : *one - gone;
        }
        return std::shared_ptr<const bitmap>(std::move(out));
        });
    }
    // A word followed by a term: the documents by the least proximity cost of the two, over every segment.
    const pair_sets& pair_costs(const std::string& left, const std::string& right, bool range)
    {
        return joined<pair_sets>(m_pairs_kept, "pc:" + left + '\0' + (range ? "r" : "w") + right,
                           [&]() -> std::shared_ptr<const pair_sets> {
        auto out = std::make_unique<pair_sets>();
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const std::string key = std::string(range ? "pairs:r:" : "pairs:w:") + left + '\0' + right + '\0' + fields_key();
            auto one = kept_derived<pair_sets>(s, key);
            if (!one)
            {
                auto made_one = std::make_shared<pair_sets>();
                const size_t at = s.first_word_at_or_after(left);
                if (at < s.words.size() && s.words[at] == left && !s.ordinals.empty())
                {
                    // The left word's searchable places per document, found by ordinal through a flat index.
                    const segment::posting lw = s.posting_of(at);
                    const ordinal lo = s.ordinals.front();
                    std::vector<uint32_t> entry_of(static_cast<size_t>(s.ordinals.back() - lo) + 1, UINT32_MAX);
                    for (size_t e = 0; e < lw.docs.size(); ++e)
                        if (lw.docs[e] >= lo && lw.docs[e] - lo < entry_of.size())
                            entry_of[lw.docs[e] - lo] = static_cast<uint32_t>(e);
                    std::vector<uint8_t> best(lw.docs.size(), 3);
                    // Both sorted: of the right places only the nearest after and before each left one.
                    const auto near = [&](size_t le, const uint32_t* r0, const uint32_t* r1) {
                        uint8_t& b = best[le];
                        for (const uint32_t* l = lw.pos_begin(le); l != lw.pos_end(le) && b; ++l)
                        {
                            if (!searchable(*l))
                                continue;
                            const uint32_t* after = std::upper_bound(r0, r1, *l);
                            for (const uint32_t* r = after; r != r1; ++r)
                                if (searchable(*r))
                                {
                                    b = static_cast<uint8_t>(std::min<uint32_t>(b, prox_cost(*l, *r)));
                                    break;
                                }
                            for (const uint32_t* r = after; r != r0;)
                                if (--r, *r != *l && searchable(*r))
                                {
                                    b = static_cast<uint8_t>(std::min<uint32_t>(b, prox_cost(*l, *r)));
                                    break;
                                }
                        }
                    };
                    std::vector<uint32_t> rp;   // a right word's places in one document, read in place
                    // One right word: far fewer left documents than it has entries ("define" against "and", under
                    // "a") are each looked up in them, ascending, as each_entry_in() does; otherwise its entries walked.
                    const auto right_word = [&](size_t word) {
                        const size_t from = s.word_post[word], n = s.word_post[word + 1] - from;
                        if (n > 256 && lw.docs.size() * 32 < n)
                        {
                            const size_t end = from + n;
                            size_t cur = from;
                            for (size_t le = 0; le < lw.docs.size() && cur < end; ++le)
                            {
                                if (!best[le])
                                    continue;
                                const ordinal o = lw.docs[le];
                                cur = s.post_doc.lower_bound(cur, end, o);
                                if (cur >= end || s.post_doc.at(cur) != o)
                                    continue;
                                const uint32_t a = s.post_pos.at(cur), z = s.post_pos.at(cur + 1);
                                rp.clear();
                                if (a < z)
                                    s.positions.each(a, z, [&rp](uint32_t p) { rp.push_back(p); });
                                near(le, rp.data(), rp.data() + rp.size());
                            }
                            return;
                        }
                        const segment::posting rw = s.posting_of(word);
                        for (size_t e = 0; e < rw.docs.size(); ++e)
                        {
                            const ordinal o = rw.docs[e];
                            if (o < lo || o - lo >= entry_of.size() || entry_of[o - lo] == UINT32_MAX)
                                continue;
                            const uint32_t le = entry_of[o - lo];
                            if (best[le])
                                near(le, rw.pos_begin(e), rw.pos_end(e));
                        }
                    };
                    // Words [wlo, whi) under the start: their entries stand together in the postings, so they are read
                    // as one run, page by page in place, the places only of entries a left document holds -- not each
                    // word's posting opened on its own (W5's cold pass: pair_costs 26 %, half of it posting_of and
                    // the pages it asks for, tens of thousands of words under a letter).
                    const auto right_run = [&](size_t wlo, size_t whi) {
                        if (wlo >= whi)
                            return;
                        const size_t from = s.word_post[wlo], to = s.word_post[whi];
                        if (from >= to)
                            return;
                        size_t k = from;
                        s.post_doc.each(from, to, [&](uint32_t o) {
                            const size_t e = k++;
                            if (o < lo || o - lo >= entry_of.size())
                                return;
                            const uint32_t le = entry_of[o - lo];
                            if (le == UINT32_MAX || !best[le])
                                return;
                            // Only a hit's bounds read, not the run's copied: a letter's run is millions of entries.
                            const uint32_t a = s.post_pos.at(e), z = s.post_pos.at(e + 1);
                            rp.clear();
                            if (a < z)
                                s.positions.each(a, z, [&rp](uint32_t p) { rp.push_back(p); });
                            near(le, rp.data(), rp.data() + rp.size());
                        });
                    };
                    if (const size_t at = s.first_word_at_or_after(right); at < s.words.size() && s.words[at] == right)
                        right_word(at);
                    if (range)
                    {
                        const auto under = prefix_range(right)[i];
                        size_t run_from = under.first;
                        for (size_t w = under.first; w < under.second; ++w)
                        {
                            const size_t n = s.word_post[w + 1] - s.word_post[w];
                            if (n > 256 && lw.docs.size() * 32 < n)
                            {
                                right_run(run_from, w);
                                right_word(w);
                                run_from = w + 1;
                            }
                        }
                        right_run(run_from, under.second);
                    }
                    std::vector<ordinal> by[3];
                    for (size_t e = 0; e < lw.docs.size(); ++e)
                        if (best[e] < 3)
                            by[best[e]].push_back(lw.docs[e]);
                    for (int c = 0; c < 3; ++c)
                        made_one->cost[c] = bitmap::from_sorted(by[c]);
                }
                size_t bytes = key.size() + 64;
                for (int c = 0; c < 3; ++c)
                    bytes += made_one->cost[c].memory();
                one = keep_derived(s, key, std::move(made_one), bytes);
            }
            const bitmap& gone = *m_v.deleted[i];
            for (int c = 0; c < 3; ++c)
                out->cost[c] |= gone.empty() ? one->cost[c] : one->cost[c] - gone;
        }
        // A document of a lower cost in one segment and a higher in another is one document twice: the lower kept.
        out->cost[1] -= out->cost[0];
        out->cost[2] -= out->cost[0] | out->cost[1];
        return std::shared_ptr<const pair_sets>(std::move(out));
        });
    }
    // How many distinct words start with `prefix` and are not it, counted no further than `enough`.
    size_t range_count(const std::string& prefix, size_t enough) const
    {
        const auto ranges = prefix_range(prefix);
        size_t most = 0, sum = 0;
        for (const auto& [lo, hi] : ranges)
        {
            most = std::max(most, hi - lo);
            sum += hi - lo;
        }
        if (ranges.size() <= 1 || most >= enough || sum < enough)
            return ranges.size() <= 1 ? sum : (most >= enough ? most : sum);
        std::set<std::string_view> seen;
        for (size_t i = 0; i < ranges.size() && seen.size() < enough; ++i)
            for (size_t k = ranges[i].first; k < ranges[i].second && seen.size() < enough; ++k)
                seen.insert(m_v.segs[i]->words[k]);
        return seen.size();
    }
    // Per live document under a prefix range, the least position in each field any of its words stands at, as
    // fn(ordinal, first, past the last): from the segment's prefix summary where it has one, else every entry of
    // every word (a document then comes once per word, all its positions given).
    template <typename F>
    void each_range_least(const std::string& prefix, F&& fn)
    {
        std::vector<std::pair<size_t, size_t>> ranges;
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const bitmap& gone = *m_v.deleted[i];
            if (const segment::prefix_summary* found = s.prefix_of(prefix))
            {
                const segment::prefix_summary& sum = *found;
                for (size_t k = 0; k < sum.docs.size(); ++k)
                    if (gone.empty() || !gone.contains(sum.docs[k]))
                        fn(sum.docs[k], sum.least.data() + sum.off[k], sum.least.data() + sum.off[k + 1]);
                continue;
            }
            if (ranges.empty())
                ranges = prefix_range(prefix);
            for (size_t at = ranges[i].first; at < ranges[i].second; ++at)
            {
                const segment::posting pv = s.posting_of(at);
                for (size_t e = 0; e < pv.docs.size(); ++e)
                    if (gone.empty() || !gone.contains(pv.docs[e]))
                        fn(pv.docs[e], pv.pos_begin(e), pv.pos_end(e));
            }
        }
    }
    bool searchable(uint32_t pos) const
    {
        const uint16_t fid = pos_fid(pos);
        return fid < m_f.searchable.size() && m_f.searchable[fid];
    }
    // The documents of every word of a prefix range (not the prefix itself), as fn(ordinal), at typo cost 0; a
    // document may come more than once.
    template <typename F>
    void each_range_doc(const std::string& prefix, F&& fn)
    {
        each_range_least(prefix, [&](ordinal o, const uint32_t* b, const uint32_t* e) {
            bool ok = m_all_plain;
            for (; !ok && b < e; ++b)
                ok = searchable(*b);
            if (ok)
                fn(o);
        });
    }
    // The least position in each field of each live document under a prefix range, through the fields a search
    // reads, as fn(ordinal, position): what a term at the query's start ranks by.
    template <typename F>
    void each_range_least_position(const std::string& prefix, F&& fn)
    {
        each_range_least(prefix, [&](ordinal o, const uint32_t* b, const uint32_t* e) {
            for (; b < e; ++b)
                if (searchable(*b))
                    fn(o, *b);
        });
    }
    // Every position of every word of a prefix range in each live document, as fn(ordinal, position).
    template <typename F>
    void each_range_position(const std::string& prefix, F&& fn)
    {
        const auto ranges = prefix_range(prefix);
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const bitmap& gone = *m_v.deleted[i];
            for (size_t at = ranges[i].first; at < ranges[i].second; ++at)
            {
                const segment::posting pv = s.posting_of(at);
                for (size_t e = 0; e < pv.docs.size(); ++e)
                {
                    const ordinal o = pv.docs[e];
                    if (!gone.empty() && gone.contains(o))
                        continue;
                    for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e); ++p)
                    {
                        const uint16_t fid = pos_fid(*p);
                        if (fid < m_f.searchable.size() && m_f.searchable[fid])
                            fn(o, *p);
                    }
                }
            }
        }
    }

    // The same, of the entries whose document `only` holds alone: an entry of another is passed over before any of
    // its positions is read, and a word's positions are read entry by entry, not whole.
    template <typename F>
    void each_range_position_in(const std::string& prefix, const scope_set& only, F&& fn)
    {
        const auto ranges = prefix_range(prefix);
        for (size_t i = 0; i < m_v.segs.size(); ++i)
            for (size_t at = ranges[i].first; at < ranges[i].second; ++at)
                each_entry_in(i, at, only, fn);
    }
    template <typename F>
    void each_position_in(const std::string& w, const scope_set& only, F&& fn)
    {
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const size_t at = s.first_word_at_or_after(w);
            if (at < s.words.size() && s.words[at] == w)
                each_entry_in(i, at, only, fn);
        }
    }
    template <typename F>
    void each_entry_in(size_t i, size_t at, const scope_set& only, F&& fn)
    {
        const segment& s = *m_v.segs[i];
        const bitmap& gone = *m_v.deleted[i];
        const size_t from = s.word_post[at], n = s.word_post[at + 1] - from;
        const auto take = [&](ordinal o, uint32_t a, uint32_t b) {
            for (const uint32_t p : s.positions.range(a, b))
            {
                const uint16_t fid = pos_fid(p);
                if (fid < m_f.searchable.size() && m_f.searchable[fid])
                    fn(o, p);
            }
        };
        // Far fewer documents asked about than the word has (a common word, a page's words bucket): each looked up
        // in its entries, which are ascending, rather than every entry tested against them.
        if (n > 256 && only.n * 32 < n)
        {
            const size_t end = from + n;
            const uint32_t first = s.post_doc.at(from), last = s.post_doc.at(end - 1);
            size_t cur = from;
            only.set->each([&](uint32_t o) {
                if (o < first)
                    return true;
                if (o > last)
                    return false;
                cur = s.post_doc.lower_bound(cur, end, o);
                if (cur >= end)
                    return false;
                if (s.post_doc.at(cur) != o || (!gone.empty() && gone.contains(o)))
                    return true;
                const uint32_t a = s.post_pos.at(cur), b = s.post_pos.at(cur + 1);
                if (a < b)
                    take(o, a, b);
                return true;
            });
            return;
        }
        u32_view bounds;
        bool bad = false;
        size_t e = 0;
        // The word's documents read in place, page by page, not copied.
        s.post_doc.each(from, from + n, [&](uint32_t o) {
            const size_t k = e++;
            if (bad || !only.contains(o) || (!gone.empty() && gone.contains(o)))
                return;
            if (bounds.empty())
            {
                bounds = s.post_pos.range(from, from + n + 1);
                if (bounds.size() != n + 1)
                {
                    bad = true;
                    return;
                }
            }
            take(o, bounds[k], bounds[k + 1]);
        });
    }

    // The live documents where `b` stands `back` places after `a` in one field the search reads: both words' entries
    // walked together per segment, in document order, a shared document's places met by two cursors -- not every
    // place of each word made into a sorted list for one search (a split of "thea" into "the a", two of the
    // commonest words, millions of places, made again at every keystroke after "the": W5's slowest).
    bitmap adjacent_docs(const std::string& a, const std::string& b, uint32_t back)
    {
        const auto& at_a = word_at(a);
        const auto& at_b = word_at(b);
        std::vector<ordinal> keep;
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            if (at_a[i] < 0 || at_b[i] < 0)
                continue;
            const segment& s = *m_v.segs[i];
            const bitmap& gone = *m_v.deleted[i];
            const segment::posting pa = s.posting_of(static_cast<size_t>(at_a[i]));
            const segment::posting pb = s.posting_of(static_cast<size_t>(at_b[i]));
            size_t x = 0, y = 0;
            while (x < pa.docs.size() && y < pb.docs.size())
            {
                const ordinal oa = pa.docs[x], ob = pb.docs[y];
                if (oa < ob)
                {
                    ++x;
                    continue;
                }
                if (ob < oa)
                {
                    ++y;
                    continue;
                }
                if (gone.empty() || !gone.contains(oa))
                {
                    // Both ascend by field, then place: a place of `b` less `back` met with one of `a`.
                    const uint32_t *p = pa.pos_begin(x), *pe = pa.pos_end(x);
                    const uint32_t *q = pb.pos_begin(y), *qe = pb.pos_end(y);
                    bool hit = false;
                    while (p != pe && q != qe && !hit)
                    {
                        if (!searchable(*p))
                            ++p;
                        else if (!searchable(*q) || pos_at(*q) < back)
                            ++q;
                        else if (*p < *q - back)
                            ++p;
                        else if (*q - back < *p)
                            ++q;
                        else
                            hit = true;
                    }
                    if (hit)
                        keep.push_back(oa);
                }
                ++x;
                ++y;
            }
        }
        std::sort(keep.begin(), keep.end());
        keep.erase(std::unique(keep.begin(), keep.end()), keep.end());
        return bitmap::from_sorted(keep);
    }

    // Every (document, place) of `w` through the fields a search reads, sorted; made once a search.
    const std::vector<std::pair<ordinal, uint32_t>>& pairs(const std::string& w)
    {
        auto [it, made] = m_pairs.try_emplace(w);
        if (made)
        {
            auto& v = it->second;
            each_position(w, [&v](ordinal o, uint32_t pos) { v.emplace_back(o, pos); });
            // Segments of an index that only grows hold ascending ordinals, so the walk is in order already.
            if (m_v.segs.size() > 1 && !std::is_sorted(v.begin(), v.end()))
                std::sort(v.begin(), v.end());
        }
        return it->second;
    }

    // The documents of `w` as docs() finds them, as fn(ordinal), unordered across segments and not kept.
    template <typename F>
    void each_doc(const std::string& w, bool normal_only, F&& fn)
    {
        if (const auto it = (normal_only ? m_normal : m_all).find(w); it != (normal_only ? m_normal : m_all).end() &&
                                                                       it->second.second)
        {
            it->second.first->each([&fn](uint32_t o) {
                fn(o);
                return true;
            });
            return;
        }
        if (normal_only && m_typo_off_numbers && numeric_word(w))
            return;
        const bool plain = m_all_plain && !(normal_only && m_any_typo_off);
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const int64_t found = word_at(w)[i];
            if (found < 0)
                continue;
            const size_t at = static_cast<size_t>(found);
            const bitmap& gone = *m_v.deleted[i];
            if (plain)
            {
                for (const ordinal o : s.post_doc.range(s.word_post[at], s.word_post[at + 1]))
                    if (gone.empty() || !gone.contains(o))
                        fn(o);
                continue;
            }
            const segment::posting pv = s.posting_of(at);
            for (size_t e = 0; e < pv.docs.size(); ++e)
            {
                bool ok = false;
                for (const uint32_t* p = pv.pos_begin(e); !ok && p != pv.pos_end(e); ++p)
                {
                    const uint16_t fid = pos_fid(*p);
                    ok = fid < m_f.searchable.size() && m_f.searchable[fid] && !(normal_only && m_f.typo_off[fid]);
                }
                if (ok && (gone.empty() || !gone.contains(pv.docs[e])))
                    fn(pv.docs[e]);
            }
        }
    }

    // How many entries `w` has across the segments.
    size_t entries_of(const std::string& w)
    {
        size_t n = 0;
        const auto& at = word_at(w);
        for (size_t i = 0; i < m_v.segs.size(); ++i)
            if (at[i] >= 0)
                n += m_v.segs[i]->word_post[static_cast<size_t>(at[i]) + 1] - m_v.segs[i]->word_post[static_cast<size_t>(at[i])];
        return n;
    }

    // A word's place in each segment's dictionary, -1 where it is not, looked up once a search.
    const std::vector<int64_t>& word_at(const std::string& w)
    {
        auto [it, made] = m_word_at.try_emplace(w);
        if (made)
        {
            it->second.resize(m_v.segs.size(), -1);
            for (size_t i = 0; i < m_v.segs.size(); ++i)
            {
                const segment& seg = *m_v.segs[i];
                const size_t at = seg.first_word_at_or_after(w);
                if (at < seg.words.size() && seg.words[at] == w)
                    it->second[i] = static_cast<int64_t>(at);
            }
        }
        return it->second;
    }

    // A word's positions in a document, through the fields a search reads.  The document's segment is the newest whose
    // span holds it, has the word with it among its entries and has not deleted it: the word's entries are searched
    // for it there, without the segment's ordinals searched first, and its bounds read from the page lent.
    void positions(const std::string& w, ordinal o, std::vector<uint32_t>& out)
    {
        const auto& at_of = word_at(w);
        for (size_t s = m_v.segs.size(); s-- > 0;)
        {
            const segment& seg = *m_v.segs[s];
            const auto& ords = seg.ordinals;
            if (ords.empty() || o < ords.front() || o > ords.back() || at_of[s] < 0)
                continue;
            const size_t at = static_cast<size_t>(at_of[s]);
            const size_t end = seg.word_post[at + 1];
            const size_t entry = seg.post_doc.lower_bound(seg.word_post[at], end, o);
            if (entry == end || seg.post_doc.at(entry) != o || m_v.deleted[s]->contains(o))
                continue;
            const uint32_t a = seg.post_pos.at(entry), b = seg.post_pos.at(entry + 1);
            if (a < b)
                seg.positions.each(a, b, [&](uint32_t p) {
                    const uint16_t fid = pos_fid(p);
                    if (fid < m_f.searchable.size() && m_f.searchable[fid])
                        out.push_back(p);
                });
            return;
        }
    }

    // Every position of `w` in each live document, through the fields a search reads, as fn(ordinal, position).
    template <typename F>
    void each_position(const std::string& w, F&& fn)
    {
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const size_t at = s.first_word_at_or_after(w);
            if (at >= s.words.size() || s.words[at] != w)
                continue;
            const segment::posting pv = s.posting_of(at);
            for (size_t e = 0; e < pv.docs.size(); ++e)
            {
                const ordinal o = pv.docs[e];
                if (m_v.deleted[i]->contains(o))
                    continue;
                for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e); ++p)
                {
                    const uint16_t fid = pos_fid(*p);
                    if (fid < m_f.searchable.size() && m_f.searchable[fid])
                        fn(o, *p);
                }
            }
        }
    }

    // Words of every segment from `from` on in byte order, as fn(word) returning false to stop.
    template <typename F>
    void each_word_from(const std::string& from, F&& fn)
    {
        std::vector<size_t> at(m_v.segs.size());
        for (size_t i = 0; i < m_v.segs.size(); ++i)
            at[i] = m_v.segs[i]->first_word_at_or_after(from);
        while (true)
        {
            const std::string* least = nullptr;
            for (size_t i = 0; i < m_v.segs.size(); ++i)
                if (at[i] < m_v.segs[i]->words.size() && (!least || m_v.segs[i]->words[at[i]] < *least))
                    least = &m_v.segs[i]->words[at[i]];
            if (!least)
                return;
            const std::string w = *least;
            for (size_t i = 0; i < m_v.segs.size(); ++i)
                if (at[i] < m_v.segs[i]->words.size() && m_v.segs[i]->words[at[i]] == w)
                    ++at[i];
            if (!fn(w))
                return;
        }
    }

    const view& view_of() const { return m_v; }
    // The fields a search reads and typos' reach, as the key part of what the view keeps for it.
    const std::string& mask() const { return m_mask; }

private:
    const view& m_v;
    const field_rules& m_f;
    bool m_typo_off_numbers;
    std::unordered_map<std::string, std::pair<std::shared_ptr<const bitmap>, bool>> m_all, m_normal;
    std::unordered_map<std::string, std::shared_ptr<const bitmap>> m_range;
    // The search's fields and typo reach per fid, a part of the key a word's documents are kept under.
    std::string m_mask;
    std::unordered_map<std::string, std::vector<int64_t>> m_word_at;
    bool m_all_plain{false}, m_any_typo_off{false};
    std::unordered_map<std::string, std::vector<std::pair<ordinal, uint32_t>>> m_pairs;
    std::unordered_map<std::string, std::shared_ptr<const prefix_rank_sets>> m_prefix_ranks;   // by start, this search's
    std::unordered_map<std::string, std::shared_ptr<const term_place_sets>> m_term_places;
    std::unordered_map<std::string, std::shared_ptr<const pair_sets>> m_pairs_kept;
    std::unordered_map<std::string, std::shared_ptr<const bitmap>> m_alone;
    std::unordered_map<std::string, std::shared_ptr<const start_sets>> m_starts, m_lengths;
    std::string m_fields_key;   // the searchable fields and their weights, a segment's kept ranks are for
};

void cps_into(std::string_view s, std::vector<uint32_t>& out)
{
    out.clear();
    for (size_t i = 0; i < s.size();)
    {
        const auto b = static_cast<unsigned char>(s[i]);
        const size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 1;
        uint32_t cp = n == 1 ? b : n == 2 ? (b & 0x1fu) : n == 3 ? (b & 0x0fu) : (b & 0x07u);
        for (size_t k = 1; k < n && i + k < s.size(); ++k)
            cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3fu);
        out.push_back(cp);
        i += n;
    }
}

std::vector<uint32_t> cps_of(std::string_view s)
{
    std::vector<uint32_t> out;
    cps_into(s, out);
    return out;
}

// The first code point of `s`, 0 for none.
uint32_t first_cp(std::string_view s)
{
    if (s.empty())
        return 0;
    const auto b = static_cast<unsigned char>(s[0]);
    const size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 1;
    uint32_t cp = n == 1 ? b : n == 2 ? (b & 0x1fu) : n == 3 ? (b & 0x0fu) : (b & 0x07u);
    for (size_t k = 1; k < n && k < s.size(); ++k)
        cp = (cp << 6) | (static_cast<unsigned char>(s[k]) & 0x3fu);
    return cp;
}

// Words within `max` edits of `q` (a transposition one edit), or of a start of them where `prefix`, in byte order:
// fn(word, distance) returning false to stop. A walk of the sorted words reusing the rows of the start it shares
// with the word before, skipping every word below a start that cannot come within `max`.
// The words of one segment within `max` edits of the query code points `a` (of a start of them where `prefix`), in
// byte order, as (word, distance).  A word whose first code point is not the query's spends a typo on it, as
// Meilisearch counts, so only those within `max - 1` are walked into at all.  Each word reuses the rows of the code points it shares with the word walked before
// it; a start that cannot come within `max` skips every word under it through the segment's common-prefix bytes.
}   // namespace

void typo_walk_segment(const segment& seg, const std::vector<uint32_t>& a, uint32_t max, bool prefix,
                       std::vector<std::pair<const std::string*, uint32_t>>& out)
{
    const size_t n = a.size(), stride = n + 1, count = seg.words.size();
    if (seg.word_lcp.size() != count)
        return;
    // rows[d * stride + j]: the distance of the candidate's first d code points to the query's first j; best[d]: the
    // least distance of the query to any of the candidate's first 0..d code points.  Grown only for a longer word.
    size_t depth = 32;
    std::vector<uint32_t> rows((depth + 1) * stride), best(depth + 1);
    std::vector<uint32_t> c(depth);
    std::vector<size_t> offs(depth + 1, 0);
    for (size_t j = 0; j <= n; ++j)
        rows[j] = std::min<uint32_t>(static_cast<uint32_t>(j), max + 1);
    best[0] = rows[n];
    size_t valid = 0;   // code points of the word walked before whose rows are still good
    size_t i = 0;
    // Stems ("\x01" + stem) sort first and are no word a typo reaches; the stem variant looks them up itself.
    while (i < count && !seg.words[i].empty() && seg.words[i][0] == '\x01')
        ++i;
    while (i < count)
    {
        const std::string& w = seg.words[i];
        const size_t common = std::min<size_t>(seg.word_lcp[i], valid);
        size_t decoded = common;
        size_t pruned = 0;
        int64_t limit = static_cast<int64_t>(max);
        if (common > 0 && n > 0 && c[0] != a[0])
            limit = static_cast<int64_t>(max) - 1;
        size_t d = common;
        while (offs[d] < w.size())
        {
            ++d;
            if (d >= depth)
            {
                depth *= 2;
                rows.resize((depth + 1) * stride);
                best.resize(depth + 1);
                c.resize(depth);
                offs.resize(depth + 1);
            }
            // The next code point, from where the last ended.
            const size_t at = offs[d - 1];
            const auto b0 = static_cast<unsigned char>(w[at]);
            const size_t len = b0 < 0x80 ? 1 : (b0 >> 5) == 6 ? 2 : (b0 >> 4) == 14 ? 3 : (b0 >> 3) == 30 ? 4 : 1;
            uint32_t cp = len == 1 ? b0 : len == 2 ? (b0 & 0x1fu) : len == 3 ? (b0 & 0x0fu) : (b0 & 0x07u);
            for (size_t k = 1; k < len && at + k < w.size(); ++k)
                cp = (cp << 6) | (static_cast<unsigned char>(w[at + k]) & 0x3fu);
            c[d - 1] = cp;
            offs[d] = at + len;
            decoded = d;
            if (d == 1)
                limit = n > 0 && c[0] != a[0] ? static_cast<int64_t>(max) - 1 : static_cast<int64_t>(max);
            // Only the cells within `max` of the diagonal can be within reach (Ukkonen): the band is computed,
            // values held at cap, and a cap written either side of it for the rows after to read.
            uint32_t* row = &rows[d * stride];
            const uint32_t* up = row - stride;
            const uint32_t cap = max + 1;
            const size_t lo = d > max + 1 ? d - max : 1, hi = std::min(n, d + max);
            row[lo - 1] = lo == 1 ? std::min<uint32_t>(static_cast<uint32_t>(d), cap) : cap;
            uint32_t least = row[lo - 1];
            for (size_t j = lo; j <= hi; ++j)
            {
                const uint32_t sub = up[j - 1] + (cp == a[j - 1] ? 0 : 1);
                uint32_t v = std::min({up[j] + 1, row[j - 1] + 1, sub, cap});
                // The transposition reads two rows up, at j - 2: indexed from `rows`, never by an offset below `up`.
                if (d >= 2 && j >= 2 && cp == a[j - 2] && c[d - 2] == a[j - 1])
                    v = std::min(v, rows[(d - 2) * stride + (j - 2)] + 1);
                row[j] = v;
                least = std::min(least, v);
            }
            if (hi < n)
                row[hi + 1] = cap;
            if (hi + 1 < n)
                row[hi + 2] = cap;
            best[d] = std::min(best[d - 1], hi == n ? row[n] : cap);
            if (static_cast<int64_t>(least) > limit)
            {
                pruned = d;
                break;
            }
        }
        if (pruned)
        {
            // No word starting with these d code points comes closer than now, since a row's least never falls as
            // the word goes on: on to the first that parts from them sooner, past whole blocks of 64 that all share
            // them.  As prefixes, every one of them is as near as the nearest start already was.
            const size_t dd = pruned;
            const bool under = prefix && static_cast<int64_t>(best[dd]) <= limit;
            if (under)
                out.emplace_back(&w, best[dd]);
            size_t j = i + 1;
            while (j < count)
            {
                if (!under && (j & 63) == 0 && j + 64 <= count && seg.lcp_block_min[j >> 6] >= dd)
                {
                    j += 64;
                    continue;
                }
                if (seg.word_lcp[j] < dd)
                    break;
                if (under)
                    out.emplace_back(&seg.words[j], best[dd]);
                ++j;
            }
            valid = dd - 1;
            i = j;
            continue;
        }
        valid = decoded;
        const uint32_t dist = prefix ? best[decoded] : decoded + max >= n ? rows[decoded * stride + n] : max + 1;
        if (static_cast<int64_t>(dist) <= limit)
            out.emplace_back(&w, dist);
        ++i;
    }
}

uint32_t typo_distance(const std::vector<uint32_t>& a, std::string_view w, uint32_t max, bool prefix)
{
    const size_t n = a.size(), stride = n + 1;
    const uint32_t cap = max + 1;
    // Kept a thread, so measuring a keystroke's thousands of words again allocates nothing.
    thread_local std::vector<uint32_t> c, rows;
    c.clear();
    for (size_t at = 0; at < w.size();)
    {
        const auto b0 = static_cast<unsigned char>(w[at]);
        const size_t len = b0 < 0x80 ? 1 : (b0 >> 5) == 6 ? 2 : (b0 >> 4) == 14 ? 3 : (b0 >> 3) == 30 ? 4 : 1;
        uint32_t cp = len == 1 ? b0 : len == 2 ? (b0 & 0x1fu) : len == 3 ? (b0 & 0x0fu) : (b0 & 0x07u);
        for (size_t k = 1; k < len && at + k < w.size(); ++k)
            cp = (cp << 6) | (static_cast<unsigned char>(w[at + k]) & 0x3fu);
        c.push_back(cp);
        at += len;
    }
    const int64_t limit = !c.empty() && n > 0 && c[0] != a[0] ? int64_t{max} - 1 : int64_t{max};
    if (limit < 0)
        return cap;
    // A whole word farther in length than `max` cannot be within it.
    if (!prefix && (c.size() > n + max || n > c.size() + max))
        return cap;
    rows.resize((c.size() + 1) * stride);
    for (size_t j = 0; j <= n; ++j)
        rows[j] = std::min<uint32_t>(static_cast<uint32_t>(j), cap);
    uint32_t best = rows[n];
    for (size_t d = 1; d <= c.size(); ++d)
    {
        // The band within `max` of the diagonal, as the walk computes it (Ukkonen), a cap either side for the next.
        uint32_t* row = &rows[d * stride];
        const uint32_t* up = row - stride;
        const size_t lo = d > max + 1 ? d - max : 1, hi = std::min(n, d + max);
        row[lo - 1] = lo == 1 ? std::min<uint32_t>(static_cast<uint32_t>(d), cap) : cap;
        uint32_t least = row[lo - 1];
        for (size_t j = lo; j <= hi; ++j)
        {
            uint32_t v = std::min({up[j] + 1, row[j - 1] + 1, up[j - 1] + (c[d - 1] == a[j - 1] ? 0u : 1u), cap});
            if (d >= 2 && j >= 2 && c[d - 1] == a[j - 2] && c[d - 2] == a[j - 1])
                v = std::min(v, rows[(d - 2) * stride + (j - 2)] + 1);
            row[j] = v;
            least = std::min(least, v);
        }
        if (hi < n)
            row[hi + 1] = cap;
        if (hi + 1 < n)
            row[hi + 2] = cap;
        best = std::min(best, hi == n ? row[n] : cap);
        // As the walk: no longer start comes nearer once every cell of a row is past reach.
        if (static_cast<int64_t>(least) > limit)
        {
            if (!prefix)
                return cap;
            break;
        }
    }
    const uint32_t dist = prefix ? best : (c.size() + max >= n ? rows[c.size() * stride + n] : cap);
    return static_cast<int64_t>(dist) <= limit ? dist : cap;
}

namespace
{

// Words within `max` edits of `q` (a transposition one edit), or of a start of them where `prefix`, in byte order
// over every segment, each once: fn(word, distance) returning false to stop.
template <typename F>
void typo_walk(word_docs& words, const std::string& q, uint32_t max, bool prefix, F&& fn)
{
    // Made once a view for a query word: as a person types, every search asks again for the starts typed before.
    const view& v = words.view_of();
    std::string key = q;
    key += '\0';
    key += static_cast<char>('0' + max);
    key += prefix ? 'p' : 'w';
    std::shared_ptr<const std::vector<std::pair<const std::string*, uint32_t>>> kept;
    {
        std::lock_guard lock(v.typos_kept.mu);
        if (const auto it = v.typos_kept.made.find(key); it != v.typos_kept.made.end())
            kept = it->second;
    }
    if (!kept)
    {
        const std::vector<uint32_t> a = cps_of(q);
        auto found = std::make_shared<std::vector<std::pair<const std::string*, uint32_t>>>();
        // A start typed one code point longer than one already walked at the same reach: its words are among that
        // one's (typo_distance()), each measured again, so a person typing walks the dictionary once per reach.
        std::shared_ptr<const std::vector<std::pair<const std::string*, uint32_t>>> shorter;
        if (prefix && a.size() >= 2)
        {
            size_t cut = q.size() - 1;
            while (cut > 0 && (static_cast<unsigned char>(q[cut]) & 0xC0) == 0x80)
                --cut;
            std::string parent = q.substr(0, cut);
            parent += '\0';
            parent += static_cast<char>('0' + max);
            parent += 'p';
            std::lock_guard lock(v.typos_kept.mu);
            if (const auto it = v.typos_kept.made.find(parent); it != v.typos_kept.made.end())
                shorter = it->second;
        }
        // Measuring again pays where the last keystroke's words are few against the dictionary; else the walk, whose
        // shared starts and skipped blocks are cheaper than a word at a time.
        if (shorter)
        {
            size_t words = 0;
            for (const auto& seg : v.segs)
                words += seg->words.size();
            if (shorter->size() * 16 > words)
                shorter.reset();
        }
        if (shorter)
        {
            for (const auto& [w, d] : *shorter)
                if (const uint32_t dist = typo_distance(a, *w, max, true); dist <= max)
                    found->emplace_back(w, dist);
        }
        else
        {
            for (const auto& seg : v.segs)
                typo_walk_segment(*seg, a, max, prefix, *found);
            std::sort(found->begin(), found->end(), [](const auto& x, const auto& y) { return *x.first < *y.first; });
            found->erase(std::unique(found->begin(), found->end(),
                                     [](const auto& x, const auto& y) { return *x.first == *y.first; }),
                         found->end());
        }
        kept = found;
        std::lock_guard lock(v.typos_kept.mu);
        if (v.typos_kept.made.size() >= 4096)
            v.typos_kept.made.clear();
        v.typos_kept.made.emplace(std::move(key), kept);
    }
    for (const auto& [w, d] : *kept)
        if (!fn(*w, d))
            return;
}

// One way a query term is found: a word (or a phrase's words) and what it costs.
struct deriv
{
    std::vector<std::string> words;   // more than one: a phrase that must stand in order
    uint8_t typos{0};
    bool exact{false};                // the word as typed
    bool prefix_of{false};            // a word the typed prefix starts
    bool range{false};                // every word the typed prefix (words[0]) starts but itself, as one
    bool normal_only{false};          // reached by typos: not in the fields typos stay out of
    std::string typed;                // what the prefix was, for highlighting
    std::shared_ptr<const bitmap> docs;   // a phrase's documents where they were already made (a split's)
};

struct node
{
    uint32_t first{0}, last{0};      // the query terms it covers
    uint32_t words{1};               // how many query words
    uint8_t base{0};                 // a join of n words costs n before typos
    uint8_t max_typo{0};
    bool phrase{false};
    std::vector<deriv> derivs;
    // A term of many words (a short prefix): its documents, positions and per-document ranks are gathered word by
    // word in one pass, never looked up word by word per document.
    bool heavy() const { return derivs.size() >= 16 || std::any_of(derivs.begin(), derivs.end(), [](const deriv& d) { return d.range; }); }
    // Ranked in bulk: heavy, or in so many documents that a pass over its entries costs less than a search for each.
    // Ranked in bulk: heavy, or in so many documents, with so many of them to rank, that one pass over its entries
    // costs less than a search for each.
    bool has_range() const
    {
        return std::any_of(derivs.begin(), derivs.end(), [](const deriv& d) { return d.range; });
    }
    size_t entries{0};   // the entries of all its words, counted when first asked, plus one
    
    bitmap level[3];                 // documents at typo cost 0, 1, 2 (before base)
    bitmap any;
};

// ---- per-document matching ----

// A document's way through the query: node index and typo level per step, inline, since a query has at most ten
// terms and a phrase after them.
struct match_path
{
    using step = std::pair<uint32_t, uint8_t>;
    std::array<step, 16> at{};
    uint8_t n{0};
    void push_back(step s)
    {
        if (n < at.size())
            at[n++] = s;
    }
    size_t size() const { return n; }
    const step& operator[](size_t i) const { return at[i]; }
    const step* begin() const { return at.data(); }
    const step* end() const { return at.data() + n; }
    void reverse() { std::reverse(at.begin(), at.begin() + n); }
};

struct doc_match
{
    int words_bucket{-1};
    uint32_t typo{0};
    match_path path;
};

// An array over the ordinals of a view, zero where nothing was written.  Its memory is this thread's from search to
// search: handed back with every slot written to zeroed again (or all of it, once most were), so a search pays for the
// documents it touched, not for the index's size -- neither a page fault per 4 KiB of a fresh mapping nor a memset of
// the whole.  At most four arrays and 64 MiB wait a thread.
struct slot_pool
{
    std::vector<std::pair<uint32_t*, size_t>> free;   // zeroed arrays and their lengths
    size_t bytes{0};
    ~slot_pool()
    {
        for (auto& [q, len] : free)
            std::free(q);
    }
};
thread_local slot_pool t_slots;

struct ordinal_slots
{
    uint32_t* p{nullptr};
    size_t n{0}, cap{0};
    std::vector<ordinal> written;   // the slots made non-zero, while they are few
    bool all{false};                // too many to note: the whole zeroed again
    ordinal_slots() = default;
    ordinal_slots(const ordinal_slots&) = delete;
    ordinal_slots& operator=(const ordinal_slots&) = delete;
    ordinal_slots(ordinal_slots&& o) noexcept : p(o.p), n(o.n), cap(o.cap), written(std::move(o.written)), all(o.all)
    {
        o.p = nullptr;
        o.n = o.cap = 0;
    }
    ~ordinal_slots() { release(); }
    void make(size_t count)
    {
        release();
        n = count ? count : 1;
        auto& pool = t_slots.free;
        for (size_t i = 0; i < pool.size(); ++i)
            if (pool[i].second >= n)
            {
                p = pool[i].first;
                cap = pool[i].second;
                t_slots.bytes -= cap * sizeof(uint32_t);
                pool.erase(pool.begin() + static_cast<std::ptrdiff_t>(i));
                return;
            }
        cap = n;
        p = static_cast<uint32_t*>(std::calloc(cap, sizeof(uint32_t)));
    }
    // A slot to write; one still zero is noted, to be zeroed again when the array goes back.
    uint32_t& operator[](ordinal o)
    {
        uint32_t& v = p[o];
        if (!v && !all)
        {
            if (written.size() < n / 16)
                written.push_back(o);
            else
            {
                all = true;
                std::vector<ordinal>().swap(written);
            }
        }
        return v;
    }
    const uint32_t* get() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    void release()
    {
        if (!p)
            return;
        if (all)
            std::memset(p, 0, n * sizeof(uint32_t));
        else
            for (const ordinal o : written)
                p[o] = 0;
        written.clear();
        all = false;
        const size_t b = cap * sizeof(uint32_t);
        auto& pool = t_slots;
        if (pool.free.size() < 4 && pool.bytes + b <= (size_t{64} << 20))
        {
            pool.free.emplace_back(p, cap);
            pool.bytes += b;
        }
        else
            std::free(p);
        p = nullptr;
        n = cap = 0;
    }
};

// For a term of many words (a short prefix), per document the least field weight and the least distance from the
// query word's place of any of its words, made in one pass over each word's entries instead of a search per document.
// Stored plus one, zero for a document none of its words is in; a distance's cost only grows with it.
struct term_reach
{
    ordinal_slots weight, distance;
};

uint32_t prox_cost(uint32_t pl, uint32_t pr)
{
    if (pos_fid(pl) != pos_fid(pr))
        return 3;
    const uint32_t a = pos_at(pl), b = pos_at(pr);
    uint32_t prox = a <= b ? b - a : a - b + 1;
    if (prox == 0)
        return 3;
    return prox <= 3 ? prox - 1 : 3;
}

uint32_t bucketed(uint32_t p)
{
    if (p < 16)
        return p;
    if (p < 24)
        return 24;
    uint32_t b = 32;
    while (b < p)
        b <<= 1;
    return b;
}

uint32_t distance_cost(uint32_t d)
{
    if (d == 0)
        return 0;
    if (d == 1)
        return 1;
    if (d <= 4)
        return 2;
    if (d <= 7)
        return 3;
    if (d <= 11)
        return 4;
    if (d <= 16)
        return 5;
    if (d <= 24)
        return 6;
    if (d <= 64)
        return 7;
    if (d <= 256)
        return 8;
    if (d <= 1024)
        return 9;
    return 10;
}

struct score_part
{
    std::string key;
    uint64_t rank{1}, max_rank{1};
    std::string json;      // the details object's members after `order`
    bool relevancy{true};
    hit::part sortable;
};

std::string fmt_double(double d)
{
    if (d == std::floor(d) && std::fabs(d) < 1e16)
    {
        char buf[64];
        const auto r = std::to_chars(buf, buf + sizeof buf, d, std::chars_format::fixed, 1);
        return std::string(buf, r.ptr);
    }
    char buf[64];
    const auto r = std::to_chars(buf, buf + sizeof buf, d);
    return std::string(buf, r.ptr);
}

double global_score(const std::vector<score_part>& parts)
{
    uint64_t rank = 1, max = 1;
    bool any = false;
    for (const auto& p : parts)
    {
        if (!p.relevancy)
            continue;
        any = true;
        rank = (rank > 0 ? rank - 1 : 0) * p.max_rank + p.rank;
        max *= p.max_rank;
    }
    return any && max ? static_cast<double>(rank) / static_cast<double>(max) : 1.0;
}

// ---- the search ----

// A ranking rule as the per-document code tells it apart, decided once a search and not by name for each document.
enum class rule_kind : uint8_t
{
    words,
    typo,
    proximity,
    attribute_rank,
    word_position,
    exactness,
    exact_field,   // x-socketley-exactField: a field that is the query whole first, as Typesense's exact match
    other,
};

rule_kind kind_of(const std::string& rule)
{
    return rule == "words"           ? rule_kind::words
           : rule == "typo"          ? rule_kind::typo
           : rule == "proximity"     ? rule_kind::proximity
           : rule == "attributeRank" ? rule_kind::attribute_rank
           : rule == "wordPosition"  ? rule_kind::word_position
           : rule == "exactness"     ? rule_kind::exactness
           : rule == "x-socketley-exactField" ? rule_kind::exact_field
                                     : rule_kind::other;
}

// The words a hit is marked for.
struct matcher
{
    // Words a token matches whole, and starts a token may match as the typed prefix.
    std::set<std::string> whole;
    std::vector<std::string> prefixes;
    std::vector<std::vector<std::string>> phrases;
};

class searcher
{
public:
    searcher(const view& v, const search_request& r, const std::string& uid)
        : m_v(v), m_r(r), m_uid(uid), m_s(*v.settings), m_f(rules_for(v, r)), m_words(v, m_f, m_s.typo_off_numbers)
    {
        if (!m_s.roles.stem.empty())
            m_stems = std::make_unique<stemmer>(m_s.roles.stem);
    }

    bool run(search_result& out, search_error& err);

private:
    bool parse_rules(search_error& err);
    void build_nodes();
    bitmap match_set(const std::vector<bool>& active);
    doc_match& match_of(ordinal o);
    // A document's typo level in a node.  A node asked about for many documents has its three levels made flat sets
    // once, a bit each, rather than searched three times a document.
    uint32_t level_of(const node& n, ordinal o)
    {
        const size_t k = static_cast<size_t>(&n - m_nodes.data());
        if (m_level_sets.size() < m_nodes.size())
        {
            m_level_sets.resize(m_nodes.size());
            m_level_asked.resize(m_nodes.size(), 0);
        }
        if (!m_level_sets[k] && ++m_level_asked[k] > 4096)
        {
            auto sets = std::make_unique<std::vector<scope_set>>();
            for (uint8_t l = 0; l < 3; ++l)
                sets->emplace_back(n.level[l]);
            m_level_sets[k] = std::move(sets);
        }
        if (const auto& sets = m_level_sets[k])
        {
            for (uint8_t l = 0; l < 3; ++l)
                if ((*sets)[l].contains(o))
                    return l;
            return 99;
        }
        for (uint8_t l = 0; l < 3; ++l)
            if (n.level[l].contains(o))
                return l;
        return 99;
    }
    std::vector<std::unique_ptr<std::vector<scope_set>>> m_level_sets;   // per node, once asked often
    std::vector<uint32_t> m_level_asked;
    void positions_of(const node& n, uint8_t level, ordinal o, bool last_word, std::vector<uint32_t>& out);
    // A document's rank under one rule; its key and details only where `detail`, for the head of a bucket.
    score_part rank_of(const std::string& rule, rule_kind kind, ordinal o, bool detail);
    // Whether a rule ranks every document of this query alike.
    bool constant_rule(rule_kind kind) const;
    // Over a span of one buffer: each bucket is put in order where it lies and its groups ranked where they lie, so a
    // level allocates no vector per group and copies no document twice.
    void bucket_sort(std::span<ordinal> docs, size_t rule, std::vector<score_part>& stack);
    void emit(std::span<ordinal> docs, std::vector<score_part>& stack);
    std::string render(ordinal o, const std::vector<score_part>& parts);
    void facets(search_result& out);

    const view& m_v;
    const search_request& m_r;
    const std::string& m_uid;
    const index_settings& m_s;
    field_rules m_f;
    word_docs m_words;
    parsed_query m_q;
    bool m_placeholder{true};
    std::vector<node> m_nodes;
    std::vector<std::vector<bool>> m_active;      // per words bucket, the query terms it keeps
    std::vector<bitmap> m_bucket_docs;             // per words bucket, its documents
    std::vector<uint32_t> m_bucket_words;          // per words bucket, how many query words it matches
    uint32_t m_total_words{0};
    std::vector<std::string> m_rules;
    // Each document's match, made once: its place in m_match_pool plus one, by ordinal.
    ordinal_slots m_match_slot;
    std::deque<doc_match> m_match_pool;
    // Per node and typo level of a term of many words, what attributeRank and wordPosition read of each document.
    std::unordered_map<uint64_t, term_reach> m_reach;
    const term_reach* reach_of(size_t node_index, uint8_t level);
    // The documents a bulk table is made over: the words bucket of the document being ranked (set by rank_of), or
    // every candidate. Ranking stops once a page is full, mostly inside the first bucket, while the candidates of a
    // relaxed query hold every document of its first words alone.
    int m_scope_bucket{-1};
    std::vector<std::unique_ptr<scope_set>> m_scopes;   // by bucket + 1, the candidates first; made when first asked
    const scope_set& scope()
    {
        const bool bucket = m_scope_bucket >= 0 && static_cast<size_t>(m_scope_bucket) < m_bucket_docs.size();
        return set_of(bucket ? static_cast<size_t>(m_scope_bucket) + 1 : 0);
    }
    // Bucket b's documents (b + 1), or every candidate (0), as one bit each.
    const scope_set& set_of(size_t at)
    {
        if (m_scopes.size() <= at)
            m_scopes.resize(at + 1);
        if (!m_scopes[at])
            m_scopes[at] = std::make_unique<scope_set>(at ? m_bucket_docs[at - 1] : m_universe);
        return *m_scopes[at];
    }
    uint64_t scope_key() const { return static_cast<uint64_t>(m_scope_bucket + 1) << 40; }
    // Whether a node is ranked in bulk, by one pass over every entry of its words, rather than by a search per
    // document per word: a range has no word of its own to search for; otherwise whichever costs less, a search
    // costing some eight entries' worth.
    bool bulk(size_t node_index)
    {
        node& nd = m_nodes[node_index];
        if (nd.has_range())
            return true;
        if (!nd.entries)
        {
            size_t n = 1;
            for (const deriv& d : nd.derivs)
                for (const std::string& w : d.words)
                    if (!w.empty())
                        n += m_words.entries_of(w);
            nd.entries = n;
        }
        return m_ranking * nd.derivs.size() * 8 > nd.entries;
    }
    std::vector<uint32_t> m_ps;   // positions, reused by the rules
    std::vector<uint32_t> m_left, m_right;   // the proximity rule's two terms' positions, reused
    std::unique_ptr<matcher> m_matcher;   // the words hits are marked for, made at the first hit rendered
    std::optional<bool> m_plain;           // whether a hit is its document as kept, decided at the first hit rendered
    // The words bucket the documents being ranked are all of, where the words rule took them a bucket at a time; -1
    // where that is not known (the single bucket aside).
    int m_in_bucket{-1};
    int bucket_now() const
    {
        return m_in_bucket >= 0 ? m_in_bucket : m_in_bucket == -1 && m_bucket_docs.size() == 1 ? 0 : -1;
    }
    // Where bucket b has one active term alone, at the query's start, a node of that word as typed and (a short start)
    // the range of words under it, no typo: its node, and whether it has the range.  Its documents then rank alike
    // by typo and proximity, and by field and place from the groups each segment keeps.  Asked once a bucket.
    struct lone_term
    {
        int state{-1};   // -1 not asked, 0 no, 1 yes
        size_t node{0};
        bool range{false};
        std::string word;
    };
    std::vector<lone_term> m_lone;
    // Where bucket b has the first k terms alone active (k of 2 or more), each one plain node (as lone_term: a word as
    // typed and, the last, its range; no typo at level 0) at places 0 to k-1 of the query, and no join of them holds a
    // document of the bucket: the k, in order.
    struct run_terms
    {
        int state{-1};
        std::vector<lone_term> t;
        std::vector<size_t> nodes;
        bool joined{false};   // a join of them ("the a" as "thea") holds documents of the bucket
    };
    std::vector<run_terms> m_run;
    // Per term its documents by cost, disjoint; ranked by the sum of the terms' costs, best first, one group a sum,
    // until the page is full.
    using costed = std::vector<std::pair<uint64_t, bitmap>>;
    // A term's documents of a set, level by level, with the words of each level (level 0 the plain term's word and
    // range): what a level's kept groups are made from.  False where a level is a phrase, a split, a range past level
    // 0 or more than 64 words, or the set holds a document at no level of the term.
    struct level_words
    {
        bitmap docs;          // the documents of the set at this level of the term
        uint8_t level{0};
        bool whole{false};    // all of the set
        std::vector<std::pair<std::string, bool>> words;   // (word, its range); a split's or a phrase's first word
        std::vector<std::string> lasts;                     // each one's last word, the one a pair to its right uses
    };
    bool levels_of(const bitmap& here, size_t node, const std::string& word, bool range,
                   std::vector<level_words>& out, size_t max_words);
    // Sets by cost: each document of `here` at the cheapest set that holds it, the rest at `most`; cheapest first.
    static costed first_hit(const bitmap& here, std::vector<std::pair<uint64_t, const bitmap*>> sets, uint64_t most);
    // The set of the documents a group was made from, left for the next rule's quick path to take instead of making
    // it again from their list: valid for the span it names while that rule's call lasts.
    struct span_bits
    {
        const ordinal* p{nullptr};
        size_t n{0};
        const bitmap* b{nullptr};
    } m_hint;
    const bitmap& here_of(std::span<ordinal> docs, bitmap& storage) const
    {
        if (m_hint.b && m_hint.p == docs.data() && m_hint.n == docs.size())
            return *m_hint.b;
        if (docs.size() == m_universe.size())
            return m_universe;
        storage = bitmap::from_sorted(docs.data(), docs.size());
        return storage;
    }
    // The next rule over group g, ranked `part` by this one.
    void descend(const bitmap& g, score_part part, size_t rule, std::vector<score_part>& stack)
    {
        stack.push_back(std::move(part));
        bucket_sort_set(g, rule + 1, stack);
        stack.pop_back();
    }
    void bucket_sort_set(const bitmap& g, size_t rule, std::vector<score_part>& stack);
    bool quick(const bitmap& here, size_t rule, std::vector<score_part>& stack);
    bool may_quick(rule_kind kind, size_t n);
    void take_by_sums(const std::vector<costed>& terms, uint64_t max, const std::string& rule_name, size_t rule,
                      std::vector<score_part>& stack);
    // The typo rule over documents of a bucket whose terms are these nodes alone: their typo levels' sums, as
    // match_of() counts a document's typos.  False where a document is in none of a node's levels.
    bool typo_by_levels(const bitmap& here, const std::vector<size_t>& nodes, const std::string& rule_name, size_t rule,
                        std::vector<score_part>& stack);
    // Whether every document of `here` is at level 0 of each of these nodes: what the kept groups rank.
    bool all_level0(const bitmap& here, const std::vector<size_t>& nodes) const
    {
        for (const size_t k : nodes)
            if (!(here - m_nodes[k].level[0]).empty())
                return false;
        return true;
    }
    // A node of term t alone (first == last == t), plain, as a lone_term; state 0 where there is none or more.
    lone_term plain_node(uint32_t t) const
    {
        lone_term l;
        l.state = 0;
        size_t found = 0, k = 0;
        for (size_t i = 0; i < m_nodes.size(); ++i)
            if (m_nodes[i].first == t && m_nodes[i].last == t)
            {
                ++found;
                k = i;
            }
        if (found != 1 || m_nodes[k].words != 1 || m_nodes[k].phrase || m_nodes[k].derivs.empty() ||
            m_nodes[k].derivs.front().words.empty())
            return l;
        // Plain where its derivations of no typo are the word as typed and the range under it; those of a typo (its
        // split, its typos, its stem) are other levels, ranked by the typo rule before these groups are asked.
        // A start's completions, every word under it each its own derivation where they are fewer than the thousand
        // build_nodes takes, are the range under it as well.
        const node& nd = m_nodes[k];
        const std::string w = nd.derivs.front().words[0];
        bool plain = !w.empty(), range = false;
        size_t level0 = 0, completions = 0;
        for (const deriv& d : nd.derivs)
        {
            if (std::min<uint8_t>(d.typos, 2) != 0)
                continue;
            ++level0;
            plain = plain && d.words.size() == 1 && !d.normal_only;
            if (!plain)
                break;
            if (d.range)
                plain = d.words[0] == w;
            else if (d.prefix_of)
            {
                plain = d.words[0].size() > w.size() && d.words[0].compare(0, w.size(), w) == 0;
                ++completions;
            }
            else
                plain = d.words[0] == w;
            range = range || d.range;
        }
        if (completions)
        {
            plain = plain && !range && completions < 1000;
            range = true;
        }
        if (plain && level0)
            l = {1, k, range, w};
        return l;
    }
    const run_terms* run_of(int b)
    {
        if (b < 0 || m_r.show_details || static_cast<size_t>(b) >= m_active.size() || m_q.terms.size() < 2)
            return nullptr;
        if (m_run.size() <= static_cast<size_t>(b))
            m_run.resize(static_cast<size_t>(b) + 1);
        run_terms& run = m_run[static_cast<size_t>(b)];
        if (run.state < 0)
        {
            run.state = 0;
            const std::vector<bool>& active = m_active[static_cast<size_t>(b)];
            size_t k = 0;
            while (k < active.size() && active[k])
                ++k;
            bool ok = k >= 2;
            for (size_t t = k; t < active.size(); ++t)
                ok = ok && !active[t];
            for (size_t t = 0; ok && t < k; ++t)
            {
                ok = m_q.terms[t].pos == t;
                const lone_term one = plain_node(static_cast<uint32_t>(t));
                // A word as a word before the last, not a start: a pair keeps the left one's own places alone.
                ok = ok && one.state == 1 && (t + 1 == k || !one.range);
                run.t.push_back(one);
                run.nodes.push_back(one.node);
            }
            // A join of them holding documents of the bucket ("thea", "isa", "whois") is another way through: such a
            // document's typos then come from the per-document path, but one at level 0 of every term costs none
            // and goes through the terms one by one whatever it holds besides.
            for (const node& nd : m_nodes)
                if (ok && nd.first < nd.last && nd.last < k)
                    run.joined = run.joined || nd.any.intersects(m_bucket_docs[static_cast<size_t>(b)]);
            if (ok)
                run.state = 1;
        }
        return run.state == 1 ? &run : nullptr;
    }
    const lone_term* lone(int b)
    {
        if (b < 0 || m_r.show_details || static_cast<size_t>(b) >= m_active.size())
            return nullptr;
        if (m_lone.size() <= static_cast<size_t>(b))
            m_lone.resize(static_cast<size_t>(b) + 1);
        lone_term& l = m_lone[static_cast<size_t>(b)];
        if (l.state < 0)
        {
            l.state = 0;
            const std::vector<bool>& active = m_active[static_cast<size_t>(b)];
            size_t on = 0;
            for (size_t t = 0; t < active.size(); ++t)
                on += active[t] ? 1 : 0;
            if (on == 1 && !active.empty() && active[0] && m_q.terms[0].pos == 0)
                l = plain_node(0);
        }
        return l.state == 1 ? &l : nullptr;
    }
    // The exactness rule's: each bucket's words as typed, and a document's positions and fields, reused.
    std::vector<std::unique_ptr<std::vector<std::string>>> m_typed;
    std::vector<uint32_t> m_exact_ps;
    std::vector<std::pair<uint16_t, uint64_t>> m_exact_fields;
    size_t m_ranking{0};          // how many documents the rule being applied ranks
    // Per words bucket, the most typos a way through its terms could have; -1 until asked.
    std::vector<int64_t> m_typo_most;
    // A term of many words (a short prefix): its positions in every document, sorted, built once word by word, so a
    // document's are one search away and not a dictionary search for each word.  Keyed by node, typo level and side.
    std::unordered_map<uint64_t, std::vector<std::pair<ordinal, uint32_t>>> m_pos_tables;
    std::vector<std::pair<ordinal, std::vector<score_part>>> m_out;
    size_t m_need{0};
    size_t m_seen{0};
    bool m_stop{false};
    bool m_cut{false};
    std::unique_ptr<stemmer> m_stems;
    bitmap m_filtered;
    bitmap m_universe;
    // Distinct: the field's value ids per document, read a candidate at a time as it is kept, and the ids kept so far.
    std::shared_ptr<const view::value_column> m_distinct_col;
    std::vector<uint8_t> m_distinct_seen;
    uint64_t m_distinct_dropped{0};
    // Sort: per field, per document, the key.
    struct sort_spec
    {
        std::string field;
        bool asc{true};
        bool geo{false};
        double lat{0}, lng{0};
        std::string label;
    };
    std::vector<sort_spec> m_sorts;
};

void searcher::build_nodes()
{
    const auto budget = [&](const std::string& w) -> uint8_t {
        if (!m_s.typo_enabled)
            return 0;
        for (const auto& off : m_s.typo_off_words)
            if (m_v.cutter->normalize(off) == w)
                return 0;
        const size_t chars = text::chars(w);
        const uint8_t most = m_r.max_typos < 0 ? 2 : static_cast<uint8_t>(std::min(m_r.max_typos, 2));
        if (chars < (m_r.one_typo ? m_r.one_typo : m_s.one_typo))
            return 0;
        if (chars < (m_r.two_typos ? m_r.two_typos : m_s.two_typos))
            return std::min<uint8_t>(1, most);
        return most;
    };
    const auto add_word = [&](node& n, const std::string& w, uint8_t typos, bool exact, bool prefix_of,
                              bool normal_only, const std::string& typed) {
        deriv d;
        d.words = {w};
        d.typos = typos;
        d.exact = exact;
        d.prefix_of = prefix_of;
        d.normal_only = normal_only;
        d.typed = typed;
        n.derivs.push_back(std::move(d));
    };
    // The documents of a phrase: every word, each right after the one before in one field.
    // The documents of a phrase: every word, each right after the one before in one field.  Joined word by word:
    // each word's (document, place) pairs from one pass over its entries, the later words' moved back by how far
    // they stand from the first, and the sorted lists intersected.
    const auto phrase_docs = [&](const std::vector<std::string>& ws) {
        size_t k0 = 0;
        while (k0 < ws.size() && ws[k0].empty())
            ++k0;
        if (k0 == ws.size())
            return bitmap();
        // Where few documents hold every word, their places are read a document at a time: the pairs of every place
        // of a common word (a split's "the", "new") are millions, made and sorted for each search.  A document's places
        // cost a lookup in each word's entries, so this pays where they are four times fewer than the entries.
        {
            size_t total = 0, words = 0;
            bitmap both;
            for (size_t k = k0; k < ws.size(); ++k)
            {
                if (ws[k].empty())
                    continue;
                total += m_words.entries_of(ws[k]);
                const bitmap& d = m_words.docs(ws[k], false);
                both = words++ == 0 ? d : both & d;
                if (both.empty())
                    return bitmap();
            }
            if (both.size() * words * 4 < total)
            {
                std::vector<ordinal> keep;
                std::vector<uint32_t> cand, pk;
                both.each([&](uint32_t o) {
                    cand.clear();
                    m_words.positions(ws[k0], o, cand);
                    std::sort(cand.begin(), cand.end());
                    for (size_t k = k0 + 1; k < ws.size() && !cand.empty(); ++k)
                    {
                        if (ws[k].empty())
                            continue;
                        const auto back = static_cast<uint32_t>(k - k0);
                        pk.clear();
                        m_words.positions(ws[k], o, pk);
                        std::sort(pk.begin(), pk.end());
                        // A place the later word stands `back` after, in the same field.
                        size_t w = 0;
                        for (const uint32_t c : cand)
                            if (pos_at(c + back) == pos_at(c) + back && std::binary_search(pk.begin(), pk.end(), c + back))
                                cand[w++] = c;
                        cand.resize(w);
                    }
                    if (!cand.empty())
                        keep.push_back(o);
                    return true;
                });
                return bitmap::from_sorted(keep);
            }
        }
        // Two words (a split's halves, a phrase of two): their entries walked together, no list of places made.
        size_t k1 = k0 + 1;
        while (k1 < ws.size() && ws[k1].empty())
            ++k1;
        size_t k2 = k1 + 1;
        while (k2 < ws.size() && ws[k2].empty())
            ++k2;
        if (k1 < ws.size() && k2 >= ws.size())
            return m_words.adjacent_docs(ws[k0], ws[k1], static_cast<uint32_t>(k1 - k0));
        std::vector<std::pair<ordinal, uint32_t>> cur = m_words.pairs(ws[k0]), next;
        for (size_t k = k0 + 1; k < ws.size() && !cur.empty(); ++k)
        {
            if (ws[k].empty())
                continue;
            const uint32_t back = static_cast<uint32_t>(k - k0);
            const auto& theirs = m_words.pairs(ws[k]);
            next.clear();
            size_t a = 0, b = 0;
            while (a < cur.size() && b < theirs.size())
            {
                const ordinal bd = theirs[b].first;
                if (pos_at(theirs[b].second) < back)
                {
                    ++b;
                    continue;
                }
                const std::pair<ordinal, uint32_t> moved{bd, theirs[b].second - back};
                if (cur[a] < moved)
                    ++a;
                else if (moved < cur[a])
                    ++b;
                else
                {
                    next.push_back(cur[a]);
                    ++a;
                    ++b;
                }
            }
            cur.swap(next);
        }
        std::vector<ordinal> keep;
        for (const auto& [o, pos] : cur)
            if (keep.empty() || keep.back() != o)
                keep.push_back(o);
        return bitmap::from_sorted(keep);
    };
    const auto fill = [&](node& n) {
        // A term of many words gathers each level's documents in a bit per ordinal, not a union per word; one of a
        // few (a short prefix's range, the word itself, a split) joins their kept bitmaps, with no bit per ordinal
        // of the index cleared and read back each search.
        if (n.derivs.size() >= 16)
        {
            const size_t count = m_v.live.empty() ? 1 : static_cast<size_t>(m_v.live.max()) + 1;
            std::vector<uint64_t> bits[3];
            for (const deriv& d : n.derivs)
            {
                auto& b = bits[std::min<uint8_t>(d.typos, 2)];
                if (b.empty())
                    b.assign((count + 63) / 64, 0);
                if (d.range)
                    m_words.range_docs(d.words[0]).each([&b](uint32_t o) {
                        b[o >> 6] |= uint64_t{1} << (o & 63);
                        return true;
                    });
                else if (d.words.size() > 1)
                {
                    const auto set = [&b](uint32_t o) {
                        b[o >> 6] |= uint64_t{1} << (o & 63);
                        return true;
                    };
                    // Apart, not by ?:, which would copy the kept bitmap.
                    if (d.docs)
                        d.docs->each(set);
                    else
                        phrase_docs(d.words).each(set);
                }
                else
                    m_words.each_doc(d.words[0], d.normal_only, [&b](ordinal o) { b[o >> 6] |= uint64_t{1} << (o & 63); });
            }
            // Each level's containers straight from its words, no list of its ordinals made first.
            for (int l = 0; l < 3; ++l)
                n.level[l] = bitmap::from_words(bits[l]);
        }
        else
            for (const deriv& d : n.derivs)
            {
                // Two branches, not ?:, which would copy the memoized bitmap of every derivation.
                bitmap& level = n.level[std::min<uint8_t>(d.typos, 2)];
                if (d.range)
                    level |= m_words.range_docs(d.words[0]);
                else if (d.docs)
                    level |= *d.docs;
                else if (d.words.size() > 1)
                    level |= phrase_docs(d.words);
                else
                    level |= m_words.docs(d.words[0], d.normal_only);
            }
        // In place, with no union made to take away or to copy: each level less the ones before it, then all three.
        n.level[1] -= n.level[0];
        n.level[2] -= n.level[0];
        n.level[2] -= n.level[1];
        n.any = n.level[0];
        n.any |= n.level[1];
        n.any |= n.level[2];
    };
    // The derivations of a word: itself, its completions, its typos, its split, its synonyms.
    const auto derive = [&](node& n, const std::string& w, bool prefix, uint8_t max_typo) {
        add_word(n, w, 0, true, false, false, w);
        if (prefix)
        {
            // A short start with many words stands for all of them as one range of the dictionary, as Meilisearch's
            // prefix database does; another is its first thousand words, each its own.
            if (w.size() <= 4 && m_words.range_count(w, 100) >= 100)
            {
                deriv d;
                d.words = {w};
                d.prefix_of = true;
                d.range = true;
                d.typed = w;
                n.derivs.push_back(std::move(d));
            }
            else
            {
                std::vector<std::string> done;
                m_words.each_word_from(w, [&](const std::string& c) {
                    if (c.compare(0, w.size(), w) != 0)
                        return false;
                    if (c != w)
                        done.push_back(c);
                    return done.size() < 1000;
                });
                for (const auto& c : done)
                    add_word(n, c, 0, false, true, false, w);
            }
        }
        if (max_typo > 0)
        {
            const uint32_t first = first_cp(w);
            size_t ones = 0, twos = 0;
            typo_walk(m_words, w, max_typo, prefix, [&](const std::string& c, uint32_t d) {
                if (d == 0)
                    return true;
                const bool same_first = first_cp(c) == first;
                if (max_typo == 1)
                {
                    if (same_first && d == 1 && ones < 150)
                    {
                        add_word(n, c, 1, false, false, true, w);
                        ++ones;
                    }
                }
                else if (same_first && d == 1 && ones < 150)
                {
                    add_word(n, c, 1, false, false, true, w);
                    ++ones;
                }
                else if (((same_first && d == 2) || (!same_first && d == 1)) && twos < 50)
                {
                    add_word(n, c, 2, false, false, true, w);
                    ++twos;
                }
                return ones < 150 || twos < (max_typo == 2 ? 50u : 0u);
            });
        }
        // The best split into two words standing side by side, one typo: of the splits whose two halves are words,
        // the one most documents hold side by side, the first of them where several hold as many.  A split's
        // documents with both halves bound how many hold them side by side, so the splits are tried from the
        // highest bound down, and those that cannot reach the best found (or tie it before it) are never placed.
        // The view keeps the choice, as a person typing asks again for every word before.
        const std::vector<uint32_t> cps = cps_of(w);
        if (cps.size() >= 2)
        {
            size_t best_n = 0;
            std::vector<std::string> best;
            std::shared_ptr<const bitmap> best_docs;
            std::string key = w;
            key += '\0';
            key += m_words.mask();
            bool kept = false;
            {
                std::lock_guard lock(m_v.splits_kept.mu);
                if (const auto it = m_v.splits_kept.made.find(key); it != m_v.splits_kept.made.end())
                {
                    best = it->second.words;
                    best_docs = it->second.docs;
                    best_n = best_docs ? best_docs->size() : 0;
                    kept = true;
                }
            }
            if (!kept)
            {
                struct split
                {
                    size_t bound, at, byte;
                };
                std::vector<split> splits;
                size_t byte = 0;
                for (size_t k = 1; k < cps.size(); ++k)
                {
                    byte += cps[k - 1] < 0x80 ? 1 : cps[k - 1] < 0x800 ? 2 : cps[k - 1] < 0x10000 ? 3 : 4;
                    const bitmap& l = m_words.docs(w.substr(0, byte), false);
                    if (l.empty())
                        continue;
                    const bitmap& r = m_words.docs(w.substr(byte), false);
                    if (r.empty())
                        continue;
                    if (const size_t both = l.and_size(r))
                        splits.push_back({both, k, byte});
                }
                std::sort(splits.begin(), splits.end(),
                          [](const split& x, const split& y) { return x.bound != y.bound ? x.bound > y.bound : x.at < y.at; });
                size_t best_at = 0;
                for (const split& c : splits)
                {
                    if (c.bound < best_n || (c.bound == best_n && c.at > best_at))
                        break;
                    std::vector<std::string> lr = {w.substr(0, c.byte), w.substr(c.byte)};
                    bitmap docs = phrase_docs(lr);
                    const size_t found = docs.size();
                    if (found > best_n || (found == best_n && found && c.at < best_at))
                    {
                        best_n = found;
                        best_at = c.at;
                        best = std::move(lr);
                        best_docs = std::make_shared<const bitmap>(std::move(docs));
                    }
                }
                std::lock_guard lock(m_v.splits_kept.mu);
                if (m_v.splits_kept.made.size() >= 4096)
                    m_v.splits_kept.made.clear();
                m_v.splits_kept.made.emplace(std::move(key), view::split_memo::split{best, best_docs});
            }
            if (best_n)
            {
                deriv d;
                d.words = best;
                d.typos = 1;
                d.docs = best_docs;
                n.derivs.push_back(std::move(d));
            }
        }
        // Where the index stems, the word's stem finds its other forms, ranked as one typo after the word itself.
        if (m_stems && m_stems->active())
        {
            std::string st = m_stems->stem(w);
            if (!st.empty())
            {
                // A word that is its own stem is kept as the word alone, so the stem as a word finds it too.
                if (st != w && !m_words.docs(st, false).empty())
                {
                    deriv d;
                    d.words = {st};
                    d.typos = 1;
                    n.derivs.push_back(std::move(d));
                }
                st.insert(st.begin(), '\x01');
                if (!m_words.docs(st, false).empty())
                {
                    deriv d;
                    d.words = {st};
                    d.typos = 1;
                    n.derivs.push_back(std::move(d));
                }
            }
        }
        if (const auto it = m_s.synonyms.find(w); it != m_s.synonyms.end())
            for (const std::string& syn : it->second)
            {
                std::vector<std::string> ws;
                m_v.cutter->cut(syn, [&](const piece& p) {
                    if (p.kind == piece_kind::word && !p.lemma.empty())
                        ws.push_back(p.lemma);
                });
                if (ws.empty())
                    continue;
                deriv d;
                d.words = ws;
                n.derivs.push_back(std::move(d));
            }
    };
    for (uint32_t i = 0; i < m_q.terms.size(); ++i)
    {
        const qterm& t = m_q.terms[i];
        node n;
        n.first = n.last = i;
        n.phrase = t.phrase;
        if (t.phrase)
        {
            deriv d;
            d.words = t.words;
            d.exact = true;
            n.derivs.push_back(std::move(d));
            n.words = static_cast<uint32_t>(std::count_if(t.words.begin(), t.words.end(),
                                                          [](const std::string& s) { return !s.empty(); }));
            n.max_typo = 0;
        }
        else
        {
            const uint8_t b = budget(t.words[0]);
            derive(n, t.words[0], t.prefix, b);
            n.max_typo = b == 0 ? 1 : b;
        }
        fill(n);
        m_total_words += n.words;
        m_nodes.push_back(std::move(n));
    }
    // Joins of two and three neighbouring words, as one word.
    for (uint32_t i = 0; i < m_q.terms.size(); ++i)
        for (uint32_t len = 2; len <= 3 && i + len <= m_q.terms.size(); ++len)
        {
            bool ok = true;
            std::string joined;
            for (uint32_t k = i; k < i + len; ++k)
            {
                const qterm& t = m_q.terms[k];
                ok = ok && !t.phrase && (k == i || t.pos == m_q.terms[k - 1].pos + 1);
                joined += t.words[0];
            }
            if (!ok || joined.size() > 250)
                continue;
            node n;
            n.first = i;
            n.last = i + len - 1;
            n.words = len;
            n.base = static_cast<uint8_t>(len);
            const uint8_t b = budget(joined);
            const uint8_t mt = b > len - 1 ? static_cast<uint8_t>(b - (len - 1)) : 0;
            const bool prefix = m_q.terms[i + len - 1].prefix;
            deriv d;
            d.words = {joined};
            d.normal_only = true;
            n.derivs.push_back(d);
            if (prefix)
                m_words.each_word_from(joined, [&](const std::string& c) {
                    if (c.compare(0, joined.size(), joined) != 0 || n.derivs.size() > 1000)
                        return false;
                    if (c != joined)
                    {
                        deriv p;
                        p.words = {c};
                        p.normal_only = true;
                        p.prefix_of = true;
                        p.typed = joined;
                        n.derivs.push_back(p);
                    }
                    return true;
                });
            if (mt > 0)
            {
                const uint32_t first = first_cp(joined);
                typo_walk(m_words, joined, mt, prefix, [&](const std::string& c, uint32_t dist) {
                    if (dist == 0)
                        return true;
                    deriv t;
                    t.words = {c};
                    t.normal_only = true;
                    t.typos = static_cast<uint8_t>(first_cp(c) == first ? dist : 2);
                    if (t.typos <= mt)
                        n.derivs.push_back(t);
                    return n.derivs.size() < 200;
                });
            }
            n.max_typo = mt;
            fill(n);
            if (!n.any.empty())
                m_nodes.push_back(std::move(n));
        }
}

// The documents that hold every active term, through single words or joins of active neighbours.
bitmap searcher::match_set(const std::vector<bool>& active)
{
    const uint32_t n = static_cast<uint32_t>(m_q.terms.size());
    std::vector<bitmap> reach(n + 1);
    std::vector<bool> reached(n + 1, false);
    reach[0] = m_universe;
    reached[0] = true;
    for (uint32_t i = 0; i < n; ++i)
    {
        if (!reached[i])
            continue;
        if (!active[i])
        {
            reach[i + 1] = reached[i + 1] ? reach[i + 1] | reach[i] : reach[i];
            reached[i + 1] = true;
            continue;
        }
        for (const node& nd : m_nodes)
        {
            if (nd.first != i)
                continue;
            bool all = true;
            for (uint32_t k = nd.first; k <= nd.last; ++k)
                all = all && active[k];
            if (!all)
                continue;
            const bitmap got = reach[i] & nd.any;
            reach[nd.last + 1] = reached[nd.last + 1] ? reach[nd.last + 1] | got : got;
            reached[nd.last + 1] = true;
        }
    }
    return reached[n] ? reach[n] : bitmap{};
}

doc_match& searcher::match_of(ordinal o)
{
    if (!m_match_slot)
        m_match_slot.make(m_v.live.empty() ? 1 : static_cast<size_t>(m_v.live.max()) + 1);
    uint32_t& slot = m_match_slot[o];
    if (slot)
        return m_match_pool[slot - 1];
    m_match_pool.emplace_back();
    slot = static_cast<uint32_t>(m_match_pool.size());
    doc_match& m = m_match_pool.back();
    // One term, one node: its one words bucket, and the way through is the node at the document's typo level.
    if (m_nodes.size() == 1 && m_q.terms.size() == 1 && m_bucket_docs.size() == 1)
    {
        const node& nd = m_nodes[0];
        const uint32_t l = level_of(nd, o);
        if (l > 2 || !set_of(1).contains(o))
            return m;
        m.words_bucket = 0;
        if (m_active[0][0])
        {
            m.typo = nd.base + l;
            m.path.push_back({0u, static_cast<uint8_t>(l)});
        }
        return m;
    }
    for (size_t b = 0; b < m_bucket_docs.size(); ++b)
        if (set_of(b + 1).contains(o))
        {
            m.words_bucket = static_cast<int>(b);
            break;
        }
    if (m.words_bucket < 0)
        return m;
    const auto& active = m_active[static_cast<size_t>(m.words_bucket)];
    // The cheapest way through the active terms, by typos.
    const uint32_t n = static_cast<uint32_t>(m_q.terms.size());
    constexpr uint32_t inf = std::numeric_limits<uint32_t>::max() / 2;
    // On the stack for a query of up to sixteen terms (one keeps ten), as this runs once a document ranked.
    std::array<uint32_t, 17> cost_in;
    std::array<std::pair<int, uint8_t>, 17> from_in;
    std::vector<uint32_t> cost_out;
    std::vector<std::pair<int, uint8_t>> from_out;
    uint32_t* cost = cost_in.data();
    std::pair<int, uint8_t>* from = from_in.data();
    if (n + 1 > cost_in.size())
    {
        cost_out.resize(n + 1);
        from_out.resize(n + 1);
        cost = cost_out.data();
        from = from_out.data();
    }
    std::fill(cost, cost + n + 1, inf);
    std::fill(from, from + n + 1, std::pair<int, uint8_t>{-1, 0});
    cost[0] = 0;
    for (uint32_t i = 0; i < n; ++i)
    {
        if (cost[i] >= inf)
            continue;
        if (!active[i])
        {
            if (cost[i] < cost[i + 1])
            {
                cost[i + 1] = cost[i];
                from[i + 1] = {-2, 0};
            }
            continue;
        }
        for (size_t k = 0; k < m_nodes.size(); ++k)
        {
            const node& nd = m_nodes[k];
            if (nd.first != i)
                continue;
            bool all = true;
            for (uint32_t t = nd.first; t <= nd.last; ++t)
                all = all && active[t];
            if (!all)
                continue;
            const uint32_t l = level_of(nd, o);
            if (l > 2)
                continue;
            const uint32_t c = cost[i] + nd.base + l;
            if (c < cost[nd.last + 1])
            {
                cost[nd.last + 1] = c;
                from[nd.last + 1] = {static_cast<int>(k), static_cast<uint8_t>(l)};
            }
        }
    }
    m.typo = cost[n] >= inf ? 0 : cost[n];
    for (uint32_t at = n; at > 0;)
    {
        const auto [k, l] = from[at];
        if (k == -1)
            break;
        if (k == -2)
        {
            --at;
            continue;
        }
        m.path.push_back({static_cast<uint32_t>(k), l});
        at = m_nodes[static_cast<size_t>(k)].first;
    }
    m.path.reverse();
    return m;
}

const term_reach* searcher::reach_of(size_t node_index, uint8_t level)
{
    const node& nd = m_nodes[node_index];
    if (!bulk(node_index))
        return nullptr;
    const uint32_t qpos = m_q.terms[nd.first].pos;
    // The positions table proximity made of this node and level for the same documents holds the very pairs the walk
    // below would find (each derivation's first word, or its range): read from it, not walked a second time.
    if (const auto t = m_pos_tables.find(((static_cast<uint64_t>(node_index) << 3) | (uint64_t{level} << 1)) | scope_key());
        t != m_pos_tables.end())
    {
        const uint64_t key = ((static_cast<uint64_t>(node_index) << 2) | level) | scope_key();
        auto [it, made] = m_reach.try_emplace(key);
        term_reach& r = it->second;
        if (!made)
            return &r;
        const size_t count = m_v.live.empty() ? 1 : static_cast<size_t>(m_v.live.max()) + 1;
        r.weight.make(count);
        r.distance.make(count);
        for (const auto& [doc, pos] : t->second)
        {
            const uint32_t w = m_f.weight[pos_fid(pos)] + 1;
            uint32_t& kept_w = r.weight[doc];
            if (!kept_w || w < kept_w)
                kept_w = w;
            const uint32_t b = bucketed(pos_at(pos));
            const uint32_t dist = (b > qpos ? b - qpos : qpos - b) + 1;
            uint32_t& kept_d = r.distance[doc];
            if (!kept_d || dist < kept_d)
                kept_d = dist;
        }
        return &r;
    }
    // A table of least positions alone (a prefix at the query's start) is the same whatever documents it is for.
    bool scoped = false;
    for (const deriv& d : nd.derivs)
        scoped |= std::min<uint8_t>(d.typos, 2) == level && !(d.range && qpos == 0);
    const uint64_t key = ((static_cast<uint64_t>(node_index) << 2) | level) | (scoped ? scope_key() : 0);
    auto [it, made] = m_reach.try_emplace(key);
    term_reach& r = it->second;
    if (!made)
        return &r;
    const size_t count = m_v.live.empty() ? 1 : static_cast<size_t>(m_v.live.max()) + 1;
    r.weight.make(count);
    r.distance.make(count);
    for (const deriv& d : nd.derivs)
    {
        if (std::min<uint8_t>(d.typos, 2) != level)
            continue;
        size_t k = 0;
        while (d.words[k].empty())
            ++k;
        const auto take = [&](ordinal doc, uint32_t pos) {
            const uint32_t w = m_f.weight[pos_fid(pos)] + 1;
            uint32_t& kept_w = r.weight[doc];
            if (!kept_w || w < kept_w)
                kept_w = w;
            const uint32_t b = bucketed(pos_at(pos));
            const uint32_t dist = (b > qpos ? b - qpos : qpos - b) + 1;
            uint32_t& kept_d = r.distance[doc];
            if (!kept_d || dist < kept_d)
                kept_d = dist;
        };
        // A term at the query's start needs no more of a field than its least position: the prefix summaries have it.
        // Otherwise only the search's candidates are walked, the only documents ever ranked.
        if (d.range && qpos == 0)
            m_words.each_range_least_position(d.words[0], take);
        else if (d.range)
            m_words.each_range_position_in(d.words[0], scope(), take);
        else
            m_words.each_position_in(d.words[k], scope(), take);
    }
    return &r;
}

// (document, position) pairs grouped by document, stable: two counting passes over 16 bits of the document.  The
// table a range of words makes is long and only ever looked up by document (a document's positions are sorted after),
// where one std::sort of it was a fifth of a search as a person types.
static void group_by_doc(std::vector<std::pair<ordinal, uint32_t>>& t)
{
    if (t.size() < 4096)
    {
        std::sort(t.begin(), t.end());
        return;
    }
    std::vector<std::pair<ordinal, uint32_t>> tmp(t.size());
    std::vector<uint32_t> at(65536 + 1);
    for (const unsigned shift : {0u, 16u})
    {
        std::fill(at.begin(), at.end(), 0);
        for (const auto& x : t)
            ++at[((x.first >> shift) & 0xffff) + 1];
        for (size_t k = 1; k < at.size(); ++k)
            at[k] += at[k - 1];
        for (const auto& x : t)
            tmp[at[(x.first >> shift) & 0xffff]++] = x;
        t.swap(tmp);
    }
}

void searcher::positions_of(const node& n, uint8_t level, ordinal o, bool last_word, std::vector<uint32_t>& out)
{
    // A phrase or split stands where its first or its last word does.
    const auto word_of = [last_word](const deriv& d) -> const std::string& {
        size_t k = last_word ? d.words.size() - 1 : 0;
        while (d.words[k].empty())
            k = last_word ? k - 1 : k + 1;
        return d.words[k];
    };
    if (bulk(static_cast<size_t>(&n - m_nodes.data())))
    {
        const uint64_t key = ((static_cast<uint64_t>(&n - m_nodes.data()) << 3) | (uint64_t{level} << 1) | (last_word ? 1u : 0u)) |
                             scope_key();
        auto [it, made] = m_pos_tables.try_emplace(key);
        auto& t = it->second;
        if (made)
        {
            for (const deriv& d : n.derivs)
                if (std::min<uint8_t>(d.typos, 2) != level)
                    continue;
                else if (d.range)   // the candidates' positions alone: no other document is ranked
                    m_words.each_range_position_in(d.words[0], scope(),
                                                   [&t](ordinal doc, uint32_t pos) { t.emplace_back(doc, pos); });
                else
                    m_words.each_position_in(word_of(d), scope(),
                                             [&t](ordinal doc, uint32_t pos) { t.emplace_back(doc, pos); });
            group_by_doc(t);
        }
        for (auto at = std::lower_bound(t.begin(), t.end(), std::pair<ordinal, uint32_t>{o, 0}); at != t.end() && at->first == o;
             ++at)
            out.push_back(at->second);
        std::sort(out.begin(), out.end());
        return;
    }
    for (const deriv& d : n.derivs)
        if (std::min<uint8_t>(d.typos, 2) == level)
            m_words.positions(word_of(d), o, out);
    std::sort(out.begin(), out.end());
}

score_part searcher::rank_of(const std::string& rule, rule_kind kind, ordinal o, bool detail)
{
    score_part p;
    if (detail)
        p.key = rule;
    doc_match& m = match_of(o);
    m_scope_bucket = m.words_bucket;
    static const std::vector<bool> none;
    const std::vector<bool>& active = m_active.empty() ? none : m_active[static_cast<size_t>(std::max(0, m.words_bucket))];
    if (kind == rule_kind::words)
    {
        const uint32_t got = m_bucket_words.empty() ? 0 : m_bucket_words[static_cast<size_t>(std::max(0, m.words_bucket))];
        p.rank = got;
        p.max_rank = m_total_words;
        if (detail)
            p.json = "\"matchingWords\":" + std::to_string(got) + ",\"maxMatchingWords\":" + std::to_string(m_total_words);
        return p;
    }
    if (kind == rule_kind::typo)
    {
        // The most typos any way through the active terms could have, the same for every document of the bucket.
        const size_t bucket = static_cast<size_t>(std::max(0, m.words_bucket));
        if (m_typo_most.size() <= bucket)
            m_typo_most.resize(bucket + 1, -1);
        if (m_typo_most[bucket] < 0)
        {
        const uint32_t n = static_cast<uint32_t>(m_q.terms.size());
        std::vector<int64_t> most(n + 1, -1);
        most[0] = 0;
        for (uint32_t i = 0; i < n; ++i)
        {
            if (most[i] < 0)
                continue;
            if (!active[i])
            {
                most[i + 1] = std::max(most[i + 1], most[i]);
                continue;
            }
            for (const node& nd : m_nodes)
            {
                if (nd.first != i)
                    continue;
                bool all = true;
                for (uint32_t t = nd.first; t <= nd.last; ++t)
                    all = all && active[t];
                if (all)
                    most[nd.last + 1] = std::max(most[nd.last + 1], most[i] + nd.base + nd.max_typo);
            }
        }
        m_typo_most[bucket] = most[n] < 0 ? 0 : most[n];
        }
        const uint64_t max_typo = static_cast<uint64_t>(m_typo_most[bucket]);
        p.max_rank = max_typo + 1;
        p.rank = p.max_rank - std::min<uint64_t>(m.typo, max_typo);
        if (detail)
            p.json = "\"typoCount\":" + std::to_string(std::min<uint64_t>(m.typo, max_typo)) +
                 ",\"maxTypoCount\":" + std::to_string(max_typo);
        return p;
    }
    if (kind == rule_kind::proximity)
    {
        uint64_t cost = 0, pairs = 0;
        std::vector<uint32_t>& left = m_left;
        std::vector<uint32_t>& right = m_right;
        for (size_t k = 1; k < m.path.size(); ++k)
        {
            const node& a = m_nodes[m.path[k - 1].first];
            const node& b = m_nodes[m.path[k].first];
            // Terms with a dropped one between them are not near or far: they cost nothing.
            bool gap = false;
            for (uint32_t t = a.last + 1; t < b.first; ++t)
                gap = gap || !active[t];
            if (gap)
                continue;
            ++pairs;
            left.clear();
            right.clear();
            positions_of(a, m.path[k - 1].second, o, true, left);
            positions_of(b, m.path[k].second, o, false, right);
            uint32_t best = 3;
            if (m_s.proximity_by_attribute)
            {
                // Both sorted by field first: one walk finds a field they share.
                for (size_t i = 0, j = 0; i < left.size() && j < right.size() && best;)
                    if (pos_fid(left[i]) == pos_fid(right[j]))
                        best = 0;
                    else if (pos_fid(left[i]) < pos_fid(right[j]))
                        ++i;
                    else
                        ++j;
            }
            else
            {
                // Both sorted: a cost grows with the distance either way, so of the right positions only the nearest
                // after and the nearest before each left one can be the least -- one walk, not every pair.
                size_t j = 0;
                for (size_t i = 0; i < left.size() && best; ++i)
                {
                    const uint32_t l = left[i];
                    while (j < right.size() && right[j] <= l)
                        ++j;
                    if (j < right.size())
                        best = std::min(best, prox_cost(l, right[j]));
                    size_t before = j;
                    while (before > 0 && right[before - 1] == l)
                        --before;
                    if (before > 0)
                        best = std::min(best, prox_cost(l, right[before - 1]));
                }
            }
            cost += best;
        }
        p.max_rank = 1 + 3 * pairs;
        p.rank = p.max_rank - cost;
        return p;
    }
    if (kind == rule_kind::attribute_rank)
    {
        uint64_t cost = 0, max = 0;
        std::vector<uint32_t>& ps = m_ps;
        for (const auto& [k, l] : m.path)
        {
            const node& nd = m_nodes[k];
            max += uint64_t{m_f.max_weight} * nd.words;
            if (const term_reach* r = reach_of(k, l))
            {
                const uint32_t w = r->weight.get()[o];
                cost += uint64_t{w ? std::min(w - 1, m_f.max_weight) : m_f.max_weight} * nd.words;
                continue;
            }
            ps.clear();
            positions_of(nd, l, o, false, ps);
            uint32_t w = m_f.max_weight;
            for (const uint32_t pos : ps)
                w = std::min(w, m_f.weight[pos_fid(pos)]);
            cost += uint64_t{w} * nd.words;
        }
        p.max_rank = 1 + max;
        p.rank = p.max_rank - std::min(cost, max);
        return p;
    }
    if (kind == rule_kind::word_position)
    {
        uint64_t cost = 0, max = 0;
        std::vector<uint32_t>& ps = m_ps;
        for (const auto& [k, l] : m.path)
        {
            const node& nd = m_nodes[k];
            max += 10ull * nd.words;
            if (const term_reach* r = reach_of(k, l))
            {
                const uint32_t dist = r->distance.get()[o];
                uint64_t c = 10ull * nd.words;
                if (dist)
                {
                    uint64_t sum = 0;
                    for (uint32_t i = 0; i < nd.words; ++i)
                        sum += distance_cost(dist - 1 + i);
                    c = std::min(c, sum);
                }
                cost += c;
                continue;
            }
            ps.clear();
            positions_of(nd, l, o, false, ps);
            const uint32_t qpos = m_q.terms[nd.first].pos;
            uint64_t best = 10ull * nd.words;
            for (const uint32_t pos : ps)
            {
                const uint32_t b = bucketed(pos_at(pos));
                const uint32_t d = b > qpos ? b - qpos : qpos - b;
                uint64_t c = 0;
                for (uint32_t i = 0; i < nd.words; ++i)
                    c += distance_cost(d + i);
                best = std::min(best, c);
            }
            cost += best;
        }
        p.max_rank = 1 + max;
        p.rank = p.max_rank - std::min(cost, max);
        return p;
    }
    if (kind == rule_kind::exactness || kind == rule_kind::exact_field)
    {
        // A field that starts with the query's words, in order and as typed; all of it when its count is theirs.  The
        // words are the bucket's, made once a search, not once a document.
        const size_t tb = static_cast<size_t>(std::max(0, m.words_bucket));
        if (m_typed.size() <= tb)
            m_typed.resize(tb + 1);
        if (!m_typed[tb])
        {
            auto made = std::make_unique<std::vector<std::string>>();
            for (uint32_t t = 0; t < m_q.terms.size() && active[t]; ++t)
                for (const auto& w : m_q.terms[t].words)
                    made->push_back(w);
            m_typed[tb] = std::move(made);
        }
        const std::vector<std::string>& typed = *m_typed[tb];
        // Where a field starts with these words in order, and whether it is all of them.
        const auto match_type = [&](const std::vector<std::string>& exact) {
            const char* type = "noExactMatch";
            if (!exact.empty() && exact.size() <= 64)
            {
                // Per field, the words found at their place, one bit each; the document's segment found only for a
                // field that holds them all, to count its words.
                std::vector<uint32_t>& ps = m_exact_ps;
                auto& per_field = m_exact_fields;
                per_field.clear();
                uint64_t want = 0;
                for (size_t k = 0; k < exact.size(); ++k)
                {
                    if (exact[k].empty())
                        continue;
                    want |= uint64_t{1} << k;
                    if (!m_words.docs(exact[k], false).contains(o))
                        return type;
                    ps.clear();
                    m_words.positions(exact[k], o, ps);
                    for (const uint32_t pos : ps)
                        if (pos_at(pos) == bucketed(static_cast<uint32_t>(k)))
                        {
                            auto at = std::find_if(per_field.begin(), per_field.end(),
                                                   [&](const auto& f) { return f.first == pos_fid(pos); });
                            if (at == per_field.end())
                                at = per_field.insert(per_field.end(), {pos_fid(pos), 0});
                            at->second |= uint64_t{1} << k;
                        }
                }
                std::sort(per_field.begin(), per_field.end());
                size_t seg = 0, local = 0;
                bool located = false;
                for (const auto& [fid, got] : per_field)
                {
                    if ((got & want) != want)
                        continue;
                    if (!located && !(located = m_v.locate(o, seg, local)))
                        break;
                    uint32_t count = 0xffff;
                    for (const uint32_t x : m_v.segs[seg]->fields_of(local))
                        if ((x >> 16) == fid)
                            count = x & 0xffff;
                    if (count == exact.size() && count <= 30)
                    {
                        type = "exactMatch";
                        break;
                    }
                    type = "matchesStart";
                }
            }
            else if (!exact.empty())
            {
                size_t seg = 0, local = 0;
                if (m_v.locate(o, seg, local))
                {
                    const segment& s = *m_v.segs[seg];
                    std::vector<uint32_t> ps;
                    std::map<uint16_t, std::vector<bool>> per_field;
                    for (size_t k = 0; k < exact.size(); ++k)
                    {
                        if (exact[k].empty())
                            continue;
                        // A word the document does not hold has no position in it: no search for one.
                        if (!m_words.docs(exact[k], false).contains(o))
                            break;
                        ps.clear();
                        m_words.positions(exact[k], o, ps);
                        for (const uint32_t pos : ps)
                            if (pos_at(pos) == bucketed(static_cast<uint32_t>(k)))
                            {
                                auto& v = per_field[pos_fid(pos)];
                                v.resize(exact.size(), false);
                                v[k] = true;
                            }
                    }
                    for (const auto& [fid, got] : per_field)
                    {
                        bool all = true;
                        for (size_t k = 0; k < exact.size(); ++k)
                            all = all && (exact[k].empty() || got[k]);
                        if (!all)
                            continue;
                        uint32_t count = 0xffff;
                        for (const uint32_t x : s.fields_of(local))
                            if ((x >> 16) == fid)
                                count = x & 0xffff;
                        if (count == exact.size() && count <= 30)
                        {
                            type = "exactMatch";
                            break;
                        }
                        type = "matchesStart";
                    }
                }
            }
            return type;
        };
        const char* type = match_type(typed);
        // The field rule takes a one-word query's synonyms as typed too, as Typesense counts an exact match.
        if (kind == rule_kind::exact_field && std::strcmp(type, "exactMatch") != 0 && m_q.terms.size() == 1 &&
            !m_nodes.empty() && active[0])
            for (const deriv& d : m_nodes[0].derivs)
                if (d.typos == 0 && !d.prefix_of && !d.range && !d.exact && !d.words.empty() &&
                    std::strcmp(match_type(d.words), "exactMatch") == 0)
                {
                    type = "exactMatch";
                    break;
                }
        // The field rule knows only a field that is the query whole, and every other document alike.
        if (kind == rule_kind::exact_field)
        {
            p.rank = std::strcmp(type, "exactMatch") == 0 ? 2 : 1;
            p.max_rank = 2;
            if (detail)
                p.json = std::string("\"matchType\":\"") + (p.rank == 2 ? "exactMatch" : "noExactMatch") + "\"";
            return p;
        }
        if (std::strcmp(type, "exactMatch") == 0 || std::strcmp(type, "matchesStart") == 0)
        {
            p.rank = std::strcmp(type, "exactMatch") == 0 ? 3 : 2;
            p.max_rank = 3;
            if (detail)
                p.json = std::string("\"matchType\":\"") + type + "\"";
            return p;
        }
        // How many terms the document holds as typed.
        uint64_t got = 0, all = 0;
        for (uint32_t t = 0; t < m_q.terms.size(); ++t)
        {
            if (!active[t])
                continue;
            const node& nd = m_nodes[t];
            all += nd.words;
            const deriv& d = nd.derivs.front();
            // Read in place: a copy here was a bitmap made and freed for each document ranked.
            const bitmap& b = d.words.size() > 1 ? nd.level[0] : m_words.docs(d.words[0], false);
            if (b.contains(o))
                got += nd.words;
        }
        // ExactAttribute's bucket merged with ExactWords' rank.
        p.rank = (1 - 1) * (all + 1) + got + 1;
        p.max_rank = 3 * (all + 1);
        if (detail)
            p.json = "\"matchType\":\"noExactMatch\",\"matchingWords\":" + std::to_string(got) +
                 ",\"maxMatchingWords\":" + std::to_string(all);
        return p;
    }
    return p;
}

bool searcher::parse_rules(search_error& err)
{
    // Query sort first understood, then put where `sort` stands among the ranking rules.
    std::vector<std::string> sort_rules;
    std::set<std::string> sorted_fields;
    bool geo_used = false;
    for (const std::string& s : m_r.sort)
    {
        const size_t colon = s.rfind(':');
        const std::string field = colon == std::string::npos ? s : s.substr(0, colon);
        const std::string dir = colon == std::string::npos ? "" : s.substr(colon + 1);
        if (colon == std::string::npos || (dir != "asc" && dir != "desc"))
        {
            err = {"invalid_search_sort", "Invalid syntax for the sort parameter: expected expression ending by `:asc` "
                                          "or `:desc`, found `" + s + "`."};
            return false;
        }
        sort_spec sp;
        sp.asc = dir == "asc";
        if (field.rfind("_geoPoint(", 0) == 0 && field.back() == ')')
        {
            const std::string args = field.substr(10, field.size() - 11);
            const size_t comma = args.find(',');
            const auto num = [](std::string a, double& d) {
                a.erase(0, a.find_first_not_of(' '));
                a.erase(a.find_last_not_of(' ') + 1);
                return std::from_chars(a.data(), a.data() + a.size(), d).ec == std::errc{};
            };
            if (comma == std::string::npos || !num(args.substr(0, comma), sp.lat) || !num(args.substr(comma + 1), sp.lng))
            {
                err = {"invalid_search_sort", "Invalid syntax for the sort parameter: expected expression ending by "
                                              "`:asc` or `:desc`, found `" + s + "`."};
                return false;
            }
            if (geo_used)
                continue;
            geo_used = true;
            sp.geo = true;
            sp.field = "_geo";
            char lab[96];
            std::snprintf(lab, sizeof lab, "_geoPoint(%s, %s):%s", fmt_double(sp.lat).c_str(),
                          fmt_double(sp.lng).c_str(), sp.asc ? "asc" : "desc");
            sp.label = lab;
        }
        else
        {
            sp.field = field;
            sp.label = s;
        }
        bool sortable = false;
        for (const auto& a : m_s.sortable)
            sortable = sortable || pattern_matches(a, sp.field);
        if (!sortable)
        {
            std::string list;
            std::vector<std::string> names = m_s.sortable;
            std::sort(names.begin(), names.end());
            for (size_t i = 0; i < names.size(); ++i)
                list += (i ? ", " : "") + names[i];
            err = {"invalid_search_sort",
                   "Index `" + m_uid + "`: Attribute `" + sp.field + "` is not sortable. " +
                       (names.empty() ? std::string("This index does not have configured sortable attributes.")
                                      : "Available sortable attributes are: `" + list + "`.")};
            return false;
        }
        if (!sorted_fields.insert(sp.field).second)
            continue;
        sort_rules.push_back("sort:" + std::to_string(m_sorts.size()));
        m_sorts.push_back(sp);
    }
    bool has_sort = false;
    for (const auto& r : m_s.ranking_rules)
        has_sort = has_sort || r == "sort";
    if (!m_r.sort.empty() && !has_sort)
    {
        err = {"invalid_search_sort", "Index `" + m_uid + "`: You must specify where `sort` is listed in the "
                                                          "rankingRules setting to use the sort parameter at search time."};
        return false;
    }
    bool words_added = false;
    std::set<std::string> kinds;
    for (const std::string& r : m_s.ranking_rules)
    {
        const bool relevancy = r == "words" || r == "typo" || r == "proximity" || r == "attribute" ||
                               r == "attributeRank" || r == "wordPosition" || r == "exactness" ||
                               r == "x-socketley-exactField";
        if (m_placeholder && relevancy)
            continue;
        if (relevancy && m_r.strategy == matching::all && r == "words")
            continue;
        if (!m_placeholder && relevancy && r != "words" && !words_added && m_r.strategy != matching::all)
        {
            m_rules.push_back("words");
            kinds.insert("words");
            words_added = true;
        }
        if (r == "words")
        {
            if (!words_added)
            {
                m_rules.push_back("words");
                kinds.insert("words");
                words_added = true;
            }
            continue;
        }
        if (r == "sort")
        {
            for (const auto& s : sort_rules)
                m_rules.push_back(s);
            continue;
        }
        if (r == "attribute")
        {
            if (!kinds.count("attributeRank") && !kinds.count("wordPosition"))
            {
                m_rules.push_back("attribute");
                kinds.insert("attribute");
            }
            continue;
        }
        if (relevancy)
        {
            if ((r == "attributeRank" || r == "wordPosition") && kinds.count("attribute"))
                continue;
            if (kinds.insert(r).second)
                m_rules.push_back(r);
            continue;
        }
        // field:asc / field:desc
        const size_t colon = r.rfind(':');
        if (colon == std::string::npos)
            continue;
        const std::string field = r.substr(0, colon);
        if (!sorted_fields.insert(field).second)
            continue;
        sort_spec sp;
        sp.field = field;
        sp.asc = r.substr(colon + 1) == "asc";
        sp.label = r;
        m_rules.push_back("sort:" + std::to_string(m_sorts.size()));
        m_sorts.push_back(sp);
    }
    return true;
}

void searcher::emit(std::span<ordinal> docs, std::vector<score_part>& stack)
{
    // Ties in ordinal order; a group the quick paths made is in it already (a sort of it was 40 % of a query).
    if (!std::is_sorted(docs.begin(), docs.end()))
        std::sort(docs.begin(), docs.end());
    for (const ordinal o : docs)
    {
        if (m_out.size() >= m_need)
            return;
        if (m_r.score_threshold && global_score(stack) < *m_r.score_threshold)
        {
            m_stop = true;
            return;
        }
        if (m_r.recheck && !m_r.recheck(o))
            continue;
        if (const view::value_column* dc = m_distinct_col.get(); dc && o + 1 < dc->off.size())
        {
            bool clash = false;
            for (uint32_t k = dc->off[o]; k < dc->off[o + 1]; ++k)
                clash = clash || m_distinct_seen[dc->ids[k]];
            if (clash)
            {
                ++m_distinct_dropped;
                continue;
            }
            for (uint32_t k = dc->off[o]; k < dc->off[o + 1]; ++k)
                m_distinct_seen[dc->ids[k]] = 1;
        }
        m_out.push_back({o, stack});
    }
}

void searcher::take_by_sums(const std::vector<costed>& terms, uint64_t max, const std::string& rule_name, size_t rule,
                            std::vector<score_part>& stack)
{
    if (terms.empty() || std::any_of(terms.begin(), terms.end(), [](const costed& c) { return c.empty(); }))
        return;
    // Every way of the terms' costs, by their sum, best first: one group a sum.
    std::map<uint64_t, std::vector<std::vector<size_t>>> sums;
    std::vector<size_t> pick(terms.size(), 0);
    for (;;)
    {
        uint64_t sum = 0;
        for (size_t t = 0; t < terms.size(); ++t)
            sum += terms[t][pick[t]].first;
        sums[std::min(sum, max)].push_back(pick);
        size_t t = 0;
        while (t < terms.size() && ++pick[t] == terms[t].size())
            pick[t++] = 0;
        if (t == terms.size())
            break;
    }
    for (const auto& [sum, ways] : sums)
    {
        if (m_stop || m_out.size() >= m_need)
            break;
        // A group of one term's one cost is that term's set as it is; else each way's intersection, the first
        // moved into the group, not copied.
        const bitmap* as_is = nullptr;
        bitmap g;
        bool any = false;
        for (const auto& way : ways)
        {
            if (terms.size() == 1 && ways.size() == 1)
            {
                as_is = &terms[0][way[0]].second;
                break;
            }
            bitmap one = terms.size() == 1 ? terms[0][way[0]].second : terms[0][way[0]].second & terms[1][way[1]].second;
            for (size_t t = 2; t < terms.size() && !one.empty(); ++t)
                one &= terms[t][way[t]].second;
            if (!any)
                g = std::move(one);
            else
                g |= one;
            any = true;
        }
        const bitmap& group = as_is ? *as_is : g;
        if (group.empty())
            continue;
        score_part part;
        part.key = rule_name;
        part.max_rank = 1 + max;
        part.rank = part.max_rank - sum;
        descend(group, std::move(part), rule, stack);
    }
}

bool searcher::levels_of(const bitmap& here, size_t k, const std::string& word, bool range,
                         std::vector<level_words>& out, size_t max_words)
{
    const node& nd = m_nodes[k];
    // A few documents ranked one by one cost less than any word's groups made for them (a keystroke whose exact
    // words leave the page short, its typo level a few dozen documents: W5's +25 % CPU a keystroke).
    if (here.size() < 512)
        return false;
    uint64_t seen = 0;
    for (uint8_t l = 0; l < 3; ++l)
    {
        bitmap d = nd.level[l] & here;
        if (d.empty())
            continue;
        seen += d.size();
        level_words one;
        one.level = l;
        one.whole = d.size() == here.size();
        uint64_t words_docs = 0;
        // A word's groups to be made: as many entries as it has (a document each, counted from its postings' bounds,
        // no set of its documents made to count them), none where they are kept already.
        const auto cost = [&](const std::string& w, bool) {
            if (!m_words.groups_kept(w))
                words_docs += m_words.entries_of(w);
        };
        if (l == 0)
        {
            one.words.emplace_back(word, range);
            one.lasts.push_back(word);
        }
        else
            for (const deriv& dv : nd.derivs)
            {
                if (std::min<uint8_t>(dv.typos, 2) != l)
                    continue;
                if (dv.range || dv.words.empty())
                    return false;
                // A split or a phrase stands where its first word does and is near by its last, as positions_of()
                // takes it.
                size_t f = 0, e = dv.words.size() - 1;
                while (f < dv.words.size() && dv.words[f].empty())
                    ++f;
                while (e > f && dv.words[e].empty())
                    --e;
                if (f >= dv.words.size())
                    return false;
                one.words.emplace_back(dv.words[f], false);
                one.lasts.push_back(dv.words[e]);
                cost(dv.words[f], dv.normal_only);
                if (e != f)
                    cost(dv.words[e], dv.normal_only);
            }
        if (one.words.empty() || one.words.size() > max_words)
            return false;
        // A level's groups are made from all its words' entries, ranking one by one only from those of the set:
        // worth it where the words to be made hold not many more than the set does.
        if (l > 0 && words_docs > 4 * d.size())
            return false;
        one.docs = std::move(d);
        out.push_back(std::move(one));
    }
    // The levels are disjoint: every document at one of them.
    return seen == here.size();
}

searcher::costed searcher::first_hit(const bitmap& here, std::vector<std::pair<uint64_t, const bitmap*>> sets,
                                     uint64_t most)
{
    std::stable_sort(sets.begin(), sets.end(), [](const auto& x, const auto& y) { return x.first < y.first; });
    std::map<uint64_t, bitmap> m;
    bitmap rest = here;
    for (const auto& [cost, b] : sets)
    {
        if (cost >= most || rest.empty())
            break;
        bitmap g = *b & rest;
        if (g.empty())
            continue;
        rest -= g;
        bitmap& slot = m[cost];
        if (slot.empty())
            slot = std::move(g);
        else
            slot |= g;
    }
    if (!rest.empty())
    {
        bitmap& slot = m[most];
        if (slot.empty())
            slot = std::move(rest);
        else
            slot |= rest;
    }
    costed out;
    for (auto& [cost, g] : m)
        out.emplace_back(cost, std::move(g));
    return out;
}

bool searcher::typo_by_levels(const bitmap& here, const std::vector<size_t>& nodes, const std::string& rule_name,
                              size_t rule, std::vector<score_part>& stack)
{
    const doc_match& m = match_of(here.min());
    (void)rank_of(rule_name, rule_kind::typo, here.min(), false);   // the bucket's most typos, made once
    const size_t bucket = static_cast<size_t>(std::max(0, m.words_bucket));
    const uint64_t most = bucket < m_typo_most.size() ? static_cast<uint64_t>(std::max<int64_t>(0, m_typo_most[bucket])) : 0;
    // Every document at level 0 of every node (as typed, the usual page): one group, the set itself, none made.
    bool all0 = true;
    uint64_t base = 0;
    for (const size_t k : nodes)
    {
        all0 = all0 && m_nodes[k].level[0].and_size(here) == here.size();
        base += m_nodes[k].base;
    }
    if (all0)
    {
        score_part part;
        part.key = rule_name;
        part.max_rank = 1 + most;
        part.rank = part.max_rank - std::min(base, most);
        descend(here, std::move(part), rule, stack);
        return true;
    }
    std::vector<costed> terms;
    for (const size_t k : nodes)
    {
        const node& nd = m_nodes[k];
        costed c;
        uint64_t seen = 0;   // the levels are disjoint: their sizes add up to every document's
        for (uint8_t l = 0; l < 3; ++l)
            if (bitmap g = nd.level[l] & here; !g.empty())
            {
                seen += g.size();
                c.emplace_back(uint64_t{nd.base} + l, std::move(g));
            }
        if (seen != here.size())
            return false;
        terms.push_back(std::move(c));
    }
    take_by_sums(terms, most, rule_name, rule, stack);
    return true;
}

// The quick paths of a rule over documents given as a set (every one of them, ascending): groups made from the
// words buckets, the typo levels and the groups each segment keeps instead of a rank for each document.  False where
// none applies, the caller then ranking document by document.
bool searcher::quick(const bitmap& here, size_t rule, std::vector<score_part>& stack)
{
    if (here.empty())
        return true;
    const std::string& r = m_rules[rule];
    const bool legacy = r == "attribute";
    const rule_kind kind = kind_of(r);
    // A bucket of the first term alone, as typed (a search's first keystrokes; the last bucket of "the daily breeze"):
    // the attribute and place rules take its documents grouped by rank, which each segment keeps, best first until
    // the page is full -- not every document's rank made from every position of the word (and those under it).
    // (Each group in ordinal order, as ties keep the order they came in: so only for documents that came ascending.)
    // A bucket of the first k terms alone, plain: typo by the nodes' levels; then, for documents at level 0 of each,
    // proximity (each next pair), attribute and place from the groups each segment keeps, combined best first until
    // the page is full ("the a" as one types: some 860,000 documents).
    if (!legacy && (kind == rule_kind::typo || kind == rule_kind::proximity || kind == rule_kind::attribute_rank ||
                    kind == rule_kind::word_position))
        if (const run_terms* run = run_of(bucket_now()); run && true)
        {
            if (kind == rule_kind::typo && !run->joined)
            {
                if (typo_by_levels(here, run->nodes, r, rule, stack))
                    return true;
            }
            else if (kind == rule_kind::typo)
            {
                // The documents at level 0 of every term first, by the quick paths; the rest document by document.
                const bitmap& all = here;
                bitmap first = all;
                for (const size_t k : run->nodes)
                    first &= m_nodes[k].level[0];
                if (!first.empty())
                    descend(first, rank_of(r, kind, first.min(), true), rule, stack);
                if (m_stop || m_out.size() >= m_need)
                    return true;
                std::vector<ordinal> rest = (all - first).to_vector();
                if (rest.empty())
                    return true;
                const int was = m_in_bucket;
                m_in_bucket = -2;   // no quick path for these
                bucket_sort(rest, rule, stack);
                m_in_bucket = was;
                return true;
            }
            else if (all_level0(here, run->nodes))
            {
                // Per term its documents by cost, disjoint, a last group of the most for those in none.  Sets that are
                // disjoint already (a document's least weight, a pair's least cost) are met with the documents as they
                // are; others (a word's places, a document at several) take each document at the first that has it.
                // The remainder is made only where the groups leave documents out.
                using sets_of = std::vector<const std::pair<uint32_t, bitmap>*>;
                const auto by_cost = [&](const sets_of& sets, const auto& cost, uint64_t most, bool disjoint) {
                    std::map<uint64_t, bitmap> m;
                    const auto put = [&](uint64_t c, bitmap&& g) {
                        bitmap& slot = m[std::min(c, most)];
                        if (slot.empty())
                            slot = std::move(g);
                        else
                            slot |= g;
                    };
                    uint64_t covered = 0;
                    if (disjoint)
                    {
                        for (const auto* p : sets)
                            if (bitmap g = p->second & here; !g.empty())
                            {
                                covered += g.size();
                                put(cost(p->first), std::move(g));
                            }
                        if (covered < here.size())
                        {
                            bitmap rest = here;
                            for (const auto& [c, g] : m)
                                rest -= g;
                            if (!rest.empty())
                                put(most, std::move(rest));
                        }
                    }
                    else
                    {
                        bitmap rest = here;
                        for (const auto* p : sets)
                        {
                            bitmap g = p->second & rest;
                            if (g.empty())
                                continue;
                            rest -= g;
                            put(cost(p->first), std::move(g));
                            if (rest.empty())
                                break;
                        }
                        if (!rest.empty())
                            put(most, std::move(rest));
                    }
                    costed out;
                    for (auto& [c, g] : m)
                        out.emplace_back(c, std::move(g));
                    return out;
                };
                std::vector<costed> terms;
                uint64_t max = 0;
                if (kind == rule_kind::proximity)
                {
                    for (size_t t = 0; t + 1 < run->t.size(); ++t)
                    {
                        const pair_sets& ps = m_words.pair_costs(run->t[t].word, run->t[t + 1].word, run->t[t + 1].range);
                        // The costs' sets are disjoint: met with the documents as they are, cost 3 for the rest.
                        costed c;
                        uint64_t covered = 0;
                        for (uint64_t k = 0; k < 3; ++k)
                            if (bitmap g = ps.cost[k] & here; !g.empty())
                            {
                                covered += g.size();
                                c.emplace_back(k, std::move(g));
                            }
                        if (covered < here.size())
                        {
                            bitmap rest = here;
                            for (const auto& [k, g] : c)
                                rest -= g;
                            c.emplace_back(3, std::move(rest));
                        }
                        terms.push_back(std::move(c));
                        max += 3;
                    }
                }
                else if (kind == rule_kind::attribute_rank)
                {
                    for (const lone_term& one : run->t)
                    {
                        const lone_term* t = &one;
                        sets_of sets;
                        for (const auto& p : m_words.prefix_ranks(t->word, t->range).weight)
                            sets.push_back(&p);
                        terms.push_back(by_cost(sets, [&](uint32_t w) { return uint64_t{std::min(w, m_f.max_weight)}; },
                                                m_f.max_weight, true));
                        max += m_f.max_weight;
                    }
                }
                else
                {
                    for (uint32_t qpos = 0; qpos < run->t.size(); ++qpos)
                    {
                        const lone_term* t = &run->t[qpos];
                        // A document's place cost is that of its nearest place to the term's in the query: its places
                        // taken nearest first, each document at the first it has.
                        sets_of near;
                        for (const auto& p : m_words.term_places(t->word, t->range).at)
                            near.push_back(&p);
                        std::stable_sort(near.begin(), near.end(), [&](const auto* x, const auto* y) {
                            const uint32_t dx = x->first > qpos ? x->first - qpos : qpos - x->first;
                            const uint32_t dy = y->first > qpos ? y->first - qpos : qpos - y->first;
                            return dx < dy;
                        });
                        terms.push_back(by_cost(near, [qpos](uint32_t b) {
                            return uint64_t{distance_cost(b > qpos ? b - qpos : qpos - b)};
                        }, 10, false));
                        max += 10;
                    }
                }
                // Too many ways of the costs to join (four words and more, many places): document by document.
                size_t ways = 1;
                for (const costed& c : terms)
                    ways = std::min<size_t>(ways * std::max<size_t>(c.size(), 1), 1u << 20);
                if (ways <= 4096)
                {
                    take_by_sums(terms, max, r, rule, stack);
                    return true;
                }
            }
            else if (!run->joined)
            {
                // Documents at a typo level of the terms ("where" and "were" for "wehre", "played" for "plaed"): the
                // same groups, a term's from the kept groups of every word of the document's level, each document at
                // the best of them, as positions_of() takes a level's words together.  A level of a phrase, a split
                // or a range past level 0, or of more words than are worth their groups, is ranked document by
                // document.  (The W4 typo queries' 26,000-80,000 candidates were each ranked from their positions.)
                std::vector<std::vector<level_words>> lv(run->t.size());
                bool ok = true;
                for (size_t t = 0; ok && t < run->t.size(); ++t)
                    ok = levels_of(here, run->nodes[t], run->t[t].word, run->t[t].range, lv[t], 64);
                // A kept set within the levels' documents (the set itself where they are all of `here`).
                std::deque<bitmap> owned;
                const auto within = [&](const bitmap& b, const level_words& a, const level_words* c) -> const bitmap* {
                    if (a.whole && (!c || c->whole))
                        return &b;
                    bitmap g = b & a.docs;
                    if (c && !c->whole)
                        g &= c->docs;
                    if (g.empty())
                        return nullptr;
                    owned.push_back(std::move(g));
                    return &owned.back();
                };
                using sets_by = std::vector<std::pair<uint64_t, const bitmap*>>;
                const auto first_hit = [&](sets_by sets, uint64_t most) { return searcher::first_hit(here, std::move(sets), most); };
                std::vector<costed> terms;
                uint64_t max = 0;
                if (ok && kind == rule_kind::proximity)
                {
                    for (size_t t = 0; ok && t + 1 < run->t.size(); ++t)
                    {
                        sets_by sets;
                        size_t pairs = 0;
                        for (const level_words& a : lv[t])
                            for (const level_words& b : lv[t + 1])
                            {
                                if (!ok || (!a.whole && !b.whole && !a.docs.intersects(b.docs)))
                                    continue;
                                pairs += a.words.size() * b.words.size();
                                // A pair onto a start's range walks every word under it: the level-0 word's alone is
                                // worth that (one pair), each of a typo level's words is not ("define a": 160 ms).
                                const bool onto_range = std::any_of(b.words.begin(), b.words.end(),
                                                                    [](const auto& w) { return w.second; });
                                if (pairs > 256 || (onto_range && a.level > 0))
                                {
                                    ok = false;
                                    continue;
                                }
                                for (const std::string& lw : a.lasts)
                                    for (const auto& [rw, rr] : b.words)
                                    {
                                        const pair_sets& ps = m_words.pair_costs(lw, rw, rr);
                                        for (uint64_t k = 0; k < 3; ++k)
                                            if (const bitmap* g = within(ps.cost[k], a, &b))
                                                sets.emplace_back(k, g);
                                    }
                            }
                        terms.push_back(first_hit(std::move(sets), 3));
                        max += 3;
                    }
                }
                else if (ok && kind == rule_kind::attribute_rank)
                {
                    for (size_t t = 0; t < run->t.size(); ++t)
                    {
                        sets_by sets;
                        for (const level_words& a : lv[t])
                            for (const auto& [w, range] : a.words)
                                for (const auto& p : m_words.prefix_ranks(w, range).weight)
                                    if (const bitmap* g = within(p.second, a, nullptr))
                                        sets.emplace_back(std::min(p.first, m_f.max_weight), g);
                        terms.push_back(first_hit(std::move(sets), m_f.max_weight));
                        max += m_f.max_weight;
                    }
                }
                else if (ok)
                {
                    for (uint32_t qpos = 0; qpos < run->t.size(); ++qpos)
                    {
                        sets_by sets;
                        for (const level_words& a : lv[qpos])
                            for (const auto& [w, range] : a.words)
                                for (const auto& p : m_words.term_places(w, range).at)
                                    if (const bitmap* g = within(p.second, a, nullptr))
                                        sets.emplace_back(distance_cost(p.first > qpos ? p.first - qpos : qpos - p.first), g);
                        terms.push_back(first_hit(std::move(sets), 10));
                        max += 10;
                    }
                }
                size_t ways = 1;
                for (const costed& c : terms)
                    ways = std::min<size_t>(ways * std::max<size_t>(c.size(), 1), 1u << 20);
                if (ok && ways <= 4096)
                {
                    take_by_sums(terms, max, r, rule, stack);
                    return true;
                }
            }
        }
    // A bucket of one term alone: no pair to be near, and its typos by the node's levels.
    if ((kind == rule_kind::typo || kind == rule_kind::proximity) && !legacy)
        if (const lone_term* one = lone(bucket_now()); one && true)
        {
            if (kind == rule_kind::typo && typo_by_levels(here, {one->node}, r, rule, stack))
                return true;
            if (kind == rule_kind::proximity)
            {
                descend(here, rank_of(r, kind, here.min(), true), rule, stack);
                return true;
            }
        }
    // The exactness rule over a bucket of the first k words alone, each typed as one word: a field holding the k-th at
    // place k for every k (exactly them where the field is that long, a few documents, looked at one by one), and the
    // rest by how many of the words they hold as typed -- the groups as rank_of() scores them, from sets.
    if (kind == rule_kind::exactness && !legacy)
        if (const run_terms* run = run_of(bucket_now()); run && all_level0(here, run->nodes))
        {
            const size_t k = run->t.size();
            bool one_word = k <= 16;
            for (size_t t = 0; t < k && one_word; ++t)
                one_word = m_q.terms[t].words.size() == 1 && !m_q.terms[t].words[0].empty() && m_nodes[t].words == 1 &&
                           !m_nodes[t].derivs.empty() && m_nodes[t].derivs.front().words.size() == 1;
            if (one_word)
            {
                std::vector<const start_sets*> starts;
                std::vector<const bitmap*> typed;
                for (size_t t = 0; t < k; ++t)
                {
                    starts.push_back(&m_words.word_starts(m_q.terms[t].words[0]));
                    typed.push_back(&m_words.docs(m_q.terms[t].words[0], false));
                }
                // Per field the documents with every word at its place; exact where that field is k words long.
                bitmap start, exact;
                for (const auto& [key0, first] : starts[0]->at)
                {
                    if ((key0 & 0xff) != 0)
                        continue;
                    const uint16_t fid = static_cast<uint16_t>(key0 >> 8);
                    bitmap in = first & here;
                    for (size_t t = 0; t < k && !in.empty(); ++t)
                    {
                        const bitmap* at = starts[t]->of(fid, static_cast<uint32_t>(t));
                        in = at ? (t ? in & *at : in) & *typed[t] : bitmap();
                    }
                    if (in.empty())
                        continue;
                    start |= in;
                    // Exact where that field is k words long: the documents of that length, as a set.
                    if (const bitmap* len = m_words.field_lengths().of(fid, static_cast<uint32_t>(k)))
                        exact |= in & *len;
                }
                start -= exact;
                const auto take = [&](const bitmap& g, uint64_t rank, uint64_t max_rank) {
                    if (g.empty() || m_stop || m_out.size() >= m_need)
                        return;
                    score_part part;
                    part.key = r;
                    part.rank = rank;
                    part.max_rank = max_rank;
                    descend(g, std::move(part), rule, stack);
                };
                take(exact, 3, 3);
                take(start, 2, 3);
                // The rest by how many words they hold as typed (the first derivation of each term's node).
                bitmap rest = here - exact - start;
                std::vector<bitmap> by_got(k + 1);
                std::vector<std::pair<bitmap, size_t>> parts{{rest, 0}};
                for (size_t t = 0; t < k; ++t)
                {
                    const deriv& d = m_nodes[t].derivs.front();
                    const bitmap& holds = m_words.docs(d.words[0], false);
                    std::vector<std::pair<bitmap, size_t>> next;
                    for (auto& [b, got] : parts)
                    {
                        bitmap yes = b & holds;
                        bitmap no = b - yes;
                        if (!yes.empty())
                            next.emplace_back(std::move(yes), got + 1);
                        if (!no.empty())
                            next.emplace_back(std::move(no), got);
                    }
                    parts = std::move(next);
                }
                for (auto& [b, got] : parts)
                    by_got[got] |= b;
                for (size_t got = k + 1; got-- > 0;)
                    take(by_got[got], got + 1, 3 * (k + 1));
                return true;
            }
        }
    // The exactness rule over a bucket of one word alone, typed as one word: a field that is the word alone, a field
    // that starts with it, the word as typed, and none -- the groups as rank_of() scores them, from sets.
    if (kind == rule_kind::exactness && !legacy)
        if (const lone_term* one = lone(bucket_now()); one && true &&
                                                       m_q.terms[0].words.size() == 1 && !m_q.terms[0].words[0].empty())
        {
            const std::string& w = m_q.terms[0].words[0];
            const bitmap& typed = m_words.docs(w, false);
            const bitmap* at0 = nullptr;   // the word at a field's start (a field alone is one of them)
            for (const auto& [b, set] : m_words.term_places(w, false).at)
                if (b == 0)
                    at0 = &set;
            static const bitmap none;
            const bitmap& start = at0 ? *at0 : none;
            const uint64_t ranks[4][2] = {{3, 3}, {2, 3}, {2, 6}, {1, 6}};   // (rank, max) as rank_of() gives them
            // Each group made from the sets as it is reached, none once the page is full, no copy of the documents.
            for (int g = 0; g < 4 && !m_stop && m_out.size() < m_need; ++g)
            {
                bitmap group;
                if (g == 0)
                    group = m_words.alone_in_field(w) & typed & here;
                else if (g == 1)
                    group = (start & typed & here) - m_words.alone_in_field(w);
                else if (g == 2)
                    group = (typed & here) - start;
                else
                    group = here - typed;
                if (group.empty())
                    continue;
                score_part part;
                part.key = r;
                part.rank = ranks[g][0];
                part.max_rank = ranks[g][1];
                descend(group, std::move(part), rule, stack);
            }
            return true;
        }
    if ((kind == rule_kind::attribute_rank || kind == rule_kind::word_position) && !legacy)
        if (const lone_term* one = lone(bucket_now()); one && true)
            if (all_level0(here, {one->node}))
        {
            const prefix_rank_sets& sets = m_words.prefix_ranks(one->word, one->range);
            const bool attr = kind == rule_kind::attribute_rank;
            const auto& by = attr ? sets.weight : sets.place;
            const node& nd = m_nodes[one->node];
            const uint64_t max = attr ? uint64_t{m_f.max_weight} * nd.words : 10ull * nd.words;
            const auto cost = [&](uint32_t v) -> uint64_t {
                if (attr)
                    return std::min<uint64_t>(uint64_t{std::min(v, m_f.max_weight)} * nd.words, max);
                uint64_t sum = 0;
                for (uint32_t i = 0; i < nd.words; ++i)
                    sum += distance_cost(v - 1 + i);
                return std::min(sum, max);
            };
            const auto take = [&](const bitmap& g, uint64_t c) {
                if (g.empty() || m_stop || m_out.size() >= m_need)
                    return;
                score_part part;
                part.key = r;
                part.max_rank = 1 + max;
                part.rank = part.max_rank - c;
                descend(g, std::move(part), rule, stack);
            };
            // The groups are disjoint (a document's least weight, its least place): each met with the documents as
            // they are, no copy of them made to take the groups out of.
            uint64_t covered = 0;
            for (size_t k = 0; k < by.size() && !m_stop && m_out.size() < m_need;)
            {
                // Values of one cost are one group.
                const uint64_t c = cost(by[k].first);
                bitmap g = by[k].second & here;
                size_t e = k + 1;
                while (e < by.size() && cost(by[e].first) == c)
                    g |= by[e++].second & here;
                k = e;
                covered += g.size();
                take(g, c);
            }
            // A candidate with no searchable place under the start (none, as candidates go) ranks last.
            if (covered < here.size() && !m_stop && m_out.size() < m_need)
            {
                bitmap rest = here;
                for (const auto& [v, b] : by)
                    rest -= b;
                take(rest, max);
            }
            return true;
        }
    // The same for a bucket of one word alone whose documents are at its typo levels ("inter" for "intern", "enter"):
    // each level's words' kept groups, each document at the best of them.
    if ((kind == rule_kind::attribute_rank || kind == rule_kind::word_position) && !legacy)
        if (const lone_term* one = lone(bucket_now()); one && m_nodes[one->node].words == 1)
        {
            std::vector<level_words> lv;
            if (levels_of(here, one->node, one->word, one->range, lv, 150))
            {
                const bool attr = kind == rule_kind::attribute_rank;
                const uint64_t max = attr ? uint64_t{m_f.max_weight} : 10;
                std::deque<bitmap> owned;
                std::vector<std::pair<uint64_t, const bitmap*>> sets;
                for (const level_words& a : lv)
                    for (const auto& [w, range] : a.words)
                    {
                        const prefix_rank_sets& kept = m_words.prefix_ranks(w, range);
                        for (const auto& [v, b] : attr ? kept.weight : kept.place)
                        {
                            const uint64_t c = attr ? std::min<uint64_t>(std::min(v, m_f.max_weight), max)
                                                    : std::min<uint64_t>(distance_cost(v - 1), max);
                            if (a.whole)
                                sets.emplace_back(c, &b);
                            else if (bitmap g = b & a.docs; !g.empty())
                            {
                                owned.push_back(std::move(g));
                                sets.emplace_back(c, &owned.back());
                            }
                        }
                    }
                for (auto& [c, g] : first_hit(here, std::move(sets), max))
                {
                    if (m_stop || m_out.size() >= m_need)
                        break;
                    score_part part;
                    part.key = r;
                    part.max_rank = 1 + max;
                    part.rank = part.max_rank - c;
                    descend(g, std::move(part), rule, stack);
                }
                return true;
            }
        }
    // The words rule over every candidate: its groups are the words buckets, disjoint and best first, so they are
    // taken in turn until the page is full -- not every candidate ranked a document at a time (a query of "the" and
    // rarer words had some 800,000 to rank, while the page came from its first bucket alone).
    if (kind == rule_kind::words && !legacy && !m_bucket_docs.empty() && here.size() == m_universe.size())
    {
        for (size_t b = 0; b < m_bucket_docs.size() && !m_stop && m_out.size() < m_need; ++b)
        {
            if (m_bucket_docs[b].empty())
                continue;
            const int was = m_in_bucket;
            m_in_bucket = static_cast<int>(b);
            descend(m_bucket_docs[b], rank_of(r, kind, m_bucket_docs[b].min(), true), rule, stack);
            m_in_bucket = was;
        }
        return true;
    }
    // The typo rule over every candidate of one term: its groups are the term's typo levels, disjoint, fewer typos
    // first (levels whose cost the bucket's most typos caps alike are one group), taken in turn until the page is full.
    if (kind == rule_kind::typo && !legacy && m_nodes.size() == 1 && m_q.terms.size() == 1 && m_bucket_docs.size() == 1 &&
        !m_active.empty() && !m_active[0].empty() && m_active[0][0] && here.size() == m_universe.size())
    {
        const node& nd = m_nodes[0];
        const bitmap lv[3] = {nd.level[0] & m_bucket_docs[0], nd.level[1] & m_bucket_docs[0], nd.level[2] & m_bucket_docs[0]};
        if (lv[0].size() + lv[1].size() + lv[2].size() == here.size())
        {
            (void)rank_of(r, kind, here.min(), false);   // the bucket's most typos, made once
            const uint64_t most = static_cast<uint64_t>(std::max<int64_t>(0, m_typo_most[0]));
            const auto cost = [&](size_t l) { return std::min<uint64_t>(nd.base + l, most); };
            for (size_t l = 0; l < 3 && !m_stop && m_out.size() < m_need;)
            {
                bitmap g = lv[l];
                size_t e = l + 1;
                while (e < 3 && cost(e) == cost(l))
                    g |= lv[e++];
                l = e;
                if (g.empty())
                    continue;
                descend(g, rank_of(r, kind, g.min(), true), rule, stack);
            }
            return true;
        }
    }
    return false;
}

bool searcher::may_quick(rule_kind kind, size_t n)
{
    if (kind != rule_kind::words && kind != rule_kind::typo && kind != rule_kind::proximity &&
        kind != rule_kind::attribute_rank && kind != rule_kind::word_position && kind != rule_kind::exactness)
        return false;
    const int b = bucket_now();
    return n == m_universe.size() || lone(b) || run_of(b);
}

// A group of documents as a set, ranked by the rules from `rule` on: by the quick paths where they apply, the page
// taken from the set where no rule is left, and only otherwise made a list of every document of it.  (A first
// keystroke's groups are hundreds of thousands of documents, each made a list at every rule for a page of twenty.)
void searcher::bucket_sort_set(const bitmap& g, size_t rule, std::vector<score_part>& stack)
{
    if (m_stop || m_out.size() >= m_need || g.empty())
        return;
    // Past the deadline, a threshold, a page further on, distinct values or a recheck: bucket_sort() takes them.
    const bool late = m_r.deadline_ns && std::chrono::duration_cast<std::chrono::nanoseconds>(
                                             std::chrono::steady_clock::now().time_since_epoch())
                                                 .count() > m_r.deadline_ns;
    const bool simple = !late && !m_r.score_threshold && !m_r.show_score && !m_r.show_details && !m_r.recheck &&
                        m_r.offset == 0 && !m_distinct_col;
    if (simple && rule >= m_rules.size())
    {
        m_seen += g.size();
        std::vector<ordinal> chunk;
        chunk.reserve(std::min<uint64_t>(g.size(), 4096));
        g.each([&](uint32_t o) {
            chunk.push_back(o);
            if (chunk.size() < 4096)
                return true;
            emit(chunk, stack);
            chunk.clear();
            return !m_stop && m_out.size() < m_need;
        });
        if (!chunk.empty() && !m_stop && m_out.size() < m_need)
            emit(chunk, stack);
        return;
    }
    if (simple && rule < m_rules.size() && m_rules[rule].rfind("sort:", 0) != 0)
    {
        const std::string& r = m_rules[rule];
        const rule_kind kind = kind_of(r);
        if (r != "attribute" && constant_rule(kind))
        {
            descend(g, rank_of(r, kind, g.min(), true), rule, stack);
            return;
        }
        if (may_quick(kind, g.size()) && quick(g, rule, stack))
            return;
    }
    std::vector<ordinal> docs = g.to_vector();
    m_hint = {docs.data(), docs.size(), &g};
    bucket_sort(docs, rule, stack);
    m_hint = {};
}

void searcher::bucket_sort(std::span<ordinal> docs, size_t rule, std::vector<score_part>& stack)
{
    if (m_stop || m_out.size() >= m_need || docs.empty())
        return;
    // Past the deadline: the rest as it stands, unranked.
    if (m_r.deadline_ns &&
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count() >
            m_r.deadline_ns)
    {
        m_cut = true;
        m_seen += docs.size();
        emit(docs, stack);
        return;
    }
    if (m_r.score_threshold && !stack.empty() && global_score(stack) < *m_r.score_threshold)
    {
        m_stop = true;
        return;
    }
    const bool distinct = m_distinct_col != nullptr;
    // A whole bucket before the requested page needs no order inside it.
    if (!distinct && !m_r.score_threshold && !m_r.show_score && !m_r.show_details && !m_r.recheck &&
        m_seen + docs.size() <= m_r.offset && m_out.size() + docs.size() <= m_r.offset)
    {
        m_seen += docs.size();
        for (const ordinal o : docs)
        {
            if (m_out.size() >= m_need)
                break;
            m_out.push_back({o, stack});
        }
        return;
    }
    if (rule >= m_rules.size())
    {
        m_seen += docs.size();
        emit(docs, stack);
        return;
    }
    const std::string& r = m_rules[rule];
    // Each document's rank by this rule, then the buckets best first.
    struct ranked
    {
        ordinal o;
        score_part p;
    };
    std::vector<ranked> all;
    if (r.rfind("sort:", 0) == 0)
    {
        all.reserve(docs.size());
        const sort_spec& sp = m_sorts[std::stoul(r.substr(5))];
        if (!sp.geo)
        {
            // Each document's place by the field's value column, which the view makes once a field: a number's or a
            // string's place among the field's values, the least a document holds ascending and the greatest
            // descending, numbers before strings before none.  No table of the index a search, no value formatted but a
            // bucket's that is ranked, and only as many documents put in order as the page takes.
            const auto vals_held = m_v.values_ref(sp.field, false);
            const auto& vals = *vals_held;
            const auto col = m_v.column_ref(sp.field);
            const uint32_t numbers = static_cast<uint32_t>(vals.numbers.size());
            const uint32_t strings = static_cast<uint32_t>(vals.strings.size());
            constexpr uint32_t none = std::numeric_limits<uint32_t>::max();
            std::vector<std::pair<uint32_t, uint32_t>> order;   // a document's place, and where it stands in `docs`
            order.reserve(docs.size());
            for (uint32_t at = 0; at < docs.size(); ++at)
            {
                const ordinal o = docs[at];
                uint32_t number = none, string = none;
                if (static_cast<size_t>(o) + 1 < col->off.size())
                    for (uint32_t k = col->off[o]; k < col->off[o + 1]; ++k)
                    {
                        const uint32_t id = col->ids[k];
                        uint32_t& held = id < numbers ? number : string;
                        held = held == none ? id : sp.asc ? std::min(held, id) : std::max(held, id);
                    }
                uint32_t place = none;
                if (number != none)
                    place = sp.asc ? number : numbers - 1 - number;
                else if (string != none)
                    place = numbers + (sp.asc ? string - numbers : strings - 1 - (string - numbers));
                order.push_back({place, at});
            }
            // The first of them in order, the rest only if the page reaches them.
            const size_t want = m_need > m_out.size() ? m_need - m_out.size() : 0;
            size_t sorted_to = std::min(order.size(), std::max<size_t>(want * 2, 256));
            if (order.size() > sorted_to * 4)
                std::partial_sort(order.begin(), order.begin() + static_cast<ptrdiff_t>(sorted_to), order.end());
            else
            {
                std::sort(order.begin(), order.end());
                sorted_to = order.size();
            }
            const auto sort_rest = [&] {
                std::sort(order.begin() + static_cast<ptrdiff_t>(sorted_to), order.end());
                sorted_to = order.size();
            };
            std::vector<ordinal> group;
            size_t i = 0;
            while (i < order.size() && !m_stop && m_out.size() < m_need)
            {
                if (i >= sorted_to)
                    sort_rest();
                size_t j = i + 1;
                for (;;)
                {
                    // A bucket that reaches the end of what is in order may go on past it.
                    if (j == sorted_to && sorted_to < order.size())
                        sort_rest();
                    if (j >= order.size() || order[j].first != order[i].first)
                        break;
                    ++j;
                }
                group.clear();
                for (size_t k = i; k < j; ++k)
                    group.push_back(docs[order[k].second]);
                score_part head;
                head.key = sp.label;
                head.relevancy = false;
                head.sortable.ascending = sp.asc;
                const uint32_t place = order[i].first;
                if (place == none)
                {
                    head.sortable.k = hit::part::kind::sort_missing;
                    head.json = "\"value\":null";
                }
                else if (place < numbers)
                {
                    head.sortable.k = hit::part::kind::sort_number;
                    head.sortable.number = vals.numbers[sp.asc ? place : numbers - 1 - place];
                    head.json = "\"value\":" + fmt_double(head.sortable.number);
                }
                else
                {
                    head.sortable.k = hit::part::kind::sort_string;
                    head.sortable.text = vals.strings[sp.asc ? place - numbers : strings - 1 - (place - numbers)];
                    head.json = "\"value\":" + json::quote(head.sortable.text);
                }
                stack.push_back(std::move(head));
                bucket_sort(group, rule + 1, stack);
                stack.pop_back();
                i = j;
            }
            return;
        }
        for (const ordinal o : docs)
        {
            ranked x{o, {}};
            x.p.key = sp.label;
            x.p.relevancy = false;
            x.p.sortable.ascending = sp.asc;
            {
                size_t s = 0, l = 0;
                double dist = -1;
                if (m_v.locate(o, s, l))
                {
                    const segment& seg = *m_v.segs[s];
                    const auto gp = seg.geo_points();
                    const segment::geo_set& gs = *gp;
                    const auto it = std::lower_bound(gs.geo_doc.begin(), gs.geo_doc.end(), o);
                    if (it != gs.geo_doc.end() && *it == o)
                    {
                        const size_t g = static_cast<size_t>(it - gs.geo_doc.begin());
                        dist = geo::haversine_m(sp.lat, sp.lng, gs.geo_lat[g], gs.geo_lng[g]);
                    }
                }
                if (dist < 0)
                {
                    x.p.sortable.k = hit::part::kind::sort_missing;
                    x.p.json = "\"value\":null,\"distance\":null";
                }
                else
                {
                    x.p.sortable.k = hit::part::kind::geo;
                    x.p.sortable.number = std::round(dist * 1000) / 1000;
                    x.p.json = "\"value\":{\"lat\":" + fmt_double(sp.lat) + ",\"lng\":" + fmt_double(sp.lng) +
                               "},\"distance\":" + fmt_double(x.p.sortable.number);
                }
            }
            all.push_back(std::move(x));
        }
        // Sorted by place, so the ranked records themselves never move.
        std::vector<uint32_t> order(all.size());
        std::iota(order.begin(), order.end(), 0u);
        std::stable_sort(order.begin(), order.end(), [&](uint32_t x, uint32_t y) {
            const ranked& a = all[x];
            const ranked& b = all[y];
            const auto ka = a.p.sortable.k, kb = b.p.sortable.k;
            const auto group = [](hit::part::kind k) {
                return k == hit::part::kind::sort_missing ? 2 : k == hit::part::kind::sort_string ? 1 : 0;
            };
            if (group(ka) != group(kb))
                return group(ka) < group(kb);
            if (ka == hit::part::kind::sort_missing)
                return false;
            if (ka == hit::part::kind::sort_string)
                return sp.asc ? a.p.sortable.text < b.p.sortable.text : a.p.sortable.text > b.p.sortable.text;
            return sp.asc ? a.p.sortable.number < b.p.sortable.number : a.p.sortable.number > b.p.sortable.number;
        });
        size_t i = 0;
        while (i < all.size() && !m_stop && m_out.size() < m_need)
        {
            const score_part& head = all[order[i]].p;
            size_t j = i + 1;
            while (j < all.size() && all[order[j]].p.sortable.k == head.sortable.k &&
                   all[order[j]].p.sortable.number == head.sortable.number && all[order[j]].p.sortable.text == head.sortable.text)
                ++j;
            for (size_t k = i; k < j; ++k)
                docs[k] = all[order[k]].o;
            stack.push_back(head);
            bucket_sort(docs.subspan(i, j - i), rule + 1, stack);
            stack.pop_back();
            i = j;
        }
        return;
    }
    const bool legacy = r == "attribute";
    const rule_kind kind = kind_of(r);
    // A rule that ranks every document of this query alike is one bucket, ranked once for its details.
    if (!legacy && constant_rule(kind))
    {
        stack.push_back(rank_of(r, kind, docs.front(), true));
        bucket_sort(docs, rule + 1, stack);
        stack.pop_back();
        return;
    }
    // The quick paths, over the documents as a set (quick() below).
    if (may_quick(kind, docs.size()) && std::is_sorted(docs.begin(), docs.end()))
    {
        bitmap storage;
        if (quick(here_of(docs, storage), rule, stack))
            return;
    }
    struct lite
    {
        ordinal o;
        uint64_t rank, max_rank;
    };
    std::vector<lite> ranks;
    ranks.reserve(docs.size());
    m_ranking = docs.size();
    const bool one_term = m_nodes.size() == 1 && m_q.terms.size() == 1 && m_bucket_docs.size() == 1 &&
                          (kind == rule_kind::attribute_rank || kind == rule_kind::word_position);
    const term_reach* one_reach[4] = {};
    if (one_term)
        m_scope_bucket = 0;   // the one bucket, as match_of() gives every document ranked here
    if (one_term)
        for (uint8_t l = 0; l < 3; ++l)
            if (!m_nodes[0].level[l].empty())
                one_reach[l] = reach_of(0, l);
    // The legacy rule's details are its own per document, two scores; the others' follow from rank and maximum.
    std::vector<std::string> legacy_json;
    for (const ordinal o : docs)
    {
        if (legacy)
        {
            static const std::string attribute_rank = "attributeRank", word_position = "wordPosition";
            const score_part a = rank_of(attribute_rank, rule_kind::attribute_rank, o, false),
                             w = rank_of(word_position, rule_kind::word_position, o, false);
            ranks.push_back({o, (a.rank - 1) * w.max_rank + w.rank, a.max_rank * w.max_rank});
            const double as = static_cast<double>(a.rank) / static_cast<double>(a.max_rank);
            const double ws = static_cast<double>(w.rank) / static_cast<double>(w.max_rank);
            legacy_json.push_back("\"attributeRankingOrderScore\":" + fmt_double(as) + ",\"queryWordDistanceScore\":" +
                                  fmt_double(ws));
        }
        else if (const term_reach* reach = one_term ? one_reach[std::min<uint32_t>(level_of(m_nodes[0], o), 3)] : nullptr)
        {
            // One term ranked in bulk: its rank read straight from the per-document arrays, as rank_of() reads it.
            const node& nd = m_nodes[0];
            if (kind == rule_kind::attribute_rank)
            {
                const uint64_t max = uint64_t{m_f.max_weight} * nd.words;
                const uint32_t w = reach->weight.get()[o];
                const uint64_t cost = uint64_t{w ? std::min(w - 1, m_f.max_weight) : m_f.max_weight} * nd.words;
                ranks.push_back({o, 1 + max - std::min(cost, max), 1 + max});
            }
            else
            {
                const uint64_t max = 10ull * nd.words;
                const uint32_t dist = reach->distance.get()[o];
                uint64_t c = max;
                if (dist)
                {
                    uint64_t sum = 0;
                    for (uint32_t i = 0; i < nd.words; ++i)
                        sum += distance_cost(dist - 1 + i);
                    c = std::min(c, sum);
                }
                ranks.push_back({o, 1 + max - std::min(c, max), 1 + max});
            }
        }
        else
        {
            const score_part x = rank_of(r, kind, o, false);
            ranks.push_back({o, x.rank, x.max_rank});
        }
    }
    // Best first: the highest rank; ties keep their order.  Sorted by place, so the ranks themselves never move; ranks
    // of one maximum, small, by counting.
    std::vector<uint32_t> order(ranks.size());
    bool one_max = true;
    for (const lite& x : ranks)
        one_max = one_max && x.max_rank == ranks.front().max_rank && x.rank <= x.max_rank;
    if (one_max && ranks.front().max_rank <= 4096)
    {
        std::vector<uint32_t> at(ranks.front().max_rank + 2, 0);
        for (const lite& x : ranks)
            ++at[ranks.front().max_rank - x.rank + 1];
        for (size_t k = 1; k < at.size(); ++k)
            at[k] += at[k - 1];
        for (uint32_t k = 0; k < ranks.size(); ++k)
            order[at[ranks.front().max_rank - ranks[k].rank]++] = k;
    }
    else
    {
    std::iota(order.begin(), order.end(), 0u);
    std::stable_sort(order.begin(), order.end(), [&ranks](uint32_t x, uint32_t y) {
        const lite& a = ranks[x];
        const lite& b = ranks[y];
        // Ranks of different maxima compare as scores.
        return static_cast<double>(a.rank) * static_cast<double>(b.max_rank) >
               static_cast<double>(b.rank) * static_cast<double>(a.max_rank);
    });
    }
    size_t i = 0;
    while (i < ranks.size() && !m_stop && m_out.size() < m_need)
    {
        const lite& head = ranks[order[i]];
        size_t j = i + 1;
        while (j < ranks.size() && ranks[order[j]].rank == head.rank && ranks[order[j]].max_rank == head.max_rank &&
               (!legacy || legacy_json[order[j]] == legacy_json[order[i]]))
            ++j;
        for (size_t k = i; k < j; ++k)
            docs[k] = ranks[order[k]].o;
        // The details are the bucket's alone: rendered for its head, where every document ranked without them.
        if (legacy)
        {
            score_part part;
            part.key = "attribute";
            part.rank = head.rank;
            part.max_rank = head.max_rank;
            part.json = legacy_json[order[i]];
            stack.push_back(std::move(part));
        }
        else
            stack.push_back(rank_of(r, kind, head.o, true));
        bucket_sort(docs.subspan(i, j - i), rule + 1, stack);
        stack.pop_back();
        i = j;
    }
}

bool searcher::constant_rule(rule_kind kind) const
{
    switch (kind)
    {
        case rule_kind::words:
            return m_bucket_docs.size() <= 1;
        case rule_kind::typo:
            // No way through costs a typo: no node is reached by one, nor costs one by being a join.
            for (const node& nd : m_nodes)
                if (nd.base != 0 || !nd.level[1].empty() || !nd.level[2].empty())
                    return false;
            return true;
        case rule_kind::proximity:
            return m_q.terms.size() <= 1;
        default:
            return false;
    }
}

// ---- rendering ----

bool displayed(const index_settings& s, std::string_view name)
{
    for (const auto& d : s.displayed)
        if (pattern_matches(d, name))
            return true;
    return false;
}

bool wanted(const std::vector<std::string>& fields, std::string_view name)
{
    for (const auto& f : fields)
        if (f == "*" || pattern_matches(f, name) || (name.size() < f.size() && f.compare(0, name.size(), name) == 0 &&
                                                     f[name.size()] == '.'))
            return true;
    return false;
}

// A copy of `v` with only what `keep` keeps of its fields, a nested object cut to what is asked below it.
jvalue cut_doc(const jvalue& v, const std::string& prefix, const std::function<bool(const std::string&)>& keep,
               const std::function<bool(const std::string&)>& below)
{
    jvalue out;
    out.k = jvalue::kind::object;
    for (const auto& [name, value] : v.members)
    {
        const std::string path = prefix.empty() ? name : prefix + "." + name;
        if (keep(path))
            out.members.emplace_back(name, value);
        else if (value.k == jvalue::kind::object && below(path))
        {
            jvalue sub = cut_doc(value, path, keep, below);
            if (!sub.members.empty())
                out.members.emplace_back(name, std::move(sub));
        }
    }
    return out;
}


struct span
{
    size_t start, len;
};

// Where a text's tokens match the query: byte spans, and the word numbers they fall on.
void find_matches(const text_cutter& cut, const matcher& m, std::string_view text, std::vector<span>& out,
                  std::vector<size_t>* word_at = nullptr, std::vector<piece>* pieces_out = nullptr)
{
    std::vector<piece> ps;
    cut.cut_into(text, ps);
    std::vector<size_t> words;   // indexes into ps of words
    for (size_t i = 0; i < ps.size(); ++i)
        if (ps[i].kind == piece_kind::word && !ps[i].lemma.empty())
            words.push_back(i);
    std::vector<bool> used(words.size(), false);
    for (const auto& ph : m.phrases)
    {
        if (ph.empty())
            continue;
        for (size_t w = 0; w + ph.size() <= words.size(); ++w)
        {
            bool all = true;
            for (size_t k = 0; k < ph.size() && all; ++k)
                all = ph[k].empty() || ps[words[w + k]].lemma == ph[k];
            if (!all)
                continue;
            const piece& a = ps[words[w]];
            const piece& b = ps[words[w + ph.size() - 1]];
            out.push_back({a.start, b.start + b.len - a.start});
            if (word_at)
                word_at->push_back(w);
            for (size_t k = 0; k < ph.size(); ++k)
                used[w + k] = true;
        }
    }
    for (size_t w = 0; w < words.size(); ++w)
    {
        if (used[w])
            continue;
        const piece& p = ps[words[w]];
        if (m.whole.count(p.lemma))
        {
            out.push_back({p.start, p.len});
            if (word_at)
                word_at->push_back(w);
            continue;
        }
        for (const auto& pre : m.prefixes)
            if (p.lemma.size() >= pre.size() && p.lemma.compare(0, pre.size(), pre) == 0)
            {
                // The typed prefix only: as many characters of what was written as the prefix has.
                const size_t chars = text::chars(pre);
                const std::string_view orig = text.substr(p.start, p.len);
                size_t bytes = 0, seen = 0;
                while (bytes < orig.size() && seen < chars)
                {
                    ++bytes;
                    while (bytes < orig.size() && (static_cast<unsigned char>(orig[bytes]) & 0xc0) == 0x80)
                        ++bytes;
                    ++seen;
                }
                out.push_back({p.start, bytes});
                if (word_at)
                    word_at->push_back(w);
                break;
            }
    }
    std::vector<size_t> order(out.size());
    for (size_t i = 0; i < order.size(); ++i)
        order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) { return out[a].start < out[b].start; });
    std::vector<span> so;
    std::vector<size_t> sw;
    for (const size_t i : order)
    {
        so.push_back(out[i]);
        if (word_at)
            sw.push_back((*word_at)[i]);
    }
    out = std::move(so);
    if (word_at)
        *word_at = std::move(sw);
    if (pieces_out)
        *pieces_out = std::move(ps);
}

std::string highlight_text(std::string_view text, const std::vector<span>& ms, size_t from, size_t to,
                           const std::string& pre, const std::string& post, bool mark)
{
    std::string out;
    size_t at = from;
    if (mark)
        for (const span& s : ms)
        {
            if (s.start < from || s.start + s.len > to || s.start < at)
                continue;
            out.append(text.substr(at, s.start - at));
            out += pre;
            out.append(text.substr(s.start, s.len));
            out += post;
            at = s.start + s.len;
        }
    out.append(text.substr(at, to - at));
    return out;
}

// A text cropped to `n` words around its best matches, and highlighted where asked.
std::string crop_text(const text_cutter& cut, const matcher& m, std::string_view text, size_t n, bool mark,
                      const search_request& r)
{
    std::vector<span> ms;
    std::vector<size_t> at;
    std::vector<piece> ps;
    find_matches(cut, m, text, ms, &at, &ps);
    std::vector<size_t> words;
    for (size_t i = 0; i < ps.size(); ++i)
        if (ps[i].kind == piece_kind::word && !ps[i].lemma.empty())
            words.push_back(i);
    if (words.size() <= n || n == 0)
        return highlight_text(text, ms, 0, text.size(), r.pre_tag, r.post_tag, mark);
    const auto is_word = [&](size_t i) {
        return ps[i].kind == piece_kind::word || ps[i].kind == piece_kind::stop_word;
    };
    // The window of n words holding the most matches, the first such; with none, the text's start.
    size_t lo_piece = 0, hi_piece = 0;
    bool matched = false;
    if (!at.empty())
    {
        size_t best = 0, best_n = 0;
        for (size_t i = 0; i < at.size(); ++i)
        {
            size_t k = i;
            while (k < at.size() && at[k] < at[i] + n)
                ++k;
            if (k - i > best_n)
            {
                best_n = k - i;
                best = i;
            }
        }
        const size_t lo = at[best];
        size_t hi = lo;
        for (size_t i = best; i < at.size() && at[i] < lo + n; ++i)
            hi = at[i];
        lo_piece = words[lo];
        hi_piece = words[hi];
        matched = true;
    }
    size_t in_matches = 0;
    if (matched)
        for (size_t i = lo_piece; i <= hi_piece; ++i)
            in_matches += is_word(i) ? 1 : 0;
    size_t from = 0, to = text.size();
    if (matched && in_matches > n)
    {
        // A match longer than the window (a phrase): its first n words.
        size_t left = n, i = lo_piece;
        for (; i < ps.size() && left; ++i)
            left -= is_word(i) ? 1 : 0;
        from = ps[lo_piece].start;
        to = ps[i - 1].start + ps[i - 1].len;
    }
    else
    {
        // Grown from the matches as Meilisearch's crop_bounds grows it: toward a word before a separator, past
        // separators of one kind on both sides at once (the right one only while words remain, so no separator
        // ends the window), toward the soft side of a hard separator, a word before, then a word after.
        size_t remaining = matched ? n - in_matches : n;
        // Pieces before the window counting down from `before` (none at 0), after it counting up from `after`.
        size_t before = matched ? lo_piece : 0, after = matched ? hi_piece + 1 : 0;
        const auto sep_kind = [&](size_t i) { return ps[i].kind; };
        while (remaining > 0)
        {
            const bool can_before = before > 0, can_after = after < ps.size();
            if (can_before && can_after)
            {
                const bool wb = is_word(before - 1), wa = is_word(after);
                if (!wb && !wa)
                {
                    if (sep_kind(before - 1) == sep_kind(after))
                    {
                        --before;
                        if (remaining > 1)
                            ++after;
                    }
                    else if (sep_kind(before - 1) == piece_kind::hard_separator)
                        ++after;
                    else
                        --before;
                }
                else if (wb && !wa)
                {
                    --before;
                    --remaining;
                }
                else if (!wb && wa)
                {
                    ++after;
                    --remaining;
                }
                else
                {
                    --before;
                    --remaining;
                    if (remaining > 0)
                    {
                        ++after;
                        --remaining;
                    }
                }
            }
            else if (can_before)
            {
                --before;
                if (is_word(before))
                    --remaining;
            }
            else if (can_after)
            {
                if (is_word(after))
                    --remaining;
                ++after;
            }
            else
                break;
        }
        from = before > 0 ? ps[before - 1].start + ps[before - 1].len : 0;
        to = after < ps.size() ? ps[after].start : text.size();
    }
    std::string out;
    if (from > 0)
        out += r.crop_marker;
    out += highlight_text(text, ms, from, to, r.pre_tag, r.post_tag, mark);
    if (to < text.size())
        out += r.crop_marker;
    return out;
}

void format_value(const text_cutter& cut, const matcher& m, const jvalue& v, bool mark, size_t crop,
                  const search_request& r, std::string& out)
{
    switch (v.k)
    {
        case jvalue::kind::string:
            json::quote_into(out, crop ? crop_text(cut, m, v.s, crop, mark, r)
                                       : (mark ? [&] {
                                             std::vector<span> ms;
                                             find_matches(cut, m, v.s, ms);
                                             return highlight_text(v.s, ms, 0, v.s.size(), r.pre_tag, r.post_tag, true);
                                         }()
                                               : v.s));
            break;
        case jvalue::kind::number:
        {
            const std::string t = number_text(v.s);
            json::quote_into(out, crop || mark ? [&] {
                std::vector<span> ms;
                if (mark)
                    find_matches(cut, m, t, ms);
                return highlight_text(t, ms, 0, t.size(), r.pre_tag, r.post_tag, mark);
            }()
                                               : t);
            break;
        }
        case jvalue::kind::array:
            out += '[';
            for (size_t i = 0; i < v.items.size(); ++i)
            {
                if (i)
                    out += ',';
                format_value(cut, m, v.items[i], mark, crop, r, out);
            }
            out += ']';
            break;
        case jvalue::kind::object:
            out += '{';
            for (size_t i = 0; i < v.members.size(); ++i)
            {
                if (i)
                    out += ',';
                json::quote_into(out, v.members[i].first);
                out += ':';
                format_value(cut, m, v.members[i].second, mark, crop, r, out);
            }
            out += '}';
            break;
        default: write_json(out, v);
    }
}

void collect_positions(const text_cutter& cut, const matcher& m, const jvalue& v, const std::string& path,
                       std::map<std::string, std::string>& out, int index, const index_settings& s)
{
    switch (v.k)
    {
        case jvalue::kind::string:
        case jvalue::kind::number:
        {
            const std::string t = v.k == jvalue::kind::number ? number_text(v.s) : v.s;
            std::vector<span> ms;
            find_matches(cut, m, t, ms);
            if (ms.empty())
                return;
            std::string list;
            for (const span& sp : ms)
            {
                if (!list.empty())
                    list += ',';
                list += "{\"start\":" + std::to_string(sp.start) + ",\"length\":" + std::to_string(sp.len);
                if (index >= 0)
                    list += ",\"indices\":[" + std::to_string(index) + "]";
                list += '}';
            }
            out[path] = "[" + list + "]";
            return;
        }
        case jvalue::kind::array:
            for (size_t i = 0; i < v.items.size(); ++i)
                collect_positions(cut, m, v.items[i], path, out, static_cast<int>(i), s);
            return;
        case jvalue::kind::object:
            for (const auto& [name, value] : v.members)
            {
                const std::string p = path.empty() ? name : path + "." + name;
                if (path.empty() && !displayed(s, p))
                    continue;
                collect_positions(cut, m, value, p, out, index, s);
            }
            return;
        default: return;
    }
}

std::string searcher::render(ordinal o, const std::vector<score_part>& parts)
{
    // Held while the text is read: it may stand in a block of the document cache.
    const doc_text held = m_v.doc(o);
    const std::string_view text = held.text;
    std::string out;
    bool comma = false;
    const auto key = [&](const char* k) {
        if (comma)
            out += ',';
        comma = true;
        out += '"';
        out += k;
        out += "\":";
    };
    // Every field displayed, every field asked for and nothing marked, cropped or measured: the hit is the document as
    // it is kept, which the index wrote as write_json() writes it -- no tree read, cut and written again a hit.
    if (!m_plain)
        m_plain = m_s.displayed.size() == 1 && m_s.displayed[0] == "*" &&
                  std::find(m_r.retrieve.begin(), m_r.retrieve.end(), "*") != m_r.retrieve.end() && m_r.highlight.empty() &&
                  m_r.crop.empty() && !m_r.matches_position &&
                  std::none_of(m_sorts.begin(), m_sorts.end(), [](const sort_spec& sp) { return sp.geo; });
    if (*m_plain && text.size() >= 2 && text.front() == '{' && text.back() == '}')
    {
        out.assign(text.data(), text.size() - 1);
        comma = text.size() > 2;
    }
    else
    {
        jvalue doc;
        json::json_reader(text, json::json_policy{json::document_depth, true, false, false}).document(doc);
        const auto keep = [&](const std::string& name) { return displayed(m_s, name) && wanted(m_r.retrieve, name); };
        const auto below = [&](const std::string& name) {
            for (const auto& f : m_r.retrieve)
                if (f.size() > name.size() && f.compare(0, name.size(), name) == 0 && f[name.size()] == '.')
                    return true;
            return false;
        };
        const jvalue shown = cut_doc(doc, "", keep, below);
        write_json(out, shown);
        out.pop_back();   // reopened for the extra keys
        comma = !shown.members.empty();
        // _geoDistance where a geo sort ran and the hit shows _geo.
        for (const auto& sp : m_sorts)
            if (sp.geo)
                if (const jvalue* g = value_at(shown, "_geo"))
                {
                    double lat = 0, lng = 0;
                    const jvalue* la = value_at(*g, "lat");
                    const jvalue* ln = value_at(*g, "lng");
                    if (la && ln && std::from_chars(la->s.data(), la->s.data() + la->s.size(), lat).ec == std::errc{} &&
                        std::from_chars(ln->s.data(), ln->s.data() + ln->s.size(), lng).ec == std::errc{})
                    {
                        key("_geoDistance");
                        out += std::to_string(static_cast<int64_t>(std::llround(geo::haversine_m(sp.lat, sp.lng, lat, lng))));
                    }
                }
        // The words a hit's text is marked for: the search's, made once for every hit of the page.
        if (!m_matcher)
        {
            m_matcher = std::make_unique<matcher>();
            matcher& mm = *m_matcher;
            for (const node& nd : m_nodes)
                for (const deriv& d : nd.derivs)
                {
                    if (d.words.size() > 1)
                        mm.phrases.push_back(d.words);
                    else if (d.prefix_of)
                    {
                        if (std::find(mm.prefixes.begin(), mm.prefixes.end(), d.typed) == mm.prefixes.end())
                            mm.prefixes.push_back(d.typed);
                    }
                    else
                        mm.whole.insert(d.words[0]);
                }
            for (const qterm& t : m_q.terms)
                if (t.prefix && !t.phrase && std::find(mm.prefixes.begin(), mm.prefixes.end(), t.words[0]) == mm.prefixes.end())
                    mm.prefixes.push_back(t.words[0]);
        }
        const matcher& m = *m_matcher;
        // _formatted: the retrieved fields and every field with a format option, highlighted or cropped.
        std::map<std::string, std::pair<bool, size_t>> fmt;
        for (const auto& h : m_r.highlight)
            fmt[h].first = true;
        for (const auto& c : m_r.crop)
        {
            const size_t colon = c.rfind(':');
            std::string name = c;
            size_t n = m_r.crop_length;
            if (colon != std::string::npos)
            {
                size_t v = 0;
                if (std::from_chars(c.data() + colon + 1, c.data() + c.size(), v).ec == std::errc{})
                {
                    n = v;
                    name = c.substr(0, colon);
                }
            }
            if (!fmt[name].second)
                fmt[name].second = n;
        }
        bool any = false;
        for (const auto& [name, opt] : fmt)
            for (const auto& [field, value] : doc.members)
                any = any || ((name == "*" || pattern_matches(name, field)) && displayed(m_s, field));
        if (any)
        {
            key("_formatted");
            out += '{';
            bool first = true;
            for (const auto& [field, value] : doc.members)
            {
                if (!displayed(m_s, field))
                    continue;
                bool mark = false;
                size_t crop = 0;
                bool named = false;
                for (const auto& [name, opt] : fmt)
                    if (name == "*" || pattern_matches(name, field))
                    {
                        named = true;
                        mark = mark || opt.first;
                        if (!crop)
                            crop = opt.second;
                    }
                if (!named && !wanted(m_r.retrieve, field))
                    continue;
                if (!first)
                    out += ',';
                first = false;
                json::quote_into(out, field);
                out += ':';
                format_value(*m_v.cutter, m, value, mark, crop, m_r, out);
            }
            out += '}';
        }
        if (m_r.matches_position)
        {
            std::map<std::string, std::string> pos;
            if (!m_placeholder)
                collect_positions(*m_v.cutter, m, doc, "", pos, -1, m_s);
            key("_matchesPosition");
            out += '{';
            bool first = true;
            for (const auto& [k, v] : pos)
            {
                if (!first)
                    out += ',';
                first = false;
                json::quote_into(out, k);
                out += ':';
                out += v;
            }
            out += '}';
        }
    }
    if (m_r.show_score)
    {
        key("_rankingScore");
        out += fmt_double(global_score(parts));
    }
    if (m_r.show_details)
    {
        key("_rankingScoreDetails");
        out += '{';
        for (size_t i = 0; i < parts.size(); ++i)
        {
            if (i)
                out += ',';
            json::quote_into(out, parts[i].key);
            out += ":{\"order\":" + std::to_string(i);
            if (!parts[i].json.empty())
                out += "," + parts[i].json;
            if (parts[i].relevancy)
                out += ",\"score\":" +
                       fmt_double(static_cast<double>(parts[i].rank) / static_cast<double>(parts[i].max_rank));
            out += '}';
        }
        out += '}';
    }
    out += '}';
    return out;
}

// A facet's values put in the order its sortFacetValuesBy asks and cut at maxValuesPerFacet: numbers first, then
// strings, a string spelled as a number counted with it.
void order_facet_values(const std::string& name, std::vector<std::pair<std::string, uint64_t>>& nums,
                        std::vector<std::pair<std::string, uint64_t>>& strs, uint64_t cand_size,
                        const index_settings& settings, bool have, double lo, double hi, search_result& out)
{
    std::string mode = "alpha";
    if (const auto it = settings.sort_facet_values_by.find(name); it != settings.sort_facet_values_by.end())
        mode = it->second;
    else if (const auto star = settings.sort_facet_values_by.find("*"); star != settings.sort_facet_values_by.end())
        mode = star->second;
    if (mode == "count" || mode == "sampledCount")
    {
        std::stable_sort(nums.begin(), nums.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
        // Each string's folded form made once, not twice for every comparison.
        std::vector<std::pair<std::string, size_t>> norm(strs.size());
        for (size_t i = 0; i < strs.size(); ++i)
            norm[i] = {facet_norm(strs[i].first), i};
        std::stable_sort(norm.begin(), norm.end(), [&](const auto& a, const auto& b) {
            const uint64_t ca = strs[a.second].second, cb = strs[b.second].second;
            return ca != cb ? ca > cb : a.first > b.first;
        });
        std::vector<std::pair<std::string, uint64_t>> sorted;
        sorted.reserve(strs.size());
        for (const auto& [n, i] : norm)
            sorted.push_back(std::move(strs[i]));
        strs = std::move(sorted);
    }
    else if (cand_size <= 3000)
        std::sort(nums.begin(), nums.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    const size_t most = settings.max_values_per_facet;
    std::vector<std::pair<std::string, uint64_t>> all;
    all.reserve(std::min(nums.size() + strs.size(), most));
    // A number's spelling to its place, so a string spelled as one is counted with it by one lookup, not a pass.
    std::unordered_map<std::string_view, size_t> spelled;
    spelled.reserve(nums.size());
    for (auto& n : nums)
    {
        spelled.emplace(n.first, all.size());
        all.push_back(n);
    }
    // The numbers' strings are views into `nums`, which outlives this pass.
    for (auto& s : strs)
    {
        if (const auto it = spelled.find(s.first); it != spelled.end())
            all[it->second].second = s.second;
        else if (all.size() < most)
            all.push_back(std::move(s));
    }
    if (all.size() > most)
        all.resize(most);
    out.distribution.push_back({name, std::move(all)});
    if (have)
        out.stats.push_back({name, {lo, hi}});
}

// The candidates a facet is counted over: its own where it is disjunctive, the search's otherwise.
const bitmap& facet_candidates_of(const search_result& r, const std::string& name)
{
    for (const auto& [n, b] : r.facet_candidates)
        if (n == name)
            return b;
    return r.candidates;
}

// The facets a request counts: its patterns and its disjunctive fields.
std::vector<std::string> facet_patterns(const search_request& r)
{
    std::vector<std::string> all = r.facets;
    for (const auto& d : r.disjunctive)
        if (std::find(all.begin(), all.end(), d) == all.end())
            all.push_back(d);
    return all;
}

void searcher::facets(search_result& out)
{
    const std::vector<std::string> patterns = facet_patterns(m_r);
    if (patterns.empty() || !m_r.count_facets)
        return;
    out.has_facets = true;
    // The fields the patterns name, in field order.
    std::vector<std::string> names;
    for (const auto& name : m_v.fields->names())
        for (const auto& p : patterns)
            if ((p == "*" || pattern_matches(p, name)) && std::find(names.begin(), names.end(), name) == names.end())
            {
                bool filterable = false;
                for (const auto& f : m_s.filterable)
                    filterable = filterable || pattern_matches(f.pattern, name);
                if (filterable)
                    names.push_back(name);
            }
    std::sort(names.begin(), names.end());
    for (const auto& name : names)
    {
        const bitmap& cand = facet_candidates_of(out, name);
        const auto vals_held = m_v.values_ref(name, false);
        const auto& vals = *vals_held;
        std::vector<std::pair<std::string, uint64_t>> nums, strs;
        double lo = 0, hi = 0;
        bool have = false;
        // Fewer candidates than values (an author among 100,000): counted a candidate at a time from the field's
        // column, not by meeting every value's documents with the candidates.
        std::vector<uint64_t> counted;
        const size_t nvals = vals.numbers.size() + vals.strings.size();
        if (cand.size() < nvals)
        {
            counted.assign(nvals, 0);
            const auto col = m_v.column_ref(name);
            cand.each([&](uint32_t o) {
                if (o + 1 < col->off.size())
                    for (uint32_t k = col->off[o]; k < col->off[o + 1]; ++k)
                        ++counted[col->ids[k]];
                return true;
            });
        }
        const auto count_of = [&](const bitmap& docs, size_t id) {
            return counted.empty() ? docs.and_size(cand) : counted[id];
        };
        for (size_t i = 0; i < vals.numbers.size(); ++i)
        {
            const uint64_t c = count_of(vals.number_docs[i], i);
            if (!c)
                continue;
            nums.push_back({[&] {
                                std::string t = fmt_double(vals.numbers[i]);
                                if (t.size() > 2 && t.compare(t.size() - 2, 2, ".0") == 0)
                                    t.resize(t.size() - 2);
                                return t;
                            }(),
                            c});
            if (!have)
                lo = hi = vals.numbers[i];
            have = true;
            lo = std::min(lo, vals.numbers[i]);
            hi = std::max(hi, vals.numbers[i]);
        }
        for (size_t i = 0; i < vals.strings.size(); ++i)
        {
            const uint64_t c = count_of(vals.string_docs[i], vals.numbers.size() + i);
            if (c)
                strs.push_back({vals.originals[i], c});
        }
        order_facet_values(name, nums, strs, cand.size(), m_s, have, lo, hi, out);
    }
}

// A search of an index kept in partitions: the facets counted over each partition's candidates, a value's counts
// summed by its normalized form (the first partition's spelling kept), then ordered and cut as one view's are.
void count_facets(const std::vector<std::pair<const view*, const search_result*>>& parts, const search_request& r,
                  const index_settings& s, search_result& out)
{
    const std::vector<std::string> patterns = facet_patterns(r);
    if (patterns.empty() || parts.empty())
        return;
    out.has_facets = true;
    std::vector<std::string> names;
    for (const auto& [v, res] : parts)
        for (const auto& name : v->fields->names())
            for (const auto& p : patterns)
                if ((p == "*" || pattern_matches(p, name)) && std::find(names.begin(), names.end(), name) == names.end())
                {
                    bool filterable = false;
                    for (const auto& f : s.filterable)
                        filterable = filterable || pattern_matches(f.pattern, name);
                    if (filterable)
                        names.push_back(name);
                }
    std::sort(names.begin(), names.end());
    for (const auto& name : names)
    {
        std::map<double, uint64_t> numbers;
        std::map<std::string, std::pair<std::string, uint64_t>> strings;
        uint64_t cand_size = 0;
        for (const auto& [v, res] : parts)
        {
            const bitmap* cand = &facet_candidates_of(*res, name);
            cand_size += cand->size();
            const auto vals_held = v->values_ref(name, false);
            const auto& vals = *vals_held;
            for (size_t i = 0; i < vals.numbers.size(); ++i)
                if (const uint64_t c = vals.number_docs[i].and_size(*cand))
                    numbers[vals.numbers[i]] += c;
            for (size_t i = 0; i < vals.strings.size(); ++i)
                if (const uint64_t c = vals.string_docs[i].and_size(*cand))
                {
                    auto [it, made] = strings.try_emplace(vals.strings[i], vals.originals[i], 0);
                    it->second.second += c;
                }
        }
        std::vector<std::pair<std::string, uint64_t>> nums, strs;
        double lo = 0, hi = 0;
        const bool have = !numbers.empty();
        if (have)
        {
            lo = numbers.begin()->first;
            hi = numbers.rbegin()->first;
        }
        for (const auto& [n, c] : numbers)
        {
            std::string t = fmt_double(n);
            if (t.size() > 2 && t.compare(t.size() - 2, 2, ".0") == 0)
                t.resize(t.size() - 2);
            nums.push_back({std::move(t), c});
        }
        for (auto& [norm, oc] : strings)
            strs.push_back({oc.first, oc.second});
        order_facet_values(name, nums, strs, cand_size, s, have, lo, hi, out);
    }
}

bool searcher::run(search_result& out, search_error& err)
{
    m_placeholder = !m_r.q || m_r.q->find_first_not_of(" \t\n\r") == std::string::npos;
    if (!m_placeholder)
        m_q = parse_query(*m_v.cutter, *m_r.q, m_s.prefix_search);
    // Negations alone are a placeholder search without what they name, as Meilisearch takes `-word`.
    if (!m_placeholder && m_q.terms.empty())
        m_placeholder = true;
    if (!parse_rules(err))
        return false;
    // The universe: what the filters, the rights and the negatives leave.  A filter on a disjunctive facet's field is
    // kept apart: the words are matched over what the others leave, and it is put back after.
    m_universe = m_v.live;
    std::vector<std::pair<std::vector<std::string>, bitmap>> loose;
    for (const auto& f : m_r.filters)
    {
        std::vector<std::string> on;
        if (!m_r.disjunctive.empty())
        {
            std::vector<const filter_node*> leaves;
            filter_fields(f, leaves);
            for (const filter_node* l : leaves)
                if (std::find(m_r.disjunctive.begin(), m_r.disjunctive.end(), l->field) != m_r.disjunctive.end())
                    on.push_back(l->field);
        }
        if (on.empty())
            m_universe &= m_v.filtered(f, m_r.contains_enabled);
        else
            loose.push_back({std::move(on), m_v.filtered(f, m_r.contains_enabled)});
    }
    if (m_r.allowed)
        m_universe &= *m_r.allowed;
    // The asker's tokens against each document's `_acl`, before anything is counted.
    if (m_r.acl_tokens)
        m_universe &= acl_visible(m_v, *m_r.acl_tokens, m_r.acl_open);
    for (const qterm& t : m_q.negatives)
    {
        if (t.words.size() == 1)
            m_universe -= m_words.docs(t.words[0], false);
        else
        {
            bitmap acc;
            bool first = true;
            for (const auto& w : t.words)
                if (!w.empty())
                {
                    acc = first ? m_words.docs(w, false) : acc & m_words.docs(w, false);
                    first = false;
                }
            // A negative phrase takes out the documents that hold it as a phrase: each of its words' places read once
            // a document, however often the phrase says the word, and past the deadline every document left that holds
            // all its words goes, so a search cut short shows nothing its query took out.
            std::vector<const std::string*> distinct;
            std::vector<size_t> word_at(t.words.size(), 0);
            for (size_t k = 0; k < t.words.size(); ++k)
            {
                const auto it = std::find_if(distinct.begin(), distinct.end(),
                                             [&](const std::string* w) { return *w == t.words[k]; });
                word_at[k] = static_cast<size_t>(it - distinct.begin());
                if (it == distinct.end())
                    distinct.push_back(&t.words[k]);
            }
            std::vector<ordinal> drop;
            std::vector<std::vector<uint32_t>> at(distinct.size());
            size_t looked = 0;
            bool late = false;
            acc.each([&](uint32_t o) {
                if (!late && m_r.deadline_ns && (++looked & 15) == 0)
                    late = std::chrono::duration_cast<std::chrono::nanoseconds>(
                               std::chrono::steady_clock::now().time_since_epoch())
                               .count() > m_r.deadline_ns;
                if (late)
                {
                    drop.push_back(o);
                    return true;
                }
                for (size_t d = 0; d < distinct.size(); ++d)
                {
                    at[d].clear();
                    if (!distinct[d]->empty())
                    {
                        m_words.positions(*distinct[d], o, at[d]);
                        std::sort(at[d].begin(), at[d].end());
                    }
                }
                for (const uint32_t start : at[word_at[0]])
                {
                    bool all = true;
                    for (size_t k = 1; k < t.words.size() && all; ++k)
                        all = t.words[k].empty() || std::binary_search(at[word_at[k]].begin(), at[word_at[k]].end(),
                                                                       start + static_cast<uint32_t>(k));
                    if (all)
                    {
                        drop.push_back(o);
                        break;
                    }
                }
                return true;
            });
            m_cut = m_cut || late;
            m_universe -= bitmap::from_sorted(drop);
        }
    }
    // The loose filters together, and each disjunctive facet's: those not on its field.
    std::optional<bitmap> tight;
    for (const auto& [on, b] : loose)
        tight = tight ? *tight & b : b;
    const auto narrowed = [&](const bitmap& b) { return tight ? b & *tight : b; };
    // What the filters, rights and negatives leave, before the words narrow it: where the vectors look.
    m_filtered = narrowed(m_universe);
    bitmap relaxed = m_universe;
    if (!m_placeholder && !m_q.terms.empty())
    {
        build_nodes();
        const uint32_t n = static_cast<uint32_t>(m_q.terms.size());
        // The order terms are dropped in, by the matching strategy.
        std::vector<std::vector<uint32_t>> groups;
        bool any_phrase = false;
        for (const auto& t : m_q.terms)
            any_phrase = any_phrase || t.phrase;
        if (m_r.strategy == matching::last)
        {
            for (uint32_t i = n; i-- > 0;)
                if (!m_q.terms[i].phrase && (i > 0 || any_phrase))
                    groups.push_back({i});
        }
        else if (m_r.strategy == matching::first)
        {
            for (uint32_t i = 0; i < n; ++i)
                if (!m_q.terms[i].phrase && (i + 1 < n || any_phrase))
                    groups.push_back({i});
        }
        else if (m_r.strategy == matching::frequency)
        {
            std::map<uint64_t, std::vector<uint32_t>, std::greater<uint64_t>> by;
            for (uint32_t i = 0; i < n; ++i)
                if (!m_q.terms[i].phrase)
                {
                    bitmap all;
                    for (const node& nd : m_nodes)
                        if (nd.first <= i && i <= nd.last)
                            all |= nd.any;
                    const uint64_t f = all.empty() ? std::numeric_limits<uint64_t>::max() : all.size();
                    by[f].push_back(i);
                }
            for (auto& [f, g] : by)
                groups.push_back(g);
            if (!any_phrase && !groups.empty())
                groups.pop_back();
        }
        std::vector<bool> active(n, true);
        bitmap before;
        uint32_t words_now = m_total_words;
        for (size_t g = 0; g <= groups.size(); ++g)
        {
            const bitmap all = match_set(active);
            m_active.push_back(active);
            m_bucket_docs.push_back(narrowed(all - before));
            m_bucket_words.push_back(words_now);
            before |= all;
            if (g == groups.size())
                break;
            for (const uint32_t t : groups[g])
            {
                active[t] = false;
                words_now -= m_nodes[t].words;
            }
        }
        relaxed = before;
    }
    m_universe = narrowed(relaxed);
    out.candidates = m_universe;
    if (!loose.empty())
        for (const std::string& name : m_r.disjunctive)
        {
            bitmap cand = relaxed;
            for (const auto& [on, b] : loose)
                if (std::find(on.begin(), on.end(), name) == on.end())
                    cand &= b;
            out.facet_candidates.push_back({name, std::move(cand)});
        }
    const bool page_mode = m_r.page || m_r.hits_per_page;
    const size_t hpp = m_r.hits_per_page.value_or(20);
    const size_t page = m_r.page.value_or(1);
    size_t offset = m_r.offset, limit = m_r.limit;
    if (page_mode)
    {
        offset = page == 0 ? 0 : (page - 1) * hpp;
        limit = page == 0 ? 0 : hpp;
    }
    m_need = std::min<size_t>(offset + limit, std::max<uint64_t>(m_s.max_total_hits, 0));
    if (m_r.exhaustive_totals)
        m_need = std::min<size_t>(offset + limit, m_s.max_total_hits);
    // Distinct: each candidate's values.
    const std::optional<std::string> distinct = m_r.distinct ? m_r.distinct : m_s.distinct;
    if (distinct)
    {
        // The column is the view's, made once a field; a search keeps a byte per value id, nothing per document.
        const auto vals = m_v.values_ref(*distinct, false);
        m_distinct_col = m_v.column_ref(*distinct);
        m_distinct_seen.assign(vals->numbers.size() + vals->strings.size(), 0);
    }
    std::vector<score_part> stack;
    std::vector<ordinal> ranked = m_universe.to_vector();
    bucket_sort(ranked, 0, stack);
    out.total = m_universe.size() >= m_distinct_dropped ? m_universe.size() - m_distinct_dropped : 0;
    out.cut = m_cut;
    // Counted and faceted over what was checked, never over what was not.
    if (m_r.recheck)
    {
        std::vector<uint32_t> ok;
        size_t looked = 0;
        m_universe.each([&](uint32_t o) {
            if (looked++ >= m_r.recheck_limit)
                return false;
            if (m_r.recheck(o))
                ok.push_back(o);
            return true;
        });
        out.candidates = bitmap::from_sorted(ok);
        out.total = ok.size();
        out.lower_bound = m_universe.size() > m_r.recheck_limit;
        // A disjunctive facet counts only what the check let through too.
        for (auto& [name, cand] : out.facet_candidates)
        {
            std::vector<uint32_t> passed;
            size_t seen = 0;
            cand.each([&](uint32_t o) {
                if (seen++ >= m_r.recheck_limit)
                    return false;
                if (out.candidates.contains(o) || m_r.recheck(o))
                    passed.push_back(o);
                return true;
            });
            cand = bitmap::from_sorted(passed);
        }
    }
    if (m_stop && m_r.score_threshold)
        out.total = m_out.size();
    facets(out);
    // A vector given: the nearest documents among the candidates from each segment's graph, alone or mixed with the
    // words' hits by the semantic ratio (a similarity in [-1, 1] counted as (s + 1) / 2).
    if (!m_r.vector.empty() && !m_r.embedder.empty())
    {
        // No further than maxTotalHits, as the words' hits go: it bounds the graph's walk and the answer alike.
        const size_t want = std::min<size_t>(offset + limit, m_s.max_total_hits);
        // Every document the filters and rights leave, whatever its words.
        const bitmap& pool = m_filtered;
        std::vector<std::pair<double, ordinal>> sem;
        for (size_t si = 0; si < m_v.segs.size(); ++si)
            if (const hnsw* g = m_v.segs[si]->vectors_of(m_r.embedder))
            {
                const auto allow = [&](uint32_t o) { return pool.contains(o) && !m_v.deleted[si]->contains(o); };
                const size_t ef = std::max<size_t>(want * 4, 64);
                // A filter that leaves few is searched exactly, the graph's walk keeping too few of them.
                const auto near = pool.size() < 2000 ? g->search_exact(m_r.vector, want, allow)
                                                     : g->search(m_r.vector, want, ef, allow);
                for (const auto& [o, s] : near)
                    sem.push_back({(static_cast<double>(s) + 1.0) / 2.0, o});
            }
        // The nearest first, and those as near in the order they were written, as Meilisearch's vector store answers.
        std::sort(sem.begin(), sem.end(),
                  [](const auto& a, const auto& b) { return a.first != b.first ? a.first > b.first : a.second < b.second; });
        const double ratio = std::clamp(m_r.semantic_ratio, 0.0, 1.0);
        const bool words = !m_placeholder && ratio < 1.0;
        struct mixed
        {
            double score;
            ordinal o;
            size_t at;   // into m_out, or SIZE_MAX for a document only the vectors found
            bool semantic;
        };
        std::vector<mixed> all;
        std::unordered_map<ordinal, size_t> where;
        if (words)
            for (size_t i = 0; i < m_out.size() && i < want; ++i)
            {
                where[m_out[i].first] = all.size();
                all.push_back({global_score(m_out[i].second) * (1.0 - ratio), m_out[i].first, i, false});
            }
        for (const auto& [score, o] : sem)
        {
            const double weighted = words ? score * ratio : score;
            if (const auto it = where.find(o); it != where.end())
            {
                if (weighted > all[it->second].score)
                {
                    all[it->second].score = weighted;
                    all[it->second].semantic = true;
                }
                continue;
            }
            where[o] = all.size();
            all.push_back({weighted, o, SIZE_MAX, true});
        }
        std::stable_sort(all.begin(), all.end(), [](const mixed& a, const mixed& b) { return a.score > b.score; });
        size_t semantic = 0;
        for (size_t i = offset; i < all.size() && i < want; ++i)
        {
            hit h;
            h.o = all[i].o;
            h.score = all[i].score;
            static const std::vector<score_part> none;
            h.json = render(h.o, all[i].at == SIZE_MAX ? none : m_out[all[i].at].second);
            semantic += all[i].semantic;
            out.hits.push_back(std::move(h));
        }
        out.semantic_hits = semantic;
        if (!words)
            out.total = sem.size();
        return true;
    }
    for (size_t i = offset; i < m_out.size() && i < offset + limit; ++i)
    {
        hit h;
        h.o = m_out[i].first;
        h.score = global_score(m_out[i].second);
        h.json = render(h.o, m_out[i].second);
        for (const auto& p : m_out[i].second)
        {
            hit::part hp = p.sortable;
            if (p.relevancy)
            {
                hp.k = hit::part::kind::rank;
                hp.rank = p.rank;
                hp.max_rank = p.max_rank;
            }
            h.parts.push_back(hp);
        }
        out.hits.push_back(std::move(h));
    }
    return true;
}

}   // namespace

bool run_search(const view& v, const search_request& r, search_result& out, search_error& err,
                const std::string& index_uid)
{
    const cache_budget budget(cache_budget::query());
    // The live fields' values as they are now, for the whole search, whatever changes while it runs.
    const live_scope live(v);
    out = search_result{};
    searcher s(v, r, index_uid);
    return s.run(out, err);
}

std::vector<merge_value> merge_values(const hit& h, double weight)
{
    std::vector<merge_value> out;
    const auto& r = h.parts;
    size_t i = 0;
    bool any = false;
    while (i < r.size())
    {
        if (r[i].k == hit::part::kind::rank)
        {
            size_t j = i;
            while (j + 1 < r.size() && r[j + 1].k == hit::part::kind::rank)
                ++j;
            uint64_t rank = 1, max = 1;
            for (size_t k = i; k <= j; ++k)
            {
                rank = (rank - 1) * r[k].max_rank + r[k].rank;
                max *= r[k].max_rank;
            }
            out.push_back({true, static_cast<double>(rank) / static_cast<double>(max) * weight, {}});
            any = true;
            // The element after a run of ranks is passed over, as Meilisearch's merge passes it over.
            i = j + 2;
        }
        else
        {
            out.push_back({false, 0, r[i]});
            i += 2;
        }
    }
    if (!any)
        out.push_back({true, weight, {}});
    return out;
}

// Two hits of partitions of one index by their rules in order: a rule's rank as a share of its most, a sort's value
// in its direction (numbers after strings after none, as one index sorts); 1 where `a` goes first.
int compare_parts(const hit& a, const hit& b)
{
    using kind = hit::part::kind;
    const size_t n = std::min(a.parts.size(), b.parts.size());
    for (size_t i = 0; i < n; ++i)
    {
        const hit::part& x = a.parts[i];
        const hit::part& y = b.parts[i];
        if (x.k == kind::rank && y.k == kind::rank)
        {
            const double l = static_cast<double>(x.rank) * static_cast<double>(y.max_rank);
            const double rr = static_cast<double>(y.rank) * static_cast<double>(x.max_rank);
            if (l != rr)
                return l > rr ? 1 : -1;
            continue;
        }
        if (x.k == kind::rank || y.k == kind::rank)
            break;
        const auto rank_of = [](const hit::part& p) { return p.k == kind::sort_missing ? 0 : p.k == kind::sort_string ? 1 : 2; };
        if (rank_of(x) != rank_of(y))
            return rank_of(x) > rank_of(y) ? 1 : -1;
        if (x.k == kind::sort_string && x.text != y.text)
            return (x.ascending ? x.text < y.text : x.text > y.text) ? 1 : -1;
        if (x.k != kind::sort_string && x.k != kind::sort_missing && x.number != y.number)
            return (x.ascending ? x.number < y.number : x.number > y.number) ? 1 : -1;
    }
    if (a.score != b.score)
        return a.score > b.score ? 1 : -1;
    return 0;
}

bitmap acl_visible(const view& v, const std::vector<std::string>& tokens, bool open)
{
    const auto vals_held = v.values_ref("_acl", false);
    const auto& vals = *vals_held;
    bitmap seen;
    for (const std::string& t : tokens)
    {
        const std::string want = facet_norm(t);
        const auto it = std::lower_bound(vals.strings.begin(), vals.strings.end(), want);
        if (it != vals.strings.end() && *it == want)
            seen |= vals.string_docs[static_cast<size_t>(it - vals.strings.begin())];
    }
    if (open)
        seen |= v.live - vals.exists;
    return seen;
}

bool acl_admits(const view& v, const std::vector<std::string>& tokens, ordinal o)
{
    const auto vals_held = v.values_ref("_acl", false);
    const auto& vals = *vals_held;
    for (const std::string& t : tokens)
    {
        const std::string want = facet_norm(t);
        const auto it = std::lower_bound(vals.strings.begin(), vals.strings.end(), want);
        if (it != vals.strings.end() && *it == want && vals.string_docs[static_cast<size_t>(it - vals.strings.begin())].contains(o))
            return true;
    }
    return v.live.contains(o) && !vals.exists.contains(o);
}

int compare_merge_values(const std::vector<merge_value>& av, double ascore, const std::vector<merge_value>& bv,
                         double bscore)
{
    const size_t n = std::min(av.size(), bv.size());
    for (size_t i = 0; i < n; ++i)
    {
        const merge_value& x = av[i];
        const merge_value& y = bv[i];
        if (x.weighted && y.weighted)
        {
            if (std::fabs(x.score - y.score) <= std::numeric_limits<double>::epsilon())
                continue;
            return x.score > y.score ? 1 : -1;
        }
        if (!x.weighted && !y.weighted && x.sort.ascending == y.sort.ascending)
        {
            const auto rank_of = [](const hit::part& p) {
                return p.k == hit::part::kind::sort_missing ? 0 : p.k == hit::part::kind::sort_string ? 1 : 2;
            };
            if (rank_of(x.sort) != rank_of(y.sort))
                return rank_of(x.sort) > rank_of(y.sort) ? 1 : -1;
            if (x.sort.k == hit::part::kind::sort_string && x.sort.text != y.sort.text)
                return (x.sort.ascending ? x.sort.text < y.sort.text : x.sort.text > y.sort.text) ? 1 : -1;
            if (x.sort.k != hit::part::kind::sort_string && x.sort.k != hit::part::kind::sort_missing &&
                x.sort.number != y.sort.number)
                return (x.sort.ascending ? x.sort.number < y.sort.number : x.sort.number > y.sort.number) ? 1 : -1;
            continue;
        }
        // Kinds that cannot be compared fall back to the weighted global scores.
        if (std::fabs(ascore - bscore) <= std::numeric_limits<double>::epsilon())
            return 0;
        return ascore > bscore ? 1 : -1;
    }
    if (av.size() != bv.size())
        return av.size() > bv.size() ? 1 : -1;
    return 0;
}

namespace
{

bool run_parts(const std::vector<std::shared_ptr<const view>>& parts, const search_request& r, search_result& out,
               search_error& err, const std::string& index_uid);

}   // namespace

bool run_search(const std::vector<std::shared_ptr<const view>>& parts, const search_request& r, search_result& out,
                search_error& err, const std::string& index_uid)
{
    // One budget over every partition the search reads, in every stage.
    const cache_budget budget(cache_budget::query());
    if (!r.staged || !r.q || r.q->empty())
        return run_parts(parts, r, out, err, index_uid);
    search_request s = r;
    s.strategy = matching::all;
    s.max_typos = 0;
    if (!run_parts(parts, s, out, err, index_uid))
        return false;
    if (out.total < r.typo_threshold && r.max_typos != 0)
    {
        s.max_typos = r.max_typos;
        if (!run_parts(parts, s, out, err, index_uid))
            return false;
    }
    if (out.total < r.drop_threshold && r.strategy != matching::all)
    {
        s.strategy = r.strategy;
        if (!run_parts(parts, s, out, err, index_uid))
            return false;
    }
    return true;
}

namespace
{

bool run_parts(const std::vector<std::shared_ptr<const view>>& parts, const search_request& r, search_result& out,
               search_error& err, const std::string& index_uid)
{
    if (parts.size() == 1 && r.universe_parts.empty())
        return run_search(*parts[0], r, out, err, index_uid);
    if (parts.size() == 1)
    {
        search_request one = r;
        one.allowed = &r.universe_parts[0];
        return run_search(*parts[0], one, out, err, index_uid);
    }
    out = search_result{};
    if (parts.empty())
        return true;
    const bool page_mode = r.page || r.hits_per_page;
    const size_t hpp = r.hits_per_page.value_or(20), page = r.page.value_or(1);
    const size_t offset = page_mode ? (page == 0 ? 0 : (page - 1) * hpp) : r.offset;
    const size_t limit = page_mode ? (page == 0 ? 0 : hpp) : r.limit;
    search_request each = r;
    each.page.reset();
    each.hits_per_page.reset();
    each.offset = 0;
    each.limit = offset + limit;
    each.count_facets = false;
    struct merged
    {
        size_t part, order;
        hit h;
        std::vector<merge_value> values;
    };
    std::vector<merged> all;
    std::vector<search_result> results(parts.size());
    std::vector<uint32_t> cands;
    const uint32_t n = static_cast<uint32_t>(parts.size());
    for (uint32_t k = 0; k < n; ++k)
    {
        if (!r.universe_parts.empty())
            each.allowed = k < r.universe_parts.size() ? &r.universe_parts[k] : nullptr;
        if (!run_search(*parts[k], each, results[k], err, index_uid))
            return false;
        out.total += results[k].total;
        out.cut = out.cut || results[k].cut;
        out.lower_bound = out.lower_bound || results[k].lower_bound;
        if (results[k].semantic_hits)
            out.semantic_hits = out.semantic_hits.value_or(0) + *results[k].semantic_hits;
        for (size_t i = 0; i < results[k].hits.size(); ++i)
        {
            hit& h = results[k].hits[i];
            auto values = merge_values(h, 1.0);
            all.push_back({k, i, std::move(h), std::move(values)});
        }
        results[k].candidates.each([&](uint32_t o) {
            cands.push_back(o * n + k);
            return true;
        });
    }
    const bool by_score = !r.vector.empty();
    std::stable_sort(all.begin(), all.end(), [by_score](const merged& a, const merged& b) {
        // A semantic or hybrid search's hits are ordered by their mixed score, which every partition counts alike.
        if (by_score && a.h.score != b.h.score)
            return a.h.score > b.h.score;
        // Partitions of one index are ordered rule by rule as one index orders them, a sort among the rules
        // included, which the merge of a federated search passes over.
        const int c = compare_parts(a.h, b.h);
        if (c != 0)
            return c > 0;
        return a.order != b.order ? a.order < b.order : a.part < b.part;
    });
    for (size_t i = offset; i < all.size() && i < offset + limit; ++i)
        out.hits.push_back(std::move(all[i].h));
    std::sort(cands.begin(), cands.end());
    out.candidates = bitmap::from_sorted(cands);
    std::vector<std::pair<const view*, const search_result*>> counted;
    for (uint32_t k = 0; k < n; ++k)
        counted.push_back({parts[k].get(), &results[k]});
    count_facets(counted, r, *parts[0]->settings, out);
    return true;
}

}   // namespace

std::vector<std::pair<std::string, uint64_t>> facet_values_matching(const view& v, const std::string& facet,
                                                                    const std::string& query, const bitmap& docs,
                                                                    size_t limit)
{
    const auto& s = *v.settings;
    const auto vals_held = v.values_ref(facet, false);
    const auto& vals = *vals_held;
    const std::string q = query.empty() ? std::string() : v.cutter->normalize(query);
    uint32_t max = 0;
    if (s.typo_enabled && !q.empty())
    {
        const size_t n = q.size();
        max = n < s.one_typo ? 0 : n < s.two_typos ? 1 : 2;
    }
    std::vector<std::pair<std::string, uint64_t>> out;
    std::vector<uint32_t> qc = cps_of(q);
    for (size_t i = 0; i < vals.strings.size(); ++i)
    {
        if (!q.empty())
        {
            const std::string norm = v.cutter->normalize(vals.originals[i]);
            bool ok = norm.compare(0, q.size(), q) == 0;
            if (!ok && max > 0)
            {
                // Prefix within `max` edits: the least distance to any start of the value.
                const std::vector<uint32_t> c = cps_of(norm);
                std::vector<uint32_t> prev(qc.size() + 1), cur(qc.size() + 1);
                for (size_t j = 0; j <= qc.size(); ++j)
                    prev[j] = static_cast<uint32_t>(j);
                uint32_t best = prev[qc.size()];
                for (size_t d = 1; d <= c.size(); ++d)
                {
                    cur[0] = static_cast<uint32_t>(d);
                    for (size_t j = 1; j <= qc.size(); ++j)
                        cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (c[d - 1] == qc[j - 1] ? 0u : 1u)});
                    best = std::min(best, cur[qc.size()]);
                    std::swap(prev, cur);
                }
                ok = best <= max;
            }
            if (!ok)
                continue;
        }
        const uint64_t c = vals.string_docs[i].and_size(docs);
        if (c)
            out.push_back({vals.originals[i], c});
    }
    std::string mode = "alpha";
    if (const auto it = s.sort_facet_values_by.find(facet); it != s.sort_facet_values_by.end())
        mode = it->second;
    else if (const auto star = s.sort_facet_values_by.find("*"); star != s.sort_facet_values_by.end())
        mode = star->second;
    if (mode == "count" || mode == "sampledCount")
        std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
            return a.second != b.second ? a.second > b.second : a.first > b.first;
        });
    if (out.size() > limit)
        out.resize(limit);
    return out;
}

std::vector<std::pair<std::string, uint64_t>> facet_values_matching(const std::vector<std::shared_ptr<const view>>& parts,
                                                                    const std::string& facet, const std::string& query,
                                                                    const bitmap& docs, size_t limit)
{
    if (parts.size() == 1)
        return facet_values_matching(*parts[0], facet, query, docs, limit);
    const uint32_t n = static_cast<uint32_t>(parts.size());
    std::vector<std::vector<uint32_t>> mine(n);
    docs.each([&](uint32_t g) {
        mine[g % n].push_back(g / n);
        return true;
    });
    // A value's counts summed by its normalized form, the first partition's spelling kept.
    std::map<std::string, std::pair<std::string, uint64_t>> merged;
    for (uint32_t k = 0; k < n; ++k)
        for (auto& [original, c] :
             facet_values_matching(*parts[k], facet, query, bitmap::from_sorted(mine[k]), SIZE_MAX))
        {
            auto [it, made] = merged.try_emplace(facet_norm(original), original, 0);
            it->second.second += c;
        }
    std::vector<std::pair<std::string, uint64_t>> out;
    for (auto& [norm, oc] : merged)
        out.push_back(std::move(oc));
    const index_settings& s = *parts[0]->settings;
    std::string mode = "alpha";
    if (const auto it = s.sort_facet_values_by.find(facet); it != s.sort_facet_values_by.end())
        mode = it->second;
    else if (const auto star = s.sort_facet_values_by.find("*"); star != s.sort_facet_values_by.end())
        mode = star->second;
    if (mode == "count" || mode == "sampledCount")
        std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
            return a.second != b.second ? a.second > b.second : a.first > b.first;
        });
    if (out.size() > limit)
        out.resize(limit);
    return out;
}

std::vector<std::pair<std::string, uint64_t>> facet_hierarchy(const std::vector<std::shared_ptr<const view>>& parts,
                                                              const std::string& facet, const bitmap& docs,
                                                              std::string_view separator)
{
    const uint32_t n = static_cast<uint32_t>(parts.size());
    std::vector<std::vector<uint32_t>> mine(n);
    docs.each([&](uint32_t g) {
        mine[n == 1 ? 0 : g % n].push_back(n == 1 ? g : g / n);
        return true;
    });
    // Each prefix's documents joined, so a document under two values of one branch counts once there.
    std::map<std::string, std::vector<bitmap>> by_prefix;
    for (uint32_t k = 0; k < n; ++k)
    {
        const bitmap cand = bitmap::from_sorted(mine[k]);
        const auto vals_held = parts[k]->values_ref(facet, false);
        const auto& vals = *vals_held;
        for (size_t i = 0; i < vals.strings.size(); ++i)
        {
            const bitmap hit = vals.string_docs[i] & cand;
            if (hit.empty())
                continue;
            const std::string& v = vals.originals[i];
            for (size_t at = v.find(separator);; at = v.find(separator, at + separator.size()))
            {
                auto& slot = by_prefix[at == std::string::npos ? v : v.substr(0, at)];
                slot.resize(n);
                slot[k] |= hit;
                if (at == std::string::npos)
                    break;
            }
        }
    }
    std::vector<std::pair<std::string, uint64_t>> out;
    for (const auto& [prefix, sets] : by_prefix)
    {
        uint64_t c = 0;
        for (const bitmap& b : sets)
            c += b.size();
        out.push_back({prefix, c});
    }
    return out;
}

std::string retrieved(const view& v, std::string_view doc, const std::vector<std::string>& fields)
{
    jvalue d;
    json::json_reader(doc, json::json_policy{json::document_depth, true, false, false}).document(d);
    const auto keep = [&](const std::string& name) { return displayed(*v.settings, name) && wanted(fields, name); };
    const auto below = [&](const std::string& name) {
        for (const auto& f : fields)
            if (f.size() > name.size() && f.compare(0, name.size(), name) == 0 && f[name.size()] == '.')
                return true;
        return false;
    };
    std::string out;
    write_json(out, cut_doc(d, "", keep, below));
    return out;
}

}   // namespace socketley::search
