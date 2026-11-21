#include "search.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstring>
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

parsed_query parse_query(const text_cutter& cut, std::string_view q, bool prefix_search)
{
    parsed_query out;
    std::vector<piece> pieces;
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
                phrase = qterm{};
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
            phrase = qterm{};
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
        if (!r.search_on.empty())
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
class word_docs
{
public:
    word_docs(const view& v, const field_rules& f, bool typo_off_numbers)
        : m_v(v), m_f(f), m_typo_off_numbers(typo_off_numbers)
    {
    }

    const bitmap& docs(const std::string& w, bool normal_only)
    {
        auto& slot = (normal_only ? m_normal : m_all)[w];
        if (slot.second)
            return slot.first;
        slot.second = true;
        if (normal_only && m_typo_off_numbers && numeric_word(w))
            return slot.first;
        std::vector<ordinal> hit;
        for (size_t i = 0; i < m_v.segs.size(); ++i)
        {
            const segment& s = *m_v.segs[i];
            const size_t at = s.first_word_at_or_after(w);
            if (at >= s.words.size() || s.words[at] != w)
                continue;
            for (uint32_t e = s.word_post[at]; e < s.word_post[at + 1]; ++e)
            {
                bool ok = false;
                for (uint32_t p = s.post_pos[e]; p < s.post_pos[e + 1] && !ok; ++p)
                {
                    const uint16_t fid = pos_fid(s.positions[p]);
                    ok = fid < m_f.searchable.size() && m_f.searchable[fid] && !(normal_only && m_f.typo_off[fid]);
                }
                if (ok && !m_v.deleted[i]->contains(s.post_doc[e]))
                    hit.push_back(s.post_doc[e]);
            }
        }
        std::sort(hit.begin(), hit.end());
        slot.first = bitmap::from_sorted(hit);
        return slot.first;
    }

    // A word's positions in a document, through the fields a search reads.
    void positions(const std::string& w, ordinal o, std::vector<uint32_t>& out)
    {
        size_t s = 0, l = 0;
        if (!m_v.locate(o, s, l))
            return;
        const segment& seg = *m_v.segs[s];
        const size_t at = seg.first_word_at_or_after(w);
        if (at >= seg.words.size() || seg.words[at] != w)
            return;
        const auto b = seg.post_doc.begin() + seg.word_post[at], e = seg.post_doc.begin() + seg.word_post[at + 1];
        const auto it = std::lower_bound(b, e, o);
        if (it == e || *it != o)
            return;
        const size_t entry = static_cast<size_t>(it - seg.post_doc.begin());
        for (uint32_t p = seg.post_pos[entry]; p < seg.post_pos[entry + 1]; ++p)
        {
            const uint16_t fid = pos_fid(seg.positions[p]);
            if (fid < m_f.searchable.size() && m_f.searchable[fid])
                out.push_back(seg.positions[p]);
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
    // The first word at or after `from` in any segment, or none.
    std::optional<std::string> seek(const std::string& from)
    {
        std::optional<std::string> best;
        for (const auto& s : m_v.segs)
        {
            const size_t at = s->first_word_at_or_after(from);
            if (at < s->words.size() && (!best || s->words[at] < *best))
                best = s->words[at];
        }
        return best;
    }

private:
    const view& m_v;
    const field_rules& m_f;
    bool m_typo_off_numbers;
    std::unordered_map<std::string, std::pair<bitmap, bool>> m_all, m_normal;
};

std::vector<uint32_t> cps_of(std::string_view s)
{
    std::vector<uint32_t> out;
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
    return out;
}

// Words within `max` edits of `q` (a transposition one edit), or of a start of them where `prefix`, in byte order:
// fn(word, distance) returning false to stop. A walk of the sorted words reusing the rows of the start it shares
// with the word before, skipping every word below a start that cannot come within `max`.
template <typename F>
void typo_walk(word_docs& words, const std::string& q, uint32_t max, bool prefix, F&& fn)
{
    const std::vector<uint32_t> a = cps_of(q);
    const size_t n = a.size();
    std::vector<std::vector<uint32_t>> rows;   // rows[d] for the candidate's first d code points
    std::vector<uint32_t> cand;
    rows.push_back(std::vector<uint32_t>(n + 1));
    for (size_t j = 0; j <= n; ++j)
        rows[0][j] = static_cast<uint32_t>(j);
    std::string from;
    while (true)
    {
        const auto next = words.seek(from);
        if (!next)
            return;
        const std::string w = *next;
        const std::vector<uint32_t> c = cps_of(w);
        size_t common = 0;
        while (common < c.size() && common < cand.size() && c[common] == cand[common])
            ++common;
        cand = c;
        rows.resize(common + 1);
        bool pruned = false;
        uint32_t best_prefix = rows[common][n];
        for (size_t d = common + 1; d <= c.size(); ++d)
        {
            std::vector<uint32_t> row(n + 1);
            row[0] = static_cast<uint32_t>(d);
            uint32_t least = row[0];
            for (size_t j = 1; j <= n; ++j)
            {
                const uint32_t sub = rows[d - 1][j - 1] + (c[d - 1] == a[j - 1] ? 0 : 1);
                uint32_t v = std::min({rows[d - 1][j] + 1, row[j - 1] + 1, sub});
                if (d >= 2 && j >= 2 && c[d - 1] == a[j - 2] && c[d - 2] == a[j - 1])
                    v = std::min(v, rows[d - 2][j - 2] + 1);
                row[j] = v;
                least = std::min(least, v);
            }
            rows.push_back(std::move(row));
            best_prefix = std::min(best_prefix, rows[d][n]);
            if (least > max)
            {
                // No word starting with these code points can come within reach: skip past all of them.
                std::string start;
                for (size_t k = 0; k < d; ++k)
                {
                    const uint32_t cp = c[k];
                    if (cp < 0x80)
                        start += static_cast<char>(cp);
                    else if (cp < 0x800)
                    {
                        start += static_cast<char>(0xc0 | (cp >> 6));
                        start += static_cast<char>(0x80 | (cp & 0x3f));
                    }
                    else if (cp < 0x10000)
                    {
                        start += static_cast<char>(0xe0 | (cp >> 12));
                        start += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
                        start += static_cast<char>(0x80 | (cp & 0x3f));
                    }
                    else
                    {
                        start += static_cast<char>(0xf0 | (cp >> 18));
                        start += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
                        start += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
                        start += static_cast<char>(0x80 | (cp & 0x3f));
                    }
                }
                start += '\xff';
                from = start;
                rows.resize(d);
                cand.resize(d - 1);
                pruned = true;
                break;
            }
        }
        if (pruned)
            continue;
        const uint32_t dist = prefix ? best_prefix : rows[c.size()][n];
        if (dist <= max && !fn(w, dist))
            return;
        from = w;
        from += '\0';
    }
}

// One way a query term is found: a word (or a phrase's words) and what it costs.
struct deriv
{
    std::vector<std::string> words;   // more than one: a phrase that must stand in order
    uint8_t typos{0};
    bool exact{false};                // the word as typed
    bool prefix_of{false};            // a word the typed prefix starts
    bool normal_only{false};          // reached by typos: not in the fields typos stay out of
    std::string typed;                // what the prefix was, for highlighting
};

struct node
{
    uint32_t first{0}, last{0};      // the query terms it covers
    uint32_t words{1};               // how many query words
    uint8_t base{0};                 // a join of n words costs n before typos
    uint8_t max_typo{0};
    bool phrase{false};
    std::vector<deriv> derivs;
    bitmap level[3];                 // documents at typo cost 0, 1, 2 (before base)
    bitmap any;
};

// ---- per-document matching ----

struct doc_match
{
    int words_bucket{-1};
    uint32_t typo{0};
    std::vector<std::pair<uint32_t, uint8_t>> path;   // node index and typo level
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

class searcher
{
public:
    searcher(const view& v, const search_request& r, const std::string& uid)
        : m_v(v), m_r(r), m_uid(uid), m_s(*v.settings), m_f(rules_for(v, r)), m_words(v, m_f, m_s.typo_off_numbers)
    {
    }

    bool run(search_result& out, search_error& err);

private:
    bool parse_rules(search_error& err);
    void build_nodes();
    bitmap match_set(const std::vector<bool>& active);
    doc_match& match_of(ordinal o);
    uint32_t level_of(const node& n, ordinal o) const
    {
        for (uint8_t l = 0; l < 3; ++l)
            if (n.level[l].contains(o))
                return l;
        return 99;
    }
    void positions_of(const node& n, uint8_t level, ordinal o, bool last_word, std::vector<uint32_t>& out);
    score_part rank_of(const std::string& rule, ordinal o);
    void bucket_sort(std::vector<ordinal> docs, size_t rule, std::vector<score_part>& stack);
    void emit(std::vector<ordinal>& docs, std::vector<score_part>& stack);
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
    std::unordered_map<ordinal, doc_match> m_match;
    std::vector<std::pair<ordinal, std::vector<score_part>>> m_out;
    size_t m_need{0};
    size_t m_seen{0};
    bool m_stop{false};
    bitmap m_universe;
    // Distinct: the values kept so far.
    std::set<std::string> m_distinct_seen;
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
    std::unordered_map<std::string, std::unordered_map<ordinal, std::pair<int, std::pair<double, std::string>>>> m_sort_keys;
    std::unordered_map<std::string, std::unordered_map<ordinal, std::vector<std::string>>> m_distinct_values;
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
        if (chars < m_s.one_typo)
            return 0;
        if (chars < m_s.two_typos)
            return 1;
        return 2;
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
    const auto phrase_docs = [&](const std::vector<std::string>& ws) {
        bitmap acc;
        bool first = true;
        for (const auto& w : ws)
            if (!w.empty())
            {
                acc = first ? m_words.docs(w, false) : acc & m_words.docs(w, false);
                first = false;
            }
        std::vector<ordinal> keep;
        std::vector<uint32_t> p0, pk;
        acc.each([&](uint32_t o) {
            p0.clear();
            size_t k0 = 0;
            while (k0 < ws.size() && ws[k0].empty())
                ++k0;
            m_words.positions(ws[k0], o, p0);
            bool found = false;
            for (const uint32_t start : p0)
            {
                bool all = true;
                for (size_t k = k0 + 1; k < ws.size() && all; ++k)
                {
                    if (ws[k].empty())
                        continue;
                    pk.clear();
                    m_words.positions(ws[k], o, pk);
                    const uint32_t want = start + static_cast<uint32_t>(k - k0);
                    all = std::find(pk.begin(), pk.end(), want) != pk.end();
                }
                if (all)
                {
                    found = true;
                    break;
                }
            }
            if (found)
                keep.push_back(o);
            return true;
        });
        return bitmap::from_sorted(keep);
    };
    const auto fill = [&](node& n) {
        for (const deriv& d : n.derivs)
        {
            const bitmap b = d.words.size() > 1 ? phrase_docs(d.words) : m_words.docs(d.words[0], d.normal_only);
            n.level[std::min<uint8_t>(d.typos, 2)] |= b;
        }
        n.level[1] -= n.level[0];
        n.level[2] -= n.level[0] | n.level[1];
        n.any = n.level[0] | n.level[1] | n.level[2];
    };
    // The derivations of a word: itself, its completions, its typos, its split, its synonyms.
    const auto derive = [&](node& n, const std::string& w, bool prefix, uint8_t max_typo) {
        add_word(n, w, 0, true, false, false, w);
        if (prefix)
        {
            std::vector<std::string> done;
            m_words.each_word_from(w, [&](const std::string& c) {
                if (c.compare(0, w.size(), w) != 0)
                    return false;
                if (c != w)
                    done.push_back(c);
                return true;
            });
            const bool all = w.size() <= 4 && done.size() >= 100;
            if (!all && done.size() > 1000)
                done.resize(1000);
            for (const auto& c : done)
                add_word(n, c, 0, false, true, false, w);
        }
        if (max_typo > 0)
        {
            const uint32_t first = cps_of(w)[0];
            size_t ones = 0, twos = 0;
            typo_walk(m_words, w, max_typo, prefix, [&](const std::string& c, uint32_t d) {
                if (d == 0)
                    return true;
                const bool same_first = cps_of(c)[0] == first;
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
        // The best split into two words standing side by side, one typo.
        const std::vector<uint32_t> cps = cps_of(w);
        if (cps.size() >= 2)
        {
            size_t best_n = 0;
            std::vector<std::string> best;
            size_t byte = 0;
            for (size_t k = 1; k < cps.size(); ++k)
            {
                byte += cps[k - 1] < 0x80 ? 1 : cps[k - 1] < 0x800 ? 2 : cps[k - 1] < 0x10000 ? 3 : 4;
                const std::string l = w.substr(0, byte), r = w.substr(byte);
                if (m_words.docs(l, false).empty() || m_words.docs(r, false).empty())
                    continue;
                const size_t found = phrase_docs({l, r}).size();
                if (found > best_n)
                {
                    best_n = found;
                    best = {l, r};
                }
            }
            if (best_n)
            {
                deriv d;
                d.words = best;
                d.typos = 1;
                n.derivs.push_back(std::move(d));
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
                const uint32_t first = cps_of(joined)[0];
                typo_walk(m_words, joined, mt, prefix, [&](const std::string& c, uint32_t dist) {
                    if (dist == 0)
                        return true;
                    deriv t;
                    t.words = {c};
                    t.normal_only = true;
                    t.typos = static_cast<uint8_t>(cps_of(c)[0] == first ? dist : 2);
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
    auto [it, made] = m_match.try_emplace(o);
    doc_match& m = it->second;
    if (!made)
        return m;
    for (size_t b = 0; b < m_bucket_docs.size(); ++b)
        if (m_bucket_docs[b].contains(o))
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
    std::vector<uint32_t> cost(n + 1, inf);
    std::vector<std::pair<int, uint8_t>> from(n + 1, {-1, 0});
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
    std::reverse(m.path.begin(), m.path.end());
    return m;
}

void searcher::positions_of(const node& n, uint8_t level, ordinal o, bool last_word, std::vector<uint32_t>& out)
{
    for (const deriv& d : n.derivs)
    {
        if (std::min<uint8_t>(d.typos, 2) != level)
            continue;
        if (d.words.size() == 1)
            m_words.positions(d.words[0], o, out);
        else
        {
            // A phrase or split: where its first or its last word stands.
            size_t k = last_word ? d.words.size() - 1 : 0;
            while (d.words[k].empty())
                k = last_word ? k - 1 : k + 1;
            m_words.positions(d.words[k], o, out);
        }
    }
    std::sort(out.begin(), out.end());
}

score_part searcher::rank_of(const std::string& rule, ordinal o)
{
    score_part p;
    p.key = rule;
    doc_match& m = match_of(o);
    const auto& active = m_active.empty() ? std::vector<bool>() : m_active[static_cast<size_t>(std::max(0, m.words_bucket))];
    if (rule == "words")
    {
        const uint32_t got = m_bucket_words.empty() ? 0 : m_bucket_words[static_cast<size_t>(std::max(0, m.words_bucket))];
        p.rank = got;
        p.max_rank = m_total_words;
        p.json = "\"matchingWords\":" + std::to_string(got) + ",\"maxMatchingWords\":" + std::to_string(m_total_words);
        return p;
    }
    if (rule == "typo")
    {
        // The most typos any way through the active terms could have.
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
        const uint64_t max_typo = most[n] < 0 ? 0 : static_cast<uint64_t>(most[n]);
        p.max_rank = max_typo + 1;
        p.rank = p.max_rank - std::min<uint64_t>(m.typo, max_typo);
        p.json = "\"typoCount\":" + std::to_string(std::min<uint64_t>(m.typo, max_typo)) +
                 ",\"maxTypoCount\":" + std::to_string(max_typo);
        return p;
    }
    if (rule == "proximity")
    {
        uint64_t cost = 0, pairs = 0;
        std::vector<uint32_t> left, right;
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
                for (const uint32_t l : left)
                    for (const uint32_t r : right)
                        if (pos_fid(l) == pos_fid(r))
                            best = 0;
            }
            else
                for (const uint32_t l : left)
                    for (const uint32_t r : right)
                        best = std::min(best, prox_cost(l, r));
            cost += best;
        }
        p.max_rank = 1 + 3 * pairs;
        p.rank = p.max_rank - cost;
        return p;
    }
    if (rule == "attributeRank")
    {
        uint64_t cost = 0, max = 0;
        std::vector<uint32_t> ps;
        for (const auto& [k, l] : m.path)
        {
            const node& nd = m_nodes[k];
            max += uint64_t{m_f.max_weight} * nd.words;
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
    if (rule == "wordPosition")
    {
        uint64_t cost = 0, max = 0;
        std::vector<uint32_t> ps;
        for (const auto& [k, l] : m.path)
        {
            const node& nd = m_nodes[k];
            max += 10ull * nd.words;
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
    if (rule == "exactness")
    {
        // A field that starts with the query's words, in order and as typed; all of it when its count is theirs.
        std::vector<std::string> exact;
        bool run = true;
        for (uint32_t t = 0; t < m_q.terms.size() && run; ++t)
        {
            if (!active[t])
            {
                run = false;
                break;
            }
            for (const auto& w : m_q.terms[t].words)
                exact.push_back(w);
        }
        const char* type = "noExactMatch";
        if (!exact.empty())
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
                    for (uint32_t f = s.doc_fields[local]; f < s.doc_fields[local + 1]; ++f)
                        if ((s.field_words[f] >> 16) == fid)
                            count = s.field_words[f] & 0xffff;
                    if (count == exact.size() && count <= 30)
                    {
                        type = "exactMatch";
                        break;
                    }
                    type = "matchesStart";
                }
            }
        }
        if (std::strcmp(type, "exactMatch") == 0 || std::strcmp(type, "matchesStart") == 0)
        {
            p.rank = std::strcmp(type, "exactMatch") == 0 ? 3 : 2;
            p.max_rank = 3;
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
            const bitmap b = d.words.size() > 1 ? nd.level[0] : m_words.docs(d.words[0], false);
            if (b.contains(o))
                got += nd.words;
        }
        // ExactAttribute's bucket merged with ExactWords' rank.
        p.rank = (1 - 1) * (all + 1) + got + 1;
        p.max_rank = 3 * (all + 1);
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
                               r == "attributeRank" || r == "wordPosition" || r == "exactness";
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

void searcher::emit(std::vector<ordinal>& docs, std::vector<score_part>& stack)
{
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
        const auto dv = m_distinct_values.find("d");
        if (dv != m_distinct_values.end())
        {
            const auto it = dv->second.find(o);
            if (it != dv->second.end() && !it->second.empty())
            {
                bool clash = false;
                for (const auto& val : it->second)
                    clash = clash || m_distinct_seen.count(val);
                if (clash)
                {
                    ++m_distinct_dropped;
                    continue;
                }
                for (const auto& val : it->second)
                    m_distinct_seen.insert(val);
            }
        }
        m_out.push_back({o, stack});
    }
}

void searcher::bucket_sort(std::vector<ordinal> docs, size_t rule, std::vector<score_part>& stack)
{
    if (m_stop || m_out.size() >= m_need || docs.empty())
        return;
    if (m_r.score_threshold && !stack.empty() && global_score(stack) < *m_r.score_threshold)
    {
        m_stop = true;
        return;
    }
    const bool distinct = m_distinct_values.count("d") != 0;
    // A whole bucket before the requested page needs no order inside it.
    if (!distinct && !m_r.score_threshold && !m_r.show_score && !m_r.show_details &&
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
    all.reserve(docs.size());
    if (r.rfind("sort:", 0) == 0)
    {
        const sort_spec& sp = m_sorts[std::stoul(r.substr(5))];
        auto& keys = m_sort_keys[r];
        if (keys.empty() && !sp.geo)
        {
            const auto vals = m_v.values_of(sp.field, false);
            // A document's number (its least or greatest), else its string, else nothing.
            for (size_t i = 0; i < vals.numbers.size(); ++i)
                vals.number_docs[i].each([&](uint32_t o) {
                    auto [it, made] = keys.try_emplace(o, std::make_pair(0, std::make_pair(vals.numbers[i], std::string())));
                    if (!made && !sp.asc && it->second.first == 0)
                        it->second.second.first = vals.numbers[i];
                    return true;
                });
            for (size_t i = 0; i < vals.strings.size(); ++i)
                vals.string_docs[i].each([&](uint32_t o) {
                    auto [it, made] = keys.try_emplace(o, std::make_pair(1, std::make_pair(0.0, vals.strings[i])));
                    if (!made && it->second.first == 1 && !sp.asc)
                        it->second.second.second = vals.strings[i];
                    return true;
                });
        }
        for (const ordinal o : docs)
        {
            ranked x{o, {}};
            x.p.key = sp.label;
            x.p.relevancy = false;
            x.p.sortable.ascending = sp.asc;
            if (sp.geo)
            {
                size_t s = 0, l = 0;
                double dist = -1;
                if (m_v.locate(o, s, l))
                {
                    const segment& seg = *m_v.segs[s];
                    const auto it = std::lower_bound(seg.geo_doc.begin(), seg.geo_doc.end(), o);
                    if (it != seg.geo_doc.end() && *it == o)
                    {
                        const size_t g = static_cast<size_t>(it - seg.geo_doc.begin());
                        dist = geo::haversine_m(sp.lat, sp.lng, seg.geo_lat[g], seg.geo_lng[g]);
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
            else
            {
                const auto it = keys.find(o);
                if (it == keys.end())
                {
                    x.p.sortable.k = hit::part::kind::sort_missing;
                    x.p.json = "\"value\":null";
                }
                else if (it->second.first == 0)
                {
                    x.p.sortable.k = hit::part::kind::sort_number;
                    x.p.sortable.number = it->second.second.first;
                    x.p.json = "\"value\":" + fmt_double(x.p.sortable.number);
                }
                else
                {
                    x.p.sortable.k = hit::part::kind::sort_string;
                    x.p.sortable.text = it->second.second.second;
                    x.p.json = "\"value\":" + json::quote(x.p.sortable.text);
                }
            }
            all.push_back(std::move(x));
        }
        std::stable_sort(all.begin(), all.end(), [&](const ranked& a, const ranked& b) {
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
            size_t j = i + 1;
            while (j < all.size() && all[j].p.sortable.k == all[i].p.sortable.k &&
                   all[j].p.sortable.number == all[i].p.sortable.number && all[j].p.sortable.text == all[i].p.sortable.text)
                ++j;
            std::vector<ordinal> group;
            for (size_t k = i; k < j; ++k)
                group.push_back(all[k].o);
            stack.push_back(all[i].p);
            bucket_sort(std::move(group), rule + 1, stack);
            stack.pop_back();
            i = j;
        }
        return;
    }
    const bool legacy = r == "attribute";
    for (const ordinal o : docs)
    {
        ranked x{o, {}};
        if (legacy)
        {
            const score_part a = rank_of("attributeRank", o), w = rank_of("wordPosition", o);
            x.p.key = "attribute";
            x.p.rank = (a.rank - 1) * w.max_rank + w.rank;
            x.p.max_rank = a.max_rank * w.max_rank;
            const double as = static_cast<double>(a.rank) / static_cast<double>(a.max_rank);
            const double ws = static_cast<double>(w.rank) / static_cast<double>(w.max_rank);
            x.p.json = "\"attributeRankingOrderScore\":" + fmt_double(as) + ",\"queryWordDistanceScore\":" + fmt_double(ws);
        }
        else
            x.p = rank_of(r, o);
        all.push_back(std::move(x));
    }
    // Best first: the highest rank; ties keep their order.
    std::stable_sort(all.begin(), all.end(), [](const ranked& a, const ranked& b) {
        // Ranks of different maxima compare as scores.
        return static_cast<double>(a.p.rank) * static_cast<double>(b.p.max_rank) >
               static_cast<double>(b.p.rank) * static_cast<double>(a.p.max_rank);
    });
    size_t i = 0;
    while (i < all.size() && !m_stop && m_out.size() < m_need)
    {
        size_t j = i + 1;
        while (j < all.size() && all[j].p.rank == all[i].p.rank && all[j].p.max_rank == all[i].p.max_rank &&
               all[j].p.json == all[i].p.json)
            ++j;
        std::vector<ordinal> group;
        for (size_t k = i; k < j; ++k)
            group.push_back(all[k].o);
        stack.push_back(all[i].p);
        bucket_sort(std::move(group), rule + 1, stack);
        stack.pop_back();
        i = j;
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

struct matcher
{
    // Words a token matches whole, and starts a token may match as the typed prefix.
    std::set<std::string> whole;
    std::vector<std::string> prefixes;
    std::vector<std::vector<std::string>> phrases;
};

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
    // The window of n words holding the most matches, the first such.
    size_t first = 0;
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
        // What is left spread around the matches, the left side first.
        size_t spare = n - (hi - lo + 1);
        size_t left = lo;
        size_t right = hi;
        bool turn_left = true;
        while (spare > 0 && (left > 0 || right + 1 < words.size()))
        {
            if ((turn_left && left > 0) || right + 1 >= words.size())
                --left;
            else
                ++right;
            --spare;
            turn_left = !turn_left;
        }
        first = left;
    }
    const size_t last = std::min(words.size() - 1, first + n - 1);
    const size_t from = ps[words[first]].start;
    const size_t to = ps[words[last]].start + ps[words[last]].len;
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
    const std::string_view text = m_v.doc(o);
    jvalue doc;
    json::json_reader(text, json::json_policy{64, true, false, false}).document(doc);
    const auto keep = [&](const std::string& name) { return displayed(m_s, name) && wanted(m_r.retrieve, name); };
    const auto below = [&](const std::string& name) {
        for (const auto& f : m_r.retrieve)
            if (f.size() > name.size() && f.compare(0, name.size(), name) == 0 && f[name.size()] == '.')
                return true;
        return false;
    };
    const jvalue shown = cut_doc(doc, "", keep, below);
    std::string out;
    write_json(out, shown);
    out.pop_back();   // reopened for the extra keys
    bool comma = !shown.members.empty();
    const auto key = [&](const char* k) {
        if (comma)
            out += ',';
        comma = true;
        out += '"';
        out += k;
        out += "\":";
    };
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
    // The words a hit's text is marked for.
    matcher m;
    for (const node& nd : m_nodes)
        for (const deriv& d : nd.derivs)
        {
            if (d.words.size() > 1)
                m.phrases.push_back(d.words);
            else if (d.prefix_of)
            {
                if (std::find(m.prefixes.begin(), m.prefixes.end(), d.typed) == m.prefixes.end())
                    m.prefixes.push_back(d.typed);
            }
            else
                m.whole.insert(d.words[0]);
        }
    for (const qterm& t : m_q.terms)
        if (t.prefix && !t.phrase && std::find(m.prefixes.begin(), m.prefixes.end(), t.words[0]) == m.prefixes.end())
            m.prefixes.push_back(t.words[0]);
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

void searcher::facets(search_result& out)
{
    if (m_r.facets.empty())
        return;
    out.has_facets = true;
    // The fields the patterns name, in field order.
    std::vector<std::string> names;
    for (const auto& name : m_v.fields->names())
        for (const auto& p : m_r.facets)
            if ((p == "*" || pattern_matches(p, name)) && std::find(names.begin(), names.end(), name) == names.end())
            {
                bool filterable = false;
                for (const auto& f : m_s.filterable)
                    filterable = filterable || pattern_matches(f.pattern, name);
                if (filterable)
                    names.push_back(name);
            }
    std::sort(names.begin(), names.end());
    const bitmap& cand = out.candidates;
    for (const auto& name : names)
    {
        const auto vals = m_v.values_of(name, false);
        std::vector<std::pair<std::string, uint64_t>> nums, strs;
        double lo = 0, hi = 0;
        bool have = false;
        for (size_t i = 0; i < vals.numbers.size(); ++i)
        {
            const uint64_t c = vals.number_docs[i].and_size(cand);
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
            const uint64_t c = vals.string_docs[i].and_size(cand);
            if (c)
                strs.push_back({vals.originals[i], c});
        }
        std::string mode = "alpha";
        if (const auto it = m_s.sort_facet_values_by.find(name); it != m_s.sort_facet_values_by.end())
            mode = it->second;
        else if (const auto star = m_s.sort_facet_values_by.find("*"); star != m_s.sort_facet_values_by.end())
            mode = star->second;
        if (mode == "count" || mode == "sampledCount")
        {
            std::stable_sort(nums.begin(), nums.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
            std::stable_sort(strs.begin(), strs.end(), [](const auto& a, const auto& b) {
                return a.second != b.second ? a.second > b.second : facet_norm(a.first) > facet_norm(b.first);
            });
        }
        else if (cand.size() <= 3000)
            std::sort(nums.begin(), nums.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        std::vector<std::pair<std::string, uint64_t>> all;
        for (auto& n : nums)
            all.push_back(n);
        for (auto& s : strs)
        {
            bool done = false;
            for (auto& a : all)
                if (a.first == s.first)
                {
                    a.second = s.second;
                    done = true;
                }
            if (!done)
                all.push_back(s);
        }
        if (all.size() > m_s.max_values_per_facet)
            all.resize(m_s.max_values_per_facet);
        out.distribution.push_back({name, std::move(all)});
        if (have)
            out.stats.push_back({name, {lo, hi}});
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
    // The universe: what the filters, the rights and the negatives leave.
    m_universe = m_v.live;
    for (const auto& f : m_r.filters)
        m_universe &= m_v.filtered(f, m_r.contains_enabled);
    if (m_r.allowed)
        m_universe &= *m_r.allowed;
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
            // A negative phrase takes out the documents that hold it as a phrase.
            std::vector<ordinal> drop;
            std::vector<uint32_t> p0, pk;
            acc.each([&](uint32_t o) {
                p0.clear();
                m_words.positions(t.words[0], o, p0);
                for (const uint32_t start : p0)
                {
                    bool all = true;
                    for (size_t k = 1; k < t.words.size() && all; ++k)
                    {
                        if (t.words[k].empty())
                            continue;
                        pk.clear();
                        m_words.positions(t.words[k], o, pk);
                        all = std::find(pk.begin(), pk.end(), start + static_cast<uint32_t>(k)) != pk.end();
                    }
                    if (all)
                    {
                        drop.push_back(o);
                        break;
                    }
                }
                return true;
            });
            m_universe -= bitmap::from_sorted(drop);
        }
    }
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
            m_bucket_docs.push_back(all - before);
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
        m_universe = before;
    }
    out.candidates = m_universe;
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
        auto& map = m_distinct_values["d"];
        const auto vals = m_v.values_of(*distinct, false);
        for (size_t i = 0; i < vals.strings.size(); ++i)
            vals.string_docs[i].each([&](uint32_t o) {
                map[o].push_back("s" + vals.strings[i]);
                return true;
            });
        for (size_t i = 0; i < vals.numbers.size(); ++i)
            vals.number_docs[i].each([&](uint32_t o) {
                map[o].push_back("n" + fmt_double(vals.numbers[i]));
                return true;
            });
    }
    std::vector<score_part> stack;
    bucket_sort(m_universe.to_vector(), 0, stack);
    out.total = m_universe.size() >= m_distinct_dropped ? m_universe.size() - m_distinct_dropped : 0;
    if (m_stop && m_r.score_threshold)
        out.total = m_out.size();
    facets(out);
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
    out = search_result{};
    searcher s(v, r, index_uid);
    return s.run(out, err);
}

std::vector<std::pair<std::string, uint64_t>> facet_values_matching(const view& v, const std::string& facet,
                                                                    const std::string& query, const bitmap& docs,
                                                                    size_t limit)
{
    const auto& s = *v.settings;
    const auto vals = v.values_of(facet, false);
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

std::string retrieved(const view& v, std::string_view doc, const std::vector<std::string>& fields)
{
    jvalue d;
    json::json_reader(doc, json::json_policy{64, true, false, false}).document(d);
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
