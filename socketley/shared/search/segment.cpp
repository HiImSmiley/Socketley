#include "segment.h"

#include "dates.h"
#include "embedder.h"
#include "index.h"
#include "stem.h"
#include "decompound.h"
#include "../loop/parallel_batch.h"

#include <algorithm>
#include <cerrno>
#include <unordered_set>
#include <charconv>
#include <cmath>
#include <cstring>
#include <map>
#include <tuple>

#include "../json/json_escape.h"
#include "../util/byte_codec.h"
#include "../util/crc.h"
#include "block_cache.h"

#include <fcntl.h>
#include <sys/stat.h>

namespace socketley::search
{

uint16_t field_map::id(std::string_view name)
{
    if (const auto it = m_ids.find(std::string(name)); it != m_ids.end())
        return it->second;
    const auto id = static_cast<uint16_t>(m_names.size());
    m_names.emplace_back(name);
    m_ids.emplace(std::string(name), id);
    return id;
}

int field_map::find(std::string_view name) const
{
    const auto it = m_ids.find(std::string(name));
    return it == m_ids.end() ? -1 : it->second;
}

std::string key_text(const jvalue& v)
{
    return v.s;
}

bool key_valid(const jvalue& v)
{
    if (v.k == jvalue::kind::number)
    {
        std::string_view s = v.s;
        if (!s.empty() && s[0] == '-')
            s.remove_prefix(1);
        if (s.empty() || s.size() > 20)
            return false;
        return std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; });
    }
    if (v.k != jvalue::kind::string || v.s.empty() || v.s.size() > 511)
        return false;
    return std::all_of(v.s.begin(), v.s.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    });
}

const jvalue* value_at(const jvalue& doc, std::string_view path)
{
    const jvalue* at = &doc;
    while (true)
    {
        if (at->k != jvalue::kind::object)
            return nullptr;
        // The longest member name that is the path or a dotted start of it, as a.b may be a key itself.
        const jvalue* next = nullptr;
        size_t used = 0;
        for (const auto& [name, value] : at->members)
            if (path.substr(0, name.size()) == name && (path.size() == name.size() || path[name.size()] == '.') &&
                name.size() >= used)
            {
                next = &value;
                used = name.size();
            }
        if (!next)
            return nullptr;
        if (used == path.size())
            return next;
        path.remove_prefix(used + 1);
        at = next;
    }
}

std::string number_text(std::string_view json_number)
{
    const bool integer = json_number.find_first_of(".eE") == std::string_view::npos;
    if (integer)
    {
        int64_t i = 0;
        uint64_t u = 0;
        const char* b = json_number.data();
        const char* e = b + json_number.size();
        if (std::from_chars(b, e, i).ec == std::errc{} || std::from_chars(b, e, u).ec == std::errc{})
            return std::string(json_number);
    }
    double d = 0;
    std::from_chars(json_number.data(), json_number.data() + json_number.size(), d);
    if (!std::isfinite(d))
        return std::string(json_number);
    char buf[64];
    const double a = std::fabs(d);
    if (d == 0 || (a >= 1e-5 && a < 1e16))
    {
        const auto r = std::to_chars(buf, buf + sizeof buf, d, std::chars_format::fixed);
        std::string s(buf, r.ptr);
        if (s.find('.') == std::string::npos)
            s += ".0";
        return s;
    }
    const auto r = std::to_chars(buf, buf + sizeof buf, d, std::chars_format::scientific);
    std::string s(buf, r.ptr);
    // C++ writes at least two exponent digits; serde_json writes them as they are.
    const size_t e = s.find('e');
    if (e != std::string::npos && e + 2 < s.size() && s[e + 2] == '0' && e + 3 < s.size())
        s.erase(e + 2, 1);
    return s;
}

void write_json(std::string& out, const jvalue& v)
{
    switch (v.k)
    {
        case jvalue::kind::null: out += "null"; break;
        case jvalue::kind::boolean: out += v.b ? "true" : "false"; break;
        case jvalue::kind::number: out += v.s; break;
        case jvalue::kind::string: json::quote_into(out, v.s); break;
        case jvalue::kind::array:
            out += '[';
            for (size_t i = 0; i < v.items.size(); ++i)
            {
                if (i)
                    out += ',';
                write_json(out, v.items[i]);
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
                write_json(out, v.members[i].second);
            }
            out += '}';
            break;
    }
}

std::string_view facet_cut(std::string_view s, size_t bytes)
{
    if (s.size() <= bytes)
        return s;
    // Back to the start of the character the bound falls in.
    size_t at = bytes;
    while (at > 0 && (static_cast<unsigned char>(s[at]) & 0xC0) == 0x80)
        --at;
    return s.substr(0, at);
}

std::string facet_norm(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\n' || s.front() == '\r'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\n' || s.back() == '\r'))
        s.remove_suffix(1);
    // Lower case and NFKD act a character at a time, so a value's first bytes normalize as its whole would.
    return std::string(facet_cut(text::lower(text::nfkd(facet_cut(s, 4 * facet_bytes))), facet_bytes));
}

void segment::index_keys()
{
    key_local.clear();
    key_local.reserve(keys.size());
    for (uint32_t i = 0; i < keys.size(); ++i)
        key_local.emplace(keys[i], i);
    word_lcp.assign(words.size(), 0);
    lcp_block_min.assign((words.size() + 63) / 64, 0);
    for (size_t i = 1; i < words.size(); ++i)
    {
        const std::string& a = words[i - 1];
        const std::string& b = words[i];
        size_t bytes = 0;
        while (bytes < a.size() && bytes < b.size() && a[bytes] == b[bytes])
            ++bytes;
        // Back to the start of the code point the two part at, then count the code points before it.
        while (bytes > 0 && bytes < b.size() && (static_cast<unsigned char>(b[bytes]) & 0xc0) == 0x80)
            --bytes;
        size_t cps = 0;
        for (size_t k = 0; k < bytes; ++k)
            cps += (static_cast<unsigned char>(b[k]) & 0xc0) != 0x80;
        word_lcp[i] = static_cast<uint8_t>(std::min<size_t>(cps, 255));
    }
    for (size_t blk = 0; blk < lcp_block_min.size(); ++blk)
    {
        uint8_t least = 255;
        for (size_t i = blk * 64; i < std::min(words.size(), blk * 64 + 64); ++i)
            least = std::min(least, word_lcp[i]);
        lcp_block_min[blk] = least;
    }
}

void grams_of(std::string_view s, std::vector<uint32_t>& out)
{
    const size_t from = out.size();
    for (size_t i = 0; i + 3 <= s.size(); ++i)
        out.push_back(gram_key(static_cast<unsigned char>(s[i]), static_cast<unsigned char>(s[i + 1]),
                               static_cast<unsigned char>(s[i + 2])));
    std::sort(out.begin() + static_cast<ptrdiff_t>(from), out.end());
    out.erase(std::unique(out.begin() + static_cast<ptrdiff_t>(from), out.end()), out.end());
}

const segment::prefix_summary* segment::prefix_of(std::string_view key) const
{
    if (key.empty() || key.size() > 4)
        return nullptr;
    const std::string k(key);
    {
        std::lock_guard lock(prefixes->mu);
        if (const auto it = prefixes->made.find(k); it != prefixes->made.end())
            return it->second.get();
    }
    // Made outside the lock, as a short start's summary reads every entry under it, two searches asking at once each
    // making it and the first kept staying.
    std::unique_ptr<prefix_summary> made = make_prefix_summary(key);
    std::lock_guard lock(prefixes->mu);
    auto [it, fresh] = prefixes->made.try_emplace(k, std::move(made));
    if (fresh && it->second)
        prefixes->bytes += key.size() + 64 +
                           4 * (it->second->docs.capacity() + it->second->off.capacity() + it->second->least.capacity());
    return it->second.get();
}

std::unique_ptr<segment::prefix_summary> segment::make_prefix_summary(std::string_view key) const
{
    const size_t i = static_cast<size_t>(std::lower_bound(words.begin(), words.end(), key) - words.begin());
    size_t j = i;
    while (j < words.size() && std::string_view(words[j]).starts_with(key))
        ++j;
    // The word that is the start is not under it.
    const size_t from = i < words.size() && words[i] == key ? i + 1 : i;
    if (j < from + 100)
        return nullptr;
    auto s = std::make_unique<prefix_summary>();
    if (ordinals.empty())
    {
        s->off.push_back(0);
        return s;
    }
    // Per entry the first place of each field (positions ascend by field, then place: the first of a field is its
    // least), as (document, place).
    std::vector<std::pair<ordinal, uint32_t>> found;
    for (size_t k = from; k < j; ++k)
    {
        const posting pv = posting_of(k);
        for (size_t e = 0; e < pv.docs.size(); ++e)
        {
            uint32_t field = 0xffffffffu;
            for (const uint32_t* p = pv.pos_begin(e); p != pv.pos_end(e); ++p)
                if (pos_fid(*p) != field)
                {
                    field = pos_fid(*p);
                    found.emplace_back(pv.docs[e], *p);
                }
        }
    }
    // Grouped by document in one counting pass over the segment's ordinals, not sorted, each document's few places
    // then sorted alone.
    const ordinal lo = ordinals.front();
    const size_t span = static_cast<size_t>(ordinals.back() - lo) + 1;
    std::vector<uint32_t> at(span + 1, 0);
    for (const auto& [doc, pos] : found)
        ++at[doc - lo + 1];
    for (size_t d = 1; d <= span; ++d)
        at[d] += at[d - 1];
    std::vector<uint32_t> places(found.size());
    {
        std::vector<uint32_t> next(at.begin(), at.end() - 1);
        for (const auto& [doc, pos] : found)
            places[next[doc - lo]++] = pos;
    }
    found.clear();
    found.shrink_to_fit();
    for (size_t d = 0; d < span; ++d)
    {
        const uint32_t a = at[d], b = at[d + 1];
        if (a == b)
            continue;
        std::sort(places.begin() + a, places.begin() + b);
        s->docs.push_back(static_cast<ordinal>(lo + d));
        s->off.push_back(static_cast<uint32_t>(s->least.size()));
        for (uint32_t x = a; x < b; ++x)
            if (x == a || pos_fid(places[x]) != pos_fid(s->least.back()))
                s->least.push_back(places[x]);
    }
    s->off.push_back(static_cast<uint32_t>(s->least.size()));
    return s;
}

void segment::warm_prefixes() const
{
    // Every ASCII start of one letter with 100 words or more under it (no stem, "\x01" + stem) made now, as the
    // segment is flushed or merged, rather than by the first search that types it, longer starts when first typed.
    char prev = 0;
    for (const std::string& w : words)
    {
        if (w.empty() || w[0] == prev || static_cast<unsigned char>(w[0]) < 0x20 || static_cast<unsigned char>(w[0]) >= 0x80)
            continue;
        prev = w[0];
        (void)prefix_of(std::string_view(w.data(), 1));
    }
}

void segment::run_set::index_runs()
{
    std::vector<std::pair<uint32_t, uint32_t>> pairs;
    std::vector<uint32_t> g;
    for (uint32_t r = 0; r < runs.size(); ++r)
    {
        g.clear();
        grams_of(std::string_view(runs[r]).substr(2), g);
        for (const uint32_t x : g)
            pairs.emplace_back(x, r);
    }
    std::sort(pairs.begin(), pairs.end());
    run_gram_keys.clear();
    run_gram_off.clear();
    run_gram_runs.clear();
    run_gram_runs.reserve(pairs.size());
    for (size_t i = 0; i < pairs.size(); ++i)
    {
        if (i == 0 || pairs[i].first != pairs[i - 1].first)
        {
            run_gram_keys.push_back(pairs[i].first);
            run_gram_off.push_back(static_cast<uint32_t>(run_gram_runs.size()));
        }
        run_gram_runs.push_back(pairs[i].second);
    }
    run_gram_off.push_back(static_cast<uint32_t>(run_gram_runs.size()));
}

std::pair<const ordinal*, const ordinal*> segment::gram_set::gram_range(uint32_t g) const
{
    const auto it = std::lower_bound(gram_keys.begin(), gram_keys.end(), g);
    if (it == gram_keys.end() || *it != g)
        return {nullptr, nullptr};
    const size_t k = static_cast<size_t>(it - gram_keys.begin());
    return {gram_docs.data() + gram_off[k], gram_docs.data() + gram_off[k + 1]};
}

int64_t segment::local(ordinal o) const
{
    const auto it = std::lower_bound(ordinals.begin(), ordinals.end(), o);
    return it != ordinals.end() && *it == o ? it - ordinals.begin() : -1;
}

size_t segment::first_word_at_or_after(std::string_view w) const
{
    return static_cast<size_t>(std::lower_bound(words.begin(), words.end(), w) - words.begin());
}

size_t segment::memory() const
{
    size_t n = ordinals.capacity() * 4 + post_doc.memory() + post_pos.memory() + positions.memory() +
               word_post.capacity() * 4 + doc_fields.memory() + field_words.memory() +
               tombstones.capacity() * 4 + geo.geo_doc.capacity() * 20 +
               4 * (gs.gram_keys.capacity() + gs.gram_off.capacity() + gs.gram_docs.capacity()) +
               4 * (rs.run_off.capacity() + rs.run_docs.capacity() + rs.run_gram_keys.capacity() + rs.run_gram_off.capacity() +
                    rs.run_gram_runs.capacity() + cut.capacity());
    for (const auto& r : rs.runs)
        n += r.capacity() + sizeof(std::string);
    for (const auto& k : keys)
        n += k.capacity() + sizeof(std::string);
    for (const auto& d : docs)
        n += d.capacity() + sizeof(std::string);
    n += doc_index.memory() + (stored ? stored->memory() : 0);
    for (const auto& w : words)
        n += w.capacity() + sizeof(std::string);
    n += word_lcp.capacity() + lcp_block_min.capacity();
    {
        std::lock_guard lock(prefixes->mu);
        n += prefixes->bytes;
    }
    for (const auto& [fid, f] : facets)
    {
        for (size_t i = 0; i < f.strings.size(); ++i)
            n += f.strings[i].capacity() + f.originals[i].capacity() + f.string_docs[i].memory() + 64;
        for (const auto& b : f.number_docs)
            n += b.memory() + 8;
        n += f.exists.memory() + f.nulls.memory() + f.empties.memory();
    }
    return n;
}

namespace
{

// What one batch's documents add to a segment while it is made.
struct builder
{
    struct occurrence
    {
        uint32_t word;
        ordinal o;
        uint32_t pos;
    };
    std::unordered_map<std::string, uint32_t> word_ids;
    std::vector<std::string> word_names;
    std::vector<occurrence> occ;
    struct facet_build
    {
        std::map<std::string, std::pair<std::string, std::vector<ordinal>>> strings;
        std::map<double, std::vector<ordinal>> numbers;
        std::vector<ordinal> exists, nulls, empties;
    };
    std::unordered_map<uint16_t, facet_build> facets;
    std::unordered_map<uint16_t, uint32_t> field_docs;
    // (trigram, document) of the fields given grams, each pair once.
    std::vector<std::pair<uint32_t, ordinal>> grams;
    // The runs of the fields given runs by number, and (run, document) each pair once.
    std::unordered_map<std::string, uint32_t> run_ids;
    std::vector<std::string> run_names;
    std::vector<std::pair<uint32_t, ordinal>> runs;
    // Documents with words past the last position.
    std::vector<ordinal> cut;
};

bool named(const std::vector<std::string>& list, std::string_view path)
{
    return std::find(list.begin(), list.end(), path) != list.end();
}

constexpr size_t max_word_bytes = 250;
constexpr uint32_t max_position = 65536;

// A document's fields flattened as Meilisearch does: words with positions by its counter rules, values for facets.
class flattener
{
public:
    flattener(builder& b, field_map& fields, const text_cutter& cutter, ordinal o, const field_roles* roles,
              const stemmer* stems = nullptr, const decompounder* parts = nullptr)
        : m_b(b), m_fields(fields), m_cutter(cutter), m_o(o), m_roles(roles), m_stemmer(stems), m_parts(parts)
    {
    }

    void document(const jvalue& doc)
    {
        for (const auto& [name, value] : doc.members)
            member(name, value, false);
        std::sort(m_grams.begin(), m_grams.end());
        m_grams.erase(std::unique(m_grams.begin(), m_grams.end()), m_grams.end());
        for (const uint32_t g : m_grams)
            m_b.grams.emplace_back(g, m_o);
        std::sort(m_runs.begin(), m_runs.end());
        m_runs.erase(std::unique(m_runs.begin(), m_runs.end()), m_runs.end());
        for (const uint32_t r : m_runs)
            m_b.runs.emplace_back(r, m_o);
        if (m_cut)
            m_b.cut.push_back(m_o);
        for (const auto& [fid, n] : m_counts)
            m_field_words.push_back(uint32_t{fid} << 16 | std::min<uint32_t>(n, 0xffff));
        std::sort(m_field_words.begin(), m_field_words.end());
        for (const uint16_t fid : m_seen)
            ++m_b.field_docs[fid];
    }

    std::vector<uint32_t> m_field_words;

private:
    struct counter
    {
        bool called{false};
        uint32_t at{0};
    };

    uint16_t fid(const std::string& path)
    {
        const uint16_t id = m_fields.id(path);
        if (std::find(m_seen.begin(), m_seen.end(), id) == m_seen.end())
        {
            m_seen.push_back(id);
            m_b.facets[id].exists.push_back(m_o);
        }
        return id;
    }

    // A call of the field's counter: 0 the first time, after that 8 past the last word it indexed.
    uint32_t call(uint16_t id)
    {
        counter& c = m_counters[id];
        if (!c.called)
        {
            c.called = true;
            c.at = 0;
        }
        else
            c.at += 8;
        return c.at;
    }

    void member(const std::string& path, const jvalue& v, bool nested)
    {
        // A document's vectors are no words nor facets: they go into the embedders' graphs.
        if (!nested && path == "_vectors")
            return;
        if (m_roles)
            for (const embedder_role& e : m_roles->embedders)
                if (!e.field.empty() && e.field == path)
                    return;
        const uint16_t id = fid(path);
        switch (v.k)
        {
            case jvalue::kind::object:
                if (v.members.empty())
                {
                    call(id);
                    m_b.facets[id].empties.push_back(m_o);
                    return;
                }
                if (nested)
                    call(id);
                for (const auto& [name, value] : v.members)
                    member(path + "." + name, value, true);
                return;
            case jvalue::kind::array:
                if (v.items.empty())
                {
                    call(id);
                    m_b.facets[id].empties.push_back(m_o);
                    return;
                }
                if (nested)
                    call(id);
                for (const jvalue& item : v.items)
                    element(path, id, item);
                return;
            default: leaf(path, id, v); return;
        }
    }

    void element(const std::string& path, uint16_t id, const jvalue& v)
    {
        switch (v.k)
        {
            case jvalue::kind::object:
                if (v.members.empty())
                {
                    call(id);
                    return;
                }
                for (const auto& [name, value] : v.members)
                    member(path + "." + name, value, true);
                return;
            case jvalue::kind::array:
                if (v.items.empty())
                {
                    call(id);
                    return;
                }
                for (const jvalue& item : v.items)
                    element(path, id, item);
                return;
            default: leaf(path, id, v); return;
        }
    }

    void leaf(const std::string& path, uint16_t id, const jvalue& v)
    {
        const bool facet = !m_roles || !m_roles->facets || named(*m_roles->facets, path);
        const bool cut = !m_roles || !m_roles->words || named(*m_roles->words, path);
        if (m_roles && v.k == jvalue::kind::string && named(m_roles->grams, path))
            grams_of(v.s, m_grams);
        if (m_roles && v.k == jvalue::kind::string && named(m_roles->runs, path))
            runs_of(id, v.s);
        if (!facet)
        {
            if (cut && v.k != jvalue::kind::null)
            {
                counter& c = m_counters[id];
                if (c.called && c.at >= max_position)
                {
                    m_cut = true;
                    return;
                }
                std::string number;
                std::string_view text = v.s;
                if (v.k == jvalue::kind::boolean)
                    text = v.b ? "true" : "false";
                else if (v.k == jvalue::kind::number)
                    text = number = number_text(v.s);
                const uint32_t start = call(id);
                words(id, text, start);
            }
            return;
        }
        auto& f = m_b.facets[id];
        std::string text;
        switch (v.k)
        {
            case jvalue::kind::null:
                f.nulls.push_back(m_o);
                call(id);
                return;
            case jvalue::kind::boolean:
                text = v.b ? "true" : "false";
                add_string(f, text, text);
                break;
            case jvalue::kind::number:
            {
                double d = 0;
                std::from_chars(v.s.data(), v.s.data() + v.s.size(), d);
                if (std::isfinite(d))
                    f.numbers[d].push_back(m_o);
                text = number_text(v.s);
                break;
            }
            case jvalue::kind::string:
            {
                text = v.s;
                if (v.s.empty())
                    f.empties.push_back(m_o);
                else
                    add_string(f, facet_norm(v.s), v.s);
                // A string that reads as a number is a number to filters and sorting too, and a date in a date field
                // its milliseconds.
                double d = 0;
                const auto r = std::from_chars(v.s.data(), v.s.data() + v.s.size(), d);
                if (!v.s.empty() && r.ec == std::errc{} && r.ptr == v.s.data() + v.s.size() && std::isfinite(d))
                    f.numbers[d].push_back(m_o);
                else if (int64_t ms = 0; m_roles && !m_roles->dates.empty() && v.s.size() >= 10 &&
                                         v.s[4] == '-' && dated(path) && parse_iso_date(v.s, ms))
                    f.numbers[static_cast<double>(ms)].push_back(m_o);
                break;
            }
            default: return;
        }
        counter& c = m_counters[id];
        if (!cut)
            return;
        if (c.called && c.at >= max_position)
        {
            m_cut = true;
            return;
        }
        const uint32_t start = call(id);
        words(id, text, start);
    }

    bool dated(const std::string& path) const
    {
        for (const std::string& p : m_roles->dates)
            if (pattern_matches(p, path))
                return true;
        return false;
    }

    void add_string(builder::facet_build& f, const std::string& norm, const std::string& original)
    {
        if (norm.empty())
            return;
        auto& slot = f.strings[norm];
        if (slot.second.empty())
            slot.first = facet_cut(original, facet_bytes);
        slot.second.push_back(m_o);
    }

    void words(uint16_t id, std::string_view text, uint32_t start)
    {
        m_pieces.clear();
        m_cutter.cut_into(text, m_pieces);
        bool first = true, hard = false;
        uint32_t pos = start;
        counter& c = m_counters[id];
        for (const piece& p : m_pieces)
        {
            if (p.kind == piece_kind::hard_separator)
            {
                hard = true;
                continue;
            }
            if (p.kind == piece_kind::soft_separator || p.lemma.empty())
                continue;
            if (!first)
                pos += hard ? 8 : 1;
            first = false;
            hard = false;
            if (pos >= max_position)
            {
                m_cut = true;
                break;
            }
            c.at = pos;
            if (p.kind == piece_kind::stop_word || p.lemma.size() > max_word_bytes)
                continue;
            ++m_counts[id];
            auto [it, made] = m_b.word_ids.try_emplace(p.lemma, static_cast<uint32_t>(m_b.word_names.size()));
            if (made)
                m_b.word_names.push_back(p.lemma);
            if (m_roles && !m_roles->positions && !m_once.insert(uint64_t{it->second} << 16 | id).second)
                continue;
            m_b.occ.push_back({it->second, m_o, make_pos(id, pos)});
            // Its reading beside it, where the dictionary gives one: kana find the word written in kanji.
            if (!p.reading.empty() && p.reading != p.lemma && p.reading.size() <= max_word_bytes)
            {
                auto [ri, rmade] = m_b.word_ids.try_emplace(p.reading, static_cast<uint32_t>(m_b.word_names.size()));
                if (rmade)
                    m_b.word_names.push_back(p.reading);
                m_b.occ.push_back({ri->second, m_o, make_pos(id, pos)});
            }
            // Its parts beside it, where the index splits compounds: "haus" finds "hausboot".
            if (m_parts)
                for (const std::string& part : m_parts->split(p.lemma))
                {
                    auto [pi, pmade] = m_b.word_ids.try_emplace(part, static_cast<uint32_t>(m_b.word_names.size()));
                    if (pmade)
                        m_b.word_names.push_back(part);
                    m_b.occ.push_back({pi->second, m_o, make_pos(id, pos)});
                }
            // Its stem beside it, where the index stems: a search finds the word by its other forms.
            if (m_stemmer && m_stemmer->active())
            {
                std::string st = m_stemmer->stem(p.lemma);
                if (st != p.lemma && !st.empty())
                {
                    st.insert(st.begin(), '\x01');
                    auto [si, smade] = m_b.word_ids.try_emplace(st, static_cast<uint32_t>(m_b.word_names.size()));
                    if (smade)
                        m_b.word_names.push_back(st);
                    m_b.occ.push_back({si->second, m_o, make_pos(id, pos)});
                }
            }
            // Its grams beside it, where the index takes an edge_ngram or ngram filter: "hel" finds "hello".
            if (m_roles && (m_roles->edge_max || m_roles->gram_max))
            {
                std::vector<std::string> grams;
                if (m_roles->edge_max)
                    grams = edge_ngrams(p.lemma, m_roles->edge_min, m_roles->edge_max);
                if (m_roles->gram_max)
                    for (std::string& g : ngrams(p.lemma, m_roles->gram_min, m_roles->gram_max))
                        grams.push_back(std::move(g));
                std::sort(grams.begin(), grams.end());
                grams.erase(std::unique(grams.begin(), grams.end()), grams.end());
                for (const std::string& g : grams)
                {
                    if (g == p.lemma)
                        continue;
                    auto [gi, gmade] = m_b.word_ids.try_emplace(g, static_cast<uint32_t>(m_b.word_names.size()));
                    if (gmade)
                        m_b.word_names.push_back(g);
                    m_b.occ.push_back({gi->second, m_o, make_pos(id, pos)});
                }
            }
        }
    }

    builder& m_b;
    field_map& m_fields;
    const text_cutter& m_cutter;
    ordinal m_o;
    std::unordered_map<uint16_t, counter> m_counters;
    std::unordered_map<uint16_t, uint32_t> m_counts;
    std::vector<uint16_t> m_seen;
    std::vector<piece> m_pieces;
    const field_roles* m_roles;
    const stemmer* m_stemmer;
    const decompounder* m_parts;
    std::vector<uint32_t> m_grams;
    std::vector<uint32_t> m_runs;
    bool m_cut{false};
    // Each word and field this document has a position of, where positions are off.
    std::unordered_set<uint64_t> m_once;

    // Each run of `raw` folded as a substring search folds (text::casefold), numbered in the batch after field `id`.
    void runs_of(uint16_t id, std::string_view raw)
    {
        const std::string folded = text::casefold(raw);
        const std::string_view s = folded;
        std::string key;
        for (size_t i = 0; i < s.size();)
        {
            if (!run_byte(static_cast<unsigned char>(s[i])))
            {
                ++i;
                continue;
            }
            key.assign({static_cast<char>(id >> 8), static_cast<char>(id & 0xff)});
            for (; i < s.size() && run_byte(static_cast<unsigned char>(s[i])); ++i)
                key += s[i];
            const auto [it, fresh] = m_b.run_ids.try_emplace(key, static_cast<uint32_t>(m_b.run_names.size()));
            if (fresh)
                m_b.run_names.push_back(key);
            m_runs.push_back(it->second);
        }
    }
};

bitmap sorted_bitmap(std::vector<ordinal>& v)
{
    std::sort(v.begin(), v.end());
    return bitmap::from_sorted(v);
}

// A point as Elasticsearch takes a geo_point: {lat, lon}, [lon, lat], "lat,lon" or "POINT (lon lat)".
bool es_point(const jvalue& g, double& lat, double& lng)
{
    const auto num = [](const jvalue* x, double& out) {
        if (!x || (x->k != jvalue::kind::number && x->k != jvalue::kind::string))
            return false;
        const auto r = std::from_chars(x->s.data(), x->s.data() + x->s.size(), out);
        return r.ec == std::errc{} && std::isfinite(out);
    };
    bool ok = false;
    if (g.k == jvalue::kind::object)
        ok = num(value_at(g, "lat"), lat) && (num(value_at(g, "lon"), lng) || num(value_at(g, "lng"), lng));
    else if (g.k == jvalue::kind::array && g.items.size() >= 2)
        ok = num(&g.items[1], lat) && num(&g.items[0], lng);
    else if (g.k == jvalue::kind::string)
    {
        std::string_view s = g.s;
        if (s.starts_with("POINT") || s.starts_with("point"))
        {
            const size_t open = s.find('('), close = s.find(')');
            if (open == std::string_view::npos || close == std::string_view::npos)
                return false;
            s = s.substr(open + 1, close - open - 1);
            while (!s.empty() && s.front() == ' ')
                s.remove_prefix(1);
            const size_t sp = s.find(' ');
            jvalue a, b;
            a.k = b.k = jvalue::kind::number;
            a.s = std::string(s.substr(0, sp));
            b.s = sp == std::string_view::npos ? std::string() : std::string(s.substr(sp + 1));
            ok = num(&a, lng) && num(&b, lat);
        }
        else
        {
            const size_t comma = s.find(',');
            jvalue a, b;
            a.k = b.k = jvalue::kind::number;
            a.s = std::string(s.substr(0, comma));
            b.s = comma == std::string_view::npos ? std::string() : std::string(s.substr(comma + 1));
            while (!b.s.empty() && b.s.front() == ' ')
                b.s.erase(0, 1);
            ok = num(&a, lat) && num(&b, lng);
        }
    }
    return ok && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180;
}

bool coordinate(const jvalue* v, double& out)
{
    if (!v)
        return false;
    if (v->k == jvalue::kind::number || v->k == jvalue::kind::string)
    {
        const char* b = v->s.data();
        const auto r = std::from_chars(b, b + v->s.size(), out);
        return r.ec == std::errc{} && r.ptr == b + v->s.size() && std::isfinite(out);
    }
    return false;
}

// The per-document rows of a segment being made: its own, or a run's until it is joined to them.
struct doc_rows
{
    std::vector<ordinal>& ordinals;
    std::vector<std::string>& keys;
    std::vector<std::string>& docs;
    std::vector<uint32_t>& doc_fields;
    std::vector<uint32_t>& field_words;
    segment::geo_set& geo;
};

// What one lane made of its run of a batch's documents.
struct doc_run
{
    builder b;
    field_map fields;
    std::unique_ptr<stemmer> stems;
    std::vector<ordinal> ordinals;
    std::vector<std::string> keys, docs;
    std::vector<uint32_t> doc_fields, field_words;
    segment::geo_set geo;
};

// Run `r` added after what `b` and `rows` hold, its words, fields and runs numbered as one pass in document order
// numbers them; `known` is how many fields the index had before the batch.
void join_run(builder& b, doc_rows& rows, field_map& fields, size_t known, doc_run& r)
{
    std::vector<uint16_t> fid(r.fields.size());
    bool renumbered = false;
    for (size_t i = 0; i < fid.size(); ++i)
    {
        fid[i] = i < known ? static_cast<uint16_t>(i) : fields.id(r.fields.name(static_cast<uint16_t>(i)));
        renumbered = renumbered || fid[i] != i;
    }
    if (renumbered)
    {
        for (auto& x : r.b.occ)
            x.pos = make_pos(fid[pos_fid(x.pos)], pos_at(x.pos));
        for (size_t d = 0; d < r.doc_fields.size(); ++d)
        {
            const auto from = r.field_words.begin() + r.doc_fields[d];
            const auto to = d + 1 < r.doc_fields.size() ? r.field_words.begin() + r.doc_fields[d + 1] : r.field_words.end();
            for (auto at = from; at != to; ++at)
                *at = uint32_t{fid[*at >> 16]} << 16 | (*at & 0xffff);
            std::sort(from, to);
        }
        for (std::string& name : r.b.run_names)
        {
            const uint16_t f = fid[static_cast<uint16_t>(static_cast<unsigned char>(name[0]) << 8 |
                                                         static_cast<unsigned char>(name[1]))];
            name[0] = static_cast<char>(f >> 8);
            name[1] = static_cast<char>(f & 0xff);
        }
    }
    if (b.word_names.empty() && b.occ.empty() && b.facets.empty() && b.run_names.empty() && b.grams.empty() &&
        b.cut.empty() && b.field_docs.empty())
    {
        // The first run is taken whole; its word and run numbers are the batch's first.
        auto facets = std::move(r.b.facets);
        auto field_docs = std::move(r.b.field_docs);
        b = std::move(r.b);
        b.facets.clear();
        b.field_docs.clear();
        for (auto& [f, x] : facets)
            b.facets.emplace(fid[f], std::move(x));
        for (const auto& [f, n] : field_docs)
            b.field_docs[fid[f]] += n;
        b.run_ids.clear();
        for (uint32_t i = 0; i < b.run_names.size(); ++i)
            b.run_ids.emplace(b.run_names[i], i);
    }
    else
    {
        std::vector<uint32_t> word(r.b.word_names.size());
        for (size_t w = 0; w < word.size(); ++w)
        {
            const auto [it, made] = b.word_ids.try_emplace(r.b.word_names[w], static_cast<uint32_t>(b.word_names.size()));
            if (made)
                b.word_names.push_back(std::move(r.b.word_names[w]));
            word[w] = it->second;
        }
        b.occ.reserve(b.occ.size() + r.b.occ.size());
        for (const auto& x : r.b.occ)
            b.occ.push_back({word[x.word], x.o, x.pos});
        for (auto& [f, x] : r.b.facets)
        {
            builder::facet_build& to = b.facets[fid[f]];
            for (auto& [norm, slot] : x.strings)
                if (const auto [it, made] = to.strings.try_emplace(norm, std::move(slot)); !made)
                    it->second.second.insert(it->second.second.end(), slot.second.begin(), slot.second.end());
            for (auto& [value, list] : x.numbers)
                if (const auto [it, made] = to.numbers.try_emplace(value, std::move(list)); !made)
                    it->second.insert(it->second.end(), list.begin(), list.end());
            to.exists.insert(to.exists.end(), x.exists.begin(), x.exists.end());
            to.nulls.insert(to.nulls.end(), x.nulls.begin(), x.nulls.end());
            to.empties.insert(to.empties.end(), x.empties.begin(), x.empties.end());
        }
        for (const auto& [f, n] : r.b.field_docs)
            b.field_docs[fid[f]] += n;
        b.grams.insert(b.grams.end(), r.b.grams.begin(), r.b.grams.end());
        std::vector<uint32_t> run(r.b.run_names.size());
        for (size_t k = 0; k < run.size(); ++k)
        {
            const auto [it, made] = b.run_ids.try_emplace(r.b.run_names[k], static_cast<uint32_t>(b.run_names.size()));
            if (made)
                b.run_names.push_back(std::move(r.b.run_names[k]));
            run[k] = it->second;
        }
        for (const auto& [k, o] : r.b.runs)
            b.runs.emplace_back(run[k], o);
        b.cut.insert(b.cut.end(), r.b.cut.begin(), r.b.cut.end());
    }
    const auto base = static_cast<uint32_t>(rows.field_words.size());
    rows.ordinals.insert(rows.ordinals.end(), r.ordinals.begin(), r.ordinals.end());
    for (std::string& k : r.keys)
        rows.keys.push_back(std::move(k));
    for (std::string& d : r.docs)
        rows.docs.push_back(std::move(d));
    for (const uint32_t at : r.doc_fields)
        rows.doc_fields.push_back(base + at);
    rows.field_words.insert(rows.field_words.end(), r.field_words.begin(), r.field_words.end());
    rows.geo.geo_doc.insert(rows.geo.geo_doc.end(), r.geo.geo_doc.begin(), r.geo.geo_doc.end());
    rows.geo.geo_lat.insert(rows.geo.geo_lat.end(), r.geo.geo_lat.begin(), r.geo.geo_lat.end());
    rows.geo.geo_lng.insert(rows.geo.geo_lng.end(), r.geo.geo_lng.begin(), r.geo.geo_lng.end());
}

}   // namespace

std::shared_ptr<segment> build_segment(std::vector<staged_doc>& docs, std::vector<ordinal> tombstones,
                                       field_map& fields, const text_cutter& cutter, const field_roles* roles,
                                       const std::function<uint64_t(std::string_view)>& vocabulary,
                                       std::string_view primary_key, socketley::parallel_batch* lanes)
{
    std::sort(docs.begin(), docs.end(), [](const staged_doc& a, const staged_doc& b) { return a.o < b.o; });
    auto seg = std::make_shared<segment>();
    builder b;
    seg->ordinals.reserve(docs.size());
    seg->doc_fields.mem.reserve(docs.size() + 1);
    // One stemmer for the batch, where the index stems.
    std::unique_ptr<stemmer> stems;
    if (roles && !roles->stem.empty())
        stems = stemmer_for(roles->stem);
    // Compounds split by the words the index holds and the batch holds, each counted once a document.
    std::unordered_map<std::string, uint64_t> batch_words;
    std::unique_ptr<decompounder> parts;
    if (roles && roles->decompound)
    {
        std::vector<piece> ps;
        std::unordered_set<std::string> mine;
        const std::function<void(const jvalue&)> walk = [&](const jvalue& v) {
            if (v.k == jvalue::kind::string)
            {
                ps.clear();
                cutter.cut_into(v.s, ps);
                for (const piece& p : ps)
                    if (p.kind == piece_kind::word && !p.lemma.empty())
                        mine.insert(p.lemma);
            }
            for (const auto& [k, x] : v.members)
                walk(x);
            for (const auto& x : v.items)
                walk(x);
        };
        for (const staged_doc& d : docs)
        {
            mine.clear();
            walk(d.doc);
            for (const std::string& w : mine)
                ++batch_words[w];
        }
        parts = std::make_unique<decompounder>([&](std::string_view w) -> uint64_t {
            const auto it = batch_words.find(std::string(w));
            return (it == batch_words.end() ? 0 : it->second) + (vocabulary ? vocabulary(w) : 0);
        });
        std::string why;
        if (!roles->decompound_dict.empty())
            parts->load_dictionary(roles->decompound_dict, why);
        if (!roles->decompound_words.empty())
        {
            std::vector<std::string> words;
            words.reserve(roles->decompound_words.size());
            for (const std::string& w : roles->decompound_words)
                words.push_back(cutter.normalize(w));
            parts->take_words(words, roles->decompound_min_sub, roles->decompound_max_sub, roles->decompound_min_word,
                              roles->decompound_longest);
        }
    }
    // Documents [from, to) flattened into `bb` with the field numbers of `fm`, their rows put in `out`.
    const auto add_docs = [&](size_t from, size_t to, builder& bb, doc_rows& out, field_map& fm, const stemmer* st) {
    for (size_t i = from; i < to; ++i)
    {
        staged_doc& d = docs[i];
        out.ordinals.push_back(d.o);
        out.keys.push_back(d.key);
        std::string text;
        if (roles && !roles->stores_all() && d.doc.k == jvalue::kind::object)
        {
            // Only the fields the index stores, its primary key always.
            jvalue kept;
            kept.k = jvalue::kind::object;
            for (const auto& [name, x] : d.doc.members)
            {
                const bool listed = !roles->stored || std::find(roles->stored->begin(), roles->stored->end(), "*") !=
                                                          roles->stored->end() ||
                                    std::find(roles->stored->begin(), roles->stored->end(), name) != roles->stored->end();
                const bool left = std::find(roles->unstored.begin(), roles->unstored.end(), name) != roles->unstored.end();
                if (name == primary_key || (listed && !left))
                    kept.members.emplace_back(name, x);
            }
            write_json(text, kept);
        }
        else
            write_json(text, d.doc);
        if (roles && roles->doc_limit && text.size() > roles->doc_limit)
            text = "{\"_cut\":true}";
        out.docs.push_back(std::move(text));
        flattener f(bb, fm, cutter, d.o, roles, st, parts.get());
        f.document(d.doc);
        out.doc_fields.push_back(static_cast<uint32_t>(out.field_words.size()));
        out.field_words.insert(out.field_words.end(), f.m_field_words.begin(), f.m_field_words.end());
        if (roles && !roles->geo_field.empty())
        {
            double lat = 0, lng = 0;
            if (const jvalue* g = value_at(d.doc, roles->geo_field); g && es_point(*g, lat, lng))
            {
                out.geo.geo_doc.push_back(d.o);
                out.geo.geo_lat.push_back(lat);
                out.geo.geo_lng.push_back(lng);
            }
        }
        else if (const jvalue* g = value_at(d.doc, "_geo"); g && g->k == jvalue::kind::object)
        {
            double lat = 0, lng = 0;
            if (coordinate(value_at(*g, "lat"), lat) && coordinate(value_at(*g, "lng"), lng))
            {
                out.geo.geo_doc.push_back(d.o);
                out.geo.geo_lat.push_back(lat);
                out.geo.geo_lng.push_back(lng);
            }
        }
    }
    };
    // A run of documents per lane, of at least run_docs each, as a lane's wake costs about what one document does.
    constexpr size_t run_docs = 32;
    const size_t runs = lanes ? std::min<size_t>(lanes->lanes(), docs.size() / run_docs) : 1;
    doc_rows rows{seg->ordinals, seg->keys, seg->docs, seg->doc_fields.mem, seg->field_words.mem, seg->geo};
    if (runs < 2)
        add_docs(0, docs.size(), b, rows, fields, stems.get());
    else
    {
        // Each run numbers the fields it is first to meet on its own; the joins in order then number them as one
        // pass over every document would.
        const size_t known = fields.size();
        std::vector<doc_run> each(runs);
        for (doc_run& r : each)
        {
            r.fields = fields;
            if (roles && !roles->stem.empty())
                r.stems = stemmer_for(roles->stem);
        }
        lanes->run(
            runs,
            [&](size_t i, unsigned) {
                doc_run& r = each[i];
                doc_rows mine{r.ordinals, r.keys, r.docs, r.doc_fields, r.field_words, r.geo};
                add_docs(docs.size() * i / runs, docs.size() * (i + 1) / runs, r.b, mine, r.fields, r.stems.get());
            },
            2);
        for (doc_run& r : each)
            join_run(b, rows, fields, known, r);
    }
    seg->doc_fields.mem.push_back(static_cast<uint32_t>(seg->field_words.mem.size()));
    std::sort(tombstones.begin(), tombstones.end());
    tombstones.erase(std::unique(tombstones.begin(), tombstones.end()), tombstones.end());
    seg->tombstones = std::move(tombstones);

    // Words in byte order, and the occurrences by word, document and position.
    std::vector<uint32_t> order(b.word_names.size());
    for (uint32_t i = 0; i < order.size(); ++i)
        order[i] = i;
    std::sort(order.begin(), order.end(), [&](uint32_t x, uint32_t y) { return b.word_names[x] < b.word_names[y]; });
    std::vector<uint32_t> rank(order.size());
    for (uint32_t i = 0; i < order.size(); ++i)
        rank[order[i]] = i;
    for (auto& o : b.occ)
        o.word = rank[o.word];
    // By word in place, a bucket per word (American flag sort: no second array of every occurrence), then each word's
    // occurrences by document and position, which they mostly are already, as each document's are appended in order.
    {
        std::vector<size_t> next(order.size() + 1, 0);
        for (const auto& o : b.occ)
            ++next[o.word + 1];
        for (size_t w = 1; w < next.size(); ++w)
            next[w] += next[w - 1];
        std::vector<size_t> end(next.begin() + 1, next.end());
        for (size_t w = 0; w < order.size(); ++w)
            while (next[w] < end[w])
            {
                builder::occurrence x = b.occ[next[w]];
                while (x.word != w)
                    std::swap(x, b.occ[next[x.word]++]);
                b.occ[next[w]++] = x;
            }
        const auto by_doc = [](const builder::occurrence& x, const builder::occurrence& y) {
            return std::tie(x.o, x.pos) < std::tie(y.o, y.pos);
        };
        size_t from = 0;
        for (size_t w = 0; w < order.size(); ++w)
        {
            const auto a = b.occ.begin() + static_cast<std::ptrdiff_t>(from), z = b.occ.begin() + static_cast<std::ptrdiff_t>(end[w]);
            if (!std::is_sorted(a, z, by_doc))
                std::sort(a, z, by_doc);
            from = end[w];
        }
    }
    seg->words.reserve(order.size());
    for (const uint32_t i : order)
        seg->words.push_back(std::move(b.word_names[i]));
    seg->word_post.reserve(seg->words.size() + 1);
    seg->positions.mem.reserve(b.occ.size());
    size_t at = 0;
    for (uint32_t w = 0; w < seg->words.size(); ++w)
    {
        seg->word_post.push_back(static_cast<uint32_t>(seg->post_doc.mem.size()));
        while (at < b.occ.size() && b.occ[at].word == w)
        {
            const ordinal o = b.occ[at].o;
            seg->post_doc.mem.push_back(o);
            seg->post_pos.mem.push_back(static_cast<uint32_t>(seg->positions.mem.size()));
            while (at < b.occ.size() && b.occ[at].word == w && b.occ[at].o == o)
            {
                if (seg->positions.mem.size() == seg->post_pos.mem.back() || seg->positions.mem.back() != b.occ[at].pos)
                    seg->positions.mem.push_back(b.occ[at].pos);
                ++at;
            }
        }
    }
    seg->word_post.push_back(static_cast<uint32_t>(seg->post_doc.mem.size()));
    seg->post_pos.mem.push_back(static_cast<uint32_t>(seg->positions.mem.size()));

    for (auto& [id, f] : b.facets)
    {
        segment::facet& out = seg->facets[id];
        for (auto& [norm, slot] : f.strings)
        {
            out.strings.push_back(norm);
            out.originals.push_back(std::move(slot.first));
            out.string_docs.push_back(sorted_bitmap(slot.second));
        }
        for (auto& [value, list] : f.numbers)
        {
            out.numbers.push_back(value);
            out.number_docs.push_back(sorted_bitmap(list));
        }
        out.exists = sorted_bitmap(f.exists);
        out.nulls = sorted_bitmap(f.nulls);
        out.empties = sorted_bitmap(f.empties);
    }
    seg->field_docs = std::move(b.field_docs);
    std::sort(b.grams.begin(), b.grams.end());
    seg->gs.gram_docs.reserve(b.grams.size());
    for (size_t i = 0; i < b.grams.size(); ++i)
    {
        if (i == 0 || b.grams[i].first != b.grams[i - 1].first)
        {
            seg->gs.gram_keys.push_back(b.grams[i].first);
            seg->gs.gram_off.push_back(static_cast<uint32_t>(seg->gs.gram_docs.size()));
        }
        seg->gs.gram_docs.push_back(b.grams[i].second);
    }
    if (!seg->gs.gram_keys.empty())
        seg->gs.gram_off.push_back(static_cast<uint32_t>(seg->gs.gram_docs.size()));
    if (roles && !roles->runs.empty())
    {
        seg->has_runs = true;
        // Runs in byte order, each batch number mapped to its place there.
        std::vector<uint32_t> order(b.run_names.size()), place(b.run_names.size());
        for (uint32_t i = 0; i < order.size(); ++i)
            order[i] = i;
        std::sort(order.begin(), order.end(), [&](uint32_t x, uint32_t y) { return b.run_names[x] < b.run_names[y]; });
        seg->rs.runs.reserve(order.size());
        for (uint32_t i = 0; i < order.size(); ++i)
        {
            place[order[i]] = i;
            seg->rs.runs.push_back(std::move(b.run_names[order[i]]));
        }
        for (auto& [r, o] : b.runs)
            r = place[r];
        std::sort(b.runs.begin(), b.runs.end());
        seg->rs.run_off.assign(seg->rs.runs.size() + 1, 0);
        seg->rs.run_docs.reserve(b.runs.size());
        for (const auto& [r, o] : b.runs)
        {
            ++seg->rs.run_off[r + 1];
            seg->rs.run_docs.push_back(o);
        }
        for (size_t i = 1; i < seg->rs.run_off.size(); ++i)
            seg->rs.run_off[i] += seg->rs.run_off[i - 1];
        seg->rs.index_runs();
        seg->cut = std::move(b.cut);
        std::sort(seg->cut.begin(), seg->cut.end());
    }
    // Each embedder's vectors from the documents' `_vectors`: an array of numbers, or {"embeddings": ...} holding one
    // or several, as Meilisearch takes them.
    if (roles)
        for (const embedder_role& e : roles->embedders)
        {
            std::shared_ptr<hnsw> g;
            std::vector<float> v;
            for (const staged_doc& d : docs)
            {
                const jvalue* all = value_at(d.doc, "_vectors");
                const jvalue* mine = nullptr;
                if (!e.field.empty())
                    mine = value_at(d.doc, e.field);
                else if (all && all->k == jvalue::kind::object)
                    for (const auto& [k, x] : all->members)
                        if (k == e.name)
                            mine = &x;
                if (mine && mine->k == jvalue::kind::object)
                {
                    // A vector the embedder made for text the document no longer renders to is passed over.
                    const jvalue* tag = value_at(*mine, "x-socketley-tag");
                    if (tag && tag->k == jvalue::kind::string && e.tmpl &&
                        tag->s != embed_tag(e.fingerprint, e.tmpl->render(d.doc, e.searchable, e.max_bytes)))
                        continue;
                    mine = value_at(*mine, "embeddings");
                }
                if (!mine || mine->k != jvalue::kind::array || mine->items.empty())
                    continue;
                const auto take = [&](const jvalue& arr) {
                    v.clear();
                    for (const jvalue& x : arr.items)
                        if (x.k == jvalue::kind::number)
                            v.push_back(std::strtof(x.s.c_str(), nullptr));
                    // Dimensions not stated are the first vector's.
                    if (!g && !v.empty() && (!e.dims || v.size() == e.dims))
                    {
                        g = std::make_shared<hnsw>(v.size(), vec_metric::cosine);
                        g->set_form(e.quant, e.half);
                    }
                    if (g && v.size() == g->dim())
                        g->add(d.o, v);
                };
                if (mine->items.front().k == jvalue::kind::array)
                    for (const jvalue& one : mine->items)
                        take(one);
                else
                    take(*mine);
            }
            if (g && g->size())
            {
                g->quantize();
                seg->vectors.push_back({e.name, std::move(g)});
            }
        }
    seg->make_term_stats();
    return seg;
}

// ---- merging ----

std::shared_ptr<segment> merge_segments(const std::vector<std::shared_ptr<const segment>>& on_disk,
                                        const std::vector<bitmap>& deleted, bool keep_tombstones, doc_writer* sink,
                                        const std::string& spill)
{
    // The parts read whole, so the merge walks memory, or their postings left paged where it spills; it runs off the
    // loop.
    const bool streaming = !spill.empty() && std::all_of(on_disk.begin(), on_disk.end(), [](const auto& p) { return p->file != nullptr; });
    std::vector<std::shared_ptr<const segment>> parts;
    for (const auto& p : on_disk)
        parts.push_back(p->file ? p->materialized(!streaming) : p);
    auto seg = std::make_shared<segment>();
    if (streaming)
    {
        seg->spill = std::make_shared<segment::spilled>();
        std::string why;
        if (!seg->spill->post_doc.open(spill + ".pd.tmp", why) || !seg->spill->post_pos.open(spill + ".pp.tmp", why) ||
            !seg->spill->positions.open(spill + ".ps.tmp", why))
            return nullptr;
    }
    // The documents that live, from every part, by ordinal; an ordinal lives in at most one part.
    struct live
    {
        ordinal o;
        uint32_t part;
        uint32_t local;
    };
    std::vector<live> docs;
    for (uint32_t p = 0; p < parts.size(); ++p)
        for (uint32_t i = 0; i < parts[p]->ordinals.size(); ++i)
            if (!deleted[p].contains(parts[p]->ordinals[i]))
                docs.push_back({parts[p]->ordinals[i], p, i});
    std::sort(docs.begin(), docs.end(), [](const live& a, const live& b) { return a.o < b.o; });
    bitmap kept;
    {
        std::vector<ordinal> os;
        os.reserve(docs.size());
        for (const live& d : docs)
            os.push_back(d.o);
        kept = bitmap::from_sorted(os);
    }
    for (const live& d : docs)
    {
        const segment& s = *parts[d.part];
        seg->ordinals.push_back(d.o);
        seg->keys.push_back(s.keys[d.local]);
        // Streamed into the merged segment's file where it has one, else held as the parts' were.
        if (sink)
            sink->add(s.doc(d.local).text);
        else
            seg->docs.emplace_back(s.doc(d.local).text);
        seg->doc_fields.mem.push_back(static_cast<uint32_t>(seg->field_words.mem.size()));
        seg->field_words.mem.insert(seg->field_words.mem.end(), s.field_words.mem.begin() + s.doc_fields.mem[d.local],
                                s.field_words.mem.begin() + s.doc_fields.mem[d.local + 1]);
    }
    seg->doc_fields.mem.push_back(static_cast<uint32_t>(seg->field_words.mem.size()));
    if (keep_tombstones)
    {
        std::vector<ordinal> t;
        for (const auto& p : parts)
            t.insert(t.end(), p->tombstones.begin(), p->tombstones.end());
        std::sort(t.begin(), t.end());
        t.erase(std::unique(t.begin(), t.end()), t.end());
        seg->tombstones = std::move(t);
    }
    // Words: a k-way merge of the parts' sorted lists.
    std::vector<size_t> cursor(parts.size(), 0);
    if (streaming)
    {
        // Each word's entries from the parts' pages, written out as they are made, its term statistics beside them.
        segment::spilled& out = *seg->spill;
        std::vector<uint32_t> bmax, fdf, fdf_at;
        std::vector<std::pair<uint16_t, uint32_t>> per_field;
        std::vector<segment::posting> held(parts.size());
        struct entry
        {
            ordinal o;
            uint32_t part;
            uint32_t k;
        };
        std::vector<entry> entries;
        while (true)
        {
            const std::string* least = nullptr;
            for (size_t p = 0; p < parts.size(); ++p)
                if (cursor[p] < parts[p]->words.size() && (!least || parts[p]->words[cursor[p]] < *least))
                    least = &parts[p]->words[cursor[p]];
            if (!least)
                break;
            const std::string word = *least;
            entries.clear();
            for (uint32_t p = 0; p < parts.size(); ++p)
            {
                const segment& s = *parts[p];
                held[p] = segment::posting{};
                if (cursor[p] >= s.words.size() || s.words[cursor[p]] != word)
                    continue;
                const size_t w = cursor[p]++;
                held[p] = s.posting_of(w);
                // A page that cannot be read fails the merge: its entries are not dropped.
                if (held[p].docs.size() != s.word_post[w + 1] - s.word_post[w])
                    return nullptr;
                for (uint32_t k = 0; k < held[p].docs.size(); ++k)
                    if (!deleted[p].contains(held[p].docs[k]))
                        entries.push_back({held[p].docs[k], p, k});
            }
            if (entries.empty())
                continue;
            std::sort(entries.begin(), entries.end(), [](const entry& a, const entry& b) { return a.o < b.o; });
            seg->words.push_back(word);
            seg->word_post.push_back(static_cast<uint32_t>(out.post_doc.size()));
            fdf_at.push_back(static_cast<uint32_t>(fdf.size()));
            per_field.clear();
            uint32_t most = 0;
            for (size_t n = 0; n < entries.size(); ++n)
            {
                const entry& e = entries[n];
                const segment::posting& ps = held[e.part];
                const uint32_t* p0 = ps.pos_begin(e.k);
                const uint32_t* p1 = ps.pos_end(e.k);
                out.post_doc.push(e.o);
                out.post_pos.push(static_cast<uint32_t>(out.positions.size()));
                out.positions.push(p0, static_cast<size_t>(p1 - p0));
                // As make_term_stats() takes them: per block of entries the most positions, per field its entries.
                most = std::max(most, static_cast<uint32_t>(p1 - p0));
                if ((n + 1) % segment::stat_block == 0 || n + 1 == entries.size())
                {
                    bmax.push_back(most);
                    most = 0;
                }
                int last = -1;
                for (const uint32_t* q = p0; q < p1; ++q)
                {
                    const int fid = static_cast<int>(pos_fid(*q));
                    if (fid == last)
                        continue;
                    last = fid;
                    const auto it = std::find_if(per_field.begin(), per_field.end(), [&](const auto& x) { return x.first == fid; });
                    if (it == per_field.end())
                        per_field.push_back({static_cast<uint16_t>(fid), 1});
                    else
                        ++it->second;
                }
            }
            std::sort(per_field.begin(), per_field.end());
            for (const auto& [fid, n] : per_field)
            {
                fdf.push_back(fid);
                fdf.push_back(n);
            }
        }
        seg->word_post.push_back(static_cast<uint32_t>(out.post_doc.size()));
        out.post_pos.push(static_cast<uint32_t>(out.positions.size()));
        fdf_at.push_back(static_cast<uint32_t>(fdf.size()));
        std::string why;
        if (!out.post_doc.finish(why) || !out.post_pos.finish(why) || !out.positions.finish(why))
            return nullptr;
        seg->post_bmax.mem = std::move(bmax);
        seg->word_fdf.mem = std::move(fdf);
        seg->word_fdf_at.mem = std::move(fdf_at);
        seg->index_term_stats();
    }
    while (!streaming)
    {
        const std::string* least = nullptr;
        for (size_t p = 0; p < parts.size(); ++p)
            if (cursor[p] < parts[p]->words.size() && (!least || parts[p]->words[cursor[p]] < *least))
                least = &parts[p]->words[cursor[p]];
        if (!least)
            break;
        const std::string word = *least;
        struct entry
        {
            ordinal o;
            uint32_t part;
            uint32_t at;
        };
        std::vector<entry> entries;
        for (uint32_t p = 0; p < parts.size(); ++p)
        {
            const segment& s = *parts[p];
            if (cursor[p] >= s.words.size() || s.words[cursor[p]] != word)
                continue;
            const size_t w = cursor[p]++;
            for (uint32_t e = s.word_post[w]; e < s.word_post[w + 1]; ++e)
                if (!deleted[p].contains(s.post_doc.mem[e]))
                    entries.push_back({s.post_doc.mem[e], p, e});
        }
        if (entries.empty())
            continue;
        std::sort(entries.begin(), entries.end(), [](const entry& a, const entry& b) { return a.o < b.o; });
        seg->words.push_back(word);
        seg->word_post.push_back(static_cast<uint32_t>(seg->post_doc.mem.size()));
        for (const entry& e : entries)
        {
            const segment& s = *parts[e.part];
            seg->post_doc.mem.push_back(e.o);
            seg->post_pos.mem.push_back(static_cast<uint32_t>(seg->positions.mem.size()));
            seg->positions.mem.insert(seg->positions.mem.end(), s.positions.mem.begin() + s.post_pos.mem[e.at],
                                  s.positions.mem.begin() + s.post_pos.mem[e.at + 1]);
        }
    }
    if (!streaming)
    {
        seg->word_post.push_back(static_cast<uint32_t>(seg->post_doc.mem.size()));
        seg->post_pos.mem.push_back(static_cast<uint32_t>(seg->positions.mem.size()));
    }
    // Facets: values merged by value, their documents unioned and cut to those that live.
    std::unordered_map<uint16_t, std::vector<const segment::facet*>> by_field;
    std::unordered_map<uint16_t, std::vector<uint32_t>> part_of;
    for (uint32_t p = 0; p < parts.size(); ++p)
        for (const auto& [id, f] : parts[p]->facets)
        {
            by_field[id].push_back(&f);
            part_of[id].push_back(p);
        }
    for (const auto& [id, list] : by_field)
    {
        std::map<std::string, std::pair<std::string, bitmap>> strings;
        std::map<double, bitmap> numbers;
        bitmap exists, nulls, empties;
        for (const segment::facet* f : list)
        {
            for (size_t i = 0; i < f->strings.size(); ++i)
            {
                const bitmap d = f->string_docs[i] & kept;
                if (d.empty())
                    continue;
                auto& slot = strings[f->strings[i]];
                // The original of the lowest ordinal holding the value.
                if (slot.second.empty() || d.min() < slot.second.min())
                    slot.first = f->originals[i];
                slot.second |= d;
            }
            for (size_t i = 0; i < f->numbers.size(); ++i)
            {
                const bitmap d = f->number_docs[i] & kept;
                if (!d.empty())
                    numbers[f->numbers[i]] |= d;
            }
            exists |= f->exists & kept;
            nulls |= f->nulls & kept;
            empties |= f->empties & kept;
        }
        if (exists.empty())
            continue;
        segment::facet& out = seg->facets[id];
        for (auto& [norm, slot] : strings)
        {
            out.strings.push_back(norm);
            out.originals.push_back(std::move(slot.first));
            out.string_docs.push_back(std::move(slot.second));
        }
        for (auto& [value, d] : numbers)
        {
            out.numbers.push_back(value);
            out.number_docs.push_back(std::move(d));
        }
        out.exists = std::move(exists);
        out.nulls = std::move(nulls);
        out.empties = std::move(empties);
        seg->field_docs[id] = static_cast<uint32_t>(out.exists.size());
    }
    for (uint32_t p = 0; p < parts.size(); ++p)
        for (size_t i = 0; i < parts[p]->geo.geo_doc.size(); ++i)
            if (!deleted[p].contains(parts[p]->geo.geo_doc[i]))
            {
                seg->geo.geo_doc.push_back(parts[p]->geo.geo_doc[i]);
                seg->geo.geo_lat.push_back(parts[p]->geo.geo_lat[i]);
                seg->geo.geo_lng.push_back(parts[p]->geo.geo_lng[i]);
            }
    {
        std::vector<size_t> idx(seg->geo.geo_doc.size());
        for (size_t i = 0; i < idx.size(); ++i)
            idx[i] = i;
        std::sort(idx.begin(), idx.end(), [&](size_t a, size_t b) { return seg->geo.geo_doc[a] < seg->geo.geo_doc[b]; });
        std::vector<ordinal> d;
        std::vector<double> la, ln;
        for (const size_t i : idx)
        {
            d.push_back(seg->geo.geo_doc[i]);
            la.push_back(seg->geo.geo_lat[i]);
            ln.push_back(seg->geo.geo_lng[i]);
        }
        seg->geo.geo_doc = std::move(d);
        seg->geo.geo_lat = std::move(la);
        seg->geo.geo_lng = std::move(ln);
    }
    // Trigram postings: per trigram, the live documents of every part, which are distinct across parts.
    {
        std::vector<size_t> at(parts.size(), 0);
        for (;;)
        {
            uint32_t g = UINT32_MAX;
            bool any = false;
            for (uint32_t p = 0; p < parts.size(); ++p)
                if (at[p] < parts[p]->gs.gram_keys.size() && (!any || parts[p]->gs.gram_keys[at[p]] < g))
                {
                    g = parts[p]->gs.gram_keys[at[p]];
                    any = true;
                }
            if (!any)
                break;
            const size_t first = seg->gs.gram_docs.size();
            for (uint32_t p = 0; p < parts.size(); ++p)
            {
                const segment& s = *parts[p];
                if (at[p] >= s.gs.gram_keys.size() || s.gs.gram_keys[at[p]] != g)
                    continue;
                for (uint32_t i = s.gs.gram_off[at[p]]; i < s.gs.gram_off[at[p] + 1]; ++i)
                    if (!deleted[p].contains(s.gs.gram_docs[i]))
                        seg->gs.gram_docs.push_back(s.gs.gram_docs[i]);
                ++at[p];
            }
            if (seg->gs.gram_docs.size() == first)
                continue;
            std::sort(seg->gs.gram_docs.begin() + static_cast<ptrdiff_t>(first), seg->gs.gram_docs.end());
            seg->gs.gram_keys.push_back(g);
            seg->gs.gram_off.push_back(static_cast<uint32_t>(first));
        }
        seg->gs.gram_off.push_back(static_cast<uint32_t>(seg->gs.gram_docs.size()));
        if (seg->gs.gram_keys.empty())
            seg->gs.gram_off.clear();
    }
    // Run postings, where every part has them: per run, the live documents of every part.
    if (std::all_of(parts.begin(), parts.end(), [](const auto& p) { return p->has_runs; }))
    {
        seg->has_runs = true;
        seg->rs.run_off.push_back(0);
        std::vector<size_t> at(parts.size(), 0);
        for (;;)
        {
            const std::string* r = nullptr;
            for (uint32_t p = 0; p < parts.size(); ++p)
                if (at[p] < parts[p]->rs.runs.size() && (!r || parts[p]->rs.runs[at[p]] < *r))
                    r = &parts[p]->rs.runs[at[p]];
            if (!r)
                break;
            const std::string run = *r;
            const size_t first = seg->rs.run_docs.size();
            for (uint32_t p = 0; p < parts.size(); ++p)
            {
                const segment& s = *parts[p];
                if (at[p] >= s.rs.runs.size() || s.rs.runs[at[p]] != run)
                    continue;
                for (uint32_t i = s.rs.run_off[at[p]]; i < s.rs.run_off[at[p] + 1]; ++i)
                    if (!deleted[p].contains(s.rs.run_docs[i]))
                        seg->rs.run_docs.push_back(s.rs.run_docs[i]);
                ++at[p];
            }
            if (seg->rs.run_docs.size() == first)
                continue;
            std::sort(seg->rs.run_docs.begin() + static_cast<ptrdiff_t>(first), seg->rs.run_docs.end());
            seg->rs.runs.push_back(run);
            seg->rs.run_off.push_back(static_cast<uint32_t>(seg->rs.run_docs.size()));
        }
        seg->rs.index_runs();
        for (uint32_t p = 0; p < parts.size(); ++p)
            for (const ordinal o : parts[p]->cut)
                if (!deleted[p].contains(o))
                    seg->cut.push_back(o);
        std::sort(seg->cut.begin(), seg->cut.end());
    }
    // Each embedder's graph built again from the parts' vectors that are kept.
    std::vector<std::string> names;
    for (const auto& part : parts)
        for (const auto& [name, g] : part->vectors)
            if (std::find(names.begin(), names.end(), name) == names.end())
                names.push_back(name);
    for (const std::string& name : names)
    {
        std::shared_ptr<hnsw> g;
        for (size_t p = 0; p < parts.size(); ++p)
            if (const hnsw* src = parts[p]->vectors_of(name))
            {
                if (!g)
                {
                    g = std::make_shared<hnsw>(src->dim(), src->metric());
                    g->set_form(src->quant(), src->half());
                }
                for (size_t n = 0; n < src->size(); ++n)
                    if (!deleted[p].contains(src->id_at(n)))
                    {
                        const vec_view x = src->vector_at(n);
                        if (x.size() == src->dim())
                            g->add(src->id_at(n), x);
                    }
            }
        if (g && g->size())
        {
            g->quantize();
            seg->vectors.push_back({name, std::move(g)});
        }
    }
    if (!streaming)
        seg->make_term_stats();
    return seg;
}

void segment::make_term_stats()
{
    std::vector<uint32_t> bmax, fdf, fdf_at;
    fdf_at.reserve(words.size() + 1);
    std::vector<std::pair<uint16_t, uint32_t>> per_field;
    for (size_t w = 0; w + 1 < word_post.size(); ++w)
    {
        fdf_at.push_back(static_cast<uint32_t>(fdf.size()));
        per_field.clear();
        const size_t from = word_post[w], to = word_post[w + 1];
        for (size_t b = from; b < to; b += stat_block)
        {
            uint32_t most = 0;
            for (size_t e = b; e < to && e < b + stat_block; ++e)
            {
                const uint32_t p0 = post_pos.at(e), p1 = post_pos.at(e + 1);
                most = std::max(most, p1 - p0);
                // The entry's fields, each once: positions are ascending, so a field's run together.
                int last = -1;
                for (uint32_t p = p0; p < p1; ++p)
                {
                    const int fid = static_cast<int>(pos_fid(positions.at(p)));
                    if (fid == last)
                        continue;
                    last = fid;
                    const auto it = std::find_if(per_field.begin(), per_field.end(),
                                                 [&](const auto& x) { return x.first == fid; });
                    if (it == per_field.end())
                        per_field.push_back({static_cast<uint16_t>(fid), 1});
                    else
                        ++it->second;
                }
            }
            bmax.push_back(most);
        }
        std::sort(per_field.begin(), per_field.end());
        for (const auto& [fid, n] : per_field)
        {
            fdf.push_back(fid);
            fdf.push_back(n);
        }
    }
    fdf_at.push_back(static_cast<uint32_t>(fdf.size()));
    post_bmax.mem = std::move(bmax);
    word_fdf.mem = std::move(fdf);
    word_fdf_at.mem = std::move(fdf_at);
    index_term_stats();
}

bool segment::index_term_stats()
{
    bmax_at.clear();
    if (word_fdf_at.size() != words.size() + 1 || word_post.size() != words.size() + 1)
    {
        post_bmax = u32_array{};
        word_fdf = u32_array{};
        word_fdf_at = u32_array{};
        return false;
    }
    bmax_at.reserve(words.size() + 1);
    uint32_t n = 0;
    for (size_t w = 0; w < words.size(); ++w)
    {
        bmax_at.push_back(n);
        n += static_cast<uint32_t>((word_post[w + 1] - word_post[w] + stat_block - 1) / stat_block);
    }
    bmax_at.push_back(n);
    if (post_bmax.size() != n || word_fdf_at.at(words.size()) != word_fdf.size())
    {
        bmax_at.clear();
        post_bmax = u32_array{};
        word_fdf = u32_array{};
        word_fdf_at = u32_array{};
        return false;
    }
    return true;
}

// ---- the file form ----

namespace
{

constexpr char seg_magic[8] = {'S', 'K', 'L', 'S', 'E', 'G', '0', '1'};
// A segment whose documents stand in a file of their own: no text beside the keys, its trigram section always there, a
// flag before the run section, the documents' table last.
constexpr char seg_magic2[8] = {'S', 'K', 'L', 'S', 'E', 'G', '0', '2'};
constexpr char seg_magic3[8] = {'S', 'K', 'L', 'S', 'E', 'G', '0', '3'};

void put_v(std::string& out, uint64_t v)
{
    bytes::append_uvarint(out, v);
}

void put_s(std::string& out, std::string_view s)
{
    put_v(out, s.size());
    out.append(s);
}

void put_u32s(std::string& out, const std::vector<uint32_t>& v, bool delta)
{
    put_v(out, v.size());
    uint32_t prev = 0;
    for (const uint32_t x : v)
    {
        put_v(out, delta ? x - prev : x);
        prev = x;
    }
}

void put_f64(std::string& out, double d)
{
    uint64_t u = 0;
    std::memcpy(&u, &d, 8);
    bytes::append64(out, u);
}

void put_bitmap(std::string& out, const bitmap& b)
{
    std::string s;
    b.write(s);
    put_s(out, s);
}

struct reader
{
    std::string_view in;
    size_t at{0};
    bool ok{true};

    uint64_t v()
    {
        uint64_t x = 0;
        if (ok && !bytes::load_uvarint(in.data(), in.size(), at, x))
            ok = false;
        return ok ? x : 0;
    }
    // A count, refused when it is more than the bytes left could hold.
    size_t count(size_t least_bytes_each = 1)
    {
        const uint64_t n = v();
        if (ok && n > (in.size() - at) / std::max<size_t>(least_bytes_each, 1))
            ok = false;
        return ok ? static_cast<size_t>(n) : 0;
    }
    std::string_view s()
    {
        const size_t n = count();
        if (!ok)
            return {};
        const std::string_view r = in.substr(at, n);
        at += n;
        return r;
    }
    void u32s(std::vector<uint32_t>& out, bool delta)
    {
        const size_t n = count();
        out.clear();
        out.reserve(n);
        uint32_t prev = 0;
        for (size_t i = 0; i < n && ok; ++i)
        {
            const uint64_t x = v();
            const uint64_t y = delta ? uint64_t{prev} + x : x;
            if (y > 0xffffffffu)
                ok = false;
            prev = static_cast<uint32_t>(y);
            out.push_back(prev);
        }
    }
    double f64()
    {
        if (!ok || in.size() - at < 8)
        {
            ok = false;
            return 0;
        }
        const uint64_t u = bytes::load64(in.data() + at);
        at += 8;
        double d = 0;
        std::memcpy(&d, &u, 8);
        return d;
    }
    bitmap bm()
    {
        bitmap b;
        const std::string_view raw = s();
        if (ok && !bitmap::read(raw, b))
            ok = false;
        return b;
    }
};

bool ascending(const std::vector<uint32_t>& v, bool strict)
{
    for (size_t i = 1; i < v.size(); ++i)
        if (strict ? v[i] <= v[i - 1] : v[i] < v[i - 1])
            return false;
    return true;
}

}   // namespace

void segment::write_vectors(std::string& out) const
{
    out.append("SKLVEC01", 8);
    const size_t body = out.size();
    put_v(out, vectors.size());
    for (const auto& [name, g] : vectors)
    {
        put_s(out, name);
        std::string bytes;
        g->write(bytes);
        put_s(out, bytes);
    }
    bytes::append32(out, crc::crc32c(std::string_view(out).substr(body)));
}

bool segment::read_vectors(std::string_view in, segment& out, std::shared_ptr<const seg_file> file)
{
    if (in.size() < 12 || in.substr(0, 8) != "SKLVEC01")
        return false;
    const std::string_view body = in.substr(8, in.size() - 12);
    uint32_t crc = 0;
    for (int i = 0; i < 4; ++i)
        crc |= static_cast<uint32_t>(static_cast<uint8_t>(in[in.size() - 4 + static_cast<size_t>(i)])) << (8 * i);
    if (crc::crc32c(body) != crc)
        return false;
    reader r(body);
    const size_t n = r.count();
    for (size_t i = 0; i < n && r.ok; ++i)
    {
        std::string name = std::string(r.s());
        const std::string_view bytes = r.s();
        auto g = std::make_shared<hnsw>();
        // Each graph's pages cached under a kind of its own within the file.
        if (!r.ok || !g->read(bytes, file, static_cast<uint64_t>(bytes.data() - in.data()), static_cast<uint32_t>(1 + i)))
            return false;
        out.vectors.push_back({std::move(name), std::move(g)});
    }
    return r.ok && r.at == body.size();
}

namespace
{

// The parts v3 keeps apart from its meta, each read whole when a reader first needs it.
void write_facet_part(std::string& out, const segment::facet& f)
{
    put_v(out, f.strings.size());
    for (size_t i = 0; i < f.strings.size(); ++i)
    {
        put_s(out, f.strings[i]);
        put_s(out, f.originals[i]);
        put_bitmap(out, f.string_docs[i]);
    }
    put_v(out, f.numbers.size());
    for (size_t i = 0; i < f.numbers.size(); ++i)
    {
        put_f64(out, f.numbers[i]);
        put_bitmap(out, f.number_docs[i]);
    }
    put_bitmap(out, f.exists);
    put_bitmap(out, f.nulls);
    put_bitmap(out, f.empties);
}

bool read_facet_part(std::string_view in, segment::facet& f)
{
    reader r{in};
    const size_t ns = r.count(3);
    for (size_t k = 0; k < ns && r.ok; ++k)
    {
        f.strings.emplace_back(r.s());
        f.originals.emplace_back(r.s());
        f.string_docs.push_back(r.bm());
    }
    const size_t nn = r.count(9);
    for (size_t k = 0; k < nn && r.ok; ++k)
    {
        f.numbers.push_back(r.f64());
        f.number_docs.push_back(r.bm());
    }
    f.exists = r.bm();
    f.nulls = r.bm();
    f.empties = r.bm();
    return r.ok && r.at == in.size();
}

void write_geo_part(std::string& out, const segment::geo_set& g)
{
    put_u32s(out, g.geo_doc, true);
    for (size_t i = 0; i < g.geo_doc.size(); ++i)
    {
        put_f64(out, g.geo_lat[i]);
        put_f64(out, g.geo_lng[i]);
    }
}

bool read_geo_part(std::string_view in, segment::geo_set& g)
{
    reader r{in};
    r.u32s(g.geo_doc, true);
    for (size_t i = 0; i < g.geo_doc.size() && r.ok; ++i)
    {
        g.geo_lat.push_back(r.f64());
        g.geo_lng.push_back(r.f64());
    }
    return r.ok && r.at == in.size() && ascending(g.geo_doc, true);
}

void write_grams_part(std::string& out, const segment::gram_set& g)
{
    put_u32s(out, g.gram_keys, true);
    put_u32s(out, g.gram_keys.empty() ? std::vector<uint32_t>{0} : g.gram_off, true);
    put_v(out, g.gram_docs.size());
    for (size_t k = 0; k < g.gram_keys.size(); ++k)
        for (uint32_t i = g.gram_off[k], prev = 0; i < g.gram_off[k + 1]; prev = g.gram_docs[i++])
            put_v(out, g.gram_docs[i] - prev);
}

bool read_grams_part(std::string_view in, segment::gram_set& g)
{
    reader r{in};
    r.u32s(g.gram_keys, true);
    r.u32s(g.gram_off, true);
    const size_t n = r.count();
    if (!r.ok || g.gram_off.size() != g.gram_keys.size() + 1 || g.gram_off.front() != 0 || g.gram_off.back() != n ||
        !ascending(g.gram_keys, true) || !ascending(g.gram_off, false))
        return false;
    g.gram_docs.resize(n);
    for (size_t k = 0; k < g.gram_keys.size() && r.ok; ++k)
    {
        uint64_t prev = 0;
        for (uint32_t i = g.gram_off[k]; i < g.gram_off[k + 1] && r.ok; ++i)
        {
            const uint64_t x = r.v() + prev;
            if (x > 0xffffffffu || (i > g.gram_off[k] && x == prev))
                return false;
            g.gram_docs[i] = static_cast<uint32_t>(prev = x);
        }
    }
    if (g.gram_keys.empty())
        g.gram_off.clear();
    return r.ok && r.at == in.size();
}

void write_runs_part(std::string& out, const segment::run_set& rs)
{
    put_v(out, rs.runs.size());
    for (const auto& run : rs.runs)
        put_s(out, run);
    put_v(out, rs.run_docs.size());
    for (size_t k = 0; k < rs.runs.size(); ++k)
    {
        put_v(out, rs.run_off[k + 1] - rs.run_off[k]);
        for (uint32_t i = rs.run_off[k], prev = 0; i < rs.run_off[k + 1]; prev = rs.run_docs[i++])
            put_v(out, rs.run_docs[i] - prev);
    }
}

bool read_runs_part(std::string_view in, segment::run_set& rs)
{
    reader r{in};
    const size_t n = r.count(3);
    rs.runs.reserve(n);
    for (size_t k = 0; k < n && r.ok; ++k)
    {
        const std::string_view run = r.s();
        if (run.size() < 3 || (k > 0 && !(rs.runs.back() < run)))
            return false;
        rs.runs.emplace_back(run);
    }
    const size_t total = r.count();
    rs.run_off.assign(1, 0);
    rs.run_docs.reserve(total);
    for (size_t k = 0; k < rs.runs.size() && r.ok; ++k)
    {
        const size_t m = r.count();
        if (m == 0 || rs.run_docs.size() + m > total)
            return false;
        uint64_t prev = 0;
        for (size_t i = 0; i < m && r.ok; ++i)
        {
            const uint64_t x = r.v() + prev;
            if (x > 0xffffffffu || (i > 0 && x == prev))
                return false;
            rs.run_docs.push_back(static_cast<uint32_t>(prev = x));
        }
        rs.run_off.push_back(static_cast<uint32_t>(rs.run_docs.size()));
    }
    if (!r.ok || rs.run_docs.size() != total || r.at != in.size())
        return false;
    rs.index_runs();
    return true;
}

constexpr uint32_t kind_grams = 100, kind_runs = 101, kind_geo = 102, kind_facet = 1000;

}   // namespace

namespace
{

// The paged parts of a v3 segment, in their order.
constexpr const char* paged_names[5] = {"post_doc", "post_pos", "positions", "doc_fields", "field_words"};
// The top-k statistics, parts a segment written before them lacks.
constexpr const char* stat_names[3] = {"post_bmax", "word_fdf", "word_fdf_at"};

}   // namespace

void segment::write(std::string& out) const
{
    write_to([&out](std::string_view b) {
        out += b;
        return true;
    });
}

bool segment::write_to(const std::function<bool(std::string_view)>& sink) const
{
    // v3 (8.3.4): the magic, the resident part `meta` (v2's body, the paged arrays empty in it), each paged array as
    // its pages and their index, a TOC of every part (place, length, CRC32C, count), its length and the CRC32C of all
    // after the magic, a part of 4 KiB or more on a 4 KiB boundary.
    const bool outside = !doc_index.empty();
    uint64_t pos = 0;
    uint32_t all = 0;
    bool ok = true;
    // Bytes on their way out, the file's CRC32C taken over all after the magic.
    const auto emit = [&](std::string_view b) {
        if (!ok || b.empty())
            return;
        if (pos >= 8)
            all = crc::crc32c(b, all);
        pos += b.size();
        ok = sink(b);
    };
    emit(std::string_view(seg_magic3, 8));
    struct part
    {
        std::string name;
        uint64_t at{0}, len{0};
        uint32_t crc{0};
        uint64_t count{0};
    };
    std::vector<part> parts;
    const auto pad = [&](uint64_t len) {
        if (len >= 4096 && pos % 4096)
            emit(std::string(4096 - pos % 4096, '\0'));
    };
    const auto add = [&](std::string name, const std::string& bytes, uint64_t count) {
        pad(bytes.size());
        parts.push_back({std::move(name), pos, bytes.size(), crc::crc32c(bytes), count});
        emit(bytes);
    };
    std::string meta;
    meta += static_cast<char>(outside ? 1 : 0);
    write_body(meta, outside, false, false);
    add("meta", meta, 0);
    const u32_array* arrays[5] = {&post_doc, &post_pos, &positions, &doc_fields, &field_words};
    const u32_spill* spilled_arrays[3] = {spill ? &spill->post_doc : nullptr, spill ? &spill->post_pos : nullptr,
                                          spill ? &spill->positions : nullptr};
    for (int i = 0; i < 5; ++i)
    {
        if (i < 3 && spilled_arrays[i])
        {
            // A merge's spilled postings copied page by page, their CRC32C taken as they pass.
            const u32_spill& sp = *spilled_arrays[i];
            pad(sp.bytes());
            part pt{paged_names[i], pos, sp.bytes(), 0, sp.size()};
            ok = ok && sp.copy_pages([&](std::string_view chunk) {
                pt.crc = crc::crc32c(chunk, pt.crc);
                emit(chunk);
                return ok;
            });
            parts.push_back(std::move(pt));
            add(std::string(paged_names[i]) + ".idx", sp.index(), sp.size());
            continue;
        }
        const std::vector<uint32_t> values = arrays[i]->all();
        std::string pages, index;
        u32_array::write_pages(values, pages, index);
        add(paged_names[i], pages, values.size());
        add(std::string(paged_names[i]) + ".idx", index, values.size());
    }
    if (has_term_stats())
    {
        const u32_array* stats[3] = {&post_bmax, &word_fdf, &word_fdf_at};
        for (int i = 0; i < 3; ++i)
        {
            const std::vector<uint32_t> values = stats[i]->all();
            std::string pages, index;
            u32_array::write_pages(values, pages, index);
            add(stat_names[i], pages, values.size());
            add(std::string(stat_names[i]) + ".idx", index, values.size());
        }
    }
    std::vector<uint16_t> fids;
    for (const auto& [id, f] : facets)
        fids.push_back(id);
    std::sort(fids.begin(), fids.end());
    for (const uint16_t id : fids)
    {
        std::string part;
        write_facet_part(part, facets.at(id));
        add("facet." + std::to_string(id), part, 0);
    }
    if (!geo.geo_doc.empty())
    {
        std::string part;
        write_geo_part(part, geo);
        add("geo", part, 0);
    }
    if (!gs.gram_keys.empty())
    {
        std::string part;
        write_grams_part(part, gs);
        add("grams", part, 0);
    }
    if (has_runs && !rs.runs.empty())
    {
        std::string part;
        write_runs_part(part, rs);
        add("runs", part, 0);
    }
    std::string toc;
    put_v(toc, parts.size());
    for (const part& p : parts)
    {
        put_s(toc, p.name);
        put_v(toc, p.at);
        put_v(toc, p.len);
        put_v(toc, p.count);
        bytes::append32(toc, p.crc);
    }
    emit(toc);
    std::string tail;
    bytes::append32(tail, static_cast<uint32_t>(toc.size()));
    emit(tail);
    // The CRC32C of all after the magic, itself not in it.
    std::string last;
    bytes::append32(last, all);
    if (ok)
        ok = sink(last);
    return ok;
}

void segment::write_body(std::string& out, bool outside, bool arrays, bool groups) const
{
    // v3's meta leaves the facets, geo points, trigram and run postings to parts of their own.
    static const std::unordered_map<uint16_t, facet> no_facets;
    static const geo_set no_geo;
    static const gram_set no_grams;
    static const run_set no_runs;
    const auto& FA = groups ? facets : no_facets;
    const geo_set& GE = groups ? geo : no_geo;
    const gram_set& GS = groups ? gs : no_grams;
    const run_set& RS = groups ? rs : no_runs;
    const auto big = [&](const u32_array& a) { return arrays ? a.all() : std::vector<uint32_t>{}; };
    put_u32s(out, ordinals, true);
    for (size_t i = 0; i < ordinals.size(); ++i)
    {
        put_s(out, keys[i]);
        if (!outside)
            put_s(out, docs[i]);
    }
    put_u32s(out, tombstones, true);
    put_v(out, words.size());
    for (const auto& w : words)
        put_s(out, w);
    put_u32s(out, word_post, true);
    put_u32s(out, big(post_doc), false);
    put_u32s(out, big(post_pos), true);
    put_u32s(out, big(positions), false);
    put_u32s(out, big(doc_fields), true);
    put_u32s(out, big(field_words), false);
    put_v(out, FA.size());
    std::vector<uint16_t> ids;
    for (const auto& [id, f] : FA)
        ids.push_back(id);
    std::sort(ids.begin(), ids.end());
    for (const uint16_t id : ids)
    {
        const facet& f = FA.at(id);
        put_v(out, id);
        put_v(out, f.strings.size());
        for (size_t i = 0; i < f.strings.size(); ++i)
        {
            put_s(out, f.strings[i]);
            put_s(out, f.originals[i]);
            put_bitmap(out, f.string_docs[i]);
        }
        put_v(out, f.numbers.size());
        for (size_t i = 0; i < f.numbers.size(); ++i)
        {
            put_f64(out, f.numbers[i]);
            put_bitmap(out, f.number_docs[i]);
        }
        put_bitmap(out, f.exists);
        put_bitmap(out, f.nulls);
        put_bitmap(out, f.empties);
    }
    put_u32s(out, GE.geo_doc, true);
    for (size_t i = 0; i < GE.geo_doc.size(); ++i)
    {
        put_f64(out, GE.geo_lat[i]);
        put_f64(out, GE.geo_lng[i]);
    }
    put_v(out, field_docs.size());
    for (const uint16_t id : [&] {
             std::vector<uint16_t> v;
             for (const auto& [k, n] : field_docs)
                 v.push_back(k);
             std::sort(v.begin(), v.end());
             return v;
         }())
    {
        put_v(out, id);
        put_v(out, field_docs.at(id));
    }
    // The trigram postings come last and only where there are any or run postings follow, so a segment written before
    // them reads as one; then the run postings, where it has them.
    if (!GS.gram_keys.empty() || has_runs || outside)
    {
        put_u32s(out, GS.gram_keys, true);
        put_u32s(out, GS.gram_keys.empty() ? std::vector<uint32_t>{0} : GS.gram_off, true);
        put_v(out, GS.gram_docs.size());
        for (size_t k = 0; k < GS.gram_keys.size(); ++k)
            for (uint32_t i = GS.gram_off[k], prev = 0; i < GS.gram_off[k + 1]; prev = GS.gram_docs[i++])
                put_v(out, GS.gram_docs[i] - prev);
    }
    if (outside)
        put_v(out, has_runs ? 1 : 0);
    if (has_runs)
    {
        put_v(out, RS.runs.size());
        for (const auto& r : RS.runs)
            put_s(out, r);
        put_v(out, RS.run_docs.size());
        for (size_t k = 0; k < RS.runs.size(); ++k)
        {
            put_v(out, RS.run_off[k + 1] - RS.run_off[k]);
            for (uint32_t i = RS.run_off[k], prev = 0; i < RS.run_off[k + 1]; prev = RS.run_docs[i++])
                put_v(out, RS.run_docs[i] - prev);
        }
        put_u32s(out, cut, true);
    }
    if (outside)
    {
        const doc_table& t = doc_index;
        put_v(out, t.block_raw.size());
        for (size_t b = 0; b < t.block_raw.size(); ++b)
        {
            put_v(out, t.block_at[b + 1] - t.block_at[b]);
            put_v(out, t.block_raw[b]);
            put_v(out, t.block_crc[b]);
        }
        for (size_t i = 0; i < t.doc_block.size(); ++i)
        {
            put_v(out, t.doc_block[i] - (i ? t.doc_block[i - 1] : 0));
            put_v(out, t.doc_start[i]);
            put_v(out, t.doc_len[i]);
        }
    }
}

bool segment::check_arrays() const
{
    // The bounds the postings and the field lengths are read by, the first and last of each, ascending, a paged array
    // by its first and last pages (each page carries its own CRC32C).
    const size_t n_doc = post_doc.size(), n_pp = post_pos.size(), n_pos = positions.size();
    const size_t n_df = doc_fields.size(), n_fw = field_words.size();
    if (n_pp != n_doc + 1 || n_df != ordinals.size() + 1 || word_post.back() != n_doc)
        return false;
    if (post_pos.at(0) != 0 || post_pos.at(n_pp - 1) != n_pos || doc_fields.at(0) != 0 || doc_fields.at(n_df - 1) != n_fw)
        return false;
    if (!post_pos.paged() && (!ascending(post_pos.mem, false) || !ascending(doc_fields.mem, false)))
        return false;
    return true;
}

bool segment::check_file(std::string_view in)
{
    if (in.size() < 12)
        return false;
    if (std::memcmp(in.data(), seg_magic, 8) != 0 && std::memcmp(in.data(), seg_magic2, 8) != 0 &&
        std::memcmp(in.data(), seg_magic3, 8) != 0 && in.substr(0, 8) != "SKLVEC01")
        return false;
    return bytes::load32(in.data() + in.size() - 4) == crc::crc32c(in.substr(8, in.size() - 12));
}

namespace
{

struct toc_entry
{
    std::string name;
    uint64_t at{0}, len{0}, count{0};
    uint32_t crc{0};
};

// A v3 file's TOC from its last bytes (`tail` the file's end, `size` the file's length); false where it is not one.
bool read_toc(std::string_view tail, uint64_t size, std::vector<toc_entry>& out)
{
    if (tail.size() < 8)
        return false;
    // In 64 bits: a length near 4 GiB wrapped past the check in 32 and sent substr past the end.
    const uint64_t len = bytes::load32(tail.data() + tail.size() - 8);
    if (len + 8 > tail.size() || len + 8 > size)
        return false;
    std::string_view t = tail.substr(tail.size() - 8 - len, len);
    size_t at = 0;
    uint64_t n = 0;
    if (!bytes::load_uvarint(t.data(), t.size(), at, n) || n > 70000)
        return false;
    const uint64_t toc_at = size - 8 - len;
    for (uint64_t i = 0; i < n; ++i)
    {
        toc_entry e;
        uint64_t nl = 0;
        if (!bytes::load_uvarint(t.data(), t.size(), at, nl) || nl > 64 || at + nl > t.size())
            return false;
        e.name.assign(t.substr(at, nl));
        at += nl;
        if (!bytes::load_uvarint(t.data(), t.size(), at, e.at) || !bytes::load_uvarint(t.data(), t.size(), at, e.len) ||
            !bytes::load_uvarint(t.data(), t.size(), at, e.count) || at + 4 > t.size())
            return false;
        e.crc = bytes::load32(t.data() + at);
        at += 4;
        if (e.at < 8 || e.len > toc_at || e.at > toc_at - e.len || e.count > 0xffffffffu)
            return false;
        out.push_back(std::move(e));
    }
    return at == t.size();
}

const toc_entry* find_part(const std::vector<toc_entry>& toc, std::string_view name)
{
    for (const auto& e : toc)
        if (e.name == name)
            return &e;
    return nullptr;
}

}   // namespace

bool segment::read(std::string_view in, segment& out)
{
    out = segment{};
    if (in.size() >= 16 && std::memcmp(in.data(), seg_magic3, 8) == 0)
    {
        // A v3 file whole in memory: every part checked and read.
        if (bytes::load32(in.data() + in.size() - 4) != crc::crc32c(in.substr(8, in.size() - 12)))
            return false;
        std::vector<toc_entry> toc;
        if (!read_toc(in, in.size(), toc))
            return false;
        const auto bytes_of = [&](const toc_entry& e) { return in.substr(e.at, e.len); };
        for (const auto& e : toc)
            if (crc::crc32c(bytes_of(e)) != e.crc)
                return false;
        const toc_entry* meta = find_part(toc, "meta");
        if (!meta || meta->len < 1)
            return false;
        size_t counts[5];
        for (int i = 0; i < 5; ++i)
        {
            const toc_entry* p = find_part(toc, paged_names[i]);
            if (!p)
                return false;
            counts[i] = p->count;
        }
        const std::string_view m = bytes_of(*meta);
        if (!parse_body(m.substr(1), m[0] == 1, out, counts))
            return false;
        u32_array* arrays[5] = {&out.post_doc, &out.post_pos, &out.positions, &out.doc_fields, &out.field_words};
        for (int i = 0; i < 5; ++i)
        {
            const toc_entry* p = find_part(toc, paged_names[i]);
            const toc_entry* x = find_part(toc, std::string(paged_names[i]) + ".idx");
            if (!x || !arrays[i]->load(bytes_of(*p), counts[i], bytes_of(*x)))
                return false;
        }
        {
            u32_array* stats[3] = {&out.post_bmax, &out.word_fdf, &out.word_fdf_at};
            bool all = true;
            for (int i = 0; i < 3 && all; ++i)
            {
                const toc_entry* p = find_part(toc, stat_names[i]);
                const toc_entry* x = find_part(toc, std::string(stat_names[i]) + ".idx");
                all = p && x && stats[i]->load(bytes_of(*p), p->count, bytes_of(*x));
            }
            if (all)
                out.index_term_stats();
            else
                for (u32_array* a : stats)
                    *a = u32_array{};
        }
        for (const auto& e : toc)
        {
            bool ok = true;
            if (e.name == "grams")
                ok = read_grams_part(bytes_of(e), out.gs);
            else if (e.name == "runs")
                ok = out.has_runs && read_runs_part(bytes_of(e), out.rs);
            else if (e.name == "geo")
                ok = read_geo_part(bytes_of(e), out.geo);
            else if (e.name.rfind("facet.", 0) == 0)
            {
                uint32_t fid = 0;
                ok = std::from_chars(e.name.data() + 6, e.name.data() + e.name.size(), fid).ec == std::errc{} &&
                     fid <= 0xffff && read_facet_part(bytes_of(e), out.facets[static_cast<uint16_t>(fid)]);
            }
            if (!ok)
                return false;
        }
        return out.check_arrays();
    }
    if (in.size() < 12 || (std::memcmp(in.data(), seg_magic, 8) != 0 && std::memcmp(in.data(), seg_magic2, 8) != 0))
        return false;
    const bool outside = std::memcmp(in.data(), seg_magic2, 8) == 0;
    const std::string_view body = in.substr(8, in.size() - 12);
    if (bytes::load32(in.data() + in.size() - 4) != crc::crc32c(body))
        return false;
    return parse_body(body, outside, out, nullptr) && out.check_arrays();
}

bool segment::parse_body(std::string_view body, bool outside, segment& out, const size_t* counts)
{
    reader r{body};
    r.u32s(out.ordinals, true);
    if (!r.ok || !ascending(out.ordinals, true))
        return false;
    for (size_t i = 0; i < out.ordinals.size() && r.ok; ++i)
    {
        out.keys.emplace_back(r.s());
        if (!outside)
            out.docs.emplace_back(r.s());
    }
    r.u32s(out.tombstones, true);
    const size_t nwords = r.count();
    for (size_t i = 0; i < nwords && r.ok; ++i)
        out.words.emplace_back(r.s());
    r.u32s(out.word_post, true);
    r.u32s(out.post_doc.mem, false);
    r.u32s(out.post_pos.mem, true);
    r.u32s(out.positions.mem, false);
    r.u32s(out.doc_fields.mem, true);
    r.u32s(out.field_words.mem, false);
    if (!r.ok)
        return false;
    // Every index into another array within it, so a read never runs past one; arrays in parts of their own (v3)
    // are checked once read, by their counts here.
    const size_t n_doc = counts ? counts[0] : out.post_doc.mem.size(), n_pos = counts ? counts[2] : out.positions.mem.size();
    const size_t n_pp = counts ? counts[1] : out.post_pos.mem.size(), n_df = counts ? counts[3] : out.doc_fields.mem.size();
    if (out.word_post.size() != out.words.size() + 1 || out.word_post.front() != 0 || out.word_post.back() != n_doc ||
        n_pp != n_doc + 1 || n_df != out.ordinals.size() + 1 || !ascending(out.word_post, false) || (n_pos > 0xffffffffu))
        return false;
    for (size_t i = 1; i < out.words.size(); ++i)
        if (!(out.words[i - 1] < out.words[i]))
            return false;
    const size_t nfacets = r.count(2);
    for (size_t i = 0; i < nfacets && r.ok; ++i)
    {
        const uint64_t id = r.v();
        if (id > 0xffff)
            return false;
        facet& f = out.facets[static_cast<uint16_t>(id)];
        const size_t ns = r.count(3);
        for (size_t k = 0; k < ns && r.ok; ++k)
        {
            f.strings.emplace_back(r.s());
            f.originals.emplace_back(r.s());
            f.string_docs.push_back(r.bm());
        }
        const size_t nn = r.count(9);
        for (size_t k = 0; k < nn && r.ok; ++k)
        {
            f.numbers.push_back(r.f64());
            f.number_docs.push_back(r.bm());
        }
        f.exists = r.bm();
        f.nulls = r.bm();
        f.empties = r.bm();
    }
    r.u32s(out.geo.geo_doc, true);
    for (size_t i = 0; i < out.geo.geo_doc.size() && r.ok; ++i)
    {
        out.geo.geo_lat.push_back(r.f64());
        out.geo.geo_lng.push_back(r.f64());
    }
    const size_t nfd = r.count(2);
    for (size_t i = 0; i < nfd && r.ok; ++i)
    {
        const uint64_t id = r.v();
        const uint64_t n = r.v();
        if (id > 0xffff || n > 0xffffffffu)
            return false;
        out.field_docs[static_cast<uint16_t>(id)] = static_cast<uint32_t>(n);
    }
    if (r.ok && (outside || r.at < body.size()))
    {
        r.u32s(out.gs.gram_keys, true);
        r.u32s(out.gs.gram_off, true);
        const size_t n = r.count();
        if (!r.ok || out.gs.gram_off.size() != out.gs.gram_keys.size() + 1 || out.gs.gram_off.front() != 0 ||
            out.gs.gram_off.back() != n || !ascending(out.gs.gram_keys, true) || !ascending(out.gs.gram_off, false))
            return false;
        out.gs.gram_docs.resize(n);
        for (size_t k = 0; k < out.gs.gram_keys.size() && r.ok; ++k)
        {
            uint64_t prev = 0;
            for (uint32_t i = out.gs.gram_off[k]; i < out.gs.gram_off[k + 1] && r.ok; ++i)
            {
                const uint64_t x = r.v() + prev;
                if (x > 0xffffffffu || (i > out.gs.gram_off[k] && x == prev))
                    return false;
                out.gs.gram_docs[i] = static_cast<uint32_t>(prev = x);
            }
        }
        if (out.gs.gram_keys.empty())
            out.gs.gram_off.clear();
    }
    if (r.ok && (outside ? r.v() == 1 : r.at < body.size()))
    {
        const size_t n = r.count(3);
        out.rs.runs.reserve(n);
        for (size_t k = 0; k < n && r.ok; ++k)
        {
            const std::string_view run = r.s();
            if (run.size() < 3 || (k > 0 && !(out.rs.runs.back() < run)))
                return false;
            out.rs.runs.emplace_back(run);
        }
        const size_t total = r.count();
        out.rs.run_off.assign(1, 0);
        out.rs.run_docs.reserve(total);
        for (size_t k = 0; k < out.rs.runs.size() && r.ok; ++k)
        {
            const size_t m = r.count();
            if (m == 0 || out.rs.run_docs.size() + m > total)
                return false;
            uint64_t prev = 0;
            for (size_t i = 0; i < m && r.ok; ++i)
            {
                const uint64_t x = r.v() + prev;
                if (x > 0xffffffffu || (i > 0 && x == prev))
                    return false;
                out.rs.run_docs.push_back(static_cast<uint32_t>(prev = x));
            }
            out.rs.run_off.push_back(static_cast<uint32_t>(out.rs.run_docs.size()));
        }
        r.u32s(out.cut, true);
        if (!r.ok || out.rs.run_docs.size() != total || !ascending(out.cut, true))
            return false;
        out.has_runs = true;
        out.rs.index_runs();
    }
    if (r.ok && outside)
    {
        doc_table& t = out.doc_index;
        const size_t nb = r.count(3);
        uint64_t at = 0;
        t.block_at.push_back(0);
        for (size_t b = 0; b < nb && r.ok; ++b)
        {
            at += r.v();
            const uint64_t raw = r.v(), crc = r.v();
            if (raw > 0xffffffffu || crc > 0xffffffffu)
                return false;
            t.block_at.push_back(at);
            t.block_raw.push_back(static_cast<uint32_t>(raw));
            t.block_crc.push_back(static_cast<uint32_t>(crc));
        }
        uint64_t block = 0;
        for (size_t i = 0; i < out.ordinals.size() && r.ok; ++i)
        {
            block += r.v();
            const uint64_t start = r.v(), len = r.v();
            if (block >= nb || start + len > t.block_raw[block])
                return false;
            t.doc_block.push_back(static_cast<uint32_t>(block));
            t.doc_start.push_back(static_cast<uint32_t>(start));
            t.doc_len.push_back(static_cast<uint32_t>(len));
        }
    }
    return r.ok && r.at == body.size();
}

}   // namespace socketley::search

namespace socketley::search
{

std::shared_ptr<segment> segment::open_file(const std::string& path, std::string& why)
{
    auto seg = std::make_shared<segment>();
    auto file = seg_file::open(path, why);
    if (!file)
        return nullptr;
    struct stat st{};
    if (::fstat(file->fd, &st) != 0 || st.st_size < 16)
        return why = path + " is no segment", nullptr;
    const uint64_t size = static_cast<uint64_t>(st.st_size);
    // Its pages asked of the kernel now (advice: it reads what it can spare), read ahead while the segment is opened
    // and the first searches start, a file past 4 GiB left to be read as searches ask.
    if (size <= (uint64_t{4} << 30))
        (void)::posix_fadvise(file->fd, 0, static_cast<off_t>(size), POSIX_FADV_WILLNEED);
    std::string head;
    if (!read_at(file->fd, 0, 8, head))
        return why = path + " cannot be read", nullptr;
    if (std::memcmp(head.data(), seg_magic3, 8) != 0)
    {
        // An older segment, read whole into memory as before.
        std::string bytes;
        if (!read_at(file->fd, 0, size, bytes) || !read(bytes, *seg))
            return why = path + " is damaged", nullptr;
        return seg;
    }
    // The TOC from the end (its length in the last 8 bytes), then `meta` whole; the paged arrays keep only their
    // index in memory, the other parts only their place.
    std::string last;
    if (!read_at(file->fd, size - 8, 8, last))
        return why = path + " cannot be read", nullptr;
    const uint64_t tail_len = uint64_t{bytes::load32(last.data())} + 8;
    std::string tail;
    if (tail_len + 8 > size || !read_at(file->fd, size - tail_len, tail_len, tail))
        return why = path + " has no readable table of its parts", nullptr;
    std::vector<toc_entry> toc;
    if (!read_toc(tail, size, toc))
        return why = path + " has no readable table of its parts", nullptr;
    const auto part = [&](std::string_view name, std::string& out) -> const toc_entry* {
        const toc_entry* e = find_part(toc, name);
        if (!e || !read_at(file->fd, e->at, e->len, out) || crc::crc32c(out) != e->crc)
            return nullptr;
        return e;
    };
    std::string meta;
    if (!part("meta", meta) || meta.empty())
        return why = path + ": its part meta is damaged", nullptr;
    size_t counts[5];
    for (int i = 0; i < 5; ++i)
    {
        const toc_entry* p = find_part(toc, paged_names[i]);
        if (!p)
            return why = path + " lacks its part " + paged_names[i], nullptr;
        counts[i] = p->count;
    }
    if (!parse_body(std::string_view(meta).substr(1), meta[0] == 1, *seg, counts))
        return why = path + ": its part meta does not read", nullptr;
    u32_array* arrays[5] = {&seg->post_doc, &seg->post_pos, &seg->positions, &seg->doc_fields, &seg->field_words};
    for (int i = 0; i < 5; ++i)
    {
        std::string index;
        const toc_entry* p = find_part(toc, paged_names[i]);
        const toc_entry* x = part(std::string(paged_names[i]) + ".idx", index);
        if (!x || !arrays[i]->page_from(file, static_cast<uint32_t>(1 + i), p->at, counts[i], index))
            return why = path + ": the index of " + paged_names[i] + " is damaged", nullptr;
    }
    if (!seg->check_arrays())
        return why = path + ": its postings do not agree with its words", nullptr;
    {
        // The top-k statistics, paged as the postings are; a file without them, or with ones that do not fit, is
        // searched without them.
        u32_array* stats[3] = {&seg->post_bmax, &seg->word_fdf, &seg->word_fdf_at};
        bool all = true;
        for (int i = 0; i < 3 && all; ++i)
        {
            std::string index;
            const toc_entry* p = find_part(toc, stat_names[i]);
            const toc_entry* x = p ? part(std::string(stat_names[i]) + ".idx", index) : nullptr;
            all = x && stats[i]->page_from(file, static_cast<uint32_t>(6 + i), p->at, p->count, index);
        }
        if (all)
            seg->index_term_stats();
        else
            for (u32_array* a : stats)
                *a = u32_array{};
    }
    for (const toc_entry& e : toc)
    {
        uint32_t kind = 0;
        if (e.name == "grams")
            kind = kind_grams;
        else if (e.name == "runs")
            kind = kind_runs;
        else if (e.name == "geo")
            kind = kind_geo;
        else if (e.name.rfind("facet.", 0) == 0)
        {
            uint32_t fid = 0;
            if (std::from_chars(e.name.data() + 6, e.name.data() + e.name.size(), fid).ec != std::errc{} || fid > 0xffff)
                return why = path + ": a part named " + e.name + " is no facet", nullptr;
            kind = kind_facet + fid;
            seg->lazy_facets.push_back(static_cast<uint16_t>(fid));
        }
        else
            continue;
        seg->lazy[e.name] = lazy_part{e.at, e.len, e.crc, kind};
    }
    std::sort(seg->lazy_facets.begin(), seg->lazy_facets.end());
    seg->file = std::move(file);
    return seg;
}

bool segment::open_vectors(const std::string& path, std::string& why)
{
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0)
        return errno == ENOENT || (why = path + " cannot be read: " + std::strerror(errno), false);
    auto file = seg_file::open(path, why);
    if (!file)
        return false;
    std::string bytes;
    segment got;
    if (::fstat(file->fd, &st) != 0 || !read_at(file->fd, 0, static_cast<size_t>(st.st_size), bytes) ||
        !read_vectors(bytes, got, file))
        return why = path + " is damaged", false;
    vectors = std::move(got.vectors);
    return true;
}

bool segment::page_out(const std::string& path, std::string& why)
{
    const auto opened = open_file(path, why);
    if (!opened || !opened->file)
        return why = why.empty() ? path + " is no v3 segment" : why, false;
    const size_t docs_n = spill ? spill->post_doc.size() : post_doc.size();
    const size_t pos_n = spill ? spill->positions.size() : positions.size();
    if (opened->post_doc.size() != docs_n || opened->positions.size() != pos_n)
        return why = path + " does not hold the segment just written", false;
    // A merge's spill files are let go: the postings are read from the segment's own file now.
    spill.reset();
    post_doc = std::move(opened->post_doc);
    post_pos = std::move(opened->post_pos);
    positions = std::move(opened->positions);
    doc_fields = std::move(opened->doc_fields);
    field_words = std::move(opened->field_words);
    post_bmax = std::move(opened->post_bmax);
    word_fdf = std::move(opened->word_fdf);
    word_fdf_at = std::move(opened->word_fdf_at);
    bmax_at = std::move(opened->bmax_at);
    lazy = std::move(opened->lazy);
    lazy_facets = std::move(opened->lazy_facets);
    gs = gram_set{};
    rs = run_set{};
    geo = geo_set{};
    facets.clear();
    file = opened->file;
    return true;
}

namespace
{

// A group part of a segment on disk, decoded through the cache.
template <class T, class Read>
std::shared_ptr<const T> load_part(const std::shared_ptr<const seg_file>& file, const segment::lazy_part& p, Read read)
{
    const seg_file& f = *file;
    const std::string key = cache_key(f.id, p.kind, 0);
    if (auto held = cache_get(key))
        return std::static_pointer_cast<const T>(held);
    // A pass that only finds out what it needs: the read left to the pool.
    if (cache_defer(key, [file, p, read] { (void)load_part<T>(file, p, read); }))
        return nullptr;
    std::string bytes;
    if (!read_at(f.fd, p.at, p.len, bytes) || crc::crc32c(bytes) != p.crc)
        return nullptr;
    auto obj = std::make_shared<T>();
    if (!read(bytes, *obj))
        return nullptr;
    // The decoded part weighs about what its bytes did, a little more for what they unpack into.
    return std::static_pointer_cast<const T>(cache_put(key, std::move(obj), bytes.size() * 2 + 256));
}

}   // namespace

segment::part_ref<segment::gram_set> segment::grams() const
{
    static const gram_set none;
    const auto it = file ? lazy.find("grams") : lazy.end();
    if (it == lazy.end())
        return {file ? &none : &gs, nullptr};
    auto p = load_part<gram_set>(file, it->second, read_grams_part);
    return p ? part_ref<gram_set>{p.get(), p} : part_ref<gram_set>{&none, nullptr};
}

segment::part_ref<segment::run_set> segment::run_postings() const
{
    static const run_set none;
    const auto it = file ? lazy.find("runs") : lazy.end();
    if (it == lazy.end())
        return {file ? &none : &rs, nullptr};
    auto p = load_part<run_set>(file, it->second, read_runs_part);
    return p ? part_ref<run_set>{p.get(), p} : part_ref<run_set>{&none, nullptr};
}

segment::part_ref<segment::geo_set> segment::geo_points() const
{
    static const geo_set none;
    const auto it = file ? lazy.find("geo") : lazy.end();
    if (it == lazy.end())
        return {file ? &none : &geo, nullptr};
    auto p = load_part<geo_set>(file, it->second, read_geo_part);
    return p ? part_ref<geo_set>{p.get(), p} : part_ref<geo_set>{&none, nullptr};
}

segment::part_ref<segment::facet> segment::facet_of(uint16_t fid) const
{
    if (!file)
    {
        const auto it = facets.find(fid);
        return it == facets.end() ? part_ref<facet>{} : part_ref<facet>{&it->second, nullptr};
    }
    const auto it = lazy.find("facet." + std::to_string(fid));
    if (it == lazy.end())
        return {};
    auto p = load_part<facet>(file, it->second, read_facet_part);
    return p ? part_ref<facet>{p.get(), p} : part_ref<facet>{};
}

std::vector<uint16_t> segment::facet_fids() const
{
    if (file)
        return lazy_facets;
    std::vector<uint16_t> out;
    for (const auto& [fid, f] : facets)
        out.push_back(fid);
    std::sort(out.begin(), out.end());
    return out;
}

std::shared_ptr<const segment> segment::materialized(bool postings) const
{
    auto copy = std::make_shared<segment>(*this);
    if (file)
    {
        // The group parts read into memory, as a merge walks them.
        if (const auto g = grams(); g)
            copy->gs = *g;
        if (const auto r = run_postings(); r)
            copy->rs = *r;
        if (const auto g = geo_points(); g)
            copy->geo = *g;
        for (const uint16_t fid : facet_fids())
            if (const auto f = facet_of(fid); f)
                copy->facets[fid] = *f;
        copy->lazy.clear();
        copy->lazy_facets.clear();
    }
    // Its own prefix summaries: the cache is per segment and holds no paged bytes.
    copy->prefixes = std::make_shared<prefix_cache>();
    for (u32_array* a : {&copy->doc_fields, &copy->field_words, &copy->post_bmax, &copy->word_fdf, &copy->word_fdf_at})
        a->unpage();
    if (postings)
    {
        for (u32_array* a : {&copy->post_doc, &copy->post_pos, &copy->positions})
            a->unpage();
        copy->file.reset();
    }
    return copy;
}

segment::posting segment::posting_of(size_t w) const
{
    posting out;
    if (w + 1 >= word_post.size())
        return out;
    const uint32_t e0 = word_post[w], e1 = word_post[w + 1];
    out.docs = post_doc.range(e0, e1);
    out.bounds = post_pos.range(e0, e1 + 1);
    if (out.bounds.size() == static_cast<size_t>(e1 - e0) + 1 && out.docs.size() == static_cast<size_t>(e1 - e0) &&
        out.bounds.front() <= out.bounds.back())
        out.pos = positions.range(out.bounds.front(), out.bounds.back());
    if (out.bounds.size() != static_cast<size_t>(e1 - e0) + 1 || out.docs.size() != static_cast<size_t>(e1 - e0) ||
        out.pos.size() != static_cast<size_t>(out.bounds.back() - out.bounds.front()))
    {
        // A page that cannot be read: the word has no entries rather than bounds past what is there.
        out.docs = u32_view();
        out.bounds = u32_view();
    }
    return out;
}

u32_view segment::fields_of(size_t l) const
{
    const u32_view d = doc_fields.range(l, l + 2);
    if (d.size() != 2 || d[0] > d[1])
        return {};
    return field_words.range(d[0], d[1]);
}

}   // namespace socketley::search
