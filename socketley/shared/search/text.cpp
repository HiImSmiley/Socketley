#include "text.h"

#include "cjk_dict.h"

#include <algorithm>
#include <cstring>

#include "../util/unicode.h"

namespace socketley::search
{

namespace
{

#include "text_tables.inc"

enum script : uint8_t { other = 0, latin, cyrillic, greek, armenian, georgian, hebrew, arabic, thai, cj, hangul, other_script };

template <typename R>
const R* row_of(const R* rows, size_t n, uint32_t cp)
{
    const R* end = rows + n;
    const R* it = std::lower_bound(rows, end, cp, [](const R& r, uint32_t c) { return r.cp < c; });
    return it != end && it->cp == cp ? it : nullptr;
}

bool in_ranges(const cp_range* rs, size_t n, uint32_t cp)
{
    const cp_range* end = rs + n;
    const cp_range* it = std::upper_bound(rs, end, cp, [](uint32_t c, const cp_range& r) { return c < r.first; });
    return it != rs && cp <= (it - 1)->last;
}

uint8_t script_of(uint32_t cp)
{
    constexpr size_t n = sizeof(script_ranges) / sizeof(script_ranges[0]);
    const script_range* end = script_ranges + n;
    const script_range* it =
        std::upper_bound(script_ranges, end, cp, [](uint32_t c, const script_range& r) { return c < r.first; });
    if (it == script_ranges || cp > (it - 1)->last)
        return other;
    return (it - 1)->script;
}

bool is_han(uint32_t cp)
{
    return (cp >= 0x2e80 && cp <= 0x2fd5) || cp == 0x3005 || cp == 0x3007 || (cp >= 0x3021 && cp <= 0x3029) ||
           (cp >= 0x3038 && cp <= 0x303b) || (cp >= 0x3400 && cp <= 0x4db5) || (cp >= 0x4e00 && cp <= 0x9fcc) ||
           (cp >= 0xf900 && cp <= 0xfad9);
}

bool is_mark(uint32_t cp)
{
    return in_ranges(mark_ranges, sizeof(mark_ranges) / sizeof(mark_ranges[0]), cp);
}

bool is_numeric(uint32_t cp)
{
    if (cp < 0x80)
        return cp >= '0' && cp <= '9';
    return in_ranges(numeric_ranges, sizeof(numeric_ranges) / sizeof(numeric_ranges[0]), cp);
}

bool is_ascii_punct(uint32_t cp)
{
    return (cp >= 0x21 && cp <= 0x2f) || (cp >= 0x3a && cp <= 0x40) || (cp >= 0x5b && cp <= 0x60) ||
           (cp >= 0x7b && cp <= 0x7e);
}

bool is_whitespace(uint32_t cp)
{
    return (cp >= 9 && cp <= 13) || cp == 0x20 || cp == 0x85 || cp == 0xa0 || cp == 0x1680 ||
           (cp >= 0x2000 && cp <= 0x200a) || cp == 0x2028 || cp == 0x2029 || cp == 0x202f || cp == 0x205f ||
           cp == 0x3000;
}

bool is_control(uint32_t cp)
{
    return cp < 0x20 || (cp >= 0x7f && cp < 0xa0);
}

std::vector<uint32_t> decode_all(std::string_view s)
{
    std::vector<uint32_t> out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();)
    {
        const uint32_t cp = unicode::decode(s, i);
        out.push_back(cp == unicode::invalid ? 0xfffd : cp);
    }
    return out;
}

std::string encode_all(const std::vector<uint32_t>& cps)
{
    std::string out;
    out.reserve(cps.size());
    for (const uint32_t cp : cps)
        unicode::append(out, cp);
    return out;
}

// One code point's compatibility decomposition after `out`, Hangul syllables by their formula.
void decompose(uint32_t cp, std::vector<uint32_t>& out)
{
    constexpr uint32_t s_base = 0xAC00, l_base = 0x1100, v_base = 0x1161, t_base = 0x11A7, t_count = 28, n_count = 588;
    if (cp >= s_base && cp < s_base + 11172)
    {
        const uint32_t s = cp - s_base;
        out.push_back(l_base + s / n_count);
        out.push_back(v_base + (s % n_count) / t_count);
        if (s % t_count)
            out.push_back(t_base + s % t_count);
        return;
    }
    if (const nfkd_row* r = row_of(nfkd_rows, sizeof(nfkd_rows) / sizeof(nfkd_rows[0]), cp))
    {
        out.insert(out.end(), nfkd_pool + r->at, nfkd_pool + r->at + r->len);
        return;
    }
    out.push_back(cp);
}

std::vector<uint32_t> nfkd_cps(const std::vector<uint32_t>& in)
{
    std::vector<uint32_t> out;
    out.reserve(in.size() + 4);
    for (const uint32_t cp : in)
        if (cp < 0x80)
            out.push_back(cp);
        else
            decompose(cp, out);
    // Canonical order: a run of marks sorted by combining class, stably.
    for (size_t i = 0; i < out.size();)
    {
        if (out[i] < 0x300 || unicode::combining_class(out[i]) == 0)
        {
            ++i;
            continue;
        }
        size_t j = i;
        while (j < out.size() && out[j] >= 0x300 && unicode::combining_class(out[j]) != 0)
            ++j;
        std::stable_sort(out.begin() + static_cast<ptrdiff_t>(i), out.begin() + static_cast<ptrdiff_t>(j),
                         [](uint32_t a, uint32_t b) { return unicode::combining_class(a) < unicode::combining_class(b); });
        i = j;
    }
    return out;
}

void lower_cps(std::vector<uint32_t>& cps)
{
    std::vector<uint32_t> out;
    out.reserve(cps.size());
    for (const uint32_t cp : cps)
    {
        if (cp < 0x80)
            out.push_back(cp >= 'A' && cp <= 'Z' ? cp + 32 : cp);
        else if (const lower_row* r = row_of(lower_rows, sizeof(lower_rows) / sizeof(lower_rows[0]), cp))
            out.insert(out.end(), lower_pool + r->at, lower_pool + r->at + r->len);
        else
            out.push_back(cp);
    }
    cps.swap(out);
}

// After decomposition and control characters: what stop words are compared against.
std::vector<uint32_t> first_steps(const std::vector<uint32_t>& cps)
{
    bool ascii = true;
    for (const uint32_t cp : cps)
        ascii = ascii && cp < 0x80;
    std::vector<uint32_t> out = ascii ? cps : nfkd_cps(cps);
    out.erase(std::remove_if(out.begin(), out.end(), [](uint32_t cp) { return is_control(cp) && !is_whitespace(cp); }),
              out.end());
    return out;
}

// The steps after the stop words, by the script of the run the word stands in.
std::string last_steps(std::vector<uint32_t> cps, uint8_t sc)
{
    if (sc == latin || sc == cyrillic || sc == greek || sc == georgian || sc == armenian)
        lower_cps(cps);
    std::vector<uint32_t> out;
    out.reserve(cps.size() + 2);
    for (size_t i = 0; i < cps.size(); ++i)
    {
        uint32_t cp = cps[i];
        if (sc == latin)
        {
            if (cp == 0x2019 || cp == 0x2018 || cp == 0x201b)
                cp = '\'';
            else if (cp == 0xe6 || cp == 0xc6)
            {
                out.push_back('a');
                out.push_back('e');
                continue;
            }
            else if (cp == 0x153 || cp == 0x152)
            {
                out.push_back('o');
                out.push_back('e');
                continue;
            }
        }
        if (sc == cj && cp >= 0x30a1 && cp <= 0x30f6)
            cp -= 0x60;
        if (sc == cj && (cp == 0x30fd || cp == 0x30fe))
            cp -= 0x60;
        if (sc == arabic)
        {
            if (cp == 0x640)
                continue;
            if (cp == 0x623 || cp == 0x625 || cp == 0x622 || cp == 0x671)
                cp = 0x627;
            else if (cp == 0x649)
                cp = 0x64a;
            else if (cp == 0x629)
                cp = 0x647;
        }
        if ((sc == latin || sc == greek || sc == hebrew || sc == arabic || sc == thai) && is_mark(cp))
            continue;
        if (sc == latin)
        {
            if (cp == 0xd0 || cp == 0x110 || cp == 0x111 || cp == 0xf0)
                cp = 'd';
            else if (cp == 0x131)
                cp = 'i';
        }
        out.push_back(cp);
    }
    if (sc == greek && !out.empty() && out.back() == 0x3c2)
        out.back() = 0x3c3;
    return encode_all(out);
}

uint8_t main_script(const std::vector<uint32_t>& cps)
{
    for (const uint32_t cp : cps)
        if (const uint8_t s = script_of(cp))
            return s;
    return other;
}

bool in_list(const uint32_t* list, size_t n, uint32_t cp)
{
    return std::binary_search(list, list + n, cp);
}

}   // namespace

namespace text
{

std::string nfkd(std::string_view s)
{
    return encode_all(nfkd_cps(decode_all(s)));
}

std::string lower(std::string_view s)
{
    auto cps = decode_all(s);
    lower_cps(cps);
    return encode_all(cps);
}

std::string casefold(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size() && static_cast<unsigned char>(s[i]) < 0x80)
        ++i;
    if (i == s.size())
    {
        for (const char c : s)
            out += c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
        return out;
    }
    // A stretch of well-formed UTF-8 folded as one, so marks keep their canonical order; a stray byte copied.
    const auto fold_stretch = [&out](std::string_view stretch) {
        const std::string d = nfkd(stretch);
        for (size_t k = 0; k < d.size();)
        {
            const uint32_t cp = unicode::decode(d, k);
            if (cp == 0xdf || cp == 0x1e9e)
                out += "ss";
            else
                unicode::append(out, unicode::fold(cp));
        }
    };
    size_t from = 0;
    for (size_t at = 0; at < s.size();)
    {
        const size_t here = at;
        if (unicode::decode(s, at) == unicode::invalid)
        {
            fold_stretch(s.substr(from, here - from));
            out += s[here];
            from = at;
        }
    }
    fold_stretch(s.substr(from));
    return out;
}

size_t chars(std::string_view s)
{
    size_t n = 0;
    for (const char c : s)
        n += (static_cast<unsigned char>(c) & 0xc0) != 0x80;
    return n;
}

bool numeric_or_punct(std::string_view s)
{
    for (size_t i = 0; i < s.size();)
    {
        const uint32_t cp = unicode::decode(s, i);
        if (!is_numeric(cp) && !is_ascii_punct(cp))
            return false;
    }
    return true;
}

const char* unicode_version()
{
    return text_tables_unicode;
}

}   // namespace text

namespace
{

std::vector<size_t> code_point_starts(std::string_view w)
{
    std::vector<size_t> at;
    for (size_t i = 0; i < w.size();)
    {
        at.push_back(i);
        const size_t b = i;
        if (unicode::decode(w, i) == unicode::invalid)
            i = b + 1;
    }
    at.push_back(w.size());
    return at;
}

}   // namespace

std::vector<std::string> edge_ngrams(std::string_view word, uint32_t min, uint32_t max)
{
    std::vector<std::string> out;
    const auto at = code_point_starts(word);
    const size_t n = at.size() - 1;
    for (size_t len = std::max<uint32_t>(min, 1); len <= max && len <= n; ++len)
        out.emplace_back(word.substr(0, at[len]));
    return out;
}

std::vector<std::string> ngrams(std::string_view word, uint32_t min, uint32_t max)
{
    std::vector<std::string> out;
    const auto at = code_point_starts(word);
    const size_t n = at.size() - 1;
    for (size_t len = std::max<uint32_t>(min, 1); len <= max && len <= n; ++len)
        for (size_t i = 0; i + len <= n; ++i)
            out.emplace_back(word.substr(at[i], at[i + len] - at[i]));
    return out;
}

std::string german_normalize(std::string_view word)
{
    std::string out;
    out.reserve(word.size());
    for (size_t i = 0; i < word.size();)
    {
        const size_t b = i;
        const uint32_t c = unicode::decode(word, i);
        if (c == unicode::invalid)
        {
            out += word[b];
            i = b + 1;
            continue;
        }
        switch (c)
        {
            case 0xE4: out += 'a'; break;
            case 0xF6: out += 'o'; break;
            case 0xFC: out += 'u'; break;
            case 0xDF: out += "ss"; break;
            case 'e':
                // ae, oe, ue as the umlaut written out; not the e of "que" nor a doubled e.
                if (!out.empty() && (out.back() == 'a' || out.back() == 'o' ||
                                     (out.back() == 'u' && !(out.size() >= 2 && out[out.size() - 2] == 'q'))))
                    break;
                out += 'e';
                break;
            default: unicode::append(out, c); break;
        }
    }
    return out;
}

text_cutter::text_cutter() : text_cutter(text_rules{}) {}

text_cutter::text_cutter(const text_rules& rules)
    : m_cjk_pairs(rules.cjk_pairs), m_dict(rules.dict), m_german(rules.german_normalization)
{
    const auto hard_text = [](std::string_view s) {
        for (const auto& m : multi_separators)
            if (s == m.text)
                return m.hard;
        const std::string d = text::nfkd(s);
        for (const auto& m : multi_separators)
            if (d == m.text)
                return m.hard;
        const auto cps = decode_all(d);
        return cps.size() == 1 &&
               in_list(hard_separator_cps, sizeof(hard_separator_cps) / sizeof(hard_separator_cps[0]), cps[0]);
    };
    const auto removed = [&](std::string_view s) {
        return std::find(rules.non_separators.begin(), rules.non_separators.end(), s) != rules.non_separators.end();
    };
    for (const auto& m : multi_separators)
        if (!removed(m.text))
            m_patterns.push_back({m.text, true, m.hard});
    for (const std::string& s : rules.non_separators)
    {
        const auto cps = decode_all(s);
        if (cps.size() == 1)
            m_removed_single.insert(cps[0]);
    }
    for (const std::string& s : rules.separators)
    {
        if (s.empty() || removed(s))
            continue;
        const auto cps = decode_all(s);
        if (cps.size() == 1)
        {
            m_added_single.insert(cps[0]);
            m_removed_single.erase(cps[0]);
        }
        else
            m_patterns.push_back({s, true, hard_text(s)});
    }
    for (const std::string& s : rules.dictionary)
        if (!s.empty())
            m_patterns.push_back({s, false, false});
    for (const pattern& p : m_patterns)
        m_first_byte[static_cast<unsigned char>(p.text[0])] = true;
    for (const std::string& w : rules.stop_words)
        m_stop.insert(encode_all(first_steps(decode_all(w))));
    for (uint32_t b = 1; b < 128; ++b)
    {
        if (single_separator(b))
            m_ascii_sep[b] = in_list(hard_separator_cps, sizeof(hard_separator_cps) / sizeof(hard_separator_cps[0]), b) ? 2 : 1;
        m_ascii_keep[b] = !(is_control(b) && !is_whitespace(b));
    }
}

bool text_cutter::single_separator(uint32_t cp) const
{
    if (m_added_single.count(cp))
        return true;
    if (!in_list(separator_cps, sizeof(separator_cps) / sizeof(separator_cps[0]), cp))
        return false;
    return m_removed_single.empty() || !m_removed_single.count(cp);
}

std::string text_cutter::normalize(std::string_view word) const
{
    const auto cps = decode_all(word);
    std::string out = last_steps(first_steps(cps), main_script(cps));
    return m_german ? german_normalize(out) : out;
}

void text_cutter::cut_into(std::string_view text, std::vector<piece>& out, bool unicode_only) const
{
    // A word, a stop word where its lemma before lower case is one.
    const auto word = [&](size_t start, size_t end, uint8_t sc) {
        const auto cps = decode_all(text.substr(start, end - start));
        const auto first = first_steps(cps);
        piece p;
        p.start = static_cast<uint32_t>(start);
        p.len = static_cast<uint32_t>(end - start);
        if (!m_stop.empty() && m_stop.count(encode_all(first)))
            p.kind = piece_kind::stop_word;
        p.lemma = last_steps(first, sc);
        if (m_german)
            p.lemma = german_normalize(p.lemma);
        out.push_back(std::move(p));
    };
    // The text between two matches: one word if it is all digits and punctuation, else a word per script run, a run of
    // Han and kana in overlapping pairs.
    const auto chunk_any = [&](size_t a, size_t b) {
        const std::string_view c = text.substr(a, b - a);
        if (text::numeric_or_punct(c))
        {
            word(a, b, other);
            return;
        }
        struct cp_at
        {
            uint32_t cp;
            uint32_t at;
            uint8_t sc;
        };
        std::vector<cp_at> cps;
        for (size_t i = 0; i < c.size();)
        {
            const size_t at = i;
            uint32_t cp = unicode::decode(c, i);
            if (cp == unicode::invalid)
                cp = 0xfffd;
            cps.push_back({cp, static_cast<uint32_t>(a + at), script_of(cp)});
        }
        const auto end_of = [&](size_t k) { return k < cps.size() ? size_t{cps[k].at} : b; };
        // Runs: a char of no script joins the run it is in, and those before the first script join the first run.
        size_t k = 0;
        while (k < cps.size())
        {
            uint8_t sc = other;
            size_t j = k;
            while (j < cps.size() && (cps[j].sc == other || sc == other || cps[j].sc == sc))
            {
                if (sc == other)
                    sc = cps[j].sc;
                ++j;
            }
            if (m_dict && (sc == cj || sc == hangul || sc == thai))
            {
                // A dictionary's words, where the operator named one.
                std::vector<cjk_word> parts;
                const size_t from = cps[k].at, to = end_of(j);
                m_dict->segment(text.substr(from, to - from), parts);
                for (const cjk_word& w : parts)
                {
                    word(from + w.start, from + w.end, sc);
                    if (!w.reading.empty())
                        out.back().reading = last_steps(first_steps(decode_all(w.reading)), cj);
                }
            }
            else if (sc == cj && m_cjk_pairs)
            {
                // Han in pairs, a run of kana a word of its own, as is what else stands in the run.
                size_t x = k;
                while (x < j)
                {
                    size_t y = x;
                    const int kind = is_han(cps[x].cp) ? 0 : cps[x].sc == cj ? 1 : 2;
                    while (y < j && (is_han(cps[y].cp) ? 0 : cps[y].sc == cj ? 1 : 2) == kind)
                        ++y;
                    const bool han = kind == 0;
                    if (!han)
                        word(cps[x].at, end_of(y), kind == 1 ? cj : other);
                    else if (y - x == 1)
                        word(cps[x].at, end_of(y), cj);
                    else
                        for (size_t z = x; z + 1 < y; ++z)
                            word(cps[z].at, end_of(z + 2), cj);
                    x = y;
                }
            }
            else
                word(cps[k].at, end_of(j), sc);
            k = j;
        }
    };
    // An ASCII chunk is one word: its bytes less control characters, in lower case where a letter makes it Latin.
    const auto chunk = [&](size_t a, size_t b) {
        if (a >= b)
            return;
        if (unicode_only)
        {
            chunk_any(a, b);
            return;
        }
        piece& p = out.emplace_back();
        p.start = static_cast<uint32_t>(a);
        p.len = static_cast<uint32_t>(b - a);
        p.lemma.resize(b - a);
        size_t n = 0;
        bool letter = false, ascii = true;
        for (size_t i = a; i < b; ++i)
        {
            const unsigned char ch = static_cast<unsigned char>(text[i]);
            ascii &= ch < 0x80;
            p.lemma[n] = static_cast<char>(ch);
            n += ch < 0x80 && m_ascii_keep[ch];
            letter |= static_cast<unsigned char>((ch | 0x20) - 'a') < 26;
        }
        if (!ascii)
        {
            out.pop_back();
            chunk_any(a, b);
            return;
        }
        p.lemma.resize(n);
        if (!m_stop.empty() && m_stop.count(p.lemma))
            p.kind = piece_kind::stop_word;
        if (letter)
            for (char& ch : p.lemma)
                ch = static_cast<unsigned char>(ch - 'A') < 26 ? static_cast<char>(ch | 0x20) : ch;
        if (m_german)
            p.lemma = german_normalize(p.lemma);
    };
    size_t chunk_start = 0;
    for (size_t i = 0; i < text.size();)
    {
        size_t best = 0;
        const pattern* hit = nullptr;
        const unsigned char b0 = static_cast<unsigned char>(text[i]);
        if (b0 > 0 && b0 < 0x80 && !unicode_only)
        {
            if (m_first_byte[b0])
                for (const pattern& p : m_patterns)
                    if (p.text.size() > best && text.compare(i, p.text.size(), p.text) == 0)
                    {
                        best = p.text.size();
                        hit = &p;
                    }
            if (!best && !m_ascii_sep[b0])
            {
                ++i;
                continue;
            }
            if (!best)
            {
                chunk(chunk_start, i);
                piece& p = out.emplace_back();
                p.start = static_cast<uint32_t>(i);
                p.len = 1;
                p.lemma.assign(1, static_cast<char>(b0));
                p.kind = m_ascii_sep[b0] == 2 ? piece_kind::hard_separator : piece_kind::soft_separator;
                chunk_start = ++i;
                continue;
            }
        }
        if (m_first_byte[static_cast<unsigned char>(text[i])] && !best)
            for (const pattern& p : m_patterns)
                if (p.text.size() > best && text.compare(i, p.text.size(), p.text) == 0)
                {
                    best = p.text.size();
                    hit = &p;
                }
        size_t next = i;
        uint32_t cp = unicode::decode(text, next);
        const size_t cp_len = next - i;
        bool single = false;
        if (cp != unicode::invalid && cp_len > best && single_separator(cp))
        {
            best = cp_len;
            single = true;
        }
        if (best == 0)
        {
            i += cp_len;
            continue;
        }
        chunk(chunk_start, i);
        piece p;
        p.start = static_cast<uint32_t>(i);
        p.len = static_cast<uint32_t>(best);
        if (single)
        {
            p.lemma = text::nfkd(text.substr(i, best));
            const auto d = decode_all(p.lemma);
            const bool hard = in_list(hard_separator_cps, sizeof(hard_separator_cps) / sizeof(hard_separator_cps[0]), cp) ||
                              (d.size() == 1 &&
                               in_list(hard_separator_cps, sizeof(hard_separator_cps) / sizeof(hard_separator_cps[0]), d[0]));
            // A NUL is matched as a separator, but its lemma is emptied, which makes it a soft one.
            p.kind = hard && cp != 0 ? piece_kind::hard_separator : piece_kind::soft_separator;
            out.push_back(std::move(p));
        }
        else if (hit->separator)
        {
            p.lemma = text::nfkd(hit->text);
            p.kind = hit->hard ? piece_kind::hard_separator : piece_kind::soft_separator;
            out.push_back(std::move(p));
        }
        else
            word(i, i + best, main_script(decode_all(hit->text)));
        i += best;
        chunk_start = i;
    }
    chunk(chunk_start, text.size());
}

}   // namespace socketley::search
