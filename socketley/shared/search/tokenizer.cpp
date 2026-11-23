#include "tokenizer.h"

#include <array>
#include <cstring>

#include "unicode_segment.h"
#include "../util/unicode.h"

namespace socketley::search
{

namespace
{

using wb = segment::word_break;

bool ascii_alnum(char c)
{
    return (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z');
}

bool hex_digit(char c)
{
    return (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'f');
}

uint32_t cp_at(std::string_view s, size_t i, size_t& next)
{
    next = i;
    uint32_t cp = unicode::decode(s, next);
    if (cp == unicode::invalid)
    {
        cp = 0xFFFD;
        next = i + 1;
    }
    return cp;
}

// The scripts whose text is read as bigrams.
bool cjk_script(uint8_t script)
{
    static const auto ids = [] {
        std::array<uint8_t, 4> v{};
        size_t n = 0;
        for (uint8_t s = 0; s < 255 && n < 4; ++s)
        {
            const char* name = segment::script_name(s);
            if (!std::strcmp(name, "Han") || !std::strcmp(name, "Hiragana") || !std::strcmp(name, "Katakana") ||
                !std::strcmp(name, "Hangul"))
                v[n++] = s;
            if (!std::strcmp(name, "Unknown") && s > 0)
                break;
        }
        return v;
    }();
    return script != 0 && (script == ids[0] || script == ids[1] || script == ids[2] || script == ids[3]);
}

// Scripts whose letters carry no word breaks of their own (Thai, Lao, Khmer, Myanmar, ...): a run is one word.
bool letter_like(wb p, uint8_t script)
{
    if (p == wb::aletter || p == wb::hebrew_letter || p == wb::numeric || p == wb::katakana || p == wb::extendnumlet)
        return true;
    if (p != wb::other || script == 0)
        return false;
    const char* name = segment::script_name(script);
    return std::strcmp(name, "Common") != 0 && std::strcmp(name, "Inherited") != 0;
}

// The end of a URL starting at `i`, or `i` where none does: a scheme and `://`, or `www.`, then what is not a space,
// its closing punctuation left out.
size_t url_end(std::string_view s, size_t i)
{
    size_t j = i;
    if (s.compare(i, 4, "www.") == 0 || s.compare(i, 4, "WWW.") == 0)
        j = i + 4;
    else
    {
        if (j >= s.size() || !((s[j] | 32) >= 'a' && (s[j] | 32) <= 'z'))
            return i;
        while (j < s.size() && (ascii_alnum(s[j]) || s[j] == '+' || s[j] == '.' || s[j] == '-'))
            ++j;
        if (s.compare(j, 3, "://") != 0 || j - i > 32)
            return i;
        j += 3;
    }
    const size_t host = j;
    while (j < s.size() && !(s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r' || s[j] == '"' ||
                             s[j] == '<' || s[j] == '>'))
        ++j;
    while (j > host && std::strchr(".,;:!?)]}'", s[j - 1]))
        --j;
    return j > host ? j : i;
}

// The end of an e-mail address starting at `i`, or `i`.
size_t email_end(std::string_view s, size_t i)
{
    size_t j = i;
    while (j < s.size() && (ascii_alnum(s[j]) || std::strchr("._%+-", s[j])))
        ++j;
    if (j == i || j >= s.size() || s[j] != '@')
        return i;
    const size_t domain = ++j;
    size_t dot = 0;
    while (j < s.size() && (ascii_alnum(s[j]) || s[j] == '.' || s[j] == '-'))
    {
        if (s[j] == '.')
            dot = j;
        ++j;
    }
    while (j > domain && s[j - 1] == '.')
        --j;
    if (dot <= domain || dot + 2 >= j)
        return i;
    for (size_t k = dot + 1; k < j; ++k)
        if (!((s[k] | 32) >= 'a' && (s[k] | 32) <= 'z'))
            return i;
    return j;
}

// 8-4-4-4-12 hex digits.
bool uuid_at(std::string_view s, size_t i)
{
    static constexpr size_t groups[] = {8, 4, 4, 4, 12};
    size_t j = i;
    for (size_t g = 0; g < 5; ++g)
    {
        for (size_t k = 0; k < groups[g]; ++k, ++j)
            if (j >= s.size() || !hex_digit(s[j]))
                return false;
        if (g < 4 && (j >= s.size() || s[j++] != '-'))
            return false;
    }
    return j == s.size() || !ascii_alnum(s[j]);
}

bool upper(uint32_t cp)
{
    return unicode::fold(cp) != cp;
}

bool lower(uint32_t cp)
{
    return unicode::fold(cp) == cp && unicode::upcase(cp) != cp;
}

// Where a word splits as camelCase or snake_case: the byte offsets its parts start and end at.
std::vector<std::pair<size_t, size_t>> case_parts(std::string_view w)
{
    std::vector<std::pair<size_t, size_t>> out;
    size_t start = 0;
    uint32_t prev = 0, prev2 = 0;
    for (size_t i = 0; i < w.size();)
    {
        size_t next = 0;
        const uint32_t cp = cp_at(w, i, next);
        if (cp == '_')
        {
            if (i > start)
                out.push_back({start, i});
            start = next;
            prev = prev2 = 0;
            i = next;
            continue;
        }
        // getUser: a capital after a small letter; XMLParser: the capital before a small letter after capitals.
        bool cut = i > start && upper(cp) && lower(prev);
        if (!cut && i > start && lower(cp) && upper(prev) && upper(prev2))
        {
            // The part ends before the capital just read.
            size_t back = i;
            do
                --back;
            while (back > start && (static_cast<unsigned char>(w[back]) & 0xC0) == 0x80);
            if (back > start)
            {
                out.push_back({start, back});
                start = back;
            }
        }
        if (cut)
        {
            out.push_back({start, i});
            start = i;
        }
        prev2 = prev;
        prev = cp;
        i = next;
    }
    if (start < w.size())
        out.push_back({start, w.size()});
    return out;
}

// French, Italian and Catalan articles and pronouns elided before an apostrophe.
size_t elided(std::string_view w)
{
    static constexpr std::string_view prefixes[] = {"l",   "d",    "j",     "m",     "n",      "s",     "t",
                                                    "c",   "qu",   "lorsqu", "puisqu", "jusqu", "quoiqu", "un",
                                                    "dell", "dall", "nell",  "sull",  "all",   "coll",  "dov"};
    for (const std::string_view p : prefixes)
    {
        if (w.size() <= p.size() + 1)
            continue;
        bool same = true;
        for (size_t k = 0; k < p.size() && same; ++k)
            same = (w[k] | 32) == p[k];
        if (!same)
            continue;
        if (w[p.size()] == '\'')
            return p.size() + 1;
        if (w.compare(p.size(), 3, "\xE2\x80\x99") == 0 && w.size() > p.size() + 3)
            return p.size() + 3;
    }
    return 0;
}

class reader
{
public:
    reader(std::string_view text, const tokenizer_options& o, std::vector<token>& out, uint32_t base_pos,
           uint32_t base_at)
        : m_t(text), m_o(o), m_out(out), m_pos(base_pos), m_base(base_at)
    {
    }

    uint32_t run()
    {
        segment::word_boundaries(m_t, m_b);
        for (size_t i = 0; i + 1 < m_b.size();)
            i = one(i);
        return m_pos;
    }

private:
    void emit(size_t start, size_t end, token::kind k, uint32_t pos, bool variant, std::string text = {})
    {
        token t;
        t.text = text.empty() ? std::string(m_t.substr(start, end - start)) : std::move(text);
        t.position = pos;
        t.start = static_cast<uint32_t>(m_base + start);
        t.length = static_cast<uint32_t>(end - start);
        t.k = k;
        size_t next = 0;
        t.script = segment::script_of(cp_at(m_t, start, next));
        t.variant = variant;
        m_out.push_back(std::move(t));
    }

    // The first segment index at or after byte `at`.
    size_t segment_at(size_t at, size_t from) const
    {
        while (from + 1 < m_b.size() && m_b[from] < at)
            ++from;
        return from;
    }

    size_t one(size_t i)
    {
        const size_t start = m_b[i], end = m_b[i + 1];
        size_t next = 0;
        const uint32_t cp = cp_at(m_t, start, next);
        const wb prop = segment::word_break_of(cp);
        const uint8_t script = segment::script_of(cp);
        // A URL or an address whole at one position, then its words, each a part.
        if (m_o.urls && ascii_alnum(m_t[start]))
        {
            size_t stop = url_end(m_t, start);
            token::kind k = token::kind::url;
            if (stop == start)
            {
                stop = email_end(m_t, start);
                k = token::kind::email;
            }
            if (stop > start)
            {
                const size_t whole = m_out.size();
                emit(start, stop, k, m_pos, false);
                tokenizer_options inner = m_o;
                inner.urls = false;
                inner.parts = false;
                std::vector<token> parts;
                reader(m_t.substr(start, stop - start), inner, parts, m_pos, static_cast<uint32_t>(m_base + start)).run();
                for (auto& p : parts)
                {
                    p.k = token::kind::part;
                    p.variant = true;
                    m_out.push_back(std::move(p));
                }
                m_pos = std::max<uint32_t>(m_pos + 1, parts.empty() ? 0 : parts.back().position + 1);
                (void)whole;
                return segment_at(stop, i);
            }
        }
        // A UUID one token.
        if (hex_digit(m_t[start]) && uuid_at(m_t, start))
        {
            emit(start, start + 36, token::kind::hex, m_pos++, false);
            return segment_at(start + 36, i);
        }
        // Han, kana and Hangul: the run's characters in overlapping pairs.
        if (cjk_script(script))
        {
            std::vector<size_t> at;
            size_t j = i;
            size_t stop = start;
            while (j + 1 < m_b.size() && m_b[j] == stop)
            {
                size_t k = m_b[j];
                bool all = true;
                for (size_t c = k; c < m_b[j + 1];)
                {
                    size_t nx = 0;
                    const uint32_t x = cp_at(m_t, c, nx);
                    const wb xp = segment::word_break_of(x);
                    if (xp != wb::extend && xp != wb::format && xp != wb::zwj && !cjk_script(segment::script_of(x)))
                        all = false;
                    c = nx;
                }
                if (!all)
                    break;
                for (size_t c = k; c < m_b[j + 1];)
                {
                    size_t nx = 0;
                    const uint32_t x = cp_at(m_t, c, nx);
                    const wb xp = segment::word_break_of(x);
                    if (xp != wb::extend && xp != wb::format && xp != wb::zwj)
                        at.push_back(c);
                    c = nx;
                }
                stop = m_b[j + 1];
                ++j;
            }
            // A first segment with other letters in it (a Hangul syllable and a Latin letter, which UAX #29 joins)
            // is read as a word below; returning here would leave the position where it was.
            if (!at.empty())
            {
                at.push_back(stop);
                const size_t chars = at.size() - 1;
                if (!m_o.cjk_bigrams || chars == 1)
                    for (size_t c = 0; c < chars; ++c)
                        emit(at[c], at[c + 1], token::kind::cjk_unigram, m_pos++, false);
                else
                    for (size_t c = 0; c + 1 < chars; ++c)
                        emit(at[c], at[c + 2], token::kind::cjk_bigram, m_pos++, false);
                return j;
            }
        }
        if (!letter_like(prop, script))
            return i + 1;
        // A run of letters of a script without word breaks joined into one word.
        size_t j = i + 1;
        size_t stop = end;
        if (prop == wb::other)
            while (j + 1 < m_b.size())
            {
                size_t nx = 0;
                const uint32_t x = cp_at(m_t, m_b[j], nx);
                if (segment::word_break_of(x) != wb::other || segment::script_of(x) != script)
                    break;
                stop = m_b[++j];
            }
        // Hyphenated: words joined by single hyphens, with nothing between.
        std::vector<std::pair<size_t, size_t>> hyphened{{start, stop}};
        while (j + 1 < m_b.size() && m_b[j] == hyphened.back().second && m_b[j + 1] - m_b[j] == 1 &&
               m_t[m_b[j]] == '-' && j + 2 < m_b.size())
        {
            size_t nx = 0;
            const uint32_t x = cp_at(m_t, m_b[j + 1], nx);
            if (!letter_like(segment::word_break_of(x), segment::script_of(x)))
                break;
            hyphened.push_back({m_b[j + 1], m_b[j + 2]});
            j += 2;
        }
        const size_t whole_end = hyphened.back().second;
        std::string_view w = m_t.substr(start, whole_end - start);
        size_t skip = m_o.elision && hyphened.size() == 1 ? elided(w) : 0;
        const size_t s0 = start + skip;
        w = m_t.substr(s0, whole_end - s0);
        bool digits = !w.empty();
        bool hex = w.size() >= 8;
        bool hex_letter = false, hex_digit_seen = false;
        for (const char c : w)
        {
            digits = digits && ((c >= '0' && c <= '9') || c == '.' || c == ',' || c == '\'');
            hex = hex && hex_digit(c);
            hex_letter = hex_letter || ((c | 32) >= 'a' && (c | 32) <= 'f');
            hex_digit_seen = hex_digit_seen || (c >= '0' && c <= '9');
        }
        const token::kind k = digits ? token::kind::number
                              : hex && hex_letter && hex_digit_seen ? token::kind::hex
                                                                    : token::kind::word;
        const uint32_t at_pos = m_pos;
        emit(s0, whole_end, k, at_pos, false);
        uint32_t span = 1;
        if (m_o.parts && hyphened.size() > 1)
        {
            std::string joined;
            for (const auto& [a, b] : hyphened)
                joined.append(m_t.substr(a, b - a));
            emit(s0, whole_end, token::kind::word, at_pos, true, joined);
            for (size_t p = 0; p < hyphened.size(); ++p)
                emit(hyphened[p].first, hyphened[p].second, token::kind::part, at_pos + static_cast<uint32_t>(p), true);
            span = static_cast<uint32_t>(hyphened.size());
        }
        else if (m_o.parts && k == token::kind::word)
        {
            const auto parts = case_parts(w);
            if (parts.size() > 1)
            {
                for (size_t p = 0; p < parts.size(); ++p)
                    emit(s0 + parts[p].first, s0 + parts[p].second, token::kind::part,
                         at_pos + static_cast<uint32_t>(p), true);
                span = static_cast<uint32_t>(parts.size());
            }
        }
        m_pos += span;
        return j;
    }

    std::string_view m_t;
    const tokenizer_options& m_o;
    std::vector<token>& m_out;
    std::vector<size_t> m_b;
    uint32_t m_pos;
    uint32_t m_base;
};

}   // namespace

void tokenize(std::string_view text, const tokenizer_options& o, std::vector<token>& out)
{
    out.clear();
    reader(text, o, out, 0, 0).run();
}

}   // namespace socketley::search
