#include "analyzer.h"

#include "index.h"
#include "../util/unicode.h"

namespace socketley::search
{

namespace
{

bool elides(std::string_view lang)
{
    return lang == "fr" || lang == "fra" || lang == "it" || lang == "ita" || lang == "ca" || lang == "cat";
}

}   // namespace

analyzer::analyzer(analyzer_options o) : m_o(std::move(o)), m_cutter(std::make_shared<text_cutter>(m_o.rules))
{
    m_tok.elision = elides(m_o.language);
    m_tok.cjk_bigrams = m_o.rules.cjk_pairs;
}

std::string analyzer::fold(std::string_view word) const
{
    if (m_o.way == analyzer_options::reading::standard && m_o.keep_marks)
    {
        std::string out;
        if (!unicode::nfkc_casefold(word, out))
            out = text::casefold(word);
        return out;
    }
    std::string out = m_cutter->normalize(word);
    // The standard reading folds ß to ss as well, which Meilisearch's keeps.
    if (m_o.way == analyzer_options::reading::standard)
        for (size_t at = out.find("\xC3\x9F"); at != std::string::npos; at = out.find("\xC3\x9F", at + 2))
            out.replace(at, 2, "ss");
    return out;
}

void analyzer::analyze(std::string_view text, std::vector<term>& out, uint32_t first_position) const
{
    out.clear();
    if (m_o.way == analyzer_options::reading::meilisearch)
    {
        // As the segment builder counts: each word one on, eight after a hard separator.
        std::vector<piece> pieces;
        m_cutter->cut_into(text, pieces);
        bool first = true, hard = false;
        uint32_t pos = first_position;
        for (const piece& p : pieces)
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
            first = hard = false;
            term t;
            t.text = p.lemma;
            t.position = pos;
            t.start = p.start;
            t.length = p.len;
            t.stop = p.kind == piece_kind::stop_word;
            out.push_back(std::move(t));
        }
        return;
    }
    std::vector<token> tokens;
    tokenize(text, m_tok, tokens);
    out.reserve(tokens.size());
    for (token& tk : tokens)
    {
        term t;
        t.text = fold(tk.text);
        if (m_o.german_normalization)
            t.text = german_normalize(t.text);
        if (t.text.empty())
            continue;
        t.position = first_position + tk.position;
        t.start = tk.start;
        t.length = tk.length;
        t.kind = tk.k;
        t.variant = tk.variant;
        t.stop = m_cutter->is_stop_word(t.text);
        // Grams beside the word, at its position, marked as further forms of it.
        std::vector<std::string> grams;
        if (m_o.edge_max)
            grams = edge_ngrams(t.text, m_o.edge_min, m_o.edge_max);
        if (m_o.gram_max)
            for (std::string& g : ngrams(t.text, m_o.gram_min, m_o.gram_max))
                grams.push_back(std::move(g));
        const term base = t;
        out.push_back(std::move(t));
        for (std::string& g : grams)
            if (g != base.text)
            {
                term v = base;
                v.text = std::move(g);
                v.variant = true;
                out.push_back(std::move(v));
            }
    }
}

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

std::string analyzer::field_language(const index_settings& s, std::string_view field)
{
    for (const auto& [patterns, locales] : s.localized)
        for (const auto& p : patterns)
            if (!locales.empty() && pattern_matches(p, field))
                return locales.front();
    return {};
}

analyzer analyzer::for_field(const index_settings& s, std::string_view field, analyzer_options::reading way)
{
    analyzer_options o;
    o.way = way;
    o.rules = s.text();
    o.language = field_language(s, field);
    return analyzer(std::move(o));
}

}   // namespace socketley::search
