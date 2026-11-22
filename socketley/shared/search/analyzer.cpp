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
        if (t.text.empty())
            continue;
        t.position = first_position + tk.position;
        t.start = tk.start;
        t.length = tk.length;
        t.kind = tk.k;
        t.variant = tk.variant;
        t.stop = m_cutter->is_stop_word(t.text);
        out.push_back(std::move(t));
    }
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
