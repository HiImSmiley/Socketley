#pragma once
// The chain a field's text goes through to become terms, and a query's words with it: a tokenizer and its filters,
// chosen per field and language.  Two readings of one chain:
//   meilisearch -- Meilisearch's own cutting (text_cutter, charabia 0.10) under separatorTokens, nonSeparatorTokens,
//                  dictionary and stopWords, so the API's indexes find what Meilisearch finds;
//   standard    -- the UAX #29 tokenizer (numbers, URLs, hyphens, camelCase, elision, CJK bigrams) with Meilisearch's
//                  normalization (or NFKC_Casefold with marks kept), for the built-in indexes of mail and storage.
// A term carries its folded text, its word position (a hard separator puts the next one eight on, as Meilisearch
// counts), where it was written, and whether it is a further form at a position another holds.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "text.h"
#include "tokenizer.h"

namespace socketley::search
{

struct index_settings;

struct term
{
    std::string text;
    uint32_t position{0};
    uint32_t start{0}, length{0};
    token::kind kind{token::kind::word};
    bool variant{false};
    bool stop{false};
};

struct analyzer_options
{
    enum class reading : uint8_t { meilisearch, standard };
    reading way{reading::meilisearch};
    text_rules rules;
    // ISO 639-1 or -3 (Meilisearch's locales): French, Italian and Catalan take elision.
    std::string language;
    // Diacritics kept: NFKC_Casefold alone (standard reading only).
    bool keep_marks{false};
    // Filters of the standard reading, as an Elasticsearch analysis names them: German's umlauts and sharp s (and
    // ae, oe, ue) folded; each word's leading grams (edge_ngram) or all its grams (ngram) of these lengths beside it.
    bool german_normalization{false};
    uint32_t edge_min{0}, edge_max{0};
    uint32_t gram_min{0}, gram_max{0};
};

// Lucene's GermanNormalizationFilter on a folded word: ä ö ü to a o u, ß to ss, and ae, oe, ue to a, o, u (the ue of
// "que" kept).
std::string german_normalize(std::string_view word);
// A word's grams of `min` to `max` code points: from its start alone (edge), or from every place.
std::vector<std::string> edge_ngrams(std::string_view word, uint32_t min, uint32_t max);
std::vector<std::string> ngrams(std::string_view word, uint32_t min, uint32_t max);

class analyzer
{
public:
    explicit analyzer(analyzer_options o);

    // The terms of `text`, positions from `first_position` on.
    void analyze(std::string_view text, std::vector<term>& out, uint32_t first_position = 0) const;
    // One word's folded form, as analyze() folds it.
    std::string fold(std::string_view word) const;
    const analyzer_options& options() const { return m_o; }

    // The language `field` is written in under the settings' localizedAttributes: the first locale of the first rule
    // whose pattern matches it; empty for none.
    static std::string field_language(const index_settings& s, std::string_view field);
    // The chain of `field` under the settings, in the reading given.
    static analyzer for_field(const index_settings& s, std::string_view field, analyzer_options::reading way);

private:
    analyzer_options m_o;
    std::shared_ptr<const text_cutter> m_cutter;
    tokenizer_options m_tok;
};

}   // namespace socketley::search
