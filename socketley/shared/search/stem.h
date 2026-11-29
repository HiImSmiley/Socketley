#pragma once
// A word reduced to its stem, so "running" finds "runs" and "Häuser" finds "Haus": Snowball's stemmers where the build
// has libstemmer_c (SOCKETLEY_STEMMER), and stemmers of its own after Lucene's light and minimal ones -- German,
// Spanish, Italian and Swedish light, English minimal and possessive -- which an Elasticsearch analysis names and a
// build without Snowball stems with.  Words go in folded (lower case) and stems come out so.
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

namespace socketley::search
{

class stemmer
{
public:
    enum class kind : uint8_t
    {
        snowball,             // the language's Snowball stemmer, its light one without libstemmer_c
        light,                // Lucene's light stemmer of the language
        minimal_english,      // plurals only
        possessive_english,   // a trailing 's only
    };
    // `language` as ISO 639-1 or 639-3 (Meilisearch's locales) or Snowball's English name.
    explicit stemmer(std::string_view language, kind k = kind::snowball);
    ~stemmer();
    stemmer(const stemmer&) = delete;
    stemmer& operator=(const stemmer&) = delete;

    // Whether it stems at all: a language none of its kinds knows leaves every word as it is.
    bool active() const { return m_active; }
    std::string stem(std::string_view word) const;

    // Snowball's name of a language, null for one it has no stemmer for.
    static const char* snowball_name(std::string_view language);

private:
    struct snowball;
    kind m_kind;
    std::string m_lang;   // ISO 639-1
    bool m_active{false};
    std::unique_ptr<snowball> m_sb;
    mutable std::mutex m_mu;   // a Snowball stemmer keeps state between calls
};

// The stemmer an index's stemming role names: a language for its Snowball stemmer, or `light:`, `minimal:` or
// `possessive:` before one for that kind (an Elasticsearch analysis's light_german, minimal_english, possessive_english).
std::unique_ptr<stemmer> stemmer_for(std::string_view role);
// Whether a stemming role names a stemmer that stems.
bool stem_role_known(std::string_view role);

// The light and minimal stemmers alone, on a folded word.
std::string light_stem(std::string_view iso639_1, std::string_view word);
std::string minimal_english(std::string_view word);
std::string possessive_english(std::string_view word);

}   // namespace socketley::search
