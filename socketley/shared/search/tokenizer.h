#pragma once
// Words read off text at the boundaries UAX #29 places, as a search indexes them: numbers with their decimal and
// thousands marks one token (3,14  1.000), URLs and e-mail addresses whole and in their words, hyphenated words whole,
// joined and in their parts (E-Mail -> E-Mail, EMail, E, Mail), camelCase and snake_case whole and split
// (getUserName -> get User Name), an elided article taken off in French, Italian and Catalan (l'homme -> homme), hex
// ids and UUIDs one token, and Han, Hiragana, Katakana and Hangul as overlapping bigrams (a lone character a unigram).
//
// Each token keeps its text as written; folding is the analyzer's.  The forms of one word beyond its first stand at
// the positions of the parts they are and are marked `variant`, so exactness prefers the word as written.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::search
{

struct token
{
    enum class kind : uint8_t
    {
        word,
        number,
        cjk_bigram,
        cjk_unigram,
        url,
        email,
        hex,
        part,   // a part of a hyphenated, camelCase, snake_case word, URL or address
    };
    std::string text;
    uint32_t position{0};
    uint32_t start{0}, length{0};   // bytes in the text
    kind k{kind::word};
    uint8_t script{0};              // segment::script_of() of its first code point
    bool variant{false};            // another form at a position a first form holds
};

struct tokenizer_options
{
    bool urls{true};          // URLs and e-mail addresses whole, then their words
    bool parts{true};         // hyphenated, camelCase and snake_case words in their parts as well
    bool cjk_bigrams{true};   // else each CJK character a token
    bool elision{false};      // l', d', qu' ... taken off (French, Italian, Catalan)
};

void tokenize(std::string_view text, const tokenizer_options& o, std::vector<token>& out);

}   // namespace socketley::search
