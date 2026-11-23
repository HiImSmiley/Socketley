#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/shared/search/analyzer.h"
#include "../../socketley/shared/search/decompound.h"
#include "../../socketley/shared/search/language.h"
#include "../../socketley/shared/search/regex_terms.h"
#include "../../socketley/shared/search/stem.h"
#include "../../socketley/shared/search/tokenizer.h"
#include "../../socketley/shared/search/unicode_segment.h"
#include "../../socketley/shared/util/regex.h"

#include <algorithm>
#include <map>
#include <random>
#include <string>
#include <vector>

using namespace socketley::search;

namespace
{

std::vector<token> toks(std::string_view s, tokenizer_options o = {})
{
    std::vector<token> out;
    tokenize(s, o, out);
    return out;
}

bool has(const std::vector<token>& t, std::string_view text, token::kind k)
{
    return std::any_of(t.begin(), t.end(), [&](const token& x) { return x.text == text && x.k == k; });
}

}   // namespace

TEST_CASE("the tokenizer keeps numbers, URLs and addresses whole, with their words beside them")
{
    const auto t = toks("pi is 3.14, mail bob@example.com or see https://example.org/a-b");
    CHECK(has(t, "3.14", token::kind::number));
    CHECK(has(t, "bob@example.com", token::kind::email));
    CHECK(has(t, "https://example.org/a-b", token::kind::url));
    CHECK(std::any_of(t.begin(), t.end(), [](const token& x) { return x.text == "bob" && x.variant; }));
    CHECK(has(t, "example.com", token::kind::part));
    CHECK(has(t, "example.org", token::kind::part));
    // A first form's offsets name its bytes, positions only go forward.
    const std::string_view s = "pi is 3.14, mail bob@example.com or see https://example.org/a-b";
    uint32_t last = 0;
    for (const token& x : t)
    {
        if (!x.variant)
        {
            CHECK(s.substr(x.start, x.length) == x.text);
            CHECK(x.position >= last);
            last = x.position;
        }
    }
}

TEST_CASE("the tokenizer splits camelCase, snake_case and hyphenated words and keeps the whole")
{
    const auto t = toks("parseHttpRequest well-known snake_case");
    CHECK(has(t, "parseHttpRequest", token::kind::word));
    CHECK(has(t, "parse", token::kind::part));
    CHECK(has(t, "Http", token::kind::part));
    CHECK(has(t, "Request", token::kind::part));
    CHECK(has(t, "known", token::kind::part));
    CHECK(has(t, "snake", token::kind::part));
    tokenizer_options o;
    o.parts = false;
    CHECK_FALSE(has(toks("parseHttpRequest", o), "parse", token::kind::part));
}

TEST_CASE("the tokenizer cuts CJK into overlapping pairs, or single characters when asked")
{
    const auto t = toks("東京大学");
    CHECK(has(t, "東京", token::kind::cjk_bigram));
    CHECK(has(t, "京大", token::kind::cjk_bigram));
    CHECK(has(t, "大学", token::kind::cjk_bigram));
    tokenizer_options o;
    o.cjk_bigrams = false;
    const auto u = toks("東京", o);
    CHECK(has(u, "東", token::kind::cjk_unigram));
    CHECK(has(u, "京", token::kind::cjk_unigram));
    CHECK(has(toks("字"), "字", token::kind::cjk_unigram));
}

TEST_CASE("elision takes l' and qu' off where the language has it")
{
    tokenizer_options o;
    o.elision = true;
    CHECK(has(toks("l'avion qu'il", o), "avion", token::kind::word));
    CHECK(has(toks("l'avion", o), "avion", token::kind::word));
}

TEST_CASE("an empty text and one of separators give no token, and bad UTF-8 never reads past the end")
{
    CHECK(toks("").empty());
    CHECK(toks("  ,;  .. ").empty());
    std::mt19937 rng(7);
    for (int i = 0; i < 2000; ++i)
    {
        std::string s(rng() % 40, '\0');
        for (char& c : s)
            c = static_cast<char>(rng());
        for (const token& x : toks(s))
            CHECK(x.start + x.length <= s.size());
    }
}

TEST_CASE("word boundaries follow UAX #29")
{
    std::vector<size_t> b;
    segment::word_boundaries("Hello, world", b);
    CHECK(b == std::vector<size_t>{0, 5, 6, 7, 12});
    b.clear();
    segment::word_boundaries("can't stop", b);
    CHECK(b == std::vector<size_t>{0, 5, 6, 10});
    CHECK(segment::word_break_of('A') == segment::word_break::aletter);
    CHECK(segment::word_break_of('7') == segment::word_break::numeric);
    CHECK(segment::wide(0x6771));
    CHECK_FALSE(segment::wide('a'));
}

TEST_CASE("the language of a sentence is told by its trigrams, a short text by none")
{
    const std::string de = detect_language("Der schnelle braune Fuchs springt über den faulen Hund und läuft dann nach Hause");
    const std::string fr = detect_language("Le renard brun rapide saute par-dessus le chien paresseux et rentre ensuite à la maison");
    const std::string en = detect_language("The quick brown fox jumps over the lazy dog and then runs back to its home");
    CHECK(de.rfind("de", 0) == 0);
    CHECK(fr.rfind("fr", 0) == 0);
    CHECK(en.rfind("en", 0) == 0);
    CHECK(detect_language("ab").empty());
}

TEST_CASE("stemmers take a word to its stem, the light ones without libstemmer")
{
    stemmer en("en");
    REQUIRE(en.active());
    CHECK(en.stem("cats") == "cat");
    CHECK(en.stem("houses").rfind("hous", 0) == 0);
    CHECK(minimal_english("cats") == "cat");
    CHECK(minimal_english("glass") == "glass");
    CHECK(possessive_english("john's") == "john");
    CHECK_FALSE(stemmer("xx").active());
}

TEST_CASE("decompounding splits by known parts, with German's linking elements, and leaves the rest")
{
    std::map<std::string, uint64_t> words = {{"haus", 50}, {"boot", 30}, {"arbeit", 40}, {"zimmer", 20}};
    decompounder d([&](std::string_view w) -> uint64_t {
        const auto it = words.find(std::string(w));
        return it == words.end() ? 0 : it->second;
    });
    CHECK(d.split("hausboot") == std::vector<std::string>{"haus", "boot"});
    CHECK(d.split("arbeitszimmer") == std::vector<std::string>{"arbeit", "zimmer"});
    CHECK(d.split("xylophon").empty());
    CHECK(d.split("haus").empty());
}

TEST_CASE("German normalization and grams")
{
    CHECK(german_normalize("grüße") == "grusse");
    CHECK(german_normalize("schoen") == "schon");
    CHECK(german_normalize("haeuser") == "hauser");
    CHECK(edge_ngrams("search", 2, 4) == std::vector<std::string>{"se", "sea", "sear"});
    CHECK(ngrams("abcd", 2, 2) == std::vector<std::string>{"ab", "bc", "cd"});
}

TEST_CASE("the analyzer folds case and marks as Meilisearch does, or keeps marks when asked")
{
    analyzer_options o;
    analyzer a(o);
    CHECK(a.fold("Café") == "cafe");
    analyzer_options k;
    k.way = analyzer_options::reading::standard;
    k.keep_marks = true;
    CHECK(analyzer(k).fold("Café") == "café");
    std::vector<term> t;
    a.analyze("Hello World. Again", t);
    REQUIRE(t.size() == 3);
    CHECK(t[0].text == "hello");
    CHECK(t[1].position == t[0].position + 1);
    // A hard separator puts the next word eight on.
    CHECK(t[2].position == t[1].position + 8);
}

TEST_CASE("regex terms: a wildcard as a regex, its literal prefix, the trigrams every match holds")
{
    CHECK(wildcard_to_regex("te?t*") == "te.t.*");
    socketley::regex r;
    std::string why;
    REQUIRE(r.compile("search.*", why));
    CHECK(literal_prefix(r) == "search");
    socketley::regex q;
    REQUIRE(q.compile("abcd", why));
    const auto g = required_trigrams(q);
    CHECK(std::find(g.begin(), g.end(), "abc") != g.end());
    CHECK(std::find(g.begin(), g.end(), "bcd") != g.end());
    socketley::regex alt;
    REQUIRE(alt.compile("(foo|bar)", why));
    CHECK(required_trigrams(alt).empty());
}

TEST_CASE("matching terms are exactly the terms the regex matches, within the budget")
{
    const std::vector<std::string> terms = {"apple", "apply", "banana", "grape", "pineapple", "zebra"};
    socketley::regex r;
    std::string why;
    REQUIRE(r.compile(".*app.*", why));
    std::vector<size_t> out;
    REQUIRE(matching_terms(r, terms, 100, 1'000'000, out));
    CHECK(out == std::vector<size_t>{0, 1, 4});
    out.clear();
    CHECK_FALSE(matching_terms(r, terms, 100, 1, out));
}
