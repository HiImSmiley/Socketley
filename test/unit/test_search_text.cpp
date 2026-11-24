#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/shared/search/bitmap.h"
#include "../../socketley/shared/search/text.h"

#include <random>
#include <set>
#include <string>
#include <vector>

using namespace socketley::search;

namespace
{

// The words of `s` as "lemma" and separators as "|" (soft) or "||" (hard), stop words as "(lemma)".
std::string cut(const text_cutter& c, std::string_view s)
{
    std::string out;
    c.cut(s, [&](const piece& p) {
        if (!out.empty())
            out += ' ';
        switch (p.kind)
        {
            case piece_kind::word: out += p.lemma; break;
            case piece_kind::stop_word: out += "(" + p.lemma + ")"; break;
            case piece_kind::soft_separator: out += "|"; break;
            case piece_kind::hard_separator: out += "||"; break;
        }
    });
    return out;
}

std::vector<std::string> words(const text_cutter& c, std::string_view s)
{
    std::vector<std::string> out;
    c.cut(s, [&](const piece& p) {
        if (p.kind == piece_kind::word)
            out.push_back(p.lemma);
    });
    return out;
}

using v = std::vector<std::string>;

}   // namespace

TEST_CASE("a bitmap holds what a set holds through adds, removes and the set operations")
{
    std::mt19937 rng(11);
    for (int round = 0; round < 40; ++round)
    {
        std::set<uint32_t> a, b;
        bitmap ba, bb;
        // Dense and sparse containers both, across several keys.
        const uint32_t span = round % 2 ? 70000u : 400000u;
        const int n = round % 3 == 0 ? 9000 : 600;
        for (int i = 0; i < n; ++i)
        {
            const uint32_t x = rng() % span, y = rng() % span;
            a.insert(x);
            ba.add(x);
            b.insert(y);
            bb.add(y);
        }
        for (int i = 0; i < n / 4; ++i)
        {
            const uint32_t x = rng() % span;
            a.erase(x);
            ba.remove(x);
        }
        REQUIRE(ba.size() == a.size());
        REQUIRE(ba.to_vector() == std::vector<uint32_t>(a.begin(), a.end()));
        std::vector<uint32_t> want;
        std::set_intersection(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(want));
        REQUIRE((ba & bb).to_vector() == want);
        REQUIRE(ba.and_size(bb) == want.size());
        REQUIRE(ba.intersects(bb) == !want.empty());
        want.clear();
        std::set_union(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(want));
        REQUIRE((ba | bb).to_vector() == want);
        want.clear();
        std::set_difference(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(want));
        REQUIRE((ba - bb).to_vector() == want);
        // The in-place forms make the same sets, in the same containers.
        bitmap in = ba;
        in |= bb;
        REQUIRE(in == (ba | bb));
        in = ba;
        in -= bb;
        REQUIRE(in == (ba - bb));
        in = bb;
        in -= ba;
        REQUIRE(in == (bb - ba));
        // And from a word per 64 numbers, as a search's levels are gathered.
        std::vector<uint64_t> words((span + 63) / 64, 0);
        for (const uint32_t x : a)
            words[x >> 6] |= uint64_t{1} << (x & 63);
        REQUIRE(bitmap::from_words(words) == ba);
        if (!a.empty())
        {
            CHECK(ba.min() == *a.begin());
            CHECK(ba.max() == *a.rbegin());
        }
        for (int i = 0; i < 200; ++i)
        {
            const uint32_t x = rng() % span;
            REQUIRE(ba.contains(x) == (a.count(x) == 1));
        }
        std::string bytes;
        ba.write(bytes);
        bitmap back;
        size_t used = 0;
        REQUIRE(bitmap::read(bytes, back, &used));
        CHECK(used == bytes.size());
        CHECK(back == ba);
    }
}

TEST_CASE("a bitmap reads Roaring's portable format, run containers too, and refuses damaged bytes")
{
    // Written by CRoaring 4.x: {1, 2, 3, 100000} without runs, and [10, 20) with runOptimize.
    const unsigned char plain[] = {0x3a, 0x30, 0, 0, 2, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0x18, 0, 0, 0, 0x1e, 0, 0, 0,
                                   1, 0, 2, 0, 3, 0, 0xa0, 0x86};
    bitmap b;
    REQUIRE(bitmap::read(std::string_view(reinterpret_cast<const char*>(plain), sizeof plain), b));
    CHECK(b.to_vector() == std::vector<uint32_t>{1, 2, 3, 100000});
    const unsigned char runs[] = {0x3b, 0x30, 0, 0, 1, 0, 0, 9, 0, 1, 0, 10, 0, 9, 0};
    REQUIRE(bitmap::read(std::string_view(reinterpret_cast<const char*>(runs), sizeof runs), b));
    CHECK(b.to_vector() == std::vector<uint32_t>{10, 11, 12, 13, 14, 15, 16, 17, 18, 19});
    std::string bytes;
    bitmap::from_sorted({5, 6, 70000}).write(bytes);
    for (size_t cut = 0; cut < bytes.size(); ++cut)
        CHECK_FALSE(bitmap::read(std::string_view(bytes).substr(0, cut), b));
    std::string bad = bytes;
    bad[0] = 1;
    CHECK_FALSE(bitmap::read(bad, b));
    CHECK(bitmap::range(3, 70003).size() == 70000);
}

TEST_CASE("text is cut at Meilisearch's separators, hard ones apart")
{
    const text_cutter c;
    CHECK(cut(c, "alpha beta") == "alpha | beta");
    CHECK(cut(c, "x. beta") == "x || beta");
    CHECK(cut(c, "alpha.beta") == "alpha | beta");
    CHECK(cut(c, "alpha, beta") == "alpha || beta");
    CHECK(cut(c, "alpha;beta") == "alpha || beta");
    CHECK(cut(c, "alpha?beta") == "alpha || beta");
    CHECK(cut(c, "alpha\nbeta") == "alpha | beta");
    CHECK(cut(c, "alpha - beta") == "alpha | | | beta");
    CHECK(cut(c, "alpha。beta") == "alpha || beta");
    CHECK(words(c, "3.14 is pi") == v{"3", "14", "is", "pi"});
    CHECK(words(c, "2024-05-03 date") == v{"2024", "05", "03", "date"});
    CHECK(words(c, "$100 price") == v{"$100", "price"});
    CHECK(words(c, "x=1") == v{"x=1"});
    CHECK(words(c, "l'homme don't") == v{"l", "homme", "don", "t"});
    CHECK(words(c, "l’homme can’t") == v{"l", "homme", "can", "t"});
    CHECK(words(c, "snake_case_word") == v{"snake", "case", "word"});
    CHECK(words(c, "camelCaseWord iPhone") == v{"camelcaseword", "iphone"});
    CHECK(words(c, "john.doe@example.com") == v{"john", "doe", "example", "com"});
    CHECK(words(c, "C++ and C#") == v{"c", "and", "c"});
    CHECK(words(c, "U.S.A. today") == v{"u", "s", "a", "today"});
    CHECK(words(c, "foo🎉bar 🎉") == v{"foo🎉bar", "🎉"});
    CHECK(words(c, "kappa lambda") == v{"kappa lambda"});
    CHECK(words(c, "delta​epsilon") == v{"delta​epsilon"});
}

TEST_CASE("words are normalized by the script of their run")
{
    const text_cutter c;
    CHECK(words(c, "Straße") == v{"straße"});
    CHECK(words(c, "Éléphant") == v{"elephant"});
    CHECK(words(c, "ＡＢＣ") == v{"ABC"});
    CHECK(words(c, "Ｈｅｌｌｏ") == v{"Hello"});
    CHECK(words(c, "１２３") == v{"123"});
    CHECK(words(c, "ﬁne") == v{"fine"});
    CHECK(words(c, "Œuvre Æther") == v{"oeuvre", "aether"});
    CHECK(words(c, "ΟΔΟΣ όδος") == v{"οδοσ", "οδοσ"});
    CHECK(words(c, "İstanbul ı") == v{"istanbul", "i"});
    CHECK(words(c, "Đặng ð") == v{"dang", "d"});
    CHECK(words(c, "Ñandú Ångström Kraków naïve") == v{"nandu", "angstrom", "krakow", "naive"});
    CHECK(words(c, "Øre Łódź") == v{"øre", "łodz"});
    CHECK(words(c, "Йод") == v{"йод"});
    CHECK(words(c, "ДОМ") == v{"дом"});
    CHECK(words(c, "x²") == v{"x2"});
    CHECK(words(c, "gam\u0007ma") == v{"gamma"});
    CHECK(words(c, "שָׁלוֹם") == v{"שלום"});
    CHECK(words(c, "カタカナ ｶﾀｶﾅ") == v{"かたかな", "かたかな"});
    CHECK(words(c, "ab１２cd") == v{"ab", "12", "cd"});
    CHECK(words(c, "hello世界test") == v{"hello", "世界", "test"});
}

TEST_CASE("Han and kana are cut into overlapping pairs, a lone one a word of its own")
{
    const text_cutter c;
    CHECK(words(c, "東京都") == v{"東京", "京都"});
    CHECK(words(c, "東") == v{"東"});
    CHECK(words(c, "東京2020") == v{"東京", "2020"});
    text_rules whole;
    whole.cjk_pairs = false;
    CHECK(words(text_cutter(whole), "東京都") == v{"東京都"});
}

TEST_CASE("the index's rules: separators added and taken, dictionary words, stop words before lower case")
{
    text_rules r;
    r.non_separators = {"@", ".", "_", "#"};
    r.separators = {"|", "&"};
    const text_cutter c(r);
    CHECK(words(c, "snake_case_word") == v{"snake_case_word"});
    CHECK(words(c, "john.doe@x.com") == v{"john.doe@x.com"});
    CHECK(words(c, "C# foo|bar a&b") == v{"c#", "foo", "bar", "a", "b"});
    CHECK(cut(c, "x. y") == "x || y");
    text_rules d;
    d.dictionary = {"C++", "J.R.R."};
    CHECK(words(text_cutter(d), "C++ and C#") == v{"c++", "and", "c"});
    CHECK(words(text_cutter(d), "J.R.R. Tolkien") == v{"j.r.r.", "tolkien"});
    text_rules s;
    s.stop_words = {"the"};
    CHECK(cut(text_cutter(s), "the The cat") == "(the) | the | cat");
}

TEST_CASE("bytes that are not UTF-8 are read as U+FFFD and never past the end")
{
    const text_cutter c;
    const std::string bad = std::string("ab\xff\xfe") + "\xe2\x82" + " c";
    std::vector<piece> out;
    c.cut_into(bad, out);
    REQUIRE(!out.empty());
    for (const piece& p : out)
        CHECK(p.start + p.len <= bad.size());
    CHECK(text::chars("aé東") == 3);
}

TEST_CASE("casefold folds as a substring search compares: sharp s, the Kelvin sign, fullwidth, marks, bad bytes kept")
{
    using socketley::search::text::casefold;
    // ASCII is its own lower case, and a search that has no byte past ASCII stays on that fast path.
    CHECK(casefold("Hello World 42") == "hello world 42");
    CHECK(casefold("") == "");
    // ß and ẞ fold to ss, so Grüße and GRÜSSE meet.
    CHECK(casefold("Grüße") == casefold("GRÜSSE"));
    CHECK(casefold("Stra\xc3\x9f" "e") == "strasse");
    CHECK(casefold("\xe1\xba\x9e") == "ss");
    // The Kelvin sign is k, fullwidth letters their ASCII.
    CHECK(casefold("\xe2\x84\xaa") == "k");
    CHECK(casefold("\xef\xbc\xa1\xef\xbc\xa2\xef\xbc\xa3") == "abc");
    // A precomposed letter folds as its decomposed form does.
    CHECK(casefold("Caf\xc3\xa9") == casefold("Cafe\xcc\x81"));
    CHECK(casefold("\xc3\x89T\xc3\x89") == casefold("\xc3\xa9t\xc3\xa9"));
    // A byte that begins no UTF-8 is kept as it is, and the text around it folded.
    const std::string bad = casefold("A\xff" "B\xc3");
    CHECK(bad.find('\xff') != std::string::npos);
    CHECK(bad.find('a') != std::string::npos);
    CHECK(bad.find('b') != std::string::npos);
    // A fold is a fold: folding again changes nothing.
    std::mt19937 rng(3);
    const std::vector<std::string> pieces{"a", "Z", "\xc3\x9f", "\xe1\xba\x9e", "\xe2\x84\xaa", "\xc3\x89", "e\xcc\x81", "\xff", " "};
    for (int i = 0; i < 2000; ++i)
    {
        std::string t;
        for (int k = 0; k < 8; ++k)
            t += pieces[rng() % pieces.size()];
        CHECK(casefold(casefold(t)) == casefold(t));
    }
}
