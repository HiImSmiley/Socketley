#pragma once
// Text into words as Meilisearch 1.56 (charabia 0.10) makes them, so the same documents give the same terms: the text
// is cut at separators matched leftmost-longest on what was written, the pieces between are words (a run of Han is
// cut into overlapping pairs instead of dictionary words), and each word is normalized by the script of the run it
// stands in: compatibility decomposition, lower case, marks taken off, and the script's own folds.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace socketley::search
{

enum class piece_kind : uint8_t { word, stop_word, soft_separator, hard_separator };

// One piece of a text, in order: where it was written and what it is read as.
struct piece
{
    piece_kind kind{piece_kind::word};
    uint32_t start{0};   // byte offset in the text given
    uint32_t len{0};     // bytes written
    std::string lemma;   // normalized; for a separator its compatibility decomposition
    std::string reading; // a Japanese word's reading from the dictionary, normalized as a lemma
};

// The settings of an index that change how its text is cut: Meilisearch's separatorTokens, nonSeparatorTokens,
// dictionary and stopWords.
struct text_rules
{
    std::vector<std::string> separators;      // added to the defaults
    std::vector<std::string> non_separators;  // taken from them
    std::vector<std::string> dictionary;      // never cut, matched as written
    std::vector<std::string> stop_words;
    // Han in overlapping pairs; off, each run of it is one word.
    bool cjk_pairs{true};
    // Han, kana, Hangul and Thai cut by a dictionary's words, where the index names one.
    std::shared_ptr<const class cjk_dict> dict;
    // German's written-out umlauts read as the umlauts (Lucene's GermanNormalizationFilter), after the stop words.
    bool german_normalization{false};
};

// Lucene's GermanNormalizationFilter on a folded word: ä ö ü to a o u, ß to ss, and ae, oe, ue to a, o, u (the ue of
// "que" kept).
std::string german_normalize(std::string_view word);

// A word's grams of `min` to `max` code points: from its start alone (edge), or from every place.
std::vector<std::string> edge_ngrams(std::string_view word, uint32_t min, uint32_t max);
std::vector<std::string> ngrams(std::string_view word, uint32_t min, uint32_t max);

class text_cutter
{
public:
    text_cutter();
    explicit text_cutter(const text_rules& rules);

    // Each piece of `text` in order, as fn(const piece&); invalid UTF-8 is read as U+FFFD a byte at a time.
    template <typename F>
    void cut(std::string_view text, F&& fn) const
    {
        std::vector<piece> out;
        cut_into(text, out);
        for (const piece& p : out)
            fn(p);
    }
    // unicode_only takes every byte through the code point path, the reference the ASCII path is tested against.
    void cut_into(std::string_view text, std::vector<piece>& out, bool unicode_only = false) const;

    // A word's normalized form as cut() gives it, taken as one word of the script it is mostly written in.
    std::string normalize(std::string_view word) const;
    bool is_stop_word(std::string_view nfkd_lemma) const { return m_stop.count(std::string(nfkd_lemma)) != 0; }

private:
    struct pattern
    {
        std::string text;
        bool separator{false};
        bool hard{false};
    };
    bool single_separator(uint32_t cp) const;
    std::unordered_set<uint32_t> m_removed_single;   // default single separators taken away
    std::unordered_set<uint32_t> m_added_single;     // single separators added
    std::vector<pattern> m_patterns;                 // multi-character separators and dictionary words
    bool m_first_byte[256]{};
    std::unordered_set<std::string> m_stop;
    bool m_cjk_pairs{true};
    std::shared_ptr<const cjk_dict> m_dict;
    bool m_german{false};
    // An ASCII byte's single separator class (0 none, 1 soft, 2 hard), and whether a word keeps it.
    uint8_t m_ascii_sep[128]{};
    bool m_ascii_keep[128]{};
};

// Helpers the rest of the library shares.
namespace text
{
// The compatibility decomposition (NFKD) of `s`, its marks in canonical order.
std::string nfkd(std::string_view s);
// Unicode's full lower case of `s`.
std::string lower(std::string_view s);
// `s` folded as a substring search compares it: ASCII letters in lower case; where it has a byte past ASCII, each
// stretch of well-formed UTF-8 in compatibility decomposition, simple case folding and ß and ẞ as ss, so "Grüße" and
// "GRÜSSE" fold alike and a precomposed letter as its decomposed one; a byte that begins no UTF-8 kept as it is.
std::string casefold(std::string_view s);
// The number of code points of `s`.
size_t chars(std::string_view s);
// Whether every code point of `s` is a digit or numeral, or ASCII punctuation.
bool numeric_or_punct(std::string_view s);
const char* unicode_version();
}   // namespace text

}   // namespace socketley::search
