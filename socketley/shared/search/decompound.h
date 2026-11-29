#pragma once
// Compounds split into the words they are made of, so "Haus" finds "Hausboot" and "Boot" finds it too: Koehn and
// Knight's method over the words an index already holds -- of every way to cut the word into known parts (with the
// linking elements German puts between them: s, es, n, en, er, e), the one whose parts' frequencies have the highest
// geometric mean wins, and the word stays whole where it is commoner than every split.  An optional dictionary limits
// the parts to the words it lists.
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace socketley::search
{

class decompounder
{
public:
    // `freq` gives how many documents hold a (folded) word, 0 for none.
    explicit decompounder(std::function<uint64_t(std::string_view)> freq, size_t min_part = 3, size_t max_parts = 4);
    // The words of a dictionary file, one a line, '#' a comment; parts not in it are then never taken.
    bool load_dictionary(const std::string& path, std::string& why);
    // An Elasticsearch dictionary_decompounder's word list, cut as the index cuts words, and its bounds: a word of
    // min_word code points or more is then split as Lucene's DictionaryCompoundWordTokenFilter splits it, into every
    // listed word of min_subword to max_subword code points found inside it (the longest at each place alone where
    // longest_only), whether or not they make up the whole word.
    void take_words(const std::vector<std::string>& words, size_t min_subword = 2, size_t max_subword = 15,
                    size_t min_word = 5, bool longest_only = false);
    // The parts `word` splits into, each as the index holds it; empty where it stays whole.
    std::vector<std::string> split(std::string_view word) const;

private:
    uint64_t known(std::string_view part) const;
    std::function<uint64_t(std::string_view)> m_freq;
    size_t m_min, m_max;
    std::unordered_set<std::string> m_dict;
    bool m_listed{false};
    size_t m_min_sub{2}, m_max_sub{15}, m_min_word{5};
    bool m_longest{false};
};

}   // namespace socketley::search
