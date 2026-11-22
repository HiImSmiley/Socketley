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
    // The parts `word` splits into, each as the index holds it; empty where it stays whole.
    std::vector<std::string> split(std::string_view word) const;

private:
    uint64_t known(std::string_view part) const;
    std::function<uint64_t(std::string_view)> m_freq;
    size_t m_min, m_max;
    std::unordered_set<std::string> m_dict;
};

}   // namespace socketley::search
