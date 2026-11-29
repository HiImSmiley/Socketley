#include "decompound.h"

#include <algorithm>
#include <cmath>
#include <fstream>

#include "../util/unicode.h"

namespace socketley::search
{

decompounder::decompounder(std::function<uint64_t(std::string_view)> freq, size_t min_part, size_t max_parts)
    : m_freq(std::move(freq)), m_min(min_part), m_max(max_parts)
{
}

bool decompounder::load_dictionary(const std::string& path, std::string& why)
{
    std::ifstream in(path);
    if (!in)
    {
        why = "cannot read " + path;
        return false;
    }
    std::string line;
    while (std::getline(in, line))
    {
        if (const size_t hash = line.find('#'); hash != std::string::npos)
            line.resize(hash);
        while (!line.empty() && (line.back() == ' ' || line.back() == '\t' || line.back() == '\r'))
            line.pop_back();
        size_t start = line.find_first_not_of(" \t");
        if (start == std::string::npos)
            continue;
        std::string folded;
        if (!unicode::fold(line.substr(start), folded))
            continue;
        m_dict.insert(std::move(folded));
    }
    return true;
}

void decompounder::take_words(const std::vector<std::string>& words, size_t min_subword, size_t max_subword,
                              size_t min_word, bool longest_only)
{
    for (const std::string& w : words)
        if (!w.empty())
            m_dict.insert(w);
    m_listed = !m_dict.empty();
    m_min_sub = std::max<size_t>(min_subword, 1);
    m_max_sub = std::max(max_subword, m_min_sub);
    m_min_word = min_word;
    m_longest = longest_only;
}

uint64_t decompounder::known(std::string_view part) const
{
    if (!m_dict.empty() && !m_dict.count(std::string(part)))
        return 0;
    return m_freq(part);
}

std::vector<std::string> decompounder::split(std::string_view word) const
{
    // Byte offsets of the word's code points, so a part is never cut inside one.
    std::vector<size_t> at;
    for (size_t i = 0; i < word.size();)
    {
        at.push_back(i);
        const size_t before = i;
        if (unicode::decode(word, i) == unicode::invalid)
            i = before + 1;
    }
    at.push_back(word.size());
    const size_t n = at.size() - 1;
    if (m_listed)
    {
        // Lucene's dictionary decompounding: every listed word found inside, at each place the longest where asked.
        std::vector<std::string> found;
        if (n < m_min_word)
            return found;
        for (size_t i = 0; i + m_min_sub <= n; ++i)
        {
            std::string_view longest;
            for (size_t len = m_min_sub; len <= m_max_sub && i + len <= n; ++len)
            {
                const std::string_view piece = word.substr(at[i], at[i + len] - at[i]);
                if (piece.size() == word.size() || !m_dict.count(std::string(piece)))
                    continue;
                if (m_longest)
                    longest = piece;
                else
                    found.emplace_back(piece);
            }
            if (!longest.empty())
                found.emplace_back(longest);
        }
        std::sort(found.begin(), found.end());
        found.erase(std::unique(found.begin(), found.end()), found.end());
        return found;
    }
    if (n < 2 * m_min)
        return {};
    static constexpr std::string_view linking[] = {"es", "en", "er", "s", "n", "e"};
    struct best_split
    {
        double score{0};
        std::vector<std::string> parts;
    };
    best_split best;
    best.score = static_cast<double>(m_freq(word));
    std::vector<std::string> parts;
    std::vector<uint64_t> freqs;
    // Every cut into known parts, from the left; a part may end in a linking element the index holds it without.
    const std::function<void(size_t)> walk = [&](size_t from) {
        if (from == n)
        {
            if (parts.size() < 2)
                return;
            double log_sum = 0;
            for (const uint64_t f : freqs)
                log_sum += std::log(static_cast<double>(f));
            const double score = std::exp(log_sum / static_cast<double>(freqs.size()));
            // A split as common as the word itself is taken: the word stays indexed whole beside its parts, so a tie
            // only adds what its parts find.
            if (best.parts.empty() ? score >= best.score : score > best.score)
                best = {score, parts};
            return;
        }
        if (parts.size() == m_max)
            return;
        for (size_t to = from + m_min; to <= n; ++to)
        {
            // The rest too short to be a part ends the cut here.
            if (to < n && n - to < m_min)
                continue;
            const std::string_view piece = word.substr(at[from], at[to] - at[from]);
            uint64_t f = known(piece);
            std::string_view as = piece;
            if (!f && to < n)
                for (const std::string_view l : linking)
                    if (piece.size() > l.size() + 2 && piece.ends_with(l))
                        if ((f = known(piece.substr(0, piece.size() - l.size()))))
                        {
                            as = piece.substr(0, piece.size() - l.size());
                            break;
                        }
            if (!f)
                continue;
            parts.emplace_back(as);
            freqs.push_back(f);
            walk(to);
            parts.pop_back();
            freqs.pop_back();
        }
    };
    walk(0);
    return best.parts;
}

}   // namespace socketley::search
