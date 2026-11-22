#include "cjk_dict.h"

#include <sys/stat.h>

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <map>
#include <mutex>

#include "../util/logging.h"

namespace socketley::search
{

namespace
{

size_t cp_len(unsigned char c)
{
    return c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4;
}

uint32_t cp_at(std::string_view s, size_t i)
{
    const auto b = [&](size_t k) { return i + k < s.size() ? static_cast<unsigned char>(s[i + k]) & 0x3Fu : 0u; };
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80)
        return c;
    if (c < 0xE0)
        return (c & 0x1Fu) << 6 | b(1);
    if (c < 0xF0)
        return (c & 0x0Fu) << 12 | b(1) << 6 | b(2);
    return (c & 0x07u) << 18 | b(1) << 12 | b(2) << 6 | b(3);
}

size_t cps(std::string_view s)
{
    size_t n = 0;
    for (size_t i = 0; i < s.size(); i += cp_len(static_cast<unsigned char>(s[i])))
        ++n;
    return n;
}

// The class an unknown character is joined by: 0 Han (never joined), else kana, Hangul, Thai and its neighbours.
int join_class(uint32_t cp)
{
    if ((cp >= 0x3040 && cp <= 0x30FF) || (cp >= 0x31F0 && cp <= 0x31FF) || (cp >= 0xFF66 && cp <= 0xFF9F))
        return 1;
    if ((cp >= 0xAC00 && cp <= 0xD7AF) || (cp >= 0x1100 && cp <= 0x11FF) || (cp >= 0x3130 && cp <= 0x318F))
        return 2;
    if (cp >= 0x0E00 && cp <= 0x0EFF)
        return 3;
    if ((cp >= 0x1000 && cp <= 0x109F) || (cp >= 0x1780 && cp <= 0x17FF))
        return 4;
    if ((cp >= '0' && cp <= '9') || ((cp | 0x20) >= 'a' && (cp | 0x20) <= 'z'))
        return 5;
    return 0;
}

bool all_katakana(std::string_view s)
{
    if (s.empty())
        return false;
    for (size_t i = 0; i < s.size(); i += cp_len(static_cast<unsigned char>(s[i])))
        if (const uint32_t cp = cp_at(s, i); cp < 0x30A0 || cp > 0x30FF)
            return false;
    return true;
}

}   // namespace

bool cjk_dict::load(const std::string& path, std::string& why)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return why = path + " cannot be read", false;
    std::string line;
    size_t n = 0;
    std::vector<std::string_view> f;
    while (std::getline(in, line))
    {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line.empty() || line[0] == '#')
            continue;
        f.clear();
        for (size_t a = 0;;)
        {
            const size_t b = line.find(',', a);
            f.push_back(std::string_view(line).substr(a, b == std::string::npos ? std::string::npos : b - a));
            if (b == std::string::npos)
                break;
            a = b + 1;
        }
        std::string word;
        double count = 1.0;
        if (f.size() >= 4)
        {
            // MeCab: surface, left id, right id, cost, features.
            word = std::string(f[0]);
            count = std::exp(-std::atof(std::string(f[3]).c_str()) / 100.0);
            for (size_t k = 4; k < f.size(); ++k)
                if (all_katakana(f[k]) && f[k] != f[0])
                {
                    m_reading.try_emplace(word, std::string(f[k]));
                    break;
                }
        }
        else
        {
            const size_t sp = line.find_first_of(" \t");
            word = line.substr(0, sp);
            if (sp != std::string::npos)
                count = std::max(1.0, std::atof(line.c_str() + sp + 1));
        }
        if (word.empty())
            continue;
        m_count[word] += count;
        ++n;
    }
    if (!n)
        return why = path + " holds no words", false;
    finish();
    return true;
}

void cjk_dict::finish()
{
    double total = 0;
    for (const auto& [w, c] : m_count)
        total += c;
    m_words.clear();
    m_longest = 1;
    double least = 0;
    for (const auto& [w, c] : m_count)
    {
        const double lp = std::log(c / total);
        m_words[w] = lp;
        least = std::min(least, lp);
        m_longest = std::max(m_longest, cps(w));
    }
    m_longest = std::min<size_t>(m_longest, 32);
    // A character no word covers costs more than the rarest word, so a word is taken wherever one fits.
    m_unknown = least - 2.0;
}

void cjk_dict::segment(std::string_view run, std::vector<cjk_word>& out) const
{
    // The code points' offsets, then from the end the best score of the rest and where its first word ends.
    std::vector<size_t> at;
    for (size_t i = 0; i < run.size(); i += cp_len(static_cast<unsigned char>(run[i])))
        at.push_back(i);
    const size_t n = at.size();
    at.push_back(run.size());
    std::vector<double> best(n + 1, 0.0);
    std::vector<size_t> next(n + 1, n);
    std::vector<char> known(n + 1, 0);
    std::string key;
    for (size_t i = n; i-- > 0;)
    {
        best[i] = m_unknown + best[i + 1];
        next[i] = i + 1;
        for (size_t j = i + 1; j <= n && j - i <= m_longest; ++j)
        {
            key.assign(run.substr(at[i], at[j] - at[i]));
            const auto it = m_words.find(key);
            if (it == m_words.end())
                continue;
            if (const double score = it->second + best[j]; score > best[i] || !known[i])
            {
                best[i] = score;
                next[i] = j;
                known[i] = 1;
            }
        }
    }
    for (size_t i = 0; i < n;)
    {
        size_t j = next[i];
        if (!known[i])
            // Unknown characters of one script that joins are one word.
            if (const int c = join_class(cp_at(run, at[i])); c)
                while (j < n && !known[j] && join_class(cp_at(run, at[j])) == c)
                    j = next[j];
        cjk_word w{at[i], at[j], {}};
        if (known[i])
            if (const auto r = m_reading.find(std::string(run.substr(at[i], at[j] - at[i]))); r != m_reading.end())
                w.reading = r->second;
        out.push_back(w);
        i = j;
    }
}

std::shared_ptr<const cjk_dict> cjk_dict_of(const std::string& path)
{
    struct held
    {
        std::weak_ptr<const cjk_dict> d;
        int64_t mtime{0};
        off_t size{0};
    };
    static std::mutex mu;
    static std::map<std::string, held> cache;
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0)
    {
        LOG_WARN(("search: the dictionary " + path + " does not exist; Han is cut in pairs").c_str());
        return nullptr;
    }
    const int64_t mtime = int64_t{st.st_mtim.tv_sec} * 1'000'000'000 + st.st_mtim.tv_nsec;
    std::lock_guard lock(mu);
    held& h = cache[path];
    if (auto d = h.d.lock(); d && h.mtime == mtime && h.size == st.st_size)
        return d;
    auto d = std::make_shared<cjk_dict>();
    std::string why;
    if (!d->load(path, why))
    {
        LOG_WARN(("search: " + why + "; Han is cut in pairs").c_str());
        return nullptr;
    }
    h = {d, mtime, st.st_size};
    return d;
}

}   // namespace socketley::search
