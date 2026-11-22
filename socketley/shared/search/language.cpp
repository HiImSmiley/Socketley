#include "language.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <unordered_map>
#include <vector>

#include "unicode_segment.h"
#include "../util/unicode.h"

namespace socketley::search
{

namespace
{

#include "lang_profiles.inc"

constexpr size_t top = 300;

struct profile
{
    std::string code;
    std::string script;   // of its first trigram's letter
    std::unordered_map<std::string, uint16_t> rank;
};

const std::vector<profile>& profiles()
{
    static const std::vector<profile> all = [] {
        std::vector<profile> out;
        for (const lang_profile& lp : lang_profiles)
        {
            profile p;
            p.code = lp.code;
            const char* at = lp.trigrams;
            for (uint16_t i = 0; i < lp.count; ++i)
            {
                const std::string g(at);
                at += g.size() + 1;
                p.rank.emplace(g, i);
                if (p.script.empty())
                    for (size_t j = 0; j < g.size();)
                    {
                        const uint32_t cp = unicode::decode(g, j);
                        if (cp != ' ' && cp != unicode::invalid)
                        {
                            p.script = segment::script_name(segment::script_of(cp));
                            break;
                        }
                    }
            }
            out.push_back(std::move(p));
        }
        return out;
    }();
    return all;
}

bool letter(uint32_t cp)
{
    const auto wb = segment::word_break_of(cp);
    if (wb == segment::word_break::aletter || wb == segment::word_break::hebrew_letter ||
        wb == segment::word_break::katakana)
        return true;
    if (wb != segment::word_break::other)
        return false;
    const char* s = segment::script_name(segment::script_of(cp));
    return std::strcmp(s, "Common") && std::strcmp(s, "Inherited") && std::strcmp(s, "Unknown");
}

}   // namespace

std::string detect_language(std::string_view text)
{
    // The letters' scripts counted, and the text's words lower-cased for their trigrams.
    std::map<std::string, size_t> scripts;
    std::vector<std::string> words(1);
    size_t letters = 0;
    for (size_t i = 0; i < text.size();)
    {
        const size_t before = i;
        uint32_t cp = unicode::decode(text, i);
        if (cp == unicode::invalid)
        {
            i = before + 1;
            cp = ' ';
        }
        if (letter(cp))
        {
            ++scripts[segment::script_name(segment::script_of(cp))];
            ++letters;
            unicode::append(words.back(), unicode::fold(cp));
        }
        else if (!words.back().empty())
            words.emplace_back();
    }
    if (letters < 8)
        return {};
    const auto& [script, n] = *std::max_element(scripts.begin(), scripts.end(),
                                                [](const auto& a, const auto& b) { return a.second < b.second; });
    static const std::map<std::string, std::string> by_script = {
        {"Hangul", "kor"}, {"Hiragana", "jpn"}, {"Katakana", "jpn"}, {"Han", "cmn"},  {"Hebrew", "heb"},
        {"Greek", "ell"},  {"Arabic", "ara"},   {"Devanagari", "hin"}, {"Thai", "tha"},
    };
    // Han with any kana is Japanese.
    if (script == "Han" && (scripts.count("Hiragana") || scripts.count("Katakana")))
        return "jpn";
    if (const auto it = by_script.find(script); it != by_script.end())
        return it->second;
    // Letters among these languages only Ukrainian writes (i, yi, ye, ghe with upturn), which a short text may not
    // show in enough trigrams to tell it from Russian.
    if (script == "Cyrillic")
        for (const auto& w : words)
            for (const char* m : {"\xD1\x96", "\xD1\x97", "\xD1\x94", "\xD2\x91"})
                if (w.find(m) != std::string::npos)
                    return "ukr";
    std::unordered_map<std::string, size_t> counts;
    for (const auto& w : words)
    {
        if (w.empty())
            continue;
        std::vector<size_t> at;
        const std::string padded = " " + w + " ";
        for (size_t j = 0; j < padded.size();)
        {
            at.push_back(j);
            unicode::decode(padded, j);
        }
        at.push_back(padded.size());
        for (size_t k = 0; k + 3 < at.size(); ++k)
            ++counts[padded.substr(at[k], at[k + 3] - at[k])];
    }
    std::vector<std::pair<std::string, size_t>> ranked(counts.begin(), counts.end());
    std::sort(ranked.begin(), ranked.end(),
              [](const auto& a, const auto& b) { return a.second != b.second ? a.second > b.second : a.first < b.first; });
    if (ranked.size() > top)
        ranked.resize(top);
    std::string best;
    size_t best_distance = SIZE_MAX;
    for (const profile& p : profiles())
    {
        if (p.script != script)
            continue;
        size_t d = 0;
        for (size_t r = 0; r < ranked.size(); ++r)
        {
            const auto it = p.rank.find(ranked[r].first);
            d += it == p.rank.end() ? top : (it->second > r ? it->second - r : r - it->second);
        }
        if (d < best_distance)
        {
            best_distance = d;
            best = p.code;
        }
    }
    return best;
}

}   // namespace socketley::search
