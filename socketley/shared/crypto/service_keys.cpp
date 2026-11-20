#include "service_keys.h"

namespace socketley
{

bool parse_service_keys(std::string_view text, size_t min_secret, std::vector<service_key>& out, std::string& why)
{
    out.clear();
    size_t n = 0;
    while (!text.empty())
    {
        ++n;
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        if (const size_t hash = line.find('#'); hash != std::string_view::npos)
            line = line.substr(0, hash);
        std::vector<std::string_view> words;
        for (size_t at = 0; at < line.size();)
        {
            const size_t start = line.find_first_not_of(" \t\r", at);
            if (start == std::string_view::npos)
                break;
            const size_t end = line.find_first_of(" \t\r", start);
            words.push_back(line.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start));
            at = end == std::string_view::npos ? line.size() : end;
        }
        if (words.empty())
            continue;
        if (words.size() < 2 || words.size() > 3 || words[1].size() < min_secret || (words.size() == 3 && words[2] != "admin"))
        {
            why = "line " + std::to_string(n) + " is no `name secret [admin]` with a secret of " + std::to_string(min_secret) +
                  " characters or more";
            return false;
        }
        out.push_back(service_key{std::string(words[0]), std::string(words[1]), words.size() == 3});
    }
    return true;
}

}   // namespace socketley
