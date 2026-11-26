#include "service_keys.h"
#include "mac.h"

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
        // A comment begins at a '#' that begins a word; one inside a word is the word's, a secret's included.
        for (size_t hash = line.find('#'); hash != std::string_view::npos; hash = line.find('#', hash + 1))
            if (hash == 0 || line[hash - 1] == ' ' || line[hash - 1] == '\t')
            {
                line = line.substr(0, hash);
                break;
            }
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
        const std::string at = "line " + std::to_string(n) + ": ";
        if (words.size() < 2 || words.size() > 3 || (words.size() == 3 && words[2] != "admin"))
        {
            why = at + "a key is its name, its secret, and admin or nothing";
            return false;
        }
        if (words[1].size() < min_secret)
        {
            why = at + "the secret of " + std::string(words[0]) + " is shorter than " + std::to_string(min_secret) +
                  " characters";
            return false;
        }
        for (const auto& k : out)
            if (k.name == words[0])
            {
                why = at + std::string(words[0]) + " is named twice";
                return false;
            }
        out.push_back(service_key{std::string(words[0]), std::string(words[1]), words.size() == 3});
    }
    return true;
}

const service_key* find_key_by_secret(const std::vector<service_key>& keys, std::string_view secret)
{
    const service_key* found = nullptr;
    for (const auto& k : keys)
        if (crypto::secure_equal(k.secret, secret) && !found)
            found = &k;
    return found;
}

const service_key* find_key(const std::vector<service_key>& keys, std::string_view name, std::string_view secret)
{
    for (const auto& k : keys)
        if (k.name == name)
            return crypto::secure_equal(k.secret, secret) ? &k : nullptr;
    return nullptr;
}

}   // namespace socketley
