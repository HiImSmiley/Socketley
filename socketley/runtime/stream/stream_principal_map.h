#pragma once
// Kafka's ssl.principal.mapping.rules: a client certificate's subject (RFC 2253, CN=…,OU=…) turned into the name of
// its principal by the first rule that matches it whole —
//   RULE:<pattern>/<replacement>/[L|U]   the pattern's groups put in as $1…$9, lower or upper case after
//   DEFAULT                              the whole subject
// separated by commas; a subject no rule matches signs nobody in.
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/util/regex.h"

namespace socketley::stream
{

struct principal_rule
{
    bool whole{false};   // DEFAULT
    std::shared_ptr<socketley::regex> re;
    std::string replacement;
    char fold{0};        // 'L', 'U' or none
};

// The rules of `text`; false with `why` for one that does not read.
inline bool parse_principal_rules(std::string_view text, std::vector<principal_rule>& out, std::string& why)
{
    std::vector<principal_rule> rules;
    size_t at = 0;
    const auto skip = [&] {
        while (at < text.size() && (text[at] == ' ' || text[at] == ',' || text[at] == '\t' || text[at] == '\n'))
            ++at;
    };
    // Up to the next '/' that no backslash escapes, the escape taken off.
    const auto part = [&](std::string& into) {
        while (at < text.size() && text[at] != '/')
        {
            if (text[at] == '\\' && at + 1 < text.size() && text[at + 1] == '/')
                ++at;
            into += text[at++];
        }
        if (at >= text.size())
            return false;
        ++at;
        return true;
    };
    for (skip(); at < text.size(); skip())
    {
        principal_rule r;
        if (text.substr(at).starts_with("DEFAULT"))
        {
            r.whole = true;
            at += 7;
        }
        else if (text.substr(at).starts_with("RULE:"))
        {
            at += 5;
            std::string pattern;
            if (!part(pattern) || !part(r.replacement))
                return why = "a RULE is RULE:pattern/replacement/[L|U]", false;
            if (at < text.size() && (text[at] == 'L' || text[at] == 'U'))
                r.fold = text[at++];
            r.re = std::make_shared<socketley::regex>();
            std::string e;
            if (!r.re->compile(pattern, e))
                return why = "the pattern " + pattern + " does not read: " + e, false;
        }
        else
            return why = "a rule is RULE:pattern/replacement/[L|U] or DEFAULT, not " + std::string(text.substr(at, 20)),
                   false;
        rules.push_back(std::move(r));
    }
    if (rules.empty())
        return why = "no rule", false;
    out = std::move(rules);
    return true;
}

// The principal's name for `dn` by the first rule that matches it; empty when none does.
inline std::string map_principal(const std::vector<principal_rule>& rules, std::string_view dn)
{
    for (const auto& r : rules)
    {
        if (r.whole)
            return std::string(dn);
        std::vector<int> g;
        if (!r.re->matches(dn, g))
            continue;
        std::string out;
        for (size_t i = 0; i < r.replacement.size(); ++i)
        {
            const char c = r.replacement[i];
            if (c == '$' && i + 1 < r.replacement.size() && r.replacement[i + 1] >= '0' && r.replacement[i + 1] <= '9')
            {
                const size_t n = static_cast<size_t>(r.replacement[++i] - '0');
                if (2 * n + 1 < g.size() && g[2 * n] >= 0)
                    out.append(dn.substr(static_cast<size_t>(g[2 * n]), static_cast<size_t>(g[2 * n + 1] - g[2 * n])));
                continue;
            }
            out += c;
        }
        for (char& ch : out)
            if (r.fold == 'L' && ch >= 'A' && ch <= 'Z')
                ch = static_cast<char>(ch - 'A' + 'a');
            else if (r.fold == 'U' && ch >= 'a' && ch <= 'z')
                ch = static_cast<char>(ch - 'a' + 'A');
        return out;
    }
    return {};
}

}   // namespace socketley::stream
