#include "regex_terms.h"

#include <algorithm>
#include <functional>

#include "../util/unicode.h"

namespace socketley::search
{

std::string wildcard_to_regex(std::string_view w)
{
    std::string out;
    for (size_t i = 0; i < w.size(); ++i)
    {
        const char c = w[i];
        if (c == '*')
            out += ".*";
        else if (c == '?')
            out += '.';
        else
        {
            if (c == '\\' && i + 1 < w.size())
                ++i;
            const char lit = w[i];
            if (std::string_view(".^$|()[]{}*+?\\").find(lit) != std::string_view::npos)
                out += '\\';
            out += lit;
        }
    }
    return out;
}

namespace
{

// What a node says of every text it matches: the literal it is exactly (when `exact`), and runs it must hold.
struct facts
{
    bool exact{false};
    std::string literal;
    std::vector<std::string> runs;
};

facts facts_of(const regex& r, uint32_t i, int depth)
{
    const auto& nodes = r.ast();
    facts f;
    if (i >= nodes.size() || depth > 200)
        return f;
    const regex_node& n = nodes[i];
    switch (n.kind)
    {
        case regex_node::empty: f.exact = true; break;
        case regex_node::lit:
        {
            f.exact = true;
            uint32_t c = n.rune;
            if (n.fold && c < 0x80 && c >= 'A' && c <= 'Z')
                c += 32;
            unicode::append(f.literal, c);
            break;
        }
        case regex_node::cap:
            if (!n.kids.empty())
                return facts_of(r, n.kids[0], depth + 1);
            break;
        case regex_node::cat:
        {
            // Literal children join into one run; anything else ends it and adds the runs it must hold.
            std::string run;
            bool all_exact = true;
            for (const uint32_t k : n.kids)
            {
                facts c = facts_of(r, k, depth + 1);
                if (c.exact)
                {
                    run += c.literal;
                    continue;
                }
                all_exact = false;
                if (!run.empty())
                    f.runs.push_back(std::move(run));
                run.clear();
                for (auto& x : c.runs)
                    f.runs.push_back(std::move(x));
            }
            if (all_exact)
            {
                f.exact = true;
                f.literal = run;
            }
            else if (!run.empty())
                f.runs.push_back(std::move(run));
            break;
        }
        case regex_node::rep:
            if (n.min >= 1 && !n.kids.empty())
            {
                facts c = facts_of(r, n.kids[0], depth + 1);
                if (c.exact)
                    f.runs.push_back(c.literal);
                else
                    f.runs = std::move(c.runs);
            }
            break;
        default: break;   // alternation, classes, any, assertions: nothing every match holds is kept
    }
    if (f.exact && !f.literal.empty())
        f.runs = {f.literal};
    return f;
}

}   // namespace

std::string literal_prefix(const regex& r)
{
    const auto& nodes = r.ast();
    if (nodes.empty())
        return {};
    uint32_t i = r.ast_root();
    while (i < nodes.size() && nodes[i].kind == regex_node::cap && !nodes[i].kids.empty())
        i = nodes[i].kids[0];
    const facts whole = facts_of(r, i, 0);
    if (whole.exact)
        return whole.literal;
    std::string out;
    if (i < nodes.size() && nodes[i].kind == regex_node::cat)
        for (const uint32_t k : nodes[i].kids)
        {
            const facts c = facts_of(r, k, 0);
            if (!c.exact)
                break;
            out += c.literal;
        }
    return out;
}

std::vector<std::string> required_trigrams(const regex& r)
{
    std::vector<std::string> out;
    if (r.ast().empty())
        return out;
    for (const std::string& run : facts_of(r, r.ast_root(), 0).runs)
    {
        // Trigrams of code points, by their bytes.
        std::vector<size_t> at;
        for (size_t i = 0; i < run.size();)
        {
            at.push_back(i);
            const size_t b = i;
            if (unicode::decode(run, i) == unicode::invalid)
                i = b + 1;
        }
        at.push_back(run.size());
        for (size_t k = 0; k + 3 < at.size(); ++k)
            out.push_back(run.substr(at[k], at[k + 3] - at[k]));
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

bool matching_terms(const regex& r, const std::vector<std::string>& terms, size_t limit, uint64_t budget,
                    std::vector<size_t>& out)
{
    out.clear();
    // Only the range the pattern's literal start allows is read.
    const std::string prefix = literal_prefix(r);
    auto it = prefix.empty() ? terms.begin() : std::lower_bound(terms.begin(), terms.end(), prefix);
    uint64_t spent = 0;
    const uint64_t per_byte = std::max<uint64_t>(r.program_size(), 1);
    for (; it != terms.end(); ++it)
    {
        if (!prefix.empty() && it->compare(0, prefix.size(), prefix) != 0)
            break;
        spent += (it->size() + 1) * per_byte;
        if (spent > budget)
            return false;
        if (r.matches(*it))
        {
            out.push_back(static_cast<size_t>(it - terms.begin()));
            if (out.size() >= limit)
                break;
        }
    }
    return true;
}

}   // namespace socketley::search
