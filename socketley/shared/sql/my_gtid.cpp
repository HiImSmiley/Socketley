#include "my_gtid.h"

#include <algorithm>

namespace socketley::sql::my
{

namespace
{

bool number(std::string_view s, uint64_t& v, uint64_t max = UINT64_MAX)
{
    if (s.empty() || s.size() > 20)
        return false;
    v = 0;
    for (const char c : s)
    {
        if (c < '0' || c > '9')
            return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (max - d) / 10)
            return false;
        v = v * 10 + d;
    }
    return true;
}

std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\n' || s.front() == '\r' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\n' || s.back() == '\r' || s.back() == '\t'))
        s.remove_suffix(1);
    return s;
}

// A uuid as MySQL prints it, 8-4-4-4-12 hex digits, made lower case.
bool uuid(std::string_view s, std::string& out)
{
    if (s.size() != 36)
        return false;
    out.resize(36);
    for (size_t i = 0; i < 36; ++i)
    {
        char c = s[i];
        if (i == 8 || i == 13 || i == 18 || i == 23)
        {
            if (c != '-')
                return false;
        }
        else
        {
            if (c >= 'A' && c <= 'F')
                c = static_cast<char>(c - 'A' + 'a');
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                return false;
        }
        out[i] = c;
    }
    return true;
}

}   // namespace

bool parse_mysql_gtid(std::string_view text, mysql_gtid& out)
{
    text = trim(text);
    const size_t colon = text.find(':');
    return colon != std::string_view::npos && uuid(text.substr(0, colon), out.uuid) &&
           number(text.substr(colon + 1), out.seq) && out.seq > 0;
}

bool mysql_gtid_set::parse(std::string_view text)
{
    m_sets.clear();
    text = trim(text);
    while (!text.empty())
    {
        const size_t comma = text.find(',');
        std::string_view entry = trim(text.substr(0, comma));
        text = comma == std::string_view::npos ? std::string_view() : trim(text.substr(comma + 1));
        const size_t colon = entry.find(':');
        std::string u;
        if (colon == std::string_view::npos || !uuid(entry.substr(0, colon), u))
        {
            m_sets.clear();
            return false;
        }
        entry.remove_prefix(colon + 1);
        while (!entry.empty())
        {
            const size_t next = entry.find(':');
            const std::string_view iv = entry.substr(0, next);
            entry = next == std::string_view::npos ? std::string_view() : entry.substr(next + 1);
            const size_t dash = iv.find('-');
            uint64_t a = 0, b = 0;
            bool good = number(iv.substr(0, dash), a) && a > 0;
            if (good && dash != std::string_view::npos)
                good = number(iv.substr(dash + 1), b) && b >= a;
            else
                b = a;
            if (!good)
            {
                m_sets.clear();
                return false;
            }
            auto& v = m_sets[u];
            v.emplace_back(a, b);
        }
    }
    // Intervals sorted and merged, so contains() can search them.
    for (auto& [u, v] : m_sets)
    {
        std::sort(v.begin(), v.end());
        std::vector<std::pair<uint64_t, uint64_t>> merged;
        for (const auto& iv : v)
            if (!merged.empty() && iv.first <= merged.back().second + 1)
                merged.back().second = std::max(merged.back().second, iv.second);
            else
                merged.push_back(iv);
        v.swap(merged);
    }
    return true;
}

void mysql_gtid_set::add(const mysql_gtid& g)
{
    auto& v = m_sets[g.uuid];
    auto it = std::lower_bound(v.begin(), v.end(), std::make_pair(g.seq, g.seq));
    if (it != v.begin() && std::prev(it)->second + 1 >= g.seq)
    {
        --it;
        it->second = std::max(it->second, g.seq);
    }
    else if (it != v.end() && it->first <= g.seq + 1)
        it->first = std::min(it->first, g.seq);
    else
        it = v.insert(it, {g.seq, g.seq});
    // Joined to the next one where the gap closed.
    if (std::next(it) != v.end() && it->second + 1 >= std::next(it)->first)
    {
        it->second = std::max(it->second, std::next(it)->second);
        v.erase(std::next(it));
    }
}

bool mysql_gtid_set::contains(const mysql_gtid& g) const
{
    const auto s = m_sets.find(g.uuid);
    if (s == m_sets.end())
        return false;
    const auto& v = s->second;
    auto it = std::upper_bound(v.begin(), v.end(), std::make_pair(g.seq, UINT64_MAX));
    return it != v.begin() && std::prev(it)->second >= g.seq;
}

bool mysql_gtid_set::contains(const mysql_gtid_set& other) const
{
    for (const auto& [u, v] : other.m_sets)
    {
        const auto s = m_sets.find(u);
        if (s == m_sets.end())
        {
            if (!v.empty())
                return false;
            continue;
        }
        for (const auto& [a, b] : v)
        {
            const auto& mine = s->second;
            auto it = std::upper_bound(mine.begin(), mine.end(), std::make_pair(a, UINT64_MAX));
            if (it == mine.begin() || std::prev(it)->second < b)
                return false;
        }
    }
    return true;
}

std::string mysql_gtid_set::text() const
{
    std::string out;
    for (const auto& [u, v] : m_sets)
    {
        if (v.empty())
            continue;
        if (!out.empty())
            out += ',';
        out += u;
        for (const auto& [a, b] : v)
        {
            out += ':';
            out += std::to_string(a);
            if (b != a)
                out += '-' + std::to_string(b);
        }
    }
    return out;
}

bool parse_mariadb_gtid(std::string_view text, mariadb_gtid& out)
{
    text = trim(text);
    const size_t d1 = text.find('-');
    const size_t d2 = d1 == std::string_view::npos ? d1 : text.find('-', d1 + 1);
    uint64_t dom = 0, srv = 0;
    if (d2 == std::string_view::npos || !number(text.substr(0, d1), dom, UINT32_MAX) ||
        !number(text.substr(d1 + 1, d2 - d1 - 1), srv, UINT32_MAX) || !number(text.substr(d2 + 1), out.seq))
        return false;
    out.domain = static_cast<uint32_t>(dom);
    out.server = static_cast<uint32_t>(srv);
    return true;
}

bool mariadb_gtid_pos::parse(std::string_view text)
{
    m_domains.clear();
    text = trim(text);
    while (!text.empty())
    {
        const size_t comma = text.find(',');
        mariadb_gtid g;
        if (!parse_mariadb_gtid(text.substr(0, comma), g))
        {
            m_domains.clear();
            return false;
        }
        add(g);
        text = comma == std::string_view::npos ? std::string_view() : trim(text.substr(comma + 1));
    }
    return true;
}

void mariadb_gtid_pos::add(const mariadb_gtid& g)
{
    auto [it, made] = m_domains.try_emplace(g.domain, g);
    if (!made && g.seq > it->second.seq)
        it->second = g;
}

bool mariadb_gtid_pos::reached(const mariadb_gtid& g) const
{
    const auto it = m_domains.find(g.domain);
    return it != m_domains.end() && it->second.seq >= g.seq;
}

std::string mariadb_gtid_pos::text() const
{
    std::string out;
    for (const auto& [d, g] : m_domains)
    {
        if (!out.empty())
            out += ',';
        out += std::to_string(g.domain) + '-' + std::to_string(g.server) + '-' + std::to_string(g.seq);
    }
    return out;
}

}   // namespace socketley::sql::my
