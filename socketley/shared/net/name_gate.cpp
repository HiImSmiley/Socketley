#include "name_gate.h"

#include <algorithm>

#include "idna.h"

namespace socketley::net
{

name_gate::name_gate(const std::vector<std::string>& names)
{
    std::string n;
    for (const std::string& raw : names)
    {
        const bool wild = raw.starts_with("*.");
        if (!normal(wild ? std::string_view(raw).substr(2) : std::string_view(raw), n))
            continue;
        if (wild)
        {
            m_suffixes.push_back("." + n);
            // A wildcard over a name without a dot covers it under any zone too, as the name itself does.
            if (n.find('.') == std::string::npos)
                m_relative_wild.push_back("." + n + ".");
        }
        else
        {
            if (n.find('.') == std::string::npos)
                m_relative.push_back(n + ".");
            m_names.push_back(n);
        }
    }
    std::sort(m_names.begin(), m_names.end());
    m_names.erase(std::unique(m_names.begin(), m_names.end()), m_names.end());
}

bool name_gate::is_address(std::string_view name)
{
    if (name.find(':') != std::string_view::npos)
        return true;
    return !name.empty() && std::all_of(name.begin(), name.end(), [](char c) { return (c >= '0' && c <= '9') || c == '.'; });
}

bool name_gate::normal(std::string_view in, std::string& out)
{
    out.clear();
    if (in.ends_with('.'))
        in.remove_suffix(1);
    if (in.empty() || in.size() > 253)
        return false;
    if (std::any_of(in.begin(), in.end(), [](char c) { return static_cast<unsigned char>(c) >= 0x80; }))
    {
        out = socketley::idna::to_ascii(in);
        if (out.empty() || out.size() > 253)
            return false;
    }
    else
        out.assign(in);
    for (char& c : out)
    {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c | 0x20);
        else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':'))
            return false;
    }
    if (out.front() == '.' || out.back() == '.' || out.find("..") != std::string::npos || is_address(out))
        return false;
    return true;
}

bool name_gate::covers(std::string_view n) const
{
    if (std::binary_search(m_names.begin(), m_names.end(), n))
        return true;
    for (const std::string& s : m_suffixes)
        if (n.size() > s.size() && n.ends_with(s))
            return true;
    for (const std::string& r : m_relative)
        if (n.starts_with(r))
            return true;
    for (const std::string& r : m_relative_wild)
        if (const size_t at = n.find(r); at != std::string_view::npos && at > 0)
            return true;
    return false;
}

bool name_gate::admits(std::string_view name) const
{
    if (!checking())
        return true;
    // The handshake path's one string, kept between calls so a name asked for allocates nothing.
    thread_local std::string n;
    if (!normal(name, n))
        return false;
    return covers(n) || (m_knows && m_knows(n));
}

bool name_gate::admits_host(std::string_view authority) const
{
    if (!checking())
        return true;
    while (!authority.empty() && (authority.back() == ' ' || authority.back() == '\t'))
        authority.remove_suffix(1);
    while (!authority.empty() && (authority.front() == ' ' || authority.front() == '\t'))
        authority.remove_prefix(1);
    // An IPv6 literal, bracketed or not, is an address.
    if (authority.starts_with('['))
        return false;
    if (const size_t colon = authority.find(':'); colon != std::string_view::npos)
    {
        // A port is digits (RFC 3986), so whatever else follows the colon makes no authority at all.
        if (authority.find_first_not_of("0123456789", colon + 1) != std::string_view::npos)
            return false;
        authority = authority.substr(0, colon);
    }
    return admits(authority);
}

bool name_gate::admits_head(std::string_view head) const
{
    if (!checking())
        return true;
    std::string_view host;
    unsigned hosts = 0;
    // Each field line after the request line, up to the blank line that ends the head.
    for (size_t p = head.find("\r\n"); p != std::string_view::npos;)
    {
        p += 2;
        const size_t e = std::min(head.find("\r\n", p), head.size());
        const std::string_view line = head.substr(p, e - p);
        if (line.empty())
            break;
        if (line.size() >= 5 && line[4] == ':' && (line[0] | 0x20) == 'h' && (line[1] | 0x20) == 'o' &&
            (line[2] | 0x20) == 's' && (line[3] | 0x20) == 't')
        {
            host = line.substr(5);
            ++hosts;
        }
        p = e < head.size() ? e : std::string_view::npos;
    }
    return hosts == 1 && admits_host(host);
}

}   // namespace socketley::net
