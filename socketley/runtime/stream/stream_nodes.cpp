#include "stream_nodes.h"

#include <charconv>

#include "../../shared/persist/read_file.h"

namespace socketley::stream
{

namespace
{

bool host_port(std::string_view s, std::string& host, uint16_t& port)
{
    // [v6]:port or host:port, the port from 1.
    size_t colon = std::string_view::npos;
    if (s.starts_with('['))
    {
        const size_t close = s.find(']');
        if (close == std::string_view::npos || close + 1 >= s.size() || s[close + 1] != ':')
            return false;
        host = std::string(s.substr(1, close - 1));
        colon = close + 1;
    }
    else
    {
        colon = s.rfind(':');
        if (colon == std::string_view::npos || colon == 0)
            return false;
        host = std::string(s.substr(0, colon));
        if (host.find(':') != std::string::npos)
            return false;
    }
    uint32_t p = 0;
    const std::string_view ps = s.substr(colon + 1);
    const auto r = std::from_chars(ps.data(), ps.data() + ps.size(), p);
    if (r.ec != std::errc{} || r.ptr != ps.data() + ps.size() || p == 0 || p > 65535)
        return false;
    port = static_cast<uint16_t>(p);
    return true;
}

bool valid_name(std::string_view n)
{
    if (n.empty() || n.size() > 64)
        return false;
    for (const char c : n)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
              c == '.'))
            return false;
    return true;
}

}   // namespace

bool parse_nodes(std::string_view text, nodes_config& out, std::string& why)
{
    nodes_config c;
    size_t line_no = 0;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        ++line_no;
        std::vector<std::string_view> w;
        for (size_t at = 0; at < line.size();)
        {
            const size_t start = line.find_first_not_of(" \t\r", at);
            if (start == std::string_view::npos || line[start] == '#')
                break;
            const size_t end = line.find_first_of(" \t\r", start);
            w.push_back(line.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start));
            at = end == std::string_view::npos ? line.size() : end;
        }
        if (w.empty())
            continue;
        const std::string where = "line " + std::to_string(line_no) + ": ";
        if (w[0] == "self" && w.size() == 2)
        {
            if (!c.self.empty())
                return why = where + "`self` is given twice", false;
            c.self = std::string(w[1]);
        }
        else if (w[0] == "key" && w.size() == 3)
        {
            if (w[1].empty() || w[1].size() > 127 || w[2].size() < 16)
                return why = where + "the key is a name of at most 127 bytes and a secret of 16 characters or more", false;
            c.key_name = std::string(w[1]);
            c.secret = std::string(w[2]);
        }
        else if (w[0] == "voters" && w.size() >= 2)
        {
            for (size_t i = 1; i < w.size(); ++i)
                c.voters.emplace_back(w[i]);
        }
        else if (w[0] == "node" && w.size() >= 4)
        {
            cluster_node n;
            n.name = std::string(w[1]);
            if (!valid_name(n.name))
                return why = where + "a node's name is letters, digits, '-', '_' and '.'", false;
            if (!host_port(w[2], n.client_host, n.client_port))
                return why = where + "the client address is host:port, as " + std::string(w[2]) + " is not", false;
            if (!host_port(w[3], n.node_host, n.node_port))
                return why = where + "the node address is host:port, as " + std::string(w[3]) + " is not", false;
            for (size_t i = 4; i < w.size(); ++i)
            {
                if (w[i].starts_with("rack="))
                    n.rack = std::string(w[i].substr(5));
                else if (w[i].starts_with("ca="))
                {
                    n.ca = std::string(w[i].substr(3));
                    if (n.ca.empty() || n.ca.front() != '/')
                        return why = where + "ca= names the absolute file of the CA the node's certificate is checked against",
                               false;
                }
                else
                    return why = where + "a node's words after its addresses are rack= and ca=", false;
            }
            if (c.find(n.name))
                return why = where + "the node " + n.name + " is named twice", false;
            n.number = static_cast<uint32_t>(c.nodes.size());
            c.nodes.push_back(std::move(n));
        }
        else
            return why = where + "a line is `self name`, `node name client:port node:port [rack=r] [ca=file]`, "
                                 "`voters name ...` or `key name secret`",
                   false;
    }
    if (c.self.empty() || c.secret.empty())
        return why = "a nodes file names this node with `self name` and the nodes' key with `key name secret`", false;
    if (!c.self_node())
        return why = "the node " + c.self + " that `self` names is none of the file's nodes", false;
    if (c.nodes.size() > 1000)
        return why = "at most 1000 nodes", false;
    if (c.voters.empty())
    {
        const size_t v = c.nodes.size() >= 5 ? 5 : c.nodes.size() >= 3 ? 3 : 1;
        for (size_t i = 0; i < v; ++i)
            c.voters.push_back(c.nodes[i].name);
    }
    for (const auto& v : c.voters)
        if (!c.find(v))
            return why = "the voter " + v + " is none of the file's nodes", false;
    out = std::move(c);
    return true;
}

bool load_nodes(const std::string& path, nodes_config& out, std::string& why)
{
    std::string text;
    if (!socketley::read_file(path, text))
        return why = path + " cannot be read", false;
    if (!parse_nodes(text, out, why))
    {
        why = path + ": " + why;
        return false;
    }
    return true;
}

}   // namespace socketley::stream
