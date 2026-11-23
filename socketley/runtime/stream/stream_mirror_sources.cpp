#include "stream_mirror_sources.h"

#include <algorithm>
#include <charconv>

#include "../../shared/persist/read_file.h"

namespace socketley::stream
{

namespace
{
std::string_view trim(std::string_view v)
{
    while (!v.empty() && (v.front() == ' ' || v.front() == '\t'))
        v.remove_prefix(1);
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t' || v.back() == '\r'))
        v.remove_suffix(1);
    return v;
}

bool host_port(std::string_view s, std::string& host, uint16_t& port)
{
    size_t colon = s.rfind(':');
    if (colon == std::string_view::npos || colon == 0 || colon + 1 == s.size())
        return false;
    std::string_view h = s.substr(0, colon);
    if (h.size() > 2 && h.front() == '[' && h.back() == ']')
        h = h.substr(1, h.size() - 2);
    uint32_t p = 0;
    const auto [ptr, ec] = std::from_chars(s.data() + colon + 1, s.data() + s.size(), p);
    if (ec != std::errc() || ptr != s.data() + s.size() || p == 0 || p > 65535)
        return false;
    host.assign(h);
    port = static_cast<uint16_t>(p);
    return true;
}
}   // namespace

bool parse_mirror_sources(std::string_view list, std::string_view key_file, std::vector<mirror_source>& out,
                          std::string& why)
{
    out.clear();
    while (!list.empty())
    {
        const size_t comma = list.find(',');
        const std::string_view one = trim(list.substr(0, comma));
        list = comma == std::string_view::npos ? std::string_view() : list.substr(comma + 1);
        if (one.empty())
            continue;
        mirror_source s;
        const size_t eq = one.find('=');
        const std::string_view addr = eq == std::string_view::npos ? one : one.substr(eq + 1);
        if (!host_port(addr, s.host, s.port))
        {
            why = "--replicate: '" + std::string(one) + "' is no <name>=<host:port>";
            return false;
        }
        s.name = eq == std::string_view::npos ? std::string(addr) : std::string(one.substr(0, eq));
        if (s.name.empty() || s.name.find_first_of(": \t") != std::string::npos ||
            std::any_of(out.begin(), out.end(), [&](const mirror_source& o) { return o.name == s.name; }))
        {
            why = "--replicate: a source's name is unique and holds no ':' or space: '" + s.name + "'";
            return false;
        }
        out.push_back(std::move(s));
    }
    if (key_file.empty())
        return true;
    std::string text;
    if (!socketley::read_file(std::string(key_file), text))
    {
        why = "--replicate-key " + std::string(key_file) + " cannot be read";
        return false;
    }
    return parse_mirror_keys(text, out, why);
}

bool parse_mirror_keys(std::string_view text, std::vector<mirror_source>& out, std::string& why)
{
    size_t line_no = 0;
    for (size_t at = 0; at < text.size();)
    {
        const size_t nl = std::min(text.find('\n', at), text.size());
        std::string_view line = text.substr(at, nl - at);
        at = nl + 1;
        ++line_no;
        // '#' begins a comment at a word's start only, so a password may hold one.
        for (size_t h = line.find('#'); h != std::string_view::npos; h = line.find('#', h + 1))
            if (h == 0 || line[h - 1] == ' ' || line[h - 1] == '\t')
            {
                line = line.substr(0, h);
                break;
            }
        line = trim(line);
        if (line.empty())
            continue;
        const size_t sp = std::min(line.find_first_of(" \t"), line.size());
        const std::string name(line.substr(0, sp));
        if (name.find('=') != std::string::npos)
        {
            why = "--replicate-key line " + std::to_string(line_no) + ": a line begins with the source's name, not a setting";
            return false;
        }
        auto it = std::find_if(out.begin(), out.end(), [&](const mirror_source& o) { return o.name == name; });
        if (it == out.end())
        {
            why = "--replicate-key line " + std::to_string(line_no) + ": no source named " + name + " in --replicate";
            return false;
        }
        std::string_view rest = trim(line.substr(sp));
        while (!rest.empty())
        {
            const size_t end = std::min(rest.find_first_of(" \t"), rest.size());
            const std::string_view kv = rest.substr(0, end);
            rest = trim(rest.substr(end));
            const size_t e = kv.find('=');
            const std::string_view key = kv.substr(0, e), value = e == std::string_view::npos ? std::string_view() : kv.substr(e + 1);
            if (key == "mechanism" && (value == "PLAIN" || value == "SCRAM-SHA-256" || value == "SCRAM-SHA-512"))
                it->auth.mechanism = std::string(value);
            else if (key == "user")
                it->auth.user = std::string(value);
            else if (key == "password")
                it->auth.password = std::string(value);
            else if (key == "tls" && (value == "true" || value == "false"))
                it->tls = value == "true";
            else if (key == "ca")
                it->ca = std::string(value);
            else
            {
                // The key alone: a mistyped password= must not put the password in the log.
                why = "--replicate-key line " + std::to_string(line_no) + ": '" + std::string(key) +
                      "=' is none of mechanism=PLAIN|SCRAM-SHA-256|SCRAM-SHA-512, user=, password=, tls=true, ca=";
                return false;
            }
        }
        if (!it->auth.user.empty() && it->auth.mechanism.empty())
            it->auth.mechanism = "PLAIN";
    }
    return true;
}

}   // namespace socketley::stream
