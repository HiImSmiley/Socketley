#include "ftp_codec.h"

#include <arpa/inet.h>

#include <charconv>
#include <cstring>
#include <ctime>
#include <vector>

namespace socketley::storage::ftp
{

namespace
{

bool number(std::string_view s, uint32_t max, uint32_t& out)
{
    if (s.empty() || s.size() > 5)
        return false;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), out);
    return r.ec == std::errc() && r.ptr == s.data() + s.size() && out <= max;
}

void two(std::string& o, int v)
{
    o += static_cast<char>('0' + v / 10 % 10);
    o += static_cast<char>('0' + v % 10);
}

bool utc_of(int64_t ms, std::tm& tm)
{
    const time_t t = static_cast<time_t>(ms / 1000);
    return ::gmtime_r(&t, &tm) != nullptr;
}

}   // namespace

bool parse_command(std::string_view line, command& out)
{
    if (!line.empty() && line.back() == '\r')
        line.remove_suffix(1);
    if (line.find('\0') != std::string_view::npos || line.find('\r') != std::string_view::npos)
        return false;
    const size_t sp = line.find(' ');
    const std::string_view verb = line.substr(0, sp);
    if (verb.size() < 3 || verb.size() > 4)
        return false;
    out.verb.clear();
    for (const char c : verb)
    {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))
            return false;
        out.verb += static_cast<char>(c >= 'a' ? c - 32 : c);
    }
    out.arg = sp == std::string_view::npos ? std::string() : std::string(line.substr(sp + 1));
    return true;
}

bool parse_port(std::string_view arg, sockaddr_storage& out)
{
    uint32_t v[6];
    for (int i = 0; i < 6; ++i)
    {
        const size_t comma = i < 5 ? arg.find(',') : arg.size();
        if (comma == std::string_view::npos || !number(arg.substr(0, comma), 255, v[i]))
            return false;
        arg.remove_prefix(i < 5 ? comma + 1 : comma);
    }
    const uint32_t port = v[4] << 8 | v[5];
    if (port == 0)
        return false;
    out = {};
    auto* a = reinterpret_cast<sockaddr_in*>(&out);
    a->sin_family = AF_INET;
    a->sin_port = htons(static_cast<uint16_t>(port));
    a->sin_addr.s_addr = htonl(v[0] << 24 | v[1] << 16 | v[2] << 8 | v[3]);
    return true;
}

bool parse_eprt(std::string_view arg, sockaddr_storage& out)
{
    // The first character is the delimiter, which the rest uses too.
    if (arg.size() < 7)
        return false;
    const char d = arg[0];
    if (d < 33 || d > 126 || (d >= '0' && d <= '9'))
        return false;
    std::vector<std::string_view> f;
    for (size_t at = 1; at < arg.size();)
    {
        const size_t next = arg.find(d, at);
        if (next == std::string_view::npos)
            return false;
        f.push_back(arg.substr(at, next - at));
        at = next + 1;
    }
    if (f.size() != 3 || arg.back() != d)
        return false;
    uint32_t port = 0;
    if (!number(f[2], 65535, port) || port == 0)
        return false;
    const std::string host(f[1]);
    out = {};
    if (f[0] == "1")
    {
        auto* a = reinterpret_cast<sockaddr_in*>(&out);
        a->sin_family = AF_INET;
        a->sin_port = htons(static_cast<uint16_t>(port));
        return ::inet_pton(AF_INET, host.c_str(), &a->sin_addr) == 1;
    }
    if (f[0] == "2")
    {
        auto* a = reinterpret_cast<sockaddr_in6*>(&out);
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(static_cast<uint16_t>(port));
        return ::inet_pton(AF_INET6, host.c_str(), &a->sin6_addr) == 1;
    }
    return false;
}

std::string pasv_reply(uint32_t addr_be, uint16_t port)
{
    const uint32_t a = ntohl(addr_be);
    return "227 Entering Passive Mode (" + std::to_string(a >> 24) + "," + std::to_string(a >> 16 & 255) + "," +
           std::to_string(a >> 8 & 255) + "," + std::to_string(a & 255) + "," + std::to_string(port >> 8) + "," +
           std::to_string(port & 255) + ").\r\n";
}

std::string epsv_reply(uint16_t port)
{
    return "229 Entering Extended Passive Mode (|||" + std::to_string(port) + "|).\r\n";
}

bool resolve_path(std::string_view cwd, std::string_view arg, std::string& out)
{
    if (arg.find('\0') != std::string_view::npos)
        return false;
    std::vector<std::string_view> parts;
    const auto walk = [&parts](std::string_view p)
    {
        while (!p.empty())
        {
            const size_t slash = p.find('/');
            const std::string_view name = p.substr(0, slash);
            p.remove_prefix(slash == std::string_view::npos ? p.size() : slash + 1);
            if (name.empty() || name == ".")
                continue;
            if (name == "..")
            {
                if (!parts.empty())
                    parts.pop_back();
                continue;
            }
            if (name.size() > 255)
                return false;
            parts.push_back(name);
        }
        return true;
    };
    if ((arg.empty() || arg.front() != '/') && !walk(cwd))
        return false;
    if (!walk(arg))
        return false;
    out = "/";
    for (size_t i = 0; i < parts.size(); ++i)
    {
        if (i)
            out += '/';
        out += parts[i];
    }
    return true;
}

std::string reply(int code, std::string_view text)
{
    const std::string c = std::to_string(code);
    if (text.find('\n') == std::string_view::npos)
        return c + " " + std::string(text) + "\r\n";
    std::string out;
    bool first = true;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        const std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        if (text.empty())
            out += c + " " + std::string(line) + "\r\n";
        else if (first)
            out += c + "-" + std::string(line) + "\r\n";
        else
            out += " " + std::string(line) + "\r\n";
        first = false;
    }
    return out;
}

std::string list_line(const listing_entry& e, int64_t now_ms)
{
    static const char* const months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    std::string o;
    o += e.directory ? 'd' : '-';
    const std::string_view rw = e.writable ? "rw" : (e.readable ? "r-" : "--");
    const char x = e.directory ? 'x' : '-';
    o.append(rw);
    o += x;
    o.append(rw);
    o += x;
    o.append(rw);
    o += x;
    o += " 1 ftp ftp ";
    const std::string size = std::to_string(e.size);
    o.append(size.size() < 13 ? 13 - size.size() : 0, ' ');
    o += size;
    o += ' ';
    std::tm tm{};
    if (!utc_of(e.mtime_ms, tm))
        utc_of(0, tm);
    o += months[tm.tm_mon];
    o += ' ';
    if (tm.tm_mday < 10)
        o += ' ';
    o += std::to_string(tm.tm_mday);
    o += ' ';
    // Within half a year the time, else the year (as ls).
    const int64_t half_year = 182ll * 24 * 3600 * 1000;
    if (e.mtime_ms > now_ms - half_year && e.mtime_ms < now_ms + 3600 * 1000)
    {
        two(o, tm.tm_hour);
        o += ':';
        two(o, tm.tm_min);
    }
    else
    {
        o += ' ';
        o += std::to_string(tm.tm_year + 1900);
    }
    o += ' ';
    o += e.name;
    o += "\r\n";
    return o;
}

std::string mlsx_line(const listing_entry& e, std::string_view kind)
{
    std::string o = "type=";
    o += kind.empty() ? (e.directory ? "dir" : "file") : kind;
    o += ';';
    if (!e.directory)
        o += "size=" + std::to_string(e.size) + ";";
    o += "modify=" + mdtm_time(e.mtime_ms) + ";";
    // RFC 3659 7.5.5: a file read (r), written (w), appended to (a), removed (d), renamed (f); a folder entered (e),
    // listed (l), given files (c) and folders (m), removed and renamed.
    o += "perm=";
    if (e.directory)
        o += e.writable ? "flcdmpe" : "el";
    else
        o += e.writable ? "rwadf" : (e.readable ? "r" : "");
    o += "; ";
    o += e.name;
    o += "\r\n";
    return o;
}

std::string mdtm_time(int64_t ms)
{
    std::tm tm{};
    if (!utc_of(ms, tm))
        utc_of(0, tm);
    std::string o = std::to_string(tm.tm_year + 1900);
    two(o, tm.tm_mon + 1);
    two(o, tm.tm_mday);
    two(o, tm.tm_hour);
    two(o, tm.tm_min);
    two(o, tm.tm_sec);
    return o;
}

bool parse_mdtm_time(std::string_view s, int64_t& ms)
{
    // YYYYMMDDHHMMSS, perhaps a fraction of seconds after a dot.
    std::string_view frac;
    if (const size_t dot = s.find('.'); dot != std::string_view::npos)
    {
        frac = s.substr(dot + 1);
        s = s.substr(0, dot);
        if (frac.empty() || frac.size() > 3)
            return false;
    }
    if (s.size() != 14)
        return false;
    int v[6];
    const int widths[6] = {4, 2, 2, 2, 2, 2};
    size_t at = 0;
    for (int i = 0; i < 6; ++i)
    {
        int n = 0;
        for (int k = 0; k < widths[i]; ++k)
        {
            const char c = s[at++];
            if (c < '0' || c > '9')
                return false;
            n = n * 10 + (c - '0');
        }
        v[i] = n;
    }
    if (v[0] < 1970 || v[1] < 1 || v[1] > 12 || v[2] < 1 || v[2] > 31 || v[3] > 23 || v[4] > 59 || v[5] > 60)
        return false;
    std::tm tm{};
    tm.tm_year = v[0] - 1900;
    tm.tm_mon = v[1] - 1;
    tm.tm_mday = v[2];
    tm.tm_hour = v[3];
    tm.tm_min = v[4];
    tm.tm_sec = v[5];
    const time_t t = ::timegm(&tm);
    if (t == static_cast<time_t>(-1))
        return false;
    // A day its month does not have (20250231) or a leap second is no time this server can give back as written.
    std::tm back{};
    if (!::gmtime_r(&t, &back) || back.tm_mday != v[2] || back.tm_mon != v[1] - 1 || back.tm_sec != v[5])
        return false;
    int64_t f = 0;
    for (size_t i = 0; i < 3; ++i)
    {
        const char c = i < frac.size() ? frac[i] : '0';
        if (c < '0' || c > '9')
            return false;
        f = f * 10 + (c - '0');
    }
    ms = static_cast<int64_t>(t) * 1000 + f;
    return true;
}

}   // namespace socketley::storage::ftp
