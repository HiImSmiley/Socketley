#include "list_fetch.h"

#include <sys/stat.h>

#include <ctime>
#include <filesystem>

#include "../crypto/jws.h"
#include "../http/https_client.h"
#include "../persist/file_stamp.h"
#include "../persist/read_file.h"
#include "../persist/replaced_file.h"
#include "../util/hex.h"
#include "shield_link.h"

namespace socketley::net::lists
{

namespace
{

std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

// The HTTP date of a file's modification, for If-Modified-Since.
std::string http_date(int64_t sec)
{
    const time_t t = static_cast<time_t>(sec);
    tm g{};
    gmtime_r(&t, &g);
    char buf[64];
    const size_t n = std::strftime(buf, sizeof buf, "%a, %d %b %Y %H:%M:%S GMT", &g);
    return std::string(buf, n);
}

}   // namespace

std::vector<std::string> split(std::string_view flag)
{
    std::vector<std::string> out;
    while (!flag.empty())
    {
        const size_t comma = flag.find(',');
        const std::string_view item = trim(flag.substr(0, comma));
        flag = comma == std::string_view::npos ? std::string_view{} : flag.substr(comma + 1);
        if (!item.empty())
            out.emplace_back(item);
    }
    return out;
}

bool fetched(std::string_view source)
{
    return source.starts_with("https://");
}

std::string copy_path(const std::string& dir, std::string_view url)
{
    const std::string d = jws::sha256(url);
    return dir + "/lists/" + hex_encode(d.data(), 8) + ".list";
}

int64_t next_fetch_ms(const std::string& copy, int64_t period_ms)
{
    const file_stamp asked = file_stamp::of(copy + ".etag");
    return asked.exists() ? asked.mtime_ns / 1000000 + period_ms : 1;
}

bool fetch(const std::string& url, const std::string& copy, const std::string& ca, std::string& status, bool since)
{
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(copy).parent_path(), ec);
    https_client::client c;
    std::string err, etag;
    if (!c.init(err, ca))
    {
        status = "error: " + err;
        return false;
    }
    std::vector<std::pair<std::string, std::string>> headers;
    const bool have = std::filesystem::exists(copy, ec);
    if (socketley::read_file(copy + ".etag", etag, socketley::read_options{true, 1024, true}) && !etag.empty() && have)
        headers.emplace_back("If-None-Match", etag);
    if (since && have)
        if (const file_stamp st = file_stamp::of(copy); st.exists())
            headers.emplace_back("If-Modified-Since", http_date(st.mtime_ns / 1000000000));
    https_client::reply r;
    if (!c.request("GET", url, {}, {}, r, err, 120, size_t(256) << 20, headers))
    {
        status = "error: " + err;
        return false;
    }
    if (r.status == 304)
        status = "not modified";
    else if (r.status == 200)
    {
        if (!socketley::replace_file(copy, r.body, socketley::durability::data, &err))
        {
            status = "error: " + err;
            return false;
        }
        status = "fetched, " + std::to_string(r.body.size()) + " bytes";
        etag = r.header("etag");
    }
    else
    {
        status = "error: HTTP " + std::to_string(r.status);
        return false;
    }
    // Written each time it is asked, so its time says when the list was last asked for.
    if (!socketley::replace_file(copy + ".etag", etag, socketley::durability::none)) {}
    return true;
}

void parse_prefixes(std::string_view text, std::vector<ip_block>& out, size_t& skipped)
{
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        line = trim(line);
        if (line.empty() || line.front() == '#' || line.front() == ';')
            continue;
        if (line.front() == '{')
        {
            // Spamhaus' JSON lines: the value of "cidr"; the metadata line at the end has none and is no address.
            const size_t key = line.find("\"cidr\"");
            if (key == std::string_view::npos)
                continue;
            const size_t open = line.find('"', line.find(':', key + 6));
            const size_t close = open == std::string_view::npos ? open : line.find('"', open + 1);
            ip_block b;
            if (close != std::string_view::npos && ip_block::parse(line.substr(open + 1, close - open - 1), b))
                out.push_back(shield::normal_prefix(b, false));
            else
                ++skipped;
            continue;
        }
        // The first word, before a comment or a blank: "192.0.2.0/24 ; SBL123".
        const size_t end = line.find_first_of(" \t;#");
        ip_block b;
        if (ip_block::parse(line.substr(0, end), b))
            out.push_back(shield::normal_prefix(b, false));
        else
            ++skipped;
    }
}

}   // namespace socketley::net::lists
