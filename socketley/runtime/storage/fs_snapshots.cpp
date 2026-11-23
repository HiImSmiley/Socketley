#include "fs_snapshots.h"

#include <charconv>

namespace socketley::storage
{

bool valid_snapshot_name(std::string_view name)
{
    if (name.empty() || name.size() > 64)
        return false;
    for (const char c : name)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
              c == '-'))
            return false;
    return true;
}

bool parse_snapshots(std::string_view text, std::vector<share_snapshot>& out, std::string& why)
{
    out.clear();
    size_t line_no = 0;
    while (!text.empty())
    {
        ++line_no;
        const size_t nl = text.find('\n');
        const std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        if (line.empty())
            continue;
        std::vector<std::string_view> f;
        for (size_t at = 0; at <= line.size();)
        {
            const size_t tab = std::min(line.find('\t', at), line.size());
            f.push_back(line.substr(at, tab - at));
            at = tab + 1;
        }
        share_snapshot s;
        if (f.size() != 5 || f[0].empty() || !valid_snapshot_name(f[1]) || f[3].empty() ||
            std::from_chars(f[2].data(), f[2].data() + f[2].size(), s.at_ms).ec != std::errc{} || s.at_ms <= 0)
        {
            why = "line " + std::to_string(line_no) + " is no snapshot (share, name, ms, bucket, prefix)";
            return false;
        }
        s.share = std::string(f[0]);
        s.name = std::string(f[1]);
        s.bucket = std::string(f[3]);
        s.prefix = std::string(f[4]);
        out.push_back(std::move(s));
    }
    return true;
}

std::string format_snapshots(const std::vector<share_snapshot>& all)
{
    std::string o;
    for (const share_snapshot& s : all)
        o += s.share + "\t" + s.name + "\t" + std::to_string(s.at_ms) + "\t" + s.bucket + "\t" + s.prefix + "\n";
    return o;
}

bool snapshot_keeps(const std::vector<share_snapshot>& all, std::string_view bucket, std::string_view key,
                    int64_t from_ms, int64_t until_ms)
{
    for (const share_snapshot& s : all)
        if (s.bucket == bucket && key.starts_with(s.prefix) && s.at_ms >= from_ms && s.at_ms < until_ms)
            return true;
    return false;
}

}   // namespace socketley::storage
