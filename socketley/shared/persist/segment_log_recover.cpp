#include "segment_log_recover.h"

#include <algorithm>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

namespace socketley::seglog
{

std::string checkpoint_text(const std::vector<std::vector<int64_t>>& entries)
{
    std::string out = "0\n" + std::to_string(entries.size()) + "\n";
    for (const auto& e : entries)
    {
        for (size_t i = 0; i < e.size(); ++i)
        {
            if (i)
                out += ' ';
            out += std::to_string(e[i]);
        }
        out += '\n';
    }
    return out;
}

bool parse_checkpoint(const std::string& text, size_t fields, std::vector<std::vector<int64_t>>& out)
{
    out.clear();
    std::vector<std::string> lines;
    for (size_t at = 0; at < text.size();)
    {
        size_t nl = text.find('\n', at);
        if (nl == std::string::npos)
            nl = text.size();
        lines.emplace_back(text.substr(at, nl - at));
        at = nl + 1;
    }
    if (lines.size() < 2 || lines[0] != "0")
        return false;
    char* end = nullptr;
    const long long n = std::strtoll(lines[1].c_str(), &end, 10);
    if (*end || n < 0 || static_cast<size_t>(n) + 2 > lines.size())
        return false;
    for (long long i = 0; i < n; ++i)
    {
        std::vector<int64_t> e;
        const char* p = lines[static_cast<size_t>(i) + 2].c_str();
        while (*p)
        {
            char* q = nullptr;
            const long long v = std::strtoll(p, &q, 10);
            if (q == p)
                return false;
            e.push_back(v);
            p = q;
            while (*p == ' ')
                ++p;
        }
        if (e.size() != fields)
            return false;
        out.push_back(std::move(e));
    }
    return true;
}

bool write_file_atomic(const std::string& path, const std::string& text, bool sync)
{
    const std::string tmp = path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    size_t done = 0;
    while (done < text.size())
    {
        const ssize_t n = ::write(fd, text.data() + done, text.size() - done);
        if (n <= 0)
            break;
        done += static_cast<size_t>(n);
    }
    const bool ok = done == text.size() && (!sync || ::fdatasync(fd) == 0);
    ::close(fd);
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0)
    {
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

bool leader_epoch_cache::assign(int32_t epoch, int64_t offset)
{
    if (epoch < 0 || (!m_entries.empty() && epoch <= m_entries.back().first))
        return false;
    if (!m_entries.empty() && offset < m_entries.back().second)
        return false;
    m_entries.emplace_back(epoch, offset);
    return true;
}

std::pair<int32_t, int64_t> leader_epoch_cache::end_offset_for(int32_t epoch, int64_t log_end) const
{
    // The newest entry at most `epoch`; its end is the next entry's start, or the log's end for the newest.
    auto it = std::upper_bound(m_entries.begin(), m_entries.end(), epoch,
                               [](int32_t e, const std::pair<int32_t, int64_t>& x) { return e < x.first; });
    if (it == m_entries.begin())
        return {-1, -1};
    const int32_t found = std::prev(it)->first;
    return {found, it == m_entries.end() ? log_end : it->second};
}

void leader_epoch_cache::truncate_from_end(int64_t offset)
{
    while (!m_entries.empty() && m_entries.back().second >= offset)
        m_entries.pop_back();
}

void leader_epoch_cache::truncate_from_start(int64_t offset)
{
    size_t keep_from = 0;
    while (keep_from + 1 < m_entries.size() && m_entries[keep_from + 1].second <= offset)
        ++keep_from;
    m_entries.erase(m_entries.begin(), m_entries.begin() + static_cast<std::ptrdiff_t>(keep_from));
    if (!m_entries.empty() && m_entries.front().second < offset)
        m_entries.front().second = offset;
}

std::string leader_epoch_cache::text() const
{
    std::vector<std::vector<int64_t>> e;
    for (const auto& [epoch, start] : m_entries)
        e.push_back({epoch, start});
    return checkpoint_text(e);
}

bool leader_epoch_cache::load(const std::string& text)
{
    std::vector<std::vector<int64_t>> e;
    if (!parse_checkpoint(text, 2, e))
        return false;
    m_entries.clear();
    for (const auto& x : e)
        if (!assign(static_cast<int32_t>(x[0]), x[1]))
            return false;
    return true;
}

namespace
{
bool snapshot_offset(const char* name, int64_t& offset)
{
    const size_t n = std::strlen(name);
    if (n != 20 + 9 || std::strcmp(name + 20, ".snapshot") != 0)
        return false;
    offset = 0;
    for (size_t i = 0; i < 20; ++i)
    {
        if (name[i] < '0' || name[i] > '9')
            return false;
        offset = offset * 10 + (name[i] - '0');
    }
    return true;
}

std::vector<int64_t> snapshot_offsets(const std::string& dir)
{
    std::vector<int64_t> out;
    if (DIR* d = ::opendir(dir.c_str()))
    {
        while (const dirent* e = ::readdir(d))
            if (int64_t o = 0; snapshot_offset(e->d_name, o))
                out.push_back(o);
        ::closedir(d);
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::string snapshot_path(const std::string& dir, int64_t offset)
{
    char name[40];
    std::snprintf(name, sizeof name, "%020" PRId64 ".snapshot", offset);
    return dir + "/" + name;
}
}   // namespace

bool latest_snapshot(const std::string& dir, int64_t at_most, int64_t& offset, std::string& blob)
{
    const auto offs = snapshot_offsets(dir);
    for (auto it = offs.rbegin(); it != offs.rend(); ++it)
    {
        if (*it > at_most)
            continue;
        const int fd = ::open(snapshot_path(dir, *it).c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            continue;
        blob.clear();
        char buf[65536];
        ssize_t n = 0;
        while ((n = ::read(fd, buf, sizeof buf)) > 0)
            blob.append(buf, static_cast<size_t>(n));
        ::close(fd);
        if (n < 0)
            continue;
        offset = *it;
        return true;
    }
    return false;
}

bool write_snapshot(const std::string& dir, int64_t offset, const std::string& blob)
{
    return write_file_atomic(snapshot_path(dir, offset), blob, false);
}

void prune_snapshots(const std::string& dir, int64_t above, size_t keep)
{
    auto offs = snapshot_offsets(dir);
    for (const int64_t o : offs)
        if (o > above)
            ::unlink(snapshot_path(dir, o).c_str());
    std::erase_if(offs, [&](int64_t o) { return o > above; });
    while (offs.size() > keep)
    {
        ::unlink(snapshot_path(dir, offs.front()).c_str());
        offs.erase(offs.begin());
    }
}

}   // namespace socketley::seglog
