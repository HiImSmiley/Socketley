#include "query_log.h"

#include "../persist/private_dir.h"
#include "../persist/read_file.h"
#include "../util/crc.h"
#include "../util/logging.h"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>

namespace socketley::dns
{

namespace
{

constexpr size_t record_head = 8;
constexpr size_t max_text = 64u << 10;
// Past this much gathered and not yet written, lines are dropped and counted rather than held without end.
constexpr size_t max_pending = 8u << 20;

int64_t day_of(int64_t t)
{
    return (t >= 0 ? t / query_log::a_day_ms : (t - query_log::a_day_ms + 1) / query_log::a_day_ms) *
           query_log::a_day_ms;
}

}   // namespace

query_log::query_log(event_loop& loop, io_handler* owner) : m_io(std::make_unique<file_io>(loop, owner)) {}

query_log::~query_log()
{
    if (m_fd >= 0)
        ::close(m_fd);
}

bool query_log::open(const std::string& dir, std::string_view runtime, int64_t keep_s, std::string& why)
{
    if (!private_dir(dir, true))
    {
        why = dir + " is not a directory of this user's alone";
        return false;
    }
    m_dir = dir;
    m_runtime = std::string(runtime.substr(0, 255));
    m_keep_ms = keep_s * 1000;
    return true;
}

bool query_log::open_day(int64_t day, std::string& why)
{
    if (m_fd >= 0)
        ::close(m_fd);
    m_fd = -1;
    const std::string path = m_dir + "/" + std::to_string(day) + ".log";
    // What a crash cut short is cut back to the last whole record, so the next one starts where a reader can find it.
    std::string data;
    uint64_t good = 0;
    if (read_file(path, data, read_options{true, size_t(1) << 32, true}))
    {
        while (good + record_head <= data.size())
        {
            uint32_t len = 0, crc = 0;
            std::memcpy(&len, data.data() + good, 4);
            std::memcpy(&crc, data.data() + good + 4, 4);
            if (len < 11 || len > max_text + 512 || good + record_head + len > data.size() ||
                crc::crc32c(static_cast<const void*>(data.data() + good + record_head), size_t(len)) != crc)
                break;
            good += record_head + len;
        }
    }
    m_fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (m_fd < 0)
    {
        why = path + ": " + std::strerror(errno);
        return false;
    }
    if (good < data.size())
    {
        ++m_c.torn_cut;
        if (::ftruncate(m_fd, static_cast<off_t>(good)) != 0) {}
    }
    m_day = day;
    m_off = good;
    return true;
}

void query_log::add(int64_t wall_ms, std::string_view text)
{
    if (m_dir.empty())
        return;
    if (m_pending.size() > max_pending)
    {
        ++m_c.dropped;
        return;
    }
    text = text.substr(0, max_text);
    // In this machine's byte order, as the metrics reader takes it back; the files never leave it.
    const uint16_t rl = static_cast<uint16_t>(m_runtime.size());
    const uint32_t len = static_cast<uint32_t>(11 + m_runtime.size() + text.size());
    const size_t at = m_pending.size();
    m_pending.resize(at + record_head + 11);
    char* p = m_pending.data() + at;
    std::memcpy(p, &len, 4);
    std::memcpy(p + record_head, &wall_ms, 8);
    p[record_head + 8] = 1;   // info
    std::memcpy(p + record_head + 9, &rl, 2);
    m_pending += m_runtime;
    m_pending += text;
    const uint32_t crc = crc::crc32c(static_cast<const void*>(m_pending.data() + at + record_head), size_t(len));
    std::memcpy(m_pending.data() + at + 4, &crc, 4);
    ++m_c.lines;
}

void query_log::flush(int64_t wall_ms)
{
    if (m_dir.empty() || m_writing || m_pending.empty())
        return;
    // A record goes in the file of the day it was gathered on; a new day opens a new file, once.
    const int64_t day = day_of(wall_ms);
    if (day != m_day)
    {
        std::string why;
        if (!open_day(day, why))
        {
            LOG_WARN(("dns query log: " + why + "; lines are dropped").c_str());
            m_c.dropped += 1;
            m_pending.clear();
            m_day = day;
            return;
        }
        retain(wall_ms);
    }
    if (m_fd < 0)
    {
        m_pending.clear();
        return;
    }
    m_out.swap(m_pending);
    m_pending.clear();
    m_writing = true;
    const uint64_t at = m_off;
    m_off += m_out.size();
    if (!m_io->pwrite(m_fd, m_out.data(), static_cast<uint32_t>(m_out.size()), at, [this](int64_t res) {
            m_writing = false;
            if (res < 0)
                ++m_c.failed;
            else
                m_c.bytes += static_cast<uint64_t>(res);
            m_out.clear();
        }))
    {
        m_writing = false;
        m_off = at;
        ++m_c.failed;
        m_out.clear();
    }
}

void query_log::retain(int64_t wall_ms)
{
    const int64_t today = day_of(wall_ms);
    if (today == m_retained_day)
        return;
    m_retained_day = today;
    // Whole days, as their files, once they lie wholly past the retention.
    if (DIR* d = ::opendir(m_dir.c_str()))
    {
        while (const dirent* e = ::readdir(d))
        {
            const std::string_view n = e->d_name;
            if (!n.ends_with(".log"))
                continue;
            int64_t day = 0;
            const auto r = std::from_chars(n.data(), n.data() + n.size() - 4, day);
            if (r.ec == std::errc() && r.ptr == n.data() + n.size() - 4 && day + a_day_ms + m_keep_ms < wall_ms &&
                day != today)
                if (::unlinkat(::dirfd(d), std::string(n).c_str(), 0) != 0) {}
        }
        ::closedir(d);
    }
}

bool query_log::on_cqe(struct io_uring_cqe* cqe, uint8_t type)
{
    if (!file_io::owns_type(type))
        return false;
    m_io->on_cqe(cqe);
    return true;
}

}   // namespace socketley::dns
