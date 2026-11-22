#include "query_log.h"

#include "../persist/read_file.h"
#include "../persist/segment_log.h"
#include "../persist/segment_log_batch.h"
#include "../util/logging.h"

#include <sys/stat.h>

#include <algorithm>
#include <filesystem>
#include <vector>

namespace socketley::dns
{

namespace
{

constexpr size_t max_text = 4096;
// Past this a batch goes at once rather than at the turn's end.
constexpr size_t batch_cap = 1u << 20;

// A ring that still owes completions when its log is let go, kept for the process's life where they can find it:
// freeing it under an answer the ring has yet to give would hand that answer freed memory.
std::vector<std::unique_ptr<seglog::ring_owner>>& kept_rings()
{
    static auto* const v = new std::vector<std::unique_ptr<seglog::ring_owner>>();
    return *v;
}

seglog::options options_for(int64_t keep_ms)
{
    seglog::options o;
    o.segment_bytes = 64ull << 20;
    // A segment a day at most, so retention by time lets go of whole days.
    o.segment_ms = query_log::a_day_ms;
    o.sync = seglog::sync_policy::interval;
    o.flush_ms = 1000;
    // Kept for keep_ms after the day it was asked on: a segment goes once its newest line is that much older.
    o.retention_ms = keep_ms + query_log::a_day_ms;
    o.room_bytes = 0;
    return o;
}

}   // namespace

query_log::query_log(event_loop& loop, io_handler*) : m_loop(loop) {}

query_log::~query_log()
{
    if (!m_ring)
        return;
    if (m_log)
        m_ring->retire(std::move(m_log));
    m_ring->reap();
    if (!m_ring->drained())
        kept_rings().push_back(std::move(m_ring));
}

bool query_log::open(const std::string& dir, std::string_view runtime, int64_t keep_s, std::string& why)
{
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    // What a household asks is personal data: the directory is this user's alone.
    ::chmod(dir.c_str(), 0700);
    m_runtime = std::string(runtime);
    m_keep_ms = keep_s * 1000;
    m_ring = std::make_unique<seglog::ring_owner>(m_loop);
    seglog::log::recovered rec;
    m_log = seglog::log::open(*m_ring, dir, options_for(m_keep_ms), rec, why);
    if (!m_log)
    {
        why = "the query log " + dir + " cannot be used: " + why;
        return false;
    }
    m_c.torn_cut += rec.torn_bytes ? 1 : 0;
    return true;
}

void query_log::set_keep(int64_t keep_s)
{
    m_keep_ms = keep_s * 1000;
    if (m_log)
        m_log->set_options(options_for(m_keep_ms));
}

bool query_log::busy() const
{
    return m_log && m_log->needs_turn();
}

void query_log::add(int64_t wall_ms, std::string_view text)
{
    if (!m_log)
        return;
    if (m_log->offline())
    {
        ++m_c.dropped;
        return;
    }
    text = text.substr(0, max_text);
    if (!m_batch)
        m_batch = std::make_unique<seglog::batch_builder>(wall_ms);
    m_batch->add(wall_ms, m_runtime, false, text, false);
    ++m_c.lines;
    if (m_batch->bytes() >= batch_cap)
        flush(wall_ms);
}

void query_log::flush(int64_t wall_ms)
{
    if (!m_log)
        return;
    if (m_batch && m_batch->count() > 0)
    {
        std::string b = m_batch->finish();
        const size_t n = b.size();
        seglog::log::appended out;
        if (m_log->append_copy(std::move(b), wall_ms, out))
        {
            m_c.bytes += n;
            m_ring->want_turn(m_log.get());
        }
        else
            ++m_c.failed;
        m_batch.reset();
    }
    m_ring->end_of_turn(wall_ms);
    m_ring->reap();
    // Once an hour, the segments past the keep let go.
    if (wall_ms - m_retained_ms >= 3600 * 1000)
    {
        m_retained_ms = wall_ms;
        m_log->retain(wall_ms);
    }
}

void query_log::read(const std::string& dir, int64_t from_ms,
                     const std::function<bool(int64_t ms, std::string_view runtime, std::string_view text)>& each)
{
    // The segments by their first offset, which is their order in time.
    std::vector<std::filesystem::path> segs;
    std::error_code ec;
    for (const auto& f : std::filesystem::directory_iterator(dir, ec))
        if (f.path().extension() == ".log")
            segs.push_back(f.path());
    std::sort(segs.begin(), segs.end());
    std::string data;
    for (const auto& path : segs)
    {
        if (!socketley::read_file(path.string(), data, socketley::read_options{true, size_t(4) << 30, true}))
            continue;
        for (size_t at = 0; at + seglog::batch_prefix <= data.size();)
        {
            seglog::batch_view b;
            const char* why = nullptr;
            if (!seglog::batch_view::parse(data.data() + at, data.size() - at, b, why) || !b.crc_ok(data.data() + at))
                break;   // a torn or damaged end
            if (b.max_ts >= from_ms && !b.control())
            {
                bool more = true;
                seglog::for_each_record(data.data() + at, b, [&](const seglog::record_view& r) {
                    if (more && r.timestamp >= from_ms)
                        more = each(r.timestamp, r.key, r.value);
                });
                if (!more)
                    return;
            }
            at += b.size();
        }
    }
}

}   // namespace socketley::dns
