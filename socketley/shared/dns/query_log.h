#pragma once
// A resolver's query log: a line a question, kept in files of a day in the record format of a metrics runtime's logs
// (metrics_logs.h: u32 length | u32 crc32c | i64 ms | u8 level | u16 runtime length | runtime | text), so the same
// reader takes both. One directory a shard, so no two processes write one file.
//
// Lines are gathered and written once a turn through the ring (file_io::pwrite), never with a write on the loop.
// A file a crash left with a torn tail is cut back to its last whole record before anything is appended, so the
// lines after a crash are readable too; the metrics runtime's own logs do not do that yet.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "../loop/file_io.h"

namespace socketley::dns
{

class query_log
{
public:
    query_log(event_loop& loop, io_handler* owner);
    ~query_log();

    // Lines kept in `dir` (made private to this user), each day's file for `keep_s` seconds after the day; false
    // with why.
    bool open(const std::string& dir, std::string_view runtime, int64_t keep_s, std::string& why);
    bool is_open() const { return m_dir.size() > 0; }
    // How long a day's file is kept, changed under a running log (an `edit --logs-keep`); the next daily sweep uses it.
    void set_keep(int64_t keep_s) { m_keep_ms = keep_s * 1000; }

    // One line, written at the next flush.
    void add(int64_t wall_ms, std::string_view text);
    // What was gathered handed to the ring, unless a write is still out; once a day the old files removed.
    void flush(int64_t wall_ms);

    // A completion of one of its file operations; false when it was none.
    bool on_cqe(struct io_uring_cqe* cqe, uint8_t type);
    bool busy() const { return m_writing; }

    struct counters
    {
        uint64_t lines{0}, bytes{0}, failed{0}, dropped{0}, torn_cut{0};
    };
    const counters& counted() const { return m_c; }

    static constexpr int64_t a_day_ms = 86'400'000;

private:
    bool open_day(int64_t day, std::string& why);
    void retain(int64_t wall_ms);

    std::unique_ptr<file_io> m_io;
    std::string m_dir;
    std::string m_runtime;
    int64_t m_keep_ms{7 * a_day_ms};
    int m_fd{-1};
    int64_t m_day{-1};
    uint64_t m_off{0};
    std::string m_pending;
    std::string m_out;
    bool m_writing{false};
    int64_t m_retained_day{-1};
    counters m_c;
};

}   // namespace socketley::dns
