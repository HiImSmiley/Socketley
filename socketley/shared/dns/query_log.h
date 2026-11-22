#pragma once
// A resolver's query log: a line a question, kept as a segment log (shared/persist/segment_log.h, Kafka's RecordBatch
// v2 in numbered segments, as the stream runtime keeps a topic): a record a line, its timestamp the wall clock, its key
// the runtime, its value the line. Retention by time drops whole segments; a torn end is cut at open; writes go over
// the ring once a turn. One directory a shard (queries-<shard>), so no two processes write one log. kafka-dump-log.sh
// reads it, and read() below is what the log verb and a metrics runtime's LogQL read it with.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

class event_loop;
class io_handler;
struct io_uring_cqe;

namespace socketley::seglog
{
class ring_owner;
class log;
class batch_builder;
}

namespace socketley::dns
{

class query_log
{
public:
    query_log(event_loop& loop, io_handler* owner);
    ~query_log();

    // Lines kept in `dir` (made private to this user) for `keep_s` seconds after the day they were asked on; false
    // with why.
    bool open(const std::string& dir, std::string_view runtime, int64_t keep_s, std::string& why);
    bool is_open() const { return static_cast<bool>(m_log); }
    // How long lines are kept, changed under a running log (an `edit --logs-keep`); the next sweep uses it.
    void set_keep(int64_t keep_s);

    // One line, written at the next flush.
    void add(int64_t wall_ms, std::string_view text);
    // What was gathered appended as one batch and handed to the ring; once an hour the segments past the keep let go.
    void flush(int64_t wall_ms);

    // The segment log's completions go to its own owner; kept so a caller's dispatch need not change.
    bool on_cqe(struct io_uring_cqe*, uint8_t) { return false; }
    bool busy() const;

    struct counters
    {
        uint64_t lines{0}, bytes{0}, failed{0}, dropped{0}, torn_cut{0};
    };
    const counters& counted() const { return m_c; }

    static constexpr int64_t a_day_ms = 86'400'000;

    // The lines of the log in `dir` from `from_ms` on, oldest first, each with its time, its runtime and its text,
    // until `each` says stop; read with plain reads, by another process too. A batch whose CRC fails ends its file.
    static void read(const std::string& dir, int64_t from_ms,
                     const std::function<bool(int64_t ms, std::string_view runtime, std::string_view text)>& each);

private:
    event_loop& m_loop;
    std::unique_ptr<seglog::ring_owner> m_ring;
    std::unique_ptr<seglog::log> m_log;
    std::unique_ptr<seglog::batch_builder> m_batch;
    std::string m_runtime;
    int64_t m_keep_ms{7 * a_day_ms};
    int64_t m_retained_ms{0};
    counters m_c;
};

}   // namespace socketley::dns
