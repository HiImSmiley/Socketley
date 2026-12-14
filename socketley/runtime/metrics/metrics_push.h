#pragma once
// Loki's push (`POST /loki/api/v1/push`), so promtail, Alloy, Vector, Fluent Bit or another metrics runtime can send
// their lines here as to a Loki: a Snappy-compressed PushRequest (`application/x-protobuf`, what they send by default) or
// its JSON (`{"streams":[{"stream":{...},"values":[["<ns>","line"],...]}]}`). A stream's labels become a stream of the
// log store, as a collector's do.
//
// And systemd's journal as systemd-journal-upload sends it to a systemd-journal-remote (`POST /upload`, the Journal
// Export Format), read as the body comes, so a backlog of any size is taken without holding it.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "metrics_journal.h"

namespace socketley::metrics
{

// What a pushed stream may carry: as many labels as a scraped series, names as long, and labels the store keeps whole.
inline constexpr size_t push_max_labels = 64, push_max_name = 256, push_max_labels_bytes = 4096;

struct push_counts
{
    uint64_t streams{0}, lines{0};
    // Streams whose labels are past the bounds, whose lines are refused with them.
    uint64_t streams_refused{0}, lines_refused{0};
};

// A push body read: each line handed to `each` with its stream's labels as the store keeps them (log_stream_labels)
// and its time in milliseconds, once the whole body is read. False with `why`, and nothing handed on, when the body is
// no push; a stream past the bounds is counted and passed over.
bool decode_loki_push(std::string_view body, bool json, push_counts& n, std::string& why,
                      const std::function<void(std::string_view labels, int64_t ms, std::string_view line)>& each);

// `{name="value", ...}` as Loki's protobuf carries a stream's labels, into (name, value) pairs; false when it is not.
bool parse_label_string(std::string_view s, std::vector<std::pair<std::string, std::string>>& out);

// systemd's Journal Export Format (systemd.io/JOURNAL_EXPORT_FORMATS), as `journalctl -o export` writes it and
// systemd-journal-upload sends it: entries apart by an empty line, a field a line as `NAME=value`, or for a value with a
// line end or other bytes in it `NAME`, a line end, the value's length (64 bits, little endian), the value and a line
// end. Fed the body as it comes, in pieces of any size; each whole entry is handed on with the fields a journal source
// keeps, its time from __REALTIME_TIMESTAMP. A value is kept as far as a line or a label holds it, the rest passed over
// unread, so neither a long value nor a long body is held.
class journal_export_reader
{
public:
    using each_entry = std::function<void(const journal::entry&)>;

    // The body's next bytes; false with `why` at bytes that are no export format, after which nothing more is read.
    bool feed(std::string_view in, const each_entry& got);
    // The body's end: an entry it ended without its empty line is handed on; false when it ended inside a field.
    bool finish(const each_entry& got);

    std::string why;
    // Entries handed on, and values longer than was kept of them.
    uint64_t entries{0}, cut{0};

    // A field name's most, as systemd takes them, and what is kept of a label's value.
    static constexpr size_t max_name = 64, max_label = 256;

private:
    enum class step : uint8_t { name, text, size, binary, binary_end, bad };
    bool fail(const char* what);
    // The field whose name is m_name begins: where its value is kept, if it is.
    void begin_value();
    void keep(std::string_view bytes);
    void end_entry(const each_entry& got);

    step m_step{step::name};
    std::string m_name;
    // The value being read: kept into m_val[m_f] (or m_time), up to m_cap bytes; m_left bytes of a binary one to go.
    std::string* m_into{nullptr};
    size_t m_cap{0};
    bool m_cut{false};
    uint64_t m_left{0};
    uint8_t m_size[8]{};
    size_t m_size_have{0};
    std::string m_val[journal::f_count];
    std::string m_time;
    bool m_fields{false};
};

}   // namespace socketley::metrics
