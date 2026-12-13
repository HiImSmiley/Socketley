#pragma once
// Loki's push (`POST /loki/api/v1/push`), so promtail, Alloy, Vector, Fluent Bit or another metrics runtime can send
// their lines here as to a Loki: a Snappy-compressed PushRequest (`application/x-protobuf`, what they send by default) or
// its JSON (`{"streams":[{"stream":{...},"values":[["<ns>","line"],...]}]}`). A stream's labels become a stream of the
// log store, as a collector's do.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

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

}   // namespace socketley::metrics
