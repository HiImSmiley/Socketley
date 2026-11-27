#pragma once
// Prometheus remote-write 1.0: the Snappy block format a request body is compressed in, and the protobuf WriteRequest
// inside it, read into views of the opened body and written back from labels and samples.
//
// Snappy is shared/util/snappy's.  The protobuf is
// prometheus/prompb's types.proto and remote.proto: WriteRequest{1: TimeSeries, 3: MetricMetadata},
// TimeSeries{1: Label, 2: Sample, 3: Exemplar, 4: Histogram}, Label{1: name, 2: value}, Sample{1: double, 2: int64},
// MetricMetadata{1: type, 2: family, 4: help, 5: unit}; unknown fields are skipped as protobuf says they must be.
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/util/snappy.h"

namespace socketley::metrics::remote
{

// ── Snappy, as shared/util/snappy has it ──────────────────────────────────

constexpr size_t snappy_bound(size_t n) { return socketley::snappy::bound(n); }
inline bool snappy_length(const uint8_t* in, size_t n, size_t& length) { return socketley::snappy::length(in, n, length); }
inline size_t snappy_compress(const uint8_t* in, size_t n, uint8_t* out) { return socketley::snappy::compress(in, n, out); }
inline long snappy_decompress(const uint8_t* in, size_t n, uint8_t* out, size_t cap)
{
    return socketley::snappy::decompress(in, n, out, cap);
}
inline void snappy_compress(std::string_view in, std::string& out) { socketley::snappy::compress(in, out); }
inline bool snappy_decompress(std::string_view in, std::string& out, size_t limit)
{
    return socketley::snappy::decompress(in, out, limit);
}

// ── WriteRequest ────────────────────────────────────────────────────────────

// The headers a remote_write POST carries.
inline constexpr std::string_view content_type = "application/x-protobuf";
inline constexpr std::string_view content_encoding = "snappy";
inline constexpr std::string_view version_header = "X-Prometheus-Remote-Write-Version";
inline constexpr std::string_view version = "0.1.0";

struct label
{
    std::string_view name;
    std::string_view value;
};

struct sample
{
    double  value{0};
    int64_t timestamp_ms{0};
};

// MetricMetadata.MetricType, numbered as the proto numbers it.
enum class metadata_type : uint32_t { unknown, counter, gauge, histogram, gaugehistogram, summary, info, stateset };

struct series
{
    // In the order the request gave them, views into the body decoded; valid until the callback returns.
    std::span<const label>  labels;
    std::span<const sample> samples;
    // Native histograms and exemplars the series carried, which this reader counts and does not read.
    uint32_t histograms{0};
    uint32_t exemplars{0};
};

struct metadata
{
    // A type number the proto does not name is passed on as it came.
    uint32_t         type{0};
    std::string_view family;
    std::string_view help;
    std::string_view unit;
};

class write_sink
{
public:
    virtual ~write_sink() = default;
    virtual void on_series(const series& s) = 0;
    virtual void on_metadata(const metadata& /*m*/) {}
};

struct decode_result
{
    bool        ok{false};
    // Why it was refused, a constant string, null when it was not.
    const char* error{nullptr};
    uint64_t    series{0};
    uint64_t    samples{0};
    uint64_t    metadata{0};
    uint64_t    histograms{0};
};

// Reads WriteRequests, reusing its scratch from one to the next so a request allocates only past the largest before.
class write_decoder
{
public:
    // A request is checked whole before its first series is handed on, so one refused hands on nothing.
    decode_result decode(std::string_view proto, write_sink& sink);

    // A request body as a POST carries it, Snappy-compressed, opened to at most `limit` bytes.
    decode_result decode_snappy(std::string_view body, write_sink& sink, size_t limit = 32u << 20);

private:
    std::string         m_opened;
    std::vector<label>  m_labels;
    std::vector<sample> m_samples;
};

// What one written series may carry to be stored: at most `max_labels` labels, no name longer than `max_name` bytes,
// and at most `max_bytes` of names and values together. The metrics runtime gives a scraped line's bounds, so a
// request cannot make a series larger than a scrape could.
struct series_bounds
{
    size_t max_labels;
    size_t max_name;
    size_t max_bytes;
};
bool series_fits(const series& s, const series_bounds& b);
// The same of any labels with a name and a value, as an OTLP data point's are before they are a series.
template <class Labels>
bool labels_fit(const Labels& labels, const series_bounds& b)
{
    if (labels.size() > b.max_labels)
        return false;
    size_t bytes = 0;
    for (const auto& l : labels)
    {
        if (l.name.size() > b.max_name)
            return false;
        bytes += l.name.size() + l.value.size();
    }
    return bytes <= b.max_bytes;
}

// Builds a WriteRequest a series at a time; the caller gives each series' labels sorted by name, as Prometheus wants.
class write_encoder
{
public:
    void add(std::span<const label> labels, std::span<const sample> samples);
    void add_metadata(const metadata& m);

    // The protobuf so far, and the body a POST sends.
    std::string_view proto() const { return m_out; }
    void compressed(std::string& out) const { snappy_compress(m_out, out); }

    void clear() { m_out.clear(); }

private:
    std::string m_out;
};

}   // namespace socketley::metrics::remote
