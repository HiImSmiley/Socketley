#pragma once
// OpenTelemetry's metrics on the wire (OTLP, ExportMetricsServiceRequest), read without generated code: each data
// point a sample of a Prometheus series, as Prometheus' own OTLP receiver names them — the metric's name with its
// dots made underscores, `_total` after a monotonic sum, a histogram as `_bucket{le}`, `_sum` and `_count`, a summary as
// `{quantile}`, `_sum` and `_count` — its labels the resource's attributes and the point's. Kafka clients' metrics
// (KIP-714), which a stream receives, come this way.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace socketley::metrics
{

using otlp_labels = std::vector<std::pair<std::string, std::string>>;
using otlp_sink = std::function<void(const std::string& name, const otlp_labels& labels, int64_t ts_ms, double value)>;

// False with `why` when the bytes are no ExportMetricsServiceRequest; `extra` labels on every series.
bool decode_otlp_metrics(std::string_view body, const otlp_labels& extra, const otlp_sink& sink, std::string& why);

// The marker a runtime's OTLP for this one begins with: "\x1fmetrics-otlp\x1f", u32 label count, each name and value
// (u32 length, bytes), then the OTLP bytes.
inline constexpr std::string_view otlp_marker = "\x1fmetrics-otlp\x1f";

}   // namespace socketley::metrics
