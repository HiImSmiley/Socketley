// Fuzz target: OpenTelemetry's metrics on the wire as a metrics runtime reads them (socketley/runtime/metrics/
// metrics_otlp.cpp) -- ExportMetricsServiceRequest, which Kafka clients push through a stream (KIP-714) and so is a
// client's to make.
//
// Properties checked, beyond "did it crash":
//   * every series named is a Prometheus name ([a-zA-Z_:][a-zA-Z0-9_:]*) with labels whose names are too, the extra
//     labels given among them;
//   * no more samples come out than the bytes could hold (a point is at least a few bytes), so a small body never
//     makes the store take millions of series.

#include "fuzz_common.h"
#include "runtime/metrics/metrics_otlp.h"

#include <string>

namespace mt = socketley::metrics;

namespace
{
bool prom_name(std::string_view n)
{
    if (n.empty())
        return false;
    for (size_t i = 0; i < n.size(); ++i)
    {
        const char c = n[i];
        const bool letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':';
        if (!letter && !(i > 0 && c >= '0' && c <= '9'))
            return false;
    }
    return true;
}
}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    const std::string_view body(reinterpret_cast<const char*>(data), size);
    const mt::otlp_labels extra = {{"client_id", "fuzz"}};
    size_t samples = 0;
    std::string why;
    mt::decode_otlp_metrics(body, extra, [&](const std::string& name, const mt::otlp_labels& labels, int64_t, double) {
        ++samples;
        FUZZ_CHECK(prom_name(name), "a series named as Prometheus names none");
        bool has_extra = false;
        for (const auto& [k, v] : labels)
        {
            FUZZ_CHECK(prom_name(k), "a label named as Prometheus names none");
            has_extra |= k == "client_id" && v == "fuzz";
        }
        FUZZ_CHECK(has_extra, "a series without the extra labels");
    }, why);
    // A histogram's point gives at most a bucket a bound and three more; each bound is eight bytes on the wire.
    FUZZ_CHECK(samples <= 4 + size * 2, "more samples than the bytes could hold");
    return 0;
}
