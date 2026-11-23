// Fuzz target: a tiered partition's manifest as its bucket holds it (socketley/runtime/stream/stream_tier_manifest.cpp).
// A bucket is another system's, and `tier restore` makes topics from what its manifests say, so the reader must hold
// against any text and never let a manifest name a path.
//
// Properties checked, beyond "did it crash":
//   * a manifest that reads names no segment whose name holds '/' or "..", and none whose last offset is below its
//     base;
//   * a manifest that reads is written again to text that reads to the same topic, id, partition and segments.

#include "fuzz_common.h"
#include "runtime/stream/stream_tier.h"

#include <string>

namespace st = socketley::stream;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    st::tier_manifest m;
    if (!st::parse_manifest(text, m))
        return 0;
    for (const auto& s : m.segments)
    {
        FUZZ_CHECK(s.name.find('/') == std::string::npos && s.name.find("..") == std::string::npos,
                   "a manifest names a path");
        FUZZ_CHECK(s.last >= s.base, "a segment ends before it begins");
    }
    st::tier_manifest back;
    FUZZ_CHECK(st::parse_manifest(st::manifest_json(m), back), "a manifest written does not read");
    FUZZ_CHECK(back.topic == m.topic && back.topic_id == m.topic_id && back.partition == m.partition &&
                   back.segments.size() == m.segments.size(),
               "a manifest written reads to another");
    for (size_t i = 0; i < m.segments.size(); ++i)
    {
        const auto& a = m.segments[i];
        const auto& b = back.segments[i];
        FUZZ_CHECK(a.base == b.base && a.last == b.last && a.epoch == b.epoch && a.size == b.size && a.max_ts == b.max_ts &&
                       a.name == b.name,
                   "a segment written reads to another");
    }
    return 0;
}
