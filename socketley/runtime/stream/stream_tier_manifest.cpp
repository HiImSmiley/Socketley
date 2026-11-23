// A tiered partition's manifest in its bucket (P3, KIP-405): the segments it names and their offsets, written and read
// as JSON, apart from the rest of the tier so the reader of what a bucket holds can be fuzzed alone.
#include "stream_tier.h"

#include <charconv>

#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"

namespace socketley::stream
{

namespace
{
int64_t num(const socketley::json::jvalue& v)
{
    int64_t n = 0;
    std::from_chars(v.s.data(), v.s.data() + v.s.size(), n);
    return n;
}

// A count that is never negative: anything else, a negative number among it, reads as 0.
uint64_t count(const socketley::json::jvalue& v)
{
    uint64_t n = 0;
    std::from_chars(v.s.data(), v.s.data() + v.s.size(), n);
    return n;
}

const socketley::json::jvalue* field_of(const socketley::json::jvalue& o, std::string_view name)
{
    for (const auto& [k, v] : o.members)
        if (k == name)
            return &v;
    return nullptr;
}
}   // namespace

std::string manifest_json(const tier_manifest& m)
{
    std::string o = "{\"version\":1,\"topic\":";
    socketley::json::quote_into(o, m.topic);
    o += ",\"topic_id\":";
    socketley::json::quote_into(o, m.topic_id);
    o += ",\"partition\":" + std::to_string(m.partition) + ",\"segments\":[";
    for (size_t i = 0; i < m.segments.size(); ++i)
    {
        const auto& s = m.segments[i];
        o += i ? "," : "";
        o += "{\"base\":" + std::to_string(s.base) + ",\"last\":" + std::to_string(s.last) + ",\"epoch\":" +
             std::to_string(s.epoch) + ",\"size\":" + std::to_string(s.size) + ",\"max_ts\":" + std::to_string(s.max_ts) +
             ",\"name\":";
        socketley::json::quote_into(o, s.name);
        o += "}";
    }
    o += "]}";
    return o;
}

bool parse_manifest(std::string_view text, tier_manifest& m)
{
    socketley::json::jvalue doc;
    socketley::json::json_reader rd(text);
    if (!rd.document(doc))
        return false;
    const auto* topic = field_of(doc, "topic");
    const auto* id = field_of(doc, "topic_id");
    const auto* part = field_of(doc, "partition");
    const auto* segs = field_of(doc, "segments");
    if (!topic || !id || !part || !segs || segs->k != socketley::json::jvalue::kind::array)
        return false;
    m = tier_manifest{};
    m.topic = topic->s;
    m.topic_id = id->s;
    m.partition = static_cast<int32_t>(num(*part));
    if (m.partition < 0)
        return false;
    for (const auto& s : segs->items)
    {
        remote_segment r;
        const auto* base = field_of(s, "base");
        const auto* last = field_of(s, "last");
        const auto* name = field_of(s, "name");
        if (!base || !last || !name)
            return false;
        r.base = num(*base);
        r.last = num(*last);
        if (const auto* e = field_of(s, "epoch"))
            r.epoch = static_cast<int32_t>(num(*e));
        if (const auto* z = field_of(s, "size"))
            r.size = count(*z);
        if (const auto* t = field_of(s, "max_ts"))
            r.max_ts = num(*t);
        r.name = name->s;
        // A name of its own making only: no path may be named through the manifest.
        if (r.name.find('/') != std::string::npos || r.name.find("..") != std::string::npos || r.last < r.base)
            return false;
        m.segments.push_back(std::move(r));
    }
    return true;
}

}   // namespace socketley::stream
