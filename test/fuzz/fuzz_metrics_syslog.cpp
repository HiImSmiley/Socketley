// Fuzz target: what the metrics runtime takes from anyone who reaches its ports: a syslog message
// (socketley/runtime/metrics/metrics_syslog) and a Loki push body (metrics_push).
//
// The first byte chooses: 0 the rest is a syslog message as a datagram or a TCP frame brings it, 1 the rest is a JSON
// push body, 2 the rest is a PushRequest's protobuf, compressed here so the decoder reaches the fields, 3 the rest is a
// body as sent, a Snappy block that may not open.
//
// Properties checked, beyond "did it crash":
//   * every field the parser names is a view inside the message, a label bounded and printable;
//   * the structured data a line keeps is whole elements of the message's, never an IANA meta element;
//   * a pushed line's labels are as the store keeps them: names valid, sorted, none twice, within the push's bounds;
//   * the lines handed on are the lines counted, and a refused body hands on nothing.
#include "fuzz_common.h"
#include "runtime/metrics/metrics_push.h"
#include "runtime/metrics/metrics_syslog.h"
#include "shared/util/snappy.h"

#include <algorithm>
#include <string>
#include <string_view>

namespace m = socketley::metrics;

namespace {

bool inside(std::string_view part, std::string_view whole)
{
    return part.empty() || (part.data() >= whole.data() && part.data() + part.size() <= whole.data() + whole.size());
}

bool printable(std::string_view s)
{
    for (const char c : s)
        if (c < 0x21 || c > 0x7e)
            return false;
    return true;
}

bool label_name(std::string_view s)
{
    if (s.empty())
        return false;
    for (size_t i = 0; i < s.size(); ++i)
    {
        const char c = s[i];
        const bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
        if (!alpha && !(i > 0 && c >= '0' && c <= '9'))
            return false;
    }
    return true;
}

void syslog(std::string_view in)
{
    m::syslog_message s;
    m::parse_syslog(in, s);
    for (const std::string_view v : {s.hostname, s.app, s.procid, s.msgid, s.structured, s.text})
        FUZZ_CHECK(inside(v, in), "a field outside the message");
    FUZZ_CHECK(s.hostname.size() <= m::syslog_max_host && printable(s.hostname), "a hostname label unbounded or unprintable");
    FUZZ_CHECK(s.app.size() <= m::syslog_max_app && printable(s.app), "an identifier label unbounded or unprintable");
    FUZZ_CHECK(s.severity >= 0 && s.severity <= 7, "a severity past 7");
    FUZZ_CHECK(s.facility >= -1 && s.facility <= 23, "a facility past 23");
    FUZZ_CHECK(!m::severity_name(s.severity).empty(), "a severity without its keyword");
    FUZZ_CHECK(s.facility < 0 || !m::facility_name(s.facility).empty(), "a facility without its keyword");
    FUZZ_CHECK(m::severity_level(s.severity) <= 3, "a level the store does not have");
    FUZZ_CHECK(!s.structured.empty() == (s.rfc5424 && !s.structured.empty()), "structured data outside RFC 5424");

    std::string kept;
    m::syslog_kept_structured(s.structured, kept);
    FUZZ_CHECK(kept.size() <= s.structured.size(), "more structured data kept than given");
    // Each kept element is one of the message's, in order.
    std::string_view rest = s.structured;
    for (size_t at = 0; at < kept.size();)
    {
        FUZZ_CHECK(kept[at] == '[', "a kept element that does not open with [");
        size_t end = at + 1;
        for (bool quoted = false; end < kept.size(); ++end)
        {
            const char c = kept[end];
            if (quoted && c == '\\' && end + 1 < kept.size())
                ++end;
            else if (c == '"')
                quoted = !quoted;
            else if (!quoted && c == ']')
                break;
        }
        FUZZ_CHECK(end < kept.size(), "a kept element without its ]");
        const std::string_view element(kept.data() + at, end + 1 - at);
        const std::string_view id = element.substr(1, element.find_first_of(" ]") - 1);
        FUZZ_CHECK(id != "timeQuality" && id != "origin" && id != "meta", "an IANA meta element kept");
        const size_t found = rest.find(element);
        FUZZ_CHECK(found != std::string_view::npos, "a kept element the message did not have");
        rest = rest.substr(found + element.size());
        at = end + 1;
    }
}

void push(std::string_view body, bool json)
{
    m::push_counts n;
    std::string why;
    uint64_t handed = 0;
    const bool ok = m::decode_loki_push(body, json, n, why, [&](std::string_view labels, int64_t, std::string_view line) {
        ++handed;
        FUZZ_CHECK(labels.size() <= m::push_max_labels_bytes, "a stream's labels past 4 KiB");
        FUZZ_CHECK(line.size() <= std::max(body.size(), size_t{32} << 20), "a line longer than a body may open to");
        std::string_view rest = labels, last;
        size_t count = 0;
        while (!rest.empty())
        {
            const size_t a = rest.find('\0');
            FUZZ_CHECK(a != std::string_view::npos, "a label name without its end");
            const size_t b = rest.find('\0', a + 1);
            FUZZ_CHECK(b != std::string_view::npos, "a label value without its end");
            const std::string_view name = rest.substr(0, a);
            FUZZ_CHECK(label_name(name) && name.size() <= m::push_max_name, "a label name that is none");
            FUZZ_CHECK(count == 0 || last < name, "labels unsorted, or one twice");
            last = name;
            ++count;
            rest = rest.substr(b + 1);
        }
        FUZZ_CHECK(count <= m::push_max_labels, "more labels than a push may carry");
    });
    if (!ok)
    {
        FUZZ_CHECK(!why.empty(), "a refusal without a reason");
        FUZZ_CHECK(handed == 0, "a refused body handed lines on, which its retry would store twice");
        return;
    }
    FUZZ_CHECK(n.lines == handed, "the lines handed on are not the lines counted");
    FUZZ_CHECK(n.streams_refused <= n.streams, "more streams refused than read");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size == 0)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] & 3)
    {
    case 0:
        syslog(in);
        break;
    case 1:
        push(in, true);
        break;
    case 2:
    {
        std::string body;
        socketley::snappy::compress(in, body);
        push(body, false);
        break;
    }
    default:
        push(in, false);
        break;
    }
    return 0;
}
