// Fuzz target: what a stream's --web reads off a request without the runtime (socketley/runtime/stream/
// stream_web_parse.cpp): the JSON records of a v3 produce, a query's parameters, and a webhook's signature against
// a topic's inbox settings.
//
// The input is split at its first two 0x00 bytes: the settings ("key=value" lines), the request's fields
// ("name: value" lines, the query on a line of its own starting "?"), and the body.
//
// Properties checked, beyond "did it crash":
//   * every record json_records gives lies inside the body, in order, without overlapping the one before;
//   * a signature is taken only when the settings name an inbox and a secret;
//   * a query parameter decodes to no more bytes than its text.
//
// WHAT THIS TARGET DOES NOT COVER: the REST Proxy's answers and the server-sent events (test_stream_web.sh).

#include "fuzz_common.h"
#include "runtime/stream/stream_web_parse.h"

#include <map>
#include <string>

namespace st = socketley::stream;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    const size_t a = in.find('\0');
    const size_t b = a == std::string_view::npos ? a : in.find('\0', a + 1);
    const std::string_view settings_text = in.substr(0, a);
    const std::string_view fields_text = a == std::string_view::npos ? std::string_view{} : in.substr(a + 1, b == std::string_view::npos ? std::string_view::npos : b - a - 1);
    const std::string_view body = b == std::string_view::npos ? std::string_view{} : in.substr(b + 1);

    std::map<std::string, std::string, std::less<>> settings;
    for (std::string_view rest = settings_text; !rest.empty();)
    {
        const size_t nl = rest.find('\n');
        const std::string_view line = rest.substr(0, nl);
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
        const size_t eq = line.find('=');
        if (eq != std::string_view::npos)
            settings[std::string(line.substr(0, eq))] = std::string(line.substr(eq + 1));
    }
    st::web_request rq;
    rq.method = "POST";
    rq.body = std::string(body);
    for (std::string_view rest = fields_text; !rest.empty();)
    {
        const size_t nl = rest.find('\n');
        const std::string_view line = rest.substr(0, nl);
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
        if (line.starts_with('?'))
        {
            rq.query = std::string(line.substr(1));
            continue;
        }
        const size_t colon = line.find(':');
        if (colon != std::string_view::npos)
            rq.fields.emplace_back(std::string(line.substr(0, colon)), std::string(line.substr(colon + 1)));
    }

    const char* end = body.data();
    for (const std::string_view r : st::json_records(body))
    {
        FUZZ_CHECK(r.data() >= end && r.data() + r.size() <= body.data() + body.size(), "a record outside the body");
        end = r.data() + r.size();
    }
    for (const char* name : {"key", "from", "last_event_id"})
        FUZZ_CHECK(st::query_param(rq.query, name).size() <= rq.query.size(), "a parameter grew in decoding");

    std::string why;
    const auto get = [&](std::string_view k) {
        auto it = settings.find(k);
        return it == settings.end() ? std::string() : it->second;
    };
    const bool ok = st::inbox_signature_ok(get, rq, 1800000000, why);
    if (ok)
        FUZZ_CHECK(!get("inbox").empty() && !get("inbox.secret").empty(), "a signature taken without an inbox and a secret");
    else
        FUZZ_CHECK(!why.empty(), "a refused signature says why");
    return 0;
}
