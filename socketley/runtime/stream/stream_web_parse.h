#pragma once
// What a stream's --web reads off a request without the runtime: its fields, a query's parameter, the JSON records of
// a v3 produce, and a webhook's signature against the inbox settings of its topic.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace socketley::stream
{

// A request read whole off a connection, its fields kept, so its answer may be made on a later turn.
struct web_request
{
    std::string method, path, query, body;
    std::vector<std::pair<std::string, std::string>> fields;
    // A field's value by its name in any case, empty for none.
    std::string header(std::string_view name) const;
};

// A query's parameter, percent- and plus-decoded; empty for none.
std::string query_param(std::string_view query, std::string_view name);
// The JSON values of a body that holds one, or several one after another as v3's streaming mode sends them, each its
// own span; a value cut off ends the list with what is left.
std::vector<std::string_view> json_records(std::string_view body);
// A webhook's signature checked against a topic's inbox settings: true when it holds, else false with `why`.
// The seconds a signed time may lie from now: inbox.tolerance, 300 when unset, kept within 1 and 86400.
int64_t inbox_tolerance(const std::function<std::string(std::string_view)>& settings);
// `settings` gives a topic setting's value by name; `now_s` bounds the timestamp the signature names.
bool inbox_signature_ok(const std::function<std::string(std::string_view)>& settings, const web_request& rq,
                        int64_t now_s, std::string& why);

}   // namespace socketley::stream
