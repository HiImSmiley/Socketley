#pragma once
// A stream's --routes: where a topic's records go besides their consumers, a rule a line, in the target grammar every
// runtime's rules share (shared/ipc/runtime_target.h):
//
//   orders        https://erp.example.com/hook    secret=whsec_...   a POST a record, signed as Standard Webhooks
//   orders        db://shop/orders/%k                                 a document a key, the value its body
//   sensors.*     cache://live/stream/%t                              an entry of a cache stream a topic
//   alerts        mqtt://broker/alerts/%k                             a message on a broker
//   audit         stream://archive/audit                              a record in another stream's topic
//   chat          server://chat                                       a line to every client of a server
//   orders        search://find/orders                                a document of an index, indexed before it counts
//
// A topic is a name, a prefix ending in '*', or '*'; %k is the record's key, %t its topic, %p its partition. Each rule
// reads every partition it matches from where it stood, one record a partition at a time, so a partition's order
// holds; a record not taken is tried again after 0.25 s doubling to 8 s, and after `attempts=` tries (10), or at once
// when the target refuses it for good, written to <topic>.dlq with why. A rule starts at the end of a partition it
// has not read, or with `from=earliest` at its start; where it stands is kept over a restart.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/ipc/runtime_target.h"

namespace socketley::stream
{

struct stream_route
{
    std::string pattern;
    bool prefix{false};
    socketley::runtime_target target;
    std::string text;
    int attempts{10};
    // A webhook's Standard Webhooks key, whsec_ and base64, empty for none.
    std::string secret;
    bool from_earliest{false};

    bool matches(std::string_view topic) const;
};

// A record as a rule sends it.
struct route_record
{
    std::string topic;
    int32_t partition{0};
    int64_t offset{0};
    int64_t timestamp{0};
    std::string key;
    bool key_null{true};
    std::string value;
    bool value_null{false};
    std::vector<std::pair<std::string, std::string>> headers;
};

// The rules of `text`; false with `why` naming the line that is not one.
bool parse_routes(std::string_view text, std::vector<stream_route>& out, std::string& why);

// The request a rule's target is sent for a record: a word of the target runtime's own, or a webhook's JSON body.
std::string route_request(const stream_route& r, const route_record& rec);
// A template's %k, %t and %p filled from the record.
std::string route_expand(std::string_view tpl, const route_record& rec);
// The record as JSON: its value and key JSON as JSON, text as a string and other bytes as {"base64": ...}.
std::string record_json(const route_record& rec);
// Bytes as JSON in that way.
std::string bytes_json(std::string_view bytes);

// How many stream:// rules one record passes through at most, so two that lead to each other end, as mqtt's do.
inline constexpr int route_max_hops = 8;
inline constexpr std::string_view hops_header = "socketley-hops";

}   // namespace socketley::stream
