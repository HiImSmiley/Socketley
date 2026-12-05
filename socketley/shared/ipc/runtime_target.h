#pragma once
// Where another runtime of the daemon, or a webhook, is sent something: one grammar for every target URL a runtime
// names, a broker's topic rules and a --notify-targets file alike, so a target means the same wherever it is written.
//
//   cache://<runtime>/stream/<key>        an entry in a cache stream
//   cache://<runtime>/channel/<channel>   a PUBLISH to the cache's subscribers
//   db://<runtime>/<collection>[/<id>]    a document
//   storage://<runtime>/<bucket>[/<prefix>]  an object of lines
//   server://<runtime>                    every client of a server
//   mqtt://<runtime>/<topic>              a message on a broker
//   stream://<runtime>/<topic>[?key=<key>]  a record in a stream's topic
//   mail://<runtime>/<address>[,<address>...]  a mail
//   sql://<runtime>/<database>[/<schema.table>[,...]]  a sql database's tables, as a source of their changes
//   http(s)://host[:port]/path            a webhook
//
// A caller says which kinds it sends to and whether its fields may hold a rule's placeholders (%1-%9 for what a '+'
// matched, %c, %t, and %Y %m %d %H %M in a storage prefix).
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "../http/http_url.h"

namespace socketley
{

enum class target_kind : uint8_t { cache_stream, cache_channel, db, storage, server, mqtt, webhook, stream, mail, search, sql };

const char* target_kind_name(target_kind k);
constexpr uint32_t kind_bit(target_kind k) { return 1u << static_cast<unsigned>(k); }

struct runtime_target
{
    target_kind kind{target_kind::webhook};
    std::string runtime;
    // The stream key, channel, collection, bucket, topic, addresses or database, with their placeholders.
    std::string name;
    // A db document's id, a storage prefix (ending in '/'), a stream record's key or a sql source's tables; empty where
    // there is none.
    std::string detail;
    // A stream target said ?key=, so its records have a key (which may expand to empty).
    bool keyed{false};
    http_target http;
};

struct target_rules
{
    uint32_t kinds{0};
    bool placeholders{false};
    // How many '+' the rule's filter has, which %1-%9 may name.
    size_t plus{0};
};

// The target `url` names, false with `why` when it is none of the kinds `rules` takes or not well formed.
bool parse_runtime_target(std::string_view url, const target_rules& rules, runtime_target& out, std::string& why);

// A runtime name as a target URL may write it, its `#` included.
bool valid_target_runtime(std::string_view n);

// Whether a template's placeholders are ones this field takes: %1-%9 within `plus`, %t only where '/' may go, a
// time only in a storage prefix.
bool placeholders_ok(std::string_view tpl, size_t plus, bool allow_time, bool allow_topic, std::string& why);

// What a target's answer says: delivered, refused for good (dropped and counted), or worth another try; a webhook's
// is its status.
enum class reply_verdict : uint8_t { delivered, refused, retry };
reply_verdict judge_reply(target_kind k, std::string_view reply, std::string& why);

}   // namespace socketley
