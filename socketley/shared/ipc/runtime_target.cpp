#include "runtime_target.h"

#include <cctype>
#include <charconv>

#include "../json/json_doc.h"
#include "../storage/storage_rpc.h"
#include "../util/text_list.h"
#include "../util/unicode.h"

namespace socketley
{

namespace
{

// A runtime target is said with the form of its kind; the last words tell it from a webhook.
std::string form(std::string_view what)
{
    return std::string(what) + ", a runtime target of this daemon";
}

// A topic a broker takes: no wildcard, none of its own ($), UTF-8 without NUL.
bool plain_topic(std::string_view t)
{
    if (t.empty() || t.size() > 65535 || t.front() == '$')
        return false;
    for (size_t i = 0; i < t.size();)
    {
        const uint32_t cp = unicode::decode(t, i);
        if (cp == unicode::invalid || cp == 0 || cp == '+' || cp == '#')
            return false;
    }
    return true;
}

std::string kinds_text(uint32_t kinds)
{
    static constexpr const char* scheme[] = {"cache", "", "db", "storage", "server", "mqtt", "", "stream", "mail", "search",
                                             "sql"};
    std::string out;
    for (unsigned k = 0; k < sizeof scheme / sizeof scheme[0]; ++k)
        if ((kinds & (1u << k)) && scheme[k][0] && out.find(std::string(scheme[k]) + "://") == std::string::npos)
            out += (out.empty() ? "" : ", ") + std::string(scheme[k]) + "://";
    if (kinds & kind_bit(target_kind::webhook))
        out += out.empty() ? "http:// or https://" : ", http:// or https://";
    return out;
}

}   // namespace

const char* target_kind_name(target_kind k)
{
    switch (k)
    {
        case target_kind::cache_stream:  return "cache stream";
        case target_kind::cache_channel: return "cache channel";
        case target_kind::db:            return "db";
        case target_kind::storage:       return "storage";
        case target_kind::server:        return "server";
        case target_kind::mqtt:          return "mqtt";
        case target_kind::webhook:       return "webhook";
        case target_kind::stream:        return "stream";
        case target_kind::mail:          return "mail";
        case target_kind::search:        return "search";
        case target_kind::sql:           return "sql";
    }
    return "?";
}

bool valid_target_runtime(std::string_view n)
{
    if (n.empty() || n.size() > 128)
        return false;
    for (const char c : n)
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_' || c == '.' || c == '#'))
            return false;
    return true;
}

bool placeholders_ok(std::string_view tpl, size_t plus, bool allow_time, bool allow_topic, std::string& why)
{
    for (size_t i = 0; i + 1 < tpl.size(); ++i)
    {
        if (tpl[i] != '%')
            continue;
        const char k = tpl[i + 1];
        if (k >= '1' && k <= '9')
        {
            if (static_cast<size_t>(k - '0') > plus)
            {
                why = std::string("%") + k + " names a '+' the filter does not have";
                return false;
            }
        }
        else if (k == 't' && !allow_topic)
        {
            why = "%t holds '/', which this name cannot";
            return false;
        }
        else if ((k == 'Y' || k == 'm' || k == 'd' || k == 'H' || k == 'M') && !allow_time)
        {
            why = std::string("%") + k + " is a time, which only a storage prefix takes";
            return false;
        }
        ++i;
    }
    return true;
}

bool parse_runtime_target(std::string_view url, const target_rules& rules, runtime_target& out, std::string& why)
{
    out = runtime_target{};
    const auto takes = [&](target_kind k) { return (rules.kinds & kind_bit(k)) != 0; };
    const auto refuse = [&](std::string what) {
        why = std::move(what);
        return false;
    };
    const auto marks = [&](std::string_view tpl, bool time, bool topic) {
        std::string problem;
        if (rules.placeholders && !placeholders_ok(tpl, rules.plus, time, topic, problem))
        {
            why = problem;
            return false;
        }
        return true;
    };
    const size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos)
        return refuse("`" + std::string(url) + "` is not " + kinds_text(rules.kinds) + " or a URL");
    const std::string_view scheme = url.substr(0, scheme_end);
    const auto other = [&] {
        return refuse("`" + std::string(scheme) + "://` is not " + kinds_text(rules.kinds));
    };
    if (scheme == "http" || scheme == "https")
    {
        if (!takes(target_kind::webhook))
            return other();
        out.kind = target_kind::webhook;
        out.name = std::string(url);
        return parse_http_url(url, out.http, why);
    }
    std::string_view path = url.substr(scheme_end + 3);
    const std::string_view runtime = take_item(path, '/');
    if (runtime.empty())
        return refuse(form(std::string(scheme == "mqtt" ? "an " : "a ") + std::string(scheme) +
                           " target begins with the name of a runtime"));
    if (!valid_target_runtime(runtime))
        return refuse("`" + std::string(runtime) + "` is not a runtime name");
    out.runtime = std::string(runtime);
    if (scheme == "cache" && (takes(target_kind::cache_stream) || takes(target_kind::cache_channel)))
    {
        const std::string_view kind = take_item(path, '/');
        if ((kind != "stream" && kind != "channel") || path.empty() || path.find_first_of(" \t") != std::string_view::npos)
            return refuse(form("a cache target is cache://<runtime>/stream/<key> or cache://<runtime>/channel/<name>"));
        out.kind = kind == "stream" ? target_kind::cache_stream : target_kind::cache_channel;
        if (!takes(out.kind))
            return other();
        out.name = std::string(path);
        return marks(out.name, false, true);
    }
    if (scheme == "db" && takes(target_kind::db))
    {
        const std::string_view coll = take_item(path, '/');
        if (coll.empty() || path.find('/') != std::string_view::npos)
            return refuse(form("a db target is db://<runtime>/<collection>[/<id>]"));
        out.kind = target_kind::db;
        out.name = std::string(coll);
        out.detail = std::string(path);
        if (out.name.find("%c") != std::string::npos)
            return refuse("%c is not put into a collection name");
        return marks(out.name, false, false) && marks(out.detail, false, false);
    }
    if (scheme == "storage" && takes(target_kind::storage))
    {
        const std::string_view bucket = take_item(path, '/');
        if (bucket.empty())
            return refuse(form("a storage target is storage://<runtime>/<bucket>[/<prefix>]"));
        out.kind = target_kind::storage;
        out.name = std::string(bucket);
        out.detail = std::string(path);
        if (!out.detail.empty() && out.detail.back() != '/')
            out.detail += '/';
        if (out.name.find("%c") != std::string::npos || out.detail.find("%c") != std::string::npos)
            return refuse("%c is not put into a storage object, which holds the messages of many clients");
        return marks(out.name, false, false) && marks(out.detail, true, false);
    }
    if (scheme == "server" && takes(target_kind::server))
    {
        if (!path.empty())
            return refuse(form("a server target is server://<runtime>"));
        out.kind = target_kind::server;
        return true;
    }
    if (scheme == "mqtt" && takes(target_kind::mqtt))
    {
        // A rule's topic is checked once its placeholders are filled in, by the broker it reaches.
        if (path.empty() || (!rules.placeholders && !plain_topic(path)))
            return refuse(form("an mqtt target is mqtt://<runtime>/<topic>, the topic without + or #"));
        out.kind = target_kind::mqtt;
        out.name = std::string(path);
        return marks(out.name, false, true);
    }
    if (scheme == "stream" && takes(target_kind::stream))
    {
        const size_t q = path.find('?');
        out.kind = target_kind::stream;
        out.name = std::string(path.substr(0, q));
        if (q != std::string_view::npos)
        {
            if (!path.substr(q).starts_with("?key="))
                return refuse(form("a stream target is stream://<runtime>/<topic>[?key=<key>]"));
            out.detail = std::string(path.substr(q + 5));
            out.keyed = true;
        }
        if (out.name.empty() || out.name.find_first_of("/ \t#") != std::string::npos)
            return refuse(form("a stream target is stream://<runtime>/<topic>[?key=<key>], the topic one name"));
        return marks(out.name, false, true) && marks(out.detail, false, true);
    }
    if (scheme == "search" && takes(target_kind::search))
    {
        // An index of a search runtime, each message one document of it (a stream's tombstone its deletion).
        if (path.empty() || path.find_first_of("/ \t?#") != std::string_view::npos)
            return refuse(form("a search target is search://<runtime>/<index>"));
        out.kind = target_kind::search;
        out.name = std::string(path);
        return true;
    }
    if (scheme == "sql" && takes(target_kind::sql))
    {
        // A database of a sql runtime and, after it, the tables whose changes are read (all of them when none).
        const std::string_view database = take_item(path, '/');
        if (database.empty() || path.find_first_of("/ \t?#") != std::string_view::npos)
            return refuse(form("a sql source is sql://<runtime>/<database>[/<schema.table>[,...]]"));
        out.kind = target_kind::sql;
        out.name = std::string(database);
        out.detail = std::string(path);
        return true;
    }
    if (scheme == "mail" && takes(target_kind::mail))
    {
        if (path.find('@') == std::string_view::npos || path.find_first_of(" \t") != std::string_view::npos)
            return refuse(form("a mail target is mail://<runtime>/<address>[,<address>...]"));
        out.kind = target_kind::mail;
        out.name = std::string(path);
        return true;
    }
    return other();
}

reply_verdict judge_reply(target_kind k, std::string_view reply, std::string& why)
{
    switch (k)
    {
        case target_kind::cache_stream:
        case target_kind::cache_channel:
            if (reply.starts_with("error") || reply.starts_with("ERR") || reply.starts_with("-") ||
                reply.starts_with("wrong") || reply.starts_with("usage"))
            {
                why = std::string(reply.substr(0, reply.find('\n')));
                return reply_verdict::refused;
            }
            return reply_verdict::delivered;
        case target_kind::db:
        case target_kind::search:
        {
            socketley::json::jvalue v;
            int status = 0;
            if (socketley::json::json_reader(reply).document(v))
                if (const auto* s = socketley::json::member(v, "status"))
                    std::from_chars(s->s.data(), s->s.data() + s->s.size(), status);
            // A search write that waited comes back as its task, which may have failed.
            if (status >= 200 && status < 300 && k == target_kind::search)
                if (const auto* body = socketley::json::member(v, "body"))
                    if (const auto* ts = socketley::json::member(*body, "status"); ts && ts->s == "failed")
                    {
                        why = std::string(reply.substr(0, 300));
                        return reply_verdict::refused;
                    }
            if (status >= 200 && status < 300)
                return reply_verdict::delivered;
            why = std::string(reply.substr(0, 200));
            return status >= 500 || status == 0 ? reply_verdict::retry : reply_verdict::refused;
        }
        case target_kind::storage:
        {
            storage_rpc::reply r;
            if (!storage_rpc::decode(reply, storage_rpc::op::put, r))
            {
                why = "the storage's answer does not read";
                return reply_verdict::retry;
            }
            if (r.ok)
                return reply_verdict::delivered;
            why = r.code + ": " + r.message;
            return r.code == "ServiceUnavailable" || r.code == "SlowDown" || r.code == "InternalError"
                       ? reply_verdict::retry
                       : reply_verdict::refused;
        }
        case target_kind::mqtt:
            if (reply == "ok")
                return reply_verdict::delivered;
            why = std::string(reply.substr(0, 200));
            return reply_verdict::refused;
        case target_kind::server:
            return reply_verdict::delivered;
        case target_kind::stream:
            if (!reply.starts_with("error"))
                return reply_verdict::delivered;
            why = std::string(reply.substr(0, 200));
            // A partition offline or a shard that did not answer may take it later; a topic that is not there will not.
            return reply.find("offline") != std::string_view::npos || reply.find("not durable") != std::string_view::npos ||
                           reply.find("did not answer") != std::string_view::npos ||
                           reply.find("could not be reached") != std::string_view::npos
                       ? reply_verdict::retry
                       : reply_verdict::refused;
        case target_kind::mail:
            if (!reply.starts_with("error"))
                return reply_verdict::delivered;
            why = std::string(reply.substr(0, 200));
            return reply_verdict::refused;
        // A source, which nothing is sent to.
        case target_kind::sql:
            why = "a sql:// target is a source of changes, not a destination";
            return reply_verdict::refused;
        case target_kind::webhook:
        {
            // The status alone, as a webhook says what it has to say in it.
            int status = 0;
            std::from_chars(reply.data(), reply.data() + reply.size(), status);
            if (status >= 200 && status < 300)
                return reply_verdict::delivered;
            why = status ? "the webhook answered " + std::string(reply) : "the webhook did not answer";
            // One that is down, busy or asks for time is tried again; one that says the message is wrong is not.
            return status == 0 || status == 408 || status == 429 || status >= 500 ? reply_verdict::retry
                                                                                  : reply_verdict::refused;
        }
    }
    return reply_verdict::refused;
}

}   // namespace socketley
