#include "stream_routes.h"

#include <algorithm>
#include <cctype>
#include <cstdio>

#include <charconv>

#include "../../shared/ipc/call_markers.h"
#include "../../shared/ipc/cache_command.h"
#include "../../shared/ipc/mqtt_command.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/lua/db_call.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/utf8.h"

namespace socketley::stream
{

namespace
{
namespace json = socketley::json;

std::vector<std::string_view> words(std::string_view line)
{
    std::vector<std::string_view> out;
    for (size_t i = 0; i < line.size();)
    {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r'))
            ++i;
        size_t e = i;
        while (e < line.size() && line[e] != ' ' && line[e] != '\t' && line[e] != '\r')
            ++e;
        if (e > i)
            out.push_back(line.substr(i, e - i));
        i = e;
    }
    return out;
}

int hops_of(const route_record& rec)
{
    for (const auto& [k, v] : rec.headers)
        if (k == hops_header)
        {
            int n = 0;
            std::from_chars(v.data(), v.data() + v.size(), n);
            return n;
        }
    return 0;
}
}   // namespace

bool stream_route::matches(std::string_view topic) const
{
    if (pattern == "*")
        return !topic.starts_with("__");
    return prefix ? topic.starts_with(pattern) : topic == pattern;
}

bool parse_routes(std::string_view text, std::vector<stream_route>& out, std::string& why)
{
    std::vector<stream_route> fresh;
    size_t n = 0;
    socketley::target_rules rules;
    rules.kinds = socketley::kind_bit(socketley::target_kind::cache_stream) | socketley::kind_bit(socketley::target_kind::cache_channel) |
                  socketley::kind_bit(socketley::target_kind::db) | socketley::kind_bit(socketley::target_kind::server) |
                  socketley::kind_bit(socketley::target_kind::mqtt) | socketley::kind_bit(socketley::target_kind::webhook) |
                  socketley::kind_bit(socketley::target_kind::stream) | socketley::kind_bit(socketley::target_kind::search);
    rules.placeholders = true;
    while (!text.empty())
    {
        ++n;
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        if (const size_t h = line.find('#'); h != std::string_view::npos && (h == 0 || line[h - 1] == ' ' || line[h - 1] == '\t'))
            line = line.substr(0, h);
        const auto w = words(line);
        if (w.empty())
            continue;
        const std::string where = "line " + std::to_string(n) + ": ";
        if (w.size() < 2)
        {
            why = where + "a rule is <topic> <target> [attempts=n] [secret=whsec_...] [from=earliest]";
            return false;
        }
        stream_route r;
        r.text = std::string(line);
        r.pattern = std::string(w[0]);
        if (r.pattern.size() > 1 && r.pattern.back() == '*')
        {
            r.prefix = true;
            r.pattern.pop_back();
        }
        std::string bad;
        if (!socketley::parse_runtime_target(w[1], rules, r.target, bad))
        {
            why = where + bad + " (a stream's rule sends to cache, db, server, mqtt, stream, search or a webhook)";
            return false;
        }
        for (size_t i = 2; i < w.size(); ++i)
        {
            const std::string_view o = w[i];
            if (o.starts_with("attempts="))
            {
                const std::string_view v = o.substr(9);
                const auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), r.attempts);
                if (ec != std::errc() || p != v.data() + v.size() || r.attempts < 1 || r.attempts > 1000)
                {
                    why = where + "attempts= is a count from 1 to 1000";
                    return false;
                }
            }
            else if (o.starts_with("secret="))
            {
                r.secret = std::string(o.substr(7));
                std::string raw;
                if (!r.secret.starts_with("whsec_") || !socketley::base64::decode(std::string_view(r.secret).substr(6), raw) ||
                    raw.empty() || r.target.kind != socketley::target_kind::webhook)
                {
                    why = where + "secret= is a webhook's whsec_<base64> key";
                    return false;
                }
            }
            else if (o == "from=earliest")
                r.from_earliest = true;
            else
            {
                why = where + std::string(o) + " is no option: attempts=, secret=, from=earliest";
                return false;
            }
        }
        fresh.push_back(std::move(r));
    }
    out = std::move(fresh);
    return true;
}

std::string route_expand(std::string_view tpl, const route_record& rec)
{
    std::string out;
    for (size_t i = 0; i < tpl.size(); ++i)
    {
        if (tpl[i] == '%' && i + 1 < tpl.size())
        {
            const char k = tpl[i + 1];
            if (k == 'k' || k == 't' || k == 'p')
            {
                out += k == 'k' ? rec.key : k == 't' ? rec.topic : std::to_string(rec.partition);
                ++i;
                continue;
            }
        }
        out += tpl[i];
    }
    return out;
}

std::string bytes_json(std::string_view bytes)
{
    json::jvalue v;
    json::json_policy any;
    any.object_root = false;
    if (!bytes.empty() && json::json_reader(bytes, any).document(v))
        return std::string(bytes);
    bool text = socketley::utf8::valid(bytes);
    for (const char ch : bytes)
    {
        const auto u = static_cast<unsigned char>(ch);
        if (u < 0x20 && u != '\t' && u != '\n' && u != '\r')
            text = false;
    }
    std::string out;
    if (text)
    {
        json::quote_into(out, bytes);
        return out;
    }
    out = "{\"base64\":";
    json::quote_into(out, socketley::base64::encode(bytes));
    return out + "}";
}

namespace
{

// A header's name as a JSON key: each byte that is not UTF-8 a U+FFFD, as a browser's decoder reads it.
std::string utf8_or_replaced(std::string_view s)
{
    if (socketley::utf8::valid(s))
        return std::string(s);
    std::string out;
    for (size_t i = 0; i < s.size();)
    {
        size_t n = 0;
        for (size_t len = 1; len <= 4 && i + len <= s.size() && !n; ++len)
            if (socketley::utf8::valid(s.substr(i, len)))
                n = len;
        if (n)
            out.append(s.substr(i, n));
        else
            out += "\xEF\xBF\xBD";
        i += n ? n : 1;
    }
    return out;
}

}   // namespace

std::string record_json(const route_record& rec)
{
    std::string o = "{\"topic\":";
    json::quote_into(o, rec.topic);
    o += ",\"partition\":" + std::to_string(rec.partition) + ",\"offset\":" + std::to_string(rec.offset) +
         ",\"timestamp\":" + std::to_string(rec.timestamp) + ",\"key\":" + (rec.key_null ? std::string("null") : bytes_json(rec.key)) +
         ",\"value\":" + bytes_json(rec.value) + ",\"headers\":{";
    bool first = true;
    for (const auto& [k, v] : rec.headers)
    {
        if (!first)
            o += ',';
        first = false;
        json::quote_into(o, utf8_or_replaced(k));
        o += ':' + bytes_json(v);
    }
    return o + "}}";
}

std::string route_request(const stream_route& r, const route_record& rec)
{
    using socketley::target_kind;
    const socketley::runtime_target& t = r.target;
    switch (t.kind)
    {
        case target_kind::cache_stream:
        {
            const std::string key = route_expand(t.name, rec);
            const std::string part = std::to_string(rec.partition), off = std::to_string(rec.offset);
            const std::string_view fields[] = {"topic", rec.topic, "partition", part, "offset", off, "key", rec.key, "value", rec.value};
            return socketley::cache_xadd_request(key, fields, std::size(fields));
        }
        case target_kind::cache_channel:
            return socketley::cache_publish_request(route_expand(t.name, rec), rec.value);
        case target_kind::db:
        {
            // A JSON object is the document; anything else is kept as the record it came in.
            json::jvalue v;
            std::string body;
            if (json::json_reader(rec.value).document(v) && v.k == json::jvalue::kind::object)
            {
                std::erase_if(v.members, [](const auto& kv) { return kv.first == "_owner"; });
                json::write_into(body, v);
            }
            else
                body = record_json(rec);
            const std::string id = route_expand(t.detail, rec);
            std::string call(socketley::db::call_marker);
            call += "{\"method\":\"";
            call += id.empty() ? "POST" : "PUT";
            call += "\",\"path\":";
            json::quote_into(call, "/c/" + t.name + (id.empty() ? "" : "/" + id));
            return call + ",\"body\":" + body + "}";
        }
        case target_kind::search:
        {
            // A JSON object is the document, its id the record's key where it carries none (its place in the topic
            // where it has no key); anything else is the record as JSON. The answer waits for the index to hold it.
            // A tombstone deletes the record key's document.
            if (rec.value_null && !rec.key_null)
            {
                std::string path = "/indexes/" + route_expand(t.name, rec) + "/documents/";
                for (const char c : rec.key)
                    if (std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_')
                        path += c;
                    else
                    {
                        char b[4];
                        std::snprintf(b, sizeof b, "%%%02X", static_cast<unsigned char>(c));
                        path += b;
                    }
                std::string gone(socketley::search::call_marker);
                gone += "{\"method\":\"DELETE\",\"path\":";
                json::quote_into(gone, path);
                return gone + ",\"wait\":true}";
            }
            json::jvalue v;
            if (!json::json_reader(rec.value).document(v) || v.k != json::jvalue::kind::object)
            {
                v = json::jvalue{};
                json::json_reader(record_json(rec)).document(v);
            }
            if (!json::member(v, "id"))
            {
                json::jvalue id;
                id.k = json::jvalue::kind::string;
                id.s = rec.key_null || rec.key.empty()
                           ? rec.topic + "-" + std::to_string(rec.partition) + "-" + std::to_string(rec.offset)
                           : rec.key;
                for (char& c : id.s)
                    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_'))
                        c = '_';
                v.members.emplace_back("id", std::move(id));
            }
            std::string call(socketley::search::call_marker);
            call += "{\"method\":\"POST\",\"path\":";
            json::quote_into(call, "/indexes/" + route_expand(t.name, rec) + "/documents?primaryKey=id");
            std::string body = "[";
            json::write_into(body, v);
            call += ",\"body\":";
            json::quote_into(call, body + "]");
            return call + ",\"wait\":true}";
        }
        case target_kind::server:
            return record_json(rec);
        case target_kind::mqtt:
            return socketley::mqtt::command_publish(route_expand(t.name, rec), rec.value, 0, false,
                                                    static_cast<uint8_t>(std::min(255, hops_of(rec) + 1)));
        case target_kind::stream:
        {
            std::string lines;
            for (const auto& [k, v] : rec.headers)
                if (k != hops_header && k.find_first_of("=\n") == std::string::npos && v.find('\n') == std::string::npos)
                    lines += k + "=" + v + "\n";
            lines += std::string(hops_header) + "=" + std::to_string(hops_of(rec) + 1) + "\n";
            const std::string key = t.keyed ? route_expand(t.detail, rec) : rec.key;
            return socketley::stream::publish_request(route_expand(t.name, rec), key, t.keyed ? false : rec.key_null,
                                                      rec.value, lines);
        }
        default:
            return record_json(rec);
    }
}

}   // namespace socketley::stream
