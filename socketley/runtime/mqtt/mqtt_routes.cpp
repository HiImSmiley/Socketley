#include "mqtt_routes.h"

#include <algorithm>

#include <charconv>
#include <ctime>

#include "mqtt_auth.h"
#include "mqtt_topics.h"
#include "../../shared/ipc/stream_command.h"
#include "../../shared/http/http_url.h"
#include "../../shared/ipc/cache_command.h"
#include "../../shared/ipc/mqtt_command.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/lua/db_call.h"
#include "../../shared/storage/storage_rpc.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/text_list.h"

namespace socketley::mqtt
{

bool plus_levels(std::string_view filter, std::string_view topic, std::vector<std::string_view>& out)
{
    out.clear();
    if (!topic_matches(filter, topic))
        return false;
    const auto f = split_levels(filter);
    const auto t = split_levels(topic);
    for (size_t i = 0; i < f.size() && i < t.size(); ++i)
        if (f[i] == "+")
            out.push_back(t[i]);
    return true;
}

void payload_json(std::string& out, std::string_view payload)
{
    if (valid_utf8(payload))
        socketley::json::quote_into(out, payload);
    else
    {
        out += "{\"base64\":\"";
        out += socketley::base64::encode(payload);
        out += "\"}";
    }
}

namespace
{

// The placeholders of a rule's template filled in; a level that a name cannot hold is replaced by '_'.
std::string expand(std::string_view tpl, const message& m, const std::vector<std::string_view>& plus, bool for_id,
                   bool for_key = false)
{
    std::string out;
    for (size_t i = 0; i < tpl.size(); ++i)
    {
        if (tpl[i] != '%' || i + 1 >= tpl.size())
        {
            out += tpl[i];
            continue;
        }
        const char k = tpl[i + 1];
        std::string_view v;
        bool known = true;
        if (k >= '1' && k <= '9')
        {
            const size_t at = static_cast<size_t>(k - '1');
            v = at < plus.size() ? plus[at] : std::string_view{};
        }
        else if (k == 'c')
            v = m.from_client;
        else if (k == 't')
            v = m.topic;
        else
            known = false;
        if (!known)
        {
            out += tpl[i];
            continue;
        }
        for (const char c : v)
            out += ((for_id && (c == '/' || c == '?' || c == '#')) ||
                    (for_key && (c == ' ' || c == '\t' || c == '\r' || c == '\n')))
                       ? '_'
                       : c;
        ++i;
    }
    return out;
}

std::string expand_time(std::string_view tpl, int64_t now_ms)
{
    const time_t secs = static_cast<time_t>(now_ms / 1000);
    struct tm t{};
    gmtime_r(&secs, &t);
    std::string out;
    char buf[16];
    for (size_t i = 0; i < tpl.size(); ++i)
    {
        if (tpl[i] == '%' && i + 1 < tpl.size())
        {
            const char k = tpl[i + 1];
            int v = -1, width = 2;
            if (k == 'Y')
            {
                v = t.tm_year + 1900;
                width = 4;
            }
            else if (k == 'm')
                v = t.tm_mon + 1;
            else if (k == 'd')
                v = t.tm_mday;
            else if (k == 'H')
                v = t.tm_hour;
            else if (k == 'M')
                v = t.tm_min;
            if (v >= 0)
            {
                std::snprintf(buf, sizeof buf, "%0*d", width, v);
                out += buf;
                ++i;
                continue;
            }
        }
        out += tpl[i];
    }
    return out;
}

std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

}   // namespace

bool route_table::parse(std::string_view text, std::string& why)
{
    m_routes.clear();
    size_t n = 0;
    while (!text.empty())
    {
        ++n;
        std::string_view line = trim(socketley::take_item(text, '\n'));
        if (line.empty())
            continue;
        const size_t gap = line.find_first_of(" \t");
        const std::string_view filter = line.substr(0, gap);
        std::string_view rest = gap == std::string_view::npos ? std::string_view{} : trim(line.substr(gap));
        const size_t gap2 = rest.find_first_of(" \t");
        const std::string_view target = rest.substr(0, gap2);
        const auto refuse = [&](const std::string& what) {
            why = "line " + std::to_string(n) + ": " + what;
            return false;
        };
        // A comment: a '#' that no target follows.
        if (filter.front() == '#' && target.find("://") == std::string_view::npos)
            continue;
        if (gap2 != std::string_view::npos)
        {
            const std::string_view after = trim(rest.substr(gap2));
            if (!after.empty() && after.front() != '#')
                return refuse("`" + std::string(after) + "` follows the target");
        }
        if (target.empty())
            return refuse("`" + std::string(filter) + "` has no target");
        if (!valid_filter(filter) || filter.starts_with("$share/"))
            return refuse("`" + std::string(filter) + "` is not a topic filter");
        size_t plus_count = 0;
        for (const auto l : split_levels(filter))
            plus_count += l == "+";

        route r;
        r.filter = std::string(filter);
        r.text   = std::string(filter) + " " + std::string(target);
        constexpr uint32_t kinds = kind_bit(target_kind::cache_stream) | kind_bit(target_kind::cache_channel) |
                                   kind_bit(target_kind::db) | kind_bit(target_kind::storage) |
                                   kind_bit(target_kind::server) | kind_bit(target_kind::mqtt) |
                                   kind_bit(target_kind::webhook) | kind_bit(target_kind::stream);
        socketley::runtime_target t;
        std::string problem;
        if (!socketley::parse_runtime_target(target, {kinds, true, plus_count}, t, problem))
            return refuse(problem);
        r.kind    = t.kind;
        r.runtime = std::move(t.runtime);
        r.name    = std::move(t.name);
        r.detail  = std::move(t.detail);
        m_routes.push_back(std::move(r));
    }
    return true;
}

std::string route_table::request_for(const route& r, const message& m, const std::vector<std::string_view>& plus)
{
    switch (r.kind)
    {
        case target_kind::cache_stream:
        {
            const std::string key = expand(r.name, m, plus, false, true);
            const std::string qos = std::to_string(m.qos);
            const std::string_view fields[] = {"topic", m.topic, "payload", m.payload, "qos", qos, "client", m.from_client};
            return socketley::cache_xadd_request(key, fields, std::size(fields));
        }
        case target_kind::cache_channel:
        {
            return socketley::cache_publish_request(expand(r.name, m, plus, false, true), m.payload);
        }
        case target_kind::db:
        {
            std::string body;
            socketley::json::jvalue v;
            if (socketley::json::json_reader(m.payload).document(v) && v.k == socketley::json::jvalue::kind::object)
            {
                // The rule writes with the daemon's own rights, so who owns the document is never the publisher's to name.
                if (std::erase_if(v.members, [](const auto& kv) { return kv.first == "_owner"; }))
                    socketley::json::write_into(body, v);
                else
                    body = m.payload;
            }
            else
            {
                body = "{\"topic\":";
                socketley::json::quote_into(body, m.topic);
                body += ",\"payload\":";
                payload_json(body, m.payload);
                body += ",\"client\":";
                socketley::json::quote_into(body, m.from_client);
                body += ",\"qos\":" + std::to_string(m.qos) + "}";
            }
            const std::string id = expand(r.detail, m, plus, true);
            std::string call(socketley::db::call_marker);
            call += "{\"method\":\"";
            call += id.empty() ? "POST" : "PUT";
            call += "\",\"path\":";
            socketley::json::quote_into(call, "/c/" + r.name + (id.empty() ? "" : "/" + id));
            call += ",\"body\":" + body + "}";
            return call;
        }
        case target_kind::server:
        {
            std::string line = "{\"topic\":";
            socketley::json::quote_into(line, m.topic);
            line += ",\"payload\":";
            payload_json(line, m.payload);
            line += "}";
            return line;
        }
        case target_kind::mqtt:
            return command_publish(expand(r.name, m, plus, false), m.payload, m.qos, m.retain,
                                   static_cast<uint8_t>(m.hops + 1));
        case target_kind::webhook:
        {
            std::string body = "{\"topic\":";
            socketley::json::quote_into(body, m.topic);
            body += ",\"payload\":";
            payload_json(body, m.payload);
            body += ",\"qos\":" + std::to_string(m.qos) + ",\"retain\":";
            body += m.retain ? "true" : "false";
            body += ",\"client\":";
            socketley::json::quote_into(body, m.from_client);
            body += "}";
            return body;
        }
        case target_kind::stream:
        {
            // The record carries where it came from, and the CloudEvents attributes of Kafka's binding.
            // A header is a line, so a line end in a topic or a client id would be a header of the publisher's making.
            const auto one_line = [](std::string_view v) {
                std::string out(v);
                std::replace_if(out.begin(), out.end(), [](char c) { return c == '\n' || c == '\r'; }, '_');
                return out;
            };
            const std::string topic = one_line(m.topic), client = one_line(m.from_client);
            const std::string headers = "mqtt.topic=" + topic + "\nmqtt.qos=" + std::to_string(m.qos) + "\nmqtt.client=" +
                                        client + "\nce_specversion=1.0\nce_type=socketley.mqtt.message\nce_source=/mqtt/" +
                                        topic + "\nce_id=" + socketley::random_hex(8) + "\n";
            const std::string key = expand(r.detail, m, plus, false, true);
            return socketley::stream::publish_request(expand(r.name, m, plus, false, true), key, r.detail.empty(),
                                                     m.payload, headers);
        }
        case target_kind::storage:
        case target_kind::mail:
        case target_kind::search:
        case target_kind::sql:
            break;
    }
    return {};
}

void route_table::offer(const message& m, int64_t now, uint32_t shard)
{
    std::vector<std::string_view> plus;
    for (auto& r : m_routes)
    {
        if (!plus_levels(r.filter, m.topic, plus))
            continue;
        if (r.kind == target_kind::mqtt && m.hops >= max_hops)
        {
            ++r.dropped;
            r.last_error = "a message reached this rule through " + std::to_string(max_hops) +
                           " mqtt:// rules and is not passed on: rules that lead back to themselves";
            continue;
        }
        if (r.kind == target_kind::storage)
        {
            if (r.batch.empty())
                r.batch_started_ms = now;
            r.batch += "{\"at\":" + std::to_string(now) + ",\"topic\":";
            socketley::json::quote_into(r.batch, m.topic);
            r.batch += ",\"payload\":";
            payload_json(r.batch, m.payload);
            r.batch += ",\"qos\":" + std::to_string(m.qos) + ",\"client\":";
            socketley::json::quote_into(r.batch, m.from_client);
            r.batch += "}\n";
            ++r.batch_lines;
            if (r.batch.size() >= batch_bytes)
                cut_batches(now, shard, false);
            continue;
        }
        r.push(request_for(r, m, plus), queue_limit);
    }
}

void route_table::cut_batches(int64_t now, uint32_t shard, bool force)
{
    for (auto& r : m_routes)
    {
        if (r.kind != target_kind::storage || r.batch.empty())
            continue;
        if (!force && r.batch.size() < batch_bytes && now - r.batch_started_ms < batch_ms)
            continue;
        const time_t secs = static_cast<time_t>(now / 1000);
        struct tm t{};
        gmtime_r(&secs, &t);
        char stamp[32];
        std::snprintf(stamp, sizeof stamp, "%02d%02d%02d", t.tm_hour, t.tm_min, t.tm_sec);
        storage_rpc::request q;
        q.kind = storage_rpc::op::put;
        q.bucket = r.name;
        q.key = expand_time(r.detail, now) + stamp + "-" + std::to_string(shard) + "-" +
                std::to_string(++r.batch_seq) + ".ndjson";
        q.data = std::move(r.batch);
        q.content_type = "application/x-ndjson";
        r.batch.clear();
        r.batch_lines = 0;
        r.push(storage_rpc::encode(q), queue_limit);
    }
}

void route::push(std::string bytes, size_t limit)
{
    // Built only when it may be said, since this runs for every message a rule takes.
    std::string full;
    if (queue.size() >= limit)
        full = "mqtt: the rule for " + filter + " holds " + std::to_string(limit) +
               " requests its target has not taken; the oldest are dropped";
    delivery_queue::push(std::move(bytes), limit, full.c_str(), "mqtt rule request(s) were dropped");
}

std::string route_table::save(const std::vector<std::vector<const route_request*>>& flying) const
{
    socketley::bytes::writer w;
    w.u32(static_cast<uint32_t>(m_routes.size()));
    for (size_t i = 0; i < m_routes.size(); ++i)
    {
        const route& r = m_routes[i];
        std::vector<const route_request*> sent = i < flying.size() ? flying[i] : std::vector<const route_request*>{};
        std::sort(sent.begin(), sent.end(), [](const auto* a, const auto* b) { return a->seq < b->seq; });
        w.bytes(r.text);
        w.u32(static_cast<uint32_t>(sent.size() + r.queue.size()));
        // The two merged by number, so the file holds them in the order they were made.
        size_t k = 0;
        for (const auto& q : r.queue)
        {
            for (; k < sent.size() && sent[k]->seq < q.seq; ++k)
                w.bytes(sent[k]->bytes);
            w.bytes(q.bytes);
        }
        for (; k < sent.size(); ++k)
            w.bytes(sent[k]->bytes);
        w.bytes(r.batch);
        w.u64(r.batch_seq);
    }
    return w.take();
}

void route_table::load(std::string_view bytes)
{
    socketley::bytes::reader rd(bytes);
    uint32_t n = 0;
    if (!rd.u32(n))
        return;
    std::vector<char> restored(m_routes.size(), 0);
    for (uint32_t i = 0; i < n; ++i)
    {
        std::string text, batch;
        uint32_t count = 0;
        uint64_t seq = 0;
        if (!rd.bytes(text, 1u << 16) || !rd.u32(count) || count > queue_limit + window)
            return;
        std::deque<route_request> held;
        for (uint32_t k = 0; k < count; ++k)
        {
            route_request q;
            q.seq = k + 1;
            if (!rd.bytes(q.bytes, 64u << 20))
                return;
            held.push_back(std::move(q));
        }
        if (!rd.bytes(batch, 64u << 20) || !rd.u64(seq))
            return;
        for (size_t ri = 0; ri < m_routes.size(); ++ri)
            if (!restored[ri] && m_routes[ri].text == text)
            {
                restored[ri] = 1;
                route& r = m_routes[ri];
                r.queue = std::move(held);
                r.next_seq = r.queue.size();
                r.batch = std::move(batch);
                r.batch_seq = seq;
                if (!r.batch.empty())
                    r.batch_started_ms = 0;
                break;
            }
    }
}


}   // namespace socketley::mqtt
