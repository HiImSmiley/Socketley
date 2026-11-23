// Kafka clients' own metrics (P3, KIP-714): the subscriptions kafka-client-metrics.sh sets (CLIENT_METRICS configs),
// each client told what to send and how often (GetTelemetrySubscriptions), and what it sends (OTLP, PushTelemetry)
// handed to the metrics runtime --client-metrics names, with the client's id, software and principal as labels.
#include "stream_run.h"

#include <algorithm>

#include "stream_instance.h"
#include "kafka/kafka_errors.h"
#include "../../runtime/metrics/metrics_otlp.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/gzip.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/lz4.h"
#include "../../shared/util/snappy.h"
#include "../../shared/util/regex.h"
#include "../../shared/util/uuid.h"
#include "../../shared/util/zstd.h"

namespace socketley::stream
{

namespace k = socketley::kafka;
namespace err = socketley::kafka::err;

namespace
{
constexpr int32_t telemetry_max_bytes = 1 << 20;
constexpr int16_t unknown_subscription_id = 117;
constexpr int16_t telemetry_too_large = 118;
// What a push opens to at most: sixteen times what it may send.
constexpr size_t telemetry_open_limit = 16u << 20;

// A push's metrics opened by the codec it names (Kafka's ids: 1 gzip, 2 snappy in snappy-java's framing, 3 lz4's
// frame, 4 zstd), as a batch's records are; false when they do not open within the limit.
bool open_push(int8_t type, std::string_view in, std::string& out)
{
    switch (type)
    {
        case 1: return socketley::gzip::decompress(in, out, telemetry_open_limit);
        case 2: return socketley::snappy::decompress_java(in, out, telemetry_open_limit);
        case 3: return socketley::lz4::decompress_frames(in, out, telemetry_open_limit);
        case 4: return socketley::zstd::decompress(in, out, telemetry_open_limit);
        default: return false;
    }
}

uint32_t fnv32(std::string_view s)
{
    uint32_t h = 2166136261u;
    for (const char c : s)
    {
        h ^= static_cast<uint8_t>(c);
        h *= 16777619u;
    }
    return h;
}
}   // namespace

stream_run::telemetry_plan stream_run::telemetry_for(const kconn& c) const
{
    telemetry_plan plan;
    if (m_owner.get_client_metrics().empty())
        return plan;
    // Each subscription by its name: metrics, interval.ms, match.
    std::map<std::string, std::map<std::string, std::string>> subs;
    for (const auto& [key, value] : m_topics.broker())
    {
        if (!key.starts_with("client_metrics."))
            continue;
        const size_t dot = key.find('.', 15);
        if (dot == std::string::npos)
            continue;
        subs[key.substr(15, dot - 15)][key.substr(dot + 1)] = value;
    }
    const std::string instance = socketley::hex_encode(c.telemetry_id.data(), c.telemetry_id.size());
    std::set<std::string> metrics;
    bool any = false;
    for (const auto& [name, s] : subs)
    {
        bool hit = true;
        if (auto m = s.find("match"); m != s.end())
            for (size_t at = 0; at < m->second.size() && hit;)
            {
                const size_t comma = std::min(m->second.find(',', at), m->second.size());
                const std::string one = m->second.substr(at, comma - at);
                at = comma + 1;
                const size_t eq = one.find('=');
                if (eq == std::string::npos)
                    continue;
                const std::string sel = one.substr(0, eq);
                const std::string what = sel == "client_id" ? c.client_id
                                         : sel == "client_software_name" ? c.software_name
                                         : sel == "client_software_version" ? c.software_version
                                         : sel == "client_instance_id" ? instance
                                                                         : std::string();
                socketley::regex re;
                std::string why;
                hit = re.compile(one.substr(eq + 1), why) && re.matches(what);
            }
        if (!hit)
            continue;
        any = true;
        if (auto m = s.find("metrics"); m != s.end() && m->second != "-")
            for (size_t at = 0; at < m->second.size();)
            {
                const size_t comma = std::min(m->second.find(',', at), m->second.size());
                std::string one = m->second.substr(at, comma - at);
                at = comma + 1;
                while (!one.empty() && one.front() == ' ')
                    one.erase(one.begin());
                if (!one.empty())
                    metrics.insert(one == "*" ? std::string() : one);
            }
        if (auto i = s.find("interval.ms"); i != s.end())
        {
            int32_t n = plan.interval_ms;
            std::from_chars(i->second.data(), i->second.data() + i->second.size(), n);
            plan.interval_ms = std::min(plan.interval_ms, std::max<int32_t>(100, n));
        }
    }
    if (!any)
        return plan;
    plan.metrics.assign(metrics.begin(), metrics.end());
    std::string all = std::to_string(plan.interval_ms);
    for (const auto& m : plan.metrics)
        all += "\n" + m;
    plan.id = static_cast<int32_t>(fnv32(all) & 0x7fffffff) | 1;
    return plan;
}

bool stream_run::get_telemetry_subscriptions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::GetTelemetrySubscriptionsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::GetTelemetrySubscriptionsResponse resp;
    // A client without an id yet is given one, kept with its connection.
    const k::uuid zero{};
    if (q.client_instance_id == zero)
    {
        if (c->telemetry_id == zero)
            c->telemetry_id = topic_store::new_id();
    }
    else
        c->telemetry_id = q.client_instance_id;
    resp.client_instance_id = c->telemetry_id;
    const telemetry_plan plan = telemetry_for(*c);
    resp.subscription_id = plan.id;
    // Kafka's order: zstd first, then lz4, gzip, snappy, and none.
    resp.accepted_compression_types = {4, 3, 1, 2, 0};
    resp.push_interval_ms = plan.interval_ms;
    resp.telemetry_max_bytes = telemetry_max_bytes;
    // Cumulative: the metrics runtime keeps each point as it comes, a Prometheus series, so a counter must arrive as its
    // total -- with delta temporality org_apache_kafka_producer_record_send_total held the last interval's count.
    resp.delta_temporality = false;
    std::deque<std::string> keep(plan.metrics.begin(), plan.metrics.end());
    for (const auto& m : keep)
        resp.requested_metrics.push_back(m);
    respond(c, 71, v, corr, resp);
    return true;
}

bool stream_run::push_telemetry(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::PushTelemetryRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::PushTelemetryResponse resp;
    const telemetry_plan plan = telemetry_for(*c);
    const std::string target(m_owner.get_client_metrics());
    if (q.client_instance_id != c->telemetry_id || plan.id == 0 || q.subscription_id != plan.id)
        resp.error_code = unknown_subscription_id;
    else if (q.compression_type < 0 || q.compression_type > 4)
        resp.error_code = err::unsupported_compression_type;
    else if (q.metrics.size() > static_cast<size_t>(telemetry_max_bytes))
        resp.error_code = telemetry_too_large;
    else if (std::string opened; q.compression_type != 0 && !open_push(q.compression_type, q.metrics, opened))
        resp.error_code = err::invalid_record;
    else if (!q.metrics.empty() && !target.empty())
    {
        const std::string_view metrics = q.compression_type != 0 ? std::string_view(opened) : std::string_view(q.metrics);
        // To the metrics runtime: the client's labels, then its OTLP as it sent it.
        socketley::bytes::writer w(socketley::metrics::otlp_marker);
        const std::pair<const char*, std::string> labels[] = {
            {"client_instance_id", socketley::hex_encode(c->telemetry_id.data(), c->telemetry_id.size())},
            {"client_id", c->client_id},
            {"client_software_name", c->software_name},
            {"client_software_version", c->software_version},
            {"principal", c->principal},
            {"stream", std::string(m_owner.get_name())},
        };
        w.u32(static_cast<uint32_t>(std::size(labels)));
        for (const auto& [k, val] : labels)
        {
            w.bytes(k);
            w.bytes(val);
        }
        std::string payload = w.take();
        payload.append(metrics);
        ++m_telemetry_pushes;
        m_telemetry_bytes += metrics.size();
        if (auto* mgr = m_owner.get_runtime_manager())
        {
            const uint64_t cookie = m_next_cookie++;
            m_subs.emplace(cookie, [](bool, std::string_view) {});
            if (!mgr->requests().post(this, cookie, target, payload))
                m_subs.erase(cookie);
        }
    }
    respond(c, 72, v, corr, resp);
    return true;
}

bool stream_run::list_config_resources(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ListConfigResourcesRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::ListConfigResourcesResponse resp;
    if (!administers(*c, acl_op::describe_configs, acl_resource::cluster, "kafka-cluster"))
    {
        resp.error_code = err::cluster_authorization_failed;
        respond(c, 74, v, corr, resp);
        return true;
    }
    // v0 lists client metrics subscriptions; v1 any of the types asked (none: all).
    const auto wants = [&](int8_t type) {
        if (v == 0)
            return type == 16;
        return q.resource_types.empty() ||
               std::find(q.resource_types.begin(), q.resource_types.end(), type) != q.resource_types.end();
    };
    std::deque<std::string> keep;
    std::set<std::string> seen;
    if (wants(16) || wants(32))
        for (const auto& [key, value] : m_topics.broker())
        {
            const bool metrics = key.starts_with("client_metrics."), group = key.starts_with("group.");
            if ((metrics && !wants(16)) || (group && !wants(32)) || (!metrics && !group))
                continue;
            const size_t from = metrics ? 15 : 6;
            // A group's name may hold dots; its setting is the last two words (share.x, errors.y.z) at most.
            std::string name;
            if (metrics)
                name = key.substr(from, key.find('.', from) - from);
            else
            {
                const std::string rest = key.substr(from);
                for (const char* s : {".share.", ".consumer.", ".errors."})
                    if (const size_t at = rest.rfind(s); at != std::string::npos)
                        name = rest.substr(0, at);
            }
            if (!name.empty() && seen.insert(std::to_string(metrics ? 16 : 32) + name).second)
                resp.config_resources.push_back({keep.emplace_back(name), static_cast<int8_t>(metrics ? 16 : 32)});
        }
    if (wants(2))
        for (const auto& [name, t] : m_topics.all())
            if (!t.internal && may(*c, acl_op::describe_configs, acl_resource::topic, name))
                resp.config_resources.push_back({name, 2});
    if (wants(4))
        for (const auto& b : cluster_brokers(c.get()))
            resp.config_resources.push_back({keep.emplace_back(std::to_string(b.id)), 4});
    respond(c, 74, v, corr, resp);
    return true;
}

}   // namespace socketley::stream
