#include "metrics_otlp.h"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "../../shared/util/protobuf_wire.h"

namespace socketley::metrics
{

namespace pb = socketley::protobuf;

namespace
{
// A Prometheus name: [a-zA-Z_:][a-zA-Z0-9_:]*, anything else an underscore.
std::string prom_name(std::string_view s)
{
    std::string o;
    o.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i)
    {
        const char c = s[i];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':' || (i > 0 && c >= '0' && c <= '9');
        o += ok ? c : '_';
    }
    if (o.empty())
        o = "_";
    return o;
}

double as_double(uint64_t bits)
{
    double d;
    std::memcpy(&d, &bits, 8);
    return d;
}

std::string fmt(double d)
{
    if (std::isinf(d))
        return d > 0 ? "+Inf" : "-Inf";
    char b[64];
    std::snprintf(b, sizeof b, "%.17g", d);
    return b;
}

// An AnyValue as text.
bool any_value(std::string_view b, std::string& out)
{
    pb::reader r = pb::sub(b);
    while (!r.done())
    {
        uint32_t f = 0, t = 0;
        if (!r.tag(f, t))
            return false;
        std::string_view s;
        uint64_t v = 0;
        if (f == 1 && t == pb::wire_bytes && r.bytes(s))
            out.assign(s);
        else if (f == 2 && t == pb::wire_varint && r.varint(v))
            out = v ? "true" : "false";
        else if (f == 3 && t == pb::wire_varint && r.varint(v))
            out = std::to_string(static_cast<int64_t>(v));
        else if (f == 4 && t == pb::wire_fixed64 && r.fixed64(v))
            out = fmt(as_double(v));
        else if (!r.skip(t))
            return false;
    }
    return true;
}

bool key_value(std::string_view b, otlp_labels& out)
{
    pb::reader r = pb::sub(b);
    std::string key, value;
    while (!r.done())
    {
        uint32_t f = 0, t = 0;
        if (!r.tag(f, t))
            return false;
        std::string_view s;
        if (f == 1 && t == pb::wire_bytes && r.bytes(s))
            key = prom_name(s);
        else if (f == 2 && t == pb::wire_bytes && r.bytes(s))
        {
            if (!any_value(s, value))
                return false;
        }
        else if (!r.skip(t))
            return false;
    }
    // The first of a name holds: the labels the caller gives (a stream's client_id, principal) come first, so a client
    // naming an attribute alike cannot speak for them, and no series has a label twice.
    if (!key.empty() && out.size() < 64 &&
        std::none_of(out.begin(), out.end(), [&](const auto& kv) { return kv.first == key; }))
        out.emplace_back(std::move(key), std::move(value));
    return true;
}

struct point
{
    otlp_labels labels;
    int64_t ts_ms{0};
    double value{0};
    bool has_value{false};
    uint64_t count{0};
    double sum{0};
    std::vector<uint64_t> buckets;
    std::vector<double> bounds;
    std::vector<std::pair<double, double>> quantiles;
};

// A data point of any kind: the fields of each kind are told apart by the caller's `kind`.
bool data_point(std::string_view b, int kind, point& p)
{
    // kind 0 number, 1 histogram, 2 summary; their attribute fields are 7, 9, 7.
    const uint32_t attrs = kind == 1 ? 9 : 7;
    pb::reader r = pb::sub(b);
    while (!r.done())
    {
        uint32_t f = 0, t = 0;
        if (!r.tag(f, t))
            return false;
        std::string_view s;
        uint64_t v = 0;
        if (f == attrs && t == pb::wire_bytes && r.bytes(s))
        {
            if (!key_value(s, p.labels))
                return false;
        }
        else if (f == 3 && t == pb::wire_fixed64 && r.fixed64(v))
            p.ts_ms = static_cast<int64_t>(v / 1000000);
        else if (kind == 0 && f == 4 && t == pb::wire_fixed64 && r.fixed64(v))
            p.value = as_double(v), p.has_value = true;
        else if (kind == 0 && f == 6 && t == pb::wire_fixed64 && r.fixed64(v))
            p.value = static_cast<double>(static_cast<int64_t>(v)), p.has_value = true;
        else if (kind != 0 && f == 4 && t == pb::wire_fixed64 && r.fixed64(v))
            p.count = v;
        else if (kind != 0 && f == 5 && t == pb::wire_fixed64 && r.fixed64(v))
            p.sum = as_double(v);
        else if (kind == 1 && f == 6 && t == pb::wire_bytes && r.bytes(s))
        {
            pb::reader q = pb::sub(s);
            while (!q.done() && p.buckets.size() < 1024)
            {
                uint64_t c = 0;
                if (!q.fixed64(c))
                    return false;
                p.buckets.push_back(c);
            }
        }
        else if (kind == 1 && f == 7 && t == pb::wire_bytes && r.bytes(s))
        {
            pb::reader q = pb::sub(s);
            while (!q.done() && p.bounds.size() < 1024)
            {
                uint64_t c = 0;
                if (!q.fixed64(c))
                    return false;
                p.bounds.push_back(as_double(c));
            }
        }
        else if (kind == 2 && f == 6 && t == pb::wire_bytes && r.bytes(s))
        {
            pb::reader q = pb::sub(s);
            double qt = 0, qv = 0;
            while (!q.done())
            {
                uint32_t qf = 0, qtp = 0;
                uint64_t x = 0;
                if (!q.tag(qf, qtp))
                    return false;
                if (qf == 1 && qtp == pb::wire_fixed64 && q.fixed64(x))
                    qt = as_double(x);
                else if (qf == 2 && qtp == pb::wire_fixed64 && q.fixed64(x))
                    qv = as_double(x);
                else if (!q.skip(qtp))
                    return false;
            }
            if (p.quantiles.size() < 64)
                p.quantiles.emplace_back(qt, qv);
        }
        else if (!r.skip(t))
            return false;
    }
    return true;
}

bool metric(std::string_view b, const otlp_labels& base, const otlp_sink& sink)
{
    pb::reader r = pb::sub(b);
    std::string name;
    std::vector<std::pair<int, std::string_view>> bodies;   // (kind field, bytes)
    while (!r.done())
    {
        uint32_t f = 0, t = 0;
        if (!r.tag(f, t))
            return false;
        std::string_view s;
        if (f == 1 && t == pb::wire_bytes && r.bytes(s))
            name = prom_name(s);
        else if ((f == 5 || f == 7 || f == 9 || f == 11) && t == pb::wire_bytes && r.bytes(s))
            bodies.emplace_back(static_cast<int>(f), s);
        else if (!r.skip(t))
            return false;
    }
    if (name.empty())
        return true;
    for (const auto& [field, body] : bodies)
    {
        pb::reader d = pb::sub(body);
        bool monotonic = false;
        std::vector<std::string_view> points;
        while (!d.done())
        {
            uint32_t f = 0, t = 0;
            if (!d.tag(f, t))
                return false;
            std::string_view s;
            uint64_t v = 0;
            if (f == 1 && t == pb::wire_bytes && d.bytes(s))
                points.push_back(s);
            else if (field == 7 && f == 3 && t == pb::wire_varint && d.varint(v))
                monotonic = v != 0;
            else if (!d.skip(t))
                return false;
        }
        const int kind = field == 9 ? 1 : field == 11 ? 2 : 0;
        for (const auto pv : points)
        {
            point p;
            p.labels = base;
            if (!data_point(pv, kind, p))
                return false;
            if (kind == 0)
            {
                if (p.has_value)
                    sink(field == 7 && monotonic && !name.ends_with("_total") ? name + "_total" : name, p.labels, p.ts_ms,
                         p.value);
                continue;
            }
            sink(name + "_count", p.labels, p.ts_ms, static_cast<double>(p.count));
            sink(name + "_sum", p.labels, p.ts_ms, p.sum);
            if (kind == 1)
            {
                // Cumulative buckets with their upper bounds, the last +Inf.
                uint64_t acc = 0;
                for (size_t i = 0; i < p.buckets.size(); ++i)
                {
                    acc += p.buckets[i];
                    // The bound is the series' own: an attribute of the name gives way to it.
                    otlp_labels ls = p.labels;
                    std::erase_if(ls, [](const auto& kv) { return kv.first == "le"; });
                    ls.emplace_back("le", i < p.bounds.size() ? fmt(p.bounds[i]) : std::string("+Inf"));
                    sink(name + "_bucket", ls, p.ts_ms, static_cast<double>(acc));
                }
            }
            else
                for (const auto& [qt, qv] : p.quantiles)
                {
                    // The bound is the series' own: an attribute of the name gives way to it.
                    otlp_labels ls = p.labels;
                    std::erase_if(ls, [](const auto& kv) { return kv.first == "quantile"; });
                    ls.emplace_back("quantile", fmt(qt));
                    sink(name, ls, p.ts_ms, qv);
                }
        }
    }
    return true;
}
}   // namespace

bool decode_otlp_metrics(std::string_view body, const otlp_labels& extra, const otlp_sink& sink, std::string& why)
{
    pb::reader r = pb::sub(body);
    while (!r.done())
    {
        uint32_t f = 0, t = 0;
        std::string_view rm;
        if (!r.tag(f, t))
            return why = "a field does not read", false;
        if (f != 1 || t != pb::wire_bytes)
        {
            if (!r.skip(t))
                return why = "a field does not read", false;
            continue;
        }
        if (!r.bytes(rm))
            return why = "a ResourceMetrics runs past the bytes", false;
        // ResourceMetrics: resource (1), scope_metrics (2).
        otlp_labels base = extra;
        std::vector<std::string_view> scopes;
        pb::reader q = pb::sub(rm);
        while (!q.done())
        {
            uint32_t qf = 0, qt = 0;
            std::string_view s;
            if (!q.tag(qf, qt))
                return why = "a ResourceMetrics does not read", false;
            if (qf == 1 && qt == pb::wire_bytes && q.bytes(s))
            {
                pb::reader res = pb::sub(s);
                while (!res.done())
                {
                    uint32_t rf = 0, rt = 0;
                    std::string_view kv;
                    if (!res.tag(rf, rt))
                        return why = "a Resource does not read", false;
                    if (rf == 1 && rt == pb::wire_bytes && res.bytes(kv))
                    {
                        if (!key_value(kv, base))
                            return why = "an attribute does not read", false;
                    }
                    else if (!res.skip(rt))
                        return why = "a Resource does not read", false;
                }
            }
            else if (qf == 2 && qt == pb::wire_bytes && q.bytes(s))
                scopes.push_back(s);
            else if (!q.skip(qt))
                return why = "a ResourceMetrics does not read", false;
        }
        for (const auto sm : scopes)
        {
            pb::reader sr = pb::sub(sm);
            while (!sr.done())
            {
                uint32_t sf = 0, st = 0;
                std::string_view m;
                if (!sr.tag(sf, st))
                    return why = "a ScopeMetrics does not read", false;
                if (sf == 2 && st == pb::wire_bytes && sr.bytes(m))
                {
                    if (!metric(m, base, sink))
                        return why = "a Metric does not read", false;
                }
                else if (!sr.skip(st))
                    return why = "a ScopeMetrics does not read", false;
            }
        }
    }
    return true;
}

}   // namespace socketley::metrics
