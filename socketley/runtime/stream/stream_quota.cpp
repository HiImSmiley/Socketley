#include "stream_quota.h"

#include <algorithm>
#include <charconv>
#include <cmath>

namespace socketley::stream
{

namespace
{
std::string escape(std::string_view s)
{
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (const char ch : s)
    {
        const auto u = static_cast<unsigned char>(ch);
        if (u <= ' ' || u == '%' || u == '=' || u == '<' || u >= 0x7f)
        {
            out += '%';
            out += hex[u >> 4];
            out += hex[u & 15];
        }
        else
            out += ch;
    }
    return out;
}

bool unescape(std::string_view s, std::string& out)
{
    out.clear();
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] != '%')
        {
            out += s[i];
            continue;
        }
        if (i + 2 >= s.size())
            return false;
        int v = 0;
        const auto [p, ec] = std::from_chars(s.data() + i + 1, s.data() + i + 3, v, 16);
        if (ec != std::errc() || p != s.data() + i + 3)
            return false;
        out += static_cast<char>(v);
        i += 2;
    }
    return true;
}

std::string_view take_word(std::string_view& line)
{
    while (!line.empty() && (line.front() == ' ' || line.front() == '\t'))
        line.remove_prefix(1);
    size_t n = 0;
    while (n < line.size() && line[n] != ' ' && line[n] != '\t')
        ++n;
    const std::string_view w = line.substr(0, n);
    line.remove_prefix(n);
    return w;
}

constexpr std::string_view default_name = "<default>";
}   // namespace

std::optional<quota_kind> quota_key(std::string_view key)
{
    for (size_t i = 0; i < quota_keys.size(); ++i)
        if (quota_keys[i] == key)
            return static_cast<quota_kind>(i);
    return std::nullopt;
}

std::string quota_entity::text() const
{
    std::string out;
    const auto part = [&](std::string_view type, const std::optional<std::optional<std::string>>& v) {
        if (!v)
            return;
        if (!out.empty())
            out += ' ';
        out.append(type).append("=").append(*v ? escape(**v) : std::string(default_name));
    };
    part("user", user);
    part("client-id", client);
    return out;
}

bool quota_entity::parse(std::string_view text, quota_entity& out)
{
    out = {};
    while (true)
    {
        const std::string_view w = take_word(text);
        if (w.empty())
            break;
        const size_t eq = w.find('=');
        if (eq == std::string_view::npos)
            return false;
        const std::string_view type = w.substr(0, eq), name = w.substr(eq + 1);
        std::optional<std::string> v;
        if (name != default_name)
        {
            std::string plain;
            if (!unescape(name, plain))
                return false;
            v = std::move(plain);
        }
        if (type == "user" && !out.user)
            out.user = std::move(v);
        else if (type == "client-id" && !out.client)
            out.client = std::move(v);
        else
            return false;
    }
    return out.user || out.client;
}

bool quota_table::load(std::string_view text, std::string& why)
{
    std::map<quota_entity, std::map<quota_kind, double>> fresh;
    size_t line_no = 0;
    while (!text.empty())
    {
        size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        ++line_no;
        if (const size_t h = line.find('#'); h != std::string_view::npos)
            line = line.substr(0, h);
        // The entity's words come first, the quotas after them.
        std::string entity_words;
        std::map<quota_kind, double> keys;
        bool bad = false;
        while (true)
        {
            const std::string_view w = take_word(line);
            if (w.empty())
                break;
            const size_t eq = w.find('=');
            const std::string_view k = eq == std::string_view::npos ? w : w.substr(0, eq);
            if (k == "user" || k == "client-id")
            {
                if (!keys.empty())
                    bad = true;
                entity_words.append(entity_words.empty() ? "" : " ").append(w);
                continue;
            }
            const auto kind = quota_key(k);
            double v = 0;
            const std::string_view val = eq == std::string_view::npos ? std::string_view{} : w.substr(eq + 1);
            const auto [p, ec] = std::from_chars(val.data(), val.data() + val.size(), v);
            if (!kind || ec != std::errc() || p != val.data() + val.size() || !(v > 0) || !std::isfinite(v))
            {
                bad = true;
                break;
            }
            keys[*kind] = v;
        }
        if (entity_words.empty() && keys.empty() && !bad)
            continue;
        quota_entity e;
        if (bad || keys.empty() || !quota_entity::parse(entity_words, e))
        {
            why = "line " + std::to_string(line_no) + ": a quota is user=<name|<default>> and/or client-id=..., then "
                  "producer_byte_rate, consumer_byte_rate or request_percentage =<positive number>";
            return false;
        }
        for (const auto& [k, v] : keys)
            fresh[e][k] = v;
    }
    m_quotas = std::move(fresh);
    return true;
}

std::string quota_table::save() const
{
    std::string out = "# socketley stream quotas: written by the broker from AlterClientQuotas\n";
    for (const auto& [e, keys] : m_quotas)
    {
        out += e.text();
        for (const auto& [k, v] : keys)
        {
            char num[64];
            const auto [p, ec] = std::to_chars(num, num + sizeof num, v);
            out.append(" ").append(quota_keys[static_cast<size_t>(k)]).append("=").append(num, ec == std::errc() ? p : num);
        }
        out += '\n';
    }
    return out;
}

void quota_table::set(const quota_entity& e, quota_kind k, double value) { m_quotas[e][k] = value; }

void quota_table::remove(const quota_entity& e, quota_kind k)
{
    auto it = m_quotas.find(e);
    if (it == m_quotas.end())
        return;
    it->second.erase(k);
    if (it->second.empty())
        m_quotas.erase(it);
}

std::optional<quota_table::bound> quota_table::resolve(std::string_view user, std::string_view client, quota_kind k) const
{
    if (m_quotas.empty())
        return std::nullopt;
    using name = std::optional<std::optional<std::string>>;
    const name u{std::string(user)}, c{std::string(client)}, d{std::optional<std::string>{}}, none{};
    // Kafka's order: user and client, user and default client, user, default user and client, both defaults,
    // default user, client, default client; the bucket keeps each user and client a default stands for apart.
    struct level
    {
        name user, client;
        bool by_user, by_client;
    };
    const level order[] = {{u, c, true, true},    {u, d, true, true},     {u, none, true, false},
                           {d, c, true, true},    {d, d, true, true},     {d, none, true, false},
                           {none, c, false, true}, {none, d, false, true}};
    for (size_t i = 0; i < std::size(order); ++i)
    {
        auto it = m_quotas.find(quota_entity{order[i].user, order[i].client});
        if (it == m_quotas.end())
            continue;
        auto q = it->second.find(k);
        if (q == it->second.end())
            continue;
        bound b;
        b.value = q->second;
        b.bucket = std::string(quota_keys[static_cast<size_t>(k)]) + '\x1f' + std::to_string(i) + '\x1f' +
                   (order[i].by_user ? std::string(user) : std::string()) + '\x1f' +
                   (order[i].by_client ? std::string(client) : std::string());
        return b;
    }
    return std::nullopt;
}

int64_t quota_meter::record(const std::string& key, double amount, double bound, int64_t now_ms)
{
    auto it = m_buckets.find(key);
    if (it == m_buckets.end() && m_buckets.size() >= max_buckets)
    {
        sweep(now_ms);
        if (m_buckets.size() >= max_buckets)
            it = m_buckets.try_emplace(std::string("\x01overflow")).first;
    }
    bucket& b = it != m_buckets.end() ? it->second : m_buckets[key];
    const int64_t sec = now_ms / 1000;
    if (b.first_ms == 0)
        b.first_ms = now_ms;
    b.last_ms = now_ms;
    const size_t slot = static_cast<size_t>(sec % windows);
    if (b.second[slot] != sec)
    {
        b.second[slot] = sec;
        b.sum[slot] = 0;
    }
    b.sum[slot] += amount;
    if (!(bound > 0))
        return 0;
    double total = 0;
    for (size_t i = 0; i < windows; ++i)
        if (b.second[i] > sec - windows)
            total += b.sum[i];
    // The windows span from the first sample's second, at least one second and at most eleven.
    const double span_s = std::clamp(static_cast<double>(now_ms - b.first_ms) / 1000.0 + 1.0, 1.0,
                                     static_cast<double>(windows));
    const double rate = total / span_s;
    if (rate <= bound)
        return 0;
    const double ms = (rate - bound) / bound * span_s * 1000.0;
    return static_cast<int64_t>(std::min(ms, static_cast<double>(windows) * 1000.0));
}

void quota_meter::sweep(int64_t now_ms)
{
    std::erase_if(m_buckets, [&](const auto& e) { return now_ms - e.second.last_ms > 60000; });
}

}   // namespace socketley::stream
