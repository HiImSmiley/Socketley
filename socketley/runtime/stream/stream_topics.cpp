#include "stream_topics.h"

#include "../../shared/util/uuid.h"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "../../shared/ipc/runtime_target.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/sql/change_event.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/duration_parse.h"
#include "../../shared/util/hex.h"
#include "../../shared/util/random_id.h"

namespace socketley::stream
{

const std::vector<config_key>& topic_config_keys()
{
    // Kafka 4.4's topic settings with their defaults; the ones the broker decides are filled in by config_value().
    static const std::vector<config_key> keys = {
        // Kafka's, generated from its LogConfig (scripts/kafka_topic_configs.sh).
#include "kafka/kafka_topic_configs.inc"
        // The --web inbox of webhooks for the topic, the broker's own settings beside Kafka's.
        {"inbox", "", config_key::text},
        {"inbox.encoding", "hex", config_key::text},
        {"inbox.fields", "", config_key::text},
        {"inbox.header", "", config_key::text},
        {"inbox.key-header", "", config_key::text},
        {"inbox.prefix", "", config_key::text},
        {"inbox.secret", "", config_key::text},
        {"inbox.tolerance", "300", config_key::number},
        // A topic written from a db's changes: the db's address, the collection and a file with one of its keys.
        {"source", "", config_key::text},
        {"source.collection", "", config_key::text},
        {"source.key", "", config_key::text},
        // true: the envelope written as Kafka Connect's JsonConverter writes one with schemas.enable, {"schema",
        // "payload"}; before and after strings of JSON (io.debezium.data.Json), as Debezium's MongoDB connector
        // writes a document, so its ExtractNewDocumentState unwraps the topic's records in a Connect sink.
        {"source.schemas", "false", config_key::boolean},
        // The db's logical name in the envelope's source.name and the schemas' names, as Debezium's topic.prefix;
        // empty: its address's host or runtime.
        {"source.name", "", config_key::text},
        // How far behind, in milliseconds of record time, a group may fall on this topic before its script's on_lag
        // and the --notify-targets hear of it; 0 for never.
        {"lag.alert.ms", "0", config_key::number},
        // lua: each produced batch's records are given to the stream script's on_produce(topic, records) first.
        {"validate", "", config_key::text},
        // A mirror (P3, 6.10): <source>:<topic> of --replicate, copied with its offsets; read-only until promoted.
        {"mirror", "", config_key::text},
        // The cluster id of the site a mirror's records were first written at, carried along a chain of mirrors, so a
        // site never mirrors its own records back (active-active's loop).
        {"mirror.origin", "", config_key::text},
        // A read replica (P4, Redpanda's read replicas): the cluster id whose tiered objects in the --storage bucket
        // this topic serves, read-only, its records read from the bucket alone.
        {"remote.readreplica", "", config_key::text},
        // The AMQP queue the topic is (P4): <vhost>/<queue>, kept by --amqp.
        {"amqp", "", config_key::text},
        // Tiered storage: the cluster id under which the bucket holds this topic's segments, when another stream wrote
        // them (`tier restore` on a new machine); empty for this stream's own.
        {"remote.storage.cluster", "", config_key::text},
    };
    return keys;
}

const config_key* find_config_key(std::string_view name)
{
    for (const auto& k : topic_config_keys())
        if (name == k.name)
            return &k;
    return nullptr;
}

bool compression_is_uncompressed(const topic_meta& t)
{
    const auto it = t.configs.find("compression.type");
    return it != t.configs.end() && it->second == "uncompressed";
}

socketley::seglog::codec built_codec(const topic_meta& t)
{
    using socketley::seglog::codec;
    const auto it = t.configs.find("compression.type");
    if (it == t.configs.end())
        return codec::none;
    const std::string& v = it->second;
    return v == "gzip" ? codec::gzip : v == "snappy" ? codec::snappy : v == "lz4" ? codec::lz4 : v == "zstd" ? codec::zstd
                                                                                                    : codec::none;
}

namespace
{
bool to_i64(std::string_view s, int64_t& v)
{
    if (s.empty())
        return false;
    auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    return ec == std::errc() && p == s.data() + s.size();
}

int64_t number_of(const topic_meta& t, const char* key, int64_t fallback)
{
    auto it = t.configs.find(key);
    int64_t v = 0;
    if (it != t.configs.end() && to_i64(it->second, v))
        return v;
    return fallback;
}

std::string escape(std::string_view s)
{
    std::string out;
    for (const char c : s)
    {
        if (c == '%' || c == ' ' || c == '\n' || c == '\t' || c == '=' || static_cast<unsigned char>(c) < 0x20)
        {
            char b[4];
            std::snprintf(b, sizeof b, "%%%02X", static_cast<unsigned char>(c));
            out += b;
        }
        else
            out += c;
    }
    return out;
}

std::string unescape(std::string_view s)
{
    std::string out;
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] == '%' && i + 2 < s.size())
        {
            unsigned v = 0;
            auto [p, ec] = std::from_chars(s.data() + i + 1, s.data() + i + 3, v, 16);
            if (ec == std::errc() && p == s.data() + i + 3)
            {
                out += static_cast<char>(v);
                i += 2;
                continue;
            }
        }
        out += s[i];
    }
    return out;
}
}   // namespace

bool parse_declared_topics(std::string_view text, std::vector<declared_topic>& out, std::string& why)
{
    std::vector<declared_topic> topics;
    size_t line_no = 0;
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        ++line_no;
        std::vector<std::string_view> w;
        for (size_t at = 0; at < line.size();)
        {
            const size_t start = line.find_first_not_of(" \t\r", at);
            if (start == std::string_view::npos || line[start] == '#')
                break;
            const size_t end = line.find_first_of(" \t\r", start);
            w.push_back(line.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start));
            at = end == std::string_view::npos ? line.size() : end;
        }
        if (w.empty())
            continue;
        const std::string at = "line " + std::to_string(line_no) + ": ";
        if (w[0] != "topic" || w.size() < 2)
            return why = at + "a line is `topic <name> [setting=value …]`", false;
        declared_topic t;
        t.name = std::string(w[1]);
        t.line = line_no;
        if (const std::string r = topic_store::name_refusal(t.name); !r.empty())
            return why = at + r, false;
        if (topic_is_daemons(t.name))
            return why = at + t.name + " is the broker's own topic", false;
        for (const auto& o : topics)
            if (o.name == t.name)
                return why = at + t.name + " is declared on line " + std::to_string(o.line) + " already", false;
        bool inbox = false;
        for (size_t i = 2; i < w.size(); ++i)
            if (w[i].starts_with("inbox="))
                inbox = true;
        for (size_t i = 2; i < w.size(); ++i)
        {
            const std::string_view word = w[i];
            const size_t eq = word.find('=');
            if (eq == std::string_view::npos)
            {
                if (word == "compact")
                    t.configs["cleanup.policy"] = "compact";
                else if (word == "delete")
                    t.remove = true;
                else
                    return why = at + "a setting is key=value, or the word compact or delete: " + std::string(word), false;
                continue;
            }
            std::string key(word.substr(0, eq));
            const std::string value(word.substr(eq + 1));
            const auto count = [&](int32_t& n, int32_t max) {
                int32_t v = 0;
                const auto r = std::from_chars(value.data(), value.data() + value.size(), v);
                if (r.ec != std::errc{} || r.ptr != value.data() + value.size() || v < 1 || v > max)
                    return why = at + key + " is a count from 1 to " + std::to_string(max), false;
                n = v;
                return true;
            };
            if (key == "partitions")
            {
                if (!count(t.partitions, 10000))
                    return false;
                continue;
            }
            if (key == "replicas")
            {
                if (!count(t.replicas, 16))
                    return false;
                continue;
            }
            if (key == "keep")
            {
                uint64_t secs = 0;
                if (value == "forever")
                    t.configs["retention.ms"] = "-1";
                else if (parse_duration_seconds(value, 1000ull * 365 * 86400, secs) != duration_parse::ok || secs < 60)
                    return why = at + "keep is how long records are kept, at least 1m, as 30d or 1y, or forever", false;
                else
                    t.configs["retention.ms"] = std::to_string(secs * 1000);
                continue;
            }
            if (inbox && !find_config_key(key) && find_config_key("inbox." + key))
                key = "inbox." + key;
            const config_key* ck = find_config_key(key);
            if (!ck)
                return why = at + "no topic setting named " + key, false;
            if (const std::string r = config_value_refusal(*ck, value); !r.empty())
                return why = at + r, false;
            t.configs[key] = value;
        }
        if (t.remove && (t.partitions || t.replicas || !t.configs.empty()))
            return why = at + "a topic to delete has no settings", false;
        topics.push_back(std::move(t));
    }
    out = std::move(topics);
    return true;
}

std::string config_value_refusal(const config_key& k, std::string_view value)
{
    int64_t v = 0;
    switch (k.type)
    {
        case config_key::number:
            if (!to_i64(value, v))
                return std::string(k.name) + " takes a whole number, not " + std::string(value);
            if (std::string_view(k.name) == "max.message.bytes" && (v < 0 || v > (1 << 30)))
                return "max.message.bytes is between 0 and 1073741824";
            if (std::string_view(k.name) == "segment.bytes" && v < 14)
                return "segment.bytes is at least 14";
            if (std::string_view(k.name) == "inbox.tolerance" && (v < 1 || v > 86400))
                return "inbox.tolerance is between 1 and 86400 seconds";
            if (std::string_view(k.name) == "min.insync.replicas" && v < 1)
                return "min.insync.replicas is at least 1";
            return {};
        case config_key::boolean:
            return value == "true" || value == "false" ? std::string() : std::string(k.name) + " is true or false";
        case config_key::policy:
            if (value == "delete" || value == "compact" || value == "compact,delete" || value == "delete,compact")
                return {};
            return "cleanup.policy is delete, compact or compact,delete";
        case config_key::text:
            if (std::string_view(k.name) == "message.timestamp.type" && value != "CreateTime" && value != "LogAppendTime")
                return "message.timestamp.type is CreateTime or LogAppendTime";
            if (std::string_view(k.name) == "compression.type" && value != "producer" && value != "uncompressed" &&
                value != "gzip" && value != "snappy" && value != "lz4" && value != "zstd")
                return "compression.type is producer, uncompressed, gzip, snappy, lz4 or zstd";
            if (std::string_view(k.name) == "validate" && !value.empty() && value != "lua")
                return "validate is lua, or empty";
            if (std::string_view(k.name) == "mirror" && !value.empty())
            {
                const size_t colon = value.find(':');
                if (colon == std::string_view::npos || colon == 0 || colon + 1 == value.size())
                    return "mirror is <source>:<topic>, a source of --replicate and its topic";
            }
            if (std::string_view(k.name) == "inbox" && !value.empty() && value != "standard" && value != "hmac")
                return "inbox is standard (Standard Webhooks) or hmac";
            if (std::string_view(k.name) == "source" && !value.empty() && !value.starts_with("http://") &&
                !value.starts_with("https://"))
            {
                // A db of this daemon by name, as every runtime names another: db://<runtime>/<collection>.
                socketley::runtime_target t;
                std::string why;
                // A storage bucket's objects under a prefix (P3): each new one's NDJSON lines, or the object whole.
                if (value.starts_with("storage://"))
                {
                    if (!socketley::parse_runtime_target(value, {socketley::kind_bit(socketley::target_kind::storage), false, 0},
                                                         t, why))
                        return "source: " + why;
                    return {};
                }
                // A sql runtime's database, and the tables whose changes are written (all of them when none).
                if (value.starts_with("sql://"))
                {
                    if (!socketley::parse_runtime_target(value, {socketley::kind_bit(socketley::target_kind::sql), false, 0},
                                                         t, why))
                        return "source: " + why;
                    std::vector<std::pair<std::string, std::string>> tables;
                    if (!socketley::sql::feed_tables_of(t.detail, tables, why))
                        return "source: " + why;
                    return {};
                }
                if (!value.starts_with("db://"))
                    return "source is db://<runtime>/<collection>, sql://<runtime>/<database>[/<schema.table>,...], "
                           "storage://<runtime>/<bucket>[/<prefix>], or a db's address, http:// or https://";
                if (!socketley::parse_runtime_target(value, {socketley::kind_bit(socketley::target_kind::db), false, 0}, t,
                                                     why))
                    return "source: " + why;
                if (!t.detail.empty())
                    return "source names a collection, not a document: db://<runtime>/<collection>";
            }
            if (std::string_view(k.name) == "source.key" && !value.empty() && value.front() != '/')
                return "source.key is the absolute path of a file holding a key of the db";
            if (std::string_view(k.name) == "inbox.encoding" && value != "hex" && value != "base64")
                return "inbox.encoding is hex or base64";
            return {};
        case config_key::list:
            return {};
    }
    return {};
}

std::string config_value(const topic_meta& t, const broker_defaults& d, const config_key& k)
{
    if (auto it = t.configs.find(k.name); it != t.configs.end())
        return it->second;
    const std::string_view n = k.name;
    if (n == "retention.ms")
        return std::to_string(d.retention_ms);
    if (n == "retention.bytes")
        return std::to_string(d.retention_bytes);
    if (n == "segment.bytes")
        return std::to_string(d.segment_bytes);
    if (t.internal && n == "cleanup.policy")
        return "compact";
    return k.fallback;
}

bool tiered(const topic_meta& t)
{
    const auto it = t.configs.find("remote.storage.enable");
    return it != t.configs.end() && it->second == "true" && !t.internal && !compacted(t);
}

seglog::options log_options(const topic_meta& t, const broker_defaults& d)
{
    seglog::options o;
    o.segment_bytes = static_cast<uint64_t>(std::max<int64_t>(1 << 14, number_of(t, "segment.bytes", d.segment_bytes)));
    o.segment_ms = number_of(t, "segment.ms", 7ll * 86400 * 1000);
    o.index_interval = static_cast<uint32_t>(std::clamp<int64_t>(number_of(t, "index.interval.bytes", 4096), 1, 1 << 30));
    o.retention_ms = number_of(t, "retention.ms", d.retention_ms);
    o.retention_bytes = number_of(t, "retention.bytes", d.retention_bytes);
    o.delete_delay_ms = number_of(t, "file.delete.delay.ms", 60000);
    o.sync = d.sync;
    o.flush_ms = d.flush_ms;
    // flush.messages=1 is Kafka's way of asking every batch synced, which is what `always` does.
    if (number_of(t, "flush.messages", INT64_MAX) == 1)
        o.sync = seglog::sync_policy::always;
    if (const int64_t ms = number_of(t, "flush.ms", INT64_MAX); ms < INT64_MAX && o.sync == seglog::sync_policy::never)
    {
        o.sync = seglog::sync_policy::interval;
        o.flush_ms = ms;
    }
    // A tiered topic keeps on the disk what local.retention.* say (-2: the whole retention), the bucket the rest.
    if (tiered(t))
    {
        if (const int64_t ms = number_of(t, "local.retention.ms", -2); ms != -2)
            o.retention_ms = ms < 0 ? o.retention_ms : std::min(ms, o.retention_ms < 0 ? INT64_MAX : o.retention_ms);
        if (const int64_t b = number_of(t, "local.retention.bytes", -2); b != -2)
            o.retention_bytes = b < 0 ? o.retention_bytes : std::min(b, o.retention_bytes < 0 ? INT64_MAX : o.retention_bytes);
    }
    if (t.internal)
    {
        o.retention_ms = -1;
        o.retention_bytes = -1;
    }
    if (auto it = t.configs.find("cleanup.policy"); it != t.configs.end() && it->second.find("delete") == std::string::npos)
    {
        o.retention_ms = -1;
        o.retention_bytes = -1;
    }
    return o;
}

int32_t max_message_bytes(const topic_meta& t)
{
    return static_cast<int32_t>(std::clamp<int64_t>(number_of(t, "max.message.bytes", 1048588), 0, 1 << 30));
}

bool compacted(const topic_meta& t)
{
    auto it = t.configs.find("cleanup.policy");
    return t.internal || (it != t.configs.end() && it->second.find("compact") != std::string::npos);
}

bool log_append_time(const topic_meta& t)
{
    auto it = t.configs.find("message.timestamp.type");
    return it != t.configs.end() && it->second == "LogAppendTime";
}

// ─── the file ───────────────────────────────────────────────────────────────

std::string topic_store::name_refusal(std::string_view name)
{
    if (name.empty())
        return "a topic name cannot be empty";
    if (name == "." || name == "..")
        return "a topic name cannot be \".\" or \"..\"";
    if (name.size() > 249)
        return "a topic name is at most 249 characters";
    for (const char c : name)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return "a topic name is made of ASCII letters, digits, '.', '_' and '-'";
    return {};
}

socketley::kafka::uuid topic_store::new_id()
{
    // Kafka's rules for a new id (shared/util/uuid.h): version 4, never a reserved one, never a leading '-'.
    return socketley::uuid::kafka_random();
}

std::string topic_store::id_text(const socketley::kafka::uuid& id)
{
    return socketley::hex_encode(id.data(), id.size());
}

std::string topic_store::id_base64(const socketley::kafka::uuid& id)
{
    return socketley::uuid::base64url(id);
}

bool topic_store::parse_line(std::string_view line, topic_meta& t)
{
    std::vector<std::string_view> f;
    for (size_t i = 0; i < line.size();)
    {
        const size_t sp = line.find(' ', i);
        const size_t e = sp == std::string_view::npos ? line.size() : sp;
        if (e > i)
            f.push_back(line.substr(i, e - i));
        i = e + 1;
    }
    if (f.size() < 4 || f[0] != "topic")
        return false;
    t = topic_meta{};
    t.name = unescape(f[1]);
    if (f[2].size() == 32)
        for (size_t i = 0; i < 16; ++i)
        {
            unsigned v = 0;
            std::from_chars(f[2].data() + i * 2, f[2].data() + i * 2 + 2, v, 16);
            t.id[i] = static_cast<uint8_t>(v);
        }
    for (size_t i = 0; i < f[3].size();)
    {
        const size_t c = f[3].find(',', i);
        const size_t e = c == std::string_view::npos ? f[3].size() : c;
        int32_t o = 0;
        std::from_chars(f[3].data() + i, f[3].data() + e, o);
        t.owners.push_back(o);
        i = e + 1;
    }
    // '@' words are the cluster's: @r= replicas, @i= in-sync replicas, @e= leader epochs, @a= and @x= the replicas a
    // reassignment adds and removes, a partition each split by '/', its brokers by '.'.
    const auto lists = [](std::string_view v) {
        std::vector<std::vector<int32_t>> out;
        for (size_t i = 0; i <= v.size();)
        {
            const size_t slash = std::min(v.find('/', i), v.size());
            std::vector<int32_t> one;
            for (size_t j = i; j < slash;)
            {
                const size_t dot = std::min(v.find('.', j), slash);
                int32_t b = 0;
                std::from_chars(v.data() + j, v.data() + dot, b);
                one.push_back(b);
                j = dot + 1;
            }
            out.push_back(std::move(one));
            i = slash + 1;
        }
        return out;
    };
    for (size_t i = 4; i < f.size(); ++i)
    {
        if (f[i] == "internal")
        {
            t.internal = true;
            continue;
        }
        if (f[i].starts_with("@r="))
        {
            t.replicas = lists(f[i].substr(3));
            continue;
        }
        if (f[i].starts_with("@i="))
        {
            t.isr = lists(f[i].substr(3));
            continue;
        }
        if (f[i].starts_with("@a="))
        {
            t.adding = lists(f[i].substr(3));
            continue;
        }
        if (f[i].starts_with("@l="))
        {
            t.elr = lists(f[i].substr(3));
            continue;
        }
        if (f[i].starts_with("@x="))
        {
            t.removing = lists(f[i].substr(3));
            continue;
        }
        if (f[i].starts_with("@e="))
        {
            for (const auto& one : lists(f[i].substr(3)))
                t.epochs.push_back(one.empty() ? 0 : one.front());
            continue;
        }
        const size_t eq = f[i].find('=');
        if (eq == std::string_view::npos)
            continue;
        t.configs[unescape(f[i].substr(0, eq))] = unescape(f[i].substr(eq + 1));
    }
    return true;
}

void update_elr(topic_meta& t, size_t p, const std::vector<int32_t>& before, const std::vector<int32_t>& after)
{
    const auto has = [](const std::vector<int32_t>& v, int32_t b) { return std::find(v.begin(), v.end(), b) != v.end(); };
    std::vector<int32_t> elr;
    if (static_cast<int64_t>(after.size()) < min_insync(t))
    {
        for (const int32_t r : elr_of(t, p))
            if (!has(after, r))
                elr.push_back(r);
        for (const int32_t r : before)
            if (!has(after, r) && !has(elr, r))
                elr.push_back(r);
    }
    if (elr.empty() && p >= t.elr.size())
        return;
    t.elr.resize(t.owners.size());
    t.elr[p] = std::move(elr);
}

std::string topic_store::line_of(const topic_meta& t)
{
    std::string out = "topic " + escape(t.name) + " " + id_text(t.id) + " ";
    for (size_t i = 0; i < t.owners.size(); ++i)
        out += (i ? "," : "") + std::to_string(t.owners[i]);
    if (t.internal)
        out += " internal";
    const auto lists = [&](const char* key, const std::vector<std::vector<int32_t>>& v) {
        out += std::string(" ") + key;
        for (size_t p = 0; p < v.size(); ++p)
        {
            out += p ? "/" : "";
            for (size_t j = 0; j < v[p].size(); ++j)
                out += (j ? "." : "") + std::to_string(v[p][j]);
        }
    };
    if (!t.replicas.empty())
        lists("@r=", t.replicas);
    if (!t.isr.empty())
        lists("@i=", t.isr);
    if (std::any_of(t.adding.begin(), t.adding.end(), [](const auto& v) { return !v.empty(); }))
        lists("@a=", t.adding);
    if (std::any_of(t.removing.begin(), t.removing.end(), [](const auto& v) { return !v.empty(); }))
        lists("@x=", t.removing);
    if (std::any_of(t.elr.begin(), t.elr.end(), [](const auto& v) { return !v.empty(); }))
        lists("@l=", t.elr);
    if (!t.epochs.empty())
    {
        out += " @e=";
        for (size_t p = 0; p < t.epochs.size(); ++p)
            out += (p ? "/" : "") + std::to_string(t.epochs[p]);
    }
    for (const auto& [k, v] : t.configs)
        out += " " + escape(k) + "=" + escape(v);
    return out;
}

bool topic_store::load(const std::string& path, std::string& why)
{
    m_path = path;
    m_topics.clear();
    m_broker.clear();
    m_generation = next_generation();
    std::string text;
    if (!socketley::read_file(path, text))
    {
        if (errno == ENOENT)
            return true;
        why = path + ": " + std::strerror(errno);
        return false;
    }
    size_t at = 0;
    while (at < text.size())
    {
        size_t nl = text.find('\n', at);
        if (nl == std::string::npos)
            nl = text.size();
        std::string_view line(text.data() + at, nl - at);
        at = nl + 1;
        if (line.starts_with("broker "))
        {
            const std::string_view kv = line.substr(7);
            if (const size_t eq = kv.find('='); eq != std::string_view::npos && eq > 0)
                m_broker[std::string(kv.substr(0, eq))] = std::string(kv.substr(eq + 1));
            continue;
        }
        topic_meta t;
        if (parse_line(line, t))
        {
            std::string n = t.name;
            m_topics[n] = std::move(t);
        }
    }
    return true;
}

bool topic_store::save(std::string& why, socketley::durability sync) const
{
    std::string out;
    for (const auto& [name, t] : m_topics)
        out += line_of(t) + "\n";
    for (const auto& [k, v] : m_broker)
        out += "broker " + k + "=" + v + "\n";
    return socketley::replace_file(m_path, out, sync, &why);
}

const topic_meta* topic_store::find(std::string_view name) const
{
    auto it = m_topics.find(std::string(name));
    return it == m_topics.end() ? nullptr : &it->second;
}

const topic_meta* topic_store::find(const socketley::kafka::uuid& id) const
{
    for (const auto& [n, t] : m_topics)
        if (t.id == id)
            return &t;
    return nullptr;
}

topic_meta* topic_store::find_mut(std::string_view name)
{
    auto it = m_topics.find(std::string(name));
    return it == m_topics.end() ? nullptr : &it->second;
}

// ─── __consumer_offsets records ─────────────────────────────────────────────

namespace
{
void put16(std::string& o, int16_t v)
{
    o += static_cast<char>(static_cast<uint16_t>(v) >> 8);
    o += static_cast<char>(v & 0xff);
}
void put32(std::string& o, int32_t v)
{
    for (int i = 3; i >= 0; --i)
        o += static_cast<char>((static_cast<uint32_t>(v) >> (8 * i)) & 0xff);
}
void put64(std::string& o, int64_t v)
{
    for (int i = 7; i >= 0; --i)
        o += static_cast<char>((static_cast<uint64_t>(v) >> (8 * i)) & 0xff);
}
void put_str(std::string& o, std::string_view s)
{
    put16(o, static_cast<int16_t>(s.size()));
    o.append(s);
}
}   // namespace

std::string offset_key(std::string_view group, std::string_view topic, int32_t partition)
{
    std::string o;
    put16(o, 1);
    put_str(o, group);
    put_str(o, topic);
    put32(o, partition);
    return o;
}

std::string offset_value(int64_t offset, int32_t leader_epoch, std::string_view metadata, int64_t commit_ms)
{
    std::string o;
    put16(o, 3);
    put64(o, offset);
    put32(o, leader_epoch);
    put_str(o, metadata);
    put64(o, commit_ms);
    return o;
}

bool parse_offset_key(std::string_view key, std::string& group, std::string& topic, int32_t& partition)
{
    socketley::kafka::reader r(key);
    const int16_t v = r.i16();
    if (v != 0 && v != 1)
        return false;
    group = std::string(r.string_nn());
    topic = std::string(r.string_nn());
    partition = r.i32();
    return r.ok();
}

bool parse_offset_value(std::string_view value, int64_t& offset, int32_t& leader_epoch, std::string& metadata,
                        int64_t& commit_ms)
{
    socketley::kafka::reader r(value);
    const int16_t v = r.i16();
    if (v < 0 || v > 4)
        return false;
    offset = r.i64();
    leader_epoch = v >= 3 ? r.i32() : -1;
    metadata = std::string(r.string_nn());
    commit_ms = r.i64();
    return r.ok();
}

}   // namespace socketley::stream
