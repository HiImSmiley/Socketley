#include "stream_cdc.h"

#include <charconv>

#include "../../shared/json/json_escape.h"
#include "../../shared/sql/pg_types.h"
#include "../../shared/util/version.h"

namespace socketley::stream
{

namespace json = socketley::json;
namespace sq = socketley::sql;

namespace
{

// Debezium's source block of its Postgres connector, field for field.
constexpr std::string_view source_schema =
    "{\"type\":\"struct\",\"fields\":[{\"type\":\"string\",\"optional\":false,\"field\":\"version\"},{\"type\":\"string\","
    "\"optional\":false,\"field\":\"connector\"},{\"type\":\"string\",\"optional\":false,\"field\":\"name\"},{\"type\":"
    "\"int64\",\"optional\":false,\"field\":\"ts_ms\"},{\"type\":\"string\",\"optional\":true,\"name\":\"io.debezium.data."
    "Enum\",\"version\":1,\"parameters\":{\"allowed\":\"true,first,first_in_data_collection,last_in_data_collection,last,"
    "false,incremental\"},\"default\":\"false\",\"field\":\"snapshot\"},{\"type\":\"string\",\"optional\":false,\"field\":"
    "\"db\"},{\"type\":\"string\",\"optional\":true,\"field\":\"sequence\"},{\"type\":\"int64\",\"optional\":true,\"field\":"
    "\"ts_us\"},{\"type\":\"int64\",\"optional\":true,\"field\":\"ts_ns\"},{\"type\":\"string\",\"optional\":false,\"field\":"
    "\"schema\"},{\"type\":\"string\",\"optional\":false,\"field\":\"table\"},{\"type\":\"int64\",\"optional\":true,\"field\":"
    "\"txId\"},{\"type\":\"int64\",\"optional\":true,\"field\":\"lsn\"},{\"type\":\"int64\",\"optional\":true,\"field\":"
    "\"xmin\"},{\"type\":\"string\",\"optional\":true,\"field\":\"origin\"},{\"type\":\"int64\",\"optional\":true,\"field\":"
    "\"origin_lsn\"}],\"optional\":false,\"name\":\"io.debezium.connector.postgresql.Source\",\"version\":1,\"field\":"
    "\"source\"}";

constexpr std::string_view transaction_schema =
    "{\"type\":\"struct\",\"fields\":[{\"type\":\"string\",\"optional\":false,\"field\":\"id\"},{\"type\":\"int64\","
    "\"optional\":false,\"field\":\"total_order\"},{\"type\":\"int64\",\"optional\":false,\"field\":"
    "\"data_collection_order\"}],\"optional\":true,\"name\":\"event.block\",\"version\":1,\"field\":\"transaction\"}";

uint64_t u64_of(std::string_view s)
{
    uint64_t v = 0;
    std::from_chars(s.data(), s.data() + s.size(), v);
    return v;
}

// The row's object as the connector's Value struct holds it: every column, and where the side has no value the
// column's default (JsonConverter's replace.null.with.default) or a NOT NULL column's zero (the connector's fallback).
void row_into(const std::vector<sq::change_column>& cols, const std::vector<std::string>& instead_of_null,
              const json::jvalue& side, bool keys, std::string& out)
{
    out += '{';
    bool first = true;
    for (size_t i = 0; i < cols.size(); ++i)
    {
        const auto& c = cols[i];
        if (keys && !c.key)
            continue;
        if (!first)
            out += ',';
        first = false;
        json::quote_into(out, c.name);
        out += ':';
        const json::jvalue* v = side.k == json::jvalue::kind::object ? json::member(side, c.name) : nullptr;
        if (v && v->k != json::jvalue::kind::null)
            sq::pg::debezium_value(c.type_oid, c.typmod, *v, out);
        else if (i < instead_of_null.size() && !instead_of_null[i].empty())
            out += instead_of_null[i];
        else
            out += "null";
    }
    out += '}';
}

bool has_key(const std::vector<sq::change_column>& cols)
{
    for (const auto& c : cols)
        if (c.key)
            return true;
    return false;
}

}   // namespace

sql_cdc_reader::sql_cdc_reader(std::optional<std::pair<uint64_t, uint32_t>> at, bool rows)
    : m_rows(rows), m_since(at ? at->first : 0), m_skip(at ? at->second : 0), m_fresh(!at)
{
}

void sql_cdc_reader::row(const sq::change_record& r, std::vector<db_change>& out)
{
    // The key's values in its columns' order, as the line's key object holds them; none for a table without one.
    const auto id_of = [&] {
        std::string id;
        if (r.key.k == json::jvalue::kind::object)
            for (const auto& [name, v] : r.key.members)
            {
                if (!id.empty())
                    id += '-';
                if (v.k == json::jvalue::kind::string)
                    id += v.s;
                else
                    json::write_into(id, v);
            }
        return id;
    };
    const auto put = [&](const json::jvalue& side, bool del) {
        db_change c;
        c.snapshot = r.o == sq::change::op::snapshot;
        c.del = del;
        c.id = id_of();
        if (!del)
            json::write_into(c.doc, side);
        // A row without a key has no document to be.
        if (!c.id.empty())
            out.push_back(std::move(c));
    };
    switch (r.o)
    {
    case sq::change::op::insert:
    case sq::change::op::snapshot: put(r.after, false); return;
    case sq::change::op::remove: put(r.before, true); return;
    case sq::change::op::truncate:
    {
        db_change c;
        c.truncate = true;
        out.push_back(std::move(c));
        return;
    }
    case sq::change::op::update:
    {
        // The key carried the new row's; a before with another key is the old row's, gone.
        if (r.before.k == json::jvalue::kind::object)
        {
            json::jvalue old_key;
            old_key.k = json::jvalue::kind::object;
            for (const auto& [name, v] : r.key.members)
                if (const json::jvalue* b = json::member(r.before, name))
                    old_key.members.emplace_back(name, *b);
            if (old_key.members.size() == r.key.members.size() && !old_key.members.empty())
            {
                std::string was, now;
                json::write_into(was, old_key);
                json::write_into(now, r.key);
                if (was != now)
                {
                    sq::change_record gone;
                    gone.o = sq::change::op::remove;
                    gone.key = old_key;
                    gone.before = r.before;
                    row(gone, out);
                }
            }
        }
        put(r.after, false);
        return;
    }
    default: return;
    }
}

std::string sql_cdc_reader::query(std::string_view db, std::string_view tables) const
{
    std::string q = "{\"cdc\":{\"db\":";
    json::quote_into(q, db);
    if (!tables.empty())
    {
        q += ",\"table\":";
        json::quote_into(q, tables);
    }
    if (!m_after.empty())
    {
        q += ",\"after\":";
        json::quote_into(q, m_after);
        q += ",\"at\":" + std::to_string(m_at);
    }
    else if (!m_fresh)
        q += ",\"since\":\"" + std::to_string(m_since) + "\",\"skip\":" + std::to_string(m_skip);
    q += ",\"limit\":500}}";
    return q;
}

sql_cdc_reader::table* sql_cdc_reader::table_of(const sq::change_record& r, std::string_view server)
{
    const std::string name = r.schema + "." + r.table;
    auto it = m_tables.find(name);
    if (!r.columns.empty())
    {
        if (it == m_tables.end())
            it = m_tables.emplace(name, table{}).first;
        it->second.columns = r.columns;
        it->second.server.clear();
    }
    if (it == m_tables.end())
        return nullptr;
    table& t = it->second;
    if (t.server != server)
    {
        // The schemas as the connector names them, <topic.prefix>.<schema>.<table>.Key/.Value/.Envelope.
        t.server = server;
        const std::string base = std::string(server) + "." + name;
        std::vector<std::string> defaults;
        t.instead_of_null.clear();
        for (const auto& c : t.columns)
        {
            defaults.push_back(sq::pg::debezium_default(c.type_oid, c.typmod, c.default_json, c.default_expr));
            t.instead_of_null.push_back(!defaults.back().empty() ? defaults.back()
                                        : c.not_null             ? sq::pg::debezium_zero(c.type_oid, c.typmod)
                                                                 : std::string());
        }
        t.key_schema = "{\"type\":\"struct\",\"fields\":[";
        bool first = true;
        for (size_t i = 0; i < t.columns.size(); ++i)
            if (const auto& c = t.columns[i]; c.key)
            {
                if (!first)
                    t.key_schema += ',';
                first = false;
                sq::pg::connect_field(c.type_oid, c.typmod, false, c.name, t.key_schema, defaults[i]);
            }
        t.key_schema += "],\"optional\":false,\"name\":";
        json::quote_into(t.key_schema, base + ".Key");
        t.key_schema += '}';
        std::string row = "{\"type\":\"struct\",\"fields\":[";
        for (size_t i = 0; i < t.columns.size(); ++i)
        {
            if (i)
                row += ',';
            sq::pg::connect_field(t.columns[i].type_oid, t.columns[i].typmod, !t.columns[i].not_null, t.columns[i].name,
                                  row, defaults[i]);
        }
        row += "],\"optional\":true,\"name\":";
        json::quote_into(row, base + ".Value");
        t.value_schema = "{\"type\":\"struct\",\"fields\":[";
        t.value_schema += row + ",\"field\":\"before\"},";
        t.value_schema += row + ",\"field\":\"after\"},";
        t.value_schema += source_schema;
        t.value_schema += ',';
        t.value_schema += transaction_schema;
        t.value_schema += ",{\"type\":\"string\",\"optional\":false,\"field\":\"op\"},{\"type\":\"int64\",\"optional\":"
                          "true,\"field\":\"ts_ms\"},{\"type\":\"int64\",\"optional\":true,\"field\":\"ts_us\"},{\"type\":"
                          "\"int64\",\"optional\":true,\"field\":\"ts_ns\"}],\"optional\":false,\"name\":";
        json::quote_into(t.value_schema, base + ".Envelope");
        t.value_schema += ",\"version\":2}";
    }
    return &t;
}

void sql_cdc_reader::record(const sq::change_record& r, std::string_view server, bool schemas, int64_t now_ms,
                            std::vector<db_change>& out)
{
    table* t = table_of(r, server);
    if (!t)
        return;
    const bool keyed = has_key(t->columns);
    const char* snapshot = "false";
    if (r.o == sq::change::op::snapshot)
    {
        snapshot = m_first ? "first" : "true";
        m_first = false;
    }
    const auto put = [&](char op, const json::jvalue* before, const json::jvalue* after, bool del) {
        db_change c;
        c.rendered = true;
        c.del = del;
        c.snapshot = r.o == sq::change::op::snapshot;
        c.key_null = !keyed || op == 't';
        std::string key;
        if (!c.key_null)
            row_into(t->columns, t->instead_of_null, after ? *after : *before, true, key);
        std::string env = "{\"before\":";
        if (before)
            row_into(t->columns, t->instead_of_null, *before, false, env);
        else
            env += "null";
        env += ",\"after\":";
        if (after)
            row_into(t->columns, t->instead_of_null, *after, false, env);
        else
            env += "null";
        const int64_t commit_ms = r.ts_us / 1000;
        env += ",\"source\":{\"version\":\"" SOCKETLEY_VERSION "\",\"connector\":\"postgresql\",\"name\":";
        json::quote_into(env, server);
        env += ",\"ts_ms\":" + std::to_string(commit_ms) + ",\"snapshot\":\"";
        env += snapshot;
        env += "\",\"db\":";
        json::quote_into(env, r.db);
        // The connector's [last commit's LSN, this change's]; the commit's position stands for both here.
        env += ",\"sequence\":";
        json::quote_into(env, "[" + (m_last_commit ? "\"" + std::to_string(m_last_commit) + "\"" : std::string("null")) +
                                  ",\"" + r.pos + "\"]");
        env += ",\"ts_us\":" + std::to_string(r.ts_us) + ",\"ts_ns\":" + std::to_string(r.ts_us * 1000) + ",\"schema\":";
        json::quote_into(env, r.schema);
        env += ",\"table\":";
        json::quote_into(env, r.table);
        env += ",\"txId\":" + std::to_string(r.xid) + ",\"lsn\":" + std::to_string(u64_of(r.pos)) +
               ",\"xmin\":null,\"origin\":null,\"origin_lsn\":null},\"transaction\":null,\"op\":\"";
        env += op;
        env += "\",\"ts_ms\":" + std::to_string(now_ms) + ",\"ts_us\":" + std::to_string(now_ms * 1000) +
               ",\"ts_ns\":" + std::to_string(now_ms * 1000000) + "}";
        if (schemas)
        {
            if (!c.key_null)
                c.id = "{\"schema\":" + t->key_schema + ",\"payload\":" + key + "}";
            c.doc = "{\"schema\":" + t->value_schema + ",\"payload\":" + env + "}";
        }
        else
        {
            c.id = std::move(key);
            c.doc = std::move(env);
        }
        out.push_back(std::move(c));
    };
    const bool has_before = r.before.k == json::jvalue::kind::object;
    switch (r.o)
    {
    case sq::change::op::insert:
    case sq::change::op::snapshot: put(r.o == sq::change::op::insert ? 'c' : 'r', nullptr, &r.after, false); return;
    case sq::change::op::remove: put('d', &r.before, nullptr, true); return;
    case sq::change::op::truncate: put('t', nullptr, nullptr, false); return;
    case sq::change::op::update:
    {
        // A key that moved is the old key's delete, its tombstone and the new key's create, as the connector writes it.
        if (keyed && has_before)
        {
            std::string was, now;
            row_into(t->columns, t->instead_of_null, r.before, true, was);
            row_into(t->columns, t->instead_of_null, r.after, true, now);
            if (was != now)
            {
                put('d', &r.before, nullptr, true);
                put('c', nullptr, &r.after, false);
                return;
            }
        }
        // A before with the key unchanged is REPLICA IDENTITY FULL's whole old row; DEFAULT gives none.
        put('u', has_before ? &r.before : nullptr, &r.after, false);
        return;
    }
    default: return;
    }
}

void sql_cdc_reader::take(const json::jvalue& body, std::string_view server, bool schemas, int64_t now_ms,
                          std::vector<db_change>& out, std::string& why)
{
    m_reset_seen = false;
    const json::jvalue* events = json::member(body, "events");
    if (events && events->k == json::jvalue::kind::array)
        for (const auto& e : events->items)
        {
            const std::string_view name = json::string_of(e, "event");
            const uint64_t id = u64_of(json::string_of(e, "id"));
            if (name == "reset")
            {
                // The feed holds nothing from where this stood: the tables come again, as a snapshot.
                m_snapshot = true;
                m_first = true;
                m_reset_seen = true;
                continue;
            }
            if (name == "synced")
            {
                m_snapshot = false;
                m_fresh = false;
                m_since = id;
                m_skip = 0;
                db_change c;
                c.synced = true;
                c.seq = id;
                out.push_back(std::move(c));
                continue;
            }
            const json::jvalue* data = json::member(e, "data");
            sq::change_record r;
            if (!data || !sq::read_json(*data, r, why))
                continue;
            if (m_rows)
                row(r, out);
            else
                record(r, server, schemas, now_ms, out);
            if (const json::jvalue* last = json::member(e, "last"); last && last->k == json::jvalue::kind::boolean && last->b)
                m_last_commit = id;
        }
    const json::jvalue* next = json::member(body, "next");
    const json::jvalue* more = next ? json::member(*next, "more") : nullptr;
    m_more = more && more->k == json::jvalue::kind::boolean && more->b;
    if (const std::string_view after = next ? json::string_of(*next, "after") : std::string_view(); !after.empty())
    {
        m_after = std::string(after);
        m_at = static_cast<uint64_t>(json::int_of(*next, "at"));
        m_more = true;
        return;
    }
    m_after.clear();
    if (!next || m_snapshot)
        return;
    const uint64_t since = u64_of(json::string_of(*next, "since"));
    const uint32_t skip = static_cast<uint32_t>(json::int_of(*next, "skip"));
    if (!m_fresh && since == m_since && skip == m_skip)
        return;
    // The page's end, reached once its records are written: where a restart goes on from.
    m_fresh = false;
    m_since = since;
    m_skip = skip;
    db_change c;
    c.synced = true;
    c.seq = since;
    c.skip = skip;
    out.push_back(std::move(c));
}

}   // namespace socketley::stream
