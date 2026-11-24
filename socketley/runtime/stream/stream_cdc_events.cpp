#include "stream_cdc.h"

#include <algorithm>
#include <cctype>
#include <charconv>

#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/version.h"

namespace socketley::stream
{

namespace json = socketley::json;

namespace
{

// The db's name in the schemas' names: its address without the scheme, up to the first '/', in the characters a
// Connect schema name takes (db://shop/orders: shop; http://10.0.0.5:8080: 10.0.0.5_8080).
std::string schema_db(std::string_view db)
{
    if (const size_t at = db.find("://"); at != std::string_view::npos)
        db.remove_prefix(at + 3);
    db = db.substr(0, db.find('/'));
    std::string out;
    for (const char ch : db)
        out += (std::isalnum(static_cast<unsigned char>(ch)) || ch == '.' || ch == '_' || ch == '-') ? ch : '_';
    return out.empty() ? std::string("db") : out;
}

// The envelope's schema as Kafka Connect's JsonConverter writes one (schemas.enable): a struct named
// <db>.<collection>.Envelope, before and after Json strings, MongoDB's optional updateDescription (always null here:
// a change is the whole document), Debezium's source struct, op and ts_ms.
void envelope_schema(std::string& out, std::string_view db, std::string_view collection)
{
    const auto field = [&](const char* name, const char* type, bool optional, const char* logical = nullptr) {
        out += "{\"field\":\"";
        out += name;
        out += "\",\"type\":\"";
        out += type;
        out += "\",\"optional\":";
        out += optional ? "true" : "false";
        if (logical)
        {
            out += ",\"name\":\"";
            out += logical;
            out += "\",\"version\":1";
        }
        out += "}";
    };
    std::string name = schema_db(db);
    name += ".";
    name += collection;
    out += "{\"type\":\"struct\",\"optional\":false,\"name\":";
    json::quote_into(out, name + ".Envelope");
    out += ",\"fields\":[";
    field("before", "string", true, "io.debezium.data.Json");
    out += ",";
    field("after", "string", true, "io.debezium.data.Json");
    // As Debezium's MongoDB connector's change events have it, so its ExtractNewDocumentState finds the field.
    out += ",{\"field\":\"updateDescription\",\"type\":\"struct\",\"optional\":true,"
           "\"name\":\"io.debezium.connector.mongodb.changestream.updatedescription\",\"version\":1,\"fields\":["
           "{\"field\":\"removedFields\",\"type\":\"array\",\"items\":{\"type\":\"string\",\"optional\":false},"
           "\"optional\":true},"
           "{\"field\":\"updatedFields\",\"type\":\"string\",\"optional\":true,\"name\":\"io.debezium.data.Json\","
           "\"version\":1},"
           "{\"field\":\"truncatedArrays\",\"type\":\"array\",\"items\":{\"type\":\"struct\",\"optional\":false,"
           "\"fields\":[{\"field\":\"field\",\"type\":\"string\",\"optional\":false},"
           "{\"field\":\"size\",\"type\":\"int32\",\"optional\":false}]},\"optional\":true}]}";
    out += ",{\"field\":\"source\",\"type\":\"struct\",\"optional\":false,\"name\":\"io.debezium.connector.socketley.Source\","
           "\"fields\":[";
    field("version", "string", false);
    out += ",";
    field("connector", "string", false);
    out += ",";
    field("name", "string", false);
    out += ",";
    field("ts_ms", "int64", false);
    out += ",";
    field("db", "string", false);
    out += ",";
    field("collection", "string", false);
    out += ",";
    field("snapshot", "string", true);
    out += ",";
    field("seq", "int64", false);
    out += ",";
    field("owner", "string", true);
    out += "]},";
    field("op", "string", false);
    out += ",";
    field("ts_ms", "int64", true);
    out += "]}";
}

}   // namespace

void debezium_record(const db_change& c, std::string_view db, std::string_view server, std::string_view collection,
                     int64_t now_ms, bool schemas, std::string& key, std::string& value)
{
    const std::string_view logical = server.empty() ? db : server;
    // With schemas a document goes as a string of JSON (io.debezium.data.Json): the schema of a struct could not say
    // what a schemaless db's documents hold.
    const auto doc = [&](const std::string& d) {
        if (d.empty())
            return std::string("null");
        if (!schemas)
            return d;
        std::string q;
        json::quote_into(q, d);
        return q;
    };
    std::string id = "{\"id\":";
    json::quote_into(id, c.id);
    id += "}";
    // A document's first version is its creation; a later one an update; a snapshot's every one is read.
    const char* op = c.del ? "d" : c.snapshot ? "r" : c.version <= 1 ? "c" : "u";
    std::string env = "{\"before\":";
    env += doc(c.before);
    env += ",\"after\":";
    env += c.del ? std::string("null") : doc(c.doc);
    if (schemas)
        env += ",\"updateDescription\":null";
    env += ",\"source\":{\"version\":\"" SOCKETLEY_VERSION "\",\"connector\":\"socketley-db\",\"name\":";
    json::quote_into(env, logical);
    env += ",\"ts_ms\":" + std::to_string(now_ms) + ",\"db\":";
    json::quote_into(env, db);
    env += ",\"collection\":";
    json::quote_into(env, collection);
    env += ",\"snapshot\":";
    env += c.snapshot ? "\"true\"" : "\"false\"";
    env += ",\"seq\":" + std::to_string(c.seq) + ",\"owner\":";
    json::quote_into(env, c.owner);
    env += "},\"op\":\"";
    env += op;
    env += "\",\"ts_ms\":" + std::to_string(now_ms) + "}";
    if (!schemas)
    {
        key = std::move(id);
        value = std::move(env);
        return;
    }
    std::string name = schema_db(logical);
    name += ".";
    name += collection;
    key = "{\"schema\":{\"type\":\"struct\",\"optional\":false,\"name\":";
    json::quote_into(key, name + ".Key");
    // The id as JSON text, as Debezium's MongoDB connector writes a document's _id in its key ("\"o5\""), which its
    // ExtractNewDocumentState parses back.
    std::string id_json;
    json::quote_into(id_json, c.id);
    key += ",\"fields\":[{\"field\":\"id\",\"type\":\"string\",\"optional\":false}]},\"payload\":{\"id\":";
    json::quote_into(key, id_json);
    key += "}}";
    value = "{\"schema\":";
    envelope_schema(value, logical, collection);
    value += ",\"payload\":";
    value += env;
    value += "}";
}

cdc_reader::cdc_reader(std::string collection, std::optional<uint64_t> since)
    : m_collection(std::move(collection)), m_since(since.value_or(0)), m_fresh(!since)
{
}

std::string cdc_reader::since_query() const
{
    return m_fresh ? std::string("18446744073709551615") : std::to_string(m_since);
}

void cdc_reader::synced(uint64_t at, std::vector<db_change>& out)
{
    // The copy is whole: the topic stands at `at`, and what comes after it is a change.
    m_snapshot = false;
    m_fresh = false;
    m_since = std::max(m_since, at);
    db_change c;
    c.seq = at;
    c.synced = true;
    out.push_back(std::move(c));
}

void cdc_reader::take(const socketley::http::sse::received& ev, std::vector<db_change>& out)
{
    uint64_t id = 0;
    std::from_chars(ev.id.data(), ev.id.data() + ev.id.size(), id);
    if (ev.name == "reset")
    {
        // The db holds no history from where this stood: everything comes again, as a snapshot.
        m_snapshot = true;
        m_reset_at = id;
        return;
    }
    if (ev.name == "synced")
        return synced(id, out);
    if (ev.name != "put" && ev.name != "delete")
        return;
    // A db with nothing to copy sends no synced; its first change after the reset ends the copy.
    if (m_snapshot && id > m_reset_at)
        synced(m_reset_at, out);
    json::jvalue v;
    const bool ours = json::json_reader(ev.data).document(v) && json::string_of(v, "collection") == m_collection;
    if (!m_snapshot)
        m_since = std::max(m_since, id);
    if (!ours)
        return;
    db_change c;
    c.seq = id;
    c.del = ev.name == "delete";
    c.snapshot = m_snapshot;
    c.id = std::string(json::string_of(v, "id"));
    c.owner = std::string(json::string_of(v, "owner"));
    if (const json::jvalue* ver = json::member(v, "version"))
        std::from_chars(ver->s.data(), ver->s.data() + ver->s.size(), c.version);
    if (const json::jvalue* d = json::member(v, "doc"))
        json::write_into(c.doc, *d);
    if (const json::jvalue* b = json::member(v, "before"))
        json::write_into(c.before, *b);
    out.push_back(std::move(c));
}

}   // namespace socketley::stream
