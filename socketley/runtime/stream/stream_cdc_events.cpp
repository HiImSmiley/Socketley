#include "stream_cdc.h"

#include <algorithm>
#include <charconv>

#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/version.h"

namespace socketley::stream
{

namespace json = socketley::json;

void debezium_record(const db_change& c, std::string_view db, std::string_view collection, int64_t now_ms,
                     std::string& key, std::string& value)
{
    key = "{\"id\":";
    json::quote_into(key, c.id);
    key += "}";
    // A document's first version is its creation; a later one an update; a snapshot's every one is read.
    const char* op = c.del ? "d" : c.snapshot ? "r" : c.version <= 1 ? "c" : "u";
    value = "{\"before\":";
    value += c.before.empty() ? std::string("null") : c.before;
    value += ",\"after\":";
    value += c.del || c.doc.empty() ? std::string("null") : c.doc;
    value += ",\"source\":{\"version\":\"" SOCKETLEY_VERSION "\",\"connector\":\"socketley-db\",\"name\":";
    json::quote_into(value, db);
    value += ",\"ts_ms\":" + std::to_string(now_ms) + ",\"db\":";
    json::quote_into(value, db);
    value += ",\"collection\":";
    json::quote_into(value, collection);
    value += ",\"snapshot\":";
    value += c.snapshot ? "\"true\"" : "\"false\"";
    value += ",\"seq\":" + std::to_string(c.seq) + ",\"owner\":";
    json::quote_into(value, c.owner);
    value += "},\"op\":\"";
    value += op;
    value += "\",\"ts_ms\":" + std::to_string(now_ms) + "}";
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
