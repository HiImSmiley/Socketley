#include "search_feed.h"

#include <algorithm>
#include <charconv>

#include "object_store.h"
#include "../../shared/crypto/jws.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/hex.h"

namespace socketley::storage
{

std::string search_family(std::string_view type, std::string_view key);

std::string feed_doc_id(uint32_t shard, std::string_view key)
{
    const std::string d = socketley::jws::sha256(key);
    return std::to_string(shard) + "-" + hex_encode(d.data(), 16);
}

void search_feed::changed(const std::string& bucket, const std::string& key)
{
    m_history.push_back({++m_seq, bucket, key});
    if (m_history.size() > history_cap)
    {
        m_history.pop_front();
        m_from = m_history.front().seq;
    }
}

void search_feed::reload()
{
    m_history.clear();
    m_from = ++m_seq + 1;
}

std::string search_feed::answer(const object_store& store, std::string_view call)
{
    ++m_calls;
    json::jvalue req;
    const json::jvalue* q = nullptr;
    if (!json::json_reader(call, json::json_policy{16, true, false, false}).document(req) || !(q = json::member(req, "cdc")))
        return "{\"status\":400,\"body\":{\"code\":\"bad_call\",\"message\":\"a storage answers {\\\"cdc\\\":{...}} here\"}}";
    const std::string bucket(json::string_of(*q, "collection"));
    const size_t limit = static_cast<size_t>(std::clamp<int64_t>(json::int_of(*q, "limit", 500), 1, 5000));
    const json::jvalue* since_v = json::member(*q, "since");
    const json::jvalue* after = json::member(*q, "after");
    uint64_t since = 0;
    const bool has_since = since_v && since_v->k == json::jvalue::kind::string &&
                           std::from_chars(since_v->s.data(), since_v->s.data() + since_v->s.size(), since).ec == std::errc();
    std::string events = "[";
    const auto add = [&](uint64_t id, std::string_view name, std::string_view data) {
        if (events.size() > 1)
            events += ',';
        events += "{\"id\":\"" + std::to_string(id) + "\",\"event\":\"";
        events += name;
        events += "\",\"data\":";
        events += data;
        events += '}';
    };
    std::string acl = "[";
    json::quote_into(acl, "b:" + m_storage + "/" + bucket);
    acl += ']';
    const auto put = [&](uint64_t at, const std::string& key, const object_meta& m) {
        const std::string id = feed_doc_id(m_shard, key);
        const bool dir = !key.empty() && key.back() == '/';
        const std::string_view path = dir ? std::string_view(key).substr(0, key.size() - 1) : std::string_view(key);
        const size_t slash = path.rfind('/');
        std::string d = "{\"collection\":";
        json::quote_into(d, bucket);
        d += ",\"id\":";
        json::quote_into(d, id);
        d += ",\"version\":0,\"doc\":{\"id\":";
        json::quote_into(d, id);
        d += ",\"key\":";
        json::quote_into(d, key);
        d += ",\"name\":";
        json::quote_into(d, slash == std::string_view::npos ? path : path.substr(slash + 1));
        d += ",\"folder\":";
        json::quote_into(d, slash == std::string_view::npos ? std::string_view() : path.substr(0, slash + 1));
        d += ",\"dir\":";
        d += dir ? "true" : "false";
        d += ",\"type\":";
        json::quote_into(d, dir ? std::string("folder") : search_family(m.content_type.str(), key));
        d += ",\"size\":" + std::to_string(m.size) + ",\"modified\":" + std::to_string(m.mtime_ms) + ",\"_acl\":" + acl +
             "}}";
        add(at, "put", d);
    };
    std::string next;
    if (!after && has_since && since <= m_seq && since + 1 >= m_from)
    {
        auto it = std::partition_point(m_history.begin(), m_history.end(), [&](const change& h) { return h.seq <= since; });
        uint64_t last = since;
        // Changes of other buckets are read past too, so a quiet bucket's follower stands where the shard does.
        for (size_t n = 0, looked = 0; it != m_history.end() && n < limit && looked < 50000; ++it, ++looked)
        {
            last = it->seq;
            if (it->bucket != bucket)
                continue;
            ++n;
            if (const object_meta* m = store.latest_here(bucket, it->key))
                put(last, it->key, *m);
            else
            {
                std::string d = "{\"collection\":";
                json::quote_into(d, bucket);
                d += ",\"id\":";
                json::quote_into(d, feed_doc_id(m_shard, it->key));
                add(last, "delete", d + ",\"deleted\":true}");
            }
        }
        if (last > since)
            add(last, "synced", "{}");
        next = "{\"since\":\"" + std::to_string(last) + "\"" + (it != m_history.end() ? ",\"more\":true" : "") + "}";
    }
    else
    {
        // A copy at the number it began at, a page of this shard's keys at a time in key order.
        uint64_t at = m_seq;
        if (after)
            if (const json::jvalue* at_v = json::member(*q, "at"))
                std::from_chars(at_v->s.data(), at_v->s.data() + at_v->s.size(), at);
        if (!after)
            add(at, "reset", "{}");
        std::string last_key;
        const bool more = store.walk_here(bucket, after ? after->s : std::string(), !after, limit,
                                          [&](const std::string& key, const object_meta& m) {
                                              last_key = key;
                                              put(at, key, m);
                                          });
        if (!more)
        {
            add(at, "synced", "{}");
            next = "{\"since\":\"" + std::to_string(at) + "\"}";
        }
        else
            next = "{\"after\":" + json::quote(last_key) + ",\"at\":" + std::to_string(at) + "}";
    }
    return "{\"status\":200,\"body\":{\"shards\":" + std::to_string(m_shards) + ",\"events\":" + events + "],\"next\":" +
           next + "}}";
}

}   // namespace socketley::storage
