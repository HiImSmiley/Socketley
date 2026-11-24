#include "idp_feed.h"

#include <algorithm>
#include <charconv>

#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"

namespace socketley::idp
{

void account_feed::changed(std::string_view id)
{
    m_history.push_back({++m_seq, std::string(id), -1});
    if (m_history.size() > history_cap)
    {
        m_history.pop_front();
        m_from = m_history.front().seq;
    }
}

void account_feed::presence(std::string_view id, bool online)
{
    m_history.push_back({++m_seq, std::string(id), static_cast<int8_t>(online ? 1 : 0)});
    if (m_history.size() > history_cap)
    {
        m_history.pop_front();
        m_from = m_history.front().seq;
    }
}

void account_feed::reload()
{
    m_history.clear();
    m_from = ++m_seq + 1;
}

std::string account_feed::doc_of(const account& a) const
{
    const bool hidden = a.field("people_hidden") == "1";
    std::string d = "{\"id\":";
    json::quote_into(d, a.id);
    d += ",\"username\":";
    json::quote_into(d, a.username());
    d += ",\"name\":";
    json::quote_into(d, a.field("name"));
    d += ",\"picture\":";
    json::quote_into(d, a.field("picture"));
    d += std::string(",\"hidden\":") + (hidden ? "true" : "false") + ",\"disabled\":" + (a.disabled() ? "true" : "false") +
         ",\"online\":" + (m_online && m_online(a.id) ? "true" : "false");
    if (hidden || a.disabled())
        d += ",\"_acl\":[\"g:admins\"]";
    return d + "}";
}

std::string account_feed::answer(std::string_view call)
{
    ++m_calls;
    json::jvalue req;
    const json::jvalue* q = nullptr;
    if (!json::json_reader(call, json::json_policy{16, true, false, false}).document(req) || !(q = json::member(req, "cdc")))
        return "{\"status\":400,\"body\":{\"code\":\"bad_call\",\"message\":\"an idp answers {\\\"cdc\\\":{...}} alone\"}}";
    const std::string_view coll = json::string_of(*q, "collection");
    if (coll != "users")
        return "{\"status\":404,\"body\":{\"code\":\"not_found\",\"message\":\"an idp's one collection is users\"}}";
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
    const auto put = [&](uint64_t at, const account& a) {
        add(at, "put", "{\"collection\":\"users\",\"id\":" + json::quote(a.id) + ",\"version\":0,\"doc\":" + doc_of(a) + "}");
    };
    const auto live = [&](uint64_t at, std::string_view id, bool on, bool snapshot) {
        add(at, "live", "{\"id\":" + json::quote(id) + ",\"field\":\"online\",\"value\":" + (on ? "true" : "false") +
                            (snapshot ? ",\"snapshot\":true}" : "}"));
    };
    // A follower that begins (or comes back) asks for every account's presence first: all offline, then each online.
    if (const json::jvalue* lv = json::member(*q, "live"); lv && lv->k == json::jvalue::kind::boolean && lv->b && m_online)
    {
        // As of the change numbered m_seq: the history's live events up to it say nothing this does not.
        add(m_seq, "live", "{\"all\":true,\"field\":\"online\",\"value\":false,\"snapshot\":true}");
        m_store.each([&](const account& a) {
            if (m_online(a.id))
                live(m_seq, a.id, true, true);
        });
    }
    std::string next;
    if (!after && has_since && since <= m_seq && since + 1 >= m_from)
    {
        auto it = std::partition_point(m_history.begin(), m_history.end(), [&](const change& h) { return h.seq <= since; });
        uint64_t last = since;
        for (size_t n = 0; it != m_history.end() && n < limit; ++it, ++n)
        {
            last = it->seq;
            if (it->live >= 0)
                live(last, it->id, it->live == 1, false);
            else if (const account* a = m_store.by_id(it->id))
                put(last, *a);
            else
                add(last, "delete", "{\"collection\":\"users\",\"id\":" + json::quote(it->id) + ",\"deleted\":true}");
        }
        if (last > since)
            add(last, "synced", "{}");
        next = "{\"since\":\"" + std::to_string(last) + "\"" + (it != m_history.end() ? ",\"more\":true" : "") + "}";
    }
    else
    {
        // A copy at the number it began at: every account in id order, a page at a time, each sent as it is when its
        // page is asked for, so a change made during the copy is sent again after it, by its own number.
        uint64_t at = m_seq;
        if (after)
        {
            const json::jvalue* at_v = json::member(*q, "at");
            if (at_v)
                std::from_chars(at_v->s.data(), at_v->s.data() + at_v->s.size(), at);
        }
        if (!after || at != m_order_at || m_order.empty())
        {
            if (!after)
                add(at, "reset", "{}");
            m_order.clear();
            m_order.reserve(m_store.size());
            m_store.each([&](const account& a) { m_order.push_back(a.id); });
            std::sort(m_order.begin(), m_order.end());
            m_order_at = at;
        }
        auto it = after ? std::upper_bound(m_order.begin(), m_order.end(), after->s) : m_order.begin();
        size_t n = 0;
        std::string last_id;
        for (; it != m_order.end() && n < limit; ++it)
        {
            last_id = *it;
            ++n;
            if (const account* a = m_store.by_id(*it))
                put(at, *a);
        }
        if (it == m_order.end())
        {
            add(at, "synced", "{}");
            next = "{\"since\":\"" + std::to_string(at) + "\"}";
            m_order.clear();
            m_order.shrink_to_fit();
        }
        else
        {
            next = "{\"after\":" + json::quote(last_id) + ",\"at\":" + std::to_string(at) + "}";
        }
    }
    return "{\"status\":200,\"body\":{\"events\":" + events + "],\"next\":" + next + "}}";
}

}   // namespace socketley::idp
