#include "search_source_reply.h"

#include <charconv>

#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"

namespace socketley::search
{

using socketley::json::jvalue;

namespace
{

const jvalue* at_key(const jvalue& v, std::string_view key)
{
    if (v.k != jvalue::kind::object)
        return nullptr;
    for (const auto& [k, x] : v.members)
        if (k == key)
            return &x;
    return nullptr;
}

}   // namespace

void read_source_reply(std::string_view reply, source_reply& out)
{
    out = source_reply{};
    jvalue v;
    const jvalue* body = nullptr;
    if (!socketley::json::json_reader(reply, socketley::json::json_policy{64, true, false, false}).document(v) ||
        !(body = at_key(v, "body")))
    {
        out.k = source_reply::kind::not_json;
        return;
    }
    if (const jvalue* status = at_key(v, "status"); !status || status->s != "200")
    {
        out.k = source_reply::kind::refused;
        out.status = status ? status->s : std::string("?");
        if (const jvalue* msg = at_key(*body, "message"); msg && msg->k == jvalue::kind::string)
            out.message = msg->s;
        return;
    }
    if (const jvalue* n = at_key(*body, "shards"))
    {
        uint32_t shards = 0;
        std::from_chars(n->s.data(), n->s.data() + n->s.size(), shards);
        if (shards >= 1 && shards <= 256)
            out.shards = shards;
    }
    if (const jvalue* events = at_key(*body, "events"); events && events->k == jvalue::kind::array)
        for (const auto& e : events->items)
        {
            source_event se;
            if (const jvalue* id = at_key(e, "id"))
                se.ev.id = id->s;
            if (const jvalue* name = at_key(e, "event"))
                se.ev.name = name->s;
            const jvalue* d = at_key(e, "data");
            if (se.ev.name == "live")
            {
                se.live = true;
                const jvalue* id = d ? at_key(*d, "id") : nullptr;
                const jvalue* field = d ? at_key(*d, "field") : nullptr;
                const jvalue* value = d ? at_key(*d, "value") : nullptr;
                const jvalue* all = d ? at_key(*d, "all") : nullptr;
                const jvalue* snap = d ? at_key(*d, "snapshot") : nullptr;
                se.every = all && all->k == jvalue::kind::boolean && all->b;
                se.snapshot = snap && snap->k == jvalue::kind::boolean && snap->b;
                std::from_chars(se.ev.id.data(), se.ev.id.data() + se.ev.id.size(), se.at);
                if ((se.every || (id && id->k == jvalue::kind::string)) && field && field->k == jvalue::kind::string)
                {
                    se.usable = true;
                    se.id = se.every ? std::string() : id->s;
                    se.field = field->s;
                    if (value && value->k == jvalue::kind::string)
                        se.value = value->s;
                    else if (value && value->k == jvalue::kind::boolean)
                        se.value = value->b ? "true" : "false";
                }
            }
            else if (d)
                socketley::json::write_into(se.ev.data, *d);
            out.events.push_back(std::move(se));
        }
    if (const jvalue* next = at_key(*body, "next"))
    {
        if (const jvalue* a = at_key(*next, "after"))
            out.after = a->s;
        if (const jvalue* at = at_key(*next, "at"))
            std::from_chars(at->s.data(), at->s.data() + at->s.size(), out.at);
        if (const jvalue* m = at_key(*next, "more"))
            out.more = m->k == jvalue::kind::boolean && m->b;
    }
}

}   // namespace socketley::search
