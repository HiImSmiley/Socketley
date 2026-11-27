#include "search_cluster_entry.h"

#include <charconv>

#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/search/segment.h"

namespace socketley::search
{

using json::jvalue;

std::string cluster_entry_json(const cluster_entry& e)
{
    if (e.keys)
        return "{\"keys\":" + json::quote(*e.keys) + "}";
    if (e.meta)
        return "{\"meta\":" + json::quote(*e.meta) + "}";
    return "{\"uid\":" + std::to_string(e.uid) + ",\"type\":" + json::quote(e.type) + ",\"indexUid\":" +
           json::quote(e.index_uid) + ",\"primaryKey\":" + (e.primary_key ? json::quote(*e.primary_key) : "null") +
           ",\"received\":" + std::to_string(e.received) + ",\"details\":" + (e.details.empty() ? "{}" : e.details) +
           ",\"body\":" + json::quote(e.body) + "}";
}

bool read_cluster_entry(std::string_view data, cluster_entry& out)
{
    out = {};
    jvalue v;
    if (!json::json_reader(data, json::json_policy{64, true, false, false}).document(v) || v.k != jvalue::kind::object)
        return false;
    if (const jvalue* keys = value_at(v, "keys"))
    {
        if (keys->k != jvalue::kind::string)
            return false;
        out.keys = keys->s;
        return true;
    }
    if (const jvalue* meta = value_at(v, "meta"))
    {
        if (meta->k != jvalue::kind::string)
            return false;
        out.meta = meta->s;
        return true;
    }
    const auto text = [&](const char* k) {
        const jvalue* x = value_at(v, k);
        return x && x->k == jvalue::kind::string ? std::optional<std::string>(x->s) : std::nullopt;
    };
    const auto number = [&](const char* k, uint64_t& n) {
        const jvalue* x = value_at(v, k);
        if (!x || x->k != jvalue::kind::number)
            return false;
        const auto r = std::from_chars(x->s.data(), x->s.data() + x->s.size(), n);
        return r.ec == std::errc{} && r.ptr == x->s.data() + x->s.size();
    };
    if (!number("uid", out.uid))
        return false;
    out.type = text("type").value_or("");
    out.index_uid = text("indexUid").value_or("");
    out.primary_key = text("primaryKey");
    out.body = text("body").value_or("");
    if (!number("received", out.received))
        out.received = 0;
    if (const jvalue* d = value_at(v, "details"); d && d->k == jvalue::kind::object)
        write_json(out.details, *d);
    return true;
}

}   // namespace socketley::search
