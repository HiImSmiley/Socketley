// What a search runtime asks of a storage that --search names (source=storage://<storage>/<bucket>), with the db's
// call marker: `cdc` follows one shard's names of a bucket (search_feed.h); `rights` names the buckets an account of
// the --idp lists, whose `b:<storage>/<bucket>` tokens the search runtime gives that account; `check` says which keys
// of a bucket it may read, as a GET of each would be judged, for the hits the tokens let through.
#include "storage_run.h"

#include "storage_instance.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/runtime/runtime_manager.h"

namespace socketley::storage
{

void storage_run::search_call(uint64_t ticket, std::string_view asker, std::string_view call)
{
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return;
    const auto reply = [&](std::string body) { mgr->requests().complete_deferred(ticket, request_status::ok, body); };
    const auto refuse = [&](int status, std::string_view code, const std::string& msg) {
        std::string body = "{\"status\":" + std::to_string(status) + ",\"body\":{\"code\":";
        json::quote_into(body, code);
        body += ",\"message\":";
        json::quote_into(body, msg);
        reply(body + "}}");
    };
    // The names go to the one search runtime --search names, and to no other runtime of the daemon.
    const std::string_view to = m_owner.get_search_runtime();
    if (to.empty() || asker != to)
        return refuse(403, "forbidden", std::string(m_owner.get_name()) + " gives its names to " +
                                            (to.empty() ? std::string("no search runtime (--search names one)")
                                                        : "the search runtime " + std::string(to) + " alone"));
    if (m_owner.get_search_builtin() || !m_feed)
        return refuse(403, "forbidden", std::string(m_owner.get_name()) +
                                            " keeps its name index itself (--search-builtin): --search rests");
    json::jvalue req;
    if (!json::json_reader(call, json::json_policy{16, true, false, false}).document(req))
        return refuse(400, "bad_call", "a call to a storage from a search runtime is a JSON object");
    if (json::member(req, "cdc"))
        return reply(m_feed->answer(m_store, call));
    const json::jvalue* rights = json::member(req, "rights");
    const json::jvalue* check = json::member(req, "check");
    if (!rights && !check)
        return refuse(400, "bad_call", "a storage answers cdc, rights or check");
    const json::jvalue& q = rights ? *rights : *check;
    // The account as this storage's user of that name, as a sign-in through the idp is taken, with its rights here;
    // a connection of its own for each judgement, so none is judged with what the one before left on it.
    auth_verdict v;
    // A name is an account only of the idp that signed it in: one of another idp than this storage's is nobody here.
    if (json::string_of(q, "idp") != m_owner.get_idp())
        return reply(rights ? "{\"status\":200,\"body\":{\"buckets\":[]}}" : "{\"status\":200,\"body\":{\"keys\":[]}}");
    if (m_auth)
    {
        v = m_auth->authorize_identity(json::string_of(q, "username"));
        if (!v.allowed)
            return reply(rights ? "{\"status\":200,\"body\":{\"buckets\":[]}}" : "{\"status\":200,\"body\":{\"keys\":[]}}");
    }
    const auto as_them = [&] {
        auto c = std::make_shared<conn>();
        c->principal = v.principal;
        c->user = v.user;
        c->anonymous = v.anonymous;
        return c;
    };
    std::string out = "{\"status\":200,\"body\":{";
    bool first = true;
    const auto add = [&](std::string_view name) {
        if (!first)
            out += ',';
        first = false;
        json::quote_into(out, name);
    };
    if (rights)
    {
        out += "\"buckets\":[";
        for (const bucket_info& b : m_store.buckets())
            if (lists_bucket(as_them(), b))
                add(b.name);
    }
    else
    {
        // A GET of each key as it would be judged, without the object's own grants: what only they let in is
        // refused, as the web interface's search refuses it to one who cannot read them.
        const std::string bucket(json::string_of(q, "bucket"));
        out += "\"keys\":[";
        if (const json::jvalue* keys = json::member(q, "keys"); keys && keys->k == json::jvalue::kind::array)
            for (size_t i = 0; i < keys->items.size() && i < 1000; ++i)
                if (keys->items[i].k == json::jvalue::kind::string && app_allowed(as_them(), "GET", bucket, keys->items[i].s))
                    add(keys->items[i].s);
    }
    reply(out + "]}}");
}

}   // namespace socketley::storage
