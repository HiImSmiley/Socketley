#ifndef SOCKETLEY_NO_LUA

#include "lua_search_api.h"

#include "lua_context.h"
#include "lua_json.h"
#include "search_call.h"
#include "../json/json_escape.h"

#include <cmath>

namespace
{

using verb = lua_search_client::verb;

const char* usage(verb v)
{
    switch (v)
    {
        case verb::search:       return "socketley.search.search(runtime, index [, params] [, callback])";
        case verb::multi:        return "socketley.search.multi(runtime, queries [, {federation = true | {...}}] [, callback])";
        case verb::facet_search: return "socketley.search.facet_search(runtime, index, facet, query [, params] [, callback])";
        case verb::add:          return "socketley.search.add(runtime, index, docs [, {pk = name, wait = true}] [, callback])";
        case verb::update:       return "socketley.search.update(runtime, index, docs [, {pk = name, wait = true}] [, callback])";
        case verb::del:          return "socketley.search.delete(runtime, index, ids | {filter = f} [, {wait = true}] [, callback])";
        case verb::get:          return "socketley.search.get(runtime, index, id [, callback])";
        case verb::settings:     return "socketley.search.settings(runtime, index [, changes [, {wait = true}]] [, callback])";
        case verb::task:         return "socketley.search.task(runtime, uid [, callback])";
        case verb::live:
            return "socketley.search.live(runtime, index, id, field, value [, callback]) or "
                   "socketley.search.live(runtime, index, {{_id = id, field = value, ...}, ...} [, callback])";
    }
    return "";
}

bool string_at(lua_State* L, int idx, std::string& out)
{
    if (lua_type(L, idx) != LUA_TSTRING)
        return false;
    size_t n = 0;
    const char* p = lua_tolstring(L, idx, &n);
    out.assign(p, n);
    return true;
}

// A string, or a whole number written as one, for an id or a task's uid.
bool key_at(lua_State* L, int idx, std::string& out)
{
    if (lua_type(L, idx) == LUA_TNUMBER)
    {
        const double d = lua_tonumber(L, idx);
        if (!(d >= 0.0) || d != std::floor(d) || d >= 9007199254740992.0)
            return false;
        out = std::to_string(static_cast<uint64_t>(d));
        return true;
    }
    return string_at(L, idx, out) && !out.empty();
}

// A path segment percent-encoded, so an index or id never reaches another route.
std::string segment(std::string_view s)
{
    static const char hex[] = "0123456789ABCDEF";
    std::string out;
    for (const unsigned char c : s)
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '~')
            out += static_cast<char>(c);
        else
        {
            out += '%';
            out += hex[c >> 4];
            out += hex[c & 15];
        }
    return out;
}

}   // namespace

lua_search_client::lua_search_client(lua_context& ctx, runtime_instance& owner)
    : lua_request_client(ctx, owner, "socketley.search", "search")
{
}

void lua_search_client::install(sol::state& lua, sol::table& sk)
{
    static constexpr function fns[] = {
        {"search", int(verb::search)},     {"multi", int(verb::multi)},   {"facet_search", int(verb::facet_search)},
        {"add", int(verb::add)},           {"update", int(verb::update)}, {"delete", int(verb::del)},
        {"get", int(verb::get)},           {"settings", int(verb::settings)}, {"task", int(verb::task)},
        {"live", int(verb::live)},
    };
    install_table(lua, sk, "search", fns);
}

lua_search_client::mode lua_search_client::begin(lua_State* L, int tag)
{
    const verb v = static_cast<verb>(tag);
    const int nargs = lua_gettop(L);
    const bool has_cb = nargs >= 1 && lua_type(L, nargs) == LUA_TFUNCTION;
    const int logical = has_cb ? nargs - 1 : nargs;
    const auto shape = [&] { return refuse(std::string("usage: ") + usage(v)); };

    std::string target, index;
    if (logical < 2 || !string_at(L, 1, target) || target.empty())
        return shape();
    std::string err;
    const auto encode = [&](int idx, std::string& out) {
        std::vector<const void*> path;
        return socketley::lua_json::json_encode_value(out, sol::object(L, idx), 0, path, err);
    };
    // The options table at `idx`, when there is one: {pk = name, wait = true, federation = ...}.
    bool wait = false;
    std::string pk;
    const auto options = [&](int idx) {
        if (idx > logical)
            return true;
        if (lua_type(L, idx) != LUA_TTABLE)
            return false;
        lua_getfield(L, idx, "wait");
        wait = lua_toboolean(L, -1);
        lua_pop(L, 1);
        lua_getfield(L, idx, "pk");
        const bool ok = lua_type(L, -1) == LUA_TNIL || string_at(L, -1, pk);
        lua_pop(L, 1);
        return ok;
    };
    // An object's members after its opening brace, empty for {}: the body a route's own fields are put before.
    const auto members = [](const std::string& obj) {
        return obj.size() > 2 ? obj.substr(1, obj.size() - 2) : std::string();
    };

    std::string method = "POST", path, body;
    if (v != verb::multi && v != verb::task && (!string_at(L, 2, index) || index.empty()))
        return shape();
    const std::string base = "/indexes/" + segment(index);
    switch (v)
    {
        case verb::search:
            if (logical > 3 || (logical == 3 && lua_type(L, 3) != LUA_TTABLE))
                return shape();
            if (logical == 3 && !encode(3, body))
                return refuse("the search cannot be JSON: " + err);
            path = base + "/search";
            if (body.empty() || body == "[]")
                body = "{}";
            break;
        case verb::multi:
        {
            if (logical < 2 || logical > 3 || lua_type(L, 2) != LUA_TTABLE)
                return shape();
            std::string queries;
            if (!encode(2, queries))
                return refuse("the queries cannot be JSON: " + err);
            body = "{\"queries\":" + queries;
            if (logical == 3)
            {
                if (lua_type(L, 3) != LUA_TTABLE)
                    return shape();
                lua_getfield(L, 3, "federation");
                if (lua_type(L, -1) == LUA_TBOOLEAN && lua_toboolean(L, -1))
                    body += ",\"federation\":{}";
                else if (lua_type(L, -1) == LUA_TTABLE)
                {
                    std::string fed;
                    if (!encode(lua_gettop(L), fed))
                    {
                        lua_pop(L, 1);
                        return refuse("the federation cannot be JSON: " + err);
                    }
                    body += ",\"federation\":" + (fed == "[]" ? std::string("{}") : fed);
                }
                lua_pop(L, 1);
            }
            body += '}';
            path = "/multi-search";
            break;
        }
        case verb::facet_search:
        {
            std::string facet, query;
            if (logical < 4 || logical > 5 || !string_at(L, 3, facet) || !string_at(L, 4, query) ||
                (logical == 5 && lua_type(L, 5) != LUA_TTABLE))
                return shape();
            std::string params;
            if (logical == 5 && !encode(5, params))
                return refuse("the parameters cannot be JSON: " + err);
            body = "{\"facetName\":";
            socketley::json::quote_into(body, facet);
            body += ",\"facetQuery\":";
            socketley::json::quote_into(body, query);
            const std::string rest = params == "[]" ? std::string() : members(params);
            if (!rest.empty())
                body += "," + rest;
            body += '}';
            path = base + "/facet-search";
            break;
        }
        case verb::add:
        case verb::update:
            if (logical < 3 || logical > 4 || lua_type(L, 3) != LUA_TTABLE || !options(4))
                return shape();
            if (!encode(3, body))
                return refuse("the documents cannot be JSON: " + err);
            method = v == verb::add ? "POST" : "PUT";
            path = base + "/documents" + (pk.empty() ? "" : "?primaryKey=" + segment(pk));
            break;
        case verb::del:
        {
            if (logical < 3 || logical > 4 || lua_type(L, 3) != LUA_TTABLE || !options(4))
                return shape();
            lua_getfield(L, 3, "filter");
            const bool by_filter = lua_type(L, -1) != LUA_TNIL;
            lua_pop(L, 1);
            if (!encode(3, body))
                return refuse("the documents to delete cannot be JSON: " + err);
            path = base + (by_filter ? "/documents/delete" : "/documents/delete-batch");
            break;
        }
        case verb::get:
        {
            std::string id;
            if (logical != 3 || !key_at(L, 3, id))
                return shape();
            method = "GET";
            path = base + "/documents/" + segment(id);
            break;
        }
        case verb::settings:
            if (logical > 4 || (logical >= 3 && lua_type(L, 3) != LUA_TTABLE) || !options(4))
                return shape();
            if (logical >= 3)
            {
                if (!encode(3, body))
                    return refuse("the settings cannot be JSON: " + err);
                if (body == "[]")
                    body = "{}";
                method = "PATCH";
            }
            else
                method = "GET";
            path = base + "/settings";
            break;
        case verb::live:
        {
            // One document's field, or many tables each naming its document by _id (or the index's primary key).
            method = "PATCH";
            path = base + "/x-socketley-live";
            if (logical == 3 && lua_type(L, 3) == LUA_TTABLE)
            {
                if (!encode(3, body))
                    return refuse("the live values cannot be JSON: " + err);
                if (body == "{}")
                    body = "[]";
                break;
            }
            std::string id, field;
            if (logical < 4 || logical > 5 || !key_at(L, 3, id) || !string_at(L, 4, field) || field.empty())
                return shape();
            const int t = logical == 5 ? lua_type(L, 5) : LUA_TNIL;
            if (t != LUA_TNIL && t != LUA_TBOOLEAN && t != LUA_TSTRING)
                return refuse("a live value is a string, a boolean or nil");
            body = "[{\"_id\":";
            socketley::json::quote_into(body, id);
            body += ',';
            socketley::json::quote_into(body, field);
            body += ':';
            if (t == LUA_TBOOLEAN)
                body += lua_toboolean(L, 5) ? "true" : "false";
            else if (t == LUA_TSTRING)
            {
                std::string v;
                string_at(L, 5, v);
                socketley::json::quote_into(body, v);
            }
            else
                body += "null";
            body += "}]";
            break;
        }
        case verb::task:
        {
            std::string uid;
            if (logical != 2 || !key_at(L, 2, uid))
                return shape();
            method = "GET";
            path = "/tasks/" + segment(uid);
            break;
        }
    }

    std::string payload(socketley::search::call_marker);
    payload += "{\"method\":";
    socketley::json::quote_into(payload, method);
    payload += ",\"path\":";
    socketley::json::quote_into(payload, path);
    if (!body.empty())
    {
        payload += ",\"body\":";
        socketley::json::quote_into(payload, body);
    }
    if (wait)
        payload += ",\"wait\":true";
    payload += '}';
    return send(L, tag, target, std::move(payload));
}

int lua_search_client::push_values(lua_State* L, int, request_status st, std::string_view reply)
{
    if (st != request_status::ok)
    {
        lua_pushnil(L);
        lua_pushstring(L, st == request_status::no_target ? "no runtime of that name answers socketley.search"
                                                         : request_status_text(st));
        return 2;
    }
    const char* p = reply.data();
    auto js = socketley::lua_json::json_status::ok;
    sol::state& whole = m_ctx.state();
    sol::object doc = socketley::lua_json::json_decode_value(whole, p, reply.data() + reply.size(), 0, js);
    if (js != socketley::lua_json::json_status::ok || doc.get_type() != sol::type::table)
    {
        lua_pushnil(L);
        lua_pushstring(L, "the answer could not be read; is the runtime a search runtime?");
        return 2;
    }
    sol::table t = doc.as<sol::table>();
    const int status = t.get_or("status", 0);
    sol::object body = t["body"];
    if (status >= 200 && status < 300)
    {
        if (body.get_type() == sol::type::lua_nil)
            lua_pushboolean(L, 1);
        else
            body.push(L);
        return 1;
    }
    lua_pushnil(L);
    if (body.get_type() == sol::type::table)
    {
        sol::table b = body.as<sol::table>();
        const std::string code = b.get_or<std::string>("code", "error");
        const std::string message = b.get_or<std::string>("message", "");
        lua_pushlstring(L, code.data(), code.size());
        lua_pushlstring(L, message.data(), message.size());
        return 3;
    }
    lua_pushstring(L, ("status " + std::to_string(status)).c_str());
    return 2;
}

#endif // SOCKETLEY_NO_LUA
