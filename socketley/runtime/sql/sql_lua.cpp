#include "sql_lua.h"

#include "sql_instance.h"

#ifndef SOCKETLEY_NO_LUA
#include "../../shared/lua/lua_context.h"
#include "../../shared/lua/lua_suspend.h"
#include "../../shared/lua/lua_verdict.h"
#endif

namespace socketley::sql
{

#ifndef SOCKETLEY_NO_LUA

namespace
{

// A hook's table read as the actions --rules takes: refuse=true|"text", route=, timeout_ms=, log=, per_call=.
verdict verdict_of(const sol::table& t, bool& per_call)
{
    verdict v;
    const sol::object refuse = t["refuse"];
    if (refuse.is<bool>())
        v.refuse = refuse.as<bool>();
    else if (refuse.is<std::string>())
    {
        v.refuse = true;
        v.text = refuse.as<std::string>();
    }
    const auto word = [&](const char* k) {
        const sol::object o = t[k];
        return o.is<std::string>() ? o.as<std::string>() : std::string();
    };
    const std::string route = word("route");
    v.to = route == "primary" ? sql::route::primary : route == "replica" ? sql::route::replica : sql::route::any;
    v.timeout_ms = t.get_or<uint32_t>("timeout_ms", 0);
    const std::string log = word("log");
    v.log = log == "all" ? log_level::all : log == "none" ? log_level::none : log == "full" ? log_level::full
                                                                                            : log_level::slow;
    per_call = t.get_or("per_call", false);
    return v;
}

}   // namespace

bool sql_lua::wants_query() const
{
    lua_context* lua = m_owner.lua();
    return lua && lua->state()["on_query"].valid();
}

bool sql_lua::wants_connect() const
{
    const lua_context* lua = m_owner.lua();
    return lua && lua->has_on_connect();
}

bool sql_lua::wants_auth() const
{
    const lua_context* lua = m_owner.lua();
    return lua && lua->has_on_auth();
}

verdict sql_lua::query(const query_ask& q, bool on_error_refuse)
{
    std::string key;
    key.reserve(q.normalized.size() + q.user.size() + q.database.size() + q.application.size() + 3);
    key.append(q.normalized).push_back('\0');
    key.append(q.user).push_back('\0');
    key.append(q.database).push_back('\0');
    key.append(q.application);
    if (const auto it = m_cache.find(key); it != m_cache.end())
    {
        ++m_cached;
        return it->second;
    }
    lua_context* lua = m_owner.lua();
    if (!lua)
        return {};
    sol::state& L = lua->state();
    sol::protected_function f = L["on_query"];
    if (!f.valid())
        return {};
    ++m_calls;
    sol::table t = L.create_table(0, 12);
    char fp[17];
    std::snprintf(fp, sizeof fp, "%016llx", static_cast<unsigned long long>(q.fingerprint));
    t["fingerprint"] = fp;
    t["text"] = q.text;
    t["normalized"] = q.normalized;
    t["kind"] = q.kind;
    // The tables as a list, schema.name where the statement names a schema.
    sol::table tables = L.create_table();
    for (std::string_view rest = q.tables; !rest.empty();)
    {
        const size_t comma = rest.find(',');
        tables.add(rest.substr(0, comma));
        rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
    }
    t["tables"] = tables;
    t["user"] = q.user;
    t["db"] = q.database;
    t["app"] = q.application;
    t["client"] = q.client;
    t["comment"] = q.hint;
    t["in_tx"] = q.in_tx;
    auto out = std::make_shared<verdict>();
    auto settled = std::make_shared<int>(0);   // 0 not yet, 1 decided, 2 failed
    auto per_call = std::make_shared<bool>(false);
    auto& sus = lua->suspender();
    sus.set_next_result([out, settled, per_call](lua_State* th, int n, const char* error) {
        switch (lua_verdict::read(th, n, error))
        {
            case lua_verdict::word::failed: *settled = 2; return;
            case lua_verdict::word::no:     out->refuse = true; break;
            case lua_verdict::word::other:
                if (lua_type(th, 1) == LUA_TTABLE)
                    *out = verdict_of(sol::table(th, 1), *per_call);
                break;
            default: break;
        }
        *settled = 1;
    });
    lua_suspender::id_t id = 0;
    sus.start(f, "on_query", lua->callback_timeout_ms(), id, t);
    if (*settled != 1)
    {
        // A hook that raised, ran out of time or waits takes --rules' on_hook_error for this statement.
        ++m_errors;
        verdict v;
        v.refuse = on_error_refuse;
        if (v.refuse)
            v.text = "refused: the on_query hook gave no answer";
        return v;
    }
    if (!*per_call && m_cache.size() < 10000)
        m_cache.emplace(std::move(key), *out);
    return *out;
}

bool sql_lua::connect(std::string_view address, bool local, bool tls)
{
    lua_context* lua = m_owner.lua();
    if (!lua || !lua->has_on_connect())
        return true;
    sol::state& L = lua->state();
    sol::table c = L.create_table(0, 3);
    c["address"] = address;
    c["local"] = local;
    c["tls"] = tls;
    auto allowed = std::make_shared<bool>(true);
    auto& sus = lua->suspender();
    sus.set_next_result([allowed](lua_State* th, int n, const char* error) {
        if (lua_verdict::read(th, n, error) == lua_verdict::word::no)
            *allowed = false;
    });
    lua_suspender::id_t id = 0;
    sus.start(lua->raw_on_connect(), "on_connect", lua->callback_timeout_ms(), id, c);
    return *allowed;
}

void sql_lua::auth(std::string_view user, std::string_view method, std::string_view address, bool allowed,
                   std::function<void(bool)> done)
{
    lua_context* lua = m_owner.lua();
    if (!lua || !lua->has_on_auth())
    {
        done(allowed);
        return;
    }
    sol::state& L = lua->state();
    sol::table c = L.create_table(0, 2);
    c["address"] = address;
    c["authenticated"] = allowed;
    auto& sus = lua->suspender();
    // nil keeps what the credentials decided, a raise refuses.
    sus.set_next_result([done, allowed](lua_State* th, int n, const char* error) {
        const auto w = lua_verdict::read(th, n, error);
        done(w == lua_verdict::word::yes || (w == lua_verdict::word::keep && allowed));
    });
    lua_suspender::id_t id = 0;
    sus.start(lua->raw_on_auth(), "on_auth", lua->callback_timeout_ms(), id, std::string(user), std::string(method), c);
}

#else

bool sql_lua::wants_query() const { return false; }
bool sql_lua::wants_connect() const { return false; }
bool sql_lua::wants_auth() const { return false; }
verdict sql_lua::query(const query_ask&, bool) { return {}; }
bool sql_lua::connect(std::string_view, bool, bool) { return true; }
void sql_lua::auth(std::string_view, std::string_view, std::string_view, bool allowed, std::function<void(bool)> done)
{
    done(allowed);
}

#endif

}   // namespace socketley::sql
