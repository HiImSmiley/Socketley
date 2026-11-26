#include "search_lua.h"

#include "search_instance.h"
#include "../../shared/search/segment.h"

#ifndef SOCKETLEY_NO_LUA
#include "../../shared/lua/lua_context.h"
#include "../../shared/lua/lua_json.h"
#include "../../shared/lua/lua_suspend.h"
#endif

namespace socketley::search
{

#ifndef SOCKETLEY_NO_LUA

namespace
{

// The script's function `name`, looked up at each call: a reload frees the old context before the runtime hears of
// it, so a function held from one call to the next could outlive its state.
sol::protected_function global_fn(lua_context* ctx, const char* name)
{
    if (!ctx)
        return {};
    sol::object o = ctx->state()[name];
    return o.get_type() == sol::type::function ? o.as<sol::protected_function>() : sol::protected_function();
}

}   // namespace

bool search_lua::wants_index()
{
    return global_fn(m_owner.lua(), "on_index").valid();
}

bool search_lua::wants_search()
{
    return global_fn(m_owner.lua(), "on_search").valid();
}

bool search_lua::wants_results()
{
    return global_fn(m_owner.lua(), "on_results").valid();
}

bool search_lua::wants_task()
{
    return global_fn(m_owner.lua(), "on_task").valid();
}

namespace
{

sol::object to_lua(sol::state& L, std::string_view json)
{
    const char* p = json.data();
    auto st = lua_json::json_status::ok;
    sol::object o = lua_json::json_decode_value(L, p, json.data() + json.size(), 0, st);
    return st == lua_json::json_status::ok ? o : sol::make_object(L, sol::lua_nil);
}

sol::object to_lua(sol::state& L, const json::jvalue& v)
{
    std::string text;
    write_json(text, v);
    return to_lua(L, text);
}

// A table the script answered, as JSON; false with `why` for anything else.
bool from_lua(const sol::object& o, std::string& out, std::string& why)
{
    if (o.get_type() != sol::type::table)
    {
        why = "answered a " + std::string(sol::type_name(o.lua_state(), o.get_type())) + ", not a table";
        return false;
    }
    std::vector<const void*> path;
    return lua_json::json_encode_value(out, o, 0, path, why);
}

// One inline call with the deadline armed; the first answer in `out`, false with `why` when the script raised.
template <class... A>
bool call(lua_context& ctx, sol::protected_function& fn, const char* what, sol::object& out, std::string& why,
          A&&... args)
{
    lua_guarded_call<sol::protected_function> guarded(fn, what, ctx.callback_timeout_ms(), ctx.owner_name().c_str());
    sol::protected_function_result r = guarded(std::forward<A>(args)...);
    if (!r.valid())
    {
        const sol::error e = r;
        why = std::string(what) + " raised: " + e.what();
        return false;
    }
    out = r.return_count() > 0 ? r.get<sol::object>(0) : sol::make_object(fn.lua_state(), sol::lua_nil);
    return true;
}

}   // namespace

search_lua::verdict search_lua::index_doc(const std::string& index, json::jvalue& doc, std::string& why)
{
    sol::protected_function fn = global_fn(m_owner.lua(), "on_index");
    if (!fn.valid())
        return verdict::keep;
    lua_context& ctx = *m_owner.lua();
    sol::state& L = ctx.state();
    sol::object answer;
    if (!call(ctx, fn, "on_index", answer, why, index, to_lua(L, doc)))
        return verdict::failed;
    if (answer.get_type() == sol::type::lua_nil)
        return verdict::drop;
    std::string text;
    if (!from_lua(answer, text, why))
    {
        why = "on_index " + why;
        return verdict::failed;
    }
    json::jvalue next;
    if (!json::json_reader(text, json::json_policy{json::document_depth, true, false, false}).document(next))
    {
        why = "on_index answered a table that is not a document";
        return verdict::failed;
    }
    doc = std::move(next);
    return verdict::changed;
}

search_lua::verdict search_lua::search(const std::string& index, json::jvalue& query, const std::string& who,
                                       std::string& why)
{
    sol::protected_function fn = global_fn(m_owner.lua(), "on_search");
    if (!fn.valid())
        return verdict::keep;
    lua_context& ctx = *m_owner.lua();
    sol::state& L = ctx.state();
    sol::object answer;
    if (!call(ctx, fn, "on_search", answer, why, index, to_lua(L, query), to_lua(L, who)))
        return verdict::failed;
    if (answer.get_type() == sol::type::lua_nil)
        return verdict::keep;
    std::string text;
    if (!from_lua(answer, text, why))
    {
        why = "on_search " + why;
        return verdict::failed;
    }
    // An empty table is the query with nothing in it, which encodes as [] and is read as {}.
    json::jvalue next;
    if (text == "[]")
        next.k = json::jvalue::kind::object;
    else if (!json::json_reader(text, json::json_policy{64, true, false, false}).document(next))
    {
        why = "on_search answered a table that is not a query";
        return verdict::failed;
    }
    query = std::move(next);
    return verdict::changed;
}

search_lua::verdict search_lua::results(const std::string& index, const json::jvalue& query, std::string& result,
                                        std::string& why)
{
    sol::protected_function fn = global_fn(m_owner.lua(), "on_results");
    if (!fn.valid())
        return verdict::keep;
    lua_context& ctx = *m_owner.lua();
    sol::state& L = ctx.state();
    sol::object answer;
    if (!call(ctx, fn, "on_results", answer, why, index, to_lua(L, query), to_lua(L, result)))
        return verdict::failed;
    if (answer.get_type() == sol::type::lua_nil)
        return verdict::keep;
    std::string text;
    if (!from_lua(answer, text, why))
    {
        why = "on_results " + why;
        return verdict::failed;
    }
    result = std::move(text);
    return verdict::changed;
}

void search_lua::task(const std::string& task_json)
{
    sol::protected_function fn = global_fn(m_owner.lua(), "on_task");
    if (!fn.valid())
        return;
    lua_context& ctx = *m_owner.lua();
    lua_suspender::id_t id = 0;
    ctx.suspender().start(fn, "on_task", ctx.callback_timeout_ms(), id, to_lua(ctx.state(), task_json));
}

#else

bool search_lua::wants_index()
{
    return false;
}

bool search_lua::wants_search()
{
    return false;
}

bool search_lua::wants_results()
{
    return false;
}

bool search_lua::wants_task()
{
    return false;
}

search_lua::verdict search_lua::index_doc(const std::string&, json::jvalue&, std::string&)
{
    return verdict::keep;
}

search_lua::verdict search_lua::search(const std::string&, json::jvalue&, const std::string&, std::string&)
{
    return verdict::keep;
}

search_lua::verdict search_lua::results(const std::string&, const json::jvalue&, std::string&, std::string&)
{
    return verdict::keep;
}

void search_lua::task(const std::string&) {}

#endif

}   // namespace socketley::search
