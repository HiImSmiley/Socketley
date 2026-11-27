#include "mesh_lua.h"
#include "mesh_instance.h"

#ifndef SOCKETLEY_NO_LUA

#include <iostream>
#include <memory>

#include "../../shared/lua/lua_context.h"
#include "../../shared/lua/lua_suspend.h"
#include "../../shared/lua/lua_verdict.h"

namespace socketley::mesh
{

namespace
{

// The script's function of this name, if it has one.
sol::protected_function hook_of(mesh_instance& owner, const char* name)
{
    lua_context* lua = owner.lua();
    if (!lua)
        return {};
    sol::object f = lua->state()[name];
    return f.get_type() == sol::type::function ? f.as<sol::protected_function>() : sol::protected_function{};
}

}   // namespace

admission hook_register(mesh_instance& owner, std::string_view hostname, std::string_view user, std::string_view tags,
                       std::string_view address)
{
    sol::protected_function f = hook_of(owner, "on_mesh_register");
    if (!f.valid())
        return admission::as_configured;
    lua_context* lua = owner.lua();
    sol::state& L = lua->state();
    sol::table node = L.create_table(0, 4);
    node["hostname"] = std::string(hostname);
    node["user"] = std::string(user);
    node["tags"] = std::string(tags);
    node["address"] = std::string(address);
    // What the hook said by the time it stopped: at its end, or nothing yet where it waits on something.
    struct said
    {
        bool done{false};
        admission word{admission::pending};
    };
    const auto s = std::make_shared<said>();
    const std::string who(owner.get_name());
    auto& sus = lua->suspender();
    sus.set_next_result([s, who](lua_State* th, int n, const char* error) {
        s->done = true;
        switch (lua_verdict::read(th, n, error))
        {
            case lua_verdict::word::failed:
                // A hook that failed decides nothing, and a join it did not decide is not let in.
                std::cerr << "mesh " << who << ": on_mesh_register " << error << " -- refused\n";
                s->word = admission::deny;
                break;
            case lua_verdict::word::yes: s->word = admission::allow; break;
            case lua_verdict::word::no: s->word = admission::deny; break;
            case lua_verdict::word::keep: s->word = admission::as_configured; break;
            case lua_verdict::word::other:
            {
                size_t len = 0;
                const char* p = lua_type(th, 1) == LUA_TSTRING ? lua_tolstring(th, 1, &len) : nullptr;
                const std::string_view w = p ? std::string_view(p, len) : std::string_view{};
                s->word = w == "pending" ? admission::pending : w == "allow" ? admission::allow : admission::deny;
                break;
            }
        }
    });
    lua_suspender::id_t id = 0;
    sus.start(f, "on_mesh_register", lua->callback_timeout_ms(), id, node);
    return s->done ? s->word : admission::pending;
}

void hook_event(mesh_instance& owner, const char* hook, std::string_view name, std::string_view event)
{
    sol::protected_function f = hook_of(owner, hook);
    if (!f.valid())
        return;
    lua_context* lua = owner.lua();
    lua_suspender::id_t id = 0;
    lua->suspender().start(f, hook, lua->callback_timeout_ms(), id, std::string(name), std::string(event));
}

void hook_policy(mesh_instance& owner, bool ok, std::string_view error)
{
    sol::protected_function f = hook_of(owner, "on_mesh_policy");
    if (!f.valid())
        return;
    lua_context* lua = owner.lua();
    lua_suspender::id_t id = 0;
    if (ok)
        lua->suspender().start(f, "on_mesh_policy", lua->callback_timeout_ms(), id, true);
    else
        lua->suspender().start(f, "on_mesh_policy", lua->callback_timeout_ms(), id, false, std::string(error));
}

}   // namespace socketley::mesh

#else

namespace socketley::mesh
{

admission hook_register(mesh_instance&, std::string_view, std::string_view, std::string_view, std::string_view)
{
    return admission::as_configured;
}
void hook_event(mesh_instance&, const char*, std::string_view, std::string_view) {}
void hook_policy(mesh_instance&, bool, std::string_view) {}

}   // namespace socketley::mesh

#endif
