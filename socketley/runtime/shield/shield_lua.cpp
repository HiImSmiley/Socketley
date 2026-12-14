#include "shield_lua.h"

#include "shield_bans.h"
#include "shield_instance.h"
#include "shield_run.h"

#ifndef SOCKETLEY_NO_LUA

#include <iostream>
#include <memory>

#include "../../shared/lua/lua_context.h"
#include "../../shared/lua/lua_suspend.h"
#include "../../shared/lua/lua_verdict.h"
#include "../../shared/util/duration_parse.h"

namespace socketley::shield
{

int64_t hook_report(shield_instance& owner, const ip_block& who, reason why, std::string_view runtime,
                    std::string_view ja4, bool& spare)
{
    spare = false;
    lua_context* lua = owner.lua();
    if (!lua)
        return -1;
    sol::object fo = lua->state()["on_report"];
    if (fo.get_type() != sol::type::function)
        return -1;
    sol::protected_function f = fo.as<sol::protected_function>();
    struct said
    {
        bool done{false};
        bool spare{false};
        int64_t ms{-1};
    };
    const auto s = std::make_shared<said>();
    const std::string name(owner.get_name());
    auto& sus = lua->suspender();
    sus.set_next_result([s, name](lua_State* th, int n, const char* error) {
        s->done = true;
        switch (lua_verdict::read(th, n, error))
        {
            case lua_verdict::word::failed:
                // A hook that failed decides nothing: the report bans as it would without one.
                std::cerr << "shield " << name << ": on_report " << error << "\n";
                break;
            case lua_verdict::word::keep:
            case lua_verdict::word::yes:
                break;
            case lua_verdict::word::no:
                s->spare = true;
                break;
            case lua_verdict::word::other:
                if (lua_type(th, 1) == LUA_TNUMBER)
                {
                    const lua_Number v = lua_tonumber(th, 1);
                    if (v <= 0)
                        s->spare = true;
                    else
                        s->ms = v >= 315360000.0 ? int64_t(315360000) * 1000 : static_cast<int64_t>(v * 1000);
                }
                else if (lua_type(th, 1) == LUA_TSTRING)
                {
                    size_t len = 0;
                    const char* p = lua_tolstring(th, 1, &len);
                    uint64_t secs = 0;
                    if (parse_duration_seconds(std::string_view(p, len), 315360000, secs) == duration_parse::ok &&
                        secs > 0)
                        s->ms = static_cast<int64_t>(secs) * 1000;
                    else
                        std::cerr << "shield " << name << ": on_report returned `" << std::string_view(p, len)
                                  << "`, which is no duration; the history's length is used\n";
                }
                break;
        }
    });
    lua_suspender::id_t id = 0;
    sol::object print = ja4.empty() ? sol::object(sol::lua_nil) : sol::make_object(lua->state(), std::string(ja4));
    sus.start(f, "on_report", lua->callback_timeout_ms(), id, prefix_text(normal_prefix(who)),
              std::string(reason_name(why)), std::string(runtime), print);
    if (!s->done)
        return -1;
    spare = s->spare;
    return s->ms;
}

void register_lua_table(runtime_instance* owner, sol::state&, sol::table& self)
{
    auto* rt = static_cast<shield_instance*>(owner);
    // self.ban(prefix [, duration]) -- a ban until it is lifted, or for a number of seconds or a duration ("1d").
    self["ban"] = [rt](std::string prefix, sol::object duration, sol::this_state ts) -> std::tuple<sol::object, sol::object> {
        sol::state_view L(ts);
        auto* run = rt->run();
        if (!run)
            return {sol::make_object(L, sol::lua_nil), sol::make_object(L, "the shield is not running")};
        int64_t secs = 0;
        if (duration.get_type() == sol::type::number)
            secs = static_cast<int64_t>(duration.as<double>());
        else if (duration.get_type() == sol::type::string)
        {
            uint64_t v = 0;
            if (parse_duration_seconds(duration.as<std::string>(), 315360000, v) != duration_parse::ok)
                return {sol::make_object(L, sol::lua_nil),
                        sol::make_object(L, "a ban's duration is seconds or a number with s, m, h, d or w")};
            secs = static_cast<int64_t>(v);
        }
        std::string why;
        if (!run->script_ban(prefix, secs, why))
            return {sol::make_object(L, sol::lua_nil), sol::make_object(L, why)};
        return {sol::make_object(L, true), sol::make_object(L, sol::lua_nil)};
    };
    // self.unban(prefix) -- true when a ban of exactly that prefix was lifted.
    self["unban"] = [rt](std::string prefix) -> bool {
        auto* run = rt->run();
        return run && run->script_unban(prefix);
    };
    // self.rate(packets) -- the packets a second one source may send each CPU before XDP drops the rest.
    self["rate"] = [rt](double per_second) -> bool {
        auto* run = rt->run();
        if (!run || per_second < 1 || per_second > 1e9)
            return false;
        run->script_rate(static_cast<uint64_t>(per_second));
        return true;
    };
}

}   // namespace socketley::shield

#else

namespace socketley::shield
{

int64_t hook_report(shield_instance&, const ip_block&, reason, std::string_view, std::string_view, bool& spare)
{
    spare = false;
    return -1;
}

}   // namespace socketley::shield

#endif
