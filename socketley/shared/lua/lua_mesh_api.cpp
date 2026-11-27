#ifndef SOCKETLEY_NO_LUA

#include "lua_mesh_api.h"

#include "lua_context.h"
#include "../ipc/call_markers.h"
#include "../runtime/runtime_instance.h"

#include <vector>

namespace
{

using verb = lua_mesh_client::verb;

const char* usage(verb v)
{
    switch (v)
    {
        case verb::nodes:      return "socketley.mesh.nodes(runtime [, callback])";
        case verb::peers:      return "socketley.mesh.peers(runtime [, callback])";
        case verb::whois:      return "socketley.mesh.whois(runtime, address or name [, callback])";
        case verb::show:       return "socketley.mesh.show(runtime, node [, callback])";
        case verb::approve:    return "socketley.mesh.approve(runtime, node [, callback])";
        case verb::expire:     return "socketley.mesh.expire(runtime, node [, callback])";
        case verb::forget:     return "socketley.mesh.forget(runtime, node [, callback])";
        case verb::rename:     return "socketley.mesh.rename(runtime, node, name [, callback])";
        case verb::tag:        return "socketley.mesh.tag(runtime, node, tags [, callback])";
        case verb::member_add:
            return "socketley.mesh.member_add(runtime, name [, {hub = node, public_key = key, keepalive = seconds, "
                   "tags = tags, user = name}] [, callback])";
    }
    return "";
}

// A string that is one word of a verb: not empty, and no line break, which is what parts a verb's words.
bool word_at(lua_State* L, int idx, std::string& out)
{
    if (lua_type(L, idx) != LUA_TSTRING)
        return false;
    size_t n = 0;
    const char* p = lua_tolstring(L, idx, &n);
    out.assign(p, n);
    return !out.empty() && out.find_first_of("\r\n") == std::string::npos && out.find('\0') == std::string::npos;
}

std::vector<std::string_view> split(std::string_view s, char by)
{
    std::vector<std::string_view> out;
    while (true)
    {
        const size_t at = s.find(by);
        out.push_back(s.substr(0, at));
        if (at == std::string_view::npos)
            break;
        s.remove_prefix(at + 1);
    }
    return out;
}

void push_text(lua_State* L, std::string_view s)
{
    lua_pushlstring(L, s.data(), s.size());
}

// A column's name as a field: lower case.
void push_key(lua_State* L, std::string_view s)
{
    std::string k(s);
    for (char& c : k)
        c = static_cast<char>(c >= 'A' && c <= 'Z' ? c | 0x20 : c);
    push_text(L, k);
}

}   // namespace

lua_mesh_client::lua_mesh_client(lua_context& ctx, runtime_instance& owner)
    : lua_request_client(ctx, owner, "socketley.mesh", "mesh")
{
}

void lua_mesh_client::install(sol::state& lua, sol::table& sk)
{
    static constexpr function fns[] = {
        {"nodes", int(verb::nodes)},     {"peers", int(verb::peers)},   {"whois", int(verb::whois)},
        {"show", int(verb::show)},       {"approve", int(verb::approve)}, {"expire", int(verb::expire)},
        {"forget", int(verb::forget)},   {"rename", int(verb::rename)}, {"tag", int(verb::tag)},
        {"member_add", int(verb::member_add)},
    };
    install_table(lua, sk, "mesh", fns);
}

lua_mesh_client::mode lua_mesh_client::begin(lua_State* L, int tag)
{
    const verb v = static_cast<verb>(tag);
    const int nargs = lua_gettop(L);
    const bool has_cb = nargs >= 1 && lua_type(L, nargs) == LUA_TFUNCTION;
    const int logical = has_cb ? nargs - 1 : nargs;
    const auto shape = [&] { return refuse(std::string("usage: ") + usage(v)); };

    std::string target, a, b;
    if (logical < 1 || !word_at(L, 1, target))
        return shape();
    // What changes a network is the coordination's own script's to ask, not any runtime's that names it.
    const bool changes = v == verb::approve || v == verb::expire || v == verb::forget || v == verb::rename ||
                         v == verb::tag || v == verb::member_add;
    if (changes && !(m_owner.get_type() == runtime_mesh && m_owner.get_name() == target))
        return refuse("socketley.mesh: only the script of the coordination itself changes its network; this is " +
                      std::string(m_owner.get_name()));
    // The verb's words, a line break between each, as the daemon's own mesh verbs send them.
    std::string words;
    switch (v)
    {
        case verb::nodes:
        case verb::peers:
            if (logical != 1)
                return shape();
            words = v == verb::nodes ? "nodes" : "peers";
            break;
        case verb::whois:
        case verb::show:
        case verb::approve:
        case verb::expire:
        case verb::forget:
            if (logical != 2 || !word_at(L, 2, a))
                return shape();
            words = std::string(v == verb::whois     ? "whois"
                                : v == verb::show    ? "show"
                                : v == verb::approve ? "approve"
                                : v == verb::expire  ? "expire"
                                                     : "forget") +
                    "\n" + a;
            break;
        case verb::rename:
        case verb::tag:
            if (logical != 3 || !word_at(L, 2, a) || !word_at(L, 3, b))
                return shape();
            words = std::string(v == verb::rename ? "rename" : "tag") + "\n" + a + "\n" + b;
            break;
        case verb::member_add:
        {
            if (logical < 2 || logical > 3 || !word_at(L, 2, a) || (logical == 3 && lua_type(L, 3) != LUA_TTABLE))
                return shape();
            words = "member\nadd\n" + a;
            if (logical == 3)
                for (const auto& [field, flag] : {std::pair{"hub", "--hub"}, std::pair{"public_key", "--public-key"},
                                                  std::pair{"keepalive", "--keepalive"}, std::pair{"tags", "--tags"},
                                                  std::pair{"user", "--user"}})
                {
                    lua_getfield(L, 3, field);
                    const int t = lua_type(L, -1);
                    std::string value;
                    bool ok = t == LUA_TNIL;
                    if (t == LUA_TNUMBER)
                    {
                        value = std::to_string(static_cast<long long>(lua_tonumber(L, -1)));
                        ok = true;
                    }
                    else if (t == LUA_TSTRING)
                        ok = word_at(L, -1, value);
                    lua_pop(L, 1);
                    if (!ok)
                        return refuse(std::string("socketley.mesh.member_add: ") + field + " is a word, no line break in it");
                    if (!value.empty())
                        words += std::string("\n") + flag + "\n" + value;
                }
            break;
        }
    }
    std::string payload(socketley::mesh::call_marker);
    payload += words;
    return send(L, tag, target, std::move(payload));
}

int lua_mesh_client::push_values(lua_State* L, int tag, request_status st, std::string_view reply)
{
    const auto fail = [&](std::string_view why) {
        lua_pushnil(L);
        push_text(L, why);
        return 2;
    };
    if (st != request_status::ok)
        return fail(st == request_status::no_target ? "no runtime of that name answers socketley.mesh"
                                                    : request_status_text(st));
    // "0\n" and the answer, or "1\n" and why not.
    if (reply.size() < 2 || reply[1] != '\n' || (reply[0] != '0' && reply[0] != '1'))
        return fail("the answer could not be read; is the runtime a mesh runtime?");
    std::string_view text = reply.substr(2);
    while (!text.empty() && text.back() == '\n')
        text.remove_suffix(1);
    if (reply[0] == '1')
        return fail(text);
    const verb v = static_cast<verb>(tag);
    switch (v)
    {
        case verb::nodes:
        case verb::peers:
        {
            // A header of column names, then a row a line; a node's `peers` says its own state first, after a '#'.
            std::vector<std::string_view> header;
            lua_newtable(L);
            int row = 0;
            for (const std::string_view line : split(text, '\n'))
            {
                if (line.empty() || line.starts_with('#'))
                    continue;
                const std::vector<std::string_view> cells = split(line, '\t');
                if (header.empty())
                {
                    header = cells;
                    continue;
                }
                lua_newtable(L);
                for (size_t i = 0; i < cells.size() && i < header.size(); ++i)
                {
                    push_key(L, header[i]);
                    push_text(L, cells[i]);
                    lua_settable(L, -3);
                }
                // What follows the columns, as a node's "hub host:port".
                if (cells.size() > header.size())
                {
                    push_text(L, "more");
                    push_text(L, cells[header.size()]);
                    lua_settable(L, -3);
                }
                lua_rawseti(L, -2, ++row);
            }
            return 1;
        }
        case verb::whois:
        {
            const std::vector<std::string_view> cells = split(text.substr(0, text.find('\n')), '\t');
            if (cells.size() < 6)
                return fail("the answer could not be read");
            lua_newtable(L);
            static constexpr const char* names[] = {"name", "address", "address6", "user", "tags", "what"};
            for (size_t i = 0; i < 6; ++i)
            {
                push_text(L, names[i]);
                push_text(L, cells[i]);
                lua_settable(L, -3);
            }
            return 1;
        }
        case verb::show:
        {
            // "key: value" a line; the endpoints, of which there are several, as a list.
            lua_newtable(L);
            lua_newtable(L);
            int n = 0;
            for (const std::string_view line : split(text, '\n'))
            {
                const size_t colon = line.find(": ");
                if (colon == std::string_view::npos)
                    continue;
                const std::string_view key = line.substr(0, colon), value = line.substr(colon + 2);
                if (key == "endpoint")
                {
                    push_text(L, value);
                    lua_rawseti(L, -2, ++n);
                    continue;
                }
                push_text(L, key);
                push_text(L, value);
                lua_settable(L, -4);
            }
            lua_setfield(L, -2, "endpoints");
            return 1;
        }
        case verb::member_add:
            // The member's configuration, as `member add` prints it.
            push_text(L, text);
            return 1;
        default:
            lua_pushboolean(L, 1);
            return 1;
    }
}

#endif // SOCKETLEY_NO_LUA
