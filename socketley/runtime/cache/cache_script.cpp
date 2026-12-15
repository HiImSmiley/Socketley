#include "cache_script.h"

#ifndef SOCKETLEY_NO_LUA

#include "resp_parser.h"
#include "../../shared/lua/lua_context.h"
#include "../../shared/lua/lua_redis_libs.h"

#include <openssl/evp.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <vector>

namespace socketley {

// ─── SHA1 ───────────────────────────────────────────────────────────────────

std::string cache_script_engine::sha1_hex(std::string_view in)
{
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int  len = 0;
    EVP_MD_CTX*   ctx = EVP_MD_CTX_new();
    if (!ctx) return {};
    std::string out;
    if (EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr) == 1
        && EVP_DigestUpdate(ctx, in.data(), in.size()) == 1
        && EVP_DigestFinal_ex(ctx, md, &len) == 1)
    {
        static const char hex[] = "0123456789abcdef";
        out.reserve(len * 2);
        for (unsigned i = 0; i < len; ++i)
        { out += hex[md[i] >> 4]; out += hex[md[i] & 0xF]; }
    }
    EVP_MD_CTX_free(ctx);
    return out;
}

namespace {

// ─── Lua text ───────────────────────────────────────────────────────────────

// Past the long bracket "[=*[ ... ]=*]" at i, i + 1 when none opens there, npos when it is never closed.
size_t lua_long_end(std::string_view t, size_t i)
{
    // t[i] is '[': "[[" or "[=*[" opens, its matching "]=*]" closes.
    size_t j = i + 1, eq = 0;
    while (j < t.size() && t[j] == '=') { ++eq; ++j; }
    if (j >= t.size() || t[j] != '[') return i + 1;
    const std::string close = "]" + std::string(eq, '=') + "]";
    const size_t e = t.find(close, j + 1);
    return e == std::string_view::npos ? std::string_view::npos : e + close.size();
}

// Where whitespace and comments from i end, npos when a long comment is never closed.
size_t lua_skip_blank(std::string_view t, size_t i)
{
    while (i < t.size())
    {
        if (std::isspace(static_cast<unsigned char>(t[i]))) ++i;
        else if (t.compare(i, 2, "--") == 0)
        {
            i += 2;
            if (i < t.size() && t[i] == '[')
            {
                const size_t e = lua_long_end(t, i);
                if (e == std::string_view::npos) return e;
                if (e != i + 1) { i = e; continue; }
            }
            const size_t nl = t.find('\n', i);
            i = nl == std::string_view::npos ? t.size() : nl + 1;
        }
        else break;
    }
    return i;
}

// Past one token that is not blank: a string, a long string, a name or a single character; npos when unclosed.
size_t lua_skip_token(std::string_view t, size_t i)
{
    const char c = t[i];
    if (c == '"' || c == '\'')
    {
        for (size_t j = i + 1; j < t.size(); ++j)
        {
            if (t[j] == '\\') ++j;
            else if (t[j] == c) return j + 1;
            else if (t[j] == '\n') return std::string_view::npos;
        }
        return std::string_view::npos;
    }
    if (c == '[') return lua_long_end(t, i);
    if (std::isalnum(static_cast<unsigned char>(c)) || c == '_')
    {
        while (i < t.size() && (std::isalnum(static_cast<unsigned char>(t[i])) || t[i] == '_')) ++i;
        return i;
    }
    return i + 1;
}

bool lua_name_at(std::string_view t, size_t i, std::string_view name)
{
    return t.compare(i, name.size(), name) == 0 &&
           (i + name.size() == t.size() ||
            !(std::isalnum(static_cast<unsigned char>(t[i + name.size()])) || t[i + name.size()] == '_'));
}

// "return redis.call(...)" made "return (redis.call(...))", which returns the same one value: LuaJIT drops the frame of
// a tail call, where Redis's Lua keeps it, and an error raised there must name the script's line as Redis's does.
void keep_call_frames(std::string& text)
{
    const std::string_view t(text);
    std::vector<std::pair<size_t, char>> ins;
    size_t i = 0;
    while (i < t.size())
    {
        i = lua_skip_blank(t, i);
        if (i >= t.size()) break;
        if (!lua_name_at(t, i, "return"))
        {
            i = lua_skip_token(t, i);
            continue;
        }
        i += 6;
        size_t j = lua_skip_blank(t, i);
        if (j >= t.size() || !lua_name_at(t, j, "redis")) continue;
        const size_t from = j;
        j = lua_skip_blank(t, j + 5);
        if (j >= t.size() || t[j] != '.') continue;
        j = lua_skip_blank(t, j + 1);
        if (j >= t.size()) break;
        if (lua_name_at(t, j, "call")) j += 4;
        else if (lua_name_at(t, j, "pcall")) j += 5;
        else continue;
        j = lua_skip_blank(t, j);
        if (j >= t.size() || t[j] != '(') continue;
        // The parenthesis that closes the call, past the strings and comments inside it.
        size_t k = j + 1;
        int depth = 1;
        while (k < t.size() && depth > 0)
        {
            k = lua_skip_blank(t, k);
            if (k >= t.size()) break;
            if (t[k] == '(') ++depth;
            else if (t[k] == ')') --depth;
            k = lua_skip_token(t, k);
        }
        if (depth == 0)
        {
            ins.emplace_back(from, '(');
            ins.emplace_back(k, ')');
        }
        i = j + 1;
    }
    std::sort(ins.begin(), ins.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    for (const auto& [at, ch] : ins) text.insert(at, 1, ch);
}

}  // namespace

bool cache_script_engine::compile(std::string_view body, std::string& err)
{
    if (m_compiled.find(body) != m_compiled.end())
        return true;
    ensure_state();
    // Named so a compile error points at "user_script" the way Redis's
    // does, rather than at the script's own first line quoted back.
    // Text only, because LuaJIT runs bytecode unverified and a crafted
    // chunk from any client that can reach the port is native code.
    // A shebang line (#!lua flags=...) is read as a comment, as Redis strips it, so the line numbers stay.
    std::string text(body);
    if (text.size() >= 2 && text[0] == '#' && text[1] == '!') text[0] = text[1] = '-';
    keep_call_frames(text);
    sol::load_result lr = m_box.lua().load(text, "@user_script", sol::load_mode::text);
    if (!lr.valid())
    {
        sol::error e = lr;
        err = lua_sandbox::one_line(e.what());
        return false;
    }
    m_compiled.emplace(std::string(body), lr.get<sol::protected_function>());
    return true;
}

std::string cache_script_engine::load(std::string_view body, std::string& err)
{
    if (!compile(body, err))
        return {};
    std::string sha = remember(body);
    // Loaded by name, it is kept until SCRIPT FLUSH, whether or not EVAL had made it known first.
    m_eval.erase(body);
    return sha;
}

void cache_script_engine::trim_eval()
{
    while (m_depth == 0 && m_eval.size() > eval_kept)
    {
        const std::string& body = *m_eval.coldest().first;
        if (const auto s = m_sha_of.find(body); s != m_sha_of.end())
        {
            m_scripts.erase(s->second);
            m_sha_of.erase(s);
        }
        m_compiled.erase(body);
        m_eval.pop_coldest();
    }
}

std::string cache_script_engine::remember(std::string_view body)
{
    // A body that fails to compile is registered again by every EVAL of it,
    // and SCRIPT LOAD may be sent any number of times: each would be an
    // OpenSSL context and forty characters appended one at a time.
    //
    // The body is the thing we have; the digest is a name for it.  Naming it
    // twice gives the same answer, so the second time is a lookup.
    auto seen = m_sha_of.find(body);
    if (seen != m_sha_of.end())
        return seen->second;

    std::string sha = sha1_hex(body);
    if (!sha.empty())
    {
        m_scripts.emplace(sha, std::string(body));
        m_sha_of.emplace(std::string(body), sha);
    }
    return sha;
}

bool cache_script_engine::known(std::string_view sha) const
{
    return m_scripts.find(sha) != m_scripts.end();
}

const std::string* cache_script_engine::body_of(std::string_view sha) const
{
    auto it = m_scripts.find(sha);
    return it == m_scripts.end() ? nullptr : &it->second;
}

void cache_script_engine::flush()
{
    m_scripts.clear();
    // The reverse index goes with it, or SCRIPT FLUSH would leave load()
    // answering with the digest of a script the engine no longer holds.
    m_sha_of.clear();
    // And the compiled forms, or SCRIPT FLUSH would leave the memory it was
    // asked to release.
    m_compiled.clear();
    m_eval.clear();
}

// ─── The reply, read back ───────────────────────────────────────────────────
//
// redis.call hands the command to the cache and gets RESP back, which has to
// become a Lua value under Redis's rules: an integer is a number, a bulk
// string is a string, a nil is `false` -- not nil, because a nil in a table
// ends the array -- a status is a table with `ok` and an error is one with
// `err`.

namespace {

// Consumes one reply from `p` and pushes the Lua value.  False means the reply
// was malformed, which is a bug here rather than something a script can cause.
bool push_reply(lua_State* L, std::string_view& p)
{
    if (p.empty() || !lua_checkstack(L, 3)) return false;
    const char t = p.front();
    const size_t nl = p.find("\r\n");
    if (nl == std::string_view::npos) return false;
    const std::string_view head = p.substr(1, nl - 1);
    p.remove_prefix(nl + 2);

    switch (t)
    {
        case '+':
        case '-':
            // A status is a table so a script can tell +OK from the string
            // "OK", which is what Redis's own contract promises.
            lua_createtable(L, 0, 1);
            lua_pushlstring(L, head.data(), head.size());
            lua_setfield(L, -2, t == '+' ? "ok" : "err");
            return true;
        case ':':
        {
            long long v = 0;
            std::from_chars(head.data(), head.data() + head.size(), v);
            lua_pushnumber(L, static_cast<lua_Number>(v));
            return true;
        }
        case '$':
        {
            long long n = -1;
            std::from_chars(head.data(), head.data() + head.size(), n);
            if (n < 0) { lua_pushboolean(L, 0); return true; }
            if (p.size() < static_cast<size_t>(n) + 2) return false;
            lua_pushlstring(L, p.data(), static_cast<size_t>(n));
            p.remove_prefix(static_cast<size_t>(n) + 2);
            return true;
        }
        case '*':
        {
            long long n = -1;
            std::from_chars(head.data(), head.data() + head.size(), n);
            if (n < 0) { lua_pushboolean(L, 0); return true; }
            lua_createtable(L, static_cast<int>(n), 0);
            for (long long i = 0; i < n; ++i)
            {
                if (!push_reply(L, p)) return false;
                lua_rawseti(L, -2, static_cast<int>(i + 1));
            }
            return true;
        }
        default: return false;
    }
}

// And the other direction, for what the script returns.  A table is an array
// up to its first hole, which is Lua's own idea of where an array ends -- and
// `err` and `ok` are checked first, because a table carrying either is a reply
// and not a list.
// Read raw, because this runs outside the script's pcall: a table whose
// __index raised ended the worker, from one EVAL any client could send.
// False once `out` would pass `cap`, since a table naming one long string many times is a reply many times as long.
bool lua_to_resp(lua_State* L, int idx, std::string& out, size_t cap, int depth = 0)
{
    if (out.size() > cap) return false;
    if (depth > 16 || !lua_checkstack(L, 2)) { resp::encode_null_into(out); return true; }
    if (idx < 0) idx = lua_gettop(L) + idx + 1;

    size_t len = 0;
    switch (lua_type(L, idx))
    {
        case LUA_TBOOLEAN:
            // false is a nil reply and true is 1: Lua has no other way to say
            // "no value", and Redis chose these.
            if (lua_toboolean(L, idx)) resp::encode_integer_into(out, 1);
            else                       resp::encode_null_into(out);
            return true;
        case LUA_TNUMBER:
            // Truncated towards zero, not rounded: a script returning 3.7 is
            // returning 3 on Redis, and a caller that wanted 3.7 has to return
            // a string.
        {
            // Saturated past int64's range and zero for NaN, where the plain cast is undefined.
            const double d = lua_tonumber(L, idx);
            const int64_t v = !(d == d) ? 0
                            : d >= 9223372036854775808.0  ? INT64_MAX
                            : d < -9223372036854775808.0  ? INT64_MIN
                                                          : static_cast<int64_t>(d);
            resp::encode_integer_into(out, v);
            return true;
        }
        case LUA_TSTRING:
        {
            const char* s = lua_tolstring(L, idx, &len);
            if (len > cap - out.size()) return false;
            resp::encode_bulk_into(out, std::string_view(s, len));
            return true;
        }
        case LUA_TTABLE:
        {
            lua_pushliteral(L, "err");
            lua_rawget(L, idx);
            if (lua_type(L, -1) == LUA_TSTRING)
            {
                const char* s = lua_tolstring(L, -1, &len);
                if (len > cap - out.size()) { lua_pop(L, 1); return false; }
                resp::encode_error_code_into(out, std::string_view(s, len));
                lua_pop(L, 1);
                return true;
            }
            lua_pop(L, 1);
            lua_pushliteral(L, "ok");
            lua_rawget(L, idx);
            if (lua_type(L, -1) == LUA_TSTRING)
            {
                const char* s = lua_tolstring(L, -1, &len);
                if (len > cap - out.size()) { lua_pop(L, 1); return false; }
                resp::encode_simple_into(out, std::string_view(s, len));
                lua_pop(L, 1);
                return true;
            }
            lua_pop(L, 1);

            // The length is where the first hole is, so { 1, 2, nil, 4 } is
            // two elements -- Lua's rule, and Redis follows it.
            int n = 0;
            while (true)
            {
                lua_rawgeti(L, idx, n + 1);
                const bool hole = lua_isnil(L, -1);
                lua_pop(L, 1);
                if (hole) break;
                ++n;
            }
            resp::encode_array_header_into(out, n);
            for (int i = 1; i <= n; ++i)
            {
                lua_rawgeti(L, idx, i);
                const bool fits = lua_to_resp(L, -1, out, cap, depth + 1);
                lua_pop(L, 1);
                if (!fits) return false;
            }
            return true;
        }
        default:
            resp::encode_null_into(out);
            return true;
    }
}

}  // namespace

// tostring as Redis 8.12's scripts have it: a table, function, thread or userdata without __tostring reads
// "<type>: <opaque>", since its address would tell a script where the server keeps things.
static int opaque_tostring(lua_State* L)
{
    luaL_checkany(L, 1);
    const int t = lua_type(L, 1);
    const bool referenced = t == LUA_TTABLE || t == LUA_TFUNCTION || t == LUA_TTHREAD || t == LUA_TUSERDATA ||
                            t == LUA_TLIGHTUSERDATA;
    if (referenced && !luaL_getmetafield(L, 1, "__tostring"))
    {
        lua_pushfstring(L, "%s: <opaque>", luaL_typename(L, 1));
        return 1;
    }
    if (referenced) lua_pop(L, 1);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_pushvalue(L, 1);
    lua_call(L, 1, 1);
    return 1;
}

// ─── redis.call ─────────────────────────────────────────────────────────────

int cache_script_engine::call_raising(lua_State* L)
{
    auto* self = static_cast<cache_script_engine*>(lua_touserdata(L, lua_upvalueindex(1)));
    // Raised here, where nothing is left to destroy, and not inside run_call.
    if (self->run_call(L, true)) return 1;
    return lua_error(L);
}

int cache_script_engine::call_protected(lua_State* L)
{
    auto* self = static_cast<cache_script_engine*>(lua_touserdata(L, lua_upvalueindex(1)));
    if (self->run_call(L, false)) return 1;
    lua_createtable(L, 0, 1);
    lua_insert(L, -2);
    lua_setfield(L, -2, "err");
    return 1;
}

int cache_script_engine::run_call(lua_State* L, bool raising)
{
    const int argc = lua_gettop(L);
    if (argc == 0 || !m_call)
    {
        lua_pushliteral(L, "Please specify at least one argument for redis.call()");
        return 0;
    }

    // Taken rather than borrowed, so nothing the command runs can write into them.
    std::vector<std::string_view> args;
    args.swap(m_args);
    args.clear();
    for (int i = 1; i <= argc; ++i)
    {
        const int t = lua_type(L, i);
        if (t == LUA_TNUMBER)
        {
            // An integer argument is spelled without a decimal point,
            // because `redis.call('expire', k, 60)` must not send "60.0".
            // The text replaces the number on the stack, which keeps it alive
            // for as long as the view below.
            const double d = lua_tonumber(L, i);
            char buf[40];
            int  n;
            if (d >= -9223372036854775808.0 && d < 9223372036854775808.0 &&
                d == static_cast<double>(static_cast<long long>(d)))
                n = std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(d));
            else
                n = std::snprintf(buf, sizeof(buf), "%.17g", d);
            lua_pushlstring(L, buf, static_cast<size_t>(n));
            lua_replace(L, i);
        }
        else if (t != LUA_TSTRING)
        {
            m_args.swap(args);
            lua_pushliteral(L, "Lua redis lib command arguments must be strings or integers");
            return 0;
        }
        size_t len = 0;
        const char* s = lua_tolstring(L, i, &len);
        args.emplace_back(s, len);
    }

    std::string reply;
    reply.swap(m_reply_buf);
    reply.clear();
    (*m_call)(args, reply);

    int ok = 1;
    std::string_view p(reply);
    // redis.call raises what redis.pcall returns, which is the whole
    // difference between them.
    if (raising && !p.empty() && p.front() == '-')
    {
        // Where the script called from, as luaL_error would name it ("user_script:2: ").
        luaL_where(L, 1);
        const char* w = lua_tostring(L, -1);
        const char* colon = w ? std::strchr(w, ':') : nullptr;
        m_err_line = colon ? std::atoi(colon + 1) : 0;
        lua_pop(L, 1);
        const size_t nl = p.find("\r\n");
        const std::string_view msg = p.substr(1, nl == std::string_view::npos ? p.size() - 1 : nl - 1);
        lua_pushlstring(L, msg.data(), msg.size());
        ok = 0;
    }
    else if (!push_reply(L, p))
    {
        lua_settop(L, argc);
        lua_pushliteral(L, "the cache answered something this cannot read");
        ok = 0;
    }

    m_args.swap(args);
    // Not a large one, which would stay held by a cache that scripted it once.
    if (reply.capacity() <= 64 * 1024) m_reply_buf.swap(reply);
    return ok;
}

// ─── The state ──────────────────────────────────────────────────────────────

cache_script_engine::~cache_script_engine() = default;

void cache_script_engine::ensure_state()
{
    if (m_ready) return;
    m_ready = true;
    m_box.open(script_heap_max);
    sol::state& lua = m_box.lua();
    lua_State* L = m_box.state();

    // Built ONCE.  These closures read m_call rather than capturing it, so the
    // table survives between evals -- rebuilding it per call cost as much as
    // the script did.
    sol::table redis = lua.create_table();
    redis.push();
    lua_pushlightuserdata(L, this);
    lua_pushcclosure(L, &cache_script_engine::call_raising, 1);
    lua_setfield(L, -2, "call");
    lua_pushlightuserdata(L, this);
    lua_pushcclosure(L, &cache_script_engine::call_protected, 1);
    lua_setfield(L, -2, "pcall");
    lua_pop(L, 1);
    redis.set_function("error_reply", [this](std::string m) {
        sol::table t = m_box.lua().create_table(); t["err"] = std::move(m); return t; });
    redis.set_function("status_reply", [this](std::string m) {
        sol::table t = m_box.lua().create_table(); t["ok"] = std::move(m); return t; });
    redis.set_function("sha1hex", [](std::string x) { return sha1_hex(x); });
    // Named for what it is rather than left out, so a script that logs does not
    // fail on an unknown field -- and nothing is written anywhere.
    redis.set_function("log", [](sol::variadic_args) {});
    redis["LOG_DEBUG"] = 0; redis["LOG_VERBOSE"] = 1;
    redis["LOG_NOTICE"] = 2; redis["LOG_WARNING"] = 3;
    // The version the cache answers INFO with, as the load's API gives it too.
    redis["REDIS_VERSION"] = "8.12.2";
    redis["REDIS_VERSION_NUM"] = 0x080c02;
    lua["redis"]  = redis;
    lua["server"] = redis;      // Redis 7's second name for the same table
    // LuaJIT's own bit library, which Redis's Lua carries as `bit`.
    lua_pushcfunction(L, luaopen_bit);
    lua_pushliteral(L, "bit");
    lua_call(L, 1, 0);
    // And cjson, cmsgpack and struct, the other three libraries a Redis script may count on.
    socketley::lua_redis::open(L, static_cast<size_t>(m_box.heap_max()));
    // The original tostring stays the wrapper's upvalue, so scalars and __tostring keep their conversions.
    lua_getglobal(L, "tostring");
    lua_pushcclosure(L, &opaque_tostring, 1);
    lua_setglobal(L, "tostring");

    // KEYS and ARGV are bound HERE, before the globals are sealed below, and
    // refilled per call thereafter.  Binding them lazily would mean the first
    // eval writing a global into a table that no longer accepts one.
    m_keys_tbl = lua.create_table();
    m_argv_tbl = lua.create_table();
    lua["KEYS"] = m_keys_tbl;
    lua["ARGV"] = m_argv_tbl;

    // ─── AND THEN THE GLOBALS ARE SEALED ────────────────────────────────────
    //
    // One interpreter serves every script on this cache, so its global table
    // is shared: `x = 1` in one script was readable by the next one, and by
    // every script after it for the life of the process.  That is a channel
    // between two clients that neither asked for -- a script can leave a value
    // behind and another can find it -- and it is state that no FLUSH clears.
    //
    // Redis guards this with a metatable and so does this now: writing a
    // global raises, naming the variable.  Reads are left alone, because an
    // undefined global reading as nil is ordinary Lua and blocking the write
    // is what closes the channel.
    //
    // The cost is that `function f() end` at the top level of a script is a
    // global and now fails; `local function f() end` is the spelling, and it
    // is the spelling Redis requires too.
    // Two locks, because the metatable alone is not one.  rawset goes straight
    // past __newindex -- measured: `rawset(_G, "sneak", 1)` stored, and the
    // next script read it back -- and table.insert would reach the same table
    // by number.  Every one of those routes needs a REFERENCE to the globals
    // table, so the name is taken away first and the metatable then covers the
    // ordinary assignment that needs no name at all.
    //
    // getfenv and setfenv are already nil in this sandbox, and load, loadstring
    // and require with them, so there is no second way to name it.
    //
    // And the names that already exist are locked too, which the metatable
    // alone did not do: `redis.call = f` or `redis = nil` in one script held
    // for every later script from every client, so the globals move into a
    // backing table behind __index, the libraries behind read-only proxies,
    // the string metatable behind __metatable, and rawset out of reach.
    // KEYS and ARGV get a protected metatable, since one planted there by a script would answer every later script's reads.
    m_box.seal({"KEYS", "ARGV"});
}

bool cache_script_engine::eval(std::string_view body,
                               std::span<const std::string_view> keys,
                               std::span<const std::string_view> argv,
                               const command_fn& call,
                               std::string& resp_out,
                               std::string& err)
{
    ensure_state();

    // Refilled, not rebuilt.  The tables and their two global bindings are made
    // once; a call only writes the elements it needs and clears whatever the
    // previous script left past its own end.
    // Every other entry is walked out of the table, since a script may write KEYS[5] itself and no length finds it.
    // Written raw, and no script can give either table a metatable: ensure_state() protects both.
    lua_State* L = m_box.state();
    const auto refill = [L](const sol::table& t, std::span<const std::string_view> v)
    {
        t.push();
        for (size_t i = 0; i < v.size(); ++i)
        {
            lua_pushlstring(L, v[i].data(), v[i].size());
            lua_rawseti(L, -2, static_cast<int>(i + 1));
        }
        lua_pushnil(L);
        while (lua_next(L, -2) != 0)
        {
            lua_pop(L, 1);
            if (lua_type(L, -1) == LUA_TNUMBER)
            {
                const lua_Number d = lua_tonumber(L, -1);
                if (d >= 1 && d <= static_cast<lua_Number>(v.size()) && d == static_cast<lua_Number>(static_cast<int64_t>(d)))
                    continue;
            }
            lua_pushvalue(L, -1);
            lua_pushnil(L);
            lua_rawset(L, -4);
        }
        lua_pop(L, 1);
    };
    refill(m_keys_tbl, keys);
    refill(m_argv_tbl, argv);

    // For the duration of this call only: the closures in the `redis` table
    // read it, and what it held before is put back on the way out, so an eval
    // that redis.call started leaves the outer script its own.
    struct call_guard
    {
        const command_fn** slot; const command_fn* prev;
        ~call_guard() { *slot = prev; }
    } cg{ &m_call, m_call };
    m_call = &call;
    m_err_line = 0;

    // Looked up by the body itself.  The SHA it used to be keyed by cost an
    // OpenSSL context allocation and a forty-character string build on every
    // call, to arrive at a name for something we were already holding.
    // Counted for this call, so trim_eval() never drops the chunk an outer script is still running.
    struct depth_guard
    {
        int& d;
        cache_script_engine* e;
        ~depth_guard() { if (--d == 0) e->trim_eval(); }
    } dg{ ++m_depth, this };
    // A script already at the front, the one a client runs over and over, skips the hash a move to the front would cost.
    if (const std::string* front = m_eval.hottest().first; !front || *front != body)
        m_eval.touch(body);

    auto cached = m_compiled.find(body);
    if (cached == m_compiled.end())
    {
        // Compiled before it is made known, so a body that does not compile has no SHA, as on Redis.
        if (!compile(body, err))
            return false;
        cached = m_compiled.find(body);
        // EVAL loads as well as runs, so the SHA it would have under SCRIPT
        // LOAD works afterwards -- which is what lets a client try EVALSHA
        // first and fall back once.  Here and not per call: SCRIPT FLUSH empties
        // both maps, so a body compiled is a body loaded.
        // Made known by EVAL alone it is one of the scripts kept only while they are run often enough.
        const bool pinned = m_sha_of.find(body) != m_sha_of.end() && !m_eval.contains(body);
        remember(body);
        if (!pinned && !m_eval.contains(body))
            m_eval.use(std::string(body));
    }

    // Armed for this call, and NOT hoisted out of it: this is what stops a
    // `while true do end` from holding the event loop for ever.  It was lost
    // once already when the compile moved into a cache -- the scope sat
    // between the lines that were replaced -- and the deadline test caught it
    // by running past its own timeout while the cache stopped answering.
    lua_deadline::scope deadline(L, "a script", lua_deadline::default_ms(), "cache eval");

    const int64_t used_before = m_box.used();
    bool ran = true;
    {
        // Armed for the script alone, since a refusal outside its pcall would be a panic that ends the worker.
        lua_sandbox::heap_scope heap(m_box);
        sol::protected_function_result r = cached->second();
        heap.close();

        if (!r.valid())
        {
            sol::error e = r;
            err = lua_sandbox::one_line(e.what());
            if (err.find("not enough memory") != std::string::npos)
                err = "OOM the script asked for more than the " + std::to_string(script_heap_max >> 20)
                    + " MiB a script may hold";
            else
                err = where(std::move(err), sha1_hex(body), "@user_script", m_err_line);
            ran = false;
        }
        else if (r.return_count() > 0)
        {
            const size_t at = resp_out.size();
            if (!lua_to_resp(L, r.stack_index(), resp_out, at + script_reply_max))
            {
                resp_out.resize(at);
                err = "the script's reply is longer than the " + std::to_string(script_reply_max >> 20)
                    + " MiB a script may return";
                ran = false;
            }
        }
        else resp::encode_null_into(resp_out);
    }
    // A script that grew the state by much leaves it collected, so its garbage is not the next one's head start.
    if (m_box.used() - used_before > int64_t{16} << 20) lua_gc(L, LUA_GCCOLLECT, 0);
    return ran;
}

// A script's error as Redis ends it: the script's name and the line it stopped at, read from a Lua error's own
// "user_script:N:" or taken where redis.call raised.
std::string cache_script_engine::where(std::string err, std::string_view name, std::string_view chunk, int line)
{
    const std::string_view bare = chunk.substr(1);
    if (err.size() > bare.size() && err.compare(0, bare.size(), bare) == 0 && err[bare.size()] == ':')
        line = std::atoi(err.c_str() + bare.size() + 1);
    err += " script: ";
    err.append(name);
    err += ", on ";
    err.append(chunk);
    err += ':';
    err += std::to_string(line);
    err += '.';
    return err;
}

// ─── FUNCTION ───────────────────────────────────────────────────────────────

namespace {

// Redis's word for a write to a table a library may only read.
constexpr const char* readonly_text = "Attempt to modify a readonly table";

int raise_missing(lua_State* L, int key)
{
    const char* k = lua_type(L, key) == LUA_TSTRING ? lua_tostring(L, key) : "?";
    return luaL_error(L, "Script attempted to access nonexistent global variable '%s'", k);
}

// A name Redis takes for a library or a function: letters, digits and underscores, at least one.
bool fn_name_ok(std::string_view n)
{
    if (n.empty()) return false;
    for (const char c : n)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_') return false;
    return true;
}

// redis.register_function's refusals, as Redis raises them: the code first and no position.
int fn_raise(lua_State* L, const char* msg)
{
    lua_pushfstring(L, "ERR %s", msg);
    return lua_error(L);
}

}  // namespace

int cache_script_engine::fn_readonly(lua_State* L)
{
    return luaL_error(L, "%s", readonly_text);
}

// The load's globals: `redis` (the registration API) and nothing else.
int cache_script_engine::fn_load_index(lua_State* L)
{
    lua_pushvalue(L, 2);
    lua_rawget(L, lua_upvalueindex(1));
    if (!lua_isnil(L, -1)) return 1;
    return raise_missing(L, 2);
}

// A callback's globals: the scripts' own, an unknown name an error as Redis makes it.
int cache_script_engine::fn_run_index(lua_State* L)
{
    lua_pushvalue(L, 2);
    lua_gettable(L, LUA_GLOBALSINDEX);
    if (!lua_isnil(L, -1)) return 1;
    return raise_missing(L, 2);
}

int cache_script_engine::fn_register(lua_State* L)
{
    auto* self = static_cast<cache_script_engine*>(lua_touserdata(L, lua_upvalueindex(1)));
    if (!self->m_fn_loading || !self->m_fn_out)
        return fn_raise(L, "redis.register_function can only be called on FUNCTION LOAD command");
    function_reg r;
    const int argc = lua_gettop(L);
    int cb = 0;
    if (argc == 1)
    {
        if (!lua_istable(L, 1))
            return fn_raise(L, "calling redis.register_function with a single argument is only applicable to Lua "
                                 "table (representing named arguments).");
        bool has_name = false;
        lua_pushnil(L);
        while (lua_next(L, 1) != 0)
        {
            const char* k = lua_type(L, -2) == LUA_TSTRING ? lua_tostring(L, -2) : "";
            const std::string_view key(k);
            if (key == "function_name")
            {
                if (lua_type(L, -1) != LUA_TSTRING)
                    return fn_raise(L, "function_name argument given to redis.register_function must be a string");
                size_t len = 0;
                const char* s = lua_tolstring(L, -1, &len);
                r.name.assign(s, len);
                has_name = true;
            }
            else if (key == "description")
            {
                if (lua_type(L, -1) != LUA_TSTRING)
                    return fn_raise(L, "description argument given to redis.register_function must be a string");
                size_t len = 0;
                const char* s = lua_tolstring(L, -1, &len);
                r.desc.assign(s, len);
            }
            else if (key == "callback")
            {
                if (lua_type(L, -1) != LUA_TFUNCTION)
                    return fn_raise(L, "callback argument given to redis.register_function must be a function");
                cb = 1;
            }
            else if (key == "flags")
            {
                if (lua_type(L, -1) != LUA_TTABLE)
                    return fn_raise(L, "flags argument to redis.register_function must be a table representing "
                                         "function flags");
                const int t = lua_gettop(L);
                lua_pushnil(L);
                while (lua_next(L, t) != 0)
                {
                    const std::string_view f = lua_type(L, -1) == LUA_TSTRING ? lua_tostring(L, -1) : "";
                    if (f == "no-writes") r.flags |= fn_no_writes;
                    else if (f == "allow-oom") r.flags |= fn_allow_oom;
                    else if (f == "allow-stale") r.flags |= fn_allow_stale;
                    else if (f == "no-cluster") r.flags |= fn_no_cluster;
                    else if (f == "allow-cross-slot-keys") r.flags |= fn_allow_cross_slot;
                    else return fn_raise(L, "unknown flag given");
                    lua_pop(L, 1);
                }
            }
            else
                return fn_raise(L, "unknown argument given to redis.register_function");
            lua_pop(L, 1);
        }
        if (!has_name) return fn_raise(L, "redis.register_function must get a function name argument");
        if (cb == 0) return fn_raise(L, "redis.register_function must get a callback argument");
        // The table's callback, found again, now that the walk is over.
        lua_getfield(L, 1, "callback");
    }
    else if (argc == 2)
    {
        if (lua_type(L, 1) != LUA_TSTRING)
            return fn_raise(L, "first argument to redis.register_function must be a string");
        if (lua_type(L, 2) != LUA_TFUNCTION)
            return fn_raise(L, "second argument to redis.register_function must be a function");
        size_t len = 0;
        const char* s = lua_tolstring(L, 1, &len);
        r.name.assign(s, len);
        lua_pushvalue(L, 2);
    }
    else
        return fn_raise(L, "wrong number of arguments to redis.register_function");
    if (!fn_name_ok(r.name))
    {
        lua_pop(L, 1);
        return fn_raise(L, "Library names can only contain letters, numbers, or underscores(_) and must be at least "
                             "one character long");
    }
    r.ref = luaL_ref(L, LUA_REGISTRYINDEX);
    // The last registration of a name (its case aside) is the one the library keeps.
    std::vector<function_reg>& out = *self->m_fn_out;
    const auto same = [&](const function_reg& o) {
        if (o.name.size() != r.name.size()) return false;
        for (size_t i = 0; i < o.name.size(); ++i)
            if (std::tolower(static_cast<unsigned char>(o.name[i])) != std::tolower(static_cast<unsigned char>(r.name[i])))
                return false;
        return true;
    };
    for (auto it = out.begin(); it != out.end(); ++it)
        if (same(*it))
        {
            luaL_unref(L, LUA_REGISTRYINDEX, it->ref);
            out.erase(it);
            break;
        }
    out.push_back(std::move(r));
    return 0;
}

void cache_script_engine::ensure_functions()
{
    ensure_state();
    if (m_fn_env >= 0) return;
    lua_State* L = m_box.state();
    // The load's `redis`: register_function, the log and the version, read-only, an unknown name an error.
    lua_newtable(L);                                    // backing
    lua_pushlightuserdata(L, this);
    lua_pushcclosure(L, &cache_script_engine::fn_register, 1);
    lua_setfield(L, -2, "register_function");
    lua_getglobal(L, "redis");
    lua_getfield(L, -1, "log");
    lua_setfield(L, -3, "log");
    lua_pop(L, 1);
    static constexpr std::pair<const char*, int> levels[] = {
        {"LOG_DEBUG", 0}, {"LOG_VERBOSE", 1}, {"LOG_NOTICE", 2}, {"LOG_WARNING", 3}};
    for (const auto& [n, v] : levels)
    {
        lua_pushinteger(L, v);
        lua_setfield(L, -2, n);
    }
    lua_pushliteral(L, "8.12.2");
    lua_setfield(L, -2, "REDIS_VERSION");
    lua_pushinteger(L, 0x080c02);
    lua_setfield(L, -2, "REDIS_VERSION_NUM");
    const int backing = lua_gettop(L);
    lua_newtable(L);                                    // the load's redis, a proxy
    lua_newtable(L);                                    // its metatable
    lua_pushvalue(L, backing);
    lua_pushcclosure(L, &cache_script_engine::fn_load_index, 1);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, &cache_script_engine::fn_readonly);
    lua_setfield(L, -2, "__newindex");
    lua_pushboolean(L, 0);
    lua_setfield(L, -2, "__metatable");
    lua_setmetatable(L, -2);
    const int load_redis = lua_gettop(L);
    // The load's globals: only that `redis`.
    lua_newtable(L);
    lua_pushvalue(L, load_redis);
    lua_setfield(L, -2, "redis");
    const int load_globals = lua_gettop(L);
    lua_newtable(L);                                    // the metatable while loading
    lua_pushvalue(L, load_globals);
    lua_pushcclosure(L, &cache_script_engine::fn_load_index, 1);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, &cache_script_engine::fn_readonly);
    lua_setfield(L, -2, "__newindex");
    lua_pushboolean(L, 0);
    lua_setfield(L, -2, "__metatable");
    m_fn_load_mt = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_newtable(L);                                    // the metatable while a callback runs
    lua_pushcfunction(L, &cache_script_engine::fn_run_index);
    lua_setfield(L, -2, "__index");
    lua_pushcfunction(L, &cache_script_engine::fn_readonly);
    lua_setfield(L, -2, "__newindex");
    lua_pushboolean(L, 0);
    lua_setfield(L, -2, "__metatable");
    m_fn_run_mt = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_newtable(L);                                    // the environment itself
    lua_rawgeti(L, LUA_REGISTRYINDEX, m_fn_run_mt);
    lua_setmetatable(L, -2);
    m_fn_env = luaL_ref(L, LUA_REGISTRYINDEX);
    lua_settop(L, backing - 1);
}

bool cache_script_engine::load_library(std::string_view code, std::vector<function_reg>& out, std::string& err)
{
    ensure_functions();
    lua_State* L = m_box.state();
    const int top = lua_gettop(L);
    std::string text(code);
    if (text.size() >= 2 && text[0] == '#' && text[1] == '!') text[0] = text[1] = '-';
    keep_call_frames(text);
    if (luaL_loadbuffer(L, text.data(), text.size(), "@user_function") != 0)
    {
        err = "Error compiling function: " + lua_sandbox::one_line(lua_tostring(L, -1));
        lua_settop(L, top);
        return false;
    }
    lua_rawgeti(L, LUA_REGISTRYINDEX, m_fn_env);
    lua_setfenv(L, -2);
    // The environment answers with the load's API for this run alone.
    lua_rawgeti(L, LUA_REGISTRYINDEX, m_fn_env);
    lua_rawgeti(L, LUA_REGISTRYINDEX, m_fn_load_mt);
    lua_setmetatable(L, -2);
    lua_pop(L, 1);
    std::vector<function_reg> got;
    m_fn_out = &got;
    m_fn_loading = true;
    int rc = 0;
    {
        lua_deadline::scope deadline(L, "FUNCTION LOAD", 500, "cache function load");
        lua_sandbox::heap_scope heap(m_box);
        rc = lua_pcall(L, 0, 0, 0);
    }
    m_fn_loading = false;
    m_fn_out = nullptr;
    lua_rawgeti(L, LUA_REGISTRYINDEX, m_fn_env);
    lua_rawgeti(L, LUA_REGISTRYINDEX, m_fn_run_mt);
    lua_setmetatable(L, -2);
    lua_pop(L, 1);
    const auto drop_all = [&] {
        for (const function_reg& r : got) luaL_unref(L, LUA_REGISTRYINDEX, r.ref);
    };
    if (rc != 0)
    {
        const char* m = lua_tostring(L, -1);
        const std::string what = lua_sandbox::one_line(m ? m : "unknown error");
        if (what.find("exceeded the") != std::string::npos && what.find("deadline") != std::string::npos)
            err = "FUNCTION LOAD timeout";
        else
            err = "Error registering functions: " + (what.compare(0, 4, "ERR ") == 0 ? what : "ERR " + what);
        lua_settop(L, top);
        drop_all();
        return false;
    }
    lua_settop(L, top);
    if (got.empty())
    {
        err = "No functions registered";
        return false;
    }
    out = std::move(got);
    return true;
}

bool cache_script_engine::call_function(int ref, std::string_view name, std::span<const std::string_view> keys,
                                        std::span<const std::string_view> argv, const command_fn& call,
                                        std::string& resp_out, std::string& err)
{
    ensure_functions();
    m_err_line = 0;
    lua_State* L = m_box.state();
    const int top = lua_gettop(L);
    struct call_guard
    {
        const command_fn** slot; const command_fn* prev;
        ~call_guard() { *slot = prev; }
    } cg{ &m_call, m_call };
    m_call = &call;
    ++m_depth;
    lua_rawgeti(L, LUA_REGISTRYINDEX, ref);
    const auto table_of = [L](std::span<const std::string_view> v) {
        lua_createtable(L, static_cast<int>(v.size()), 0);
        for (size_t i = 0; i < v.size(); ++i)
        {
            lua_pushlstring(L, v[i].data(), v[i].size());
            lua_rawseti(L, -2, static_cast<int>(i + 1));
        }
    };
    table_of(keys);
    table_of(argv);
    bool ran = true;
    {
        lua_deadline::scope deadline(L, "a function", lua_deadline::default_ms(), "cache fcall");
        lua_sandbox::heap_scope heap(m_box);
        const int rc = lua_pcall(L, 2, 1, 0);
        heap.close();
        if (rc != 0)
        {
            const char* m = lua_tostring(L, -1);
            err = lua_sandbox::one_line(m ? m : "unknown error");
            if (err.find("not enough memory") != std::string::npos)
                err = "OOM the script asked for more than the " + std::to_string(script_heap_max >> 20)
                    + " MiB a script may hold";
            else
                err = where(std::move(err), name, "@user_function", m_err_line);
            ran = false;
        }
        else
        {
            const size_t at = resp_out.size();
            if (!lua_to_resp(L, -1, resp_out, at + script_reply_max))
            {
                resp_out.resize(at);
                err = "the script's reply is longer than the " + std::to_string(script_reply_max >> 20)
                    + " MiB a script may return";
                ran = false;
            }
        }
    }
    lua_settop(L, top);
    --m_depth;
    return ran;
}

void cache_script_engine::drop_function(int ref)
{
    if (ref >= 0 && m_ready) luaL_unref(m_box.state(), LUA_REGISTRYINDEX, ref);
}

}  // namespace socketley

#endif  // SOCKETLEY_NO_LUA
