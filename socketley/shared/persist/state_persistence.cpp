#include "state_persistence.h"
#include <algorithm>
#include <cctype>
#include <climits>
#include <cmath>
#include <type_traits>
#include <limits>
#include <cstring>
#include "../runtime/runtime_instance.h"
#include "../../runtime/server/server_instance.h"
#include "../../runtime/client/client_instance.h"
#include "../../runtime/proxy/proxy_instance.h"
#include "../../runtime/cache/cache_instance.h"
#include "../../runtime/storage/storage_instance.h"
#include "../../runtime/dns/dns_instance.h"
#include "../../runtime/sync/sync_instance.h"
#include "../../runtime/idp/idp_instance.h"
#include "../../runtime/tunnel/tunnel_instance.h"
#include "../../runtime/db/db_instance.h"
#include "../../runtime/metrics/metrics_instance.h"
#include "../../runtime/mcp/mcp_instance.h"
#include "../../runtime/web/web_instance.h"
#include "../../runtime/stream/stream_instance.h"
#include "../../runtime/search/search_instance.h"
#include "../../runtime/mesh/mesh_instance.h"
#include "../../runtime/sql/sql_instance.h"
#include "../../runtime/shield/shield_instance.h"
#include "../../runtime/mqtt/mqtt_instance.h"
#include "../../runtime/mail/mail_instance.h"
#include "../../cli/command_hashing.h"
#include "../runtime/type_registry.h"

#include "../util/logging.h"
#include "../util/thread_stop.h"
#include "../util/text_list.h"
#include "../json/json_escape.h"
#include "replaced_file.h"

#include <fstream>
#include <unordered_map>
#include <sstream>
#include <charconv>
#include <stdexcept>
#include <cerrno>
#include <cstdio>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>

namespace fs = std::filesystem;

// ─── Minimal JSON helpers ───

namespace sp_detail {

std::string json_unescape(std::string_view s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] == '\\' && i + 1 < s.size())
        {
            ++i;
            switch (s[i])
            {
                case '"':  out += '"';  break;
                case '\\': out += '\\'; break;
                case '/':  out += '/';  break;
                case 'n':  out += '\n'; break;
                case 'r':  out += '\r'; break;
                case 't':  out += '\t'; break;
                case 'b':  out += '\b'; break;
                case 'f':  out += '\f'; break;
                case 'u':
                {
                    // json_escape writes \u00xx for every byte below 0x20, and
                    // nothing here read it back: `--log $'a\001b.log'` came out
                    // of a daemon restart as the seven literal characters
                    // a\u0001b, so the daemon held one path and the file named
                    // another.
                    unsigned cp = 0;
                    bool hex_ok = (i + 4 < s.size());
                    for (size_t d = 0; hex_ok && d < 4; ++d)
                    {
                        const char h = s[i + 1 + d];
                        cp <<= 4;
                        if      (h >= '0' && h <= '9') cp |= static_cast<unsigned>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= static_cast<unsigned>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= static_cast<unsigned>(h - 'A' + 10);
                        else hex_ok = false;
                    }
                    // Kept verbatim when it is not four hex digits, which is
                    // what this function does for every escape it does not
                    // know.
                    if (!hex_ok) { out += '\\'; out += 'u'; break; }
                    i += 4;
                    // A surrogate half on its own is not a codepoint, and
                    // U+FFFD is the answer lua_json.h's decoder gives it.
                    if (cp >= 0xD800 && cp <= 0xDFFF) cp = 0xFFFD;
                    if (cp < 0x80)
                        out += static_cast<char>(cp);
                    else if (cp < 0x800)
                    {
                        out += static_cast<char>(0xC0 | (cp >> 6));
                        out += static_cast<char>(0x80 | (cp & 0x3F));
                    }
                    else
                    {
                        out += static_cast<char>(0xE0 | (cp >> 12));
                        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
                        out += static_cast<char>(0x80 | (cp & 0x3F));
                    }
                    break;
                }
                default:   out += '\\'; out += s[i]; break;
            }
        }
        else
        {
            out += s[i];
        }
    }
    return out;
}

runtime_type str_to_type(std::string_view s)
{
    // The historical fallback for a name this process cannot resolve; readers
    // that must not silently repair compare cfg.type_name themselves.
    runtime_type t;
    if (type_registry::lookup(s, t))
        return t;
    return runtime_server;
}

const char* server_mode_str(uint8_t m)
{
    switch (m)
    {
        case 0: return "inout";
        case 1: return "in";
        case 2: return "out";
        case 3: return "master";
        default: return "inout";
    }
}

uint8_t str_to_server_mode(std::string_view s)
{
    switch (fnv1a(s))
    {
        case fnv1a("in"):     return 1;
        case fnv1a("out"):    return 2;
        case fnv1a("master"): return 3;
        default:              return 0;
    }
}

// The same comma spelling the flag takes, so a state file reads back as what
// was typed rather than as a number nobody can check.
std::string server_send_to_str(uint8_t mask)
{
    std::string out;
    if (mask & 1) out += "sender";
    if (mask & 2) { if (!out.empty()) out += ','; out += "others"; }
    if (mask & 4) { if (!out.empty()) out += ','; out += "master"; }
    return out;
}

uint8_t str_to_server_send_to(std::string_view s)
{
    uint8_t mask = 0;
    while (!s.empty())
    {
        switch (fnv1a(socketley::take_item(s)))
        {
            case fnv1a("sender"): mask |= 1; break;
            case fnv1a("others"): mask |= 2; break;
            case fnv1a("master"): mask |= 4; break;
            default: break;
        }
    }
    return mask;
}

const char* proxy_protocol_str(uint8_t p)
{
    return p == 1 ? "tcp" : "http";
}

uint8_t str_to_proxy_protocol(std::string_view s)
{
    return fnv1a(s) == fnv1a("tcp") ? 1 : 0;
}

const char* proxy_strategy_str(uint8_t s)
{
    switch (s)
    {
        case 1: return "random";
        case 2: return "lua";
        default: return "round-robin";
    }
}

uint8_t str_to_proxy_strategy(std::string_view s)
{
    switch (fnv1a(s))
    {
        case fnv1a("random"): return 1;
        case fnv1a("lua"):    return 2;
        default:              return 0;
    }
}

const char* cache_mode_str(uint8_t m)
{
    switch (m)
    {
        case 0: return "readonly";
        case 2: return "admin";
        default: return "readwrite";
    }
}

uint8_t str_to_cache_mode(std::string_view s)
{
    switch (fnv1a(s))
    {
        case fnv1a("readonly"): return 0;
        case fnv1a("admin"):    return 2;
        default:                return 1;
    }
}

const char* eviction_str(uint8_t e)
{
    switch (e)
    {
        case 1: return "allkeys-lru";
        case 2: return "allkeys-random";
        case 3: return "volatile-lru";
        case 4: return "volatile-random";
        case 5: return "volatile-ttl";
        default: return "noeviction";
    }
}

uint8_t str_to_eviction(std::string_view s)
{
    switch (fnv1a(s))
    {
        case fnv1a("allkeys-lru"):    return 1;
        case fnv1a("allkeys-random"): return 2;
        case fnv1a("volatile-lru"):    return 3;
        case fnv1a("volatile-random"): return 4;
        case fnv1a("volatile-ttl"):    return 5;
        default:                      return 0;
    }
}

// The document's top level read in one walk: where the value of each of its own keys begins, the first time the key
// is named.  Only the outermost object's keys count, so a field of "extra" that a registered type names `domain` is
// never read as the runtime's domain.  Every getter below looks its key up here: each used to walk the document from
// its start, about a hundred walks of the whole document for one read of it.
struct json_doc
{
    explicit json_doc(const std::string& t) : text(t)
    {
        int depth = 0;
        for (size_t pos = 0; pos < text.size(); ++pos)
        {
            const char c = text[pos];
            if (c == '{' || c == '[')
                ++depth;
            else if (c == '}' || c == ']')
                --depth;
            else if (c == '"')
            {
                size_t end = pos + 1;
                while (end < text.size() && text[end] != '"')
                {
                    if (text[end] == '\\' && end + 1 < text.size()) ++end;   // \" is not the end
                    ++end;
                }
                // A string that never ends hides every key after it.
                if (end >= text.size())
                    return;
                // A key is followed by a colon, without which the walk also takes a value that reads like a key name.
                const size_t colon = text.find_first_not_of(" \t\n\r", end + 1);
                if (depth == 1 && colon != std::string::npos && text[colon] == ':')
                {
                    const std::string_view key(text.data() + pos + 1, end - pos - 1);
                    const size_t v = text.find_first_not_of(" \t\n\r", colon + 1);
                    if (!at.emplace(key, v == std::string::npos ? text.size() : v).second)
                        twice.emplace_back(key);
                }
                // Past this token whether it was a key or a value, so a value is never examined as if it were a key.
                pos = end;
            }
        }
    }

    // Where the value of `key` begins, npos when the document does not name it.
    size_t value_of(std::string_view key) const
    {
        if (asked)
            asked->emplace(key);
        const auto it = at.find(key);
        return it == at.end() ? std::string::npos : it->second;
    }
    bool has(std::string_view key) const { return value_of(key) != std::string::npos; }

    // A value that is not of the kind its key holds, said once for each key.
    void bad(std::string_view key) const
    {
        if (malformed && std::find(malformed->begin(), malformed->end(), key) == malformed->end())
            malformed->emplace_back(key);
    }

    const std::string& text;
    std::unordered_map<std::string_view, size_t> at;
    std::vector<std::string> twice;
    // Filled for a reader that judges the document (`import`), null for one that only reads it.
    std::set<std::string, std::less<>>* asked = nullptr;
    std::vector<std::string>* malformed = nullptr;
};

// Where `json` stops being one JSON object (RFC 8259), npos when it is one: the reader above finds keys by their
// quotes and walks past anything else, so a missing comma or a stray word was read around and the import answered 0.
// One pass, nesting bounded, no value kept.
size_t not_json_at(std::string_view json)
{
    size_t i = 0;
    const auto ws = [&] {
        while (i < json.size() && (json[i] == ' ' || json[i] == '\t' || json[i] == '\n' || json[i] == '\r'))
            ++i;
    };
    const auto string = [&]() -> bool {
        if (i >= json.size() || json[i] != '"')
            return false;
        for (++i; i < json.size(); ++i)
        {
            const auto c = static_cast<unsigned char>(json[i]);
            if (c == '"')
            {
                ++i;
                return true;
            }
            if (c < 0x20)
                return false;
            if (c == '\\')
            {
                if (++i >= json.size())
                    return false;
                if (json[i] == 'u')
                {
                    for (int k = 0; k < 4; ++k)
                        if (++i >= json.size() || !std::isxdigit(static_cast<unsigned char>(json[i])))
                            return false;
                }
                else if (std::string_view("\"\\/bfnrt").find(json[i]) == std::string_view::npos)
                    return false;
            }
        }
        return false;
    };
    const auto number = [&]() -> bool {
        const size_t from = i;
        if (i < json.size() && json[i] == '-')
            ++i;
        const auto digits = [&] {
            const size_t d = i;
            while (i < json.size() && json[i] >= '0' && json[i] <= '9')
                ++i;
            return i > d;
        };
        if (i < json.size() && json[i] == '0')
            ++i;
        else if (!digits())
            return false;
        if (i < json.size() && json[i] == '.')
        {
            ++i;
            if (!digits())
                return false;
        }
        if (i < json.size() && (json[i] == 'e' || json[i] == 'E'))
        {
            ++i;
            if (i < json.size() && (json[i] == '+' || json[i] == '-'))
                ++i;
            if (!digits())
                return false;
        }
        return i > from;
    };
    // The open containers, '{' or '[', and whether the next thing in each is the first.
    std::string open;
    bool first = true;
    ws();
    if (i >= json.size() || json[i] != '{')
        return i;
    for (;;)
    {
        // At the start of a container's next member, or just after its opening bracket.
        if (open.empty())
        {
            if (json[i] != '{')
                return i;
            open += '{';
            ++i;
            first = true;
        }
        ws();
        if (i >= json.size())
            return i;
        const char in = open.back();
        if (first && json[i] == (in == '{' ? '}' : ']'))
            ++i;
        else
        {
            if (in == '{')
            {
                if (!string())
                    return i;
                ws();
                if (i >= json.size() || json[i] != ':')
                    return i;
                ++i;
                ws();
            }
            if (i >= json.size())
                return i;
            const char c = json[i];
            if (c == '{' || c == '[')
            {
                if (open.size() >= 64)
                    return i;
                open += c;
                ++i;
                first = true;
                continue;
            }
            if (c == '"')
            {
                if (!string())
                    return i;
            }
            else if (json.substr(i, 4) == "true" || json.substr(i, 4) == "null")
                i += 4;
            else if (json.substr(i, 5) == "false")
                i += 5;
            else if (!number())
                return i;
            // After a value: a comma and the next member, or the container's end.
            for (;;)
            {
                ws();
                if (i >= json.size())
                    return i;
                if (json[i] == ',')
                {
                    ++i;
                    first = false;
                    break;
                }
                if (json[i] != (open.back() == '{' ? '}' : ']'))
                    return i;
                ++i;
                open.pop_back();
                if (open.empty())
                {
                    ws();
                    return i == json.size() ? std::string_view::npos : i;
                }
            }
            continue;
        }
        // An empty container closed.
        open.pop_back();
        if (open.empty())
        {
            ws();
            return i == json.size() ? std::string_view::npos : i;
        }
        for (;;)
        {
            ws();
            if (i >= json.size())
                return i;
            if (json[i] == ',')
            {
                ++i;
                first = false;
                break;
            }
            if (json[i] != (open.back() == '{' ? '}' : ']'))
                return i;
            ++i;
            open.pop_back();
            if (open.empty())
            {
                ws();
                return i == json.size() ? std::string_view::npos : i;
            }
        }
    }
}

// The token `key` names: a string's contents unescaped, with `quoted` set, or a bare token up to the comma or bracket
// that ends it.  False when the document does not name the key.
bool json_token(const json_doc& d, std::string_view key, std::string& out, bool& quoted)
{
    const std::string& json = d.text;
    size_t vpos = d.value_of(key);
    out.clear();
    quoted = false;
    if (vpos == std::string::npos)
        return false;
    if (vpos >= json.size())
        return true;

    if (json[vpos] == '"')
    {
        quoted = true;
        ++vpos;
        // The string's end, past every \" in it, and its contents unescaped in one go.
        size_t end = vpos;
        while (end < json.size() && json[end] != '"')
            end += json[end] == '\\' && end + 1 < json.size() ? 2 : 1;
        out = json_unescape(std::string_view(json).substr(vpos, end - vpos));
        return true;
    }

    // Not a string -- extract until comma, ], or }
    size_t end = json.find_first_of(",]}", vpos);
    if (end == std::string::npos) end = json.size();
    out.assign(json, vpos, end - vpos);
    // Trim whitespace
    while (!out.empty() && (out.back() == ' ' || out.back() == '\n' || out.back() == '\r' || out.back() == '\t'))
        out.pop_back();
    return true;
}

// A string field; a value that is not a string is read as the token it is, as it always was, and said to be bad.
std::string json_get_string(const json_doc& d, std::string_view key)
{
    std::string v;
    bool quoted = false;
    if (json_token(d, key, v, quoted) && !quoted)
        d.bad(key);
    return v;
}

bool json_get_bool(const json_doc& d, std::string_view key, bool default_val = false)
{
    std::string v;
    bool quoted = false;
    if (!json_token(d, key, v, quoted))
        return default_val;
    if (v == "true")  return true;
    if (v == "false") return false;
    d.bad(key);
    return default_val;
}

// The whole of the token or nothing, because std::sto* stops at the first
// character it cannot use and read "80abc" as 80, where the default is the
// honest answer.  `top` is the largest value the field holds, past which it is no value of it either.
template <typename T, typename Fn>
T json_get_number(const json_doc& d, std::string_view key, T default_val, Fn convert,
                  T top = std::numeric_limits<T>::max())
{
    std::string v;
    bool quoted = false;
    if (!json_token(d, key, v, quoted))
        return default_val;
    const auto refuse = [&] {
        d.bad(key);
        return default_val;
    };
    if (v.empty()) return refuse();
    // stoul and stoull take a minus and wrap it, so -1 would come back as the largest value there is.
    if (std::is_unsigned_v<T> && v.find('-') != std::string::npos) return refuse();
    try
    {
        size_t consumed = 0;
        const T out = convert(v, consumed);
        if (consumed != v.size()) return refuse();   // trailing anything
        if (out > top) return refuse();
        return out;
    }
    catch (...) { return refuse(); }
}

int json_get_int(const json_doc& d, std::string_view key, int default_val = 0)
{
    return json_get_number<int>(d, key, default_val,
        [](const std::string& s, size_t& n) { return std::stoi(s, &n); });
}

uint32_t json_get_uint32(const json_doc& d, std::string_view key, uint32_t default_val = 0,
                         uint32_t top = std::numeric_limits<uint32_t>::max())
{
    return json_get_number<uint32_t>(d, key, default_val,
        [](const std::string& s, size_t& n) {
            const unsigned long v = std::stoul(s, &n);
            if (v > std::numeric_limits<uint32_t>::max()) throw std::out_of_range("uint32");
            return static_cast<uint32_t>(v);
        }, top);
}

// A port, or another field of sixteen bits: 70000 is no value of it, where a cast read it as 4464.
uint16_t json_get_uint16(const json_doc& d, std::string_view key, uint16_t default_val = 0)
{
    return static_cast<uint16_t>(json_get_uint32(d, key, default_val, std::numeric_limits<uint16_t>::max()));
}

double json_get_double(const json_doc& d, std::string_view key, double default_val = 0.0)
{
    const double v = json_get_number<double>(d, key, default_val,
        [](const std::string& s, size_t& n) { return std::stod(s, &n); });
    // A NaN read back out of a state file is not a number anything here can act
    // on -- it is false against every comparison a caller makes -- so it gets
    // the answer a field that would not parse gets, which is the default.
    if (std::isnan(v))
    {
        d.bad(key);
        return default_val;
    }
    return v;
}

size_t json_get_size(const json_doc& d, std::string_view key, size_t default_val = 0,
                     size_t top = std::numeric_limits<size_t>::max())
{
    return json_get_number<size_t>(d, key, default_val,
        [](const std::string& s, size_t& n) { return static_cast<size_t>(std::stoull(s, &n)); }, top);
}

// One of the words `known` names, or the empty string where the field may be left empty; any other word is bad.
std::string json_get_word(const json_doc& d, std::string_view key, std::initializer_list<std::string_view> known)
{
    std::string v = json_get_string(d, key);
    if (!d.has(key) || v.empty())
        return v;
    if (std::find(known.begin(), known.end(), v) == known.end())
        d.bad(key);
    return v;
}

std::vector<std::string> json_get_array(const json_doc& d, std::string_view key)
{
    std::vector<std::string> result;
    const std::string& json = d.text;

    size_t pos = d.value_of(key);
    if (pos == std::string::npos)
        return result;
    if (pos >= json.size() || json[pos] != '[')
    {
        d.bad(key);
        return result;
    }
    ++pos;

    // String by string to the bracket that closes the array, since a value may hold a ']' of its own.
    while (pos < json.size())
    {
        pos = json.find_first_not_of(" \t\n\r,", pos);
        if (pos == std::string::npos)
            break;
        if (json[pos] != '"')
        {
            // Anything but a string ends the list, and only the bracket ends it well.
            if (json[pos] != ']')
                d.bad(key);
            break;
        }
        ++pos;
        const size_t from = pos;
        while (pos < json.size() && json[pos] != '"')
            pos += json[pos] == '\\' && pos + 1 < json.size() ? 2 : 1;
        result.push_back(json_unescape(std::string_view(json).substr(from, std::min(pos, json.size()) - from)));
        if (pos < json.size()) ++pos; // skip closing quote
    }

    return result;
}

// The one nested object in this format: "extra"'s string pairs in document
// order, which the flat getters above cannot be pointed at.
void json_get_extra(const json_doc& d, std::vector<std::pair<std::string, std::string>>& out)
{
    out.clear();
    const std::string& json = d.text;

    size_t pos = d.value_of("extra");
    if (pos == std::string::npos)
        return;
    if (pos >= json.size() || json[pos] != '{')
    {
        d.bad("extra");
        return;
    }
    ++pos;

    // Quote-delimited tokens alternate key and value, so a brace inside a
    // string never ends the walk early.
    auto take_string = [&](std::string& s) -> bool {
        pos = json.find('"', pos);
        if (pos == std::string::npos) return false;
        ++pos;
        const size_t from = pos;
        while (pos < json.size() && json[pos] != '"')
            pos += json[pos] == '\\' && pos + 1 < json.size() ? 2 : 1;
        if (pos >= json.size()) return false;
        s = json_unescape(std::string_view(json).substr(from, pos - from));
        ++pos;
        return true;
    };

    while (pos < json.size())
    {
        const size_t next = json.find_first_not_of(" \t\n\r,", pos);
        if (next == std::string::npos || json[next] == '}')
            return;
        pos = next;

        std::string key, val;
        const size_t colon = json[pos] == '"' && take_string(key) ? json.find_first_not_of(" \t\n\r", pos)
                                                                  : std::string::npos;
        if (colon == std::string::npos || json[colon] != ':')
            return d.bad("extra");
        pos = colon + 1;
        const size_t vstart = json.find_first_not_of(" \t\n\r", pos);
        if (vstart == std::string::npos || json[vstart] != '"')
            return d.bad("extra");
        if (!take_string(val))
            return d.bad("extra");
        out.emplace_back(std::move(key), std::move(val));
    }
}

std::string resolve_absolute(std::string_view path)
{
    if (path.empty()) return {};
    std::error_code ec;
    auto canonical = fs::canonical(fs::path(path), ec);
    if (!ec)
        return canonical.string();
    // File doesn't exist yet — use absolute instead
    return fs::absolute(fs::path(path)).string();
}

} // namespace sp_detail

// ─── state_persistence ───

state_persistence::state_persistence(const fs::path& state_dir)
    : m_state_dir(state_dir)
{
    // An empty directory means this object is a parser and nothing else: five
    // places build one only to decode a config, and each was starting and
    // joining a thread to do it, two of them on the worker-restart path.
    //
    // The cost is not the thread.  It is that this constructor could not fail
    // gracefully -- std::thread throws std::system_error on EAGAIN, nothing on
    // these paths catches it, and a daemon that could not make one more thread
    // died with `terminate called ... Resource temporarily unavailable` in
    // place of refusing a single command.  Measured with RLIMIT_NPROC at 1:
    // the daemon aborted and dumped core on `create`.
    if (!m_state_dir.empty())
        m_writer = std::thread(&state_persistence::writer_loop, this);
}

// Where this runtime's state file goes, or an empty path if it may not have one.
//
// ─── A SHARED BIN IS NOT A REFUSAL ──────────────────────────────────────────
// Names are validated at both doors now, but this stays as the second line
// because it guards the filesystem, and it answers with an empty path rather
// than routing every rejected name to one shared file.
fs::path state_persistence::config_path(std::string_view name) const
{
    for (char c : name)
    {
        if (c == '/' || c == '\\' || c == '\0')
            return {};
    }
    if (name.empty() || name.find("..") != std::string_view::npos)
        return {};

    return m_state_dir / (std::string(name) + ".json");
}

runtime_config state_persistence::read_from_instance(const runtime_instance* instance) const
{
    using namespace sp_detail;
    runtime_config cfg;
    cfg.name = instance->get_name();
    cfg.id = instance->get_id();
    cfg.type = instance->get_type();
    cfg.port = instance->get_port();
    cfg.was_running = (instance->get_state() == runtime_running);

    // Common
    cfg.log_file = instance->get_log_file();
    cfg.write_file = instance->get_write_file();
    cfg.lua_script = resolve_absolute(instance->get_lua_script_path());
    cfg.bash_output = instance->get_bash_output();
    cfg.bash_prefix = instance->get_bash_prefix();
    cfg.bash_timestamp = instance->get_bash_timestamp();
    cfg.max_connections = instance->get_max_connections();
    cfg.rate_limit = instance->get_rate_limit();
    cfg.global_rate_limit = instance->get_global_rate_limit();
    cfg.idle_timeout = instance->get_idle_timeout();
    cfg.congestion = instance->get_congestion();
    cfg.shield = std::string(instance->get_shield());
    cfg.write_buffer = instance->get_write_buffer();
    cfg.read_buffer  = instance->get_read_buffer();
    cfg.drain = instance->get_drain();
    cfg.lua_ffi = instance->get_lua_ffi();
    cfg.no_name_check = !instance->get_name_check();
    cfg.reconnect = instance->get_reconnect();
    cfg.tls = instance->get_tls();
    cfg.cert_path = instance->get_cert_path();
    cfg.key_path = instance->get_key_path();
    for (const std::string& d : instance->get_acme_domains())
        cfg.acme_domains += (cfg.acme_domains.empty() ? "" : ",") + d;
    cfg.acme_email = instance->get_acme_email();
    cfg.domains = std::string(instance->get_domains());
    cfg.ca_path = instance->get_ca_path();
    cfg.target = instance->get_target();
    cfg.listen_path = instance->get_listen_path();
    cfg.bind_address = instance->get_bind_spec();
    cfg.cache_name = instance->get_cache_name();
    cfg.group = instance->get_group();
    cfg.owner = instance->get_owner();
    cfg.child_policy = (instance->get_child_policy() == runtime_instance::child_policy::remove) ? 1 : 0;
    cfg.shards = instance->get_shards();
    // Only a request that was actually made is written, or every plain
    // `create` would become an explicit CPU set on the next restart.
    if (instance->has_cpus_request())
        cfg.cpus = instance->get_cpus().to_string();
    cfg.memory_limit = instance->get_memory_limit();
    cfg.cpu_limit    = instance->get_cpu_limit();
    cfg.max_per_network = instance->get_max_per_network();
    cfg.external_runtime = instance->is_external();
    if (cfg.external_runtime)
    {
        cfg.managed = instance->is_managed();
        cfg.exec_path = instance->get_exec_path();
        cfg.pid = static_cast<int32_t>(instance->get_pid());
        cfg.pid_identity = instance->get_pid_identity();
        if (!cfg.managed)
            cfg.was_running = false;  // prevent daemon from trying to re-bind on restart
    }

    // Type-specific
    switch (cfg.type)
    {
        case runtime_server:
        {
            auto* srv = static_cast<const server_instance*>(instance);
            cfg.mode = static_cast<uint8_t>(srv->get_mode());
            cfg.send_to = srv->get_send_to();
            cfg.udp = srv->is_udp();
            cfg.master_pw = std::string(srv->get_master_pw());
            cfg.http_dir = srv->get_http_dir().string();
            cfg.http_cache = srv->get_http_cache();
            cfg.compress = srv->get_compress();
            cfg.no_inject = !srv->get_inject();
            cfg.origins = std::string(srv->get_origins());
            for (const auto& ut : srv->get_upstream_targets())
                cfg.upstreams.push_back(ut.address);
            break;
        }
        case runtime_client:
        {
            auto* cli = static_cast<const client_instance*>(instance);
            cfg.mode = static_cast<uint8_t>(cli->get_mode());
            cfg.udp = cli->is_udp();
            cfg.connections = static_cast<int>(cli->get_connections());
            break;
        }
        case runtime_proxy:
        {
            auto* prx = static_cast<const proxy_instance*>(instance);
            cfg.protocol = static_cast<uint8_t>(prx->get_protocol());
            cfg.strategy = static_cast<uint8_t>(prx->get_strategy());
            for (const auto& b : prx->get_backends())
                cfg.backends.push_back(b.address);
            const auto& mesh = prx->get_mesh_config();
            cfg.health_check = static_cast<uint8_t>(mesh.health_check);
            cfg.health_interval = mesh.health_interval;
            cfg.health_path = mesh.health_path;
            cfg.fcgi_root = std::string(prx->get_root());
            cfg.fcgi_remote_root = std::string(prx->get_fastcgi_root());
            cfg.fcgi_index = std::string(prx->get_index());
            cfg.compress = prx->get_compress();
            cfg.health_threshold = mesh.health_threshold;
            cfg.circuit_threshold = mesh.circuit_threshold;
            cfg.circuit_timeout = mesh.circuit_timeout;
            cfg.backend_timeout = mesh.backend_timeout;
            cfg.retry_count = mesh.retry_count;
            cfg.retry_all = mesh.retry_all;
            cfg.mesh_client_ca = mesh.client_ca;
            cfg.mesh_client_cert = mesh.client_cert;
            cfg.mesh_client_key = mesh.client_key;
            cfg.proxy_auth = prx->get_auth();
            cfg.challenge = std::string(prx->get_challenge());
            cfg.https_redirect = prx->get_https_redirect();
            break;
        }
        case runtime_cache:
        {
            auto* cache = static_cast<const cache_instance*>(instance);
            cfg.persistent_path = cache->get_persistent();
            cfg.persistent_interval = cache->get_persist_interval();
            cfg.cache_mode = static_cast<uint8_t>(cache->get_mode());
            cfg.resp_forced = cache->get_resp_forced();
            cfg.cluster = cache->get_cluster();
            cfg.no_cluster = cache->get_no_cluster();
            cfg.replicate_target = cache->get_replicate_target();
            cfg.cluster_replica = cache->get_cluster_replica();
            cfg.max_memory = cache->get_max_memory();
            cfg.eviction = static_cast<uint8_t>(cache->get_eviction());
            cfg.cache_public = cache->get_public();
            break;
        }
        case runtime_dns:
        {
            auto* d = static_cast<const dns_instance*>(instance);
            cfg.dns_zones = std::string(d->get_zones());
            cfg.dns_transfer = std::string(d->get_transfer());
            cfg.dns_notify = std::string(d->get_notify());
            cfg.dns_publish = std::string(d->get_publish());
            cfg.dns_proxy = std::string(d->get_proxy());
            cfg.dns_rrl = d->get_rrl();
            cfg.dns_dnssec = d->get_dnssec();
            cfg.dns_recursion = std::string(d->get_recursion());
            cfg.dns_forward = std::string(d->get_forward());
            cfg.dns_blocklist = std::string(d->get_blocklist());
            cfg.dns_allowlist = std::string(d->get_allowlist());
            cfg.dns_block_answer = std::string(d->get_block_answer());
            if (d->get_max_memory() != dns_default_max_memory)
                cfg.max_memory = d->get_max_memory();
            cfg.dns_logs = d->get_logs();
            cfg.dns_logs_keep = d->get_logs_keep();
            cfg.dns_dot = d->get_dot_port();
            cfg.dns_doq = d->get_doq_port();
            cfg.dns_doh = d->get_doh_port();
            cfg.dns_doh_unix = d->get_doh_unix();
            cfg.dns_policy = d->get_policy();
            cfg.dns_keys = d->get_keys_path();
            cfg.dns_trust_anchor = d->get_trust_anchor();
            cfg.dns_local_root = d->get_local_root();
            cfg.dns_dot_probe = d->get_dot_probe();
            cfg.dns_health = d->get_health();
            cfg.dns_mdns = d->get_mdns();
            cfg.dns_dnstap = d->get_dnstap();
            cfg.dns_dns64 = d->get_dns64();
            break;
        }
        case runtime_sync:
        {
            auto* sy = static_cast<const sync_instance*>(instance);
            cfg.sync_dir = std::string(sy->get_dir());
            cfg.sync_storage = std::string(sy->get_storage());
            cfg.sync_prefix = std::string(sy->get_prefix());
            cfg.sync_credentials = std::string(sy->get_credentials());
            cfg.sync_exclude = std::string(sy->get_exclude());
            cfg.sync_repositories = std::string(sy->get_repositories());
            cfg.sync_every = sy->get_every();
            cfg.mode = static_cast<uint8_t>(sy->get_mode());
            break;
        }
        case runtime_idp:
        {
            auto* ip = static_cast<const idp_instance*>(instance);
            cfg.idp_clients = std::string(ip->get_clients());
            cfg.idp_issuer = std::string(ip->get_issuer_flag());
            cfg.idp_cookie_domain = std::string(ip->get_cookie_domain());
            cfg.idp_resources = std::string(ip->get_resources());
            cfg.idp_ssh_ca_hours = ip->get_ssh_ca_hours();
            cfg.idp_search_builtin = ip->get_search_builtin();
            cfg.idp_search_runtime = std::string(ip->get_search_runtime());
            cfg.idp_kerberos = ip->get_kerberos_port();
            cfg.idp_user_verification = ip->get_user_verification();
            cfg.idp_providers = std::string(ip->get_providers());
            break;
        }
        case runtime_tunnel:
        {
            auto* tn = static_cast<const tunnel_instance*>(instance);
            cfg.tunnel_mode = static_cast<uint8_t>(tn->get_mode());
            cfg.tunnel_to = std::string(tn->get_to());
            cfg.tunnel_join = std::string(tn->get_join());
            cfg.tunnel_offers = std::string(tn->get_offers());
            cfg.tunnel_forward = std::string(tn->get_forward());
            cfg.idp = std::string(tn->get_idp());
            cfg.idp_audience = std::string(tn->get_idp_audience());
            break;
        }
        case runtime_db:
        {
            auto* db = static_cast<const db_instance*>(instance);
            cfg.db_schema = std::string(db->get_schema_path());
            cfg.db_keys = std::string(db->get_keys_path());
            cfg.idp = std::string(db->get_idp());
            cfg.idp_audience = std::string(db->get_idp_audience());
            cfg.db_origins = std::string(db->get_origins());
            cfg.db_max_bytes = db->get_max_bytes();
            cfg.db_cache = db->get_cache_bytes();
            cfg.db_replicate = std::string(db->get_replicate());
            cfg.db_replicate_key = std::string(db->get_replicate_key());
            cfg.db_backup_dir = std::string(db->get_backup_dir());
            cfg.db_backup_every = db->get_backup_every();
            cfg.db_backup_keep = db->get_backup_keep();
            break;
        }
        case runtime_mcp:
        {
            auto* mc = static_cast<const mcp_instance*>(instance);
            cfg.mcp_keys = std::string(mc->get_keys_path());
            cfg.mcp_anonymous = mc->get_anonymous();
            cfg.mcp_origins = std::string(mc->get_origins());
            cfg.mcp_tools = std::string(mc->get_tools());
            cfg.mcp_instructions = std::string(mc->get_instructions());
            cfg.idp = std::string(mc->get_idp());
            cfg.idp_audience = std::string(mc->get_idp_audience());
            break;
        }
        case runtime_search:
        {
            auto* se = static_cast<const search_instance*>(instance);
            cfg.search_keys = std::string(se->get_keys_path());
            cfg.search_anonymous = se->get_anonymous();
            cfg.search_origins = std::string(se->get_origins());
            cfg.search_dir = std::string(se->get_dir());
            cfg.search_fsync = std::string(se->get_fsync());
            cfg.search_max_packet = se->get_max_packet();
            cfg.search_query_timeout_ms = se->get_query_timeout_ms();
            cfg.search_apis = std::string(se->get_apis());
            cfg.search_keep_s = se->get_keep_s();
            cfg.search_replicate = std::string(se->get_replicate());
            cfg.search_replicate_key = std::string(se->get_replicate_key());
            cfg.search_archive = std::string(se->get_archive());
            cfg.search_archive_credentials = std::string(se->get_archive_credentials());
            cfg.search_scrub_s = se->get_scrub_s();
            cfg.search_nodes = std::string(se->get_nodes_file());
            cfg.search_cache = se->get_cache_bytes();
            cfg.search_max_bytes = se->get_max_bytes();
            cfg.search_notify_targets = std::string(se->get_notify_targets());
            cfg.search_schema = std::string(se->get_schema_path());
            cfg.idp = std::string(se->get_idp());
            cfg.idp_audience = std::string(se->get_idp_audience());
            break;
        }
        case runtime_shield:
        {
            auto* sh = static_cast<const shield_instance*>(instance);
            cfg.shield_interfaces = std::string(sh->get_interfaces());
            cfg.shield_nodes = std::string(sh->get_nodes());
            cfg.shield_blocklist = std::string(sh->get_blocklist());
            cfg.shield_allowlist = std::string(sh->get_allowlist());
            break;
        }
        case runtime_sql:
        {
            auto* sq = static_cast<const sql_instance*>(instance);
            cfg.sql_protocol = sql_instance::protocol_name(sq->get_protocol());
            cfg.sql_users = std::string(sq->get_users_path());
            cfg.sql_rules = std::string(sq->get_rules_path());
            cfg.sql_query_timeout_s = sq->get_query_timeout();
            cfg.sql_slow_ms = sq->get_slow_ms();
            cfg.sql_audit = std::string(sql_instance::audit_name(sq->get_audit()));
            cfg.sql_notify_targets = std::string(sq->get_notify_targets());
            cfg.sql_dir = std::string(sq->get_dir());
            cfg.sql_fsync = std::string(sq->get_fsync());
            cfg.sql_cache = sq->get_cache_bytes();
            cfg.sql_max_tx_bytes = sq->get_max_tx_bytes();
            cfg.sql_max_prepared = sq->get_max_prepared();
            cfg.sql_max_bytes = sq->get_max_bytes();
            cfg.sql_anonymous = sq->get_anonymous();
            cfg.sql_archive = std::string(sq->get_archive());
            cfg.sql_archive_credentials = std::string(sq->get_archive_credentials());
            cfg.sql_nodes = std::string(sq->get_nodes());
            cfg.sql_web = sq->get_web_port();
            cfg.sql_keys = std::string(sq->get_keys_path());
            cfg.idp = std::string(sq->get_idp());
            cfg.idp_audience = std::string(sq->get_idp_audience());
            break;
        }
        case runtime_mesh:
        {
            auto* ms = static_cast<const mesh_instance*>(instance);
            cfg.mesh_mode = static_cast<uint8_t>(ms->get_mode());
            cfg.mesh_to = std::string(ms->get_to());
            cfg.mesh_join = std::string(ms->get_join());
            cfg.idp = std::string(ms->get_idp());
            cfg.idp_audience = std::string(ms->get_idp_audience());
            cfg.mesh_prefixes = std::string(ms->get_prefixes());
            cfg.mesh_key_expiry = ms->get_key_expiry();
            cfg.mesh_device_approval = ms->get_device_approval();
            cfg.mesh_hostname = std::string(ms->get_hostname());
            cfg.mesh_interface = std::string(ms->get_interface());
            cfg.mesh_mtu = ms->get_mtu();
            cfg.mesh_tags = std::string(ms->get_tags());
            cfg.mesh_hub = std::string(ms->get_hub());
            cfg.mesh_acl = std::string(ms->get_acl());
            cfg.mesh_forward = std::string(ms->get_forward());
            cfg.mesh_dns = std::string(ms->get_dns());
            cfg.mesh_stun = ms->get_stun();
            cfg.mesh_no_dns = ms->get_no_dns();
            cfg.mesh_notify_targets = std::string(ms->get_notify_targets());
            cfg.mesh_advertise_routes = std::string(ms->get_advertise_routes());
            cfg.mesh_accept_routes = ms->get_accept_routes();
            cfg.mesh_no_snat = ms->get_no_snat();
            cfg.mesh_advertise_exit_node = ms->get_advertise_exit_node();
            cfg.mesh_exit_node = std::string(ms->get_exit_node());
            cfg.mesh_exit_node_lan = ms->get_exit_node_lan();
            cfg.mesh_flow_logs = ms->get_flow_logs();
            cfg.mesh_kernel_wireguard = ms->get_kernel_wireguard();
            cfg.mesh_anycast = std::string(ms->get_anycast());
            cfg.mesh_region = std::string(ms->get_region());
            cfg.mesh_udp_relay = std::string(ms->get_udp_relay());
            break;
        }
        case runtime_stream:
        {
            auto* sm = static_cast<const stream_instance*>(instance);
            cfg.stream_anonymous = sm->get_anonymous();
            cfg.stream_users = std::string(sm->get_users());
            cfg.stream_acl = std::string(sm->get_acl());
            cfg.stream_web = sm->get_web_port();
            cfg.origins = std::string(sm->get_origins());
            cfg.stream_routes = std::string(sm->get_routes());
            cfg.stream_keys = std::string(sm->get_keys());
            cfg.idp = std::string(sm->get_idp());
            cfg.idp_audience = std::string(sm->get_idp_audience());
            cfg.stream_dir = std::string(sm->get_dir());
            cfg.stream_keep_forever = sm->get_keep_ms() < 0;
            cfg.stream_keep_secs = sm->get_keep_ms() < 0 ? 0 : static_cast<uint64_t>(sm->get_keep_ms() / 1000);
            cfg.stream_fsync = std::string(sm->get_fsync());
            cfg.stream_fsync_interval = sm->get_fsync_interval_secs();
            cfg.stream_group_delay = sm->get_group_delay_secs();
            cfg.stream_partitions = sm->get_partitions();
            cfg.stream_replicas = sm->get_replicas();
            cfg.stream_dns = std::string(sm->get_dns());
            cfg.stream_notify = std::string(sm->get_notify_targets());
            cfg.stream_principal_rules = std::string(sm->get_principal_rules());
            cfg.stream_nodes = std::string(sm->get_nodes());
            cfg.stream_topics = std::string(sm->get_topics());
            cfg.stream_auto_create = sm->get_auto_create();
            cfg.stream_max_packet = sm->get_max_packet();
            cfg.stream_max_bytes = sm->get_max_bytes();
            cfg.stream_tier_storage = std::string(sm->get_tier_storage());
            cfg.stream_tier_credentials = std::string(sm->get_tier_credentials());
            cfg.stream_tier_cache = sm->get_tier_cache();
            cfg.stream_replicate = std::string(sm->get_replicate());
            cfg.stream_nats = sm->get_nats_port();
            cfg.stream_client_metrics = std::string(sm->get_client_metrics());
            cfg.stream_scrub_ms = sm->get_scrub_ms();
            cfg.stream_amqp = sm->get_amqp_port();
            cfg.stream_replicate_key = std::string(sm->get_replicate_key());
            cfg.no_cluster = sm->get_no_cluster();
            break;
        }
        case runtime_web:
        {
            auto* wb = static_cast<const web_instance*>(instance);
            cfg.web_root = std::string(wb->get_root());
            cfg.challenge = std::string(wb->get_challenge());
            cfg.web_index = std::string(wb->get_index());
            cfg.web_fallback = std::string(wb->get_fallback());
            cfg.web_lua_pages = wb->get_lua_pages();
            if (!wb->get_backend().empty())
                cfg.backends.push_back(std::string(wb->get_backend()));
            cfg.fcgi_remote_root = std::string(wb->get_fastcgi_root());
            break;
        }
        case runtime_metrics:
        {
            auto* mt = static_cast<const metrics_instance*>(instance);
            cfg.metrics_keys = std::string(mt->get_keys_path());
            cfg.idp = std::string(mt->get_idp());
            cfg.idp_audience = std::string(mt->get_idp_audience());
            cfg.metrics_no_local = !mt->get_local();
            cfg.metrics_scrape = std::string(mt->get_scrape_path());
            cfg.metrics_archive = std::string(mt->get_archive());
            cfg.metrics_archive_credentials = std::string(mt->get_archive_credentials());
            cfg.metrics_every = mt->get_every();
            cfg.metrics_keep = mt->get_keep();
            cfg.metrics_downsample = std::string(mt->get_downsample());
            cfg.metrics_max_series = mt->get_max_series();
            cfg.metrics_query_timeout = mt->get_query_timeout();
            cfg.metrics_durable = mt->get_durable();
            cfg.metrics_logs = mt->get_logs();
            cfg.metrics_logs_keep = mt->get_logs_keep();
            cfg.metrics_rules = std::string(mt->get_rules_path());
            cfg.metrics_notify = std::string(mt->get_notify());
            cfg.metrics_receive = mt->get_receive();
            cfg.metrics_statsd = mt->get_statsd();
            break;
        }
        case runtime_mqtt:
        {
            auto* mq = static_cast<const mqtt_instance*>(instance);
            cfg.mqtt_users = std::string(mq->get_users());
            cfg.idp = std::string(mq->get_idp());
            cfg.idp_audience = std::string(mq->get_idp_audience());
            cfg.mqtt_acl = std::string(mq->get_acl());
            cfg.mqtt_routes = std::string(mq->get_routes());
            cfg.mqtt_anonymous = mq->get_anonymous();
            cfg.mqtt_auth = std::string(mq->get_auth());
            cfg.mqtt_ws_port = mq->get_ws_port();
            cfg.origins = std::string(mq->get_origins());
            cfg.mqtt_max_packet = mq->get_max_packet();
            cfg.mqtt_session_expiry = mq->get_session_expiry();
            cfg.mqtt_session_queue = mq->get_session_queue();
            cfg.mqtt_retained_max = mq->get_retained_max();
            cfg.mqtt_queue_max = mq->get_queue_max();
            cfg.mqtt_max_sessions = mq->get_max_sessions();
            cfg.mqtt_keepalive_max = mq->get_keepalive_max();
            cfg.persistent_path = std::string(mq->get_persistent());
            cfg.persistent_interval = mq->get_persist_interval();
            break;
        }
        case runtime_mail:
        {
            auto* ml = static_cast<const mail_instance*>(instance);
            cfg.mail_submission = ml->get_submission_port();
            cfg.mail_submissions = ml->get_submissions_port();
            cfg.mail_imap = ml->get_imap_port();
            cfg.mail_imaps = ml->get_imaps_port();
            cfg.mail_sieve = ml->get_sieve_port();
            cfg.mail_dnsbl = std::string(ml->get_dnsbl());
            cfg.mail_pop3 = ml->get_pop3_port();
            cfg.mail_pop3s = ml->get_pop3s_port();
            cfg.mail_jmap = ml->get_jmap_port();
            cfg.mail_web = ml->get_web_port();
            cfg.mail_lmtp = ml->get_lmtp_port();
            cfg.mail_sts_port = ml->get_mta_sts_port();
            cfg.mail_greylist = ml->get_greylist();
            cfg.mail_rspamd = std::string(ml->get_rspamd());
            cfg.mail_delimiter = std::string(ml->get_recipient_delimiter());
            cfg.mail_reports = ml->get_reports();
            cfg.mail_dmarc_rua = std::string(ml->get_dmarc_rua());
            cfg.mail_dmarc_policy = std::string(ml->get_dmarc_policy());
            cfg.mail_bimi = std::string(ml->get_bimi());
            cfg.mail_refused_attachments = std::string(ml->get_refused_attachments());
            cfg.mail_clamav = std::string(ml->get_clamav());
            cfg.mail_tls_rpt = std::string(ml->get_tls_rpt());
            cfg.mail_mta_sts = std::string(ml->get_mta_sts());
            cfg.mail_default_quota = ml->get_default_quota();
            cfg.mail_quota_warn = ml->get_quota_warn();
            cfg.mail_arc_trust = std::string(ml->get_arc_trust());
            cfg.mail_dkim_next = std::string(ml->get_dkim_next());
            cfg.mail_dns = std::string(ml->get_dns());
            cfg.mail_domains = std::string(ml->get_mail_domains());
            cfg.mail_hostname = std::string(ml->get_hostname());
            cfg.mail_no_reply = ml->get_no_reply();
            cfg.mail_spool_shared = ml->get_spool_shared();
            cfg.mail_search_builtin = ml->get_search_builtin();
            cfg.mail_search_runtime = std::string(ml->get_search_runtime());
            cfg.idp = std::string(ml->get_idp());
            cfg.idp_audience = std::string(ml->get_idp_audience());
            cfg.mail_storage = std::string(ml->get_storage());
            cfg.mail_users = std::string(ml->get_users());
            cfg.mail_relay = std::string(ml->get_relay());
            cfg.mail_aliases = std::string(ml->get_aliases());
            cfg.mail_notify = std::string(ml->get_notify_targets());
            cfg.mail_max_size = ml->get_max_size();
            cfg.mail_max_rcpt = ml->get_max_recipients();
            cfg.mail_lifetime = ml->get_queue_lifetime();
            cfg.mail_autoexpunge = ml->get_autoexpunge();
            cfg.mail_selector = std::string(ml->get_dkim_selector());
            break;
        }
        case runtime_storage:
        {
            auto* stg = static_cast<const storage_instance*>(instance);
            cfg.storage_dir = std::string(stg->get_dir());
            cfg.storage_anonymous = stg->get_anonymous();
            cfg.idp = std::string(stg->get_idp());
            cfg.storage_acls = stg->get_acls();
            cfg.storage_search_builtin = stg->get_search_builtin();
            cfg.storage_search_runtime = std::string(stg->get_search_runtime());
            cfg.storage_max_bytes = stg->get_max_bytes();
            cfg.storage_access_key = std::string(stg->get_access_key());
            cfg.storage_secret_key = std::string(stg->get_secret_key());
            cfg.storage_credentials = std::string(stg->get_credentials_file());
            cfg.storage_sse_key_file = std::string(stg->get_sse_key_file());
            cfg.storage_domain = std::string(stg->get_domain());
            cfg.storage_website_domain = std::string(stg->get_website_domain());
            cfg.storage_notify_targets = std::string(stg->get_notify_targets());
            cfg.storage_shares = std::string(stg->get_shares());
            cfg.storage_clamav = std::string(stg->get_clamav());
            cfg.storage_replication_targets = std::string(stg->get_replication_targets());
            cfg.storage_tiers = std::string(stg->get_tiers_file());
            cfg.storage_smb = std::string(stg->get_smb());
            cfg.storage_nfs = std::string(stg->get_nfs());
            cfg.storage_sftp = std::string(stg->get_sftp());
            cfg.storage_ftp = std::string(stg->get_ftp());
            cfg.storage_ftps = std::string(stg->get_ftps());
            cfg.storage_federation = std::string(stg->get_federation_file());
            cfg.storage_tls_offloaded = std::string(stg->get_tls_offloaded());
            cfg.storage_nodes = std::string(stg->get_nodes_file());
            cfg.storage_fsync = std::string(stg->get_fsync());
            cfg.storage_sync = std::string(stg->get_sync());
            cfg.storage_fsync_interval_secs = stg->get_fsync_interval_secs();
            cfg.storage_mpu_expire_secs = stg->get_mpu_expire_secs();
            cfg.storage_scrub_secs = stg->get_scrub_secs();
            cfg.storage_compress_secs = stg->get_compress_secs();
            break;
        }
    }

    cfg.type_name = type_to_string(cfg.type);

    // A registered type's fields come from the instance, because this file
    // knows neither their names nor their kinds.
    instance->capture_config(cfg.extra);

    return cfg;
}

std::string state_persistence::format_json_pretty(const runtime_config& cfg) const
{
    using namespace sp_detail;
    // What a field is when nobody set it, so only a field that differs is written.
    static const runtime_config defaults;

    // Helper lambdas for direct string building
    std::string j;
    j.reserve(1024);

    auto append_int = [&](auto v) {
        char buf[24];
        auto [end, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        j.append(buf, end - buf);
    };

    auto append_str_field = [&](const char* key, std::string_view val) {
        j += "    \"";
        j += key;
        j += "\": \"";
        socketley::json::escape_into(j, val);
        j += "\",\n";
    };

    auto append_bool_field = [&](const char* key, bool val) {
        j += "    \"";
        j += key;
        j += "\": ";
        j += val ? "true" : "false";
        j += ",\n";
    };

    auto append_int_field = [&](const char* key, auto val) {
        j += "    \"";
        j += key;
        j += "\": ";
        append_int(val);
        j += ",\n";
    };

    auto append_double_field = [&](const char* key, double val) {
        char buf[64];
        // %g writes `inf`, which is not a JSON token and is what
        // `--rate-limit inf` put in this file: parse_double accepts an
        // infinity on purpose, so the value is kept as the largest number this
        // format can say rather than written as one nothing can read.
        // The shortest text that reads back as the same double, where %g's six digits turned 1234567 into 1234570.
        const auto end = std::to_chars(buf, buf + sizeof(buf),
                                             std::isfinite(val) ? val : std::numeric_limits<double>::max()).ptr;
        const int n = static_cast<int>(end - buf);
        j += "    \"";
        j += key;
        j += "\": ";
        j.append(buf, static_cast<size_t>(n));
        j += ",\n";
    };

    j += "{\n";
    append_str_field("name", cfg.name);
    append_str_field("id", cfg.id);
    append_str_field("type", type_to_string(cfg.type));
    append_int_field("port", cfg.port);
    // Written only when there is one, with the `unix:` prefix kept because
    // this is the field an operator edits and re-imports.
    if (!cfg.listen_path.empty())
        append_str_field("listen", "unix:" + cfg.listen_path);
    if (!cfg.bind_address.empty())
        append_str_field("bind", cfg.bind_address);
    append_bool_field("was_running", cfg.was_running);

    // Common fields (only write non-default)
    if (!cfg.log_file.empty())
        append_str_field("log_file", cfg.log_file);
    if (!cfg.write_file.empty())
        append_str_field("write_file", cfg.write_file);
    if (!cfg.lua_script.empty())
        append_str_field("lua_script", cfg.lua_script);
    if (cfg.bash_output)
        append_bool_field("bash_output", true);
    if (cfg.bash_prefix)
        append_bool_field("bash_prefix", true);
    if (cfg.bash_timestamp)
        append_bool_field("bash_timestamp", true);
    if (cfg.max_connections > 0)
        append_int_field("max_connections", cfg.max_connections);
    if (cfg.rate_limit > 0.0)
        append_double_field("rate_limit", cfg.rate_limit);
    if (cfg.global_rate_limit > 0.0)
        append_double_field("global_rate_limit", cfg.global_rate_limit);
    if (cfg.idle_timeout > 0)
        append_int_field("idle_timeout", cfg.idle_timeout);
    if (!cfg.congestion.empty())
        append_str_field("congestion", cfg.congestion);
    if (!cfg.shield.empty())
        append_str_field("shield", cfg.shield);
    // Written only when it differs, so the records of every runtime nobody
    // configured stay byte-identical to what they were.
    if (cfg.write_buffer > 0 && cfg.write_buffer != socketley::write_queue_max_bytes)
        append_int_field("write_buffer", cfg.write_buffer);
    if (cfg.read_buffer > 0 && cfg.read_buffer != 1u * 1024 * 1024)
        append_int_field("read_buffer", cfg.read_buffer);
    if (cfg.drain)
        append_bool_field("drain", true);
    if (cfg.lua_ffi)
        append_bool_field("lua_ffi", true);
    if (cfg.no_name_check)
        append_bool_field("no_name_check", true);
    if (cfg.reconnect >= 0)
        append_int_field("reconnect", cfg.reconnect);
    if (cfg.tls)
        append_bool_field("tls", true);
    if (!cfg.cert_path.empty())
        append_str_field("cert_path", cfg.cert_path);
    if (!cfg.key_path.empty())
        append_str_field("key_path", cfg.key_path);
    if (!cfg.acme_domains.empty())
        append_str_field("acme_domains", cfg.acme_domains);
    if (!cfg.acme_email.empty())
        append_str_field("acme_email", cfg.acme_email);
    if (!cfg.domains.empty() && cfg.type != runtime_storage)
        append_str_field("domain", cfg.domains);
    if (!cfg.ca_path.empty())
        append_str_field("ca_path", cfg.ca_path);
    if (!cfg.target.empty())
        append_str_field("target", cfg.target);
    if (!cfg.cache_name.empty())
        append_str_field("cache_name", cfg.cache_name);
    if (!cfg.group.empty())
        append_str_field("group", cfg.group);
    if (!cfg.owner.empty())
        append_str_field("owner", cfg.owner);
    if (cfg.child_policy != 0)
        append_int_field("child_policy", cfg.child_policy);
    // Written only when it is not the default, on the rule this function states
    // above: a `create` nobody typed --shards on must not start producing a
    // state file that differs from the one the previous build wrote for it.
    if (cfg.shards > 1)
        append_int_field("shards", static_cast<int>(cfg.shards));
    // Above zero only, because the daemon's placeholder reads 0 and absent
    // parses back as 0, which is what shard 0 is.
    if (cfg.shard_index > 0)
        append_int_field("shard_index", static_cast<int>(cfg.shard_index));
    // Written only when true, so it reaches a child's config frame and never a
    // state file: a restored runtime is forked fresh and wired anew.
    if (cfg.mesh_wired)
        append_bool_field("mesh_wired", true);
    // Same rule, same reason: derived, so it belongs to the daemon that
    // derived it and not to a document that outlives it.
    if (!cfg.companion_path.empty())
        append_str_field("companion_path", cfg.companion_path);
    if (!cfg.cpus.empty())
        append_str_field("cpus", cfg.cpus);
    if (cfg.memory_limit > 0)
        append_int_field("memory", cfg.memory_limit);
    if (cfg.max_per_network > 0)
        append_int_field("max_per_network", cfg.max_per_network);
    if (cfg.cpu_limit > 0)
        append_str_field("cpu", socketley::cgroup::format_cpu(cfg.cpu_limit));
    if (cfg.external_runtime)
    {
        append_bool_field("external_runtime", true);
        if (cfg.managed)
        {
            append_bool_field("managed", true);
            if (!cfg.exec_path.empty())
                append_str_field("exec_path", cfg.exec_path);
        }
        if (cfg.pid > 0)
            append_int_field("pid", cfg.pid);
        if (cfg.pid > 0 && !cfg.pid_identity.empty())
            append_str_field("pid_identity", cfg.pid_identity);
    }

    // Type-specific
    switch (cfg.type)
    {
        case runtime_server:
            append_str_field("mode", server_mode_str(cfg.mode));
            if (cfg.send_to != 0)
                append_str_field("send_to", server_send_to_str(cfg.send_to));
            if (cfg.udp)
                append_bool_field("udp", true);
            if (!cfg.master_pw.empty())
                append_str_field("master_pw", cfg.master_pw);
            if (!cfg.http_dir.empty())
                append_str_field("http_dir", cfg.http_dir);
            if (cfg.http_cache)
                append_bool_field("http_cache", true);
            if (cfg.compress)
                append_bool_field("compress", true);
            if (cfg.no_inject)
                append_bool_field("no_inject", true);
            if (!cfg.origins.empty())
                append_str_field("origins", cfg.origins);
            if (!cfg.upstreams.empty())
            {
                j += "    \"upstreams\": [";
                for (size_t i = 0; i < cfg.upstreams.size(); ++i)
                {
                    if (i > 0) j += ", ";
                    j += "\"";
                    socketley::json::escape_into(j, cfg.upstreams[i]);
                    j += "\"";
                }
                j += "],\n";
            }
            break;
        case runtime_client:
            append_str_field("mode", server_mode_str(cfg.mode));
            if (cfg.udp)
                append_bool_field("udp", true);
            if (cfg.connections != 1)
                append_int_field("connections", cfg.connections);
            break;
        case runtime_proxy:
            append_str_field("protocol", proxy_protocol_str(cfg.protocol));
            append_str_field("strategy", proxy_strategy_str(cfg.strategy));
            if (!cfg.backends.empty())
            {
                j += "    \"backends\": [";
                for (size_t i = 0; i < cfg.backends.size(); ++i)
                {
                    if (i > 0) j += ", ";
                    j += "\"";
                    socketley::json::escape_into(j, cfg.backends[i]);
                    j += "\"";
                }
                j += "],\n";
            }
            if (cfg.health_check > 0)
                append_int_field("health_check", static_cast<int>(cfg.health_check));
            if (cfg.health_interval != defaults.health_interval)
                append_int_field("health_interval", cfg.health_interval);
            if (!cfg.health_path.empty() && cfg.health_path != "/health")
                append_str_field("health_path", cfg.health_path);
            if (!cfg.fcgi_root.empty())
                append_str_field("root", cfg.fcgi_root);
            if (!cfg.fcgi_remote_root.empty())
                append_str_field("fastcgi_root", cfg.fcgi_remote_root);
            if (!cfg.fcgi_index.empty() && cfg.fcgi_index != "index.php")
                append_str_field("index", cfg.fcgi_index);
            if (cfg.compress)
                append_bool_field("compress", true);
            if (!cfg.proxy_auth.empty())
                append_str_field("auth", cfg.proxy_auth);
            if (!cfg.challenge.empty())
                append_str_field("challenge", cfg.challenge);
            if (cfg.https_redirect != 0)
                append_int_field("redirect_https", cfg.https_redirect);
            if (cfg.health_threshold != defaults.health_threshold)
                append_int_field("health_threshold", cfg.health_threshold);
            if (cfg.circuit_threshold != defaults.circuit_threshold)
                append_int_field("circuit_threshold", cfg.circuit_threshold);
            if (cfg.circuit_timeout != defaults.circuit_timeout)
                append_int_field("circuit_timeout", cfg.circuit_timeout);
            if (cfg.backend_timeout != defaults.backend_timeout)
                append_int_field("backend_timeout", cfg.backend_timeout);
            if (cfg.retry_count > 0)
                append_int_field("retry_count", cfg.retry_count);
            if (cfg.retry_all)
                append_bool_field("retry_all", true);
            if (!cfg.mesh_client_ca.empty())
                append_str_field("mesh_client_ca", cfg.mesh_client_ca);
            if (!cfg.mesh_client_cert.empty())
                append_str_field("mesh_client_cert", cfg.mesh_client_cert);
            if (!cfg.mesh_client_key.empty())
                append_str_field("mesh_client_key", cfg.mesh_client_key);
            break;
        case runtime_cache:
            if (!cfg.persistent_path.empty())
                append_str_field("persistent_path", cfg.persistent_path);
            if (cfg.persistent_interval > 0)
                append_int_field("persistent_interval", cfg.persistent_interval);
            append_str_field("cache_mode", cache_mode_str(cfg.cache_mode));
            if (cfg.resp_forced)
                append_bool_field("resp_forced", true);
            if (cfg.cluster)
                append_bool_field("cluster", true);
            if (cfg.no_cluster)
                append_bool_field("no_cluster", true);
            if (!cfg.replicate_target.empty())
                append_str_field("replicate_target", cfg.replicate_target);
            if (cfg.cluster_replica != 0)
                append_str_field("cluster_replica", std::to_string(cfg.cluster_replica));
            if (cfg.max_memory > 0)
                append_int_field("max_memory", cfg.max_memory);
            append_str_field("eviction", eviction_str(cfg.eviction));
            if (cfg.cache_public)
                append_bool_field("public", true);
            break;
        case runtime_storage:
            append_str_field("dir", cfg.storage_dir);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (cfg.storage_anonymous)
                append_bool_field("anonymous", true);
            if (cfg.storage_acls)
                append_bool_field("acls", true);
            if (cfg.storage_search_builtin)
                append_bool_field("search_builtin", true);
            if (!cfg.storage_search_runtime.empty())
                append_str_field("search_runtime", cfg.storage_search_runtime);
            if (cfg.storage_max_bytes > 0)
                append_int_field("max_bytes", cfg.storage_max_bytes);
            if (!cfg.storage_access_key.empty())
                append_str_field("access_key", cfg.storage_access_key);
            if (!cfg.storage_secret_key.empty())
                append_str_field("secret_key", cfg.storage_secret_key);
            if (!cfg.storage_credentials.empty())
                append_str_field("credentials", cfg.storage_credentials);
            if (!cfg.storage_sse_key_file.empty())
                append_str_field("sse_key_file", cfg.storage_sse_key_file);
            if (!cfg.storage_domain.empty())
                append_str_field("domain", cfg.storage_domain);
            if (!cfg.storage_website_domain.empty())
                append_str_field("website_domain", cfg.storage_website_domain);
            if (!cfg.storage_notify_targets.empty())
                append_str_field("notify_targets", cfg.storage_notify_targets);
            if (!cfg.storage_shares.empty())
                append_str_field("shares", cfg.storage_shares);
            if (!cfg.storage_clamav.empty())
                append_str_field("clamav", cfg.storage_clamav);
            if (!cfg.storage_replication_targets.empty())
                append_str_field("replication_targets", cfg.storage_replication_targets);
            if (!cfg.storage_tiers.empty())
                append_str_field("tiers", cfg.storage_tiers);
            if (!cfg.storage_smb.empty())
                append_str_field("smb", cfg.storage_smb);
            if (!cfg.storage_nfs.empty())
                append_str_field("nfs", cfg.storage_nfs);
            if (!cfg.storage_sftp.empty())
                append_str_field("sftp", cfg.storage_sftp);
            if (!cfg.storage_ftp.empty())
                append_str_field("ftp", cfg.storage_ftp);
            if (!cfg.storage_ftps.empty())
                append_str_field("ftps", cfg.storage_ftps);
            if (!cfg.storage_federation.empty())
                append_str_field("federation", cfg.storage_federation);
            if (!cfg.storage_tls_offloaded.empty())
                append_str_field("tls_offloaded", cfg.storage_tls_offloaded);
            if (!cfg.storage_nodes.empty())
                append_str_field("nodes", cfg.storage_nodes);
            if (!cfg.storage_fsync.empty())
                append_str_field("fsync", cfg.storage_fsync);
            if (!cfg.storage_sync.empty() && cfg.storage_sync != "never")
                append_str_field("sync", cfg.storage_sync);
            if (cfg.storage_fsync_interval_secs > 0)
                append_int_field("fsync_interval", cfg.storage_fsync_interval_secs);
            if (cfg.storage_mpu_expire_secs > 0)
                append_int_field("mpu_expire", cfg.storage_mpu_expire_secs);
            if (cfg.storage_scrub_secs > 0)
                append_int_field("scrub", cfg.storage_scrub_secs);
            if (cfg.storage_compress_secs > 0)
                append_int_field("compress", cfg.storage_compress_secs);
            break;
        case runtime_dns:
            append_str_field("zones", cfg.dns_zones);
            if (!cfg.dns_transfer.empty())
                append_str_field("transfer", cfg.dns_transfer);
            if (!cfg.dns_notify.empty())
                append_str_field("notify", cfg.dns_notify);
            if (!cfg.dns_publish.empty())
                append_str_field("publish", cfg.dns_publish);
            if (!cfg.dns_proxy.empty())
                append_str_field("proxy", cfg.dns_proxy);
            append_int_field("rrl", cfg.dns_rrl);
            if (cfg.dns_dnssec)
                append_bool_field("dnssec", true);
            if (!cfg.dns_recursion.empty())
                append_str_field("recursion", cfg.dns_recursion);
            if (!cfg.dns_forward.empty())
                append_str_field("forward", cfg.dns_forward);
            if (!cfg.dns_blocklist.empty())
                append_str_field("blocklist", cfg.dns_blocklist);
            if (!cfg.dns_allowlist.empty())
                append_str_field("allowlist", cfg.dns_allowlist);
            if (!cfg.dns_block_answer.empty() && cfg.dns_block_answer != "null")
                append_str_field("block_answer", cfg.dns_block_answer);
            if (cfg.max_memory > 0)
                append_int_field("max_memory", cfg.max_memory);
            if (!cfg.dns_logs)
                append_bool_field("logs", false);
            if (cfg.dns_logs_keep != 7ull * 86400)
                append_int_field("logs_keep", cfg.dns_logs_keep);
            if (cfg.dns_dot)
                append_int_field("dot", cfg.dns_dot);
            if (cfg.dns_doq)
                append_int_field("doq", cfg.dns_doq);
            if (cfg.dns_doh)
                append_int_field("doh", cfg.dns_doh);
            if (cfg.dns_doh_unix)
                append_bool_field("doh_unix", true);
            if (!cfg.dns_policy.empty())
                append_str_field("policy", cfg.dns_policy);
            if (!cfg.dns_keys.empty())
                append_str_field("keys", cfg.dns_keys);
            if (!cfg.dns_trust_anchor.empty())
                append_str_field("trust_anchor", cfg.dns_trust_anchor);
            if (cfg.dns_local_root)
                append_bool_field("local_root", true);
            if (cfg.dns_dot_probe)
                append_bool_field("dot_probe", true);
            if (cfg.dns_health)
                append_bool_field("health", true);
            if (cfg.dns_mdns)
                append_bool_field("mdns", true);
            if (!cfg.dns_dnstap.empty())
                append_str_field("dnstap", cfg.dns_dnstap);
            if (!cfg.dns_dns64.empty())
                append_str_field("dns64", cfg.dns_dns64);
            break;
        case runtime_sync:
            append_str_field("mode", sync_mode_name(static_cast<sync_mode>(cfg.mode)));
            append_str_field("dir", cfg.sync_dir);
            append_str_field("storage", cfg.sync_storage);
            if (!cfg.sync_prefix.empty())
                append_str_field("prefix", cfg.sync_prefix);
            if (!cfg.sync_credentials.empty())
                append_str_field("credentials", cfg.sync_credentials);
            if (!cfg.sync_exclude.empty())
                append_str_field("exclude", cfg.sync_exclude);
            if (!cfg.sync_repositories.empty())
                append_str_field("repositories", cfg.sync_repositories);
            append_int_field("every", cfg.sync_every);
            break;
        case runtime_idp:
            if (!cfg.idp_clients.empty())
                append_str_field("clients", cfg.idp_clients);
            if (!cfg.idp_issuer.empty())
                append_str_field("issuer", cfg.idp_issuer);
            if (!cfg.idp_cookie_domain.empty())
                append_str_field("cookie_domain", cfg.idp_cookie_domain);
            if (!cfg.idp_resources.empty())
                append_str_field("resources", cfg.idp_resources);
            if (cfg.idp_ssh_ca_hours)
                append_int_field("ssh_ca", cfg.idp_ssh_ca_hours);
            if (cfg.idp_search_builtin)
                append_bool_field("search_builtin", true);
            if (!cfg.idp_search_runtime.empty())
                append_str_field("search_runtime", cfg.idp_search_runtime);
            if (cfg.idp_kerberos)
                append_int_field("kerberos", cfg.idp_kerberos);
            if (cfg.idp_user_verification)
                append_bool_field("user_verification", true);
            if (!cfg.idp_providers.empty())
                append_str_field("providers", cfg.idp_providers);
            break;
        case runtime_tunnel:
            append_str_field("mode", cfg.tunnel_mode ? "agent" : "edge");
            if (!cfg.tunnel_to.empty())
                append_str_field("to", cfg.tunnel_to);
            if (!cfg.tunnel_join.empty())
                append_str_field("join", cfg.tunnel_join);
            if (!cfg.tunnel_offers.empty())
                append_str_field("offer", cfg.tunnel_offers);
            if (!cfg.tunnel_forward.empty())
                append_str_field("forward", cfg.tunnel_forward);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (!cfg.idp_audience.empty())
                append_str_field("idp_audience", cfg.idp_audience);
            break;
        case runtime_db:
            if (!cfg.db_schema.empty())
                append_str_field("schema", cfg.db_schema);
            if (!cfg.db_keys.empty())
                append_str_field("keys", cfg.db_keys);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (!cfg.idp_audience.empty())
                append_str_field("idp_audience", cfg.idp_audience);
            if (!cfg.db_origins.empty())
                append_str_field("origins", cfg.db_origins);
            if (cfg.db_max_bytes > 0)
                append_int_field("max_bytes", cfg.db_max_bytes);
            append_int_field("cache", cfg.db_cache);
            if (!cfg.db_replicate.empty())
                append_str_field("replicate", cfg.db_replicate);
            if (!cfg.db_replicate_key.empty())
                append_str_field("replicate_key", cfg.db_replicate_key);
            if (!cfg.db_backup_dir.empty())
                append_str_field("backup_dir", cfg.db_backup_dir);
            append_int_field("backup_every", cfg.db_backup_every);
            append_int_field("backup_keep", cfg.db_backup_keep);
            break;
        case runtime_mcp:
            if (!cfg.mcp_keys.empty())
                append_str_field("keys", cfg.mcp_keys);
            append_bool_field("anonymous", cfg.mcp_anonymous);
            if (!cfg.mcp_origins.empty())
                append_str_field("origins", cfg.mcp_origins);
            append_str_field("tools", cfg.mcp_tools);
            if (!cfg.mcp_instructions.empty())
                append_str_field("instructions", cfg.mcp_instructions);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (!cfg.idp_audience.empty())
                append_str_field("idp_audience", cfg.idp_audience);
            break;
        case runtime_search:
            if (!cfg.search_keys.empty())
                append_str_field("keys", cfg.search_keys);
            if (cfg.search_anonymous)
                append_bool_field("anonymous", true);
            if (!cfg.search_origins.empty())
                append_str_field("origins", cfg.search_origins);
            if (!cfg.search_dir.empty())
                append_str_field("dir", cfg.search_dir);
            append_str_field("fsync", cfg.search_fsync);
            append_int_field("max_packet", cfg.search_max_packet);
            append_int_field("query_timeout", cfg.search_query_timeout_ms / 1000);
            if (cfg.search_apis != "meilisearch,elasticsearch")
                append_str_field("apis", cfg.search_apis);
            if (cfg.search_keep_s)
                append_int_field("keep", cfg.search_keep_s);
            if (!cfg.search_replicate.empty())
                append_str_field("replicate", cfg.search_replicate);
            if (!cfg.search_replicate_key.empty())
                append_str_field("replicate_key", cfg.search_replicate_key);
            if (!cfg.search_archive.empty())
                append_str_field("archive", cfg.search_archive);
            if (!cfg.search_archive_credentials.empty())
                append_str_field("archive_credentials", cfg.search_archive_credentials);
            if (cfg.search_scrub_s)
                append_int_field("scrub", cfg.search_scrub_s);
            if (!cfg.search_nodes.empty())
                append_str_field("nodes", cfg.search_nodes);
            append_int_field("cache", cfg.search_cache);
            if (cfg.search_max_bytes > 0)
                append_int_field("max_bytes", cfg.search_max_bytes);
            if (!cfg.search_notify_targets.empty())
                append_str_field("notify_targets", cfg.search_notify_targets);
            if (!cfg.search_schema.empty())
                append_str_field("schema", cfg.search_schema);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (!cfg.idp_audience.empty())
                append_str_field("idp_audience", cfg.idp_audience);
            break;
        case runtime_shield:
            if (!cfg.shield_interfaces.empty())
                append_str_field("interface", cfg.shield_interfaces);
            if (!cfg.shield_nodes.empty())
                append_str_field("nodes", cfg.shield_nodes);
            if (!cfg.shield_blocklist.empty())
                append_str_field("blocklist", cfg.shield_blocklist);
            if (!cfg.shield_allowlist.empty())
                append_str_field("allowlist", cfg.shield_allowlist);
            break;
        case runtime_sql:
            append_str_field("protocol", cfg.sql_protocol);
            if (!cfg.sql_users.empty())
                append_str_field("users", cfg.sql_users);
            if (!cfg.sql_rules.empty())
                append_str_field("rules", cfg.sql_rules);
            append_int_field("query_timeout", cfg.sql_query_timeout_s);
            append_int_field("slow", cfg.sql_slow_ms);
            if (!cfg.sql_audit.empty())
                append_str_field("audit", cfg.sql_audit);
            if (!cfg.sql_notify_targets.empty())
                append_str_field("notify_targets", cfg.sql_notify_targets);
            if (!cfg.sql_dir.empty())
                append_str_field("dir", cfg.sql_dir);
            append_str_field("fsync", cfg.sql_fsync);
            append_int_field("cache", cfg.sql_cache);
            append_int_field("max_tx_bytes", cfg.sql_max_tx_bytes);
            if (cfg.sql_max_prepared > 0)
                append_int_field("max_prepared_transactions", cfg.sql_max_prepared);
            if (cfg.sql_max_bytes > 0)
                append_int_field("max_bytes", cfg.sql_max_bytes);
            if (cfg.sql_anonymous)
                append_bool_field("anonymous", true);
            if (!cfg.sql_archive.empty())
                append_str_field("archive", cfg.sql_archive);
            if (!cfg.sql_archive_credentials.empty())
                append_str_field("archive_credentials", cfg.sql_archive_credentials);
            if (!cfg.sql_nodes.empty())
                append_str_field("nodes", cfg.sql_nodes);
            if (cfg.sql_web != 0)
                append_int_field("web", cfg.sql_web);
            if (!cfg.sql_keys.empty())
                append_str_field("keys", cfg.sql_keys);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (!cfg.idp_audience.empty())
                append_str_field("idp_audience", cfg.idp_audience);
            break;
        case runtime_mesh:
            append_str_field("mode", cfg.mesh_mode == 2 ? "relay" : cfg.mesh_mode ? "node" : "control");
            if (!cfg.mesh_to.empty())
                append_str_field("to", cfg.mesh_to);
            if (!cfg.mesh_join.empty())
                append_str_field("join", cfg.mesh_join);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (!cfg.idp_audience.empty())
                append_str_field("idp_audience", cfg.idp_audience);
            if (!cfg.mesh_prefixes.empty())
                append_str_field("prefixes", cfg.mesh_prefixes);
            append_int_field("key_expiry", cfg.mesh_key_expiry);
            if (cfg.mesh_device_approval)
                append_bool_field("device_approval", true);
            if (!cfg.mesh_hostname.empty())
                append_str_field("hostname", cfg.mesh_hostname);
            if (!cfg.mesh_interface.empty())
                append_str_field("interface", cfg.mesh_interface);
            append_int_field("mtu", cfg.mesh_mtu);
            if (!cfg.mesh_tags.empty())
                append_str_field("tags", cfg.mesh_tags);
            if (!cfg.mesh_hub.empty())
                append_str_field("hub", cfg.mesh_hub);
            if (!cfg.mesh_acl.empty())
                append_str_field("acl", cfg.mesh_acl);
            if (!cfg.mesh_forward.empty())
                append_str_field("forward", cfg.mesh_forward);
            if (!cfg.mesh_dns.empty())
                append_str_field("dns", cfg.mesh_dns);
            if (cfg.mesh_stun >= 0)
                append_int_field("stun", cfg.mesh_stun);
            if (cfg.mesh_no_dns)
                append_bool_field("no_dns", true);
            if (!cfg.mesh_notify_targets.empty())
                append_str_field("notify_targets", cfg.mesh_notify_targets);
            if (!cfg.mesh_advertise_routes.empty())
                append_str_field("advertise_routes", cfg.mesh_advertise_routes);
            if (cfg.mesh_accept_routes)
                append_bool_field("accept_routes", true);
            if (cfg.mesh_no_snat)
                append_bool_field("no_snat", true);
            if (cfg.mesh_advertise_exit_node)
                append_bool_field("advertise_exit_node", true);
            if (!cfg.mesh_exit_node.empty())
                append_str_field("exit_node", cfg.mesh_exit_node);
            if (cfg.mesh_exit_node_lan)
                append_bool_field("exit_node_lan", true);
            if (cfg.mesh_flow_logs)
                append_bool_field("flow_logs", true);
            if (cfg.mesh_kernel_wireguard)
                append_bool_field("kernel_wireguard", true);
            if (!cfg.mesh_anycast.empty())
                append_str_field("anycast", cfg.mesh_anycast);
            if (!cfg.mesh_region.empty())
                append_str_field("region", cfg.mesh_region);
            if (!cfg.mesh_udp_relay.empty())
                append_str_field("udp_relay", cfg.mesh_udp_relay);
            break;
        case runtime_stream:
            if (cfg.stream_anonymous)
                append_bool_field("anonymous", true);
            if (!cfg.stream_users.empty())
                append_str_field("users", cfg.stream_users);
            if (!cfg.stream_acl.empty())
                append_str_field("acl", cfg.stream_acl);
            if (cfg.stream_web != 0)
                append_int_field("web", cfg.stream_web);
            if (!cfg.origins.empty())
                append_str_field("origins", cfg.origins);
            if (!cfg.stream_routes.empty())
                append_str_field("routes", cfg.stream_routes);
            if (!cfg.stream_keys.empty())
                append_str_field("keys", cfg.stream_keys);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (!cfg.idp_audience.empty())
                append_str_field("idp_audience", cfg.idp_audience);
            if (!cfg.stream_dir.empty())
                append_str_field("dir", cfg.stream_dir);
            if (cfg.stream_keep_forever)
                append_bool_field("keep_forever", true);
            else
                append_int_field("keep", cfg.stream_keep_secs);
            append_str_field("fsync", cfg.stream_fsync);
            append_int_field("fsync_interval", cfg.stream_fsync_interval);
            append_int_field("group_delay", cfg.stream_group_delay);
            append_int_field("partitions", cfg.stream_partitions);
            if (!cfg.stream_dns.empty())
                append_str_field("dns", cfg.stream_dns);
            if (!cfg.stream_notify.empty())
                append_str_field("notify_targets", cfg.stream_notify);
            if (!cfg.stream_principal_rules.empty())
                append_str_field("principal_rules", cfg.stream_principal_rules);
            if (!cfg.stream_nodes.empty())
                append_str_field("nodes", cfg.stream_nodes);
            if (cfg.stream_replicas != 1)
                append_int_field("replicas", cfg.stream_replicas);
            if (!cfg.stream_topics.empty())
                append_str_field("topics", cfg.stream_topics);
            if (cfg.stream_auto_create)
                append_bool_field("auto_create", true);
            append_int_field("max_packet", cfg.stream_max_packet);
            if (cfg.stream_max_bytes)
                append_int_field("max_bytes", cfg.stream_max_bytes);
            if (!cfg.stream_tier_storage.empty())
                append_str_field("storage", cfg.stream_tier_storage);
            if (!cfg.stream_tier_credentials.empty())
                append_str_field("credentials", cfg.stream_tier_credentials);
            if (cfg.stream_tier_cache != (1ull << 30))
                append_int_field("tier_cache", cfg.stream_tier_cache);
            if (!cfg.stream_replicate.empty())
                append_str_field("replicate", cfg.stream_replicate);
            if (cfg.stream_nats)
                append_int_field("nats", cfg.stream_nats);
            if (!cfg.stream_client_metrics.empty())
                append_str_field("client_metrics", cfg.stream_client_metrics);
            if (cfg.stream_scrub_ms)
                append_int_field("scrub_ms", cfg.stream_scrub_ms);
            if (cfg.stream_amqp)
                append_int_field("amqp", cfg.stream_amqp);
            if (!cfg.stream_replicate_key.empty())
                append_str_field("replicate_key", cfg.stream_replicate_key);
            if (cfg.no_cluster)
                append_bool_field("no_cluster", true);
            break;
        case runtime_web:
            if (!cfg.web_root.empty())
                append_str_field("root", cfg.web_root);
            if (!cfg.challenge.empty())
                append_str_field("challenge", cfg.challenge);
            if (!cfg.web_index.empty() && cfg.web_index != "index.html")
                append_str_field("index", cfg.web_index);
            if (!cfg.web_fallback.empty())
                append_str_field("fallback", cfg.web_fallback);
            if (cfg.web_lua_pages)
                append_bool_field("lua_pages", true);
            if (!cfg.backends.empty())
            {
                j += "    \"backends\": [\"";
                socketley::json::escape_into(j, cfg.backends.front());
                j += "\"],\n";
            }
            if (!cfg.fcgi_remote_root.empty())
                append_str_field("fastcgi_root", cfg.fcgi_remote_root);
            break;
        case runtime_metrics:
            if (!cfg.metrics_keys.empty())
                append_str_field("keys", cfg.metrics_keys);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (!cfg.idp_audience.empty())
                append_str_field("idp_audience", cfg.idp_audience);
            append_bool_field("no_local", cfg.metrics_no_local);
            if (!cfg.metrics_scrape.empty())
                append_str_field("scrape", cfg.metrics_scrape);
            if (!cfg.metrics_archive.empty())
                append_str_field("archive", cfg.metrics_archive);
            if (!cfg.metrics_archive_credentials.empty())
                append_str_field("archive_credentials", cfg.metrics_archive_credentials);
            append_int_field("every", cfg.metrics_every);
            append_int_field("keep", cfg.metrics_keep);
            append_str_field("downsample", cfg.metrics_downsample);
            append_int_field("max_series", cfg.metrics_max_series);
            append_int_field("query_timeout", cfg.metrics_query_timeout);
            append_bool_field("durable", cfg.metrics_durable);
            append_bool_field("logs", cfg.metrics_logs);
            append_int_field("logs_keep", cfg.metrics_logs_keep);
            if (!cfg.metrics_rules.empty())
                append_str_field("rules", cfg.metrics_rules);
            if (!cfg.metrics_notify.empty())
                append_str_field("notify", cfg.metrics_notify);
            append_bool_field("receive", cfg.metrics_receive);
            if (cfg.metrics_statsd)
                append_int_field("statsd", cfg.metrics_statsd);
            break;
        case runtime_mqtt:
            if (!cfg.mqtt_users.empty())
                append_str_field("users", cfg.mqtt_users);
            if (!cfg.mqtt_auth.empty())
                append_str_field("auth", cfg.mqtt_auth);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (!cfg.idp_audience.empty())
                append_str_field("idp_audience", cfg.idp_audience);
            if (!cfg.mqtt_acl.empty())
                append_str_field("acl", cfg.mqtt_acl);
            if (!cfg.mqtt_routes.empty())
                append_str_field("routes", cfg.mqtt_routes);
            if (cfg.mqtt_anonymous)
                append_bool_field("anonymous", true);
            if (cfg.mqtt_ws_port)
                append_int_field("ws_port", cfg.mqtt_ws_port);
            if (!cfg.origins.empty())
                append_str_field("origins", cfg.origins);
            append_int_field("max_packet", cfg.mqtt_max_packet);
            append_int_field("session_expiry", cfg.mqtt_session_expiry);
            append_int_field("session_queue", cfg.mqtt_session_queue);
            append_int_field("retained_max", cfg.mqtt_retained_max);
            append_int_field("queue_max", cfg.mqtt_queue_max);
            append_int_field("max_sessions", cfg.mqtt_max_sessions);
            append_int_field("keepalive_max", cfg.mqtt_keepalive_max);
            if (!cfg.persistent_path.empty())
                append_str_field("persistent_path", cfg.persistent_path);
            append_int_field("persistent_interval", cfg.persistent_interval);
            break;
        case runtime_mail:
            if (cfg.mail_submission)
                append_int_field("submission", cfg.mail_submission);
            if (cfg.mail_submissions)
                append_int_field("submissions", cfg.mail_submissions);
            if (cfg.mail_imap)
                append_int_field("imap", cfg.mail_imap);
            if (cfg.mail_imaps)
                append_int_field("imaps", cfg.mail_imaps);
            if (cfg.mail_sieve)
                append_int_field("sieve", cfg.mail_sieve);
            if (!cfg.mail_dnsbl.empty())
                append_str_field("dnsbl", cfg.mail_dnsbl);
            if (cfg.mail_pop3 != 0)
                append_int_field("pop3", cfg.mail_pop3);
            if (cfg.mail_pop3s != 0)
                append_int_field("pop3s", cfg.mail_pop3s);
            if (cfg.mail_jmap != 0)
                append_int_field("jmap", cfg.mail_jmap);
            if (cfg.mail_web != 0)
                append_int_field("web", cfg.mail_web);
            if (cfg.mail_lmtp != 0)
                append_int_field("lmtp", cfg.mail_lmtp);
            if (cfg.mail_sts_port != 0)
                append_int_field("mta_sts_port", cfg.mail_sts_port);
            if (cfg.mail_greylist != 0)
                append_int_field("greylist", cfg.mail_greylist);
            if (!cfg.mail_rspamd.empty())
                append_str_field("rspamd", cfg.mail_rspamd);
            if (cfg.mail_delimiter != "+")
                append_str_field("recipient_delimiter", cfg.mail_delimiter);
            if (cfg.mail_reports)
                append_bool_field("reports", true);
            if (!cfg.mail_dmarc_rua.empty())
                append_str_field("dmarc_rua", cfg.mail_dmarc_rua);
            if (cfg.mail_dmarc_policy != "quarantine")
                append_str_field("dmarc_policy", cfg.mail_dmarc_policy);
            if (!cfg.mail_bimi.empty())
                append_str_field("bimi", cfg.mail_bimi);
            if (cfg.mail_refused_attachments != "default")
                append_str_field("refuse_attachments", cfg.mail_refused_attachments);
            if (!cfg.mail_clamav.empty())
                append_str_field("clamav", cfg.mail_clamav);
            if (!cfg.mail_tls_rpt.empty())
                append_str_field("tls_rpt", cfg.mail_tls_rpt);
            if (!cfg.mail_mta_sts.empty())
                append_str_field("mta_sts", cfg.mail_mta_sts);
            if (cfg.mail_default_quota != 0)
                append_int_field("default_quota", cfg.mail_default_quota);
            if (cfg.mail_quota_warn != 90)
                append_int_field("quota_warn", cfg.mail_quota_warn);
            if (!cfg.mail_arc_trust.empty())
                append_str_field("arc_trust", cfg.mail_arc_trust);
            if (!cfg.mail_dkim_next.empty())
                append_str_field("dkim_next", cfg.mail_dkim_next);
            if (!cfg.mail_dns.empty())
                append_str_field("dns", cfg.mail_dns);
            if (!cfg.mail_domains.empty())
                append_str_field("mail_domain", cfg.mail_domains);
            if (!cfg.mail_hostname.empty())
                append_str_field("hostname", cfg.mail_hostname);
            if (cfg.mail_no_reply)
                append_bool_field("no_reply", true);
            if (cfg.mail_spool_shared)
                append_bool_field("spool_shared", true);
            if (cfg.mail_search_builtin)
                append_bool_field("search_builtin", true);
            if (!cfg.mail_search_runtime.empty())
                append_str_field("search_runtime", cfg.mail_search_runtime);
            if (!cfg.idp.empty())
                append_str_field("idp", cfg.idp);
            if (!cfg.idp_audience.empty())
                append_str_field("idp_audience", cfg.idp_audience);
            if (!cfg.mail_storage.empty())
                append_str_field("storage", cfg.mail_storage);
            if (!cfg.mail_users.empty())
                append_str_field("users", cfg.mail_users);
            if (!cfg.mail_relay.empty())
                append_str_field("relay", cfg.mail_relay);
            if (!cfg.mail_aliases.empty())
                append_str_field("aliases", cfg.mail_aliases);
            if (!cfg.mail_notify.empty())
                append_str_field("notify_targets", cfg.mail_notify);
            append_int_field("max_size", cfg.mail_max_size);
            append_int_field("max_recipients", cfg.mail_max_rcpt);
            append_int_field("queue_lifetime", cfg.mail_lifetime);
            if (cfg.mail_autoexpunge)
                append_int_field("autoexpunge", cfg.mail_autoexpunge);
            append_str_field("dkim_selector", cfg.mail_selector);
            break;
    }

    // A registered type's fields as one nested object, absent when there are
    // none, so a built-in's file does not change by a byte.
    if (!cfg.extra.empty())
    {
        j += "    \"extra\": {";
        bool first = true;
        for (const auto& [k, v] : cfg.extra)
        {
            if (!first)
                j += ", ";
            first = false;
            j += "\"";
            socketley::json::escape_into(j, k);
            j += "\": \"";
            socketley::json::escape_into(j, v);
            j += "\"";
        }
        j += "},\n";
    }

    // Remove trailing comma+newline and close
    if (j.size() >= 2 && j[j.size()-2] == ',' && j[j.size()-1] == '\n')
    {
        j[j.size()-2] = '\n';
        j.pop_back();
    }
    j += "}\n";

    return j;
}

namespace
{

// The document read into `cfg`; with `forced`, as a runtime of type `assumed` whatever the document says it is.
bool parse_document(const sp_detail::json_doc& d, runtime_config& cfg, std::optional<runtime_type> assumed,
                    bool forced)
{
    using namespace sp_detail;

    // Before any value is read, because every field has a default and `import`
    // cannot otherwise tell an omitted field from one set to it.
    cfg.present.clear();
    for (const auto& [key, at] : d.at)
        cfg.present.emplace(key);

    cfg.name = json_get_string(d, "name");
    cfg.id = json_get_string(d, "id");
    cfg.type_name = json_get_string(d, "type");
    cfg.type = (forced || cfg.type_name.empty()) && assumed ? *assumed : str_to_type(cfg.type_name);
    cfg.port = json_get_uint16(d, "port");
    {
        // The prefix is stripped here and stored bare, so nothing downstream
        // has to know that "listen" is a family plus an address.
        const std::string listen = json_get_string(d, "listen");
        if (listen.rfind("unix:", 0) == 0)
            cfg.listen_path = listen.substr(5);
    }
    cfg.bind_address = json_get_string(d, "bind");
    cfg.was_running = json_get_bool(d, "was_running");

    // Common
    cfg.log_file = json_get_string(d, "log_file");
    cfg.write_file = json_get_string(d, "write_file");
    cfg.lua_script = json_get_string(d, "lua_script");
    cfg.bash_output = json_get_bool(d, "bash_output");
    cfg.bash_prefix = json_get_bool(d, "bash_prefix");
    cfg.bash_timestamp = json_get_bool(d, "bash_timestamp");
    cfg.max_connections = json_get_uint32(d, "max_connections");
    cfg.rate_limit = json_get_double(d, "rate_limit");
    cfg.global_rate_limit = json_get_double(d, "global_rate_limit");
    cfg.idle_timeout = json_get_uint32(d, "idle_timeout");
    cfg.congestion = json_get_string(d, "congestion");
    cfg.shield = json_get_string(d, "shield");
    cfg.write_buffer = json_get_size(d, "write_buffer");
    cfg.read_buffer  = json_get_size(d, "read_buffer");
    cfg.drain = json_get_bool(d, "drain");
    cfg.lua_ffi = json_get_bool(d, "lua_ffi");
    cfg.no_name_check = json_get_bool(d, "no_name_check");
    cfg.reconnect = json_get_int(d, "reconnect", -1);
    cfg.tls = json_get_bool(d, "tls");
    cfg.cert_path = json_get_string(d, "cert_path");
    cfg.key_path = json_get_string(d, "key_path");
    cfg.acme_domains = json_get_string(d, "acme_domains");
    cfg.acme_email = json_get_string(d, "acme_email");
    if (cfg.type != runtime_storage)
        cfg.domains = json_get_string(d, "domain");
    cfg.ca_path = json_get_string(d, "ca_path");
    cfg.target = json_get_string(d, "target");
    cfg.cache_name = json_get_string(d, "cache_name");
    cfg.group = json_get_string(d, "group");
    cfg.owner = json_get_string(d, "owner");
    cfg.child_policy = json_get_int(d, "child_policy");
    // Absent means one and not zero, because the field is omitted for every
    // runtime that did not ask for shards.
    if (const uint32_t s = json_get_uint32(d, "shards"); s > 0)
        cfg.shards = s;
    // Absent means shard 0, which is a real answer and not a missing one.
    cfg.shard_index = json_get_uint32(d, "shard_index");
    // Absent means no mesh, which is the answer for every runtime that is not
    // a shard set forked whole.
    cfg.mesh_wired = json_get_bool(d, "mesh_wired");
    cfg.companion_path = json_get_string(d, "companion_path");
    cfg.cpus = json_get_string(d, "cpus");
    cfg.memory_limit = json_get_size(d, "memory");
    cfg.max_per_network = json_get_uint32(d, "max_per_network");
    {
        std::string err;
        const std::string cpu = json_get_string(d, "cpu");
        if (!cpu.empty() && !socketley::cgroup::parse_cpu(cpu, cfg.cpu_limit, err))
            cfg.cpu_limit = 0;
    }
    cfg.external_runtime = json_get_bool(d, "external_runtime");
    cfg.managed = json_get_bool(d, "managed");
    cfg.exec_path = json_get_string(d, "exec_path");
    cfg.pid = static_cast<int32_t>(json_get_int(d, "pid"));
    cfg.pid_identity = json_get_string(d, "pid_identity");

    // Type-specific
    switch (cfg.type)
    {
        case runtime_server:
            cfg.mode = str_to_server_mode(json_get_word(d, "mode", {"inout", "in", "out", "master"}));
            cfg.send_to = str_to_server_send_to(json_get_string(d, "send_to"));
            if (const std::string to = json_get_string(d, "send_to"); server_send_to_str(cfg.send_to).size() < to.size())
                d.bad("send_to");
            cfg.udp = json_get_bool(d, "udp");
            cfg.master_pw = json_get_string(d, "master_pw");
            // A state file this daemon wrote before --send-to absorbed the flag
            // still says master_forward, and that is exactly one recipient.
            // Read and folded in, never written back, so an old configuration
            // survives the upgrade without anybody retyping it.
            if (json_get_bool(d, "master_forward"))
                cfg.send_to |= 4;
            cfg.http_dir = json_get_string(d, "http_dir");
            cfg.http_cache = json_get_bool(d, "http_cache");
            cfg.compress = json_get_bool(d, "compress");
            cfg.no_inject = json_get_bool(d, "no_inject");
            cfg.origins = json_get_string(d, "origins");
            cfg.upstreams = json_get_array(d, "upstreams");
            break;
        case runtime_client:
            cfg.mode = str_to_server_mode(json_get_word(d, "mode", {"inout", "in", "out", "master"}));
            cfg.udp = json_get_bool(d, "udp");
            // One to the most a client holds, as --connections takes it; import refused the rest by hand.
            cfg.connections = static_cast<int>(
                json_get_uint32(d, "connections", 1, static_cast<uint32_t>(client_instance::max_connections_held)));
            if (cfg.connections < 1)
            {
                d.bad("connections");
                cfg.connections = 1;
            }
            break;
        case runtime_proxy:
            cfg.protocol = str_to_proxy_protocol(json_get_word(d, "protocol", {"http", "tcp"}));
            cfg.strategy = str_to_proxy_strategy(json_get_word(d, "strategy", {"round-robin", "random", "lua"}));
            cfg.backends = json_get_array(d, "backends");
            cfg.health_check = static_cast<uint8_t>(json_get_uint32(d, "health_check", 0, 2));
            { auto v = json_get_uint32(d, "health_interval", 0, INT_MAX); if (v > 0) cfg.health_interval = static_cast<int>(v); }
            { auto s = json_get_string(d, "health_path"); if (!s.empty()) cfg.health_path = s; }
            cfg.fcgi_root = json_get_string(d, "root");
            cfg.fcgi_remote_root = json_get_string(d, "fastcgi_root");
            cfg.fcgi_index = json_get_string(d, "index");
            cfg.compress = json_get_bool(d, "compress");
            cfg.proxy_auth = json_get_string(d, "auth");
            cfg.challenge = json_get_word(d, "challenge", {"on", "no-crawlers"});
            { auto v = json_get_uint16(d, "redirect_https"); if (v > 0) cfg.https_redirect = v; }
            { auto v = json_get_uint32(d, "health_threshold", 0, INT_MAX); if (v > 0) cfg.health_threshold = static_cast<int>(v); }
            { auto v = json_get_uint32(d, "circuit_threshold", 0, INT_MAX); if (v > 0) cfg.circuit_threshold = static_cast<int>(v); }
            { auto v = json_get_uint32(d, "circuit_timeout", 0, INT_MAX); if (v > 0) cfg.circuit_timeout = static_cast<int>(v); }
            // 0 means "no deadline" and is written out like any other value, so
            // this one asks for the default on absence instead of rejecting 0.
            cfg.backend_timeout = json_get_int(d, "backend_timeout", 2);
            cfg.retry_count = json_get_int(d, "retry_count");
            cfg.retry_all = json_get_bool(d, "retry_all");
            cfg.mesh_client_ca = json_get_string(d, "mesh_client_ca");
            cfg.mesh_client_cert = json_get_string(d, "mesh_client_cert");
            cfg.mesh_client_key = json_get_string(d, "mesh_client_key");
            break;
        case runtime_cache:
            cfg.persistent_path = json_get_string(d, "persistent_path");
            { auto v = json_get_uint32(d, "persistent_interval");
              if (v > 0) cfg.persistent_interval = v; }
            cfg.cache_mode = str_to_cache_mode(json_get_word(d, "cache_mode", {"readonly", "readwrite", "admin"}));
            cfg.resp_forced = json_get_bool(d, "resp_forced");
            cfg.cluster = json_get_bool(d, "cluster");
            cfg.no_cluster = json_get_bool(d, "no_cluster");
            cfg.replicate_target = json_get_string(d, "replicate_target");
            {
                const std::string inc = json_get_string(d, "cluster_replica");
                if (!inc.empty())
                    if (const auto [end, ec] = std::from_chars(inc.data(), inc.data() + inc.size(), cfg.cluster_replica);
                        ec != std::errc{} || end != inc.data() + inc.size())
                        d.bad("cluster_replica");
            }
            cfg.max_memory = json_get_size(d, "max_memory");
            cfg.eviction = str_to_eviction(json_get_word(d, "eviction", {"noeviction", "allkeys-lru", "allkeys-random",
                                                                         "volatile-lru", "volatile-random", "volatile-ttl"}));
            cfg.cache_public = json_get_bool(d, "public");
            break;
        case runtime_storage:
            cfg.storage_dir = json_get_string(d, "dir");
            cfg.storage_anonymous = json_get_bool(d, "anonymous");
            cfg.idp = json_get_string(d, "idp");
            cfg.storage_acls = json_get_bool(d, "acls");
            // A state written before --search-builtin had "search": "off" or nothing (the index then on by default);
            // either is read as no index now, the default the flag changed to.
            cfg.storage_search_builtin = json_get_bool(d, "search_builtin");
            cfg.storage_search_runtime = json_get_string(d, "search_runtime");
            cfg.storage_max_bytes = json_get_size(d, "max_bytes");
            cfg.storage_access_key = json_get_string(d, "access_key");
            cfg.storage_secret_key = json_get_string(d, "secret_key");
            cfg.storage_credentials = json_get_string(d, "credentials");
            cfg.storage_sse_key_file = json_get_string(d, "sse_key_file");
            cfg.storage_domain = json_get_string(d, "domain");
            cfg.storage_website_domain = json_get_string(d, "website_domain");
            cfg.storage_notify_targets = json_get_string(d, "notify_targets");
            cfg.storage_shares = json_get_string(d, "shares");
            cfg.storage_clamav = json_get_string(d, "clamav");
            cfg.storage_replication_targets = json_get_string(d, "replication_targets");
            cfg.storage_tiers = json_get_string(d, "tiers");
            cfg.storage_smb = json_get_string(d, "smb");
            cfg.storage_nfs = json_get_string(d, "nfs");
            cfg.storage_sftp = json_get_string(d, "sftp");
            cfg.storage_ftp = json_get_string(d, "ftp");
            cfg.storage_ftps = json_get_string(d, "ftps");
            cfg.storage_federation = json_get_string(d, "federation");
            cfg.storage_tls_offloaded = json_get_string(d, "tls_offloaded");
            cfg.storage_nodes = json_get_string(d, "nodes");
            cfg.storage_fsync = json_get_string(d, "fsync");
            cfg.storage_sync = json_get_string(d, "sync");
            cfg.storage_fsync_interval_secs = json_get_uint32(d, "fsync_interval");
            cfg.storage_mpu_expire_secs = json_get_uint32(d, "mpu_expire");
            cfg.storage_scrub_secs = json_get_uint32(d, "scrub");
            cfg.storage_compress_secs = json_get_uint32(d, "compress");
            break;
        case runtime_dns:
            cfg.dns_zones = json_get_string(d, "zones");
            cfg.dns_transfer = json_get_string(d, "transfer");
            cfg.dns_notify = json_get_string(d, "notify");
            cfg.dns_publish = json_get_string(d, "publish");
            cfg.dns_proxy = json_get_string(d, "proxy");
            cfg.dns_rrl = json_get_uint32(d, "rrl", 100);
            cfg.dns_dnssec = json_get_bool(d, "dnssec");
            cfg.dns_recursion = json_get_string(d, "recursion");
            cfg.dns_forward = json_get_string(d, "forward");
            cfg.dns_blocklist = json_get_string(d, "blocklist");
            cfg.dns_allowlist = json_get_string(d, "allowlist");
            cfg.dns_block_answer = json_get_string(d, "block_answer");
            cfg.max_memory = json_get_size(d, "max_memory");
            cfg.dns_logs = d.has("logs") ? json_get_bool(d, "logs") : true;
            cfg.dns_logs_keep = json_get_size(d, "logs_keep", 7ull * 86400);
            cfg.dns_dot = static_cast<uint16_t>(std::min<uint64_t>(json_get_size(d, "dot", 0), 65535));
            cfg.dns_doq = static_cast<uint16_t>(std::min<uint64_t>(json_get_size(d, "doq", 0), 65535));
            cfg.dns_doh = static_cast<uint16_t>(std::min<uint64_t>(json_get_size(d, "doh", 0), 65535));
            cfg.dns_doh_unix = json_get_bool(d, "doh_unix");
            cfg.dns_policy = json_get_string(d, "policy");
            cfg.dns_keys = json_get_string(d, "keys");
            cfg.dns_trust_anchor = json_get_string(d, "trust_anchor");
            cfg.dns_local_root = json_get_bool(d, "local_root");
            cfg.dns_dot_probe = json_get_bool(d, "dot_probe");
            cfg.dns_health = json_get_bool(d, "health");
            cfg.dns_mdns = json_get_bool(d, "mdns");
            cfg.dns_dnstap = json_get_string(d, "dnstap");
            cfg.dns_dns64 = json_get_string(d, "dns64");
            break;
        case runtime_sync:
        {
            sync_mode m = sync_mode_out;
            if (!parse_sync_runtime_mode(json_get_string(d, "mode"), m) && d.has("mode"))
                d.bad("mode");
            cfg.mode = static_cast<uint8_t>(m);
            cfg.sync_dir = json_get_string(d, "dir");
            cfg.sync_storage = json_get_string(d, "storage");
            cfg.sync_prefix = json_get_string(d, "prefix");
            cfg.sync_credentials = json_get_string(d, "credentials");
            cfg.sync_exclude = json_get_string(d, "exclude");
            cfg.sync_repositories = json_get_string(d, "repositories");
            cfg.sync_every = json_get_uint32(d, "every", sync_default_every);
            break;
        }
        case runtime_idp:
            cfg.idp_clients = json_get_string(d, "clients");
            cfg.idp_issuer = json_get_string(d, "issuer");
            cfg.idp_cookie_domain = json_get_string(d, "cookie_domain");
            cfg.idp_resources = json_get_string(d, "resources");
            cfg.idp_ssh_ca_hours = json_get_uint32(d, "ssh_ca");
            cfg.idp_search_builtin = json_get_bool(d, "search_builtin");
            cfg.idp_search_runtime = json_get_string(d, "search_runtime");
            cfg.idp_kerberos = static_cast<uint16_t>(std::min<uint32_t>(json_get_uint32(d, "kerberos"), 65535));
            cfg.idp_user_verification = json_get_bool(d, "user_verification");
            cfg.idp_providers = json_get_string(d, "providers");
            break;
        case runtime_tunnel:
            cfg.tunnel_mode = json_get_word(d, "mode", {"edge", "agent"}) == "agent" ? 1 : 0;
            cfg.tunnel_to = json_get_string(d, "to");
            cfg.tunnel_join = json_get_string(d, "join");
            cfg.tunnel_offers = json_get_string(d, "offer");
            cfg.tunnel_forward = json_get_string(d, "forward");
            cfg.idp = json_get_string(d, "idp");
            cfg.idp_audience = json_get_string(d, "idp_audience");
            break;
        case runtime_db:
            cfg.db_schema = json_get_string(d, "schema");
            cfg.db_keys = json_get_string(d, "keys");
            cfg.idp = json_get_string(d, "idp");
            cfg.idp_audience = json_get_string(d, "idp_audience");
            cfg.db_origins = json_get_string(d, "origins");
            cfg.db_max_bytes = json_get_size(d, "max_bytes");
            cfg.db_cache = json_get_size(d, "cache", 64ull << 20);
            cfg.db_replicate = json_get_string(d, "replicate");
            cfg.db_replicate_key = json_get_string(d, "replicate_key");
            cfg.db_backup_dir = json_get_string(d, "backup_dir");
            cfg.db_backup_every = json_get_uint32(d, "backup_every", 86400);
            cfg.db_backup_keep = json_get_uint32(d, "backup_keep", 7);
            break;
        case runtime_mcp:
            cfg.mcp_keys = json_get_string(d, "keys");
            cfg.mcp_anonymous = json_get_bool(d, "anonymous");
            cfg.mcp_origins = json_get_string(d, "origins");
            cfg.mcp_tools = json_get_string(d, "tools");
            if (cfg.mcp_tools.empty())
                cfg.mcp_tools = "none";
            cfg.mcp_instructions = json_get_string(d, "instructions");
            cfg.idp = json_get_string(d, "idp");
            cfg.idp_audience = json_get_string(d, "idp_audience");
            break;
        case runtime_search:
            cfg.search_keys = json_get_string(d, "keys");
            cfg.search_anonymous = json_get_bool(d, "anonymous");
            cfg.search_origins = json_get_string(d, "origins");
            cfg.search_dir = json_get_string(d, "dir");
            cfg.search_fsync = json_get_string(d, "fsync");
            if (cfg.search_fsync.empty())
                cfg.search_fsync = "always";
            cfg.search_max_packet = json_get_size(d, "max_packet", 100ull * 1024 * 1024);
            cfg.search_query_timeout_ms = json_get_uint32(d, "query_timeout", 5) * 1000;
            cfg.search_apis = json_get_string(d, "apis");
            if (cfg.search_apis.empty())
                cfg.search_apis = "meilisearch,elasticsearch";
            cfg.search_keep_s = static_cast<int64_t>(json_get_uint32(d, "keep", 0));
            cfg.search_replicate = json_get_string(d, "replicate");
            cfg.search_replicate_key = json_get_string(d, "replicate_key");
            cfg.search_archive = json_get_string(d, "archive");
            cfg.search_archive_credentials = json_get_string(d, "archive_credentials");
            cfg.search_scrub_s = static_cast<int64_t>(json_get_uint32(d, "scrub", 0));
            cfg.search_nodes = json_get_string(d, "nodes");
            cfg.search_cache = json_get_size(d, "cache", 0);
            cfg.search_max_bytes = json_get_size(d, "max_bytes", 0);
            cfg.search_notify_targets = json_get_string(d, "notify_targets");
            cfg.search_schema = json_get_string(d, "schema");
            cfg.idp = json_get_string(d, "idp");
            cfg.idp_audience = json_get_string(d, "idp_audience");
            break;
        case runtime_shield:
            cfg.shield_interfaces = json_get_string(d, "interface");
            cfg.shield_nodes = json_get_string(d, "nodes");
            cfg.shield_blocklist = json_get_string(d, "blocklist");
            cfg.shield_allowlist = json_get_string(d, "allowlist");
            break;
        case runtime_sql:
        {
            cfg.sql_protocol = json_get_word(d, "protocol", {"postgres", "mysql"});
            if (cfg.sql_protocol.empty())
                cfg.sql_protocol = "postgres";
            cfg.sql_users = json_get_string(d, "users");
            cfg.sql_rules = json_get_string(d, "rules");
            cfg.sql_query_timeout_s = json_get_uint32(d, "query_timeout", 0, 86400);
            cfg.sql_slow_ms = json_get_uint32(d, "slow", 1000, 86400000u);
            cfg.sql_audit = json_get_word(d, "audit", {"all", "refused"});
            cfg.sql_notify_targets = json_get_string(d, "notify_targets");
            cfg.sql_dir = json_get_string(d, "dir");
            cfg.sql_fsync = json_get_word(d, "fsync", {"always", "interval", "never"});
            if (cfg.sql_fsync.empty())
                cfg.sql_fsync = "always";
            cfg.sql_cache = json_get_size(d, "cache", 0);
            cfg.sql_max_tx_bytes = json_get_size(d, "max_tx_bytes", 0);
            cfg.sql_max_prepared = static_cast<uint32_t>(std::min<uint64_t>(json_get_size(d, "max_prepared_transactions", 0), 262143));
            cfg.sql_max_bytes = json_get_size(d, "max_bytes", 0);
            cfg.sql_anonymous = json_get_bool(d, "anonymous");
            cfg.sql_archive = json_get_string(d, "archive");
            cfg.sql_archive_credentials = json_get_string(d, "archive_credentials");
            cfg.sql_nodes = json_get_string(d, "nodes");
            cfg.sql_web = json_get_uint16(d, "web");
            cfg.sql_keys = json_get_string(d, "keys");
            cfg.idp = json_get_string(d, "idp");
            cfg.idp_audience = json_get_string(d, "idp_audience");
            break;
        }
        case runtime_mesh:
            {
                const auto mode = json_get_word(d, "mode", {"control", "node", "relay"});
                cfg.mesh_mode = mode == "relay" ? 2 : mode == "node" ? 1 : 0;
            }
            cfg.mesh_to = json_get_string(d, "to");
            cfg.mesh_join = json_get_string(d, "join");
            cfg.idp = json_get_string(d, "idp");
            cfg.idp_audience = json_get_string(d, "idp_audience");
            cfg.mesh_prefixes = json_get_string(d, "prefixes");
            cfg.mesh_key_expiry = json_get_size(d, "key_expiry", 180ull * 86400);
            cfg.mesh_device_approval = json_get_bool(d, "device_approval");
            cfg.mesh_hostname = json_get_string(d, "hostname");
            cfg.mesh_interface = json_get_string(d, "interface");
            cfg.mesh_mtu = json_get_uint32(d, "mtu", 1280);
            cfg.mesh_tags = json_get_string(d, "tags");
            cfg.mesh_hub = json_get_string(d, "hub");
            cfg.mesh_acl = json_get_string(d, "acl");
            cfg.mesh_forward = json_get_string(d, "forward");
            cfg.mesh_dns = json_get_string(d, "dns");
            cfg.mesh_stun = json_get_int(d, "stun", -1);
            cfg.mesh_no_dns = json_get_bool(d, "no_dns");
            cfg.mesh_notify_targets = json_get_string(d, "notify_targets");
            cfg.mesh_advertise_routes = json_get_string(d, "advertise_routes");
            cfg.mesh_accept_routes = json_get_bool(d, "accept_routes");
            cfg.mesh_no_snat = json_get_bool(d, "no_snat");
            cfg.mesh_advertise_exit_node = json_get_bool(d, "advertise_exit_node");
            cfg.mesh_exit_node = json_get_string(d, "exit_node");
            cfg.mesh_exit_node_lan = json_get_bool(d, "exit_node_lan");
            cfg.mesh_flow_logs = json_get_bool(d, "flow_logs");
            cfg.mesh_kernel_wireguard = json_get_bool(d, "kernel_wireguard");
            cfg.mesh_anycast = json_get_string(d, "anycast");
            cfg.mesh_region = json_get_string(d, "region");
            cfg.mesh_udp_relay = json_get_string(d, "udp_relay");
            break;
        case runtime_stream:
            cfg.stream_anonymous = json_get_bool(d, "anonymous");
            cfg.stream_users = json_get_string(d, "users");
            cfg.stream_acl = json_get_string(d, "acl");
            cfg.stream_web = json_get_uint16(d, "web");
            cfg.origins = json_get_string(d, "origins");
            cfg.stream_routes = json_get_string(d, "routes");
            cfg.stream_keys = json_get_string(d, "keys");
            cfg.idp = json_get_string(d, "idp");
            cfg.idp_audience = json_get_string(d, "idp_audience");
            cfg.stream_dir = json_get_string(d, "dir");
            cfg.stream_keep_forever = json_get_bool(d, "keep_forever");
            cfg.stream_keep_secs = json_get_size(d, "keep", 7ull * 86400);
            cfg.stream_fsync = json_get_string(d, "fsync");
            if (cfg.stream_fsync.empty())
                cfg.stream_fsync = "always";
            cfg.stream_fsync_interval = json_get_uint32(d, "fsync_interval", 1);
            cfg.stream_group_delay = json_get_uint32(d, "group_delay", 3);
            cfg.stream_partitions = json_get_uint32(d, "partitions", 1);
            cfg.stream_replicas = json_get_uint32(d, "replicas", 1);
            cfg.stream_dns = json_get_string(d, "dns");
            cfg.stream_notify = json_get_string(d, "notify_targets");
            cfg.stream_principal_rules = json_get_string(d, "principal_rules");
            cfg.stream_nodes = json_get_string(d, "nodes");
            cfg.stream_topics = json_get_string(d, "topics");
            cfg.stream_auto_create = json_get_bool(d, "auto_create");
            cfg.stream_max_packet = json_get_uint32(d, "max_packet", 100u << 20);
            cfg.stream_max_bytes = json_get_size(d, "max_bytes");
            cfg.stream_tier_storage = json_get_string(d, "storage");
            cfg.stream_tier_credentials = json_get_string(d, "credentials");
            if (const uint64_t tc = json_get_size(d, "tier_cache"); tc)
                cfg.stream_tier_cache = tc;
            cfg.stream_replicate = json_get_string(d, "replicate");
            cfg.stream_nats = static_cast<uint16_t>(json_get_uint32(d, "nats", 0));
            cfg.stream_client_metrics = json_get_string(d, "client_metrics");
            cfg.stream_scrub_ms = static_cast<int64_t>(json_get_size(d, "scrub_ms"));
            cfg.stream_amqp = static_cast<uint16_t>(json_get_uint32(d, "amqp", 0));
            cfg.stream_replicate_key = json_get_string(d, "replicate_key");
            cfg.no_cluster = json_get_bool(d, "no_cluster");
            break;
        case runtime_web:
            cfg.web_root = json_get_string(d, "root");
            cfg.challenge = json_get_word(d, "challenge", {"on", "no-crawlers"});
            cfg.web_index = json_get_string(d, "index");
            if (cfg.web_index.empty())
                cfg.web_index = "index.html";
            cfg.web_fallback = json_get_string(d, "fallback");
            cfg.web_lua_pages = json_get_bool(d, "lua_pages");
            cfg.backends = json_get_array(d, "backends");
            cfg.fcgi_remote_root = json_get_string(d, "fastcgi_root");
            break;
        case runtime_metrics:
            cfg.metrics_keys = json_get_string(d, "keys");
            cfg.idp = json_get_string(d, "idp");
            cfg.idp_audience = json_get_string(d, "idp_audience");
            cfg.metrics_no_local = json_get_bool(d, "no_local");
            cfg.metrics_scrape = json_get_string(d, "scrape");
            cfg.metrics_archive = json_get_string(d, "archive");
            cfg.metrics_archive_credentials = json_get_string(d, "archive_credentials");
            cfg.metrics_every = json_get_uint32(d, "every", 10);
            cfg.metrics_keep = json_get_size(d, "keep", 30ull * 86400);
            cfg.metrics_downsample = json_get_string(d, "downsample");
            if (!d.has( "downsample"))
                cfg.metrics_downsample = "5m:1y,1h:5y";
            cfg.metrics_max_series = json_get_uint32(d, "max_series", 200000);
            cfg.metrics_query_timeout = json_get_uint32(d, "query_timeout", 5);
            cfg.metrics_durable = json_get_bool(d, "durable");
            cfg.metrics_logs = json_get_bool(d, "logs");
            cfg.metrics_logs_keep = json_get_size(d, "logs_keep", 14ull * 86400);
            cfg.metrics_rules = json_get_string(d, "rules");
            cfg.metrics_notify = json_get_string(d, "notify");
            cfg.metrics_receive = json_get_bool(d, "receive");
            cfg.metrics_statsd = static_cast<uint16_t>(json_get_uint32(d, "statsd", 0, 65535));
            break;
        case runtime_mqtt:
            cfg.mqtt_users = json_get_string(d, "users");
            cfg.idp = json_get_string(d, "idp");
            cfg.idp_audience = json_get_string(d, "idp_audience");
            cfg.mqtt_acl = json_get_string(d, "acl");
            cfg.mqtt_routes = json_get_string(d, "routes");
            cfg.mqtt_anonymous = json_get_bool(d, "anonymous");
            cfg.mqtt_auth = json_get_string(d, "auth");
            cfg.mqtt_ws_port = json_get_uint16(d, "ws_port");
            cfg.origins = json_get_string(d, "origins");
            cfg.mqtt_max_packet = json_get_uint32(d, "max_packet", 256u << 10);
            cfg.mqtt_session_expiry = json_get_uint32(d, "session_expiry", 86400);
            cfg.mqtt_session_queue = json_get_uint32(d, "session_queue", 1000);
            cfg.mqtt_retained_max = json_get_size(d, "retained_max", 64ull << 20);
            cfg.mqtt_queue_max = json_get_size(d, "queue_max", 64ull << 20);
            cfg.mqtt_max_sessions = json_get_uint32(d, "max_sessions", 100000);
            cfg.mqtt_keepalive_max = json_get_uint16(d, "keepalive_max", 1200);
            cfg.persistent_path = json_get_string(d, "persistent_path");
            cfg.persistent_interval = json_get_uint32(d, "persistent_interval", 1);
            break;
        case runtime_mail:
            cfg.mail_submission = json_get_uint16(d, "submission");
            cfg.mail_submissions = json_get_uint16(d, "submissions");
            cfg.mail_imap = json_get_uint16(d, "imap");
            cfg.mail_imaps = json_get_uint16(d, "imaps");
            cfg.mail_sieve = json_get_uint16(d, "sieve");
            cfg.mail_dnsbl = json_get_string(d, "dnsbl");
            cfg.mail_pop3 = static_cast<uint16_t>(json_get_uint32(d, "pop3"));
            cfg.mail_pop3s = static_cast<uint16_t>(json_get_uint32(d, "pop3s"));
            cfg.mail_jmap = json_get_uint16(d, "jmap");
            cfg.mail_web = json_get_uint16(d, "web");
            cfg.mail_lmtp = json_get_uint16(d, "lmtp");
            cfg.mail_sts_port = json_get_uint16(d, "mta_sts_port");
            cfg.mail_greylist = json_get_uint32(d, "greylist", 0);
            cfg.mail_rspamd = json_get_string(d, "rspamd");
            if (d.has( "recipient_delimiter"))
                cfg.mail_delimiter = json_get_string(d, "recipient_delimiter");
            cfg.mail_reports = json_get_bool(d, "reports");
            cfg.mail_dmarc_rua = json_get_string(d, "dmarc_rua");
            if (d.has( "dmarc_policy"))
                cfg.mail_dmarc_policy = json_get_string(d, "dmarc_policy");
            cfg.mail_bimi = json_get_string(d, "bimi");
            if (d.has( "refuse_attachments"))
                cfg.mail_refused_attachments = json_get_string(d, "refuse_attachments");
            cfg.mail_clamav = json_get_string(d, "clamav");
            cfg.mail_tls_rpt = json_get_string(d, "tls_rpt");
            cfg.mail_mta_sts = json_get_string(d, "mta_sts");
            cfg.mail_default_quota = json_get_size(d, "default_quota", 0);
            cfg.mail_quota_warn = json_get_uint32(d, "quota_warn", 90);
            cfg.mail_arc_trust = json_get_string(d, "arc_trust");
            cfg.mail_dkim_next = json_get_string(d, "dkim_next");
            cfg.mail_dns = json_get_string(d, "dns");
            cfg.mail_domains = json_get_string(d, "mail_domain");
            cfg.mail_hostname = json_get_string(d, "hostname");
            cfg.mail_no_reply = json_get_bool(d, "no_reply");
            cfg.mail_spool_shared = json_get_bool(d, "spool_shared");
            // As storage's: an older "search": "off" is no index, as is its absence now.
            cfg.mail_search_builtin = json_get_bool(d, "search_builtin");
            cfg.mail_search_runtime = json_get_string(d, "search_runtime");
            cfg.idp = json_get_string(d, "idp");
            cfg.idp_audience = json_get_string(d, "idp_audience");
            cfg.mail_storage = json_get_string(d, "storage");
            cfg.mail_users = json_get_string(d, "users");
            cfg.mail_relay = json_get_string(d, "relay");
            cfg.mail_aliases = json_get_string(d, "aliases");
            cfg.mail_notify = json_get_string(d, "notify_targets");
            cfg.mail_max_size = json_get_size(d, "max_size", 25ull << 20);
            cfg.mail_max_rcpt = json_get_uint32(d, "max_recipients", 100);
            cfg.mail_lifetime = json_get_uint32(d, "queue_lifetime", 5 * 86400);
            cfg.mail_autoexpunge = json_get_uint32(d, "autoexpunge", 0);
            if (d.has( "dkim_selector"))
                cfg.mail_selector = json_get_string(d, "dkim_selector");
            break;
    }

    json_get_extra(d, cfg.extra);

    return !cfg.name.empty();
}

}   // namespace

bool state_persistence::parse_json_string(const std::string& json, runtime_config& cfg,
                                          std::optional<runtime_type> assumed) const
{
    return parse_document(sp_detail::json_doc(json), cfg, assumed, false);
}

std::string state_persistence::import_refusal(const std::string& json, runtime_type type) const
{
    sp_detail::json_doc d(json);
    std::set<std::string, std::less<>> asked;
    std::vector<std::string> malformed;
    d.asked = &asked;
    d.malformed = &malformed;
    runtime_config cfg;
    parse_document(d, cfg, type, true);
    const std::string kind = type_to_string(type);
    if (const size_t at = sp_detail::not_json_at(json); at != std::string_view::npos)
        return "the document is not JSON from byte " + std::to_string(at + 1) + ": " +
               json.substr(std::min(at, json.size()), 24) + "\n";
    // Read from the first, as every reader here reads it, while the editor or a tool that wrote it may mean the last.
    if (!d.twice.empty())
        return "\"" + d.twice.front() + "\" is named twice; name each field once\n";
    if (!cfg.type_name.empty() && cfg.type_name != kind)
        return "type: this runtime is a " + kind + ", and import does not change what a runtime is (the document says "
               "\"" + cfg.type_name + "\"); create another runtime for that\n";
    for (const auto& [key, at] : d.at)
        if (!asked.contains(key))
            return "\"" + std::string(key) + "\" is no field of a " + kind +
                   " runtime; `socketley show` prints the fields it has\n";
    if (!malformed.empty())
    {
        const size_t at = d.at.find(malformed.front())->second;
        const size_t end = std::min(json.size(), at + 64);
        return "\"" + malformed.front() + "\": " + json.substr(at, std::min(json.find_first_of(",}\n", at), end) - at) +
               " is not a value this field takes\n";
    }
    return {};
}

// Every state file is written here, at a mode stated rather than inherited
// from the umask and made new rather than through a link -- because the record
// carries --master-pw, the TLS key paths and the --lua script the daemon runs,
// so whoever can write one chooses what the daemon runs next.
static bool write_state_file(const fs::path& path, std::string_view bytes)
{
    // Said out loud: both callers drop the bool, and a state directory that was
    // full or read-only once produced a daemon that served a runtime it would
    // never have heard of at the next start.
    std::string why;
    if (!socketley::replace_file(path.string(), bytes, socketley::durability::data_and_dir, &why))
    {
        LOG_ERROR(("state file " + path.string() + ": " + why +
                   " -- this runtime will not come back after a restart").c_str());
        return false;
    }
    return true;
}

bool state_persistence::write_json(const runtime_config& cfg) const
{
    // An empty path is config_path() refusing the name, reported because a
    // runtime whose state cannot be stored will not come back.
    const fs::path path = config_path(cfg.name);
    if (path.empty())
    {
        LOG_ERROR(("state: refusing to write a file for runtime \"" + cfg.name +
                   "\": the name cannot be part of a path").c_str());
        return false;
    }
    return write_state_file(path, format_json_pretty(cfg));
}

bool state_persistence::read_json(const fs::path& path, runtime_config& cfg) const
{
    std::ifstream f(path);
    if (!f.is_open())
        return false;

    std::ostringstream ss;
    ss << f.rdbuf();
    return parse_json_string(ss.str(), cfg);
}

void state_persistence::save_runtime(const runtime_instance* instance)
{
    // A cluster replica is placed by the log, so a state file would bring it back on a node that no longer owns it.
    if (instance->is_lua_created() || instance->is_cluster_owned())
        return;
    // Read off the instance here on the caller's thread, because a `create`
    // followed by a `remove` may have freed it before the writer runs.
    job j;
    j.k = job::write_cfg;
    j.cfg = read_from_instance(instance);
    enqueue(std::move(j));
}

void state_persistence::remove_runtime(std::string_view name)
{
    job j;
    j.k = job::remove_file;
    j.name = std::string(name);
    enqueue(std::move(j));
}

// ─── the writer ─────────────────────────────────────────────────────────────

void state_persistence::enqueue(job j)
{
    // No writer means no state directory, and config_path() would answer a
    // bare "name.json" for one -- a relative path into whatever directory the
    // daemon happens to be in.  Dropping is what a parser-only object already
    // meant; queueing was the accident.
    if (!m_writer.joinable())
        return;

    {
        std::lock_guard<std::mutex> lk(m_mx);
        m_queue.push_back(std::move(j));
        ++m_queued;                 // what drain() waits to see completed
    }
    m_cv.notify_one();
}

void state_persistence::writer_loop()
{
    for (;;)
    {
        job j;
        {
            std::unique_lock<std::mutex> lk(m_mx);
            m_cv.wait(lk, [&]{ return m_stop || !m_queue.empty(); });
            if (m_queue.empty())
                return;                     // stopping, and nothing left owed
            j = std::move(m_queue.front());
            m_queue.pop_front();
        }

        switch (j.k)
        {
            case job::write_cfg:    write_json(j.cfg); break;
            case job::remove_file:  { std::error_code ec;
                                      // An empty path removes nothing, which is
                                      // right: nothing was ever written for it.
                                      if (const fs::path p = config_path(j.name); !p.empty())
                                          fs::remove(p, ec); } break;
            case job::flip_running: flip_was_running(j.name, j.running); break;
        }

        {
            std::lock_guard<std::mutex> lk(m_mx);
            ++m_done;
        }
        m_cv.notify_all();
    }
}

void state_persistence::drain()
{
    // Waits for the work to be done and not merely picked up, on a target read
    // under the lock and fixed so jobs enqueued later cannot hold a caller
    // here indefinitely.
    std::unique_lock<std::mutex> lk(m_mx);
    const uint64_t target = m_queued;
    m_cv.wait(lk, [&]{ return m_done >= target; });
}

state_persistence::~state_persistence()
{
    socketley::stop_and_join(m_writer, m_mx, m_cv, m_stop);
}

std::string state_persistence::raw_field(const std::string& json,
                                         std::string_view key) const
{
    return sp_detail::json_get_string(sp_detail::json_doc(json), key);
}

void state_persistence::set_was_running(std::string_view name, bool running)
{
    job j;
    j.k = job::flip_running;
    j.name = std::string(name);
    j.running = running;
    enqueue(std::move(j));
}

// The old body, now on the writer thread.  Unchanged apart from the name.
void state_persistence::flip_was_running(std::string_view name, bool running)
{
    fs::path path = config_path(name);
    if (path.empty())
        return;   // no file was ever written for this name; see config_path()

    // Fast path that flips the "was_running" literal in place, avoiding a full
    // parse and re-serialization for one boolean.
    std::ifstream f(path);
    if (!f.is_open())
        return;

    std::ostringstream ss;
    ss << f.rdbuf();
    f.close();
    std::string json = ss.str();

    // ─── THE VALUE IS FOUND, NOT COUNTED ────────────────────────────────────
    // Finds the value rather than counting to it, which also heals a record an
    // older build corrupted by replacing the whole alphabetic token after the
    // key.
    static constexpr std::string_view key = "\"was_running\":";
    const auto kpos = json.find(key);
    if (kpos == std::string::npos)
        return;   // no such field; nothing to flip

    size_t vpos = kpos + key.size();
    while (vpos < json.size() && (json[vpos] == ' ' || json[vpos] == '\t'))
        ++vpos;
    size_t vend = vpos;
    while (vend < json.size() &&
           ((json[vend] >= 'a' && json[vend] <= 'z') ||
            (json[vend] >= 'A' && json[vend] <= 'Z')))
        ++vend;

    const std::string_view cur = std::string_view(json).substr(vpos, vend - vpos);
    const std::string_view new_val = running ? "true" : "false";
    if (cur == new_val)
        return;   // already what it should be — no rewrite, no fsync

    if (cur == "true" || cur == "false")
    {
        json.replace(vpos, vend - vpos, new_val);
    }
    else
    {
        // A damaged record is parsed and written out whole rather than
        // patched, because the comma an off-by-one ate is load-bearing to
        // json_get_string.
        runtime_config cfg;
        if (!parse_json_string(json, cfg))
            return;
        cfg.was_running = running;
        json = format_json_pretty(cfg);
    }

    // Through the same writer as write_json, because this path rewrites the
    // whole record on every start and stop and an ofstream here would hand the
    // mode back to the umask.
    if (!write_state_file(path, json)) {}
}

// ─── THE FILES THAT WERE ALREADY THERE ──────────────────────────────────────
// The daemon narrows the state files it finds, once, at startup -- files only
// and never the directory, which is a deployment decision -- and every
// decision is made on a descriptor opened O_NOFOLLOW|O_NONBLOCK rather than on
// the path, which both stat() and chmod() would follow.
static size_t tighten_dir_files(const fs::path& dir, size_t& symlinks)
{
    size_t fixed = 0;
    std::error_code ec;
    symlinks = 0;

    for (const auto& entry : fs::directory_iterator(dir, ec))
    {
        const fs::path ext = entry.path().extension();
        if (ext != ".json" && ext != ".tmp")
            continue;

        const int fd = ::open(entry.path().c_str(),
                              O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
        {
            if (errno == ELOOP)
                ++symlinks;
            continue;
        }

        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
            (st.st_mode & 0077) == 0)
        {
            ::close(fd);
            continue;                       // not ours to touch, or already 0600
        }

        if (::fchmod(fd, 0600) == 0)
            ++fixed;
        ::close(fd);
    }

    return fixed;
}

size_t state_persistence::tighten_existing() const
{
    size_t symlinks = 0;
    const size_t fixed = tighten_dir_files(m_state_dir, symlinks);

    if (symlinks > 0)
        LOG_WARN(("state: " + std::to_string(symlinks) +
                  " symlink(s) in " + m_state_dir.string() +
                  " were left alone — socketley does not create them, and "
                  "following one would change the mode of whatever it points "
                  "at").c_str());

    return fixed;
}

std::vector<runtime_config> state_persistence::load_all()
{
    // Everything asked for before this call has to be visible to it, and
    // blocking here is free because load_all() never runs on the event loop
    // thread.
    drain();

    // Before anything is read out of them, and said out loud when it does
    // something, because an operator who sees it twice knows something is
    // putting the modes back.
    if (const size_t fixed = tighten_existing(); fixed > 0)
        LOG_INFO(("state: tightened " + std::to_string(fixed) +
                  " file(s) in " + m_state_dir.string() +
                  " to 0600 — they carry master passwords and key paths and "
                  "were readable by other users on this machine").c_str());

    std::vector<runtime_config> configs;

    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(m_state_dir, ec))
    {
        if (!entry.is_regular_file())
            continue;
        if (entry.path().extension() != ".json")
            continue;

        runtime_config cfg;
        if (read_json(entry.path(), cfg))
            configs.push_back(std::move(cfg));
    }

    return configs;
}
