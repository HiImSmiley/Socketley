#pragma once
// What every family of Redis 8's newer commands is written against: the context of one command (its arguments, its
// reply, the store, and the doors to the followers, the notifications and the blocked readers), the table a family
// lists its commands in, and the small parsers they all use.  cache_ext.cpp dispatches to the families.
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

#include "cache_ext.h"

class cache_instance;
class cache_store;
struct client_connection;
struct ext_state;

struct ext_ctx
{
    cache_instance&    ci;
    client_connection* conn;
    std::string_view*  a;
    int                n;
    uint32_t           h;
    rw                 out;
    cache_store&       st;

    // A write on a read-only cache (a follower) is answered here, true when it was.
    bool readonly_refused();
    // The command as it came, to the followers and the journal, binary-safe; keyed by a[1] unless `key` names one.
    void repl();
    void repl_key(std::string_view key);
    // Another command in its place (an effect where the command's own outcome depends on chance or the clock).
    void repl_as(std::string_view key, std::initializer_list<std::string_view> args);
    void repl_as(std::string_view key, const std::vector<std::string_view>& args);
    // A keyspace notification of class `cls` (Redis's letters: g $ l s h z x e t m n d and the module ones).
    // `subs` are the fields or members the event touched, for Redis 8.12's subkey channels.
    void notify(char cls, std::string_view event, std::string_view key, const std::vector<std::string_view>* subs = nullptr);
    // A list or sorted set at `key` got elements, for the clients blocked on it.
    void ready(std::string_view key);
    // A key written that the command table does not name (FT, WATCH and tracking learn of it).
    void touched(std::string_view key);
    bool applying() const;
    bool in_script() const;
    bool in_multi() const;
    int64_t now_ms() const;      // wall clock, ms
    ext_state& xs();

    // What the server family answers with: the replication role, the dump file, the journal, the shards.
    struct server_facts
    {
        int role;   // 0 alone, 1 leader, 2 follower
        size_t followers;
        std::string_view leader;
        std::string_view dump_path;
        bool journal;
        uint32_t shards;
        uint32_t shard;   // this one's index among them
    };
    server_facts server() const;
    // A key was given a deadline: the expiry sweep starts looking.
    void ttl_marked();
    // A core command run in this one's place, as the client's: its reply, replication and side effects are its own.
    void core(const std::vector<std::string_view>& args);
    // Parks the command on `keys` for `secs` (0 for ever), to be run again when one is ready: true when parked or
    // being run again (then an empty-handed command writes nothing), false when it cannot wait here (a transaction,
    // a script), its null answered.  The timeout answers a null array unless block_timeout_reply says otherwise.
    bool block(const std::vector<std::string_view>& keys, double secs);
    void block_timeout_reply(std::string_view r);
    bool waking() const;
    // INFO's text for the sections asked for: `want` holds lower-case names, `all` and `everything` widen it.
    std::string info(const std::vector<std::string>& want, bool all, bool everything);
};

// The run_id and replication id INFO and PSYNC name, made the first time either is asked for.
void ext_ids(ext_state& x);

struct ext_cmd
{
    std::string_view name;   // lower case
    void (*fn)(ext_ctx&);
    uint8_t flags;
};
enum : uint8_t
{
    xf_write = 1,    // changes data: refused on a follower
    xf_admin = 2,    // a server command, not a data command
    xf_block = 4,    // may block
    xf_gather = 8    // reads every key by a filter: under --shards run on each shard and its parts merged
};

// Each family's commands, in its own file.
struct ext_family
{
    const ext_cmd* cmds;
    size_t         n;
};
ext_family ext_family_bits();
ext_family ext_family_geo();
ext_family ext_family_core();
// The core's gaps, in four files built side by side.
ext_family ext_family_core2();
ext_family ext_family_core3();
ext_family ext_family_core4();
ext_family ext_family_server();
ext_family ext_family_json();
ext_family ext_family_prob();
ext_family ext_family_ts();
ext_family ext_family_vset();
ext_family ext_family_array();
ext_family ext_family_search();

// Each family's deserializer, for the kinds it owns.
std::unique_ptr<ext_object> ext_load_json(std::string_view blob);
std::unique_ptr<ext_object> ext_load_ts(std::string_view blob);
std::unique_ptr<ext_object> ext_load_prob(ext_kind k, std::string_view blob);
std::unique_ptr<ext_object> ext_load_vset(std::string_view blob);
std::unique_ptr<ext_object> ext_load_array(std::string_view blob);
std::unique_ptr<ext_object> ext_load_sug(std::string_view blob);

// The probabilistic types' CONFIG parameters (bf-*, cf-*): false when `name` is none of them, else `why` the refusal
// of `value`, empty when taken, and `stored` the text kept for it.
bool cache_prob_config(std::string_view name, std::string_view value, std::string& why, std::string& stored);
// The parts a gathering command's shards answered (each a bulk its family made), as the one reply; false when they do
// not read as such parts.
bool ext_gather_ts(const std::string_view* parts, size_t n, std::string& out);
// A CONFIG SET of a ts-* setting checked by its family: false with `why` when refused, `stored` the value CONFIG GET
// gives back.
bool ext_config_ts(std::string_view name, std::string_view v, std::string& why, std::string& stored);
// The array type's CONFIG parameters (array-slice-size, array-sparse-kmax, array-sparse-kmin): false when `name` is
// none of them, else `why` the refusal, each checked against the ones before it in the same CONFIG SET (after
// cache_array_config_begin), or with `apply` taken by this runtime.
void cache_array_config_begin(ext_state& x);
bool cache_array_config(ext_state& x, std::string_view name, std::string_view value, std::string& why, bool apply);

namespace socketley::json { class jnode; }
// The document a JSON key holds, for C++ to read (FT.* ON JSON): null when `o` is no JSON value.
const socketley::json::jnode* cache_json_document(const ext_object* o);

// ─── small parsers ─────────────────────────────────────────────────────────

inline bool ieq(std::string_view a, std::string_view lower)
{
    if (a.size() != lower.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
    {
        char c = a[i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
        if (c != lower[i]) return false;
    }
    return true;
}

// A whole decimal int64, as Redis's string2ll reads it (no spaces, no '+', no leading zeros but "0").
inline bool pi64(std::string_view s, int64_t& v)
{
    if (s.empty() || s.size() > 20) return false;
    size_t i = 0;
    bool neg = false;
    if (s[0] == '-') { neg = true; i = 1; if (s.size() == 1) return false; }
    if (s[i] == '0' && s.size() > i + 1) return false;
    unsigned __int128 acc = 0;
    for (; i < s.size(); ++i)
    {
        if (s[i] < '0' || s[i] > '9') return false;
        acc = acc * 10 + static_cast<unsigned>(s[i] - '0');
        if (acc > static_cast<unsigned __int128>(INT64_MAX) + 1) return false;
    }
    if (!neg && acc > static_cast<unsigned __int128>(INT64_MAX)) return false;
    v = neg ? static_cast<int64_t>(-static_cast<__int128>(acc)) : static_cast<int64_t>(acc);
    return true;
}

// A double as Redis's strtold-based readers take one: inf, -inf, +inf, exponent forms; nan and spaces refused.
inline bool pf64(std::string_view s, double& v)
{
    if (s.empty() || s.size() > 256) return false;
    if (ieq(s, "inf") || ieq(s, "+inf") || ieq(s, "infinity") || ieq(s, "+infinity")) { v = HUGE_VAL; return true; }
    if (ieq(s, "-inf") || ieq(s, "-infinity")) { v = -HUGE_VAL; return true; }
    if (std::isspace(static_cast<unsigned char>(s.front())) || std::isspace(static_cast<unsigned char>(s.back())))
        return false;
    char buf[260];
    std::memcpy(buf, s.data(), s.size());
    buf[s.size()] = 0;
    char* end = nullptr;
    errno = 0;
    const double d = std::strtod(buf, &end);
    if (end != buf + s.size() || std::isnan(d)) return false;
    if (errno == ERANGE && std::isinf(d)) return false;
    v = d;
    return true;
}

inline std::string lower(std::string_view s)
{
    std::string o(s);
    for (char& c : o) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
    return o;
}
