// The server's own commands as Redis 8.12.2 answers them: COMMAND from Redis's table, CONFIG over its parameters,
// MODULE, OBJECT, DUMP and RESTORE, DEBUG, MEMORY, SLOWLOG, LATENCY, MONITOR, TIME, LASTSAVE, ROLE, LOLWUT, WAIT,
// WAITAOF, SAVE, BGSAVE, BGREWRITEAOF, SWAPDB, MOVE; and the replication and cluster commands a cache with its own
// replication and sharding answers with the reason.
#include "cache_instance.h"
#include "cache_ext_impl.h"
#include "cache_ext_state.h"
#include "resp_command_table.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstring>
#include <ctime>
#include <thread>

#include "../../shared/util/glob_match.h"
#include "../../shared/util/crc.h"
#include "../../shared/util/wall_clock.h"

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

// ─── RESP3 to RESP2 ────────────────────────────────────────────────────────
// A reply written in RESP3 made RESP2 as Redis writes the same reply there: maps flat, sets and pushes arrays, a
// double or a big number a bulk string, a boolean an integer, a verbatim string a bulk without its format, `_` a nil.

size_t resp3_down(std::string_view in, size_t at, std::string& out)
{
    const size_t crlf = in.find("\r\n", at);
    if (crlf == std::string_view::npos) return in.size();
    const char t = in[at];
    const std::string_view line = in.substr(at + 1, crlf - at - 1);
    size_t next = crlf + 2;
    int64_t n = 0;
    const auto num = [&] {
        n = 0;
        bool neg = !line.empty() && line[0] == '-';
        for (size_t i = neg ? 1 : 0; i < line.size(); ++i) n = n * 10 + (line[i] - '0');
        if (neg) n = -n;
    };
    switch (t)
    {
        case '+': case '-': case ':':
            out.append(in.substr(at, next - at));
            return next;
        case '$':
            num();
            if (n < 0) { out.append("$-1\r\n"); return next; }
            out.append(in.substr(at, next + static_cast<size_t>(n) + 2 - at));
            return next + static_cast<size_t>(n) + 2;
        case '_':
            out.append("$-1\r\n");
            return next;
        case ',': case '(':
            out += '$';
            out += std::to_string(line.size());
            out.append("\r\n");
            out.append(line);
            out.append("\r\n");
            return next;
        case '#':
            out.append(line == "t" ? ":1\r\n" : ":0\r\n");
            return next;
        case '=': case '!':
        {
            num();
            const std::string_view body = in.substr(next, static_cast<size_t>(n));
            if (t == '!') { out += '-'; out.append(body); out.append("\r\n"); }
            else
            {
                const std::string_view text = body.size() >= 4 ? body.substr(4) : body;
                out += '$';
                out += std::to_string(text.size());
                out.append("\r\n");
                out.append(text);
                out.append("\r\n");
            }
            return next + static_cast<size_t>(n) + 2;
        }
        case '*': case '~': case '>': case '%':
        {
            num();
            if (n < 0) { out.append("*-1\r\n"); return next; }
            const int64_t items = t == '%' ? 2 * n : n;
            out += '*';
            out += std::to_string(items);
            out.append("\r\n");
            for (int64_t i = 0; i < items; ++i) next = resp3_down(in, next, out);
            return next;
        }
        case '|':
        {
            num();
            for (int64_t i = 0; i < 2 * n; ++i)
            {
                std::string skip;
                next = resp3_down(in, next, skip);
            }
            return resp3_down(in, next, out);
        }
        default:
            return in.size();
    }
}

namespace
{

void put3(ext_ctx& c, std::string_view r3)
{
    if (c.out.r3) { c.out.b.append(r3); return; }
    size_t at = 0;
    while (at < r3.size()) at = resp3_down(r3, at, c.out.b);
}

// The element after `at` in a RESP3 text, its end.
size_t skip3(std::string_view in, size_t at)
{
    std::string sink;
    return resp3_down(in, at, sink);
}

std::string_view bulk_at(std::string_view in, size_t at)
{
    const size_t crlf = in.find("\r\n", at);
    if (crlf == std::string_view::npos || in[at] != '$') return {};
    const size_t n = static_cast<size_t>(std::atoll(std::string(in.substr(at + 1, crlf - at - 1)).c_str()));
    return in.substr(crlf + 2, n);
}

bool top_level(const resp_command_info& c) { return c.name.find('|') == std::string_view::npos; }

// The name as Redis spells it in its replies (FT.SEARCH, json.get).
std::string_view display_name(const resp_command_info& c)
{
    const size_t crlf = c.info3.find("\r\n");
    return crlf == std::string_view::npos ? c.name : bulk_at(c.info3, crlf + 2);
}

// A subcommand's own COMMAND INFO entry and its name as Redis spells it, out of its container's entry, whose tenth
// element lists its subcommands' entries.
std::pair<std::string_view, std::string_view> sub_entry(const resp_command_info& c, std::string_view full)
{
    const std::string_view s = c.info3;
    size_t at = s.find("\r\n");
    if (at == std::string_view::npos) return {};
    at += 2;
    for (int i = 0; i < 9 && at < s.size(); ++i) at = skip3(s, at);
    if (at >= s.size() || (s[at] != '*' && s[at] != '~')) return {};
    const size_t crlf = s.find("\r\n", at);
    const int64_t n = std::atoll(std::string(s.substr(at + 1, crlf - at - 1)).c_str());
    at = crlf + 2;
    for (int64_t i = 0; i < n && at < s.size(); ++i)
    {
        const size_t end = skip3(s, at);
        const std::string_view name = bulk_at(s, s.find("\r\n", at) + 2);
        if (name.size() == full.size() && lower(name) == lower(full)) return {s.substr(at, end - at), name};
        at = end;
    }
    return {};
}

std::vector<std::string_view> acl_cats(const resp_command_info& c)
{
    std::vector<std::string_view> out;
    std::string_view s = c.info3;
    size_t at = s.find("\r\n");
    if (at == std::string_view::npos) return out;
    at += 2;
    for (int i = 0; i < 6; ++i) at = skip3(s, at);
    const size_t crlf = s.find("\r\n", at);
    const int64_t n = std::atoll(std::string(s.substr(at + 1, crlf - at - 1)).c_str());
    at = crlf + 2;
    for (int64_t i = 0; i < n; ++i)
    {
        const size_t e = s.find("\r\n", at);
        out.push_back(s.substr(at + 2, e - at - 2));   // "+@read" -> "read"
        at = e + 2;
    }
    return out;
}

// The "module" field of the command's COMMAND DOCS entry, walked as the map it is.
std::string_view module_of(const resp_command_info& c)
{
    const std::string_view d = c.docs3;
    if (d.empty()) return {};
    size_t at = skip3(d, 0);   // the name
    const size_t crlf = d.find("\r\n", at);
    if (crlf == std::string_view::npos || d[at] != '%') return {};
    const int64_t n = std::atoll(std::string(d.substr(at + 1, crlf - at - 1)).c_str());
    at = crlf + 2;
    for (int64_t i = 0; i < n && at < d.size(); ++i)
    {
        const std::string_view k = bulk_at(d, at);
        at = skip3(d, at);
        if (k == "module") return bulk_at(d, at);
        at = skip3(d, at);
    }
    return {};
}

void help_of(ext_ctx& c, std::string_view name)
{
    if (c.n != 2) return c.out.arity(std::string(name) + "|help");
    const resp_command_info* i = cache_command_info(name);
    if (!i || i->help3.empty()) return c.out.err("ERR unknown command");
    put3(c, i->help3);
}

void unknown_sub(ext_ctx& c, std::string_view cmd)
{
    std::string up(cmd);
    for (char& ch : up) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    c.out.err("ERR unknown subcommand '" + std::string(c.n > 1 ? c.a[1] : "") + "'. Try " + up + " HELP.");
}

// ─── COMMAND ───────────────────────────────────────────────────────────────

void cmd_command(ext_ctx& c)
{
    if (c.n == 1)
    {
        size_t n = 0;
        for (const auto& e : resp_command_table) n += top_level(e);
        c.out.arr(n);
        for (const auto& e : resp_command_table)
            if (top_level(e)) put3(c, e.info3);
        return;
    }
    const std::string_view sub = c.a[1];
    if (ieq(sub, "help")) return help_of(c, "command");
    if (ieq(sub, "count"))
    {
        int64_t n = 0;
        for (const auto& e : resp_command_table) n += top_level(e);
        return c.out.integer(n);
    }
    if (ieq(sub, "list"))
    {
        int kind = 0;   // 1 module, 2 aclcat, 3 pattern
        std::string_view what;
        if (c.n == 5 && ieq(c.a[2], "filterby"))
        {
            if (ieq(c.a[3], "module")) kind = 1;
            else if (ieq(c.a[3], "aclcat")) kind = 2;
            else if (ieq(c.a[3], "pattern")) kind = 3;
            else return c.out.syntax();
            what = c.a[4];
        }
        else if (c.n != 2)
            return c.out.syntax();
        std::vector<std::string_view> names;
        for (const auto& e : resp_command_table)
        {
            const bool top = top_level(e);
            if (kind == 0 && !top) continue;
            if (kind == 1 && (!top || module_of(e) != what)) continue;
            if (kind == 2)
            {
                if (!top) continue;
                bool hit = false;
                for (auto cat : acl_cats(e)) hit |= ieq(cat, lower(what));
                if (!hit) continue;
            }
            if (kind == 3 && !socketley::glob_match(lower(what), e.name)) continue;
            names.push_back(top ? display_name(e) : e.name);
        }
        // Unfiltered, Redis also lists every subcommand, a module's under the name it registered.
        if (kind == 0)
            for (const auto& e : resp_command_table)
            {
                const size_t bar = e.name.find('|');
                if (bar == std::string_view::npos) continue;
                const resp_command_info* box = cache_command_info(e.name.substr(0, bar));
                const auto se = box ? sub_entry(*box, e.name) : std::pair<std::string_view, std::string_view>{};
                names.push_back(se.second.empty() ? e.name : se.second);
            }
        c.out.arr(names.size());
        for (auto nm : names) c.out.bulk(nm);
        return;
    }
    if (ieq(sub, "info"))
    {
        if (c.n == 2)
        {
            size_t n = 0;
            for (const auto& e : resp_command_table) n += top_level(e);
            c.out.arr(n);
            for (const auto& e : resp_command_table)
                if (top_level(e)) put3(c, e.info3);
            return;
        }
        c.out.arr(static_cast<size_t>(c.n - 2));
        for (int i = 2; i < c.n; ++i)
        {
            const resp_command_info* e = cache_command_info(c.a[i]);
            const size_t bar = c.a[i].find('|');
            if (e && !e->info3.empty()) put3(c, e->info3);
            else if (const resp_command_info* box = bar == std::string_view::npos ? nullptr
                                                                                  : cache_command_info(c.a[i].substr(0, bar));
                     box && !sub_entry(*box, c.a[i]).first.empty())
                put3(c, sub_entry(*box, c.a[i]).first);
            else c.out.null_array();
        }
        return;
    }
    if (ieq(sub, "docs"))
    {
        std::vector<const resp_command_info*> hit;
        if (c.n == 2)
        {
            for (const auto& e : resp_command_table)
                if (top_level(e) && !e.docs3.empty()) hit.push_back(&e);
        }
        else
            for (int i = 2; i < c.n; ++i)
                if (const resp_command_info* e = cache_command_info(c.a[i]); e && !e->docs3.empty()) hit.push_back(e);
        c.out.map(hit.size());
        for (const auto* e : hit) put3(c, e->docs3);
        return;
    }
    if (ieq(sub, "getkeys") || ieq(sub, "getkeysandflags"))
    {
        if (c.n < 3) return c.out.arity("command|" + lower(sub));
        const bool flags = ieq(sub, "getkeysandflags");
        const resp_command_info* e = cache_command_info(c.a[2]);
        if (!e) return c.out.err("ERR Invalid command specified");
        const int argc = c.n - 2;
        if ((e->arity > 0 && argc != e->arity) || (e->arity < 0 && argc < -e->arity))
            return c.out.err("ERR Invalid number of arguments specified for command");
        std::vector<std::string_view> keys;
        std::vector<const resp_key_spec*> specs;
        bool bad = false;
        cache_spec_keys(c.a + 2, argc, keys, false, &specs, &bad);
        if (bad) return c.out.err("ERR Invalid arguments specified for command");
        if (keys.empty())
        {
            if (e->nspecs == 0) return c.out.err("ERR The command has no key arguments");
            return c.out.err("ERR Invalid arguments specified for command");
        }
        // SET, DELEX and BITFIELD flag their key by their arguments, as Redis's getkeys procedures do.
        std::string varflags;
        const std::string verb = lower(c.a[2]);
        const auto any_of_from = [&](int from, std::initializer_list<std::string_view> words) {
            for (int i = from; i < c.n; ++i)
                for (auto w : words)
                    if (ieq(c.a[i], w)) return true;
            return false;
        };
        if (verb == "set")
        {
            const bool get = any_of_from(5, {"get"});
            const bool cond = any_of_from(5, {"ifeq", "ifne", "ifdeq", "ifdne"});
            varflags = std::string(get || cond ? "RW" : "OW") + (get ? " access" : "") + " update";
        }
        else if (verb == "delex")
            varflags = any_of_from(4, {"ifeq", "ifne", "ifdeq", "ifdne"}) ? "RW delete" : "RM delete";
        else if (verb == "bitfield")
        {
            bool ro = true;
            for (int i = 4; i < c.n; ++i)
            {
                const int rem = c.n - i - 1;
                if (ieq(c.a[i], "get") && rem >= 2) i += 2;
                else if (ieq(c.a[i], "overflow") && rem >= 1) i += 1;
                else { ro = false; break; }
            }
            varflags = ro ? "RO access" : "RW access update";
        }
        c.out.arr(keys.size());
        for (size_t ki = 0; ki < keys.size(); ++ki)
        {
            if (!flags) { c.out.bulk(keys[ki]); continue; }
            c.out.arr(2);
            c.out.bulk(keys[ki]);
            // SORT's STORE key has no spec Redis can write down, and its sortGetKeys flags it OW update.
            std::string_view kf = varflags;
            if (kf.empty())
                kf = (verb == "sort" && ki == 1) || ki >= specs.size() ? std::string_view("OW update") : specs[ki]->sflags;
            std::vector<std::string_view> fl;
            for (std::string_view f = kf; !f.empty();)
            {
                const size_t sp = f.find(' ');
                fl.push_back(f.substr(0, sp));
                f = sp == std::string_view::npos ? std::string_view{} : f.substr(sp + 1);
            }
            c.out.set(fl.size());
            for (auto f : fl) c.out.simple(f);
        }
        return;
    }
    unknown_sub(c, "command");
}

// ─── CONFIG ────────────────────────────────────────────────────────────────

const std::vector<std::pair<std::string, std::string>>& config_defaults()
{
    static const auto v = [] {
        std::vector<std::pair<std::string, std::string>> out;
        const std::string_view s = redis_config_defaults_v;
        size_t at = s.find("\r\n") + 2;
        while (at < s.size())
        {
            const std::string_view k = bulk_at(s, at);
            at = skip3(s, at);
            const std::string_view v = bulk_at(s, at);
            at = skip3(s, at);
            out.emplace_back(std::string(k), std::string(v));
        }
        return out;
    }();
    return v;
}

// Redis's HIDDEN_CONFIG parameters, with their defaults: CONFIG SET takes them and CONFIG GET answers them by exact name,
// but no pattern lists them.
const std::vector<std::pair<std::string, std::string>>& config_hidden()
{
    static const std::vector<std::pair<std::string, std::string>> v = {
        { "repl-rdb-channel", "yes" }, { "use-exit-on-panic", "no" }, { "aof-disable-auto-gc", "no" },
        { "lazyexpire-nested-arbitrary-keys", "yes" }, { "lua-enable-deprecated-api", "no" },
        { "config-rewrite-source-aware", "no" }, { "req-res-logfile", "" }, { "prefetch-batch-max-size", "16" },
        { "rdb-key-save-delay", "0" }, { "key-load-delay", "0" }, { "watchdog-period", "0" },
        { "cluster-slot-migration-max-archived-tasks", "32" },
        { "cluster-ping-interval", "0" }, { "cluster-slot-migration-sync-buffer-drain-timeout", "60000" },
        { "loading-process-events-interval-bytes", "524288" },
    };
    return v;
}

// Every parameter CONFIG SET knows, the listed ones and the hidden ones.
const std::vector<std::pair<std::string, std::string>>& config_settable()
{
    static const auto v = [] {
        auto out = config_defaults();
        const auto& h = config_hidden();
        out.insert(out.end(), h.begin(), h.end());
        return out;
    }();
    return v;
}

const char* policy_name(eviction_policy p)
{
    switch (p)
    {
        case evict_allkeys_lru: return "allkeys-lru";
        case evict_allkeys_random: return "allkeys-random";
        case evict_volatile_lru: return "volatile-lru";
        case evict_volatile_random: return "volatile-random";
        case evict_volatile_ttl: return "volatile-ttl";
        default: return "noeviction";
    }
}

// Redis's old names for its parameters, each read and written as the new one.
std::string config_canonical(std::string name)
{
    static constexpr std::pair<std::string_view, std::string_view> aliases[] = {
        {"cluster-slave-no-failover", "cluster-replica-no-failover"}, {"slave-lazy-flush", "replica-lazy-flush"},
        {"slave-serve-stale-data", "replica-serve-stale-data"}, {"slave-read-only", "replica-read-only"},
        {"slave-ignore-maxmemory", "replica-ignore-maxmemory"}, {"slave-announce-ip", "replica-announce-ip"},
        {"cluster-slave-validity-factor", "cluster-replica-validity-factor"},
        {"list-max-ziplist-size", "list-max-listpack-size"}, {"slave-priority", "replica-priority"},
        {"slave-announce-port", "replica-announce-port"}, {"repl-ping-slave-period", "repl-ping-replica-period"},
        {"min-slaves-to-write", "min-replicas-to-write"}, {"min-slaves-max-lag", "min-replicas-max-lag"},
        {"lua-time-limit", "busy-reply-threshold"}, {"hash-max-ziplist-entries", "hash-max-listpack-entries"},
        {"zset-max-ziplist-entries", "zset-max-listpack-entries"}, {"hash-max-ziplist-value", "hash-max-listpack-value"},
        {"zset-max-ziplist-value", "zset-max-listpack-value"}, {"slaveof", "replicaof"} };
    for (const auto& [old, now] : aliases)
        if (name == old) return std::string(now);
    return name;
}

std::string config_value(ext_ctx& c, const std::string& alias, const std::string& dflt)
{
    auto& x = c.xs();
    const std::string name = config_canonical(alias);
    std::string fallback = dflt;
    if (name != alias)
        for (const auto& [k, v] : config_defaults())
            if (k == name) fallback = v;
    if (name == "maxmemory") return std::to_string(c.ci.get_max_memory());
    // The search-* parameters are FT.CONFIG's, one setting under both names (cache_ft.cpp).
    if (std::string v; name.starts_with("search-") && cache_ft_config_get(name, v)) return v;
    // Both bounds are --read-buffer, and the largest single value is half of it, as the parser holds them.
    if (name == "client-query-buffer-limit") return std::to_string(c.ci.read_buffer_bytes());
    if (name == "proto-max-bulk-len") return std::to_string(c.ci.read_bulk_limit());
    if (name == "maxmemory-policy")
    {
        if (auto it = x.config.find(name); it != x.config.end()) return it->second;
        return policy_name(c.st.get_eviction());
    }
    if (name == "notify-keyspace-events") return notify_text_of(x.notify);
    if (name == "slowlog-log-slower-than") return std::to_string(x.slower_than_us);
    if (name == "slowlog-max-len") return std::to_string(x.slow_max);
    if (name == "off-cpu-tracking") return x.off_cpu ? "yes" : "no";
    // Off until set: timing every command takes the GET and SET fast lane away, which Redis has no lane to lose.
    if (name == "latency-tracking")
    {
        auto it = x.config.find(name);
        return it != x.config.end() ? it->second : std::string("no");
    }
    if (name == "hz") return std::to_string(c.ci.ttl_sweep_hz());
    if (name == "latency-monitor-threshold") return std::to_string(x.latency_threshold_ms);
    if (name == "databases") return "1";
    if (name == "cluster-enabled") return c.server().shards > 1 ? "yes" : "no";
    if (name == "enable-debug-command") return "yes";
    if (auto it = x.config.find(name); it != x.config.end()) return it->second;
    return fallback;
}

bool parse_memory(std::string_view v, int64_t& out)
{
    std::string s = lower(v);
    int64_t mul = 1;
    const auto ends = [&](std::string_view suf) { return s.size() > suf.size() && s.ends_with(suf); };
    if (ends("kb")) { mul = 1024; s.resize(s.size() - 2); }
    else if (ends("mb")) { mul = 1024 * 1024; s.resize(s.size() - 2); }
    else if (ends("gb")) { mul = 1024LL * 1024 * 1024; s.resize(s.size() - 2); }
    else if (ends("k")) { mul = 1000; s.resize(s.size() - 1); }
    else if (ends("m")) { mul = 1000 * 1000; s.resize(s.size() - 1); }
    else if (ends("g")) { mul = 1000LL * 1000 * 1000; s.resize(s.size() - 1); }
    int64_t n = 0;
    if (!pi64(s, n) || n < 0) return false;
    out = n * mul;
    return true;
}

void cmd_config(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("config");
    const std::string_view sub = c.a[1];
    if (ieq(sub, "help")) return help_of(c, "config");
    if (ieq(sub, "get"))
    {
        if (c.n < 3) return c.out.arity("config|get");
        std::vector<std::pair<std::string, std::string>> hit;
        for (const auto& [k, v] : config_defaults())
            for (int i = 2; i < c.n; ++i)
                if (socketley::glob_match(lower(c.a[i]), k))
                {
                    hit.emplace_back(k, config_value(c, k, v));
                    break;
                }
        for (const auto& [k, v] : config_hidden())
            for (int i = 2; i < c.n; ++i)
                if (lower(c.a[i]) == k)
                {
                    hit.emplace_back(k, config_value(c, k, v));
                    break;
                }
        c.out.map(hit.size());
        for (const auto& [k, v] : hit) { c.out.bulk(k); c.out.bulk(v); }
        return;
    }
    if (ieq(sub, "set"))
    {
        if (c.n < 4 || (c.n - 2) % 2) return c.out.arity("config|set");
        const auto& defs = config_settable();
        // Redis 8.12.2's IMMUTABLE_CONFIG parameters, which only its startup sets.
        static constexpr std::string_view immutable[] = {
            "aclfile", "always-show-logo", "aof-rewrite-cpulist", "aof_rewrite_cpulist", "appenddirname",
            "appendfilename", "backupdirname", "bgsave-cpulist", "bgsave_cpulist", "bio-cpulist", "bio_cpulist",
            "cluster-config-file", "cluster-enabled", "cluster-port", "daemonize", "databases", "disable-thp",
            "enable-debug-command", "enable-module-command", "enable-protected-configs", "io-threads",
            "io-threads-client-types", "logfile", "pidfile", "preload-file", "rdbchecksum", "repl-compression",
            "search-_simulate-in-flex", "search-bg-index-sleep-gap", "search-disk-drop-read-cache",
            "search-disk-use-direct-reads", "search-ext-load", "search-friso-ini", "search-gc-scan-size",
            "search-max-doctablesize", "search-multi-text-slop", "search-no-gc", "search-no-mem-pools",
            "search-partial-indexed-docs", "search-raw-docid-encoding", "search-tiered-hnsw-buffer-limit",
            "search-workers-priority-bias-threshold", "server-cpulist", "server_cpulist", "set-proc-title",
            "socket-mark-id", "supervised", "syslog-enabled", "syslog-facility", "syslog-ident", "tcp-backlog",
            "ts-libmr-protocol", "ts-topology-events", "unixsocket", "unixsocketperm",
            "lua-enable-deprecated-api", "config-rewrite-source-aware", "req-res-logfile"};
        // Names first, in order, so an unknown, immutable or protected one is refused before any value is read.
        for (int i = 2; i < c.n; i += 2)
        {
            const std::string raw = lower(c.a[i]);
            const std::string name = config_canonical(raw);
            if (std::find_if(defs.begin(), defs.end(), [&](const auto& d) { return d.first == name; }) == defs.end())
                return c.out.err("ERR Unknown option or number of arguments for CONFIG SET - '" + std::string(c.a[i]) +
                                 "'");
            const auto among = [](std::string_view n) {
                return std::find(std::begin(immutable), std::end(immutable), n) != std::end(immutable);
            };
            if (among(raw) || among(name))
                return c.out.err("ERR CONFIG SET failed (possibly related to argument '" + std::string(c.a[i]) +
                                 "') - can't set immutable config");
            // dir and dbfilename are PROTECTED_CONFIG, and enable-protected-configs is no and cannot change.
            if (name == "dir" || name == "dbfilename")
                return c.out.err("ERR CONFIG SET failed (possibly related to argument '" + std::string(c.a[i]) +
                                 "') - can't set protected config");
        }
        cache_array_config_begin(c.xs());
        // Every parameter checked before any is set, as Redis applies a CONFIG SET whole or not at all.
        for (int i = 2; i < c.n; i += 2)
        {
            const std::string name = config_canonical(lower(c.a[i]));
            const auto def = std::find_if(defs.begin(), defs.end(), [&](const auto& d) { return d.first == name; });
            if (def == defs.end())
                return c.out.err("ERR Unknown option or number of arguments for CONFIG SET - '" + std::string(c.a[i]) +
                                 "'");
            const std::string_view v = c.a[i + 1];
            const auto fail = [&](std::string_view why) {
                c.out.err("ERR CONFIG SET failed (possibly related to argument '" + std::string(c.a[i]) + "') - " +
                          std::string(why));
            };
            if (std::string why; cache_array_config(c.xs(), name, v, why, false))
            {
                if (!why.empty()) return fail(why);
                continue;
            }
            // The bf-* and cf-* parameters are checked by their family, with its own messages.
            if (std::string why, stored; cache_prob_config(name, v, why, stored))
            {
                if (!why.empty()) return fail(why);
                continue;
            }
            // The search-* settings are FT.CONFIG's, checked by it.
            if (name.starts_with("search-"))
            {
                std::string why;
                bool known = false;
                if (!cache_ft_config_set(name, v, why, known, false)) return fail(why);
                if (known) continue;
            }
            // The time series' settings are checked by their family (cache_ts.cpp).
            if (name.starts_with("ts-"))
            {
                std::string why, stored;
                if (!ext_config_ts(name, v, why, stored)) return fail(why);
                continue;
            }
            // The type each parameter has, read off its default: a yes/no, a number, or free text.
            const std::string& d = def->second;
            if ((d == "yes" || d == "no") && !ieq(v, "yes") && !ieq(v, "no"))
                return fail("argument must be 'yes' or 'no'");
            int64_t num = 0;
            const bool numeric = !d.empty() && (pi64(d, num) || parse_memory(d, num)) && name != "save";
            if (numeric && !parse_memory(v, num) && !pi64(v, num))
                return fail("argument couldn't be parsed into an integer");
            if (name == "notify-keyspace-events")
                for (char ch : v)
                    if (!notify_bit(ch)) return fail("Invalid event class character. Use 'Ag$lshzxeKEtmdnocaSTIV'.");
            int64_t n = 0;
            if (name == "maxmemory" && !parse_memory(v, n)) return fail("argument must be a memory value");
            if (name == "stream-idmp-duration" && (!pi64(v, n) || n < 1 || n > 86400))
                return fail("argument must be between 1 and 86400 inclusive");
            if (name == "stream-idmp-maxsize" && (!pi64(v, n) || n < 1 || n > 10000))
                return fail("argument must be between 1 and 10000 inclusive");
            if (name == "hz" && (!pi64(v, n) || n < 0 || n > 2147483647))
                return fail("argument must be between 0 and 2147483647 inclusive");
            if ((name == "proto-max-bulk-len" || name == "client-query-buffer-limit") &&
                (!parse_memory(v, n) || n < 1024 * 1024))
                return fail("argument must be between 1048576 and 9223372036854775807 inclusive");
            if ((name == "slowlog-log-slower-than" || name == "slowlog-max-len" || name == "latency-monitor-threshold" ||
                 name == "hll-sparse-max-bytes" || name == "slowlog-entry-max-argc" ||
                 name == "slowlog-entry-max-string-len") && !pi64(v, n))
                return fail("argument couldn't be parsed into an integer");
            if (name == "slowlog-entry-max-argc" && (n < 2 || n > 2147483647))
                return fail("argument must be between 2 and 2147483647 inclusive");
            if (name == "slowlog-entry-max-string-len" && n < 1)
                return fail("argument must be between 1 and 9223372036854775807 inclusive");
            if (name == "maxmemory-policy" &&
                !(ieq(v, "noeviction") || ieq(v, "allkeys-lru") || ieq(v, "allkeys-random") || ieq(v, "allkeys-lfu") ||
                  ieq(v, "volatile-lru") || ieq(v, "volatile-lfu") || ieq(v, "volatile-random") ||
                  ieq(v, "volatile-ttl") || ieq(v, "allkeys-lrm") || ieq(v, "volatile-lrm")))
                return fail("argument(s) must be one of the following: volatile-lru, allkeys-lru, volatile-lfu, "
                            "allkeys-lfu, volatile-random, allkeys-random, volatile-ttl, noeviction");
        }
        auto& x = c.xs();
        for (int i = 2; i < c.n; i += 2)
        {
            const std::string name = config_canonical(lower(c.a[i]));
            const std::string v(c.a[i + 1]);
            int64_t n = 0;
            std::string why, stored;
            bool ft_known = false;
            if (name.starts_with("ts-") && ext_config_ts(name, v, why, stored))
                x.config[name] = stored;
            else if (name.starts_with("search-") && cache_ft_config_set(name, v, why, ft_known, true) && ft_known)
                continue;
            else if (name == "notify-keyspace-events")
            {
                uint32_t f = 0;
                for (char ch : v) f |= notify_bit(ch);
                x.notify = f;
                c.ci.ext_hooks_update();
            }
            else if (name == "maxmemory" && parse_memory(v, n))
                c.ci.set_max_memory(static_cast<size_t>(n));
            else if (name == "client-query-buffer-limit" && parse_memory(v, n))
                c.ci.set_read_buffer(static_cast<size_t>(n));
            else if (name == "proto-max-bulk-len" && parse_memory(v, n))
                c.ci.set_read_buffer(static_cast<size_t>(n) > SIZE_MAX / 2 ? SIZE_MAX : static_cast<size_t>(n) * 2);
            else if (name == "maxmemory-policy")
            {
                const std::string p = lower(v);
                x.config[name] = p;
                // The policies the store evicts by; the LFU and LRM ones as their LRU kin.
                const bool vol = p.starts_with("volatile-");
                c.ci.set_eviction(p == "noeviction" ? evict_none
                                  : p == "volatile-ttl" ? evict_volatile_ttl
                                  : p.find("random") != std::string::npos ? (vol ? evict_volatile_random
                                                                                 : evict_allkeys_random)
                                  : vol ? evict_volatile_lru : evict_allkeys_lru);
            }
            else if (name == "slowlog-log-slower-than" && pi64(v, n))
            {
                x.slower_than_us = n;
                x.timing = true;
                c.ci.ext_hooks_update();
            }
            else if ((name == "slowlog-entry-max-argc" || name == "slowlog-entry-max-string-len") && pi64(v, n))
            {
                (name == "slowlog-entry-max-argc" ? x.slow_argc_max : x.slow_str_max) = n;
                x.config[name] = std::to_string(n);
            }
            else if (name == "slowlog-max-len" && pi64(v, n))
            {
                x.slow_max = static_cast<size_t>(std::max<int64_t>(0, n));
                while (x.slowlog.size() > x.slow_max) x.slowlog.pop_back();
            }
            else if (name == "latency-monitor-threshold" && pi64(v, n))
            {
                x.latency_threshold_ms = n;
                x.timing = true;
                c.ci.ext_hooks_update();
            }
            else if (name == "off-cpu-tracking")
                x.off_cpu = ieq(v, "yes");
            else if (name == "hz" && pi64(v, n))
                c.ci.set_ttl_sweep_hz(n);
            else if ((name == "list-max-listpack-size" || name == "hash-max-listpack-entries" ||
                      name == "set-max-intset-entries" || name == "set-max-listpack-entries")
                         ? pi64(v, n)
                         : (name == "hash-max-listpack-value" || name == "set-max-listpack-value") && parse_memory(v, n))
            {
                // What OBJECT ENCODING reads a key's form against.
                x.config[name] = v;
                auto& l = c.st.encoding_limits();
                (name == "list-max-listpack-size"      ? l.list_size
                 : name == "hash-max-listpack-entries" ? l.hash_entries
                 : name == "hash-max-listpack-value"   ? l.hash_value
                 : name == "set-max-intset-entries"    ? l.set_intset
                 : name == "set-max-listpack-entries"  ? l.set_entries
                                                       : l.set_value) = n;
            }
            else if ((name == "zset-max-listpack-entries" || name == "zset-max-listpack-value") && pi64(v, n))
            {
                x.config[name] = v;
                zskiplist::set_pack_limit(name == "zset-max-listpack-entries", n);
            }
            else if (name == "latency-tracking")
            {
                x.config[name] = v;
                x.timing = ieq(v, "yes");
                c.ci.ext_hooks_update();
            }
            else if (name == "requirepass")
            {
                // The default user's password, as Redis keeps requirepass: the one it takes, or none at all.
                x.config[name] = v;
                core_c_requirepass(c.ci, v);
            }
            else if (cache_prob_config(name, v, why, stored))
                x.config[name] = stored;
            else if (std::string why; cache_array_config(x, name, v, why, true))
                x.config[name] = v;
            else
                x.config[name] = v;
        }
        // DEL reads this switch on every call, so it is kept as a flag beside the table.
        const auto lud = x.config.find("lazyfree-lazy-user-del");
        c.ci.m_lazy_user_del = lud != x.config.end() && ieq(lud->second, "yes");
        const auto luf = x.config.find("lazyfree-lazy-user-flush");
        c.ci.m_lazy_user_flush = luf != x.config.end() && ieq(luf->second, "yes");
        // The deletes the server makes itself are counted by the store, which makes them.
        const auto yes = [&](const char* n) { const auto e = x.config.find(n); return e != x.config.end() && ieq(e->second, "yes"); };
        c.st.lazy_free() = {yes("lazyfree-lazy-server-del"), yes("lazyfree-lazy-expire"), yes("lazyfree-lazy-eviction")};
        // DUMP's compression, read by the store that writes the payload (rdbchecksum is fixed at start, as Redis's).
        const auto rc = x.config.find("rdbcompression");
        c.st.dump_options().compress = rc == x.config.end() || !ieq(rc->second, "no");
        // The blocks a stream opens next, in Redis's sizes.
        int64_t ne = 100, nb = 4096;
        if (const auto e = x.config.find("stream-node-max-entries"); e != x.config.end()) pi64(e->second, ne);
        if (const auto b = x.config.find("stream-node-max-bytes"); b != x.config.end()) parse_memory(b->second, nb);
        c.st.stream_node_limits() = {static_cast<uint64_t>(std::max<int64_t>(ne, 0)), static_cast<size_t>(std::max<int64_t>(nb, 0))};
        return c.out.ok();
    }
    if (ieq(sub, "resetstat"))
    {
        c.ci.m_stat_lazyfreed = 0;
        c.st.lazyfreed() = 0;
        c.ci.m_stat_commands = 0;
        c.ci.m_stat_error_replies = 0;
        c.ci.m_stat_get_hits = 0;
        c.ci.m_stat_get_misses = 0;
        c.ci.m_stat_keys_expired = 0;
        c.ci.m_stat_keys_expired_active = 0;
        c.ci.m_stat_expire_cycle_us = 0;
        c.ci.m_stat_reads = c.ci.m_stat_writes = c.ci.m_turn_reads_seen = 0;
        c.ci.m_stat_turns = c.ci.m_stat_busy_turns = c.ci.m_stat_pipe_sum = c.ci.m_stat_pipe_cnt = 0;
        c.ci.m_evicted_base = c.st.evicted();
        c.ci.m_error_codes.clear();
        auto& x = c.xs();
        x.cmd_stats.clear();
        x.slow_logged = 0;
        x.slow_us_sum = 0;
        x.slow_us_max = 0;
        x.off_cpu_events = 0;
        x.loop_off_cpu_events = 0;
        return c.out.ok();
    }
    if (ieq(sub, "rewrite")) return c.out.err("ERR The server is running without a config file");
    unknown_sub(c, "config");
}

// ─── MODULE ────────────────────────────────────────────────────────────────

void cmd_module(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("module");
    const std::string_view sub = c.a[1];
    if (ieq(sub, "help")) return help_of(c, "module");
    if (ieq(sub, "list"))
    {
        const auto& mods = cache_module_list();
        c.out.arr(mods.size());
        for (const auto& [name, ver] : mods)
        {
            c.out.map(4);
            c.out.bulk("name"); c.out.bulk(name);
            c.out.bulk("ver"); c.out.integer(ver);
            c.out.bulk("path"); c.out.bulk("");
            c.out.bulk("args"); c.out.arr(0);
        }
        return;
    }
    if (ieq(sub, "load") || ieq(sub, "loadex"))
        return c.out.err("ERR Error loading the extension. Please check the server logs.");
    if (ieq(sub, "unload"))
        return c.out.err("ERR Error unloading module: no such module with that name");
    unknown_sub(c, "module");
}

// ─── OBJECT, DUMP, RESTORE ─────────────────────────────────────────────────

void cmd_object(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("object");
    const std::string_view sub = c.a[1];
    if (ieq(sub, "help")) return help_of(c, "object");
    if (c.n != 3)
    {
        if (ieq(sub, "encoding") || ieq(sub, "freq") || ieq(sub, "idletime") || ieq(sub, "refcount"))
            return c.out.arity("object|" + lower(sub));
        return unknown_sub(c, "object");
    }
    if (ieq(sub, "encoding")) c.ci.encoding_track_all();
    c.st.check_expiry(c.a[2]);
    if (!c.st.exists(c.a[2])) return c.out.null();
    if (ieq(sub, "encoding")) return c.out.bulk(c.st.encoding(c.a[2]));
    // Redis 8.12 keeps a key with its value in one object, so no value is shared and every count is 1.
    if (ieq(sub, "refcount")) return c.out.integer(1);
    if (ieq(sub, "idletime"))
    {
        const auto& p = c.xs().config;
        auto it = p.find("maxmemory-policy");
        if (it != p.end() && it->second.find("lfu") != std::string::npos)
            return c.out.err("ERR An LRU maxmemory policy is not selected, access time not tracked. Please note that "
                             "when switching between policies at runtime LRU and LFU data will take some time to "
                             "adjust.");
        return c.out.integer(0);
    }
    if (ieq(sub, "freq"))
    {
        const auto& p = c.xs().config;
        auto it = p.find("maxmemory-policy");
        if (it == p.end() || it->second.find("lfu") == std::string::npos)
            return c.out.err("ERR An LFU maxmemory policy is not selected, access frequency not tracked. Please note "
                             "that when switching between policies at runtime LRU and LFU data will take some time "
                             "to adjust.");
        return c.out.integer(1);
    }
    unknown_sub(c, "object");
}

void cmd_dump(ext_ctx& c)
{
    if (c.n != 2) return c.out.arity("dump");
    std::string payload;
    if (!c.st.dump_key(c.a[1], payload)) return c.out.null();
    c.out.bulk(payload);
}

void cmd_restore(ext_ctx& c)
{
    if (c.n < 4) return c.out.arity(lower(c.a[0]));
    int64_t ttl = 0;
    bool replace = false, abs = false, whole = false;
    for (int i = 4; i < c.n; ++i)
    {
        if (ieq(c.a[i], "replace")) replace = true;
        // Only the cache's own copy may say so, never a client: it comes with no connection of its own.
        else if (c.a[i] == cache_restore_whole && (!c.conn || c.conn->fd < 0)) whole = true;
        else if (ieq(c.a[i], "absttl")) abs = true;
        else if ((ieq(c.a[i], "idletime") || ieq(c.a[i], "freq")) && i + 1 < c.n)
        {
            int64_t v = 0;
            if (!pi64(c.a[++i], v)) return c.out.not_int();
            if (v < 0)
                return c.out.err(ieq(c.a[i - 1], "idletime") ? "ERR Invalid IDLETIME value, must be >= 0"
                                                              : "ERR Invalid FREQ value, must be >= 0 and <= 255");
            if (ieq(c.a[i - 1], "freq") && v > 255) return c.out.err("ERR Invalid FREQ value, must be >= 0 and <= 255");
        }
        else return c.out.syntax();
    }
    // Redis's order: the options, then a key already there, then the TTL, then the payload.
    c.st.check_expiry(c.a[1]);
    if (!replace && c.st.exists(c.a[1])) return c.out.err("BUSYKEY Target key name already exists.");
    if (!pi64(c.a[2], ttl)) return c.out.not_int();
    if (ttl < 0) return c.out.err("ERR Invalid TTL value, must be >= 0");
    // A relative TTL that runs past the clock's end when added to now is refused, as Redis refuses it.
    if (!abs && ttl > 0 && ttl > INT64_MAX - c.now_ms()) return c.out.err("ERR invalid expire time in 'restore' command");
    if (abs && ttl > 0)
    {
        ttl -= c.now_ms();
        if (ttl <= 0)
        {
            // Already past: Redis takes it and deletes it at once, and counts it among the expired keys.
            c.st.check_expiry(c.a[1]);
            if (c.st.exists(c.a[1]) && !replace) return c.out.err("BUSYKEY Target key name already exists.");
            ++c.ci.m_stat_keys_expired;
            if (c.st.del(c.a[1])) c.notify('g', "del", c.a[1]);
            c.repl();
            return c.out.ok();
        }
    }
    switch (c.st.restore_key(c.a[1], c.a[3], ttl, replace, whole))
    {
        case cache_store::restore_result::busy: return c.out.err("BUSYKEY Target key name already exists.");
        case cache_store::restore_result::bad_payload: return c.out.err("ERR DUMP payload version or checksum are wrong");
        case cache_store::restore_result::bad_format: return c.out.err("ERR Bad data format");
        case cache_store::restore_result::denied:
            return c.out.err("OOM command not allowed when used memory > 'maxmemory'.");
        case cache_store::restore_result::ok: break;
    }
    if (ttl > 0) c.ttl_marked();
    c.out.ok();
    c.notify('g', "restore", c.a[1]);
    c.ready(c.a[1]);
    c.repl();
}

// ─── DEBUG ─────────────────────────────────────────────────────────────────

std::string hex_digest(uint64_t a, uint64_t b, uint32_t c3)
{
    char buf[41];
    std::snprintf(buf, sizeof buf, "%016llx%016llx%08x", static_cast<unsigned long long>(a),
                  static_cast<unsigned long long>(b), c3);
    return buf;
}

// A key's value as a digest: its DUMP payload's CRC under two seeds, which two equal values share.
std::string value_digest(ext_ctx& c, std::string_view key)
{
    std::string p;
    if (!c.st.dump_key(key, p)) return std::string(40, '0');
    const std::string_view body(p.data(), p.size() - 10);
    return hex_digest(socketley::crc::crc64nvme(body.data(), body.size()),
                      socketley::crc::crc64nvme(body.data(), body.size(), 0x9e3779b97f4a7c15ULL),
                      static_cast<uint32_t>(body.size()));
}

void cmd_debug(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("debug");
    const std::string_view sub = c.a[1];
    if (ieq(sub, "help"))
    {
        static constexpr const char* lines[] = {
            "DEBUG <subcommand> [<arg> [value] [opt] ...]. Subcommands are:",
            "DIGEST", "    Output a hex signature representing the current DB content.",
            "DIGEST-VALUE <key> [<key> ...]", "    Output a hex signature of the values of all the specified keys.",
            "OBJECT <key>", "    Show low level info about the `key` and associated value.",
            "PROTOCOL <type>", "    Reply with a test value of the specified type.",
            "RELOAD", "    Save the dataset to disk and reload it back to memory.",
            "SET-ACTIVE-EXPIRE <0|1>", "    Setting it to 0 disables expiring keys in the background.",
            "SLEEP <seconds>", "    Stop the server for <seconds>. Decimals allowed.",
            "HELP", "    Print this help." };
        c.out.arr(std::size(lines));
        for (const char* l : lines) c.out.simple(l);
        return;
    }
    if (ieq(sub, "sleep") && c.n == 3)
    {
        double s = 0;
        if (!pf64(c.a[2], s) || s < 0) return c.out.not_float();
        std::this_thread::sleep_for(std::chrono::microseconds(static_cast<int64_t>(s * 1e6)));
        return c.out.ok();
    }
    if (ieq(sub, "object") && c.n == 3)
    {
        c.st.check_expiry(c.a[2]);
        if (!c.st.exists(c.a[2])) return c.out.err("ERR no such key");
        std::string p;
        c.st.dump_key(c.a[2], p);
        return c.out.simple("Value at:0x0 refcount:1 encoding:" + std::string(c.st.encoding(c.a[2])) +
                            " serializedlength:" + std::to_string(p.size()) + " lru:0 lru_seconds_idle:0");
    }
    if (ieq(sub, "digest"))
    {
        if (c.st.size() == 0) return c.out.bulk(std::string(40, '0'));
        std::vector<std::string_view> keys;
        c.st.keys("*", keys);
        std::sort(keys.begin(), keys.end());
        uint64_t a = 0, b = 0;
        uint32_t n = 0;
        for (auto k : keys)
        {
            const std::string d = value_digest(c, k);
            a ^= socketley::crc::crc64nvme(k.data(), k.size()) * 31 + socketley::crc::crc64nvme(d.data(), d.size());
            b += socketley::crc::crc64nvme(d.data(), d.size(), a);
            ++n;
        }
        return c.out.bulk(hex_digest(a, b, n));
    }
    if (ieq(sub, "digest-value"))
    {
        c.out.arr(static_cast<size_t>(c.n - 2));
        for (int i = 2; i < c.n; ++i) c.out.bulk(value_digest(c, c.a[i]));
        return;
    }
    if (ieq(sub, "protocol") && c.n == 3)
    {
        const std::string_view t = c.a[2];
        if (ieq(t, "string")) return c.out.bulk("Hello World");
        if (ieq(t, "integer")) return c.out.integer(12345);
        if (ieq(t, "double")) return c.out.dbl(3.141);
        if (ieq(t, "bignum"))
        {
            if (c.out.r3) return c.out.b.append("(1234567999999999999999999999999999999\r\n"), void();
            return c.out.bulk("1234567999999999999999999999999999999");
        }
        if (ieq(t, "null")) return c.out.null();
        if (ieq(t, "array")) { c.out.arr(3); for (int i = 0; i < 3; ++i) c.out.integer(i); return; }
        if (ieq(t, "set")) { c.out.set(3); for (int i = 0; i < 3; ++i) c.out.integer(i); return; }
        if (ieq(t, "map"))
        {
            c.out.map(3);
            for (int i = 0; i < 3; ++i) { c.out.integer(i); c.out.boolean(i == 1); }
            return;
        }
        if (ieq(t, "attrib"))
        {
            if (c.out.r3) c.out.b.append("|1\r\n$14\r\nkey-popularity\r\n*2\r\n$7\r\nkey:123\r\n:90\r\n");
            return c.out.bulk("Some real reply following the attribute");
        }
        if (ieq(t, "push"))
        {
            if (!c.out.r3) return c.out.err("ERR RESP2 is not supported by this command");
            c.out.b.append(">2\r\n$12\r\nserver-cpu-usage\r\n:42\r\n");
            return c.out.bulk("Some real reply following the push reply");
        }
        if (ieq(t, "true")) return c.out.boolean(true);
        if (ieq(t, "false")) return c.out.boolean(false);
        if (ieq(t, "verbatim")) return c.out.verbatim("This is a verbatim\nstring");
        return c.out.err("ERR Wrong protocol type name. Please use one of the following: string|integer|double|"
                         "bignum|null|array|set|map|attrib|push|verbatim|true|false");
    }
    if (ieq(sub, "reload"))
    {
        const std::string path = "/tmp/socketley-cache-reload-" + std::to_string(::getpid()) + ".dump";
        if (!c.st.save(path)) return c.out.err("ERR Error trying to save the DB");
        const bool ok = c.st.load(path);
        // A reloaded key takes the form its contents call for, as Redis's loader picks it.
        c.st.encoding_forget_all();
        ::unlink(path.c_str());
        if (!ok) return c.out.err("ERR Error trying to load the RDB dump");
        return c.out.ok();
    }
    // DEBUG HTSTATS-KEY key [FULL]: the table behind a set or hash in Redis's words, read off this cache's own table,
    // where every slot holds at most one member and no chain forms.
    if (ieq(sub, "htstats-key") && c.n >= 3)
    {
        const bool full = c.n >= 4 && ieq(c.a[3], "full");
        c.st.check_expiry(c.a[2]);
        if (!c.st.exists(c.a[2])) return c.out.err("ERR no such key");
        if (c.st.encoding(c.a[2]) != "hashtable")
            return c.out.err("ERR The value stored at the specified key is not represented using an hash table");
        size_t n = 0, slots = 1;
        if (const set_inner* s = c.st.set_ptr(c.a[2])) { n = s->size(); slots = s->bucket_count(); }
        else if (const hash_inner* h = c.st.hash_ptr(c.a[2])) { n = h->size(); slots = h->bucket_count(); }
        // A hash still packed here is a table to Redis, sized as its dict would be: the power of two that holds it.
        if (slots < n)
            for (slots = 4; slots < n; slots <<= 1) {}
        std::string t = "Hash table 0 stats (main hash table):\n table size: " + std::to_string(slots) +
                        "\n number of elements: " + std::to_string(n) + "\n";
        if (full && n > 0)
        {
            char pct[32];
            t += " different slots: " + std::to_string(n) + "\n max chain length: 1\n";
            t += " avg chain length (counted): 1.00\n avg chain length (computed): 1.00\n Chain length distribution:\n";
            std::snprintf(pct, sizeof pct, "%.02f", 100.0 * static_cast<double>(slots - n) / static_cast<double>(slots));
            t += "   0: " + std::to_string(slots - n) + " (" + pct + "%)\n";
            std::snprintf(pct, sizeof pct, "%.02f", 100.0 * static_cast<double>(n) / static_cast<double>(slots));
            t += "   1: " + std::to_string(n) + " (" + pct + "%)\n";
        }
        return c.out.verbatim(t);
    }
    if (ieq(sub, "set-active-expire") && c.n == 3)
    {
        c.ci.m_active_expire = c.a[2] != "0";
        return c.out.ok();
    }
    if (ieq(sub, "set-skip-checksum-validation") && c.n == 3)
    {
        c.st.dump_options().skip_check = c.a[2] != "0";
        return c.out.ok();
    }
    if (ieq(sub, "jmap") || ieq(sub, "quicklist-packed-threshold") ||
        ieq(sub, "listpack") || ieq(sub, "quicklist") || ieq(sub, "change-repl-id") || ieq(sub, "stringmatch-len") ||
        ieq(sub, "replybuffer") || ieq(sub, "dict-resizing") ||
        ieq(sub, "pause-cron") || ieq(sub, "log") || ieq(sub, "script") || ieq(sub, "mark-internal-client") ||
        ieq(sub, "set-allow-access-expired") || ieq(sub, "set-disable-deny-scripts") ||
        ieq(sub, "reply-copy-avoidance") || ieq(sub, "config-rewrite-force-all") || ieq(sub, "client-eviction") ||
        ieq(sub, "drop-cluster-packet-filter") || ieq(sub, "set-crash-watchdog-timeout") ||
        ieq(sub, "aof-flush-sleep") || ieq(sub, "aof-flush-force") || ieq(sub, "hotkeys-shift-start") ||
        ieq(sub, "enable-keymeta-runtime-registration"))
        return c.out.ok();
    // DEBUG POPULATE count [prefix] [size]: keys prefix:0.. holding "value:N", cut or zero-padded to size, existing
    // ones left as they are and nothing replicated, as Redis's.
    if (ieq(sub, "populate") && c.n >= 3 && c.n <= 5)
    {
        int64_t count = 0, size = 0;
        if (!pi64(c.a[2], count) || count < 0 || (c.n == 5 && (!pi64(c.a[4], size) || size < 0)))
            return c.out.err("ERR value is out of range, must be positive");
        const std::string prefix = c.n >= 4 ? std::string(c.a[3]) : std::string("key");
        std::string key, val;
        for (int64_t j = 0; j < count; ++j)
        {
            key = prefix + ":" + std::to_string(j);
            c.st.check_expiry(key);
            if (c.st.exists(key)) continue;
            val = "value:" + std::to_string(j);
            if (size) val.resize(static_cast<size_t>(size), '\0');
            if (!c.st.set(key, val)) return c.out.err("OOM command not allowed when used memory > 'maxmemory'.");
        }
        return c.out.ok();
    }
    // DEBUG ERROR answers the text it was given as an error, as Redis does for its tests of error replies.
    if (ieq(sub, "error") && c.n == 3) return c.out.err(c.a[2]);
    if (ieq(sub, "stringmatch-test")) return c.out.simple("Apparently Redis did not crash: test passed");
    c.out.err("ERR unknown subcommand or wrong number of arguments for '" + std::string(sub) + "'. Try DEBUG HELP.");
}

// ─── MEMORY ────────────────────────────────────────────────────────────────

void cmd_memory(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("memory");
    const std::string_view sub = c.a[1];
    if (ieq(sub, "help")) return help_of(c, "memory");
    if (ieq(sub, "usage"))
    {
        if (c.n != 3 && c.n != 5) return c.out.arity("memory|usage");
        if (c.n == 5)
        {
            int64_t s = 0;
            if (!ieq(c.a[3], "samples")) return c.out.syntax();
            if (!pi64(c.a[4], s) || s < 0) return c.out.not_int();
        }
        c.st.check_expiry(c.a[2]);
        if (!c.st.exists(c.a[2])) return c.out.null();
        return c.out.integer(static_cast<int64_t>(c.st.memory_usage(c.a[2])));
    }
    if (ieq(sub, "stats"))
    {
        auto& x = c.xs();
        const uint64_t used = c.st.get_memory_used();
        if (used > x.mem_peak)
        {
            x.mem_peak = used;
            x.mem_peak_s = c.now_ms() / 1000;
        }
        const uint64_t rss = cache_rss_bytes();
        const int64_t keys = c.st.size();
        const int64_t expires = static_cast<int64_t>(c.st.expires_count());
        const double u = used ? static_cast<double>(used) : 1.0;
        const auto num = [&](const char* k, int64_t v) { c.out.bulk(k); c.out.integer(v); };
        const auto real = [&](const char* k, double v) { c.out.bulk(k); c.out.dbl(v); };
        // Redis's fields in Redis's order, the allocator's as libc can give them: all it holds is what is in use.
        c.out.map(keys ? 35 : 34);
        num("peak.allocated", static_cast<int64_t>(x.mem_peak));
        num("total.allocated", static_cast<int64_t>(used));
        for (const char* k : {"startup.allocated", "replication.backlog", "replica.fullsync.buffer", "clients.slaves",
                              "clients.normal", "clients.normal.shared", "clients.normal.unshared", "cluster.links",
                              "aof.buffer", "lua.caches", "functions.caches", "script.VMs", "hash.templates"})
            num(k, 0);
        if (keys)
        {
            c.out.bulk("db.0");
            c.out.map(5);
            num("overhead.hashtable.main", keys * 16);
            num("overhead.hashtable.expires", expires * 16);
            num("overhead.hashtable.blessed", 0);
            num("overhead.db.hashtable.lut", 0);
            num("overhead.db.hashtable.rehashing", 0);
        }
        num("overhead.total", (keys + expires) * 16);
        num("db.dict.rehashing.count", 0);
        num("keys.count", keys);
        num("keys.bytes-per-key", keys ? static_cast<int64_t>(used) / keys : 0);
        num("dataset.bytes", static_cast<int64_t>(used));
        real("dataset.percentage", 100.0);
        real("peak.percentage", x.mem_peak ? 100.0 * static_cast<double>(used) / static_cast<double>(x.mem_peak) : 100.0);
        num("allocator.allocated", static_cast<int64_t>(used));
        num("allocator.active", static_cast<int64_t>(used));
        num("allocator.resident", static_cast<int64_t>(rss));
        num("allocator.muzzy", 0);
        real("allocator-fragmentation.ratio", 1.0);
        num("allocator-fragmentation.bytes", 0);
        real("allocator-rss.ratio", static_cast<double>(rss) / u);
        num("allocator-rss.bytes", static_cast<int64_t>(rss) - static_cast<int64_t>(used));
        real("rss-overhead.ratio", 1.0);
        num("rss-overhead.bytes", 0);
        real("fragmentation", static_cast<double>(rss) / u);
        num("fragmentation.bytes", static_cast<int64_t>(rss) - static_cast<int64_t>(used));
        return;
    }
    if (ieq(sub, "doctor"))
        return c.out.verbatim("Hi Sam, I can't find any memory issue in your instance. I can only account for what "
                              "occurs on this base.");
    if (ieq(sub, "malloc-stats")) return c.out.verbatim("Stats not supported for the current allocator");
    if (ieq(sub, "purge")) return c.out.ok();
    unknown_sub(c, "memory");
}

// ─── SLOWLOG, LATENCY ──────────────────────────────────────────────────────

void cmd_slowlog(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("slowlog");
    auto& x = c.xs();
    const std::string_view sub = c.a[1];
    if (ieq(sub, "help")) return help_of(c, "slowlog");
    if (ieq(sub, "len")) return c.out.integer(static_cast<int64_t>(x.slowlog.size()));
    if (ieq(sub, "reset")) { x.slowlog.clear(); return c.out.ok(); }
    if (ieq(sub, "get"))
    {
        int64_t n = 10;
        if (c.n == 3 && (!pi64(c.a[2], n) || n < -1))
            return c.out.err("ERR count should be greater than or equal to -1");
        const size_t k = n == -1 ? x.slowlog.size() : std::min<size_t>(x.slowlog.size(), static_cast<size_t>(n));
        c.out.arr(k);
        for (size_t i = 0; i < k; ++i)
        {
            const auto& e = x.slowlog[i];
            c.out.arr(8);
            c.out.integer(static_cast<int64_t>(e.id));
            c.out.integer(e.when_s);
            c.out.integer(e.micros);
            c.out.arr(e.args.size());
            for (const auto& a : e.args) c.out.bulk(a);
            c.out.bulk(e.peer);
            c.out.bulk(e.name);
            c.out.integer(e.argc);
            c.out.integer(e.cpu_us);
        }
        return;
    }
    unknown_sub(c, "slowlog");
}

// The samples as columns of '#', the tallest the highest, with each column's age under it in seconds.
std::string latency_graph(const std::string& ev, const std::deque<std::pair<int64_t, int64_t>>& s, int64_t all)
{
    int64_t hi = 0, lo = INT64_MAX;
    for (const auto& p : s)
    {
        hi = std::max(hi, p.second);
        lo = std::min(lo, p.second);
    }
    std::string g = ev + " - high " + std::to_string(hi) + " ms, low " + std::to_string(lo) + " ms (all time high " +
                    std::to_string(all) + " ms)\n";
    g += std::string(80, '-') + "\n";
    constexpr int rows = 8;
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    for (int r = rows; r >= 1; --r)
    {
        std::string row;
        for (const auto& p : s) row.push_back(hi > 0 && p.second * rows >= hi * r ? '#' : r == 1 ? '_' : ' ');
        while (!row.empty() && row.back() == ' ') row.pop_back();
        g += row + "\n";
    }
    // The age of each column, written downwards a digit per line.
    std::vector<std::string> ages;
    size_t deepest = 0;
    for (const auto& p : s)
    {
        ages.push_back(std::to_string(std::max<int64_t>(0, now - p.first)) + "s");
        deepest = std::max(deepest, ages.back().size());
    }
    for (size_t d = 0; d < deepest; ++d)
    {
        std::string row;
        for (const auto& a : ages) row.push_back(d < a.size() ? a[d] : ' ');
        while (!row.empty() && row.back() == ' ') row.pop_back();
        g += row + "\n";
    }
    return g;
}

void cmd_latency(ext_ctx& c)
{
    if (c.n < 2) return c.out.arity("latency");
    auto& x = c.xs();
    const std::string_view sub = c.a[1];
    if (ieq(sub, "help")) return help_of(c, "latency");
    if (ieq(sub, "latest"))
    {
        c.out.arr(x.latency.size());
        for (const auto& [ev, samples] : x.latency)
        {
            c.out.arr(4);
            c.out.bulk(ev);
            c.out.integer(samples.back().first);
            c.out.integer(samples.back().second);
            c.out.integer(x.latency_max[ev]);
        }
        return;
    }
    if (ieq(sub, "history"))
    {
        if (c.n != 3) return c.out.arity("latency|history");
        auto it = x.latency.find(std::string(c.a[2]));
        if (it == x.latency.end()) return c.out.arr(0);
        c.out.arr(it->second.size());
        for (const auto& [t, ms] : it->second) { c.out.arr(2); c.out.integer(t); c.out.integer(ms); }
        return;
    }
    if (ieq(sub, "reset"))
    {
        int64_t n = 0;
        if (c.n == 2) { n = static_cast<int64_t>(x.latency.size()); x.latency.clear(); x.latency_max.clear(); }
        else
            for (int i = 2; i < c.n; ++i) n += static_cast<int64_t>(x.latency.erase(std::string(c.a[i])));
        return c.out.integer(n);
    }
    if (ieq(sub, "graph"))
    {
        if (c.n != 3) return c.out.arity("latency|graph");
        auto it = x.latency.find(std::string(c.a[2]));
        if (it == x.latency.end())
            return c.out.err("ERR No samples available for event '" + std::string(c.a[2]) + "'");
        return c.out.verbatim(latency_graph(it->first, it->second, x.latency_max[it->first]));
    }
    if (ieq(sub, "doctor"))
    {
        if (x.latency.empty())
            return c.out.verbatim("Dave, no latency spike was observed during the lifetime of this Redis instance, not "
                                  "in the slightest bit. I honestly think you ought to sleep tonight.\n");
        std::string r = "Dave, I have observed latency spikes in this Redis instance.\n";
        for (const auto& [ev, s] : x.latency)
            r += ev + ": " + std::to_string(s.size()) + " latency spikes (average " +
                 std::to_string(s.empty() ? 0 : s.back().second) + "ms, max " + std::to_string(x.latency_max[ev]) +
                 "ms).\n";
        return c.out.verbatim(r);
    }
    if (ieq(sub, "histogram"))
    {
        std::vector<const std::pair<const std::string, ext_state::cmd_stat>*> hit;
        for (const auto& e : x.cmd_stats)
        {
            if (c.n == 2) { hit.push_back(&e); continue; }
            // A container names its subcommands that ran, as Redis answers for CLIENT or CONFIG.
            for (int i = 2; i < c.n; ++i)
                if (ieq(c.a[i], e.first) || (e.first.size() > c.a[i].size() && e.first[c.a[i].size()] == '|' &&
                                             ieq(c.a[i], std::string_view(e.first).substr(0, c.a[i].size()))))
                {
                    hit.push_back(&e);
                    break;
                }
        }
        c.out.map(hit.size());
        for (const auto* e : hit)
        {
            c.out.bulk(e->first);
            c.out.map(2);
            c.out.bulk("calls");
            c.out.integer(static_cast<int64_t>(e->second.calls));
            c.out.bulk("histogram_usec");
            size_t buckets = 0;
            for (uint64_t b : e->second.hist) buckets += b != 0;
            c.out.map(buckets);
            uint64_t cum = 0;
            for (size_t i = 0; i < std::size(e->second.hist); ++i)
            {
                if (!e->second.hist[i]) continue;
                cum += e->second.hist[i];
                c.out.integer(int64_t{1} << i);
                c.out.integer(static_cast<int64_t>(cum));
            }
        }
        return;
    }
    unknown_sub(c, "latency");
}

// ─── small ones ────────────────────────────────────────────────────────────

void cmd_info(ext_ctx& c)
{
    std::vector<std::string> want;
    bool all = false, every = false;
    for (int i = 1; i < c.n; ++i)
    {
        std::string w = lower(c.a[i]);
        if (w == "all") all = true;
        else if (w == "everything") every = true;
        else if (std::find(want.begin(), want.end(), w) == want.end()) want.push_back(std::move(w));
    }
    const std::string text = c.info(want, all, every);
    c.out.verbatim(text);
}

void cmd_time(ext_ctx& c)
{
    if (c.n != 1) return c.out.arity("time");
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const int64_t us = std::chrono::duration_cast<std::chrono::microseconds>(now).count();
    c.out.arr(2);
    c.out.bulk(std::to_string(us / 1000000));
    c.out.bulk(std::to_string(us % 1000000));
}

void cmd_lastsave(ext_ctx& c)
{
    auto& x = c.xs();
    if (x.last_save_s == 0) x.last_save_s = c.now_ms() / 1000;
    c.out.integer(x.last_save_s);
}

void cmd_save(ext_ctx& c)
{
    if (c.n != 1 && !ieq(c.a[0], "bgsave")) return c.out.arity(lower(c.a[0]));
    const std::string path(c.server().dump_path);
    if (path.empty())
        return c.out.err("ERR this cache keeps no dump: start it with --persistent <file> to save one");
    if (!c.st.save(path)) return c.out.err("ERR Error saving DB on disk");
    c.xs().last_save_s = c.now_ms() / 1000;
    c.ci.m_dirty = 0;
    if (ieq(c.a[0], "bgsave")) return c.out.simple("Background saving started");
    c.out.ok();
}

// The modules' own cluster coordination, which this cache does without: its shards place keys themselves.
void cmd_module_cluster(ext_ctx& c)
{
    c.out.err("ERR " + std::string(c.a[0]) +
              " is the modules' coordination of a Redis Cluster, which this cache does without: its shards place "
              "keys themselves");
}

// ─── BACKUP ────────────────────────────────────────────────────────────────

void cmd_backup(ext_ctx& c)
{
    const std::string_view sub = c.a[1];
    if (ieq(sub, "help")) return help_of(c, "backup");
    auto& x = c.xs();
    const bool busy = x.backup_state == ext_state::backup_pending || x.backup_state == ext_state::backup_incrementing;
    if (ieq(sub, "start"))
    {
        if (busy) return c.out.err("ERR A backup is already in progress, ABORT it first");
        if (x.backup_state == ext_state::backup_sealed) return c.out.err("ERR A sealed backup exists, CLEANUP it first");
        if (c.server().dump_path.empty())
            return c.out.err("ERR this cache keeps no dump: start it with --persistent <file> to back it up");
        const auto it = x.config.find("backupdirname");
        const std::string dir = c.ci.backup_dir(it != x.config.end() ? std::string_view(it->second) : "backupdir");
        // The directory made as `mkdir -p` would, then refused when anything is in it, as Redis never reuses files.
        for (size_t at = 1; at != std::string::npos; at = dir.find('/', at + 1))
            ::mkdir(dir.substr(0, at).c_str(), 0755);
        if (::mkdir(dir.c_str(), 0755) != 0 && errno != EEXIST)
            return c.out.err("ERR Can't create backup directory " + dir + ": " + std::strerror(errno));
        if (DIR* dp = ::opendir(dir.c_str()))
        {
            bool empty = true;
            while (const dirent* e = ::readdir(dp))
                if (std::strcmp(e->d_name, ".") != 0 && std::strcmp(e->d_name, "..") != 0) empty = false;
            ::closedir(dp);
            if (!empty) return c.out.err("ERR Backup directory " + dir + " is not empty, CLEANUP it first");
        }
        c.ci.backup_cleanup();
        x.backup_dir = dir;
        x.backup_state = ext_state::backup_pending;
        // Inside EXEC the BASE waits for the end of the turn, so it holds the whole transaction and not half of it.
        if (c.conn && c.conn->in_exec)
        {
            x.backup_start_s = c.now_ms() / 1000;
            c.ci.backup_defer(dir);
            return c.out.ok();
        }
        std::string err;
        if (!c.ci.backup_begin(dir, err))
        {
            c.ci.backup_fail(err);
            return c.out.err("ERR Can't start the AOF rewrite for the backup");
        }
        return c.out.ok();
    }
    if (ieq(sub, "seal"))
    {
        if (x.backup_state != ext_state::backup_incrementing)
            return c.out.err("ERR No backup ready to seal (must be in the incrementing state)");
        std::string err;
        if (!c.ci.backup_seal(err))
        {
            c.ci.backup_fail(err);
            return c.out.err(err == "failed to write backup manifest" ? "ERR Can't write the backup manifest"
                                                                        : "ERR Can't fsync the INCR file for the backup");
        }
        return c.out.ok();
    }
    if (ieq(sub, "abort"))
    {
        if (!busy) return c.out.err("ERR No backup in progress");
        c.ci.backup_fail("aborted by user");
        return c.out.ok();
    }
    if (ieq(sub, "cleanup"))
    {
        if (busy) return c.out.err("ERR Backup is in progress");
        c.ci.backup_cleanup();
        return c.out.ok();
    }
    if (ieq(sub, "status"))
    {
        static constexpr const char* names[] = {"idle", "pending", "incrementing", "sealed", "failed"};
        c.out.map(4);
        c.out.bulk("state");
        c.out.bulk(names[x.backup_state]);
        c.out.bulk("error");
        c.out.bulk(x.backup_error);
        c.out.bulk("start_time");
        c.out.integer(x.backup_start_s);
        c.out.bulk("end_time");
        c.out.integer(x.backup_end_s);
        return;
    }
    if (ieq(sub, "list"))
    {
        const std::string* files[] = {&x.backup_base, &x.backup_incr, &x.backup_manifest};
        size_t n = 0;
        for (const auto* f : files) n += !f->empty();
        c.out.arr(n);
        for (const auto* f : files)
            if (!f->empty()) c.out.bulk(*f);
        return;
    }
    unknown_sub(c, "backup");
}

void cmd_bgrewriteaof(ext_ctx& c)
{
    c.out.simple("Background append only file rewriting started");
}

void cmd_role(ext_ctx& c)
{
    const auto f = c.server();
    if (f.role == 2)
    {
        std::string_view t = f.leader;
        const size_t colon = t.rfind(':');
        c.out.arr(5);
        c.out.bulk("slave");
        c.out.bulk(colon == std::string_view::npos ? t : t.substr(0, colon));
        int64_t port = 0;
        if (colon != std::string_view::npos) pi64(t.substr(colon + 1), port);
        c.out.integer(port);
        c.out.bulk("connected");
        c.out.integer(0);
        return;
    }
    c.out.arr(3);
    c.out.bulk("master");
    c.out.integer(0);
    c.out.arr(f.followers);
    for (size_t i = 0; i < f.followers; ++i)
    {
        c.out.arr(3);
        c.out.bulk("127.0.0.1");
        c.out.bulk("0");
        c.out.bulk("0");
    }
}

void cmd_lolwut(ext_ctx& c)
{
    for (int i = 1; i < c.n; ++i)
        if (ieq(c.a[i], "version") && i + 1 < c.n)
        {
            int64_t v = 0;
            if (!pi64(c.a[++i], v)) return c.out.not_int();
        }
    c.out.verbatim("  _  _\n /  \\/ \\   socketley cache\n \\_/\\_/\nRedis ver. 8.12.2\n");
}

void cmd_wait(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("wait");
    int64_t n = 0, t = 0;
    if (!pi64(c.a[1], n) || !pi64(c.a[2], t)) return c.out.not_int();
    if (t < 0) return c.out.err("ERR timeout is negative");
    const auto f = c.server();
    c.out.integer(f.role == 1 ? static_cast<int64_t>(f.followers) : 0);
}

void cmd_waitaof(ext_ctx& c)
{
    if (c.n != 4) return c.out.arity("waitaof");
    int64_t local = 0, reps = 0, t = 0;
    if (!pi64(c.a[1], local) || !pi64(c.a[2], reps) || !pi64(c.a[3], t)) return c.out.not_int();
    if (t < 0) return c.out.err("ERR timeout is negative");
    const bool journal = c.server().journal;
    if (local > 0 && !journal)
        return c.out.err("ERR WAITAOF cannot be used when numlocal is set but appendonly is disabled.");
    c.out.arr(2);
    c.out.integer(journal ? 1 : 0);
    c.out.integer(0);
}

void cmd_swapdb(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("swapdb");
    int64_t a = 0, b = 0;
    if (!pi64(c.a[1], a) || !pi64(c.a[2], b)) return c.out.err("ERR invalid first DB index");
    if (a != 0 || b != 0) return c.out.err("ERR DB index is out of range");
    c.out.ok();
}

void cmd_move(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity("move");
    int64_t db = 0;
    if (!pi64(c.a[2], db)) return c.out.not_int();
    if (db == 0) return c.out.err("ERR source and destination objects are the same");
    c.out.err("ERR DB index is out of range");
}

void cmd_monitor(ext_ctx& c)
{
    if (c.in_multi() || c.in_script()) return c.out.err("ERR MONITOR isn't allowed in this context");
    c.xs().monitors.insert(c.conn->fd);
    c.ci.ext_hooks_update();
    c.out.ok();
}

void refuse(ext_ctx& c, std::string_view why) { c.out.err(why); }

void cmd_replicaof(ext_ctx& c)
{
    if (c.n != 3) return c.out.arity(lower(c.a[0]));
    if (ieq(c.a[1], "no") && ieq(c.a[2], "one"))
    {
        if (c.server().role == 2)
            return refuse(c, "ERR this cache follows its leader by --replicate; change it with socketley edit");
        return c.out.ok();
    }
    refuse(c, "ERR this cache replicates with its own protocol: make it a follower with socketley edit <name> "
              "--replicate <host:port>");
}

// SYNC and PSYNC make the link a Redis replica (cache_rrepl.cpp); REPLCONF takes what a replica says about itself.
void cmd_sync(ext_ctx& c)
{
    if (c.h == fnv1a("replconf"))
    {
        if (c.n % 2 == 0) return c.out.err("ERR syntax error");
        for (int i = 1; i < c.n; i += 2)
        {
            // An acknowledgement is answered with nothing, as Redis answers it.
            if (ieq(c.a[i], "ack") || ieq(c.a[i], "fack")) return;
            if (!(ieq(c.a[i], "listening-port") || ieq(c.a[i], "ip-address") || ieq(c.a[i], "capa") ||
                  ieq(c.a[i], "getack") || ieq(c.a[i], "rdb-only") || ieq(c.a[i], "rdb-filter-only") ||
                  ieq(c.a[i], "rdb-channel") || ieq(c.a[i], "main-ch-client-id")))
                return c.out.err("ERR Unrecognized REPLCONF option: " + std::string(c.a[i]));
        }
        return c.out.ok();
    }
    if (c.in_multi()) return c.out.err("ERR Command not allowed inside a transaction");
    const auto f = c.server();
    if (f.shards > 1)
        return refuse(c, "ERR a sharded cache has no single replication stream; follow it with another socketley "
                         "cache started with --replicate");
    if (f.role == 2)
        return refuse(c, "ERR this cache follows its leader by --replicate; attach the replica to the leader");
    ext_ids(c.xs());
    c.ci.rrepl_attach(c.conn, c.h == fnv1a("psync"), c.out.b);
}

void cmd_failover(ext_ctx& c) { refuse(c, "ERR FAILOVER is not supported: this cache's roles are set by --replicate"); }

void cmd_shutdown(ext_ctx& c)
{
    refuse(c, "ERR a cache runtime is stopped by its daemon: socketley stop <name>");
}

void cmd_trimslots(ext_ctx& c)
{
    refuse(c, "ERR this cache shards by --shards; its slots are fixed and owned by its shards");
}

constexpr ext_cmd cmds[] = {
    {"command", cmd_command, xf_admin},
    {"config", cmd_config, xf_admin},
    {"module", cmd_module, xf_admin},
    {"object", cmd_object, 0},
    {"dump", cmd_dump, 0},
    {"restore", cmd_restore, xf_write},
    {"restore-asking", cmd_restore, xf_write},
    {"debug", cmd_debug, xf_admin},
    {"memory", cmd_memory, 0},
    {"slowlog", cmd_slowlog, xf_admin},
    {"info", cmd_info, 0},
    {"latency", cmd_latency, xf_admin},
    {"time", cmd_time, 0},
    {"lastsave", cmd_lastsave, 0},
    {"save", cmd_save, xf_admin},
    {"bgsave", cmd_save, xf_admin},
    {"bgrewriteaof", cmd_bgrewriteaof, xf_admin},
    {"backup", cmd_backup, xf_admin},
    {"search.clusterinfo", cmd_module_cluster, xf_admin},
    {"search.clusterrefresh", cmd_module_cluster, xf_admin},
    {"timeseries.clusterset", cmd_module_cluster, xf_admin},
    {"timeseries.refreshcluster", cmd_module_cluster, xf_admin},
    {"role", cmd_role, 0},
    {"lolwut", cmd_lolwut, 0},
    {"wait", cmd_wait, 0},
    {"waitaof", cmd_waitaof, 0},
    {"swapdb", cmd_swapdb, xf_write},
    {"move", cmd_move, xf_write},
    {"monitor", cmd_monitor, xf_admin},
    {"replicaof", cmd_replicaof, xf_admin},
    {"slaveof", cmd_replicaof, xf_admin},
    {"sync", cmd_sync, xf_admin},
    {"psync", cmd_sync, xf_admin},
    {"replconf", cmd_sync, xf_admin},
    {"failover", cmd_failover, xf_admin},
    {"shutdown", cmd_shutdown, xf_admin},
    {"trimslots", cmd_trimslots, xf_write},
};

}   // namespace

ext_family ext_family_server()
{
    return { cmds, std::size(cmds) };
}
